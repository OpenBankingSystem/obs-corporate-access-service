package ua.obs.access.domain;

import ua.obs.access.audit.AuditTrail;
import ua.obs.access.audit.AuditContext;

import static ua.obs.access.AccessValidation.*;

import com.google.protobuf.MessageLite;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Status;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.access.SubjectDirectory;
import ua.obs.access.UuidV7Generator;
import ua.obs.access.api.v1.*;
import ua.obs.access.persistence.RoleRows;

/** Company-owned role grants. All authorization reads use committed, current role definitions. */
@Service
public class RoleRegistry {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }

    private final RoleRows roles;
    private final TransactionTemplate write;
    private final TransactionTemplate read;
    private final SubjectDirectory directory;
    private final Clock clock;
    private final UuidV7Generator ids;

    public RoleRegistry(RoleRows roles, PlatformTransactionManager transactions, SubjectDirectory directory,
            Clock clock, UuidV7Generator ids) {
        this.roles = roles; this.directory = directory; this.clock = clock; this.ids = ids;
        write = new TransactionTemplate(transactions);
        write.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        write.setTimeout(10);
        read = new TransactionTemplate(transactions);
        read.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        read.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
        read.setReadOnly(true);
        read.setTimeout(10);
    }

    public AccessRole register(String caller, RegisterRoleRequest request) {
        UUID company = identifier(request.getLegalEntityId());
        String name = PolicySnapshot.roleName(request.getName());
        List<RolePermission> permissions = permissions(request.getPermissionsList());
        requireCompany(company);
        return mutate(caller, request.getIdempotencyKey(), "REGISTER_ROLE", request, () -> {
            ensureDefaults(company);
            if (load(company, List.of(name)).containsKey(name)) throw failure(Status.ALREADY_EXISTS, "ROLE_EXISTS");
            Instant now = now();
            roles.create(company, name, at(now));
            savePermissions(company, name, permissions);
            AccessRole result = requireRole(company, name);
            audit(caller, "REGISTER_ROLE", company, name, null, 1, fingerprint("REGISTER_ROLE", request), now);
            return result;
        });
    }

    public AccessRole replace(String caller, ReplaceRoleRequest request) {
        UUID company = identifier(request.getLegalEntityId());
        String name = PolicySnapshot.roleName(request.getName());
        if (request.getExpectedRevision() < 1) throw invalid();
        List<RolePermission> permissions = permissions(request.getPermissionsList());
        requireCompany(company);
        return mutate(caller, request.getIdempotencyKey(), "REPLACE_ROLE", request, () -> {
            lockCompany(company);
            AccessRole current = requireRole(company, name);
            if (current.getRevision() != request.getExpectedRevision()) throw failure(Status.ABORTED, "ROLE_REVISION_CONFLICT");
            if (current.getPermissionsList().equals(permissions)) return current;
            Instant now = now();
            Instant previousUpdated = instant(current.getUpdatedAt());
            if (!now.isAfter(previousUpdated)) now = previousUpdated.plus(1, ChronoUnit.MICROS);
            roles.advance(company, name, at(now));
            roles.clearPermissions(company, name);
            savePermissions(company, name, permissions);
            AccessRole result = requireRole(company, name);
            audit(caller, "REPLACE_ROLE", company, name, current.getRevision(), result.getRevision(), fingerprint("REPLACE_ROLE", request), now);
            return result;
        });
    }

    public AccessRole get(GetRoleRequest request) {
        UUID company = identifier(request.getLegalEntityId());
        String name = PolicySnapshot.roleName(request.getName());
        return read.execute(tx -> requireRole(company, name));
    }

    public ListRolesResponse list(ListRolesRequest request) {
        UUID company = identifier(request.getLegalEntityId());
        int size = request.getPageSize() == 0 ? 50 : request.getPageSize();
        if (size < 1 || size > 100) throw invalid();
        String after = request.getPageToken().isEmpty() ? "" : PolicySnapshot.roleName(request.getPageToken());
        return read.execute(tx -> {
            List<String> names = roles.names(company, after, size + 1);
            var definitions = load(company, names.stream().limit(size).toList());
            var result = ListRolesResponse.newBuilder();
            names.stream().limit(size).map(definitions::get).forEach(result::addRoles);
            if (names.size() > size) result.setNextPageToken(names.get(size - 1));
            return result.build();
        });
    }

    public ListPermissionDefinitionsResponse catalogue() {
        var result = ListPermissionDefinitionsResponse.newBuilder();
        PolicySnapshot.supportedPermissions().stream()
                .sorted(Comparator.comparing(PolicySnapshot.Permission::feature).thenComparing(PolicySnapshot.Permission::action))
                .map(p -> RolePermission.newBuilder().setFeatureCode(p.feature()).setAction(p.action()).build())
                .forEach(result::addPermissions);
        return result.build();
    }

    /** Called only inside membership/role write transactions. Never re-seeds an edited role. */
    void ensureDefaults(UUID company) {
        lockCompany(company);
        roles.provisionCatalog(company);
    }

    void requireRoles(UUID company, List<String> names) {
        Map<String, AccessRole> definitions = load(company, names);
        if (definitions.size() != names.size()) throw failure(Status.INVALID_ARGUMENT, "ROLE_NOT_FOUND");
    }

    /** Called inside the same repeatable-read transaction as the membership snapshot. */
    ResolvedRoles resolve(UUID company, List<String> names) {
        Map<String, AccessRole> definitions = load(company, names);
        if (definitions.size() != names.size()) throw failure(Status.UNAVAILABLE, "ROLE_CONFIGURATION_UNAVAILABLE");
        var granted = new HashSet<PolicySnapshot.Permission>();
        StringBuilder revisions = new StringBuilder();
        names.stream().sorted().forEach(name -> {
            AccessRole role = definitions.get(name);
            revisions.append(name).append('\0').append(role.getRevision()).append('\0');
            role.getPermissionsList().forEach(p -> granted.add(PolicySnapshot.permission(p.getFeatureCode(), p.getAction())));
        });
        return new ResolvedRoles(Set.copyOf(granted), sha256(revisions.toString().getBytes(StandardCharsets.UTF_8)));
    }

    private Map<String, AccessRole> load(UUID company, List<String> names) {
        if (names.isEmpty()) return Map.of();
        List<RoleRows.PermissionRow> rows = roles.load(company, names);
        var builders = new LinkedHashMap<String, AccessRole.Builder>();
        for (RoleRows.PermissionRow row : rows) {
            PolicySnapshot.roleName(row.roleName());
            if (row.revision() < 1) throw failure(Status.UNAVAILABLE, "ROLE_CONFIGURATION_UNAVAILABLE");
            var builder = builders.computeIfAbsent(row.roleName(), name -> AccessRole.newBuilder().setLegalEntityId(company.toString())
                    .setName(name).setRevision(row.revision()).setCreatedAt(timestamp(row.createdAt())).setUpdatedAt(timestamp(row.updatedAt())));
            if (row.featureCode() != null) {
                try { PolicySnapshot.permission(row.featureCode(), row.action()); }
                catch (RuntimeException exception) { throw failure(Status.UNAVAILABLE, "ROLE_CONFIGURATION_UNAVAILABLE"); }
                builder.addPermissions(RolePermission.newBuilder().setFeatureCode(row.featureCode()).setAction(row.action()));
            }
        }
        var result = new LinkedHashMap<String, AccessRole>();
        builders.forEach((name, builder) -> result.put(name, builder.build()));
        return result;
    }

    private AccessRole requireRole(UUID company, String name) {
        AccessRole role = load(company, List.of(name)).get(name);
        if (role == null) throw failure(Status.NOT_FOUND, "ROLE_NOT_FOUND");
        return role;
    }

    private static List<RolePermission> permissions(List<RolePermission> permissions) {
        if (permissions.size() > PolicySnapshot.supportedPermissions().size()) throw invalid();
        var distinct = new HashSet<RolePermission>();
        for (var permission : permissions) {
            PolicySnapshot.permission(permission.getFeatureCode(), permission.getAction());
            if (!distinct.add(permission)) throw invalid();
        }
        return permissions.stream().sorted(Comparator.comparing(RolePermission::getFeatureCode).thenComparing(RolePermission::getAction)).toList();
    }

    private void savePermissions(UUID company, String name, List<RolePermission> permissions) {
        for (var permission : permissions) roles.grant(company, name, permission.getFeatureCode(), permission.getAction());
    }

    private AccessRole mutate(String caller, String key, String operation, MessageLite request, Supplier<AccessRole> action) {
        required(caller, 512); required(key, 128); requireLive();
        String fingerprint = fingerprint(operation, request);
        return write.execute(tx -> {
            roles.lock(sha256(("role-receipt\0" + caller + "\0" + key).getBytes(StandardCharsets.UTF_8)));
            var receipts = roles.receipt(caller, key);
            if (receipts.isPresent()) {
                RoleRows.Receipt receipt = receipts.get();
                if (!receipt.fingerprint().equals(fingerprint)) throw failure(Status.FAILED_PRECONDITION, "IDEMPOTENCY_CONFLICT");
                try { return AccessRole.parseFrom(receipt.response()); }
                catch (com.google.protobuf.InvalidProtocolBufferException exception) { throw failure(Status.INTERNAL, "INVALID_IDEMPOTENCY_RESPONSE"); }
            }
            requireLive();
            AccessRole result = action.get();
            roles.receipt(caller, key, operation, fingerprint, result.toByteArray(), at(now()));
            return result;
        });
    }

    private void audit(String caller, String operation, UUID company, String name, Long before, long after, String fingerprint, Instant now) {
        auditTrail.success(AuditContext.workload(caller).withClient(company),
                operation.equals("REGISTER_ROLE") ? "ROLE_CREATED" : "ROLE_PERMISSIONS_REPLACED",
                operation.equals("REGISTER_ROLE") ? "CREATE" : "UPDATE", "ROLE", name, after);
        roles.audit(ids.nextId(), company, name, caller, operation, before, after, fingerprint, at(now));
    }

    private void lockCompany(UUID company) {
        roles.lock("role-company:" + company);
    }

    private void requireCompany(UUID company) {
        requireLive();
        try {
            var result = directory.company(company);
            if (result == null || !company.equals(result.id()) || result.revision() < 1)
                throw failure(Status.UNAVAILABLE, "INVALID_COMPANY_RESPONSE");
        } catch (RuntimeException exception) {
            if (Status.fromThrowable(exception).getCode() == Status.Code.NOT_FOUND) throw exception;
            throw failure(Status.UNAVAILABLE, "COMPANY_UNAVAILABLE");
        }
        requireLive();
    }

    private Instant now() { return clock.instant().truncatedTo(ChronoUnit.MICROS); }
    private static Instant at(Instant value) { return value.truncatedTo(ChronoUnit.MICROS); }
    private static String fingerprint(String operation, MessageLite request) {
        byte[] bytes = request.toByteArray();
        byte[] prefix = (operation + "\0").getBytes(StandardCharsets.UTF_8);
        byte[] input = java.util.Arrays.copyOf(prefix, prefix.length + bytes.length);
        System.arraycopy(bytes, 0, input, prefix.length, bytes.length);
        return sha256(input);
    }
    private static String sha256(byte[] input) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input)); }
        catch (java.security.NoSuchAlgorithmException exception) { throw new IllegalStateException(exception); }
    }
    private static void requireLive() {
        if (Context.current().isCancelled()) {
            Status status = Contexts.statusFromCancelled(Context.current());
            throw (status == null ? Status.CANCELLED : status).asRuntimeException();
        }
    }
    record ResolvedRoles(Set<PolicySnapshot.Permission> permissions, String revisionFingerprint) { }
}
