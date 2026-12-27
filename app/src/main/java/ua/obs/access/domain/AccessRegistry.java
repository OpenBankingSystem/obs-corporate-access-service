package ua.obs.access.domain;

import ua.obs.access.audit.AuditTrail;
import ua.obs.access.audit.AuditContext;

import static ua.obs.access.AccessValidation.failure;
import static ua.obs.access.AccessValidation.identifier;
import static ua.obs.access.AccessValidation.invalid;
import static ua.obs.access.AccessValidation.required;
import static ua.obs.access.AccessValidation.timestamp;

import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.MessageLite;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Status;
import jakarta.persistence.EntityManager;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.access.SubjectDirectory;
import ua.obs.access.UuidV7Generator;
import ua.obs.access.api.v1.AccessMembership;
import ua.obs.access.api.v1.AccessibleProfile;
import ua.obs.access.api.v1.CheckProfilePermissionRequest;
import ua.obs.access.api.v1.CheckProfilePermissionResponse;
import ua.obs.access.api.v1.GrantMembershipRequest;
import ua.obs.access.api.v1.ListAccessibleProfilesRequest;
import ua.obs.access.api.v1.ListAccessibleProfilesResponse;
import ua.obs.access.api.v1.EffectivePermission;
import ua.obs.access.api.v1.ListEffectivePermissionsRequest;
import ua.obs.access.api.v1.ListEffectivePermissionsResponse;
import ua.obs.access.api.v1.MemberVacation;
import ua.obs.access.api.v1.MembershipPolicy;
import ua.obs.access.api.v1.ListMembershipsRequest;
import ua.obs.access.api.v1.ListMembershipsResponse;
import ua.obs.access.api.v1.ReplaceMembershipRequest;
import ua.obs.access.api.v1.ResolveProfileAccessRequest;
import ua.obs.access.api.v1.ResolveProfileAccessResponse;
import ua.obs.access.persistence.AuditEntity;
import ua.obs.access.persistence.AuditRepository;
import ua.obs.access.persistence.IdempotencyEntity;
import ua.obs.access.persistence.IdempotencyRepository;
import ua.obs.access.persistence.MembershipEntity;
import ua.obs.access.persistence.MembershipRepository;
import ua.obs.access.persistence.MembershipState;

@Service
public class AccessRegistry {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }

    private static final int CANDIDATE_BATCH = 100;
    private static final int DIRECTORY_PARALLELISM = 8;
    // A partial page has a continuation cursor: inactive companies cannot hide later memberships.
    private static final int MAX_SCANNED_PER_PAGE = 1_000;
    private final MembershipRepository memberships;
    private final IdempotencyRepository idempotency;
    private final AuditRepository audit;
    private final EntityManager entityManager;
    private final TransactionTemplate write;
    private final TransactionTemplate read;
    private final SubjectDirectory directory;
    private final Clock clock;
    private final UuidV7Generator ids;
    private final ProfileCursor cursor;
    private final MembershipListCursor administrativeCursor;
    private final RoleRegistry roles;

    public AccessRegistry(MembershipRepository memberships, IdempotencyRepository idempotency, AuditRepository audit,
                          EntityManager entityManager, PlatformTransactionManager transactions, SubjectDirectory directory,
                          Clock clock, UuidV7Generator ids, RoleRegistry roles, @Value("${access.cursor-key}") String cursorKey) {
        this.memberships = memberships;
        this.idempotency = idempotency;
        this.audit = audit;
        this.entityManager = entityManager;
        this.directory = directory;
        this.clock = clock;
        this.ids = ids;
        this.roles = roles;
        this.cursor = new ProfileCursor(cursorKey, clock);
        this.administrativeCursor = new MembershipListCursor(cursorKey, clock);
        this.write = new TransactionTemplate(transactions);
        this.write.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.write.setTimeout(10);
        this.read = new TransactionTemplate(transactions);
        this.read.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.read.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
        this.read.setReadOnly(true);
        this.read.setTimeout(10);
    }

    public AccessMembership grant(String caller, GrantMembershipRequest request) {
        caller = required(caller, 512);
        String key = required(request.getIdempotencyKey(), 128);
        UUID user = identifier(request.getUserId());
        UUID company = identifier(request.getLegalEntityId());
        if (!request.hasPolicy()) throw invalid();
        PolicySnapshot policy = PolicySnapshot.validate(request.getPolicy());
        String fingerprint = fingerprint("GRANT", request);
        // A committed command receipt is authoritative even if a dependency
        // becomes unavailable before Kafka can durably publish the reply.
        String replayCaller = caller;
        AccessMembership committed = read.execute(tx -> replay(replayCaller, key, fingerprint));
        if (committed != null) return committed;
        requireLive();
        // Identity and company services are consulted outside every database transaction/lock.
        requireUser(user);
        company(company, false);
        requireLive();
        String trustedCaller = caller;
        return write.execute(tx -> {
            advisory("idempotency", trustedCaller, key);
            var replay = replay(trustedCaller, key, fingerprint);
            if (replay != null) return replay;
            advisory("membership", user.toString(), company.toString());
            // A dismissed person may come back; a current, blocked or banned membership keeps the pair taken.
            if (memberships.findFirstByUserIdAndLegalEntityIdAndStatusNot(user, company, MembershipState.DISMISSED).isPresent()) {
                throw failure(Status.ALREADY_EXISTS, "MEMBERSHIP_EXISTS");
            }
            roles.ensureDefaults(company);
            roles.requireRoles(company, policy.policy().getRolesList());
            requireLive();
            Instant now = now();
            var entity = new MembershipEntity(ids.nextId(), user, company, policy.policy().toByteArray(),
                    policy.validFrom(), policy.validUntil(), now);
            entityManager.persist(entity);
            entityManager.flush();
            AccessMembership response = response(snapshot(entity));
            remember(trustedCaller, key, fingerprint, response, now);
            audit.save(new AuditEntity(ids.nextId(), trustedCaller, "GRANT", entity.profileId(), null,
                    entity.revision(), fingerprint, now));
            auditTrail.success(AuditContext.workload(trustedCaller).withClient(company), "MEMBERSHIP_CREATED", "CREATE",
                    "MEMBERSHIP", entity.profileId().toString(), entity.revision());
            return response;
        });
    }

    public AccessMembership replace(String caller, ReplaceMembershipRequest request) {
        caller = required(caller, 512);
        String key = required(request.getIdempotencyKey(), 128);
        UUID profile = identifier(request.getProfileId());
        if (request.getExpectedRevision() < 1 || !request.hasPolicy()) throw invalid();
        MembershipState state = MembershipState.fromProtocol(request.getStatus());
        PolicySnapshot policy = PolicySnapshot.validate(request.getPolicy());
        String fingerprint = fingerprint("REPLACE", request);
        String trustedCaller = caller;
        requireLive();
        return write.execute(tx -> {
            advisory("idempotency", trustedCaller, key);
            var replay = replay(trustedCaller, key, fingerprint);
            if (replay != null) return replay;
            var entity = memberships.lockById(profile).orElseThrow(() -> failure(Status.NOT_FOUND, "MEMBERSHIP_NOT_FOUND"));
            if (entity.revision() != request.getExpectedRevision()) throw failure(Status.ABORTED, "REVISION_CONFLICT");
            Instant now = now();
            if (entity.status().closed()) {
                // A revoked or dismissed profile is never reactivated or repurposed, even through a policy-only update.
                if (state != entity.status() || !policy.policy().equals(decodePolicy(snapshot(entity)).policy())) {
                    throw failure(Status.FAILED_PRECONDITION,
                            entity.status() == MembershipState.REVOKED ? "MEMBERSHIP_REVOKED" : "MEMBERSHIP_DISMISSED");
                }
                AccessMembership response = response(snapshot(entity));
                remember(trustedCaller, key, fingerprint, response, now);
                return response;
            }
            if (entity.status() == state && policy.policy().equals(decodePolicy(snapshot(entity)).policy())) {
                AccessMembership response = response(snapshot(entity));
                remember(trustedCaller, key, fingerprint, response, now);
                return response;
            }
            roles.requireRoles(entity.legalEntityId(), policy.policy().getRolesList());
            requireLive();
            long previousRevision = entity.revision();
            Instant updated = now.isAfter(entity.updatedAt()) ? now : entity.updatedAt().plus(1, ChronoUnit.MICROS);
            entity.replace(state, policy.policy().toByteArray(), policy.validFrom(), policy.validUntil(), updated);
            entityManager.flush();
            AccessMembership response = response(snapshot(entity));
            remember(trustedCaller, key, fingerprint, response, now);
            audit.save(new AuditEntity(ids.nextId(), trustedCaller, "REPLACE", profile, previousRevision,
                    entity.revision(), fingerprint, now));
            auditTrail.success(AuditContext.workload(trustedCaller).withClient(entity.legalEntityId()),
                    switch (state) {
                        case REVOKED -> "MEMBERSHIP_REVOKED";
                        case DISMISSED -> "MEMBERSHIP_DISMISSED";
                        case BLOCKED -> "MEMBERSHIP_BLOCKED";
                        case ACTIVE -> "MEMBERSHIP_UPDATED";
                    },
                    state.closed() ? "DELETE" : "UPDATE", "MEMBERSHIP", profile.toString(), entity.revision());
            return response;
        });
    }

    /** Administrative inspection intentionally returns blocked/revoked membership records too. */
    public AccessMembership get(String profileId) {
        var membership = load(identifier(profileId));
        if (membership == null) throw failure(Status.NOT_FOUND, "MEMBERSHIP_NOT_FOUND");
        return response(membership);
    }

    public ListMembershipsResponse listAdministrative(ListMembershipsRequest request) {
        UUID user = request.getUserId().isEmpty() ? null : identifier(request.getUserId());
        UUID company = request.getLegalEntityId().isEmpty() ? null : identifier(request.getLegalEntityId());
        if (user == null && company == null) throw invalid();
        int size = request.getPageSize() == 0 ? 50 : request.getPageSize();
        if (size < 1 || size > 100) throw invalid();
        UUID after = administrativeCursor.decode(request.getPageToken(), user, company, size);
        requireLive();
        List<MembershipSnapshot> values = read.execute(tx -> {
            var page = PageRequest.of(0, size + 1);
            List<MembershipEntity> entities;
            if (user != null && company != null) entities = after == null
                    ? memberships.findByUserIdAndLegalEntityIdOrderByProfileId(user, company, page)
                    : memberships.findByUserIdAndLegalEntityIdAndProfileIdGreaterThanOrderByProfileId(user, company, after, page);
            else if (user != null) entities = after == null ? memberships.findByUserIdOrderByProfileId(user, page)
                    : memberships.findByUserIdAndProfileIdGreaterThanOrderByProfileId(user, after, page);
            else entities = after == null ? memberships.findByLegalEntityIdOrderByProfileId(company, page)
                    : memberships.findByLegalEntityIdAndProfileIdGreaterThanOrderByProfileId(company, after, page);
            return entities.stream().map(AccessRegistry::snapshot).toList();
        });
        var result = ListMembershipsResponse.newBuilder();
        values.stream().limit(size).map(this::response).forEach(result::addMemberships);
        if (values.size() > size) result.setNextPageToken(administrativeCursor.encode(user, company, size, values.get(size - 1).profileId()));
        return result.build();
    }

    public ResolveProfileAccessResponse resolve(ResolveProfileAccessRequest request) {
        UUID user = identifier(request.getUserId());
        UUID profile = identifier(request.getProfileId());
        Instant now = now();
        var result = ResolveProfileAccessResponse.newBuilder().setEvaluatedAt(timestamp(now));
        var authorization = authorization(profile, user, null, now);
        var membership = authorization == null ? null : authorization.membership();
        if (membership == null || !membership.userId().equals(user) || !membership.activeAt(now)) return result.build();
        var company = company(membership.legalEntityId(), true);
        if (company == null || !company.active()) return result.build();
        requireLive();
        return result.setAllowed(true).setUserId(user.toString()).setProfileId(profile.toString())
                .setLegalEntityId(company.id().toString()).setPolicyRevision(authorization.revision()).build();
    }

    public CheckProfilePermissionResponse check(CheckProfilePermissionRequest request) {
        UUID user = identifier(request.getUserId());
        UUID profile = identifier(request.getProfileId());
        UUID legalEntity = identifier(request.getLegalEntityId());
        String feature = PolicySnapshot.feature(request.getFeatureCode());
        String action = PolicySnapshot.queryAction(request.getAction());
        PolicySnapshot.resource(request.getResourceType(), request.getResourceId());
        Instant now = now();
        var result = CheckProfilePermissionResponse.newBuilder().setEvaluatedAt(timestamp(now));
        var authorization = authorization(profile, user, legalEntity, now);
        var membership = authorization == null ? null : authorization.membership();
        if (membership == null || !membership.userId().equals(user)
                || !membership.legalEntityId().equals(legalEntity) || !membership.activeAt(now)) return result.build();
        var company = company(legalEntity, true);
        if (company == null || !company.active()) return result.build();
        requireLive();
        boolean granted = authorization.policy().permits(feature, action, request.getResourceType(), request.getResourceId());
        return result.setAllowed(granted).setPolicyRevision(authorization.revision()).build();
    }

    /** Same gate as {@link #check}; then every catalogue pair at company scope, so the UI can show a full table. */
    public ListEffectivePermissionsResponse effectivePermissions(ListEffectivePermissionsRequest request) {
        UUID user = identifier(request.getUserId());
        UUID profile = identifier(request.getProfileId());
        UUID legalEntity = identifier(request.getLegalEntityId());
        Instant now = now();
        var result = ListEffectivePermissionsResponse.newBuilder().setEvaluatedAt(timestamp(now));
        var authorization = authorization(profile, user, legalEntity, now);
        var membership = authorization == null ? null : authorization.membership();
        if (membership == null || !membership.userId().equals(user)
                || !membership.legalEntityId().equals(legalEntity) || !membership.activeAt(now)) return result.build();
        var company = company(legalEntity, true);
        if (company == null || !company.active()) return result.build();
        requireLive();
        PolicySnapshot.supportedPermissions().stream()
                .sorted(Comparator.comparing(PolicySnapshot.Permission::feature).thenComparing(PolicySnapshot.Permission::action))
                .forEach(permission -> result.addPermissions(EffectivePermission.newBuilder().setFeatureCode(permission.feature())
                        .setAction(permission.action())
                        .setGranted(authorization.policy().permits(permission.feature(), permission.action(), "", ""))));
        return result.setAllowed(true).setPolicyRevision(authorization.revision()).build();
    }

    public ListAccessibleProfilesResponse list(ListAccessibleProfilesRequest request) {
        UUID user = identifier(request.getUserId());
        int pageSize = request.getPageSize() == 0 ? 50 : request.getPageSize();
        if (pageSize < 1 || pageSize > 100) throw invalid();
        UUID after = cursor.decode(request.getPageToken(), user, pageSize);
        Instant now = now();
        var response = ListAccessibleProfilesResponse.newBuilder();
        UUID lastReturned = null;
        UUID lastScanned = after;
        int scanned = 0;
        boolean moreCandidates = true;
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            while (scanned < MAX_SCANNED_PER_PAGE) {
                requireLive();
                UUID start = lastScanned;
                List<MembershipSnapshot> candidates = read.execute(tx -> {
                    var page = PageRequest.of(0, CANDIDATE_BATCH);
                    var entities = start == null ? memberships.firstAccessibleCandidates(user, now, page)
                            : memberships.accessibleCandidatesAfter(user, start, now, page);
                    return entities.stream().map(AccessRegistry::snapshot).toList();
                });
                if (candidates.isEmpty()) { moreCandidates = false; break; }
                for (int offset = 0; offset < candidates.size(); offset += DIRECTORY_PARALLELISM) {
                    requireLive();
                    int count = Math.min(DIRECTORY_PARALLELISM, candidates.size() - offset);
                    List<Future<SubjectDirectory.Company>> companies = new ArrayList<>(count);
                    Context context = Context.current();
                    for (int n = 0; n < count; n++) {
                        UUID entityId = candidates.get(offset + n).legalEntityId();
                        companies.add(workers.submit(context.wrap((Callable<SubjectDirectory.Company>) () -> company(entityId, true))));
                    }
                    try {
                        for (int n = 0; n < count; n++) {
                            requireLive();
                            var membership = candidates.get(offset + n);
                            var company = await(companies.get(n));
                            lastScanned = membership.profileId();
                            scanned++;
                            if (company != null && company.active()) {
                                if (response.getProfilesCount() == pageSize) {
                                    response.setNextPageToken(cursor.encode(user, pageSize, lastReturned));
                                    return response.build();
                                }
                                response.addProfiles(AccessibleProfile.newBuilder().setProfileId(membership.profileId().toString())
                                        .setLegalEntityId(membership.legalEntityId().toString())
                                        .setLegalEntityDisplayName(company.displayName())
                                        .setPositionDisplayName(decodePolicy(membership).policy().getPositionDisplayName()));
                                lastReturned = membership.profileId();
                            }
                            if (scanned == MAX_SCANNED_PER_PAGE) break;
                        }
                    } finally {
                        companies.forEach(future -> future.cancel(true));
                    }
                    if (scanned == MAX_SCANNED_PER_PAGE) break;
                }
                if (candidates.size() < CANDIDATE_BATCH && scanned < MAX_SCANNED_PER_PAGE) {
                    moreCandidates = false;
                    break;
                }
            }
        }
        if (moreCandidates && lastScanned != null) response.setNextPageToken(cursor.encode(user, pageSize, lastScanned));
        return response.build();
    }

    private MembershipSnapshot load(UUID profile) {
        requireLive();
        return read.execute(tx -> memberships.findById(profile).map(AccessRegistry::snapshot).orElse(null));
    }

    private AuthorizationSnapshot authorization(UUID profile, UUID user, UUID client, Instant at) {
        requireLive();
        return read.execute(tx -> {
            var membership = memberships.findById(profile).map(AccessRegistry::snapshot).orElse(null);
            if (membership == null) return null;
            if (!membership.userId().equals(user) || (client != null && !membership.legalEntityId().equals(client))
                    || !membership.activeAt(at)) return new AuthorizationSnapshot(membership, null, "");
            PolicySnapshot policy = decodePolicy(membership);
            // Membership and all assigned role rows share one repeatable-read snapshot.
            // No compiled grants are cached across a committed role change.
            var resolved = roles.resolve(membership.legalEntityId(), policy.policy().getRolesList());
            return new AuthorizationSnapshot(membership, policy.withRolePermissions(resolved.permissions()),
                    "m:" + membership.revision() + ":r:" + resolved.revisionFingerprint());
        });
    }

    static PolicySnapshot decodePolicy(MembershipSnapshot membership) {
        try { return PolicySnapshot.validate(MembershipPolicy.parseFrom(membership.policyBytes())); }
        catch (InvalidProtocolBufferException e) { throw failure(Status.INTERNAL, "INVALID_STORED_POLICY"); }
    }

    private AccessMembership response(MembershipSnapshot membership) {
        var response = AccessMembership.newBuilder().setProfileId(membership.profileId().toString())
                .setUserId(membership.userId().toString()).setLegalEntityId(membership.legalEntityId().toString())
                .setStatus(membership.status().toProtocol()).setPolicy(decodePolicy(membership).policy())
                .setRevision(membership.revision()).setCreatedAt(timestamp(membership.createdAt()))
                .setUpdatedAt(timestamp(membership.updatedAt()));
        if (membership.vacationFrom() != null) response.setVacation(vacation(membership));
        return response.build();
    }

    /** Only for a membership with a scheduled vacation; an unset message field means none. */
    static MemberVacation vacation(MembershipSnapshot membership) {
        return MemberVacation.newBuilder().setFrom(timestamp(membership.vacationFrom())).setUntil(timestamp(membership.vacationUntil())).build();
    }

    void requireUser(UUID id) {
        try { directory.requireUser(id); }
        catch (RuntimeException e) {
            Status.Code code = Status.fromThrowable(e).getCode();
            if (code == Status.Code.NOT_FOUND || code == Status.Code.FAILED_PRECONDITION) throw e;
            throw failure(Status.UNAVAILABLE, "IDENTITY_UNAVAILABLE");
        }
    }

    SubjectDirectory.Company company(UUID id, boolean missingIsDenied) {
        requireLive();
        try {
            var value = directory.company(id);
            if (value == null || !id.equals(value.id()) || value.displayName() == null
                    || value.displayName().isBlank() || value.displayName().length() > 255 || value.revision() < 1
                    || value.displayName().codePoints().anyMatch(Character::isISOControl)) {
                throw failure(Status.UNAVAILABLE, "INVALID_COMPANY_RESPONSE");
            }
            return value;
        } catch (RuntimeException e) {
            if (Status.fromThrowable(e).getCode() == Status.Code.NOT_FOUND) {
                if (missingIsDenied) return null;
                throw e;
            }
            throw failure(Status.UNAVAILABLE, "COMPANY_UNAVAILABLE");
        }
    }

    private AccessMembership replay(String caller, String key, String fingerprint) {
        var record = idempotency.findByCallerAndIdempotencyKey(caller, key).orElse(null);
        if (record == null) return null;
        if (!record.fingerprint().equals(fingerprint)) throw failure(Status.FAILED_PRECONDITION, "IDEMPOTENCY_CONFLICT");
        try { return AccessMembership.parseFrom(record.response()); }
        catch (InvalidProtocolBufferException e) { throw failure(Status.INTERNAL, "INVALID_IDEMPOTENCY_RESPONSE"); }
    }

    private void remember(String caller, String key, String fingerprint, AccessMembership response, Instant now) {
        idempotency.save(new IdempotencyEntity(ids.nextId(), caller, key, fingerprint, response.toByteArray(), now));
    }

    void advisory(String scope, String first, String second) {
        byte[] hash = digest((scope + "\0" + first + "\0" + second).getBytes(StandardCharsets.UTF_8));
        entityManager.createNativeQuery("SELECT 1 FROM pg_advisory_xact_lock(:lock_key)")
                .setParameter("lock_key", ByteBuffer.wrap(hash).getLong()).getResultList();
    }


    private static SubjectDirectory.Company await(Future<SubjectDirectory.Company> future) {
        try { return future.get(); }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw failure(Status.CANCELLED, "REQUEST_CANCELLED");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof RuntimeException failure) throw failure;
            throw failure(Status.UNAVAILABLE, "COMPANY_UNAVAILABLE");
        }
    }

    static void requireLive() {
        Context context = Context.current();
        if (context.isCancelled()) {
            Status cancelled = Contexts.statusFromCancelled(context);
            throw (cancelled == null ? Status.CANCELLED : cancelled).asRuntimeException();
        }
    }

    private Instant now() { return clock.instant().truncatedTo(ChronoUnit.MICROS); }

    static String fingerprint(String operation, MessageLite payload) {
        var hash = sha256();
        hash.update(operation.getBytes(StandardCharsets.UTF_8));
        hash.update((byte) 0);
        return HexFormat.of().formatHex(hash.digest(payload.toByteArray()));
    }

    private static byte[] digest(byte[] bytes) { return sha256().digest(bytes); }

    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    static MembershipSnapshot snapshot(MembershipEntity entity) {
        return new MembershipSnapshot(entity.profileId(), entity.userId(), entity.legalEntityId(), entity.status(),
                entity.policy(), entity.validFrom(), entity.validUntil(), entity.vacationFrom(), entity.vacationUntil(),
                entity.revision(), entity.createdAt(), entity.updatedAt());
    }

    private record AuthorizationSnapshot(MembershipSnapshot membership, PolicySnapshot policy, String revision) { }

    record MembershipSnapshot(UUID profileId, UUID userId, UUID legalEntityId, MembershipState status,
                              byte[] policyBytes, Instant validFrom, Instant validUntil, Instant vacationFrom,
                              Instant vacationUntil, long revision, Instant createdAt, Instant updatedAt) {
        boolean activeAt(Instant now) {
            return status == MembershipState.ACTIVE && (validFrom == null || !now.isBefore(validFrom))
                    && (validUntil == null || now.isBefore(validUntil)) && !onVacationAt(now);
        }

        /** A vacation removes access only while it lasts; nothing has to run for access to return. */
        boolean onVacationAt(Instant now) {
            return vacationFrom != null && !now.isBefore(vacationFrom) && now.isBefore(vacationUntil);
        }
    }
}
