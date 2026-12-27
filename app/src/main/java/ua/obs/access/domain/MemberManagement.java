package ua.obs.access.domain;

import static ua.obs.access.AccessValidation.failure;
import static ua.obs.access.AccessValidation.identifier;
import static ua.obs.access.AccessValidation.instant;
import static ua.obs.access.AccessValidation.invalid;
import static ua.obs.access.AccessValidation.required;
import static ua.obs.access.AccessValidation.timestamp;

import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.MessageLite;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.access.UuidV7Generator;
import ua.obs.access.api.v1.AddMemberRequest;
import ua.obs.access.api.v1.ChangeMemberStatusRequest;
import ua.obs.access.api.v1.CompanyMember;
import ua.obs.access.api.v1.EditMemberRequest;
import ua.obs.access.api.v1.ListCompanyMembersRequest;
import ua.obs.access.api.v1.ListCompanyMembersResponse;
import ua.obs.access.api.v1.MemberActor;
import ua.obs.access.api.v1.MembershipPolicy;
import ua.obs.access.api.v1.PermissionRule;
import ua.obs.access.api.v1.ReplaceMemberPermissionsRequest;
import ua.obs.access.api.v1.SetMemberVacationRequest;
import ua.obs.access.api.v1.UpdateMemberRolesRequest;
import ua.obs.access.audit.AuditContext;
import ua.obs.access.audit.AuditTrail;
import ua.obs.access.persistence.AuditEntity;
import ua.obs.access.persistence.AuditRepository;
import ua.obs.access.persistence.IdempotencyEntity;
import ua.obs.access.persistence.IdempotencyRepository;
import ua.obs.access.persistence.MembershipEntity;
import ua.obs.access.persistence.MembershipRepository;
import ua.obs.access.persistence.MembershipState;

/**
 * People management by the corporate users of a company. Each change runs in one transaction that holds the company's
 * role lock, a shared lock on the actor's membership and an exclusive lock on the target's, taken in profile order.
 * Inside it the actor must be a usable member of the same company with the MEMBERS_* permission of the operation, and
 * the target must be someone else. Every operation that touches access is also limited: the actor must hold at least
 * what the target holds before and after the change. So nobody acts on a more powerful colleague or hands out more
 * than they have, and because nobody can act on themselves, the company never loses its last manager through this
 * API. Editing the card grants nothing and is not limited.
 */
@Service
public class MemberManagement {
    private static final Operation READ = new Operation("MEMBER_LIST", "MEMBERS_READ", "READ", null, null, false);
    private static final Operation ADD = new Operation("MEMBER_ADD", "MEMBERS_ADD", "CREATE", "MEMBER_ADDED", "CREATE", true);
    private static final Operation EDIT = new Operation("MEMBER_EDIT", "MEMBERS_EDIT", "UPDATE", "MEMBER_EDITED", "UPDATE", false);
    private static final Operation ROLES = new Operation("MEMBER_ROLES", "MEMBERS_UPDATE", "UPDATE", "MEMBER_ROLES_UPDATED", "UPDATE", true);
    private static final Operation PERMISSIONS = new Operation("MEMBER_PERMISSIONS", "MEMBERS_PERMISSIONS", "MANAGE",
            "MEMBER_PERMISSIONS_REPLACED", "UPDATE", true);
    private static final Operation BLOCK = new Operation("MEMBER_BLOCK", "MEMBERS_BLOCK", "MANAGE", "MEMBER_BLOCKED", "UPDATE", true);
    private static final Operation UNBLOCK = new Operation("MEMBER_UNBLOCK", "MEMBERS_UNBLOCK", "MANAGE", "MEMBER_UNBLOCKED", "UPDATE", true);
    private static final Operation BAN = new Operation("MEMBER_BAN", "MEMBERS_BAN", "MANAGE", "MEMBER_BANNED", "DELETE", true);
    private static final Operation DISMISS = new Operation("MEMBER_DISMISS", "MEMBERS_DISMISS", "MANAGE", "MEMBER_DISMISSED", "DELETE", true);
    private static final Operation VACATION = new Operation("MEMBER_VACATION", "MEMBERS_VACATION", "MANAGE", "MEMBER_VACATION_SCHEDULED", "UPDATE", true);
    private final MembershipRepository memberships;
    private final IdempotencyRepository idempotency;
    private final AuditRepository audit;
    private final EntityManager entityManager;
    private final AccessRegistry registry;
    private final RoleRegistry roles;
    private final AuditTrail auditTrail;
    private final Clock clock;
    private final UuidV7Generator ids;
    private final MembershipListCursor cursor;
    private final TransactionTemplate write;
    private final TransactionTemplate read;

    /**
     * {@code auditAction} is null for reads; a change may report a more specific action than its default. A
     * {@code limited} operation requires the actor to cover the target's permissions before and after it.
     */
    private record Operation(String name, String feature, String action, String auditAction, String auditOperation, boolean limited) { }

    private record Actor(UUID user, UUID profile, UUID company) {
        static Actor of(MemberActor actor) {
            return new Actor(identifier(actor.getUserId()), identifier(actor.getProfileId()), identifier(actor.getLegalEntityId()));
        }

        AuditContext audit() {
            return AuditContext.customer(user, profile, company, null, "API");
        }
    }

    private record Locked(MembershipEntity actor, MembershipEntity target) { }

    /** Returns the audit action of an effective change, or null when the target already was in the requested state. */
    private interface Change {
        String apply(MembershipEntity target, PolicySnapshot authority, Instant updatedAt);
    }

    public MemberManagement(MembershipRepository memberships, IdempotencyRepository idempotency, AuditRepository audit,
            EntityManager entityManager, AccessRegistry registry, RoleRegistry roles, AuditTrail auditTrail, Clock clock,
            UuidV7Generator ids, PlatformTransactionManager transactions, @Value("${access.cursor-key}") String cursorKey) {
        this.memberships = memberships;
        this.idempotency = idempotency;
        this.audit = audit;
        this.entityManager = entityManager;
        this.registry = registry;
        this.roles = roles;
        this.auditTrail = auditTrail;
        this.clock = clock;
        this.ids = ids;
        this.cursor = new MembershipListCursor(cursorKey, clock);
        this.write = new TransactionTemplate(transactions);
        this.write.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.write.setTimeout(10);
        this.read = new TransactionTemplate(transactions);
        this.read.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.read.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
        this.read.setReadOnly(true);
        this.read.setTimeout(10);
    }

    /** Every status, so dismissed and banned people stay visible to the company. */
    public ListCompanyMembersResponse list(ListCompanyMembersRequest request) {
        Actor actor = Actor.of(request.getActor());
        int size = request.getPageSize() == 0 ? 50 : request.getPageSize();
        if (size < 1 || size > 100) throw invalid();
        UUID after = cursor.decode(request.getPageToken(), null, actor.company(), size);
        requireActiveCompany(actor.company());
        List<CompanyMember> members = read.execute(tx -> {
            authority(memberships.findById(actor.profile()).orElse(null), actor, READ, now());
            var page = PageRequest.of(0, size + 1);
            var entities = after == null ? memberships.findByLegalEntityIdOrderByProfileId(actor.company(), page)
                    : memberships.findByLegalEntityIdAndProfileIdGreaterThanOrderByProfileId(actor.company(), after, page);
            return entities.stream().map(MemberManagement::member).toList();
        });
        var response = ListCompanyMembersResponse.newBuilder().addAllMembers(members.stream().limit(size).toList());
        if (members.size() > size) {
            response.setNextPageToken(cursor.encode(null, actor.company(), size, UUID.fromString(members.get(size - 1).getProfileId())));
        }
        return response.build();
    }

    public CompanyMember add(String caller, AddMemberRequest request) {
        String trustedCaller = required(caller, 512);
        String key = required(request.getIdempotencyKey(), 128);
        Actor actor = Actor.of(request.getActor());
        UUID user = identifier(request.getUserId());
        MembershipPolicy policy = PolicySnapshot.validate(MembershipPolicy.newBuilder().addAllRoles(request.getRolesList())
                .setPositionDisplayName(request.getPositionDisplayName()).build()).policy();
        String fingerprint = AccessRegistry.fingerprint(ADD.name(), request);
        requireActiveCompany(actor.company());
        // Refuse an unauthorized actor before asking Auth, so the answer never tells them whether the user exists.
        read.execute(tx -> authority(memberships.findById(actor.profile()).orElse(null), actor, ADD, now()));
        registry.requireUser(user);
        AccessRegistry.requireLive();
        return write.execute(tx -> {
            registry.advisory("idempotency", trustedCaller, key);
            var replay = replay(trustedCaller, key, fingerprint);
            if (replay != null) return replay;
            registry.advisory("membership", user.toString(), actor.company().toString());
            roles.ensureDefaults(actor.company());
            Instant now = now();
            var authority = authority(memberships.lockSharedById(actor.profile()).orElse(null), actor, ADD, now);
            if (user.equals(actor.user())) throw selfManagement();
            var current = memberships.findFirstByUserIdAndLegalEntityIdAndStatusNot(user, actor.company(), MembershipState.DISMISSED);
            if (current.isPresent()) {
                throw current.get().status() == MembershipState.REVOKED ? failure(Status.FAILED_PRECONDITION, "MEMBER_BANNED")
                        : failure(Status.ALREADY_EXISTS, "MEMBERSHIP_EXISTS");
            }
            roles.requireRoles(actor.company(), policy.getRolesList());
            if (!authority.covers(resolved(actor.company(), policy))) throw beyondDelegation();
            var entity = new MembershipEntity(ids.nextId(), user, actor.company(), policy.toByteArray(), null, null, now);
            entityManager.persist(entity);
            entityManager.flush();
            return committed(trustedCaller, key, fingerprint, actor, ADD, ADD.auditAction(), entity, null, now);
        });
    }

    public CompanyMember edit(String caller, EditMemberRequest request) {
        String position = PolicySnapshot.validate(MembershipPolicy.newBuilder()
                .setPositionDisplayName(request.getPositionDisplayName()).build()).policy().getPositionDisplayName();
        return onTarget(caller, request.getIdempotencyKey(), request.getActor(), request.getProfileId(), request.getExpectedRevision(),
                EDIT, request, (target, authority, updatedAt) -> {
                    var policy = policy(target);
                    if (policy.getPositionDisplayName().equals(position)) return null;
                    target.changePolicy(policy.toBuilder().setPositionDisplayName(position).build().toByteArray(), updatedAt);
                    return EDIT.auditAction();
                });
    }

    /** Individual overrides are kept; they change through {@link #replacePermissions}. */
    public CompanyMember updateRoles(String caller, UpdateMemberRolesRequest request) {
        List<String> names = PolicySnapshot.validate(MembershipPolicy.newBuilder().addAllRoles(request.getRolesList()).build())
                .policy().getRolesList();
        return onTarget(caller, request.getIdempotencyKey(), request.getActor(), request.getProfileId(), request.getExpectedRevision(),
                ROLES, request, (target, authority, updatedAt) -> {
                    var policy = policy(target);
                    if (policy.getRolesList().equals(names)) return null;
                    roles.requireRoles(target.legalEntityId(), names);
                    var next = policy.toBuilder().clearRoles().addAllRoles(names).build();
                    if (!authority.covers(resolved(target.legalEntityId(), next))) throw beyondDelegation();
                    target.changePolicy(next.toByteArray(), updatedAt);
                    return ROLES.auditAction();
                });
    }

    /**
     * Replaces the colleague's individual ALLOW/DENY exceptions. An ALLOW opens only what the actor holds on that scope,
     * and a DENY can only touch a colleague the actor covers; the result must stay within the actor's rights.
     */
    public CompanyMember replacePermissions(String caller, ReplaceMemberPermissionsRequest request) {
        List<PermissionRule> overrides = PolicySnapshot.validate(MembershipPolicy.newBuilder()
                .addAllOverrides(request.getOverridesList()).build()).policy().getOverridesList();
        return onTarget(caller, request.getIdempotencyKey(), request.getActor(), request.getProfileId(), request.getExpectedRevision(),
                PERMISSIONS, request, (target, authority, updatedAt) -> {
                    var policy = policy(target);
                    if (policy.getOverridesList().equals(overrides)) return null;
                    var next = policy.toBuilder().clearOverrides().addAllOverrides(overrides).build();
                    if (!authority.covers(resolved(target.legalEntityId(), next))) throw beyondDelegation();
                    target.changePolicy(next.toByteArray(), updatedAt);
                    return PERMISSIONS.auditAction();
                });
    }

    /** Blocking a blocked or unblocking an active member changes nothing. A banned or dismissed member is closed. */
    public CompanyMember changeStatus(String caller, ChangeMemberStatusRequest request) {
        Operation operation;
        MembershipState next;
        switch (request.getChange()) {
            case MEMBER_STATUS_CHANGE_BLOCK -> { operation = BLOCK; next = MembershipState.BLOCKED; }
            case MEMBER_STATUS_CHANGE_UNBLOCK -> { operation = UNBLOCK; next = MembershipState.ACTIVE; }
            case MEMBER_STATUS_CHANGE_BAN -> { operation = BAN; next = MembershipState.REVOKED; }
            case MEMBER_STATUS_CHANGE_DISMISS -> { operation = DISMISS; next = MembershipState.DISMISSED; }
            default -> throw invalid();
        }
        return onTarget(caller, request.getIdempotencyKey(), request.getActor(), request.getProfileId(), request.getExpectedRevision(),
                operation, request, (target, authority, updatedAt) -> {
                    if (target.status() == next) return null;
                    target.changeStatus(next, updatedAt);
                    return operation.auditAction();
                });
    }

    /** A vacation may already have started but must end in the future. Without one, an ongoing vacation ends now. */
    public CompanyMember setVacation(String caller, SetMemberVacationRequest request) {
        Instant from;
        Instant until;
        if (request.hasVacation()) {
            from = instant(request.getVacation().getFrom()).truncatedTo(ChronoUnit.MICROS);
            until = instant(request.getVacation().getUntil()).truncatedTo(ChronoUnit.MICROS);
            if (!request.getVacation().hasFrom() || !request.getVacation().hasUntil() || !from.isBefore(until)) throw invalid();
        } else {
            from = null;
            until = null;
        }
        return onTarget(caller, request.getIdempotencyKey(), request.getActor(), request.getProfileId(), request.getExpectedRevision(),
                VACATION, request, (target, authority, updatedAt) -> {
                    if (until != null && !until.isAfter(updatedAt)) throw invalid();
                    if (java.util.Objects.equals(target.vacationFrom(), from) && java.util.Objects.equals(target.vacationUntil(), until)) return null;
                    target.scheduleVacation(from, until, updatedAt);
                    return from == null ? "MEMBER_VACATION_ENDED" : VACATION.auditAction();
                });
    }

    private CompanyMember onTarget(String caller, String idempotencyKey, MemberActor actorMessage, String profileId,
            long expectedRevision, Operation operation, MessageLite request, Change change) {
        String trustedCaller = required(caller, 512);
        String key = required(idempotencyKey, 128);
        Actor actor = Actor.of(actorMessage);
        UUID target = identifier(profileId);
        if (expectedRevision < 1) throw invalid();
        String fingerprint = AccessRegistry.fingerprint(operation.name(), request);
        requireActiveCompany(actor.company());
        return write.execute(tx -> {
            registry.advisory("idempotency", trustedCaller, key);
            var replay = replay(trustedCaller, key, fingerprint);
            if (replay != null) return replay;
            // The company's role lock orders this change with role edits that could alter either side's permissions.
            roles.ensureDefaults(actor.company());
            Instant now = now();
            var locked = lock(actor.profile(), target);
            var authority = authority(locked.actor(), actor, operation, now);
            var entity = locked.target();
            if (entity == null || !entity.legalEntityId().equals(actor.company())) throw failure(Status.NOT_FOUND, "MEMBERSHIP_NOT_FOUND");
            if (entity.userId().equals(actor.user())) throw selfManagement();
            if (entity.revision() != expectedRevision) throw failure(Status.ABORTED, "REVISION_CONFLICT");
            if (entity.status().closed()) throw failure(Status.FAILED_PRECONDITION, "MEMBERSHIP_CLOSED");
            if (operation.limited() && !authority.covers(resolved(AccessRegistry.snapshot(entity)))) throw beyondDelegation();
            long previous = entity.revision();
            Instant updatedAt = now.isAfter(entity.updatedAt()) ? now : entity.updatedAt().plus(1, ChronoUnit.MICROS);
            String action = change.apply(entity, authority, updatedAt);
            entityManager.flush();
            return committed(trustedCaller, key, fingerprint, actor, operation, action, entity, action == null ? null : previous, now);
        });
    }

    /** Locks in profile order so two managers acting on each other never deadlock. */
    private Locked lock(UUID actorProfile, UUID target) {
        MembershipEntity actor = null;
        MembershipEntity subject = null;
        for (UUID id : Stream.of(actorProfile, target).distinct().sorted().toList()) {
            if (id.equals(target)) subject = memberships.lockById(id).orElse(null);
            else actor = memberships.lockSharedById(id).orElse(null);
        }
        return new Locked(actorProfile.equals(target) ? subject : actor, subject);
    }

    /** The actor's own membership, usable now in the claimed company, with the operation's permission at company scope. */
    private PolicySnapshot authority(MembershipEntity entity, Actor actor, Operation operation, Instant now) {
        if (entity == null) throw denied();
        var membership = AccessRegistry.snapshot(entity);
        if (!membership.userId().equals(actor.user()) || !membership.legalEntityId().equals(actor.company())
                || !membership.activeAt(now)) throw denied();
        var policy = resolved(membership);
        if (!policy.permits(operation.feature(), operation.action(), "", "")) throw denied();
        return policy;
    }

    private PolicySnapshot resolved(AccessRegistry.MembershipSnapshot membership) {
        return resolved(membership.legalEntityId(), AccessRegistry.decodePolicy(membership).policy());
    }

    private PolicySnapshot resolved(UUID company, MembershipPolicy policy) {
        return PolicySnapshot.validate(policy).withRolePermissions(roles.resolve(company, policy.getRolesList()).permissions());
    }

    private void requireActiveCompany(UUID company) {
        AccessRegistry.requireLive();
        var value = registry.company(company, true);
        if (value == null || !value.active()) throw denied();
    }

    private CompanyMember committed(String caller, String key, String fingerprint, Actor actor, Operation operation, String action,
            MembershipEntity entity, Long previousRevision, Instant now) {
        var response = member(entity);
        idempotency.save(new IdempotencyEntity(ids.nextId(), caller, key, fingerprint, response.toByteArray(), now));
        if (action != null) {
            audit.save(new AuditEntity(ids.nextId(), caller, operation.name(), entity.profileId(), previousRevision, entity.revision(),
                    fingerprint, now, actor.profile()));
            auditTrail.success(actor.audit(), action, operation.auditOperation(), "MEMBERSHIP", entity.profileId().toString(), entity.revision());
        }
        return response;
    }

    private CompanyMember replay(String caller, String key, String fingerprint) {
        var record = idempotency.findByCallerAndIdempotencyKey(caller, key).orElse(null);
        if (record == null) return null;
        if (!record.fingerprint().equals(fingerprint)) throw failure(Status.FAILED_PRECONDITION, "IDEMPOTENCY_CONFLICT");
        try {
            return CompanyMember.parseFrom(record.response());
        } catch (InvalidProtocolBufferException e) {
            throw failure(Status.INTERNAL, "INVALID_IDEMPOTENCY_RESPONSE");
        }
    }

    private static MembershipPolicy policy(MembershipEntity entity) {
        return AccessRegistry.decodePolicy(AccessRegistry.snapshot(entity)).policy();
    }

    private static CompanyMember member(MembershipEntity entity) {
        var membership = AccessRegistry.snapshot(entity);
        var policy = AccessRegistry.decodePolicy(membership).policy();
        var member = CompanyMember.newBuilder().setProfileId(entity.profileId().toString()).setUserId(entity.userId().toString())
                .setLegalEntityId(entity.legalEntityId().toString()).setStatus(entity.status().toProtocol())
                .addAllRoles(policy.getRolesList()).setPositionDisplayName(policy.getPositionDisplayName())
                .addAllOverrides(policy.getOverridesList())
                .setRevision(entity.revision()).setCreatedAt(timestamp(entity.createdAt())).setUpdatedAt(timestamp(entity.updatedAt()));
        if (membership.vacationFrom() != null) member.setVacation(AccessRegistry.vacation(membership));
        return member.build();
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    /** Also for a forged or foreign actor: the answer does not reveal which check failed. */
    private static StatusRuntimeException denied() {
        return failure(Status.PERMISSION_DENIED, "MEMBER_MANAGEMENT_DENIED");
    }

    private static StatusRuntimeException beyondDelegation() {
        return failure(Status.PERMISSION_DENIED, "DELEGATION_LIMIT_EXCEEDED");
    }

    private static StatusRuntimeException selfManagement() {
        return failure(Status.FAILED_PRECONDITION, "SELF_MANAGEMENT_DENIED");
    }
}
