package ua.obs.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import com.google.protobuf.Timestamp;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.grpc.server.lifecycle.GrpcServerLifecycle;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import ua.obs.access.api.v1.*;

/** People management by corporate users over the production mTLS transport. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
class CompanyMemberIntegrationTest {
    static final String BOSS = "01900000-0000-7000-8000-000000000001";
    static final String EMPLOYEE = "01900000-0000-7000-8000-000000000002";
    static final String RECRUITER = "01900000-0000-7000-8000-000000000003";
    static final String NEWCOMER = "01900000-0000-7000-8000-000000000004";
    static final String COMPANY = "01900000-0000-7000-8000-000000000011";
    static final String OTHER_COMPANY = "01900000-0000-7000-8000-000000000012";
    static final String ADMIN = "spiffe://obs.test/customer-provisioning";
    static final String RESOURCE = "spiffe://obs.test/payment-service";
    static final String MEMBER_MANAGER = "spiffe://obs.test/corporate-web";
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18-alpine");
    static final TlsTestMaterial tls;
    static {
        try { tls = new TlsTestMaterial(); postgres.start(); }
        catch (Exception ex) { throw new ExceptionInInitializerError(ex); }
    }

    @DynamicPropertySource static void properties(DynamicPropertyRegistry p) {
        p.add("spring.datasource.url", postgres::getJdbcUrl);
        p.add("spring.datasource.username", postgres::getUsername);
        p.add("spring.datasource.password", postgres::getPassword);
        p.add("spring.grpc.server.port", () -> 0);
        for (String bundle : List.of("access-server", "access-client")) {
            p.add("spring.ssl.bundle.pem." + bundle + ".keystore.certificate", () -> tls.authorized.certificate().toString());
            p.add("spring.ssl.bundle.pem." + bundle + ".keystore.private-key", () -> tls.authorized.key().toString());
            p.add("spring.ssl.bundle.pem." + bundle + ".truststore.certificate", () -> tls.caCertificate.toString());
        }
        p.add("access.workloads.administrators", () -> ADMIN);
        p.add("access.workloads.resource-callers", () -> RESOURCE);
        p.add("access.workloads.member-managers", () -> MEMBER_MANAGER);
        p.add("access.cursor-key", () -> Base64.getEncoder().encodeToString(new byte[32]));
    }

    @Autowired GrpcServerLifecycle server;
    @Autowired JdbcTemplate jdbc;
    @MockitoBean SubjectDirectory directory;
    private ManagedChannel adminChannel;
    private ManagedChannel resourceChannel;
    private ManagedChannel memberChannel;

    @BeforeEach void reset() throws Exception {
        jdbc.execute("TRUNCATE corporate_access.memberships, corporate_access.idempotency_records, corporate_access.audit_events, "
                + "corporate_access.role_permissions, corporate_access.role_definitions, corporate_access.role_catalogs, "
                + "corporate_access.role_idempotency_records, corporate_access.role_audit_events, corporate_access.audit_outbox");
        org.mockito.Mockito.reset(directory);
        when(directory.company(any(UUID.class))).thenAnswer(invocation -> new SubjectDirectory.Company(
                invocation.getArgument(0), true, "Компанія", 1));
        adminChannel = channel(tls.authorized);
        resourceChannel = channel(tls.resource);
        memberChannel = channel(tls.memberManager);
    }

    @AfterEach void closeChannels() throws Exception {
        close(adminChannel); close(resourceChannel); close(memberChannel);
    }

    @AfterAll static void cleanup() throws Exception {
        postgres.stop();
        try (var files = java.nio.file.Files.walk(tls.directory)) {
            for (var path : files.sorted(java.util.Comparator.reverseOrder()).toList()) java.nio.file.Files.deleteIfExists(path);
        }
    }

    @Test void ownerManagesColleaguesAndEveryoneSeesTheirOwnPermissionTable() {
        var owner = admin().grantMembership(grant("owner", BOSS, COMPANY, "OWNER"));
        var add = AddMemberRequest.newBuilder().setIdempotencyKey("add").setActor(actor(owner)).setUserId(EMPLOYEE)
                .addRoles("OPERATOR").setPositionDisplayName("Бухгалтер").build();
        var added = members().addMember(add);
        assertThat(added.getStatus()).isEqualTo(MembershipStatus.MEMBERSHIP_STATUS_ACTIVE);
        assertThat(added.getRevision()).isEqualTo(1);
        assertThat(added.getRolesList()).containsExactly("OPERATOR");
        assertThat(added.getPositionDisplayName()).isEqualTo("Бухгалтер");
        assertThat(members().addMember(add)).isEqualTo(added);

        var edited = members().editMember(EditMemberRequest.newBuilder().setIdempotencyKey("edit").setActor(actor(owner))
                .setProfileId(added.getProfileId()).setExpectedRevision(1).setPositionDisplayName("Головна бухгалтерка").build());
        assertThat(edited.getRevision()).isEqualTo(2);
        var demoted = members().updateMemberRoles(UpdateMemberRolesRequest.newBuilder().setIdempotencyKey("demote")
                .setActor(actor(owner)).setProfileId(added.getProfileId()).setExpectedRevision(2).addRoles("VIEWER").build());
        assertThat(demoted.getRevision()).isEqualTo(3);
        assertThat(demoted.getRolesList()).containsExactly("VIEWER");
        assertThat(demoted.getPositionDisplayName()).isEqualTo("Головна бухгалтерка");

        var table = resource().listEffectivePermissions(effective(demoted));
        assertThat(table.getAllowed()).isTrue();
        assertThat(table.getPermissionsCount()).isEqualTo(46);
        assertThat(granted(table, "MESSAGES_SEND")).isTrue();
        assertThat(granted(table, "ACCOUNTS_READ")).isTrue();
        assertThat(granted(table, "PAYMENTS_CREATE")).isFalse();
        assertThat(granted(table, "MEMBERS_ADD")).isFalse();
        var ownerTable = resource().listEffectivePermissions(ListEffectivePermissionsRequest.newBuilder().setUserId(BOSS)
                .setProfileId(owner.getProfileId()).setLegalEntityId(COMPANY).build());
        assertThat(ownerTable.getPermissionsList()).filteredOn(p -> p.getFeatureCode().startsWith("MEMBERS_"))
                .hasSize(10).allMatch(EffectivePermission::getGranted);

        var blocked = status("block", owner, demoted, MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK);
        assertThat(blocked.getStatus()).isEqualTo(MembershipStatus.MEMBERSHIP_STATUS_BLOCKED);
        assertThat(allowed(blocked, "ACCOUNTS_READ")).isFalse();
        assertThat(resource().listEffectivePermissions(effective(blocked)).getAllowed()).isFalse();
        assertThat(status("block-again", owner, blocked, MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK).getRevision())
                .isEqualTo(blocked.getRevision());
        var unblocked = status("unblock", owner, blocked, MemberStatusChange.MEMBER_STATUS_CHANGE_UNBLOCK);
        assertThat(unblocked.getStatus()).isEqualTo(MembershipStatus.MEMBERSHIP_STATUS_ACTIVE);
        assertThat(allowed(unblocked, "ACCOUNTS_READ")).isTrue();

        var listed = members().listCompanyMembers(ListCompanyMembersRequest.newBuilder().setActor(actor(owner)).setPageSize(1).build());
        assertThat(listed.getMembersCount()).isEqualTo(1);
        var rest = members().listCompanyMembers(ListCompanyMembersRequest.newBuilder().setActor(actor(owner)).setPageSize(1)
                .setPageToken(listed.getNextPageToken()).build());
        assertThat(List.of(listed.getMembers(0).getUserId(), rest.getMembers(0).getUserId())).containsExactlyInAnyOrder(BOSS, EMPLOYEE);

        String event = jdbc.queryForObject("SELECT payload FROM corporate_access.audit_outbox WHERE payload::jsonb->>'action'='MEMBER_BLOCKED'", String.class);
        assertThat(event).contains("AUDIT_ACTOR_TYPE_CUSTOMER_USER", BOSS, owner.getProfileId(), COMPANY, added.getProfileId());
        assertThat(jdbc.queryForObject("SELECT actor_profile_id::text FROM corporate_access.audit_events WHERE operation='MEMBER_BLOCK'", String.class))
                .isEqualTo(owner.getProfileId());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.audit_events WHERE operation='MEMBER_BLOCK'", Long.class)).isEqualTo(1);
    }

    @Test void vacationRemovesAccessOnlyWhileItLasts() {
        var owner = admin().grantMembership(grant("owner", BOSS, COMPANY, "OWNER"));
        var employee = add("add", owner, EMPLOYEE, "VIEWER");
        Instant now = Instant.now();
        var away = vacation("away", owner, employee, now.minusSeconds(60), now.plusSeconds(3600));
        assertThat(away.hasVacation()).isTrue();
        assertThat(allowed(away, "ACCOUNTS_READ")).isFalse();
        assertThat(resource().resolveProfileAccess(ResolveProfileAccessRequest.newBuilder().setUserId(EMPLOYEE)
                .setProfileId(away.getProfileId()).build()).getAllowed()).isFalse();
        assertThat(admin().getMembership(GetMembershipRequest.newBuilder().setProfileId(away.getProfileId()).build()).hasVacation()).isTrue();

        var back = members().setMemberVacation(SetMemberVacationRequest.newBuilder().setIdempotencyKey("back").setActor(actor(owner))
                .setProfileId(away.getProfileId()).setExpectedRevision(away.getRevision()).build());
        assertThat(back.hasVacation()).isFalse();
        assertThat(allowed(back, "ACCOUNTS_READ")).isTrue();

        var planned = vacation("planned", owner, back, now.plusSeconds(3600), now.plusSeconds(7200));
        assertThat(allowed(planned, "ACCOUNTS_READ")).isTrue();
        jdbc.update("UPDATE corporate_access.memberships SET vacation_from=?, vacation_until=? WHERE profile_id=?::uuid",
                java.sql.Timestamp.from(now.minusSeconds(7200)), java.sql.Timestamp.from(now.minusSeconds(3600)), planned.getProfileId());
        assertThat(allowed(planned, "ACCOUNTS_READ")).as("access returns by itself after the vacation").isTrue();

        failure(() -> vacation("past", owner, planned, now.minusSeconds(7200), now.minusSeconds(3600)), Status.Code.INVALID_ARGUMENT);
        failure(() -> vacation("reversed", owner, planned, now.plusSeconds(7200), now.plusSeconds(3600)), Status.Code.INVALID_ARGUMENT);
    }

    @Test void dismissedPersonMayComeBackButBannedPersonMayNot() {
        var owner = admin().grantMembership(grant("owner", BOSS, COMPANY, "OWNER"));
        var first = add("hire", owner, EMPLOYEE, "VIEWER");
        var dismissed = status("dismiss", owner, first, MemberStatusChange.MEMBER_STATUS_CHANGE_DISMISS);
        assertThat(dismissed.getStatus()).isEqualTo(MembershipStatus.MEMBERSHIP_STATUS_DISMISSED);
        assertThat(allowed(dismissed, "ACCOUNTS_READ")).isFalse();
        refused(() -> status("unblock-dismissed", owner, dismissed, MemberStatusChange.MEMBER_STATUS_CHANGE_UNBLOCK), "MEMBERSHIP_CLOSED");
        failure(() -> admin().replaceMembership(ReplaceMembershipRequest.newBuilder().setIdempotencyKey("reactivate")
                .setProfileId(dismissed.getProfileId()).setExpectedRevision(dismissed.getRevision())
                .setStatus(MembershipStatus.MEMBERSHIP_STATUS_ACTIVE).setPolicy(policy("VIEWER")).build()), Status.Code.FAILED_PRECONDITION);

        var rehired = add("rehire", owner, EMPLOYEE, "VIEWER");
        assertThat(rehired.getProfileId()).isNotEqualTo(first.getProfileId());
        assertThat(rehired.getStatus()).isEqualTo(MembershipStatus.MEMBERSHIP_STATUS_ACTIVE);
        assertThat(admin().listMemberships(ListMembershipsRequest.newBuilder().setUserId(EMPLOYEE).setLegalEntityId(COMPANY).build())
                .getMembershipsList()).extracting(AccessMembership::getStatus)
                .containsExactlyInAnyOrder(MembershipStatus.MEMBERSHIP_STATUS_DISMISSED, MembershipStatus.MEMBERSHIP_STATUS_ACTIVE);
        refused(() -> add("hire-twice", owner, EMPLOYEE, "VIEWER"), "MEMBERSHIP_EXISTS");

        var banned = status("ban", owner, rehired, MemberStatusChange.MEMBER_STATUS_CHANGE_BAN);
        assertThat(banned.getStatus()).isEqualTo(MembershipStatus.MEMBERSHIP_STATUS_REVOKED);
        refused(() -> add("after-ban", owner, EMPLOYEE, "VIEWER"), "MEMBER_BANNED");
        failure(() -> admin().grantMembership(grant("admin-after-ban", EMPLOYEE, COMPANY, "VIEWER")), Status.Code.ALREADY_EXISTS);
    }

    @Test void delegationNeverLetsAManagerReachBeyondTheirOwnRights() {
        var owner = admin().grantMembership(grant("owner", BOSS, COMPANY, "OWNER"));
        admin().registerRole(RegisterRoleRequest.newBuilder().setIdempotencyKey("hr-role").setLegalEntityId(COMPANY).setName("HR")
                .addPermissions(permission("MEMBERS_READ", "READ")).addPermissions(permission("MEMBERS_ADD", "CREATE"))
                .addPermissions(permission("MEMBERS_BLOCK", "MANAGE")).build());
        var recruiter = admin().grantMembership(GrantMembershipRequest.newBuilder().setIdempotencyKey("recruiter").setUserId(RECRUITER)
                .setLegalEntityId(COMPANY).setPolicy(MembershipPolicy.newBuilder().addRoles("VIEWER").addRoles("HR")).build());

        refused(() -> add("hire-operator", recruiter, NEWCOMER, "OPERATOR"), "DELEGATION_LIMIT_EXCEEDED");
        var viewer = add("hire-viewer", recruiter, NEWCOMER, "VIEWER");
        var blocked = status("block-viewer", recruiter, viewer, MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK);
        refused(() -> status("unblock-viewer", recruiter, blocked, MemberStatusChange.MEMBER_STATUS_CHANGE_UNBLOCK), "MEMBER_MANAGEMENT_DENIED");
        refused(() -> status("block-owner", recruiter, member(owner), MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK), "DELEGATION_LIMIT_EXCEEDED");
        refused(() -> status("block-self", recruiter, member(recruiter), MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK), "SELF_MANAGEMENT_DENIED");
        refused(() -> status("stale", owner, viewer, MemberStatusChange.MEMBER_STATUS_CHANGE_UNBLOCK), "REVISION_CONFLICT");
        refused(() -> status("block-viewer", recruiter, blocked, MemberStatusChange.MEMBER_STATUS_CHANGE_BAN), "IDEMPOTENCY_CONFLICT");

        // A colleague holding a resource-scoped ALLOW the recruiter lacks is out of the recruiter's reach.
        var unblocked = status("owner-unblocks", owner, blocked, MemberStatusChange.MEMBER_STATUS_CHANGE_UNBLOCK);
        var current = admin().getMembership(GetMembershipRequest.newBuilder().setProfileId(unblocked.getProfileId()).build());
        admin().replaceMembership(ReplaceMembershipRequest.newBuilder().setIdempotencyKey("scoped").setProfileId(current.getProfileId())
                .setExpectedRevision(current.getRevision()).setStatus(MembershipStatus.MEMBERSHIP_STATUS_ACTIVE)
                .setPolicy(current.getPolicy().toBuilder().addOverrides(PermissionRule.newBuilder().setFeatureCode("PAYMENTS_CREATE")
                        .setAction("CREATE").setEffect(PermissionEffect.PERMISSION_EFFECT_ALLOW).setResourceType("ACCOUNT").setResourceId("account-1")))
                .build());
        var scoped = members().listCompanyMembers(ListCompanyMembersRequest.newBuilder().setActor(actor(owner)).build()).getMembersList().stream()
                .filter(member -> member.getUserId().equals(NEWCOMER)).findFirst().orElseThrow();
        refused(() -> status("block-scoped", recruiter, scoped, MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK), "DELEGATION_LIMIT_EXCEEDED");

        var forged = MemberActor.newBuilder(actor(recruiter)).setUserId(BOSS).build();
        failure(() -> members().changeMemberStatus(ChangeMemberStatusRequest.newBuilder().setIdempotencyKey("forged").setActor(forged)
                .setProfileId(scoped.getProfileId()).setExpectedRevision(scoped.getRevision())
                .setChange(MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK).build()), Status.Code.PERMISSION_DENIED);
        var foreignOwner = admin().grantMembership(grant("foreign", BOSS, OTHER_COMPANY, "OWNER"));
        refused(() -> status("foreign", foreignOwner, scoped, MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK), "MEMBERSHIP_NOT_FOUND");
        var claimsCompany = MemberActor.newBuilder(actor(foreignOwner)).setLegalEntityId(COMPANY).build();
        failure(() -> members().listCompanyMembers(ListCompanyMembersRequest.newBuilder().setActor(claimsCompany).build()), Status.Code.PERMISSION_DENIED);

        status("owner-blocks-recruiter", owner, member(recruiter), MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK);
        refused(() -> add("blocked-recruiter", recruiter, OTHER_COMPANY_USER, "VIEWER"), "MEMBER_MANAGEMENT_DENIED");

        var list = ListCompanyMembersRequest.newBuilder().setActor(actor(owner)).build();
        failure(() -> CompanyMemberServiceGrpc.newBlockingStub(adminChannel).withDeadlineAfter(5, TimeUnit.SECONDS).listCompanyMembers(list),
                Status.Code.PERMISSION_DENIED);
        failure(() -> CompanyMemberServiceGrpc.newBlockingStub(resourceChannel).withDeadlineAfter(5, TimeUnit.SECONDS).listCompanyMembers(list),
                Status.Code.PERMISSION_DENIED);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.audit_outbox WHERE payload::jsonb->>'action'='MEMBER_STATUS_CHANGED' "
                + "AND payload::jsonb->>'outcome'='AUDIT_OUTCOME_DENIED'", Long.class)).isPositive();
    }

    @Test void cardEditingGrantsNothingSoAPlainViewerMayEditAnyColleague() {
        var owner = admin().grantMembership(grant("owner", BOSS, COMPANY, "OWNER"));
        admin().registerRole(RegisterRoleRequest.newBuilder().setIdempotencyKey("editor-role").setLegalEntityId(COMPANY).setName("CARD_EDITOR")
                .addPermissions(permission("MEMBERS_EDIT", "UPDATE")).build());
        var secretary = admin().grantMembership(GrantMembershipRequest.newBuilder().setIdempotencyKey("secretary").setUserId(RECRUITER)
                .setLegalEntityId(COMPANY).setPolicy(MembershipPolicy.newBuilder().addRoles("VIEWER").addRoles("CARD_EDITOR")).build());
        var edited = members().editMember(EditMemberRequest.newBuilder().setIdempotencyKey("director-card").setActor(actor(secretary))
                .setProfileId(owner.getProfileId()).setExpectedRevision(owner.getRevision()).setPositionDisplayName("Директорка").build());
        assertThat(edited.getPositionDisplayName()).isEqualTo("Директорка");
        assertThat(edited.getRolesList()).containsExactly("OWNER");
        refused(() -> members().editMember(EditMemberRequest.newBuilder().setIdempotencyKey("own-card").setActor(actor(secretary))
                .setProfileId(secretary.getProfileId()).setExpectedRevision(secretary.getRevision()).setPositionDisplayName("Директорка").build()),
                "SELF_MANAGEMENT_DENIED");
        refused(() -> status("secretary-blocks", secretary, edited, MemberStatusChange.MEMBER_STATUS_CHANGE_BLOCK), "MEMBER_MANAGEMENT_DENIED");
    }

    @Test void permissionManagersGrantAndDenyOnlyWithinTheirOwnRights() {
        var owner = admin().grantMembership(grant("owner", BOSS, COMPANY, "OWNER"));
        var clerk = add("clerk", owner, EMPLOYEE, "VIEWER");
        var payWithA = rule("PAYMENTS_CREATE", "CREATE", PermissionEffect.PERMISSION_EFFECT_ALLOW, "ACCOUNT", "account-a");
        var granted = permissions("owner-allows", owner, clerk, payWithA);
        assertThat(granted.getOverridesList()).containsExactly(payWithA);
        assertThat(allowedOn(granted, "PAYMENTS_CREATE", "CREATE", "account-a")).isTrue();
        assertThat(allowedOn(granted, "PAYMENTS_CREATE", "CREATE", "account-b")).isFalse();

        admin().registerRole(RegisterRoleRequest.newBuilder().setIdempotencyKey("rights-role").setLegalEntityId(COMPANY).setName("RIGHTS")
                .addPermissions(permission("MEMBERS_PERMISSIONS", "MANAGE")).build());
        var rights = admin().grantMembership(GrantMembershipRequest.newBuilder().setIdempotencyKey("rights").setUserId(RECRUITER)
                .setLegalEntityId(COMPANY).setPolicy(MembershipPolicy.newBuilder().addRoles("VIEWER").addRoles("RIGHTS")).build());
        var other = add("other", owner, NEWCOMER, "VIEWER");
        refused(() -> permissions("beyond-own", rights, other, payWithA), "DELEGATION_LIMIT_EXCEEDED");
        var hideB = rule("ACCOUNTS_READ", "READ", PermissionEffect.PERMISSION_EFFECT_DENY, "ACCOUNT", "account-b");
        var hidden = permissions("deny-viewer", rights, other, hideB);
        assertThat(allowedOn(hidden, "ACCOUNTS_READ", "READ", "account-b")).isFalse();
        assertThat(allowedOn(hidden, "ACCOUNTS_READ", "READ", "account-c")).isTrue();
        refused(() -> permissions("deny-owner", rights, member(owner), hideB), "DELEGATION_LIMIT_EXCEEDED");
        refused(() -> permissions("deny-clerk", rights, granted, hideB), "DELEGATION_LIMIT_EXCEEDED");
        var ownerRemoves = permissions("owner-clears", owner, granted);
        assertThat(ownerRemoves.getOverridesList()).isEmpty();
        assertThat(allowedOn(ownerRemoves, "PAYMENTS_CREATE", "CREATE", "account-a")).isFalse();
    }

    private CompanyMember permissions(String key, AccessMembership actor, CompanyMember target, PermissionRule... overrides) {
        return members().replaceMemberPermissions(ReplaceMemberPermissionsRequest.newBuilder().setIdempotencyKey(key).setActor(actor(actor))
                .setProfileId(target.getProfileId()).setExpectedRevision(target.getRevision()).addAllOverrides(List.of(overrides)).build());
    }

    private boolean allowedOn(CompanyMember member, String feature, String action, String account) {
        return resource().checkProfilePermission(CheckProfilePermissionRequest.newBuilder().setUserId(member.getUserId())
                .setProfileId(member.getProfileId()).setLegalEntityId(member.getLegalEntityId()).setFeatureCode(feature)
                .setAction(action).setResourceType("ACCOUNT").setResourceId(account).build()).getAllowed();
    }

    private static PermissionRule rule(String feature, String action, PermissionEffect effect, String type, String id) {
        return PermissionRule.newBuilder().setFeatureCode(feature).setAction(action).setEffect(effect).setResourceType(type).setResourceId(id).build();
    }

    static final String OTHER_COMPANY_USER = "01900000-0000-7000-8000-000000000005";

    private CompanyMember add(String key, AccessMembership actor, String user, String role) {
        return members().addMember(AddMemberRequest.newBuilder().setIdempotencyKey(key).setActor(actor(actor)).setUserId(user)
                .addRoles(role).build());
    }

    private CompanyMember status(String key, AccessMembership actor, CompanyMember target, MemberStatusChange change) {
        return members().changeMemberStatus(ChangeMemberStatusRequest.newBuilder().setIdempotencyKey(key).setActor(actor(actor))
                .setProfileId(target.getProfileId()).setExpectedRevision(target.getRevision()).setChange(change).build());
    }

    private CompanyMember vacation(String key, AccessMembership actor, CompanyMember target, Instant from, Instant until) {
        return members().setMemberVacation(SetMemberVacationRequest.newBuilder().setIdempotencyKey(key).setActor(actor(actor))
                .setProfileId(target.getProfileId()).setExpectedRevision(target.getRevision())
                .setVacation(MemberVacation.newBuilder().setFrom(timestamp(from)).setUntil(timestamp(until))).build());
    }

    private boolean allowed(CompanyMember member, String feature) {
        return resource().checkProfilePermission(CheckProfilePermissionRequest.newBuilder().setUserId(member.getUserId())
                .setProfileId(member.getProfileId()).setLegalEntityId(member.getLegalEntityId()).setFeatureCode(feature)
                .setAction("READ").build()).getAllowed();
    }

    private CompanyMember member(AccessMembership membership) {
        var current = admin().getMembership(GetMembershipRequest.newBuilder().setProfileId(membership.getProfileId()).build());
        return CompanyMember.newBuilder().setProfileId(current.getProfileId()).setUserId(current.getUserId())
                .setLegalEntityId(current.getLegalEntityId()).setRevision(current.getRevision()).build();
    }

    private static ListEffectivePermissionsRequest effective(CompanyMember member) {
        return ListEffectivePermissionsRequest.newBuilder().setUserId(member.getUserId()).setProfileId(member.getProfileId())
                .setLegalEntityId(member.getLegalEntityId()).build();
    }

    private static boolean granted(ListEffectivePermissionsResponse table, String feature) {
        return table.getPermissionsList().stream().filter(p -> p.getFeatureCode().equals(feature)).findFirst().orElseThrow().getGranted();
    }

    private static MemberActor actor(AccessMembership membership) {
        return MemberActor.newBuilder().setUserId(membership.getUserId()).setProfileId(membership.getProfileId())
                .setLegalEntityId(membership.getLegalEntityId()).build();
    }

    static GrantMembershipRequest grant(String key, String user, String company, String role) {
        return GrantMembershipRequest.newBuilder().setIdempotencyKey(key).setUserId(user).setLegalEntityId(company).setPolicy(policy(role)).build();
    }

    static MembershipPolicy policy(String role) {
        return MembershipPolicy.newBuilder().addRoles(role).setPositionDisplayName("Керівник").build();
    }

    static RolePermission permission(String feature, String action) {
        return RolePermission.newBuilder().setFeatureCode(feature).setAction(action).build();
    }

    static Timestamp timestamp(Instant value) {
        return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build();
    }

    ManagedChannel channel(TlsTestMaterial.Leaf leaf) throws Exception {
        return NettyChannelBuilder.forAddress("localhost", server.getPort()).sslContext(GrpcSslContexts.forClient()
                .trustManager(tls.caCertificate.toFile()).keyManager(leaf.certificate().toFile(), leaf.key().toFile()).build()).build();
    }

    AccessAdministrationServiceGrpc.AccessAdministrationServiceBlockingStub admin() {
        return AccessAdministrationServiceGrpc.newBlockingStub(adminChannel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }

    CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceBlockingStub resource() {
        return CorporateProfileAccessServiceGrpc.newBlockingStub(resourceChannel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }

    CompanyMemberServiceGrpc.CompanyMemberServiceBlockingStub members() {
        return CompanyMemberServiceGrpc.newBlockingStub(memberChannel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }

    static void close(ManagedChannel channel) throws Exception {
        if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    static void refused(Runnable action, String reason) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(StatusRuntimeException.class, ex -> {
            var details = io.grpc.protobuf.StatusProto.fromThrowable(ex);
            assertThat(details).isNotNull();
            assertThat(details.getDetailsList()).anySatisfy(detail -> {
                try { assertThat(detail.unpack(com.google.rpc.ErrorInfo.class).getReason()).isEqualTo(reason); }
                catch (com.google.protobuf.InvalidProtocolBufferException invalid) { throw new AssertionError(invalid); }
            });
        });
    }

    static void failure(Runnable action, Status.Code code) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(StatusRuntimeException.class,
                ex -> assertThat(ex.getStatus().getCode()).isEqualTo(code));
    }
}
