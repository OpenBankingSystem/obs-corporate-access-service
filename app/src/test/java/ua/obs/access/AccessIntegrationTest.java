package ua.obs.access;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.google.protobuf.Timestamp;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import ua.obs.access.persistence.AuditEntity;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.grpc.server.lifecycle.GrpcServerLifecycle;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.testcontainers.postgresql.PostgreSQLContainer;
import ua.obs.access.api.v1.*;
import ua.obs.access.domain.AccessRegistry;
import ua.obs.access.domain.RoleRegistry;
import ua.obs.access.persistence.AuditRepository;
import ua.obs.access.persistence.IdempotencyRepository;
import ua.obs.access.persistence.MembershipRepository;

/** Exercises persisted access decisions over the same authenticated transport as production. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
class AccessIntegrationTest {
    static final String USER = "01900000-0000-7000-8000-000000000001";
    static final String OTHER_USER = "01900000-0000-7000-8000-000000000002";
    static final String COMPANY = "01900000-0000-7000-8000-000000000011";
    static final String SECOND_COMPANY = "01900000-0000-7000-8000-000000000012";
    static final String ADMIN = "spiffe://obs.test/customer-provisioning";
    static final String AUTH = "spiffe://obs.test/auth";
    static final String RESOURCE = "spiffe://obs.test/payment-service";
    static final String CURSOR_KEY = Base64.getEncoder().encodeToString(new byte[32]);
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
        p.add("access.workloads.auth-callers", () -> AUTH);
        p.add("access.workloads.resource-callers", () -> RESOURCE);
        p.add("access.workloads.profile-readers", () -> "spiffe://obs.test/account");
        p.add("access.cursor-key", () -> CURSOR_KEY);
    }

    @Autowired GrpcServerLifecycle server;
    @Autowired JdbcTemplate jdbc;
    @Autowired ua.obs.access.audit.AuditTrail auditTrail;
    @Autowired AccessRegistry registry;
    @Autowired RoleRegistry roles;
    @Autowired MembershipRepository memberships;
    @Autowired IdempotencyRepository idempotency;
    @Autowired AuditRepository audit;
    @Autowired EntityManager entityManager;
    @Autowired PlatformTransactionManager transactionManager;
    @Autowired Clock clock;
    @MockitoBean SubjectDirectory directory;
    private ManagedChannel adminChannel;
    private ManagedChannel authChannel;
    private ManagedChannel resourceChannel;

    @BeforeEach void reset() throws Exception {
        jdbc.execute("TRUNCATE corporate_access.memberships, corporate_access.idempotency_records, corporate_access.audit_events, "
                + "corporate_access.role_permissions, corporate_access.role_definitions, corporate_access.role_catalogs, "
                + "corporate_access.role_idempotency_records, corporate_access.role_audit_events, corporate_access.audit_outbox");
        org.mockito.Mockito.reset(directory);
        when(directory.company(any(UUID.class))).thenAnswer(invocation -> new SubjectDirectory.Company(
                invocation.getArgument(0), true, "Компанія " + invocation.getArgument(0), 1));
        adminChannel = channel(tls.authorized);
        authChannel = channel(tls.auth);
        resourceChannel = channel(tls.resource);
    }

    @AfterEach void closeChannels() throws Exception {
        close(adminChannel); close(authChannel); close(resourceChannel);
    }

    @AfterAll static void cleanup() throws Exception {
        postgres.stop();
        try (var files = java.nio.file.Files.walk(tls.directory)) {
            for (var path : files.sorted(java.util.Comparator.reverseOrder()).toList()) java.nio.file.Files.deleteIfExists(path);
        }
    }

    @Test void administrationListsAllMembershipStatesWithQueryBoundPagination() {
        var first = admin().grantMembership(grant("admin-one", USER, COMPANY, "VIEWER"));
        var second = admin().grantMembership(grant("admin-two", USER, SECOND_COMPANY, "OPERATOR"));
        admin().replaceMembership(replace("block-one", first, MembershipStatus.MEMBERSHIP_STATUS_BLOCKED, first.getPolicy()));
        admin().replaceMembership(replace("revoke-two", second, MembershipStatus.MEMBERSHIP_STATUS_REVOKED, second.getPolicy()));
        admin().grantMembership(grant("other-user", OTHER_USER, COMPANY, "OWNER"));
        var query = ListMembershipsRequest.newBuilder().setUserId(USER).setPageSize(1).build();
        var pageOne = admin().listMemberships(query);
        assertThat(pageOne.getMembershipsCount()).isEqualTo(1);
        assertThat(pageOne.getNextPageToken()).isNotEmpty();
        var pageTwo = admin().listMemberships(query.toBuilder().setPageToken(pageOne.getNextPageToken()).build());
        assertThat(pageTwo.getMembershipsCount()).isEqualTo(1);
        assertThat(pageTwo.getNextPageToken()).isEmpty();
        assertThat(List.of(pageOne.getMemberships(0).getStatus(), pageTwo.getMemberships(0).getStatus()))
                .containsExactlyInAnyOrder(MembershipStatus.MEMBERSHIP_STATUS_BLOCKED, MembershipStatus.MEMBERSHIP_STATUS_REVOKED);
        assertThat(admin().listMemberships(ListMembershipsRequest.newBuilder().setLegalEntityId(COMPANY).build()).getMembershipsCount()).isEqualTo(2);
        assertThat(admin().listMemberships(query.toBuilder().setLegalEntityId(COMPANY).build()).getMembershipsCount()).isEqualTo(1);
        failure(() -> admin().listMemberships(query.toBuilder().setUserId(OTHER_USER).setPageToken(pageOne.getNextPageToken()).build()), Status.Code.INVALID_ARGUMENT);
        failure(() -> admin().listMemberships(query.toBuilder().setLegalEntityId(COMPANY).setPageToken(pageOne.getNextPageToken()).build()), Status.Code.INVALID_ARGUMENT);
        failure(() -> admin().listMemberships(query.toBuilder().setPageSize(101).build()), Status.Code.INVALID_ARGUMENT);
        failure(() -> admin().listMemberships(ListMembershipsRequest.getDefaultInstance()), Status.Code.INVALID_ARGUMENT);
        failure(() -> administration(authChannel).listMemberships(query), Status.Code.PERMISSION_DENIED);
        failure(() -> administration(resourceChannel).listMemberships(query), Status.Code.PERMISSION_DENIED);
    }

    @Test void listsOnlyOwnAccessibleCompaniesAndBindsPaginationToUser() {
        var first = admin().grantMembership(grant("company-one", USER, COMPANY, "VIEWER"));
        var second = admin().grantMembership(grant("company-two", USER, SECOND_COMPANY, "OPERATOR"));
        admin().grantMembership(grant("foreign-user", OTHER_USER, COMPANY, "OWNER"));
        var request = ListAccessibleProfilesRequest.newBuilder().setUserId(USER).setPageSize(1).build();
        var pageOne = auth().listAccessibleProfiles(request);
        assertThat(pageOne.getProfilesCount()).isEqualTo(1);
        assertThat(pageOne.getNextPageToken()).isNotBlank();
        var pageTwo = auth().listAccessibleProfiles(request.toBuilder().setPageToken(pageOne.getNextPageToken()).build());
        assertThat(pageTwo.getNextPageToken()).isEmpty();
        assertThat(List.of(pageOne.getProfiles(0).getProfileId(), pageTwo.getProfiles(0).getProfileId()))
                .containsExactlyInAnyOrder(first.getProfileId(), second.getProfileId());
        assertThat(pageOne.getProfiles(0).getLegalEntityDisplayName()).isNotBlank();
        failure(() -> auth().listAccessibleProfiles(request.toBuilder().setUserId(OTHER_USER)
                .setPageToken(pageOne.getNextPageToken()).build()), Status.Code.INVALID_ARGUMENT);
        failure(() -> auth().listAccessibleProfiles(request.toBuilder().setPageToken("forged").build()), Status.Code.INVALID_ARGUMENT);
        failure(() -> auth().listAccessibleProfiles(request.toBuilder().setPageSize(101).build()), Status.Code.INVALID_ARGUMENT);
        verify(directory, atLeastOnce()).requireUser(UUID.fromString(USER));
    }

    @Test void resolvesOnlyCurrentOwnedMembershipWithoutLeakingForeignIdentifiers() {
        var membership = admin().grantMembership(grant("resolve", USER, COMPANY, "VIEWER"));
        var request = resolve(USER, membership.getProfileId());
        var allowed = auth().resolveProfileAccess(request);
        assertThat(allowed.getAllowed()).isTrue();
        assertThat(allowed.getUserId()).isEqualTo(USER);
        assertThat(allowed.getProfileId()).isEqualTo(membership.getProfileId());
        assertThat(allowed.getLegalEntityId()).isEqualTo(COMPANY);
        assertThat(allowed.getPolicyRevision()).isNotBlank();
        assertThat(allowed.hasEvaluatedAt()).isTrue();
        denied(auth().resolveProfileAccess(resolve(OTHER_USER, membership.getProfileId())));
        denied(auth().resolveProfileAccess(resolve(USER, "01900000-0000-7000-8000-000000000099")));
        admin().replaceMembership(replace("block", membership, MembershipStatus.MEMBERSHIP_STATUS_BLOCKED, membership.getPolicy()));
        denied(auth().resolveProfileAccess(request));
        assertThat(auth().listAccessibleProfiles(ListAccessibleProfilesRequest.newBuilder().setUserId(USER).build())
                .getProfilesList()).isEmpty();
    }

    @Test void enforcesValidityWindowsForCompanySelectionAndBusinessOperations() {
        Instant now = Instant.now();
        var future = admin().grantMembership(grant("future", USER, COMPANY, "OWNER").toBuilder()
                .setPolicy(policy("OWNER").toBuilder().setValidFrom(timestamp(now.plusSeconds(3600)))).build());
        denied(auth().resolveProfileAccess(resolve(USER, future.getProfileId())));
        assertThat(resource().checkProfilePermission(check(future, "PAYMENTS_CREATE", "CREATE")).getAllowed()).isFalse();
        var expired = admin().grantMembership(grant("expired", USER, SECOND_COMPANY, "OWNER").toBuilder()
                .setPolicy(policy("OWNER").toBuilder().setValidFrom(timestamp(now.minusSeconds(7200)))
                        .setValidUntil(timestamp(now.minusSeconds(3600)))).build());
        denied(auth().resolveProfileAccess(resolve(USER, expired.getProfileId())));
        assertThat(auth().listAccessibleProfiles(ListAccessibleProfilesRequest.newBuilder().setUserId(USER).build())
                .getProfilesList()).isEmpty();
    }

    @Test void appliesResourceScopeDenyPrecedenceAndTokenIdentityChecks() {
        var scoped = rule("PAYMENTS_CREATE", "CREATE", PermissionEffect.PERMISSION_EFFECT_ALLOW).toBuilder()
                .setResourceType("ACCOUNT").setResourceId("account-1").build();
        var deny = rule("PAYMENTS_READ", "READ", PermissionEffect.PERMISSION_EFFECT_DENY).toBuilder()
                .setResourceType("ACCOUNT").setResourceId("account-1").build();
        var membership = admin().grantMembership(grant("permissions", USER, COMPANY, "VIEWER").toBuilder()
                .setPolicy(policy("VIEWER").toBuilder().addOverrides(scoped).addOverrides(deny)).build());
        var create = check(membership, "PAYMENTS_CREATE", "CREATE");
        assertThat(resource().checkProfilePermission(create).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(create.toBuilder().setResourceType("ACCOUNT").setResourceId("account-1").build())
                .getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(create.toBuilder().setResourceType("ACCOUNT").setResourceId("account-2").build())
                .getAllowed()).isFalse();
        var read = check(membership, "PAYMENTS_READ", "READ");
        assertThat(resource().checkProfilePermission(read).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(read.toBuilder().setResourceType("ACCOUNT").setResourceId("account-1").build())
                .getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(read.toBuilder().setUserId(OTHER_USER).build()).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(read.toBuilder().setLegalEntityId(SECOND_COMPANY).build()).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(read.toBuilder().setFeatureCode("UNKNOWN_FEATURE").build()).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(read.toBuilder().setAction("DELETE").build()).getAllowed()).isFalse();
        failure(() -> resource().checkProfilePermission(read.toBuilder().setResourceType("ACCOUNT").build()), Status.Code.INVALID_ARGUMENT);
    }

    @Test void committedRoleAndCompanyChangesInvalidatePreviouslyAllowedDecisions() {
        var membership = admin().grantMembership(grant("cached", USER, COMPANY, "OWNER"));
        var request = check(membership, "PAYMENTS_CREATE", "CREATE");
        var initial = resource().checkProfilePermission(request);
        assertThat(initial.getAllowed()).isTrue();
        var restricted = admin().replaceMembership(replace("restrict", membership,
                MembershipStatus.MEMBERSHIP_STATUS_ACTIVE, policy("VIEWER")));
        assertThat(restricted.getRevision()).isEqualTo(membership.getRevision() + 1);
        var after = resource().checkProfilePermission(request);
        assertThat(after.getAllowed()).isFalse();
        assertThat(after.getPolicyRevision()).isNotEqualTo(initial.getPolicyRevision());
        var read = check(membership, "PAYMENTS_READ", "READ");
        assertThat(resource().checkProfilePermission(read).getAllowed()).isTrue();
        when(directory.company(UUID.fromString(COMPANY))).thenReturn(new SubjectDirectory.Company(UUID.fromString(COMPANY), false, "Компанія", 2));
        assertThat(resource().checkProfilePermission(read).getAllowed()).isFalse();
        denied(auth().resolveProfileAccess(resolve(USER, membership.getProfileId())));
        assertThat(auth().listAccessibleProfiles(ListAccessibleProfilesRequest.newBuilder().setUserId(USER).build())
                .getProfilesList()).isEmpty();
        when(directory.company(UUID.fromString(COMPANY))).thenThrow(Status.UNAVAILABLE.withDescription("Directory unavailable").asRuntimeException());
        failure(() -> resource().checkProfilePermission(read), Status.Code.UNAVAILABLE);
    }

    @Test void viewerCanManageGrantedSignatureGroupsOnlyForItsCompany() {
        var groups = rule("SIGNATURE_GROUPS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW);
        var members = rule("SIGNATURE_GROUP_MEMBERS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW);
        var delegatedPolicy = policy("VIEWER").toBuilder().addOverrides(groups).addOverrides(members).build();
        var membership = admin().grantMembership(grant("viewer-signature-management", USER, COMPANY, "VIEWER").toBuilder()
                .setPolicy(delegatedPolicy).build());
        var otherCompany = admin().grantMembership(grant("viewer-other-company", USER, SECOND_COMPANY, "VIEWER"));

        assertThat(membership.getPolicy().getRolesList()).containsExactly("VIEWER");
        assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_MATRIX_READ", "READ")).getAllowed()).isTrue();
        for (String feature : List.of("SIGNATURE_GROUPS_MANAGE", "SIGNATURE_GROUP_MEMBERS_MANAGE")) {
            var request = check(membership, feature, "MANAGE");
            assertThat(resource().checkProfilePermission(request).getAllowed()).isTrue();
            assertThat(resource().checkProfilePermission(request.toBuilder().setLegalEntityId(SECOND_COMPANY).build()).getAllowed()).isFalse();
            assertThat(resource().checkProfilePermission(check(otherCompany, feature, "MANAGE")).getAllowed()).isFalse();
        }
        for (String feature : List.of("SIGNATURE_ORDER_MANAGE", "SIGNATURE_APPROVAL_RULES_MANAGE", "SIGNATURE_OTP_MANAGE", "ACCESS_MANAGE")) {
            assertThat(resource().checkProfilePermission(check(membership, feature, "MANAGE")).getAllowed()).isFalse();
        }
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_APPROVE", "APPROVE")).getAllowed()).isFalse();
    }

    @Test void signaturePermissionOverridesDoNotRequireAnyRoleTemplate() {
        var exactPolicy = MembershipPolicy.newBuilder();
        for (String feature : signatureManagementFeatures()) {
            exactPolicy.addOverrides(rule(feature, "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW));
        }
        exactPolicy.addOverrides(rule("SIGNATURE_MATRIX_READ", "READ", PermissionEffect.PERMISSION_EFFECT_ALLOW));
        var membership = admin().grantMembership(grant("exact-signature-permissions", USER, COMPANY, "VIEWER").toBuilder()
                .setPolicy(exactPolicy).build());
        assertThat(membership.getPolicy().getRolesList()).isEmpty();
        for (String feature : signatureManagementFeatures()) {
            assertThat(resource().checkProfilePermission(check(membership, feature, "MANAGE")).getAllowed()).isTrue();
        }
        assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_MATRIX_READ", "READ")).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(membership, "ACCESS_MANAGE", "MANAGE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_APPROVE", "APPROVE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_GROUPS_MANAGE", "READ")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "UNKNOWN_FEATURE", "MANAGE")).getAllowed()).isFalse();
    }

    @Test void explicitSignatureDenyOverridesOwnerAndViewerAllowRegardlessOfRuleOrder() {
        var ownerPolicy = policy("OWNER").toBuilder()
                .addOverrides(rule("SIGNATURE_OTP_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_DENY)).build();
        var owner = admin().grantMembership(grant("owner-signature-deny", USER, COMPANY, "OWNER").toBuilder().setPolicy(ownerPolicy).build());
        assertThat(resource().checkProfilePermission(check(owner, "SIGNATURE_GROUPS_MANAGE", "MANAGE")).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(owner, "SIGNATURE_OTP_MANAGE", "MANAGE")).getAllowed()).isFalse();

        var viewerPolicy = policy("VIEWER").toBuilder()
                .addOverrides(rule("SIGNATURE_GROUPS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW))
                .addOverrides(rule("SIGNATURE_GROUPS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_DENY))
                .addOverrides(rule("SIGNATURE_GROUP_MEMBERS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_DENY))
                .addOverrides(rule("SIGNATURE_GROUP_MEMBERS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW)).build();
        var viewer = admin().grantMembership(grant("viewer-signature-deny", OTHER_USER, COMPANY, "VIEWER").toBuilder()
                .setPolicy(viewerPolicy).build());
        assertThat(resource().checkProfilePermission(check(viewer, "SIGNATURE_GROUPS_MANAGE", "MANAGE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(viewer, "SIGNATURE_GROUP_MEMBERS_MANAGE", "MANAGE")).getAllowed()).isFalse();
    }

    @Test void blockingAndRevokingMembershipRemovePreviouslyGrantedSignaturePermissions() {
        var delegatedPolicy = policy("VIEWER").toBuilder()
                .addOverrides(rule("SIGNATURE_GROUPS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW)).build();
        var membership = admin().grantMembership(grant("signature-state", USER, COMPANY, "VIEWER").toBuilder()
                .setPolicy(delegatedPolicy).build());
        var request = check(membership, "SIGNATURE_GROUPS_MANAGE", "MANAGE");
        assertThat(resource().checkProfilePermission(request).getAllowed()).isTrue();
        var blocked = admin().replaceMembership(replace("signature-block", membership, MembershipStatus.MEMBERSHIP_STATUS_BLOCKED, delegatedPolicy));
        assertThat(resource().checkProfilePermission(request).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(blocked, "SIGNATURE_MATRIX_READ", "READ")).getAllowed()).isFalse();
        admin().replaceMembership(replace("signature-revoke", blocked, MembershipStatus.MEMBERSHIP_STATUS_REVOKED, delegatedPolicy));
        assertThat(resource().checkProfilePermission(request).getAllowed()).isFalse();
        denied(auth().resolveProfileAccess(resolve(USER, membership.getProfileId())));
    }

    @Test void replacesViewerSignaturePermissionsWithoutGrantingBroaderAdministration() {
        var viewer = admin().grantMembership(grant("signature-replacement", USER, COMPANY, "VIEWER"));
        var manageGroups = check(viewer, "SIGNATURE_GROUPS_MANAGE", "MANAGE");
        assertThat(resource().checkProfilePermission(manageGroups).getAllowed()).isFalse();
        var delegatedPolicy = viewer.getPolicy().toBuilder()
                .addOverrides(rule("SIGNATURE_GROUPS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW)).build();
        var granted = admin().replaceMembership(replace("grant-viewer-groups", viewer, MembershipStatus.MEMBERSHIP_STATUS_ACTIVE, delegatedPolicy));
        assertThat(granted.getPolicy().getRolesList()).containsExactly("VIEWER");
        assertThat(resource().checkProfilePermission(manageGroups).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(granted, "ACCESS_MANAGE", "MANAGE")).getAllowed()).isFalse();
        admin().replaceMembership(replace("remove-viewer-groups", granted, MembershipStatus.MEMBERSHIP_STATUS_ACTIVE, viewer.getPolicy()));
        assertThat(resource().checkProfilePermission(manageGroups).getAllowed()).isFalse();
    }

    @Test void roleTemplatesProvideMatrixReadButOnlyOwnerDefaultsToSignatureManagement() {
        int userNumber = 100;
        for (String role : List.of("VIEWER", "OPERATOR", "APPROVER", "OWNER")) {
            String user = "01900000-0000-7000-8000-" + String.format("%012d", userNumber++);
            var membership = admin().grantMembership(grant("signature-role-" + role, user, COMPANY, role));
            assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_MATRIX_READ", "READ")).getAllowed()).isTrue();
            boolean sends = role.equals("OPERATOR") || role.equals("OWNER");
            assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_SEND", "SEND")).getAllowed()).isEqualTo(sends);
            assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_CANCEL", "CANCEL")).getAllowed()).isEqualTo(sends);
            for (String feature : signatureManagementFeatures()) {
                assertThat(resource().checkProfilePermission(check(membership, feature, "MANAGE")).getAllowed()).isEqualTo(role.equals("OWNER"));
            }
        }
        failure(() -> admin().grantMembership(grant("invalid-signature-action", USER, COMPANY, "VIEWER").toBuilder()
                .setPolicy(policy("VIEWER").toBuilder().addOverrides(rule("SIGNATURE_GROUPS_MANAGE", "READ", PermissionEffect.PERMISSION_EFFECT_ALLOW))).build()),
                Status.Code.INVALID_ARGUMENT);
    }

    @Test void createsCompanyRolesAndCombinesTheirGrantsWithIndividualOverrides() {
        var editor = admin().registerRole(role("register-editor", COMPANY, "COMPANY_EDITOR", "SIGNATURE_GROUPS_MANAGE", "SIGNATURE_ORDER_MANAGE"));
        assertThat(editor.getRevision()).isEqualTo(1);
        var policy = MembershipPolicy.newBuilder().addRoles(editor.getName())
                .addOverrides(rule("SIGNATURE_GROUP_MEMBERS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW))
                .addOverrides(rule("SIGNATURE_GROUPS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_ALLOW))
                .addOverrides(rule("SIGNATURE_GROUPS_MANAGE", "MANAGE", PermissionEffect.PERMISSION_EFFECT_DENY)).build();
        var membership = admin().grantMembership(grant("assign-custom-role", USER, COMPANY, "VIEWER").toBuilder().setPolicy(policy).build());
        assertThat(membership.getPolicy().getRolesList()).containsExactly("COMPANY_EDITOR");
        assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_GROUPS_MANAGE", "MANAGE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_ORDER_MANAGE", "MANAGE")).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_GROUP_MEMBERS_MANAGE", "MANAGE")).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(membership, "SIGNATURE_OTP_MANAGE", "MANAGE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "ACCESS_MANAGE", "MANAGE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_APPROVE", "APPROVE")).getAllowed()).isFalse();
    }

    @Test void editingViewerDefinitionImmediatelyChangesAllAssignedUsersAndReplicaRevisions() {
        var first = admin().grantMembership(grant("configured-viewer-one", USER, COMPANY, "VIEWER"));
        var second = admin().grantMembership(grant("configured-viewer-two", OTHER_USER, COMPANY, "VIEWER"));
        var replica = new AccessRegistry(memberships, idempotency, audit, entityManager, transactionManager,
                directory, clock, new UuidV7Generator(clock), roles, CURSOR_KEY);
        replica.setAuditTrail(auditTrail);
        var read = check(first, "PAYMENTS_READ", "READ");
        var before = resource().checkProfilePermission(read);
        assertThat(before.getAllowed()).isTrue();
        assertThat(replica.check(read).getAllowed()).isTrue();
        AccessRole viewer = admin().getRole(GetRoleRequest.newBuilder().setLegalEntityId(COMPANY).setName("VIEWER").build());
        var updated = admin().replaceRole(ReplaceRoleRequest.newBuilder().setIdempotencyKey("viewer-is-configurable")
                .setLegalEntityId(COMPANY).setName("VIEWER").setExpectedRevision(viewer.getRevision())
                .addPermissions(permission("SIGNATURE_OTP_MANAGE", "MANAGE")).build());
        assertThat(updated.getPermissionsList()).containsExactly(permission("SIGNATURE_OTP_MANAGE", "MANAGE"));
        for (AccessMembership membership : List.of(first, second)) {
            assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_READ", "READ")).getAllowed()).isFalse();
            var after = resource().checkProfilePermission(check(membership, "SIGNATURE_OTP_MANAGE", "MANAGE"));
            assertThat(after.getAllowed()).isTrue();
            assertThat(after.getPolicyRevision()).isNotEqualTo(before.getPolicyRevision());
            assertThat(after.getPolicyRevision()).startsWith("m:1:r:").hasSize(70);
            assertThat(auth().resolveProfileAccess(resolve(membership.getUserId(), membership.getProfileId())).getPolicyRevision())
                    .isEqualTo(after.getPolicyRevision());
            assertThat(admin().getMembership(GetMembershipRequest.newBuilder().setProfileId(membership.getProfileId()).build()).getRevision())
                    .isEqualTo(membership.getRevision());
        }
        assertThat(replica.check(read).getAllowed()).isFalse();
        assertThat(replica.check(check(first, "SIGNATURE_OTP_MANAGE", "MANAGE")).getAllowed()).isTrue();
        // A later membership grant must not restore the original VIEWER template.
        admin().grantMembership(grant("configured-viewer-three", "01900000-0000-7000-8000-000000000003", COMPANY, "VIEWER"));
        assertThat(admin().getRole(GetRoleRequest.newBuilder().setLegalEntityId(COMPANY).setName("VIEWER").build())).isEqualTo(updated);
    }

    @Test void identicallyNamedCustomRolesAreIsolatedByCompany() {
        admin().registerRole(role("company-a-role", COMPANY, "LOCAL_EDITOR", "SIGNATURE_GROUPS_MANAGE"));
        admin().registerRole(role("company-b-role", SECOND_COMPANY, "LOCAL_EDITOR", "SIGNATURE_OTP_MANAGE"));
        var first = admin().grantMembership(grant("company-a-member", USER, COMPANY, "LOCAL_EDITOR"));
        var second = admin().grantMembership(grant("company-b-member", USER, SECOND_COMPANY, "LOCAL_EDITOR"));
        assertThat(resource().checkProfilePermission(check(first, "SIGNATURE_GROUPS_MANAGE", "MANAGE")).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(first, "SIGNATURE_OTP_MANAGE", "MANAGE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(second, "SIGNATURE_OTP_MANAGE", "MANAGE")).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(second, "SIGNATURE_GROUPS_MANAGE", "MANAGE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(first, "SIGNATURE_GROUPS_MANAGE", "MANAGE").toBuilder()
                .setLegalEntityId(SECOND_COMPANY).build()).getAllowed()).isFalse();
        admin().registerRole(role("only-in-company-b", SECOND_COMPANY, "B_ONLY", "SIGNATURE_GROUPS_MANAGE"));
        failure(() -> admin().grantMembership(grant("foreign-role", OTHER_USER, COMPANY, "B_ONLY")), Status.Code.INVALID_ARGUMENT);
    }

    @Test void cardPermissionsHaveExplicitActionsAndRespectScopedDenialAndRevocation() {
        RegisterRoleRequest.Builder role = RegisterRoleRequest.newBuilder().setIdempotencyKey("card-role")
                .setLegalEntityId(COMPANY).setName("CARD_OPERATIONS");
        for (String action : List.of("READ", "ISSUE", "MANAGE", "TOKENIZE")) {
            role.addPermissions(permission("CARDS", action));
        }
        admin().registerRole(role.build());
        PermissionRule deniedCard = rule("CARDS", "MANAGE", PermissionEffect.PERMISSION_EFFECT_DENY)
                .toBuilder().setResourceType("CARD").setResourceId("card-one").build();
        MembershipPolicy policy = policy("CARD_OPERATIONS").toBuilder().addOverrides(deniedCard).build();
        AccessMembership membership = admin().grantMembership(grant("card-member", USER, COMPANY, "CARD_OPERATIONS")
                .toBuilder().setPolicy(policy).build());
        for (String action : List.of("READ", "ISSUE", "MANAGE", "TOKENIZE")) {
            assertThat(resource().checkProfilePermission(check(membership, "CARDS", action)
                    .toBuilder().setResourceType("CARDS").setResourceId(COMPANY).build()).getAllowed()).isTrue();
        }
        assertThat(resource().checkProfilePermission(check(membership, "CARDS", "MANAGE")
                .toBuilder().setResourceType("CARD").setResourceId("card-one").build()).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "CARDS", "MANAGE")
                .toBuilder().setResourceType("CARD").setResourceId("card-two").build()).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(membership, "CARDS", "CREATE")).getAllowed()).isFalse();
        admin().replaceMembership(replace("card-member-revoked", membership,
                MembershipStatus.MEMBERSHIP_STATUS_REVOKED, policy));
        assertThat(resource().checkProfilePermission(check(membership, "CARDS", "READ")).getAllowed()).isFalse();
    }

    @Test void payrollPermissionsSeparateCalculationAndPaymentCreationAndRespectTenantScope() {
        RegisterRoleRequest.Builder role = RegisterRoleRequest.newBuilder().setIdempotencyKey("payroll-role")
                .setLegalEntityId(COMPANY).setName("PAYROLL_OPERATIONS");
        for (String action : List.of("READ", "MANAGE", "CALCULATE", "CREATE_PAYMENTS")) {
            role.addPermissions(permission("PAYROLL", action));
        }
        admin().registerRole(role.build());
        PermissionRule deniedProject = rule("PAYROLL", "CREATE_PAYMENTS", PermissionEffect.PERMISSION_EFFECT_DENY)
                .toBuilder().setResourceType("PAYROLL_PROJECT").setResourceId("project-one").build();
        MembershipPolicy policy = policy("PAYROLL_OPERATIONS").toBuilder().addOverrides(deniedProject).build();
        AccessMembership membership = admin().grantMembership(grant("payroll-member", USER, COMPANY, "PAYROLL_OPERATIONS")
                .toBuilder().setPolicy(policy).build());
        for (String action : List.of("READ", "MANAGE", "CALCULATE")) {
            assertThat(resource().checkProfilePermission(check(membership, "PAYROLL", action)
                    .toBuilder().setResourceType("PAYROLL_PROJECT").setResourceId("project-one").build()).getAllowed()).isTrue();
        }
        assertThat(resource().checkProfilePermission(check(membership, "PAYROLL", "CREATE_PAYMENTS")
                .toBuilder().setResourceType("PAYROLL_PROJECT").setResourceId("project-one").build()).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "PAYROLL", "CREATE_PAYMENTS")
                .toBuilder().setResourceType("PAYROLL_PROJECT").setResourceId("project-two").build()).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(membership, "PAYROLL", "READ")
                .toBuilder().setLegalEntityId(SECOND_COMPANY).build()).getAllowed()).isFalse();
        admin().replaceMembership(replace("payroll-member-revoked", membership, MembershipStatus.MEMBERSHIP_STATUS_REVOKED, policy));
        assertThat(resource().checkProfilePermission(check(membership, "PAYROLL", "READ")).getAllowed()).isFalse();
    }

    @Test void roleAdministrationDiscoversSupportedPermissionsAndRejectsUntrustedWorkloads() {
        var registered = admin().registerRole(role("admin-custom-role", COMPANY, "UI_EDITOR", "SIGNATURE_GROUPS_MANAGE"));
        var catalog = admin().listPermissionDefinitions(ListPermissionDefinitionsRequest.getDefaultInstance());
        assertThat(catalog.getPermissionsCount()).isEqualTo(46);
        assertThat(catalog.getPermissionsList()).contains(permission("MEMBERS_PERMISSIONS", "MANAGE"),
                permission("MESSAGES_READ", "READ"), permission("MESSAGES_SEND", "SEND"));
        assertThat(catalog.getPermissionsList()).contains(permission("MEMBERS_READ", "READ"), permission("MEMBERS_ADD", "CREATE"),
                permission("MEMBERS_EDIT", "UPDATE"), permission("MEMBERS_UPDATE", "UPDATE"), permission("MEMBERS_BLOCK", "MANAGE"),
                permission("MEMBERS_UNBLOCK", "MANAGE"), permission("MEMBERS_BAN", "MANAGE"), permission("MEMBERS_DISMISS", "MANAGE"),
                permission("MEMBERS_VACATION", "MANAGE"));
        assertThat(catalog.getPermissionsList()).contains(permission("PAYMENTS_SEND", "SEND"), permission("PAYMENTS_CANCEL", "CANCEL"),
                permission("SIGNATURE_MATRIX_READ", "READ"),
                permission("SIGNATURE_GROUPS_MANAGE", "MANAGE"), permission("ACCESS_MANAGE", "MANAGE"),
                permission("CARDS", "READ"), permission("CARDS", "ISSUE"),
                permission("CARDS", "MANAGE"), permission("CARDS", "TOKENIZE"),
                permission("PAYROLL", "READ"), permission("PAYROLL", "MANAGE"),
                permission("PAYROLL", "CALCULATE"), permission("PAYROLL", "CREATE_PAYMENTS"));
        var query = ListRolesRequest.newBuilder().setLegalEntityId(COMPANY).setPageSize(2).build();
        var first = admin().listRoles(query);
        var second = admin().listRoles(query.toBuilder().setPageToken(first.getNextPageToken()).build());
        assertThat(first.getRolesCount()).isEqualTo(2);
        assertThat(first.getNextPageToken()).isNotEmpty();
        assertThat(second.getRolesList()).extracting(AccessRole::getName).doesNotContainAnyElementsOf(
                first.getRolesList().stream().map(AccessRole::getName).toList());
        for (ManagedChannel channel : List.of(resourceChannel, authChannel)) {
            var unauthorized = administration(channel);
            failure(() -> unauthorized.registerRole(role("forbidden-role", COMPANY, "FORBIDDEN", "SIGNATURE_GROUPS_MANAGE")), Status.Code.PERMISSION_DENIED);
            failure(() -> unauthorized.replaceRole(roleReplacement("forbidden-replace", registered, List.of())), Status.Code.PERMISSION_DENIED);
            failure(() -> unauthorized.getRole(GetRoleRequest.newBuilder().setLegalEntityId(COMPANY).setName("UI_EDITOR").build()), Status.Code.PERMISSION_DENIED);
            failure(() -> unauthorized.listRoles(query), Status.Code.PERMISSION_DENIED);
            failure(() -> unauthorized.listPermissionDefinitions(ListPermissionDefinitionsRequest.getDefaultInstance()), Status.Code.PERMISSION_DENIED);
        }
        failure(() -> admin().listRoles(query.toBuilder().setPageSize(101).build()), Status.Code.INVALID_ARGUMENT);
    }

    @Test void missingOrInvalidPersistedRolesFailClosed() {
        admin().registerRole(role("broken-role", COMPANY, "CONFIGURABLE", "SIGNATURE_GROUPS_MANAGE"));
        var membership = admin().grantMembership(grant("broken-role-member", USER, COMPANY, "CONFIGURABLE"));
        var request = check(membership, "SIGNATURE_GROUPS_MANAGE", "MANAGE");
        assertThat(resource().checkProfilePermission(request).getAllowed()).isTrue();
        jdbc.update("INSERT INTO corporate_access.role_permissions VALUES (?,?,?,?)", UUID.fromString(COMPANY), "CONFIGURABLE", "UNKNOWN_FEATURE", "READ");
        failure(() -> resource().checkProfilePermission(request), Status.Code.UNAVAILABLE);
        failure(() -> auth().resolveProfileAccess(resolve(USER, membership.getProfileId())), Status.Code.UNAVAILABLE);
        // A foreign user still receives the same denied decision rather than role configuration details.
        assertThat(resource().checkProfilePermission(request.toBuilder().setUserId(OTHER_USER).build()).getAllowed()).isFalse();
        denied(auth().resolveProfileAccess(resolve(OTHER_USER, membership.getProfileId())));
        jdbc.update("DELETE FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name=?", UUID.fromString(COMPANY), "CONFIGURABLE");
        jdbc.update("DELETE FROM corporate_access.role_definitions WHERE legal_entity_id=? AND role_name=?", UUID.fromString(COMPANY), "CONFIGURABLE");
        failure(() -> resource().checkProfilePermission(request), Status.Code.UNAVAILABLE);
        failure(() -> auth().resolveProfileAccess(resolve(USER, membership.getProfileId())), Status.Code.UNAVAILABLE);
        failure(() -> admin().registerRole(role("invalid-role-name", COMPANY, "lowercase", "SIGNATURE_GROUPS_MANAGE")), Status.Code.INVALID_ARGUMENT);
        failure(() -> admin().registerRole(role("invalid-role-feature", COMPANY, "BAD_FEATURE", "UNKNOWN_FEATURE")), Status.Code.INVALID_ARGUMENT);
        failure(() -> admin().registerRole(RegisterRoleRequest.newBuilder().setIdempotencyKey("bad-action").setLegalEntityId(COMPANY).setName("BAD_ACTION")
                .addPermissions(permission("SIGNATURE_GROUPS_MANAGE", "READ")).build()), Status.Code.INVALID_ARGUMENT);
    }

    @Test void roleMutationsPreserveIdempotencyRevisionsAndTransactionalAudit() {
        var request = role("role-register-once", COMPANY, "EDITABLE", "SIGNATURE_GROUPS_MANAGE");
        var created = admin().registerRole(request);
        assertThat(admin().registerRole(request)).isEqualTo(created);
        failure(() -> admin().registerRole(request.toBuilder().clearPermissions().build()), Status.Code.FAILED_PRECONDITION);
        failure(() -> admin().registerRole(request.toBuilder().setIdempotencyKey("duplicate-role").build()), Status.Code.ALREADY_EXISTS);
        var replacement = roleReplacement("role-replace-once", created, List.of(permission("SIGNATURE_OTP_MANAGE", "MANAGE")));
        var updated = admin().replaceRole(replacement);
        assertThat(updated.getRevision()).isEqualTo(created.getRevision() + 1);
        assertThat(admin().replaceRole(replacement)).isEqualTo(updated);
        failure(() -> admin().replaceRole(replacement.toBuilder().setIdempotencyKey("stale-role-revision").build()), Status.Code.ABORTED);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.role_audit_events", Long.class)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.role_idempotency_records", Long.class)).isEqualTo(2);
    }

    @Test void unavailableRoleStorageNeverReusesPreviouslyAllowedGrants() {
        admin().registerRole(role("role-storage", COMPANY, "STORAGE_EDITOR", "SIGNATURE_GROUPS_MANAGE"));
        var membership = admin().grantMembership(grant("role-storage-member", USER, COMPANY, "STORAGE_EDITOR"));
        var request = check(membership, "SIGNATURE_GROUPS_MANAGE", "MANAGE");
        assertThat(resource().checkProfilePermission(request).getAllowed()).isTrue();
        jdbc.execute("ALTER TABLE corporate_access.role_permissions RENAME TO role_permissions_unavailable");
        try {
            failure(() -> resource().checkProfilePermission(request), Status.Code.UNAVAILABLE);
            failure(() -> auth().resolveProfileAccess(resolve(USER, membership.getProfileId())), Status.Code.UNAVAILABLE);
        } finally {
            jdbc.execute("ALTER TABLE corporate_access.role_permissions_unavailable RENAME TO role_permissions");
        }
        assertThat(resource().checkProfilePermission(request).getAllowed()).isTrue();
    }

    @Test void concurrentRoleRequestsSerializeAndOnlyOneRevisionWriterSucceeds() throws Exception {
        try (var executor = Executors.newFixedThreadPool(4)) {
            var request = role("concurrent-role-create", COMPANY, "CONCURRENT_EDITOR", "SIGNATURE_GROUPS_MANAGE");
            List<Callable<AccessRole>> creates = new ArrayList<>();
            for (int i = 0; i < 4; i++) creates.add(() -> roles.register(ADMIN, request));
            var results = executor.invokeAll(creates);
            AccessRole created = results.getFirst().get();
            for (var result : results) assertThat(result.get()).isEqualTo(created);
            List<Callable<Status.Code>> updates = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                String key = "concurrent-role-change-" + i;
                updates.add(() -> {
                    try { roles.replace(ADMIN, roleReplacement(key, created, List.of())); return Status.Code.OK; }
                    catch (StatusRuntimeException exception) { return exception.getStatus().getCode(); }
                });
            }
            List<Status.Code> codes = new ArrayList<>();
            for (var result : executor.invokeAll(updates)) codes.add(result.get());
            assertThat(codes).containsExactlyInAnyOrder(Status.Code.OK, Status.Code.ABORTED, Status.Code.ABORTED, Status.Code.ABORTED);
            assertThat(admin().getRole(GetRoleRequest.newBuilder().setLegalEntityId(COMPANY).setName(created.getName()).build()).getRevision()).isEqualTo(2);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.role_audit_events", Long.class)).isEqualTo(2);
        }
    }

    @Test void independentReplicaCacheReadsCommittedMembershipRevisionBeforeAuthorizing() {
        var replica = new AccessRegistry(memberships, idempotency, audit, entityManager, transactionManager,
                directory, clock, new UuidV7Generator(clock), roles, CURSOR_KEY);
        replica.setAuditTrail(auditTrail);
        var membership = admin().grantMembership(grant("replica", USER, COMPANY, "OWNER"));
        var request = check(membership, "PAYMENTS_CREATE", "CREATE");
        assertThat(registry.check(request).getAllowed()).isTrue();
        assertThat(replica.check(request).getAllowed()).isTrue();
        admin().replaceMembership(replace("replica-restrict", membership, MembershipStatus.MEMBERSHIP_STATUS_ACTIVE, policy("VIEWER")));
        assertThat(registry.check(request).getAllowed()).isFalse();
        assertThat(replica.check(request).getAllowed()).isFalse();
        assertThat(replica.resolve(resolve(USER, membership.getProfileId())).getAllowed()).isTrue();
    }

    @Test void validatesPoliciesAndReferencesBeforeCreatingMembership() {
        failure(() -> admin().grantMembership(grant("unknown-role", USER, COMPANY, "SUPER_ADMIN")), Status.Code.INVALID_ARGUMENT);
        failure(() -> admin().grantMembership(grant("bad-rule", USER, COMPANY, "VIEWER").toBuilder()
                .setPolicy(policy("VIEWER").toBuilder().addOverrides(rule("UNKNOWN_FEATURE", "READ", PermissionEffect.PERMISSION_EFFECT_ALLOW))).build()),
                Status.Code.INVALID_ARGUMENT);
        doThrow(Status.NOT_FOUND.withDescription("Missing user").asRuntimeException()).when(directory).requireUser(UUID.fromString(USER));
        failure(() -> admin().grantMembership(grant("missing-user", USER, COMPANY, "VIEWER")), Status.Code.NOT_FOUND);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.memberships", Long.class)).isZero();
        verify(directory, atLeastOnce()).requireUser(UUID.fromString(USER));
    }

    @Test void committedGrantReplaysWithoutCallingUnavailableDirectories() {
        var request = grant("kafka-committed", USER, COMPANY, "OWNER");
        var committed = registry.grant(ADMIN, request);
        org.mockito.Mockito.reset(directory);
        doThrow(Status.UNAVAILABLE.asRuntimeException()).when(directory).requireUser(any(UUID.class));
        when(directory.company(any(UUID.class))).thenThrow(Status.UNAVAILABLE.asRuntimeException());
        assertThat(registry.grant(ADMIN, request)).isEqualTo(committed);
        verifyNoInteractions(directory);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.memberships", Long.class)).isEqualTo(1);
    }

    @Test void migrationViewerIsEmptyDespiteEditableDefaultRoleGrantsAndAllowsLaterAccountGrant() {
        var empty = MembershipPolicy.newBuilder().setPositionDisplayName("Viewer").build();
        var membership = registry.grant(ADMIN, GrantMembershipRequest.newBuilder().setIdempotencyKey("migration-viewer")
                .setUserId(USER).setLegalEntityId(COMPANY).setPolicy(empty).build());
        for (var permission : roles.catalogue().getPermissionsList())
            assertThat(registry.check(check(membership, permission.getFeatureCode(), permission.getAction())).getAllowed()).isFalse();
        var defaultViewer = roles.get(GetRoleRequest.newBuilder().setLegalEntityId(COMPANY).setName("VIEWER").build());
        roles.replace(ADMIN, roleReplacement("default-role-escalation", defaultViewer,
                roles.catalogue().getPermissionsList()));
        assertThat(registry.check(check(membership, "ACCOUNTS_READ", "READ")).getAllowed()).isFalse();
        var accountRule = PermissionRule.newBuilder().setFeatureCode("ACCOUNTS_READ").setAction("READ")
                .setEffect(PermissionEffect.PERMISSION_EFFECT_ALLOW).setResourceType("ACCOUNT").setResourceId("bank-approved-account").build();
        var granted = registry.replace(ADMIN, replace("manual-account", membership, MembershipStatus.MEMBERSHIP_STATUS_ACTIVE,
                empty.toBuilder().addOverrides(accountRule).build()));
        assertThat(registry.check(check(granted, "ACCOUNTS_READ", "READ").toBuilder().setResourceType("ACCOUNT")
                .setResourceId("bank-approved-account").build()).getAllowed()).isTrue();
        assertThat(registry.check(check(granted, "ACCOUNTS_READ", "READ").toBuilder().setResourceType("ACCOUNT")
                .setResourceId("other-account").build()).getAllowed()).isFalse();
        assertThat(registry.check(check(granted, "PAYMENTS_CREATE", "CREATE")).getAllowed()).isFalse();
    }

    @Test void idempotentMutationsPreserveResponseAndRejectReusedKeys() {
        var request = grant("idempotent", USER, COMPANY, "OPERATOR");
        var first = admin().grantMembership(request);
        assertThat(admin().grantMembership(request)).isEqualTo(first);
        failure(() -> admin().grantMembership(request.toBuilder().setPolicy(policy("OWNER")).build()), Status.Code.FAILED_PRECONDITION);
        failure(() -> admin().grantMembership(grant("duplicate", USER, COMPANY, "VIEWER")), Status.Code.ALREADY_EXISTS);
        var edit = replace("edit-once", first, MembershipStatus.MEMBERSHIP_STATUS_BLOCKED, first.getPolicy());
        var replaced = admin().replaceMembership(edit);
        assertThat(admin().replaceMembership(edit)).isEqualTo(replaced);
        assertThat(admin().getMembership(GetMembershipRequest.newBuilder().setProfileId(first.getProfileId()).build())).isEqualTo(replaced);
        failure(() -> admin().replaceMembership(edit.toBuilder().setIdempotencyKey("stale-edit").build()), Status.Code.ABORTED);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.audit_events", Long.class)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.audit_outbox WHERE payload::jsonb->>'outcome'='AUDIT_OUTCOME_SUCCESS'", Long.class)).isEqualTo(2);
        assertThat(jdbc.queryForList("SELECT payload FROM corporate_access.audit_outbox WHERE payload::jsonb->>'outcome'='AUDIT_OUTCOME_SUCCESS'", String.class))
                .allSatisfy(payload -> assertThat(payload).contains(ADMIN, COMPANY, first.getProfileId()));
    }

    @Test void serializesConcurrentGrantAndRejectsLosingRevisionWriters() throws Exception {
        try (var executor = Executors.newFixedThreadPool(4)) {
            var grants = new ArrayList<Callable<AccessMembership>>();
            for (int i = 0; i < 4; i++) grants.add(() -> registry.grant(ADMIN, grant("same-key", USER, COMPANY, "OWNER")));
            var granted = executor.invokeAll(grants);
            var membership = granted.getFirst().get();
            for (var result : granted) assertThat(result.get()).isEqualTo(membership);
            var edits = new ArrayList<Callable<Status.Code>>();
            for (int i = 0; i < 4; i++) {
                final String key = "race-" + i;
                edits.add(() -> {
                    try {
                        registry.replace(ADMIN, replace(key, membership, MembershipStatus.MEMBERSHIP_STATUS_BLOCKED, membership.getPolicy()));
                        return Status.Code.OK;
                    } catch (StatusRuntimeException ex) { return ex.getStatus().getCode(); }
                });
            }
            var codes = new ArrayList<Status.Code>();
            for (var result : executor.invokeAll(edits)) codes.add(result.get());
            assertThat(codes).containsExactlyInAnyOrder(Status.Code.OK, Status.Code.ABORTED, Status.Code.ABORTED, Status.Code.ABORTED);
            assertThat(registry.get(membership.getProfileId()).getRevision()).isEqualTo(membership.getRevision() + 1);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.audit_events", Long.class)).isEqualTo(2);
        }
    }

    @Test void concurrentDistinctRequestsCannotCreateDuplicateUserCompanyMemberships() throws Exception {
        try (var executor = Executors.newFixedThreadPool(4)) {
            var grants = new ArrayList<Callable<Status.Code>>();
            for (int i = 0; i < 4; i++) {
                final String key = "distinct-" + i;
                grants.add(() -> {
                    try { registry.grant(ADMIN, grant(key, USER, COMPANY, "VIEWER")); return Status.Code.OK; }
                    catch (StatusRuntimeException ex) { return ex.getStatus().getCode(); }
                });
            }
            var codes = new ArrayList<Status.Code>();
            for (var result : executor.invokeAll(grants)) codes.add(result.get());
            assertThat(codes).containsExactlyInAnyOrder(Status.Code.OK, Status.Code.ALREADY_EXISTS,
                    Status.Code.ALREADY_EXISTS, Status.Code.ALREADY_EXISTS);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.memberships", Long.class)).isEqualTo(1);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.audit_events", Long.class)).isEqualTo(1);
        }
    }

    @Test void revocationIsTerminalAndRemovesCompanySelectionAndPermissions() {
        var membership = admin().grantMembership(grant("revoke", USER, COMPANY, "OWNER"));
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_CREATE", "CREATE")).getAllowed()).isTrue();
        var revoked = admin().replaceMembership(replace("revoke-now", membership, MembershipStatus.MEMBERSHIP_STATUS_REVOKED, membership.getPolicy()));
        denied(auth().resolveProfileAccess(resolve(USER, membership.getProfileId())));
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_CREATE", "CREATE")).getAllowed()).isFalse();
        failure(() -> admin().replaceMembership(replace("revive", revoked, MembershipStatus.MEMBERSHIP_STATUS_ACTIVE, membership.getPolicy())),
                Status.Code.FAILED_PRECONDITION);
    }

    @Test void separatesWorkloadsAndRequiresMutualTlsForAdministration() throws Exception {
        var membership = admin().grantMembership(grant("workload", USER, COMPANY, "VIEWER"));
        var get = GetMembershipRequest.newBuilder().setProfileId(membership.getProfileId()).build();
        failure(() -> administration(authChannel).getMembership(get), Status.Code.PERMISSION_DENIED);
        failure(() -> administration(resourceChannel).getMembership(get), Status.Code.PERMISSION_DENIED);
        failure(() -> queries(adminChannel).resolveProfileAccess(resolve(USER, membership.getProfileId())), Status.Code.PERMISSION_DENIED);
        failure(() -> auth().checkProfilePermission(check(membership, "PAYMENTS_READ", "READ")), Status.Code.PERMISSION_DENIED);
        failure(() -> resource().listAccessibleProfiles(ListAccessibleProfilesRequest.newBuilder().setUserId(USER).build()), Status.Code.PERMISSION_DENIED);
        var profileReader = channel(tls.profileReader);
        assertThat(queries(profileReader).listAccessibleProfiles(ListAccessibleProfilesRequest.newBuilder().setUserId(USER).build()).getProfilesList())
                .extracting(profile -> profile.getProfileId()).contains(membership.getProfileId());
        failure(() -> queries(profileReader).resolveProfileAccess(resolve(USER, membership.getProfileId())), Status.Code.PERMISSION_DENIED);
        profileReader.shutdownNow();
        var denied = channel(tls.denied);
        var plaintext = NettyChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
        var noCertificate = NettyChannelBuilder.forAddress("localhost", server.getPort()).sslContext(GrpcSslContexts.forClient()
                .trustManager(tls.caCertificate.toFile()).build()).build();
        try {
            failure(() -> administration(denied).getMembership(get), Status.Code.PERMISSION_DENIED);
            assertThatThrownBy(() -> administration(plaintext).getMembership(get)).isInstanceOf(StatusRuntimeException.class);
            assertThatThrownBy(() -> administration(noCertificate).getMembership(get)).isInstanceOf(StatusRuntimeException.class);
        } finally { close(denied); close(plaintext); close(noCertificate); }
    }

    @Test void legacyCorporateWireContractUsesSameRegistryAndAuthorization() {
        var membership = admin().grantMembership(grant("legacy", USER, COMPANY, "OPERATOR"));
        var legacyAuth = ua.obs.access.legacy.v1.CorporateProfileAccessServiceGrpc.newBlockingStub(authChannel)
                .withDeadlineAfter(5, TimeUnit.SECONDS);
        var legacyResource = ua.obs.access.legacy.v1.CorporateProfileAccessServiceGrpc.newBlockingStub(resourceChannel)
                .withDeadlineAfter(5, TimeUnit.SECONDS);
        var selected = legacyAuth.resolveProfileAccess(ua.obs.access.legacy.v1.ResolveProfileAccessRequest.newBuilder()
                .setUserId(USER).setProfileId(membership.getProfileId()).build());
        assertThat(selected.getAllowed()).isTrue();
        assertThat(selected.getLegalEntityId()).isEqualTo(COMPANY);
        assertThat(legacyAuth.listAccessibleProfiles(ua.obs.access.legacy.v1.ListAccessibleProfilesRequest.newBuilder().setUserId(USER).build())
                .getProfiles(0).getProfileId()).isEqualTo(membership.getProfileId());
        assertThat(legacyResource.checkProfilePermission(ua.obs.access.legacy.v1.CheckProfilePermissionRequest.newBuilder()
                .setUserId(USER).setProfileId(membership.getProfileId()).setLegalEntityId(COMPANY)
                .setFeatureCode("PAYMENTS_CREATE").setAction("CREATE").build()).getAllowed()).isTrue();
        failure(() -> legacyAuth.checkProfilePermission(ua.obs.access.legacy.v1.CheckProfilePermissionRequest.newBuilder()
                .setUserId(USER).setProfileId(membership.getProfileId()).setLegalEntityId(COMPANY)
                .setFeatureCode("PAYMENTS_CREATE").setAction("CREATE").build()), Status.Code.PERMISSION_DENIED);
    }

    @Test void rolledBackMutationCannotPoisonTheNextCommittedPolicyRevision() {
        var first = admin().grantMembership(grant("before-rollback", USER, COMPANY, "VIEWER"));
        var failingAudit = mock(AuditRepository.class);
        when(failingAudit.save(any(AuditEntity.class))).thenThrow(new org.springframework.dao.DataIntegrityViolationException("fixture audit failure"));
        var isolated = new AccessRegistry(memberships, idempotency, failingAudit, entityManager, transactionManager,
                directory, clock, new UuidV7Generator(clock), roles, CURSOR_KEY);
        isolated.setAuditTrail(auditTrail);
        assertThatThrownBy(() -> isolated.replace(ADMIN, replace("rollback-owner", first,
                MembershipStatus.MEMBERSHIP_STATUS_ACTIVE, policy("OWNER"))))
                .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
        assertThat(registry.get(first.getProfileId()).getRevision()).isEqualTo(1);
        org.mockito.Mockito.reset(failingAudit);
        when(failingAudit.save(any(AuditEntity.class))).thenAnswer(invocation -> audit.save(invocation.getArgument(0)));
        var committed = isolated.replace(ADMIN, replace("committed-approver", first,
                MembershipStatus.MEMBERSHIP_STATUS_ACTIVE, policy("APPROVER")));
        assertThat(committed.getRevision()).isEqualTo(2);
        assertThat(committed.getPolicy().getRolesList()).containsExactly("APPROVER");
        assertThat(isolated.check(check(committed, "PAYMENTS_CREATE", "CREATE")).getAllowed()).isFalse();
        assertThat(isolated.check(check(committed, "PAYMENTS_APPROVE", "APPROVE")).getAllowed()).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM corporate_access.audit_events", Long.class)).isEqualTo(2);
    }

    @Test void approverDoesNotImplicitlyReceiveMakerCapabilities() {
        var membership = admin().grantMembership(grant("approver", USER, COMPANY, "APPROVER"));
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_APPROVE", "APPROVE")).getAllowed()).isTrue();
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_CREATE", "CREATE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "PAYMENTS_UPDATE", "UPDATE")).getAllowed()).isFalse();
        assertThat(resource().checkProfilePermission(check(membership, "CORPORATE_DETAILS_READ", "READ")).getAllowed()).isTrue();
    }

    @Test void keysetPaginationScansPastInactiveCompaniesWithoutSkippingLaterActiveProfiles() {
        var members = List.of(admin().grantMembership(grant("page-one", USER, COMPANY, "VIEWER")),
                admin().grantMembership(grant("page-two", USER, SECOND_COMPANY, "VIEWER")),
                admin().grantMembership(grant("page-three", USER, "01900000-0000-7000-8000-000000000013", "VIEWER")))
                .stream().sorted(java.util.Comparator.comparing(AccessMembership::getProfileId)).toList();
        var inactive = members.getFirst();
        when(directory.company(UUID.fromString(inactive.getLegalEntityId()))).thenReturn(new SubjectDirectory.Company(
                UUID.fromString(inactive.getLegalEntityId()), false, "Заблокована компанія", 2));
        var request = ListAccessibleProfilesRequest.newBuilder().setUserId(USER).setPageSize(1).build();
        var firstPage = auth().listAccessibleProfiles(request);
        assertThat(firstPage.getProfilesList()).extracting(AccessibleProfile::getProfileId).containsExactly(members.get(1).getProfileId());
        assertThat(firstPage.getNextPageToken()).isNotEmpty();
        var next = auth().listAccessibleProfiles(request.toBuilder().setPageToken(firstPage.getNextPageToken()).build());
        assertThat(next.getProfilesList()).extracting(AccessibleProfile::getProfileId).containsExactly(members.get(2).getProfileId());
        assertThat(next.getNextPageToken()).isEmpty();
    }

    static GrantMembershipRequest grant(String key, String user, String company, String role) {
        return GrantMembershipRequest.newBuilder().setIdempotencyKey(key).setUserId(user).setLegalEntityId(company)
                .setPolicy(policy(role)).build();
    }
    static MembershipPolicy policy(String role) {
        return MembershipPolicy.newBuilder().addRoles(role).setPositionDisplayName("Керівник").build();
    }
    static ReplaceMembershipRequest replace(String key, AccessMembership previous, MembershipStatus status, MembershipPolicy policy) {
        return ReplaceMembershipRequest.newBuilder().setIdempotencyKey(key).setProfileId(previous.getProfileId())
                .setExpectedRevision(previous.getRevision()).setStatus(status).setPolicy(policy).build();
    }
    static PermissionRule rule(String feature, String action, PermissionEffect effect) {
        return PermissionRule.newBuilder().setFeatureCode(feature).setAction(action).setEffect(effect).build();
    }
    static List<String> signatureManagementFeatures() {
        return List.of("SIGNATURE_GROUPS_MANAGE", "SIGNATURE_GROUP_MEMBERS_MANAGE", "SIGNATURE_ORDER_MANAGE",
                "SIGNATURE_APPROVAL_RULES_MANAGE", "SIGNATURE_OTP_MANAGE");
    }
    static RolePermission permission(String feature, String action) {
        return RolePermission.newBuilder().setFeatureCode(feature).setAction(action).build();
    }
    static RegisterRoleRequest role(String key, String company, String name, String... features) {
        var request = RegisterRoleRequest.newBuilder().setIdempotencyKey(key).setLegalEntityId(company).setName(name);
        for (String feature : features) request.addPermissions(permission(feature, "MANAGE"));
        return request.build();
    }
    static ReplaceRoleRequest roleReplacement(String key, AccessRole before, List<RolePermission> permissions) {
        return ReplaceRoleRequest.newBuilder().setIdempotencyKey(key).setLegalEntityId(before.getLegalEntityId())
                .setName(before.getName()).setExpectedRevision(before.getRevision()).addAllPermissions(permissions).build();
    }
    static ResolveProfileAccessRequest resolve(String user, String profile) {
        return ResolveProfileAccessRequest.newBuilder().setUserId(user).setProfileId(profile).build();
    }
    static CheckProfilePermissionRequest check(AccessMembership membership, String feature, String action) {
        return CheckProfilePermissionRequest.newBuilder().setUserId(membership.getUserId()).setProfileId(membership.getProfileId())
                .setLegalEntityId(membership.getLegalEntityId()).setFeatureCode(feature).setAction(action).build();
    }
    static Timestamp timestamp(Instant value) { return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build(); }
    static void denied(ResolveProfileAccessResponse response) {
        assertThat(response.getAllowed()).isFalse();
        assertThat(response.getUserId()).isEmpty();
        assertThat(response.getProfileId()).isEmpty();
        assertThat(response.getLegalEntityId()).isEmpty();
    }
    ManagedChannel channel(TlsTestMaterial.Leaf leaf) throws Exception {
        return NettyChannelBuilder.forAddress("localhost", server.getPort()).sslContext(GrpcSslContexts.forClient()
                .trustManager(tls.caCertificate.toFile()).keyManager(leaf.certificate().toFile(), leaf.key().toFile()).build()).build();
    }
    AccessAdministrationServiceGrpc.AccessAdministrationServiceBlockingStub admin() { return administration(adminChannel); }
    CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceBlockingStub auth() { return queries(authChannel); }
    CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceBlockingStub resource() { return queries(resourceChannel); }
    static AccessAdministrationServiceGrpc.AccessAdministrationServiceBlockingStub administration(ManagedChannel channel) {
        return AccessAdministrationServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }
    static CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceBlockingStub queries(ManagedChannel channel) {
        return CorporateProfileAccessServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }
    static void close(ManagedChannel channel) throws Exception { if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS); }
    static void failure(Runnable action, Status.Code code) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(StatusRuntimeException.class,
                ex -> assertThat(ex.getStatus().getCode()).isEqualTo(code));
    }
}
