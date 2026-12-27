package ua.obs.access;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.DriverManager;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import ua.obs.access.api.v1.MembershipPolicy;

class RoleMigrationTest {
    @Test void sendingFollowsTheRightToCreatePaymentsAndRespectsEditedRoles() throws Exception {
        try (var postgres = new PostgreSQLContainer("postgres:18-alpine")) {
            postgres.start();
            var flyway = Flyway.configure().dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
                    .schemas("corporate_access").defaultSchema("corporate_access");
            flyway.target("7").load().migrate();
            UUID standard = UUID.fromString("01900000-0000-7000-8000-000000000021"), edited = UUID.fromString("01900000-0000-7000-8000-000000000022");
            try (var connection = DriverManager.getConnection(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())) {
                var db = new JdbcTemplate(new SingleConnectionDataSource(connection, true));
                for (var company : List.of(standard, edited)) db.query("SELECT corporate_access.provision_role_catalog(?)", rs -> { }, company);
                db.update("DELETE FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name='OPERATOR' AND feature_code='PAYMENTS_CREATE'", edited);
                db.update("INSERT INTO corporate_access.role_permissions(legal_entity_id,role_name,feature_code,action) VALUES (?,'OWNER','PAYMENTS_SEND','SEND')", edited);
                flyway.target("latest").load().migrate();
                UUID later = UUID.fromString("01900000-0000-7000-8000-000000000023");
                db.query("SELECT corporate_access.provision_role_catalog(?)", rs -> { }, later);
                for (var company : List.of(standard, later)) assertThat(senders(db, company))
                        .containsExactly("OPERATOR PAYMENTS_CANCEL", "OPERATOR PAYMENTS_SEND", "OWNER PAYMENTS_CANCEL", "OWNER PAYMENTS_SEND");
                assertThat(senders(db, edited)).as("the company forbade its operators to create payments").containsExactly("OWNER PAYMENTS_CANCEL", "OWNER PAYMENTS_SEND");
                assertThat(db.queryForList("SELECT role_name||' '||revision FROM corporate_access.role_definitions WHERE legal_entity_id=? ORDER BY role_name", String.class, edited))
                        .containsExactly("APPROVER 2", "OPERATOR 2", "OWNER 4", "VIEWER 2");
                assertThat(db.queryForList("SELECT DISTINCT role_name||' '||feature_code FROM corporate_access.role_permissions WHERE feature_code LIKE 'BUDGETS%' ORDER BY 1", String.class))
                        .as("only the owner sees totals over every account").containsExactly("OWNER BUDGETS_MANAGE", "OWNER BUDGETS_READ");
                for (var company : List.of(standard, later)) assertThat(refunders(db, company)).containsExactly("OPERATOR", "OWNER");
                assertThat(refunders(db, edited)).as("a refund follows the right to send payments").containsExactly("OWNER");
            }
        }
    }
    private static List<String> refunders(JdbcTemplate db, UUID company) {
        return db.queryForList("SELECT role_name FROM corporate_access.role_permissions WHERE legal_entity_id=? AND feature_code='ACQUIRING_REFUND' ORDER BY 1", String.class, company);
    }
    private static List<String> senders(JdbcTemplate db, UUID company) {
        return db.queryForList("SELECT role_name||' '||feature_code FROM corporate_access.role_permissions WHERE legal_entity_id=? AND feature_code IN ('PAYMENTS_SEND','PAYMENTS_CANCEL') ORDER BY 1", String.class, company);
    }

    @Test void upgradesExistingMembershipsAndNeverOverwritesEditedDefaultRoles() throws Exception {
        try (var postgres = new PostgreSQLContainer("postgres:18-alpine")) {
            postgres.start();
            Flyway.configure().dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
                    .schemas("corporate_access").defaultSchema("corporate_access").target("1").load().migrate();
            UUID company = UUID.fromString("01900000-0000-7000-8000-000000000011");
            UUID profile = UUID.fromString("01900000-0000-7000-8000-000000000045");
            byte[] policy = MembershipPolicy.newBuilder().addRoles("VIEWER").build().toByteArray();
            try (var connection = DriverManager.getConnection(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())) {
                var db = new JdbcTemplate(new SingleConnectionDataSource(connection, true));
                java.sql.Timestamp now = java.sql.Timestamp.from(Instant.now());
                db.update("INSERT INTO corporate_access.memberships(profile_id,user_id,legal_entity_id,status,policy,lock_version,created_at,updated_at) VALUES (?,?,?,'ACTIVE',?,7,?,?)",
                        profile, UUID.fromString("01900000-0000-7000-8000-000000000001"), company, policy, now, now);
                Flyway.configure().dataSource(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword())
                        .schemas("corporate_access").defaultSchema("corporate_access").load().migrate();
                assertThat(db.queryForObject("SELECT count(*) FROM corporate_access.role_definitions WHERE legal_entity_id=?", Long.class, company)).isEqualTo(4);
                assertThat(db.queryForObject("SELECT count(*) FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name='VIEWER'", Long.class, company)).isEqualTo(9);
                assertThat(db.queryForObject("SELECT count(*) FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name='OWNER'", Long.class, company)).isEqualTo(38);
                assertThat(db.queryForObject("SELECT revision FROM corporate_access.role_definitions WHERE legal_entity_id=? AND role_name='OWNER'", Long.class, company)).isEqualTo(6);
                assertThat(db.queryForObject("SELECT lock_version FROM corporate_access.memberships WHERE profile_id=?", Long.class, profile)).isEqualTo(7);
                assertThat(db.queryForObject("SELECT policy FROM corporate_access.memberships WHERE profile_id=?", byte[].class, profile)).isEqualTo(policy);
                db.update("DELETE FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name='VIEWER'", company);
                db.update("UPDATE corporate_access.role_definitions SET revision=2 WHERE legal_entity_id=? AND role_name='VIEWER'", company);
                db.query("SELECT corporate_access.provision_role_catalog(?)", rs -> { }, company);
                assertThat(db.queryForObject("SELECT revision FROM corporate_access.role_definitions WHERE legal_entity_id=? AND role_name='VIEWER'", Long.class, company)).isEqualTo(2);
                assertThat(db.queryForObject("SELECT count(*) FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name='VIEWER'", Long.class, company)).isZero();
                // Existing OWNER definitions received every MEMBERS_* grant once, by migration.
                assertThat(db.queryForObject("SELECT count(*) FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name='OWNER' AND feature_code LIKE 'MEMBERS%'", Long.class, company)).isEqualTo(10);
                UUID later = UUID.fromString("01900000-0000-7000-8000-000000000012");
                db.query("SELECT corporate_access.provision_role_catalog(?)", rs -> { }, later);
                assertThat(db.queryForList("SELECT feature_code FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name='OWNER' AND feature_code LIKE 'MEMBERS%' ORDER BY feature_code", String.class, later))
                        .containsExactly("MEMBERS_ADD", "MEMBERS_BAN", "MEMBERS_BLOCK", "MEMBERS_DISMISS", "MEMBERS_EDIT", "MEMBERS_PERMISSIONS",
                                "MEMBERS_READ", "MEMBERS_UNBLOCK", "MEMBERS_UPDATE", "MEMBERS_VACATION");
                assertThat(db.queryForObject("SELECT count(*) FROM corporate_access.role_permissions WHERE legal_entity_id=? AND feature_code LIKE 'MESSAGES%'", Long.class, later)).isEqualTo(8);
                assertThat(db.queryForObject("SELECT count(*) FROM corporate_access.role_permissions WHERE legal_entity_id=? AND role_name<>'OWNER' AND feature_code LIKE 'MEMBERS%'", Long.class, later)).isZero();
            }
        }
    }
}
