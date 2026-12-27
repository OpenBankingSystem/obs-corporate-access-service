package ua.obs.access.persistence;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jdbc.repository.query.Modifying;
import org.springframework.data.jdbc.repository.query.Query;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

/** Spring Data JDBC repository of company role definitions, their permissions, receipts and audit events. */
public interface RoleRows extends Repository<RoleRows.Definition, UUID> {
    @Table(schema = "corporate_access", value = "role_definitions")
    record Definition(UUID legalEntityId, String roleName, long revision, Instant createdAt, Instant updatedAt) { }

    /** One definition joined with one of its permissions; feature and action are null for a role without permissions. */
    record PermissionRow(String roleName, long revision, Instant createdAt, Instant updatedAt, String featureCode, String action) { }

    record Receipt(String fingerprint, byte[] response) { }

    @Query("SELECT count(*) FROM pg_advisory_xact_lock(hashtextextended(:key,0))")
    long lock(@Param("key") String key);

    @Query("SELECT count(*) FROM corporate_access.provision_role_catalog(:company)")
    long provisionCatalog(@Param("company") UUID company);

    @Modifying
    @Query("INSERT INTO corporate_access.role_definitions(legal_entity_id,role_name,revision,created_at,updated_at) VALUES (:company,:name,1,:now,:now)")
    void create(@Param("company") UUID company, @Param("name") String name, @Param("now") Instant now);

    @Modifying
    @Query("UPDATE corporate_access.role_definitions SET revision=revision+1,updated_at=:now WHERE legal_entity_id=:company AND role_name=:name")
    void advance(@Param("company") UUID company, @Param("name") String name, @Param("now") Instant now);

    @Modifying
    @Query("DELETE FROM corporate_access.role_permissions WHERE legal_entity_id=:company AND role_name=:name")
    void clearPermissions(@Param("company") UUID company, @Param("name") String name);

    @Modifying
    @Query("INSERT INTO corporate_access.role_permissions(legal_entity_id,role_name,feature_code,action) VALUES (:company,:name,:feature,:action)")
    void grant(@Param("company") UUID company, @Param("name") String name, @Param("feature") String feature, @Param("action") String action);

    @Query("SELECT role_name FROM corporate_access.role_definitions WHERE legal_entity_id=:company AND role_name>:after ORDER BY role_name LIMIT :limit")
    List<String> names(@Param("company") UUID company, @Param("after") String after, @Param("limit") int limit);

    @Query("SELECT d.role_name,d.revision,d.created_at,d.updated_at,p.feature_code,p.action "
            + "FROM corporate_access.role_definitions d LEFT JOIN corporate_access.role_permissions p "
            + "ON p.legal_entity_id=d.legal_entity_id AND p.role_name=d.role_name WHERE d.legal_entity_id=:company AND d.role_name IN (:names) "
            + "ORDER BY d.role_name,p.feature_code,p.action")
    List<PermissionRow> load(@Param("company") UUID company, @Param("names") List<String> names);

    @Query("SELECT fingerprint,response FROM corporate_access.role_idempotency_records WHERE caller=:caller AND request_key=:key")
    Optional<Receipt> receipt(@Param("caller") String caller, @Param("key") String key);

    @Modifying
    @Query("INSERT INTO corporate_access.role_idempotency_records(caller,request_key,operation,fingerprint,response,created_at) "
            + "VALUES (:caller,:key,:operation,:fingerprint,:response,:now)")
    void receipt(@Param("caller") String caller, @Param("key") String key, @Param("operation") String operation,
            @Param("fingerprint") String fingerprint, @Param("response") byte[] response, @Param("now") Instant now);

    @Modifying
    @Query("INSERT INTO corporate_access.role_audit_events(id,legal_entity_id,role_name,caller,operation,previous_revision,resulting_revision,"
            + "request_fingerprint,created_at) VALUES (:id,:company,:name,:caller,:operation,:before,:after,:fingerprint,:now)")
    void audit(@Param("id") UUID id, @Param("company") UUID company, @Param("name") String name, @Param("caller") String caller,
            @Param("operation") String operation, @Param("before") Long before, @Param("after") long after, @Param("fingerprint") String fingerprint,
            @Param("now") Instant now);
}
