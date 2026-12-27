package ua.obs.access.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "audit_events", schema = "corporate_access")
public class AuditEntity {
    @Id @Column(nullable = false) private UUID id;
    @Column(nullable = false, updatable = false, length = 512) private String caller;
    @Column(nullable = false, updatable = false, length = 32) private String operation;
    @Column(name = "profile_id", nullable = false, updatable = false) private UUID profileId;
    @Column(name = "previous_revision", updatable = false) private Long previousRevision;
    @Column(name = "resulting_revision", nullable = false, updatable = false) private long resultingRevision;
    @Column(name = "request_fingerprint", nullable = false, updatable = false, length = 64) private String requestFingerprint;
    @Column(name = "created_at", nullable = false, updatable = false) private Instant createdAt;
    /** The corporate user who made the change through the member API; null for workload administration. */
    @Column(name = "actor_profile_id", updatable = false) private UUID actorProfileId;

    protected AuditEntity() {}

    public AuditEntity(UUID id, String caller, String operation, UUID profileId, Long previousRevision,
                       long resultingRevision, String fingerprint, Instant now) {
        this.id = id;
        this.caller = caller;
        this.operation = operation;
        this.profileId = profileId;
        this.previousRevision = previousRevision;
        this.resultingRevision = resultingRevision;
        this.requestFingerprint = fingerprint;
        this.createdAt = now;
    }

    public AuditEntity(UUID id, String caller, String operation, UUID profileId, Long previousRevision,
                       long resultingRevision, String fingerprint, Instant now, UUID actorProfileId) {
        this(id, caller, operation, profileId, previousRevision, resultingRevision, fingerprint, now);
        this.actorProfileId = actorProfileId;
    }
}
