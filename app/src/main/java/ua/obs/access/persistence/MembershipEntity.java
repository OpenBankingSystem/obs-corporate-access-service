package ua.obs.access.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "memberships", schema = "corporate_access")
public class MembershipEntity {
    @Id @Column(name = "profile_id", nullable = false) private UUID profileId;
    @Column(name = "user_id", nullable = false, updatable = false) private UUID userId;
    @Column(name = "legal_entity_id", nullable = false, updatable = false) private UUID legalEntityId;
    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 16) private MembershipState status;
    @Column(name = "policy", nullable = false, columnDefinition = "bytea") private byte[] policy;
    @Column(name = "valid_from") private Instant validFrom;
    @Column(name = "valid_until") private Instant validUntil;
    @Column(name = "vacation_from") private Instant vacationFrom;
    @Column(name = "vacation_until") private Instant vacationUntil;
    // Hibernate starts at zero; the external revision is deliberately one-based.
    @Version @Column(name = "lock_version", nullable = false) private long lockVersion;
    @Column(name = "created_at", nullable = false, updatable = false) private Instant createdAt;
    @Column(name = "updated_at", nullable = false) private Instant updatedAt;

    protected MembershipEntity() {}

    public MembershipEntity(UUID profileId, UUID userId, UUID legalEntityId, byte[] policy,
                            Instant validFrom, Instant validUntil, Instant now) {
        this.profileId = profileId;
        this.userId = userId;
        this.legalEntityId = legalEntityId;
        this.status = MembershipState.ACTIVE;
        this.policy = policy.clone();
        this.validFrom = validFrom;
        this.validUntil = validUntil;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public void replace(MembershipState status, byte[] policy, Instant validFrom, Instant validUntil, Instant now) {
        this.status = status;
        this.policy = policy.clone();
        this.validFrom = validFrom;
        this.validUntil = validUntil;
        this.updatedAt = now;
    }

    public void changeStatus(MembershipState status, Instant now) {
        this.status = status;
        this.updatedAt = now;
    }

    public void changePolicy(byte[] policy, Instant now) {
        this.policy = policy.clone();
        this.updatedAt = now;
    }

    /** Both null ends a vacation. */
    public void scheduleVacation(Instant from, Instant until, Instant now) {
        this.vacationFrom = from;
        this.vacationUntil = until;
        this.updatedAt = now;
    }

    public UUID profileId() { return profileId; }
    public UUID userId() { return userId; }
    public UUID legalEntityId() { return legalEntityId; }
    public MembershipState status() { return status; }
    public byte[] policy() { return policy.clone(); }
    public Instant validFrom() { return validFrom; }
    public Instant validUntil() { return validUntil; }
    public Instant vacationFrom() { return vacationFrom; }
    public Instant vacationUntil() { return vacationUntil; }
    public long revision() { return Math.addExact(lockVersion, 1); }
    public Instant createdAt() { return createdAt; }
    public Instant updatedAt() { return updatedAt; }
}
