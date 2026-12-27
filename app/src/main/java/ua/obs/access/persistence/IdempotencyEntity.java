package ua.obs.access.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "idempotency_records", schema = "corporate_access")
public class IdempotencyEntity {
    @Id @Column(nullable = false) private UUID id;
    @Column(nullable = false, updatable = false, length = 512) private String caller;
    @Column(name = "idempotency_key", nullable = false, updatable = false, length = 128) private String idempotencyKey;
    @Column(nullable = false, updatable = false, length = 64) private String fingerprint;
    @Column(nullable = false, updatable = false, columnDefinition = "bytea") private byte[] response;
    @Column(name = "created_at", nullable = false, updatable = false) private Instant createdAt;

    protected IdempotencyEntity() {}

    public IdempotencyEntity(UUID id, String caller, String key, String fingerprint, byte[] response, Instant now) {
        this.id = id;
        this.caller = caller;
        this.idempotencyKey = key;
        this.fingerprint = fingerprint;
        this.response = response.clone();
        this.createdAt = now;
    }

    public String fingerprint() { return fingerprint; }
    public byte[] response() { return response.clone(); }
}
