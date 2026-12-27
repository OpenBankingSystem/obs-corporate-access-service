package ua.obs.access;

import com.google.protobuf.Timestamp;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.time.Instant;
import java.util.UUID;

public final class AccessValidation {
    private AccessValidation() { }
    public static String required(String value, int max) {
        if (value == null || value.isBlank() || value.length() > max || value.chars().anyMatch(Character::isISOControl)) throw invalid();
        return value;
    }
    public static UUID identifier(String value) {
        required(value, 36);
        try {
            var id = UUID.fromString(value);
            if (!id.toString().equals(value) || id.version() != 7 || id.variant() != 2) throw invalid();
            return id;
        } catch (IllegalArgumentException ex) { throw invalid(); }
    }
    public static Instant instant(Timestamp value) {
        if (value.getSeconds() < -62135596800L || value.getSeconds() > 253402300799L
                || value.getNanos() < 0 || value.getNanos() > 999999999) throw invalid();
        return Instant.ofEpochSecond(value.getSeconds(), value.getNanos());
    }
    public static Timestamp timestamp(Instant value) {
        value = value.truncatedTo(java.time.temporal.ChronoUnit.MICROS);
        return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build();
    }
    public static StatusRuntimeException invalid() { return failure(Status.INVALID_ARGUMENT, "INVALID_REQUEST"); }
    public static StatusRuntimeException failure(Status status, String reason) {
        return GrpcErrors.failure(status, reason, reason);
    }
}
