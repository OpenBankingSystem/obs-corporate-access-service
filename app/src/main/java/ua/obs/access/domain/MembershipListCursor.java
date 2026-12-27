package ua.obs.access.domain;

import static ua.obs.access.AccessValidation.invalid;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Administrative pagination cursor; query binding does not replace workload authorization. */
final class MembershipListCursor {
    private static final byte[] CONTEXT = "obs-corporate-access:administrative-memberships:v1".getBytes(StandardCharsets.UTF_8);
    private static final int PAYLOAD_LENGTH = 63;
    private final SecretKeySpec key;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    MembershipListCursor(String encodedKey, Clock clock) {
        byte[] decoded = Base64.getDecoder().decode(encodedKey);
        if (decoded.length != 32) throw new IllegalStateException("access.cursor-key must contain 32 bytes");
        this.key = new SecretKeySpec(decoded, "AES"); this.clock = clock;
    }
    UUID decode(String token, UUID user, UUID company, int size) {
        if (token.isEmpty()) return null;
        if (token.length() > 512) throw invalid();
        try {
            byte[] raw = Base64.getUrlDecoder().decode(token);
            if (raw.length != 12 + PAYLOAD_LENGTH + 16) throw invalid();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, raw, 0, 12)); cipher.updateAAD(CONTEXT);
            var payload = ByteBuffer.wrap(cipher.doFinal(raw, 12, raw.length - 12));
            if (payload.get() != 1 || !Objects.equals(user, readId(payload)) || !Objects.equals(company, readId(payload))
                    || payload.getInt() != size) throw invalid();
            UUID after = new UUID(payload.getLong(), payload.getLong());
            if (after.version() != 7 || after.variant() != 2 || payload.getLong() <= clock.instant().getEpochSecond()) throw invalid();
            return after;
        } catch (GeneralSecurityException | IllegalArgumentException e) { throw invalid(); }
    }
    String encode(UUID user, UUID company, int size, UUID after) {
        var payload = ByteBuffer.allocate(PAYLOAD_LENGTH).put((byte) 1);
        writeId(payload, user); writeId(payload, company);
        payload.putInt(size).putLong(after.getMostSignificantBits()).putLong(after.getLeastSignificantBits())
                .putLong(clock.instant().plusSeconds(900).getEpochSecond());
        byte[] nonce = new byte[12]; random.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce)); cipher.updateAAD(CONTEXT);
            byte[] encrypted = cipher.doFinal(payload.array());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(ByteBuffer.allocate(nonce.length + encrypted.length).put(nonce).put(encrypted).array());
        } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
    private static void writeId(ByteBuffer payload, UUID id) {
        payload.put((byte) (id == null ? 0 : 1)).putLong(id == null ? 0 : id.getMostSignificantBits()).putLong(id == null ? 0 : id.getLeastSignificantBits());
    }
    private static UUID readId(ByteBuffer payload) {
        byte present = payload.get(); long most = payload.getLong(), least = payload.getLong();
        if (present == 0 && most == 0 && least == 0) return null;
        if (present != 1) throw invalid();
        return new UUID(most, least);
    }
}
