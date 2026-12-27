package ua.obs.access.domain;

import static ua.obs.access.AccessValidation.invalid;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Authenticated keyset cursor bound to user and page size, never an access token. */
final class ProfileCursor {
    private static final byte[] CONTEXT = "obs-corporate-access:profiles:v1".getBytes(StandardCharsets.UTF_8);
    private static final int PAYLOAD_LENGTH = 45;
    private final SecretKeySpec key;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    ProfileCursor(String encodedKey, Clock clock) {
        byte[] decoded;
        try { decoded = Base64.getDecoder().decode(encodedKey); }
        catch (IllegalArgumentException e) { throw new IllegalStateException("access.cursor-key must be a base64 encoded 32-byte key"); }
        if (decoded.length != 32) throw new IllegalStateException("access.cursor-key must contain 32 bytes");
        this.key = new SecretKeySpec(decoded, "AES");
        this.clock = clock;
    }

    UUID decode(String token, UUID user, int pageSize) {
        if (token.isEmpty()) return null;
        if (token.length() > 512) throw invalid();
        try {
            byte[] envelope = Base64.getUrlDecoder().decode(token);
            if (envelope.length != 12 + PAYLOAD_LENGTH + 16) throw invalid();
            byte[] nonce = new byte[12];
            System.arraycopy(envelope, 0, nonce, 0, nonce.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            cipher.updateAAD(CONTEXT);
            ByteBuffer payload = ByteBuffer.wrap(cipher.doFinal(envelope, 12, envelope.length - 12));
            if (payload.get() != 1) throw invalid();
            UUID boundUser = new UUID(payload.getLong(), payload.getLong());
            int boundPageSize = payload.getInt();
            UUID after = new UUID(payload.getLong(), payload.getLong());
            long expires = payload.getLong();
            if (!user.equals(boundUser) || pageSize != boundPageSize || expires <= clock.instant().getEpochSecond()) throw invalid();
            return after;
        } catch (GeneralSecurityException | IllegalArgumentException e) { throw invalid(); }
    }

    String encode(UUID user, int pageSize, UUID after) {
        ByteBuffer payload = ByteBuffer.allocate(PAYLOAD_LENGTH);
        payload.put((byte) 1).putLong(user.getMostSignificantBits()).putLong(user.getLeastSignificantBits())
                .putInt(pageSize).putLong(after.getMostSignificantBits()).putLong(after.getLeastSignificantBits())
                .putLong(clock.instant().plusSeconds(15 * 60).getEpochSecond());
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            cipher.updateAAD(CONTEXT);
            byte[] encrypted = cipher.doFinal(payload.array());
            ByteBuffer envelope = ByteBuffer.allocate(nonce.length + encrypted.length).put(nonce).put(encrypted);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(envelope.array());
        } catch (GeneralSecurityException e) { throw new IllegalStateException("Cursor encryption failed", e); }
    }
}
