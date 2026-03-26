package com.iamdevbox.emailotp;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

/**
 * HOTP (HMAC-Based One-Time Password) generator — RFC 4226 compliant.
 *
 * <p>Generates time-independent OTPs based on a shared secret key and
 * an incrementing counter. Each OTP is valid for exactly one use.
 *
 * <p>Full tutorial: https://iamdevbox.com/posts/building-an-email-otp-node-hotp-example-and-email-sending-configuration-in-forgerock-am/
 */
public class HOTPGenerator {

    private static final String HMAC_SHA1_ALGORITHM = "HmacSHA1";

    /**
     * Generate a 6-digit HOTP value.
     *
     * @param secretKeyBytes the shared secret (Base32-decoded bytes)
     * @param counter        the current HOTP counter value for this user
     * @return a zero-padded 6-digit OTP string (e.g., "047382")
     */
    public String generateOTP(byte[] secretKeyBytes, long counter) {
        byte[] hash = computeHmacSHA1(secretKeyBytes, longToBytes(counter));

        // Dynamic truncation: use low-order nibble of last byte as offset
        int offset = hash[hash.length - 1] & 0x0F;

        // Extract 4 bytes starting at offset, mask high bit
        long truncatedHash = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);

        long otp = truncatedHash % 1_000_000;
        return String.format("%06d", otp);
    }

    /**
     * Compute HMAC-SHA1 — the core of RFC 4226 HOTP.
     */
    private byte[] computeHmacSHA1(byte[] keyBytes, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_SHA1_ALGORITHM);
            mac.init(new SecretKeySpec(keyBytes, HMAC_SHA1_ALGORITHM));
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HMAC-SHA1 computation failed", e);
        }
    }

    /**
     * Encode counter as big-endian 8-byte array (RFC 4226 §5).
     */
    private byte[] longToBytes(long value) {
        return new byte[]{
            (byte) (value >> 56),
            (byte) (value >> 48),
            (byte) (value >> 40),
            (byte) (value >> 32),
            (byte) (value >> 24),
            (byte) (value >> 16),
            (byte) (value >> 8),
            (byte) value
        };
    }
}
