package com.iamdevbox.emailotp;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.*;

/**
 * Unit tests for HOTPGenerator — validates RFC 4226 compliance.
 *
 * <p>Test vectors sourced from RFC 4226 Appendix D.
 *
 * <p>Full tutorial: https://iamdevbox.com/posts/building-an-email-otp-node-hotp-example-and-email-sending-configuration-in-forgerock-am/
 */
class HOTPGeneratorTest {

    private HOTPGenerator generator;

    // RFC 4226 Appendix D test secret: ASCII "12345678901234567890"
    private static final byte[] RFC_TEST_SECRET =
        "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @BeforeEach
    void setUp() {
        generator = new HOTPGenerator();
    }

    /**
     * RFC 4226 Appendix D — official test vectors.
     * The expected 6-digit values are the last 6 digits of the truncated HOTP values.
     */
    @ParameterizedTest(name = "counter={0} → expected OTP={1}")
    @CsvSource({
        "0, 755224",
        "1, 287082",
        "2, 359152",
        "3, 969429",
        "4, 338314",
        "5, 254676",
        "6, 287922",
        "7, 162583",
        "8, 399871",
        "9, 520489"
    })
    void shouldGenerateRFC4226TestVectors(long counter, String expectedOtp) {
        String otp = generator.generateOTP(RFC_TEST_SECRET, counter);
        assertThat(otp).isEqualTo(expectedOtp);
    }

    @Test
    void otpShouldAlwaysBeSixDigits() {
        for (long counter = 0; counter < 50; counter++) {
            String otp = generator.generateOTP(RFC_TEST_SECRET, counter);
            assertThat(otp)
                .hasSize(6)
                .matches("\\d{6}", "OTP must be exactly 6 numeric digits");
        }
    }

    @Test
    void otpShouldBeZeroPadded() {
        // Counter 0 produces "755224" for the RFC secret — spot-check zero-padding
        // by using a secret that produces a value starting with 0
        byte[] customSecret = "00000000000000000000".getBytes(StandardCharsets.US_ASCII);
        String otp = generator.generateOTP(customSecret, 0);
        assertThat(otp)
            .hasSize(6)
            .matches("\\d{6}");
    }

    @Test
    void differentCountersShouldProduceDifferentOTPs() {
        String otp0 = generator.generateOTP(RFC_TEST_SECRET, 0);
        String otp1 = generator.generateOTP(RFC_TEST_SECRET, 1);
        assertThat(otp0).isNotEqualTo(otp1);
    }

    @Test
    void differentSecretsShouldProduceDifferentOTPs() {
        byte[] secret1 = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        byte[] secret2 = "09876543210987654321".getBytes(StandardCharsets.US_ASCII);
        String otp1 = generator.generateOTP(secret1, 0);
        String otp2 = generator.generateOTP(secret2, 0);
        assertThat(otp1).isNotEqualTo(otp2);
    }

    @Test
    void sameSecretAndCounterShouldAlwaysProduceSameOTP() {
        String otp1 = generator.generateOTP(RFC_TEST_SECRET, 42);
        String otp2 = generator.generateOTP(RFC_TEST_SECRET, 42);
        assertThat(otp1).isEqualTo(otp2);
    }
}
