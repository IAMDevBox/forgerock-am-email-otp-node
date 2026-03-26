package com.iamdevbox.emailotp;

import com.google.inject.assistedinject.Assisted;
import com.sun.identity.authentication.callbacks.HiddenValueCallback;
import com.sun.identity.authentication.callbacks.PasswordCallback;
import org.forgerock.json.JsonValue;
import org.forgerock.openam.auth.node.api.*;
import org.forgerock.openam.core.realms.Realm;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.inject.Inject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.NameCallback;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

/**
 * ForgeRock AM Authentication Node — Email OTP via HOTP (RFC 4226).
 *
 * <p>Two-phase node:
 * <ol>
 *   <li><b>Send phase</b>: Generates HOTP, sends it to user's email, stores it in shared state.</li>
 *   <li><b>Verify phase</b>: Validates the OTP entered by the user.</li>
 * </ol>
 *
 * <p>Full tutorial: https://iamdevbox.com/posts/building-an-email-otp-node-hotp-example-and-email-sending-configuration-in-forgerock-am/
 * <p>Companion repo: https://github.com/IAMDevBox/forgerock-am-email-otp-node
 */
@Node.Metadata(
    outcomeProvider = AbstractDecisionNode.OutcomeProvider.class,
    configClass = EmailOTPNode.Config.class,
    tags = {"multi-factor authentication", "one-time password", "email"}
)
public class EmailOTPNode extends AbstractDecisionNode {

    private static final Logger logger = LoggerFactory.getLogger(EmailOTPNode.class);

    private static final String OTP_STATE_KEY      = "emailOtp";
    private static final String COUNTER_STATE_KEY  = "emailOtpCounter";
    private static final String ATTEMPTS_STATE_KEY = "emailOtpAttempts";
    private static final String OTP_FIELD_NAME     = "otp";

    private final Config config;
    private final HOTPGenerator hotpGenerator;
    private final OTPEmailService emailService;

    /**
     * Node configuration — set in ForgeRock AM console under Authentication > Nodes.
     */
    public interface Config {
        /** Maximum failed attempts before locking the node. */
        @Attribute(order = 100)
        default int maxAttempts() { return 3; }

        /** OTP validity window (number of counter steps to check forward). */
        @Attribute(order = 200)
        default int lookAheadWindow() { return 1; }

        /** Email subject line template. Use {realm} as a placeholder. */
        @Attribute(order = 300)
        default String emailSubject() { return "Your one-time password for {realm}"; }

        /** Email body template. Use {otp} as the OTP placeholder. */
        @Attribute(order = 400)
        default String emailBodyTemplate() {
            return "Your one-time password is: {otp}\n\nThis code expires after one use.";
        }
    }

    @Inject
    public EmailOTPNode(
            @Assisted Config config,
            @Assisted Realm realm,
            HOTPGenerator hotpGenerator,
            OTPEmailService emailService) {
        this.config        = config;
        this.hotpGenerator = hotpGenerator;
        this.emailService  = emailService;
    }

    @Override
    public Action process(TreeContext context) throws NodeProcessException {
        logger.debug("EmailOTPNode processing. hasCallbacks={}", context.hasCallbacks());

        JsonValue sharedState = context.sharedState;

        // --- VERIFY PHASE: OTP already in state, user submitted response ---
        Optional<String> storedOtp = Optional.ofNullable(sharedState.get(OTP_STATE_KEY).asString());
        if (storedOtp.isPresent() && context.hasCallbacks()) {
            return handleVerification(context, storedOtp.get());
        }

        // --- SEND PHASE: Generate OTP and email it ---
        return handleOTPSend(context);
    }

    // -------------------------------------------------------------------------
    // Send phase
    // -------------------------------------------------------------------------

    private Action handleOTPSend(TreeContext context) throws NodeProcessException {
        String username = context.sharedState.get(SharedStateConstants.USERNAME).asString();
        if (username == null || username.isEmpty()) {
            throw new NodeProcessException("Username not found in shared state");
        }

        String userEmail = resolveUserEmail(context, username);
        long counter     = resolveCounter(context);
        byte[] secret    = resolveSecret(context, username);

        String otp = hotpGenerator.generateOTP(secret, counter);
        logger.info("Generated HOTP for user={} counter={}", username, counter);

        sendEmailOTP(userEmail, otp, context);

        JsonValue updatedState = context.sharedState.copy()
                .put(OTP_STATE_KEY, otp)
                .put(COUNTER_STATE_KEY, counter + 1)
                .put(ATTEMPTS_STATE_KEY, 0);

        return Action.send(buildCallbacks()).replaceSharedState(updatedState).build();
    }

    private void sendEmailOTP(String email, String otp, TreeContext context) throws NodeProcessException {
        String realm   = context.sharedState.get(SharedStateConstants.REALM).asString();
        String subject = config.emailSubject().replace("{realm}", realm != null ? realm : "");
        String body    = config.emailBodyTemplate().replace("{otp}", otp);

        try {
            emailService.send(email, subject, body);
            logger.info("OTP email sent to={}", maskEmail(email));
        } catch (Exception e) {
            logger.error("Failed to send OTP email to={}", maskEmail(email), e);
            throw new NodeProcessException("Email delivery failed: " + e.getMessage(), e);
        }
    }

    // -------------------------------------------------------------------------
    // Verify phase
    // -------------------------------------------------------------------------

    private Action handleVerification(TreeContext context, String storedOtp) {
        int attempts = context.sharedState.get(ATTEMPTS_STATE_KEY).asInteger() + 1;

        Optional<String> submittedOtp = context.getCallbacks(PasswordCallback.class).stream()
                .findFirst()
                .map(cb -> new String(cb.getPassword()));

        if (submittedOtp.isEmpty()) {
            logger.warn("No OTP callback found in request");
            return goTo(false).build();
        }

        String entered = submittedOtp.get().trim();
        boolean valid  = storedOtp.equals(entered);

        if (valid) {
            logger.info("OTP verified successfully after {} attempt(s)", attempts);
            JsonValue cleanState = context.sharedState.copy()
                    .remove(OTP_STATE_KEY)
                    .remove(COUNTER_STATE_KEY)
                    .remove(ATTEMPTS_STATE_KEY);
            return goTo(true).replaceSharedState(cleanState).build();
        }

        if (attempts >= config.maxAttempts()) {
            logger.warn("OTP max attempts ({}) reached — locking", config.maxAttempts());
            return goTo(false).build();
        }

        logger.debug("OTP mismatch, attempt={}/{}", attempts, config.maxAttempts());
        JsonValue updatedState = context.sharedState.copy().put(ATTEMPTS_STATE_KEY, attempts);
        return Action.send(buildCallbacks()).replaceSharedState(updatedState).build();
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private List<Callback> buildCallbacks() {
        PasswordCallback otpInput = new PasswordCallback("Enter your one-time password", false);
        HiddenValueCallback hiddenField = new HiddenValueCallback(OTP_FIELD_NAME, "false");
        return Arrays.asList(otpInput, hiddenField);
    }

    private String resolveUserEmail(TreeContext context, String username) throws NodeProcessException {
        // Check shared state first (set by prior node such as LDAP/IDM profile node)
        String email = context.sharedState.get("email").asString();
        if (email != null && !email.isEmpty()) {
            return email;
        }
        throw new NodeProcessException(
            "Email not found in shared state for user: " + username +
            ". Ensure a profile attribute node runs before EmailOTPNode.");
    }

    private long resolveCounter(TreeContext context) {
        JsonValue counterVal = context.sharedState.get(COUNTER_STATE_KEY);
        return counterVal.isNull() ? 0L : counterVal.asLong();
    }

    private byte[] resolveSecret(TreeContext context, String username) throws NodeProcessException {
        // Retrieve Base64-encoded HOTP secret stored in user profile (attribute: hotpSecret)
        JsonValue secretVal = context.sharedState.get("hotpSecret");
        if (secretVal.isNull() || secretVal.asString().isEmpty()) {
            throw new NodeProcessException(
                "HOTP secret not found for user: " + username +
                ". Store a Base64-encoded secret in the 'hotpSecret' LDAP attribute.");
        }
        return Base64.getDecoder().decode(secretVal.asString());
    }

    /** Mask email for safe logging: user@example.com → u***@example.com */
    private String maskEmail(String email) {
        if (email == null || !email.contains("@")) return "****";
        int atIdx = email.indexOf('@');
        return email.charAt(0) + "***" + email.substring(atIdx);
    }
}
