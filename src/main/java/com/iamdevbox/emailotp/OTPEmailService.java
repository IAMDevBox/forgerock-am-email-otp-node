package com.iamdevbox.emailotp;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.inject.Inject;
import javax.inject.Named;
import javax.mail.*;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
import java.util.Properties;

/**
 * Sends OTP emails via SMTP using JavaMail with TLS/SSL support.
 *
 * <p>Configuration is injected from ForgeRock AM's server SMTP settings
 * or via Guice named bindings (see {@code EmailOTPNodePlugin}).
 *
 * <p>Full tutorial: https://iamdevbox.com/posts/building-an-email-otp-node-hotp-example-and-email-sending-configuration-in-forgerock-am/
 */
public class OTPEmailService {

    private static final Logger logger = LoggerFactory.getLogger(OTPEmailService.class);

    private final String smtpHost;
    private final int    smtpPort;
    private final String smtpUsername;
    private final String smtpPassword;
    private final boolean useTLS;
    private final String fromAddress;

    @Inject
    public OTPEmailService(
            @Named("smtp.host")     String smtpHost,
            @Named("smtp.port")     String smtpPortStr,
            @Named("smtp.username") String smtpUsername,
            @Named("smtp.password") String smtpPassword,
            @Named("smtp.tls")      String useTls,
            @Named("smtp.from")     String fromAddress) {
        this.smtpHost     = smtpHost;
        this.smtpPort     = Integer.parseInt(smtpPortStr);
        this.smtpUsername = smtpUsername;
        this.smtpPassword = smtpPassword;
        this.useTLS       = Boolean.parseBoolean(useTls);
        this.fromAddress  = fromAddress;
    }

    /**
     * Send an email with the OTP to the given recipient.
     *
     * @param to      recipient email address
     * @param subject email subject
     * @param body    plain-text email body
     * @throws MessagingException if delivery fails
     */
    public void send(String to, String subject, String body) throws MessagingException {
        Session session = createSession();

        MimeMessage message = new MimeMessage(session);
        message.setFrom(new InternetAddress(fromAddress));
        message.setRecipients(Message.RecipientType.TO, InternetAddress.parse(to));
        message.setSubject(subject, "UTF-8");
        message.setText(body, "UTF-8");

        Transport.send(message);
        logger.debug("OTP email dispatched via {}:{}", smtpHost, smtpPort);
    }

    private Session createSession() {
        Properties props = new Properties();
        props.put("mail.smtp.host", smtpHost);
        props.put("mail.smtp.port", String.valueOf(smtpPort));
        props.put("mail.smtp.auth", "true");

        if (useTLS) {
            props.put("mail.smtp.starttls.enable", "true");
            props.put("mail.smtp.starttls.required", "true");
        }

        Authenticator auth = new Authenticator() {
            @Override
            protected PasswordAuthentication getPasswordAuthentication() {
                return new PasswordAuthentication(smtpUsername, smtpPassword);
            }
        };

        return Session.getInstance(props, auth);
    }
}
