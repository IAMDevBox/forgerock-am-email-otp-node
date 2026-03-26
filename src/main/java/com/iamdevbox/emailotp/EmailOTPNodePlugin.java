package com.iamdevbox.emailotp;

import com.google.inject.AbstractModule;
import com.google.inject.multibindings.MapBinder;
import org.forgerock.openam.auth.node.api.Node;
import org.forgerock.openam.plugins.AmPlugin;
import org.forgerock.openam.plugins.PluginException;
import org.forgerock.openam.sm.annotations.adapters.Password;

import java.util.Collections;
import java.util.Map;

/**
 * ForgeRock AM Plugin entry point — registers the Email OTP node.
 *
 * <p>This class is referenced in:
 * <pre>src/main/resources/META-INF/services/org.forgerock.openam.plugins.AmPlugin</pre>
 *
 * <p>Full tutorial: https://iamdevbox.com/posts/building-an-email-otp-node-hotp-example-and-email-sending-configuration-in-forgerock-am/
 */
public class EmailOTPNodePlugin implements AmPlugin {

    /** Plugin version — increment on breaking changes. */
    static final String PLUGIN_VERSION = "1.0.0";

    @Override
    public String getPluginVersion() {
        return PLUGIN_VERSION;
    }

    @Override
    public void onInstall() throws PluginException {
        // No schema changes required for this plugin
    }

    @Override
    public void onStartup() throws PluginException {
        // Warm-up / validation could go here
    }

    @Override
    public Map<Class<? extends Node>, Integer> getAuthNodes() {
        return Collections.singletonMap(EmailOTPNode.class, 1);
    }

    /**
     * Guice module — binds SMTP configuration values from environment variables.
     *
     * <p>In production, store credentials in AM's secret stores or set them as
     * environment variables on the AM pod/container. Never hardcode passwords.
     *
     * <p>Env vars expected:
     * <ul>
     *   <li>{@code SMTP_HOST}     — e.g., smtp.example.com</li>
     *   <li>{@code SMTP_PORT}     — e.g., 587</li>
     *   <li>{@code SMTP_USERNAME} — SMTP account username</li>
     *   <li>{@code SMTP_PASSWORD} — SMTP account password</li>
     *   <li>{@code SMTP_TLS}      — true or false</li>
     *   <li>{@code SMTP_FROM}     — From address, e.g., noreply@example.com</li>
     * </ul>
     */
    public static class GuiceModule extends AbstractModule {

        @Override
        protected void configure() {
            // Bind node
            MapBinder<Class<? extends Node>, Node.Metadata> nodeMetadata =
                MapBinder.newMapBinder(binder(), new com.google.inject.TypeLiteral<Class<? extends Node>>() {},
                    new com.google.inject.TypeLiteral<Node.Metadata>() {});
            nodeMetadata.addBinding(EmailOTPNode.class)
                .toInstance(EmailOTPNode.class.getAnnotation(Node.Metadata.class));

            // Bind SMTP config from environment variables (use AM Secret Store in production)
            bind(String.class).annotatedWith(com.google.inject.name.Names.named("smtp.host"))
                .toProvider(() -> System.getenv().getOrDefault("SMTP_HOST", "smtp.example.com"));
            bind(String.class).annotatedWith(com.google.inject.name.Names.named("smtp.port"))
                .toProvider(() -> System.getenv().getOrDefault("SMTP_PORT", "587"));
            bind(String.class).annotatedWith(com.google.inject.name.Names.named("smtp.username"))
                .toProvider(() -> System.getenv().getOrDefault("SMTP_USERNAME", ""));
            bind(String.class).annotatedWith(com.google.inject.name.Names.named("smtp.password"))
                .toProvider(() -> System.getenv().getOrDefault("SMTP_PASSWORD", ""));
            bind(String.class).annotatedWith(com.google.inject.name.Names.named("smtp.tls"))
                .toProvider(() -> System.getenv().getOrDefault("SMTP_TLS", "true"));
            bind(String.class).annotatedWith(com.google.inject.name.Names.named("smtp.from"))
                .toProvider(() -> System.getenv().getOrDefault("SMTP_FROM", "noreply@example.com"));
        }
    }
}
