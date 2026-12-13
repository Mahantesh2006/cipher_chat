package com.chat.realtime.config;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Hosting providers such as Render expose PostgreSQL as
 * {@code postgresql://user:password@host:port/db}, which the JDBC driver rejects.
 * Converts that form into Spring datasource properties.
 */
public final class DatabaseUrls {

    private DatabaseUrls() {}

    /** Returns the properties to set, or an empty map if the URL is absent or already a JDBC URL. */
    public static Map<String, String> toSpringProperties(String databaseUrl) {
        Map<String, String> props = new LinkedHashMap<>();
        if (databaseUrl == null) {
            return props;
        }
        String raw = databaseUrl.trim();
        if (!raw.startsWith("postgres://") && !raw.startsWith("postgresql://")) {
            return props;
        }

        URI uri = URI.create(raw);
        StringBuilder jdbc = new StringBuilder("jdbc:postgresql://").append(uri.getHost());
        if (uri.getPort() != -1) {
            jdbc.append(':').append(uri.getPort());
        }
        jdbc.append(uri.getRawPath());
        if (uri.getRawQuery() != null) {
            jdbc.append('?').append(uri.getRawQuery());
        }
        props.put("spring.datasource.url", jdbc.toString());

        String userInfo = uri.getRawUserInfo();
        if (userInfo != null) {
            String[] parts = userInfo.split(":", 2);
            props.put("spring.datasource.username", decode(parts[0]));
            if (parts.length == 2) {
                props.put("spring.datasource.password", decode(parts[1]));
            }
        }
        return props;
    }

    private static String decode(String s) {
        // URLDecoder treats '+' as a space, but '+' is literal in the userinfo part of a URI
        return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
    }
}
