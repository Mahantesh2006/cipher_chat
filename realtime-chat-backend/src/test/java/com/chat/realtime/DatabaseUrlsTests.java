package com.chat.realtime;

import com.chat.realtime.config.DatabaseUrls;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class DatabaseUrlsTests {

    @Test
    void convertsProviderUrlToJdbcAndExtractsCredentials() {
        Map<String, String> props = DatabaseUrls.toSpringProperties(
                "postgresql://chatuser:p%40ss+word@dpg-abc-a:5432/chatdb?sslmode=require");
        assertEquals("jdbc:postgresql://dpg-abc-a:5432/chatdb?sslmode=require", props.get("spring.datasource.url"));
        assertEquals("chatuser", props.get("spring.datasource.username"));
        assertEquals("p@ss+word", props.get("spring.datasource.password"));
    }

    @Test
    void handlesPostgresSchemeWithoutPort() {
        assertEquals("jdbc:postgresql://host/db",
                DatabaseUrls.toSpringProperties("postgres://u:p@host/db").get("spring.datasource.url"));
    }

    @Test
    void leavesJdbcAndMissingUrlsAlone() {
        assertTrue(DatabaseUrls.toSpringProperties("jdbc:postgresql://localhost:5432/chatdb").isEmpty());
        assertTrue(DatabaseUrls.toSpringProperties(null).isEmpty());
    }
}
