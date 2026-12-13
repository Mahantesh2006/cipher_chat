package com.chat.realtime;

import com.chat.realtime.service.RedisMessagePublisher;
import com.chat.realtime.service.UserStatusService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.junit.jupiter.api.Assertions.*;

/** Requests the dashboard the way a browser does: over HTTP, with no Authorization header. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles({"test", "attack-lab"})
class AttackLabDashboardHttpTests {

    @Value("${local.server.port}")
    private int port;

    @MockitoBean
    private RedisMessagePublisher redisMessagePublisher;

    @MockitoBean
    private UserStatusService userStatusService;

    private HttpResponse<String> send(String method, String path) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                        .method(method, HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void dashboardPageOpensWithoutATokenSoTheUserCanLogIn() throws Exception {
        HttpResponse<String> page = send("GET", "/api/attack-lab/dashboard");
        assertEquals(200, page.statusCode());
        assertTrue(page.headers().firstValue("Content-Type").orElse("").startsWith("text/html"));
        assertTrue(page.body().contains("Live Attack Lab"));
        assertEquals("DENY", page.headers().firstValue("X-Frame-Options").orElse(null));
    }

    @ParameterizedTest
    @CsvSource({
            "GET,/api/attack-lab/db/messages", "GET,/api/attack-lab/db/bundles",
            "POST,/api/attack-lab/tamper/1", "POST,/api/attack-lab/replay/1",
            "POST,/api/attack-lab/swap-key/1", "POST,/api/attack-lab/test-session-key",
            "GET,/api/attack-lab/attacks/1", "POST,/api/attack-lab/dashboard",
            "GET,/api/attack-lab/dashboard/x", "GET,/api/messages/sync"
    })
    void everythingElseStillRequiresAToken(String method, String path) throws Exception {
        assertEquals(401, send(method, path).statusCode());
    }
}
