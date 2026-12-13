package com.chat.realtime;

import com.chat.realtime.service.RedisMessagePublisher;
import com.chat.realtime.service.UserStatusService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Uses a real server because MockMvc skips the /error dispatch that can turn a 404 into a 401. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class HttpErrorStatusTests {

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private RedisMessagePublisher redisMessagePublisher;

    @MockitoBean
    private UserStatusService userStatusService;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
    }

    @Test
    void missingAttackLabIs404WhenLoggedInAnd401Otherwise() throws Exception {
        String credentials = "{\"username\":\"http_" + System.nanoTime() + "\",\"password\":\"StrongPass!123\"}";
        String body = http.send(request("/api/auth/register").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(credentials)).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        String token = objectMapper.readTree(body).get("token").asText();

        assertEquals(404, http.send(request("/api/attack-lab/dashboard")
                .header("Authorization", "Bearer " + token).build(), HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(401, http.send(request("/api/attack-lab/dashboard").build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
    }
}
