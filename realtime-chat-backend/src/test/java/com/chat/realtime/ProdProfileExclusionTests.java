package com.chat.realtime;

import com.chat.realtime.service.RedisMessagePublisher;
import com.chat.realtime.service.UserStatusService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "DATABASE_URL=jdbc:h2:mem:prod_test;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "DATABASE_USERNAME=sa",
        "DATABASE_PASSWORD=",
        "REDIS_URL=redis://localhost:6379",
        "JWT_SECRET=prod-test-secret-must-be-at-least-32-characters-long!"
})
@AutoConfigureMockMvc
@ActiveProfiles({"test", "attack-lab", "prod"}) // prod must win even if the lab is enabled by mistake
class ProdProfileExclusionTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ApplicationContext context;

    @MockitoBean
    private RedisMessagePublisher redisMessagePublisher;

    @MockitoBean
    private UserStatusService userStatusService;

    @Test
    void attackLabIsCompletelyExcludedInProdProfile() throws Exception {
        MvcResult res = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                Map.of("username", "prod_user_" + System.nanoTime(), "password", "StrongPass!123"))))
                .andExpect(status().isOk())
                .andReturn();
        String token = objectMapper.readTree(res.getResponse().getContentAsString()).get("token").asText();

        mockMvc.perform(get("/api/attack-lab/db/messages")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/api/attack-lab/dashboard")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isNotFound());

        // Without a token the page must not open either
        mockMvc.perform(get("/api/attack-lab/dashboard"))
                .andExpect(status().isUnauthorized());

        for (String bean : context.getBeanDefinitionNames()) {
            Class<?> type = context.getType(bean);
            assertFalse(type != null && type.getName().startsWith("com.chat.realtime.attacklab"), bean);
        }
    }
}
