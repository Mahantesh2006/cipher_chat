package com.chat.realtime;

import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.model.UserKeyBundle;
import com.chat.realtime.repository.ChatMessageRepository;
import com.chat.realtime.repository.UserKeyBundleRepository;
import com.chat.realtime.service.RedisMessagePublisher;
import com.chat.realtime.service.UserStatusService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.X25519;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Map;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"test", "attack-lab"})
class AttackLabTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ChatMessageRepository messageRepository;

    @Autowired
    private UserKeyBundleRepository keyBundleRepository;

    @MockitoBean
    private RedisMessagePublisher redisMessagePublisher;

    @MockitoBean
    private UserStatusService userStatusService;

    private String registerAndGetToken(String username) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                Map.of("username", username, "password", "TestPass!123"))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("token").asText();
    }

    @Test
    void liveAttackLabEndpointsExecuteRealAttacks() throws Exception {
        String token = registerAndGetToken("lab_tester_" + System.nanoTime());

        // Create a real AES-256-GCM encrypted envelope in the DB
        byte[] msgKey1 = new byte[32];
        byte[] msgKey2 = new byte[32];
        new SecureRandom().nextBytes(msgKey1);
        new SecureRandom().nextBytes(msgKey2);

        String dhPub = Base64.getEncoder().encodeToString(X25519.publicFromPrivate(X25519.generatePrivateKey()));
        byte[] aad1 = ("CipherLab_v1|1|2|0|" + dhPub).getBytes(StandardCharsets.UTF_8);
        byte[] aad2 = ("CipherLab_v1|1|2|1|" + dhPub).getBytes(StandardCharsets.UTF_8);

        String ct1 = Base64.getEncoder().encodeToString(
                new AesGcmJce(msgKey1).encrypt("AttackLab Secret 1".getBytes(StandardCharsets.UTF_8), aad1));
        String ct2 = Base64.getEncoder().encodeToString(
                new AesGcmJce(msgKey2).encrypt("AttackLab Secret 2".getBytes(StandardCharsets.UTF_8), aad2));

        String env1 = objectMapper.writeValueAsString(Map.of(
                "v", 1,
                "header", Map.of("dhPub", dhPub, "pn", 0, "n", 0),
                "ciphertext", ct1));
        String env2 = objectMapper.writeValueAsString(Map.of(
                "v", 1,
                "header", Map.of("dhPub", dhPub, "pn", 0, "n", 1),
                "ciphertext", ct2));

        ChatMessage m1 = messageRepository.save(ChatMessage.builder()
                .senderId(1L).recipientId(2L).content(env1)
                .status(ChatMessage.MessageStatus.SENT)
                .messageType(ChatMessage.MessageType.TEXT)
                .createdAt(LocalDateTime.now()).build());
        ChatMessage m2 = messageRepository.save(ChatMessage.builder()
                .senderId(1L).recipientId(2L).content(env2)
                .status(ChatMessage.MessageStatus.SENT)
                .messageType(ChatMessage.MessageType.TEXT)
                .createdAt(LocalDateTime.now()).build());

        keyBundleRepository.save(UserKeyBundle.builder()
                .userId(2L)
                .identityKeyEd25519Pub("edPub")
                .identityKeyX25519Pub("xPub")
                .signedPreKeyId(1L)
                .signedPreKeyPub(dhPub)
                .signedPreKeySignature("sig")
                .updatedAt(LocalDateTime.now())
                .build());

        // 1. Read DB
        mockMvc.perform(get("/api/attack-lab/db/messages")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(2))));

        // 2. Test exported session key: decrypts ONLY m1, NOT m2 (forward secrecy)
        mockMvc.perform(post("/api/attack-lab/test-session-key")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                Map.of("exportedKeyB64", Base64.getEncoder().encodeToString(msgKey1)))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.messagesDecrypted").value(1))
                .andExpect(jsonPath("$.decryptedMessageIds[0]").value(m1.getId()));

        // 3. Replay message
        mockMvc.perform(post("/api/attack-lab/replay/" + m2.getId())
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attack").value("REPLAY_MESSAGE"));

        // 4. Tamper message
        mockMvc.perform(post("/api/attack-lab/tamper/" + m1.getId())
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attack").value("CIPHERTEXT_TAMPER"));

        // 5. Swap public key
        mockMvc.perform(post("/api/attack-lab/swap-key/2")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attack").value("PUBLIC_KEY_SWAP"));
    }
}
