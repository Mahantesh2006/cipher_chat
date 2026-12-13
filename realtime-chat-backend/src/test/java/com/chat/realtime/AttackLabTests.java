package com.chat.realtime;

import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.model.UserKeyBundle;
import com.chat.realtime.repository.ChatMessageRepository;
import com.chat.realtime.repository.UserKeyBundleRepository;
import com.chat.realtime.service.ChatMessageService;
import com.chat.realtime.service.RedisMessagePublisher;
import com.chat.realtime.service.UserStatusService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.Ed25519Sign;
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
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Map;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.*;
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

    @Autowired
    private ChatMessageService chatMessageService;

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
                .senderId(1L).recipientId(2L).content(env1).clientMessageId("lab-" + System.nanoTime())
                .status(ChatMessage.MessageStatus.SENT)
                .messageType(ChatMessage.MessageType.TEXT)
                .createdAt(LocalDateTime.now().minusMinutes(1)).build());
        ChatMessage m2 = messageRepository.save(ChatMessage.builder()
                .senderId(1L).recipientId(2L).content(env2).clientMessageId("lab-" + System.nanoTime())
                .status(ChatMessage.MessageStatus.DELIVERED)
                .messageType(ChatMessage.MessageType.TEXT)
                .createdAt(LocalDateTime.now().minusMinutes(1)).build());

        Ed25519Sign.KeyPair identity = Ed25519Sign.KeyPair.newKeyPair();
        byte[] signature = new Ed25519Sign(identity.getPrivateKey()).sign(Base64.getDecoder().decode(dhPub));
        keyBundleRepository.save(UserKeyBundle.builder()
                .userId(2L)
                .identityKeyEd25519Pub(Base64.getEncoder().encodeToString(identity.getPublicKey()))
                .identityKeyX25519Pub("xPub")
                .signedPreKeyId(1L)
                .signedPreKeyPub(dhPub)
                .signedPreKeySignature(Base64.getEncoder().encodeToString(signature))
                .updatedAt(LocalDateTime.now())
                .build());

        // 1. Read DB
        mockMvc.perform(get("/api/attack-lab/db/messages")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(2))))
                .andExpect(jsonPath("$[0].id").value(m2.getId()));

        // 2. Test exported session key: decrypts ONLY m1, NOT m2 (forward secrecy)
        mockMvc.perform(post("/api/attack-lab/test-session-key")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                Map.of("exportedKeyB64", Base64.getEncoder().encodeToString(msgKey1)))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.messagesDecrypted").value(1))
                .andExpect(jsonPath("$.decryptedMessageIds[0]").value(m1.getId()));

        // 3. Replay: the verdict comes from the receipts processed by the real message service
        long replayId = attack("replay/" + m2.getId(), token, "REPLAY_MESSAGE", "VERIFYING");
        expectAttack(replayId, token, "VERIFYING", 0);
        chatMessageService.updateMessageStatus(m2.getId(), ChatMessage.MessageStatus.DELIVERED, 2L);
        expectAttack(replayId, token, "VERIFYING", 1);
        chatMessageService.updateMessageStatus(m2.getId(), ChatMessage.MessageStatus.DELIVERED, 2L);
        expectAttack(replayId, token, "COMPLETE", 2)
                .andExpect(jsonPath("$.result").value("ACCEPTED"));

        // A receipt forged by someone other than the recipient is not counted
        long secondReplay = attack("replay/" + m2.getId(), token, "REPLAY_MESSAGE", "VERIFYING");
        assertThrows(ResponseStatusException.class, () ->
                chatMessageService.updateMessageStatus(m2.getId(), ChatMessage.MessageStatus.DELIVERED, 1L));
        expectAttack(secondReplay, token, "VERIFYING", 0);

        // 4. Tamper with an undelivered message: the recipient fetches the altered copy
        long tamperId = attack("tamper/" + m1.getId(), token, "CIPHERTEXT_TAMPER", "WAITING_FOR_RECIPIENT");
        String fetched = chatMessageService.getPendingMessagesSince(2L, m1.getId() - 1).get(0).getContent();
        assertNotEquals(env1, fetched);
        assertEquals(env1, messageRepository.findById(m1.getId()).orElseThrow().getContent());
        expectAttack(tamperId, token, "VERIFYING", 0);

        // 5. Swap public key: verified against a genuinely signed bundle
        mockMvc.perform(post("/api/attack-lab/swap-key/2")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attack").value("PUBLIC_KEY_SWAP"))
                .andExpect(jsonPath("$.signatureValidBefore").value(true))
                .andExpect(jsonPath("$.signatureValidAfter").value(false))
                .andExpect(jsonPath("$.result").value("REJECTED"));

        // The stored key is already bad, so a second swap proves nothing
        mockMvc.perform(post("/api/attack-lab/swap-key/2")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.result").value("INCONCLUSIVE"));

        mockMvc.perform(get("/api/attack-lab/attacks/999999")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isNotFound());
    }

    private long attack(String path, String token, String attack, String state) throws Exception {
        String body = mockMvc.perform(post("/api/attack-lab/" + path).header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attack").value(attack))
                .andExpect(jsonPath("$.state").value(state))
                .andExpect(jsonPath("$.result").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(body).get("attackId").asLong();
    }

    private ResultActions expectAttack(long id, String token, String state, int receipts) throws Exception {
        return mockMvc.perform(get("/api/attack-lab/attacks/" + id).header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value(state))
                .andExpect(jsonPath("$.deliveryReceipts").value(receipts));
    }
}
