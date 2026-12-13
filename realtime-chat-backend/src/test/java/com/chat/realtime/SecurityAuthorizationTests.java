package com.chat.realtime;

import com.chat.realtime.config.JwtChannelInterceptor;
import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.repository.ChatMessageRepository;
import com.chat.realtime.repository.UserRepository;
import com.chat.realtime.dto.ChatMessageDto;
import com.chat.realtime.service.ChatMessageService;
import com.chat.realtime.service.RedisMessagePublisher;
import com.chat.realtime.service.UserStatusService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.MessageBuilder;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.HashMap;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityAuthorizationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JwtChannelInterceptor jwtChannelInterceptor;

    @Autowired
    private ChatMessageRepository chatMessageRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private ChatMessageService chatMessageService;

    @MockitoBean
    private RedisMessagePublisher redisMessagePublisher;

    @MockitoBean
    private UserStatusService userStatusService;

    private record AuthInfo(Long id, String username, String token) {}

    private AuthInfo registerUser(String username) throws Exception {
        String body = objectMapper.writeValueAsString(
                java.util.Map.of("username", username, "password", "StrongPass!123"));
        MvcResult result = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        return new AuthInfo(json.get("id").asLong(), json.get("username").asText(), json.get("token").asText());
    }

    @Test
    void unauthenticatedRequestsAreRejected() throws Exception {
        mockMvc.perform(get("/api/messages/1/2")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/messages/sync")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/friends/pending/1")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/keys/bundle/1")).andExpect(status().isUnauthorized());
    }

    @Test
    void idorOnChatHistoryAndFriendsIsBlocked() throws Exception {
        AuthInfo alice = registerUser("sec_alice_" + System.nanoTime());
        AuthInfo bob = registerUser("sec_bob_" + System.nanoTime());
        AuthInfo eve = registerUser("sec_eve_" + System.nanoTime());

        // Eve cannot read Alice <-> Bob chat history
        mockMvc.perform(get("/api/messages/" + alice.id() + "/" + bob.id())
                        .header("Authorization", "Bearer " + eve.token()))
                .andExpect(status().isForbidden());

        // Alice can read Alice <-> Bob chat history
        mockMvc.perform(get("/api/messages/" + alice.id() + "/" + bob.id())
                        .header("Authorization", "Bearer " + alice.token()))
                .andExpect(status().isOk());

        // Eve cannot read Alice's pending friend requests
        mockMvc.perform(get("/api/friends/pending/" + alice.id())
                        .header("Authorization", "Bearer " + eve.token()))
                .andExpect(status().isForbidden());
    }

    @Test
    void stompSubscribeToAnotherUsersTopicIsBlocked() throws Exception {
        AuthInfo alice = registerUser("stomp_alice_" + System.nanoTime());
        AuthInfo eve = registerUser("stomp_eve_" + System.nanoTime());

        MessageChannel dummyChannel = (msg, timeout) -> true;

        // 1. Connect as Eve
        StompHeaderAccessor connectAccessor = StompHeaderAccessor.create(StompCommand.CONNECT);
        connectAccessor.setNativeHeader("Authorization", "Bearer " + eve.token());
        connectAccessor.setSessionAttributes(new HashMap<>());
        connectAccessor.setLeaveMutable(true);
        Message<?> connectMsg = MessageBuilder.createMessage(new byte[0], connectAccessor.getMessageHeaders());
        jwtChannelInterceptor.preSend(connectMsg, dummyChannel);
        assertNotNull(connectAccessor.getUser());

        // 2. Eve tries to subscribe to Alice's message topic -> AccessDeniedException
        StompHeaderAccessor subAlice = StompHeaderAccessor.create(StompCommand.SUBSCRIBE);
        subAlice.setDestination("/topic/messages/" + alice.id());
        subAlice.setUser(connectAccessor.getUser());
        subAlice.setSessionAttributes(connectAccessor.getSessionAttributes());
        Message<?> subAliceMsg = MessageBuilder.createMessage(new byte[0], subAlice.getMessageHeaders());
        assertThrows(AccessDeniedException.class,
                () -> jwtChannelInterceptor.preSend(subAliceMsg, dummyChannel));

        // 3. Eve subscribes to her own topic -> allowed
        StompHeaderAccessor subEve = StompHeaderAccessor.create(StompCommand.SUBSCRIBE);
        subEve.setDestination("/topic/messages/" + eve.id());
        subEve.setUser(connectAccessor.getUser());
        subEve.setSessionAttributes(connectAccessor.getSessionAttributes());
        Message<?> subEveMsg = MessageBuilder.createMessage(new byte[0], subEve.getMessageHeaders());
        assertDoesNotThrow(() -> jwtChannelInterceptor.preSend(subEveMsg, dummyChannel));
    }

    @Test
    void keyBundleUploadAndAtomicOneTimePreKeyConsumption() throws Exception {
        AuthInfo alice = registerUser("kb_alice_" + System.nanoTime());
        AuthInfo bob = registerUser("kb_bob_" + System.nanoTime());

        String bundleJson = """
            {
              "identityKeyEd25519Pub": "edPubB64",
              "identityKeyX25519Pub": "xPubB64",
              "signedPreKeyId": 1,
              "signedPreKeyPub": "spkPubB64",
              "signedPreKeySignature": "sigB64",
              "oneTimePreKeys": [
                {"keyId": 101, "publicKey": "opk101"},
                {"keyId": 102, "publicKey": "opk102"}
              ]
            }
            """;

        mockMvc.perform(post("/api/keys/bundle")
                        .header("Authorization", "Bearer " + bob.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(bundleJson))
                .andExpect(status().isOk());

        // First fetch consumes opk 101
        MvcResult res1 = mockMvc.perform(get("/api/keys/bundle/" + bob.id())
                        .header("Authorization", "Bearer " + alice.token()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode j1 = objectMapper.readTree(res1.getResponse().getContentAsString());
        assertEquals(101L, j1.get("oneTimePreKeyId").asLong());

        // Second fetch consumes opk 102
        MvcResult res2 = mockMvc.perform(get("/api/keys/bundle/" + bob.id())
                        .header("Authorization", "Bearer " + alice.token()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode j2 = objectMapper.readTree(res2.getResponse().getContentAsString());
        assertEquals(102L, j2.get("oneTimePreKeyId").asLong());

        // Third fetch returns null oneTimePreKeyId (graceful fallback to 3-DH)
        MvcResult res3 = mockMvc.perform(get("/api/keys/bundle/" + bob.id())
                        .header("Authorization", "Bearer " + alice.token()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode j3 = objectMapper.readTree(res3.getResponse().getContentAsString());
        assertTrue(j3.get("oneTimePreKeyId").isNull());
    }

    private String bundleJson(String identity, int... keyIds) throws Exception {
        java.util.List<java.util.Map<String, Object>> opks = new java.util.ArrayList<>();
        for (int id : keyIds) {
            opks.add(java.util.Map.of("keyId", id, "publicKey", identity + "-opk" + id));
        }
        return objectMapper.writeValueAsString(java.util.Map.of(
                "identityKeyEd25519Pub", identity + "-ed", "identityKeyX25519Pub", identity + "-x",
                "signedPreKeyId", 1, "signedPreKeyPub", identity + "-spk",
                "signedPreKeySignature", "sig", "oneTimePreKeys", opks));
    }

    private void upload(AuthInfo user, String json) throws Exception {
        mockMvc.perform(post("/api/keys/bundle").header("Authorization", "Bearer " + user.token())
                .contentType(MediaType.APPLICATION_JSON).content(json)).andExpect(status().isOk());
    }

    private JsonNode fetchBundle(AuthInfo caller, AuthInfo target) throws Exception {
        return objectMapper.readTree(mockMvc.perform(get("/api/keys/bundle/" + target.id())
                        .header("Authorization", "Bearer " + caller.token()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    @Test
    void reuploadingBundleNeverHandsOutAOneTimePreKeyTwice() throws Exception {
        AuthInfo alice = registerUser("re_alice_" + System.nanoTime());
        AuthInfo bob = registerUser("re_bob_" + System.nanoTime());

        upload(bob, bundleJson("bob", 1, 2));
        assertEquals(1, fetchBundle(alice, bob).get("oneTimePreKeyId").asInt());

        upload(bob, bundleJson("bob", 1, 2, 3)); // app restarted, plus one replenished key
        assertEquals(2, fetchBundle(alice, bob).get("oneTimePreKeyId").asInt());
        assertEquals(3, fetchBundle(alice, bob).get("oneTimePreKeyId").asInt());
        assertTrue(fetchBundle(alice, bob).get("oneTimePreKeyId").isNull());
    }

    @Test
    void newIdentityDiscardsPreKeysOfTheOldInstall() throws Exception {
        AuthInfo alice = registerUser("id_alice_" + System.nanoTime());
        AuthInfo bob = registerUser("id_bob_" + System.nanoTime());

        upload(bob, bundleJson("old", 1, 2));
        upload(bob, bundleJson("new", 1));

        JsonNode bundle = fetchBundle(alice, bob);
        assertEquals("new-opk1", bundle.get("oneTimePreKeyPub").asText());
        assertTrue(fetchBundle(alice, bob).get("oneTimePreKeyId").isNull());
    }

    @Test
    void stompSendDirectlyToAnotherUsersTopicIsBlocked() throws Exception {
        AuthInfo alice = registerUser("send_alice_" + System.nanoTime());
        java.security.Principal eve = () -> "eve";

        assertThrows(AccessDeniedException.class, () -> send(eve, "/topic/messages/" + alice.id()));
        assertDoesNotThrow(() -> send(eve, "/app/chat"));
    }

    private void send(java.security.Principal user, String destination) {
        StompHeaderAccessor accessor = StompHeaderAccessor.create(StompCommand.SEND);
        accessor.setDestination(destination);
        accessor.setUser(user);
        jwtChannelInterceptor.preSend(
                MessageBuilder.createMessage(new byte[0], accessor.getMessageHeaders()), (msg, timeout) -> true);
    }

    @Test
    void senderIsAcknowledgedAndReceiptsNeverMoveBackwards() throws Exception {
        AuthInfo alice = registerUser("ack_alice_" + System.nanoTime());
        AuthInfo bob = registerUser("ack_bob_" + System.nanoTime());
        String clientId = java.util.UUID.randomUUID().toString();
        ChatMessageDto dto = ChatMessageDto.builder().senderId(alice.id()).recipientId(bob.id())
                .content("{}").clientMessageId(clientId).build();

        Long id = chatMessageService.processMessage(dto).getId();
        // A resend after a lost acknowledgement must not create a second message
        assertEquals(id, chatMessageService.processMessage(dto).getId());

        chatMessageService.updateMessageStatus(id, ChatMessage.MessageStatus.READ, bob.id());
        chatMessageService.updateMessageStatus(id, ChatMessage.MessageStatus.DELIVERED, bob.id());
        assertEquals(ChatMessage.MessageStatus.READ, chatMessageRepository.findById(id).orElseThrow().getStatus());

        org.mockito.ArgumentCaptor<ChatMessageDto> published = org.mockito.ArgumentCaptor.forClass(ChatMessageDto.class);
        org.mockito.Mockito.verify(redisMessagePublisher, org.mockito.Mockito.atLeastOnce()).publish(published.capture());
        java.util.List<ChatMessage.MessageStatus> toAlice = published.getAllValues().stream()
                .filter(m -> alice.id().equals(m.getRecipientId()) && clientId.equals(m.getClientMessageId()))
                .peek(m -> assertNull(m.getContent()))
                .map(ChatMessageDto::getStatus).toList();
        assertEquals(java.util.List.of(ChatMessage.MessageStatus.SENT, ChatMessage.MessageStatus.SENT,
                ChatMessage.MessageStatus.READ), toAlice);
    }
}
