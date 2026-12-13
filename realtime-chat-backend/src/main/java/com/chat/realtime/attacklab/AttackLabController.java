package com.chat.realtime.attacklab;

import com.chat.realtime.dto.ChatMessageDto;
import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.model.UserKeyBundle;
import com.chat.realtime.repository.ChatMessageRepository;
import com.chat.realtime.repository.UserKeyBundleRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.X25519;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Staging-only Live Attack Lab endpoints.
 * Excluded completely when SPRING_PROFILES_ACTIVE=prod.
 */
@RestController
@Profile("attack-lab")
@RequestMapping("/api/attack-lab")
@RequiredArgsConstructor
public class AttackLabController {

    private final ChatMessageRepository messageRepository;
    private final UserKeyBundleRepository keyBundleRepository;
    private final SimpMessagingTemplate messagingTemplate;
    private final ObjectMapper objectMapper;

    @GetMapping(value = "/dashboard", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> dashboard() {
        return ResponseEntity.ok(DASHBOARD_HTML);
    }

    @GetMapping("/db/messages")
    public ResponseEntity<List<ChatMessage>> readDatabaseMessages() {
        List<ChatMessage> all = messageRepository.findAll();
        return ResponseEntity.ok(all);
    }

    @GetMapping("/db/bundles")
    public ResponseEntity<List<UserKeyBundle>> readKeyBundles() {
        return ResponseEntity.ok(keyBundleRepository.findAll());
    }

    /**
     * Tampers with a stored ciphertext envelope in the DB and pushes it to the recipient
     * so the recipient's AES-256-GCM + AAD check runs for real.
     */
    @PostMapping("/tamper/{messageId}")
    public ResponseEntity<Map<String, Object>> tamperMessage(@PathVariable Long messageId) throws Exception {
        ChatMessage msg = messageRepository.findById(messageId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Message not found"));

        String original = msg.getContent();
        String tampered = flipCiphertextByte(original);
        msg.setContent(tampered);
        messageRepository.save(msg);

        ChatMessageDto dto = ChatMessageDto.builder()
                .id(msg.getId())
                .senderId(msg.getSenderId())
                .recipientId(msg.getRecipientId())
                .content(tampered)
                .status(msg.getStatus())
                .messageType(msg.getMessageType())
                .clientMessageId("tamper-" + UUID.randomUUID())
                .createdAt(msg.getCreatedAt())
                .build();
        messagingTemplate.convertAndSend("/topic/messages/" + msg.getRecipientId(), dto);

        return ResponseEntity.ok(Map.of(
                "attack", "CIPHERTEXT_TAMPER",
                "messageId", messageId,
                "outcome", "Tampered ciphertext pushed to recipient.",
                "whatStoppedIt", "If the recipient has not yet received this message, AES-256-GCM tag + AAD verification fails. If it was already received, the Double Ratchet rejects the reused counter first. Plaintext is never revealed.",
                "whatStillLeaked", "Server still observes senderId=" + msg.getSenderId() + ", recipientId=" + msg.getRecipientId() + ", timestamp, and ciphertext length=" + original.length()
        ));
    }

    /**
     * Replays a captured encrypted message from the DB to the recipient.
     */
    @PostMapping("/replay/{messageId}")
    public ResponseEntity<Map<String, Object>> replayMessage(@PathVariable Long messageId) {
        ChatMessage msg = messageRepository.findById(messageId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Message not found"));

        ChatMessageDto dto = ChatMessageDto.builder()
                .id(msg.getId())
                .senderId(msg.getSenderId())
                .recipientId(msg.getRecipientId())
                .content(msg.getContent())
                .status(msg.getStatus())
                .messageType(msg.getMessageType())
                .clientMessageId("replay-" + UUID.randomUUID())
                .createdAt(msg.getCreatedAt())
                .build();
        messagingTemplate.convertAndSend("/topic/messages/" + msg.getRecipientId(), dto);

        return ResponseEntity.ok(Map.of(
                "attack", "REPLAY_MESSAGE",
                "messageId", messageId,
                "outcome", "Captured ciphertext re-injected onto recipient STOMP topic.",
                "whatStoppedIt", "Double Ratchet rejects already-consumed message counter (n < nr or retired DH epoch) with ReplayException.",
                "whatStillLeaked", "Server knows a message existed between senderId=" + msg.getSenderId() + " and recipientId=" + msg.getRecipientId()
        ));
    }

    /**
     * Swaps a user's Signed Prekey in the server directory with an attacker's X25519 key
     * (without a valid Ed25519 signature from the user's identity key).
     */
    @PostMapping("/swap-key/{userId}")
    public ResponseEntity<Map<String, Object>> swapPublicKey(@PathVariable Long userId) throws Exception {
        UserKeyBundle bundle = keyBundleRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Key bundle not found"));

        byte[] attackerPriv = X25519.generatePrivateKey();
        byte[] attackerPub = X25519.publicFromPrivate(attackerPriv);
        String attackerPubB64 = Base64.getEncoder().encodeToString(attackerPub);

        String previousSpk = bundle.getSignedPreKeyPub();
        bundle.setSignedPreKeyPub(attackerPubB64);
        keyBundleRepository.save(bundle);

        return ResponseEntity.ok(Map.of(
                "attack", "PUBLIC_KEY_SWAP",
                "targetUserId", userId,
                "previousSignedPreKeyPub", previousSpk,
                "swappedSignedPreKeyPub", attackerPubB64,
                "outcome", "Server replaced user's Signed Prekey with attacker X25519 key.",
                "whatStoppedIt", "Client Ed25519 signature verification on Signed Prekey fails immediately (KeyVerificationException). If server also swaps Identity Key, TOFU pinning triggers Key-Change Warning & Safety Number mismatch.",
                "whatStillLeaked", "Server controls key directory availability (can DoS new session setup until honest keys are restored)."
        ));
    }

    /**
     * Tests an exported 32-byte Base64 message key against all messages in the DB
     * to demonstrate single-message compromise vs. Forward Secrecy & Break-In Recovery.
     */
    @PostMapping("/test-session-key")
    public ResponseEntity<Map<String, Object>> testExportedSessionKey(@RequestBody SessionKeyTestRequest req) {
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(req.getExportedKeyB64());
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid Base64 key");
        }
        if (keyBytes.length != 32) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Expected 32-byte AES-256 key");
        }

        List<ChatMessage> messages = messageRepository.findAll();
        int total = messages.size();
        int decryptedCount = 0;
        List<Long> decryptedIds = new ArrayList<>();

        for (ChatMessage msg : messages) {
            try {
                JsonNode root = objectMapper.readTree(msg.getContent());
                JsonNode header = root.get("header");
                if (header == null || root.get("ciphertext") == null) continue;
                int n = header.get("n").asInt();
                String dhPub = header.get("dhPub").asText();
                byte[] aad = ("CipherLab_v1|" + msg.getSenderId() + "|" + msg.getRecipientId() + "|" + n + "|" + dhPub)
                        .getBytes(StandardCharsets.UTF_8);
                byte[] ct = Base64.getDecoder().decode(root.get("ciphertext").asText());
                new AesGcmJce(keyBytes).decrypt(ct, aad);
                decryptedCount++;
                decryptedIds.add(msg.getId());
            } catch (Exception ignored) {
                // Expected for all other messages due to Forward Secrecy
            }
        }

        return ResponseEntity.ok(Map.of(
                "attack", "EXPORTED_TEST_SESSION_KEY",
                "totalMessagesInDb", total,
                "messagesDecrypted", decryptedCount,
                "decryptedMessageIds", decryptedIds,
                "whatStoppedIt", "Double Ratchet derives a unique one-time key per message via HKDF-SHA256 and rotates X25519 keys on reply (Forward Secrecy + Break-In Recovery).",
                "whatStillLeaked", "Metadata for all " + total + " messages (senderId, recipientId, timestamps, ciphertext sizes) remains visible to the server."
        ));
    }

    private String flipCiphertextByte(String envelopeJson) throws Exception {
        JsonNode root = objectMapper.readTree(envelopeJson);
        if (root instanceof ObjectNode obj && obj.has("ciphertext")) {
            byte[] ct = Base64.getDecoder().decode(obj.get("ciphertext").asText());
            if (ct.length > 0) {
                ct[ct.length / 2] ^= 0x01;
            }
            obj.put("ciphertext", Base64.getEncoder().encodeToString(ct));
            return objectMapper.writeValueAsString(obj);
        }
        return envelopeJson + "TAMPERED";
    }

    @Data
    public static class SessionKeyTestRequest {
        private String exportedKeyB64;
    }

    private static final String DASHBOARD_HTML = """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8"/>
          <title>CipherLab Chat — Staging Live Attack Lab</title>
          <style>
            body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 24px; }
            h1 { color: #38bdf8; }
            .card { background: #1e293b; padding: 16px; border-radius: 8px; margin-bottom: 16px; }
            input, button { padding: 8px 12px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #fff; margin-right: 8px; }
            button { background: #0284c7; border: none; cursor: pointer; }
            button.danger { background: #dc2626; }
            pre { background: #020617; padding: 12px; border-radius: 6px; overflow-x: auto; max-height: 320px; }
          </style>
        </head>
        <body>
          <h1>CipherLab Chat — Live Attack Lab (Staging Only)</h1>
          <div class="card">
            <h3>1. Authenticate with Staging Test Account JWT</h3>
            <input id="user" placeholder="Test username"/>
            <input id="pass" type="password" placeholder="Password"/>
            <button onclick="login()">Login</button>
            <span id="authStatus">Not logged in</span>
          </div>
          <div class="card">
            <h3>2. Inspect Database & Run Live Attacks</h3>
            <button onclick="loadDb()">Read DB Messages</button>
            <button onclick="loadBundles()">Read Key Bundles</button>
            <input id="targetId" type="number" placeholder="Message ID / User ID" style="width:160px"/>
            <button class="danger" onclick="runAttack('tamper')">Tamper Message</button>
            <button class="danger" onclick="runAttack('replay')">Replay Message</button>
            <button class="danger" onclick="runAttack('swap-key')">Swap Public Key</button>
          </div>
          <div class="card">
            <h3>3. Test Exported Session Key</h3>
            <input id="exportedKey" placeholder="Base64 32-byte key" style="width:360px"/>
            <button class="danger" onclick="testKey()">Decrypt DB with Key</button>
          </div>
          <div class="card">
            <h3>Real Outcome</h3>
            <pre id="output">Ready.</pre>
          </div>
          <script>
            let jwt = '';
            async function login() {
              const res = await fetch('/api/auth/login', {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username: document.getElementById('user').value, password: document.getElementById('pass').value})
              });
              const data = await res.json();
              jwt = data.token || '';
              document.getElementById('authStatus').innerText = jwt ? 'Authenticated as ' + data.username : 'Login failed';
            }
            async function callApi(url, method='GET', body=null) {
              const opts = { method, headers: { 'Authorization': 'Bearer ' + jwt, 'Content-Type': 'application/json' } };
              if (body) opts.body = JSON.stringify(body);
              const res = await fetch(url, opts);
              const txt = await res.text();
              document.getElementById('output').innerText = txt;
            }
            function loadDb() { callApi('/api/attack-lab/db/messages'); }
            function loadBundles() { callApi('/api/attack-lab/db/bundles'); }
            function runAttack(kind) {
              const id = document.getElementById('targetId').value;
              callApi('/api/attack-lab/' + kind + '/' + id, 'POST');
            }
            function testKey() {
              callApi('/api/attack-lab/test-session-key', 'POST', {exportedKeyB64: document.getElementById('exportedKey').value});
            }
          </script>
        </body>
        </html>
        """;
}
