package com.chat.realtime.attacklab;

import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.model.UserKeyBundle;
import com.chat.realtime.repository.ChatMessageRepository;
import com.chat.realtime.repository.UserKeyBundleRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.Ed25519Verify;
import com.google.crypto.tink.subtle.X25519;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.*;

/**
 * Staging-only Live Attack Lab endpoints.
 * Excluded completely whenever the prod profile is active.
 */
@RestController
@AttackLabOnly
@RequestMapping("/api/attack-lab")
@RequiredArgsConstructor
public class AttackLabController {

    private final ChatMessageRepository messageRepository;
    private final UserKeyBundleRepository keyBundleRepository;
    private final AttackLabService attackLabService;
    private final ObjectMapper objectMapper;

    @GetMapping(value = "/dashboard", produces = MediaType.TEXT_HTML_VALUE)
    public Resource dashboard() {
        return new ClassPathResource("attacklab/dashboard.html");
    }

    @GetMapping("/db/messages")
    public ResponseEntity<List<ChatMessage>> readDatabaseMessages() {
        List<ChatMessage> all = messageRepository.findAll(Sort.by(Sort.Direction.DESC, "id"));
        return ResponseEntity.ok(all);
    }

    @GetMapping("/db/bundles")
    public ResponseEntity<List<UserKeyBundle>> readKeyBundles() {
        return ResponseEntity.ok(keyBundleRepository.findAll());
    }

    @PostMapping("/tamper/{messageId}")
    public AttackRun tamperMessage(@PathVariable Long messageId) {
        return attackLabService.tamper(messageId);
    }

    @PostMapping("/replay/{messageId}")
    public AttackRun replayMessage(@PathVariable Long messageId) {
        return attackLabService.replay(messageId);
    }

    /** Current observed state of a tamper or replay attack. */
    @GetMapping("/attacks/{attackId}")
    public AttackRun attackStatus(@PathVariable Long attackId) {
        return attackLabService.get(attackId);
    }

    /**
     * Swaps a user's Signed Prekey in the directory with an attacker's X25519 key, then runs the
     * Ed25519 check the app performs before starting a session on the bundle that is now stored.
     */
    @PostMapping("/swap-key/{userId}")
    public ResponseEntity<Map<String, Object>> swapPublicKey(@PathVariable Long userId) throws Exception {
        UserKeyBundle bundle = keyBundleRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Key bundle not found"));

        boolean validBefore = hasValidSignature(bundle);
        String previousSpk = bundle.getSignedPreKeyPub();
        String attackerPubB64 = Base64.getEncoder().encodeToString(
                X25519.publicFromPrivate(X25519.generatePrivateKey()));
        bundle.setSignedPreKeyPub(attackerPubB64);
        boolean validAfter = hasValidSignature(keyBundleRepository.save(bundle));

        AttackRun.Result result;
        String observed;
        if (validAfter) {
            result = AttackRun.Result.ACCEPTED;
            observed = "The swapped key passes signature verification.";
        } else if (validBefore) {
            result = AttackRun.Result.REJECTED;
            observed = "The signature was valid before the swap and is invalid after it.";
        } else {
            result = AttackRun.Result.INCONCLUSIVE;
            observed = "The signature was already invalid before this swap. "
                    + "Reconnect the user's app to restore the genuine key, then run it again.";
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("attack", "PUBLIC_KEY_SWAP");
        body.put("targetUserId", userId);
        body.put("state", AttackRun.State.COMPLETE);
        body.put("result", result);
        body.put("observed", observed);
        body.put("signatureValidBefore", validBefore);
        body.put("signatureValidAfter", validAfter);
        body.put("previousSignedPreKeyPub", previousSpk);
        body.put("swappedSignedPreKeyPub", attackerPubB64);
        body.put("howMeasured", "Ed25519 verification of the stored bundle, run on this server. The app makes "
                + "the same check before starting a new session. To see it there, send a first message to this "
                + "user from an account that has no chat with them.");
        return ResponseEntity.ok(body);
    }

    private static boolean hasValidSignature(UserKeyBundle bundle) {
        try {
            Base64.Decoder b64 = Base64.getDecoder();
            new Ed25519Verify(b64.decode(bundle.getIdentityKeyEd25519Pub())).verify(
                    b64.decode(bundle.getSignedPreKeySignature()), b64.decode(bundle.getSignedPreKeyPub()));
            return true;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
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
                "observed", "This key decrypted " + decryptedCount + " of " + total + " stored messages."
        ));
    }

    @Data
    public static class SessionKeyTestRequest {
        private String exportedKeyB64;
    }
}
