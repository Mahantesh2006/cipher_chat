package com.chat.realtime.attacklab;

import com.chat.realtime.dto.ChatMessageDto;
import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.repository.ChatMessageRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.LongSupplier;

/**
 * Attacks a real recipient and measures what their app does.
 *
 * <p>The app sends a DELIVERED receipt only for a message it accepted, or for an exact resend of one
 * it already has. After each attack the genuine message is sent as a control, so the number of
 * receipts shows the outcome: 1 (control only) means the attack was rejected, 2 means it was
 * accepted, and 0 means the app never answered and nothing was proven.
 */
@Service
@AttackLabOnly
@RequiredArgsConstructor
public class AttackLabService {

    /** How long to wait for the app to answer at all. */
    static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(15);
    /** How long to wait for a second receipt after the first. */
    static final Duration SECOND_RECEIPT_WINDOW = Duration.ofSeconds(3);
    /** A SENT message younger than this may still be on its way to the phone. */
    static final Duration IN_FLIGHT = Duration.ofSeconds(2);
    private static final int MAX_RUNS = 200;

    private final ChatMessageRepository messageRepository;
    private final SimpMessagingTemplate messagingTemplate;
    private final ObjectMapper objectMapper;

    private final TreeMap<Long, Run> runs = new TreeMap<>();
    private long nextId = 1;
    LongSupplier nanoClock = System::nanoTime;

    private static final class Run {
        long id;
        String attack;
        String expectedDefence;
        long messageId;
        long recipientId;
        String genuineContent;
        boolean waiting;
        boolean disturbed;
        long startedNanos;
        long firstReceiptNanos;
        int receipts;
    }

    /** Sends an already delivered ciphertext to the recipient again, as if it were new. */
    public synchronized AttackRun replay(long messageId) {
        ChatMessage msg = requireAttackable(messageId);
        if (msg.getStatus() == ChatMessage.MessageStatus.SENT) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "The recipient has not received this message yet, so sending it would not be a replay");
        }
        Run run = newRun("REPLAY_MESSAGE", msg,
                "The Double Ratchet rejects a message counter that was already used.");
        pushAttackThenControl(run, msg, msg.getContent());
        return view(run);
    }

    /**
     * Flips one ciphertext byte. A delivered message is altered in transit. An undelivered one is
     * altered in the database, so the recipient's app fetches the altered copy when it reconnects.
     */
    public synchronized AttackRun tamper(long messageId) {
        ChatMessage msg = requireAttackable(messageId);
        String tampered = flipCiphertextByte(msg.getContent());
        boolean undelivered = msg.getStatus() == ChatMessage.MessageStatus.SENT;
        if (undelivered && msg.getCreatedAt().isAfter(LocalDateTime.now().minus(IN_FLIGHT))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "This message may still be in transit. Try again in a few seconds");
        }
        Run run = newRun("CIPHERTEXT_TAMPER", msg, undelivered
                ? "AES-256-GCM authentication fails because the ciphertext changed."
                : "The message counter was already used, so the Double Ratchet rejects it before decryption. "
                        + "To test AES-GCM itself, tamper with a message the recipient has not received yet.");
        if (undelivered) {
            run.waiting = true;
            msg.setContent(tampered);
            messageRepository.save(msg);
        } else {
            pushAttackThenControl(run, msg, tampered);
        }
        return view(run);
    }

    public synchronized AttackRun get(long attackId) {
        Run run = runs.get(attackId);
        if (run == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Attack not found");
        }
        return view(run);
    }

    /** Called for every receipt whose sender was verified to be the message's recipient. */
    public synchronized void observeReceipt(Long messageId, ChatMessage.MessageStatus status) {
        if (status != ChatMessage.MessageStatus.DELIVERED) {
            return;
        }
        Run run = activeRunFor(messageId);
        if (run != null && !run.waiting) {
            if (run.receipts++ == 0) {
                run.firstReceiptNanos = nanoClock.getAsLong();
            }
        }
    }

    /** Called when the recipient's app fetches missed messages. */
    public synchronized void observeSync(Long recipientId, List<ChatMessageDto> served) {
        for (ChatMessageDto dto : served) {
            Run run = activeRunFor(dto.getId());
            if (run == null || run.recipientId != recipientId) {
                continue;
            }
            if (!run.waiting) {
                // An extra fetch can cause an extra receipt, so the count no longer proves anything
                run.disturbed = true;
                continue;
            }
            // The app is receiving the altered copy now. It handles messages in order, so the
            // genuine one pushed here is processed afterwards.
            run.waiting = false;
            run.startedNanos = nanoClock.getAsLong();
            messageRepository.findById(run.messageId).ifPresent(msg -> {
                msg.setContent(run.genuineContent);
                push(messageRepository.save(msg), run.genuineContent, msg.getClientMessageId());
            });
        }
    }

    private ChatMessage requireAttackable(long messageId) {
        ChatMessage msg = messageRepository.findById(messageId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Message not found"));
        if (msg.getClientMessageId() == null || msg.getStatus() == null || msg.getCreatedAt() == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Message was not sent by the app");
        }
        if (activeRunFor(messageId) != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An attack on this message is still running");
        }
        return msg;
    }

    private Run newRun(String attack, ChatMessage msg, String expectedDefence) {
        Run run = new Run();
        run.id = nextId++;
        run.attack = attack;
        run.expectedDefence = expectedDefence;
        run.messageId = msg.getId();
        run.recipientId = msg.getRecipientId();
        run.genuineContent = msg.getContent();
        run.startedNanos = nanoClock.getAsLong();
        runs.put(run.id, run);
        if (runs.size() > MAX_RUNS) {
            runs.pollFirstEntry();
        }
        return run;
    }

    private Run activeRunFor(Long messageId) {
        for (Run run : runs.values()) {
            if (run.messageId == messageId && state(run) != AttackRun.State.COMPLETE) {
                return run;
            }
        }
        return null;
    }

    private void pushAttackThenControl(Run run, ChatMessage msg, String attackContent) {
        push(msg, attackContent, "attack-" + UUID.randomUUID());
        push(msg, run.genuineContent, msg.getClientMessageId());
    }

    private void push(ChatMessage msg, String content, String clientMessageId) {
        messagingTemplate.convertAndSend("/topic/messages/" + msg.getRecipientId(), ChatMessageDto.builder()
                .id(msg.getId())
                .senderId(msg.getSenderId())
                .recipientId(msg.getRecipientId())
                .content(content)
                .status(msg.getStatus())
                .messageType(msg.getMessageType())
                .mediaFileId(msg.getMediaFileId())
                .clientMessageId(clientMessageId)
                .sentAtClientEpochMs(msg.getSentAtClientEpochMs())
                .createdAt(msg.getCreatedAt())
                .build());
    }

    private AttackRun.State state(Run run) {
        if (run.waiting) {
            return AttackRun.State.WAITING_FOR_RECIPIENT;
        }
        boolean done = run.disturbed || run.receipts >= 2
                || (run.receipts == 1 && elapsed(run.firstReceiptNanos, SECOND_RECEIPT_WINDOW))
                || (run.receipts == 0 && elapsed(run.startedNanos, RESPONSE_TIMEOUT));
        return done ? AttackRun.State.COMPLETE : AttackRun.State.VERIFYING;
    }

    private boolean elapsed(long sinceNanos, Duration limit) {
        return nanoClock.getAsLong() - sinceNanos >= limit.toNanos();
    }

    private AttackRun view(Run run) {
        AttackRun.State state = state(run);
        AttackRun.Result result = null;
        String observed;
        if (state == AttackRun.State.WAITING_FOR_RECIPIENT) {
            observed = "The stored ciphertext was altered. Waiting for the recipient's app to reconnect and fetch it.";
        } else if (state == AttackRun.State.VERIFYING) {
            observed = "Attack and genuine control message sent. Counting the app's delivery receipts.";
        } else if (run.disturbed) {
            result = AttackRun.Result.INCONCLUSIVE;
            observed = "The recipient's app reconnected during the test, so its receipts cannot be attributed. Run it again.";
        } else if (run.receipts == 0) {
            result = AttackRun.Result.INCONCLUSIVE;
            observed = "The recipient's app did not acknowledge even the genuine message. Check that it is open and online.";
        } else if (run.receipts == 1) {
            result = AttackRun.Result.REJECTED;
            observed = "The recipient's app acknowledged only the genuine message, not the attack.";
        } else {
            result = AttackRun.Result.ACCEPTED;
            observed = "The recipient's app acknowledged the attack as well as the genuine message.";
        }
        return new AttackRun(run.id, run.attack, run.messageId, run.recipientId, state, result,
                run.receipts, observed, run.expectedDefence);
    }

    private String flipCiphertextByte(String envelopeJson) {
        try {
            JsonNode root = objectMapper.readTree(envelopeJson);
            byte[] ct = Base64.getDecoder().decode(root.path("ciphertext").asText());
            ct[ct.length / 2] ^= 0x01;
            ((ObjectNode) root).put("ciphertext", Base64.getEncoder().encodeToString(ct));
            return objectMapper.writeValueAsString(root);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Message is not an encrypted envelope");
        }
    }
}
