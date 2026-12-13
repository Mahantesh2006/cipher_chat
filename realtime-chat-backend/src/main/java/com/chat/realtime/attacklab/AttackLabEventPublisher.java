package com.chat.realtime.attacklab;

import com.chat.realtime.dto.ChatMessageDto;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Component;

import java.util.Map;

@Component
@Profile("attack-lab")
@RequiredArgsConstructor
public class AttackLabEventPublisher {

    private final SimpMessagingTemplate messagingTemplate;

    public void publishObservedMessage(ChatMessageDto msg) {
        messagingTemplate.convertAndSend("/topic/attack-lab", (Object) Map.of(
                "event", "MESSAGE_OBSERVED",
                "id", msg.getId() != null ? msg.getId() : 0L,
                "senderId", msg.getSenderId() != null ? msg.getSenderId() : 0L,
                "recipientId", msg.getRecipientId() != null ? msg.getRecipientId() : 0L,
                "messageType", msg.getMessageType() != null ? msg.getMessageType().name() : "TEXT",
                "ciphertextLength", msg.getContent() != null ? msg.getContent().length() : 0,
                "ciphertextPreview", msg.getContent() != null
                        ? msg.getContent().substring(0, Math.min(140, msg.getContent().length()))
                        : ""
        ));
    }
}
