package com.chat.realtime.service;

import com.chat.realtime.attacklab.AttackLabEventPublisher;
import com.chat.realtime.attacklab.AttackLabService;
import com.chat.realtime.dto.ChatMessageDto;
import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.repository.ChatMessageRepository;
import com.chat.realtime.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
@Slf4j
public class ChatMessageService {
    private final ChatMessageRepository repository;
    private final UserRepository userRepository;
    private final RedisMessagePublisher redisPublisher;
    private final NotificationService notificationService;
    private final UserStatusService userStatusService;
    private final TransactionTemplate transactionTemplate;

    @Autowired(required = false)
    private AttackLabEventPublisher attackLabEventPublisher;

    @Autowired(required = false)
    private AttackLabService attackLabService;

    public ChatMessageDto processMessage(ChatMessageDto chatMessageDto) {
        ChatMessage.MessageType type = chatMessageDto.getMessageType() != null
                ? chatMessageDto.getMessageType()
                : ChatMessage.MessageType.TEXT;

        ChatMessage message = ChatMessage.builder()
                .senderId(chatMessageDto.getSenderId())
                .recipientId(chatMessageDto.getRecipientId())
                .content(chatMessageDto.getContent() != null ? chatMessageDto.getContent() : "")
                .status(ChatMessage.MessageStatus.SENT)
                .messageType(type)
                .mediaFileId(chatMessageDto.getMediaFileId())
                .fileName(chatMessageDto.getFileName())
                .fileSize(chatMessageDto.getFileSize())
                .clientMessageId(chatMessageDto.getClientMessageId())
                .sentAtClientEpochMs(chatMessageDto.getSentAtClientEpochMs())
                .createdAt(LocalDateTime.now())
                .build();

        ChatMessage savedMessage = saveMessageSafely(message);

        ChatMessageDto out = toDto(savedMessage);

        redisPublisher.publish(out);
        // Acknowledge to the sender so it learns the server id and can clear its outbox.
        if (savedMessage.getClientMessageId() != null) {
            redisPublisher.publish(toReceipt(savedMessage));
        }
        if (attackLabEventPublisher != null) {
            attackLabEventPublisher.publishObservedMessage(out);
        }

        userRepository.findById(out.getRecipientId()).ifPresent(recipient -> {
            boolean isOnline = userStatusService.isUserOnline(recipient.getUsername());
            if (!isOnline) {
                notificationService.sendPushNotification(recipient.getId().toString());
            }
        });

        return out;
    }

    private ChatMessage saveMessageSafely(ChatMessage message) {
        if (message.getClientMessageId() != null && !message.getClientMessageId().trim().isEmpty()) {
            try {
                return transactionTemplate.execute(status -> repository.saveAndFlush(message));
            } catch (DataIntegrityViolationException ex) {
                log.debug("Duplicate message detected for senderId={} clientMessageId={}",
                        message.getSenderId(), message.getClientMessageId());
                return repository.findBySenderIdAndClientMessageId(message.getSenderId(), message.getClientMessageId())
                        .orElseThrow(() -> ex);
            }
        }
        return repository.save(message);
    }

    public void updateMessageStatus(Long messageId, ChatMessage.MessageStatus newStatus, Long actorUserId) {
        ChatMessage message = repository.findById(messageId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Message not found"));

        if (!actorUserId.equals(message.getRecipientId())) {
            log.warn("Unauthorized receipt attempt for messageId={} by userId={}", messageId, actorUserId);
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only the recipient can acknowledge a message");
        }

        if (attackLabService != null) {
            attackLabService.observeReceipt(messageId, newStatus);
        }

        // Receipts can arrive out of order; never move READ back to DELIVERED.
        if (newStatus == null || (message.getStatus() != null
                && newStatus.ordinal() <= message.getStatus().ordinal())) {
            return;
        }
        message.setStatus(newStatus);
        redisPublisher.publish(toReceipt(repository.save(message)));
    }

    /** Content-free status update addressed to the message's original sender. */
    private ChatMessageDto toReceipt(ChatMessage message) {
        return ChatMessageDto.builder()
                .id(message.getId())
                .senderId(message.getRecipientId())
                .recipientId(message.getSenderId())
                .status(message.getStatus())
                .messageType(message.getMessageType())
                .clientMessageId(message.getClientMessageId())
                .createdAt(message.getCreatedAt())
                .build();
    }

    public List<ChatMessageDto> getChatHistory(Long user1Id, Long user2Id) {
        return repository.findBySenderIdAndRecipientIdOrRecipientIdAndSenderIdOrderByCreatedAtAsc(
                user1Id, user2Id, user1Id, user2Id
        ).stream().map(this::toDto).collect(Collectors.toList());
    }

    public List<ChatMessageDto> getPendingMessagesSince(Long recipientId, Long afterId) {
        long cursor = afterId != null ? afterId : 0L;
        List<ChatMessageDto> pending = repository.findByRecipientIdAndIdGreaterThanOrderByIdAsc(recipientId, cursor)
                .stream()
                .map(this::toDto)
                .collect(Collectors.toList());
        if (attackLabService != null) {
            attackLabService.observeSync(recipientId, pending);
        }
        return pending;
    }

    private ChatMessageDto toDto(ChatMessage msg) {
        return ChatMessageDto.builder()
                .id(msg.getId())
                .senderId(msg.getSenderId())
                .recipientId(msg.getRecipientId())
                .content(msg.getContent())
                .status(msg.getStatus())
                .messageType(msg.getMessageType())
                .mediaFileId(msg.getMediaFileId())
                .fileName(msg.getFileName())
                .fileSize(msg.getFileSize())
                .clientMessageId(msg.getClientMessageId())
                .sentAtClientEpochMs(msg.getSentAtClientEpochMs())
                .createdAt(msg.getCreatedAt())
                .build();
    }
}
