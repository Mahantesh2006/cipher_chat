package com.chat.realtime.controller;

import com.chat.realtime.dto.ChatMessageDto;
import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.model.User;
import com.chat.realtime.repository.UserRepository;
import com.chat.realtime.service.ChatMessageService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.messaging.handler.annotation.MessageMapping;
import org.springframework.messaging.handler.annotation.Payload;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;
import java.util.List;
import java.util.Map;

@Controller
@RequiredArgsConstructor
@Slf4j
public class ChatController {

    private final ChatMessageService chatMessageService;
    private final UserRepository userRepository;
    private final SimpMessagingTemplate messagingTemplate;

    @MessageMapping("/chat")
    public void processMessage(@Payload ChatMessageDto chatMessageDto, Principal principal) {
        User sender = requireUser(principal);
        chatMessageDto.setSenderId(sender.getId());
        log.debug("STOMP message senderId={} recipientId={}", sender.getId(), chatMessageDto.getRecipientId());
        chatMessageService.processMessage(chatMessageDto);
    }

    @MessageMapping("/chat/receipt")
    public void processReceipt(@Payload ReadReceiptRequest request, Principal principal) {
        User actor = requireUser(principal);
        chatMessageService.updateMessageStatus(request.getMessageId(), request.getStatus(), actor.getId());
    }

    @MessageMapping("/chat/typing")
    public void processTyping(@Payload TypingEvent event, Principal principal) {
        User sender = requireUser(principal);
        if (event.getRecipientId() == null) {
            return;
        }
        messagingTemplate.convertAndSend(
                "/topic/typing/" + event.getRecipientId(),
                (Object) Map.of(
                        "senderId", sender.getId(),
                        "typing", event.isTyping()
                )
        );
    }

    @ResponseBody
    @GetMapping("/api/messages/{senderId}/{recipientId}")
    public ResponseEntity<List<ChatMessageDto>> getChatHistory(
            @PathVariable Long senderId,
            @PathVariable Long recipientId,
            Principal principal) {
        User caller = requireUser(principal);
        if (!caller.getId().equals(senderId) && !caller.getId().equals(recipientId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not a participant in this conversation");
        }
        return ResponseEntity.ok(chatMessageService.getChatHistory(senderId, recipientId));
    }

    @ResponseBody
    @GetMapping("/api/messages/sync")
    public ResponseEntity<List<ChatMessageDto>> syncMessages(
            @RequestParam(value = "afterId", defaultValue = "0") Long afterId,
            Principal principal) {
        User caller = requireUser(principal);
        return ResponseEntity.ok(chatMessageService.getPendingMessagesSince(caller.getId(), afterId));
    }

    private User requireUser(Principal principal) {
        if (principal == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        return userRepository.findByUsername(principal.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "User not found"));
    }

    @lombok.Data
    public static class ReadReceiptRequest {
        private Long messageId;
        private ChatMessage.MessageStatus status;
    }

    @lombok.Data
    public static class TypingEvent {
        private Long recipientId;
        private boolean typing;
    }
}
