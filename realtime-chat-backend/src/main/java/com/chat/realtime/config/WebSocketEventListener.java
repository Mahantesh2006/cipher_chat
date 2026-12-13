package com.chat.realtime.config;

import com.chat.realtime.model.User;
import com.chat.realtime.repository.UserRepository;
import com.chat.realtime.service.UserService;
import com.chat.realtime.service.UserStatusService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.messaging.SessionConnectEvent;
import org.springframework.web.socket.messaging.SessionDisconnectEvent;

import java.security.Principal;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Component
@RequiredArgsConstructor
@Slf4j
public class WebSocketEventListener {

    private final UserStatusService userStatusService;
    private final UserService userService;
    private final UserRepository userRepository;
    private final SimpMessagingTemplate messagingTemplate;

    /**
     * Open sessions per user on this node. After a network switch the new session often connects
     * before the old one times out, and that late disconnect must not mark the user offline.
     */
    private final Map<String, Set<String>> sessionsByUser = new ConcurrentHashMap<>();

    @EventListener
    public void handleWebSocketConnectListener(SessionConnectEvent event) {
        StompHeaderAccessor accessor = StompHeaderAccessor.wrap(event.getMessage());
        String username = resolveUsername(accessor);
        if (username == null) {
            return;
        }
        sessionsByUser.computeIfAbsent(username, u -> ConcurrentHashMap.newKeySet())
                .add(accessor.getSessionId());
        userStatusService.setUserOnline(username);
        updateAndBroadcast(username, User.Status.ONLINE);
    }

    @EventListener
    public void handleWebSocketDisconnectListener(SessionDisconnectEvent event) {
        StompHeaderAccessor accessor = StompHeaderAccessor.wrap(event.getMessage());
        String username = resolveUsername(accessor);
        if (username == null) {
            return;
        }
        Set<String> remaining = sessionsByUser.computeIfPresent(username, (u, sessions) -> {
            sessions.remove(event.getSessionId());
            return sessions.isEmpty() ? null : sessions;
        });
        if (remaining != null) {
            return;
        }
        userStatusService.setUserOffline(username);
        updateAndBroadcast(username, User.Status.OFFLINE);
    }

    /** Uses only the identity that JwtChannelInterceptor authenticated, never a client-supplied name. */
    private String resolveUsername(StompHeaderAccessor accessor) {
        Principal principal = accessor.getUser();
        if (principal != null) {
            return principal.getName();
        }
        Map<String, Object> attributes = accessor.getSessionAttributes();
        return attributes != null ? (String) attributes.get("username") : null;
    }

    private void updateAndBroadcast(String username, User.Status status) {
        userService.updateUserStatus(username, status);
        userRepository.findByUsername(username).ifPresent(user ->
                messagingTemplate.convertAndSend("/topic/status", (Object) Map.of(
                        "userId", user.getId(),
                        "status", status.name())));
    }
}
