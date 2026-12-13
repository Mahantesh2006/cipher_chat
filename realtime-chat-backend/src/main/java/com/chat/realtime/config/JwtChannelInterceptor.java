package com.chat.realtime.config;

import com.chat.realtime.model.User;
import com.chat.realtime.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.messaging.support.MessageHeaderAccessor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Component;

import java.security.Principal;
import java.util.List;
import java.util.Optional;

/**
 * STOMP channel interceptor:
 * - CONNECT: validates JWT and binds Principal + userId to the WebSocket session.
 * - SUBSCRIBE: enforces that a user can only subscribe to their own /topic/messages/{userId},
 *   /topic/typing/{userId}, or /topic/status (and /topic/attack-lab/* only if authenticated).
 * - SEND: requires an authenticated Principal and an /app destination.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class JwtChannelInterceptor implements ChannelInterceptor {

    private final JwtUtil jwtUtil;
    private final UserRepository userRepository;

    @Override
    public Message<?> preSend(Message<?> message, MessageChannel channel) {
        StompHeaderAccessor accessor =
                MessageHeaderAccessor.getAccessor(message, StompHeaderAccessor.class);

        if (accessor == null) {
            return message;
        }

        StompCommand command = accessor.getCommand();
        if (StompCommand.CONNECT.equals(command)) {
            return handleConnect(accessor, message);
        }

        if (StompCommand.SUBSCRIBE.equals(command)) {
            return handleSubscribe(accessor, message);
        }

        if (StompCommand.SEND.equals(command)) {
            if (accessor.getUser() == null) {
                log.warn("STOMP SEND rejected: unauthenticated session");
                throw new AccessDeniedException("Authentication required for STOMP SEND");
            }
            // Anything outside /app goes straight to the broker, which would let a client
            // publish to another user's topic with a forged senderId.
            String destination = accessor.getDestination();
            if (destination == null || !destination.startsWith("/app/")) {
                log.warn("STOMP SEND rejected: destination {}", destination);
                throw new AccessDeniedException("Clients may only send to /app destinations");
            }
        }

        return message;
    }

    private Message<?> handleConnect(StompHeaderAccessor accessor, Message<?> message) {
        String authHeader = accessor.getFirstNativeHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            log.warn("STOMP CONNECT rejected: missing Authorization header");
            throw new AccessDeniedException("Missing Authorization header");
        }

        String token = authHeader.substring(7);
        if (!jwtUtil.isTokenValid(token)) {
            log.warn("STOMP CONNECT rejected: invalid token");
            throw new AccessDeniedException("Invalid JWT token");
        }

        String username = jwtUtil.extractUsername(token);
        Optional<User> userOpt = userRepository.findByUsername(username);
        if (userOpt.isEmpty()) {
            log.warn("STOMP CONNECT rejected: user not found {}", username);
            throw new AccessDeniedException("User not found");
        }

        var principal = new UsernamePasswordAuthenticationToken(username, null, List.of());
        accessor.setUser(principal);
        if (accessor.getSessionAttributes() != null) {
            accessor.getSessionAttributes().put("userId", userOpt.get().getId());
            accessor.getSessionAttributes().put("username", username);
        }
        log.info("STOMP CONNECT authenticated: userId={}", userOpt.get().getId());
        return message;
    }

    private Message<?> handleSubscribe(StompHeaderAccessor accessor, Message<?> message) {
        Principal principal = accessor.getUser();
        if (principal == null) {
            log.warn("STOMP SUBSCRIBE rejected: unauthenticated");
            throw new AccessDeniedException("Authentication required for STOMP SUBSCRIBE");
        }

        String destination = accessor.getDestination();
        if (destination == null) {
            throw new AccessDeniedException("Missing destination");
        }

        Long sessionUserId = resolveUserId(accessor, principal);
        if (sessionUserId == null) {
            throw new AccessDeniedException("User not resolved");
        }

        if (destination.startsWith("/topic/messages/") || destination.startsWith("/topic/typing/")) {
            String suffix = destination.substring(destination.lastIndexOf('/') + 1);
            if (!String.valueOf(sessionUserId).equals(suffix)) {
                log.warn("STOMP SUBSCRIBE rejected: user {} tried to subscribe to {}", sessionUserId, destination);
                throw new AccessDeniedException("Cannot subscribe to another user's topic");
            }
        } else if (destination.equals("/topic/status") || destination.startsWith("/topic/attack-lab")) {
            // Allowed for authenticated sessions (attack-lab topic only emits when staging profile is active)
        } else {
            log.warn("STOMP SUBSCRIBE rejected: unknown destination {}", destination);
            throw new AccessDeniedException("Unauthorized subscription destination");
        }

        return message;
    }

    private Long resolveUserId(StompHeaderAccessor accessor, Principal principal) {
        if (accessor.getSessionAttributes() != null) {
            Object cached = accessor.getSessionAttributes().get("userId");
            if (cached instanceof Long id) {
                return id;
            }
        }
        return userRepository.findByUsername(principal.getName())
                .map(User::getId)
                .orElse(null);
    }
}
