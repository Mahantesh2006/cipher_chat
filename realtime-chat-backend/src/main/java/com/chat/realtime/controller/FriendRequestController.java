package com.chat.realtime.controller;

import com.chat.realtime.dto.FriendRequestDto;
import com.chat.realtime.model.FriendRequest;
import com.chat.realtime.model.User;
import com.chat.realtime.repository.FriendRequestRepository;
import com.chat.realtime.repository.UserRepository;
import com.chat.realtime.service.FriendRequestService;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;
import java.util.List;

@RestController
@RequestMapping("/api/friends")
@RequiredArgsConstructor
public class FriendRequestController {

    private final FriendRequestService friendRequestService;
    private final FriendRequestRepository friendRequestRepository;
    private final UserRepository userRepository;

    @PostMapping("/request")
    public ResponseEntity<FriendRequestDto> sendRequest(
            @RequestBody SendRequestBody body,
            Principal principal) {
        User caller = requireUser(principal);
        FriendRequestDto dto = friendRequestService.sendRequest(
                caller.getId(), body.getRecipientId(), body.getSenderPublicKey());
        return ResponseEntity.ok(dto);
    }

    @PostMapping("/accept/{requestId}")
    public ResponseEntity<FriendRequestDto> acceptRequest(
            @PathVariable Long requestId,
            @RequestBody AcceptRequestBody body,
            Principal principal) {
        User caller = requireUser(principal);
        FriendRequest req = friendRequestRepository.findById(requestId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Request not found"));
        if (!caller.getId().equals(req.getRecipientId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only the recipient can accept this request");
        }
        FriendRequestDto dto = friendRequestService.acceptRequest(requestId, body.getRecipientPublicKey());
        return ResponseEntity.ok(dto);
    }

    @PostMapping("/reject/{requestId}")
    public ResponseEntity<Void> rejectRequest(
            @PathVariable Long requestId,
            Principal principal) {
        User caller = requireUser(principal);
        FriendRequest req = friendRequestRepository.findById(requestId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Request not found"));
        if (!caller.getId().equals(req.getRecipientId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only the recipient can reject this request");
        }
        friendRequestService.rejectRequest(requestId);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/pending/{userId}")
    public ResponseEntity<List<FriendRequestDto>> getPendingRequests(
            @PathVariable Long userId,
            Principal principal) {
        User caller = requireUser(principal);
        if (!caller.getId().equals(userId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cannot view another user's pending requests");
        }
        return ResponseEntity.ok(friendRequestService.getPendingRequests(caller.getId()));
    }

    @GetMapping("/list/{userId}")
    public ResponseEntity<List<FriendRequestService.FriendInfo>> getFriends(
            @PathVariable Long userId,
            Principal principal) {
        User caller = requireUser(principal);
        if (!caller.getId().equals(userId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cannot view another user's friend list");
        }
        return ResponseEntity.ok(friendRequestService.getFriends(caller.getId()));
    }

    @GetMapping("/search")
    public ResponseEntity<List<FriendRequestService.UserInfo>> searchUsers(
            @RequestParam String query,
            @RequestParam(required = false) Long userId,
            Principal principal) {
        User caller = requireUser(principal);
        return ResponseEntity.ok(friendRequestService.searchUsers(query, caller.getId()));
    }

    private User requireUser(Principal principal) {
        if (principal == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        return userRepository.findByUsername(principal.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "User not found"));
    }

    @Data
    public static class SendRequestBody {
        private Long senderId;
        private Long recipientId;
        private String senderPublicKey;
    }

    @Data
    public static class AcceptRequestBody {
        private String recipientPublicKey;
    }
}
