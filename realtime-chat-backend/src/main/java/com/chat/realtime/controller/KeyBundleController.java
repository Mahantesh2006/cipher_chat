package com.chat.realtime.controller;

import com.chat.realtime.dto.KeyBundleResponseDto;
import com.chat.realtime.dto.KeyBundleUploadDto;
import com.chat.realtime.model.User;
import com.chat.realtime.repository.UserRepository;
import com.chat.realtime.service.KeyBundleService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;
import java.util.Map;

@RestController
@RequestMapping("/api/keys")
@RequiredArgsConstructor
public class KeyBundleController {

    private final KeyBundleService keyBundleService;
    private final UserRepository userRepository;

    @PostMapping("/bundle")
    public ResponseEntity<Map<String, String>> uploadBundle(
            @RequestBody KeyBundleUploadDto dto,
            Principal principal) {
        User user = requireUser(principal);
        keyBundleService.uploadBundle(user.getId(), dto);
        return ResponseEntity.ok(Map.of("status", "uploaded"));
    }

    @GetMapping("/bundle/{userId}")
    public ResponseEntity<KeyBundleResponseDto> fetchBundle(
            @PathVariable Long userId,
            Principal principal) {
        requireUser(principal);
        return ResponseEntity.ok(keyBundleService.fetchBundle(userId));
    }

    @GetMapping("/prekeys/count")
    public ResponseEntity<Map<String, Long>> preKeyCount(Principal principal) {
        User user = requireUser(principal);
        long count = keyBundleService.countRemainingPreKeys(user.getId());
        return ResponseEntity.ok(Map.of("remaining", count));
    }

    private User requireUser(Principal principal) {
        if (principal == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        return userRepository.findByUsername(principal.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "User not found"));
    }
}
