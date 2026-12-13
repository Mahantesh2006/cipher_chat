package com.chat.realtime.service;

import com.chat.realtime.dto.KeyBundleResponseDto;
import com.chat.realtime.dto.KeyBundleUploadDto;
import com.chat.realtime.model.OneTimePreKey;
import com.chat.realtime.model.UserKeyBundle;
import com.chat.realtime.repository.OneTimePreKeyRepository;
import com.chat.realtime.repository.UserKeyBundleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class KeyBundleService {

    private static final int MAX_CLAIM_ATTEMPTS = 10;

    private final UserKeyBundleRepository keyBundleRepository;
    private final OneTimePreKeyRepository oneTimePreKeyRepository;

    @Transactional
    public void uploadBundle(Long userId, KeyBundleUploadDto dto) {
        if (isBlank(dto.getIdentityKeyEd25519Pub()) ||
            isBlank(dto.getIdentityKeyX25519Pub()) ||
            dto.getSignedPreKeyId() == null ||
            isBlank(dto.getSignedPreKeyPub()) ||
            isBlank(dto.getSignedPreKeySignature())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Incomplete key bundle");
        }

        // A new identity key means a reinstall: the device no longer holds the old private prekeys.
        boolean identityChanged = keyBundleRepository.findById(userId)
                .map(old -> !old.getIdentityKeyEd25519Pub().equals(dto.getIdentityKeyEd25519Pub())
                        || !old.getIdentityKeyX25519Pub().equals(dto.getIdentityKeyX25519Pub()))
                .orElse(false);
        if (identityChanged) {
            oneTimePreKeyRepository.deleteAllForUser(userId);
        }

        UserKeyBundle bundle = UserKeyBundle.builder()
                .userId(userId)
                .identityKeyEd25519Pub(dto.getIdentityKeyEd25519Pub())
                .identityKeyX25519Pub(dto.getIdentityKeyX25519Pub())
                .signedPreKeyId(dto.getSignedPreKeyId())
                .signedPreKeyPub(dto.getSignedPreKeyPub())
                .signedPreKeySignature(dto.getSignedPreKeySignature())
                .updatedAt(LocalDateTime.now())
                .build();
        keyBundleRepository.save(bundle);

        if (dto.getOneTimePreKeys() != null && !dto.getOneTimePreKeys().isEmpty()) {
            // Clients re-upload on every connect. Keys already known here, including consumed
            // ones, must be skipped or the same one-time key would be handed out twice.
            Set<Long> seenKeyIds = new HashSet<>(oneTimePreKeyRepository.findKeyIdsByUserId(userId));
            List<OneTimePreKey> entities = dto.getOneTimePreKeys().stream()
                    .filter(k -> k.getKeyId() != null && !isBlank(k.getPublicKey()))
                    .filter(k -> seenKeyIds.add(k.getKeyId()))
                    .map(k -> OneTimePreKey.builder()
                            .userId(userId)
                            .keyId(k.getKeyId())
                            .publicKey(k.getPublicKey())
                            .consumed(false)
                            .build())
                    .toList();
            oneTimePreKeyRepository.saveAll(entities);
        }

        log.info("Updated key bundle for userId={}", userId);
    }

    @Transactional
    public KeyBundleResponseDto fetchBundle(Long targetUserId) {
        UserKeyBundle bundle = keyBundleRepository.findById(targetUserId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Key bundle not found for user"));

        OneTimePreKey opk = claimOneTimePreKey(targetUserId);

        Long opkId = null;
        String opkPub = null;
        if (opk != null) {
            opkId = opk.getKeyId();
            opkPub = opk.getPublicKey();
        }

        return KeyBundleResponseDto.builder()
                .userId(bundle.getUserId())
                .identityKeyEd25519Pub(bundle.getIdentityKeyEd25519Pub())
                .identityKeyX25519Pub(bundle.getIdentityKeyX25519Pub())
                .signedPreKeyId(bundle.getSignedPreKeyId())
                .signedPreKeyPub(bundle.getSignedPreKeyPub())
                .signedPreKeySignature(bundle.getSignedPreKeySignature())
                .oneTimePreKeyId(opkId)
                .oneTimePreKeyPub(opkPub)
                .build();
    }

    /** Returns an unused prekey that no other request can receive, or null to fall back to 3-DH. */
    private OneTimePreKey claimOneTimePreKey(Long userId) {
        for (int attempt = 0; attempt < MAX_CLAIM_ATTEMPTS; attempt++) {
            Optional<OneTimePreKey> candidate =
                    oneTimePreKeyRepository.findFirstByUserIdAndConsumedFalseOrderByIdAsc(userId);
            if (candidate.isEmpty()) {
                return null;
            }
            if (oneTimePreKeyRepository.markConsumed(candidate.get().getId()) == 1) {
                return candidate.get();
            }
        }
        return null;
    }

    @Transactional(readOnly = true)
    public long countRemainingPreKeys(Long userId) {
        return oneTimePreKeyRepository.countByUserIdAndConsumedFalse(userId);
    }

    private boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
