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
import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class KeyBundleService {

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
            List<OneTimePreKey> entities = dto.getOneTimePreKeys().stream()
                    .filter(k -> k.getKeyId() != null && !isBlank(k.getPublicKey()))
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

        OneTimePreKey opk = oneTimePreKeyRepository
                .findFirstByUserIdAndConsumedFalseOrderByIdAsc(targetUserId)
                .orElse(null);

        Long opkId = null;
        String opkPub = null;
        if (opk != null) {
            opk.setConsumed(true);
            oneTimePreKeyRepository.save(opk);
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

    @Transactional(readOnly = true)
    public long countRemainingPreKeys(Long userId) {
        return oneTimePreKeyRepository.countByUserIdAndConsumedFalse(userId);
    }

    private boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
