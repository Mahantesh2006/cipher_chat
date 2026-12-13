package com.chat.realtime.repository;

import com.chat.realtime.model.OneTimePreKey;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface OneTimePreKeyRepository extends JpaRepository<OneTimePreKey, Long> {
    Optional<OneTimePreKey> findFirstByUserIdAndConsumedFalseOrderByIdAsc(Long userId);
    long countByUserIdAndConsumedFalse(Long userId);
    void deleteByUserId(Long userId);
}
