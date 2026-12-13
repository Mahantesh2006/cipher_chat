package com.chat.realtime.repository;

import com.chat.realtime.model.OneTimePreKey;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.Set;

public interface OneTimePreKeyRepository extends JpaRepository<OneTimePreKey, Long> {
    Optional<OneTimePreKey> findFirstByUserIdAndConsumedFalseOrderByIdAsc(Long userId);

    long countByUserIdAndConsumedFalse(Long userId);

    @Query("select k.keyId from OneTimePreKey k where k.userId = :userId")
    Set<Long> findKeyIdsByUserId(@Param("userId") Long userId);

    /** Claims a prekey. Returns 0 if a concurrent request already claimed it. */
    @Modifying
    @Query("update OneTimePreKey k set k.consumed = true where k.id = :id and k.consumed = false")
    int markConsumed(@Param("id") Long id);

    @Modifying
    @Query("delete from OneTimePreKey k where k.userId = :userId")
    void deleteAllForUser(@Param("userId") Long userId);
}
