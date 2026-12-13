package com.chat.realtime.model;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(name = "one_time_pre_keys", indexes = {
    @Index(name = "idx_opk_user_consumed", columnList = "userId,consumed")
}, uniqueConstraints = {
    @UniqueConstraint(name = "uk_opk_user_key", columnNames = {"userId", "keyId"})
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class OneTimePreKey {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long userId;

    @Column(nullable = false)
    private Long keyId;

    @Column(nullable = false, length = 128)
    private String publicKey;

    @Column(nullable = false)
    @Builder.Default
    private boolean consumed = false;
}
