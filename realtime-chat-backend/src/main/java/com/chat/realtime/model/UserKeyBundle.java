package com.chat.realtime.model;

import jakarta.persistence.*;
import lombok.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "user_key_bundles")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class UserKeyBundle {

    @Id
    private Long userId;

    @Column(nullable = false, length = 128)
    private String identityKeyEd25519Pub;

    @Column(nullable = false, length = 128)
    private String identityKeyX25519Pub;

    @Column(nullable = false)
    private Long signedPreKeyId;

    @Column(nullable = false, length = 128)
    private String signedPreKeyPub;

    @Column(nullable = false, length = 256)
    private String signedPreKeySignature;

    @Column(nullable = false)
    private LocalDateTime updatedAt;
}
