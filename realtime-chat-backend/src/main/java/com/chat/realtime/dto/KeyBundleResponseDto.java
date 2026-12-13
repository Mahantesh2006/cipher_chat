package com.chat.realtime.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class KeyBundleResponseDto {
    private Long userId;
    private String identityKeyEd25519Pub;
    private String identityKeyX25519Pub;
    private Long signedPreKeyId;
    private String signedPreKeyPub;
    private String signedPreKeySignature;
    private Long oneTimePreKeyId;
    private String oneTimePreKeyPub;
}
