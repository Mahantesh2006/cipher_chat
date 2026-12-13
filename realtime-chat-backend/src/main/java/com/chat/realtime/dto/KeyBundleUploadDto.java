package com.chat.realtime.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class KeyBundleUploadDto {
    private String identityKeyEd25519Pub;
    private String identityKeyX25519Pub;
    private Long signedPreKeyId;
    private String signedPreKeyPub;
    private String signedPreKeySignature;
    private List<OneTimePreKeyDto> oneTimePreKeys;

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class OneTimePreKeyDto {
        private Long keyId;
        private String publicKey;
    }
}
