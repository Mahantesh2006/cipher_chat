package com.example.chatapp.crypto;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware-backed (TEE/StrongBox where available) AES-256-GCM wrapper
 * using Android Keystore. The master key never leaves the Keystore.
 */
public class KeystoreCryptoBox {

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "cipherlab_master_key_v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;

    private final SecretKey masterKey;

    public KeystoreCryptoBox() {
        masterKey = loadOrCreateMasterKey();
    }

    /** Static lock: two threads must never both create the key, or data sealed by the first is lost. */
    private static synchronized SecretKey loadOrCreateMasterKey() {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (!ks.containsAlias(KEY_ALIAS)) {
                KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
                kg.init(new KeyGenParameterSpec.Builder(
                        KEY_ALIAS,
                        KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build());
                return kg.generateKey();
            }
            return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize Android Keystore master key", e);
        }
    }

    public byte[] encryptBytes(byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, masterKey);
        byte[] iv = cipher.getIV();
        byte[] ct = cipher.doFinal(plaintext);
        ByteBuffer buf = ByteBuffer.allocate(1 + iv.length + ct.length);
        buf.put((byte) iv.length);
        buf.put(iv);
        buf.put(ct);
        return buf.array();
    }

    public byte[] decryptBytes(byte[] blob) throws Exception {
        ByteBuffer buf = ByteBuffer.wrap(blob);
        int ivLen = buf.get() & 0xFF;
        if (ivLen != GCM_IV_LEN) {
            throw new SecurityException("Unexpected GCM IV length");
        }
        byte[] iv = new byte[ivLen];
        buf.get(iv);
        byte[] ct = new byte[buf.remaining()];
        buf.get(ct);
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return cipher.doFinal(ct);
    }

    public String encryptString(String plaintext) throws Exception {
        if (plaintext == null) return null;
        return Base64.encodeToString(
                encryptBytes(plaintext.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
    }

    public String decryptString(String b64Blob) throws Exception {
        if (b64Blob == null) return null;
        byte[] pt = decryptBytes(Base64.decode(b64Blob, Base64.NO_WRAP));
        return new String(pt, StandardCharsets.UTF_8);
    }
}
