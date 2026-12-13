package com.example.chatapp.crypto;

import com.google.crypto.tink.subtle.AesGcmHkdfStreaming;
import com.google.crypto.tink.subtle.AesGcmJce;
import com.google.crypto.tink.subtle.Base64;
import com.google.crypto.tink.subtle.Ed25519Sign;
import com.google.crypto.tink.subtle.Ed25519Verify;
import com.google.crypto.tink.subtle.Hkdf;
import com.google.crypto.tink.subtle.X25519;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Vetted cryptographic primitives backed exclusively by Google Tink.
 * No custom cryptographic algorithms are implemented here.
 */
public final class SignalProtocolPrimitives {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private SignalProtocolPrimitives() {}

    public static final class KeyPairBytes {
        public final byte[] privateKey;
        public final byte[] publicKey;

        public KeyPairBytes(byte[] privateKey, byte[] publicKey) {
            this.privateKey = privateKey;
            this.publicKey = publicKey;
        }
    }

    public static KeyPairBytes generateX25519KeyPair() throws GeneralSecurityException {
        byte[] priv = X25519.generatePrivateKey();
        byte[] pub = X25519.publicFromPrivate(priv);
        return new KeyPairBytes(priv, pub);
    }

    public static KeyPairBytes generateEd25519KeyPair() throws GeneralSecurityException {
        Ed25519Sign.KeyPair kp = Ed25519Sign.KeyPair.newKeyPair();
        return new KeyPairBytes(kp.getPrivateKey(), kp.getPublicKey());
    }

    public static byte[] signEd25519(byte[] privateKey, byte[] message) throws GeneralSecurityException {
        Ed25519Sign signer = new Ed25519Sign(privateKey);
        return signer.sign(message);
    }

    public static boolean verifyEd25519(byte[] publicKey, byte[] signature, byte[] message) {
        try {
            Ed25519Verify verifier = new Ed25519Verify(publicKey);
            verifier.verify(signature, message);
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static byte[] dh(byte[] privateKey, byte[] publicKey) throws GeneralSecurityException {
        return X25519.computeSharedSecret(privateKey, publicKey);
    }

    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outputLength)
            throws GeneralSecurityException {
        return Hkdf.computeHkdf("HMACSHA256", ikm, salt, info, outputLength);
    }

    public static byte[] aeadEncrypt(byte[] key32, byte[] plaintext, byte[] aad)
            throws GeneralSecurityException {
        AesGcmJce aesGcm = new AesGcmJce(key32);
        return aesGcm.encrypt(plaintext, aad);
    }

    public static byte[] aeadDecrypt(byte[] key32, byte[] ciphertext, byte[] aad)
            throws GeneralSecurityException {
        AesGcmJce aesGcm = new AesGcmJce(key32);
        return aesGcm.decrypt(ciphertext, aad);
    }

    public static byte[] generateRandomKey32() {
        byte[] key = new byte[32];
        SECURE_RANDOM.nextBytes(key);
        return key;
    }

    public static void encryptFileStreaming(File inputFile, File outputFile, byte[] fileKey32)
            throws Exception {
        AesGcmHkdfStreaming streamingAead = new AesGcmHkdfStreaming(
                fileKey32, "HmacSha256", 32, 64 * 1024, 0);
        try (FileInputStream fis = new FileInputStream(inputFile);
             FileOutputStream fos = new FileOutputStream(outputFile);
             OutputStream encStream = streamingAead.newEncryptingStream(fos, new byte[0])) {
            byte[] buffer = new byte[16 * 1024];
            int read;
            while ((read = fis.read(buffer)) != -1) {
                encStream.write(buffer, 0, read);
            }
        }
    }

    public static void decryptFileStreaming(InputStream inputStream, File outputFile, byte[] fileKey32)
            throws Exception {
        AesGcmHkdfStreaming streamingAead = new AesGcmHkdfStreaming(
                fileKey32, "HmacSha256", 32, 64 * 1024, 0);
        try (InputStream decStream = streamingAead.newDecryptingStream(inputStream, new byte[0]);
             FileOutputStream fos = new FileOutputStream(outputFile)) {
            byte[] buffer = new byte[16 * 1024];
            int read;
            while ((read = decStream.read(buffer)) != -1) {
                fos.write(buffer, 0, read);
            }
        }
    }

    public static byte[] sha256(byte[] input) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(input);
    }

    /**
     * Computes a deterministic 60-digit Safety Number for two participants
     * so both phones display the exact same fingerprint regardless of who initiated.
     */
    public static String computeSafetyNumber(
            long userAId, byte[] userAEdPub, byte[] userAXPub,
            long userBId, byte[] userBEdPub, byte[] userBXPub) throws GeneralSecurityException {
        byte[] firstBlock;
        byte[] secondBlock;
        byte[] blockA = concatIdentity(userAId, userAEdPub, userAXPub);
        byte[] blockB = concatIdentity(userBId, userBEdPub, userBXPub);

        if (userAId <= userBId) {
            firstBlock = blockA;
            secondBlock = blockB;
        } else {
            firstBlock = blockB;
            secondBlock = blockA;
        }

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update("CipherLab_SafetyNumber_v1".getBytes(StandardCharsets.UTF_8));
        md.update(firstBlock);
        md.update(secondBlock);
        byte[] hash = md.digest();

        // Iterative stretching (5200 rounds, Signal-style)
        for (int i = 0; i < 5200; i++) {
            md.reset();
            md.update(hash);
            md.update(firstBlock);
            md.update(secondBlock);
            hash = md.digest();
        }

        StringBuilder digits = new StringBuilder(60);
        for (int i = 0; i < 12; i++) {
            int offset = (i * 2) % (hash.length - 4);
            long chunk = ((long) (hash[offset] & 0xFF) << 24)
                    | ((long) (hash[offset + 1] & 0xFF) << 16)
                    | ((long) (hash[offset + 2] & 0xFF) << 8)
                    | ((long) (hash[offset + 3] & 0xFF));
            long fiveDigits = chunk % 100000L;
            if (i > 0) digits.append(' ');
            digits.append(String.format(java.util.Locale.US, "%05d", fiveDigits));
        }
        return digits.toString();
    }

    private static byte[] concatIdentity(long userId, byte[] edPub, byte[] xPub) {
        ByteBuffer buf = ByteBuffer.allocate(8 + edPub.length + xPub.length);
        buf.putLong(userId);
        buf.put(edPub);
        buf.put(xPub);
        return buf.array();
    }

    public static String b64(byte[] data) {
        return Base64.encodeToString(data, Base64.NO_WRAP);
    }

    public static byte[] unb64(String b64) {
        return Base64.decode(b64, Base64.NO_WRAP);
    }

    public static void zeroize(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }
}
