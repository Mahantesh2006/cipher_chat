package com.example.chatapp.crypto;

import com.example.chatapp.crypto.RatchetModels.*;
import com.example.chatapp.crypto.SignalProtocolPrimitives.KeyPairBytes;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Iterator;

/**
 * Signal-inspired Simplified X3DH + Double Ratchet engine.
 * Uses HKDF-SHA256 for all key derivation and AES-256-GCM with AAD for message encryption.
 */
public final class RatchetEngine {

    private static final int MAX_SKIP = 200;
    private static final int MAX_SEEN_EPOCHS = 50;
    private static final byte[] X3DH_INFO = "CipherLab_X3DH_v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] RK_INFO = "CipherLab_RK_v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CK_INFO = "CipherLab_CK_v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] MK_INFO = "CipherLab_MK_v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] ZERO_SALT_32 = new byte[32];

    public static class ReplayException extends SecurityException {
        public ReplayException(String msg) { super(msg); }
    }

    public static class KeyVerificationException extends SecurityException {
        public KeyVerificationException(String msg) { super(msg); }
    }

    public interface PreKeyLookup {
        byte[] getSignedPreKeyPrivate(long signedPreKeyId);
        /** Must not delete the key: it is only spent once the first message has authenticated. */
        byte[] getOneTimePreKeyPrivate(long oneTimePreKeyId);
    }

    private RatchetEngine() {}

    public static boolean verifySignedPreKey(RemoteKeyBundle bundle) {
        if (bundle == null || bundle.identityKeyEd25519Pub == null
                || bundle.signedPreKeyPub == null || bundle.signedPreKeySignature == null) {
            return false;
        }
        byte[] edPub = SignalProtocolPrimitives.unb64(bundle.identityKeyEd25519Pub);
        byte[] spkPub = SignalProtocolPrimitives.unb64(bundle.signedPreKeyPub);
        byte[] sig = SignalProtocolPrimitives.unb64(bundle.signedPreKeySignature);
        return SignalProtocolPrimitives.verifyEd25519(edPub, sig, spkPub);
    }

    public static RatchetState initAliceSession(
            IdentityKeyPair aliceIdentity,
            RemoteKeyBundle bobBundle) throws GeneralSecurityException {

        if (!verifySignedPreKey(bobBundle)) {
            throw new KeyVerificationException("Invalid Signed Prekey Ed25519 signature");
        }

        KeyPairBytes ephemeral = SignalProtocolPrimitives.generateX25519KeyPair();
        byte[] ikAPriv = SignalProtocolPrimitives.unb64(aliceIdentity.x25519PrivB64);
        byte[] ikBPub = SignalProtocolPrimitives.unb64(bobBundle.identityKeyX25519Pub);
        byte[] spkBPub = SignalProtocolPrimitives.unb64(bobBundle.signedPreKeyPub);

        byte[] dh1 = SignalProtocolPrimitives.dh(ikAPriv, spkBPub);
        byte[] dh2 = SignalProtocolPrimitives.dh(ephemeral.privateKey, ikBPub);
        byte[] dh3 = SignalProtocolPrimitives.dh(ephemeral.privateKey, spkBPub);
        byte[] dh4 = null;
        if (bobBundle.oneTimePreKeyPub != null) {
            byte[] opkBPub = SignalProtocolPrimitives.unb64(bobBundle.oneTimePreKeyPub);
            dh4 = SignalProtocolPrimitives.dh(ephemeral.privateKey, opkBPub);
        }

        byte[] sk = deriveX3dhSecret(dh1, dh2, dh3, dh4);

        // Initial DH ratchet for Alice's sending chain
        KeyPairBytes aliceRatchet = SignalProtocolPrimitives.generateX25519KeyPair();
        byte[] dhInit = SignalProtocolPrimitives.dh(aliceRatchet.privateKey, spkBPub);
        byte[] rkAndCk = SignalProtocolPrimitives.hkdfSha256(dhInit, sk, RK_INFO, 64);

        byte[] rootKey = Arrays.copyOfRange(rkAndCk, 0, 32);
        byte[] sendChainKey = Arrays.copyOfRange(rkAndCk, 32, 64);

        SignalProtocolPrimitives.zeroize(sk);
        SignalProtocolPrimitives.zeroize(dhInit);
        SignalProtocolPrimitives.zeroize(rkAndCk);

        RatchetState state = new RatchetState();
        state.peerUserId = bobBundle.userId;
        state.peerIdentityEd25519PubB64 = bobBundle.identityKeyEd25519Pub;
        state.peerIdentityX25519PubB64 = bobBundle.identityKeyX25519Pub;
        state.rootKeyB64 = SignalProtocolPrimitives.b64(rootKey);
        state.sendChainKeyB64 = SignalProtocolPrimitives.b64(sendChainKey);
        state.recvChainKeyB64 = null;
        state.dhSelfPrivB64 = SignalProtocolPrimitives.b64(aliceRatchet.privateKey);
        state.dhSelfPubB64 = SignalProtocolPrimitives.b64(aliceRatchet.publicKey);
        state.dhRemotePubB64 = bobBundle.signedPreKeyPub;
        state.ns = 0;
        state.nr = 0;
        state.pn = 0;

        X3dhHeader x3dh = new X3dhHeader();
        x3dh.senderIdentityEd25519Pub = aliceIdentity.ed25519PubB64;
        x3dh.senderIdentityX25519Pub = aliceIdentity.x25519PubB64;
        x3dh.senderEphemeralPub = SignalProtocolPrimitives.b64(ephemeral.publicKey);
        x3dh.recipientSignedPreKeyId = bobBundle.signedPreKeyId;
        x3dh.recipientOneTimePreKeyId = bobBundle.oneTimePreKeyId;
        state.pendingX3dhHeader = x3dh;

        SignalProtocolPrimitives.zeroize(ephemeral.privateKey);
        return state;
    }

    public static RatchetState initBobSession(
            IdentityKeyPair bobIdentity,
            SignedPreKeyPair bobSignedPreKey,
            PreKeyLookup preKeyLookup,
            long aliceUserId,
            X3dhHeader x3dh) throws GeneralSecurityException {

        byte[] spkBPriv = preKeyLookup.getSignedPreKeyPrivate(x3dh.recipientSignedPreKeyId);
        if (spkBPriv == null) {
            throw new KeyVerificationException("Unknown Signed Prekey ID: " + x3dh.recipientSignedPreKeyId);
        }

        byte[] ikBPriv = SignalProtocolPrimitives.unb64(bobIdentity.x25519PrivB64);
        byte[] ikAPub = SignalProtocolPrimitives.unb64(x3dh.senderIdentityX25519Pub);
        byte[] ekAPub = SignalProtocolPrimitives.unb64(x3dh.senderEphemeralPub);

        byte[] dh1 = SignalProtocolPrimitives.dh(spkBPriv, ikAPub);
        byte[] dh2 = SignalProtocolPrimitives.dh(ikBPriv, ekAPub);
        byte[] dh3 = SignalProtocolPrimitives.dh(spkBPriv, ekAPub);
        byte[] dh4 = null;
        if (x3dh.recipientOneTimePreKeyId != null) {
            byte[] opkBPriv = preKeyLookup.getOneTimePreKeyPrivate(x3dh.recipientOneTimePreKeyId);
            if (opkBPriv == null) {
                throw new KeyVerificationException("One-time prekey missing or already consumed");
            }
            dh4 = SignalProtocolPrimitives.dh(opkBPriv, ekAPub);
            SignalProtocolPrimitives.zeroize(opkBPriv);
        }

        byte[] sk = deriveX3dhSecret(dh1, dh2, dh3, dh4);

        RatchetState state = new RatchetState();
        state.peerUserId = aliceUserId;
        state.peerIdentityEd25519PubB64 = x3dh.senderIdentityEd25519Pub;
        state.peerIdentityX25519PubB64 = x3dh.senderIdentityX25519Pub;
        state.peerBaseKeyB64 = x3dh.senderEphemeralPub;
        state.rootKeyB64 = SignalProtocolPrimitives.b64(sk);
        state.sendChainKeyB64 = null;
        state.recvChainKeyB64 = null;
        state.dhSelfPrivB64 = bobSignedPreKey.privB64;
        state.dhSelfPubB64 = bobSignedPreKey.pubB64;
        state.dhRemotePubB64 = null;
        state.ns = 0;
        state.nr = 0;
        state.pn = 0;
        state.pendingX3dhHeader = null;

        SignalProtocolPrimitives.zeroize(sk);
        return state;
    }

    public static RatchetEnvelope encrypt(
            RatchetState state,
            long senderId,
            long recipientId,
            byte[] plaintext) throws GeneralSecurityException {

        if (state.sendChainKeyB64 == null) {
            throw new IllegalStateException("Send chain not initialized");
        }

        byte[] ck = SignalProtocolPrimitives.unb64(state.sendChainKeyB64);
        byte[][] derived = kdfChain(ck);
        byte[] nextCk = derived[0];
        byte[] mk = derived[1];

        int msgNum = state.ns;
        state.ns += 1;
        state.sendChainKeyB64 = SignalProtocolPrimitives.b64(nextCk);

        byte[] aad = buildAad(senderId, recipientId, msgNum, state.dhSelfPubB64);
        byte[] ct = SignalProtocolPrimitives.aeadEncrypt(mk, plaintext, aad);

        SignalProtocolPrimitives.zeroize(ck);
        SignalProtocolPrimitives.zeroize(nextCk);
        SignalProtocolPrimitives.zeroize(mk);

        RatchetHeader header = new RatchetHeader();
        header.dhPub = state.dhSelfPubB64;
        header.pn = state.pn;
        header.n = msgNum;
        header.x3dh = state.pendingX3dhHeader;

        RatchetEnvelope env = new RatchetEnvelope();
        env.header = header;
        env.ciphertext = SignalProtocolPrimitives.b64(ct);
        return env;
    }

    public static byte[] decrypt(
            RatchetState state,
            long senderId,
            long recipientId,
            RatchetEnvelope envelope) throws GeneralSecurityException {

        if (envelope == null || envelope.header == null || envelope.ciphertext == null) {
            throw new GeneralSecurityException("Malformed ratchet envelope");
        }

        RatchetHeader header = envelope.header;
        String skipKey = header.dhPub + ":" + header.n;

        // 1. Check skipped message keys (out-of-order delivery)
        if (state.skippedMessageKeys.containsKey(skipKey)) {
            byte[] mk = SignalProtocolPrimitives.unb64(state.skippedMessageKeys.remove(skipKey));
            try {
                byte[] aad = buildAad(senderId, recipientId, header.n, header.dhPub);
                return SignalProtocolPrimitives.aeadDecrypt(mk, SignalProtocolPrimitives.unb64(envelope.ciphertext), aad);
            } finally {
                SignalProtocolPrimitives.zeroize(mk);
            }
        }

        // 2. Reject replays from retired DH ratchet epochs
        if (state.seenRemoteDhPubs.contains(header.dhPub)) {
            throw new ReplayException("Replayed message from retired DH ratchet epoch");
        }

        // 3. DH Ratchet step if sender rotated their ratchet public key
        if (state.dhRemotePubB64 == null || !header.dhPub.equals(state.dhRemotePubB64)) {
            if (state.dhRemotePubB64 != null) {
                skipMessageKeys(state, header.pn);
                recordSeenEpoch(state, state.dhRemotePubB64);
            }
            dhRatchetStep(state, header.dhPub);
            // Peer has replied or initiated, so X3DH header is no longer needed on future sends
            state.pendingX3dhHeader = null;
        }

        // 4. Reject replays in current epoch
        if (header.n < state.nr) {
            throw new ReplayException("Replayed message counter: n=" + header.n + " < nr=" + state.nr);
        }

        // 5. Skip any missing messages up to header.n
        skipMessageKeys(state, header.n);

        // 6. Advance receiving chain for header.n
        byte[] recvCk = SignalProtocolPrimitives.unb64(state.recvChainKeyB64);
        byte[][] derived = kdfChain(recvCk);
        byte[] nextCk = derived[0];
        byte[] mk = derived[1];

        try {
            byte[] aad = buildAad(senderId, recipientId, header.n, header.dhPub);
            byte[] plaintext = SignalProtocolPrimitives.aeadDecrypt(
                    mk, SignalProtocolPrimitives.unb64(envelope.ciphertext), aad);
            // Commit chain advance only after AEAD authentication succeeds
            state.recvChainKeyB64 = SignalProtocolPrimitives.b64(nextCk);
            state.nr += 1;
            return plaintext;
        } finally {
            SignalProtocolPrimitives.zeroize(recvCk);
            SignalProtocolPrimitives.zeroize(nextCk);
            SignalProtocolPrimitives.zeroize(mk);
        }
    }

    private static void skipMessageKeys(RatchetState state, int until) throws GeneralSecurityException {
        if (state.recvChainKeyB64 == null) {
            return;
        }
        if (state.nr + MAX_SKIP < until) {
            throw new GeneralSecurityException("Exceeded maximum skipped message keys (" + MAX_SKIP + ")");
        }
        byte[] ck = SignalProtocolPrimitives.unb64(state.recvChainKeyB64);
        while (state.nr < until) {
            byte[][] derived = kdfChain(ck);
            SignalProtocolPrimitives.zeroize(ck);
            ck = derived[0];
            byte[] mk = derived[1];
            String key = state.dhRemotePubB64 + ":" + state.nr;
            if (state.skippedMessageKeys.size() >= MAX_SKIP) {
                Iterator<String> it = state.skippedMessageKeys.keySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            state.skippedMessageKeys.put(key, SignalProtocolPrimitives.b64(mk));
            SignalProtocolPrimitives.zeroize(mk);
            state.nr += 1;
        }
        state.recvChainKeyB64 = SignalProtocolPrimitives.b64(ck);
        SignalProtocolPrimitives.zeroize(ck);
    }

    private static void dhRatchetStep(RatchetState state, String remoteDhPubB64)
            throws GeneralSecurityException {
        state.pn = state.ns;
        state.ns = 0;
        state.nr = 0;
        state.dhRemotePubB64 = remoteDhPubB64;

        byte[] rootKey = SignalProtocolPrimitives.unb64(state.rootKeyB64);
        byte[] selfPriv = SignalProtocolPrimitives.unb64(state.dhSelfPrivB64);
        byte[] remotePub = SignalProtocolPrimitives.unb64(remoteDhPubB64);

        // Receive chain step
        byte[] dhRecv = SignalProtocolPrimitives.dh(selfPriv, remotePub);
        byte[] rkAndRecvCk = SignalProtocolPrimitives.hkdfSha256(dhRecv, rootKey, RK_INFO, 64);
        byte[] newRoot1 = Arrays.copyOfRange(rkAndRecvCk, 0, 32);
        byte[] recvCk = Arrays.copyOfRange(rkAndRecvCk, 32, 64);

        // Generate fresh ephemeral ratchet keypair & compute send chain step
        KeyPairBytes newSelf = SignalProtocolPrimitives.generateX25519KeyPair();
        byte[] dhSend = SignalProtocolPrimitives.dh(newSelf.privateKey, remotePub);
        byte[] rkAndSendCk = SignalProtocolPrimitives.hkdfSha256(dhSend, newRoot1, RK_INFO, 64);
        byte[] newRoot2 = Arrays.copyOfRange(rkAndSendCk, 0, 32);
        byte[] sendCk = Arrays.copyOfRange(rkAndSendCk, 32, 64);

        state.rootKeyB64 = SignalProtocolPrimitives.b64(newRoot2);
        state.recvChainKeyB64 = SignalProtocolPrimitives.b64(recvCk);
        state.sendChainKeyB64 = SignalProtocolPrimitives.b64(sendCk);
        state.dhSelfPrivB64 = SignalProtocolPrimitives.b64(newSelf.privateKey);
        state.dhSelfPubB64 = SignalProtocolPrimitives.b64(newSelf.publicKey);

        SignalProtocolPrimitives.zeroize(rootKey);
        SignalProtocolPrimitives.zeroize(selfPriv);
        SignalProtocolPrimitives.zeroize(dhRecv);
        SignalProtocolPrimitives.zeroize(rkAndRecvCk);
        SignalProtocolPrimitives.zeroize(newRoot1);
        SignalProtocolPrimitives.zeroize(recvCk);
        SignalProtocolPrimitives.zeroize(dhSend);
        SignalProtocolPrimitives.zeroize(rkAndSendCk);
        SignalProtocolPrimitives.zeroize(newRoot2);
        SignalProtocolPrimitives.zeroize(sendCk);
    }

    private static void recordSeenEpoch(RatchetState state, String dhPub) {
        if (state.seenRemoteDhPubs.size() >= MAX_SEEN_EPOCHS) {
            Iterator<String> it = state.seenRemoteDhPubs.iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        state.seenRemoteDhPubs.add(dhPub);
    }

    private static byte[][] kdfChain(byte[] chainKey) throws GeneralSecurityException {
        byte[] nextCk = SignalProtocolPrimitives.hkdfSha256(chainKey, ZERO_SALT_32, CK_INFO, 32);
        byte[] mk = SignalProtocolPrimitives.hkdfSha256(chainKey, ZERO_SALT_32, MK_INFO, 32);
        return new byte[][]{nextCk, mk};
    }

    private static byte[] deriveX3dhSecret(byte[] dh1, byte[] dh2, byte[] dh3, byte[] dh4)
            throws GeneralSecurityException {
        int len = 32 + dh1.length + dh2.length + dh3.length + (dh4 != null ? dh4.length : 0);
        byte[] ikm = new byte[len];
        // Signal X3DH 32-byte 0xFF domain separator
        Arrays.fill(ikm, 0, 32, (byte) 0xFF);
        int pos = 32;
        System.arraycopy(dh1, 0, ikm, pos, dh1.length); pos += dh1.length;
        System.arraycopy(dh2, 0, ikm, pos, dh2.length); pos += dh2.length;
        System.arraycopy(dh3, 0, ikm, pos, dh3.length); pos += dh3.length;
        if (dh4 != null) {
            System.arraycopy(dh4, 0, ikm, pos, dh4.length);
        }
        try {
            return SignalProtocolPrimitives.hkdfSha256(ikm, ZERO_SALT_32, X3DH_INFO, 32);
        } finally {
            SignalProtocolPrimitives.zeroize(ikm);
            SignalProtocolPrimitives.zeroize(dh1);
            SignalProtocolPrimitives.zeroize(dh2);
            SignalProtocolPrimitives.zeroize(dh3);
            if (dh4 != null) SignalProtocolPrimitives.zeroize(dh4);
        }
    }

    public static byte[] buildAad(long senderId, long recipientId, int messageNumber, String dhPub) {
        String aadStr = "CipherLab_v1|" + senderId + "|" + recipientId + "|" + messageNumber + "|" + dhPub;
        return aadStr.getBytes(StandardCharsets.UTF_8);
    }
}
