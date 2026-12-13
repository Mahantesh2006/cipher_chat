package com.example.chatapp.api;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import com.example.chatapp.crypto.KeystoreCryptoBox;
import com.example.chatapp.crypto.RatchetEngine;
import com.example.chatapp.crypto.RatchetModels.*;
import com.example.chatapp.crypto.SignalProtocolPrimitives;
import com.example.chatapp.crypto.SignalProtocolPrimitives.KeyPairBytes;
import com.example.chatapp.storage.LocalMessageStore;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Manages CipherLab Chat's Signal-inspired end-to-end encryption:
 * - Ed25519 identity signing keys + X25519 identity agreement keys
 * - Signed Prekey + One-Time Prekeys for Simplified X3DH
 * - Double Ratchet sessions with HKDF-SHA256 & AES-256-GCM (AAD)
 * - Tink AesGcmHkdfStreaming for chunked file encryption
 * - All private keys, ratchet states, and local chat history encrypted at rest
 *   using an Android Keystore AES-256-GCM master key.
 */
public class CryptoManager implements RatchetEngine.PreKeyLookup {
    private static final String TAG = "CryptoManager";
    private static final String PREF_NAME = "CipherLabCryptoPrefs";
    private static final String KEY_IDENTITY = "enc_identity_keys";
    private static final String KEY_SIGNED_PREKEY = "enc_signed_prekey";
    private static final String KEY_ONE_TIME_PREKEYS = "enc_one_time_prekeys";
    private static final String KEY_NEXT_OPK_ID = "next_opk_id";

    private final SharedPreferences prefs;
    private final KeystoreCryptoBox cryptoBox;
    private final LocalMessageStore messageStore;
    private final Gson gson = new Gson();

    private IdentityKeyPair identityKeys;
    private SignedPreKeyPair signedPreKey;
    private Map<Long, OneTimePreKeyPair> oneTimePreKeys;

    public CryptoManager(Context context) {
        Context appCtx = context.getApplicationContext();
        this.prefs = appCtx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        this.cryptoBox = new KeystoreCryptoBox();
        this.messageStore = new LocalMessageStore(appCtx, cryptoBox);
        loadOrGenerateKeys();
    }

    public LocalMessageStore getMessageStore() {
        return messageStore;
    }

    private synchronized void loadOrGenerateKeys() {
        try {
            String encId = prefs.getString(KEY_IDENTITY, null);
            String encSpk = prefs.getString(KEY_SIGNED_PREKEY, null);
            String encOpks = prefs.getString(KEY_ONE_TIME_PREKEYS, null);

            if (encId != null && encSpk != null && encOpks != null) {
                identityKeys = gson.fromJson(cryptoBox.decryptString(encId), IdentityKeyPair.class);
                signedPreKey = gson.fromJson(cryptoBox.decryptString(encSpk), SignedPreKeyPair.class);
                Type mapType = new TypeToken<Map<Long, OneTimePreKeyPair>>() {}.getType();
                oneTimePreKeys = gson.fromJson(cryptoBox.decryptString(encOpks), mapType);
                if (oneTimePreKeys == null) oneTimePreKeys = new HashMap<>();
                return;
            }
        } catch (Exception e) {
            Log.w(TAG, "Re-initializing keystore-protected identity keys");
        }
        generateFreshIdentityAndPreKeys();
    }

    private synchronized void generateFreshIdentityAndPreKeys() {
        try {
            KeyPairBytes ed = SignalProtocolPrimitives.generateEd25519KeyPair();
            KeyPairBytes x = SignalProtocolPrimitives.generateX25519KeyPair();

            identityKeys = new IdentityKeyPair();
            identityKeys.ed25519PrivB64 = SignalProtocolPrimitives.b64(ed.privateKey);
            identityKeys.ed25519PubB64 = SignalProtocolPrimitives.b64(ed.publicKey);
            identityKeys.x25519PrivB64 = SignalProtocolPrimitives.b64(x.privateKey);
            identityKeys.x25519PubB64 = SignalProtocolPrimitives.b64(x.publicKey);

            KeyPairBytes spk = SignalProtocolPrimitives.generateX25519KeyPair();
            byte[] sig = SignalProtocolPrimitives.signEd25519(ed.privateKey, spk.publicKey);

            signedPreKey = new SignedPreKeyPair();
            signedPreKey.keyId = 1L;
            signedPreKey.privB64 = SignalProtocolPrimitives.b64(spk.privateKey);
            signedPreKey.pubB64 = SignalProtocolPrimitives.b64(spk.publicKey);
            signedPreKey.signatureB64 = SignalProtocolPrimitives.b64(sig);

            oneTimePreKeys = new HashMap<>();
            List<OneTimePreKeyPair> batch = generateOneTimePreKeysInternal(20);
            for (OneTimePreKeyPair p : batch) {
                oneTimePreKeys.put(p.keyId, p);
            }

            persistKeys();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate identity keys", e);
        }
    }

    private List<OneTimePreKeyPair> generateOneTimePreKeysInternal(int count)
            throws GeneralSecurityException {
        long nextId = prefs.getLong(KEY_NEXT_OPK_ID, 1L);
        List<OneTimePreKeyPair> generated = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            KeyPairBytes kp = SignalProtocolPrimitives.generateX25519KeyPair();
            OneTimePreKeyPair opk = new OneTimePreKeyPair();
            opk.keyId = nextId++;
            opk.privB64 = SignalProtocolPrimitives.b64(kp.privateKey);
            opk.pubB64 = SignalProtocolPrimitives.b64(kp.publicKey);
            generated.add(opk);
        }
        prefs.edit().putLong(KEY_NEXT_OPK_ID, nextId).apply();
        return generated;
    }

    private synchronized void persistKeys() throws Exception {
        prefs.edit()
                .putString(KEY_IDENTITY, cryptoBox.encryptString(gson.toJson(identityKeys)))
                .putString(KEY_SIGNED_PREKEY, cryptoBox.encryptString(gson.toJson(signedPreKey)))
                .putString(KEY_ONE_TIME_PREKEYS, cryptoBox.encryptString(gson.toJson(oneTimePreKeys)))
                .apply();
    }

    public String getPublicKeyBase64() {
        return identityKeys.x25519PubB64;
    }

    public IdentityKeyPair getIdentityKeys() {
        return identityKeys;
    }

    public synchronized Map<String, Object> buildKeyBundleUploadPayload() {
        Map<String, Object> payload = new HashMap<>();
        payload.put("identityKeyEd25519Pub", identityKeys.ed25519PubB64);
        payload.put("identityKeyX25519Pub", identityKeys.x25519PubB64);
        payload.put("signedPreKeyId", signedPreKey.keyId);
        payload.put("signedPreKeyPub", signedPreKey.pubB64);
        payload.put("signedPreKeySignature", signedPreKey.signatureB64);

        List<Map<String, Object>> opkList = new ArrayList<>();
        for (OneTimePreKeyPair p : oneTimePreKeys.values()) {
            Map<String, Object> item = new HashMap<>();
            item.put("keyId", p.keyId);
            item.put("publicKey", p.pubB64);
            opkList.add(item);
        }
        payload.put("oneTimePreKeys", opkList);
        return payload;
    }

    public synchronized List<Map<String, Object>> generateReplenishPreKeys(int count) throws Exception {
        List<OneTimePreKeyPair> batch = generateOneTimePreKeysInternal(count);
        List<Map<String, Object>> out = new ArrayList<>(count);
        for (OneTimePreKeyPair p : batch) {
            oneTimePreKeys.put(p.keyId, p);
            Map<String, Object> item = new HashMap<>();
            item.put("keyId", p.keyId);
            item.put("publicKey", p.pubB64);
            out.add(item);
        }
        persistKeys();
        return out;
    }

    public synchronized boolean hasSession(long peerId) {
        return messageStore.loadRatchetState(peerId) != null;
    }

    public synchronized void initSessionWithBundle(RemoteKeyBundle bundle) throws Exception {
        if (!RatchetEngine.verifySignedPreKey(bundle)) {
            throw new RatchetEngine.KeyVerificationException(
                    "Signed Prekey signature invalid — possible key swap!");
        }
        messageStore.checkAndPinPeerKey(
                bundle.userId, bundle.identityKeyEd25519Pub, bundle.identityKeyX25519Pub);
        RatchetState state = RatchetEngine.initAliceSession(identityKeys, bundle);
        messageStore.saveRatchetState(bundle.userId, state);
    }

    public synchronized String encryptForPeer(long selfId, long peerId, String plaintext) throws Exception {
        RatchetState state = messageStore.loadRatchetState(peerId);
        if (state == null) {
            throw new IllegalStateException("No Double Ratchet session for peer " + peerId);
        }
        RatchetEnvelope envelope = RatchetEngine.encrypt(
                state, selfId, peerId, plaintext.getBytes(StandardCharsets.UTF_8));
        messageStore.saveRatchetState(peerId, state);
        return gson.toJson(envelope);
    }

    public synchronized String decryptFromPeer(long selfId, long peerId, String envelopeJson) throws Exception {
        RatchetEnvelope envelope = gson.fromJson(envelopeJson, RatchetEnvelope.class);
        if (envelope == null || envelope.header == null) {
            throw new GeneralSecurityException("Invalid encrypted envelope");
        }

        RatchetState state = messageStore.loadRatchetState(peerId);
        if (state == null) {
            if (envelope.header.x3dh == null) {
                throw new IllegalStateException("Missing X3DH header for new session");
            }
            X3dhHeader x3dh = envelope.header.x3dh;
            messageStore.checkAndPinPeerKey(
                    peerId, x3dh.senderIdentityEd25519Pub, x3dh.senderIdentityX25519Pub);
            state = RatchetEngine.initBobSession(identityKeys, signedPreKey, this, peerId, x3dh);
        } else if (envelope.header.x3dh != null) {
            X3dhHeader x3dh = envelope.header.x3dh;
            if (!x3dh.senderIdentityEd25519Pub.equals(state.peerIdentityEd25519PubB64)) {
                // Peer re-installed or rotated identity key: flag key-change warning & re-initialize
                messageStore.checkAndPinPeerKey(
                        peerId, x3dh.senderIdentityEd25519Pub, x3dh.senderIdentityX25519Pub);
                state = RatchetEngine.initBobSession(identityKeys, signedPreKey, this, peerId, x3dh);
            }
        }

        byte[] pt = RatchetEngine.decrypt(state, peerId, selfId, envelope);
        messageStore.saveRatchetState(peerId, state);
        return new String(pt, StandardCharsets.UTF_8);
    }

    public String computeSafetyNumber(long selfId, long peerId) throws GeneralSecurityException {
        LocalMessageStore.PeerKeyRecord peer = messageStore.getPeerKey(peerId);
        if (peer == null) {
            return null;
        }
        return SignalProtocolPrimitives.computeSafetyNumber(
                selfId,
                SignalProtocolPrimitives.unb64(identityKeys.ed25519PubB64),
                SignalProtocolPrimitives.unb64(identityKeys.x25519PubB64),
                peerId,
                SignalProtocolPrimitives.unb64(peer.ed25519PubB64),
                SignalProtocolPrimitives.unb64(peer.x25519PubB64)
        );
    }

    @Override
    public byte[] getSignedPreKeyPrivate(long signedPreKeyId) {
        if (signedPreKey != null && signedPreKey.keyId == signedPreKeyId) {
            return SignalProtocolPrimitives.unb64(signedPreKey.privB64);
        }
        return null;
    }

    @Override
    public synchronized byte[] consumeOneTimePreKeyPrivate(long oneTimePreKeyId) {
        OneTimePreKeyPair pair = oneTimePreKeys.remove(oneTimePreKeyId);
        if (pair == null) return null;
        try {
            persistKeys();
        } catch (Exception e) {
            Log.e(TAG, "Failed persisting consumed prekey", e);
        }
        return SignalProtocolPrimitives.unb64(pair.privB64);
    }

    public byte[] generateFileKey() {
        return SignalProtocolPrimitives.generateRandomKey32();
    }

    public void encryptFile(File inputFile, File outputFile, byte[] fileKey) throws Exception {
        SignalProtocolPrimitives.encryptFileStreaming(inputFile, outputFile, fileKey);
    }

    public void decryptFile(InputStream inputStream, File outputFile, byte[] fileKey) throws Exception {
        SignalProtocolPrimitives.decryptFileStreaming(inputStream, outputFile, fileKey);
    }

    public static String detectMimeTypeByMagicBytes(File file) {
        if (!file.exists() || file.length() < 4) return "application/octet-stream";
        byte[] header = new byte[12];
        try (FileInputStream fis = new FileInputStream(file)) {
            int read = fis.read(header);
            if (read < 4) return "application/octet-stream";
            if ((header[0] & 0xFF) == 0xFF && (header[1] & 0xFF) == 0xD8 && (header[2] & 0xFF) == 0xFF) {
                return "image/jpeg";
            }
            if ((header[0] & 0xFF) == 0x89 && header[1] == 'P' && header[2] == 'N' && header[3] == 'G') {
                return "image/png";
            }
            if (header[0] == 'G' && header[1] == 'I' && header[2] == 'F' && header[3] == '8') {
                return "image/gif";
            }
            if (header[0] == 'R' && header[1] == 'I' && header[2] == 'F' && header[3] == 'F' &&
                read >= 12 && header[8] == 'W' && header[9] == 'E' && header[10] == 'B' && header[11] == 'P') {
                return "image/webp";
            }
            if (header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F') {
                return "application/pdf";
            }
        } catch (Exception ignored) {}
        return "application/octet-stream";
    }
}
