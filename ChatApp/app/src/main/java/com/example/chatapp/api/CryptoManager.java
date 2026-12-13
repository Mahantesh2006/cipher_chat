package com.example.chatapp.api;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import com.example.chatapp.crypto.KeystoreCryptoBox;
import com.example.chatapp.crypto.RatchetEngine;
import com.example.chatapp.crypto.RatchetModels.*;
import com.example.chatapp.crypto.SessionCipher;
import com.example.chatapp.crypto.SignalProtocolPrimitives;
import com.example.chatapp.crypto.SignalProtocolPrimitives.KeyPairBytes;
import com.example.chatapp.storage.LocalMessageStore;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import retrofit2.Response;

/**
 * Manages CipherLab Chat's Signal-inspired end-to-end encryption:
 * - Ed25519 identity signing keys + X25519 identity agreement keys
 * - Signed Prekey + One-Time Prekeys for Simplified X3DH
 * - Double Ratchet sessions with HKDF-SHA256 & AES-256-GCM (AAD)
 * - Tink AesGcmHkdfStreaming for chunked file encryption
 * - All private keys, ratchet states, and local chat history encrypted at rest
 *   using an Android Keystore AES-256-GCM master key.
 *
 * There is one shared instance per logged-in account. Ratchet state is read, advanced and written
 * back under this object's lock, so a second instance would corrupt sessions.
 */
public class CryptoManager implements RatchetEngine.PreKeyLookup {
    private static final String TAG = "CryptoManager";
    private static final String PREF_PREFIX = "CipherLabCryptoPrefs_";
    private static final String KEY_IDENTITY = "enc_identity_keys";
    private static final String KEY_SIGNED_PREKEY = "enc_signed_prekey";
    private static final String KEY_ONE_TIME_PREKEYS = "enc_one_time_prekeys";
    private static final String KEY_NEXT_OPK_ID = "next_opk_id";

    private static final int MIN_SERVER_PREKEYS = 10;
    private static final int PREKEY_BATCH = 20;

    private static CryptoManager instance;

    /** Thrown when sending is blocked until the user accepts a contact's new identity key. */
    public static class KeyChangedException extends SecurityException {
        public KeyChangedException() { super("Contact's security key changed"); }
    }

    private final String userId;
    private final SharedPreferences prefs;
    private final KeystoreCryptoBox cryptoBox;
    private final LocalMessageStore messageStore;
    private final Gson gson = new Gson();

    private IdentityKeyPair identityKeys;
    private SignedPreKeyPair signedPreKey;
    private Map<Long, OneTimePreKeyPair> oneTimePreKeys;

    /** Returns the instance for the logged-in account. */
    public static synchronized CryptoManager getInstance(Context context) {
        String userId = new SessionManager(context).getUserId();
        if (userId == null) {
            throw new IllegalStateException("Not logged in");
        }
        if (instance == null || !instance.userId.equals(userId)) {
            instance = new CryptoManager(context, userId);
        }
        return instance;
    }

    private CryptoManager(Context context, String userId) {
        Context appCtx = context.getApplicationContext();
        this.userId = userId;
        this.prefs = appCtx.getSharedPreferences(PREF_PREFIX + userId, Context.MODE_PRIVATE);
        this.cryptoBox = new KeystoreCryptoBox();
        this.messageStore = new LocalMessageStore(appCtx, cryptoBox, userId);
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
            List<OneTimePreKeyPair> batch = generateOneTimePreKeysInternal(PREKEY_BATCH);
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

    private synchronized Map<String, Object> buildKeyBundleUploadPayload() {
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

    /** Uploads public keys and tops up one-time prekeys when the server is running low. Blocking. */
    public void publishKeys(ApiService api) throws Exception {
        requireSuccess(api.uploadKeyBundle(buildKeyBundleUploadPayload()).execute());
        Response<Map<String, Long>> count = api.getPreKeyCount().execute();
        requireSuccess(count);
        Long remaining = count.body() != null ? count.body().get("remaining") : null;
        if (remaining != null && remaining < MIN_SERVER_PREKEYS) {
            addOneTimePreKeys();
            requireSuccess(api.uploadKeyBundle(buildKeyBundleUploadPayload()).execute());
        }
    }

    private synchronized void addOneTimePreKeys() throws Exception {
        for (OneTimePreKeyPair p : generateOneTimePreKeysInternal(PREKEY_BATCH)) {
            oneTimePreKeys.put(p.keyId, p);
        }
        persistKeys();
    }

    private static void requireSuccess(Response<?> response) throws IOException {
        if (!response.isSuccessful()) {
            throw new IOException("Key upload failed: HTTP " + response.code());
        }
    }

    public synchronized boolean hasSession(long peerId) {
        SessionRecord record = messageStore.loadSessions(peerId);
        return record != null && record.current != null;
    }

    public synchronized void initSessionWithBundle(RemoteKeyBundle bundle) throws Exception {
        RatchetState state = RatchetEngine.initAliceSession(identityKeys, bundle);
        messageStore.checkAndPinPeerKey(
                bundle.userId, bundle.identityKeyEd25519Pub, bundle.identityKeyX25519Pub);
        messageStore.saveSessions(bundle.userId,
                SessionCipher.withInitiatedSession(messageStore.loadSessions(bundle.userId), state));
    }

    /** Blocks sending to a contact whose key changed until the user has accepted the new key. */
    public void requireTrustedKey(long peerId) {
        LocalMessageStore.PeerKeyRecord peer = messageStore.getPeerKey(peerId);
        if (peer != null && peer.keyChangedWarning) {
            throw new KeyChangedException();
        }
    }

    public synchronized String encryptForPeer(long selfId, long peerId, String plaintext) throws Exception {
        requireTrustedKey(peerId);
        SessionRecord record = messageStore.loadSessions(peerId);
        if (record == null || record.current == null) {
            throw new IllegalStateException("No Double Ratchet session for peer " + peerId);
        }
        RatchetEnvelope envelope = RatchetEngine.encrypt(
                record.current, selfId, peerId, plaintext.getBytes(StandardCharsets.UTF_8));
        messageStore.saveSessions(peerId, record);
        return gson.toJson(envelope);
    }

    public synchronized String decryptFromPeer(long selfId, long peerId, String envelopeJson) throws Exception {
        RatchetEnvelope envelope = gson.fromJson(envelopeJson, RatchetEnvelope.class);
        SessionCipher.DecryptResult result = SessionCipher.decrypt(
                messageStore.loadSessions(peerId), identityKeys, signedPreKey, this, selfId, peerId, envelope);

        // The message is authentic from here on. Pin first, so a new key is never used unflagged.
        RatchetState session = result.record.current;
        messageStore.checkAndPinPeerKey(
                peerId, session.peerIdentityEd25519PubB64, session.peerIdentityX25519PubB64);
        messageStore.saveSessions(peerId, result.record);
        if (result.usedOneTimePreKeyId != null) {
            oneTimePreKeys.remove(result.usedOneTimePreKeyId);
            persistKeys();
        }
        return new String(result.plaintext, StandardCharsets.UTF_8);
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
    public synchronized byte[] getOneTimePreKeyPrivate(long oneTimePreKeyId) {
        OneTimePreKeyPair pair = oneTimePreKeys.get(oneTimePreKeyId);
        return pair != null ? SignalProtocolPrimitives.unb64(pair.privB64) : null;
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
