package com.example.chatapp.crypto;

import com.example.chatapp.crypto.RatchetEngine.KeyVerificationException;
import com.example.chatapp.crypto.RatchetEngine.PreKeyLookup;
import com.example.chatapp.crypto.RatchetEngine.ReplayException;
import com.example.chatapp.crypto.RatchetModels.*;
import com.google.gson.Gson;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * Manages every Double Ratchet session held with one peer.
 *
 * <p>If both users send their first message at the same time, each starts its own session. Both are
 * kept: the one that last received a message is used for sending, the others can still decrypt.
 *
 * <p>All operations work on copies. The caller persists the returned record only on success, so a
 * forged or corrupted message can never damage a session or burn a one-time prekey.
 */
public final class SessionCipher {

    private static final int MAX_PREVIOUS_SESSIONS = 5;
    private static final int MAX_SEEN_BASE_KEYS = 200;
    private static final Gson GSON = new Gson();

    private SessionCipher() {}

    public static final class DecryptResult {
        public final byte[] plaintext;
        public final SessionRecord record;
        /** One-time prekey that must now be deleted, or null. */
        public final Long usedOneTimePreKeyId;

        DecryptResult(byte[] plaintext, SessionRecord record, Long usedOneTimePreKeyId) {
            this.plaintext = plaintext;
            this.record = record;
            this.usedOneTimePreKeyId = usedOneTimePreKeyId;
        }
    }

    /** Adds a session we initiated and makes it the sending session. */
    public static SessionRecord withInitiatedSession(SessionRecord existing, RatchetState state) {
        SessionRecord record = existing != null ? copy(existing, SessionRecord.class) : new SessionRecord();
        discardOnIdentityChange(record, state);
        promote(record, state);
        return record;
    }

    public static DecryptResult decrypt(
            SessionRecord existing,
            IdentityKeyPair selfIdentity,
            SignedPreKeyPair selfSignedPreKey,
            PreKeyLookup preKeys,
            long selfId,
            long peerId,
            RatchetEnvelope envelope) throws GeneralSecurityException {

        if (envelope == null || envelope.header == null || envelope.header.dhPub == null
                || envelope.ciphertext == null) {
            throw new GeneralSecurityException("Malformed ratchet envelope");
        }
        SessionRecord record = existing != null ? copy(existing, SessionRecord.class) : new SessionRecord();
        X3dhHeader x3dh = envelope.header.x3dh;

        if (x3dh != null) {
            RatchetState known = findByBaseKey(record, x3dh.senderEphemeralPub);
            if (known != null) {
                return decryptWith(record, known, selfId, peerId, envelope);
            }
            return acceptNewSession(record, selfIdentity, selfSignedPreKey, preKeys, selfId, peerId, envelope);
        }

        List<RatchetState> candidates = allSessions(record);
        if (candidates.isEmpty()) {
            throw new GeneralSecurityException("No session with this contact");
        }
        GeneralSecurityException failure = null;
        for (RatchetState candidate : candidates) {
            try {
                return decryptWith(record, candidate, selfId, peerId, envelope);
            } catch (GeneralSecurityException e) {
                failure = e;
            }
            // ReplayException is unchecked on purpose: it means this session recognised the message.
        }
        throw failure;
    }

    private static DecryptResult decryptWith(
            SessionRecord record, RatchetState session, long selfId, long peerId, RatchetEnvelope envelope)
            throws GeneralSecurityException {
        RatchetState attempt = copy(session, RatchetState.class);
        byte[] plaintext = RatchetEngine.decrypt(attempt, peerId, selfId, envelope);
        if (record.current == session) {
            record.current = attempt;
        } else {
            record.previous.remove(session);
            promote(record, attempt);
        }
        return new DecryptResult(plaintext, record, null);
    }

    private static DecryptResult acceptNewSession(
            SessionRecord record,
            IdentityKeyPair selfIdentity,
            SignedPreKeyPair selfSignedPreKey,
            PreKeyLookup preKeys,
            long selfId,
            long peerId,
            RatchetEnvelope envelope) throws GeneralSecurityException {

        X3dhHeader x3dh = envelope.header.x3dh;
        if (x3dh.senderEphemeralPub == null || x3dh.senderIdentityEd25519Pub == null
                || x3dh.senderIdentityX25519Pub == null) {
            throw new KeyVerificationException("Incomplete X3DH header");
        }
        if (record.seenBaseKeys.contains(x3dh.senderEphemeralPub)) {
            throw new ReplayException("Replayed session initiation");
        }

        RatchetState state = RatchetEngine.initBobSession(selfIdentity, selfSignedPreKey, preKeys, peerId, x3dh);
        byte[] plaintext = RatchetEngine.decrypt(state, peerId, selfId, envelope);

        discardOnIdentityChange(record, state);
        promote(record, state);
        record.seenBaseKeys.add(x3dh.senderEphemeralPub);
        trim(record.seenBaseKeys.iterator(), record.seenBaseKeys.size() - MAX_SEEN_BASE_KEYS);
        return new DecryptResult(plaintext, record, x3dh.recipientOneTimePreKeyId);
    }

    /** The peer reinstalled: sessions with the old identity must not be usable any more. */
    private static void discardOnIdentityChange(SessionRecord record, RatchetState next) {
        if (record.current != null && !sameIdentity(record.current, next)) {
            record.current = null;
            record.previous.clear();
        }
    }

    private static void promote(SessionRecord record, RatchetState state) {
        if (record.current != null) {
            record.previous.add(0, record.current);
        }
        record.current = state;
        while (record.previous.size() > MAX_PREVIOUS_SESSIONS) {
            record.previous.remove(record.previous.size() - 1);
        }
    }

    private static List<RatchetState> allSessions(SessionRecord record) {
        List<RatchetState> all = new ArrayList<>();
        if (record.current != null) all.add(record.current);
        all.addAll(record.previous);
        return all;
    }

    private static RatchetState findByBaseKey(SessionRecord record, String baseKey) {
        for (RatchetState s : allSessions(record)) {
            if (baseKey != null && baseKey.equals(s.peerBaseKeyB64)) return s;
        }
        return null;
    }

    private static boolean sameIdentity(RatchetState a, RatchetState b) {
        return a.peerIdentityEd25519PubB64.equals(b.peerIdentityEd25519PubB64)
                && a.peerIdentityX25519PubB64.equals(b.peerIdentityX25519PubB64);
    }

    private static void trim(Iterator<String> oldestFirst, int excess) {
        for (int i = 0; i < excess; i++) {
            oldestFirst.next();
            oldestFirst.remove();
        }
    }

    private static <T> T copy(T value, Class<T> type) {
        return GSON.fromJson(GSON.toJson(value), type);
    }
}
