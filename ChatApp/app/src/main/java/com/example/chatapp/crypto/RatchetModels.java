package com.example.chatapp.crypto;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Data models for Simplified X3DH and the Double Ratchet protocol.
 */
public final class RatchetModels {

    private RatchetModels() {}

    public static class IdentityKeyPair {
        public String ed25519PrivB64;
        public String ed25519PubB64;
        public String x25519PrivB64;
        public String x25519PubB64;
    }

    public static class SignedPreKeyPair {
        public long keyId;
        public String privB64;
        public String pubB64;
        public String signatureB64;
    }

    public static class OneTimePreKeyPair {
        public long keyId;
        public String privB64;
        public String pubB64;
    }

    public static class RemoteKeyBundle {
        public long userId;
        public String identityKeyEd25519Pub;
        public String identityKeyX25519Pub;
        public long signedPreKeyId;
        public String signedPreKeyPub;
        public String signedPreKeySignature;
        public Long oneTimePreKeyId;
        public String oneTimePreKeyPub;
    }

    public static class X3dhHeader {
        public String senderIdentityEd25519Pub;
        public String senderIdentityX25519Pub;
        public String senderEphemeralPub;
        public long recipientSignedPreKeyId;
        public Long recipientOneTimePreKeyId;
    }

    public static class RatchetHeader {
        public String dhPub;
        public int pn;
        public int n;
        public X3dhHeader x3dh;
    }

    public static class RatchetEnvelope {
        public int v = 1;
        public RatchetHeader header;
        public String ciphertext;
    }

    public static class RatchetState {
        public long peerUserId;
        public String peerIdentityEd25519PubB64;
        public String peerIdentityX25519PubB64;
        public String rootKeyB64;
        public String sendChainKeyB64;
        public String recvChainKeyB64;
        public String dhSelfPrivB64;
        public String dhSelfPubB64;
        public String dhRemotePubB64;
        public int ns;
        public int nr;
        public int pn;
        public X3dhHeader pendingX3dhHeader;
        /** Peer's X3DH ephemeral key if the peer started this session, otherwise null. */
        public String peerBaseKeyB64;
        /** Insertion-ordered so the oldest key is evicted first. */
        public Map<String, String> skippedMessageKeys = new LinkedHashMap<>();
        public Set<String> seenRemoteDhPubs = new LinkedHashSet<>();
    }

    /** All sessions with one peer. See {@link SessionCipher}. */
    public static class SessionRecord {
        public RatchetState current;
        public List<RatchetState> previous = new ArrayList<>();
        public Set<String> seenBaseKeys = new LinkedHashSet<>();
    }

    public static class FilePayload {
        public String mediaFileId;
        public String fileKeyB64;
        public String fileName;
        public long fileSize;
        public String mimeType;
        public String sha256B64;
    }
}
