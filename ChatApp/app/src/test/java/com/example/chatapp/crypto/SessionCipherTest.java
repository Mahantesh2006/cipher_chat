package com.example.chatapp.crypto;

import com.example.chatapp.crypto.RatchetModels.*;
import com.example.chatapp.crypto.SignalProtocolPrimitives.KeyPairBytes;

import org.junit.Before;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

public class SessionCipherTest {

    /** Mirrors how CryptoManager stores records and deletes one-time prekeys. */
    private static class Device implements RatchetEngine.PreKeyLookup {
        final long userId;
        final IdentityKeyPair id = new IdentityKeyPair();
        final SignedPreKeyPair spk = new SignedPreKeyPair();
        final Map<Long, KeyPairBytes> oneTimeKeys = new HashMap<>();
        final String edPriv;
        SessionRecord record;

        Device(long userId) throws GeneralSecurityException {
            this.userId = userId;
            KeyPairBytes ed = SignalProtocolPrimitives.generateEd25519KeyPair();
            KeyPairBytes x = SignalProtocolPrimitives.generateX25519KeyPair();
            KeyPairBytes s = SignalProtocolPrimitives.generateX25519KeyPair();
            edPriv = SignalProtocolPrimitives.b64(ed.privateKey);
            id.ed25519PrivB64 = edPriv;
            id.ed25519PubB64 = SignalProtocolPrimitives.b64(ed.publicKey);
            id.x25519PrivB64 = SignalProtocolPrimitives.b64(x.privateKey);
            id.x25519PubB64 = SignalProtocolPrimitives.b64(x.publicKey);
            spk.keyId = 1;
            spk.privB64 = SignalProtocolPrimitives.b64(s.privateKey);
            spk.pubB64 = SignalProtocolPrimitives.b64(s.publicKey);
            spk.signatureB64 = SignalProtocolPrimitives.b64(
                    SignalProtocolPrimitives.signEd25519(ed.privateKey, s.publicKey));
            oneTimeKeys.put(7L, SignalProtocolPrimitives.generateX25519KeyPair());
        }

        RemoteKeyBundle bundle() {
            RemoteKeyBundle b = new RemoteKeyBundle();
            b.userId = userId;
            b.identityKeyEd25519Pub = id.ed25519PubB64;
            b.identityKeyX25519Pub = id.x25519PubB64;
            b.signedPreKeyId = spk.keyId;
            b.signedPreKeyPub = spk.pubB64;
            b.signedPreKeySignature = spk.signatureB64;
            b.oneTimePreKeyId = 7L;
            b.oneTimePreKeyPub = SignalProtocolPrimitives.b64(oneTimeKeys.get(7L).publicKey);
            return b;
        }

        void startSessionWith(Device peer) throws GeneralSecurityException {
            record = SessionCipher.withInitiatedSession(record, RatchetEngine.initAliceSession(id, peer.bundle()));
        }

        RatchetEnvelope send(Device to, String text) throws GeneralSecurityException {
            return RatchetEngine.encrypt(record.current, userId, to.userId, text.getBytes(StandardCharsets.UTF_8));
        }

        String receive(Device from, RatchetEnvelope env) throws GeneralSecurityException {
            SessionCipher.DecryptResult r =
                    SessionCipher.decrypt(record, id, spk, this, userId, from.userId, env);
            record = r.record;
            if (r.usedOneTimePreKeyId != null) oneTimeKeys.remove(r.usedOneTimePreKeyId);
            return new String(r.plaintext, StandardCharsets.UTF_8);
        }

        @Override public byte[] getSignedPreKeyPrivate(long keyId) {
            return keyId == spk.keyId ? SignalProtocolPrimitives.unb64(spk.privB64) : null;
        }

        @Override public byte[] getOneTimePreKeyPrivate(long keyId) {
            KeyPairBytes kp = oneTimeKeys.get(keyId);
            return kp != null ? kp.privateKey.clone() : null;
        }
    }

    private Device alice;
    private Device bob;

    @Before
    public void setUp() throws Exception {
        alice = new Device(1);
        bob = new Device(2);
    }

    @Test
    public void bothUsersSendingFirstMessageAtOnceStillWorks() throws Exception {
        alice.startSessionWith(bob);
        bob.startSessionWith(alice);
        RatchetEnvelope a1 = alice.send(bob, "a1");
        RatchetEnvelope a2 = alice.send(bob, "a2");
        RatchetEnvelope b1 = bob.send(alice, "b1");

        assertEquals("a1", bob.receive(alice, a1));
        assertEquals("b1", alice.receive(bob, b1));
        assertEquals("a2", bob.receive(alice, a2));

        for (int i = 0; i < 10; i++) {
            // Crossing messages in every round
            RatchetEnvelope fromA = alice.send(bob, "a" + i);
            RatchetEnvelope fromB = bob.send(alice, "b" + i);
            assertEquals("a" + i, bob.receive(alice, fromA));
            assertEquals("b" + i, alice.receive(bob, fromB));
        }
    }

    @Test
    public void tamperedFirstMessageDoesNotBurnOneTimePreKey() throws Exception {
        alice.startSessionWith(bob);
        RatchetEnvelope genuine = alice.send(bob, "hello");
        String good = genuine.ciphertext;
        byte[] ct = SignalProtocolPrimitives.unb64(good);
        ct[ct.length / 2] ^= 1;
        genuine.ciphertext = SignalProtocolPrimitives.b64(ct);
        assertRejected(bob, alice, genuine);
        assertNull(bob.record);
        assertTrue(bob.oneTimeKeys.containsKey(7L));

        genuine.ciphertext = good;
        assertEquals("hello", bob.receive(alice, genuine));
        assertFalse(bob.oneTimeKeys.containsKey(7L));
    }

    @Test
    public void tamperedMessageDoesNotDamageAnEstablishedSession() throws Exception {
        alice.startSessionWith(bob);
        bob.receive(alice, alice.send(bob, "hi"));
        alice.receive(bob, bob.send(alice, "hey"));

        RatchetEnvelope env = alice.send(bob, "next");
        String realDh = env.header.dhPub;
        env.header.dhPub = SignalProtocolPrimitives.b64(
                SignalProtocolPrimitives.generateX25519KeyPair().publicKey);
        assertRejected(bob, alice, env);
        env.header.dhPub = realDh;
        assertEquals("next", bob.receive(alice, env));
    }

    @Test
    public void replaysAreRejectedIncludingSessionInitiation() throws Exception {
        alice.startSessionWith(bob);
        RatchetEnvelope first = alice.send(bob, "once");
        bob.receive(alice, first);
        assertReplay(bob, alice, first);

        // Even after the session itself has been evicted
        bob.record.current = null;
        assertReplay(bob, alice, first);
    }

    @Test
    public void reinstalledPeerReplacesOldSessions() throws Exception {
        alice.startSessionWith(bob);
        bob.receive(alice, alice.send(bob, "before"));
        RatchetEnvelope late = alice.send(bob, "from old phone");
        bob.oneTimeKeys.put(7L, SignalProtocolPrimitives.generateX25519KeyPair());

        Device aliceNew = new Device(1);
        aliceNew.startSessionWith(bob);
        assertEquals("after", bob.receive(aliceNew, aliceNew.send(bob, "after")));
        assertEquals(aliceNew.id.ed25519PubB64, bob.record.current.peerIdentityEd25519PubB64);
        assertTrue(bob.record.previous.isEmpty());
        assertEquals("ok", aliceNew.receive(bob, bob.send(aliceNew, "ok")));
        assertReplay(bob, alice, late);
    }

    private static void assertRejected(Device to, Device from, RatchetEnvelope env) {
        assertThrows(GeneralSecurityException.class, () -> to.receive(from, env));
    }

    private static void assertReplay(Device to, Device from, RatchetEnvelope env) {
        assertThrows(RatchetEngine.ReplayException.class, () -> to.receive(from, env));
    }
}
