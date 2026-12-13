package com.example.chatapp.crypto;

import com.example.chatapp.crypto.RatchetModels.*;
import com.example.chatapp.crypto.SignalProtocolPrimitives.KeyPairBytes;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import static org.junit.Assert.*;

public class RatchetEngineTest {

    private static class PeerSetup {
        IdentityKeyPair id = new IdentityKeyPair();
        SignedPreKeyPair spk = new SignedPreKeyPair();
        OneTimePreKeyPair opk = new OneTimePreKeyPair();
        RemoteKeyBundle publicBundle = new RemoteKeyBundle();
        RatchetEngine.PreKeyLookup lookup;

        PeerSetup(long userId) throws GeneralSecurityException {
            KeyPairBytes ed = SignalProtocolPrimitives.generateEd25519KeyPair();
            KeyPairBytes x = SignalProtocolPrimitives.generateX25519KeyPair();
            id.ed25519PrivB64 = SignalProtocolPrimitives.b64(ed.privateKey);
            id.ed25519PubB64 = SignalProtocolPrimitives.b64(ed.publicKey);
            id.x25519PrivB64 = SignalProtocolPrimitives.b64(x.privateKey);
            id.x25519PubB64 = SignalProtocolPrimitives.b64(x.publicKey);

            KeyPairBytes spkKp = SignalProtocolPrimitives.generateX25519KeyPair();
            spk.keyId = 1L;
            spk.privB64 = SignalProtocolPrimitives.b64(spkKp.privateKey);
            spk.pubB64 = SignalProtocolPrimitives.b64(spkKp.publicKey);
            spk.signatureB64 = SignalProtocolPrimitives.b64(
                    SignalProtocolPrimitives.signEd25519(ed.privateKey, spkKp.publicKey));

            KeyPairBytes opkKp = SignalProtocolPrimitives.generateX25519KeyPair();
            opk.keyId = 10L;
            opk.privB64 = SignalProtocolPrimitives.b64(opkKp.privateKey);
            opk.pubB64 = SignalProtocolPrimitives.b64(opkKp.publicKey);

            publicBundle.userId = userId;
            publicBundle.identityKeyEd25519Pub = id.ed25519PubB64;
            publicBundle.identityKeyX25519Pub = id.x25519PubB64;
            publicBundle.signedPreKeyId = spk.keyId;
            publicBundle.signedPreKeyPub = spk.pubB64;
            publicBundle.signedPreKeySignature = spk.signatureB64;
            publicBundle.oneTimePreKeyId = opk.keyId;
            publicBundle.oneTimePreKeyPub = opk.pubB64;

            lookup = new RatchetEngine.PreKeyLookup() {
                private boolean opkUsed = false;
                @Override
                public byte[] getSignedPreKeyPrivate(long signedPreKeyId) {
                    return signedPreKeyId == spk.keyId ? SignalProtocolPrimitives.unb64(spk.privB64) : null;
                }
                @Override
                public byte[] consumeOneTimePreKeyPrivate(long oneTimePreKeyId) {
                    if (!opkUsed && oneTimePreKeyId == opk.keyId) {
                        opkUsed = true;
                        return SignalProtocolPrimitives.unb64(opk.privB64);
                    }
                    return null;
                }
            };
        }
    }

    @Test
    public void x3dhAndDoubleRatchetBidirectionalAndOutOfOrder() throws Exception {
        PeerSetup alice = new PeerSetup(1L);
        PeerSetup bob = new PeerSetup(2L);

        RatchetState aliceState = RatchetEngine.initAliceSession(alice.id, bob.publicBundle);

        // Alice sends 3 messages; Bob receives #2 before #1 (out-of-order)
        RatchetEnvelope env0 = RatchetEngine.encrypt(aliceState, 1L, 2L, "Hello Bob 0".getBytes(StandardCharsets.UTF_8));
        RatchetEnvelope env1 = RatchetEngine.encrypt(aliceState, 1L, 2L, "Hello Bob 1".getBytes(StandardCharsets.UTF_8));
        RatchetEnvelope env2 = RatchetEngine.encrypt(aliceState, 1L, 2L, "Hello Bob 2".getBytes(StandardCharsets.UTF_8));

        RatchetState bobState = RatchetEngine.initBobSession(bob.id, bob.spk, bob.lookup, 1L, env0.header.x3dh);
        assertEquals("Hello Bob 0", new String(RatchetEngine.decrypt(bobState, 1L, 2L, env0), StandardCharsets.UTF_8));
        assertEquals("Hello Bob 2", new String(RatchetEngine.decrypt(bobState, 1L, 2L, env2), StandardCharsets.UTF_8));
        assertEquals("Hello Bob 1", new String(RatchetEngine.decrypt(bobState, 1L, 2L, env1), StandardCharsets.UTF_8));

        // Bob replies -> triggers DH ratchet step
        RatchetEnvelope bobReply = RatchetEngine.encrypt(bobState, 2L, 1L, "Hi Alice!".getBytes(StandardCharsets.UTF_8));
        assertEquals("Hi Alice!", new String(RatchetEngine.decrypt(aliceState, 2L, 1L, bobReply), StandardCharsets.UTF_8));
        assertNull(aliceState.pendingX3dhHeader);
    }

    @Test
    public void tamperCiphertextAndAadMismatchAreRejected() throws Exception {
        PeerSetup alice = new PeerSetup(1L);
        PeerSetup bob = new PeerSetup(2L);

        RatchetState aliceState = RatchetEngine.initAliceSession(alice.id, bob.publicBundle);
        RatchetEnvelope env = RatchetEngine.encrypt(aliceState, 1L, 2L, "Secret payload".getBytes(StandardCharsets.UTF_8));
        RatchetState bobState = RatchetEngine.initBobSession(bob.id, bob.spk, bob.lookup, 1L, env.header.x3dh);

        // 1. AAD mismatch (wrong recipientId)
        try {
            RatchetEngine.decrypt(bobState, 1L, 999L, env);
            fail("Expected AAD mismatch to fail");
        } catch (GeneralSecurityException expected) {
            // Expected
        }

        // 2. Flip ciphertext bit
        byte[] ct = SignalProtocolPrimitives.unb64(env.ciphertext);
        ct[0] ^= 0x01;
        env.ciphertext = SignalProtocolPrimitives.b64(ct);
        try {
            RatchetEngine.decrypt(bobState, 1L, 2L, env);
            fail("Expected tampered ciphertext to fail");
        } catch (GeneralSecurityException expected) {
            // Expected
        }
    }

    @Test
    public void replayAttackIsRejected() throws Exception {
        PeerSetup alice = new PeerSetup(1L);
        PeerSetup bob = new PeerSetup(2L);

        RatchetState aliceState = RatchetEngine.initAliceSession(alice.id, bob.publicBundle);
        RatchetEnvelope env = RatchetEngine.encrypt(aliceState, 1L, 2L, "Once only".getBytes(StandardCharsets.UTF_8));
        RatchetState bobState = RatchetEngine.initBobSession(bob.id, bob.spk, bob.lookup, 1L, env.header.x3dh);

        assertEquals("Once only", new String(RatchetEngine.decrypt(bobState, 1L, 2L, env), StandardCharsets.UTF_8));

        try {
            RatchetEngine.decrypt(bobState, 1L, 2L, env);
            fail("Expected replay to be rejected");
        } catch (RatchetEngine.ReplayException expected) {
            // Expected
        }
    }

    @Test
    public void publicKeySwapFailsEd25519Verification() throws Exception {
        PeerSetup alice = new PeerSetup(1L);
        PeerSetup bob = new PeerSetup(2L);

        // Attacker swaps Bob's Signed Prekey without Bob's Ed25519 private key
        KeyPairBytes attackerSpk = SignalProtocolPrimitives.generateX25519KeyPair();
        bob.publicBundle.signedPreKeyPub = SignalProtocolPrimitives.b64(attackerSpk.publicKey);

        try {
            RatchetEngine.initAliceSession(alice.id, bob.publicBundle);
            fail("Expected Ed25519 signature verification to fail");
        } catch (RatchetEngine.KeyVerificationException expected) {
            // Expected
        }
    }

    @Test
    public void safetyNumberIsSymmetricForBothUsers() throws Exception {
        PeerSetup alice = new PeerSetup(1L);
        PeerSetup bob = new PeerSetup(2L);

        String numA = SignalProtocolPrimitives.computeSafetyNumber(
                1L, SignalProtocolPrimitives.unb64(alice.id.ed25519PubB64), SignalProtocolPrimitives.unb64(alice.id.x25519PubB64),
                2L, SignalProtocolPrimitives.unb64(bob.id.ed25519PubB64), SignalProtocolPrimitives.unb64(bob.id.x25519PubB64));
        String numB = SignalProtocolPrimitives.computeSafetyNumber(
                2L, SignalProtocolPrimitives.unb64(bob.id.ed25519PubB64), SignalProtocolPrimitives.unb64(bob.id.x25519PubB64),
                1L, SignalProtocolPrimitives.unb64(alice.id.ed25519PubB64), SignalProtocolPrimitives.unb64(alice.id.x25519PubB64));

        assertEquals(numA, numB);
        assertEquals(71, numA.length()); // 12 * 5 digits + 11 spaces
    }
}
