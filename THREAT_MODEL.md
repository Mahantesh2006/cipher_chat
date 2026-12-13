# CipherLab Chat — Threat Model & Honest Limitations

## 1. Security Goals
CipherLab Chat is designed to keep message and file contents confidential and authentic **even if the backend server, PostgreSQL database, Redis pub/sub, or object storage is compromised or malicious**.

## 2. Adversary Model
| Adversary | Capabilities | What Stops Them |
|---|---|---|
| **Malicious / Compromised Server & DB** | Reads `messages`, `media_files`, `user_key_bundles`, `one_time_pre_keys`; tampers with stored ciphertexts; replays STOMP frames; swaps public keys in the directory. | X3DH + Double Ratchet (AES-256-GCM with AAD), Ed25519 Signed Prekey signatures, TOFU identity pinning + Safety Number / QR verification, random per-file Streaming AEAD keys sent inside ratchet messages. |
| **Passive Network Eavesdropper** | Sniffs traffic between phone and server. | HTTPS / WSS (TLS) in transit + E2EE Double Ratchet inside TLS (`usesCleartextTraffic=false`). |
| **Malicious Authenticated User (IDOR)** | Sends forged `senderId`, requests another user's `/api/messages/...`, `/api/friends/...`, `/api/files/...`, or subscribes to `/topic/messages/{victimId}`. | JWT required on all protected REST & STOMP endpoints; `Principal` ownership checks on controllers & `JwtChannelInterceptor` (`CONNECT`, `SUBSCRIBE`, `SEND`). |
| **Stolen Single Session/Message Key** | Obtains one exported 32-byte AES-256-GCM message key. | Double Ratchet derives a fresh key per message via HKDF-SHA256 (Forward Secrecy) and rotates X25519 keys on reply (Break-In Recovery). |
| **Backup / Local Extraction (Non-Rooted)** | Attempts ADB/cloud backup or reads app preferences. | `android:allowBackup="false"`, excluded backup rules, Android Keystore AES-256-GCM master key encrypting identity keys, ratchet state, JWT, and local SQLite history. |

## 3. Cryptographic Guarantees (Vetted Primitives via Google Tink)
- **Key Agreement**: `X25519`
- **Identity Signatures**: `Ed25519` (signs each user's Signed Prekey)
- **Session Setup**: Simplified `X3DH` (`DH1..DH4` with `0xFF*32` domain separator -> `HKDF-SHA256`)
- **Message Encryption**: Double Ratchet + `HKDF-SHA256` + `AES-256-GCM` with AAD = `CipherLab_v1|senderId|recipientId|messageNumber|dhPub`
- **File Encryption**: Random 256-bit key per file + Tink `AesGcmHkdfStreaming` (64 KB chunks), with the file key & SHA-256 hash sent *inside* the Double Ratchet message.

## 4. Honest Limitations (What Still Leaks or Is Out of Scope)
1. **Metadata Leakage on the Server**: The server and database still observe *who* talks to *whom* (`senderId`, `recipientId`), *when* (`createdAt`), *how often*, approximate *ciphertext size*, online/offline presence, and client IP addresses.
2. **TOFU Window Before Verification**: Until users compare Safety Numbers or scan each other's QR code, a malicious server could substitute *both* the Identity Key and Signed Prekey on initial contact (MITM). Once pinned, any subsequent key change triggers a Key-Change Warning.
3. **Compromised Endpoint Device**: If an attacker has root access or malware on the phone itself while unlocked, they can read plaintext in memory or on screen.
4. **Availability / Denial of Service**: A malicious server can drop messages, withhold key bundles, or delay delivery (though it cannot forge or read ciphertexts).
5. **Single-Device Identity**: Ratchet sessions are bound to the device's Android Keystore; multi-device sync is not supported.
