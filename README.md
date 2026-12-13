# CipherLab Chat

An end-to-end encrypted, real-time Android chat application built with **Java (Android)**, **Spring Boot**, **PostgreSQL**, **Redis**, and **WebSocket/STOMP**, designed to remain confidential and authentic even against a malicious server.

## Architecture
- **Android Client (`ChatApp/`)**: Java, Retrofit2, OkHttp WebSocket/STOMP, Google Tink (`tink-android:1.14.0`), ZXing QR verification, Android Keystore (`AES/GCM/NoPadding`) protecting identity keys, Double Ratchet state, JWT, and local SQLite message history.
- **Backend (`realtime-chat-backend/`)**: Spring Boot 4, Spring Security (JWT), Spring Data JPA (PostgreSQL), Spring Data Redis (pub/sub fan-out), WebSocket/STOMP with `JwtChannelInterceptor`, and optional S3/R2 encrypted media blob storage.

## Cryptography (Google Tink — Zero Custom Primitives)
- **Key Agreement**: `X25519`
- **Identity Signatures**: `Ed25519` (signs each user's Signed Prekey)
- **Session Initiation**: Simplified `X3DH` (`DH1..DH4` with `0xFF * 32` domain separator -> `HKDF-SHA256`)
- **Message Ratcheting**: Double Ratchet (symmetric-key chain + X25519 DH ratchet, out-of-order skipped-key cache, replay protection for current & retired DH epochs)
- **Message AEAD**: `AES-256-GCM` (`AesGcmJce`) with AAD = `CipherLab_v1|<senderId>|<recipientId>|<messageNumber>|<dhPub>`
- **Encrypted Media**: Random 256-bit key per file using Tink `AesGcmHkdfStreaming` (64 KB chunks). The file key and SHA-256 hash are sent *inside* the Double Ratchet message; the server only stores opaque ciphertext blobs.
- **Verification**: 60-digit Safety Numbers + QR code scanning + Trust-On-First-Use (TOFU) key-change warnings.

## Security Controls
- JWT authentication required on all REST endpoints except `/api/auth/register`, `/api/auth/login`, `/api/health`, and `/ws/**` (where `JwtChannelInterceptor` enforces JWT on STOMP `CONNECT`, `SUBSCRIBE`, and `SEND`).
- `Principal` ownership checks on `/api/messages/**`, `/api/friends/**`, `/api/files/**`, `/api/keys/**`, and STOMP `/topic/messages/{userId}` / `/topic/typing/{userId}` subscriptions.
- `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, no plaintext or keys in logs, no `senderContent` duplicate, and no message content or filenames in FCM push notifications.

## Live Attack Lab (Staging Only)
Enabled **only** when `SPRING_PROFILES_ACTIVE=attack-lab` (`com.chat.realtime.attacklab.*` is excluded in `prod`):
- Dashboard: `GET /api/attack-lab/dashboard`
- Inspect DB: `GET /api/attack-lab/db/messages`, `GET /api/attack-lab/db/bundles`
- Tamper Ciphertext: `POST /api/attack-lab/tamper/{messageId}`
- Replay Message: `POST /api/attack-lab/replay/{messageId}`
- Swap Public Key: `POST /api/attack-lab/swap-key/{userId}`
- Test Exported Session Key: `POST /api/attack-lab/test-session-key`

## Environment Variables (Backend)
- `DATABASE_URL` (e.g. `jdbc:postgresql://host:5432/chatdb`)
- `DATABASE_USERNAME`
- `DATABASE_PASSWORD`
- `REDIS_URL` (e.g. `redis://host:6379`)
- `JWT_SECRET` (random 32+ byte secret)
- `SPRING_PROFILES_ACTIVE` (`prod` for production, `attack-lab` for staging)

## Build & Test Commands
### Backend
```bash
cd realtime-chat-backend
./gradlew test
./gradlew bootRun
```

### Android
```bash
cd ChatApp
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

## Documentation
- [Threat Model & Honest Limitations](THREAT_MODEL.md)
- [Two-Phone Live Test Checklist](TWO_PHONE_TEST_CHECKLIST.md)
