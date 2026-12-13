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
- JWT authentication required on all REST endpoints except `/api/auth/register`, `/api/auth/login`, `/api/health`, the static Attack Lab page (staging only), and `/ws/**` (where `JwtChannelInterceptor` enforces JWT on STOMP `CONNECT`, `SUBSCRIBE`, and `SEND`).
- `Principal` ownership checks on `/api/messages/**`, `/api/friends/**`, `/api/files/**`, `/api/keys/**`, and STOMP `/topic/messages/{userId}` / `/topic/typing/{userId}` subscriptions.
- `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, no plaintext or keys in logs, no `senderContent` duplicate, and no message content or filenames in FCM push notifications.

## Live Attack Lab (Staging Only)
Enabled only when `SPRING_PROFILES_ACTIVE=attack-lab`. If `prod` is also active, `prod` wins and nothing in `com.chat.realtime.attacklab` is loaded.

Open `https://<staging-host>/api/attack-lab/dashboard` in a browser and log in with a test account. The page itself opens without a token because its login form is what obtains one. It contains no data, and every endpoint below still requires a JWT.

| Button | Endpoint |
|---|---|
| Read DB messages | `GET /api/attack-lab/db/messages` (newest first) |
| Read key bundles | `GET /api/attack-lab/db/bundles` |
| Tamper | `POST /api/attack-lab/tamper/{messageId}` |
| Replay | `POST /api/attack-lab/replay/{messageId}` |
| Swap signed prekey | `POST /api/attack-lab/swap-key/{userId}` |
| Decrypt DB with key | `POST /api/attack-lab/test-session-key` |
| (polled by the page) | `GET /api/attack-lab/attacks/{attackId}` |

**How a result is measured.** The app sends a delivery receipt only for a message it accepts. After each tamper or replay, the server also sends the genuine message and counts the receipts:

| Receipts | Result |
|---|---|
| 1 | `REJECTED`: only the genuine message was acknowledged |
| 2 | `ACCEPTED`: the attack worked |
| 0 | `INCONCLUSIVE`: the app did not answer, so nothing was proven |

A reconnect in the middle of a test also gives `INCONCLUSIVE`. The key swap is measured on the server, by checking the Ed25519 signature before and after the swap. The app makes the same check before it starts a new session.

Any account on the staging server can run these attacks and read the stored ciphertext, so use test accounts only. Results are kept in memory. If the server restarts while a tampered message is still waiting for its recipient, that message stays altered.

## Reliability
- Several sessions per contact, so both users can send the first message at once.
- Decryption works on a copy of the session: a forged message cannot damage it or use up a one-time prekey.
- Messages stay in an on-device outbox until the server acknowledges them, and the server ignores duplicates.
- Keys, sessions and history are separate for each account on a shared phone.

## Environment Variables (Backend)
- `DATABASE_URL` (`postgresql://user:pass@host:5432/chatdb` or `jdbc:postgresql://host:5432/chatdb`)
- `DATABASE_USERNAME`
- `DATABASE_PASSWORD`
- `REDIS_URL` (e.g. `redis://host:6379`)
- `JWT_SECRET` (random 32+ byte secret)
- `SPRING_PROFILES_ACTIVE` (`prod` for production, `attack-lab` for staging)
- `R2_ACCOUNT_ID`, `R2_ACCESS_KEY`, `R2_SECRET_KEY`, `R2_BUCKET` (optional; without them uploads go to local disk)

## Deployment (Render)
1. Push the repository, then create a Blueprint from `render.yaml`. All plans are set to `free`.
2. Enter the R2 values when asked. Free web services lose local files on every restart.
3. Use a **new, empty database**. Tables from the older RSA version are not compatible.
4. Set `chatapp.baseUrl` in `ChatApp/gradle.properties` to the service URL and rebuild the app.

Free Render databases expire 30 days after creation. The Attack Lab has its own file, `render.staging.yaml`, and needs a second workspace because each one allows a single free database.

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

To use a backend on your own computer from an emulator:
```bash
./gradlew assembleDebug -Pchatapp.baseUrl=http://10.0.2.2:8080
```
Plain HTTP is allowed only in debug builds, and only for `10.0.2.2` and `localhost`.

## Documentation
- [Project Status](PROJECT_STATUS.md)
- [Threat Model & Honest Limitations](THREAT_MODEL.md)
- [Two-Phone Live Test Checklist](TWO_PHONE_TEST_CHECKLIST.md)
