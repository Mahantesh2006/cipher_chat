# INS Project Report: CipherLab Chat

---

## 1. Cover Page

```
================================================================================
                    PROJECT REPORT ON INFORMATION & NETWORK SECURITY
================================================================================

                                   CipherLab Chat
         An End-to-End Encrypted Messaging Platform Using X3DH
                         and the Double Ratchet

================================================================================

                               Submitted in partial fulfillment 
                        of the requirements for the course of
                    INFORMATION AND NETWORK SECURITY LABORATORY (21CS62)

                                   Submitted By:
                  ------------------------------------------------
                  Student Name                    USN
                  ------------------------------------------------
                  [Student Name 1]                [USN 1]
                  [Student Name 2]                [USN 2]
                  ------------------------------------------------

                              Under the Guidance of:
                                [Guide Name, Title]
                             Department of CSE, [College Name]

                        DEPARTMENT OF COMPUTER SCIENCE & ENGINEERING
                              [INSTITUTE/COLLEGE NAME]
                                [ACADEMIC YEAR: 2025-2026]

================================================================================
```

---

## 2. Certificate Page

```
================================================================================
                             [INSTITUTE/COLLEGE NAME]
                  DEPARTMENT OF COMPUTER SCIENCE & ENGINEERING
================================================================================

                                  CERTIFICATE

Certified that the project work titled "CipherLab Chat: An End-to-End Encrypted Messaging Platform 
Using X3DH and the Double Ratchet" is a bonafide work carried out 
by [Student Name 1] ([USN 1]) and [Student Name 2] ([USN 2]) in partial fulfillment 
of the requirements for the Information and Network Security Laboratory (21CS62) 
course during the Academic Year 2025-2026.

The project report has been approved as it satisfies the academic requirements 
in respect of project work prescribed for the degree of Bachelor of Engineering 
in Computer Science & Engineering.






---------------------------                             ------------------------
[Guide Name]                                            [HOD Name]
Project Guide                                           Head of Department
Department of CSE                                       Department of CSE
[Institute Name]                                        [Institute Name]






---------------------------                             ------------------------
External Examiner 1                                     External Examiner 2
Signature & Date                                        Signature & Date
```

---

## 3. Abstract

Messaging servers are attractive targets: whoever controls the server, or copies its database, can usually read everything. **CipherLab Chat** is an Android messaging application designed so that a compromised server cannot read or forge message contents.

Each phone generates its own keys. Two users establish a shared secret with a simplified form of the **X3DH** key agreement, and every message is then encrypted under a fresh key derived by the **Double Ratchet** algorithm and protected with **AES-256-GCM**. Files are encrypted on the phone with a random key that travels only inside an encrypted message. Users can detect a key-substitution attack by comparing a 60-digit Safety Number or scanning a QR code.

The Spring Boot backend authenticates users, stores and forwards ciphertext, and tracks presence, using PostgreSQL and Redis. A separate staging profile, the **Live Attack Lab**, lets an examiner act as the malicious server and tamper with messages, replay them, or swap public keys. The system was verified with automated tests and by running two Android emulators against the real backend. The report also states what the design does not protect, most importantly metadata.

---

## 4. Acknowledgement

We express our sincere gratitude to **Dr. [Principal Name]**, Principal of **[Institute Name]**, for providing us with the state-of-the-art infrastructure and resources to successfully complete this laboratory project.

We extend our deep appreciation to **Dr. [HOD Name]**, Head of the Department of Computer Science and Engineering, for their continuous motivation, leadership, and technical guidance.

We are profoundly grateful to our project guide, **[Guide Name]**, Department of Computer Science & Engineering, whose constructive feedback, rigorous critiques, and deep knowledge in Information and Network Security have played a vital role in shaping this architecture.

Finally, we thank all the faculty members of the CSE Department, our peers, and our families, whose relentless support, guidance, and assistance made the successful implementation of **CipherLab Chat** possible.

---

## 5. Table of Contents

1. Introduction
2. Literature Review
3. System Requirements
4. System Design
5. Implementation
6. Testing, Results and Screenshots
7. Conclusion and Future Enhancements
8. References

## 6. List of Figures

* Fig 4.1: System architecture
* Fig 4.2: Session setup with X3DH
* Fig 4.3: Sending and acknowledging a message
* Fig 6.1 to 6.6: Application screenshots

---

## MAIN REPORT CHAPTERS

### Chapter 1 — Introduction

#### 1.1 Background

Transport encryption (TLS) protects data between a phone and a server, but the server still sees plaintext. End-to-end encryption (E2EE) removes the server from the set of parties that must be trusted with message contents.

An earlier version of this project encrypted each message directly with RSA. That design had serious weaknesses, which motivated the present one:

| Weakness of direct RSA encryption | How CipherLab Chat addresses it |
|---|---|
| One stolen private key decrypts all past messages | A new key per message; used keys are deleted (forward secrecy) |
| A compromise lasts until keys are replaced manually | New X25519 keys are mixed in as users reply (break-in recovery) |
| Message length limited to about 200 characters | Symmetric encryption has no such limit |
| A malicious server could substitute public keys unnoticed | Signed prekeys, key pinning, Safety Numbers and QR verification |
| Custom cryptographic construction | Published protocols built on the Google Tink library |

#### 1.2 Purpose

To build a usable real-time chat application whose confidentiality and message authenticity do not depend on trusting the server, and to demonstrate this with live attacks.

#### 1.3 Objectives

1. Generate and store all private keys on the device, protected by the Android Keystore.
2. Establish sessions asynchronously, so a message can be sent while the recipient is offline.
3. Provide forward secrecy and break-in recovery.
4. Detect tampering, replay and key substitution.
5. Deliver messages reliably across disconnections, without loss or duplication.
6. Share files of up to 25 MB that the server cannot read.
7. Enforce authentication and ownership checks on every server endpoint.

#### 1.4 Existing System

* **Server-trusted messaging** encrypts only in transit. A database breach exposes every conversation.
* **Static public-key encryption** (RSA or PGP style) hides content from the server but has no forward secrecy.
* **Signal-protocol applications** provide the properties required here. This project follows the same published designs at a scale suitable for study.

#### 1.5 Proposed System

An Android client performs all cryptography. The server stores public keys, ciphertext and delivery state only.

---

### Chapter 2 — Literature Review

**Diffie-Hellman on elliptic curves.** X25519 (RFC 7748) lets two parties derive a shared secret from 32-byte public keys. Ed25519 (RFC 8032) provides signatures of 64 bytes.

**X3DH.** Marlinspike and Perrin describe a key agreement for asynchronous messaging. The recipient publishes an identity key, a signed prekey and one-time prekeys. The sender combines three or four Diffie-Hellman results into one secret, which gives mutual authentication and forward secrecy while the recipient is offline.

**Double Ratchet.** Perrin and Marlinspike combine a hash-based ratchet, which gives every message its own key, with a Diffie-Hellman ratchet, which introduces fresh randomness on each reply. Cohn-Gordon et al. gave the first formal security analysis of the resulting Signal protocol, and Alwen, Coretti and Dodis later formalised the Double Ratchet itself.

**Authenticated encryption.** AES-GCM (NIST SP 800-38D) provides confidentiality and integrity together, and can also authenticate unencrypted context called *associated data*. HKDF (RFC 5869) derives independent keys from a shared secret.

**Usability of verification.** Unger et al. survey secure messaging and identify trust establishment, not encryption, as the hardest part. This is why CipherLab Chat pins keys on first use and offers verification by number or QR code.

---

### Chapter 3 — System Requirements

#### Software Requirements

| Component | Technology |
|---|---|
| Android client | Java 11, Android 7.0 (API 24) or later, Retrofit 2.11, OkHttp 4.12, Gson 2.11 |
| Client cryptography | Google Tink 1.14, Android Keystore |
| QR codes | ZXing |
| Backend | Java 21, Spring Boot 4, Spring Security, Spring Data JPA, WebSocket/STOMP |
| Data stores | PostgreSQL 15, Redis 7, optional Cloudflare R2 or S3 for encrypted files |
| Build tools | Gradle 8.13 (client), Gradle 8.14 (backend), Docker |

#### Hardware Requirements

* **Client:** an Android phone with a network connection; a camera for QR scanning.
* **Server:** the backend runs within a 512 MB container.
* **Development:** 16 GB RAM is recommended to run two emulators with the backend.

---

### Chapter 4 — System Design

#### 4.1 System Architecture

```mermaid
graph TD
    subgraph Phone["Android client (trusted)"]
        UI[Chat screens] --> CM[CryptoManager]
        CM --> SC[SessionCipher + RatchetEngine]
        CM --> DB[(Encrypted SQLite, one per account)]
        KS[Android Keystore master key] --> DB
    end
    subgraph Server["Backend (untrusted for content)"]
        API[REST API + STOMP broker]
        PG[(PostgreSQL: ciphertext, public keys)]
        RD[(Redis: pub/sub, presence)]
        R2[(Object storage: encrypted files)]
        API --- PG
        API --- RD
        API --- R2
    end
    CM <-->|HTTPS and WSS| API
```
*Fig 4.1: System architecture*

#### 4.2 Keys

| Key | Type | Lifetime |
|---|---|---|
| Identity keys | Ed25519 (signing) and X25519 (agreement) | Life of the installation |
| Signed prekey | X25519, signed by the Ed25519 identity | Life of the installation |
| One-time prekeys | X25519, created in batches of 20 | One session each |
| Ratchet keys | X25519 | Until the other user replies |
| Message keys | AES-256 | One message |
| File keys | 256-bit random | One file |

#### 4.3 Session Setup

```mermaid
sequenceDiagram
    participant B as Bob's phone
    participant S as Server
    participant A as Alice's phone
    B->>S: Public identity keys, signed prekey, one-time prekeys
    A->>S: Request Bob's bundle
    S-->>A: Bundle with one unused one-time prekey
    Note over A: Verify signature, pin identity,<br/>compute X3DH secret, start ratchet
    A->>S: First message + X3DH header
    S->>B: Forward ciphertext
    Note over B: Derive the same secret, decrypt,<br/>then delete the one-time prekey
```
*Fig 4.2: Session setup with X3DH*

The shared secret is `HKDF-SHA256(0xFF × 32 || DH1 || DH2 || DH3 || DH4)`, where:

* DH1 = DH(Alice identity, Bob signed prekey)
* DH2 = DH(Alice ephemeral, Bob identity)
* DH3 = DH(Alice ephemeral, Bob signed prekey)
* DH4 = DH(Alice ephemeral, Bob one-time prekey), omitted if none is left

**Simultaneous first messages.** If both users write first, each starts a session and neither is the one the other expects. The client therefore keeps several sessions per contact. The session that most recently received a message is used for sending, and the others can still decrypt.

#### 4.4 Message Flow

```mermaid
sequenceDiagram
    participant A as Alice's phone
    participant S as Server
    participant R as Redis
    participant B as Bob's phone
    Note over A: Encrypt, save to outbox
    A->>S: SEND /app/chat (ciphertext)
    Note over S: Set senderId from the login, store
    S->>R: Publish message and acknowledgement
    R-->>A: SENT, remove from outbox
    R-->>B: Ciphertext
    Note over B: Authenticate, decrypt, save
    B->>S: DELIVERED, then READ
    S-->>A: Status update
```
*Fig 4.3: Sending and acknowledging a message*

An unacknowledged message stays in the outbox, even if the app is closed, and is sent again on reconnection. The server recognises duplicates by the client's message identifier. A phone that was offline requests everything after the last message it synchronised.

#### 4.5 Threat Model

The server, its database, Redis and file storage may all be malicious. The phones and the Android Keystore are trusted. The full model is in `THREAT_MODEL.md`.

#### 4.6 Advantages

* Forward secrecy and break-in recovery.
* The server never holds message contents, file contents or file names.
* Tampering, replay and key substitution are detected on the phone.
* Reliable delivery across disconnections and app restarts.
* Standard protocols and a maintained cryptographic library.

#### 4.7 Limitations

* The server still learns who talks to whom, when, and approximate sizes.
* A key substituted on first contact is noticed only if users verify Safety Numbers.
* One device per account. Reinstalling creates a new identity and loses history.
* After a user reinstalls, messages sent to them on the old session cannot be read. The conversation recovers when they send a message.
* The signed prekey is not rotated periodically.
* Received and sent attachments are stored decrypted inside the app's private storage.
* The client does not include Firebase, so there are no push notifications while the app is closed. Messages arrive when it is next opened.

---

### Chapter 5 — Implementation

#### 5.1 Message Encryption (`RatchetEngine.java`)

Each chain key yields the next chain key and one message key:

```java
byte[] nextCk = hkdfSha256(chainKey, ZERO_SALT_32, CK_INFO, 32);
byte[] mk     = hkdfSha256(chainKey, ZERO_SALT_32, MK_INFO, 32);
```

The associated data binds a ciphertext to its sender, recipient, position and ratchet key, so the server cannot move it to another conversation or position:

```java
"CipherLab_v1|" + senderId + "|" + recipientId + "|" + messageNumber + "|" + dhPub
```

Keys for messages that have not arrived yet are kept (up to 200), so messages may arrive out of order. A counter that was already used is rejected as a replay.

#### 5.2 Session Management (`SessionCipher.java`)

Decryption operates on a copy of the session. The result is saved, and a one-time prekey deleted, only after AES-GCM authentication succeeds:

```java
RatchetState attempt = copy(session, RatchetState.class);
byte[] plaintext = RatchetEngine.decrypt(attempt, peerId, selfId, envelope);
// Reached only if the message is authentic
```

Without this rule, an attacker could send one corrupted message and permanently break a conversation.

#### 5.3 Key Storage (`KeystoreCryptoBox.java`, `LocalMessageStore.java`)

A non-exportable AES-256-GCM key in the Android Keystore encrypts private keys, session state, the login token and message history. Each account has its own database and keys, so two people sharing a phone cannot see each other's conversations. Android backup is disabled.

#### 5.4 Trust Decisions

A contact's identity key is stored on first use. If it later changes, the app shows a warning and **blocks sending** until the user verifies or accepts the new key. The Safety Number is computed from both users' identity keys with 5,200 iterations of SHA-256 and is the same on both phones.

#### 5.5 File Encryption

Files are encrypted in 64 KB segments with Tink's `AesGcmHkdfStreaming`. The random key, file name and SHA-256 hash are placed inside a ratchet message. The server receives a blob named `encrypted.bin`.

#### 5.6 Key Directory (`KeyBundleService.java`)

One-time prekeys must be handed out only once. Claiming one is a single conditional update, so two simultaneous requests cannot receive the same key:

```sql
update OneTimePreKey k set k.consumed = true where k.id = :id and k.consumed = false
```

Keys the server has already seen are ignored on later uploads, and the phone adds 20 more when fewer than 10 remain.

#### 5.7 Access Control

* Passwords are hashed with BCrypt. Sessions use signed JWTs.
* REST endpoints verify that the caller owns the requested resource.
* A WebSocket client can subscribe only to its own topics and can send only to `/app` destinations. This prevents publishing forged messages directly to another user's topic.
* The server sets `senderId` from the authenticated login and ignores the value sent by the client.

#### 5.8 Live Attack Lab (`com.chat.realtime.attacklab`)

This package is loaded only when the `attack-lab` profile is active and `prod` is not. In production its addresses return 404 to a logged-in user and 401 to anyone else.

The examiner opens a dashboard in a browser and logs in with a test account. The page holds no data, and every attack endpoint requires a JWT.

`AttackLabService` measures each outcome. The app sends a delivery receipt only for a message it accepts. After every tampered or replayed message, the server also sends the genuine one and counts the receipts. One receipt means the attack was rejected, two mean it was accepted, and none means the test is inconclusive. For a key swap, the server checks the Ed25519 signature on the stored key before and after the change.

---

### Chapter 6 — Testing, Results and Screenshots

#### 6.1 Automated Tests

| Suite | Tests | Coverage |
|---|---|---|
| `RatchetEngineTest` | 5 | Two-way messaging, out-of-order delivery, tampering, replay, forged prekey, Safety Number |
| `SessionCipherTest` | 5 | Simultaneous first messages, corrupted messages, replayed session setup, reinstallation |
| `SecurityAuthorizationTests` | 8 | Login required, access to other users' data, topic forgery, prekey reuse, acknowledgements |
| `AttackLabTests` | 1 | All attack endpoints, and one exported key decrypting exactly one message |
| `AttackLabServiceTests` | 8 | How receipts decide rejected, accepted and inconclusive; refusal of attacks that cannot be measured |
| `AttackLabDashboardHttpTests` | 11 | Dashboard page opens without a token; every attack endpoint requires one |
| Other backend tests | 6 | Startup, production profile, database address conversion, HTTP error codes |

All tests pass. (The Android project also contains one template test.)

#### 6.2 End-to-End Tests

Two Android emulators were driven through the user interface against the real backend with PostgreSQL and Redis.

| Scenario | Result |
|---|---|
| Both users send their first message at the same moment | Both delivered; conversation continues |
| Three messages sent while the recipient is in airplane mode | All arrive once, in order |
| Message written offline, app then force-stopped | Delivered after restart |
| Server replays a delivered message | Rejected as a replay |
| Server alters a message before delivery | Rejected; later messages unaffected |
| Server replaces a user's signed prekey | Message not sent |
| Contact reinstalls the app | Warning shown; sending blocked until accepted |
| Dashboard replay while the recipient's app is closed | Reported as inconclusive, not as a success |
| 612 kB PNG transferred | SHA-256 of the decrypted file identical to the original |
| Second account used on the same phone | Separate contacts, keys and history |

The replay, alteration and signed prekey attacks were also run from the dashboard in Chrome. Its results for replay and alteration matched the rejections logged by the recipient's app (`ReplayException` and `AEADBadTagException`).

![Attack Lab dashboard after a message was altered before delivery](docs/screenshots/attack-lab.png)

These runs used emulators on one computer. Delivery times on that setup do not represent real networks, so no latency figure is claimed. The test on two physical phones is described in `TWO_PHONE_TEST_CHECKLIST.md`.

#### 6.3 What the Server Stores

A row in the `messages` table contains only a ratchet envelope:

```json
{"v":1,"header":{"dhPub":"<public key>","pn":0,"n":0},"ciphertext":"<Base64>"}
```

#### 6.4 Screenshots

| Fig 6.1: Login | Fig 6.2: Contacts | Fig 6.3: Alice's view |
|---|---|---|
| ![Login screen](docs/screenshots/login.png) | ![Contact list](docs/screenshots/friends.png) | ![Chat as seen by Alice](docs/screenshots/chat-alice.png) |

| Fig 6.4: Bob's view | Fig 6.5: Safety Number | Fig 6.6: Key-change warning |
|---|---|---|
| ![Chat as seen by Bob](docs/screenshots/chat-bob.png) | ![Safety Number and QR code](docs/screenshots/safety-number.png) | ![Security key changed warning](docs/screenshots/key-changed.png) |

---

### Chapter 7 — Conclusion and Future Enhancements

#### 7.1 Conclusion

CipherLab Chat shows that a messaging service can remain useful while treating its own server as an adversary. Message and file contents stay confidential after a full database compromise, and active attacks by the server are detected on the phone.

The project also showed that correct cryptographic primitives are not sufficient. The most serious defects found during development were in the surrounding logic: reusing one-time keys, losing session state when two messages crossed, and consuming keys before a message was authenticated. Each was corrected and is now covered by a test.

#### 7.2 Future Enhancements

1. Periodic rotation of the signed prekey.
2. Push notifications that carry no message information.
3. Multiple devices per account.
4. Encrypted storage of attachments on the phone.
5. Automatic recovery when a contact has reinstalled the app.
6. Group messaging, for example with the MLS protocol (RFC 9420).
7. Reducing metadata visible to the server.

---

### Chapter 8 — References

1. M. Marlinspike and T. Perrin, "The X3DH Key Agreement Protocol," Signal, 2016. https://signal.org/docs/specifications/x3dh/
2. T. Perrin and M. Marlinspike, "The Double Ratchet Algorithm," Signal, 2016. https://signal.org/docs/specifications/doubleratchet/
3. K. Cohn-Gordon, C. Cremers, B. Dowling, L. Garratt and D. Stebila, "A Formal Security Analysis of the Signal Messaging Protocol," IEEE EuroS&P, 2017.
4. J. Alwen, S. Coretti and Y. Dodis, "The Double Ratchet: Security Notions, Proofs, and Modularization for the Signal Protocol," EUROCRYPT, 2019.
5. N. Unger et al., "SoK: Secure Messaging," IEEE Symposium on Security and Privacy, 2015.
6. A. Langley, M. Hamburg and S. Turner, "Elliptic Curves for Security," RFC 7748, 2016.
7. S. Josefsson and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)," RFC 8032, 2017.
8. H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, 2010.
9. M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST SP 800-38D, 2007.
10. M. Jones, J. Bradley and N. Sakimura, "JSON Web Token (JWT)," RFC 7519, 2015.
11. R. Barnes et al., "The Messaging Layer Security (MLS) Protocol," RFC 9420, 2023.
12. Google, "Tink Cryptographic Library." https://developers.google.com/tink
