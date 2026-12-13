# CipherLab Chat — Two-Phone Live Test Checklist

Use **two physical Android phones on different networks** (e.g., Phone A on Wi-Fi, Phone B on 4G/5G mobile data) pointing to the live HTTPS/WSS backend.

## Pre-Flight
- [ ] Backend deployed online with HTTPS/WSS, PostgreSQL, and Redis (`SPRING_PROFILES_ACTIVE=prod`).
- [ ] `ApiClient.BASE_URL` points to your live HTTPS URL; `app-release.apk` (or `app-debug.apk`) installed on both phones.
- [ ] Both phones are on **different networks** (Phone A: Wi-Fi, Phone B: Cellular).

## 1. Registration, Auth & Key Bundles
- [ ] Register User A on Phone A and User B on Phone B.
- [ ] Search & accept friend request between A and B.
- [ ] Confirm both users appear in each other's Friends list with live `ONLINE` presence.

## 2. Safety Number & QR Verification
- [ ] Open chat on Phone A -> send first message `"Hello from Phone A"` (triggers Simplified X3DH + Double Ratchet).
- [ ] Open menu -> **Verify Safety Number** on both phones.
- [ ] Confirm the 60-digit Safety Number matches identically on Phone A and Phone B.
- [ ] Scan Phone B's QR code from Phone A -> confirm status turns green (**VERIFIED**).

## 3. Real-Time Messaging, Typing, Receipts & Latency
- [ ] Start typing on Phone A -> confirm `"typing..."` appears in Phone B's toolbar.
- [ ] Send message from Phone A -> confirm instant arrival on Phone B, **READ** receipt updates, and actual measured latency (`ms`) appears in toolbar subtitle.
- [ ] Send a long message (> 300 characters) to confirm the old 200-char RSA limit is gone.

## 4. Reconnects & Offline Delivery (No Loss, No Duplication)
- [ ] Turn **Airplane Mode ON** on Phone B.
- [ ] Send 3 messages from Phone A (`"Offline 1"`, `"Offline 2"`, `"Offline 3"`).
- [ ] Turn **Airplane Mode OFF** on Phone B.
- [ ] Confirm WebSocket reconnects automatically, `/api/messages/sync` fetches all 3 messages in order, and **zero duplicates** appear.

## 5. Encrypted File & Image Sharing
- [ ] Send an image from Phone A -> confirm Phone B downloads ciphertext, decrypts locally, and renders the image.
- [ ] Send a PDF/document from Phone B -> confirm Phone A downloads, verifies SHA-256, and opens it.

## 6. Staging Live Attack Lab (Separate Staging Deployment Only)
- [ ] On staging (`SPRING_PROFILES_ACTIVE=attack-lab`), log into `/api/attack-lab/dashboard` with a test account.
- [ ] Click **Read DB Messages** -> confirm `content` is only JSON ratchet ciphertext (`v`, `header`, `ciphertext`), never plaintext.
- [ ] Click **Tamper Message** -> confirm recipient rejects tampered payload (AES-GCM tag/AAD failure).
- [ ] Click **Replay Message** -> confirm recipient Double Ratchet rejects duplicate counter.
- [ ] Click **Swap Public Key** -> confirm new session setup fails Ed25519 signature verification.
- [ ] Click **Decrypt DB with Key** using a test key -> confirm at most 1 matching message decrypts (Forward Secrecy).
- [ ] On **Production** (`prod`), confirm `/api/attack-lab/dashboard` returns `404 Not Found`.
