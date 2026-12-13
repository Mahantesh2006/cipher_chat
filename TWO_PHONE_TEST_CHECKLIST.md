# CipherLab Chat — Two-Phone Live Test Checklist

Use **two physical Android phones on different networks** (e.g., Phone A on Wi-Fi, Phone B on 4G/5G mobile data) pointing to the live HTTPS/WSS backend.

## Pre-Flight
- [ ] Backend deployed online with HTTPS/WSS, PostgreSQL, and Redis (`SPRING_PROFILES_ACTIVE=prod`).
- [ ] `chatapp.baseUrl` in `ChatApp/gradle.properties` points to your live HTTPS URL; `app-debug.apk` installed on both phones.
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
- [ ] With two new accounts, send the first message from both phones at the same moment -> confirm both arrive and the chat continues.
- [ ] Send a long message (> 300 characters) to confirm the old 200-char RSA limit is gone.

## 4. Reconnects & Offline Delivery (No Loss, No Duplication)
- [ ] Turn **Airplane Mode ON** on Phone B.
- [ ] Send 3 messages from Phone A (`"Offline 1"`, `"Offline 2"`, `"Offline 3"`).
- [ ] Turn **Airplane Mode OFF** on Phone B.
- [ ] Send a message from Phone A in Airplane Mode, force-stop the app, reconnect and reopen -> confirm it is delivered.
- [ ] Confirm WebSocket reconnects automatically, `/api/messages/sync` fetches all 3 messages in order, and **zero duplicates** appear.

## 5. Encrypted File & Image Sharing
- [ ] Send an image from Phone A -> confirm Phone B downloads ciphertext, decrypts locally, and renders the image.
- [ ] Send a PDF/document from Phone B -> confirm Phone A downloads, verifies SHA-256, and opens it.

## 6. Staging Live Attack Lab (Separate Staging Deployment Only)
- [ ] On staging (`SPRING_PROFILES_ACTIVE=attack-lab`), open `/api/attack-lab/dashboard` in a browser -> confirm the page loads and the buttons stay disabled until you log in with a test account.
- [ ] Click **Read DB messages** -> confirm `content` is only JSON ratchet ciphertext (`v`, `header`, `ciphertext`), never plaintext.
- [ ] Put the recipient in Airplane Mode, send a message, click **Tamper** with its ID -> confirm the page waits for the recipient. Reconnect with the chat open -> confirm `Attack REJECTED` on the page and `[Rejected: message could not be authenticated]` on the phone, followed by the genuine message. (Tampering with a message that was already delivered is rejected as a replay instead.)
- [ ] Click **Replay** with the recipient's chat open -> confirm `Attack REJECTED` on the page and `[Rejected: replayed message]` on the phone.
- [ ] Force-stop the recipient's app and click **Replay** again -> confirm `INCONCLUSIVE` after about 15 seconds.
- [ ] Click **Swap signed prekey** for a user -> confirm the signature was valid before and is invalid after. Then send a first message to them from an account with no existing chat -> confirm the message shows `Not sent`. The honest key is restored when that user next connects.
- [ ] Click **Decrypt DB with Key** with any random Base64 32-byte key -> confirm 0 messages decrypt. The app never exports real message keys; the case where one real key opens exactly one message is covered by `AttackLabTests`.
- [ ] On **Production** (`prod`), confirm `/api/attack-lab/dashboard` does not open: a browser gets `401`, and a request with a valid token gets `404`.
