package com.example.chatapp.storage;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.util.Log;

import com.example.chatapp.crypto.KeystoreCryptoBox;
import com.example.chatapp.crypto.RatchetModels.SessionRecord;
import com.example.chatapp.models.ChatMessage;
import com.google.gson.Gson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Local encrypted SQLite store for decrypted chat history, Double Ratchet session state,
 * the outbox, and TOFU peer identity key pinning. Every sensitive field is encrypted with Android
 * Keystore. Each account has its own database file, so users sharing a phone never see each
 * other's messages or sessions.
 */
public class LocalMessageStore extends SQLiteOpenHelper {

    private static final int DB_VERSION = 1;

    private final KeystoreCryptoBox cryptoBox;
    private final Gson gson = new Gson();

    public static class PeerKeyRecord {
        public long peerId;
        public String ed25519PubB64;
        public String x25519PubB64;
        public boolean verified;
        public boolean keyChangedWarning;
    }

    public LocalMessageStore(Context context, KeystoreCryptoBox cryptoBox, String userId) {
        super(context.getApplicationContext(), "cipherlab_local_" + userId + ".db", null, DB_VERSION);
        this.cryptoBox = cryptoBox;
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE messages (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                "server_id INTEGER, " +
                "client_message_id TEXT UNIQUE, " +
                "peer_id INTEGER NOT NULL, " +
                "sender_id INTEGER NOT NULL, " +
                "recipient_id INTEGER NOT NULL, " +
                "enc_plaintext TEXT NOT NULL, " +
                "message_type TEXT NOT NULL, " +
                "media_file_id TEXT, " +
                "enc_file_name TEXT, " +
                "file_size INTEGER, " +
                "enc_local_file_path TEXT, " +
                "status TEXT, " +
                "created_at TEXT, " +
                "latency_ms INTEGER DEFAULT -1)");

        db.execSQL("CREATE INDEX idx_messages_peer ON messages(peer_id, id)");

        db.execSQL("CREATE TABLE ratchet_sessions (" +
                "peer_id INTEGER PRIMARY KEY, " +
                "enc_state TEXT NOT NULL)");

        db.execSQL("CREATE TABLE peer_keys (" +
                "peer_id INTEGER PRIMARY KEY, " +
                "ed25519_pub TEXT NOT NULL, " +
                "x25519_pub TEXT NOT NULL, " +
                "verified INTEGER NOT NULL DEFAULT 0, " +
                "key_changed_warning INTEGER NOT NULL DEFAULT 0)");

        // Encrypted envelopes the server has not acknowledged yet
        db.execSQL("CREATE TABLE outbox (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                "client_message_id TEXT NOT NULL UNIQUE, " +
                "body TEXT NOT NULL)");

        db.execSQL("CREATE TABLE sync_meta (" +
                "meta_key TEXT PRIMARY KEY, " +
                "meta_value TEXT NOT NULL)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS messages");
        db.execSQL("DROP TABLE IF EXISTS ratchet_sessions");
        db.execSQL("DROP TABLE IF EXISTS peer_keys");
        db.execSQL("DROP TABLE IF EXISTS outbox");
        db.execSQL("DROP TABLE IF EXISTS sync_meta");
        onCreate(db);
    }

    public synchronized void saveMessage(long peerId, ChatMessage msg) throws Exception {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        if (msg.getId() != null) cv.put("server_id", msg.getId());
        if (msg.getClientMessageId() != null) cv.put("client_message_id", msg.getClientMessageId());
        cv.put("peer_id", peerId);
        cv.put("sender_id", msg.getSenderId() != null ? msg.getSenderId() : 0L);
        cv.put("recipient_id", msg.getRecipientId() != null ? msg.getRecipientId() : 0L);
        cv.put("enc_plaintext", cryptoBox.encryptString(msg.getContent() != null ? msg.getContent() : ""));
        cv.put("message_type", msg.getMessageType() != null ? msg.getMessageType() : "TEXT");
        cv.put("media_file_id", msg.getMediaFileId());
        cv.put("enc_file_name", msg.getFileName() != null ? cryptoBox.encryptString(msg.getFileName()) : null);
        cv.put("file_size", msg.getFileSize() != null ? msg.getFileSize() : 0L);
        cv.put("enc_local_file_path", msg.getLocalFilePath() != null ? cryptoBox.encryptString(msg.getLocalFilePath()) : null);
        cv.put("status", msg.getStatus() != null ? msg.getStatus() : "SENT");
        cv.put("created_at", msg.getCreatedAt());
        cv.put("latency_ms", msg.getLatencyMs());

        db.insertWithOnConflict("messages", null, cv, SQLiteDatabase.CONFLICT_IGNORE);
    }

    public synchronized boolean hasClientMessageId(String clientMessageId) {
        if (clientMessageId == null) return false;
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT 1 FROM messages WHERE client_message_id = ? LIMIT 1",
                new String[]{clientMessageId})) {
            return c.moveToFirst();
        }
    }

    /** Records the server id and status of a message. Status only moves forward. */
    public synchronized void applyReceipt(String clientMessageId, Long serverId, String status) {
        if (clientMessageId == null) return;
        SQLiteDatabase db = getWritableDatabase();
        String[] where = {clientMessageId};
        if (serverId != null) {
            ContentValues cv = new ContentValues();
            cv.put("server_id", serverId);
            db.update("messages", cv, "client_message_id = ?", where);
        }
        if (status != null) {
            String keep = "READ".equals(status) ? ""
                    : "DELIVERED".equals(status) ? " AND status <> 'READ'"
                    : " AND status NOT IN ('DELIVERED', 'READ')";
            ContentValues cv = new ContentValues();
            cv.put("status", status);
            db.update("messages", cv, "client_message_id = ?" + keep, where);
        }
    }

    public synchronized void updateLocalFilePath(String clientMessageId, String path) throws Exception {
        if (clientMessageId == null) return;
        ContentValues cv = new ContentValues();
        cv.put("enc_local_file_path", cryptoBox.encryptString(path));
        getWritableDatabase().update("messages", cv, "client_message_id = ?", new String[]{clientMessageId});
    }

    public synchronized List<ChatMessage> getMessagesForPeer(long peerId) {
        List<ChatMessage> list = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT server_id, client_message_id, sender_id, recipient_id, enc_plaintext, " +
                "message_type, media_file_id, enc_file_name, file_size, enc_local_file_path, " +
                "status, created_at, latency_ms FROM messages WHERE peer_id = ? ORDER BY id ASC",
                new String[]{String.valueOf(peerId)})) {
            while (c.moveToNext()) {
                ChatMessage msg = new ChatMessage();
                if (!c.isNull(0)) msg.setId(c.getLong(0));
                msg.setClientMessageId(c.getString(1));
                msg.setSenderId(c.getLong(2));
                msg.setRecipientId(c.getLong(3));
                try {
                    msg.setContent(cryptoBox.decryptString(c.getString(4)));
                } catch (Exception e) {
                    msg.setContent("[Local decryption failed]");
                }
                msg.setMessageType(c.getString(5));
                msg.setMediaFileId(c.getString(6));
                if (!c.isNull(7)) {
                    try { msg.setFileName(cryptoBox.decryptString(c.getString(7))); } catch (Exception ignored) {}
                }
                msg.setFileSize(c.getLong(8));
                if (!c.isNull(9)) {
                    try { msg.setLocalFilePath(cryptoBox.decryptString(c.getString(9))); } catch (Exception ignored) {}
                }
                msg.setStatus(c.getString(10));
                msg.setCreatedAt(c.getString(11));
                msg.setLatencyMs(c.getLong(12));
                list.add(msg);
            }
        }
        return list;
    }

    public synchronized void saveSessions(long peerId, SessionRecord record) throws Exception {
        ContentValues cv = new ContentValues();
        cv.put("peer_id", peerId);
        cv.put("enc_state", cryptoBox.encryptString(gson.toJson(record)));
        getWritableDatabase().insertWithOnConflict(
                "ratchet_sessions", null, cv, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized SessionRecord loadSessions(long peerId) {
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT enc_state FROM ratchet_sessions WHERE peer_id = ?",
                new String[]{String.valueOf(peerId)})) {
            if (c.moveToFirst()) {
                return gson.fromJson(cryptoBox.decryptString(c.getString(0)), SessionRecord.class);
            }
        } catch (Exception e) {
            Log.e("LocalMessageStore", "Unreadable session state", e);
        }
        return null;
    }

    /**
     * TOFU key pinning: returns true if the key is new or matches the pinned key,
     * returns false and sets key_changed_warning=1 if the peer's identity key changed!
     */
    public synchronized boolean checkAndPinPeerKey(long peerId, String edPubB64, String xPubB64) {
        PeerKeyRecord existing = getPeerKey(peerId);
        SQLiteDatabase db = getWritableDatabase();
        if (existing == null) {
            ContentValues cv = new ContentValues();
            cv.put("peer_id", peerId);
            cv.put("ed25519_pub", edPubB64);
            cv.put("x25519_pub", xPubB64);
            cv.put("verified", 0);
            cv.put("key_changed_warning", 0);
            db.insert("peer_keys", null, cv);
            return true;
        }
        if (existing.ed25519PubB64.equals(edPubB64) && existing.x25519PubB64.equals(xPubB64)) {
            return true;
        }
        // Key changed! Update key, clear verified flag, set warning flag
        ContentValues cv = new ContentValues();
        cv.put("ed25519_pub", edPubB64);
        cv.put("x25519_pub", xPubB64);
        cv.put("verified", 0);
        cv.put("key_changed_warning", 1);
        db.update("peer_keys", cv, "peer_id = ?", new String[]{String.valueOf(peerId)});
        return false;
    }

    public synchronized PeerKeyRecord getPeerKey(long peerId) {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT peer_id, ed25519_pub, x25519_pub, verified, key_changed_warning " +
                "FROM peer_keys WHERE peer_id = ?",
                new String[]{String.valueOf(peerId)})) {
            if (c.moveToFirst()) {
                PeerKeyRecord r = new PeerKeyRecord();
                r.peerId = c.getLong(0);
                r.ed25519PubB64 = c.getString(1);
                r.x25519PubB64 = c.getString(2);
                r.verified = c.getInt(3) == 1;
                r.keyChangedWarning = c.getInt(4) == 1;
                return r;
            }
        }
        return null;
    }

    public synchronized void markPeerVerified(long peerId, boolean verified) {
        ContentValues cv = new ContentValues();
        cv.put("verified", verified ? 1 : 0);
        if (verified) {
            cv.put("key_changed_warning", 0);
        }
        getWritableDatabase().update("peer_keys", cv, "peer_id = ?", new String[]{String.valueOf(peerId)});
    }

    /** Clears the warning without marking the contact as verified. */
    public synchronized void acceptChangedKey(long peerId) {
        ContentValues cv = new ContentValues();
        cv.put("key_changed_warning", 0);
        getWritableDatabase().update("peer_keys", cv, "peer_id = ?", new String[]{String.valueOf(peerId)});
    }

    public synchronized void addToOutbox(String clientMessageId, String body) {
        ContentValues cv = new ContentValues();
        cv.put("client_message_id", clientMessageId);
        cv.put("body", body);
        getWritableDatabase().insertWithOnConflict("outbox", null, cv, SQLiteDatabase.CONFLICT_IGNORE);
    }

    public synchronized void removeFromOutbox(String clientMessageId) {
        getWritableDatabase().delete("outbox", "client_message_id = ?", new String[]{clientMessageId});
    }

    /** Unacknowledged message bodies, oldest first, keyed by client message id. */
    public synchronized Map<String, String> getOutbox() {
        Map<String, String> out = new LinkedHashMap<>();
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT client_message_id, body FROM outbox ORDER BY id ASC", null)) {
            while (c.moveToNext()) {
                out.put(c.getString(0), c.getString(1));
            }
        }
        return out;
    }

    public synchronized long getLastSyncedServerId() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT meta_value FROM sync_meta WHERE meta_key = 'last_synced_server_id'", null)) {
            if (c.moveToFirst()) {
                return Long.parseLong(c.getString(0));
            }
        } catch (Exception ignored) {}
        return 0L;
    }

    public synchronized void setLastSyncedServerId(long id) {
        ContentValues cv = new ContentValues();
        cv.put("meta_key", "last_synced_server_id");
        cv.put("meta_value", String.valueOf(id));
        getWritableDatabase().insertWithOnConflict("sync_meta", null, cv, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized void clearAll() {
        SQLiteDatabase db = getWritableDatabase();
        db.delete("messages", null, null);
        db.delete("ratchet_sessions", null, null);
        db.delete("peer_keys", null, null);
        db.delete("outbox", null, null);
        db.delete("sync_meta", null, null);
    }
}
