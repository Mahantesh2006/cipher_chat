package com.example.chatapp.api;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import com.example.chatapp.crypto.RatchetEngine;
import com.example.chatapp.models.ChatMessage;
import com.example.chatapp.storage.LocalMessageStore;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import retrofit2.Response;

public class WebSocketManager implements StompClient.StompListener {
    private static final String TAG = "WebSocketManager";
    private static WebSocketManager instance;

    private static final long SYNC_RETRY_MS = 5000L;

    private volatile StompClient stompClient;
    private volatile boolean isConnected = false;
    private boolean shouldStayConnected = false;
    private int reconnectAttempt = 0;
    private volatile String currentUserId;
    private volatile CryptoManager cryptoManager;
    private Context appContext;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService cryptoExecutor = Executors.newSingleThreadExecutor();
    private final Gson gson = new Gson();
    /** Receipts waiting for a connection. Chat messages use the persistent outbox instead. */
    private final Queue<String[]> pendingReceipts = new ConcurrentLinkedQueue<>();

    private final List<MessageListener> messageListeners = new ArrayList<>();
    private final List<StatusListener> statusListeners = new ArrayList<>();
    private final List<TypingListener> typingListeners = new ArrayList<>();
    private final List<ConnectionListener> connectionListeners = new ArrayList<>();

    public interface MessageListener {
        void onMessageReceived(ChatMessage message);
    }

    public interface StatusListener {
        void onStatusUpdated(Long userId, String status);
    }

    public interface TypingListener {
        void onTypingUpdated(Long senderId, boolean typing);
    }

    public interface ConnectionListener {
        void onConnected();
        void onDisconnected();
    }

    private WebSocketManager() {}

    public static synchronized WebSocketManager getInstance() {
        if (instance == null) {
            instance = new WebSocketManager();
        }
        return instance;
    }

    public synchronized void connect(Context context) {
        this.appContext = context.getApplicationContext();
        this.shouldStayConnected = true;

        if (isConnected || stompClient != null) {
            return;
        }

        SessionManager sessionManager = new SessionManager(appContext);
        currentUserId = sessionManager.getUserId();
        String token = sessionManager.fetchAuthToken();

        if (currentUserId == null || token == null) {
            return;
        }

        cryptoManager = CryptoManager.getInstance(appContext);
        stompClient = new StompClient(ApiClient.BASE_URL, token, this);
        stompClient.connect();
    }

    public synchronized void disconnect() {
        shouldStayConnected = false;
        mainHandler.removeCallbacksAndMessages(null);
        pendingReceipts.clear();
        if (stompClient != null) {
            stompClient.disconnect();
            stompClient = null;
        }
        isConnected = false;
        notifyDisconnected();
    }

    public boolean isConnected() {
        return isConnected;
    }

    /** Sends now if possible. The message stays in the outbox until the server acknowledges it. */
    public void sendChatMessage(LocalMessageStore store, String clientMessageId, String body) {
        store.addToOutbox(clientMessageId, body);
        StompClient client = stompClient;
        if (client != null && isConnected) {
            client.send("/app/chat", body);
        } else if (appContext != null && shouldStayConnected) {
            connect(appContext);
        }
    }

    public void sendTyping(long recipientId, boolean typing) {
        if (!isConnected || stompClient == null) return;
        Map<String, Object> payload = new HashMap<>();
        payload.put("recipientId", recipientId);
        payload.put("typing", typing);
        stompClient.send("/app/chat/typing", gson.toJson(payload));
    }

    public void sendReceipt(long messageId, String status) {
        Map<String, Object> receipt = new HashMap<>();
        receipt.put("messageId", messageId);
        receipt.put("status", status);
        String body = gson.toJson(receipt);
        StompClient client = stompClient;
        if (client != null && isConnected) {
            client.send("/app/chat/receipt", body);
        } else {
            pendingReceipts.add(new String[]{"/app/chat/receipt", body});
        }
    }

    public synchronized void registerMessageListener(MessageListener listener) {
        if (!messageListeners.contains(listener)) messageListeners.add(listener);
    }

    public synchronized void unregisterMessageListener(MessageListener listener) {
        messageListeners.remove(listener);
    }

    public synchronized void registerStatusListener(StatusListener listener) {
        if (!statusListeners.contains(listener)) statusListeners.add(listener);
    }

    public synchronized void unregisterStatusListener(StatusListener listener) {
        statusListeners.remove(listener);
    }

    public synchronized void registerTypingListener(TypingListener listener) {
        if (!typingListeners.contains(listener)) typingListeners.add(listener);
    }

    public synchronized void unregisterTypingListener(TypingListener listener) {
        typingListeners.remove(listener);
    }

    public synchronized void registerConnectionListener(ConnectionListener listener) {
        if (!connectionListeners.contains(listener)) connectionListeners.add(listener);
        if (isConnected) listener.onConnected();
    }

    public synchronized void unregisterConnectionListener(ConnectionListener listener) {
        connectionListeners.remove(listener);
    }

    @Override
    public void onConnected() {
        StompClient client = stompClient;
        CryptoManager crypto = cryptoManager;
        String userId = currentUserId;
        if (client == null || crypto == null || userId == null) return;

        isConnected = true;
        reconnectAttempt = 0;
        client.subscribe("/topic/messages/" + userId, "sub-messages");
        client.subscribe("/topic/typing/" + userId, "sub-typing");
        client.subscribe("/topic/status", "sub-status");

        String[] receipt;
        while ((receipt = pendingReceipts.poll()) != null) {
            client.send(receipt[0], receipt[1]);
        }
        // The server ignores duplicates by clientMessageId, so resending is safe.
        for (String body : crypto.getMessageStore().getOutbox().values()) {
            client.send("/app/chat", body);
        }

        mainHandler.post(() -> {
            synchronized (WebSocketManager.this) {
                for (ConnectionListener l : connectionListeners) l.onConnected();
            }
        });

        cryptoExecutor.execute(() -> {
            try {
                crypto.publishKeys(ApiClient.getApiService(appContext));
            } catch (Exception e) {
                Log.w(TAG, "Publishing keys failed: " + e.getMessage());
            }
        });
        syncMissedMessages(client, crypto, userId);
    }

    private void syncMissedMessages(StompClient client, CryptoManager crypto, String userId) {
        cryptoExecutor.execute(() -> {
            if (client != stompClient) return; // superseded by a newer connection or logout
            try {
                LocalMessageStore store = crypto.getMessageStore();
                Response<List<ChatMessage>> resp = ApiClient.getApiService(appContext)
                        .syncMessages(store.getLastSyncedServerId())
                        .execute();
                if (!resp.isSuccessful() || resp.body() == null) {
                    throw new IOException("HTTP " + resp.code());
                }
                // Only a completed sync moves the cursor. Live messages must not, or a failed
                // sync followed by one live message would skip everything in between.
                for (ChatMessage msg : resp.body()) {
                    processIncomingMessage(msg, crypto, userId);
                    if (msg.getId() != null && msg.getId() > store.getLastSyncedServerId()) {
                        store.setLastSyncedServerId(msg.getId());
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "Offline sync failed, retrying: " + e.getMessage());
                mainHandler.postDelayed(() -> syncMissedMessages(client, crypto, userId), SYNC_RETRY_MS);
            }
        });
    }

    @Override
    public void onMessageReceived(String destination, String messageStr) {
        if (destination.equals("/topic/status")) {
            try {
                JsonObject jsonObject = JsonParser.parseString(messageStr).getAsJsonObject();
                Long userId = jsonObject.get("userId").getAsLong();
                String status = jsonObject.get("status").getAsString();
                mainHandler.post(() -> {
                    synchronized (WebSocketManager.this) {
                        for (StatusListener l : statusListeners) l.onStatusUpdated(userId, status);
                    }
                });
            } catch (Exception ignored) {}
        } else if (destination.startsWith("/topic/typing/")) {
            try {
                JsonObject jsonObject = JsonParser.parseString(messageStr).getAsJsonObject();
                Long senderId = jsonObject.get("senderId").getAsLong();
                boolean typing = jsonObject.get("typing").getAsBoolean();
                mainHandler.post(() -> {
                    synchronized (WebSocketManager.this) {
                        for (TypingListener l : typingListeners) l.onTypingUpdated(senderId, typing);
                    }
                });
            } catch (Exception ignored) {}
        } else if (destination.startsWith("/topic/messages/")) {
            try {
                ChatMessage rawMsg = gson.fromJson(messageStr, ChatMessage.class);
                CryptoManager crypto = cryptoManager;
                String userId = currentUserId;
                if (crypto == null || userId == null) return;
                cryptoExecutor.execute(() -> processIncomingMessage(rawMsg, crypto, userId));
            } catch (Exception e) {
                Log.w(TAG, "Failed to parse incoming message");
            }
        }
    }

    private void processIncomingMessage(ChatMessage msg, CryptoManager crypto, String userId) {
        if (msg == null) return;
        LocalMessageStore store = crypto.getMessageStore();
        long selfId = Long.parseLong(userId);

        // Acknowledgement or receipt for a message we sent (never has content)
        if (msg.getContent() == null) {
            if (msg.getStatus() != null && msg.getClientMessageId() != null) {
                store.applyReceipt(msg.getClientMessageId(), msg.getId(), msg.getStatus());
                store.removeFromOutbox(msg.getClientMessageId());
                dispatchToListeners(msg);
            }
            return;
        }

        if (msg.getSenderId() == null || msg.getSenderId() == selfId) return;
        if (store.hasClientMessageId(msg.getClientMessageId())) {
            // The sender resent it because our DELIVERED receipt or the server's ack was lost
            if (msg.getId() != null) sendReceipt(msg.getId(), "DELIVERED");
            return;
        }

        long peerId = msg.getSenderId();
        try {
            msg.setContent(crypto.decryptFromPeer(selfId, peerId, msg.getContent()));
            Long sentAt = msg.getSentAtClientEpochMs();
            if (sentAt != null && sentAt > 0) {
                msg.setLatencyMs(Math.max(0, System.currentTimeMillis() - sentAt));
            }
            msg.setCreatedAt(ChatMessage.displayTime(sentAt));
            store.saveMessage(peerId, msg);
            if (msg.getId() != null) {
                sendReceipt(msg.getId(), "DELIVERED");
            }
        } catch (Exception e) {
            Log.w(TAG, "Rejected message " + msg.getId() + ": " + e.getClass().getSimpleName());
            msg.setDecryptFailed(true);
            msg.setCreatedAt(ChatMessage.displayTime(null));
            msg.setContent(e instanceof RatchetEngine.ReplayException
                    ? "[Rejected: replayed message]"
                    : "[Rejected: message could not be authenticated]");
        }
        dispatchToListeners(msg);
    }

    private void dispatchToListeners(ChatMessage msg) {
        mainHandler.post(() -> {
            synchronized (WebSocketManager.this) {
                for (MessageListener l : messageListeners) {
                    l.onMessageReceived(msg);
                }
            }
        });
    }

    @Override
    public void onClosed() {
        isConnected = false;
        stompClient = null;
        notifyDisconnected();
        scheduleReconnect();
    }

    private void scheduleReconnect() {
        if (!shouldStayConnected || appContext == null) return;
        long delayMs = Math.min(30000L, (1L << Math.min(reconnectAttempt, 5)) * 1000L);
        reconnectAttempt++;
        mainHandler.postDelayed(() -> {
            if (shouldStayConnected && !isConnected && appContext != null) {
                connect(appContext);
            }
        }, delayMs);
    }

    private void notifyDisconnected() {
        mainHandler.post(() -> {
            synchronized (WebSocketManager.this) {
                for (ConnectionListener l : connectionListeners) l.onDisconnected();
            }
        });
    }
}
