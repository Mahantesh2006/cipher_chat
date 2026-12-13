package com.example.chatapp.api;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import com.example.chatapp.models.ChatMessage;
import com.example.chatapp.storage.LocalMessageStore;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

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

    private StompClient stompClient;
    private boolean isConnected = false;
    private boolean shouldStayConnected = false;
    private int reconnectAttempt = 0;
    private String currentUserId;
    private Context appContext;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService cryptoExecutor = Executors.newSingleThreadExecutor();
    private final Gson gson = new Gson();
    private final Queue<String[]> pendingOutbox = new ConcurrentLinkedQueue<>();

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

        stompClient = new StompClient(ApiClient.BASE_URL, token, this);
        stompClient.connect();
    }

    public synchronized void disconnect() {
        shouldStayConnected = false;
        mainHandler.removeCallbacksAndMessages(null);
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

    public void send(String destination, String body) {
        if (stompClient != null && isConnected) {
            stompClient.send(destination, body);
        } else {
            pendingOutbox.add(new String[]{destination, body});
            if (appContext != null && shouldStayConnected) {
                connect(appContext);
            }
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
        send("/app/chat/receipt", gson.toJson(receipt));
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
        isConnected = true;
        reconnectAttempt = 0;

        if (stompClient != null && currentUserId != null) {
            stompClient.subscribe("/topic/messages/" + currentUserId, "sub-messages");
            stompClient.subscribe("/topic/typing/" + currentUserId, "sub-typing");
            stompClient.subscribe("/topic/status", "sub-status");

            // Flush any messages queued while offline
            while (!pendingOutbox.isEmpty()) {
                String[] item = pendingOutbox.poll();
                if (item != null) {
                    stompClient.send(item[0], item[1]);
                }
            }
        }

        mainHandler.post(() -> {
            synchronized (WebSocketManager.this) {
                for (ConnectionListener l : connectionListeners) l.onConnected();
            }
        });

        // Catch up on missed messages while offline
        syncMissedMessages();
    }

    private void syncMissedMessages() {
        if (appContext == null || currentUserId == null) return;
        cryptoExecutor.execute(() -> {
            try {
                CryptoManager cryptoManager = new CryptoManager(appContext);
                LocalMessageStore store = cryptoManager.getMessageStore();
                long afterId = store.getLastSyncedServerId();
                Response<List<ChatMessage>> resp = ApiClient.getApiService(appContext)
                        .syncMessages(afterId)
                        .execute();
                if (resp.isSuccessful() && resp.body() != null) {
                    for (ChatMessage msg : resp.body()) {
                        processIncomingMessage(msg, cryptoManager, store);
                        if (msg.getId() != null && msg.getId() > store.getLastSyncedServerId()) {
                            store.setLastSyncedServerId(msg.getId());
                        }
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "Offline sync failed: " + e.getMessage());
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
                cryptoExecutor.execute(() -> {
                    CryptoManager cryptoManager = new CryptoManager(appContext);
                    LocalMessageStore store = cryptoManager.getMessageStore();
                    processIncomingMessage(rawMsg, cryptoManager, store);
                });
            } catch (Exception e) {
                Log.w(TAG, "Failed to parse incoming message");
            }
        }
    }

    private void processIncomingMessage(ChatMessage msg, CryptoManager cryptoManager, LocalMessageStore store) {
        if (msg == null || currentUserId == null) return;
        long selfId = Long.parseLong(currentUserId);

        // Receipt update (no content payload)
        if (msg.getContent() == null && msg.getStatus() != null && msg.getId() != null) {
            store.updateStatusByServerId(msg.getId(), msg.getStatus());
            dispatchToListeners(msg);
            return;
        }

        // Deduplicate by clientMessageId
        if (msg.getClientMessageId() != null && store.hasClientMessageId(msg.getClientMessageId())) {
            if (msg.getId() != null) {
                store.updateServerMetadataByClientId(msg.getClientMessageId(), msg.getId(), msg.getStatus());
                if (msg.getId() > store.getLastSyncedServerId()) {
                    store.setLastSyncedServerId(msg.getId());
                }
            }
            return;
        }

        long peerId = msg.getSenderId() != null && msg.getSenderId() == selfId
                ? (msg.getRecipientId() != null ? msg.getRecipientId() : 0L)
                : (msg.getSenderId() != null ? msg.getSenderId() : 0L);

        if (msg.getSenderId() != null && msg.getSenderId() != selfId && msg.getContent() != null) {
            try {
                String plaintext = cryptoManager.decryptFromPeer(selfId, peerId, msg.getContent());
                msg.setContent(plaintext);
                if (msg.getSentAtClientEpochMs() != null && msg.getSentAtClientEpochMs() > 0) {
                    long latency = Math.max(0, System.currentTimeMillis() - msg.getSentAtClientEpochMs());
                    msg.setLatencyMs(latency);
                }
                store.saveMessage(peerId, msg);
                if (msg.getId() != null && msg.getId() > store.getLastSyncedServerId()) {
                    store.setLastSyncedServerId(msg.getId());
                }
                if (msg.getId() != null) {
                    sendReceipt(msg.getId(), "DELIVERED");
                }
            } catch (Exception e) {
                msg.setContent("[Encrypted message — decryption/auth failed: " + e.getMessage() + "]");
            }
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
