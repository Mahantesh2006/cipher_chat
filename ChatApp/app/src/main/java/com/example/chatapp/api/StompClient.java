package com.example.chatapp.api;

import android.util.Log;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;

public class StompClient extends WebSocketListener {
    private static final String TAG = "StompClient";
    private static final OkHttpClient SHARED_CLIENT = new OkHttpClient.Builder()
            .pingInterval(15, TimeUnit.SECONDS)
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .build();

    private volatile WebSocket webSocket;
    private final AtomicBoolean finished = new AtomicBoolean(false);
    private final String url;
    private final String token;
    private final StompListener listener;

    public interface StompListener {
        void onMessageReceived(String destination, String message);
        void onConnected();
        void onClosed();
    }

    public StompClient(String url, String token, StompListener listener) {
        this.url = url;
        this.token = token;
        this.listener = listener;
    }

    public void connect() {
        String wsUrl = url.replace("http://", "ws://").replace("https://", "wss://") + "/ws";
        Request request = new Request.Builder()
                .url(wsUrl)
                .build();
        webSocket = SHARED_CLIENT.newWebSocket(request, this);
    }

    /** Closes on the user's request. The listener is not notified. */
    public void disconnect() {
        finished.set(true);
        if (webSocket != null) {
            webSocket.close(1000, "User disconnected");
            webSocket = null;
        }
    }

    public void subscribe(String destination, String id) {
        if (webSocket == null) return;
        String frame = "SUBSCRIBE\n" +
                "id:" + id + "\n" +
                "destination:" + destination + "\n\n\0";
        webSocket.send(frame);
    }

    public void send(String destination, String body) {
        if (webSocket == null) return;
        String frame = "SEND\n" +
                "destination:" + destination + "\n" +
                "content-type:application/json\n\n" +
                body + "\0";
        webSocket.send(frame);
    }

    @Override
    public void onOpen(WebSocket webSocket, Response response) {
        StringBuilder connectFrame = new StringBuilder();
        connectFrame.append("CONNECT\n")
                .append("accept-version:1.1,1.0\n")
                .append("heart-beat:10000,10000\n");
        if (token != null) {
            connectFrame.append("Authorization:Bearer ").append(token).append("\n");
        }
        connectFrame.append("\n\0");
        webSocket.send(connectFrame.toString());
    }

    @Override
    public void onMessage(WebSocket webSocket, String text) {
        if (text.startsWith("CONNECTED")) {
            if (!finished.get()) listener.onConnected();
        } else if (text.startsWith("MESSAGE")) {
            String[] parts = text.split("\n\n", 2);
            if (parts.length >= 2) {
                String headers = parts[0];
                String body = parts[1].replace("\0", "");
                String destination = "";
                for (String header : headers.split("\n")) {
                    String trimmed = header.trim();
                    if (trimmed.startsWith("destination:")) {
                        destination = trimmed.substring("destination:".length()).trim();
                        break;
                    }
                }
                if (!finished.get()) {
                    listener.onMessageReceived(destination, body);
                }
            }
        } else if (text.startsWith("ERROR")) {
            Log.w(TAG, "STOMP server error frame received");
        }
    }

    /** OkHttp only completes a server-initiated close once the client closes its side too. */
    @Override
    public void onClosing(WebSocket webSocket, int code, String reason) {
        webSocket.close(1000, null);
        notifyClosed();
    }

    @Override
    public void onClosed(WebSocket webSocket, int code, String reason) {
        notifyClosed();
    }

    private void notifyClosed() {
        if (finished.compareAndSet(false, true)) listener.onClosed();
    }

    @Override
    public void onFailure(WebSocket webSocket, Throwable t, Response response) {
        Log.w(TAG, "WebSocket failure: " + (t != null ? t.getClass().getSimpleName() : "unknown"));
        notifyClosed();
    }
}
