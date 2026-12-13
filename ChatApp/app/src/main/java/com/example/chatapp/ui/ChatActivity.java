package com.example.chatapp.ui;

import android.app.AlertDialog;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Menu;
import android.view.MenuItem;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.FileProvider;
import androidx.recyclerview.widget.LinearLayoutManager;

import com.example.chatapp.api.ApiClient;
import com.example.chatapp.api.ApiService;
import com.example.chatapp.api.CryptoManager;
import com.example.chatapp.api.SessionManager;
import com.example.chatapp.api.WebSocketManager;
import com.example.chatapp.crypto.RatchetModels.FilePayload;
import com.example.chatapp.crypto.RatchetModels.RemoteKeyBundle;
import com.example.chatapp.crypto.SignalProtocolPrimitives;
import com.example.chatapp.databinding.ActivityChatBinding;
import com.example.chatapp.models.ChatMessage;
import com.example.chatapp.models.MediaFileDto;
import com.example.chatapp.storage.LocalMessageStore;
import com.google.gson.Gson;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import okhttp3.MediaType;
import okhttp3.MultipartBody;
import okhttp3.RequestBody;
import okhttp3.ResponseBody;
import retrofit2.Response;

public class ChatActivity extends AppCompatActivity implements
        WebSocketManager.MessageListener,
        WebSocketManager.TypingListener,
        WebSocketManager.StatusListener,
        ChatAdapter.OnMediaClickListener {

    private static final long MAX_FILE_SIZE = 25L * 1024 * 1024; // 25 MB

    private ActivityChatBinding binding;
    private ChatAdapter chatAdapter;
    private String recipientId;
    private long recipientIdLong;
    private long selfIdLong;
    private String recipientUsername;
    private String currentUserId;

    private ApiService apiService;
    private SessionManager sessionManager;
    private CryptoManager cryptoManager;
    private Gson gson;
    private Handler mainHandler;
    private final ExecutorService bgExecutor = Executors.newSingleThreadExecutor();

    private boolean isPickingImage = false;
    private ActivityResultLauncher<String> filePickerLauncher;
    private boolean isTypingSent = false;
    private final Runnable stopTypingRunnable = () -> {
        isTypingSent = false;
        WebSocketManager.getInstance().sendTyping(recipientIdLong, false);
    };
    private String presenceLabel = "E2EE Active";
    private long lastMeasuredLatencyMs = -1;
    private AlertDialog keyChangeDialog;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        binding = ActivityChatBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        recipientId = getIntent().getStringExtra("RECIPIENT_ID");
        recipientUsername = getIntent().getStringExtra("RECIPIENT_USERNAME");
        recipientIdLong = Long.parseLong(recipientId);

        setSupportActionBar(binding.toolbar);
        if (getSupportActionBar() != null) {
            getSupportActionBar().setTitle(recipientUsername);
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }
        binding.toolbar.setNavigationOnClickListener(v -> finish());

        sessionManager = new SessionManager(this);
        currentUserId = sessionManager.getUserId();
        selfIdLong = Long.parseLong(currentUserId);
        apiService = ApiClient.getApiService(this);
        cryptoManager = CryptoManager.getInstance(this);
        gson = new Gson();
        mainHandler = new Handler(Looper.getMainLooper());

        setupRecyclerView();
        setupFilePicker();
        setupTypingWatcher();
        loadLocalHistory();
        updateSubtitle(false);

        WebSocketManager.getInstance().connect(this);
        WebSocketManager.getInstance().registerMessageListener(this);
        WebSocketManager.getInstance().registerTypingListener(this);
        WebSocketManager.getInstance().registerStatusListener(this);

        binding.btnSend.setOnClickListener(v -> sendMessage());
        binding.btnAttach.setOnClickListener(v -> showAttachmentOptions());
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        menu.add(0, 101, 0, "Verify Safety Number");
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == 101) {
            Intent intent = new Intent(this, SafetyNumberActivity.class);
            intent.putExtra("PEER_ID", recipientId);
            intent.putExtra("PEER_USERNAME", recipientUsername);
            startActivity(intent);
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void checkKeyChangeWarning() {
        LocalMessageStore.PeerKeyRecord rec = cryptoManager.getMessageStore().getPeerKey(recipientIdLong);
        if (rec != null && rec.keyChangedWarning && !isFinishing()
                && (keyChangeDialog == null || !keyChangeDialog.isShowing())) {
            keyChangeDialog = new AlertDialog.Builder(this)
                    .setTitle("Security Key Changed")
                    .setMessage(recipientUsername + "'s identity key has changed. They may have reinstalled the app, or someone may be intercepting this chat. Sending is blocked until you verify or accept the new key.")
                    .setPositiveButton("Verify Now", (d, w) -> {
                        Intent intent = new Intent(this, SafetyNumberActivity.class);
                        intent.putExtra("PEER_ID", recipientId);
                        intent.putExtra("PEER_USERNAME", recipientUsername);
                        startActivity(intent);
                    })
                    .setNeutralButton("Accept New Key", (d, w) ->
                            cryptoManager.getMessageStore().acceptChangedKey(recipientIdLong))
                    .setNegativeButton("Later", null)
                    .show();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        checkKeyChangeWarning();
    }

    private void sendReadReceipt(ChatMessage msg) {
        WebSocketManager.getInstance().sendReceipt(msg.getId(), "READ");
        cryptoManager.getMessageStore().applyReceipt(msg.getClientMessageId(), msg.getId(), "READ");
    }

    /** Runs on the main thread after a send failed before the message reached the outbox. */
    private void onSendFailed(ChatMessage message, Exception e) {
        message.setStatus("FAILED");
        chatAdapter.updateMessage(message);
        if (e instanceof CryptoManager.KeyChangedException) {
            checkKeyChangeWarning();
        } else {
            Toast.makeText(this, "Not sent: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void updateSubtitle(boolean peerTyping) {
        if (getSupportActionBar() == null) return;
        if (peerTyping) {
            getSupportActionBar().setSubtitle("typing...");
            return;
        }
        StringBuilder sb = new StringBuilder(presenceLabel);
        if (lastMeasuredLatencyMs >= 0) {
            sb.append(" • ").append(lastMeasuredLatencyMs).append(" ms");
        }
        getSupportActionBar().setSubtitle(sb.toString());
    }

    private void setupTypingWatcher() {
        binding.etMessage.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                if (s != null && s.length() > 0) {
                    if (!isTypingSent) {
                        isTypingSent = true;
                        WebSocketManager.getInstance().sendTyping(recipientIdLong, true);
                    }
                    mainHandler.removeCallbacks(stopTypingRunnable);
                    mainHandler.postDelayed(stopTypingRunnable, 1500);
                }
            }
            @Override public void afterTextChanged(Editable s) {}
        });
    }

    private void setupRecyclerView() {
        LinearLayoutManager layoutManager = new LinearLayoutManager(this);
        layoutManager.setStackFromEnd(true);
        binding.rvMessages.setLayoutManager(layoutManager);

        chatAdapter = new ChatAdapter(currentUserId, this);
        binding.rvMessages.setAdapter(chatAdapter);
    }

    private void setupFilePicker() {
        filePickerLauncher = registerForActivityResult(
                new ActivityResultContracts.GetContent(),
                uri -> {
                    if (uri != null) {
                        processSelectedFile(uri, isPickingImage);
                    }
                }
        );
    }

    private void loadLocalHistory() {
        List<ChatMessage> history = cryptoManager.getMessageStore().getMessagesForPeer(recipientIdLong);
        for (ChatMessage m : history) {
            if (!m.isText() && m.getLocalFilePath() == null && m.getContent() != null) {
                try {
                    FilePayload fp = gson.fromJson(m.getContent(), FilePayload.class);
                    if (fp != null && fp.fileName != null) {
                        m.setFileName(fp.fileName);
                        m.setFileSize(fp.fileSize);
                        m.setMediaFileId(fp.mediaFileId);
                    }
                } catch (Exception ignored) {}
            }
            if (m.getSenderId() != null && m.getSenderId() == recipientIdLong && !"READ".equals(m.getStatus()) && m.getId() != null) {
                sendReadReceipt(m);
            }
        }
        chatAdapter.setMessages(history);
        if (!history.isEmpty()) {
            binding.rvMessages.scrollToPosition(history.size() - 1);
        }
    }

    private void ensureSessionReady() throws Exception {
        cryptoManager.requireTrustedKey(recipientIdLong);
        if (cryptoManager.hasSession(recipientIdLong)) return;
        Response<RemoteKeyBundle> resp = apiService.fetchKeyBundle(recipientIdLong).execute();
        if (!resp.isSuccessful() || resp.body() == null) {
            throw new IllegalStateException("Recipient has not published an X3DH key bundle (" + resp.code() + ")");
        }
        cryptoManager.initSessionWithBundle(resp.body());
        cryptoManager.requireTrustedKey(recipientIdLong);
    }

    private void sendMessage() {
        String content = binding.etMessage.getText().toString().trim();
        if (content.isEmpty()) return;

        binding.etMessage.setText("");
        mainHandler.removeCallbacks(stopTypingRunnable);
        if (isTypingSent) {
            isTypingSent = false;
            WebSocketManager.getInstance().sendTyping(recipientIdLong, false);
        }

        String clientMessageId = UUID.randomUUID().toString();
        long sentEpoch = System.currentTimeMillis();

        ChatMessage localDisplay = new ChatMessage(currentUserId, recipientId, content);
        localDisplay.setClientMessageId(clientMessageId);
        localDisplay.setStatus("SENDING");
        localDisplay.setCreatedAt(ChatMessage.displayTime(sentEpoch));
        localDisplay.setSentAtClientEpochMs(sentEpoch);
        chatAdapter.addMessage(localDisplay);
        binding.rvMessages.scrollToPosition(chatAdapter.getItemCount() - 1);

        bgExecutor.execute(() -> {
            try {
                ensureSessionReady();
                String encryptedEnvelope = cryptoManager.encryptForPeer(selfIdLong, recipientIdLong, content);
                cryptoManager.getMessageStore().saveMessage(recipientIdLong, localDisplay);

                ChatMessage wireMsg = new ChatMessage(currentUserId, recipientId, encryptedEnvelope);
                wireMsg.setClientMessageId(clientMessageId);
                wireMsg.setMessageType("TEXT");
                wireMsg.setSentAtClientEpochMs(sentEpoch);

                WebSocketManager.getInstance().sendChatMessage(
                        cryptoManager.getMessageStore(), clientMessageId, gson.toJson(wireMsg));
            } catch (Exception e) {
                mainHandler.post(() -> onSendFailed(localDisplay, e));
            }
        });
    }

    private void showAttachmentOptions() {
        String[] options = {"Photo / Image", "Document / File"};
        new AlertDialog.Builder(this)
                .setTitle("Attach Encrypted File")
                .setItems(options, (dialog, which) -> {
                    isPickingImage = (which == 0);
                    filePickerLauncher.launch(isPickingImage ? "image/*" : "*/*");
                })
                .show();
    }

    private void processSelectedFile(Uri uri, boolean isImage) {
        String fileName = "attachment";
        long fileSize = 0;

        try (Cursor cursor = getContentResolver().query(uri, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                int sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE);
                if (nameIdx != -1) fileName = cursor.getString(nameIdx);
                if (sizeIdx != -1) fileSize = cursor.getLong(sizeIdx);
            }
        } catch (Exception ignored) {}

        if (fileSize > MAX_FILE_SIZE) {
            Toast.makeText(this, "File exceeds 25 MB limit", Toast.LENGTH_LONG).show();
            return;
        }

        final String finalFileName = fileName;
        final long finalFileSize = fileSize;
        final String fileType = isImage ? "IMAGE" : "FILE";
        final String clientMessageId = UUID.randomUUID().toString();
        final long sentEpoch = System.currentTimeMillis();

        ChatMessage optimisticMsg = new ChatMessage(currentUserId, recipientId, isImage ? "[Image]" : "[File]");
        optimisticMsg.setMessageType(fileType);
        optimisticMsg.setFileName(finalFileName);
        optimisticMsg.setFileSize(finalFileSize);
        optimisticMsg.setClientMessageId(clientMessageId);
        optimisticMsg.setSentAtClientEpochMs(sentEpoch);
        optimisticMsg.setStatus("SENDING");
        optimisticMsg.setCreatedAt(ChatMessage.displayTime(sentEpoch));
        optimisticMsg.setUploading(true);

        chatAdapter.addMessage(optimisticMsg);
        binding.rvMessages.scrollToPosition(chatAdapter.getItemCount() - 1);

        bgExecutor.execute(() -> {
            File cipherFile = null;
            try {
                ensureSessionReady();

                File cacheDir = getCacheDir();
                File plainFile = new File(cacheDir, "plain_" + UUID.randomUUID() + "_" + safeFileName(finalFileName));
                MessageDigest sha = MessageDigest.getInstance("SHA-256");
                try (InputStream in = getContentResolver().openInputStream(uri);
                     FileOutputStream out = new FileOutputStream(plainFile)) {
                    byte[] buffer = new byte[16 * 1024];
                    int read;
                    while ((read = in.read(buffer)) != -1) {
                        sha.update(buffer, 0, read);
                        out.write(buffer, 0, read);
                    }
                }
                String sha256B64 = SignalProtocolPrimitives.b64(sha.digest());

                if (isImage) {
                    optimisticMsg.setLocalFilePath(plainFile.getAbsolutePath());
                    mainHandler.post(() -> chatAdapter.updateMessage(optimisticMsg));
                }

                byte[] fileKey = cryptoManager.generateFileKey();
                cipherFile = new File(cacheDir, "enc_" + UUID.randomUUID());
                cryptoManager.encryptFile(plainFile, cipherFile, fileKey);

                RequestBody fileBody = RequestBody.create(MediaType.parse("application/octet-stream"), cipherFile);
                MultipartBody.Part filePart = MultipartBody.Part.createFormData("file", "ciphertext.enc", fileBody);
                RequestBody recipientIdPart = RequestBody.create(MediaType.parse("text/plain"), recipientId);
                RequestBody fileTypePart = RequestBody.create(MediaType.parse("text/plain"), fileType);
                RequestBody originalNamePart = RequestBody.create(MediaType.parse("text/plain"), "encrypted.bin");

                Response<MediaFileDto> response = apiService.uploadFile(
                        filePart, recipientIdPart, fileTypePart, originalNamePart).execute();

                if (!response.isSuccessful() || response.body() == null) {
                    throw new RuntimeException("Upload failed: " + response.code());
                }

                String mediaFileId = response.body().getId();

                // Put the random fileKey & real metadata INSIDE the Double-Ratchet-encrypted message
                FilePayload fp = new FilePayload();
                fp.mediaFileId = mediaFileId;
                fp.fileKeyB64 = SignalProtocolPrimitives.b64(fileKey);
                fp.fileName = finalFileName;
                fp.fileSize = finalFileSize;
                fp.mimeType = CryptoManager.detectMimeTypeByMagicBytes(plainFile);
                fp.sha256B64 = sha256B64;
                SignalProtocolPrimitives.zeroize(fileKey);

                String fpJson = gson.toJson(fp);
                String encryptedEnvelope = cryptoManager.encryptForPeer(selfIdLong, recipientIdLong, fpJson);

                optimisticMsg.setMediaFileId(mediaFileId);
                optimisticMsg.setLocalFilePath(plainFile.getAbsolutePath());
                optimisticMsg.setUploading(false);
                optimisticMsg.setContent(fpJson);
                cryptoManager.getMessageStore().saveMessage(recipientIdLong, optimisticMsg);

                ChatMessage wireMsg = new ChatMessage(currentUserId, recipientId, encryptedEnvelope);
                wireMsg.setMessageType(fileType);
                wireMsg.setMediaFileId(mediaFileId);
                wireMsg.setFileSize(finalFileSize);
                wireMsg.setClientMessageId(clientMessageId);
                wireMsg.setSentAtClientEpochMs(sentEpoch);
                WebSocketManager.getInstance().sendChatMessage(
                        cryptoManager.getMessageStore(), clientMessageId, gson.toJson(wireMsg));

                mainHandler.post(() -> chatAdapter.updateMessage(optimisticMsg));
            } catch (Exception e) {
                optimisticMsg.setUploading(false);
                optimisticMsg.setUploadFailed(true);
                mainHandler.post(() -> onSendFailed(optimisticMsg, e));
            } finally {
                if (cipherFile != null && cipherFile.exists()) {
                    cipherFile.delete();
                }
            }
        });
    }

    @Override
    public void onMessageReceived(ChatMessage msg) {
        if (msg == null) return;

        // Status/receipt update for one of our sent messages
        if (msg.getContent() == null && msg.getStatus() != null) {
            chatAdapter.applyReceipt(msg);
            return;
        }

        if (msg.getSenderId() != null && msg.getSenderId() == recipientIdLong) {
            if (msg.getLatencyMs() >= 0) {
                lastMeasuredLatencyMs = msg.getLatencyMs();
                updateSubtitle(false);
            }
            checkKeyChangeWarning();
            if (!msg.isText() && !msg.isDecryptFailed() && msg.getContent() != null) {
                try {
                    FilePayload fp = gson.fromJson(msg.getContent(), FilePayload.class);
                    if (fp != null) {
                        msg.setFileName(fp.fileName);
                        msg.setFileSize(fp.fileSize);
                        msg.setMediaFileId(fp.mediaFileId);
                        if (msg.isImage()) {
                            downloadAndDecryptMedia(msg, fp);
                        }
                    }
                } catch (Exception ignored) {}
            }
            if (msg.getId() != null && !msg.isDecryptFailed()) {
                sendReadReceipt(msg);
            }
            chatAdapter.addMessage(msg);
            binding.rvMessages.scrollToPosition(chatAdapter.getItemCount() - 1);
        }
    }

    @Override
    public void onTypingUpdated(Long senderId, boolean typing) {
        if (senderId != null && senderId == recipientIdLong) {
            updateSubtitle(typing);
        }
    }

    @Override
    public void onStatusUpdated(Long userId, String status) {
        if (userId != null && userId == recipientIdLong) {
            presenceLabel = "ONLINE".equalsIgnoreCase(status) ? "Online" : "Offline";
            updateSubtitle(false);
        }
    }

    @Override
    public void onMediaClick(ChatMessage message) {
        if (message.getLocalFilePath() != null && new File(message.getLocalFilePath()).exists()) {
            openFile(new File(message.getLocalFilePath()), message.getFileName());
            return;
        }
        try {
            FilePayload fp = gson.fromJson(message.getContent(), FilePayload.class);
            if (fp != null) {
                downloadAndDecryptMedia(message, fp);
            }
        } catch (Exception e) {
            Toast.makeText(this, "Missing encrypted file key", Toast.LENGTH_SHORT).show();
        }
    }

    private void downloadAndDecryptMedia(ChatMessage message, FilePayload fp) {
        if (fp == null || fp.mediaFileId == null || fp.fileKeyB64 == null) return;
        Toast.makeText(this, "Downloading & decrypting...", Toast.LENGTH_SHORT).show();

        bgExecutor.execute(() -> {
            try {
                byte[] fileKey = SignalProtocolPrimitives.unb64(fp.fileKeyB64);
                Response<ResponseBody> downloadResp = apiService.downloadFile(fp.mediaFileId).execute();
                if (!downloadResp.isSuccessful() || downloadResp.body() == null) {
                    throw new RuntimeException("Download failed: " + downloadResp.code());
                }

                File targetFile = getLocalCachedFile(fp.mediaFileId, fp.fileName);
                try (InputStream stream = downloadResp.body().byteStream()) {
                    cryptoManager.decryptFile(stream, targetFile, fileKey);
                } catch (Exception e) {
                    targetFile.delete(); // never leave a partially decrypted file behind
                    throw e;
                } finally {
                    SignalProtocolPrimitives.zeroize(fileKey);
                }

                // Verify SHA-256 integrity if provided
                if (fp.sha256B64 != null) {
                    MessageDigest sha = MessageDigest.getInstance("SHA-256");
                    try (FileInputStream fis = new FileInputStream(targetFile)) {
                        byte[] buf = new byte[16 * 1024];
                        int r;
                        while ((r = fis.read(buf)) != -1) sha.update(buf, 0, r);
                    }
                    String actualHash = SignalProtocolPrimitives.b64(sha.digest());
                    if (!fp.sha256B64.equals(actualHash)) {
                        targetFile.delete();
                        throw new SecurityException("File SHA-256 integrity check failed!");
                    }
                }

                message.setLocalFilePath(targetFile.getAbsolutePath());
                cryptoManager.getMessageStore().updateLocalFilePath(
                        message.getClientMessageId(), targetFile.getAbsolutePath());
                mainHandler.post(() -> {
                    chatAdapter.updateMessage(message);
                    if (!message.isImage()) {
                        openFile(targetFile, fp.fileName);
                    }
                });
            } catch (Exception e) {
                mainHandler.post(() -> Toast.makeText(
                        ChatActivity.this, "Decryption failed: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        });
    }

    private File getLocalCachedFile(String mediaFileId, String fileName) {
        File dir = new File(getFilesDir(), "media");
        if (!dir.exists()) dir.mkdirs();
        // Both values come from the peer: the id must be a UUID and the name must not hold a path.
        return new File(dir, UUID.fromString(mediaFileId) + "_" + safeFileName(fileName));
    }

    private static String safeFileName(String name) {
        if (name == null || name.trim().isEmpty()) return "file";
        String safe = name.replaceAll("[\\\\/:*?\"<>|\\x00-\\x1f]", "_");
        return safe.length() > 80 ? safe.substring(safe.length() - 80) : safe;
    }

    private void openFile(File file, String fileName) {
        try {
            Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", file);
            String mime = getContentResolver().getType(uri);
            if (mime == null) mime = CryptoManager.detectMimeTypeByMagicBytes(file);

            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, mime);
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, "Open " + fileName));
        } catch (Exception e) {
            Toast.makeText(this, "No application found to open this file", Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (keyChangeDialog != null) keyChangeDialog.dismiss();
        bgExecutor.shutdown(); // queued sends still finish
        mainHandler.removeCallbacks(stopTypingRunnable);
        WebSocketManager.getInstance().unregisterMessageListener(this);
        WebSocketManager.getInstance().unregisterTypingListener(this);
        WebSocketManager.getInstance().unregisterStatusListener(this);
    }
}
