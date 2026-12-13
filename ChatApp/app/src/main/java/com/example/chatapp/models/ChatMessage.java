package com.example.chatapp.models;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public class ChatMessage {
    private Long id;
    private Long senderId;
    private Long recipientId;
    private String content;
    private String status;
    private String messageType; // "TEXT", "IMAGE", "FILE"
    private String mediaFileId;
    private String fileName;
    private Long fileSize;
    private String clientMessageId;
    private Long sentAtClientEpochMs;
    private String createdAt;

    // Local transient state for decrypted file path and latency on device
    private transient String localFilePath;
    private transient boolean isUploading;
    private transient boolean uploadFailed;
    private transient long latencyMs = -1;
    private transient boolean decryptFailed;

    public ChatMessage() {
        this.messageType = "TEXT";
    }

    public ChatMessage(String senderId, String recipientId, String content) {
        this.senderId = Long.parseLong(senderId);
        this.recipientId = Long.parseLong(recipientId);
        this.content = content;
        this.messageType = "TEXT";
    }

    /** Local time for display. Uses the current time if the sender's timestamp is missing. */
    public static String displayTime(Long epochMs) {
        long ms = epochMs != null && epochMs > 0 ? epochMs : System.currentTimeMillis();
        return new SimpleDateFormat("d MMM, HH:mm", Locale.getDefault()).format(new Date(ms));
    }

    public boolean isDecryptFailed() { return decryptFailed; }
    public void setDecryptFailed(boolean decryptFailed) { this.decryptFailed = decryptFailed; }

    public boolean isImage() {
        return "IMAGE".equalsIgnoreCase(messageType);
    }

    public boolean isFile() {
        return "FILE".equalsIgnoreCase(messageType);
    }

    public boolean isText() {
        return messageType == null || "TEXT".equalsIgnoreCase(messageType);
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public Long getSenderId() { return senderId; }
    public void setSenderId(Long senderId) { this.senderId = senderId; }

    public Long getRecipientId() { return recipientId; }
    public void setRecipientId(Long recipientId) { this.recipientId = recipientId; }

    public String getContent() { return content; }
    public void setContent(String content) { this.content = content; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getCreatedAt() { return createdAt; }
    public void setCreatedAt(String createdAt) { this.createdAt = createdAt; }

    public String getMessageType() { return messageType; }
    public void setMessageType(String messageType) { this.messageType = messageType; }

    public String getMediaFileId() { return mediaFileId; }
    public void setMediaFileId(String mediaFileId) { this.mediaFileId = mediaFileId; }

    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }

    public Long getFileSize() { return fileSize; }
    public void setFileSize(Long fileSize) { this.fileSize = fileSize; }

    public String getClientMessageId() { return clientMessageId; }
    public void setClientMessageId(String clientMessageId) { this.clientMessageId = clientMessageId; }

    public Long getSentAtClientEpochMs() { return sentAtClientEpochMs; }
    public void setSentAtClientEpochMs(Long sentAtClientEpochMs) { this.sentAtClientEpochMs = sentAtClientEpochMs; }

    public String getLocalFilePath() { return localFilePath; }
    public void setLocalFilePath(String localFilePath) { this.localFilePath = localFilePath; }

    public boolean isUploading() { return isUploading; }
    public void setUploading(boolean uploading) { isUploading = uploading; }

    public boolean isUploadFailed() { return uploadFailed; }
    public void setUploadFailed(boolean uploadFailed) { this.uploadFailed = uploadFailed; }

    public long getLatencyMs() { return latencyMs; }
    public void setLatencyMs(long latencyMs) { this.latencyMs = latencyMs; }
}
