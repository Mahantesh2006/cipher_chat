package com.chat.realtime.service;

import com.google.firebase.messaging.FirebaseMessaging;
import com.google.firebase.messaging.Message;
import com.google.firebase.messaging.Notification;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Sends privacy-preserving push notifications when a recipient is offline.
 * Never includes message plaintext, ciphertext, sender preview, or filenames.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class NotificationService {

    public void sendPushNotification(String recipientId) {
        try {
            String userTopic = "user_" + recipientId;

            Message message = Message.builder()
                    .setNotification(Notification.builder()
                            .setTitle("CipherLab Chat")
                            .setBody("New encrypted message")
                            .build())
                    .putData("type", "NEW_MESSAGE")
                    .setTopic(userTopic)
                    .build();

            String response = FirebaseMessaging.getInstance().send(message);
            log.debug("Sent FCM wake-up notification: {}", response);
        } catch (Exception e) {
            log.debug("FCM push skipped or failed for recipientId={}: {}", recipientId, e.getMessage());
        }
    }
}
