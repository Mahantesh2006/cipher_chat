package com.example.chatapp.api;

import android.content.Context;
import android.content.SharedPreferences;

import com.example.chatapp.crypto.KeystoreCryptoBox;

/**
 * Stores authentication session details with the JWT encrypted at rest
 * using Android Keystore.
 */
public class SessionManager {
    private static final String PREF_NAME = "CipherLabSession";
    private static final String KEY_TOKEN = "enc_jwt_token";
    private static final String KEY_USER_ID = "user_id";
    private static final String KEY_USERNAME = "username";

    private final SharedPreferences prefs;
    private final KeystoreCryptoBox cryptoBox;

    public SessionManager(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        cryptoBox = new KeystoreCryptoBox();
    }

    public void saveAuthToken(String token) {
        try {
            String enc = cryptoBox.encryptString(token);
            prefs.edit().putString(KEY_TOKEN, enc).apply();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to encrypt auth token", e);
        }
    }

    public String fetchAuthToken() {
        String enc = prefs.getString(KEY_TOKEN, null);
        if (enc == null) return null;
        try {
            return cryptoBox.decryptString(enc);
        } catch (Exception e) {
            return null;
        }
    }

    public void saveUserDetails(String id, String username) {
        prefs.edit()
                .putString(KEY_USER_ID, id)
                .putString(KEY_USERNAME, username)
                .apply();
    }

    public String getUserId() {
        return prefs.getString(KEY_USER_ID, null);
    }

    public String getUsername() {
        return prefs.getString(KEY_USERNAME, null);
    }

    public void clearSession() {
        prefs.edit().clear().apply();
    }
}
