package com.example.chatapp.ui;

import android.graphics.Bitmap;
import android.graphics.Color;
import android.os.Bundle;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.appcompat.app.AppCompatActivity;

import com.example.chatapp.api.CryptoManager;
import com.example.chatapp.api.SessionManager;
import com.example.chatapp.databinding.ActivitySafetyNumberBinding;
import com.example.chatapp.storage.LocalMessageStore;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.journeyapps.barcodescanner.ScanContract;
import com.journeyapps.barcodescanner.ScanOptions;

public class SafetyNumberActivity extends AppCompatActivity {

    private ActivitySafetyNumberBinding binding;
    private CryptoManager cryptoManager;
    private SessionManager sessionManager;
    private long selfId;
    private long peerId;
    private String peerUsername;
    private String localSafetyNumber;

    private final ActivityResultLauncher<ScanOptions> qrLauncher =
            registerForActivityResult(new ScanContract(), result -> {
                if (result.getContents() != null) {
                    verifyScannedPayload(result.getContents());
                }
            });

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        binding = ActivitySafetyNumberBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        setSupportActionBar(binding.toolbar);
        if (getSupportActionBar() != null) {
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }
        binding.toolbar.setNavigationOnClickListener(v -> finish());

        sessionManager = new SessionManager(this);
        cryptoManager = CryptoManager.getInstance(this);

        selfId = Long.parseLong(sessionManager.getUserId());
        peerId = Long.parseLong(getIntent().getStringExtra("PEER_ID"));
        peerUsername = getIntent().getStringExtra("PEER_USERNAME");

        binding.tvPeerName.setText("Contact: " + (peerUsername != null ? peerUsername : "User " + peerId));

        loadSafetyNumber();

        binding.btnScanQr.setOnClickListener(v -> {
            ScanOptions options = new ScanOptions();
            options.setPrompt("Scan " + peerUsername + "'s Safety Number QR");
            options.setBeepEnabled(false);
            options.setOrientationLocked(true);
            qrLauncher.launch(options);
        });

        binding.btnMarkVerified.setOnClickListener(v -> {
            LocalMessageStore.PeerKeyRecord rec = cryptoManager.getMessageStore().getPeerKey(peerId);
            boolean next = rec == null || !rec.verified;
            cryptoManager.getMessageStore().markPeerVerified(peerId, next);
            refreshStatusBanner();
        });
    }

    private void loadSafetyNumber() {
        try {
            localSafetyNumber = cryptoManager.computeSafetyNumber(selfId, peerId);
            if (localSafetyNumber == null) {
                binding.tvSafetyNumber.setText("No session established yet.\nSend or receive a message first.");
                binding.btnScanQr.setEnabled(false);
                binding.btnMarkVerified.setEnabled(false);
            } else {
                binding.tvSafetyNumber.setText(localSafetyNumber);
                String qrPayload = "cipherlab-v1:" + localSafetyNumber.replace(" ", "");
                binding.ivQrCode.setImageBitmap(generateQrBitmap(qrPayload, 512));
            }
        } catch (Exception e) {
            binding.tvSafetyNumber.setText("Unable to compute safety number");
        }
        refreshStatusBanner();
    }

    private void refreshStatusBanner() {
        LocalMessageStore.PeerKeyRecord rec = cryptoManager.getMessageStore().getPeerKey(peerId);
        if (rec == null) {
            binding.tvVerificationStatus.setText("Status: Uninitialized");
            binding.tvVerificationStatus.setBackgroundColor(Color.parseColor("#334155"));
            binding.tvVerificationStatus.setTextColor(Color.WHITE);
            return;
        }
        if (rec.keyChangedWarning) {
            binding.tvVerificationStatus.setText("WARNING: Contact's identity key CHANGED! Verify before trusting.");
            binding.tvVerificationStatus.setBackgroundColor(Color.parseColor("#991B1B"));
            binding.tvVerificationStatus.setTextColor(Color.WHITE);
            binding.btnMarkVerified.setText("Mark New Key as Verified");
        } else if (rec.verified) {
            binding.tvVerificationStatus.setText("Status: VERIFIED (End-to-end key fingerprint confirmed)");
            binding.tvVerificationStatus.setBackgroundColor(Color.parseColor("#065F46"));
            binding.tvVerificationStatus.setTextColor(Color.WHITE);
            binding.btnMarkVerified.setText("Unverify Contact");
        } else {
            binding.tvVerificationStatus.setText("Status: Not yet verified (TOFU pinned)");
            binding.tvVerificationStatus.setBackgroundColor(Color.parseColor("#92400E"));
            binding.tvVerificationStatus.setTextColor(Color.WHITE);
            binding.btnMarkVerified.setText("Mark as Verified");
        }
    }

    private void verifyScannedPayload(String scanned) {
        if (localSafetyNumber == null) return;
        String expected = "cipherlab-v1:" + localSafetyNumber.replace(" ", "");
        if (expected.equals(scanned.trim())) {
            cryptoManager.getMessageStore().markPeerVerified(peerId, true);
            refreshStatusBanner();
            Toast.makeText(this, "Safety Number MATCHED! Contact verified.", Toast.LENGTH_LONG).show();
        } else {
            Toast.makeText(this, "MISMATCH! Keys do NOT match — possible MITM!", Toast.LENGTH_LONG).show();
        }
    }

    private Bitmap generateQrBitmap(String content, int size) throws Exception {
        BitMatrix matrix = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, size, size);
        Bitmap bmp = Bitmap.createBitmap(size, size, Bitmap.Config.RGB_565);
        for (int x = 0; x < size; x++) {
            for (int y = 0; y < size; y++) {
                bmp.setPixel(x, y, matrix.get(x, y) ? Color.BLACK : Color.WHITE);
            }
        }
        return bmp;
    }
}
