package com.bainamigo.filelocker;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.provider.OpenableColumns;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executor;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * File Locker — fingerprint-locked custody for critical files:
 * contracts, birth certificates, green cards, ID cards.
 *
 * Construction: every locked file is its own sealed object —
 * 12-byte IV followed by AES-256-GCM ciphertext, streamed in 64 KB
 * chunks so a large file never has to fit in memory. A small sealed
 * index (same format) holds the file list. Both use one key in the
 * Android KeyStore, created with setUserAuthenticationRequired(true):
 * the key refuses every use until the owner authenticates with a
 * STRONG biometric, so sealing, opening, restoring and the sealing
 * of every list change run inside a BiometricPrompt CryptoObject.
 *
 * Destructive acts — deleting a file, resetting the locker — are
 * gated by a separate identity check (the BioVault v1.2 doctrine:
 * the dialog proposes, the finger disposes).
 *
 * Files enter and leave through the system picker (Storage Access
 * Framework): no storage permission is asked, no INTERNET
 * permission exists. Importing seals the copy inside the locker;
 * the original where it was picked is NOT touched, and the app
 * says so. Viewing decrypts to a temporary copy inside the app's
 * own cache, wiped on lock, on return from the viewer, and on
 * every cold start — cleartext never outlives its purpose.
 *
 * Plain labeled buttons, everything on the surface, destructive
 * actions ask first. Developed by Bain Amigo.
 */
public class MainActivity extends Activity {

    private static final String KEY_ALIAS = "filelocker_key";
    private static final String INDEX_FILE = "index.bin";
    private static final String SEALED_DIR = "sealed";
    private static final String TRANSFORM = "AES/GCM/NoPadding";
    private static final int REQ_PICK = 41;
    private static final int REQ_RESTORE = 42;

    private static class Entry {
        long id; String name, mime; long size, added;
        Entry(long i, String n, String m, long s, long a) {
            id = i; name = n; mime = m; size = s; added = a;
        }
    }

    private final List<Entry> entries = new ArrayList<>();
    private final List<Entry> shown = new ArrayList<>();
    private boolean unlocked = false;
    private boolean internalNav = false;   // picker/viewer launched by us
    private boolean viewing = false;       // a viewer holds our temp copy
    private Entry pendingRestore = null;

    private LinearLayout lockedView, lockerView;
    private TextView capText, lockStatus, lockerStatus;
    private ListView listView;
    private EditText searchBox;
    private ArrayAdapter<String> adapter;

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        wipeViewCache();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(20), dp(20), dp(12));

        // ---------- locked view ----------
        lockedView = new LinearLayout(this);
        lockedView.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("File Locker");
        title.setTextSize(28);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        lockedView.addView(title);
        TextView sub = new TextView(this);
        sub.setText("Critical files, sealed by your fingerprint — "
                + "contracts, birth certificates, green cards, ID cards.");
        lockedView.addView(sub);
        capText = new TextView(this);
        capText.setPadding(0, dp(16), 0, dp(8));
        capText.setTextSize(15);
        lockedView.addView(capText);
        Button unlockBtn = new Button(this);
        unlockBtn.setText("UNLOCK WITH FINGERPRINT");
        unlockBtn.setOnClickListener(v -> unlock());
        lockedView.addView(unlockBtn);
        lockStatus = new TextView(this);
        lockStatus.setPadding(0, dp(10), 0, 0);
        lockedView.addView(lockStatus);
        Button resetBtn = new Button(this);
        resetBtn.setText("RESET LOCKER (deletes everything)");
        resetBtn.setOnClickListener(v -> confirmReset());
        lockedView.addView(resetBtn);
        root.addView(lockedView);

        // ---------- locker view ----------
        lockerView = new LinearLayout(this);
        lockerView.setOrientation(LinearLayout.VERTICAL);
        lockerView.setVisibility(View.GONE);
        lockerStatus = new TextView(this);
        lockerStatus.setTextSize(15);
        lockerView.addView(lockerStatus);
        searchBox = new EditText(this);
        searchBox.setHint("Search — narrows as you type");
        searchBox.setSingleLine(true);
        searchBox.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b2, int c) {}
            public void onTextChanged(CharSequence s, int a, int b2, int c) { refreshList(); }
            public void afterTextChanged(android.text.Editable s) {}
        });
        lockerView.addView(searchBox);
        listView = new ListView(this);
        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, new ArrayList<String>());
        listView.setAdapter(adapter);
        listView.setOnItemClickListener((p, v, pos, id) -> entryDialog(shown.get(pos)));
        lockerView.addView(listView, new LinearLayout.LayoutParams(-1, 0, 1f));
        LinearLayout row = new LinearLayout(this);
        Button addBtn = new Button(this); addBtn.setText("ADD FILE");
        addBtn.setOnClickListener(v -> pickFile());
        Button lockBtn = new Button(this); lockBtn.setText("LOCK");
        lockBtn.setOnClickListener(v -> lock("Locked."));
        row.addView(addBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        row.addView(lockBtn, new LinearLayout.LayoutParams(0, -2, 1f));
        lockerView.addView(row);
        root.addView(lockerView);

        TextView footer = new TextView(this);
        footer.setText("Developed by Bain Amigo");
        footer.setGravity(android.view.Gravity.CENTER);
        footer.setPadding(0, dp(10), 0, 0);
        root.addView(footer);

        setContentView(root);
        refreshCapabilities();
    }

    // ================= capability readout =================

    private String biometricStatusText(int code) {
        switch (code) {
            case BiometricManager.BIOMETRIC_SUCCESS: return "READY";
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED: return "NONE ENROLLED";
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE: return "NO HARDWARE";
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE: return "UNAVAILABLE";
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED: return "SECURITY UPDATE REQUIRED";
            default: return "STATUS " + code;
        }
    }

    private void refreshCapabilities() {
        PackageManager pm = getPackageManager();
        BiometricManager bm = getSystemService(BiometricManager.class);
        int strong = Build.VERSION.SDK_INT >= 30
                ? bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                : bm.canAuthenticate();
        KeyguardManager kg = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        File idx = new File(getFilesDir(), INDEX_FILE);
        File[] blobs = sealedDir().listFiles();
        StringBuilder s = new StringBuilder();
        s.append("Fingerprint sensor: ")
         .append(pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT) ? "YES" : "NO").append('\n');
        s.append("Face hardware: ")
         .append(pm.hasSystemFeature(PackageManager.FEATURE_FACE) ? "YES" : "NO").append('\n');
        s.append("Strong biometric: ").append(biometricStatusText(strong)).append('\n');
        s.append("Device PIN/pattern set: ")
         .append(kg != null && kg.isDeviceSecure() ? "YES" : "NO").append('\n');
        s.append("Locker index: ").append(idx.exists()
                ? "sealed (" + idx.length() + " bytes)" : "not created yet").append('\n');
        s.append("Sealed files on disk: ").append(blobs == null ? 0 : blobs.length);
        capText.setText(s.toString());
    }

    // ================= crypto (BioVault construction) =================

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return (SecretKey) ks.getKey(KEY_ALIAS, null);
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .build());
        return kg.generateKey();
    }

    private Cipher encryptCipher() throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
        return c;
    }

    private Cipher decryptCipher(byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.DECRYPT_MODE, getOrCreateKey(), new GCMParameterSpec(128, iv));
        return c;
    }

    private interface CipherUse { void run(Cipher authed) throws Exception; }

    /** Runs {@code use} with a cipher released by the owner's fingerprint. */
    private void withAuthedCipher(Cipher cipher, String title, String subtitle,
                                  TextView status, CipherUse use) {
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(this)
                .setTitle(title)
                .setSubtitle(subtitle);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        }
        // Negative button always: Android 13 OEM builds reject the
        // prompt without it ("Negative text must be set and
        // non-empty", BioVault Philippines field test 2026-12-15).
        b.setNegativeButton("Cancel", getMainExecutor(), (d, w) -> {});
        BiometricPrompt prompt = b.build();
        Executor exec = getMainExecutor();
        prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),
                new CancellationSignal(), exec,
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationError(int code, CharSequence msg) {
                        status.setText("Authentication stopped: " + msg);
                    }
                    @Override public void onAuthenticationFailed() {
                        status.setText("Fingerprint not recognized — the prompt is still open, try again.");
                    }
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                        try {
                            use.run(r.getCryptoObject().getCipher());
                        } catch (Exception e) {
                            status.setText("Sealed-key error: " + e.getClass().getSimpleName()
                                    + " — " + e.getMessage());
                        }
                    }
                });
    }

    /**
     * Identity check with no cipher attached: proves the owner is
     * present for a destructive act before anything changes.
     * Gates entry deletion and locker reset.
     */
    private void authOnly(String title, String subtitle, TextView status, Runnable onOk) {
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(this)
                .setTitle(title)
                .setSubtitle(subtitle);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        }
        // Negative button always: Android 13 OEM builds reject the
        // prompt without it ("Negative text must be set and
        // non-empty", BioVault Philippines field test 2026-12-15).
        b.setNegativeButton("Cancel", getMainExecutor(), (d, w) -> {});
        b.build().authenticate(new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationError(int code, CharSequence msg) {
                        status.setText("Not done — authentication stopped: " + msg);
                    }
                    @Override public void onAuthenticationFailed() {
                        status.setText("Fingerprint not recognized — the prompt is still open, try again.");
                    }
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                        onOk.run();
                    }
                });
    }

    // ================= sealed storage =================

    private File sealedDir() {
        File d = new File(getFilesDir(), SEALED_DIR);
        if (!d.exists()) d.mkdirs();
        return d;
    }

    private File blobFile(long id) { return new File(sealedDir(), id + ".bin"); }

    private File viewDir() {
        File d = new File(getCacheDir(), "view");
        if (!d.exists()) d.mkdirs();
        return d;
    }

    private void wipeViewCache() {
        File d = new File(getCacheDir(), "view");
        File[] fs = d.listFiles();
        if (fs != null) for (File f : fs) f.delete();
    }

    private byte[] readAll(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        byte[] data = new byte[(int) f.length()];
        int off = 0, n;
        while ((n = in.read(data, off, data.length - off)) > 0) off += n;
        in.close();
        return data;
    }

    private void writeAll(File f, byte[] data) throws Exception {
        FileOutputStream out = new FileOutputStream(f);
        out.write(data);
        out.close();
    }

    /** Streams {@code in} through {@code c} into {@code out}; the GCM tag lands at doFinal. */
    private void streamThrough(Cipher c, InputStream in, OutputStream out) throws Exception {
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) {
            byte[] o = c.update(buf, 0, n);
            if (o != null) out.write(o);
        }
        byte[] fin = c.doFinal();
        if (fin != null) out.write(fin);
        out.flush();
    }

    private byte[] readIv(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        byte[] iv = new byte[12];
        int off = 0, n;
        while (off < 12 && (n = in.read(iv, off, 12 - off)) > 0) off += n;
        in.close();
        if (off < 12) throw new Exception("sealed file too short");
        return iv;
    }

    // ================= index =================

    private void parseIndex(String json) throws Exception {
        entries.clear();
        JSONArray arr = new JSONArray(json);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            entries.add(new Entry(o.optLong("i"), o.optString("n"),
                    o.optString("m"), o.optLong("s", -1), o.optLong("a")));
        }
    }

    private String serializeIndex() throws Exception {
        JSONArray arr = new JSONArray();
        for (Entry e : entries) {
            JSONObject o = new JSONObject();
            o.put("i", e.id); o.put("n", e.name); o.put("m", e.mime);
            o.put("s", e.size); o.put("a", e.added);
            arr.put(o);
        }
        return arr.toString();
    }

    /** Seals the current in-memory list; runs {@code after} on success. */
    private void sealIndex(String subtitle, TextView status, Runnable after) {
        try {
            Cipher c = encryptCipher();
            withAuthedCipher(c, "Seal the file list", subtitle, status, authed -> {
                byte[] plain = serializeIndex().getBytes(java.nio.charset.StandardCharsets.UTF_8);
                byte[] ct = authed.doFinal(plain);
                byte[] iv = authed.getIV();
                byte[] file = new byte[iv.length + ct.length];
                System.arraycopy(iv, 0, file, 0, iv.length);
                System.arraycopy(ct, 0, file, iv.length, ct.length);
                writeAll(new File(getFilesDir(), INDEX_FILE), file);
                refreshCapabilities();
                if (after != null) after.run();
            });
        } catch (Exception e) {
            status.setText("Seal failed: " + e.getClass().getSimpleName() + " — " + e.getMessage());
        }
    }

    /** Deletes sealed blobs that no index entry claims (a seal interrupted midway). */
    private void sweepOrphans() {
        File[] blobs = sealedDir().listFiles();
        if (blobs == null) return;
        for (File f : blobs) {
            String stem = f.getName().replace(".bin", "");
            boolean claimed = false;
            for (Entry e : entries) if (String.valueOf(e.id).equals(stem)) { claimed = true; break; }
            if (!claimed) f.delete();
        }
    }

    // ================= flows: unlock / lock =================

    private void unlock() {
        File idx = new File(getFilesDir(), INDEX_FILE);
        try {
            if (!idx.exists()) {
                Cipher c = encryptCipher();
                withAuthedCipher(c, "Create your locker",
                        "Your fingerprint becomes the only key",
                        lockStatus, authed -> {
                            byte[] plain = "[]".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                            byte[] ct = authed.doFinal(plain);
                            byte[] iv = authed.getIV();
                            byte[] file = new byte[iv.length + ct.length];
                            System.arraycopy(iv, 0, file, 0, iv.length);
                            System.arraycopy(ct, 0, file, iv.length, ct.length);
                            writeAll(new File(getFilesDir(), INDEX_FILE), file);
                            entries.clear();
                            refreshCapabilities();
                            showLocker("Locker created — empty. Add your first file.");
                        });
                return;
            }
            byte[] file = readAll(idx);
            if (file.length < 13) { lockStatus.setText("Locker index is damaged (too short)."); return; }
            byte[] iv = new byte[12];
            System.arraycopy(file, 0, iv, 0, 12);
            byte[] ct = new byte[file.length - 12];
            System.arraycopy(file, 12, ct, 0, ct.length);
            Cipher c;
            try {
                c = decryptCipher(iv);
            } catch (KeyPermanentlyInvalidatedException e) {
                lockStatus.setText("The key was invalidated (a new fingerprint was enrolled?). "
                        + "The locker cannot be opened — RESET LOCKER to start over.");
                return;
            }
            withAuthedCipher(c, "Unlock File Locker", "Touch the sensor to open your locker",
                    lockStatus, authed -> {
                        byte[] plain = authed.doFinal(ct);
                        parseIndex(new String(plain, java.nio.charset.StandardCharsets.UTF_8));
                        sweepOrphans();
                        showLocker("Unlocked — " + entries.size() + " "
                                + (entries.size() == 1 ? "file sealed." : "files sealed."));
                    });
        } catch (Exception e) {
            lockStatus.setText("Unlock failed: " + e.getClass().getSimpleName() + " — " + e.getMessage());
        }
    }

    private void showLocker(String msg) {
        unlocked = true;
        lockedView.setVisibility(View.GONE);
        lockerView.setVisibility(View.VISIBLE);
        lockerStatus.setText(msg);
        refreshList();
    }

    private void lock(String msg) {
        unlocked = false;
        entries.clear();
        shown.clear();
        adapter.clear();
        adapter.notifyDataSetChanged();
        if (searchBox != null) searchBox.setText("");
        wipeViewCache();
        viewing = false;
        lockerView.setVisibility(View.GONE);
        lockedView.setVisibility(View.VISIBLE);
        lockStatus.setText(msg);
        refreshCapabilities();
    }

    @Override protected void onUserLeaveHint() {
        super.onUserLeaveHint();
        if (unlocked && !internalNav) lock("Auto-locked — you left the app.");
    }

    @Override protected void onResume() {
        super.onResume();
        if (viewing) {
            viewing = false;
            wipeViewCache();
            if (unlocked) lockerStatus.setText("Back from viewing — the temporary copy was wiped.");
        }
    }

    // ================= list =================

    private static String fmtSize(long s) {
        if (s < 0) return "size unknown";
        if (s < 1024) return s + " B";
        if (s < 1024 * 1024) return String.format(Locale.US, "%.1f KB", s / 1024.0);
        return String.format(Locale.US, "%.1f MB", s / (1024.0 * 1024.0));
    }

    private void refreshList() {
        if (!unlocked) return;
        String q = searchBox.getText().toString().toLowerCase(Locale.US).trim();
        shown.clear();
        adapter.clear();
        SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US);
        for (Entry e : entries) {
            if (!q.isEmpty() && !e.name.toLowerCase(Locale.US).contains(q)) continue;
            shown.add(e);
            adapter.add(e.name + "\n" + fmtSize(e.size) + " • sealed " + df.format(new Date(e.added)));
        }
        adapter.notifyDataSetChanged();
    }

    // ================= flows: add =================

    private void pickFile() {
        internalNav = true;
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, REQ_PICK);
    }

    @Override protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        internalNav = false;
        if (result != RESULT_OK || data == null || data.getData() == null) {
            if (req == REQ_PICK && unlocked) lockerStatus.setText("No file picked — nothing added.");
            pendingRestore = null;
            return;
        }
        Uri uri = data.getData();
        if (req == REQ_PICK) sealPickedFile(uri);
        else if (req == REQ_RESTORE && pendingRestore != null) {
            Entry e = pendingRestore;
            pendingRestore = null;
            restoreTo(e, uri);
        }
    }

    private void sealPickedFile(Uri uri) {
        String name = "file";
        String mime = getContentResolver().getType(uri);
        long size = -1;
        Cursor cur = null;
        try {
            cur = getContentResolver().query(uri, null, null, null, null);
            if (cur != null && cur.moveToFirst()) {
                int ni = cur.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                int si = cur.getColumnIndex(OpenableColumns.SIZE);
                if (ni >= 0) name = cur.getString(ni);
                if (si >= 0 && !cur.isNull(si)) size = cur.getLong(si);
            }
        } catch (Exception ignored) {
        } finally {
            if (cur != null) cur.close();
        }
        if (mime == null) mime = "application/octet-stream";
        final String fName = name, fMime = mime;
        final long fSize = size;
        long id = System.currentTimeMillis();
        while (blobFile(id).exists()) id++;
        final long fId = id;
        try {
            Cipher c = encryptCipher();
            withAuthedCipher(c, "Seal the file",
                    "Encrypting “" + fName + "” into the locker",
                    lockerStatus, authed -> {
                        File blob = blobFile(fId);
                        InputStream in = getContentResolver().openInputStream(uri);
                        FileOutputStream out = new FileOutputStream(blob);
                        try {
                            out.write(authed.getIV());
                            streamThrough(authed, in, out);
                        } finally {
                            if (in != null) in.close();
                            out.close();
                        }
                        Entry e = new Entry(fId, fName, fMime, fSize, System.currentTimeMillis());
                        entries.add(e);
                        sealIndex("Saving “" + fName + "” in the list", lockerStatus, () -> {
                            refreshList();
                            lockerStatus.setText("Sealed: " + fName + " (" + fmtSize(fSize) + ").\n"
                                    + "The original where you picked it is untouched — "
                                    + "delete it there if you want only the sealed copy.");
                        });
                    });
        } catch (Exception e) {
            lockerStatus.setText("Seal failed: " + e.getClass().getSimpleName() + " — " + e.getMessage());
        }
    }

    // ================= flows: entry actions =================

    private void entryDialog(Entry e) {
        String[] actions = {
            "OPEN — view it now (temporary copy, wiped after)",
            "RESTORE — copy it back out to a place you pick",
            "DELETE — destroy the sealed copy (asks your finger)"
        };
        // v1.1 fix: setMessage + setItems together made the action
        // list vanish on the device (dialog showed title/message/Close
        // only). The size/mime line moves into the title; a list-only
        // dialog renders its items reliably.
        new AlertDialog.Builder(this)
            .setTitle(e.name + "\n" + fmtSize(e.size) + " • " + e.mime)
            .setItems(actions, (d, w) -> {
                if (w == 0) openFile(e);
                else if (w == 1) askRestore(e);
                else confirmDelete(e);
            })
            .setNegativeButton("Close", null)
            .show();
    }

    private void openFile(Entry e) {
        File blob = blobFile(e.id);
        if (!blob.exists()) { lockerStatus.setText("Sealed file is missing for: " + e.name); return; }
        try {
            Cipher c = decryptCipher(readIv(blob));
            withAuthedCipher(c, "Open file",
                    "Decrypting “" + e.name + "” for viewing",
                    lockerStatus, authed -> {
                        String safe = e.name.replaceAll("[^A-Za-z0-9._-]", "_");
                        File tmp = new File(viewDir(), e.id + "_" + safe);
                        FileInputStream in = new FileInputStream(blob);
                        FileOutputStream out = new FileOutputStream(tmp);
                        try {
                            in.skip(12);
                            streamThrough(authed, in, out);
                        } finally {
                            in.close();
                            out.close();
                        }
                        Uri uri = Uri.parse("content://com.bainamigo.filelocker.files/view/"
                                + Uri.encode(tmp.getName()));
                        Intent view = new Intent(Intent.ACTION_VIEW);
                        view.setDataAndType(uri, e.mime);
                        view.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        internalNav = true;
                        viewing = true;
                        try {
                            startActivity(Intent.createChooser(view, "Open " + e.name));
                            lockerStatus.setText("Opened “" + e.name + "” — the viewing copy "
                                    + "is wiped when you come back or lock.");
                        } catch (Exception ex) {
                            viewing = false;
                            internalNav = false;
                            tmp.delete();
                            lockerStatus.setText("No app on this phone can open that type. "
                                    + "Use RESTORE to copy it out instead.");
                        }
                    });
        } catch (Exception ex) {
            lockerStatus.setText("Open failed: " + ex.getClass().getSimpleName() + " — " + ex.getMessage());
        }
    }

    private void askRestore(Entry e) {
        pendingRestore = e;
        internalNav = true;
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(e.mime);
        i.putExtra(Intent.EXTRA_TITLE, e.name);
        startActivityForResult(i, REQ_RESTORE);
    }

    private void restoreTo(Entry e, Uri dest) {
        File blob = blobFile(e.id);
        if (!blob.exists()) { lockerStatus.setText("Sealed file is missing for: " + e.name); return; }
        try {
            Cipher c = decryptCipher(readIv(blob));
            withAuthedCipher(c, "Restore a copy",
                    "Decrypting “" + e.name + "” to your chosen place",
                    lockerStatus, authed -> {
                        FileInputStream in = new FileInputStream(blob);
                        OutputStream out = getContentResolver().openOutputStream(dest);
                        try {
                            in.skip(12);
                            streamThrough(authed, in, out);
                        } finally {
                            in.close();
                            if (out != null) out.close();
                        }
                        lockerStatus.setText("Restored a copy of “" + e.name + "”.\n"
                                + "The sealed copy stays in the locker — "
                                + "DELETE removes it, and delete asks your finger.");
                    });
        } catch (Exception ex) {
            lockerStatus.setText("Restore failed: " + ex.getClass().getSimpleName() + " — " + ex.getMessage());
        }
    }

    private void confirmDelete(Entry e) {
        new AlertDialog.Builder(this)
            .setTitle("Delete sealed file?")
            .setMessage("This deletes the sealed copy of “" + e.name + "” from the locker. "
                    + "An original you kept elsewhere is not touched.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Delete", (d, w) ->
                authOnly("Prove it's you before a file is destroyed",
                        "Deleting “" + e.name + "” from the locker",
                        lockerStatus, () -> {
                            blobFile(e.id).delete();
                            entries.remove(e);
                            sealIndex("Sealing the list without the deleted file",
                                    lockerStatus, () -> {
                                        refreshList();
                                        lockerStatus.setText("Deleted: " + e.name);
                                    });
                        }))
            .show();
    }

    // ================= flows: reset =================

    private void confirmReset() {
        TextView status = unlocked ? lockerStatus : lockStatus;
        new AlertDialog.Builder(this)
            .setTitle("Reset locker?")
            .setMessage("This deletes every sealed file, the file list AND the key. "
                    + "Everything inside is lost forever. Originals you kept elsewhere are not touched.")
            .setNegativeButton("Cancel", null)
            // The dialog only asks; the finger decides.
            .setPositiveButton("Delete everything", (d, w) ->
                authOnly("Prove it's you before the locker is wiped",
                        "Reset deletes every sealed file and the key — forever.",
                        status, this::doReset))
            .show();
    }

    private void doReset() {
        try {
            File[] blobs = sealedDir().listFiles();
            if (blobs != null) for (File f : blobs) f.delete();
            new File(getFilesDir(), INDEX_FILE).delete();
            wipeViewCache();
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS);
            if (unlocked) lock("Locker reset.");
            lockStatus.setText("Locker reset — no files, no list, no key.");
            refreshCapabilities();
        } catch (Exception e) {
            lockStatus.setText("Reset failed: " + e.getMessage());
        }
    }
}
