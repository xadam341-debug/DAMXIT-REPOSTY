package com.damxit.key;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * DAMXIT Key Manager v2 (non-root / Shizuku friendly, no third-party libs).
 *
 * Tiga jenis key:
 *  1. MASTER  : "DAMXIT-V1-01"  -> selalu valid
 *  2. LIST    : key dari keys.json (20.000 key) -> valid kalau ada di daftar
 *  3. DX24    : DX24-XXXX-XXXX dari halaman Get Key -> checksum lokal + sesi 24 jam
 *
 * Pemakaian:
 *   DamxitKeyManager km = DamxitKeyManager.get(context);
 *   km.syncKeyListAsync(new DamxitKeyManager.SyncCallback() { ... });
 *   DamxitKeyManager.Result r = km.validate(inputKey);
 *   if (r.valid) { ... }
 */
public final class DamxitKeyManager {

    public static final String MASTER_KEY = "DAMXIT-V1-01";
    public static final String DEFAULT_KEY_URL =
            "https://xadam341-debug.github.io/DAMXIT-REPOSTY/keys.json";

    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final String SECRET = "DAMXIT-DX24-V1-9f3c";
    private static final long SESSION_MS = 24L * 60L * 60L * 1000L;

    private static final String PREF = "damxit_key_v2";
    private static final String PREF_SESSIONS = "sessions";
    private static final String PREF_KEYS_ETAG = "keys_etag";
    private static final String PREF_KEYS_TS = "keys_ts";
    private static final String CACHE_FILE = "damxit_keys_cache.json";

    private static volatile DamxitKeyManager instance;

    private final Context appContext;
    private final SharedPreferences prefs;
    private final Set<String> keySet = new HashSet<String>();
    private volatile boolean loaded = false;

    private DamxitKeyManager(Context ctx) {
        this.appContext = ctx.getApplicationContext();
        this.prefs = appContext.getSharedPreferences(PREF, Context.MODE_PRIVATE);
        loadCacheSync();
    }

    public static DamxitKeyManager get(Context ctx) {
        if (instance == null) {
            synchronized (DamxitKeyManager.class) {
                if (instance == null) instance = new DamxitKeyManager(ctx);
            }
        }
        return instance;
    }

    /* ------------------------------------------------------------------ */
    /* Result                                                             */
    /* ------------------------------------------------------------------ */

    public static final class Result {
        public final boolean valid;
        public final String type;        // master | list | dx24 | unknown | empty
        public final String message;
        public final long remainingMs;   // -1 kalau tidak ada expiry
        public final long expiresAt;

        Result(boolean valid, String type, String message, long remainingMs, long expiresAt) {
            this.valid = valid;
            this.type = type;
            this.message = message;
            this.remainingMs = remainingMs;
            this.expiresAt = expiresAt;
        }

        @Override
        public String toString() {
            return "Result{valid=" + valid + ", type=" + type + ", message=" + message + "}";
        }
    }

    public interface SyncCallback {
        void onDone(boolean ok, int count, String error);
    }

    /* ------------------------------------------------------------------ */
    /* Public API                                                         */
    /* ------------------------------------------------------------------ */

    public static String normalizeKey(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (Character.isWhitespace(c) || c == '\u200b' || c == '\u200c' || c == '\u200d'
                    || c == '\ufeff' || c == '"' || c == '\'') continue;
            sb.append(c);
        }
        return sb.toString().toUpperCase(Locale.US);
    }

    public static boolean isMaster(String key) {
        return MASTER_KEY.equals(key);
    }

    public static String dx24Signature(String seg1) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest((SECRET + ":" + seg1 + ":DX24").getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(4);
            for (int i = 0; i < 4; i++) {
                int idx = (d[i] & 0xFF) % ALPHABET.length();
                sb.append(ALPHABET.charAt(idx));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** true kalau format DX24-XXXX-XXXX dan checksum 4 karakter terakhir cocok. */
    public static boolean verifyDx24(String key) {
        if (key == null || key.length() != 14) return false;
        if (!key.startsWith("DX24-")) return false;
        if (key.charAt(9) != '-') return false;
        for (int i = 5; i < 9; i++) if (!isAlpha(ch(key.charAt(i)))) return false;
        String seg1 = key.substring(5, 9);
        String seg2 = key.substring(10, 14);
        for (int i = 0; i < 4; i++) if (!isAlpha(seg2.charAt(i))) return false;
        return dx24Signature(seg1).equals(seg2);
    }

    private static boolean isAlpha(char c) {
        return ALPHABET.indexOf(c) >= 0;
    }

    private static char ch(char c) { return c; }

    public static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) sb.append(String.format(Locale.US, "%02x", b & 0xFF));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public synchronized int keyCount() {
        return keySet.size();
    }

    public synchronized boolean hasKeyInList(String key) {
        return keySet.contains(key);
    }

    /** Validasi key. Dipanggil di thread mana pun (IO ringan, cuma SharedPreferences). */
    public synchronized Result validate(String rawInput) {
        String key = normalizeKey(rawInput);
        if (key.isEmpty()) return new Result(false, "empty", "Key kosong.", -1, 0);

        if (isMaster(key)) {
            return new Result(true, "master", "Master key", -1, 0);
        }

        if (key.startsWith("DX24-")) {
            if (!verifyDx24(key)) {
                return new Result(false, "dx24", "Key DX24 tidak valid (checksum salah).", -1, 0);
            }
            String hash = sha256Hex(key);
            long now = System.currentTimeMillis();
            long first = getSessionStart(hash);
            if (first <= 0) {
                first = now;
                setSessionStart(hash, first);
            }
            long left = SESSION_MS - (now - first);
            if (left <= 0) {
                return new Result(false, "dx24", "Key DX24 kedaluwarsa (24 jam).", 0, first + SESSION_MS);
            }
            return new Result(true, "dx24", "DX24 aktif", left, first + SESSION_MS);
        }

        if (!loaded) loadCacheSync();

        if (keySet.contains(key)) {
            return new Result(true, "list", "Key terdaftar", -1, 0);
        }

        boolean looksLikeListKey = key.matches("^[A-HJ-NP-Z2-9]{4}-DAMXIT-[A-HJ-NP-Z2-9]{4}$")
                || key.matches("^DX24-[A-HJ-NP-Z2-9]{4}DAMXIT-[A-HJ-NP-Z2-9]{4}$")
                || key.matches("^DAMXIT24-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$");
        if (looksLikeListKey) {
            return new Result(false, "list", "Key tidak ada di daftar.", -1, 0);
        }
        return new Result(false, "unknown", "Format key tidak dikenali.", -1, 0);
    }

    /** Sisa waktu sesi DX24 dalam ms, -1 kalau bukan DX24. */
    public synchronized long remainingMs(String rawInput) {
        String key = normalizeKey(rawInput);
        if (!key.startsWith("DX24-") || !verifyDx24(key)) return -1;
        long first = getSessionStart(sha256Hex(key));
        if (first <= 0) return SESSION_MS;
        return Math.max(0, SESSION_MS - (System.currentTimeMillis() - first));
    }

    /** Hapus sesi satu key (mis. logout). */
    public synchronized void revokeKey(String rawInput) {
        String key = normalizeKey(rawInput);
        String hash = sha256Hex(key);
        try {
            JSONObject sessions = new JSONObject(prefs.getString(PREF_SESSIONS, "{}"));
            sessions.remove(hash);
            prefs.edit().putString(PREF_SESSIONS, sessions.toString()).apply();
        } catch (Exception ignored) { }
    }

    /* ------------------------------------------------------------------ */
    /* Sync key list                                                      */
    /* ------------------------------------------------------------------ */

    public void syncKeyListAsync(final SyncCallback cb) {
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    int n = syncKeyList();
                    if (cb != null) cb.onDone(true, n, null);
                } catch (Exception e) {
                    if (cb != null) cb.onDone(false, keyCount(), e.getMessage());
                }
            }
        }, "damxit-keysync").start();
    }

    /** Sinkron ambil keys.json. Blocking — panggil di thread background. */
    public synchronized int syncKeyList() throws Exception {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(DEFAULT_KEY_URL + "?t=" + System.currentTimeMillis());
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(15000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("Accept", "application/json");
            String etag = prefs.getString(PREF_KEYS_ETAG, null);
            if (etag != null) conn.setRequestProperty("If-None-Match", etag);

            int code = conn.getResponseCode();
            if (code == 304) {
                return keySet.size(); // tidak berubah
            }
            if (code != 200) throw new Exception("HTTP " + code);

            InputStream in = conn.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int r;
            while ((r = in.read(buf)) != -1) bos.write(buf, 0, r);
            in.close();
            String body = bos.toString("UTF-8");

            List<String> keys = parseKeys(body);
            if (keys.isEmpty()) throw new Exception("keys kosong");

            synchronized (this) {
                keySet.clear();
                for (String k : keys) keySet.add(normalizeKey(k));
                loaded = true;
            }

            saveCache(body);
            prefs.edit()
                    .putString(PREF_KEYS_ETAG, conn.getHeaderField("ETag"))
                    .putLong(PREF_KEYS_TS, System.currentTimeMillis())
                    .apply();

            return keySet.size();
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static List<String> parseKeys(String body) throws Exception {
        JSONObject obj = new JSONObject(body);
        JSONArray arr = obj.optJSONArray("keys");
        List<String> out = new ArrayList<String>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            String k = arr.optString(i, "");
            if (!k.isEmpty()) out.add(k);
        }
        return out;
    }

    private void saveCache(String body) {
        try {
            File f = new File(appContext.getFilesDir(), CACHE_FILE);
            FileOutputStream fos = new FileOutputStream(f);
            fos.write(body.getBytes(StandardCharsets.UTF_8));
            fos.close();
        } catch (Exception ignored) { }
    }

    private void loadCacheSync() {
        if (loaded) return;
        try {
            File f = new File(appContext.getFilesDir(), CACHE_FILE);
            if (!f.exists()) return;
            FileInputStream fis = new FileInputStream(f);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int r;
            while ((r = fis.read(buf)) != -1) bos.write(buf, 0, r);
            fis.close();
            String body = bos.toString("UTF-8");
            List<String> keys = parseKeys(body);
            synchronized (this) {
                keySet.clear();
                for (String k : keys) keySet.add(normalizeKey(k));
                loaded = !keySet.isEmpty();
            }
        } catch (Exception ignored) { }
    }

    /* ------------------------------------------------------------------ */
    /* Sessions                                                           */
    /* ------------------------------------------------------------------ */

    private long getSessionStart(String hash) {
        try {
            JSONObject sessions = new JSONObject(prefs.getString(PREF_SESSIONS, "{}"));
            return sessions.optLong(hash, 0L);
        } catch (Exception e) {
            return 0L;
        }
    }

    private void setSessionStart(String hash, long ts) {
        try {
            JSONObject sessions = new JSONObject(prefs.getString(PREF_SESSIONS, "{}"));
            sessions.put(hash, ts);
            prefs.edit().putString(PREF_SESSIONS, sessions.toString()).apply();
        } catch (Exception ignored) { }
    }
}
