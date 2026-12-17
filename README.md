# DAMXIT key core v2

Paket key + halaman Get Key yang sudah diproses dari `index.html` kamu.

## Isi paket

| File | Keterangan |
|---|---|
| `web/index.html` | Halaman Get Key (sama seperti punyamu) + generator DX24 yang sekarang **ditandatangani checksum**. Tinggal upload ke repo GitHub Pages. |
| `keys.json` | 20.000 key (3 format lama) + metadata v2 (`master`, `dx24`, `formats`, `sha256`). Ini yang di-fetch tool/APK dari `https://xadam341-debug.github.io/DAMXIT-REPOSTY/keys.json`. |
| `keys.txt` | Daftar mentah, 1 key per baris. |
| `shared/keylogic.js` | Logika validasi (Node + browser), tanpa dependency. |
| `android/DamxitKeyManager.java` | Class Android siap tempel (`package com.damxit.key`), tanpa library luar. |
| `verify_key.js` | CLI cek key: `node verify_key.js <KEY>`. |
| `test_keylogic.js` | Unit test (16 test, semua lolos). |

## Tiga jenis key yang diterima

1. **Master** — `DAMXIT-V1-01` → selalu valid, tanpa expiry.
2. **List** — key dari `keys.json` (20.000 key, 3 format: `XXXX-DAMXIT-XXXX`, `DX24-XXXXDAMXIT-XXXX`, `DAMXIT24-XXXX-XXXX`). Valid kalau ada di daftar, tanpa expiry.
3. **DX24** — `DX24-XXXX-XXXX` dari halaman Get Key. Sekarang 4 karakter terakhir adalah checksum SHA-256 dari 4 karakter pertama (pakai secret internal), jadi key karangan seperti `DX24-ABCD-ABCD` **ditolak**. Sesi 24 jam dihitung dari pemakaian pertama (disimpan lokal).

## Yang berubah di `web/index.html`

Cuma fungsi generator key (`generateUniqueKey`) — UI dan alur verifikasi tidak diubah.
Key yang dihasilkan sekarang: `DX24-<4 random>-<4 checksum>`, jadi hanya key dari halaman ini yang lolos validasi.

> Catatan: karena halaman ini murni jalan di browser (tanpa server), secret checksum ada di sisi klien — ini menaikkan hambatan (key asal-asalan ditolak) tapi bukan proteksi mutlak. Kalau nanti mau yang benar-benar kuat, perlu backend kecil atau daftar hash key DX24 di `keys.json`.

## Cara pakai di APK (Android)

```java
DamxitKeyManager km = DamxitKeyManager.get(context);

// opsional: tarik daftar key dari repo (simpan cache otomatis)
km.syncKeyListAsync(new DamxitKeyManager.SyncCallback() {
    @Override public void onDone(boolean ok, int count, String error) { /* ... */ }
});

DamxitKeyManager.Result r = km.validate(userInput);
if (r.valid) {
    // r.type: "master" | "list" | "dx24"
    // r.remainingMs: sisa sesi DX24 (kalau dx24)
}
```

Kalau tidak mau pakai `android/`, `shared/keylogic.js` bisa dipakai untuk versi web / Node / Termux.

## Upload ke repo

Upload `keys.json`, `keys.txt`, dan `web/index.html` ke root repo `DAMXIT-REPOSTY`.
Alamat fetch key: `https://xadam341-debug.github.io/DAMXIT-REPOSTY/keys.json`.
