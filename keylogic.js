/*
 * DAMXIT Key Logic v2 (shared, no dependencies)
 * Works in browser (window.DamxitKeyLogic) and Node (module.exports).
 *
 * Tiga jenis key:
 *  1. MASTER        : "DAMXIT-V1-01" -> selalu valid, tanpa expiry
 *  2. LIST (20k)    : key dari keys.json / keys.txt (3 format lama)
 *  3. DX24          : DX24-XXXX-XXXX dari halaman Get Key, ditandatangani
 *                     checksum lokal (4 karakter terakhir) + sesi 24 jam
 *                     yang dihitung dari pemakaian pertama.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.DamxitKeyLogic = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var MASTER_KEY = 'DAMXIT-V1-01';
  var ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 chars, tanpa I O 0 1
  var SECRET = 'DAMXIT-DX24-V1-9f3c';
  var DX24_RE = /^DX24-([A-HJ-NP-Z2-9]{4})-([A-HJ-NP-Z2-9]{4})$/;
  var LIST_FORMATS = [
    /^[A-HJ-NP-Z2-9]{4}-DAMXIT-[A-HJ-NP-Z2-9]{4}$/,
    /^DX24-[A-HJ-NP-Z2-9]{4}DAMXIT-[A-HJ-NP-Z2-9]{4}$/,
    /^DAMXIT24-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/
  ];
  var SESSION_MS = 24 * 60 * 60 * 1000;

  /* ---------- SHA-256 (sinkron, kecil, hasil sama dengan Java MessageDigest) ---------- */
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function utf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') return Array.prototype.slice.call(new TextEncoder().encode(str));
    var out = [], i, c;
    for (i = 0; i < str.length; i++) {
      c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return out;
  }

  function sha256Bytes(str) {
    var bytes = utf8Bytes(str);
    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    // 64-bit big-endian length (aman untuk string pendek)
    var hi = Math.floor(bitLen / 0x100000000), lo = bitLen >>> 0;
    bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
    bytes.push((lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);

    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var w = new Array(64), i, j, a, b, c, d, e, f, g, hh, t1, t2, s0, s1, ch, maj;

    for (i = 0; i < bytes.length; i += 64) {
      for (j = 0; j < 16; j++) {
        w[j] = ((bytes[i + j * 4] << 24) | (bytes[i + j * 4 + 1] << 16) |
                (bytes[i + j * 4 + 2] << 8) | bytes[i + j * 4 + 3]) >>> 0;
      }
      for (j = 16; j < 64; j++) {
        s0 = (rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3)) >>> 0;
        s1 = (rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10)) >>> 0;
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
      for (j = 0; j < 64; j++) {
        s1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
        ch = ((e & f) ^ ((~e) & g)) >>> 0;
        t1 = (hh + s1 + ch + K[j] + w[j]) >>> 0;
        s0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
        maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        t2 = (s0 + maj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
    }
    var out = [];
    for (i = 0; i < 8; i++) out.push((h[i] >>> 24) & 255, (h[i] >>> 16) & 255, (h[i] >>> 8) & 255, h[i] & 255);
    return out;
  }

  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }

  function sha256Hex(str) {
    var b = sha256Bytes(str), out = '';
    for (var i = 0; i < b.length; i++) out += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return out;
  }

  /* ---------- DX24 signature ---------- */
  function dx24Signature(seg1) {
    var d = sha256Bytes(SECRET + ':' + seg1 + ':DX24');
    var s = '';
    for (var i = 0; i < 4; i++) s += ALPHABET.charAt(d[i] % ALPHABET.length);
    return s;
  }

  function randomSeg(len) {
    var out = '';
    var arr = (typeof crypto !== 'undefined' && crypto.getRandomValues)
      ? (function () { var a = new Uint8Array(len); crypto.getRandomValues(a); return a; })()
      : null;
    for (var i = 0; i < len; i++) {
      var r = arr ? arr[i] : Math.floor(Math.random() * 256);
      out += ALPHABET.charAt(r % ALPHABET.length);
    }
    return out;
  }

  function generateDx24() {
    var seg1 = randomSeg(4);
    return 'DX24-' + seg1 + '-' + dx24Signature(seg1);
  }

  function verifyDx24(key) {
    var m = DX24_RE.exec(key);
    if (!m) return false;
    return dx24Signature(m[1]) === m[2];
  }

  function normalizeKey(input) {
    if (!input) return '';
    // buang spasi / zero-width / strip quotes, uppercase
    return String(input).replace(/[\s\u200b-\u200f\u2060\ufeff"']/g, '').toUpperCase();
  }

  function isMaster(key) { return key === MASTER_KEY; }

  function matchesRawFormat(key) {
    for (var i = 0; i < LIST_FORMATS.length; i++) if (LIST_FORMATS[i].test(key)) return true;
    return false;
  }

  /* ---------- Validator ---------- */
  function createValidator(opts) {
    opts = opts || {};
    var keySet = new Set();
    if (opts.keys) opts.keys.forEach(function (k) { keySet.add(normalizeKey(k)); });
    var sessions = opts.sessions || {}; // { sha256(key): firstUsedMs }
    var now = opts.now || function () { return Date.now(); };

    function addKeys(list) { list.forEach(function (k) { keySet.add(normalizeKey(k)); }); }

    function validate(raw) {
      var key = normalizeKey(raw);
      if (!key) return { valid: false, type: 'empty', message: 'Key kosong.' };

      if (isMaster(key)) {
        return { valid: true, type: 'master', expiresAt: null, remainingMs: null };
      }

      if (key.indexOf('DX24-') === 0) {
        if (!verifyDx24(key)) {
          return { valid: false, type: 'dx24', message: 'Key DX24 tidak valid (checksum salah).' };
        }
        var h = sha256Hex(key);
        var first = sessions[h];
        if (!first) {
          sessions[h] = now();
          first = sessions[h];
        }
        var left = SESSION_MS - (now() - first);
        if (left <= 0) {
          return { valid: false, type: 'dx24', message: 'Key DX24 kedaluwarsa (24 jam).', expiresAt: first + SESSION_MS, remainingMs: 0 };
        }
        return { valid: true, type: 'dx24', expiresAt: first + SESSION_MS, remainingMs: left, sessionHash: h };
      }

      if (keySet.has(key)) {
        return { valid: true, type: 'list', expiresAt: null, remainingMs: null };
      }

      if (matchesRawFormat(key)) {
        return { valid: false, type: 'list', message: 'Key tidak ada di daftar.' };
      }
      return { valid: false, type: 'unknown', message: 'Format key tidak dikenali.' };
    }

    return {
      validate: validate,
      addKeys: addKeys,
      keyCount: function () { return keySet.size; },
      sessions: sessions
    };
  }

  return {
    MASTER_KEY: MASTER_KEY,
    ALPHABET: ALPHABET,
    SECRET: SECRET,
    SESSION_MS: SESSION_MS,
    DX24_RE: DX24_RE,
    LIST_FORMATS: LIST_FORMATS,
    sha256Hex: sha256Hex,
    dx24Signature: dx24Signature,
    generateDx24: generateDx24,
    verifyDx24: verifyDx24,
    normalizeKey: normalizeKey,
    isMaster: isMaster,
    matchesRawFormat: matchesRawFormat,
    createValidator: createValidator
  };
});
