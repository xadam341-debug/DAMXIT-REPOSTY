#!/usr/bin/env node
/*
 * CLI untuk cek key DAMXIT.
 *   node verify_key.js DAMXIT-V1-01
 *   node verify_key.js DX24-ABCD-7ZV5
 *   node verify_key.js 228B-DAMXIT-NE68
 */
const fs = require('fs');
const path = require('path');
const L = require('./shared/keylogic.js');

const input = process.argv.slice(2).join(' ').trim();
if (!input) {
  console.log('Usage: node verify_key.js <key>');
  process.exit(1);
}

let keys = [];
const keysPath = path.join(__dirname, 'keys.json');
if (fs.existsSync(keysPath)) {
  keys = JSON.parse(fs.readFileSync(keysPath, 'utf8')).keys || [];
}

const v = L.createValidator({ keys });
const r = v.validate(input);

console.log(JSON.stringify({
  key: L.normalizeKey(input),
  valid: r.valid,
  type: r.type,
  message: r.message || null,
  remainingHours: r.remainingMs ? +(r.remainingMs / 3600000).toFixed(2) : null
}, null, 2));
process.exit(r.valid ? 0 : 2);
