import crypto from 'node:crypto';
import { sha256, deriveKey, streamXor, tagOf, b64ToBytes, bytesToB64 } from './karbo.mjs';

const hex = (b) => Buffer.from(b).toString('hex');
let fail = 0;
const check = (name, got, want) => {
  const ok = got === want;
  if (!ok) fail++;
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : `\n  got  ${got}\n  want ${want}`));
};

// 1. sha256 against OpenSSL for many lengths (covers padding edges 55/56/63/64/119/120)
for (const n of [0, 1, 2, 3, 31, 32, 33, 55, 56, 57, 63, 64, 65, 100, 119, 120, 121, 1000, 4096, 70001]) {
  const data = crypto.randomBytes(n);
  const want = crypto.createHash('sha256').update(data).digest('hex');
  check(`sha256 len=${n}`, hex(sha256(new Uint8Array(data))), want);
}

check('sha256 "abc"', hex(sha256(new TextEncoder().encode('abc'))),
  'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('sha256 ""', hex(sha256(new Uint8Array(0))),
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

// 2. arabic utf-8 round trip through the cipher
const salt = new Uint8Array(crypto.randomBytes(16));
const t0 = Date.now();
const key = deriveKey(new TextEncoder().encode('Bosla@2026'), salt, 60000);
const kdfMs = Date.now() - t0;

const sample = 'بوصلة التعليم — تقرير أمني مبسّط\n'.repeat(4000);
const plain = new TextEncoder().encode(sample);
const cipher = streamXor(key, plain);
const back = new TextDecoder('utf-8').decode(streamXor(key, cipher));
check('round trip utf-8', back === sample ? 'ok' : 'mismatch', 'ok');
check('tag is 16 bytes', String(tagOf(key, cipher).length), '16');

const wrong = deriveKey(new TextEncoder().encode('bosla@2026'), salt, 60000);
const badTag = hex(tagOf(wrong, cipher)) === hex(tagOf(key, cipher));
check('wrong password rejected', badTag ? 'accepted' : 'rejected', 'rejected');

check('b64 round trip', bytesToB64(plain).length > 0 && hex(b64ToBytes(bytesToB64(plain))) === hex(plain) ? 'ok' : 'bad', 'ok');

console.log(`\nkdf 60k rounds: ${kdfMs} ms (node/v8)`);
console.log(`payload: ${plain.length} bytes -> cipher ${cipher.length}`);
console.log(fail === 0 ? '\nALL PASS' : `\n${fail} FAILURE(S)`);
process.exit(fail ? 1 : 0);
