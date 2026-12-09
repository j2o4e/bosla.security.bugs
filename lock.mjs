/*
  lock.mjs — takes lock-build/source.html (the plain report), encrypts its
  <body> with the password, and writes the locked page over the project's
  bosla-security-report-ar.html.

  usage:  node lock-build/lock.mjs [password]
          (default password: Bosla@2026)
*/
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { deriveKey, streamXor, tagOf, bytesToB64, b64ToBytes } from './karbo.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const target = path.join(here, '..', 'bosla-security-report-ar.html');
const password = process.argv[2] || 'Bosla@2026';
const rounds = 50000;

const src = fs.readFileSync(path.join(here, 'source.html'), 'utf8');
const headInner = src.match(/<head[^>]*>([\s\S]*?)<\/head>/i)[1];
const bodyInner = src.match(/<body[^>]*>([\s\S]*?)<\/body>/i)[1];

const gateCss = fs.readFileSync(path.join(here, 'gate.css'), 'utf8');
const gateClient = fs.readFileSync(path.join(here, 'gate.client.js'), 'utf8');
const karbo = fs.readFileSync(path.join(here, 'karbo.mjs'), 'utf8')
  .replace(/^export /gm, '')
  .replace(/\n{3,}/g, '\n\n');

const wrap = (s) => s.replace(/^/gm, '    ');

const gateHtml = `<!-- access gate -->
<div class="gate" id="gate" role="dialog" aria-modal="true" aria-labelledby="gate-title">
  <main class="gate-card" id="gate-card">
    <div class="gate-brand">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        <path d="M9 12l2 2 4-4"/>
      </svg>
      <b>بوصلة التعليم</b>
    </div>

    <p class="gate-over">CONFIDENTIAL · INTERNAL USE ONLY</p>
    <h1 id="gate-title">مستند محمي</h1>
    <p class="gate-sub">هذا التقرير موجَّه لجهة محددة. أدخل كلمة المرور لعرض محتواه.</p>

    <form class="gate-form" id="gate-form" autocomplete="off" novalidate>
      <label for="gate-pass">كلمة المرور</label>
      <div class="gate-field">
        <input id="gate-pass" name="gate-pass" type="password" dir="rtl" autocomplete="current-password" spellcheck="false" aria-describedby="gate-msg">
        <button class="gate-eye" type="button" id="gate-eye" aria-label="إظهار كلمة المرور">إظهار</button>
      </div>
      <p class="gate-msg" id="gate-msg" role="status" aria-live="polite"></p>
      <button class="gate-btn" type="submit" id="gate-btn">
        <span class="gate-spin" aria-hidden="true"></span>
        <span id="gate-btn-label">دخول</span>
      </button>
      <noscript><p class="gate-noscript">هذا الملف يحتاج JavaScript ليُفتح.</p></noscript>
    </form>

    <div class="gate-foot">
      <span>بوصلة التعليم <span style="color:#3c5061">·</span> تقرير أمني</span>
      <span>الإصدار <span class="ltr">1.0</span></span>
    </div>
  </main>
  <div class="gate-mark">BOSLA EDUCATION</div>
</div>
`;

const salt = new Uint8Array(crypto.randomBytes(16));
const key = deriveKey(new TextEncoder().encode(password), salt, rounds);
const plain = new TextEncoder().encode(bodyInner);
const cipher = streamXor(key, plain);
const tag = tagOf(key, cipher);

const b64 = bytesToB64(cipher).replace(/(.{120})/g, '$1\n');
const meta = JSON.stringify({
  v: 1,
  rounds,
  salt: bytesToB64(salt),
  tag: bytesToB64(tag),
});

const page = `<!DOCTYPE html>
<html lang="ar" dir="rtl" class="locked">
<head>
${headInner.trim()}
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive">
<meta name="theme-color" content="#070c12">
<style>
${wrap(gateCss.trim())}
</style>
</head>
<body class="locked">

${gateHtml}
<div id="doc" hidden></div>

<script id="gate-meta" type="application/json">${meta}</script>
<script id="gate-payload" type="text/plain">
${b64}
</script>
<script>
${gateClient.replace('/*__KARBO__*/', () => wrap(karbo.trim())).trim()}
</script>

</body>
</html>
`;

fs.writeFileSync(target, page, 'utf8');

/* ---- verify the artifact we just wrote, end to end ---- */
const written = fs.readFileSync(target, 'utf8');
const wMeta = JSON.parse(written.match(/<script id="gate-meta"[^>]*>([\s\S]*?)<\/script>/)[1]);
const wPayload = written.match(/<script id="gate-payload"[^>]*>([\s\S]*?)<\/script>/)[1].replace(/\s+/g, '');
const wKey = deriveKey(new TextEncoder().encode(password), b64ToBytes(wMeta.salt), wMeta.rounds);
const wCipher = b64ToBytes(wPayload);
const wTag = tagOf(wKey, wCipher);
const wWant = b64ToBytes(wMeta.tag);
let diff = 0;
for (let i = 0; i < wWant.length; i++) diff |= wTag[i] ^ wWant[i];
const plainBack = new TextDecoder('utf-8').decode(streamXor(wKey, wCipher));

const okTag = diff === 0;
const okBody = plainBack === bodyInner;
const wrongKey = deriveKey(new TextEncoder().encode(password + 'x'), b64ToBytes(wMeta.salt), wMeta.rounds);
const wrongTag = tagOf(wrongKey, wCipher);
let wdiff = 0;
for (let i = 0; i < wWant.length; i++) wdiff |= wrongTag[i] ^ wWant[i];
const okReject = wdiff !== 0;

const kb = (n) => (n / 1024).toFixed(1) + ' KB';
console.log('password      : ' + password);
console.log('rounds        : ' + rounds);
console.log('plain body    : ' + kb(plain.length) + ' -> cipher ' + kb(cipher.length));
console.log('file written  : ' + target + '  (' + kb(Buffer.byteLength(written, 'utf8')) + ')');
console.log('tag verifies  : ' + (okTag ? 'yes' : 'NO'));
console.log('body decrypts : ' + (okBody ? 'yes, byte-identical' : 'NO'));
console.log('wrong pw      : ' + (okReject ? 'rejected' : 'ACCEPTED (bad)'));

if (!okTag || !okBody || !okReject) process.exit(1);
