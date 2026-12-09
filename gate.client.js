(function () {
  'use strict';
/*__KARBO__*/

  var metaEl = document.getElementById('gate-meta');
  var payloadEl = document.getElementById('gate-payload');
  if (!metaEl || !payloadEl) return;

  var meta = JSON.parse(metaEl.textContent);
  var payloadB64 = payloadEl.textContent.replace(/\s+/g, '');

  var gate = document.getElementById('gate');
  var card = document.getElementById('gate-card');
  var form = document.getElementById('gate-form');
  var input = document.getElementById('gate-pass');
  var btn = document.getElementById('gate-btn');
  var label = document.getElementById('gate-btn-label');
  var msgEl = document.getElementById('gate-msg');
  var eye = document.getElementById('gate-eye');

  var busy = false;
  var lockedUntil = 0;
  var ticker = null;
  var fails = 0;
  var caps = false;
  var errText = '';

  function paint() {
    var text = '';
    var cls = 'gate-msg';
    var left = Math.ceil((lockedUntil - Date.now()) / 1000);
    if (left > 0) {
      text = 'محاولات كثيرة — أعد المحاولة بعد ' + left + ' ثانية.';
      cls += ' warn';
    } else if (errText) {
      text = errText;
      cls += ' err';
    } else if (caps) {
      text = 'Caps Lock مفعّل.';
      cls += ' warn';
    }
    msgEl.textContent = text;
    msgEl.className = cls;
  }

  function setErr(text) {
    errText = text || '';
    paint();
  }

  function setBusy(on) {
    busy = on;
    btn.disabled = on;
    btn.className = on ? 'gate-btn busy' : 'gate-btn';
    label.textContent = on ? 'جارٍ التحقق…' : 'دخول';
    paint();
  }

  function shake() {
    card.classList.remove('shake');
    void card.offsetWidth;
    card.classList.add('shake');
  }

  function decrypt(pw) {
    var key = deriveKey(new TextEncoder().encode(pw), b64ToBytes(meta.salt), meta.rounds);
    var ct = b64ToBytes(payloadB64);
    var want = b64ToBytes(meta.tag);
    var got = tagOf(key, ct);
    var diff = 0;
    for (var i = 0; i < want.length; i++) diff |= got[i] ^ want[i];
    if (diff !== 0) return null;
    return new TextDecoder('utf-8').decode(streamXor(key, ct));
  }

  function fit() {
    var doc = document.getElementById('doc');
    if (!doc) return;
    doc.style.zoom = window.innerWidth < 820
      ? String(Math.min(1, (window.innerWidth - 16) / 794))
      : '';
  }

  function reveal(html) {
    var doc = document.getElementById('doc');
    doc.innerHTML = html;
    doc.hidden = false;
    fit();
    window.scrollTo(0, 0);

    document.documentElement.classList.remove('locked');
    document.body.classList.remove('locked');
    gate.classList.add('out');

    window.setTimeout(function () {
      if (gate.parentNode) gate.parentNode.removeChild(gate);
      if (payloadEl.parentNode) payloadEl.parentNode.removeChild(payloadEl);
      if (metaEl.parentNode) metaEl.parentNode.removeChild(metaEl);
    }, 480);

    if (ticker) { window.clearInterval(ticker); ticker = null; }
  }

  function lockFor(seconds) {
    lockedUntil = Date.now() + seconds * 1000;
    btn.disabled = true;
    if (ticker) window.clearInterval(ticker);
    ticker = window.setInterval(function () {
      if (Date.now() >= lockedUntil) {
        window.clearInterval(ticker);
        ticker = null;
        btn.disabled = false;
        setErr('');
        input.focus();
      } else {
        paint();
      }
    }, 250);
    paint();
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    if (busy || Date.now() < lockedUntil) return;

    var pw = input.value;
    if (!pw) {
      setErr('أدخل كلمة المرور أولًا.');
      input.focus();
      return;
    }

    setErr('');
    setBusy(true);

    /* give the button a frame to show the busy state, then derive + verify */
    window.setTimeout(function () {
      var html = null;
      try {
        html = decrypt(pw);
      } catch (err) {
        html = null;
      }

      if (html !== null) {
        reveal(html);
        return;
      }

      setBusy(false);
      fails += 1;
      setErr('كلمة المرور غير صحيحة.');
      shake();
      input.select();

      if (fails >= 5) {
        fails = 0;
        lockFor(20);
      }
    }, 320);
  });

  input.addEventListener('input', function () {
    if (lockedUntil > Date.now()) return;
    if (errText) setErr('');
  });

  function capsCheck(e) {
    if (typeof e.getModifierState !== 'function') return;
    caps = Boolean(e.getModifierState('CapsLock'));
    if (!errText && Date.now() >= lockedUntil) paint();
  }
  input.addEventListener('keydown', capsCheck);
  input.addEventListener('keyup', capsCheck);

  eye.addEventListener('click', function () {
    var showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    eye.textContent = showing ? 'إظهار' : 'إخفاء';
    eye.setAttribute('aria-label', showing ? 'إظهار كلمة المرور' : 'إخفاء كلمة المرور');
    input.focus();
  });

  window.addEventListener('resize', fit);

  paint();
  var coarse = window.matchMedia && window.matchMedia('(pointer: coarse)').matches;
  if (!coarse) {
    window.setTimeout(function () { input.focus(); }, 420);
  }
})();
