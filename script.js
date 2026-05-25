"use strict";

const RC5 = (() => {

  /* ── Constants ── */
  const W = 32;           // word size in bits
  const R = 12;           // number of rounds
  const T = 2 * (R + 1); // sub-key table size = 26

  const P32 = 0xB7E15163 | 0;
  const Q32 = 0x9E3779B9 | 0;


  function add32(a, b) {
    return ((a >>> 0) + (b >>> 0)) >>> 0;
  }


  function sub32(a, b) {
    return ((a >>> 0) - (b >>> 0)) >>> 0;
  }


  function rotl32(x, n) {
    n = ((n % 32) + 32) % 32;
    x = x >>> 0;
    return (((x << n) | (x >>> (32 - n))) >>> 0);
  }

  function rotr32(x, n) {
    n = ((n % 32) + 32) % 32;
    x = x >>> 0;
    return (((x >>> n) | (x << (32 - n))) >>> 0);
  }

  function keyExpand(keyBytes) {
    const b = 16; 


    const K = new Uint8Array(b);
    for (let i = 0; i < Math.min(keyBytes.length, b); i++) K[i] = keyBytes[i];


    const u = W >>> 3; // bytes per word = 4
    const c = Math.ceil(b / u) || 1; // number of words = 4
    const L = new Uint32Array(c);
    for (let i = b - 1; i >= 0; i--) {
      L[i >>> 2] = add32((L[i >>> 2] << 8), K[i]);
    }


    const S = new Uint32Array(T);
    S[0] = P32 >>> 0;
    for (let i = 1; i < T; i++) S[i] = add32(S[i - 1], Q32);


    let A = 0, B = 0, i = 0, j = 0;
    const iters = 3 * Math.max(T, c);
    for (let k = 0; k < iters; k++) {
      S[i] = rotl32(add32(add32(S[i], A), B), 3);
      A = S[i];
      i = (i + 1) % T;

      L[j] = rotl32(add32(add32(L[j], A), B), add32(A, B));
      B = L[j];
      j = (j + 1) % c;
    }

    return S; // returns 26 sub-keys (32-bit each)
  }

  function encryptBlock(block, S) {
    let A = readU32LE(block, 0);
    let B = readU32LE(block, 4);


    A = add32(A, S[0]);
    B = add32(B, S[1]);

    // 12 Rounds
    for (let i = 1; i <= R; i++) {
      A = add32(rotl32(A ^ B, B & 31), S[2 * i]);
      B = add32(rotl32(B ^ A, A & 31), S[2 * i + 1]);
    }

    const out = new Uint8Array(8);
    writeU32LE(out, 0, A);
    writeU32LE(out, 4, B);
    return out;
  }

  function decryptBlock(block, S) {
    let A = readU32LE(block, 0);
    let B = readU32LE(block, 4);

    // 12 Rounds in reverse
    for (let i = R; i >= 1; i--) {
      B = rotr32(sub32(B, S[2 * i + 1]), A & 31) ^ A;
      A = rotr32(sub32(A, S[2 * i]),     B & 31) ^ B;
    }

 
    B = sub32(B, S[1]);
    A = sub32(A, S[0]);

    const out = new Uint8Array(8);
    writeU32LE(out, 0, A);
    writeU32LE(out, 4, B);
    return out;
  }


  function readU32LE(buf, off) {
    return ((buf[off] | (buf[off+1] << 8) | (buf[off+2] << 16) | (buf[off+3] << 24)) >>> 0);
  }
  function writeU32LE(buf, off, v) {
    v = v >>> 0;
    buf[off]   =  v         & 0xff;
    buf[off+1] = (v >>> 8)  & 0xff;
    buf[off+2] = (v >>> 16) & 0xff;
    buf[off+3] = (v >>> 24) & 0xff;
  }

 
  function pad(bytes) {
    const padLen = 8 - (bytes.length % 8);
    const padded = new Uint8Array(bytes.length + padLen);
    padded.set(bytes);
    padded.fill(padLen, bytes.length);
    return padded;
  }

  function unpad(bytes) {
    const padLen = bytes[bytes.length - 1];
    if (padLen < 1 || padLen > 8) throw new Error("Invalid padding");
    for (let i = bytes.length - padLen; i < bytes.length; i++) {
      if (bytes[i] !== padLen) throw new Error("Invalid padding");
    }
    return bytes.slice(0, bytes.length - padLen);
  }

 
  function encrypt(plaintext, keyStr) {
    const keyBytes = strToBytes(keyStr);
    const S        = keyExpand(keyBytes);
    const padded   = pad(strToBytes(plaintext));
    const out      = new Uint8Array(padded.length);
    for (let i = 0; i < padded.length; i += 8) {
      const block = padded.slice(i, i + 8);
      out.set(encryptBlock(block, S), i);
    }
    return out;
  }


  function decrypt(cipherBytes, keyStr) {
    const keyBytes = strToBytes(keyStr);
    const S        = keyExpand(keyBytes);
    if (cipherBytes.length % 8 !== 0) throw new Error("Invalid ciphertext length");
    const out = new Uint8Array(cipherBytes.length);
    for (let i = 0; i < cipherBytes.length; i += 8) {
      const block = cipherBytes.slice(i, i + 8);
      out.set(decryptBlock(block, S), i);
    }
    return unpad(out);
  }


  function strToBytes(str)   { return new TextEncoder().encode(str); }
  function bytesToStr(bytes) { return new TextDecoder().decode(bytes); }

  function bytesToHex(bytes) {
    return Array.from(bytes)
      .map(b => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ');
  }

  function hexToBytes(hex) {
    const clean = hex.replace(/\s+/g, '');
    if (clean.length % 2 !== 0) throw new Error("Invalid hex string");
    const bytes = new Uint8Array(clean.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return bytes;
  }

  function bytesToBin(bytes) {
    return Array.from(bytes)
      .map(b => b.toString(2).padStart(8, '0'))
      .join(' ');
  }

  return { encrypt, decrypt, bytesToHex, hexToBytes, bytesToBin, bytesToStr, strToBytes };
})();





document.getElementById('plaintext').addEventListener('input', function () {
  document.getElementById('charCount').textContent =
    this.value.length + ' karakter';
});


function toggleKey(id, btn) {
  const el = document.getElementById(id);
  if (el.type === 'password') {
    el.type = 'text';
    btn.textContent = btn.dataset.hide || 'Hide';
  } else {
    el.type = 'password';
    btn.textContent = btn.dataset.show || 'Show';
  }
}


function setGlobalStatus(state) {
  const dot = document.getElementById('globalStatus');
  dot.className = 'status-dot ' + (state || '');
}


const STEPS       = ['step0','step1','step2','step3','step4','step5'];
const STEP_STATUS = ['st0','st1','st2','st3','st4','st5'];
const STEP_ACTIVE = ['Mengonversi...','Memperluas kunci...','Operasi XOR...','Merotasi bit...','Menjalankan 12 putaran...','Menghasilkan output...'];
const STEP_DONE   = ['Selesai','Selesai','Selesai','Selesai','Selesai','Lengkap'];

function resetSteps() {
  STEPS.forEach((id, i) => {
    const el = document.getElementById(id);
    el.classList.remove('active', 'done');
    document.getElementById(STEP_STATUS[i]).textContent = 'Idle';
  });
  const bar = document.getElementById('progressBar');
  bar.style.width = '0%';
  bar.classList.remove('complete');
  document.getElementById('processStatus').textContent = 'Menunggu input';
  setGlobalStatus('');
}

function animateSteps(onComplete) {
  resetSteps();
  setGlobalStatus('active');
  let i = 0;
  const total = STEPS.length;
  document.getElementById('processStatus').textContent = 'Mengenkripsi...';

  function tick() {
    if (i > 0) {
      const prev = document.getElementById(STEPS[i - 1]);
      prev.classList.remove('active');
      prev.classList.add('done');
      document.getElementById(STEP_STATUS[i - 1]).textContent = STEP_DONE[i - 1];
    }
    if (i < total) {
      document.getElementById(STEPS[i]).classList.add('active');
      document.getElementById(STEP_STATUS[i]).textContent = STEP_ACTIVE[i];
      document.getElementById('progressBar').style.width = ((i + 1) / total * 100) + '%';
      i++;
      setTimeout(tick, 260);
    } else {
      const bar = document.getElementById('progressBar');
      bar.style.width = '100%';
      bar.classList.add('complete');
      document.getElementById('processStatus').textContent = 'Enkripsi selesai';
      setGlobalStatus('success');
      if (onComplete) onComplete();
    }
  }
  tick();
}

/* ── Toast ── */
function toast(msg, type = 'info', duration = 3200) {
  const root = document.getElementById('toast-root');
  const el   = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<div class="toast-dot"></div><span>${msg}</span>`;
  root.appendChild(el);
  setTimeout(() => {
    el.style.animation = 'toast-out 0.3s ease forwards';
    setTimeout(() => el.remove(), 300);
  }, duration);
}

/* ── ENCRYPT ── */
async function encryptMessage() {
  const plaintext = document.getElementById('plaintext').value.trim();
  const key       = document.getElementById('encKey').value;

  if (!plaintext) { toast('Masukkan pesan terlebih dahulu.', 'error'); return; }
  if (!key)       { toast('Masukkan kunci rahasia.', 'error'); return; }

  const t0 = performance.now();
  await new Promise(r => setTimeout(r, 10)); // let browser paint

  try {
    const ptBytes     = RC5.strToBytes(plaintext);
    const binStr      = RC5.bytesToBin(ptBytes);
    const cipherBytes = RC5.encrypt(plaintext, key);
    const hexStr      = RC5.bytesToHex(cipherBytes);
    const elapsed     = (performance.now() - t0).toFixed(2);

    setOutput('binaryOutput', binStr, false);
    setOutput('cipherOutput', hexStr, false);
    document.getElementById('cipherInput').value = hexStr;
    document.getElementById('encTime').textContent = `Dienkripsi dalam ${elapsed} ms`;
    animateSteps(() => {});

    toast('Pesan berhasil dienkripsi.', 'success');

  } catch (e) {
    toast('Error enkripsi: ' + e.message, 'error');
    setGlobalStatus('error');
  }
}


function decryptMessage() {
  const hexInput  = document.getElementById('cipherInput').value.replace(/\s+/g, '');
  const key       = document.getElementById('decKey').value;
  const warnEl    = document.getElementById('wrongKeyWarn');
  const banner    = document.getElementById('statusBanner');
  const bannerTxt = document.getElementById('statusText');

  warnEl.classList.remove('visible');
  warnEl.classList.add('hidden');

  if (!hexInput) { toast('Tidak ada ciphertext untuk didekripsi.', 'error'); return; }
  if (!key)      { toast('Masukkan kunci dekripsi.', 'error'); return; }

  try {
    const cipherBytes = RC5.hexToBytes(hexInput);
    const plainBytes  = RC5.decrypt(cipherBytes, key);
    const plainStr    = RC5.bytesToStr(plainBytes);
    const binStr      = RC5.bytesToBin(plainBytes);

    setOutput('decryptOutput', escapeHtml(plainStr), true);
    setOutput('binaryViewer',  binStr, false);

    banner.className = 'status-banner success';
    bannerTxt.textContent = 'Transmisi aman terverifikasi — pesan berhasil dipulihkan.';
    setGlobalStatus('success');

    toast('Dekripsi berhasil.', 'success');

  } catch (e) {
    warnEl.classList.remove('hidden');
    warnEl.classList.add('visible');

    banner.className = 'status-banner error';
    bannerTxt.textContent = 'Dekripsi gagal — kunci salah atau data rusak.';
    setGlobalStatus('error');

    document.getElementById('decryptOutput').innerHTML = '<span class="empty-state">Pesan tidak dapat dipulihkan.</span>';
    document.getElementById('binaryViewer').innerHTML  = '<span class="empty-state">—</span>';

    toast('Kunci salah atau ciphertext tidak valid.', 'error');
  }
}

/* ── COPY CIPHER ── */
function copyCipher() {
  const el  = document.getElementById('cipherOutput');
  const txt = el.textContent.trim();
  if (!txt || txt.includes('Menunggu')) { toast('Belum ada yang disalin.', 'error'); return; }
  navigator.clipboard.writeText(txt).then(() => toast('Ciphertext disalin ke clipboard.', 'success'));
}

/* ── CLEAR ALL ── */
function clearAll() {
  ['plaintext','encKey','decKey','cipherInput'].forEach(id => {
    document.getElementById(id).value = '';
  });
  ['binaryOutput','cipherOutput','decryptOutput','binaryViewer'].forEach(id => {
    const el = document.getElementById(id);
    el.innerHTML = '<span class="empty-state">Dihapus.</span>';
    el.parentElement.classList.remove('populated');
  });

  document.getElementById('charCount').textContent   = '0 characters';
  document.getElementById('encTime').textContent     = '';

  const warnEl = document.getElementById('wrongKeyWarn');
  warnEl.classList.add('hidden');
  warnEl.classList.remove('visible');

  const banner = document.getElementById('statusBanner');
  banner.className = 'status-banner idle';
  document.getElementById('statusText').textContent = 'Menunggu transmisi';

  resetSteps();
  toast('Semua kolom telah dihapus.', 'info');
}

/* ── Helpers ── */
function setOutput(id, text, isRecovered) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.parentElement.classList.add('populated');
}

function escapeHtml(str) {
  return str
    .replace(/&/g,'&amp;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;');
}