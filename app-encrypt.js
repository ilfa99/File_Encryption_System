// ══════════════════════════════════════════════
//  APP-ENCRYPT.JS — Sender side logic (FIXED)
// ══════════════════════════════════════════════

async function generateKeys() {
  const identity   = document.getElementById('recipient-id').value.trim();
  const passphrase = document.getElementById('passphrase').value.trim();
  if (!identity || !passphrase) { alert('Please fill in Authorization Seed and Passphrase.'); return; }
  try {
    const keyPair       = await CryptoEngine.generateRSAKeyPair();
    const publicKeyStr  = await CryptoEngine.exportPublicKey(keyPair.publicKey);
    const privateKeyStr = await CryptoEngine.exportPrivateKey(keyPair.privateKey);
    const identityHash  = await CryptoEngine.hashIdentity(identity, passphrase);

    document.getElementById('hash-display').textContent    = identityHash;
    document.getElementById('pubkey-display').textContent  = publicKeyStr;
    document.getElementById('privkey-display').textContent = privateKeyStr;
    document.getElementById('key-outputs').style.display   = 'block';

    document.getElementById('privkey-mask').style.display   = 'flex';
    document.getElementById('privkey-display').style.filter = 'blur(6px)';
  } catch (e) { alert('Key generation failed: ' + e.message); }
}

// ── File select handler ──
let selectedFile = null;
function handleFileSelect(input) {
  selectedFile = input.files[0];
  if (selectedFile) {
    const sizeFmt = selectedFile.size > 1024*1024
      ? (selectedFile.size/1024/1024).toFixed(2) + ' MB'
      : (selectedFile.size/1024).toFixed(1) + ' KB';
    document.getElementById('file-name').textContent = `📄 ${selectedFile.name}  (${sizeFmt})`;
  }
}

// ✅ FIX: Safe base64 encoding — pakai loop, tidak pakai spread operator
// Spread (...bytes) crash untuk file > ~100KB karena stack overflow
function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

// ── Store last encrypted package for re-download ──
let _lastEncPackage = null;
let _lastEncFilename = null;

// ── Encrypt uploaded file → auto-download .enc ──
async function encryptContent() {
  const pubKeyStr = document.getElementById('enc-pubkey').value.trim();
  const hashStr   = document.getElementById('enc-hash').value.trim();

  if (!selectedFile) { alert('Please select a file to encrypt.');  return; }
  if (!pubKeyStr)    { alert('Paste recipient Public Key.');        return; }
  if (!hashStr)      { alert('Paste recipient Identity Hash.');     return; }

  try {
    // ✅ FIX: Pakai arrayBufferToBase64 yang aman untuk semua ukuran file
    const arrayBuffer = await selectedFile.arrayBuffer();
    const base64      = arrayBufferToBase64(arrayBuffer);

    // Wrap as JSON payload with file metadata
    const payload = JSON.stringify({
      type: 'file',
      name: selectedFile.name,
      mime: selectedFile.type || 'application/octet-stream',
      data: base64
    });

    // Encrypt
    const encPackage = await CryptoEngine.encryptPackage(payload, pubKeyStr, hashStr);

    // Build filename
    const ts       = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const filename = `cipherx-${ts}.enc`;

    // Store for re-download
    _lastEncPackage  = encPackage;
    _lastEncFilename = filename;

    // Fill result info
    const sizeFmt = encPackage.length > 1024*1024
      ? (encPackage.length/1024/1024).toFixed(2) + ' MB'
      : (encPackage.length/1024).toFixed(1) + ' KB';

    document.getElementById('enc-original-name').textContent = selectedFile.name;
    document.getElementById('enc-filename').textContent      = filename;
    document.getElementById('enc-size').textContent          = sizeFmt;
    document.getElementById('enc-result-area').style.display = 'block';

    // Auto-download immediately
    _downloadFile(encPackage, filename);

  } catch (e) { alert('Encryption failed: ' + e.message); }
}

// ── Manual re-download ──
function downloadEnc() {
  if (!_lastEncPackage) { alert('Encrypt a file first.'); return; }
  _downloadFile(_lastEncPackage, _lastEncFilename);
}

function _downloadFile(content, filename) {
  const blob = new Blob([content], { type: 'text/plain' });
  const a    = document.createElement('a');
  a.href     = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}