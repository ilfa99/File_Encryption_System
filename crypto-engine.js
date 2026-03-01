// ══════════════════════════════════════════════════════════════════
//  CRYPTO ENGINE — Web Crypto API
//  AES-256-GCM · RSA-OAEP · SHA-256 · HMAC · One-Time Token
//  Challenge-Response · Digital Signature
// ══════════════════════════════════════════════════════════════════

const CryptoEngine = (() => {
  const subtle = crypto.subtle;

  // ── Helpers ──
  function buf2hex(buf) {
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  function hex2buf(hex) {
    return new Uint8Array(hex.match(/.{2}/g).map(h => parseInt(h, 16)));
  }

  // ✅ FIX 1: buf2b64 pakai loop biasa, bukan spread — aman untuk file besar
  function buf2b64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  // ✅ FIX 2: b642buf tetap sama, sudah benar
  function b642buf(b64) {
    return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  }

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  // ── SHA-256 Hash ──
  async function sha256(data) {
    const buf = typeof data === 'string' ? enc.encode(data) : data;
    const hash = await subtle.digest('SHA-256', buf);
    return buf2hex(hash);
  }

  // ── Identity hash ──
  async function hashIdentity(identity, passphrase) {
    return sha256(identity + ':' + passphrase + ':CipherX-Identity-v2');
  }

  // ── RSA Key Generation ──
  async function generateRSAKeyPair() {
    return subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true, ['encrypt', 'decrypt']
    );
  }

  // ── Export / Import Keys ──
  async function exportPublicKey(key) {
    const spki = await subtle.exportKey('spki', key);
    return '-----BEGIN PUBLIC KEY-----\n' + buf2b64(spki).match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
  }

  async function exportPrivateKey(key) {
    const pkcs8 = await subtle.exportKey('pkcs8', key);
    return '-----BEGIN PRIVATE KEY-----\n' + buf2b64(pkcs8).match(/.{1,64}/g).join('\n') + '\n-----END PRIVATE KEY-----';
  }

  async function importPublicKey(pem) {
    const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
    const buf = b642buf(b64);
    return subtle.importKey('spki', buf, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  }

  async function importPrivateKey(pem) {
    const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
    const buf = b642buf(b64);
    return subtle.importKey('pkcs8', buf, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
  }

  // ── AES-256-GCM ──
  async function generateAESKey() {
    return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }

  async function aesEncrypt(key, data) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    // ✅ FIX 3: Support both string dan Uint8Array/ArrayBuffer input
    let buf;
    if (typeof data === 'string') {
      buf = enc.encode(data);
    } else if (data instanceof Uint8Array) {
      buf = data;
    } else {
      buf = new Uint8Array(data);
    }
    const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv }, key, buf);
    return { iv: buf2hex(iv), ciphertext: buf2b64(ciphertext) };
  }

  // ✅ FIX 4: aesDecrypt return raw bytes (ArrayBuffer), bukan string
  // Caller yang tentukan mau decode jadi string atau simpan sebagai binary
  async function aesDecrypt(key, iv, ciphertext) {
    const ivBuf = hex2buf(iv);
    const ctBuf = b642buf(ciphertext);
    const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv: ivBuf }, key, ctBuf);
    return plainBuf; // ← return ArrayBuffer, bukan string
  }

  // Helper: decode ArrayBuffer ke string (hanya untuk teks)
  function bufToString(buf) {
    return dec.decode(buf);
  }

  // ── HMAC-SHA256 ──
  async function generateHMACKey(seed) {
    const keyMaterial = await subtle.importKey('raw', enc.encode(seed), 'PBKDF2', false, ['deriveBits', 'deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode('CipherX-HMAC-Salt'), iterations: 100000, hash: 'SHA-256' },
      keyMaterial, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']
    );
  }

  async function computeHMAC(payload, seed) {
    const key = await generateHMACKey(seed);
    const data = enc.encode(JSON.stringify(payload));
    const sig = await subtle.sign('HMAC', key, data);
    return buf2hex(sig);
  }

  // ── One-Time Token ──
  async function computeOneTimeToken(identity, passphrase, timestamp) {
    const window = Math.floor(timestamp / (5 * 60 * 1000));
    return sha256(`${identity}:${passphrase}:${window}:OTT`);
  }

  // ── FULL ENCRYPT PACKAGE ──
  // ✅ FIX 5: plaintext bisa string ATAU ArrayBuffer/Uint8Array (untuk file binary)
  async function encryptPackage(plaintext, publicKeyPem, recipientHash, originalFileName = 'file') {
    const timestamp = Date.now();
    const nonce = buf2hex(crypto.getRandomValues(new Uint8Array(16)));

    const aesKey = await generateAESKey();
    const rawAES = await subtle.exportKey('raw', aesKey);

    // Enkripsi konten file
    const { iv, ciphertext } = await aesEncrypt(aesKey, plaintext);

    // Enkripsi AES key dengan RSA public key
    const pubKey = await importPublicKey(publicKeyPem);
    const encryptedAESKey = buf2b64(await subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, rawAES));

    // Challenge
    const challenge = 'CipherX-Auth-Challenge-v2';
    const challengeEncoded = enc.encode(challenge);
    const { iv: cIv, ciphertext: cCt } = await aesEncrypt(aesKey, challengeEncoded);

    // One-time token
    const oneTimeToken = await computeOneTimeToken(recipientHash, nonce, timestamp);

    const pkg = {
      version: 2,
      timestamp,
      nonce,
      identityHash: recipientHash,
      originalFileName, // ✅ simpan nama file asli buat download nanti
      encryptedAESKey,
      iv,
      ciphertext,
      challenge: { iv: cIv, ciphertext: cCt },
      oneTimeToken,
      hmac: null
    };

    const hmacSeed = recipientHash + nonce;
    const { hmac: _, ...pkgForHmac } = pkg;
    pkg.hmac = await computeHMAC(pkgForHmac, hmacSeed);

    return JSON.stringify(pkg);
  }

  // ── VERIFY HMAC ──
  async function verifyHMAC(pkg) {
    try {
      const { hmac, ...pkgForHmac } = pkg;
      const hmacSeed = pkg.identityHash + pkg.nonce;
      const expected = await computeHMAC(pkgForHmac, hmacSeed);
      return hmac === expected;
    } catch { return false; }
  }

  // ── VERIFY ONE-TIME TOKEN ──
  async function verifyOneTimeToken(pkg, identity, passphrase) {
    try {
      const computedHash = await hashIdentity(identity, passphrase);
      const expectedToken = await computeOneTimeToken(computedHash, pkg.nonce, pkg.timestamp);
      return pkg.oneTimeToken === expectedToken;
    } catch { return false; }
  }

  // ── VERIFY CHALLENGE-RESPONSE ──
  async function verifyChallengeResponse(pkg, privateKey) {
    try {
      const aesRaw = await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, b642buf(pkg.encryptedAESKey));
      const aesKey = await subtle.importKey('raw', aesRaw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const decryptedBuf = await aesDecrypt(aesKey, pkg.challenge.iv, pkg.challenge.ciphertext);
      // ✅ FIX 6: decode buffer ke string untuk perbandingan challenge
      const decryptedStr = new TextDecoder().decode(decryptedBuf);
      return decryptedStr === 'CipherX-Auth-Challenge-v2';
    } catch { return false; }
  }

  // ── FULL DECRYPT — return { data: ArrayBuffer, fileName: string } ──
  async function decryptPackage(pkg, privateKey) {
    // Decrypt AES key
    const aesRaw = await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, b642buf(pkg.encryptedAESKey));
    const aesKey = await subtle.importKey('raw', aesRaw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);

    // Decrypt content → return raw ArrayBuffer biar bisa download semua tipe file
    const plainBuf = await aesDecrypt(aesKey, pkg.iv, pkg.ciphertext);
    return {
      data: plainBuf,
      fileName: pkg.originalFileName || 'decrypted-file'
    };
  }

  return {
    generateRSAKeyPair,
    exportPublicKey, exportPrivateKey,
    importPublicKey, importPrivateKey,
    hashIdentity, sha256,
    encryptPackage, decryptPackage,
    verifyHMAC, verifyOneTimeToken, verifyChallengeResponse,
    bufToString
  };
})();