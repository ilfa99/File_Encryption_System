// ══════════════════════════════════════════════
//  APP-DECRYPT.JS — Receiver side logic (FIXED)
// ══════════════════════════════════════════════

async function decryptPackage(encPkg, privKeyStr, identity, passphrase, callbacks) {
  const { onCheck, onSuccess, onDenied } = callbacks;

  try {
    const pkg = JSON.parse(encPkg);

    // ─ CHECK 1: Identity Hash ─
    const computedHash = await CryptoEngine.hashIdentity(identity, passphrase);
    const hashMatch = computedHash === pkg.identityHash;
    onCheck('chk-identity', hashMatch);
    if (!hashMatch) { onDenied('Identity hash mismatch — you are not the authorized recipient.'); return; }

    // ─ CHECK 2: Package Expiry ─
    const now = Date.now();
    const age = now - pkg.timestamp;
    const MAX_AGE = 24 * 60 * 60 * 1000; // 24 hours
    const notExpired = age < MAX_AGE;
    onCheck('chk-expiry', notExpired);
    if (!notExpired) { onDenied('Package has expired (>24 hours old). Request a new encrypted package.'); return; }

    // ─ CHECK 3: HMAC Integrity ─
    const hmacValid = await CryptoEngine.verifyHMAC(pkg);
    onCheck('chk-hmac', hmacValid);
    if (!hmacValid) { onDenied('HMAC integrity check failed — package has been tampered with.'); return; }

    // ─ CHECK 4: One-Time Token ─
    const tokenValid = await CryptoEngine.verifyOneTimeToken(pkg, identity, passphrase);
    onCheck('chk-token', tokenValid);
    if (!tokenValid) { onDenied('One-time token invalid — possible replay attack detected.'); return; }

    // ─ CHECK 5: Challenge-Response (proves private key ownership) ─
    const privKey = await CryptoEngine.importPrivateKey(privKeyStr);
    const challengeValid = await CryptoEngine.verifyChallengeResponse(pkg, privKey);
    onCheck('chk-challenge', challengeValid);
    if (!challengeValid) { onDenied('Challenge-response failed — private key does not match.'); return; }

    // ─ CHECK 6: RSA + AES Decrypt ─
    onCheck('chk-rsa', true);

    // ✅ FIX: decryptPackage sekarang return { data: ArrayBuffer, fileName: string }
    const { data: plainBuf, fileName } = await CryptoEngine.decryptPackage(pkg, privKey);

    // ✅ FIX: Coba parse sebagai JSON dulu (untuk file yang di-wrap saat encrypt)
    // Kalau bukan JSON, langsung treat sebagai binary file
    let isHandled = false;

    try {
      const textContent = new TextDecoder().decode(plainBuf);
      const parsed = JSON.parse(textContent);

      if (parsed.type === 'file' && parsed.data && parsed.name) {
        // ✅ FIX: data sudah base64, convert langsung ke bytes — TANPA atob manual
        const b64 = parsed.data;
        const binary = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
        const blob = new Blob([binary]);
        triggerDownload(blob, parsed.name);
        onSuccess(parsed.name);
        isHandled = true;
      }
    } catch (_) {
      // Bukan JSON — lanjut ke bawah
    }

    if (!isHandled) {
      // ✅ FIX: Langsung download ArrayBuffer sebagai file binary
      // Pakai fileName dari package, fallback ke 'decrypted-file'
      const blob = new Blob([plainBuf]);
      const downloadName = fileName || 'decrypted-file';
      triggerDownload(blob, downloadName);
      onSuccess(downloadName);
    }

  } catch (e) {
    onCheck('chk-rsa', false);
    onDenied('Decryption error: ' + e.message);
  }
}

// ── Helper: trigger file download ──
function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  // Bersihkan URL setelah delay kecil
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}