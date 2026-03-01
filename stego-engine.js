// ═══════════════════════════════════════════════════════════
//  STEGO ENGINE — LSB Steganography + Password Protection
//  Hides Private Key inside image pixel data (imperceptible)
//  FIXED: single-pass extraction, no truncation bug
// ═══════════════════════════════════════════════════════════

const StegoEngine = (() => {

  // ── Convert string to binary bits ──
  function strToBits(str) {
    const bytes = new TextEncoder().encode(str);
    let bits = [];
    for (const byte of bytes) {
      for (let i = 7; i >= 0; i--) {
        bits.push((byte >> i) & 1);
      }
    }
    return bits;
  }

  // ── Convert binary bits to string ──
  function bitsToStr(bits) {
    const bytes = [];
    for (let i = 0; i + 7 < bits.length; i += 8) {
      let byte = 0;
      for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
      bytes.push(byte);
    }
    return new TextDecoder().decode(new Uint8Array(bytes));
  }

  // ── Derive scramble key from password ──
  async function deriveScrambleKey(password) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw', enc.encode(password), { name: 'PBKDF2' }, false, ['deriveBits']
    );
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: enc.encode('LumiereStegoSalt2024'), iterations: 100000, hash: 'SHA-256' },
      keyMaterial, 256
    );
    return new Uint8Array(bits);
  }

  // ── XOR encrypt payload ──
  async function encryptPayload(text, password) {
    const key = await deriveScrambleKey(password);
    const bytes = new TextEncoder().encode(text);
    const encrypted = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      encrypted[i] = bytes[i] ^ key[i % key.length];
    }
    return Array.from(encrypted).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  // ── XOR decrypt payload ──
  async function decryptPayload(hexStr, password) {
    const key = await deriveScrambleKey(password);
    const bytes = new Uint8Array(hexStr.match(/.{2}/g).map(h => parseInt(h, 16)));
    const decrypted = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      decrypted[i] = bytes[i] ^ key[i % key.length];
    }
    return new TextDecoder().decode(decrypted);
  }

  // ── Helper: extract ALL LSBs from pixels in one pass ──
  function extractAllBits(pixels) {
    const bits = [];
    for (let i = 0; i < pixels.length; i++) {
      if ((i + 1) % 4 === 0) continue; // skip alpha channel
      bits.push(pixels[i] & 1);
    }
    return bits;
  }

  // ── HIDE: embed data into image using LSB steganography ──
  async function hideInImage(imageFile, secretText, password) {
    return new Promise(async (resolve, reject) => {
      try {
        const encryptedPayload = await encryptPayload(secretText, password);

        const MAGIC = 'LMRSTG';
        const fullPayload = MAGIC + encryptedPayload.length.toString().padStart(8, '0') + encryptedPayload;
        const bits = strToBits(fullPayload);

        const img = new Image();
        img.onload = () => {
          const canvas = document.createElement('canvas');
          canvas.width = img.width;
          canvas.height = img.height;
          const ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0);

          const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const pixels = imageData.data;

          const capacity = Math.floor((pixels.length / 4) * 3);
          if (bits.length > capacity) {
            reject(new Error('Image too small to hide this key. Use a larger image.'));
            return;
          }

          let bitIdx = 0;
          for (let i = 0; i < pixels.length && bitIdx < bits.length; i++) {
            if ((i + 1) % 4 === 0) continue;
            pixels[i] = (pixels[i] & 0xFE) | bits[bitIdx++];
          }

          ctx.putImageData(imageData, 0, 0);
          canvas.toBlob(blob => resolve(blob), 'image/png');
        };
        img.onerror = () => reject(new Error('Failed to load image'));
        img.src = URL.createObjectURL(imageFile);
      } catch (e) {
        reject(e);
      }
    });
  }

  // ── EXTRACT: pull hidden data from image ──
  async function extractFromImage(imageFile, password) {
    return new Promise(async (resolve, reject) => {
      try {
        const img = new Image();
        img.onload = async () => {
          try {
            const canvas = document.createElement('canvas');
            canvas.width = img.width;
            canvas.height = img.height;
            const ctx = canvas.getContext('2d');
            ctx.drawImage(img, 0, 0);

            const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const pixels = imageData.data;

            // ✅ FIX: Extract SEMUA bits dalam satu pass — tidak ada truncation
            const allBits = extractAllBits(pixels);

            // Baca magic header (6 chars = 48 bits)
            const MAGIC = 'LMRSTG';
            const magicBits = MAGIC.length * 8; // 48
            if (allBits.length < magicBits) {
              reject(new Error('Image too small'));
              return;
            }

            const headerText = bitsToStr(allBits.slice(0, magicBits));
            if (headerText !== MAGIC) {
              reject(new Error('NO_STEGO_DATA'));
              return;
            }

            // Baca length field (8 chars = 64 bits setelah magic)
            const lenStart = magicBits;       // 48
            const lenEnd   = lenStart + 64;   // 112
            if (allBits.length < lenEnd) {
              reject(new Error('INVALID_DATA'));
              return;
            }

            const lenStr     = bitsToStr(allBits.slice(lenStart, lenEnd));
            const payloadLen = parseInt(lenStr);

            if (isNaN(payloadLen) || payloadLen <= 0 || payloadLen > 500000) {
              reject(new Error('INVALID_DATA'));
              return;
            }

            // ✅ FIX: Hitung total bits yang dibutuhkan dan pastikan cukup tersedia
            const totalBitsNeeded = lenEnd + payloadLen * 8;
            if (allBits.length < totalBitsNeeded) {
              reject(new Error('Image data incomplete — stego data may be corrupted.'));
              return;
            }

            // ✅ FIX: Slice langsung dari allBits yang sudah lengkap — tidak ada loop kedua
            const encryptedHex = bitsToStr(allBits.slice(lenEnd, totalBitsNeeded));

            // Decrypt dengan password
            const decrypted = await decryptPayload(encryptedHex, password);
            resolve(decrypted);

          } catch (e) {
            reject(new Error('WRONG_PASSWORD'));
          }
        };
        img.onerror = () => reject(new Error('Failed to load image'));
        img.src = URL.createObjectURL(imageFile);
      } catch (e) {
        reject(e);
      }
    });
  }

  return { hideInImage, extractFromImage };
})();