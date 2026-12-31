/* Kavach AI — Pure-JS Offline Security Scanning Engines */
window.KavachScanners = (function () {
  const DB = window.KavachDB;

  /* ---------------- Pure-JS SHA-256 (works offline on file:// & HTTP) ---------------- */
  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function sha256Pure(bytes) {
    const len = bytes.length;
    const bitLenHi = Math.floor((len * 8) / 0x100000000);
    const bitLenLo = (len * 8) >>> 0;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[len] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let i = 0; i < paddedLen; i += 64) {
      for (let j = 0; j < 16; j++) w[j] = dv.getUint32(i + j * 4, false);
      for (let j = 16; j < 64; j++) {
        const s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        const s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let j = 0; j < 64; j++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K256[j] + w[j]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map((n) => n.toString(16).padStart(8, '0'))
      .join('');
  }

  async function sha256Hex(bytes) {
    try {
      if (window.crypto && window.crypto.subtle && window.isSecureContext) {
        const digest = await window.crypto.subtle.digest('SHA-256', bytes);
        return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
      }
    } catch (_) {
      // Fall back to pure-JS implementation
    }
    return sha256Pure(bytes);
  }

  /* ---------------- Byte & Header Analysis ---------------- */
  function computeEntropy(bytes) {
    const len = Math.min(bytes.length, 2 * 1024 * 1024);
    if (len === 0) return 0;
    const freq = new Uint32Array(256);
    for (let i = 0; i < len; i++) freq[bytes[i]]++;
    let ent = 0;
    for (let i = 0; i < 256; i++) {
      if (freq[i] === 0) continue;
      const p = freq[i] / len;
      ent -= p * Math.log2(p);
    }
    return Math.round(ent * 100) / 100;
  }

  function detectMagicType(bytes) {
    if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return { id: 'pe', label: 'Windows Executable (MZ/PE)', exec: true };
    if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return { id: 'elf', label: 'Linux/Android ELF Binary', exec: true };
    if (bytes.length >= 4 && bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 0x0a) return { id: 'dex', label: 'Android DEX Bytecode', exec: true };
    if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05)) return { id: 'zip', label: 'ZIP / APK / JAR Archive', exec: false };
    if (bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) return { id: 'pdf', label: 'PDF Document', exec: false };
    if (bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return { id: 'png', label: 'PNG Image', exec: false };
    if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return { id: 'jpg', label: 'JPEG Image', exec: false };
    if (bytes.length >= 3 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) return { id: 'gif', label: 'GIF Image', exec: false };
    if (bytes.length >= 4 && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0) return { id: 'ole', label: 'MS Office OLE Document', exec: false };
    if (bytes.length >= 2 && bytes[0] === 0x23 && bytes[1] === 0x21) return { id: 'shebang', label: 'Executable Shell Script (#!)', exec: true };
    if (bytes.length >= 4 && bytes[0] === 0x7b && bytes[1] === 0x5c && bytes[2] === 0x72 && bytes[3] === 0x74) return { id: 'rtf', label: 'RTF Document', exec: false };
    // Check if mostly printable text
    const sample = Math.min(bytes.length, 512);
    let printable = 0;
    for (let i = 0; i < sample; i++) {
      const b = bytes[i];
      if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable++;
    }
    if (sample > 0 && printable / sample > 0.86) return { id: 'text', label: 'Plain Text / Script', exec: false };
    return { id: 'bin', label: 'Binary / Unknown Data', exec: false };
  }

  function extractStrings(bytes, maxOutBytes = 600000) {
    // Extracts ASCII & UTF-16LE printable strings (useful for binary AndroidManifest.xml + scripts!)
    const limit = Math.min(bytes.length, maxOutBytes);
    let ascii = '';
    for (let i = 0; i < limit; i++) {
      const b = bytes[i];
      ascii += (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) ? String.fromCharCode(b) : ' ';
    }
    // Also decode simple UTF-16LE runs (used inside Android binary XML string pool!)
    let u16 = '';
    for (let i = 0; i + 1 < limit; i += 2) {
      const lo = bytes[i];
      const hi = bytes[i + 1];
      if (hi === 0 && lo >= 32 && lo <= 126) u16 += String.fromCharCode(lo);
      else u16 += ' ';
    }
    return ascii + '\n' + u16;
  }

  async function inflateRaw(compressedBytes) {
    if (typeof DecompressionStream === 'undefined') return null;
    try {
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      writer.write(compressedBytes);
      writer.close();
      const reader = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      const MAX_DECOMP = 4 * 1024 * 1024;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_DECOMP) {
          reader.cancel();
          break;
        }
        chunks.push(value);
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.byteLength; }
      return out;
    } catch (_) {
      return null;
    }
  }

  async function inspectZipOrApk(bytes) {
    const info = {
      isZip: false,
      isApk: false,
      entries: [],
      hasManifest: false,
      hasDex: false,
      dexCount: 0,
      nativeLibs: [],
      nestedRisky: [],
      permissions: [],
      extractedUrls: [],
      extractedText: ''
    };
    const len = bytes.length;
    if (len < 22) return info;

    // Locate End of Central Directory (EOCD)
    let eocd = -1;
    const minOff = Math.max(0, len - 65557);
    for (let i = len - 22; i >= minOff; i--) {
      if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) {
        eocd = i;
        break;
      }
    }
    if (eocd === -1) return info;
    info.isZip = true;

    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const totalEntries = Math.min(dv.getUint16(eocd + 10, true), 5000);
    let cdOff = dv.getUint32(eocd + 16, true);
    const dec = new TextDecoder('utf-8', { fatal: false });

    const manifestCandidates = [];
    const dexCandidates = [];

    for (let i = 0; i < totalEntries && cdOff + 46 <= len; i++) {
      if (dv.getUint32(cdOff, true) !== 0x02014b50) break;
      const method = dv.getUint16(cdOff + 10, true);
      const compSize = dv.getUint32(cdOff + 20, true);
      const nameLen = dv.getUint16(cdOff + 28, true);
      const extraLen = dv.getUint16(cdOff + 30, true);
      const commentLen = dv.getUint16(cdOff + 32, true);
      const localOff = dv.getUint32(cdOff + 42, true);
      const nameBytes = bytes.subarray(cdOff + 46, cdOff + 46 + nameLen);
      const name = dec.decode(nameBytes);
      info.entries.push(name);

      const lower = name.toLowerCase();
      if (lower === 'androidmanifest.xml') {
        info.hasManifest = true;
        manifestCandidates.push({ name, method, compSize, localOff });
      } else if (/^classes\d*\.dex$/i.test(name)) {
        info.hasDex = true;
        info.dexCount++;
        if (dexCandidates.length < 2) dexCandidates.push({ name, method, compSize, localOff });
      } else if (lower.startsWith('lib/') && lower.endsWith('.so')) {
        info.nativeLibs.push(name);
      } else if (/\.(apk|dex|exe|dll|bat|sh|ps1|elf)$/i.test(lower) && !lower.startsWith('res/')) {
        info.nestedRisky.push(name);
      }
      cdOff += 46 + nameLen + extraLen + commentLen;
    }

    info.isApk = info.hasManifest && info.hasDex;

    async function readEntry(entry) {
      if (entry.localOff + 30 > len) return null;
      if (dv.getUint32(entry.localOff, true) !== 0x04034b50) return null;
      const lNameLen = dv.getUint16(entry.localOff + 26, true);
      const lExtraLen = dv.getUint16(entry.localOff + 28, true);
      const dataStart = entry.localOff + 30 + lNameLen + lExtraLen;
      const dataEnd = Math.min(len, dataStart + entry.compSize);
      if (dataStart >= dataEnd) return null;
      const raw = bytes.subarray(dataStart, dataEnd);
      if (entry.method === 0) return raw;
      if (entry.method === 8) return await inflateRaw(raw);
      return null;
    }

    const permSet = new Set();
    const urlSet = new Set();
    let collectedText = '';

    for (const m of manifestCandidates) {
      const buf = await readEntry(m);
      if (buf) {
        const txt = extractStrings(buf, 500000);
        collectedText += '\n' + txt;
        const permMatches = txt.match(/android\.permission\.[A-Z0-9_]+/g) || [];
        permMatches.forEach((p) => permSet.add(p));
      }
    }
    for (const d of dexCandidates) {
      const buf = await readEntry(d);
      if (buf) {
        const txt = extractStrings(buf, 700000);
        collectedText += '\n' + txt;
        const urls = txt.match(/https?:\/\/[a-zA-Z0-9.\-_:\/?=&%#]{5,120}/g) || [];
        urls.slice(0, 20).forEach((u) => urlSet.add(u));
      }
    }

    info.permissions = Array.from(permSet).sort();
    info.extractedUrls = Array.from(urlSet).slice(0, 12);
    info.extractedText = collectedText;
    return info;
  }

  function scoreToLevel(score) {
    if (score >= 75) return 'critical';
    if (score >= 52) return 'high';
    if (score >= 28) return 'suspicious';
    if (score >= 10) return 'low';
    return 'safe';
  }

  function formatBytes(n) {
    if (!Number.isFinite(n) || n < 1024) return `${n || 0} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  /* ---------------- File / APK Scanner ---------------- */
  async function scanBytes(fileName, bytes, customBlocklist = []) {
    const hash = await sha256Hex(bytes);
    const entropy = computeEntropy(bytes);
    const magic = detectMagicType(bytes);
    const parts = (fileName || '').split('.');
    const ext = parts.length > 1 ? parts.pop().toLowerCase() : '';
    const hasDoubleExt = parts.length >= 2 && DB.RISKY_EXTENSIONS.has(ext) && DB.SAFE_DOC_EXTENSIONS.has(parts[parts.length - 1].toLowerCase());

    let score = 0;
    const findings = [];
    const add = (severity, weight, enTitle, hiTitle, enDesc, hiDesc) => {
      score += weight;
      findings.push({ severity, weight, enTitle, hiTitle, enDesc, hiDesc });
    };

    // 1. Custom local blocklist check
    if (customBlocklist.some((b) => b.hash === hash)) {
      add('critical', 95, 'Local Blocklist Match', 'लोकल ब्लॉकलिस्ट मिलान',
        'This file SHA-256 hash was previously quarantined and blocked by you.',
        'यह SHA-256 हैश पहले आपके द्वारा क्वारंटाइन और ब्लॉक किया जा चुका है।');
    }

    // 2. Known threat / test hash check
    const known = DB.KNOWN_HASHES[hash];
    if (known) {
      add(known.severity, known.weight, known.name, known.name, known.en, known.hi);
    }

    // 3. Double extension spoofing (e.g., invoice.pdf.apk / photo.jpg.exe)
    if (hasDoubleExt) {
      add('high', 36, 'Double Extension Masquerading', 'नकली डबल एक्सटेंशन',
        `Filename "${fileName}" uses a decoy document/image extension before ".${ext}".`,
        `फ़ाइल नाम "${fileName}" में ".${ext}" से पहले नकली डॉक्यूमेंट/इमेज एक्सटेंशन छिपा है।`);
    }

    // 4. Magic-byte header vs claimed extension mismatch
    if (magic.exec && DB.SAFE_DOC_EXTENSIONS.has(ext)) {
      add('critical', 55, 'Disguised Executable File', 'छुपी हुई एग्जीक्यूटेबल फ़ाइल',
        `Claimed extension is ".${ext}", but the real binary header is "${magic.label}".`,
        `फ़ाइल एक्सटेंशन ".${ext}" दिखता है, लेकिन असली हेडर "${magic.label}" है।`);
    } else if (magic.id === 'pe' && !['exe', 'dll', 'scr', 'sys', 'msi'].includes(ext)) {
      add('high', 30, 'Unexpected Windows Binary', 'अप्रत्याशित Windows बाइनरी',
        `Binary header indicates Windows PE executable despite ".${ext || 'none'}" extension.`,
        `".${ext || 'none'}" एक्सटेंशन के बावजूद यह Windows एग्जीक्यूटेबल (PE) है।`);
    } else if (magic.exec) {
      add('low', 10, 'Executable Binary Format', 'एग्जीक्यूटेबल बाइनरी फ़ाइल',
        `Detected ${magic.label}. Only run or install executables from trusted sources.`,
        `${magic.label} पहचाना गया। केवल विश्वसनीय स्रोतों से ही इंस्टॉल या चलाएं।`);
    }

    // 5. ZIP / APK inspection
    let apkDetails = null;
    let combinedText = extractStrings(bytes, 400000);
    if (magic.id === 'zip' || ext === 'apk' || ext === 'zip' || ext === 'jar') {
      const zipInfo = await inspectZipOrApk(bytes);
      if (zipInfo.isZip) {
        if (zipInfo.extractedText) combinedText += '\n' + zipInfo.extractedText;
        if (zipInfo.nestedRisky.length > 0) {
          add('high', 28, 'Nested Executable Inside Archive', 'आर्काइव के अंदर छुपी एग्जीक्यूटेबल फ़ाइल',
            `Archive contains executable payload(s): ${zipInfo.nestedRisky.slice(0, 4).join(', ')}`,
            `आर्काइव में संदिग्ध एग्जीक्यूटेबल फ़ाइलें मिलीं: ${zipInfo.nestedRisky.slice(0, 4).join(', ')}`);
        }
        if (zipInfo.isApk || ext === 'apk') {
          const permReport = analyzePermissions(fileName, 'apk-file', zipInfo.permissions, { isApkFile: true });
          apkDetails = {
            entriesCount: zipInfo.entries.length,
            hasManifest: zipInfo.hasManifest,
            dexCount: zipInfo.dexCount,
            nativeLibs: zipInfo.nativeLibs,
            permissions: zipInfo.permissions,
            extractedUrls: zipInfo.extractedUrls,
            permReport
          };
          if (permReport.score > 0) {
            const addWeight = Math.min(55, Math.round(permReport.score * 0.75));
            add(permReport.level === 'critical' ? 'critical' : permReport.level === 'high' ? 'high' : 'medium',
              addWeight,
              `APK Permission Audit (${permReport.score}/100)`,
              `APK अनुमति जांच (${permReport.score}/100)`,
              permReport.combos.length > 0
                ? permReport.combos.map((c) => c.enTitle).join('; ')
                : `Detected ${zipInfo.permissions.length} permission(s) inside AndroidManifest.xml.`,
              permReport.combos.length > 0
                ? permReport.combos.map((c) => c.hiTitle).join('; ')
                : `AndroidManifest.xml में ${zipInfo.permissions.length} अनुमतियाँ मिलीं।`);
          }
          // Inspect suspicious extracted URLs inside DEX
          let worstUrl = null;
          for (const u of zipInfo.extractedUrls.slice(0, 6)) {
            if (/^https?:\/\/(schemas\.android\.com|www\.w3\.org|ns\.adobe\.com)/i.test(u)) continue;
            const res = scanUrl(u);
            if (!worstUrl || res.score > worstUrl.score) worstUrl = res;
          }
          if (worstUrl && worstUrl.score >= 30) {
            add('high', 22, 'Suspicious Embedded URL in APK', 'APK में संदिग्ध URL मिला',
              `Embedded URL flagged (${worstUrl.score}/100): ${worstUrl.target}`,
              `APK के अंदर संदिग्ध लिंक मिला (${worstUrl.score}/100): ${worstUrl.target}`);
          }
        }
      }
    }

    // 6. Content heuristic signatures
    for (const sig of DB.CONTENT_SIGNATURES) {
      if (sig.pattern.test(combinedText)) {
        // Avoid duplicating EICAR if hash already hit
        if (sig.id === 'SIG_EICAR' && known) continue;
        add(sig.severity, sig.weight, sig.enTitle, sig.hiTitle, sig.en, sig.hi);
      }
    }

    // 7. High entropy (packed/encrypted payload detection)
    const compressedExpected = ['zip', 'apk', 'jar', 'png', 'jpg', 'jpeg', 'webp', 'mp4', 'mp3', 'pdf', 'gz'].includes(ext) || magic.id === 'zip' || magic.id === 'png' || magic.id === 'jpg';
    if (entropy >= 7.35 && bytes.length > 2048 && !compressedExpected) {
      add('medium', 20, 'Very High Entropy (Packed/Encrypted)', 'बहुत अधिक एंट्रॉपी (एन्क्रिप्टेड/पैक्ड)',
        `Entropy is ${entropy}/8.00 — file content appears encrypted, compressed, or packed to evade scanning.`,
        `एंट्रॉपी ${entropy}/8.00 है — फ़ाइल पैक या एन्क्रिप्ट की गई प्रतीत होती है।`);
    } else if (entropy >= 6.8 && bytes.length > 4096 && ['js', 'html', 'htm', 'ps1', 'bat', 'vbs', 'sh', 'txt'].includes(ext)) {
      add('medium', 16, 'High Script Obfuscation Entropy', 'स्क्रिप्ट में उच्च एंट्रॉपी',
        `Text/script entropy is ${entropy}/8.00, often indicating encoded or obfuscated malware scripts.`,
        `टेक्स्ट/स्क्रिप्ट की एंट्रॉपी ${entropy}/8.00 है, जो छुपे कोड का संकेत हो सकता है।`);
    }

    // 8. Risky file extension hint
    if (DB.RISKY_EXTENSIONS.has(ext) && score < 12) {
      add('info', 8, 'Potentially Executable Extension', 'एग्जीक्यूटेबल फ़ाइल एक्सटेंशन',
        `".${ext}" files can run code or install apps. Verify the sender before opening.`,
        `".${ext}" फ़ाइलें कोड चला सकती हैं या ऐप इंस्टॉल कर सकती हैं। खोलने से पहले स्रोत जांचें।`);
    }

    score = Math.min(100, Math.round(score));
    return {
      id: 'scan_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      type: apkDetails ? 'apk' : 'file',
      target: fileName,
      size: bytes.length,
      sizeLabel: formatBytes(bytes.length),
      hash,
      entropy,
      headerType: magic.label,
      score,
      level: scoreToLevel(score),
      findings,
      apkDetails,
      timestamp: new Date().toISOString()
    };
  }

  async function scanFile(file, customBlocklist = []) {
    const buf = await file.arrayBuffer();
    return await scanBytes(file.name, new Uint8Array(buf), customBlocklist);
  }

  function scanHashOnly(rawHash, customBlocklist = []) {
    const hash = (rawHash || '').trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(hash)) return null;
    let score = 0;
    const findings = [];
    if (customBlocklist.some((b) => b.hash === hash)) {
      score = 95;
      findings.push({
        severity: 'critical', weight: 95,
        enTitle: 'Local Blocklist Match', hiTitle: 'लोकल ब्लॉकलिस्ट मिलान',
        enDesc: 'This SHA-256 hash is blocked in your local Quarantine Vault.',
        hiDesc: 'यह SHA-256 हैश आपकी लोकल ब्लॉकलिस्ट में मौजूद है।'
      });
    }
    const known = DB.KNOWN_HASHES[hash];
    if (known) {
      score = Math.max(score, known.weight);
      findings.push({
        severity: known.severity, weight: known.weight,
        enTitle: known.name, hiTitle: known.name,
        enDesc: known.en, hiDesc: known.hi
      });
    }
    return {
      id: 'hash_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      type: 'hash',
      target: hash.slice(0, 16) + '…' + hash.slice(-8),
      hash,
      score,
      level: scoreToLevel(score),
      findings,
      timestamp: new Date().toISOString()
    };
  }

  /* ---------------- Levenshtein Distance ---------------- */
  function levenshtein(a, b) {
    if (a === b) return 0;
    const m = a.length, n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;
    const dp = Array.from({ length: m + 1 }, (_, i) => i);
    for (let j = 1; j <= n; j++) {
      let prev = dp[0];
      dp[0] = j;
      for (let i = 1; i <= m; i++) {
        const tmp = dp[i];
        dp[i] = Math.min(dp[i] + 1, dp[i - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
        prev = tmp;
      }
    }
    return dp[m];
  }

  /* ---------------- Phishing URL Scanner ---------------- */
  function scanUrl(rawInput) {
    let raw = (rawInput || '').trim();
    if (!raw) return null;
    if (!/^https?:\/\//i.test(raw)) raw = 'http://' + raw;
    let parsed;
    try {
      parsed = new URL(raw);
    } catch (_) {
      return null;
    }

    const host = parsed.hostname.toLowerCase();
    const fullLower = parsed.href.toLowerCase();
    const hasOriginalScheme = /^https?:\/\//i.test(rawInput.trim());

    let score = 0;
    const findings = [];
    const add = (severity, weight, enTitle, hiTitle, enDesc, hiDesc) => {
      score += weight;
      findings.push({ severity, weight, enTitle, hiTitle, enDesc, hiDesc });
    };

    // 1. Insecure HTTP
    if (parsed.protocol === 'http:' && hasOriginalScheme) {
      add('medium', 12, 'Unencrypted HTTP Connection', 'असुरक्षित HTTP कनेक्शन',
        'Uses HTTP instead of HTTPS. Legitimate banks and services always enforce HTTPS.',
        'HTTPS के बजाय असुरक्षित HTTP का उपयोग करता है। असली बैंक हमेशा HTTPS उपयोग करते हैं।');
    }

    // 2. '@' authority trick
    if (parsed.username || rawInput.includes('@')) {
      add('high', 32, 'Embedded "@" URL Trick', 'URL में "@" का धोखा',
        'Browsers ignore text before "@" in a URL, hiding the true destination server.',
        'URL में "@" से पहले का हिस्सा असली वेबसाइट छुपाने के लिए उपयोग किया जाता है।');
    }

    // 3. Raw IP address host
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[')) {
      add('high', 34, 'Direct IP Address Host', 'सीधा IP एड्रेस लिंक',
        'Legitimate banking and government portals rarely send users to a raw IP address.',
        'असली बैंक या सरकारी वेबसाइटें सीधे IP एड्रेस लिंक नहीं भेजतीं।');
    }

    // 4. Punycode / Homograph IDN check
    if (host.includes('xn--') || /[^\x00-\x7F]/.test(rawInput)) {
      add('high', 30, 'Punycode / Homograph Domain Risk', 'प्यूनीकोड / एक जैसे दिखने वाले अक्षर',
        'Contains non-ASCII or punycode ("xn--") characters that can visually impersonate trusted domains.',
        'इसमें गैर-ASCII या प्यूनीकोड ("xn--") अक्षर हैं जो असली वेबसाइट की नकल कर सकते हैं।');
    }

    // 5. URL Shortener
    const hostNoWww = host.replace(/^www\./, '');
    if (DB.URL_SHORTENERS.has(hostNoWww)) {
      add('medium', 20, 'Shortened / Masked URL', 'छुपा हुआ शॉर्ट लिंक',
        'Hides the real destination. Avoid entering passwords, OTPs, or UPI PINs after clicking short links.',
        'असली वेबसाइट छुपी हुई है। शॉर्ट लिंक खोलने पर कभी OTP या UPI PIN न डालें।');
    }

    // 6. Suspicious TLD
    const labels = hostNoWww.split('.').filter(Boolean);
    const tld = labels.length > 1 ? labels[labels.length - 1] : '';
    if (DB.SUSPICIOUS_TLDS.has(tld)) {
      add('medium', 18, `High-Abuse Domain Extension (.${tld})`, `संदिग्ध डोमेन एक्सटेंशन (.${tld})`,
        `The ".${tld}" TLD is frequently abused in phishing campaigns and fake KYC portals.`,
        `".${tld}" डोमेन का उपयोग अक्सर फ़िशिंग और नकली KYC वेबसाइटों में होता है।`);
    }

    // 7. Excessive subdomains or hyphens
    if (labels.length >= 4) {
      add('medium', 14, 'Excessive Subdomains', 'अधिक सबडोमेन',
        `Domain has ${labels.length} levels ("${host}"), often used to hide a malicious root domain.`,
        `डोमेन में ${labels.length} हिस्से हैं जो असली खतरनाक वेबसाइट को छुपा सकते हैं।`);
    }
    const hyphenCount = (host.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      add('medium', 12, 'Heavy Hyphenation in Hostname', 'डोमेन में बहुत अधिक डैश (-)',
        'Phishing sites frequently chain words with hyphens like "sbi-kyc-verify-now.xyz".',
        'फ़िशिंग साइटें अक्सर "sbi-kyc-verify-now" जैसे डैश वाले नाम उपयोग करती हैं।');
    }

    // 8. Brand impersonation & typosquatting
    const sld = labels.length >= 2 ? labels[labels.length - 2] : hostNoWww;
    for (const brand of DB.PROTECTED_BRANDS) {
      const isOfficial = brand.domains.some((d) => hostNoWww === d || hostNoWww.endsWith('.' + d));
      if (isOfficial) {
        add('info', 0, `Official ${brand.name} Domain`, `आधिकारिक ${brand.name} डोमेन`,
          `Domain matches known official domain for ${brand.name}. Still verify HTTPS lock icon in your browser.`,
          `यह ${brand.name} के आधिकारिक डोमेन से मेल खाता है।`);
        break;
      }
      const tokenHit = brand.tokens.some((tok) => tok.length >= 3 && (hostNoWww.includes(tok) || fullLower.includes('/' + tok)));
      const typoHit = brand.tokens.some((tok) => tok.length >= 4 && Math.abs(sld.length - tok.length) <= 1 && levenshtein(sld, tok) === 1);
      if (tokenHit || typoHit) {
        add('critical', 44, `Possible ${brand.name} Impersonation`, `${brand.name} की संभावित नकल`,
          `Mentions or mimics "${brand.name}" on an unofficial domain ("${hostNoWww}"). Official domains: ${brand.domains.join(', ')}.`,
          `अनधिकृत डोमेन ("${hostNoWww}") पर "${brand.name}" का नाम या मिलती-जुलती स्पेलिंग है। असली डोमेन: ${brand.domains.join(', ')}`);
        break;
      }
    }

    // 9. Direct APK / executable download link
    if (/\.(apk|exe|bat|scr|msi|zip)(\?|$|#)/i.test(parsed.pathname + parsed.search)) {
      add('high', 26, 'Direct Executable / APK Download Link', 'सीधा APK / एग्जीक्यूटेबल डाउनलोड लिंक',
        'Links pushing direct .apk or executable downloads via SMS/WhatsApp are a top source of banking trojans.',
        'SMS/WhatsApp से आने वाले सीधे .apk डाउनलोड लिंक बैंकिंग ट्रोजन का बड़ा कारण हैं।');
    }

    // 10. Lure keywords in URL
    for (const kw of DB.LURE_KEYWORDS) {
      if (kw.re.test(fullLower)) {
        add('medium', Math.min(kw.weight, 14), kw.en, kw.hi,
          'URL contains high-pressure phishing/scam terminology.',
          'URL में ठगी या जल्दबाज़ी पैदा करने वाले शब्द मिले।');
      }
    }

    // 11. Suspiciously long URL
    if (raw.length > 110) {
      add('low', 8, 'Unusually Long URL', 'असामान्य रूप से लंबा URL',
        `Length is ${raw.length} characters. Attackers pad URLs to hide the real hostname on mobile screens.`,
        `लंबाई ${raw.length} अक्षर है। मोबाइल स्क्रीन पर असली डोमेन छुपाने के लिए लंबे लिंक बनाए जाते हैं।`);
    }

    score = Math.min(100, Math.round(score));
    return {
      id: 'url_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      type: 'url',
      target: hostNoWww + (parsed.pathname === '/' ? '' : parsed.pathname.slice(0, 48)),
      fullUrl: rawInput.trim(),
      score,
      level: scoreToLevel(score),
      findings,
      timestamp: new Date().toISOString()
    };
  }

  /* ---------------- SMS / WhatsApp Scam Analyzer ---------------- */
  function scanMessage(text) {
    const clean = (text || '').trim();
    if (!clean) return null;

    let score = 0;
    const findings = [];
    const add = (severity, weight, enTitle, hiTitle, enDesc, hiDesc) => {
      score += weight;
      findings.push({ severity, weight, enTitle, hiTitle, enDesc, hiDesc });
    };

    // Extract URLs
    const urlRegex = /(https?:\/\/[^\s"'<>]+|\b(?:[a-z0-9-]+\.)+(?:xyz|top|click|tk|ml|ga|cf|gq|in|com|org|net|info|online|site|app|vip|shop|me|ly|co)\b(?:\/[^\s"'<>]*)?)/gi;
    const rawUrls = Array.from(new Set((clean.match(urlRegex) || []).map((u) => u.replace(/[.,);!?]+$/, '')))).slice(0, 8);
    const urlReports = rawUrls.map((u) => scanUrl(u)).filter(Boolean);

    // Extract phone numbers
    const phones = Array.from(new Set(clean.match(/(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/g) || [])).slice(0, 6);

    for (const kw of DB.LURE_KEYWORDS) {
      if (kw.re.test(clean)) {
        add(kw.weight >= 18 ? 'high' : 'medium', kw.weight, kw.en, kw.hi,
          'Common social-engineering or scam phrasing detected in message text.',
          'संदेश में सामान्य ऑनलाइन ठगी / फ़िशिंग पैटर्न मिला।');
      }
    }

    // Check APK mention
    if (/\.apk\b/i.test(clean)) {
      add('critical', 30, 'APK File Distribution in Message', 'संदेश में APK फ़ाइल का ज़िक्र',
        'Never install .apk files forwarded on WhatsApp or SMS — use only Google Play Store.',
        'WhatsApp या SMS पर आई .apk फ़ाइल कभी इंस्टॉल न करें — केवल Google Play Store का उपयोग करें।');
    }

    // Check anydesk / teamviewer remote control scams
    if (/(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share)/i.test(clean)) {
      add('critical', 36, 'Remote Access App Scam Indicator', 'रिमोट एक्सेस ऐप ठगी संकेत',
        'Scammers ask victims to install AnyDesk/TeamViewer to steal bank OTPs and transfer money.',
        'ठग OTP देखने और पैसे निकालने के लिए AnyDesk/TeamViewer इंस्टॉल करने को कहते हैं।');
    }

    // Fold worst URL risk into message score
    if (urlReports.length > 0) {
      const worst = urlReports.reduce((a, b) => (b.score > a.score ? b : a));
      if (worst.score >= 25) {
        add(worst.score >= 52 ? 'critical' : 'high', Math.round(worst.score * 0.6),
          `Risky Link Embedded (${worst.score}/100)`,
          `संदेश में जोखिम भरा लिंक (${worst.score}/100)`,
          worst.fullUrl, worst.fullUrl);
      }
    }

    score = Math.min(100, Math.round(score));
    return {
      id: 'sms_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      type: 'sms',
      target: clean.length > 64 ? clean.slice(0, 64) + '…' : clean,
      fullText: clean,
      urls: urlReports,
      phones,
      score,
      level: scoreToLevel(score),
      findings,
      timestamp: new Date().toISOString()
    };
  }

  /* ---------------- Android Permissions Analyzer ---------------- */
  function normalizePerm(p) {
    const clean = (p || '').trim().toUpperCase().replace(/[^A-Z0-9._]/g, '');
    if (!clean) return '';
    return clean.includes('.') ? 'android.permission.' + clean.split('.').pop() : 'android.permission.' + clean;
  }

  function analyzePermissions(appName, pkgName, permList, meta = {}) {
    const uniquePerms = Array.from(new Set((permList || []).map(normalizePerm).filter(Boolean)));
    const shortNames = new Set(uniquePerms.map((p) => p.split('.').pop()));

    let score = 0;
    const permDetails = [];
    const findings = [];
    const combos = [];

    for (const p of uniquePerms) {
      const info = DB.ANDROID_PERMISSIONS[p];
      const short = p.split('.').pop();
      if (info) {
        score += info.weight;
        permDetails.push({ perm: p, short, ...info });
        if (info.level === 'high') {
          findings.push({
            severity: info.weight >= 26 ? 'high' : 'medium',
            weight: info.weight,
            enTitle: short,
            hiTitle: short,
            enDesc: info.en,
            hiDesc: info.hi
          });
        }
      } else {
        permDetails.push({ perm: p, short, weight: 0, level: 'low', cat: 'Other', en: 'Standard or custom permission.', hi: 'सामान्य या कस्टम अनुमति।' });
      }
    }

    // Combo checks
    for (const combo of DB.PERMISSION_COMBOS) {
      const hasAll = combo.required.every((r) => shortNames.has(r));
      const hasAny = combo.anyOf.some((a) => shortNames.has(a));
      if (hasAll && hasAny) {
        score += combo.bonus;
        combos.push(combo);
        findings.unshift({
          severity: combo.severity,
          weight: combo.bonus,
          enTitle: combo.enTitle,
          hiTitle: combo.hiTitle,
          enDesc: combo.en,
          hiDesc: combo.hi
        });
      }
    }

    // Cap raw permission sum gently while preserving critical combos
    score = Math.min(100, Math.round(score));
    permDetails.sort((a, b) => b.weight - a.weight);

    return {
      id: 'app_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      type: 'app',
      target: appName || pkgName || 'Unknown App',
      pkgName: pkgName || '',
      versionName: meta.versionName || '',
      isDemo: Boolean(meta.isDemo),
      isApkFile: Boolean(meta.isApkFile),
      permissions: permDetails,
      combos,
      score,
      level: scoreToLevel(score),
      findings,
      timestamp: new Date().toISOString()
    };
  }

  return {
    sha256Pure,
    sha256Hex,
    computeEntropy,
    detectMagicType,
    inspectZipOrApk,
    scanBytes,
    scanFile,
    scanHashOnly,
    scanUrl,
    scanMessage,
    analyzePermissions,
    scoreToLevel,
    formatBytes
  };
})();
