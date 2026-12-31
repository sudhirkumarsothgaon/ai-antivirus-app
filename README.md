# Kavach AI Antivirus (`कवच AI एंटीवायरस`)

An **offline-first, bilingual (English / हिंदी)** AI Antivirus **Progressive Web App (PWA)** and **Android APK** (`targetSdk 36` / Android 16, `minSdk 24` / Android 7.0+) — zero servers, zero data uploads, and **zero `INTERNET` permission** in the Android app.

## Features Included

1. **File & Malware Scanner**
   - Computes real **SHA-256 hashes** on-device (Web Crypto API with a pure-JS fallback that works offline on `file://`).
   - Calculates **Shannon entropy** (`0.00–8.00`) to spot packed/encrypted or obfuscated scripts.
   - Detects **magic-byte vs extension spoofing** (e.g., PE/ELF/DEX/shell scripts disguised as `.pdf`/`.jpg`/`.txt`) and **double extensions** (`invoice.pdf.js`).
   - Runs **offline heuristic signatures** (EICAR standard test vector, obfuscated PowerShell/JS loaders, reverse shells, Telegram/Discord exfiltration webhooks, cryptominers, ransomware notes, dynamic DEX loading, auto-run macros).
   - Built-in **pure-JS ZIP / APK parser** inspects `AndroidManifest.xml`, `classes*.dex`, nested executables, and embedded URLs.
   - Quick **64-char SHA-256 hash lookup** + one-tap test samples (EICAR, suspicious script, clean file).

2. **Phishing URL & Scam SMS Checker**
   - Multi-signal URL analysis: punycode (`xn--`) / homograph IDN spoofing, Levenshtein brand typosquatting (SBI, HDFC, ICICI, Axis, Paytm, PhonePe, GPay, UIDAI, Income Tax, India Post, IRCTC, Parivahan, Amazon, Flipkart, WhatsApp, Google, Microsoft, Apple, PayPal), raw IP hosts, `@` authority tricks, suspicious TLDs, URL shorteners, HTTP-only checks, and direct `.apk`/`.exe` download links.
   - **SMS / WhatsApp Scam Analyzer** tailored for Indian & global scams (KYC expiry, electricity/`bijli` bill cut, fake e-Challan APK, digital arrest/customs, AnyDesk/TeamViewer, UPI collect/QR scams) with automatic URL & phone number extraction and India's **1930 / cybercrime.gov.in** guidance.

3. **APK & App Permissions Analyzer**
   - **On Android APK:** One-tap **"Scan Installed Apps"** uses scoped `<queries>` (`LAUNCHER` intent, **no `QUERY_ALL_PACKAGES`**) to inspect real installed apps and declared permissions locally, flags risky combinations (Banking Trojan, SMS/OTP Stealer, Dropper, Stalkerware, Predatory Loan patterns), and opens **Android App Settings** to review or uninstall.
   - **On Web PWA & APK:** Upload any `.apk` file to inspect its manifest permissions, or use manual paste / labeled demo sample presets.

4. **Scan History, Quarantine Vault & Report Export**
   - Persists scan history, quarantined threat records, and custom SHA-256 blocklist locally in `localStorage`.
   - Export audit reports as **JSON**, **CSV**, or **Print / Save PDF** (`MediaStore.Downloads` on Android 10+, browser download on Web).

5. **Offline AI Security Advisor (EN / हिंदी)**
   - Context-aware local security assistant that summarizes your actual Shield Score and recent scans, explains flagged threats & dangerous permissions, analyzes pasted suspicious links/SMS messages directly in chat, and walks through recovery steps.

6. **Bilingual UI & Theme Support**
   - Instant **English / हिंदी** (`EN / हिं`) toggle.
   - Refined dark obsidian-pine default theme + light ceramic theme toggle.
   - Responsive desktop sidebar & mobile bottom navigation bar.

---

## Android APK Downloads & Links

- **Short APK Download (v1.0.0, ~418 KB):** `https://github.com/sudhirkumarsothgaon/ai-antivirus-app/raw/main/app.apk`
- **Versioned APK (v1.0.0):** `https://github.com/sudhirkumarsothgaon/ai-antivirus-app/raw/main/Kavach_AI_Antivirus_v1.0.0.apk`
- **GitHub Pages (once enabled in repo Settings → Pages):** `https://sudhirkumarsothgaon.github.io/ai-antivirus-app/`
- **Privacy Policy:** [privacy-policy.html](privacy-policy.html)

### APK Signing & Permissions Info

| Field | Value |
|---|---|
| Package ID | `in.kavach.ai.antivirus` |
| Version | `1.0.0` (`versionCode 1`) |
| SDK Support | `minSdkVersion 24` (Android 7.0) – `targetSdkVersion 36` (Android 16) |
| Network Permission | **None** (`INTERNET` is not requested) |
| Signing Schemes | APK Signature Scheme v2 + v3 (RSA 2048) |
| Certificate SHA-256 | `79:10:F7:2C:55:48:26:2E:9D:C0:FF:AE:3A:95:1B:B9:82:A4:E8:A2:6C:A8:C4:3A:BA:06:B0:DF:7B:82:CB:C2` |

### How to Install on Android

1. Download `Kavach_AI_Antivirus_v1.0.0.apk` (or `app.apk`).
2. Tap the downloaded APK; if prompted, enable **Allow from this source**.
3. Tap **Install** (if Play Protect asks about an unknown developer, tap **More details → Install anyway**).
4. Open **Kavach AI** — runs 100% offline.

---

## Build From Source

Requires Android SDK (`build-tools/35.0.0` and `platforms/android-36`), JDK, and `zip`.

```bash
./build_android.sh
```

The signing keystore is stored outside the repository (`~/.android/kavach-release.keystore` by default) and is excluded by `.gitignore`.

## Honest Security Limitations

- Kavach AI performs **static, signature, heuristic, and permission-based analysis** locally on your device.
- It does **not** perform real-time kernel/background file interception, cloud sandboxing, or automatic deletion of OS-protected files.
- **Quarantine** isolates the threat record and adds its SHA-256 hash to your local blocklist inside the app — always manually delete flagged files from your Files/Downloads folder and uninstall flagged apps via Android Settings.
- Keep **Google Play Protect** enabled alongside Kavach AI for real-time OS protection.
