/* Kavach AI — Offline Threat Intelligence & Heuristic Signature Database (v2026.12) */
window.KavachDB = (function () {
  const DB_VERSION = '2026.12';

  // Official EICAR harmless antivirus test string (assembled safely so external scanners don't falsely flag source code)
  const EICAR_BYTES = [
    'X5O!P%@AP[4\\PZX54(P^)7CC)7}$',
    'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
  ].join('');

  // Standard known test / synthetic indicator hashes (SHA-256)
  const KNOWN_HASHES = {
    '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f': {
      name: 'EICAR-Standard-Test-Signature',
      severity: 'critical',
      weight: 95,
      en: 'Matches the official EICAR antivirus test file SHA-256 hash. Harmless test file confirming scanner detection works.',
      hi: 'यह आधिकारिक EICAR एंटीवायरस टेस्ट फ़ाइल है। यह नुकसानदेह नहीं है और पुष्टि करती है कि स्कैनर काम कर रहा है।'
    },
    '131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267': {
      name: 'EICAR-Test-Variant-CRLF',
      severity: 'critical',
      weight: 95,
      en: 'Matches the EICAR test file (CRLF variant) SHA-256 hash.',
      hi: 'यह EICAR टेस्ट फ़ाइल (CRLF वेरिएंट) के SHA-256 हैश से मेल खाती है।'
    }
  };

  // Heuristic content signatures (checked against extracted ASCII/UTF-8 text)
  const CONTENT_SIGNATURES = [
    {
      id: 'SIG_EICAR',
      pattern: /X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE/i,
      severity: 'critical',
      weight: 95,
      enTitle: 'EICAR Test Signature',
      hiTitle: 'EICAR टेस्ट सिग्नेचर',
      en: 'Harmless industry-standard test signature used to verify antivirus detection.',
      hi: 'एंटीवायरस पहचान की जांच के लिए उपयोग किया जाने वाला मानक टेस्ट सिग्नेचर।'
    },
    {
      id: 'SIG_PS_ENCODED',
      pattern: /powershell(\.exe)?\s+[^\n]{0,80}(-enc|-encodedcommand|downloadstring|iex\s*\(|invoke-expression)/i,
      severity: 'high',
      weight: 38,
      enTitle: 'Obfuscated PowerShell Dropper',
      hiTitle: 'छिपा हुआ PowerShell ड्रॉपर',
      en: 'Contains encoded or remote-execution PowerShell commands frequently used by malware loaders.',
      hi: 'इसमें एन्कोडेड या रिमोट PowerShell कमांड हैं जो अक्सर मैलवेयर डाउनलोड करने के लिए उपयोग होते हैं।'
    },
    {
      id: 'SIG_JS_OBFUSCATION',
      pattern: /(eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)|new\s+Function\s*\(\s*atob)/i,
      severity: 'high',
      weight: 30,
      enTitle: 'Dynamic Obfuscated Code Execution',
      hiTitle: 'छुपाकर कोड निष्पादन (Obfuscated eval)',
      en: 'Decodes and executes hidden JavaScript payloads dynamically at runtime.',
      hi: 'रनटाइम पर छुपे हुए JavaScript कोड को डिकोड करके चलाने का पैटर्न मिला।'
    },
    {
      id: 'SIG_REVSHELL',
      pattern: /(\/bin\/(ba)?sh\s+-i\s+>&\s*\/dev\/tcp|nc\s+-e\s+\/bin\/|mkfifo\s+\/tmp\/|socket\.connect\s*\(\s*\(['"][\d.]+['"])/i,
      severity: 'critical',
      weight: 52,
      enTitle: 'Reverse Shell Pattern',
      hiTitle: 'रिवर्स शेल पैटर्न',
      en: 'Looks like code designed to grant remote command-line control to an attacker.',
      hi: 'यह किसी हमलावर को रिमोट कमांड एक्सेस देने वाले कोड जैसा दिखता है।'
    },
    {
      id: 'SIG_EXFIL_WEBHOOK',
      pattern: /(api\.telegram\.org\/bot\d{6,}:|discord(app)?\.com\/api\/webhooks\/\d+\/)/i,
      severity: 'high',
      weight: 34,
      enTitle: 'Hardcoded Exfiltration Webhook',
      hiTitle: 'हार्डकोड डेटा-चोरी वेबहुक',
      en: 'Embeds a Telegram bot API or Discord webhook often abused to steal SMS/OTPs/passwords.',
      hi: 'इसमें Telegram बॉट या Discord वेबहुक है जो अक्सर OTP/पासवर्ड चुराने में उपयोग होता है।'
    },
    {
      id: 'SIG_CRED_HARVEST',
      pattern: /(keylogger|getkeystate|setwindowshookex|document\.cookie\s*[\+,]|steal.*otp|sendSmsMessage.*http)/i,
      severity: 'high',
      weight: 36,
      enTitle: 'Credential / OTP Harvesting Indicator',
      hiTitle: 'पासवर्ड / OTP चोरी संकेत',
      en: 'Contains keywords or APIs linked to keylogging, cookie theft, or OTP interception.',
      hi: 'कीलॉगर, कुकी चोरी या OTP इंटरसेप्शन से जुड़े संकेत मिले।'
    },
    {
      id: 'SIG_APK_DYNLOAD',
      pattern: /(DexClassLoader|PathClassLoader|InMemoryDexClassLoader|System\.loadLibrary.*\/data\/local)/i,
      severity: 'medium',
      weight: 20,
      enTitle: 'Dynamic DEX / Code Loading',
      hiTitle: 'डायनामिक DEX कोड लोडिंग',
      en: 'Capable of loading extra executable code at runtime after installation.',
      hi: 'इंस्टॉलेशन के बाद अलग से निष्पादन योग्य कोड लोड करने की क्षमता।'
    },
    {
      id: 'SIG_ROOT_EXEC',
      pattern: /(\/system\/xbin\/su|\/system\/bin\/su|Runtime\.getRuntime\(\)\.exec\(|chmod\s+777\s+)/i,
      severity: 'medium',
      weight: 18,
      enTitle: 'Shell / Root Privilege Execution',
      hiTitle: 'शेल / रूट कमांड निष्पादन',
      en: 'Attempts to invoke shell commands, root binaries, or permissive chmod 777 changes.',
      hi: 'शेल कमांड, रूट बाइनरी या असुरक्षित chmod 777 अनुमतियाँ चलाने का संकेत।'
    },
    {
      id: 'SIG_MINER',
      pattern: /(stratum\+tcp:\/\/|coinhive|cryptonight|xmrig|monero.*wallet)/i,
      severity: 'high',
      weight: 36,
      enTitle: 'Cryptojacking / Miner Indicator',
      hiTitle: 'क्रिप्टो माइनिंग संकेत',
      en: 'References mining pool protocols or cryptominer binaries that drain CPU and battery.',
      hi: 'क्रिप्टो माइनिंग पूल या माइनर का संदर्भ मिला जो बैटरी और CPU खत्म करता है।'
    },
    {
      id: 'SIG_RANSOM',
      pattern: /(your files have been encrypted|pay.*bitcoin.*decrypt|vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog)/i,
      severity: 'critical',
      weight: 50,
      enTitle: 'Ransomware Behavior Indicator',
      hiTitle: 'रैनसमवेयर व्यवहार संकेत',
      en: 'Contains ransom-note wording or commands that delete system recovery backups.',
      hi: 'फिरौती संदेश या सिस्टम बैकअप हटाने वाले कमांड का संकेत मिला।'
    },
    {
      id: 'SIG_MACRO_AUTO',
      pattern: /(AutoOpen|Document_Open|Workbook_Open|WScript\.Shell|CreateObject\s*\(\s*["']Scripting\.FileSystemObject)/i,
      severity: 'high',
      weight: 30,
      enTitle: 'Suspicious Script / Macro Auto-Run',
      hiTitle: 'संदिग्ध ऑटो-रन स्क्रिप्ट / मैक्रो',
      en: 'Uses auto-execution macros or Windows script host objects frequently abused in phishing docs.',
      hi: 'फ़िशिंग दस्तावेज़ों में उपयोग होने वाले ऑटो-रन मैक्रो या WScript ऑब्जेक्ट मिले।'
    },
    {
      id: 'SIG_RAW_IP_URL',
      pattern: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\//i,
      severity: 'medium',
      weight: 16,
      enTitle: 'Hardcoded IP Address URL',
      hiTitle: 'हार्डकोड IP एड्रेस URL',
      en: 'Connects directly to a numeric IP address instead of a verified domain name.',
      hi: 'सत्यापित डोमेन के बजाय सीधे IP पते से जुड़ने वाला लिंक मिला।'
    }
  ];

  // Dangerous / sensitive extensions
  const RISKY_EXTENSIONS = new Set([
    'exe', 'dll', 'scr', 'pif', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'hta',
    'apk', 'dex', 'sh', 'elf', 'jar', 'msi', 'com', 'wsf', 'docm', 'xlsm', 'pptm'
  ]);

  const SAFE_DOC_EXTENSIONS = new Set([
    'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'pdf', 'txt', 'csv', 'mp3', 'mp4', 'doc', 'docx', 'xls', 'xlsx'
  ]);

  // Android permissions risk database
  const ANDROID_PERMISSIONS = {
    'android.permission.BIND_ACCESSIBILITY_SERVICE': {
      weight: 34, level: 'high', cat: 'Control',
      en: 'Can read screen contents, capture PINs/OTPs, and tap buttons automatically.',
      hi: 'स्क्रीन सामग्री पढ़ सकता है, PIN/OTP देख सकता है और अपने आप टैप कर सकता है।'
    },
    'android.permission.BIND_DEVICE_ADMIN': {
      weight: 30, level: 'high', cat: 'Control',
      en: 'Can lock the screen, prevent uninstallation, or wipe device data.',
      hi: 'स्क्रीन लॉक कर सकता है, ऐप अनइंस्टॉल होने से रोक सकता है या डेटा मिटा सकता है।'
    },
    'android.permission.READ_SMS': {
      weight: 26, level: 'high', cat: 'SMS/OTP',
      en: 'Can read incoming OTPs, bank alerts, and private text messages.',
      hi: 'आने वाले OTP, बैंक अलर्ट और निजी SMS पढ़ सकता है।'
    },
    'android.permission.RECEIVE_SMS': {
      weight: 24, level: 'high', cat: 'SMS/OTP',
      en: 'Can silently intercept incoming SMS messages and OTPs.',
      hi: 'चुपचाप आने वाले SMS और OTP को इंटरसेप्ट कर सकता है।'
    },
    'android.permission.SEND_SMS': {
      weight: 26, level: 'high', cat: 'SMS/OTP',
      en: 'Can send paid SMS messages or trigger UPI/bank verification silently.',
      hi: 'आपकी अनुमति के बिना SMS भेज सकता है (बिल या बैंकिंग जोखिम)।'
    },
    'android.permission.REQUEST_INSTALL_PACKAGES': {
      weight: 24, level: 'high', cat: 'Dropper',
      en: 'Can prompt installation of additional unknown APK apps.',
      hi: 'अतिरिक्त अज्ञात APK ऐप्स इंस्टॉल करने की कोशिश कर सकता है।'
    },
    'android.permission.SYSTEM_ALERT_WINDOW': {
      weight: 22, level: 'high', cat: 'Overlay',
      en: 'Can draw overlays on top of banking apps to steal logins/PINs.',
      hi: 'बैंकिंग ऐप्स के ऊपर नकली स्क्रीन दिखाकर लॉगिन/PIN चुरा सकता है।'
    },
    'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE': {
      weight: 24, level: 'high', cat: 'Privacy',
      en: 'Can read every notification including WhatsApp messages and OTPs.',
      hi: 'WhatsApp और OTP सहित सभी नोटिफ़िकेशन पढ़ सकता है।'
    },
    'android.permission.READ_CALL_LOG': {
      weight: 18, level: 'high', cat: 'Privacy',
      en: 'Can inspect incoming, outgoing, and missed phone call history.',
      hi: 'आपका पूरा कॉल इतिहास देख सकता है।'
    },
    'android.permission.PROCESS_OUTGOING_CALLS': {
      weight: 18, level: 'high', cat: 'Privacy',
      en: 'Can monitor, redirect, or block outgoing calls.',
      hi: 'आउटगोइंग कॉल देख या रीडायरेक्ट कर सकता है।'
    },
    'android.permission.RECORD_AUDIO': {
      weight: 16, level: 'medium', cat: 'Spyware',
      en: 'Can record microphone audio when active or in foreground service.',
      hi: 'माइक्रोफ़ोन से ऑडियो रिकॉर्ड कर सकता है।'
    },
    'android.permission.CAMERA': {
      weight: 10, level: 'medium', cat: 'Hardware',
      en: 'Can take photos or record video via device cameras.',
      hi: 'कैमरे से फ़ोटो या वीडियो बना सकता है।'
    },
    'android.permission.ACCESS_FINE_LOCATION': {
      weight: 12, level: 'medium', cat: 'Location',
      en: 'Can track precise GPS coordinates of your device.',
      hi: 'आपके फ़ोन की सटीक GPS लोकेशन ट्रैक कर सकता है।'
    },
    'android.permission.ACCESS_BACKGROUND_LOCATION': {
      weight: 20, level: 'high', cat: 'Location',
      en: 'Tracks device location continuously even when the app is closed.',
      hi: 'ऐप बंद होने पर भी लगातार लोकेशन ट्रैक कर सकता है।'
    },
    'android.permission.READ_CONTACTS': {
      weight: 14, level: 'medium', cat: 'Privacy',
      en: 'Reads names and phone numbers saved in your contacts.',
      hi: 'आपके कॉन्टैक्ट्स के नाम और फ़ोन नंबर पढ़ सकता है।'
    },
    'android.permission.MANAGE_EXTERNAL_STORAGE': {
      weight: 22, level: 'high', cat: 'Files',
      en: 'Broad access to read and modify almost all files on the device.',
      hi: 'फ़ोन की लगभग सभी फ़ाइलें पढ़ने और बदलने की व्यापक अनुमति।'
    },
    'android.permission.QUERY_ALL_PACKAGES': {
      weight: 14, level: 'medium', cat: 'Privacy',
      en: 'Can list every app installed on your phone (e.g., banking apps).',
      hi: 'फ़ोन में इंस्टॉल सभी ऐप्स की सूची (जैसे बैंक ऐप्स) देख सकता है।'
    },
    'android.permission.RECEIVE_BOOT_COMPLETED': {
      weight: 6, level: 'medium', cat: 'Persistence',
      en: 'Can automatically start itself whenever the phone restarts.',
      hi: 'फ़ोन चालू होते ही अपने आप बैकग्राउंड में शुरू हो सकता है।'
    },
    'android.permission.READ_EXTERNAL_STORAGE': {
      weight: 8, level: 'medium', cat: 'Files',
      en: 'Can read photos, downloads, and shared files.',
      hi: 'फ़ोटो, डाउनलोड और साझा फ़ाइलें पढ़ सकता है।'
    },
    'android.permission.WRITE_EXTERNAL_STORAGE': {
      weight: 8, level: 'medium', cat: 'Files',
      en: 'Can write or modify shared storage files on older Android versions.',
      hi: 'पुराने Android संस्करणों में फ़ाइलें सहेज या बदल सकता है।'
    },
    'android.permission.INTERNET': {
      weight: 3, level: 'low', cat: 'Network',
      en: 'Allows network/internet access to send or receive data.',
      hi: 'इंटरनेट से डेटा भेजने या प्राप्त करने की अनुमति।'
    }
  };

  // High-risk permission combination rules
  const PERMISSION_COMBOS = [
    {
      id: 'COMBO_BANKING_TROJAN',
      required: ['BIND_ACCESSIBILITY_SERVICE', 'INTERNET'],
      anyOf: ['READ_SMS', 'RECEIVE_SMS', 'SYSTEM_ALERT_WINDOW', 'BIND_NOTIFICATION_LISTENER_SERVICE'],
      bonus: 28,
      severity: 'critical',
      enTitle: 'Banking Trojan / OTP Stealer Pattern',
      hiTitle: 'बैंकिंग ट्रोजन / OTP स्टीलर पैटर्न',
      en: 'Combines Accessibility/Overlay control with SMS/Notification access and Internet — classic pattern used to hijack UPI & bank apps.',
      hi: 'Accessibility/Overlay के साथ SMS/Notification और इंटरनेट का मेल — यह UPI और बैंक ऐप्स हैक करने वाला सामान्य पैटर्न है।'
    },
    {
      id: 'COMBO_SMS_STEALER',
      required: ['INTERNET'],
      anyOf: ['READ_SMS', 'RECEIVE_SMS'],
      bonus: 14,
      severity: 'high',
      enTitle: 'SMS / OTP Exfiltration Risk',
      hiTitle: 'SMS / OTP बाहर जाने का जोखिम',
      en: 'Can read incoming SMS/OTPs and upload them over the internet.',
      hi: 'आने वाले SMS/OTP पढ़कर इंटरनेट के माध्यम से बाहर भेज सकता है।'
    },
    {
      id: 'COMBO_DROPPER',
      required: ['REQUEST_INSTALL_PACKAGES', 'INTERNET'],
      anyOf: ['SYSTEM_ALERT_WINDOW', 'RECEIVE_BOOT_COMPLETED', 'BIND_DEVICE_ADMIN'],
      bonus: 22,
      severity: 'high',
      enTitle: 'APK Dropper Pattern',
      hiTitle: 'APK ड्रॉपर पैटर्न',
      en: 'Can download and prompt installation of hidden secondary APKs silently or on restart.',
      hi: 'अतिरिक्त अज्ञात APK डाउनलोड करके इंस्टॉल करने का प्रयास कर सकता है।'
    },
    {
      id: 'COMBO_STALKERWARE',
      required: ['RECORD_AUDIO', 'ACCESS_FINE_LOCATION', 'INTERNET'],
      anyOf: ['READ_CONTACTS', 'READ_CALL_LOG', 'ACCESS_BACKGROUND_LOCATION', 'CAMERA'],
      bonus: 22,
      severity: 'high',
      enTitle: 'Stalkerware / Surveillance Pattern',
      hiTitle: 'स्पाईवेयर / निगरानी पैटर्न',
      en: 'Combines microphone, GPS location, and personal data access with internet upload capability.',
      hi: 'माइक्रोफ़ोन, GPS लोकेशन और निजी डेटा के साथ इंटरनेट एक्सेस का जोखिम भरा मेल।'
    },
    {
      id: 'COMBO_LOAN_HARASS',
      required: ['READ_CONTACTS', 'INTERNET'],
      anyOf: ['READ_CALL_LOG', 'READ_SMS', 'MANAGE_EXTERNAL_STORAGE', 'CAMERA'],
      bonus: 16,
      severity: 'high',
      enTitle: 'Predatory Loan / Data-Harvesting Risk',
      hiTitle: 'डेटा संग्रह / लोन ऐप दुरुपयोग जोखिम',
      en: 'Can harvest contact lists alongside photos, call logs, or SMS — common in abusive unofficial loan apps.',
      hi: 'कॉन्टैक्ट्स के साथ कॉल लॉग, SMS या फ़ाइलें एकत्र करने वाला पैटर्न।'
    }
  ];

  // Phishing brand targets (India + Global)
  const PROTECTED_BRANDS = [
    { name: 'SBI', tokens: ['sbi', 'onlinesbi', 'sbicard', 'yonosbi'], domains: ['sbi.co.in', 'onlinesbi.sbi', 'sbicard.com'] },
    { name: 'HDFC Bank', tokens: ['hdfc', 'hdfcbank'], domains: ['hdfcbank.com', 'hdfc.com'] },
    { name: 'ICICI Bank', tokens: ['icici', 'icicibank'], domains: ['icicibank.com'] },
    { name: 'Axis Bank', tokens: ['axisbank', 'axis'], domains: ['axisbank.com'] },
    { name: 'Kotak Bank', tokens: ['kotak', 'kotakbank'], domains: ['kotak.com'] },
    { name: 'PNB', tokens: ['pnbindia', 'pnb'], domains: ['pnbindia.in'] },
    { name: 'Bank of Baroda', tokens: ['bankofbaroda', 'bobworld'], domains: ['bankofbaroda.in'] },
    { name: 'Paytm', tokens: ['paytm'], domains: ['paytm.com', 'paytmbank.com'] },
    { name: 'PhonePe', tokens: ['phonepe'], domains: ['phonepe.com'] },
    { name: 'Google Pay', tokens: ['gpay', 'googlepay'], domains: ['pay.google.com', 'google.com'] },
    { name: 'UIDAI / Aadhaar', tokens: ['uidai', 'aadhaar', 'aadhar'], domains: ['uidai.gov.in', 'myaadhaar.uidai.gov.in'] },
    { name: 'Income Tax', tokens: ['incometax', 'epfindia', 'efiling'], domains: ['incometax.gov.in', 'epfindia.gov.in'] },
    { name: 'India Post', tokens: ['indiapost', 'speedpost'], domains: ['indiapost.gov.in'] },
    { name: 'IRCTC', tokens: ['irctc'], domains: ['irctc.co.in'] },
    { name: 'Parivahan / Challan', tokens: ['parivahan', 'echallan'], domains: ['parivahan.gov.in', 'echallan.parivahan.gov.in'] },
    { name: 'Amazon', tokens: ['amazon', 'amzn'], domains: ['amazon.in', 'amazon.com'] },
    { name: 'Flipkart', tokens: ['flipkart'], domains: ['flipkart.com'] },
    { name: 'WhatsApp', tokens: ['whatsapp'], domains: ['whatsapp.com', 'wa.me'] },
    { name: 'Google', tokens: ['google', 'gmail', 'gdrive'], domains: ['google.com', 'google.co.in', 'accounts.google.com'] },
    { name: 'Microsoft', tokens: ['microsoft', 'outlook', 'office365'], domains: ['microsoft.com', 'live.com', 'outlook.com'] },
    { name: 'Apple', tokens: ['apple', 'icloud'], domains: ['apple.com', 'icloud.com'] },
    { name: 'PayPal', tokens: ['paypal'], domains: ['paypal.com'] },
    { name: 'Netflix', tokens: ['netflix'], domains: ['netflix.com'] },
    { name: 'Meta / Instagram', tokens: ['facebook', 'instagram', 'fb'], domains: ['facebook.com', 'instagram.com'] },
    { name: 'Telegram', tokens: ['telegram'], domains: ['telegram.org', 't.me'] }
  ];

  const SUSPICIOUS_TLDS = new Set([
    'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'icu', 'loan',
    'support', 'buzz', 'work', 'rest', 'quest', 'sbs', 'cfd', 'cam', 'vip', 'shop',
    'online', 'site', 'live', 'fit', 'monster', 'cyou', 'mom', 'lol'
  ]);

  const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'rb.gy', 'cutt.ly', 'shorturl.at',
    'goo.gl', 'ow.ly', 'buff.ly', 'tiny.cc', 'rebrand.ly', 'surl.li', 'v.gd', 'bit.do'
  ]);

  const LURE_KEYWORDS = [
    { re: /\b(kyc|ekyc|re-?kyc)\b/i, weight: 16, en: 'KYC update lure', hi: 'KYC अपडेट झांसा' },
    { re: /\b(otp|pin|cvv|mpin|password)\b/i, weight: 18, en: 'OTP / PIN / password lure', hi: 'OTP / PIN / पासवर्ड मांग' },
    { re: /\b(verify|verification|validate|suspend|suspended|blocked|freeze|deactivate)\b/i, weight: 13, en: 'Account suspension / urgency threat', hi: 'खाता बंद होने की धमकी' },
    { re: /\b(urgent|immediately|today\s+only|last\s+chance|within\s+\d+\s*(hr|hour|min)|24\s*hours?)\b/i, weight: 10, en: 'Artificial urgency tactic', hi: 'जल्दबाज़ी बनाने की चाल' },
    { re: /\b(lottery|winner|won|prize|inam|cashback|reward|gift|bonus|free-?recharge|claim)\b/i, weight: 15, en: 'Prize / lottery / free reward lure', hi: 'इनाम / लॉटरी / फ्री रिचार्ज झांसा' },
    { re: /\b(bijli|electricity|power\s*cut|disconnect|bill\s+overdue|meter)\b/i, weight: 18, en: 'Electricity bill disconnect scam', hi: 'बिजली बिल कटने की ठगी' },
    { re: /\b(challan|traffic\s*fine|rto|parivahan)\b/i, weight: 16, en: 'Fake e-Challan scam indicator', hi: 'नकली ई-चालान ठगी संकेत' },
    { re: /\b(digital\s+arrest|cbi|ncb|customs|parcel\s+seized|courier|fedex|drugs|fir|warrant)\b/i, weight: 22, en: 'Digital arrest / customs impersonation scam', hi: 'डिजिटल अरेस्ट / कस्टम ठगी' },
    { re: /\b(refund|income\s*tax|pan\s*update|aadhaar\s*update|fastag|sim\s*block)\b/i, weight: 14, en: 'Refund / PAN / SIM block lure', hi: 'रिफ़ंड / PAN / SIM ब्लॉक झांसा' },
    { re: /\b(upi|collect\s*request|scan\s*qr|receive\s*money|part-?time|telegram\s*task|earn\s*\d+)\b/i, weight: 16, en: 'UPI / job scam indicator', hi: 'UPI / पार्ट-टाइम जॉब ठगी संकेत' },
    { re: /(केवाईसी|ओटीपी|बंद\s*हो\s*जाएगा|बिजली|चालान|लॉटरी|इनाम|डिजिटल\s*अरेस्ट|रिफंड|खाता\s*ब्लॉक)/i, weight: 18, en: 'Hindi scam/urgency keyword', hi: 'हिंदी ठगी / जल्दबाज़ी संकेत' }
  ];

  const DEMO_APP_PRESETS = [
    {
      id: 'preset-trojan',
      label: 'Demo: Fake KYC Update App',
      pkg: 'com.update.bankkyc.service',
      permissions: [
        'android.permission.INTERNET',
        'android.permission.READ_SMS',
        'android.permission.RECEIVE_SMS',
        'android.permission.SEND_SMS',
        'android.permission.BIND_ACCESSIBILITY_SERVICE',
        'android.permission.SYSTEM_ALERT_WINDOW',
        'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE',
        'android.permission.RECEIVE_BOOT_COMPLETED',
        'android.permission.REQUEST_INSTALL_PACKAGES'
      ]
    },
    {
      id: 'preset-flashlight',
      label: 'Demo: Suspicious Flashlight App',
      pkg: 'com.bright.torch.free',
      permissions: [
        'android.permission.CAMERA',
        'android.permission.INTERNET',
        'android.permission.READ_CONTACTS',
        'android.permission.READ_CALL_LOG',
        'android.permission.ACCESS_FINE_LOCATION',
        'android.permission.RECORD_AUDIO',
        'android.permission.ACCESS_BACKGROUND_LOCATION'
      ]
    },
    {
      id: 'preset-calculator',
      label: 'Demo: Clean Offline Calculator',
      pkg: 'com.simple.calc.offline',
      permissions: []
    }
  ];

  return {
    DB_VERSION,
    EICAR_BYTES,
    KNOWN_HASHES,
    CONTENT_SIGNATURES,
    RISKY_EXTENSIONS,
    SAFE_DOC_EXTENSIONS,
    ANDROID_PERMISSIONS,
    PERMISSION_COMBOS,
    PROTECTED_BRANDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    LURE_KEYWORDS,
    DEMO_APP_PRESETS
  };
})();
