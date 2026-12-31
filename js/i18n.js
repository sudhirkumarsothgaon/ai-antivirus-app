/* Kavach AI — Bilingual Dictionary (English & Hindi) */
window.KavachI18n = (function () {
  const strings = {
    en: {
      brandName: "Kavach AI",
      brandSub: "Offline Security Shield",
      navOverview: "Shield Overview",
      navFiles: "File Scanner",
      navUrl: "Phishing & Links",
      navApps: "APK & Permissions",
      navVault: "History & Vault",
      navAdvisor: "AI Advisor",
      shortOverview: "Shield",
      shortFiles: "Scan",
      shortUrl: "Links",
      shortApps: "Apps",
      shortAdvisor: "AI",
      offlineEngine: "100% On-Device Engine",
      privacy: "Privacy",
      envWeb: "Web PWA • Offline Ready",
      envAndroid: "Android APK • Offline Native",

      // Overview
      overviewTitle: "Device Security Shield",
      overviewSub: "Real on-device file hashing, APK inspection, phishing detection, and AI-guided remediation — zero data leaves your phone.",
      scoreLabel: "Shield Score",
      statusProtected: "System Looks Clean",
      statusCaution: "Review Flagged Items",
      statusRisk: "Threats Require Attention",
      statusDescProtected: "No active high-risk items detected. Run a file, link, SMS, or app permissions scan to keep your device protected.",
      statusDescCaution: "Some suspicious items were flagged in recent scans. Review recommendations or move risky records to Quarantine.",
      statusDescRisk: "High-risk threats were found in your scan history. Quarantine them here, remove the real file/app, and follow AI Advisor fix steps.",
      btnScanFile: "Scan a File / APK",
      btnCheckLink: "Check Phishing Link",
      btnScanApps: "Scan Apps",
      btnExportReport: "Export Report",
      metricScans: "Total Scans",
      metricThreats: "Flagged Risks",
      metricQuarantine: "Quarantined",
      metricBlocklist: "Blocked Hashes",
      quickTools: "Security Modules",
      toolFilesDesc: "SHA-256 hash, entropy, magic-byte spoofing, heuristic signatures & APK contents.",
      toolUrlDesc: "Catch fake KYC/bank links, punycode homographs, typosquatting & scam SMS messages.",
      toolAppsDesc: "Inspect real Android installed apps (on APK) or upload any .apk to audit permissions.",
      toolAdvisorDesc: "Offline bilingual security assistant that explains threats & gives step-by-step fix guides.",
      recentActivity: "Recent Scan Activity",
      noScansYet: "No scans recorded yet. Try scanning a file, testing the safe EICAR sample, or checking a link.",
      viewAllVault: "View Vault",
      honestBanner: "Privacy & Honesty: All scanning runs offline on your device. This app detects static/heuristic risks and permission abuse; always keep Google Play Protect active for real-time OS protection.",

      // File Scanner
      filesTitle: "File & Malware Scanner",
      filesSub: "Computes real SHA-256 hash, Shannon entropy, magic-byte header match, heuristic threat signatures, and ZIP/APK internal structure locally.",
      dropTitle: "Tap to select a file or drop it here",
      dropHint: "Supports .apk, .zip, .js, .html, .pdf, .exe, .sh, .bat, .txt — processed locally (never uploaded).",
      btnTestEicar: "Run EICAR Test File",
      btnTestScript: "Run Suspicious Script Sample",
      btnTestClean: "Run Clean File Sample",
      scanningLabel: "Analyzing file bytes locally...",
      hashLookupTitle: "Quick SHA-256 Hash Check",
      hashPlaceholder: "Paste a 64-character SHA-256 hash to check local blocklist & known test threats",
      btnCheckHash: "Check Hash",
      sha256: "SHA-256",
      entropy: "Entropy",
      fileSize: "Size",
      detectedType: "Header Type",
      findingsTitle: "Detection Findings",
      noFindings: "No suspicious indicators matched offline rules.",
      btnQuarantine: "Quarantine Record",
      btnAlreadyQuarantined: "In Quarantine",
      btnAskAdvisor: "Ask AI Advisor",
      btnClearResult: "Clear",
      quarantineNote: "Sandbox note: Quarantining saves this threat record and SHA-256 hash to your local blocklist. Delete the original file manually from your Files/Downloads folder.",

      // URL & SMS Checker
      urlTitle: "Phishing URL & Scam SMS Checker",
      urlSub: "Analyze suspicious links and WhatsApp/SMS messages for bank spoofing, fake KYC lures, punycode homographs, and dangerous redirects.",
      tabLink: "Link / URL Checker",
      tabSms: "SMS / WhatsApp Scam",
      urlPlaceholder: "https://example.com or paste suspicious link...",
      btnAnalyzeUrl: "Analyze Link",
      trySamples: "Try sample tests:",
      smsLabel: "Paste suspicious SMS, WhatsApp, or email message",
      smsPlaceholder: "e.g., Dear customer your SBI account KYC expired today. Click http://sbi-kyc-update.xyz/otp to avoid block...",
      btnAnalyzeSms: "Check Message",
      extractedUrls: "Links Found in Message",
      extractedPhones: "Phone Numbers Found",
      indiaHelpNote: "If you lost money or shared an OTP in India, immediately call 1930 (Cybercrime Helpline) or report at cybercrime.gov.in.",

      // Apps & Permissions
      appsTitle: "APK & App Permissions Analyzer",
      appsSub: "Detect risky permission combinations such as banking trojans, SMS stealers, droppers, and stalkerware.",
      tabInstalled: "Installed Apps (Android)",
      tabApkFile: "Scan .APK File",
      tabManualPerms: "Paste Permissions / Presets",
      btnScanInstalled: "Scan Installed Apps",
      installedWebNotice: "On the web browser, browsers cannot read your phone's installed apps for privacy. Download the Kavach AI Android APK for real one-tap installed app scanning, or upload any .apk file below.",
      installedAndroidNotice: "Uses Android package visibility (<queries>) with zero INTERNET permission to inspect installed launcher apps locally.",
      apkDropTitle: "Choose an .APK file to inspect",
      apkDropHint: "Reads ZIP structure, classes.dex, AndroidManifest.xml permissions, embedded URLs, and risky API calls.",
      manualAppLabel: "App Name (optional)",
      manualPermsLabel: "Permissions list (one per line or comma-separated)",
      manualPermsPlaceholder: "READ_SMS\nINTERNET\nBIND_ACCESSIBILITY_SERVICE\nSYSTEM_ALERT_WINDOW",
      btnAnalyzePerms: "Analyze Permissions",
      btnOpenSettings: "App Settings",
      filterAll: "All",
      filterRisky: "Risky Only",
      searchAppsPlaceholder: "Filter apps by name or package...",
      samplePresets: "Demo sample scenarios:",
      demoLabel: "Demo Sample",

      // Vault & History
      vaultTitle: "Scan History, Quarantine & Reports",
      vaultSub: "Review past scans, manage quarantined threat records & SHA-256 blocklist, and export audit reports.",
      tabHistory: "Scan History",
      tabQuarantine: "Quarantine Vault",
      tabBlocklist: "Hash Blocklist",
      btnExportJson: "Export JSON",
      btnExportCsv: "Export CSV",
      btnPrintPdf: "Print / Save PDF",
      btnClearHistory: "Clear History",
      btnRestore: "Restore",
      btnDelete: "Delete",
      btnBlockHash: "Block Hash",
      btnUnblock: "Unblock",
      emptyHistory: "No scan history yet.",
      emptyQuarantine: "Quarantine vault is empty. Flagged items you quarantine appear here.",
      emptyBlocklist: "No custom blocked hashes yet. Quarantine a file scan to add its SHA-256 here.",
      confirmClearHistory: "Clear all scan history entries? Quarantine and blocklist will be kept.",

      // AI Advisor
      advisorTitle: "AI Security Advisor",
      advisorSub: "Local offline security reasoning assistant — aware of your latest scans, quarantined items, and India-ready cyber safety steps.",
      advisorPlaceholder: "Ask a security question or paste a suspicious link/SMS...",
      btnSend: "Send",
      advisorClear: "Reset Chat",
      advisorWelcome: "Namaste! I am your offline **Kavach AI Security Advisor**. Everything stays on this device.\n\nYou can ask me to:\n• Summarize your current device risk score & recent threats\n• Explain dangerous Android permissions or APK warnings\n• Check a suspicious SMS, WhatsApp forward, or link (just paste it here)\n• Guide you if you clicked a fake KYC/UPI link or suspect spyware",
      qpAudit: "Audit my latest scans",
      qpKyc: "Clicked a KYC link",
      qpSpyware: "Check for spyware",
      qpApk: "Is this APK safe?",
      qpUpi: "Protect UPI & bank",
      qpPerms: "Risky permissions",

      // Verdicts & misc
      verdictSafe: "Safe",
      verdictLow: "Low Risk",
      verdictSuspicious: "Suspicious",
      verdictHigh: "High Risk",
      verdictCritical: "Critical Threat",
      sevCritical: "Critical",
      sevHigh: "High",
      sevMedium: "Medium",
      sevLow: "Low",
      sevInfo: "Info",
      riskScore: "Risk Score",
      toastQuarantined: "Added to Quarantine Vault & hash blocklist.",
      toastRestored: "Restored from Quarantine Vault.",
      toastDeleted: "Entry removed.",
      toastExported: "Security report exported.",
      toastSavedAndroid: "Saved report to Downloads folder.",
      toastCopied: "Copied to clipboard.",
      toastCleared: "History cleared.",
      toastHashAdded: "SHA-256 added to local blocklist.",
      toastNoFile: "Please select a valid file.",
      toastInvalidUrl: "Please enter a valid URL or domain.",
      toastEmptySms: "Please paste a message to analyze.",
      toastEmptyPerms: "Please enter at least one Android permission.",
      toastScanDone: "Scan completed."
    },

    hi: {
      brandName: "कवच AI",
      brandSub: "ऑफ़लाइन सुरक्षा कवच",
      navOverview: "सुरक्षा डैशबोर्ड",
      navFiles: "फ़ाइल स्कैनर",
      navUrl: "फ़िशिंग व लिंक",
      navApps: "APK व अनुमतियाँ",
      navVault: "इतिहास व क्वारंटाइन",
      navAdvisor: "AI सलाहकार",
      shortOverview: "सुरक्षा",
      shortFiles: "स्कैन",
      shortUrl: "लिंक",
      shortApps: "ऐप्स",
      shortAdvisor: "AI",
      offlineEngine: "100% ऑन-डिवाइस इंजन",
      privacy: "गोपनीयता",
      envWeb: "वेब PWA • ऑफ़लाइन तैयार",
      envAndroid: "Android APK • ऑफ़लाइन नेटिव",

      // Overview
      overviewTitle: "डिवाइस सुरक्षा कवच",
      overviewSub: "आपके फ़ोन पर ही वास्तविक SHA-256 फ़ाइल जांच, APK विश्लेषण, फ़िशिंग पहचान और AI सुरक्षा सुझाव — कोई डेटा बाहर नहीं जाता।",
      scoreLabel: "सुरक्षा स्कोर",
      statusProtected: "सिस्टम सुरक्षित दिख रहा है",
      statusCaution: "चिह्नित आइटम की समीक्षा करें",
      statusRisk: "गंभीर खतरे — तुरंत ध्यान दें",
      statusDescProtected: "कोई उच्च-जोखिम वाला आइटम नहीं मिला। सुरक्षित रहने के लिए फ़ाइल, लिंक, SMS या ऐप अनुमतियों की जांच करें।",
      statusDescCaution: "हाल के स्कैन में कुछ संदिग्ध आइटम मिले हैं। सुझाव देखें या जोखिम भरे रिकॉर्ड क्वारंटाइन करें।",
      statusDescRisk: "आपके स्कैन इतिहास में उच्च-जोखिम वाले खतरे मिले हैं। उन्हें क्वारंटाइन करें, असली फ़ाइल/ऐप हटाएं और AI सलाहकार के कदम अपनाएं।",
      btnScanFile: "फ़ाइल / APK स्कैन करें",
      btnCheckLink: "फ़िशिंग लिंक जांचें",
      btnScanApps: "ऐप्स स्कैन करें",
      btnExportReport: "रिपोर्ट एक्सपोर्ट",
      metricScans: "कुल स्कैन",
      metricThreats: "मिले जोखिम",
      metricQuarantine: "क्वारंटाइन",
      metricBlocklist: "ब्लॉक हैश",
      quickTools: "सुरक्षा मॉड्यूल",
      toolFilesDesc: "SHA-256 हैश, एंट्रॉपी, नकली एक्सटेंशन, ह्यूरिस्टिक सिग्नेचर व APK सामग्री जांच।",
      toolUrlDesc: "नकली KYC/बैंक लिंक, प्यूनीकोड होमोग्राफ़, स्पूफ़िंग और ठगी वाले SMS पकड़ें।",
      toolAppsDesc: "इंस्टॉल किए गए Android ऐप्स (APK में) स्कैन करें या किसी भी .apk की अनुमतियाँ जांचें।",
      toolAdvisorDesc: "ऑफ़लाइन द्विभाषी सुरक्षा सहायक जो खतरे समझाता है और समाधान बताता है।",
      recentActivity: "हाल की स्कैन गतिविधि",
      noScansYet: "अभी कोई स्कैन नहीं हुआ है। कोई फ़ाइल चुनें, सुरक्षित EICAR टेस्ट चलाएं या कोई लिंक जांचें।",
      viewAllVault: "वॉल्ट देखें",
      honestBanner: "गोपनीयता व पारदर्शिता: सभी स्कैन आपके डिवाइस पर ऑफ़लाइन चलते हैं। यह स्थैतिक व अनुमति आधारित जांच करता है; रियल-टाइम सुरक्षा के लिए Google Play Protect चालू रखें।",

      // File Scanner
      filesTitle: "फ़ाइल और मैलवेयर स्कैनर",
      filesSub: "स्थानीय रूप से SHA-256 हैश, शैनन एंट्रॉपी, फ़ाइल हेडर मिलान, संदिग्ध सिग्नेचर और ZIP/APK आंतरिक जांच करता है।",
      dropTitle: "फ़ाइल चुनने के लिए टैप करें या यहाँ छोड़ें",
      dropHint: ".apk, .zip, .js, .html, .pdf, .exe, .sh, .bat, .txt समर्थित — कोई फ़ाइल अपलोड नहीं होती।",
      btnTestEicar: "EICAR टेस्ट चलाएं",
      btnTestScript: "संदिग्ध स्क्रिप्ट सैंपल",
      btnTestClean: "सुरक्षित फ़ाइल सैंपल",
      scanningLabel: "फ़ाइल की स्थानीय जांच हो रही है...",
      hashLookupTitle: "त्वरित SHA-256 हैश जांच",
      hashPlaceholder: "लोकल ब्लॉकलिस्ट और ज्ञात टेस्ट खतरों के लिए 64-अक्षर का SHA-256 हैश पेस्ट करें",
      btnCheckHash: "हैश जांचें",
      sha256: "SHA-256",
      entropy: "एंट्रॉपी",
      fileSize: "आकार",
      detectedType: "हेडर प्रकार",
      findingsTitle: "जांच के निष्कर्ष",
      noFindings: "ऑफ़लाइन नियमों के अनुसार कोई संदिग्ध संकेत नहीं मिला।",
      btnQuarantine: "क्वारंटाइन करें",
      btnAlreadyQuarantined: "क्वारंटाइन में है",
      btnAskAdvisor: "AI सलाहकार से पूछें",
      btnClearResult: "साफ़ करें",
      quarantineNote: "सैंडबॉक्स सूचना: क्वारंटाइन इस रिकॉर्ड और SHA-256 हैश को ऐप की ब्लॉकलिस्ट में सुरक्षित करता है। असली फ़ाइल को अपने Files/Downloads फ़ोल्डर से स्वयं हटाएं।",

      // URL & SMS Checker
      urlTitle: "फ़िशिंग URL और ठगी SMS चेकर",
      urlSub: "नकली बैंक/KYC लिंक, OTP ठगी, डिजिटल अरेस्ट संदेश, प्यूनीकोड होमोग्राफ़ और संदिग्ध रीडायरेक्ट पकड़ें।",
      tabLink: "लिंक / URL जांच",
      tabSms: "SMS / WhatsApp ठगी",
      urlPlaceholder: "https://example.com या संदिग्ध लिंक पेस्ट करें...",
      btnAnalyzeUrl: "लिंक जांचें",
      trySamples: "उदाहरण आज़माएं:",
      smsLabel: "संदिग्ध SMS, WhatsApp या ईमेल संदेश पेस्ट करें",
      smsPlaceholder: "जैसे: प्रिय ग्राहक आपका SBI KYC आज समाप्त हो गया है। ब्लॉक से बचने के लिए http://sbi-kyc-update.xyz/otp खोलें...",
      btnAnalyzeSms: "संदेश जांचें",
      extractedUrls: "संदेश में मिले लिंक",
      extractedPhones: "मिले फ़ोन नंबर",
      indiaHelpNote: "अगर भारत में पैसे कट गए हैं या OTP साझा हो गया है, तो तुरंत 1930 (साइबर क्राइम हेल्पलाइन) पर कॉल करें या cybercrime.gov.in पर शिकायत दर्ज करें।",

      // Apps & Permissions
      appsTitle: "APK और ऐप अनुमति विश्लेषक",
      appsSub: "बैंकिंग ट्रोजन, SMS स्टीलर, ड्रॉपर और स्पाईवेयर जैसे खतरनाक अनुमति संयोजनों की पहचान करें।",
      tabInstalled: "इंस्टॉल किए गए ऐप्स (Android)",
      tabApkFile: ".APK फ़ाइल स्कैन",
      tabManualPerms: "अनुमतियाँ पेस्ट करें / प्रीसेट",
      btnScanInstalled: "इंस्टॉल ऐप्स स्कैन करें",
      installedWebNotice: "गोपनीयता कारणों से वेब ब्राउज़र आपके फ़ोन के इंस्टॉल ऐप्स नहीं पढ़ सकता। वन-टैप इंस्टॉल ऐप स्कैन के लिए Kavach AI Android APK डाउनलोड करें या नीचे कोई .apk फ़ाइल चुनें।",
      installedAndroidNotice: "बिना INTERNET अनुमति के Android <queries> से आपके फ़ोन के इंस्टॉल लॉन्चर ऐप्स की स्थानीय जांच करता है।",
      apkDropTitle: "जांच के लिए .APK फ़ाइल चुनें",
      apkDropHint: "ZIP संरचना, classes.dex, AndroidManifest.xml अनुमतियाँ, URL और संदिग्ध API कॉल पढ़ता है।",
      manualAppLabel: "ऐप का नाम (वैकल्पिक)",
      manualPermsLabel: "अनुमति सूची (प्रति पंक्ति एक या कॉमा से अलग)",
      manualPermsPlaceholder: "READ_SMS\nINTERNET\nBIND_ACCESSIBILITY_SERVICE\nSYSTEM_ALERT_WINDOW",
      btnAnalyzePerms: "अनुमतियाँ जांचें",
      btnOpenSettings: "ऐप सेटिंग्स",
      filterAll: "सभी",
      filterRisky: "केवल जोखिम भरे",
      searchAppsPlaceholder: "नाम या पैकेज से ऐप खोजें...",
      samplePresets: "डेमो सैंपल परिदृश्य:",
      demoLabel: "डेमो सैंपल",

      // Vault & History
      vaultTitle: "स्कैन इतिहास, क्वारंटाइन व रिपोर्ट",
      vaultSub: "पिछले स्कैन देखें, क्वारंटाइन रिकॉर्ड और SHA-256 ब्लॉकलिस्ट प्रबंधित करें और ऑडिट रिपोर्ट एक्सपोर्ट करें।",
      tabHistory: "स्कैन इतिहास",
      tabQuarantine: "क्वारंटाइन वॉल्ट",
      tabBlocklist: "हैश ब्लॉकलिस्ट",
      btnExportJson: "JSON एक्सपोर्ट",
      btnExportCsv: "CSV एक्सपोर्ट",
      btnPrintPdf: "प्रिंट / PDF सेव",
      btnClearHistory: "इतिहास साफ़ करें",
      btnRestore: "वापस लाएं",
      btnDelete: "हटाएं",
      btnBlockHash: "हैश ब्लॉक करें",
      btnUnblock: "अनब्लॉक",
      emptyHistory: "अभी कोई स्कैन इतिहास नहीं है।",
      emptyQuarantine: "क्वारंटाइन वॉल्ट खाली है।",
      emptyBlocklist: "अभी कोई कस्टम ब्लॉक हैश नहीं है।",
      confirmClearHistory: "क्या सभी स्कैन इतिहास हटा दें? क्वारंटाइन और ब्लॉकलिस्ट सुरक्षित रहेंगे।",

      // AI Advisor
      advisorTitle: "AI सुरक्षा सलाहकार",
      advisorSub: "स्थानीय ऑफ़लाइन सुरक्षा सहायक — आपके ताज़ा स्कैन, क्वारंटाइन और भारत के साइबर सुरक्षा कदमों की जानकारी के साथ।",
      advisorPlaceholder: "सुरक्षा प्रश्न पूछें या कोई संदिग्ध लिंक/SMS पेस्ट करें...",
      btnSend: "भेजें",
      advisorClear: "चैट रीसेट",
      advisorWelcome: "नमस्ते! मैं आपका ऑफ़लाइन **कवच AI सुरक्षा सलाहकार** हूँ। सारा डेटा केवल आपके फ़ोन में रहता है।\n\nआप मुझसे पूछ सकते हैं:\n• मेरे ताज़ा स्कैन और सुरक्षा स्कोर का सारांश बताओ\n• खतरनाक Android अनुमतियों या APK चेतावनी को समझाओ\n• किसी संदिग्ध SMS, WhatsApp संदेश या लिंक को यहीं पेस्ट करके जांचो\n• नकली KYC/UPI लिंक या स्पाईवेयर होने पर क्या करें",
      qpAudit: "मेरे स्कैन की जांच करो",
      qpKyc: "KYC लिंक पर क्लिक हुआ",
      qpSpyware: "स्पाईवेयर कैसे जांचें",
      qpApk: "क्या यह APK सुरक्षित है?",
      qpUpi: "UPI और बैंक सुरक्षा",
      qpPerms: "खतरनाक अनुमतियाँ",

      // Verdicts & misc
      verdictSafe: "सुरक्षित",
      verdictLow: "कम जोखिम",
      verdictSuspicious: "संदिग्ध",
      verdictHigh: "उच्च जोखिम",
      verdictCritical: "गंभीर खतरा",
      sevCritical: "गंभीर",
      sevHigh: "उच्च",
      sevMedium: "मध्यम",
      sevLow: "कम",
      sevInfo: "सूचना",
      riskScore: "जोखिम स्कोर",
      toastQuarantined: "क्वारंटाइन वॉल्ट और हैश ब्लॉकलिस्ट में जोड़ा गया।",
      toastRestored: "क्वारंटाइन वॉल्ट से वापस लाया गया।",
      toastDeleted: "प्रविष्टि हटा दी गई।",
      toastExported: "सुरक्षा रिपोर्ट एक्सपोर्ट की गई।",
      toastSavedAndroid: "रिपोर्ट Downloads फ़ोल्डर में सेव हो गई।",
      toastCopied: "क्लिपबोर्ड में कॉपी किया गया।",
      toastCleared: "इतिहास साफ़ किया गया।",
      toastHashAdded: "SHA-256 लोकल ब्लॉकलिस्ट में जोड़ा गया।",
      toastNoFile: "कृपया एक मान्य फ़ाइल चुनें।",
      toastInvalidUrl: "कृपया एक मान्य URL या डोमेन दर्ज करें।",
      toastEmptySms: "कृपया जांचने के लिए कोई संदेश पेस्ट करें।",
      toastEmptyPerms: "कृपया कम से कम एक Android अनुमति दर्ज करें।",
      toastScanDone: "स्कैन पूरा हुआ।"
    }
  };

  let currentLang = 'en';

  function setLang(lang) {
    currentLang = lang === 'hi' ? 'hi' : 'en';
    document.documentElement.lang = currentLang;
  }

  function getLang() {
    return currentLang;
  }

  function t(key) {
    const pack = strings[currentLang] || strings.en;
    return pack[key] !== undefined ? pack[key] : (strings.en[key] !== undefined ? strings.en[key] : key);
  }

  function verdictLabel(level) {
    switch (level) {
      case 'critical': return t('verdictCritical');
      case 'high': return t('verdictHigh');
      case 'suspicious': return t('verdictSuspicious');
      case 'low': return t('verdictLow');
      default: return t('verdictSafe');
    }
  }

  function sevLabel(sev) {
    switch (sev) {
      case 'critical': return t('sevCritical');
      case 'high': return t('sevHigh');
      case 'medium': return t('sevMedium');
      case 'low': return t('sevLow');
      default: return t('sevInfo');
    }
  }

  function applyDom() {
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const k = el.getAttribute('data-i18n');
      if (k) el.textContent = t(k);
    });
    const brandNameEl = document.getElementById('sidebarBrandName');
    if (brandNameEl) brandNameEl.textContent = t('brandName');
    const enBtn = document.getElementById('langOptEn');
    const hiBtn = document.getElementById('langOptHi');
    if (enBtn && hiBtn) {
      enBtn.classList.toggle('active', currentLang === 'en');
      hiBtn.classList.toggle('active', currentLang === 'hi');
    }
  }

  return { setLang, getLang, t, verdictLabel, sevLabel, applyDom };
})();
