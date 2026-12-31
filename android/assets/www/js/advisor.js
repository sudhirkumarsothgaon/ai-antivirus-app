/* Kavach AI — Offline Context-Aware AI Security Advisor (EN / HI) */
window.KavachAdvisor = (function () {
  const S = window.KavachScanners;
  const I = window.KavachI18n;

  function reply(userText, ctx) {
    const lang = I.getLang();
    const q = (userText || '').trim();
    const lower = q.toLowerCase();

    if (!q) {
      return lang === 'hi'
        ? 'कृपया अपना प्रश्न लिखें या कोई संदिग्ध लिंक/संदेश पेस्ट करें।'
        : 'Please type a security question or paste a suspicious link/SMS message.';
    }

    // 1. If user pastes a URL directly, run live phishing scan right in chat!
    if (/^(https?:\/\/|www\.)\S+$/i.test(q)) {
      const r = S.scanUrl(q);
      if (r) {
        const bullets = r.findings.slice(0, 5).map((f) => `• ${lang === 'hi' ? f.hiTitle : f.enTitle}`).join('\n');
        return lang === 'hi'
          ? `**लिंक विश्लेषण परिणाम:** ${I.verdictLabel(r.level)} (${r.score}/100)\n**डोमेन:** ${r.target}\n\n${bullets || '• कोई बड़ा जोखिम संकेत नहीं मिला।'}\n\n${r.score >= 30 ? '⚠️ **सलाह:** इस लिंक को न खोलें और कभी OTP, बैंक लॉगिन या UPI PIN साझा न करें।' : '✅ लिंक सुरक्षित दिखता है, फिर भी वेबसाइट का असली पता ब्राउज़र में दोबारा जांचें।'}`
          : `**Link Analysis Result:** ${I.verdictLabel(r.level)} (${r.score}/100)\n**Host:** ${r.target}\n\n${bullets || '• No major phishing indicators matched offline rules.'}\n\n${r.score >= 30 ? '⚠️ **Advice:** Do not open this link or enter any OTP, bank login, or UPI PIN.' : '✅ Looks low-risk, though always verify the exact domain before entering sensitive info.'}`;
      }
    }

    // 2. If user pastes a long message (> 45 chars) containing scam cues or URLs, run SMS scam scan!
    if (q.length > 42 && (/(kyc|otp|bijli|challan|click|http|apk|anydesk|refund|lottery|digital arrest|block)/i.test(q))) {
      const r = S.scanMessage(q);
      if (r && (r.findings.length > 0 || r.urls.length > 0)) {
        const bullets = r.findings.slice(0, 5).map((f) => `• ${lang === 'hi' ? f.hiTitle : f.enTitle}`).join('\n');
        return lang === 'hi'
          ? `**संदेश जांच परिणाम:** ${I.verdictLabel(r.level)} (${r.score}/100)\n\n${bullets}\n\n${r.score >= 30 ? '🚨 **कदम:**\n1. संदेश के किसी भी लिंक पर क्लिक न करें।\n2. भेजने वाले को ब्लॉक व रिपोर्ट करें।\n3. अगर पैसे कट गए हों या OTP दिया हो तो तुरंत **1930** पर कॉल करें या cybercrime.gov.in पर शिकायत दर्ज करें।' : 'ℹ️ फिर भी किसी भी बैंक अनुरोध की पुष्टि सीधे आधिकारिक ऐप या बैंक नंबर से करें।'}`
          : `**Message Analysis Result:** ${I.verdictLabel(r.level)} (${r.score}/100)\n\n${bullets}\n\n${r.score >= 30 ? '🚨 **Next Steps:**\n1. Do not tap any link or install any APK from this message.\n2. Block and report the sender.\n3. If money was lost or an OTP was shared in India, immediately call **1930** or visit cybercrime.gov.in.' : 'ℹ️ Always confirm financial requests directly through the official app or helpline.'}`;
      }
    }

    // 3. Audit my latest scans / risk summary
    if (/(audit|summary|status|score|latest|recent|history|report|सारांश|स्कोर|ताज़ा|जांच|रिपोर्ट)/i.test(lower)) {
      const hist = ctx.history || [];
      const quar = ctx.quarantine || [];
      const risky = hist.filter((h) => h.score >= 52);
      const top = hist.slice().sort((a, b) => b.score - a.score)[0];
      if (hist.length === 0) {
        return lang === 'hi'
          ? 'अभी कोई स्कैन इतिहास उपलब्ध नहीं है। शुरुआत करने के लिए:\n1. **फ़ाइल स्कैनर** में कोई फ़ाइल जांचें या EICAR टेस्ट चलाएं।\n2. **फ़िशिंग व लिंक** में कोई संदिग्ध URL या SMS पेस्ट करें।\n3. **APK व अनुमतियाँ** से इंस्टॉल किए गए ऐप्स या कोई `.apk` फ़ाइल जांचें।'
          : 'You have not run any scans yet. To build a live security report:\n1. Open **File Scanner** and check a file or run the safe EICAR test.\n2. Use **Phishing & Links** to inspect a suspicious URL or SMS.\n3. Use **APK & Permissions** to audit installed Android apps or an `.apk` file.';
      }
      const topLine = top
        ? (lang === 'hi'
          ? `सबसे बड़ा जोखिम: **${top.target}** (${top.score}/100 — ${I.verdictLabel(top.level)})`
          : `Highest-risk finding: **${top.target}** (${top.score}/100 — ${I.verdictLabel(top.level)})`)
        : '';
      return lang === 'hi'
        ? `**लाइव सुरक्षा ऑडिट (डिवाइस स्कोर: ${ctx.shieldScore}/100)**\n• कुल स्कैन: ${hist.length}\n• उच्च-जोखिम आइटम: ${risky.length}\n• क्वारंटाइन में: ${quar.length}\n• ब्लॉक किए गए हैश: ${(ctx.blocklist || []).length}\n\n${topLine}\n\n${risky.length > 0 ? '**सलाह:**\n1. उच्च-जोखिम आइटम को **इतिहास व क्वारंटाइन** में जोड़ें।\n2. अगर वह कोई असली फ़ाइल है तो Files/Downloads से हटाएं।\n3. अगर वह कोई ऐप है तो Android Settings से तुरंत अनइंस्टॉल करें।' : '✅ कोई सक्रिय गंभीर खतरा नहीं मिला। Google Play Protect चालू रखें और अनजान APK इंस्टॉल न करें।'}`
        : `**Live Security Audit (Shield Score: ${ctx.shieldScore}/100)**\n• Total scans: ${hist.length}\n• High-risk items: ${risky.length}\n• Quarantined records: ${quar.length}\n• Blocked SHA-256 hashes: ${(ctx.blocklist || []).length}\n\n${topLine}\n\n${risky.length > 0 ? '**Recommended Actions:**\n1. Quarantine flagged records inside **History & Vault**.\n2. Manually delete the real file from Downloads/Files.\n3. Uninstall flagged Android apps via System Settings and review Accessibility access.' : '✅ No critical threats remain active. Keep Google Play Protect enabled and avoid sideloading unknown APKs.'}`;
    }

    // 4. Clicked KYC / phishing link / lost money
    if (/(kyc|click|clicked|phish|scam|fraud|lost money|otp|क्लिक|ठगी|पैसे|ओटीपी)/i.test(lower)) {
      return lang === 'hi'
        ? '**अगर आपने संदिग्ध KYC/फ़िशिंग लिंक पर क्लिक कर दिया है:**\n1. **तुरंत इंटरनेट बंद करें** (Airplane Mode) ताकि संदिग्ध ऐप या स्क्रिप्ट डेटा न भेज सके।\n2. **अगर कोई `.apk` डाउनलोड हुई हो तो इंस्टॉल न करें** — तुरंत Downloads से हटा दें।\n3. **बैंक पासवर्ड, UPI PIN और Gmail पासवर्ड** किसी सुरक्षित दूसरे फ़ोन से बदलें।\n4. **अगर OTP साझा हुआ या पैसे कट गए हों:**\n   • तुरंत **1930** (राष्ट्रीय साइबर क्राइम हेल्पलाइन) पर कॉल करें।\n   • **cybercrime.gov.in** पर ऑनलाइन शिकायत दर्ज करें।\n   • अपने बैंक को कॉल करके कार्ड/UPI अस्थायी रूप से ब्लॉक करवाएं।'
        : '**If you clicked a suspicious KYC/phishing link:**\n1. **Turn on Airplane Mode** right away if anything auto-downloaded.\n2. **Do NOT install** any `.apk` file downloaded from SMS or WhatsApp — delete it immediately.\n3. **Change passwords & PINs** (bank, UPI, Gmail) from a separate clean device if you typed credentials.\n4. **If an OTP was shared or money was deducted (India):**\n   • Call **1930** (National Cybercrime Helpline) immediately — first 2 hours are critical.\n   • File a report at **cybercrime.gov.in**.\n   • Call your bank helpline to freeze UPI/cards temporarily.';
    }

    // 5. Spyware / stalkerware check
    if (/(spyware|stalker|hacked|hack|track|listen|mic|स्पाईवेयर|हैक|ट्रैक|जासूसी)/i.test(lower)) {
      return lang === 'hi'
        ? '**फ़ोन में स्पाईवेयर / जासूसी जांचने के कदम:**\n1. **Settings → Accessibility (सुगम्यता):** देखें कि कोई अनजान ऐप चालू तो नहीं है — तुरंत बंद करें।\n2. **Settings → Device Admin Apps:** अनजान ऐप्स से एडमिन अधिकार हटाएं।\n3. **Privacy Dashboard:** जांचें कि कौन-से ऐप्स बैकग्राउंड में माइक्रोफ़ोन, कैमरा या लोकेशन उपयोग कर रहे हैं।\n4. **Kavach AI → APK व अनुमतियाँ:** `READ_SMS` + `BIND_ACCESSIBILITY_SERVICE` + `RECORD_AUDIO` वाले ऐप्स देखें।\n5. **Google Play Protect** चलाएं और अज्ञात ऐप्स अनइंस्टॉल करें।'
        : '**How to check your Android phone for spyware:**\n1. **Settings → Accessibility:** Disable any unfamiliar app with screen-control access.\n2. **Settings → Security → Device Admin Apps:** Remove admin access from unknown apps before uninstalling them.\n3. **Privacy Dashboard:** Check unexpected background Microphone, Camera, or Location access.\n4. **Kavach AI → APK & Permissions:** Look for apps combining `BIND_ACCESSIBILITY_SERVICE`, `READ_SMS`, or `RECORD_AUDIO`.\n5. **Run Google Play Protect** and remove sideloaded apps you don\'t recognize. If compromised, back up photos/contacts and perform a factory reset.';
    }

    // 6. APK safety & permissions explanation
    if (/(apk|permission|install|accessibility|sms|overlay|अनुमति|इंस्टॉल)/i.test(lower)) {
      return lang === 'hi'
        ? '**खतरनाक Android अनुमतियों का मतलब:**\n• `BIND_ACCESSIBILITY_SERVICE`: ऐप आपकी स्क्रीन पढ़ सकता है और खुद क्लिक कर सकता है — बैंकिंग ट्रोजन इसका सबसे ज़्यादा दुरुपयोग करते हैं।\n• `READ_SMS / RECEIVE_SMS`: आपके बैंक और लॉगिन OTP पढ़ सकता है।\n• `SYSTEM_ALERT_WINDOW`: बैंक ऐप के ऊपर नकली स्क्रीन (Overlay) दिखाकर PIN चुरा सकता है।\n• `REQUEST_INSTALL_PACKAGES`: चुपचाप दूसरा खतरनाक APK इंस्टॉल करवा सकता है।\n\n**सलाह:** WhatsApp या Telegram से आई किसी भी `.apk` फ़ाइल को पहले यहाँ **फ़ाइल स्कैनर** में जांचें।'
        : '**High-Risk Android Permissions Explained:**\n• `BIND_ACCESSIBILITY_SERVICE`: Lets an app read your screen and tap automatically — heavily abused by banking trojans.\n• `READ_SMS / RECEIVE_SMS`: Lets an app read bank alerts and login OTPs.\n• `SYSTEM_ALERT_WINDOW`: Lets an app draw fake login overlays over real banking apps.\n• `REQUEST_INSTALL_PACKAGES`: Allows installing hidden secondary APKs.\n\n**Tip:** Never install an `.apk` forwarded via WhatsApp/Telegram. Scan it first in **File Scanner** and check that permissions match the app\'s real purpose.';
    }

    // 7. UPI & Bank protection
    if (/(upi|bank|paytm|phonepe|gpay|pin|qr|बैंक|यूपीआई|पिन)/i.test(lower)) {
      return lang === 'hi'
        ? '**UPI और बैंक खाता सुरक्षित रखने के 5 सुनहरे नियम:**\n1. **पैसे लेने (Receive) के लिए कभी UPI PIN नहीं लगता** — केवल पैसे भेजने के लिए लगता है।\n2. अज्ञात व्यक्ति के कहने पर **AnyDesk / TeamViewer** कभी इंस्टॉल न करें।\n3. हमेशा **SIM Lock**, **App Lock** और **2-Factor Authentication (2FA)** चालू रखें।\n4. QR कोड स्कैन करके पैसे प्राप्त होने का दावा हमेशा ठगी होता है।\n5. किसी भी संदिग्ध SMS/लिंक को पहले **फ़िशिंग व लिंक** टैब में जांचें।'
        : '**5 Golden Rules to Protect UPI & Bank Accounts:**\n1. You **never** need to enter your UPI PIN to **receive** money — only to send it.\n2. Never install **AnyDesk / TeamViewer** on someone else\'s phone call.\n3. Enable **SIM PIN lock**, biometric App Lock, and **2-Factor Authentication (2FA)**.\n4. Anyone sending a QR code claiming you will "receive a refund" is attempting a scam.\n5. Paste unknown payment/KYC links into **Phishing & Links** before opening.';
    }

    // 8. EICAR explanation
    if (/(eicar|test|टेस्ट)/i.test(lower)) {
      return lang === 'hi'
        ? '**EICAR** एक पूरी तरह से **सुरक्षित, हानिरहित मानक टेस्ट फ़ाइल** है जिसे दुनिया भर की एंटीवायरस कंपनियाँ यह जांचने के लिए उपयोग करती हैं कि स्कैनर सही काम कर रहा है या नहीं। यह कोई असली वायरस नहीं है।'
        : '**EICAR** is a **100% harmless industry-standard test signature** created to safely verify that antivirus scanners detect threats properly. It does not damage your device or run malicious code.';
    }

    // Default helpful fallback
    return lang === 'hi'
      ? 'मैं ऑफ़लाइन सुरक्षा सलाहकार हूँ। अधिक सटीक मदद के लिए आप:\n• कोई **संदिग्ध लिंक** या **SMS** सीधे यहीं पेस्ट कर सकते हैं।\n• **"मेरे स्कैन की जांच करो"** लिखकर लाइव रिपोर्ट पा सकते हैं।\n• **"KYC लिंक पर क्लिक हुआ"**, **"स्पाईवेयर कैसे जांचें"**, या **"UPI और बैंक सुरक्षा"** पूछ सकते हैं।\n\n*(नोट: मैं बिना इंटरनेट के डिवाइस पर ही सुरक्षित नियम-आधारित विश्लेषण करता हूँ।)*'
      : 'I run completely offline on your device. For the most useful answer, try:\n• Pasting any **suspicious link** or **SMS message** directly into this chat.\n• Asking **"Audit my latest scans"** for a summary of your risk score.\n• Asking about **"Clicked a KYC link"**, **"Check for spyware"**, **"Risky permissions"**, or **"Protect UPI & bank"**.\n\n*(Note: This assistant uses local offline security reasoning — zero data leaves your device.)*';
  }

  return { reply };
})();
