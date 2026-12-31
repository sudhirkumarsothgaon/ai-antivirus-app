/* Kavach AI — Main Application Controller, State Store & Renderers */
(function () {
  'use strict';

  const STORAGE_KEY = 'kavach_ai_state_v1';
  const I = window.KavachI18n;
  const DB = window.KavachDB;
  const S = window.KavachScanners;
  const A = window.KavachAdvisor;

  const isAndroid = () => typeof window.KavachNative === 'object' && window.KavachNative !== null;

  /* ---------------- Safe HTML & Formatting ---------------- */
  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatRichText(raw) {
    // Escape FIRST to eliminate XSS, then apply safe inline bold/code tags
    return esc(raw)
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code class="mono">$1</code>');
  }

  function fmtTime(iso) {
    try {
      const d = new Date(iso);
      return d.toLocaleString(I.getLang() === 'hi' ? 'hi-IN' : 'en-IN', {
        month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
      });
    } catch (_) {
      return '';
    }
  }

  function badgeClass(levelOrSev) {
    if (levelOrSev === 'critical' || levelOrSev === 'high') return 'badge-danger';
    if (levelOrSev === 'suspicious' || levelOrSev === 'medium') return 'badge-warn';
    if (levelOrSev === 'info') return 'badge-info';
    if (levelOrSev === 'low') return 'badge-neutral';
    return 'badge-safe';
  }

  function meterClass(score) {
    if (score >= 52) return 'danger';
    if (score >= 28) return 'warn';
    return 'safe';
  }

  function typeIconLabel(type) {
    const map = { file: 'FILE', apk: 'APK', hash: 'SHA256', url: 'URL', sms: 'SMS', app: 'APP' };
    return map[type] || 'SCAN';
  }

  /* ---------------- State Store ---------------- */
  const defaultState = {
    lang: 'en',
    theme: 'dark',
    view: 'dashboard',
    urlTab: 'link',
    appsTab: 'installed',
    vaultTab: 'history',
    history: [],
    quarantine: [],
    blocklist: [],
    chat: [],
    installedApps: [],
    appsFilterRisky: false,
    appsQuery: ''
  };

  let state = loadState();
  let lastFileResult = null;
  let lastUrlResult = null;
  let lastSmsResult = null;
  let lastPermResult = null;
  let isScanning = false;

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return Object.assign({}, defaultState);
      const parsed = JSON.parse(raw);
      return Object.assign({}, defaultState, parsed, {
        history: Array.isArray(parsed.history) ? parsed.history : [],
        quarantine: Array.isArray(parsed.quarantine) ? parsed.quarantine : [],
        blocklist: Array.isArray(parsed.blocklist) ? parsed.blocklist : [],
        chat: Array.isArray(parsed.chat) ? parsed.chat : [],
        installedApps: Array.isArray(parsed.installedApps) ? parsed.installedApps : []
      });
    } catch (_) {
      return Object.assign({}, defaultState);
    }
  }

  function saveState() {
    try {
      const persist = {
        lang: state.lang,
        theme: state.theme,
        history: state.history.slice(0, 120),
        quarantine: state.quarantine.slice(0, 120),
        blocklist: state.blocklist.slice(0, 200),
        chat: state.chat.slice(-40)
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(persist));
    } catch (_) {
      // Ignore quota errors
    }
  }

  function computeShieldScore() {
    const quarantinedIds = new Set(state.quarantine.map((q) => q.sourceId));
    const active = state.history.filter((h) => !quarantinedIds.has(h.id));
    let penalty = 0;
    for (const h of active) {
      if (h.score >= 75) penalty += 22;
      else if (h.score >= 52) penalty += 14;
      else if (h.score >= 28) penalty += 6;
    }
    return Math.max(12, Math.min(100, 100 - Math.min(penalty, 88)));
  }

  function isQuarantined(item) {
    if (!item) return false;
    return state.quarantine.some((q) => q.sourceId === item.id || (item.hash && q.hash === item.hash));
  }

  function recordScan(result) {
    if (!result) return;
    const summary = {
      id: result.id,
      type: result.type,
      target: result.target,
      hash: result.hash || '',
      score: result.score,
      level: result.level,
      findingsCount: (result.findings || []).length,
      findings: (result.findings || []).slice(0, 12),
      timestamp: result.timestamp || new Date().toISOString()
    };
    state.history.unshift(summary);
    if (state.history.length > 120) state.history.length = 120;
    saveState();
    updateBadges();
  }

  function quarantineItem(item) {
    if (!item || isQuarantined(item)) return;
    state.quarantine.unshift({
      id: 'q_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
      sourceId: item.id,
      type: item.type,
      target: item.target,
      hash: item.hash || '',
      score: item.score,
      level: item.level,
      quarantinedAt: new Date().toISOString()
    });
    if (item.hash && !state.blocklist.some((b) => b.hash === item.hash)) {
      state.blocklist.unshift({
        hash: item.hash,
        label: item.target,
        addedAt: new Date().toISOString()
      });
    }
    saveState();
    updateBadges();
    showToast(I.t('toastQuarantined'), 'warn');
    render();
  }

  /* ---------------- UI Helpers ---------------- */
  function showToast(msg, tone = 'safe') {
    const host = document.getElementById('toastHost');
    if (!host) return;
    while (host.children.length >= 1) {
      host.firstChild.remove();
    }
    const el = document.createElement('div');
    el.className = `toast ${tone}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s ease';
      setTimeout(() => el.remove(), 260);
    }, 2600);
  }

  function updateBadges() {
    const count = state.quarantine.length;
    const sideBadge = document.getElementById('sideVaultBadge');
    const mobBadge = document.getElementById('mobileVaultBadge');
    [sideBadge, mobBadge].forEach((b) => {
      if (!b) return;
      b.textContent = String(count);
      b.hidden = count === 0;
    });
  }

  function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
    const sun = document.getElementById('themeIconSun');
    const moon = document.getElementById('themeIconMoon');
    if (sun && moon) {
      sun.hidden = state.theme === 'light';
      moon.hidden = state.theme !== 'light';
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', state.theme === 'light' ? '#f3f6f4' : '#0e1915');
  }

  function navigate(view) {
    state.view = view;
    document.querySelectorAll('[data-view]').forEach((btn) => {
      if (btn.classList.contains('nav-item') || btn.classList.contains('bnav-item')) {
        btn.classList.toggle('active', btn.getAttribute('data-view') === view);
      }
    });
    render();
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  function askAdvisorWith(promptText) {
    if (!promptText) return;
    ensureChatWelcome();
    state.chat.push({ role: 'user', text: promptText, ts: new Date().toISOString() });
    const ctx = {
      history: state.history,
      quarantine: state.quarantine,
      blocklist: state.blocklist,
      shieldScore: computeShieldScore()
    };
    const resp = A.reply(promptText, ctx);
    state.chat.push({ role: 'ai', text: resp, ts: new Date().toISOString() });
    saveState();
    navigate('advisor');
    setTimeout(() => {
      const box = document.getElementById('advisorMessages');
      if (box) box.scrollTop = box.scrollHeight;
    }, 40);
  }

  function ensureChatWelcome() {
    if (state.chat.length === 0) {
      state.chat.push({ role: 'ai', text: I.t('advisorWelcome'), ts: new Date().toISOString() });
    }
  }

  /* ---------------- Export & Print Reports ---------------- */
  function saveTextFile(fileName, content, mimeType) {
    if (isAndroid() && typeof window.KavachNative.saveFile === 'function') {
      window.KavachNative.saveFile(fileName, content);
      showToast(I.t('toastSavedAndroid'), 'safe');
      return;
    }
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { a.remove(); URL.revokeObjectURL(url); }, 250);
    showToast(I.t('toastExported'), 'safe');
  }

  function exportJson() {
    const payload = {
      app: 'Kavach AI Antivirus',
      dbVersion: DB.DB_VERSION,
      generatedAt: new Date().toISOString(),
      shieldScore: computeShieldScore(),
      summary: {
        totalScans: state.history.length,
        flaggedHigh: state.history.filter((h) => h.score >= 52).length,
        quarantined: state.quarantine.length,
        blockedHashes: state.blocklist.length
      },
      history: state.history,
      quarantine: state.quarantine,
      blocklist: state.blocklist
    };
    saveTextFile(`Kavach_Security_Report_${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(payload, null, 2), 'application/json');
  }

  function exportCsv() {
    const csvCell = (v) => `"${String(v == null ? '' : v).replace(/"/g, '""')}"`;
    const rows = [['Timestamp', 'Type', 'Target', 'Score', 'Verdict', 'Findings', 'SHA256', 'Quarantined']];
    state.history.forEach((h) => {
      rows.push([h.timestamp, h.type, h.target, h.score, I.verdictLabel(h.level), h.findingsCount, h.hash || '', isQuarantined(h) ? 'YES' : 'NO']);
    });
    const csv = '\uFEFF' + rows.map((r) => r.map(csvCell).join(',')).join('\r\n');
    saveTextFile(`Kavach_Scan_History_${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8');
  }

  function printPdfReport() {
    const root = document.getElementById('printReportRoot');
    if (!root) return;
    const score = computeShieldScore();
    const rowsHtml = state.history.slice(0, 60).map((h) => `
      <tr>
        <td>${esc(fmtTime(h.timestamp))}</td>
        <td>${esc(typeIconLabel(h.type))}</td>
        <td>${esc(h.target)}</td>
        <td>${h.score}/100 (${esc(I.verdictLabel(h.level))})</td>
        <td>${h.hash ? esc(h.hash.slice(0, 18) + '…') : '—'}</td>
        <td>${isQuarantined(h) ? 'YES' : 'NO'}</td>
      </tr>`).join('');
    root.innerHTML = `
      <div class="print-report">
        <h1>Kavach AI Antivirus — Security Audit Report</h1>
        <p>Generated: ${esc(new Date().toLocaleString())} &nbsp;|&nbsp; Engine DB: ${esc(DB.DB_VERSION)} &nbsp;|&nbsp; Shield Score: <strong>${score}/100</strong></p>
        <p>Total Scans: ${state.history.length} &nbsp;|&nbsp; Flagged Risks (≥52): ${state.history.filter((h) => h.score >= 52).length} &nbsp;|&nbsp; Quarantined: ${state.quarantine.length} &nbsp;|&nbsp; Blocked Hashes: ${state.blocklist.length}</p>
        <h2>Scan History</h2>
        <table>
          <thead><tr><th>Time</th><th>Type</th><th>Target</th><th>Risk</th><th>SHA-256</th><th>Quarantined</th></tr></thead>
          <tbody>${rowsHtml || '<tr><td colspan="6">No scans recorded.</td></tr>'}</tbody>
        </table>
        <h2>Note</h2>
        <p>All analysis was performed 100% locally offline on the device. For real-time OS protection, keep Google Play Protect active.</p>
      </div>`;
    if (isAndroid() && typeof window.KavachNative.printReport === 'function') {
      window.KavachNative.printReport();
    } else {
      window.print();
    }
  }

  /* ---------------- Shared Result Card Renderer ---------------- */
  function renderFindingsList(findings) {
    const lang = I.getLang();
    if (!findings || findings.length === 0) {
      return `<p class="text-muted mt-12">${esc(I.t('noFindings'))}</p>`;
    }
    return `
      <ul class="finding-list">
        ${findings.map((f) => `
          <li class="finding-item">
            <div>
              <div class="finding-item-title">${esc(lang === 'hi' ? (f.hiTitle || f.enTitle) : f.enTitle)}</div>
              <div class="finding-item-desc">${esc(lang === 'hi' ? (f.hiDesc || f.enDesc) : f.enDesc)}</div>
            </div>
            <span class="badge ${badgeClass(f.severity)}">${esc(I.sevLabel(f.severity))}</span>
          </li>`).join('')}
      </ul>`;
  }

  function renderResultPanel(res, opts = {}) {
    if (!res) return '';
    const lang = I.getLang();
    const mc = meterClass(res.score);
    const quar = isQuarantined(res);
    const kvs = [];
    if (res.sizeLabel) kvs.push({ k: I.t('fileSize'), v: res.sizeLabel });
    if (typeof res.entropy === 'number') kvs.push({ k: I.t('entropy'), v: `${res.entropy} / 8.00` });
    if (res.headerType) kvs.push({ k: I.t('detectedType'), v: res.headerType });
    if (res.apkDetails) kvs.push({ k: 'APK', v: `${res.apkDetails.permissions.length} perms • ${res.apkDetails.dexCount} DEX` });

    const advisorPrompt = lang === 'hi'
      ? `इस स्कैन परिणाम को समझाओ और समाधान बताओ: ${res.target} (${res.score}/100, ${I.verdictLabel(res.level)})`
      : `Explain this scan result and what I should do: ${res.target} (${res.score}/100, ${I.verdictLabel(res.level)})`;

    return `
      <section class="result-panel" id="${esc(opts.id || 'scanResultPanel')}">
        <div class="result-top">
          <div style="min-width:0;flex:1">
            <div class="result-target">${esc(res.target)}</div>
            ${res.hash ? `<div class="result-sub">${esc(I.t('sha256'))}: ${esc(res.hash)}</div>` : ''}
            ${res.fullUrl && res.fullUrl !== res.target ? `<div class="result-sub">${esc(res.fullUrl)}</div>` : ''}
          </div>
          <span class="badge ${badgeClass(res.level)}" style="font-size:0.84rem;padding:5px 12px">${esc(I.verdictLabel(res.level))} • ${res.score}/100</span>
        </div>

        <div class="flex-wrap" style="justify-content:space-between;font-size:0.8rem;color:var(--text-muted)">
          <span>${esc(I.t('riskScore'))}</span>
          <strong class="mono">${res.score} / 100</strong>
        </div>
        <div class="risk-meter"><div class="risk-meter-fill ${mc}" style="width:${Math.max(res.score, 4)}%"></div></div>

        ${kvs.length > 0 ? `
          <div class="detail-grid">
            ${kvs.map((x) => `<div class="detail-kv"><div class="detail-k">${esc(x.k)}</div><div class="detail-v">${esc(x.v)}</div></div>`).join('')}
          </div>` : ''}

        ${res.apkDetails && res.apkDetails.permissions.length > 0 ? `
          <div class="mt-12">
            <div class="field-label">AndroidManifest.xml Permissions</div>
            <div class="perm-grid">
              ${res.apkDetails.permissions.slice(0, 24).map((p) => {
                const short = p.split('.').pop();
                const info = DB.ANDROID_PERMISSIONS[p];
                const cls = info ? (info.level === 'high' ? 'high' : info.level === 'medium' ? 'medium' : '') : '';
                return `<span class="perm-tag ${cls}">${esc(short)}</span>`;
              }).join('')}
            </div>
          </div>` : ''}

        ${res.urls && res.urls.length > 0 ? `
          <div class="mt-12">
            <div class="field-label">${esc(I.t('extractedUrls'))}</div>
            <div class="stack-sm">
              ${res.urls.map((u) => `
                <div class="record-item">
                  <div class="record-main"><div class="record-title mono" style="font-size:0.82rem">${esc(u.fullUrl)}</div></div>
                  <span class="badge ${badgeClass(u.level)}">${esc(I.verdictLabel(u.level))} • ${u.score}</span>
                </div>`).join('')}
            </div>
          </div>` : ''}

        ${res.phones && res.phones.length > 0 ? `
          <div class="mt-12">
            <div class="field-label">${esc(I.t('extractedPhones'))}</div>
            <div class="perm-grid">${res.phones.map((p) => `<span class="perm-tag medium">${esc(p)}</span>`).join('')}</div>
          </div>` : ''}

        <div class="mt-16">
          <div class="field-label">${esc(I.t('findingsTitle'))}</div>
          ${renderFindingsList(res.findings)}
        </div>

        ${(res.type === 'file' || res.type === 'apk') && res.score >= 28 ? `
          <div class="notice-bar warn mt-12">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v4M12 17h.01"/><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/></svg>
            <span>${esc(I.t('quarantineNote'))}</span>
          </div>` : ''}

        <div class="result-actions">
          <button class="btn ${quar ? '' : 'btn-warn'} btn-sm" type="button" data-action="quarantine" data-kind="${esc(opts.kind || '')}" ${quar ? 'disabled' : ''}>
            ${esc(quar ? I.t('btnAlreadyQuarantined') : I.t('btnQuarantine'))}
          </button>
          <button class="btn btn-primary btn-sm" type="button" data-action="ask-advisor" data-prompt="${esc(advisorPrompt)}">
            ${esc(I.t('btnAskAdvisor'))}
          </button>
          ${res.hash ? `<button class="btn btn-sm" type="button" data-action="copy" data-text="${esc(res.hash)}">Copy SHA-256</button>` : ''}
          <button class="btn btn-ghost btn-sm" type="button" data-action="clear-result" data-kind="${esc(opts.kind || '')}">${esc(I.t('btnClearResult'))}</button>
        </div>
      </section>`;
  }

  /* ---------------- View Renderers ---------------- */
  function renderDashboard() {
    const score = computeShieldScore();
    const circ = 2 * Math.PI * 76;
    const offset = circ - (score / 100) * circ;
    const ringColor = score >= 80 ? 'var(--safe)' : score >= 55 ? 'var(--warn)' : 'var(--danger)';
    const statusTitle = score >= 80 ? I.t('statusProtected') : score >= 55 ? I.t('statusCaution') : I.t('statusRisk');
    const statusDesc = score >= 80 ? I.t('statusDescProtected') : score >= 55 ? I.t('statusDescCaution') : I.t('statusDescRisk');
    const flaggedCount = state.history.filter((h) => h.score >= 28).length;
    const recent = state.history.slice(0, 5);

    return `
      <div class="page-header">
        <div>
          <h1>${esc(I.t('overviewTitle'))}</h1>
          <p class="page-sub">${esc(I.t('overviewSub'))}</p>
        </div>
        <button class="btn btn-sm" type="button" id="dashExportBtn">${esc(I.t('btnExportReport'))}</button>
      </div>

      <section class="hero-shield" aria-label="Security Shield Status">
        <div class="score-ring-wrap">
          <svg class="score-ring-svg" viewBox="0 0 180 180">
            <circle class="score-ring-bg" cx="90" cy="90" r="76" />
            <circle class="score-ring-fg" cx="90" cy="90" r="76"
              stroke-dasharray="${circ.toFixed(2)}"
              stroke-dashoffset="${offset.toFixed(2)}"
              style="stroke:${ringColor}" />
          </svg>
          <div class="score-center">
            <span class="score-num" id="shieldScoreNum">${score}</span>
            <span class="score-label">${esc(I.t('scoreLabel'))}</span>
          </div>
        </div>
        <div class="hero-body">
          <h2>${esc(statusTitle)}</h2>
          <p>${esc(statusDesc)}</p>
          <div class="hero-actions">
            <button class="btn btn-primary" type="button" data-go="files" id="dashScanFileBtn">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
              ${esc(I.t('btnScanFile'))}
            </button>
            <button class="btn" type="button" data-go="url" id="dashCheckUrlBtn">${esc(I.t('btnCheckLink'))}</button>
            <button class="btn" type="button" data-go="apps" id="dashScanAppsBtn">${esc(I.t('btnScanApps'))}</button>
          </div>
        </div>
      </section>

      <div class="metrics-row">
        <div class="metric-tile"><div class="metric-label">${esc(I.t('metricScans'))}</div><div class="metric-val">${state.history.length}</div></div>
        <div class="metric-tile"><div class="metric-label">${esc(I.t('metricThreats'))}</div><div class="metric-val ${flaggedCount > 0 ? 'danger' : 'safe'}">${flaggedCount}</div></div>
        <div class="metric-tile"><div class="metric-label">${esc(I.t('metricQuarantine'))}</div><div class="metric-val ${state.quarantine.length > 0 ? 'warn' : ''}">${state.quarantine.length}</div></div>
        <div class="metric-tile"><div class="metric-label">${esc(I.t('metricBlocklist'))}</div><div class="metric-val">${state.blocklist.length}</div></div>
      </div>

      <div class="notice-bar">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
        <span>${esc(I.t('honestBanner'))}</span>
      </div>

      <div class="surface-header mt-16"><h2 class="surface-title">${esc(I.t('quickTools'))}</h2></div>
      <div class="tools-grid">
        <button class="tool-row" type="button" data-go="files">
          <span class="tool-row-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><circle cx="11.5" cy="14.5" r="2.5"/></svg></span>
          <span><div class="tool-row-title">${esc(I.t('navFiles'))}</div><div class="tool-row-desc">${esc(I.t('toolFilesDesc'))}</div></span>
        </button>
        <button class="tool-row" type="button" data-go="url">
          <span class="tool-row-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></span>
          <span><div class="tool-row-title">${esc(I.t('navUrl'))}</div><div class="tool-row-desc">${esc(I.t('toolUrlDesc'))}</div></span>
        </button>
        <button class="tool-row" type="button" data-go="apps">
          <span class="tool-row-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg></span>
          <span><div class="tool-row-title">${esc(I.t('navApps'))}</div><div class="tool-row-desc">${esc(I.t('toolAppsDesc'))}</div></span>
        </button>
        <button class="tool-row" type="button" data-go="advisor">
          <span class="tool-row-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg></span>
          <span><div class="tool-row-title">${esc(I.t('navAdvisor'))}</div><div class="tool-row-desc">${esc(I.t('toolAdvisorDesc'))}</div></span>
        </button>
      </div>

      <section class="surface">
        <div class="surface-header">
          <h2 class="surface-title">${esc(I.t('recentActivity'))}</h2>
          <button class="btn btn-ghost btn-sm" type="button" data-go="vault">${esc(I.t('viewAllVault'))} →</button>
        </div>
        ${recent.length === 0 ? `<div class="empty-state"><p>${esc(I.t('noScansYet'))}</p></div>` : `
          <div class="record-list">
            ${recent.map((h) => `
              <div class="record-item">
                <div class="record-main">
                  <div class="record-title">${esc(h.target)}</div>
                  <div class="record-meta">${esc(typeIconLabel(h.type))} • ${esc(fmtTime(h.timestamp))}</div>
                </div>
                <div class="record-right">
                  <span class="badge ${badgeClass(h.level)}">${esc(I.verdictLabel(h.level))} • ${h.score}</span>
                </div>
              </div>`).join('')}
          </div>`}
      </section>`;
  }

  function renderFiles() {
    return `
      <div class="page-header">
        <div>
          <h1>${esc(I.t('filesTitle'))}</h1>
          <p class="page-sub">${esc(I.t('filesSub'))}</p>
        </div>
      </div>

      <section class="surface">
        <input type="file" id="fileScanInput" hidden />
        <div class="dropzone" id="fileDropzone" role="button" tabindex="0" aria-label="Select file to scan">
          <div class="dropzone-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
          </div>
          <h3>${esc(I.t('dropTitle'))}</h3>
          <p>${esc(I.t('dropHint'))}</p>
        </div>

        <div class="chip-row mt-12">
          <button class="chip" type="button" id="btnSampleEicar">${esc(I.t('btnTestEicar'))}</button>
          <button class="chip" type="button" id="btnSampleScript">${esc(I.t('btnTestScript'))}</button>
          <button class="chip" type="button" id="btnSampleClean">${esc(I.t('btnTestClean'))}</button>
        </div>

        ${isScanning ? `
          <div class="scan-progress">
            <div class="text-muted">${esc(I.t('scanningLabel'))}</div>
            <div class="scan-bar"><div class="scan-bar-fill" style="width:72%"></div></div>
          </div>` : ''}
      </section>

      ${renderResultPanel(lastFileResult, { id: 'fileResultPanel', kind: 'file' })}

      <section class="surface mt-16">
        <h2 class="surface-title mb-12">${esc(I.t('hashLookupTitle'))}</h2>
        <div class="input-row">
          <input class="input mono" id="hashLookupInput" type="text" maxlength="64" placeholder="${esc(I.t('hashPlaceholder'))}" />
          <button class="btn" type="button" id="btnCheckHash">${esc(I.t('btnCheckHash'))}</button>
        </div>
      </section>`;
  }

  function renderUrl() {
    const isLink = state.urlTab === 'link';
    return `
      <div class="page-header">
        <div>
          <h1>${esc(I.t('urlTitle'))}</h1>
          <p class="page-sub">${esc(I.t('urlSub'))}</p>
        </div>
      </div>

      <div class="seg-tabs" role="tablist">
        <button class="seg-tab ${isLink ? 'active' : ''}" type="button" data-urltab="link" id="tabUrlLink">${esc(I.t('tabLink'))}</button>
        <button class="seg-tab ${!isLink ? 'active' : ''}" type="button" data-urltab="sms" id="tabUrlSms">${esc(I.t('tabSms'))}</button>
      </div>

      ${isLink ? `
        <section class="surface">
          <label class="field-label" for="urlCheckInput">${esc(I.t('tabLink'))}</label>
          <div class="input-row">
            <input class="input" id="urlCheckInput" type="url" placeholder="${esc(I.t('urlPlaceholder'))}" />
            <button class="btn btn-primary" type="button" id="btnAnalyzeUrl">${esc(I.t('btnAnalyzeUrl'))}</button>
          </div>
          <div class="chip-row">
            <span class="text-dim" style="align-self:center;margin-right:4px">${esc(I.t('trySamples'))}</span>
            <button class="chip" type="button" data-sample-url="http://sbi-kyc-update-alert.xyz/verify/otp">Fake SBI KYC</button>
            <button class="chip" type="button" data-sample-url="https://xn--pypl-4ve.top/login">Punycode Trap</button>
            <button class="chip" type="button" data-sample-url="http://198.51.100.24/rto-challan.apk">IP + APK Link</button>
            <button class="chip" type="button" data-sample-url="https://sbi.co.in">Official SBI</button>
          </div>
        </section>
        ${renderResultPanel(lastUrlResult, { id: 'urlResultPanel', kind: 'url' })}
      ` : `
        <section class="surface">
          <label class="field-label" for="smsCheckInput">${esc(I.t('smsLabel'))}</label>
          <textarea class="textarea" id="smsCheckInput" placeholder="${esc(I.t('smsPlaceholder'))}"></textarea>
          <div class="flex-wrap mt-12" style="justify-content:space-between">
            <div class="chip-row" style="margin:0">
              <button class="chip" type="button" data-sample-sms="electricity">Bijli Bill Scam</button>
              <button class="chip" type="button" data-sample-sms="challan">Fake e-Challan APK</button>
              <button class="chip" type="button" data-sample-sms="arrest">Digital Arrest</button>
            </div>
            <button class="btn btn-primary" type="button" id="btnAnalyzeSms">${esc(I.t('btnAnalyzeSms'))}</button>
          </div>
        </section>
        ${renderResultPanel(lastSmsResult, { id: 'smsResultPanel', kind: 'sms' })}
      `}

      <div class="notice-bar warn mt-16">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l7 4v6c0 5-3.5 9.2-7 10-3.5-.8-7-5-7-10V6l7-4z"/></svg>
        <span>${esc(I.t('indiaHelpNote'))}</span>
      </div>`;
  }

  function renderApps() {
    const tab = state.appsTab;
    const androidEnv = isAndroid();
    const q = (state.appsQuery || '').trim().toLowerCase();
    const appsFiltered = state.installedApps.filter((a) => {
      if (state.appsFilterRisky && a.score < 28) return false;
      if (q && !a.target.toLowerCase().includes(q) && !a.pkgName.toLowerCase().includes(q)) return false;
      return true;
    });

    return `
      <div class="page-header">
        <div>
          <h1>${esc(I.t('appsTitle'))}</h1>
          <p class="page-sub">${esc(I.t('appsSub'))}</p>
        </div>
      </div>

      <div class="seg-tabs" role="tablist">
        <button class="seg-tab ${tab === 'installed' ? 'active' : ''}" type="button" data-appstab="installed">${esc(I.t('tabInstalled'))}</button>
        <button class="seg-tab ${tab === 'apk' ? 'active' : ''}" type="button" data-appstab="apk">${esc(I.t('tabApkFile'))}</button>
        <button class="seg-tab ${tab === 'manual' ? 'active' : ''}" type="button" data-appstab="manual">${esc(I.t('tabManualPerms'))}</button>
      </div>

      ${tab === 'installed' ? `
        <section class="surface">
          <div class="notice-bar ${androidEnv ? '' : 'warn'}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
            <span>${esc(androidEnv ? I.t('installedAndroidNotice') : I.t('installedWebNotice'))}</span>
          </div>
          <div class="flex-wrap" style="justify-content:space-between">
            ${androidEnv
              ? `<button class="btn btn-primary" type="button" id="btnScanInstalledApps">${esc(I.t('btnScanInstalled'))}</button>`
              : `<button class="btn btn-primary" type="button" id="btnGoManualPresets">${esc(I.t('samplePresets'))}</button>`}
            ${state.installedApps.length > 0 ? `
              <div class="flex-wrap">
                <button class="chip ${!state.appsFilterRisky ? 'active' : ''}" type="button" id="btnFilterAllApps" style="${!state.appsFilterRisky ? 'border-color:var(--accent);color:var(--accent)' : ''}">${esc(I.t('filterAll'))} (${state.installedApps.length})</button>
                <button class="chip" type="button" id="btnFilterRiskyApps" style="${state.appsFilterRisky ? 'border-color:var(--danger);color:var(--danger)' : ''}">${esc(I.t('filterRisky'))} (${state.installedApps.filter((a) => a.score >= 28).length})</button>
              </div>` : ''}
          </div>
          ${state.installedApps.length > 0 ? `
            <input class="input mt-12" id="appsSearchInput" type="search" value="${esc(state.appsQuery)}" placeholder="${esc(I.t('searchAppsPlaceholder'))}" />
            <div class="stack-sm mt-12">
              ${appsFiltered.map((app) => `
                <div class="app-row">
                  <div class="app-row-top">
                    <div style="min-width:0;flex:1">
                      <div class="app-name">${esc(app.target)} ${app.versionName ? `<span class="text-dim" style="font-weight:400">v${esc(app.versionName)}</span>` : ''}</div>
                      <div class="app-pkg">${esc(app.pkgName)}</div>
                    </div>
                    <div class="flex-wrap">
                      <span class="badge ${badgeClass(app.level)}">${esc(I.verdictLabel(app.level))} • ${app.score}</span>
                      ${androidEnv ? `<button class="btn btn-sm" type="button" data-open-pkg="${esc(app.pkgName)}">${esc(I.t('btnOpenSettings'))}</button>` : ''}
                    </div>
                  </div>
                  ${app.combos.length > 0 ? `<div class="mt-12 text-muted" style="color:var(--danger);font-weight:600">${esc(app.combos.map((c) => I.getLang() === 'hi' ? c.hiTitle : c.enTitle).join(' • '))}</div>` : ''}
                  <div class="perm-grid">
                    ${app.permissions.slice(0, 12).map((p) => `<span class="perm-tag ${p.level === 'high' ? 'high' : p.level === 'medium' ? 'medium' : ''}">${esc(p.short)}</span>`).join('')}
                  </div>
                </div>`).join('')}
            </div>` : ''}
        </section>` : ''}

      ${tab === 'apk' ? `
        <section class="surface">
          <input type="file" id="apkScanInput" accept=".apk,.zip" hidden />
          <div class="dropzone" id="apkDropzone" role="button" tabindex="0">
            <div class="dropzone-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="3"/><path d="M9 9h6M9 13h6M9 17h4"/></svg>
            </div>
            <h3>${esc(I.t('apkDropTitle'))}</h3>
            <p>${esc(I.t('apkDropHint'))}</p>
          </div>
        </section>
        ${renderResultPanel(lastFileResult && lastFileResult.type === 'apk' ? lastFileResult : null, { id: 'apkResultPanel', kind: 'file' })}` : ''}

      ${tab === 'manual' ? `
        <section class="surface">
          <div class="chip-row mb-12" style="margin-top:0">
            <span class="text-dim" style="align-self:center;margin-right:4px">${esc(I.t('samplePresets'))}</span>
            ${DB.DEMO_APP_PRESETS.map((p) => `<button class="chip" type="button" data-preset-id="${esc(p.id)}">${esc(p.label)}</button>`).join('')}
          </div>
          <label class="field-label" for="manualAppName">${esc(I.t('manualAppLabel'))}</label>
          <input class="input mb-12" id="manualAppName" type="text" placeholder="e.g., Suspicious App" />
          <label class="field-label" for="manualPermsInput">${esc(I.t('manualPermsLabel'))}</label>
          <textarea class="textarea mono" id="manualPermsInput" placeholder="${esc(I.t('manualPermsPlaceholder'))}"></textarea>
          <div class="mt-12"><button class="btn btn-primary" type="button" id="btnAnalyzePerms">${esc(I.t('btnAnalyzePerms'))}</button></div>
        </section>
        ${renderResultPanel(lastPermResult, { id: 'permResultPanel', kind: 'perm' })}` : ''}`;
  }

  function renderVault() {
    const tab = state.vaultTab;
    return `
      <div class="page-header">
        <div>
          <h1>${esc(I.t('vaultTitle'))}</h1>
          <p class="page-sub">${esc(I.t('vaultSub'))}</p>
        </div>
        <div class="flex-wrap">
          <button class="btn btn-sm" type="button" id="btnExportJson">${esc(I.t('btnExportJson'))}</button>
          <button class="btn btn-sm" type="button" id="btnExportCsv">${esc(I.t('btnExportCsv'))}</button>
          <button class="btn btn-primary btn-sm" type="button" id="btnPrintPdf">${esc(I.t('btnPrintPdf'))}</button>
        </div>
      </div>

      <div class="seg-tabs" role="tablist">
        <button class="seg-tab ${tab === 'history' ? 'active' : ''}" type="button" data-vaulttab="history">${esc(I.t('tabHistory'))} (${state.history.length})</button>
        <button class="seg-tab ${tab === 'quarantine' ? 'active' : ''}" type="button" data-vaulttab="quarantine">${esc(I.t('tabQuarantine'))} (${state.quarantine.length})</button>
        <button class="seg-tab ${tab === 'blocklist' ? 'active' : ''}" type="button" data-vaulttab="blocklist">${esc(I.t('tabBlocklist'))} (${state.blocklist.length})</button>
      </div>

      ${tab === 'history' ? `
        <section class="surface">
          ${state.history.length > 0 ? `<div class="surface-header"><span class="text-muted">${state.history.length} records</span><button class="btn btn-danger btn-sm" type="button" id="btnClearHistory">${esc(I.t('btnClearHistory'))}</button></div>` : ''}
          ${state.history.length === 0 ? `<div class="empty-state"><p>${esc(I.t('emptyHistory'))}</p></div>` : `
            <div class="record-list">
              ${state.history.map((h, idx) => `
                <div class="record-item">
                  <div class="record-main">
                    <div class="record-title">${esc(h.target)}</div>
                    <div class="record-meta">${esc(typeIconLabel(h.type))} • ${esc(fmtTime(h.timestamp))}${h.hash ? ` • <span class="mono">${esc(h.hash.slice(0, 12))}…</span>` : ''}</div>
                  </div>
                  <div class="record-right">
                    <span class="badge ${badgeClass(h.level)}">${esc(I.verdictLabel(h.level))} • ${h.score}</span>
                    ${!isQuarantined(h) ? `<button class="btn btn-warn btn-sm" type="button" data-quar-idx="${idx}">${esc(I.t('btnQuarantine'))}</button>` : `<span class="badge badge-neutral">${esc(I.t('btnAlreadyQuarantined'))}</span>`}
                    <button class="btn btn-ghost btn-sm" type="button" data-del-hist="${idx}">${esc(I.t('btnDelete'))}</button>
                  </div>
                </div>`).join('')}
            </div>`}
        </section>` : ''}

      ${tab === 'quarantine' ? `
        <section class="surface">
          <div class="notice-bar warn">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v4M12 17h.01"/><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/></svg>
            <span>${esc(I.t('quarantineNote'))}</span>
          </div>
          ${state.quarantine.length === 0 ? `<div class="empty-state"><p>${esc(I.t('emptyQuarantine'))}</p></div>` : `
            <div class="record-list">
              ${state.quarantine.map((q, idx) => `
                <div class="record-item">
                  <div class="record-main">
                    <div class="record-title">${esc(q.target)}</div>
                    <div class="record-meta">${esc(typeIconLabel(q.type))} • ${esc(fmtTime(q.quarantinedAt))}${q.hash ? ` • <span class="mono">${esc(q.hash.slice(0, 16))}…</span>` : ''}</div>
                  </div>
                  <div class="record-right">
                    <span class="badge ${badgeClass(q.level)}">${q.score}/100</span>
                    <button class="btn btn-sm" type="button" data-restore-q="${idx}">${esc(I.t('btnRestore'))}</button>
                    <button class="btn btn-danger btn-sm" type="button" data-del-q="${idx}">${esc(I.t('btnDelete'))}</button>
                  </div>
                </div>`).join('')}
            </div>`}
        </section>` : ''}

      ${tab === 'blocklist' ? `
        <section class="surface">
          <div class="input-row mb-12">
            <input class="input mono" id="addBlockHashInput" type="text" maxlength="64" placeholder="64-char SHA-256 hash" />
            <button class="btn btn-primary" type="button" id="btnAddBlockHash">${esc(I.t('btnBlockHash'))}</button>
          </div>
          ${state.blocklist.length === 0 ? `<div class="empty-state"><p>${esc(I.t('emptyBlocklist'))}</p></div>` : `
            <div class="record-list">
              ${state.blocklist.map((b, idx) => `
                <div class="record-item">
                  <div class="record-main">
                    <div class="record-title">${esc(b.label || 'Blocked File')}</div>
                    <div class="record-meta mono">${esc(b.hash)}</div>
                  </div>
                  <button class="btn btn-sm" type="button" data-unblock="${idx}">${esc(I.t('btnUnblock'))}</button>
                </div>`).join('')}
            </div>`}
        </section>` : ''}`;
  }

  function renderAdvisor() {
    ensureChatWelcome();
    const prompts = [
      I.t('qpAudit'), I.t('qpKyc'), I.t('qpSpyware'), I.t('qpApk'), I.t('qpUpi'), I.t('qpPerms')
    ];
    return `
      <div class="page-header">
        <div>
          <h1>${esc(I.t('advisorTitle'))}</h1>
          <p class="page-sub">${esc(I.t('advisorSub'))}</p>
        </div>
        <button class="btn btn-sm" type="button" id="btnResetChat">${esc(I.t('advisorClear'))}</button>
      </div>

      <section class="advisor-shell" aria-label="AI Security Advisor chat">
        <div class="advisor-messages" id="advisorMessages">
          ${state.chat.map((m) => `<div class="chat-bubble ${m.role === 'user' ? 'user' : 'ai'}">${formatRichText(m.text)}</div>`).join('')}
        </div>
        <div class="advisor-quick">
          ${prompts.map((p) => `<button class="chip" type="button" data-quick-prompt="${esc(p)}">${esc(p)}</button>`).join('')}
        </div>
        <form class="advisor-input-bar" id="advisorForm">
          <input class="input" id="advisorInput" type="text" placeholder="${esc(I.t('advisorPlaceholder'))}" autocomplete="off" />
          <button class="btn btn-primary" type="submit" id="btnAdvisorSend">${esc(I.t('btnSend'))}</button>
        </form>
      </section>`;
  }

  /* ---------------- Main Render ---------------- */
  function render() {
    const root = document.getElementById('viewRoot');
    if (!root) return;
    I.applyDom();
    applyTheme();
    updateBadges();

    const envEl = document.getElementById('envModeBadge');
    if (envEl) envEl.textContent = isAndroid() ? I.t('envAndroid') : I.t('envWeb');

    let html = '';
    switch (state.view) {
      case 'files': html = renderFiles(); break;
      case 'url': html = renderUrl(); break;
      case 'apps': html = renderApps(); break;
      case 'vault': html = renderVault(); break;
      case 'advisor': html = renderAdvisor(); break;
      default: html = renderDashboard();
    }
    root.innerHTML = html;
    bindViewEvents();
  }

  /* ---------------- File Scan Runner ---------------- */
  async function runBytesScan(fileName, bytes, switchToApkView = false) {
    isScanning = true;
    render();
    await new Promise((r) => setTimeout(r, 180));
    try {
      const result = await S.scanBytes(fileName, bytes, state.blocklist);
      lastFileResult = result;
      recordScan(result);
      showToast(`${I.t('toastScanDone')} (${I.verdictLabel(result.level)})`, meterClass(result.score));
    } catch (err) {
      showToast(String(err.message || err), 'danger');
    } finally {
      isScanning = false;
      if (switchToApkView && state.view === 'apps') state.appsTab = 'apk';
      render();
    }
  }

  async function runFileObjScan(file, isApkTab = false) {
    if (!file) { showToast(I.t('toastNoFile'), 'warn'); return; }
    if (file.size > 40 * 1024 * 1024) {
      showToast('File too large (>40 MB) for in-browser offline scan.', 'warn');
      return;
    }
    isScanning = true;
    render();
    await new Promise((r) => setTimeout(r, 120));
    try {
      const res = await S.scanFile(file, state.blocklist);
      lastFileResult = res;
      recordScan(res);
      showToast(`${I.t('toastScanDone')} (${I.verdictLabel(res.level)})`, meterClass(res.score));
    } catch (err) {
      showToast(String(err.message || err), 'danger');
    } finally {
      isScanning = false;
      if (isApkTab) state.appsTab = 'apk';
      render();
    }
  }

  /* ---------------- Event Binding ---------------- */
  function bindViewEvents() {
    document.querySelectorAll('[data-go]').forEach((el) => {
      el.addEventListener('click', () => navigate(el.getAttribute('data-go')));
    });

    // Dashboard export
    const dashExp = document.getElementById('dashExportBtn');
    if (dashExp) dashExp.addEventListener('click', printPdfReport);

    // Result panel actions
    document.querySelectorAll('[data-action="quarantine"]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const k = btn.getAttribute('data-kind');
        const map = { file: lastFileResult, url: lastUrlResult, sms: lastSmsResult, perm: lastPermResult };
        if (map[k]) quarantineItem(map[k]);
      });
    });
    document.querySelectorAll('[data-action="ask-advisor"]').forEach((btn) => {
      btn.addEventListener('click', () => askAdvisorWith(btn.getAttribute('data-prompt')));
    });
    document.querySelectorAll('[data-action="copy"]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const txt = btn.getAttribute('data-text') || '';
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(txt).then(() => showToast(I.t('toastCopied'), 'safe')).catch(() => showToast(txt, 'safe'));
        } else {
          showToast(txt, 'safe');
        }
      });
    });
    document.querySelectorAll('[data-action="clear-result"]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const k = btn.getAttribute('data-kind');
        if (k === 'file') lastFileResult = null;
        if (k === 'url') lastUrlResult = null;
        if (k === 'sms') lastSmsResult = null;
        if (k === 'perm') lastPermResult = null;
        render();
      });
    });

    // File Scanner events
    const dz = document.getElementById('fileDropzone');
    const fi = document.getElementById('fileScanInput');
    if (dz && fi) {
      dz.addEventListener('click', () => fi.click());
      dz.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fi.click(); } });
      dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
      dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
      dz.addEventListener('drop', (e) => {
        e.preventDefault(); dz.classList.remove('dragover');
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) runFileObjScan(e.dataTransfer.files[0]);
      });
      fi.addEventListener('change', () => { if (fi.files && fi.files[0]) runFileObjScan(fi.files[0]); });
    }

    const enc = new TextEncoder();
    const sEicar = document.getElementById('btnSampleEicar');
    if (sEicar) sEicar.addEventListener('click', () => runBytesScan('eicar_test.com.txt', enc.encode(DB.EICAR_BYTES)));

    const sScript = document.getElementById('btnSampleScript');
    if (sScript) sScript.addEventListener('click', () => {
      const sample = '// Demo heuristic sample\neval(atob("YWxlcnQoMSk="));\nconst wh = "https://api.telegram.org/bot1234567:ABCDEF/sendMessage";\npowershell.exe -EncodedCommand UwB0AGEAcgB0AA==\n';
      runBytesScan('invoice_statement.pdf.js', enc.encode(sample));
    });

    const sClean = document.getElementById('btnSampleClean');
    if (sClean) sClean.addEventListener('click', () => runBytesScan('notes_summary.txt', enc.encode('Kavach AI clean sample note: Meeting schedule confirmed for Monday 10 AM.\n')));

    const btnHash = document.getElementById('btnCheckHash');
    const hashInput = document.getElementById('hashLookupInput');
    if (btnHash && hashInput) {
      btnHash.addEventListener('click', () => {
        const res = S.scanHashOnly(hashInput.value, state.blocklist);
        if (!res) { showToast('Enter a valid 64-character hex SHA-256 hash.', 'warn'); return; }
        lastFileResult = res;
        recordScan(res);
        render();
      });
    }

    // URL & SMS events
    document.querySelectorAll('[data-urltab]').forEach((b) => {
      b.addEventListener('click', () => { state.urlTab = b.getAttribute('data-urltab'); render(); });
    });

    const btnUrl = document.getElementById('btnAnalyzeUrl');
    const urlInput = document.getElementById('urlCheckInput');
    if (btnUrl && urlInput) {
      const runUrl = () => {
        const r = S.scanUrl(urlInput.value);
        if (!r) { showToast(I.t('toastInvalidUrl'), 'warn'); return; }
        lastUrlResult = r;
        recordScan(r);
        showToast(`${I.t('toastScanDone')} (${I.verdictLabel(r.level)})`, meterClass(r.score));
        render();
      };
      btnUrl.addEventListener('click', runUrl);
      urlInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runUrl(); });
    }
    document.querySelectorAll('[data-sample-url]').forEach((b) => {
      b.addEventListener('click', () => {
        const u = b.getAttribute('data-sample-url');
        const r = S.scanUrl(u);
        if (r) { lastUrlResult = r; recordScan(r); render(); }
      });
    });

    const smsSamples = {
      electricity: 'Dear Customer, your electricity bill (bijli) is overdue. Power cut tonight at 9:30 PM. Immediately call 9876543210 or update KYC at http://bijli-bill-pay.xyz/verify',
      challan: 'RTO Notice: Pending e-Challan Rs 1000 on your vehicle. Download NextGen_Challan.apk immediately from http://parivahan-challan-pay.top/app.apk',
      arrest: 'URGENT CBI/Customs notice: Your courier parcel is seized with illegal items. Join video call for digital arrest clearance and do not disconnect.'
    };
    const btnSms = document.getElementById('btnAnalyzeSms');
    const smsInput = document.getElementById('smsCheckInput');
    if (btnSms && smsInput) {
      btnSms.addEventListener('click', () => {
        const r = S.scanMessage(smsInput.value);
        if (!r) { showToast(I.t('toastEmptySms'), 'warn'); return; }
        lastSmsResult = r;
        recordScan(r);
        showToast(`${I.t('toastScanDone')} (${I.verdictLabel(r.level)})`, meterClass(r.score));
        render();
      });
    }
    document.querySelectorAll('[data-sample-sms]').forEach((b) => {
      b.addEventListener('click', () => {
        const txt = smsSamples[b.getAttribute('data-sample-sms')];
        if (!txt) return;
        const r = S.scanMessage(txt);
        if (r) { lastSmsResult = r; recordScan(r); render(); }
      });
    });

    // Apps & Permissions events
    document.querySelectorAll('[data-appstab]').forEach((b) => {
      b.addEventListener('click', () => { state.appsTab = b.getAttribute('data-appstab'); render(); });
    });
    const btnManualPresets = document.getElementById('btnGoManualPresets');
    if (btnManualPresets) btnManualPresets.addEventListener('click', () => { state.appsTab = 'manual'; render(); });

    const btnScanInst = document.getElementById('btnScanInstalledApps');
    if (btnScanInst && isAndroid()) {
      btnScanInst.addEventListener('click', () => {
        try {
          const raw = window.KavachNative.getInstalledApps();
          const list = JSON.parse(raw || '[]');
          const analyzed = list.map((app) => S.analyzePermissions(app.label, app.packageName, app.permissions || [], { versionName: app.versionName || '' }));
          analyzed.sort((a, b) => b.score - a.score);
          state.installedApps = analyzed;
          const riskyTop = analyzed.filter((a) => a.score >= 52).length;
          recordScan({
            id: 'apps_audit_' + Date.now(),
            type: 'app',
            target: `Device Apps Audit (${analyzed.length} apps, ${riskyTop} high-risk)`,
            score: riskyTop > 0 ? Math.min(100, 45 + riskyTop * 15) : (analyzed[0] ? Math.min(analyzed[0].score, 35) : 0),
            level: riskyTop > 0 ? 'high' : 'safe',
            findings: [],
            timestamp: new Date().toISOString()
          });
          showToast(`${I.t('toastScanDone')} (${analyzed.length} apps)`, riskyTop > 0 ? 'warn' : 'safe');
          render();
        } catch (err) {
          showToast('Native scan error: ' + err.message, 'danger');
        }
      });
    }

    const fAll = document.getElementById('btnFilterAllApps');
    const fRisk = document.getElementById('btnFilterRiskyApps');
    if (fAll) fAll.addEventListener('click', () => { state.appsFilterRisky = false; render(); });
    if (fRisk) fRisk.addEventListener('click', () => { state.appsFilterRisky = true; render(); });
    const appSearch = document.getElementById('appsSearchInput');
    if (appSearch) appSearch.addEventListener('input', () => {
      state.appsQuery = appSearch.value;
      const pos = appSearch.selectionStart;
      render();
      const el = document.getElementById('appsSearchInput');
      if (el) { el.focus(); el.setSelectionRange(pos, pos); }
    });
    document.querySelectorAll('[data-open-pkg]').forEach((b) => {
      b.addEventListener('click', () => {
        if (isAndroid() && typeof window.KavachNative.openAppSettings === 'function') {
          window.KavachNative.openAppSettings(b.getAttribute('data-open-pkg'));
        }
      });
    });

    const apkDz = document.getElementById('apkDropzone');
    const apkIn = document.getElementById('apkScanInput');
    if (apkDz && apkIn) {
      apkDz.addEventListener('click', () => apkIn.click());
      apkDz.addEventListener('dragover', (e) => { e.preventDefault(); apkDz.classList.add('dragover'); });
      apkDz.addEventListener('dragleave', () => apkDz.classList.remove('dragover'));
      apkDz.addEventListener('drop', (e) => {
        e.preventDefault(); apkDz.classList.remove('dragover');
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) runFileObjScan(e.dataTransfer.files[0], true);
      });
      apkIn.addEventListener('change', () => { if (apkIn.files && apkIn.files[0]) runFileObjScan(apkIn.files[0], true); });
    }

    document.querySelectorAll('[data-preset-id]').forEach((b) => {
      b.addEventListener('click', () => {
        const preset = DB.DEMO_APP_PRESETS.find((p) => p.id === b.getAttribute('data-preset-id'));
        if (!preset) return;
        const r = S.analyzePermissions(preset.label, preset.pkg, preset.permissions, { isDemo: true });
        lastPermResult = r;
        recordScan(r);
        render();
      });
    });
    const btnPerms = document.getElementById('btnAnalyzePerms');
    if (btnPerms) {
      btnPerms.addEventListener('click', () => {
        const nameEl = document.getElementById('manualAppName');
        const permEl = document.getElementById('manualPermsInput');
        const list = (permEl ? permEl.value : '').split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) { showToast(I.t('toastEmptyPerms'), 'warn'); return; }
        const r = S.analyzePermissions(nameEl && nameEl.value.trim() ? nameEl.value.trim() : 'Custom App Audit', '', list);
        lastPermResult = r;
        recordScan(r);
        render();
      });
    }

    // Vault events
    document.querySelectorAll('[data-vaulttab]').forEach((b) => {
      b.addEventListener('click', () => { state.vaultTab = b.getAttribute('data-vaulttab'); render(); });
    });
    const eJson = document.getElementById('btnExportJson');
    const eCsv = document.getElementById('btnExportCsv');
    const ePdf = document.getElementById('btnPrintPdf');
    if (eJson) eJson.addEventListener('click', exportJson);
    if (eCsv) eCsv.addEventListener('click', exportCsv);
    if (ePdf) ePdf.addEventListener('click', printPdfReport);

    const btnClearH = document.getElementById('btnClearHistory');
    if (btnClearH) btnClearH.addEventListener('click', () => {
      if (confirm(I.t('confirmClearHistory'))) {
        state.history = [];
        saveState();
        showToast(I.t('toastCleared'), 'safe');
        render();
      }
    });
    document.querySelectorAll('[data-quar-idx]').forEach((b) => {
      b.addEventListener('click', () => quarantineItem(state.history[Number(b.getAttribute('data-quar-idx'))]));
    });
    document.querySelectorAll('[data-del-hist]').forEach((b) => {
      b.addEventListener('click', () => {
        state.history.splice(Number(b.getAttribute('data-del-hist')), 1);
        saveState(); showToast(I.t('toastDeleted'), 'safe'); render();
      });
    });
    document.querySelectorAll('[data-restore-q]').forEach((b) => {
      b.addEventListener('click', () => {
        state.quarantine.splice(Number(b.getAttribute('data-restore-q')), 1);
        saveState(); updateBadges(); showToast(I.t('toastRestored'), 'safe'); render();
      });
    });
    document.querySelectorAll('[data-del-q]').forEach((b) => {
      b.addEventListener('click', () => {
        state.quarantine.splice(Number(b.getAttribute('data-del-q')), 1);
        saveState(); updateBadges(); showToast(I.t('toastDeleted'), 'safe'); render();
      });
    });
    const btnAddBH = document.getElementById('btnAddBlockHash');
    const addBHIn = document.getElementById('addBlockHashInput');
    if (btnAddBH && addBHIn) {
      btnAddBH.addEventListener('click', () => {
        const h = addBHIn.value.trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(h)) { showToast('Enter a valid 64-char SHA-256 hex hash.', 'warn'); return; }
        if (!state.blocklist.some((b) => b.hash === h)) {
          state.blocklist.unshift({ hash: h, label: 'Manual Hash Block', addedAt: new Date().toISOString() });
          saveState(); showToast(I.t('toastHashAdded'), 'warn'); render();
        }
      });
    }
    document.querySelectorAll('[data-unblock]').forEach((b) => {
      b.addEventListener('click', () => {
        state.blocklist.splice(Number(b.getAttribute('data-unblock')), 1);
        saveState(); showToast(I.t('toastDeleted'), 'safe'); render();
      });
    });

    // AI Advisor events
    const form = document.getElementById('advisorForm');
    const advIn = document.getElementById('advisorInput');
    if (form && advIn) {
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        const text = advIn.value.trim();
        if (!text) return;
        advIn.value = '';
        askAdvisorWith(text);
      });
    }
    document.querySelectorAll('[data-quick-prompt]').forEach((b) => {
      b.addEventListener('click', () => askAdvisorWith(b.getAttribute('data-quick-prompt')));
    });
    const btnResetChat = document.getElementById('btnResetChat');
    if (btnResetChat) btnResetChat.addEventListener('click', () => {
      state.chat = [];
      ensureChatWelcome();
      saveState();
      render();
    });
  }

  /* ---------------- Global Shell Initialization ---------------- */
  function init() {
    I.setLang(state.lang || 'en');
    applyTheme();

    document.querySelectorAll('#sideNav [data-view], #bottomNav [data-view], #mobileVaultBtn').forEach((btn) => {
      btn.addEventListener('click', () => navigate(btn.getAttribute('data-view')));
    });

    const langBtn = document.getElementById('langToggleBtn');
    if (langBtn) {
      langBtn.addEventListener('click', () => {
        state.lang = state.lang === 'en' ? 'hi' : 'en';
        I.setLang(state.lang);
        saveState();
        render();
      });
    }

    const themeBtn = document.getElementById('themeToggleBtn');
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        state.theme = state.theme === 'dark' ? 'light' : 'dark';
        saveState();
        applyTheme();
      });
    }

    // Register Service Worker only on secure origins (HTTPS or localhost), never file://
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    }

    render();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
