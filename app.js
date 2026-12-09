'use strict';

/* ==========================================================================
   MAGMA SECURITY — web edition
   All analysis happens locally. No network calls are made by any engine.
   ========================================================================== */

/* ---------------- tiny helpers ---------------- */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ESC_MAP[ch]);
}
function icon(name, cls = '') {
  return `<svg class="ic${cls ? ' ' + cls : ''}" aria-hidden="true"><use href="#i-${name}"></use></svg>`;
}
function uid() {
  if (window.crypto && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
}
function clamp(value, min, max) { return Math.min(max, Math.max(min, value)); }
function clampRisk(value) { return clamp(Math.round(Number(value) || 0), 0, 100); }
function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

function fmtDate(iso, full = false) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  try {
    return new Intl.DateTimeFormat(undefined, full
      ? { dateStyle: 'medium', timeStyle: 'short' }
      : { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }
    ).format(d);
  } catch (_) {
    return d.toLocaleString();
  }
}
function timeAgo(iso) {
  const d = new Date(iso).getTime();
  if (!d) return '';
  const seconds = Math.max(0, Math.floor((Date.now() - d) / 1000));
  if (seconds < 45) return 'just now';
  if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago';
  if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago';
  if (seconds < 604800) return Math.floor(seconds / 86400) + 'd ago';
  return fmtDate(iso);
}
function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
  return (n / (1024 * 1024 * 1024)).toFixed(1) + ' GB';
}
function fmtDuration(seconds) {
  const s = Number(seconds) || 0;
  if (s < 1) return Math.max(1, Math.round(s * 1000)) + ' ms';
  if (s < 60) return s.toFixed(1) + ' s';
  return Math.floor(s / 60) + 'm ' + Math.round(s % 60) + 's';
}

const SEV = {
  safe: { rank: 0, label: 'Safe', pill: 'sev-safe', icon: 'check' },
  info: { rank: 1, label: 'Info', pill: 'sev-info', icon: 'info' },
  warning: { rank: 2, label: 'Caution', pill: 'sev-warning', icon: 'alert' },
  danger: { rank: 3, label: 'Danger', pill: 'sev-danger', icon: 'octagon' },
};
const SEVERITY_ORDER = ['safe', 'info', 'warning', 'danger'];

function severityRank(severity) { return (SEV[severity] || SEV.safe).rank; }
function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const diff = severityRank(b.severity) - severityRank(a.severity);
    return diff !== 0 ? diff : String(a.title).localeCompare(String(b.title));
  });
}
function verdictOf(findings) {
  let max = 0;
  findings.forEach((f) => { max = Math.max(max, severityRank(f.severity)); });
  if (max >= 3) return 'danger';
  if (max === 2) return 'warning';
  return 'safe';
}
function riskScoreFor(findings) {
  let score = 0;
  findings.forEach((f) => {
    if (f.severity === 'danger') score += 30;
    else if (f.severity === 'warning') score += 12;
    else if (f.severity === 'info') score += 2;
  });
  return Math.min(100, score);
}
function toneOfReport(report) {
  if (!report || !report.findings || report.findings.length === 0) return 'safe';
  return verdictOf(report.findings);
}

const KIND = {
  files: { label: 'File scan', icon: 'folder' },
  link: { label: 'Link check', icon: 'link' },
  message: { label: 'Message check', icon: 'message' },
  device: { label: 'Device audit', icon: 'device' },
  checkup: { label: 'Phone checkup', icon: 'shield-check' },
};
function kindMeta(kind) { return KIND[kind] || { label: 'Check', icon: 'shield' }; }

function makeReport({ kind, title, filesChecked = 0, findings = [], duration = 0, riskScore = 0, cancelled = false }) {
  return {
    id: uid(),
    date: new Date().toISOString(),
    kind,
    title: String(title || kindMeta(kind).label).slice(0, 120),
    filesChecked: Math.max(0, Number(filesChecked) || 0),
    findings: sortFindings(findings),
    duration: Number(duration) || 0,
    riskScore: clampRisk(riskScore),
    cancelled: !!cancelled,
  };
}
function threatCount(report) {
  if (report.kind === 'checkup') return 0;
  return (report.findings || []).filter((f) => severityRank(f.severity) >= 2).length;
}
function safetyScore(report) { return clamp(100 - (Number(report.riskScore) || 0), 0, 100); }
function checkupMeta(report) {
  if (!report || report.kind !== 'checkup') return null;
  const findings = report.findings || [];
  const done = Number.isFinite(report.checkupDone)
    ? report.checkupDone
    : findings.filter((f) => /^Confirmed:/.test(f.title || '')).length;
  const total = Number.isFinite(report.checkupTotal)
    ? report.checkupTotal
    : findings.filter((f) => /^(Confirmed:|Not confirmed:|Priority open:)/.test(f.title || '')).length;
  return { done, total, score: safetyScore(report) };
}
function reportHeadline(report) {
  if (report.cancelled) return 'Scan cancelled';
  if (report.kind === 'checkup') {
    const info = checkupMeta(report);
    return `${info.done}/${info.total} checks confirmed`;
  }
  const count = threatCount(report);
  if (count === 0) return (report.findings || []).length ? 'No serious issues' : 'Nothing to report';
  return count === 1 ? '1 issue found' : count + ' issues found';
}

/* ---------------- persistence ---------------- */
const KEYS = {
  reports: 'magma.reports.v1',
  settings: 'magma.settings.v1',
  hardening: 'magma.hardening.v1',
  blocklist: 'magma.blocklist.v1',
  onboarded: 'magma.onboarded.v1',
  installDismissed: 'magma.installDismissed.v1',
};

const store = {
  get(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw == null ? fallback : JSON.parse(raw);
    } catch (_) { return fallback; }
  },
  set(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); return true; }
    catch (_) { return false; }
  },
  remove(key) {
    try { localStorage.removeItem(key); } catch (_) { /* ignore */ }
  },
};

function loadReports() {
  const raw = store.get(KEYS.reports, []);
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((r) => r && typeof r === 'object' && r.id && r.kind && r.title)
    .map((r) => ({
      id: String(r.id),
      date: r.date || new Date().toISOString(),
      kind: String(r.kind),
      title: String(r.title),
      filesChecked: Number(r.filesChecked) || 0,
      findings: Array.isArray(r.findings) ? r.findings.filter((f) => f && f.title) : [],
      duration: Number(r.duration) || 0,
      riskScore: clampRisk(r.riskScore),
      cancelled: !!r.cancelled,
    }))
    .sort((a, b) => new Date(b.date) - new Date(a.date))
    .slice(0, 300);
}
function loadSettings() {
  const raw = store.get(KEYS.settings, {});
  return {
    haptics: raw && raw.haptics !== false,
    autoSave: !raw || raw.autoSave !== false,
    deepDefault: !raw || raw.deepDefault !== false,
  };
}
function loadHardening() {
  const raw = store.get(KEYS.hardening, {});
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
}
function loadBlocklist() {
  const raw = store.get(KEYS.blocklist, []);
  return Array.isArray(raw) ? raw.filter((h) => typeof h === 'string') : [];
}

const state = {
  view: 'home',
  mode: 'link',
  reports: loadReports(),
  settings: loadSettings(),
  hardening: loadHardening(),
  blocklist: new Set(loadBlocklist()),
  onboarded: [true, 1, '1', 'true'].includes(store.get(KEYS.onboarded, false)),
  obIndex: 0,
  checkupStep: 0,
  scanning: false,
  cancelScan: false,
  scanResults: [],
  lastScanReport: null,
  liveReports: { link: null, message: null, scan: null },
  messageLinks: [],
  qrText: '',
  sheetReport: null,
  pendingConfirm: null,
  lastFocus: null,
  queryHandled: false,
  installPrompt: null,
  qr: { stream: null, track: null, raf: 0, running: false, lastFrame: 0, torch: false, torchAvailable: false },
  env: {
    secure: false,
    standalone: false,
    swReady: false,
    persisted: false,
    camera: false,
    ios: false,
    ipad: false,
    iosMajor: 0,
    safari: false,
    platform: 'Web',
    browser: 'Browser',
  },
};

function persistReports() {
  if (!store.set(KEYS.reports, state.reports.slice(0, 300))) {
    toast('Storage is full — older reports may not persist', 'danger');
  }
}
function persistSettings() { store.set(KEYS.settings, state.settings); }
function persistHardening() { store.set(KEYS.hardening, state.hardening); }
function persistBlocklist() { store.set(KEYS.blocklist, Array.from(state.blocklist)); }

function saveReport(report) {
  if (!state.settings.autoSave) return false;
  state.reports.unshift(report);
  if (state.reports.length > 300) state.reports.length = 300;
  persistReports();
  refreshHistoryViews();
  return true;
}
function deleteReportById(id) {
  state.reports = state.reports.filter((r) => r.id !== id);
  persistReports();
  refreshHistoryViews();
}
function refreshHistoryViews() {
  if (state.view === 'home') renderHome();
  if (state.view === 'settings') renderSettings();
}

/* ---------------- offline URL heuristics ---------------- */
const URLAnalyzer = (() => {
  const shorteners = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
    'cutt.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc', 'rb.gy',
  ]);
  const abusedTLDs = new Set([
    'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click',
    'work', 'link', 'live', 'buzz', 'rest', 'fit', 'sbs', 'cam',
  ]);
  const phishingKeywords = [
    'login', 'verify', 'secure', 'update', 'account', 'password', 'confirm',
    'suspend', 'wallet', 'signin', 'unlock', 'recover', 'billing', 'invoice',
    'gift', 'prize', 'kyc', 'otp',
  ];
  const riskyDownloadExtensions = [
    'exe', 'apk', 'dmg', 'pkg', 'scr', 'bat', 'cmd', 'msi', 'jar',
    'vbs', 'ps1', 'iso', 'img', 'mobileconfig',
  ];
  const brands = {
    apple: ['apple.com', 'icloud.com', 'me.com'],
    paypal: ['paypal.com', 'paypal.me', 'paypalobjects.com'],
    amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazonaws.com', 'primevideo.com'],
    google: ['google.com', 'google.co.in', 'googleapis.com', 'gstatic.com', 'gmail.com', 'youtube.com', 'youtu.be', 'googleusercontent.com'],
    microsoft: ['microsoft.com', 'microsoftonline.com', 'microsoft365.com', 'office.com', 'live.com', 'outlook.com', 'sharepoint.com', 'azure.com', 'windows.com'],
    netflix: ['netflix.com', 'nflxvideo.net'],
    facebook: ['facebook.com', 'fb.com', 'fbcdn.net', 'messenger.com'],
    instagram: ['instagram.com', 'cdninstagram.com'],
    whatsapp: ['whatsapp.com', 'whatsapp.net', 'wa.me'],
    binance: ['binance.com', 'binance.us', 'bnbstatic.com'],
    coinbase: ['coinbase.com'],
    metamask: ['metamask.io'],
    dropbox: ['dropbox.com', 'dropboxusercontent.com'],
    github: ['github.com', 'githubusercontent.com', 'githubassets.com'],
    steam: ['steampowered.com', 'steamcommunity.com', 'steamstatic.com'],
    roblox: ['roblox.com', 'rbxcdn.com'],
    discord: ['discord.com', 'discord.gg', 'discordapp.com'],
    telegram: ['telegram.org', 't.me'],
    hdfc: ['hdfcbank.com'],
    icici: ['icicibank.com'],
  };
  const secondLevelTLDs = new Set(['co.uk', 'com.au', 'co.in', 'co.jp', 'com.br', 'co.za', 'com.sg', 'co.nz']);
  const redirectKeys = new Set([
    'url', 'redirect', 'redirect_uri', 'next', 'target', 'dest', 'destination',
    'continue', 'return', 'returnurl', 'goto', 'out',
  ]);

  function registeredDomain(labels) {
    if (labels.length < 2) return labels.join('.');
    const lastTwo = labels.slice(-2).join('.');
    if (labels.length >= 3 && secondLevelTLDs.has(lastTwo)) return labels.slice(-3).join('.');
    return lastTwo;
  }
  function isOfficialDomain(registered, domains) {
    return domains.some((domain) => registered === domain || registered.endsWith('.' + domain));
  }
  function normalizeLookalikes(value) {
    const map = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a' };
    return Array.from(value).map((ch) => map[ch] || ch).join('');
  }
  function editDistance(a, b, maxDistance) {
    if (!a.length || !b.length) return maxDistance + 1;
    if (Math.abs(a.length - b.length) > maxDistance) return maxDistance + 1;
    let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
    let current = new Array(b.length + 1).fill(0);
    for (let i = 1; i <= a.length; i++) {
      current[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        current[j] = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost);
        if (current[j] > maxDistance) current[j] = maxDistance + 1;
      }
      const temp = previous;
      previous = current;
      current = temp;
    }
    return Math.min(previous[b.length], maxDistance + 1);
  }
  function labelMentions(label, brand) {
    if (label === brand) return true;
    return new RegExp('(^|[^a-z])' + brand.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '([^a-z]|$)', 'i').test(label);
  }
  function addBrandFindings(host, labels, registered, add) {
    const hostLabels = labels.slice(0, -1);
    const mainLabel = labels.length >= 2 ? labels[labels.length - 2] : host;
    for (const [brand, domains] of Object.entries(brands)) {
      if (isOfficialDomain(registered, domains)) continue;
      if (hostLabels.some((label) => labelMentions(label, brand))) {
        add('Brand impersonation',
          `“${brand}” appears in the address, but the registered domain is ${registered}, which is not an official ${brand} domain.`,
          'danger');
        return;
      }
      const normalized = normalizeLookalikes(mainLabel);
      const distance = editDistance(normalized, brand, 1);
      if (brand.length >= 4 && (normalized === brand || distance <= 1)) {
        add('Typosquatting',
          `The domain ${registered} closely imitates “${brand}”. Attackers register these near-misses for phishing.`,
          'danger');
        return;
      }
    }
  }
  function invalid(detail) {
    return {
      input: '',
      host: '',
      riskScore: 0,
      findings: [{ title: 'Not a valid URL', detail, severity: 'info', category: 'Link' }],
    };
  }

  function analyze(raw) {
    const input = String(raw || '').trim();
    if (!input) return invalid('Paste a link to check.');

    const findings = [];
    const add = (title, detail, severity) => findings.push({ title, detail, severity, category: 'Link' });
    const lowercased = input.toLowerCase();
    for (const scheme of ['javascript:', 'data:', 'vbscript:', 'file:']) {
      if (lowercased.startsWith(scheme)) {
        add('Dangerous URL scheme',
          `“${scheme}” links can execute code or open local content instead of a website.`, 'danger');
        return { input, host: '', riskScore: 95, findings };
      }
    }

    const hadScheme = input.includes('://');
    const candidate = hadScheme ? input : 'https://' + input;
    let url;
    try { url = new URL(candidate); }
    catch (_) { return invalid('This doesn’t look like a valid web address.'); }

    let host = url.hostname.toLowerCase();
    while (host.endsWith('.')) host = host.slice(0, -1);
    if (!host || !host.includes('.')) return invalid('This doesn’t look like a valid web address.');

    const scheme = url.protocol.replace(':', '').toLowerCase();
    const labels = host.split('.').filter(Boolean);
    const registered = registeredDomain(labels);

    if (hadScheme && scheme === 'http') {
      add('Not encrypted', 'Uses HTTP. Anyone on the network path can read or alter the page.', 'warning');
    }
    if (!hadScheme) {
      add('Missing scheme', 'No http:// or https:// was supplied. Magma assumed HTTPS for this check.', 'info');
    }
    if (hadScheme && scheme !== 'http' && scheme !== 'https') {
      add('Unusual URL scheme', `“${scheme}” is not a normal web link. Open it only if you trust the source.`, 'warning');
    }
    if (url.username || url.password) {
      add('Credentials in URL', `Text before “@” can hide the real destination. The actual host is ${host}.`, 'danger');
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      add('Raw IP address', 'Legitimate services rarely ask you to visit a bare IP address.', 'warning');
    }

    const authority = input.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
    const rawHostPart = authority.split('@').pop().split(':')[0];
    if (labels.some((label) => label.startsWith('xn--')) || /[^\x00-\x7F]/.test(rawHostPart)) {
      add('Lookalike characters', 'Internationalized or punycode characters can imitate a trusted name.', 'warning');
    }

    if (labels.length > 4) {
      add('Deep subdomain chain', `${labels.length} labels are used. Long chains are common in phishing that buries the real domain.`, 'warning');
    }
    if ((host.match(/-/g) || []).length >= 3) {
      add('Many hyphens', 'Hyphen-heavy hostnames are often registered for throwaway phishing campaigns.', 'warning');
    }
    const tld = labels[labels.length - 1] || '';
    if (abusedTLDs.has(tld)) {
      add('Frequently abused TLD', `“.${tld}” is disproportionately used for spam and fraud.`, 'warning');
    }
    if (shorteners.has(registered)) {
      add('Link shortener', 'The final destination is hidden until the link is opened.', 'warning');
    }

    addBrandFindings(host, labels, registered, add);

    const path = url.pathname.toLowerCase();
    const downloadExtension = riskyDownloadExtensions.find((ext) => path.includes('.' + ext));
    if (downloadExtension) {
      add('Downloadable executable', `The path references a .${downloadExtension} file. Installing unknown apps or profiles is risky.`, 'warning');
    }

    const queryEntries = Array.from(url.searchParams.entries());
    if (queryEntries.some(([key, value]) => redirectKeys.has(key.toLowerCase()) && /^http/i.test(value))) {
      add('Redirect parameter', 'The link contains another URL. The destination can differ from the visible domain.', 'warning');
    }
    const tracking = queryEntries.filter(([key]) => {
      const name = key.toLowerCase();
      return name.startsWith('utm_') || ['fbclid', 'gclid', 'mc_eid', 'igshid'].includes(name);
    });
    if (tracking.length) {
      add('Tracking parameters', `${tracking.length} parameter(s) can identify you across sites.`, 'info');
    }
    if (queryEntries.length > 15) {
      add('Very long query', `${queryEntries.length} parameters can hide tracking or redirects.`, 'info');
    }

    const haystack = host + path;
    const keywordHits = phishingKeywords.filter((word) => haystack.includes(word));
    if (keywordHits.length >= 2) {
      add('Phishing-style wording', `Contains: ${keywordHits.slice(0, 5).join(', ')}.`, 'warning');
    }

    if (url.port && ![80, 443].includes(Number(url.port))) {
      add('Unusual port', `Port ${url.port} is atypical for a public website.`, 'info');
    }
    if (input.length > 120) {
      add('Very long URL', 'Long addresses are sometimes used to hide the true domain or redirect.', 'info');
    }
    if (url.hash && url.hash.slice(1).length > 80) {
      add('Large fragment', 'A long fragment can carry encoded data. Nothing is executed by this check.', 'info');
    }

    const score = riskScoreFor(findings);
    add('Offline analysis', 'Only local heuristics were used. No page was opened and no reputation service was queried.', 'info');
    return { input, host, riskScore: score, findings };
  }

  return { analyze };
})();

/* ---------------- password heuristics ---------------- */
const PasswordAnalyzer = (() => {
  const commonPasswords = new Set([
    '123456', '123456789', '12345678', 'password', 'qwerty', '12345',
    '123123', '111111', 'abc123', '1234567', 'password1', 'iloveyou',
    'admin', 'welcome', 'monkey', 'login', 'dragon', 'passw0rd',
    'master', 'letmein', 'football', 'shadow', 'sunshine', 'princess',
    'trustno1', 'superman', 'qwerty123', 'qwertyuiop', '1q2w3e4r',
    '1qaz2wsx', 'zaq12wsx', 'baseball', 'whatever', 'freedom',
    'hello', 'charlie', 'donald', 'secret', 'michael', 'jennifer',
    'jordan', 'hunter', 'ranger', 'buster', 'soccer', 'batman',
    'computer', 'starwars', '000000', '987654321', '654321', '121212',
    'qazwsx', 'asdfgh', 'zxcvbn', 'password123', 'admin123', 'welcome1',
    'india123', 'iloveyou1', 'google', 'facebook', 'instagram',
    'flames', 'summer', 'winter', 'spring', 'autumn', 'january',
    'december', 'monday', 'sunday', 'pokemon', 'naruto', 'minecraft',
  ]);
  const symbols = '!@#$%^&*()-_=+[]{};:,.?/';

  function analyze(password) {
    const value = String(password || '');
    if (!value) return { score: 0, entropy: 0, findings: [] };
    const findings = [];
    const add = (title, detail, severity) => findings.push({ title, detail, severity, category: 'Password' });
    const length = value.length;
    const lowercased = value.toLowerCase();

    let pool = 0;
    const hasLower = /[a-z]/.test(value);
    const hasUpper = /[A-Z]/.test(value);
    const hasDigit = /[0-9]/.test(value);
    const hasSymbol = /[^A-Za-z0-9]/.test(value);
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSymbol) pool += 32;
    const entropy = length * Math.log2(Math.max(1, pool));

    if (length < 8) add('Too short', 'Under 8 characters can be brute-forced almost instantly.', 'danger');
    else if (length < 12) add('Short password', '12+ characters makes guessing dramatically harder.', 'warning');

    if (commonPasswords.has(lowercased)) {
      add('Common password', 'This exact password appears on public breach and word lists.', 'danger');
    }
    for (const weakWord of ['password', 'qwerty', 'admin', 'letmein', 'welcome', 'iloveyou']) {
      if (lowercased.includes(weakWord)) {
        add('Predictable word', `Contains “${weakWord}”, which attackers try first.`, 'danger');
        break;
      }
    }
    const uniqueCount = new Set(Array.from(value)).size;
    if (length >= 6 && uniqueCount <= Math.max(2, Math.floor(length / 3))) {
      add('Repeated characters', `Only ${uniqueCount} unique characters are used. Patterns are easy to guess.`, 'warning');
    }
    for (const sequence of ['1234', '2345', '3456', 'abcd', 'bcde', 'qwerty', 'asdf', '4321', 'dcba']) {
      if (lowercased.includes(sequence)) {
        add('Keyboard or number sequence', `Contains the sequence “${sequence}”.`, 'warning');
        break;
      }
    }
    if (/(19|20)\d{2}/.test(lowercased)) {
      add('Looks like a year', 'Years, birthdays and dates are commonly guessed.', 'info');
    }
    if (!hasLower && !hasUpper) add('No letters', 'A mix of character types increases the search space.', 'warning');
    else if (!hasDigit && !hasSymbol) add('Letters only', 'Adding digits and symbols increases the search space.', 'info');
    if (value.trim() !== value) add('Leading or trailing spaces', 'Spaces are easy to mistype and can break autofill.', 'info');
    if (length >= 16 && !findings.some((f) => severityRank(f.severity) >= 2)) {
      add('Good length', '16+ characters gives a large safety margin.', 'safe');
    }

    let score = 0;
    if (entropy >= 90) score = 4;
    else if (entropy >= 70) score = 3;
    else if (entropy >= 50) score = 2;
    else if (entropy >= 30) score = 1;
    if (findings.some((f) => f.severity === 'danger')) score = Math.min(score, 1);
    if (findings.some((f) => f.severity === 'warning')) score = Math.min(score, 2);

    return { score, entropy, findings };
  }

  function randomInt(max) {
    if (max <= 0) return 0;
    const buffer = new Uint32Array(1);
    if (window.crypto && crypto.getRandomValues) crypto.getRandomValues(buffer);
    else return Math.floor(Math.random() * max);
    return buffer[0] % max;
  }
  function pick(chars) { return chars[randomInt(chars.length)]; }
  function generate(length = 20) {
    const lower = 'abcdefghijkmnpqrstuvwxyz';
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const digits = '23456789';
    const all = lower + upper + digits + symbols;
    const chars = [pick(lower), pick(upper), pick(digits), pick(symbols)];
    const target = Math.max(8, Number(length) || 20);
    while (chars.length < target) chars.push(pick(all));
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
  }
  function crackTime(entropy) {
    const seconds = Math.pow(2, Math.max(0, entropy) - 1) / 1e10;
    if (seconds < 1) return 'instantly';
    if (seconds < 60) return Math.round(seconds) + ' seconds';
    if (seconds < 3600) return Math.round(seconds / 60) + ' minutes';
    if (seconds < 86400) return Math.round(seconds / 3600) + ' hours';
    if (seconds < 31557600) return Math.round(seconds / 86400) + ' days';
    const years = seconds / 31557600;
    if (years < 1000) return Math.round(years) + ' years';
    if (years < 1e6) return (years / 1e3).toFixed(1) + ' thousand years';
    if (years < 1e9) return (years / 1e6).toFixed(1) + ' million years';
    if (years < 1e12) return (years / 1e9).toFixed(1) + ' billion years';
    return '> 1 trillion years';
  }

  return { analyze, generate, crackTime, symbols };
})();

/* ---------------- scam message heuristics ---------------- */
const MessageAnalyzer = (() => {
  const urgencyPhrases = [
    'urgent', 'immediately', 'within 24 hours', 'last warning', 'final notice',
    'act now', 'expires today', 'account suspended', 'account blocked',
    'limited time', 'right now', 'before it is too late',
  ];
  const sensitivePhrases = [
    'otp', 'one-time password', 'one time password', 'pin', 'cvv', 'password',
    'upi pin', 'mpin', 'aadhaar', 'pan card', 'card number', 'net banking',
    'seed phrase', 'recovery phrase', 'private key',
  ];
  const moneyPhrases = [
    'gift card', 'bitcoin', 'crypto', 'usdt', 'processing fee', 'clearance fee',
    'send money', 'transfer money', 'wire transfer', 'western union', 'pay now',
    'refund fee', 'security deposit',
  ];
  const prizePhrases = [
    'lottery', 'jackpot', 'lucky draw', 'you have won', "you've won", 'winner',
    'prize', 'cashback reward', 'claim your', 'free iphone', 'selected winner',
  ];
  const jobPhrases = [
    'work from home', 'part time job', 'daily income', 'earn money', 'easy money',
    'telegram', 'whatsapp us', 'no experience needed', 'investment plan', 'guaranteed returns',
  ];
  const threatPhrases = [
    'legal action', 'fir', 'police case', 'court notice', 'disconnect',
    'deactivate', 'permanently blocked', 'arrest warrant', 'customs',
  ];
  const impersonationPhrases = [
    'bank', 'customer care', 'support team', 'government', 'income tax',
    'delivery failed', 'parcel', 'courier', 'electricity bill', 'kyc update',
  ];

  function extractLinks(text) {
    const regex = /\b(?:https?:\/\/|www\.)[^\s<>"'`]+|(?<![@\w.-])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+\.(?:com|in|net|org|io|co|xyz|top|click|link|live|buzz|tk|ml|ga|cf|gq|info|me|app|dev|site|online|store|shop|club|fun|icu|rest|fit|sbs|cam|work)(?:\/[^\s<>"'`]*)?/gi;
    const matches = text.match(regex) || [];
    const seen = new Set();
    const result = [];
    for (let value of matches) {
      value = value.replace(/[.,;:!?)\]}'"]+$/, '');
      if (!value) continue;
      if (!/^https?:\/\//i.test(value) && !/^www\./i.test(value)) value = 'https://' + value;
      const key = value.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      result.push(value);
    }
    return result;
  }

  function analyze(text) {
    const input = String(text || '').trim();
    if (!input) return { riskScore: 0, findings: [], links: [] };
    const lowered = input.toLowerCase();
    const findings = [];
    const add = (title, detail, severity) => findings.push({ title, detail, severity, category: 'Message' });
    const links = extractLinks(input).map((value) => URLAnalyzer.analyze(value));

    const urgencyHits = urgencyPhrases.filter((phrase) => lowered.includes(phrase));
    if (urgencyHits.length) {
      add('Pressure tactics',
        `Uses urgency such as “${urgencyHits.slice(0, 3).join('”, “')}”. Real organizations rarely force instant action by message.`,
        urgencyHits.length >= 2 ? 'danger' : 'warning');
    }
    const sensitiveHits = sensitivePhrases.filter((phrase) => lowered.includes(phrase));
    if (sensitiveHits.length) {
      add('Requests sensitive information',
        `Mentions ${sensitiveHits.slice(0, 4).join(', ')}. Never share these by message or call.`, 'danger');
    }
    const moneyHits = moneyPhrases.filter((phrase) => lowered.includes(phrase));
    if (moneyHits.length) {
      add('Money or crypto request',
        `Mentions ${moneyHits.slice(0, 4).join(', ')}. Advance-fee and crypto scams often start this way.`, 'danger');
    }
    const prizeHits = prizePhrases.filter((phrase) => lowered.includes(phrase));
    if (prizeHits.length) {
      add('Prize or lottery bait',
        `Mentions ${prizeHits.slice(0, 3).join(', ')}. You cannot win a lottery you never entered.`, 'warning');
    }
    const jobHits = jobPhrases.filter((phrase) => lowered.includes(phrase));
    if (jobHits.length) {
      add('Too-good-to-be-true job offer',
        `Mentions ${jobHits.slice(0, 3).join(', ')}. Job scams often demand fees or crypto deposits.`, 'warning');
    }
    const threatHits = threatPhrases.filter((phrase) => lowered.includes(phrase));
    if (threatHits.length) {
      add('Intimidation',
        `Mentions ${threatHits.slice(0, 3).join(', ')}. Threats are used to stop you from verifying the claim.`, 'warning');
    }
    const impersonationHits = impersonationPhrases.filter((phrase) => lowered.includes(phrase));
    if (impersonationHits.length) {
      add('Impersonation theme',
        `References ${impersonationHits.slice(0, 3).join(', ')}. Verify through the official app or a number you looked up yourself.`, 'info');
    }
    if (links.length) {
      const dangerous = links.filter((link) => verdictOf(link.findings) === 'danger');
      const warnings = links.filter((link) => verdictOf(link.findings) === 'warning');
      if (dangerous.length) {
        add('Dangerous embedded link',
          `The message contains ${dangerous.length} dangerous link(s), including ${dangerous[0].host || 'an unknown host'}.`, 'danger');
      } else if (warnings.length) {
        add('Suspicious embedded link',
          `The message contains ${warnings.length} link(s) with caution flags, including ${warnings[0].host || 'an unknown host'}.`, 'warning');
      } else {
        add('Embedded links',
          `${links.length} link(s) found. Open them only if you trust the sender and expected the message.`, 'info');
      }
    }
    if (!findings.length) {
      add('No scam patterns', 'No common smishing patterns were detected. This does not prove the sender is genuine.', 'info');
    }
    const messageScore = riskScoreFor(findings);
    const linkScore = links.reduce((max, link) => Math.max(max, link.riskScore), 0);
    const riskScore = Math.min(100, Math.max(messageScore, linkScore) + (links.length > 1 ? 5 : 0));
    add('Offline analysis',
      'Only local keyword and URL heuristics were used. No message content left this device.', 'info');
    return { riskScore, findings, links };
  }

  function preview(text) {
    return String(text || '').trim().replace(/\s+/g, ' ').slice(0, 60);
  }

  return { analyze, extractLinks, preview };
})();

/* ---------------- local file inspection ---------------- */
const FileAnalyzer = (() => {
  const maxFiles = 60;
  const riskyExtensions = new Set([
    'exe', 'bat', 'cmd', 'scr', 'msi', 'jar', 'apk', 'dmg', 'pkg', 'sh',
    'command', 'vbs', 'js', 'ps1', 'dylib', 'ipa', 'lnk', 'com', 'iso',
    'img', 'vhd', 'mobileconfig',
  ]);
  const benignExtensions = new Set([
    'pdf', 'jpg', 'jpeg', 'png', 'gif', 'heic', 'webp', 'txt', 'doc',
    'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'mp3', 'm4a', 'mp4', 'mov',
    'csv', 'rtf', 'json', 'xml', 'zip',
  ]);
  const macroExtensions = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xlam', 'ppsm', 'sldm']);
  const signatures = [
    [0x4D, 0x5A],
    [0x7F, 0x45, 0x4C, 0x46],
    [0xCF, 0xFA, 0xED, 0xFE],
    [0xFE, 0xED, 0xFA, 0xCF],
    [0xCA, 0xFE, 0xBA, 0xBE],
    [0xCA, 0xFE, 0xBA, 0xBF],
  ];
  const lureWords = [
    'invoice', 'payment', 'receipt', 'statement', 'refund', 'tax',
    'salary', 'payslip', 'delivery', 'parcel', 'tracking', 'kyc',
    'aadhaar', 'pan card', 'otp', 'password', 'wallet', 'seed',
    'recovery', 'crypto', 'bitcoin', 'prize', 'lottery', 'winner',
    'urgent', 'final notice', 'legal', 'court', 'police', 'customs',
  ];
  const scriptExtensions = new Set([
    'js', 'mjs', 'html', 'htm', 'svg', 'sh', 'command', 'ps1', 'vbs',
    'bat', 'cmd', 'py', 'rb', 'pl', 'php', 'txt', 'rtf',
  ]);
  const entropyExtensions = new Set(['exe', 'dll', 'scr', 'dylib', 'so', 'bin', 'dat', 'apk', 'jar']);
  const scriptPatterns = [
    ['powershell -enc', 'Encoded PowerShell command'],
    ['-encodedcommand', 'Encoded PowerShell command'],
    ['invoke-expression', 'PowerShell expression execution'],
    ['iex (', 'PowerShell expression execution'],
    ['fromcharcode', 'Obfuscated JavaScript'],
    ['eval(', 'Dynamic JavaScript evaluation'],
    ['document.write(unescape', 'Obfuscated JavaScript'],
    ['base64 -d', 'Base64 decoding command'],
    ['| sh', 'Pipes downloaded content into a shell'],
    ['| bash', 'Pipes downloaded content into a shell'],
    ['chmod +x', 'Makes a downloaded file executable'],
    ['osascript', 'AppleScript execution'],
    ['wscript.shell', 'Windows Script Host usage'],
    ['mshta', 'Windows HTML application execution'],
    ['certutil -decode', 'Certificate utility abuse'],
    ['<script', 'Embedded script tag'],
    ['javascript:', 'JavaScript URL'],
    ['\\objdata', 'Embedded RTF object'],
    ['\\objupdate', 'Automatic RTF object update'],
  ];

  async function readBytes(blob) {
    return new Uint8Array(await blob.arrayBuffer());
  }
  function startsWithBytes(bytes, signature) {
    if (bytes.length < signature.length) return false;
    return signature.every((byte, index) => bytes[index] === byte);
  }
  function decodeText(bytes) {
    try { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); }
    catch (_) { return ''; }
  }
  function shannonEntropy(bytes) {
    if (!bytes.length) return 0;
    const counts = new Uint32Array(256);
    for (const byte of bytes) counts[byte]++;
    const total = bytes.length;
    let entropy = 0;
    for (const count of counts) {
      if (!count) continue;
      const probability = count / total;
      entropy -= probability * Math.log2(probability);
    }
    return entropy;
  }
  function hexDigest(buffer) {
    return Array.from(new Uint8Array(buffer)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function analyze(file, deep, blocklist) {
    const findings = [];
    const name = file.name || 'file';
    const lowercasedName = name.toLowerCase();
    const components = lowercasedName.split('.');
    const ext = components.length > 1 ? components[components.length - 1] : '';
    const add = (title, detail, severity) => findings.push({
      title, detail, severity, category: 'File', path: name,
    });

    if (name.startsWith('.')) {
      add('Hidden file', 'Files starting with a dot are hidden from normal browsing. Inspect them before opening.', 'info');
    }
    if (components.length >= 3 && riskyExtensions.has(ext) && benignExtensions.has(components[components.length - 2])) {
      add('Double extension',
        `Looks like a “.${components[components.length - 2]}” file but is really “.${ext}”. This is a classic disguise.`, 'danger');
    } else if (riskyExtensions.has(ext)) {
      add('Executable or installer type',
        `“.${ext}” files can contain runnable code or install software. Harmless on iOS, but risky if forwarded to another device.`, 'warning');
    }
    if (macroExtensions.has(ext)) {
      add('Macro-enabled document',
        `“.${ext}” files can carry Visual Basic macros. Only enable content for documents you expected and trust.`, 'warning');
    }
    const lure = lureWords.find((word) => lowercasedName.includes(word));
    if (lure) {
      const risky = riskyExtensions.has(ext) || macroExtensions.has(ext) || components.length >= 3;
      add('Social-engineering filename',
        `Contains the lure word “${lure}”. Scam campaigns often disguise payloads as invoices, refunds, deliveries or urgent notices.`,
        risky ? 'warning' : 'info');
    }
    if (file.size === 0) {
      add('Empty file', 'The file has no content. It may be a placeholder or a failed download.', 'info');
    }

    let header = new Uint8Array(0);
    try { header = await readBytes(file.slice(0, 16)); } catch (_) { /* ignore */ }
    const executableMagic = signatures.some((signature) => startsWithBytes(header, signature));
    if (executableMagic && !riskyExtensions.has(ext)) {
      add('Disguised executable',
        `The file header is a native executable, but the name ends in “${ext ? '.' + ext : 'no extension'}”. The extension does not match the content.`,
        benignExtensions.has(ext) ? 'danger' : 'warning');
    }

    if (deep && ext === 'pdf' && file.size > 0) {
      try {
        const text = decodeText(await readBytes(file.slice(0, 4_000_000)));
        const tokens = ['/JavaScript', '/JS', '/Launch', '/EmbeddedFile', '/OpenAction', '/AA', '/RichMedia', '/XFA']
          .filter((token) => text.includes(token));
        if (tokens.length) {
          add('PDF with active content',
            `Contains ${tokens.slice(0, 5).join(', ')}. Active PDF features can run scripts or launch files.`, 'warning');
        }
        if (text.includes('/Encrypt')) {
          add('Encrypted PDF', 'Password-protected or encrypted PDFs hide their content from scanners.', 'info');
        }
      } catch (_) { /* ignore */ }
    }

    if (deep && scriptExtensions.has(ext) && file.size > 0) {
      try {
        const text = decodeText(await readBytes(file.slice(0, 512_000))).toLowerCase();
        const descriptions = [];
        for (const [token, description] of scriptPatterns) {
          if (text.includes(token) && !descriptions.includes(description)) descriptions.push(description);
        }
        if (descriptions.length) {
          const quietExtensions = new Set(['html', 'htm', 'svg', 'txt']);
          add('Script-like content',
            descriptions.slice(0, 4).join(', ') + '. This is common in websites, but suspicious in a downloaded document.',
            quietExtensions.has(ext) ? 'info' : 'warning');
        }
      } catch (_) { /* ignore */ }
    }

    if (deep && entropyExtensions.has(ext) && file.size > 4096) {
      try {
        const bytes = await readBytes(file.slice(0, 512_000));
        if (bytes.length > 4096) {
          const entropy = shannonEntropy(bytes);
          if (entropy > 7.75) {
            add('High entropy content',
              `Entropy is ${entropy.toFixed(2)} bits/byte, which can indicate packing or encryption.`, 'info');
          }
        }
      } catch (_) { /* ignore */ }
    }

    let hashed = false;
    if (blocklist && blocklist.size > 0 && file.size > 0) {
      if (file.size <= 24 * 1024 * 1024) {
        try {
          if (window.crypto && crypto.subtle) {
            const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
            const hex = hexDigest(digest);
            hashed = true;
            if (blocklist.has(hex)) {
              add('Known-bad hash',
                `SHA-256 ${hex.slice(0, 16)}… matches an entry in your local blocklist.`, 'danger');
            }
          }
        } catch (_) { /* ignore unreadable files */ }
      } else {
        add('Hash skipped for large file',
          'Files over 24 MB are not hashed in the browser, so blocklist matching was skipped for this file.', 'info');
      }
    }

    return { findings, hashed };
  }

  function riskScore(findings) {
    const dangers = findings.filter((f) => f.severity === 'danger').length;
    const warnings = findings.filter((f) => f.severity === 'warning').length;
    const infos = findings.filter((f) => f.severity === 'info').length;
    return Math.min(100, dangers * 35 + warnings * 14 + Math.min(10, infos));
  }

  return { analyze, riskScore, maxFiles };
})();

/* ---------------- shared UI builders ---------------- */
let toastTimer = 0;
const modalLocks = new Set();

function ringHTML(score, size = 118, caption = 'Safety') {
  const value = clamp(Math.round(Number(score) || 0), 0, 100);
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - value / 100);
  return `<div class="ring-wrap${value < 45 ? ' ring-danger' : ''}" style="width:${size}px;height:${size}px">
    <svg viewBox="0 0 100 100" aria-hidden="true">
      <circle class="ring-track" cx="50" cy="50" r="${radius}" stroke-width="8"></circle>
      <circle class="ring-value" cx="50" cy="50" r="${radius}" stroke-width="8"
        stroke-dasharray="${circumference.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"
        transform="rotate(-90 50 50)"></circle>
    </svg>
    <div class="ring-center"><b>${value}</b><span>${esc(caption)}</span></div>
  </div>`;
}
function pillHTML(severity, label) {
  const sev = SEV[severity] ? severity : 'safe';
  return `<span class="pill ${SEV[sev].pill}">${esc(label || SEV[sev].label)}</span>`;
}
function findingsHTML(findings) {
  if (!findings || !findings.length) return '';
  return `<div class="findings">${sortFindings(findings).map((finding) => {
    const sev = SEV[finding.severity] ? finding.severity : 'info';
    return `<div class="finding">
      <span class="finding-icon ${SEV[sev].pill}">${icon(SEV[sev].icon)}</span>
      <div class="finding-copy">
        <strong>${esc(finding.title)}</strong>
        <p>${esc(finding.detail)}</p>
        ${finding.path ? `<span class="finding-path">${esc(finding.path)}</span>` : ''}
      </div>
    </div>`;
  }).join('')}</div>`;
}
function meterHTML(risk, label = 'Risk') {
  const value = clamp(Math.round(Number(risk) || 0), 0, 100);
  return `<div class="meter">
    <div class="meter-head"><span>${esc(label)}</span><b>${value}/100</b></div>
    <div class="meter-track"><span style="width:${value}%"></span></div>
  </div>`;
}
function activityItemHTML(report) {
  const tone = toneOfReport(report);
  const meta = kindMeta(report.kind);
  return `<button type="button" class="activity-item" data-report-open="${esc(report.id)}">
    <span class="activity-icon${tone === 'danger' ? ' danger' : ''}">${icon(meta.icon)}</span>
    <span class="activity-copy">
      <span class="activity-title">${esc(report.title)}</span>
      <span class="activity-meta"><i class="sev-dot ${tone}"></i>${esc(meta.label)} · ${esc(timeAgo(report.date))}</span>
    </span>
    <span class="activity-right">${icon('chevron')}</span>
  </button>`;
}
function reportMarkdown(report) {
  const meta = kindMeta(report.kind);
  const lines = [];
  lines.push(`# Magma Security — ${meta.label}`);
  lines.push('');
  lines.push(`**Report:** ${report.title}  `);
  lines.push(`**Date:** ${fmtDate(report.date, true)}  `);
  const checkup = checkupMeta(report);
  if (checkup) {
    lines.push(`**Checkup score:** ${checkup.score}/100  `);
    lines.push(`**Confirmed:** ${checkup.done} of ${checkup.total}  `);
  } else {
    lines.push(`**Safety score:** ${safetyScore(report)}/100  `);
    lines.push(`**Findings:** ${(report.findings || []).length}  `);
  }
  if (report.kind === 'files') lines.push(`**Files checked:** ${report.filesChecked}  `);
  if (report.duration > 0) lines.push(`**Duration:** ${fmtDuration(report.duration)}  `);
  if (report.cancelled) lines.push('**Status:** Cancelled early  ');
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (!report.findings || !report.findings.length) {
    lines.push('No findings. This does not guarantee a file or link is harmless.');
  } else {
    sortFindings(report.findings).forEach((finding) => {
      const sev = SEV[finding.severity] || SEV.info;
      lines.push(`### [${sev.label}] ${finding.title}`);
      lines.push('');
      lines.push(finding.detail);
      if (finding.path) {
        lines.push('');
        lines.push('`' + finding.path + '`');
      }
      lines.push('');
    });
  }
  lines.push('---');
  lines.push('Generated offline by Magma Security. Heuristic results are not a guarantee.');
  return lines.join('\n');
}
function historyMarkdown(reports) {
  if (!reports.length) return '# Magma Security\n\nNo reports yet.';
  const lines = [];
  lines.push('# Magma Security — History');
  lines.push('');
  lines.push(`${reports.length} local reports exported ${fmtDate(new Date().toISOString(), true)}.`);
  lines.push('');
  reports.forEach((report) => {
    const meta = kindMeta(report.kind);
    lines.push(`## ${meta.label}: ${report.title}`);
    lines.push('');
    lines.push(`- Date: ${fmtDate(report.date, true)}`);
    lines.push(`- Safety: ${safetyScore(report)}/100`);
    lines.push(`- Findings: ${(report.findings || []).length}`);
    if (report.kind === 'files') lines.push(`- Files checked: ${report.filesChecked}`);
    lines.push(`- Duration: ${fmtDuration(report.duration)}`);
    if (report.findings && report.findings.length) {
      lines.push('- Issues: ' + sortFindings(report.findings).slice(0, 5).map((f) => f.title).join(' · '));
    }
    lines.push('');
  });
  lines.push('---');
  lines.push('Generated offline by Magma Security. Heuristic results are not a guarantee.');
  return lines.join('\n');
}

/* ---------------- feedback / files / share ---------------- */
function toast(message, kind = '') {
  if (!els.toast) return;
  clearTimeout(toastTimer);
  els.toast.textContent = message;
  els.toast.className = 'toast show' + (kind ? ' ' + kind : '');
  toastTimer = setTimeout(() => { els.toast.className = 'toast'; }, 2400);
}
function haptic(type = 'light') {
  if (!state.settings.haptics || !navigator.vibrate) return;
  const patterns = { light: 10, success: [12, 40, 12], warning: [20, 50, 20], danger: [30, 60, 30] };
  try { navigator.vibrate(patterns[type] || 10); } catch (_) { /* ignore */ }
}
function setModalLock(key, on) {
  if (on) modalLocks.add(key);
  else modalLocks.delete(key);
  document.body.classList.toggle('sheet-open', modalLocks.size > 0);
}
async function copyText(text, successMessage = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    toast(successMessage, 'success');
    return true;
  } catch (_) { /* fall through */ }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '-1000px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
  textarea.remove();
  if (ok) {
    toast(successMessage, 'success');
    return true;
  }
  showTextSheet('Copy this text', text);
  return false;
}
async function shareText(title, text) {
  if (navigator.share) {
    try {
      await navigator.share({ title, text });
      return true;
    } catch (error) {
      if (error && error.name === 'AbortError') return false;
    }
  }
  return copyText(text, 'Report copied — sharing isn’t available');
}
function downloadText(text, filename, mime = 'text/plain') {
  try {
    const blob = new Blob([text], { type: mime + ';charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    return true;
  } catch (_) {
    toast('Could not create the file', 'danger');
    return false;
  }
}
async function shareOrDownload(text, filename, mime, title) {
  try {
    const file = new File([text], filename, { type: mime });
    if (navigator.canShare && navigator.canShare({ files: [file] })) {
      await navigator.share({ files: [file], title });
      return;
    }
  } catch (error) {
    if (error && error.name === 'AbortError') return;
  }
  downloadText(text, filename, mime);
  toast('File saved to Downloads', 'success');
}

/* ---------------- sheets ---------------- */
function openSheet(html) {
  if (!els.sheetContent || !els.sheetWrap) return;
  if (!els.sheetWrap.classList.contains('open')) {
    state.lastFocus = document.activeElement && document.activeElement !== document.body ? document.activeElement : null;
  }
  els.sheetContent.innerHTML = html;
  els.sheetWrap.classList.add('open');
  els.sheetWrap.setAttribute('aria-hidden', 'false');
  setModalLock('sheet', true);
  setTimeout(() => {
    const target = els.sheetContent.querySelector('[data-close-sheet]');
    if (target) {
      try { target.focus({ preventScroll: true }); } catch (_) { /* ignore */ }
    }
  }, 80);
}
function closeSheet() {
  if (!els.sheetWrap) return;
  els.sheetWrap.classList.remove('open');
  els.sheetWrap.setAttribute('aria-hidden', 'true');
  setModalLock('sheet', false);
  const previous = state.lastFocus;
  state.lastFocus = null;
  if (previous && typeof previous.focus === 'function') {
    setTimeout(() => { try { previous.focus({ preventScroll: true }); } catch (_) { /* ignore */ } }, 50);
  }
  setTimeout(() => {
    if (!els.sheetWrap.classList.contains('open')) {
      els.sheetContent.innerHTML = '';
      state.sheetReport = null;
    }
  }, 420);
}
function sheetCloseButton() {
  return `<button class="icon-btn small" data-close-sheet aria-label="Close">${icon('close')}</button>`;
}
function confirmSheet({ title, message, confirmLabel = 'Confirm', danger = true, onConfirm }) {
  state.pendingConfirm = onConfirm;
  openSheet(`<div class="sheet-head">
      <div><span class="eyebrow">CONFIRM</span><h2 class="sheet-title">${esc(title)}</h2></div>
      ${sheetCloseButton()}
    </div>
    <p class="confirm-text">${esc(message)}</p>
    <div class="btn-row">
      <button class="btn btn-secondary" data-close-sheet>Cancel</button>
      <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-sheet-action="confirm">${esc(confirmLabel)}</button>
    </div>`);
}
function showTextSheet(title, text) {
  openSheet(`<div class="sheet-head">
      <div><span class="eyebrow">COPY</span><h2 class="sheet-title">${esc(title)}</h2></div>
      ${sheetCloseButton()}
    </div>
    <div class="decoded-box">${esc(text)}</div>
    <div class="sheet-actions">
      <button class="btn btn-primary btn-block" data-sheet-action="copy-decoded">Copy text</button>
    </div>`);
  state.qrText = text;
}
function openReportSheet(report) {
  if (!report) return;
  state.sheetReport = report;
  const meta = kindMeta(report.kind);
  const checkup = checkupMeta(report);
  const chips = checkup
    ? [
        `<span>${esc(meta.label)}</span>`,
        `<span>${checkup.done}/${checkup.total} confirmed</span>`,
        `<span>${checkup.score}/100 score</span>`,
      ]
    : [
        `<span>${esc(meta.label)}</span>`,
        `<span>${(report.findings || []).length} finding${(report.findings || []).length === 1 ? '' : 's'}</span>`,
      ];
  if (!checkup && report.kind === 'files') chips.push(`<span>${report.filesChecked} file${report.filesChecked === 1 ? '' : 's'} checked</span>`);
  if (checkup) chips.push('<span>Guided checkup</span>');
  if (report.duration) chips.push(`<span>${fmtDuration(report.duration)}</span>`);
  if (report.cancelled) chips.push('<span>Cancelled early</span>');
  openSheet(`<div class="sheet-head">
      <div>
        <span class="eyebrow">REPORT · ${esc(meta.label.toUpperCase())}</span>
        <h2 class="sheet-title">${esc(report.title)}</h2>
        <span class="sheet-date">${esc(fmtDate(report.date, true))}</span>
      </div>
      ${sheetCloseButton()}
    </div>
    <div class="result-main">
      ${ringHTML(safetyScore(report), 102, checkup ? 'Checkup' : 'Safety')}
      <div class="result-copy">
        <h3>${esc(reportHeadline(report))}</h3>
        <span class="result-host">${esc(meta.label)} · ${checkup ? 'guided, not a scan' : threatCount(report) + ' serious'}</span>
        <span class="saved-chip${report.savedToHistory === false ? ' off' : ''}">${report.savedToHistory === false ? 'Not saved · auto-save is off' : 'Stored locally on this device'}</span>
      </div>
    </div>
    <div class="summary-chips">${chips.join('')}</div>
    ${report.findings && report.findings.length
      ? findingsHTML(report.findings)
      : '<div class="result-note">No findings were recorded. This does not guarantee that the content is harmless.</div>'}
    <div class="result-actions">
      <button class="btn btn-secondary" data-sheet-action="share-report">${icon('share')}Share</button>
      <button class="btn btn-secondary" data-sheet-action="copy-report">${icon('copy')}Copy Markdown</button>
    </div>
    <div class="sheet-actions">
      <button class="btn btn-danger btn-block" data-sheet-action="delete-report">${icon('trash')}Delete this report</button>
    </div>`);
}
function openHistorySheet() {
  const reports = state.reports;
  const totalThreats = reports.reduce((sum, report) => sum + threatCount(report), 0);
  const average = reports.length
    ? Math.round(reports.reduce((sum, report) => sum + safetyScore(report), 0) / reports.length)
    : null;
  const shown = reports.slice(0, 80);
  openSheet(`<div class="sheet-head">
      <div><span class="eyebrow">LOCAL HISTORY</span><h2 class="sheet-title">Your checks</h2>
      <span class="sheet-date">${reports.length} report${reports.length === 1 ? '' : 's'} · ${totalThreats} issue${totalThreats === 1 ? '' : 's'}${average !== null ? ' · ' + average + '/100 avg safety' : ''}</span></div>
      ${sheetCloseButton()}
    </div>
    ${shown.length
      ? `<div class="list-card">${shown.map(activityItemHTML).join('')}</div>`
      : `<div class="empty-state">${icon('history')}No reports yet. Run a link, message, file or phone check first.</div>`}
    ${reports.length > shown.length ? `<p class="fineprint" style="margin-top:10px">Showing the latest ${shown.length} of ${reports.length} reports.</p>` : ''}
    <div class="result-actions">
      <button class="btn btn-secondary" data-sheet-action="export-md">${icon('download')}Markdown</button>
      <button class="btn btn-secondary" data-sheet-action="export-json">${icon('download')}JSON</button>
    </div>
    ${reports.length ? `<div class="sheet-actions"><button class="btn btn-danger btn-block" data-sheet-action="clear-history">${icon('trash')}Clear all history</button></div>` : ''}`);
}

/* ---------------- element references ---------------- */
const els = {
  hero: $('#hero'),
  stats: $('#stats'),
  recentList: $('#recentList'),
  tipText: $('#tipText'),
  installBanner: $('#installBanner'),
  installBannerClose: $('#installBannerClose'),

  linkInput: $('#linkInput'),
  linkPaste: $('#linkPaste'),
  linkAnalyze: $('#linkAnalyze'),
  linkResult: $('#linkResult'),

  pwdInput: $('#pwdInput'),
  pwdToggle: $('#pwdToggle'),
  pwdClear: $('#pwdClear'),
  pwdResult: $('#pwdResult'),
  pwdLength: $('#pwdLength'),
  pwdLengthOut: $('#pwdLengthOut'),
  pwdGenerated: $('#pwdGenerated'),
  pwdGenerate: $('#pwdGenerate'),
  pwdCopy: $('#pwdCopy'),
  genMeta: $('#genMeta'),

  msgInput: $('#msgInput'),
  msgCount: $('#msgCount'),
  msgAnalyze: $('#msgAnalyze'),
  msgClear: $('#msgClear'),
  msgResult: $('#msgResult'),

  deepScan: $('#deepScan'),
  fileInput: $('#fileInput'),
  dropZone: $('#dropZone'),
  pickFilesBtn: $('#pickFilesBtn'),
  scanProgress: $('#scanProgress'),
  scanStatus: $('#scanStatus'),
  scanPercent: $('#scanPercent'),
  scanBar: $('#scanBar'),
  scanCurrent: $('#scanCurrent'),
  cancelScan: $('#cancelScan'),
  scanSummary: $('#scanSummary'),
  fileResults: $('#fileResults'),

  deviceHero: $('#deviceHero'),
  deviceChecks: $('#deviceChecks'),
  hardeningList: $('#hardeningList'),
  hardeningCount: $('#hardeningCount'),
  runDeviceAudit: $('#runDeviceAudit'),
  checkupProgressBar: $('#checkupProgressBar'),
  checkupProgressText: $('#checkupProgressText'),
  checkupCount: $('#checkupCount'),

  historyStats: $('#historyStats'),
  blocklistCount: $('#blocklistCount'),
  importBlocklist: $('#importBlocklist'),
  blocklistInput: $('#blocklistInput'),
  clearBlocklist: $('#clearBlocklist'),

  hapticsToggle: $('#hapticsToggle'),
  autoSaveToggle: $('#autoSaveToggle'),
  deepDefaultToggle: $('#deepDefaultToggle'),

  exportMd: $('#exportMd'),
  exportJson: $('#exportJson'),
  clearHistory: $('#clearHistory'),
  privacyBtn: $('#privacyBtn'),
  installBtn: $('#installBtn'),
  showIntro: $('#showIntro'),
  eraseData: $('#eraseData'),
  platformMeta: $('#platformMeta'),

  sheetWrap: $('#sheetWrap'),
  sheetContent: $('#sheetContent'),
  toast: $('#toast'),

  onboarding: $('#onboarding'),
  obTrack: $('#obTrack'),
  obDots: $('#obDots'),
  obNext: $('#obNext'),
  obSkip: $('#obSkip'),
  obSkipTop: $('#obSkipTop'),

  qrOverlay: $('#qrOverlay'),
  qrVideo: $('#qrVideo'),
  qrClose: $('#qrClose'),
  qrTorch: $('#qrTorch'),
  qrStatus: $('#qrStatus'),
  qrFallback: $('#qrFallback'),
  qrPhotoBtn: $('#qrPhotoBtn'),
  qrPhotoLink: $('#qrPhotoLink'),
  qrPhotoInput: $('#qrPhotoInput'),
  qrCanvas: $('#qrCanvas'),
  qrFrame: $('#qrFrame'),
};

const VIEWS = ['home', 'scan', 'analyze', 'device', 'settings'];
const MODES = ['link', 'password', 'message'];

/* ---------------- navigation ---------------- */
function setMode(mode) {
  if (!MODES.includes(mode)) mode = 'link';
  state.mode = mode;
  $$('.seg-btn').forEach((button) => {
    const active = button.dataset.mode === mode;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  $$('.panel').forEach((panel) => panel.classList.toggle('active', panel.dataset.panel === mode));
}

function navigate(view, opts = {}) {
  if (!VIEWS.includes(view)) view = 'home';
  const changed = state.view !== view;
  state.view = view;
  $$('.view').forEach((section) => section.classList.toggle('active', section.dataset.view === view));
  $$('.tab').forEach((tab) => {
    const active = tab.dataset.nav === view;
    tab.classList.toggle('active', active);
    if (active) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  });
  if (opts.mode) setMode(opts.mode);
  if (view === 'home') renderHome();
  if (view === 'device') renderDevice();
  if (view === 'settings') renderSettings();
  if (changed && !opts.keepScroll) window.scrollTo(0, 0);
}

function renderActiveView() {
  if (state.view === 'home') renderHome();
  else if (state.view === 'device') renderDevice();
  else if (state.view === 'settings') renderSettings();
}

/* ---------------- home ---------------- */
const TIPS = [
  'Use an alphanumeric passcode. Four digits is only 10,000 guesses.',
  'Turn on Stolen Device Protection in Settings → Face ID & Passcode.',
  'Never share an OTP, UPI PIN or recovery phrase — even with “support”.',
  'Long passwords beat complicated ones. Four random words are strong.',
  'Check the registered domain, not the subdomain, before you tap a link.',
  'Automatic iOS updates close known holes while you sleep.',
  'A QR code hides its destination. Preview it with Magma before opening.',
  'Turn off lock-screen access to Control Center and Notification Center.',
  'If a message creates urgency, verify through the official app instead.',
  'Review Settings → General → VPN & Device Management for unknown profiles.',
];

function latestReport() {
  return state.reports.length ? state.reports[0] : null;
}

function heroHTML() {
  const report = latestReport();
  if (!report) {
    return `<div class="card hero">
      <div class="hero-glow"></div>
      <div class="hero-top">
        <div>
          <span class="hero-label">WELCOME TO MAGMA</span>
          <h1 class="hero-title">Your quiet<br>line of defense.</h1>
        </div>
        <span class="local-chip"><i></i>LOCAL</span>
      </div>
      <div class="hero-unaudited">
        <span class="shield-orb">${icon('shield')}</span>
        <div class="hero-copy">
          <span class="hero-datum">NO CHECKS YET</span>
          <strong>Start with a link, a QR code or a device audit.</strong>
          <p>Every engine runs on this phone. Nothing you paste is uploaded.</p>
        </div>
      </div>
      <div class="hero-actions">
        <button class="btn btn-primary" data-quick="link">${icon('link')}Check a link</button>
        <button class="btn btn-secondary" data-quick="checkup">${icon('shield-check')}Phone checkup</button>
      </div>
    </div>`;
  }

  const meta = kindMeta(report.kind);
  const tone = toneOfReport(report);
  const score = safetyScore(report);
  return `<div class="card hero">
    <div class="hero-glow"></div>
    <div class="hero-top">
      <div>
        <span class="hero-label">LATEST CHECK · ${esc(meta.label.toUpperCase())}</span>
        <h1 class="hero-title">${esc(reportHeadline(report))}</h1>
      </div>
      <span class="pill ${SEV[tone].pill}">${esc(SEV[tone].label)}</span>
    </div>
    <div class="hero-main">
      ${ringHTML(score, 118, 'Safety')}
      <div class="hero-copy">
        <span class="hero-datum">${esc(timeAgo(report.date))}</span>
        <strong>${esc(report.title)}</strong>
        <span class="hero-note">${(report.findings || []).length} finding${(report.findings || []).length === 1 ? '' : 's'} · ${threatCount(report)} serious</span>
        <p>Saved locally. Tap recent activity to review the full report.</p>
      </div>
    </div>
    <div class="hero-actions">
      <button class="btn btn-primary" data-quick="link">${icon('search')}New check</button>
      <button class="btn btn-secondary" data-quick="checkup">${icon('shield-check')}Phone checkup</button>
    </div>
  </div>`;
}

function renderHome() {
  if (!els.hero) return;
  els.hero.innerHTML = heroHTML();

  if (els.stats) {
    const threats = state.reports.reduce((sum, report) => sum + threatCount(report), 0);
    const files = state.reports.reduce((sum, report) => sum + (report.kind === 'files' ? report.filesChecked : 0), 0);
    const hardening = HARDENING.filter((item) => state.hardening[item.key]).length;
    els.stats.innerHTML = `
      <div class="stat-card accent"><span class="stat-value">${state.reports.length}</span><span class="stat-label">Checks run</span></div>
      <div class="stat-card"><span class="stat-value">${threats}</span><span class="stat-label">Issues found</span></div>
      <div class="stat-card"><span class="stat-value">${files}</span><span class="stat-label">Files scanned</span></div>
      <div class="stat-card"><span class="stat-value">${hardening}/${HARDENING.length}</span><span class="stat-label">Hardening</span></div>`;
  }

  if (els.recentList) {
    const recent = state.reports.slice(0, 4);
    els.recentList.innerHTML = recent.length
      ? `<div class="list-card">${recent.map(activityItemHTML).join('')}</div>`
      : `<div class="empty-state">${icon('history')}No checks yet. Your last four reports will appear here.</div>`;
  }

  if (els.tipText) {
    const index = Math.floor(Date.now() / 86400000) % TIPS.length;
    els.tipText.textContent = TIPS[index];
  }
}

/* ---------------- link check ---------------- */
function linkHeadline(result) {
  if (!result.host) return 'Not a valid address';
  const tone = verdictOf(result.findings);
  if (tone === 'danger') return 'High risk';
  if (tone === 'warning') return 'Handle with care';
  return 'No major red flags';
}

function renderLinkResult(result) {
  if (!els.linkResult) return;
  if (!result) { els.linkResult.innerHTML = ''; return; }
  const tone = verdictOf(result.findings);
  const label = tone === 'danger' ? 'Danger' : tone === 'warning' ? 'Caution' : 'Clean';
  const safety = clamp(100 - result.riskScore, 0, 100);
  const showRing = !!result.host || tone !== 'safe';
  const mark = showRing
    ? ringHTML(safety, 96, 'Safety')
    : `<span class="shield-orb">${icon('search')}</span>`;
  els.linkResult.innerHTML = `<div class="result-card${tone === 'danger' ? ' result-danger' : tone === 'warning' ? ' result-warning' : ''}">
    <div class="result-top">
      <span class="eyebrow">${icon('link', 'tiny')} LINK CHECK</span>
      ${pillHTML(tone, label)}
    </div>
    <div class="result-main">
      ${mark}
      <div class="result-copy">
        <h3>${esc(linkHeadline(result))}</h3>
        <span class="result-host">${esc(result.host || 'No host detected')}</span>
        ${result.reportId ? '<span class="saved-chip">Saved to history</span>' : ''}
      </div>
    </div>
    ${findingsHTML(result.findings)}
    <div class="result-note">This check used local heuristics only. No page was opened, no file downloaded and no reputation service queried.</div>
    <div class="result-actions">
      <button class="btn btn-secondary" data-action="copy-link-report">${icon('copy')}Copy report</button>
      <button class="btn btn-secondary" data-action="share-link-report">${icon('share')}Share</button>
    </div>
    <p class="result-disclaimer">A clean result is not proof of safety. Check the sender and the registered domain before entering any data.</p>
  </div>`;
}

function analyzeLinkValue(value) {
  const result = URLAnalyzer.analyze(value);
  if (!result.host) {
    state.liveReports.link = result;
    renderLinkResult(result);
    haptic('warning');
    return result;
  }

  let saved = null;
  if (state.settings.autoSave) {
    saved = makeReport({
      kind: 'link',
      title: result.host,
      findings: result.findings,
      riskScore: result.riskScore,
    });
    result.reportId = saved.id;
    saveReport(saved);
  }
  state.liveReports.link = result;
  renderLinkResult(result);
  const tone = verdictOf(result.findings);
  haptic(tone === 'danger' ? 'danger' : tone === 'warning' ? 'warning' : 'success');
  return result;
}

function analyzeLink() {
  const value = els.linkInput ? els.linkInput.value.trim() : '';
  if (!value) {
    toast('Paste a link first', 'warning');
    if (els.linkInput) els.linkInput.focus();
    return;
  }
  const result = analyzeLinkValue(value);
  if (result.host) toast(result.reportId ? 'Link checked and saved' : 'Link checked', 'success');
}

function linkReportForShare() {
  const result = state.liveReports.link;
  if (!result) return null;
  if (result.reportId) {
    const stored = state.reports.find((report) => report.id === result.reportId);
    if (stored) return stored;
  }
  return makeReport({
    kind: 'link',
    title: result.host || 'Link check',
    findings: result.findings,
    riskScore: result.riskScore,
  });
}

/* ---------------- password check ---------------- */
const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Excellent'];

function renderPasswordResult(analysis) {
  if (!els.pwdResult) return;
  if (!analysis || !els.pwdInput.value) { els.pwdResult.innerHTML = ''; return; }
  const score = clamp(Number(analysis.score) || 0, 0, 4);
  const tone = score <= 1 ? 'danger' : score === 2 ? 'warning' : 'safe';
  const label = STRENGTH_LABELS[score];
  const entropy = Math.round(analysis.entropy || 0);
  const crack = PasswordAnalyzer.crackTime(analysis.entropy || 0);
  const bars = Array.from({ length: 4 }, (_, index) => {
    const on = index < score ? ` on-${Math.max(1, score)}` : '';
    return `<i class="${on.trim()}"></i>`;
  }).join('');
  els.pwdResult.innerHTML = `<div class="result-card${tone === 'danger' ? ' result-danger' : tone === 'warning' ? ' result-warning' : ''}">
    <div class="result-top">
      <span class="eyebrow">${icon('key', 'tiny')} PASSWORD STRENGTH</span>
      ${pillHTML(tone, label)}
    </div>
    <div class="strength-head">
      <h3>${esc(label)}</h3>
      <span>Est. crack time<br><b>${esc(crack)}</b></span>
    </div>
    <div class="strength-bars">${bars}</div>
    <div class="meta-grid">
      <div class="meta-item"><span>Length</span><strong>${els.pwdInput.value.length} chars</strong></div>
      <div class="meta-item"><span>Entropy</span><strong>${entropy} bits</strong></div>
    </div>
    ${findingsHTML(analysis.findings)}
    <div class="result-note">Password checks are never saved and never sent. This page cannot detect whether a password appears in an online breach dump.</div>
  </div>`;
}

function updatePasswordLive() {
  if (!els.pwdInput) return;
  const value = els.pwdInput.value;
  if (!value) { renderPasswordResult(null); return; }
  renderPasswordResult(PasswordAnalyzer.analyze(value));
}

function generatePassword() {
  if (!els.pwdLength || !els.pwdGenerated) return;
  const length = clamp(Number(els.pwdLength.value) || 20, 12, 40);
  const password = PasswordAnalyzer.generate(length);
  state.generatedPwd = password;
  if (els.pwdLengthOut) els.pwdLengthOut.textContent = String(length);
  if (els.genMeta) els.genMeta.textContent = length + ' chars';
  els.pwdGenerated.innerHTML = `<span class="mono">${esc(password)}</span>`;
}

/* ---------------- message check ---------------- */
function messageHeadline(result) {
  const tone = verdictOf(result.findings);
  if (tone === 'danger') return 'Likely a scam';
  if (tone === 'warning') return 'Suspicious message';
  return 'No obvious scam patterns';
}

function renderMessageResult(result) {
  if (!els.msgResult) return;
  if (!result) { els.msgResult.innerHTML = ''; return; }
  const tone = verdictOf(result.findings);
  const label = tone === 'danger' ? 'Danger' : tone === 'warning' ? 'Caution' : 'Clean';
  const safety = clamp(100 - result.riskScore, 0, 100);
  const linksHTML = result.links && result.links.length
    ? `<div class="embedded-links">${result.links.map((link, index) => {
      const linkTone = verdictOf(link.findings);
      return `<button type="button" class="embedded-link" data-embedded-link="${index}">
        ${icon('globe')}
        <span class="el-copy">
          <span class="el-host">${esc(link.host || link.input || 'Unknown link')}</span>
          <span class="el-meta">${esc(SEV[linkTone].label)} · risk ${link.riskScore}/100 · tap to analyze</span>
        </span>
        ${icon('chevron')}
      </button>`;
    }).join('')}</div>`
    : '';
  els.msgResult.innerHTML = `<div class="result-card${tone === 'danger' ? ' result-danger' : tone === 'warning' ? ' result-warning' : ''}">
    <div class="result-top">
      <span class="eyebrow">${icon('message', 'tiny')} MESSAGE CHECK</span>
      ${pillHTML(tone, label)}
    </div>
    <div class="result-main">
      ${ringHTML(safety, 96, 'Safety')}
      <div class="result-copy">
        <h3>${esc(messageHeadline(result))}</h3>
        <span class="result-host">${(result.findings || []).length} finding${(result.findings || []).length === 1 ? '' : 's'}${result.links && result.links.length ? ' · ' + result.links.length + ' link(s)' : ''}</span>
        ${result.reportId ? '<span class="saved-chip">Preview saved to history</span>' : ''}
      </div>
    </div>
    ${linksHTML}
    ${findingsHTML(result.findings)}
    <div class="result-note">The full message is never stored. History keeps only a 60-character preview and the findings.</div>
    <div class="result-actions">
      <button class="btn btn-secondary" data-action="copy-msg-report">${icon('copy')}Copy report</button>
      <button class="btn btn-secondary" data-action="share-msg-report">${icon('share')}Share</button>
    </div>
    <p class="result-disclaimer">Scam messages can be clean-looking. Verify unexpected requests through an official app or a number you find yourself.</p>
  </div>`;
}

function analyzeMessage() {
  const text = els.msgInput ? els.msgInput.value.trim() : '';
  if (!text) {
    toast('Paste a message first', 'warning');
    if (els.msgInput) els.msgInput.focus();
    return;
  }
  const result = MessageAnalyzer.analyze(text);
  if (state.settings.autoSave) {
    const report = makeReport({
      kind: 'message',
      title: MessageAnalyzer.preview(text) || 'Message check',
      findings: result.findings,
      riskScore: result.riskScore,
    });
    result.reportId = report.id;
    saveReport(report);
  }
  state.liveReports.message = result;
  renderMessageResult(result);
  const tone = verdictOf(result.findings);
  haptic(tone === 'danger' ? 'danger' : tone === 'warning' ? 'warning' : 'success');
  toast(result.reportId ? 'Message checked and preview saved' : 'Message checked', 'success');
}

function messageReportForShare() {
  const result = state.liveReports.message;
  if (!result) return null;
  if (result.reportId) {
    const stored = state.reports.find((report) => report.id === result.reportId);
    if (stored) return stored;
  }
  return makeReport({
    kind: 'message',
    title: 'Message check',
    findings: result.findings,
    riskScore: result.riskScore,
  });
}

function analyzeEmbeddedLink(index) {
  const result = state.liveReports.message;
  if (!result || !result.links || !result.links[index]) return;
  const input = result.links[index].input;
  setMode('link');
  if (els.linkInput) els.linkInput.value = input;
  const checked = analyzeLinkValue(input);
  if (checked && checked.reportId) toast('Embedded link checked and saved', 'success');
  const card = els.linkResult && els.linkResult.firstElementChild;
  if (card) card.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

/* ---------------- file scan rendering ---------------- */
function fileSev(findings) {
  if (!findings || !findings.length) return 'safe';
  return verdictOf(findings);
}

function renderFileResult(entry) {
  if (!els.fileResults) return;
  const tone = fileSev(entry.findings);
  const count = entry.findings.length;
  const summary = count === 0 ? 'No issues found' : count + ' finding' + (count === 1 ? '' : 's');
  const pill = count === 0
    ? '<span class="pill sev-safe">Clean</span>'
    : `<span class="pill ${SEV[tone].pill}">${esc(SEV[tone].label)}</span>`;
  const topFinding = entry.findings.length
    ? `<div class="finding" style="border-top:1px solid var(--line-soft);margin-top:8px">
        <span class="finding-icon ${SEV[fileSev(entry.findings)].pill}">${icon(SEV[fileSev(entry.findings)].icon)}</span>
        <div class="finding-copy"><strong>${esc(sortFindings(entry.findings)[0].title)}</strong><p>${esc(sortFindings(entry.findings)[0].detail)}</p></div>
      </div>`
    : '';
  els.fileResults.insertAdjacentHTML('beforeend', `<div class="file-result">
    <div class="file-top">
      <span class="file-ext">${esc(entry.ext || 'file')}</span>
      <span class="file-copy">
        <strong>${esc(entry.name)}</strong>
        <span>${fmtBytes(entry.size)} · ${esc(summary)}${entry.hashed ? ' · hashed' : ''}</span>
      </span>
      ${pill}
    </div>
    ${topFinding}
    ${entry.findings.length > 1
      ? `<details class="file-details"><summary>All ${count} findings</summary>${findingsHTML(entry.findings)}</details>`
      : ''}
  </div>`);
}

function renderScanSummary(report) {
  if (!els.scanSummary) return;
  if (!report) { els.scanSummary.innerHTML = ''; return; }
  const tone = toneOfReport(report);
  const label = tone === 'danger' ? 'Danger' : tone === 'warning' ? 'Caution' : 'Clean';
  els.scanSummary.innerHTML = `<div class="result-card${report.cancelled ? '' : tone === 'danger' ? ' result-danger' : tone === 'warning' ? ' result-warning' : ''}">
    <div class="result-top">
      <span class="eyebrow">${report.cancelled ? 'SCAN CANCELLED' : 'SCAN COMPLETE'}</span>
      ${report.cancelled ? '<span class="pill sev-warning">Partial</span>' : pillHTML(tone, label)}
    </div>
    <div class="result-main">
      ${ringHTML(safetyScore(report), 96, 'Safety')}
      <div class="result-copy">
        <h3>${esc(reportHeadline(report))}</h3>
        <span class="result-host">${report.filesChecked} file${report.filesChecked === 1 ? '' : 's'} · ${(report.findings || []).length} finding${(report.findings || []).length === 1 ? '' : 's'}</span>
        ${report.savedToHistory === false ? '' : '<span class="saved-chip">Saved to history</span>'}
      </div>
    </div>
    <div class="result-note">${report.cancelled ? 'The scan was stopped early. Files already inspected are included.' : 'Files are inspected in memory and never uploaded. A clean result does not prove a file is harmless.'}</div>
    <div class="result-actions">
      <button class="btn btn-secondary" data-action="open-scan-report">${icon('history')}Open report</button>
      <button class="btn btn-secondary" data-action="new-scan">${icon('refresh')}New scan</button>
    </div>
  </div>`;
}

/* ---------------- device audit ---------------- */
const HARDENING = [
  {
    key: 'passcode',
    title: 'Strong passcode',
    detail: 'Use a 6-digit or alphanumeric passcode instead of four digits. Try Settings → Face ID & Passcode → Change Passcode → Passcode Options.',
    icon: 'key',
    critical: true,
  },
  {
    key: 'biometrics',
    title: 'Face ID or Touch ID',
    detail: 'Biometrics keep the passcode out of sight and make app protections practical. Set it up in Settings → Face ID & Passcode.',
    icon: 'shield-check',
    critical: false,
  },
  {
    key: 'updates',
    title: 'Automatic iOS updates',
    detail: 'Updates close known security holes. Enable Settings → General → Software Update → Automatic Updates.',
    icon: 'refresh',
    critical: true,
  },
  {
    key: 'findmy',
    title: 'Find My iPhone enabled',
    detail: 'Find My supports remote lock and erase, and powers Activation Lock. Check Settings → Apple Account → Find My.',
    icon: 'globe',
    critical: true,
  },
  {
    key: 'autolock',
    title: 'Auto-Lock at 30 seconds',
    detail: 'A short Auto-Lock limits how long an unattended phone stays open. Settings → Display & Brightness → Auto-Lock.',
    icon: 'clock',
    critical: false,
  },
  {
    key: 'stolen',
    title: 'Stolen Device Protection',
    detail: 'Adds a biometric gate and a one-hour delay for critical changes away from familiar locations. Settings → Face ID & Passcode.',
    icon: 'lock',
    critical: true,
  },
  {
    key: 'lockscreen',
    title: 'Limit lock-screen access',
    detail: 'Turn off Control Center, Notification Center and USB accessories on the lock screen. Settings → Face ID & Passcode → Allow Access When Locked.',
    icon: 'eye-off',
    critical: false,
  },
  {
    key: 'profiles',
    title: 'Review profiles & permissions',
    detail: 'Remove unknown configuration profiles and audit app permissions. Settings → General → VPN & Device Management, then Privacy & Security.',
    icon: 'settings',
    critical: false,
  },
];

/* Guided phone checkup. iPhones do not allow full antivirus scans, so this
   covers only what a phone owner can actually verify. */
const CHECKUP_GROUPS = [
  {
    id: 'system',
    title: 'System integrity',
    intro: 'Updates, jailbreak, profiles and the lock that protects everything else.',
    keys: ['updates', 'jailbreak', 'profiles', 'passcode', 'stolen', 'findmy'],
  },
  {
    id: 'apps',
    title: 'Apps & Safari',
    intro: 'Sideloaded apps and browser add-ons are the usual hiding places.',
    keys: ['appstore', 'extensions', 'notifications', 'appreview'],
  },
  {
    id: 'network',
    title: 'Network & accounts',
    intro: 'VPNs, DNS changes and calendar spam can redirect or pressure you.',
    keys: ['vpn', 'calendar', 'appleaccount'],
  },
  {
    id: 'files',
    title: 'Files & data',
    intro: 'Downloads are the main way documents carry active content.',
    keys: ['downloads'],
  },
];

const CHECKUP_EXTRA = [
  {
    key: 'jailbreak',
    title: 'No jailbreak',
    detail: 'If you did not deliberately jailbreak this iPhone, you are fine. A jailbroken phone loses Apple’s security protections — restore it from a clean backup.',
    icon: 'lock',
    critical: true,
  },
  {
    key: 'appstore',
    title: 'Apps only from the App Store',
    detail: 'Open Settings → General → iPhone Storage and look for apps you do not recognise. Delete sideloaded, enterprise-signed or unknown apps you do not use.',
    icon: 'folder',
    critical: true,
  },
  {
    key: 'extensions',
    title: 'Safari extensions reviewed',
    detail: 'Settings → Safari → Extensions (iOS 18+: Settings → Apps → Safari). Remove anything you do not recognise — extensions can read the pages you visit.',
    icon: 'globe',
    critical: false,
  },
  {
    key: 'notifications',
    title: 'Website notifications reviewed',
    detail: 'Settings → Notifications. Turn off notifications from websites you do not trust. Fake “virus” alerts often arrive this way.',
    icon: 'message',
    critical: false,
  },
  {
    key: 'appreview',
    title: 'App list reviewed',
    detail: 'Scan Settings → General → iPhone Storage and your Home Screen for apps you did not install. If something looks wrong, delete it and change your Apple Account password.',
    icon: 'device',
    critical: true,
  },
  {
    key: 'vpn',
    title: 'No unknown VPN or DNS',
    detail: 'Settings → General → VPN & Device Management, and Wi-Fi → your network → Configure DNS. Remove servers you did not set up yourself.',
    icon: 'shield',
    critical: true,
  },
  {
    key: 'calendar',
    title: 'Calendar subscriptions reviewed',
    detail: 'Settings → Calendar → Accounts (iOS 18+: Settings → Apps → Calendar). Remove subscriptions you did not add — spam calendars often push scam links.',
    icon: 'clock',
    critical: false,
  },
  {
    key: 'appleaccount',
    title: 'Apple Account devices reviewed',
    detail: 'Settings → Apple Account → scroll to the device list. Remove devices you no longer use and review signed-in sessions.',
    icon: 'globe',
    critical: false,
  },
  {
    key: 'downloads',
    title: 'Downloads & files checked',
    detail: 'Open Files → Downloads. Delete unknown files and scan the rest with Magma’s file checker before opening them.',
    icon: 'download',
    critical: false,
  },
];

const CHECKUP_ITEM_MAP = new Map([...HARDENING, ...CHECKUP_EXTRA].map((item) => [item.key, item]));

function checkupItems() {
  return CHECKUP_GROUPS.flatMap((group) => group.keys
    .map((key) => CHECKUP_ITEM_MAP.get(key))
    .filter(Boolean)
    .map((item) => ({ ...item, section: group.id })));
}
function checkupGroupOf(key) {
  return CHECKUP_GROUPS.find((group) => group.keys.includes(key)) || null;
}
function checkupConfirmedCount() {
  return checkupItems().filter((item) => state.hardening[item.key]).length;
}
function checkupScore() {
  const auto = computeDeviceChecks();
  const autoPoints = auto.reduce((sum, check) => sum + (check.state === 'pass' ? 1 : check.state === 'manual' ? 0.5 : 0), 0);
  const items = checkupItems();
  const manualTotal = items.reduce((sum, item) => sum + (item.critical ? 3 : 2), 0);
  const manualPoints = items.reduce((sum, item) => sum + (state.hardening[item.key] ? (item.critical ? 3 : 2) : 0), 0);
  const total = auto.length + manualTotal;
  return total ? clamp(Math.round(((autoPoints + manualPoints) / total) * 100), 0, 100) : 0;
}
function checkupProgressHTML() {
  const items = checkupItems();
  const done = checkupConfirmedCount();
  const pct = items.length ? Math.round((done / items.length) * 100) : 0;
  return `<div class="checkup-progress" data-checkup-progress><span style="width:${pct}%"></span></div>
    <div class="checkup-progress-meta"><span data-checkup-done>${done} of ${items.length} confirmed</span><span data-checkup-pct>${pct}%</span></div>`;
}
function updateCheckupProgress() {
  const items = checkupItems();
  const done = checkupConfirmedCount();
  const pct = items.length ? Math.round((done / items.length) * 100) : 0;
  $$('[data-checkup-progress] > span').forEach((bar) => { bar.style.width = pct + '%'; });
  $$('[data-checkup-done]').forEach((label) => { label.textContent = `${done} of ${items.length} confirmed`; });
  $$('[data-checkup-pct]').forEach((label) => { label.textContent = pct + '%'; });
  if (els.checkupProgressBar) els.checkupProgressBar.style.width = pct + '%';
  if (els.checkupProgressText) els.checkupProgressText.textContent = `${done} of ${items.length} confirmed`;
}

function storageWorks() {
  try {
    const key = 'magma.storage.test';
    localStorage.setItem(key, '1');
    localStorage.removeItem(key);
    return true;
  } catch (_) { return false; }
}

function computeDeviceChecks() {
  return [
    {
      key: 'https',
      title: 'Secure connection',
      detail: state.env.secure
        ? 'Served over HTTPS. Inputs and the service worker are protected in transit.'
        : 'Not a secure context. Camera, offline caching and clipboard may be limited.',
      icon: 'lock',
      state: state.env.secure ? 'pass' : 'fail',
    },
    {
      key: 'storage',
      title: 'Local storage',
      detail: storageWorks()
        ? 'Reports and preferences can be stored on this device.'
        : 'Storage is blocked. Reports will disappear when this tab closes.',
      icon: 'folder',
      state: storageWorks() ? 'pass' : 'fail',
    },
    {
      key: 'camera',
      title: 'Camera access',
      detail: navigator.mediaDevices && navigator.mediaDevices.getUserMedia
        ? 'A camera API is available for local QR scanning. Permission is asked only when you open the scanner.'
        : 'This browser does not expose a camera API. QR photos still work.',
      icon: 'camera',
      state: navigator.mediaDevices && navigator.mediaDevices.getUserMedia ? 'pass' : 'fail',
    },
    {
      key: 'offline',
      title: 'Offline cache',
      detail: state.env.swReady
        ? 'Service worker active. Core screens and engines load without a network.'
        : 'Offline caching is not active yet. Keep this page open once so it can finish caching.',
      icon: 'download',
      state: state.env.swReady ? 'pass' : state.env.secure ? 'manual' : 'fail',
    },
    {
      key: 'install',
      title: 'Home Screen mode',
      detail: state.env.standalone
        ? 'Running as an installed app without browser chrome.'
        : 'Opened in a browser tab. Add Magma to the Home Screen for full-screen offline use.',
      icon: 'home',
      state: state.env.standalone ? 'pass' : 'manual',
    },
  ];
}

function deviceScore(checks) {
  const live = checks.reduce((sum, check) => sum + (check.state === 'pass' ? 1 : check.state === 'manual' ? 0.5 : 0), 0);
  const manual = HARDENING.filter((item) => state.hardening[item.key]).length;
  const total = checks.length + HARDENING.length * 2;
  return clamp(Math.round(((live + manual * 2) / total) * 100), 0, 100);
}

function protectionLabel(score) {
  if (score >= 85) return 'Hardened';
  if (score >= 65) return 'Good posture';
  if (score >= 40) return 'Needs work';
  return 'Exposed';
}

function renderDevice() {
  if (!els.deviceChecks || !els.deviceHero) return;
  const checks = computeDeviceChecks();
  const score = deviceScore(checks);
  const tone = score >= 85 ? 'safe' : score >= 55 ? 'warning' : 'danger';
  const manualDone = HARDENING.filter((item) => state.hardening[item.key]).length;
  const passed = checks.filter((check) => check.state === 'pass').length;

  els.deviceHero.innerHTML = `<div class="card hero">
    <div class="hero-glow"></div>
    <div class="hero-top">
      <div>
        <span class="hero-label">PROTECTION SCORE</span>
        <h1 class="hero-title">${esc(protectionLabel(score))}</h1>
      </div>
      ${pillHTML(tone, score >= 85 ? 'Strong' : score >= 55 ? 'Partial' : 'Weak')}
    </div>
    <div class="hero-main">
      ${ringHTML(score, 118, 'Protection')}
      <div class="hero-copy">
        <span class="hero-datum">BROWSER + MANUAL CHECKS</span>
        <strong>${passed}/${checks.length} live checks passing</strong>
        <span class="hero-note">${manualDone}/${HARDENING.length} hardening steps confirmed</span>
        <p>Websites cannot read your passcode, Face ID, jailbreak status or profiles. Use the guided checkup to verify them yourself.</p>
      </div>
    </div>
  </div>`;

  els.deviceChecks.innerHTML = checks.map((check) => `<div class="check-item">
    <span class="check-icon ${check.state}">${icon(check.icon)}</span>
    <span class="check-copy">
      <strong>${esc(check.title)}</strong>
      <p>${esc(check.detail)}</p>
    </span>
    <span class="check-state ${check.state}">${check.state === 'pass' ? 'Pass' : check.state === 'fail' ? 'Fail' : 'Manual'}</span>
  </div>`).join('');

  if (els.hardeningCount) els.hardeningCount.textContent = `${manualDone} / ${HARDENING.length}`;
  if (els.hardeningList) {
    els.hardeningList.innerHTML = HARDENING.map((item) => `<label class="hardening-row">
      <input type="checkbox" data-hardening="${esc(item.key)}" ${state.hardening[item.key] ? 'checked' : ''}>
      <span class="check-box">${icon('check')}</span>
      <span class="hardening-copy">
        <strong>${esc(item.title)}</strong>
        <span>${esc(item.detail)}</span>
      </span>
    </label>`).join('');
  }

  updateCheckupProgress();
}

function runDeviceAudit() {
  const checks = computeDeviceChecks();
  const score = deviceScore(checks);
  const findings = [];
  checks.forEach((check) => {
    if (check.state === 'pass') {
      findings.push({ title: check.title, detail: check.detail, severity: 'safe', category: 'Device' });
    } else if (check.state === 'fail') {
      findings.push({ title: check.title, detail: check.detail, severity: 'warning', category: 'Device' });
    } else {
      findings.push({ title: check.title, detail: check.detail, severity: 'info', category: 'Device' });
    }
  });
  HARDENING.forEach((item) => {
    if (state.hardening[item.key]) {
      findings.push({ title: 'Confirmed: ' + item.title, detail: item.detail, severity: 'safe', category: 'Device' });
    } else {
      findings.push({
        title: 'Not confirmed: ' + item.title,
        detail: item.detail,
        severity: item.critical ? 'warning' : 'info',
        category: 'Device',
      });
    }
  });

  const report = makeReport({
    kind: 'device',
    title: 'Device audit',
    findings,
    riskScore: 100 - score,
    duration: 0,
  });
  const saved = saveReport(report);
  haptic(score >= 70 ? 'success' : 'warning');
  toast(saved ? 'Device audit saved' : 'Device audit complete', 'success');
  openReportSheet(report);
}

/* ---------------- guided phone checkup ---------------- */
function openCheckup() {
  state.checkupStep = 0;
  renderCheckupSheet();
}

function checkupStepMeta() {
  if (state.checkupStep <= 0) {
    return { label: 'START', title: 'Check the whole phone', sub: 'Guided, honest, and limited by iOS on purpose.' };
  }
  if (state.checkupStep >= 5) {
    return { label: 'STEP 5 OF 5', title: 'Review & save', sub: 'Confirm what is true before you save the report.' };
  }
  const group = CHECKUP_GROUPS[state.checkupStep - 1];
  return { label: `STEP ${state.checkupStep} OF 5`, title: group.title, sub: group.intro };
}

function checkupAutoRowsHTML(auto) {
  return `<div class="check-list checkup-auto-list">${auto.map((check) => `<div class="check-item">
    <span class="check-icon ${check.state}">${icon(check.icon)}</span>
    <span class="check-copy">
      <strong>${esc(check.title)}</strong>
      <p>${esc(check.detail)}</p>
    </span>
    <span class="check-state ${check.state}">${check.state === 'pass' ? 'Pass' : check.state === 'fail' ? 'Fail' : 'Manual'}</span>
  </div>`).join('')}</div>`;
}

function checkupGroupRowsHTML(group) {
  return group.keys.map((key) => CHECKUP_ITEM_MAP.get(key)).filter(Boolean).map((item) => `<label class="hardening-row checkup-row">
    <input type="checkbox" data-hardening="${esc(item.key)}" ${state.hardening[item.key] ? 'checked' : ''}>
    <span class="check-box">${icon('check')}</span>
    <span class="hardening-copy">
      <strong>${esc(item.title)}${item.critical ? '<span class="checkup-priority">Priority</span>' : ''}</strong>
      <span>${esc(item.detail)}</span>
    </span>
  </label>`).join('');
}

function renderCheckupSheet() {
  state.checkupStep = clamp(Number(state.checkupStep) || 0, 0, 5);
  const meta = checkupStepMeta();
  const auto = computeDeviceChecks();
  const autoPass = auto.filter((check) => check.state === 'pass').length;
  let body = '';

  if (state.checkupStep === 0) {
    body = `<div class="checkup-intro">
      <span class="checkup-orb">${icon('shield-check')}</span>
      <h3>No fake full scan.</h3>
      <p>iPhone sandboxes every app, so no website can read your whole phone or other apps. This checkup covers the warning signs you can actually verify. It takes about three minutes.</p>
    </div>
    ${checkupProgressHTML()}
    <div class="checkup-subhead"><h4>Browser integrity</h4><span>${autoPass}/${auto.length} passing</span></div>
    ${checkupAutoRowsHTML(auto)}
    <div class="checkup-disclaimer"><b>What this cannot see:</b> iOS does not expose system files, other apps’ data, passcode, Face ID, jailbreak status or installed profiles to a browser. Anyone promising a full iPhone virus scan is guessing or lying.</div>
    <div class="sheet-actions">
      <button class="btn btn-primary btn-block" data-checkup-step="1">${icon('shield-check')}Start guided checks</button>
      <button class="btn btn-secondary btn-block" data-checkup-action="scan-files">${icon('folder')}Scan a file instead</button>
    </div>`;
  } else if (state.checkupStep < 5) {
    const group = CHECKUP_GROUPS[state.checkupStep - 1];
    body = `${checkupProgressHTML()}
      <div class="checkup-list">${checkupGroupRowsHTML(group)}</div>
      ${state.checkupStep === 4 ? `<button class="btn btn-secondary btn-block" data-checkup-action="scan-files">${icon('folder')}Scan files now</button>` : ''}
      <div class="btn-row sheet-nav">
        <button class="btn btn-secondary" data-checkup-step="${state.checkupStep - 1}">Back</button>
        <button class="btn btn-primary" data-checkup-step="${state.checkupStep + 1}">${state.checkupStep === 4 ? 'Review' : 'Next'}</button>
      </div>`;
  } else {
    const items = checkupItems();
    const done = checkupConfirmedCount();
    const score = checkupScore();
    const criticalOpen = items.filter((item) => item.critical && !state.hardening[item.key]);
    const tone = score >= 80 ? 'safe' : score >= 50 ? 'warning' : 'danger';
    body = `<div class="checkup-review">
      ${ringHTML(score, 112, 'Checkup')}
      <div class="checkup-review-copy">
        <div class="checkup-review-top"><h3>${done}/${items.length} confirmed</h3>${pillHTML(tone, score >= 80 ? 'Strong' : score >= 50 ? 'Partial' : 'Weak')}</div>
        <p>${criticalOpen.length ? `${criticalOpen.length} priority item${criticalOpen.length === 1 ? '' : 's'} still open.` : 'Every priority item is confirmed.'}</p>
        <div class="summary-chips"><span>${autoPass}/${auto.length} browser checks</span><span>${score}/100 score</span></div>
      </div>
    </div>
    ${criticalOpen.length ? `<div class="checkup-open"><strong>Still open</strong><ul>${criticalOpen.map((item) => `<li>${esc(item.title)}</li>`).join('')}</ul></div>` : ''}
    <div class="checkup-disclaimer"><b>Remember:</b> a completed checklist does not prove the phone is malware-free, because iOS does not allow that proof. If you suspect infection, update iOS, remove unknown profiles and apps, then restore from a clean backup.</div>
    <div class="sheet-actions">
      <button class="btn btn-primary btn-block" data-checkup-action="save">${icon('shield-check')}Save checkup report</button>
      <button class="btn btn-secondary btn-block" data-checkup-step="4">Back to checks</button>
    </div>`;
  }

  openSheet(`<div class="sheet-head">
      <div><span class="eyebrow">PHONE CHECKUP · ${esc(meta.label)}</span><h2 class="sheet-title">${esc(meta.title)}</h2>
      <span class="sheet-date">${esc(meta.sub)}</span></div>
      ${sheetCloseButton()}
    </div>
    ${body}`);
}

function buildCheckupReport() {
  const auto = computeDeviceChecks();
  const items = checkupItems();
  const confirmed = items.filter((item) => state.hardening[item.key]).length;
  const findings = auto.map((check) => ({
    title: check.title,
    detail: check.detail,
    severity: check.state === 'pass' ? 'safe' : check.state === 'fail' ? 'warning' : 'info',
    category: 'Browser',
  }));
  items.forEach((item) => {
    const done = !!state.hardening[item.key];
    const group = checkupGroupOf(item.key);
    findings.push({
      title: (done ? 'Confirmed: ' : item.critical ? 'Priority open: ' : 'Not confirmed: ') + item.title,
      detail: item.detail,
      severity: done ? 'safe' : item.critical ? 'warning' : 'info',
      category: group ? group.title : 'Phone',
    });
  });
  findings.push({
    title: 'Guided checkup, not a system scan',
    detail: 'iOS sandboxes every app. No website or third-party app can scan the whole phone or other apps for malware. This report reflects the checks you confirmed, not a virus scan result. If you suspect infection, update iOS, remove unknown profiles and apps, then restore from a clean backup.',
    severity: 'info',
    category: 'Limits',
  });
  const score = checkupScore();
  const report = makeReport({ kind: 'checkup', title: 'Phone checkup', findings, riskScore: 100 - score, duration: 0 });
  report.checkupDone = confirmed;
  report.checkupTotal = items.length;
  report.checkupScore = score;
  return report;
}

function saveCheckupReport() {
  const report = buildCheckupReport();
  const saved = saveReport(report);
  report.savedToHistory = saved;
  haptic(checkupScore() >= 75 ? 'success' : 'warning');
  toast(saved ? 'Phone checkup saved' : 'Phone checkup complete — auto-save is off', saved ? 'success' : 'warning');
  openReportSheet(report);
}

function handleCheckupAction(action) {
  if (action === 'save') { saveCheckupReport(); return; }
  if (action === 'scan-files') {
    closeSheet();
    navigate('scan');
    if (els.fileInput) els.fileInput.click();
  }
}

/* ---------------- settings ---------------- */
function renderSettings() {
  if (els.hapticsToggle) els.hapticsToggle.checked = state.settings.haptics;
  if (els.autoSaveToggle) els.autoSaveToggle.checked = state.settings.autoSave;
  if (els.deepDefaultToggle) els.deepDefaultToggle.checked = state.settings.deepDefault;

  if (els.historyStats) {
    const issues = state.reports.reduce((sum, report) => sum + threatCount(report), 0);
    const average = state.reports.length
      ? Math.round(state.reports.reduce((sum, report) => sum + safetyScore(report), 0) / state.reports.length)
      : 0;
    els.historyStats.innerHTML = `
      <div class="mini-stat"><strong>${state.reports.length}</strong><span>Reports</span></div>
      <div class="mini-stat"><strong>${issues}</strong><span>Issues</span></div>
      <div class="mini-stat"><strong>${average}</strong><span>Avg safety</span></div>`;
  }

  if (els.blocklistCount) {
    els.blocklistCount.textContent = state.blocklist.size
      ? `${state.blocklist.size} hash${state.blocklist.size === 1 ? '' : 'es'}`
      : 'Empty';
  }

  if (els.platformMeta) {
    els.platformMeta.textContent = `${state.env.platform} · ${state.env.browser}`;
  }
}

/* ---------------- file scan execution ---------------- */
function setScanProgress(percent, status, current) {
  if (!els.scanProgress) return;
  const value = clamp(Math.round(percent), 0, 100);
  els.scanProgress.hidden = false;
  if (els.scanStatus && status) els.scanStatus.textContent = status;
  if (els.scanPercent) els.scanPercent.textContent = value + '%';
  if (els.scanBar) els.scanBar.style.width = value + '%';
  if (els.scanCurrent && current) els.scanCurrent.textContent = current;
}

function resetScanUi() {
  if (els.scanProgress) els.scanProgress.hidden = true;
  if (els.scanSummary) els.scanSummary.innerHTML = '';
  if (els.fileResults) els.fileResults.innerHTML = '';
  if (els.scanBar) els.scanBar.style.width = '0%';
  if (els.scanPercent) els.scanPercent.textContent = '0%';
  if (els.cancelScan) els.cancelScan.textContent = 'Cancel';
}

async function startFileScan(fileList) {
  if (state.scanning) { toast('A scan is already running', 'warning'); return; }
  const files = Array.from(fileList || []).slice(0, FileAnalyzer.maxFiles);
  if (!files.length) return;

  state.scanning = true;
  state.cancelScan = false;
  state.scanResults = [];
  state.lastScanReport = null;
  resetScanUi();
  const deep = els.deepScan ? els.deepScan.checked : state.settings.deepDefault;
  const started = performance.now();
  const entries = [];
  let cancelled = false;

  setScanProgress(0, 'Preparing…', files.length + ' file' + (files.length === 1 ? '' : 's') + ' queued');

  for (let index = 0; index < files.length; index++) {
    if (state.cancelScan) { cancelled = true; break; }
    const file = files[index];
    const components = file.name.toLowerCase().split('.');
    const ext = components.length > 1 ? components[components.length - 1] : '';
    setScanProgress((index / files.length) * 100, 'Scanning…', file.name);
    await sleep(35);
    let analysis;
    try {
      analysis = await FileAnalyzer.analyze(file, deep, state.blocklist);
    } catch (_) {
      analysis = { findings: [], hashed: false };
    }
    const entry = {
      name: file.name,
      ext,
      size: file.size,
      findings: behaviorFindings(analysis.findings),
      hashed: analysis.hashed,
    };
    entries.push(entry);
    state.scanResults = entries;
    renderFileResult(entry);
    setScanProgress(((index + 1) / files.length) * 100, 'Scanning…', file.name);
  }

  const allFindings = entries.flatMap((entry) => entry.findings);
  const duration = (performance.now() - started) / 1000;
  const report = makeReport({
    kind: 'files',
    title: entries.length === 1 ? entries[0].name : `${entries.length} file${entries.length === 1 ? '' : 's'}`,
    filesChecked: entries.length,
    findings: allFindings,
    duration,
    riskScore: FileAnalyzer.riskScore(allFindings),
    cancelled,
  });
  const saved = saveReport(report);
  report.savedToHistory = saved;
  state.lastScanReport = report;
  state.scanning = false;
  state.cancelScan = false;

  if (els.scanProgress) els.scanProgress.hidden = true;
  setScanProgress(cancelled ? 0 : 100, cancelled ? 'Cancelled' : 'Complete', files.length + ' processed');
  if (els.scanProgress) els.scanProgress.hidden = true;
  renderScanSummary(report);
  haptic(cancelled ? 'warning' : threatCount(report) ? 'warning' : 'success');
  toast(cancelled ? 'Scan cancelled — partial report saved' : saved ? 'File scan saved' : 'File scan complete', cancelled ? 'warning' : 'success');
}

function behaviorFindings(findings) {
  return Array.isArray(findings) ? findings.filter((finding) => finding && finding.title) : [];
}

function openScanReport() {
  if (state.lastScanReport) { openReportSheet(state.lastScanReport); return; }
  const latest = state.reports.find((report) => report.kind === 'files');
  if (latest) openReportSheet(latest);
  else toast('Run a file scan first', 'warning');
}

/* ---------------- history & settings actions ---------------- */
function historyFilename(ext) {
  const date = new Date().toISOString().slice(0, 10);
  return `magma-history-${date}.${ext}`;
}

async function exportHistory(format) {
  if (!state.reports.length) { toast('No reports to export yet', 'warning'); return; }
  if (format === 'json') {
    const text = JSON.stringify(state.reports, null, 2);
    await shareOrDownload(text, historyFilename('json'), 'application/json', 'Magma history');
  } else {
    const text = historyMarkdown(state.reports);
    await shareOrDownload(text, historyFilename('md'), 'text/markdown', 'Magma history');
  }
}

async function shareReport(report) {
  if (!report) { toast('Nothing to share yet', 'warning'); return; }
  await shareText(`Magma report — ${report.title}`, reportMarkdown(report));
}

function copyReport(report) {
  if (!report) { toast('Nothing to copy yet', 'warning'); return; }
  copyText(reportMarkdown(report), 'Report copied');
}

function clearHistoryNow() {
  state.reports = [];
  state.liveReports = { link: null, message: null, scan: null };
  state.lastScanReport = null;
  store.remove(KEYS.reports);
  renderHome();
  renderSettings();
  toast('History cleared', 'success');
}

function importBlocklistText(text) {
  let added = 0;
  const lines = String(text || '').split(/\r?\n/);
  for (let line of lines) {
    line = line.trim().toLowerCase();
    if (!line) continue;
    const match = line.match(/\b[a-f0-9]{64}\b/);
    if (!match) continue;
    if (!state.blocklist.has(match[0])) {
      state.blocklist.add(match[0]);
      added++;
    }
  }
  if (!added) { toast('No new SHA-256 hashes found', 'warning'); return; }
  persistBlocklist();
  renderSettings();
  haptic('success');
  toast(`${added} hash${added === 1 ? '' : 'es'} added`, 'success');
}

async function handleBlocklistFile(file) {
  if (!file) return;
  try {
    const text = await file.text();
    importBlocklistText(text);
  } catch (_) {
    toast('Could not read that file', 'danger');
  }
}

/* ---------------- info sheets ---------------- */
function openPrivacySheet() {
  openSheet(`<div class="sheet-head">
      <div><span class="eyebrow">PRIVACY</span><h2 class="sheet-title">Privacy, plainly.</h2></div>
      ${sheetCloseButton()}
    </div>
    <p class="confirm-text">Magma is a static web app. There is no server receiving your checks, no account and no analytics.</p>
    <div class="privacy-list">
      <div>${icon('check')}<span>Links, messages, passwords and files are analyzed in this browser tab. They are never uploaded.</span></div>
      <div>${icon('check')}<span>Reports are stored in this browser’s local storage and capped at 300. Password checks are never stored.</span></div>
      <div>${icon('check')}<span>Message history keeps a 60-character preview only, never the full text.</span></div>
      <div>${icon('check')}<span>No page is opened by the link checker and no reputation service is queried. Results are local heuristics.</span></div>
      <div>${icon('check')}<span>The camera feed is read frame-by-frame on-device for QR codes. Frames are never recorded or transmitted.</span></div>
      <div>${icon('check')}<span>Clearing browser data or using “Erase all local data” removes everything Magma stored.</span></div>
    </div>
    <button class="btn btn-primary btn-block" data-close-sheet>Got it</button>`);
}

function openInstallSheet() {
  const already = state.env.standalone;
  let steps = '';
  let status = '';
  let action = '';

  if (already) {
    status = `<div class="install-status">${icon('check')}Magma is already installed and running full-screen.</div>`;
  } else if (state.env.ios && !state.env.safari) {
    status = `<div class="install-status">${icon('info')}On iPhone, Add to Home Screen only works in Safari. Open this page in Safari first.</div>`;
  } else if (state.installPrompt) {
    action = `<button class="btn btn-primary btn-block" data-sheet-action="install-now">${icon('download')}Install now</button>`;
  }

  if (!already && state.env.safari) {
    steps = `<div class="install-steps">
      <div class="install-step"><span>1</span><p>Tap the <b>Share</b> button in Safari’s toolbar (square with an arrow).</p></div>
      <div class="install-step"><span>2</span><p>Scroll down and tap <b>Add to Home Screen</b>.</p></div>
      <div class="install-step"><span>3</span><p>Name it <b>Magma</b> and tap <b>Add</b>.</p></div>
      <div class="install-step"><span>4</span><p>Open Magma from the Home Screen once with internet. After that it works offline.</p></div>
    </div>`;
  } else if (!already && state.env.ios) {
    steps = `<div class="install-steps">
      <div class="install-step"><span>1</span><p>Open <b>${esc(location.host || 'this site')}</b> in Safari.</p></div>
      <div class="install-step"><span>2</span><p>Tap <b>Share</b> → <b>Add to Home Screen</b>.</p></div>
      <div class="install-step"><span>3</span><p>Launch it from the Home Screen for full-screen offline use.</p></div>
    </div>`;
  } else if (!already) {
    steps = `<div class="install-steps">
      <div class="install-step"><span>1</span><p>On this computer, open the browser menu and choose <b>Install Magma</b> or <b>Add to Dock</b>.</p></div>
      <div class="install-step"><span>2</span><p>On iPhone, open this page in <b>Safari</b>, tap <b>Share</b> → <b>Add to Home Screen</b>.</p></div>
      <div class="install-step"><span>3</span><p>Launch it from the Home Screen for full-screen offline use.</p></div>
    </div>`;
  }

  openSheet(`<div class="sheet-head">
      <div><span class="eyebrow">INSTALL</span><h2 class="sheet-title">Put Magma on your Home Screen.</h2></div>
      ${sheetCloseButton()}
    </div>
    <p class="confirm-text">Installing adds a full-screen icon, keeps you signed in to local data and caches the app for offline checks. No App Store or Apple ID needed.</p>
    ${steps}
    ${action}
    ${status}
    ${!already && state.env.safari ? `<div class="install-status">${icon('lock')}Requires HTTPS. GitHub Pages and localhost both qualify.</div>` : ''}
    <p class="fineprint" style="margin-top:12px">Safari may label this “Add to Home Screen” or “Add to Dock” depending on the device.</p>`);
}

/* ---------------- onboarding ---------------- */
function onboardingSlides() {
  return els.obTrack ? Array.from(els.obTrack.children) : [];
}

function updateOnboarding() {
  const slides = onboardingSlides();
  if (!slides.length) return;
  state.obIndex = clamp(state.obIndex, 0, slides.length - 1);
  if (els.obTrack) els.obTrack.style.transform = `translateX(-${state.obIndex * 100}%)`;
  if (els.obDots) {
    Array.from(els.obDots.children).forEach((dot, index) => dot.classList.toggle('active', index === state.obIndex));
  }
  if (els.obNext) els.obNext.textContent = state.obIndex === slides.length - 1 ? 'Start checking' : 'Continue';
}

function showOnboarding() {
  if (!els.onboarding) return;
  state.obIndex = 0;
  updateOnboarding();
  els.onboarding.classList.add('show');
  els.onboarding.setAttribute('aria-hidden', 'false');
  setModalLock('onboard', true);
}

function hideOnboarding(markDone = true) {
  if (!els.onboarding) return;
  if (markDone) {
    state.onboarded = true;
    store.set(KEYS.onboarded, true);
  }
  els.onboarding.classList.remove('show');
  els.onboarding.setAttribute('aria-hidden', 'true');
  setModalLock('onboard', false);
  updateInstallUi();
  renderHome();
}

function advanceOnboarding() {
  const slides = onboardingSlides();
  if (!slides.length) { hideOnboarding(); return; }
  if (state.obIndex < slides.length - 1) {
    state.obIndex++;
    updateOnboarding();
    haptic('light');
  } else {
    hideOnboarding();
    toast('Welcome to Magma', 'success');
  }
}

/* ---------------- install prompt ---------------- */
function updateInstallUi() {
  if (!els.installBanner) return;
  const dismissed = store.get(KEYS.installDismissed, false) === true;
  const show = !state.env.standalone && !dismissed && state.env.ios && state.env.safari;
  els.installBanner.hidden = !show;
}

async function triggerInstallPrompt() {
  const prompt = state.installPrompt;
  if (!prompt) return;
  try {
    await prompt.prompt();
    const choice = await prompt.userChoice;
    if (choice && choice.outcome === 'accepted') toast('Installing Magma…', 'success');
    else toast('Install dismissed');
  } catch (_) {
    toast('Install prompt is unavailable here', 'warning');
  }
  state.installPrompt = null;
  updateInstallUi();
}

/* ---------------- environment ---------------- */
function detectBrowser(ua) {
  if (/EdgiOS|Edg\//i.test(ua)) return 'Edge';
  if (/CriOS|Chrome\//i.test(ua)) return 'Chrome';
  if (/FxiOS|Firefox\//i.test(ua)) return 'Firefox';
  if (/OPiOS|OPR\//i.test(ua)) return 'Opera';
  if (/Safari\//i.test(ua)) return 'Safari';
  return 'Browser';
}

function detectEnvironment() {
  const ua = navigator.userAgent || '';
  const platformHint = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
  const ipad = /iPad/i.test(ua) || (/Mac/i.test(platformHint) && navigator.maxTouchPoints > 1);
  const iphone = /iPhone|iPod/i.test(ua);
  const ios = iphone || ipad;
  const android = /Android/i.test(ua);
  const browser = detectBrowser(ua);
  const safari = ios
    ? /Safari\//i.test(ua) && !/CriOS|FxiOS|EdgiOS|OPiOS/i.test(ua)
    : /Safari\//i.test(ua) && !/Chrome|Chromium|Edg\//i.test(ua);
  const versionMatch = ua.match(/(?:OS|Android) (\d+)[._]/);
  const standalone = (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches)
    || window.navigator.standalone === true;

  let platform = 'Web';
  if (iphone) platform = 'iPhone';
  else if (ipad) platform = 'iPad';
  else if (android) platform = 'Android';
  else if (/Win/i.test(platformHint)) platform = 'Windows';
  else if (/Mac/i.test(platformHint)) platform = 'Mac';
  else if (/Linux/i.test(platformHint)) platform = 'Linux';

  state.env = {
    ...state.env,
    secure: !!window.isSecureContext,
    standalone: !!standalone,
    ios,
    ipad,
    iphone,
    iosMajor: versionMatch ? Number(versionMatch[1]) : 0,
    safari,
    platform,
    browser,
  };
}

/* ---------------- QR scanner ---------------- */
function looksLikeQrUrl(text) {
  const value = String(text || '').trim();
  if (/^(https?:\/\/|www\.)/i.test(value)) return true;
  return /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|in|net|org|io|co|xyz|top|click|link|live|app|dev|me|info|biz|site|online|store|shop|club|fun|icu|tk|ml|ga|cf|gq)(?:[/:?#]|$)/i.test(value);
}

function qrSetStatus(text) {
  if (els.qrStatus) els.qrStatus.textContent = text;
}

function qrShowFallback(show) {
  if (els.qrFallback) els.qrFallback.hidden = !show;
  if (els.qrPhotoLink) els.qrPhotoLink.hidden = show;
}

function stopQrStream() {
  state.qr.running = false;
  if (state.qr.raf) {
    cancelAnimationFrame(state.qr.raf);
    state.qr.raf = 0;
  }
  if (state.qr.stream) {
    try { state.qr.stream.getTracks().forEach((track) => track.stop()); } catch (_) { /* ignore */ }
  }
  state.qr.stream = null;
  state.qr.track = null;
  state.qr.torch = false;
  state.qr.torchAvailable = false;
  if (els.qrVideo) {
    try { els.qrVideo.pause(); } catch (_) { /* ignore */ }
    els.qrVideo.srcObject = null;
  }
  if (els.qrTorch) {
    els.qrTorch.hidden = true;
    els.qrTorch.style.color = '';
    els.qrTorch.setAttribute('aria-pressed', 'false');
  }
}

function qrCameraFailed(reason) {
  stopQrStream();
  if (els.qrOverlay) els.qrOverlay.classList.add('no-camera');
  qrShowFallback(true);
  qrSetStatus(reason);
}

async function startQrCamera() {
  stopQrStream();
  if (!els.qrVideo || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    qrCameraFailed('Camera access is not available here. Choose a photo instead.');
    return;
  }
  qrSetStatus('Requesting camera…');
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: false,
      video: {
        facingMode: { ideal: 'environment' },
        width: { ideal: 1280 },
        height: { ideal: 1280 },
      },
    });
    if (!els.qrOverlay || !els.qrOverlay.classList.contains('open')) {
      stream.getTracks().forEach((track) => track.stop());
      return;
    }
    state.qr.stream = stream;
    els.qrVideo.srcObject = stream;
    try { await els.qrVideo.play(); } catch (_) { /* autoplay may still work */ }
    state.qr.track = stream.getVideoTracks()[0] || null;
    if (state.qr.track && state.qr.track.getCapabilities) {
      try {
        const caps = state.qr.track.getCapabilities();
        state.qr.torchAvailable = !!caps.torch;
      } catch (_) { state.qr.torchAvailable = false; }
    }
    if (els.qrTorch) {
      els.qrTorch.hidden = !state.qr.torchAvailable;
      els.qrTorch.setAttribute('aria-pressed', 'false');
    }
    if (els.qrOverlay) els.qrOverlay.classList.remove('no-camera');
    qrShowFallback(false);
    qrSetStatus('Align the QR code inside the frame');
    state.qr.running = true;
    state.qr.lastFrame = 0;
    state.qr.raf = requestAnimationFrame(scanQrFrame);
  } catch (error) {
    const name = error && error.name ? error.name : '';
    if (name === 'NotAllowedError' || name === 'SecurityError') {
      qrCameraFailed('Camera permission was denied. Allow Camera for this site, or choose a photo.');
    } else if (name === 'NotFoundError' || name === 'OverconstrainedError') {
      qrCameraFailed('No usable camera was found. Choose a photo instead.');
    } else if (!window.isSecureContext) {
      qrCameraFailed('The camera requires HTTPS. Open the hosted version, or choose a photo.');
    } else {
      qrCameraFailed('Camera is unavailable. Choose a photo instead.');
    }
  }
}

function scanQrFrame(timestamp) {
  if (!state.qr.running) return;
  if (timestamp - state.qr.lastFrame >= 130) {
    state.qr.lastFrame = timestamp;
    const video = els.qrVideo;
    if (video && video.readyState >= 2 && video.videoWidth && video.videoHeight) {
      try {
        const scale = Math.min(1, 720 / Math.max(video.videoWidth, video.videoHeight));
        const width = Math.max(1, Math.round(video.videoWidth * scale));
        const height = Math.max(1, Math.round(video.videoHeight * scale));
        const canvas = els.qrCanvas;
        canvas.width = width;
        canvas.height = height;
        const context = canvas.getContext('2d', { willReadFrequently: true });
        context.drawImage(video, 0, 0, width, height);
        const imageData = context.getImageData(0, 0, width, height);
        const code = window.jsQR ? window.jsQR(imageData.data, width, height, { inversionAttempts: 'dontInvert' }) : null;
        if (code && code.data) {
          handleQrDecoded(code.data);
          return;
        }
      } catch (_) { /* frame skipped */ }
    }
  }
  state.qr.raf = requestAnimationFrame(scanQrFrame);
}

function handleQrDecoded(text) {
  const value = String(text || '').trim();
  if (!value) return;
  state.qrText = value;
  state.qr.running = false;
  stopQrStream();
  closeQrScanner();
  const isUrl = looksLikeQrUrl(value);
  haptic('success');
  openSheet(`<div class="sheet-head">
      <div><span class="eyebrow">QR DECODED</span><h2 class="sheet-title">${isUrl ? 'Link found. Check it first.' : 'Code decoded.'}</h2>
      <span class="sheet-date">Nothing was opened automatically</span></div>
      ${sheetCloseButton()}
    </div>
    <div class="decoded-box">${esc(value)}</div>
    <div class="sheet-actions">
      ${isUrl ? `<button class="btn btn-primary btn-block" data-sheet-action="qr-analyze">${icon('search')}Check this link</button>` : ''}
      <button class="btn btn-secondary btn-block" data-sheet-action="copy-decoded">${icon('copy')}Copy text</button>
    </div>
    <p class="fineprint" style="margin-top:12px">${isUrl
      ? 'QR codes can hide malicious destinations. Magma checks the decoded link with local heuristics and never opens it.'
      : 'Nothing was opened automatically. Copy the text and verify it before using it.'}</p>`);
}

async function decodeQrPhoto(file) {
  if (!file) return;
  qrSetStatus('Reading image…');
  let source = null;
  let objectUrl = '';
  try {
    if ('createImageBitmap' in window) {
      source = await createImageBitmap(file);
    } else {
      objectUrl = URL.createObjectURL(file);
      source = await new Promise((resolve, reject) => {
        const image = new Image();
        image.onload = () => resolve(image);
        image.onerror = () => reject(new Error('image'));
        image.src = objectUrl;
      });
    }
    const width = source.width || source.naturalWidth;
    const height = source.height || source.naturalHeight;
    if (!width || !height) throw new Error('image');
    const scale = Math.min(1, 1200 / Math.max(width, height));
    const canvas = els.qrCanvas;
    canvas.width = Math.max(1, Math.round(width * scale));
    canvas.height = Math.max(1, Math.round(height * scale));
    const context = canvas.getContext('2d', { willReadFrequently: true });
    context.drawImage(source, 0, 0, canvas.width, canvas.height);
    const imageData = context.getImageData(0, 0, canvas.width, canvas.height);
    const code = window.jsQR ? window.jsQR(imageData.data, canvas.width, canvas.height, { inversionAttempts: 'attemptBoth' }) : null;
    if (code && code.data) {
      handleQrDecoded(code.data);
    } else {
      qrSetStatus('No QR code found in that image. Try a sharper, cropped photo.');
      toast('No QR code found in that image', 'warning');
    }
  } catch (_) {
    qrSetStatus('That image could not be read. Try another photo.');
    toast('Could not read that image', 'danger');
  } finally {
    if (objectUrl) URL.revokeObjectURL(objectUrl);
    if (source && typeof source.close === 'function') source.close();
  }
}

function openQrScanner() {
  if (!els.qrOverlay) return;
  state.qrText = '';
  closeSheet();
  els.qrOverlay.classList.add('open');
  els.qrOverlay.classList.remove('no-camera');
  els.qrOverlay.setAttribute('aria-hidden', 'false');
  qrShowFallback(false);
  if (els.qrTorch) els.qrTorch.hidden = true;
  setModalLock('qr', true);
  qrSetStatus('Starting camera…');
  startQrCamera();
}

function closeQrScanner() {
  if (!els.qrOverlay) return;
  els.qrOverlay.classList.remove('open');
  els.qrOverlay.classList.remove('no-camera');
  els.qrOverlay.setAttribute('aria-hidden', 'true');
  stopQrStream();
  qrShowFallback(false);
  qrSetStatus('Starting camera…');
  setModalLock('qr', false);
  if (els.qrPhotoInput) els.qrPhotoInput.value = '';
}

async function toggleQrTorch() {
  const track = state.qr.track;
  if (!track || !state.qr.torchAvailable) {
    toast('Torch is not available in this browser', 'warning');
    return;
  }
  const next = !state.qr.torch;
  try {
    await track.applyConstraints({ advanced: [{ torch: next }] });
    state.qr.torch = next;
    if (els.qrTorch) {
      els.qrTorch.style.color = next ? '#ffd479' : '';
      els.qrTorch.setAttribute('aria-pressed', next ? 'true' : 'false');
    }
  } catch (_) {
    toast('Could not control the torch', 'warning');
  }
}

/* ---------------- password helpers ---------------- */
function resetPasswordVisibility() {
  if (!els.pwdInput || !els.pwdToggle) return;
  els.pwdInput.type = 'password';
  els.pwdToggle.innerHTML = '<svg class="ic" aria-hidden="true"><use href="#i-eye"></use></svg>';
  els.pwdToggle.setAttribute('aria-label', 'Show password');
}

function togglePasswordVisibility() {
  if (!els.pwdInput || !els.pwdToggle) return;
  const show = els.pwdInput.type === 'password';
  els.pwdInput.type = show ? 'text' : 'password';
  els.pwdToggle.innerHTML = '<svg class="ic" aria-hidden="true"><use href="#i-' + (show ? 'eye-off' : 'eye') + '"></use></svg>';
  els.pwdToggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
}

function updateMessageCounter() {
  if (!els.msgInput || !els.msgCount) return;
  els.msgCount.textContent = `${els.msgInput.value.length} / 5000`;
}

async function pasteLinkFromClipboard() {
  if (!els.linkInput) return;
  try {
    if (!navigator.clipboard || !navigator.clipboard.readText) throw new Error('unsupported');
    const text = await navigator.clipboard.readText();
    if (!text || !text.trim()) { toast('Clipboard is empty', 'warning'); return; }
    els.linkInput.value = text.trim();
    toast('Link pasted', 'success');
    els.linkInput.focus();
  } catch (_) {
    toast('Clipboard blocked — paste manually', 'warning');
    els.linkInput.focus();
  }
}

/* ---------------- report lookup ---------------- */
function openReportById(id) {
  if (!id) return;
  let report = state.reports.find((item) => item.id === id);
  if (!report && state.lastScanReport && state.lastScanReport.id === id) report = state.lastScanReport;
  if (report) openReportSheet(report);
}

/* ---------------- quick actions ---------------- */
function handleQuick(quick) {
  if (quick === 'link' || quick === 'password' || quick === 'message') {
    navigate('analyze', { mode: quick });
    return;
  }
  if (quick === 'qr') {
    navigate('scan');
    openQrScanner();
    return;
  }
  if (quick === 'files') {
    navigate('scan');
    if (!state.scanning && els.fileInput) els.fileInput.click();
    return;
  }
  if (quick === 'device') navigate('device');
  if (quick === 'checkup') {
    navigate('device');
    openCheckup();
  }
}

/* ---------------- delegated actions ---------------- */
function handleAction(action) {
  switch (action) {
    case 'open-history': openHistorySheet(); break;
    case 'open-checkup': openCheckup(); break;
    case 'new-scan':
      resetScanUi();
      state.lastScanReport = null;
      state.scanResults = [];
      if (els.fileInput) els.fileInput.value = '';
      toast('Ready for a new scan');
      break;
    case 'open-scan-report': openScanReport(); break;
    case 'copy-link-report': copyReport(linkReportForShare()); break;
    case 'share-link-report': shareReport(linkReportForShare()); break;
    case 'copy-msg-report': copyReport(messageReportForShare()); break;
    case 'share-msg-report': shareReport(messageReportForShare()); break;
    default: break;
  }
}

async function handleSheetAction(action) {
  switch (action) {
    case 'confirm': {
      const callback = state.pendingConfirm;
      state.pendingConfirm = null;
      closeSheet();
      if (typeof callback === 'function') {
        try { await callback(); } catch (_) { /* ignore */ }
      }
      break;
    }
    case 'copy-decoded':
      if (state.qrText) copyText(state.qrText, 'Text copied');
      else toast('Nothing to copy', 'warning');
      break;
    case 'qr-analyze': {
      const text = state.qrText;
      if (!text) break;
      closeSheet();
      navigate('analyze', { mode: 'link' });
      if (els.linkInput) els.linkInput.value = text;
      analyzeLink();
      break;
    }
    case 'share-report': shareReport(state.sheetReport); break;
    case 'copy-report': copyReport(state.sheetReport); break;
    case 'delete-report': {
      const report = state.sheetReport;
      if (!report) break;
      confirmSheet({
        title: 'Delete this report?',
        message: 'The report and its findings will be removed from this browser. This cannot be undone.',
        confirmLabel: 'Delete report',
        onConfirm: () => {
          deleteReportById(report.id);
          toast('Report deleted', 'success');
        },
      });
      break;
    }
    case 'export-md': await exportHistory('md'); break;
    case 'export-json': await exportHistory('json'); break;
    case 'clear-history':
      confirmSheet({
        title: 'Clear all history?',
        message: `All ${state.reports.length} saved report${state.reports.length === 1 ? '' : 's'} will be deleted from this browser. Settings and hardening progress are kept.`,
        confirmLabel: 'Clear history',
        onConfirm: clearHistoryNow,
      });
      break;
    case 'install-now':
      await triggerInstallPrompt();
      closeSheet();
      break;
    default: break;
  }
}

function handleDocumentClick(event) {
  const target = event.target instanceof Element ? event.target : null;
  if (!target) return;

  if (target.closest('[data-close-sheet]')) {
    event.preventDefault();
    closeSheet();
    return;
  }
  const nav = target.closest('[data-nav]');
  if (nav && nav.dataset.nav) { navigate(nav.dataset.nav); return; }
  const quick = target.closest('[data-quick]');
  if (quick && quick.dataset.quick) { event.preventDefault(); handleQuick(quick.dataset.quick); return; }
  const mode = target.closest('[data-mode]');
  if (mode && mode.dataset.mode) { setMode(mode.dataset.mode); return; }
  const historyReport = target.closest('[data-report-open]');
  if (historyReport) { openReportById(historyReport.dataset.reportOpen); return; }
  const embedded = target.closest('[data-embedded-link]');
  if (embedded) { analyzeEmbeddedLink(Number(embedded.dataset.embeddedLink)); return; }
  const checkupStep = target.closest('[data-checkup-step]');
  if (checkupStep) {
    event.preventDefault();
    state.checkupStep = clamp(Number(checkupStep.dataset.checkupStep) || 0, 0, 5);
    renderCheckupSheet();
    return;
  }
  const checkupAction = target.closest('[data-checkup-action]');
  if (checkupAction) { event.preventDefault(); handleCheckupAction(checkupAction.dataset.checkupAction); return; }
  const action = target.closest('[data-action]');
  if (action && action.dataset.action) { event.preventDefault(); handleAction(action.dataset.action); return; }
  const sheetAction = target.closest('[data-sheet-action]');
  if (sheetAction && sheetAction.dataset.sheetAction) {
    event.preventDefault();
    handleSheetAction(sheetAction.dataset.sheetAction);
  }
}

function handleDocumentKeydown(event) {
  if (event.key === 'Escape') {
    if (els.qrOverlay && els.qrOverlay.classList.contains('open')) { closeQrScanner(); return; }
    if (els.sheetWrap && els.sheetWrap.classList.contains('open')) { closeSheet(); return; }
  }
  if (event.key === 'Enter' && event.target === els.linkInput) {
    event.preventDefault();
    analyzeLink();
  }
  if (event.key === 'Enter' && (event.metaKey || event.ctrlKey) && event.target === els.msgInput) {
    event.preventDefault();
    analyzeMessage();
  }
}

/* ---------------- event wiring ---------------- */
function bindEvents() {
  document.addEventListener('click', handleDocumentClick);
  document.addEventListener('keydown', handleDocumentKeydown);

  if (els.linkAnalyze) els.linkAnalyze.addEventListener('click', analyzeLink);
  if (els.linkPaste) els.linkPaste.addEventListener('click', pasteLinkFromClipboard);
  if (els.linkInput) {
    els.linkInput.addEventListener('input', () => {
      if (els.linkResult) els.linkResult.innerHTML = '';
      state.liveReports.link = null;
    });
  }

  if (els.pwdInput) els.pwdInput.addEventListener('input', updatePasswordLive);
  if (els.pwdToggle) els.pwdToggle.addEventListener('click', togglePasswordVisibility);
  if (els.pwdClear) {
    els.pwdClear.addEventListener('click', () => {
      if (els.pwdInput) els.pwdInput.value = '';
      resetPasswordVisibility();
      renderPasswordResult(null);
      if (els.pwdInput) els.pwdInput.focus();
    });
  }
  if (els.pwdGenerate) els.pwdGenerate.addEventListener('click', generatePassword);
  if (els.pwdLength) els.pwdLength.addEventListener('input', generatePassword);
  if (els.pwdCopy) {
    els.pwdCopy.addEventListener('click', () => {
      const value = state.generatedPwd || (els.pwdGenerated ? els.pwdGenerated.textContent.trim() : '');
      if (value) copyText(value, 'Password copied');
      else toast('Generate a password first', 'warning');
    });
  }

  if (els.msgInput) {
    els.msgInput.addEventListener('input', () => {
      updateMessageCounter();
      if (els.msgResult) els.msgResult.innerHTML = '';
      state.liveReports.message = null;
    });
  }
  if (els.msgAnalyze) els.msgAnalyze.addEventListener('click', analyzeMessage);
  if (els.msgClear) {
    els.msgClear.addEventListener('click', () => {
      if (els.msgInput) els.msgInput.value = '';
      updateMessageCounter();
      renderMessageResult(null);
      if (els.msgResult) els.msgResult.innerHTML = '';
      if (els.msgInput) els.msgInput.focus();
    });
  }

  if (els.deepScan) els.deepScan.addEventListener('change', () => {
    if (els.deepScan.checked) toast('Deep inspection on');
    else toast('Deep inspection off');
  });

  if (els.dropZone) {
    els.dropZone.addEventListener('click', (event) => {
      if (state.scanning) return;
      if (event.target.closest('#fileInput')) return;
      if (els.fileInput) els.fileInput.click();
    });
    els.dropZone.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        if (!state.scanning && els.fileInput) els.fileInput.click();
      }
    });
    ['dragenter', 'dragover'].forEach((name) => {
      els.dropZone.addEventListener(name, (event) => {
        event.preventDefault();
        els.dropZone.classList.add('dragover');
      });
    });
    ['dragleave', 'dragend', 'drop'].forEach((name) => {
      els.dropZone.addEventListener(name, (event) => {
        event.preventDefault();
        els.dropZone.classList.remove('dragover');
      });
    });
    els.dropZone.addEventListener('drop', (event) => {
      if (event.dataTransfer && event.dataTransfer.files.length) startFileScan(event.dataTransfer.files);
    });
  }
  if (els.fileInput) {
    els.fileInput.addEventListener('change', () => {
      if (els.fileInput.files && els.fileInput.files.length) startFileScan(els.fileInput.files);
      els.fileInput.value = '';
    });
  }
  if (els.cancelScan) {
    els.cancelScan.addEventListener('click', () => {
      if (!state.scanning) { toast('No scan is running'); return; }
      state.cancelScan = true;
      els.cancelScan.textContent = 'Cancelling…';
    });
  }

  if (els.runDeviceAudit) els.runDeviceAudit.addEventListener('click', runDeviceAudit);
  if (els.hardeningList) {
    els.hardeningList.addEventListener('change', (event) => {
      const input = event.target.closest('input[data-hardening]');
      if (!input) return;
      state.hardening[input.dataset.hardening] = input.checked;
      persistHardening();
      haptic(input.checked ? 'success' : 'light');
      renderDevice();
    });
  }
  if (els.sheetContent) {
    els.sheetContent.addEventListener('change', (event) => {
      const input = event.target.closest('input[data-hardening]');
      if (!input) return;
      state.hardening[input.dataset.hardening] = input.checked;
      persistHardening();
      haptic(input.checked ? 'success' : 'light');
      updateCheckupProgress();
      if (state.view === 'device') renderDevice();
    });
  }

  if (els.hapticsToggle) {
    els.hapticsToggle.addEventListener('change', () => {
      state.settings.haptics = els.hapticsToggle.checked;
      persistSettings();
      if (state.settings.haptics) haptic('light');
    });
  }
  if (els.autoSaveToggle) {
    els.autoSaveToggle.addEventListener('change', () => {
      state.settings.autoSave = els.autoSaveToggle.checked;
      persistSettings();
      toast(state.settings.autoSave ? 'Auto-save enabled' : 'Auto-save disabled — new reports will not be stored');
    });
  }
  if (els.deepDefaultToggle) {
    els.deepDefaultToggle.addEventListener('change', () => {
      state.settings.deepDefault = els.deepDefaultToggle.checked;
      persistSettings();
      if (els.deepScan) els.deepScan.checked = state.settings.deepDefault;
      toast(state.settings.deepDefault ? 'Deep scan will be on by default' : 'Deep scan will be off by default');
    });
  }

  if (els.importBlocklist && els.blocklistInput) {
    els.importBlocklist.addEventListener('click', () => els.blocklistInput.click());
    els.blocklistInput.addEventListener('change', () => {
      const file = els.blocklistInput.files && els.blocklistInput.files[0];
      if (file) handleBlocklistFile(file);
      els.blocklistInput.value = '';
    });
  }
  if (els.clearBlocklist) {
    els.clearBlocklist.addEventListener('click', () => {
      if (!state.blocklist.size) { toast('Blocklist is already empty', 'warning'); return; }
      confirmSheet({
        title: 'Remove all hashes?',
        message: `All ${state.blocklist.size} imported SHA-256 hashes will be removed from this browser. File scans will stop matching them.`,
        confirmLabel: 'Remove hashes',
        onConfirm: () => {
          state.blocklist.clear();
          persistBlocklist();
          renderSettings();
          toast('Blocklist cleared', 'success');
        },
      });
    });
  }

  if (els.exportMd) els.exportMd.addEventListener('click', () => exportHistory('md'));
  if (els.exportJson) els.exportJson.addEventListener('click', () => exportHistory('json'));
  if (els.clearHistory) {
    els.clearHistory.addEventListener('click', () => {
      if (!state.reports.length) { toast('History is already empty', 'warning'); return; }
      confirmSheet({
        title: 'Clear all history?',
        message: `All ${state.reports.length} saved report${state.reports.length === 1 ? '' : 's'} will be deleted from this browser.`,
        confirmLabel: 'Clear history',
        onConfirm: clearHistoryNow,
      });
    });
  }
  if (els.privacyBtn) els.privacyBtn.addEventListener('click', openPrivacySheet);
  if (els.installBtn) els.installBtn.addEventListener('click', openInstallSheet);
  if (els.showIntro) els.showIntro.addEventListener('click', showOnboarding);
  if (els.eraseData) {
    els.eraseData.addEventListener('click', () => {
      confirmSheet({
        title: 'Erase all local data?',
        message: 'Reports, preferences, hardening progress and imported hashes will be deleted. This cannot be undone.',
        confirmLabel: 'Erase everything',
        onConfirm: () => {
          Object.values(KEYS).forEach((key) => store.remove(key));
          state.reports = [];
          state.settings = { haptics: true, autoSave: true, deepDefault: true };
          state.hardening = {};
          state.blocklist = new Set();
          state.liveReports = { link: null, message: null, scan: null };
          state.lastScanReport = null;
          state.scanResults = [];
          state.onboarded = false;
          resetScanUi();
          if (els.linkResult) els.linkResult.innerHTML = '';
          if (els.msgResult) els.msgResult.innerHTML = '';
          if (els.msgInput) els.msgInput.value = '';
          if (els.pwdInput) els.pwdInput.value = '';
          if (els.pwdResult) els.pwdResult.innerHTML = '';
          if (els.scanSummary) els.scanSummary.innerHTML = '';
          if (els.fileResults) els.fileResults.innerHTML = '';
          if (els.linkInput) els.linkInput.value = '';
          resetPasswordVisibility();
          updateMessageCounter();
          generatePassword();
          renderHome();
          renderSettings();
          renderDevice();
          updateInstallUi();
          toast('All local data erased', 'success');
          setTimeout(showOnboarding, 450);
        },
      });
    });
  }

  if (els.installBanner && els.installBannerClose) {
    els.installBanner.addEventListener('click', (event) => {
      if (event.target.closest('#installBannerClose')) return;
      openInstallSheet();
    });
    els.installBannerClose.addEventListener('click', (event) => {
      event.stopPropagation();
      store.set(KEYS.installDismissed, true);
      els.installBanner.hidden = true;
    });
  }

  if (els.obNext) els.obNext.addEventListener('click', advanceOnboarding);
  if (els.obSkip) els.obSkip.addEventListener('click', () => hideOnboarding());
  if (els.obSkipTop) els.obSkipTop.addEventListener('click', () => hideOnboarding());

  if (els.qrClose) els.qrClose.addEventListener('click', closeQrScanner);
  if (els.qrTorch) els.qrTorch.addEventListener('click', toggleQrTorch);
  if (els.qrPhotoBtn) els.qrPhotoBtn.addEventListener('click', () => els.qrPhotoInput && els.qrPhotoInput.click());
  if (els.qrPhotoLink) els.qrPhotoLink.addEventListener('click', () => els.qrPhotoInput && els.qrPhotoInput.click());
  if (els.qrPhotoInput) {
    els.qrPhotoInput.addEventListener('change', () => {
      const file = els.qrPhotoInput.files && els.qrPhotoInput.files[0];
      if (file) decodeQrPhoto(file);
      els.qrPhotoInput.value = '';
    });
  }

  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    state.installPrompt = event;
    updateInstallUi();
  });
  window.addEventListener('appinstalled', () => {
    state.installPrompt = null;
    state.env.standalone = true;
    toast('Magma installed', 'success');
    updateInstallUi();
    if (state.view === 'device') renderDevice();
  });
  window.addEventListener('offline', () => toast('Offline — Magma checks still work', 'warning'));
  window.addEventListener('online', () => toast('Back online', 'success'));

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) return;
    if (els.qrOverlay && els.qrOverlay.classList.contains('open')) closeQrScanner();
    if (els.pwdInput) {
      els.pwdInput.value = '';
      resetPasswordVisibility();
      renderPasswordResult(null);
    }
  });
  window.addEventListener('pagehide', () => {
    if (els.qrOverlay && els.qrOverlay.classList.contains('open')) closeQrScanner();
  });

  if (window.visualViewport) {
    const onViewportChange = () => {
      const vv = window.visualViewport;
      const keyboardOpen = (window.innerHeight - vv.height) > 150;
      document.body.classList.toggle('keyboard-open', keyboardOpen);
    };
    window.visualViewport.addEventListener('resize', onViewportChange);
    window.visualViewport.addEventListener('scroll', onViewportChange);
  }
}

/* ---------------- service worker ---------------- */
function registerServiceWorker() {
  if (!('serviceWorker' in navigator) || !window.isSecureContext) return;
  const start = () => {
    navigator.serviceWorker.register('./sw.js', { scope: './', updateViaCache: 'none' })
      .then(() => navigator.serviceWorker.ready)
      .then(() => {
        state.env.swReady = true;
        if (state.view === 'device') renderDevice();
      })
      .catch(() => { /* offline mode simply stays unavailable */ });
  };
  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start, { once: true });
}

/* ---------------- bootstrap ---------------- */
function init() {
  detectEnvironment();
  setMode(state.mode || 'link');
  if (els.deepScan) els.deepScan.checked = state.settings.deepDefault;
  generatePassword();
  updateMessageCounter();
  resetPasswordVisibility();
  renderHome();
  renderSettings();
  updateCheckupProgress();
  updateInstallUi();
  bindEvents();
  registerServiceWorker();
  if (!state.onboarded) setTimeout(showOnboarding, 420);
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
else init();





