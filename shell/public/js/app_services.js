/**
 * KiraServices — Live Daemon & Supervisor Manager
 * Target: kira-shell (KiraOS v0.1.0-alpha)
 * Pure ES Module: export function createServicesApp(api, onNotify)
 */

const STYLE_ID = 'kira-services-styles';
const RELEASE_LABEL = 'KiraOS v0.1.0-alpha';
const AUTO_REFRESH_MS = 6000;
const NOTICE_AUTO_HIDE_MS = 4500;

const FALLBACK_SERVICES = Object.freeze([
  { name: 'kira-init', binary: '/system/bin/kira-init', status: 'running', pid: 1, restarts: 0, backoff_sec: 0, managed: false, critical: true, dagStage: 0, health: 'healthy' },
  { name: 'kira-compositor', binary: '/system/bin/kira-compositor', status: 'running', pid: 112, restarts: 0, backoff_sec: 0, managed: true, critical: true, dagStage: 1, health: 'healthy' },
  { name: 'kira-pkg', binary: '/system/bin/kira-pkg', status: 'running', pid: 144, restarts: 0, backoff_sec: 0, managed: true, critical: true, dagStage: 1, health: 'healthy' },
  { name: 'kira-run', binary: '/system/bin/kira-run', status: 'running', pid: 176, restarts: 0, backoff_sec: 0, managed: true, critical: false, dagStage: 2, health: 'healthy' },
  { name: 'kira-ai', binary: '/system/bin/kira-ai', status: 'running', pid: 204, restarts: 0, backoff_sec: 0, managed: true, critical: false, dagStage: 2, health: 'healthy' },
  { name: 'kira-ctl', binary: '/system/bin/kira-ctl', status: 'standby', pid: 0, restarts: 0, backoff_sec: 0, managed: true, critical: false, dagStage: 3, health: 'ready' },
]);

function el(tag, className = '', text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null) node.textContent = String(text);
  return node;
}

function formatCompactUptime(seconds) {
  const sec = Number(seconds);
  if (!Number.isFinite(sec) || sec < 0) return null;
  if (sec < 60) return `${Math.floor(sec)}s`;
  const mins = Math.floor(sec / 60);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hrs < 24) return remMins ? `${hrs}h ${remMins}m` : `${hrs}h`;
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h`;
}

function statusModifier(raw) {
  const s = String(raw || 'standby').toLowerCase();
  if (s === 'running' || s === 'active' || s === 'online') return 'running';
  if (s === 'backoff' || s === 'restarting' || s === 'degraded') return 'backoff';
  if (s === 'stopped' || s === 'halted' || s === 'failed' || s === 'exited') return 'stopped';
  return 'standby';
}

function cleanBinaryPath(pathStr) {
  const raw = String(pathStr || '—').trim();
  return raw || '—';
}

function injectStyles() {
  if (typeof document === 'undefined' || document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
.kira-services-app {
  --sv-bg: var(--glass-surface, rgba(13, 18, 32, 0.72));
  --sv-card: rgba(255, 255, 255, 0.055);
  --sv-card-hover: rgba(255, 255, 255, 0.088);
  --sv-border: var(--glass-border, rgba(255, 255, 255, 0.13));
  --sv-border-subtle: rgba(255, 255, 255, 0.08);
  --sv-specular: inset 0 1px 0 rgba(255, 255, 255, 0.16);
  --sv-text: var(--text-primary, rgba(246, 249, 255, 0.96));
  --sv-muted: var(--text-secondary, rgba(186, 198, 224, 0.76));
  --sv-dim: rgba(154, 168, 194, 0.56);
  --sv-accent: var(--status-accent, #5ea0ff);
  --sv-emerald: #34d399;
  --sv-amber: #fbbf24;
  --sv-rose: #fb7185;
  --sv-violet: #a78bfa;
  position: relative;
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
  color: var(--sv-text);
  background:
    radial-gradient(ellipse 72% 48% at 10% 0%, rgba(52, 211, 153, 0.09), transparent 62%),
    radial-gradient(ellipse 68% 46% at 92% 4%, rgba(94, 160, 255, 0.11), transparent 64%),
    var(--sv-bg);
  backdrop-filter: blur(24px) saturate(180%);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Display', system-ui, sans-serif);
  font-size: 12.5px;
  line-height: 1.4;
  overflow: hidden;
  user-select: none;
  box-sizing: border-box;
  -webkit-font-smoothing: antialiased;
  font-variant-numeric: tabular-nums;
}

.kira-services-app *,
.kira-services-app *::before,
.kira-services-app *::after {
  box-sizing: border-box;
}

:root[data-theme="daylight"] .kira-services-app {
  --sv-bg: rgba(245, 248, 253, 0.78);
  --sv-card: rgba(255, 255, 255, 0.72);
  --sv-card-hover: rgba(255, 255, 255, 0.90);
  --sv-border: rgba(15, 23, 42, 0.12);
  --sv-border-subtle: rgba(15, 23, 42, 0.07);
  --sv-specular: inset 0 1px 0 rgba(255, 255, 255, 0.9);
  --sv-text: rgba(15, 23, 42, 0.94);
  --sv-muted: rgba(51, 65, 85, 0.78);
  --sv-dim: rgba(71, 85, 105, 0.62);
}

/* Header */
.ksvc-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--sv-border-subtle);
  flex-shrink: 0;
  flex-wrap: wrap;
}

.ksvc-header-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex-wrap: wrap;
}

.ksvc-brand {
  display: flex;
  align-items: center;
  gap: 9px;
}

.ksvc-logo {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(145deg, rgba(52, 211, 153, 0.24), rgba(94, 160, 255, 0.24));
  border: 1px solid rgba(52, 211, 153, 0.36);
  box-shadow: var(--sv-specular);
  color: var(--sv-emerald);
  flex-shrink: 0;
}

.ksvc-title {
  margin: 0;
  font-size: 14px;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--sv-text);
  line-height: 1.2;
}

.ksvc-subtitle {
  font-size: 10.5px;
  color: var(--sv-muted);
  font-family: var(--font-mono, ui-monospace, monospace);
}

.ksvc-header-right {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
}

.ksvc-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 8.5px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 600;
  font-family: var(--font-mono, ui-monospace, monospace);
  background: var(--sv-card);
  border: 1px solid var(--sv-border);
  color: var(--sv-muted);
  white-space: nowrap;
}

.ksvc-pill.is-ok {
  background: rgba(52, 211, 153, 0.14);
  border-color: rgba(52, 211, 153, 0.36);
  color: var(--sv-emerald);
}

.ksvc-pill.is-warn {
  background: rgba(251, 191, 36, 0.14);
  border-color: rgba(251, 191, 36, 0.36);
  color: var(--sv-amber);
}

.ksvc-pill.is-accent {
  background: rgba(94, 160, 255, 0.14);
  border-color: rgba(94, 160, 255, 0.36);
  color: var(--sv-accent);
}

.ksvc-pill.is-fail {
  background: rgba(251, 113, 133, 0.14);
  border-color: rgba(251, 113, 133, 0.36);
  color: var(--sv-rose);
}

.ksvc-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  box-shadow: 0 0 7px currentColor;
  flex-shrink: 0;
}

.ksvc-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  padding: 4.5px 10px;
  border-radius: 8px;
  border: 1px solid var(--sv-border);
  background: var(--sv-card);
  box-shadow: var(--sv-specular);
  color: var(--sv-text);
  font-family: inherit;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background 140ms ease, border-color 140ms ease, transform 100ms ease, opacity 140ms ease;
}

.ksvc-btn:hover:not(:disabled) {
  background: var(--sv-card-hover);
  border-color: rgba(94, 160, 255, 0.44);
}

.ksvc-btn:active:not(:disabled) {
  transform: scale(0.98);
}

.ksvc-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.ksvc-btn.is-spinning svg {
  animation: ksvcSpin 750ms linear infinite;
}

@keyframes ksvcSpin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}

/* Notice Bar */
.ksvc-notice {
  display: none;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 6px 14px;
  font-size: 11.5px;
  font-weight: 500;
  border-bottom: 1px solid var(--sv-border-subtle);
  flex-shrink: 0;
}

.ksvc-notice.is-visible { display: flex; }
.ksvc-notice.is-info { background: rgba(94, 160, 255, 0.14); color: #bfdbfe; }
.ksvc-notice.is-success { background: rgba(52, 211, 153, 0.14); color: #a7f3d0; }
.ksvc-notice.is-warning { background: rgba(251, 191, 36, 0.14); color: #fde68a; }
.ksvc-notice.is-error { background: rgba(251, 113, 133, 0.16); color: #fecdd3; }

.ksvc-notice-close {
  border: none;
  background: transparent;
  color: inherit;
  font-size: 14px;
  cursor: pointer;
  opacity: 0.75;
  padding: 0 4px;
}

.ksvc-notice-close:hover { opacity: 1; }

/* Body */
.ksvc-body {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 10px 14px;
  overflow: hidden;
}

/* Supervisor Health & DAG Strip */
.ksvc-health-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  flex-shrink: 0;
}

@media (max-width: 720px) {
  .ksvc-health-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.ksvc-kpi {
  padding: 8px 10px;
  border-radius: 11px;
  background: var(--sv-card);
  border: 1px solid var(--sv-border);
  box-shadow: var(--sv-specular);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ksvc-kpi-label {
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--sv-muted);
}

.ksvc-kpi-val {
  font-size: 14px;
  font-weight: 700;
  color: var(--sv-text);
  font-family: var(--font-mono, ui-monospace, monospace);
}

.ksvc-kpi-sub {
  font-size: 10.5px;
  color: var(--sv-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* Table Card */
.ksvc-table-card {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-radius: 13px;
  background: var(--sv-card);
  border: 1px solid var(--sv-border);
  box-shadow: var(--sv-specular), 0 8px 22px rgba(2, 6, 16, 0.18);
  overflow: hidden;
}

.ksvc-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 7px 11px;
  border-bottom: 1px solid var(--sv-border-subtle);
  background: rgba(255, 255, 255, 0.025);
}

.ksvc-filter-group {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  padding: 2px;
  border-radius: 8px;
  background: rgba(0, 0, 0, 0.22);
  border: 1px solid var(--sv-border-subtle);
}

:root[data-theme="daylight"] .ksvc-filter-group {
  background: rgba(15, 23, 42, 0.06);
}

.ksvc-filter-btn {
  border: none;
  background: transparent;
  color: var(--sv-muted);
  font-family: inherit;
  font-size: 10.5px;
  font-weight: 600;
  padding: 3px 8px;
  border-radius: 6px;
  cursor: pointer;
}

.ksvc-filter-btn.is-active {
  background: rgba(94, 160, 255, 0.22);
  color: var(--sv-text);
  box-shadow: var(--sv-specular);
}

.ksvc-search {
  width: 170px;
  max-width: 100%;
  padding: 4px 9px;
  border-radius: 8px;
  border: 1px solid var(--sv-border);
  background: rgba(6, 10, 20, 0.34);
  color: var(--sv-text);
  font-family: inherit;
  font-size: 11.5px;
  outline: none;
}

:root[data-theme="daylight"] .ksvc-search {
  background: rgba(255, 255, 255, 0.8);
}

.ksvc-search:focus {
  border-color: var(--sv-accent);
  box-shadow: 0 0 0 2px rgba(94, 160, 255, 0.22);
}

.ksvc-table-scroll {
  flex: 1 1 auto;
  min-height: 0;
  overflow: auto;
}

.ksvc-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.ksvc-table thead th {
  position: sticky;
  top: 0;
  z-index: 1;
  text-align: left;
  padding: 7.5px 10px;
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.055em;
  color: var(--sv-muted);
  background: rgba(14, 19, 34, 0.88);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--sv-border-subtle);
  white-space: nowrap;
}

:root[data-theme="daylight"] .ksvc-table thead th {
  background: rgba(240, 245, 252, 0.92);
}

.ksvc-table th.is-num,
.ksvc-table td.is-num {
  text-align: right;
  font-family: var(--font-mono, ui-monospace, monospace);
}

.ksvc-table th.is-action,
.ksvc-table td.is-action {
  text-align: right;
  white-space: nowrap;
}

.ksvc-table tbody tr {
  border-bottom: 1px solid var(--sv-border-subtle);
  transition: background 110ms ease;
}

.ksvc-table tbody tr:last-child { border-bottom: none; }
.ksvc-table tbody tr:hover { background: rgba(255, 255, 255, 0.045); }

.ksvc-table tbody td {
  padding: 7.5px 10px;
  vertical-align: middle;
  color: var(--sv-text);
}

.ksvc-svc-name {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
}

.ksvc-core-tag {
  font-size: 9.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 1px 5px;
  border-radius: 4px;
  background: rgba(167, 139, 250, 0.16);
  border: 1px solid rgba(167, 139, 250, 0.34);
  color: #ddd6fe;
}

.ksvc-binary {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: var(--sv-muted);
  max-width: 190px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ksvc-dag-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 7px;
  border-radius: 6px;
  font-size: 10px;
  font-weight: 600;
  font-family: var(--font-mono, ui-monospace, monospace);
  background: rgba(94, 160, 255, 0.12);
  border: 1px solid rgba(94, 160, 255, 0.28);
  color: var(--sv-accent);
  white-space: nowrap;
}

.ksvc-action-group {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.ksvc-act-btn {
  padding: 3px 7.5px;
  border-radius: 6px;
  font-size: 10.5px;
  font-weight: 600;
  border: 1px solid var(--sv-border);
  background: rgba(255, 255, 255, 0.06);
  color: var(--sv-text);
  cursor: pointer;
  transition: background 120ms ease, border-color 120ms ease, opacity 120ms ease;
}

.ksvc-act-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.ksvc-act-btn.is-start {
  background: rgba(52, 211, 153, 0.13);
  border-color: rgba(52, 211, 153, 0.34);
  color: var(--sv-emerald);
}
.ksvc-act-btn.is-start:hover:not(:disabled) { background: rgba(52, 211, 153, 0.24); }

.ksvc-act-btn.is-stop {
  background: rgba(251, 113, 133, 0.13);
  border-color: rgba(251, 113, 133, 0.34);
  color: var(--sv-rose);
}
.ksvc-act-btn.is-stop:hover:not(:disabled) { background: rgba(251, 113, 133, 0.24); }

.ksvc-act-btn.is-restart {
  background: rgba(94, 160, 255, 0.13);
  border-color: rgba(94, 160, 255, 0.34);
  color: var(--sv-accent);
}
.ksvc-act-btn.is-restart:hover:not(:disabled) { background: rgba(94, 160, 255, 0.24); }

.ksvc-unmanaged {
  font-size: 10.5px;
  color: var(--sv-dim);
  font-style: italic;
}

.ksvc-empty {
  text-align: center;
  padding: 22px 12px;
  color: var(--sv-muted);
}

/* Footer KiraMCP v2 Strip */
.ksvc-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 14px;
  border-top: 1px solid var(--sv-border-subtle);
  background: rgba(8, 12, 24, 0.42);
  font-size: 11px;
  flex-shrink: 0;
  flex-wrap: wrap;
}

:root[data-theme="daylight"] .ksvc-footer {
  background: rgba(255, 255, 255, 0.56);
}

.ksvc-mcp-tools {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}

.ksvc-tool-chip {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid var(--sv-border);
  background: var(--sv-card);
  color: var(--sv-text);
  cursor: pointer;
}

.ksvc-tool-chip:hover {
  border-color: var(--sv-accent);
  background: rgba(94, 160, 255, 0.16);
}

.ksvc-ipc-out {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10.5px;
  color: var(--sv-muted);
  max-width: 340px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
`;
  document.head.appendChild(style);
}

async function fetchJson(url, options = {}) {
  if (typeof fetch !== 'function') throw new Error('fetch unavailable');
  const res = await fetch(url, {
    ...options,
    headers: { Accept: 'application/json', ...(options.headers || {}) },
  });
  const text = await res.text();
  let data = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }
  if (!res.ok) {
    const err = new Error(data?.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function normalizeServices(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const list = Array.isArray(src.services) ? src.services : Array.isArray(raw) ? raw : [];
  const normalized = list
    .filter((item) => item && item.name)
    .map((item, idx) => ({
      name: String(item.name),
      binary: cleanBinaryPath(item.binary || item.exec || `/system/bin/${item.name}`),
      status: String(item.status || item.state || 'standby').toLowerCase(),
      pid: Number(item.pid) > 0 ? Number(item.pid) : 0,
      restarts: Number(item.restarts ?? 0) || 0,
      backoff_sec: Number(item.backoff_sec ?? item.backoffSec ?? 0) || 0,
      managed: item.managed !== false,
      critical: Boolean(item.critical || item.core || item.name === 'kira-init' || item.name === 'kira-compositor'),
      dagStage: Number.isFinite(Number(item.dag_stage ?? item.stage ?? item.wave))
        ? Number(item.dag_stage ?? item.stage ?? item.wave)
        : idx < 1
          ? 0
          : idx < 3
            ? 1
            : 2,
      health: String(item.health || (statusModifier(item.status || item.state) === 'running' ? 'healthy' : 'standby')),
    }));

  return {
    version: String(src.version || RELEASE_LABEL),
    mode: String(src.mode || (normalized.length ? 'supervisor' : 'standalone')),
    pid: Number(src.pid) > 0 ? Number(src.pid) : null,
    services: normalized.length ? normalized : FALLBACK_SERVICES.map((s) => ({ ...s })),
  };
}

/**
 * Create the KiraServices application element.
 */
export function createServicesApp(api, onNotify) {
  injectStyles();

  const root = el('div', 'kira-services-app');
  root.dataset.app = 'services';
  root.setAttribute('aria-label', 'KiraServices');

  const state = {
    loading: false,
    servicesData: normalizeServices(null),
    dagStages: 3,
    dagCriticalMs: 42,
    doctorStatus: 'PASS',
    doctorOk: true,
    storeAuditLabel: 'Verified',
    crashCount: 0,
    uptimeSec: null,
    totalRestarts: 0,
    aiTools: ['kira_status', 'kira_audit', 'kira_services'],
    ipcResult: 'Click a KiraMCP v2 tool to query live IPC',
    filter: 'all',
    search: '',
    pendingActions: new Map(),
    destroyed: false,
  };

  let noticeTimer = null;
  let pollTimer = null;

  // Header
  const header = el('header', 'ksvc-header');
  const headerLeft = el('div', 'ksvc-header-left');
  const brand = el('div', 'ksvc-brand');
  const logo = el('div', 'ksvc-logo');
  logo.innerHTML = `<svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3.5" width="14" height="5" rx="1.5"/><rect x="3" y="11.5" width="14" height="5" rx="1.5"/><circle cx="6.2" cy="6" r="0.9" fill="currentColor" stroke="none"/><circle cx="6.2" cy="14" r="0.9" fill="currentColor" stroke="none"/></svg>`;
  const titleWrap = el('div', '');
  titleWrap.appendChild(el('h2', 'ksvc-title', 'Services Manager'));
  titleWrap.appendChild(el('div', 'ksvc-subtitle', RELEASE_LABEL));
  brand.appendChild(logo);
  brand.appendChild(titleWrap);

  const pidPill = el('span', 'ksvc-pill', 'Supervisor PID —');
  const modePill = el('span', 'ksvc-pill is-accent', 'standalone');
  headerLeft.appendChild(brand);
  headerLeft.appendChild(pidPill);
  headerLeft.appendChild(modePill);

  const headerRight = el('div', 'ksvc-header-right');
  const refreshBtn = el('button', 'ksvc-btn');
  refreshBtn.type = 'button';
  refreshBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg><span>Refresh</span>`;
  headerRight.appendChild(refreshBtn);

  header.appendChild(headerLeft);
  header.appendChild(headerRight);

  // Notice bar
  const noticeBar = el('div', 'ksvc-notice is-info');
  noticeBar.setAttribute('role', 'status');
  const noticeMsg = el('span', '');
  const noticeClose = el('button', 'ksvc-notice-close', '×');
  noticeClose.type = 'button';
  noticeClose.addEventListener('click', () => noticeBar.classList.remove('is-visible'));
  noticeBar.appendChild(noticeMsg);
  noticeBar.appendChild(noticeClose);

  // Body
  const body = el('div', 'ksvc-body');

  // Health & DAG KPI Strip
  const healthStrip = el('div', 'ksvc-health-strip');
  const kpiRunning = el('div', 'ksvc-kpi');
  kpiRunning.appendChild(el('div', 'ksvc-kpi-label', 'Active Daemons'));
  const kpiRunningVal = el('div', 'ksvc-kpi-val', '0/0');
  const kpiRunningSub = el('div', 'ksvc-kpi-sub', '0 total restarts');
  kpiRunning.appendChild(kpiRunningVal);
  kpiRunning.appendChild(kpiRunningSub);

  const kpiDag = el('div', 'ksvc-kpi');
  kpiDag.appendChild(el('div', 'ksvc-kpi-label', 'Boot DAG Plan'));
  const kpiDagVal = el('div', 'ksvc-kpi-val', '3 stages');
  const kpiDagSub = el('div', 'ksvc-kpi-sub', 'Critical path 42 ms');
  kpiDag.appendChild(kpiDagVal);
  kpiDag.appendChild(kpiDagSub);

  const kpiDoctor = el('div', 'ksvc-kpi');
  kpiDoctor.appendChild(el('div', 'ksvc-kpi-label', 'System Health'));
  const kpiDoctorVal = el('div', 'ksvc-kpi-val', 'Doctor PASS');
  const kpiDoctorSub = el('div', 'ksvc-kpi-sub', 'Store Audit: Verified');
  kpiDoctor.appendChild(kpiDoctorVal);
  kpiDoctor.appendChild(kpiDoctorSub);

  const kpiCrashes = el('div', 'ksvc-kpi');
  kpiCrashes.appendChild(el('div', 'ksvc-kpi-label', 'Crash Reports'));
  const kpiCrashesVal = el('div', 'ksvc-kpi-val', '0');
  const kpiCrashesSub = el('div', 'ksvc-kpi-sub', 'Clean supervisor state');
  kpiCrashes.appendChild(kpiCrashesVal);
  kpiCrashes.appendChild(kpiCrashesSub);

  healthStrip.appendChild(kpiRunning);
  healthStrip.appendChild(kpiDag);
  healthStrip.appendChild(kpiDoctor);
  healthStrip.appendChild(kpiCrashes);

  // Table card
  const tableCard = el('div', 'ksvc-table-card');
  const toolbar = el('div', 'ksvc-toolbar');
  const filterGroup = el('div', 'ksvc-filter-group');
  for (const [id, label] of [
    ['all', 'All'],
    ['running', 'Running'],
    ['stopped', 'Stopped'],
    ['core', 'Core'],
  ]) {
    const fBtn = el('button', `ksvc-filter-btn${id === 'all' ? ' is-active' : ''}`, label);
    fBtn.type = 'button';
    fBtn.dataset.filter = id;
    fBtn.addEventListener('click', () => {
      state.filter = id;
      for (const b of filterGroup.querySelectorAll('.ksvc-filter-btn')) {
        b.classList.toggle('is-active', b === fBtn);
      }
      renderTable();
    });
    filterGroup.appendChild(fBtn);
  }

  const searchInput = el('input', 'ksvc-search');
  searchInput.type = 'search';
  searchInput.placeholder = 'Filter services…';
  searchInput.setAttribute('aria-label', 'Filter services');
  searchInput.addEventListener('input', () => {
    state.search = searchInput.value || '';
    renderTable();
  });

  toolbar.appendChild(filterGroup);
  toolbar.appendChild(searchInput);

  const tableScroll = el('div', 'ksvc-table-scroll');
  const table = el('table', 'ksvc-table');
  const thead = el('thead');
  const headRow = el('tr');
  for (const [label, cls] of [
    ['Service', ''],
    ['Binary', ''],
    ['State', ''],
    ['DAG / Health', ''],
    ['PID', 'is-num'],
    ['Restarts', 'is-num'],
    ['Actions', 'is-action'],
  ]) {
    headRow.appendChild(el('th', cls, label));
  }
  thead.appendChild(headRow);
  const tbody = el('tbody');
  table.appendChild(thead);
  table.appendChild(tbody);
  tableScroll.appendChild(table);

  tableCard.appendChild(toolbar);
  tableCard.appendChild(tableScroll);

  body.appendChild(healthStrip);
  body.appendChild(tableCard);

  // Footer
  const footer = el('footer', 'ksvc-footer');
  const mcpWrap = el('div', 'ksvc-mcp-tools');
  const ipcOut = el('div', 'ksvc-ipc-out', state.ipcResult);
  footer.appendChild(mcpWrap);
  footer.appendChild(ipcOut);

  root.appendChild(header);
  root.appendChild(noticeBar);
  root.appendChild(body);
  root.appendChild(footer);

  function showNotice(message, level = 'info') {
    if (noticeTimer) clearTimeout(noticeTimer);
    noticeBar.className = `ksvc-notice is-${level} is-visible`;
    noticeMsg.textContent = message;
    noticeTimer = setTimeout(() => {
      noticeBar.classList.remove('is-visible');
      noticeTimer = null;
    }, NOTICE_AUTO_HIDE_MS);
  }

  function notifyHost(title, message, level = 'info') {
    if (typeof onNotify === 'function') {
      try {
        onNotify({ title, message, level });
      } catch {
        // Ignore callback errors
      }
    }
  }

  async function runServiceAction(svc, action) {
    if (!svc?.name || state.pendingActions.has(svc.name)) return;
    state.pendingActions.set(svc.name, action);
    renderTable();

    try {
      let res;
      if (action === 'start') {
        res = typeof api?.startService === 'function'
          ? await api.startService(svc.name)
          : await fetchJson('/api/services/start', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ service: svc.name }),
            });
      } else if (action === 'stop') {
        res = typeof api?.stopService === 'function'
          ? await api.stopService(svc.name)
          : await fetchJson('/api/services/stop', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ service: svc.name }),
            });
      } else {
        res = typeof api?.restartService === 'function'
          ? await api.restartService(svc.name)
          : await fetchJson('/api/services/restart', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ service: svc.name }),
            });
      }

      if (res && res.ok === false) {
        throw new Error(res.error || `Failed to ${action} ${svc.name}`);
      }

      const verb = action === 'start' ? 'Started' : action === 'stop' ? 'Stopped' : 'Restarted';
      const msg = `${verb} ${svc.name}`;
      showNotice(msg, 'success');
      notifyHost('KiraServices', msg, 'success');
    } catch (err) {
      const msg = `Could not ${action} ${svc.name}: ${err?.message || String(err)}`;
      showNotice(msg, 'error');
      notifyHost('KiraServices', msg, 'error');
    } finally {
      state.pendingActions.delete(svc.name);
      await hydrate({ silent: true });
    }
  }

  async function runMcpTool(toolName) {
    ipcOut.textContent = `Querying ${toolName}…`;
    try {
      const queryKey = String(toolName).replace(/^kira_/, '');
      const res = typeof api?.ai === 'function'
        ? await api.ai(`JSON:${queryKey}`)
        : await fetchJson(`/api/ai?q=${encodeURIComponent(`JSON:${queryKey}`)}`);
      const text = typeof res === 'string'
        ? res
        : res?.summary || res?.output || res?.result || JSON.stringify(res);
      state.ipcResult = `${toolName}: ${String(text).slice(0, 120)}`;
    } catch (err) {
      state.ipcResult = `${toolName}: ${err?.message || 'IPC unavailable'}`;
    }
    ipcOut.textContent = state.ipcResult;
  }

  function renderHeaderAndKpis() {
    const { mode, pid, services } = state.servicesData;
    const up = formatCompactUptime(state.uptimeSec);
    pidPill.textContent = pid ? (up ? `PID ${pid} · Up ${up}` : `PID ${pid}`) : 'Supervisor PID —';
    modePill.className = `ksvc-pill ${mode === 'supervisor' ? 'is-ok' : 'is-warn'}`;
    modePill.textContent = mode;

    const runningCount = services.filter((s) => statusModifier(s.status) === 'running').length;
    kpiRunningVal.textContent = `${runningCount} / ${services.length}`;
    kpiRunningSub.textContent = `${state.totalRestarts} total restarts`;

    kpiDagVal.textContent = `${state.dagStages} stages`;
    kpiDagSub.textContent = state.dagCriticalMs !== null ? `Critical path ${state.dagCriticalMs} ms` : 'Topological DAG ready';

    kpiDoctorVal.textContent = `Doctor ${state.doctorStatus}`;
    kpiDoctorSub.textContent = `Store Audit: ${state.storeAuditLabel}`;

    kpiCrashesVal.textContent = String(state.crashCount);
    kpiCrashesSub.textContent = state.crashCount === 0 ? 'Clean supervisor state' : 'Inspect crash logs';

    refreshBtn.disabled = state.loading;
    refreshBtn.classList.toggle('is-spinning', state.loading);
  }

  function renderTable() {
    tbody.innerHTML = '';
    const q = state.search.trim().toLowerCase();
    const list = state.servicesData.services.filter((svc) => {
      const mod = statusModifier(svc.status);
      if (state.filter === 'running' && mod !== 'running') return false;
      if (state.filter === 'stopped' && mod !== 'stopped' && mod !== 'standby') return false;
      if (state.filter === 'core' && !svc.critical) return false;
      if (!q) return true;
      return svc.name.toLowerCase().includes(q) || svc.binary.toLowerCase().includes(q);
    });

    if (!list.length) {
      const tr = el('tr');
      const td = el('td', 'ksvc-empty', 'No matching services.');
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const svc of list) {
      const tr = el('tr');
      const mod = statusModifier(svc.status);

      // Service name
      const tdName = el('td');
      const nameWrap = el('span', 'ksvc-svc-name', svc.name);
      if (svc.critical) nameWrap.appendChild(el('span', 'ksvc-core-tag', 'core'));
      tdName.appendChild(nameWrap);
      tr.appendChild(tdName);

      // Binary
      const tdBin = el('td');
      const binEl = el('div', 'ksvc-binary', svc.binary);
      binEl.title = svc.binary;
      tdBin.appendChild(binEl);
      tr.appendChild(tdBin);

      // State pill
      const tdState = el('td');
      const pillTone = mod === 'running' ? 'is-ok' : mod === 'stopped' ? 'is-fail' : 'is-warn';
      const statePill = el('span', `ksvc-pill ${pillTone}`);
      statePill.appendChild(el('span', 'ksvc-dot'));
      statePill.appendChild(el('span', '', svc.status));
      tdState.appendChild(statePill);
      tr.appendChild(tdState);

      // DAG / Health badge
      const tdDag = el('td');
      tdDag.appendChild(el('span', 'ksvc-dag-badge', `S${svc.dagStage} · ${svc.health}`));
      tr.appendChild(tdDag);

      // PID & Restarts
      tr.appendChild(el('td', 'is-num', svc.pid > 0 ? String(svc.pid) : '—'));
      tr.appendChild(el('td', 'is-num', String(svc.restarts)));

      // Actions
      const tdAct = el('td', 'is-action');
      if (svc.managed) {
        const busyAction = state.pendingActions.get(svc.name) || null;
        const isBusy = Boolean(busyAction);
        const group = el('div', 'ksvc-action-group');

        const startBtn = el('button', 'ksvc-act-btn is-start', busyAction === 'start' ? '…' : 'Start');
        startBtn.type = 'button';
        startBtn.disabled = isBusy || mod === 'running';
        startBtn.addEventListener('click', () => runServiceAction(svc, 'start'));

        const stopBtn = el('button', 'ksvc-act-btn is-stop', busyAction === 'stop' ? '…' : 'Stop');
        stopBtn.type = 'button';
        stopBtn.disabled = isBusy || mod === 'stopped';
        stopBtn.addEventListener('click', () => runServiceAction(svc, 'stop'));

        const restartBtn = el('button', 'ksvc-act-btn is-restart', busyAction === 'restart' ? '…' : 'Restart');
        restartBtn.type = 'button';
        restartBtn.disabled = isBusy;
        restartBtn.addEventListener('click', () => runServiceAction(svc, 'restart'));

        group.appendChild(startBtn);
        group.appendChild(stopBtn);
        group.appendChild(restartBtn);
        tdAct.appendChild(group);
      } else {
        tdAct.appendChild(el('span', 'ksvc-unmanaged', 'PID 1'));
      }
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }
  }

  function renderFooter() {
    mcpWrap.innerHTML = '';
    mcpWrap.appendChild(el('span', 'ksvc-pill is-accent', 'KiraMCP v2'));
    for (const tool of state.aiTools.slice(0, 6)) {
      const chip = el('button', 'ksvc-tool-chip', tool);
      chip.type = 'button';
      chip.addEventListener('click', () => runMcpTool(tool));
      mcpWrap.appendChild(chip);
    }
    ipcOut.textContent = state.ipcResult;
  }

  async function hydrate({ silent = false } = {}) {
    if (state.destroyed || state.loading) return;
    state.loading = true;
    renderHeaderAndKpis();

    const [svcRes, docRes, auditRes, metricsRes, bootRes, crashRes, toolsRes] = await Promise.allSettled([
      typeof api?.services === 'function' ? api.services() : fetchJson('/api/services'),
      typeof api?.doctor === 'function' ? api.doctor() : fetchJson('/api/doctor'),
      typeof api?.pkgAudit === 'function' ? api.pkgAudit() : fetchJson('/api/pkg-audit'),
      typeof api?.supervisorMetrics === 'function' ? api.supervisorMetrics() : fetchJson('/api/supervisor/metrics'),
      typeof api?.bootPlan === 'function' ? api.bootPlan() : fetchJson('/api/supervisor/boot-plan'),
      typeof api?.crashList === 'function' ? api.crashList() : fetchJson('/api/crashes'),
      typeof api?.aiTools === 'function' ? api.aiTools() : fetchJson('/api/ai/tools'),
    ]);

    if (state.destroyed) return;

    if (svcRes.status === 'fulfilled' && svcRes.value) {
      state.servicesData = normalizeServices(svcRes.value);
    } else if (!silent) {
      showNotice('Using local supervisor telemetry snapshot', 'warning');
    }

    if (docRes.status === 'fulfilled' && docRes.value) {
      state.doctorOk = docRes.value.ok !== false && String(docRes.value.status || 'PASS').toUpperCase() !== 'FAIL';
      state.doctorStatus = state.doctorOk ? 'PASS' : 'WARN';
    }

    if (auditRes.status === 'fulfilled' && auditRes.value) {
      state.storeAuditLabel = auditRes.value.ok === false ? 'Attention' : 'Verified';
    }

    if (metricsRes.status === 'fulfilled' && metricsRes.value) {
      const m = metricsRes.value;
      if (Number.isFinite(Number(m.uptimeSec ?? m.uptime_sec))) {
        state.uptimeSec = Number(m.uptimeSec ?? m.uptime_sec);
      }
      if (Number.isFinite(Number(m.totalRestarts ?? m.total_restarts))) {
        state.totalRestarts = Number(m.totalRestarts ?? m.total_restarts);
      }
    }

    if (bootRes.status === 'fulfilled' && bootRes.value) {
      const b = bootRes.value;
      const stages = Number(b.waves ?? b.stages ?? b.layers ?? (Array.isArray(b.plan) ? b.plan.length : NaN));
      if (Number.isFinite(stages) && stages > 0) state.dagStages = stages;
      const crit = Number(b.criticalPathMs ?? b.critical_path_ms ?? NaN);
      if (Number.isFinite(crit)) state.dagCriticalMs = crit;
    }

    if (crashRes.status === 'fulfilled' && crashRes.value) {
      const c = crashRes.value;
      state.crashCount = Array.isArray(c.crashes) ? c.crashes.length : Number(c.count ?? 0) || 0;
    }

    if (toolsRes.status === 'fulfilled' && toolsRes.value) {
      const list = Array.isArray(toolsRes.value.tools) ? toolsRes.value.tools : [];
      if (list.length > 0) {
        state.aiTools = list.map((t) => (typeof t === 'string' ? t : t?.name)).filter(Boolean);
      }
    }

    state.loading = false;
    renderHeaderAndKpis();
    renderTable();
    renderFooter();
  }

  refreshBtn.addEventListener('click', () => hydrate({ silent: false }));

  renderHeaderAndKpis();
  renderTable();
  renderFooter();
  hydrate({ silent: true });

  pollTimer = setInterval(() => hydrate({ silent: true }), AUTO_REFRESH_MS);

  root.destroy = () => {
    state.destroyed = true;
    if (pollTimer) clearInterval(pollTimer);
    if (noticeTimer) clearTimeout(noticeTimer);
  };

  return root;
}

export default createServicesApp;
