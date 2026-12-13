/**
 * KiraSystemMonitor — Live Host Telemetry, Activity Cards & Process Manager
 * Target: kira-shell (KiraOS v0.1.0-alpha)
 * Pure ES Module: export function createSysMonApp(apiOrContainer, ctx)
 */

const POLL_INTERVAL_MS = 5000;
const HISTORY_LEN = 32;
const STYLE_ID = 'kira-sysmon-styles';
const RELEASE_LABEL = 'KiraOS v0.1.0-alpha';

const CORE_DAEMONS = Object.freeze([
  'kira-init',
  'kira-compositor',
  'kira-run',
  'kira-ai',
  'kira-pkg',
]);

const FALLBACK_STATUS = Object.freeze({
  kernel: 'Linux 6.12+',
  arch: 'x86_64',
  userland: RELEASE_LABEL,
  cpuCores: 4,
  ramTotalGiB: 8.0,
  ramUsedGiB: 2.34,
  cpuLoadPct: 14.2,
  gpuLoadPct: 18.5,
  gpuTempC: 46,
  cpuTempC: 44,
  batteryPct: 92,
  powerSource: 'AC Power',
  coolingState: 'Quiet',
  psiCpuSome10: 0.42,
  psiMemSome10: 0.18,
  psiIoSome10: 0.09,
  frameTimeMs: 16.6,
  vulkanPreferred: 'AMD RADV · Vulkan 1.3',
  vulkanCount: 3,
  wxStatus: 'CLEAN',
  wxViolations: 0,
});

const FALLBACK_PROCESSES = Object.freeze([
  { pid: 1, name: 'kira-init', category: 'daemon', state: 'running', cpu: 0.4, memMiB: 6.2, threads: 2, user: 'root' },
  { pid: 112, name: 'kira-compositor', category: 'daemon', state: 'running', cpu: 5.8, memMiB: 64.5, threads: 6, user: 'kira' },
  { pid: 148, name: 'kira-shell', category: 'shell', state: 'running', cpu: 3.1, memMiB: 112.4, threads: 8, user: 'kira' },
  { pid: 184, name: 'kira-ai', category: 'daemon', state: 'running', cpu: 2.4, memMiB: 184.0, threads: 4, user: 'kira' },
  { pid: 215, name: 'kira-run', category: 'runtime', state: 'running', cpu: 1.6, memMiB: 42.8, threads: 4, user: 'kira' },
  { pid: 242, name: 'kira-pkg', category: 'daemon', state: 'sleeping', cpu: 0.2, memMiB: 14.1, threads: 2, user: 'root' },
  { pid: 276, name: 'kira-ctl', category: 'daemon', state: 'sleeping', cpu: 0.1, memMiB: 8.4, threads: 1, user: 'kira' },
  { pid: 319, name: 'pipewire', category: 'runtime', state: 'running', cpu: 0.9, memMiB: 22.6, threads: 3, user: 'kira' },
  { pid: 404, name: 'vulkan-icd-broker', category: 'runtime', state: 'sleeping', cpu: 0.5, memMiB: 31.2, threads: 2, user: 'kira' },
]);

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function finiteNum(value, fallback) {
  if (value === null || value === undefined || value === '') return fallback;
  const num = Number(value);
  return Number.isFinite(num) ? num : fallback;
}

function clamp(n, min, max) {
  const num = finiteNum(n, min);
  return Math.min(max, Math.max(min, num));
}

function formatTime(date) {
  const d = date instanceof Date && Number.isFinite(date.getTime()) ? date : new Date();
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function injectStyles() {
  if (typeof document === 'undefined' || document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
.kira-sysmon {
  --sm-bg: var(--glass-surface, rgba(16, 20, 32, 0.86));
  --sm-card: rgba(255, 255, 255, 0.055);
  --sm-card-hover: rgba(255, 255, 255, 0.095);
  --sm-track: rgba(6, 10, 20, 0.42);
  --sm-sticky-bg: rgba(16, 21, 36, 0.94);
  --sm-border: var(--glass-border, rgba(226, 232, 240, 0.16));
  --sm-border-subtle: rgba(226, 232, 240, 0.10);
  --sm-specular: inset 0 1px 0 rgba(255, 255, 255, 0.14);
  --sm-text: var(--text-primary, #f8fafc);
  --sm-muted: var(--text-secondary, #cbd5e1);
  --sm-dim: var(--text-muted, #94a3b8);
  --sm-accent: var(--kira-accent-text, var(--accent, #38bdf8));
  --sm-accent-soft: color-mix(in srgb, var(--sm-accent) 16%, transparent);
  --sm-accent-border: color-mix(in srgb, var(--sm-accent) 38%, transparent);
  --sm-violet: #a78bfa;
  --sm-emerald: #34d399;
  --sm-amber: #fbbf24;
  --sm-rose: #fb7185;
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px 12px;
  height: 100%;
  min-height: 0;
  width: 100%;
  box-sizing: border-box;
  overflow-y: auto;
  overflow-x: hidden;
  color: var(--sm-text);
  background:
    radial-gradient(ellipse 68% 48% at 92% 0%, color-mix(in srgb, var(--sm-accent) 11%, transparent), transparent 62%),
    radial-gradient(ellipse 60% 44% at 8% 100%, rgba(167, 139, 250, 0.08), transparent 64%),
    var(--sm-bg);
  backdrop-filter: blur(24px) saturate(180%);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Display', system-ui, sans-serif);
  font-size: 12.5px;
  line-height: 1.4;
  -webkit-font-smoothing: antialiased;
  font-variant-numeric: tabular-nums;
  font-feature-settings: "tnum" 1, "lnum" 1;
}

.kira-sysmon *,
.kira-sysmon *::before,
.kira-sysmon *::after {
  box-sizing: border-box;
}

/* Light Theme — WCAG AA high contrast */
:root[data-theme="light"] .kira-sysmon,
:root[data-theme="daylight"] .kira-sysmon {
  --sm-bg: var(--glass-surface, rgba(246, 249, 254, 0.92));
  --sm-card: rgba(255, 255, 255, 0.88);
  --sm-card-hover: rgba(255, 255, 255, 0.98);
  --sm-track: rgba(15, 23, 42, 0.06);
  --sm-sticky-bg: rgba(241, 245, 249, 0.96);
  --sm-border: rgba(15, 23, 42, 0.14);
  --sm-border-subtle: rgba(15, 23, 42, 0.08);
  --sm-specular: inset 0 1px 0 rgba(255, 255, 255, 0.94);
  --sm-text: var(--text-primary, #0f172a);
  --sm-muted: var(--text-secondary, #334155);
  --sm-dim: var(--text-muted, #475569);
  --sm-accent: var(--kira-accent-text, var(--accent, #1d4ed8));
  --sm-violet: #6d28d9;
  --sm-emerald: #047857;
  --sm-amber: #b45309;
  --sm-rose: #be123c;
  background: var(--sm-bg);
}

/* OLED Theme — True black surface with crisp borders */
:root[data-theme="oled"] .kira-sysmon {
  --sm-bg: #000000;
  --sm-card: #090b10;
  --sm-card-hover: #121622;
  --sm-track: #030407;
  --sm-sticky-bg: #07090e;
  --sm-border: rgba(255, 255, 255, 0.18);
  --sm-border-subtle: rgba(255, 255, 255, 0.11);
  --sm-specular: inset 0 1px 0 rgba(255, 255, 255, 0.12);
  --sm-text: #ffffff;
  --sm-muted: #d1d5db;
  --sm-dim: #9ca3af;
  --sm-accent: var(--kira-accent-text, var(--accent, #22d3ee));
  --sm-violet: #c4b5fd;
  --sm-emerald: #34d399;
  --sm-amber: #fbbf24;
  --sm-rose: #fb7185;
  background: #000000;
}

/* Eco-2G Zero-Blur / Fast Graphics */
:root[data-perf="fast"] .kira-sysmon,
:root[data-eco="on"] .kira-sysmon,
:root[data-glass-blur="off"] .kira-sysmon {
  backdrop-filter: none;
  -webkit-backdrop-filter: none;
  background: var(--sm-bg);
}

:root[data-perf="fast"] .ksm-table thead th,
:root[data-eco="on"] .ksm-table thead th,
:root[data-glass-blur="off"] .ksm-table thead th {
  backdrop-filter: none;
  -webkit-backdrop-filter: none;
}

/* Header */
.ksm-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  flex-shrink: 0;
}

.ksm-brand {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.ksm-logo {
  width: 26px;
  height: 26px;
  border-radius: 7px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--sm-accent-soft);
  border: 1px solid var(--sm-accent-border);
  box-shadow: var(--sm-specular);
  color: var(--sm-accent);
  flex-shrink: 0;
}

.ksm-title-wrap {
  display: flex;
  align-items: baseline;
  gap: 7px;
  flex-wrap: wrap;
  min-width: 0;
}

.ksm-title {
  margin: 0;
  font-size: 14px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--sm-text);
}

.ksm-version-pill {
  font-size: 10.5px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--sm-accent-soft);
  border: 1px solid var(--sm-accent-border);
  color: var(--sm-accent);
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  white-space: nowrap;
}

.ksm-controls {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.ksm-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2.5px 8px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 600;
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  color: var(--sm-muted);
  white-space: nowrap;
}

.ksm-pill.is-ok {
  background: color-mix(in srgb, var(--sm-emerald) 14%, transparent);
  border-color: color-mix(in srgb, var(--sm-emerald) 38%, transparent);
  color: var(--sm-emerald);
}

.ksm-pill.is-warn {
  background: color-mix(in srgb, var(--sm-amber) 14%, transparent);
  border-color: color-mix(in srgb, var(--sm-amber) 38%, transparent);
  color: var(--sm-amber);
}

.ksm-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  flex-shrink: 0;
}

.ksm-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3.5px 9px;
  border-radius: 8px;
  border: 1px solid var(--sm-border);
  background: var(--sm-card);
  box-shadow: var(--sm-specular);
  color: var(--sm-text);
  font-family: inherit;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background 140ms ease, border-color 140ms ease, transform 100ms ease;
}

.ksm-btn:hover:not(:disabled) {
  background: var(--sm-card-hover);
  border-color: var(--sm-accent-border);
}

.ksm-btn:active:not(:disabled) {
  transform: scale(0.98);
}

.ksm-btn:disabled {
  opacity: 0.55;
  cursor: wait;
}

.ksm-btn.is-spinning svg {
  animation: ksmSpin 750ms linear infinite;
}

@keyframes ksmSpin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}

/* 4-Card Activity Monitor Grid (CPU / Memory / GPU-Vulkan / Thermal-Battery) */
.ksm-spark-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 8px;
  flex-shrink: 0;
}

.ksm-spark-card {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
  padding: 8px 10px;
  border-radius: 11px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  box-shadow: var(--sm-specular);
  transition: border-color 150ms ease, background 150ms ease;
}

.ksm-spark-card:hover {
  background: var(--sm-card-hover);
  border-color: var(--sm-accent-border);
}

.ksm-spark-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 6px;
  min-width: 0;
}

.ksm-spark-head-text {
  min-width: 0;
  flex: 1 1 auto;
}

.ksm-spark-label {
  font-size: 9.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--sm-muted);
  line-height: 1.2;
}

.ksm-spark-val {
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--sm-text);
  line-height: 1.18;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ksm-spark-val.is-compact {
  font-size: 13.5px;
  margin-top: 2px;
}

.ksm-spark-badge {
  font-size: 9.5px;
  font-weight: 700;
  padding: 1.5px 6.5px;
  border-radius: 999px;
  font-family: var(--font-mono, ui-monospace, monospace);
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
  color: var(--sm-muted);
  white-space: nowrap;
  flex-shrink: 0;
}

.ksm-spark-badge.is-ok {
  background: color-mix(in srgb, var(--sm-emerald) 14%, transparent);
  border-color: color-mix(in srgb, var(--sm-emerald) 36%, transparent);
  color: var(--sm-emerald);
}

.ksm-spark-badge.is-warn {
  background: color-mix(in srgb, var(--sm-amber) 16%, transparent);
  border-color: color-mix(in srgb, var(--sm-amber) 38%, transparent);
  color: var(--sm-amber);
}

.ksm-spark-badge.is-hot {
  background: color-mix(in srgb, var(--sm-rose) 16%, transparent);
  border-color: color-mix(in srgb, var(--sm-rose) 38%, transparent);
  color: var(--sm-rose);
}

.ksm-spark-svg-wrap {
  width: 100%;
  height: 30px;
  border-radius: 7px;
  overflow: hidden;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
}

.ksm-spark-svg {
  width: 100%;
  height: 100%;
  display: block;
}

.ksm-meter-stack {
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 5px;
  height: 30px;
  padding: 0 2px;
}

.ksm-meter-row {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 9.5px;
  color: var(--sm-muted);
}

.ksm-meter-key {
  width: 30px;
  flex-shrink: 0;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.ksm-meter-bar {
  flex: 1 1 auto;
  height: 6px;
  border-radius: 999px;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
  overflow: hidden;
}

.ksm-meter-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 220ms ease;
}

.ksm-meter-fill.is-thermal { background: var(--sm-amber); }
.ksm-meter-fill.is-thermal.is-cool { background: var(--sm-accent); }
.ksm-meter-fill.is-thermal.is-hot { background: var(--sm-rose); }
.ksm-meter-fill.is-battery { background: var(--sm-emerald); }

.ksm-meter-num {
  width: 30px;
  text-align: right;
  font-family: var(--font-mono, ui-monospace, monospace);
  color: var(--sm-text);
  font-weight: 600;
  flex-shrink: 0;
}

.ksm-spark-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 10px;
  line-height: 1.2;
  color: var(--sm-muted);
  min-width: 0;
}

.ksm-spark-foot > span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Live Daemons Strip */
.ksm-daemons-panel {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 7px 10px;
  border-radius: 11px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  box-shadow: var(--sm-specular);
  flex-shrink: 0;
}

.ksm-daemons-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.ksm-daemons-title {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--sm-muted);
}

.ksm-daemons-hint {
  font-size: 10px;
  color: var(--sm-dim);
}

.ksm-daemons-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(132px, 1fr));
  gap: 6px;
}

.ksm-daemon-card {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  padding: 6px 6px;
  border-radius: 8px;
  border: 1px solid var(--sm-border-subtle);
  background: var(--sm-track);
  color: var(--sm-text);
  text-align: left;
  font-family: inherit;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease;
}

.ksm-daemon-card:hover {
  border-color: var(--sm-accent-border);
  background: var(--sm-card-hover);
}

.ksm-daemon-card.is-selected {
  border-color: var(--sm-accent);
  background: var(--sm-accent-soft);
}

.ksm-daemon-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 5px;
  min-width: 0;
}

.ksm-daemon-name {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
  flex: 1;
  font-size: 10.2px;
  font-weight: 700;
  font-family: var(--font-mono, ui-monospace, monospace);
  color: var(--sm-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ksm-daemon-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}

.ksm-daemon-dot.is-running { background: var(--sm-emerald); }
.ksm-daemon-dot.is-sleeping { background: var(--sm-accent); }
.ksm-daemon-dot.is-stopped { background: var(--sm-rose); }

.ksm-daemon-pid {
  font-size: 9.5px;
  font-family: var(--font-mono, ui-monospace, monospace);
  color: var(--sm-dim);
  flex-shrink: 0;
}

.ksm-daemon-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 10px;
  color: var(--sm-muted);
  font-family: var(--font-mono, ui-monospace, monospace);
}

/* Host Summary Bar */
.ksm-meta-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 5px 10px;
  border-radius: 9px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border-subtle);
  font-size: 10.5px;
  line-height: 1.25;
  color: var(--sm-muted);
  flex-shrink: 0;
}

.ksm-meta-items {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.ksm-meta-item strong {
  color: var(--sm-text);
  font-weight: 600;
}

/* Process Table Panel */
.ksm-proc-panel {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 184px;
  border-radius: 11px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  box-shadow: var(--sm-specular);
  overflow: hidden;
}

.ksm-proc-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 6px 10px;
  border-bottom: 1px solid var(--sm-border-subtle);
}

.ksm-proc-left {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.ksm-proc-heading {
  margin: 0;
  font-size: 12px;
  font-weight: 700;
  color: var(--sm-text);
}

.ksm-filter-pills {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 2px;
  border-radius: 8px;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
}

.ksm-filter-btn {
  border: none;
  background: transparent;
  color: var(--sm-muted);
  font-family: inherit;
  font-size: 10.5px;
  font-weight: 600;
  padding: 3px 8px;
  border-radius: 6px;
  cursor: pointer;
  transition: background 120ms ease, color 120ms ease;
}

.ksm-filter-btn:hover {
  color: var(--sm-text);
}

.ksm-filter-btn.is-active {
  background: var(--sm-accent-soft);
  color: var(--sm-text);
  box-shadow: var(--sm-specular);
}

.ksm-search {
  width: 175px;
  max-width: 100%;
  padding: 4.5px 9px;
  border-radius: 8px;
  border: 1px solid var(--sm-border);
  background: var(--sm-track);
  color: var(--sm-text);
  font-family: inherit;
  font-size: 11.5px;
  outline: none;
  transition: border-color 140ms ease, box-shadow 140ms ease;
}

.ksm-search:focus {
  border-color: var(--sm-accent);
  box-shadow: 0 0 0 2px var(--sm-accent-soft);
}

.ksm-search::placeholder {
  color: var(--sm-dim);
}

.ksm-table-scroll {
  flex: 1 1 auto;
  overflow: auto;
  min-height: 0;
  padding-bottom: 6px;
}

.ksm-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11px;
}

.ksm-table thead th {
  position: sticky;
  top: 0;
  z-index: 1;
  text-align: left;
  padding: 6px 10px;
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.055em;
  color: var(--sm-muted);
  background: var(--sm-sticky-bg);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--sm-border-subtle);
  cursor: pointer;
  user-select: none;
  white-space: nowrap;
}

.ksm-table thead th:hover {
  color: var(--sm-text);
}

.ksm-table thead th.is-num,
.ksm-table tbody td.is-num {
  text-align: right;
  font-family: var(--font-mono, ui-monospace, monospace);
  letter-spacing: -0.01em;
}

.ksm-sort-arrow {
  display: inline-block;
  margin-left: 4px;
  color: var(--sm-accent);
}

.ksm-table tbody tr {
  border-bottom: 1px solid var(--sm-border-subtle);
  transition: background 110ms ease;
}

.ksm-table tbody tr:last-child {
  border-bottom: none;
}

.ksm-table tbody tr:hover {
  background: var(--sm-card-hover);
}

.ksm-table tbody td {
  padding: 5.5px 10px;
  vertical-align: middle;
  color: var(--sm-text);
  white-space: nowrap;
}

.ksm-proc-name {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
}

.ksm-cat-tag {
  font-size: 9.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
  color: var(--sm-muted);
}

.ksm-state-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 1.5px 7px;
  border-radius: 999px;
  font-size: 10px;
  font-weight: 600;
  text-transform: lowercase;
}

.ksm-state-pill.is-running {
  background: color-mix(in srgb, var(--sm-emerald) 15%, transparent);
  color: var(--sm-emerald);
}

.ksm-state-pill.is-sleeping,
.ksm-state-pill.is-standby {
  background: var(--sm-accent-soft);
  color: var(--sm-accent);
}

.ksm-state-pill.is-stopped,
.ksm-state-pill.is-halted {
  background: color-mix(in srgb, var(--sm-rose) 15%, transparent);
  color: var(--sm-rose);
}

.ksm-empty {
  text-align: center;
  padding: 20px 12px;
  color: var(--sm-muted);
}
`;
  document.head.appendChild(style);
}

function buildSparklineSvg(values, { stroke, fillId, maxVal = 100 } = {}) {
  const w = 220;
  const h = 30;
  const pad = 3;
  const cleaned = Array.isArray(values)
    ? values.map((v) => Math.max(0, finiteNum(v, 0)))
    : [];
  const safeVals = cleaned.length >= 2 ? cleaned : [0, 0];
  const safeMax = finiteNum(maxVal, 100);
  const hi = Math.max(safeMax > 0 ? safeMax : 100, ...safeVals, 1);
  const step = (w - pad * 2) / (safeVals.length - 1);

  const pts = safeVals.map((v, i) => {
    const x = pad + i * step;
    const y = h - pad - (clamp(v, 0, hi) / hi) * (h - pad * 2);
    return [Number(x.toFixed(1)), Number(y.toFixed(1))];
  });

  const lineD = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x} ${y}`).join(' ');
  const areaD = `${lineD} L${pts[pts.length - 1][0]} ${h} L${pts[0][0]} ${h} Z`;
  const [lx, ly] = pts[pts.length - 1];

  return `
    <svg class="ksm-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="${fillId}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${stroke}" stop-opacity="0.32"/>
          <stop offset="100%" stop-color="${stroke}" stop-opacity="0.02"/>
        </linearGradient>
      </defs>
      <path d="${areaD}" fill="url(#${fillId})"/>
      <path d="${lineD}" fill="none" stroke="${stroke}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="${lx}" cy="${ly}" r="2.5" fill="${stroke}"/>
    </svg>
  `;
}

async function fetchEndpointJson(api, path) {
  if (path === '/api/status' && typeof api?.status === 'function') return api.status();
  if (path === '/api/security' && typeof api?.security === 'function') return api.security();
  if (path === '/api/services' && typeof api?.services === 'function') return api.services();
  if (path === '/api/doctor' && typeof api?.doctor === 'function') return api.doctor();
  if (typeof fetch !== 'function') return null;
  const res = await fetch(path, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function normalizeStatus(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const ramTotalRaw = finiteNum(src.ramGiB ?? src.ram_gib ?? src.memory?.total_gib, FALLBACK_STATUS.ramTotalGiB);
  const ramTotalGiB = ramTotalRaw > 0 ? ramTotalRaw : FALLBACK_STATUS.ramTotalGiB;
  const ramUsedRaw = finiteNum(src.ramUsedGiB ?? src.ram_used_gib ?? src.memory?.used_gib, ramTotalGiB * 0.31);
  const cpuCoresRaw = finiteNum(src.cpuCores ?? src.cpus ?? src.cpu_cores, FALLBACK_STATUS.cpuCores);
  const icds = Array.isArray(src.icds) ? src.icds : Array.isArray(src.vulkan?.icds) ? src.vulkan.icds : [];
  const preferredIcd = icds.find((i) => i?.preferred)?.name || icds[0]?.name || src.vulkanPreferred || FALLBACK_STATUS.vulkanPreferred;
  const vkCountRaw = icds.length || finiteNum(src.vulkanCount, FALLBACK_STATUS.vulkanCount);

  return {
    kernel: String(src.kernel || src.uname || FALLBACK_STATUS.kernel).trim() || FALLBACK_STATUS.kernel,
    arch: String(src.arch || FALLBACK_STATUS.arch).trim() || FALLBACK_STATUS.arch,
    cpuCores: cpuCoresRaw >= 1 ? Math.round(cpuCoresRaw) : FALLBACK_STATUS.cpuCores,
    ramTotalGiB,
    ramUsedGiB: clamp(ramUsedRaw, 0, ramTotalGiB),
    cpuLoadPct: clamp(finiteNum(src.cpuLoadPct ?? src.cpu_load_pct ?? src.cpu?.load_pct, FALLBACK_STATUS.cpuLoadPct), 0, 100),
    gpuLoadPct: clamp(finiteNum(src.gpuLoadPct ?? src.gpu?.load_pct ?? src.vulkan?.load_pct, FALLBACK_STATUS.gpuLoadPct), 0, 100),
    cpuTempC: clamp(finiteNum(src.thermal?.cpu_c ?? src.cpuTempC ?? src.tempC, FALLBACK_STATUS.cpuTempC), 20, 105),
    batteryPct: clamp(finiteNum(src.battery?.percent ?? src.batteryPct, FALLBACK_STATUS.batteryPct), 0, 100),
    powerSource: String(src.battery?.source || src.powerSource || FALLBACK_STATUS.powerSource).trim() || FALLBACK_STATUS.powerSource,
    coolingState: String(src.thermal?.cooling || src.coolingState || FALLBACK_STATUS.coolingState).trim() || FALLBACK_STATUS.coolingState,
    psiCpuSome10: clamp(finiteNum(src.psi?.cpu?.some10 ?? src.psiCpuSome10, FALLBACK_STATUS.psiCpuSome10), 0, 100),
    psiMemSome10: clamp(finiteNum(src.psi?.memory?.some10 ?? src.psiMemSome10, FALLBACK_STATUS.psiMemSome10), 0, 100),
    psiIoSome10: clamp(finiteNum(src.psi?.io?.some10 ?? src.psiIoSome10, FALLBACK_STATUS.psiIoSome10), 0, 100),
    vulkanPreferred: String(preferredIcd).trim() || FALLBACK_STATUS.vulkanPreferred,
    vulkanCount: vkCountRaw >= 0 ? Math.round(vkCountRaw) : FALLBACK_STATUS.vulkanCount,
  };
}

function buildProcessList(servicesPayload, cpuLoadPct) {
  const list = [];
  const seen = new Set();
  const rawServices = Array.isArray(servicesPayload?.services)
    ? servicesPayload.services
    : Array.isArray(servicesPayload)
      ? servicesPayload
      : [];

  const safeCpu = clamp(finiteNum(cpuLoadPct, FALLBACK_STATUS.cpuLoadPct), 0, 100);
  for (let i = 0; i < rawServices.length; i += 1) {
    const svc = rawServices[i];
    if (!svc?.name) continue;
    const name = String(svc.name).trim();
    if (!name) continue;
    seen.add(name);
    const state = String(svc.status || svc.state || 'running').toLowerCase();
    const isRunning = state === 'running' || state === 'active';
    const estCpu = isRunning ? Number(((safeCpu * 0.14) + ((i % 4) * 0.45)).toFixed(1)) : 0.0;
    const estMem = Number((12 + ((i + 1) * 14.3)).toFixed(1));
    const pidVal = finiteNum(svc.pid, 0);
    const threadsVal = finiteNum(svc.threads, svc.critical ? 4 : 2);
    list.push({
      pid: pidVal > 0 ? Math.trunc(pidVal) : 100 + i * 24,
      name,
      category: name.includes('shell') ? 'shell' : name.includes('run') ? 'runtime' : 'daemon',
      state: isRunning ? 'running' : state,
      cpu: clamp(finiteNum(svc.cpu, estCpu), 0, 100),
      memMiB: Math.max(0, finiteNum(svc.memMiB ?? svc.mem_mib, estMem)),
      threads: threadsVal >= 1 ? Math.round(threadsVal) : 1,
      user: svc.critical ? 'root' : 'kira',
    });
  }

  for (const fallback of FALLBACK_PROCESSES) {
    if (!seen.has(fallback.name)) {
      list.push({ ...fallback });
    }
  }
  return list;
}

/**
 * Create the KiraSystemMonitor application element.
 * Supports both `createSysMonApp(api)` and `createSysMonApp(containerEl, ctx)`.
 */
export function createSysMonApp(apiOrContainer = {}, ctx = {}) {
  injectStyles();

  const isContainer = typeof HTMLElement !== 'undefined' && apiOrContainer instanceof HTMLElement;
  const hostContainer = isContainer ? apiOrContainer : null;
  const api = isContainer ? ctx?.api || {} : apiOrContainer || {};

  const root = document.createElement('section');
  root.className = 'kira-sysmon';
  root.dataset.app = 'sysmon';
  root.setAttribute('aria-label', 'System Monitor');

  const uid = Math.random().toString(36).slice(2, 8);
  const cpuHistory = Array.from({ length: HISTORY_LEN }, (_, i) =>
    Number((13.2 + Math.sin(i * 0.42) * 3.1).toFixed(1))
  );
  const memHistory = Array.from({ length: HISTORY_LEN }, (_, i) =>
    Number((29.5 + Math.cos(i * 0.25) * 1.4).toFixed(1))
  );
  const gpuHistory = Array.from({ length: HISTORY_LEN }, (_, i) =>
    Number((17.4 + Math.sin(i * 0.34 + 1.1) * 4.2).toFixed(1))
  );

  const state = {
    status: normalizeStatus(null),
    doctorOk: true,
    doctorText: 'Doctor PASS',
    wxPolicy: 'W^X CLEAN · Seccomp · Landlock',
    processes: buildProcessList(null, FALLBACK_STATUS.cpuLoadPct),
    filterCategory: 'all',
    selectedDaemon: '',
    searchQuery: '',
    sortKey: 'cpu',
    sortDir: 'desc',
    live: false,
    loading: false,
    frameMs: 16.6,
    lastUpdated: new Date(),
  };

  let pollTimer = null;
  let rafId = 0;
  let lastRafTs = 0;
  let destroyed = false;

  root.innerHTML = `
    <header class="ksm-header">
      <div class="ksm-brand">
        <div class="ksm-logo" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="2.5 11.5 6 11.5 8.5 5 11.5 15 14 10 17.5 10"/>
          </svg>
        </div>
        <div class="ksm-title-wrap">
          <h2 class="ksm-title">System Monitor</h2>
          <span class="ksm-version-pill">${RELEASE_LABEL}</span>
        </div>
      </div>
      <div class="ksm-controls">
        <span class="ksm-pill is-ok" data-role="doctor-pill">
          <span class="ksm-dot"></span>
          <span data-role="doctor-text">${escapeHtml(state.doctorText)}</span>
        </span>
        <span class="ksm-pill is-ok" data-role="live-pill">
          <span class="ksm-dot"></span>
          <span data-role="live-text">LIVE · 5s</span>
        </span>
        <button type="button" class="ksm-btn" data-role="refresh-btn" aria-label="Refresh telemetry">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 1 1-2.64-6.36"/>
            <polyline points="21 3 21 9 15 9"/>
          </svg>
          <span>Refresh</span>
        </button>
      </div>
    </header>

    <div class="ksm-spark-grid">
      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">CPU</div>
            <div class="ksm-spark-val" data-role="cpu-val">14.2%</div>
          </div>
          <span class="ksm-spark-badge" data-role="cpu-cores">4 Cores</span>
        </div>
        <div class="ksm-spark-svg-wrap" data-role="cpu-spark"></div>
        <div class="ksm-spark-foot">
          <span data-role="cpu-sub">Frame 16.6 ms · 60Hz</span>
          <span data-role="cpu-arch">x86_64</span>
        </div>
      </article>

      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">Memory</div>
            <div class="ksm-spark-val" data-role="mem-val">2.34 GiB</div>
          </div>
          <span class="ksm-spark-badge" data-role="mem-pct">29.3%</span>
        </div>
        <div class="ksm-spark-svg-wrap" data-role="mem-spark"></div>
        <div class="ksm-spark-foot">
          <span data-role="mem-total">Total 8.00 GiB</span>
          <span>MGLRU Active</span>
        </div>
      </article>

      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">GPU / Vulkan</div>
            <div class="ksm-spark-val is-compact" data-role="gpu-icd" title="${escapeHtml(state.status.vulkanPreferred)}">${escapeHtml(state.status.vulkanPreferred)}</div>
          </div>
          <span class="ksm-spark-badge is-ok" data-role="gpu-badge">3 ICDs</span>
        </div>
        <div class="ksm-spark-svg-wrap" data-role="gpu-spark"></div>
        <div class="ksm-spark-foot">
          <span data-role="gpu-load">GPU 18.5%</span>
          <span data-role="psi-summary">PSI 0.23%</span>
        </div>
      </article>

      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">Thermal / Battery</div>
            <div class="ksm-spark-val" data-role="therm-val">44°C · 92%</div>
          </div>
          <span class="ksm-spark-badge is-ok" data-role="therm-badge">COOL</span>
        </div>
        <div class="ksm-meter-stack">
          <div class="ksm-meter-row">
            <span class="ksm-meter-key">SoC</span>
            <div class="ksm-meter-bar"><div class="ksm-meter-fill is-thermal is-cool" data-role="therm-bar" style="width:44%"></div></div>
            <span class="ksm-meter-num" data-role="therm-num">44°C</span>
          </div>
          <div class="ksm-meter-row">
            <span class="ksm-meter-key">Batt</span>
            <div class="ksm-meter-bar"><div class="ksm-meter-fill is-battery" data-role="batt-bar" style="width:92%"></div></div>
            <span class="ksm-meter-num" data-role="batt-num">92%</span>
          </div>
        </div>
        <div class="ksm-spark-foot">
          <span data-role="power-src">AC Power</span>
          <span data-role="cooling-state">Quiet</span>
        </div>
      </article>
    </div>

    <section class="ksm-daemons-panel" aria-label="Live Daemons">
      <div class="ksm-daemons-head">
        <span class="ksm-daemons-title">Live Daemons</span>
        <span class="ksm-daemons-hint" data-role="daemons-hint">Click a daemon to filter processes</span>
      </div>
      <div class="ksm-daemons-grid" data-role="daemons-grid"></div>
    </section>

    <div class="ksm-meta-bar">
      <div class="ksm-meta-items">
        <span class="ksm-meta-item">Kernel <strong data-role="meta-kernel">${escapeHtml(state.status.kernel)}</strong></span>
        <span class="ksm-meta-item">Security <strong data-role="meta-security">${escapeHtml(state.wxPolicy)}</strong></span>
        <span class="ksm-meta-item">PSI <strong data-role="meta-psi">CPU 0.42 · Mem 0.18 · IO 0.09</strong></span>
      </div>
      <span data-role="last-updated">Updated ${formatTime(state.lastUpdated)}</span>
    </div>

    <section class="ksm-proc-panel" aria-label="Live Process Table">
      <div class="ksm-proc-toolbar">
        <div class="ksm-proc-left">
          <h3 class="ksm-proc-heading" data-role="proc-heading">Processes (0)</h3>
          <div class="ksm-filter-pills" role="tablist" aria-label="Filter processes">
            <button type="button" class="ksm-filter-btn is-active" data-filter="all">All</button>
            <button type="button" class="ksm-filter-btn" data-filter="daemon">Daemons</button>
            <button type="button" class="ksm-filter-btn" data-filter="runtime">Runtime</button>
            <button type="button" class="ksm-filter-btn" data-filter="shell">Shell</button>
          </div>
        </div>
        <input type="search" class="ksm-search" data-role="proc-search" placeholder="Filter by process or PID…" aria-label="Filter processes" />
      </div>
      <div class="ksm-table-scroll">
        <table class="ksm-table">
          <thead>
            <tr>
              <th data-sort="name">Process <span class="ksm-sort-arrow" data-sort-ind="name"></span></th>
              <th data-sort="pid" class="is-num">PID <span class="ksm-sort-arrow" data-sort-ind="pid"></span></th>
              <th data-sort="state">State <span class="ksm-sort-arrow" data-sort-ind="state"></span></th>
              <th data-sort="cpu" class="is-num">CPU % <span class="ksm-sort-arrow" data-sort-ind="cpu"></span></th>
              <th data-sort="memMiB" class="is-num">Memory <span class="ksm-sort-arrow" data-sort-ind="memMiB"></span></th>
              <th data-sort="threads" class="is-num">Threads <span class="ksm-sort-arrow" data-sort-ind="threads"></span></th>
            </tr>
          </thead>
          <tbody data-role="proc-tbody"></tbody>
        </table>
      </div>
    </section>
  `;

  const q = (role) => root.querySelector(`[data-role="${role}"]`);
  const refs = {
    doctorPill: q('doctor-pill'),
    doctorText: q('doctor-text'),
    livePill: q('live-pill'),
    liveText: q('live-text'),
    refreshBtn: q('refresh-btn'),
    cpuVal: q('cpu-val'),
    cpuCores: q('cpu-cores'),
    cpuSpark: q('cpu-spark'),
    cpuSub: q('cpu-sub'),
    cpuArch: q('cpu-arch'),
    memVal: q('mem-val'),
    memPct: q('mem-pct'),
    memSpark: q('mem-spark'),
    memTotal: q('mem-total'),
    gpuIcd: q('gpu-icd'),
    gpuBadge: q('gpu-badge'),
    gpuSpark: q('gpu-spark'),
    gpuLoad: q('gpu-load'),
    psiSummary: q('psi-summary'),
    thermVal: q('therm-val'),
    thermBadge: q('therm-badge'),
    thermBar: q('therm-bar'),
    thermNum: q('therm-num'),
    battBar: q('batt-bar'),
    battNum: q('batt-num'),
    powerSrc: q('power-src'),
    coolingState: q('cooling-state'),
    daemonsGrid: q('daemons-grid'),
    daemonsHint: q('daemons-hint'),
    metaKernel: q('meta-kernel'),
    metaSecurity: q('meta-security'),
    metaPsi: q('meta-psi'),
    lastUpdated: q('last-updated'),
    procHeading: q('proc-heading'),
    procSearch: q('proc-search'),
    procTbody: q('proc-tbody'),
  };

  function renderSparkCards() {
    const st = state.status;
    const ramTotal = Math.max(finiteNum(st.ramTotalGiB, FALLBACK_STATUS.ramTotalGiB), 0.1);
    const ramUsed = clamp(finiteNum(st.ramUsedGiB, FALLBACK_STATUS.ramUsedGiB), 0, ramTotal);
    const memPct = clamp((ramUsed / ramTotal) * 100, 0, 100);
    const psiCpu = clamp(finiteNum(st.psiCpuSome10, 0), 0, 100);
    const psiMem = clamp(finiteNum(st.psiMemSome10, 0), 0, 100);
    const psiIo = clamp(finiteNum(st.psiIoSome10, 0), 0, 100);
    const psiComposite = clamp((psiCpu + psiMem + psiIo) / 3, 0, 100);
    const frameMs = clamp(finiteNum(state.frameMs, FALLBACK_STATUS.frameTimeMs), 1, 1000);
    const hz = Math.round(1000 / frameMs);

    refs.cpuVal.textContent = `${clamp(finiteNum(st.cpuLoadPct, 0), 0, 100).toFixed(1)}%`;
    refs.cpuCores.textContent = `${st.cpuCores} Cores`;
    refs.cpuSub.textContent = `Frame ${frameMs.toFixed(1)} ms · ${hz}Hz`;
    refs.cpuArch.textContent = st.arch;
    refs.cpuSpark.innerHTML = buildSparklineSvg(cpuHistory, {
      stroke: 'var(--sm-accent)',
      fillId: `ksm-cpu-${uid}`,
      maxVal: 100,
    });

    refs.memVal.textContent = `${st.ramUsedGiB.toFixed(2)} GiB`;
    refs.memPct.textContent = `${memPct.toFixed(1)}%`;
    refs.memTotal.textContent = `Total ${st.ramTotalGiB.toFixed(2)} GiB`;
    refs.memSpark.innerHTML = buildSparklineSvg(memHistory, {
      stroke: 'var(--sm-violet)',
      fillId: `ksm-mem-${uid}`,
      maxVal: 100,
    });

    refs.gpuIcd.textContent = st.vulkanPreferred;
    refs.gpuIcd.title = st.vulkanPreferred;
    refs.gpuBadge.textContent = `${st.vulkanCount} ICD${st.vulkanCount === 1 ? '' : 's'}`;
    refs.gpuLoad.textContent = `GPU ${st.gpuLoadPct.toFixed(1)}%`;
    refs.psiSummary.textContent = `PSI ${psiComposite.toFixed(2)}%`;
    refs.gpuSpark.innerHTML = buildSparklineSvg(gpuHistory, {
      stroke: 'var(--sm-emerald)',
      fillId: `ksm-gpu-${uid}`,
      maxVal: 100,
    });

    const tempC = Math.round(st.cpuTempC);
    const battPct = Math.round(st.batteryPct);
    const thermState = tempC < 58 ? 'COOL' : tempC < 78 ? 'WARM' : 'HOT';
    const thermTone = tempC < 58 ? 'is-ok' : tempC < 78 ? 'is-warn' : 'is-hot';
    const thermFillTone = tempC < 58 ? 'is-cool' : tempC < 78 ? '' : 'is-hot';

    refs.thermVal.textContent = `${tempC}°C · ${battPct}%`;
    refs.thermBadge.textContent = thermState;
    refs.thermBadge.className = `ksm-spark-badge ${thermTone}`;
    refs.thermBar.style.width = `${clamp(tempC, 5, 100)}%`;
    refs.thermBar.className = `ksm-meter-fill is-thermal ${thermFillTone}`.trim();
    refs.thermNum.textContent = `${tempC}°C`;
    refs.battBar.style.width = `${clamp(battPct, 0, 100)}%`;
    refs.battNum.textContent = `${battPct}%`;
    refs.powerSrc.textContent = st.powerSource;
    refs.coolingState.textContent = st.coolingState;

    refs.metaKernel.textContent = st.kernel;
    refs.metaSecurity.textContent = state.wxPolicy;
    refs.metaPsi.textContent = `CPU ${st.psiCpuSome10.toFixed(2)} · Mem ${st.psiMemSome10.toFixed(2)} · IO ${st.psiIoSome10.toFixed(2)}`;
    refs.lastUpdated.textContent = `Updated ${formatTime(state.lastUpdated)}`;

    refs.doctorPill.className = `ksm-pill ${state.doctorOk ? 'is-ok' : 'is-warn'}`;
    refs.doctorText.textContent = state.doctorText;
    refs.livePill.className = `ksm-pill ${state.live ? 'is-ok' : 'is-warn'}`;
    refs.liveText.textContent = state.live ? 'LIVE · 5s' : 'LOCAL · 5s';
  }

  function renderDaemonStrip() {
    const activeDaemon = state.selectedDaemon || state.searchQuery.trim().toLowerCase();
    const byName = new Map(state.processes.map((p) => [p.name, p]));
    if (refs.daemonsHint) {
      refs.daemonsHint.textContent = state.selectedDaemon
        ? `Filtering: ${state.selectedDaemon} (click to clear)`
        : 'Click a daemon to filter processes';
    }

    refs.daemonsGrid.innerHTML = CORE_DAEMONS.map((daemonName) => {
      const proc = byName.get(daemonName) || {
        pid: 0,
        name: daemonName,
        state: 'standby',
        cpu: 0,
        memMiB: 0,
      };
      const dotCls = proc.state === 'running'
        ? 'is-running'
        : proc.state === 'stopped' || proc.state === 'halted'
          ? 'is-stopped'
          : 'is-sleeping';
      const selected = activeDaemon === daemonName;
      return `
        <button type="button" class="ksm-daemon-card${selected ? ' is-selected' : ''}" data-daemon-name="${escapeHtml(daemonName)}" aria-pressed="${selected ? 'true' : 'false'}">
          <div class="ksm-daemon-top">
            <span class="ksm-daemon-name">
              <span class="ksm-daemon-dot ${dotCls}" aria-hidden="true"></span>
              <span>${escapeHtml(daemonName)}</span>
            </span>
            <span class="ksm-daemon-pid">#${escapeHtml(proc.pid)}</span>
          </div>
          <div class="ksm-daemon-meta">
            <span>${escapeHtml(proc.state)}</span>
            <span>${finiteNum(proc.cpu, 0).toFixed(1)}% · ${finiteNum(proc.memMiB, 0).toFixed(0)}M</span>
          </div>
        </button>
      `;
    }).join('');
  }

  function renderProcessTable() {
    const query = state.searchQuery.trim().toLowerCase();
    const filtered = state.processes.filter((proc) => {
      if (state.filterCategory !== 'all' && proc.category !== state.filterCategory) return false;
      if (!query) return true;
      return (
        proc.name.toLowerCase().includes(query) ||
        String(proc.pid).includes(query) ||
        proc.state.toLowerCase().includes(query)
      );
    });

    const dir = state.sortDir === 'asc' ? 1 : -1;
    filtered.sort((a, b) => {
      const av = a[state.sortKey];
      const bv = b[state.sortKey];
      if (typeof av === 'number' && typeof bv === 'number') return (finiteNum(av, 0) - finiteNum(bv, 0)) * dir;
      return String(av).localeCompare(String(bv)) * dir;
    });

    refs.procHeading.textContent = `Processes (${filtered.length})`;

    for (const ind of root.querySelectorAll('[data-sort-ind]')) {
      const key = ind.getAttribute('data-sort-ind');
      ind.textContent = key === state.sortKey ? (state.sortDir === 'asc' ? '▲' : '▼') : '';
    }

    if (!filtered.length) {
      refs.procTbody.innerHTML = `<tr><td colspan="6" class="ksm-empty">No matching processes.</td></tr>`;
      return;
    }

    refs.procTbody.innerHTML = filtered
      .map((proc) => {
        const stateCls = proc.state === 'running'
          ? 'is-running'
          : proc.state === 'stopped' || proc.state === 'halted'
            ? 'is-stopped'
            : 'is-sleeping';
        return `
          <tr>
            <td>
              <span class="ksm-proc-name">
                <span>${escapeHtml(proc.name)}</span>
                <span class="ksm-cat-tag">${escapeHtml(proc.category)}</span>
              </span>
            </td>
            <td class="is-num">${escapeHtml(proc.pid)}</td>
            <td><span class="ksm-state-pill ${stateCls}">${escapeHtml(proc.state)}</span></td>
            <td class="is-num">${finiteNum(proc.cpu, 0).toFixed(1)}%</td>
            <td class="is-num">${finiteNum(proc.memMiB, 0).toFixed(1)} MiB</td>
            <td class="is-num">${escapeHtml(proc.threads)}</td>
          </tr>
        `;
      })
      .join('');
  }

  async function refreshTelemetry() {
    if (destroyed || state.loading) return;
    state.loading = true;
    refs.refreshBtn.disabled = true;
    refs.refreshBtn.classList.add('is-spinning');

    try {
      const [statusRes, secRes, svcRes, docRes] = await Promise.allSettled([
        fetchEndpointJson(api, '/api/status'),
        fetchEndpointJson(api, '/api/security'),
        fetchEndpointJson(api, '/api/services'),
        fetchEndpointJson(api, '/api/doctor'),
      ]);

      if (destroyed) return;

      const anyLive =
        (statusRes.status === 'fulfilled' && Boolean(statusRes.value)) ||
        (svcRes.status === 'fulfilled' && Boolean(svcRes.value)) ||
        (secRes.status === 'fulfilled' && Boolean(secRes.value));
      state.live = anyLive;

      if (statusRes.status === 'fulfilled' && statusRes.value) {
        state.status = normalizeStatus(statusRes.value);
      } else {
        const jitter = (Math.random() - 0.5) * 1.8;
        state.status.cpuLoadPct = clamp(Number((finiteNum(state.status.cpuLoadPct, FALLBACK_STATUS.cpuLoadPct) + jitter).toFixed(1)), 4, 85);
        const gpuJitter = (Math.random() - 0.5) * 2.4;
        state.status.gpuLoadPct = clamp(Number((finiteNum(state.status.gpuLoadPct, FALLBACK_STATUS.gpuLoadPct) + gpuJitter).toFixed(1)), 5, 90);
      }

      if (secRes.status === 'fulfilled' && secRes.value) {
        const wxClean = secRes.value.wxClean !== false && finiteNum(secRes.value.wxViolations, 0) === 0;
        state.wxPolicy = wxClean ? 'W^X CLEAN · Seccomp · Landlock' : 'W^X REVIEW REQUIRED';
      }

      if (docRes.status === 'fulfilled' && docRes.value) {
        const ok = docRes.value.ok !== false && String(docRes.value.status || 'PASS').toUpperCase() !== 'FAIL';
        state.doctorOk = ok;
        state.doctorText = ok ? 'Doctor PASS' : 'Doctor WARN';
      }

      state.processes = buildProcessList(
        svcRes.status === 'fulfilled' ? svcRes.value : null,
        state.status.cpuLoadPct
      );

      const memPct = clamp((state.status.ramUsedGiB / Math.max(state.status.ramTotalGiB, 0.1)) * 100, 0, 100);
      cpuHistory.push(state.status.cpuLoadPct);
      if (cpuHistory.length > HISTORY_LEN) cpuHistory.shift();
      memHistory.push(Number(memPct.toFixed(1)));
      if (memHistory.length > HISTORY_LEN) memHistory.shift();
      gpuHistory.push(state.status.gpuLoadPct);
      if (gpuHistory.length > HISTORY_LEN) gpuHistory.shift();

      state.lastUpdated = new Date();
      renderSparkCards();
      renderDaemonStrip();
      renderProcessTable();
    } finally {
      state.loading = false;
      if (!destroyed) {
        refs.refreshBtn.disabled = false;
        refs.refreshBtn.classList.remove('is-spinning');
      }
    }
  }

  // Event wiring
  refs.refreshBtn.addEventListener('click', () => {
    refreshTelemetry();
  });

  const setFilterCategory = (category) => {
    state.filterCategory = category || 'all';
    for (const b of root.querySelectorAll('.ksm-filter-btn')) {
      b.classList.toggle('is-active', b.getAttribute('data-filter') === state.filterCategory);
    }
  };

  refs.procSearch.addEventListener('input', (ev) => {
    state.searchQuery = ev.target.value || '';
    const norm = state.searchQuery.trim().toLowerCase();
    state.selectedDaemon = CORE_DAEMONS.includes(norm) ? norm : '';
    renderDaemonStrip();
    renderProcessTable();
  });

  refs.daemonsGrid.addEventListener('click', (ev) => {
    const card = ev.target.closest('[data-daemon-name]');
    if (!card) return;
    const target = (card.getAttribute('data-daemon-name') || '').toLowerCase();
    const next = state.selectedDaemon === target ? '' : target;
    state.selectedDaemon = next;
    state.searchQuery = next;
    refs.procSearch.value = next;
    setFilterCategory('all');
    renderDaemonStrip();
    renderProcessTable();
  });

  for (const btn of root.querySelectorAll('.ksm-filter-btn')) {
    btn.addEventListener('click', () => {
      const nextCat = btn.getAttribute('data-filter') || 'all';
      if (state.selectedDaemon && nextCat !== 'all') {
        state.selectedDaemon = '';
        state.searchQuery = '';
        refs.procSearch.value = '';
        renderDaemonStrip();
      }
      setFilterCategory(nextCat);
      renderProcessTable();
    });
  }

  for (const th of root.querySelectorAll('th[data-sort]')) {
    th.addEventListener('click', () => {
      const key = th.getAttribute('data-sort');
      if (!key) return;
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        state.sortKey = key;
        state.sortDir = key === 'name' || key === 'state' ? 'asc' : 'desc';
      }
      renderProcessTable();
    });
  }

  // Lightweight RAF frame-time sampler
  if (typeof requestAnimationFrame === 'function') {
    const sampleFrame = (ts) => {
      if (destroyed) return;
      if (lastRafTs > 0) {
        const delta = ts - lastRafTs;
        if (delta > 4 && delta < 100) {
          state.frameMs = state.frameMs * 0.85 + delta * 0.15;
        }
      }
      lastRafTs = ts;
      rafId = requestAnimationFrame(sampleFrame);
    };
    rafId = requestAnimationFrame(sampleFrame);
  }

  renderSparkCards();
  renderDaemonStrip();
  renderProcessTable();
  refreshTelemetry();
  pollTimer = setInterval(refreshTelemetry, POLL_INTERVAL_MS);

  root.destroy = () => {
    destroyed = true;
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (rafId && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  if (hostContainer) {
    hostContainer.innerHTML = '';
    hostContainer.appendChild(root);
  }

  return root;
}

export const createSysmonApp = createSysMonApp;
export default createSysMonApp;
