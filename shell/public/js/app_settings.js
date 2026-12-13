/**
 * KiraSettings — macOS System Settings-Grade Preferences Application
 * Target: kira-shell (KiraOS v0.1.0-alpha)
 * Pure ES Module: export function createSettingsApp(api)
 */

const STYLE_ID = 'kira-settings-app-styles';
const RELEASE_LABEL = 'KiraOS v0.1.0-alpha';

const STORAGE_KEYS = Object.freeze({
  themeMode: 'kira.theme.mode',
  themeAccent: 'kira.theme.accent',
  ecoZeroBlur: 'kira.theme.fastGraphics',
  ecoModeFlag: 'kira.settings.eco2gZeroBlur',
  glassBlur: 'kira.settings.glassBlur',
  glassOpaque: 'kira.settings.glassOpaque',
  glassGuard: 'kira.settings.glassGuard',
  colorGamut: 'kira.settings.colorGamut',
  trueTone: 'kira.settings.trueTone',
  glassBudget: 'kira.settings.glassBudget',
  dockMagnification: 'kira.settings.dockMagnification',
  stageManager: 'kira.settings.stageManager',
  reducedMotion: 'kira.settings.reducedMotion',
  audioQuantum: 'kira.settings.audioQuantum',
  audioSplitRoute: 'kira.settings.audioSplitRoute',
  audioAlerts: 'kira.settings.audioAlerts',
  audioMicIndicator: 'kira.settings.audioMicIndicator',
  sipStrict: 'kira.settings.sipStrict',
  landlockFailClosed: 'kira.settings.landlockFailClosed',
  privacyLocalDiagnostics: 'kira.settings.privacyLocalDiagnostics',
  privacyCrashReports: 'kira.settings.privacyCrashReports',
  vulkanPreCache: 'kira.settings.vulkanPreCache',
  gameModeAuto: 'kira.settings.gameModeAuto',
  apkZipSlipGuard: 'kira.settings.apkZipSlipGuard',
  pwaEgressContainment: 'kira.settings.pwaEgressContainment',
  aiLocalGguf: 'kira.settings.aiLocalGguf',
  aiClipboardChips: 'kira.settings.aiClipboardChips',
  aiShellRedact: 'kira.settings.aiShellRedact',
  subProcessSandbox: 'kira.settings.subsystem.processSandbox',
  subDeviceTree: 'kira.settings.subsystem.deviceTree',
  subTraceRing: 'kira.settings.subsystem.traceRing',
  subUtfNls: 'kira.settings.subsystem.utfNls',
  subBootHandoff: 'kira.settings.subsystem.bootHandoff',
  subPqcPkiTrust: 'kira.settings.subsystem.pqcPkiTrust',
  subTicklessClock: 'kira.settings.subsystem.ticklessClock',
  subSlruBlockCache: 'kira.settings.subsystem.slruBlockCache',
});

const PANELS = Object.freeze([
  { id: 'display', label: 'Appearance', subtitle: 'Silk Aurora Dark, Daylight Glass, OLED & AA+ multi-accent palettes', icon: 'display', tint: 'sky', keywords: 'theme dark light daylight oled silk aurora accent cyan indigo emerald amber rose eco blur glass display motion' },
  { id: 'subsystems', label: 'Core Subsystems', subtitle: 'Kernel & platform subsystem health, isolation, trust & cache controls', icon: 'subsystems', tint: 'indigo', keywords: 'core subsystems health process sandbox device tree trace ring utf nls boot handoff pqc pki trust tickless clock slru block cache kernel' },
  { id: 'audio', label: 'Audio', subtitle: 'PipeWire quantum, Bluetooth split-route & mic privacy', icon: 'audio', tint: 'violet', keywords: 'audio sound pipewire quantum bluetooth microphone alerts' },
  { id: 'security', label: 'Security & Privacy', subtitle: 'Privacy-First Local Diagnostics, SIP, W^X & Landlock v4', icon: 'shield', tint: 'emerald', keywords: 'privacy diagnostics crash report local telemetry security sip landlock seccomp' },
  { id: 'runtime', label: 'Universal Runtime', subtitle: '6-OS execution matrix & Vulkan ICD pipeline', icon: 'runtime', tint: 'amber', keywords: 'runtime vulkan gaming proton dxvk macos android waydroid pwa' },
  { id: 'kiraai', label: 'KiraAI', subtitle: 'KiraMCP v2, on-device GGUF & redaction guardrails', icon: 'ai', tint: 'cyan', keywords: 'ai mcp gguf local clipboard secret redaction' },
]);

const THEME_MODES = Object.freeze([
  { value: 'dark', label: 'Dark', desc: 'Silk Aurora Dark' },
  { value: 'light', label: 'Light', desc: 'Daylight Glass' },
  { value: 'oled', label: 'OLED', desc: 'OLED Midnight' },
]);

/**
 * 5 WCAG AA+ verified accent swatches (>= 5.0:1 contrast in Light, Dark, and OLED).
 */
const WCAG_ACCENTS = Object.freeze([
  Object.freeze({ id: 'blue', label: 'Blue', hex: '#2563eb', hoverHex: '#1d4ed8', darkHex: '#60a5fa', rgb: '37, 99, 235', darkRgb: '96, 165, 250', engineAlias: 'blue' }),
  Object.freeze({ id: 'indigo', label: 'Indigo', hex: '#4338ca', hoverHex: '#3730a3', darkHex: '#818cf8', rgb: '67, 56, 202', darkRgb: '129, 140, 248', engineAlias: 'indigo' }),
  Object.freeze({ id: 'violet', label: 'Violet', hex: '#7c3aed', hoverHex: '#6d28d9', darkHex: '#a78bfa', rgb: '124, 58, 237', darkRgb: '167, 139, 250', engineAlias: 'violet' }),
  Object.freeze({ id: 'rose', label: 'Rose', hex: '#be123c', hoverHex: '#9f1239', darkHex: '#fb7185', rgb: '190, 18, 60', darkRgb: '251, 113, 133', engineAlias: 'rose' }),
  Object.freeze({ id: 'coral', label: 'Coral', hex: '#ea580c', hoverHex: '#c2410c', darkHex: '#fb923c', rgb: '234, 88, 12', darkRgb: '251, 146, 60', engineAlias: 'coral' }),
  Object.freeze({ id: 'amber', label: 'Amber', hex: '#b45309', hoverHex: '#92400e', darkHex: '#fbbf24', rgb: '180, 83, 9', darkRgb: '251, 191, 36', engineAlias: 'amber' }),
  Object.freeze({ id: 'emerald', label: 'Emerald', hex: '#047857', hoverHex: '#065f46', darkHex: '#34d399', rgb: '4, 120, 87', darkRgb: '52, 211, 153', engineAlias: 'emerald' }),
  Object.freeze({ id: 'teal', label: 'Teal', hex: '#0e7490', hoverHex: '#155e75', darkHex: '#2dd4bf', rgb: '14, 116, 144', darkRgb: '45, 212, 191', engineAlias: 'teal' }),
]);

const ACCENT_ALIAS_TO_ID = Object.freeze({
  cobalt: 'blue',
  cyan: 'teal',
  ocean: 'indigo',
  magenta: 'rose',
  coral: 'rose',
  mono: 'cyan',
  slate: 'cyan',
});

const CORE_SUBSYSTEMS = Object.freeze([
  Object.freeze({
    id: 'processSandbox',
    storageKey: STORAGE_KEYS.subProcessSandbox,
    name: 'Process Sandbox',
    desc: 'Namespace isolation, Seccomp-BPF syscall filtering, and Landlock ABI v4.',
    activeLabel: 'Enforced',
    pausedLabel: 'Paused',
    tone: 'ok',
  }),
  Object.freeze({
    id: 'deviceTree',
    storageKey: STORAGE_KEYS.subDeviceTree,
    name: 'Device Tree',
    desc: 'Flattened device tree hardware discovery and deterministic bus enumeration.',
    activeLabel: 'Verified',
    pausedLabel: 'Standby',
    tone: 'ok',
  }),
  Object.freeze({
    id: 'traceRing',
    storageKey: STORAGE_KEYS.subTraceRing,
    name: 'Trace Ring',
    desc: 'Lock-free in-memory kernel and daemon diagnostic ring buffer.',
    activeLabel: 'Recording',
    pausedLabel: 'Paused',
    tone: 'accent',
  }),
  Object.freeze({
    id: 'utfNls',
    storageKey: STORAGE_KEYS.subUtfNls,
    name: 'UTF/NLS',
    desc: 'Native UTF-8, Devanagari, and locale-aware string normalization.',
    activeLabel: 'Active',
    pausedLabel: 'Fallback',
    tone: 'ok',
  }),
  Object.freeze({
    id: 'bootHandoff',
    storageKey: STORAGE_KEYS.subBootHandoff,
    name: 'Boot Handoff',
    desc: 'Measured UEFI-to-kernel handoff with framebuffer and memory map checks.',
    activeLabel: 'Verified',
    pausedLabel: 'Unchecked',
    tone: 'ok',
  }),
  Object.freeze({
    id: 'pqcPkiTrust',
    storageKey: STORAGE_KEYS.subPqcPkiTrust,
    name: 'PQC PKI Trust',
    desc: 'Post-quantum cryptographic trust store and signed package verification.',
    activeLabel: 'Trusted',
    pausedLabel: 'Audit Only',
    tone: 'ok',
  }),
  Object.freeze({
    id: 'ticklessClock',
    storageKey: STORAGE_KEYS.subTicklessClock,
    name: 'Tickless Clock',
    desc: 'High-resolution monotonic timer with low-power idle scheduling.',
    activeLabel: 'Synced',
    pausedLabel: 'Periodic',
    tone: 'accent',
  }),
  Object.freeze({
    id: 'slruBlockCache',
    storageKey: STORAGE_KEYS.subSlruBlockCache,
    name: 'SLRU Block Cache',
    desc: 'Segmented LRU page and block cache with adaptive eviction policy.',
    activeLabel: 'Healthy',
    pausedLabel: 'Bypassed',
    tone: 'ok',
  }),
]);

const RUNTIMES_LIST = Object.freeze([
  { name: 'Linux ELF64', detail: 'Native C11 · Seccomp-BPF + Landlock ABI v4', badge: 'Active', tone: 'ok' },
  { name: 'Windows Proton / DXVK', detail: 'PE32+ · DX12/DX11 → Vulkan ICD', badge: 'Vulkan Ready', tone: 'accent' },
  { name: 'macOS Mach-O / Metal-VK', detail: 'Mach-O Universal · Metal-to-Vulkan Bridge', badge: 'Ready', tone: 'ok' },
  { name: 'iOS IPA / ARM64', detail: 'IPA Container · ARM64 ABI + Metal-VK', badge: 'Ready', tone: 'ok' },
  { name: 'Android Waydroid', detail: 'Binder/Ashmem Container · APK Guard', badge: 'Ready', tone: 'ok' },
  { name: 'Sandboxed PWA', detail: 'Isolated Chromium Profile · Egress Policy', badge: 'Sandboxed', tone: 'accent' },
]);

const FALLBACK_MCP_TOOLS = Object.freeze([
  'kira_status',
  'kira_audit',
  'kira_execute',
  'kira_search',
  'kira_services',
]);

const ICONS = Object.freeze({
  display: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="3.5" width="15" height="10.5" rx="2"/><path d="M7 16.5h6M10 14v2.5"/></svg>`,
  audio: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8.2v3.6h2.8l3.7 3V5.2l-3.7 3H4Z"/><path d="M13.5 7.4a3.6 3.6 0 0 1 0 5.2M15.7 5.2a6.6 6.6 0 0 1 0 9.6"/></svg>`,
  shield: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10 2.5 16 5v4.6c0 3.8-2.5 6.6-6 7.9-3.5-1.3-6-4.1-6-7.9V5l6-2.5Z"/><path d="m7.4 10 1.8 1.8 3.5-3.6"/></svg>`,
  subsystems: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="6" height="6" rx="1.4"/><rect x="11" y="3" width="6" height="6" rx="1.4"/><rect x="3" y="11" width="6" height="6" rx="1.4"/><rect x="11" y="11" width="6" height="6" rx="1.4"/></svg>`,
  runtime: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="12" height="12" rx="2.2"/><rect x="7.5" y="7.5" width="5" height="5" rx="0.8"/><path d="M7.5 2v2M12.5 2v2M7.5 16v2M12.5 16v2M2 7.5h2M2 12.5h2M16 7.5h2M16 12.5h2"/></svg>`,
  ai: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10 2.5 11.8 7.6 17 9.5l-5.2 1.9L10 16.5l-1.8-5.1L3 9.5l5.2-1.9L10 2.5Z"/></svg>`,
});

function getKiraTheme() {
  return typeof window !== 'undefined' && window.KiraTheme ? window.KiraTheme : null;
}

function normalizeAccentId(raw) {
  const key = String(raw || '').trim().toLowerCase();
  const mapped = ACCENT_ALIAS_TO_ID[key] || key;
  return WCAG_ACCENTS.some((a) => a.id === mapped) ? mapped : 'blue';
}

function getAccentMeta(accentId) {
  const normalized = normalizeAccentId(accentId);
  return WCAG_ACCENTS.find((a) => a.id === normalized) || WCAG_ACCENTS[0];
}

function normalizeThemeMode(raw) {
  const key = String(raw || '').trim().toLowerCase();
  if (key === 'light' || key === 'dark' || key === 'oled') return key;
  if (key === 'daylight') return 'light';
  return 'dark';
}

function readStorage(key, fallback) {
  try {
    const val = typeof localStorage !== 'undefined' ? localStorage.getItem(key) : null;
    return val !== null ? val : fallback;
  } catch {
    return fallback;
  }
}

function writeStorage(key, value) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(key, String(value));
    }
  } catch {
    // Ignore restricted storage contexts
  }
}

function readBool(key, fallback) {
  const raw = readStorage(key, fallback ? 'on' : 'off');
  return raw === 'on' || raw === 'true' || raw === '1';
}

function el(tag, className = '', text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null) node.textContent = String(text);
  return node;
}

function injectStyles() {
  if (typeof document === 'undefined' || !document.head || document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
/* Live OLED & Eco-2G Zero-Blur root support */
:root[data-theme="oled"] {
  color-scheme: dark;
  --glass-surface: #000000;
  --glass-surface-hover: #0a0d14;
  --glass-surface-active: #121622;
  --glass-elevated: #06080d;
  --glass-elevated-hover: #10141f;
  --glass-dock: rgba(4, 6, 10, 0.96);
  --glass-menubar: rgba(0, 0, 0, 0.96);
  --glass-border: rgba(255, 255, 255, 0.18);
  --glass-border-subtle: rgba(255, 255, 255, 0.11);
  --text-primary: #ffffff;
  --text-secondary: #d1d5db;
  --text-muted: #9ca3af;
}

:root[data-eco="on"],
:root[data-perf="fast"],
:root[data-glass-blur="off"] {
  --glass-blur: none;
  --glass-blur-subtle: none;
}

:root[data-eco="on"] *,
:root[data-eco="on"] *::before,
:root[data-eco="on"] *::after {
  backdrop-filter: none !important;
  -webkit-backdrop-filter: none !important;
}

:root[data-reduced-motion="on"] .kira-settings-app * {
  transition-duration: 0ms !important;
  animation-duration: 0ms !important;
}

:root[data-theme="daylight"] {
  color-scheme: light;
}

.kira-settings-app {
  --ks-bg: var(--glass-surface, rgba(18, 22, 34, 0.88));
  --ks-sidebar: rgba(12, 16, 28, 0.78);
  --ks-group: rgba(255, 255, 255, 0.06);
  --ks-group-hover: rgba(255, 255, 255, 0.10);
  --ks-input: rgba(8, 12, 22, 0.56);
  --ks-border: var(--glass-border, rgba(226, 232, 240, 0.18));
  --ks-border-subtle: rgba(226, 232, 240, 0.11);
  --ks-specular: inset 0 1px 0 rgba(255, 255, 255, 0.18);
  --ks-text: var(--text-primary, #f8fafc);
  --ks-muted: var(--text-secondary, #d5dfec);
  --ks-dim: var(--text-muted, #9aa9be);
  --ks-accent: var(--kira-accent, var(--accent, #0e7490));
  --ks-accent-text: var(--kira-accent-text, #22d3ee);
  --ks-accent-soft: color-mix(in srgb, var(--ks-accent) 18%, transparent);
  --ks-accent-border: color-mix(in srgb, var(--ks-accent) 44%, transparent);
  --ks-emerald: #34d399;
  --ks-amber: #fbbf24;
  display: flex;
  width: 100%;
  height: 100%;
  min-height: 0;
  color: var(--ks-text);
  background: var(--ks-bg);
  backdrop-filter: blur(26px) saturate(185%);
  -webkit-backdrop-filter: blur(26px) saturate(185%);
  font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Display', system-ui, sans-serif);
  font-size: 12.5px;
  line-height: 1.42;
  overflow: hidden;
  user-select: none;
  box-sizing: border-box;
  -webkit-font-smoothing: antialiased;
}

.kira-settings-app *,
.kira-settings-app *::before,
.kira-settings-app *::after {
  box-sizing: border-box;
}

/* Daylight Glass — WCAG AA+ crisp ink and defined borders */
:root[data-theme="light"] .kira-settings-app,
:root[data-theme="daylight"] .kira-settings-app {
  --ks-bg: rgba(245, 248, 253, 0.95);
  --ks-sidebar: rgba(236, 242, 250, 0.93);
  --ks-group: rgba(255, 255, 255, 0.94);
  --ks-group-hover: rgba(255, 255, 255, 1);
  --ks-input: rgba(248, 250, 252, 0.98);
  --ks-border: rgba(15, 23, 42, 0.18);
  --ks-border-subtle: rgba(15, 23, 42, 0.11);
  --ks-specular: inset 0 1px 0 rgba(255, 255, 255, 0.96);
  --ks-text: #0f172a;
  --ks-muted: #1e293b;
  --ks-dim: #475569;
  --ks-accent-text: var(--kira-accent-text, var(--ks-accent));
  --ks-emerald: #047857;
  --ks-amber: #92400e;
}

/* OLED Theme — True black surface with high-contrast borders */
:root[data-theme="oled"] .kira-settings-app {
  --ks-bg: #000000;
  --ks-sidebar: #05070b;
  --ks-group: #0a0d14;
  --ks-group-hover: #131826;
  --ks-input: #030407;
  --ks-border: rgba(255, 255, 255, 0.18);
  --ks-border-subtle: rgba(255, 255, 255, 0.11);
  --ks-specular: inset 0 1px 0 rgba(255, 255, 255, 0.12);
  --ks-text: #ffffff;
  --ks-muted: #d1d5db;
  --ks-dim: #9ca3af;
  --ks-emerald: #34d399;
  --ks-amber: #fbbf24;
}

:root[data-perf="fast"] .kira-settings-app,
:root[data-eco="on"] .kira-settings-app,
:root[data-glass-blur="off"] .kira-settings-app {
  backdrop-filter: none;
  -webkit-backdrop-filter: none;
}

/* macOS System Settings-grade Sidebar */
.ks-sidebar {
  width: 226px;
  min-width: 190px;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  padding: 12px 10px 10px;
  background: var(--ks-sidebar);
  border-right: 1px solid var(--ks-border);
  gap: 8px;
}

.ks-brand {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 6px 8px;
  border-radius: 11px;
  background: var(--ks-group);
  border: 1px solid var(--ks-border-subtle);
}

.ks-brand-mark {
  width: 30px;
  height: 30px;
  border-radius: 9px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--ks-accent);
  color: #ffffff;
  font-weight: 700;
  font-size: 13.5px;
  flex-shrink: 0;
  box-shadow: 0 2px 8px color-mix(in srgb, var(--ks-accent) 40%, transparent);
}

.ks-brand-meta {
  min-width: 0;
}

.ks-brand-title {
  font-size: 13px;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--ks-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.ks-brand-ver {
  font-size: 10.5px;
  color: var(--ks-muted);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-variant-numeric: tabular-nums;
}

.ks-search-wrap {
  position: relative;
}

.ks-sidebar-search {
  width: 100%;
  padding: 6px 10px;
  border-radius: 8px;
  border: 1px solid var(--ks-border);
  background: var(--ks-input);
  color: var(--ks-text);
  font-family: inherit;
  font-size: 11.5px;
  outline: none;
  transition: border-color 140ms ease, box-shadow 140ms ease;
}

.ks-sidebar-search:focus {
  border-color: var(--ks-accent);
  box-shadow: 0 0 0 2px var(--ks-accent-soft);
}

.ks-sidebar-search::placeholder {
  color: var(--ks-dim);
}

.ks-nav {
  display: flex;
  flex-direction: column;
  gap: 3px;
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
}

.ks-nav-item {
  display: flex;
  align-items: center;
  gap: 9px;
  width: 100%;
  padding: 7px 9px;
  border-radius: 9px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ks-muted);
  text-align: left;
  font-family: inherit;
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  transition: background 140ms ease, color 140ms ease, border-color 140ms ease;
}

.ks-nav-item:hover {
  background: var(--ks-group);
  color: var(--ks-text);
}

.ks-nav-item.is-active {
  background: var(--ks-accent);
  border-color: transparent;
  color: #ffffff;
  font-weight: 600;
}

.ks-nav-icon {
  width: 24px;
  height: 24px;
  border-radius: 7px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.ks-nav-icon svg {
  width: 14px;
  height: 14px;
}

.ks-nav-icon.tint-sky { background: rgba(14, 116, 144, 0.22); color: #22d3ee; }
.ks-nav-icon.tint-indigo { background: rgba(99, 102, 241, 0.22); color: #818cf8; }
.ks-nav-icon.tint-violet { background: rgba(124, 58, 237, 0.22); color: #a78bfa; }
:root[data-theme="light"] .ks-nav-icon.tint-sky,
:root[data-theme="daylight"] .ks-nav-icon.tint-sky { background: rgba(14, 116, 144, 0.14); color: #0e7490; }
:root[data-theme="light"] .ks-nav-icon.tint-indigo,
:root[data-theme="daylight"] .ks-nav-icon.tint-indigo { background: rgba(67, 56, 202, 0.14); color: #4338ca; }
:root[data-theme="light"] .ks-nav-icon.tint-violet,
:root[data-theme="daylight"] .ks-nav-icon.tint-violet { background: rgba(109, 40, 217, 0.14); color: #6d28d9; }
.ks-nav-icon.tint-emerald { background: rgba(5, 150, 105, 0.22); color: #10b981; }
.ks-nav-icon.tint-amber { background: rgba(217, 119, 6, 0.22); color: #f59e0b; }
.ks-nav-icon.tint-cyan { background: rgba(8, 145, 178, 0.22); color: #06b6d4; }

.ks-nav-item.is-active .ks-nav-icon {
  background: rgba(255, 255, 255, 0.22);
  color: #ffffff;
}

.ks-sidebar-foot {
  padding-top: 8px;
  border-top: 1px solid var(--ks-border-subtle);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 10.5px;
  color: var(--ks-dim);
}

.ks-diag-badge-btn {
  border: 1px solid color-mix(in srgb, var(--ks-emerald) 38%, transparent);
  background: color-mix(in srgb, var(--ks-emerald) 14%, transparent);
  color: var(--ks-emerald);
  border-radius: 999px;
  padding: 2px 7px;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  font-weight: 600;
  cursor: pointer;
}

.ks-diag-badge-btn.is-optin {
  border-color: var(--ks-accent-border);
  background: var(--ks-accent-soft);
  color: var(--ks-accent-text);
}

/* Detail Pane */
.ks-detail {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.ks-detail-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 18px 10px;
  border-bottom: 1px solid var(--ks-border-subtle);
  flex-shrink: 0;
}

.ks-detail-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--ks-text);
}

.ks-detail-sub {
  font-size: 11.5px;
  color: var(--ks-muted);
  margin-top: 1px;
}

.ks-toast {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: color-mix(in srgb, var(--ks-emerald) 15%, transparent);
  border: 1px solid color-mix(in srgb, var(--ks-emerald) 38%, transparent);
  color: var(--ks-emerald);
  opacity: 0;
  transform: translateY(-2px);
  transition: opacity 180ms ease, transform 180ms ease;
  pointer-events: none;
  white-space: nowrap;
}

.ks-toast.is-visible {
  opacity: 1;
  transform: translateY(0);
}

.ks-scroll {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  padding: 14px 18px 22px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

/* Grouped Preference Section */
.ks-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.ks-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 0 4px;
}

.ks-section-title {
  font-size: 10.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.065em;
  color: var(--ks-muted);
}

.ks-group {
  border-radius: 13px;
  background: var(--ks-group);
  border: 1px solid var(--ks-border);
  box-shadow: var(--ks-specular);
  overflow: hidden;
}

.ks-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 10px 13px;
  border-bottom: 1px solid var(--ks-border-subtle);
  transition: background 120ms ease;
}

.ks-row:last-child {
  border-bottom: none;
}

.ks-row:hover {
  background: var(--ks-group-hover);
}

.ks-row-info {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 1.5px;
}

.ks-row-label {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--ks-text);
}

.ks-row-desc {
  font-size: 11px;
  color: var(--ks-muted);
}

.ks-row-controls {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}

/* Theme Mode Visual Preview Cards (Dark / Light / OLED) */
.ks-theme-block {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 13px;
  border-bottom: 1px solid var(--ks-border-subtle);
}

.ks-theme-cards {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.ks-theme-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 8px;
  border-radius: 11px;
  border: 1.5px solid var(--ks-border);
  background: transparent;
  color: var(--ks-text);
  font-family: inherit;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease, transform 120ms ease;
}

.ks-theme-card:hover {
  background: var(--ks-group-hover);
  transform: translateY(-1px);
}

.ks-theme-card.is-active {
  border-color: var(--ks-accent);
  background: var(--ks-accent-soft);
  box-shadow: 0 0 0 1px var(--ks-accent);
}

.ks-theme-thumb {
  width: 100%;
  height: 48px;
  border-radius: 7px;
  padding: 6px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  border: 1px solid rgba(148, 163, 184, 0.25);
  overflow: hidden;
}

.ks-theme-thumb.is-dark {
  background: linear-gradient(145deg, #161d30 0%, #0f172a 100%);
}

.ks-theme-thumb.is-light {
  background: linear-gradient(145deg, #f8fafc 0%, #e2e8f0 100%);
  border-color: rgba(15, 23, 42, 0.16);
}

.ks-theme-thumb.is-oled {
  background: #000000;
  border-color: rgba(255, 255, 255, 0.22);
}

.ks-thumb-dots {
  display: flex;
  gap: 3px;
}

.ks-thumb-dots span {
  width: 5px;
  height: 5px;
  border-radius: 50%;
}

.ks-thumb-dots span:nth-child(1) { background: #ef4444; }
.ks-thumb-dots span:nth-child(2) { background: #f59e0b; }
.ks-thumb-dots span:nth-child(3) { background: #22c55e; }

.ks-thumb-bars {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.ks-thumb-bar {
  height: 5px;
  border-radius: 3px;
  width: 78%;
}

.ks-thumb-bar.is-accent {
  width: 44%;
  background: var(--ks-accent);
}

.ks-theme-thumb.is-dark .ks-thumb-bar:not(.is-accent) { background: rgba(226, 232, 240, 0.26); }
.ks-theme-thumb.is-light .ks-thumb-bar:not(.is-accent) { background: rgba(15, 23, 42, 0.20); }
.ks-theme-thumb.is-oled .ks-thumb-bar:not(.is-accent) { background: rgba(255, 255, 255, 0.22); }

.ks-theme-card-name {
  font-size: 11.5px;
  font-weight: 700;
  color: var(--ks-text);
}

.ks-theme-card-desc {
  font-size: 10px;
  color: var(--ks-muted);
}

/* Switch */
.ks-switch {
  position: relative;
  width: 38px;
  height: 22px;
  border-radius: 999px;
  border: 1px solid var(--ks-border);
  background: rgba(148, 163, 184, 0.30);
  cursor: pointer;
  flex-shrink: 0;
  padding: 0;
  transition: background 180ms ease, border-color 180ms ease;
}

.ks-switch::after {
  content: '';
  position: absolute;
  top: 2px;
  left: 2px;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  background: #ffffff;
  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.32);
  transition: transform 180ms cubic-bezier(0.22, 1, 0.36, 1);
}

.ks-switch[aria-checked="true"] {
  background: var(--ks-accent);
  border-color: transparent;
}

.ks-switch[aria-checked="true"]::after {
  transform: translateX(16px);
}

/* Segmented Control */
.ks-segmented {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 2.5px;
  border-radius: 9px;
  background: var(--ks-input);
  border: 1px solid var(--ks-border-subtle);
  flex-shrink: 0;
}

.ks-seg-btn {
  border: none;
  background: transparent;
  color: var(--ks-muted);
  font-family: inherit;
  font-size: 11px;
  font-weight: 600;
  padding: 4px 9px;
  border-radius: 7px;
  cursor: pointer;
  transition: background 140ms ease, color 140ms ease;
  white-space: nowrap;
}

.ks-seg-btn:hover {
  color: var(--ks-text);
}

.ks-seg-btn.is-active {
  background: var(--ks-accent);
  color: #ffffff;
}

/* 5 WCAG AA+ Accent Swatch Picker */
.ks-accent-row {
  display: flex;
  flex-direction: column;
  gap: 9px;
  padding: 12px 13px;
  border-bottom: 1px solid var(--ks-border-subtle);
}

.ks-accent-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.ks-accent-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 7px;
}

@media (max-width: 680px) {
  .ks-accent-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}

.ks-accent-btn {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 7px 6px;
  border-radius: 9px;
  border: 1px solid var(--ks-border);
  background: var(--ks-input);
  color: var(--ks-text);
  font-family: inherit;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease, transform 120ms ease;
}

.ks-accent-btn:hover {
  background: var(--ks-group-hover);
  transform: translateY(-1px);
}

.ks-accent-btn.is-active {
  border-color: var(--ks-accent);
  background: var(--ks-accent-soft);
  box-shadow: 0 0 0 1px var(--ks-accent);
}

.ks-accent-dot {
  width: 12px;
  height: 12px;
  border-radius: 50%;
  flex-shrink: 0;
  box-shadow: inset 0 1px 1px rgba(255, 255, 255, 0.35), 0 1px 3px rgba(0, 0, 0, 0.25);
}

/* Status Pills & Chips */
.ks-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2.5px 8.5px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 600;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-variant-numeric: tabular-nums;
  background: var(--ks-input);
  border: 1px solid var(--ks-border);
  color: var(--ks-muted);
  white-space: nowrap;
}

.ks-pill.is-ok {
  background: color-mix(in srgb, var(--ks-emerald) 14%, transparent);
  border-color: color-mix(in srgb, var(--ks-emerald) 38%, transparent);
  color: var(--ks-emerald);
}

.ks-pill.is-accent {
  background: var(--ks-accent-soft);
  border-color: var(--ks-accent-border);
  color: var(--ks-accent-text);
}

.ks-pill.is-warn {
  background: color-mix(in srgb, var(--ks-amber) 15%, transparent);
  border-color: color-mix(in srgb, var(--ks-amber) 38%, transparent);
  color: var(--ks-amber);
}

.ks-chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 10px 13px;
}

.ks-chip {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10.5px;
  padding: 3px 8px;
  border-radius: 6px;
  background: var(--ks-accent-soft);
  border: 1px solid var(--ks-accent-border);
  color: var(--ks-text);
}

.ks-nav-item:focus-visible, .ks-theme-card:focus-visible, .ks-accent-btn:focus-visible,
.ks-switch:focus-visible, .ks-seg-btn:focus-visible, .ks-diag-badge-btn:focus-visible {
  outline: 2px solid var(--ks-accent);
  outline-offset: 2px;
}
.ks-nav-empty { padding: 12px 10px; font-size: 11.5px; color: var(--ks-dim); text-align: center; }
`;
  document.head.appendChild(style);
}

async function postJsonSafe(url, payload) {
  if (typeof fetch !== 'function') return null;
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

async function getJsonSafe(api, fnName, url) {
  try {
    if (typeof api?.[fnName] === 'function') return await api[fnName]();
    if (typeof fetch !== 'function') return null;
    const res = await fetch(url, { headers: { Accept: 'application/json' } });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

/**
 * Create the KiraSettings application element.
 */
export function createSettingsApp(api = {}) {
  const safeApi = api && typeof api === 'object' ? api : {};
  injectStyles();

  const root = el('div', 'kira-settings-app');
  root.dataset.app = 'settings';
  root.setAttribute('aria-label', 'System Settings');

  const ds = typeof document !== 'undefined' ? document.documentElement?.dataset : {};
  const initialTheme = getKiraTheme()?.getState?.();
  const storedMode = readStorage(STORAGE_KEYS.themeMode, ds?.themePref || initialTheme?.mode || 'dark');
  const initialMode = normalizeThemeMode(storedMode);
  const initialAccent = normalizeAccentId(
    readStorage(STORAGE_KEYS.themeAccent, ds?.accent || initialTheme?.accent || 'cyan')
  );
  const initialEcoZeroBlur =
    ds?.eco === 'on' ||
    ds?.perf === 'fast' ||
    Boolean(initialTheme?.fastGraphics) ||
    readBool(STORAGE_KEYS.ecoZeroBlur, false) ||
    readBool(STORAGE_KEYS.ecoModeFlag, false);

  const state = {
    activePanel: 'display',
    sidebarFilter: '',
    themeMode: initialMode,
    themeAccent: initialAccent,
    ecoZeroBlur: initialEcoZeroBlur,
    glassBlur: readBool(STORAGE_KEYS.glassBlur, true),
    glassOpaque: readBool(STORAGE_KEYS.glassOpaque, false),
    glassGuard: ds?.glassGuard || readStorage(STORAGE_KEYS.glassGuard, 'auto'),
    colorGamut: ds?.colorGamut || readStorage(STORAGE_KEYS.colorGamut, 'p3'),
    trueTone: readBool(STORAGE_KEYS.trueTone, true),
    glassBudget: ds?.glassBudget || readStorage(STORAGE_KEYS.glassBudget, 'ultra-120hz'),
    dockMagnification: readBool(STORAGE_KEYS.dockMagnification, true),
    stageManager: readBool(STORAGE_KEYS.stageManager, false),
    reducedMotion: readBool(STORAGE_KEYS.reducedMotion, false),
    audioQuantum: Number(readStorage(STORAGE_KEYS.audioQuantum, '1024')) || 1024,
    audioSplitRoute: readBool(STORAGE_KEYS.audioSplitRoute, true),
    audioAlerts: readBool(STORAGE_KEYS.audioAlerts, true),
    audioMicIndicator: readBool(STORAGE_KEYS.audioMicIndicator, true),
    sipStrict: readBool(STORAGE_KEYS.sipStrict, true),
    landlockFailClosed: readBool(STORAGE_KEYS.landlockFailClosed, true),
    privacyLocalDiagnostics: readBool(STORAGE_KEYS.privacyLocalDiagnostics, true),
    privacyCrashReports: readBool(STORAGE_KEYS.privacyCrashReports, false),
    vulkanPreCache: readBool(STORAGE_KEYS.vulkanPreCache, true),
    gameModeAuto: readBool(STORAGE_KEYS.gameModeAuto, true),
    apkZipSlipGuard: readBool(STORAGE_KEYS.apkZipSlipGuard, true),
    pwaEgressContainment: readBool(STORAGE_KEYS.pwaEgressContainment, true),
    aiLocalGguf: readBool(STORAGE_KEYS.aiLocalGguf, true),
    aiClipboardChips: readBool(STORAGE_KEYS.aiClipboardChips, true),
    aiShellRedact: readBool(STORAGE_KEYS.aiShellRedact, true),
    subsystems: Object.fromEntries(
      CORE_SUBSYSTEMS.map((sub) => [sub.id, readBool(sub.storageKey, true)])
    ),
    live: {
      securityWx: 'Checking…',
      doctorStatus: 'PENDING',
      vulkanIcd: 'Detecting…',
      aiOnline: false,
      aiTools: [...FALLBACK_MCP_TOOLS],
    },
  };

  let toastTimer = null;
  let destroyed = false;

  function applyAccentVariables(accentId, mode) {
    if (typeof document === 'undefined' || !document.documentElement) return;
    const meta = getAccentMeta(accentId);
    const isLight = mode === 'light';
    const activeRgb = isLight ? meta.rgb : (meta.darkRgb || meta.rgb);
    const rootStyle = document.documentElement.style;
    rootStyle.setProperty('--kira-accent', meta.hex);
    rootStyle.setProperty('--kira-accent-hover', meta.hoverHex);
    rootStyle.setProperty('--kira-accent-fg', '#ffffff');
    rootStyle.setProperty('--kira-accent-text', isLight ? meta.hex : meta.darkHex);
    rootStyle.setProperty('--kira-accent-rgb', activeRgb);
    rootStyle.setProperty('--accent', meta.hex);
    rootStyle.setProperty('--accent-primary', isLight ? meta.hex : meta.darkHex);
    rootStyle.setProperty('--status-accent', isLight ? meta.hex : meta.darkHex);
    rootStyle.setProperty('--accent-soft', `rgba(${activeRgb}, ${isLight ? '0.13' : '0.17'})`);
    rootStyle.setProperty('--accent-glow', `0 0 22px rgba(${activeRgb}, ${isLight ? '0.24' : '0.32'})`);
    rootStyle.setProperty('--kira-accent-border', `rgba(${activeRgb}, ${isLight ? '0.44' : '0.48'})`);
  }

  function applyDocumentSettings() {
    if (typeof document === 'undefined' || !document.documentElement) return;
    const docEl = document.documentElement;
    const d = docEl?.dataset;
    if (!d) return;
    docEl.setAttribute('data-theme', state.themeMode);
    docEl.setAttribute('data-theme-pref', state.themeMode);
    docEl.setAttribute('data-accent', state.themeAccent);
    d.perf = state.ecoZeroBlur ? 'fast' : 'balanced';
    d.eco = state.ecoZeroBlur ? 'on' : 'off';
    d.glassBlur = state.ecoZeroBlur ? 'off' : (state.glassBlur ? 'on' : 'off');
    d.glassOpaque = state.glassOpaque || state.ecoZeroBlur ? 'on' : 'off';
    d.glassGuard = state.glassGuard;
    d.colorGamut = state.colorGamut;
    d.trueTone = state.trueTone ? 'on' : 'off';
    d.glassBudget = state.glassBudget;
    d.dockMagnification = state.dockMagnification ? 'on' : 'off';
    d.stageManager = state.stageManager ? 'on' : 'off';
    d.reducedMotion = state.reducedMotion ? 'on' : 'off';
    applyAccentVariables(state.themeAccent, state.themeMode);

    const metaScheme = document.querySelector('meta[name="color-scheme"]');
    if (metaScheme) {
      metaScheme.setAttribute('content', state.themeMode === 'light' ? 'light' : 'dark');
    }
  }

  function emitThemeChange() {
    if (typeof window === 'undefined' || typeof window.dispatchEvent !== 'function' || typeof CustomEvent !== 'function') return;
    const accentMeta = getAccentMeta(state.themeAccent);
    window.dispatchEvent(new CustomEvent('kira:theme-change', {
      detail: {
        mode: state.themeMode,
        effective: state.themeMode,
        accent: state.themeAccent,
        accentLabel: accentMeta.label,
        fastGraphics: state.ecoZeroBlur,
        ecoZeroBlur: state.ecoZeroBlur,
      },
    }));
  }

  function applyThemeMode(mode, label) {
    const normalized = normalizeThemeMode(mode);
    const kt = getKiraTheme();
    state.themeMode = normalized;
    writeStorage(STORAGE_KEYS.themeMode, normalized);
    if (kt && typeof kt.setMode === 'function') {
      if (Array.isArray(kt.MODES) && kt.MODES.includes(normalized)) {
        kt.setMode(normalized);
      } else {
        kt.setMode(normalized === 'light' ? 'light' : 'dark');
      }
    }
    applyDocumentSettings();
    emitThemeChange();
    showFeedback(`Theme: ${label || normalized}`);
  }

  function applyThemeAccent(accentId, label) {
    const meta = getAccentMeta(accentId);
    const kt = getKiraTheme();
    state.themeAccent = meta.id;
    writeStorage(STORAGE_KEYS.themeAccent, meta.id);
    if (kt && typeof kt.setAccent === 'function') {
      const supported = Array.isArray(kt.ACCENTS) && kt.ACCENTS.some((a) => a.id === meta.id);
      kt.setAccent(supported ? meta.id : meta.engineAlias);
    }
    applyDocumentSettings();
    emitThemeChange();
    showFeedback(`Accent: ${label || meta.label}`);
  }

  function applyEcoZeroBlur(enabled) {
    const kt = getKiraTheme();
    state.ecoZeroBlur = Boolean(enabled);
    writeStorage(STORAGE_KEYS.ecoZeroBlur, state.ecoZeroBlur ? 'true' : 'false');
    writeStorage(STORAGE_KEYS.ecoModeFlag, state.ecoZeroBlur ? 'on' : 'off');
    if (kt && typeof kt.setFastGraphics === 'function') {
      kt.setFastGraphics(state.ecoZeroBlur);
    }
    applyDocumentSettings();
    emitThemeChange();
    showFeedback(`Eco-2G Zero-Blur ${state.ecoZeroBlur ? 'enabled' : 'disabled'}`);
  }

  function handleThemeChange(ev) {
    if (destroyed) return;
    const next = ev?.detail;
    if (!next) return;
    let changed = false;
    if (typeof next.mode === 'string') {
      const normalized = normalizeThemeMode(next.mode);
      if (normalized !== state.themeMode) {
        state.themeMode = normalized;
        changed = true;
      }
    }
    if (typeof next.accent === 'string') {
      const normalized = normalizeAccentId(next.accent);
      if (normalized !== state.themeAccent) {
        state.themeAccent = normalized;
        changed = true;
      }
    }
    const nextEco = typeof next.ecoZeroBlur === 'boolean'
      ? next.ecoZeroBlur
      : typeof next.fastGraphics === 'boolean'
        ? next.fastGraphics
        : null;
    if (nextEco !== null && nextEco !== state.ecoZeroBlur) {
      state.ecoZeroBlur = nextEco;
      changed = true;
    }
    if (changed) {
      applyAccentVariables(state.themeAccent, state.themeMode);
      if (state.activePanel === 'display') renderPanel();
    }
  }

  if (typeof window !== 'undefined') {
    window.addEventListener('kira:theme-change', handleThemeChange);
  }

  applyDocumentSettings();

  // Sidebar
  const sidebar = el('aside', 'ks-sidebar');
  const brand = el('div', 'ks-brand');
  brand.appendChild(el('div', 'ks-brand-mark', 'K'));
  const brandMeta = el('div', 'ks-brand-meta');
  brandMeta.appendChild(el('div', 'ks-brand-title', 'System Settings'));
  brandMeta.appendChild(el('div', 'ks-brand-ver', RELEASE_LABEL));
  brand.appendChild(brandMeta);
  sidebar.appendChild(brand);

  const searchWrap = el('div', 'ks-search-wrap');
  const sidebarSearch = el('input', 'ks-sidebar-search');
  sidebarSearch.type = 'search';
  sidebarSearch.placeholder = 'Search settings…';
  sidebarSearch.setAttribute('aria-label', 'Search settings');
  sidebarSearch.addEventListener('input', () => {
    state.sidebarFilter = (sidebarSearch.value || '').trim().toLowerCase();
    renderNav();
  });
  searchWrap.appendChild(sidebarSearch);
  sidebar.appendChild(searchWrap);

  const nav = el('nav', 'ks-nav');
  nav.setAttribute('aria-label', 'Settings Categories');
  sidebar.appendChild(nav);

  const sidebarFoot = el('div', 'ks-sidebar-foot');
  sidebarFoot.appendChild(el('span', '', 'Diagnostics'));
  const diagFootBtn = el('button', 'ks-diag-badge-btn', 'Local-Only');
  diagFootBtn.type = 'button';
  diagFootBtn.title = 'Open Privacy-First Local Diagnostics';
  diagFootBtn.addEventListener('click', () => {
    state.activePanel = 'security';
    renderNav();
    renderPanel();
  });
  sidebarFoot.appendChild(diagFootBtn);
  sidebar.appendChild(sidebarFoot);

  function updateSidebarDiagBadge() {
    const isOptIn = Boolean(state.privacyCrashReports);
    diagFootBtn.textContent = isOptIn ? 'Opt-In' : 'Local-Only';
    diagFootBtn.classList.toggle('is-optin', isOptIn);
  }

  // Detail pane
  const detail = el('main', 'ks-detail');
  const detailHead = el('header', 'ks-detail-head');
  const headText = el('div', '');
  const detailTitle = el('h2', 'ks-detail-title', '');
  const detailSub = el('div', 'ks-detail-sub', '');
  headText.appendChild(detailTitle);
  headText.appendChild(detailSub);

  const toastEl = el('div', 'ks-toast', '');
  toastEl.setAttribute('role', 'status');
  toastEl.setAttribute('aria-live', 'polite');

  detailHead.appendChild(headText);
  detailHead.appendChild(toastEl);

  const scrollArea = el('div', 'ks-scroll');
  detail.appendChild(detailHead);
  detail.appendChild(scrollArea);

  root.appendChild(sidebar);
  root.appendChild(detail);

  function showFeedback(message) {
    if (destroyed) return;
    if (toastTimer) clearTimeout(toastTimer);
    toastEl.textContent = `✓ ${message}`;
    toastEl.classList.add('is-visible');
    toastTimer = setTimeout(() => {
      toastEl.classList.remove('is-visible');
      toastTimer = null;
    }, 2400);
  }

  function makeSection(title, badgeText = null, badgeTone = 'accent') {
    const sec = el('section', 'ks-section');
    const head = el('div', 'ks-section-head');
    head.appendChild(el('div', 'ks-section-title', title));
    if (badgeText) {
      head.appendChild(el('span', `ks-pill is-${badgeTone}`, badgeText));
    }
    sec.appendChild(head);
    const group = el('div', 'ks-group');
    sec.appendChild(group);
    return { sec, group };
  }

  function syncRadioTabIndex(container, selector) {
    const items = [...container.querySelectorAll(selector)];
    const active = items.find((i) => i.getAttribute('aria-checked') === 'true') || items[0];
    items.forEach((i) => { i.tabIndex = i === active ? 0 : -1; });
  }

  function bindRadioGroupKeys(container, selector) {
    syncRadioTabIndex(container, selector);
    container.addEventListener('keydown', (e) => {
      const items = [...container.querySelectorAll(selector)];
      const idx = items.indexOf(e.target?.closest?.(selector));
      if (idx < 0 || items.length < 2) return;
      const map = { ArrowRight: (idx + 1) % items.length, ArrowDown: (idx + 1) % items.length, ArrowLeft: (idx - 1 + items.length) % items.length, ArrowUp: (idx - 1 + items.length) % items.length, Home: 0, End: items.length - 1 };
      if (e.key in map) { e.preventDefault(); items[map[e.key]].focus(); items[map[e.key]].click(); }
    });
  }

  function makeToggleRow(label, desc, checked, onChange) {
    const row = el('div', 'ks-row');
    const info = el('div', 'ks-row-info');
    info.appendChild(el('div', 'ks-row-label', label));
    if (desc) info.appendChild(el('div', 'ks-row-desc', desc));

    const sw = el('button', 'ks-switch');
    sw.type = 'button';
    sw.setAttribute('role', 'switch');
    sw.setAttribute('aria-label', label);
    sw.setAttribute('aria-checked', checked ? 'true' : 'false');
    sw.addEventListener('click', () => {
      const next = sw.getAttribute('aria-checked') !== 'true';
      sw.setAttribute('aria-checked', next ? 'true' : 'false');
      if (typeof onChange === 'function') onChange(next);
    });

    row.appendChild(info);
    row.appendChild(sw);
    return row;
  }

  function makeSegmentedRow(label, desc, options, activeVal, onSelect) {
    const row = el('div', 'ks-row');
    const info = el('div', 'ks-row-info');
    info.appendChild(el('div', 'ks-row-label', label));
    if (desc) info.appendChild(el('div', 'ks-row-desc', desc));

    const seg = el('div', 'ks-segmented');
    seg.setAttribute('role', 'radiogroup');
    seg.setAttribute('aria-label', label);

    for (const opt of options) {
      const btn = el('button', `ks-seg-btn${opt.value === activeVal ? ' is-active' : ''}`, opt.label);
      btn.type = 'button';
      btn.setAttribute('role', 'radio');
      btn.setAttribute('aria-checked', opt.value === activeVal ? 'true' : 'false');
      btn.addEventListener('click', () => {
        for (const sibling of seg.querySelectorAll('.ks-seg-btn')) {
          sibling.classList.remove('is-active');
          sibling.setAttribute('aria-checked', 'false');
        }
        btn.classList.add('is-active');
        btn.setAttribute('aria-checked', 'true');
        syncRadioTabIndex(seg, '.ks-seg-btn');
        if (typeof onSelect === 'function') onSelect(opt.value, opt.label);
      });
      seg.appendChild(btn);
    }
    bindRadioGroupKeys(seg, '.ks-seg-btn');

    row.appendChild(info);
    row.appendChild(seg);
    return row;
  }

  function makeInfoRow(label, desc, badgeText, tone = 'ok') {
    const row = el('div', 'ks-row');
    const info = el('div', 'ks-row-info');
    info.appendChild(el('div', 'ks-row-label', label));
    if (desc) info.appendChild(el('div', 'ks-row-desc', desc));
    row.appendChild(info);
    row.appendChild(el('span', `ks-pill is-${tone}`, badgeText));
    return row;
  }

  function makeSubsystemRow(sub, checked, onChange) {
    const row = el('div', 'ks-row');
    row.dataset.subsystem = sub.id;
    const info = el('div', 'ks-row-info');
    info.appendChild(el('div', 'ks-row-label', sub.name));
    if (sub.desc) info.appendChild(el('div', 'ks-row-desc', sub.desc));

    const controls = el('div', 'ks-row-controls');
    const pill = el(
      'span',
      `ks-pill is-${checked ? sub.tone : 'warn'}`,
      checked ? sub.activeLabel : sub.pausedLabel
    );

    const sw = el('button', 'ks-switch');
    sw.type = 'button';
    sw.setAttribute('role', 'switch');
    sw.setAttribute('aria-label', `${sub.name} subsystem`);
    sw.setAttribute('aria-checked', checked ? 'true' : 'false');
    sw.addEventListener('click', () => {
      const next = sw.getAttribute('aria-checked') !== 'true';
      sw.setAttribute('aria-checked', next ? 'true' : 'false');
      pill.textContent = next ? sub.activeLabel : sub.pausedLabel;
      pill.className = `ks-pill is-${next ? sub.tone : 'warn'}`;
      if (typeof onChange === 'function') onChange(next);
    });

    controls.appendChild(pill);
    controls.appendChild(sw);
    row.appendChild(info);
    row.appendChild(controls);
    return row;
  }

  function renderNav() {
    const restoreNavFocus = typeof document !== 'undefined' && nav.contains(document.activeElement);
    nav.innerHTML = '';
    const q = state.sidebarFilter;
    const matching = PANELS.filter((p) => {
      if (!q) return true;
      return (
        p.label.toLowerCase().includes(q) ||
        p.subtitle.toLowerCase().includes(q) ||
        p.keywords.includes(q)
      );
    });

    if (matching.length === 0) {
      const empty = el('div', 'ks-nav-empty', 'No matching settings');
      empty.setAttribute('role', 'status');
      nav.appendChild(empty);
      return;
    }

    let activeBtn = null;
    for (const panel of matching) {
      const isActive = state.activePanel === panel.id;
      const btn = el('button', `ks-nav-item${isActive ? ' is-active' : ''}`);
      btn.type = 'button';
      btn.dataset.panel = panel.id;
      if (isActive) {
        btn.setAttribute('aria-current', 'page');
        activeBtn = btn;
      }
      const iconBox = el('span', `ks-nav-icon tint-${panel.tint}`);
      iconBox.innerHTML = ICONS[panel.icon] || '';
      btn.appendChild(iconBox);
      btn.appendChild(el('span', '', panel.label));
      btn.addEventListener('click', () => {
        state.activePanel = panel.id;
        renderNav();
        renderPanel();
      });
      nav.appendChild(btn);
    }
    if (restoreNavFocus && activeBtn) activeBtn.focus();
  }

  function renderDisplayPanel() {
    const { sec: themeSec, group: themeGroup } = makeSection('Appearance & Theme');

    // Dark / Light / OLED visual theme cards
    const themeBlock = el('div', 'ks-theme-block');
    const themeInfo = el('div', 'ks-row-info');
    themeInfo.appendChild(el('div', 'ks-row-label', 'Theme Mode'));
    themeInfo.appendChild(el('div', 'ks-row-desc', 'Switch live between Dark, Light, and true-black OLED surfaces.'));
    themeBlock.appendChild(themeInfo);

    const themeCards = el('div', 'ks-theme-cards');
    themeCards.setAttribute('role', 'radiogroup');
    themeCards.setAttribute('aria-label', 'Theme Mode');
    for (const mode of THEME_MODES) {
      const isSelected = state.themeMode === mode.value;
      const card = el('button', `ks-theme-card${isSelected ? ' is-active' : ''}`);
      card.type = 'button';
      card.dataset.themeMode = mode.value;
      card.setAttribute('role', 'radio');
      card.setAttribute('aria-checked', isSelected ? 'true' : 'false');

      const thumb = el('div', `ks-theme-thumb is-${mode.value}`);
      thumb.innerHTML = `
        <div class="ks-thumb-dots"><span></span><span></span><span></span></div>
        <div class="ks-thumb-bars">
          <div class="ks-thumb-bar"></div>
          <div class="ks-thumb-bar is-accent"></div>
        </div>
      `;
      card.appendChild(thumb);
      card.appendChild(el('div', 'ks-theme-card-name', mode.label));
      card.appendChild(el('div', 'ks-theme-card-desc', mode.desc));

      card.addEventListener('click', () => {
        for (const sibling of themeCards.querySelectorAll('.ks-theme-card')) {
          sibling.classList.remove('is-active');
          sibling.setAttribute('aria-checked', 'false');
        }
        card.classList.add('is-active');
        card.setAttribute('aria-checked', 'true');
        syncRadioTabIndex(themeCards, '.ks-theme-card');
        applyThemeMode(mode.value, mode.label);
        for (const aBtn of themeGroup.querySelectorAll('.ks-accent-btn')) {
          const meta = getAccentMeta(aBtn.dataset.accentId);
          const dotEl = aBtn.querySelector('.ks-accent-dot');
          if (dotEl) dotEl.style.background = state.themeMode === 'light' ? meta.hex : meta.darkHex;
        }
      });
      themeCards.appendChild(card);
    }
    bindRadioGroupKeys(themeCards, '.ks-theme-card');
    themeBlock.appendChild(themeCards);
    themeGroup.appendChild(themeBlock);

    // 5 WCAG AA+ Accent swatches (Cyan, Indigo, Emerald, Amber, Rose)
    const accentRow = el('div', 'ks-accent-row');
    const accentHead = el('div', 'ks-accent-head');
    const accentInfo = el('div', 'ks-row-info');
    accentInfo.appendChild(el('div', 'ks-row-label', 'Accent Color'));
    accentInfo.appendChild(el('div', 'ks-row-desc', '8 WCAG AA+ highlight palettes tuned for Silk Aurora Dark and Daylight Glass.'));
    accentHead.appendChild(accentInfo);
    accentHead.appendChild(el('span', 'ks-pill is-ok', 'WCAG AA+'));
    accentRow.appendChild(accentHead);

    const accentGrid = el('div', 'ks-accent-grid');
    accentGrid.setAttribute('role', 'radiogroup');
    accentGrid.setAttribute('aria-label', 'Accent Color');
    for (const accent of WCAG_ACCENTS) {
      const isSelected = state.themeAccent === accent.id;
      const btn = el('button', `ks-accent-btn${isSelected ? ' is-active' : ''}`);
      btn.type = 'button';
      btn.dataset.accentId = accent.id;
      btn.setAttribute('role', 'radio');
      btn.setAttribute('aria-checked', isSelected ? 'true' : 'false');
      btn.setAttribute('aria-label', `${accent.label} accent`);
      const dot = el('span', 'ks-accent-dot');
      dot.style.background = state.themeMode === 'light' ? accent.hex : accent.darkHex;
      dot.setAttribute('aria-hidden', 'true');
      btn.appendChild(dot);
      btn.appendChild(el('span', '', accent.label));
      btn.addEventListener('click', () => {
        for (const sibling of accentGrid.querySelectorAll('.ks-accent-btn')) {
          sibling.classList.remove('is-active');
          sibling.setAttribute('aria-checked', 'false');
        }
        btn.classList.add('is-active');
        btn.setAttribute('aria-checked', 'true');
        syncRadioTabIndex(accentGrid, '.ks-accent-btn');
        applyThemeAccent(accent.id, accent.label);
      });
      accentGrid.appendChild(btn);
    }
    bindRadioGroupKeys(accentGrid, '.ks-accent-btn');
    accentRow.appendChild(accentGrid);
    themeGroup.appendChild(accentRow);

    // Eco-2G Zero-Blur Performance Toggle
    let blurRow = null;
    const ecoRow = makeToggleRow(
      'Eco-2G Zero-Blur',
      'Disable backdrop blur and switch to solid opaque surfaces for 2 GiB RAM and legacy GPUs.',
      state.ecoZeroBlur,
      (val) => {
        applyEcoZeroBlur(val);
        blurRow?.querySelector('.ks-switch')?.setAttribute('aria-checked', state.glassBlur && !state.ecoZeroBlur ? 'true' : 'false');
      }
    );
    themeGroup.appendChild(ecoRow);
    scrollArea.appendChild(themeSec);

    const { sec: glassSec, group: glassGroup } = makeSection('Display & Glass Pipeline');
    blurRow = makeToggleRow(
      'Translucent Backdrop Blur',
      'Enable translucent backdrop refraction across windows and dock when Eco-2G is off.',
      state.glassBlur && !state.ecoZeroBlur,
      (val) => {
        state.glassBlur = val;
        if (val && state.ecoZeroBlur) {
          state.ecoZeroBlur = false;
          writeStorage(STORAGE_KEYS.ecoZeroBlur, 'false');
          writeStorage(STORAGE_KEYS.ecoModeFlag, 'off');
          getKiraTheme()?.setFastGraphics?.(false);
          ecoRow.querySelector('.ks-switch')?.setAttribute('aria-checked', 'false');
          emitThemeChange();
        }
        writeStorage(STORAGE_KEYS.glassBlur, val ? 'on' : 'off');
        applyDocumentSettings();
        postJsonSafe('/api/glass/policy', { blur: val, opaque: state.glassOpaque });
        showFeedback(`Backdrop Blur ${val ? 'enabled' : 'disabled'}`);
      }
    );
    glassGroup.appendChild(blurRow);
    glassGroup.appendChild(
      makeToggleRow(
        'Opaque Surface Mode',
        'Increase surface opacity for maximum text legibility over busy wallpapers.',
        state.glassOpaque,
        (val) => {
          state.glassOpaque = val;
          writeStorage(STORAGE_KEYS.glassOpaque, val ? 'on' : 'off');
          applyDocumentSettings();
          postJsonSafe('/api/glass/policy', { opaque: val });
          showFeedback(`Opaque Surface ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    glassGroup.appendChild(
      makeSegmentedRow(
        'Adaptive Contrast Guard',
        'Enforce WCAG 2.2 AA (4.5:1) or AAA (7.0:1) contrast on chrome.',
        [
          { value: 'auto', label: 'Auto AA' },
          { value: 'aa', label: 'AA 4.5:1' },
          { value: 'aaa', label: 'High AAA' },
        ],
        state.glassGuard,
        (val, lbl) => {
          state.glassGuard = val;
          writeStorage(STORAGE_KEYS.glassGuard, val);
          applyDocumentSettings();
          postJsonSafe('/api/compositor/glass-guard', { mode: val });
          showFeedback(`Contrast Guard: ${lbl}`);
        }
      )
    );
    glassGroup.appendChild(
      makeSegmentedRow(
        'Color Gamut',
        'Wide-gamut Display P3 or standard sRGB color profile.',
        [
          { value: 'p3', label: 'Display P3' },
          { value: 'srgb', label: 'sRGB' },
        ],
        state.colorGamut,
        (val, lbl) => {
          state.colorGamut = val;
          writeStorage(STORAGE_KEYS.colorGamut, val);
          applyDocumentSettings();
          showFeedback(`Color Gamut: ${lbl}`);
        }
      )
    );
    glassGroup.appendChild(
      makeToggleRow(
        'True Tone',
        'Adapt white point subtly to ambient display lighting.',
        state.trueTone,
        (val) => {
          state.trueTone = val;
          writeStorage(STORAGE_KEYS.trueTone, val ? 'on' : 'off');
          applyDocumentSettings();
          showFeedback(`True Tone ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    scrollArea.appendChild(glassSec);

    const { sec: deskSec, group: deskGroup } = makeSection('Desktop & Motion');
    deskGroup.appendChild(
      makeToggleRow(
        'Dock Magnification',
        'Smooth parabolic icon magnification on pointer hover.',
        state.dockMagnification,
        (val) => {
          state.dockMagnification = val;
          writeStorage(STORAGE_KEYS.dockMagnification, val ? 'on' : 'off');
          applyDocumentSettings();
          showFeedback(`Dock Magnification ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    deskGroup.appendChild(
      makeToggleRow(
        'Stage Manager',
        'Group background apps along the left spatial strip.',
        state.stageManager,
        (val) => {
          state.stageManager = val;
          writeStorage(STORAGE_KEYS.stageManager, val ? 'on' : 'off');
          applyDocumentSettings();
          showFeedback(`Stage Manager ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    deskGroup.appendChild(
      makeToggleRow(
        'Reduce Motion',
        'Minimize spring animations and window transitions.',
        state.reducedMotion,
        (val) => {
          state.reducedMotion = val;
          writeStorage(STORAGE_KEYS.reducedMotion, val ? 'on' : 'off');
          applyDocumentSettings();
          showFeedback(`Reduced Motion ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    scrollArea.appendChild(deskSec);
  }

  function renderSubsystemsPanel() {
    const countHealthy = () =>
      CORE_SUBSYSTEMS.reduce((acc, sub) => acc + (state.subsystems[sub.id] ? 1 : 0), 0);
    const healthyCount = countHealthy();
    const totalCount = CORE_SUBSYSTEMS.length;
    const allHealthy = healthyCount === totalCount;

    const { sec: coreSec, group: coreGroup } = makeSection(
      'Core Subsystems',
      `${healthyCount}/${totalCount} Healthy`,
      allHealthy ? 'ok' : 'warn'
    );

    for (const sub of CORE_SUBSYSTEMS) {
      const enabled = Boolean(state.subsystems[sub.id]);
      coreGroup.appendChild(
        makeSubsystemRow(sub, enabled, (val) => {
          state.subsystems[sub.id] = val;
          writeStorage(sub.storageKey, val ? 'on' : 'off');
          const nextHealthy = countHealthy();
          const summaryPill = coreSec.querySelector('.ks-section-head .ks-pill');
          if (summaryPill) {
            summaryPill.textContent = `${nextHealthy}/${totalCount} Healthy`;
            summaryPill.className = `ks-pill is-${nextHealthy === totalCount ? 'ok' : 'warn'}`;
          }
          showFeedback(`${sub.name} ${val ? 'enabled' : 'paused'}`);
        })
      );
    }
    scrollArea.appendChild(coreSec);

    const { sec: diagSec, group: diagGroup } = makeSection('Platform Health Telemetry');
    diagGroup.appendChild(
      makeInfoRow(
        'Memory Protection (W^X)',
        'Strict Write-XOR-Execute enforcement across core binaries and runtime mappings.',
        state.live.securityWx,
        state.live.securityWx === 'W^X CLEAN' ? 'ok' : 'warn'
      )
    );
    diagGroup.appendChild(
      makeInfoRow(
        'KiraOS Doctor Health',
        'Kernel hardening, subsystem readiness, and supervisor integrity checks.',
        `Doctor ${state.live.doctorStatus}`,
        state.live.doctorStatus === 'PASS' ? 'ok' : 'warn'
      )
    );
    scrollArea.appendChild(diagSec);
  }

  function renderAudioPanel() {
    const { sec: pwSec, group: pwGroup } = makeSection('PipeWire Audio Engine');
    pwGroup.appendChild(
      makeSegmentedRow(
        'Audio Quantum Profile',
        'Tune PipeWire 48 kHz buffer size between ultra-low latency and battery efficiency.',
        [
          { value: 256, label: '256 · Gaming' },
          { value: 1024, label: '1024 · Normal' },
          { value: 2048, label: '2048 · Battery' },
        ],
        state.audioQuantum,
        (val, lbl) => {
          state.audioQuantum = val;
          writeStorage(STORAGE_KEYS.audioQuantum, val);
          const profile = val <= 256 ? 'gaming' : val >= 2048 ? 'battery' : 'normal';
          postJsonSafe('/api/compositor/quantum', { quantum: val, profile });
          showFeedback(`PipeWire Quantum: ${lbl}`);
        }
      )
    );
    pwGroup.appendChild(
      makeToggleRow(
        'Bluetooth Split-Route (A2DP + Host Mic)',
        'Keep high-fidelity A2DP/LC3 playback active while capturing from the host microphone.',
        state.audioSplitRoute,
        (val) => {
          state.audioSplitRoute = val;
          writeStorage(STORAGE_KEYS.audioSplitRoute, val ? 'on' : 'off');
          showFeedback(`Bluetooth Split-Route ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    scrollArea.appendChild(pwSec);

    const { sec: alertSec, group: alertGroup } = makeSection('System Sounds & Privacy');
    alertGroup.appendChild(
      makeToggleRow(
        'System Alert Chimes',
        'Play subtle spatial chimes for notifications and service alerts.',
        state.audioAlerts,
        (val) => {
          state.audioAlerts = val;
          writeStorage(STORAGE_KEYS.audioAlerts, val ? 'on' : 'off');
          showFeedback(`System Alerts ${val ? 'enabled' : 'muted'}`);
        }
      )
    );
    alertGroup.appendChild(
      makeToggleRow(
        'Top-Bar Microphone Privacy Dot',
        'Always display hardware-verified orange indicator when an app opens capture.',
        state.audioMicIndicator,
        (val) => {
          state.audioMicIndicator = val;
          writeStorage(STORAGE_KEYS.audioMicIndicator, val ? 'on' : 'off');
          showFeedback(`Mic Privacy Dot ${val ? 'enforced' : 'paused'}`);
        }
      )
    );
    scrollArea.appendChild(alertSec);
  }

  function renderSecurityPanel() {
    const diagBadge = state.privacyCrashReports ? 'Opt-In Crash Reports' : 'Local-Only Default';
    const { sec: privSec, group: privGroup } = makeSection(
      'Privacy-First Local Diagnostics',
      diagBadge,
      state.privacyCrashReports ? 'accent' : 'ok'
    );
    privGroup.appendChild(
      makeToggleRow(
        'Local-Only Diagnostics',
        'Default ON. Store health logs, fault traces, and diagnostics strictly on this device.',
        state.privacyLocalDiagnostics,
        (val) => {
          state.privacyLocalDiagnostics = val;
          writeStorage(STORAGE_KEYS.privacyLocalDiagnostics, val ? 'on' : 'off');
          postJsonSafe('/api/privacy/diagnostics', {
            localOnly: state.privacyLocalDiagnostics,
            optInCrashReports: state.privacyCrashReports,
          });
          showFeedback(`Local-Only Diagnostics ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    privGroup.appendChild(
      makeToggleRow(
        'Opt-In Crash Reports',
        'Default OFF (local-only). Anonymized crash bundles are shown for your approval before upload.',
        state.privacyCrashReports,
        (val) => {
          state.privacyCrashReports = val;
          writeStorage(STORAGE_KEYS.privacyCrashReports, val ? 'on' : 'off');
          updateSidebarDiagBadge();
          postJsonSafe('/api/privacy/diagnostics', {
            localOnly: state.privacyLocalDiagnostics,
            optInCrashReports: state.privacyCrashReports,
          });
          const privBadge = privSec.querySelector('.ks-pill');
          if (privBadge) {
            privBadge.textContent = val ? 'Opt-In Crash Reports' : 'Local-Only Default';
            privBadge.className = `ks-pill is-${val ? 'accent' : 'ok'}`;
          }
          showFeedback(`Opt-In Crash Reports ${val ? 'enabled' : 'off (local-only)'}`);
        }
      )
    );
    privGroup.appendChild(
      makeInfoRow(
        'Zero Silent Background Tracking',
        'No background telemetry beacons, advertising IDs, or silent analytics daemons.',
        'Guaranteed',
        'ok'
      )
    );
    scrollArea.appendChild(privSec);

    const { sec: sipSec, group: sipGroup } = makeSection('System Integrity Protection (SIP)');
    sipGroup.appendChild(
      makeInfoRow(
        'Memory Protection (W^X)',
        'Strict Write-XOR-Execute enforcement across core binaries and runtime mappings.',
        state.live.securityWx,
        state.live.securityWx === 'W^X CLEAN' ? 'ok' : 'warn'
      )
    );
    sipGroup.appendChild(
      makeInfoRow(
        'KiraOS Doctor Health',
        'Kernel hardening, BPF restrictions, and supervisor integrity checks.',
        `Doctor ${state.live.doctorStatus}`,
        state.live.doctorStatus === 'PASS' ? 'ok' : 'warn'
      )
    );
    sipGroup.appendChild(
      makeToggleRow(
        'Strict SIP Immutable System Partition',
        'Keep /system binaries read-only and verified via Ed25519 store signatures.',
        state.sipStrict,
        (val) => {
          state.sipStrict = val;
          writeStorage(STORAGE_KEYS.sipStrict, val ? 'on' : 'off');
          showFeedback(`SIP Strict Mode ${val ? 'enabled' : 'unlocked'}`);
        }
      )
    );
    sipGroup.appendChild(
      makeToggleRow(
        'Landlock ABI v4 Fail-Closed',
        'Refuse sandboxed network or PWA launches if kernel Landlock ABI < 4.',
        state.landlockFailClosed,
        (val) => {
          state.landlockFailClosed = val;
          writeStorage(STORAGE_KEYS.landlockFailClosed, val ? 'on' : 'off');
          showFeedback(`Landlock Fail-Closed ${val ? 'enabled' : 'relaxed'}`);
        }
      )
    );
    scrollArea.appendChild(sipSec);

    const { sec: ipcSec, group: ipcGroup } = makeSection('Kernel & IPC Hardening');
    ipcGroup.appendChild(makeInfoRow('Seccomp-BPF Syscall Filter', 'Blocks unsafe syscalls and io_uring privilege escalation.', 'Enforced', 'ok'));
    ipcGroup.appendChild(makeInfoRow('AF_UNIX 0600 + SO_PEERCRED', 'Owner-only local sockets with kernel UID authentication.', 'Verified', 'ok'));
    ipcGroup.appendChild(makeInfoRow('Ed25519 Package Store', 'Cryptographic verification with flock + O_NOFOLLOW protection.', 'Signed', 'accent'));
    scrollArea.appendChild(ipcSec);
  }

  function renderRuntimePanel() {
    const { sec: optSec, group: optGroup } = makeSection('Graphics & Execution Controls');
    optGroup.appendChild(
      makeInfoRow('Active Vulkan ICD', 'Primary GPU driver used for DXVK, Metal-VK, and native apps.', state.live.vulkanIcd, 'accent')
    );
    optGroup.appendChild(
      makeToggleRow(
        'Vulkan Shader Pre-Caching',
        'Pre-compile fossilize pipelines to eliminate first-frame shader stutter.',
        state.vulkanPreCache,
        (val) => {
          state.vulkanPreCache = val;
          writeStorage(STORAGE_KEYS.vulkanPreCache, val ? 'on' : 'off');
          showFeedback(`Shader Pre-Caching ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    optGroup.appendChild(
      makeToggleRow(
        'GameMode Auto-Boost',
        'Automatically switch CPU governor and PipeWire quantum when launching games.',
        state.gameModeAuto,
        (val) => {
          state.gameModeAuto = val;
          writeStorage(STORAGE_KEYS.gameModeAuto, val ? 'on' : 'off');
          showFeedback(`GameMode Auto-Boost ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    optGroup.appendChild(
      makeToggleRow(
        'Android APK ZIP-Slip Guard',
        'Validate Central Directory paths before mounting Waydroid APK packages.',
        state.apkZipSlipGuard,
        (val) => {
          state.apkZipSlipGuard = val;
          writeStorage(STORAGE_KEYS.apkZipSlipGuard, val ? 'on' : 'off');
          showFeedback(`APK ZIP-Slip Guard ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    optGroup.appendChild(
      makeToggleRow(
        'PWA Egress Containment',
        'Isolate each PWA in a dedicated profile with origin-scoped network rules.',
        state.pwaEgressContainment,
        (val) => {
          state.pwaEgressContainment = val;
          writeStorage(STORAGE_KEYS.pwaEgressContainment, val ? 'on' : 'off');
          showFeedback(`PWA Egress Containment ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    scrollArea.appendChild(optSec);

    const { sec: matrixSec, group: matrixGroup } = makeSection('Universal 6-OS Runtime Matrix');
    for (const rt of RUNTIMES_LIST) {
      matrixGroup.appendChild(makeInfoRow(rt.name, rt.detail, rt.badge, rt.tone));
    }
    scrollArea.appendChild(matrixSec);
  }

  function renderKiraAiPanel() {
    const { sec: aiSec, group: aiGroup } = makeSection('KiraAI & KiraMCP v2');
    aiGroup.appendChild(
      makeInfoRow(
        'KiraMCP v2 Daemon',
        'Local JSON-RPC tool bridge for system diagnostics, search, and automation.',
        state.live.aiOnline ? 'Online' : 'Standby',
        state.live.aiOnline ? 'ok' : 'accent'
      )
    );
    aiGroup.appendChild(
      makeToggleRow(
        'On-Device GGUF Inference',
        'Run local quantized models with zero external telemetry egress.',
        state.aiLocalGguf,
        (val) => {
          state.aiLocalGguf = val;
          writeStorage(STORAGE_KEYS.aiLocalGguf, val ? 'on' : 'off');
          showFeedback(`On-Device GGUF ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    aiGroup.appendChild(
      makeToggleRow(
        'Smart Clipboard Action Chips',
        'Offer context-aware local actions in Spotlight while skipping password managers.',
        state.aiClipboardChips,
        (val) => {
          state.aiClipboardChips = val;
          writeStorage(STORAGE_KEYS.aiClipboardChips, val ? 'on' : 'off');
          showFeedback(`Smart Clipboard Chips ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    aiGroup.appendChild(
      makeToggleRow(
        'Shell Secret Redaction Guard',
        'Automatically scrub tokens, keys, and credentials before passing logs to KiraAI.',
        state.aiShellRedact,
        (val) => {
          state.aiShellRedact = val;
          writeStorage(STORAGE_KEYS.aiShellRedact, val ? 'on' : 'off');
          showFeedback(`Secret Redaction Guard ${val ? 'enabled' : 'disabled'}`);
        }
      )
    );
    scrollArea.appendChild(aiSec);

    const { sec: toolsSec, group: toolsGroup } = makeSection(`Registered KiraMCP v2 Tools (${state.live.aiTools.length})`);
    const wrap = el('div', 'ks-chip-wrap');
    for (const name of state.live.aiTools) {
      wrap.appendChild(el('span', 'ks-chip', name));
    }
    toolsGroup.appendChild(wrap);
    scrollArea.appendChild(toolsSec);
  }

  function renderPanel() {
    const panel = PANELS.find((p) => p.id === state.activePanel) || PANELS[0];
    detailTitle.textContent = panel.label;
    detailSub.textContent = panel.subtitle;
    scrollArea.innerHTML = '';

    if (panel.id === 'display') renderDisplayPanel();
    else if (panel.id === 'subsystems') renderSubsystemsPanel();
    else if (panel.id === 'audio') renderAudioPanel();
    else if (panel.id === 'security') renderSecurityPanel();
    else if (panel.id === 'runtime') renderRuntimePanel();
    else if (panel.id === 'kiraai') renderKiraAiPanel();
  }

  async function hydrateLiveTelemetry() {
    const [secRes, docRes, statusRes, aiToolsRes, aiHealthRes] = await Promise.allSettled([
      getJsonSafe(safeApi, 'security', '/api/security'),
      getJsonSafe(safeApi, 'doctor', '/api/doctor'),
      getJsonSafe(safeApi, 'status', '/api/status'),
      getJsonSafe(safeApi, 'aiTools', '/api/ai/tools'),
      getJsonSafe(safeApi, 'aiHealth', '/api/ai/health'),
    ]);
    if (destroyed) return;

    const okObj = (r) => (r.status === 'fulfilled' && r.value && typeof r.value === 'object' ? r.value : null);
    const secVal = okObj(secRes);
    state.live.securityWx = secVal ? (secVal.wxClean !== false && Number(secVal.wxViolations ?? 0) === 0 ? 'W^X CLEAN' : 'W^X ALERT') : 'Unavailable';
    const docVal = okObj(docRes);
    state.live.doctorStatus = docVal ? (docVal.ok === false ? 'WARN' : String(docVal.status || 'PASS').toUpperCase()) : 'UNAVAILABLE';
    const stVal = okObj(statusRes);
    const pref = stVal && Array.isArray(stVal.icds) ? (stVal.icds.find((i) => i?.preferred) || stVal.icds[0]) : null;
    state.live.vulkanIcd = pref?.name ? `${pref.name} · Vulkan ${pref.apiVersion || '1.3'}` : 'Unavailable';
    const aiHealth = okObj(aiHealthRes);
    if (aiHealth) state.live.aiOnline = Boolean(aiHealth.online || aiHealth.ok || aiHealth.ready);
    const aiTools = okObj(aiToolsRes);
    if (aiTools && Array.isArray(aiTools.tools)) {
      const names = aiTools.tools.map((t) => (typeof t === 'string' ? t : t?.name)).filter(Boolean);
      if (names.length > 0) { state.live.aiTools = names; state.live.aiOnline = true; }
    }
    const focusInside = typeof document !== 'undefined' && scrollArea.contains(document.activeElement);
    if (['subsystems', 'security', 'runtime', 'kiraai'].includes(state.activePanel) && !focusInside) renderPanel();
  }

  updateSidebarDiagBadge();
  renderNav();
  renderPanel();
  hydrateLiveTelemetry();

  root.destroy = () => {
    destroyed = true;
    if (typeof window !== 'undefined') {
      window.removeEventListener('kira:theme-change', handleThemeChange);
    }
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
  };

  return root;
}

export default createSettingsApp;
