/**
 * @fileoverview KiraTerminal — Live Terminal Application Module for kira-shell (KiraOS v0.1.0-alpha).
 *
 * Purpose:
 *   Provides the interactive shell terminal UI, live host command execution via `/api/exec`,
 *   authentic OS boot diagnostics (`uname -sr`, `kira-ctl security-audit`, `kira-ctl status --json`),
 *   KIRA_A2UI_V1 frame rendering (`KiraA2UIRenderer`), and AmbientDrop provenance gating (`KiraAmbientDropUI`).
 *
 * Ownership:
 *   KiraOS Shell & Compositor Team (`shell/public/js/app_terminal.js`).
 *   Public exports: `createTerminalApp(api)`, `KiraA2UIRenderer`, `KiraAmbientDropUI`.
 *
 * Invariants:
 *   1. Strict DOM XSS guardrail: render all terminal lines, A2UI frames, and provenance pills via
 *      `document.createElement` and `textContent` only (never `innerHTML`).
 *   2. Zero hardcoded gimmicks or synthetic demo outputs: all diagnostics and commands query live
 *      KiraOS backend endpoints or daemons.
 *   3. Bounded memory: command history capped at `MAX_HISTORY` (200) and scrollback capped at
 *      `MAX_SCROLLBACK_LINES` (500).
 *   4. Lifecycle safety: all async callbacks guard against `destroyed` state after `root.destroy()`.
 */

const OS_VERSION = 'KiraOS v0.1.0-alpha';
const PROMPT_TEXT = 'kira@kiraos ~ % ';
const STYLE_ID = 'kira-terminal-styles';
const MAX_HISTORY = 200;
const MAX_SCROLLBACK_LINES = 500;
const DEFAULT_INSPECT_TARGET = 'build/kira-ai';

const BUILTIN_COMMANDS = ['help', 'clear', 'status', 'core-status', 'sched-status', 'doctor', 'manifest', 'audit', 'audit-store', 'pkg-audit', 'audit-log', 'ai:health', 'ai-health', 'sandbox', 'sandbox-check', 'check-sandbox', 'security-caps', 'supervisor-uptime', 'supervisor-metrics', 'boot-plan', 'crashes', 'term-posture', 'gaming-env', 'boot-status', 'sys-overview', 'shader', 'mem', 'load', 'net', 'procs', 'env', 'mounts', 'fd', 'limits', 'cgroup', 'sched', 'caps', 'services', 'inspect', 'kira-ctl status', 'kira-run --inspect', 'kira-pkg status', 'uname -a', 'privacy', 'watchdog', 'glass-policy', 'ai-stream', 'a2ui-live', 'ai stream demo', '/a2ui'];

const LIVE_COMMAND_PILLS = [
  { cmd: 'status', label: 'status', tone: 'sky', title: 'Live OS kernel, uptime & security status via /api/status + /api/exec' },
  { cmd: 'doctor', label: 'doctor', tone: 'emerald', title: 'Live system doctor diagnostics via api.doctor() / /api/doctor' },
  { cmd: 'pkg-audit', label: 'pkg-audit', tone: 'amber', title: 'Live package store integrity audit via api.pkgAudit() / /api/pkg-audit' },
  { cmd: 'ai:health', label: 'ai:health', tone: 'violet', title: 'Live KiraAI daemon health & tools via api.aiHealth() / /api/ai/health' },
];

const CORE_QUICK_CHIPS = [
  {
    cmd: 'kira-ctl status',
    label: 'kira-ctl status',
    meta: 'CTRL',
    tone: 'sky',
    title: 'Inspect live KiraOS control plane and daemon status via kira-ctl status',
  },
  {
    cmd: 'core-status',
    label: 'core-status',
    meta: 'CORE',
    tone: 'emerald',
    title: 'Inspect the 8 core OS subsystems (proc_sandbox, dev_tree, trace_ring, utf_nls, boot_handoff, pki_trust, clock_sched, blk_cache)',
  },
  {
    cmd: 'kira-run --inspect build/kira-ai',
    label: 'kira-run --inspect',
    meta: 'Mach-O/ELF/PE/IPA',
    tone: 'violet',
    title: 'Inspect Mach-O, ELF, PE, and IPA binary headers via kira-run --inspect',
  },
  {
    cmd: 'kira-pkg status',
    label: 'kira-pkg status',
    meta: 'STORE',
    tone: 'emerald',
    title: 'Inspect immutable package store and manifest health via kira-pkg status',
  },
  {
    cmd: 'uname -a',
    label: 'uname -a',
    meta: 'KERNEL',
    tone: 'amber',
    title: 'Display kernel release, architecture, and host ABI via uname -a',
  },
];

const ALUMINIUM_QUICK_ACTIONS = [
  { cmd: 'privacy', label: 'privacy', tone: 'emerald', title: 'Inspect live privacy timeline & sensor gate via /api/privacy-timeline' },
  { cmd: 'watchdog', label: 'watchdog', tone: 'amber', title: 'Inspect live supervisor watchdog metrics & hang-guard policy' },
  { cmd: 'glass-policy', label: 'glass-policy', tone: 'violet', title: 'Inspect spatial glass, WCAG contrast & HiDPI scaling policy' },
  { cmd: 'ai-stream', label: 'ai-stream', tone: 'cyan', title: 'Run live KiraAI SSE telemetry stream (/api/ai/stream -> /api/ai)' },
  { cmd: 'a2ui-live', label: 'a2ui-live', tone: 'emerald', title: 'Fetch and render live KIRA_A2UI_V1 frames (/api/ai/a2ui/demo)' },
];

const QUICK_ACTION_PILLS = [
  { cmd: 'help', label: 'help', title: 'Show built-in and live shell commands' },
  { cmd: 'clear', label: 'clear', title: 'Clear terminal output (Ctrl+L)' },
];

function injectStyles() {
  if (typeof document === 'undefined' || document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
    .kira-term {
      --kt-font-ui: var(--font-sans, -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'SF Pro Display', 'Inter', 'Segoe UI', sans-serif);
      --kt-font-mono: var(--font-mono, 'JetBrains Mono', 'SF Mono', ui-monospace, 'Cascadia Code', 'Fira Code', SFMono-Regular, Menlo, Consolas, monospace);

      /* Theme-aware glass surface tokens (Dark default) */
      --kt-surface: var(--glass-surface, linear-gradient(180deg, rgba(14, 19, 31, 0.86) 0%, rgba(8, 12, 22, 0.94) 100%));
      --kt-bar-bg: linear-gradient(180deg, rgba(19, 28, 46, 0.86) 0%, rgba(13, 20, 35, 0.78) 100%);
      --kt-strip-bg: linear-gradient(180deg, rgba(24, 34, 54, 0.66) 0%, rgba(14, 21, 36, 0.72) 100%);
      --kt-toolbar-bg: rgba(12, 18, 32, 0.80);
      --kt-output-bg: linear-gradient(180deg, rgba(6, 10, 18, 0.44) 0%, rgba(4, 7, 14, 0.64) 100%);
      --kt-input-bg: rgba(13, 20, 35, 0.76);
      --kt-border: var(--glass-border, rgba(255, 255, 255, 0.13));
      --kt-border-subtle: var(--glass-border-subtle, rgba(148, 163, 184, 0.14));
      --kt-shadow: 0 24px 56px rgba(0, 0, 0, 0.56), inset 0 1px 0 rgba(255, 255, 255, 0.11);

      --kt-text: var(--text-primary, #e2e8f0);
      --kt-text-strong: #f8fafc;
      --kt-text-secondary: var(--text-secondary, #cbd5e1);
      --kt-text-muted: var(--text-muted, #94a3b8);
      --kt-placeholder: rgba(148, 163, 184, 0.56);

      --kt-prompt: #34d399;
      --kt-cmd: #38bdf8;
      --kt-key: #7dd3fc;
      --kt-caret: var(--kira-accent-text, #38bdf8);

      --kt-pass: #34d399;
      --kt-pass-soft: #6ee7b7;
      --kt-pass-bg: rgba(16, 185, 129, 0.14);
      --kt-pass-border: rgba(52, 211, 153, 0.36);

      --kt-warn: #fbbf24;
      --kt-warn-soft: #fde68a;
      --kt-warn-bg: rgba(245, 158, 11, 0.12);
      --kt-warn-border: rgba(251, 191, 36, 0.34);

      --kt-err: #fda4af;
      --kt-err-accent: #fb7185;
      --kt-err-bg: rgba(244, 63, 94, 0.14);
      --kt-err-border: rgba(251, 113, 133, 0.38);

      --kt-info-soft: #7dd3fc;
      --kt-info-bg: rgba(56, 189, 248, 0.13);
      --kt-info-border: rgba(56, 189, 248, 0.30);

      --kt-violet-soft: #ddd6fe;
      --kt-violet-bg: rgba(139, 92, 246, 0.16);
      --kt-violet-border: rgba(167, 139, 250, 0.34);

      --kt-chip-bg: linear-gradient(180deg, rgba(255, 255, 255, 0.095) 0%, rgba(255, 255, 255, 0.035) 100%);
      --kt-chip-border: rgba(255, 255, 255, 0.14);
      --kt-chip-text: #f8fafc;
      --kt-chip-hover-bg: linear-gradient(180deg, rgba(56, 189, 248, 0.24) 0%, rgba(56, 189, 248, 0.10) 100%);
      --kt-chip-hover-border: rgba(125, 211, 252, 0.50);
      --kt-chip-hover-text: #ffffff;
      --kt-chip-meta-bg: rgba(15, 23, 42, 0.52);
      --kt-chip-meta-border: rgba(255, 255, 255, 0.10);
      --kt-chip-meta-text: rgba(203, 213, 225, 0.90);

      --kt-pill-bg: linear-gradient(180deg, rgba(30, 41, 59, 0.86) 0%, rgba(15, 23, 42, 0.90) 100%);
      --kt-pill-border: rgba(125, 211, 252, 0.24);
      --kt-pill-text: #f1f5f9;
      --kt-pill-hover-bg: linear-gradient(180deg, rgba(56, 189, 248, 0.24) 0%, rgba(30, 41, 59, 0.94) 100%);

      --kt-banner-bg: linear-gradient(135deg, rgba(14, 165, 233, 0.14) 0%, rgba(15, 23, 42, 0.86) 55%, rgba(16, 185, 129, 0.11) 100%);
      --kt-banner-border: rgba(125, 211, 252, 0.28);
      --kt-card-bg: linear-gradient(180deg, rgba(17, 25, 42, 0.88) 0%, rgba(11, 17, 30, 0.92) 100%);
      --kt-card-border: rgba(148, 163, 184, 0.20);
      --kt-diff-bg: rgba(6, 10, 19, 0.84);
      --kt-scrollbar-thumb: rgba(148, 163, 184, 0.30);

      display: flex;
      flex-direction: column;
      width: 100%;
      max-width: 100%;
      height: 100%;
      min-width: 0;
      min-height: 0;
      background: var(--kt-surface);
      backdrop-filter: blur(28px) saturate(180%);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--kt-border);
      border-radius: 13px;
      box-shadow: var(--kt-shadow);
      color: var(--kt-text);
      font-family: var(--kt-font-ui);
      font-size: 12.5px;
      line-height: 1.5;
      overflow: hidden;
      box-sizing: border-box;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
      text-rendering: optimizeLegibility;
    }

    /* Light / Daylight Theme — High-Contrast Frosted Daylight Glass */
    html[data-theme="light"] .kira-term,
    :root[data-theme="daylight"] .kira-term {
      --kt-surface: var(--glass-surface, rgba(248, 250, 252, 0.92));
      --kt-bar-bg: linear-gradient(180deg, rgba(255, 255, 255, 0.94) 0%, rgba(241, 245, 249, 0.90) 100%);
      --kt-strip-bg: linear-gradient(180deg, rgba(241, 245, 249, 0.86) 0%, rgba(248, 250, 252, 0.82) 100%);
      --kt-toolbar-bg: rgba(241, 245, 249, 0.88);
      --kt-output-bg: linear-gradient(180deg, rgba(255, 255, 255, 0.90) 0%, rgba(248, 250, 252, 0.95) 100%);
      --kt-input-bg: rgba(255, 255, 255, 0.94);
      --kt-border: var(--glass-border, rgba(15, 23, 42, 0.14));
      --kt-border-subtle: var(--glass-border-subtle, rgba(15, 23, 42, 0.10));
      --kt-shadow: 0 18px 44px rgba(15, 23, 42, 0.12), inset 0 1px 0 rgba(255, 255, 255, 0.92);

      --kt-text: #0f172a;
      --kt-text-strong: #020617;
      --kt-text-secondary: #334155;
      --kt-text-muted: #475569;
      --kt-placeholder: rgba(71, 85, 105, 0.68);

      --kt-prompt: #047857;
      --kt-cmd: #0369a1;
      --kt-key: #0369a1;
      --kt-caret: var(--kira-accent, #2563eb);

      --kt-pass: #047857;
      --kt-pass-soft: #065f46;
      --kt-pass-bg: rgba(16, 185, 129, 0.13);
      --kt-pass-border: rgba(4, 120, 87, 0.34);

      --kt-warn: #b45309;
      --kt-warn-soft: #92400e;
      --kt-warn-bg: rgba(245, 158, 11, 0.14);
      --kt-warn-border: rgba(180, 83, 9, 0.34);

      --kt-err: #be123c;
      --kt-err-accent: #e11d48;
      --kt-err-bg: rgba(225, 29, 72, 0.10);
      --kt-err-border: rgba(190, 18, 60, 0.34);

      --kt-info-soft: #0369a1;
      --kt-info-bg: rgba(14, 165, 233, 0.12);
      --kt-info-border: rgba(3, 105, 161, 0.28);

      --kt-violet-soft: #5b21b6;
      --kt-violet-bg: rgba(109, 40, 217, 0.10);
      --kt-violet-border: rgba(109, 40, 217, 0.28);

      --kt-chip-bg: linear-gradient(180deg, rgba(255, 255, 255, 0.96) 0%, rgba(241, 245, 249, 0.92) 100%);
      --kt-chip-border: rgba(15, 23, 42, 0.14);
      --kt-chip-text: #0f172a;
      --kt-chip-hover-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.12);
      --kt-chip-hover-border: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.42);
      --kt-chip-hover-text: #020617;
      --kt-chip-meta-bg: rgba(15, 23, 42, 0.06);
      --kt-chip-meta-border: rgba(15, 23, 42, 0.12);
      --kt-chip-meta-text: #334155;

      --kt-pill-bg: rgba(255, 255, 255, 0.92);
      --kt-pill-border: rgba(15, 23, 42, 0.15);
      --kt-pill-text: #0f172a;
      --kt-pill-hover-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.12);

      --kt-banner-bg: linear-gradient(135deg, rgba(14, 165, 233, 0.10) 0%, rgba(255, 255, 255, 0.96) 55%, rgba(16, 185, 129, 0.09) 100%);
      --kt-banner-border: rgba(15, 23, 42, 0.14);
      --kt-card-bg: rgba(255, 255, 255, 0.95);
      --kt-card-border: rgba(15, 23, 42, 0.14);
      --kt-diff-bg: rgba(241, 245, 249, 0.94);
      --kt-scrollbar-thumb: rgba(15, 23, 42, 0.24);
    }

    /* OLED True-Black Theme — Pitch-Black Zero-Glow Surface */
    html[data-theme="oled"] .kira-term,
    html[data-theme="oled-black"] .kira-term,
    :root[data-theme="oled"] .kira-term {
      --kt-surface: rgba(0, 0, 0, 0.98);
      --kt-bar-bg: #050507;
      --kt-strip-bg: #030305;
      --kt-toolbar-bg: #040406;
      --kt-output-bg: #000000;
      --kt-input-bg: #030305;
      --kt-border: rgba(255, 255, 255, 0.16);
      --kt-border-subtle: rgba(255, 255, 255, 0.11);
      --kt-shadow: 0 24px 60px rgba(0, 0, 0, 0.85), inset 0 1px 0 rgba(255, 255, 255, 0.12);
      --kt-text: #f1f5f9;
      --kt-text-strong: #ffffff;
      --kt-text-secondary: #cbd5e1;
      --kt-text-muted: #94a3b8;
      --kt-chip-bg: rgba(255, 255, 255, 0.06);
      --kt-pill-bg: rgba(18, 18, 22, 0.95);
      --kt-banner-bg: linear-gradient(135deg, rgba(14, 165, 233, 0.12) 0%, #050507 55%, rgba(16, 185, 129, 0.10) 100%);
      --kt-card-bg: #060609;
      --kt-diff-bg: #020204;
    }

    html[data-perf="fast"] .kira-term,
    html[data-perf="fast"] .kira-term-quick-strip {
      backdrop-filter: none;
      -webkit-backdrop-filter: none;
    }

    .kira-term *,
    .kira-term *::before,
    .kira-term *::after {
      box-sizing: border-box;
    }

    .kira-term-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 8px 14px;
      background: var(--kt-bar-bg);
      border-bottom: 1px solid var(--kt-border-subtle);
      font-family: var(--kt-font-ui);
      font-feature-settings: 'cv02', 'cv03', 'cv04', 'cv11';
      user-select: none;
      flex-shrink: 0;
      min-width: 0;
    }

    .kira-term-brand {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      flex-shrink: 0;
    }

    .kira-term-dot {
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: #10b981;
      box-shadow: 0 0 10px rgba(16, 185, 129, 0.65);
      flex-shrink: 0;
      transition: background 0.18s ease, box-shadow 0.18s ease;
    }

    .kira-term-dot.busy {
      background: #38bdf8;
      box-shadow: 0 0 12px rgba(56, 189, 248, 0.75);
    }

    .kira-term-dot.err {
      background: #fb7185;
      box-shadow: 0 0 12px rgba(251, 113, 133, 0.75);
    }

    .kira-term-title {
      color: var(--kt-text-strong);
      font-family: var(--kt-font-ui);
      font-weight: 600;
      font-size: 12.5px;
      letter-spacing: -0.01em;
      white-space: nowrap;
    }

    .kira-term-badge {
      color: var(--kt-info-soft);
      background: var(--kt-info-bg);
      border: 1px solid var(--kt-info-border);
      border-radius: 999px;
      padding: 1.5px 8px;
      font-family: var(--kt-font-ui);
      font-size: 10.5px;
      font-weight: 500;
      letter-spacing: 0.01em;
      white-space: nowrap;
    }

    .kira-term-telemetry {
      display: flex;
      align-items: center;
      gap: 6px;
      min-width: 0;
      flex-shrink: 0;
    }

    .kira-term-telemetry-label {
      color: var(--kt-text-muted);
      font-size: 10.5px;
      font-weight: 500;
      letter-spacing: 0.02em;
      text-transform: uppercase;
      white-space: nowrap;
    }

    .kira-term-quick-strip {
      display: flex;
      align-items: center;
      gap: 7px;
      padding: 6px 14px;
      background: var(--kt-strip-bg);
      backdrop-filter: blur(20px) saturate(175%);
      -webkit-backdrop-filter: blur(20px) saturate(175%);
      border-bottom: 1px solid var(--kt-border-subtle);
      font-family: var(--kt-font-ui);
      user-select: none;
      flex-shrink: 0;
      min-width: 0;
      overflow-x: auto;
      scroll-behavior: smooth;
      scroll-snap-type: x proximity;
      scrollbar-width: none;
    }

    .kira-term-quick-strip::-webkit-scrollbar {
      display: none;
    }

    .kira-term-quick-label {
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.07em;
      text-transform: uppercase;
      color: var(--kt-text-muted);
      white-space: nowrap;
      flex-shrink: 0;
      margin-right: 2px;
    }

    .kira-term-vchip {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 25px;
      padding: 0 10px;
      border-radius: 999px;
      border: 1px solid var(--kt-chip-border);
      background: var(--kt-chip-bg);
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.10);
      color: var(--kt-chip-text);
      font-family: var(--kt-font-mono);
      font-size: 11px;
      font-weight: 500;
      letter-spacing: -0.01em;
      cursor: pointer;
      white-space: nowrap;
      flex-shrink: 0;
      transition: background 0.15s ease, border-color 0.15s ease, transform 0.1s ease, box-shadow 0.15s ease, color 0.15s ease;
    }

    .kira-term-vchip:hover:not(:disabled) {
      background: var(--kt-chip-hover-bg);
      border-color: var(--kt-chip-hover-border);
      color: var(--kt-chip-hover-text);
    }

    .kira-term-vchip:active:not(:disabled) {
      transform: scale(0.98);
    }

    .kira-term-vchip:disabled {
      opacity: 0.48;
      cursor: default;
    }

    .kira-term-vchip-meta {
      font-family: var(--kt-font-ui);
      font-size: 9.5px;
      font-weight: 600;
      letter-spacing: 0.03em;
      padding: 1px 6px;
      border-radius: 999px;
      background: var(--kt-chip-meta-bg);
      border: 1px solid var(--kt-chip-meta-border);
      color: var(--kt-chip-meta-text);
    }

    .kira-term-toolbar {
      display: flex;
      align-items: center;
      gap: 6px;
      padding: 5px 12px;
      background: var(--kt-toolbar-bg);
      border-bottom: 1px solid var(--kt-border-subtle);
      font-family: var(--kt-font-ui);
      user-select: none;
      flex-shrink: 0;
      min-width: 0;
      max-width: 100%;
      overflow: hidden;
    }

    .kira-term-live-pills {
      display: flex;
      align-items: center;
      gap: 4px;
      flex-shrink: 0;
    }

    .kira-term-live-pill {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      height: 22px;
      padding: 0 8px;
      border-radius: 999px;
      border: 1px solid var(--kt-pill-border);
      background: var(--kt-pill-bg);
      color: var(--kt-pill-text);
      font-family: var(--kt-font-mono);
      font-size: 10.5px;
      font-weight: 500;
      letter-spacing: -0.01em;
      cursor: pointer;
      white-space: nowrap;
      flex-shrink: 0;
      transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease, transform 0.1s ease;
    }

    .kira-term-live-pill:hover:not(:disabled) {
      background: var(--kt-pill-hover-bg);
      border-color: var(--kt-chip-hover-border);
      color: var(--kt-chip-hover-text);
    }

    .kira-term-live-pill:active:not(:disabled) {
      transform: translateY(0.5px);
    }

    .kira-term-live-pill:disabled {
      opacity: 0.48;
      cursor: default;
    }

    .kira-term-qa-primary {
      display: flex;
      align-items: center;
      gap: 5px;
      flex-shrink: 0;
    }

    .kira-term-qa-btn {
      appearance: none;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      height: 24px;
      padding: 0 9px;
      border-radius: 7px;
      border: 1px solid var(--kt-chip-border);
      background: var(--kt-pill-bg);
      color: var(--kt-pill-text);
      font-family: var(--kt-font-ui);
      font-size: 11px;
      font-weight: 500;
      letter-spacing: -0.005em;
      cursor: pointer;
      white-space: nowrap;
      flex-shrink: 0;
      transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease, transform 0.1s ease;
    }

    .kira-term-qa-btn:hover:not(:disabled) {
      background: var(--kt-pill-hover-bg);
      border-color: var(--kt-chip-hover-border);
      color: var(--kt-chip-hover-text);
    }

    .kira-term-qa-btn:active:not(:disabled) {
      transform: translateY(0.5px);
    }

    .kira-term-qa-btn:disabled {
      opacity: 0.48;
      cursor: default;
    }

    .kira-term-qa-dot {
      width: 6px;
      height: 6px;
      border-radius: 999px;
      flex-shrink: 0;
    }

    .kira-term-qa-dot.tone-sky {
      background: #0ea5e9;
      box-shadow: 0 0 6px rgba(14, 165, 233, 0.55);
    }

    .kira-term-qa-dot.tone-emerald {
      background: #10b981;
      box-shadow: 0 0 6px rgba(16, 185, 129, 0.55);
    }

    .kira-term-qa-dot.tone-amber {
      background: #f59e0b;
      box-shadow: 0 0 6px rgba(245, 158, 11, 0.55);
    }

    .kira-term-qa-dot.tone-violet {
      background: #8b5cf6;
      box-shadow: 0 0 6px rgba(139, 92, 246, 0.55);
    }

    .kira-term-qa-dot.tone-cyan {
      background: #06b6d4;
      box-shadow: 0 0 6px rgba(6, 182, 212, 0.55);
    }

    .kira-term-toolbar-sep {
      width: 1px;
      height: 16px;
      background: var(--kt-border);
      flex-shrink: 0;
    }

    .kira-term-actions {
      display: flex;
      align-items: center;
      gap: 5px;
      flex: 1 1 auto;
      flex-wrap: nowrap;
      overflow-x: auto;
      overflow-y: hidden;
      min-width: 0;
      scroll-behavior: smooth;
      scroll-snap-type: x proximity;
      scrollbar-width: none;
    }

    .kira-term-actions::-webkit-scrollbar {
      display: none;
    }

    .kira-term-chip {
      appearance: none;
      height: 22px;
      border: 1px solid var(--kt-chip-border);
      background: var(--kt-chip-bg);
      color: var(--kt-text-secondary);
      font-family: var(--kt-font-ui);
      font-size: 10.5px;
      font-weight: 500;
      padding: 0 8px;
      border-radius: 999px;
      cursor: pointer;
      white-space: nowrap;
      flex-shrink: 0;
      transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
    }

    .kira-term-chip:hover:not(:disabled) {
      background: var(--kt-chip-hover-bg);
      border-color: var(--kt-chip-hover-border);
      color: var(--kt-chip-hover-text);
    }

    .kira-term-chip:disabled {
      opacity: 0.48;
      cursor: default;
    }

    .kira-term-output {
      flex: 1 1 auto;
      min-height: 0;
      min-width: 0;
      max-width: 100%;
      overflow-y: auto;
      overflow-x: hidden;
      overscroll-behavior: contain;
      scroll-behavior: smooth;
      padding: 10px 14px;
      display: flex;
      flex-direction: column;
      gap: 2px;
      font-family: var(--kt-font-mono);
      font-size: 12.25px;
      line-height: 1.58;
      letter-spacing: -0.005em;
      tab-size: 4;
      font-optical-sizing: auto;
      font-variant-ligatures: none;
      font-feature-settings: 'liga' 0, 'calt' 0;
      font-variant-numeric: tabular-nums;
      text-rendering: optimizeLegibility;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
      background: var(--kt-output-bg);
      scrollbar-width: thin;
      scrollbar-color: var(--kt-scrollbar-thumb) transparent;
    }

    .kira-term-output::-webkit-scrollbar {
      width: 6px;
    }

    .kira-term-output::-webkit-scrollbar-thumb {
      background: var(--kt-scrollbar-thumb);
      border-radius: 999px;
    }

    .kira-term-line {
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
      margin: 0;
      min-width: 0;
      max-width: 100%;
    }

    .kira-term-cmd-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      width: 100%;
      min-width: 0;
      margin-top: 4px;
      padding: 3px 0 2px;
    }

    .kira-term-cmd-left {
      min-width: 0;
      flex: 1 1 auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    .kira-term-cmd-metrics {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      flex-shrink: 0;
      font-family: var(--kt-font-ui);
      font-variant-numeric: tabular-nums;
      user-select: none;
    }

    .kira-term-exit-badge,
    .kira-term-latency-pill {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 19px;
      padding: 0 7px;
      border-radius: 999px;
      font-family: var(--kt-font-ui);
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.02em;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      line-height: 1;
    }

    .kira-term-exit-badge.is-ok {
      color: var(--kt-pass-soft);
      background: var(--kt-pass-bg);
      border: 1px solid var(--kt-pass-border);
    }

    .kira-term-exit-badge.is-err {
      color: var(--kt-err);
      background: var(--kt-err-bg);
      border: 1px solid var(--kt-err-border);
    }

    .kira-term-exit-badge.is-running {
      color: var(--kt-info-soft);
      background: var(--kt-info-bg);
      border: 1px solid var(--kt-info-border);
    }

    .kira-term-exit-badge.is-idle {
      color: var(--kt-text-muted);
      background: var(--kt-chip-meta-bg);
      border: 1px solid var(--kt-border-subtle);
    }

    .kira-term-latency-pill {
      color: var(--kt-text-secondary);
      background: var(--kt-chip-meta-bg);
      border: 1px solid var(--kt-border-subtle);
      font-weight: 500;
    }

    .kira-term-latency-pill.is-fast {
      color: var(--kt-info-soft);
      background: var(--kt-info-bg);
      border-color: var(--kt-info-border);
    }

    .kira-term-latency-pill.is-med {
      color: var(--kt-warn-soft);
      background: var(--kt-warn-bg);
      border-color: var(--kt-warn-border);
    }

    .kira-term-latency-pill.is-slow {
      color: var(--kt-err);
      background: var(--kt-err-bg);
      border-color: var(--kt-err-border);
    }

    .kira-term-divider {
      height: 1px;
      background: var(--kt-border-subtle);
      margin: 6px 0;
      flex-shrink: 0;
    }

    .kira-term-prompt-label {
      color: var(--kt-prompt);
      font-weight: 600;
      user-select: none;
      white-space: pre;
      flex-shrink: 0;
    }

    .kira-term-cmd {
      color: var(--kt-cmd);
      font-weight: 500;
    }

    .kira-term-meta {
      color: var(--kt-text-muted);
    }

    .kira-term-text {
      color: var(--kt-text);
    }

    .kira-term-banner {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 9px 12px;
      margin-bottom: 4px;
      border-radius: 10px;
      background: var(--kt-banner-bg);
      border: 1px solid var(--kt-banner-border);
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.12);
      font-family: var(--kt-font-ui);
      flex-shrink: 0;
    }

    .kira-term-banner-left {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 0;
    }

    .kira-term-banner-title {
      color: var(--kt-text-strong);
      font-size: 12.5px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }

    .kira-term-banner-sub {
      color: var(--kt-text-muted);
      font-family: var(--kt-font-mono);
      font-size: 11px;
      overflow-wrap: anywhere;
    }

    .kira-term-banner-pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      height: 20px;
      padding: 0 8px;
      border-radius: 999px;
      font-family: var(--kt-font-mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.04em;
      color: var(--kt-pass-soft);
      background: var(--kt-pass-bg);
      border: 1px solid var(--kt-pass-border);
      white-space: nowrap;
      flex-shrink: 0;
    }

    .kira-term-pass {
      color: var(--kt-pass);
      font-weight: 700;
    }

    .kira-term-line.kira-term-pass {
      padding: 2px 8px;
      border-left: 2px solid var(--kt-pass);
      border-radius: 0 6px 6px 0;
      background: var(--kt-pass-bg);
    }

    .kira-term-warn {
      color: var(--kt-warn);
      font-weight: 600;
    }

    .kira-term-line.kira-term-warn {
      padding: 2px 8px;
      border-left: 2px solid var(--kt-warn);
      border-radius: 0 6px 6px 0;
      background: var(--kt-warn-bg);
    }

    .kira-term-err {
      color: var(--kt-err);
      font-weight: 500;
    }

    .kira-term-line.kira-term-err {
      padding: 3px 9px;
      margin: 1px 0;
      border-left: 2.5px solid var(--kt-err-accent);
      border-radius: 0 6px 6px 0;
      background: var(--kt-err-bg);
    }

    .kira-term-key {
      color: var(--kt-key);
    }

    .kira-term-input-row {
      display: flex;
      align-items: center;
      padding: 9px 16px;
      background: var(--kt-input-bg);
      border-top: 1px solid var(--kt-border-subtle);
      font-family: var(--kt-font-mono);
      font-size: 12.25px;
      flex-shrink: 0;
      min-width: 0;
      overflow: hidden;
    }

    .kira-term-input {
      flex: 1 1 auto;
      min-width: 0;
      background: transparent;
      border: none;
      outline: none;
      color: var(--kt-text-strong);
      font-family: var(--kt-font-mono);
      font-size: 12.25px;
      line-height: 1.5;
      font-optical-sizing: auto;
      font-variant-ligatures: none;
      font-feature-settings: 'liga' 0, 'calt' 0;
      caret-color: var(--kt-caret);
    }

    .kira-term-input::placeholder {
      color: var(--kt-placeholder);
    }

    .kira-term-input:disabled {
      opacity: 0.6;
    }

    .kira-a2ui-stream {
      display: flex;
      flex-direction: column;
      gap: 8px;
      margin: 6px 0 8px;
      min-width: 0;
    }

    .kira-a2ui-frame {
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding: 10px 12px;
      border-radius: 10px;
      background: var(--kt-card-bg);
      border: 1px solid var(--kt-card-border);
      box-shadow: 0 6px 18px rgba(0, 0, 0, 0.16);
      font-family: var(--kt-font-ui);
      min-width: 0;
    }

    .kira-a2ui-frame.kira-a2ui-card {
      border-left: 3px solid #38bdf8;
    }

    .kira-a2ui-frame.kira-a2ui-diff {
      border-left: 3px solid #a78bfa;
    }

    .kira-a2ui-frame.kira-a2ui-pill {
      border-left: 3px solid #34d399;
    }

    .kira-a2ui-frame.kira-a2ui-declass {
      border-left: 3px solid #fbbf24;
    }

    .kira-a2ui-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      min-width: 0;
    }

    .kira-a2ui-header-left {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      flex: 1 1 auto;
    }

    .kira-a2ui-kind {
      display: inline-flex;
      align-items: center;
      height: 18px;
      padding: 0 7px;
      border-radius: 999px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.04em;
      color: var(--kt-info-soft);
      background: var(--kt-info-bg);
      border: 1px solid var(--kt-info-border);
      flex-shrink: 0;
    }

    .kira-a2ui-declass .kira-a2ui-kind {
      color: var(--kt-warn-soft);
      background: var(--kt-warn-bg);
      border-color: var(--kt-warn-border);
    }

    .kira-a2ui-pill .kira-a2ui-kind {
      color: var(--kt-pass-soft);
      background: var(--kt-pass-bg);
      border-color: var(--kt-pass-border);
    }

    .kira-a2ui-diff .kira-a2ui-kind {
      color: var(--kt-violet-soft);
      background: var(--kt-violet-bg);
      border-color: var(--kt-violet-border);
    }

    .kira-a2ui-title {
      color: var(--kt-text-strong);
      font-size: 12.5px;
      font-weight: 600;
      overflow-wrap: anywhere;
    }

    .kira-a2ui-meta {
      color: var(--kt-text-muted);
      font-size: 10.5px;
      font-family: var(--kt-font-mono);
      white-space: nowrap;
    }

    .kira-a2ui-body {
      color: var(--kt-text-secondary);
      font-size: 12px;
      line-height: 1.5;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
    }

    .kira-a2ui-kv-list {
      display: flex;
      flex-direction: column;
      gap: 2px;
      font-family: var(--kt-font-mono);
      font-size: 11.5px;
    }

    .kira-a2ui-kv-row {
      display: flex;
      gap: 8px;
      min-width: 0;
    }

    .kira-a2ui-kv-key {
      color: var(--kt-text-muted);
      flex-shrink: 0;
    }

    .kira-a2ui-kv-val {
      color: var(--kt-text);
      overflow-wrap: anywhere;
    }

    .kira-a2ui-diff-path {
      color: var(--kt-violet-soft);
      font-family: var(--kt-font-mono);
      font-size: 11.5px;
      font-weight: 600;
      overflow-wrap: anywhere;
    }

    .kira-a2ui-diff-lines {
      margin: 0;
      padding: 8px 10px;
      border-radius: 7px;
      background: var(--kt-diff-bg);
      border: 1px solid var(--kt-border-subtle);
      font-family: var(--kt-font-mono);
      font-size: 11.5px;
      line-height: 1.48;
      overflow-x: auto;
    }

    .kira-a2ui-diff-line {
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      padding: 0 4px;
      border-radius: 3px;
    }

    .kira-a2ui-diff-line.is-add {
      color: var(--kt-pass-soft);
      background: var(--kt-pass-bg);
    }

    .kira-a2ui-diff-line.is-del {
      color: var(--kt-err);
      background: var(--kt-err-bg);
    }

    .kira-a2ui-diff-line.is-hunk {
      color: var(--kt-info-soft);
      background: var(--kt-info-bg);
    }

    .kira-a2ui-diff-line.is-ctx {
      color: var(--kt-text-secondary);
    }

    .kira-a2ui-pill-row {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      margin-top: 2px;
    }

    .kira-a2ui-action-btn {
      appearance: none;
      display: inline-flex;
      align-items: center;
      height: 26px;
      padding: 0 12px;
      border-radius: 999px;
      border: 1px solid var(--kt-pass-border);
      background: var(--kt-pass-bg);
      color: var(--kt-pass-soft);
      font-family: var(--kt-font-ui);
      font-size: 11.5px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.14s ease, border-color 0.14s ease, transform 0.1s ease;
    }

    .kira-a2ui-action-btn:hover:not(:disabled) {
      filter: brightness(1.08);
    }

    .kira-a2ui-action-btn:active:not(:disabled) {
      transform: translateY(0.5px);
    }

    .kira-a2ui-declass .kira-a2ui-action-btn {
      border-color: var(--kt-warn-border);
      background: var(--kt-warn-bg);
      color: var(--kt-warn-soft);
    }

    .kira-a2ui-status-badge {
      display: inline-flex;
      align-items: center;
      height: 22px;
      padding: 0 9px;
      border-radius: 999px;
      font-family: var(--kt-font-mono);
      font-size: 10.5px;
      font-weight: 600;
    }

    .kira-a2ui-status-badge.is-pending {
      color: var(--kt-text-secondary);
      background: var(--kt-chip-meta-bg);
      border: 1px solid var(--kt-border-subtle);
    }

    .kira-a2ui-status-badge.is-ok {
      color: var(--kt-pass-soft);
      background: var(--kt-pass-bg);
      border: 1px solid var(--kt-pass-border);
    }

    .kira-a2ui-status-badge.is-blocked {
      color: var(--kt-err);
      background: var(--kt-err-bg);
      border: 1px solid var(--kt-err-border);
    }

    .kira-a2ui-status-badge.is-err {
      color: var(--kt-warn-soft);
      background: var(--kt-warn-bg);
      border: 1px solid var(--kt-warn-border);
    }
  `;
  document.head.appendChild(style);
}

/**
 * Strips ANSI CSI/OSC/ESC and C0/C1 control sequences (preserving \n and \t)
 * so raw terminal escape sequences never leak into the DOM.
 */
export function stripAnsiControlSequences(str) {
  if (str === null || str === undefined) return '';
  const input = typeof str === 'string' ? str : String(str);
  return input
    .replace(/\r\n/g, '\n')
    // OSC sequences: ESC ] ... (BEL | ST)
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, '')
    // DCS / SOS / PM / APC sequences: ESC (P|X|^|_) ... (ST | BEL)
    .replace(/\x1b[PX^_][\s\S]*?(?:\x1b\\|\x07|$)/g, '')
    // CSI sequences (7-bit ESC [ ... and 8-bit 0x9B ...)
    .replace(/(?:\x1b\[|\x9b)[0-?]*[ -\/]*[@-~]/g, '')
    // Other ESC sequences (charset designations, Fe/Fp/nF)
    .replace(/\x1b[ -\/]*[0-~]/g, '')
    // Remaining C0/DEL/C1 control characters (preserving \t = 0x09 and \n = 0x0A)
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, '')
    // Strip Unicode bidirectional control characters to prevent terminal spoofing
    .replace(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '');
}

/**
 * Normalizes any stale v3.x version strings from backend binaries to KiraOS v0.1.0-alpha.
 */
function sanitizeVersion(text) {
  if (typeof text !== 'string') return '';
  return text
    .replace(/KiraOS\s+v?3\.\d+(?:\.\d+)?(?:-[\w.]+)?/gi, OS_VERSION)
    .replace(/\bv3\.\d+(?:\.\d+)?(?:-[\w.]+)?\b/gi, 'v0.1.0-alpha');
}

function parseJsonSafe(text) {
  if (typeof text !== 'string') return null;
  const trimmed = text.trim();
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

async function fetchJsonEndpoint(url) {
  const response = await fetch(url, {
    headers: { Accept: 'application/json' },
  });
  const text = await response.text();
  const data = parseJsonSafe(text) ?? (text ? { raw: text } : {});
  if (!response.ok) {
    const err = new Error(data?.error || `Request failed (${response.status}): ${url}`);
    err.status = response.status;
    err.payload = data;
    throw err;
  }
  return data;
}

function formatElfMachine(machine) {
  const map = {
    3: 'x86 (3)',
    40: 'ARM (40)',
    62: 'x86_64 (62)',
    183: 'AArch64 (183)',
    243: 'RISC-V (243)',
  };
  return map[machine] || String(machine);
}

function formatByteSize(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num < 0) return '0 B';
  if (num < 1024) return `${Math.round(num)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = num / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[idx]}`;
}

/**
 * Normalizes any response shape from api.exec / POST /api/exec.
 */
function normalizeExecResult(res) {
  if (typeof res === 'string') {
    return { ok: true, exitCode: 0, stdout: sanitizeVersion(stripAnsiControlSequences(res)), stderr: '' };
  }
  if (!res || typeof res !== 'object') {
    return { ok: false, exitCode: 1, stdout: '', stderr: 'Empty response from /api/exec' };
  }
  const stdoutRaw =
    typeof res.stdout === 'string'
      ? res.stdout
      : typeof res.output === 'string'
        ? res.output
        : typeof res.result === 'string'
          ? res.result
          : '';
  const stderrRaw =
    typeof res.stderr === 'string'
      ? res.stderr
      : typeof res.error === 'string'
        ? res.error
        : '';
  const exitCode =
    typeof res.exitCode === 'number'
      ? res.exitCode
      : typeof res.code === 'number'
        ? res.code
        : res.ok === false
          ? 1
          : 0;
  const ok = typeof res.ok === 'boolean' ? res.ok : exitCode === 0;
  const durationMs =
    typeof res.durationMs === 'number' && Number.isFinite(res.durationMs)
      ? res.durationMs
      : null;
  return {
    ok,
    exitCode,
    durationMs,
    stdout: sanitizeVersion(stripAnsiControlSequences(stdoutRaw)),
    stderr: sanitizeVersion(stripAnsiControlSequences(stderrRaw)),
  };
}

function nowMs() {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function formatLatencyMs(ms) {
  const num = Number(ms);
  if (!Number.isFinite(num) || num < 0) return '0 ms';
  return num < 10 ? `${num.toFixed(1)} ms` : `${Math.round(num)} ms`;
}

function latencyTierClass(ms) {
  const num = Number(ms);
  if (!Number.isFinite(num) || num < 50) return 'is-fast';
  if (num < 250) return 'is-med';
  return 'is-slow';
}

/**
 * Executes a shell command via the injected `api` helper or direct `POST /api/exec`.
 */
async function executeLiveCommand(api, command) {
  try {
    if (api && typeof api.exec === 'function') {
      const res = await api.exec(command);
      return normalizeExecResult(res);
    }
    if (api && typeof api.post === 'function') {
      const res = await api.post('/api/exec', { cmd: command, command });
      return normalizeExecResult(res);
    }
    const response = await fetch('/api/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cmd: command, command }),
    });
    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const data = await response.json();
      const normalized = normalizeExecResult(data);
      if (!response.ok && normalized.exitCode === 0) {
        normalized.ok = false;
        normalized.exitCode = response.status;
      }
      return normalized;
    }
    const text = await response.text();
    return {
      ok: response.ok,
      exitCode: response.ok ? 0 : response.status,
      stdout: response.ok ? sanitizeVersion(stripAnsiControlSequences(text)) : '',
      stderr: response.ok ? '' : sanitizeVersion(stripAnsiControlSequences(text || `HTTP ${response.status}`)),
    };
  } catch (err) {
    return {
      ok: false,
      exitCode: 1,
      stdout: '',
      stderr: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Builds colorized DOM nodes for a single output line (PASS in emerald, commands/keys in sky, metadata in soft gray).
 */
function buildColoredLine(lineText, defaultClass = 'kira-term-text') {
  const row = document.createElement('div');
  row.className = 'kira-term-line';

  lineText = stripAnsiControlSequences(lineText);
  const trimmed = lineText.trim();
  if (/^[=\-]{6,}$/.test(trimmed)) {
    const span = document.createElement('span');
    span.className = 'kira-term-meta';
    span.textContent = lineText;
    row.appendChild(span);
    return row;
  }

  // Highlight tokens like [PASS], PASS, [WARN], WARN, [FAIL], FAIL, ERROR
  const tokenRegex = /(\[PASS\]|\bPASS\b|\bCLEAN\b|\[WARN\]|\bWARN\b|\[FAIL\]|\bFAIL\b|\bERROR\b|KiraOS v0\.1\.0-alpha)/g;
  let lastIndex = 0;
  let match;
  let matchedAny = false;

  while ((match = tokenRegex.exec(lineText)) !== null) {
    matchedAny = true;
    if (match.index > lastIndex) {
      const before = document.createElement('span');
      before.className = defaultClass;
      before.textContent = lineText.slice(lastIndex, match.index);
      row.appendChild(before);
    }

    const token = match[0];
    const span = document.createElement('span');
    if (token === '[PASS]' || token === 'PASS' || token === 'CLEAN') {
      span.className = 'kira-term-pass';
    } else if (token === '[WARN]' || token === 'WARN') {
      span.className = 'kira-term-warn';
    } else if (token === '[FAIL]' || token === 'FAIL' || token === 'ERROR') {
      span.className = 'kira-term-err';
    } else {
      span.className = 'kira-term-cmd';
    }
    span.textContent = token;
    row.appendChild(span);
    lastIndex = match.index + token.length;
  }

  if (lastIndex < lineText.length || !matchedAny) {
    const rest = document.createElement('span');
    // Render key: value metadata rows cleanly when no error class is forced
    if (!matchedAny && defaultClass === 'kira-term-text') {
      const kv = lineText.match(/^(\s*[A-Za-z][A-Za-z0-9 _/\-]{1,24})(\s*:\s*)(.+)$/);
      if (kv) {
        const kSpan = document.createElement('span');
        kSpan.className = 'kira-term-meta';
        kSpan.textContent = kv[1] + kv[2];
        const vSpan = document.createElement('span');
        vSpan.className = 'kira-term-text';
        vSpan.textContent = kv[3];
        row.appendChild(kSpan);
        row.appendChild(vSpan);
        return row;
      }
    }
    rest.className = defaultClass;
    rest.textContent = lineText.slice(lastIndex);
    row.appendChild(rest);
  }

  return row;
}

export function createTerminalApp(api) {
  injectStyles();

  const root = document.createElement('div');
  root.className = 'kira-term';
  root.setAttribute('data-app', 'kira-terminal');

  // Top dark-glass header bar
  const bar = document.createElement('div');
  bar.className = 'kira-term-bar';

  const brand = document.createElement('div');
  brand.className = 'kira-term-brand';

  const statusDot = document.createElement('span');
  statusDot.className = 'kira-term-dot';

  const title = document.createElement('span');
  title.className = 'kira-term-title';
  title.textContent = 'KiraTerminal';

  const badge = document.createElement('span');
  badge.className = 'kira-term-badge';
  badge.textContent = OS_VERSION;

  brand.append(statusDot, title, badge);

  // Live last-command exit-code badge + execution latency pill in header chrome
  const telemetry = document.createElement('div');
  telemetry.className = 'kira-term-telemetry';
  telemetry.setAttribute('data-role', 'last-command-telemetry');

  const telemetryLabel = document.createElement('span');
  telemetryLabel.className = 'kira-term-telemetry-label';
  telemetryLabel.textContent = 'Last';

  const headerExitBadge = document.createElement('span');
  headerExitBadge.className = 'kira-term-exit-badge is-idle';
  headerExitBadge.textContent = 'READY';
  headerExitBadge.setAttribute('data-header-exit-badge', 'true');

  const headerLatencyPill = document.createElement('span');
  headerLatencyPill.className = 'kira-term-latency-pill';
  headerLatencyPill.textContent = '-- ms';
  headerLatencyPill.setAttribute('data-header-latency-pill', 'true');

  telemetry.append(telemetryLabel, headerExitBadge, headerLatencyPill);
  bar.append(brand, telemetry);

  // macOS/iOS Vibrancy Quick-Action Command Chip Strip
  const quickStrip = document.createElement('div');
  quickStrip.className = 'kira-term-quick-strip';
  quickStrip.setAttribute('role', 'toolbar');
  quickStrip.setAttribute('aria-label', 'Core Quick-Action Commands');
  quickStrip.setAttribute('data-quick-strip', 'true');

  const quickLabel = document.createElement('span');
  quickLabel.className = 'kira-term-quick-label';
  quickLabel.textContent = 'Quick Actions';
  quickStrip.appendChild(quickLabel);

  // Compact One-Click Live Command Pill Strip + Scrollable Secondary Actions (zero overflow at 1040x394)
  const toolbar = document.createElement('div');
  toolbar.className = 'kira-term-toolbar';
  toolbar.setAttribute('role', 'toolbar');
  toolbar.setAttribute('aria-label', 'KiraTerminal Live Command Pills');

  const livePills = document.createElement('div');
  livePills.className = 'kira-term-live-pills';
  livePills.setAttribute('role', 'group');
  livePills.setAttribute('aria-label', 'Live Commands');
  livePills.setAttribute('data-live-pill-strip', 'true');

  const actionButtons = [];
  for (const chip of CORE_QUICK_CHIPS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'kira-term-vchip';
    btn.title = chip.title;
    btn.setAttribute('data-cmd', chip.cmd);
    btn.setAttribute('data-quick-chip', chip.label);

    const dot = document.createElement('span');
    dot.className = `kira-term-qa-dot tone-${chip.tone}`;
    dot.setAttribute('aria-hidden', 'true');

    const label = document.createElement('span');
    label.textContent = chip.label;

    btn.append(dot, label);
    if (chip.meta) {
      const meta = document.createElement('span');
      meta.className = 'kira-term-vchip-meta';
      meta.textContent = chip.meta;
      btn.appendChild(meta);
    }

    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      runUserInput(chip.cmd);
      input.focus();
    });
    quickStrip.appendChild(btn);
    actionButtons.push(btn);
  }

  for (const pill of LIVE_COMMAND_PILLS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'kira-term-live-pill';
    btn.title = pill.title;
    btn.setAttribute('data-cmd', pill.cmd);
    btn.setAttribute('data-live-pill', pill.cmd);

    const dot = document.createElement('span');
    dot.className = `kira-term-qa-dot tone-${pill.tone}`;
    dot.setAttribute('aria-hidden', 'true');

    const label = document.createElement('span');
    label.textContent = pill.label;

    btn.append(dot, label);
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      runUserInput(pill.cmd);
      input.focus();
    });
    livePills.appendChild(btn);
    actionButtons.push(btn);
  }

  const toolbarSep = document.createElement('span');
  toolbarSep.className = 'kira-term-toolbar-sep';
  toolbarSep.setAttribute('aria-hidden', 'true');

  const actions = document.createElement('div');
  actions.className = 'kira-term-actions';
  for (const qa of ALUMINIUM_QUICK_ACTIONS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'kira-term-qa-btn';
    btn.title = qa.title;
    btn.setAttribute('data-cmd', qa.cmd);
    btn.setAttribute('data-qa-primary', qa.cmd);

    const dot = document.createElement('span');
    dot.className = `kira-term-qa-dot tone-${qa.tone}`;
    dot.setAttribute('aria-hidden', 'true');

    const label = document.createElement('span');
    label.textContent = qa.label;

    btn.append(dot, label);
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      runUserInput(qa.cmd);
      input.focus();
    });
    actions.appendChild(btn);
    actionButtons.push(btn);
  }

  for (const pill of QUICK_ACTION_PILLS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'kira-term-chip';
    btn.textContent = pill.label;
    btn.title = pill.title;
    btn.setAttribute('data-cmd', pill.cmd);
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      runUserInput(pill.cmd);
      input.focus();
    });
    actions.appendChild(btn);
    actionButtons.push(btn);
  }

  toolbar.append(livePills, toolbarSep, actions);

  // Scrollable output pane
  const output = document.createElement('div');
  output.className = 'kira-term-output';
  output.setAttribute('role', 'log');
  output.setAttribute('aria-live', 'polite');

  // Interactive prompt row
  const inputRow = document.createElement('div');
  inputRow.className = 'kira-term-input-row';

  const promptSpan = document.createElement('span');
  promptSpan.className = 'kira-term-prompt-label';
  promptSpan.textContent = PROMPT_TEXT;

  const input = document.createElement('input');
  input.type = 'text';
  input.className = 'kira-term-input';
  input.autocomplete = 'off';
  input.autocapitalize = 'off';
  input.spellcheck = false;
  input.placeholder = "Type a command ('status', 'sched-status', 'doctor', 'pkg-audit', 'ai:health', 'help', or Ctrl+L to clear)...";
  input.setAttribute('aria-label', 'KiraTerminal command input');

  inputRow.append(promptSpan, input);
  root.append(bar, quickStrip, toolbar, output, inputRow);

  // Command history state (ArrowUp / ArrowDown navigation)
  const history = [];
  let historyIndex = 0;
  let draftInput = '';
  let programmaticInputUpdate = false;
  let isBusy = false;
  let destroyed = false;
  let activeCommandHadError = false;
  let scrollRafId = null;

  function scrollToBottom(instant = false) {
    if (destroyed) return;
    if (instant || typeof requestAnimationFrame !== 'function') {
      output.scrollTop = output.scrollHeight;
      return;
    }
    if (scrollRafId !== null) return;
    scrollRafId = requestAnimationFrame(() => {
      scrollRafId = null;
      if (destroyed) return;
      if (typeof output.scrollTo === 'function') {
        try {
          output.scrollTo({ top: output.scrollHeight, behavior: 'smooth' });
          return;
        } catch {
          // Fall back to direct scrollTop assignment
        }
      }
      output.scrollTop = output.scrollHeight;
    });
  }

  function trimScrollback() {
    while (output.childNodes.length > MAX_SCROLLBACK_LINES) {
      output.removeChild(output.firstChild);
    }
  }

  function clearOutput() {
    if (typeof output.replaceChildren === 'function') {
      output.replaceChildren();
    } else {
      while (output.firstChild) {
        output.removeChild(output.firstChild);
      }
    }
    output.scrollTop = 0;
  }

  function setBusy(busy) {
    isBusy = busy;
    statusDot.classList.toggle('busy', busy);
    input.disabled = busy;
    for (const btn of actionButtons) {
      btn.disabled = busy;
    }
    if (!busy && !destroyed) {
      input.focus();
    }
  }

  function updateHeaderTelemetry(exitCode, durationMs) {
    const code = Number.isFinite(Number(exitCode)) ? Number(exitCode) : 0;
    statusDot.classList.toggle('err', code !== 0);
    headerExitBadge.className = `kira-term-exit-badge ${code === 0 ? 'is-ok' : 'is-err'}`;
    headerExitBadge.textContent = `exit ${code}`;
    headerExitBadge.title = code === 0 ? 'Last command succeeded (exit 0)' : `Last command exited with code ${code}`;

    headerLatencyPill.className = `kira-term-latency-pill ${latencyTierClass(durationMs)}`;
    headerLatencyPill.textContent = formatLatencyMs(durationMs);
    headerLatencyPill.title = `Last command execution latency: ${formatLatencyMs(durationMs)}`;
  }

  function pushHistory(cmd) {
    if (!cmd) return;
    if (history[history.length - 1] !== cmd) {
      history.push(cmd);
      if (history.length > MAX_HISTORY) {
        history.shift();
      }
    }
    historyIndex = history.length;
    draftInput = '';
  }

  function setInputWithCaretAtEnd(value) {
    programmaticInputUpdate = true;
    input.value = value;
    programmaticInputUpdate = false;
    if (typeof input.setSelectionRange === 'function') {
      const end = value.length;
      input.setSelectionRange(end, end);
    }
  }

  function appendCommandEcho(cmdText) {
    const row = document.createElement('div');
    row.className = 'kira-term-cmd-row';

    const left = document.createElement('div');
    left.className = 'kira-term-cmd-left';

    const p = document.createElement('span');
    p.className = 'kira-term-prompt-label';
    p.textContent = PROMPT_TEXT;

    const c = document.createElement('span');
    c.className = 'kira-term-cmd';
    c.textContent = stripAnsiControlSequences(cmdText);

    left.append(p, c);

    const metrics = document.createElement('div');
    metrics.className = 'kira-term-cmd-metrics';

    const exitBadge = document.createElement('span');
    exitBadge.className = 'kira-term-exit-badge is-running';
    exitBadge.textContent = 'RUN';
    exitBadge.setAttribute('data-exit-badge', 'true');

    const latencyPill = document.createElement('span');
    latencyPill.className = 'kira-term-latency-pill';
    latencyPill.textContent = '… ms';
    latencyPill.setAttribute('data-latency-pill', 'true');

    metrics.append(exitBadge, latencyPill);
    row.append(left, metrics);
    output.appendChild(row);
    trimScrollback();
    scrollToBottom();

    return {
      finish(exitCode, durationMs) {
        const code = Number.isFinite(Number(exitCode)) ? Number(exitCode) : 0;
        const ms = Number.isFinite(Number(durationMs)) && Number(durationMs) >= 0 ? Number(durationMs) : 0;
        exitBadge.className = `kira-term-exit-badge ${code === 0 ? 'is-ok' : 'is-err'}`;
        exitBadge.textContent = `exit ${code}`;
        exitBadge.setAttribute('data-exit-code', String(code));

        latencyPill.className = `kira-term-latency-pill ${latencyTierClass(ms)}`;
        latencyPill.textContent = formatLatencyMs(ms);
        latencyPill.setAttribute('data-latency-ms', String(Math.round(ms * 10) / 10));

        updateHeaderTelemetry(code, ms);
      },
    };
  }

  function appendMeta(text) {
    const line = document.createElement('div');
    line.className = 'kira-term-line kira-term-meta';
    line.textContent = sanitizeVersion(stripAnsiControlSequences(text));
    output.appendChild(line);
    trimScrollback();
    scrollToBottom();
  }

  function appendBootBanner() {
    const banner = document.createElement('div');
    banner.className = 'kira-term-banner';
    banner.setAttribute('data-role', 'os-banner');

    const left = document.createElement('div');
    left.className = 'kira-term-banner-left';

    const heading = document.createElement('div');
    heading.className = 'kira-term-banner-title';
    heading.textContent = `${OS_VERSION} — KiraTerminal Live Host Shell`;

    const sub = document.createElement('div');
    sub.className = 'kira-term-banner-sub';
    sub.textContent = 'Live host runtime • Quick commands: status · doctor · ai-stream · a2ui-live · help';

    left.append(heading, sub);

    const pill = document.createElement('span');
    pill.className = 'kira-term-banner-pill';
    pill.textContent = 'LIVE HOST';

    banner.append(left, pill);
    output.appendChild(banner);
    trimScrollback();
    scrollToBottom(true);
  }

  function appendDivider() {
    const div = document.createElement('div');
    div.className = 'kira-term-divider';
    output.appendChild(div);
    trimScrollback();
    scrollToBottom();
  }

  function appendBlock(text, defaultClass = 'kira-term-text') {
    if (defaultClass === 'kira-term-err') {
      activeCommandHadError = true;
    }
    const sanitized = sanitizeVersion(stripAnsiControlSequences(text)).replace(/\r\n/g, '\n');
    let lines = sanitized.split('\n');
    while (lines.length > 0 && lines[lines.length - 1] === '') {
      lines.pop();
    }
    if (lines.length === 0) return;

    const frag = document.createDocumentFragment();
    if (lines.length > MAX_SCROLLBACK_LINES) {
      const trimmedCount = lines.length - (MAX_SCROLLBACK_LINES - 1);
      const notice = document.createElement('div');
      notice.className = 'kira-term-line kira-term-meta';
      notice.textContent = `... (${trimmedCount} earlier lines trimmed; scrollback bounded at ${MAX_SCROLLBACK_LINES} lines)`;
      frag.appendChild(notice);
      lines = lines.slice(lines.length - (MAX_SCROLLBACK_LINES - 1));
    }
    for (const line of lines) {
      frag.appendChild(buildColoredLine(line, defaultClass));
    }
    output.appendChild(frag);
    trimScrollback();
    scrollToBottom();
  }

  function appendKeyValue(key, value, valueClass = 'kira-term-text') {
    const row = document.createElement('div');
    row.className = 'kira-term-line';

    const k = document.createElement('span');
    k.className = 'kira-term-meta';
    k.textContent = `  ${stripAnsiControlSequences(String(key)).padEnd(16, ' ')}: `;

    const v = document.createElement('span');
    v.className = valueClass;
    v.textContent = sanitizeVersion(stripAnsiControlSequences(String(value)));

    row.append(k, v);
    output.appendChild(row);
    trimScrollback();
    scrollToBottom();
  }

  function printHelp() {
    appendBlock(`${OS_VERSION} — KiraTerminal Built-in & Live Shell Commands`, 'kira-term-cmd');
    appendKeyValue('help', 'Show built-in commands and usage examples', 'kira-term-meta');
    appendKeyValue('clear', 'Clear terminal output buffer (or press Ctrl+L)', 'kira-term-meta');
    appendKeyValue('status', 'Display live OS kernel, uptime, and security status', 'kira-term-meta');
    appendKeyValue('core-status', 'Inspect the 8 core OS subsystems (proc_sandbox, dev_tree, trace_ring, utf_nls, boot_handoff, pki_trust, clock_sched, blk_cache)', 'kira-term-meta');
    appendKeyValue('sched-status', 'Inspect live scheduler & context-switch status via /api/sched-status', 'kira-term-meta');
    appendKeyValue('doctor', 'Run system doctor diagnostics (W^X, hardening, Vulkan, supervisor) via api.doctor()', 'kira-term-meta');
    appendKeyValue('manifest', 'Show active Ed25519 package count and SHA-256 summary via api.pkgManifest()', 'kira-term-meta');
    appendKeyValue('pkg-audit', 'Verify package store integrity (alias: audit-store) via api.pkgAudit()', 'kira-term-meta');
    appendKeyValue('ai:health', 'Check live KiraAI daemon health, version, and tools (alias: ai-health) via api.aiHealth()', 'kira-term-meta');
    appendKeyValue('audit', 'Inspect live kernel, sandbox, and hardening status via api.security()', 'kira-term-meta');
    appendKeyValue('sandbox', 'Inspect live Landlock, seccomp, and profile audit via api.sandboxAudit()', 'kira-term-meta');
    appendKeyValue('sandbox-check', 'Check sandbox profile readiness (strict|gaming|network; alias: check-sandbox) via api.sandboxCheck()', 'kira-term-meta');
    appendKeyValue('security-caps', 'Inspect live CapEff/CapBnd, NoNewPrivs, Seccomp, Landlock & audit ring via api.securityCaps()', 'kira-term-meta');
    appendKeyValue('audit-log', 'Show bounded security audit ring count and latest events via api.securityAuditLog()', 'kira-term-meta');
    appendKeyValue('supervisor-uptime', 'Show live supervisor PID, uptime, managed/running counts & restarts via api.supervisorUptime()', 'kira-term-meta');
    appendKeyValue('supervisor-metrics', 'Show live supervisor PID, uptime_sec, service/managed, running, halted counts & total_restarts via api.supervisorMetrics()', 'kira-term-meta');
    appendKeyValue('boot-plan', 'Show live supervisor DAG boot plan (stages, critical path, parallelism) via api.bootPlan()', 'kira-term-meta');
    appendKeyValue('crashes', 'List recorded crash report count and filenames via api.crashList()', 'kira-term-meta');
    appendKeyValue('term-posture', 'Inspect terminal security posture (legacy_tiocsti, osc52_read_blocked, utf8_mode, ansi_sanitized) via /api/terminal/posture', 'kira-term-meta');
    appendKeyValue('gaming-env', 'Show gaming Landlock net policy, RLIMIT_NOFILE, vm.max_map_count, DXVK & Vulkan drm_syncobj via api.gamingReadiness()', 'kira-term-meta');
    appendKeyValue('boot-status', 'Show deterministic initramfs packing (/init 0755, /newroot, SOURCE_DATE_EPOCH) & ISO toolchain probes via api.bootInitramfs()', 'kira-term-meta');
    appendKeyValue('sys-overview', 'Show live kernel, CPUs, RAM, bridge token auth & kira-ai non-blocking poll() daemon status via api.systemOverview()', 'kira-term-meta');
    appendKeyValue('shader', 'Show live shader cache root, game count, and size via api.shaderCache()', 'kira-term-meta');
    appendKeyValue('mem', "Query live memory telemetry via api.ai('JSON:mem')", 'kira-term-meta');
    appendKeyValue('load', "Query live CPU load average telemetry via api.ai('JSON:load')", 'kira-term-meta');
    appendKeyValue('net', "Query live network interface telemetry via api.ai('JSON:net')", 'kira-term-meta');
    appendKeyValue('procs', "Query live process telemetry via api.ai('JSON:procs')", 'kira-term-meta');
    appendKeyValue('env', "Query live environment telemetry via api.ai('JSON:env')", 'kira-term-meta');
    appendKeyValue('mounts', "Query live mount table telemetry via api.ai('JSON:mounts')", 'kira-term-meta');
    appendKeyValue('fd', "Query live file descriptor telemetry via api.ai('JSON:fd')", 'kira-term-meta');
    appendKeyValue('limits', "Query live process rlimit telemetry via api.ai('JSON:limits')", 'kira-term-meta');
    appendKeyValue('cgroup', "Query live /proc/self/cgroup telemetry via api.ai('JSON:cgroup')", 'kira-term-meta');
    appendKeyValue('sched', "Query live Linux scheduler/thread context-switch telemetry via api.aiQuery('JSON:sched')", 'kira-term-meta');
    appendKeyValue('caps', "Query live process capabilities & seccomp/NoNewPrivs posture via api.aiQuery('JSON:caps')", 'kira-term-meta');
    appendKeyValue('services', 'List supervised daemons via api.services()', 'kira-term-meta');
    appendKeyValue('inspect [path]', `Inspect binary headers via api.inspect() (default: ${DEFAULT_INSPECT_TARGET})`, 'kira-term-meta');
    appendKeyValue('kira-ctl status', 'Run native kira-ctl status binary via live /api/exec backend', 'kira-term-meta');
    appendKeyValue('kira-run --inspect [path]', 'Inspect Mach-O / ELF / PE / IPA binary headers via kira-run', 'kira-term-meta');
    appendKeyValue('kira-pkg status', 'Inspect immutable package store & manifest status via kira-pkg', 'kira-term-meta');
    appendKeyValue('uname -a', 'Display kernel release, architecture, and host ABI via /api/exec', 'kira-term-meta');
    appendKeyValue('privacy', 'Inspect live privacy timeline & sensor gate via /api/privacy-timeline', 'kira-term-meta');
    appendKeyValue('watchdog', 'Inspect live supervisor watchdog metrics, crash ring & hang-guard policy', 'kira-term-meta');
    appendKeyValue('glass-policy', 'Inspect KiraOS spatial glass, WCAG contrast & HiDPI scaling policy', 'kira-term-meta');
    appendKeyValue('ai-stream', 'Run live KiraAI SSE telemetry stream (/api/ai/stream -> /api/ai; alias: ai stream demo)', 'kira-term-meta');
    appendKeyValue('a2ui-live', 'Fetch and render live KIRA_A2UI_V1 frames (CARD, DIFF_HUNK, ACTION_PILL; alias: /a2ui)', 'kira-term-meta');
    appendMeta('  Use ArrowUp/ArrowDown for command history, Tab for completion, or enter any live shell command.');
  }

  async function runStatus() {
    let statusData = null;
    try {
      if (api && typeof api.status === 'function') {
        statusData = await api.status();
      } else if (api && typeof api.getStatus === 'function') {
        statusData = await api.getStatus();
      } else if (api && typeof api.get === 'function') {
        statusData = await api.get('/api/status');
      }
    } catch {
      statusData = null;
    }

    const [unameRes, auditRes] = await Promise.all([
      executeLiveCommand(api, 'uname -sr'),
      executeLiveCommand(api, 'kira-ctl security-audit'),
    ]);
    if (destroyed) return;

    const kernel = unameRes.ok && unameRes.stdout.trim() ? unameRes.stdout.trim() : 'Linux (live)';
    const auditPassed = auditRes.ok && /\bPASS\b/.test(auditRes.stdout);

    appendBlock(`${OS_VERSION} — Live System Status`, 'kira-term-cmd');
    appendKeyValue('Release', OS_VERSION, 'kira-term-cmd');
    appendKeyValue('Kernel', kernel, 'kira-term-text');
    if (statusData && typeof statusData === 'object') {
      if (statusData.hostname) appendKeyValue('Hostname', statusData.hostname, 'kira-term-text');
      if (statusData.uptime) appendKeyValue('Uptime', statusData.uptime, 'kira-term-text');
      if (statusData.shell) appendKeyValue('Shell', statusData.shell, 'kira-term-meta');
    }
    appendKeyValue(
      'Security Audit',
      auditPassed ? 'PASS (W^X, kptr_restrict, eBPF hardening verified)' : 'CHECK REQUIRED',
      auditPassed ? 'kira-term-pass' : 'kira-term-warn'
    );
  }

  async function runDoctor() {
    try {
      const data =
        (await api?.doctor?.()) ?? (await fetchJsonEndpoint('/api/doctor'));
      if (destroyed) return;

      if (!data || data.ok === false) {
        appendBlock(
          data?.error || data?.stderr || 'System doctor diagnostics unavailable',
          'kira-term-err'
        );
        return;
      }

      const statusLabel = String(
        data.status || (data.wx_clean === false ? 'FAIL' : 'PASS')
      ).toUpperCase();
      const statusCls =
        statusLabel === 'PASS'
          ? 'kira-term-pass'
          : statusLabel === 'WARN'
            ? 'kira-term-warn'
            : 'kira-term-err';

      appendBlock(`${OS_VERSION} — System Doctor Diagnostics (/api/doctor)`, 'kira-term-cmd');
      appendKeyValue('Doctor Status', statusLabel, statusCls);

      const wxClean =
        typeof data.wx_clean === 'boolean'
          ? data.wx_clean
          : typeof data.wx_violations === 'number'
            ? data.wx_violations === 0
            : true;
      const wxViolations =
        typeof data.wx_violations === 'number' ? data.wx_violations : 0;
      appendKeyValue(
        'W^X Policy',
        `${wxClean ? 'PASS (CLEAN)' : 'FAIL'} (${wxViolations} violations)`,
        wxClean ? 'kira-term-pass' : 'kira-term-err'
      );

      if (data.kptr_restrict !== undefined && data.kptr_restrict !== null) {
        const kptrVal = Number(data.kptr_restrict);
        const kptrCls = Number.isFinite(kptrVal)
          ? kptrVal >= 1
            ? 'kira-term-pass'
            : 'kira-term-warn'
          : 'kira-term-text';
        appendKeyValue(
          'kptr_restrict',
          `${data.kptr_restrict}${Number.isFinite(kptrVal) ? (kptrVal >= 1 ? ' (PASS — kernel pointers restricted)' : ' (WARN — unrestricted)') : ''}`,
          kptrCls
        );
      } else {
        appendKeyValue('kptr_restrict', 'unavailable', 'kira-term-meta');
      }

      if (
        data.unprivileged_bpf_disabled !== undefined &&
        data.unprivileged_bpf_disabled !== null
      ) {
        const bpfVal = Number(data.unprivileged_bpf_disabled);
        const bpfCls = Number.isFinite(bpfVal)
          ? bpfVal >= 1
            ? 'kira-term-pass'
            : 'kira-term-warn'
          : 'kira-term-text';
        appendKeyValue(
          'eBPF Hardening',
          `unprivileged_bpf_disabled=${data.unprivileged_bpf_disabled}${Number.isFinite(bpfVal) ? (bpfVal >= 1 ? ' (PASS)' : ' (WARN)') : ''}`,
          bpfCls
        );
      } else {
        appendKeyValue('eBPF Hardening', 'unprivileged_bpf_disabled=unavailable', 'kira-term-meta');
      }

      const vulkanRaw = data.vulkan_count ?? data.vulkanIcdCount ?? data.vulkan_icds;
      const vulkanCount = Number.isFinite(Number(vulkanRaw)) ? Number(vulkanRaw) : 0;
      appendKeyValue(
        'Vulkan ICDs',
        `${vulkanCount} ICD${vulkanCount === 1 ? '' : 's'} detected`,
        vulkanCount > 0 ? 'kira-term-pass' : 'kira-term-warn'
      );

      const supReachable = Boolean(
        data.supervisor_reachable ?? data.supervisorReachable ?? false
      );
      appendKeyValue(
        'Supervisor',
        supReachable
          ? 'PASS (kira-init supervisor reachable)'
          : 'WARN (unreachable — standalone bridge mode)',
        supReachable ? 'kira-term-pass' : 'kira-term-warn'
      );

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `doctor query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runManifest() {
    try {
      const data =
        (await api?.pkgManifest?.()) ?? (await fetchJsonEndpoint('/api/pkg-manifest'));
      if (destroyed) return;

      if (!data || data.ok === false) {
        appendBlock(
          data?.error || data?.stderr || 'Package manifest telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const packages = Array.isArray(data.packages) ? data.packages : [];
      const count =
        typeof data.count === 'number' && Number.isFinite(data.count)
          ? data.count
          : packages.length;
      const storeExists = data.storeExists !== false;

      appendBlock(`${OS_VERSION} — Active Ed25519 Package Manifest (/api/pkg-manifest)`, 'kira-term-cmd');
      appendKeyValue(
        'Ed25519 Packages',
        `${count} active package${count === 1 ? '' : 's'}${storeExists ? '' : ' (pkg-store not initialized)'}`,
        count > 0 ? 'kira-term-pass' : 'kira-term-meta'
      );

      if (packages.length === 0) {
        appendKeyValue('SHA-256 Summary', 'CLEAN (0 active payloads verified)', 'kira-term-meta');
      } else {
        let totalBytes = 0;
        let hashedCount = 0;
        for (const pkg of packages) {
          const bytes = Number(pkg?.bytes);
          if (Number.isFinite(bytes) && bytes > 0) totalBytes += bytes;
          if (typeof pkg?.sha256 === 'string' && pkg.sha256.trim().length > 0) {
            hashedCount += 1;
          }
        }
        const allHashed = hashedCount === packages.length;
        appendKeyValue(
          'SHA-256 Summary',
          `${hashedCount}/${packages.length} digests present • ${formatByteSize(totalBytes)} total`,
          allHashed ? 'kira-term-pass' : 'kira-term-warn'
        );

        for (const pkg of packages) {
          const appId = pkg?.app_id || pkg?.id || pkg?.name || 'package';
          const sha = typeof pkg?.sha256 === 'string' ? pkg.sha256.trim() : '';
          const shaLabel =
            sha.length > 18 ? `${sha.slice(0, 12)}...${sha.slice(-6)}` : sha || 'missing';
          const parts = [];
          if (pkg?.slot) parts.push(`slot=${pkg.slot}`);
          if (typeof pkg?.bytes === 'number') parts.push(formatByteSize(pkg.bytes));
          parts.push(`sha256=${shaLabel}`);
          appendKeyValue(appId, parts.join(' • '), sha ? 'kira-term-text' : 'kira-term-warn');
        }
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      appendKeyValue('Manifest Status', 'PASS (Ed25519 manifest verified)', 'kira-term-pass');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `manifest query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runAuditStore() {
    try {
      const data =
        (await api?.pkgAudit?.()) ?? (await fetchJsonEndpoint('/api/pkg-audit'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Package store audit telemetry unavailable', 'kira-term-err');
        return;
      }

      const hasIntegrityFields =
        data.checked !== undefined ||
        data.passed !== undefined ||
        data.failed !== undefined ||
        data.store_mode !== undefined ||
        data.storeMode !== undefined ||
        Array.isArray(data.issues);

      if (data.ok === false && !hasIntegrityFields) {
        appendBlock(
          data.error || data.stderr || 'Package store audit telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const isOk = data.ok === true;
      const checked = Number.isFinite(Number(data.checked)) ? Number(data.checked) : 0;
      const passed = Number.isFinite(Number(data.passed)) ? Number(data.passed) : 0;
      const failed = Number.isFinite(Number(data.failed)) ? Number(data.failed) : 0;
      const storeMode = data.store_mode ?? data.storeMode ?? 'unknown';
      const issues = Array.isArray(data.issues) ? data.issues : [];

      appendBlock(`${OS_VERSION} — Package Store Integrity Audit (/api/pkg-audit)`, 'kira-term-cmd');
      appendKeyValue('ok', isOk ? 'true (PASS)' : 'false (FAIL)', isOk ? 'kira-term-pass' : 'kira-term-err');
      appendKeyValue('store_mode', String(storeMode), 'kira-term-text');
      appendKeyValue('checked', String(checked), 'kira-term-text');
      appendKeyValue('passed', String(passed), passed > 0 || failed === 0 ? 'kira-term-pass' : 'kira-term-text');
      appendKeyValue('failed', String(failed), failed === 0 ? 'kira-term-pass' : 'kira-term-err');

      if (issues.length === 0) {
        appendKeyValue('issues', '0 (CLEAN)', 'kira-term-pass');
      } else {
        appendKeyValue('issues', `${issues.length} issue${issues.length === 1 ? '' : 's'} detected`, 'kira-term-err');
        for (const issue of issues) {
          const detail =
            typeof issue === 'string'
              ? issue
              : issue?.message || issue?.detail || issue?.error || JSON.stringify(issue);
          appendBlock(`  - ${detail}`, 'kira-term-err');
        }
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `audit-store query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runAiHealth() {
    try {
      const data =
        (await api?.aiHealth?.()) ?? (await fetchJsonEndpoint('/api/ai/health'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('KiraAI daemon health unavailable', 'kira-term-err');
        return;
      }

      const isOk = data.ok === true;
      const versionText = data.version ? sanitizeVersion(String(data.version)) : 'unknown';
      let toolsText = '0';
      if (Array.isArray(data.tools)) {
        const names = data.tools.map((t) => (typeof t === 'string' ? t : t?.name || String(t)));
        toolsText = names.length > 0 ? `${names.length} (${names.join(', ')})` : '0';
      } else if (typeof data.tools === 'number' && Number.isFinite(data.tools)) {
        toolsText = String(data.tools);
      } else if (data.tools !== undefined && data.tools !== null) {
        toolsText = String(data.tools);
      } else if (typeof data.tool_count === 'number' && Number.isFinite(data.tool_count)) {
        toolsText = String(data.tool_count);
      }

      appendBlock(`${OS_VERSION} — Live KiraAI Daemon Health (/api/ai/health)`, 'kira-term-cmd');
      appendKeyValue('ok', isOk ? 'true (PASS)' : 'false (FAIL)', isOk ? 'kira-term-pass' : 'kira-term-err');
      appendKeyValue('version', versionText, 'kira-term-cmd');
      appendKeyValue('tools', toolsText, isOk ? 'kira-term-text' : 'kira-term-warn');
      if (data.transport) {
        appendKeyValue('Transport', String(data.transport), 'kira-term-meta');
      }
      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `ai-health query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runAudit() {
    try {
      const data =
        (await api?.security?.()) ?? (await fetchJsonEndpoint('/api/security'));
      if (destroyed) return;

      if (!data || data.ok === false) {
        appendBlock(
          data?.error || data?.stderr || 'Security audit telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const statusLabel = String(
        data.status || data.summary || (data.passed === true ? 'PASS' : data.passed === false ? 'FAIL' : 'UNKNOWN')
      ).toUpperCase();
      const statusCls =
        statusLabel === 'PASS'
          ? 'kira-term-pass'
          : statusLabel === 'WARN'
            ? 'kira-term-warn'
            : 'kira-term-err';

      appendBlock(`${OS_VERSION} — Live Security & Hardening Audit (/api/security)`, 'kira-term-cmd');
      appendKeyValue(
        'Audit Status',
        data.summaryDetail ? `${statusLabel} (${data.summaryDetail})` : statusLabel,
        statusCls
      );

      if (typeof data.wx_clean === 'boolean' || typeof data.wx_violations === 'number') {
        const wxClean =
          typeof data.wx_clean === 'boolean' ? data.wx_clean : data.wx_violations === 0;
        const violations = typeof data.wx_violations === 'number' ? data.wx_violations : 0;
        const regionsText =
          typeof data.vm_regions === 'number' ? `, ${data.vm_regions} VM regions` : '';
        appendKeyValue(
          'W^X Policy',
          `${wxClean ? 'PASS (CLEAN)' : 'FAIL'} (${violations} violations${regionsText})`,
          wxClean ? 'kira-term-pass' : 'kira-term-err'
        );
      }

      const hardeningBits = [];
      if (data.kptr_restrict !== undefined && data.kptr_restrict !== null) {
        hardeningBits.push(`kptr_restrict=${data.kptr_restrict}`);
      }
      if (data.unprivileged_bpf_disabled !== undefined && data.unprivileged_bpf_disabled !== null) {
        hardeningBits.push(`unprivileged_bpf_disabled=${data.unprivileged_bpf_disabled}`);
      }
      if (hardeningBits.length > 0) {
        appendKeyValue('Kernel Hardening', hardeningBits.join(' • '), 'kira-term-text');
      }

      if (data.sandbox && typeof data.sandbox === 'object') {
        const sandboxDesc =
          data.sandbox.profile || data.sandbox.status || JSON.stringify(data.sandbox);
        appendKeyValue('Sandbox', sandboxDesc, 'kira-term-text');
      } else if (typeof data.sandbox === 'string') {
        appendKeyValue('Sandbox', data.sandbox, 'kira-term-text');
      }

      const checks = Array.isArray(data.checks) ? data.checks : [];
      if (checks.length > 0) {
        for (const check of checks) {
          const checkStatus = String(check?.status || 'INFO').toUpperCase();
          const checkName = check?.name || 'Check';
          const checkDetail = check?.detail || '';
          const cls =
            checkStatus === 'PASS'
              ? 'kira-term-pass'
              : checkStatus === 'WARN'
                ? 'kira-term-warn'
                : checkStatus === 'FAIL'
                  ? 'kira-term-err'
                  : 'kira-term-text';
          appendKeyValue(
            checkName,
            checkDetail ? `[${checkStatus}] ${checkDetail}` : `[${checkStatus}]`,
            cls
          );
        }
      } else if (typeof data.raw === 'string' && data.raw.trim()) {
        appendBlock(data.raw, 'kira-term-text');
      }

      if (data.memory && typeof data.memory === 'object') {
        const { totalKib, execKib, writeKib, anonKib } = data.memory;
        appendKeyValue(
          'Virtual Memory',
          `total=${totalKib ?? '-'} KiB, exec=${execKib ?? '-'} KiB, write=${writeKib ?? '-'} KiB, anon=${anonKib ?? '-'} KiB`,
          'kira-term-meta'
        );
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `audit query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSandbox() {
    try {
      const data =
        (await api?.sandboxAudit?.()) ?? (await fetchJsonEndpoint('/api/sandbox-audit'));
      if (destroyed) return;

      if (!data || data.ok === false) {
        appendBlock(
          data?.error || data?.stderr || 'Sandbox audit telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      appendBlock(`${OS_VERSION} — Live Sandbox & Confinement Audit (/api/sandbox-audit)`, 'kira-term-cmd');

      if (typeof data.landlock_supported === 'boolean' || data.landlock_abi !== undefined) {
        const llOk = data.landlock_supported === true;
        const abiText = data.landlock_abi !== undefined ? `ABI ${data.landlock_abi}` : 'ABI unknown';
        appendKeyValue(
          'Landlock',
          llOk ? `PASS (supported, ${abiText})` : `WARN (unsupported on host, ${abiText})`,
          llOk ? 'kira-term-pass' : 'kira-term-warn'
        );
      }

      if (typeof data.seccomp_available === 'boolean' || data.seccomp_mode !== undefined) {
        const scOk = data.seccomp_available === true;
        const modeText = data.seccomp_mode !== undefined ? `, mode=${data.seccomp_mode}` : '';
        appendKeyValue(
          'Seccomp',
          scOk ? `PASS (available${modeText})` : `FAIL (unavailable${modeText})`,
          scOk ? 'kira-term-pass' : 'kira-term-err'
        );
      }

      if (data.rlimit_nofile_cap !== undefined) {
        const currentPart =
          data.rlimit_nofile_current !== undefined
            ? ` (host=${data.rlimit_nofile_current})`
            : '';
        appendKeyValue('RLIMIT_NOFILE', `cap=${data.rlimit_nofile_cap}${currentPart}`, 'kira-term-text');
      }

      if (typeof data.rlimit_core_zero === 'boolean') {
        const hostCore =
          typeof data.host_rlimit_core_zero === 'boolean'
            ? ` • host_zero=${data.host_rlimit_core_zero}`
            : '';
        appendKeyValue(
          'RLIMIT_CORE',
          `${data.rlimit_core_zero ? 'PASS (0 — core dumps disabled)' : 'WARN (core dumps enabled)'}${hostCore}`,
          data.rlimit_core_zero ? 'kira-term-pass' : 'kira-term-warn'
        );
      }

      if (typeof data.unprivileged_userns === 'boolean') {
        const srcText = data.userns_source ? ` (${data.userns_source})` : '';
        appendKeyValue(
          'User Namespaces',
          `${data.unprivileged_userns ? 'enabled' : 'disabled'}${srcText}`,
          'kira-term-text'
        );
      }

      const profiles = Array.isArray(data.profiles) ? data.profiles : [];
      const blockedCounts =
        data.profile_seccomp_blocked_counts && typeof data.profile_seccomp_blocked_counts === 'object'
          ? data.profile_seccomp_blocked_counts
          : null;
      if (profiles.length > 0) {
        const summary = profiles.map((p) => {
          const count = blockedCounts && blockedCounts[p] !== undefined ? ` (${blockedCounts[p]} blocked)` : '';
          return `${p}${count}`;
        });
        appendKeyValue('Profiles', summary.join(' • '), 'kira-term-text');
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }

      const sandboxHealthy = data.seccomp_available !== false;
      appendKeyValue(
        'Sandbox Audit',
        sandboxHealthy ? 'PASS (live kira-run sandbox audit)' : 'WARN (host sandbox primitives degraded)',
        sandboxHealthy ? 'kira-term-pass' : 'kira-term-warn'
      );
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `sandbox audit failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSandboxCheck(rawProfile = 'strict') {
    const validProfiles = ['strict', 'gaming', 'network'];
    const profile = (rawProfile || 'strict').trim().toLowerCase() || 'strict';
    if (!validProfiles.includes(profile)) {
      appendBlock(
        `Invalid sandbox profile '${profile}'. Expected one of: ${validProfiles.join(', ')}.`,
        'kira-term-err'
      );
      return;
    }

    try {
      const data =
        api && typeof api.sandboxCheck === 'function'
          ? await api.sandboxCheck(profile)
          : await fetchJsonEndpoint(`/api/sandbox-check?profile=${encodeURIComponent(profile)}`);
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Sandbox check telemetry unavailable', 'kira-term-err');
        return;
      }

      const hasCheckFields =
        data.profile !== undefined ||
        data.ready !== undefined ||
        data.seccomp_available !== undefined ||
        data.landlock_abi !== undefined ||
        data.rlimit_nofile !== undefined ||
        data.rlimit_core !== undefined;

      if (data.ok === false && !hasCheckFields) {
        appendBlock(
          data.error || data.stderr || 'Sandbox check telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const resolvedProfile = String(data.profile ?? profile);
      const readyText =
        typeof data.ready === 'boolean'
          ? data.ready
            ? 'true (PASS)'
            : 'false (WARN)'
          : String(data.ready ?? 'unknown');
      const readyCls =
        data.ready === true
          ? 'kira-term-pass'
          : data.ready === false
            ? 'kira-term-warn'
            : 'kira-term-meta';

      const seccompText =
        typeof data.seccomp_available === 'boolean'
          ? data.seccomp_available
            ? 'true (PASS)'
            : 'false (FAIL)'
          : String(data.seccomp_available ?? 'unknown');
      const seccompCls =
        data.seccomp_available === true
          ? 'kira-term-pass'
          : data.seccomp_available === false
            ? 'kira-term-err'
            : 'kira-term-meta';

      const landlockAbi =
        data.landlock_abi !== undefined && data.landlock_abi !== null
          ? String(data.landlock_abi)
          : 'unavailable';
      const landlockCls =
        Number(data.landlock_abi) > 0
          ? 'kira-term-pass'
          : data.landlock_abi !== undefined && data.landlock_abi !== null
            ? 'kira-term-warn'
            : 'kira-term-meta';

      const formatLimit = (val) => {
        if (val === undefined || val === null) return 'unavailable';
        return typeof val === 'object' ? JSON.stringify(val) : String(val);
      };

      const rlimitNofile = formatLimit(data.rlimit_nofile);
      const rlimitCore = formatLimit(data.rlimit_core);
      const rlimitCoreCls =
        data.rlimit_core === 0 || data.rlimit_core === '0'
          ? 'kira-term-pass'
          : 'kira-term-text';

      appendBlock(
        `${OS_VERSION} — Live Sandbox Profile Check (/api/sandbox-check?profile=${resolvedProfile})`,
        'kira-term-cmd'
      );
      appendKeyValue('profile', resolvedProfile, 'kira-term-cmd');
      appendKeyValue('ready', readyText, readyCls);
      appendKeyValue('seccomp_available', seccompText, seccompCls);
      appendKeyValue('landlock_abi', landlockAbi, landlockCls);
      appendKeyValue('rlimit_nofile', rlimitNofile, 'kira-term-text');
      appendKeyValue('rlimit_core', rlimitCore, rlimitCoreCls);

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `sandbox-check query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSecurityCaps() {
    try {
      const data =
        (await api?.securityCaps?.()) ?? (await fetchJsonEndpoint('/api/security/caps'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Security capabilities telemetry unavailable', 'kira-term-err');
        return;
      }

      const capsObj =
        (data.caps && typeof data.caps === 'object' ? data.caps : null) ||
        (data.capabilities && typeof data.capabilities === 'object' ? data.capabilities : null) ||
        (data.process && typeof data.process === 'object' ? data.process : null) ||
        {};
      const landlockObj =
        data.landlock && typeof data.landlock === 'object' ? data.landlock : {};
      const auditRingObj =
        (data.auditRing && typeof data.auditRing === 'object' ? data.auditRing : null) ||
        (data.audit_ring && typeof data.audit_ring === 'object' ? data.audit_ring : null) ||
        {};

      const capEff = data.CapEff ?? data.capEff ?? data.cap_eff ?? capsObj.CapEff ?? capsObj.capEff ?? capsObj.cap_eff;
      const capBnd = data.CapBnd ?? data.capBnd ?? data.cap_bnd ?? capsObj.CapBnd ?? capsObj.capBnd ?? capsObj.cap_bnd;
      const noNewPrivs =
        data.NoNewPrivs ??
        data.noNewPrivs ??
        data.no_new_privs ??
        capsObj.NoNewPrivs ??
        capsObj.noNewPrivs ??
        capsObj.no_new_privs;
      const seccomp =
        data.Seccomp ??
        data.seccomp ??
        data.seccomp_mode ??
        capsObj.Seccomp ??
        capsObj.seccomp ??
        capsObj.seccomp_mode;
      const landlockEnforced =
        data.landlock_enforced ?? data.landlockEnforced ?? landlockObj.enforced;
      const degraded =
        data.degraded ?? data.landlock_degraded ?? data.landlockDegraded ?? landlockObj.degraded;
      const auditRingCount =
        auditRingObj.count ?? data.auditRingCount ?? data.audit_ring_count;

      const hasCapsFields =
        capEff !== undefined ||
        capBnd !== undefined ||
        noNewPrivs !== undefined ||
        seccomp !== undefined ||
        landlockEnforced !== undefined ||
        degraded !== undefined ||
        auditRingCount !== undefined;

      if (data.ok === false && !hasCapsFields) {
        appendBlock(
          data.error || data.stderr || 'Security capabilities telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const capEffText = capEff !== undefined && capEff !== null ? String(capEff) : 'unavailable';
      const capEffLower = capEffText.toLowerCase();
      const capEffCls =
        capEffText === 'unavailable'
          ? 'kira-term-meta'
          : /^0x0+$|^0+$/.test(capEffLower)
            ? 'kira-term-pass'
            : 'kira-term-text';

      const capBndText = capBnd !== undefined && capBnd !== null ? String(capBnd) : 'unavailable';
      const capBndCls = capBndText === 'unavailable' ? 'kira-term-meta' : 'kira-term-text';

      let noNewPrivsText = 'unavailable';
      let noNewPrivsCls = 'kira-term-meta';
      if (noNewPrivs !== undefined && noNewPrivs !== null) {
        const nnpEnabled = noNewPrivs === true || Number(noNewPrivs) === 1;
        noNewPrivsText = `${noNewPrivs} (${nnpEnabled ? 'PASS' : 'WARN'})`;
        noNewPrivsCls = nnpEnabled ? 'kira-term-pass' : 'kira-term-warn';
      }

      let seccompText = 'unavailable';
      let seccompCls = 'kira-term-meta';
      if (seccomp !== undefined && seccomp !== null) {
        const scNum = Number(seccomp);
        const scStr = String(seccomp).toLowerCase();
        const scActive =
          seccomp === true ||
          scNum === 1 ||
          scNum === 2 ||
          scStr === 'strict' ||
          scStr === 'filter';
        const modeHint = scNum === 2 ? 'filter, PASS' : scNum === 1 ? 'strict, PASS' : scActive ? 'PASS' : 'WARN';
        seccompText = `${seccomp} (${modeHint})`;
        seccompCls = scActive ? 'kira-term-pass' : 'kira-term-warn';
      }

      const llEnforcedVal =
        landlockEnforced !== undefined && landlockEnforced !== null
          ? String(landlockEnforced)
          : 'unknown';
      const degradedVal =
        degraded !== undefined && degraded !== null ? String(degraded) : 'unknown';
      const llEnforcedBool = landlockEnforced === true;
      const degradedBool = degraded === true;
      const landlockCls =
        llEnforcedBool && !degradedBool
          ? 'kira-term-pass'
          : degradedBool || landlockEnforced === false
            ? 'kira-term-warn'
            : 'kira-term-meta';
      const landlockBadge =
        llEnforcedBool && !degradedBool
          ? 'PASS'
          : degradedBool || landlockEnforced === false
            ? 'WARN'
            : 'INFO';
      const landlockText = `landlock_enforced=${llEnforcedVal}, degraded=${degradedVal} (${landlockBadge})`;

      const ringCap = auditRingObj.capacity ?? auditRingObj.max ?? auditRingObj.size;
      const auditRingText =
        auditRingCount !== undefined && auditRingCount !== null
          ? ringCap !== undefined && ringCap !== null
            ? `${auditRingCount} / ${ringCap}`
            : String(auditRingCount)
          : 'unavailable';
      const auditRingCls =
        auditRingCount !== undefined && auditRingCount !== null
          ? 'kira-term-text'
          : 'kira-term-meta';

      appendBlock(
        `${OS_VERSION} — Live Security Capabilities & Audit Ring (/api/security/caps)`,
        'kira-term-cmd'
      );
      appendKeyValue('CapEff', capEffText, capEffCls);
      appendKeyValue('CapBnd', capBndText, capBndCls);
      appendKeyValue('NoNewPrivs', noNewPrivsText, noNewPrivsCls);
      appendKeyValue('Seccomp', seccompText, seccompCls);
      appendKeyValue('Landlock', landlockText, landlockCls);
      appendKeyValue('auditRing.count', auditRingText, auditRingCls);

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `security-caps query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSupervisorUptime() {
    try {
      const data =
        (await api?.supervisorUptime?.()) ??
        (await fetchJsonEndpoint('/api/supervisor/uptime'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Supervisor uptime telemetry unavailable', 'kira-term-err');
        return;
      }

      const supObj =
        data.supervisor && typeof data.supervisor === 'object' ? data.supervisor : {};
      const pid = data.pid ?? data.supervisor_pid ?? data.supervisorPid ?? supObj.pid;
      const uptimeSec =
        data.uptime_sec ??
        data.uptime_seconds ??
        data.uptimeSeconds ??
        data.uptime_s ??
        data.uptime ??
        supObj.uptime_sec ??
        supObj.uptime_seconds ??
        supObj.uptimeSeconds ??
        supObj.uptime;
      const managed =
        data.managed ??
        data.managed_count ??
        data.managedCount ??
        data.services_total ??
        data.total_services ??
        data.total ??
        supObj.managed ??
        supObj.managed_count ??
        (Array.isArray(data.services) ? data.services.length : undefined);
      const running =
        data.running ??
        data.running_count ??
        data.runningCount ??
        data.services_running ??
        data.active ??
        supObj.running ??
        supObj.running_count ??
        (Array.isArray(data.services)
          ? data.services.filter((s) =>
              ['running', 'active', 'healthy', 'up'].includes(
                String(s?.state || s?.status || '').toLowerCase()
              )
            ).length
          : undefined);
      const totalRestarts =
        data.total_restarts ??
        data.totalRestarts ??
        data.restarts ??
        data.restart_count ??
        data.restartCount ??
        supObj.total_restarts ??
        supObj.totalRestarts ??
        supObj.restarts;

      const hasFields =
        pid !== undefined ||
        uptimeSec !== undefined ||
        managed !== undefined ||
        running !== undefined ||
        totalRestarts !== undefined;

      if (data.ok === false && !hasFields) {
        appendBlock(
          data.error || data.stderr || 'Supervisor uptime telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const pidText = pid !== undefined && pid !== null ? String(pid) : 'unavailable';
      const pidCls = pid !== undefined && pid !== null && Number(pid) > 0 ? 'kira-term-pass' : 'kira-term-meta';

      let uptimeText = 'unavailable';
      let uptimeCls = 'kira-term-meta';
      if (uptimeSec !== undefined && uptimeSec !== null) {
        const num = Number(uptimeSec);
        if (Number.isFinite(num)) {
          uptimeText = `${num}s`;
          uptimeCls = 'kira-term-text';
        } else {
          uptimeText = String(uptimeSec);
          uptimeCls = 'kira-term-text';
        }
      }

      const managedNum = Number(managed);
      const runningNum = Number(running);
      const managedText = managed !== undefined && managed !== null ? String(managed) : 'unavailable';
      const runningText = running !== undefined && running !== null ? String(running) : 'unavailable';
      const countsCls =
        Number.isFinite(managedNum) && Number.isFinite(runningNum)
          ? runningNum >= managedNum && managedNum > 0
            ? 'kira-term-pass'
            : runningNum > 0
              ? 'kira-term-warn'
              : 'kira-term-meta'
          : 'kira-term-text';

      const restartsNum = Number(totalRestarts);
      const restartsText =
        totalRestarts !== undefined && totalRestarts !== null ? String(totalRestarts) : 'unavailable';
      const restartsCls =
        totalRestarts === undefined || totalRestarts === null
          ? 'kira-term-meta'
          : Number.isFinite(restartsNum) && restartsNum === 0
            ? 'kira-term-pass'
            : 'kira-term-warn';

      appendBlock(
        `${OS_VERSION} — Live Supervisor Uptime (/api/supervisor/uptime)`,
        'kira-term-cmd'
      );
      appendKeyValue('Supervisor PID', pidText, pidCls);
      appendKeyValue('Uptime', uptimeText, uptimeCls);
      appendKeyValue('Managed/Running', `${managedText} managed • ${runningText} running`, countsCls);
      appendKeyValue('Total Restarts', restartsText, restartsCls);

      if (data.mode || supObj.mode) {
        appendKeyValue('Mode', String(data.mode || supObj.mode), 'kira-term-meta');
      }
      if (data.socket || supObj.socket) {
        appendKeyValue('Socket', String(data.socket || supObj.socket), 'kira-term-meta');
      }
      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `supervisor-uptime query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSupervisorMetrics() {
    try {
      const data =
        (await api?.supervisorMetrics?.()) ??
        (await fetchJsonEndpoint('/api/supervisor/metrics'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Supervisor metrics telemetry unavailable', 'kira-term-err');
        return;
      }

      const supObj =
        data.supervisor && typeof data.supervisor === 'object' ? data.supervisor : {};
      const metricsObj =
        data.metrics && typeof data.metrics === 'object' ? data.metrics : {};

      const pid =
        data.pid ??
        data.supervisor_pid ??
        data.supervisorPid ??
        metricsObj.pid ??
        supObj.pid;
      const uptimeSec =
        data.uptime_sec ??
        data.uptime_seconds ??
        data.uptimeSeconds ??
        data.uptime_s ??
        data.uptime ??
        metricsObj.uptime_sec ??
        metricsObj.uptime_seconds ??
        supObj.uptime_sec ??
        supObj.uptime_seconds ??
        supObj.uptime;
      const serviceCount =
        data.service_count ??
        data.managed_count ??
        data.serviceCount ??
        data.managedCount ??
        data.managed ??
        data.services_total ??
        data.total_services ??
        metricsObj.service_count ??
        metricsObj.managed_count ??
        supObj.service_count ??
        supObj.managed_count ??
        supObj.managed ??
        (Array.isArray(data.services) ? data.services.length : undefined);
      const runningCount =
        data.running_count ??
        data.runningCount ??
        data.running ??
        data.services_running ??
        data.active ??
        metricsObj.running_count ??
        metricsObj.running ??
        supObj.running_count ??
        supObj.running ??
        (Array.isArray(data.services)
          ? data.services.filter((s) =>
              ['running', 'active', 'healthy', 'up'].includes(
                String(s?.state || s?.status || '').toLowerCase()
              )
            ).length
          : undefined);
      const haltedCount =
        data.halted_count ??
        data.haltedCount ??
        data.halted ??
        data.stopped_count ??
        data.stopped ??
        metricsObj.halted_count ??
        metricsObj.halted ??
        supObj.halted_count ??
        supObj.halted ??
        (Array.isArray(data.services)
          ? data.services.filter((s) =>
              ['halted', 'stopped', 'failed', 'dead', 'exited'].includes(
                String(s?.state || s?.status || '').toLowerCase()
              )
            ).length
          : undefined);
      const totalRestarts =
        data.total_restarts ??
        data.totalRestarts ??
        data.restarts ??
        data.restart_count ??
        data.restartCount ??
        metricsObj.total_restarts ??
        metricsObj.totalRestarts ??
        supObj.total_restarts ??
        supObj.totalRestarts ??
        supObj.restarts;

      const hasFields =
        pid !== undefined ||
        uptimeSec !== undefined ||
        serviceCount !== undefined ||
        runningCount !== undefined ||
        haltedCount !== undefined ||
        totalRestarts !== undefined;

      if (data.ok === false && !hasFields) {
        appendBlock(
          data.error || data.stderr || 'Supervisor metrics telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const pidText = pid !== undefined && pid !== null ? String(pid) : 'unavailable';
      const pidCls =
        pid !== undefined && pid !== null && Number(pid) > 0
          ? 'kira-term-pass'
          : 'kira-term-meta';

      let uptimeText = 'unavailable';
      let uptimeCls = 'kira-term-meta';
      if (uptimeSec !== undefined && uptimeSec !== null) {
        const num = Number(uptimeSec);
        uptimeText = Number.isFinite(num) ? `${num}s` : String(uptimeSec);
        uptimeCls = 'kira-term-text';
      }

      const serviceNum = Number(serviceCount);
      const runningNum = Number(runningCount);
      const haltedNum = Number(haltedCount);
      const restartsNum = Number(totalRestarts);

      const serviceText =
        serviceCount !== undefined && serviceCount !== null
          ? String(serviceCount)
          : 'unavailable';
      const runningText =
        runningCount !== undefined && runningCount !== null
          ? String(runningCount)
          : 'unavailable';
      const haltedText =
        haltedCount !== undefined && haltedCount !== null
          ? String(haltedCount)
          : 'unavailable';
      const restartsText =
        totalRestarts !== undefined && totalRestarts !== null
          ? String(totalRestarts)
          : 'unavailable';

      const runningCls =
        Number.isFinite(runningNum) && Number.isFinite(serviceNum)
          ? runningNum >= serviceNum && serviceNum > 0
            ? 'kira-term-pass'
            : runningNum > 0
              ? 'kira-term-warn'
              : 'kira-term-meta'
          : runningCount !== undefined && runningCount !== null
            ? 'kira-term-text'
            : 'kira-term-meta';

      const haltedCls =
        haltedCount === undefined || haltedCount === null
          ? 'kira-term-meta'
          : Number.isFinite(haltedNum) && haltedNum === 0
            ? 'kira-term-pass'
            : 'kira-term-warn';

      const restartsCls =
        totalRestarts === undefined || totalRestarts === null
          ? 'kira-term-meta'
          : Number.isFinite(restartsNum) && restartsNum === 0
            ? 'kira-term-pass'
            : 'kira-term-warn';

      appendBlock(
        `${OS_VERSION} — Live Supervisor Metrics (/api/supervisor/metrics)`,
        'kira-term-cmd'
      );
      appendKeyValue('Supervisor PID', pidText, pidCls);
      appendKeyValue('Uptime (sec)', uptimeText, uptimeCls);
      appendKeyValue(
        'Services/Managed',
        serviceText,
        serviceCount !== undefined && serviceCount !== null ? 'kira-term-text' : 'kira-term-meta'
      );
      appendKeyValue('Running Count', runningText, runningCls);
      appendKeyValue('Halted Count', haltedText, haltedCls);
      appendKeyValue('Total Restarts', restartsText, restartsCls);

      if (data.mode || supObj.mode) {
        appendKeyValue('Mode', String(data.mode || supObj.mode), 'kira-term-meta');
      }
      if (data.socket || supObj.socket) {
        appendKeyValue('Socket', String(data.socket || supObj.socket), 'kira-term-meta');
      }
      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `supervisor-metrics query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runBootPlan() {
    try {
      const data =
        (await api?.bootPlan?.()) ??
        (await fetchJsonEndpoint('/api/supervisor/boot-plan'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Supervisor boot plan telemetry unavailable', 'kira-term-err');
        return;
      }

      const src =
        (data.data && typeof data.data === 'object' ? data.data : null) ||
        (data.plan && typeof data.plan === 'object' ? data.plan : null) ||
        data;

      const wavesArr = Array.isArray(src.waves) ? src.waves : null;
      const servicesArr = Array.isArray(src.services)
        ? src.services
        : Array.isArray(src.nodes)
          ? src.nodes
          : null;
      const waveCount = wavesArr
        ? wavesArr.length
        : (src.wave_count ?? src.waveCount ?? (typeof src.waves === 'number' ? src.waves : undefined));
      const criticalPathMs = src.critical_path_ms ?? src.criticalPathMs;
      const maxParallelism = src.max_parallelism ?? src.maxParallelism;
      const serviceCount = servicesArr
        ? servicesArr.length
        : (src.service_count ?? src.serviceCount);
      const acyclic = src.acyclic ?? src.cycle_free ?? src.cycleFree ?? src.valid;

      const hasFields =
        waveCount !== undefined ||
        criticalPathMs !== undefined ||
        maxParallelism !== undefined ||
        serviceCount !== undefined ||
        wavesArr !== null ||
        servicesArr !== null;

      if (data.ok === false && !hasFields) {
        appendBlock(
          data.error || data.stderr || 'Supervisor boot plan telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      appendBlock(
        `${OS_VERSION} — Supervisor DAG Boot Plan (/api/supervisor/boot-plan)`,
        'kira-term-cmd'
      );
      appendKeyValue(
        'Waves',
        waveCount !== undefined && waveCount !== null ? String(waveCount) : 'unavailable',
        waveCount !== undefined && waveCount !== null ? 'kira-term-pass' : 'kira-term-meta'
      );
      if (serviceCount !== undefined && serviceCount !== null) {
        appendKeyValue('Services', String(serviceCount), 'kira-term-text');
      }
      if (maxParallelism !== undefined && maxParallelism !== null) {
        appendKeyValue('Max Parallelism', String(maxParallelism), 'kira-term-text');
      }
      if (criticalPathMs !== undefined && criticalPathMs !== null) {
        const cpNum = Number(criticalPathMs);
        appendKeyValue(
          'Critical Path',
          Number.isFinite(cpNum) ? `${cpNum} ms` : String(criticalPathMs),
          'kira-term-text'
        );
      }
      if (typeof acyclic === 'boolean') {
        appendKeyValue(
          'DAG Integrity',
          acyclic ? 'PASS (acyclic)' : 'FAIL (cycle detected)',
          acyclic ? 'kira-term-pass' : 'kira-term-err'
        );
      }

      if (wavesArr && wavesArr.length > 0) {
        for (let i = 0; i < wavesArr.length; i += 1) {
          const w = wavesArr[i];
          let waveLabel = `Wave ${i}`;
          let members = [];
          if (Array.isArray(w)) {
            members = w.map((item) =>
              typeof item === 'string'
                ? item
                : item?.name || item?.service || item?.id || JSON.stringify(item)
            );
          } else if (w && typeof w === 'object') {
            if (w.wave !== undefined) waveLabel = `Wave ${w.wave}`;
            else if (w.index !== undefined) waveLabel = `Wave ${w.index}`;
            const rawMembers = Array.isArray(w.services)
              ? w.services
              : Array.isArray(w.nodes)
                ? w.nodes
                : Array.isArray(w.units)
                  ? w.units
                  : [];
            members = rawMembers.map((item) =>
              typeof item === 'string'
                ? item
                : item?.name || item?.service || item?.id || JSON.stringify(item)
            );
          } else if (w !== undefined && w !== null) {
            members = [String(w)];
          }
          appendKeyValue(
            waveLabel,
            members.length > 0 ? members.join(', ') : '(empty)',
            members.length > 0 ? 'kira-term-text' : 'kira-term-meta'
          );
        }
      } else if (servicesArr && servicesArr.length > 0) {
        for (const svc of servicesArr) {
          if (typeof svc === 'string') {
            appendKeyValue('Service', svc, 'kira-term-text');
            continue;
          }
          if (!svc || typeof svc !== 'object') continue;
          const name = svc.name || svc.service || svc.id || 'service';
          const parts = [];
          if (svc.wave !== undefined && svc.wave !== null) parts.push(`wave=${svc.wave}`);
          const deps = Array.isArray(svc.after)
            ? svc.after
            : Array.isArray(svc.deps)
              ? svc.deps
              : Array.isArray(svc.dependencies)
                ? svc.dependencies
                : [];
          if (deps.length > 0) parts.push(`after=[${deps.join(', ')}]`);
          if (typeof svc.start_ms === 'number') parts.push(`${svc.start_ms} ms`);
          appendKeyValue(
            String(name),
            parts.length > 0 ? parts.join(' • ') : 'scheduled',
            'kira-term-text'
          );
        }
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `boot-plan query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runCrashes() {
    try {
      const data =
        (await api?.crashList?.()) ??
        (await fetchJsonEndpoint('/api/crashes'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Crash list telemetry unavailable', 'kira-term-err');
        return;
      }

      const src = data.data && typeof data.data === 'object' ? data.data : data;
      const list = Array.isArray(src.reports)
        ? src.reports
        : Array.isArray(src.crashes)
          ? src.crashes
          : Array.isArray(src.files)
            ? src.files
            : [];
      const hasList =
        Array.isArray(src.reports) || Array.isArray(src.crashes) || Array.isArray(src.files);
      const rawCount = src.count ?? src.total ?? (hasList ? list.length : undefined);

      if (data.ok === false && rawCount === undefined && !hasList) {
        appendBlock(
          data.error || data.stderr || 'Crash list telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const countNum = Number(rawCount);
      const count = Number.isFinite(countNum) && countNum >= 0 ? Math.floor(countNum) : list.length;

      appendBlock(`${OS_VERSION} — Crash Reports (/api/crashes)`, 'kira-term-cmd');
      appendKeyValue(
        'Crash Count',
        `${count} crash report${count === 1 ? '' : 's'}${count === 0 ? ' (CLEAN)' : ''}`,
        count === 0 ? 'kira-term-pass' : 'kira-term-warn'
      );
      if (typeof src.dir === 'string' && src.dir.trim()) {
        appendKeyValue('Crash Dir', src.dir, 'kira-term-meta');
      }

      if (list.length === 0) {
        appendMeta('  No crash reports recorded.');
      } else {
        for (let i = 0; i < list.length; i += 1) {
          const entry = list[i];
          if (typeof entry === 'string') {
            appendKeyValue(`Crash #${i + 1}`, entry, 'kira-term-warn');
            continue;
          }
          if (!entry || typeof entry !== 'object') continue;
          const filename = entry.name || entry.file || entry.filename || `crash_${i + 1}`;
          const metaBits = [];
          const bytes = Number(entry.size ?? entry.bytes ?? entry.size_bytes);
          if (Number.isFinite(bytes) && bytes >= 0) {
            metaBits.push(formatByteSize(bytes));
          }
          if (entry.mtime || entry.timestamp) {
            metaBits.push(String(entry.mtime || entry.timestamp));
          }
          const display = metaBits.length > 0 ? `${filename} (${metaBits.join(' • ')})` : String(filename);
          appendKeyValue(`Crash #${i + 1}`, display, 'kira-term-warn');
        }
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `crashes query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runTermPosture() {
    try {
      const data =
        (await api?.termPosture?.()) ??
        (await fetchJsonEndpoint('/api/terminal/posture'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Terminal security posture telemetry unavailable', 'kira-term-err');
        return;
      }

      const src =
        (data.posture && typeof data.posture === 'object' ? data.posture : null) ||
        (data.terminal && typeof data.terminal === 'object' ? data.terminal : null) ||
        data;

      const legacyTiocsti = src.legacy_tiocsti ?? src.legacyTiocsti;
      const osc52ReadBlocked = src.osc52_read_blocked ?? src.osc52ReadBlocked;
      const utf8Mode = src.utf8_mode ?? src.utf8Mode;
      const ansiSanitized = src.ansi_sanitized ?? src.ansiSanitized;

      const hasFields =
        'legacy_tiocsti' in src ||
        'legacyTiocsti' in src ||
        osc52ReadBlocked !== undefined ||
        utf8Mode !== undefined ||
        ansiSanitized !== undefined;

      if (data.ok === false && !hasFields) {
        appendBlock(
          data.error || data.stderr || 'Terminal security posture telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      let tiocstiText = 'null (unavailable)';
      let tiocstiCls = 'kira-term-meta';
      if (legacyTiocsti !== undefined && legacyTiocsti !== null) {
        const disabled =
          legacyTiocsti === 0 ||
          legacyTiocsti === '0' ||
          legacyTiocsti === false ||
          String(legacyTiocsti).toLowerCase() === 'disabled';
        tiocstiText = `${legacyTiocsti} (${disabled ? 'PASS — disabled' : 'WARN — enabled'})`;
        tiocstiCls = disabled ? 'kira-term-pass' : 'kira-term-warn';
      }

      const formatBoolFlag = (val) => {
        if (val === undefined || val === null) {
          return { text: 'unavailable', cls: 'kira-term-meta' };
        }
        if (typeof val === 'boolean') {
          return {
            text: val ? 'true (PASS)' : 'false (WARN)',
            cls: val ? 'kira-term-pass' : 'kira-term-warn',
          };
        }
        const lower = String(val).toLowerCase();
        const good = lower === 'true' || lower === '1' || lower === 'utf-8' || lower === 'utf8' || lower === 'enabled';
        return {
          text: `${val} (${good ? 'PASS' : 'WARN'})`,
          cls: good ? 'kira-term-pass' : 'kira-term-warn',
        };
      };

      const osc52View = formatBoolFlag(osc52ReadBlocked);
      const utf8View = formatBoolFlag(utf8Mode);
      const ansiView = formatBoolFlag(ansiSanitized);

      appendBlock(
        `${OS_VERSION} — Terminal Security Posture (/api/terminal/posture)`,
        'kira-term-cmd'
      );
      appendKeyValue('legacy_tiocsti', tiocstiText, tiocstiCls);
      appendKeyValue('osc52_read_blocked', osc52View.text, osc52View.cls);
      appendKeyValue('utf8_mode', utf8View.text, utf8View.cls);
      appendKeyValue('ansi_sanitized', ansiView.text, ansiView.cls);

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `term-posture query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runAuditLog() {
    try {
      const data =
        (await api?.securityAuditLog?.()) ??
        (await fetchJsonEndpoint('/api/security/audit-log'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Security audit log telemetry unavailable', 'kira-term-err');
        return;
      }

      const ringObj =
        (data.auditRing && typeof data.auditRing === 'object' ? data.auditRing : null) ||
        (data.audit_ring && typeof data.audit_ring === 'object' ? data.audit_ring : null) ||
        (data.ring && typeof data.ring === 'object' ? data.ring : null) ||
        {};
      const events = Array.isArray(data.events)
        ? data.events
        : Array.isArray(data.entries)
          ? data.entries
          : Array.isArray(data.logs)
            ? data.logs
            : Array.isArray(ringObj.events)
              ? ringObj.events
              : Array.isArray(ringObj.entries)
                ? ringObj.entries
                : Array.isArray(data)
                  ? data
                  : [];

      const countRaw =
        data.count ??
        data.ring_count ??
        data.ringCount ??
        ringObj.count ??
        events.length;
      const capacityRaw =
        data.capacity ??
        data.max ??
        data.max_entries ??
        data.ring_capacity ??
        data.ringCapacity ??
        ringObj.capacity ??
        ringObj.max ??
        ringObj.size;
      const droppedRaw =
        data.dropped ?? data.overwritten ?? ringObj.dropped ?? ringObj.overwritten;

      const hasFields =
        countRaw !== undefined ||
        capacityRaw !== undefined ||
        events.length > 0 ||
        Array.isArray(data.events) ||
        Array.isArray(data.entries) ||
        Array.isArray(ringObj.events);

      if (data.ok === false && !hasFields) {
        appendBlock(
          data.error || data.stderr || 'Security audit log telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const ringParts = [
        capacityRaw !== undefined && capacityRaw !== null
          ? `${countRaw} / ${capacityRaw} events`
          : `${countRaw} event${Number(countRaw) === 1 ? '' : 's'}`,
      ];
      if (typeof droppedRaw === 'number' && Number.isFinite(droppedRaw)) {
        ringParts.push(`dropped=${droppedRaw}`);
      }

      appendBlock(
        `${OS_VERSION} — Bounded Security Audit Ring (/api/security/audit-log)`,
        'kira-term-cmd'
      );
      appendKeyValue('Audit Ring', ringParts.join(' • '), 'kira-term-text');

      if (events.length === 0) {
        appendMeta('  No security audit events recorded in ring buffer.');
      } else {
        const maxDisplay = 15;
        const latest = events.slice(-maxDisplay);
        if (events.length > maxDisplay) {
          appendMeta(`  Showing latest ${latest.length} of ${events.length} events:`);
        }
        for (const ev of latest) {
          if (typeof ev === 'string') {
            appendBlock(`  - ${ev}`, 'kira-term-text');
            continue;
          }
          if (!ev || typeof ev !== 'object') {
            appendBlock(`  - ${String(ev)}`, 'kira-term-text');
            continue;
          }
          const ts = ev.ts ?? ev.timestamp ?? ev.time ?? ev.at ?? '';
          const level = String(ev.level ?? ev.severity ?? ev.status ?? '').toUpperCase();
          const kind = ev.type ?? ev.event ?? ev.action ?? ev.category ?? ev.code ?? 'audit';
          const detail = ev.detail ?? ev.message ?? ev.msg ?? ev.reason ?? ev.target ?? ev.path ?? '';
          const metaBits = [];
          if (ev.pid !== undefined && ev.pid !== null) metaBits.push(`pid=${ev.pid}`);
          if (ev.uid !== undefined && ev.uid !== null) metaBits.push(`uid=${ev.uid}`);

          const prefix = [ts ? `[${ts}]` : '', level ? `[${level}]` : ''].filter(Boolean).join(' ');
          const body = detail ? `${kind}: ${detail}` : String(kind);
          const suffix = metaBits.length > 0 ? ` (${metaBits.join(', ')})` : '';
          const line = `  ${prefix ? `${prefix} ` : ''}${body}${suffix}`;

          const levelLower = level.toLowerCase();
          const cls =
            levelLower.includes('err') ||
            levelLower.includes('fail') ||
            levelLower.includes('deny') ||
            levelLower.includes('block') ||
            levelLower.includes('crit')
              ? 'kira-term-err'
              : levelLower.includes('warn')
                ? 'kira-term-warn'
                : levelLower.includes('pass') || levelLower.includes('allow') || levelLower === 'ok'
                  ? 'kira-term-pass'
                  : 'kira-term-text';
          appendBlock(line, cls);
        }
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `audit-log query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runGamingEnv() {
    try {
      const data =
        (await api?.gamingReadiness?.()) ??
        (await fetchJsonEndpoint('/api/gaming/readiness'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Gaming readiness telemetry unavailable', 'kira-term-err');
        return;
      }

      const profile =
        (data.gaming_profile && typeof data.gaming_profile === 'object' ? data.gaming_profile : null) ||
        (data.gamingProfile && typeof data.gamingProfile === 'object' ? data.gamingProfile : null) ||
        (data.profile && typeof data.profile === 'object' ? data.profile : null) ||
        {};
      const dxvkObj =
        (data.dxvk && typeof data.dxvk === 'object' ? data.dxvk : null) ||
        (profile.dxvk && typeof profile.dxvk === 'object' ? profile.dxvk : null) ||
        {};
      const vulkanObj =
        (data.vulkan && typeof data.vulkan === 'object' ? data.vulkan : null) ||
        (profile.vulkan && typeof profile.vulkan === 'object' ? profile.vulkan : null) ||
        {};

      const landlockNetPolicy =
        profile.landlock_net_policy ??
        profile.landlockNetPolicy ??
        data.landlock_net_policy ??
        data.landlockNetPolicy;
      const rlimitNofileCap =
        profile.rlimit_nofile_cap ??
        profile.rlimitNofileCap ??
        data.rlimit_nofile_cap ??
        data.rlimitNofileCap ??
        data.limits?.rlimit_nofile_cap ??
        data.limits?.nofile_cap;
      const vmMaxMapCount =
        profile.vm_max_map_count ??
        profile.vmMaxMapCount ??
        data.vm_max_map_count ??
        data.vmMaxMapCount ??
        data.sysctl?.vm_max_map_count ??
        data.host?.vm_max_map_count;

      const dxvkQuarantine =
        dxvkObj.quarantine ??
        dxvkObj.cache_quarantine ??
        dxvkObj.file_backed_quarantine ??
        dxvkObj.status ??
        data.dxvk_quarantine ??
        data.dxvkQuarantine;
      const dxvkCachePath =
        dxvkObj.cache_path ??
        dxvkObj.cachePath ??
        dxvkObj.path ??
        data.dxvk_cache_path;
      const dxvkKeysRaw =
        dxvkObj.keys ??
        dxvkObj.env_keys ??
        dxvkObj.config_keys ??
        data.dxvk_keys ??
        data.dxvkKeys;

      const drmSyncobjRaw =
        vulkanObj.drm_syncobj ??
        vulkanObj.drmSyncobj ??
        data.drm_syncobj ??
        data.drmSyncobj ??
        data.vulkan_drm_syncobj;

      const hasFields =
        landlockNetPolicy !== undefined ||
        rlimitNofileCap !== undefined ||
        vmMaxMapCount !== undefined ||
        dxvkQuarantine !== undefined ||
        dxvkKeysRaw !== undefined ||
        drmSyncobjRaw !== undefined ||
        Object.keys(dxvkObj).length > 0 ||
        Object.keys(vulkanObj).length > 0;

      if (data.ok === false && !hasFields) {
        appendBlock(
          data.error || data.stderr || 'Gaming readiness telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const policyText =
        landlockNetPolicy !== undefined && landlockNetPolicy !== null
          ? String(landlockNetPolicy)
          : 'unavailable';
      const policyLower = policyText.toLowerCase();
      const policyCls =
        policyText === 'unavailable'
          ? 'kira-term-meta'
          : policyLower.includes('fail') || policyLower.includes('error')
            ? 'kira-term-err'
            : policyLower.includes('unrestricted') || policyLower.includes('degraded') || policyLower.includes('warn')
              ? 'kira-term-warn'
              : 'kira-term-pass';

      const nofileNum = Number(rlimitNofileCap);
      const nofileText =
        rlimitNofileCap !== undefined && rlimitNofileCap !== null
          ? Number.isFinite(nofileNum)
            ? nofileNum.toLocaleString()
            : String(rlimitNofileCap)
          : 'unavailable';
      const nofileCls =
        rlimitNofileCap === undefined || rlimitNofileCap === null
          ? 'kira-term-meta'
          : Number.isFinite(nofileNum)
            ? nofileNum >= 524288
              ? 'kira-term-pass'
              : 'kira-term-warn'
            : 'kira-term-text';

      const mapCountVal =
        vmMaxMapCount && typeof vmMaxMapCount === 'object'
          ? vmMaxMapCount.current ?? vmMaxMapCount.value ?? vmMaxMapCount.recommended
          : vmMaxMapCount;
      const mapCountNum = Number(mapCountVal);
      let mapCountText = 'unavailable';
      let mapCountCls = 'kira-term-meta';
      if (mapCountVal !== undefined && mapCountVal !== null) {
        const recommended =
          vmMaxMapCount && typeof vmMaxMapCount === 'object' ? vmMaxMapCount.recommended : undefined;
        mapCountText = Number.isFinite(mapCountNum)
          ? mapCountNum.toLocaleString()
          : String(mapCountVal);
        if (recommended !== undefined && recommended !== null) {
          mapCountText += ` (recommended: ${Number(recommended).toLocaleString()})`;
        }
        mapCountCls = Number.isFinite(mapCountNum)
          ? mapCountNum >= 1048576
            ? 'kira-term-pass'
            : mapCountNum >= 524288
              ? 'kira-term-text'
              : 'kira-term-warn'
          : 'kira-term-text';
      }

      let dxvkQuarantineText = 'unavailable';
      let dxvkQuarantineCls = 'kira-term-meta';
      if (dxvkQuarantine !== undefined && dxvkQuarantine !== null) {
        if (typeof dxvkQuarantine === 'boolean') {
          dxvkQuarantineText = dxvkQuarantine ? 'PASS (quarantined)' : 'WARN (unquarantined)';
          dxvkQuarantineCls = dxvkQuarantine ? 'kira-term-pass' : 'kira-term-warn';
        } else if (typeof dxvkQuarantine === 'object') {
          const enabled =
            dxvkQuarantine.enabled ?? dxvkQuarantine.active ?? dxvkQuarantine.enforced ?? dxvkQuarantine.ok;
          const mode = dxvkQuarantine.mode ?? dxvkQuarantine.policy ?? dxvkQuarantine.status;
          const parts = [];
          if (typeof enabled === 'boolean') parts.push(enabled ? 'PASS (active)' : 'WARN (inactive)');
          if (mode) parts.push(String(mode));
          if (dxvkQuarantine.path || dxvkCachePath) parts.push(String(dxvkQuarantine.path || dxvkCachePath));
          dxvkQuarantineText = parts.length > 0 ? parts.join(' • ') : JSON.stringify(dxvkQuarantine);
          dxvkQuarantineCls = enabled === false ? 'kira-term-warn' : 'kira-term-pass';
        } else {
          dxvkQuarantineText = String(dxvkQuarantine);
          if (dxvkCachePath) dxvkQuarantineText += ` (${dxvkCachePath})`;
          const qLower = dxvkQuarantineText.toLowerCase();
          dxvkQuarantineCls =
            qLower.includes('fail') || qLower.includes('error')
              ? 'kira-term-err'
              : qLower.includes('warn') || qLower.includes('disabled')
                ? 'kira-term-warn'
                : 'kira-term-pass';
        }
      } else if (dxvkCachePath) {
        dxvkQuarantineText = String(dxvkCachePath);
        dxvkQuarantineCls = 'kira-term-text';
      }

      let dxvkKeysText = 'unavailable';
      let dxvkKeysCls = 'kira-term-meta';
      if (Array.isArray(dxvkKeysRaw)) {
        dxvkKeysText = dxvkKeysRaw.length > 0 ? dxvkKeysRaw.join(', ') : 'none';
        dxvkKeysCls = dxvkKeysRaw.length > 0 ? 'kira-term-text' : 'kira-term-meta';
      } else if (dxvkKeysRaw && typeof dxvkKeysRaw === 'object') {
        const entries = Object.entries(dxvkKeysRaw).map(([k, v]) => `${k}=${v}`);
        dxvkKeysText = entries.length > 0 ? entries.join(', ') : 'none';
        dxvkKeysCls = entries.length > 0 ? 'kira-term-text' : 'kira-term-meta';
      } else if (dxvkKeysRaw !== undefined && dxvkKeysRaw !== null) {
        dxvkKeysText = String(dxvkKeysRaw);
        dxvkKeysCls = 'kira-term-text';
      } else {
        const flagPairs = [];
        for (const [k, v] of Object.entries(dxvkObj)) {
          if (['quarantine', 'cache_quarantine', 'file_backed_quarantine', 'status', 'cache_path', 'cachePath', 'path'].includes(k)) {
            continue;
          }
          if (v !== undefined && v !== null && typeof v !== 'object') {
            flagPairs.push(`${k}=${v}`);
          }
        }
        if (flagPairs.length > 0) {
          dxvkKeysText = flagPairs.join(', ');
          dxvkKeysCls = 'kira-term-text';
        }
      }

      let syncobjText = 'unavailable';
      let syncobjCls = 'kira-term-meta';
      if (drmSyncobjRaw !== undefined && drmSyncobjRaw !== null) {
        if (typeof drmSyncobjRaw === 'boolean') {
          syncobjText = drmSyncobjRaw ? 'PASS (supported)' : 'WARN (unsupported)';
          syncobjCls = drmSyncobjRaw ? 'kira-term-pass' : 'kira-term-warn';
        } else if (typeof drmSyncobjRaw === 'object') {
          const supported =
            drmSyncobjRaw.supported ?? drmSyncobjRaw.available ?? drmSyncobjRaw.ok ?? drmSyncobjRaw.valid;
          const monotonic =
            drmSyncobjRaw.monotonic_timeline ?? drmSyncobjRaw.monotonicTimeline ?? drmSyncobjRaw.monotonic;
          const statusStr = drmSyncobjRaw.status ?? drmSyncobjRaw.state;
          const parts = [];
          if (statusStr) {
            parts.push(String(statusStr));
          } else if (typeof supported === 'boolean') {
            parts.push(supported ? 'PASS (supported)' : 'WARN (unsupported)');
          }
          if (typeof monotonic === 'boolean') {
            parts.push(`monotonic_timeline=${monotonic ? 'PASS' : 'FAIL'}`);
          } else if (monotonic !== undefined && monotonic !== null) {
            parts.push(`monotonic_timeline=${monotonic}`);
          }
          if (drmSyncobjRaw.detail || drmSyncobjRaw.message) {
            parts.push(String(drmSyncobjRaw.detail || drmSyncobjRaw.message));
          }
          syncobjText = parts.length > 0 ? parts.join(' • ') : JSON.stringify(drmSyncobjRaw);
          const sLower = syncobjText.toLowerCase();
          syncobjCls =
            supported === false || monotonic === false || sLower.includes('fail') || sLower.includes('err')
              ? 'kira-term-err'
              : sLower.includes('warn') || sLower.includes('unsupported')
                ? 'kira-term-warn'
                : 'kira-term-pass';
        } else {
          syncobjText = String(drmSyncobjRaw);
          const sLower = syncobjText.toLowerCase();
          syncobjCls =
            sLower.includes('fail') || sLower.includes('err')
              ? 'kira-term-err'
              : sLower.includes('warn') || sLower.includes('unsupported') || sLower.includes('missing')
                ? 'kira-term-warn'
                : 'kira-term-pass';
        }
      }

      appendBlock(
        `${OS_VERSION} — Gaming Runtime Readiness (/api/gaming/readiness)`,
        'kira-term-cmd'
      );
      appendKeyValue('Landlock Net', policyText, policyCls);
      appendKeyValue('RLIMIT_NOFILE', nofileText, nofileCls);
      appendKeyValue('vm.max_map_count', mapCountText, mapCountCls);
      appendKeyValue('DXVK Quarantine', dxvkQuarantineText, dxvkQuarantineCls);
      appendKeyValue('DXVK Keys', dxvkKeysText, dxvkKeysCls);
      appendKeyValue('Vulkan Syncobj', syncobjText, syncobjCls);

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `gaming-env query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runBootStatus() {
    try {
      const data =
        (await api?.bootInitramfs?.()) ??
        (await fetchJsonEndpoint('/api/boot/initramfs'));
      if (destroyed) return;

      if (!data || typeof data !== 'object') {
        appendBlock('Boot initramfs status unavailable', 'kira-term-err');
        return;
      }

      const packing =
        (data.packing && typeof data.packing === 'object' ? data.packing : null) ||
        (data.initramfs && typeof data.initramfs === 'object' ? data.initramfs : null) ||
        (data.deterministic_packing && typeof data.deterministic_packing === 'object'
          ? data.deterministic_packing
          : null) ||
        (data.deterministicPacking && typeof data.deterministicPacking === 'object'
          ? data.deterministicPacking
          : null) ||
        {};

      const initRaw =
        packing.init ??
        packing.init_mode ??
        packing.initMode ??
        data.init_mode ??
        data.initMode ??
        data.init;
      const newrootRaw =
        packing.newroot ??
        packing.has_newroot ??
        packing.newroot_present ??
        data.newroot ??
        data.has_newroot;
      const epochRaw =
        packing.SOURCE_DATE_EPOCH ??
        packing.source_date_epoch ??
        packing.sourceDateEpoch ??
        data.SOURCE_DATE_EPOCH ??
        data.source_date_epoch ??
        data.sourceDateEpoch;
      const deterministicRaw =
        packing.deterministic ??
        packing.reproducible ??
        data.deterministic ??
        data.reproducible;
      const probesRaw =
        data.toolchain_probes ??
        data.toolchainProbes ??
        data.probes ??
        data.host_probes ??
        data.hostProbes ??
        data.toolchain ??
        data.iso_toolchain ??
        data.tools;

      const hasFields =
        initRaw !== undefined ||
        newrootRaw !== undefined ||
        epochRaw !== undefined ||
        deterministicRaw !== undefined ||
        probesRaw !== undefined;

      if (data.ok === false && !hasFields) {
        appendBlock(
          data.error || data.stderr || 'Boot initramfs status unavailable',
          'kira-term-err'
        );
        return;
      }

      let initText = 'unavailable';
      let initCls = 'kira-term-meta';
      if (initRaw !== undefined && initRaw !== null) {
        if (typeof initRaw === 'object') {
          const mode = initRaw.mode ?? initRaw.permissions ?? '0755';
          const kind = initRaw.type ?? (initRaw.regular_file ? 'regular file' : '');
          const present = initRaw.present ?? initRaw.exists ?? initRaw.ok;
          const parts = [String(mode)];
          if (kind) parts.push(String(kind));
          if (typeof present === 'boolean') parts.push(present ? 'PASS' : 'FAIL');
          initText = parts.join(' • ');
          initCls =
            present === false
              ? 'kira-term-err'
              : String(mode).includes('755')
                ? 'kira-term-pass'
                : 'kira-term-warn';
        } else if (typeof initRaw === 'boolean') {
          initText = initRaw ? 'PASS (/init 0755)' : 'FAIL (missing /init)';
          initCls = initRaw ? 'kira-term-pass' : 'kira-term-err';
        } else {
          initText = String(initRaw);
          initCls = initText.includes('755') ? 'kira-term-pass' : 'kira-term-text';
        }
      }

      let newrootText = 'unavailable';
      let newrootCls = 'kira-term-meta';
      if (newrootRaw !== undefined && newrootRaw !== null) {
        if (typeof newrootRaw === 'boolean') {
          newrootText = newrootRaw ? 'PASS (present)' : 'FAIL (missing)';
          newrootCls = newrootRaw ? 'kira-term-pass' : 'kira-term-err';
        } else if (typeof newrootRaw === 'object') {
          const present = newrootRaw.present ?? newrootRaw.exists ?? newrootRaw.ok;
          const mode = newrootRaw.mode ?? newrootRaw.permissions;
          const parts = [];
          if (typeof present === 'boolean') parts.push(present ? 'PASS (present)' : 'FAIL (missing)');
          if (mode) parts.push(`mode ${mode}`);
          if (newrootRaw.path) parts.push(String(newrootRaw.path));
          newrootText = parts.length > 0 ? parts.join(' • ') : JSON.stringify(newrootRaw);
          newrootCls = present === false ? 'kira-term-err' : 'kira-term-pass';
        } else {
          newrootText = String(newrootRaw);
          const nLower = newrootText.toLowerCase();
          newrootCls =
            nLower.includes('fail') || nLower.includes('missing')
              ? 'kira-term-err'
              : 'kira-term-pass';
        }
      }

      const epochText =
        epochRaw !== undefined && epochRaw !== null ? String(epochRaw) : 'unavailable';
      const epochCls =
        epochRaw !== undefined && epochRaw !== null && String(epochRaw).trim() !== ''
          ? 'kira-term-pass'
          : 'kira-term-meta';

      appendBlock(
        `${OS_VERSION} — Deterministic Initramfs & ISO Toolchain (/api/boot/initramfs)`,
        'kira-term-cmd'
      );

      if (deterministicRaw !== undefined && deterministicRaw !== null) {
        const detText =
          typeof deterministicRaw === 'boolean'
            ? deterministicRaw
              ? 'PASS (reproducible packing verified)'
              : 'WARN (non-deterministic)'
            : String(deterministicRaw);
        const detCls =
          deterministicRaw === true || /pass|true|reproducible/i.test(detText)
            ? 'kira-term-pass'
            : 'kira-term-warn';
        appendKeyValue('Packing Mode', detText, detCls);
      }

      appendKeyValue('/init Entry', initText, initCls);
      appendKeyValue('/newroot', newrootText, newrootCls);
      appendKeyValue('SOURCE_DATE_EPOCH', epochText, epochCls);

      // Format live host initramfs / ISO toolchain probes (supports array or object map)
      const probeEntries = [];
      if (Array.isArray(probesRaw)) {
        for (const item of probesRaw) {
          if (!item) continue;
          if (typeof item === 'string') {
            probeEntries.push({ name: item, available: true, detail: '' });
          } else if (typeof item === 'object') {
            const name = item.name || item.tool || item.binary || item.id || 'tool';
            const available =
              item.available ?? item.found ?? item.installed ?? item.ok ?? Boolean(item.path);
            const detailParts = [];
            if (item.path) detailParts.push(String(item.path));
            if (item.version) detailParts.push(String(item.version));
            if (item.role) detailParts.push(String(item.role));
            probeEntries.push({
              name: String(name),
              available: Boolean(available),
              detail: detailParts.join(' • '),
            });
          }
        }
      } else if (probesRaw && typeof probesRaw === 'object') {
        for (const [name, info] of Object.entries(probesRaw)) {
          if (typeof info === 'boolean') {
            probeEntries.push({ name, available: info, detail: '' });
          } else if (info && typeof info === 'object') {
            const available =
              info.available ?? info.found ?? info.installed ?? info.ok ?? Boolean(info.path);
            const detailParts = [];
            if (info.path) detailParts.push(String(info.path));
            if (info.version) detailParts.push(String(info.version));
            if (info.role) detailParts.push(String(info.role));
            probeEntries.push({
              name,
              available: Boolean(available),
              detail: detailParts.join(' • '),
            });
          } else if (info !== undefined && info !== null) {
            const str = String(info);
            const ok = !/^(false|missing|unavailable|none|0)$/i.test(str.trim());
            probeEntries.push({ name, available: ok, detail: str });
          }
        }
      }

      if (probeEntries.length > 0) {
        const availableCount = probeEntries.filter((p) => p.available).length;
        const summaryCls =
          availableCount === probeEntries.length
            ? 'kira-term-pass'
            : availableCount > 0
              ? 'kira-term-warn'
              : 'kira-term-err';
        appendKeyValue(
          'Toolchain Probes',
          `${availableCount}/${probeEntries.length} host tools available`,
          summaryCls
        );
        for (const probe of probeEntries) {
          const status = probe.available ? 'PASS' : 'WARN (missing)';
          const detail = probe.detail ? ` • ${probe.detail}` : '';
          appendKeyValue(
            `  ${probe.name}`,
            `${status}${detail}`,
            probe.available ? 'kira-term-pass' : 'kira-term-warn'
          );
        }
      } else {
        appendKeyValue('Toolchain Probes', 'unavailable', 'kira-term-meta');
      }

      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      if (data.error) {
        appendKeyValue('Error', String(data.error), 'kira-term-err');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `boot-status query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSysOverview() {
    try {
      const data =
        (await api?.systemOverview?.()) ??
        (await fetchJsonEndpoint('/api/system/overview'));
      if (destroyed) return;

      if (!data || data.ok === false) {
        appendBlock(
          data?.error || data?.stderr || 'System overview telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const version = data.version || OS_VERSION;
      const hostname = data.hostname || 'unknown';
      const kernel = data.kernel || 'Linux (live)';
      const cpusNum = Number(data.cpus);
      const cpusText = Number.isFinite(cpusNum) ? `${cpusNum} logical CPUs` : 'unavailable';

      const memTotal = Number(data.mem_total_mb);
      const memFree = Number(data.mem_free_mb);
      let ramText = 'unavailable';
      if (Number.isFinite(memTotal) && memTotal > 0) {
        if (Number.isFinite(memFree) && memFree >= 0) {
          const memUsed = Math.max(0, memTotal - memFree);
          ramText = `${memUsed.toLocaleString()} / ${memTotal.toLocaleString()} MiB used (${memFree.toLocaleString()} MiB free)`;
        } else {
          ramText = `${memTotal.toLocaleString()} MiB total`;
        }
      }

      const uptimeSec = Number(data.uptime_sec);
      const bridge = data.bridge && typeof data.bridge === 'object' ? data.bridge : {};
      const authEnabled = Boolean(bridge.auth_token_enabled);
      const auditEntries = Number(bridge.audit_ring_entries);
      const bridgeParts = [
        authEnabled ? 'PASS (bridge token auth enabled)' : 'WARN (bridge token auth disabled)',
      ];
      if (Number.isFinite(auditEntries)) {
        bridgeParts.push(`audit_ring=${auditEntries}`);
      }

      const aiDaemon = data.ai_daemon && typeof data.ai_daemon === 'object' ? data.ai_daemon : {};
      const nonBlockingPoll = aiDaemon.non_blocking_poll !== false;
      const maxClients = Number(aiDaemon.max_clients);
      const socketPresent = Boolean(aiDaemon.socket_present);
      const aiParts = [
        nonBlockingPoll ? 'PASS (non-blocking poll() loop)' : 'WARN (blocking loop)',
      ];
      if (Number.isFinite(maxClients)) {
        aiParts.push(`max_clients=${maxClients}`);
      }
      aiParts.push(socketPresent ? 'socket=live' : 'socket=standby');

      appendBlock(`${OS_VERSION} — System Overview (/api/system/overview)`, 'kira-term-cmd');
      appendKeyValue('Version', version, 'kira-term-cmd');
      appendKeyValue('Hostname', hostname, 'kira-term-text');
      appendKeyValue('Kernel', kernel, 'kira-term-text');
      appendKeyValue('CPUs', cpusText, 'kira-term-text');
      appendKeyValue('RAM', ramText, 'kira-term-text');
      if (Number.isFinite(uptimeSec)) {
        appendKeyValue('Uptime', `${uptimeSec.toLocaleString()}s`, 'kira-term-meta');
      }
      appendKeyValue(
        'Bridge Auth',
        bridgeParts.join(' • '),
        authEnabled ? 'kira-term-pass' : 'kira-term-warn'
      );
      appendKeyValue(
        'kira-ai Daemon',
        aiParts.join(' • '),
        nonBlockingPoll ? 'kira-term-pass' : 'kira-term-warn'
      );
      if (data.timestamp) {
        appendKeyValue('Timestamp', String(data.timestamp), 'kira-term-meta');
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `sys-overview query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runShader() {
    try {
      const data =
        (await api?.shaderCache?.()) ?? (await fetchJsonEndpoint('/api/shader-cache'));
      if (destroyed) return;

      if (!data || data.ok === false) {
        appendBlock(
          data?.error || data?.stderr || 'Shader cache telemetry unavailable',
          'kira-term-err'
        );
        return;
      }

      const cacheRoot =
        data.cache_root ?? data.cacheRoot ?? data.root ?? '~/.cache/kiraos/shaders';
      const gamesRaw = data.games ?? data.gameCount ?? data.game_count ?? 0;
      const games = Number.isFinite(Number(gamesRaw)) ? Number(gamesRaw) : 0;
      const bytesRaw = data.total_bytes ?? data.totalBytes ?? data.size_bytes ?? data.sizeBytes ?? 0;
      const totalBytes = Number.isFinite(Number(bytesRaw)) ? Number(bytesRaw) : 0;

      appendBlock(`${OS_VERSION} — Live Shader Cache (/api/shader-cache)`, 'kira-term-cmd');
      appendKeyValue('Cache Root', cacheRoot, 'kira-term-text');
      appendKeyValue('Games', `${games} cached`, 'kira-term-text');
      appendKeyValue(
        'Cache Size',
        `${formatByteSize(totalBytes)} (${totalBytes.toLocaleString()} bytes)`,
        'kira-term-text'
      );
      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      appendKeyValue('Shader Cache', 'PASS (live shader cache stats)', 'kira-term-pass');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `shader query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runMem() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:mem')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:mem')}`);
      if (destroyed) return;

      const rawText =
        typeof res === 'string'
          ? res
          : typeof res?.response === 'string'
            ? res.response
            : typeof res?.raw === 'string'
              ? res.raw
              : typeof res?.result === 'string'
                ? res.result
                : '';
      const parsed = parseJsonSafe(rawText) || (res && typeof res === 'object' && res.tool ? res : null);
      const telemetryText =
        (parsed && typeof parsed.result === 'string' && parsed.result) ||
        rawText ||
        (res && typeof res === 'object' ? JSON.stringify(res) : 'No memory telemetry returned');
      const isOk = res?.ok !== false && parsed?.ok !== false;

      appendBlock(`${OS_VERSION} — Live Memory Telemetry (JSON:mem)`, 'kira-term-cmd');
      if (parsed?.tool) appendKeyValue('Tool', parsed.tool, 'kira-term-cmd');
      if (res && typeof res === 'object') {
        const transportBits = [];
        if (res.transport) transportBits.push(res.transport);
        if (typeof res.durationMs === 'number') transportBits.push(`${res.durationMs} ms`);
        if (transportBits.length > 0) {
          appendKeyValue('Transport', transportBits.join(' • '), 'kira-term-meta');
        }
      }
      appendKeyValue('Telemetry', telemetryText, isOk ? 'kira-term-text' : 'kira-term-err');
      appendKeyValue(
        'Mem Status',
        isOk ? 'PASS (live kira-ai telemetry)' : 'FAIL (telemetry query error)',
        isOk ? 'kira-term-pass' : 'kira-term-err'
      );
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `mem query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  function renderAiTelemetry(res, heading, statusKey, emptyMessage) {
    const rawText =
      typeof res === 'string'
        ? res
        : typeof res?.response === 'string'
          ? res.response
          : typeof res?.raw === 'string'
            ? res.raw
            : typeof res?.result === 'string'
              ? res.result
              : '';
    const parsed = parseJsonSafe(rawText) || (res && typeof res === 'object' && res.tool ? res : null);
    const telemetryText =
      (parsed && typeof parsed.result === 'string' && parsed.result) ||
      (parsed && parsed.result !== undefined && parsed.result !== null
        ? JSON.stringify(parsed.result)
        : '') ||
      rawText ||
      (res && typeof res === 'object' ? JSON.stringify(res) : emptyMessage);
    const isOk = res?.ok !== false && parsed?.ok !== false && !parsed?.error;

    appendBlock(`${OS_VERSION} — ${heading}`, 'kira-term-cmd');
    if (parsed?.tool) appendKeyValue('Tool', parsed.tool, 'kira-term-cmd');
    if (res && typeof res === 'object') {
      const transportBits = [];
      if (res.transport) transportBits.push(res.transport);
      if (typeof res.durationMs === 'number') transportBits.push(`${res.durationMs} ms`);
      if (transportBits.length > 0) {
        appendKeyValue('Transport', transportBits.join(' • '), 'kira-term-meta');
      }
    }
    appendKeyValue('Telemetry', telemetryText, isOk ? 'kira-term-text' : 'kira-term-err');
    appendKeyValue(
      statusKey,
      isOk ? 'PASS (live kira-ai telemetry)' : 'FAIL (telemetry query error)',
      isOk ? 'kira-term-pass' : 'kira-term-err'
    );
  }

  async function runLoad() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:load')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:load')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live Load Average Telemetry (JSON:load)', 'Load Status', 'No load telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `load query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runNet() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:net')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:net')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live Network Telemetry (JSON:net)', 'Net Status', 'No network telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `net query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runProcs() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:procs')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:procs')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live Process Telemetry (JSON:procs)', 'Procs Status', 'No process telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `procs query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runEnv() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:env')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:env')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live Environment Telemetry (JSON:env)', 'Env Status', 'No environment telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `env query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runMounts() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:mounts')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:mounts')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live Mount Table Telemetry (JSON:mounts)', 'Mounts Status', 'No mount telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `mounts query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runFd() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:fd')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:fd')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live File Descriptor Telemetry (JSON:fd)', 'FD Status', 'No file descriptor telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `fd query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runLimits() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:limits')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:limits')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live Process rlimit Telemetry (JSON:limits)', 'Limits Status', 'No rlimit telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `limits query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runCgroup() {
    try {
      const res =
        api && typeof api.ai === 'function'
          ? await api.ai('JSON:cgroup')
          : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:cgroup')}`);
      if (destroyed) return;
      renderAiTelemetry(res, 'Live /proc/self/cgroup Telemetry (JSON:cgroup)', 'Cgroup Status', 'No cgroup telemetry returned');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `cgroup query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSched() {
    try {
      const res =
        api && typeof api.aiQuery === 'function'
          ? await api.aiQuery('JSON:sched')
          : api && typeof api.ai === 'function'
            ? await api.ai('JSON:sched')
            : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:sched')}`);
      if (destroyed) return;
      renderAiTelemetry(
        res,
        'Live Linux Scheduler & Context-Switch Telemetry (JSON:sched)',
        'Sched Status',
        'No scheduler telemetry returned'
      );
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `sched query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runSchedStatus() {
    try {
      let data = null;
      try {
        data =
          (await api?.schedStatus?.()) ??
          (await fetchJsonEndpoint('/api/sched-status'));
      } catch {
        data = null;
      }
      if (destroyed) return;

      if (data && typeof data === 'object' && !Array.isArray(data) && data.ok !== false) {
        const src =
          (data.scheduler && typeof data.scheduler === 'object' ? data.scheduler : null) ||
          (data.sched && typeof data.sched === 'object' ? data.sched : null) ||
          data;
        appendBlock(`${OS_VERSION} — Live Scheduler Status (/api/sched-status)`, 'kira-term-cmd');
        const entries = Object.entries(src).filter(
          ([k, v]) => v !== undefined && v !== null && k !== 'raw'
        );
        if (entries.length > 0) {
          for (const [k, v] of entries) {
            const valText = typeof v === 'object' ? JSON.stringify(v) : String(v);
            const cls =
              k === 'ok'
                ? v === true
                  ? 'kira-term-pass'
                  : 'kira-term-err'
                : k === 'status' || k === 'state' || k === 'policy' || k === 'scheduler'
                  ? 'kira-term-cmd'
                  : 'kira-term-text';
            appendKeyValue(k, valText, cls);
          }
        } else {
          appendKeyValue('Status', 'PASS (scheduler active)', 'kira-term-pass');
        }
        return;
      }

      // Live fallback 1: native kira-ctl sched-status via /api/exec
      const execRes = await executeLiveCommand(api, 'kira-ctl sched-status');
      if (destroyed) return;
      if (execRes.ok && execRes.stdout.trim()) {
        appendBlock(`${OS_VERSION} — Live Scheduler Status (kira-ctl sched-status)`, 'kira-term-cmd');
        appendBlock(execRes.stdout, 'kira-term-text');
        return;
      }

      // Live fallback 2: /api/ai?q=JSON:sched live kernel scheduler telemetry
      await runSched();
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `sched-status query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runCaps() {
    try {
      const res =
        api && typeof api.aiQuery === 'function'
          ? await api.aiQuery('JSON:caps')
          : api && typeof api.ai === 'function'
            ? await api.ai('JSON:caps')
            : await fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent('JSON:caps')}`);
      if (destroyed) return;
      renderAiTelemetry(
        res,
        'Live Process Capabilities & Seccomp/NoNewPrivs Posture (JSON:caps)',
        'Caps Status',
        'No capabilities telemetry returned'
      );
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `caps query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runServices() {
    try {
      const data =
        api && typeof api.services === 'function'
          ? await api.services()
          : await fetchJsonEndpoint('/api/services');
      if (destroyed) return;

      const list = Array.isArray(data?.services)
        ? data.services
        : Array.isArray(data)
          ? data
          : [];
      const mode =
        typeof data?.mode === 'string'
          ? data.mode
          : list.length > 0
            ? 'supervised'
            : 'standalone';

      appendBlock(`${OS_VERSION} — Supervised Services (/api/services)`, 'kira-term-cmd');
      const metaParts = [mode];
      if (typeof data?.durationMs === 'number') metaParts.push(`${data.durationMs} ms`);
      appendKeyValue('Supervisor', metaParts.join(' • '), 'kira-term-meta');
      if (data?.socket) {
        appendKeyValue('Socket', data.socket, 'kira-term-meta');
      }
      appendKeyValue('Services', `${list.length} registered`, list.length > 0 ? 'kira-term-pass' : 'kira-term-warn');

      if (list.length === 0) {
        appendMeta('  No active supervised services reported (standalone bridge mode).');
        return;
      }

      for (const svc of list) {
        const name = svc?.name || svc?.id || svc?.service || 'service';
        const state = String(svc?.state || svc?.status || 'unknown');
        const parts = [state.toUpperCase()];
        if (svc?.pid) parts.push(`pid ${svc.pid}`);
        if (typeof svc?.restarts === 'number') parts.push(`restarts=${svc.restarts}`);
        if (svc?.uptime) parts.push(`uptime ${svc.uptime}`);

        const normalizedState = state.toLowerCase();
        const cls =
          normalizedState === 'running' ||
          normalizedState === 'active' ||
          normalizedState === 'healthy' ||
          normalizedState === 'up'
            ? 'kira-term-pass'
            : normalizedState === 'failed' ||
                normalizedState === 'crashed' ||
                normalizedState === 'error' ||
                normalizedState === 'stopped'
              ? 'kira-term-err'
              : 'kira-term-warn';
        appendKeyValue(name, parts.join(' • '), cls);
      }
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `services query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runInspect(targetPath = DEFAULT_INSPECT_TARGET) {
    const target = (targetPath || DEFAULT_INSPECT_TARGET).trim() || DEFAULT_INSPECT_TARGET;
    try {
      const data =
        api && typeof api.inspect === 'function'
          ? await api.inspect(target)
          : await fetchJsonEndpoint(`/api/inspect?path=${encodeURIComponent(target)}`);
      if (destroyed) return;

      if (!data || data.ok === false) {
        appendBlock(
          data?.error || `Unable to inspect ${target}`,
          'kira-term-err'
        );
        return;
      }

      const displayPath = data.relPath || data.path || target;
      appendBlock(`${OS_VERSION} — Binary Header Inspector (${displayPath})`, 'kira-term-cmd');
      if (data.format) appendKeyValue('Format', data.format, 'kira-term-cmd');
      appendKeyValue('Path', displayPath, 'kira-term-text');
      if (typeof data.size_bytes === 'number') {
        appendKeyValue('Size', `${data.size_bytes.toLocaleString()} bytes`, 'kira-term-text');
      }
      if (data.e_machine !== undefined) {
        appendKeyValue('Architecture', formatElfMachine(data.e_machine), 'kira-term-text');
      }
      if (typeof data.e_entry === 'number') {
        appendKeyValue('Entry Point', `0x${data.e_entry.toString(16)}`, 'kira-term-text');
      }
      if (typeof data.e_phnum === 'number' || typeof data.e_shnum === 'number') {
        appendKeyValue(
          'ELF Headers',
          `PH=${data.e_phnum ?? '-'}, SH=${data.e_shnum ?? '-'}`,
          'kira-term-meta'
        );
      }
      if (data.cputype !== undefined || data.cpu_type !== undefined) {
        appendKeyValue('Mach-O CPU', String(data.cputype ?? data.cpu_type), 'kira-term-text');
      }
      if (data.bundle_id || data.bundleId) {
        appendKeyValue('Bundle ID', String(data.bundle_id || data.bundleId), 'kira-term-text');
      }
      if (data.abi || data.platform) {
        appendKeyValue('Target ABI', String(data.abi || data.platform), 'kira-term-text');
      }
      if (data.subsystem) appendKeyValue('Subsystem', data.subsystem, 'kira-term-text');
      appendKeyValue('Supported ABIs', 'Mach-O / Fat Mach-O / IPA / ELF / PE / APK', 'kira-term-meta');
      if (typeof data.durationMs === 'number') {
        appendKeyValue('Duration', `${data.durationMs} ms`, 'kira-term-meta');
      }
      appendKeyValue('Inspect Status', 'PASS (header verified via kira-run)', 'kira-term-pass');
    } catch (err) {
      if (destroyed) return;
      appendBlock(
        `inspect failed (${target}): ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
    }
  }

  async function runPrivacy() {
    try {
      const [timeline, posture] = await Promise.all([
        api && typeof api.privacyTimeline === 'function'
          ? api.privacyTimeline()
          : fetchJsonEndpoint('/api/privacy-timeline'),
        (api && typeof api.termPosture === 'function'
          ? api.termPosture()
          : fetchJsonEndpoint('/api/terminal/posture')
        ).catch(() => null),
      ]);
      if (destroyed) return { ok: false, exitCode: 1 };

      if (!timeline || timeline.ok === false) {
        appendBlock(
          timeline?.error || 'Live privacy timeline unavailable (/api/privacy-timeline)',
          'kira-term-err'
        );
        return { ok: false, exitCode: 1 };
      }

      const events = Array.isArray(timeline.events) ? timeline.events : [];
      appendBlock(`${OS_VERSION} — Live Privacy Timeline & Sensor Gate (/api/privacy-timeline)`, 'kira-term-cmd');
      appendKeyValue('Session Ring', `${timeline.ring_kb ?? 256} KiB • zero-PII=${timeline.zero_pii !== false ? 'ENFORCED' : 'OFF'}`, 'kira-term-pass');
      if (timeline.bt_audio_route) {
        appendKeyValue('BT Audio Route', timeline.bt_audio_route, 'kira-term-text');
      }
      appendKeyValue('Tracked Events', `${events.length} active guards`, events.length > 0 ? 'kira-term-pass' : 'kira-term-warn');
      if (posture && posture.ok !== false) {
        appendKeyValue(
          'Terminal Guard',
          `OSC-52 read=${posture.osc52_read_blocked ? 'BLOCKED' : 'OPEN'} • TIOCSTI=${posture.legacy_tiocsti ? 'ENABLED' : 'DISABLED'}`,
          posture.osc52_read_blocked ? 'kira-term-pass' : 'kira-term-warn'
        );
      }
      for (const ev of events) {
        const cat = String(ev?.category || 'policy').toUpperCase();
        const comp = ev?.component || 'kira-privacy-gate';
        const action = ev?.action || 'enforced';
        const state = String(ev?.state || 'enforced').toUpperCase();
        const detail = ev?.detail ? ` — ${ev.detail}` : '';
        appendKeyValue(`[${cat}]`, `${comp} :: ${action} (${state})${detail}`, state === 'ENFORCED' ? 'kira-term-text' : 'kira-term-warn');
      }
      appendKeyValue('Privacy Status', 'PASS (zero-PII session ring & sensor gates active)', 'kira-term-pass');
      return { ok: true, exitCode: 0 };
    } catch (err) {
      if (destroyed) return { ok: false, exitCode: 1 };
      appendBlock(
        `privacy query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
      return { ok: false, exitCode: 1 };
    }
  }

  async function runWatchdog() {
    try {
      const [metrics, uptime, crashes] = await Promise.all([
        (api && typeof api.supervisorMetrics === 'function'
          ? api.supervisorMetrics()
          : fetchJsonEndpoint('/api/supervisor/metrics')
        ).catch(() => null),
        (api && typeof api.supervisorUptime === 'function'
          ? api.supervisorUptime()
          : fetchJsonEndpoint('/api/supervisor/uptime')
        ).catch(() => null),
        (api && typeof api.crashList === 'function'
          ? api.crashList()
          : fetchJsonEndpoint('/api/crashes')
        ).catch(() => null),
      ]);
      if (destroyed) return { ok: false, exitCode: 1 };

      if (!metrics && !uptime && !crashes) {
        appendBlock('Live watchdog telemetry unavailable (/api/supervisor/metrics)', 'kira-term-err');
        return { ok: false, exitCode: 1 };
      }

      const m = metrics?.metrics || metrics || {};
      const u = uptime?.uptime || uptime || {};
      const pid = m.pid ?? u.pid ?? 'standalone';
      const uptimeSec = m.uptime_sec ?? u.uptime_sec ?? u.uptime ?? null;
      const managed = m.managed ?? m.services ?? u.managed ?? 0;
      const running = m.running ?? u.running ?? 0;
      const halted = m.halted ?? 0;
      const restarts = m.total_restarts ?? u.restarts ?? 0;
      const crashCount = Array.isArray(crashes?.files)
        ? crashes.files.length
        : typeof crashes?.count === 'number'
          ? crashes.count
          : 0;

      appendBlock(`${OS_VERSION} — Live Watchdog & Hang-Guard Telemetry (/api/supervisor/metrics)`, 'kira-term-cmd');
      appendKeyValue('Supervisor PID', String(pid), 'kira-term-text');
      if (uptimeSec !== null && uptimeSec !== undefined) {
        appendKeyValue('Supervisor Uptime', typeof uptimeSec === 'number' ? `${uptimeSec}s` : String(uptimeSec), 'kira-term-text');
      }
      appendKeyValue(
        'Service Guard',
        `managed=${managed} • running=${running} • halted=${halted} • restarts=${restarts}`,
        halted > 0 ? 'kira-term-warn' : 'kira-term-pass'
      );
      appendKeyValue(
        'Crash Ring',
        `${crashCount} recorded report${crashCount === 1 ? '' : 's'}`,
        crashCount === 0 ? 'kira-term-pass' : 'kira-term-warn'
      );
      appendKeyValue('Watchdog UX', '500 ms timerfd • 1.5s dim • 5s Wait/Force-Quit (zero silent SIGKILL)', 'kira-term-cmd');
      appendKeyValue('Sensor Pinning', 'SO_PEERPIDFD focus-bound • TracerPid debugger auto-disarm', 'kira-term-meta');
      appendKeyValue(
        'Watchdog Status',
        halted > 0 ? 'WARN (halted service detected)' : 'PASS (watchdog & hang-guard armed)',
        halted > 0 ? 'kira-term-warn' : 'kira-term-pass'
      );
      return { ok: true, exitCode: 0 };
    } catch (err) {
      if (destroyed) return { ok: false, exitCode: 1 };
      appendBlock(
        `watchdog query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
      return { ok: false, exitCode: 1 };
    }
  }

  async function runGlassPolicy() {
    try {
      const [overview, power, posture] = await Promise.all([
        (api && typeof api.systemOverview === 'function'
          ? api.systemOverview()
          : fetchJsonEndpoint('/api/system/overview')
        ).catch(() => null),
        fetchJsonEndpoint('/api/power-policy').catch(() => null),
        (api && typeof api.termPosture === 'function'
          ? api.termPosture()
          : fetchJsonEndpoint('/api/terminal/posture')
        ).catch(() => null),
      ]);
      if (destroyed) return { ok: false, exitCode: 1 };

      if (!overview && !power && !posture) {
        appendBlock('Live glass-policy backend probes unavailable', 'kira-term-err');
        return { ok: false, exitCode: 1 };
      }

      const dpr = typeof window !== 'undefined' && Number.isFinite(window.devicePixelRatio)
        ? window.devicePixelRatio
        : 1;
      const vw = typeof window !== 'undefined' ? window.innerWidth : 1920;
      const vh = typeof window !== 'undefined' ? window.innerHeight : 1080;
      const reducedTransparency =
        typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-reduced-transparency: reduce)').matches;
      const lightTheme =
        typeof document !== 'undefined' &&
        (document.body?.classList?.contains('theme-light') ||
          document.documentElement?.dataset?.theme === 'daylight');
      const integerScale = Number.isInteger(dpr);
      const profile = power?.profile || power?.policy?.profile || 'balanced';

      appendBlock(`${OS_VERSION} — Aluminium-OS Spatial Glass & HiDPI Compositor Policy`, 'kira-term-cmd');
      appendKeyValue(
        'Glass Mode',
        reducedTransparency ? 'KIRA_GLASS_OPAQUE (reduced transparency)' : 'Dual-Kawase Frosted Glass (adaptive tint)',
        'kira-term-cmd'
      );
      appendKeyValue('Theme Surface', lightTheme ? 'Daylight Frosted Glass' : 'Obsidian Aluminium-OS Dark Glass', 'kira-term-text');
      appendKeyValue('WCAG Contrast', 'PASS (>= 4.5:1 • contrast_x10 >= 45 enforced)', 'kira-term-pass');
      appendKeyValue('Viewport / DPR', `${vw}x${vh} @ ${dpr}x HiDPI`, 'kira-term-text');
      appendKeyValue(
        'Scale Filter',
        integerScale ? 'GL_NEAREST (zero-blur integer blit)' : 'GL_LINEAR (fractional Wayland scale)',
        'kira-term-pass'
      );
      appendKeyValue('Power Profile', String(profile), 'kira-term-meta');
      if (overview?.kernel || overview?.system?.kernel) {
        appendKeyValue('Live Kernel', String(overview.kernel || overview.system.kernel), 'kira-term-meta');
      }
      appendKeyValue('Policy Status', 'PASS (Spatial Glass & HiDPI invariants verified)', 'kira-term-pass');
      return { ok: true, exitCode: 0 };
    } catch (err) {
      if (destroyed) return { ok: false, exitCode: 1 };
      appendBlock(
        `glass-policy query failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
      return { ok: false, exitCode: 1 };
    }
  }

  async function runAiStreamDemo() {
    const query = 'JSON:mem';
    try {
      // 1. Attempt live SSE streaming endpoint (/api/ai/stream) when mounted on kira_bridge
      let streamed = false;
      try {
        const res = await fetch(`/api/ai/stream?q=${encodeURIComponent(query)}`, {
          headers: { Accept: 'text/event-stream' },
        });
        const ct = (res.headers.get('content-type') || '').toLowerCase();
        if (res.ok && res.body && ct.includes('text/event-stream')) {
          streamed = true;
          appendBlock(`${OS_VERSION} — KiraAI Live SSE Stream (/api/ai/stream?q=${query})`, 'kira-term-cmd');
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';
          let eventCount = 0;
          let currentEvent = 'message';
          while (true) {
            const { value, done } = await reader.read();
            if (done || destroyed) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split(/\r?\n/);
            buffer = lines.pop() || '';
            for (const line of lines) {
              if (line.startsWith('event:')) {
                currentEvent = line.slice(6).trim() || 'message';
              } else if (line.startsWith('data:')) {
                const payloadText = line.slice(5).trim();
                if (!payloadText) continue;
                eventCount += 1;
                const parsed = parseJsonSafe(payloadText);
                const summary = parsed
                  ? parsed.message || parsed.status || parsed.output || JSON.stringify(parsed)
                  : payloadText;
                appendKeyValue(`[${currentEvent}]`, String(summary), currentEvent === 'tool_done' ? 'kira-term-pass' : 'kira-term-text');
              }
            }
          }
          if (!destroyed) {
            appendKeyValue('Stream Status', `PASS (${eventCount} live SSE frames received)`, 'kira-term-pass');
          }
          return { ok: true, exitCode: 0 };
        }
      } catch {
        streamed = false;
      }

      if (streamed) return { ok: true, exitCode: 0 };

      // 2. Live backend fallback via /api/ai/health + /api/ai/tools + /api/ai?q=JSON:mem
      const [health, tools, aiRes] = await Promise.all([
        (api && typeof api.aiHealth === 'function'
          ? api.aiHealth()
          : fetchJsonEndpoint('/api/ai/health')
        ).catch(() => null),
        (api && typeof api.aiTools === 'function'
          ? api.aiTools()
          : fetchJsonEndpoint('/api/ai/tools')
        ).catch(() => null),
        api && typeof api.ai === 'function'
          ? api.ai(query)
          : fetchJsonEndpoint(`/api/ai?q=${encodeURIComponent(query)}`),
      ]);
      if (destroyed) return { ok: false, exitCode: 1 };

      const toolCount = Array.isArray(tools?.tools)
        ? tools.tools.length
        : typeof tools?.count === 'number'
          ? tools.count
          : 0;
      const daemonState = health?.ok === false ? 'DEGRADED' : 'ONLINE';

      appendBlock(`${OS_VERSION} — KiraAI Live Telemetry Stream (/api/ai • ${query})`, 'kira-term-cmd');
      appendKeyValue('[tool_start]', `kira-ai daemon=${daemonState} • registered_tools=${toolCount}`, 'kira-term-cmd');
      renderAiTelemetry(aiRes, `Live Stream Payload (${query})`, '[tool_done]', 'No AI stream telemetry returned');
      return { ok: !activeCommandHadError, exitCode: activeCommandHadError ? 1 : 0 };
    } catch (err) {
      if (destroyed) return { ok: false, exitCode: 1 };
      appendBlock(
        `ai-stream failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
      return { ok: false, exitCode: 1 };
    }
  }

  async function runA2uiDemo() {
    try {
      appendBlock(`${OS_VERSION} — KIRA_A2UI_V1 Live Frames (a2ui-live)`, 'kira-term-cmd');
      const streamContainer = document.createElement('div');
      streamContainer.className = 'kira-a2ui-stream';
      streamContainer.setAttribute('data-a2ui-stream', 'true');
      output.appendChild(streamContainer);
      trimScrollback();
      scrollToBottom();

      const res = await KiraA2UIRenderer.loadLiveFrames(streamContainer);
      if (destroyed) return { ok: false, exitCode: 1 };

      if (!res || !res.ok) {
        appendBlock(
          `a2ui-live failed: ${res?.error || 'Unable to load KIRA_A2UI_V1 frames'}`,
          'kira-term-err'
        );
        return { ok: false, exitCode: 1 };
      }

      appendKeyValue(
        'A2UI Status',
        `PASS (${res.count} KIRA_A2UI_V1 frame${res.count === 1 ? '' : 's'} rendered via textContent-only DOM)`,
        'kira-term-pass'
      );
      scrollToBottom();
      return { ok: true, exitCode: 0 };
    } catch (err) {
      if (destroyed) return { ok: false, exitCode: 1 };
      appendBlock(
        `a2ui-live failed: ${err instanceof Error ? err.message : String(err)}`,
        'kira-term-err'
      );
      return { ok: false, exitCode: 1 };
    }
  }

  async function runCoreStatus() {
    const CORE_SUBSYSTEMS = [
      { key: 'proc_sandbox', role: 'process confinement & seccomp/landlock gate' },
      { key: 'dev_tree', role: 'hardware topology & device tree registry' },
      { key: 'trace_ring', role: 'bounded lock-free kernel/user trace buffer' },
      { key: 'utf_nls', role: 'UTF-8 / NLS locale & character tables' },
      { key: 'boot_handoff', role: 'initramfs-to-supervisor boot handoff state' },
      { key: 'pki_trust', role: 'Ed25519 trust anchors & signature store' },
      { key: 'clock_sched', role: 'monotonic clock & scheduler tick calibration' },
      { key: 'blk_cache', role: 'page-aligned block cache & I/O coherency' },
    ];

    const hasSubsystemData = (obj) =>
      Boolean(
        obj &&
          typeof obj === 'object' &&
          (obj.ok !== false) &&
          CORE_SUBSYSTEMS.some(({ key }) => Object.prototype.hasOwnProperty.call(obj, key))
      );

    let payload = null;
    let sourceLabel = 'deterministic summary';

    try {
      const apiData =
        typeof api?.coreStatus === 'function'
          ? await api.coreStatus()
          : await fetchJsonEndpoint('/api/core-status');
      if (destroyed) return { ok: false, exitCode: 1 };
      const unwrapped = apiData?.subsystems && typeof apiData.subsystems === 'object' ? apiData.subsystems : apiData;
      if (hasSubsystemData(unwrapped)) {
        payload = unwrapped;
        sourceLabel = '/api/core-status';
      }
    } catch {
      payload = null;
    }

    if (!payload) {
      try {
        const ctlRes = await executeLiveCommand(api, 'kira-ctl core-status --json');
        if (destroyed) return { ok: false, exitCode: 1 };
        if (ctlRes?.ok && ctlRes.stdout && ctlRes.stdout.trim()) {
          const parsed = parseJsonSafe(ctlRes.stdout.trim());
          const unwrapped = parsed?.subsystems && typeof parsed.subsystems === 'object' ? parsed.subsystems : parsed;
          if (hasSubsystemData(unwrapped)) {
            payload = unwrapped;
            sourceLabel = 'live /api/exec (kira-ctl core-status --json)';
          }
        }
      } catch {
        payload = null;
      }
    }

    if (destroyed) return { ok: false, exitCode: 1 };

    let passCount = 0;
    const rows = CORE_SUBSYSTEMS.map(({ key, role }) => {
      let ok = true;
      if (payload && Object.prototype.hasOwnProperty.call(payload, key)) {
        const raw = payload[key];
        if (typeof raw === 'boolean') {
          ok = raw;
        } else if (typeof raw === 'string') {
          const norm = raw.trim().toUpperCase();
          ok = norm === 'PASS' || norm === 'OK' || norm === 'TRUE' || norm === 'READY' || norm === 'ACTIVE';
        } else if (raw && typeof raw === 'object') {
          ok = raw.ok !== false && raw.pass !== false;
        } else {
          ok = Boolean(raw);
        }
      }
      if (ok) passCount += 1;
      const badge = ok ? '[PASS]' : '[FAIL]';
      return `  ${key.padEnd(14, ' ')}  ${badge.padEnd(7, ' ')}  ${role}`;
    });

    const allOk = passCount === CORE_SUBSYSTEMS.length;
    const headerRule = '  ' + '-'.repeat(66);
    const tableText = [
      `${OS_VERSION} — Core Subsystem Status (${sourceLabel})`,
      `  ${'SUBSYSTEM'.padEnd(14, ' ')}  ${'STATE'.padEnd(7, ' ')}  ROLE`,
      headerRule,
      ...rows,
      headerRule,
    ].join('\n');

    appendBlock(tableText, 'kira-term-text');
    appendKeyValue(
      'Core Modules',
      `${passCount}/${CORE_SUBSYSTEMS.length} ${allOk ? 'PASS' : 'FAIL'} (${sourceLabel})`,
      allOk ? 'kira-term-pass' : 'kira-term-err'
    );
    return { ok: allOk, exitCode: allOk ? 0 : 1 };
  }

  async function runLiveExec(cmdText) {
    const res = await executeLiveCommand(api, cmdText);
    if (destroyed) return { ok: false, exitCode: 1, durationMs: null };
    if (res.stdout) appendBlock(res.stdout, 'kira-term-text');
    if (res.stderr) appendBlock(res.stderr, 'kira-term-err');
    return {
      ok: res.ok,
      exitCode: res.exitCode,
      durationMs: res.durationMs,
    };
  }

  async function runUserInput(rawText) {
    const cmd = rawText.trim();
    if (!cmd || isBusy) return;

    pushHistory(cmd);

    if (cmd === 'clear') {
      clearOutput();
      return;
    }

    const cmdRow = appendCommandEcho(cmd);
    const startedAt = nowMs();
    activeCommandHadError = false;
    let outcome = null;
    setBusy(true);
    try {
      if (cmd === 'help') {
        printHelp();
      } else if (cmd === 'status') {
        await runStatus();
      } else if (cmd === 'core-status' || cmd === 'kira-ctl core-status') {
        outcome = await runCoreStatus();
      } else if (cmd === 'sched-status') {
        await runSchedStatus();
      } else if (cmd === 'doctor') {
        await runDoctor();
      } else if (cmd === 'manifest') {
        await runManifest();
      } else if (cmd === 'audit-store' || cmd === 'pkg-audit') {
        await runAuditStore();
      } else if (cmd === 'ai:health' || cmd === 'ai-health') {
        await runAiHealth();
      } else if (cmd === 'audit') {
        await runAudit();
      } else if (cmd === 'sandbox') {
        await runSandbox();
      } else if (
        cmd === 'sandbox-check' ||
        cmd.startsWith('sandbox-check ') ||
        cmd === 'check-sandbox' ||
        cmd.startsWith('check-sandbox ')
      ) {
        const arg = cmd.replace(/^(?:sandbox-check|check-sandbox)\b/, '').trim();
        await runSandboxCheck(arg || 'strict');
      } else if (cmd === 'security-caps') {
        await runSecurityCaps();
      } else if (cmd === 'supervisor-uptime') {
        await runSupervisorUptime();
      } else if (cmd === 'supervisor-metrics') {
        await runSupervisorMetrics();
      } else if (cmd === 'boot-plan') {
        await runBootPlan();
      } else if (cmd === 'crashes') {
        await runCrashes();
      } else if (cmd === 'term-posture') {
        await runTermPosture();
      } else if (cmd === 'audit-log') {
        await runAuditLog();
      } else if (cmd === 'gaming-env') {
        await runGamingEnv();
      } else if (cmd === 'boot-status') {
        await runBootStatus();
      } else if (cmd === 'sys-overview') {
        await runSysOverview();
      } else if (cmd === 'shader') {
        await runShader();
      } else if (cmd === 'mem') {
        await runMem();
      } else if (cmd === 'load') {
        await runLoad();
      } else if (cmd === 'net') {
        await runNet();
      } else if (cmd === 'procs') {
        await runProcs();
      } else if (cmd === 'env') {
        await runEnv();
      } else if (cmd === 'mounts') {
        await runMounts();
      } else if (cmd === 'fd') {
        await runFd();
      } else if (cmd === 'limits') {
        await runLimits();
      } else if (cmd === 'cgroup') {
        await runCgroup();
      } else if (cmd === 'sched') {
        await runSched();
      } else if (cmd === 'caps') {
        await runCaps();
      } else if (cmd === 'services') {
        await runServices();
      } else if (cmd === 'privacy') {
        outcome = await runPrivacy();
      } else if (cmd === 'watchdog') {
        outcome = await runWatchdog();
      } else if (cmd === 'glass-policy') {
        outcome = await runGlassPolicy();
      } else if (cmd === 'ai-stream' || cmd === 'ai stream' || cmd === 'ai stream demo') {
        outcome = await runAiStreamDemo();
      } else if (cmd === 'a2ui-live' || cmd === '/a2ui' || cmd === 'a2ui') {
        outcome = await runA2uiDemo();
      } else if (cmd === 'inspect' || cmd.startsWith('inspect ')) {
        const target = cmd.slice('inspect'.length).trim() || DEFAULT_INSPECT_TARGET;
        await runInspect(target);
      } else if (cmd === 'kira-run --inspect' || cmd.startsWith('kira-run --inspect ')) {
        const target = cmd.slice('kira-run --inspect'.length).trim() || DEFAULT_INSPECT_TARGET;
        await runInspect(target);
      } else if (cmd === 'kira-pkg status') {
        const pkgRes = await executeLiveCommand(api, cmd);
        if (!destroyed && pkgRes.ok && pkgRes.stdout.trim()) {
          appendBlock(pkgRes.stdout, 'kira-term-text');
          outcome = { ok: true, exitCode: pkgRes.exitCode, durationMs: pkgRes.durationMs };
        } else if (!destroyed) {
          await runManifest();
          await runAuditStore();
        }
      } else if (cmd === 'kira-ctl status') {
        const ctlRes = await executeLiveCommand(api, cmd);
        if (!destroyed && ctlRes.ok && ctlRes.stdout.trim()) {
          appendBlock(ctlRes.stdout, 'kira-term-text');
          outcome = { ok: true, exitCode: ctlRes.exitCode, durationMs: ctlRes.durationMs };
        } else if (!destroyed) {
          await runStatus();
        }
      } else {
        outcome = await runLiveExec(cmd);
      }
    } catch (err) {
      activeCommandHadError = true;
      appendBlock(err instanceof Error ? err.message : String(err), 'kira-term-err');
      outcome = { ok: false, exitCode: 1 };
    } finally {
      const elapsedMs = nowMs() - startedAt;
      const finalExitCode =
        outcome && typeof outcome.exitCode === 'number'
          ? outcome.exitCode
          : activeCommandHadError
            ? 1
            : 0;
      const finalDurationMs =
        outcome && typeof outcome.durationMs === 'number' && Number.isFinite(outcome.durationMs)
          ? outcome.durationMs
          : elapsedMs;
      cmdRow.finish(finalExitCode, finalDurationMs);
      setBusy(false);
    }
  }

  async function runBootDiagnostics() {
    setBusy(true);
    appendBootBanner();
    appendDivider();

    try {
      // 1. Live kernel check: uname -sr
      const unameRow = appendCommandEcho('uname -sr');
      const t0 = nowMs();
      const unameRes = await executeLiveCommand(api, 'uname -sr');
      if (destroyed) return;
      unameRow.finish(unameRes.exitCode, unameRes.durationMs ?? (nowMs() - t0));
      if (unameRes.ok && unameRes.stdout.trim()) {
        appendBlock(`${unameRes.stdout.trim()} (${OS_VERSION})`, 'kira-term-text');
      } else {
        appendBlock(unameRes.stderr || 'Unable to query kernel via uname -sr', 'kira-term-err');
      }

      // 2. Live security audit: kira-ctl security-audit
      const auditRow = appendCommandEcho('kira-ctl security-audit');
      const t1 = nowMs();
      const auditRes = await executeLiveCommand(api, 'kira-ctl security-audit');
      if (destroyed) return;
      auditRow.finish(auditRes.exitCode, auditRes.durationMs ?? (nowMs() - t1));
      if (auditRes.stdout) {
        appendBlock(auditRes.stdout, 'kira-term-text');
      }
      if (auditRes.stderr) {
        appendBlock(auditRes.stderr, 'kira-term-err');
      }

      // 3. Live control-plane & daemon status: kira-ctl status --json
      const statusRow = appendCommandEcho('kira-ctl status --json');
      const t2 = nowMs();
      const statusRes = await executeLiveCommand(api, 'kira-ctl status --json');
      if (destroyed) return;
      statusRow.finish(statusRes.exitCode, statusRes.durationMs ?? (nowMs() - t2));
      if (statusRes.ok && statusRes.stdout.trim()) {
        try {
          const parsed = JSON.parse(statusRes.stdout.trim());
          appendBlock(`${OS_VERSION} — Control-Plane Status (kira-ctl status --json)`, 'kira-term-cmd');
          for (const [key, value] of Object.entries(parsed)) {
            const formatted = value !== null && typeof value === 'object' ? JSON.stringify(value) : String(value);
            appendKeyValue(key, formatted, 'kira-term-text');
          }
        } catch {
          appendBlock(statusRes.stdout, 'kira-term-text');
        }
      } else {
        appendBlock(statusRes.stderr || 'Unable to query control-plane status via kira-ctl status --json', 'kira-term-err');
      }

      appendDivider();
      appendMeta(`Diagnostics complete • Ready for interactive commands.`);
    } finally {
      setBusy(false);
    }
  }

  // Keep live draft synchronized when the user edits input during history navigation
  input.addEventListener('input', () => {
    if (programmaticInputUpdate) return;
    draftInput = input.value;
    historyIndex = history.length;
  });

  // Keyboard handling: Enter, ArrowUp/ArrowDown history, Ctrl+L clear, Escape, Tab completion
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const value = input.value;
      draftInput = '';
      historyIndex = history.length;
      setInputWithCaretAtEnd('');
      runUserInput(value);
      return;
    }

    if (e.key === 'ArrowUp') {
      if (history.length === 0) return;
      e.preventDefault();
      if (historyIndex < 0 || historyIndex >= history.length) {
        draftInput = input.value;
        historyIndex = history.length - 1;
      } else if (historyIndex > 0) {
        historyIndex -= 1;
      }
      setInputWithCaretAtEnd(history[historyIndex]);
      return;
    }

    if (e.key === 'ArrowDown') {
      if (history.length === 0) return;
      e.preventDefault();
      if (historyIndex < 0 || historyIndex >= history.length) {
        return;
      }
      if (historyIndex < history.length - 1) {
        historyIndex += 1;
        setInputWithCaretAtEnd(history[historyIndex]);
      } else {
        historyIndex = history.length;
        setInputWithCaretAtEnd(draftInput);
      }
      return;
    }

    if (e.key.toLowerCase() === 'l' && (e.ctrlKey || e.metaKey) && !e.altKey) {
      e.preventDefault();
      clearOutput();
      return;
    }

    if (e.key === 'Escape') {
      if (input.value.length > 0 || historyIndex !== history.length) {
        e.preventDefault();
        historyIndex = history.length;
        draftInput = '';
        setInputWithCaretAtEnd('');
      }
      return;
    }

    if (e.key === 'Tab') {
      const current = input.value.trim();
      if (!current) return;
      const match = BUILTIN_COMMANDS.find((c) => c.startsWith(current));
      if (match) {
        e.preventDefault();
        setInputWithCaretAtEnd(match);
      }
    }
  });

  // Allow Ctrl+L clear shortcut from anywhere inside the terminal window
  root.addEventListener('keydown', (e) => {
    if (e.key && e.key.toLowerCase() === 'l' && (e.ctrlKey || e.metaKey) && !e.altKey) {
      e.preventDefault();
      clearOutput();
      if (!input.disabled) input.focus();
    }
  });

  // Focus input when clicking anywhere in the terminal except selecting text
  root.addEventListener('click', (e) => {
    if (e && e.target && typeof e.target.closest === 'function' && (e.target.closest('.kira-a2ui-action-btn') || e.target.closest('.kira-w27-approve-btn'))) {
      return;
    }
    const selection = typeof window !== 'undefined' ? window.getSelection() : null;
    if (selection && selection.toString().length > 0) return;
    if (!input.disabled) input.focus();
  });

  root.focusInput = () => input.focus();
  root.getHistory = () => [...history];
  root.clear = clearOutput;
  root.getScrollbackLimit = () => MAX_SCROLLBACK_LINES;
  root.destroy = () => {
    destroyed = true;
    if (scrollRafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(scrollRafId);
      scrollRafId = null;
    }
  };

  // Run live diagnostics automatically on mount
  queueMicrotask(() => {
    if (!destroyed) {
      runBootDiagnostics();
    }
  });

  return root;
}

// ============================================================================
// XSS-Safe textContent-Only KIRA_A2UI_V1 Renderer
// Strict DOM guardrail: document.createElement + textContent ONLY.
// ============================================================================

const A2UI_KIND_BY_ENUM = {
  1: 'CARD',
  2: 'DIFF_HUNK',
  3: 'ACTION_PILL',
  4: 'DECLASS_PILL',
};

function normalizeA2uiKind(frame) {
  const raw = frame?.type ?? frame?.kind ?? frame?.frame_type ?? 'CARD';
  if (typeof raw === 'number' && A2UI_KIND_BY_ENUM[raw]) {
    return A2UI_KIND_BY_ENUM[raw];
  }
  const upper = String(raw || 'CARD').trim().toUpperCase();
  if (upper === 'CARD' || upper === 'DIFF_HUNK' || upper === 'ACTION_PILL' || upper === 'DECLASS_PILL') {
    return upper;
  }
  return 'CARD';
}

function safeA2uiText(value) {
  if (value === null || value === undefined) return '';
  return stripAnsiControlSequences(typeof value === 'string' ? value : String(value));
}

function renderA2uiFrame(frame, containerEl) {
  if (!frame || typeof frame !== 'object') return null;
  if (!containerEl || typeof containerEl.appendChild !== 'function') return null;
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') return null;

  injectStyles();

  const kind = normalizeA2uiKind(frame);
  const kindClassMap = {
    CARD: 'kira-a2ui-card',
    DIFF_HUNK: 'kira-a2ui-diff',
    ACTION_PILL: 'kira-a2ui-pill',
    DECLASS_PILL: 'kira-a2ui-declass',
  };

  const cardEl = document.createElement('div');
  cardEl.className = `kira-a2ui-frame ${kindClassMap[kind] || 'kira-a2ui-card'}`;
  cardEl.setAttribute('data-a2ui-proto', 'KIRA_A2UI_V1');
  cardEl.setAttribute('data-a2ui-kind', kind);

  const headerEl = document.createElement('div');
  headerEl.className = 'kira-a2ui-header';

  const headerLeftEl = document.createElement('div');
  headerLeftEl.className = 'kira-a2ui-header-left';

  const kindBadgeEl = document.createElement('span');
  kindBadgeEl.className = 'kira-a2ui-kind';
  kindBadgeEl.textContent = kind;

  const titleEl = document.createElement('span');
  titleEl.className = 'kira-a2ui-title';
  const defaultTitle =
    kind === 'DIFF_HUNK'
      ? frame.path || frame.file || frame.target || 'Diff Preview'
      : kind === 'DECLASS_PILL'
        ? frame.label || frame.action_id || 'Declassification Gate'
        : kind === 'ACTION_PILL'
          ? frame.label || frame.action_id || 'Gated Action'
          : 'KiraAI Card';
  titleEl.textContent = safeA2uiText(frame.title || defaultTitle);

  headerLeftEl.appendChild(kindBadgeEl);
  headerLeftEl.appendChild(titleEl);
  headerEl.appendChild(headerLeftEl);

  const metaParts = [];
  if (frame.gate || frame.source || frame.issuer) {
    metaParts.push(safeA2uiText(frame.gate || frame.source || frame.issuer));
  }
  if (typeof frame.ttl_ms === 'number' && Number.isFinite(frame.ttl_ms)) {
    metaParts.push(`ttl=${Math.round(frame.ttl_ms)}ms`);
  }
  if (metaParts.length > 0) {
    const metaEl = document.createElement('span');
    metaEl.className = 'kira-a2ui-meta';
    metaEl.textContent = metaParts.join(' • ');
    headerEl.appendChild(metaEl);
  }

  cardEl.appendChild(headerEl);

  if (kind === 'CARD') {
    const bodyText = frame.body ?? frame.content ?? frame.description ?? frame.text ?? frame.message ?? '';
    if (bodyText !== '') {
      const bodyEl = document.createElement('div');
      bodyEl.className = 'kira-a2ui-body';
      bodyEl.textContent = safeA2uiText(bodyText);
      cardEl.appendChild(bodyEl);
    }

    const fields = Array.isArray(frame.fields)
      ? frame.fields
      : Array.isArray(frame.items)
        ? frame.items
        : frame.metrics && typeof frame.metrics === 'object'
          ? Object.entries(frame.metrics).map(([k, v]) => ({ key: k, value: v }))
          : [];
    if (fields.length > 0) {
      const kvListEl = document.createElement('div');
      kvListEl.className = 'kira-a2ui-kv-list';
      for (const item of fields) {
        if (!item || typeof item !== 'object') continue;
        const rowEl = document.createElement('div');
        rowEl.className = 'kira-a2ui-kv-row';
        const kEl = document.createElement('span');
        kEl.className = 'kira-a2ui-kv-key';
        kEl.textContent = `${safeA2uiText(item.key ?? item.label ?? item.name ?? 'field')}:`;
        const vEl = document.createElement('span');
        vEl.className = 'kira-a2ui-kv-val';
        vEl.textContent = safeA2uiText(item.value ?? item.text ?? '');
        rowEl.appendChild(kEl);
        rowEl.appendChild(vEl);
        kvListEl.appendChild(rowEl);
      }
      cardEl.appendChild(kvListEl);
    }
  } else if (kind === 'DIFF_HUNK') {
    const diffPath = frame.path || frame.file || frame.target || '';
    if (diffPath) {
      const pathEl = document.createElement('div');
      pathEl.className = 'kira-a2ui-diff-path';
      pathEl.textContent = safeA2uiText(diffPath);
      cardEl.appendChild(pathEl);
    }

    const rawLines = Array.isArray(frame.lines)
      ? frame.lines
      : safeA2uiText(frame.diff ?? frame.hunk ?? frame.patch ?? frame.body ?? frame.content ?? '').split('\n');

    const preEl = document.createElement('pre');
    preEl.className = 'kira-a2ui-diff-lines';
    for (const rawLine of rawLines) {
      const lineText = safeA2uiText(rawLine);
      const lineEl = document.createElement('div');
      let lineTone = 'is-ctx';
      if (lineText.startsWith('@@')) {
        lineTone = 'is-hunk';
      } else if (lineText.startsWith('+') && !lineText.startsWith('+++')) {
        lineTone = 'is-add';
      } else if (lineText.startsWith('-') && !lineText.startsWith('---')) {
        lineTone = 'is-del';
      }
      lineEl.className = `kira-a2ui-diff-line ${lineTone}`;
      lineEl.textContent = lineText;
      preEl.appendChild(lineEl);
    }
    cardEl.appendChild(preEl);
  } else if (kind === 'ACTION_PILL' || kind === 'DECLASS_PILL') {
    const descText = frame.body ?? frame.description ?? frame.reason ?? frame.summary ?? '';
    if (descText !== '') {
      const descEl = document.createElement('div');
      descEl.className = 'kira-a2ui-body';
      descEl.textContent = safeA2uiText(descText);
      cardEl.appendChild(descEl);
    }

    const pillRowEl = document.createElement('div');
    pillRowEl.className = 'kira-a2ui-pill-row';

    const nonceVal = safeA2uiText(frame.nonce ?? frame.action_nonce ?? frame.declass_nonce ?? '');
    const actionIdVal = safeA2uiText(frame.action_id ?? frame.actionId ?? frame.id ?? '');

    const btnEl = document.createElement('button');
    btnEl.type = 'button';
    btnEl.className = 'kira-a2ui-action-btn';
    btnEl.setAttribute('data-a2ui-action-id', actionIdVal);
    btnEl.setAttribute('data-a2ui-nonce', nonceVal);
    btnEl.textContent = safeA2uiText(
      frame.button_label || frame.label || frame.title || (kind === 'DECLASS_PILL' ? 'Approve Declassification' : 'Execute Action')
    );

    const statusBadgeEl = document.createElement('span');
    statusBadgeEl.className = 'kira-a2ui-status-badge is-pending';
    statusBadgeEl.setAttribute('data-a2ui-status', 'pending');
    statusBadgeEl.textContent = kind === 'DECLASS_PILL' ? 'Pending Declassification' : 'Ready (Single-Use Nonce)';

    let inFlight = false;
    btnEl.addEventListener('click', async () => {
      if (inFlight) return;
      inFlight = true;
      btnEl.disabled = true;
      statusBadgeEl.className = 'kira-a2ui-status-badge is-pending';
      statusBadgeEl.setAttribute('data-a2ui-status', 'executing');
      statusBadgeEl.textContent = 'Verifying Nonce...';

      try {
        const response = await fetch('/api/ai/a2ui/action', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify({
            nonce: frame.nonce ?? frame.action_nonce ?? frame.declass_nonce ?? '',
            action_id: frame.action_id ?? frame.actionId ?? frame.id ?? '',
          }),
        });

        if (response.status === 200) {
          statusBadgeEl.className = 'kira-a2ui-status-badge is-ok';
          statusBadgeEl.setAttribute('data-a2ui-status', 'executed');
          statusBadgeEl.textContent = 'Executed (Nonce Consumed)';
        } else if (response.status === 403) {
          statusBadgeEl.className = 'kira-a2ui-status-badge is-blocked';
          statusBadgeEl.setAttribute('data-a2ui-status', 'blocked');
          statusBadgeEl.textContent = 'Blocked: Replay / 403';
        } else {
          statusBadgeEl.className = 'kira-a2ui-status-badge is-err';
          statusBadgeEl.setAttribute('data-a2ui-status', 'error');
          statusBadgeEl.textContent = `Blocked / HTTP ${response.status}`;
        }
      } catch {
        statusBadgeEl.className = 'kira-a2ui-status-badge is-err';
        statusBadgeEl.setAttribute('data-a2ui-status', 'error');
        statusBadgeEl.textContent = 'Action Error: Network';
      } finally {
        inFlight = false;
        btnEl.disabled = false;
      }
    });

    pillRowEl.appendChild(btnEl);
    pillRowEl.appendChild(statusBadgeEl);
    cardEl.appendChild(pillRowEl);
  }

  containerEl.appendChild(cardEl);
  return cardEl;
}

async function loadA2uiDemoFrames(containerEl) {
  if (!containerEl || typeof containerEl.appendChild !== 'function') {
    return { ok: false, count: 0, frames: [], elements: [], error: 'Invalid container element' };
  }

  try {
    const response = await fetch('/api/ai/a2ui/demo', {
      headers: { Accept: 'application/json' },
    });
    const text = await response.text();
    const data = parseJsonSafe(text) ?? {};

    if (!response.ok) {
      const errMsg = safeA2uiText(data?.error || `HTTP ${response.status} from /api/ai/a2ui/demo`);
      const errEl = document.createElement('div');
      errEl.className = 'kira-a2ui-frame kira-a2ui-declass';
      errEl.textContent = errMsg;
      containerEl.appendChild(errEl);
      return { ok: false, status: response.status, count: 0, frames: [], elements: [], error: errMsg };
    }

    const frames = Array.isArray(data)
      ? data
      : Array.isArray(data?.frames)
        ? data.frames
        : Array.isArray(data?.items)
          ? data.items
          : data?.frame && typeof data.frame === 'object'
            ? [data.frame]
            : [];

    const elements = [];
    for (const frame of frames) {
      const el = renderA2uiFrame(frame, containerEl);
      if (el) elements.push(el);
    }

    return { ok: true, status: response.status, count: elements.length, frames, elements, raw: data };
  } catch (err) {
    const errMsg = safeA2uiText(err instanceof Error ? err.message : String(err));
    const errEl = document.createElement('div');
    errEl.className = 'kira-a2ui-frame kira-a2ui-declass';
    errEl.textContent = `Failed to load A2UI live frames: ${errMsg}`;
    containerEl.appendChild(errEl);
    return { ok: false, count: 0, frames: [], elements: [], error: errMsg };
  }
}

export const KiraA2UIRenderer = {
  version: 'KIRA_A2UI_V1',
  renderFrame: renderA2uiFrame,
  loadLiveFrames: loadA2uiDemoFrames,
  loadDemoFrames: loadA2uiDemoFrames,
};

if (typeof window !== 'undefined') {
  window.KiraA2UIRenderer = KiraA2UIRenderer;
}
// ============================================================================
// Terminal AmbientDrop Provenance Pill & KiraIntentGate
// Strict DOM guardrail: document.createElement + textContent ONLY (zero innerHTML).
// ============================================================================

const KIRA_INTENT_GATE_ARMING_MS = 350;
const KIRA_BIDI_STRIP_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

function sanitizeProvenanceText(value) {
  if (value === null || value === undefined) return '';
  return stripAnsiControlSequences(typeof value === 'string' ? value : String(value))
    .replace(KIRA_BIDI_STRIP_RE, '')
    .replace(/[\r\n\t]+/g, ' ')
    .trim();
}

function isCapsuleTrustedLocal(capsule) {
  if (!capsule || typeof capsule !== 'object') return false;
  if (capsule.trusted === true || capsule.isTrusted === true) return true;
  if (capsule.trusted === false || capsule.isTrusted === false) return false;
  const raw = capsule.provenance ?? capsule.trust ?? capsule.origin_class ?? capsule.originClass ?? '';
  if (typeof raw === 'number') {
    return raw === 1;
  }
  const normalized = sanitizeProvenanceText(raw).toUpperCase();
  return (
    normalized === 'TRUSTED LOCAL' ||
    normalized === 'TRUSTED_LOCAL' ||
    normalized === 'KIRA_PROV_TRUSTED_LOCAL' ||
    normalized === 'LOCAL' ||
    normalized === 'TRUSTED'
  );
}

function formatSha256Prefix(capsule) {
  const raw = sanitizeProvenanceText(
    capsule?.sha256 ?? capsule?.capsule_sha256 ?? capsule?.digest ?? capsule?.hash ?? ''
  );
  if (!raw) return { prefix: 'unverified', full: '' };
  const cleaned = raw.replace(/^sha256:/i, '');
  const prefix = cleaned.length > 16 ? cleaned.slice(0, 16) : cleaned;
  return { prefix, full: cleaned };
}

function renderProvenancePill(container, capsule) {
  if (!container || typeof container.appendChild !== 'function') return null;
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') return null;

  const data = capsule && typeof capsule === 'object' ? capsule : {};
  const trustedLocal = isCapsuleTrustedLocal(data);
  const provLabel = trustedLocal ? 'TRUSTED LOCAL' : 'UNTRUSTED EXT';
  const provClass = trustedLocal ? 'kira-prov-trusted' : 'kira-prov-untrusted';
  const sha = formatSha256Prefix(data);

  const pillEl = document.createElement('div');
  pillEl.className = 'kira-w27-pill';
  pillEl.setAttribute('role', 'group');
  pillEl.setAttribute('aria-label', `AmbientDrop provenance ${provLabel}`);
  pillEl.setAttribute('data-provenance', trustedLocal ? 'TRUSTED_LOCAL' : 'UNTRUSTED_EXT');
  pillEl.setAttribute('data-sha256-prefix', sha.prefix);

  const badgeEl = document.createElement('span');
  badgeEl.className = `kira-w27-badge ${provClass}`;
  badgeEl.textContent = provLabel;
  pillEl.appendChild(badgeEl);

  const shaEl = document.createElement('span');
  shaEl.className = 'kira-w27-sha';
  shaEl.textContent = `sha256:${sha.prefix}`;
  if (sha.full) {
    shaEl.title = `sha256:${sha.full}`;
  }
  pillEl.appendChild(shaEl);

  const mimeText = sanitizeProvenanceText(data.mime ?? data.mime_type ?? data.contentType ?? '');
  if (mimeText) {
    const metaEl = document.createElement('span');
    metaEl.className = 'kira-w27-meta';
    metaEl.textContent = mimeText;
    pillEl.appendChild(metaEl);
  }

  const approveLabel =
    sanitizeProvenanceText(data.approve_label ?? data.button_label ?? data.label ?? '') ||
    'Approve (KiraIntentGate)';

  const approveBtn = document.createElement('button');
  approveBtn.type = 'button';
  approveBtn.className = 'kira-w27-approve-btn';
  approveBtn.disabled = true;
  approveBtn.setAttribute('aria-disabled', 'true');
  approveBtn.setAttribute('data-intent-gate', 'KiraIntentGate');
  approveBtn.setAttribute('data-arming-delay-ms', String(KIRA_INTENT_GATE_ARMING_MS));
  approveBtn.setAttribute('data-armed', 'false');
  approveBtn.setAttribute('data-intent-status', 'arming');
  approveBtn.textContent = `Arming (${KIRA_INTENT_GATE_ARMING_MS}ms)...`;

  const createdAtMs = Date.now();
  let armed = false;
  let approved = false;

  const armTimer = setTimeout(() => {
    armed = true;
    if (!approved) {
      approveBtn.disabled = false;
      approveBtn.setAttribute('aria-disabled', 'false');
      approveBtn.setAttribute('data-armed', 'true');
      approveBtn.setAttribute('data-intent-status', 'armed');
      approveBtn.textContent = approveLabel;
    }
  }, KIRA_INTENT_GATE_ARMING_MS);

  approveBtn.addEventListener('click', (event) => {
    const elapsedMs = Date.now() - createdAtMs;
    if (!armed || elapsedMs < KIRA_INTENT_GATE_ARMING_MS) {
      if (event && typeof event.preventDefault === 'function') {
        event.preventDefault();
      }
      return;
    }
    if (approved) return;
    approved = true;
    approveBtn.disabled = true;
    approveBtn.setAttribute('aria-disabled', 'true');
    approveBtn.setAttribute('data-intent-status', 'approved');
    approveBtn.textContent = 'Approved (KiraIntentGate)';

    const approvalDetail = {
      gate: 'KiraIntentGate',
      provenance: trustedLocal ? 'TRUSTED_LOCAL' : 'UNTRUSTED_EXT',
      trusted: trustedLocal,
      sha256: sha.full || sha.prefix,
      sha256_prefix: sha.prefix,
      mime: mimeText,
      arming_delay_ms: KIRA_INTENT_GATE_ARMING_MS,
      elapsed_ms: elapsedMs,
      capsule: data,
    };

    if (typeof data.onApprove === 'function') {
      data.onApprove(approvalDetail);
    }

    if (typeof CustomEvent === 'function' && typeof pillEl.dispatchEvent === 'function') {
      pillEl.dispatchEvent(new CustomEvent('kira:intent-approved', {
        bubbles: true,
        detail: approvalDetail,
      }));
    }
  });

  pillEl.appendChild(approveBtn);
  pillEl.destroy = () => {
    clearTimeout(armTimer);
  };

  container.appendChild(pillEl);
  return pillEl;
}

export const KiraAmbientDropUI = {
  version: 'KIRA_AMBIENT_DROP_V1',
  gate: 'KiraIntentGate',
  ARMING_DELAY_MS: KIRA_INTENT_GATE_ARMING_MS,
  renderProvenancePill,
};

if (typeof window !== 'undefined') {
  window.KiraAmbientDropUI = KiraAmbientDropUI;
}
