/**
 * KiraOS v0.1.0-alpha — Dynamic Island & Control Center
 * Zero-dependency browser module with live /api/status telemetry,
 * Continuity Handoff, Audio/Media, Thermal/CPU, and KiraAI status in the
 * Dynamic Island, plus a Gaussian glass Control Center wired to
 * window.KiraTheme / document.documentElement.dataset.theme.
 */
(function initKiraIslandControlModule() {
  'use strict';

  const STYLE_ID = 'w42-island-control-styles';
  const ISLAND_ID = 'w42-dynamic-island';
  const CC_TRIGGER_ID = 'w42-cc-trigger';
  const CC_PANEL_ID = 'w42-control-center';
  const STATUS_POLL_MS = 10000;
  const STATUS_TIMEOUT_MS = 2500;

  const THEME_MODES = [
    { id: 'dark', label: 'Dark' },
    { id: 'light', label: 'Light' },
    { id: 'oled', label: 'OLED' },
  ];

  const ACCENT_SWATCHES = [
    { id: 'ocean', label: 'Ocean', hex: '#2563eb', darkHex: '#60a5fa' },
    { id: 'emerald', label: 'Emerald', hex: '#047857', darkHex: '#34d399' },
    { id: 'coral', label: 'Coral', hex: '#be123c', darkHex: '#fb7185' },
    { id: 'violet', label: 'Violet', hex: '#6d28d9', darkHex: '#a78bfa' },
    { id: 'amber', label: 'Amber', hex: '#d97706', darkHex: '#fbbf24' },
    { id: 'mono', label: 'Slate', hex: '#475569', darkHex: '#cbd5e1' },
  ];

  const PERF_MODES = [
    { id: 'eco-2g', label: 'Eco-2G', blur: '0px', saturate: '100%', zeroBlur: true },
    { id: 'balanced-4g', label: 'Balanced', blur: '20px', saturate: '165%', zeroBlur: false },
    { id: 'flagship-hidpi', label: 'HiDPI Glass', blur: '32px', saturate: '190%', zeroBlur: false },
  ];

  const CONNECTIVITY_ITEMS = [
    { id: 'wifi', label: 'Wi-Fi', onText: 'KiraNet · 6E', offText: 'Off', active: true, icon: 'wifi' },
    { id: 'bluetooth', label: 'Bluetooth', onText: 'Ready', offText: 'Off', active: true, icon: 'bluetooth' },
    { id: 'focus', label: 'Focus', onText: 'Do Not Disturb', offText: 'Off', active: false, icon: 'focus' },
    { id: 'gamemode', label: 'Game Mode', onText: 'Vulkan + FSR', offText: 'Balanced', active: false, icon: 'gamemode' },
  ];

  function getIconSvg(name) {
    switch (name) {
      case 'wifi':
        return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/></svg>';
      case 'bluetooth':
        return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6.5 6.5 17.5 17.5 12 23 12 1 17.5 6.5 6.5 17.5"/></svg>';
      case 'gamemode':
        return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.5" y="6.5" width="19" height="11" rx="4.5"/><path d="M6.5 12h4M8.5 10v4"/><circle cx="15.5" cy="11" r="0.8" fill="currentColor"/><circle cx="18" cy="13" r="0.8" fill="currentColor"/></svg>';
      case 'focus':
        return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
      case 'brightness':
        return '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>';
      case 'volume':
        return '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>';
      case 'handoff':
        return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="12" height="16" rx="2"/><rect x="13" y="8" width="8" height="12" rx="1.5"/></svg>';
      case 'cpu':
        return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>';
      case 'ai':
        return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z"/></svg>';
      case 'zap':
        return '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>';
      case 'cc':
      default:
        return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="6" rx="3"/><circle cx="16" cy="8" r="1.5" fill="currentColor"/><rect x="3" y="13" width="18" height="6" rx="3"/><circle cx="8" cy="16" r="1.5" fill="currentColor"/></svg>';
    }
  }

  function safeStorageGet(key, fallback) {
    try {
      const value = window.localStorage.getItem(key);
      return value !== null ? value : fallback;
    } catch {
      return fallback;
    }
  }

  function isFiniteNumeric(value) {
    return value !== null && value !== '' && typeof value !== 'boolean' && Number.isFinite(Number(value));
  }

  function safeStorageSet(key, value) {
    try {
      window.localStorage.setItem(key, String(value));
    } catch {
      // Ignore storage errors in restricted contexts.
    }
  }

  function normalizeStatusPayload(raw) {
    if (!raw || typeof raw !== 'object') {
      return {
        live: false,
        host: 'kira-host',
        cpus: null,
        ramGib: null,
        cpuLoadPct: null,
        tempC: null,
        kernel: null,
        vulkanIcds: null,
        aiStatus: 'Local Ready',
        handoffStatus: 'Ready · Nearby',
        version: 'v0.1.0-alpha',
      };
    }

    const sys = raw.system && typeof raw.system === 'object' ? raw.system : raw;
    const host = String(raw.host || raw.hostname || sys.host || sys.hostname || 'kira-host').trim() || 'kira-host';

    const rawCpus = raw.cpus ?? raw.cpu_count ?? sys.cpus ?? sys.cpu_count;
    const cpus = Number.isFinite(Number(rawCpus)) && Number(rawCpus) > 0 ? Math.round(Number(rawCpus)) : null;

    const rawRam = raw.ram_gib ?? raw.memory_gib ?? sys.ram_gib ?? sys.memory_gib;
    const ramGib = Number.isFinite(Number(rawRam)) && Number(rawRam) > 0 ? Number(Number(rawRam).toFixed(1)) : null;

    const rawLoad = raw.cpu_percent ?? raw.cpu_load ?? sys.cpu_percent ?? sys.cpu_load;
    const cpuLoadPct = Number.isFinite(Number(rawLoad)) ? Math.max(0, Math.min(100, Math.round(Number(rawLoad)))) : null;

    const rawTemp = raw.thermal_c ?? raw.temp_c ?? sys.thermal_c ?? sys.temp_c;
    const tempC = Number.isFinite(Number(rawTemp)) ? Math.round(Number(rawTemp)) : null;

    const kernelRaw = raw.kernel ?? sys.kernel ?? null;
    const kernel = kernelRaw ? String(kernelRaw).trim() : null;

    let vulkanIcds = null;
    if (Array.isArray(raw.vulkan_icds)) {
      vulkanIcds = raw.vulkan_icds.length;
    } else if (Number.isFinite(Number(raw.vulkan_icd_count))) {
      vulkanIcds = Math.max(0, Math.round(Number(raw.vulkan_icd_count)));
    }

    const aiStatus = String(raw.ai_status || raw.kiraai_status || 'Local Ready').trim() || 'Local Ready';
    const handoffStatus = String(raw.handoff_status || raw.continuity_status || 'Ready · Nearby').trim() || 'Ready · Nearby';
    const version = String(raw.version || raw.os_version || 'v0.1.0-alpha').trim() || 'v0.1.0-alpha';

    return {
      live: true,
      host,
      cpus,
      ramGib,
      cpuLoadPct,
      tempC,
      kernel,
      vulkanIcds,
      aiStatus,
      handoffStatus,
      version,
    };
  }

  function formatStatusSummary(status) {
    if (!status || !status.live) {
      return 'KiraOS · Local Shell · Offline Mode';
    }
    const parts = [status.host];
    if (status.cpus != null) parts.push(`${status.cpus} vCPU`);
    if (status.ramGib != null) parts.push(`${status.ramGib} GiB`);
    if (status.vulkanIcds != null) parts.push(`${status.vulkanIcds} Vulkan ICD${status.vulkanIcds === 1 ? '' : 's'}`);
    if (status.kernel) parts.push(status.kernel);
    return parts.join(' · ');
  }

  async function fetchLiveStatus() {
    if (typeof fetch !== 'function') {
      return normalizeStatusPayload(null);
    }

    let timer = null;
    let controller = null;
    try {
      if (typeof AbortController === 'function') {
        controller = new AbortController();
        timer = window.setTimeout(() => controller.abort(), STATUS_TIMEOUT_MS);
      }
      const response = await fetch('/api/status', {
        headers: { Accept: 'application/json' },
        cache: 'no-store',
        signal: controller ? controller.signal : undefined,
      });
      if (!response || !response.ok) {
        return normalizeStatusPayload(null);
      }
      const data = await response.json().catch(() => null);
      return normalizeStatusPayload(data);
    } catch {
      return normalizeStatusPayload(null);
    } finally {
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    }
  }

  function injectStyles() {
    if (document.getElementById(STYLE_ID)) return;

    const style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = `
      :root {
        --w42-glass-blur: 20px;
        --w42-glass-saturate: 165%;
        --w42-display-brightness: 85%;
        --w42-audio-volume: 72%;
        --w42-island-bg: rgba(9, 11, 17, 0.90);
        --w42-island-bg-expanded: rgba(10, 13, 21, 0.95);
        --w42-island-border: rgba(255, 255, 255, 0.14);
        --w42-island-fg: #f8fafc;
        --w42-island-muted: #94a3b8;
        --w42-island-tile-bg: rgba(255, 255, 255, 0.06);
        --w42-cc-bg: rgba(16, 20, 30, 0.78);
        --w42-cc-border: rgba(255, 255, 255, 0.16);
        --w42-cc-fg: #f8fafc;
        --w42-cc-muted: #94a3b8;
        --w42-cc-card-bg: rgba(255, 255, 255, 0.06);
        --w42-cc-card-border: rgba(255, 255, 255, 0.11);
        --w42-accent: #60a5fa;
        --w42-accent-soft: rgba(96, 165, 250, 0.22);
        --w42-accent-border: rgba(96, 165, 250, 0.52);
        --w42-emerald: #10b981;
        --w42-amber: #f59e0b;
      }

      /* OLED Pure-Black Theme Surface Tokens */
      html[data-theme="oled"] {
        --bg-base: #000000;
        --bg-surface: #050507;
        --glass-topbar: rgba(0, 0, 0, 0.94);
        --glass-menubar: rgba(0, 0, 0, 0.94);
        --w42-island-bg: rgba(0, 0, 0, 0.98);
        --w42-island-bg-expanded: rgba(2, 2, 4, 0.99);
        --w42-island-border: rgba(255, 255, 255, 0.16);
        --w42-cc-bg: rgba(3, 3, 6, 0.94);
        --w42-cc-border: rgba(255, 255, 255, 0.16);
        --w42-cc-card-bg: rgba(255, 255, 255, 0.05);
        --w42-cc-card-border: rgba(255, 255, 255, 0.12);
      }

      html[data-theme="oled"] body,
      html[data-theme="oled"] #desktop.kira-desktop {
        background: #000000 !important;
      }

      /* Light Theme Surface Tokens */
      html[data-theme="light"] {
        --w42-island-bg: rgba(15, 20, 30, 0.90);
        --w42-island-bg-expanded: rgba(15, 20, 30, 0.95);
        --w42-island-border: rgba(255, 255, 255, 0.16);
        --w42-cc-bg: rgba(248, 250, 252, 0.84);
        --w42-cc-border: rgba(15, 23, 42, 0.14);
        --w42-cc-fg: #0f172a;
        --w42-cc-muted: #475569;
        --w42-cc-card-bg: rgba(15, 23, 42, 0.045);
        --w42-cc-card-border: rgba(15, 23, 42, 0.10);
      }

      /* Eco-2G Zero-Blur Mode */
      html[data-perf="fast"] .w42-dynamic-island,
      html[data-w42-perf="eco-2g"] .w42-dynamic-island,
      html[data-perf="fast"] .w42-control-center,
      html[data-w42-perf="eco-2g"] .w42-control-center {
        backdrop-filter: none !important;
        -webkit-backdrop-filter: none !important;
      }

      html[data-perf="fast"] .w42-control-center,
      html[data-w42-perf="eco-2g"] .w42-control-center {
        background: #121622;
      }

      html[data-theme="light"][data-perf="fast"] .w42-control-center,
      html[data-theme="light"][data-w42-perf="eco-2g"] .w42-control-center {
        background: #f8fafc;
      }

      html[data-theme="oled"][data-perf="fast"] .w42-control-center,
      html[data-theme="oled"][data-w42-perf="eco-2g"] .w42-control-center {
        background: #000000;
      }

      /* Dynamic Island — Centered Fixed Overlay (zero top-bar layout shift or collision at 1920x1080) */
      .w42-dynamic-island {
        position: fixed !important;
        top: 6px !important;
        left: 50% !important;
        transform: translateX(-50%) !important;
        display: inline-flex;
        flex-direction: column;
        align-items: stretch;
        width: 248px;
        min-width: 224px;
        max-width: min(392px, calc(100vw - 32px));
        min-height: 24px;
        padding: 3px 11px;
        border-radius: 999px;
        background: var(--w42-island-bg);
        border: 1px solid var(--w42-island-border);
        color: var(--w42-island-fg);
        font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif);
        font-size: 11.5px;
        line-height: 1.25;
        box-shadow: 0 6px 20px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.08);
        backdrop-filter: blur(var(--w42-glass-blur)) saturate(var(--w42-glass-saturate));
        -webkit-backdrop-filter: blur(var(--w42-glass-blur)) saturate(var(--w42-glass-saturate));
        cursor: pointer;
        user-select: none;
        box-sizing: border-box;
        z-index: 9520;
        transition: width 240ms cubic-bezier(0.22, 1, 0.36, 1),
                    border-radius 240ms cubic-bezier(0.22, 1, 0.36, 1),
                    padding 220ms cubic-bezier(0.22, 1, 0.36, 1),
                    box-shadow 220ms ease,
                    background-color 220ms ease;
      }

      .w42-dynamic-island:hover {
        border-color: rgba(255, 255, 255, 0.24);
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.52), inset 0 1px 0 rgba(255, 255, 255, 0.12);
      }

      .w42-dynamic-island:focus-visible {
        outline: 2px solid var(--w42-accent);
        outline-offset: 2px;
      }

      .w42-dynamic-island.is-expanded {
        width: min(384px, calc(100vw - 32px));
        border-radius: 20px;
        padding: 10px 13px 12px;
        background: var(--w42-island-bg-expanded);
        box-shadow: 0 20px 48px rgba(0, 0, 0, 0.62), inset 0 1px 0 rgba(255, 255, 255, 0.12);
      }

      .w42-island-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        min-height: 18px;
      }

      .w42-island-brand {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-weight: 600;
        letter-spacing: -0.01em;
        white-space: nowrap;
      }

      .w42-island-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: var(--w42-emerald);
        box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7);
        animation: w42PulseEmerald 2.2s ease-in-out infinite;
        flex-shrink: 0;
      }

      .w42-dynamic-island.is-offline .w42-island-dot {
        background: var(--w42-amber);
        box-shadow: none;
        animation: none;
      }

      @keyframes w42PulseEmerald {
        0% {
          box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.72);
          opacity: 1;
        }
        65% {
          box-shadow: 0 0 0 5px rgba(16, 185, 129, 0);
          opacity: 0.92;
        }
        100% {
          box-shadow: 0 0 0 0 rgba(16, 185, 129, 0);
          opacity: 1;
        }
      }

      .w42-island-telemetry {
        display: inline-flex;
        align-items: center;
        padding: 1px 7px;
        border-radius: 999px;
        background: rgba(16, 185, 129, 0.14);
        border: 1px solid rgba(16, 185, 129, 0.30);
        color: #a7f3d0;
        font-size: 10.5px;
        font-weight: 500;
        font-variant-numeric: tabular-nums;
        white-space: nowrap;
      }

      .w42-dynamic-island.is-offline .w42-island-telemetry {
        background: rgba(245, 158, 11, 0.14);
        border-color: rgba(245, 158, 11, 0.32);
        color: #fde68a;
      }

      .w42-island-details {
        display: flex;
        flex-direction: column;
        gap: 7px;
        max-height: 0;
        margin-top: 0;
        padding-top: 0;
        border-top: 1px solid transparent;
        opacity: 0;
        transform: translateY(-4px);
        overflow: hidden;
        pointer-events: none;
        visibility: hidden;
        transition: max-height 240ms cubic-bezier(0.22, 1, 0.36, 1),
                    opacity 190ms ease,
                    transform 220ms cubic-bezier(0.22, 1, 0.36, 1),
                    margin-top 200ms ease,
                    padding-top 200ms ease,
                    border-color 200ms ease,
                    visibility 200ms ease;
      }

      .w42-dynamic-island.is-expanded .w42-island-details {
        max-height: 260px;
        margin-top: 9px;
        padding-top: 9px;
        border-top-color: rgba(255, 255, 255, 0.10);
        opacity: 1;
        transform: translateY(0);
        pointer-events: auto;
        visibility: visible;
      }

      .w42-island-status-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 6px;
      }

      .w42-island-pill-card {
        display: flex;
        align-items: center;
        gap: 7px;
        padding: 6px 8px;
        border-radius: 11px;
        background: var(--w42-island-tile-bg);
        border: 1px solid rgba(255, 255, 255, 0.08);
        min-width: 0;
      }

      .w42-island-pill-icon {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 24px;
        height: 24px;
        border-radius: 8px;
        background: var(--w42-accent-soft);
        color: var(--w42-accent);
        flex-shrink: 0;
      }

      .w42-island-pill-icon.is-emerald {
        background: rgba(16, 185, 129, 0.18);
        color: #34d399;
      }

      .w42-island-pill-icon.is-violet {
        background: rgba(167, 139, 250, 0.18);
        color: #c4b5fd;
      }

      .w42-island-pill-meta {
        display: flex;
        flex-direction: column;
        min-width: 0;
      }

      .w42-island-pill-k {
        font-size: 9.5px;
        font-weight: 600;
        color: var(--w42-island-muted);
        text-transform: uppercase;
        letter-spacing: 0.04em;
        line-height: 1.15;
      }

      .w42-island-pill-v {
        font-size: 11px;
        font-weight: 600;
        color: #f8fafc;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        font-variant-numeric: tabular-nums;
      }

      .w42-island-micro {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding: 6px 9px;
        border-radius: 12px;
        background: rgba(255, 255, 255, 0.06);
        border: 1px solid rgba(255, 255, 255, 0.08);
        font-size: 11px;
        color: #e2e8f0;
      }

      .w42-island-micro-left {
        display: inline-flex;
        align-items: center;
        gap: 7px;
        min-width: 0;
      }

      .w42-eq-bars {
        display: inline-flex;
        align-items: flex-end;
        gap: 2px;
        height: 11px;
        flex-shrink: 0;
      }

      .w42-eq-bars span {
        display: block;
        width: 2px;
        background: var(--w42-accent);
        border-radius: 1px;
        animation: w42EqBounce 1.1s ease-in-out infinite alternate;
      }

      .w42-eq-bars span:nth-child(1) { height: 5px; animation-delay: 0ms; }
      .w42-eq-bars span:nth-child(2) { height: 10px; animation-delay: 180ms; }
      .w42-eq-bars span:nth-child(3) { height: 7px; animation-delay: 360ms; }

      .w42-eq-bars.is-paused span {
        animation: none;
        height: 3px;
        opacity: 0.55;
      }

      @keyframes w42EqBounce {
        from { transform: scaleY(0.45); }
        to { transform: scaleY(1); }
      }

      .w42-island-play-btn {
        border: 1px solid rgba(255, 255, 255, 0.16);
        background: rgba(255, 255, 255, 0.09);
        color: #f8fafc;
        border-radius: 999px;
        padding: 2px 9px;
        font-size: 10px;
        font-weight: 600;
        cursor: pointer;
        flex-shrink: 0;
      }

      .w42-island-play-btn:hover {
        background: rgba(255, 255, 255, 0.18);
      }

      .w42-island-stack {
        font-size: 10.5px;
        font-weight: 500;
        color: #cbd5e1;
        letter-spacing: 0.01em;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      /* Control Center Trigger */
      .w42-cc-trigger {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 5px;
        height: 22px;
        padding: 0 9px;
        border-radius: 999px;
        border: 1px solid rgba(255, 255, 255, 0.14);
        background: rgba(255, 255, 255, 0.07);
        box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.10), 0 1px 2px rgba(2, 6, 23, 0.22);
        color: #f1f5f9;
        font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif);
        font-size: 10.5px;
        font-weight: 600;
        line-height: 1;
        white-space: nowrap;
        flex-shrink: 0;
        cursor: pointer;
        transition: background-color 150ms ease, border-color 150ms ease, box-shadow 150ms ease, color 150ms ease;
        z-index: 9510;
      }

      html[data-theme="light"] .w42-cc-trigger {
        border-color: rgba(15, 23, 42, 0.14);
        background: rgba(15, 23, 42, 0.06);
        color: #0f172a;
      }

      .w42-cc-trigger.w42-cc-trigger-fixed {
        position: fixed;
        top: 4px;
        right: 12px;
      }

      .w42-cc-trigger:hover,
      .w42-cc-trigger[aria-expanded="true"] {
        background: var(--w42-accent-soft);
        border-color: var(--w42-accent-border);
        color: #ffffff;
      }

      html[data-theme="light"] .w42-cc-trigger:hover,
      html[data-theme="light"] .w42-cc-trigger[aria-expanded="true"] {
        color: #0f172a;
      }

      .w42-cc-trigger:focus-visible {
        outline: 2px solid var(--w42-accent);
        outline-offset: 2px;
      }

      /* Control Center Popover */
      .w42-control-center {
        position: fixed;
        top: 40px;
        right: 12px;
        width: min(344px, calc(100vw - 24px));
        max-height: calc(100vh - 56px);
        overflow-y: auto;
        scrollbar-width: thin;
        padding: 14px;
        border-radius: 20px;
        background: var(--w42-cc-bg);
        border: 1px solid var(--w42-cc-border);
        color: var(--w42-cc-fg);
        font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif);
        box-shadow: 0 22px 54px rgba(0, 0, 0, 0.54), inset 0 1px 0 rgba(255, 255, 255, 0.14);
        backdrop-filter: blur(var(--w42-glass-blur)) saturate(var(--w42-glass-saturate));
        -webkit-backdrop-filter: blur(var(--w42-glass-blur)) saturate(var(--w42-glass-saturate));
        z-index: 9600;
        opacity: 0;
        transform: translateY(-8px) scale(0.98);
        pointer-events: none;
        visibility: hidden;
        box-sizing: border-box;
        transition: opacity 180ms ease, transform 180ms cubic-bezier(0.22, 1, 0.36, 1), visibility 180ms ease;
      }

      .w42-control-center.is-open {
        opacity: 1;
        transform: translateY(0) scale(1);
        pointer-events: auto;
        visibility: visible;
      }

      .w42-cc-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 10px;
      }

      .w42-cc-title {
        font-size: 12.5px;
        font-weight: 700;
        letter-spacing: -0.01em;
        color: var(--w42-cc-fg);
      }

      .w42-cc-shortcut {
        font-size: 10px;
        font-weight: 600;
        color: var(--w42-cc-muted);
        padding: 2px 6px;
        border-radius: 6px;
        background: var(--w42-cc-card-bg);
      }

      .w42-cc-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 8px;
        margin-bottom: 10px;
      }

      .w42-cc-toggle {
        display: flex;
        align-items: center;
        gap: 9px;
        padding: 9px 10px;
        border-radius: 14px;
        border: 1px solid var(--w42-cc-card-border);
        background: var(--w42-cc-card-bg);
        box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
        color: var(--w42-cc-fg);
        text-align: left;
        cursor: pointer;
        transition: background-color 180ms ease, border-color 180ms ease, box-shadow 180ms ease, transform 140ms cubic-bezier(0.22, 1, 0.36, 1);
      }

      .w42-cc-toggle:hover {
        border-color: var(--w42-accent-border);
        box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.14), 0 4px 12px rgba(2, 6, 23, 0.18);
      }

      .w42-cc-toggle:active {
        transform: scale(0.975);
      }

      .w42-cc-toggle:focus-visible,
      .w42-theme-btn:focus-visible,
      .w42-perf-btn:focus-visible,
      .w42-eco-toggle:focus-visible,
      .w42-swatch-btn:focus-visible {
        outline: 2px solid var(--w42-accent);
        outline-offset: 2px;
      }

      .w42-cc-toggle.is-active {
        background: var(--w42-accent-soft);
        border-color: var(--w42-accent-border);
        box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.18), 0 4px 14px rgba(2, 6, 23, 0.18);
      }

      .w42-cc-toggle[data-w42-toggle="focus"].is-active {
        background: rgba(139, 92, 246, 0.22);
        border-color: rgba(167, 139, 250, 0.52);
      }

      .w42-cc-toggle-icon {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 28px;
        height: 28px;
        border-radius: 50%;
        background: rgba(148, 163, 184, 0.20);
        color: var(--w42-cc-fg);
        flex-shrink: 0;
        transition: background-color 150ms ease, color 150ms ease;
      }

      .w42-cc-toggle.is-active .w42-cc-toggle-icon {
        background: var(--w42-accent);
        color: #ffffff;
        box-shadow: 0 0 12px var(--w42-accent-soft);
      }

      .w42-cc-toggle[data-w42-toggle="focus"].is-active .w42-cc-toggle-icon {
        background: #7c3aed;
        color: #ffffff;
      }

      .w42-cc-toggle-meta {
        display: flex;
        flex-direction: column;
        min-width: 0;
      }

      .w42-cc-toggle-name {
        font-size: 11px;
        font-weight: 600;
        line-height: 1.2;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .w42-cc-toggle-state {
        font-size: 10px;
        color: var(--w42-cc-muted);
        margin-top: 2px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .w42-cc-card {
        padding: 10px 11px;
        border-radius: 14px;
        background: var(--w42-cc-card-bg);
        border: 1px solid var(--w42-cc-card-border);
        margin-bottom: 9px;
      }

      .w42-cc-card:last-child {
        margin-bottom: 0;
      }

      .w42-cc-section-head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-size: 11px;
        font-weight: 600;
        color: var(--w42-cc-fg);
        margin-bottom: 8px;
      }

      .w42-cc-blur-pill {
        font-size: 10px;
        font-weight: 600;
        font-variant-numeric: tabular-nums;
        color: var(--w42-accent);
        background: var(--w42-accent-soft);
        padding: 1px 7px;
        border-radius: 999px;
      }

      .w42-theme-segmented {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 5px;
        margin-bottom: 9px;
      }

      .w42-theme-btn,
      .w42-perf-btn {
        border: 1px solid var(--w42-cc-card-border);
        background: rgba(148, 163, 184, 0.10);
        color: var(--w42-cc-fg);
        border-radius: 10px;
        padding: 6px 5px;
        font-size: 10.5px;
        font-weight: 600;
        cursor: pointer;
        transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .w42-theme-btn:hover,
      .w42-perf-btn:hover {
        border-color: var(--w42-accent-border);
      }

      .w42-theme-btn.is-selected,
      .w42-perf-btn.is-selected {
        background: var(--w42-accent);
        border-color: var(--w42-accent);
        color: #ffffff;
      }

      .w42-swatch-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 9px;
      }

      .w42-swatch-label {
        font-size: 10.5px;
        font-weight: 600;
        color: var(--w42-cc-muted);
      }

      .w42-swatches {
        display: inline-flex;
        align-items: center;
        gap: 7px;
      }

      .w42-swatch-btn {
        width: 20px;
        height: 20px;
        border-radius: 50%;
        border: 2px solid transparent;
        cursor: pointer;
        padding: 0;
        box-shadow: inset 0 1px 2px rgba(255, 255, 255, 0.35);
        transition: transform 130ms ease, box-shadow 130ms ease, border-color 130ms ease;
      }

      .w42-swatch-btn:hover {
        transform: scale(1.12);
      }

      .w42-swatch-btn.is-selected {
        border-color: #ffffff;
        box-shadow: 0 0 0 2px var(--w42-accent);
        transform: scale(1.12);
      }

      html[data-theme="light"] .w42-swatch-btn.is-selected {
        border-color: #0f172a;
      }

      .w42-eco-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding-top: 8px;
        border-top: 1px solid var(--w42-cc-card-border);
      }

      .w42-eco-meta {
        display: flex;
        flex-direction: column;
        min-width: 0;
      }

      .w42-eco-title {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        font-size: 11px;
        font-weight: 600;
        color: var(--w42-cc-fg);
      }

      .w42-eco-sub {
        font-size: 10px;
        color: var(--w42-cc-muted);
      }

      .w42-eco-toggle {
        border: 1px solid var(--w42-cc-card-border);
        background: rgba(148, 163, 184, 0.14);
        color: var(--w42-cc-fg);
        border-radius: 999px;
        padding: 4px 11px;
        font-size: 10.5px;
        font-weight: 700;
        cursor: pointer;
        flex-shrink: 0;
        transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
      }

      .w42-eco-toggle.is-active {
        background: var(--w42-accent);
        border-color: var(--w42-accent);
        color: #ffffff;
      }

      .w42-perf-group {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 5px;
      }

      .w42-slider-row {
        display: flex;
        flex-direction: column;
        gap: 5px;
        margin-bottom: 10px;
      }

      .w42-slider-row:last-child {
        margin-bottom: 0;
      }

      .w42-slider-head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-size: 11px;
        font-weight: 600;
        color: var(--w42-cc-fg);
      }

      .w42-slider-label {
        display: inline-flex;
        align-items: center;
        gap: 6px;
      }

      .w42-slider-val {
        font-size: 11px;
        font-variant-numeric: tabular-nums;
        color: var(--w42-cc-muted);
      }

      .w42-slider-input {
        -webkit-appearance: none;
        appearance: none;
        width: 100%;
        height: 20px;
        margin: 2px 0;
        padding: 0 2px;
        border-radius: 999px;
        border: 1px solid var(--w42-cc-card-border);
        background: linear-gradient(
          to right,
          var(--w42-accent) 0%,
          var(--w42-accent) var(--slider-pct, 75%),
          rgba(148, 163, 184, 0.20) var(--slider-pct, 75%),
          rgba(148, 163, 184, 0.20) 100%
        );
        box-shadow: inset 0 1px 2px rgba(2, 6, 23, 0.22);
        cursor: pointer;
        box-sizing: border-box;
        transition: border-color 150ms ease, box-shadow 150ms ease;
      }

      html[data-theme="light"] .w42-slider-input {
        background: linear-gradient(
          to right,
          var(--w42-accent) 0%,
          var(--w42-accent) var(--slider-pct, 75%),
          rgba(15, 23, 42, 0.12) var(--slider-pct, 75%),
          rgba(15, 23, 42, 0.12) 100%
        );
      }

      .w42-slider-input:hover {
        border-color: var(--w42-accent-border);
      }

      .w42-slider-input:focus-visible {
        outline: 2px solid var(--w42-accent);
        outline-offset: 2px;
      }

      .w42-slider-input::-webkit-slider-thumb {
        -webkit-appearance: none;
        appearance: none;
        width: 16px;
        height: 16px;
        border-radius: 50%;
        background: #ffffff;
        border: 1px solid rgba(15, 23, 42, 0.14);
        box-shadow: 0 1px 5px rgba(0, 0, 0, 0.36);
        transition: transform 140ms cubic-bezier(0.22, 1, 0.36, 1), box-shadow 140ms ease;
      }

      .w42-slider-input:hover::-webkit-slider-thumb,
      .w42-slider-input:active::-webkit-slider-thumb {
        transform: scale(1.08);
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.44);
      }

      .w42-slider-input::-moz-range-thumb {
        width: 16px;
        height: 16px;
        border-radius: 50%;
        background: #ffffff;
        border: 1px solid rgba(15, 23, 42, 0.14);
        box-shadow: 0 1px 5px rgba(0, 0, 0, 0.36);
        transition: transform 140ms cubic-bezier(0.22, 1, 0.36, 1), box-shadow 140ms ease;
      }

      .w42-slider-input::-moz-range-track {
        background: transparent;
        border: none;
      }

      .w42-audio-route-meta {
        font-size: 10px;
        color: var(--w42-cc-muted);
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        margin-top: 2px;
      }

      .w42-cc-status-pill {
        font-size: 10px;
        font-weight: 600;
        padding: 1px 7px;
        border-radius: 999px;
        background: rgba(16, 185, 129, 0.16);
        color: #10b981;
      }

      .w42-cc-status-pill.is-offline {
        background: rgba(245, 158, 11, 0.16);
        color: #d97706;
      }

      .w42-cc-telemetry-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 6px;
        font-size: 10.5px;
      }

      .w42-cc-telemetry-cell {
        display: flex;
        flex-direction: column;
        padding: 5px 7px;
        border-radius: 9px;
        background: rgba(148, 163, 184, 0.08);
      }

      .w42-cc-telemetry-k {
        font-size: 9.5px;
        color: var(--w42-cc-muted);
        text-transform: uppercase;
        letter-spacing: 0.04em;
      }

      .w42-cc-telemetry-v {
        font-size: 11px;
        font-weight: 600;
        color: var(--w42-cc-fg);
        font-variant-numeric: tabular-nums;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      @media (prefers-reduced-motion: reduce) {
        .w42-dynamic-island,
        .w42-island-details,
        .w42-control-center,
        .w42-cc-toggle,
        .w42-slider-input,
        .w42-swatch-btn,
        .w42-island-dot,
        .w42-eq-bars span {
          transition: none !important;
          animation: none !important;
        }
      }
    `;

    const styleTarget = document.head || document.documentElement;
    if (styleTarget) styleTarget.appendChild(style);
  }

  function findControlTriggerHost() {
    const topbarRight =
      document.getElementById('topbar-right') ||
      document.querySelector('.topbar-right, .kira-topbar-right');
    if (topbarRight) {
      return { host: topbarRight, fixed: false };
    }

    const topbar =
      document.getElementById('topbar') ||
      document.querySelector('.topbar, .kira-topbar');
    if (topbar) {
      return { host: topbar, fixed: false };
    }

    return { host: document.body, fixed: true };
  }

  function applyAccentCssVars(accentId, themeMode) {
    const sw = ACCENT_SWATCHES.find((a) => a.id === accentId) || ACCENT_SWATCHES[0];
    const color = themeMode === 'light' ? sw.hex : sw.darkHex;
    const root = document.documentElement;
    if (!root) return;
    root.style.setProperty('--w42-accent', color);
    root.style.setProperty('--w42-accent-soft', `${color}2e`);
    root.style.setProperty('--w42-accent-border', `${color}88`);
  }

  function mountDynamicIsland() {
    if (!document.body) return null;

    // Hide legacy placeholder island visually while keeping its DOM nodes intact for any legacy updaters.
    const legacyIsland = document.getElementById('dynamic-island');
    if (legacyIsland && legacyIsland.id !== ISLAND_ID) {
      legacyIsland.style.display = 'none';
    }

    const island = document.createElement('div');
    island.id = ISLAND_ID;
    island.className = 'w42-dynamic-island';
    island.setAttribute('role', 'button');
    island.setAttribute('tabindex', '0');
    island.setAttribute('aria-expanded', 'false');
    island.setAttribute('aria-controls', 'w42-island-details');
    island.setAttribute('aria-label', 'KiraOS Dynamic Island');

    island.innerHTML = `
      <div class="w42-island-row">
        <span class="w42-island-brand">
          <span class="w42-island-dot" aria-hidden="true"></span>
          <span>KiraOS</span>
        </span>
        <span class="w42-island-telemetry" id="w42-island-telemetry">60 FPS · Ready</span>
      </div>
      <div class="w42-island-details" id="w42-island-details" aria-hidden="true">
        <div class="w42-island-status-grid">
          <div class="w42-island-pill-card">
            <span class="w42-island-pill-icon">${getIconSvg('handoff')}</span>
            <span class="w42-island-pill-meta">
              <span class="w42-island-pill-k">Continuity</span>
              <span class="w42-island-pill-v" id="w42-island-handoff">Handoff Ready</span>
            </span>
          </div>
          <div class="w42-island-pill-card">
            <span class="w42-island-pill-icon is-emerald">${getIconSvg('cpu')}</span>
            <span class="w42-island-pill-meta">
              <span class="w42-island-pill-k">Thermal · CPU</span>
              <span class="w42-island-pill-v" id="w42-island-thermal">38°C · Cool</span>
            </span>
          </div>
          <div class="w42-island-pill-card">
            <span class="w42-island-pill-icon is-violet">${getIconSvg('ai')}</span>
            <span class="w42-island-pill-meta">
              <span class="w42-island-pill-k">KiraAI</span>
              <span class="w42-island-pill-v" id="w42-island-ai">Local Ready</span>
            </span>
          </div>
          <div class="w42-island-pill-card">
            <span class="w42-island-pill-icon">${getIconSvg('volume')}</span>
            <span class="w42-island-pill-meta">
              <span class="w42-island-pill-k">Audio · Media</span>
              <span class="w42-island-pill-v" id="w42-island-audio-state">PipeWire · 72%</span>
            </span>
          </div>
        </div>
        <div class="w42-island-micro">
          <span class="w42-island-micro-left">
            <span class="w42-eq-bars" id="w42-eq-bars" aria-hidden="true"><span></span><span></span><span></span></span>
            <span id="w42-micro-status">Now Playing · System Ready</span>
          </span>
          <button type="button" class="w42-island-play-btn" id="w42-island-play-btn" aria-pressed="true" aria-label="Pause media">Pause</button>
        </div>
        <div class="w42-island-stack" id="w42-island-stack">KiraOS · Connecting to system telemetry…</div>
      </div>
    `;

    // Mount directly on body so fixed centering never shifts #topbar items at 1920x1080.
    document.body.appendChild(island);

    let expanded = false;
    let pinned = false;
    let hoverTimer = null;
    let playing = true;
    let latestStatus = normalizeStatusPayload(null);
    let lastFpsText = '60 FPS · 4.1ms';

    const detailsEl = island.querySelector('#w42-island-details');
    if (detailsEl && 'inert' in detailsEl) detailsEl.inert = true;
    const telemetryEl = island.querySelector('#w42-island-telemetry');
    const stackEl = island.querySelector('#w42-island-stack');
    const handoffEl = island.querySelector('#w42-island-handoff');
    const thermalEl = island.querySelector('#w42-island-thermal');
    const aiEl = island.querySelector('#w42-island-ai');
    const audioStateEl = island.querySelector('#w42-island-audio-state');

    function renderTelemetryBadge() {
      if (!telemetryEl) return;
      const fpsOnly = lastFpsText.split(' · ')[0];
      if (latestStatus.live && latestStatus.cpus != null && latestStatus.ramGib != null) {
        telemetryEl.textContent = `${latestStatus.cpus}c · ${latestStatus.ramGib}G · ${fpsOnly}`;
      } else {
        telemetryEl.textContent = `${fpsOnly} · Ready`;
      }
    }

    function applyStatus(status) {
      latestStatus = status || normalizeStatusPayload(null);
      island.classList.toggle('is-offline', !latestStatus.live);
      island.dataset.telemetryLive = String(Boolean(latestStatus.live));

      if (stackEl) {
        const text = formatStatusSummary(latestStatus);
        stackEl.textContent = text;
        stackEl.title = text;
      }
      if (handoffEl) {
        handoffEl.textContent = latestStatus.handoffStatus || 'Handoff Ready';
      }
      if (thermalEl) {
        const tempPart = latestStatus.tempC != null ? `${latestStatus.tempC}°C` : '38°C';
        const cpuPart =
          latestStatus.cpuLoadPct != null
            ? `${latestStatus.cpuLoadPct}% CPU`
            : latestStatus.cpus != null
              ? `${latestStatus.cpus} vCPU`
              : 'Cool';
        thermalEl.textContent = `${tempPart} · ${cpuPart}`;
      }
      if (aiEl) {
        aiEl.textContent = latestStatus.aiStatus || 'Local Ready';
      }
      renderTelemetryBadge();
    }

    function setExpanded(next, { pin } = {}) {
      if (hoverTimer !== null) { window.clearTimeout(hoverTimer); hoverTimer = null; }
      const nextExpanded = Boolean(next);
      const nextPinned = typeof pin === 'boolean' ? pin : (!nextExpanded ? false : pinned);
      if (nextExpanded === expanded && nextPinned === pinned) return;
      if (!nextExpanded && detailsEl && document.activeElement && detailsEl.contains(document.activeElement) && island.isConnected) {
        try { island.focus(); } catch {}
      }
      expanded = nextExpanded;
      pinned = nextPinned;
      island.classList.toggle('is-expanded', expanded);
      island.setAttribute('aria-expanded', String(expanded));
      if (detailsEl) {
        detailsEl.setAttribute('aria-hidden', String(!expanded));
        if ('inert' in detailsEl) detailsEl.inert = !expanded;
      }
      document.dispatchEvent(
        new CustomEvent('w42:island-toggle', { detail: { expanded, pinned } })
      );
    }

    // Smooth hover expansion with forgiving collapse delay; click pins/unpins
    island.addEventListener('mouseenter', () => {
      if (hoverTimer !== null) {
        window.clearTimeout(hoverTimer);
        hoverTimer = null;
      }
      if (!expanded) {
        setExpanded(true);
      }
    });

    island.addEventListener('mouseleave', () => {
      if (pinned) return;
      if (hoverTimer !== null) window.clearTimeout(hoverTimer);
      hoverTimer = window.setTimeout(() => {
        hoverTimer = null;
        if (!pinned) setExpanded(false);
      }, 240);
    });

    island.addEventListener('click', (event) => {
      if (event.target && typeof event.target.closest === 'function' && event.target.closest('#w42-island-play-btn')) return;
      if (pinned && expanded) {
        setExpanded(false, { pin: false });
      } else {
        setExpanded(true, { pin: true });
      }
    });

    island.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        if (event.target && typeof event.target.closest === 'function' && event.target.closest('#w42-island-play-btn')) return;
        event.preventDefault();
        setExpanded(!expanded, { pin: !expanded });
      } else if (event.key === 'Escape' && expanded) {
        event.preventDefault();
        setExpanded(false, { pin: false });
      }
    });

    const playBtn = island.querySelector('#w42-island-play-btn');
    const eqBars = island.querySelector('#w42-eq-bars');
    const microStatus = island.querySelector('#w42-micro-status');

    if (playBtn) {
      playBtn.addEventListener('click', (event) => {
        event.stopPropagation();
        playing = !playing;
        playBtn.textContent = playing ? 'Pause' : 'Play';
        playBtn.setAttribute('aria-pressed', String(playing));
        playBtn.setAttribute('aria-label', playing ? 'Pause media' : 'Play media');
        if (eqBars) eqBars.classList.toggle('is-paused', !playing);
        if (microStatus) {
          microStatus.textContent = playing
            ? 'Now Playing · System Ready'
            : 'Paused · System Ready';
        }
      });
    }

    window.addEventListener('kira:setting-change', (event) => {
      const detail = event?.detail;
      if (!detail || !audioStateEl) return;
      if (detail.key === 'volume' && isFiniteNumeric(detail.value)) {
        const vol = Math.max(0, Math.min(100, Math.round(Number(detail.value))));
        audioStateEl.textContent = vol === 0 ? 'PipeWire · Muted' : `PipeWire · ${vol}%`;
      }
    });

    // Lightweight live FPS & frame-time sampler (updates every ~1s).
    if (telemetryEl && typeof window.requestAnimationFrame === 'function') {
      const nowMs = () => (typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now());
      let frames = 0;
      let lastTick = nowMs();
      let lastFrameTime = lastTick;
      let smoothMs = 4.1;

      function sampleFrame(now) {
        if (!document.body || !document.body.contains(island)) return;
        frames += 1;
        const delta = now - lastFrameTime;
        lastFrameTime = now;

        if (delta > 0 && delta < 250) {
          const estFrame = Math.max(1.2, Math.min(16.6, delta * 0.25));
          smoothMs = smoothMs * 0.85 + estFrame * 0.15;
        }

        const elapsed = now - lastTick;
        if (elapsed >= 1000) {
          const fps = Math.max(1, Math.min(240, Math.round((frames * 1000) / elapsed)));
          lastFpsText = `${fps} FPS · ${smoothMs.toFixed(1)}ms`;
          renderTelemetryBadge();
          frames = 0;
          lastTick = now;
        }

        window.requestAnimationFrame(sampleFrame);
      }

      window.requestAnimationFrame(sampleFrame);
    }

    return {
      element: island,
      setExpanded,
      isExpanded: () => expanded,
      applyStatus,
    };
  }

  function mountControlCenter() {
    const { host, fixed } = findControlTriggerHost();
    if (!host || !document.body) return null;

    const trigger = document.createElement('button');
    trigger.id = CC_TRIGGER_ID;
    trigger.type = 'button';
    trigger.className = 'w42-cc-trigger' + (fixed ? ' w42-cc-trigger-fixed' : '');
    trigger.setAttribute('aria-label', 'Toggle Control Center (Alt+C)');
    trigger.setAttribute('aria-haspopup', 'dialog');
    trigger.setAttribute('aria-expanded', 'false');
    trigger.setAttribute('aria-controls', CC_PANEL_ID);
    trigger.title = 'Control Center (Alt+C)';
    trigger.innerHTML = `${getIconSvg('cc')}<span>Control</span>`;
    host.appendChild(trigger);

    const panel = document.createElement('aside');
    panel.id = CC_PANEL_ID;
    panel.className = 'w42-control-center';
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-label', 'KiraOS Control Center');
    panel.setAttribute('aria-hidden', 'true');
    if ('inert' in panel) panel.inert = true;

    const toggleButtonsHtml = CONNECTIVITY_ITEMS.map(
      (item) => `
        <button
          type="button"
          class="w42-cc-toggle${item.active ? ' is-active' : ''}"
          data-w42-toggle="${item.id}"
          aria-pressed="${item.active ? 'true' : 'false'}"
        >
          <span class="w42-cc-toggle-icon">${getIconSvg(item.icon)}</span>
          <span class="w42-cc-toggle-meta">
            <span class="w42-cc-toggle-name">${item.label}</span>
            <span class="w42-cc-toggle-state">${item.active ? item.onText : item.offText}</span>
          </span>
        </button>
      `
    ).join('');

    const themeButtonsHtml = THEME_MODES.map(
      (t) => `
        <button
          type="button"
          class="w42-theme-btn${t.id === 'dark' ? ' is-selected' : ''}"
          role="radio"
          aria-checked="${t.id === 'dark' ? 'true' : 'false'}"
          data-cc-theme="${t.id}"
        >${t.label}</button>
      `
    ).join('');

    const swatchButtonsHtml = ACCENT_SWATCHES.map(
      (sw, idx) => `
        <button
          type="button"
          class="w42-swatch-btn${idx === 0 ? ' is-selected' : ''}"
          data-cc-accent="${sw.id}"
          title="${sw.label} Accent"
          aria-label="${sw.label} accent"
          aria-pressed="${idx === 0 ? 'true' : 'false'}"
          style="background:${sw.hex};"
        ></button>
      `
    ).join('');

    const perfButtonsHtml = PERF_MODES.map((mode) => {
      const selected = mode.id === 'balanced-4g';
      return `
        <button
          type="button"
          class="w42-perf-btn${selected ? ' is-selected' : ''}"
          role="radio"
          aria-checked="${selected ? 'true' : 'false'}"
          data-w42-perf="${mode.id}"
          data-w42-blur="${mode.blur}"
          data-w42-saturate="${mode.saturate}"
        >${mode.label}</button>
      `;
    }).join('');

    panel.innerHTML = `
      <div class="w42-cc-header">
        <span class="w42-cc-title">Control Center</span>
        <span class="w42-cc-shortcut">Alt+C · Esc</span>
      </div>

      <div class="w42-cc-grid" role="group" aria-label="Connectivity and Focus">
        ${toggleButtonsHtml}
      </div>

      <div class="w42-cc-card" id="w42-appearance-card">
        <div class="w42-cc-section-head">
          <span>Appearance &amp; Theme</span>
          <span class="w42-cc-blur-pill" id="w42-theme-readout">Dark</span>
        </div>
        <div class="w42-theme-segmented" role="radiogroup" aria-label="Theme Mode">
          ${themeButtonsHtml}
        </div>
        <div class="w42-swatch-row">
          <span class="w42-swatch-label">Accent</span>
          <div class="w42-swatches" role="group" aria-label="Accent Swatches">
            ${swatchButtonsHtml}
          </div>
        </div>
        <div class="w42-eco-row">
          <div class="w42-eco-meta">
            <span class="w42-eco-title">${getIconSvg('zap')}<span>Eco-2G Zero-Blur</span></span>
            <span class="w42-eco-sub">Opaque surfaces for ultra-low GPU overhead</span>
          </div>
          <button type="button" class="w42-eco-toggle" id="w42-eco-zero-blur" aria-pressed="false">Off</button>
        </div>
      </div>

      <div class="w42-cc-card">
        <div class="w42-cc-section-head">
          <span>Glass &amp; Compositor</span>
          <span class="w42-cc-blur-pill" id="w42-blur-readout">Blur 20px</span>
        </div>
        <div class="w42-perf-group" role="radiogroup" aria-label="Compositor Profile">
          ${perfButtonsHtml}
        </div>
      </div>

      <div class="w42-cc-card">
        <div class="w42-slider-row">
          <div class="w42-slider-head">
            <label class="w42-slider-label" for="w42-brightness-slider">
              ${getIconSvg('brightness')}
              <span>Display Brightness</span>
            </label>
            <span class="w42-slider-val" id="w42-brightness-val">85%</span>
          </div>
          <input
            id="w42-brightness-slider"
            class="w42-slider-input"
            type="range"
            min="25"
            max="100"
            value="85"
            aria-label="Display Brightness"
          />
        </div>

        <div class="w42-slider-row">
          <div class="w42-slider-head">
            <label class="w42-slider-label" for="w42-volume-slider">
              ${getIconSvg('volume')}
              <span>Audio Volume</span>
            </label>
            <span class="w42-slider-val" id="w42-volume-val">72%</span>
          </div>
          <input
            id="w42-volume-slider"
            class="w42-slider-input"
            type="range"
            min="0"
            max="100"
            value="72"
            aria-label="Audio Volume"
          />
          <div class="w42-audio-route-meta" id="w42-audio-route" title="Audio Route · Output: a2dp_sink · Input: Host Mic (LC3/A2DP)">PipeWire · a2dp_sink + Host Mic (LC3/A2DP)</div>
        </div>
      </div>

      <div class="w42-cc-card" id="w42-telemetry-card">
        <div class="w42-cc-section-head">
          <span>System Telemetry</span>
          <span class="w42-cc-status-pill" id="w42-status-pill">Probing…</span>
        </div>
        <div class="w42-cc-telemetry-grid">
          <div class="w42-cc-telemetry-cell">
            <span class="w42-cc-telemetry-k">Host</span>
            <span class="w42-cc-telemetry-v" id="w42-tel-host">kira-host</span>
          </div>
          <div class="w42-cc-telemetry-cell">
            <span class="w42-cc-telemetry-k">Compute</span>
            <span class="w42-cc-telemetry-v" id="w42-tel-compute">Local Ready</span>
          </div>
          <div class="w42-cc-telemetry-cell">
            <span class="w42-cc-telemetry-k">Graphics</span>
            <span class="w42-cc-telemetry-v" id="w42-tel-gpu">Vulkan Ready</span>
          </div>
          <div class="w42-cc-telemetry-cell">
            <span class="w42-cc-telemetry-k">Kernel</span>
            <span class="w42-cc-telemetry-v" id="w42-tel-kernel">Local Shell</span>
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(panel);

    let isOpen = false;
    const state = {
      connectivity: Object.fromEntries(CONNECTIVITY_ITEMS.map((i) => [i.id, i.active])),
      theme: safeStorageGet('kira.cc.theme', document.documentElement.dataset.theme || 'dark'),
      accent: safeStorageGet('kira.theme.accent', document.documentElement.dataset.accent || 'ocean'),
      ecoZeroBlur: false,
      performanceMode: 'balanced-4g',
      glassBlur: '20px',
      brightness: 85,
      volume: 72,
    };

    const statusPillEl = panel.querySelector('#w42-status-pill');
    const telHostEl = panel.querySelector('#w42-tel-host');
    const telComputeEl = panel.querySelector('#w42-tel-compute');
    const telGpuEl = panel.querySelector('#w42-tel-gpu');
    const telKernelEl = panel.querySelector('#w42-tel-kernel');
    const brightnessSlider = panel.querySelector('#w42-brightness-slider');
    const brightnessVal = panel.querySelector('#w42-brightness-val');
    const volumeSlider = panel.querySelector('#w42-volume-slider');
    const volumeVal = panel.querySelector('#w42-volume-val');
    const themeReadout = panel.querySelector('#w42-theme-readout');
    const ecoToggleBtn = panel.querySelector('#w42-eco-zero-blur');
    const audioRouteEl = panel.querySelector('#w42-audio-route');

    function getKiraThemeApi() {
      return typeof window !== 'undefined' && window.KiraTheme ? window.KiraTheme : null;
    }

    function applyStatus(status) {
      const s = status || normalizeStatusPayload(null);
      if (statusPillEl) {
        statusPillEl.textContent = s.live ? 'Live · Telemetry' : 'Offline Mode';
        statusPillEl.classList.toggle('is-offline', !s.live);
      }
      if (telHostEl) {
        telHostEl.textContent = s.host || 'kira-host';
        telHostEl.title = telHostEl.textContent;
      }
      if (telComputeEl) {
        const computeParts = [];
        if (s.cpus != null) computeParts.push(`${s.cpus} vCPU`);
        if (s.ramGib != null) computeParts.push(`${s.ramGib} GiB`);
        telComputeEl.textContent = computeParts.length > 0 ? computeParts.join(' · ') : 'Local Ready';
      }
      if (telGpuEl) {
        telGpuEl.textContent =
          s.vulkanIcds != null
            ? `${s.vulkanIcds} Vulkan ICD${s.vulkanIcds === 1 ? '' : 's'}`
            : s.live
              ? 'Vulkan Ready'
              : 'Software / Ready';
      }
      if (telKernelEl) {
        telKernelEl.textContent = s.kernel || (s.live ? s.version : 'Local Shell');
        telKernelEl.title = telKernelEl.textContent;
      }
    }

    function getSnapshotState() {
      return { ...state, connectivity: { ...state.connectivity } };
    }

    function setOpen(next) {
      const nextOpen = Boolean(next);
      if (nextOpen === isOpen) return;
      if (!nextOpen && document.activeElement && panel.contains(document.activeElement) && trigger.isConnected) {
        try { trigger.focus(); } catch {}
      }
      isOpen = nextOpen;
      panel.classList.toggle('is-open', isOpen);
      panel.setAttribute('aria-hidden', String(!isOpen));
      if ('inert' in panel) panel.inert = !isOpen;
      trigger.setAttribute('aria-expanded', String(isOpen));
      document.dispatchEvent(
        new CustomEvent('w42:control-center-toggle', { detail: { open: isOpen } })
      );
    }

    function setToggleState(id, nextActive, { emit = true } = {}) {
      const spec = CONNECTIVITY_ITEMS.find((item) => item.id === id);
      if (!spec) return;
      const active = Boolean(nextActive);
      state.connectivity[id] = active;

      const btn = panel.querySelector(`[data-w42-toggle="${id}"]`);
      if (btn) {
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-pressed', String(active));
        const stateEl = btn.querySelector('.w42-cc-toggle-state');
        if (stateEl) stateEl.textContent = active ? spec.onText : spec.offText;
      }

      if (document.documentElement) {
        if (id === 'gamemode') {
          document.documentElement.dataset.gamemode = active ? 'on' : 'off';
        } else if (id === 'focus') {
          document.documentElement.dataset.focus = active ? 'dnd' : 'off';
        }
      }

      if (emit) {
        document.dispatchEvent(
          new CustomEvent('w42:control-center-change', {
            detail: { control: id, value: active, state: getSnapshotState() },
          })
        );
        window.dispatchEvent(
          new CustomEvent('kira:setting-change', {
            detail: { key: id, value: active, source: 'control-center' },
          })
        );
      }
    }

    function setBrightness(val, { emit = true } = {}) {
      const parsed = isFiniteNumeric(val) ? Number(val) : 85;
      const clamped = Math.max(25, Math.min(100, Math.round(parsed)));
      const pct = Math.max(0, Math.min(100, ((clamped - 25) / 75) * 100));
      state.brightness = clamped;
      if (brightnessSlider) {
        brightnessSlider.value = String(clamped);
        brightnessSlider.style.setProperty('--slider-pct', `${pct.toFixed(1)}%`);
        brightnessSlider.setAttribute('aria-valuenow', String(clamped));
        brightnessSlider.setAttribute('aria-valuetext', `${clamped}%`);
      }
      if (brightnessVal) brightnessVal.textContent = `${clamped}%`;
      if (document.documentElement) {
        document.documentElement.style.setProperty('--w42-display-brightness', `${clamped}%`);
        document.documentElement.style.setProperty('--kira-brightness', String(0.35 + (clamped / 100) * 0.65));
      }
      if (emit) {
        document.dispatchEvent(
          new CustomEvent('w42:control-center-change', {
            detail: { control: 'brightness', value: clamped, state: getSnapshotState() },
          })
        );
        window.dispatchEvent(
          new CustomEvent('kira:setting-change', {
            detail: { key: 'brightness', value: clamped, source: 'control-center' },
          })
        );
      }
    }

    function setVolume(val, { emit = true } = {}) {
      const parsed = isFiniteNumeric(val) ? Number(val) : 72;
      const clamped = Math.max(0, Math.min(100, Math.round(parsed)));
      state.volume = clamped;
      if (volumeSlider) {
        volumeSlider.value = String(clamped);
        volumeSlider.style.setProperty('--slider-pct', `${clamped}%`);
        volumeSlider.setAttribute('aria-valuenow', String(clamped));
        volumeSlider.setAttribute('aria-valuetext', clamped === 0 ? 'Muted' : `${clamped}%`);
      }
      if (volumeVal) volumeVal.textContent = clamped === 0 ? 'Muted' : `${clamped}%`;
      if (document.documentElement) {
        document.documentElement.style.setProperty('--w42-audio-volume', `${clamped}%`);
      }
      if (emit) {
        document.dispatchEvent(
          new CustomEvent('w42:control-center-change', {
            detail: { control: 'volume', value: clamped, state: getSnapshotState() },
          })
        );
        window.dispatchEvent(
          new CustomEvent('kira:setting-change', {
            detail: { key: 'volume', value: clamped, source: 'control-center' },
          })
        );
      }
    }

    function renderAppearanceUi() {
      const activeTheme = THEME_MODES.some((t) => t.id === state.theme) ? state.theme : 'dark';
      const themeMeta = THEME_MODES.find((t) => t.id === activeTheme) || THEME_MODES[0];

      if (themeReadout) {
        themeReadout.textContent = themeMeta.label;
      }

      panel.querySelectorAll('[data-cc-theme]').forEach((btn) => {
        const selected = btn.getAttribute('data-cc-theme') === activeTheme;
        btn.classList.toggle('is-selected', selected);
        btn.setAttribute('aria-checked', String(selected));
      });

      panel.querySelectorAll('[data-cc-accent]').forEach((btn) => {
        const selected = btn.getAttribute('data-cc-accent') === state.accent;
        btn.classList.toggle('is-selected', selected);
        btn.setAttribute('aria-pressed', String(selected));
      });

      if (ecoToggleBtn) {
        ecoToggleBtn.classList.toggle('is-active', state.ecoZeroBlur);
        ecoToggleBtn.setAttribute('aria-pressed', String(state.ecoZeroBlur));
        ecoToggleBtn.textContent = state.ecoZeroBlur ? 'On' : 'Off';
      }

      applyAccentCssVars(state.accent, activeTheme);
    }

    function setThemeMode(modeId, { syncEngine = true } = {}) {
      const resolved = (modeId === 'colorful' || THEME_MODES.some((t) => t.id === modeId)) ? modeId : 'dark';
      state.theme = resolved;
      safeStorageSet('kira.cc.theme', resolved);

      const kt = getKiraThemeApi();
      if (syncEngine && kt && typeof kt.setMode === 'function') {
        kt.setMode(resolved === 'light' ? 'light' : resolved === 'colorful' ? 'colorful' : 'dark');
      }

      document.documentElement.dataset.theme = resolved;
      if (resolved === 'oled') {
        document.documentElement.dataset.oled = 'true';
      } else {
        delete document.documentElement.dataset.oled;
      }

      renderAppearanceUi();
    }

    function setAccentColor(accentId, { syncEngine = true } = {}) {
      const normalized = accentId === 'slate' ? 'mono' : accentId;
      const found = ACCENT_SWATCHES.find((a) => a.id === normalized);
      if (!found) return;
      state.accent = found.id;
      safeStorageSet('kira.theme.accent', found.id);

      const kt = getKiraThemeApi();
      if (syncEngine && kt && typeof kt.setAccent === 'function') {
        kt.setAccent(found.id);
      }

      document.documentElement.dataset.accent = found.id;
      renderAppearanceUi();
    }

    function applyPerfMode(modeId, { syncEngine = true } = {}) {
      const mode = PERF_MODES.find((m) => m.id === modeId) || PERF_MODES[1];
      state.performanceMode = mode.id;
      state.glassBlur = mode.blur;
      state.ecoZeroBlur = Boolean(mode.zeroBlur);

      document.documentElement.style.setProperty('--w42-glass-blur', mode.blur);
      document.documentElement.style.setProperty('--w42-glass-saturate', mode.saturate);
      document.documentElement.setAttribute('data-w42-perf', mode.id);
      document.documentElement.dataset.perf = state.ecoZeroBlur ? 'fast' : 'balanced';

      const kt = getKiraThemeApi();
      if (syncEngine && kt && typeof kt.setFastGraphics === 'function') {
        const curFast = typeof kt.getState === 'function' ? Boolean(kt.getState()?.fastGraphics) : null;
        if (curFast !== state.ecoZeroBlur) {
          kt.setFastGraphics(state.ecoZeroBlur);
        }
      }

      const blurReadout = panel.querySelector('#w42-blur-readout');
      if (blurReadout) {
        blurReadout.textContent = state.ecoZeroBlur ? 'Zero-Blur' : `Blur ${mode.blur}`;
      }

      panel.querySelectorAll('.w42-perf-btn').forEach((btn) => {
        const selected = btn.getAttribute('data-w42-perf') === mode.id;
        btn.classList.toggle('is-selected', selected);
        btn.setAttribute('aria-checked', String(selected));
      });

      renderAppearanceUi();

      document.dispatchEvent(
        new CustomEvent('w42:perf-mode-change', {
          detail: { mode: mode.id, label: mode.label, blur: mode.blur, zeroBlur: state.ecoZeroBlur },
        })
      );
    }

    function syncAppearanceFromTheme() {
      const kt = getKiraThemeApi();
      if (kt && typeof kt.getState === 'function') {
        const t = kt.getState() || {};
        if ((document.documentElement.dataset.oled === 'true' || state.theme === 'oled') && t.effective === 'dark') {
          state.theme = 'oled';
          document.documentElement.dataset.theme = 'oled';
          document.documentElement.dataset.oled = 'true';
        } else if (t.effective === 'light' || t.effective === 'dark') {
          state.theme = t.effective;
          delete document.documentElement.dataset.oled;
        }
        if (t.accent) {
          state.accent = t.accent === 'slate' ? 'mono' : t.accent;
        }
        const fastOn = Boolean(t.fastGraphics);
        if (fastOn !== state.ecoZeroBlur) {
          applyPerfMode(fastOn ? 'eco-2g' : 'balanced-4g', { syncEngine: false });
        }
      }
      renderAppearanceUi();
    }

    trigger.addEventListener('click', (event) => {
      event.stopPropagation();
      setOpen(!isOpen);
    });

    panel.querySelectorAll('.w42-cc-toggle').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-w42-toggle');
        if (!id) return;
        setToggleState(id, !state.connectivity[id], { emit: true });
      });
    });

    panel.querySelectorAll('[data-cc-theme]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const modeId = btn.getAttribute('data-cc-theme');
        if (modeId) setThemeMode(modeId, { syncEngine: true });
      });
    });

    panel.querySelectorAll('[data-cc-accent]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const accentId = btn.getAttribute('data-cc-accent');
        if (accentId) setAccentColor(accentId, { syncEngine: true });
      });
    });

    if (ecoToggleBtn) {
      ecoToggleBtn.addEventListener('click', () => {
        applyPerfMode(state.ecoZeroBlur ? 'balanced-4g' : 'eco-2g', { syncEngine: true });
      });
    }

    panel.querySelectorAll('.w42-perf-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const modeId = btn.getAttribute('data-w42-perf');
        if (modeId) applyPerfMode(modeId, { syncEngine: true });
      });
    });

    if (brightnessSlider) {
      brightnessSlider.addEventListener('input', () => {
        setBrightness(Number(brightnessSlider.value), { emit: true });
      });
    }

    if (volumeSlider) {
      volumeSlider.addEventListener('input', () => {
        setVolume(Number(volumeSlider.value), { emit: true });
      });
    }

    // Bidirectional sync with dock_topbar.js Control Center
    window.addEventListener('kira:setting-change', (event) => {
      const detail = event?.detail;
      if (!detail || typeof detail !== 'object' || detail.source === 'control-center') return;
      if (detail.key === 'brightness' && isFiniteNumeric(detail.value)) {
        setBrightness(Number(detail.value), { emit: false });
      } else if (detail.key === 'volume' && isFiniteNumeric(detail.value)) {
        setVolume(Number(detail.value), { emit: false });
      } else if (
        (detail.key === 'wifi' || detail.key === 'bluetooth' || detail.key === 'gamemode' || detail.key === 'focus') &&
        typeof detail.value === 'boolean'
      ) {
        setToggleState(detail.key, detail.value, { emit: false });
      }
    });

    window.addEventListener('kira:theme-change', syncAppearanceFromTheme);
    window.addEventListener('kira:audio-route-change', (event) => {
      const detail = event?.detail;
      if (!audioRouteEl || !detail || typeof detail !== 'object') return;
      const sink = String(detail.sink || 'a2dp_sink').trim() || 'a2dp_sink';
      const micSource = String(detail.micSource || detail.mic || 'Host Mic').trim() || 'Host Mic';
      const codec = String(detail.codec || 'LC3/A2DP').trim() || 'LC3/A2DP';
      audioRouteEl.textContent = `PipeWire · ${sink} + ${micSource} (${codec})`;
      audioRouteEl.title = `Audio Route · Output: ${sink} · Input: ${micSource} (${codec})`;
    });

    // Apply initial theme, accent, slider fills, and compositor profile
    setBrightness(state.brightness, { emit: false });
    setVolume(state.volume, { emit: false });
    syncAppearanceFromTheme();
    if (!getKiraThemeApi()) {
      setThemeMode(state.theme, { syncEngine: false });
      setAccentColor(state.accent, { syncEngine: false });
    }
    applyPerfMode(state.ecoZeroBlur ? 'eco-2g' : 'balanced-4g', { syncEngine: false });
    window.setTimeout(syncAppearanceFromTheme, 0);

    return {
      trigger,
      panel,
      setOpen,
      isOpen: () => isOpen,
      setThemeMode,
      setAccentColor,
      setPerformanceMode: applyPerfMode,
      applyStatus,
      getState: getSnapshotState,
    };
  }

  function init() {
    if (typeof document === 'undefined' || !document.body) return;
    if (document.getElementById(ISLAND_ID) || document.getElementById(CC_PANEL_ID)) return;

    injectStyles();
    const islandApi = mountDynamicIsland();
    const ccApi = mountControlCenter();

    let statusInFlight = false;
    async function refreshStatus() {
      if (statusInFlight) return null;
      statusInFlight = true;
      try {
        const status = await fetchLiveStatus();
        if (islandApi) islandApi.applyStatus(status);
        if (ccApi) ccApi.applyStatus(status);
        return status;
      } finally {
        statusInFlight = false;
      }
    }

    refreshStatus();
    const statusInterval = window.setInterval(refreshStatus, STATUS_POLL_MS);

    // Global keyboard shortcut (Alt+C) & Escape dismissal
    document.addEventListener('keydown', (event) => {
      if (event.altKey && !event.ctrlKey && !event.metaKey) {
        const key = (event.key || '').toLowerCase();
        if (key === 'c' || event.code === 'KeyC') {
          event.preventDefault();
          if (ccApi) ccApi.setOpen(!ccApi.isOpen());
          return;
        }
      }

      if (event.key === 'Escape') {
        let dismissed = false;
        if (ccApi && ccApi.isOpen()) {
          ccApi.setOpen(false);
          dismissed = true;
        }
        if (islandApi && islandApi.isExpanded()) {
          islandApi.setExpanded(false, { pin: false });
          dismissed = true;
        }
        if (dismissed) {
          event.preventDefault();
        }
      }
    });

    // Outside click dismissal
    document.addEventListener('click', (event) => {
      const target = event.target;
      if (!target || (typeof Node !== 'undefined' && !(target instanceof Node))) return;

      if (
        ccApi && ccApi.isOpen() && ccApi.panel && ccApi.trigger &&
        !ccApi.panel.contains(target) && !ccApi.trigger.contains(target)
      ) {
        ccApi.setOpen(false);
      }

      if (islandApi && islandApi.isExpanded() && islandApi.element && !islandApi.element.contains(target)) {
        islandApi.setExpanded(false, { pin: false });
      }
    });

    if (typeof window !== 'undefined') {
      window.KiraW42IslandControl = {
        island: islandApi,
        controlCenter: ccApi,
        refreshStatus,
        stopPolling: () => window.clearInterval(statusInterval),
      };
    }
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
      init();
    }
  }
})();
