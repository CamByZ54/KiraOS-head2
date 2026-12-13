/**
 * KiraOS v0.1.0-alpha — Continuity HUD & Live Bottom-Right Telemetry Pill
 * Zero-dependency, fail-safe, idempotent IIFE (compatible with classic <script> and ES module loading).
 * Wired directly to /api/status with clean fallback (zero hardcoded binary sizes or stale Wave labels).
 */
(() => {
  'use strict';

  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }
  if (window.__W45_CONTINUITY_HUD_INIT__) {
    return;
  }
  window.__W45_CONTINUITY_HUD_INIT__ = true;

  const STYLE_ID = 'w45-continuity-hud-style';
  const PILL_ID = 'w45-island-pill';
  const POPOVER_ID = 'w45-continuity-popover';
  const TELEMETRY_PILL_ID = 'kira-live-telemetry-pill';
  const LEGACY_PILL_ID = 'w42-desktop-telemetry-pill';
  const STATUS_ENDPOINT = '/api/status';
  const FETCH_TIMEOUT_MS = 2200;
  const POLL_INTERVAL_MS = 10000;
  const OS_RELEASE = 'KiraOS v0.1.0-alpha';

  const DEFAULT_STATUS = Object.freeze({
    source: 'local-fallback',
    release: OS_RELEASE,
    version: 'v0.1.0-alpha',
    pillText: 'KiraOS \u00B7 Continuity Active \u00B7 48kHz',
    telemetry: Object.freeze({
      online: false,
      uptimeLabel: 'standby',
      cpuLabel: null,
      ramLabel: null,
      kernel: null,
    }),
    subsystems: [
      {
        id: 'windowserver-iosurface',
        name: 'WindowServer IOSurface',
        detail: 'Zero-Copy DMA-BUF \u00B7 16 slots',
        badge: 'LIVE',
        tone: 'ok',
        icon: 'layers',
      },
      {
        id: 'coreaudio-hal',
        name: 'CoreAudio HAL',
        detail: '48 kHz \u00B7 0 XRUN \u00B7 Lock-Free',
        badge: 'RT',
        tone: 'ok',
        icon: 'wave',
      },
      {
        id: 'aluminium-continuity',
        name: 'Aluminium Continuity',
        detail: 'Handoff + Universal Clipboard \u00B7 Authenticated',
        badge: 'SYNC',
        tone: 'ok',
        icon: 'link',
      },
      {
        id: 'android-desktop-input',
        name: 'Android Desktop Input',
        detail: 'HiDPI 2x \u00B7 Focus-Guard ON',
        badge: '2X',
        tone: 'ok',
        icon: 'pointer',
      },
    ],
  });

  const CSS_TEXT = `
.w45-island-pill {
  position: fixed;
  top: 5px;
  left: 50%;
  transform: translateX(-50%);
  z-index: 99990;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 24px;
  padding: 0 12px 0 9px;
  border-radius: 9999px;
  border: 1px solid rgba(255, 255, 255, 0.16);
  background: rgba(14, 16, 22, 0.82);
  color: rgba(245, 247, 252, 0.96);
  font-family: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
  font-size: 11.5px;
  font-weight: 500;
  letter-spacing: -0.01em;
  line-height: 1;
  white-space: nowrap;
  cursor: pointer;
  user-select: none;
  -webkit-backdrop-filter: blur(22px) saturate(185%);
  backdrop-filter: blur(22px) saturate(185%);
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.36), inset 0 0.5px 0 rgba(255, 255, 255, 0.22);
  transition: background-color 180ms cubic-bezier(0.22, 1, 0.36, 1),
              border-color 180ms cubic-bezier(0.22, 1, 0.36, 1),
              box-shadow 180ms cubic-bezier(0.22, 1, 0.36, 1),
              transform 180ms cubic-bezier(0.22, 1, 0.36, 1);
  outline: none;
  box-sizing: border-box;
}

.w45-island-pill.w45-in-slot {
  position: relative;
  top: auto;
  left: auto;
  transform: none;
}

.w45-island-pill:hover {
  background: rgba(22, 26, 36, 0.92);
  border-color: rgba(125, 211, 252, 0.42);
  box-shadow: 0 6px 22px rgba(0, 0, 0, 0.45), 0 0 0 1px rgba(125, 211, 252, 0.16), inset 0 0.5px 0 rgba(255, 255, 255, 0.26);
}

.w45-island-pill:focus-visible {
  border-color: rgba(56, 189, 248, 0.85);
  box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.38), 0 6px 20px rgba(0, 0, 0, 0.45);
}

.w45-island-pill[aria-expanded="true"] {
  background: rgba(24, 29, 42, 0.96);
  border-color: rgba(52, 211, 153, 0.52);
  box-shadow: 0 8px 26px rgba(0, 0, 0, 0.52), 0 0 0 1px rgba(52, 211, 153, 0.22);
}

.w45-island-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #34d399;
  box-shadow: 0 0 0 2px rgba(52, 211, 153, 0.24), 0 0 8px rgba(52, 211, 153, 0.72);
  flex: 0 0 auto;
  animation: w45-pulse 2.6s ease-in-out infinite;
}

.w45-island-pill-label {
  display: inline-block;
  color: rgba(248, 250, 252, 0.96);
}

.w45-island-kbd {
  display: inline-flex;
  align-items: center;
  padding: 2px 5px;
  border-radius: 5px;
  background: rgba(255, 255, 255, 0.08);
  border: 1px solid rgba(255, 255, 255, 0.12);
  color: rgba(203, 213, 225, 0.85);
  font-size: 9.5px;
  font-weight: 600;
  letter-spacing: 0.02em;
}

.w45-continuity-popover {
  position: fixed;
  top: 36px;
  left: 50%;
  transform: translateX(-50%) translateY(-6px) scale(0.985);
  z-index: 99991;
  width: 372px;
  max-width: calc(100vw - 24px);
  padding: 14px;
  border-radius: 18px;
  border: 1px solid rgba(255, 255, 255, 0.18);
  background: rgba(15, 18, 26, 0.88);
  color: rgba(248, 250, 252, 0.96);
  font-family: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
  -webkit-backdrop-filter: blur(28px) saturate(190%);
  backdrop-filter: blur(28px) saturate(190%);
  box-shadow: 0 20px 48px rgba(0, 0, 0, 0.56), 0 2px 10px rgba(0, 0, 0, 0.32), inset 0 1px 0 rgba(255, 255, 255, 0.24);
  opacity: 0;
  pointer-events: none;
  transition: opacity 180ms cubic-bezier(0.22, 1, 0.36, 1),
              transform 200ms cubic-bezier(0.22, 1, 0.36, 1);
  box-sizing: border-box;
}

.w45-continuity-popover.is-open {
  opacity: 1;
  pointer-events: auto;
  transform: translateX(-50%) translateY(0) scale(1);
}

.w45-continuity-popover[hidden] {
  display: none;
}

.w45-pop-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-bottom: 10px;
  margin-bottom: 10px;
  border-bottom: 1px solid rgba(255, 255, 255, 0.1);
}

.w45-pop-title-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.w45-pop-title {
  margin: 0;
  font-size: 13px;
  font-weight: 600;
  letter-spacing: -0.012em;
  color: #f8fafc;
}

.w45-pop-subtitle {
  margin: 0;
  font-size: 10.5px;
  color: rgba(148, 163, 184, 0.92);
}

.w45-pop-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border-radius: 9999px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: rgba(255, 255, 255, 0.06);
  color: rgba(226, 232, 240, 0.88);
  font-size: 14px;
  line-height: 1;
  cursor: pointer;
  transition: background-color 150ms ease, color 150ms ease;
}

.w45-pop-close:hover {
  background: rgba(255, 255, 255, 0.16);
  color: #ffffff;
}

.w45-pop-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.w45-pop-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 10px;
  border-radius: 12px;
  background: rgba(255, 255, 255, 0.045);
  border: 1px solid rgba(255, 255, 255, 0.08);
  transition: background-color 150ms ease, border-color 150ms ease;
}

.w45-pop-item:hover {
  background: rgba(255, 255, 255, 0.075);
  border-color: rgba(255, 255, 255, 0.14);
}

.w45-pop-item-main {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.w45-pop-icon {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  background: rgba(56, 189, 248, 0.12);
  border: 1px solid rgba(56, 189, 248, 0.24);
  color: #7dd3fc;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
}

.w45-pop-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.w45-pop-name {
  font-size: 12px;
  font-weight: 600;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.w45-pop-detail {
  font-size: 10.5px;
  color: rgba(203, 213, 225, 0.84);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.w45-pop-badge {
  flex: 0 0 auto;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 7px;
  border-radius: 9999px;
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.04em;
  background: rgba(52, 211, 153, 0.14);
  border: 1px solid rgba(52, 211, 153, 0.34);
  color: #6ee7b7;
}

.w45-pop-badge[data-tone="warn"] {
  background: rgba(251, 191, 36, 0.14);
  border-color: rgba(251, 191, 36, 0.34);
  color: #fcd34d;
}

.w45-pop-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 10px;
  padding-top: 8px;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
  font-size: 10px;
  color: rgba(148, 163, 184, 0.85);
}

.w45-pop-source {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.w45-pop-source-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #34d399;
}

/* Live Bottom-Right Desktop Telemetry Pill */
#${TELEMETRY_PILL_ID} {
  position: fixed;
  right: 18px;
  bottom: 18px;
  z-index: 9050;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 28px;
  padding: 0 12px;
  border-radius: 9999px;
  border: 1px solid rgba(255, 255, 255, 0.18);
  background: rgba(14, 18, 28, 0.78);
  color: rgba(241, 245, 255, 0.94);
  font-family: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
  font-size: 11px;
  font-weight: 500;
  letter-spacing: -0.01em;
  font-variant-numeric: tabular-nums;
  line-height: 1;
  white-space: nowrap;
  cursor: pointer;
  user-select: none;
  -webkit-backdrop-filter: blur(24px) saturate(185%);
  backdrop-filter: blur(24px) saturate(185%);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.24),
    inset 0 0 0 0.5px rgba(255, 255, 255, 0.08),
    0 10px 26px rgba(2, 6, 16, 0.48);
  transition: background-color 160ms ease, border-color 160ms ease, transform 180ms cubic-bezier(0.22, 1, 0.36, 1);
  box-sizing: border-box;
}

#${TELEMETRY_PILL_ID}:hover {
  background: rgba(22, 28, 42, 0.90);
  border-color: rgba(133, 184, 255, 0.42);
  transform: translateY(-1px);
}

#${TELEMETRY_PILL_ID} .kira-tp-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #34d399;
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.72);
  flex-shrink: 0;
}

#${TELEMETRY_PILL_ID}[data-online="false"] .kira-tp-dot {
  background: #fbbf24;
  box-shadow: 0 0 8px rgba(251, 191, 36, 0.65);
}

#${TELEMETRY_PILL_ID} .kira-tp-brand {
  font-weight: 600;
  color: rgba(248, 250, 255, 0.98);
}

#${TELEMETRY_PILL_ID} .kira-tp-sep {
  color: rgba(148, 163, 184, 0.55);
}

#${TELEMETRY_PILL_ID} .kira-tp-metric {
  color: rgba(203, 215, 236, 0.88);
}

#${TELEMETRY_PILL_ID} .kira-tp-metric.is-accent {
  color: #93c5fd;
  font-weight: 600;
}

@keyframes w45-pulse {
  0%, 100% {
    opacity: 1;
    transform: scale(1);
  }
  50% {
    opacity: 0.72;
    transform: scale(0.92);
  }
}

@media (prefers-reduced-motion: reduce) {
  .w45-island-dot {
    animation: none;
  }
  .w45-island-pill,
  .w45-continuity-popover,
  #${TELEMETRY_PILL_ID} {
    transition: none;
  }
}
`;

  function formatUptime(totalSeconds) {
    const sec = Number(totalSeconds);
    if (!Number.isFinite(sec) || sec < 0) {
      return null;
    }
    const whole = Math.floor(sec);
    const days = Math.floor(whole / 86400);
    const hours = Math.floor((whole % 86400) / 3600);
    const mins = Math.floor((whole % 3600) / 60);
    const remSec = whole % 60;
    if (days > 0) return `up ${days}d ${hours}h`;
    if (hours > 0) return `up ${hours}h ${mins}m`;
    if (mins > 0) return `up ${mins}m ${remSec}s`;
    return `up ${remSec}s`;
  }

  function buildIconSvg(kind) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('width', '14');
    svg.setAttribute('height', '14');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');

    const pathsByKind = {
      layers: [
        'M12 2L2 7l10 5 10-5-10-5z',
        'M2 17l10 5 10-5',
        'M2 12l10 5 10-5',
      ],
      wave: ['M2 12h3l2-6 4 12 3-8 2 2h6'],
      link: [
        'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71',
        'M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71',
      ],
      pointer: ['M4 4l7.07 17 2.51-7.39L21 11.07 4 4z'],
    };

    const paths = pathsByKind[kind] || pathsByKind.layers;
    for (let i = 0; i < paths.length; i += 1) {
      const p = document.createElementNS(ns, 'path');
      p.setAttribute('d', paths[i]);
      svg.appendChild(p);
    }
    return svg;
  }

  function cloneDefaultStatus() {
    return {
      source: DEFAULT_STATUS.source,
      release: DEFAULT_STATUS.release,
      version: DEFAULT_STATUS.version,
      pillText: DEFAULT_STATUS.pillText,
      telemetry: { ...DEFAULT_STATUS.telemetry },
      subsystems: DEFAULT_STATUS.subsystems.map((s) => ({ ...s })),
    };
  }

  function normalizeStatusPayload(raw) {
    const merged = cloneDefaultStatus();
    if (!raw || typeof raw !== 'object') {
      return merged;
    }

    merged.source = 'kira_bridge';

    const rawVer =
      (typeof raw.version === 'string' && raw.version.trim()) ||
      (typeof raw.shellVersion === 'string' && raw.shellVersion.trim()) ||
      '0.1.0-alpha';
    const normalizedVer = rawVer.startsWith('v') ? rawVer : `v${rawVer}`;
    merged.version = normalizedVer;
    merged.release =
      typeof raw.release === 'string' && raw.release.trim()
        ? raw.release.trim()
        : `KiraOS ${normalizedVer}`;

    const uptimeSec =
      raw.host && typeof raw.host.uptimeSec === 'number'
        ? raw.host.uptimeSec
        : typeof raw.uptime_sec === 'number'
          ? raw.uptime_sec
          : null;
    const uptimeLabel = formatUptime(uptimeSec);

    const cpus =
      typeof raw.cpus === 'number' && Number.isFinite(raw.cpus) && raw.cpus > 0
        ? Math.round(raw.cpus)
        : null;
    const cpuLabel = cpus !== null ? `${cpus} CPU` : null;

    let ramLabel = null;
    const totalGib =
      raw.ram && typeof raw.ram.gib === 'number' && Number.isFinite(raw.ram.gib)
        ? raw.ram.gib
        : typeof raw.ram_gib === 'number' && Number.isFinite(raw.ram_gib)
          ? raw.ram_gib
          : null;
    const totalMib =
      raw.ram && typeof raw.ram.mib === 'number' && Number.isFinite(raw.ram.mib)
        ? raw.ram.mib
        : null;
    const freeMib =
      raw.ram && typeof raw.ram.freeMib === 'number' && Number.isFinite(raw.ram.freeMib)
        ? raw.ram.freeMib
        : null;

    if (totalMib && freeMib !== null && totalMib >= freeMib) {
      const usedGib = ((totalMib - freeMib) / 1024).toFixed(1);
      const totGibStr = (totalMib / 1024).toFixed(1);
      ramLabel = `${usedGib}/${totGibStr} GiB RAM`;
    } else if (totalGib !== null) {
      ramLabel = `${totalGib.toFixed(1)} GiB RAM`;
    }

    const kernel =
      typeof raw.kernel === 'string' && raw.kernel.trim() ? raw.kernel.trim() : null;

    merged.telemetry = {
      online: true,
      uptimeLabel: uptimeLabel || 'live',
      cpuLabel,
      ramLabel,
      kernel,
    };

    if (typeof raw.pillText === 'string' && raw.pillText.trim()) {
      merged.pillText = raw.pillText.trim();
    } else if (cpuLabel && ramLabel) {
      merged.pillText = `KiraOS \u00B7 ${cpuLabel} \u00B7 ${ramLabel}`;
    } else {
      merged.pillText = `${merged.release} \u00B7 Continuity Active`;
    }

    const wxClean =
      raw.wx_clean === true || (raw.wx && String(raw.wx.status).toUpperCase() === 'CLEAN');
    const vkCount =
      typeof raw.vulkan_count === 'number'
        ? raw.vulkan_count
        : raw.vulkan && typeof raw.vulkan.count === 'number'
          ? raw.vulkan.count
          : null;

    merged.subsystems = [
      {
        id: 'host-runtime',
        name: merged.release,
        detail: [kernel || 'Live Host', uptimeLabel || 'Live'].join(' \u00B7 '),
        badge: 'LIVE',
        tone: 'ok',
        icon: 'layers',
      },
      {
        id: 'compute-memory',
        name: 'Compute & Memory',
        detail: [cpuLabel || 'Multi-Core', ramLabel || 'Memory Active'].join(' \u00B7 '),
        badge: 'SYNC',
        tone: 'ok',
        icon: 'wave',
      },
      {
        id: 'graphics-vulkan',
        name: 'WindowServer & Vulkan',
        detail:
          vkCount !== null
            ? `${vkCount} Vulkan ICD${vkCount === 1 ? '' : 's'} \u00B7 Zero-Copy Surface`
            : 'Zero-Copy Surface \u00B7 HiDPI Active',
        badge: vkCount !== null && vkCount > 0 ? 'GPU' : 'OK',
        tone: 'ok',
        icon: 'pointer',
      },
      {
        id: 'security-wx',
        name: 'Memory Protection (W^X)',
        detail: wxClean ? 'W^X Enforced \u00B7 0 violations' : 'Hardening Monitor Active',
        badge: wxClean ? 'CLEAN' : 'LIVE',
        tone: 'ok',
        icon: 'link',
      },
    ];

    return merged;
  }

  function injectStyles() {
    if (document.getElementById(STYLE_ID)) {
      return;
    }
    const style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = CSS_TEXT;
    (document.head || document.documentElement).appendChild(style);
  }

  function findDedicatedSlot() {
    const selectors = [
      '[data-w45-island-slot]',
      '#w45-island-slot',
      '.w45-island-slot',
      '.topbar-center-slot',
    ];
    for (let i = 0; i < selectors.length; i += 1) {
      const el = document.querySelector(selectors[i]);
      if (el) {
        return el;
      }
    }
    return null;
  }

  let currentState = cloneDefaultStatus();
  let isOpen = false;
  let pillEl = null;
  let pillLabelEl = null;
  let popoverEl = null;
  let listEl = null;
  let sourceEl = null;
  let subtitleEl = null;
  let telemetryPillEl = null;
  let pollTimer = null;

  function buildTelemetrySegments(state) {
    const t = state.telemetry || DEFAULT_STATUS.telemetry;
    const segments = [];
    if (t.online) {
      if (t.uptimeLabel) segments.push({ text: t.uptimeLabel, accent: false });
      if (t.cpuLabel) segments.push({ text: t.cpuLabel, accent: true });
      if (t.ramLabel) segments.push({ text: t.ramLabel, accent: false });
    }
    if (segments.length === 0) {
      segments.push({ text: 'Live Telemetry Standby', accent: false });
    }
    return segments;
  }

  function populateTelemetryPillElement(el, state, isLegacy) {
    if (!el) return;
    const t = state.telemetry || DEFAULT_STATUS.telemetry;
    el.setAttribute('aria-label', `${state.release} Live System Telemetry`);
    el.dataset.online = t.online ? 'true' : 'false';
    el.textContent = '';

    const dot = document.createElement('span');
    dot.className = 'kira-tp-dot';
    dot.setAttribute('aria-hidden', 'true');
    el.appendChild(dot);

    const brand = document.createElement('span');
    brand.className = isLegacy ? 'w42-pill-brand' : 'kira-tp-brand';
    brand.textContent = state.release || OS_RELEASE;
    el.appendChild(brand);

    const segments = buildTelemetrySegments(state);
    for (let i = 0; i < segments.length; i += 1) {
      const sep = document.createElement('span');
      sep.className = isLegacy ? 'w42-pill-sep' : 'kira-tp-sep';
      sep.setAttribute('aria-hidden', 'true');
      sep.textContent = '\u00B7';
      el.appendChild(sep);

      const metric = document.createElement('span');
      metric.className = isLegacy
        ? segments[i].accent
          ? 'w42-pill-item is-accent'
          : 'w42-pill-item'
        : segments[i].accent
          ? 'kira-tp-metric is-accent'
          : 'kira-tp-metric';
      metric.textContent = segments[i].text;
      el.appendChild(metric);
    }
  }

  function syncBottomRightTelemetryPill(state) {
    const legacyPill = document.getElementById(LEGACY_PILL_ID);
    if (legacyPill) {
      populateTelemetryPillElement(legacyPill, state, true);
    }
    if (telemetryPillEl) {
      populateTelemetryPillElement(telemetryPillEl, state, false);
    }
  }

  function renderState(state) {
    currentState = state;
    if (pillLabelEl) {
      pillLabelEl.textContent = state.pillText;
    }
    if (subtitleEl) {
      subtitleEl.textContent = `${state.release} \u00B7 Continuity`;
    }
    if (sourceEl) {
      sourceEl.textContent =
        state.source === 'kira_bridge' ? 'Live telemetry (/api/status)' : 'Local telemetry fallback';
    }

    syncBottomRightTelemetryPill(state);

    if (!listEl) {
      return;
    }

    listEl.textContent = '';
    for (let i = 0; i < state.subsystems.length; i += 1) {
      const sub = state.subsystems[i];
      const li = document.createElement('li');
      li.className = 'w45-pop-item';
      li.setAttribute('data-subsystem', sub.id);

      const main = document.createElement('div');
      main.className = 'w45-pop-item-main';

      const iconWrap = document.createElement('span');
      iconWrap.className = 'w45-pop-icon';
      iconWrap.appendChild(buildIconSvg(sub.icon));

      const copy = document.createElement('div');
      copy.className = 'w45-pop-copy';

      const name = document.createElement('span');
      name.className = 'w45-pop-name';
      name.textContent = sub.name;

      const detail = document.createElement('span');
      detail.className = 'w45-pop-detail';
      detail.textContent = sub.detail;

      copy.appendChild(name);
      copy.appendChild(detail);

      main.appendChild(iconWrap);
      main.appendChild(copy);

      const badge = document.createElement('span');
      badge.className = 'w45-pop-badge';
      badge.setAttribute('data-tone', sub.tone || 'ok');
      badge.textContent = sub.badge || 'OK';

      li.appendChild(main);
      li.appendChild(badge);
      listEl.appendChild(li);
    }
  }

  function setOpen(nextOpen, options) {
    const opts = options || {};
    isOpen = Boolean(nextOpen);
    if (!pillEl || !popoverEl) {
      return;
    }
    pillEl.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    popoverEl.setAttribute('aria-hidden', isOpen ? 'false' : 'true');

    if (isOpen) {
      popoverEl.hidden = false;
      requestAnimationFrame(() => {
        if (popoverEl && isOpen) {
          popoverEl.classList.add('is-open');
        }
      });
    } else {
      popoverEl.classList.remove('is-open');
      popoverEl.hidden = true;
      if (opts.restoreFocus) {
        try {
          pillEl.focus({ preventScroll: true });
        } catch (_) {
          // Ignore focus errors in headless environments
        }
      }
    }
  }

  async function fetchLiveStatus() {
    try {
      const proto = window.location && window.location.protocol;
      const isHttp = proto === 'http:' || proto === 'https:';
      if (!isHttp || typeof window.fetch !== 'function') {
        renderState(cloneDefaultStatus());
        return currentState;
      }

      const controller = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = controller
        ? setTimeout(() => {
            try {
              controller.abort();
            } catch (_) {
              // Ignore abort errors
            }
          }, FETCH_TIMEOUT_MS)
        : null;

      try {
        const res = await window.fetch(STATUS_ENDPOINT, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          cache: 'no-store',
          signal: controller ? controller.signal : undefined,
        });
        if (!res) {
          renderState(cloneDefaultStatus());
          return currentState;
        }
        const contentType = (res.headers && res.headers.get('content-type')) || '';
        if (!contentType.toLowerCase().includes('json')) {
          renderState(cloneDefaultStatus());
          return currentState;
        }
        const data = await res.json();
        if (!data || typeof data !== 'object') {
          renderState(cloneDefaultStatus());
          return currentState;
        }
        const normalized = normalizeStatusPayload(data);
        renderState(normalized);
        return normalized;
      } finally {
        if (timer !== null) {
          clearTimeout(timer);
        }
      }
    } catch (_) {
      renderState(cloneDefaultStatus());
      return currentState;
    }
  }

  function ensureBottomRightTelemetryPill() {
    if (document.getElementById(TELEMETRY_PILL_ID)) {
      telemetryPillEl = document.getElementById(TELEMETRY_PILL_ID);
      return;
    }
    telemetryPillEl = document.createElement('button');
    telemetryPillEl.type = 'button';
    telemetryPillEl.id = TELEMETRY_PILL_ID;
    telemetryPillEl.setAttribute('role', 'status');
    telemetryPillEl.setAttribute('aria-live', 'polite');
    telemetryPillEl.setAttribute('title', 'KiraOS Live Telemetry — click to refresh or toggle Continuity HUD');
    telemetryPillEl.addEventListener('click', (ev) => {
      ev.stopPropagation();
      fetchLiveStatus();
      setOpen(!isOpen);
    });
    document.body.appendChild(telemetryPillEl);
  }

  function mountHud() {
    try {
      if (!document.body || document.getElementById(PILL_ID)) {
        return;
      }

      injectStyles();

      // Build Dynamic Island pill
      pillEl = document.createElement('button');
      pillEl.type = 'button';
      pillEl.id = PILL_ID;
      pillEl.className = 'w45-island-pill';
      pillEl.setAttribute('aria-haspopup', 'dialog');
      pillEl.setAttribute('aria-expanded', 'false');
      pillEl.setAttribute('aria-controls', POPOVER_ID);
      pillEl.setAttribute('title', 'Toggle KiraOS Continuity Status (Alt+I)');

      const dot = document.createElement('span');
      dot.className = 'w45-island-dot';
      dot.setAttribute('aria-hidden', 'true');

      pillLabelEl = document.createElement('span');
      pillLabelEl.className = 'w45-island-pill-label';
      pillLabelEl.textContent = DEFAULT_STATUS.pillText;

      const kbd = document.createElement('span');
      kbd.className = 'w45-island-kbd';
      kbd.setAttribute('aria-hidden', 'true');
      kbd.textContent = 'Alt+I';

      pillEl.appendChild(dot);
      pillEl.appendChild(pillLabelEl);
      pillEl.appendChild(kbd);

      const dedicatedSlot = findDedicatedSlot();
      if (dedicatedSlot) {
        pillEl.classList.add('w45-in-slot');
        dedicatedSlot.appendChild(pillEl);
      } else {
        document.body.appendChild(pillEl);
      }

      // Build accessible interactive popover
      popoverEl = document.createElement('section');
      popoverEl.id = POPOVER_ID;
      popoverEl.className = 'w45-continuity-popover';
      popoverEl.setAttribute('role', 'dialog');
      popoverEl.setAttribute('aria-modal', 'false');
      popoverEl.setAttribute('aria-label', 'KiraOS Continuity Subsystems');
      popoverEl.setAttribute('aria-hidden', 'true');
      popoverEl.hidden = true;

      const header = document.createElement('div');
      header.className = 'w45-pop-header';

      const titleGroup = document.createElement('div');
      titleGroup.className = 'w45-pop-title-group';

      const title = document.createElement('h2');
      title.className = 'w45-pop-title';
      title.textContent = 'Aluminium Continuity HUD';

      subtitleEl = document.createElement('p');
      subtitleEl.className = 'w45-pop-subtitle';
      subtitleEl.textContent = `${OS_RELEASE} \u00B7 Continuity`;

      titleGroup.appendChild(title);
      titleGroup.appendChild(subtitleEl);

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'w45-pop-close';
      closeBtn.setAttribute('aria-label', 'Close Continuity status popover');
      closeBtn.textContent = '\u00D7';

      header.appendChild(titleGroup);
      header.appendChild(closeBtn);

      listEl = document.createElement('ul');
      listEl.className = 'w45-pop-list';

      const footer = document.createElement('div');
      footer.className = 'w45-pop-footer';

      const sourceWrap = document.createElement('span');
      sourceWrap.className = 'w45-pop-source';

      const sourceDot = document.createElement('span');
      sourceDot.className = 'w45-pop-source-dot';
      sourceDot.setAttribute('aria-hidden', 'true');

      sourceEl = document.createElement('span');
      sourceEl.textContent = 'Local telemetry fallback';

      sourceWrap.appendChild(sourceDot);
      sourceWrap.appendChild(sourceEl);

      const shortcutHint = document.createElement('span');
      shortcutHint.textContent = 'Alt+I to toggle \u00B7 Esc to close';

      footer.appendChild(sourceWrap);
      footer.appendChild(shortcutHint);

      popoverEl.appendChild(header);
      popoverEl.appendChild(listEl);
      popoverEl.appendChild(footer);

      document.body.appendChild(popoverEl);

      // Ensure bottom-right live telemetry pill is mounted and never shows stale data
      ensureBottomRightTelemetryPill();

      // Render local fallback immediately so HUD is instant with zero flicker
      renderState(cloneDefaultStatus());

      // Interactions
      pillEl.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const next = !isOpen;
        setOpen(next);
        if (next) {
          fetchLiveStatus();
        }
      });

      closeBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        setOpen(false, { restoreFocus: true });
      });

      document.addEventListener('click', (ev) => {
        if (!isOpen || !popoverEl || !pillEl) {
          return;
        }
        const target = ev.target;
        if (
          target &&
          !popoverEl.contains(target) &&
          !pillEl.contains(target) &&
          (!telemetryPillEl || !telemetryPillEl.contains(target))
        ) {
          setOpen(false);
        }
      });

      document.addEventListener('keydown', (ev) => {
        if (!ev) {
          return;
        }
        if (ev.key === 'Escape' && isOpen) {
          ev.preventDefault();
          setOpen(false, { restoreFocus: true });
          return;
        }
        if (
          ev.altKey &&
          !ev.ctrlKey &&
          !ev.metaKey &&
          (ev.key === 'i' || ev.key === 'I' || ev.code === 'KeyI')
        ) {
          ev.preventDefault();
          const next = !isOpen;
          setOpen(next, { restoreFocus: !next });
          if (next) {
            fetchLiveStatus();
          }
        }
      });

      // Expose safe QA/control handle
      window.KiraW45ContinuityHUD = Object.freeze({
        open: () => setOpen(true),
        close: () => setOpen(false),
        toggle: () => setOpen(!isOpen),
        refresh: () => fetchLiveStatus(),
        getState: () => ({ ...currentState, isOpen }),
      });

      // Non-blocking background sync with /api/status + periodic live refresh
      fetchLiveStatus();
      if (pollTimer === null) {
        pollTimer = setInterval(() => {
          if (document.visibilityState !== 'hidden') {
            fetchLiveStatus();
          }
        }, POLL_INTERVAL_MS);
      }
    } catch (_) {
      // Fail-safe: never emit uncaught exceptions in kira-shell
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountHud, { once: true });
  } else {
    mountHud();
  }
})();
