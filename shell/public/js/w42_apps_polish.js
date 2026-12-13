/**
 * KiraOS v0.1.0-alpha — Wave 42 AluminiumShell Core Apps Polish & Telemetry Module
 * Zero-dependency browser JS module (compatible with classic <script> and <script type="module">).
 *
 * Enhancements:
 *  - Idempotent self-initialization on DOMContentLoaded (or immediately when ready).
 *  - Compact Wave 42 AluminiumShell Telemetry Ribbon inside opened System Monitor windows,
 *    or a subtle bottom-right desktop telemetry pill above the dock when no System Monitor is open.
 *  - Crisp tabular-nums and clean HiDPI padding polish for Terminal, File Manager,
 *    System Monitor, and Settings windows via a loop-safe MutationObserver.
 */
(() => {
  'use strict';

  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }

  const GLOBAL_KEY = '__KIRA_W42_APPS_POLISH__';
  if (window[GLOBAL_KEY] && window[GLOBAL_KEY].initialized) {
    return;
  }

  const STYLE_ID = 'w42-apps-polish-styles';
  const PILL_ID = 'w42-desktop-telemetry-pill';
  const RIBBON_CLASS = 'w42-telemetry-ribbon';
  const ENHANCED_CLASS = 'w42-enhanced';

  const TARGET_APPS = Object.freeze({
    terminal: 'terminal',
    files: 'files',
    sysmon: 'sysmon',
    settings: 'settings',
  });

  const TELEMETRY_METRICS = Object.freeze([
    Object.freeze({ key: 'bins', label: 'Universal Native Runtime', accent: true }),
    Object.freeze({ key: 'shell', label: 'Pure-C11 Userland', accent: false }),
    Object.freeze({ key: 'folio', label: 'Zero-BSS Guard', accent: false }),
    Object.freeze({ key: 'ring', label: 'HiDPI Glass', accent: false }),
    Object.freeze({ key: 'fps', label: '60 FPS HiDPI', accent: true }),
  ]);

  let observer = null;
  let scheduled = false;
  let isApplying = false;

  /**
   * Injects scoped Wave 42 polish and telemetry styles once.
   */
  function ensureStyles() {
    if (document.getElementById(STYLE_ID)) {
      return;
    }

    const style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = `
/* Wave 42 AluminiumShell Telemetry Ribbon & Desktop Pill */
.${RIBBON_CLASS} {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 10px;
  padding: 6px 12px;
  margin: 0 0 8px 0;
  border-radius: 10px;
  border: 1px solid rgba(186, 206, 255, 0.16);
  background: linear-gradient(135deg, rgba(22, 27, 40, 0.84), rgba(15, 19, 30, 0.78));
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06);
  color: rgba(232, 238, 250, 0.92);
  font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, system-ui, sans-serif);
  font-size: 11px;
  line-height: 1.35;
  letter-spacing: 0.01em;
  font-variant-numeric: tabular-nums;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  user-select: none;
  flex-shrink: 0;
}

.${RIBBON_CLASS} .w42-ribbon-brand {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
  color: rgba(244, 247, 255, 0.96);
  padding-right: 6px;
  border-right: 1px solid rgba(186, 206, 255, 0.18);
}

.${RIBBON_CLASS} .w42-ribbon-dot,
#${PILL_ID} .w42-ribbon-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: #5eead4;
  box-shadow: 0 0 8px rgba(94, 234, 212, 0.65);
  flex-shrink: 0;
}

.${RIBBON_CLASS} .w42-metric-chip {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.055);
  border: 1px solid rgba(255, 255, 255, 0.08);
  color: rgba(220, 229, 246, 0.9);
  font-weight: 500;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.${RIBBON_CLASS} .w42-metric-chip.is-accent {
  background: rgba(94, 234, 212, 0.11);
  border-color: rgba(94, 234, 212, 0.28);
  color: #ccfbf1;
}

/* Subtle bottom-right desktop telemetry pill positioned cleanly above the dock */
#${PILL_ID} {
  position: fixed;
  right: 20px;
  bottom: max(116px, calc(env(safe-area-inset-bottom, 0px) + 116px));
  z-index: 15;
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 8px;
  max-width: calc(100vw - 40px);
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid rgba(186, 206, 255, 0.18);
  background: rgba(14, 18, 28, 0.76);
  backdrop-filter: blur(14px) saturate(140%);
  -webkit-backdrop-filter: blur(14px) saturate(140%);
  box-shadow:
    0 6px 22px rgba(0, 0, 0, 0.34),
    inset 0 1px 0 rgba(255, 255, 255, 0.08);
  color: rgba(226, 234, 248, 0.9);
  font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, system-ui, sans-serif);
  font-size: 11px;
  line-height: 1.3;
  font-variant-numeric: tabular-nums;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  user-select: none;
  pointer-events: auto;
  transition: opacity 160ms ease, transform 160ms ease;
}

#${PILL_ID}[hidden] {
  display: none !important;
}

#${PILL_ID} .w42-pill-brand {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
  color: rgba(244, 247, 255, 0.96);
}

#${PILL_ID} .w42-pill-sep {
  color: rgba(186, 206, 255, 0.34);
}

#${PILL_ID} .w42-pill-item {
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

#${PILL_ID} .w42-pill-item.is-accent {
  color: #ccfbf1;
  font-weight: 500;
}

/* Core Apps HiDPI & Tabular-Nums Polish (.w42-enhanced) */
.kira-window.${ENHANCED_CLASS} {
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  text-rendering: optimizeLegibility;
}

.kira-window.${ENHANCED_CLASS} table,
.kira-window.${ENHANCED_CLASS} td,
.kira-window.${ENHANCED_CLASS} th,
.kira-window.${ENHANCED_CLASS} code,
.kira-window.${ENHANCED_CLASS} pre,
.kira-window.${ENHANCED_CLASS} time,
.kira-window.${ENHANCED_CLASS} .metric,
.kira-window.${ENHANCED_CLASS} .stat,
.kira-window.${ENHANCED_CLASS} .badge,
.kira-window.${ENHANCED_CLASS} .counter,
.kira-window.${ENHANCED_CLASS} [data-metric] {
  font-variant-numeric: tabular-nums;
}

/* Terminal HiDPI & spacing polish */
.kira-window.${ENHANCED_CLASS}[data-w42-app="terminal"] .win-body,
.kira-window.${ENHANCED_CLASS}[data-w42-app="terminal"] .kira-window-body {
  padding: 10px 12px;
  box-sizing: border-box;
  font-variant-numeric: tabular-nums;
}

/* File Manager HiDPI & tabular-nums polish */
.kira-window.${ENHANCED_CLASS}[data-w42-app="files"] .win-body,
.kira-window.${ENHANCED_CLASS}[data-w42-app="files"] .kira-window-body {
  padding: 10px 14px;
  box-sizing: border-box;
  font-variant-numeric: tabular-nums;
}

/* Settings HiDPI & breathing-room polish */
.kira-window.${ENHANCED_CLASS}[data-w42-app="settings"] .win-body,
.kira-window.${ENHANCED_CLASS}[data-w42-app="settings"] .kira-window-body {
  padding: 12px 16px;
  box-sizing: border-box;
  font-variant-numeric: tabular-nums;
}

/* System Monitor HiDPI & tabular-nums polish */
.kira-window.${ENHANCED_CLASS}[data-w42-app="sysmon"] .win-body,
.kira-window.${ENHANCED_CLASS}[data-w42-app="sysmon"] .kira-window-body {
  padding: 10px 14px;
  box-sizing: border-box;
  font-variant-numeric: tabular-nums;
}
`;

    (document.head || document.documentElement).appendChild(style);
  }

  /**
   * Resolves the canonical app key for a .kira-window element, or null if not a target core app.
   * @param {Element} winEl
   * @returns {string|null}
   */
  function resolveAppKey(winEl) {
    if (!(winEl instanceof HTMLElement)) {
      return null;
    }

    const rawId = (
      winEl.dataset.winId ||
      winEl.dataset.windowId ||
      winEl.dataset.appId ||
      winEl.dataset.app ||
      (winEl.id && winEl.id.startsWith('win-') ? winEl.id.slice(4) : '')
    ).toLowerCase();

    if (rawId && Object.prototype.hasOwnProperty.call(TARGET_APPS, rawId)) {
      return TARGET_APPS[rawId];
    }

    const label = (winEl.getAttribute('aria-label') || '').toLowerCase();
    if (!label) {
      return null;
    }
    if (label.includes('terminal')) return TARGET_APPS.terminal;
    if (label.includes('file')) return TARGET_APPS.files;
    if (label.includes('sysmon') || label.includes('system monitor') || label.includes('systemmonitor')) {
      return TARGET_APPS.sysmon;
    }
    if (label.includes('setting')) return TARGET_APPS.settings;
    return null;
  }

  /**
   * Determines whether a window element is currently open and visible.
   * @param {HTMLElement} winEl
   * @returns {boolean}
   */
  function isWindowVisible(winEl) {
    if (!winEl || !winEl.isConnected || winEl.hidden) {
      return false;
    }
    if (
      winEl.classList.contains('is-minimized') ||
      winEl.classList.contains('is-hidden') ||
      winEl.classList.contains('hidden')
    ) {
      return false;
    }
    if (winEl.style && winEl.style.display === 'none') {
      return false;
    }
    return true;
  }

  /**
   * Builds the Wave 42 AluminiumShell Telemetry Ribbon element for System Monitor windows.
   * @returns {HTMLElement}
   */
  function createTelemetryRibbon() {
    const ribbon = document.createElement('div');
    ribbon.className = RIBBON_CLASS;
    ribbon.setAttribute('role', 'status');
    ribbon.setAttribute('aria-label', 'KiraOS AluminiumShell Telemetry');
    ribbon.dataset.w42Ribbon = 'sysmon';

    const brand = document.createElement('span');
    brand.className = 'w42-ribbon-brand';

    const dot = document.createElement('span');
    dot.className = 'w42-ribbon-dot';
    dot.setAttribute('aria-hidden', 'true');

    const title = document.createElement('span');
    title.textContent = 'KiraOS v0.1.0-alpha';

    brand.appendChild(dot);
    brand.appendChild(title);
    ribbon.appendChild(brand);

    for (let i = 0; i < TELEMETRY_METRICS.length; i += 1) {
      const metric = TELEMETRY_METRICS[i];
      const chip = document.createElement('span');
      chip.className = metric.accent ? 'w42-metric-chip is-accent' : 'w42-metric-chip';
      chip.dataset.w42Metric = metric.key;
      chip.textContent = metric.label;
      ribbon.appendChild(chip);
    }

    return ribbon;
  }

  /**
   * Ensures the Wave 42 telemetry ribbon is attached once inside a System Monitor window.
   * @param {HTMLElement} winEl
   */
  function ensureSysmonRibbon(winEl) {
    if (winEl.querySelector(`.${RIBBON_CLASS}`)) {
      return;
    }

    const body =
      winEl.querySelector('.win-body, .kira-window-body, .window-body, .win-content') || winEl;
    const ribbon = createTelemetryRibbon();

    if (body === winEl) {
      const titlebar = winEl.querySelector('.win-titlebar');
      if (titlebar && titlebar.parentNode === winEl) {
        winEl.insertBefore(ribbon, titlebar.nextSibling);
      } else {
        winEl.insertBefore(ribbon, winEl.firstChild);
      }
    } else {
      body.insertBefore(ribbon, body.firstChild);
    }
  }

  /**
   * Creates or returns the subtle desktop fallback telemetry pill above the dock.
   * @returns {HTMLElement}
   */
  function ensureDesktopPill() {
    let pill = document.getElementById(PILL_ID);
    if (pill) {
      return pill;
    }

    pill = document.createElement('aside');
    pill.id = PILL_ID;
    pill.setAttribute('role', 'status');
    pill.setAttribute('aria-label', 'KiraOS v0.1.0-alpha System Telemetry');
    pill.dataset.w42Surface = 'desktop-pill';

    const brand = document.createElement('span');
    brand.className = 'w42-pill-brand';

    const dot = document.createElement('span');
    dot.className = 'w42-ribbon-dot';
    dot.setAttribute('aria-hidden', 'true');

    const title = document.createElement('span');
    title.textContent = 'KiraOS v0.1.0-alpha';

    brand.appendChild(dot);
    brand.appendChild(title);
    pill.appendChild(brand);

    for (let i = 0; i < TELEMETRY_METRICS.length; i += 1) {
      const sep = document.createElement('span');
      sep.className = 'w42-pill-sep';
      sep.setAttribute('aria-hidden', 'true');
      sep.textContent = '·';
      pill.appendChild(sep);

      const metric = TELEMETRY_METRICS[i];
      const item = document.createElement('span');
      item.className = metric.accent ? 'w42-pill-item is-accent' : 'w42-pill-item';
      item.dataset.w42Metric = metric.key;
      item.textContent = metric.label;
      pill.appendChild(item);
    }

    const host = document.getElementById('desktop') || document.body;
    if (host) {
      host.appendChild(pill);
    }
    return pill;
  }

  /**
   * Attaches .w42-enhanced once per target core app window without disturbing existing handlers.
   * @param {HTMLElement} winEl
   * @param {string} appKey
   */
  function enhanceWindow(winEl, appKey) {
    if (!winEl.classList.contains(ENHANCED_CLASS)) {
      winEl.classList.add(ENHANCED_CLASS);
    }
    if (winEl.dataset.w42App !== appKey) {
      winEl.dataset.w42App = appKey;
    }
    if (appKey === TARGET_APPS.sysmon) {
      ensureSysmonRibbon(winEl);
    }
  }

  /**
   * Scans the window layer, enhances target windows once, and toggles the desktop pill fallback.
   */
  function scanAndEnhance() {
    if (isApplying) {
      return;
    }

    isApplying = true;
    try {
      const root = document.getElementById('window-layer') || document;
      const windows = root.querySelectorAll('.kira-window');
      let hasVisibleSysmon = false;

      for (let i = 0; i < windows.length; i += 1) {
        const winEl = windows[i];
        const appKey = resolveAppKey(winEl);
        if (!appKey) {
          continue;
        }

        enhanceWindow(winEl, appKey);

        if (appKey === TARGET_APPS.sysmon && isWindowVisible(winEl)) {
          hasVisibleSysmon = true;
        }
      }

      const pill = ensureDesktopPill();
      if (pill) {
        const shouldHide = hasVisibleSysmon;
        if (pill.hidden !== shouldHide) {
          pill.hidden = shouldHide;
        }
      }
    } finally {
      isApplying = false;
    }
  }

  /**
   * Schedules a single coalesced scan on the next animation frame (or microtask fallback).
   */
  function scheduleScan() {
    if (scheduled || isApplying) {
      return;
    }
    scheduled = true;

    const run = () => {
      scheduled = false;
      scanAndEnhance();
    };

    if (typeof window.requestAnimationFrame === 'function') {
      window.requestAnimationFrame(run);
    } else {
      Promise.resolve().then(run);
    }
  }

  /**
   * Filters MutationObserver records so self-generated nodes never retrigger loops.
   * @param {MutationRecord[]} records
   */
  function handleMutations(records) {
    if (isApplying) {
      return;
    }

    for (let i = 0; i < records.length; i += 1) {
      const rec = records[i];
      const target = rec.target;

      if (target instanceof HTMLElement) {
        if (
          target.id === PILL_ID ||
          target.classList.contains(RIBBON_CLASS) ||
          target.closest(`#${PILL_ID}, .${RIBBON_CLASS}`)
        ) {
          continue;
        }
      }

      if (rec.type === 'childList') {
        if (rec.addedNodes.length > 0 || rec.removedNodes.length > 0) {
          scheduleScan();
          return;
        }
      } else if (rec.type === 'attributes') {
        if (target instanceof HTMLElement && target.classList.contains('kira-window')) {
          scheduleScan();
          return;
        }
      }
    }
  }

  /**
   * Idempotent initializer.
   */
  function init() {
    if (window[GLOBAL_KEY] && window[GLOBAL_KEY].initialized) {
      return;
    }

    ensureStyles();
    scanAndEnhance();

    const observeTarget =
      document.getElementById('window-layer') ||
      document.getElementById('desktop') ||
      document.body;

    if (observeTarget && typeof MutationObserver === 'function') {
      observer = new MutationObserver(handleMutations);
      observer.observe(observeTarget, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['class', 'hidden', 'style'],
      });
    }

    window[GLOBAL_KEY] = Object.freeze({
      initialized: true,
      version: '0.1.0-alpha',
      release: 'KiraOS v0.1.0-alpha',
      metrics: TELEMETRY_METRICS,
      refresh: scanAndEnhance,
      disconnect() {
        if (observer) {
          observer.disconnect();
          observer = null;
        }
      },
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})();
