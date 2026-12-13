/**
 * KiraOS v0.1.0-alpha — Multi-Theme, Multi-Accent & Eco-2G Performance Engine
 * Manages Silk Aurora Dark, Daylight Glass, OLED Midnight, and Auto themes,
 * 5 WCAG AA+ accent palettes (Cyan, Indigo, Emerald, Amber, Rose),
 * and Eco-2G low-RAM zero-blur mode (body.eco-2g) for instant 60 FPS on 2 GB RAM.
 */
(function initKiraThemeEngine() {
  'use strict';

  const STORAGE = Object.freeze({
    mode: 'kira.theme.mode',
    accent: 'kira.theme.accent',
    eco2g: 'kira.theme.eco2g',
    fastLegacy: 'kira.theme.fastGraphics',
  });

  const THEMES = Object.freeze([
    Object.freeze({ id: 'light', label: 'Light', title: 'Daylight Glass' }),
    Object.freeze({ id: 'dark', label: 'Dark', title: 'Silk Aurora' }),
    Object.freeze({ id: 'oled', label: 'OLED', title: 'OLED Midnight' }),
  ]);

  const MODES = Object.freeze(['light', 'dark', 'oled', 'auto']);

  const MODE_ALIASES = Object.freeze({
    daylight: 'light',
    'daylight-glass': 'light',
    midnight: 'oled',
    obsidian: 'dark',
    aurora: 'dark',
    'silk-aurora': 'dark',
    colorful: 'dark',
    vibrant: 'dark',
  });

  const ACCENTS = Object.freeze([
    Object.freeze({ id: 'blue',    label: 'Blue',    hex: '#2563eb', darkHex: '#3b82f6', secondary: '#0ea5e9', textOnLight: '#ffffff', textOnDark: '#ffffff' }),
    Object.freeze({ id: 'indigo',  label: 'Indigo',  hex: '#4f46e5', darkHex: '#818cf8', secondary: '#6366f1', textOnLight: '#ffffff', textOnDark: '#080d26' }),
    Object.freeze({ id: 'violet',  label: 'Violet',  hex: '#7c3aed', darkHex: '#a78bfa', secondary: '#c084fc', textOnLight: '#ffffff', textOnDark: '#120729' }),
    Object.freeze({ id: 'rose',    label: 'Rose',    hex: '#e11d48', darkHex: '#fb7185', secondary: '#f43f5e', textOnLight: '#ffffff', textOnDark: '#22050b' }),
    Object.freeze({ id: 'coral',   label: 'Coral',   hex: '#ea580c', darkHex: '#fb923c', secondary: '#f97316', textOnLight: '#ffffff', textOnDark: '#230e02' }),
    Object.freeze({ id: 'amber',   label: 'Amber',   hex: '#d97706', darkHex: '#fbbf24', secondary: '#f59e0b', textOnLight: '#ffffff', textOnDark: '#1c1102' }),
    Object.freeze({ id: 'emerald', label: 'Emerald', hex: '#059669', darkHex: '#34d399', secondary: '#10b981', textOnLight: '#ffffff', textOnDark: '#031c14' }),
    Object.freeze({ id: 'teal',    label: 'Teal',    hex: '#0d9488', darkHex: '#2dd4bf', secondary: '#06b6d4', textOnLight: '#ffffff', textOnDark: '#041b1a' }),
  ]);

  const ACCENT_ALIASES = Object.freeze({
    cyan: 'teal',
    cobalt: 'blue',
    ocean: 'blue',
    mono: 'blue',
    slate: 'blue',
    magenta: 'rose',
    sunset: 'coral',
  });

  function safeGet(key, fallback) {
    try {
      const val = window.localStorage.getItem(key);
      return val !== null ? val : fallback;
    } catch (_) {
      return fallback;
    }
  }

  function safeSet(key, val) {
    try {
      window.localStorage.setItem(key, String(val));
    } catch (_) {
      /* ignore restricted storage */
    }
  }

  function normalizeMode(mode) {
    if (typeof mode !== 'string') return null;
    const key = mode.trim().toLowerCase();
    const mapped = MODE_ALIASES[key] || key;
    return MODES.includes(mapped) ? mapped : null;
  }

  function normalizeAccent(accent) {
    if (typeof accent !== 'string') return null;
    const key = accent.trim().toLowerCase();
    const mapped = ACCENT_ALIASES[key] || key;
    return ACCENTS.some((a) => a.id === mapped) ? mapped : null;
  }

  function getAccentMeta(accentId) {
    const resolved = normalizeAccent(accentId || currentAccent) || 'cyan';
    return ACCENTS.find((a) => a.id === resolved) || ACCENTS[0];
  }

  function getThemeMeta(themeId) {
    return THEMES.find((t) => t.id === themeId) || THEMES[0];
  }

  function resolveEffectiveTheme(mode) {
    if (mode === 'light' || mode === 'dark' || mode === 'colorful' || mode === 'oled') return mode;
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
      return 'light';
    }
    return 'dark';
  }

  const bootRequestedMode =
    normalizeMode(typeof window !== 'undefined' ? window.__KIRA_THEME : null) ||
    normalizeMode(typeof document !== 'undefined' && document.documentElement
      ? document.documentElement.getAttribute('data-theme')
      : null);

  let currentMode = bootRequestedMode || normalizeMode(safeGet(STORAGE.mode, 'dark')) || 'dark';
  const bootRequestedAccent = normalizeAccent(typeof window !== 'undefined' ? window.__KIRA_ACCENT : null);
  let currentAccent = bootRequestedAccent || normalizeAccent(safeGet(STORAGE.accent, 'blue')) || 'blue';
  let currentWallpaper = (typeof window !== 'undefined' && window.__KIRA_WALLPAPER) || '';

  const savedEco = safeGet(STORAGE.eco2g, null);
  const savedFast = safeGet(STORAGE.fastLegacy, 'false');
  let eco2gEnabled = savedEco !== null ? savedEco === 'true' : savedFast === 'true';

  function buildState() {
    const effective = resolveEffectiveTheme(currentMode);
    const themeMeta = getThemeMeta(effective);
    const accentMeta = getAccentMeta(currentAccent);
    return {
      mode: currentMode,
      theme: effective,
      themeTitle: themeMeta.title,
      effective,
      accent: currentAccent,
      accentLabel: accentMeta.label,
      eco2g: eco2gEnabled,
      fastGraphics: eco2gEnabled,
    };
  }

  function syncBodyClass(enabled) {
    if (document.body) {
      document.body.classList.toggle('eco-2g', Boolean(enabled));
    }
  }

  function applyState() {
    const state = buildState();
    const root = document.documentElement;
    root.setAttribute('data-theme', state.effective);
    root.setAttribute('data-theme-pref', state.mode);
    root.setAttribute('data-accent', state.accent);
    if (currentWallpaper) root.setAttribute('data-wallpaper', currentWallpaper);
    root.setAttribute('data-perf', state.eco2g ? 'fast' : 'balanced');
    syncBodyClass(state.eco2g);

    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute('content', state.effective === 'light' ? 'light' : 'dark');

    syncPopoverUi();
    window.dispatchEvent(new CustomEvent('kira:theme-change', { detail: state }));
    return state;
  }

  function getMode() {
    return currentMode;
  }

  function getTheme() {
    return resolveEffectiveTheme(currentMode);
  }

  function setMode(mode) {
    const normalized = normalizeMode(mode);
    if (!normalized) return buildState();
    currentMode = normalized;
    safeSet(STORAGE.mode, normalized);
    return applyState();
  }

  function getAccent() {
    return currentAccent;
  }

  function setAccent(accent) {
    const normalized = normalizeAccent(accent);
    if (!normalized) return buildState();
    currentAccent = normalized;
    safeSet(STORAGE.accent, normalized);
    return applyState();
  }

  function cycleAccent() {
    const idx = ACCENTS.findIndex((a) => a.id === currentAccent);
    const next = ACCENTS[(idx + 1) % ACCENTS.length];
    return setAccent(next.id);
  }

  function isEco2g() {
    return eco2gEnabled;
  }

  function setEco2g(enabled) {
    eco2gEnabled = Boolean(enabled);
    safeSet(STORAGE.eco2g, eco2gEnabled ? 'true' : 'false');
    safeSet(STORAGE.fastLegacy, eco2gEnabled ? 'true' : 'false');
    return applyState();
  }

  function toggleEco2g() {
    return setEco2g(!eco2gEnabled);
  }

  function setFastGraphics(enabled) {
    return setEco2g(enabled);
  }

  function toggleFastGraphics() {
    return toggleEco2g();
  }

  function toggleMode() {
    const eff = resolveEffectiveTheme(currentMode);
    if (eff === 'dark') return setMode('light');
    if (eff === 'light') return setMode('oled');
    return setMode('dark');
  }

  function cycleMode() {
    const idx = MODES.indexOf(currentMode);
    const next = MODES[(idx + 1) % MODES.length];
    return setMode(next);
  }

  let popoverEl = null;
  let triggerBtn = null;

  function setPopoverOpen(open) {
    if (!popoverEl || !triggerBtn) return false;
    const isOpen = Boolean(open);
    popoverEl.classList.toggle('is-open', isOpen);
    triggerBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    return isOpen;
  }

  function openPopover() {
    return setPopoverOpen(true);
  }

  function closePopover() {
    return setPopoverOpen(false);
  }

  function togglePopover() {
    if (!popoverEl) return false;
    return setPopoverOpen(!popoverEl.classList.contains('is-open'));
  }

  function formatThemeLabel(effective) {
    if (effective === 'light') return 'Light';
    if (effective === 'oled') return 'OLED';
    return 'Dark';
  }

  function syncPopoverUi() {
    const state = buildState();
    const isLight = state.effective === 'light';
    if (triggerBtn) {
      const lbl = triggerBtn.querySelector('[data-theme-label]');
      if (lbl) lbl.textContent = formatThemeLabel(state.effective);
      const modeText = state.mode === 'auto' ? `Auto (${state.themeTitle})` : state.themeTitle;
      const perfText = state.eco2g ? 'Eco-2G ON' : 'Balanced Glass';
      triggerBtn.title = `Theme: ${modeText} · ${state.accentLabel} · ${perfText}`;
    }
    if (!popoverEl) return;
    popoverEl.querySelectorAll('[data-mode-opt]').forEach((btn) => {
      const active = btn.getAttribute('data-mode-opt') === state.mode;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    popoverEl.querySelectorAll('[data-accent-opt]').forEach((btn) => {
      const id = btn.getAttribute('data-accent-opt');
      const active = id === state.accent;
      const meta = getAccentMeta(id);
      const swatchColor = isLight ? meta.hex : meta.darkHex;
      btn.style.background = swatchColor;
      btn.style.color = swatchColor;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    const perfBtn = popoverEl.querySelector('[data-fast-toggle]');
    if (perfBtn) {
      perfBtn.classList.toggle('is-active', state.eco2g);
      perfBtn.setAttribute('aria-pressed', state.eco2g ? 'true' : 'false');
      perfBtn.textContent = state.eco2g ? 'ON' : 'OFF';
    }
  }

  let topbarObserver = null;

  function ensureTriggerInTopbar() {
    const topbarRight = document.getElementById('topbar-right');
    if (!topbarRight || !triggerBtn) return;
    if (!topbarRight.contains(triggerBtn)) {
      topbarRight.prepend(triggerBtn);
    }
  }

  function mountQuickSwitcher() {
    syncBodyClass(eco2gEnabled);
    if (document.getElementById('kira-theme-trigger')) return;
    const topbarRight = document.getElementById('topbar-right');
    if (!topbarRight) return;

    triggerBtn = document.createElement('button');
    triggerBtn.id = 'kira-theme-trigger';
    triggerBtn.type = 'button';
    triggerBtn.className = 'kira-theme-trigger';
    triggerBtn.setAttribute('aria-label', 'Switch theme, accent color, and Eco-2G mode');
    triggerBtn.setAttribute('aria-haspopup', 'dialog');
    triggerBtn.setAttribute('aria-expanded', 'false');
    triggerBtn.innerHTML = '<span class="kira-theme-dot" aria-hidden="true"></span><span data-theme-label>Dark</span>';
    topbarRight.prepend(triggerBtn);

    popoverEl = document.createElement('div');
    popoverEl.id = 'kira-theme-popover';
    popoverEl.className = 'kira-theme-popover';
    popoverEl.setAttribute('role', 'dialog');
    popoverEl.setAttribute('aria-label', 'Appearance & Performance');

    const isLight = getTheme() === 'light';
    const swatchesHtml = ACCENTS.map((a) => {
      const color = isLight ? a.hex : a.darkHex;
      return `<button type="button" class="kira-swatch-btn" data-accent-opt="${a.id}" title="${a.label}" aria-label="${a.label} accent" aria-pressed="false" style="background:${color};color:${color};"></button>`;
    }).join('');

    popoverEl.innerHTML = `
      <p class="kira-theme-section-title">Appearance</p>
      <div class="kira-theme-modes">
        <button type="button" class="kira-theme-mode-btn" data-mode-opt="dark" title="Silk Aurora Dark" aria-pressed="false">Dark</button>
        <button type="button" class="kira-theme-mode-btn" data-mode-opt="light" title="Daylight Glass" aria-pressed="false">Light</button>
        <button type="button" class="kira-theme-mode-btn" data-mode-opt="oled" title="OLED Midnight" aria-pressed="false">OLED</button>
        <button type="button" class="kira-theme-mode-btn" data-mode-opt="auto" title="Match System" aria-pressed="false">Auto</button>
      </div>
      <p class="kira-theme-section-title">Accent Color</p>
      <div class="kira-theme-swatches">${swatchesHtml}</div>
      <div class="kira-perf-row">
        <div>
          <strong>Eco-2G Mode</strong>
          <span class="kira-perf-sub">Zero-blur high-opacity glass for 60 FPS on 2 GB RAM</span>
        </div>
        <button type="button" class="kira-perf-toggle" data-fast-toggle aria-pressed="false">OFF</button>
      </div>
    `;
    document.body.appendChild(popoverEl);

    triggerBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      togglePopover();
    });

    popoverEl.addEventListener('click', (ev) => {
      const m = ev.target.closest('[data-mode-opt]');
      if (m) { setMode(m.getAttribute('data-mode-opt')); return; }
      const a = ev.target.closest('[data-accent-opt]');
      if (a) { setAccent(a.getAttribute('data-accent-opt')); return; }
      if (ev.target.closest('[data-fast-toggle]')) { toggleEco2g(); }
    });

    document.addEventListener('click', (ev) => {
      if (!popoverEl.classList.contains('is-open')) return;
      if (!popoverEl.contains(ev.target) && !triggerBtn.contains(ev.target)) {
        closePopover();
      }
    });

    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape' && popoverEl.classList.contains('is-open')) {
        closePopover();
      }
    });

    if (!topbarObserver) {
      topbarObserver = new MutationObserver(() => ensureTriggerInTopbar());
      topbarObserver.observe(topbarRight, { childList: true });
    }
    setTimeout(ensureTriggerInTopbar, 300);
    setTimeout(ensureTriggerInTopbar, 1000);
    syncPopoverUi();
  }

  window.KiraTheme = Object.freeze({
    THEMES,
    ACCENTS,
    MODES,
    getState: buildState,
    getMode,
    getTheme,
    setMode,
    setTheme: setMode,
    getAccent,
    getAccentMeta,
    setAccent,
    cycleAccent,
    isEco2g,
    setEco2g,
    toggleEco2g,
    setFastGraphics,
    toggleFastGraphics,
    toggleMode,
    cycleMode,
    openPopover,
    closePopover,
    togglePopover,
  });

  if (window.matchMedia) {
    window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
      if (currentMode === 'auto') applyState();
    });
  }

  applyState();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountQuickSwitcher, { once: true });
  } else {
    mountQuickSwitcher();
  }
})();
