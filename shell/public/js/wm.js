/**
 * KiraOS v0.1.0-alpha — Interactive Glass Window Manager (KiraWM)
 * Pure ES module managing floating windows on #window-layer.
 */

const MENU_BAR_MIN_SAFE_TOP = 36;
const TOPBAR_SAFE_TOP = 44;
const TOPBAR_HEIGHT = TOPBAR_SAFE_TOP;
const SPOTLIGHT_CLEARANCE_GAP = 14;
const DOCK_MIN_SAFE_BOTTOM = 88;
const DOCK_SAFE_BOTTOM = 108;
const DOCK_HEIGHT = DOCK_SAFE_BOTTOM;
const DOCK_CLEARANCE_GAP = 14;
const GRID_GAP = 12;
const SNAP_GAP = 16;
const MIN_WIDTH = 320;
const MIN_HEIGHT = 200;
const BASE_Z_INDEX = 20;
const MAX_WINDOW_Z_INDEX = 800;
export const KIRA_SNAP_MIN_WIN_WIDTH = 330;
const SNAP_FLYOUT_HOVER_DELAY_MS = 350;
const SNAP_FLYOUT_CLOSE_DELAY_MS = 180;
const SNAP_ANIMATION_MS = 230;
const EXPOSE_TOP_INSET = 44;
const EXPOSE_BOTTOM_INSET = 96;
const EXPOSE_GAP = 24;
const EXPOSE_TRANSITION_MS = 280;
const STAGE_RAIL_WIDTH = 160;
const STAGE_RAIL_MARGIN = 12;
const STAGE_RAIL_GAP = 14;
const STAGE_RAIL_SAFE_LEFT = STAGE_RAIL_MARGIN + STAGE_RAIL_WIDTH + STAGE_RAIL_GAP;
const STAGE_TRANSITION_MS = 240;
const SAFE_EDGE_MARGIN = 16;
const WINDOW_PLACE_GAP = 16;
const WATCHDOG_ACTION_ENDPOINT = '/api/wm/watchdog/action';
const WATCHDOG_STALLED_THRESHOLD_MS = 1500;
const WATCHDOG_UNRESPONSIVE_THRESHOLD_MS = 5000;

export const KIRA_WATCHDOG_STATES = Object.freeze({
  ALIVE: 'ALIVE',
  STALLED_1500MS: 'STALLED_1500MS',
  UNRESPONSIVE_5000MS: 'UNRESPONSIVE_5000MS',
});

export const KIRA_SPATIAL_COLUMN_PRESETS = Object.freeze([333, 500, 667, 1000]);
const SPATIAL_STRIP_GAP = 16;

export const KIRA_SNAP_LAYOUT_PRESETS = Object.freeze([
  Object.freeze({
    id: 'split-50-50',
    label: '50/50 Split',
    cols: Object.freeze([1, 1]),
    rows: Object.freeze([1]),
    zones: Object.freeze([
      Object.freeze({ label: 'Left half (50%)', col: 0, row: 0 }),
      Object.freeze({ label: 'Right half (50%)', col: 1, row: 0 }),
    ]),
  }),
  Object.freeze({
    id: 'focus-66-33',
    label: '66/33 Focus',
    cols: Object.freeze([2, 1]),
    rows: Object.freeze([1]),
    zones: Object.freeze([
      Object.freeze({ label: 'Primary focus (66%)', col: 0, row: 0 }),
      Object.freeze({ label: 'Side panel (33%)', col: 1, row: 0 }),
    ]),
  }),
  Object.freeze({
    id: 'three-col',
    label: '3-Column',
    cols: Object.freeze([1, 1, 1]),
    rows: Object.freeze([1]),
    zones: Object.freeze([
      Object.freeze({ label: 'Left column (1/3)', col: 0, row: 0 }),
      Object.freeze({ label: 'Center column (1/3)', col: 1, row: 0 }),
      Object.freeze({ label: 'Right column (1/3)', col: 2, row: 0 }),
    ]),
  }),
  Object.freeze({
    id: 'grid-2x2',
    label: '2x2 Grid',
    cols: Object.freeze([1, 1]),
    rows: Object.freeze([1, 1]),
    zones: Object.freeze([
      Object.freeze({ label: 'Top-left quarter', col: 0, row: 0 }),
      Object.freeze({ label: 'Top-right quarter', col: 1, row: 0 }),
      Object.freeze({ label: 'Bottom-left quarter', col: 0, row: 1 }),
      Object.freeze({ label: 'Bottom-right quarter', col: 1, row: 1 }),
    ]),
  }),
]);

export class KiraWM {
  /**
   * @param {HTMLElement|string} [layerOrSelector='#window-layer']
   * @param {Object} [options]
   * @param {number} [options.topbarHeight=38]
   * @param {number} [options.dockHeight=108]
   * @param {number} [options.dockSafeBottom=108]
   * @param {string[]} [options.coreAppIds]
   * @param {Object} [options.api]
   */
  constructor(layerOrSelector = '#window-layer', options = {}) {
    this._layerTarget = layerOrSelector;
    this.topbarHeight = Math.max(
      MENU_BAR_MIN_SAFE_TOP,
      Number(options.topbarHeight ?? TOPBAR_HEIGHT) || TOPBAR_HEIGHT,
    );
    this.dockSafeBottom = Math.max(
      DOCK_MIN_SAFE_BOTTOM,
      Number(options.dockSafeBottom ?? options.dockHeight ?? DOCK_SAFE_BOTTOM) || DOCK_SAFE_BOTTOM,
    );
    this.dockHeight = this.dockSafeBottom;
    this.coreAppIds = Array.isArray(options.coreAppIds) ? [...options.coreAppIds] : null;
    this.api = options.api ?? null;

    /** @type {Map<string, Object>} */
    this.apps = new Map();
    /** @type {Map<string, Object>} */
    this.windows = new Map();
    /** @type {string[]} */
    this.order = [];
    /** @type {string|null} */
    this.activeId = null;
    this.zCounter = BASE_Z_INDEX;
    /** @type {1|2} */
    this.workspace = Number(options.workspace) === 2 ? 2 : 1;

    this._snapFlyoutEl = null;
    this._snapFlyoutWinId = null;
    this._snapFlyoutAnchor = null;
    this._snapFlyoutOpenedByHover = false;
    this._snapHoverTimer = null;
    this._snapCloseTimer = null;
    this._snapPreviewEl = null;
    this._snapAnimTimers = new Map();

    this._exposeActive = false;
    this._exposeSavedStates = new Map();
    this._exposeExitTimer = null;

    this._spatialStripEnabled = false;
    this._spatialColumnPresets = new Map();
    this._spatialSavedRects = new Map();
    this._kbNavActive = false;
    this._highContrastFocus = false;

    this._stageManagerActive = false;
    this._stageRailEl = null;
    this._stageRailOwned = false;
    this._stageSavedRects = new Map();
    this._stageMruOrder = [];
    this._stageEnterTimers = new Map();
    this._lastEmittedFocusId = undefined;
    this._lastEmittedFocusTitle = undefined;

    this._onKeyDown = this._handleKeyDown.bind(this);
    this._onViewportResize = this._handleViewportResize.bind(this);
    this._onDocumentPointerDown = this._handleDocumentPointerDown.bind(this);

    this.stageManager = {
      toggle: (forceState) => this.toggleStageManager(forceState),
      isEnabled: () => this.isStageManagerActive(),
      refreshRail: () => this.refreshStageRail(),
      enable: () => this.toggleStageManager(true),
      disable: () => this.toggleStageManager(false),
      switchTo: (id) => this.focusWindow(id),
    };

    if (typeof window !== 'undefined') {
      window.KiraWM = this;
      window.KiraStageManager = this.stageManager;
      window.addEventListener('keydown', this._onKeyDown);
      window.addEventListener('resize', this._onViewportResize);
    }
    if (typeof document !== 'undefined') {
      document.addEventListener('pointerdown', this._onDocumentPointerDown, true);
      this._ensureWatchdogAndPolishStyles();
    }
  }

  /**
   * Resolve and return the #window-layer mount element.
   * @returns {HTMLElement|null}
   */
  get layer() {
    if (typeof HTMLElement !== 'undefined' && this._layerTarget instanceof HTMLElement) {
      return this._layerTarget;
    }
    if (typeof document !== 'undefined') {
      const selector = typeof this._layerTarget === 'string' ? this._layerTarget : '#window-layer';
      return document.querySelector(selector);
    }
    return null;
  }

  /**
   * Measure the visible bottom edge of the persistent Spotlight bar (search form + mode strip,
   * excluding transient search dropdowns/response pills) and add 14px breathing room.
   * Returns 0 when no rendered Spotlight bar is present in the DOM.
   * @returns {number}
   * @private
   */
  _getSpotlightSafeTop() {
    if (typeof document === 'undefined') return 0;
    const spotlight = document.getElementById('spotlight-bar')
      || document.querySelector('#kira-spotlight, [data-kira-spotlight]');
    if (!spotlight || typeof spotlight.getBoundingClientRect !== 'function') return 0;
    const style = (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function')
      ? window.getComputedStyle(spotlight)
      : null;
    if (style && (style.display === 'none' || style.visibility === 'hidden')) {
      return 0;
    }

    let bottom = 0;
    const form = spotlight.querySelector('[data-spotlight-form], form, .spotlight-shell, .kira-spotlight-form');
    const modes = spotlight.querySelector('[data-spotlight-modes], .kira-spotlight-modes');
    if (form && typeof form.getBoundingClientRect === 'function') {
      const formRect = form.getBoundingClientRect();
      if (formRect.height > 0) bottom = Math.max(bottom, formRect.bottom);
    }
    if (modes && typeof modes.getBoundingClientRect === 'function') {
      const modesStyle = (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function')
        ? window.getComputedStyle(modes)
        : null;
      if (!modesStyle || (modesStyle.display !== 'none' && modesStyle.visibility !== 'hidden')) {
        const modesRect = modes.getBoundingClientRect();
        if (modesRect.height > 0) bottom = Math.max(bottom, modesRect.bottom);
      }
    }

    const barRect = spotlight.getBoundingClientRect();
    if (barRect.height > 0 && barRect.height <= 190) {
      bottom = Math.max(bottom, barRect.bottom);
    } else if (bottom > 0 && style) {
      const padBottom = parseFloat(style.paddingBottom) || 0;
      const borderBottom = parseFloat(style.borderBottomWidth) || 0;
      bottom += padBottom + borderBottom;
    }

    return bottom > 0 ? Math.ceil(bottom) + SPOTLIGHT_CLEARANCE_GAP : 0;
  }

  /**
   * Measure the bottom Dock footprint and add breathing room so bottom windows never overlap the Dock.
   * @param {number} vh
   * @returns {number}
   * @private
   */
  _getDockSafeBottom(vh) {
    let measured = 0;
    if (typeof document !== 'undefined') {
      const dock = document.getElementById('kira-dock') || document.getElementById('dock-wrap') || document.getElementById('dock');
      if (dock && typeof dock.getBoundingClientRect === 'function') {
        const box = dock.getBoundingClientRect();
        if (box.height > 0 && box.top > 0 && box.top < vh) {
          measured = Math.ceil(vh - box.top) + DOCK_CLEARANCE_GAP;
        }
      }
    }
    return Math.max(
      DOCK_MIN_SAFE_BOTTOM,
      this.dockSafeBottom ?? this.dockHeight ?? DOCK_SAFE_BOTTOM,
      measured,
    );
  }

  /**
   * Compute usable workarea bounds respecting topbar + Spotlight bar clearance & floating-Dock safe-zone.
   * @returns {{ x: number, y: number, w: number, h: number }}
   */
  getWorkarea() {
    const vw = (typeof window !== 'undefined' && Number.isFinite(window.innerWidth) && window.innerWidth > 0)
      ? window.innerWidth
      : 1920;
    const vh = (typeof window !== 'undefined' && Number.isFinite(window.innerHeight) && window.innerHeight > 0)
      ? window.innerHeight
      : 1080;
    let measuredTopbar = 0;
    if (typeof document !== 'undefined') {
      const tb = document.getElementById('kira-topbar') || document.getElementById('topbar');
      if (tb && typeof tb.getBoundingClientRect === 'function') {
        const tbRect = tb.getBoundingClientRect();
        if (tbRect.height >= 28 && tbRect.bottom > 0 && tbRect.bottom < vh / 2) {
          measuredTopbar = Math.ceil(tbRect.bottom);
        }
      }
    }
    const baseTopSafe = Math.max(MENU_BAR_MIN_SAFE_TOP, measuredTopbar, this.topbarHeight ?? TOPBAR_HEIGHT);
    const spotlightSafeTop = this._getSpotlightSafeTop();
    const topSafe = Math.max(baseTopSafe, spotlightSafeTop);
    const bottomSafe = this._getDockSafeBottom(vh);
    const leftSafe = this._stageManagerActive ? STAGE_RAIL_SAFE_LEFT : 0;
    const maxUsableW = Math.max(240, vw - leftSafe);
    const maxUsableH = Math.max(120, vh - topSafe - bottomSafe);
    return {
      x: leftSafe,
      y: topSafe,
      w: maxUsableW,
      h: maxUsableH,
    };
  }

  /**
   * Register an app definition for lazy opening via open(id) / toggleWindow(id) / Alt+1..7.
   * @param {Object} appDef
   */
  registerApp(appDef) {
    if (!appDef || !appDef.id) return;
    this.apps.set(appDef.id, appDef);
    if (!this.order.includes(appDef.id)) {
      this.order.push(appDef.id);
    }
  }

  /**
   * Open a registered app (creating its window on first open) and focus it.
   * @param {string} id
   * @param {Object} [opts]
   * @returns {Promise<HTMLElement|null>|HTMLElement|null}
   */
  open(id, opts = {}) {
    if (this.windows.has(id)) {
      const existing = this.windows.get(id);
      if (existing.maximized) {
        existing.rect = this._clampRect(this.getWorkarea());
        this._applyRect(existing.el, existing.rect);
      } else if (!existing.snapped) {
        existing.rect = this._clampRect(existing.rect);
        this._applyRect(existing.el, existing.rect);
      }
      this.focusWindow(id);
      return existing.el;
    }

    const appDef = this.apps.get(id);
    if (!appDef) return null;

    const bounds = appDef.defaultBounds || {};
    const contentEl = document.createElement('div');
    contentEl.className = 'win-app-mount';
    contentEl.style.height = '100%';

    const defaultW = bounds.w ?? bounds.width ?? appDef.w ?? appDef.width ?? 640;
    const defaultH = bounds.h ?? bounds.height ?? appDef.h ?? appDef.height ?? 440;
    const defaultBounds = {
      x: bounds.x ?? appDef.x,
      y: bounds.y ?? appDef.y,
      w: defaultW,
      h: defaultH,
    };

    const winEl = this.createWindow({
      id: appDef.id,
      title: opts.title ?? appDef.title ?? appDef.id,
      iconSvg: opts.iconSvg ?? appDef.iconSvg ?? '',
      x: opts.x ?? defaultBounds.x,
      y: opts.y ?? defaultBounds.y,
      w: opts.w ?? opts.width ?? defaultW,
      h: opts.h ?? opts.height ?? defaultH,
      defaultBounds,
      contentEl,
      onFocus: opts.onFocus ?? appDef.onFocus ?? null,
      workspace: opts.workspace ?? appDef.workspace,
    });

    const mountFn = typeof appDef.mount === 'function'
      ? appDef.mount
      : (typeof appDef.render === 'function' ? appDef.render : null);

    if (mountFn) {
      const result = mountFn(contentEl, {
        api: this.api,
        wm: this,
        initialData: opts.initialData ?? null,
      });
      if (result && typeof result.then === 'function') {
        return result.then(() => winEl);
      }
    }

    return winEl;
  }

  /**
   * Create and mount a floating glass window on #window-layer.
   * @param {Object} opts
   * @param {string} opts.id
   * @param {string} opts.title
   * @param {string} [opts.iconSvg]
   * @param {number} [opts.x]
   * @param {number} [opts.y]
   * @param {number} [opts.w=640]
   * @param {number} [opts.h=440]
   * @param {HTMLElement|string|null} [opts.contentEl]
   * @param {Function} [opts.onFocus]
   * @param {boolean} [opts.hidden=false]
   * @returns {HTMLElement}
   */
  createWindow(optsOrId, extraOpts = {}) {
    const opts = typeof optsOrId === 'string'
      ? { id: optsOrId, ...extraOpts }
      : (optsOrId || {});

    const {
      id,
      title = 'Window',
      iconSvg = '',
      x,
      y,
      w = opts.width ?? 640,
      h = opts.height ?? 440,
      contentEl = null,
      onFocus = null,
      hidden = false,
      workspace: requestedWorkspace,
    } = opts;

    if (!id) {
      throw new Error('KiraWM.createWindow requires a unique `id`.');
    }

    if (this.windows.has(id)) {
      const existing = this.windows.get(id);
      this.focusWindow(id);
      return existing.el;
    }

    const workspace = (Number(requestedWorkspace) === 1 || Number(requestedWorkspace) === 2)
      ? Number(requestedWorkspace)
      : this.workspace;

    const workarea = this.getWorkarea();
    const width = Math.max(MIN_WIDTH, Math.min(w, workarea.w));
    let height = Math.max(MIN_HEIGHT, Math.min(h, workarea.h));
    const hasExplicitX = typeof x === 'number' && Number.isFinite(x);
    const hasExplicitY = typeof y === 'number' && Number.isFinite(y);

    let initX;
    let initY;
    if (hasExplicitX && hasExplicitY) {
      initX = x;
      if (y < workarea.y) {
        const topShift = workarea.y - y;
        initY = workarea.y;
        height = Math.max(MIN_HEIGHT, Math.min(height - topShift, workarea.h));
      } else {
        initY = y;
      }
    } else {
      const placed = this._computeDefaultPlacement(width, height, workarea, workspace, {
        x: hasExplicitX ? x : null,
        y: hasExplicitY ? y : null,
      });
      initX = placed.x;
      initY = placed.y;
    }

    const rect = this._clampRect({ x: initX, y: initY, w: width, h: height });
    const rawDefaults = opts.defaultBounds || {};
    const defaultRect = this._clampRect({
      x: typeof rawDefaults.x === 'number' ? rawDefaults.x : rect.x,
      y: typeof rawDefaults.y === 'number' ? rawDefaults.y : rect.y,
      w: rawDefaults.w ?? rawDefaults.width ?? rect.w,
      h: rawDefaults.h ?? rawDefaults.height ?? rect.h,
    });

    this._ensureWatchdogAndPolishStyles();

    // Root window element
    const winEl = document.createElement('div');
    winEl.className = 'kira-window is-inactive';
    winEl.id = `win-${id}`;

    winEl.dataset.winId = id;
    winEl.dataset.windowId = id;
    winEl.dataset.workspace = String(workspace);
    winEl.dataset.hangState = KIRA_WATCHDOG_STATES.ALIVE;
    winEl.dataset.focused = 'false';
    winEl.setAttribute('role', 'dialog');
    winEl.setAttribute('aria-label', String(title || id));
    winEl.setAttribute('aria-modal', 'false');
    winEl.setAttribute('tabindex', '-1');
    winEl.style.zIndex = String(BASE_Z_INDEX);
    this._applyRect(winEl, rect);

    // Titlebar
    const titlebar = document.createElement('div');
    titlebar.className = 'win-titlebar';

    // Traffic-light controls
    const controls = document.createElement('div');
    controls.className = 'win-controls traffic-lights';

    const btnClose = document.createElement('button');
    btnClose.type = 'button';
    btnClose.className = 'win-btn win-close tl-btn tl-close';
    btnClose.dataset.action = 'close';
    btnClose.title = 'Close';
    btnClose.setAttribute('aria-label', `Close ${title}`);

    const btnMin = document.createElement('button');
    btnMin.type = 'button';
    btnMin.className = 'win-btn win-min tl-btn tl-min';
    btnMin.dataset.action = 'minimize';
    btnMin.title = 'Minimize';
    btnMin.setAttribute('aria-label', `Minimize ${title}`);

    const btnMax = document.createElement('button');
    btnMax.type = 'button';
    btnMax.className = 'win-btn win-max tl-btn tl-max';
    btnMax.dataset.action = 'maximize';
    btnMax.title = 'Maximize';
    btnMax.setAttribute('aria-label', `Maximize ${title}`);

    controls.append(btnClose, btnMin, btnMax);

    // Title + optional icon
    const titleWrap = document.createElement('div');
    titleWrap.className = 'win-title';
    if (iconSvg) {
      const iconSpan = document.createElement('span');
      iconSpan.className = 'win-icon';
      iconSpan.innerHTML = iconSvg;
      titleWrap.appendChild(iconSpan);
    }
    const titleText = document.createElement('span');
    titleText.className = 'win-title-text';
    titleText.textContent = title;
    titleWrap.appendChild(titleText);

    const spacer = document.createElement('div');
    spacer.className = 'win-titlebar-spacer';

    titlebar.append(controls, titleWrap, spacer);

    // Body container
    const bodyEl = document.createElement('div');
    bodyEl.className = 'win-body';
    if (typeof Node !== 'undefined' && contentEl instanceof Node) {
      bodyEl.appendChild(contentEl);
    } else if (typeof contentEl === 'string' && contentEl.length > 0) {
      bodyEl.innerHTML = contentEl;
    }

    // Bottom-right resize handle
    const resizeHandle = document.createElement('div');
    resizeHandle.className = 'win-resize-handle';
    resizeHandle.setAttribute('aria-hidden', 'true');

    winEl.append(titlebar, bodyEl, resizeHandle);

    const record = {
      id,
      title,
      el: winEl,
      titlebar,
      bodyEl,
      contentEl,
      resizeHandle,
      btnMax,
      onFocus: typeof onFocus === 'function' ? onFocus : null,
      workspace,
      visible: !hidden,
      minimized: false,
      maximized: false,
      snapped: null,
      rect,
      defaultRect,
      prevRect: null,
      watchdog: {
        state: KIRA_WATCHDOG_STATES.ALIVE,
        lastPingAt: Date.now(),
        stalledSince: null,
        unresponsiveSince: null,
        stallMs: 0,
        pid: opts.pid ?? null,
        reason: null,
        lastAction: null,
        lastActionAt: null,
        actionInFlight: false,
        pillEl: null,
        sheetEl: null,
      },
    };

    this.windows.set(id, record);
    if (!this.order.includes(id)) {
      this.order.push(id);
    }

    // Mount into #window-layer
    const layer = this.layer;
    if (layer) {
      layer.appendChild(winEl);
    }

    // Wire interactions
    this._bindWindowEvents(record, { btnClose, btnMin, btnMax });

    if (hidden) {
      winEl.classList.add('hidden');
      winEl.setAttribute('aria-hidden', 'true');
      winEl.style.display = 'none';
      this._emitChange();
    } else if (workspace !== this.workspace) {
      winEl.classList.add('workspace-hidden');
      winEl.setAttribute('aria-hidden', 'true');
      winEl.style.display = 'none';
      this._emitChange();
    } else {
      winEl.setAttribute('aria-hidden', 'false');
      this.focusWindow(id);
      if (this._spatialStripEnabled) {
        this.layoutSpatialStrip();
      }
    }

    return winEl;
  }

  /**
   * Bind focus, traffic-light controls, pointer dragging, and resizing.
   * @private
   */
  _bindWindowEvents(record, { btnClose, btnMin, btnMax }) {
    const { id, el, titlebar, resizeHandle } = record;

    // Focus on pointerdown anywhere inside window
    el.addEventListener('pointerdown', () => {
      if (this._exposeActive) return;
      if (this.activeId !== id) {
        this.focusWindow(id);
      }
    });

    // Aluminium Expose (L7): clicking any window tile exits Expose and focuses that window
    el.addEventListener('click', (e) => {
      if (!this._exposeActive || !el.classList.contains('kira-expose-tile')) return;
      e.preventDefault();
      e.stopPropagation();
      this.toggleExpose(false);
      this.focusWindow(id);
    }, true);

    // Traffic lights
    btnClose.addEventListener('click', (e) => {
      e.stopPropagation();
      this.closeWindow(id);
    });

    btnMin.addEventListener('click', (e) => {
      e.stopPropagation();
      this.minimizeWindow(id);
    });

    btnMax.addEventListener('click', (e) => {
      e.stopPropagation();
      this._clearSnapFlyoutTimers();
      this.closeSnapLayoutFlyout();
      this.toggleMaximize(id);
    });

    btnMax.addEventListener('mouseenter', () => {
      this._clearSnapCloseTimer();
      this._clearSnapHoverTimer();
      this._snapHoverTimer = setTimeout(() => {
        this._snapHoverTimer = null;
        this.openSnapLayoutFlyout(id, btnMax, { openedByHover: true });
      }, SNAP_FLYOUT_HOVER_DELAY_MS);
    });

    btnMax.addEventListener('mouseleave', () => {
      this._clearSnapHoverTimer();
      if (this._snapFlyoutEl && this._snapFlyoutWinId === id && this._snapFlyoutOpenedByHover) {
        this._scheduleSnapFlyoutClose();
      }
    });

    // Double-click titlebar toggles maximize
    titlebar.addEventListener('dblclick', (e) => {
      if (e.target.closest('button')) return;
      e.preventDefault();
      this.toggleMaximize(id);
    });

    // Pointer-event dragging on .win-titlebar
    this._bindDrag(record);

    // Pointer-event resizing on bottom-right handle
    this._bindResize(record, resizeHandle);
  }

  /**
   * Attach real pointer-event dragging to a window's titlebar.
   * @private
   */
  _bindDrag(record) {
    const { el, titlebar } = record;
    let dragging = false;
    let pointerId = null;
    let startX = 0;
    let startY = 0;
    let origX = 0;
    let origY = 0;
    let pendingRestore = false;

    titlebar.addEventListener('pointerdown', (e) => {
      if (this._exposeActive) return;
      if (e.button !== 0) return;
      if (e.target.closest('button')) return;
      if (this._spatialStripEnabled) {
        this.focusWindow(record.id);
        return;
      }

      this.focusWindow(record.id);

      dragging = true;
      pointerId = e.pointerId;
      startX = e.clientX;
      startY = e.clientY;
      origX = record.rect.x;
      origY = record.rect.y;
      pendingRestore = Boolean(record.maximized || record.snapped);

      this._clearSnapAnimation(record.id);
      el.classList.add('dragging');
      try {
        titlebar.setPointerCapture(pointerId);
      } catch {
        // Ignore if pointer capture is unsupported
      }
      e.preventDefault();
    });

    titlebar.addEventListener('pointermove', (e) => {
      if (!dragging || e.pointerId !== pointerId) return;

      let dx = e.clientX - startX;
      let dy = e.clientY - startY;

      // Restore maximized/snapped window only once the user actually drags past a small threshold
      if (pendingRestore) {
        if (Math.abs(dx) < 4 && Math.abs(dy) < 4) return;
        pendingRestore = false;
        const ratioX = el.offsetWidth > 0 ? (startX - record.rect.x) / el.offsetWidth : 0.5;
        const restoredW = record.prevRect ? record.prevRect.w : record.rect.w;
        const restoredH = record.prevRect ? record.prevRect.h : record.rect.h;
        record.maximized = false;
        record.snapped = null;
        el.classList.remove('maximized', 'snapped', 'is-snapped', 'snapped-left', 'snapped-right', 'snapped-grid', 'snapped-layout');
        record.rect = this._clampRect({
          x: Math.round(e.clientX - restoredW * ratioX),
          y: Math.max(this.getWorkarea().y, e.clientY - 18),
          w: restoredW,
          h: restoredH,
        });
        record.prevRect = null;
        this._applyRect(el, record.rect);
        startX = e.clientX;
        startY = e.clientY;
        origX = record.rect.x;
        origY = record.rect.y;
        dx = 0;
        dy = 0;
        this._emitChange();
      }

      const clamped = this._clampRect({
        x: origX + dx,
        y: origY + dy,
        w: record.rect.w,
        h: record.rect.h,
      });

      record.rect = clamped;
      this._applyRect(el, clamped);
    });

    const endDrag = (e) => {
      if (!dragging || (pointerId !== null && e.pointerId !== pointerId)) return;
      dragging = false;
      pendingRestore = false;
      el.classList.remove('dragging');
      if (!record.maximized && !record.snapped) {
        record.rect = this._clampRect(record.rect);
        this._applyRect(el, record.rect);
      }
      try {
        if (titlebar.hasPointerCapture(pointerId)) {
          titlebar.releasePointerCapture(pointerId);
        }
      } catch {
        // Ignore release errors
      }
      pointerId = null;
    };

    titlebar.addEventListener('pointerup', endDrag);
    titlebar.addEventListener('pointercancel', endDrag);
  }

  /**
   * Attach real pointer-event resizing to bottom-right handle.
   * @private
   */
  _bindResize(record, handle) {
    const { el } = record;
    let resizing = false;
    let pointerId = null;
    let startX = 0;
    let startY = 0;
    let startW = 0;
    let startH = 0;

    handle.addEventListener('pointerdown', (e) => {
      if (this._exposeActive) return;
      if (e.button !== 0) return;
      e.stopPropagation();
      e.preventDefault();

      this.focusWindow(record.id);

      if (record.maximized || record.snapped) {
        record.maximized = false;
        record.snapped = null;
        el.classList.remove('maximized', 'snapped', 'is-snapped', 'snapped-left', 'snapped-right', 'snapped-grid', 'snapped-layout');
      }

      resizing = true;
      pointerId = e.pointerId;
      startX = e.clientX;
      startY = e.clientY;
      startW = record.rect.w;
      startH = record.rect.h;

      this._clearSnapAnimation(record.id);
      el.classList.add('resizing');
      try {
        handle.setPointerCapture(pointerId);
      } catch {
        // Ignore if unsupported
      }
    });

    handle.addEventListener('pointermove', (e) => {
      if (!resizing || e.pointerId !== pointerId) return;

      const dx = e.clientX - startX;
      const dy = e.clientY - startY;

      const workarea = this.getWorkarea();
      const maxRight = workarea.x + workarea.w;
      const maxBottom = workarea.y + workarea.h;
      const safeX = Math.max(workarea.x, Math.min(record.rect.x, Math.max(workarea.x, maxRight - MIN_WIDTH)));
      const safeY = Math.max(workarea.y, Math.min(record.rect.y, Math.max(workarea.y, maxBottom - MIN_HEIGHT)));
      const maxW = Math.max(MIN_WIDTH, maxRight - safeX);
      const maxH = Math.max(MIN_HEIGHT, maxBottom - safeY);

      const nextW = Math.round(Math.max(MIN_WIDTH, Math.min(maxW, startW + dx)));
      const nextH = Math.round(Math.max(MIN_HEIGHT, Math.min(maxH, startH + dy)));

      const clamped = this._clampRect({
        x: safeX,
        y: safeY,
        w: nextW,
        h: nextH,
      });
      record.rect = clamped;
      this._applyRect(el, clamped);
    });

    const endResize = (e) => {
      if (!resizing || (pointerId !== null && e.pointerId !== pointerId)) return;
      resizing = false;
      el.classList.remove('resizing');
      try {
        if (handle.hasPointerCapture(pointerId)) {
          handle.releasePointerCapture(pointerId);
        }
      } catch {
        // Ignore release errors
      }
      pointerId = null;
    };

    handle.addEventListener('pointerup', endResize);
    handle.addEventListener('pointercancel', endResize);
  }

  /**
   * Focus a window, restoring it if hidden/minimized (or opening if registered), and raise its z-index.
   * @param {string} id
   * @returns {boolean}
   */
  focusWindow(id) {
    if (!this.windows.has(id) && this.apps.has(id)) {
      this.open(id);
      return this.windows.has(id);
    }

    const record = this.windows.get(id);
    if (!record) return false;

    const prevActiveId = this.activeId;
    const winWs = record.workspace === 2 ? 2 : 1;
    if (winWs !== this.workspace) {
      this.switchWorkspace(winWs);
    }

    const wasStageParked = record.el.classList.contains('kira-stage-parked');
    record.visible = true;
    record.minimized = false;
    record.el.classList.remove('hidden', 'minimized', 'workspace-hidden', 'kira-stage-parked');
    record.el.setAttribute('aria-hidden', 'false');
    record.el.style.display = '';

    if (this._stageManagerActive) {
      if (prevActiveId && prevActiveId !== id) {
        this._recordStageMru(prevActiveId);
      }
      this._recordStageMru(id);
      if (!record.maximized && !record.snapped) {
        record.rect = this._clampRect(record.rect);
        this._applyRect(record.el, record.rect);
      }
      if (wasStageParked) {
        this._animateStageEnter(record);
      }
    } else {
      this._recordStageMru(id);
    }

    if (this.zCounter >= MAX_WINDOW_Z_INDEX) {
      this._normalizeZOrder();
    }
    this.zCounter += 1;
    record.el.style.zIndex = String(this.zCounter);

    for (const [winId, win] of this.windows) {
      const isFocused = winId === id;
      win.el.classList.toggle('focused', isFocused);
      win.el.classList.toggle('active', isFocused);
      win.el.classList.toggle('is-focused', isFocused);
      win.el.classList.toggle('is-inactive', !isFocused);
      win.el.dataset.focused = isFocused ? 'true' : 'false';
    }

    this.activeId = id;
    if (this._stageManagerActive) {
      this._syncStageWindowVisibility();
      this._renderStageRail();
    }
    this._syncKeyboardFocusRing();
    if (this._spatialStripEnabled) {
      this._scrollStripWindowIntoView(record);
    }

    if (record.onFocus) {
      try {
        record.onFocus(record);
      } catch (err) {
        console.error(`[KiraWM] onFocus error for "${id}":`, err);
      }
    }

    if (prevActiveId !== id || this._lastEmittedFocusId !== id || this._lastEmittedFocusTitle !== record.title) {
      this._emitFocusChange(id, record.title);
    }

    this._emitChange();
    return true;
  }

  /**
   * Close (hide) a window.
   * @param {string} id
   * @returns {boolean}
   */
  closeWindow(id) {
    const record = this.windows.get(id);
    if (!record) return false;

    if (this._snapFlyoutWinId === id) {
      this.closeSnapLayoutFlyout();
    }

    record.visible = false;
    record.minimized = false;
    record.el.classList.add('hidden', 'is-inactive');
    record.el.classList.remove('focused', 'active', 'is-focused', 'minimized', 'kb-focus-ring', 'spatial-strip-col', 'kira-stage-parked', 'kira-stage-entering');
    record.el.dataset.focused = 'false';
    record.el.setAttribute('aria-hidden', 'true');
    record.el.style.display = 'none';

    if (this._exposeActive) {
      this._restoreExposeTile(record);
      this._exposeSavedStates.delete(id);
      this._refreshExposeOrExit();
    }

    if (this._spatialStripEnabled) {
      this.layoutSpatialStrip();
    }

    if (this.activeId === id) {
      this._focusTopmostVisible();
    } else {
      if (this._stageManagerActive) {
        this._renderStageRail();
      }
      this._syncKeyboardFocusRing();
      this._emitChange();
    }
    return true;
  }

  /**
   * Minimize a window to the dock.
   * @param {string} id
   * @returns {boolean}
   */
  minimizeWindow(id) {
    const record = this.windows.get(id);
    if (!record) return false;

    if (this._snapFlyoutWinId === id) {
      this.closeSnapLayoutFlyout();
    }

    record.visible = false;
    record.minimized = true;
    record.el.classList.add('minimized', 'hidden', 'is-inactive');
    record.el.classList.remove('focused', 'active', 'is-focused', 'kb-focus-ring', 'spatial-strip-col', 'kira-stage-parked', 'kira-stage-entering');
    record.el.dataset.focused = 'false';
    record.el.setAttribute('aria-hidden', 'true');
    record.el.style.display = 'none';

    if (this._exposeActive) {
      this._restoreExposeTile(record);
      this._exposeSavedStates.delete(id);
      this._refreshExposeOrExit();
    }

    if (this._spatialStripEnabled) {
      this.layoutSpatialStrip();
    }

    if (this.activeId === id) {
      this._focusTopmostVisible();
    } else {
      if (this._stageManagerActive) {
        this._renderStageRail();
      }
      this._syncKeyboardFocusRing();
      this._emitChange();
    }
    return true;
  }

  /**
   * Toggle maximize state respecting 38px topbar and 108px floating-Dock safe-zone.
   * @param {string} id
   * @returns {boolean}
   */
  toggleMaximize(id) {
    const record = this.windows.get(id);
    if (!record) return false;

    if (!record.maximized) {
      if (!record.snapped || !record.prevRect) {
        record.prevRect = { ...record.rect };
      }
      record.snapped = null;
      record.maximized = true;
      record.el.classList.remove('snapped', 'is-snapped', 'snapped-left', 'snapped-right', 'snapped-grid', 'snapped-layout');
      record.el.classList.add('maximized');
      record.rect = this._clampRect(this.getWorkarea());
      if (record.btnMax) {
        record.btnMax.title = 'Restore';
        record.btnMax.setAttribute('aria-label', `Restore ${record.title}`);
      }
      this._animateSnapTransition(record);
      this._applyRect(record.el, record.rect);
    } else {
      record.maximized = false;
      record.el.classList.remove('maximized');
      if (record.prevRect) {
        record.rect = this._clampRect(record.prevRect);
        record.prevRect = null;
      } else {
        record.rect = this._clampRect(record.rect);
      }
      if (record.btnMax) {
        record.btnMax.title = 'Zoom / Maximize';
        record.btnMax.setAttribute('aria-label', `Zoom ${record.title}`);
      }
      this._animateSnapTransition(record);
      this._applyRect(record.el, record.rect);
    }

    this.focusWindow(id);
    return record.maximized;
  }

  /**
   * Compute half-screen snap bounds with crisp 16px outer margin and center gap,
   * strictly respecting the Topbar and DOCK_SAFE_BOTTOM (108px) safe-zone.
   * @param {'left'|'right'} side
   * @param {{ x: number, y: number, w: number, h: number }} [workarea]
   * @returns {{ x: number, y: number, w: number, h: number }}
   * @private
   */
  _computeSnapRect(side, workarea = this.getWorkarea()) {
    const baseTopSafe = Math.max(MENU_BAR_MIN_SAFE_TOP, this.topbarHeight ?? TOPBAR_HEIGHT);
    const hasSpotlightClearance = this._getSpotlightSafeTop() > baseTopSafe;
    const pad = SNAP_GAP;
    const topPad = hasSpotlightClearance ? 0 : pad;
    const gap = SNAP_GAP;
    const innerW = Math.max(MIN_WIDTH, workarea.w - pad * 2);
    const innerH = Math.max(MIN_HEIGHT, workarea.h - topPad - pad);
    const leftWidth = Math.max(MIN_WIDTH, Math.floor((innerW - gap) / 2));
    const rightWidth = Math.max(MIN_WIDTH, innerW - gap - leftWidth);

    if (side === 'left') {
      const w = Math.min(leftWidth, innerW);
      return {
        x: workarea.x + pad,
        y: workarea.y + topPad,
        w,
        h: innerH,
      };
    }

    const w = Math.min(rightWidth, innerW);
    return {
      x: Math.max(workarea.x + pad, workarea.x + workarea.w - pad - w),
      y: workarea.y + topPad,
      w,
      h: innerH,
    };
  }

  /**
   * Snap a window (or the currently active window if id is omitted) to the left or right half
   * of the safe workarea with a crisp 16px margin/gap, respecting the Topbar, Spotlight bar, and Dock safe-zone.
   * @param {string|null|undefined} id
   * @param {'left'|'right'} side
   * @returns {boolean}
   */
  snapWindow(id, side) {
    const rawSide = String(side || '').trim().toLowerCase();
    const targetId = id ?? this.activeId ?? this._findTopmostVisibleId();
    if (!targetId) return false;

    if (rawSide === 'maximize' || rawSide === 'max' || rawSide === 'full') {
      return this.maximizeWindow(targetId);
    }

    const normalizedSide =
      rawSide === 'left' || rawSide === 'left-50'
        ? 'left'
        : rawSide === 'right' || rawSide === 'right-50'
          ? 'right'
          : null;
    if (!normalizedSide) return false;

    const record = this.windows.get(targetId);
    if (!record) return false;

    const workarea = this.getWorkarea();

    if (!record.maximized && !record.snapped) {
      record.prevRect = { ...record.rect };
    }

    record.maximized = false;
    record.snapped = normalizedSide;
    record.el.classList.remove('maximized', 'snapped-left', 'snapped-right', 'snapped-grid', 'snapped-layout');
    record.el.classList.add('snapped', 'is-snapped', `snapped-${normalizedSide}`);
    if (record.btnMax) {
      record.btnMax.title = 'Maximize';
      record.btnMax.setAttribute('aria-label', `Maximize ${record.title}`);
    }

    record.rect = this._clampRect(this._computeSnapRect(normalizedSide, workarea));

    this._animateSnapTransition(record);
    this._applyRect(record.el, record.rect);
    this.focusWindow(targetId);

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:wm-snap', {
          bubbles: true,
          detail: { id: targetId, side: normalizedSide, rect: { ...record.rect } },
        }),
      );
    }

    return true;
  }

  /**
   * Maximize a window within the safe workarea (below Spotlight bar and above Dock).
   * Idempotent if already maximized: refreshes bounds to the current safe workarea.
   * @param {string|null|undefined} [id]
   * @returns {boolean}
   */
  maximizeWindow(id = null) {
    const targetId = id ?? this.activeId ?? this._findTopmostVisibleId();
    if (!targetId) return false;

    const record = this.windows.get(targetId);
    if (!record) return false;

    if (!record.maximized) {
      return this.toggleMaximize(targetId);
    }

    record.rect = this._clampRect(this.getWorkarea());
    this._animateSnapTransition(record);
    this._applyRect(record.el, record.rect);
    this.focusWindow(targetId);
    return true;
  }

  /**
   * Restore a maximized, snapped, minimized, or repositioned window to its previous floating bounds
   * (falling back to default bounds when no prior rect is saved).
   * @param {string|null|undefined} [id]
   * @returns {boolean}
   */
  restoreWindow(id = null) {
    const targetId = id ?? this.activeId ?? this._findTopmostVisibleId();
    if (!targetId) return false;

    const record = this.windows.get(targetId);
    if (!record) return false;

    if (record.minimized) {
      this.focusWindow(targetId);
      return true;
    }

    if ((record.maximized || record.snapped) && record.prevRect) {
      record.maximized = false;
      record.snapped = null;
      const prev = { ...record.prevRect };
      record.prevRect = null;
      record.el.classList.remove(
        'maximized',
        'snapped',
        'is-snapped',
        'snapped-left',
        'snapped-right',
        'snapped-grid',
        'snapped-layout',
      );
      if (record.btnMax) {
        record.btnMax.title = 'Maximize';
        record.btnMax.setAttribute('aria-label', `Maximize ${record.title}`);
      }
      record.rect = this._clampRect(prev);
      this._animateSnapTransition(record);
      this._applyRect(record.el, record.rect);
      this.focusWindow(targetId);

      if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
        document.dispatchEvent(
          new CustomEvent('kira:wm-restore', {
            bubbles: true,
            detail: { id: targetId, rect: { ...record.rect } },
          }),
        );
      }

      return true;
    }

    return this.restoreDefaultBounds(targetId);
  }

  /**
   * Restore a window (or the currently active window if id is omitted) to its default showcase bounds,
   * strictly clamped inside the safe viewport workarea below Spotlight bar and above Dock.
   * @param {string|null|undefined} [id]
   * @returns {boolean}
   */
  restoreDefaultBounds(id = null) {
    const targetId = id ?? this.activeId ?? this._findTopmostVisibleId();
    if (!targetId) return false;

    const record = this.windows.get(targetId);
    if (!record) return false;

    const workarea = this.getWorkarea();
    const appDef = this.apps.get(targetId);
    const appBounds = appDef?.defaultBounds;
    const rawBase = appBounds
      ? {
        x: appBounds.x ?? record.defaultRect?.x ?? record.rect.x,
        y: appBounds.y ?? record.defaultRect?.y ?? record.rect.y,
        w: appBounds.w ?? appBounds.width ?? record.defaultRect?.w ?? record.rect.w,
        h: appBounds.h ?? appBounds.height ?? record.defaultRect?.h ?? record.rect.h,
      }
      : (record.defaultRect || record.prevRect || record.rect);

    const baseRect = { ...rawBase };
    if (typeof baseRect.y === 'number' && baseRect.y < workarea.y) {
      const topShift = workarea.y - baseRect.y;
      baseRect.y = workarea.y;
      baseRect.h = Math.max(MIN_HEIGHT, Math.min((baseRect.h ?? 440) - topShift, workarea.h));
    }

    record.maximized = false;
    record.snapped = null;
    record.prevRect = null;
    record.el.classList.remove(
      'maximized',
      'snapped',
      'is-snapped',
      'snapped-left',
      'snapped-right',
      'snapped-grid',
      'snapped-layout',
    );
    if (record.btnMax) {
      record.btnMax.title = 'Maximize';
      record.btnMax.setAttribute('aria-label', `Maximize ${record.title}`);
    }
    record.rect = this._clampRect(baseRect);
    this._animateSnapTransition(record);
    this._applyRect(record.el, record.rect);
    this.focusWindow(targetId);

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:wm-restore', {
          bubbles: true,
          detail: { id: targetId, rect: { ...record.rect } },
        }),
      );
    }

    return true;
  }

  /**
   * Compute exact desktop rect for a Snap Layout preset zone, clamped to
   * >= KIRA_SNAP_MIN_WIN_WIDTH (330px) width and respecting topbar/dock safe insets.
   * @param {string} presetId
   * @param {number} zoneIndex
   * @param {{ x: number, y: number, w: number, h: number }} [workarea]
   * @returns {{ x: number, y: number, w: number, h: number }|null}
   */
  _computeSnapLayoutRect(presetId, zoneIndex, workarea = this.getWorkarea()) {
    const preset = KIRA_SNAP_LAYOUT_PRESETS.find((p) => p.id === presetId);
    if (!preset) return null;
    const zone = preset.zones[zoneIndex];
    if (!zone) return null;

    const baseTopSafe = Math.max(MENU_BAR_MIN_SAFE_TOP, this.topbarHeight ?? TOPBAR_HEIGHT);
    const hasSpotlightClearance = this._getSpotlightSafeTop() > baseTopSafe;
    const pad = SNAP_GAP;
    const topPad = hasSpotlightClearance ? 0 : pad;
    const gap = SNAP_GAP;
    const innerX = workarea.x + pad;
    const innerY = workarea.y + topPad;
    const innerW = Math.max(KIRA_SNAP_MIN_WIN_WIDTH, workarea.w - pad * 2);
    const innerH = Math.max(MIN_HEIGHT, workarea.h - topPad - pad);

    const nCols = preset.cols.length;
    const totalColWeight = preset.cols.reduce((acc, v) => acc + v, 0);
    const availW = Math.max(KIRA_SNAP_MIN_WIN_WIDTH, innerW - gap * (nCols - 1));
    const colWidths = [];
    let usedW = 0;
    for (let i = 0; i < nCols; i += 1) {
      const w = i === nCols - 1
        ? availW - usedW
        : Math.floor((availW * preset.cols[i]) / totalColWeight);
      colWidths.push(w);
      usedW += w;
    }

    const nRows = preset.rows.length;
    const totalRowWeight = preset.rows.reduce((acc, v) => acc + v, 0);
    const availH = Math.max(MIN_HEIGHT, innerH - gap * (nRows - 1));
    const rowHeights = [];
    let usedH = 0;
    for (let r = 0; r < nRows; r += 1) {
      const h = r === nRows - 1
        ? availH - usedH
        : Math.floor((availH * preset.rows[r]) / totalRowWeight);
      rowHeights.push(h);
      usedH += h;
    }

    let rawX = innerX;
    for (let i = 0; i < zone.col; i += 1) {
      rawX += colWidths[i] + gap;
    }
    let rawY = innerY;
    for (let r = 0; r < zone.row; r += 1) {
      rawY += rowHeights[r] + gap;
    }

    const maxAllowedW = Math.max(KIRA_SNAP_MIN_WIN_WIDTH, innerW);
    const w = Math.max(KIRA_SNAP_MIN_WIN_WIDTH, Math.min(maxAllowedW, colWidths[zone.col]));
    const h = Math.max(MIN_HEIGHT, Math.min(innerH, rowHeights[zone.row]));

    const rightBound = workarea.x + workarea.w - pad;
    const bottomBound = workarea.y + workarea.h - pad;
    const x = Math.max(innerX, Math.min(rawX, Math.max(innerX, rightBound - w)));
    const y = Math.max(innerY, Math.min(rawY, Math.max(innerY, bottomBound - h)));

    return { x, y, w, h };
  }

  /**
   * Snap a window smoothly to a specific Snap Layout preset zone and close the flyout.
   * @param {string|null|undefined} id
   * @param {string} presetId
   * @param {number} zoneIndex
   * @returns {boolean}
   */
  snapWindowToLayout(id, presetId, zoneIndex) {
    const targetId = id ?? this.activeId;
    if (!targetId) return false;

    const record = this.windows.get(targetId);
    if (!record) return false;

    const workarea = this.getWorkarea();
    const rect = this._computeSnapLayoutRect(presetId, Number(zoneIndex), workarea);
    if (!rect) return false;

    if (!record.maximized && !record.snapped) {
      record.prevRect = { ...record.rect };
    }

    record.maximized = false;
    record.snapped = `${presetId}:${Number(zoneIndex)}`;
    record.el.classList.remove(
      'maximized',
      'snapped-left',
      'snapped-right',
      'snapped-grid',
      'snapped-layout',
    );
    record.el.classList.add('snapped', 'is-snapped', 'snapped-layout');
    if (presetId === 'split-50-50') {
      record.el.classList.add(Number(zoneIndex) === 0 ? 'snapped-left' : 'snapped-right');
    } else if (presetId === 'grid-2x2') {
      record.el.classList.add('snapped-grid');
    }

    record.rect = rect;
    this._animateSnapTransition(record);
    this._applyRect(record.el, record.rect);
    this.closeSnapLayoutFlyout();
    this.focusWindow(targetId);

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:wm-snap-layout', {
          bubbles: true,
          detail: { id: targetId, presetId, zoneIndex: Number(zoneIndex), rect },
        }),
      );
    }

    return true;
  }

  /**
   * Toggle the floating .snap-layout-flyout for the given (or active) window.
   * @param {string|null|undefined} [id]
   * @param {HTMLElement|null} [anchorEl]
   * @returns {boolean} True if opened, false if closed
   */
  toggleSnapLayoutFlyout(id = null, anchorEl = null) {
    const targetId = id ?? this.activeId ?? this._findTopmostVisibleId();
    if (!targetId || !this.windows.has(targetId)) {
      this.closeSnapLayoutFlyout();
      return false;
    }

    if (this._snapFlyoutEl && this._snapFlyoutWinId === targetId) {
      this.closeSnapLayoutFlyout();
      return false;
    }

    return this.openSnapLayoutFlyout(targetId, anchorEl, { openedByHover: false });
  }

  /**
   * Open the floating .snap-layout-flyout anchored to the window's .tl-max control.
   * @param {string|null|undefined} id
   * @param {HTMLElement|null} [anchorEl]
   * @param {{ openedByHover?: boolean }} [opts]
   * @returns {boolean}
   */
  openSnapLayoutFlyout(id, anchorEl = null, opts = {}) {
    if (typeof document === 'undefined') return false;

    const targetId = id ?? this.activeId ?? this._findTopmostVisibleId();
    if (!targetId) return false;
    const record = this.windows.get(targetId);
    if (!record || !this.isVisible(targetId)) return false;

    this._clearSnapFlyoutTimers();
    this._ensureSnapFlyoutStyles();

    const anchor = anchorEl || record.btnMax || record.el.querySelector('.tl-max');
    if (this._snapFlyoutEl) {
      this._snapFlyoutEl.remove();
      this._snapFlyoutEl = null;
    }

    const flyout = document.createElement('div');
    flyout.className = 'snap-layout-flyout';
    flyout.setAttribute('role', 'menu');
    flyout.setAttribute('aria-label', 'Snap Layouts');
    flyout.dataset.winId = targetId;

    const grid = document.createElement('div');
    grid.className = 'snap-layout-grid';

    for (const preset of KIRA_SNAP_LAYOUT_PRESETS) {
      const card = document.createElement('div');
      card.className = 'snap-layout-preset';
      card.dataset.preset = preset.id;

      const zonesWrap = document.createElement('div');
      zonesWrap.className = 'snap-layout-zones';
      zonesWrap.style.gridTemplateColumns = preset.cols.map((c) => `${c}fr`).join(' ');
      zonesWrap.style.gridTemplateRows = preset.rows.map((r) => `${r}fr`).join(' ');

      preset.zones.forEach((zone, zoneIdx) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'snap-layout-zone';
        btn.setAttribute('role', 'menuitem');
        btn.dataset.preset = preset.id;
        btn.dataset.zone = String(zoneIdx);
        btn.title = `${preset.label} — ${zone.label}`;
        btn.setAttribute('aria-label', `${preset.label}: ${zone.label}`);
        if (record.snapped === `${preset.id}:${zoneIdx}`) {
          btn.classList.add('is-active-zone');
          btn.setAttribute('aria-current', 'true');
        }
        btn.addEventListener('mouseenter', () => {
          this._showSnapPreview(preset.id, zoneIdx);
        });
        btn.addEventListener('focus', () => {
          this._showSnapPreview(preset.id, zoneIdx);
        });
        btn.addEventListener('mouseleave', () => {
          this._hideSnapPreview();
        });
        btn.addEventListener('blur', () => {
          this._hideSnapPreview();
        });
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          this._hideSnapPreview();
          this.snapWindowToLayout(targetId, preset.id, zoneIdx);
        });
        zonesWrap.appendChild(btn);
      });

      const label = document.createElement('span');
      label.className = 'snap-layout-label';
      label.textContent = preset.label;

      card.append(zonesWrap, label);
      grid.appendChild(card);
    }

    flyout.appendChild(grid);

    flyout.addEventListener('mouseenter', () => {
      this._clearSnapCloseTimer();
    });
    flyout.addEventListener('mouseleave', () => {
      if (this._snapFlyoutOpenedByHover) {
        this._scheduleSnapFlyoutClose();
      }
    });

    const mountRoot = document.body || this.layer;
    if (!mountRoot) return false;
    mountRoot.appendChild(flyout);

    this._snapFlyoutEl = flyout;
    this._snapFlyoutWinId = targetId;
    this._snapFlyoutAnchor = anchor || null;
    this._snapFlyoutOpenedByHover = Boolean(opts.openedByHover);

    this._positionSnapLayoutFlyout(flyout, record, anchor);
    return true;
  }

  /**
   * Close and remove the active .snap-layout-flyout if present.
   * @returns {boolean}
   */
  closeSnapLayoutFlyout() {
    this._clearSnapFlyoutTimers();
    this._hideSnapPreview();
    if (!this._snapFlyoutEl) {
      this._snapFlyoutWinId = null;
      this._snapFlyoutAnchor = null;
      this._snapFlyoutOpenedByHover = false;
      return false;
    }
    this._snapFlyoutEl.remove();
    this._snapFlyoutEl = null;
    this._snapFlyoutWinId = null;
    this._snapFlyoutAnchor = null;
    this._snapFlyoutOpenedByHover = false;
    return true;
  }

  /**
   * Position the floating .snap-layout-flyout below the anchor without overflowing viewport bounds.
   * @private
   */
  _positionSnapLayoutFlyout(flyout, record, anchor) {
    const vw = typeof window !== 'undefined' ? window.innerWidth : 1920;
    const vh = typeof window !== 'undefined' ? window.innerHeight : 1080;
    const flyoutW = flyout.offsetWidth || 244;
    const flyoutH = flyout.offsetHeight || 196;

    let left = (record?.rect?.x ?? 40) + 54;
    let top = (record?.rect?.y ?? this.topbarHeight + 16) + 34;

    if (anchor && typeof anchor.getBoundingClientRect === 'function') {
      const rect = anchor.getBoundingClientRect();
      if (rect && (rect.width > 0 || rect.height > 0)) {
        left = Math.round(rect.left - 14);
        top = Math.round(rect.bottom + 8);
      }
    }

    const minLeft = 12;
    const maxLeft = Math.max(minLeft, vw - flyoutW - 12);
    const minTop = this.topbarHeight + 4;
    const maxTop = Math.max(minTop, vh - flyoutH - 12);

    flyout.style.position = 'fixed';
    flyout.style.left = `${Math.max(minLeft, Math.min(maxLeft, left))}px`;
    flyout.style.top = `${Math.max(minTop, Math.min(maxTop, top))}px`;
    flyout.style.zIndex = String(Math.max(9500, this.zCounter + 50));
  }

  /**
   * Inject low-specificity fallback Acrylic styles for .snap-layout-flyout at the start of <head>
   * so external theme CSS (e.g. desktop.css) can override seamlessly.
   * @private
   */
  _ensureSnapFlyoutStyles() {
    if (typeof document === 'undefined' || !document.head) return;
    if (document.getElementById('kira-snap-layout-flyout-style')) return;

    const style = document.createElement('style');
    style.id = 'kira-snap-layout-flyout-style';
    style.textContent = `
.snap-layout-flyout {
  position: fixed;
  padding: 12px;
  border-radius: 14px;
  background: var(--kira-surf-acrylic, rgba(20, 24, 36, 0.88));
  backdrop-filter: blur(24px) saturate(180%);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  border: 1px solid rgba(255, 255, 255, 0.14);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.16), 0 18px 44px rgba(0, 0, 0, 0.48), 0 4px 14px rgba(0, 0, 0, 0.30);
  color: rgba(248, 250, 252, 0.92);
  user-select: none;
}
.snap-layout-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 10px;
}
.snap-layout-preset {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 5px;
}
.snap-layout-zones {
  display: grid;
  gap: 4px;
  width: 96px;
  height: 54px;
  padding: 4px;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(255, 255, 255, 0.10);
}
.snap-layout-zone {
  margin: 0;
  padding: 0;
  border-radius: 4px;
  border: 1px solid rgba(255, 255, 255, 0.22);
  background: rgba(255, 255, 255, 0.12);
  cursor: pointer;
  transition: background 120ms ease, border-color 120ms ease, transform 120ms ease;
}
.snap-layout-zone:hover,
.snap-layout-zone:focus-visible {
  background: rgba(56, 189, 248, 0.52);
  border-color: rgba(125, 211, 252, 0.94);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.32), 0 0 12px rgba(56, 189, 248, 0.28);
  transform: scale(1.03);
  outline: none;
}
.snap-layout-zone.is-active-zone {
  background: rgba(96, 165, 250, 0.34);
  border-color: rgba(147, 197, 253, 0.78);
}
.snap-layout-label {
  font-size: 11px;
  line-height: 1.2;
  color: rgba(226, 232, 240, 0.80);
  letter-spacing: 0.01em;
}
`;
    document.head.insertBefore(style, document.head.firstChild);
  }

  /**
   * Z3 KiraWatchdogUX: update a window's hang state.
   * Supports:
   * - 'ALIVE': clears stalled/unresponsive classes, titlebar status pill, and modal sheet.
   * - 'STALLED_1500MS': adds subtle dimmed `.kira-win-stalled` class and non-blocking titlebar status pill.
   * - 'UNRESPONSIVE_5000MS': attaches a macOS-grade glass modal sheet inside the window with
   *   'Wait' and 'Force Quit' buttons wired to POST /api/wm/watchdog/action (never silent kill).
   * @param {string} winId
   * @param {'ALIVE'|'STALLED_1500MS'|'UNRESPONSIVE_5000MS'} state
   * @param {Object} [info]
   * @returns {boolean}
   */
  setWindowHangState(winId, state, info = {}) {
    const record = this.windows.get(winId);
    if (!record) return false;

    const normalized = typeof state === 'string' ? state.trim().toUpperCase() : '';
    if (
      normalized !== KIRA_WATCHDOG_STATES.ALIVE &&
      normalized !== KIRA_WATCHDOG_STATES.STALLED_1500MS &&
      normalized !== KIRA_WATCHDOG_STATES.UNRESPONSIVE_5000MS
    ) {
      return false;
    }

    this._ensureWatchdogAndPolishStyles();

    const now = Date.now();
    const meta = info && typeof info === 'object' ? info : {};
    const wd = record.watchdog || (record.watchdog = {
      state: KIRA_WATCHDOG_STATES.ALIVE,
      lastPingAt: now,
      stalledSince: null,
      unresponsiveSince: null,
      stallMs: 0,
      pid: null,
      reason: null,
      lastAction: null,
      lastActionAt: null,
      actionInFlight: false,
      pillEl: null,
      sheetEl: null,
    });

    const prevState = wd.state;
    if (meta.pid !== undefined) {
      wd.pid = meta.pid;
    }
    if (typeof meta.lastPingAt === 'number') {
      wd.lastPingAt = meta.lastPingAt;
    }
    if (typeof meta.reason === 'string') {
      wd.reason = meta.reason;
    }

    wd.state = normalized;
    record.el.dataset.hangState = normalized;

    if (normalized === KIRA_WATCHDOG_STATES.ALIVE) {
      wd.lastPingAt = typeof meta.lastPingAt === 'number' ? meta.lastPingAt : now;
      wd.stalledSince = null;
      wd.unresponsiveSince = null;
      wd.stallMs = 0;
      wd.reason = null;
      wd.actionInFlight = false;
      record.el.classList.remove('kira-win-stalled', 'kira-win-unresponsive');
      this._removeWatchdogPill(record);
      this._removeWatchdogSheet(record);
    } else if (normalized === KIRA_WATCHDOG_STATES.STALLED_1500MS) {
      const elapsed = typeof meta.stallMs === 'number'
        ? Math.max(WATCHDOG_STALLED_THRESHOLD_MS, meta.stallMs)
        : WATCHDOG_STALLED_THRESHOLD_MS;
      if (!wd.stalledSince) {
        wd.stalledSince = typeof meta.stalledSince === 'number' ? meta.stalledSince : now - elapsed;
      }
      wd.unresponsiveSince = null;
      wd.stallMs = typeof meta.stallMs === 'number'
        ? meta.stallMs
        : Math.max(WATCHDOG_STALLED_THRESHOLD_MS, now - wd.stalledSince);
      record.el.classList.add('kira-win-stalled');
      record.el.classList.remove('kira-win-unresponsive');
      this._removeWatchdogSheet(record);
      this._upsertWatchdogPill(record, normalized, meta);
    } else if (normalized === KIRA_WATCHDOG_STATES.UNRESPONSIVE_5000MS) {
      const elapsed = typeof meta.stallMs === 'number'
        ? Math.max(WATCHDOG_UNRESPONSIVE_THRESHOLD_MS, meta.stallMs)
        : WATCHDOG_UNRESPONSIVE_THRESHOLD_MS;
      if (!wd.stalledSince) {
        wd.stalledSince = typeof meta.stalledSince === 'number' ? meta.stalledSince : now - elapsed;
      }
      if (!wd.unresponsiveSince) {
        wd.unresponsiveSince = typeof meta.unresponsiveSince === 'number' ? meta.unresponsiveSince : now;
      }
      wd.stallMs = typeof meta.stallMs === 'number'
        ? meta.stallMs
        : Math.max(WATCHDOG_UNRESPONSIVE_THRESHOLD_MS, now - wd.stalledSince);
      record.el.classList.add('kira-win-stalled', 'kira-win-unresponsive');
      this._upsertWatchdogPill(record, normalized, meta);
      this._upsertWatchdogSheet(record, meta);
    }

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:wm-watchdog-change', {
          bubbles: true,
          detail: {
            winId,
            state: normalized,
            prevState,
            info: meta,
            snapshot: this.getWatchdogSnapshot(),
          },
        }),
      );
    }

    this._emitChange();
    return true;
  }

  /**
   * Return a snapshot of all managed windows' watchdog ping/hang states for System Monitor.
   * @returns {{ timestamp: number, thresholds: { stalledMs: number, unresponsiveMs: number }, counts: { total: number, alive: number, stalled: number, unresponsive: number }, windows: Array<Object> }}
   */
  getWatchdogSnapshot() {
    const now = Date.now();
    const windows = [];
    let alive = 0;
    let stalled = 0;
    let unresponsive = 0;

    for (const [id, record] of this.windows) {
      const wd = record.watchdog || {
        state: KIRA_WATCHDOG_STATES.ALIVE,
        lastPingAt: now,
        stalledSince: null,
        unresponsiveSince: null,
        stallMs: 0,
        pid: null,
        reason: null,
        lastAction: null,
        lastActionAt: null,
        sheetEl: null,
      };
      const winWs = record.workspace === 2 ? 2 : 1;
      const state = wd.state || KIRA_WATCHDOG_STATES.ALIVE;

      if (state === KIRA_WATCHDOG_STATES.STALLED_1500MS) {
        stalled += 1;
      } else if (state === KIRA_WATCHDOG_STATES.UNRESPONSIVE_5000MS) {
        unresponsive += 1;
      } else {
        alive += 1;
      }

      const computedStallMs = state === KIRA_WATCHDOG_STATES.ALIVE
        ? 0
        : Math.max(
          wd.stallMs || 0,
          wd.stalledSince ? Math.max(0, now - wd.stalledSince) : 0,
        );

      windows.push({
        winId: id,
        id,
        title: record.title,
        workspace: winWs,
        visible: Boolean(record.visible && !record.minimized && winWs === this.workspace),
        focused: this.activeId === id,
        state,
        alive: state === KIRA_WATCHDOG_STATES.ALIVE,
        stalled: state === KIRA_WATCHDOG_STATES.STALLED_1500MS,
        unresponsive: state === KIRA_WATCHDOG_STATES.UNRESPONSIVE_5000MS,
        lastPingAt: wd.lastPingAt ?? now,
        stalledSince: wd.stalledSince ?? null,
        unresponsiveSince: wd.unresponsiveSince ?? null,
        stallMs: computedStallMs,
        pid: wd.pid ?? null,
        reason: wd.reason ?? null,
        lastAction: wd.lastAction ?? null,
        lastActionAt: wd.lastActionAt ?? null,
        sheetOpen: Boolean(wd.sheetEl && wd.sheetEl.isConnected),
      });
    }

    return {
      timestamp: now,
      thresholds: {
        stalledMs: WATCHDOG_STALLED_THRESHOLD_MS,
        unresponsiveMs: WATCHDOG_UNRESPONSIVE_THRESHOLD_MS,
      },
      counts: {
        total: windows.length,
        alive,
        stalled,
        unresponsive,
      },
      windows,
    };
  }

  /**
   * Insert or update the non-blocking watchdog status pill inside a window's titlebar.
   * @private
   */
  _upsertWatchdogPill(record, state, meta = {}) {
    if (typeof document === 'undefined' || !record.titlebar) return;

    let pill = record.watchdog.pillEl;
    if (!pill || !pill.isConnected) {
      pill = document.createElement('span');
      pill.setAttribute('role', 'status');
      pill.setAttribute('aria-live', 'polite');

      const dot = document.createElement('span');
      dot.className = 'kira-watchdog-pill-dot';
      dot.setAttribute('aria-hidden', 'true');

      const text = document.createElement('span');
      text.className = 'kira-watchdog-pill-label';

      pill.append(dot, text);

      const spacer = record.titlebar.querySelector('.win-titlebar-spacer');
      if (spacer && spacer.parentNode === record.titlebar) {
        record.titlebar.insertBefore(pill, spacer);
      } else {
        record.titlebar.appendChild(pill);
      }
      record.watchdog.pillEl = pill;
    }

    const isUnresponsive = state === KIRA_WATCHDOG_STATES.UNRESPONSIVE_5000MS;
    pill.className = `kira-watchdog-pill ${isUnresponsive ? 'kira-watchdog-pill-unresponsive' : 'kira-watchdog-pill-stalled'}`;
    pill.dataset.watchdogState = state;

    const labelEl = pill.querySelector('.kira-watchdog-pill-label');
    if (labelEl) {
      labelEl.textContent = meta.label
        || (isUnresponsive ? 'Not responding' : 'Slow to respond');
    }
  }

  /**
   * Remove the watchdog status pill from a window's titlebar.
   * @private
   */
  _removeWatchdogPill(record) {
    if (!record || !record.watchdog) return;
    if (record.watchdog.pillEl) {
      record.watchdog.pillEl.remove();
      record.watchdog.pillEl = null;
    }
  }

  /**
   * Attach or refresh the macOS-grade glass modal sheet inside an unresponsive window.
   * Never silently kills the window; requires explicit 'Wait' or 'Force Quit' user action.
   * @private
   */
  _upsertWatchdogSheet(record, meta = {}) {
    if (typeof document === 'undefined' || !record.el) return;

    const existing = record.watchdog.sheetEl;
    if (existing && existing.isConnected) {
      const msgEl = existing.querySelector('.kira-watchdog-sheet-message');
      if (msgEl && meta.message) {
        msgEl.textContent = meta.message;
      }
      const metaEl = existing.querySelector('.kira-watchdog-sheet-meta');
      if (metaEl) {
        metaEl.textContent = this._formatWatchdogMetaLine(record, meta);
      }
      return;
    }

    const backdrop = document.createElement('div');
    backdrop.className = 'kira-watchdog-sheet-backdrop';
    backdrop.dataset.winId = record.id;

    const sheet = document.createElement('div');
    sheet.className = 'kira-watchdog-sheet';
    sheet.setAttribute('role', 'alertdialog');
    sheet.setAttribute('aria-modal', 'true');
    sheet.setAttribute('aria-label', `${record.title} is not responding`);

    const header = document.createElement('div');
    header.className = 'kira-watchdog-sheet-header';

    const icon = document.createElement('span');
    icon.className = 'kira-watchdog-sheet-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = '!';

    const titleWrap = document.createElement('div');
    titleWrap.className = 'kira-watchdog-sheet-titles';

    const heading = document.createElement('div');
    heading.className = 'kira-watchdog-sheet-title';
    heading.textContent = `"${record.title}" is not responding`;

    const metaLine = document.createElement('div');
    metaLine.className = 'kira-watchdog-sheet-meta';
    metaLine.textContent = this._formatWatchdogMetaLine(record, meta);

    titleWrap.append(heading, metaLine);
    header.append(icon, titleWrap);

    const message = document.createElement('p');
    message.className = 'kira-watchdog-sheet-message';
    message.textContent = meta.message
      || 'This window has stopped responding to KiraWatchdog pings. You can continue waiting for it to recover or force quit it.';

    const statusLine = document.createElement('div');
    statusLine.className = 'kira-watchdog-sheet-status';
    statusLine.setAttribute('aria-live', 'polite');

    const actions = document.createElement('div');
    actions.className = 'kira-watchdog-sheet-actions';

    const btnWait = document.createElement('button');
    btnWait.type = 'button';
    btnWait.className = 'kira-watchdog-btn kira-watchdog-btn-wait';
    btnWait.dataset.watchdogAction = 'wait';
    btnWait.textContent = 'Wait';

    const btnForceQuit = document.createElement('button');
    btnForceQuit.type = 'button';
    btnForceQuit.className = 'kira-watchdog-btn kira-watchdog-btn-force-quit';
    btnForceQuit.dataset.watchdogAction = 'force_quit';
    btnForceQuit.textContent = 'Force Quit';

    btnWait.addEventListener('click', (e) => {
      e.stopPropagation();
      this._dispatchWatchdogAction(record, 'wait', backdrop);
    });

    btnForceQuit.addEventListener('click', (e) => {
      e.stopPropagation();
      this._dispatchWatchdogAction(record, 'force_quit', backdrop);
    });

    actions.append(btnWait, btnForceQuit);
    sheet.append(header, message, statusLine, actions);
    backdrop.appendChild(sheet);

    // Prevent clicks on the scrim from reaching frozen app content underneath
    backdrop.addEventListener('pointerdown', (e) => {
      if (this.activeId !== record.id) {
        this.focusWindow(record.id);
      }
      e.stopPropagation();
    });

    record.el.appendChild(backdrop);
    record.watchdog.sheetEl = backdrop;
  }

  /**
   * Format concise telemetry line shown in the watchdog glass sheet.
   * @private
   */
  _formatWatchdogMetaLine(record, meta = {}) {
    const parts = [];
    const stallMs = typeof meta.stallMs === 'number'
      ? meta.stallMs
      : (record.watchdog?.stallMs || WATCHDOG_UNRESPONSIVE_THRESHOLD_MS);
    parts.push(`Unresponsive ${(Math.max(1, stallMs) / 1000).toFixed(1)}s`);
    const pid = meta.pid ?? record.watchdog?.pid;
    if (pid !== null && pid !== undefined && pid !== '') {
      parts.push(`PID ${pid}`);
    }
    if (meta.reason || record.watchdog?.reason) {
      parts.push(String(meta.reason || record.watchdog.reason));
    }
    return parts.join(' • ');
  }

  /**
   * Remove the watchdog glass modal sheet from a window.
   * @private
   */
  _removeWatchdogSheet(record) {
    if (!record || !record.watchdog) return;
    if (record.watchdog.sheetEl) {
      record.watchdog.sheetEl.remove();
      record.watchdog.sheetEl = null;
    }
  }

  /**
   * Wire 'Wait' / 'Force Quit' sheet actions to POST /api/wm/watchdog/action.
   * @private
   */
  async _dispatchWatchdogAction(record, action, backdropEl) {
    if (!record || !record.watchdog || record.watchdog.actionInFlight) return;

    const normalizedAction = action === 'force_quit' ? 'force_quit' : 'wait';
    const wd = record.watchdog;
    wd.actionInFlight = true;

    const buttons = backdropEl ? Array.from(backdropEl.querySelectorAll('button.kira-watchdog-btn')) : [];
    const statusEl = backdropEl ? backdropEl.querySelector('.kira-watchdog-sheet-status') : null;
    buttons.forEach((btn) => {
      btn.disabled = true;
    });
    if (statusEl) {
      statusEl.textContent = normalizedAction === 'force_quit'
        ? 'Sending Force Quit to KiraWatchdog…'
        : 'Extending wait window…';
    }

    const payload = {
      winId: record.id,
      action: normalizedAction,
      state: wd.state,
      pid: wd.pid ?? null,
      timestamp: Date.now(),
    };

    let responseData = null;
    let ok = true;

    try {
      if (typeof fetch === 'function') {
        const res = await fetch(WATCHDOG_ACTION_ENDPOINT, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify(payload),
        });
        ok = res.ok;
        try {
          responseData = await res.json();
        } catch {
          responseData = null;
        }
      }
    } catch {
      // Gracefully continue local UX transition if shell backend endpoint is unavailable
      ok = false;
    } finally {
      wd.actionInFlight = false;
      wd.lastAction = normalizedAction;
      wd.lastActionAt = Date.now();
    }

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:wm-watchdog-action', {
          bubbles: true,
          detail: {
            winId: record.id,
            action: normalizedAction,
            ok,
            response: responseData,
            payload,
          },
        }),
      );
    }

    if (normalizedAction === 'force_quit') {
      this._removeWatchdogSheet(record);
      this._removeWatchdogPill(record);
      record.el.classList.remove('kira-win-stalled', 'kira-win-unresponsive');
      wd.state = KIRA_WATCHDOG_STATES.ALIVE;
      wd.stalledSince = null;
      wd.unresponsiveSince = null;
      wd.stallMs = 0;
      record.el.dataset.hangState = KIRA_WATCHDOG_STATES.ALIVE;
      this.closeWindow(record.id);
    } else {
      const nextState = responseData && typeof responseData.nextState === 'string'
        ? responseData.nextState
        : KIRA_WATCHDOG_STATES.ALIVE;
      this.setWindowHangState(record.id, nextState, {
        lastPingAt: Date.now(),
      });
    }
  }

  /**
   * Apply a brief spring-eased geometry transition class for snap/maximize/tile operations.
   * Cancelled immediately if the user starts dragging or resizing.
   * @private
   */
  _animateSnapTransition(record) {
    if (!record || !record.el) return;
    this._clearSnapAnimation(record.id);
    record.el.classList.add('kira-snap-animating');
    const timer = setTimeout(() => {
      this._snapAnimTimers.delete(record.id);
      if (record.el) {
        record.el.classList.remove('kira-snap-animating');
      }
    }, SNAP_ANIMATION_MS);
    this._snapAnimTimers.set(record.id, timer);
  }

  /**
   * Cancel any active snap transition animation on a window.
   * @private
   */
  _clearSnapAnimation(winId) {
    const existing = this._snapAnimTimers.get(winId);
    if (existing !== undefined) {
      clearTimeout(existing);
      this._snapAnimTimers.delete(winId);
    }
    const record = this.windows.get(winId);
    if (record && record.el) {
      record.el.classList.remove('kira-snap-animating');
    }
  }

  /**
   * Show a frosted glass snap-zone target preview overlay when hovering a Snap Layout zone.
   * @private
   */
  _showSnapPreview(presetId, zoneIndex) {
    if (typeof document === 'undefined') return;
    const rect = this._computeSnapLayoutRect(presetId, Number(zoneIndex));
    if (!rect) return;

    this._ensureWatchdogAndPolishStyles();

    let preview = this._snapPreviewEl;
    if (!preview || !preview.isConnected) {
      preview = document.createElement('div');
      preview.className = 'kira-snap-preview-overlay';
      preview.setAttribute('aria-hidden', 'true');
      const mountRoot = this.layer || document.body;
      if (!mountRoot) return;
      mountRoot.appendChild(preview);
      this._snapPreviewEl = preview;
    }

    preview.style.left = `${rect.x}px`;
    preview.style.top = `${rect.y}px`;
    preview.style.width = `${rect.w}px`;
    preview.style.height = `${rect.h}px`;
    preview.style.zIndex = String(Math.max(BASE_Z_INDEX + 1, this.zCounter + 2));
    preview.classList.add('is-visible');
  }

  /**
   * Hide and remove the snap-zone target preview overlay.
   * @private
   */
  _hideSnapPreview() {
    if (!this._snapPreviewEl) return;
    this._snapPreviewEl.classList.remove('is-visible');
    this._snapPreviewEl.remove();
    this._snapPreviewEl = null;
  }

  /**
   * Inject low-specificity styles for Z3 KiraWatchdogUX (stalled dimming, titlebar status pill,
   * macOS-grade glass modal sheet), subtle active-window specular focus ring, and smooth
   * snap-zone transition + preview polish.
   * @private
   */
  _ensureWatchdogAndPolishStyles() {
    if (typeof document === 'undefined' || !document.head) return;
    if (document.getElementById('kira-wm-z3-polish-style')) return;

    const style = document.createElement('style');
    style.id = 'kira-wm-z3-polish-style';
    style.textContent = `
/* Z3 Specular Focus Ring, macOS Traffic Lights & Aluminium-OS Elevation */
.kira-window:not(.dragging):not(.resizing) {
  transition:
    box-shadow 180ms cubic-bezier(0.22, 1, 0.36, 1),
    border-color 180ms ease,
    opacity 180ms ease;
}
.kira-window.is-inactive:not(.is-focused):not(.focused) {
  opacity: 0.93;
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.12),
    0 0 0 1px rgba(255, 255, 255, 0.09),
    0 14px 34px rgba(0, 0, 0, 0.36);
}
.kira-window.is-focused,
.kira-window.focused,
.kira-window.active {
  opacity: 1;
  border-color: rgba(186, 224, 255, 0.36);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.34),
    0 0 0 1px rgba(147, 197, 253, 0.46),
    0 28px 68px rgba(0, 0, 0, 0.62),
    0 10px 26px rgba(15, 23, 42, 0.44);
}
.kira-window.dragging {
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.38),
    0 0 0 1.5px rgba(147, 197, 253, 0.54),
    0 34px 78px rgba(0, 0, 0, 0.68);
}
.kira-window.is-focused::before,
.kira-window.focused::before,
.kira-window.active::before {
  content: '';
  position: absolute;
  inset: 0;
  border-radius: inherit;
  padding: 1px;
  background: linear-gradient(
    180deg,
    rgba(255, 255, 255, 0.38) 0%,
    rgba(147, 197, 253, 0.22) 26%,
    rgba(255, 255, 255, 0.06) 100%
  );
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  -webkit-mask-composite: xor;
  mask-composite: exclude;
  pointer-events: none;
  z-index: 4;
}

/* Polished macOS Traffic-Light Controls with Hover Glyphs & Inactive Desaturation */
.kira-window .win-controls.traffic-lights {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 2px 3px;
  border-radius: 999px;
}
.kira-window .win-controls .tl-btn {
  width: 12px;
  height: 12px;
  padding: 0;
  border-radius: 50%;
  border: 0.5px solid rgba(0, 0, 0, 0.34);
  box-shadow:
    inset 0 0.5px 0 rgba(255, 255, 255, 0.42),
    0 1px 2px rgba(0, 0, 0, 0.22);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  position: relative;
  cursor: pointer;
  transition: background-color 140ms ease, transform 110ms ease, filter 120ms ease;
}
.kira-window .win-controls .tl-close { background-color: #ff5f57; }
.kira-window .win-controls .tl-min   { background-color: #febc2e; }
.kira-window .win-controls .tl-max   { background-color: #28c840; }
.kira-window.is-inactive:not(.is-focused):not(.focused) .win-controls:not(:hover) .tl-btn {
  background-color: rgba(148, 163, 184, 0.32);
  border-color: rgba(255, 255, 255, 0.14);
  box-shadow: inset 0 0.5px 0 rgba(255, 255, 255, 0.16);
}
.kira-window .win-controls .tl-btn:active {
  transform: scale(0.92);
  filter: brightness(0.92);
}
.kira-window .win-controls .tl-btn::after {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
  font-size: 9.5px;
  font-weight: 800;
  line-height: 1;
  opacity: 0;
  transition: opacity 110ms ease;
  pointer-events: none;
}
.kira-window .win-controls .tl-close::after { content: "×"; color: rgba(77, 10, 8, 0.86); }
.kira-window .win-controls .tl-min::after   { content: "−"; color: rgba(92, 54, 4, 0.86); }
.kira-window .win-controls .tl-max::after   { content: "+"; color: rgba(8, 66, 20, 0.86); }
.kira-window.maximized .win-controls .tl-max::after { content: "⤡"; font-size: 8px; }
.kira-window .win-controls:hover .tl-btn::after,
.kira-window .win-controls:focus-within .tl-btn::after {
  opacity: 1;
}

/* Smooth Snap-Zone Transitions & Preview Overlay */
.kira-window.kira-snap-animating:not(.dragging):not(.resizing) {
  transition:
    left 220ms cubic-bezier(0.22, 1, 0.36, 1),
    top 220ms cubic-bezier(0.22, 1, 0.36, 1),
    width 220ms cubic-bezier(0.22, 1, 0.36, 1),
    height 220ms cubic-bezier(0.22, 1, 0.36, 1),
    box-shadow 180ms ease;
}
.kira-snap-preview-overlay {
  position: fixed;
  border-radius: 16px;
  background: rgba(96, 165, 250, 0.14);
  border: 1.5px solid rgba(147, 197, 253, 0.62);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.28),
    0 12px 36px rgba(15, 23, 42, 0.34);
  backdrop-filter: blur(12px) saturate(160%);
  -webkit-backdrop-filter: blur(12px) saturate(160%);
  pointer-events: none;
  opacity: 0;
  transform: scale(0.985);
  transition:
    left 140ms cubic-bezier(0.22, 1, 0.36, 1),
    top 140ms cubic-bezier(0.22, 1, 0.36, 1),
    width 140ms cubic-bezier(0.22, 1, 0.36, 1),
    height 140ms cubic-bezier(0.22, 1, 0.36, 1),
    opacity 120ms ease,
    transform 140ms cubic-bezier(0.22, 1, 0.36, 1);
}
.kira-snap-preview-overlay.is-visible {
  opacity: 1;
  transform: scale(1);
}

/* Z3 KiraWatchdogUX — Stalled (1500ms) subtle dimming + non-blocking titlebar pill */
.kira-window.kira-win-stalled .win-body {
  filter: saturate(0.72) brightness(0.84);
  transition: filter 220ms ease;
}
.kira-window.kira-win-unresponsive .win-body {
  filter: saturate(0.55) brightness(0.72) blur(1.5px);
}
.kira-watchdog-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-left: 8px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 500;
  line-height: 1.3;
  letter-spacing: 0.01em;
  white-space: nowrap;
  pointer-events: none;
  user-select: none;
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
}
.kira-watchdog-pill-stalled {
  background: rgba(245, 158, 11, 0.16);
  border: 1px solid rgba(251, 191, 36, 0.40);
  color: rgba(254, 243, 199, 0.94);
}
.kira-watchdog-pill-unresponsive {
  background: rgba(239, 68, 68, 0.18);
  border: 1px solid rgba(248, 113, 113, 0.46);
  color: rgba(254, 226, 226, 0.96);
}
.kira-watchdog-pill-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  animation: kira-watchdog-pulse 1.4s ease-in-out infinite;
}
@keyframes kira-watchdog-pulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.42; transform: scale(0.82); }
}

/* Z3 KiraWatchdogUX — Unresponsive (5000ms) macOS-grade glass modal sheet */
.kira-watchdog-sheet-backdrop {
  position: absolute;
  top: 38px;
  left: 0;
  right: 0;
  bottom: 0;
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: 18px 20px;
  background: rgba(9, 11, 18, 0.42);
  backdrop-filter: blur(8px) saturate(140%);
  -webkit-backdrop-filter: blur(8px) saturate(140%);
  border-bottom-left-radius: inherit;
  border-bottom-right-radius: inherit;
  z-index: 25;
}
.kira-watchdog-sheet {
  width: min(390px, 100%);
  padding: 18px 20px 16px;
  border-radius: 16px;
  background: var(--kira-surf-acrylic, rgba(22, 26, 39, 0.88));
  backdrop-filter: blur(28px) saturate(190%);
  -webkit-backdrop-filter: blur(28px) saturate(190%);
  border: 1px solid rgba(255, 255, 255, 0.16);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.22),
    0 24px 56px rgba(0, 0, 0, 0.56),
    0 6px 18px rgba(0, 0, 0, 0.34);
  color: rgba(248, 250, 252, 0.95);
  animation: kira-watchdog-sheet-in 180ms cubic-bezier(0.22, 1, 0.36, 1);
}
@keyframes kira-watchdog-sheet-in {
  from { opacity: 0; transform: translateY(-10px) scale(0.98); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}
.kira-watchdog-sheet-header {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 10px;
}
.kira-watchdog-sheet-icon {
  flex: 0 0 32px;
  width: 32px;
  height: 32px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-weight: 700;
  font-size: 16px;
  background: rgba(239, 68, 68, 0.18);
  border: 1px solid rgba(248, 113, 113, 0.42);
  color: #fca5a5;
}
.kira-watchdog-sheet-titles {
  min-width: 0;
}
.kira-watchdog-sheet-title {
  font-size: 14px;
  font-weight: 600;
  line-height: 1.3;
  color: rgba(248, 250, 252, 0.98);
}
.kira-watchdog-sheet-meta {
  margin-top: 2px;
  font-size: 11px;
  color: rgba(203, 213, 225, 0.72);
}
.kira-watchdog-sheet-message {
  margin: 0 0 12px;
  font-size: 12.5px;
  line-height: 1.5;
  color: rgba(226, 232, 240, 0.84);
}
.kira-watchdog-sheet-status {
  min-height: 16px;
  margin-bottom: 10px;
  font-size: 11.5px;
  color: rgba(147, 197, 253, 0.92);
}
.kira-watchdog-sheet-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
.kira-watchdog-btn {
  appearance: none;
  border-radius: 9px;
  padding: 7px 14px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background 120ms ease, border-color 120ms ease, transform 100ms ease, opacity 120ms ease;
}
.kira-watchdog-btn:disabled {
  opacity: 0.55;
  cursor: wait;
}
.kira-watchdog-btn-wait {
  background: rgba(255, 255, 255, 0.10);
  border: 1px solid rgba(255, 255, 255, 0.18);
  color: rgba(248, 250, 252, 0.94);
}
.kira-watchdog-btn-wait:hover:not(:disabled) {
  background: rgba(255, 255, 255, 0.16);
  border-color: rgba(255, 255, 255, 0.28);
}
.kira-watchdog-btn-force-quit {
  background: rgba(239, 68, 68, 0.86);
  border: 1px solid rgba(252, 165, 165, 0.42);
  color: #ffffff;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.22);
}
.kira-watchdog-btn-force-quit:hover:not(:disabled) {
  background: rgba(220, 38, 38, 0.94);
}
/* Aluminium Expose Spatial Overview (L7) */
body.kira-expose-active {
  overflow: hidden;
}
.kira-window.kira-expose-tile {
  cursor: pointer;
  outline: 2px solid transparent;
  outline-offset: 2px;
  transition:
    transform 280ms cubic-bezier(0.22, 1, 0.36, 1),
    box-shadow 180ms ease,
    outline-color 180ms ease;
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.22),
    0 24px 60px rgba(0, 0, 0, 0.56),
    0 0 0 1px rgba(255, 255, 255, 0.16);
}
.kira-window.kira-expose-tile:hover {
  outline-color: rgba(125, 211, 252, 0.90);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.28),
    0 28px 68px rgba(0, 0, 0, 0.62),
    0 0 0 3px rgba(56, 189, 248, 0.42);
}
.kira-window.kira-expose-tile * {
  pointer-events: none;
  user-select: none;
}
.kira-window.kira-expose-exiting {
  transition:
    transform 260ms cubic-bezier(0.22, 1, 0.36, 1),
    box-shadow 180ms ease;
}
/* WCAG 2.2 SC 2.4.13 Dual-Ring Keyboard Focus Indicator (18.4:1 mutual contrast) */
.kira-window.kb-focus-ring {
  outline: 2px solid #f8fafc !important;
  outline-offset: 2px;
  box-shadow:
    0 0 0 2px #0a0d14,
    0 0 0 4px #f8fafc,
    0 0 0 6px #0a0d14,
    0 22px 54px rgba(0, 0, 0, 0.52) !important;
}
/* Opt-In Scrollable Spatial Strip Mode */
.spatial-strip-mode #window-layer,
#window-layer.spatial-strip-mode {
  overflow-x: auto;
  overflow-y: hidden;
  scroll-behavior: smooth;
}
.kira-window.spatial-strip-col:not(.dragging):not(.resizing) {
  transition:
    left 220ms cubic-bezier(0.22, 1, 0.36, 1),
    top 220ms cubic-bezier(0.22, 1, 0.36, 1),
    width 220ms cubic-bezier(0.22, 1, 0.36, 1),
    height 220ms cubic-bezier(0.22, 1, 0.36, 1);
}
@media (prefers-reduced-motion: reduce) {
  .kira-window.kira-snap-animating:not(.dragging):not(.resizing),
  .kira-window.spatial-strip-col:not(.dragging):not(.resizing),
  .kira-window.kira-expose-tile,
  .kira-window.kira-expose-exiting,
  .kira-snap-preview-overlay,
  .kira-watchdog-sheet,
  .kira-watchdog-pill-dot {
    transition: none !important;
    animation: none !important;
  }
}
`;
    document.head.insertBefore(style, document.head.firstChild);
  }

  /**
   * Find the topmost visible window ID in the active workspace.
   * @returns {string|null}
   * @private
   */
  _findTopmostVisibleId() {
    let topId = null;
    let topZ = -1;
    for (const record of this.windows.values()) {
      const winWs = record.workspace === 2 ? 2 : 1;
      if (!record.visible || record.minimized || winWs !== this.workspace) continue;
      const z = Number.parseInt(record.el.style.zIndex || '0', 10);
      if (z > topZ) {
        topZ = z;
        topId = record.id;
      }
    }
    return topId;
  }

  /** @private */
  _clearSnapHoverTimer() {
    if (this._snapHoverTimer !== null) {
      clearTimeout(this._snapHoverTimer);
      this._snapHoverTimer = null;
    }
  }

  /** @private */
  _clearSnapCloseTimer() {
    if (this._snapCloseTimer !== null) {
      clearTimeout(this._snapCloseTimer);
      this._snapCloseTimer = null;
    }
  }

  /** @private */
  _clearSnapFlyoutTimers() {
    this._clearSnapHoverTimer();
    this._clearSnapCloseTimer();
  }

  /** @private */
  _scheduleSnapFlyoutClose() {
    this._clearSnapCloseTimer();
    this._snapCloseTimer = setTimeout(() => {
      this._snapCloseTimer = null;
      this.closeSnapLayoutFlyout();
    }, SNAP_FLYOUT_CLOSE_DELAY_MS);
  }

  /**
   * Close the Snap Layouts flyout when clicking outside it.
   * @private
   */
  _handleDocumentPointerDown(e) {
    if (this._kbNavActive) {
      this._kbNavActive = false;
      this._syncKeyboardFocusRing();
    }
    if (this._exposeActive) {
      const target = e.target;
      const layer = this.layer;
      if (
        target === layer
        || target === document.body
        || target === document.documentElement
      ) {
        this.toggleExpose(false);
        return;
      }
    }
    if (!this._snapFlyoutEl) return;
    const target = e.target;
    if (target && typeof target.closest === 'function') {
      if (target.closest('.snap-layout-flyout')) return;
      if (this._snapFlyoutAnchor && (target === this._snapFlyoutAnchor || this._snapFlyoutAnchor.contains(target))) {
        return;
      }
    }
    this.closeSnapLayoutFlyout();
  }

  /**
   * Arrange up to 4 visible windows in the active workspace into a clean 2x2 grid
   * respecting the topbar and 108px floating-Dock safe-zone.
   * @returns {string[]} IDs of tiled windows
   */
  tileWorkspaceGrid() {
    const visibleIds = [];
    for (const id of this.order) {
      if (this.isVisible(id)) {
        visibleIds.push(id);
      }
    }
    for (const id of this.windows.keys()) {
      if (this.isVisible(id) && !visibleIds.includes(id)) {
        visibleIds.push(id);
      }
    }

    const targets = visibleIds.slice(0, 4);
    if (targets.length === 0) return [];

    const workarea = this.getWorkarea();
    const baseTopSafe = Math.max(MENU_BAR_MIN_SAFE_TOP, this.topbarHeight ?? TOPBAR_HEIGHT);
    const hasSpotlightClearance = this._getSpotlightSafeTop() > baseTopSafe;
    const pad = GRID_GAP;
    const topPad = hasSpotlightClearance ? 0 : pad;
    const gap = GRID_GAP;
    const innerW = Math.max(MIN_WIDTH, workarea.w - pad * 2);
    const innerH = Math.max(MIN_HEIGHT, workarea.h - topPad - pad);

    const cols = targets.length === 1 ? 1 : 2;
    const rows = targets.length <= 2 ? 1 : 2;
    const cellW = cols === 1
      ? innerW
      : Math.max(MIN_WIDTH, Math.floor((innerW - gap) / 2));
    const cellH = rows === 1
      ? innerH
      : Math.max(MIN_HEIGHT, Math.floor((innerH - gap) / 2));

    targets.forEach((id, idx) => {
      const record = this.windows.get(id);
      if (!record) return;

      if (!record.maximized && !record.snapped) {
        record.prevRect = { ...record.rect };
      }

      const col = cols === 1 ? 0 : idx % 2;
      const row = rows === 1 ? 0 : Math.floor(idx / 2);
      const x = workarea.x + pad + col * (cellW + gap);
      const y = workarea.y + topPad + row * (cellH + gap);
      const w = col === cols - 1 && cols === 2
        ? Math.max(MIN_WIDTH, workarea.x + workarea.w - pad - x)
        : cellW;
      const h = row === rows - 1 && rows === 2
        ? Math.max(MIN_HEIGHT, workarea.y + workarea.h - pad - y)
        : cellH;

      record.maximized = false;
      record.snapped = 'grid';
      record.el.classList.remove('maximized', 'is-snapped', 'snapped-left', 'snapped-right', 'snapped-grid', 'snapped-layout');
      record.el.classList.add('snapped', 'snapped-grid');
      record.rect = this._clampRect({ x, y, w, h });
      this._animateSnapTransition(record);
      this._applyRect(record.el, record.rect);
    });

    if (this.activeId && targets.includes(this.activeId)) {
      this._emitChange();
    } else {
      this.focusWindow(targets[0]);
    }

    return targets;
  }

  /**
   * Public alias for tileWorkspaceGrid().
   * @returns {string[]} IDs of tiled windows
   */
  tileGrid() {
    return this.tileWorkspaceGrid();
  }
  /**
   * Return whether Aluminium Expose Spatial Overview (L7) is currently active.
   * @returns {boolean}
   */
  isExposeActive() {
    return Boolean(this._exposeActive);
  }

  /**
   * Toggle Aluminium Expose Spatial Overview (L7).
   * Gathers all non-minimized open windows in the active workspace, packs them
   * into non-overlapping grid cells using CSS translate/scale transforms, and
   * cleanly restores original transforms/positions on exit.
   * @param {boolean} [forceState]
   * @returns {boolean} Current Expose active state
   */
  toggleExpose(forceState) {
    const nextState = typeof forceState === 'boolean' ? forceState : !this._exposeActive;

    if (!nextState) {
      return this._exitExpose();
    }

    this.closeSnapLayoutFlyout();
    this._closeSpotlightResults();
    this._ensureWatchdogAndPolishStyles();

    const targets = this._getExposeTargetWindows();
    if (targets.length === 0) {
      if (this._exposeActive) {
        this._exitExpose();
      }
      return false;
    }

    if (this._exposeExitTimer !== null) {
      clearTimeout(this._exposeExitTimer);
      this._exposeExitTimer = null;
    }

    this._exposeActive = true;
    if (typeof document !== 'undefined' && document.body) {
      document.body.classList.add('kira-expose-active');
    }

    this._applyExposeLayout(targets);
    this._dispatchExposeChange(targets.length);
    this._emitChange();
    return true;
  }

  /**
   * Gather all non-minimized open windows in the active workspace in deterministic order.
   * @returns {Array<Object>}
   * @private
   */
  _getExposeTargetWindows() {
    const targets = [];
    const seen = new Set();

    for (const id of this.order) {
      if (this.isVisible(id)) {
        const rec = this.windows.get(id);
        if (rec) {
          targets.push(rec);
          seen.add(id);
        }
      }
    }

    for (const [id, rec] of this.windows) {
      if (!seen.has(id) && this.isVisible(id)) {
        targets.push(rec);
        seen.add(id);
      }
    }

    return targets;
  }

  /**
   * Pure-JS mirror of the L7 Expose grid-packing algorithm.
   * Computes non-overlapping grid cells and per-window translate/scale transforms.
   * @param {Array<Object>} targets
   * @param {{ width: number, height: number }} [viewport]
   * @returns {Array<{ id: string, record: Object, row: number, col: number, cell: { x: number, y: number, w: number, h: number }, tx: number, ty: number, scale: number }>}
   */
  computeExposeLayout(targets, viewport) {
    const list = Array.isArray(targets) ? targets : this._getExposeTargetWindows();
    const n = list.length;
    if (n === 0) return [];

    const vw = viewport?.width ?? (typeof window !== 'undefined' ? window.innerWidth : 1920);
    const vh = viewport?.height ?? (typeof window !== 'undefined' ? window.innerHeight : 1080);

    const topInset = EXPOSE_TOP_INSET;
    const bottomInset = EXPOSE_BOTTOM_INSET;
    const gap = EXPOSE_GAP;

    const cols = Math.ceil(Math.sqrt(n));
    const rows = Math.ceil(n / cols);

    const availX = gap;
    const availY = topInset;
    const availW = Math.max(MIN_WIDTH, vw - gap * 2);
    const availH = Math.max(MIN_HEIGHT, vh - topInset - bottomInset);

    const cellW = Math.max(120, (availW - gap * (cols - 1)) / cols);
    const cellH = Math.max(80, (availH - gap * (rows - 1)) / rows);

    return list.map((record, idx) => {
      const row = Math.floor(idx / cols);
      const col = idx % cols;
      const itemsInRow = row === rows - 1 ? n - row * cols : cols;
      const rowWidth = itemsInRow * cellW + (itemsInRow - 1) * gap;
      const rowOffsetX = availX + (availW - rowWidth) / 2;

      const cellX = rowOffsetX + col * (cellW + gap);
      const cellY = availY + row * (cellH + gap);

      const origX = Number.isFinite(record.rect?.x) ? record.rect.x : 0;
      const origY = Number.isFinite(record.rect?.y) ? record.rect.y : 0;
      const origW = Math.max(1, Number.isFinite(record.rect?.w) ? record.rect.w : (record.el?.offsetWidth || 640));
      const origH = Math.max(1, Number.isFinite(record.rect?.h) ? record.rect.h : (record.el?.offsetHeight || 440));

      const rawScale = Math.min(cellW / origW, cellH / origH, 0.96);
      const scale = Math.round(Math.max(0.05, rawScale) * 10000) / 10000;
      const scaledW = origW * scale;
      const scaledH = origH * scale;

      const targetX = cellX + (cellW - scaledW) / 2;
      const targetY = cellY + (cellH - scaledH) / 2;

      const tx = Math.round((targetX - origX) * 100) / 100;
      const ty = Math.round((targetY - origY) * 100) / 100;

      return {
        id: record.id,
        record,
        row,
        col,
        cell: { x: cellX, y: cellY, w: cellW, h: cellH },
        tx,
        ty,
        scale,
      };
    });
  }

  /**
   * Apply computed L7 Expose transforms to all participating window tiles.
   * @param {Array<Object>} [targets]
   * @private
   */
  _applyExposeLayout(targets = this._getExposeTargetWindows()) {
    const placements = this.computeExposeLayout(targets);
    for (const item of placements) {
      const { record, tx, ty, scale } = item;
      const el = record.el;
      if (!el) continue;

      this._clearSnapAnimation(record.id);
      el.classList.remove('kira-expose-exiting');

      if (!this._exposeSavedStates.has(record.id)) {
        this._exposeSavedStates.set(record.id, {
          transform: el.style.transform || '',
          transformOrigin: el.style.transformOrigin || '',
          willChange: el.style.willChange || '',
        });
      }

      el.classList.add('kira-expose-tile');
      el.style.transformOrigin = '0 0';
      el.style.willChange = 'transform';
      el.style.transform = `translate(${tx}px, ${ty}px) scale(${scale})`;
    }
  }

  /**
   * Restore a single window tile's original transform styles.
   * @param {Object} record
   * @param {boolean} [animateExit=false]
   * @private
   */
  _restoreExposeTile(record, animateExit = false) {
    if (!record || !record.el) return;
    const saved = this._exposeSavedStates.get(record.id);
    const el = record.el;

    el.classList.remove('kira-expose-tile');
    if (animateExit) {
      el.classList.add('kira-expose-exiting');
    } else {
      el.classList.remove('kira-expose-exiting');
    }

    if (saved) {
      el.style.transform = saved.transform;
      el.style.transformOrigin = saved.transformOrigin;
      el.style.willChange = saved.willChange;
    } else {
      el.style.transform = '';
      el.style.transformOrigin = '';
      el.style.willChange = '';
    }
  }

  /**
   * Re-pack remaining visible windows while Expose is active, or exit if none remain.
   * @private
   */
  _refreshExposeOrExit() {
    if (!this._exposeActive) return;
    const targets = this._getExposeTargetWindows();
    if (targets.length === 0) {
      this._exitExpose();
    } else {
      this._applyExposeLayout(targets);
    }
  }

  /**
   * Exit Aluminium Expose and restore every window's original transform cleanly.
   * @returns {boolean} Always false
   * @private
   */
  _exitExpose() {
    const wasActive = this._exposeActive;
    this._exposeActive = false;

    if (typeof document !== 'undefined' && document.body) {
      document.body.classList.remove('kira-expose-active');
    }

    const restoredRecords = [];
    for (const [id, record] of this.windows) {
      if (this._exposeSavedStates.has(id) || record.el?.classList.contains('kira-expose-tile')) {
        this._restoreExposeTile(record, wasActive);
        restoredRecords.push(record);
      }
    }
    this._exposeSavedStates.clear();

    if (this._exposeExitTimer !== null) {
      clearTimeout(this._exposeExitTimer);
      this._exposeExitTimer = null;
    }
    if (wasActive && restoredRecords.length > 0) {
      this._exposeExitTimer = setTimeout(() => {
        this._exposeExitTimer = null;
        for (const rec of restoredRecords) {
          rec.el?.classList.remove('kira-expose-exiting');
        }
      }, EXPOSE_TRANSITION_MS);
    }

    if (wasActive) {
      this._dispatchExposeChange(0);
      this._emitChange();
    }
    return false;
  }

  /**
   * Dispatch `kira:wm-expose-change` event on document.
   * @param {number} count
   * @private
   */
  _dispatchExposeChange(count) {
    if (typeof document === 'undefined' || typeof CustomEvent === 'undefined') return;
    document.dispatchEvent(
      new CustomEvent('kira:wm-expose-change', {
        bubbles: true,
        detail: {
          active: this._exposeActive,
          count,
          wm: this,
        },
      }),
    );
  }

  /**
   * Resolve the desktop stage element (#desktop / .kira-desktop) for Spatial Strip mode toggling.
   * @returns {HTMLElement|null}
   * @private
   */
  _getDesktopStage() {
    if (typeof document === 'undefined') return null;
    const layer = this.layer;
    return (
      document.getElementById('desktop')
      || (layer && typeof layer.closest === 'function' ? layer.closest('.kira-desktop') : null)
      || layer
      || document.body
    );
  }

  /**
   * Validate a column width preset in thousandths (333, 500, 667, 1000).
   * @param {number|string} presetMilli
   * @returns {333|500|667|1000|null}
   * @private
   */
  _normalizeColumnPreset(presetMilli) {
    const val = Number(presetMilli);
    return KIRA_SPATIAL_COLUMN_PRESETS.includes(val) ? val : null;
  }

  /**
   * Return whether opt-in Scrollable Spatial Strip mode is active.
   * @returns {boolean}
   */
  isSpatialStripMode() {
    return Boolean(this._spatialStripEnabled);
  }

  /**
   * Return current Spatial Strip mode and per-window column presets.
   * @returns {{ enabled: boolean, mode: 'hybrid'|'floating', presets: Object<string, number>, supportedPresets: readonly number[] }}
   */
  getSpatialStripState() {
    const presets = {};
    for (const [id, preset] of this._spatialColumnPresets) {
      presets[id] = preset;
    }
    return {
      enabled: Boolean(this._spatialStripEnabled),
      mode: this._spatialStripEnabled ? 'hybrid' : 'floating',
      presets,
      supportedPresets: KIRA_SPATIAL_COLUMN_PRESETS,
    };
  }

  /**
   * Toggle opt-in Scrollable Spatial Strip mode.
   * Toggles `.spatial-strip-mode` on the desktop stage and lays out open windows cleanly without overlap.
   * @param {boolean} enabled
   * @returns {boolean} New Spatial Strip enabled state
   */
  setSpatialStripMode(enabled) {
    const next = Boolean(enabled);
    if (next && this._exposeActive) {
      this.toggleExpose(false);
    }
    this.closeSnapLayoutFlyout();
    this._ensureWatchdogAndPolishStyles();

    const prev = this._spatialStripEnabled;
    this._spatialStripEnabled = next;

    const stage = this._getDesktopStage();
    const layer = this.layer;
    if (stage) {
      stage.classList.toggle('spatial-strip-mode', next);
    }
    if (layer && layer !== stage) {
      layer.classList.toggle('spatial-strip-mode', next);
    }
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.dataset.spatialStrip = next ? 'true' : 'false';
    }

    if (next) {
      this.layoutSpatialStrip();
    } else if (prev) {
      for (const [id, record] of this.windows) {
        record.el.classList.remove('spatial-strip-col');
        delete record.el.dataset.stripPreset;
        const saved = this._spatialSavedRects.get(id);
        if (saved) {
          record.maximized = Boolean(saved.maximized);
          record.snapped = saved.snapped ?? null;
          record.prevRect = saved.prevRect ? { ...saved.prevRect } : null;
          record.rect = this._clampRect(saved.rect);
          this._animateSnapTransition(record);
          this._applyRect(record.el, record.rect);
        }
      }
      this._spatialSavedRects.clear();
      if (layer && typeof layer.scrollLeft === 'number') {
        layer.scrollLeft = 0;
      }
    }

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:spatial-strip-change', {
          bubbles: true,
          detail: this.getSpatialStripState(),
        }),
      );
    }
    this._emitChange();
    return this._spatialStripEnabled;
  }

  /**
   * Set the column width preset (333, 500, 667, 1000) for a window in Spatial Strip mode.
   * @param {string|null|undefined} winId
   * @param {number|string} presetMilli
   * @returns {boolean}
   */
  setColumnPreset(winId, presetMilli) {
    const validPreset = this._normalizeColumnPreset(presetMilli);
    if (validPreset === null) return false;

    const targetId = winId ?? this.activeId ?? this._findTopmostVisibleId();
    if (!targetId) return false;
    const record = this.windows.get(targetId);
    if (!record) return false;

    this._spatialColumnPresets.set(targetId, validPreset);
    record.el.dataset.stripPreset = String(validPreset);

    if (this._spatialStripEnabled) {
      this.layoutSpatialStrip();
    }

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:spatial-strip-change', {
          bubbles: true,
          detail: {
            ...this.getSpatialStripState(),
            winId: targetId,
            presetMilli: validPreset,
          },
        }),
      );
    }
    this._emitChange();
    return true;
  }

  /**
   * Lay out all visible windows in the active workspace horizontally along the Spatial Strip
   * with zero overlap, honoring each window's column width preset (333, 500, 667, 1000).
   * @returns {Array<{ id: string, presetMilli: number, rect: { x: number, y: number, w: number, h: number } }>}
   */
  layoutSpatialStrip() {
    if (!this._spatialStripEnabled) return [];

    const targets = this._getExposeTargetWindows();
    if (targets.length === 0) return [];

    const workarea = this.getWorkarea();
    const pad = SPATIAL_STRIP_GAP;
    const gap = SPATIAL_STRIP_GAP;
    const availW = Math.max(MIN_WIDTH, workarea.w - pad * 2);
    const availH = Math.max(MIN_HEIGHT, workarea.h - pad * 2);

    const computeColumnWidth = (presetMilli) => {
      if (presetMilli === 1000) return availW;
      if (presetMilli === 333) return Math.max(MIN_WIDTH, Math.floor((availW - gap * 2) / 3));
      if (presetMilli === 667) return Math.max(MIN_WIDTH, Math.floor(((availW - gap) * 2) / 3));
      return Math.max(MIN_WIDTH, Math.floor((availW - gap) / 2));
    };

    let cursorX = workarea.x + pad;
    const placements = [];

    for (const record of targets) {
      if (!this._spatialSavedRects.has(record.id)) {
        this._spatialSavedRects.set(record.id, {
          rect: { ...record.rect },
          maximized: record.maximized,
          snapped: record.snapped,
          prevRect: record.prevRect ? { ...record.prevRect } : null,
        });
      }

      const presetMilli = this._normalizeColumnPreset(this._spatialColumnPresets.get(record.id)) ?? 500;
      const colW = computeColumnWidth(presetMilli);
      const nextRect = {
        x: cursorX,
        y: workarea.y + pad,
        w: colW,
        h: availH,
      };

      record.maximized = false;
      record.snapped = null;
      record.rect = nextRect;
      record.el.classList.remove('maximized', 'snapped', 'is-snapped', 'snapped-left', 'snapped-right', 'snapped-grid', 'snapped-layout');
      record.el.classList.add('spatial-strip-col');
      record.el.dataset.stripPreset = String(presetMilli);
      this._applyRect(record.el, nextRect);

      placements.push({ id: record.id, presetMilli, rect: nextRect });
      cursorX += colW + gap;
    }

    if (this.activeId && this.windows.has(this.activeId)) {
      this._scrollStripWindowIntoView(this.windows.get(this.activeId));
    }

    return placements;
  }

  /**
   * Scroll the #window-layer strip container so the focused window is visible.
   * @param {Object} record
   * @private
   */
  _scrollStripWindowIntoView(record) {
    const layer = this.layer;
    if (!layer || !record || !record.rect) return;
    if (typeof layer.scrollTo !== 'function' && typeof layer.scrollLeft !== 'number') return;
    const viewW = layer.clientWidth || (typeof window !== 'undefined' ? window.innerWidth : 1920);
    const leftEdge = Math.max(0, record.rect.x - SPATIAL_STRIP_GAP);
    const rightEdge = record.rect.x + record.rect.w + SPATIAL_STRIP_GAP;
    const currentScroll = layer.scrollLeft || 0;

    let targetScroll = currentScroll;
    if (leftEdge < currentScroll) {
      targetScroll = leftEdge;
    } else if (rightEdge > currentScroll + viewW) {
      targetScroll = Math.max(0, rightEdge - viewW);
    }
    if (targetScroll !== currentScroll) {
      if (typeof layer.scrollTo === 'function') {
        layer.scrollTo({ left: targetScroll, behavior: 'smooth' });
      } else {
        layer.scrollLeft = targetScroll;
      }
    }
  }

  /**
   * Synchronize the WCAG 2.2 C40 `.kb-focus-ring` class on the focused window.
   * Shown when navigating via keyboard or when high-contrast focus is enabled.
   * @private
   */
  _syncKeyboardFocusRing() {
    const shouldShow = Boolean(this._kbNavActive || this._highContrastFocus);
    for (const [winId, win] of this.windows) {
      const active = shouldShow && winId === this.activeId && this.isVisible(winId);
      win.el.classList.toggle('kb-focus-ring', active);
    }
  }

  /**
   * Enable or disable persistent WCAG 2.2 C40 high-contrast dual-ring focus indicator.
   * @param {boolean} enabled
   * @returns {boolean}
   */
  setHighContrastFocus(enabled) {
    this._highContrastFocus = Boolean(enabled);
    this._ensureWatchdogAndPolishStyles();
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.dataset.highContrastFocus = this._highContrastFocus ? 'true' : 'false';
    }
    this._syncKeyboardFocusRing();
    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:focus-ring-change', {
          bubbles: true,
          detail: this.getFocusRingState(),
        }),
      );
    }
    this._emitChange();
    return this._highContrastFocus;
  }

  /**
   * Explicitly toggle keyboard-navigation focus ring tracking state.
   * @param {boolean} active
   * @returns {boolean}
   */
  setKeyboardNavActive(active) {
    this._kbNavActive = Boolean(active);
    this._syncKeyboardFocusRing();
    return this._kbNavActive;
  }

  /**
   * Return current WCAG 2.2 C40 Dual-Ring focus indicator state.
   * @returns {{ kbNavActive: boolean, highContrastFocus: boolean, ringVisible: boolean, activeId: string|null, contrastRatio: number }}
   */
  getFocusRingState() {
    const ringVisible = Boolean((this._kbNavActive || this._highContrastFocus) && this.activeId && this.isVisible(this.activeId));
    return {
      kbNavActive: Boolean(this._kbNavActive),
      highContrastFocus: Boolean(this._highContrastFocus),
      ringVisible,
      activeId: this.activeId,
      contrastRatio: 18.4,
    };
  }


  /**
   * Public alias for focusWindow(id).
   * @param {string} id
   * @returns {boolean}
   */
  focus(id) {
    return this.focusWindow(id);
  }

  /**
   * Public alias for closeWindow(id).
   * @param {string} id
   * @returns {boolean}
   */
  close(id) {
    return this.closeWindow(id);
  }

  /**
   * Public alias for minimizeWindow(id).
   * @param {string} id
   * @returns {boolean}
   */
  minimize(id) {
    return this.minimizeWindow(id);
  }

  /**
   * Public alias for toggleMaximize(id).
   * @param {string} id
   * @returns {boolean}
   */
  maximize(id) {
    return this.toggleMaximize(id);
  }

  /**
   * Public alias for restoreDefaultBounds(id).
   * @param {string|null|undefined} [id]
   * @returns {boolean}
   */
  restore(id = null) {
    return this.restoreDefaultBounds(id);
  }

  /**
   * Public alias for restoreDefaultBounds(id).
   * @param {string|null|undefined} [id]
   * @returns {boolean}
   */
  restoreShowcaseBounds(id = null) {
    return this.restoreDefaultBounds(id);
  }

  /**
   * Toggle a window: if visible and focused, minimize it; otherwise show/open and focus it.
   * @param {string} id
   * @returns {boolean} New visibility state
   */
  toggleWindow(id) {
    if (!this.windows.has(id) && this.apps.has(id)) {
      this.open(id);
      return this.isVisible(id);
    }

    const record = this.windows.get(id);
    if (!record) return false;

    if (this.isVisible(id) && this.activeId === id) {
      this.minimizeWindow(id);
      return false;
    }

    this.focusWindow(id);
    return true;
  }

  /**
   * Return the active workspace number (1 or 2).
   * @returns {1|2}
   */
  getWorkspace() {
    return this.workspace;
  }

  /**
   * Switch active workspace (1 or 2), hiding non-matching workspace windows
   * and dispatching `kira:workspace-change` on `window`.
   * @param {1|2} ws
   * @returns {1|2|false}
   */
  switchWorkspace(ws) {
    const target = Number(ws);
    if (target !== 1 && target !== 2) return false;

    if (this._exposeActive) {
      this.toggleExpose(false);
    }
    this.closeSnapLayoutFlyout();
    this.workspace = target;

    for (const record of this.windows.values()) {
      const winWs = record.workspace === 2 ? 2 : 1;
      if (winWs === this.workspace) {
        record.el.classList.remove('workspace-hidden');
        if (record.visible && !record.minimized) {
          record.el.classList.remove('hidden');
          record.el.setAttribute('aria-hidden', 'false');
          record.el.style.display = '';
        } else {
          record.el.setAttribute('aria-hidden', 'true');
          record.el.style.display = 'none';
        }
      } else {
        record.el.classList.add('workspace-hidden', 'is-inactive');
        record.el.classList.remove('focused', 'active', 'is-focused', 'kb-focus-ring', 'spatial-strip-col');
        record.el.dataset.focused = 'false';
        record.el.setAttribute('aria-hidden', 'true');
        record.el.style.display = 'none';
      }
    }

    this._focusTopmostVisible();
    if (this._stageManagerActive) {
      this._syncStageWindowVisibility();
      this._renderStageRail();
    }
    if (this._spatialStripEnabled) {
      this.layoutSpatialStrip();
    }
    this._syncKeyboardFocusRing();

    if (typeof window !== 'undefined' && typeof CustomEvent !== 'undefined') {
      window.dispatchEvent(
        new CustomEvent('kira:workspace-change', {
          detail: { workspace: this.workspace },
        }),
      );
    }

    return this.workspace;
  }

  /**
   * Check whether a window is currently visible on screen in the active workspace.
   * @param {string} id
   * @returns {boolean}
   */
  isVisible(id) {
    const record = this.windows.get(id);
    const winWs = record && record.workspace === 2 ? 2 : 1;
    return Boolean(record && record.visible && !record.minimized && winWs === this.workspace);
  }

  /**
   * Retrieve a window record by ID.
   * @param {string} id
   * @returns {Object|undefined}
   */
  getWindow(id) {
    return this.windows.get(id);
  }

  /**
   * Return all managed windows as an array of descriptor objects for dock/shell consumers.
   * @returns {Array<Object>}
   */
  getWindows() {
    const result = [];
    for (const [id, rec] of this.windows) {
      const winWs = rec.workspace === 2 ? 2 : 1;
      const visible = Boolean(rec.visible && !rec.minimized && winWs === this.workspace);
      const focused = this.activeId === id && visible;
      result.push({
        id,
        title: rec.title,
        el: rec.el,
        workspace: winWs,
        visible,
        minimized: Boolean(rec.minimized),
        maximized: Boolean(rec.maximized),
        snapped: rec.snapped ?? null,
        focused,
        active: focused,
        rect: { ...rec.rect },
        defaultRect: rec.defaultRect ? { ...rec.defaultRect } : { ...rec.rect },
        zIndex: Number.parseInt(rec.el?.style?.zIndex || String(BASE_Z_INDEX), 10),
      });
    }
    return result;
  }

  /**
   * Return the currently focused window record, or null if none is focused.
   * @returns {Object|null}
   */
  getActiveWindow() {
    return this.activeId ? (this.windows.get(this.activeId) ?? null) : null;
  }

  /**
   * Cycle focus across currently visible windows in deterministic order.
   * @param {boolean} [reverse=false]
   * @returns {string|null} Newly focused window ID, or null if no windows are visible
   */
  cycleFocus(reverse = false) {
    const visibleIds = [];
    for (const id of this.order) {
      if (this.isVisible(id)) {
        visibleIds.push(id);
      }
    }
    for (const id of this.windows.keys()) {
      if (this.isVisible(id) && !visibleIds.includes(id)) {
        visibleIds.push(id);
      }
    }

    if (visibleIds.length === 0) return null;

    const currentIdx = this.activeId ? visibleIds.indexOf(this.activeId) : -1;
    let nextIdx;
    if (currentIdx === -1) {
      nextIdx = reverse ? visibleIds.length - 1 : 0;
    } else {
      const step = reverse ? -1 : 1;
      nextIdx = (currentIdx + step + visibleIds.length) % visibleIds.length;
    }

    const nextId = visibleIds[nextIdx];
    this.focusWindow(nextId);
    return nextId;
  }

  /**
   * Focus the remaining visible window with the highest z-index, or clear activeId.
   * @private
   */
  _focusTopmostVisible() {
    let topRecord = null;
    let topZ = -1;

    for (const record of this.windows.values()) {
      const winWs = record.workspace === 2 ? 2 : 1;
      if (!record.visible || record.minimized || winWs !== this.workspace) continue;
      const z = Number.parseInt(record.el.style.zIndex || '0', 10);
      if (z > topZ) {
        topZ = z;
        topRecord = record;
      }
    }

    if (topRecord) {
      this.focusWindow(topRecord.id);
    } else {
      const hadActive = this.activeId !== null;
      this.activeId = null;
      for (const win of this.windows.values()) {
        win.el.classList.remove('focused', 'active', 'is-focused');
        win.el.classList.add('is-inactive');
        win.el.dataset.focused = 'false';
      }
      if (this._stageManagerActive) {
        this._syncStageWindowVisibility();
        this._renderStageRail();
      }
      this._syncKeyboardFocusRing();
      if (hadActive || this._lastEmittedFocusId !== null) {
        this._emitFocusChange(null, 'KiraOS');
      }
      this._emitChange();
    }
  }

  /**
   * Compact window z-indices while preserving stacking order so windows never collide with Dock/Topbar z-layers.
   * @private
   */
  _normalizeZOrder() {
    const sorted = Array.from(this.windows.values()).sort((a, b) => {
      const za = Number.parseInt(a.el?.style?.zIndex || '0', 10);
      const zb = Number.parseInt(b.el?.style?.zIndex || '0', 10);
      return za - zb;
    });
    let z = BASE_Z_INDEX;
    for (const rec of sorted) {
      z += 1;
      if (rec.el) {
        rec.el.style.zIndex = String(z);
      }
    }
    this.zCounter = z;
  }

  /**
   * Clamp a window rect strictly inside the safe viewport workarea
   * (y >= 44 topbar clearance, y + h <= window.innerHeight - dockSafeBottom).
   * @private
   */
  _clampRect({ x, y, w, h }) {
    const workarea = this.getWorkarea();
    const minTop = Math.max(MENU_BAR_MIN_SAFE_TOP, workarea.y);
    const vh = (typeof window !== 'undefined' && Number.isFinite(window.innerHeight) && window.innerHeight > 0)
      ? window.innerHeight
      : 1080;
    const maxBottom = Math.min(workarea.y + workarea.h, vh - DOCK_MIN_SAFE_BOTTOM);
    const usableH = Math.max(120, maxBottom - minTop);
    const minW = Math.min(MIN_WIDTH, workarea.w);
    const minH = Math.min(MIN_HEIGHT, usableH);

    const rawW = Number.isFinite(w) ? w : 640;
    const rawH = Number.isFinite(h) ? h : 440;
    const clampedW = Math.max(minW, Math.min(rawW, workarea.w));
    const clampedH = Math.max(minH, Math.min(rawH, usableH));
    const maxX = Math.max(workarea.x, workarea.x + workarea.w - clampedW);
    const maxY = Math.max(minTop, maxBottom - clampedH);
    const safeX = Number.isFinite(x) ? x : workarea.x;
    const safeY = Number.isFinite(y) ? y : minTop;

    return {
      x: Math.round(Math.max(workarea.x, Math.min(maxX, safeX))),
      y: Math.round(Math.max(minTop, Math.min(maxY, safeY))),
      w: Math.round(clampedW),
      h: Math.round(clampedH),
    };
  }

  /**
   * Apply rect coordinates to a window DOM element.
   * @private
   */
  _applyRect(el, { x, y, w, h }) {
    el.style.left = `${x}px`;
    el.style.top = `${y}px`;
    el.style.width = `${w}px`;
    el.style.height = `${h}px`;
  }

  /**
   * Emit `kira:wm-change` so the Dock updates active indicator dots live.
   * Dispatched on `document` with `bubbles: true` so both `document` and `window` listeners receive it.
   * @private
   */
  _emitChange() {
    if (typeof document === 'undefined' || typeof CustomEvent === 'undefined') return;

    const visibleIds = [];
    const minimizedIds = [];
    const summary = {};

    for (const [id, rec] of this.windows) {
      const winWs = rec.workspace === 2 ? 2 : 1;
      const visible = Boolean(rec.visible && !rec.minimized && winWs === this.workspace);
      if (visible) visibleIds.push(id);
      if (rec.minimized) minimizedIds.push(id);
      summary[id] = {
        id,
        title: rec.title,
        workspace: winWs,
        visible,
        minimized: rec.minimized,
        maximized: rec.maximized,
        snapped: rec.snapped,
        focused: this.activeId === id,
        hangState: rec.watchdog ? rec.watchdog.state : KIRA_WATCHDOG_STATES.ALIVE,
      };
    }

    document.dispatchEvent(
      new CustomEvent('kira:wm-change', {
        bubbles: true,
        detail: {
          workspace: this.workspace,
          activeId: this.activeId,
          exposeActive: this._exposeActive,
          stageManagerActive: this._stageManagerActive,
          spatialStripEnabled: this._spatialStripEnabled,
          highContrastFocus: this._highContrastFocus,
          kbNavActive: this._kbNavActive,
          visibleIds,
          minimizedIds,
          windows: summary,
          wm: this,
        },
      }),
    );
  }

  /**
   * Handle global keyboard shortcuts:
   * - Escape: closes Spotlight results
   * - Alt+Tab / Alt+Shift+Tab: cycles focus across visible windows
   * - Alt+Escape / Alt+Shift+Escape: cycles focus to next / previous visible window
   * - Alt+ArrowLeft / Alt+ArrowRight: snap active window to left / right 50%
   * - Alt+ArrowUp: maximize active window within safe workarea
   * - Alt+ArrowDown: restore active window from maximized / snapped / moved state
   * - Alt+G: tile up to 4 visible windows in the active workspace into a 2x2 grid
   * - Alt+Shift+1 / Alt+Shift+2: switches between workspace 1 and workspace 2
   * - Alt+1..4: focuses core apps
   * - Alt+5: focuses GameCenter (`gaming`)
   * - Alt+6: focuses Settings (`settings`)
   * - Alt+7: focuses KiraServices (`services`)
   * @private
   */
  _handleKeyDown(e) {
    if (
      e.key === 'Tab'
      || e.code === 'Tab'
      || (e.altKey && !e.ctrlKey && !e.metaKey)
      || e.key === 'F6'
    ) {
      if (!this._kbNavActive) {
        this._kbNavActive = true;
        this._syncKeyboardFocusRing();
      }
    }
    if (e.key === 'Escape' && !e.altKey && !e.ctrlKey && !e.metaKey) {
      if (this._exposeActive) {
        e.preventDefault();
        this.toggleExpose(false);
        return;
      }
      if (this._snapFlyoutEl) {
        this.closeSnapLayoutFlyout();
        return;
      }
      this._closeOverlaysOnEscape();
      return;
    }

    const isKeyK = e.code === 'KeyK' || (typeof e.key === 'string' && e.key.toLowerCase() === 'k');
    const isSpaceKey = e.code === 'Space' || e.key === ' ';
    if (
      (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && isSpaceKey)
      || (e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && isKeyK)
    ) {
      e.preventDefault();
      this.openSpotlight();
      return;
    }

    if (e.ctrlKey && !e.altKey && !e.metaKey && (e.key === 'ArrowUp' || e.code === 'ArrowUp')) {
      if (e.shiftKey || !this._isTerminalFocused(e.target)) {
        e.preventDefault();
        this.toggleExpose();
      }
      return;
    }

    const isKeyZ = e.code === 'KeyZ' || (typeof e.key === 'string' && e.key.toLowerCase() === 'z');
    if (e.metaKey && !e.ctrlKey && !e.altKey && !e.shiftKey && isKeyZ) {
      if (!this._isEditableTarget(e.target)) {
        const targetId = this.activeId ?? this._findTopmostVisibleId();
        if (targetId && this.windows.has(targetId)) {
          e.preventDefault();
          this.toggleSnapLayoutFlyout(targetId);
        }
      }
      return;
    }

    if (e.altKey && !e.ctrlKey && !e.metaKey) {
      if (!e.shiftKey && isKeyZ) {
        if (!this._isEditableTarget(e.target)) {
          const targetId = this.activeId ?? this._findTopmostVisibleId();
          if (targetId && this.windows.has(targetId)) {
            e.preventDefault();
            this.toggleSnapLayoutFlyout(targetId);
          }
        }
        return;
      }
      if (e.key === 'Tab' || e.code === 'Tab') {
        e.preventDefault();
        if (e.shiftKey) {
          this.cycleFocus(true);
        } else {
          this.toggleExpose();
        }
        return;
      }

      if (e.key === 'Escape' || e.code === 'Escape') {
        if (!this._isEditableTarget(e.target)) {
          e.preventDefault();
          this.cycleFocus(Boolean(e.shiftKey));
        }
        return;
      }

      if (!e.shiftKey && (e.key === 'ArrowLeft' || e.code === 'ArrowLeft' || e.key === 'Left')) {
        const targetId = this.activeId ?? this._findTopmostVisibleId();
        if (!this._isEditableTarget(e.target) && targetId && this.windows.has(targetId)) {
          e.preventDefault();
          this.snapWindow(targetId, 'left');
        }
        return;
      }

      if (!e.shiftKey && (e.key === 'ArrowRight' || e.code === 'ArrowRight' || e.key === 'Right')) {
        const targetId = this.activeId ?? this._findTopmostVisibleId();
        if (!this._isEditableTarget(e.target) && targetId && this.windows.has(targetId)) {
          e.preventDefault();
          this.snapWindow(targetId, 'right');
        }
        return;
      }

      if (!e.shiftKey && (e.key === 'ArrowUp' || e.code === 'ArrowUp' || e.key === 'Up')) {
        const targetId = this.activeId ?? this._findTopmostVisibleId();
        if (!this._isEditableTarget(e.target) && targetId && this.windows.has(targetId)) {
          e.preventDefault();
          this.maximizeWindow(targetId);
        }
        return;
      }

      if (!e.shiftKey && (e.key === 'ArrowDown' || e.code === 'ArrowDown' || e.key === 'Down')) {
        const targetId = this.activeId ?? this._findTopmostVisibleId();
        if (!this._isEditableTarget(e.target) && targetId && this.windows.has(targetId)) {
          e.preventDefault();
          this.restoreWindow(targetId);
        }
        return;
      }

      if (!e.shiftKey && (e.code === 'KeyR' || (typeof e.key === 'string' && e.key.toLowerCase() === 'r'))) {
        const targetId = this.activeId ?? this._findTopmostVisibleId();
        if (!this._isEditableTarget(e.target) && targetId && this.windows.has(targetId)) {
          e.preventDefault();
          this.restoreDefaultBounds(targetId);
        }
        return;
      }

      if (!e.shiftKey && (e.code === 'KeyG' || (typeof e.key === 'string' && e.key.toLowerCase() === 'g'))) {
        e.preventDefault();
        this.tileWorkspaceGrid();
        return;
      }

      if (!e.shiftKey && (e.code === 'KeyS' || (typeof e.key === 'string' && e.key.toLowerCase() === 's'))) {
        if (!this._isEditableTarget(e.target)) {
          e.preventDefault();
          this.toggleStageManager();
        }
        return;
      }

      if (e.shiftKey) {
        if (e.code === 'Digit1' || e.key === '1' || e.key === '!') {
          e.preventDefault();
          this.switchWorkspace(1);
          return;
        }
        if (e.code === 'Digit2' || e.key === '2' || e.key === '@') {
          e.preventDefault();
          this.switchWorkspace(2);
          return;
        }
      }

      let slot = -1;
      if (e.key >= '1' && e.key <= '7') {
        slot = Number(e.key) - 1;
      } else if (e.code && /^Digit[1-7]$/.test(e.code)) {
        slot = Number(e.code.slice(5)) - 1;
      }

      if (slot >= 0) {
        const ids = this.coreAppIds && this.coreAppIds.length > 0 ? this.coreAppIds : this.order;
        let targetId = null;
        if (slot === 4) {
          targetId = (this.windows.has('gaming') || this.apps.has('gaming')) ? 'gaming' : ids[4];
        } else if (slot === 5) {
          targetId = (this.windows.has('settings') || this.apps.has('settings')) ? 'settings' : ids[5];
        } else if (slot === 6) {
          targetId = (this.windows.has('services') || this.apps.has('services')) ? 'services' : ids[6];
        } else {
          targetId = ids[slot];
        }

        if (targetId && (this.windows.has(targetId) || this.apps.has(targetId))) {
          e.preventDefault();
          this.focusWindow(targetId);
        }
      }
    }
  }

  /**
   * Return true when keyboard focus is inside a text input, textarea, select, or contenteditable element.
   * @param {EventTarget|null|undefined} target
   * @returns {boolean}
   * @private
   */
  _isEditableTarget(target) {
    const isEditableEl = (el) => {
      if (!el || typeof el !== 'object') return false;
      const tag = typeof el.tagName === 'string' ? el.tagName.toUpperCase() : '';
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
      if (el.isContentEditable) return true;
      if (typeof el.getAttribute === 'function') {
        const ce = el.getAttribute('contenteditable');
        if (ce === '' || ce === 'true' || ce === 'plaintext-only') return true;
      }
      return false;
    };

    if (isEditableEl(target)) return true;
    if (typeof document !== 'undefined' && document.activeElement && document.activeElement !== target) {
      return isEditableEl(document.activeElement);
    }
    return false;
  }

  /**
   * Return true when focus is inside a terminal input or editable element.
   * @param {EventTarget|null|undefined} target
   * @returns {boolean}
   * @private
   */
  _isTerminalFocused(target) {
    if (this._isEditableTarget(target)) return true;
    const isTerminalEl = (el) => {
      if (!el || typeof el !== 'object' || typeof el.closest !== 'function') return false;
      return Boolean(
        el.closest('#win-terminal, [data-win-id="terminal"], .xterm, .terminal, .term-input, [data-terminal]'),
      );
    };
    if (isTerminalEl(target)) return true;
    if (typeof document !== 'undefined' && document.activeElement && document.activeElement !== target) {
      return isTerminalEl(document.activeElement);
    }
    return false;
  }

  /**
   * Close Spotlight results dropdown / overlay and notify listeners.
   * @private
   */
  _closeSpotlightResults() {
    if (typeof document === 'undefined') return;

    const selectors = [
      '#spotlight-results',
      '.spotlight-results',
      '#spotlight-dropdown',
      '[data-spotlight-results]',
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el) {
        el.classList.add('hidden');
        el.classList.remove('open', 'visible', 'active');
        el.setAttribute('aria-hidden', 'true');
      }
    }

    const input = document.querySelector('#spotlight-input, .spotlight-input');
    if (input && document.activeElement === input) {
      input.blur();
    }

    if (typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(new CustomEvent('kira:spotlight-close', { bubbles: true }));
    }
  }

  /**
   * Keep maximized windows fitted and floating windows reachable on viewport resize.
   * @private
   */
  _handleViewportResize() {
    const workarea = this.getWorkarea();
    for (const record of this.windows.values()) {
      if (record.maximized) {
        record.rect = { ...workarea };
        this._applyRect(record.el, record.rect);
      } else if (record.snapped === 'left' || record.snapped === 'right') {
        record.rect = this._computeSnapRect(record.snapped, workarea);
        this._applyRect(record.el, record.rect);
      } else if (typeof record.snapped === 'string' && record.snapped.includes(':')) {
        const [presetId, zoneStr] = record.snapped.split(':');
        const layoutRect = this._computeSnapLayoutRect(presetId, Number(zoneStr), workarea);
        if (layoutRect) {
          record.rect = layoutRect;
          this._applyRect(record.el, record.rect);
        }
      } else {
        record.rect = this._clampRect(record.rect);
        this._applyRect(record.el, record.rect);
      }
    }
    if (this._snapFlyoutEl && this._snapFlyoutWinId) {
      const activeRec = this.windows.get(this._snapFlyoutWinId);
      if (activeRec) {
        this._positionSnapLayoutFlyout(this._snapFlyoutEl, activeRec, this._snapFlyoutAnchor);
      }
    }
    if (this._spatialStripEnabled) {
      this.layoutSpatialStrip();
    }
    if (this._exposeActive) {
      this._refreshExposeOrExit();
    }
    if (this._stageManagerActive) {
      this._renderStageRail();
    }
  }


  /**
   * Return whether macOS-style Stage Manager mode is currently active.
   * @returns {boolean}
   */
  isStageManagerActive() {
    return Boolean(this._stageManagerActive);
  }

  /**
   * Toggle macOS-style Stage Manager mode.
   * Populates `#stage-rail` on the left edge with glass thumbnail cards of background
   * open windows while keeping the focused window unobstructed to the right of the rail.
   * @param {boolean} [forceState]
   * @returns {boolean} Current Stage Manager active state
   */
  toggleStageManager(forceState) {
    const next = typeof forceState === 'boolean' ? forceState : !this._stageManagerActive;

    if (next === this._stageManagerActive) {
      if (next) {
        this._syncStageWindowVisibility();
        this._renderStageRail();
      }
      return this._stageManagerActive;
    }

    if (next && this._exposeActive) {
      this.toggleExpose(false);
    }
    this.closeSnapLayoutFlyout();

    this._stageManagerActive = next;
    this._ensureStageRailStyles();

    if (typeof document !== 'undefined') {
      document.documentElement.dataset.stageManager = next ? 'true' : 'false';
      const desktop = this._getDesktopStage();
      if (desktop) {
        desktop.classList.toggle('kira-stage-manager-active', next);
      }
    }

    if (next) {
      if (!this.activeId || !this.isVisible(this.activeId)) {
        const topId = this._findTopmostVisibleId();
        if (topId) {
          this.activeId = topId;
        }
      }

      const workarea = this.getWorkarea();
      for (const [winId, rec] of this.windows) {
        if (!this._stageSavedRects.has(winId)) {
          this._stageSavedRects.set(winId, { ...rec.rect });
        }
        if (rec.maximized) {
          rec.rect = { ...workarea };
          this._applyRect(rec.el, rec.rect);
        } else if (!rec.snapped) {
          const clamped = this._clampRect(rec.rect);
          rec.rect = clamped;
          this._applyRect(rec.el, clamped);
        }
      }

      if (this.activeId) {
        this._recordStageMru(this.activeId);
      }
      this._syncStageWindowVisibility();
      this._renderStageRail();
    } else {
      for (const [winId, rec] of this.windows) {
        rec.el.classList.remove('kira-stage-parked', 'kira-stage-entering');
        const winWs = rec.workspace === 2 ? 2 : 1;
        if (rec.visible && !rec.minimized && winWs === this.workspace) {
          rec.el.setAttribute('aria-hidden', 'false');
          rec.el.style.display = '';
        }
        const saved = this._stageSavedRects.get(winId);
        if (saved && !rec.maximized && !rec.snapped) {
          rec.rect = this._clampRect(saved);
          this._applyRect(rec.el, rec.rect);
        } else if (rec.maximized) {
          rec.rect = { ...this.getWorkarea() };
          this._applyRect(rec.el, rec.rect);
        }
      }
      this._stageSavedRects.clear();
      this._renderStageRail();
    }

    if (typeof document !== 'undefined' && typeof CustomEvent !== 'undefined') {
      document.dispatchEvent(
        new CustomEvent('kira:stage-manager-change', {
          bubbles: true,
          detail: {
            active: this._stageManagerActive,
            activeId: this.activeId,
            wm: this,
          },
        }),
      );
    }

    this._emitChange();
    return this._stageManagerActive;
  }

  /**
   * Public refresh helper for Stage Manager rail (`window.KiraStageManager.refreshRail()`).
   * @returns {number} Number of thumbnail cards rendered in `#stage-rail`
   */
  refreshStageRail() {
    if (this._stageManagerActive) {
      this._syncStageWindowVisibility();
    }
    return this._renderStageRail();
  }

  /**
   * Populate `#stage-rail` on the left edge with glass thumbnail cards of background
   * and minimized windows. Clicking a card smoothly brings that window to front and
   * swaps the previous focused window into the rail. Uses strictly DOM APIs (zero innerHTML).
   * @returns {number} Number of thumbnail cards rendered in `#stage-rail`
   * @private
   */
  _renderStageRail() {
    if (typeof document === 'undefined') return 0;

    this._ensureStageRailStyles();
    const rail = this._ensureStageRailEl();
    if (!rail) return 0;

    rail.classList.toggle('is-active', this._stageManagerActive);
    rail.setAttribute('aria-hidden', this._stageManagerActive ? 'false' : 'true');

    if (!this._stageManagerActive) {
      rail.replaceChildren();
      return 0;
    }

    const bgWindows = [];
    for (const [id, rec] of this.windows) {
      const winWs = rec.workspace === 2 ? 2 : 1;
      if (winWs !== this.workspace) continue;
      if (!rec.visible && !rec.minimized) continue;
      if (id === this.activeId) continue;
      bgWindows.push(rec);
    }

    // Order active-workspace background windows first (MRU), then minimized windows
    bgWindows.sort((a, b) => {
      if (Boolean(a.minimized) !== Boolean(b.minimized)) {
        return a.minimized ? 1 : -1;
      }
      const ia = this._stageMruOrder.indexOf(a.id);
      const ib = this._stageMruOrder.indexOf(b.id);
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      const za = Number.parseInt(a.el?.style?.zIndex || '0', 10);
      const zb = Number.parseInt(b.el?.style?.zIndex || '0', 10);
      return zb - za;
    });

    rail.replaceChildren();

    if (bgWindows.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'kira-stage-empty';
      empty.textContent = 'Stage Clear';
      rail.appendChild(empty);
      return 0;
    }

    const dotClasses = ['dot-r', 'dot-y', 'dot-g'];
    const lineClasses = ['w-75', 'w-55', 'w-85'];

    for (const rec of bgWindows) {
      const card = document.createElement('button');
      card.type = 'button';
      card.className = rec.minimized ? 'kira-stage-card is-minimized' : 'kira-stage-card';
      card.dataset.winId = rec.id;
      card.dataset.minimized = rec.minimized ? 'true' : 'false';
      const titleLabel = rec.title || rec.id;
      card.setAttribute('aria-label', `Switch to ${titleLabel}`);
      card.title = rec.minimized ? `${titleLabel} (Minimized)` : titleLabel;

      const header = document.createElement('div');
      header.className = 'kira-stage-card-header';

      const dots = document.createElement('span');
      dots.className = 'kira-stage-card-dots';
      dots.setAttribute('aria-hidden', 'true');
      for (const dotCls of dotClasses) {
        const dotEl = document.createElement('i');
        dotEl.className = dotCls;
        dots.appendChild(dotEl);
      }

      const label = document.createElement('span');
      label.className = 'kira-stage-card-title';
      label.textContent = titleLabel;

      header.append(dots, label);

      const preview = document.createElement('div');
      preview.className = 'kira-stage-card-preview';
      preview.setAttribute('aria-hidden', 'true');
      for (const lineCls of lineClasses) {
        const lineEl = document.createElement('span');
        lineEl.className = `kira-stage-line ${lineCls}`;
        preview.appendChild(lineEl);
      }

      card.append(header, preview);

      if (rec.minimized) {
        const badge = document.createElement('span');
        badge.className = 'kira-stage-badge';
        badge.textContent = 'Minimized';
        card.appendChild(badge);
      }

      card.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        this.focusWindow(rec.id);
      });

      rail.appendChild(card);
    }

    return bgWindows.length;
  }

  /**
   * Ensure `#stage-rail` container exists in the DOM.
   * @returns {HTMLElement|null}
   * @private
   */
  _ensureStageRailEl() {
    if (typeof document === 'undefined') return null;

    const existing = document.getElementById('stage-rail');
    if (existing) {
      this._stageRailEl = existing;
      existing.classList.add('kira-stage-rail');
      return existing;
    }

    if (this._stageRailEl && this._stageRailEl.isConnected) {
      return this._stageRailEl;
    }

    const rail = document.createElement('aside');
    rail.id = 'stage-rail';
    rail.className = 'kira-stage-rail';
    rail.setAttribute('role', 'region');
    rail.setAttribute('aria-label', 'Stage Manager');
    rail.setAttribute('aria-hidden', 'true');

    const host = this._getDesktopStage() || this.layer?.parentElement || document.body;
    if (host) {
      host.appendChild(rail);
    }

    this._stageRailEl = rail;
    this._stageRailOwned = true;
    return rail;
  }

  /**
   * Park background open windows when Stage Manager is active and keep the focused window on stage.
   * @private
   */
  _syncStageWindowVisibility() {
    for (const [id, rec] of this.windows) {
      const winWs = rec.workspace === 2 ? 2 : 1;
      const isOpenInWs = Boolean(rec.visible && !rec.minimized && winWs === this.workspace);
      if (!this._stageManagerActive || !isOpenInWs || id === this.activeId) {
        rec.el.classList.remove('kira-stage-parked');
      } else {
        rec.el.classList.add('kira-stage-parked');
      }
    }
  }

  /**
   * Track most-recently-focused order for Stage Manager rail sorting.
   * @param {string} id
   * @private
   */
  _recordStageMru(id) {
    if (!id) return;
    const idx = this._stageMruOrder.indexOf(id);
    if (idx !== -1) {
      this._stageMruOrder.splice(idx, 1);
    }
    this._stageMruOrder.unshift(id);
  }

  /**
   * Apply a brief smooth entrance transition when a window swaps in from `#stage-rail`.
   * @param {Object} record
   * @private
   */
  _animateStageEnter(record) {
    if (!record || !record.el) return;
    const existingTimer = this._stageEnterTimers.get(record.id);
    if (existingTimer) {
      clearTimeout(existingTimer);
    }
    record.el.classList.add('kira-stage-entering');
    const timer = setTimeout(() => {
      record.el.classList.remove('kira-stage-entering');
      this._stageEnterTimers.delete(record.id);
    }, STAGE_TRANSITION_MS + 30);
    this._stageEnterTimers.set(record.id, timer);
  }

  /**
   * Inject frosted-glass styles for Stage Manager `#stage-rail` and parked/entering windows.
   * @private
   */
  _ensureStageRailStyles() {
    if (typeof document === 'undefined' || !document.head) return;
    if (document.getElementById('kira-wm-stage-rail-style')) return;

    const style = document.createElement('style');
    style.id = 'kira-wm-stage-rail-style';
    style.textContent = `
#stage-rail.kira-stage-rail {
  position: fixed;
  left: ${STAGE_RAIL_MARGIN}px;
  top: 44px;
  bottom: 96px;
  width: ${STAGE_RAIL_WIDTH}px;
  z-index: 820;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 12px;
  padding: 10px 6px;
  overflow-y: auto;
  overflow-x: visible;
  pointer-events: none;
  opacity: 0;
  transform: translateX(-20px);
  transition:
    opacity ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    transform ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1);
}
#stage-rail.kira-stage-rail.is-active {
  opacity: 1;
  transform: translateX(0);
  pointer-events: auto;
}
#stage-rail .kira-stage-card {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 7px;
  width: 100%;
  min-height: 82px;
  padding: 8px 9px 10px;
  border-radius: 12px;
  border: 1px solid rgba(255, 255, 255, 0.16);
  background: linear-gradient(155deg, rgba(24, 32, 52, 0.72), rgba(13, 18, 32, 0.62));
  backdrop-filter: blur(22px) saturate(165%);
  -webkit-backdrop-filter: blur(22px) saturate(165%);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.22),
    0 12px 26px rgba(0, 0, 0, 0.38);
  color: var(--text-primary, #f1f5f9);
  text-align: left;
  cursor: pointer;
  transform: perspective(520px) rotateY(9deg);
  transform-origin: left center;
  transition:
    transform 190ms cubic-bezier(0.22, 1, 0.36, 1),
    border-color 180ms ease,
    box-shadow 180ms ease,
    background 180ms ease;
}
#stage-rail .kira-stage-card:hover,
#stage-rail .kira-stage-card:focus-visible {
  outline: none;
  transform: perspective(520px) rotateY(2deg) translateX(5px) scale(1.03);
  border-color: rgba(125, 211, 252, 0.55);
  background: linear-gradient(155deg, rgba(30, 42, 68, 0.84), rgba(15, 23, 42, 0.74));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.3),
    0 0 0 1px rgba(56, 189, 248, 0.35),
    0 16px 32px rgba(0, 0, 0, 0.48);
}
#stage-rail .kira-stage-card-header {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
#stage-rail .kira-stage-card-dots {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  flex-shrink: 0;
}
#stage-rail .kira-stage-card-dots i {
  display: inline-block;
  width: 6px;
  height: 6px;
  border-radius: 50%;
}
#stage-rail .kira-stage-card-dots .dot-r { background: #ff5f57; }
#stage-rail .kira-stage-card-dots .dot-y { background: #febc2e; }
#stage-rail .kira-stage-card-dots .dot-g { background: #28c840; }
#stage-rail .kira-stage-card-title {
  font-size: 11px;
  font-weight: 600;
  line-height: 1.2;
  letter-spacing: -0.01em;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  color: rgba(241, 245, 249, 0.94);
}
#stage-rail .kira-stage-card-preview {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 7px 6px;
  border-radius: 7px;
  background: rgba(255, 255, 255, 0.045);
  border: 1px solid rgba(255, 255, 255, 0.06);
}
#stage-rail .kira-stage-line {
  display: block;
  height: 4px;
  border-radius: 999px;
  background: rgba(226, 232, 240, 0.18);
}
#stage-rail .kira-stage-line.w-75 { width: 75%; }
#stage-rail .kira-stage-line.w-55 { width: 55%; background: rgba(56, 189, 248, 0.28); }
#stage-rail .kira-stage-line.w-85 { width: 85%; }
#stage-rail .kira-stage-card.is-minimized {
  opacity: 0.78;
  border-style: dashed;
}
#stage-rail .kira-stage-badge {
  align-self: flex-start;
  padding: 1px 6px;
  border-radius: 999px;
  font-size: 9.5px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: rgba(186, 230, 253, 0.92);
  background: rgba(56, 189, 248, 0.16);
  border: 1px solid rgba(125, 211, 252, 0.28);
}
#stage-rail .kira-stage-empty {
  padding: 8px 10px;
  border-radius: 10px;
  font-size: 11px;
  font-weight: 500;
  text-align: center;
  color: rgba(148, 163, 184, 0.82);
  background: rgba(15, 23, 42, 0.45);
  border: 1px solid rgba(255, 255, 255, 0.09);
  backdrop-filter: blur(14px);
}
.kira-window.kira-stage-parked {
  opacity: 0 !important;
  pointer-events: none !important;
  visibility: hidden !important;
  transform: translateX(-36px) scale(0.92);
  transition:
    opacity ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    transform ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    visibility 0ms linear ${STAGE_TRANSITION_MS}ms;
}
.kira-window.kira-stage-entering {
  transition:
    left ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    top ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    width ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    height ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    opacity ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1),
    transform ${STAGE_TRANSITION_MS}ms cubic-bezier(0.22, 1, 0.36, 1);
}
`;
    document.head.appendChild(style);
  }

  /**
   * Emit a lightweight `kira:focus-change` CustomEvent whenever focus changes
   * so the global Menu Bar updates its active app name.
   * @param {string|null} id
   * @param {string} title
   * @private
   */
  _emitFocusChange(id, title) {
    this._lastEmittedFocusId = id ?? null;
    this._lastEmittedFocusTitle = title ?? 'KiraOS';

    if (typeof CustomEvent === 'undefined') return;
    const evt = new CustomEvent('kira:focus-change', {
      bubbles: true,
      detail: {
        id: this._lastEmittedFocusId,
        title: this._lastEmittedFocusTitle,
      },
    });

    if (typeof document !== 'undefined') {
      document.dispatchEvent(evt);
    } else if (typeof window !== 'undefined') {
      window.dispatchEvent(evt);
    }
  }

  /**
   * Compute a clean, non-overlapping default placement inside the safe workspace
   * (below topbar, above dock, right of Stage rail when active).
   * @param {number} width
   * @param {number} height
   * @param {{ x: number, y: number, w: number, h: number }} workarea
   * @param {1|2} workspace
   * @param {{ x?: number|null, y?: number|null }} [hint]
   * @returns {{ x: number, y: number }}
   * @private
   */
  _computeDefaultPlacement(width, height, workarea, workspace, hint = {}) {
    const minX = workarea.x + SAFE_EDGE_MARGIN;
    const minY = workarea.y + SAFE_EDGE_MARGIN;
    const maxX = Math.max(minX, workarea.x + workarea.w - SAFE_EDGE_MARGIN - width);
    const maxY = Math.max(minY, workarea.y + workarea.h - SAFE_EDGE_MARGIN - height);

    const clampCandidate = (cx, cy) => ({
      x: Math.round(Math.max(minX, Math.min(maxX, cx))),
      y: Math.round(Math.max(minY, Math.min(maxY, cy))),
    });

    const occupied = [];
    for (const rec of this.windows.values()) {
      const winWs = rec.workspace === 2 ? 2 : 1;
      if (!rec.visible || rec.minimized || winWs !== workspace) continue;
      if (this._stageManagerActive && rec.el?.classList?.contains('kira-stage-parked')) continue;
      occupied.push(rec.rect);
    }

    const candidates = [];
    const seen = new Set();
    const pushCandidate = (cx, cy) => {
      const pt = clampCandidate(cx, cy);
      const key = `${pt.x},${pt.y}`;
      if (!seen.has(key)) {
        seen.add(key);
        candidates.push(pt);
      }
    };

    const hasHintX = typeof hint.x === 'number' && Number.isFinite(hint.x);
    const hasHintY = typeof hint.y === 'number' && Number.isFinite(hint.y);
    if (hasHintX || hasHintY) {
      pushCandidate(
        hasHintX ? hint.x : Math.round(minX + (maxX - minX) / 2),
        hasHintY ? hint.y : minY,
      );
    }

    // Primary clean grid anchors across the safe workspace
    const midX = Math.round(minX + (maxX - minX) / 2);
    const midY = Math.round(minY + (maxY - minY) / 2);
    pushCandidate(minX, minY);
    pushCandidate(maxX, minY);
    pushCandidate(minX, maxY);
    pushCandidate(maxX, maxY);
    pushCandidate(midX, minY);
    pushCandidate(midX, maxY);
    pushCandidate(midX, midY);

    // Adjacent slots next to already-open windows with clean gap spacing
    for (const r of occupied) {
      pushCandidate(r.x + r.w + WINDOW_PLACE_GAP, r.y);
      pushCandidate(r.x, r.y + r.h + WINDOW_PLACE_GAP);
      pushCandidate(r.x - width - WINDOW_PLACE_GAP, r.y);
      pushCandidate(r.x, r.y - height - WINDOW_PLACE_GAP);
    }

    // Bounded cascade fallback inside safe workspace
    const step = 32;
    const count = occupied.length;
    for (let i = 0; i < 6; i += 1) {
      const idx = (count + i) % 6;
      pushCandidate(minX + idx * step, minY + idx * step);
    }

    let best = candidates[0] || clampCandidate(minX, minY);
    let bestOverlap = Infinity;

    for (const pt of candidates) {
      const box = { x: pt.x, y: pt.y, w: width, h: height };
      let totalOverlap = 0;
      for (const other of occupied) {
        totalOverlap += this._computeOverlapArea(box, other, WINDOW_PLACE_GAP);
      }
      if (totalOverlap === 0) {
        return pt;
      }
      if (totalOverlap < bestOverlap) {
        bestOverlap = totalOverlap;
        best = pt;
      }
    }

    return best;
  }

  /**
   * Compute pairwise padded overlap area between two window rects.
   * @param {{ x: number, y: number, w: number, h: number }} a
   * @param {{ x: number, y: number, w: number, h: number }} b
   * @param {number} [gap=0]
   * @returns {number}
   * @private
   */
  _computeOverlapArea(a, b, gap = 0) {
    const halfGap = gap / 2;
    const ax1 = a.x - halfGap;
    const ay1 = a.y - halfGap;
    const ax2 = a.x + a.w + halfGap;
    const ay2 = a.y + a.h + halfGap;

    const bx1 = b.x - halfGap;
    const by1 = b.y - halfGap;
    const bx2 = b.x + b.w + halfGap;
    const by2 = b.y + b.h + halfGap;

    const ox = Math.max(0, Math.min(ax2, bx2) - Math.max(ax1, bx1));
    const oy = Math.max(0, Math.min(ay2, by2) - Math.max(ay1, by1));
    return ox * oy;
  }

  /**
   * Clean up global listeners if the window manager is torn down.
   */
  destroy() {
    this._exitExpose();
    this.closeSnapLayoutFlyout();
    this._hideSnapPreview();
    for (const timer of this._snapAnimTimers.values()) {
      clearTimeout(timer);
    }
    this._snapAnimTimers.clear();
    for (const timer of this._stageEnterTimers.values()) {
      clearTimeout(timer);
    }
    this._stageEnterTimers.clear();
    if (this._stageManagerActive) {
      this.toggleStageManager(false);
    }
    if (this._stageRailOwned && this._stageRailEl && this._stageRailEl.parentNode) {
      this._stageRailEl.parentNode.removeChild(this._stageRailEl);
      this._stageRailEl = null;
      this._stageRailOwned = false;
    }
    if (typeof window !== 'undefined') {
      window.removeEventListener('keydown', this._onKeyDown);
      window.removeEventListener('resize', this._onViewportResize);
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('pointerdown', this._onDocumentPointerDown, true);
    }
  }
}

/**
 * Factory helper to create and return a configured KiraWM instance.
 * @param {HTMLElement|string} [layerOrSelector='#window-layer']
 * @param {Object} [options]
 * @returns {KiraWM}
 */
export function createWindowManager(layerOrSelector = '#window-layer', options = {}) {
  return new KiraWM(layerOrSelector, options);
}

export default KiraWM;
