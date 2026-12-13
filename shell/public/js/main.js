import { KiraWM } from './wm.js';
import { initChrome } from './dock_topbar.js';
import { createHubApp } from './app_hub.js';
import { createTerminalApp } from './app_terminal.js';
import { createSysMonApp } from './app_sysmon.js';
import { createFilesApp } from './app_files.js';
import { createGamingApp } from './app_gaming.js';
import { createSettingsApp } from './app_settings.js';
import { createServicesApp } from './app_services.js';

/**
 * Lightweight fetch wrapper for the kira-shell bridge API.
 */
async function requestJSON(url, options = {}) {
  const { headers = {}, ...rest } = options;
  const response = await fetch(url, {
    ...rest,
    headers: {
      Accept: 'application/json',
      ...headers,
    },
  });

  const text = await response.text();
  let data = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }

  if (!response.ok) {
    const error = new Error(data?.error || `Request failed (${response.status}): ${url}`);
    error.status = response.status;
    error.payload = data;
    throw error;
  }

  return data;
}

export const api = {
  status() {
    return requestJSON('/api/status');
  },

  security() {
    return requestJSON('/api/security');
  },

  securityCaps() {
    return requestJSON('/api/security/caps');
  },

  securityAuditLog() {
    return requestJSON('/api/security/audit-log');
  },

  sandboxAudit() {
    return requestJSON('/api/sandbox-audit');
  },

  sandboxCheck(profile = 'strict') {
    return requestJSON('/api/sandbox-check?profile=' + encodeURIComponent(profile));
  },

  doctor() {
    return requestJSON('/api/doctor');
  },

  pkgManifest() {
    return requestJSON('/api/pkg-manifest');
  },

  pkgAudit() {
    return requestJSON('/api/pkg-audit');
  },

  health() {
    return requestJSON('/api/health');
  },

  services() {
    return requestJSON('/api/services');
  },

  supervisorUptime() {
    return requestJSON('/api/supervisor/uptime');
  },

  supervisorMetrics() {
    return requestJSON('/api/supervisor/metrics');
  },

  restartService(service) {
    const body =
      typeof service === 'object' && service !== null
        ? service
        : { service: String(service || '') };

    return requestJSON('/api/services/restart', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  },

  stopService(service) {
    const body =
      typeof service === 'object' && service !== null
        ? service
        : { service: String(service || '') };

    return requestJSON('/api/services/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  },

  startService(service) {
    const body =
      typeof service === 'object' && service !== null
        ? service
        : { service: String(service || '') };

    return requestJSON('/api/services/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  },

  gamingEnv() {
    return requestJSON('/api/gaming-env');
  },

  gamingReadiness() {
    return requestJSON('/api/gaming/readiness');
  },

  bootInitramfs() {
    return requestJSON('/api/boot/initramfs');
  },

  systemOverview: () => requestJSON('/api/system/overview'),

  bootPlan: () => requestJSON('/api/supervisor/boot-plan'),

  crashList: () => requestJSON('/api/crashes'),

  crashShow: (file) => requestJSON('/api/crashes/show?file=' + encodeURIComponent(file)),

  shaderCache() {
    return requestJSON('/api/shader-cache');
  },

  runPlan(target = '/system/bin/kira-init') {
    const cleanTarget = String(target || '/system/bin/kira-init').trim();
    const params = new URLSearchParams({ target: cleanTarget });
    return requestJSON(`/api/run-plan?${params.toString()}`);
  },

  ai(query = '') {
    const params = new URLSearchParams({ q: String(query) });
    return requestJSON(`/api/ai?${params.toString()}`);
  },

  aiTools() {
    return requestJSON('/api/ai/tools');
  },

  aiHealth() {
    return requestJSON('/api/ai/health');
  },

  termPosture: () => requestJSON('/api/terminal/posture'),

  aiIntent: ({ q, tool, context } = {}) =>
    requestJSON(
      '/api/ai?q=' +
        encodeURIComponent(tool ? (tool + (q ? ' ' + q : '')) : (q || '')) +
        (context ? '&ctx=' + encodeURIComponent(JSON.stringify(context)) : '')
    ),

  files(dir = '') {
    const params = new URLSearchParams({ dir: String(dir) });
    return requestJSON(`/api/files?${params.toString()}`);
  },

  inspect(filePath = 'build/kira-ai') {
    const params = new URLSearchParams({ path: String(filePath) });
    return requestJSON(`/api/inspect?${params.toString()}`);
  },

  exec(command, args = []) {
    const body =
      typeof command === 'object' && command !== null
        ? command
        : { cmd: String(command), args: Array.isArray(args) ? args : [] };

    return requestJSON('/api/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  },

  themeMtr() {
    return requestJSON('/api/theme/mtr', { cache: 'no-store' });
  },
};

function createKiraMTRController() {
  let snapshot = null;

  function applyCssProperties(data) {
    if (!data || typeof data !== 'object') return;
    const rootStyle = document.documentElement?.style;
    if (!rootStyle) return;

    const containers = [
      data.css_vars,
      data.cssVars,
      data.css_tokens,
      data.cssTokens,
      data.css_properties,
      data.cssProperties,
      data.properties,
      data.vars,
      data.tokens,
      data.css,
    ];

    for (const source of containers) {
      if (!source || typeof source !== 'object' || Array.isArray(source)) continue;
      for (const [key, value] of Object.entries(source)) {
        if (!key.startsWith('--')) continue;
        if (value === null || value === undefined || typeof value === 'object') continue;
        rootStyle.setProperty(key, String(value));
      }
    }

    for (const [key, value] of Object.entries(data)) {
      if (!key.startsWith('--')) continue;
      if (value === null || value === undefined || typeof value === 'object') continue;
      rootStyle.setProperty(key, String(value));
    }
  }

  return {
    async refresh() {
      const data = await api.themeMtr();
      if (!data || typeof data !== 'object') {
        return null;
      }

      applyCssProperties(data);

      if (data.epoch !== undefined && data.epoch !== null && document.documentElement) {
        document.documentElement.dataset.mtrEpoch = String(data.epoch);
      }

      snapshot = data;
      window.dispatchEvent(new CustomEvent('kira:mtr-updated', { detail: data }));
      return snapshot;
    },

    getSnapshot() {
      return snapshot;
    },
  };
}

export const KiraMTR = createKiraMTRController();
window.KiraMTR = KiraMTR;

function mountElementApp(factory, container, ctx) {
  if (!container) return;
  container.innerHTML = '';
  const el = factory(ctx?.api || api, ctx?.onNotify);
  if (el instanceof Node) {
    container.appendChild(el);
  }
}

/**
 * Balanced, zero-overlap 1920x1080 showcase layout geometry:
 * - Top bar safe zone: >= 44px (0..44px)
 * - Spotlight bar: ~52..98px
 * - Top row windows: y 124..528 (height 404, crisp breathing room below top bar & Spotlight)
 * - Vertical gap: 16px (528..544)
 * - Bottom row windows: y 544..948 (height 404, >= 98px..132px Dock safe clearance above bottom edge)
 * - Horizontal outer margins: 28px; center gutter: 20px (zero overlap)
 */
export const APP_SPECS = [
  {
    id: 'hub',
    title: 'KiraOS Universal Hub',
    icon: 'hub',
    pinned: true,
    keywords: ['hub', 'universal', 'launcher', 'apps', 'overview'],
    defaultBounds: { x: 28, y: 124, width: 912, height: 404 },
    mount: (container, ctx) => mountElementApp(createHubApp, container, ctx),
  },
  {
    id: 'terminal',
    title: 'KiraTerminal (Live)',
    icon: 'terminal',
    pinned: true,
    keywords: ['terminal', 'shell', 'console', 'cli', 'bash', 'kira-ctl'],
    defaultBounds: { x: 28, y: 544, width: 1032, height: 404 },
    mount: (container, ctx) => mountElementApp(createTerminalApp, container, ctx),
  },
  {
    id: 'sysmon',
    title: 'KiraSystemMonitor',
    icon: 'sysmon',
    pinned: true,
    keywords: ['sysmon', 'monitor', 'cpu', 'ram', 'memory', 'telemetry', 'metrics'],
    defaultBounds: { x: 1080, y: 544, width: 812, height: 404 },
    mount: (container, ctx) => mountElementApp(createSysMonApp, container, ctx),
  },
  {
    id: 'files',
    title: 'KiraFiles',
    icon: 'files',
    pinned: true,
    keywords: ['files', 'explorer', 'finder', 'folders', 'workspace'],
    defaultBounds: { x: 960, y: 124, width: 932, height: 404 },
    mount: (container, ctx) => mountElementApp(createFilesApp, container, ctx),
  },
  {
    id: 'gaming',
    title: 'KiraGameCenter',
    icon: 'gaming',
    pinned: true,
    keywords: ['gaming', 'games', 'vulkan', 'dx12', 'shader', 'fps'],
    defaultBounds: { x: 72, y: 148, width: 910, height: 780 },
    mount: (container, ctx) => mountElementApp(createGamingApp, container, ctx),
  },
  {
    id: 'settings',
    title: 'KiraSettings',
    icon: 'settings',
    pinned: true,
    keywords: ['settings', 'preferences', 'theme', 'display', 'audio', 'system'],
    defaultBounds: { x: 1002, y: 148, width: 846, height: 780 },
    mount: (container, ctx) => mountElementApp(createSettingsApp, container, ctx),
  },
  {
    id: 'services',
    title: 'KiraServices',
    icon: 'services',
    pinned: true,
    keywords: ['services', 'daemons', 'supervisor', 'kira-init', 'systemd'],
    defaultBounds: { x: 28, y: 544, width: 1032, height: 404 },
    mount: (container, ctx) => mountElementApp(createServicesApp, container, ctx),
  },
];

const APPS_VIEW_LAYOUT = [
  { id: 'settings', bounds: { x: 40, y: 124, width: 910, height: 404 } },
  { id: 'sysmon', bounds: { x: 970, y: 124, width: 910, height: 404 } },
  { id: 'services', bounds: { x: 40, y: 544, width: 910, height: 404 } },
  { id: 'gaming', bounds: { x: 970, y: 544, width: 910, height: 404 } },
];

/**
 * Lightweight fuzzy subsequence scorer for instant Spotlight ranking.
 * Rewards exact prefixes, word-boundary hits, and contiguous runs.
 */
function fuzzyScore(rawQuery, rawTarget) {
  const q = String(rawQuery || '').trim().toLowerCase();
  if (!q) return 1;
  const t = String(rawTarget || '').toLowerCase();
  if (!t) return 0;
  if (t === q) return 1000;
  if (t.startsWith(q)) return 850 - Math.min(200, t.length - q.length);

  const subIdx = t.indexOf(q);
  if (subIdx !== -1) {
    const atBoundary = subIdx === 0 || /[\s._:/(-]/.test(t[subIdx - 1]);
    return (atBoundary ? 680 : 540) - Math.min(120, subIdx * 4);
  }

  let qi = 0;
  let score = 0;
  let streak = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti += 1) {
    if (t[ti] === q[qi]) {
      streak += 1;
      const atBoundary = ti === 0 || /[\s._:/(-]/.test(t[ti - 1]);
      score += 18 + streak * 10 + (atBoundary ? 24 : 0);
      qi += 1;
    } else {
      streak = 0;
    }
  }
  return qi === q.length ? score : 0;
}

/**
 * Centered Liquid Glass Spotlight Overlay (Cmd+K / Ctrl+K / Alt+Space).
 * Provides instant keyboard navigation (ArrowUp/ArrowDown/Enter/Shift+Enter/Escape),
 * live fuzzy search across apps + system commands + KiraAI prompt handoff.
 */
function initSpotlightOverlay({ wm, openWindow }) {
  if (document.getElementById('kira-spotlight-overlay')) {
    return window.KiraSpotlightOverlay || null;
  }

  const overlay = document.createElement('div');
  overlay.id = 'kira-spotlight-overlay';
  overlay.className = 'w42-spotlight-overlay';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.setAttribute('aria-label', 'KiraOS Spotlight Search');
  overlay.setAttribute('aria-hidden', 'true');

  const modal = document.createElement('div');
  modal.className = 'w42-spotlight-modal';

  const inputRow = document.createElement('div');
  inputRow.className = 'w42-spotlight-input-row';

  const icon = document.createElement('span');
  icon.className = 'w42-spotlight-icon';
  icon.setAttribute('aria-hidden', 'true');
  icon.innerHTML =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>';

  const input = document.createElement('input');
  input.type = 'search';
  input.id = 'kira-spotlight-input';
  input.className = 'w42-spotlight-input';
  input.placeholder = 'Search apps, system commands, or ask KiraAI...';
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.setAttribute('role', 'combobox');
  input.setAttribute('aria-expanded', 'true');
  input.setAttribute('aria-controls', 'kira-spotlight-results');

  const shortcutPill = document.createElement('span');
  shortcutPill.className = 'w42-spotlight-kbd';
  shortcutPill.textContent = 'Esc';

  inputRow.appendChild(icon);
  inputRow.appendChild(input);
  inputRow.appendChild(shortcutPill);

  const resultsEl = document.createElement('div');
  resultsEl.id = 'kira-spotlight-results';
  resultsEl.className = 'w42-spotlight-results';
  resultsEl.setAttribute('role', 'listbox');

  const responseBox = document.createElement('div');
  responseBox.className = 'w42-spotlight-response';
  responseBox.hidden = true;

  const responseHead = document.createElement('div');
  responseHead.className = 'w42-spotlight-response-head';

  const responseBody = document.createElement('pre');
  responseBody.className = 'w42-spotlight-response-body';

  responseBox.appendChild(responseHead);
  responseBox.appendChild(responseBody);

  const footer = document.createElement('div');
  footer.className = 'w42-spotlight-footer';
  footer.innerHTML =
    '<span class="w42-spotlight-hints"><span class="w42-spotlight-kbd">↑↓</span> Navigate <span class="w42-spotlight-kbd">↵</span> Run <span class="w42-spotlight-kbd">⇧↵</span> Ask KiraAI</span><span>KiraOS v0.1.0-alpha</span>';

  modal.appendChild(inputRow);
  modal.appendChild(resultsEl);
  modal.appendChild(responseBox);
  modal.appendChild(footer);
  overlay.appendChild(modal);
  document.body.appendChild(overlay);

  let isOpen = false;
  let activeIndex = 0;
  let currentItems = [];
  let previousFocus = null;

  function showResponse(title, text) {
    responseHead.textContent = title;
    responseBody.textContent = text;
    responseBox.hidden = false;
  }

  function clearResponse() {
    responseBox.hidden = true;
    responseHead.textContent = '';
    responseBody.textContent = '';
  }

  async function runKiraAIPrompt(promptText) {
    const cleanPrompt = String(promptText || '').trim();
    if (!cleanPrompt) return;
    const t0 = performance.now();
    showResponse('KiraAI · Thinking...', `Querying KiraAI: "${cleanPrompt}"`);
    try {
      const res = await api.ai(cleanPrompt);
      const elapsed = Math.round(performance.now() - t0);
      const output =
        res?.response ||
        res?.answer ||
        res?.text ||
        res?.output ||
        res?.stdout ||
        JSON.stringify(res, null, 2);
      showResponse(`KiraAI · ${elapsed} ms`, String(output).trim() || 'Done.');
    } catch (err) {
      showResponse(
        'KiraAI · Offline Fallback',
        `Could not reach /api/ai (${err?.message || 'bridge offline'}). Prompt queued: "${cleanPrompt}"`
      );
    }
  }

  function buildSystemCommands() {
    return [
      {
        id: 'cmd-status',
        kind: 'cmd',
        tag: 'Command',
        title: 'System Status',
        subtitle: 'Live host CPU, RAM, kernel & Vulkan telemetry (/api/status)',
        keywords: ['status', 'cpu', 'ram', 'memory', 'kernel', 'vulkan', 'uptime', 'sys.status'],
        run: async () => {
          showResponse('System Status · Fetching...', 'Querying /api/status...');
          try {
            const s = await api.status();
            const parts = [
              `Release : ${s.release || 'KiraOS v0.1.0-alpha'}`,
              `Kernel  : ${s.kernel || 'Linux'}`,
              `CPUs    : ${s.cpus ?? 'n/a'}`,
              `RAM     : ${s.ram?.gib ? `${s.ram.gib} GiB` : 'n/a'}`,
              `Vulkan  : ${s.vulkan?.count ?? 0} ICD(s)${s.vulkan?.preferred ? ` (${s.vulkan.preferred})` : ''}`,
              `W^X     : ${s.wx?.status || 'UNKNOWN'}`,
            ];
            showResponse('System Status · Live (/api/status)', parts.join('\n'));
          } catch (err) {
            showResponse('System Status · Error', err?.message || 'Unable to query /api/status');
          }
        },
      },
      {
        id: 'cmd-security',
        kind: 'cmd',
        tag: 'Command',
        title: 'Security Audit',
        subtitle: 'Run live kernel & W^X hardening audit (/api/security)',
        keywords: ['security', 'audit', 'hardening', 'sandbox', 'wx', 'secgate'],
        run: async () => {
          showResponse('Security Audit · Running...', 'Querying /api/security...');
          try {
            const sec = await api.security();
            showResponse(
              `Security Audit · ${sec.summary || (sec.ok ? 'PASS' : 'CHECK')}`,
              sec.raw ? String(sec.raw).trim().slice(0, 1200) : JSON.stringify(sec, null, 2)
            );
          } catch (err) {
            showResponse('Security Audit · Error', err?.message || 'Unable to query /api/security');
          }
        },
      },
      {
        id: 'cmd-doctor',
        kind: 'cmd',
        tag: 'Command',
        title: 'System Doctor',
        subtitle: 'Run full KiraOS diagnostics (/api/doctor)',
        keywords: ['doctor', 'diagnostics', 'health', 'check', 'repair'],
        run: async () => {
          showResponse('System Doctor · Running...', 'Querying /api/doctor...');
          try {
            const doc = await api.doctor();
            showResponse(
              'System Doctor · Complete',
              doc.raw ? String(doc.raw).trim().slice(0, 1200) : JSON.stringify(doc, null, 2)
            );
          } catch (err) {
            showResponse('System Doctor · Error', err?.message || 'Unable to query /api/doctor');
          }
        },
      },
      {
        id: 'cmd-continuity',
        kind: 'cmd',
        tag: 'Command',
        title: 'Toggle Continuity HUD',
        subtitle: 'Open or close the live Continuity subsystem popover (Alt+I)',
        keywords: ['continuity', 'hud', 'island', 'telemetry', 'popover'],
        run: () => {
          close();
          if (window.KiraW45ContinuityHUD && typeof window.KiraW45ContinuityHUD.toggle === 'function') {
            window.KiraW45ContinuityHUD.toggle();
          }
        },
      },
      {
        id: 'cmd-mtr',
        kind: 'cmd',
        tag: 'Command',
        title: 'Refresh Theme Tokens (MTR)',
        subtitle: 'Reload dynamic CSS design tokens from /api/theme/mtr',
        keywords: ['theme', 'mtr', 'tokens', 'refresh', 'glass', 'aurora', 'obsidian', 'cobalt'],
        run: async () => {
          try {
            await KiraMTR.refresh();
            showResponse('Theme Tokens (MTR)', 'Refreshed dynamic theme tokens from /api/theme/mtr.');
          } catch (err) {
            showResponse('Theme Tokens (MTR)', err?.message || 'MTR endpoint unavailable.');
          }
        },
      },
      {
        id: 'cmd-theme-obsidian',
        kind: 'cmd',
        tag: 'Theme',
        title: 'Switch Theme: Obsidian',
        subtitle: 'Apply dark Obsidian glass theme',
        keywords: ['theme', 'obsidian', 'dark'],
        run: () => {
          document.documentElement.dataset.theme = 'obsidian';
          close();
        },
      },
      {
        id: 'cmd-theme-cobalt',
        kind: 'cmd',
        tag: 'Theme',
        title: 'Switch Theme: Cobalt',
        subtitle: 'Apply deep Cobalt glass theme',
        keywords: ['theme', 'cobalt', 'blue'],
        run: () => {
          document.documentElement.dataset.theme = 'cobalt';
          close();
        },
      },
      {
        id: 'cmd-theme-aurora',
        kind: 'cmd',
        tag: 'Theme',
        title: 'Switch Theme: Aurora (Default)',
        subtitle: 'Restore default Aurora glass theme',
        keywords: ['theme', 'aurora', 'default', 'reset'],
        run: () => {
          delete document.documentElement.dataset.theme;
          close();
        },
      },
    ];
  }

  const baseItems = [
    ...APP_SPECS.map((spec) => ({
      id: `app-${spec.id}`,
      kind: 'app',
      tag: 'App',
      title: spec.title,
      subtitle: `Open ${spec.title} window`,
      keywords: [spec.id, spec.title, ...(spec.keywords || [])],
      run: () => {
        openWindow(spec.id, spec.defaultBounds);
        close();
      },
    })),
    ...buildSystemCommands(),
  ];

  function computeMatches(query) {
    const trimmed = String(query || '').trim();
    const scored = [];

    for (const item of baseItems) {
      if (!trimmed) {
        scored.push({ item, score: item.kind === 'app' ? 500 : 300 });
        continue;
      }
      const haystack = [item.title, item.subtitle, ...(item.keywords || [])];
      let best = 0;
      for (const field of haystack) {
        const s = fuzzyScore(trimmed, field);
        if (s > best) best = s;
      }
      if (best > 0) {
        scored.push({ item, score: best });
      }
    }

    scored.sort((a, b) => b.score - a.score);
    const list = scored.slice(0, 9).map((entry) => entry.item);

    if (trimmed) {
      const aiItem = {
        id: 'ai-handoff',
        kind: 'ai',
        tag: 'KiraAI',
        title: `Ask KiraAI: "${trimmed}"`,
        subtitle: 'Send prompt directly to local KiraAI (/api/ai)',
        run: () => runKiraAIPrompt(trimmed),
      };
      if (list.length === 0) {
        list.push(aiItem);
      } else {
        list.push(aiItem);
      }
    }

    return list;
  }

  function updateSelection(nextIdx) {
    if (!currentItems.length) {
      activeIndex = 0;
      input.removeAttribute('aria-activedescendant');
      return;
    }
    const len = currentItems.length;
    activeIndex = ((nextIdx % len) + len) % len;
    const nodes = resultsEl.querySelectorAll('.w42-spotlight-item');
    nodes.forEach((node, idx) => {
      const selected = idx === activeIndex;
      node.classList.toggle('is-selected', selected);
      node.setAttribute('aria-selected', selected ? 'true' : 'false');
      if (selected) {
        input.setAttribute('aria-activedescendant', node.id);
        node.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  function renderResults(query) {
    currentItems = computeMatches(query);
    resultsEl.textContent = '';

    currentItems.forEach((item, idx) => {
      const row = document.createElement('div');
      row.id = `kira-sp-opt-${idx}`;
      row.className = 'w42-spotlight-item';
      row.setAttribute('role', 'option');
      row.setAttribute('aria-selected', idx === 0 ? 'true' : 'false');
      if (idx === 0) row.classList.add('is-selected');

      const main = document.createElement('div');
      main.className = 'w42-spotlight-item-main';

      const title = document.createElement('span');
      title.className = 'w42-spotlight-item-title';
      title.textContent = item.title;

      const sub = document.createElement('span');
      sub.className = 'w42-spotlight-item-sub';
      sub.textContent = item.subtitle;

      main.appendChild(title);
      main.appendChild(sub);

      const meta = document.createElement('div');
      meta.className = 'w42-spotlight-item-meta';

      const tag = document.createElement('span');
      tag.className =
        item.kind === 'ai'
          ? 'w42-spotlight-tag is-ai'
          : item.kind === 'cmd'
            ? 'w42-spotlight-tag is-cmd'
            : 'w42-spotlight-tag';
      tag.textContent = item.tag;

      meta.appendChild(tag);
      row.appendChild(main);
      row.appendChild(meta);

      row.addEventListener('mouseenter', () => updateSelection(idx));
      row.addEventListener('click', (ev) => {
        ev.preventDefault();
        item.run();
      });

      resultsEl.appendChild(row);
    });

    updateSelection(0);
  }

  function open(initialQuery = '') {
    if (isOpen) return;
    previousFocus = document.activeElement;
    isOpen = true;
    overlay.classList.add('is-open');
    overlay.dataset.open = 'true';
    overlay.setAttribute('aria-hidden', 'false');
    clearResponse();
    input.value = String(initialQuery || '');
    renderResults(input.value);
    requestAnimationFrame(() => {
      input.focus({ preventScroll: true });
      input.select();
    });
  }

  function close() {
    if (!isOpen) return;
    isOpen = false;
    overlay.classList.remove('is-open');
    overlay.dataset.open = 'false';
    overlay.setAttribute('aria-hidden', 'true');
    if (previousFocus && typeof previousFocus.focus === 'function') {
      try {
        previousFocus.focus({ preventScroll: true });
      } catch {
        // Ignore focus errors in headless environments
      }
    }
    previousFocus = null;
  }

  function toggle() {
    if (isOpen) {
      close();
    } else {
      open();
    }
  }

  input.addEventListener('input', () => {
    clearResponse();
    renderResults(input.value);
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      updateSelection(activeIndex + 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      updateSelection(activeIndex - 1);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (e.shiftKey && input.value.trim()) {
        runKiraAIPrompt(input.value.trim());
        return;
      }
      const selected = currentItems[activeIndex];
      if (selected && typeof selected.run === 'function') {
        selected.run();
      }
    } else if (e.key === 'Escape') {
      e.preventDefault();
      close();
    }
  });

  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) {
      close();
    }
  });

  window.addEventListener('keydown', (e) => {
    const isCmdOrCtrlK =
      (e.metaKey || e.ctrlKey) &&
      !e.altKey &&
      (e.key === 'k' || e.key === 'K' || e.code === 'KeyK');
    const isAltSpace =
      e.altKey && !e.ctrlKey && !e.metaKey && (e.code === 'Space' || e.key === ' ');

    if (isCmdOrCtrlK || isAltSpace) {
      e.preventDefault();
      toggle();
      return;
    }

    if (e.key === 'Escape' && isOpen) {
      e.preventDefault();
      close();
    }
  });

  const controller = Object.freeze({
    open,
    close,
    toggle,
    isOpen: () => isOpen,
    query: (q) => {
      open(q);
    },
  });

  window.KiraSpotlightOverlay = controller;
  return controller;
}

/**
 * Compute zero-overlap startup window bounds respecting >=44px topbar and >=92px Dock clearance.
 * Uses the exact balanced 1920x1080 showcase coordinates on >=1920x1080 viewports, and fits a
 * symmetric zero-overlap 2x2 grid inside wm.getWorkarea() on smaller viewports.
 */
function resolveStartupLayout(entries, wm) {
  const vw = typeof window !== 'undefined' ? window.innerWidth : 1920;
  const vh = typeof window !== 'undefined' ? window.innerHeight : 1080;
  if (vw >= 1920 && vh >= 1080) {
    return entries;
  }
  const workarea = typeof wm?.getWorkarea === 'function'
    ? wm.getWorkarea()
    : { x: 0, y: 44, w: vw, h: Math.max(400, vh - 44 - 108) };
  const padX = 20;
  const padTop = Math.max(workarea.y + 12, 56);
  const padBottom = 16;
  const gapX = 16;
  const gapY = 16;
  const availW = Math.max(660, workarea.w - padX * 2);
  const availH = Math.max(420, workarea.y + workarea.h - padTop - padBottom);
  const colW = Math.floor((availW - gapX) / 2);
  const rowH = Math.floor((availH - gapY) / 2);

  return entries.map((entry, idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    const x = workarea.x + padX + col * (colW + gapX);
    const y = padTop + row * (rowH + gapY);
    const width = col === 1 ? Math.max(320, workarea.x + workarea.w - padX - x) : colW;
    const height = row === 1 ? Math.max(200, workarea.y + workarea.h - padBottom - y) : rowH;
    return {
      id: entry.id,
      bounds: { x, y, width, height },
    };
  });
}

async function bootstrap() {
  window.__KIRA_SHELL_READY = false;
  window.__KIRA_API = api;

  const requestedTheme = String(
    window.__KIRA_THEME || new URLSearchParams(location.search).get('theme') || ''
  )
    .trim()
    .toLowerCase();
  const requestedAccent = String(
    window.__KIRA_ACCENT || new URLSearchParams(location.search).get('accent') || ''
  )
    .trim()
    .toLowerCase();
  const requestedWallpaper = String(
    window.__KIRA_WALLPAPER || new URLSearchParams(location.search).get('wallpaper') || ''
  )
    .trim()
    .toLowerCase();
  if (requestedWallpaper) {
    document.documentElement.dataset.wallpaper = requestedWallpaper;
  }
  if (requestedAccent) {
    document.documentElement.dataset.accent = requestedAccent;
    if (window.KiraTheme && typeof window.KiraTheme.setAccent === 'function') {
      window.KiraTheme.setAccent(requestedAccent);
    }
  }
  if (requestedTheme === 'light' || requestedTheme === 'daylight') {
    document.documentElement.dataset.theme = 'light';
    document.documentElement.dataset.accent = requestedAccent || 'blue';
    if (window.KiraTheme && typeof window.KiraTheme.setTheme === 'function') {
      window.KiraTheme.setTheme('light');
      if (typeof window.KiraTheme.setAccent === 'function') window.KiraTheme.setAccent(requestedAccent || 'blue');
    }
  } else if (requestedTheme === 'colorful' || requestedTheme === 'vibrant') {
    document.documentElement.dataset.theme = 'colorful';
    document.documentElement.dataset.accent = 'rose';
    if (window.KiraTheme && typeof window.KiraTheme.setTheme === 'function') {
      window.KiraTheme.setTheme('colorful');
      if (typeof window.KiraTheme.setAccent === 'function') window.KiraTheme.setAccent('rose');
    }
  } else if (requestedTheme === 'obsidian' || requestedTheme === 'cobalt') {
    document.documentElement.dataset.theme = requestedTheme;
  } else if (requestedTheme === 'aurora') {
    delete document.documentElement.dataset.theme;
  }

  window.KiraMTR.refresh().catch(() => {});

  const windowLayer = document.getElementById('window-layer');
  const wm = new KiraWM(windowLayer, { api });
  window.__KIRA_WM = wm;

  for (const spec of APP_SPECS) {
    const appDef = {
      id: spec.id,
      title: spec.title,
      icon: spec.icon,
      pinned: spec.pinned,
      defaultBounds: spec.defaultBounds,
      x: spec.defaultBounds.x,
      y: spec.defaultBounds.y,
      w: spec.defaultBounds.width,
      h: spec.defaultBounds.height,
      width: spec.defaultBounds.width,
      height: spec.defaultBounds.height,
      mount: (container, ctx) => spec.mount(container, { api, wm, ...(ctx || {}) }),
      render: (container, ctx) => spec.mount(container, { api, wm, ...(ctx || {}) }),
    };

    if (typeof wm.registerApp === 'function') {
      wm.registerApp(appDef);
    } else if (typeof wm.register === 'function') {
      wm.register(spec.id, appDef);
    }
  }

  const [
    statusResult,
    securityResult,
    securityCapsResult,
    sandboxAuditResult,
    sandboxCheckResult,
    doctorResult,
    pkgManifestResult,
    pkgAuditResult,
    aiHealthResult,
    aiToolsResult,
    supervisorUptimeResult,
    supervisorMetricsResult,
    gamingReadinessResult,
    bootInitramfsResult,
    systemOverviewResult,
    bootPlanResult,
    crashListResult,
  ] = await Promise.allSettled([
    api.status(),
    api.security(),
    api.securityCaps().catch(() => null),
    api.sandboxAudit(),
    api.sandboxCheck().catch(() => null),
    api.doctor().catch(() => null),
    api.pkgManifest().catch(() => null),
    api.pkgAudit().catch(() => null),
    api.aiHealth().catch(() => null),
    api.aiTools().catch(() => null),
    api.supervisorUptime().catch(() => null),
    api.supervisorMetrics().catch(() => null),
    api.gamingReadiness().catch(() => null),
    api.bootInitramfs().catch(() => null),
    api.systemOverview().catch(() => null),
    api.bootPlan().catch(() => null),
    api.crashList().catch(() => null),
  ]);

  const initialData = {
    status: statusResult.status === 'fulfilled' ? statusResult.value : null,
    security: securityResult.status === 'fulfilled' ? securityResult.value : null,
    securityCaps:
      securityCapsResult.status === 'fulfilled' ? securityCapsResult.value : null,
    sandboxAudit:
      sandboxAuditResult.status === 'fulfilled' ? sandboxAuditResult.value : null,
    sandboxCheck:
      sandboxCheckResult.status === 'fulfilled' ? sandboxCheckResult.value : null,
    doctor: doctorResult.status === 'fulfilled' ? doctorResult.value : null,
    pkgManifest:
      pkgManifestResult.status === 'fulfilled' ? pkgManifestResult.value : null,
    pkgAudit: pkgAuditResult.status === 'fulfilled' ? pkgAuditResult.value : null,
    aiHealth: aiHealthResult.status === 'fulfilled' ? aiHealthResult.value : null,
    aiTools: aiToolsResult.status === 'fulfilled' ? aiToolsResult.value : null,
    supervisorUptime:
      supervisorUptimeResult.status === 'fulfilled'
        ? supervisorUptimeResult.value
        : null,
    supervisorMetrics:
      supervisorMetricsResult.status === 'fulfilled'
        ? supervisorMetricsResult.value
        : null,
    gamingReadiness:
      gamingReadinessResult.status === 'fulfilled'
        ? gamingReadinessResult.value
        : null,
    bootInitramfs:
      bootInitramfsResult.status === 'fulfilled' ? bootInitramfsResult.value : null,
    systemOverview:
      systemOverviewResult.status === 'fulfilled' ? systemOverviewResult.value : null,
    bootPlan: bootPlanResult.status === 'fulfilled' ? bootPlanResult.value : null,
    crashList: crashListResult.status === 'fulfilled' ? crashListResult.value : null,
  };
  window.__KIRA_INITIAL_DATA = initialData;

  const chromeInit = initChrome({
    wm,
    api,
    apps: APP_SPECS,
    initialData,
    containers: {
      desktop: document.getElementById('desktop'),
      topbar: document.getElementById('topbar'),
      spotlight: document.getElementById('spotlight-bar'),
      controlCenter: document.getElementById('control-center'),
      dock: document.getElementById('dock-wrap'),
    },
  });
  if (chromeInit && typeof chromeInit.then === 'function') {
    await chromeInit;
  }

  const openWindow = (id, bounds) => {
    if (typeof wm.open === 'function') {
      return wm.open(id, { ...bounds, initialData });
    }
    if (typeof wm.createWindow === 'function') {
      return wm.createWindow({
        id,
        title: APP_SPECS.find((a) => a.id === id)?.title || id,
        x: bounds.x,
        y: bounds.y,
        w: bounds.width,
        h: bounds.height,
      });
    }
    return null;
  };

  initSpotlightOverlay({ wm, openWindow });

  window.addEventListener('keydown', (e) => {
    if (!e.altKey || e.ctrlKey || e.metaKey) return;
    let targetId = null;
    if (e.key === '5' || e.code === 'Digit5') {
      targetId = 'gaming';
    } else if (e.key === '6' || e.code === 'Digit6') {
      targetId = 'settings';
    } else if (e.key === '7' || e.code === 'Digit7') {
      targetId = 'services';
    }
    if (!targetId) return;
    const spec = APP_SPECS.find((a) => a.id === targetId);
    if (!spec) return;
    e.preventDefault();
    openWindow(spec.id, spec.defaultBounds);
  });

  const isAppsView =
    window.__KIRA_VIEW === 'apps' ||
    new URLSearchParams(location.search).get('view') === 'apps';

  const defaultStartupEntries = [
    { id: 'files', bounds: { x: 88, y: 92, width: 820, height: 740 } },
    { id: 'settings', bounds: { x: 956, y: 118, width: 876, height: 760 } },
  ];
  const startupLayout = resolveStartupLayout(
    isAppsView ? APPS_VIEW_LAYOUT : defaultStartupEntries,
    wm
  );
  await Promise.allSettled(
    startupLayout.map(({ id, bounds }) => openWindow(id, bounds))
  );

  if (window.KiraStageManager && typeof window.KiraStageManager.refreshRail === 'function') {
    window.KiraStageManager.refreshRail();
  }

  window.__KIRA_SHELL_READY = true;
  window.dispatchEvent(
    new CustomEvent('kira:shell-ready', {
      detail: { initialData, view: isAppsView ? 'apps' : 'default' },
    })
  );
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    bootstrap().catch((err) => {
      console.error('[kira-shell] Bootstrap failed:', err);
      window.__KIRA_SHELL_ERROR = String(err?.message || err);
    });
  });
} else {
  bootstrap().catch((err) => {
    console.error('[kira-shell] Bootstrap failed:', err);
    window.__KIRA_SHELL_ERROR = String(err?.message || err);
  });
}
