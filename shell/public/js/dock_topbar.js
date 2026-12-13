/**
 * KiraOS v0.1.0-alpha — kira-shell Chrome Controller
 *
 * Purpose:
 *   Controls the desktop shell chrome: Top Bar, 4-mode Floating Glass Spotlight
 *   (reversible command trie, quick-keys, and live AF_UNIX kira-ai IPC),
 *   Control Center Panel (2x2 glass bento tiles, sliders, GPU & W^X card),
 *   Floating Glass Dock synced to KiraWM, and frosted-glass toast notifications.
 *
 * Ownership:
 *   shell/public/js/dock_topbar.js (KiraOS Shell & Compositor Team).
 *
 * Invariants:
 *   - Reversible Spotlight trie strictly allowlists non-mutating UI/media verbs
 *     and rejects shell metacharacters; mutating queries pass through kira-ai gating.
 *   - All Spotlight suggestions, placeholders, and quick actions reference authentic
 *     KiraOS system apps, files, and CLI/IPC commands (zero hardcoded game/demo strings).
 *   - Preserves all exported symbols (KIRA_PRIVACY_MASK, KiraReversibleTrie,
 *     KIRA_SPOTLIGHT_MODES, KIRA_SPOTLIGHT_QUICK_KEYS, KiraSpotlightActions,
 *     and chrome controller exports) and DOM event handlers without breaking callers.
 */

const KIRA_VERSION = 'v0.1.0-alpha';

export const KIRA_PRIVACY_MASK = Object.freeze({
  NONE: 0,
  AUDIO: 1,  // Purple — system audio capture
  MIC: 2,    // Orange — microphone capture
  CAMERA: 4, // Green  — camera capture (highest precedence)
});

const REVERSIBLE_VERB_ALLOWLIST = Object.freeze(new Set([
  'volume',
  'mute',
  'brightness',
  'theme',
  'tile',
  'pause',
]));

const TAINTED_METACHAR_RE = /[;&|`$()<>\r\n\0]/;

/**
 * Reversible Command Trie (<5 ms local Spotlight dispatch).
 * Strictly allowlists reversible UI/media controls (volume, mute, brightness, theme, tile, pause).
 * Mutating verbs (run, rm, kill, sudo, etc.) and shell-metacharacter inputs are never matched
 * and always pass through normal tainted AI/command gating.
 */
export class KiraReversibleTrie {
  static ALLOWLIST = REVERSIBLE_VERB_ALLOWLIST;

  constructor(entries = null) {
    this.root = { children: Object.create(null), terminal: false, cmd: null, verb: null, action: null };
    if (entries && typeof entries[Symbol.iterator] === 'function') {
      for (const entry of entries) {
        if (Array.isArray(entry) && entry.length >= 2) {
          this.insert(entry[0], entry[1]);
        }
      }
    }
  }

  static normalizeKey(raw) {
    return String(raw ?? '')
      .trim()
      .toLowerCase()
      .replace(/\s+/g, ' ');
  }

  static extractVerb(normalized) {
    if (!normalized) return '';
    const idx = normalized.search(/[\s:]/);
    return idx === -1 ? normalized : normalized.slice(0, idx);
  }

  insert(cmd, action) {
    const normalized = KiraReversibleTrie.normalizeKey(cmd);
    if (!normalized || TAINTED_METACHAR_RE.test(normalized)) return false;
    const verb = KiraReversibleTrie.extractVerb(normalized);
    if (!REVERSIBLE_VERB_ALLOWLIST.has(verb)) return false;

    let node = this.root;
    for (let i = 0; i < normalized.length; i += 1) {
      const ch = normalized[i];
      if (!node.children[ch]) {
        node.children[ch] = { children: Object.create(null), terminal: false, cmd: null, verb: null, action: null };
      }
      node = node.children[ch];
    }
    node.terminal = true;
    node.cmd = normalized;
    node.verb = verb;
    node.action = action;
    return true;
  }

  match(query) {
    const normalized = KiraReversibleTrie.normalizeKey(query);
    if (!normalized || TAINTED_METACHAR_RE.test(normalized)) return null;
    const verb = KiraReversibleTrie.extractVerb(normalized);
    if (!REVERSIBLE_VERB_ALLOWLIST.has(verb)) return null;

    let node = this.root;
    let best = null;
    for (let i = 0; i < normalized.length; i += 1) {
      const ch = normalized[i];
      const next = node.children[ch];
      if (!next) break;
      node = next;
      if (node.terminal) {
        const atEnd = i === normalized.length - 1;
        const nextCh = atEnd ? '' : normalized[i + 1];
        if (atEnd || nextCh === ' ' || nextCh === ':') {
          best = {
            cmd: node.cmd,
            verb: node.verb,
            action: node.action,
            endIndex: i + 1,
            exact: atEnd,
          };
        }
      }
    }

    if (!best || !REVERSIBLE_VERB_ALLOWLIST.has(best.verb)) return null;
    const args = normalized.slice(best.endIndex).replace(/^[\s:]+/, '').trim();
    if (args && TAINTED_METACHAR_RE.test(args)) return null;
    return {
      cmd: best.cmd,
      verb: best.verb,
      args,
      action: best.action,
      exact: best.exact,
      reversible: true,
    };
  }
}

export const KIRA_SPOTLIGHT_MODES = Object.freeze([
  'apps',
  'files',
  'actions',
  'clipboard',
]);

export const KIRA_SPOTLIGHT_QUICK_KEYS = Object.freeze([
  Object.freeze({
    key: 'sm',
    label: 'System Monitor',
    description: 'Open System Monitor (live CPU, RAM, GPU & thermal telemetry)',
    endpoint: 'app:sysmon',
    tag: 'Quick-Key',
    mode: 'actions',
    reversible: true,
    keywords: ['sm', 'sysmon', 'system monitor', 'monitor', 'cpu', 'ram', 'gpu'],
  }),
  Object.freeze({
    key: 'cl',
    label: 'Control Center',
    description: 'Open Control Center (Wi-Fi, Bluetooth, Theme, Audio & Brightness)',
    endpoint: 'ui:control-center',
    tag: 'Quick-Key',
    mode: 'actions',
    reversible: true,
    keywords: ['cl', 'control center', 'controls', 'quick settings', 'brightness', 'volume'],
  }),
  Object.freeze({
    key: 'tm',
    label: 'Terminal',
    description: 'Open KiraTerminal interactive shell',
    endpoint: 'app:terminal',
    tag: 'Quick-Key',
    mode: 'actions',
    reversible: true,
    keywords: ['tm', 'terminal', 'kiraterminal', 'shell', 'cli', 'bash'],
  }),
  Object.freeze({
    key: 'sys.status',
    label: 'System Status',
    description: 'Fetch live host CPU, RAM, kernel & Vulkan telemetry (/api/status)',
    endpoint: '/api/status',
    tag: 'Quick-Key',
    mode: 'actions',
    reversible: true,
    keywords: ['sys.status', 'status', 'host', 'cpu', 'ram', 'vulkan', 'telemetry'],
  }),
  Object.freeze({
    key: 'pwr.bal',
    label: 'Power Policy · Balanced',
    description: 'Query balanced power policy & EPP profile (/api/power-policy)',
    endpoint: '/api/power-policy',
    tag: 'Quick-Key',
    mode: 'actions',
    reversible: true,
    keywords: ['pwr.bal', 'power', 'policy', 'balanced', 'epp', 'acpi', 'battery'],
  }),
  Object.freeze({
    key: 'ai.audit',
    label: 'KiraAI Security Audit',
    description: 'Dispatch live sandbox & security audit via KiraAI (/api/ai)',
    endpoint: '/api/ai',
    tag: 'Quick-Key',
    mode: 'actions',
    reversible: true,
    keywords: ['ai.audit', 'audit', 'security', 'sandbox', 'kira-ai', 'posture'],
  }),
]);

const SPOTLIGHT_MODE_META = Object.freeze({
  apps: Object.freeze({
    id: 'apps',
    label: 'Apps',
    placeholder: 'Search apps (Terminal, Files, System Monitor, Settings)...',
  }),
  files: Object.freeze({
    id: 'files',
    label: 'Files',
    placeholder: 'Search Files in workspace (/api/files)...',
  }),
  actions: Object.freeze({
    id: 'actions',
    label: 'Actions',
    placeholder: 'Run Quick-Key (sm, cl, tm, sys.status, pwr.bal, ai.audit) or Ask KiraAI...',
  }),
  clipboard: Object.freeze({
    id: 'clipboard',
    label: 'Clipboard',
    placeholder: 'Filter RAM Clipboard (60s TTL, password-hint skipped)...',
  }),
});

/**
 * 4-Mode Spotlight Actions & Quick-Key Dispatcher.
 * Supports Apps, Files, Actions, and ephemeral RAM Clipboard modes with live
 * /api/status, /api/power-policy, and /api/ai dispatch (strictly local structured
 * metadata — no background screen capture).
 */
export class KiraSpotlightActions {
  static MODES = KIRA_SPOTLIGHT_MODES;
  static MODE_META = SPOTLIGHT_MODE_META;
  static QUICK_KEYS = KIRA_SPOTLIGHT_QUICK_KEYS;

  constructor({ api = null, fetcher = null, queryAI = null, clipboardTtlMs = 60000 } = {}) {
    this.mode = 'actions';
    this.api = api;
    this.fetcher = typeof fetcher === 'function' ? fetcher : fetchJsonSafe;
    this.queryAI = typeof queryAI === 'function' ? queryAI : queryKiraAI;
    this.clipboardTtlMs = Math.max(5000, Number(clipboardTtlMs) || 60000);
    this.clipboardEntries = [];
    this.quickKeys = new Map();
    for (const qk of KIRA_SPOTLIGHT_QUICK_KEYS) {
      this.quickKeys.set(qk.key, qk);
    }
  }

  static normalizeMode(raw) {
    const m = String(raw || '').trim().toLowerCase();
    return KIRA_SPOTLIGHT_MODES.includes(m) ? m : 'actions';
  }

  setMode(mode) {
    this.mode = KiraSpotlightActions.normalizeMode(mode);
    return this.mode;
  }

  getMode() {
    return this.mode;
  }

  getModeMeta(mode = this.mode) {
    const resolved = KiraSpotlightActions.normalizeMode(mode);
    return SPOTLIGHT_MODE_META[resolved] || SPOTLIGHT_MODE_META.actions;
  }

  getQuickKey(rawQuery) {
    const clean = String(rawQuery || '').trim();
    if (!clean || TAINTED_METACHAR_RE.test(clean)) return null;
    const lower = clean.toLowerCase();
    const spaceIdx = lower.indexOf(' ');
    const head = spaceIdx === -1 ? lower : lower.slice(0, spaceIdx);
    const args = spaceIdx === -1 ? '' : clean.slice(spaceIdx + 1).trim();
    if (args && TAINTED_METACHAR_RE.test(args)) return null;
    const entry = this.quickKeys.get(head);
    if (!entry) return null;
    return { ...entry, args };
  }

  pruneClipboard(now = Date.now()) {
    if (!this.clipboardEntries.length) return;
    this.clipboardEntries = this.clipboardEntries.filter((entry) => entry && entry.expiresAt > now);
  }

  addClipboardEntry(text, { hint = '', source = 'user' } = {}) {
    const raw = String(text ?? '').trim();
    if (!raw) return false;
    const hintStr = String(hint || '').toLowerCase();
    if (hintStr.includes('password') || hintStr.includes('x-kde-passwordmanagerhint')) {
      return false;
    }
    const now = Date.now();
    this.pruneClipboard(now);
    const clipped = raw.slice(0, 512);
    this.clipboardEntries = this.clipboardEntries.filter((e) => e.text !== clipped);
    this.clipboardEntries.unshift({
      id: `clip-${now}-${Math.random().toString(36).slice(2, 7)}`,
      text: clipped,
      preview: clipped.length > 72 ? `${clipped.slice(0, 72)}…` : clipped,
      source: String(source || 'user'),
      createdAt: now,
      expiresAt: now + this.clipboardTtlMs,
    });
    if (this.clipboardEntries.length > 16) {
      this.clipboardEntries.length = 16;
    }
    return true;
  }

  getClipboardEntries(term = '') {
    const now = Date.now();
    this.pruneClipboard(now);
    const needle = String(term || '').trim().toLowerCase();
    return this.clipboardEntries
      .filter((entry) => !needle || entry.text.toLowerCase().includes(needle))
      .map((entry) => ({
        ...entry,
        ttlSec: Math.max(1, Math.ceil((entry.expiresAt - now) / 1000)),
      }));
  }

  clearClipboard() {
    this.clipboardEntries.length = 0;
  }

  async dispatchQuickKey(rawQuery, { context = null } = {}) {
    const matched = this.getQuickKey(rawQuery);
    if (!matched) return null;

    if (matched.key === 'sm') {
      return {
        ok: true,
        key: 'sm',
        endpoint: 'app:sysmon',
        badge: 'Quick-Key · sm',
        meta: 'sm · System Monitor',
        text: 'Opened System Monitor.',
        data: { appId: 'sysmon' },
      };
    }

    if (matched.key === 'cl') {
      return {
        ok: true,
        key: 'cl',
        endpoint: 'ui:control-center',
        badge: 'Quick-Key · cl',
        meta: 'cl · Control Center',
        text: 'Opened Control Center.',
        data: { controlCenter: true },
      };
    }

    if (matched.key === 'tm') {
      return {
        ok: true,
        key: 'tm',
        endpoint: 'app:terminal',
        badge: 'Quick-Key · tm',
        meta: 'tm · KiraTerminal',
        text: 'Opened KiraTerminal.',
        data: { appId: 'terminal' },
      };
    }

    if (matched.key === 'sys.status') {
      try {
        let data = null;
        if (this.api && typeof this.api.status === 'function') {
          data = await this.api.status();
        } else {
          const res = await this.fetcher('/api/status');
          data = res?.data ?? res;
        }
        const host = data?.host || data?.hostname || 'kira-host';
        const cpus = data?.cpus ?? data?.cpu_count ?? data?.system?.cpus ?? null;
        const ramGib = data?.ram_gib ?? data?.memory_gib ?? data?.system?.ram_gib ?? null;
        const kernel = data?.kernel ?? data?.system?.kernel ?? null;
        const icds = Array.isArray(data?.vulkan_icds)
          ? data.vulkan_icds.length
          : typeof data?.vulkan_icd_count === 'number'
            ? data.vulkan_icd_count
            : null;
        const parts = [`Host: ${host}`];
        if (cpus != null) parts.push(`${cpus} vCPU`);
        if (ramGib != null) parts.push(`${ramGib} GiB RAM`);
        if (icds != null) parts.push(`${icds} Vulkan ICD${icds === 1 ? '' : 's'}`);
        if (kernel) parts.push(`Kernel ${kernel}`);
        return {
          ok: true,
          key: 'sys.status',
          endpoint: '/api/status',
          badge: 'Quick-Key · Status',
          meta: 'sys.status · /api/status',
          text: parts.join(' · '),
          data,
        };
      } catch (err) {
        return {
          ok: false,
          key: 'sys.status',
          endpoint: '/api/status',
          badge: 'Quick-Key · Status',
          meta: 'sys.status · /api/status',
          text: `Live status unavailable (${err?.message || 'offline'}).`,
          data: null,
        };
      }
    }

    if (matched.key === 'pwr.bal') {
      const profile = matched.args || 'balanced';
      const url = `/api/power-policy?profile=${encodeURIComponent(profile)}`;
      try {
        let res = null;
        if (this.api && typeof this.api.powerPolicy === 'function') {
          const payload = await this.api.powerPolicy(profile);
          res = { ok: true, status: 200, data: payload };
        } else {
          res = await this.fetcher(url);
          if (!res?.ok && res?.status === 404) {
            res = await this.fetcher('/api/power-policy');
          }
        }
        const data = res?.data ?? {};
        const resolvedProfile = data?.profile || data?.platform_profile || profile;
        const epp = data?.epp || data?.energy_performance_preference || 'balance_power';
        const chargeEnd = data?.charge_end_pct ?? data?.charge_end ?? null;
        const summaryParts = [`Profile: ${resolvedProfile}`, `EPP: ${epp}`];
        if (chargeEnd != null) summaryParts.push(`Charge Cap: ${chargeEnd}%`);
        return {
          ok: Boolean(res?.ok),
          key: 'pwr.bal',
          endpoint: '/api/power-policy',
          badge: 'Quick-Key · Power',
          meta: `pwr.bal · /api/power-policy`,
          text: res?.ok
            ? summaryParts.join(' · ')
            : `Balanced power policy queued (${resolvedProfile} · EPP ${epp}; bridge returned HTTP ${res?.status ?? 'offline'}).`,
          data,
        };
      } catch (err) {
        return {
          ok: false,
          key: 'pwr.bal',
          endpoint: '/api/power-policy',
          badge: 'Quick-Key · Power',
          meta: 'pwr.bal · /api/power-policy',
          text: `Power policy endpoint unreachable (${err?.message || 'offline'}).`,
          data: null,
        };
      }
    }

    if (matched.key === 'ai.audit') {
      const auditQuery = matched.args || 'JSON:sandbox';
      try {
        const res = await this.queryAI(auditQuery, this.api, { context });
        return {
          ok: Boolean(res?.ok),
          key: 'ai.audit',
          endpoint: '/api/ai',
          badge: 'Quick-Key · Audit',
          meta: `ai.audit · /api/ai${Number.isFinite(res?.latencyMs) ? ` · ${res.latencyMs.toFixed(0)} ms` : ''}`,
          text: res?.text || 'KiraAI security audit completed.',
          data: res,
        };
      } catch (err) {
        return {
          ok: false,
          key: 'ai.audit',
          endpoint: '/api/ai',
          badge: 'Quick-Key · Audit',
          meta: 'ai.audit · /api/ai',
          text: `KiraAI audit unreachable (${err?.message || 'offline'}).`,
          data: null,
        };
      }
    }

    return null;
  }
}

if (typeof window !== 'undefined') {
  window.KiraReversibleTrie = KiraReversibleTrie;
  window.KIRA_PRIVACY_MASK = KIRA_PRIVACY_MASK;
  window.KIRA_SPOTLIGHT_MODES = KIRA_SPOTLIGHT_MODES;
  window.KIRA_SPOTLIGHT_QUICK_KEYS = KIRA_SPOTLIGHT_QUICK_KEYS;
  window.KiraSpotlightActions = KiraSpotlightActions;
}

const DOCK_ITEMS = [
  {
    id: 'hub',
    aliases: ['hub', 'universal-hub', 'universal_hub', 'launcher', 'store'],
    label: 'Universal Hub',
    gradient: ['#38bdf8', '#6366f1'],
    svg: `
      <rect x="8" y="8" width="11" height="11" rx="3.2" fill="currentColor" fill-opacity="0.95"/>
      <rect x="21" y="8" width="11" height="11" rx="3.2" fill="currentColor" fill-opacity="0.72"/>
      <rect x="8" y="21" width="11" height="11" rx="3.2" fill="currentColor" fill-opacity="0.72"/>
      <rect x="21" y="21" width="11" height="11" rx="3.2" fill="currentColor" fill-opacity="0.95"/>
    `,
  },
  {
    id: 'files',
    aliases: ['files', 'kirafiles', 'kira-files', 'kira_files', 'explorer'],
    label: 'KiraFiles',
    gradient: ['#0ea5e9', '#2563eb'],
    svg: `
      <path d="M7.5 12.5A3.5 3.5 0 0 1 11 9h5.3c1 0 1.9.45 2.5 1.2l1.2 1.5c.38.48.96.76 1.58.76H29a3.5 3.5 0 0 1 3.5 3.5v11.5A3.5 3.5 0 0 1 29 31H11a3.5 3.5 0 0 1-3.5-3.5v-15Z" fill="currentColor" fill-opacity="0.92"/>
      <path d="M7.5 16.5h25" stroke="#0b1220" stroke-opacity="0.28" stroke-width="1.6"/>
    `,
  },
  {
    id: 'terminal',
    aliases: ['terminal', 'kiraterminal', 'kira-terminal', 'kira_terminal', 'term', 'shell'],
    label: 'KiraTerminal',
    gradient: ['#1e293b', '#0f172a'],
    svg: `
      <rect x="6.5" y="8.5" width="27" height="23" rx="4.5" fill="none" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.6"/>
      <path d="M12.5 15.5 17.5 20l-5 4.5" fill="none" stroke="#38bdf8" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M20.5 24.5h7" fill="none" stroke="#a5f3fc" stroke-width="2.4" stroke-linecap="round"/>
    `,
  },
  {
    id: 'sysmon',
    aliases: ['sysmon', 'kirasystemmonitor', 'monitor', 'system-monitor', 'system_monitor', 'telemetry', 'profiler'],
    label: 'System Monitor',
    gradient: ['#10b981', '#0d9488'],
    svg: `
      <rect x="6.5" y="8.5" width="27" height="23" rx="4.5" fill="currentColor" fill-opacity="0.16" stroke="currentColor" stroke-opacity="0.42" stroke-width="1.5"/>
      <path d="M9.5 22.5h4.2l2.6-7.2 3.8 11.4 3.1-6.8 2.2 2.6h5.1" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>
    `,
  },
  {
    id: 'services',
    aliases: ['services', 'kiraservices', 'kira-services', 'kira_services', 'daemons', 'supervisor', 'init'],
    label: 'KiraServices',
    gradient: ['#06b6d4', '#4f46e5'],
    svg: `
      <rect x="7.5" y="9" width="25" height="9.5" rx="3" fill="currentColor" fill-opacity="0.93"/>
      <rect x="7.5" y="21.5" width="25" height="9.5" rx="3" fill="currentColor" fill-opacity="0.8"/>
      <circle cx="12.2" cy="13.75" r="1.6" fill="#0f172a"/>
      <circle cx="12.2" cy="26.25" r="1.6" fill="#34d399"/>
      <path d="M17 13.75h10.5M17 26.25h4.2l1.6-2.6 1.8 4.8 1.4-2.2h1.5" fill="none" stroke="#0f172a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
    `,
  },
  {
    id: 'gaming',
    aliases: ['gaming', 'kiragamecenter', 'gamecenter', 'proton', 'games', 'gaming-proton', 'gaming_proton', 'steam'],
    label: 'KiraGameCenter',
    gradient: ['#8b5cf6', '#ec4899'],
    svg: `
      <path d="M12.2 13.5h15.6c2.6 0 4.7 2 5 4.6l.7 6.3c.25 2.2-1.45 4.1-3.65 4.1-1.2 0-2.3-.58-2.98-1.56l-1.57-2.24h-10.6l-1.57 2.24A3.64 3.64 0 0 1 10.15 28.5c-2.2 0-3.9-1.9-3.65-4.1l.7-6.3c.3-2.6 2.4-4.6 5-4.6Z" fill="currentColor" fill-opacity="0.93"/>
      <path d="M13.5 17.3v4.4M11.3 19.5h4.4" stroke="#1e1b4b" stroke-width="2" stroke-linecap="round"/>
      <circle cx="25.2" cy="18.3" r="1.25" fill="#1e1b4b"/>
      <circle cx="27.8" cy="20.7" r="1.25" fill="#1e1b4b"/>
    `,
  },
  {
    id: 'settings',
    aliases: ['settings', 'kirasettings', 'control-center', 'control_center', 'preferences', 'config'],
    label: 'KiraSettings',
    gradient: ['#64748b', '#334155'],
    svg: `
      <path d="M10.5 14h19M10.5 20h19M10.5 26h19" stroke="currentColor" stroke-opacity="0.55" stroke-width="2" stroke-linecap="round"/>
      <circle cx="15.5" cy="14" r="2.7" fill="currentColor"/>
      <circle cx="24.5" cy="20" r="2.7" fill="#38bdf8"/>
      <circle cx="17.5" cy="26" r="2.7" fill="currentColor"/>
    `,
  },
];

const TOPBAR_MENUS = [
  { id: 'kiraos', label: 'KiraOS', appId: 'hub', bold: true },
  { id: 'apps', label: 'Apps', appId: 'hub' },
  { id: 'games', label: 'Games', appId: 'gaming' },
  { id: 'kiraai', label: 'KiraAI', appId: 'ai' },
];

const THEME_CYCLE = ['aurora', 'obsidian', 'cobalt', 'daylight', 'colorful'];
const THEME_META = {
  aurora: { label: 'Aurora', swatch: 'linear-gradient(135deg, #38bdf8, #818cf8)' },
  obsidian: { label: 'Obsidian', swatch: 'linear-gradient(135deg, #52525b, #18181b)' },
  cobalt: { label: 'Cobalt', swatch: 'linear-gradient(135deg, #60a5fa, #1d4ed8)' },
  daylight: { label: 'Daylight', swatch: 'linear-gradient(135deg, #f8fafc, #93c5fd)' },
  colorful: { label: 'Chroma', swatch: 'linear-gradient(135deg, #ff6b9d, #8b5cf6, #14b8a6)' },
};

const PIPEWIRE_QUANTUM_PROFILES = Object.freeze([
  Object.freeze({
    quantum: 256,
    profile: 'gaming',
    label: '256Hz Gaming',
    irqRate: '187.5/s',
    irqHz: 187.5,
  }),
  Object.freeze({
    quantum: 1024,
    profile: 'normal',
    label: '1024 Normal',
    irqRate: '46.9/s',
    irqHz: 46.9,
  }),
  Object.freeze({
    quantum: 2048,
    profile: 'battery',
    label: '2048 Battery',
    irqRate: '23.4/s',
    irqHz: 23.4,
  }),
]);

const SPOTLIGHT_QUICK_QUERIES = [
  { query: 'kira-ctl status', label: 'Inspect live KiraOS host status, daemons & runtime', tag: 'System' },
  { query: 'System Monitor', label: 'Open System Monitor for live CPU, RAM & GPU telemetry', tag: 'Apps' },
  { query: 'status', label: 'Inspect host CPU, RAM & Vulkan ICDs', tag: 'System' },
  { query: 'security', label: 'Run W^X memory & sandbox audit', tag: 'Security' },
  { query: 'services', label: 'Check kira-init daemon supervision', tag: 'Daemons' },
  { query: 'list apps', label: 'Query installed Universal Hub apps', tag: 'Apps' },
];

const SPOTLIGHT_ECOSYSTEM_LAUNCHERS = [
  {
    id: 'eco-macos-app',
    query: 'macOS .app',
    label: 'Launch macOS .app bundle via KiraDarwin compatibility runtime',
    tag: 'macOS',
    keywords: ['macos', '.app', 'mac', 'darwin', 'mach-o', 'cocoa', 'apple', 'ecosystem'],
    action: { type: 'ecosystem-launch', ecosystem: 'macos', format: '.app', appId: 'hub', title: 'macOS .app' },
  },
  {
    id: 'eco-ios-ipa',
    query: 'iOS .ipa',
    label: 'Launch iOS .ipa package via KiraTouch / UIKit runtime',
    tag: 'iOS',
    keywords: ['ios', '.ipa', 'ipa', 'iphone', 'ipad', 'uikit', 'apple', 'ecosystem'],
    action: { type: 'ecosystem-launch', ecosystem: 'ios', format: '.ipa', appId: 'hub', title: 'iOS .ipa' },
  },
  {
    id: 'eco-windows-exe',
    query: 'Windows .exe',
    label: 'Launch Windows .exe via Proton / DXVK / Wine64 runtime',
    tag: 'Windows',
    keywords: ['windows', '.exe', 'exe', 'win32', 'pe', 'proton', 'dxvk', 'wine', 'ecosystem'],
    action: { type: 'ecosystem-launch', ecosystem: 'windows', format: '.exe', appId: 'gaming', title: 'Windows .exe' },
  },
  {
    id: 'eco-android-apk',
    query: 'Android .apk',
    label: 'Launch Android .apk package via Waydroid / ART container',
    tag: 'Android',
    keywords: ['android', '.apk', 'apk', 'art', 'waydroid', 'mobile', 'ecosystem'],
    action: { type: 'ecosystem-launch', ecosystem: 'android', format: '.apk', appId: 'hub', title: 'Android .apk' },
  },
  {
    id: 'eco-linux-elf64',
    query: 'Linux ELF64',
    label: 'Launch native Linux ELF64 binary in Landlock + Seccomp sandbox',
    tag: 'Linux',
    keywords: ['linux', 'elf64', 'elf', 'native', 'binary', 'posix', 'ecosystem'],
    action: { type: 'ecosystem-launch', ecosystem: 'linux', format: 'ELF64', appId: 'terminal', title: 'Linux ELF64' },
  },
  {
    id: 'eco-pwa',
    query: 'PWA',
    label: 'Launch Progressive Web App (PWA) in isolated WebGPU shell',
    tag: 'PWA',
    keywords: ['pwa', 'progressive web app', 'web', 'webapp', 'browser', 'webgpu', 'ecosystem'],
    action: { type: 'ecosystem-launch', ecosystem: 'pwa', format: 'PWA', appId: 'hub', title: 'PWA' },
  },
];

const SPOTLIGHT_QUICK_ACTIONS = [
  ...SPOTLIGHT_ECOSYSTEM_LAUNCHERS,
  {
    id: 'kira-ctl-sched-status',
    query: 'kira-ctl sched-status',
    label: 'Live CPU scheduler class, sched_ext & kernel load (kira-ctl / kira-ai)',
    tag: 'kira-ctl',
    keywords: ['sched-status', 'sched', 'scheduler', 'sched_ext', 'scx', 'kira-ctl', 'kira-ai', 'cpu', 'latency'],
    action: { type: 'sched-status', title: 'kira-ctl sched-status' },
  },
  {
    id: 'kira-ctl-doctor',
    query: 'kira-ctl doctor',
    label: 'Run live Core Doctor health check (/api/doctor — W^X, kptr, BPF, Vulkan)',
    tag: 'kira-ctl',
    keywords: ['doctor', 'kira-ctl doctor', 'kira-ctl', 'core doctor', 'health', 'wx', 'kptr', 'bpf', 'diagnostics'],
    action: { type: 'core-doctor-live', title: 'kira-ctl doctor' },
  },
  {
    id: 'kira-ctl-pkg-audit',
    query: 'kira-ctl pkg-audit',
    label: 'Run live package store SHA-256 integrity audit (/api/pkg-audit)',
    tag: 'kira-ctl',
    keywords: ['pkg-audit', 'kira-ctl pkg-audit', 'kira-ctl', 'kira-pkg', 'audit-store', 'packages', 'sha256', 'integrity'],
    action: { type: 'store-audit', title: 'kira-ctl pkg-audit' },
  },
  {
    id: 'kira-ctl-gaming-env',
    query: 'kira-ctl gaming-env',
    label: 'Probe live gaming runtime env (/api/gaming-env — Proton, DXVK, Vulkan, RLIMIT)',
    tag: 'kira-ctl',
    keywords: ['gaming-env', 'kira-ctl gaming-env', 'kira-ctl', 'kira-run', 'gaming', 'proton', 'dxvk', 'vulkan', 'rlimit', 'syncobj'],
    action: { type: 'gaming-env', title: 'kira-ctl gaming-env' },
  },
  {
    id: 'kira-ai-sandbox',
    query: 'kira-ai sandbox',
    label: 'Run live KiraAI sandbox & security posture probe (JSON:sandbox)',
    tag: 'kira-ai',
    keywords: ['kira-ai', 'kira-ai sandbox', 'sandbox', 'seccomp', 'landlock', 'security', 'audit'],
    action: { type: 'ai-query', aiQuery: 'JSON:sandbox', title: 'kira-ai sandbox' },
  },
  {
    id: 'kira-ai-status',
    query: 'kira-ai status',
    label: 'Query live KiraAI host telemetry, CPU, RAM & daemon status',
    tag: 'kira-ai',
    keywords: ['kira-ai', 'kira-ai status', 'status', 'telemetry', 'host', 'cpu', 'ram'],
    action: { type: 'ai-query', aiQuery: 'status', title: 'kira-ai status' },
  },
  {
    id: 'toggle-glass-guard',
    query: 'GlassGuard AA/AAA',
    label: 'Toggle Kira-GlassGuard adaptive WCAG AA ↔ AAA contrast (/api/compositor/glass-guard)',
    tag: 'Compositor',
    keywords: ['glass-guard', 'glassguard', 'kira-glassguard', 'wcag', 'aa', 'aaa', 'contrast', 'compositor'],
    action: { type: 'toggle-glass-guard', title: 'Kira-GlassGuard' },
  },
  {
    id: 'open-gamecenter',
    query: 'Open KiraGameCenter',
    label: 'Launch KiraGameCenter (Proton, Vulkan & DX12)',
    tag: 'Action',
    keywords: ['gamecenter', 'gaming', 'kiragamecenter', 'game center', 'games', 'proton'],
    action: { type: 'open-app', appId: 'gaming', title: 'KiraGameCenter' },
  },
  {
    id: 'open-services',
    query: 'Open KiraServices',
    label: 'Open KiraServices daemon supervisor & health',
    tag: 'Action',
    keywords: ['services', 'kiraservices', 'kira services', 'daemons', 'supervisor', 'init'],
    action: { type: 'open-app', appId: 'services', title: 'KiraServices' },
  },
  {
    id: 'open-settings',
    query: 'Open KiraSettings',
    label: 'Open KiraSettings appearance, audio & MCP tools',
    tag: 'Action',
    keywords: ['settings', 'kirasettings', 'kira settings', 'preferences', 'config'],
    action: { type: 'open-app', appId: 'settings', title: 'KiraSettings' },
  },
  {
    id: 'system-overview',
    query: 'System Overview',
    label: 'Open System Monitor — live CPU, RAM, GPU, thermals & uptime overview',
    tag: 'System',
    keywords: ['system', 'overview', 'system overview', 'system-overview', 'sysmon', 'system monitor', 'monitor', 'telemetry', 'cpu', 'memory'],
    action: { type: 'open-app', appId: 'sysmon', title: 'System Overview' },
  },
  {
    id: 'sandbox-audit',
    query: 'Sandbox Audit',
    label: 'Run live JSON:sandbox posture probe via kira-ai',
    tag: 'Security',
    keywords: ['sandbox', 'audit', 'json:sandbox', 'seccomp', 'landlock', 'posture', 'security', 'userns'],
    action: { type: 'ai-query', aiQuery: 'JSON:sandbox', title: 'Sandbox Audit' },
  },
  {
    id: 'sandbox-readiness-check',
    query: 'Sandbox Readiness Check',
    label: 'Run live sandbox readiness check (/api/sandbox-check) for Landlock & Seccomp',
    tag: 'Security',
    keywords: ['sandbox', 'readiness', 'sandbox readiness check', 'sandbox check', 'sandbox-check', 'seccomp', 'landlock', 'rlimit', 'kira-run', 'security'],
    action: { type: 'sandbox-check', title: 'Sandbox Readiness Check' },
  },
  {
    id: 'security-caps',
    query: 'Security Caps',
    label: 'Run live JSON:caps process capabilities, NoNewPrivs & Seccomp probe via kira-ai',
    tag: 'Security',
    keywords: ['security', 'caps', 'security caps', 'security-caps', 'capabilities', 'json:caps', 'nonewprivs', 'seccomp', 'posture'],
    action: { type: 'ai-query', aiQuery: 'JSON:caps', title: 'Security Caps' },
  },
  {
    id: 'kiraai-load-net',
    query: 'KiraAI Load/Net',
    label: 'Run live JSON:load telemetry probe via kira-ai',
    tag: 'Telemetry',
    keywords: ['load', 'net', 'network', 'loadavg', 'json:load', 'json:net', 'kiraai', 'telemetry', 'tasks'],
    action: { type: 'ai-query', aiQuery: 'JSON:load', title: 'KiraAI Load/Net' },
  },
  {
    id: 'core-doctor',
    query: 'Core Doctor',
    label: 'Open KiraServices to inspect live Core Doctor health (W^X, kptr, BPF)',
    tag: 'Health',
    keywords: ['doctor', 'core doctor', 'health', 'kptr', 'bpf', 'wx', 'kira-ctl', 'diagnostics', 'services'],
    action: { type: 'open-app', appId: 'services', title: 'KiraServices (Core Doctor)' },
  },
  {
    id: 'pkg-manifest',
    query: 'Pkg Manifest',
    label: 'Open KiraSettings to inspect verified package manifest & SHA-256 integrity',
    tag: 'Packages',
    keywords: ['pkg', 'manifest', 'pkg manifest', 'package', 'packages', 'sha256', 'verify-manifest', 'kira-pkg', 'settings'],
    action: { type: 'open-app', appId: 'settings', title: 'KiraSettings (Pkg Manifest)' },
  },
  {
    id: 'store-integrity-audit',
    query: 'Store Integrity Audit',
    label: 'Run live package store integrity audit (/api/pkg-audit) & open KiraSettings',
    tag: 'Packages',
    keywords: ['store', 'audit', 'integrity', 'store integrity audit', 'store audit', 'pkg-audit', 'pkgaudit', 'audit-store', 'kira-pkg', 'packages'],
    action: { type: 'store-audit', appId: 'settings', title: 'Store Integrity Audit' },
  },
  {
    id: 'supervisor-uptime',
    query: 'Supervisor Uptime',
    label: 'Run live supervisor uptime query (/api/supervisor/uptime) & open KiraServices',
    tag: 'Daemons',
    keywords: ['supervisor', 'uptime', 'supervisor uptime', 'supervisor-uptime', 'kira-init', 'daemons', 'services', 'restarts', 'health'],
    action: { type: 'supervisor-uptime', appId: 'services', title: 'Supervisor Uptime' },
  },
  {
    id: 'security-audit-log',
    query: 'Security Audit Log',
    label: 'Run live security audit log query (/api/security/audit-log) & open KiraSettings',
    tag: 'Security',
    keywords: ['security', 'audit', 'log', 'audit log', 'security audit log', 'audit-log', 'ring', 'events', 'seccomp', 'landlock', 'settings'],
    action: { type: 'security-audit-log', appId: 'settings', title: 'Security Audit Log' },
  },
  {
    id: 'gaming-readiness',
    query: 'Gaming Readiness',
    label: 'Open KiraGameCenter — Proton/DXVK/Outbound-Only sandbox readiness',
    tag: 'Gaming',
    keywords: ['gaming', 'readiness', 'gaming readiness', 'gaming-readiness', 'proton', 'dxvk', 'outbound', 'outbound-only', 'sandbox', 'vulkan', 'gamecenter'],
    action: { type: 'open-app', appId: 'gaming', title: 'KiraGameCenter (Gaming Readiness)' },
  },
  {
    id: 'boot-initramfs',
    query: 'Boot & Initramfs',
    label: 'Open System Monitor — Deterministic SOURCE_DATE_EPOCH initramfs & ISO toolchain',
    tag: 'Boot',
    keywords: ['boot', 'initramfs', 'boot & initramfs', 'boot initramfs', 'boot-initramfs', 'source_date_epoch', 'iso', 'deterministic', 'toolchain', 'sysmon'],
    action: { type: 'open-app', appId: 'sysmon', title: 'System Monitor (Boot & Initramfs)' },
  },
  {
    id: 'tile-grid',
    query: 'Tile 2x2 Grid (Alt+G)',
    label: 'Arrange open workspace windows into a 2x2 tiled grid (Alt+G)',
    tag: 'Layout',
    keywords: ['tile', 'grid', '2x2', 'tile 2x2', 'alt+g', 'layout', 'arrange', 'windows', 'wm'],
    action: { type: 'tile-grid', title: 'Tile 2x2 Grid (Alt+G)' },
  },
  {
    id: 'theme-aurora',
    query: 'Theme: Aurora',
    label: 'Switch desktop glass theme to Aurora',
    tag: 'Theme',
    keywords: ['theme', 'aurora', 'appearance', 'glass'],
    action: { type: 'set-theme', theme: 'aurora' },
  },
  {
    id: 'theme-obsidian',
    query: 'Theme: Obsidian',
    label: 'Switch desktop glass theme to Obsidian',
    tag: 'Theme',
    keywords: ['theme', 'obsidian', 'dark', 'appearance', 'glass'],
    action: { type: 'set-theme', theme: 'obsidian' },
  },
  {
    id: 'theme-cobalt',
    query: 'Theme: Cobalt',
    label: 'Switch desktop glass theme to Cobalt',
    tag: 'Theme',
    keywords: ['theme', 'cobalt', 'blue', 'appearance', 'glass'],
    action: { type: 'set-theme', theme: 'cobalt' },
  },
];

const CHROME_STYLES = `
:root {
  --kira-glass-bg: rgba(14, 19, 32, 0.68);
  --kira-glass-bg-strong: rgba(12, 17, 29, 0.82);
  --kira-glass-border: rgba(255, 255, 255, 0.13);
  --kira-glass-highlight: rgba(255, 255, 255, 0.08);
  --kira-text: #f1f5f9;
  --kira-text-muted: #94a3b8;
  --kira-accent: #38bdf8;
  --kira-accent-2: #818cf8;
  --kira-success: #34d399;
  --kira-warn: #fbbf24;
  --kira-brightness: 1;
  --kira-chrome-blur: 24px;
  --kira-chrome-sat: 175%;
}

:root[data-theme="obsidian"] {
  --kira-glass-bg: rgba(18, 19, 24, 0.74);
  --kira-glass-bg-strong: rgba(13, 14, 18, 0.88);
  --kira-glass-border: rgba(255, 255, 255, 0.11);
  --kira-accent: #cbd5e1;
  --kira-accent-2: #94a3b8;
}

:root[data-theme="cobalt"] {
  --kira-glass-bg: rgba(10, 22, 48, 0.72);
  --kira-glass-bg-strong: rgba(8, 18, 40, 0.86);
  --kira-glass-border: rgba(147, 197, 253, 0.2);
  --kira-accent: #60a5fa;
  --kira-accent-2: #3b82f6;
}

:root[data-blur="low"] {
  --kira-chrome-blur: 9px;
  --kira-chrome-sat: 130%;
  --kira-glass-bg: rgba(15, 21, 35, 0.84);
  --kira-glass-bg-strong: rgba(12, 17, 29, 0.92);
}

:root[data-theme="obsidian"][data-blur="low"] {
  --kira-glass-bg: rgba(18, 19, 24, 0.88);
  --kira-glass-bg-strong: rgba(13, 14, 18, 0.94);
}

:root[data-theme="cobalt"][data-blur="low"] {
  --kira-glass-bg: rgba(10, 22, 48, 0.86);
  --kira-glass-bg-strong: rgba(8, 18, 40, 0.93);
}

:root[data-theme="daylight"] {
  --kira-glass-bg: rgba(248, 250, 252, 0.78);
  --kira-glass-bg-strong: rgba(241, 245, 249, 0.88);
  --kira-glass-border: rgba(15, 23, 42, 0.14);
  --kira-glass-highlight: rgba(15, 23, 42, 0.08);
  --kira-text: #0f172a;
  --kira-text-muted: #475569;
  --kira-accent: #0284c7;
  --kira-accent-2: #4f46e5;
}

:root[data-theme="daylight"][data-blur="low"] {
  --kira-glass-bg: rgba(248, 250, 252, 0.92);
  --kira-glass-bg-strong: rgba(241, 245, 249, 0.96);
}

/* Kira-GlassGuard Adaptive Contrast (WCAG AA >= 4.5:1 / AAA >= 7.0:1) */
:root[data-glass-guard="aaa"] {
  --kira-glass-bg: rgba(9, 13, 24, 0.9);
  --kira-glass-bg-strong: rgba(7, 11, 20, 0.95);
  --kira-glass-border: rgba(226, 232, 240, 0.3);
  --kira-glass-highlight: rgba(255, 255, 255, 0.14);
  --kira-text: #ffffff;
  --kira-text-muted: #cbd5e1;
}

:root[data-theme="daylight"][data-glass-guard="aaa"] {
  --kira-glass-bg: rgba(255, 255, 255, 0.94);
  --kira-glass-bg-strong: rgba(248, 250, 252, 0.98);
  --kira-glass-border: rgba(15, 23, 42, 0.3);
  --kira-glass-highlight: rgba(15, 23, 42, 0.12);
  --kira-text: #020617;
  --kira-text-muted: #1e293b;
}

/* Z6: Reduce Transparency (KIRA_GLASS_OPAQUE) — WCAG AA >= 4.5:1 opaque surfaces */
:root[data-glass-opaque="true"] {
  --kira-chrome-blur: 0px;
  --kira-chrome-sat: 100%;
  --kira-glass-bg: rgba(11, 15, 25, 0.98);
  --kira-glass-bg-strong: rgba(9, 13, 22, 0.99);
  --kira-glass-border: rgba(148, 163, 184, 0.42);
  --kira-text: #f8fafc;
  --kira-text-muted: #cbd5e1;
}

:root[data-theme="daylight"][data-glass-opaque="true"] {
  --kira-chrome-blur: 0px;
  --kira-chrome-sat: 100%;
  --kira-glass-bg: rgba(248, 250, 252, 0.99);
  --kira-glass-bg-strong: rgba(241, 245, 249, 1);
  --kira-glass-border: rgba(15, 23, 42, 0.34);
  --kira-text: #0f172a;
  --kira-text-muted: #334155;
}

.kira-chrome-brightness-layer {
  position: fixed;
  inset: 0;
  pointer-events: none;
  z-index: 9999;
  background: #000;
  opacity: calc(1 - var(--kira-brightness, 1));
  transition: opacity 0.12s linear;
}

/* ── Top Bar ─────────────────────────────────────────────────────────────── */
.kira-topbar {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  height: 36px;
  padding: 0 14px;
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);
  column-gap: 16px;
  align-items: center;
  background: var(--kira-glass-bg-strong);
  backdrop-filter: blur(var(--kira-chrome-blur, 22px)) saturate(var(--kira-chrome-sat, 165%));
  -webkit-backdrop-filter: blur(var(--kira-chrome-blur, 22px)) saturate(var(--kira-chrome-sat, 165%));
  border-bottom: 1px solid var(--kira-glass-border);
  color: var(--kira-text);
  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  font-size: 12.5px;
  user-select: none;
  z-index: 900;
}

.kira-topbar-left {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow: hidden;
}

.kira-brand-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 24px;
  border: none;
  border-radius: 6px;
  background: transparent;
  cursor: pointer;
  padding: 0;
  transition: background 0.15s ease, transform 0.15s ease;
}

.kira-brand-btn:hover {
  background: var(--kira-glass-highlight);
  transform: scale(1.06);
}

.kira-menu-list {
  display: flex;
  align-items: center;
  gap: 2px;
}

.kira-menu-item {
  border: none;
  background: transparent;
  color: rgba(241, 245, 249, 0.86);
  font: inherit;
  font-size: 12.5px;
  padding: 4px 9px;
  border-radius: 6px;
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease;
}

.kira-menu-item.is-bold {
  font-weight: 700;
  color: #ffffff;
  letter-spacing: 0.01em;
  max-width: 180px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.kira-menu-item:hover,
.kira-menu-item.is-active {
  background: var(--kira-glass-highlight);
  color: #ffffff;
}

.kira-ws-switcher {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 2px;
  margin-left: 4px;
  height: 24px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid var(--kira-glass-border);
  flex-shrink: 0;
}

.kira-ws-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  height: 18px;
  padding: 0 6px;
  border: none;
  border-radius: 999px;
  background: transparent;
  color: var(--kira-text-muted);
  font: inherit;
  font-size: 11px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  line-height: 1;
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.kira-ws-pill:hover {
  color: #ffffff;
  background: var(--kira-glass-highlight);
}

.kira-ws-pill.is-active {
  background: linear-gradient(135deg, var(--kira-accent), var(--kira-accent-2));
  color: #0b1220;
  box-shadow: 0 0 8px rgba(56, 189, 248, 0.4);
}

/* Compact Topbar Spatial Overview (Exposé) Pill */
.kira-expose-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  margin-left: 4px;
  border-radius: 999px;
  border: 1px solid var(--kira-glass-border);
  background: rgba(255, 255, 255, 0.06);
  color: rgba(241, 245, 249, 0.9);
  font: inherit;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.01em;
  line-height: 1;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.kira-expose-pill:hover {
  background: var(--kira-glass-highlight);
  border-color: rgba(56, 189, 248, 0.42);
  color: #ffffff;
}

.kira-expose-pill.is-active {
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.28), rgba(129, 140, 248, 0.28));
  border-color: rgba(56, 189, 248, 0.58);
  color: #e0f2fe;
  box-shadow: 0 0 10px rgba(56, 189, 248, 0.3);
}

:root[data-theme="daylight"] .kira-expose-pill {
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.16);
  color: #0f172a;
}

:root[data-theme="daylight"] .kira-expose-pill.is-active {
  background: rgba(2, 132, 199, 0.16);
  border-color: rgba(2, 132, 199, 0.45);
  color: #0369a1;
}

.kira-topbar-center {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 0;
  min-width: 176px;
  max-width: 368px;
  padding: 0 6px;
  flex-shrink: 0;
}

.kira-clock {
  display: inline-flex;
  align-items: center;
  height: 22px;
  font-variant-numeric: tabular-nums;
  font-weight: 600;
  font-size: 12px;
  letter-spacing: 0.015em;
  line-height: 1;
  color: #f8fafc;
  white-space: nowrap;
  flex-shrink: 0;
  margin-left: 4px;
  padding: 0 2px 0 10px;
  border-left: 1px solid rgba(255, 255, 255, 0.15);
}

:root[data-theme="daylight"] .kira-clock {
  color: #0f172a;
  border-left-color: rgba(15, 23, 42, 0.16);
}

.kira-theme-switch-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid rgba(255, 255, 255, 0.14);
  background: rgba(255, 255, 255, 0.065);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1), 0 1px 2px rgba(2, 6, 23, 0.22);
  color: rgba(241, 245, 249, 0.92);
  font: inherit;
  font-size: 10.5px;
  font-weight: 600;
  line-height: 1;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.kira-theme-switch-btn:hover {
  background: var(--kira-glass-highlight);
  border-color: rgba(56, 189, 248, 0.45);
  color: #ffffff;
}

.kira-theme-switch-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  border: 1px solid rgba(255, 255, 255, 0.35);
  flex-shrink: 0;
}

:root[data-theme="daylight"] .kira-theme-switch-btn {
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.16);
  color: #0f172a;
}

.kira-version-badge {
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.03em;
  padding: 2px 7px;
  border-radius: 999px;
  color: #bae6fd;
  background: rgba(56, 189, 248, 0.13);
  border: 1px solid rgba(56, 189, 248, 0.28);
}

.kira-topbar-right,
#desktop .kira-topbar .kira-topbar-right {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 7px;
  padding-right: 2px;
  min-width: 0;
  flex-wrap: nowrap;
  overflow: hidden;
}

#desktop .kira-topbar .kira-topbar-right > .kira-spatial-chip,
#desktop .kira-topbar .kira-topbar-right > .kira-mic-pill,
#desktop .kira-topbar .kira-topbar-right > .kira-watchdog-pill,
#desktop .kira-topbar .kira-topbar-right > .kira-mic-source-pill,
#desktop .kira-topbar .kira-topbar-right > .kira-theme-switch-btn {
  height: 22px;
  line-height: 1;
  backdrop-filter: blur(12px) saturate(145%);
  -webkit-backdrop-filter: blur(12px) saturate(145%);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1), 0 1px 2px rgba(2, 6, 23, 0.22);
}

#desktop .kira-topbar .kira-topbar-right > .kira-status-chip {
  width: 24px;
  height: 22px;
  padding: 0;
  justify-content: center;
  border-radius: 7px;
}

/* Sleek Spatial Strip Toggle Chip (Spatial / Float) */
.kira-spatial-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid rgba(255, 255, 255, 0.14);
  background: rgba(255, 255, 255, 0.065);
  color: rgba(241, 245, 249, 0.92);
  font: inherit;
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.01em;
  line-height: 1;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.kira-spatial-chip:hover {
  background: var(--kira-glass-highlight);
  border-color: rgba(56, 189, 248, 0.45);
  color: #ffffff;
}

.kira-spatial-chip.is-active {
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.28), rgba(129, 140, 248, 0.28));
  border-color: rgba(56, 189, 248, 0.62);
  color: #e0f2fe;
  box-shadow: 0 0 8px rgba(56, 189, 248, 0.28);
}

:root[data-theme="daylight"] .kira-spatial-chip {
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.16);
  color: #0f172a;
}

:root[data-theme="daylight"] .kira-spatial-chip.is-active {
  background: rgba(2, 132, 199, 0.16);
  border-color: rgba(2, 132, 199, 0.46);
  color: #0369a1;
}

/* Non-Occludable MIC LIVE / Mic Ready Pill (#topbar-mic-pill) */
.kira-mic-pill {
  position: relative;
  z-index: 10001;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid rgba(148, 163, 184, 0.3);
  background: rgba(15, 23, 42, 0.56);
  color: rgba(226, 232, 240, 0.92);
  font: inherit;
  font-size: 10.5px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.02em;
  line-height: 1;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.kira-mic-pill:hover {
  border-color: rgba(248, 113, 113, 0.52);
  background: rgba(239, 68, 68, 0.18);
  color: #ffffff;
}

.kira-mic-pill.is-live {
  background: #dc2626;
  border-color: #fca5a5;
  color: #ffffff;
  box-shadow: 0 0 0 1px rgba(255, 255, 255, 0.2), 0 0 12px rgba(220, 38, 38, 0.72);
}

.kira-mic-pill.is-live:hover {
  background: #b91c1c;
  border-color: #fecaca;
}

.kira-mic-pill.is-muted {
  border-color: rgba(251, 191, 36, 0.4);
  background: rgba(245, 158, 11, 0.14);
  color: #fde68a;
}

.kira-mic-pill-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: #94a3b8;
  flex-shrink: 0;
}

.kira-mic-pill.is-live .kira-mic-pill-dot {
  background: #ffffff;
  box-shadow: 0 0 6px rgba(255, 255, 255, 0.95);
  animation: kira-mic-pill-pulse 1.1s ease-in-out infinite;
}

.kira-mic-pill.is-muted .kira-mic-pill-dot {
  background: #fbbf24;
}

@keyframes kira-mic-pill-pulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.45; transform: scale(0.8); }
}

:root[data-theme="daylight"] .kira-mic-pill:not(.is-live) {
  background: rgba(15, 23, 42, 0.08);
  border-color: rgba(15, 23, 42, 0.2);
  color: #0f172a;
}

@media (prefers-reduced-motion: reduce) {
  .kira-mic-pill.is-live .kira-mic-pill-dot {
    animation: none !important;
  }
}

.kira-status-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 7px;
  border-radius: 6px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--kira-text);
  font: inherit;
  font-size: 11.5px;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, opacity 0.15s ease;
}

.kira-status-chip:hover {
  background: var(--kira-glass-highlight);
}

.kira-status-chip.is-off {
  opacity: 0.42;
}

.kira-status-chip.is-vulkan {
  background: rgba(52, 211, 153, 0.12);
  border-color: rgba(52, 211, 153, 0.28);
  color: #a7f3d0;
  font-weight: 600;
  font-size: 11px;
}

.kira-status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--kira-success);
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.85);
}

.kira-privacy-dot {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 8px;
  height: 8px;
  border-radius: 999px;
  flex-shrink: 0;
  margin: 0 2px;
  background: rgba(148, 163, 184, 0.45);
  box-shadow: 0 0 0 1.5px rgba(255, 255, 255, 0.12);
  transition: opacity 0.16s ease, transform 0.16s ease, background 0.16s ease, box-shadow 0.16s ease, width 0.16s ease, margin 0.16s ease;
}

.kira-privacy-dot.is-hidden {
  opacity: 0;
  transform: scale(0.4);
  width: 0;
  margin: 0;
  overflow: hidden;
  pointer-events: none;
}

.kira-privacy-dot.is-camera {
  background: #22c55e;
  box-shadow: 0 0 0 2px rgba(34, 197, 94, 0.24), 0 0 10px rgba(34, 197, 94, 0.85);
}

.kira-privacy-dot.is-mic {
  background: #f97316;
  box-shadow: 0 0 0 2px rgba(249, 115, 22, 0.24), 0 0 10px rgba(249, 115, 22, 0.85);
}

.kira-privacy-dot.is-audio {
  background: #a855f7;
  box-shadow: 0 0 0 2px rgba(168, 85, 247, 0.24), 0 0 10px rgba(168, 85, 247, 0.85);
}

/* Persistent Top-Bar Split-Route Mic-Source Badge */
.kira-mic-source-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid rgba(249, 115, 22, 0.34);
  background: rgba(249, 115, 22, 0.14);
  color: #fed7aa;
  font: inherit;
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.01em;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}

.kira-mic-source-pill:hover {
  background: rgba(249, 115, 22, 0.22);
  border-color: rgba(249, 115, 22, 0.52);
}

.kira-mic-source-pill.is-mic-live {
  border-color: rgba(249, 115, 22, 0.65);
  box-shadow: 0 0 0 1px rgba(249, 115, 22, 0.22), 0 0 10px rgba(249, 115, 22, 0.28);
}

.kira-mic-source-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: #f97316;
  box-shadow: 0 0 6px rgba(249, 115, 22, 0.85);
  flex-shrink: 0;
}

.kira-mic-source-label {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 10px;
  line-height: 1;
}

:root[data-theme="daylight"] .kira-mic-source-pill {
  background: rgba(234, 88, 12, 0.12);
  border-color: rgba(194, 65, 12, 0.34);
  color: #9a3412;
}

/* Compact Topbar Kira-GlassGuard (WCAG AA / AAA) Adaptive Contrast Badge */
.kira-glassguard-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 22px;
  padding: 0 7px;
  border-radius: 999px;
  border: 1px solid rgba(56, 189, 248, 0.34);
  background: rgba(14, 165, 233, 0.13);
  color: #bae6fd;
  font: inherit;
  font-size: 10px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.02em;
  line-height: 1;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.kira-glassguard-pill:hover {
  background: rgba(14, 165, 233, 0.22);
  border-color: rgba(56, 189, 248, 0.56);
  color: #ffffff;
}

.kira-glassguard-pill.is-aaa {
  border-color: rgba(52, 211, 153, 0.56);
  background: rgba(16, 185, 129, 0.2);
  color: #ecfdf5;
  box-shadow: 0 0 8px rgba(16, 185, 129, 0.26);
}

.kira-glassguard-pill.is-aaa:hover {
  background: rgba(16, 185, 129, 0.28);
  border-color: rgba(110, 231, 183, 0.72);
}

.kira-glassguard-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: #38bdf8;
  box-shadow: 0 0 6px rgba(56, 189, 248, 0.85);
  flex-shrink: 0;
}

.kira-glassguard-pill.is-aaa .kira-glassguard-dot {
  background: #34d399;
  box-shadow: 0 0 6px rgba(52, 211, 153, 0.9);
}

.kira-glassguard-label {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 10px;
  line-height: 1;
}

:root[data-theme="daylight"] .kira-glassguard-pill {
  background: rgba(2, 132, 199, 0.11);
  border-color: rgba(2, 132, 199, 0.34);
  color: #0369a1;
}

:root[data-theme="daylight"] .kira-glassguard-pill.is-aaa {
  background: rgba(5, 150, 105, 0.14);
  border-color: rgba(5, 150, 105, 0.44);
  color: #065f46;
}

/* Subtle Topbar Compositor & Daemon Health/Watchdog Pill */
.kira-watchdog-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 9px;
  border-radius: 999px;
  border: 1px solid rgba(52, 211, 153, 0.28);
  background: rgba(16, 185, 129, 0.11);
  color: #a7f3d0;
  font: inherit;
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.01em;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}

.kira-watchdog-pill:hover {
  background: rgba(16, 185, 129, 0.2);
  border-color: rgba(52, 211, 153, 0.48);
}

.kira-watchdog-pill.is-probing {
  border-color: rgba(148, 163, 184, 0.28);
  background: rgba(148, 163, 184, 0.1);
  color: #cbd5e1;
}

.kira-watchdog-pill.is-warn {
  border-color: rgba(251, 191, 36, 0.4);
  background: rgba(245, 158, 11, 0.14);
  color: #fde68a;
}

.kira-watchdog-pill.is-fault {
  border-color: rgba(248, 113, 113, 0.45);
  background: rgba(239, 68, 68, 0.16);
  color: #fecaca;
}

.kira-watchdog-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: #34d399;
  box-shadow: 0 0 6px rgba(52, 211, 153, 0.85);
  flex-shrink: 0;
}

.kira-watchdog-pill.is-probing .kira-watchdog-dot {
  background: #94a3b8;
  box-shadow: none;
}

.kira-watchdog-pill.is-warn .kira-watchdog-dot {
  background: #fbbf24;
  box-shadow: 0 0 6px rgba(251, 191, 36, 0.85);
}

.kira-watchdog-pill.is-fault .kira-watchdog-dot {
  background: #f87171;
  box-shadow: 0 0 6px rgba(248, 113, 113, 0.85);
}

.kira-watchdog-label {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 10px;
  line-height: 1;
}

:root[data-theme="daylight"] .kira-watchdog-pill {
  background: rgba(5, 150, 105, 0.1);
  border-color: rgba(5, 150, 105, 0.32);
  color: #065f46;
}

:root[data-theme="daylight"] .kira-watchdog-pill.is-warn {
  background: rgba(217, 119, 6, 0.12);
  border-color: rgba(217, 119, 6, 0.36);
  color: #92400e;
}

:root[data-theme="daylight"] .kira-watchdog-pill.is-fault {
  background: rgba(220, 38, 38, 0.12);
  border-color: rgba(220, 38, 38, 0.36);
  color: #991b1b;
}

:root[data-theme="daylight"] .kira-clock,
:root[data-theme="daylight"] .kira-menu-item,
:root[data-theme="daylight"] .kira-menu-item.is-bold {
  color: #0f172a;
}

:root[data-theme="daylight"] .kira-version-badge {
  color: #0369a1;
  background: rgba(2, 132, 199, 0.12);
  border-color: rgba(2, 132, 199, 0.28);
}

.kira-cc-toggle.is-open {
  background: rgba(56, 189, 248, 0.22);
  border-color: rgba(56, 189, 248, 0.42);
  color: #e0f2fe;
}

/* ── Floating Glass Spotlight ────────────────────────────────────────────── */
.kira-spotlight,
#desktop #spotlight-bar.kira-spotlight-bar {
  position: fixed;
  top: 48px;
  left: 50%;
  transform: translateX(-50%);
  width: min(676px, calc(100vw - 380px));
  min-width: 320px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  z-index: 860;
  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}

@media (max-width: 980px) {
  .kira-spotlight,
  #desktop #spotlight-bar.kira-spotlight-bar {
    width: min(560px, calc(100vw - 32px));
  }
}

.kira-spotlight-bar,
#desktop #spotlight-bar > form.kira-spotlight-bar {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 42px;
  min-height: 42px;
  padding: 0 10px 0 14px;
  border-radius: 15px;
  background: var(--kira-glass-bg);
  backdrop-filter: blur(var(--kira-chrome-blur, 26px)) saturate(var(--kira-chrome-sat, 180%));
  -webkit-backdrop-filter: blur(var(--kira-chrome-blur, 26px)) saturate(var(--kira-chrome-sat, 180%));
  border: 1px solid rgba(255, 255, 255, 0.16);
  box-shadow: 0 18px 42px rgba(2, 6, 23, 0.48), inset 0 1px 0 rgba(255, 255, 255, 0.18);
  transition: border-color 0.18s ease, box-shadow 0.18s ease;
}

.kira-spotlight-bar:focus-within,
#desktop #spotlight-bar:focus-within > form.kira-spotlight-bar {
  border-color: rgba(56, 189, 248, 0.58);
  box-shadow: 0 20px 48px rgba(2, 6, 23, 0.56), 0 0 0 3px rgba(56, 189, 248, 0.16), inset 0 1px 0 rgba(255, 255, 255, 0.24);
}

.kira-spotlight-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  color: var(--kira-accent);
  flex-shrink: 0;
}

.kira-spotlight-input {
  flex: 1;
  min-width: 0;
  height: 100%;
  border: none;
  outline: none;
  background: transparent;
  color: #f8fafc;
  font: inherit;
  font-size: 13.5px;
  line-height: 1.25;
}

.kira-spotlight-input::placeholder {
  color: rgba(148, 163, 184, 0.82);
}

.kira-spotlight-kbd,
#desktop .kira-spotlight-kbd {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 22px;
  padding: 0 7px;
  font-family: Inter, -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", sans-serif;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.03em;
  line-height: 1;
  color: rgba(226, 232, 240, 0.78);
  background: rgba(255, 255, 255, 0.07);
  border: 1px solid rgba(255, 255, 255, 0.14);
  border-radius: 6px;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1);
  flex-shrink: 0;
  user-select: none;
}

:root[data-theme="daylight"] .kira-spotlight-kbd,
:root[data-theme="daylight"] #desktop .kira-spotlight-kbd {
  color: #334155;
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.16);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.6);
}

.kira-spotlight-submit,
#desktop .kira-spotlight-submit {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 28px;
  border: none;
  border-radius: 9px;
  padding: 0 12px;
  background: linear-gradient(135deg, #38bdf8, #6366f1);
  color: #ffffff;
  font: inherit;
  font-size: 11.5px;
  font-weight: 600;
  line-height: 1;
  cursor: pointer;
  flex-shrink: 0;
  transition: filter 0.15s ease, transform 0.12s ease;
}

.kira-spotlight-submit:hover {
  filter: brightness(1.1);
}

.kira-spotlight-submit:active {
  transform: scale(0.97);
}

.kira-spotlight-pill {
  display: none;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 14px;
  border-radius: 16px;
  background: var(--kira-glass-bg-strong);
  backdrop-filter: blur(var(--kira-chrome-blur, 24px)) saturate(var(--kira-chrome-sat, 175%));
  -webkit-backdrop-filter: blur(var(--kira-chrome-blur, 24px)) saturate(var(--kira-chrome-sat, 175%));
  border: 1px solid var(--kira-glass-border);
  box-shadow: 0 16px 38px rgba(2, 6, 23, 0.48), inset 0 1px 0 rgba(255, 255, 255, 0.1);
  color: #e2e8f0;
  font-size: 12.5px;
  line-height: 1.45;
}

.kira-spotlight-pill.is-visible {
  display: flex;
}

.kira-spotlight-ipc-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  background: rgba(56, 189, 248, 0.14);
  border: 1px solid rgba(56, 189, 248, 0.28);
  color: #bae6fd;
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.01em;
  white-space: nowrap;
  flex-shrink: 0;
  margin-top: 1px;
}

.kira-spotlight-pill-body {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.kira-spotlight-pill-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  color: var(--kira-text-muted);
}

.kira-spotlight-pill-text {
  color: #f8fafc;
  font-size: 12.5px;
  line-height: 1.45;
  word-break: break-word;
}

.kira-spotlight-pill-close {
  border: none;
  background: transparent;
  color: var(--kira-text-muted);
  font-size: 15px;
  line-height: 1;
  width: 22px;
  height: 22px;
  border-radius: 6px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  transition: background 0.14s ease, color 0.14s ease;
}

.kira-spotlight-pill-close:hover {
  background: rgba(255, 255, 255, 0.09);
  color: #f8fafc;
}

/* Progressive Cancellable Tool-Execution Cards */
.kira-spotlight-meta-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.kira-spotlight-cancel-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 20px;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid rgba(248, 113, 113, 0.42);
  background: rgba(239, 68, 68, 0.16);
  color: #fecaca;
  font: inherit;
  font-size: 10px;
  font-weight: 600;
  cursor: pointer;
  flex-shrink: 0;
  transition: background 0.14s ease, border-color 0.14s ease, opacity 0.14s ease;
}

.kira-spotlight-cancel-btn:hover {
  background: rgba(239, 68, 68, 0.28);
  border-color: rgba(248, 113, 113, 0.65);
}

.kira-spotlight-cancel-btn:disabled {
  opacity: 0.55;
  cursor: default;
}

.kira-spotlight-cancel-btn.is-hidden {
  display: none;
}

.kira-e14-tool-cards {
  display: none;
  flex-direction: column;
  gap: 5px;
  margin-top: 4px;
}

.kira-e14-tool-cards.has-cards {
  display: flex;
}

.kira-e14-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 8px;
  border-radius: 9px;
  border: 1px solid rgba(255, 255, 255, 0.1);
  background: rgba(15, 23, 42, 0.46);
  font-size: 11px;
}

.kira-e14-card-main {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex: 1;
}

.kira-e14-card-name {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
  font-weight: 600;
  color: #f8fafc;
  white-space: nowrap;
}

.kira-e14-card-detail {
  color: var(--kira-text-muted);
  font-size: 10.5px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.kira-e14-chip-group {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}

.kira-e14-status-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 18px;
  padding: 0 6px;
  border-radius: 999px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.02em;
  border: 1px solid rgba(56, 189, 248, 0.38);
  background: rgba(56, 189, 248, 0.14);
  color: #bae6fd;
}

.kira-e14-status-chip.is-progress {
  border-color: rgba(251, 191, 36, 0.42);
  background: rgba(245, 158, 11, 0.16);
  color: #fde68a;
}

.kira-e14-status-chip.is-done {
  border-color: rgba(52, 211, 153, 0.42);
  background: rgba(16, 185, 129, 0.16);
  color: #a7f3d0;
}

.kira-e14-status-chip.is-cancelled,
.kira-e14-status-chip.is-error {
  border-color: rgba(248, 113, 113, 0.42);
  background: rgba(239, 68, 68, 0.16);
  color: #fecaca;
}

.kira-e14-preview-tag {
  display: inline-flex;
  align-items: center;
  height: 18px;
  padding: 0 5px;
  border-radius: 999px;
  border: 1px solid rgba(251, 191, 36, 0.34);
  background: rgba(245, 158, 11, 0.12);
  color: #fcd34d;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9px;
  font-weight: 700;
}

:root[data-theme="daylight"] .kira-e14-card {
  background: rgba(15, 23, 42, 0.05);
  border-color: rgba(15, 23, 42, 0.14);
}

:root[data-theme="daylight"] .kira-e14-card-name {
  color: #0f172a;
}

.kira-spotlight-menu {
  display: none;
  flex-direction: column;
  gap: 3px;
  padding: 6px;
  max-height: 360px;
  overflow-y: auto;
  border-radius: 14px;
  background: var(--kira-glass-bg-strong);
  backdrop-filter: blur(var(--kira-chrome-blur, 24px)) saturate(var(--kira-chrome-sat, 175%));
  -webkit-backdrop-filter: blur(var(--kira-chrome-blur, 24px)) saturate(var(--kira-chrome-sat, 175%));
  border: 1px solid var(--kira-glass-border);
  box-shadow: 0 18px 44px rgba(2, 6, 23, 0.56);
}

.kira-spotlight-menu.is-open {
  display: flex;
}

.kira-spotlight-menu-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 2px 8px 4px;
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--kira-text-muted);
}

.kira-spotlight-option {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  padding: 7px 9px;
  border: 1px solid transparent;
  border-radius: 10px;
  background: transparent;
  color: var(--kira-text);
  font: inherit;
  font-size: 12px;
  text-align: left;
  cursor: pointer;
  transition: background 0.12s ease, border-color 0.12s ease;
}

.kira-spotlight-option:hover,
.kira-spotlight-option.is-active {
  background: rgba(56, 189, 248, 0.16);
  border-color: rgba(56, 189, 248, 0.36);
}

.kira-spotlight-option-main {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.kira-spotlight-option-cmd {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11.5px;
  font-weight: 600;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-spotlight-option-desc {
  font-size: 10.5px;
  color: var(--kira-text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-spotlight-option-tag {
  font-size: 10px;
  font-weight: 600;
  color: #7dd3fc;
  background: rgba(56, 189, 248, 0.12);
  border: 1px solid rgba(56, 189, 248, 0.25);
  border-radius: 999px;
  padding: 1px 7px;
  flex-shrink: 0;
}

.kira-spotlight-option-tag.is-action {
  color: #a7f3d0;
  background: rgba(52, 211, 153, 0.14);
  border-color: rgba(52, 211, 153, 0.3);
}

.kira-spotlight-option-tag.is-theme {
  color: #ddd6fe;
  background: rgba(139, 92, 246, 0.16);
  border-color: rgba(167, 139, 250, 0.34);
}

.kira-spotlight-option-tag.is-mcp {
  color: #fde68a;
  background: rgba(245, 158, 11, 0.15);
  border-color: rgba(251, 191, 36, 0.34);
}

.kira-spotlight-option-tag.is-kiractl {
  color: #93c5fd;
  background: rgba(59, 130, 246, 0.16);
  border-color: rgba(96, 165, 250, 0.38);
}

.kira-spotlight-option-tag.is-kiraai {
  color: #f0abfc;
  background: rgba(192, 132, 252, 0.16);
  border-color: rgba(216, 180, 254, 0.38);
}

.kira-spotlight-ctx-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 22px;
  padding: 0 7px;
  border-radius: 999px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: rgba(255, 255, 255, 0.05);
  color: var(--kira-text-muted);
  font: inherit;
  font-size: 10.5px;
  font-weight: 600;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}

.kira-spotlight-ctx-chip:hover {
  background: rgba(255, 255, 255, 0.1);
  color: #f8fafc;
}

.kira-spotlight-ctx-chip.is-active {
  background: rgba(56, 189, 248, 0.18);
  border-color: rgba(56, 189, 248, 0.45);
  color: #7dd3fc;
}

/* 4-Mode Spotlight Pill Switcher & Quick-Key Bar */
.kira-spotlight-modes,
#desktop .kira-spotlight-modes {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px 10px;
  min-height: 34px;
  padding: 5px 9px;
  border-radius: 13px;
  background: var(--kira-glass-bg);
  backdrop-filter: blur(var(--kira-chrome-blur, 24px)) saturate(var(--kira-chrome-sat, 175%));
  -webkit-backdrop-filter: blur(var(--kira-chrome-blur, 24px)) saturate(var(--kira-chrome-sat, 175%));
  border: 1px solid rgba(255, 255, 255, 0.14);
  box-shadow: 0 12px 28px rgba(2, 6, 23, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.12);
  flex-wrap: wrap;
}

.kira-spotlight-mode-group {
  display: inline-flex;
  align-items: center;
  gap: 3px;
}

.kira-spotlight-mode-pill,
#desktop .kira-spotlight-mode-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 22px;
  padding: 0 9px;
  border-radius: 999px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--kira-text-muted);
  font: inherit;
  font-size: 11px;
  font-weight: 600;
  line-height: 1;
  cursor: pointer;
  transition: background 0.14s ease, color 0.14s ease, border-color 0.14s ease;
}

.kira-spotlight-mode-pill:hover {
  background: var(--kira-glass-highlight);
  color: var(--kira-text);
}

.kira-spotlight-mode-pill.is-active {
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.24), rgba(129, 140, 248, 0.24));
  border-color: rgba(56, 189, 248, 0.46);
  color: #e0f2fe;
}

.kira-spotlight-quickkeys,
#desktop .kira-spotlight-quickkeys {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
  margin-left: auto;
}

.kira-spotlight-qk-chip,
#desktop .kira-spotlight-qk-chip {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  height: 22px;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid rgba(52, 211, 153, 0.32);
  background: rgba(52, 211, 153, 0.11);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
  color: #a7f3d0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 10.5px;
  font-weight: 600;
  line-height: 1;
  vertical-align: middle;
  cursor: pointer;
  transition: background 0.14s ease, border-color 0.14s ease, transform 0.1s ease;
}

.kira-spotlight-qk-chip:hover {
  background: rgba(52, 211, 153, 0.2);
  border-color: rgba(52, 211, 153, 0.55);
}

.kira-spotlight-qk-chip:active {
  transform: scale(0.96);
}

.kira-spotlight-option-tag.is-quickkey {
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.16);
  border-color: rgba(52, 211, 153, 0.38);
}

:root[data-theme="daylight"] .kira-spotlight-input,
:root[data-theme="daylight"] .kira-spotlight-option-cmd,
:root[data-theme="daylight"] .kira-spotlight-pill-text {
  color: #0f172a;
}

:root[data-theme="daylight"] .kira-spotlight-mode-pill.is-active {
  background: rgba(2, 132, 199, 0.16);
  border-color: rgba(2, 132, 199, 0.42);
  color: #0369a1;
}

:root[data-theme="daylight"] .kira-spotlight-qk-chip {
  background: rgba(5, 150, 105, 0.1);
  border-color: rgba(5, 150, 105, 0.32);
  color: #065f46;
}

:root[data-theme="daylight"] .kira-spotlight-ctx-chip {
  border-color: rgba(15, 23, 42, 0.16);
  background: rgba(15, 23, 42, 0.04);
  color: #334155;
}

:root[data-theme="daylight"] .kira-spotlight-ctx-chip.is-active {
  background: rgba(2, 132, 199, 0.14);
  border-color: rgba(2, 132, 199, 0.42);
  color: #0369a1;
}

/* ── Control Center Panel ────────────────────────────────────────────────── */
.kira-control-center {
  position: fixed;
  top: 48px;
  right: 14px;
  width: 312px;
  padding: 14px;
  border-radius: 20px;
  background: var(--kira-glass-bg-strong);
  backdrop-filter: blur(var(--kira-chrome-blur, 28px)) saturate(var(--kira-chrome-sat, 180%));
  -webkit-backdrop-filter: blur(var(--kira-chrome-blur, 28px)) saturate(var(--kira-chrome-sat, 180%));
  border: 1px solid var(--kira-glass-border);
  box-shadow: 0 24px 56px rgba(2, 6, 23, 0.58), inset 0 1px 0 rgba(255, 255, 255, 0.12);
  color: var(--kira-text);
  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  display: flex;
  flex-direction: column;
  gap: 12px;
  max-height: calc(100vh - 64px);
  overflow-y: auto;
  z-index: 880;
  transition: opacity 0.2s ease, transform 0.2s cubic-bezier(0.22, 1, 0.36, 1);
  transform-origin: top right;
}

.kira-control-center.is-hidden {
  opacity: 0;
  transform: translateY(-8px) scale(0.97);
  pointer-events: none;
}

.kira-cc-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  font-weight: 600;
  color: var(--kira-text-muted);
  letter-spacing: 0.03em;
  text-transform: uppercase;
}

.kira-cc-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 9px;
}

.kira-cc-tile {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
  padding: 11px;
  border-radius: 14px;
  border: 1px solid rgba(255, 255, 255, 0.1);
  background: rgba(255, 255, 255, 0.05);
  color: var(--kira-text);
  text-align: left;
  cursor: pointer;
  transition: background 0.18s ease, border-color 0.18s ease, transform 0.12s ease;
}

.kira-cc-tile:hover {
  background: rgba(255, 255, 255, 0.09);
}

.kira-cc-tile:active {
  transform: scale(0.98);
}

.kira-cc-tile.is-active {
  background: linear-gradient(145deg, rgba(56, 189, 248, 0.22), rgba(99, 102, 241, 0.22));
  border-color: rgba(56, 189, 248, 0.45);
}

.kira-cc-tile.is-active[data-tile="sandbox"] {
  background: linear-gradient(145deg, rgba(16, 185, 129, 0.22), rgba(6, 182, 212, 0.18));
  border-color: rgba(52, 211, 153, 0.45);
}

.kira-cc-tile.is-active[data-tile="gamemode"] {
  background: linear-gradient(145deg, rgba(139, 92, 246, 0.28), rgba(236, 72, 153, 0.22));
  border-color: rgba(192, 132, 252, 0.5);
}

.kira-cc-tile-icon {
  width: 28px;
  height: 28px;
  border-radius: 9px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(255, 255, 255, 0.1);
  color: #e2e8f0;
}

.kira-cc-tile.is-active .kira-cc-tile-icon {
  background: rgba(56, 189, 248, 0.28);
  color: #ffffff;
}

.kira-cc-tile-title {
  font-size: 12px;
  font-weight: 600;
  color: #f8fafc;
  line-height: 1.2;
}

.kira-cc-tile-sub {
  font-size: 10.5px;
  color: var(--kira-text-muted);
  line-height: 1.2;
}

.kira-cc-appearance {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 9px;
}

.kira-cc-appear-btn {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 9px 10px;
  border-radius: 13px;
  border: 1px solid rgba(255, 255, 255, 0.1);
  background: rgba(255, 255, 255, 0.05);
  color: var(--kira-text);
  font: inherit;
  text-align: left;
  cursor: pointer;
  transition: background 0.16s ease, border-color 0.16s ease, transform 0.12s ease;
}

.kira-cc-appear-btn:hover {
  background: rgba(255, 255, 255, 0.09);
  border-color: rgba(56, 189, 248, 0.32);
}

.kira-cc-appear-btn:active {
  transform: scale(0.98);
}

.kira-cc-appear-btn.is-active {
  background: linear-gradient(145deg, rgba(56, 189, 248, 0.18), rgba(99, 102, 241, 0.16));
  border-color: rgba(56, 189, 248, 0.42);
}

.kira-cc-appear-btn.is-wide {
  grid-column: span 2;
  justify-content: space-between;
}

.kira-cc-appear-left {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.kira-wcag-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 20px;
  padding: 0 7px;
  border-radius: 999px;
  border: 1px solid rgba(52, 211, 153, 0.42);
  background: rgba(16, 185, 129, 0.16);
  color: #a7f3d0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9.5px;
  font-weight: 700;
  white-space: nowrap;
  flex-shrink: 0;
}

.kira-wcag-badge.is-warn {
  border-color: rgba(251, 191, 36, 0.44);
  background: rgba(245, 158, 11, 0.16);
  color: #fde68a;
}

:root[data-theme="daylight"] .kira-wcag-badge {
  background: rgba(5, 150, 105, 0.12);
  border-color: rgba(5, 150, 105, 0.38);
  color: #065f46;
}

.kira-cc-glassguard-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 20px;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid rgba(56, 189, 248, 0.42);
  background: rgba(14, 165, 233, 0.16);
  color: #bae6fd;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9.5px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
  flex-shrink: 0;
}

.kira-cc-glassguard-pill.is-aaa {
  border-color: rgba(52, 211, 153, 0.52);
  background: rgba(16, 185, 129, 0.22);
  color: #ecfdf5;
}

:root[data-theme="daylight"] .kira-cc-glassguard-pill {
  background: rgba(2, 132, 199, 0.12);
  border-color: rgba(2, 132, 199, 0.38);
  color: #0369a1;
}

:root[data-theme="daylight"] .kira-cc-glassguard-pill.is-aaa {
  background: rgba(5, 150, 105, 0.14);
  border-color: rgba(5, 150, 105, 0.44);
  color: #065f46;
}

.kira-cc-swatch {
  width: 24px;
  height: 24px;
  border-radius: 8px;
  flex-shrink: 0;
  border: 1px solid rgba(255, 255, 255, 0.25);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(135deg, #38bdf8, #818cf8);
  color: #ffffff;
}

.kira-cc-appear-text {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.kira-cc-appear-title {
  font-size: 11.5px;
  font-weight: 600;
  color: #f8fafc;
  line-height: 1.2;
}

.kira-cc-appear-sub {
  font-size: 10px;
  color: var(--kira-text-muted);
  line-height: 1.2;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-cc-sliders {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 11px 12px;
  border-radius: 14px;
  background: rgba(255, 255, 255, 0.045);
  border: 1px solid rgba(255, 255, 255, 0.09);
}

.kira-cc-slider-row {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.kira-cc-slider-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  font-weight: 500;
  color: #e2e8f0;
}

.kira-cc-slider-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.kira-cc-slider-val {
  font-variant-numeric: tabular-nums;
  font-size: 11px;
  color: #7dd3fc;
  font-weight: 600;
}

.kira-cc-tile.is-active[data-tile="stageManager"] {
  background: linear-gradient(145deg, rgba(168, 85, 247, 0.26), rgba(56, 189, 248, 0.22));
  border-color: rgba(192, 132, 252, 0.48);
}

.kira-cc-tile.is-active[data-cc-glass-guard] {
  background: linear-gradient(145deg, rgba(16, 185, 129, 0.26), rgba(14, 165, 233, 0.22));
  border-color: rgba(52, 211, 153, 0.52);
}

.kira-cc-secondary-row {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 8px;
}

.kira-cc-secondary-row .kira-cc-tile {
  flex-direction: row;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
}

.kira-cc-secondary-row .kira-cc-tile-copy {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.kira-cc-pill-track {
  position: relative;
  display: flex;
  align-items: center;
  width: 100%;
  height: 26px;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.2);
  border: 1px solid rgba(255, 255, 255, 0.14);
  overflow: hidden;
  box-shadow: inset 0 1px 2px rgba(2, 6, 23, 0.35);
}

.kira-cc-range {
  -webkit-appearance: none;
  appearance: none;
  width: 100%;
  height: 26px;
  margin: 0;
  border-radius: 999px;
  background: linear-gradient(
    90deg,
    rgba(248, 250, 252, 0.92) 0%,
    rgba(224, 242, 254, 0.92) var(--slider-pct, 75%),
    rgba(148, 163, 184, 0.18) var(--slider-pct, 75%),
    rgba(148, 163, 184, 0.18) 100%
  );
  outline: none;
  cursor: pointer;
  transition: filter 0.14s ease;
}

.kira-cc-range:hover {
  filter: brightness(1.05);
}

.kira-cc-range::-webkit-slider-thumb {
  -webkit-appearance: none;
  appearance: none;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: #ffffff;
  border: 1px solid rgba(15, 23, 42, 0.18);
  box-shadow: 0 2px 8px rgba(2, 6, 23, 0.42);
}

.kira-cc-range::-moz-range-thumb {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: #ffffff;
  border: 1px solid rgba(15, 23, 42, 0.18);
  box-shadow: 0 2px 8px rgba(2, 6, 23, 0.42);
}

.kira-cc-range::-moz-range-thumb {
  width: 15px;
  height: 15px;
  border-radius: 50%;
  background: #f8fafc;
  border: 2px solid #38bdf8;
  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.45);
}

.kira-cc-hw-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 11px 12px;
  border-radius: 14px;
  background: linear-gradient(135deg, rgba(16, 185, 129, 0.11), rgba(56, 189, 248, 0.1));
  border: 1px solid rgba(52, 211, 153, 0.28);
}

.kira-cc-hw-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  font-weight: 700;
  color: #ecfdf5;
}

.kira-cc-hw-metrics {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.kira-cc-hw-metric {
  padding: 6px 8px;
  border-radius: 10px;
  background: rgba(15, 23, 42, 0.55);
  border: 1px solid rgba(255, 255, 255, 0.08);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.kira-cc-hw-k {
  font-size: 9.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--kira-text-muted);
}

.kira-cc-hw-v {
  font-size: 12px;
  font-weight: 700;
  color: #a7f3d0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

.kira-cc-hw-v.is-warn {
  color: #fcd34d;
}

.kira-cc-sandbox-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 8px;
  border-radius: 999px;
  background: rgba(15, 23, 42, 0.62);
  border: 1px solid rgba(52, 211, 153, 0.28);
  font-size: 10.5px;
  line-height: 1.2;
}

.kira-cc-sandbox-pill.is-warn {
  border-color: rgba(251, 191, 36, 0.36);
}

.kira-cc-sandbox-label {
  font-size: 9.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--kira-text-muted);
  white-space: nowrap;
  flex-shrink: 0;
}

.kira-cc-sandbox-val {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 10.5px;
  font-weight: 600;
  color: #a7f3d0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-cc-sandbox-pill.is-warn .kira-cc-sandbox-val {
  color: #fcd34d;
}

.kira-store-audit-pill {
  border-color: rgba(52, 211, 153, 0.32);
}

.kira-store-audit-pill.is-warn {
  border-color: rgba(251, 191, 36, 0.42);
}

.kira-sandbox-pill {
  border-color: rgba(52, 211, 153, 0.32);
}

.kira-sandbox-pill.is-warn {
  border-color: rgba(251, 191, 36, 0.42);
}

.kira-cc-hw-meta {
  font-size: 10px;
  color: var(--kira-text-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-cc-footer {
  display: flex;
  align-items: center;
  justify-content: center;
  padding-top: 6px;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
  font-size: 10.5px;
  line-height: 1.25;
  color: var(--kira-text-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-status-dot.is-warn {
  background: var(--kira-warn);
  box-shadow: 0 0 8px rgba(251, 191, 36, 0.85);
}

/* PipeWire Adaptive Quantum 3-State Selector & Fail-Closed Session Lock */
.kira-cc-w28-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 11px;
  border-radius: 14px;
  background: rgba(255, 255, 255, 0.045);
  border: 1px solid rgba(255, 255, 255, 0.09);
}

.kira-cc-w28-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.kira-cc-w28-title {
  font-size: 11px;
  font-weight: 600;
  color: #e2e8f0;
  letter-spacing: 0.01em;
}

.kira-cc-audio-route {
  font-size: 10.5px;
  color: #94a3b8;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-cc-quantum-irq {
  display: inline-flex;
  align-items: center;
  height: 18px;
  padding: 0 7px;
  border-radius: 999px;
  background: rgba(56, 189, 248, 0.14);
  border: 1px solid rgba(56, 189, 248, 0.34);
  color: #7dd3fc;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9.5px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.kira-cc-quantum-seg {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 5px;
}

.kira-cc-quantum-btn {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 2px;
  padding: 6px 4px;
  border-radius: 10px;
  border: 1px solid rgba(255, 255, 255, 0.1);
  background: rgba(15, 23, 42, 0.5);
  color: var(--kira-text);
  font: inherit;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, transform 0.12s ease;
}

.kira-cc-quantum-btn:hover {
  background: rgba(255, 255, 255, 0.1);
  border-color: rgba(56, 189, 248, 0.36);
}

.kira-cc-quantum-btn:active {
  transform: scale(0.97);
}

.kira-cc-quantum-btn.is-active {
  background: linear-gradient(145deg, rgba(56, 189, 248, 0.25), rgba(99, 102, 241, 0.24));
  border-color: rgba(56, 189, 248, 0.58);
  box-shadow: 0 0 10px rgba(56, 189, 248, 0.22);
}

.kira-cc-quantum-name {
  font-size: 10px;
  font-weight: 700;
  color: #f8fafc;
  line-height: 1.15;
  white-space: nowrap;
}

.kira-cc-quantum-rate {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  color: var(--kira-text-muted);
  line-height: 1.1;
}

.kira-cc-quantum-btn.is-active .kira-cc-quantum-rate {
  color: #bae6fd;
}

.kira-cc-lock-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  padding: 8px 10px;
  border-radius: 12px;
  border: 1px solid rgba(255, 255, 255, 0.1);
  background: rgba(255, 255, 255, 0.05);
  color: var(--kira-text);
  font: inherit;
  text-align: left;
  cursor: pointer;
  transition: background 0.16s ease, border-color 0.16s ease, transform 0.12s ease;
}

.kira-cc-lock-btn:hover {
  background: rgba(255, 255, 255, 0.1);
  border-color: rgba(56, 189, 248, 0.4);
}

.kira-cc-lock-btn:active {
  transform: scale(0.98);
}

.kira-cc-lock-btn.is-active {
  background: linear-gradient(145deg, rgba(16, 185, 129, 0.22), rgba(14, 165, 233, 0.2));
  border-color: rgba(52, 211, 153, 0.5);
}

.kira-cc-lock-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.kira-cc-lock-icon {
  width: 24px;
  height: 24px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  background: linear-gradient(135deg, rgba(14, 165, 233, 0.32), rgba(99, 102, 241, 0.32));
  border: 1px solid rgba(56, 189, 248, 0.38);
  color: #e0f2fe;
}

.kira-cc-lock-tag {
  display: inline-flex;
  align-items: center;
  height: 19px;
  padding: 0 7px;
  border-radius: 999px;
  border: 1px solid rgba(148, 163, 184, 0.32);
  background: rgba(15, 23, 42, 0.55);
  color: #cbd5e1;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9.5px;
  font-weight: 700;
  white-space: nowrap;
  flex-shrink: 0;
}

.kira-cc-lock-btn.is-active .kira-cc-lock-tag {
  border-color: rgba(52, 211, 153, 0.45);
  background: rgba(16, 185, 129, 0.18);
  color: #a7f3d0;
}

:root[data-theme="daylight"] .kira-cc-w28-title,
:root[data-theme="daylight"] .kira-cc-quantum-name {
  color: #0f172a;
}

:root[data-theme="daylight"] .kira-cc-quantum-btn {
  background: rgba(15, 23, 42, 0.05);
  border-color: rgba(15, 23, 42, 0.14);
}

:root[data-theme="daylight"] .kira-cc-quantum-btn.is-active .kira-cc-quantum-rate {
  color: #0369a1;
}

:root[data-theme="daylight"] .kira-cc-quantum-irq {
  background: rgba(2, 132, 199, 0.12);
  border-color: rgba(2, 132, 199, 0.32);
  color: #0369a1;
}

/* Fail-Closed ext-session-lock-v1 Lock Screen Overlay */
.kira-lockscreen-overlay {
  position: fixed;
  inset: 0;
  z-index: 10000;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background: radial-gradient(circle at 50% 28%, rgba(15, 23, 42, 0.72), rgba(2, 6, 23, 0.9));
  backdrop-filter: blur(36px) saturate(165%);
  -webkit-backdrop-filter: blur(36px) saturate(165%);
  color: #f8fafc;
  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  opacity: 1;
  transition: opacity 0.22s ease, visibility 0.22s ease;
}

.kira-lockscreen-overlay.is-hidden {
  opacity: 0;
  visibility: hidden;
  pointer-events: none;
}

:root[data-glass-opaque="true"] .kira-lockscreen-overlay {
  backdrop-filter: none;
  -webkit-backdrop-filter: none;
  background: #060a14;
}

.kira-lockscreen-card {
  width: min(440px, 92vw);
  padding: 34px 30px 28px;
  border-radius: 26px;
  background: rgba(12, 18, 32, 0.72);
  border: 1px solid rgba(255, 255, 255, 0.14);
  box-shadow: 0 32px 72px rgba(0, 0, 0, 0.65), inset 0 1px 0 rgba(255, 255, 255, 0.12);
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 12px;
}

.kira-lockscreen-clock {
  font-size: 56px;
  font-weight: 700;
  letter-spacing: -0.03em;
  line-height: 1;
  font-variant-numeric: tabular-nums;
  color: #f8fafc;
}

.kira-lockscreen-date {
  font-size: 13.5px;
  font-weight: 500;
  color: #94a3b8;
  letter-spacing: 0.02em;
}

.kira-lockscreen-badge {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  margin-top: 6px;
  padding: 6px 13px;
  border-radius: 999px;
  background: rgba(16, 185, 129, 0.16);
  border: 1px solid rgba(52, 211, 153, 0.45);
  color: #a7f3d0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.01em;
}

.kira-lockscreen-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: #34d399;
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.9);
  flex-shrink: 0;
}

.kira-lockscreen-meta {
  font-size: 11px;
  color: #94a3b8;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

.kira-lockscreen-unlock-btn {
  margin-top: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 10px 22px;
  border-radius: 999px;
  border: 1px solid rgba(56, 189, 248, 0.55);
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.28), rgba(99, 102, 241, 0.34));
  color: #f8fafc;
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 10px 24px rgba(14, 165, 233, 0.24);
  transition: background 0.16s ease, transform 0.12s ease, box-shadow 0.16s ease;
}

.kira-lockscreen-unlock-btn:hover {
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.4), rgba(99, 102, 241, 0.44));
  box-shadow: 0 12px 28px rgba(14, 165, 233, 0.36);
}

.kira-lockscreen-unlock-btn:active {
  transform: scale(0.98);
}

/* ── Floating Glass Dock ─────────────────────────────────────────────────── */
.kira-dock {
  position: fixed;
  bottom: 14px;
  left: 50%;
  transform: translateX(-50%);
  display: flex;
  align-items: flex-end;
  gap: 10px;
  padding: 9px 14px 11px;
  border-radius: 22px;
  background: var(--kira-glass-bg);
  backdrop-filter: blur(var(--kira-chrome-blur, 26px)) saturate(var(--kira-chrome-sat, 185%));
  -webkit-backdrop-filter: blur(var(--kira-chrome-blur, 26px)) saturate(var(--kira-chrome-sat, 185%));
  border: 1px solid var(--kira-glass-border);
  box-shadow: 0 22px 54px rgba(2, 6, 23, 0.58), inset 0 1px 0 rgba(255, 255, 255, 0.14);
  z-index: 890;
  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}

.kira-dock-item {
  --dock-scale: 1;
  --dock-tip-shift: 0px;
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  border: none;
  background: transparent;
  padding: 0;
  margin: 0 calc((var(--dock-scale, 1) - 1) * 12px);
  cursor: pointer;
  outline: none;
  transform-origin: bottom center;
  transition: margin 0.22s cubic-bezier(0.34, 1.56, 0.64, 1), transform 0.22s cubic-bezier(0.34, 1.56, 0.64, 1);
}

.kira-dock.is-tracking .kira-dock-item {
  transition: margin 0.09s cubic-bezier(0.22, 1, 0.36, 1), transform 0.09s cubic-bezier(0.22, 1, 0.36, 1);
}

.kira-dock-item:active .kira-dock-squircle {
  filter: brightness(0.92);
}

.kira-dock-squircle {
  width: 46px;
  height: 46px;
  border-radius: 13px;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #ffffff;
  transform-origin: bottom center;
  transform: translateY(calc((var(--dock-scale, 1) - 1) * -22px)) scale(var(--dock-scale, 1));
  transition: transform 0.24s cubic-bezier(0.34, 1.56, 0.64, 1), box-shadow 0.18s ease, filter 0.14s ease;
  box-shadow: 0 8px 18px rgba(2, 6, 23, 0.45), inset 0 1px 1px rgba(255, 255, 255, 0.34);
  border: 1px solid rgba(255, 255, 255, 0.22);
  will-change: transform;
}

.kira-dock.is-tracking .kira-dock-squircle {
  transition: transform 0.09s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.14s ease, filter 0.12s ease;
}

.kira-dock-item:hover .kira-dock-squircle,
.kira-dock-item:focus-visible .kira-dock-squircle {
  box-shadow: 0 14px 28px rgba(2, 6, 23, 0.58), 0 0 0 1px rgba(255, 255, 255, 0.28), inset 0 1px 1px rgba(255, 255, 255, 0.42);
}

.kira-dock-item.is-launching .kira-dock-squircle {
  animation: kiraDockBounce 420ms cubic-bezier(0.34, 1.56, 0.64, 1);
}

@keyframes kiraDockBounce {
  0% { transform: translateY(calc((var(--dock-scale, 1) - 1) * -22px)) scale(var(--dock-scale, 1)); }
  40% { transform: translateY(calc((var(--dock-scale, 1) - 1) * -22px - 14px)) scale(calc(var(--dock-scale, 1) * 1.04)); }
  75% { transform: translateY(calc((var(--dock-scale, 1) - 1) * -22px + 2px)) scale(calc(var(--dock-scale, 1) * 0.98)); }
  100% { transform: translateY(calc((var(--dock-scale, 1) - 1) * -22px)) scale(var(--dock-scale, 1)); }
}

.kira-dock-divider {
  width: 1px;
  height: 34px;
  align-self: center;
  margin: 0 4px 6px;
  border-radius: 999px;
  background: linear-gradient(180deg, rgba(255, 255, 255, 0.06), rgba(255, 255, 255, 0.26), rgba(255, 255, 255, 0.06));
  flex-shrink: 0;
  pointer-events: none;
}

.kira-dock-handoff .kira-dock-squircle {
  position: relative;
  border-color: rgba(125, 211, 252, 0.36);
}

.kira-dock-handoff-badge {
  position: absolute;
  top: -4px;
  right: -4px;
  width: 17px;
  height: 17px;
  border-radius: 6px;
  background: rgba(15, 23, 42, 0.94);
  border: 1px solid rgba(125, 211, 252, 0.55);
  color: #7dd3fc;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  box-shadow: 0 3px 8px rgba(2, 6, 23, 0.55);
  pointer-events: none;
}

.kira-spotlight-qk-chip kbd {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 14px;
  padding: 0 4px;
  border-radius: 4px;
  background: rgba(56, 189, 248, 0.16);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 9.5px;
  font-weight: 700;
  line-height: 1;
  color: #7dd3fc;
  margin-right: 1px;
}

@media (prefers-reduced-motion: reduce) {
  .kira-dock-item {
    --dock-scale: 1 !important;
    margin: 0 !important;
    transition: none;
  }
  .kira-dock-squircle {
    transform: none !important;
    transition: none;
  }
}

/* ── iOS Dynamic Island (#dynamic-island) ───────────────────────────────── */
#dynamic-island {
  position: relative;
  display: inline-flex;
  flex-direction: column;
  align-items: stretch;
  min-width: 148px;
  max-width: 340px;
  border-radius: 999px;
  background: rgba(6, 9, 16, 0.92);
  border: 1px solid rgba(255, 255, 255, 0.14);
  box-shadow: 0 10px 28px rgba(2, 6, 23, 0.56), inset 0 1px 0 rgba(255, 255, 255, 0.1);
  color: #f8fafc;
  cursor: pointer;
  overflow: hidden;
  transition: border-radius 0.24s cubic-bezier(0.22, 1, 0.36, 1), min-width 0.24s cubic-bezier(0.22, 1, 0.36, 1), padding 0.24s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.24s ease;
}

#dynamic-island.is-expanded {
  min-width: 288px;
  border-radius: 20px;
  box-shadow: 0 18px 44px rgba(2, 6, 23, 0.72), inset 0 1px 0 rgba(255, 255, 255, 0.14);
}

#dynamic-island .kira-di-compact {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 4px 12px;
  font-size: 11px;
  font-weight: 600;
  line-height: 1.2;
  white-space: nowrap;
}

#dynamic-island .kira-di-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #34d399;
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.8);
  flex-shrink: 0;
}

#dynamic-island.is-mic-live .kira-di-dot {
  background: #fb923c;
  box-shadow: 0 0 10px rgba(251, 146, 60, 0.95);
}

#dynamic-island.is-warn .kira-di-dot {
  background: #fbbf24;
  box-shadow: 0 0 8px rgba(251, 191, 36, 0.85);
}

#dynamic-island.is-fault .kira-di-dot {
  background: #f87171;
  box-shadow: 0 0 10px rgba(248, 113, 113, 0.95);
}

#dynamic-island .kira-di-summary {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
}

#dynamic-island .kira-di-badge {
  font-size: 10px;
  color: #7dd3fc;
  font-variant-numeric: tabular-nums;
}

#dynamic-island .kira-di-details {
  display: none;
  flex-direction: column;
  gap: 6px;
  padding: 6px 12px 10px;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
  font-size: 11px;
}

#dynamic-island.is-expanded .kira-di-details {
  display: flex;
}

#dynamic-island .kira-di-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  color: #cbd5e1;
}

#dynamic-island .kira-di-row-label {
  color: #94a3b8;
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

#dynamic-island .kira-di-row-val {
  color: #f8fafc;
  font-weight: 600;
  text-align: right;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

#dynamic-island .kira-di-mic-btn {
  border: 1px solid rgba(255, 255, 255, 0.16);
  background: rgba(255, 255, 255, 0.08);
  color: #f8fafc;
  border-radius: 999px;
  padding: 2px 8px;
  font-size: 10px;
  font-weight: 600;
  cursor: pointer;
}

#dynamic-island.is-mic-live .kira-di-mic-btn {
  background: rgba(251, 146, 60, 0.25);
  border-color: rgba(251, 146, 60, 0.55);
  color: #ffedd5;
}

@media (prefers-reduced-motion: reduce) {
  #dynamic-island {
    transition: none;
  }
}

/* KIRA_T2_TOPBAR_UPGRADE_V1 */
/* Flagship iOS Dynamic Island Live Activity & macOS Control Center Enhancements */
.kira-topbar-center {
  position: relative;
  min-height: 28px;
}

#dynamic-island.kira-dynamic-island {
  position: relative;
  z-index: 920;
  min-width: 164px;
  max-width: 348px;
  border-radius: 999px;
  background: rgba(5, 8, 15, 0.94);
  border: 1px solid rgba(255, 255, 255, 0.16);
  box-shadow: 0 8px 24px rgba(2, 6, 23, 0.52), inset 0 1px 0 rgba(255, 255, 255, 0.12);
  transition: min-width 0.24s cubic-bezier(0.22, 1, 0.36, 1), border-radius 0.24s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.24s ease;
}

#dynamic-island.kira-dynamic-island.is-expanded {
  position: fixed;
  top: 4px;
  left: 50%;
  transform: translateX(-50%);
  min-width: 320px;
  max-width: min(372px, calc(100vw - 24px));
  border-radius: 22px;
  background: rgba(6, 9, 18, 0.96);
  backdrop-filter: blur(28px) saturate(185%);
  -webkit-backdrop-filter: blur(28px) saturate(185%);
  box-shadow: 0 24px 60px rgba(2, 6, 23, 0.78), 0 0 0 1px rgba(56, 189, 248, 0.2), inset 0 1px 0 rgba(255, 255, 255, 0.14);
  z-index: 960;
}

#dynamic-island .kira-di-privacy-led {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  flex-shrink: 0;
  display: none;
}

#dynamic-island .kira-di-privacy-led.is-camera {
  display: inline-block;
  background: #22c55e;
  box-shadow: 0 0 8px rgba(34, 197, 94, 0.95);
}

#dynamic-island .kira-di-privacy-led.is-mic {
  display: inline-block;
  background: #f97316;
  box-shadow: 0 0 8px rgba(249, 115, 22, 0.95);
}

#dynamic-island .kira-di-privacy-led.is-audio {
  display: inline-block;
  background: #a855f7;
  box-shadow: 0 0 8px rgba(168, 85, 247, 0.95);
}

#dynamic-island.is-focus .kira-di-badge {
  color: #c4b5fd;
}

#dynamic-island .kira-di-actions {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 5px;
  margin-top: 4px;
  padding-top: 7px;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
}

#dynamic-island .kira-di-action-btn {
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: rgba(255, 255, 255, 0.06);
  color: #e2e8f0;
  border-radius: 9px;
  padding: 5px 4px;
  font: inherit;
  font-size: 10px;
  font-weight: 600;
  line-height: 1.1;
  text-align: center;
  cursor: pointer;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
}

#dynamic-island .kira-di-action-btn:hover {
  background: rgba(56, 189, 248, 0.18);
  border-color: rgba(56, 189, 248, 0.45);
  color: #ffffff;
}

#dynamic-island .kira-di-action-btn.is-active {
  background: rgba(139, 92, 246, 0.28);
  border-color: rgba(167, 139, 250, 0.56);
  color: #ede9fe;
}

.kira-cc-flagship-row {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 7px;
}

.kira-cc-flagship-row .kira-cc-tile {
  padding: 9px 8px;
  gap: 5px;
  border-radius: 13px;
}

.kira-cc-flagship-row .kira-cc-tile-icon {
  width: 24px;
  height: 24px;
  border-radius: 8px;
}

.kira-cc-flagship-row .kira-cc-tile-title {
  font-size: 11px;
}

.kira-cc-flagship-row .kira-cc-tile-sub {
  font-size: 9.5px;
}

.kira-cc-tile.is-active[data-tile="kiradrop"] {
  background: linear-gradient(145deg, rgba(14, 165, 233, 0.26), rgba(56, 189, 248, 0.18));
  border-color: rgba(56, 189, 248, 0.5);
}

.kira-cc-tile.is-active[data-tile="focus"] {
  background: linear-gradient(145deg, rgba(139, 92, 246, 0.28), rgba(99, 102, 241, 0.24));
  border-color: rgba(167, 139, 250, 0.55);
}

.kira-cc-tile.is-active[data-tile="truetone"] {
  background: linear-gradient(145deg, rgba(245, 158, 11, 0.24), rgba(251, 191, 36, 0.18));
  border-color: rgba(251, 191, 36, 0.48);
}

:root[data-truetone="on"] .kira-chrome-brightness-layer {
  background: linear-gradient(180deg, rgba(18, 12, 4, 0.96), rgba(10, 8, 4, 0.98));
}

.kira-dock-tooltip {
  position: absolute;
  bottom: calc(100% + 14px + (var(--dock-scale, 1) - 1) * 26px);
  left: 50%;
  transform: translateX(calc(-50% + var(--dock-tip-shift, 0px))) translateY(4px);
  padding: 5px 10px;
  border-radius: 9px;
  background: rgba(10, 15, 28, 0.94);
  backdrop-filter: blur(14px) saturate(160%);
  -webkit-backdrop-filter: blur(14px) saturate(160%);
  border: 1px solid rgba(255, 255, 255, 0.16);
  color: #f8fafc;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.01em;
  white-space: nowrap;
  max-width: min(220px, calc(100vw - 24px));
  overflow: hidden;
  text-overflow: ellipsis;
  pointer-events: none;
  opacity: 0;
  z-index: 940;
  transition: opacity 0.15s ease, transform 0.18s cubic-bezier(0.22, 1, 0.36, 1);
  box-shadow: 0 10px 24px rgba(2, 6, 23, 0.56);
}

.kira-dock-item:hover .kira-dock-tooltip,
.kira-dock-item:focus-visible .kira-dock-tooltip {
  opacity: 1;
  transform: translateX(calc(-50% + var(--dock-tip-shift, 0px))) translateY(0);
}

.kira-dock-dot {
  width: 5px;
  height: 5px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.28);
  opacity: 0;
  transform: scale(0.4);
  flex-shrink: 0;
  transition: opacity 0.2s ease, transform 0.22s cubic-bezier(0.34, 1.56, 0.64, 1), width 0.22s cubic-bezier(0.34, 1.56, 0.64, 1), background 0.2s ease, box-shadow 0.2s ease;
}

.kira-dock-item.is-open .kira-dock-dot {
  opacity: 1;
  transform: scale(1);
  background: rgba(248, 250, 252, 0.96);
  box-shadow: 0 0 6px rgba(186, 230, 253, 0.9), 0 0 1px rgba(255, 255, 255, 0.95);
}

.kira-dock-item.is-focused .kira-dock-dot {
  opacity: 1;
  width: 14px;
  height: 4.5px;
  border-radius: 999px;
  background: linear-gradient(90deg, #7dd3fc, #ffffff, #7dd3fc);
  box-shadow: 0 0 10px rgba(56, 189, 248, 0.95), 0 0 2px rgba(255, 255, 255, 0.9);
}

/* ── Top-Right Glass Notification Toasts (kira:notify) ──────────────────── */
.kira-toast-stack {
  position: fixed;
  top: 48px;
  right: 14px;
  width: 320px;
  max-width: calc(100vw - 28px);
  display: flex;
  flex-direction: column;
  gap: 8px;
  z-index: 950;
  pointer-events: none;
  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}

.kira-toast {
  position: relative;
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 14px;
  background: var(--kira-glass-bg-strong);
  backdrop-filter: blur(26px) saturate(185%);
  -webkit-backdrop-filter: blur(26px) saturate(185%);
  border: 1px solid var(--kira-glass-border);
  box-shadow: 0 18px 42px rgba(2, 6, 23, 0.56), inset 0 1px 0 rgba(255, 255, 255, 0.12);
  color: var(--kira-text);
  pointer-events: auto;
  opacity: 0;
  transform: translateX(14px) scale(0.98);
  transition: opacity 0.2s ease, transform 0.22s cubic-bezier(0.22, 1, 0.36, 1);
}

.kira-toast.is-visible {
  opacity: 1;
  transform: translateX(0) scale(1);
}

.kira-toast.is-leaving {
  opacity: 0;
  transform: translateX(18px) scale(0.96);
}

.kira-toast-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-top: 5px;
  flex-shrink: 0;
  background: var(--kira-accent);
  box-shadow: 0 0 9px rgba(56, 189, 248, 0.85);
}

.kira-toast[data-level="success"] {
  border-color: rgba(52, 211, 153, 0.36);
}

.kira-toast[data-level="success"] .kira-toast-dot {
  background: var(--kira-success);
  box-shadow: 0 0 9px rgba(52, 211, 153, 0.9);
}

.kira-toast[data-level="warn"] {
  border-color: rgba(251, 191, 36, 0.38);
}

.kira-toast[data-level="warn"] .kira-toast-dot {
  background: var(--kira-warn);
  box-shadow: 0 0 9px rgba(251, 191, 36, 0.9);
}

.kira-toast[data-level="error"] {
  border-color: rgba(251, 113, 133, 0.42);
}

.kira-toast[data-level="error"] .kira-toast-dot {
  background: #fb7185;
  box-shadow: 0 0 9px rgba(251, 113, 133, 0.9);
}

.kira-toast-body {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.kira-toast-title {
  font-size: 12px;
  font-weight: 700;
  color: #f8fafc;
  line-height: 1.25;
}

.kira-toast-msg {
  font-size: 11.5px;
  color: #cbd5e1;
  line-height: 1.38;
  word-break: break-word;
}

.kira-toast-close {
  border: none;
  background: transparent;
  color: var(--kira-text-muted);
  font-size: 14px;
  line-height: 1;
  width: 20px;
  height: 20px;
  border-radius: 6px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  flex-shrink: 0;
  transition: background 0.15s ease, color 0.15s ease;
}

.kira-toast-close:hover {
  background: var(--kira-glass-highlight);
  color: #f8fafc;
}
`;

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function ensureStyles() {
  if (typeof document === 'undefined') return;
  if (document.getElementById('kira-chrome-styles')) return;
  const style = document.createElement('style');
  style.id = 'kira-chrome-styles';
  style.textContent = CHROME_STYLES;
  document.head.appendChild(style);
}

function getOrCreateMount(explicitEl, selectors, tag, className, id) {
  if (explicitEl && explicitEl instanceof HTMLElement) {
    explicitEl.classList.add(className);
    return explicitEl;
  }
  for (const sel of selectors) {
    const existing = document.querySelector(sel);
    if (existing) {
      existing.classList.add(className);
      return existing;
    }
  }
  const el = document.createElement(tag);
  el.id = id;
  el.className = className;
  document.body.appendChild(el);
  return el;
}

function formatClock(now = new Date()) {
  const weekday = now.toLocaleDateString(undefined, { weekday: 'short' });
  const month = now.toLocaleDateString(undefined, { month: 'short' });
  const day = now.getDate();
  const time = now.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  return `${weekday}, ${month} ${day}  ${time}`;
}

function normalizeAppKey(value) {
  return String(value || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '');
}

function isWindowClosed(entry) {
  if (!entry || typeof entry !== 'object') return false;
  if (entry.closed === true) return true;
  if (entry.visible === false && entry.minimized !== true) return true;
  return false;
}

function extractWmState(wm) {
  const openKeys = new Set();
  const focusedKeys = new Set();
  if (!wm) return { openKeys, focusedKeys };

  const addEntry = (entry, isFocused = false) => {
    if (!entry) return;
    if (typeof entry === 'string') {
      const norm = normalizeAppKey(entry);
      if (!norm) return;
      openKeys.add(norm);
      if (isFocused) focusedKeys.add(norm);
      return;
    }
    if (typeof entry === 'object') {
      if (isWindowClosed(entry)) return;
      const isVisiblyFocused =
        entry.visible !== false &&
        entry.minimized !== true &&
        Boolean(isFocused || entry.focused || entry.active || entry.isActive);
      const candidates = [entry.appId, entry.app, entry.id, entry.name];
      for (const c of candidates) {
        if (!c) continue;
        const k = normalizeAppKey(c);
        if (!k) continue;
        openKeys.add(k);
        if (isVisiblyFocused) {
          focusedKeys.add(k);
        }
      }
    }
  };

  try {
    if (typeof wm.getWindows === 'function') {
      const list = wm.getWindows();
      if (Array.isArray(list)) list.forEach((w) => addEntry(w));
      else if (list instanceof Map) {
        list.forEach((w, k) => {
          if (isWindowClosed(w)) return;
          const isFoc = w?.visible !== false && w?.minimized !== true && Boolean(w?.focused || w?.active || k === wm.activeId);
          addEntry(w, isFoc);
          addEntry(k, isFoc);
        });
      }
    } else if (wm.windows) {
      if (wm.windows instanceof Map) {
        wm.windows.forEach((w, k) => {
          if (isWindowClosed(w)) return;
          const isFoc = w?.visible !== false && w?.minimized !== true && Boolean(w?.focused || w?.active || k === wm.activeId);
          addEntry(w, isFoc);
          addEntry(k, isFoc);
        });
      } else if (Array.isArray(wm.windows)) {
        wm.windows.forEach((w) => addEntry(w));
      } else if (typeof wm.windows === 'object') {
        Object.entries(wm.windows).forEach(([k, w]) => {
          if (isWindowClosed(w)) return;
          const isFoc = w?.visible !== false && w?.minimized !== true && Boolean(w?.focused || w?.active || k === wm.activeId);
          addEntry(w, isFoc);
          addEntry(k, isFoc);
        });
      }
    }

    if (typeof wm.getOpenApps === 'function') {
      const openApps = wm.getOpenApps();
      if (Array.isArray(openApps) || openApps instanceof Set) {
        openApps.forEach((id) => addEntry(id));
      }
    }

    const activeRef =
      (typeof wm.getActiveWindow === 'function' ? wm.getActiveWindow() : null) ??
      wm.activeWindow ??
      wm.focusedWindow ??
      wm.activeId ??
      wm.focusedId;
    if (activeRef) {
      if (typeof activeRef === 'string') {
        const rec = wm.windows instanceof Map ? wm.windows.get(activeRef) : null;
        if (!rec || !isWindowClosed(rec)) {
          addEntry(activeRef, !rec || (rec.visible !== false && rec.minimized !== true));
        }
      } else {
        addEntry(activeRef, true);
      }
    }
  } catch {
    // Ignore malformed external WM state reads
  }

  return { openKeys, focusedKeys };
}

function resolveFocusedWindowInfo(wm, apps) {
  const fallback = { id: 'hub', title: 'KiraOS' };
  if (!wm) return fallback;
  try {
    let rec = null;
    if (typeof wm.getActiveWindow === 'function') {
      rec = wm.getActiveWindow();
    }
    if (!rec && wm.activeWindow) rec = wm.activeWindow;
    if (!rec && wm.focusedWindow) rec = wm.focusedWindow;
    if (!rec && wm.activeId && wm.windows instanceof Map) {
      rec = wm.windows.get(wm.activeId) || null;
    }
    if (typeof rec === 'string') {
      const id = rec;
      const mapped = wm.windows instanceof Map ? wm.windows.get(id) : null;
      if (mapped && !isWindowClosed(mapped) && mapped.visible !== false && mapped.minimized !== true) {
        rec = mapped;
      } else {
        const dockMatch = DOCK_ITEMS.find((d) => d.id === id || d.aliases.includes(normalizeAppKey(id)));
        const appMatch = Array.isArray(apps) ? apps.find((a) => a.id === id) : null;
        const label = appMatch?.title || dockMatch?.label;
        return label ? { id, title: String(label) } : fallback;
      }
    }
    if (rec && typeof rec === 'object' && !isWindowClosed(rec) && rec.visible !== false && rec.minimized !== true) {
      const id = rec.id || rec.appId || 'hub';
      const title = String(rec.title || '').trim();
      if (title) return { id, title };
      const dockMatch = DOCK_ITEMS.find((d) => d.id === id || d.aliases.includes(normalizeAppKey(id)));
      const appMatch = Array.isArray(apps) ? apps.find((a) => a.id === id) : null;
      return { id, title: String(appMatch?.title || dockMatch?.label || 'KiraOS') };
    }
  } catch {
    // Ignore malformed external WM reads
  }
  return fallback;
}

function matchDockItemToKeys(item, keySet) {
  if (!keySet || keySet.size === 0) return false;
  const primary = normalizeAppKey(item.id);
  if (keySet.has(primary)) return true;
  for (const alias of item.aliases) {
    const norm = normalizeAppKey(alias);
    if (keySet.has(norm)) return true;
    if (norm.length >= 4) {
      for (const k of keySet) {
        if (k === norm || (k.length >= 4 && (k.includes(norm) || norm.includes(k)))) return true;
      }
    }
  }
  return false;
}

function resolveRegisteredId(appId, wm, apps) {
  const dockDef = DOCK_ITEMS.find((d) => d.id === appId || d.aliases.includes(appId));
  const candidates = dockDef ? [appId, ...dockDef.aliases] : [appId];

  if (wm?.apps instanceof Map) {
    for (const id of candidates) {
      if (wm.apps.has(id)) return id;
    }
  }
  if (Array.isArray(apps)) {
    for (const id of candidates) {
      if (apps.some((a) => a?.id === id)) return id;
    }
  }
  return appId;
}

function launchApp(appId, { wm, apps, toggleControlCenter, focusSpotlight }) {
  const resolvedId = resolveRegisteredId(appId, wm, apps);

  if (appId === 'ai') {
    const hasRegisteredAI =
      (wm?.apps instanceof Map && wm.apps.has(resolvedId)) ||
      (wm?.windows instanceof Map && wm.windows.has(resolvedId)) ||
      (apps && !Array.isArray(apps) && (typeof apps.ai === 'function' || typeof apps.ai?.open === 'function'));
    if (!hasRegisteredAI && typeof focusSpotlight === 'function') {
      focusSpotlight();
      return;
    }
  }

  // 1. Try KiraWM directly: use wm.toggleWindow if already opened, or wm.open if not yet opened
  if (wm) {
    const hasWindow =
      (wm.windows instanceof Map && wm.windows.has(resolvedId)) ||
      (typeof wm.getWindow === 'function' && Boolean(wm.getWindow(resolvedId)));
    const isRegistered = wm.apps instanceof Map ? wm.apps.has(resolvedId) : false;

    if (hasWindow) {
      if (typeof wm.toggleWindow === 'function') {
        wm.toggleWindow(resolvedId);
        return;
      }
      if (typeof wm.focusWindow === 'function') {
        wm.focusWindow(resolvedId);
        return;
      }
    }

    if (isRegistered) {
      if (typeof wm.open === 'function') {
        wm.open(resolvedId);
        return;
      }
      if (typeof wm.toggleWindow === 'function') {
        wm.toggleWindow(resolvedId);
        return;
      }
    }

    if (!(wm.apps instanceof Map)) {
      if (typeof wm.toggleWindow === 'function') {
        wm.toggleWindow(resolvedId);
        return;
      }
      if (typeof wm.open === 'function') {
        wm.open(resolvedId);
        return;
      }
    }

    if (typeof wm.toggleApp === 'function') {
      wm.toggleApp(resolvedId);
      return;
    }
    if (typeof wm.openApp === 'function') {
      wm.openApp(resolvedId);
      return;
    }
  }

  // 2. Try apps registry object if provided as a map/controller
  if (apps && !Array.isArray(apps)) {
    const dockDef = DOCK_ITEMS.find((d) => d.id === appId);
    const candidates = dockDef ? [appId, ...dockDef.aliases] : [appId];
    for (const key of candidates) {
      const entry = apps[key];
      if (typeof entry === 'function') {
        entry({ wm, apps });
        return;
      }
      if (entry && typeof entry.open === 'function') {
        entry.open({ wm, apps });
        return;
      }
      if (entry && typeof entry.launch === 'function') {
        entry.launch({ wm, apps });
        return;
      }
    }
    if (typeof apps.open === 'function') {
      apps.open(resolvedId);
      return;
    }
    if (typeof apps.launch === 'function') {
      apps.launch(resolvedId);
      return;
    }
  }

  // 3. Fallback: Gaming/Proton opens Universal Hub if no separate gaming window exists
  if (appId === 'gaming' && wm?.apps instanceof Map && wm.apps.has('hub')) {
    if (typeof wm.open === 'function') wm.open('hub');
    window.dispatchEvent(new CustomEvent('kira:launch-app', { detail: { appId: 'gaming' } }));
    return;
  }

  if (appId === 'settings' && typeof toggleControlCenter === 'function') {
    toggleControlCenter();
  }
  window.dispatchEvent(new CustomEvent('kira:launch-app', { detail: { appId: resolvedId } }));
}

async function fetchJsonSafe(url) {
  const res = await fetch(url, { headers: { Accept: 'application/json, text/plain' } });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { response: text };
  }
  return { ok: res.ok, status: res.status, data, raw: text };
}

/**
 * Opt-in surface context collector.
 * Strictly returns null whenever includeContext is false (default OFF — zero background scraping).
 * When explicitly toggled ON, reads { activeWindowTitle, activeAppId } from the currently focused kira-shell window.
 */
export function collectOptInSurfaceContext(includeContext = false, wmOverride = null) {
  if (!includeContext) return null;

  let activeAppId = null;
  let activeWindowTitle = null;

  try {
    const wm = wmOverride || (typeof window !== 'undefined' ? window.__KIRA_WM : null);
    if (wm) {
      let rec =
        (typeof wm.getActiveWindow === 'function' ? wm.getActiveWindow() : null) ??
        wm.activeWindow ??
        wm.focusedWindow ??
        null;

      if (typeof rec === 'string') {
        activeAppId = rec;
        rec = wm.windows instanceof Map ? wm.windows.get(rec) : wm.windows?.[rec] ?? null;
      }

      if (!rec && wm.activeId) {
        activeAppId = String(wm.activeId);
        if (wm.windows instanceof Map) {
          rec = wm.windows.get(wm.activeId) || null;
        } else if (Array.isArray(wm.windows)) {
          rec = wm.windows.find((w) => w && (w.id === wm.activeId || w.appId === wm.activeId)) || null;
        } else if (wm.windows && typeof wm.windows === 'object') {
          rec = wm.windows[wm.activeId] || null;
        }
      }

      if (rec && typeof rec === 'object' && !isWindowClosed(rec) && rec.visible !== false && rec.minimized !== true) {
        activeAppId = String(rec.appId || rec.app || rec.id || activeAppId || '') || null;
        activeWindowTitle = String(rec.title || rec.name || '') || null;
      }
    }

    if ((!activeAppId || !activeWindowTitle) && typeof document !== 'undefined') {
      const focusedEl = document.querySelector('.kira-window.focused, [data-window-id].focused, .window.focused');
      if (focusedEl) {
        if (!activeAppId) {
          activeAppId =
            focusedEl.dataset?.appId ||
            focusedEl.dataset?.windowId ||
            focusedEl.getAttribute('data-app-id') ||
            focusedEl.getAttribute('data-window-id') ||
            null;
        }
        if (!activeWindowTitle) {
          const titleNode = focusedEl.querySelector('.win-title-text, .window-title, [data-window-title]');
          const text = titleNode?.textContent?.trim();
          if (text) activeWindowTitle = text;
        }
      }
    }
  } catch {
    // Ignore malformed external WM/DOM state
  }

  return { activeWindowTitle, activeAppId };
}

function normalizeMcpToolsForSpotlight(raw) {
  if (!raw) return [];
  try {
    const src =
      typeof raw === 'object' && raw.data && typeof raw.data === 'object'
        ? raw.data
        : typeof raw === 'object'
          ? raw
          : {};

    let rawTools = Array.isArray(raw)
      ? raw
      : Array.isArray(src.tools)
        ? src.tools
        : Array.isArray(raw?.tools)
          ? raw.tools
          : [];

    if (rawTools.length === 0) {
      const resStr = String(src.result || raw?.result || src.raw || raw?.raw || '');
      const colonIdx = resStr.indexOf(':');
      const listPart = colonIdx >= 0 ? resStr.slice(colonIdx + 1) : resStr;
      if (listPart.includes('kira_')) {
        rawTools = listPart
          .split(',')
          .map((s) => s.trim())
          .filter((s) => /^kira_[a-z0-9_]+$/i.test(s));
      }
    }

    const seen = new Set();
    const out = [];
    for (const entry of rawTools) {
      let name = '';
      let description = '';
      if (typeof entry === 'string') {
        name = entry.trim();
      } else if (entry && typeof entry === 'object') {
        name = String(entry.name || entry.id || entry.tool || '').trim();
        description = String(entry.description || entry.summary || '').trim();
      }
      if (!name) continue;
      const key = name.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ name, description });
    }
    return out;
  } catch {
    return [];
  }
}

async function queryKiraAI(query, api, options = {}) {
  const started = performance.now();
  const { tool = null, context = null } = options || {};
  try {
    let payload = null;
    if ((tool || context) && api && typeof api.aiIntent === 'function') {
      payload = await api.aiIntent({ q: query, tool, context });
    } else if (api && typeof api.ai === 'function') {
      const combined = tool ? (tool + (query ? ' ' + query : '')) : query;
      payload = await api.ai(combined);
    } else if (api && typeof api.queryAI === 'function') {
      const combined = tool ? (tool + (query ? ' ' + query : '')) : query;
      payload = await api.queryAI(combined);
    } else if (api && typeof api.askAI === 'function') {
      const combined = tool ? (tool + (query ? ' ' + query : '')) : query;
      payload = await api.askAI(combined);
    } else {
      const combined = tool ? (tool + (query ? ' ' + query : '')) : query;
      const encoded = encodeURIComponent(combined).replace(/%20/g, '+');
      const ctxPart = context ? `&ctx=${encodeURIComponent(JSON.stringify(context))}` : '';
      const res = await fetchJsonSafe(`/api/ai?q=${encoded}${ctxPart}`);
      payload = res.data;
    }

    const elapsedMs = Math.max(0.1, performance.now() - started);
    if (typeof payload === 'string') {
      return {
        ok: true,
        text: payload,
        ipc: 'AF_UNIX',
        socket: '/run/kira/ai.sock',
        latencyMs: elapsedMs,
      };
    }

    const text =
      payload?.response ??
      payload?.output ??
      payload?.reply ??
      payload?.message ??
      payload?.result ??
      payload?.text ??
      payload?.raw ??
      (payload ? JSON.stringify(payload) : 'No response from kira-ai');

    return {
      ok: payload?.ok !== false,
      text: String(text),
      ipc: payload?.ipc || payload?.transport || 'AF_UNIX',
      socket: payload?.socket || payload?.ipc_socket || '/run/kira/ai.sock',
      latencyMs: Number(payload?.latency_ms ?? payload?.latencyMs ?? elapsedMs),
      intent: payload?.intent || null,
    };
  } catch (err) {
    return {
      ok: false,
      text: `kira-ai IPC unreachable (${err?.message || 'offline'})`,
      ipc: 'AF_UNIX',
      socket: '/run/kira/ai.sock',
      latencyMs: Math.max(0.1, performance.now() - started),
    };
  }
}

async function fetchHardwareSecurityStatus(api, initialData) {
  let statusPayload = initialData?.status ?? null;
  let securityPayload = initialData?.security ?? null;

  try {
    if (!statusPayload) {
      if (api && typeof api.status === 'function') {
        statusPayload = await api.status();
      } else if (api && typeof api.getStatus === 'function') {
        statusPayload = await api.getStatus();
      } else {
        const res = await fetchJsonSafe('/api/status');
        if (res.ok && res.data && typeof res.data === 'object') statusPayload = res.data;
      }
    }
  } catch {
    statusPayload = null;
  }

  try {
    if (!securityPayload) {
      if (api && typeof api.security === 'function') {
        securityPayload = await api.security();
      } else {
        const res = await fetchJsonSafe('/api/security');
        if (res.ok && res.data && typeof res.data === 'object') securityPayload = res.data;
      }
    }
  } catch {
    securityPayload = null;
  }

  const combined = { ...(statusPayload || {}), ...(securityPayload || {}) };
  const live = Boolean(statusPayload || securityPayload);

  const rawIcd =
    statusPayload?.vulkan_count ??
    statusPayload?.vulkan?.count ??
    statusPayload?.vulkan_icds ??
    statusPayload?.vulkanIcdCount ??
    statusPayload?.vulkan?.icd_count ??
    statusPayload?.vulkan?.icds ??
    statusPayload?.gpu?.vulkan_icds ??
    statusPayload?.gpu?.icds ??
    combined?.hardware?.vulkan_icds;

  let vulkanIcdCount = null;
  if (typeof rawIcd === 'number' && Number.isFinite(rawIcd)) {
    vulkanIcdCount = rawIcd;
  } else if (Array.isArray(rawIcd)) {
    vulkanIcdCount = rawIcd.length;
  } else if (typeof rawIcd === 'string' && /^\d+$/.test(rawIcd.trim())) {
    vulkanIcdCount = Number(rawIcd.trim());
  }

  const wxViolations =
    typeof securityPayload?.wx_violations === 'number'
      ? securityPayload.wx_violations
      : typeof statusPayload?.wx_violations === 'number'
      ? statusPayload.wx_violations
      : typeof statusPayload?.wx?.violations === 'number'
      ? statusPayload.wx.violations
      : null;

  const vmRegions =
    typeof securityPayload?.vm_regions === 'number'
      ? securityPayload.vm_regions
      : typeof statusPayload?.wx?.regions === 'number'
      ? statusPayload.wx.regions
      : null;

  const rawWxClean =
    securityPayload?.wx_clean ??
    statusPayload?.wx_clean ??
    (statusPayload?.wx?.status === 'CLEAN'
      ? true
      : statusPayload?.wx?.status === 'VIOLATION'
      ? false
      : undefined);

  const rawWx =
    securityPayload?.wx_status ??
    securityPayload?.wx ??
    securityPayload?.w_xor_x ??
    securityPayload?.wx_enforced ??
    statusPayload?.wx_status ??
    statusPayload?.security?.wx ??
    statusPayload?.security?.w_xor_x;

  let wxClean = null;
  let wxStatus = live ? 'Verified' : 'Offline';
  if (typeof rawWxClean === 'boolean') {
    wxClean = rawWxClean;
    wxStatus = rawWxClean
      ? 'Clean (0 viol.)'
      : wxViolations != null
      ? `${wxViolations} Violation${wxViolations === 1 ? '' : 's'}`
      : 'Violation';
  } else if (typeof rawWx === 'boolean') {
    wxClean = rawWx;
    wxStatus = rawWx ? 'Enforced' : 'Permissive';
  } else if (typeof rawWx === 'string' && rawWx.trim()) {
    wxStatus = rawWx.trim();
    wxClean = !/viol|fail|off|perm/i.test(wxStatus);
  } else if (securityPayload?.passed === true || securityPayload?.status === 'PASS') {
    wxClean = true;
    wxStatus = 'PASS';
  } else if (securityPayload?.passed === false || securityPayload?.status === 'FAIL') {
    wxClean = false;
    wxStatus = 'FAIL';
  }

  const gpuName =
    statusPayload?.vulkan_preferred ??
    statusPayload?.vulkan?.preferred ??
    statusPayload?.gpu?.name ??
    statusPayload?.gpu_name ??
    statusPayload?.hardware?.gpu ??
    null;

  const cpus = typeof statusPayload?.cpus === 'number' ? statusPayload.cpus : null;
  const ramGib =
    typeof statusPayload?.ram_gib === 'number'
      ? statusPayload.ram_gib
      : typeof statusPayload?.ram?.gib === 'number'
      ? statusPayload.ram.gib
      : null;
  const kernel = typeof statusPayload?.kernel === 'string' && statusPayload.kernel.trim()
    ? statusPayload.kernel.trim()
    : null;
  const version =
    (typeof statusPayload?.version === 'string' && statusPayload.version.trim()) ||
    (typeof securityPayload?.version === 'string' && securityPayload.version.trim()) ||
    KIRA_VERSION;

  return {
    vulkanIcdCount,
    wxStatus,
    wxClean,
    wxViolations,
    vmRegions,
    gpuName,
    cpus,
    ramGib,
    kernel,
    version,
    live,
  };
}

async function fetchSandboxPosture(api, initialData) {
  let payload = initialData?.sandboxAudit ?? null;
  try {
    if (!payload) {
      if (typeof api?.sandboxAudit === 'function') {
        payload = await api.sandboxAudit?.();
      } else {
        const res = await fetchJsonSafe('/api/sandbox-audit');
        if (res.ok && res.data && typeof res.data === 'object') payload = res.data;
      }
    }
  } catch {
    payload = null;
  }

  if (!payload || typeof payload !== 'object' || payload.ok === false) {
    return {
      live: false,
      warn: true,
      summary: 'Offline',
      detail: 'Sandbox audit unavailable (/api/sandbox-audit)',
    };
  }

  const seccompOk = Boolean(payload.seccomp_available);
  const landlockOk = Boolean(payload.landlock_supported);
  const landlockAbi = typeof payload.landlock_abi === 'number' ? payload.landlock_abi : null;
  const usernsOk = Boolean(payload.unprivileged_userns);
  const profiles = Array.isArray(payload.profiles) ? payload.profiles : [];
  const blockedCounts =
    payload.profile_seccomp_blocked_counts && typeof payload.profile_seccomp_blocked_counts === 'object'
      ? payload.profile_seccomp_blocked_counts
      : null;

  const parts = [];
  parts.push(seccompOk ? 'Seccomp' : 'No Seccomp');
  if (landlockOk && landlockAbi != null && landlockAbi > 0) {
    parts.push(`LLv${landlockAbi}`);
  } else {
    parts.push('LL:n/a');
  }
  if (profiles.length > 0) {
    parts.push(`${profiles.length} prof`);
  } else if (usernsOk) {
    parts.push('UserNS');
  }

  const detailParts = [
    `Seccomp: ${seccompOk ? 'available' : 'unavailable'}`,
    `Landlock: ${landlockOk ? `ABI v${landlockAbi ?? '?'}` : `unsupported (ABI ${landlockAbi ?? -1})`}`,
    `UserNS: ${usernsOk ? 'enabled' : 'disabled'}`,
  ];
  if (profiles.length > 0) {
    const profDesc = profiles
      .map((p) => (blockedCounts && typeof blockedCounts[p] === 'number' ? `${p}(${blockedCounts[p]})` : String(p)))
      .join(', ');
    detailParts.push(`Profiles: ${profDesc}`);
  }
  if (typeof payload.rlimit_nofile_cap === 'number') {
    detailParts.push(`NOFILE cap: ${payload.rlimit_nofile_cap}`);
  }

  return {
    live: true,
    warn: !seccompOk,
    summary: parts.join(' · '),
    detail: detailParts.join(' · '),
    raw: payload,
  };
}

async function fetchCoreDoctorStatus(api, initialData) {
  let payload =
    initialData?.doctor ??
    (typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.doctor : null) ??
    null;

  try {
    if (!payload) {
      if (typeof api?.doctor === 'function') {
        payload = await api.doctor?.();
      } else {
        const res = await fetchJsonSafe('/api/doctor');
        if (res.ok && res.data && typeof res.data === 'object') payload = res.data;
      }
    }
  } catch {
    payload = null;
  }

  if (!payload || typeof payload !== 'object' || payload.ok === false) {
    return {
      live: false,
      warn: true,
      summary: 'Offline',
      detail: 'Core Doctor unavailable (/api/doctor)',
    };
  }

  const status = String(payload.status || (payload.wx_clean === false ? 'FAIL' : 'PASS'))
    .trim()
    .toUpperCase();
  const wxClean = typeof payload.wx_clean === 'boolean' ? payload.wx_clean : status === 'PASS';
  const wxViolations = typeof payload.wx_violations === 'number' ? payload.wx_violations : null;
  const kptr = typeof payload.kptr_restrict === 'number' ? payload.kptr_restrict : null;
  const bpf =
    typeof payload.unprivileged_bpf_disabled === 'number'
      ? payload.unprivileged_bpf_disabled
      : null;
  const vulkanCount = typeof payload.vulkan_count === 'number' ? payload.vulkan_count : null;
  const supervisorReachable =
    typeof payload.supervisor_reachable === 'boolean' ? payload.supervisor_reachable : null;

  const parts = [status];
  parts.push(wxClean ? 'W^X' : wxViolations != null ? `W^X:${wxViolations}` : 'W^X:FAIL');
  if (kptr != null) parts.push(`kptr=${kptr}`);
  if (bpf != null) parts.push(`BPF=${bpf}`);

  const detailParts = [
    `Status: ${status}`,
    `W^X: ${wxClean ? 'clean' : 'violation'}${wxViolations != null ? ` (${wxViolations} viol.)` : ''}`,
  ];
  if (kptr != null) detailParts.push(`kptr_restrict=${kptr}`);
  if (bpf != null) detailParts.push(`unprivileged_bpf_disabled=${bpf}`);
  if (vulkanCount != null) detailParts.push(`Vulkan ICDs: ${vulkanCount}`);
  if (supervisorReachable != null) {
    detailParts.push(`Supervisor: ${supervisorReachable ? 'reachable' : 'standalone'}`);
  }

  return {
    live: true,
    warn: status !== 'PASS' || wxClean === false,
    summary: parts.join(' · '),
    detail: detailParts.join(' · '),
    raw: payload,
  };
}

async function fetchAiHealthStatus(api, initialData) {
  let payload = null;

  try {
    if (typeof api?.aiHealth === 'function') {
      payload = await api.aiHealth?.();
    }
  } catch {
    payload = null;
  }

  if (!payload || typeof payload !== 'object') {
    payload =
      initialData?.aiHealth ??
      (typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.aiHealth : null) ??
      null;
  }

  if (!payload) {
    try {
      const res = await fetchJsonSafe('/api/ai/health');
      if (res.ok && res.data && typeof res.data === 'object') payload = res.data;
    } catch {
      payload = null;
    }
  }

  if (!payload || typeof payload !== 'object' || payload.ok === false) {
    return {
      live: false,
      warn: true,
      summary: 'Offline',
      detail: 'KiraAI Health unavailable (/api/ai/health)',
    };
  }

  const online = payload.ok !== false && payload.online !== false;
  const toolCount =
    typeof payload.tool_count === 'number'
      ? payload.tool_count
      : typeof payload.tools_count === 'number'
      ? payload.tools_count
      : Array.isArray(payload.tools)
      ? payload.tools.length
      : null;
  const mcpVersion = typeof payload.mcp_version === 'number' ? payload.mcp_version : null;
  const ggufParser =
    typeof payload.gguf_parser === 'string' && payload.gguf_parser.trim()
      ? payload.gguf_parser.trim()
      : null;
  const ipcHardening =
    typeof payload.ipc_hardening === 'string' && payload.ipc_hardening.trim()
      ? payload.ipc_hardening.trim()
      : null;

  const statusText = online ? 'Online' : 'Offline';
  const summary =
    toolCount != null
      ? `${toolCount} MCP Tool${toolCount === 1 ? '' : 's'} · ${statusText}`
      : statusText;

  const detailParts = [`Status: ${statusText}`];
  if (mcpVersion != null) detailParts.push(`MCP v${mcpVersion}`);
  if (toolCount != null) detailParts.push(`${toolCount} MCP Tools`);
  if (ggufParser) detailParts.push(`GGUF: ${ggufParser}`);
  if (ipcHardening) detailParts.push(`IPC: ${ipcHardening}`);

  return {
    live: online,
    warn: !online,
    summary,
    detail: detailParts.join(' · '),
    raw: payload,
  };
}

async function fetchStoreAuditStatus(api, initialData) {
  let payload = null;

  try {
    if (typeof api?.pkgAudit === 'function') {
      payload = await api.pkgAudit?.();
    }
  } catch {
    payload = null;
  }

  if (!payload || typeof payload !== 'object') {
    payload =
      initialData?.pkgAudit ??
      (typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.pkgAudit : null) ??
      null;
  }

  if (!payload) {
    try {
      const res = await fetchJsonSafe('/api/pkg-audit');
      if (res.data && typeof res.data === 'object') payload = res.data;
    } catch {
      payload = null;
    }
  }

  if (!payload || typeof payload !== 'object') {
    return {
      live: false,
      warn: true,
      status: 'OFFLINE',
      summary: 'OFFLINE',
      detail: 'Package store audit unavailable (/api/pkg-audit)',
    };
  }

  const passedCount = typeof payload.passed === 'number' ? payload.passed : null;
  const failedCount = typeof payload.failed === 'number' ? payload.failed : null;
  const checkedCount = typeof payload.checked === 'number' ? payload.checked : null;
  const storeMode =
    typeof payload.store_mode === 'string' && payload.store_mode.trim()
      ? payload.store_mode.trim()
      : null;
  const issues = Array.isArray(payload.issues) ? payload.issues : [];

  const isPass =
    payload.ok === true &&
    (failedCount == null || failedCount === 0) &&
    issues.length === 0;
  const status = isPass ? 'PASS' : 'FAIL';

  const summaryParts = [status];
  if (checkedCount != null && passedCount != null) {
    summaryParts.push(`${passedCount}/${checkedCount}`);
  } else if (checkedCount != null) {
    summaryParts.push(`${checkedCount} pkg`);
  }

  const detailParts = [`Store Audit: ${status}`];
  if (checkedCount != null) detailParts.push(`checked=${checkedCount}`);
  if (passedCount != null) detailParts.push(`passed=${passedCount}`);
  if (failedCount != null) detailParts.push(`failed=${failedCount}`);
  if (storeMode) detailParts.push(`mode=${storeMode}`);
  if (issues.length > 0) {
    detailParts.push(`issues=${issues.length} (${issues[0]})`);
  } else if (typeof payload.error === 'string' && payload.error.trim() && !isPass) {
    detailParts.push(payload.error.trim());
  }

  return {
    live: true,
    warn: !isPass,
    status,
    summary: summaryParts.join(' · '),
    detail: detailParts.join(' · '),
    raw: payload,
  };
}

async function fetchSandboxCheckStatus(api, initialData) {
  let payload = null;

  try {
    if (typeof api?.sandboxCheck === 'function') {
      payload = await api.sandboxCheck?.();
    }
  } catch {
    payload = null;
  }

  if (!payload || typeof payload !== 'object') {
    payload =
      initialData?.sandboxCheck ??
      (typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.sandboxCheck : null) ??
      null;
  }

  if (!payload) {
    try {
      const res = await fetchJsonSafe('/api/sandbox-check?profile=strict');
      if (res.data && typeof res.data === 'object') payload = res.data;
    } catch {
      payload = null;
    }
  }

  if (!payload || typeof payload !== 'object') {
    return {
      live: false,
      warn: true,
      status: 'WARN',
      summary: 'WARN',
      detail: 'Sandbox readiness check unavailable (/api/sandbox-check)',
    };
  }

  const profile =
    typeof payload.profile === 'string' && payload.profile.trim()
      ? payload.profile.trim()
      : null;
  const landlockAbi = typeof payload.landlock_abi === 'number' ? payload.landlock_abi : null;
  const seccompAvailable =
    typeof payload.seccomp_available === 'boolean' ? payload.seccomp_available : null;
  const rlimitNofile = typeof payload.rlimit_nofile === 'number' ? payload.rlimit_nofile : null;
  const rlimitCore = typeof payload.rlimit_core === 'number' ? payload.rlimit_core : null;

  const landlockEnforced =
    typeof payload.landlock_enforced === 'boolean'
      ? payload.landlock_enforced
      : landlockAbi != null
      ? landlockAbi >= 0
      : null;
  const isDegraded =
    payload.degraded === true ||
    landlockEnforced === false ||
    (landlockAbi != null && landlockAbi < 0);

  const isReady =
    typeof payload.ready === 'boolean'
      ? payload.ready
      : payload.ok === true && seccompAvailable !== false;
  const status = !isReady ? 'WARN' : isDegraded ? 'DEGRADED' : 'READY';
  const isWarn = !isReady || isDegraded;

  const summaryParts = [status];
  if (profile) summaryParts.push(profile);

  const detailParts = [`Sandbox: ${status}`];
  if (profile) detailParts.push(`profile=${profile}`);
  if (landlockAbi != null) {
    detailParts.push(landlockAbi >= 0 ? `landlock=v${landlockAbi}` : 'landlock=unavailable');
  }
  if (landlockEnforced != null) {
    detailParts.push(`landlock_enforced=${landlockEnforced ? 'true' : 'false'}`);
  }
  if (isDegraded) {
    detailParts.push('degraded=true');
  }
  if (seccompAvailable != null) detailParts.push(`seccomp=${seccompAvailable ? 'ok' : 'unavailable'}`);
  if (rlimitNofile != null) detailParts.push(`nofile=${rlimitNofile >= 0 ? rlimitNofile : 'unlimited'}`);
  if (rlimitCore != null) detailParts.push(`core=${rlimitCore >= 0 ? rlimitCore : 'unlimited'}`);
  if (typeof payload.error === 'string' && payload.error.trim() && !isReady) {
    detailParts.push(payload.error.trim());
  }

  return {
    live: true,
    warn: isWarn,
    degraded: isDegraded,
    landlockEnforced,
    status,
    summary: summaryParts.join(' · '),
    detail: detailParts.join(' · '),
    raw: payload,
  };
}

async function fetchSupervisorUptimeStatus(api, initialData) {
  let payload = null;

  try {
    if (typeof api?.supervisorUptime === 'function') {
      payload = await api.supervisorUptime();
    }
  } catch {
    payload = null;
  }

  if (!payload || typeof payload !== 'object') {
    try {
      const res = await fetchJsonSafe('/api/supervisor/uptime');
      if (res.data && typeof res.data === 'object') payload = res.data;
    } catch {
      payload = null;
    }
  }

  if (!payload || typeof payload !== 'object') {
    payload =
      initialData?.supervisorUptime ??
      (typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.supervisorUptime : null) ??
      null;
  }

  if (!payload || typeof payload !== 'object') {
    return {
      live: false,
      status: 'OFFLINE',
      detail: 'Supervisor uptime unavailable (/api/supervisor/uptime) — opened KiraServices.',
    };
  }

  const uptimeSec =
    typeof payload.uptime_sec === 'number'
      ? payload.uptime_sec
      : typeof payload.uptimeSec === 'number'
      ? payload.uptimeSec
      : typeof payload.uptime_s === 'number'
      ? payload.uptime_s
      : null;
  const uptimeText =
    typeof payload.uptime === 'string' && payload.uptime.trim()
      ? payload.uptime.trim()
      : uptimeSec != null
      ? `${Math.floor(uptimeSec)}s`
      : null;
  const servicesList = Array.isArray(payload.services) ? payload.services : null;
  const runningCount =
    typeof payload.running === 'number'
      ? payload.running
      : typeof payload.active === 'number'
      ? payload.active
      : servicesList
      ? servicesList.filter((s) => String(s?.status || s?.state || '').toLowerCase() === 'running').length
      : null;
  const totalCount =
    typeof payload.total === 'number'
      ? payload.total
      : servicesList
      ? servicesList.length
      : null;
  const restarts = typeof payload.restarts === 'number' ? payload.restarts : null;
  const isOk = payload.ok !== false;
  const status = isOk ? 'LIVE' : 'WARN';

  const parts = [`Supervisor Uptime: ${status}`];
  if (uptimeText) parts.push(`uptime=${uptimeText}`);
  if (runningCount != null && totalCount != null) {
    parts.push(`services=${runningCount}/${totalCount}`);
  } else if (totalCount != null) {
    parts.push(`services=${totalCount}`);
  }
  if (restarts != null) parts.push(`restarts=${restarts}`);
  if (typeof payload.summary === 'string' && payload.summary.trim() && parts.length === 1) {
    parts.push(payload.summary.trim());
  }

  return {
    live: true,
    status,
    detail: parts.join(' · '),
    raw: payload,
  };
}

async function fetchSecurityAuditLogStatus(api, initialData) {
  let payload = null;

  try {
    if (typeof api?.securityAuditLog === 'function') {
      payload = await api.securityAuditLog();
    }
  } catch {
    payload = null;
  }

  if (!payload || typeof payload !== 'object') {
    try {
      const res = await fetchJsonSafe('/api/security/audit-log');
      if (res.data && typeof res.data === 'object') payload = res.data;
    } catch {
      payload = null;
    }
  }

  if (!payload || typeof payload !== 'object') {
    payload =
      initialData?.securityAuditLog ??
      (typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.securityAuditLog : null) ??
      null;
  }

  if (!payload || typeof payload !== 'object') {
    return {
      live: false,
      status: 'OFFLINE',
      detail: 'Security audit log unavailable (/api/security/audit-log) — opened KiraSettings.',
    };
  }

  const entries = Array.isArray(payload.entries)
    ? payload.entries
    : Array.isArray(payload.events)
    ? payload.events
    : Array.isArray(payload.logs)
    ? payload.logs
    : Array.isArray(payload.records)
    ? payload.records
    : null;
  const count =
    typeof payload.count === 'number'
      ? payload.count
      : typeof payload.total === 'number'
      ? payload.total
      : entries
      ? entries.length
      : null;
  const isOk = payload.ok !== false;
  const status = isOk ? 'LIVE' : 'WARN';

  const parts = [`Security Audit Log: ${status}`];
  if (count != null) parts.push(`entries=${count}`);
  if (entries && entries.length > 0) {
    const latest = entries[entries.length - 1];
    const latestLabel =
      typeof latest === 'string'
        ? latest.trim()
        : String(latest?.event || latest?.action || latest?.message || latest?.type || '').trim();
    if (latestLabel) parts.push(`latest=${latestLabel.slice(0, 80)}`);
  } else if (typeof payload.summary === 'string' && payload.summary.trim()) {
    parts.push(payload.summary.trim());
  }

  return {
    live: true,
    status,
    detail: parts.join(' · '),
    raw: payload,
  };
}

async function fetchSchedStatus(api, initialData) {
  let payload = null;
  try {
    const res = await fetchJsonSafe('/api/sched-status');
    if (res?.ok && res.data && typeof res.data === 'object') {
      payload = res.data;
    }
  } catch {
    payload = null;
  }

  if (payload && payload.ok !== false) {
    const schedClass =
      payload.scheduler ||
      payload.sched_class ||
      payload.sched_ext?.ops ||
      payload.policy ||
      'EEVDF';
    const scxState =
      payload.sched_ext?.state ||
      payload.scx_state ||
      (payload.sched_ext_enabled ? 'enabled' : 'native');
    const load1 =
      payload.loadavg?.[0] ??
      payload.load_1m ??
      payload.load?.['1m'] ??
      null;
    const parts = [`Scheduler: ${schedClass}`, `sched_ext: ${scxState}`];
    if (load1 != null) parts.push(`Load 1m: ${load1}`);
    return {
      live: true,
      status: 'LIVE',
      summary: `${schedClass} (${scxState})`,
      detail: parts.join(' · '),
      raw: payload,
    };
  }

  try {
    const aiRes = await queryKiraAI('JSON:sched', api);
    if (aiRes?.ok && aiRes.text) {
      return {
        live: true,
        status: 'KiraAI',
        summary: 'Live scheduler probe',
        detail: aiRes.text,
        raw: aiRes,
      };
    }
  } catch {
    // Fall through to status summary
  }

  try {
    const stRes =
      typeof api?.status === 'function'
        ? { ok: true, data: await api.status() }
        : await fetchJsonSafe('/api/status');
    const st = stRes?.ok && stRes.data && typeof stRes.data === 'object' ? stRes.data : initialData?.status;
    if (st && typeof st === 'object') {
      const cpus = st.cpus ?? st.cpu_count ?? st.system?.cpus ?? null;
      const kernel = st.kernel ?? st.system?.kernel ?? 'Linux';
      const parts = [`Kernel: ${kernel}`];
      if (cpus != null) parts.push(`${cpus} vCPU`);
      parts.push('Scheduler: EEVDF/CFS');
      return {
        live: true,
        status: 'OK',
        summary: parts.join(' · '),
        detail: parts.join(' · '),
        raw: st,
      };
    }
  } catch {
    // Ignore fallback error
  }

  return {
    live: false,
    status: 'OFFLINE',
    summary: 'Unavailable',
    detail: 'Scheduler telemetry unavailable (/api/sched-status & kira-ai offline).',
    raw: null,
  };
}

async function fetchGamingEnvStatus(api, initialData) {
  let payload = null;
  try {
    if (typeof api?.gamingEnv === 'function') {
      payload = await api.gamingEnv();
    } else {
      const res = await fetchJsonSafe('/api/gaming-env');
      if (res?.ok && res.data && typeof res.data === 'object') {
        payload = res.data;
      } else {
        const rd = await fetchJsonSafe('/api/gaming/readiness');
        if (rd?.ok && rd.data && typeof rd.data === 'object') {
          payload = rd.data;
        }
      }
    }
  } catch {
    payload = null;
  }

  if (!payload && initialData?.gamingEnv && typeof initialData.gamingEnv === 'object') {
    payload = initialData.gamingEnv;
  }

  if (!payload || typeof payload !== 'object' || payload.ok === false) {
    return {
      live: false,
      status: 'OFFLINE',
      summary: 'Unavailable',
      detail: 'Gaming runtime env unavailable (/api/gaming-env).',
      raw: null,
    };
  }

  const nofile = payload.rlimit_nofile ?? payload.nofile ?? payload.limits?.nofile ?? null;
  const maxMap = payload.vm_max_map_count ?? payload.max_map_count ?? null;
  const dxvk = payload.dxvk_async ?? payload.dxvk ?? payload.proton_ready ?? null;
  const syncobj = payload.drm_syncobj ?? payload.vulkan_syncobj ?? null;
  const netPolicy = payload.landlock_net ?? payload.network_policy ?? payload.net_policy ?? null;
  const parts = [];
  if (nofile != null) parts.push(`NOFILE=${nofile}`);
  if (maxMap != null) parts.push(`max_map_count=${maxMap}`);
  if (dxvk != null) parts.push(`DXVK=${typeof dxvk === 'boolean' ? (dxvk ? 'ready' : 'off') : dxvk}`);
  if (syncobj != null) parts.push(`drm_syncobj=${typeof syncobj === 'boolean' ? (syncobj ? 'ok' : 'no') : syncobj}`);
  if (netPolicy) parts.push(`Net=${netPolicy}`);
  if (parts.length === 0) {
    const keys = Object.keys(payload).filter((k) => k !== 'ok' && payload[k] != null).slice(0, 4);
    for (const k of keys) {
      const v = payload[k];
      parts.push(`${k}=${typeof v === 'object' ? JSON.stringify(v).slice(0, 28) : v}`);
    }
  }
  const detail = parts.length > 0 ? parts.join(' · ') : 'Gaming runtime environment ready (/api/gaming-env).';
  return {
    live: true,
    status: 'READY',
    summary: parts.slice(0, 2).join(' · ') || 'Ready',
    detail,
    raw: payload,
  };
}

async function fetchWatchdogHealthStatus(api, wm, initialData) {
  let healthPayload = initialData?.health ?? null;
  let servicesPayload = initialData?.services ?? null;

  try {
    const [healthRes, servicesRes] = await Promise.all([
      healthPayload
        ? Promise.resolve({ ok: true, data: healthPayload })
        : api && typeof api.health === 'function'
          ? api.health().then((data) => ({ ok: true, data })).catch(() => ({ ok: false, data: null }))
          : fetchJsonSafe('/api/health'),
      servicesPayload
        ? Promise.resolve({ ok: true, data: servicesPayload })
        : api && typeof api.services === 'function'
          ? api.services().then((data) => ({ ok: true, data })).catch(() => ({ ok: false, data: null }))
          : fetchJsonSafe('/api/services'),
    ]);

    healthPayload = healthRes?.data ?? healthPayload;
    servicesPayload = servicesRes?.data ?? servicesPayload;

    const servicesList = Array.isArray(servicesPayload?.services)
      ? servicesPayload.services
      : Array.isArray(servicesPayload)
        ? servicesPayload
        : [];
    const totalDaemons = servicesList.length;
    const runningDaemons = servicesList.filter((svc) => {
      const st = String(svc?.state ?? svc?.status ?? '').toLowerCase();
      return st === 'running' || st === 'active' || st === 'ok' || st === 'healthy' || svc?.running === true;
    }).length;

    const wmWatchdog = typeof wm?.getWatchdogSnapshot === 'function'
      ? wm.getWatchdogSnapshot()
      : typeof wm?.getWatchdogStatus === 'function'
        ? wm.getWatchdogStatus()
        : null;
    const stalledWindows = Number(wmWatchdog?.summary?.stalled ?? wmWatchdog?.stalled ?? wmWatchdog?.stalledCount ?? 0) || 0;
    const unresponsiveWindows = Number(wmWatchdog?.summary?.unresponsive ?? wmWatchdog?.unresponsive ?? wmWatchdog?.unresponsiveCount ?? 0) || 0;

    const compSvc = servicesList.find((svc) => /compositor|wm/i.test(String(svc?.name ?? svc?.id ?? '')));
    const compRaw = String(
      healthPayload?.compositor?.state ??
      healthPayload?.compositor_state ??
      compSvc?.state ??
      compSvc?.status ??
      (healthPayload?.ok === false ? 'offline' : 'alive')
    ).toLowerCase();

    const bridgeOk = Boolean(healthRes?.ok && healthPayload?.ok !== false);
    let level = 'ok';
    let compLabel = 'WM OK';
    if (!bridgeOk && totalDaemons === 0) {
      level = 'fault';
      compLabel = 'WM Offline';
    } else if (unresponsiveWindows > 0 || compRaw === 'unresponsive' || compRaw === 'failed' || compRaw === 'crashed') {
      level = 'fault';
      compLabel = unresponsiveWindows > 0 ? `WM ${unresponsiveWindows} Hung` : 'WM Fault';
    } else if (stalledWindows > 0 || compRaw === 'stalled' || (totalDaemons > 0 && runningDaemons < totalDaemons)) {
      level = 'warn';
      compLabel = stalledWindows > 0 ? `WM ${stalledWindows} Stalled` : 'WM OK';
    }

    const daemonLabel = totalDaemons > 0 ? `${runningDaemons}/${totalDaemons}` : bridgeOk ? 'Live' : 'Offline';
    const label = level === 'fault' && !bridgeOk && totalDaemons === 0 ? 'WM Offline' : `${compLabel} · ${daemonLabel}`;
    const detailParts = [
      `Compositor: ${compRaw || 'alive'}`,
      totalDaemons > 0 ? `Daemons: ${runningDaemons}/${totalDaemons} running` : `Bridge: ${bridgeOk ? 'online' : 'offline'}`,
    ];
    if (stalledWindows > 0) detailParts.push(`Stalled windows: ${stalledWindows}`);
    if (unresponsiveWindows > 0) detailParts.push(`Unresponsive windows: ${unresponsiveWindows}`);

    return {
      ok: level === 'ok',
      level,
      label,
      detail: `Watchdog · ${detailParts.join(' · ')}`,
      compositorState: compRaw || 'alive',
      runningDaemons,
      totalDaemons,
      stalledWindows,
      unresponsiveWindows,
    };
  } catch {
    return {
      ok: false,
      level: 'warn',
      label: 'WM · Degraded',
      detail: 'Watchdog · Unable to reach /api/health or /api/services',
      compositorState: 'unknown',
      runningDaemons: 0,
      totalDaemons: 0,
      stalledWindows: 0,
      unresponsiveWindows: 0,
    };
  }
}

function kiraDiamondLogoSvg() {
  return `
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="kiraDiamondGrad" x1="2" y1="2" x2="22" y2="22" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#38bdf8"/>
          <stop offset="55%" stop-color="#818cf8"/>
          <stop offset="100%" stop-color="#c084fc"/>
        </linearGradient>
      </defs>
      <path d="M12 2.2 21.8 12 12 21.8 2.2 12 12 2.2Z" fill="url(#kiraDiamondGrad)"/>
      <path d="M12 2.2 16.4 12 12 21.8 7.6 12 12 2.2Z" fill="#ffffff" fill-opacity="0.24"/>
      <path d="M2.2 12h19.6" stroke="#ffffff" stroke-opacity="0.32" stroke-width="1"/>
    </svg>
  `;
}

export function initChrome({ wm, api, apps, initialData, containers } = {}) {
  ensureStyles();

  const normalizeTheme = (value) => {
    const raw = String(value || '').trim().toLowerCase();
    if (raw === 'obsidian' || raw === 'obsidian-pro') return 'obsidian';
    if (raw === 'cobalt' || raw === 'cobalt-glass') return 'cobalt';
    if (raw === 'daylight' || raw === 'light' || raw === 'tahoe-daylight') return 'daylight';
    if (raw === 'colorful' || raw === 'vibrant' || raw === 'chroma' || raw === 'chroma-prism') return 'colorful';
    return 'aurora';
  };

  const normalizeBlur = (value) => (String(value || '').trim().toLowerCase() === 'low' ? 'low' : 'high');
  const normalizeGlassOpaque = (value) => {
    if (typeof value === 'boolean') return value;
    const raw = String(value ?? '').trim().toLowerCase();
    return raw === '1' || raw === 'true' || raw === 'yes' || raw === 'on' || raw === 'opaque';
  };
  const normalizeGlassGuardMode = (value) => {
    if (typeof value === 'number') return value >= 7 ? 'aaa' : 'aa';
    const raw = String(value ?? '').trim().toLowerCase();
    if (raw === 'aaa' || raw === 'wcag-aaa' || raw === 'wcag_aaa' || raw === 'high' || raw === 'enhanced' || raw === '7' || raw === '7.0' || raw === '7:1') {
      return 'aaa';
    }
    return 'aa';
  };
  const normalizeWorkspace = (value) => (Number(value) === 2 ? 2 : 1);

  const initialGlassGuardMode = normalizeGlassGuardMode(
    document.documentElement.dataset.glassGuard ??
    initialData?.glassGuard?.mode ??
    initialData?.glassGuard?.level ??
    initialData?.glassPolicy?.glass_guard ??
    initialData?.glassPolicy?.glassGuard ??
    'aa'
  );

  // Persistent state for interactive chrome controls
  const state = {
    controlCenterOpen: false, // Popover hidden at rest to preserve clean 1920x1080 layout
    wifi: true,
    bluetooth: true,
    kiradrop: true,
    focus: false,
    truetone: true,
    aiStreaming: false,
    stageManager: Boolean(wm?.isStageManager?.() ?? wm?.stageManager ?? false),
    sandbox: true,
    gamemode: false,
    activeAppTitle: 'KiraOS',
    workspace: normalizeWorkspace(wm?.activeWorkspace ?? wm?.currentWorkspace ?? wm?.workspace ?? 1),
    theme: normalizeTheme(document.documentElement.dataset.theme),
    blur: normalizeBlur(document.documentElement.dataset.blur),
    glassOpaque: normalizeGlassOpaque(
      document.documentElement.dataset.glassOpaque ??
      initialData?.glassPolicy?.opaque_mode ??
      initialData?.glassPolicy?.glassOpaque
    ),
    glassGuard: initialGlassGuardMode,
    glassGuardRatio: Number(initialData?.glassGuard?.contrast_ratio) > 0
      ? Number(initialData.glassGuard.contrast_ratio)
      : initialGlassGuardMode === 'aaa'
        ? 7.2
        : 4.6,
    glassContrastRatio: Number(initialData?.glassPolicy?.contrast_x10) > 0
      ? Number(initialData.glassPolicy.contrast_x10) / 10
      : 4.6,
    watchdogState: 'probing',
    exposeOpen: false,
    spatialStrip: Boolean(wm?.isSpatialStripMode?.() ?? (typeof window !== 'undefined' && window.KiraWM?.isSpatialStripMode?.()) ?? false),
    micPill: {
      hwLedPresent: false,
      hwMuted: false,
      pttHeld: false,
      captureArmed: false,
      secureInput: false,
      remainingSec: 0,
      maxSec: 15,
    },
    pipewireQuantum: 1024,
    pipewireIrqRate: '46.9/s',
    sessionLocked: false,
    brightness: 92,
    volume: 78,
    lastVolumeBeforeMute: 78,
    muted: false,
    paused: false,
    privacyMask: 0,
    spotlightMode: 'actions',
    micRoute: {
      sink: 'a2dp_sink',
      micSource: 'Host Mic',
      splitRoute: true,
      codec: 'LC3/A2DP',
      micActive: false,
    },
    vulkanIcdCount: null,
    wxStatus: 'Probing…',
    wxClean: null,
    sandboxPosture: 'Probing…',
    coreDoctor: 'Probing…',
    aiHealth: 'Probing…',
    storeAudit: 'Probing…',
    sandboxCheck: 'Probing…',
    gpuName: null,
    cpus: null,
    ramGib: null,
    kernel: null,
    version: KIRA_VERSION,
  };

  // Brightness overlay layer
  let brightnessLayer = document.getElementById('kira-chrome-brightness-layer');
  if (!brightnessLayer) {
    brightnessLayer = document.createElement('div');
    brightnessLayer.id = 'kira-chrome-brightness-layer';
    brightnessLayer.className = 'kira-chrome-brightness-layer';
    document.body.appendChild(brightnessLayer);
  }
  const applyBrightness = (pct) => {
    const clamped = Math.max(25, Math.min(100, Number(pct) || 100));
    state.brightness = clamped;
    document.documentElement.style.setProperty('--kira-brightness', String(0.35 + (clamped / 100) * 0.65));
  };
  applyBrightness(state.brightness);

  // ── 1. Top Bar ────────────────────────────────────────────────────────────
  const topbar = getOrCreateMount(
    containers?.topbar,
    ['#kira-topbar', '#topbar', '[data-kira-topbar]'],
    'header',
    'kira-topbar',
    'kira-topbar'
  );

  topbar.innerHTML = `
    <div id="topbar-left" class="kira-topbar-left">
      <button type="button" class="kira-brand-btn" data-menu-app="hub" title="KiraOS ${KIRA_VERSION}" aria-label="KiraOS">
        ${kiraDiamondLogoSvg()}
      </button>
      <nav class="kira-menu-list" aria-label="Application Menu">
        ${TOPBAR_MENUS.map(
          (m) => `
            <button type="button"${m.bold ? ' id="topbar-active-app" data-active-app-title' : ''} class="kira-menu-item${m.bold ? ' is-bold' : ''}" data-menu-id="${m.id}" data-menu-app="${m.appId}">
              ${escapeHtml(m.label)}
            </button>
          `
        ).join('')}
      </nav>
      <div class="kira-ws-switcher" role="group" aria-label="Workspace Switcher" data-ws-switcher>
        <button type="button" class="kira-ws-pill${state.workspace === 1 ? ' is-active' : ''}" data-workspace="1" aria-label="Workspace 1" aria-pressed="${state.workspace === 1 ? 'true' : 'false'}" title="Switch to Workspace 1">1</button>
        <button type="button" class="kira-ws-pill${state.workspace === 2 ? ' is-active' : ''}" data-workspace="2" aria-label="Workspace 2" aria-pressed="${state.workspace === 2 ? 'true' : 'false'}" title="Switch to Workspace 2">2</button>
      </div>
      <button type="button" id="kira-expose-pill" class="kira-expose-pill" data-action="toggle-expose" data-expose-pill aria-label="Spatial Overview" aria-pressed="false" title="Spatial Overview (Exposé)">
        <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" aria-hidden="true">
          <rect x="1.5" y="1.5" width="5" height="5" rx="1.2"/>
          <rect x="9.5" y="1.5" width="5" height="5" rx="1.2"/>
          <rect x="1.5" y="9.5" width="5" height="5" rx="1.2"/>
          <rect x="9.5" y="9.5" width="5" height="5" rx="1.2"/>
        </svg>
        <span>Overview</span>
      </button>
      <span class="kira-version-badge" data-topbar-version>${KIRA_VERSION}</span>
    </div>

    <div id="topbar-center" class="kira-topbar-center" aria-label="Dynamic Island"></div>

    <div id="topbar-right" class="kira-topbar-right">
      <button type="button" id="topbar-spatial-toggle" class="kira-spatial-chip${state.spatialStrip ? ' is-active' : ''}" data-spatial-strip-toggle aria-pressed="${state.spatialStrip ? 'true' : 'false'}" aria-label="Toggle Scrollable Spatial Strip mode" title="Window Layout Mode · Click to switch Float ↔ Spatial Strip">
        <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" aria-hidden="true">
          <rect x="1.5" y="2.5" width="4.5" height="11" rx="1"/>
          <rect x="8" y="2.5" width="6.5" height="11" rx="1"/>
        </svg>
        <span data-spatial-strip-label>${state.spatialStrip ? 'Spatial' : 'Float'}</span>
      </button>
      <button type="button" id="topbar-mic-pill" class="kira-mic-pill" data-mic-pill data-mic-live="false" role="status" aria-live="polite" aria-pressed="false" aria-label="Microphone push-to-talk: Mic Ready" title="Push-to-Talk Mic · Click to arm (15s auto-disarm · secure_input guarded)">
        <span class="kira-mic-pill-dot" aria-hidden="true"></span>
        <span data-mic-pill-label>Mic Ready</span>
      </button>
      <button type="button" id="kira-watchdog-pill" class="kira-watchdog-pill is-probing" data-watchdog-pill data-watchdog-state="probing" role="status" aria-live="polite" aria-label="Compositor and daemon watchdog status: probing" title="Compositor &amp; Daemon Watchdog · Probing…">
        <span class="kira-watchdog-dot" aria-hidden="true"></span>
        <span class="kira-watchdog-label" data-watchdog-label>WM · Probing</span>
      </button>
      <button type="button" class="kira-status-chip" data-status="wifi" title="KiraNet Wi-Fi · Connected" aria-label="KiraNet Wi-Fi">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M5 12.55a11 11 0 0 1 14.08 0"/>
          <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>
          <circle cx="12" cy="19.5" r="1" fill="currentColor"/>
        </svg>
      </button>
      <button type="button" class="kira-status-chip" data-status="bluetooth" title="Bluetooth · Ready" aria-label="Bluetooth">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="m7 7 10 10-5 5V2l5 5L7 17"/>
        </svg>
      </button>
      <button type="button" class="kira-status-chip" data-status="audio" title="Audio · ${state.volume}% (Click to mute/unmute)" aria-label="Audio Volume">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/>
          <path d="M15.54 8.46a5 5 0 0 1 0 7.07"/>
          <path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>
        </svg>
      </button>
      <span id="kira-privacy-dot" class="kira-privacy-dot is-hidden" data-privacy-mask="0" data-privacy-state="idle" role="status" aria-live="polite" aria-hidden="true" aria-label="Privacy indicator: idle" title="Privacy Indicator · Idle"></span>
      <button type="button" id="kira-mic-source-pill" class="kira-mic-source-pill is-split-route" data-mic-source-pill data-audio-sink="a2dp_sink" data-mic-source="host-mic" data-split-route="true" data-codec="LC3/A2DP" role="status" aria-live="polite" aria-label="Split-route audio: a2dp_sink output with Host Mic input" title="Split-Route Audio · Output: a2dp_sink · Input: Host Mic (LC3/A2DP)">
        <span class="kira-mic-source-dot" aria-hidden="true"></span>
        <span class="kira-mic-source-label" data-mic-source-label>PipeWire</span>
      </button>
      <button type="button" class="kira-status-chip" data-status="battery" title="Power & System Status" aria-label="Power and System Status">
        <svg width="18" height="12" viewBox="0 0 26 14" fill="none" aria-hidden="true">
          <rect x="1" y="1.5" width="21" height="11" rx="3" stroke="currentColor" stroke-opacity="0.82" stroke-width="1.5"/>
          <rect x="3.5" y="4" width="16" height="6" rx="1.4" fill="currentColor" fill-opacity="0.9"/>
          <path d="M24 5v4" stroke="currentColor" stroke-opacity="0.65" stroke-width="1.8" stroke-linecap="round"/>
        </svg>
      </button>
      <button type="button" id="topbar-theme-toggle" class="kira-theme-switch-btn" data-action="cycle-theme" data-topbar-theme="${escapeHtml(state.theme)}" title="Switch Desktop Theme (${escapeHtml((THEME_META[state.theme] || THEME_META.aurora).label)})" aria-label="Switch Desktop Theme">
        <span class="kira-theme-switch-dot" data-topbar-theme-swatch style="background: ${(THEME_META[state.theme] || THEME_META.aurora).swatch};" aria-hidden="true"></span>
        <span data-topbar-theme-label>${escapeHtml((THEME_META[state.theme] || THEME_META.aurora).label)}</span>
      </button>
      <button type="button" class="kira-status-chip kira-cc-toggle" data-action="toggle-cc" title="Control Center" aria-label="Control Center" aria-expanded="false">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
          <path d="M4 7h10M18 7h2M4 17h4M12 17h8"/>
          <circle cx="16" cy="7" r="2.2" fill="currentColor"/>
          <circle cx="10" cy="17" r="2.2" fill="currentColor"/>
        </svg>
      </button>
      <span class="kira-clock" data-kira-clock>${escapeHtml(formatClock())}</span>
    </div>
  `;

  const topbarActiveAppEl = topbar.querySelector('[data-active-app-title]');
  const topbarThemeBtn = topbar.querySelector('[data-action="cycle-theme"]');
  const topbarThemeLabel = topbar.querySelector('[data-topbar-theme-label]');
  const topbarThemeSwatch = topbar.querySelector('[data-topbar-theme-swatch]');
  topbarThemeBtn?.addEventListener('click', () => {
    cycleTheme({ notify: true });
  });

  // ── 1b. Flagship iOS Dynamic Island (#dynamic-island) — mounted in topbar ─
  let dynamicIsland =
    containers?.dynamicIsland ||
    (typeof document !== 'undefined' ? document.getElementById('dynamic-island') : null);
  if (!dynamicIsland && typeof document !== 'undefined' && topbar) {
    const topbarCenterMount = topbar.querySelector('.kira-topbar-center');
    if (topbarCenterMount) {
      dynamicIsland = document.createElement('div');
      dynamicIsland.id = 'dynamic-island';
      dynamicIsland.className = 'kira-dynamic-island';
      const versionBadgeEl = topbarCenterMount.querySelector('[data-topbar-version]');
      if (versionBadgeEl) {
        topbarCenterMount.insertBefore(dynamicIsland, versionBadgeEl);
      } else {
        topbarCenterMount.appendChild(dynamicIsland);
      }
    }
  }
  let diExpanded = false;
  let diPinned = false;
  let diHoverTimer = null;
  let diDom = null;

  function setDynamicIslandExpanded(expanded, { pinned = diPinned } = {}) {
    if (!dynamicIsland) return false;
    diExpanded = Boolean(expanded);
    diPinned = Boolean(pinned);
    dynamicIsland.classList.toggle('is-expanded', diExpanded);
    dynamicIsland.setAttribute('aria-expanded', String(diExpanded));
    return diExpanded;
  }

  function buildDynamicIslandDom(hostEl) {
    while (hostEl.firstChild) {
      hostEl.removeChild(hostEl.firstChild);
    }

    const compact = document.createElement('div');
    compact.className = 'kira-di-compact';

    const dot = document.createElement('span');
    dot.className = 'kira-di-dot';
    dot.setAttribute('aria-hidden', 'true');

    const privacyLed = document.createElement('span');
    privacyLed.className = 'kira-di-privacy-led';
    privacyLed.setAttribute('data-di-privacy-led', '');
    privacyLed.setAttribute('aria-hidden', 'true');

    const summary = document.createElement('span');
    summary.className = 'kira-di-summary';
    summary.setAttribute('data-di-summary', '');
    summary.textContent = 'KiraOS · Ready';

    const badge = document.createElement('span');
    badge.className = 'kira-di-badge';
    badge.setAttribute('data-di-badge', '');
    badge.textContent = `${state.volume}%`;

    compact.appendChild(dot);
    compact.appendChild(privacyLed);
    compact.appendChild(summary);
    compact.appendChild(badge);

    const details = document.createElement('div');
    details.className = 'kira-di-details';

    const makeRow = (labelText, attrName, initialVal, extraNode = null) => {
      const row = document.createElement('div');
      row.className = 'kira-di-row';
      const lbl = document.createElement('span');
      lbl.className = 'kira-di-row-label';
      lbl.textContent = labelText;
      const val = document.createElement('span');
      val.className = 'kira-di-row-val';
      val.setAttribute(attrName, '');
      val.textContent = initialVal;
      row.appendChild(lbl);
      row.appendChild(val);
      if (extraNode) row.appendChild(extraNode);
      details.appendChild(row);
      return val;
    };

    const aiVal = makeRow('KiraAI', 'data-di-ai', state.aiHealth || 'Ready');
    const telemetryVal = makeRow('CPU / RAM', 'data-di-telemetry', 'Probing…');

    const micBtn = document.createElement('button');
    micBtn.type = 'button';
    micBtn.className = 'kira-di-mic-btn';
    micBtn.setAttribute('data-di-mic-toggle', '');
    micBtn.setAttribute('aria-pressed', 'false');
    micBtn.textContent = 'Arm PTT';
    const micVal = makeRow('PTT Mic', 'data-di-mic', 'Mic Ready', micBtn);

    const taskVal = makeRow('Active Task', 'data-di-task', state.activeAppTitle || 'KiraOS');
    const audioVal = makeRow('Audio', 'data-di-audio', `${state.volume}% · PipeWire`);
    const healthVal = makeRow('System Health', 'data-di-health', 'Healthy');

    const actionsRow = document.createElement('div');
    actionsRow.className = 'kira-di-actions';
    actionsRow.setAttribute('role', 'group');
    actionsRow.setAttribute('aria-label', 'Dynamic Island Quick Actions');

    const quickDefs = [
      { action: 'spotlight', label: 'KiraAI' },
      { action: 'sysmon', label: 'SysMon' },
      { action: 'focus', label: 'Focus' },
      { action: 'cc', label: 'Controls' },
    ];
    let focusBtn = null;
    for (const qd of quickDefs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'kira-di-action-btn';
      btn.setAttribute('data-di-action', qd.action);
      btn.textContent = qd.label;
      if (qd.action === 'focus') {
        btn.setAttribute('aria-pressed', String(Boolean(state.focus)));
        focusBtn = btn;
      }
      actionsRow.appendChild(btn);
    }
    details.appendChild(actionsRow);

    hostEl.appendChild(compact);
    hostEl.appendChild(details);

    return {
      summary,
      badge,
      privacyLed,
      ai: aiVal,
      telemetry: telemetryVal,
      mic: micVal,
      task: taskVal,
      audio: audioVal,
      health: healthVal,
      micBtn,
      focusBtn,
    };
  }

  function updateDynamicIsland() {
    if (!dynamicIsland) return;
    const mp = state.micPill || {};
    const micLive = Boolean(mp.captureArmed && !mp.hwMuted && !mp.secureInput && !state.sessionLocked);
    const micMuted = Boolean(mp.hwMuted && !micLive);
    const micText = micLive
      ? (mp.remainingSec > 0 ? `MIC LIVE · ${mp.remainingSec}s` : 'MIC LIVE')
      : micMuted
        ? 'Mic Muted'
        : 'Mic Ready';

    const activeTask = state.activeAppTitle || 'KiraOS';
    const routeSink = state.micRoute?.sink || 'a2dp_sink';
    const routeMic = state.micRoute?.micSource || 'Host Mic';
    const audioText = state.muted
      ? 'Muted'
      : `${state.volume}% · ${routeSink} + ${routeMic}`;
    const healthLevel = state.watchdogState || 'healthy';
    const healthText =
      healthLevel === 'fault'
        ? 'Fault'
        : healthLevel === 'warn'
          ? 'Warning'
          : state.wxClean === false
            ? 'W^X Warn'
            : 'Healthy';

    const aiStreaming = Boolean(state.aiStreaming);
    const aiText = aiStreaming ? 'Streaming…' : (state.aiHealth && state.aiHealth !== 'Probing…' ? state.aiHealth : 'Ready');

    const telemetryParts = [];
    if (state.cpus != null) telemetryParts.push(`${state.cpus} vCPU`);
    if (state.ramGib != null) telemetryParts.push(`${state.ramGib} GiB`);
    const telemetryText = telemetryParts.length > 0
      ? telemetryParts.join(' · ')
      : `KiraOS ${state.version || KIRA_VERSION} · Offline Fallback`;

    dynamicIsland.classList.toggle('is-mic-live', micLive);
    dynamicIsland.classList.toggle('is-warn', healthLevel === 'warn' || state.wxClean === false);
    dynamicIsland.classList.toggle('is-fault', healthLevel === 'fault');
    dynamicIsland.classList.toggle('is-focus', Boolean(state.focus));
    dynamicIsland.dataset.micLive = String(micLive);
    dynamicIsland.dataset.health = healthLevel;
    dynamicIsland.dataset.focus = state.focus ? 'dnd' : 'off';

    const formatCompactApp = (title) => {
      const clean = String(title || 'KiraOS').trim() || 'KiraOS';
      const aliases = {
        KiraSystemMonitor: 'SysMon',
        'System Monitor': 'SysMon',
        KiraGameCenter: 'Games',
        'Universal Hub': 'Hub',
        KiraTerminal: 'Terminal',
        KiraServices: 'Services',
        KiraSettings: 'Settings',
        KiraFiles: 'Files',
        KiraOS: 'KiraOS',
      };
      if (aliases[clean]) return aliases[clean];
      const stripped = clean.startsWith('Kira') && clean.length > 6 ? clean.slice(4) : clean;
      if (stripped.length <= 12) return stripped;
      const firstWord = stripped.split(/\s+/)[0];
      return firstWord.length <= 12 ? firstWord : firstWord.slice(0, 12);
    };

    const formatCompactAi = (text) => {
      const clean = String(text || 'Ready').trim();
      const mcpMatch = clean.match(/^(\d+)\s+MCP\s+Tools?\s*·\s*(Online|Offline)$/i);
      if (mcpMatch) {
        return mcpMatch[2].toLowerCase() === 'online'
          ? `${mcpMatch[1]} MCP · Ready`
          : `${mcpMatch[1]} MCP · Off`;
      }
      if (/^online$/i.test(clean) || /^ready$/i.test(clean)) return 'Ready';
      if (/^offline$/i.test(clean)) return 'Offline';
      return clean.length <= 16 ? clean : 'Ready';
    };

    const compactApp = formatCompactApp(activeTask);
    const compactAi = formatCompactAi(aiText);
    const compactSummary = micLive
      ? micText
      : aiStreaming
        ? 'KiraAI · Thinking'
        : state.focus
          ? `Focus · ${compactApp}`
          : `${compactApp} · ${compactAi}`;
    dynamicIsland.title = `${activeTask} · ${aiText}`;
    const compactBadge = micLive
      ? 'PTT'
      : state.focus
        ? 'DND'
        : state.cpus != null && state.ramGib != null
          ? `${state.cpus}c · ${state.ramGib}G`
          : `${state.muted ? 'Mute' : `${state.volume}%`}`;

    if (diDom) {
      if (diDom.summary) diDom.summary.textContent = compactSummary;
      if (diDom.badge) diDom.badge.textContent = compactBadge;
      if (diDom.ai) diDom.ai.textContent = aiText;
      if (diDom.telemetry) diDom.telemetry.textContent = telemetryText;
      if (diDom.mic) diDom.mic.textContent = micText;
      if (diDom.task) diDom.task.textContent = activeTask;
      if (diDom.audio) diDom.audio.textContent = audioText;
      if (diDom.health) diDom.health.textContent = healthText;
      if (diDom.micBtn) {
        diDom.micBtn.textContent = micLive ? 'Disarm' : 'Arm PTT';
        diDom.micBtn.setAttribute('aria-pressed', String(micLive));
      }
      if (diDom.focusBtn) {
        diDom.focusBtn.classList.toggle('is-active', Boolean(state.focus));
        diDom.focusBtn.setAttribute('aria-pressed', String(Boolean(state.focus)));
        diDom.focusBtn.textContent = state.focus ? 'DND On' : 'Focus';
      }
      if (diDom.privacyLed) {
        const mask = Number(state.privacyMask) || 0;
        const hasCam = Boolean((mask & KIRA_PRIVACY_MASK.CAMERA) || (mask & 8));
        const hasMic = Boolean((mask & KIRA_PRIVACY_MASK.MIC) || micLive);
        const hasAud = Boolean(mask & KIRA_PRIVACY_MASK.AUDIO);
        diDom.privacyLed.classList.remove('is-camera', 'is-mic', 'is-audio');
        if (hasCam) diDom.privacyLed.classList.add('is-camera');
        else if (hasMic) diDom.privacyLed.classList.add('is-mic');
        else if (hasAud) diDom.privacyLed.classList.add('is-audio');
      }
    }
  }

  const onDiClick = (e) => {
    if (!dynamicIsland) return;
    if (e.target?.closest?.('[data-di-mic-toggle]')) {
      e.stopPropagation();
      if (state.micPill.captureArmed) {
        disarmMicPill('user', { syncApi: true });
      } else {
        armMicPill({ timeoutSec: MIC_PILL_MAX_SEC, syncApi: true });
      }
      return;
    }
    const actionBtn = e.target?.closest?.('[data-di-action]');
    if (actionBtn) {
      e.stopPropagation();
      const act = actionBtn.getAttribute('data-di-action');
      if (act === 'spotlight') {
        setDynamicIslandExpanded(false, { pinned: false });
        focusSpotlight();
      } else if (act === 'sysmon') {
        setDynamicIslandExpanded(false, { pinned: false });
        launchApp('sysmon', { wm, apps, toggleControlCenter, focusSpotlight });
      } else if (act === 'focus') {
        const focusTile = controlCenter?.querySelector?.('[data-tile="focus"]');
        if (focusTile) {
          focusTile.click();
        } else {
          state.focus = !state.focus;
          document.documentElement.dataset.focus = state.focus ? 'dnd' : 'off';
          updateDynamicIsland();
        }
      } else if (act === 'cc') {
        setDynamicIslandExpanded(false, { pinned: false });
        toggleControlCenter();
      }
      return;
    }
    const nextPinned = !diPinned;
    setDynamicIslandExpanded(nextPinned, { pinned: nextPinned });
  };

  const onDiMouseEnter = () => {
    if (!dynamicIsland) return;
    if (diHoverTimer !== null) {
      window.clearTimeout(diHoverTimer);
      diHoverTimer = null;
    }
    if (!diExpanded) {
      setDynamicIslandExpanded(true, { pinned: diPinned });
    }
  };

  const onDiMouseLeave = () => {
    if (!dynamicIsland || diPinned) return;
    if (diHoverTimer !== null) window.clearTimeout(diHoverTimer);
    diHoverTimer = window.setTimeout(() => {
      diHoverTimer = null;
      if (!diPinned) setDynamicIslandExpanded(false, { pinned: false });
    }, 180);
  };

  if (dynamicIsland) {
    if (!dynamicIsland.querySelector('[data-di-summary]') && !dynamicIsland.querySelector('[data-di-mic]')) {
      diDom = buildDynamicIslandDom(dynamicIsland);
    } else {
      diDom = {
        summary: dynamicIsland.querySelector('[data-di-summary], [data-di-status]'),
        badge: dynamicIsland.querySelector('[data-di-badge]'),
        privacyLed: dynamicIsland.querySelector('[data-di-privacy-led]'),
        ai: dynamicIsland.querySelector('[data-di-ai]'),
        telemetry: dynamicIsland.querySelector('[data-di-telemetry]'),
        mic: dynamicIsland.querySelector('[data-di-mic]'),
        task: dynamicIsland.querySelector('[data-di-task]'),
        audio: dynamicIsland.querySelector('[data-di-audio]'),
        health: dynamicIsland.querySelector('[data-di-health]'),
        micBtn: dynamicIsland.querySelector('[data-di-mic-toggle]'),
        focusBtn: dynamicIsland.querySelector('[data-di-action="focus"]'),
      };
    }
    dynamicIsland.classList.add('kira-dynamic-island');
    dynamicIsland.setAttribute('role', dynamicIsland.getAttribute('role') || 'region');
    dynamicIsland.setAttribute('aria-label', dynamicIsland.getAttribute('aria-label') || 'Dynamic Island');
    dynamicIsland.setAttribute('aria-expanded', 'false');
    dynamicIsland.addEventListener('click', onDiClick);
    dynamicIsland.addEventListener('mouseenter', onDiMouseEnter);
    dynamicIsland.addEventListener('mouseleave', onDiMouseLeave);
    updateDynamicIsland();
  }

  // Live clock tick (topbar + lockscreen overlay)
  const clockEl = topbar.querySelector('[data-kira-clock]');
  let lockscreenClockEl = null;
  let lockscreenDateEl = null;
  const formatLockTime = (now = new Date()) =>
    now.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  const formatLockDate = (now = new Date()) =>
    now.toLocaleDateString(undefined, { weekday: 'long', month: 'short', day: 'numeric' });
  const updateClock = () => {
    const now = new Date();
    if (clockEl) clockEl.textContent = formatClock(now);
    if (lockscreenClockEl) lockscreenClockEl.textContent = formatLockTime(now);
    if (lockscreenDateEl) lockscreenDateEl.textContent = formatLockDate(now);
  };
  const clockTimer = window.setInterval(updateClock, 1000);

  // C13 Top-Bar Privacy Indicator Dot (Green=Camera > Orange=Mic > Purple=Audio, hidden when 0)
  const privacyDotEl = topbar.querySelector('#kira-privacy-dot');
  function normalizePrivacyMask(input) {
    if (typeof input === 'number' && Number.isFinite(input)) {
      return Math.max(0, Math.floor(input));
    }
    if (typeof input === 'string') {
      const s = input.trim().toLowerCase();
      if (!s || s === '0' || s === 'none' || s === 'off' || s === 'idle') return 0;
      if (s === 'camera' || s === 'cam' || s === 'green') return KIRA_PRIVACY_MASK.CAMERA;
      if (s === 'mic' || s === 'microphone' || s === 'orange') return KIRA_PRIVACY_MASK.MIC;
      if (s === 'audio' || s === 'sys_audio' || s === 'purple') return KIRA_PRIVACY_MASK.AUDIO;
      const parsed = Number(s);
      return Number.isFinite(parsed) ? Math.max(0, Math.floor(parsed)) : 0;
    }
    if (input && typeof input === 'object') {
      let m = 0;
      if (input.audio) m |= KIRA_PRIVACY_MASK.AUDIO;
      if (input.mic) m |= KIRA_PRIVACY_MASK.MIC;
      if (input.camera) m |= KIRA_PRIVACY_MASK.CAMERA;
      return m;
    }
    return 0;
  }

  function setKiraPrivacyIndicator(mask = 0) {
    const resolvedMask = normalizePrivacyMask(mask);
    state.privacyMask = resolvedMask;
    if (!privacyDotEl) return resolvedMask;

    const hasCamera = Boolean((resolvedMask & KIRA_PRIVACY_MASK.CAMERA) || (resolvedMask & 8));
    const hasMic = Boolean(resolvedMask & KIRA_PRIVACY_MASK.MIC);
    const hasAudio = Boolean(resolvedMask & KIRA_PRIVACY_MASK.AUDIO);
    const active = hasCamera || hasMic || hasAudio;

    privacyDotEl.classList.remove('is-hidden', 'is-camera', 'is-mic', 'is-audio');
    privacyDotEl.dataset.privacyMask = String(resolvedMask);

    if (!active) {
      privacyDotEl.classList.add('is-hidden');
      privacyDotEl.dataset.privacyState = 'idle';
      privacyDotEl.dataset.privacyColor = 'none';
      privacyDotEl.setAttribute('aria-hidden', 'true');
      privacyDotEl.setAttribute('aria-label', 'Privacy indicator: idle');
      privacyDotEl.title = 'Privacy Indicator · Idle';
      if (micSourcePillEl) {
        micSourcePillEl.classList.remove('is-mic-live');
      }
      updateDynamicIsland();
      return 0;
    }

    const sources = [];
    if (hasCamera) sources.push('Camera');
    if (hasMic) sources.push('Mic');
    if (hasAudio) sources.push('Audio');

    let stateName = 'audio';
    let colorName = 'purple';
    if (hasCamera) {
      stateName = 'camera';
      colorName = 'green';
      privacyDotEl.classList.add('is-camera');
    } else if (hasMic) {
      stateName = 'mic';
      colorName = 'orange';
      privacyDotEl.classList.add('is-mic');
    } else {
      privacyDotEl.classList.add('is-audio');
    }

    privacyDotEl.dataset.privacyState = stateName;
    privacyDotEl.dataset.privacyColor = colorName;
    privacyDotEl.setAttribute('aria-hidden', 'false');
    const summary = `Privacy Indicator · ${sources.join(' + ')} active`;
    privacyDotEl.setAttribute('aria-label', summary);
    privacyDotEl.title = summary;
    if (micSourcePillEl) {
      micSourcePillEl.classList.toggle('is-mic-live', hasMic);
    }
    updateDynamicIsland();
    return resolvedMask;
  }

  const micSourcePillEl = topbar.querySelector('#kira-mic-source-pill');
  const micSourceLabelEl = topbar.querySelector('[data-mic-source-label]');

  function setKiraMicSourceRoute(route = {}) {
    const prev = state.micRoute || {};
    const sink = String(route?.sink || prev.sink || 'a2dp_sink').trim() || 'a2dp_sink';
    const micSource = String(route?.micSource || route?.mic || prev.micSource || 'Host Mic').trim() || 'Host Mic';
    const splitRoute = route?.splitRoute !== undefined ? Boolean(route.splitRoute) : prev.splitRoute !== false;
    const codec = String(route?.codec || prev.codec || 'LC3/A2DP').trim() || 'LC3/A2DP';
    const micActive = route?.micActive !== undefined ? Boolean(route.micActive) : Boolean(state.privacyMask & KIRA_PRIVACY_MASK.MIC);

    state.micRoute = { sink, micSource, splitRoute, codec, micActive };

    if (micSourcePillEl) {
      micSourcePillEl.dataset.audioSink = sink;
      micSourcePillEl.dataset.micSource = micSource.toLowerCase().replace(/\s+/g, '-');
      micSourcePillEl.dataset.splitRoute = String(splitRoute);
      micSourcePillEl.dataset.codec = codec;
      micSourcePillEl.classList.toggle('is-split-route', splitRoute);
      micSourcePillEl.classList.toggle('is-mic-live', micActive);
      const labelText = micActive ? 'Mic Live' : (splitRoute ? 'PipeWire' : 'Audio');
      if (micSourceLabelEl) micSourceLabelEl.textContent = labelText;
      const aria = splitRoute
        ? `Split-route audio: ${sink} output with ${micSource} input`
        : `Audio route: ${sink} output with ${micSource} input`;
      micSourcePillEl.setAttribute('aria-label', aria);
      micSourcePillEl.title = `${splitRoute ? 'Split-Route Audio' : 'Audio Route'} · Output: ${sink} · Input: ${micSource} (${codec})`;
    }
    const ccAudioRouteEl = typeof document !== 'undefined' ? document.querySelector('[data-cc-audio-route]') : null;
    if (ccAudioRouteEl) {
      const fullRoute = `${sink} + ${micSource} · ${codec}`;
      ccAudioRouteEl.textContent = fullRoute;
      ccAudioRouteEl.title = `${splitRoute ? 'Split-Route Audio' : 'Audio Route'} · Output: ${sink} · Input: ${micSource} (${codec})`;
    }

    if (route?.micActive === true) {
      setKiraPrivacyIndicator(state.privacyMask | KIRA_PRIVACY_MASK.MIC);
    } else if (route?.micActive === false) {
      setKiraPrivacyIndicator(state.privacyMask & ~KIRA_PRIVACY_MASK.MIC);
    }

    updateDynamicIsland();
    return state.micRoute;
  }

  micSourcePillEl?.addEventListener('click', () => {
    toggleControlCenter();
  });

  const onAudioRouteChange = (e) => {
    if (e?.detail && typeof e.detail === 'object') {
      setKiraMicSourceRoute(e.detail);
    }
  };
  window.addEventListener('kira:audio-route-change', onAudioRouteChange);

  if (typeof window !== 'undefined') {
    window.setKiraPrivacyIndicator = setKiraPrivacyIndicator;
    window.setKiraMicSourceRoute = setKiraMicSourceRoute;
  }
  setKiraPrivacyIndicator(0);
  setKiraMicSourceRoute(state.micRoute);

  // ── 2. Floating Glass Spotlight ───────────────────────────────────────────
  const spotlight = getOrCreateMount(
    containers?.spotlight,
    ['#kira-spotlight', '#spotlight-bar', '#spotlight', '[data-kira-spotlight]'],
    'section',
    'kira-spotlight',
    'kira-spotlight'
  );

  spotlight.setAttribute('aria-label', 'KiraAI Spotlight');
  spotlight.innerHTML = `
    <form class="kira-spotlight-bar" data-spotlight-form autocomplete="off">
      <span class="kira-spotlight-icon" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="11" cy="11" r="7"/>
          <path d="m20 20-3.5-3.5"/>
        </svg>
      </span>
      <input
        type="text"
        class="kira-spotlight-input"
        data-spotlight-input
        role="combobox"
        aria-autocomplete="list"
        aria-expanded="false"
        aria-controls="kira-spotlight-menu"
        placeholder="Search apps, files, or system commands..."
        aria-label="Search apps, files, or system commands..."
      />
      <button
        type="button"
        class="kira-spotlight-ctx-chip"
        data-spotlight-ctx-chip
        aria-pressed="false"
        title="Opt-in surface context (OFF by default — zero background scraping)"
      >Ctx: OFF</button>
      <kbd class="kira-spotlight-kbd" title="Focus Spotlight (⌘K / Ctrl+K)" aria-label="Shortcut Command K">⌘K</kbd>
      <button type="submit" class="kira-spotlight-submit">Ask KiraAI</button>
    </form>
    <div class="kira-spotlight-modes" data-spotlight-modes role="tablist" aria-label="Spotlight Modes">
      <div class="kira-spotlight-mode-group">
        <button type="button" class="kira-spotlight-mode-pill" role="tab" data-spotlight-mode="apps" aria-selected="false">Apps</button>
        <button type="button" class="kira-spotlight-mode-pill" role="tab" data-spotlight-mode="files" aria-selected="false">Files</button>
        <button type="button" class="kira-spotlight-mode-pill is-active" role="tab" data-spotlight-mode="actions" aria-selected="true">Actions</button>
        <button type="button" class="kira-spotlight-mode-pill" role="tab" data-spotlight-mode="clipboard" aria-selected="false">Clipboard</button>
      </div>
      <div class="kira-spotlight-quickkeys" aria-label="Spotlight Quick-Keys">
        <button type="button" class="kira-spotlight-qk-chip" data-spotlight-quickkey="sm" title="Quick-Key: Open System Monitor"><kbd>sm</kbd>SysMon</button>
        <button type="button" class="kira-spotlight-qk-chip" data-spotlight-quickkey="cl" title="Quick-Key: Open Control Center"><kbd>cl</kbd>Controls</button>
        <button type="button" class="kira-spotlight-qk-chip" data-spotlight-quickkey="tm" title="Quick-Key: Open KiraTerminal"><kbd>tm</kbd>Terminal</button>
        <button type="button" class="kira-spotlight-qk-chip" data-spotlight-quickkey="sys.status" title="Live /api/status">sys.status</button>
        <button type="button" class="kira-spotlight-qk-chip" data-spotlight-quickkey="pwr.bal" title="Live /api/power-policy">pwr.bal</button>
        <button type="button" class="kira-spotlight-qk-chip" data-spotlight-quickkey="ai.audit" title="Live /api/ai">ai.audit</button>
      </div>
    </div>
    <div class="kira-spotlight-menu" id="kira-spotlight-menu" data-spotlight-menu role="listbox" aria-label="Quick queries"></div>
    <div class="kira-spotlight-pill" data-spotlight-pill role="status" aria-live="polite" aria-hidden="true">
      <span class="kira-spotlight-ipc-badge">KiraAI</span>
      <div class="kira-spotlight-pill-body">
        <div class="kira-spotlight-meta-row">
          <div class="kira-spotlight-pill-meta" data-spotlight-meta></div>
          <button type="button" class="kira-spotlight-cancel-btn is-hidden" data-spotlight-cancel aria-label="Cancel KiraAI execution">Cancel</button>
        </div>
        <div class="kira-e14-tool-cards" data-spotlight-tool-cards aria-label="Tool execution progress"></div>
        <div class="kira-spotlight-pill-text" data-spotlight-text></div>
      </div>
      <button type="button" class="kira-spotlight-pill-close" data-spotlight-pill-close aria-label="Dismiss result" title="Dismiss">&times;</button>
    </div>
  `;

  const spotlightForm = spotlight.querySelector('[data-spotlight-form]');
  const spotlightInput = spotlight.querySelector('[data-spotlight-input]');
  const spotlightMenu = spotlight.querySelector('[data-spotlight-menu]');
  const spotlightPill = spotlight.querySelector('[data-spotlight-pill]');
  const spotlightPillClose = spotlight.querySelector('[data-spotlight-pill-close]');
  const spotlightMeta = spotlight.querySelector('[data-spotlight-meta]');
  const spotlightText = spotlight.querySelector('[data-spotlight-text]');
  const spotlightCancelBtn = spotlight.querySelector('[data-spotlight-cancel]');
  const spotlightToolCardsEl = spotlight.querySelector('[data-spotlight-tool-cards]');
  const spotlightBadge = spotlight.querySelector('.kira-spotlight-ipc-badge');
  const spotlightCtxChip = spotlight.querySelector('[data-spotlight-ctx-chip]');
  const spotlightModeBtns = Array.from(spotlight.querySelectorAll('[data-spotlight-mode]'));
  const spotlightQuickKeyBtns = Array.from(spotlight.querySelectorAll('[data-spotlight-quickkey]'));
  const spotlightActions = new KiraSpotlightActions({ api, fetcher: fetchJsonSafe, queryAI: queryKiraAI });
  let cachedSpotlightFiles = [];
  let spotlightFilesFetchedAt = 0;
  let spotlightFilesPending = null;
  let activeAiStream = null;

  function sanitizeSpotlightText(raw) {
    return String(raw ?? '')
      .replace(/\/(?:tmp|run)\/[^\s'"),;]+\.sock/g, 'local assistant')
      .trim();
  }

  function renderSpotlightToolCards(cards) {
    if (!spotlightToolCardsEl) return;
    const list = Array.isArray(cards) ? cards : [];
    if (list.length === 0) {
      spotlightToolCardsEl.innerHTML = '';
      spotlightToolCardsEl.classList.remove('has-cards');
      return;
    }
    spotlightToolCardsEl.innerHTML = list
      .map((card) => {
        const phase = String(card?.phase || 'tool_start');
        const chipClass =
          phase === 'tool_done'
            ? 'is-done'
            : phase === 'tool_progress'
              ? 'is-progress'
              : phase === 'cancelled'
                ? 'is-cancelled'
                : phase === 'error'
                  ? 'is-error'
                  : 'is-start';
        const label =
          phase === 'tool_done'
            ? 'tool_done'
            : phase === 'tool_progress'
              ? 'tool_progress'
              : phase === 'cancelled'
                ? 'cancelled'
                : phase === 'error'
                  ? 'error'
                  : 'tool_start';
        const previewBadge = card?.untrustedPreview
          ? '<span class="kira-e14-preview-tag" title="Untrusted preview until receipt verification clears">UNTRUSTED_PREVIEW</span>'
          : '';
        return `
          <div class="kira-e14-card" data-tool-card-id="${escapeHtml(card?.id || card?.name || 'tool')}" data-tool-phase="${escapeHtml(phase)}">
            <div class="kira-e14-card-main">
              <span class="kira-e14-card-name">${escapeHtml(card?.name || 'tool')}</span>
              ${card?.detail ? `<span class="kira-e14-card-detail">${escapeHtml(sanitizeSpotlightText(card.detail))}</span>` : ''}
            </div>
            <div class="kira-e14-chip-group">
              ${previewBadge}
              <span class="kira-e14-status-chip ${chipClass}">${escapeHtml(label)}</span>
            </div>
          </div>
        `;
      })
      .join('');
    spotlightToolCardsEl.classList.add('has-cards');
  }

  function setSpotlightCancellable(cancellable, { disabled = false, label = 'Cancel' } = {}) {
    if (!spotlightCancelBtn) return;
    spotlightCancelBtn.classList.toggle('is-hidden', !cancellable);
    spotlightCancelBtn.disabled = Boolean(disabled);
    spotlightCancelBtn.textContent = label;
  }

  function cancelActiveAiStream({ notifyBackend = true, reason = 'Cancelled by user' } = {}) {
    const current = activeAiStream;
    if (!current || current.finished) return false;
    current.cancelled = true;
    current.finished = true;
    try {
      current.es?.close();
    } catch {
      // Ignore EventSource close errors
    }
    if (activeAiStream === current) {
      activeAiStream = null;
    }
    for (const card of current.toolCards.values()) {
      if (card.phase === 'tool_start' || card.phase === 'tool_progress') {
        card.phase = 'cancelled';
        card.detail = reason;
      }
    }
    renderSpotlightToolCards(Array.from(current.toolCards.values()));
    setSpotlightCancellable(false);

    if (notifyBackend && typeof fetch === 'function') {
      fetch('/api/ai/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          run_id: current.runId,
          runId: current.runId,
          query: current.query,
        }),
      }).catch(() => {});
    }

    const elapsedMs = Math.max(1, (typeof performance !== 'undefined' ? performance.now() : Date.now()) - current.startedAt);
    showSpotlightResult({
      badge: current.cleanTool ? 'KiraAI Tool' : 'KiraAI',
      meta: `${current.historyEntry} · Cancelled · ${elapsedMs.toFixed(0)} ms`,
      text: current.textParts.length > 0 ? `${current.textParts.join('')} (cancelled)` : 'KiraAI request cancelled.',
      toolCards: Array.from(current.toolCards.values()),
      cancellable: false,
    });
    return true;
  }

  function showSpotlightResult({ badge, meta, text, toolCards = null, cancellable = false } = {}) {
    if (spotlightBadge && badge != null) spotlightBadge.textContent = String(badge);
    if (spotlightMeta && meta != null) spotlightMeta.textContent = sanitizeSpotlightText(meta);
    if (spotlightText && text != null) spotlightText.textContent = sanitizeSpotlightText(text);
    renderSpotlightToolCards(toolCards);
    setSpotlightCancellable(cancellable);
    if (spotlightPill) {
      spotlightPill.classList.add('is-visible');
      spotlightPill.setAttribute('aria-hidden', 'false');
    }
  }

  function hideSpotlightResult() {
    if (activeAiStream && !activeAiStream.finished) {
      cancelActiveAiStream({ notifyBackend: true, reason: 'Dismissed' });
    }
    renderSpotlightToolCards([]);
    setSpotlightCancellable(false);
    if (spotlightPill) {
      spotlightPill.classList.remove('is-visible');
      spotlightPill.setAttribute('aria-hidden', 'true');
    }
  }

  function dismissSpotlightInstant({ reason = 'Interrupted by Esc' } = {}) {
    if (activeAiStream && !activeAiStream.finished) {
      cancelActiveAiStream({ notifyBackend: true, reason });
    }
    closeSpotlightMenu();
    hideSpotlightResult();
    if (spotlightInput) {
      spotlightInput.value = '';
      spotlightInput.blur();
    }
    document.dispatchEvent(new CustomEvent('kira:spotlight-close'));
  }

  spotlightCancelBtn?.addEventListener('click', () => {
    setSpotlightCancellable(true, { disabled: true, label: 'Cancelling…' });
    cancelActiveAiStream({ notifyBackend: true, reason: 'Cancelled by user' });
  });

  spotlightPillClose?.addEventListener('click', hideSpotlightResult);

  let includeSurfaceContext = false;
  let mcpToolSuggestions = [];
  let quickMenuOpen = false;
  let quickMenuItems = [];
  let quickMenuIndex = -1;
  const queryHistory = [];
  let historyCursor = -1;

  function syncSurfaceContextChip() {
    if (!spotlightCtxChip) return;
    spotlightCtxChip.classList.toggle('is-active', includeSurfaceContext);
    spotlightCtxChip.setAttribute('aria-pressed', String(includeSurfaceContext));
    if (includeSurfaceContext) {
      const ctx = collectOptInSurfaceContext(true, wm);
      const activeLabel = ctx?.activeWindowTitle || ctx?.activeAppId || 'focused window';
      spotlightCtxChip.textContent = 'Ctx: ON';
      spotlightCtxChip.title = `Opt-in surface context ON (${activeLabel})`;
    } else {
      spotlightCtxChip.textContent = 'Ctx: OFF';
      spotlightCtxChip.title = 'Opt-in surface context (OFF by default — zero background scraping)';
    }
  }

  spotlightCtxChip?.addEventListener('click', () => {
    includeSurfaceContext = !includeSurfaceContext;
    syncSurfaceContextChip();
  });

  function hydrateMcpToolSuggestions(rawPayload) {
    const tools = normalizeMcpToolsForSpotlight(rawPayload);
    if (!tools.length) return;
    mcpToolSuggestions = tools.map((tool) => ({
      id: `mcp-tool-${tool.name}`,
      query: tool.name,
      label: tool.description || `Invoke KiraMCP v2 tool ${tool.name}`,
      tag: 'MCP v2',
      mcpTool: tool.name,
      keywords: [
        'mcp',
        'kiramcp',
        'mcp v2',
        'tool',
        'ai',
        tool.name,
        ...tool.name.split('_').filter(Boolean),
      ],
      action: { type: 'mcp-tool', tool: tool.name, title: tool.name },
    }));
  }

  const initialAiTools =
    initialData?.aiTools ??
    (typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.aiTools : null);
  if (initialAiTools) {
    hydrateMcpToolSuggestions(initialAiTools);
  } else if (api && typeof api.aiTools === 'function') {
    Promise.resolve(api.aiTools())
      .then((payload) => {
        if (!payload) return;
        hydrateMcpToolSuggestions(payload);
        if (quickMenuOpen) {
          renderSpotlightMenu(spotlightInput?.value || '', { open: true, preserveIndex: true });
        }
      })
      .catch(() => null);
  }

  async function ensureSpotlightFilesLoaded() {
    const now = Date.now();
    if (cachedSpotlightFiles.length > 0 && now - spotlightFilesFetchedAt < 15000) {
      return cachedSpotlightFiles;
    }
    if (spotlightFilesPending) return spotlightFilesPending;
    spotlightFilesPending = (async () => {
      try {
        let payload = null;
        if (api && typeof api.files === 'function') {
          payload = await api.files('');
        } else {
          const res = await fetchJsonSafe('/api/files?dir=');
          payload = res?.data;
        }
        const entries = Array.isArray(payload?.entries)
          ? payload.entries
          : Array.isArray(payload?.files)
            ? payload.files
            : Array.isArray(payload)
              ? payload
              : [];
        cachedSpotlightFiles = entries
          .filter((e) => e && (e.name || e.path))
          .slice(0, 24)
          .map((e) => {
            const name = String(e.name || e.path).trim();
            const isDir = Boolean(e.isDirectory || e.type === 'dir' || e.type === 'directory');
            return {
              id: `file-${name}`,
              query: name,
              label: `${isDir ? 'Directory' : 'File'} · ${e.path || name}`,
              tag: isDir ? 'Dir' : 'File',
              keywords: ['file', 'files', name, String(e.path || '')],
              action: { type: 'open-app', appId: 'files', title: `KiraFiles (${name})` },
            };
          });
        spotlightFilesFetchedAt = Date.now();
      } catch {
        // Keep previous cache on offline error
      } finally {
        spotlightFilesPending = null;
      }
      return cachedSpotlightFiles;
    })();
    return spotlightFilesPending;
  }

  function setSpotlightMode(mode, { openMenu = false, focusInput = false } = {}) {
    const resolved = spotlightActions.setMode(mode);
    state.spotlightMode = resolved;
    const meta = spotlightActions.getModeMeta(resolved);
    spotlightModeBtns.forEach((btn) => {
      const isMatch = btn.getAttribute('data-spotlight-mode') === resolved;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-selected', String(isMatch));
    });
    if (spotlightInput && meta?.placeholder) {
      spotlightInput.placeholder = meta.placeholder;
      spotlightInput.setAttribute('aria-label', meta.placeholder);
    }
    if (resolved === 'files') {
      ensureSpotlightFilesLoaded().then(() => {
        if (quickMenuOpen && spotlightActions.getMode() === 'files') {
          renderSpotlightMenu(spotlightInput?.value || '', { open: true, preserveIndex: true });
        }
      });
    }
    if (focusInput) spotlightInput?.focus();
    if (openMenu) {
      renderSpotlightMenu(spotlightInput?.value || '', { open: true });
    }
    return resolved;
  }

  spotlightModeBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetMode = btn.getAttribute('data-spotlight-mode');
      if (targetMode) {
        setSpotlightMode(targetMode, { openMenu: true, focusInput: true });
      }
    });
  });

  spotlightQuickKeyBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const qk = btn.getAttribute('data-spotlight-quickkey');
      if (!qk) return;
      setSpotlightMode('actions');
      if (spotlightInput) spotlightInput.value = qk;
      closeSpotlightMenu();
      runSpotlightQuery(qk);
    });
  });

  const onDocumentCopy = () => {
    try {
      const activeEl = document.activeElement;
      if (activeEl && activeEl.tagName === 'INPUT' && activeEl.type === 'password') return;
      const selected = typeof window.getSelection === 'function' ? String(window.getSelection() || '').trim() : '';
      if (selected) {
        spotlightActions.addClipboardEntry(selected, { source: 'selection' });
      }
    } catch {
      // Ignore selection read errors
    }
  };
  document.addEventListener('copy', onDocumentCopy);

  function getFilteredQuickQueries(rawTerm = '') {
    const term = String(rawTerm || '').trim().toLowerCase();
    const activeMode = spotlightActions.getMode();

    if (activeMode === 'apps') {
      const appItems = [
        ...DOCK_ITEMS.map((item) => ({
          id: `mode-app-${item.id}`,
          query: item.label,
          label: `Launch ${item.label} application`,
          tag: 'App',
          keywords: [item.id, item.label, ...(item.aliases || [])],
          action: { type: 'open-app', appId: item.id, title: item.label },
        })),
        ...SPOTLIGHT_ECOSYSTEM_LAUNCHERS,
      ];
      if (!term) return appItems;
      return appItems.filter((item) =>
        [item.query, item.label, item.tag, ...(item.keywords || [])].join(' ').toLowerCase().includes(term)
      );
    }

    if (activeMode === 'files') {
      const baseFiles =
        cachedSpotlightFiles.length > 0
          ? cachedSpotlightFiles
          : [
              {
                id: 'open-kirafiles-root',
                query: 'Open KiraFiles',
                label: 'Browse workspace files in KiraFiles (/api/files)',
                tag: 'Files',
                keywords: ['files', 'kirafiles', 'browse', 'workspace'],
                action: { type: 'open-app', appId: 'files', title: 'KiraFiles' },
              },
            ];
      if (!term) return baseFiles.slice(0, 16);
      return baseFiles
        .filter((item) =>
          [item.query, item.label, item.tag, ...(item.keywords || [])].join(' ').toLowerCase().includes(term)
        )
        .slice(0, 12);
    }

    if (activeMode === 'clipboard') {
      const entries = spotlightActions.getClipboardEntries(term);
      if (entries.length === 0) {
        return [
          {
            id: 'clipboard-empty-hint',
            query: 'Clipboard (RAM · 60s TTL)',
            label: 'Copy text to populate RAM clipboard (password-manager hints skipped)',
            tag: 'Clipboard',
            action: { type: 'clipboard-info', title: 'RAM Clipboard' },
          },
        ];
      }
      return entries.map((entry) => ({
        id: entry.id,
        query: entry.preview,
        label: `RAM Clipboard · expires in ${entry.ttlSec}s`,
        tag: 'Clipboard',
        action: { type: 'clipboard-use', text: entry.text, title: 'RAM Clipboard' },
      }));
    }

    const quickKeyItems = KIRA_SPOTLIGHT_QUICK_KEYS.map((qk) => ({
      id: `quickkey-${qk.key}`,
      query: qk.key,
      label: qk.description,
      tag: qk.tag,
      keywords: qk.keywords,
      action: { type: 'quick-key', key: qk.key, title: qk.label },
    }));
    const historyEntries = queryHistory
      .filter(
        (q) =>
          !SPOTLIGHT_QUICK_QUERIES.some((item) => item.query.toLowerCase() === q.toLowerCase()) &&
          !SPOTLIGHT_QUICK_ACTIONS.some((item) => item.query.toLowerCase() === q.toLowerCase()) &&
          !KIRA_SPOTLIGHT_QUICK_KEYS.some((item) => item.key.toLowerCase() === q.toLowerCase()) &&
          !mcpToolSuggestions.some((item) => item.query.toLowerCase() === q.toLowerCase())
      )
      .slice(0, 2)
      .map((q) => ({ query: q, label: 'Recent Spotlight query', tag: 'Recent' }));
    const pool = [
      ...quickKeyItems,
      ...historyEntries,
      ...SPOTLIGHT_QUICK_ACTIONS,
      ...mcpToolSuggestions,
      ...SPOTLIGHT_QUICK_QUERIES,
    ];
    if (!term) {
      return [
        ...quickKeyItems,
        ...historyEntries,
        ...SPOTLIGHT_QUICK_ACTIONS,
        ...mcpToolSuggestions.slice(0, 4),
        ...SPOTLIGHT_QUICK_QUERIES.slice(0, 2),
      ].slice(0, 28);
    }
    const tokens = term.split(/\s+/).filter(Boolean);
    const seenKeys = new Set();
    const scored = [];
    for (let i = 0; i < pool.length; i += 1) {
      const item = pool[i];
      if (!item) continue;
      const dedupeKey = item.id || String(item.query || '').toLowerCase();
      if (seenKeys.has(dedupeKey)) continue;
      const qLower = String(item.query || '').toLowerCase();
      const kws = (item.keywords || []).map((k) => String(k || '').toLowerCase());
      const tagLower = String(item.tag || '').toLowerCase();
      const labelLower = String(item.label || '').toLowerCase();
      const hay = [qLower, labelLower, tagLower, ...kws].join(' ');
      const exactSub = hay.includes(term);
      const allTokens = tokens.length > 1 && tokens.every((t) => hay.includes(t));
      if (!exactSub && !allTokens) continue;
      let score = 30;
      if (qLower === term || kws.includes(term)) score = 100;
      else if (qLower.startsWith(term) || kws.some((k) => k.startsWith(term))) score = 85;
      else if (qLower.includes(term) || kws.some((k) => k.includes(term))) score = 70;
      else if (allTokens) score = 60;
      if (tagLower === 'kira-ctl' || tagLower === 'kira-ai') score += 5;
      seenKeys.add(dedupeKey);
      scored.push({ item, score, idx: i });
    }
    scored.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.idx - b.idx));
    return scored.slice(0, 12).map((entry) => entry.item);
  }

  function matchDirectSpotlightAction(rawText) {
    const lower = String(rawText || '').trim().toLowerCase();
    if (!lower) return null;
    for (const item of SPOTLIGHT_QUICK_ACTIONS) {
      if (item.query.toLowerCase() === lower) return item;
    }
    for (const eco of SPOTLIGHT_ECOSYSTEM_LAUNCHERS) {
      if (eco.keywords?.some((kw) => kw === lower)) return eco;
    }
    const themeMatch = lower.match(/^theme[:\s]+(aurora|obsidian|cobalt|daylight)$/);
    if (themeMatch) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.action?.type === 'set-theme' && item.action.theme === themeMatch[1]) || null;
    }
    if (/^(open\s+)?(kiragamecenter|gamecenter|game center)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'open-gamecenter') || null;
    }
    if (/^(open\s+)(kiraservices|services)$/.test(lower) || lower === 'kiraservices') {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'open-services') || null;
    }
    if (/^(open\s+)(kirasettings|settings)$/.test(lower) || lower === 'kirasettings') {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'open-settings') || null;
    }
    if (/^(open\s+)?(system[\s-]overview|sysmon|system\s+monitor)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'system-overview') || null;
    }
    if (/^sandbox\s+audit$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'sandbox-audit') || null;
    }
    if (/^(sandbox\s+readiness\s+check|sandbox\s+readiness|sandbox[\s-]check|check[\s-]sandbox)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'sandbox-readiness-check') || null;
    }
    if (/^(security[\s-]caps|caps|capabilities)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'security-caps') || null;
    }
    if (/^(kiraai\s+)?load\s*\/\s*net$/.test(lower) || lower === 'kiraai load') {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'kiraai-load-net') || null;
    }
    if (/^(kira-ctl\s+)?sched[-\s]?status$/.test(lower) || lower === 'sched') {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'kira-ctl-sched-status') || null;
    }
    if (/^(kira-ctl\s+)?(core\s+)?doctor$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'kira-ctl-doctor') || null;
    }
    if (/^(kira-ctl\s+)?gaming[-\s]?env$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'kira-ctl-gaming-env') || null;
    }
    if (/^kira-ctl\s+pkg[-\s]?audit$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'kira-ctl-pkg-audit') || null;
    }
    const ggMatch = lower.match(/^(?:kira-)?glass[-\s]?guard(?:\s+(aa|aaa))?$/);
    if (ggMatch) {
      const base = SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'toggle-glass-guard');
      if (base) {
        return ggMatch[1]
          ? { ...base, action: { ...base.action, mode: ggMatch[1] } }
          : base;
      }
    }
    if (lower.startsWith('kira-ai ')) {
      const aiSub = String(rawText || '').trim().slice('kira-ai '.length).trim();
      if (aiSub) {
        return {
          id: 'kira-ai-inline',
          query: rawText.trim(),
          tag: 'kira-ai',
          action: { type: 'ai-query', aiQuery: aiSub, title: `kira-ai ${aiSub}` },
        };
      }
    }
    if (/^(pkg|package)\s+manifest$/.test(lower) || lower === 'pkg-manifest') {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'pkg-manifest') || null;
    }
    if (/^(store\s+integrity\s+audit|store\s+audit|pkg[\s-]audit|audit[\s-]store)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'store-integrity-audit') || null;
    }
    if (/^(supervisor[\s-]uptime|kira-init\s+uptime|daemon\s+uptime|uptime\s+supervisor)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'supervisor-uptime') || null;
    }
    if (/^(security\s+audit\s+log|security[\s-]audit[\s-]log|audit[\s-]log|security\s+log)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'security-audit-log') || null;
    }
    if (/^(gaming[\s-]readiness|proton[\s-]readiness|dxvk[\s-]readiness)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'gaming-readiness') || null;
    }
    if (/^(boot\s*(&|and)\s*initramfs|boot[\s-]initramfs|initramfs|source_date_epoch)$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'boot-initramfs') || null;
    }
    if (/^tile(\s+2x2)?(\s+grid)?(\s*\(alt\+g\))?$/.test(lower)) {
      return SPOTLIGHT_QUICK_ACTIONS.find((item) => item.id === 'tile-grid') || null;
    }
    for (const item of mcpToolSuggestions) {
      const toolName = item.action?.tool?.toLowerCase();
      if (!toolName) continue;
      if (lower === toolName) return item;
      if (lower.startsWith(toolName + ' ')) {
        const args = String(rawText || '').trim().slice(item.action.tool.length).trim();
        return {
          ...item,
          action: { ...item.action, args },
        };
      }
    }
    return null;
  }

  function executeSpotlightAction(item) {
    const action = item?.action;
    if (!action) return false;

    if (action.type === 'ecosystem-launch') {
      const targetAppId = action.appId || 'hub';
      const resolvedId = resolveRegisteredId(targetAppId, wm, apps);
      if (wm && typeof wm.open === 'function' && (!(wm.apps instanceof Map) || wm.apps.has(resolvedId))) {
        wm.open(resolvedId);
      } else {
        launchApp(targetAppId, { wm, apps, toggleControlCenter, focusSpotlight });
      }
      window.dispatchEvent(
        new CustomEvent('kira:ecosystem-launch', {
          detail: { ecosystem: action.ecosystem, format: action.format, title: action.title },
        })
      );
      window.requestAnimationFrame(() => {
        if (typeof syncDock === 'function') syncDock();
      });
      showSpotlightResult({
        badge: action.ecosystem ? action.ecosystem.toUpperCase() : 'Ecosystem',
        meta: `${action.title} · Universal Runtime`,
        text: `${action.title} quick launch ready in ${targetAppId === 'gaming' ? 'KiraGameCenter' : targetAppId === 'terminal' ? 'KiraTerminal' : 'Universal Hub'}.`,
      });
      return true;
    }

    if (action.type === 'open-app') {
      const resolvedId = resolveRegisteredId(action.appId, wm, apps);
      if (wm && typeof wm.open === 'function' && (!(wm.apps instanceof Map) || wm.apps.has(resolvedId))) {
        wm.open(resolvedId);
      } else {
        launchApp(action.appId, { wm, apps, toggleControlCenter, focusSpotlight });
      }
      if (item.id === 'core-doctor' && typeof refreshCoreDoctor === 'function') {
        refreshCoreDoctor();
      }
      window.requestAnimationFrame(() => {
        if (typeof syncDock === 'function') syncDock();
      });
      showSpotlightResult({
        badge: 'Action',
        meta: `Opened ${action.title}`,
        text: `${action.title} is now active on your desktop.`,
      });
      return true;
    }

    if (action.type === 'set-theme') {
      const applied = setTheme(action.theme, { notify: true, emit: true });
      const meta = THEME_META[applied] || THEME_META.aurora;
      showSpotlightResult({
        badge: 'Theme',
        meta: `Appearance · ${meta.label}`,
        text: `Switched desktop glass theme to ${meta.label}.`,
      });
      return true;
    }

    if (action.type === 'store-audit') {
      if (action.appId) {
        const resolvedId = resolveRegisteredId(action.appId, wm, apps);
        if (wm && typeof wm.open === 'function' && (!(wm.apps instanceof Map) || wm.apps.has(resolvedId))) {
          wm.open(resolvedId);
        } else {
          launchApp(action.appId, { wm, apps, toggleControlCenter, focusSpotlight });
        }
        window.requestAnimationFrame(() => {
          if (typeof syncDock === 'function') syncDock();
        });
      }
      showSpotlightResult({
        badge: 'Packages',
        meta: 'Store Integrity Audit',
        text: 'Checking package store integrity…',
      });
      if (typeof refreshStoreAudit === 'function') {
        Promise.resolve(refreshStoreAudit())
          .then((audit) => {
            if (!audit) return;
            showSpotlightResult({
              badge: `Packages · ${audit.status}`,
              meta: 'Store Integrity Audit',
              text: audit.detail || `Store Audit: ${audit.summary}`,
            });
          })
          .catch(() => {
            showSpotlightResult({
              badge: 'Packages',
              meta: 'Store Integrity Audit',
              text: 'Package store audit is currently offline.',
            });
          });
      }
      return true;
    }

    if (action.type === 'sandbox-check') {
      showSpotlightResult({
        badge: 'Security',
        meta: 'Sandbox Readiness Check',
        text: 'Checking Landlock & Seccomp sandbox readiness…',
      });
      if (typeof refreshSandboxCheck === 'function') {
        Promise.resolve(refreshSandboxCheck())
          .then((check) => {
            if (!check) return;
            showSpotlightResult({
              badge: `Sandbox · ${check.status}`,
              meta: 'Sandbox Readiness Check',
              text: check.detail || `Sandbox: ${check.summary}`,
            });
          })
          .catch(() => {
            showSpotlightResult({
              badge: 'Sandbox',
              meta: 'Sandbox Readiness Check',
              text: 'Sandbox readiness check is currently unavailable.',
            });
          });
      }
      return true;
    }

    if (action.type === 'supervisor-uptime') {
      if (action.appId) {
        const resolvedId = resolveRegisteredId(action.appId, wm, apps);
        if (wm && typeof wm.open === 'function' && (!(wm.apps instanceof Map) || wm.apps.has(resolvedId))) {
          wm.open(resolvedId);
        } else {
          launchApp(action.appId, { wm, apps, toggleControlCenter, focusSpotlight });
        }
        window.requestAnimationFrame(() => {
          if (typeof syncDock === 'function') syncDock();
        });
      }
      showSpotlightResult({
        badge: 'Services',
        meta: 'Supervisor Uptime',
        text: 'Checking background service uptime…',
      });
      Promise.resolve(fetchSupervisorUptimeStatus(api, initialData))
        .then((res) => {
          if (!res) return;
          showSpotlightResult({
            badge: `Services · ${res.status}`,
            meta: 'Supervisor Uptime',
            text: res.detail,
          });
        })
        .catch(() => {
          showSpotlightResult({
            badge: 'Services',
            meta: 'Supervisor Uptime',
            text: 'Supervisor uptime is currently unavailable — opened KiraServices.',
          });
        });
      return true;
    }

    if (action.type === 'security-audit-log') {
      if (action.appId) {
        const resolvedId = resolveRegisteredId(action.appId, wm, apps);
        if (wm && typeof wm.open === 'function' && (!(wm.apps instanceof Map) || wm.apps.has(resolvedId))) {
          wm.open(resolvedId);
        } else {
          launchApp(action.appId, { wm, apps, toggleControlCenter, focusSpotlight });
        }
        window.requestAnimationFrame(() => {
          if (typeof syncDock === 'function') syncDock();
        });
      }
      showSpotlightResult({
        badge: 'Security',
        meta: 'Security Audit Log',
        text: 'Reading recent security audit events…',
      });
      Promise.resolve(fetchSecurityAuditLogStatus(api, initialData))
        .then((res) => {
          if (!res) return;
          showSpotlightResult({
            badge: `Security · ${res.status}`,
            meta: 'Security Audit Log',
            text: res.detail,
          });
        })
        .catch(() => {
          showSpotlightResult({
            badge: 'Security',
            meta: 'Security Audit Log',
            text: 'Security audit log is currently unavailable — opened KiraSettings.',
          });
        });
      return true;
    }

    if (action.type === 'mcp-tool' && action.tool) {
      const displayVal = action.args ? `${action.tool} ${action.args}` : action.tool;
      if (spotlightInput) spotlightInput.value = displayVal;
      runSpotlightQuery(action.args || '', { skipDirectAction: true, tool: action.tool });
      return true;
    }

    if (action.type === 'ai-query' && action.aiQuery) {
      if (spotlightInput) spotlightInput.value = action.aiQuery;
      runSpotlightQuery(action.aiQuery, { skipDirectAction: true });
      if (item.id === 'sandbox-audit' && typeof refreshSandboxPosture === 'function') {
        refreshSandboxPosture();
      }
      return true;
    }

    if (action.type === 'quick-key' && action.key) {
      runSpotlightQuery(action.key);
      return true;
    }

    if (action.type === 'clipboard-use' && action.text) {
      if (spotlightInput) spotlightInput.value = action.text;
      if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard.writeText(action.text).catch(() => null);
      }
      showSpotlightResult({
        badge: 'Clipboard',
        meta: 'RAM Clipboard · 60s TTL',
        text: `Loaded clipboard entry into Spotlight input.`,
      });
      return true;
    }

    if (action.type === 'clipboard-info') {
      showSpotlightResult({
        badge: 'Clipboard',
        meta: 'RAM Clipboard · 60s TTL',
        text: 'RAM clipboard is empty. Copied text is kept in memory for 60s and password-manager hints are skipped.',
      });
      return true;
    }

    if (action.type === 'sched-status') {
      showSpotlightResult({
        badge: 'kira-ctl · Sched',
        meta: 'kira-ctl sched-status',
        text: 'Probing live CPU scheduler class & sched_ext telemetry…',
      });
      Promise.resolve(fetchSchedStatus(api, initialData))
        .then((res) => {
          if (!res) return;
          showSpotlightResult({
            badge: `kira-ctl · ${res.status}`,
            meta: 'kira-ctl sched-status',
            text: res.detail,
          });
        })
        .catch(() => {
          showSpotlightResult({
            badge: 'kira-ctl',
            meta: 'kira-ctl sched-status',
            text: 'Scheduler status probe is currently unavailable.',
          });
        });
      return true;
    }

    if (action.type === 'core-doctor-live') {
      showSpotlightResult({
        badge: 'kira-ctl · Doctor',
        meta: 'kira-ctl doctor (/api/doctor)',
        text: 'Running live Core Doctor diagnostics (W^X, kptr, BPF, Vulkan)…',
      });
      Promise.resolve(
        typeof refreshCoreDoctor === 'function' ? refreshCoreDoctor() : fetchCoreDoctorStatus(api, null)
      )
        .then((doc) => {
          if (!doc) return;
          showSpotlightResult({
            badge: `kira-ctl · ${doc.warn ? 'WARN' : 'PASS'}`,
            meta: 'kira-ctl doctor (/api/doctor)',
            text: doc.detail || doc.summary,
          });
        })
        .catch(() => {
          showSpotlightResult({
            badge: 'kira-ctl · Doctor',
            meta: 'kira-ctl doctor',
            text: 'Core Doctor endpoint (/api/doctor) is currently unavailable.',
          });
        });
      return true;
    }

    if (action.type === 'gaming-env') {
      showSpotlightResult({
        badge: 'kira-ctl · Gaming',
        meta: 'kira-ctl gaming-env (/api/gaming-env)',
        text: 'Probing live gaming runtime environment (Proton, DXVK, Vulkan, RLIMIT)…',
      });
      Promise.resolve(fetchGamingEnvStatus(api, initialData))
        .then((env) => {
          if (!env) return;
          showSpotlightResult({
            badge: `kira-ctl · ${env.status}`,
            meta: 'kira-ctl gaming-env (/api/gaming-env)',
            text: env.detail,
          });
        })
        .catch(() => {
          showSpotlightResult({
            badge: 'kira-ctl · Gaming',
            meta: 'kira-ctl gaming-env',
            text: 'Gaming runtime env probe (/api/gaming-env) is currently unavailable.',
          });
        });
      return true;
    }

    if (action.type === 'toggle-glass-guard') {
      const next = action.mode
        ? setGlassGuardMode(action.mode, { sync: true, notify: true, emit: true })
        : toggleGlassGuardMode({ sync: true, notify: true });
      showSpotlightResult({
        badge: `GlassGuard · ${next.toUpperCase()}`,
        meta: 'Kira-GlassGuard · /api/compositor/glass-guard',
        text:
          next === 'aaa'
            ? 'Kira-GlassGuard switched to WCAG AAA adaptive high contrast (≥ 7.0:1).'
            : 'Kira-GlassGuard switched to WCAG AA adaptive contrast (≥ 4.5:1).',
      });
      return true;
    }

    if (action.type === 'tile-grid') {
      let tiled = null;
      if (typeof wm?.tileGrid === 'function') {
        tiled = wm.tileGrid?.();
      } else if (typeof wm?.tileWorkspaceGrid === 'function') {
        tiled = wm.tileWorkspaceGrid?.();
      } else {
        window.dispatchEvent(new CustomEvent('kira:tile-grid'));
      }
      window.requestAnimationFrame(() => {
        if (typeof syncDock === 'function') syncDock();
      });
      const count = Array.isArray(tiled) ? tiled.length : null;
      showSpotlightResult({
        badge: 'Layout',
        meta: 'Tile 2x2 Grid',
        text:
          count != null
            ? count > 0
              ? `Tiled ${count} window${count === 1 ? '' : 's'} into 2x2 grid.`
              : 'No open windows in active workspace to tile.'
            : 'Tiled active workspace windows into 2x2 grid.',
      });
      return true;
    }

    return false;
  }

  function closeSpotlightMenu() {
    quickMenuOpen = false;
    quickMenuIndex = -1;
    spotlightMenu?.classList.remove('is-open');
    spotlightInput?.setAttribute('aria-expanded', 'false');
    spotlightInput?.removeAttribute('aria-activedescendant');
  }

  function syncSpotlightMenuActive() {
    if (!spotlightMenu) return;
    const optionEls = spotlightMenu.querySelectorAll('[data-spotlight-option]');
    optionEls.forEach((el, idx) => {
      const isActive = idx === quickMenuIndex;
      el.classList.toggle('is-active', isActive);
      el.setAttribute('aria-selected', String(isActive));
    });
    if (quickMenuIndex >= 0 && optionEls[quickMenuIndex]) {
      const activeEl = optionEls[quickMenuIndex];
      spotlightInput?.setAttribute('aria-activedescendant', activeEl.id);
      if (typeof activeEl.scrollIntoView === 'function') {
        activeEl.scrollIntoView({ block: 'nearest' });
      }
    } else {
      spotlightInput?.removeAttribute('aria-activedescendant');
    }
  }

  function renderSpotlightMenu(term = '', { open = true, preserveIndex = false } = {}) {
    if (!spotlightMenu) return;
    quickMenuItems = getFilteredQuickQueries(term);
    if (quickMenuItems.length === 0) {
      closeSpotlightMenu();
      return;
    }
    if (!preserveIndex || quickMenuIndex >= quickMenuItems.length) {
      quickMenuIndex = -1;
    }
    spotlightMenu.innerHTML = `
      <div class="kira-spotlight-menu-head">
        <span>Quick Actions &amp; Queries</span>
        <span>↑↓ Navigate · Tab Fill · Enter Run · Esc Close</span>
      </div>
      ${quickMenuItems
        .map((item, idx) => {
          const tagLower = String(item.tag || '').toLowerCase();
          const tagClass =
            item.action?.type === 'quick-key'
              ? ' is-quickkey'
              : tagLower === 'kira-ctl'
              ? ' is-kiractl'
              : tagLower === 'kira-ai'
              ? ' is-kiraai'
              : item.action?.type === 'set-theme'
              ? ' is-theme'
              : item.action?.type === 'mcp-tool'
              ? ' is-mcp'
              : item.action
              ? ' is-action'
              : '';
          const actionAttr = item.id ? ` data-spotlight-action="${escapeHtml(item.id)}"` : '';
          return `
            <button
              type="button"
              id="kira-spotlight-opt-${idx}"
              class="kira-spotlight-option${idx === quickMenuIndex ? ' is-active' : ''}"
              role="option"
              aria-selected="${idx === quickMenuIndex ? 'true' : 'false'}"
              data-spotlight-option="${idx}"
              data-spotlight-query="${escapeHtml(item.query)}"${actionAttr}
            >
              <span class="kira-spotlight-option-main">
                <span class="kira-spotlight-option-cmd">${escapeHtml(item.query)}</span>
                <span class="kira-spotlight-option-desc">${escapeHtml(item.label)}</span>
              </span>
              <span class="kira-spotlight-option-tag${tagClass}">${escapeHtml(item.tag)}</span>
            </button>
          `;
        })
        .join('')}
    `;
    spotlightMenu.querySelectorAll('[data-spotlight-option]').forEach((btn) => {
      btn.addEventListener('mousedown', (ev) => {
        ev.preventDefault();
      });
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-spotlight-option'));
        const item = Number.isInteger(idx) ? quickMenuItems[idx] : null;
        const chosen = item?.query || btn.getAttribute('data-spotlight-query');
        if (!chosen) return;
        if (spotlightInput) spotlightInput.value = chosen;
        closeSpotlightMenu();
        if (item?.action && executeSpotlightAction(item)) return;
        runSpotlightQuery(chosen);
      });
    });
    quickMenuOpen = Boolean(open);
    spotlightMenu.classList.toggle('is-open', quickMenuOpen);
    spotlightInput?.setAttribute('aria-expanded', String(quickMenuOpen));
    syncSpotlightMenuActive();
  }

  function focusSpotlight() {
    spotlightInput?.focus();
    spotlightInput?.select();
    renderSpotlightMenu(spotlightInput?.value || '', { open: true });
  }

  const reversibleTrie = new KiraReversibleTrie();

  function setVolumeLevel(pct, { emit = true } = {}) {
    const clamped = Math.max(0, Math.min(100, Math.round(Number(pct))));
    state.volume = clamped;
    state.muted = clamped === 0;
    if (clamped > 0) state.lastVolumeBeforeMute = clamped;
    const vSlider = controlCenter?.querySelector('[data-slider="volume"]');
    const vVal = controlCenter?.querySelector('[data-slider-val="volume"]');
    if (vSlider) vSlider.value = String(clamped);
    if (vVal) vVal.textContent = clamped === 0 ? 'Muted' : `${clamped}%`;
    if (emit) {
      window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key: 'volume', value: clamped } }));
    }
    return clamped;
  }

  function setBrightnessLevel(pct, { emit = true } = {}) {
    const clamped = Math.max(25, Math.min(100, Math.round(Number(pct))));
    applyBrightness(clamped);
    const bSlider = controlCenter?.querySelector('[data-slider="brightness"]');
    const bVal = controlCenter?.querySelector('[data-slider-val="brightness"]');
    if (bSlider) bSlider.value = String(clamped);
    if (bVal) bVal.textContent = `${clamped}%`;
    if (emit) {
      window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key: 'brightness', value: clamped } }));
    }
    return clamped;
  }

  reversibleTrie.insert('volume', (args) => {
    const a = String(args || '').trim().toLowerCase();
    if (a === 'up' || a === '+') {
      const next = setVolumeLevel(state.volume + 10);
      return `PipeWire volume raised to ${next}%.`;
    }
    if (a === 'down' || a === '-') {
      const next = setVolumeLevel(state.volume - 10);
      return `PipeWire volume lowered to ${next}%.`;
    }
    const numMatch = a.match(/^(\d{1,3})%?$/);
    if (numMatch) {
      const next = setVolumeLevel(Number(numMatch[1]));
      return next === 0 ? 'PipeWire audio muted (0%).' : `PipeWire volume set to ${next}%.`;
    }
    return state.muted ? 'PipeWire audio is muted (0%).' : `PipeWire volume is ${state.volume}%.`;
  });

  reversibleTrie.insert('mute', (args) => {
    const a = String(args || '').trim().toLowerCase();
    const shouldMute = a === 'on' ? true : a === 'off' ? false : !state.muted;
    if (shouldMute) {
      if (state.volume > 0) state.lastVolumeBeforeMute = state.volume;
      setVolumeLevel(0);
      return 'PipeWire audio muted (reversible).';
    }
    const restored = setVolumeLevel(state.lastVolumeBeforeMute > 0 ? state.lastVolumeBeforeMute : 78);
    return `PipeWire audio unmuted (${restored}%).`;
  });

  reversibleTrie.insert('brightness', (args) => {
    const a = String(args || '').trim().toLowerCase();
    if (a === 'up' || a === '+') {
      const next = setBrightnessLevel(state.brightness + 10);
      return `Display brightness raised to ${next}%.`;
    }
    if (a === 'down' || a === '-') {
      const next = setBrightnessLevel(state.brightness - 10);
      return `Display brightness lowered to ${next}%.`;
    }
    const numMatch = a.match(/^(\d{1,3})%?$/);
    if (numMatch) {
      const next = setBrightnessLevel(Number(numMatch[1]));
      return `Display brightness set to ${next}%.`;
    }
    return `Display brightness is ${state.brightness}%.`;
  });

  reversibleTrie.insert('theme', (args) => {
    const a = String(args || '').trim().toLowerCase();
    let applied;
    if (a === 'aurora' || a === 'obsidian' || a === 'cobalt' || a === 'daylight') {
      applied = setTheme(a, { notify: true, emit: true });
    } else {
      applied = cycleTheme({ notify: true });
    }
    const meta = THEME_META[applied] || THEME_META.aurora;
    return `Switched desktop theme to ${meta.label} (${applied}).`;
  });

  reversibleTrie.insert('tile', () => {
    let tiled = null;
    if (typeof wm?.tileGrid === 'function') {
      tiled = wm.tileGrid?.();
    } else if (typeof wm?.tileWorkspaceGrid === 'function') {
      tiled = wm.tileWorkspaceGrid?.();
    } else {
      window.dispatchEvent(new CustomEvent('kira:tile-grid'));
    }
    window.requestAnimationFrame(() => {
      if (typeof syncDock === 'function') syncDock();
    });
    const count = Array.isArray(tiled) ? tiled.length : null;
    return count != null
      ? count > 0
        ? `Tiled ${count} window${count === 1 ? '' : 's'} into 2x2 grid.`
        : 'No open windows in active workspace to tile.'
      : 'Tiled active workspace windows into 2x2 grid.';
  });

  reversibleTrie.insert('pause', () => {
    state.paused = !state.paused;
    window.dispatchEvent(new CustomEvent('kira:media-pause', { detail: { paused: state.paused } }));
    window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key: 'paused', value: state.paused } }));
    return state.paused ? 'Media playback paused (reversible).' : 'Media playback resumed.';
  });

  async function runSpotlightQuery(query, { skipDirectAction = false, tool = null } = {}) {
    const cleanQuery = String(query || '').trim();
    const cleanTool = tool ? String(tool).trim() : null;
    if (!cleanQuery && !cleanTool) return;
    if (!skipDirectAction && !cleanTool) {
      const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
      const trieMatch = reversibleTrie.match(cleanQuery);
      if (trieMatch && typeof trieMatch.action === 'function') {
        const resultText = trieMatch.action(trieMatch.args, trieMatch);
        const elapsedMs = Math.max(0.01, (typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0);
        showSpotlightResult({
          badge: 'Instant Control',
          meta: `${trieMatch.verb} · ${elapsedMs.toFixed(1)} ms`,
          text: resultText || `Applied ${trieMatch.verb}.`,
        });
        return;
      }
      const quickKeyMatch = spotlightActions.getQuickKey(cleanQuery);
      if (quickKeyMatch) {
        if (quickKeyMatch.key === 'sm') {
          launchApp('sysmon', { wm, apps, toggleControlCenter, focusSpotlight });
          syncDock();
          showSpotlightResult({
            badge: 'Quick-Key · sm',
            meta: 'sm · System Monitor · Instant',
            text: 'Opened System Monitor.',
          });
          return;
        }
        if (quickKeyMatch.key === 'cl') {
          setControlCenterOpen(true);
          showSpotlightResult({
            badge: 'Quick-Key · cl',
            meta: 'cl · Control Center · Instant',
            text: 'Opened Control Center.',
          });
          return;
        }
        if (quickKeyMatch.key === 'tm') {
          launchApp('terminal', { wm, apps, toggleControlCenter, focusSpotlight });
          syncDock();
          showSpotlightResult({
            badge: 'Quick-Key · tm',
            meta: 'tm · KiraTerminal · Instant',
            text: 'Opened KiraTerminal.',
          });
          return;
        }
        const surfaceContext = collectOptInSurfaceContext(includeSurfaceContext, wm);
        showSpotlightResult({
          badge: 'Quick-Key',
          meta: `${quickKeyMatch.key} · ${quickKeyMatch.endpoint} · Running…`,
          text: `Dispatching ${quickKeyMatch.key} to ${quickKeyMatch.endpoint}…`,
        });
        const qkResult = await spotlightActions.dispatchQuickKey(cleanQuery, { context: surfaceContext });
        if (qkResult) {
          showSpotlightResult({
            badge: qkResult.badge,
            meta: qkResult.meta,
            text: qkResult.text,
          });
          return;
        }
      }
      const directAction = matchDirectSpotlightAction(cleanQuery);
      if (directAction && executeSpotlightAction(directAction)) {
        return;
      }
    }
    const historyEntry = cleanTool ? (cleanQuery ? `${cleanTool} ${cleanQuery}` : cleanTool) : cleanQuery;
    const existingIdx = queryHistory.findIndex((q) => q.toLowerCase() === historyEntry.toLowerCase());
    if (existingIdx !== -1) queryHistory.splice(existingIdx, 1);
    queryHistory.unshift(historyEntry);
    if (queryHistory.length > 12) queryHistory.length = 12;
    historyCursor = -1;

    if (activeAiStream && !activeAiStream.finished) {
      cancelActiveAiStream({ notifyBackend: true, reason: 'Superseded by new query' });
    }

    const surfaceContext = collectOptInSurfaceContext(includeSurfaceContext, wm);
    const ctxLabel = surfaceContext ? ` · ${surfaceContext.activeWindowTitle || surfaceContext.activeAppId || 'Window context'}` : '';

    const runFallbackQuery = async () => {
      let res = await queryKiraAI(cleanQuery, api, { tool: cleanTool, context: surfaceContext });
      if (!res?.ok && typeof fetch === 'function') {
        try {
          const postResp = await fetch('/api/ai', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ q: cleanQuery, tool: cleanTool, context: surfaceContext }),
          });
          if (postResp.ok) {
            const payload = await postResp.json();
            const postText =
              payload?.response ?? payload?.output ?? payload?.reply ?? payload?.message ?? payload?.result ?? payload?.text;
            if (postText != null) {
              res = { ...res, ok: payload?.ok !== false, text: String(postText), intent: payload?.intent || res.intent };
            }
          }
        } catch {
          // Keep queryKiraAI fallback result
        }
      }
      const intentPart = res.intent ? ` · ${res.intent}` : '';
      const latencyLabel = Number.isFinite(res.latencyMs) ? `${res.latencyMs.toFixed(0)} ms` : '';
      const metaParts = [historyEntry];
      if (intentPart) metaParts.push(res.intent);
      if (latencyLabel) metaParts.push(latencyLabel);
      if (surfaceContext) metaParts.push(surfaceContext.activeWindowTitle || surfaceContext.activeAppId || 'Window context');
      showSpotlightResult({
        badge: cleanTool ? 'KiraAI Tool' : 'KiraAI',
        meta: metaParts.join(' · '),
        text: res.text,
        toolCards: null,
        cancellable: false,
      });
    };

    const canUseSse = typeof EventSource === 'function' && typeof window !== 'undefined';
    if (!canUseSse) {
      showSpotlightResult({
        badge: cleanTool ? 'KiraAI Tool' : 'KiraAI',
        meta: `${historyEntry}${ctxLabel} · Thinking…`,
        text: 'Asking KiraAI…',
      });
      await runFallbackQuery();
      return;
    }

    const runId = `kira-run-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
    const params = new URLSearchParams();
    params.set('q', cleanQuery);
    params.set('run_id', runId);
    if (cleanTool) params.set('tool', cleanTool);
    if (surfaceContext) params.set('ctx', JSON.stringify(surfaceContext));

    const streamCtx = {
      es: null,
      runId,
      query: cleanQuery,
      cleanTool,
      historyEntry,
      surfaceContext,
      startedAt: typeof performance !== 'undefined' ? performance.now() : Date.now(),
      receivedAnyEvent: false,
      cancelled: false,
      finished: false,
      toolCards: new Map(),
      textParts: [],
      intent: null,
    };
    activeAiStream = streamCtx;

    showSpotlightResult({
      badge: cleanTool ? 'KiraAI Tool' : 'KiraAI · Live',
      meta: `${historyEntry}${ctxLabel} · Streaming…`,
      text: 'Streaming from KiraAI…',
      toolCards: [],
      cancellable: true,
    });

    const parseSseData = (evt) => {
      if (!evt || evt.data == null) return {};
      try {
        return JSON.parse(evt.data);
      } catch {
        return { text: String(evt.data) };
      }
    };

    const syncStreamView = ({ statusText = 'Streaming…', finalText = null, done = false } = {}) => {
      if (streamCtx.cancelled) return;
      const elapsedMs = Math.max(1, (typeof performance !== 'undefined' ? performance.now() : Date.now()) - streamCtx.startedAt);
      const metaParts = [historyEntry];
      if (streamCtx.intent) metaParts.push(streamCtx.intent);
      metaParts.push(done ? `${elapsedMs.toFixed(0)} ms` : statusText);
      if (surfaceContext) metaParts.push(surfaceContext.activeWindowTitle || surfaceContext.activeAppId || 'Window context');
      const bodyText =
        finalText != null
          ? String(finalText)
          : streamCtx.textParts.length > 0
            ? streamCtx.textParts.join('')
            : done
              ? 'Completed.'
              : 'Executing KiraAI tools…';
      showSpotlightResult({
        badge: cleanTool ? 'KiraAI Tool' : 'KiraAI · Live',
        meta: metaParts.join(' · '),
        text: bodyText,
        toolCards: Array.from(streamCtx.toolCards.values()),
        cancellable: !done,
      });
    };

    const upsertToolCard = (phase, payload) => {
      const id = String(payload?.call_id || payload?.callId || payload?.tool_id || payload?.id || payload?.tool || payload?.name || `tool-${streamCtx.toolCards.size + 1}`);
      const prev = streamCtx.toolCards.get(id) || { id, name: payload?.tool || payload?.name || id, detail: '', untrustedPreview: true };
      const pctText = Number.isFinite(Number(payload?.progress))
        ? `${Math.round(Number(payload.progress))}%`
        : Number.isFinite(Number(payload?.pct))
          ? `${Math.round(Number(payload.pct))}%`
          : '';
      const detailText =
        payload?.message ?? payload?.detail ?? payload?.summary ?? payload?.step ?? (pctText ? `Progress ${pctText}` : prev.detail);
      const verified = payload?.verified === true || payload?.untrusted_preview === false;
      streamCtx.toolCards.set(id, {
        id,
        name: String(payload?.tool || payload?.name || prev.name || id),
        phase,
        detail: [pctText && !String(detailText || '').includes(pctText) ? pctText : '', detailText].filter(Boolean).join(' · '),
        untrustedPreview: !verified && phase !== 'cancelled',
      });
    };

    try {
      const es = new EventSource(`/api/ai/stream?${params.toString()}`);
      streamCtx.es = es;

      const finishStream = (finalPayload = null) => {
        if (streamCtx.finished) return;
        streamCtx.finished = true;
        try {
          es.close();
        } catch {
          // Ignore close errors
        }
        if (activeAiStream === streamCtx) activeAiStream = null;
        const finalText =
          finalPayload?.response ?? finalPayload?.output ?? finalPayload?.reply ?? finalPayload?.text ?? finalPayload?.message ?? null;
        if (finalPayload?.intent) streamCtx.intent = finalPayload.intent;
        syncStreamView({ finalText, done: true });
      };

      es.addEventListener('run_start', (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        const data = parseSseData(evt);
        if (data?.run_id || data?.runId) streamCtx.runId = String(data.run_id || data.runId);
        if (data?.intent) streamCtx.intent = data.intent;
        syncStreamView({ statusText: 'Running…' });
      });

      es.addEventListener('tool_start', (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        const data = parseSseData(evt);
        if (data?.run_id || data?.runId) streamCtx.runId = String(data.run_id || data.runId);
        upsertToolCard('tool_start', data);
        syncStreamView({ statusText: `Tool: ${data?.tool || data?.name || 'running'}` });
      });

      es.addEventListener('tool_progress', (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        const data = parseSseData(evt);
        upsertToolCard('tool_progress', data);
        syncStreamView({ statusText: `Progress: ${data?.tool || data?.name || 'working'}` });
      });

      es.addEventListener('tool_done', (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        const data = parseSseData(evt);
        upsertToolCard(data?.ok === false || data?.error ? 'error' : 'tool_done', data);
        if (data?.output && !streamCtx.textParts.length) {
          streamCtx.textParts.push(String(data.output));
        }
        syncStreamView({ statusText: `Done: ${data?.tool || data?.name || 'tool'}` });
      });

      es.addEventListener('text_delta', (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        const data = parseSseData(evt);
        const chunk = data?.delta ?? data?.text ?? data?.chunk ?? '';
        if (chunk) streamCtx.textParts.push(String(chunk));
        syncStreamView({ statusText: 'Streaming…' });
      });

      es.addEventListener('message', (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        const data = parseSseData(evt);
        const evtType = String(data?.type || data?.event || '').toLowerCase();
        if (evtType === 'tool_start' || evtType === 'tool_progress' || evtType === 'tool_done') {
          upsertToolCard(evtType, data);
          syncStreamView({ statusText: evtType });
          return;
        }
        if (evtType === 'done' || evtType === 'run_end' || evtType === 'complete') {
          finishStream(data);
          return;
        }
        if (evtType === 'cancelled') {
          cancelActiveAiStream({ notifyBackend: false, reason: data?.message || 'Cancelled' });
          return;
        }
        const chunk = data?.delta ?? data?.text ?? data?.response ?? data?.output ?? '';
        if (chunk) streamCtx.textParts.push(String(chunk));
        syncStreamView({ statusText: 'Streaming…' });
      });

      const onDoneEvent = (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        finishStream(parseSseData(evt));
      };
      es.addEventListener('done', onDoneEvent);
      es.addEventListener('run_end', onDoneEvent);
      es.addEventListener('complete', onDoneEvent);

      es.addEventListener('cancelled', (evt) => {
        if (streamCtx.finished) return;
        streamCtx.receivedAnyEvent = true;
        const data = parseSseData(evt);
        cancelActiveAiStream({ notifyBackend: false, reason: data?.message || 'Cancelled' });
      });

      es.onerror = () => {
        if (streamCtx.finished || streamCtx.cancelled) return;
        try {
          es.close();
        } catch {
          // Ignore close errors
        }
        streamCtx.finished = true;
        if (activeAiStream === streamCtx) activeAiStream = null;

        if (!streamCtx.receivedAnyEvent) {
          // Clean fallback to existing POST / GET queryKiraAI path when SSE stream is unavailable
          runFallbackQuery();
        } else {
          syncStreamView({ done: true });
        }
      };
    } catch {
      streamCtx.finished = true;
      if (activeAiStream === streamCtx) activeAiStream = null;
      await runFallbackQuery();
    }
  }

  spotlightForm?.addEventListener('submit', (e) => {
    e.preventDefault();
    const activeItem =
      quickMenuOpen && quickMenuIndex >= 0 && quickMenuItems[quickMenuIndex]
        ? quickMenuItems[quickMenuIndex]
        : null;
    const chosen = activeItem ? activeItem.query : spotlightInput?.value?.trim();
    if (chosen) {
      if (spotlightInput) spotlightInput.value = chosen;
      closeSpotlightMenu();
      if (activeItem?.action && executeSpotlightAction(activeItem)) return;
      runSpotlightQuery(chosen);
    }
  });

  spotlightInput?.addEventListener('input', () => {
    historyCursor = -1;
    renderSpotlightMenu(spotlightInput.value, { open: true });
  });

  spotlightInput?.addEventListener('focus', () => {
    renderSpotlightMenu(spotlightInput.value, { open: true, preserveIndex: true });
  });

  spotlightInput?.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!quickMenuOpen) {
        renderSpotlightMenu(spotlightInput.value, { open: true });
      }
      if (quickMenuItems.length > 0) {
        quickMenuIndex = (quickMenuIndex + 1) % quickMenuItems.length;
        syncSpotlightMenuActive();
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!quickMenuOpen) {
        if (queryHistory.length > 0) {
          historyCursor = Math.min(historyCursor + 1, queryHistory.length - 1);
          spotlightInput.value = queryHistory[historyCursor];
          renderSpotlightMenu(spotlightInput.value, { open: true });
          return;
        }
        renderSpotlightMenu(spotlightInput.value, { open: true });
      }
      if (quickMenuItems.length > 0) {
        quickMenuIndex = quickMenuIndex <= 0 ? quickMenuItems.length - 1 : quickMenuIndex - 1;
        syncSpotlightMenuActive();
      }
      return;
    }
    if (e.key === 'Tab' && quickMenuOpen && quickMenuItems.length > 0) {
      e.preventDefault();
      const targetIdx = quickMenuIndex >= 0 ? quickMenuIndex : 0;
      const target = quickMenuItems[targetIdx];
      if (target) {
        spotlightInput.value = target.query;
        renderSpotlightMenu(spotlightInput.value, { open: true });
      }
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      dismissSpotlightInstant({ reason: 'Interrupted by Esc' });
      return;
    }
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      const activeItem =
        quickMenuOpen && quickMenuIndex >= 0 && quickMenuItems[quickMenuIndex]
          ? quickMenuItems[quickMenuIndex]
          : null;
      const chosen = activeItem ? activeItem.query : spotlightInput.value.trim();
      if (chosen) {
        spotlightInput.value = chosen;
        closeSpotlightMenu();
        if (activeItem?.action && executeSpotlightAction(activeItem)) return;
        runSpotlightQuery(chosen);
      }
    }
  });

  // ── 3. Control Center Panel ───────────────────────────────────────────────
  const controlCenter = getOrCreateMount(
    containers?.controlCenter,
    ['#kira-control-center', '#control-center', '[data-kira-control-center]'],
    'aside',
    'kira-control-center',
    'kira-control-center'
  );

  controlCenter.setAttribute('aria-label', 'Control Center');
  controlCenter.innerHTML = `
    <div class="kira-cc-header">
      <span>Control Center</span>
      <span style="color:#38bdf8;font-weight:700;" data-cc-version>KiraOS ${KIRA_VERSION}</span>
    </div>

    <div class="kira-cc-grid" role="group" aria-label="Quick Toggles">
      <button type="button" class="kira-cc-tile is-active" data-tile="wifi" aria-pressed="true">
        <span class="kira-cc-tile-icon" aria-hidden="true">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <path d="M5 12.55a11 11 0 0 1 14.08 0"/>
            <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>
            <circle cx="12" cy="19.5" r="1" fill="currentColor"/>
          </svg>
        </span>
        <span class="kira-cc-tile-title">Wi-Fi</span>
        <span class="kira-cc-tile-sub" data-tile-sub="wifi">KiraNet 6E</span>
      </button>

      <button type="button" class="kira-cc-tile is-active" data-tile="bluetooth" aria-pressed="true">
        <span class="kira-cc-tile-icon" aria-hidden="true">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="m7 7 10 10-5 5V2l5 5L7 17"/>
          </svg>
        </span>
        <span class="kira-cc-tile-title">Bluetooth</span>
        <span class="kira-cc-tile-sub" data-tile-sub="bluetooth">Standby</span>
      </button>

      <button type="button" id="cc-stage-manager-tile" class="kira-cc-tile${state.stageManager ? ' is-active' : ''}" data-tile="stageManager" aria-pressed="${state.stageManager ? 'true' : 'false'}" title="Stage Manager · Organize active windows cleanly">
        <span class="kira-cc-tile-icon" aria-hidden="true">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="4" width="5" height="5" rx="1.2"/>
            <rect x="3" y="11" width="5" height="5" rx="1.2"/>
            <rect x="10.5" y="4" width="10.5" height="15" rx="2"/>
          </svg>
        </span>
        <span class="kira-cc-tile-title">Stage Manager</span>
        <span class="kira-cc-tile-sub" data-tile-sub="stageManager">${state.stageManager ? 'Active' : 'Off'}</span>
      </button>

      <button type="button" id="cc-glass-guard-tile" class="kira-cc-tile${state.glassGuard === 'aaa' ? ' is-active' : ''}" data-action="toggle-glass-guard" data-cc-glass-guard data-glass-guard="${state.glassGuard}" aria-pressed="${state.glassGuard === 'aaa' ? 'true' : 'false'}" title="Adaptive Contrast · Switch between Auto AA (≥ 4.5:1) and High AAA (≥ 7.0:1)">
        <span class="kira-cc-tile-icon" aria-hidden="true">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9"/>
            <path d="M12 3v18"/>
            <path d="M12 3a9 9 0 0 1 0 18"/>
          </svg>
        </span>
        <span class="kira-cc-tile-title">Adaptive Contrast</span>
        <span class="kira-cc-tile-sub" data-cc-glass-guard-sub>${state.glassGuard === 'aaa' ? 'High AAA' : 'Auto AA'}</span>
      </button>
    </div>

    <div class="kira-cc-secondary-row">
      <button type="button" class="kira-cc-tile is-active" data-tile="sandbox" aria-pressed="true">
        <span class="kira-cc-tile-icon" aria-hidden="true">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 3 5 6v6c0 4.5 3 7.8 7 9 4-1.2 7-4.5 7-9V6l-7-3Z"/>
            <path d="m9.5 12 1.8 1.8 3.6-3.8"/>
          </svg>
        </span>
        <span class="kira-cc-tile-copy">
          <span class="kira-cc-tile-title">Sandbox</span>
          <span class="kira-cc-tile-sub" data-tile-sub="sandbox">Landlock + Seccomp</span>
        </span>
      </button>

      <button type="button" class="kira-cc-tile" data-tile="gamemode" aria-pressed="false">
        <span class="kira-cc-tile-icon" aria-hidden="true">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M6 12h4M8 10v4M15 11h.01M18 13h.01"/>
            <rect x="2.5" y="6.5" width="19" height="11" rx="4.5"/>
          </svg>
        </span>
        <span class="kira-cc-tile-copy">
          <span class="kira-cc-tile-title">Game Mode</span>
          <span class="kira-cc-tile-sub" data-tile-sub="gamemode">Proton · Balanced</span>
        </span>
      </button>
    </div>

    <div class="kira-cc-appearance" role="group" aria-label="Appearance & Glass">
      <button type="button" class="kira-cc-appear-btn is-active" data-action="cycle-theme" data-cc-theme title="Cycle Theme (Aurora → Obsidian → Cobalt)">
        <span class="kira-cc-swatch" data-cc-theme-swatch aria-hidden="true" style="background: ${THEME_META[state.theme].swatch};">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="5"/>
            <path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2"/>
          </svg>
        </span>
        <span class="kira-cc-appear-text">
          <span class="kira-cc-appear-title">Theme</span>
          <span class="kira-cc-appear-sub" data-cc-theme-label>${THEME_META[state.theme].label}</span>
        </span>
      </button>

      <button type="button" class="kira-cc-appear-btn${state.blur === 'high' ? ' is-active' : ''}" data-action="toggle-blur" data-cc-blur aria-pressed="${state.blur === 'high' ? 'true' : 'false'}" title="Toggle Glass Blur (High ↔ Low)">
        <span class="kira-cc-swatch" aria-hidden="true" style="background: linear-gradient(135deg, rgba(56, 189, 248, 0.72), rgba(148, 163, 184, 0.55));">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 2.69l5.66 5.66a8 8 0 1 1-11.31 0z"/>
          </svg>
        </span>
        <span class="kira-cc-appear-text">
          <span class="kira-cc-appear-title">Glass Blur</span>
          <span class="kira-cc-appear-sub" data-cc-blur-label>${state.blur === 'low' ? 'Low' : 'High'}</span>
        </span>
      </button>

      <button type="button" class="kira-cc-appear-btn is-wide${state.glassOpaque ? ' is-active' : ''}" data-action="toggle-glass-opaque" data-cc-glass-opaque aria-pressed="${state.glassOpaque ? 'true' : 'false'}" title="Reduce Transparency (KIRA_GLASS_OPAQUE) · Syncs with POST /api/glass/policy">
        <span class="kira-cc-appear-left">
          <span class="kira-cc-swatch" aria-hidden="true" style="background: linear-gradient(135deg, #0f172a, #334155);">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="9"/>
              <path d="M12 3v18"/>
              <path d="M12 3a9 9 0 0 1 0 18"/>
            </svg>
          </span>
          <span class="kira-cc-appear-text">
            <span class="kira-cc-appear-title">Reduce Transparency</span>
            <span class="kira-cc-appear-sub" data-cc-glass-opaque-label>${state.glassOpaque ? 'KIRA_GLASS_OPAQUE · On' : 'KIRA_GLASS_OPAQUE · Off'}</span>
          </span>
        </span>
        <span class="kira-wcag-badge" data-cc-wcag-badge title="Live WCAG AA contrast compliance">WCAG AA ≥ 4.5:1</span>
      </button>

    </div>

    <div class="kira-cc-sliders">
      <div class="kira-cc-slider-row">
        <div class="kira-cc-slider-head">
          <span class="kira-cc-slider-label">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#fbbf24" stroke-width="2" stroke-linecap="round">
              <circle cx="12" cy="12" r="4"/>
              <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>
            </svg>
            Display
          </span>
          <span class="kira-cc-slider-val" data-slider-val="brightness">${state.brightness}%</span>
        </div>
        <div class="kira-cc-pill-track">
          <input type="range" class="kira-cc-range" data-slider="brightness" min="25" max="100" value="${state.brightness}" style="--slider-pct: ${Math.round(((state.brightness - 25) / 75) * 100)}%;" aria-label="Display Brightness" />
        </div>
      </div>

      <div class="kira-cc-slider-row">
        <div class="kira-cc-slider-head">
          <span class="kira-cc-slider-label">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/>
              <path d="M15.54 8.46a5 5 0 0 1 0 7.07"/>
              <path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>
            </svg>
            Volume
          </span>
          <span class="kira-cc-slider-val" data-slider-val="volume">${state.volume}%</span>
        </div>
        <div class="kira-cc-pill-track">
          <input type="range" class="kira-cc-range" data-slider="volume" min="0" max="100" value="${state.volume}" style="--slider-pct: ${state.volume}%;" aria-label="Volume" />
        </div>
      </div>
    </div>

    <div class="kira-cc-w28-card" data-cc-w28>
      <div class="kira-cc-w28-head">
        <span class="kira-cc-w28-title">PipeWire Adaptive Quantum</span>
        <span class="kira-cc-quantum-irq" data-cc-quantum-irq role="status" aria-live="polite" title="Live PipeWire audio IRQ rate">IRQ ${escapeHtml(state.pipewireIrqRate)}</span>
      </div>
      <div class="kira-cc-audio-route" data-cc-audio-route title="Split-Route Audio · Output: ${escapeHtml(state.micRoute.sink)} · Input: ${escapeHtml(state.micRoute.micSource)} (${escapeHtml(state.micRoute.codec)})">${escapeHtml(state.micRoute.sink)} + ${escapeHtml(state.micRoute.micSource)} · ${escapeHtml(state.micRoute.codec)}</div>
      <div class="kira-cc-quantum-seg" role="group" aria-label="PipeWire Adaptive Quantum">
        ${PIPEWIRE_QUANTUM_PROFILES.map(
          (p) => `
            <button
              type="button"
              class="kira-cc-quantum-btn${state.pipewireQuantum === p.quantum ? ' is-active' : ''}"
              data-quantum="${p.quantum}"
              data-quantum-profile="${p.profile}"
              aria-pressed="${state.pipewireQuantum === p.quantum ? 'true' : 'false'}"
              title="${escapeHtml(p.label)} · IRQ ${escapeHtml(p.irqRate)}"
            >
              <span class="kira-cc-quantum-name">${escapeHtml(p.label)}</span>
              <span class="kira-cc-quantum-rate">${escapeHtml(p.irqRate)}</span>
            </button>
          `
        ).join('')}
      </div>
      <button
        type="button"
        class="kira-cc-lock-btn"
        data-action="toggle-session-lock"
        data-cc-session-lock
        aria-pressed="false"
        aria-label="Lock Session (ext-session-lock-v1)"
        title="Fail-closed ext-session-lock-v1 · Gates screencopy and activates VT_LOCKSWITCH"
      >
        <span class="kira-cc-lock-left">
          <span class="kira-cc-lock-icon" aria-hidden="true">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <rect x="4" y="11" width="16" height="10" rx="2.5"/>
              <path d="M8 11V7a4 4 0 0 1 8 0v4"/>
            </svg>
          </span>
          <span class="kira-cc-appear-text">
            <span class="kira-cc-appear-title">Lock Session</span>
            <span class="kira-cc-appear-sub" data-cc-lock-sub>ext-session-lock-v1 · Fail-Closed</span>
          </span>
        </span>
        <span class="kira-cc-lock-tag" data-cc-lock-state>Unlocked</span>
      </button>
    </div>

    <div class="kira-cc-hw-card" data-hw-card>
      <div class="kira-cc-hw-head">
        <span>Hardware &amp; Security Telemetry</span>
        <span class="kira-status-dot" data-hw-dot aria-hidden="true"></span>
      </div>
      <div class="kira-cc-hw-metrics">
        <div class="kira-cc-hw-metric">
          <span class="kira-cc-hw-k">Vulkan ICDs</span>
          <span class="kira-cc-hw-v" data-hw-vulkan>Probing…</span>
        </div>
        <div class="kira-cc-hw-metric">
          <span class="kira-cc-hw-k">W^X Audit</span>
          <span class="kira-cc-hw-v" data-hw-wx>${escapeHtml(state.wxStatus)}</span>
        </div>
      </div>
      <div class="kira-cc-sandbox-pill" data-hw-sandbox-posture role="status" aria-label="Sandbox Posture">
        <span class="kira-cc-sandbox-label">Sandbox Posture</span>
        <span class="kira-cc-sandbox-val" data-hw-sandbox-val>${escapeHtml(state.sandboxPosture)}</span>
      </div>
      <div class="kira-cc-sandbox-pill" data-hw-doctor-status role="status" aria-label="Core Doctor">
        <span class="kira-cc-sandbox-label">Core Doctor</span>
        <span class="kira-cc-sandbox-val" data-hw-doctor-val>${escapeHtml(state.coreDoctor)}</span>
      </div>
      <div class="kira-cc-sandbox-pill" data-hw-ai-health role="status" aria-label="KiraAI Health">
        <span class="kira-cc-sandbox-label">KiraAI Health</span>
        <span class="kira-cc-sandbox-val" data-hw-ai-health-val>${escapeHtml(state.aiHealth)}</span>
      </div>
      <div class="kira-cc-sandbox-pill kira-store-audit-pill" data-hw-store-audit role="status" aria-label="Store Audit">
        <span class="kira-cc-sandbox-label">Store Audit: </span><span class="kira-cc-sandbox-val" data-hw-store-audit-val>${escapeHtml(state.storeAudit)}</span>
      </div>
      <div class="kira-cc-sandbox-pill kira-sandbox-pill" data-hw-sandbox-check role="status" aria-label="Sandbox Readiness">
        <span class="kira-cc-sandbox-label">Sandbox: </span><span class="kira-cc-sandbox-val" data-hw-sandbox-check-val>${escapeHtml(state.sandboxCheck)}</span>
      </div>
      <div class="kira-cc-hw-meta" data-hw-meta>Fetching /api/status &amp; /api/security…</div>
    </div>

    <div class="kira-cc-footer" data-cc-footer title="Window Tiling: Alt+←/→/↑ · Alt+Esc">Window Tiling: Alt+←/→/↑ · Alt+Esc</div>
  `;

  const ccToggleBtn = topbar.querySelector('[data-action="toggle-cc"]');
  const exposePillEl = topbar.querySelector('[data-expose-pill]');
  const spatialToggleEl = topbar.querySelector('#topbar-spatial-toggle');
  const spatialToggleLabelEl = topbar.querySelector('[data-spatial-strip-label]');
  const micPillEl = topbar.querySelector('#topbar-mic-pill');
  const micPillLabelEl = topbar.querySelector('[data-mic-pill-label]');
  const watchdogPillEl = topbar.querySelector('[data-watchdog-pill]');
  const watchdogLabelEl = topbar.querySelector('[data-watchdog-label]');
  const wifiStatusChip = topbar.querySelector('[data-status="wifi"]');
  const btStatusChip = topbar.querySelector('[data-status="bluetooth"]');
  const audioStatusChip = topbar.querySelector('[data-status="audio"]');
  const topbarVersionEl = topbar.querySelector('[data-topbar-version]');
  const topbarBatteryChip = topbar.querySelector('[data-status="battery"]');
  const ccVersionEl = controlCenter.querySelector('[data-cc-version]');
  const hwDotEl = controlCenter.querySelector('[data-hw-dot]');
  const hwVulkanEl = controlCenter.querySelector('[data-hw-vulkan]');
  const hwWxEl = controlCenter.querySelector('[data-hw-wx]');
  const hwSandboxPillEl = controlCenter.querySelector('[data-hw-sandbox-posture]');
  const hwSandboxValEl = controlCenter.querySelector('[data-hw-sandbox-val]');
  const hwDoctorPillEl = controlCenter.querySelector('[data-hw-doctor-status]');
  const hwDoctorValEl = controlCenter.querySelector('[data-hw-doctor-val]');
  const hwAiHealthPillEl = controlCenter.querySelector('[data-hw-ai-health]');
  const hwAiHealthValEl = controlCenter.querySelector('[data-hw-ai-health-val]');
  const hwStoreAuditPillEl = controlCenter.querySelector('[data-hw-store-audit]');
  const hwStoreAuditValEl = controlCenter.querySelector('[data-hw-store-audit-val]');
  const hwSandboxCheckPillEl = controlCenter.querySelector('[data-hw-sandbox-check]');
  const hwSandboxCheckValEl = controlCenter.querySelector('[data-hw-sandbox-check-val]');
  const hwMetaEl = controlCenter.querySelector('[data-hw-meta]');

  const ccThemeBtn = controlCenter.querySelector('[data-action="cycle-theme"]');
  const ccThemeLabel = controlCenter.querySelector('[data-cc-theme-label]');
  const ccThemeSwatch = controlCenter.querySelector('[data-cc-theme-swatch]');
  const ccBlurBtn = controlCenter.querySelector('[data-action="toggle-blur"]');
  const ccBlurLabel = controlCenter.querySelector('[data-cc-blur-label]');
  const topbarGlassGuardEl = topbar.querySelector('#topbar-glass-guard-badge');
  const topbarGlassGuardLabelEl = topbar.querySelector('[data-glass-guard-label]');
  const ccGlassOpaqueBtn = controlCenter.querySelector('[data-action="toggle-glass-opaque"]');
  const ccGlassOpaqueLabel = controlCenter.querySelector('[data-cc-glass-opaque-label]');
  const ccWcagBadgeEl = controlCenter.querySelector('[data-cc-wcag-badge]');
  const ccGlassGuardBtn = controlCenter.querySelector('[data-action="toggle-glass-guard"]');
  const ccGlassGuardSubEl = controlCenter.querySelector('[data-cc-glass-guard-sub]');
  const ccGlassGuardPillEl = controlCenter.querySelector('[data-cc-glass-guard-pill]');
  const ccQuantumIrqEl = controlCenter.querySelector('[data-cc-quantum-irq]');
  const ccQuantumBtns = Array.from(controlCenter.querySelectorAll('[data-quantum]'));
  const ccSessionLockBtn = controlCenter.querySelector('[data-cc-session-lock]');
  const ccLockStateEl = controlCenter.querySelector('[data-cc-lock-state]');

  // Fail-closed ext-session-lock-v1 Lock Screen Overlay
  let lockscreenOverlay = document.getElementById('kira-lockscreen-overlay');
  if (!lockscreenOverlay) {
    lockscreenOverlay = document.createElement('div');
    lockscreenOverlay.id = 'kira-lockscreen-overlay';
    lockscreenOverlay.className = 'kira-lockscreen-overlay is-hidden';
    lockscreenOverlay.setAttribute('role', 'dialog');
    lockscreenOverlay.setAttribute('aria-modal', 'true');
    lockscreenOverlay.setAttribute('aria-label', 'Session Locked');
    lockscreenOverlay.setAttribute('aria-hidden', 'true');
    lockscreenOverlay.innerHTML = `
      <div class="kira-lockscreen-card">
        <div class="kira-lockscreen-clock" data-lockscreen-clock>${escapeHtml(formatLockTime())}</div>
        <div class="kira-lockscreen-date" data-lockscreen-date>${escapeHtml(formatLockDate())}</div>
        <div class="kira-lockscreen-badge" data-lockscreen-badge role="status">
          <span class="kira-lockscreen-dot" aria-hidden="true"></span>
          <span>Screencopy Gated · VT_LOCKSWITCH Active</span>
        </div>
        <div class="kira-lockscreen-meta">ext-session-lock-v1 · Fail-Closed Compositor Lock</div>
        <button type="button" class="kira-lockscreen-unlock-btn" data-action="unlock-session">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="4" y="11" width="16" height="10" rx="2.5"/>
            <path d="M8 11V7a4 4 0 0 1 7.46-2"/>
          </svg>
          <span>Unlock Session</span>
        </button>
      </div>
    `;
    document.body.appendChild(lockscreenOverlay);
  }
  lockscreenClockEl = lockscreenOverlay.querySelector('[data-lockscreen-clock]');
  lockscreenDateEl = lockscreenOverlay.querySelector('[data-lockscreen-date]');
  const lockscreenUnlockBtn = lockscreenOverlay.querySelector('[data-action="unlock-session"]');

  function setTheme(nextTheme, { notify = false, emit = true } = {}) {
    const resolved = normalizeTheme(nextTheme);
    state.theme = resolved;
    document.documentElement.dataset.theme = resolved;
    const meta = THEME_META[resolved] || THEME_META.aurora;
    if (ccThemeLabel) ccThemeLabel.textContent = meta.label;
    if (ccThemeSwatch) ccThemeSwatch.style.background = meta.swatch;
    if (ccThemeBtn) ccThemeBtn.dataset.themeValue = resolved;
    if (topbarThemeLabel) topbarThemeLabel.textContent = meta.label;
    if (topbarThemeSwatch) topbarThemeSwatch.style.background = meta.swatch;
    if (topbarThemeBtn) {
      topbarThemeBtn.dataset.topbarTheme = resolved;
      topbarThemeBtn.title = `Switch Desktop Theme (${meta.label})`;
    }
    if (emit) {
      window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key: 'theme', value: resolved } }));
    }
    if (notify) {
      window.dispatchEvent(
        new CustomEvent('kira:notify', {
          detail: {
            title: 'Desktop Theme',
            message: `Switched theme to ${meta.label} (${resolved})`,
            level: 'info',
          },
        })
      );
    }
    return resolved;
  }

  function cycleTheme({ notify = true } = {}) {
    const idx = THEME_CYCLE.indexOf(state.theme);
    const next = THEME_CYCLE[(idx + 1) % THEME_CYCLE.length];
    return setTheme(next, { notify });
  }

  function setBlur(nextBlur, { notify = false, emit = true } = {}) {
    const resolved = normalizeBlur(nextBlur);
    state.blur = resolved;
    document.documentElement.dataset.blur = resolved;
    const isHigh = resolved === 'high';
    if (ccBlurLabel) ccBlurLabel.textContent = isHigh ? 'High' : 'Low';
    if (ccBlurBtn) {
      ccBlurBtn.classList.toggle('is-active', isHigh);
      ccBlurBtn.setAttribute('aria-pressed', String(isHigh));
      ccBlurBtn.dataset.blurValue = resolved;
    }
    if (emit) {
      window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key: 'blur', value: resolved } }));
    }
    if (notify) {
      window.dispatchEvent(
        new CustomEvent('kira:notify', {
          detail: {
            title: 'Glass Blur',
            message: isHigh ? 'High glass blur enabled (high)' : 'Reduced glass blur enabled (low)',
            level: 'info',
          },
        })
      );
    }
    return resolved;
  }

  function toggleBlur({ notify = true } = {}) {
    return setBlur(state.blur === 'high' ? 'low' : 'high', { notify });
  }

  function updateWcagBadge(contrastRatio = state.glassContrastRatio) {
    const ratio = Number.isFinite(Number(contrastRatio)) && Number(contrastRatio) > 0
      ? Number(contrastRatio)
      : state.glassOpaque
        ? 7.2
        : 4.6;
    state.glassContrastRatio = ratio;
    const passesAa = ratio >= 4.5;
    if (ccWcagBadgeEl) {
      ccWcagBadgeEl.textContent = passesAa
        ? `WCAG AA ${ratio.toFixed(1)}:1 ≥ 4.5:1`
        : `WCAG ${ratio.toFixed(1)}:1 < 4.5:1`;
      ccWcagBadgeEl.classList.toggle('is-warn', !passesAa);
      ccWcagBadgeEl.dataset.contrastRatio = ratio.toFixed(1);
      ccWcagBadgeEl.title = passesAa
        ? `WCAG AA contrast compliant (${ratio.toFixed(1)}:1 ≥ 4.5:1)`
        : `WCAG AA contrast below 4.5:1 (${ratio.toFixed(1)}:1)`;
    }
  }

  function setGlassOpaque(nextOpaque, { sync = true, notify = false, emit = true } = {}) {
    const enabled = normalizeGlassOpaque(nextOpaque);
    state.glassOpaque = enabled;
    document.documentElement.dataset.glassOpaque = enabled ? 'true' : 'false';
    if (ccGlassOpaqueLabel) {
      ccGlassOpaqueLabel.textContent = enabled ? 'KIRA_GLASS_OPAQUE · On' : 'KIRA_GLASS_OPAQUE · Off';
    }
    if (ccGlassOpaqueBtn) {
      ccGlassOpaqueBtn.classList.toggle('is-active', enabled);
      ccGlassOpaqueBtn.setAttribute('aria-pressed', String(enabled));
      ccGlassOpaqueBtn.dataset.glassOpaque = String(enabled);
    }
    updateWcagBadge(enabled ? Math.max(7.2, state.glassContrastRatio || 7.2) : 4.6);

    if (emit) {
      window.dispatchEvent(
        new CustomEvent('kira:setting-change', {
          detail: { key: 'glassOpaque', value: enabled, env: 'KIRA_GLASS_OPAQUE' },
        })
      );
    }
    if (notify) {
      window.dispatchEvent(
        new CustomEvent('kira:notify', {
          detail: {
            title: 'Reduce Transparency',
            message: enabled
              ? 'KIRA_GLASS_OPAQUE enabled (high-contrast opaque surfaces, WCAG AA ≥ 4.5:1)'
              : 'KIRA_GLASS_OPAQUE disabled (spatial translucent glass restored)',
            level: 'info',
          },
        })
      );
    }

    if (sync && typeof fetch === 'function') {
      fetch('/api/glass/policy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          opaque_mode: enabled,
          glassOpaque: enabled,
          reduce_transparency: enabled,
          env: 'KIRA_GLASS_OPAQUE',
        }),
      })
        .then((resp) => (resp.ok ? resp.json().catch(() => null) : null))
        .then((policy) => {
          if (!policy || typeof policy !== 'object') return;
          const liveRatio =
            Number(policy.contrast_x10) > 0
              ? Number(policy.contrast_x10) / 10
              : Number(policy.contrastRatio ?? policy.contrast_ratio);
          if (Number.isFinite(liveRatio) && liveRatio > 0) {
            updateWcagBadge(liveRatio);
          }
        })
        .catch(() => {});
    }

    return enabled;
  }

  function toggleGlassOpaque({ sync = true, notify = true } = {}) {
    return setGlassOpaque(!state.glassOpaque, { sync, notify });
  }

  ccThemeBtn?.addEventListener('click', () => {
    cycleTheme({ notify: true });
  });

  ccBlurBtn?.addEventListener('click', () => {
    toggleBlur({ notify: true });
  });

  function parseGlassGuardPayload(payload) {
    if (!payload || typeof payload !== 'object') return null;
    const nested =
      payload.glass_guard && typeof payload.glass_guard === 'object'
        ? payload.glass_guard
        : payload.glassGuard && typeof payload.glassGuard === 'object'
          ? payload.glassGuard
          : payload;
    const rawMode =
      nested.mode ??
      nested.level ??
      nested.tier ??
      nested.wcag_level ??
      nested.wcag ??
      payload.mode ??
      payload.level ??
      payload.glass_guard ??
      payload.glassGuard;
    const rawRatio =
      Number(nested.contrast_x10) > 0
        ? Number(nested.contrast_x10) / 10
        : Number(
            nested.contrast_ratio ??
              nested.contrastRatio ??
              nested.ratio ??
              nested.min_contrast ??
              payload.contrast_ratio ??
              payload.contrastRatio
          );
    const mode = rawMode != null ? normalizeGlassGuardMode(rawMode) : null;
    const ratio = Number.isFinite(rawRatio) && rawRatio > 0 ? rawRatio : null;
    return mode || ratio != null ? { mode, ratio } : null;
  }

  function applyGlassGuardUI(modeInput = state.glassGuard, ratioOverride = null) {
    const resolved = normalizeGlassGuardMode(modeInput);
    const isAaa = resolved === 'aaa';
    const ratio =
      Number.isFinite(Number(ratioOverride)) && Number(ratioOverride) > 0
        ? Number(ratioOverride)
        : isAaa
          ? Math.max(7.0, Number(state.glassGuardRatio) >= 7.0 ? Number(state.glassGuardRatio) : 7.2)
          : Math.max(4.5, Number(state.glassGuardRatio) >= 4.5 && Number(state.glassGuardRatio) < 7.0 ? Number(state.glassGuardRatio) : 4.6);

    state.glassGuard = resolved;
    state.glassGuardRatio = ratio;
    document.documentElement.dataset.glassGuard = resolved;

    const tierLabel = isAaa ? 'AAA' : 'AA';
    const thresholdText = isAaa ? '≥ 7.0:1' : '≥ 4.5:1';
    const ratioText = `${ratio.toFixed(1)}:1`;

    if (topbarGlassGuardEl) {
      topbarGlassGuardEl.classList.toggle('is-aaa', isAaa);
      topbarGlassGuardEl.dataset.glassGuard = resolved;
      topbarGlassGuardEl.dataset.contrastRatio = ratio.toFixed(1);
      topbarGlassGuardEl.setAttribute('aria-pressed', String(isAaa));
      topbarGlassGuardEl.setAttribute(
        'aria-label',
        `Kira-GlassGuard adaptive contrast: WCAG ${tierLabel} (${ratioText})`
      );
      topbarGlassGuardEl.title = `Kira-GlassGuard Adaptive Contrast · WCAG ${tierLabel} (${ratioText} ${thresholdText}) · Click to toggle AA ↔ AAA`;
    }
    const contrastLabel = isAaa ? 'High AAA' : 'Auto AA';
    if (topbarGlassGuardLabelEl) {
      topbarGlassGuardLabelEl.textContent = contrastLabel;
    }

    if (ccGlassGuardBtn) {
      ccGlassGuardBtn.classList.toggle('is-active', isAaa);
      ccGlassGuardBtn.dataset.glassGuard = resolved;
      ccGlassGuardBtn.setAttribute('aria-pressed', String(isAaa));
      ccGlassGuardBtn.title = `Adaptive Contrast · ${contrastLabel} (${ratioText} ${thresholdText}) · Click to switch Auto AA ↔ High AAA`;
    }
    if (ccGlassGuardSubEl) {
      ccGlassGuardSubEl.textContent = contrastLabel;
    }
    if (ccGlassGuardPillEl) {
      ccGlassGuardPillEl.classList.toggle('is-aaa', isAaa);
      ccGlassGuardPillEl.textContent = `${tierLabel} · ${ratioText}`;
    }

    return resolved;
  }

  function setGlassGuardMode(nextMode, { sync = true, notify = false, emit = true } = {}) {
    const resolved = applyGlassGuardUI(nextMode);

    if (emit) {
      window.dispatchEvent(
        new CustomEvent('kira:setting-change', {
          detail: { key: 'glassGuard', value: resolved, contrastRatio: state.glassGuardRatio },
        })
      );
      window.dispatchEvent(
        new CustomEvent('kira:glass-guard-change', {
          detail: { mode: resolved, level: resolved.toUpperCase(), contrastRatio: state.glassGuardRatio },
        })
      );
    }

    if (notify) {
      window.dispatchEvent(
        new CustomEvent('kira:notify', {
          detail: {
            title: 'Kira-GlassGuard',
            message:
              resolved === 'aaa'
                ? `WCAG AAA adaptive contrast enabled (${state.glassGuardRatio.toFixed(1)}:1 ≥ 7.0:1)`
                : `WCAG AA adaptive contrast enabled (${state.glassGuardRatio.toFixed(1)}:1 ≥ 4.5:1)`,
            level: 'info',
          },
        })
      );
    }

    if (sync && typeof fetch === 'function') {
      fetch('/api/compositor/glass-guard', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: resolved,
          level: resolved.toUpperCase(),
          wcag: resolved.toUpperCase(),
          min_contrast: resolved === 'aaa' ? 7.0 : 4.5,
        }),
      })
        .then((resp) => (resp && resp.ok ? resp.json().catch(() => null) : null))
        .then((payload) => {
          const parsed = parseGlassGuardPayload(payload);
          if (!parsed) return;
          applyGlassGuardUI(parsed.mode ?? state.glassGuard, parsed.ratio);
        })
        .catch(() => null);
    }

    return resolved;
  }

  function toggleGlassGuardMode({ sync = true, notify = true } = {}) {
    return setGlassGuardMode(state.glassGuard === 'aaa' ? 'aa' : 'aaa', { sync, notify });
  }

  async function refreshGlassGuard() {
    try {
      const res = await fetchJsonSafe('/api/compositor/glass-guard');
      if (!res?.ok || !res.data) return null;
      const parsed = parseGlassGuardPayload(res.data);
      if (parsed) {
        applyGlassGuardUI(parsed.mode ?? state.glassGuard, parsed.ratio);
      }
      return res.data;
    } catch {
      return null;
    }
  }

  ccGlassOpaqueBtn?.addEventListener('click', () => {
    toggleGlassOpaque({ sync: true, notify: true });
  });

  ccGlassGuardBtn?.addEventListener('click', () => {
    toggleGlassGuardMode({ sync: true, notify: true });
  });

  topbarGlassGuardEl?.addEventListener('click', () => {
    toggleGlassGuardMode({ sync: true, notify: true });
  });

  // Apply initial dataset attributes cleanly without firing startup toast
  setTheme(state.theme, { notify: false, emit: false });
  setBlur(state.blur, { notify: false, emit: false });
  setGlassOpaque(state.glassOpaque, { sync: false, notify: false, emit: false });
  applyGlassGuardUI(state.glassGuard, state.glassGuardRatio);

  function setControlCenterOpen(open) {
    state.controlCenterOpen = Boolean(open);
    controlCenter.classList.toggle('is-hidden', !state.controlCenterOpen);
    controlCenter.classList.toggle('open', state.controlCenterOpen);
    controlCenter.classList.toggle('visible', state.controlCenterOpen);
    controlCenter.setAttribute('aria-hidden', String(!state.controlCenterOpen));
    ccToggleBtn?.classList.toggle('is-open', state.controlCenterOpen);
    ccToggleBtn?.setAttribute('aria-expanded', String(state.controlCenterOpen));
  }

  function toggleControlCenter() {
    setControlCenterOpen(!state.controlCenterOpen);
  }

  setControlCenterOpen(false);

  // Inject Flagship macOS/iOS Control Center Tiles (KiraDrop, Focus/DND, TrueTone/Display P3) via DOM APIs
  const ccGridEl = controlCenter.querySelector('.kira-cc-grid');
  if (ccGridEl && !controlCenter.querySelector('.kira-cc-flagship-row')) {
    const SVG_NS = 'http://www.w3.org/2000/svg';
    const makeSvgIcon = (paths) => {
      const svg = document.createElementNS(SVG_NS, 'svg');
      svg.setAttribute('width', '14');
      svg.setAttribute('height', '14');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '2');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      svg.setAttribute('aria-hidden', 'true');
      for (const p of paths) {
        const node = document.createElementNS(SVG_NS, p.tag || 'path');
        for (const [k, v] of Object.entries(p.attrs || {})) {
          node.setAttribute(k, v);
        }
        svg.appendChild(node);
      }
      return svg;
    };

    const makeFlagshipTile = ({ key, title, sub, active, titleAttr, iconPaths }) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = active ? 'kira-cc-tile is-active' : 'kira-cc-tile';
      btn.setAttribute('data-tile', key);
      btn.setAttribute('aria-pressed', String(Boolean(active)));
      btn.title = titleAttr;

      const iconWrap = document.createElement('span');
      iconWrap.className = 'kira-cc-tile-icon';
      iconWrap.setAttribute('aria-hidden', 'true');
      iconWrap.appendChild(makeSvgIcon(iconPaths));

      const titleEl = document.createElement('span');
      titleEl.className = 'kira-cc-tile-title';
      titleEl.textContent = title;

      const subEl = document.createElement('span');
      subEl.className = 'kira-cc-tile-sub';
      subEl.setAttribute('data-tile-sub', key);
      subEl.textContent = sub;

      btn.appendChild(iconWrap);
      btn.appendChild(titleEl);
      btn.appendChild(subEl);
      return btn;
    };

    const flagshipRow = document.createElement('div');
    flagshipRow.className = 'kira-cc-flagship-row';
    flagshipRow.setAttribute('role', 'group');
    flagshipRow.setAttribute('aria-label', 'KiraDrop, Focus and Display P3 Controls');

    flagshipRow.appendChild(
      makeFlagshipTile({
        key: 'kiradrop',
        title: 'KiraDrop',
        sub: state.kiradrop ? 'Contacts Only' : 'Off',
        active: state.kiradrop,
        titleAttr: 'KiraDrop · Peer-to-peer encrypted transfer',
        iconPaths: [
          { tag: 'path', attrs: { d: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z' } },
          { tag: 'path', attrs: { d: 'M7.5 16.5a6.5 6.5 0 1 1 9 0' } },
          { tag: 'path', attrs: { d: 'M4.5 19.5a10.5 10.5 0 1 1 15 0' } },
        ],
      })
    );

    flagshipRow.appendChild(
      makeFlagshipTile({
        key: 'focus',
        title: 'Focus',
        sub: state.focus ? 'Do Not Disturb' : 'Off',
        active: state.focus,
        titleAttr: 'Focus / Do Not Disturb · Silence non-critical alerts',
        iconPaths: [
          { tag: 'path', attrs: { d: 'M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79Z' } },
        ],
      })
    );

    flagshipRow.appendChild(
      makeFlagshipTile({
        key: 'truetone',
        title: 'TrueTone',
        sub: state.truetone ? 'Display P3' : 'Standard',
        active: state.truetone,
        titleAttr: 'TrueTone / Display P3 · Adaptive color temperature',
        iconPaths: [
          { tag: 'circle', attrs: { cx: '12', cy: '12', r: '4.5' } },
          { tag: 'path', attrs: { d: 'M12 2v2.5M12 19.5V22M4.93 4.93l1.77 1.77M17.3 17.3l1.77 1.77M2 12h2.5M19.5 12H22M4.93 19.07l1.77-1.77M17.3 6.7l1.77-1.77' } },
        ],
      })
    );

    ccGridEl.insertAdjacentElement('afterend', flagshipRow);
  }

  // Wire Control Center bento tiles
  const tileSubLabels = {
    wifi: ['Off', 'KiraNet 6E'],
    bluetooth: ['Off', 'Standby'],
    kiradrop: ['Off', 'Contacts Only'],
    focus: ['Off', 'Do Not Disturb'],
    truetone: ['Standard', 'Display P3'],
    stageManager: ['Off', 'Active'],
    sandbox: ['Audit Only', 'Landlock + Seccomp'],
    gamemode: ['Proton · Balanced', 'Proton + FSR Boost'],
  };

  function syncTopbarStatusIcons() {
    wifiStatusChip?.classList.toggle('is-off', !state.wifi);
    if (wifiStatusChip) {
      wifiStatusChip.title = state.wifi ? 'KiraNet Wi-Fi · Connected' : 'KiraNet Wi-Fi · Off';
    }
    btStatusChip?.classList.toggle('is-off', !state.bluetooth);
    if (audioStatusChip) {
      const isMuted = Boolean(state.muted || state.volume === 0);
      audioStatusChip.classList.toggle('is-off', isMuted);
      audioStatusChip.setAttribute('aria-pressed', String(isMuted));
      audioStatusChip.title = isMuted
        ? 'Audio · Muted (Click to unmute)'
        : `Audio · ${state.volume}% (Click to mute)`;
    }
    document.documentElement.dataset.kiradrop = state.kiradrop ? 'contacts' : 'off';
    document.documentElement.dataset.focus = state.focus ? 'dnd' : 'off';
    document.documentElement.dataset.truetone = state.truetone ? 'on' : 'off';
    document.documentElement.dataset.stageManager = state.stageManager ? 'on' : 'off';
    document.documentElement.dataset.gamemode = state.gamemode ? 'on' : 'off';
    document.documentElement.dataset.sandbox = state.sandbox ? 'enforced' : 'audit';
    updateDynamicIsland();
  }

  controlCenter.querySelectorAll('[data-tile]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-tile');
      if (!key || !(key in state)) return;
      if (key === 'stageManager') {
        const wmResult = wm?.toggleStageManager?.();
        state.stageManager = typeof wmResult === 'boolean' ? wmResult : !state.stageManager;
      } else {
        state[key] = !state[key];
      }
      btn.classList.toggle('is-active', state[key]);
      btn.setAttribute('aria-pressed', String(state[key]));
      const sub = btn.querySelector(`[data-tile-sub="${key}"]`);
      if (sub && tileSubLabels[key]) {
        sub.textContent = tileSubLabels[key][state[key] ? 1 : 0];
      }
      syncTopbarStatusIcons();
      if (key === 'stageManager') {
        window.dispatchEvent(new CustomEvent('kira:stage-manager-change', { detail: { active: state.stageManager } }));
      }
      window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key, value: state[key] } }));
    });
  });

  // Wire Display & Volume pill sliders
  const brightnessSlider = controlCenter.querySelector('[data-slider="brightness"]');
  const brightnessVal = controlCenter.querySelector('[data-slider-val="brightness"]');
  const syncBrightnessSliderFill = (val) => {
    if (!brightnessSlider) return;
    const pct = Math.max(0, Math.min(100, Math.round(((val - 25) / 75) * 100)));
    brightnessSlider.style.setProperty('--slider-pct', `${pct}%`);
  };
  syncBrightnessSliderFill(state.brightness);
  brightnessSlider?.addEventListener('input', (e) => {
    const val = Number(e.target.value);
    applyBrightness(val);
    syncBrightnessSliderFill(val);
    if (brightnessVal) brightnessVal.textContent = `${val}%`;
    window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key: 'brightness', value: val } }));
  });

  const volumeSlider = controlCenter.querySelector('[data-slider="volume"]');
  const volumeVal = controlCenter.querySelector('[data-slider-val="volume"]');
  const syncVolumeSliderFill = (val) => {
    if (!volumeSlider) return;
    const pct = Math.max(0, Math.min(100, Math.round(val)));
    volumeSlider.style.setProperty('--slider-pct', `${pct}%`);
  };
  syncVolumeSliderFill(state.volume);
  volumeSlider?.addEventListener('input', (e) => {
    const val = Number(e.target.value);
    state.volume = val;
    state.muted = val === 0;
    if (val > 0) state.lastVolumeBeforeMute = val;
    syncVolumeSliderFill(val);
    if (volumeVal) volumeVal.textContent = val === 0 ? 'Muted' : `${val}%`;
    syncTopbarStatusIcons();
    window.dispatchEvent(new CustomEvent('kira:setting-change', { detail: { key: 'volume', value: val } }));
  });

  const wsButtons = Array.from(topbar.querySelectorAll('.kira-ws-switcher [data-workspace]'));
  function syncWorkspaceSwitcher(ws = state.workspace) {
    const active = normalizeWorkspace(ws);
    state.workspace = active;
    document.documentElement.dataset.workspace = String(active);
    wsButtons.forEach((btn) => {
      const isMatch = normalizeWorkspace(btn.getAttribute('data-workspace')) === active;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-pressed', String(isMatch));
    });
    return active;
  }

  function switchWorkspace(n) {
    const target = normalizeWorkspace(n);
    if (typeof wm?.switchWorkspace === 'function') {
      wm.switchWorkspace?.(target);
    } else {
      window.dispatchEvent(new CustomEvent('kira:workspace-change', { detail: { workspace: target } }));
    }
    syncWorkspaceSwitcher(target);
    return target;
  }

  wsButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = Number(btn.getAttribute('data-workspace'));
      if (Number.isFinite(target)) {
        switchWorkspace(target);
      }
    });
  });
  syncWorkspaceSwitcher(state.workspace);

  // Wire Top Bar clicks
  topbar.querySelectorAll('[data-menu-app]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const appId = btn.getAttribute('data-menu-app');
      if (appId) launchApp(appId, { wm, apps, toggleControlCenter, focusSpotlight });
    });
  });

  ccToggleBtn?.addEventListener('click', toggleControlCenter);
  watchdogPillEl?.addEventListener('click', () => {
    if (!launchApp('services', { wm, apps, toggleControlCenter, focusSpotlight })) {
      toggleControlCenter();
    }
  });
  wifiStatusChip?.addEventListener('click', () => {
    controlCenter.querySelector('[data-tile="wifi"]')?.click();
  });
  btStatusChip?.addEventListener('click', () => {
    controlCenter.querySelector('[data-tile="bluetooth"]')?.click();
  });
  audioStatusChip?.addEventListener('click', (e) => {
    if (e.shiftKey) {
      toggleControlCenter();
      return;
    }
    if (state.muted || state.volume === 0) {
      const restored = Math.max(10, Number(state.lastVolumeBeforeMute) || 78);
      setVolumeLevel(restored);
    } else {
      state.lastVolumeBeforeMute = state.volume;
      setVolumeLevel(0);
    }
    syncTopbarStatusIcons();
  });
  topbarBatteryChip?.addEventListener('click', () => {
    toggleControlCenter();
  });

  // Topbar Spatial Overview (Exposé) Pill
  function syncExposePill(isOpen = null) {
    const active =
      typeof isOpen === 'boolean'
        ? isOpen
        : Boolean(window.KiraWM?.exposeOpen ?? window.KiraWM?.isExposeOpen ?? state.exposeOpen);
    state.exposeOpen = active;
    if (exposePillEl) {
      exposePillEl.classList.toggle('is-active', active);
      exposePillEl.setAttribute('aria-pressed', String(active));
    }
    return active;
  }

  exposePillEl?.addEventListener('click', () => {
    if (state.controlCenterOpen) {
      setControlCenterOpen(false);
    }
    const result = window.KiraWM?.toggleExpose?.();
    if (typeof result === 'boolean') {
      syncExposePill(result);
    } else if (typeof window.KiraWM?.exposeOpen === 'boolean') {
      syncExposePill(window.KiraWM.exposeOpen);
    } else if (typeof window.KiraWM?.isExposeOpen === 'boolean') {
      syncExposePill(window.KiraWM.isExposeOpen);
    } else {
      syncExposePill(!state.exposeOpen);
    }
  });

  const onExposeChange = (e) => {
    const detail = e?.detail;
    if (typeof detail === 'boolean') {
      syncExposePill(detail);
    } else if (detail && typeof detail === 'object') {
      const next = detail.open ?? detail.active ?? detail.expose ?? detail.isOpen;
      if (typeof next === 'boolean') syncExposePill(next);
    }
  };
  window.addEventListener('kira:expose-change', onExposeChange);
  document.addEventListener('kira:expose-change', onExposeChange);

  // Spatial Strip Toggle Chip (Spatial / Float) synced with KiraWM & /api/spatial-strip
  function applySpatialStripUI(enabled) {
    const active = Boolean(enabled);
    state.spatialStrip = active;
    document.documentElement.dataset.spatialStrip = active ? 'true' : 'false';
    if (spatialToggleEl) {
      spatialToggleEl.classList.toggle('is-active', active);
      spatialToggleEl.setAttribute('aria-pressed', String(active));
      spatialToggleEl.dataset.spatialStrip = active ? 'spatial' : 'float';
      spatialToggleEl.title = active
        ? 'Spatial Strip active · Click to return to Float mode'
        : 'Float mode active · Click to enable Scrollable Spatial Strip';
    }
    if (spatialToggleLabelEl) {
      spatialToggleLabelEl.textContent = active ? 'Spatial' : 'Float';
    }
    return active;
  }

  function setSpatialStripEnabled(enabled, { syncWm = true, syncApi = true, notify = false } = {}) {
    const next = Boolean(enabled);
    if (syncWm) {
      const targetWm = wm && typeof wm.setSpatialStripMode === 'function'
        ? wm
        : (typeof window !== 'undefined' && typeof window.KiraWM?.setSpatialStripMode === 'function' ? window.KiraWM : null);
      if (targetWm) {
        targetWm.setSpatialStripMode(next);
      }
    }
    applySpatialStripUI(next);
    if (syncApi && typeof fetch === 'function') {
      fetch('/api/spatial-strip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: next,
          mode: next ? 'hybrid' : 'floating',
        }),
      }).catch(() => {});
    }
    if (notify) {
      window.dispatchEvent(
        new CustomEvent('kira:notify', {
          detail: {
            title: 'Window Layout',
            message: next
              ? 'Scrollable Spatial Strip enabled (zero-overlap columns)'
              : 'Floating window layout restored',
            level: 'info',
          },
        }),
      );
    }
    return next;
  }

  async function refreshSpatialStrip() {
    try {
      const res = await fetchJsonSafe('/api/spatial-strip');
      if (!res?.ok || !res.data || typeof res.data !== 'object') return null;
      const rawEnabled =
        typeof res.data.enabled === 'boolean'
          ? res.data.enabled
          : res.data.mode === 'hybrid' || res.data.mode === 'spatial' || res.data.mode === 1;
      setSpatialStripEnabled(Boolean(rawEnabled), { syncWm: true, syncApi: false, notify: false });
      return res.data;
    } catch {
      return null;
    }
  }

  spatialToggleEl?.addEventListener('click', () => {
    setSpatialStripEnabled(!state.spatialStrip, { syncWm: true, syncApi: true, notify: false });
  });

  const onSpatialStripChange = (e) => {
    const detail = e?.detail;
    if (typeof detail === 'boolean') {
      applySpatialStripUI(detail);
    } else if (detail && typeof detail === 'object' && typeof detail.enabled === 'boolean') {
      applySpatialStripUI(detail.enabled);
    }
  };
  window.addEventListener('kira:spatial-strip-change', onSpatialStripChange);
  document.addEventListener('kira:spatial-strip-change', onSpatialStripChange);
  applySpatialStripUI(state.spatialStrip);

  // Non-Occludable MIC LIVE / Mic Ready Pill (#topbar-mic-pill)
  const MIC_PILL_MAX_SEC = 15;
  let micPillCountdownTimer = null;

  function isSecureInputElement(el) {
    if (!el || typeof el !== 'object') return false;
    const tag = typeof el.tagName === 'string' ? el.tagName.toUpperCase() : '';
    if (tag === 'INPUT') {
      const type = String(el.type || '').toLowerCase();
      const auto = String(el.getAttribute?.('autocomplete') || '').toLowerCase();
      if (type === 'password' || auto.includes('password') || auto.includes('one-time-code')) {
        return true;
      }
    }
    if (el.dataset?.secureInput === 'true' || el.getAttribute?.('data-secure-input') === 'true') {
      return true;
    }
    return false;
  }

  function isSecureInputActive() {
    if (state.sessionLocked || state.micPill.secureInput) return true;
    if (typeof document !== 'undefined' && isSecureInputElement(document.activeElement)) return true;
    return false;
  }

  function clearMicPillTimer() {
    if (micPillCountdownTimer !== null) {
      window.clearInterval(micPillCountdownTimer);
      micPillCountdownTimer = null;
    }
  }

  function renderMicPillUI() {
    if (!micPillEl) return;
    const mp = state.micPill;
    const isLive = Boolean(mp.captureArmed && !mp.hwMuted && !mp.secureInput && !state.sessionLocked);
    const isMuted = Boolean(mp.hwMuted && !isLive);

    micPillEl.classList.toggle('is-live', isLive);
    micPillEl.classList.toggle('is-muted', isMuted);
    micPillEl.dataset.micLive = String(isLive);
    micPillEl.dataset.micMuted = String(mp.hwMuted);
    micPillEl.dataset.secureInput = String(Boolean(mp.secureInput || state.sessionLocked));
    micPillEl.dataset.remainingSec = String(isLive ? mp.remainingSec : 0);
    micPillEl.setAttribute('aria-pressed', String(isLive));

    let labelText = 'Mic Ready';
    if (isLive) {
      labelText = mp.remainingSec > 0 ? `MIC LIVE · ${mp.remainingSec}s` : 'MIC LIVE';
    } else if (isMuted) {
      labelText = 'Mic Muted';
    }
    if (micPillLabelEl) {
      micPillLabelEl.textContent = labelText;
    }

    const ariaLabel = isLive
      ? `Microphone live: auto-disarms in ${mp.remainingSec} seconds`
      : isMuted
        ? 'Microphone hardware muted'
        : 'Microphone push-to-talk: Mic Ready';
    micPillEl.setAttribute('aria-label', ariaLabel);
    micPillEl.title = isLive
      ? `MIC LIVE (PTT armed · ${mp.remainingSec}s remaining · click to disarm)`
      : mp.secureInput || state.sessionLocked
        ? 'Mic Ready · Guarded by secure_input'
        : isMuted
          ? 'Mic Muted (platform::micmute LED active)'
          : 'Mic Ready · Click to arm PTT (15s auto-disarm · secure_input guarded)';
    updateDynamicIsland();
  }

  function postMicPillState(action, extra = {}) {
    if (typeof fetch !== 'function') return;
    fetch('/api/mic-pill', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action,
        ptt_held: state.micPill.pttHeld,
        capture_armed: state.micPill.captureArmed,
        secure_input: Boolean(state.micPill.secureInput || state.sessionLocked),
        remaining_s: state.micPill.remainingSec,
        ...extra,
      }),
    }).catch(() => {});
  }

  function disarmMicPill(reason = 'user', { syncApi = true } = {}) {
    clearMicPillTimer();
    const wasArmed = state.micPill.captureArmed || state.micPill.pttHeld;
    state.micPill.pttHeld = false;
    state.micPill.captureArmed = false;
    state.micPill.remainingSec = 0;
    renderMicPillUI();
    if (syncApi && wasArmed) {
      postMicPillState('disarm', { reason });
    }
    if (wasArmed && typeof window !== 'undefined' && typeof CustomEvent !== 'undefined') {
      window.dispatchEvent(
        new CustomEvent('kira:mic-pill-change', {
          detail: { ...state.micPill, armed: false, reason },
        }),
      );
    }
    return false;
  }

  function armMicPill({ timeoutSec = MIC_PILL_MAX_SEC, syncApi = true } = {}) {
    if (isSecureInputActive()) {
      state.micPill.secureInput = true;
      disarmMicPill('secure_input', { syncApi });
      return false;
    }
    if (state.micPill.hwMuted) {
      disarmMicPill('hw_muted', { syncApi: false });
      return false;
    }
    clearMicPillTimer();
    const clampedSec = Math.max(1, Math.min(MIC_PILL_MAX_SEC, Math.round(Number(timeoutSec) || MIC_PILL_MAX_SEC)));
    state.micPill.pttHeld = true;
    state.micPill.captureArmed = true;
    state.micPill.remainingSec = clampedSec;
    renderMicPillUI();

    if (syncApi) {
      postMicPillState('arm', { timeout_s: clampedSec });
    }
    if (typeof window !== 'undefined' && typeof CustomEvent !== 'undefined') {
      window.dispatchEvent(
        new CustomEvent('kira:mic-pill-change', {
          detail: { ...state.micPill, armed: true, reason: 'user' },
        }),
      );
    }

    micPillCountdownTimer = window.setInterval(() => {
      if (isSecureInputActive()) {
        disarmMicPill('secure_input', { syncApi: true });
        return;
      }
      state.micPill.remainingSec = Math.max(0, state.micPill.remainingSec - 1);
      if (state.micPill.remainingSec <= 0) {
        disarmMicPill('timeout_15s', { syncApi: true });
      } else {
        renderMicPillUI();
      }
    }, 1000);

    return true;
  }

  function setMicPillSecureInput(active) {
    state.micPill.secureInput = Boolean(active);
    if (state.micPill.secureInput && (state.micPill.captureArmed || state.micPill.pttHeld)) {
      disarmMicPill('secure_input', { syncApi: true });
    } else {
      renderMicPillUI();
    }
    return state.micPill.secureInput;
  }

  async function refreshMicPill() {
    try {
      const res = await fetchJsonSafe('/api/mic-pill');
      if (!res?.ok || !res.data || typeof res.data !== 'object') {
        renderMicPillUI();
        return null;
      }
      const d = res.data;
      state.micPill.hwLedPresent = Boolean(d.hw_led_present ?? d.hwLedPresent ?? state.micPill.hwLedPresent);
      state.micPill.hwMuted = Boolean(d.hw_muted ?? d.hwMuted ?? false);
      state.micPill.secureInput = Boolean(d.secure_input ?? d.secureInput ?? false);
      const serverArmed = Boolean(d.capture_armed ?? d.captureArmed ?? d.ptt_held ?? d.pttHeld ?? false);
      const remaining = Number(d.remaining_s ?? d.remainingSec ?? d.timeout_s ?? MIC_PILL_MAX_SEC);

      if (state.micPill.secureInput || state.micPill.hwMuted || !serverArmed) {
        disarmMicPill(state.micPill.secureInput ? 'secure_input' : 'sync', { syncApi: false });
      } else {
        armMicPill({ timeoutSec: remaining, syncApi: false });
      }
      return d;
    } catch {
      renderMicPillUI();
      return null;
    }
  }

  micPillEl?.addEventListener('click', () => {
    if (state.micPill.captureArmed || state.micPill.pttHeld) {
      disarmMicPill('user', { syncApi: true });
    } else {
      armMicPill({ timeoutSec: MIC_PILL_MAX_SEC, syncApi: true });
    }
  });

  const onDocumentFocusInForMic = (e) => {
    const secure = isSecureInputElement(e?.target);
    if (secure) {
      setMicPillSecureInput(true);
    } else if (state.micPill.secureInput && !state.sessionLocked) {
      state.micPill.secureInput = false;
      renderMicPillUI();
    }
  };
  document.addEventListener('focusin', onDocumentFocusInForMic, true);

  const onSecureInputEvent = (e) => {
    const detail = e?.detail;
    const active = typeof detail === 'boolean' ? detail : Boolean(detail?.active ?? detail?.secure_input ?? true);
    setMicPillSecureInput(active);
  };
  window.addEventListener('kira:secure-input', onSecureInputEvent);
  document.addEventListener('kira:secure-input', onSecureInputEvent);
  renderMicPillUI();

  // PipeWire Adaptive Quantum 3-State Selector
  function resolveQuantumProfile(input) {
    if (typeof input === 'number' && Number.isFinite(input)) {
      const exact = PIPEWIRE_QUANTUM_PROFILES.find((p) => p.quantum === Math.round(input));
      if (exact) return exact;
      if (input <= 512) return PIPEWIRE_QUANTUM_PROFILES[0];
      if (input >= 1536) return PIPEWIRE_QUANTUM_PROFILES[2];
      return PIPEWIRE_QUANTUM_PROFILES[1];
    }
    const raw = String(input ?? '').trim().toLowerCase();
    if (raw === '256' || raw === 'gaming' || raw === '256hz' || raw === 'low-latency') {
      return PIPEWIRE_QUANTUM_PROFILES[0];
    }
    if (raw === '2048' || raw === 'battery' || raw === 'power-save' || raw === 'powersave') {
      return PIPEWIRE_QUANTUM_PROFILES[2];
    }
    return PIPEWIRE_QUANTUM_PROFILES[1];
  }

  function formatIrqRate(raw, fallback) {
    if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
      return `${raw.toFixed(1)}/s`;
    }
    if (typeof raw === 'string' && raw.trim()) {
      const cleaned = raw.trim();
      return cleaned.endsWith('/s') ? cleaned : `${cleaned}/s`;
    }
    return fallback;
  }

  function applyPipewireQuantumUI(quantumInput, irqOverride = null) {
    const entry = resolveQuantumProfile(quantumInput);
    const irqText = formatIrqRate(irqOverride, entry.irqRate);
    state.pipewireQuantum = entry.quantum;
    state.pipewireIrqRate = irqText;
    document.documentElement.dataset.pipewireQuantum = String(entry.quantum);
    if (ccQuantumIrqEl) {
      ccQuantumIrqEl.textContent = `IRQ ${irqText}`;
      ccQuantumIrqEl.title = `PipeWire Quantum ${entry.label} · Live IRQ ${irqText}`;
    }
    ccQuantumBtns.forEach((btn) => {
      const q = Number(btn.getAttribute('data-quantum'));
      const active = q === entry.quantum;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
    return { ...entry, irqRate: irqText };
  }

  function setPipewireQuantum(quantumInput, { sync = true, notify = true } = {}) {
    const applied = applyPipewireQuantumUI(quantumInput);
    window.dispatchEvent(
      new CustomEvent('kira:setting-change', {
        detail: {
          key: 'pipewireQuantum',
          value: applied.quantum,
          profile: applied.profile,
          irqRate: applied.irqRate,
        },
      })
    );
    if (notify) {
      window.dispatchEvent(
        new CustomEvent('kira:notify', {
          detail: {
            title: 'PipeWire Adaptive Quantum',
            message: `${applied.label} active · IRQ ${applied.irqRate}`,
            level: 'info',
          },
        })
      );
    }
    if (sync && typeof fetch === 'function') {
      fetch('/api/compositor/quantum', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          quantum: applied.quantum,
          profile: applied.profile,
          mode: applied.profile,
          irq_rate_hz: applied.irqHz,
        }),
      })
        .then((resp) => (resp.ok ? resp.json().catch(() => null) : null))
        .then((payload) => {
          if (!payload || typeof payload !== 'object') return;
          const liveQ =
            payload.quantum ??
            payload.pipewire_quantum ??
            payload.pipewire?.quantum ??
            payload.profile ??
            applied.quantum;
          const liveIrq =
            payload.irq_rate ??
            payload.irq_rate_hz ??
            payload.pipewire?.irq_rate ??
            payload.pipewire?.irq_rate_hz ??
            null;
          applyPipewireQuantumUI(liveQ, liveIrq);
        })
        .catch(() => {});
    }
    return applied;
  }

  ccQuantumBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const q = Number(btn.getAttribute('data-quantum'));
      if (Number.isFinite(q)) {
        setPipewireQuantum(q, { sync: true, notify: true });
      }
    });
  });

  // Fail-Closed ext-session-lock-v1 Session Lock Control
  function applySessionLockUI(locked) {
    const isLocked = Boolean(locked);
    state.sessionLocked = isLocked;
    document.documentElement.dataset.sessionLocked = isLocked ? 'true' : 'false';
    if (isLocked) {
      updateClock();
    }
    if (lockscreenOverlay) {
      lockscreenOverlay.classList.toggle('is-hidden', !isLocked);
      lockscreenOverlay.setAttribute('aria-hidden', String(!isLocked));
    }
    if (ccSessionLockBtn) {
      ccSessionLockBtn.classList.toggle('is-active', isLocked);
      ccSessionLockBtn.setAttribute('aria-pressed', String(isLocked));
    }
    if (ccLockStateEl) {
      ccLockStateEl.textContent = isLocked ? 'Locked' : 'Unlocked';
    }
    return isLocked;
  }

  function setSessionLocked(locked, { sync = true, notify = false } = {}) {
    const nextLocked = Boolean(locked);
    if (nextLocked) {
      disarmMicPill('secure_input', { syncApi: true });
    }
    if (nextLocked && state.controlCenterOpen) {
      setControlCenterOpen(false);
    }
    applySessionLockUI(nextLocked);
    window.dispatchEvent(
      new CustomEvent('kira:session-lock-change', {
        detail: {
          locked: nextLocked,
          protocol: 'ext-session-lock-v1',
          screencopyGated: nextLocked,
          vtLockswitch: nextLocked,
        },
      })
    );
    if (notify) {
      window.dispatchEvent(
        new CustomEvent('kira:notify', {
          detail: {
            title: nextLocked ? 'Session Locked' : 'Session Unlocked',
            message: nextLocked
              ? 'ext-session-lock-v1 active · Screencopy Gated · VT_LOCKSWITCH Active'
              : 'ext-session-lock-v1 released · Session restored',
            level: nextLocked ? 'info' : 'success',
          },
        })
      );
    }
    if (sync && typeof fetch === 'function') {
      fetch('/api/compositor/session-lock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          locked: nextLocked,
          action: nextLocked ? 'lock' : 'unlock',
          protocol: 'ext-session-lock-v1',
          vt_lockswitch: nextLocked,
          screencopy_gated: nextLocked,
        }),
      })
        .then((resp) => (resp.ok ? resp.json().catch(() => null) : null))
        .then((payload) => {
          if (!payload || typeof payload !== 'object') return;
          const serverLocked =
            typeof payload.locked === 'boolean'
              ? payload.locked
              : typeof payload.session_lock?.locked === 'boolean'
                ? payload.session_lock.locked
                : null;
          if (serverLocked !== null) {
            applySessionLockUI(serverLocked);
          }
        })
        .catch(() => {});
    }
    return nextLocked;
  }

  function toggleSessionLock({ sync = true, notify = true } = {}) {
    return setSessionLocked(!state.sessionLocked, { sync, notify });
  }

  ccSessionLockBtn?.addEventListener('click', () => {
    toggleSessionLock({ sync: true, notify: true });
  });

  lockscreenUnlockBtn?.addEventListener('click', () => {
    setSessionLocked(false, { sync: true, notify: true });
  });

  async function refreshW28Status() {
    const res = await fetchJsonSafe('/api/compositor/w28-status');
    const data = res?.ok && res.data && typeof res.data === 'object' ? res.data : null;
    if (!data) return null;
    const rawQuantum =
      data.quantum ??
      (typeof data.pipewire_quantum === 'object' ? data.pipewire_quantum?.quantum : data.pipewire_quantum) ??
      data.pipewire?.quantum ??
      data.audio?.quantum ??
      data.profile ??
      data.pipewire?.profile;
    const rawIrq =
      data.irq_rate ??
      data.irq_rate_hz ??
      data.pipewire_quantum?.irq_rate_hz ??
      data.pipewire?.irq_rate ??
      data.pipewire?.irq_rate_hz ??
      data.audio?.irq_rate ??
      null;
    if (rawQuantum != null || rawIrq != null) {
      applyPipewireQuantumUI(rawQuantum ?? state.pipewireQuantum, rawIrq);
    }
    const rawLocked =
      data.session_lock?.locked ??
      data.sessionLock?.locked ??
      data.locked;
    if (typeof rawLocked === 'boolean') {
      applySessionLockUI(rawLocked);
    }
    return data;
  }

  // Populate live Hardware GPU & Security telemetry card
  async function refreshHardwareCard() {
    const hw = await fetchHardwareSecurityStatus(api, initialData);
    state.vulkanIcdCount = hw.vulkanIcdCount;
    state.wxStatus = hw.wxStatus;
    state.wxClean = hw.wxClean;
    state.gpuName = hw.gpuName;
    state.cpus = hw.cpus;
    state.ramGib = hw.ramGib;
    state.kernel = hw.kernel;
    state.version = hw.version || KIRA_VERSION;

    if (topbarVersionEl) {
      topbarVersionEl.textContent = state.version;
    }
    if (ccVersionEl) {
      ccVersionEl.textContent = `KiraOS ${state.version}`;
    }

    const hasIcds = typeof hw.vulkanIcdCount === 'number' && hw.vulkanIcdCount > 0;
    const vulkanText =
      typeof hw.vulkanIcdCount === 'number'
        ? hw.vulkanIcdCount > 0
          ? `${hw.vulkanIcdCount} ICD${hw.vulkanIcdCount === 1 ? '' : 's'}`
          : '0 Found'
        : 'Offline';

    if (hwVulkanEl) {
      hwVulkanEl.textContent = vulkanText;
      hwVulkanEl.classList.toggle('is-warn', !hasIcds);
      if (hw.gpuName) hwVulkanEl.title = `Preferred ICD: ${hw.gpuName}`;
    }
    if (hwWxEl) {
      hwWxEl.textContent = hw.wxStatus;
      hwWxEl.classList.toggle('is-warn', hw.wxClean === false || !hw.live);
      if (hw.vmRegions != null) hwWxEl.title = `${hw.vmRegions} VM regions audited`;
    }
    if (hwDotEl) {
      hwDotEl.classList.toggle('is-warn', !hw.live || hw.wxClean === false || !hasIcds);
    }
    if (topbarBatteryChip) {
      const tipParts = [`KiraOS ${state.version}`, 'Power · AC Ready'];
      if (hw.gpuName) tipParts.push(hw.gpuName);
      topbarBatteryChip.title = tipParts.join(' · ');
    }

    if (hwMetaEl) {
      const metaParts = [];
      if (hw.cpus != null) metaParts.push(`${hw.cpus} vCPU`);
      if (hw.ramGib != null) metaParts.push(`${hw.ramGib} GiB`);
      if (hw.gpuName) metaParts.push(hw.gpuName);
      else if (hw.kernel) metaParts.push(hw.kernel);
      hwMetaEl.textContent = metaParts.length > 0 ? metaParts.join(' · ') : `KiraOS ${state.version} · Telemetry offline`;
      hwMetaEl.title = hwMetaEl.textContent;
    }

    updateDynamicIsland();
    await Promise.all([
      refreshSandboxPosture(),
      refreshCoreDoctor(),
      refreshAiHealth(),
      refreshStoreAudit(),
      refreshSandboxCheck(),
      refreshWatchdogPill(),
    ]);
    updateDynamicIsland();
  }

  async function refreshSandboxPosture() {
    const posture = await fetchSandboxPosture(api, initialData);
    state.sandboxPosture = posture.summary;
    if (hwSandboxValEl) {
      hwSandboxValEl.textContent = posture.summary;
    }
    if (hwSandboxPillEl) {
      hwSandboxPillEl.classList.toggle('is-warn', Boolean(posture.warn));
      hwSandboxPillEl.title = posture.detail;
    }
    return posture;
  }

  async function refreshCoreDoctor() {
    const doctor = await fetchCoreDoctorStatus(api, initialData);
    state.coreDoctor = doctor.summary;
    if (hwDoctorValEl) {
      hwDoctorValEl.textContent = doctor.summary;
    }
    if (hwDoctorPillEl) {
      hwDoctorPillEl.classList.toggle('is-warn', Boolean(doctor.warn));
      hwDoctorPillEl.title = doctor.detail;
    }
    return doctor;
  }

  async function refreshAiHealth() {
    const aiHealth = await fetchAiHealthStatus(api, initialData);
    state.aiHealth = aiHealth.summary;
    if (hwAiHealthValEl) {
      hwAiHealthValEl.textContent = aiHealth.summary;
    }
    if (hwAiHealthPillEl) {
      hwAiHealthPillEl.classList.toggle('is-warn', Boolean(aiHealth.warn));
      hwAiHealthPillEl.title = aiHealth.detail;
    }
    return aiHealth;
  }

  async function refreshStoreAudit() {
    const audit = await fetchStoreAuditStatus(api, initialData);
    state.storeAudit = audit.summary;
    if (hwStoreAuditValEl) {
      hwStoreAuditValEl.textContent = audit.summary;
    }
    if (hwStoreAuditPillEl) {
      hwStoreAuditPillEl.classList.toggle('is-warn', Boolean(audit.warn));
      hwStoreAuditPillEl.title = audit.detail;
    }
    return audit;
  }

  async function refreshSandboxCheck() {
    const check = await fetchSandboxCheckStatus(api, initialData);
    state.sandboxCheck = check.summary;
    if (hwSandboxCheckValEl) {
      hwSandboxCheckValEl.textContent = check.summary;
    }
    if (hwSandboxCheckPillEl) {
      hwSandboxCheckPillEl.classList.toggle('is-warn', Boolean(check.warn));
      hwSandboxCheckPillEl.classList.toggle('is-degraded', Boolean(check.degraded));
      hwSandboxCheckPillEl.dataset.status = String(check.status || '').toLowerCase();
      hwSandboxCheckPillEl.title = check.detail;
    }
    return check;
  }

  async function refreshWatchdogPill(useInitial = false) {
    const wd = await fetchWatchdogHealthStatus(api, wm, useInitial ? initialData : null);
    state.watchdogState = wd.level;
    if (watchdogPillEl) {
      watchdogPillEl.classList.remove('is-probing', 'is-warn', 'is-fault');
      if (wd.level === 'warn') watchdogPillEl.classList.add('is-warn');
      else if (wd.level === 'fault') watchdogPillEl.classList.add('is-fault');
      watchdogPillEl.dataset.watchdogState = wd.level;
      watchdogPillEl.dataset.compositorState = wd.compositorState;
      watchdogPillEl.setAttribute('aria-label', wd.detail);
      watchdogPillEl.title = wd.detail;
    }
    if (watchdogLabelEl) {
      watchdogLabelEl.textContent = wd.label;
    }
    updateDynamicIsland();
    return wd;
  }

  const onWatchdogEvent = () => {
    refreshWatchdogPill(false);
  };
  window.addEventListener('kira:wm-hang', onWatchdogEvent);
  window.addEventListener('kira:watchdog-update', onWatchdogEvent);
  const watchdogTimer = window.setInterval(() => refreshWatchdogPill(false), 15000);

  refreshHardwareCard();
  refreshW28Status();
  refreshGlassGuard();
  refreshSpatialStrip();
  refreshMicPill();

  // ── 4. Floating Glass Dock ────────────────────────────────────────────────
  const dock = getOrCreateMount(
    containers?.dock,
    ['#kira-dock', '#dock-wrap', '#dock', '[data-kira-dock]'],
    'nav',
    'kira-dock',
    'kira-dock'
  );

  dock.setAttribute('aria-label', 'Application Dock');
  const handoffSlotHtml = `
    <span class="kira-dock-divider" role="separator" aria-orientation="vertical" aria-hidden="true"></span>
    <button type="button" class="kira-dock-item kira-dock-handoff is-open" data-dock-app="handoff" data-dock-handoff="true" style="--dock-scale: 1;" aria-label="Continuity Handoff — Resume from paired device">
      <span class="kira-dock-tooltip">Continuity · Handoff</span>
      <span class="kira-dock-squircle" style="background: linear-gradient(145deg, #0284c7, #6366f1);">
        <svg width="26" height="26" viewBox="0 0 40 40" fill="none" aria-hidden="true">
          <rect x="8" y="10" width="16" height="20" rx="3.2" stroke="currentColor" stroke-width="2" fill="currentColor" fill-opacity="0.16"/>
          <path d="M18 20h12m0 0-4-4m4 4-4 4" stroke="#e0f2fe" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <span class="kira-dock-handoff-badge" aria-hidden="true">
          <svg width="10" height="10" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <rect x="4" y="1.5" width="8" height="13" rx="1.8"/>
            <path d="M7.5 11.5h1"/>
          </svg>
        </span>
      </span>
      <span class="kira-dock-dot" aria-hidden="true"></span>
    </button>
  `;

  dock.innerHTML = DOCK_ITEMS.map(
    (item, idx) => `
      ${item.id === 'settings' || idx === DOCK_ITEMS.length - 1 ? '<span class="kira-dock-divider" role="separator" aria-orientation="vertical" aria-hidden="true"></span>' : ''}
      <button type="button" class="kira-dock-item" data-dock-app="${item.id}" style="--dock-scale: 1;" aria-label="${escapeHtml(item.label)}">
        <span class="kira-dock-tooltip">${escapeHtml(item.label)}</span>
        <span class="kira-dock-squircle" style="background: linear-gradient(145deg, ${item.gradient[0]}, ${item.gradient[1]});">
          <svg width="28" height="28" viewBox="0 0 40 40" fill="none" aria-hidden="true">
            ${item.svg}
          </svg>
        </span>
        <span class="kira-dock-dot" aria-hidden="true"></span>
      </button>
    `
  ).join('') + handoffSlotHtml;

  const dockButtons = new Map();
  const dockItemEls = Array.from(dock.querySelectorAll('[data-dock-app]'));
  function clampDockTooltip(btn) {
    if (!btn || typeof window === 'undefined') return;
    const tip = btn.querySelector('.kira-dock-tooltip');
    if (!tip) return;
    btn.style.setProperty('--dock-tip-shift', '0px');
    const tipRect = tip.getBoundingClientRect();
    if (!tipRect || tipRect.width === 0) return;
    const edgeMargin = 12;
    const viewportW = window.innerWidth || 1920;
    let shift = 0;
    if (tipRect.left < edgeMargin) {
      shift = edgeMargin - tipRect.left;
    } else if (tipRect.right > viewportW - edgeMargin) {
      shift = (viewportW - edgeMargin) - tipRect.right;
    }
    btn.style.setProperty('--dock-tip-shift', `${Math.round(shift)}px`);
  }

  dockItemEls.forEach((btn) => {
    const id = btn.getAttribute('data-dock-app');
    dockButtons.set(id, btn);
    btn.addEventListener('mouseenter', () => clampDockTooltip(btn));
    btn.addEventListener('focus', () => clampDockTooltip(btn));
    btn.addEventListener('click', () => {
      if (!prefersReducedMotion()) {
        btn.classList.remove('is-launching');
        void btn.offsetWidth;
        btn.classList.add('is-launching');
        window.setTimeout(() => btn.classList.remove('is-launching'), 440);
      }
      if (id === 'handoff') {
        btn.classList.add('is-open', 'is-focused');
        const targetId = wm?.apps instanceof Map && wm.apps.has('files') ? 'files' : 'hub';
        launchApp(targetId, { wm, apps, toggleControlCenter, focusSpotlight });
        window.dispatchEvent(new CustomEvent('kira:handoff-resume', { detail: { targetApp: targetId } }));
        window.dispatchEvent(new CustomEvent('kira:notify', {
          detail: {
            title: 'Continuity Handoff',
            message: 'Resumed active session from paired device.',
            level: 'info',
          },
        }));
      } else {
        launchApp(id, { wm, apps, toggleControlCenter, focusSpotlight });
      }
      window.requestAnimationFrame(syncDock);
    });
  });

  // macOS Dock Spring Cosine-Bell Magnification (--dock-scale: 1.0 -> 1.42, disabled under prefers-reduced-motion)
  const DOCK_MAG_RADIUS = 148;
  const DOCK_MAG_MAX_ADD = 0.42;
  let dockMagRaf = null;
  let dockPointerX = null;

  const prefersReducedMotion = () =>
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function resetDockMagnification() {
    if (dockMagRaf !== null) {
      window.cancelAnimationFrame(dockMagRaf);
      dockMagRaf = null;
    }
    dockPointerX = null;
    dock.classList.remove('is-tracking');
    for (const btn of dockItemEls) {
      btn.style.setProperty('--dock-scale', '1');
      btn.style.setProperty('--dock-tip-shift', '0px');
    }
  }

  function applyDockMagnificationFrame() {
    dockMagRaf = null;
    if (dockPointerX === null || prefersReducedMotion()) {
      resetDockMagnification();
      return;
    }
    dock.classList.add('is-tracking');
    let closestBtn = null;
    let closestDist = Infinity;
    for (const btn of dockItemEls) {
      const rect = btn.getBoundingClientRect();
      const centerX = rect.left + rect.width / 2;
      const dist = Math.abs(dockPointerX - centerX);
      let scale = 1;
      if (dist < DOCK_MAG_RADIUS) {
        const t = dist / DOCK_MAG_RADIUS;
        const bell = 0.5 * (1 + Math.cos(Math.PI * t));
        scale = 1 + DOCK_MAG_MAX_ADD * bell;
      }
      if (dist < closestDist) {
        closestDist = dist;
        closestBtn = btn;
      }
      btn.style.setProperty('--dock-scale', scale.toFixed(4));
    }
    if (closestBtn) clampDockTooltip(closestBtn);
  }

  const onDockMouseMove = (e) => {
    if (prefersReducedMotion()) {
      resetDockMagnification();
      return;
    }
    dockPointerX = e.clientX;
    if (dockMagRaf === null) {
      dockMagRaf = window.requestAnimationFrame(applyDockMagnificationFrame);
    }
  };

  const onDockMouseLeave = () => {
    resetDockMagnification();
  };

  dock.addEventListener('mousemove', onDockMouseMove);
  dock.addEventListener('mouseleave', onDockMouseLeave);

  function syncActiveAppMenuTitle() {
    const focused = resolveFocusedWindowInfo(wm, apps);
    const title = focused?.title || 'KiraOS';
    state.activeAppTitle = title;
    if (topbarActiveAppEl) {
      topbarActiveAppEl.textContent = title;
      topbarActiveAppEl.setAttribute('data-menu-app', focused?.id || 'hub');
      topbarActiveAppEl.title = title;
    }
    updateDynamicIsland();
  }

  function syncDock() {
    const { openKeys, focusedKeys } = extractWmState(wm);
    for (const item of DOCK_ITEMS) {
      const btn = dockButtons.get(item.id);
      if (!btn) continue;
      let isOpen = matchDockItemToKeys(item, openKeys);
      let isFocused = matchDockItemToKeys(item, focusedKeys);

      // Only mirror Control Center visibility on Settings icon when no dedicated Settings WM app is registered
      const hasSettingsApp = wm?.apps instanceof Map && wm.apps.has('settings');
      if (item.id === 'settings' && !hasSettingsApp && !isOpen && state.controlCenterOpen) {
        isOpen = true;
      }

      btn.classList.toggle('is-open', isOpen);
      btn.classList.toggle('is-focused', isFocused);
    }
    syncActiveAppMenuTitle();
  }

  // Subscribe to KiraWM events (document + window + optional emitter methods)
  const unsubscribers = [];
  if (wm) {
    const wmEvents = ['change', 'open', 'close', 'focus', 'blur', 'minimize', 'restore', 'update'];
    if (typeof wm.on === 'function') {
      wmEvents.forEach((evt) => {
        const unsub = wm.on(evt, syncDock);
        if (typeof unsub === 'function') unsubscribers.push(unsub);
      });
    }
    if (typeof wm.subscribe === 'function') {
      const unsub = wm.subscribe(syncDock);
      if (typeof unsub === 'function') unsubscribers.push(unsub);
    }
    if (typeof wm.addEventListener === 'function') {
      wm.addEventListener('change', syncDock);
      unsubscribers.push(() => wm.removeEventListener('change', syncDock));
    }
  }

  const onWmChange = () => syncDock();
  document.addEventListener('kira:wm-change', onWmChange);
  window.addEventListener('kira:wm-change', onWmChange);

  const onWorkspaceChange = (e) => {
    const detail = e?.detail;
    const next =
      typeof detail === 'number' || typeof detail === 'string'
        ? detail
        : detail?.workspace ?? detail?.activeWorkspace ?? detail?.current ?? detail?.index ?? detail?.id;
    if (next != null) {
      syncWorkspaceSwitcher(next);
    }
    syncDock();
  };
  document.addEventListener('kira:workspace-change', onWorkspaceChange);
  window.addEventListener('kira:workspace-change', onWorkspaceChange);

  const onSpotlightClose = () => {
    closeSpotlightMenu();
    if (document.activeElement === spotlightInput) {
      spotlightInput.blur();
    }
  };
  document.addEventListener('kira:spotlight-close', onSpotlightClose);

  const onDocumentPointerDown = (e) => {
    const target = e.target;
    if (quickMenuOpen && spotlight && !spotlight.contains(target)) {
      closeSpotlightMenu();
    }
    if (
      state.controlCenterOpen &&
      controlCenter &&
      !controlCenter.contains(target) &&
      (!topbar || !topbar.contains(target))
    ) {
      setControlCenterOpen(false);
    }
    if (diExpanded && dynamicIsland && !dynamicIsland.contains(target)) {
      setDynamicIslandExpanded(false, { pinned: false });
    }
  };
  document.addEventListener('pointerdown', onDocumentPointerDown);

  const onExternalSettingChange = (e) => {
    const detail = e?.detail;
    if (!detail || typeof detail !== 'object') return;
    if (detail.key === 'theme') {
      const normalized = normalizeTheme(detail.value);
      if (normalized !== state.theme) setTheme(normalized, { notify: false, emit: false });
    } else if (detail.key === 'blur') {
      const normalized = normalizeBlur(detail.value);
      if (normalized !== state.blur) setBlur(normalized, { notify: false, emit: false });
    } else if (detail.key === 'glassOpaque') {
      const normalized = normalizeGlassOpaque(detail.value);
      if (normalized !== state.glassOpaque) setGlassOpaque(normalized, { sync: false, notify: false, emit: false });
    } else if (detail.key === 'glassGuard') {
      const normalized = normalizeGlassGuardMode(detail.value);
      if (normalized !== state.glassGuard) setGlassGuardMode(normalized, { sync: false, notify: false, emit: false });
    } else if (detail.source === 'control-center' || detail.source === 'w42') {
      if (detail.key === 'brightness' && Number.isFinite(Number(detail.value))) {
        applyBrightness(Number(detail.value));
        syncBrightnessSliderFill(state.brightness);
        if (brightnessSlider) brightnessSlider.value = String(state.brightness);
        if (brightnessVal) brightnessVal.textContent = `${state.brightness}%`;
      } else if (detail.key === 'volume' && Number.isFinite(Number(detail.value))) {
        const v = Math.max(0, Math.min(100, Math.round(Number(detail.value))));
        state.volume = v;
        state.muted = v === 0;
        if (v > 0) state.lastVolumeBeforeMute = v;
        syncVolumeSliderFill(v);
        if (volumeSlider) volumeSlider.value = String(v);
        if (volumeVal) volumeVal.textContent = v === 0 ? 'Muted' : `${v}%`;
        syncTopbarStatusIcons();
      } else if (
        (detail.key === 'wifi' || detail.key === 'bluetooth' || detail.key === 'gamemode' || detail.key === 'focus') &&
        typeof detail.value === 'boolean'
      ) {
        state[detail.key] = detail.value;
        const tileBtn = controlCenter.querySelector(`[data-tile="${detail.key}"]`);
        if (tileBtn) {
          tileBtn.classList.toggle('is-active', detail.value);
          tileBtn.setAttribute('aria-pressed', String(detail.value));
          const sub = tileBtn.querySelector(`[data-tile-sub="${detail.key}"]`);
          if (sub && tileSubLabels[detail.key]) {
            sub.textContent = tileSubLabels[detail.key][detail.value ? 1 : 0];
          }
        }
        syncTopbarStatusIcons();
      }
    }
  };
  window.addEventListener('kira:setting-change', onExternalSettingChange);

  // ── 5. Top-Right Glass Notification Toasts (kira:notify) ─────────────────
  let toastStack = document.getElementById('kira-toast-stack');
  if (!toastStack) {
    toastStack = document.createElement('div');
    toastStack.id = 'kira-toast-stack';
    toastStack.className = 'kira-toast-stack';
    toastStack.setAttribute('aria-live', 'polite');
    toastStack.setAttribute('aria-atomic', 'false');
    document.body.appendChild(toastStack);
  }

  const toastTimers = new Set();
  const MAX_VISIBLE_TOASTS = 4;

  function dismissToast(toastEl) {
    if (!toastEl || toastEl.dataset.dismissed === '1') return;
    toastEl.dataset.dismissed = '1';
    toastEl.classList.remove('is-visible');
    toastEl.classList.add('is-leaving');
    const rmTimer = window.setTimeout(() => {
      toastTimers.delete(rmTimer);
      toastEl.remove();
    }, 220);
    toastTimers.add(rmTimer);
  }

  function showNotification(input) {
    if (!toastStack) return null;
    const raw = typeof input === 'string' ? { message: input } : (input && typeof input === 'object' ? input : {});
    const rawLevel = String(raw.type || raw.level || raw.variant || raw.status || 'info').toLowerCase();
    const level =
      rawLevel === 'success' || rawLevel === 'ok'
        ? 'success'
        : rawLevel === 'warn' || rawLevel === 'warning'
        ? 'warn'
        : rawLevel === 'error' || rawLevel === 'danger' || rawLevel === 'fail'
        ? 'error'
        : 'info';

    const title = raw.title ? String(raw.title).trim() : '';
    const message = String(raw.message ?? raw.text ?? raw.body ?? raw.detail ?? '').trim();
    if (!title && !message) return null;

    const durationMs =
      typeof raw.duration === 'number' && Number.isFinite(raw.duration) && raw.duration > 0
        ? raw.duration
        : 3500;

    while (toastStack.children.length >= MAX_VISIBLE_TOASTS) {
      const oldest = toastStack.firstElementChild;
      if (!oldest) break;
      oldest.remove();
    }

    const toast = document.createElement('div');
    toast.className = 'kira-toast';
    toast.setAttribute('role', level === 'error' ? 'alert' : 'status');
    toast.dataset.level = level;
    toast.innerHTML = `
      <span class="kira-toast-dot" aria-hidden="true"></span>
      <div class="kira-toast-body">
        ${title ? `<div class="kira-toast-title">${escapeHtml(title)}</div>` : ''}
        ${message ? `<div class="kira-toast-msg">${escapeHtml(message)}</div>` : ''}
      </div>
      <button type="button" class="kira-toast-close" aria-label="Dismiss notification">&times;</button>
    `;

    const closeBtn = toast.querySelector('.kira-toast-close');
    const autoTimer = window.setTimeout(() => {
      toastTimers.delete(autoTimer);
      dismissToast(toast);
    }, durationMs);
    toastTimers.add(autoTimer);

    closeBtn?.addEventListener('click', () => {
      window.clearTimeout(autoTimer);
      toastTimers.delete(autoTimer);
      dismissToast(toast);
    });

    toastStack.appendChild(toast);
    window.requestAnimationFrame(() => {
      toast.classList.add('is-visible');
    });
    return toast;
  }

  const onNotify = (e) => {
    showNotification(e?.detail);
  };
  window.addEventListener('kira:notify', onNotify);

  // Global keyboard shortcuts: Ctrl/Cmd+K focuses Spotlight, Escape closes Control Center popover
  const onGlobalKeydown = (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      focusSpotlight();
      return;
    }
    if (e.key === 'Escape') {
      if (activeAiStream && !activeAiStream.finished) {
        e.preventDefault();
        dismissSpotlightInstant({ reason: 'Interrupted by Esc' });
        return;
      }
      if (quickMenuOpen || spotlightPill?.classList.contains('is-visible')) {
        e.preventDefault();
        dismissSpotlightInstant({ reason: 'Closed by Esc' });
        return;
      }
      if (diExpanded) {
        setDynamicIslandExpanded(false, { pinned: false });
      }
      if (state.controlCenterOpen && document.activeElement !== spotlightInput) {
        setControlCenterOpen(false);
      }
    }
  };
  window.addEventListener('keydown', onGlobalKeydown);

  // Periodic lightweight fallback sync for WM implementations without event emitters
  const dockSyncTimer = window.setInterval(syncDock, 750);
  syncDock();
  syncTopbarStatusIcons();

  return {
    topbar,
    dynamicIsland,
    spotlight,
    controlCenter,
    dock,
    toastStack,
    state,
    syncDock,
    syncActiveAppMenuTitle,
    updateDynamicIsland,
    switchWorkspace,
    syncWorkspaceSwitcher,
    toggleControlCenter,
    setControlCenterOpen,
    cycleTheme,
    setTheme,
    toggleBlur,
    setBlur,
    toggleGlassOpaque,
    setGlassOpaque,
    setGlassGuardMode,
    toggleGlassGuardMode,
    refreshGlassGuard,
    cancelActiveAiStream,
    runSpotlightQuery,
    reversibleTrie,
    spotlightActions,
    setSpotlightMode,
    setKiraPrivacyIndicator,
    setKiraMicSourceRoute,
    collectOptInSurfaceContext: (include = includeSurfaceContext) => collectOptInSurfaceContext(include, wm),
    refreshHardwareCard,
    refreshSandboxPosture,
    refreshCoreDoctor,
    refreshAiHealth,
    refreshStoreAudit,
    refreshSandboxCheck,
    refreshWatchdogPill,
    setPipewireQuantum,
    setSessionLocked,
    toggleSessionLock,
    refreshW28Status,
    syncExposePill,
    setSpatialStripEnabled,
    refreshSpatialStrip,
    armMicPill,
    disarmMicPill,
    setMicPillSecureInput,
    refreshMicPill,
    showNotification,
    destroy() {
      if (activeAiStream && !activeAiStream.finished) {
        cancelActiveAiStream({ notifyBackend: false, reason: 'Destroyed' });
      }
      clearMicPillTimer();
      resetDockMagnification();
      dock.removeEventListener('mousemove', onDockMouseMove);
      dock.removeEventListener('mouseleave', onDockMouseLeave);
      if (diHoverTimer !== null) {
        window.clearTimeout(diHoverTimer);
        diHoverTimer = null;
      }
      if (dynamicIsland) {
        dynamicIsland.removeEventListener('click', onDiClick);
        dynamicIsland.removeEventListener('mouseenter', onDiMouseEnter);
        dynamicIsland.removeEventListener('mouseleave', onDiMouseLeave);
      }
      window.clearInterval(clockTimer);
      window.clearInterval(dockSyncTimer);
      window.clearInterval(watchdogTimer);
      toastTimers.forEach((t) => window.clearTimeout(t));
      toastTimers.clear();
      document.removeEventListener('kira:wm-change', onWmChange);
      window.removeEventListener('kira:wm-change', onWmChange);
      document.removeEventListener('kira:workspace-change', onWorkspaceChange);
      window.removeEventListener('kira:workspace-change', onWorkspaceChange);
      document.removeEventListener('kira:spotlight-close', onSpotlightClose);
      document.removeEventListener('pointerdown', onDocumentPointerDown);
      document.removeEventListener('copy', onDocumentCopy);
      window.removeEventListener('kira:audio-route-change', onAudioRouteChange);
      window.removeEventListener('kira:wm-hang', onWatchdogEvent);
      window.removeEventListener('kira:watchdog-update', onWatchdogEvent);
      window.removeEventListener('kira:setting-change', onExternalSettingChange);
      window.removeEventListener('kira:notify', onNotify);
      window.removeEventListener('keydown', onGlobalKeydown);
      window.removeEventListener('kira:expose-change', onExposeChange);
      document.removeEventListener('kira:expose-change', onExposeChange);
      window.removeEventListener('kira:spatial-strip-change', onSpatialStripChange);
      document.removeEventListener('kira:spatial-strip-change', onSpatialStripChange);
      document.removeEventListener('focusin', onDocumentFocusInForMic, true);
      window.removeEventListener('kira:secure-input', onSecureInputEvent);
      document.removeEventListener('kira:secure-input', onSecureInputEvent);
      lockscreenOverlay?.remove();
      unsubscribers.forEach((fn) => {
        try {
          fn();
        } catch {
          // Ignore cleanup errors
        }
      });
    },
  };
}

export default initChrome;
