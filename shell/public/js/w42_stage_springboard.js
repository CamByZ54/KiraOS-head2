/**
 * KiraOS v0.1.0-alpha — Stage Manager, Spotlight & SpringBoard Launcher
 * Left-edge Stage Manager strip with crisp glass thumbnails and zero window overlap,
 * SpringBoard full-glass launcher overlay, Spotlight (Ctrl+K / Cmd+K), and keyboard Esc dismiss.
 * Zero-dependency browser JS (compatible with classic <script> and <script type="module">).
 */
(function (global) {
  'use strict';

  var INIT_FLAG = '__KIRA_W42_STAGE_SPRINGBOARD_INIT__';
  var STYLE_ID = 'w42-stage-springboard-styles';
  var STAGE_STRIP_ID = 'w42-stage-strip';
  var SPOTLIGHT_ID = 'w42-spotlight-overlay';
  var SPOTLIGHT_INPUT_ID = 'w42-spotlight-input';
  var SPOTLIGHT_LIST_ID = 'w42-spotlight-results';
  var SPRINGBOARD_OVERLAY_ID = 'w42-springboard-overlay';
  var SPRINGBOARD_SEARCH_ID = 'w42-springboard-search';
  var SPRINGBOARD_GRID_ID = 'w42-springboard-grid';
  var TOAST_ID = 'w42-stage-toast';

  var STAGE_ITEMS = [
    {
      id: 'terminal',
      label: 'Terminal',
      subtitle: 'Shell',
      glyph: '>_',
      accent: '#38bdf8',
      previewType: 'terminal',
      aliases: ['terminal', 'term', 'shell', 'console', 'bash', 'cli']
    },
    {
      id: 'files',
      label: 'Files',
      subtitle: 'Workspace',
      glyph: '[]',
      accent: '#60a5fa',
      previewType: 'files',
      aliases: ['files', 'file-manager', 'filemanager', 'finder', 'explorer', 'folder']
    },
    {
      id: 'monitor',
      label: 'System Monitor',
      subtitle: 'Telemetry',
      glyph: '~',
      accent: '#34d399',
      previewType: 'monitor',
      aliases: ['monitor', 'system-monitor', 'sysmon', 'activity', 'telemetry', 'performance']
    },
    {
      id: 'apphub',
      label: 'App Hub',
      subtitle: 'SpringBoard',
      glyph: '::',
      accent: '#a78bfa',
      previewType: 'apphub',
      aliases: ['apphub', 'app-hub', 'springboard', 'launcher', 'apps', 'store']
    }
  ];

  var SPRINGBOARD_APPS = [
    {
      id: 'terminal',
      title: 'Terminal',
      subtitle: 'POSIX Shell & Console',
      category: 'system',
      ecosystem: 'linux',
      glyph: '>_',
      gradient: 'linear-gradient(135deg, #0ea5e9, #2563eb)'
    },
    {
      id: 'files',
      title: 'Files',
      subtitle: 'Local Volumes & Workspace',
      category: 'system',
      ecosystem: 'macos',
      glyph: '[]',
      gradient: 'linear-gradient(135deg, #3b82f6, #1d4ed8)'
    },
    {
      id: 'monitor',
      title: 'System Monitor',
      subtitle: 'CPU, Memory & Frame Pacing',
      category: 'system',
      ecosystem: 'linux',
      glyph: '~',
      gradient: 'linear-gradient(135deg, #10b981, #047857)'
    },
    {
      id: 'settings',
      title: 'Settings',
      subtitle: 'Display, Theme & Security',
      category: 'system',
      ecosystem: 'ios',
      glyph: '*',
      gradient: 'linear-gradient(135deg, #64748b, #334155)'
    },
    {
      id: 'apphub',
      title: 'App Hub',
      subtitle: 'Universal App Catalog',
      category: 'universal',
      ecosystem: 'pwa',
      glyph: '::',
      gradient: 'linear-gradient(135deg, #8b5cf6, #6d28d9)'
    },
    {
      id: 'gaming',
      title: 'Gaming Hub',
      subtitle: 'Vulkan & DirectX 12 Runtime',
      category: 'gaming',
      ecosystem: 'windows',
      glyph: '+',
      gradient: 'linear-gradient(135deg, #f43f5e, #be123c)'
    },
    {
      id: 'services',
      title: 'System Services',
      subtitle: 'Daemons & Background Tasks',
      category: 'system',
      ecosystem: 'linux',
      glyph: '#',
      gradient: 'linear-gradient(135deg, #f59e0b, #b45309)'
    },
    {
      id: 'kiraai',
      title: 'KiraAI Assistant',
      subtitle: 'On-Device Local Intelligence',
      category: 'ai',
      ecosystem: 'macos',
      glyph: 'AI',
      gradient: 'linear-gradient(135deg, #06b6d4, #6366f1)'
    },
    {
      id: 'android-runtime',
      title: 'Mobile Apps',
      subtitle: 'Android & iOS Container',
      category: 'universal',
      ecosystem: 'android',
      glyph: 'M',
      gradient: 'linear-gradient(135deg, #22c55e, #15803d)'
    }
  ];

  var SPOTLIGHT_ITEMS = [
    {
      id: 'app-terminal',
      group: 'KiraOS Apps',
      title: 'Terminal',
      subtitle: 'Interactive POSIX shell & kernel console',
      badge: 'App',
      targetApp: 'terminal',
      keywords: 'terminal shell bash console cli command'
    },
    {
      id: 'app-files',
      group: 'KiraOS Apps',
      title: 'File Manager',
      subtitle: 'Browse local directories and workspace volumes',
      badge: 'App',
      targetApp: 'files',
      keywords: 'file manager files finder folder directory storage'
    },
    {
      id: 'app-monitor',
      group: 'KiraOS Apps',
      title: 'System Monitor',
      subtitle: 'Live CPU, memory, scheduler and ring telemetry',
      badge: 'App',
      targetApp: 'monitor',
      keywords: 'system monitor activity cpu ram telemetry performance'
    },
    {
      id: 'app-settings',
      group: 'KiraOS Apps',
      title: 'Settings',
      subtitle: 'Display, Aluminium glass, audio & security',
      badge: 'App',
      targetApp: 'settings',
      keywords: 'settings preferences config system display security'
    },
    {
      id: 'app-springboard',
      group: 'KiraOS Apps',
      title: 'SpringBoard Launcher',
      subtitle: 'Open full-screen glass app launcher overlay',
      badge: 'Launcher',
      command: 'open-springboard',
      keywords: 'springboard app hub launcher apps catalog grid'
    },
    {
      id: 'app-gaming',
      group: 'KiraOS Apps',
      title: 'Gaming Hub',
      subtitle: 'Vulkan / DX12 compatibility layer & game library',
      badge: 'App',
      targetApp: 'gaming',
      keywords: 'gaming games vulkan dx12 proton gpu play'
    },
    {
      id: 'cmd-aluminium-layout',
      group: 'System Commands',
      title: 'Workspace Window Tiling',
      subtitle: 'Cycle split 50/50, focus 66/33, and 2x2 grid layouts',
      badge: 'Command',
      command: 'aluminium-shell-layout',
      keywords: 'aluminium layout window tiling stage glass split grid'
    },
    {
      id: 'cmd-foliopin-occlusion',
      group: 'System Commands',
      title: 'FolioPin Surface Lock',
      subtitle: 'Toggle pinned surface occlusion & z-order lock',
      badge: 'Command',
      command: 'foliopin-occlusion',
      keywords: 'foliopin occlusion pin surface z-order'
    },
    {
      id: 'cmd-signpostring-telemetry',
      group: 'System Commands',
      title: 'SignpostRing Profiler',
      subtitle: 'Inspect lock-free signpost ring frame timings',
      badge: 'Command',
      command: 'signpostring-telemetry',
      keywords: 'signpostring telemetry ring buffer profiler frame timings'
    },
    {
      id: 'cmd-control-center',
      group: 'System Commands',
      title: 'Control Center',
      subtitle: 'Toggle quick system switches, theme, audio & brightness',
      badge: 'Command',
      command: 'control-center',
      keywords: 'control center quick settings wifi audio brightness theme'
    }
  ];

  var SPRINGBOARD_CATEGORIES = [
    { id: 'all', label: 'All' },
    { id: 'system', label: 'System' },
    { id: 'universal', label: 'Universal' },
    { id: 'ai', label: 'AI' },
    { id: 'gaming', label: 'Gaming' }
  ];

  var SPRINGBOARD_ECOSYSTEMS = [
    { id: 'macos', label: 'macOS' },
    { id: 'ios', label: 'iOS' },
    { id: 'windows', label: 'Windows' },
    { id: 'android', label: 'Android' },
    { id: 'linux', label: 'Linux' },
    { id: 'pwa', label: 'PWA' }
  ];

  var state = {
    activeStageId: 'terminal',
    stageStripOpen: false,
    spotlightOpen: false,
    spotlightQuery: '',
    spotlightIndex: 0,
    filteredItems: SPOTLIGHT_ITEMS.slice(),
    springboardOpen: false,
    springboardCategory: 'all',
    springboardEcosystem: '',
    springboardQuery: '',
    observer: null,
    toastTimer: null,
    stageCloseTimer: null,
    layoutCycleIndex: 0,
    folioPinEnabled: false,
    lastFocusedEl: null
  };

  function injectStyles() {
    if (document.getElementById(STYLE_ID)) {
      return;
    }
    var style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = [
      /* Stage Manager Left-Edge Strip — tucked to 10px edge handle when idle (zero overlap with open windows) */
      '.w42-stage-strip {',
      '  position: fixed;',
      '  top: 48px;',
      '  left: 0;',
      '  bottom: 92px;',
      '  width: 158px;',
      '  z-index: 9400;',
      '  display: flex;',
      '  flex-direction: column;',
      '  justify-content: center;',
      '  gap: 8px;',
      '  padding: 8px 10px 8px 10px;',
      '  pointer-events: auto;',
      '  box-sizing: border-box;',
      '  transform: translateX(-148px);',
      '  will-change: transform;',
      '  transition: transform 250ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease;',
      '  font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif);',
      '}',
      '.w42-stage-strip::after {',
      '  content: "";',
      '  position: absolute;',
      '  right: 2px;',
      '  top: 50%;',
      '  transform: translateY(-50%);',
      '  width: 4px;',
      '  height: 52px;',
      '  border-radius: 999px;',
      '  background: rgba(148, 163, 184, 0.50);',
      '  box-shadow: 0 0 10px rgba(96, 165, 250, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.24);',
      '  transition: opacity 180ms ease, transform 200ms cubic-bezier(0.22, 1, 0.36, 1);',
      '}',
      '.w42-stage-strip:hover, .w42-stage-strip:focus-within, .w42-stage-strip.is-open {',
      '  transform: translateX(0);',
      '}',
      '.w42-stage-strip:hover::after, .w42-stage-strip:focus-within::after, .w42-stage-strip.is-open::after {',
      '  opacity: 0;',
      '  transform: translateY(-50%) scaleY(0.75);',
      '}',
      '.w42-stage-strip-inner {',
      '  display: flex;',
      '  flex-direction: column;',
      '  gap: 9px;',
      '  max-height: 100%;',
      '  overflow-y: auto;',
      '  overflow-x: hidden;',
      '  scrollbar-width: none;',
      '  pointer-events: auto;',
      '  padding: 4px 2px;',
      '}',
      '.w42-stage-strip-inner::-webkit-scrollbar { display: none; }',
      '.w42-stage-card {',
      '  position: relative;',
      '  width: 100%;',
      '  border: 1px solid rgba(255, 255, 255, 0.16);',
      '  border-radius: 14px;',
      '  background: linear-gradient(155deg, rgba(24, 30, 44, 0.84), rgba(12, 16, 26, 0.78));',
      '  backdrop-filter: var(--w42-glass-blur, blur(28px) saturate(190%));',
      '  -webkit-backdrop-filter: var(--w42-glass-blur, blur(28px) saturate(190%));',
      '  color: rgba(245, 248, 255, 0.96);',
      '  padding: 7px;',
      '  text-align: left;',
      '  cursor: pointer;',
      '  box-sizing: border-box;',
      '  box-shadow: 0 10px 24px rgba(0, 0, 0, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.14);',
      '  opacity: 0.72;',
      '  transform: perspective(560px) rotateY(8deg) translateX(-6px) scale(0.95);',
      '  transform-origin: left center;',
      '  transition: transform 220ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease, border-color 160ms ease, box-shadow 180ms ease, background 160ms ease;',
      '  outline: none;',
      '}',
      '.w42-stage-strip:hover .w42-stage-card, .w42-stage-strip:focus-within .w42-stage-card, .w42-stage-strip.is-open .w42-stage-card {',
      '  opacity: 1;',
      '  transform: perspective(560px) rotateY(4deg) translateX(0) scale(0.98);',
      '}',
      '.w42-stage-strip:hover .w42-stage-card:nth-child(2), .w42-stage-strip.is-open .w42-stage-card:nth-child(2) { transition-delay: 24ms; }',
      '.w42-stage-strip:hover .w42-stage-card:nth-child(3), .w42-stage-strip.is-open .w42-stage-card:nth-child(3) { transition-delay: 48ms; }',
      '.w42-stage-strip:hover .w42-stage-card:nth-child(4), .w42-stage-strip.is-open .w42-stage-card:nth-child(4) { transition-delay: 72ms; }',
      'html[data-theme="light"] .w42-stage-card {',
      '  background: linear-gradient(155deg, rgba(255, 255, 255, 0.88), rgba(241, 245, 249, 0.84));',
      '  border-color: rgba(15, 23, 42, 0.14);',
      '  color: #0f172a;',
      '  box-shadow: 0 10px 24px rgba(15, 23, 42, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.85);',
      '}',
      'html[data-theme="oled"] .w42-stage-card {',
      '  background: rgba(4, 4, 8, 0.96);',
      '  border-color: rgba(255, 255, 255, 0.16);',
      '}',
      '.w42-stage-card:hover, .w42-stage-card:focus-visible {',
      '  transform: perspective(540px) rotateY(1deg) translateX(3px) scale(1);',
      '  border-color: var(--w42-accent-border, rgba(186, 224, 255, 0.52));',
      '  box-shadow: 0 14px 30px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.28);',
      '}',
      '.w42-stage-card:active {',
      '  transform: perspective(540px) rotateY(0deg) translateX(1px) scale(0.97);',
      '}',
      '.w42-stage-card.is-active {',
      '  transform: perspective(540px) rotateY(0deg) translateX(2px) scale(1);',
      '  border-color: var(--w42-accent, rgba(125, 211, 252, 0.92));',
      '  box-shadow: 0 0 0 1.5px var(--w42-accent-soft, rgba(96, 165, 250, 0.45)), 0 14px 32px rgba(0, 0, 0, 0.44);',
      '}',
      '.w42-stage-card.is-switching {',
      '  transform: perspective(540px) rotateY(0deg) translateX(5px) scale(1.02);',
      '}',
      '.w42-stage-card.has-running .w42-stage-title::before {',
      '  content: "";',
      '  display: inline-block;',
      '  width: 5px;',
      '  height: 5px;',
      '  margin-right: 5px;',
      '  border-radius: 50%;',
      '  background: var(--w42-accent, #38bdf8);',
      '  vertical-align: middle;',
      '}',
      '.w42-stage-preview {',
      '  position: relative;',
      '  height: 44px;',
      '  border-radius: 8px;',
      '  background: rgba(9, 12, 19, 0.78);',
      '  border: 1px solid rgba(255, 255, 255, 0.08);',
      '  margin-bottom: 6px;',
      '  padding: 6px 7px;',
      '  box-sizing: border-box;',
      '  overflow: hidden;',
      '  display: flex;',
      '  flex-direction: column;',
      '  justify-content: space-between;',
      '}',
      '.w42-stage-dots { display: flex; gap: 3px; }',
      '.w42-stage-dot { width: 4px; height: 4px; border-radius: 50%; opacity: 0.82; }',
      '.w42-stage-lines { display: flex; flex-direction: column; gap: 4px; }',
      '.w42-stage-line { height: 3px; border-radius: 99px; background: rgba(255, 255, 255, 0.22); }',
      '.w42-stage-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 4px; margin-top: 4px; }',
      '.w42-stage-cell { height: 8px; border-radius: 3px; background: rgba(167, 139, 250, 0.38); }',
      '.w42-stage-bars { display: flex; align-items: flex-end; gap: 4px; height: 22px; }',
      '.w42-stage-bar { flex: 1; border-radius: 2px 2px 0 0; background: rgba(52, 211, 153, 0.6); }',
      '.w42-stage-meta { display: flex; align-items: center; justify-content: space-between; gap: 6px; }',
      '.w42-stage-title {',
      '  font-size: 11px;',
      '  font-weight: 600;',
      '  letter-spacing: 0.01em;',
      '  white-space: nowrap;',
      '  overflow: hidden;',
      '  text-overflow: ellipsis;',
      '}',
      '.w42-stage-badge {',
      '  flex-shrink: 0;',
      '  min-width: 18px;',
      '  height: 18px;',
      '  padding: 0 5px;',
      '  border-radius: 999px;',
      '  background: rgba(148, 163, 184, 0.20);',
      '  border: 1px solid rgba(255, 255, 255, 0.16);',
      '  color: inherit;',
      '  font-size: 10px;',
      '  font-weight: 600;',
      '  line-height: 16px;',
      '  text-align: center;',
      '  box-sizing: border-box;',
      '}',
      '.w42-stage-card.is-active .w42-stage-badge {',
      '  background: var(--w42-accent-soft, rgba(96, 165, 250, 0.28));',
      '  border-color: var(--w42-accent-border, rgba(147, 197, 253, 0.65));',
      '}',
      '.w42-stage-hint {',
      '  padding: 6px 8px;',
      '  border-radius: 10px;',
      '  border: 1px solid rgba(255, 255, 255, 0.12);',
      '  background: rgba(15, 20, 30, 0.70);',
      '  backdrop-filter: var(--w42-glass-blur-subtle, blur(20px) saturate(180%));',
      '  -webkit-backdrop-filter: var(--w42-glass-blur-subtle, blur(20px) saturate(180%));',
      '  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.14);',
      '  color: rgba(241, 245, 249, 0.88);',
      '  font-size: 10.5px;',
      '  font-weight: 600;',
      '  display: flex;',
      '  align-items: center;',
      '  justify-content: space-between;',
      '  cursor: pointer;',
      '  transition: border-color 150ms ease, color 150ms ease, background 150ms ease;',
      '}',
      'html[data-theme="light"] .w42-stage-hint {',
      '  background: rgba(255, 255, 255, 0.86);',
      '  border-color: rgba(15, 23, 42, 0.14);',
      '  color: #0f172a;',
      '}',
      '.w42-stage-hint:hover {',
      '  border-color: var(--w42-accent-border, rgba(255, 255, 255, 0.32));',
      '}',
      '.w42-kbd {',
      '  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;',
      '  font-size: 10px;',
      '  padding: 1px 5px;',
      '  border-radius: 5px;',
      '  background: rgba(148, 163, 184, 0.16);',
      '  border: 1px solid rgba(148, 163, 184, 0.24);',
      '  color: inherit;',
      '}',

      /* SpringBoard Full-Glass Launcher Overlay */
      '.w42-springboard-overlay {',
      '  position: fixed;',
      '  inset: 0;',
      '  z-index: 9750;',
      '  display: flex;',
      '  align-items: center;',
      '  justify-content: center;',
      '  padding: 52px 24px 36px;',
      '  background: rgba(6, 10, 18, 0.56);',
      '  backdrop-filter: var(--w42-glass-blur, blur(28px) saturate(185%));',
      '  -webkit-backdrop-filter: var(--w42-glass-blur, blur(28px) saturate(185%));',
      '  box-sizing: border-box;',
      '  opacity: 0;',
      '  visibility: hidden;',
      '  pointer-events: none;',
      '  will-change: opacity;',
      '  transition: opacity 220ms cubic-bezier(0.22, 1, 0.36, 1), visibility 220ms ease;',
      '  font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif);',
      '}',
      '.w42-springboard-overlay.is-open {',
      '  opacity: 1;',
      '  visibility: visible;',
      '  pointer-events: auto;',
      '}',
      '.w42-springboard-panel {',
      '  width: 100%;',
      '  max-width: 780px;',
      '  max-height: min(620px, calc(100vh - 96px));',
      '  display: flex;',
      '  flex-direction: column;',
      '  border-radius: 24px;',
      '  border: 1px solid rgba(255, 255, 255, 0.18);',
      '  background: linear-gradient(180deg, rgba(22, 28, 42, 0.90), rgba(12, 16, 26, 0.90));',
      '  color: #f8fafc;',
      '  box-shadow: 0 32px 76px rgba(0, 0, 0, 0.60), inset 0 1px 0 rgba(255, 255, 255, 0.14);',
      '  overflow: hidden;',
      '  opacity: 0;',
      '  transform: translateY(14px) scale(0.965);',
      '  will-change: transform, opacity;',
      '  transition: transform 260ms cubic-bezier(0.22, 1, 0.36, 1), opacity 200ms ease;',
      '}',
      'html[data-theme="light"] .w42-springboard-panel {',
      '  background: linear-gradient(180deg, rgba(255, 255, 255, 0.94), rgba(241, 245, 249, 0.94));',
      '  border-color: rgba(15, 23, 42, 0.14);',
      '  color: #0f172a;',
      '}',
      'html[data-theme="oled"] .w42-springboard-panel {',
      '  background: #020204;',
      '  border-color: rgba(255, 255, 255, 0.18);',
      '}',
      '.w42-springboard-overlay.is-open .w42-springboard-panel {',
      '  opacity: 1;',
      '  transform: translateY(0) scale(1);',
      '}',
      '.w42-springboard-head {',
      '  display: flex;',
      '  align-items: center;',
      '  justify-content: space-between;',
      '  gap: 12px;',
      '  padding: 14px 18px;',
      '  border-bottom: 1px solid rgba(148, 163, 184, 0.16);',
      '}',
      '.w42-springboard-title {',
      '  font-size: 14px;',
      '  font-weight: 700;',
      '  letter-spacing: -0.01em;',
      '}',
      '.w42-springboard-search {',
      '  flex: 1;',
      '  max-width: 320px;',
      '  padding: 7px 12px;',
      '  border-radius: 999px;',
      '  border: 1px solid rgba(148, 163, 184, 0.24);',
      '  background: rgba(148, 163, 184, 0.12);',
      '  color: inherit;',
      '  font-size: 12.5px;',
      '  outline: none;',
      '}',
      '.w42-springboard-search:focus {',
      '  border-color: var(--w42-accent, #60a5fa);',
      '}',
      '.w42-springboard-close {',
      '  border: 1px solid rgba(148, 163, 184, 0.24);',
      '  background: rgba(148, 163, 184, 0.12);',
      '  color: inherit;',
      '  border-radius: 999px;',
      '  padding: 4px 10px;',
      '  font-size: 11px;',
      '  font-weight: 600;',
      '  cursor: pointer;',
      '}',
      '.w42-springboard-grid {',
      '  display: grid;',
      '  grid-template-columns: repeat(auto-fill, minmax(136px, 1fr));',
      '  gap: 12px;',
      '  padding: 16px 18px 20px;',
      '  overflow-y: auto;',
      '}',
      '.w42-springboard-app-card {',
      '  display: flex;',
      '  flex-direction: column;',
      '  align-items: center;',
      '  text-align: center;',
      '  gap: 8px;',
      '  padding: 14px 10px;',
      '  border-radius: 16px;',
      '  border: 1px solid rgba(148, 163, 184, 0.16);',
      '  background: rgba(148, 163, 184, 0.08);',
      '  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12);',
      '  color: inherit;',
      '  cursor: pointer;',
      '  opacity: 0;',
      '  transform: translateY(8px) scale(0.97);',
      '  transition: transform 200ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease, border-color 150ms ease, background 150ms ease, box-shadow 180ms ease;',
      '  transition-delay: calc(min(var(--sb-stagger, 0), 8) * 20ms);',
      '}',
      '.w42-springboard-overlay.is-open .w42-springboard-app-card {',
      '  opacity: 1;',
      '  transform: translateY(0) scale(1);',
      '}',
      '.w42-springboard-overlay.is-open .w42-springboard-app-card:hover, .w42-springboard-overlay.is-open .w42-springboard-app-card:focus-visible {',
      '  transition-delay: 0ms;',
      '  transform: translateY(-3px) scale(1.02);',
      '  border-color: var(--w42-accent-border, rgba(96, 165, 250, 0.55));',
      '  background: var(--w42-accent-soft, rgba(96, 165, 250, 0.16));',
      '  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.18), 0 12px 24px rgba(0, 0, 0, 0.28);',
      '  outline: none;',
      '}',
      '.w42-springboard-app-icon {',
      '  width: 46px;',
      '  height: 46px;',
      '  border-radius: 13px;',
      '  display: inline-flex;',
      '  align-items: center;',
      '  justify-content: center;',
      '  font-size: 15px;',
      '  font-weight: 700;',
      '  color: #ffffff;',
      '  box-shadow: 0 8px 18px rgba(0, 0, 0, 0.28), inset 0 1px 0 rgba(255, 255, 255, 0.24);',
      '  transition: transform 180ms cubic-bezier(0.22, 1.3, 0.36, 1);',
      '}',
      '.w42-springboard-app-card:hover .w42-springboard-app-icon, .w42-springboard-app-card:focus-visible .w42-springboard-app-icon {',
      '  transform: scale(1.07);',
      '}',
      '.w42-springboard-app-name {',
      '  font-size: 12px;',
      '  font-weight: 600;',
      '  line-height: 1.2;',
      '}',
      '.w42-springboard-app-sub {',
      '  font-size: 10px;',
      '  opacity: 0.72;',
      '  line-height: 1.25;',
      '}',

      /* Spotlight Glass Launcher Modal */
      '.w42-spotlight-overlay {',
      '  position: fixed;',
      '  inset: 0;',
      '  z-index: 9800;',
      '  display: flex;',
      '  align-items: flex-start;',
      '  justify-content: center;',
      '  padding: 12vh 16px 24px;',
      '  background: rgba(6, 10, 18, 0.48);',
      '  backdrop-filter: var(--w42-glass-blur-subtle, blur(14px) saturate(155%));',
      '  -webkit-backdrop-filter: var(--w42-glass-blur-subtle, blur(14px) saturate(155%));',
      '  box-sizing: border-box;',
      '  opacity: 0;',
      '  visibility: hidden;',
      '  pointer-events: none;',
      '  transition: opacity 180ms cubic-bezier(0.22, 1, 0.36, 1), visibility 180ms ease;',
      '  font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif);',
      '}',
      '.w42-spotlight-overlay.is-open {',
      '  opacity: 1;',
      '  visibility: visible;',
      '  pointer-events: auto;',
      '}',
      '.w42-spotlight-panel {',
      '  width: 100%;',
      '  max-width: 580px;',
      '  border-radius: 18px;',
      '  border: 1px solid rgba(255, 255, 255, 0.18);',
      '  background: linear-gradient(180deg, rgba(28, 34, 46, 0.92), rgba(16, 20, 30, 0.90));',
      '  backdrop-filter: var(--w42-glass-blur, blur(32px) saturate(190%));',
      '  -webkit-backdrop-filter: var(--w42-glass-blur, blur(32px) saturate(190%));',
      '  box-shadow: 0 28px 70px rgba(0, 0, 0, 0.56), inset 0 1px 0 rgba(255, 255, 255, 0.14);',
      '  overflow: hidden;',
      '  color: #f8fafc;',
      '  opacity: 0;',
      '  transform: translateY(-10px) scale(0.975);',
      '  transition: transform 220ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease;',
      '}',
      'html[data-theme="light"] .w42-spotlight-panel {',
      '  background: linear-gradient(180deg, rgba(255, 255, 255, 0.95), rgba(241, 245, 249, 0.95));',
      '  border-color: rgba(15, 23, 42, 0.14);',
      '  color: #0f172a;',
      '}',
      'html[data-theme="oled"] .w42-spotlight-panel {',
      '  background: #020204;',
      '  border-color: rgba(255, 255, 255, 0.18);',
      '}',
      '.w42-spotlight-overlay.is-open .w42-spotlight-panel {',
      '  opacity: 1;',
      '  transform: translateY(0) scale(1);',
      '}',
      '.w42-spotlight-header {',
      '  display: flex;',
      '  align-items: center;',
      '  gap: 10px;',
      '  padding: 14px 16px;',
      '  border-bottom: 1px solid rgba(148, 163, 184, 0.16);',
      '}',
      '.w42-spotlight-icon { width: 18px; height: 18px; flex-shrink: 0; color: rgba(148, 163, 184, 0.9); }',
      '.w42-spotlight-input {',
      '  flex: 1;',
      '  background: transparent;',
      '  border: none;',
      '  outline: none;',
      '  color: inherit;',
      '  font-size: 16px;',
      '  font-weight: 500;',
      '  font-family: inherit;',
      '}',
      '.w42-spotlight-input::placeholder { color: rgba(148, 163, 184, 0.78); }',
      '.w42-spotlight-results { max-height: 360px; overflow-y: auto; padding: 8px; }',
      '.w42-spotlight-group {',
      '  padding: 6px 10px 4px;',
      '  font-size: 10px;',
      '  font-weight: 700;',
      '  letter-spacing: 0.08em;',
      '  text-transform: uppercase;',
      '  color: rgba(148, 163, 184, 0.82);',
      '}',
      '.w42-spotlight-item {',
      '  width: 100%;',
      '  display: flex;',
      '  align-items: center;',
      '  justify-content: space-between;',
      '  gap: 12px;',
      '  padding: 9px 11px;',
      '  border: 1px solid transparent;',
      '  border-radius: 11px;',
      '  background: transparent;',
      '  color: inherit;',
      '  text-align: left;',
      '  cursor: pointer;',
      '  box-sizing: border-box;',
      '  transition: background 120ms ease, border-color 120ms ease;',
      '}',
      '.w42-spotlight-item:hover, .w42-spotlight-item.is-selected {',
      '  background: var(--w42-accent-soft, rgba(96, 165, 250, 0.22));',
      '  border-color: var(--w42-accent-border, rgba(147, 197, 253, 0.34));',
      '}',
      '.w42-spotlight-item-main { min-width: 0; display: flex; flex-direction: column; gap: 2px; }',
      '.w42-spotlight-item-title { font-size: 13px; font-weight: 600; }',
      '.w42-spotlight-item-sub {',
      '  font-size: 11px;',
      '  opacity: 0.76;',
      '  white-space: nowrap;',
      '  overflow: hidden;',
      '  text-overflow: ellipsis;',
      '}',
      '.w42-spotlight-badge {',
      '  flex-shrink: 0;',
      '  padding: 2px 7px;',
      '  border-radius: 999px;',
      '  font-size: 10px;',
      '  font-weight: 600;',
      '  background: rgba(148, 163, 184, 0.16);',
      '  border: 1px solid rgba(148, 163, 184, 0.22);',
      '  color: inherit;',
      '}',
      '.w42-spotlight-badge.is-command {',
      '  background: rgba(139, 92, 246, 0.22);',
      '  border-color: rgba(196, 181, 253, 0.42);',
      '}',
      '.w42-spotlight-empty { padding: 22px 12px; text-align: center; font-size: 13px; opacity: 0.78; }',
      '.w42-spotlight-footer {',
      '  display: flex;',
      '  align-items: center;',
      '  justify-content: space-between;',
      '  padding: 8px 14px;',
      '  border-top: 1px solid rgba(148, 163, 184, 0.14);',
      '  font-size: 11px;',
      '  opacity: 0.8;',
      '}',

      /* Eco-2G Zero-Blur support across Stage Manager, Spotlight, and SpringBoard */
      'html[data-perf="fast"] .w42-stage-card,',
      'html[data-perf="fast"] .w42-stage-hint,',
      'html[data-perf="fast"] .w42-spotlight-overlay,',
      'html[data-perf="fast"] .w42-spotlight-panel,',
      'html[data-perf="fast"] .w42-springboard-overlay {',
      '  backdrop-filter: none !important;',
      '  -webkit-backdrop-filter: none !important;',
      '}',

      /* SpringBoard Category Pill Indicators */
      '.w42-sb-pills {',
      '  display: flex;',
      '  flex-wrap: wrap;',
      '  align-items: center;',
      '  gap: 6px;',
      '  padding: 8px 14px;',
      '  margin: 0;',
      '  border-bottom: 1px solid rgba(148, 163, 184, 0.14);',
      '  box-sizing: border-box;',
      '}',
      '.w42-sb-pill {',
      '  appearance: none;',
      '  border: 1px solid rgba(148, 163, 184, 0.22);',
      '  background: rgba(148, 163, 184, 0.10);',
      '  color: inherit;',
      '  border-radius: 999px;',
      '  padding: 4px 11px;',
      '  font-size: 11px;',
      '  font-weight: 600;',
      '  letter-spacing: 0.01em;',
      '  cursor: pointer;',
      '  transition: background 150ms ease, border-color 150ms ease, transform 150ms ease;',
      '}',
      '.w42-sb-pill:hover { background: rgba(148, 163, 184, 0.20); }',
      '.w42-sb-pill:active { transform: scale(0.95); }',
      '.w42-sb-pill.is-active {',
      '  background: var(--w42-accent, #2563eb);',
      '  border-color: var(--w42-accent, #2563eb);',
      '  color: #ffffff;',
      '}',
      '.w42-sb-eco-row {',
      '  display: flex;',
      '  flex-wrap: wrap;',
      '  align-items: center;',
      '  gap: 5px;',
      '  width: 100%;',
      '  margin-top: 4px;',
      '  padding-top: 6px;',
      '  border-top: 1px solid rgba(148, 163, 184, 0.10);',
      '}',
      '.w42-sb-eco-chip {',
      '  appearance: none;',
      '  border: 1px solid rgba(148, 163, 184, 0.20);',
      '  background: rgba(148, 163, 184, 0.08);',
      '  color: inherit;',
      '  border-radius: 999px;',
      '  padding: 2px 9px;',
      '  font-size: 10px;',
      '  font-weight: 600;',
      '  letter-spacing: 0.02em;',
      '  cursor: pointer;',
      '  transition: background 140ms ease, border-color 140ms ease;',
      '}',
      '.w42-sb-eco-chip:hover { background: rgba(148, 163, 184, 0.18); }',
      '.w42-sb-eco-chip.is-active {',
      '  background: var(--w42-accent-soft, rgba(56, 189, 248, 0.24));',
      '  border-color: var(--w42-accent-border, rgba(125, 211, 252, 0.72));',
      '}',
      '.w42-sb-tile-match {',
      '  transition: opacity 180ms ease, transform 180ms ease, filter 180ms ease;',
      '}',
      '.w42-sb-tile-dim {',
      '  opacity: 0.22 !important;',
      '  transform: scale(0.96);',
      '  filter: saturate(0.45);',
      '}',
      '.w42-sb-tile-hidden { display: none !important; }',

      /* Subtle non-overlapping command feedback toast */
      '.w42-stage-toast {',
      '  position: fixed;',
      '  top: 46px;',
      '  right: 16px;',
      '  z-index: 9700;',
      '  padding: 7px 12px;',
      '  border-radius: 999px;',
      '  border: 1px solid rgba(255, 255, 255, 0.18);',
      '  background: rgba(16, 22, 34, 0.88);',
      '  backdrop-filter: var(--w42-glass-blur-subtle, blur(20px) saturate(180%));',
      '  -webkit-backdrop-filter: var(--w42-glass-blur-subtle, blur(20px) saturate(180%));',
      '  color: #f8fafc;',
      '  font-size: 11px;',
      '  font-weight: 500;',
      '  box-shadow: 0 10px 26px rgba(0, 0, 0, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.14);',
      '  opacity: 0;',
      '  pointer-events: none;',
      '  transform: translateY(-6px);',
      '  transition: opacity 180ms ease, transform 180ms ease;',
      '}',
      '.w42-stage-toast.is-visible { opacity: 1; transform: translateY(0); }',
      '@media (max-width: 680px) {',
      '  .w42-stage-strip { width: 120px; transform: translateX(-110px); }',
      '  .w42-stage-preview { height: 34px; }',
      '}',
      '@media (prefers-reduced-motion: reduce) {',
      '  .w42-stage-strip, .w42-stage-card, .w42-spotlight-overlay, .w42-spotlight-panel, .w42-springboard-overlay, .w42-springboard-panel, .w42-springboard-app-card, .w42-springboard-app-icon, .w42-sb-pill, .w42-sb-eco-chip, .w42-stage-toast {',
      '    transition: none !important;',
      '    transition-delay: 0ms !important;',
      '  }',
      '}'
    ].join('\n');

    var styleHost = document.head || document.documentElement;
    if (styleHost) styleHost.appendChild(style);
  }

  function safeFocus(el) {
    if (!el || typeof el.focus !== 'function' || el.isConnected === false) return;
    try { el.focus({ preventScroll: true }); } catch (_e) { try { el.focus(); } catch (_e2) {} }
  }
  function scheduleFocus(el, isStillOpen) {
    var run = function () { if (isStillOpen()) safeFocus(el); };
    if (typeof global.requestAnimationFrame === 'function') global.requestAnimationFrame(run);
    else global.setTimeout(run, 0);
  }
  function captureLastFocus() {
    var a = document.activeElement;
    if (a && a !== document.body && a.nodeType === 1 &&
        (!a.closest || (!a.closest('#' + SPOTLIGHT_ID) && !a.closest('#' + SPRINGBOARD_OVERLAY_ID)))) state.lastFocusedEl = a;
  }
  function restoreLastFocus() { var prev = state.lastFocusedEl; state.lastFocusedEl = null; safeFocus(prev); }
  function blurIfInside(c) {
    var a = document.activeElement;
    if (c && a && c.contains(a) && typeof a.blur === 'function') { a.blur(); return true; }
    return false;
  }

  function normalizeText(value) {
    return String(value || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
  }

  function matchesAnyAlias(text, aliases) {
    var norm = normalizeText(text);
    if (!norm) return false;
    for (var i = 0; i < aliases.length; i++) {
      var alias = normalizeText(aliases[i]);
      if (alias && norm.indexOf(alias) !== -1) {
        return true;
      }
    }
    return false;
  }

  function showToast(message) {
    var toast = document.getElementById(TOAST_ID);
    if (!toast) {
      toast = document.createElement('div');
      toast.id = TOAST_ID;
      toast.className = 'w42-stage-toast';
      toast.setAttribute('role', 'status');
      toast.setAttribute('aria-live', 'polite');
      var toastHost = document.getElementById('desktop') || document.body;
      if (!toastHost) return;
      toastHost.appendChild(toast);
    }
    toast.textContent = message;
    toast.classList.add('is-visible');
    if (state.toastTimer) {
      global.clearTimeout(state.toastTimer);
    }
    state.toastTimer = global.setTimeout(function () {
      toast.classList.remove('is-visible');
    }, 2200);
  }

  function getAppAliases(appId) {
    for (var i = 0; i < STAGE_ITEMS.length; i++) {
      if (STAGE_ITEMS[i].id === appId) {
        return STAGE_ITEMS[i].aliases;
      }
    }
    if (appId === 'settings') return ['settings', 'preferences', 'config'];
    if (appId === 'gaming') return ['gaming', 'games', 'game-hub', 'vulkan'];
    if (appId === 'services') return ['services', 'daemons', 'service'];
    return [appId];
  }

  function getWindowElements() {
    var layer = document.getElementById('window-layer');
    if (!layer) return [];
    var nodes = layer.children;
    var result = [];
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      if (el && el.nodeType === 1 && !el.hidden) {
        result.push(el);
      }
    }
    return result;
  }

  function describeElement(el) {
    if (!el || el.nodeType !== 1) return '';
    var parts = [
      el.id || '',
      typeof el.className === 'string' ? el.className : (el.getAttribute('class') || ''),
      el.getAttribute('data-app') || '',
      el.getAttribute('data-app-id') || '',
      el.getAttribute('data-window-id') || '',
      el.getAttribute('data-launch') || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('title') || ''
    ];
    var header = el.querySelector('.window-title, .kira-window-title, header, h1, h2, h3');
    if (header && header.textContent) {
      parts.push(header.textContent);
    }
    return parts.join(' ');
  }

  function findWindowsForApp(appId) {
    var aliases = getAppAliases(appId);
    var windows = getWindowElements();
    var matched = [];
    for (var i = 0; i < windows.length; i++) {
      if (matchesAnyAlias(describeElement(windows[i]), aliases)) {
        matched.push(windows[i]);
      }
    }
    return matched;
  }

  function triggerExistingApp(appId) {
    var aliases = getAppAliases(appId);

    // 0. Prefer KiraWM native focus/open when available
    var wm = global.KiraWM;
    if (wm && typeof wm.focusWindow === 'function') {
      if (wm.windows && wm.windows.has && wm.windows.has(appId)) {
        wm.focusWindow(appId);
        return true;
      }
      if (wm.apps && wm.apps.has && wm.apps.has(appId) && typeof wm.open === 'function') {
        wm.open(appId);
        return true;
      }
    }

    // 1. Focus an existing open window if present
    var matchedWindows = findWindowsForApp(appId);
    if (matchedWindows.length > 0) {
      var win = matchedWindows[0];
      try {
        win.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true }));
        win.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
        if (typeof win.focus === 'function') win.focus();
      } catch (_err) {
        // Ignore synthetic event errors
      }
      return true;
    }

    // 2. Click a matching dock or desktop trigger button if present
    var candidates = document.querySelectorAll(
      '#dock-wrap button, #dock-wrap [role="button"], [data-app], [data-app-id], [data-launch]'
    );
    for (var i = 0; i < candidates.length; i++) {
      var btn = candidates[i];
      if (
        btn.closest &&
        (btn.closest('#' + STAGE_STRIP_ID) ||
          btn.closest('#' + SPOTLIGHT_ID) ||
          btn.closest('#' + SPRINGBOARD_OVERLAY_ID))
      ) {
        continue;
      }
      var text = describeElement(btn) + ' ' + (btn.textContent || '');
      if (matchesAnyAlias(text, aliases)) {
        try {
          btn.click();
        } catch (_clickErr) {
          // Ignore detached element errors
        }
        return true;
      }
    }

    return false;
  }

  function buildPreviewMarkup(item) {
    if (item.previewType === 'terminal') {
      return (
        '<div class="w42-stage-dots">' +
          '<span class="w42-stage-dot" style="background:#f87171"></span>' +
          '<span class="w42-stage-dot" style="background:#fbbf24"></span>' +
          '<span class="w42-stage-dot" style="background:#34d399"></span>' +
        '</div>' +
        '<div class="w42-stage-lines">' +
          '<span class="w42-stage-line" style="width:74%;background:' + item.accent + ';opacity:0.78"></span>' +
          '<span class="w42-stage-line" style="width:52%"></span>' +
          '<span class="w42-stage-line" style="width:86%"></span>' +
        '</div>'
      );
    }
    if (item.previewType === 'files') {
      return (
        '<div class="w42-stage-dots">' +
          '<span class="w42-stage-dot" style="background:#60a5fa"></span>' +
          '<span class="w42-stage-dot" style="background:rgba(255,255,255,0.35)"></span>' +
        '</div>' +
        '<div class="w42-stage-grid">' +
          '<span class="w42-stage-cell" style="background:rgba(96,165,250,0.48)"></span>' +
          '<span class="w42-stage-cell" style="background:rgba(96,165,250,0.34)"></span>' +
          '<span class="w42-stage-cell" style="background:rgba(96,165,250,0.48)"></span>' +
          '<span class="w42-stage-cell" style="background:rgba(96,165,250,0.28)"></span>' +
        '</div>'
      );
    }
    if (item.previewType === 'monitor') {
      return (
        '<div class="w42-stage-dots">' +
          '<span class="w42-stage-dot" style="background:#34d399"></span>' +
          '<span class="w42-stage-dot" style="background:rgba(255,255,255,0.3)"></span>' +
        '</div>' +
        '<div class="w42-stage-bars">' +
          '<span class="w42-stage-bar" style="height:45%"></span>' +
          '<span class="w42-stage-bar" style="height:78%"></span>' +
          '<span class="w42-stage-bar" style="height:56%"></span>' +
          '<span class="w42-stage-bar" style="height:92%"></span>' +
          '<span class="w42-stage-bar" style="height:64%"></span>' +
        '</div>'
      );
    }
    return (
      '<div class="w42-stage-dots">' +
        '<span class="w42-stage-dot" style="background:#a78bfa"></span>' +
        '<span class="w42-stage-dot" style="background:#38bdf8"></span>' +
        '<span class="w42-stage-dot" style="background:#f472b6"></span>' +
      '</div>' +
      '<div class="w42-stage-grid">' +
        '<span class="w42-stage-cell"></span>' +
        '<span class="w42-stage-cell" style="background:rgba(56,189,248,0.42)"></span>' +
        '<span class="w42-stage-cell" style="background:rgba(244,114,182,0.42)"></span>' +
        '<span class="w42-stage-cell" style="background:rgba(52,211,153,0.42)"></span>' +
      '</div>'
    );
  }

  function setStageStripOpen(open) {
    if (state.stageCloseTimer) {
      global.clearTimeout(state.stageCloseTimer);
      state.stageCloseTimer = null;
    }
    state.stageStripOpen = Boolean(open);
    var strip = document.getElementById(STAGE_STRIP_ID);
    if (strip) {
      strip.classList.toggle('is-open', state.stageStripOpen);
    }
  }

  function selectStage(stageId, options) {
    var opts = options || {};
    state.activeStageId = stageId;

    var strip = document.getElementById(STAGE_STRIP_ID);
    if (strip) {
      var cards = strip.querySelectorAll('.w42-stage-card');
      for (var i = 0; i < cards.length; i++) {
        var card = cards[i];
        var isActive = card.getAttribute('data-stage-id') === stageId;
        card.classList.toggle('is-active', isActive);
        card.setAttribute('aria-pressed', isActive ? 'true' : 'false');
        if (isActive && !opts.silent) {
          card.classList.add('is-switching');
          (function (el) {
            global.setTimeout(function () {
              el.classList.remove('is-switching');
            }, 220);
          })(card);
        }
      }
      setStageStripOpen(false);
      if (!opts.silent) blurIfInside(strip);
    }

    var triggered = false;
    if (!opts.silent) {
      triggered = triggerExistingApp(stageId);
      document.dispatchEvent(
        new CustomEvent('kira:stage-select', {
          detail: { stageId: stageId, triggeredExisting: triggered }
        })
      );
    }

    refreshWindowCounts();
    enhanceSpringboardViews();
    return triggered;
  }

  function refreshWindowCounts() {
    var strip = document.getElementById(STAGE_STRIP_ID);
    if (!strip) return;
    var wm = global.KiraWM;
    var activeWmId = wm && wm.activeId ? wm.activeId : null;
    for (var i = 0; i < STAGE_ITEMS.length; i++) {
      var item = STAGE_ITEMS[i];
      var count = findWindowsForApp(item.id).length;
      if (count === 0 && wm && wm.windows && wm.windows.has && wm.windows.has(item.id)) {
        var rec = wm.windows.get(item.id);
        if (rec && rec.visible && !rec.minimized) {
          count = 1;
        }
      }
      var badge = strip.querySelector('[data-stage-badge="' + item.id + '"]');
      if (badge) {
        badge.textContent = String(count);
        badge.setAttribute('aria-label', count + ' open windows');
      }
      var card = strip.querySelector('[data-stage-id="' + item.id + '"]');
      if (card) {
        card.classList.toggle('has-running', count > 0);
        if (activeWmId) {
          var isActive = activeWmId === item.id;
          card.classList.toggle('is-active', isActive);
          card.setAttribute('aria-pressed', isActive ? 'true' : 'false');
        }
      }
    }
  }

  function mountStageStrip() {
    if (document.getElementById(STAGE_STRIP_ID)) {
      refreshWindowCounts();
      return;
    }

    var host = document.getElementById('desktop') || document.body;
    if (!host) return;

    var strip = document.createElement('aside');
    strip.id = STAGE_STRIP_ID;
    strip.className = 'w42-stage-strip';
    strip.setAttribute('role', 'complementary');
    strip.setAttribute('aria-label', 'Stage Manager');

    var inner = document.createElement('div');
    inner.className = 'w42-stage-strip-inner';

    for (var i = 0; i < STAGE_ITEMS.length; i++) {
      (function (item) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'w42-stage-card' + (item.id === state.activeStageId ? ' is-active' : '');
        btn.setAttribute('data-stage-id', item.id);
        btn.setAttribute('aria-pressed', item.id === state.activeStageId ? 'true' : 'false');
        btn.setAttribute('aria-label', 'Switch stage to ' + item.label);

        btn.innerHTML =
          '<div class="w42-stage-preview" aria-hidden="true">' +
            buildPreviewMarkup(item) +
          '</div>' +
          '<div class="w42-stage-meta">' +
            '<span class="w42-stage-title">' + item.label + '</span>' +
            '<span class="w42-stage-badge" data-stage-badge="' + item.id + '">0</span>' +
          '</div>';

        btn.addEventListener('click', function () {
          selectStage(item.id);
        });

        inner.appendChild(btn);
      })(STAGE_ITEMS[i]);
    }

    var sbBtn = document.createElement('button');
    sbBtn.type = 'button';
    sbBtn.className = 'w42-stage-hint';
    sbBtn.setAttribute('aria-label', 'Open SpringBoard Launcher');
    sbBtn.innerHTML = '<span>SpringBoard</span><span class="w42-kbd">Alt+A</span>';
    sbBtn.addEventListener('click', function () {
      openSpringboard();
    });
    inner.appendChild(sbBtn);

    var hintBtn = document.createElement('button');
    hintBtn.type = 'button';
    hintBtn.className = 'w42-stage-hint';
    hintBtn.setAttribute('aria-label', 'Open Spotlight Launcher');
    hintBtn.innerHTML = '<span>Spotlight</span><span class="w42-kbd">Ctrl+K</span>';
    hintBtn.addEventListener('click', function () {
      openSpotlight();
    });
    inner.appendChild(hintBtn);

    strip.addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Home' && e.key !== 'End') return;
      var items = strip.querySelectorAll('.w42-stage-card, .w42-stage-hint');
      if (!items.length) return;
      var idx = Array.prototype.indexOf.call(items, document.activeElement);
      var next = e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1
        : (idx + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
      e.preventDefault();
      safeFocus(items[next]);
    });
    strip.addEventListener('pointerenter', function () {
      setStageStripOpen(true);
    });
    strip.addEventListener('pointerleave', function () {
      if (state.stageCloseTimer) global.clearTimeout(state.stageCloseTimer);
      state.stageCloseTimer = global.setTimeout(function () {
        state.stageCloseTimer = null;
        if (!strip.matches(':hover') && !strip.contains(document.activeElement)) {
          setStageStripOpen(false);
        }
      }, 140);
    });
    strip.appendChild(inner);
    host.appendChild(strip);
    refreshWindowCounts();
  }

  /* SpringBoard Full-Glass Launcher Overlay */
  function renderSpringboardGrid() {
    var grid = document.getElementById(SPRINGBOARD_GRID_ID);
    if (!grid) return;

    var q = normalizeText(state.springboardQuery);
    var matches = [];
    for (var i = 0; i < SPRINGBOARD_APPS.length; i++) {
      var app = SPRINGBOARD_APPS[i];
      var catOk = state.springboardCategory === 'all' || app.category === state.springboardCategory;
      var ecoOk = !state.springboardEcosystem || app.ecosystem === state.springboardEcosystem;
      var qOk = !q || normalizeText(app.title + ' ' + app.subtitle + ' ' + app.category + ' ' + app.ecosystem).indexOf(q) !== -1;
      if (catOk && ecoOk && qOk) {
        matches.push(app);
      }
    }

    grid.innerHTML = '';
    if (matches.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'w42-spotlight-empty';
      empty.style.gridColumn = '1 / -1';
      empty.textContent = 'No matching KiraOS apps.';
      grid.appendChild(empty);
      return;
    }

    for (var j = 0; j < matches.length; j++) {
      (function (app, idx) {
        var card = document.createElement('button');
        card.type = 'button';
        card.className = 'w42-springboard-app-card';
        card.style.setProperty('--sb-stagger', String(idx));
        card.setAttribute('data-springboard-app', app.id);
        card.innerHTML =
          '<span class="w42-springboard-app-icon" style="background:' + app.gradient + '" aria-hidden="true">' + app.glyph + '</span>' +
          '<span class="w42-springboard-app-name">' + app.title + '</span>' +
          '<span class="w42-springboard-app-sub">' + app.subtitle + '</span>';

        card.addEventListener('click', function () {
          closeSpringboard({ skipRestoreFocus: true });
          var opened = triggerExistingApp(app.id);
          if (!opened) {
            triggerExistingApp('apphub');
          }
          showToast('Opened ' + app.title);
        });

        grid.appendChild(card);
      })(matches[j], j);
    }
  }

  function mountSpringboardOverlay() {
    if (document.getElementById(SPRINGBOARD_OVERLAY_ID)) return;
    var host = document.getElementById('desktop') || document.body;
    if (!host) return;

    var overlay = document.createElement('div');
    overlay.id = SPRINGBOARD_OVERLAY_ID;
    overlay.className = 'w42-springboard-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-hidden', 'true');
    overlay.setAttribute('aria-label', 'SpringBoard App Launcher');

    var panel = document.createElement('div');
    panel.className = 'w42-springboard-panel';
    panel.setAttribute('role', 'document');

    var head = document.createElement('div');
    head.className = 'w42-springboard-head';
    head.innerHTML =
      '<span class="w42-springboard-title">SpringBoard</span>' +
      '<input id="' + SPRINGBOARD_SEARCH_ID + '" class="w42-springboard-search" type="search" autocomplete="off" spellcheck="false" placeholder="Filter apps..." aria-label="Filter SpringBoard apps" />' +
      '<button type="button" class="w42-springboard-close" id="w42-springboard-close-btn">Esc</button>';

    var bar = document.createElement('div');
    bar.className = 'w42-sb-pills';
    bar.setAttribute('role', 'tablist');
    bar.setAttribute('aria-label', 'SpringBoard Categories');

    for (var i = 0; i < SPRINGBOARD_CATEGORIES.length; i++) {
      (function (cat) {
        var pill = document.createElement('button');
        pill.type = 'button';
        pill.className = 'w42-sb-pill' + (cat.id === 'all' ? ' is-active' : '');
        pill.setAttribute('role', 'tab');
        pill.setAttribute('aria-selected', cat.id === 'all' ? 'true' : 'false');
        pill.setAttribute('data-sb-overlay-cat', cat.id);
        pill.textContent = cat.label;
        pill.addEventListener('click', function () {
          state.springboardCategory = cat.id;
          var siblings = bar.querySelectorAll('[data-sb-overlay-cat]');
          for (var s = 0; s < siblings.length; s++) {
            var active = siblings[s] === pill;
            siblings[s].classList.toggle('is-active', active);
            siblings[s].setAttribute('aria-selected', active ? 'true' : 'false');
          }
          renderSpringboardGrid();
        });
        bar.appendChild(pill);
      })(SPRINGBOARD_CATEGORIES[i]);
    }

    var ecoRow = document.createElement('div');
    ecoRow.className = 'w42-sb-eco-row';
    ecoRow.setAttribute('role', 'group');
    ecoRow.setAttribute('aria-label', 'Ecosystem Runtime Filter');

    for (var eIdx = 0; eIdx < SPRINGBOARD_ECOSYSTEMS.length; eIdx++) {
      (function (eco) {
        var chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'w42-sb-eco-chip';
        chip.setAttribute('data-sb-overlay-eco', eco.id);
        chip.setAttribute('aria-pressed', 'false');
        chip.textContent = eco.label;
        chip.addEventListener('click', function () {
          state.springboardEcosystem = state.springboardEcosystem === eco.id ? '' : eco.id;
          var chips = ecoRow.querySelectorAll('[data-sb-overlay-eco]');
          for (var c = 0; c < chips.length; c++) {
            var active = chips[c].getAttribute('data-sb-overlay-eco') === state.springboardEcosystem;
            chips[c].classList.toggle('is-active', active);
            chips[c].setAttribute('aria-pressed', active ? 'true' : 'false');
          }
          renderSpringboardGrid();
        });
        ecoRow.appendChild(chip);
      })(SPRINGBOARD_ECOSYSTEMS[eIdx]);
    }
    bar.appendChild(ecoRow);

    var grid = document.createElement('div');
    grid.id = SPRINGBOARD_GRID_ID;
    grid.className = 'w42-springboard-grid';

    panel.appendChild(head);
    panel.appendChild(bar);
    panel.appendChild(grid);
    overlay.appendChild(panel);
    host.appendChild(overlay);

    overlay.addEventListener('click', function (e) {
      if (e.target === overlay) {
        closeSpringboard();
      }
    });

    var closeBtn = head.querySelector('#w42-springboard-close-btn');
    if (closeBtn) {
      closeBtn.addEventListener('click', closeSpringboard);
    }

    var searchInput = document.getElementById(SPRINGBOARD_SEARCH_ID);
    if (searchInput) {
      searchInput.addEventListener('input', function () {
        state.springboardQuery = searchInput.value;
        renderSpringboardGrid();
      });
      searchInput.addEventListener('keydown', function (e) {
        var first = grid.querySelector('.w42-springboard-app-card');
        if (e.key === 'ArrowDown' && first) { e.preventDefault(); safeFocus(first); }
        else if (e.key === 'Enter' && first) { e.preventDefault(); first.click(); }
      });
    }
    grid.addEventListener('keydown', function (e) {
      if (!/^(ArrowLeft|ArrowRight|ArrowUp|ArrowDown|Home|End)$/.test(e.key)) return;
      var cards = grid.querySelectorAll('.w42-springboard-app-card');
      if (!cards.length) return;
      var idx = Array.prototype.indexOf.call(cards, document.activeElement);
      if (idx === -1) return;
      e.preventDefault();
      if (e.key === 'ArrowUp' && idx === 0 && searchInput) { safeFocus(searchInput); return; }
      var step = (e.key === 'ArrowRight' || e.key === 'ArrowDown') ? 1 : -1;
      var next = e.key === 'Home' ? 0 : e.key === 'End' ? cards.length - 1 : (idx + step + cards.length) % cards.length;
      safeFocus(cards[next]);
    });

    renderSpringboardGrid();
  }

  function openSpringboard() {
    var overlay = document.getElementById(SPRINGBOARD_OVERLAY_ID);
    if (!overlay) {
      mountSpringboardOverlay();
      overlay = document.getElementById(SPRINGBOARD_OVERLAY_ID);
    }
    if (!overlay) return;

    if (state.spotlightOpen) closeSpotlight({ skipRestoreFocus: true });
    captureLastFocus();
    setStageStripOpen(false);
    state.springboardOpen = true;
    state.springboardQuery = '';
    overlay.classList.add('is-open');
    overlay.setAttribute('aria-hidden', 'false');

    var input = document.getElementById(SPRINGBOARD_SEARCH_ID);
    if (input) {
      input.value = '';
      renderSpringboardGrid();
      scheduleFocus(input, function () { return state.springboardOpen; });
    }
  }

  function closeSpringboard(options) {
    var overlay = document.getElementById(SPRINGBOARD_OVERLAY_ID);
    if (!overlay) return;
    state.springboardOpen = false;
    overlay.classList.remove('is-open');
    overlay.setAttribute('aria-hidden', 'true');
    if (!(options && options.skipRestoreFocus)) restoreLastFocus();
  }

  function toggleSpringboard() {
    if (state.springboardOpen) {
      closeSpringboard();
    } else {
      openSpringboard();
    }
  }

  /* Spotlight Launcher */
  function filterSpotlightItems(query) {
    var q = normalizeText(query);
    if (!q) return SPOTLIGHT_ITEMS.slice();
    var tokens = q.split(' ');
    var out = [];
    for (var i = 0; i < SPOTLIGHT_ITEMS.length; i++) {
      var item = SPOTLIGHT_ITEMS[i];
      var haystack = normalizeText(item.title + ' ' + item.subtitle + ' ' + item.group + ' ' + item.keywords);
      var allMatch = true;
      for (var t = 0; t < tokens.length; t++) {
        if (tokens[t] && haystack.indexOf(tokens[t]) === -1) {
          allMatch = false;
          break;
        }
      }
      if (allMatch) out.push(item);
    }
    return out;
  }

  function executeSpotlightItem(item) {
    if (!item) return;
    closeSpotlight({ skipRestoreFocus: true });

    if (item.targetApp) {
      var isStageApp = false;
      for (var i = 0; i < STAGE_ITEMS.length; i++) {
        if (STAGE_ITEMS[i].id === item.targetApp) {
          isStageApp = true;
          break;
        }
      }
      if (isStageApp) {
        selectStage(item.targetApp);
      } else {
        triggerExistingApp(item.targetApp);
      }
      showToast('Launched ' + item.title);
      return;
    }

    if (item.command === 'open-springboard') {
      openSpringboard();
      return;
    }

    if (item.command === 'control-center') {
      if (global.KiraW42IslandControl && global.KiraW42IslandControl.controlCenter) {
        var ccApi = global.KiraW42IslandControl.controlCenter;
        ccApi.setOpen(!ccApi.isOpen());
      } else {
        var cc = document.getElementById('w42-control-center') || document.getElementById('control-center');
        if (cc) {
          cc.classList.toggle('is-open');
          cc.classList.toggle('open');
        }
      }
      showToast('Control Center toggled');
    } else if (item.command === 'aluminium-shell-layout') {
      var modes = [
        { label: 'Split 50/50', preset: 'split-50-50' },
        { label: 'Focus 66/33', preset: 'focus-66-33' },
        { label: '2x2 Grid', preset: 'grid-2x2' }
      ];
      var entry = modes[state.layoutCycleIndex % modes.length];
      state.layoutCycleIndex += 1;
      var wm = global.KiraWM;
      if (wm) {
        if (entry.preset === 'grid-2x2' && typeof wm.tileWorkspaceGrid === 'function') {
          wm.tileWorkspaceGrid();
        } else if (typeof wm.snapWindowToLayout === 'function' && wm.activeId) {
          wm.snapWindowToLayout(wm.activeId, entry.preset, 0);
        }
      }
      showToast('Workspace Layout: ' + entry.label);
    } else if (item.command === 'foliopin-occlusion') {
      state.folioPinEnabled = !state.folioPinEnabled;
      showToast('FolioPin Surface Lock: ' + (state.folioPinEnabled ? 'Active' : 'Standby'));
    } else if (item.command === 'signpostring-telemetry') {
      selectStage('monitor');
      showToast('SignpostRing Profiler ready');
    }

    document.dispatchEvent(
      new CustomEvent('kira:shell-command', {
        detail: { command: item.command, title: item.title }
      })
    );
  }

  function renderSpotlightResults() {
    var listEl = document.getElementById(SPOTLIGHT_LIST_ID);
    if (!listEl) return;
    var items = state.filteredItems;
    if (state.spotlightIndex >= items.length) state.spotlightIndex = 0;
    if (state.spotlightIndex < 0) state.spotlightIndex = items.length > 0 ? items.length - 1 : 0;

    listEl.innerHTML = '';

    if (items.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'w42-spotlight-empty';
      empty.textContent = 'No matching KiraOS apps or system commands.';
      listEl.appendChild(empty);
      return;
    }

    var lastGroup = '';
    for (var i = 0; i < items.length; i++) {
      (function (item, idx) {
        if (item.group !== lastGroup) {
          lastGroup = item.group;
          var groupEl = document.createElement('div');
          groupEl.className = 'w42-spotlight-group';
          groupEl.textContent = item.group;
          listEl.appendChild(groupEl);
        }

        var row = document.createElement('button');
        row.type = 'button';
        row.className = 'w42-spotlight-item' + (idx === state.spotlightIndex ? ' is-selected' : '');
        row.setAttribute('role', 'option');
        row.setAttribute('aria-selected', idx === state.spotlightIndex ? 'true' : 'false');
        row.setAttribute('data-spotlight-index', String(idx));

        var badgeClass = 'w42-spotlight-badge' + (item.badge === 'Command' ? ' is-command' : '');
        row.innerHTML =
          '<span class="w42-spotlight-item-main">' +
            '<span class="w42-spotlight-item-title">' + item.title + '</span>' +
            '<span class="w42-spotlight-item-sub">' + item.subtitle + '</span>' +
          '</span>' +
          '<span class="' + badgeClass + '">' + item.badge + '</span>';

        row.addEventListener('mouseenter', function () {
          state.spotlightIndex = idx;
          updateSpotlightSelection();
        });
        row.addEventListener('click', function () {
          executeSpotlightItem(item);
        });

        listEl.appendChild(row);
      })(items[i], i);
    }
  }

  function updateSpotlightSelection() {
    var listEl = document.getElementById(SPOTLIGHT_LIST_ID);
    if (!listEl) return;
    var rows = listEl.querySelectorAll('.w42-spotlight-item');
    for (var i = 0; i < rows.length; i++) {
      var isSelected = i === state.spotlightIndex;
      rows[i].classList.toggle('is-selected', isSelected);
      rows[i].setAttribute('aria-selected', isSelected ? 'true' : 'false');
      if (isSelected && typeof rows[i].scrollIntoView === 'function') {
        rows[i].scrollIntoView({ block: 'nearest' });
      }
    }
  }

  function openSpotlight() {
    var overlay = document.getElementById(SPOTLIGHT_ID);
    if (!overlay) {
      mountSpotlight();
      overlay = document.getElementById(SPOTLIGHT_ID);
    }
    if (!overlay) return;

    if (state.springboardOpen) closeSpringboard({ skipRestoreFocus: true });
    captureLastFocus();
    state.spotlightOpen = true;
    state.spotlightQuery = '';
    state.spotlightIndex = 0;
    state.filteredItems = SPOTLIGHT_ITEMS.slice();

    overlay.classList.add('is-open');
    overlay.setAttribute('aria-hidden', 'false');

    var input = document.getElementById(SPOTLIGHT_INPUT_ID);
    if (input) {
      input.value = '';
      renderSpotlightResults();
      scheduleFocus(input, function () { return state.spotlightOpen; });
    }
  }

  function closeSpotlight(options) {
    var overlay = document.getElementById(SPOTLIGHT_ID);
    if (!overlay) return;
    state.spotlightOpen = false;
    overlay.classList.remove('is-open');
    overlay.setAttribute('aria-hidden', 'true');
    if (!(options && options.skipRestoreFocus)) restoreLastFocus();
  }

  function toggleSpotlight() {
    if (state.spotlightOpen) {
      closeSpotlight();
    } else {
      openSpotlight();
    }
  }

  function mountSpotlight() {
    if (document.getElementById(SPOTLIGHT_ID)) return;

    var host = document.getElementById('desktop') || document.body;
    if (!host) return;

    var overlay = document.createElement('div');
    overlay.id = SPOTLIGHT_ID;
    overlay.className = 'w42-spotlight-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-hidden', 'true');
    overlay.setAttribute('aria-label', 'KiraOS Spotlight Launcher');

    overlay.innerHTML =
      '<div class="w42-spotlight-panel" role="document">' +
        '<div class="w42-spotlight-header">' +
          '<svg class="w42-spotlight-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">' +
            '<circle cx="11" cy="11" r="7"></circle>' +
            '<path d="M20 20l-3.5-3.5"></path>' +
          '</svg>' +
          '<input id="' + SPOTLIGHT_INPUT_ID + '" class="w42-spotlight-input" type="text" autocomplete="off" spellcheck="false" placeholder="Search KiraOS apps &amp; system commands..." aria-label="Spotlight search" />' +
          '<span class="w42-kbd">Esc</span>' +
        '</div>' +
        '<div id="' + SPOTLIGHT_LIST_ID + '" class="w42-spotlight-results" role="listbox" aria-label="Spotlight results"></div>' +
        '<div class="w42-spotlight-footer">' +
          '<span>KiraOS Spotlight</span>' +
          '<span><span class="w42-kbd">↑↓</span> Navigate · <span class="w42-kbd">↵</span> Run</span>' +
        '</div>' +
      '</div>';

    overlay.addEventListener('click', function (e) {
      if (e.target === overlay) closeSpotlight();
    });

    host.appendChild(overlay);

    var input = document.getElementById(SPOTLIGHT_INPUT_ID);
    if (input) {
      input.addEventListener('input', function () {
        state.spotlightQuery = input.value;
        state.filteredItems = filterSpotlightItems(state.spotlightQuery);
        state.spotlightIndex = 0;
        renderSpotlightResults();
      });

      input.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          if (state.filteredItems.length > 0) {
            state.spotlightIndex = (state.spotlightIndex + 1) % state.filteredItems.length;
            updateSpotlightSelection();
          }
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          if (state.filteredItems.length > 0) {
            state.spotlightIndex =
              (state.spotlightIndex - 1 + state.filteredItems.length) % state.filteredItems.length;
            updateSpotlightSelection();
          }
        } else if (e.key === 'Enter') {
          e.preventDefault();
          executeSpotlightItem(state.filteredItems[state.spotlightIndex]);
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeSpotlight();
        }
      });
    }

    renderSpotlightResults();
  }

  /* SpringBoard Category Pills Enhancement for App Hub Windows */
  function inferTileEcosystem(tile) {
    var ecoAttr = normalizeText(
      tile.getAttribute('data-ecosystem') ||
      tile.getAttribute('data-runtime-id') ||
      ''
    );
    if (ecoAttr) {
      if (ecoAttr.indexOf('macos') !== -1 || ecoAttr.indexOf('darwin') !== -1) return 'macos';
      if (ecoAttr.indexOf('ios') !== -1 || ecoAttr.indexOf('ipados') !== -1) return 'ios';
      if (ecoAttr.indexOf('windows') !== -1 || ecoAttr.indexOf('win32') !== -1) return 'windows';
      if (ecoAttr.indexOf('android') !== -1 || ecoAttr.indexOf('apk') !== -1) return 'android';
      if (ecoAttr.indexOf('linux') !== -1 || ecoAttr.indexOf('elf') !== -1) return 'linux';
      if (ecoAttr.indexOf('pwa') !== -1 || ecoAttr.indexOf('web') !== -1) return 'pwa';
    }
    var text = normalizeText(describeElement(tile) + ' ' + (tile.textContent || ''));
    if (/(macos|mach o|metal vk|darling|xcode)/.test(text)) return 'macos';
    if (/(ios|uikit|ipa|swiftui)/.test(text)) return 'ios';
    if (/(windows|win32|pe32|dx12|directx|wine)/.test(text)) return 'windows';
    if (/(android|apk|art runtime|waydroid)/.test(text)) return 'android';
    if (/(linux|flatpak|appimage|wayland|elf)/.test(text)) return 'linux';
    if (/(pwa|web app|progressive web|service worker)/.test(text)) return 'pwa';
    return '';
  }

  function inferTileCategory(tile) {
    var explicit = normalizeText(
      tile.getAttribute('data-springboard-category') ||
      tile.getAttribute('data-category') ||
      ''
    );
    if (explicit) {
      if (explicit === 'all') return 'all';
      if (/(^| )(ai|llm|neural|agent|inference|kiraai)( |$)/.test(explicit)) return 'ai';
      if (/(^| )(gaming|game|vulkan|dx12|proton|gpu)( |$)/.test(explicit)) return 'gaming';
      if (/(^| )(universal|macos|ios|windows|android|linux|pwa|runtime|compat|cross)( |$)/.test(explicit)) return 'universal';
      if (/(^| )(system|sys|os|core|admin|settings|monitor|terminal|files|services)( |$)/.test(explicit)) return 'system';
    }
    var eco = inferTileEcosystem(tile);
    var text = normalizeText(describeElement(tile) + ' ' + (tile.textContent || ''));
    if (/(kiraai|llm|neural|inference|copilot|assistant|ai model|diffusion|agent)/.test(text)) return 'ai';
    if (/(game|gaming|vulkan|dx12|proton|gamecenter|shader|fps|play)/.test(text)) return 'gaming';
    if (eco) return 'universal';
    if (/(setting|monitor|system|control|security|telemetry|terminal|file|service|shell)/.test(text)) return 'system';
    return 'universal';
  }

  function querySpringboardTiles(container) {
    if (!container || typeof container.querySelectorAll !== 'function') return [];
    return container.querySelectorAll(
      '.kira-springboard-tile, [data-app], [data-app-id], .app-tile, .springboard-tile, .apphub-item, .kira-app-card'
    );
  }

  function applySpringboardFilter(container, categoryId, ecosystemId) {
    var tiles = querySpringboardTiles(container);
    var activeEco = ecosystemId || '';
    for (var i = 0; i < tiles.length; i++) {
      var tile = tiles[i];
      var matchCat = categoryId === 'all' || inferTileCategory(tile) === categoryId;
      var matchEco = !activeEco || inferTileEcosystem(tile) === activeEco;
      var matched = matchCat && matchEco;
      tile.classList.add('w42-sb-tile-match');
      tile.classList.toggle('w42-sb-tile-dim', !matched);
      tile.setAttribute('data-filtered-out', matched ? 'false' : 'true');
    }
  }

  function enhanceSpringboardContainer(container) {
    if (!container || container.getAttribute('data-springboard-enhanced') === '1') return;
    if (container.id === SPRINGBOARD_OVERLAY_ID || (container.closest && container.closest('#' + SPRINGBOARD_OVERLAY_ID))) return;

    var body = container.querySelector(
      '.win-body, .win-content, .window-body, .kira-window-body, .app-hub-body, .springboard-body, .hub-body'
    );
    if (!body) {
      var tb = container.querySelector('.win-titlebar, .titlebar, .window-header');
      body = (tb && tb.nextElementSibling) ? tb.nextElementSibling : container;
    }
    if (!body || body.querySelector('.w42-sb-pills')) {
      container.setAttribute('data-springboard-enhanced', '1');
      return;
    }

    var activeCategory = 'all';
    var activeEcosystem = '';

    var bar = document.createElement('div');
    bar.className = 'w42-sb-pills';
    bar.setAttribute('role', 'tablist');
    bar.setAttribute('aria-label', 'SpringBoard Categories');

    for (var i = 0; i < SPRINGBOARD_CATEGORIES.length; i++) {
      (function (cat) {
        var pill = document.createElement('button');
        pill.type = 'button';
        pill.className = 'w42-sb-pill' + (cat.id === 'all' ? ' is-active' : '');
        pill.setAttribute('role', 'tab');
        pill.setAttribute('aria-selected', cat.id === 'all' ? 'true' : 'false');
        pill.setAttribute('data-sb-category', cat.id);
        pill.textContent = cat.label;

        pill.addEventListener('click', function () {
          activeCategory = cat.id;
          var siblings = bar.querySelectorAll('.w42-sb-pill');
          for (var j = 0; j < siblings.length; j++) {
            var active = siblings[j] === pill;
            siblings[j].classList.toggle('is-active', active);
            siblings[j].setAttribute('aria-selected', active ? 'true' : 'false');
          }
          applySpringboardFilter(body, activeCategory, activeEcosystem);
        });

        bar.appendChild(pill);
      })(SPRINGBOARD_CATEGORIES[i]);
    }

    var ecoRow = document.createElement('div');
    ecoRow.className = 'w42-sb-eco-row';
    ecoRow.setAttribute('role', 'group');
    ecoRow.setAttribute('aria-label', 'Ecosystem Runtime Filter');

    for (var eIdx = 0; eIdx < SPRINGBOARD_ECOSYSTEMS.length; eIdx++) {
      (function (eco) {
        var chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'w42-sb-eco-chip';
        chip.setAttribute('data-sb-ecosystem', eco.id);
        chip.setAttribute('aria-pressed', 'false');
        chip.textContent = eco.label;

        chip.addEventListener('click', function () {
          activeEcosystem = activeEcosystem === eco.id ? '' : eco.id;
          var chips = ecoRow.querySelectorAll('.w42-sb-eco-chip');
          for (var c = 0; c < chips.length; c++) {
            var isEcoActive = chips[c].getAttribute('data-sb-ecosystem') === activeEcosystem;
            chips[c].classList.toggle('is-active', isEcoActive);
            chips[c].setAttribute('aria-pressed', isEcoActive ? 'true' : 'false');
          }
          applySpringboardFilter(body, activeCategory, activeEcosystem);
        });

        ecoRow.appendChild(chip);
      })(SPRINGBOARD_ECOSYSTEMS[eIdx]);
    }

    bar.appendChild(ecoRow);
    body.insertBefore(bar, body.firstChild);
    container.setAttribute('data-springboard-enhanced', '1');
  }

  function enhanceSpringboardViews() {
    var aliases = getAppAliases('apphub');
    var windows = getWindowElements();
    for (var i = 0; i < windows.length; i++) {
      if (matchesAnyAlias(describeElement(windows[i]), aliases)) {
        enhanceSpringboardContainer(windows[i]);
      }
    }

    var overlays = document.querySelectorAll(
      '[id*="springboard" i], [id*="apphub" i], [id*="app-hub" i], [class*="springboard" i], [class*="apphub" i]'
    );
    for (var k = 0; k < overlays.length; k++) {
      var el = overlays[k];
      if (
        el.id === STAGE_STRIP_ID ||
        el.id === SPOTLIGHT_ID ||
        el.id === SPRINGBOARD_OVERLAY_ID ||
        (el.closest && el.closest('#' + SPRINGBOARD_OVERLAY_ID))
      ) {
        continue;
      }
      enhanceSpringboardContainer(el);
    }
  }

  function bindGlobalShortcuts() {
    document.addEventListener('keydown', function (e) {
      var key = e.key ? e.key.toLowerCase() : '';
      if ((e.ctrlKey || e.metaKey) && !e.altKey && key === 'k') {
        e.preventDefault();
        toggleSpotlight();
        return;
      }
      if (e.altKey && !e.ctrlKey && !e.metaKey && (key === 'a' || e.code === 'KeyA')) {
        e.preventDefault();
        toggleSpringboard();
        return;
      }
      if (e.key === 'Escape') {
        var dismissed = false;
        if (state.spotlightOpen) { closeSpotlight(); dismissed = true; }
        else if (state.springboardOpen) { closeSpringboard(); dismissed = true; }
        else if (state.stageStripOpen || blurIfInside(document.getElementById(STAGE_STRIP_ID))) {
          setStageStripOpen(false); dismissed = true;
        }
        if (dismissed) e.preventDefault();
      }
    });
  }

  function startDomObserver() {
    if (state.observer || typeof MutationObserver === 'undefined') return;
    var target = document.getElementById('window-layer') || document.getElementById('desktop');
    if (!target) return;
    state.observer = new MutationObserver(function () {
      refreshWindowCounts();
      enhanceSpringboardViews();
    });
    state.observer.observe(target, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'class'] });
  }

  function init() {
    if (global[INIT_FLAG]) return;
    global[INIT_FLAG] = true;

    injectStyles();
    mountStageStrip();
    mountSpotlight();
    mountSpringboardOverlay();
    bindGlobalShortcuts();
    startDomObserver();
    document.addEventListener('kira:wm-change', refreshWindowCounts);
    document.addEventListener('kira:focus-change', refreshWindowCounts);
    enhanceSpringboardViews();
  }

  global.KiraW42StageSpringboard = {
    init: init,
    openSpotlight: openSpotlight,
    closeSpotlight: closeSpotlight,
    toggleSpotlight: toggleSpotlight,
    openSpringboard: openSpringboard,
    closeSpringboard: closeSpringboard,
    toggleSpringboard: toggleSpringboard,
    setStageStripOpen: setStageStripOpen,
    selectStage: selectStage,
    refreshWindowCounts: refreshWindowCounts,
    enhanceSpringboard: enhanceSpringboardViews
  };

  if (typeof document === 'undefined') return;
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})(typeof window !== 'undefined' ? window : this);
