/**
 * KiraFiles Manager App for kira-shell (KiraOS v0.1.0-alpha)
 * Modern macOS Finder / ChromeOS Files inspired split-pane file browser.
 * Pure ES Module.
 */

const STYLE_ID = 'kira-files-app-styles';

const FINDER_QUICK_ROOTS = [
  {
    id: 'recents',
    label: 'Recents',
    path: 'recents',
    icon: 'recents',
    badge: 'NEW',
    title: 'Recents — Recently modified workspace files',
    fallbackEntries: [
      { name: 'README.md', path: 'README.md', isDir: false, size: 12288 },
      { name: 'Makefile', path: 'Makefile', isDir: false, size: 18432 },
      { name: 'app_files.js', path: 'shell/public/js/app_files.js', isDir: false, size: 108544 },
      { name: 'app_terminal.js', path: 'shell/public/js/app_terminal.js', isDir: false, size: 204800 },
    ],
  },
  {
    id: 'home',
    label: 'Home',
    path: '',
    icon: 'home',
    badge: '~',
    title: 'Home — KiraOS Workspace Root',
    fallbackEntries: null,
  },
  {
    id: 'applications',
    label: 'Applications',
    path: 'build',
    icon: 'apps6os',
    badge: '6-OS',
    title: 'Applications — Native ELF, PE, Mach-O, IPA, APK & PWA runtimes',
    fallbackEntries: [
      { name: 'kira-run', path: 'build/kira-run', isDir: false, size: 294400 },
      { name: 'kira-ctl', path: 'build/kira-ctl', isDir: false, size: 248616 },
      { name: 'kira-pkg', path: 'build/kira-pkg', isDir: false, size: 205272 },
      { name: 'kira-compositor', path: 'build/kira-compositor', isDir: false, size: 225704 },
      { name: 'kira-ai', path: 'build/kira-ai', isDir: false, size: 289232 },
    ],
  },
  {
    id: 'documents',
    label: 'Documents',
    path: 'docs',
    icon: 'documents',
    badge: 'DOCS',
    title: 'Documents — Architecture docs, guides & workspace notes',
    fallbackEntries: [
      { name: 'architecture.md', path: 'docs/architecture.md', isDir: false, size: 16384 },
      { name: 'security-model.md', path: 'docs/security-model.md', isDir: false, size: 14336 },
      { name: 'release-notes.md', path: 'docs/release-notes.md', isDir: false, size: 8192 },
    ],
  },
  {
    id: 'kirastore',
    label: 'KiraStore',
    path: 'store/immutable',
    icon: 'immutableStore',
    badge: 'RO',
    title: 'KiraStore — Content-addressed, signed KiraOS packages',
    fallbackEntries: [
      { name: 'manifest.json', path: 'store/immutable/manifest.json', isDir: false, size: 4096 },
      { name: 'kira-base-0.1.0.pkg', path: 'store/immutable/kira-base-0.1.0.pkg', isDir: false, size: 14680064 },
      { name: 'kira-darwin-abi-0.1.0.pkg', path: 'store/immutable/kira-darwin-abi-0.1.0.pkg', isDir: false, size: 8388608 },
    ],
  },
  {
    id: 'vault',
    label: 'Vault',
    path: 'vault',
    icon: 'vault',
    badge: 'ENC',
    title: 'Vault — Encrypted KiraOS DataClass vault & sandboxed capsules',
    fallbackEntries: [
      { name: 'studio-workspace.cap', path: 'vault/studio-workspace.cap', isDir: false, size: 2097152 },
      { name: 'ios-sandbox-runtime.cap', path: 'vault/ios-sandbox-runtime.cap', isDir: false, size: 5242880 },
      { name: 'dataclass-keys.vault', path: 'vault/dataclass-keys.vault', isDir: false, size: 65536 },
    ],
  },
];

const FINDER_ROOT_BY_PATH = new Map(FINDER_QUICK_ROOTS.map((r) => [r.path, r]));

const SIDEBAR_LOCATIONS = [
  { label: 'Workspace Root', path: '', icon: 'workspace' },
  { label: 'build', path: 'build', icon: 'folder' },
  { label: 'src', path: 'src', icon: 'codeFolder' },
  { label: 'include', path: 'include', icon: 'headerFolder' },
  { label: 'shell', path: 'shell', icon: 'shellFolder' },
  { label: 'docs/research', path: 'docs/research', icon: 'doc' },
  { label: 'scripts', path: 'scripts', icon: 'scriptFolder' },
  { label: 'docs', path: 'docs', icon: 'docFolder' },
];

const QUICK_JUMP_CHIPS = [
  { label: 'build', path: 'build' },
  { label: 'src', path: 'src' },
  { label: 'include', path: 'include' },
  { label: 'shell', path: 'shell' },
  { label: 'docs/research', path: 'docs/research' },
];

const BINARY_EXTENSIONS = new Set([
  'exe', 'dll', 'apk', 'elf', 'so', 'bin', 'o', 'out', 'dylib',
  'app', 'ipa', 'macho', 'framework', 'dmg', 'pkg', 'cap',
]);

const CODE_EXTENSIONS = new Set([
  'c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'hh',
  'js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx',
  'py', 'sh', 'bash', 'zsh', 'rs', 'go',
  'css', 'scss', 'html', 'htm', 'xml', 'svg',
  'json', 'yaml', 'yml', 'toml', 'ini', 'conf',
  'mk', 'cmake', 'asm', 's', 'S', 'ld',
]);

const DOC_EXTENSIONS = new Set([
  'md', 'markdown', 'txt', 'rst', 'adoc', 'pdf', 'doc', 'docx', 'rtf', 'csv',
]);

const CODE_FILENAMES = new Set([
  'makefile', 'dockerfile', 'cmakelists.txt', '.gitignore', '.gitattributes', '.editorconfig',
]);

const DOC_FILENAMES = new Set([
  'license', 'readme', 'changelog', 'contributing', 'authors', 'notice',
]);

function injectStyles() {
  if (typeof document === 'undefined' || document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
    .kf-root {
      --kf-font-sans: var(--font-sans, var(--kira-font-sans, -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", Roboto, sans-serif));
      --kf-font-mono: var(--font-mono, var(--kira-font-mono, 'JetBrains Mono', 'SF Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace));

      /* Theme-aware glass surface tokens (Dark default) */
      --kf-surface: var(--glass-surface, rgba(16, 20, 28, 0.88));
      --kf-sidebar-bg: linear-gradient(180deg, rgba(24, 32, 48, 0.80) 0%, rgba(14, 19, 31, 0.86) 100%);
      --kf-main-bg: rgba(13, 17, 25, 0.74);
      --kf-toolbar-bg: rgba(20, 26, 38, 0.68);
      --kf-quickbar-bg: rgba(16, 21, 31, 0.64);
      --kf-thead-bg: rgba(17, 22, 32, 0.94);
      --kf-statusbar-bg: rgba(18, 23, 33, 0.90);
      --kf-preview-bg: linear-gradient(180deg, rgba(22, 29, 43, 0.80) 0%, rgba(16, 22, 34, 0.90) 100%);

      --kf-border: var(--glass-border, rgba(255, 255, 255, 0.12));
      --kf-border-subtle: var(--glass-border-subtle, rgba(255, 255, 255, 0.07));
      --kf-specular: rgba(255, 255, 255, 0.09);

      --kf-text: var(--text-primary, #e8eef7);
      --kf-text-strong: #ffffff;
      --kf-text-soft: var(--text-secondary, rgba(226, 232, 240, 0.86));
      --kf-muted: var(--text-muted, rgba(148, 163, 184, 0.86));

      --kf-hover-bg: rgba(255, 255, 255, 0.07);
      --kf-control-bg: rgba(255, 255, 255, 0.05);
      --kf-control-hover-bg: rgba(255, 255, 255, 0.11);
      --kf-control-border: rgba(255, 255, 255, 0.11);
      --kf-crumb-bg: linear-gradient(180deg, rgba(255, 255, 255, 0.07) 0%, rgba(255, 255, 255, 0.035) 100%);

      --kf-selected-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.24);
      --kf-selected-hover-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.32);
      --kf-selected-border: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.54);
      --kf-selected-text: #ffffff;

      --kf-pill-bg: rgba(255, 255, 255, 0.06);
      --kf-pill-border: rgba(255, 255, 255, 0.10);
      --kf-pill-text: rgba(203, 213, 225, 0.88);
      --kf-pill-active-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.30);
      --kf-pill-active-border: rgba(147, 197, 253, 0.45);
      --kf-pill-active-text: #dbeafe;

      --kf-card-bg: rgba(255, 255, 255, 0.035);
      --kf-card-border: rgba(255, 255, 255, 0.08);
      --kf-card-hover-bg: rgba(255, 255, 255, 0.075);

      --kf-emerald-text: #6ee7b7;
      --kf-emerald-bg: rgba(16, 185, 129, 0.15);
      --kf-emerald-border: rgba(52, 211, 153, 0.38);

      --kf-sky-text: #7dd3fc;
      --kf-sky-bg: rgba(14, 165, 233, 0.15);
      --kf-sky-border: rgba(56, 189, 248, 0.36);

      --kf-blue-text: #93c5fd;
      --kf-blue-bg: rgba(59, 130, 246, 0.16);
      --kf-blue-border: rgba(96, 165, 250, 0.40);

      --kf-amber-text: #fde68a;
      --kf-amber-bg: rgba(245, 158, 11, 0.15);
      --kf-amber-border: rgba(251, 191, 36, 0.38);

      --kf-violet-text: #c4b5fd;
      --kf-violet-bg: rgba(139, 92, 246, 0.16);
      --kf-violet-border: rgba(167, 139, 250, 0.38);

      --kf-lime-text: #bef264;
      --kf-lime-bg: rgba(132, 204, 22, 0.16);
      --kf-lime-border: rgba(163, 230, 53, 0.42);

      --kf-err-text: #fca5a5;

      display: flex;
      width: 100%;
      height: 100%;
      min-width: 0;
      min-height: 0;
      color: var(--kf-text);
      font-family: var(--kf-font-sans);
      font-size: 13px;
      background: var(--kf-surface);
      overflow: hidden;
      user-select: none;
      box-sizing: border-box;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
    }

    /* Light / Daylight Mode — Crisp High-Contrast Frosted Finder Glass */
    html[data-theme="light"] .kf-root,
    :root[data-theme="daylight"] .kf-root {
      --kf-surface: var(--glass-surface, rgba(255, 255, 255, 0.94));
      --kf-sidebar-bg: linear-gradient(180deg, rgba(241, 245, 249, 0.90) 0%, rgba(232, 238, 247, 0.92) 100%);
      --kf-main-bg: rgba(255, 255, 255, 0.94);
      --kf-toolbar-bg: rgba(248, 250, 252, 0.94);
      --kf-quickbar-bg: rgba(241, 245, 249, 0.88);
      --kf-thead-bg: rgba(248, 250, 252, 0.97);
      --kf-statusbar-bg: rgba(241, 245, 249, 0.95);
      --kf-preview-bg: linear-gradient(180deg, rgba(248, 250, 252, 0.95) 0%, rgba(241, 245, 249, 0.96) 100%);

      --kf-border: var(--glass-border, rgba(15, 23, 42, 0.14));
      --kf-border-subtle: var(--glass-border-subtle, rgba(15, 23, 42, 0.09));
      --kf-specular: rgba(255, 255, 255, 0.92);

      --kf-text: var(--text-primary, #0f172a);
      --kf-text-strong: #020617;
      --kf-text-soft: var(--text-secondary, #334155);
      --kf-muted: var(--text-muted, #475569);

      --kf-hover-bg: rgba(15, 23, 42, 0.06);
      --kf-control-bg: rgba(255, 255, 255, 0.92);
      --kf-control-hover-bg: rgba(15, 23, 42, 0.07);
      --kf-control-border: rgba(15, 23, 42, 0.15);
      --kf-crumb-bg: rgba(255, 255, 255, 0.92);

      --kf-selected-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.15);
      --kf-selected-hover-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.22);
      --kf-selected-border: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.48);
      --kf-selected-text: #0f172a;

      --kf-pill-bg: rgba(15, 23, 42, 0.06);
      --kf-pill-border: rgba(15, 23, 42, 0.13);
      --kf-pill-text: #334155;
      --kf-pill-active-bg: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.16);
      --kf-pill-active-border: rgba(var(--kira-accent-rgb, 37, 99, 235), 0.42);
      --kf-pill-active-text: var(--kira-accent-text, #1d4ed8);

      --kf-card-bg: rgba(248, 250, 252, 0.92);
      --kf-card-border: rgba(15, 23, 42, 0.11);
      --kf-card-hover-bg: rgba(241, 245, 249, 0.98);

      --kf-emerald-text: #047857;
      --kf-emerald-bg: rgba(16, 185, 129, 0.13);
      --kf-emerald-border: rgba(4, 120, 87, 0.34);

      --kf-sky-text: #0369a1;
      --kf-sky-bg: rgba(14, 165, 233, 0.12);
      --kf-sky-border: rgba(3, 105, 161, 0.32);

      --kf-blue-text: #1d4ed8;
      --kf-blue-bg: rgba(37, 99, 235, 0.12);
      --kf-blue-border: rgba(29, 78, 216, 0.32);

      --kf-amber-text: #b45309;
      --kf-amber-bg: rgba(245, 158, 11, 0.14);
      --kf-amber-border: rgba(180, 83, 9, 0.34);

      --kf-violet-text: #6d28d9;
      --kf-violet-bg: rgba(109, 40, 217, 0.11);
      --kf-violet-border: rgba(109, 40, 217, 0.30);

      --kf-lime-text: #3f6212;
      --kf-lime-bg: rgba(132, 204, 22, 0.15);
      --kf-lime-border: rgba(63, 98, 18, 0.34);

      --kf-err-text: #be123c;
    }

    /* OLED True-Black Mode */
    html[data-theme="oled"] .kf-root,
    html[data-theme="oled-black"] .kf-root,
    :root[data-theme="oled"] .kf-root {
      --kf-surface: #000000;
      --kf-sidebar-bg: #050507;
      --kf-main-bg: #000000;
      --kf-toolbar-bg: #050507;
      --kf-quickbar-bg: #030305;
      --kf-thead-bg: #060609;
      --kf-statusbar-bg: #050507;
      --kf-preview-bg: #040407;
      --kf-border: rgba(255, 255, 255, 0.15);
      --kf-border-subtle: rgba(255, 255, 255, 0.10);
      --kf-card-bg: #08080c;
      --kf-card-hover-bg: #111118;
    }

    html[data-perf="fast"] .kf-sidebar,
    html[data-perf="fast"] .kf-toolbar,
    html[data-perf="fast"] .kf-meta-preview {
      backdrop-filter: none;
      -webkit-backdrop-filter: none;
    }

    .kf-root *, .kf-root *::before, .kf-root *::after {
      box-sizing: border-box;
    }

    /* Translucent Left Sidebar (macOS Finder Vibrancy) */
    .kf-sidebar {
      width: 214px;
      min-width: 176px;
      max-width: 244px;
      min-height: 0;
      display: flex;
      flex-direction: column;
      padding: 8px 8px 6px;
      background: var(--kf-sidebar-bg);
      backdrop-filter: blur(32px) saturate(190%);
      -webkit-backdrop-filter: blur(32px) saturate(190%);
      border-right: 1px solid var(--kf-border);
      box-shadow: inset 0 1px 0 var(--kf-specular);
      flex-shrink: 0;
      overflow: hidden;
    }

    .kf-sidebar-scroll {
      display: flex;
      flex-direction: column;
      flex: 1;
      min-height: 0;
      min-width: 0;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: thin;
      gap: 1px;
    }

    .kf-sidebar-heading {
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.07em;
      text-transform: uppercase;
      color: var(--kf-muted);
      padding: 2px 8px 3px;
      flex-shrink: 0;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .kf-sidebar-divider {
      height: 1px;
      margin: 4px 8px 3px;
      background: var(--kf-border-subtle);
      flex-shrink: 0;
    }

    .kf-sidebar-list-compact {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 1px;
      flex-shrink: 0;
    }

    .kf-sidebar-pill {
      margin-left: auto;
      padding: 1px 5px;
      border-radius: 999px;
      font-family: var(--kf-font-mono);
      font-size: 9.5px;
      font-weight: 600;
      color: var(--kf-pill-text);
      background: var(--kf-pill-bg);
      border: 1px solid var(--kf-pill-border);
      flex-shrink: 0;
    }

    .kf-sidebar-item.is-active .kf-sidebar-pill {
      color: var(--kf-pill-active-text);
      background: var(--kf-pill-active-bg);
      border-color: var(--kf-pill-active-border);
    }

    .kf-sidebar-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 1px;
      flex: 1;
      min-height: 0;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: thin;
    }

    .kf-sidebar-item {
      display: flex;
      align-items: center;
      gap: 8px;
      width: 100%;
      min-width: 0;
      padding: 4px 8px;
      border: 0;
      border-radius: 7px;
      background: transparent;
      color: var(--kf-text-soft);
      font: inherit;
      font-size: 12.5px;
      font-weight: 500;
      line-height: 1.25;
      text-align: left;
      cursor: pointer;
      overflow: hidden;
      transition: background 140ms ease, color 140ms ease;
    }

    .kf-sidebar-label {
      flex: 1 1 auto;
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .kf-sidebar-item:hover {
      background: var(--kf-hover-bg);
      color: var(--kf-text-strong);
    }

    .kf-sidebar-item:focus-visible {
      outline: 1.5px solid var(--kf-selected-border);
      outline-offset: -1px;
    }

    .kf-sidebar-item.is-active {
      background: var(--kf-selected-bg);
      color: var(--kf-selected-text);
      font-weight: 600;
      box-shadow: inset 0 0 0 1px var(--kf-selected-border);
    }

    .kf-sidebar-icon {
      width: 16px;
      height: 16px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .kf-sidebar-footer {
      margin-top: auto;
      padding: 6px 10px 2px;
      border-top: 1px solid var(--kf-border-subtle);
      font-size: 11px;
      color: var(--kf-muted);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      white-space: nowrap;
      overflow: hidden;
    }

    /* Right Main Content Pane */
    .kf-main {
      flex: 1;
      min-width: 0;
      min-height: 0;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      background: var(--kf-main-bg);
    }

    /* Top Navigation & Breadcrumb Bar */
    .kf-toolbar {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 7px 12px;
      border-bottom: 1px solid var(--kf-border);
      background: var(--kf-toolbar-bg);
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
      flex-shrink: 0;
      min-width: 0;
      overflow: hidden;
    }

    /* Quick-Jump Chips & Containment Strip */
    .kf-quickbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 5px 12px;
      border-bottom: 1px solid var(--kf-border-subtle);
      background: var(--kf-quickbar-bg);
      flex-shrink: 0;
      min-width: 0;
      overflow: hidden;
    }

    .kf-nav-group {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      flex-shrink: 0;
    }

    .kf-icon-btn {
      width: 28px;
      height: 28px;
      border: 1px solid var(--kf-control-border);
      border-radius: 7px;
      background: var(--kf-control-bg);
      color: var(--kf-text);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      transition: background 120ms ease, border-color 120ms ease, opacity 120ms ease, color 120ms ease;
    }

    .kf-icon-btn:hover:not(:disabled) {
      background: var(--kf-control-hover-bg);
      border-color: var(--kf-border);
      color: var(--kf-text-strong);
    }

    .kf-icon-btn:disabled {
      opacity: 0.35;
      cursor: default;
    }

    .kf-view-toggle {
      display: inline-flex;
      align-items: center;
      padding: 2px;
      gap: 2px;
      border-radius: 8px;
      border: 1px solid var(--kf-control-border);
      background: var(--kf-control-bg);
      flex-shrink: 0;
    }

    .kf-view-btn {
      width: 24px;
      height: 22px;
      border: 0;
      border-radius: 6px;
      background: transparent;
      color: var(--kf-muted);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      transition: background 120ms ease, color 120ms ease;
    }

    .kf-view-btn:hover {
      background: var(--kf-hover-bg);
      color: var(--kf-text-strong);
    }

    .kf-view-btn.is-active {
      background: var(--kf-selected-bg);
      color: var(--kf-selected-text);
      box-shadow: inset 0 0 0 1px var(--kf-selected-border);
    }

    .kf-breadcrumbs {
      flex: 1 1 auto;
      min-width: 0;
      display: flex;
      align-items: center;
      gap: 3px;
      overflow-x: auto;
      overflow-y: hidden;
      white-space: nowrap;
      padding: 3px 9px;
      border-radius: 9px;
      background: var(--kf-crumb-bg);
      border: 1px solid var(--kf-control-border);
      box-shadow: inset 0 1px 0 var(--kf-specular);
      scrollbar-width: none;
    }

    .kf-crumb-root-icon {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 15px;
      height: 15px;
      margin-right: 3px;
      flex-shrink: 0;
      opacity: 0.92;
    }

    .kf-virtual-pill {
      margin-left: auto;
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.02em;
      color: var(--kf-sky-text);
      background: var(--kf-sky-bg);
      border: 1px solid var(--kf-sky-border);
      flex-shrink: 0;
    }

    .kf-breadcrumbs::-webkit-scrollbar {
      display: none;
    }

    .kf-crumb {
      border: 0;
      background: transparent;
      color: var(--kf-text-soft);
      font: inherit;
      font-size: 12.5px;
      font-weight: 500;
      padding: 3px 6px;
      border-radius: 5px;
      cursor: pointer;
      flex-shrink: 0;
      max-width: 180px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      transition: background 120ms ease, color 120ms ease;
    }

    .kf-crumb.is-parent:hover,
    .kf-crumb:not(.is-current):hover {
      background: var(--kf-hover-bg);
      color: var(--kf-text-strong);
    }

    .kf-crumb:focus-visible {
      outline: 1px solid var(--kf-selected-border);
      outline-offset: 1px;
    }

    .kf-crumb.is-current {
      color: var(--kf-text-strong);
      font-weight: 600;
      cursor: default;
    }

    .kf-crumb.is-current:hover {
      background: transparent;
      color: var(--kf-text-strong);
    }

    .kf-crumb-sep {
      color: var(--kf-muted);
      opacity: 0.72;
      font-size: 11px;
      display: inline-flex;
      align-items: center;
      flex-shrink: 0;
    }

    .kf-quick-chips {
      display: flex;
      align-items: center;
      gap: 5px;
      flex: 1 1 auto;
      min-width: 0;
      overflow-x: auto;
      overflow-y: hidden;
      scrollbar-width: none;
    }

    .kf-quick-chips::-webkit-scrollbar {
      display: none;
    }

    .kira-files-quick-chip {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 24px;
      padding: 0 8px;
      border-radius: 999px;
      border: 1px solid var(--kf-control-border);
      background: var(--kf-control-bg);
      color: var(--kf-text-soft);
      font-family: var(--kf-font-mono);
      font-size: 11px;
      font-weight: 500;
      line-height: 1;
      white-space: nowrap;
      flex-shrink: 0;
      cursor: pointer;
      transition: background 120ms ease, border-color 120ms ease, color 120ms ease;
    }

    .kira-files-quick-chip:hover {
      background: var(--kf-control-hover-bg);
      border-color: var(--kf-border);
      color: var(--kf-text-strong);
    }

    .kira-files-quick-chip.is-active {
      background: var(--kf-selected-bg);
      border-color: var(--kf-selected-border);
      color: var(--kf-selected-text);
      font-weight: 600;
    }

    .kf-containment-badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      height: 22px;
      padding: 0 7px;
      border-radius: 999px;
      border: 1px solid var(--kf-emerald-border);
      background: var(--kf-emerald-bg);
      color: var(--kf-emerald-text);
      font-family: var(--kf-font-mono);
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.01em;
      line-height: 1;
      white-space: nowrap;
      flex: 0 1 auto;
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .kf-containment-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #10b981;
      flex-shrink: 0;
    }

    .kf-containment-text {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }

    .kf-search-wrap {
      position: relative;
      width: 148px;
      min-width: 96px;
      flex: 0 1 148px;
    }

    .kf-search-input {
      width: 100%;
      height: 28px;
      padding: 0 10px 0 28px;
      border-radius: 7px;
      border: 1px solid var(--kf-control-border);
      background: var(--kf-control-bg);
      color: var(--kf-text-strong);
      font: inherit;
      font-size: 12px;
      outline: none;
      transition: border-color 140ms ease, background 140ms ease;
    }

    .kf-search-input::placeholder {
      color: var(--kf-muted);
    }

    .kf-search-input:focus {
      border-color: var(--kf-selected-border);
      background: var(--kf-control-hover-bg);
    }

    .kf-search-icon {
      position: absolute;
      left: 8px;
      top: 50%;
      transform: translateY(-50%);
      color: var(--kf-muted);
      pointer-events: none;
      display: inline-flex;
    }

    /* Table & Grid Area */
    .kf-table-wrap {
      flex: 1;
      min-width: 0;
      min-height: 0;
      overflow-y: auto;
      overflow-x: hidden;
      position: relative;
      outline: none;
    }

    .kf-table-wrap:focus-visible {
      box-shadow: inset 0 0 0 1.5px var(--kf-selected-border);
    }

    .kf-table {
      width: 100%;
      border-collapse: collapse;
      table-layout: fixed;
    }

    .kf-table thead th {
      position: sticky;
      top: 0;
      z-index: 2;
      text-align: left;
      padding: 8px 14px;
      font-size: 11.5px;
      font-weight: 600;
      letter-spacing: 0.02em;
      color: var(--kf-muted);
      background: var(--kf-thead-bg);
      border-bottom: 1px solid var(--kf-border);
      cursor: pointer;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .kf-table thead th:hover {
      color: var(--kf-text-strong);
    }

    .kf-col-name {
      width: 56%;
    }

    .kf-col-kind {
      width: 24%;
    }

    .kf-col-size {
      width: 20%;
      text-align: right !important;
    }

    .kf-row {
      border-bottom: 1px solid var(--kf-border-subtle);
      cursor: pointer;
      transition: background 100ms ease, box-shadow 100ms ease;
    }

    .kf-row:hover {
      background: var(--kf-hover-bg);
    }

    .kf-row.is-folder {
      cursor: pointer;
    }

    .kf-row.is-selected {
      background: var(--kf-selected-bg);
      box-shadow: inset 2px 0 0 var(--kf-selected-border);
    }

    .kf-row.is-selected:hover {
      background: var(--kf-selected-hover-bg);
    }

    .kf-row td {
      padding: 6px 12px;
      vertical-align: middle;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .kf-name-cell {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
      overflow: hidden;
    }

    .kf-entry-icon {
      width: 18px;
      height: 18px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .kf-entry-name {
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: var(--kf-text);
      font-weight: 500;
    }

    .kf-row.is-folder .kf-entry-name {
      color: var(--kf-text-strong);
      font-weight: 600;
    }

    .kf-kind-cell {
      color: var(--kf-muted);
      font-size: 12px;
    }

    .kf-size-cell {
      text-align: right;
      font-variant-numeric: tabular-nums;
      color: var(--kf-text-soft);
      font-size: 12px;
    }

    /* Finder Icon Grid View */
    .kf-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(116px, 1fr));
      gap: 10px;
      padding: 12px 14px;
      width: 100%;
      min-width: 0;
    }

    .kf-grid-card {
      appearance: none;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: flex-start;
      gap: 6px;
      padding: 12px 8px 10px;
      border-radius: 10px;
      border: 1px solid var(--kf-card-border);
      background: var(--kf-card-bg);
      color: var(--kf-text);
      font: inherit;
      text-align: center;
      cursor: pointer;
      min-width: 0;
      overflow: hidden;
      transition: background 120ms ease, border-color 120ms ease, transform 100ms ease;
    }

    .kf-grid-card:hover {
      background: var(--kf-card-hover-bg);
      border-color: var(--kf-border);
    }

    .kf-grid-card.is-selected {
      background: var(--kf-selected-bg);
      border-color: var(--kf-selected-border);
      color: var(--kf-selected-text);
    }

    .kf-grid-icon {
      width: 34px;
      height: 34px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .kf-grid-icon svg {
      width: 30px;
      height: 30px;
    }

    .kf-grid-name {
      width: 100%;
      min-width: 0;
      font-size: 12px;
      font-weight: 500;
      line-height: 1.3;
      color: var(--kf-text-strong);
      display: -webkit-box;
      -webkit-line-clamp: 2;
      -webkit-box-orient: vertical;
      overflow: hidden;
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    .kf-grid-meta {
      width: 100%;
      min-width: 0;
      font-size: 10.5px;
      color: var(--kf-muted);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    /* Empty / Loading / Error States */
    .kf-state {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 10px;
      padding: 48px 20px;
      color: var(--kf-muted);
      text-align: center;
    }

    .kf-state-error {
      color: var(--kf-err-text);
    }

    .kf-retry-btn {
      padding: 6px 14px;
      border-radius: 7px;
      border: 1px solid var(--kf-selected-border);
      background: var(--kf-selected-bg);
      color: var(--kf-text-strong);
      font: inherit;
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
    }

    .kf-retry-btn:hover {
      background: var(--kf-selected-hover-bg);
    }

    /* Status & Quick-Look Metadata Footer Bar */
    .kf-statusbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      min-height: 32px;
      padding: 5px 14px;
      font-size: 11.5px;
      color: var(--kf-muted);
      border-top: 1px solid var(--kf-border);
      background: var(--kf-statusbar-bg);
      flex-shrink: 0;
      min-width: 0;
      white-space: nowrap;
      overflow: hidden;
    }

    .kf-status-primary {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      flex: 1 1 auto;
      overflow: hidden;
    }

    .kf-status-summary {
      font-variant-numeric: tabular-nums;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }

    .kf-status-summary.is-compact {
      flex-shrink: 0;
      padding: 1px 7px;
      border-radius: 999px;
      border: 1px solid var(--kf-pill-border);
      background: var(--kf-pill-bg);
      color: var(--kf-pill-text);
      font-size: 10.5px;
      font-weight: 600;
      line-height: 1.45;
    }

    .kf-status-meta {
      display: inline-flex;
      align-items: center;
      justify-content: flex-end;
      gap: 8px;
      flex: 0 1 auto;
      min-width: 0;
      max-width: 72%;
      white-space: nowrap;
      overflow: hidden;
    }

    .kf-statusbar.has-selection .kf-status-meta {
      max-width: 72%;
    }

    .kf-status-path {
      font-family: var(--kf-font-mono);
      font-size: 11px;
      color: var(--kf-text-soft);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }

    .kf-status-path.is-muted {
      color: var(--kf-muted);
    }

    .kf-status-meta .kf-status-path {
      flex: 0 1 auto;
      min-width: 14px;
      max-width: 160px;
      padding-left: 2px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .kf-kind-badge {
      display: inline-flex;
      align-items: center;
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.01em;
      line-height: 1.45;
      white-space: nowrap;
      flex-shrink: 0;
      border: 1px solid var(--kf-pill-border);
      background: var(--kf-pill-bg);
      color: var(--kf-text);
    }

    .kf-kind-badge[data-tone="c"] {
      border-color: var(--kf-sky-border);
      background: var(--kf-sky-bg);
      color: var(--kf-sky-text);
    }

    .kf-kind-badge[data-tone="header"] {
      border-color: var(--kf-blue-border);
      background: var(--kf-blue-bg);
      color: var(--kf-blue-text);
    }

    .kf-kind-badge[data-tone="script"] {
      border-color: var(--kf-emerald-border);
      background: var(--kf-emerald-bg);
      color: var(--kf-emerald-text);
    }

    .kf-kind-badge[data-tone="js"] {
      border-color: var(--kf-amber-border);
      background: var(--kf-amber-bg);
      color: var(--kf-amber-text);
    }

    .kf-kind-badge[data-tone="doc"] {
      border-color: var(--kf-violet-border);
      background: var(--kf-violet-bg);
      color: var(--kf-violet-text);
    }

    .kira-inspect-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      max-width: 220px;
      padding: 1px 8px;
      border-radius: 999px;
      font-family: var(--kf-font-mono);
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.01em;
      line-height: 1.45;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      flex: 0 1 auto;
      min-width: 0;
      border: 1px solid var(--kf-emerald-border);
      background: var(--kf-emerald-bg);
      color: var(--kf-emerald-text);
    }

    .kira-inspect-badge[data-state="loading"] {
      border-color: var(--kf-pill-border);
      background: var(--kf-pill-bg);
      color: var(--kf-text-soft);
    }

    .kira-inspect-badge[data-format="PE64"],
    .kira-inspect-badge[data-format="PE32"] {
      border-color: var(--kf-blue-border);
      background: var(--kf-blue-bg);
      color: var(--kf-blue-text);
    }

    .kira-inspect-badge[data-format="ANDROID_APK"] {
      border-color: var(--kf-lime-border);
      background: var(--kf-lime-bg);
      color: var(--kf-lime-text);
    }

    .kira-manifest-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      max-width: 170px;
      padding: 1px 8px;
      border-radius: 999px;
      font-family: var(--kf-font-mono);
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.01em;
      line-height: 1.45;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      flex: 0 1 auto;
      min-width: 0;
      border: 1px solid var(--kf-sky-border);
      background: var(--kf-sky-bg);
      color: var(--kf-sky-text);
    }

    .kira-manifest-badge[data-state="verified"] {
      border-color: var(--kf-emerald-border);
      background: var(--kf-emerald-bg);
      color: var(--kf-emerald-text);
    }

    .kira-store-audit-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      max-width: 168px;
      padding: 1px 7px;
      border-radius: 999px;
      font-family: var(--kf-font-mono);
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.01em;
      line-height: 1.45;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      flex-shrink: 0;
      min-width: 0;
      border: 1px solid var(--kf-emerald-border);
      background: var(--kf-emerald-bg);
      color: var(--kf-emerald-text);
    }

    .kira-store-audit-badge[data-state="warn"] {
      border-color: var(--kf-amber-border);
      background: var(--kf-amber-bg);
      color: var(--kf-amber-text);
    }

    .kf-status-size {
      font-variant-numeric: tabular-nums;
      font-size: 11px;
      font-weight: 500;
      color: var(--kf-text-soft);
      white-space: nowrap;
      flex-shrink: 0;
    }

    /* macOS Finder Quick-Look Metadata Preview Strip */
    .kf-meta-preview {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      min-height: 36px;
      padding: 6px 14px;
      border-top: 1px solid var(--kf-border-subtle);
      background: var(--kf-preview-bg);
      backdrop-filter: blur(18px) saturate(165%);
      -webkit-backdrop-filter: blur(18px) saturate(165%);
      flex-shrink: 0;
      min-width: 0;
      overflow: hidden;
    }

    .kf-meta-identity {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      flex: 1 1 auto;
      overflow: hidden;
    }

    .kf-meta-icon {
      width: 18px;
      height: 18px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .kf-meta-name {
      color: var(--kf-text-strong);
      font-size: 12px;
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }

    .kf-meta-fields {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      flex-shrink: 0;
      min-width: 0;
      overflow: hidden;
    }

    .kf-meta-field {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-size: 11px;
      white-space: nowrap;
      flex-shrink: 0;
    }

    .kf-meta-label {
      color: var(--kf-muted);
      font-weight: 500;
    }

    .kf-meta-val {
      color: var(--kf-text);
      font-family: var(--kf-font-mono);
      font-size: 11px;
      font-variant-numeric: tabular-nums;
      padding: 1px 6px;
      border-radius: 5px;
      background: var(--kf-control-bg);
      border: 1px solid var(--kf-control-border);
    }

    .kf-meta-hint {
      color: var(--kf-muted);
      font-size: 11px;
      font-family: var(--kf-font-mono);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      min-width: 0;
    }
  `;
  document.head.appendChild(style);
}

function normalizeDirPath(dir) {
  if (dir === null || dir === undefined) return '';
  const raw = String(dir).replace(/\0/g, '').trim().replace(/\\/g, '/');
  if (!raw || raw === '.' || raw === '/') return '';
  const segments = [];
  for (const part of raw.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (segments.length > 0) segments.pop();
      continue;
    }
    segments.push(part);
  }
  return segments.join('/');
}

function getParentDir(dir) {
  const clean = normalizeDirPath(dir);
  if (!clean) return '';
  const idx = clean.lastIndexOf('/');
  return idx === -1 ? '' : clean.slice(0, idx);
}

function formatSize(bytes, isDir) {
  if (isDir) return '—';
  const value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) return '—';
  if (value < 1024) return `${value} B`;
  const kb = value / 1024;
  if (kb < 1024) return `${kb >= 100 ? kb.toFixed(0) : kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb >= 100 ? mb.toFixed(0) : mb.toFixed(2)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB`;
}

function formatPermissions(item, isDir) {
  if (item && typeof item.permissions === 'string' && item.permissions.trim()) {
    return item.permissions.trim();
  }
  const rawMode = item ? item.mode : undefined;
  if (typeof rawMode === 'string' && rawMode.trim()) {
    return rawMode.trim();
  }
  if (typeof rawMode === 'number' && Number.isFinite(rawMode) && rawMode >= 0) {
    const perms = rawMode & 0o777;
    const prefix = isDir ? 'd' : item?.type === 'symlink' ? 'l' : '-';
    const bits = [
      (perms & 0o400) ? 'r' : '-',
      (perms & 0o200) ? 'w' : '-',
      (perms & 0o100) ? 'x' : '-',
      (perms & 0o040) ? 'r' : '-',
      (perms & 0o020) ? 'w' : '-',
      (perms & 0o010) ? 'x' : '-',
      (perms & 0o004) ? 'r' : '-',
      (perms & 0o002) ? 'w' : '-',
      (perms & 0o001) ? 'x' : '-',
    ].join('');
    return `${prefix}${bits}`;
  }
  if (isDir) return 'drwxr-xr-x';
  if (item?.type === 'symlink') return 'lrwxrwxrwx';
  const name = String(item?.name || '').toLowerCase();
  const entryPath = normalizeDirPath(item?.path || '');
  if (entryPath.startsWith('build/') || name.endsWith('.sh') || name.endsWith('.bash')) {
    return '-rwxr-xr-x';
  }
  return '-rw-r--r--';
}

function formatModifiedTimestamp(rawMtime) {
  if (rawMtime === null || rawMtime === undefined || rawMtime === '') {
    return { label: '—', iso: '' };
  }
  const date = new Date(rawMtime);
  if (Number.isNaN(date.getTime())) {
    return { label: String(rawMtime), iso: String(rawMtime) };
  }
  const yyyy = date.getFullYear();
  const mm = String(date.getMonth() + 1).padStart(2, '0');
  const dd = String(date.getDate()).padStart(2, '0');
  const hh = String(date.getHours()).padStart(2, '0');
  const min = String(date.getMinutes()).padStart(2, '0');
  return {
    label: `${yyyy}-${mm}-${dd} ${hh}:${min}`,
    iso: date.toISOString(),
  };
}

function classifyEntry(name, isDir) {
  if (isDir) return { category: 'folder', label: 'Folder', badgeTone: 'default' };
  const lower = String(name || '').toLowerCase();
  const dotIdx = lower.lastIndexOf('.');
  const ext = dotIdx > 0 ? lower.slice(dotIdx + 1) : '';

  if (CODE_FILENAMES.has(lower) || CODE_EXTENSIONS.has(ext)) {
    const labelMap = {
      c: 'C11 Source',
      h: 'Header',
      hh: 'Header',
      hpp: 'Header',
      cpp: 'C++ Source',
      cc: 'C++ Source',
      cxx: 'C++ Source',
      js: 'JS Module',
      mjs: 'JS Module',
      cjs: 'JS Module',
      jsx: 'JS Module',
      ts: 'TypeScript',
      tsx: 'TypeScript',
      py: 'Python',
      sh: 'Shell Script',
      bash: 'Shell Script',
      zsh: 'Shell Script',
      css: 'Stylesheet',
      html: 'HTML Document',
      json: 'JSON Data',
      yml: 'YAML Config',
      yaml: 'YAML Config',
    };
    const toneMap = {
      c: 'c',
      cpp: 'c',
      cc: 'c',
      cxx: 'c',
      h: 'header',
      hh: 'header',
      hpp: 'header',
      sh: 'script',
      bash: 'script',
      zsh: 'script',
      js: 'js',
      mjs: 'js',
      cjs: 'js',
      jsx: 'js',
      ts: 'js',
      tsx: 'js',
    };
    return {
      category: 'code',
      label: labelMap[ext] || (lower === 'makefile' ? 'Makefile' : 'Source Code'),
      badgeTone: toneMap[ext] || 'c',
    };
  }

  if (DOC_FILENAMES.has(lower) || DOC_EXTENSIONS.has(ext)) {
    const labelMap = {
      md: 'Markdown',
      markdown: 'Markdown',
      txt: 'Plain Text',
      pdf: 'PDF Document',
      csv: 'CSV Table',
    };
    return {
      category: 'doc',
      label: labelMap[ext] || 'Document',
      badgeTone: 'doc',
    };
  }

  if (BINARY_EXTENSIONS.has(ext)) {
    const binLabelMap = {
      app: 'macOS App Bundle',
      ipa: 'iOS App Package',
      macho: 'Mach-O Binary',
      dylib: 'Mach-O Dylib',
      framework: 'Apple Framework',
      dmg: 'Disk Image',
      pkg: 'Immutable Package',
      cap: 'KiraOS Capsule',
      apk: 'Android Package',
    };
    return {
      category: 'binary',
      label: binLabelMap[ext] || `${ext.toUpperCase()} Binary`,
      badgeTone: 'script',
    };
  }

  return {
    category: 'file',
    label: ext ? `${ext.toUpperCase()} File` : 'File',
    badgeTone: 'default',
  };
}

function getSvgIcon(type) {
  switch (type) {
    case 'recents':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <circle cx="10" cy="10" r="6.75" stroke="#38bdf8" stroke-width="1.5"/>
        <path d="M10 6.25V10l2.6 1.55" stroke="#60a5fa" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>`;
    case 'documents':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <path d="M5.25 2.75h6.25L15.25 6.5v10.75h-10A1.25 1.25 0 0 1 4 16V4a1.25 1.25 0 0 1 1.25-1.25Z" fill="rgba(59, 130, 246, 0.14)" stroke="#60a5fa" stroke-width="1.45" stroke-linejoin="round"/>
        <path d="M7 9.75h6M7 12.5h6M7 15.25h3.75" stroke="#93c5fd" stroke-width="1.35" stroke-linecap="round"/>
      </svg>`;
    case 'vault':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <rect x="3.5" y="8.25" width="13" height="8.75" rx="2.2" fill="rgba(167, 139, 250, 0.14)" stroke="#a78bfa" stroke-width="1.5"/>
        <path d="M6.75 8.25V6.25a3.25 3.25 0 0 1 6.5 0v2" stroke="#a78bfa" stroke-width="1.5" stroke-linecap="round"/>
        <circle cx="10" cy="12.6" r="1.2" fill="#a78bfa"/>
      </svg>`;
    case 'viewList':
      return `<svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true">
        <path d="M2.5 4h11M2.5 8h11M2.5 12h11" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
      </svg>`;
    case 'viewGrid':
      return `<svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true">
        <rect x="2.25" y="2.25" width="4.5" height="4.5" rx="1" stroke="currentColor" stroke-width="1.4"/>
        <rect x="9.25" y="2.25" width="4.5" height="4.5" rx="1" stroke="currentColor" stroke-width="1.4"/>
        <rect x="2.25" y="9.25" width="4.5" height="4.5" rx="1" stroke="currentColor" stroke-width="1.4"/>
        <rect x="9.25" y="9.25" width="4.5" height="4.5" rx="1" stroke="currentColor" stroke-width="1.4"/>
      </svg>`;
    case 'home':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <path d="M3.5 9.2 10 3.75l6.5 5.45V16a1.25 1.25 0 0 1-1.25 1.25h-3.5v-4.5h-3.5v4.5h-3.5A1.25 1.25 0 0 1 3.5 16V9.2Z" stroke="#60a5fa" stroke-width="1.5" stroke-linejoin="round"/>
      </svg>`;
    case 'apps6os':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <rect x="3" y="3" width="6" height="6" rx="1.6" stroke="#38bdf8" stroke-width="1.5"/>
        <rect x="11" y="3" width="6" height="6" rx="1.6" stroke="#a78bfa" stroke-width="1.5"/>
        <rect x="3" y="11" width="6" height="6" rx="1.6" stroke="#34d399" stroke-width="1.5"/>
        <rect x="11" y="11" width="6" height="6" rx="1.6" stroke="#fbbf24" stroke-width="1.5"/>
      </svg>`;
    case 'appleBundles':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <rect x="3.25" y="3.25" width="13.5" height="13.5" rx="3.4" fill="rgba(167, 139, 250, 0.14)" stroke="#c4b5fd" stroke-width="1.5"/>
        <path d="M7 13 10 6.5 13 13M8.1 10.8h3.8" stroke="#e9d5ff" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>`;
    case 'immutableStore':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <path d="M10 2.75 16.25 5.5v4.6c0 3.7-2.62 6.5-6.25 7.4-3.63-.9-6.25-3.7-6.25-7.4V5.5L10 2.75Z" fill="rgba(16, 185, 129, 0.14)" stroke="#34d399" stroke-width="1.5" stroke-linejoin="round"/>
        <path d="M7.5 10.2 9.2 11.9 12.75 8.3" stroke="#6ee7b7" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>`;
    case 'capsules':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <rect x="3.5" y="5.75" width="13" height="8.5" rx="4.25" fill="rgba(56, 189, 248, 0.14)" stroke="#38bdf8" stroke-width="1.5"/>
        <path d="M10 5.75v8.5" stroke="#7dd3fc" stroke-width="1.4"/>
      </svg>`;
    case 'workspace':
      return `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" aria-hidden="true">
        <rect x="2.5" y="3.5" width="15" height="10.5" rx="2" stroke="#60a5fa" stroke-width="1.6"/>
        <path d="M6.5 16.5h7M10 14v2.5" stroke="#60a5fa" stroke-width="1.6" stroke-linecap="round"/>
      </svg>`;
    case 'codeFolder':
    case 'headerFolder':
    case 'scriptFolder':
    case 'docFolder':
    case 'shellFolder':
    case 'folder':
      return `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" aria-hidden="true">
        <path d="M2.5 5.25C2.5 4.28 3.28 3.5 4.25 3.5H7.7c.46 0 .9.18 1.22.51l.98.99h5.85c.97 0 1.75.78 1.75 1.75v8c0 .97-.78 1.75-1.75 1.75H4.25c-.97 0-1.75-.78-1.75-1.75v-9.5Z" fill="#3b82f6" fill-opacity="0.88"/>
        <path d="M2.5 7.25h15v7.5c0 .97-.78 1.75-1.75 1.75H4.25c-.97 0-1.75-.78-1.75-1.75v-7.5Z" fill="#60a5fa"/>
      </svg>`;
    case 'code':
      return `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" aria-hidden="true">
        <path d="M5 2.5h6.5L15.5 6.5v11H5a1.5 1.5 0 0 1-1.5-1.5V4A1.5 1.5 0 0 1 5 2.5Z" fill="rgba(56, 189, 248, 0.16)" stroke="#38bdf8" stroke-width="1.4" stroke-linejoin="round"/>
        <path d="M8 10.2 6.2 12l1.8 1.8M12 10.2l1.8 1.8-1.8 1.8" stroke="#7dd3fc" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>`;
    case 'binary':
      return `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" aria-hidden="true">
        <rect x="3.5" y="3.5" width="13" height="13" rx="2.5" fill="rgba(16, 185, 129, 0.16)" stroke="#34d399" stroke-width="1.4"/>
        <path d="M7.2 8.2v3.6M10 8.2h2.2v3.6H10z" stroke="#6ee7b7" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>`;
    case 'doc':
      return `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" aria-hidden="true">
        <path d="M5 2.5h6.5L15.5 6.5v11H5a1.5 1.5 0 0 1-1.5-1.5V4A1.5 1.5 0 0 1 5 2.5Z" fill="rgba(167, 139, 250, 0.16)" stroke="#a78bfa" stroke-width="1.4" stroke-linejoin="round"/>
        <path d="M6.8 9.5h6.4M6.8 12.2h6.4M6.8 14.9h4.2" stroke="#c4b5fd" stroke-width="1.35" stroke-linecap="round"/>
      </svg>`;
    case 'back':
      return `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true"><path d="M9.75 3.5 5.25 8l4.5 4.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case 'forward':
      return `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true"><path d="M6.25 3.5 10.75 8l-4.5 4.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case 'up':
      return `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true"><path d="M8 12.5V3.75M4.25 7.5 8 3.75l3.75 3.75" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case 'refresh':
      return `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true"><path d="M13 8a5 5 0 1 1-1.35-3.42M13 3.25v2.6h-2.6" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    case 'search':
      return `<svg viewBox="0 0 16 16" width="13" height="13" fill="none" aria-hidden="true"><circle cx="7.25" cy="7.25" r="4.25" stroke="currentColor" stroke-width="1.5"/><path d="m10.5 10.5 2.75 2.75" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;
    case 'chevron':
      return `<svg viewBox="0 0 12 12" width="11" height="11" fill="none" aria-hidden="true"><path d="M4.5 2.75 7.75 6 4.5 9.25" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    default:
      return `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" aria-hidden="true">
        <path d="M5 2.5h6.5L15.5 6.5v11H5a1.5 1.5 0 0 1-1.5-1.5V4A1.5 1.5 0 0 1 5 2.5Z" fill="rgba(148, 163, 184, 0.14)" stroke="#94a3b8" stroke-width="1.4" stroke-linejoin="round"/>
        <path d="M11.5 2.5v4h4" stroke="#94a3b8" stroke-width="1.4" stroke-linejoin="round"/>
      </svg>`;
  }
}

async function fetchDirectoryEntries(api, dirPath) {
  const query = encodeURIComponent(dirPath || '');
  const url = `/api/files?dir=${query}`;

  let payload;
  if (api && typeof api.files === 'function') {
    payload = await api.files(dirPath || '');
  } else if (api && typeof api.fetchJson === 'function') {
    payload = await api.fetchJson(url);
  } else if (api && typeof api.get === 'function') {
    payload = await api.get(url);
  } else {
    const response = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const errJson = await response.json();
        if (errJson && errJson.error) detail = errJson.error;
      } catch {
        // Ignore non-JSON error body
      }
      throw new Error(detail);
    }
    payload = await response.json();
  }

  if (payload && typeof payload === 'object' && !Array.isArray(payload) && payload.ok === false) {
    throw new Error(typeof payload.error === 'string' && payload.error ? payload.error : 'Directory listing failed');
  }

  const rawList = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.entries)
      ? payload.entries
      : Array.isArray(payload?.items)
        ? payload.items
        : Array.isArray(payload?.files)
          ? payload.files
          : [];

  const resolvedDir = normalizeDirPath(
    typeof payload?.dir === 'string' ? payload.dir : dirPath
  );

  const entries = rawList
    .filter((item) => item && typeof item.name === 'string' && item.name.length > 0)
    .map((item) => {
      const isDir = Boolean(
        item.isDir ??
        item.isDirectory ??
        (item.type === 'dir' || item.type === 'directory' || item.kind === 'dir')
      );
      const entryPath = normalizeDirPath(
        item.path || (resolvedDir ? `${resolvedDir}/${item.name}` : item.name)
      );
      const size = isDir ? 0 : Number(item.size ?? 0);
      const meta = classifyEntry(item.name, isDir);
      const mtime = item.mtime ?? item.modified ?? item.mtimeMs ?? null;
      const entryType = typeof item.type === 'string' && item.type ? item.type : (isDir ? 'dir' : 'file');
      const permissions = formatPermissions({ ...item, path: entryPath, type: entryType }, isDir);
      return {
        name: item.name,
        path: entryPath,
        isDir,
        type: entryType,
        size: Number.isFinite(size) ? size : 0,
        mtime,
        permissions,
        category: meta.category,
        kindLabel: meta.label,
        badgeTone: meta.badgeTone,
      };
    });

  return { dir: resolvedDir, entries };
}

function shouldInspectBinary(entry) {
  if (!entry || entry.isDir || !entry.path) return false;
  const normalizedPath = normalizeDirPath(entry.path);
  if (normalizedPath.startsWith('build/')) return true;

  const lower = String(entry.name || '').toLowerCase();
  const dotIdx = lower.lastIndexOf('.');
  if (dotIdx > 0) {
    const ext = lower.slice(dotIdx + 1);
    return BINARY_EXTENSIONS.has(ext);
  }
  if (!lower || lower.startsWith('.')) return false;
  if (CODE_FILENAMES.has(lower) || DOC_FILENAMES.has(lower)) return false;
  return true;
}

function formatHexAddress(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return null;
  return `0x${num.toString(16)}`;
}

function formatInspectBadge(info) {
  if (!info || typeof info.format !== 'string' || !info.format) return null;
  const format = info.format.toUpperCase();
  const parts = [format];
  const details = [`Format: ${format}`];

  if (info.e_entry !== undefined && info.e_entry !== null) {
    const entryHex = formatHexAddress(info.e_entry);
    if (entryHex) {
      parts.push(`e_entry ${entryHex}`);
      details.push(`e_entry: ${entryHex}`);
    }
  }
  if (info.e_phnum !== undefined && info.e_phnum !== null && Number.isFinite(Number(info.e_phnum))) {
    const phnum = Number(info.e_phnum);
    parts.push(`e_phnum ${phnum}`);
    details.push(`e_phnum: ${phnum}`);
  }
  if (info.e_shnum !== undefined && info.e_shnum !== null && Number.isFinite(Number(info.e_shnum))) {
    details.push(`e_shnum: ${Number(info.e_shnum)}`);
  }
  if (info.e_machine !== undefined && info.e_machine !== null && Number.isFinite(Number(info.e_machine))) {
    details.push(`e_machine: 0x${Number(info.e_machine).toString(16)}`);
  }
  if (
    (format === 'PE64' || format === 'PE32') &&
    info.number_of_sections !== undefined &&
    Number.isFinite(Number(info.number_of_sections))
  ) {
    const sections = Number(info.number_of_sections);
    parts.push(`${sections} sec`);
    details.push(`sections: ${sections}`);
  }
  if (info.machine !== undefined && info.machine !== null && Number.isFinite(Number(info.machine))) {
    const machHex = `0x${Number(info.machine).toString(16).padStart(4, '0')}`;
    if (format === 'PE64' || format === 'PE32') {
      parts.push(`mach ${machHex}`);
    }
    details.push(`machine: ${machHex}`);
  }
  if (info.size_bytes !== undefined && Number.isFinite(Number(info.size_bytes))) {
    details.push(`size: ${formatSize(info.size_bytes, false)}`);
  }

  return {
    format,
    label: parts.join(' • '),
    tooltip: details.join(' | '),
  };
}

async function fetchBinaryInspection(api, relPath) {
  if (!relPath) return null;
  try {
    let payload = null;
    if (api && typeof api.inspect === 'function') {
      payload = await api.inspect?.(relPath);
    } else {
      const url = `/api/inspect?path=${encodeURIComponent(relPath)}`;
      if (api && typeof api.fetchJson === 'function') {
        payload = await api.fetchJson(url);
      } else if (api && typeof api.get === 'function') {
        payload = await api.get(url);
      } else if (typeof fetch === 'function') {
        const response = await fetch(url, {
          method: 'GET',
          headers: { Accept: 'application/json' },
        });
        if (!response.ok) return null;
        payload = await response.json();
      }
    }
    if (!payload || payload.ok === false || typeof payload.format !== 'string' || !payload.format) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function extractManifestInfo(payload) {
  if (!payload || typeof payload !== 'object' || payload.ok === false) return null;

  let rawCount = null;
  if (Array.isArray(payload)) {
    rawCount = payload.length;
  } else if (payload.count !== undefined && payload.count !== null && Number.isFinite(Number(payload.count))) {
    rawCount = Number(payload.count);
  } else if (Array.isArray(payload.packages)) {
    rawCount = payload.packages.length;
  }

  if (rawCount === null || !Number.isFinite(rawCount) || rawCount < 0) return null;

  const count = Math.floor(rawCount);
  const details = [`Ed25519 Signed Package Manifest: ${count} pkgs`];
  if (typeof payload.version === 'string' && payload.version) {
    details.push(`version: ${payload.version}`);
  }
  if (payload.storeExists === false) {
    details.push('store: not initialized');
  } else if (payload.storeExists === true) {
    details.push('store: active');
  }

  return {
    count,
    label: `Ed25519 Manifest: ${count} pkgs`,
    tooltip: details.join(' | '),
    state: count > 0 ? 'verified' : 'empty',
  };
}

function getInitialPkgManifest() {
  if (typeof window === 'undefined' || !window.__KIRA_INITIAL_DATA) return null;
  return window.__KIRA_INITIAL_DATA.pkgManifest ?? null;
}

async function fetchPkgManifest(api) {
  const fallback = getInitialPkgManifest();
  try {
    let payload = null;
    if (api && typeof api.pkgManifest === 'function') {
      payload = await api.pkgManifest?.();
    } else if (fallback) {
      payload = fallback;
    } else if (api && typeof api.fetchJson === 'function') {
      payload = await api.fetchJson('/api/pkg-manifest');
    } else if (api && typeof api.get === 'function') {
      payload = await api.get('/api/pkg-manifest');
    } else if (typeof fetch === 'function') {
      const response = await fetch('/api/pkg-manifest', {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (response.ok) {
        payload = await response.json();
      }
    }
    return extractManifestInfo(payload) || extractManifestInfo(fallback);
  } catch {
    return extractManifestInfo(fallback);
  }
}

function extractStoreAuditInfo(payload) {
  if (!payload || typeof payload !== 'object') return null;
  if (typeof payload.ok !== 'boolean') return null;

  const isOk = payload.ok === true;
  const rawMode =
    typeof payload.store_mode === 'string'
      ? payload.store_mode.trim()
      : typeof payload.storeMode === 'string'
        ? payload.storeMode.trim()
        : '';
  const mode = rawMode && rawMode !== '0000' ? rawMode : '';

  const label = isOk
    ? (mode ? `Store OK · ${mode}` : 'Store OK')
    : 'Store WARN';

  const details = [`Package Store Audit: ${isOk ? 'OK' : 'WARN'}`];
  if (rawMode) {
    details.push(`mode: ${rawMode}`);
  }
  if (payload.checked !== undefined && Number.isFinite(Number(payload.checked))) {
    details.push(`checked: ${Number(payload.checked)}`);
  }
  if (payload.passed !== undefined && Number.isFinite(Number(payload.passed))) {
    details.push(`passed: ${Number(payload.passed)}`);
  }
  if (payload.failed !== undefined && Number.isFinite(Number(payload.failed))) {
    details.push(`failed: ${Number(payload.failed)}`);
  }
  if (Array.isArray(payload.issues) && payload.issues.length > 0) {
    details.push(`issues: ${payload.issues.slice(0, 2).join('; ')}`);
  } else if (!isOk && typeof payload.error === 'string' && payload.error) {
    details.push(`error: ${payload.error}`);
  }
  if (typeof payload.version === 'string' && payload.version) {
    details.push(`version: ${payload.version}`);
  }

  return {
    ok: isOk,
    mode: rawMode || null,
    label,
    tooltip: details.join(' | '),
    state: isOk ? 'ok' : 'warn',
  };
}

function getInitialPkgAudit() {
  if (typeof window === 'undefined' || !window.__KIRA_INITIAL_DATA) return null;
  return window.__KIRA_INITIAL_DATA.pkgAudit ?? null;
}

async function fetchPkgAudit(api) {
  const fallback = getInitialPkgAudit();
  try {
    let payload = null;
    if (api && typeof api.pkgAudit === 'function') {
      payload = await api.pkgAudit?.();
    } else if (fallback) {
      payload = fallback;
    } else if (api && typeof api.fetchJson === 'function') {
      payload = await api.fetchJson('/api/pkg-audit');
    } else if (api && typeof api.get === 'function') {
      payload = await api.get('/api/pkg-audit');
    } else if (typeof fetch === 'function') {
      const response = await fetch('/api/pkg-audit', {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
      if (!payload && !response.ok) {
        payload = { ok: false, error: `HTTP ${response.status}` };
      }
    }
    return extractStoreAuditInfo(payload) || extractStoreAuditInfo(fallback);
  } catch (err) {
    const fallbackInfo = extractStoreAuditInfo(fallback);
    if (fallbackInfo) return fallbackInfo;
    return extractStoreAuditInfo({
      ok: false,
      error: err instanceof Error ? err.message : String(err || 'Audit unavailable'),
    });
  }
}

export function createFilesApp(apiOrContainer = {}, ctx = null) {
  injectStyles();

  const isMountContainer =
    typeof Element !== 'undefined' && apiOrContainer instanceof Element;
  const mountTarget = isMountContainer ? apiOrContainer : null;
  const api = isMountContainer ? (ctx?.api || {}) : (apiOrContainer || {});

  const state = {
    currentDir: '',
    entries: [],
    filterQuery: '',
    sortBy: 'name',
    sortAsc: true,
    viewMode: 'list',
    selectedPath: null,
    history: [''],
    historyIndex: 0,
    loading: false,
    error: null,
    isVirtualFallback: false,
    requestSeq: 0,
    inspectSeq: 0,
    inspectLoading: false,
    inspectResult: null,
    inspectCache: new Map(),
    pkgManifest: extractManifestInfo(getInitialPkgManifest()),
    manifestSeq: 0,
    pkgAudit: extractStoreAuditInfo(getInitialPkgAudit()),
    auditSeq: 0,
  };

  const root = document.createElement('div');
  root.className = 'kf-root';
  root.setAttribute('data-app', 'kira-files');
  root.tabIndex = 0;

  // Left Translucent Sidebar
  const sidebar = document.createElement('aside');
  sidebar.className = 'kf-sidebar';
  sidebar.setAttribute('aria-label', 'Workspace Locations');

  const sidebarScroll = document.createElement('div');
  sidebarScroll.className = 'kf-sidebar-scroll';

  const favoritesHeading = document.createElement('div');
  favoritesHeading.className = 'kf-sidebar-heading';
  favoritesHeading.textContent = 'Favorites';

  const favoritesList = document.createElement('ul');
  favoritesList.className = 'kf-sidebar-list-compact';
  favoritesList.setAttribute('aria-label', 'Finder Quick-Access Roots');
  favoritesList.setAttribute('data-finder-roots', 'true');

  const finderRootButtons = new Map();
  for (const rootLoc of FINDER_QUICK_ROOTS) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'kf-sidebar-item';
    btn.dataset.path = rootLoc.path;
    btn.dataset.finderRoot = rootLoc.id;
    btn.title = rootLoc.title;
    btn.innerHTML =
      `<span class="kf-sidebar-icon">${getSvgIcon(rootLoc.icon)}</span>` +
      `<span class="kf-sidebar-label">${rootLoc.label}</span>` +
      (rootLoc.badge ? `<span class="kf-sidebar-pill">${rootLoc.badge}</span>` : '');
    btn.addEventListener('click', () => navigateTo(rootLoc.path, true));
    li.appendChild(btn);
    favoritesList.appendChild(li);
    finderRootButtons.set(rootLoc.path, btn);
  }

  const sidebarDivider = document.createElement('div');
  sidebarDivider.className = 'kf-sidebar-divider';
  sidebarDivider.setAttribute('aria-hidden', 'true');

  const sidebarHeading = document.createElement('div');
  sidebarHeading.className = 'kf-sidebar-heading';
  sidebarHeading.textContent = 'Locations';

  const sidebarList = document.createElement('ul');
  sidebarList.className = 'kf-sidebar-list-compact';

  const sidebarButtons = new Map();
  for (const loc of SIDEBAR_LOCATIONS) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'kf-sidebar-item';
    btn.dataset.path = loc.path;
    btn.title = loc.path ? `/${loc.path}` : 'Workspace Root';
    btn.innerHTML = `<span class="kf-sidebar-icon">${getSvgIcon(loc.icon)}</span><span class="kf-sidebar-label">${loc.label}</span>`;
    btn.addEventListener('click', () => navigateTo(loc.path, true));
    li.appendChild(btn);
    sidebarList.appendChild(li);
    sidebarButtons.set(loc.path, btn);
  }

  sidebarScroll.append(favoritesHeading, favoritesList, sidebarDivider, sidebarHeading, sidebarList);

  const sidebarFooter = document.createElement('div');
  sidebarFooter.className = 'kf-sidebar-footer';
  sidebarFooter.innerHTML = '<span>KiraFiles</span><span>v0.1.0-alpha</span>';

  sidebar.append(sidebarScroll, sidebarFooter);

  // Right Main Pane
  const main = document.createElement('section');
  main.className = 'kf-main';

  // Toolbar with Nav + Breadcrumbs + Filter
  const toolbar = document.createElement('header');
  toolbar.className = 'kf-toolbar';

  const navGroup = document.createElement('div');
  navGroup.className = 'kf-nav-group';

  const backBtn = document.createElement('button');
  backBtn.type = 'button';
  backBtn.className = 'kf-icon-btn';
  backBtn.title = 'Back';
  backBtn.setAttribute('aria-label', 'Back');
  backBtn.innerHTML = getSvgIcon('back');
  backBtn.addEventListener('click', () => {
    if (state.historyIndex > 0) {
      state.historyIndex -= 1;
      loadDirectory(state.history[state.historyIndex]);
    }
  });

  const forwardBtn = document.createElement('button');
  forwardBtn.type = 'button';
  forwardBtn.className = 'kf-icon-btn';
  forwardBtn.title = 'Forward';
  forwardBtn.setAttribute('aria-label', 'Forward');
  forwardBtn.innerHTML = getSvgIcon('forward');
  forwardBtn.addEventListener('click', () => {
    if (state.historyIndex < state.history.length - 1) {
      state.historyIndex += 1;
      loadDirectory(state.history[state.historyIndex]);
    }
  });

  const upBtn = document.createElement('button');
  upBtn.type = 'button';
  upBtn.className = 'kf-icon-btn';
  upBtn.title = 'Parent Folder';
  upBtn.setAttribute('aria-label', 'Parent Folder');
  upBtn.innerHTML = getSvgIcon('up');
  upBtn.addEventListener('click', () => {
    if (state.currentDir) {
      navigateTo(getParentDir(state.currentDir), true);
    }
  });

  const refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.className = 'kf-icon-btn';
  refreshBtn.title = 'Refresh';
  refreshBtn.setAttribute('aria-label', 'Refresh');
  refreshBtn.innerHTML = getSvgIcon('refresh');
  refreshBtn.addEventListener('click', () => {
    loadDirectory(state.currentDir);
    loadPkgManifest();
    loadPkgAudit();
  });

  navGroup.append(backBtn, forwardBtn, upBtn, refreshBtn);

  const breadcrumbs = document.createElement('nav');
  breadcrumbs.className = 'kf-breadcrumbs';
  breadcrumbs.setAttribute('aria-label', 'Breadcrumb');

  const quickChipsGroup = document.createElement('div');
  quickChipsGroup.className = 'kf-quick-chips';
  quickChipsGroup.setAttribute('role', 'group');
  quickChipsGroup.setAttribute('aria-label', 'Quick folder navigation');

  const quickChipButtons = new Map();
  for (const chip of QUICK_JUMP_CHIPS) {
    const chipBtn = document.createElement('button');
    chipBtn.type = 'button';
    chipBtn.className = 'kira-files-quick-chip';
    chipBtn.dataset.path = chip.path;
    chipBtn.textContent = chip.label;
    chipBtn.title = `Jump to /${chip.path}`;
    chipBtn.setAttribute('aria-pressed', 'false');
    chipBtn.addEventListener('click', () => navigateTo(chip.path, true));
    quickChipsGroup.appendChild(chipBtn);
    quickChipButtons.set(chip.path, chipBtn);
  }

  const searchWrap = document.createElement('div');
  searchWrap.className = 'kf-search-wrap';
  searchWrap.innerHTML = `<span class="kf-search-icon">${getSvgIcon('search')}</span>`;
  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'kf-search-input';
  searchInput.placeholder = 'Filter folder...';
  searchInput.setAttribute('aria-label', 'Filter current directory');
  searchInput.addEventListener('input', () => {
    state.filterQuery = searchInput.value.trim().toLowerCase();
    renderTable();
  });
  searchWrap.appendChild(searchInput);

  const containmentBadge = document.createElement('span');
  containmentBadge.className = 'kf-containment-badge';
  containmentBadge.setAttribute('data-security', 'realpath-containment');
  containmentBadge.title = 'Path traversal blocked via canonical realpath() workspace containment';
  containmentBadge.innerHTML =
    '<span class="kf-containment-dot" aria-hidden="true"></span><span class="kf-containment-text">realpath() Containment</span>';

  const viewToggle = document.createElement('div');
  viewToggle.className = 'kf-view-toggle';
  viewToggle.setAttribute('role', 'group');
  viewToggle.setAttribute('aria-label', 'View mode');

  const listViewBtn = document.createElement('button');
  listViewBtn.type = 'button';
  listViewBtn.className = 'kf-view-btn is-active';
  listViewBtn.title = 'List View';
  listViewBtn.setAttribute('aria-label', 'List View');
  listViewBtn.setAttribute('aria-pressed', 'true');
  listViewBtn.innerHTML = getSvgIcon('viewList');

  const gridViewBtn = document.createElement('button');
  gridViewBtn.type = 'button';
  gridViewBtn.className = 'kf-view-btn';
  gridViewBtn.title = 'Grid View';
  gridViewBtn.setAttribute('aria-label', 'Grid View');
  gridViewBtn.setAttribute('aria-pressed', 'false');
  gridViewBtn.innerHTML = getSvgIcon('viewGrid');

  function setViewMode(mode) {
    state.viewMode = mode === 'grid' ? 'grid' : 'list';
    const isGrid = state.viewMode === 'grid';
    listViewBtn.classList.toggle('is-active', !isGrid);
    listViewBtn.setAttribute('aria-pressed', !isGrid ? 'true' : 'false');
    gridViewBtn.classList.toggle('is-active', isGrid);
    gridViewBtn.setAttribute('aria-pressed', isGrid ? 'true' : 'false');
    renderTable();
  }

  listViewBtn.addEventListener('click', () => setViewMode('list'));
  gridViewBtn.addEventListener('click', () => setViewMode('grid'));
  viewToggle.append(listViewBtn, gridViewBtn);

  toolbar.append(navGroup, breadcrumbs, viewToggle, searchWrap);

  const quickBar = document.createElement('div');
  quickBar.className = 'kf-quickbar';
  quickBar.setAttribute('aria-label', 'Quick Jump Locations');
  quickBar.append(quickChipsGroup, containmentBadge);

  // Directory Table Container
  const tableWrap = document.createElement('div');
  tableWrap.className = 'kf-table-wrap';
  tableWrap.tabIndex = 0;
  tableWrap.setAttribute('aria-label', 'Directory entries');

  const table = document.createElement('table');
  table.className = 'kf-table';

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');

  const columns = [
    { key: 'name', label: 'Name', cls: 'kf-col-name' },
    { key: 'kind', label: 'Kind', cls: 'kf-col-kind' },
    { key: 'size', label: 'Size', cls: 'kf-col-size' },
  ];

  const thMap = new Map();
  for (const col of columns) {
    const th = document.createElement('th');
    th.className = col.cls;
    th.textContent = col.label;
    th.addEventListener('click', () => {
      if (state.sortBy === col.key) {
        state.sortAsc = !state.sortAsc;
      } else {
        state.sortBy = col.key;
        state.sortAsc = true;
      }
      renderTable();
    });
    headRow.appendChild(th);
    thMap.set(col.key, th);
  }
  thead.appendChild(headRow);

  const tbody = document.createElement('tbody');
  table.append(thead, tbody);

  const stateOverlay = document.createElement('div');
  stateOverlay.className = 'kf-state';
  stateOverlay.hidden = true;

  const gridContainer = document.createElement('div');
  gridContainer.className = 'kf-grid';
  gridContainer.setAttribute('role', 'list');
  gridContainer.setAttribute('aria-label', 'Directory grid');
  gridContainer.hidden = true;

  tableWrap.append(table, gridContainer, stateOverlay);

  // Status & Quick-Look Metadata Footer Bar
  const statusBar = document.createElement('footer');
  statusBar.className = 'kf-statusbar';
  statusBar.setAttribute('aria-live', 'polite');

  const statusPrimary = document.createElement('div');
  statusPrimary.className = 'kf-status-primary';

  const statusCount = document.createElement('span');
  statusCount.className = 'kf-status-summary';

  const statusSelectedPath = document.createElement('span');
  statusSelectedPath.className = 'kf-status-path';
  statusSelectedPath.hidden = true;

  statusPrimary.append(statusCount, statusSelectedPath);

  const statusMeta = document.createElement('div');
  statusMeta.className = 'kf-status-meta';

  const statusInspectBadge = document.createElement('span');
  statusInspectBadge.className = 'kira-inspect-badge';
  statusInspectBadge.hidden = true;

  const statusKindBadge = document.createElement('span');
  statusKindBadge.className = 'kf-kind-badge';
  statusKindBadge.hidden = true;

  const statusSelectedSize = document.createElement('span');
  statusSelectedSize.className = 'kf-status-size';
  statusSelectedSize.hidden = true;

  const statusManifestBadge = document.createElement('span');
  statusManifestBadge.className = 'kira-manifest-badge';
  statusManifestBadge.hidden = true;

  const statusStoreAuditBadge = document.createElement('span');
  statusStoreAuditBadge.className = 'kira-store-audit-badge';
  statusStoreAuditBadge.hidden = true;

  const statusPath = document.createElement('span');
  statusPath.className = 'kf-status-path is-muted';

  statusMeta.append(
    statusInspectBadge,
    statusKindBadge,
    statusSelectedSize,
    statusManifestBadge,
    statusStoreAuditBadge,
    statusPath
  );
  statusBar.append(statusPrimary, statusMeta);

  // File Metadata Preview Strip (Size, Permissions, Modified Timestamp)
  const metaPreview = document.createElement('section');
  metaPreview.className = 'kf-meta-preview';
  metaPreview.setAttribute('data-role', 'metadata-preview');
  metaPreview.setAttribute('aria-label', 'Selected item metadata preview');

  main.append(toolbar, quickBar, tableWrap, metaPreview, statusBar);
  root.append(sidebar, main);

  function updateSidebarSelection() {
    const cur = state.currentDir;
    let bestSidebarMatch = null;
    for (const locPath of sidebarButtons.keys()) {
      const matches =
        locPath === ''
          ? cur === ''
          : cur === locPath || cur.startsWith(`${locPath}/`);
      if (matches && (bestSidebarMatch === null || locPath.length > bestSidebarMatch.length)) {
        bestSidebarMatch = locPath;
      }
    }
    for (const [locPath, btn] of sidebarButtons.entries()) {
      btn.classList.toggle('is-active', locPath === bestSidebarMatch);
    }
    let bestFinderMatch = null;
    for (const rootPath of finderRootButtons.keys()) {
      const matches =
        rootPath === ''
          ? cur === ''
          : cur === rootPath || cur.startsWith(`${rootPath}/`);
      if (matches && (bestFinderMatch === null || rootPath.length > bestFinderMatch.length)) {
        bestFinderMatch = rootPath;
      }
    }
    for (const [rootPath, btn] of finderRootButtons.entries()) {
      btn.classList.toggle('is-active', rootPath === bestFinderMatch);
    }
    let bestChipMatch = null;
    for (const chipPath of quickChipButtons.keys()) {
      const matches = cur === chipPath || cur.startsWith(`${chipPath}/`);
      if (matches && (bestChipMatch === null || chipPath.length > bestChipMatch.length)) {
        bestChipMatch = chipPath;
      }
    }
    for (const [chipPath, btn] of quickChipButtons.entries()) {
      const isActive = chipPath === bestChipMatch;
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
    }
  }

  function updateNavButtons() {
    backBtn.disabled = state.historyIndex <= 0;
    forwardBtn.disabled = state.historyIndex >= state.history.length - 1;
    upBtn.disabled = !state.currentDir;
  }

  function renderBreadcrumbs() {
    if (!breadcrumbs) return;
    breadcrumbs.textContent = '';

    const cleanDir = normalizeDirPath(state.currentDir);
    const segments = cleanDir ? cleanDir.split('/').filter(Boolean) : [];

    const appendCrumb = (label, targetPath, isCurrent, depth) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `kf-crumb${isCurrent ? ' is-current' : ' is-parent'}`;
      btn.textContent = label;
      btn.dataset.path = targetPath;
      btn.dataset.depth = String(depth);
      if (isCurrent) {
        btn.setAttribute('aria-current', 'location');
        btn.title = targetPath ? `/${targetPath}` : 'Workspace Root';
      } else {
        btn.title = targetPath ? `Go to /${targetPath}` : 'Go to Workspace Root';
        btn.addEventListener('click', () => {
          if (targetPath !== cleanDir) {
            navigateTo(targetPath, true);
          }
        });
      }
      breadcrumbs.appendChild(btn);
    };

    const activeFinderRoot = FINDER_ROOT_BY_PATH.get(cleanDir) || null;
    const rootIconSpan = document.createElement('span');
    rootIconSpan.className = 'kf-crumb-root-icon';
    rootIconSpan.setAttribute('aria-hidden', 'true');
    rootIconSpan.innerHTML = getSvgIcon(activeFinderRoot ? activeFinderRoot.icon : 'home');
    breadcrumbs.appendChild(rootIconSpan);

    appendCrumb('Home', '', segments.length === 0, 0);

    let accum = '';
    segments.forEach((seg, idx) => {
      accum = accum ? `${accum}/${seg}` : seg;
      const targetPath = accum;

      const sep = document.createElement('span');
      sep.className = 'kf-crumb-sep';
      sep.setAttribute('aria-hidden', 'true');
      sep.innerHTML = getSvgIcon('chevron');
      breadcrumbs.appendChild(sep);

      const finderMeta = FINDER_ROOT_BY_PATH.get(targetPath);
      const displayLabel = finderMeta && idx === segments.length - 1 ? finderMeta.label : seg;
      appendCrumb(displayLabel, targetPath, idx === segments.length - 1, idx + 1);
    });

    if (state.isVirtualFallback) {
      const virtualPill = document.createElement('span');
      virtualPill.className = 'kf-virtual-pill';
      virtualPill.textContent = 'Preview';
      virtualPill.title = 'Safe fallback preview (directory not yet populated on disk)';
      breadcrumbs.appendChild(virtualPill);
    }

    if (typeof breadcrumbs.scrollTo === 'function') {
      try {
        breadcrumbs.scrollTo({ left: breadcrumbs.scrollWidth, behavior: 'smooth' });
      } catch {
        breadcrumbs.scrollLeft = breadcrumbs.scrollWidth;
      }
    } else {
      breadcrumbs.scrollLeft = breadcrumbs.scrollWidth;
    }
  }

  function getVisibleEntries() {
    const q = state.filterQuery;
    const filtered = q
      ? state.entries.filter((e) => e.name.toLowerCase().includes(q))
      : [...state.entries];

    const dirSign = state.sortAsc ? 1 : -1;
    filtered.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      if (state.sortBy === 'size') {
        if (a.size !== b.size) return (a.size - b.size) * dirSign;
      } else if (state.sortBy === 'kind') {
        const cmp = a.kindLabel.localeCompare(b.kindLabel, undefined, { sensitivity: 'base' });
        if (cmp !== 0) return cmp * dirSign;
      }
      return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }) * dirSign;
    });

    return filtered;
  }

  function updateSortHeaders() {
    for (const col of columns) {
      const th = thMap.get(col.key);
      if (!th) continue;
      const indicator = state.sortBy === col.key ? (state.sortAsc ? ' ▲' : ' ▼') : '';
      th.textContent = `${col.label}${indicator}`;
    }
  }

  function renderManifestBadge() {
    const info = state.pkgManifest;
    if (info) {
      statusManifestBadge.hidden = false;
      statusManifestBadge.textContent = info.label;
      statusManifestBadge.title = info.tooltip;
      statusManifestBadge.dataset.count = String(info.count);
      statusManifestBadge.dataset.state = info.state;
    } else {
      statusManifestBadge.hidden = true;
      statusManifestBadge.textContent = '';
      statusManifestBadge.removeAttribute('data-count');
      statusManifestBadge.removeAttribute('data-state');
    }
  }

  function renderStoreAuditBadge() {
    const info = state.pkgAudit;
    if (info) {
      statusStoreAuditBadge.hidden = false;
      statusStoreAuditBadge.textContent = info.label;
      statusStoreAuditBadge.title = info.tooltip;
      statusStoreAuditBadge.dataset.state = info.state;
      if (info.mode) {
        statusStoreAuditBadge.dataset.mode = info.mode;
      } else {
        statusStoreAuditBadge.removeAttribute('data-mode');
      }
    } else {
      statusStoreAuditBadge.hidden = true;
      statusStoreAuditBadge.textContent = '';
      statusStoreAuditBadge.removeAttribute('data-state');
      statusStoreAuditBadge.removeAttribute('data-mode');
    }
  }

  function buildItemCountSummary(visible = []) {
    const visibleCount = visible.length;
    const totalCount = state.entries.length;
    const isFiltered = Boolean(state.filterQuery);
    const folderCount = visible.filter((e) => e.isDir).length;
    const fileCount = visibleCount - folderCount;
    const totalBytes = visible.reduce((sum, e) => sum + (e.isDir ? 0 : e.size), 0);

    const compactLabel = isFiltered
      ? `${visibleCount}/${totalCount} items`
      : `${visibleCount} item${visibleCount === 1 ? '' : 's'}`;

    const breakdown = [];
    if (folderCount > 0) breakdown.push(`${folderCount} dir${folderCount === 1 ? '' : 's'}`);
    if (fileCount > 0) breakdown.push(`${fileCount} file${fileCount === 1 ? '' : 's'}`);

    const head = isFiltered
      ? `${visibleCount} of ${totalCount} items`
      : `${visibleCount} item${visibleCount === 1 ? '' : 's'}`;

    const segments = [head];
    if (breakdown.length > 0) segments.push(breakdown.join(', '));
    if (fileCount > 0) segments.push(formatSize(totalBytes, false));

    const tooltipParts = [
      `${folderCount} folder${folderCount === 1 ? '' : 's'}`,
      `${fileCount} file${fileCount === 1 ? '' : 's'}`,
    ];
    if (fileCount > 0) tooltipParts.push(formatSize(totalBytes, false));
    if (isFiltered) tooltipParts.push(`filtered from ${totalCount}`);

    return {
      visibleCount,
      totalCount,
      compactLabel,
      fullLabel: segments.join(' • '),
      tooltip: tooltipParts.join(' · '),
    };
  }

  function renderMetadataPreview(selectedEntry) {
    if (!metaPreview) return;
    metaPreview.textContent = '';

    if (!selectedEntry || typeof selectedEntry !== 'object') {
      const hint = document.createElement('span');
      hint.className = 'kf-meta-hint';
      hint.textContent = 'Metadata Preview • ↑/↓ Select · ↵ Open · ⌫ Parent folder';
      metaPreview.appendChild(hint);
      return;
    }

    const isDir = Boolean(selectedEntry.isDir);
    const entryName =
      typeof selectedEntry.name === 'string' && selectedEntry.name.trim()
        ? selectedEntry.name
        : 'Unnamed';
    const entryPath =
      typeof selectedEntry.path === 'string' && selectedEntry.path
        ? selectedEntry.path
        : entryName;

    const identity = document.createElement('div');
    identity.className = 'kf-meta-identity';

    const icon = document.createElement('span');
    icon.className = 'kf-meta-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.innerHTML = getSvgIcon(selectedEntry.category || (isDir ? 'folder' : 'file'));

    const nameEl = document.createElement('span');
    nameEl.className = 'kf-meta-name';
    nameEl.textContent = isDir ? `${entryName}/` : entryName;
    nameEl.title = entryPath;

    identity.append(icon, nameEl);

    const fields = document.createElement('div');
    fields.className = 'kf-meta-fields';

    const makeField = (label, value, attrName, tooltip) => {
      const safeVal = value === null || value === undefined || value === '' ? '—' : String(value);
      const wrap = document.createElement('span');
      wrap.className = 'kf-meta-field';
      const lbl = document.createElement('span');
      lbl.className = 'kf-meta-label';
      lbl.textContent = label;
      const val = document.createElement('span');
      val.className = 'kf-meta-val';
      val.textContent = safeVal;
      val.setAttribute(`data-meta-${attrName}`, safeVal);
      if (tooltip) val.title = tooltip;
      wrap.append(lbl, val);
      return wrap;
    };

    const numericSize = Number(selectedEntry.size);
    const hasValidSize = !isDir && Number.isFinite(numericSize) && numericSize >= 0;
    const sizeLabel = formatSize(hasValidSize ? numericSize : null, isDir);
    const sizeTip = isDir
      ? 'Directory'
      : hasValidSize
        ? `${numericSize.toLocaleString()} bytes`
        : 'Size unavailable';
    const permLabel =
      (typeof selectedEntry.permissions === 'string' && selectedEntry.permissions.trim()) ||
      formatPermissions(selectedEntry, isDir);
    const modInfo = formatModifiedTimestamp(selectedEntry.mtime) || { label: '—', iso: '' };

    fields.append(
      makeField('Size', sizeLabel, 'size', sizeTip),
      makeField('Perms', permLabel, 'permissions', `Permissions: ${permLabel}`),
      makeField('Modified', modInfo.label, 'modified', modInfo.iso || 'Modified timestamp unavailable')
    );

    metaPreview.append(identity, fields);
  }

  function updateStatusBar(visible = []) {
    const dirLabel = state.currentDir ? `/${state.currentDir}` : '/';
    renderManifestBadge();
    renderStoreAuditBadge();

    if (state.loading) {
      renderMetadataPreview(null);
      statusBar.classList.remove('has-selection');
      statusCount.classList.remove('is-compact');
      statusCount.hidden = false;
      statusCount.textContent = 'Loading...';
      statusCount.title = '';
      statusSelectedPath.hidden = true;
      statusInspectBadge.hidden = true;
      statusKindBadge.hidden = true;
      statusSelectedSize.hidden = true;
      statusPath.hidden = false;
      statusPath.textContent = dirLabel;
      statusPath.title = dirLabel;
      return;
    }

    if (state.error) {
      renderMetadataPreview(null);
      statusBar.classList.remove('has-selection');
      statusCount.classList.remove('is-compact');
      statusCount.hidden = false;
      statusCount.textContent = 'Error';
      statusCount.title = '';
      statusSelectedPath.hidden = true;
      statusInspectBadge.hidden = true;
      statusKindBadge.hidden = true;
      statusSelectedSize.hidden = true;
      statusPath.hidden = false;
      statusPath.textContent = dirLabel;
      statusPath.title = dirLabel;
      return;
    }

    const itemSummary = buildItemCountSummary(visible);
    statusCount.dataset.role = 'item-count';
    statusCount.dataset.count = String(itemSummary.visibleCount);
    statusCount.dataset.total = String(itemSummary.totalCount);

    const selectedEntry = state.selectedPath
      ? visible.find((e) => e.path === state.selectedPath) || null
      : null;

    renderMetadataPreview(selectedEntry);

    if (selectedEntry) {
      statusBar.classList.add('has-selection');
      statusCount.hidden = false;
      statusCount.classList.add('is-compact');
      statusCount.textContent = itemSummary.compactLabel;
      statusCount.title = itemSummary.tooltip;
      statusPath.hidden = true;

      statusSelectedPath.hidden = false;
      statusSelectedPath.textContent = selectedEntry.path;
      statusSelectedPath.title = selectedEntry.path;

      const inspectBadge = formatInspectBadge(state.inspectResult);
      if (inspectBadge) {
        statusInspectBadge.hidden = false;
        statusInspectBadge.textContent = inspectBadge.label;
        statusInspectBadge.title = inspectBadge.tooltip;
        statusInspectBadge.dataset.format = inspectBadge.format;
        statusInspectBadge.dataset.state = 'ready';
      } else if (state.inspectLoading) {
        statusInspectBadge.hidden = false;
        statusInspectBadge.textContent = 'Inspecting…';
        statusInspectBadge.title = `Inspecting binary headers via /api/inspect (${selectedEntry.path})`;
        statusInspectBadge.removeAttribute('data-format');
        statusInspectBadge.dataset.state = 'loading';
      } else {
        statusInspectBadge.hidden = true;
        statusInspectBadge.textContent = '';
        statusInspectBadge.removeAttribute('data-format');
        statusInspectBadge.removeAttribute('data-state');
      }

      statusKindBadge.hidden = false;
      statusKindBadge.textContent = selectedEntry.kindLabel;
      statusKindBadge.dataset.tone = selectedEntry.badgeTone || 'default';

      statusSelectedSize.hidden = false;
      statusSelectedSize.textContent = formatSize(selectedEntry.size, selectedEntry.isDir);
      return;
    }

    statusBar.classList.remove('has-selection');
    statusCount.classList.remove('is-compact');
    statusSelectedPath.hidden = true;
    statusInspectBadge.hidden = true;
    statusKindBadge.hidden = true;
    statusSelectedSize.hidden = true;

    statusCount.hidden = false;
    statusCount.textContent = itemSummary.fullLabel;
    statusCount.title = itemSummary.tooltip;
    statusPath.hidden = false;
    statusPath.textContent = dirLabel;
    statusPath.title = dirLabel;
  }

  function renderTable() {
    updateSortHeaders();
    tbody.innerHTML = '';
    gridContainer.innerHTML = '';

    if (state.loading) {
      table.hidden = true;
      gridContainer.hidden = true;
      stateOverlay.hidden = false;
      stateOverlay.className = 'kf-state';
      stateOverlay.textContent = `Loading /${state.currentDir || ''}...`;
      updateStatusBar();
      return;
    }

    if (state.error) {
      table.hidden = true;
      gridContainer.hidden = true;
      stateOverlay.hidden = false;
      stateOverlay.className = 'kf-state kf-state-error';
      stateOverlay.innerHTML = '';
      const msg = document.createElement('div');
      msg.textContent = `Unable to load directory: ${state.error}`;
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.className = 'kf-retry-btn';
      retry.textContent = 'Retry';
      retry.addEventListener('click', () => loadDirectory(state.currentDir));
      stateOverlay.append(msg, retry);
      updateStatusBar();
      return;
    }

    const visible = getVisibleEntries();

    if (visible.length === 0) {
      table.hidden = true;
      gridContainer.hidden = true;
      stateOverlay.hidden = false;
      stateOverlay.className = 'kf-state';
      stateOverlay.textContent = state.filterQuery
        ? `No items matching "${state.filterQuery}"`
        : 'This folder is empty.';
    } else if (state.viewMode === 'grid') {
      table.hidden = true;
      gridContainer.hidden = false;
      stateOverlay.hidden = true;

      const frag = document.createDocumentFragment();
      for (const entry of visible) {
        const card = document.createElement('button');
        card.type = 'button';
        const isSelected = state.selectedPath === entry.path;
        card.className = `kf-grid-card${entry.isDir ? ' is-folder' : ''}${
          isSelected ? ' is-selected' : ''
        }`;
        card.dataset.path = entry.path;
        card.setAttribute('role', 'listitem');
        card.setAttribute('aria-selected', isSelected ? 'true' : 'false');
        card.title = entry.path;

        const iconSpan = document.createElement('span');
        iconSpan.className = 'kf-grid-icon';
        iconSpan.setAttribute('aria-hidden', 'true');
        iconSpan.innerHTML = getSvgIcon(entry.category);

        const nameSpan = document.createElement('span');
        nameSpan.className = 'kf-grid-name';
        nameSpan.textContent = entry.isDir ? `${entry.name}/` : entry.name;

        const metaSpan = document.createElement('span');
        metaSpan.className = 'kf-grid-meta';
        metaSpan.textContent = entry.isDir ? entry.kindLabel : formatSize(entry.size, false);

        card.append(iconSpan, nameSpan, metaSpan);

        card.addEventListener('click', () => {
          if (entry.isDir) {
            navigateTo(entry.path, true);
          } else {
            state.selectedPath = entry.path;
            inspectSelectedEntry(entry);
            renderTable();
            const focusedCard = gridContainer.querySelector('.kf-grid-card.is-selected');
            if (focusedCard && typeof focusedCard.focus === 'function') {
              focusedCard.focus({ preventScroll: true });
            }
            if (api && typeof api.onSelectFile === 'function') {
              api.onSelectFile(entry);
            }
          }
        });

        card.addEventListener('dblclick', () => {
          if (entry.isDir) {
            navigateTo(entry.path, true);
          } else if (api && typeof api.openFile === 'function') {
            api.openFile(entry.path, entry);
          }
        });

        frag.appendChild(card);
      }
      gridContainer.appendChild(frag);
    } else {
      table.hidden = false;
      gridContainer.hidden = true;
      stateOverlay.hidden = true;

      const frag = document.createDocumentFragment();
      for (const entry of visible) {
        const tr = document.createElement('tr');
        const isSelected = state.selectedPath === entry.path;
        tr.className = `kf-row${entry.isDir ? ' is-folder' : ''}${
          isSelected ? ' is-selected' : ''
        }`;
        tr.dataset.path = entry.path;
        tr.setAttribute('aria-selected', isSelected ? 'true' : 'false');

        const nameTd = document.createElement('td');
        const nameWrap = document.createElement('div');
        nameWrap.className = 'kf-name-cell';
        const iconSpan = document.createElement('span');
        iconSpan.className = 'kf-entry-icon';
        iconSpan.innerHTML = getSvgIcon(entry.category);
        const labelSpan = document.createElement('span');
        labelSpan.className = 'kf-entry-name';
        labelSpan.textContent = entry.isDir ? `${entry.name}/` : entry.name;
        labelSpan.title = entry.path;
        nameWrap.append(iconSpan, labelSpan);
        nameTd.appendChild(nameWrap);

        const kindTd = document.createElement('td');
        kindTd.className = 'kf-kind-cell';
        kindTd.textContent = entry.kindLabel;

        const sizeTd = document.createElement('td');
        sizeTd.className = 'kf-size-cell';
        sizeTd.textContent = formatSize(entry.size, entry.isDir);

        tr.append(nameTd, kindTd, sizeTd);

        tr.addEventListener('click', () => {
          if (entry.isDir) {
            navigateTo(entry.path, true);
          } else {
            state.selectedPath = entry.path;
            inspectSelectedEntry(entry);
            renderTable();
            if (api && typeof api.onSelectFile === 'function') {
              api.onSelectFile(entry);
            }
          }
        });

        tr.addEventListener('dblclick', () => {
          if (entry.isDir) {
            navigateTo(entry.path, true);
          } else if (api && typeof api.openFile === 'function') {
            api.openFile(entry.path, entry);
          }
        });

        frag.appendChild(tr);
      }
      tbody.appendChild(frag);
    }

    updateStatusBar(visible);
  }

  async function inspectSelectedEntry(entry) {
    const seq = ++state.inspectSeq;
    if (!shouldInspectBinary(entry)) {
      state.inspectLoading = false;
      state.inspectResult = null;
      return;
    }

    const relPath = normalizeDirPath(entry.path);
    if (state.inspectCache.has(relPath)) {
      state.inspectLoading = false;
      state.inspectResult = state.inspectCache.get(relPath);
      return;
    }

    state.inspectLoading = true;
    state.inspectResult = null;
    updateStatusBar(getVisibleEntries());

    const result = await fetchBinaryInspection(api, relPath);
    if (result) {
      state.inspectCache.set(relPath, result);
    }
    if (seq !== state.inspectSeq || state.selectedPath !== entry.path) return;

    state.inspectLoading = false;
    state.inspectResult = result;
    updateStatusBar(getVisibleEntries());
  }

  async function loadDirectory(dirPath) {
    const normalized = normalizeDirPath(dirPath);
    const reqId = ++state.requestSeq;
    state.currentDir = normalized;
    state.selectedPath = null;
    state.inspectSeq += 1;
    state.inspectLoading = false;
    state.inspectResult = null;
    state.inspectCache.clear();
    state.loading = true;
    state.error = null;
    state.isVirtualFallback = false;

    updateSidebarSelection();
    updateNavButtons();
    renderBreadcrumbs();
    renderTable();

    try {
      const result = await fetchDirectoryEntries(api, normalized);
      if (reqId !== state.requestSeq) return;
      state.currentDir = result.dir;
      state.entries = result.entries;
      state.loading = false;
      state.error = null;
      state.isVirtualFallback = false;
      updateSidebarSelection();
      updateNavButtons();
      renderBreadcrumbs();
      renderTable();
    } catch (err) {
      if (reqId !== state.requestSeq) return;
      const finderRoot = FINDER_ROOT_BY_PATH.get(normalized);
      if (finderRoot && Array.isArray(finderRoot.fallbackEntries)) {
        state.currentDir = normalized;
        state.entries = finderRoot.fallbackEntries.map((item) => {
          const isDir = Boolean(item.isDir);
          const entryPath = normalizeDirPath(item.path);
          const meta = classifyEntry(item.name, isDir);
          return {
            name: item.name,
            path: entryPath,
            isDir,
            type: isDir ? 'dir' : 'file',
            size: Number(item.size || 0),
            mtime: item.mtime || null,
            permissions: formatPermissions({ ...item, path: entryPath }, isDir),
            category: meta.category,
            kindLabel: meta.label,
            badgeTone: meta.badgeTone,
          };
        });
        state.loading = false;
        state.error = null;
        state.isVirtualFallback = true;
        updateSidebarSelection();
        updateNavButtons();
        renderBreadcrumbs();
        renderTable();
        return;
      }
      state.loading = false;
      state.error = err instanceof Error ? err.message : String(err);
      state.isVirtualFallback = false;
      renderTable();
    }
  }

  function selectEntryAtIndex(visible, index) {
    if (!Array.isArray(visible) || visible.length === 0) return;
    const clamped = Math.max(0, Math.min(visible.length - 1, index));
    const entry = visible[clamped];
    if (!entry) return;
    state.selectedPath = entry.path;
    inspectSelectedEntry(entry);
    renderTable();
    const selectedRow = state.viewMode === 'grid'
      ? gridContainer.querySelector('.kf-grid-card.is-selected')
      : tbody.querySelector('tr.kf-row.is-selected');
    if (selectedRow) {
      if (typeof selectedRow.scrollIntoView === 'function') {
        selectedRow.scrollIntoView({ block: 'nearest' });
      }
      if (state.viewMode === 'grid' && typeof selectedRow.focus === 'function') {
        selectedRow.focus({ preventScroll: true });
      }
    }
    if (!entry.isDir && api && typeof api.onSelectFile === 'function') {
      api.onSelectFile(entry);
    }
  }

  root.addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
    const target = e.target;
    const isTypingInInput =
      target === searchInput ||
      (target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable));

    if (target === searchInput) {
      if (e.key === 'ArrowDown') {
        const visible = getVisibleEntries();
        if (visible.length > 0) {
          e.preventDefault();
          tableWrap.focus();
          selectEntryAtIndex(visible, 0);
        }
      } else if (e.key === 'Escape' && searchInput.value) {
        e.preventDefault();
        searchInput.value = '';
        state.filterQuery = '';
        renderTable();
      }
      return;
    }

    if (isTypingInInput || state.loading) return;

    if (e.key === 'Backspace') {
      if (!state.currentDir) return;
      e.preventDefault();
      navigateTo(getParentDir(state.currentDir), true);
      return;
    }

    if (state.error) return;

    const visible = getVisibleEntries();
    if (e.key === 'ArrowDown') {
      if (visible.length === 0) return;
      e.preventDefault();
      const idx = state.selectedPath
        ? visible.findIndex((entry) => entry.path === state.selectedPath)
        : -1;
      selectEntryAtIndex(visible, idx < 0 ? 0 : Math.min(visible.length - 1, idx + 1));
      return;
    }

    if (e.key === 'ArrowUp') {
      if (visible.length === 0) return;
      e.preventDefault();
      const idx = state.selectedPath
        ? visible.findIndex((entry) => entry.path === state.selectedPath)
        : -1;
      selectEntryAtIndex(visible, idx < 0 ? visible.length - 1 : Math.max(0, idx - 1));
      return;
    }

    if (e.key === 'Enter') {
      if (
        target &&
        typeof target.closest === 'function' &&
        target.closest('button, a') &&
        !target.closest('.kf-grid-card')
      ) {
        return;
      }
      if (!state.selectedPath) return;
      const selected = visible.find((entry) => entry.path === state.selectedPath);
      if (!selected) return;
      e.preventDefault();
      if (selected.isDir) {
        navigateTo(selected.path, true);
      } else if (api && typeof api.openFile === 'function') {
        api.openFile(selected.path, selected);
      }
    }
  });

  function navigateTo(dirPath, pushHistory = true) {
    const normalized = normalizeDirPath(dirPath);
    if (pushHistory && normalized !== state.history[state.historyIndex]) {
      state.history = state.history.slice(0, state.historyIndex + 1);
      state.history.push(normalized);
      state.historyIndex = state.history.length - 1;
    }
    searchInput.value = '';
    state.filterQuery = '';
    loadDirectory(normalized);
  }

  if (mountTarget) {
    mountTarget.innerHTML = '';
    mountTarget.appendChild(root);
  }

  async function loadPkgManifest() {
    const seq = ++state.manifestSeq;
    const info = await fetchPkgManifest(api);
    if (seq !== state.manifestSeq) return;
    state.pkgManifest = info;
    renderManifestBadge();
  }

  async function loadPkgAudit() {
    const seq = ++state.auditSeq;
    const info = await fetchPkgAudit(api);
    if (seq !== state.auditSeq) return;
    state.pkgAudit = info;
    renderStoreAuditBadge();
  }

  // Initial load from Workspace Root
  loadDirectory('');
  loadPkgManifest();
  loadPkgAudit();

  return root;
}


const PORTAL_PICKER_STYLE_ID = 'kira-portal-picker-styles';
const PORTAL_DIR_BLOCKED_MSG =
  'Directory FD grants are blocked by KiraPortalFD (RESOLVE_BENEATH)';
const PORTAL_SECURITY_BADGES = Object.freeze([
  'Zero-FUSE',
  'SCM_RIGHTS',
  'RESOLVE_BENEATH',
  'O_CLOEXEC',
  '300s TTL',
]);
const PORTAL_DEFAULT_TTL_SECONDS = 300;

function injectPortalPickerStyles() {
  if (typeof document === 'undefined' || document.getElementById(PORTAL_PICKER_STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = PORTAL_PICKER_STYLE_ID;
  style.textContent = `
    .kpp-backdrop {
      position: fixed;
      inset: 0;
      z-index: 9999;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background: rgba(6, 10, 18, 0.72);
      backdrop-filter: blur(12px) saturate(135%);
      -webkit-backdrop-filter: blur(12px) saturate(135%);
      font-family: var(--kira-font-sans, "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif);
      color: var(--kira-text, #e8eef7);
      box-sizing: border-box;
    }

    .kpp-backdrop *, .kpp-backdrop *::before, .kpp-backdrop *::after {
      box-sizing: border-box;
    }

    .kpp-modal {
      width: min(640px, 94vw);
      max-height: min(560px, 88vh);
      display: flex;
      flex-direction: column;
      border-radius: 14px;
      border: 1px solid rgba(96, 165, 250, 0.28);
      background: rgba(15, 20, 30, 0.96);
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.56);
      overflow: hidden;
    }

    .kpp-header {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 18px 12px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.08);
      background: rgba(22, 29, 43, 0.75);
    }

    .kpp-title {
      margin: 0;
      font-size: 14.5px;
      font-weight: 600;
      color: #f8fafc;
    }

    .kpp-subtitle {
      margin: 3px 0 0;
      font-size: 12px;
      color: rgba(148, 163, 184, 0.9);
    }

    .kpp-close-btn {
      width: 28px;
      height: 28px;
      border: 1px solid rgba(255, 255, 255, 0.1);
      border-radius: 7px;
      background: rgba(255, 255, 255, 0.05);
      color: #e2e8f0;
      font-size: 16px;
      line-height: 1;
      cursor: pointer;
      flex-shrink: 0;
    }

    .kpp-close-btn:hover {
      background: rgba(255, 255, 255, 0.12);
      color: #ffffff;
    }

    .kpp-badges {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      padding: 10px 18px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.07);
      background: rgba(12, 17, 26, 0.7);
    }

    .kpp-badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid rgba(52, 211, 153, 0.38);
      background: rgba(16, 185, 129, 0.14);
      color: #6ee7b7;
      font-family: var(--kira-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
      font-size: 10.5px;
      font-weight: 600;
      line-height: 1.45;
      white-space: nowrap;
    }

    .kpp-nav {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 8px 18px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.06);
      font-size: 12px;
    }

    .kpp-up-btn {
      height: 26px;
      padding: 0 9px;
      border-radius: 6px;
      border: 1px solid rgba(255, 255, 255, 0.1);
      background: rgba(255, 255, 255, 0.05);
      color: #e2e8f0;
      font: inherit;
      font-size: 11.5px;
      cursor: pointer;
    }

    .kpp-up-btn:disabled {
      opacity: 0.35;
      cursor: default;
    }

    .kpp-path {
      flex: 1;
      min-width: 0;
      font-family: var(--kira-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
      font-size: 11.5px;
      color: rgba(203, 213, 225, 0.88);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .kpp-list-wrap {
      flex: 1;
      min-height: 180px;
      overflow: auto;
      padding: 6px 10px;
    }

    .kpp-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .kpp-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      width: 100%;
      padding: 7px 10px;
      border: 1px solid transparent;
      border-radius: 8px;
      background: transparent;
      color: #e2e8f0;
      font: inherit;
      font-size: 12.5px;
      text-align: left;
      cursor: pointer;
    }

    .kpp-row:hover {
      background: rgba(255, 255, 255, 0.06);
    }

    .kpp-row.is-selected {
      background: rgba(59, 130, 246, 0.22);
      border-color: rgba(96, 165, 250, 0.48);
      color: #ffffff;
    }

    .kpp-row.is-dir-blocked {
      border-color: rgba(248, 113, 113, 0.38);
      background: rgba(239, 68, 68, 0.1);
    }

    .kpp-row-left {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      overflow: hidden;
    }

    .kpp-row-name {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .kpp-row-meta {
      font-size: 11px;
      color: rgba(148, 163, 184, 0.85);
      white-space: nowrap;
      flex-shrink: 0;
    }

    .kpp-inline-msg {
      margin: 0 18px 10px;
      padding: 8px 11px;
      border-radius: 8px;
      border: 1px solid rgba(248, 113, 113, 0.42);
      background: rgba(239, 68, 68, 0.14);
      color: #fecaca;
      font-size: 12px;
      line-height: 1.4;
    }

    .kpp-footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 12px 18px;
      border-top: 1px solid rgba(255, 255, 255, 0.08);
      background: rgba(18, 24, 35, 0.9);
    }

    .kpp-selection {
      min-width: 0;
      font-family: var(--kira-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
      font-size: 11.5px;
      color: rgba(203, 213, 225, 0.86);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .kpp-actions {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }

    .kpp-btn {
      height: 30px;
      padding: 0 13px;
      border-radius: 8px;
      border: 1px solid rgba(255, 255, 255, 0.12);
      background: rgba(255, 255, 255, 0.06);
      color: #e2e8f0;
      font: inherit;
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
    }

    .kpp-btn:hover:not(:disabled) {
      background: rgba(255, 255, 255, 0.12);
    }

    .kpp-btn-primary {
      border-color: rgba(96, 165, 250, 0.55);
      background: rgba(37, 99, 235, 0.85);
      color: #ffffff;
    }

    .kpp-btn-primary:hover:not(:disabled) {
      background: rgba(59, 130, 246, 0.95);
    }

    .kpp-btn:disabled {
      opacity: 0.42;
      cursor: default;
    }
  `;
  document.head.appendChild(style);
}

function createPortalPicker() {
  let activeBackdrop = null;
  let activeKeyHandler = null;
  let activeResolve = null;

  function validateSelection(entry) {
    if (!entry || typeof entry !== 'object') {
      return {
        ok: false,
        code: 'E_NO_FILE',
        message: 'Select a single regular file to grant an FD.',
      };
    }
    const isDir = Boolean(
      entry.isDir ??
        entry.isDirectory ??
        (entry.type === 'dir' || entry.type === 'directory' || entry.kind === 'dir')
    );
    if (isDir) {
      return {
        ok: false,
        code: 'E_DIR_FD_BLOCKED',
        message: PORTAL_DIR_BLOCKED_MSG,
      };
    }
    const cleanPath = normalizeDirPath(entry.path || entry.name || '');
    if (!cleanPath) {
      return {
        ok: false,
        code: 'E_NO_FILE',
        message: 'Select a single regular file to grant an FD.',
      };
    }
    return {
      ok: true,
      entry: {
        name: entry.name || cleanPath.split('/').pop(),
        path: cleanPath,
        isDir: false,
        size: Number.isFinite(Number(entry.size)) ? Number(entry.size) : 0,
      },
    };
  }

  function buildGrantRecord(entry, options = {}) {
    const check = validateSelection(entry);
    if (!check.ok) {
      return check;
    }
    const ttlSeconds =
      Number.isFinite(Number(options.ttlSeconds)) && Number(options.ttlSeconds) > 0
        ? Math.min(Math.floor(Number(options.ttlSeconds)), PORTAL_DEFAULT_TTL_SECONDS)
        : PORTAL_DEFAULT_TTL_SECONDS;
    const now = Date.now();
    return {
      ok: true,
      protocol: 'KiraPortalFD',
      transport: 'SCM_RIGHTS',
      flags: ['RESOLVE_BENEATH', 'RESOLVE_NO_SYMLINKS', 'O_CLOEXEC'],
      badges: [...PORTAL_SECURITY_BADGES],
      zeroFuse: true,
      singleFileOnly: true,
      ttlSeconds,
      grantedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttlSeconds * 1000).toISOString(),
      appName: typeof options.appName === 'string' && options.appName.trim()
        ? options.appName.trim()
        : 'Sandboxed App',
      path: check.entry.path,
      name: check.entry.name,
      size: check.entry.size,
    };
  }

  function close(result = null) {
    if (activeKeyHandler && typeof document !== 'undefined') {
      document.removeEventListener('keydown', activeKeyHandler);
      activeKeyHandler = null;
    }
    if (activeBackdrop && activeBackdrop.parentNode) {
      activeBackdrop.parentNode.removeChild(activeBackdrop);
    }
    activeBackdrop = null;
    const resolver = activeResolve;
    activeResolve = null;
    if (typeof resolver === 'function') {
      resolver(result);
    }
  }

  function open(options = {}) {
    if (typeof document === 'undefined') {
      return Promise.resolve(null);
    }
    if (activeBackdrop) {
      close(null);
    }

    injectPortalPickerStyles();

    const api = options.api || {};
    const appName =
      typeof options.appName === 'string' && options.appName.trim()
        ? options.appName.trim()
        : 'Sandboxed App';
    const initialDir = normalizeDirPath(options.dir || '');
    const mountParent =
      options.container instanceof Element ? options.container : document.body;

    return new Promise((resolve) => {
      activeResolve = resolve;

      const modalState = {
        currentDir: initialDir,
        entries: [],
        selectedEntry: null,
        blockedDirPath: null,
        inlineError: '',
        loading: false,
        reqSeq: 0,
      };

      const backdrop = document.createElement('div');
      backdrop.className = 'kpp-backdrop';
      backdrop.setAttribute('data-modal', 'kira-portal-picker');

      const dialog = document.createElement('div');
      dialog.className = 'kpp-modal';
      dialog.setAttribute('role', 'dialog');
      dialog.setAttribute('aria-modal', 'true');
      dialog.setAttribute('aria-label', 'KiraPortalPicker Trusted File Grant');

      // Header
      const header = document.createElement('div');
      header.className = 'kpp-header';
      const headingWrap = document.createElement('div');
      const title = document.createElement('h2');
      title.className = 'kpp-title';
      title.textContent = 'KiraPortalPicker — Trusted Shell File Grant';
      const subtitle = document.createElement('p');
      subtitle.className = 'kpp-subtitle';
      subtitle.textContent = `Grant a single regular file FD to ${appName} (directories cannot be granted).`;
      headingWrap.append(title, subtitle);

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'kpp-close-btn';
      closeBtn.setAttribute('aria-label', 'Close KiraPortalPicker');
      closeBtn.textContent = '×';
      closeBtn.addEventListener('click', () => {
        if (typeof options.onCancel === 'function') options.onCancel();
        close(null);
      });
      header.append(headingWrap, closeBtn);

      // Security Badges
      const badgesBar = document.createElement('div');
      badgesBar.className = 'kpp-badges';
      badgesBar.setAttribute('aria-label', 'KiraPortalFD Security Guarantees');
      for (const label of PORTAL_SECURITY_BADGES) {
        const badge = document.createElement('span');
        badge.className = 'kpp-badge';
        badge.dataset.badge = label;
        badge.textContent = label;
        badgesBar.appendChild(badge);
      }

      // Navigation Bar
      const nav = document.createElement('div');
      nav.className = 'kpp-nav';
      const upBtn = document.createElement('button');
      upBtn.type = 'button';
      upBtn.className = 'kpp-up-btn';
      upBtn.textContent = 'Up';
      upBtn.addEventListener('click', () => {
        if (modalState.currentDir) {
          loadPickerDir(getParentDir(modalState.currentDir));
        }
      });
      const pathDisplay = document.createElement('span');
      pathDisplay.className = 'kpp-path';
      nav.append(upBtn, pathDisplay);

      // Entries List
      const listWrap = document.createElement('div');
      listWrap.className = 'kpp-list-wrap';
      const listEl = document.createElement('ul');
      listEl.className = 'kpp-list';
      listWrap.appendChild(listEl);

      // Inline Error Message
      const inlineMsg = document.createElement('div');
      inlineMsg.className = 'kpp-inline-msg';
      inlineMsg.setAttribute('role', 'alert');
      inlineMsg.hidden = true;

      // Footer
      const footer = document.createElement('div');
      footer.className = 'kpp-footer';
      const selectionLabel = document.createElement('span');
      selectionLabel.className = 'kpp-selection';
      selectionLabel.textContent = 'No regular file selected';

      const actions = document.createElement('div');
      actions.className = 'kpp-actions';

      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'kpp-btn';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.addEventListener('click', () => {
        if (typeof options.onCancel === 'function') options.onCancel();
        close(null);
      });

      const grantBtn = document.createElement('button');
      grantBtn.type = 'button';
      grantBtn.className = 'kpp-btn kpp-btn-primary';
      grantBtn.textContent = 'Grant File FD';
      grantBtn.disabled = true;
      grantBtn.addEventListener('click', () => {
        const result = buildGrantRecord(modalState.selectedEntry, options);
        if (!result.ok) {
          modalState.inlineError = result.message;
          renderPicker();
          return;
        }
        if (typeof options.onGrant === 'function') {
          options.onGrant(result);
        }
        close(result);
      });

      actions.append(cancelBtn, grantBtn);
      footer.append(selectionLabel, actions);

      dialog.append(header, badgesBar, nav, listWrap, inlineMsg, footer);
      backdrop.appendChild(dialog);

      backdrop.addEventListener('click', (evt) => {
        if (evt.target === backdrop) {
          if (typeof options.onCancel === 'function') options.onCancel();
          close(null);
        }
      });

      activeKeyHandler = (evt) => {
        if (evt.key === 'Escape') {
          if (typeof options.onCancel === 'function') options.onCancel();
          close(null);
        }
      };
      document.addEventListener('keydown', activeKeyHandler);

      function renderPicker() {
        upBtn.disabled = !modalState.currentDir;
        pathDisplay.textContent = modalState.currentDir ? `/${modalState.currentDir}` : '/';

        if (modalState.inlineError) {
          inlineMsg.hidden = false;
          inlineMsg.textContent = modalState.inlineError;
        } else {
          inlineMsg.hidden = true;
          inlineMsg.textContent = '';
        }

        if (modalState.selectedEntry && !modalState.selectedEntry.isDir) {
          selectionLabel.textContent = `FD target: /${modalState.selectedEntry.path}`;
          grantBtn.disabled = false;
        } else {
          selectionLabel.textContent = 'No regular file selected';
          grantBtn.disabled = true;
        }

        listEl.innerHTML = '';
        if (modalState.loading) {
          const li = document.createElement('li');
          li.className = 'kpp-row-meta';
          li.style.padding = '12px';
          li.textContent = 'Loading directory...';
          listEl.appendChild(li);
          return;
        }

        const sorted = [...modalState.entries].sort((a, b) => {
          if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
          return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
        });

        if (sorted.length === 0) {
          const li = document.createElement('li');
          li.className = 'kpp-row-meta';
          li.style.padding = '12px';
          li.textContent = 'This folder is empty.';
          listEl.appendChild(li);
          return;
        }

        for (const entry of sorted) {
          const li = document.createElement('li');
          const rowBtn = document.createElement('button');
          rowBtn.type = 'button';
          const isSelected =
            modalState.selectedEntry && modalState.selectedEntry.path === entry.path;
          const isBlocked = entry.isDir && modalState.blockedDirPath === entry.path;
          rowBtn.className = `kpp-row${isSelected ? ' is-selected' : ''}${
            isBlocked ? ' is-dir-blocked' : ''
          }`;
          rowBtn.dataset.path = entry.path;
          rowBtn.dataset.isDir = entry.isDir ? 'true' : 'false';

          const left = document.createElement('span');
          left.className = 'kpp-row-left';
          const icon = document.createElement('span');
          icon.className = 'kf-entry-icon';
          icon.innerHTML = getSvgIcon(entry.category || (entry.isDir ? 'folder' : 'file'));
          const nameSpan = document.createElement('span');
          nameSpan.className = 'kpp-row-name';
          nameSpan.textContent = entry.isDir ? `${entry.name}/` : entry.name;
          left.append(icon, nameSpan);

          const meta = document.createElement('span');
          meta.className = 'kpp-row-meta';
          meta.textContent = entry.isDir
            ? 'Folder (double-click to open)'
            : formatSize(entry.size, false);

          rowBtn.append(left, meta);

          rowBtn.addEventListener('click', () => {
            const check = validateSelection(entry);
            if (!check.ok) {
              modalState.selectedEntry = null;
              modalState.blockedDirPath = entry.path;
              modalState.inlineError = check.message;
            } else {
              modalState.selectedEntry = entry;
              modalState.blockedDirPath = null;
              modalState.inlineError = '';
            }
            renderPicker();
          });

          if (entry.isDir) {
            rowBtn.addEventListener('dblclick', () => {
              loadPickerDir(entry.path);
            });
          }

          li.appendChild(rowBtn);
          listEl.appendChild(li);
        }
      }

      async function loadPickerDir(dirPath) {
        const seq = ++modalState.reqSeq;
        modalState.currentDir = normalizeDirPath(dirPath);
        modalState.selectedEntry = null;
        modalState.blockedDirPath = null;
        modalState.inlineError = '';
        modalState.loading = true;
        renderPicker();

        try {
          const result = await fetchDirectoryEntries(api, modalState.currentDir);
          if (seq !== modalState.reqSeq) return;
          modalState.currentDir = result.dir;
          modalState.entries = result.entries;
          modalState.loading = false;
          renderPicker();
        } catch (err) {
          if (seq !== modalState.reqSeq) return;
          modalState.loading = false;
          modalState.entries = [];
          modalState.inlineError = err instanceof Error ? err.message : String(err);
          renderPicker();
        }
      }

      activeBackdrop = backdrop;
      mountParent.appendChild(backdrop);

      if (Array.isArray(options.entries)) {
        modalState.entries = options.entries.map((item) => {
          const isDir = Boolean(item.isDir ?? item.isDirectory ?? item.type === 'dir');
          const meta = classifyEntry(item.name, isDir);
          return {
            name: item.name,
            path: normalizeDirPath(item.path || item.name),
            isDir,
            size: isDir ? 0 : Number(item.size ?? 0),
            category: meta.category,
            kindLabel: meta.label,
          };
        });
        renderPicker();
      } else {
        loadPickerDir(initialDir);
      }
    });
  }

  return Object.freeze({
    SECURITY_BADGES: PORTAL_SECURITY_BADGES,
    DIR_BLOCKED_MESSAGE: PORTAL_DIR_BLOCKED_MSG,
    DEFAULT_TTL_SECONDS: PORTAL_DEFAULT_TTL_SECONDS,
    open,
    close,
    isOpen: () => Boolean(activeBackdrop),
    validateSelection,
    grantFile: buildGrantRecord,
  });
}

export const KiraPortalPicker = createPortalPicker();

if (typeof window !== 'undefined') {
  window.KiraPortalPicker = KiraPortalPicker;
}

export default createFilesApp;
