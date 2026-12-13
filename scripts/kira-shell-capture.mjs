#!/usr/bin/env node
/**
 * KiraOS v0.1.0-alpha — Chromium 156 CDP HiDPI Screenshot & Console QA Capture
 * 1. Fetches REAL live telemetry from kira_bridge.mjs (backed by compiled C11 binaries).
 * 2. Bundles shell/public/* + local Inter fonts + live C11 API snapshot into /tmp/kira_shell_render/index.html
 *    (so headless Chromium renders cleanly under file:///tmp/* even when 127.0.0.1 is policy-blocked).
 * 3. Captures 1920x1080 HiDPI PNG and reports DOM + JS console QA metrics.
 */
import fs from 'node:fs';
import path from 'node:path';

const bridgeBase = (process.argv[2] || 'http://127.0.0.1:8791').replace(/\/+$/, '');
const outPng = process.argv[3] || '/tmp/kira_shell_1920x1080.png';
const cdpPort = Number(process.argv[4] || '9223');
const width = Number(process.argv[5] || '1920');
const height = Number(process.argv[6] || '1080');
const viewMode = process.argv[7] || 'default';
const themeMode = process.argv[8] || 'aurora';
const accentMode = process.argv[9] || '';
const wallpaperMode = process.argv[10] || '';

const rootDir = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const pubDir = path.join(rootDir, 'shell', 'public');
const renderDir = '/tmp/kira_shell_render';

async function fetchJsonSafe(endpoint, options = {}) {
  try {
    const res = await fetch(`${bridgeBase}${endpoint}`, options);
    const text = await res.text();
    try {
      return JSON.parse(text);
    } catch {
      return { raw: text };
    }
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

async function probeJsonEndpoint(endpoint, options = {}) {
  try {
    const res = await fetch(`${bridgeBase}${endpoint}`, options);
    const text = await res.text();
    try {
      const data = JSON.parse(text);
      const validJson = data !== null && typeof data === 'object';
      return { status: res.status, validJson, data };
    } catch {
      return { status: res.status, validJson: false, data: { ok: false, raw: text } };
    }
  } catch (err) {
    return { status: null, validJson: false, data: { ok: false, error: String(err) } };
  }
}

// 1. Collect LIVE data from compiled C11 binaries via kira_bridge.mjs
const execCmds = [
  'uname -sr',
  'kira-ctl status',
  'kira-ctl security-audit',
  'kira-ctl run-plan Cyberpunk2077.exe',
];
const [
  healthData,
  statusData,
  securityData,
  sandboxAuditData,
  sandboxCheckData,
  doctorData,
  pkgManifestData,
  pkgAuditData,
  servicesData,
  supervisorMetricsProbe,
  gamingEnvData,
  shaderCacheData,
  filesRoot,
  inspectData,
  runPlanCp,
  runPlanGta,
  aiHealthData,
  aiToolsData,
  aiGta,
  wmWatchdogData,
  glassPolicyData,
  ...execResults
] = await Promise.all([
  fetchJsonSafe('/api/health'),
  fetchJsonSafe('/api/status'),
  fetchJsonSafe('/api/security'),
  fetchJsonSafe('/api/sandbox-audit'),
  fetchJsonSafe('/api/sandbox-check'),
  fetchJsonSafe('/api/doctor'),
  fetchJsonSafe('/api/pkg-manifest'),
  fetchJsonSafe('/api/pkg-audit'),
  fetchJsonSafe('/api/services'),
  probeJsonEndpoint('/api/supervisor/metrics'),
  fetchJsonSafe('/api/gaming-env'),
  fetchJsonSafe('/api/shader-cache'),
  fetchJsonSafe('/api/files?dir='),
  fetchJsonSafe('/api/inspect?path=build/kira-ai'),
  fetchJsonSafe('/api/run-plan?target=Cyberpunk2077.exe'),
  fetchJsonSafe('/api/run-plan?target=GTA6.exe'),
  fetchJsonSafe('/api/ai/health'),
  fetchJsonSafe('/api/ai/tools'),
  fetchJsonSafe('/api/ai?q=run%20gta'),
  fetchJsonSafe('/api/wm/watchdog'),
  fetchJsonSafe('/api/glass/policy'),
  ...execCmds.map((cmd) =>
    fetchJsonSafe('/api/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cmd }),
    })
  ),
]);

const execMap = {};
execCmds.forEach((c, i) => { execMap[c] = execResults[i]; });

const supervisorMetricsStatus =
  supervisorMetricsProbe?.status === null || supervisorMetricsProbe?.status === undefined
    ? 'ERR'
    : supervisorMetricsProbe.status;
const supervisorMetricsValidJson = Boolean(supervisorMetricsProbe?.validJson);
console.log(
  `[kira-capture] GET /api/supervisor/metrics -> HTTP ${supervisorMetricsStatus} (validJson=${supervisorMetricsValidJson})`
);
const supervisorMetricsData =
  supervisorMetricsProbe?.validJson && supervisorMetricsProbe?.data && typeof supervisorMetricsProbe.data === 'object'
    ? supervisorMetricsProbe.data
    : { ok: false, error: 'Supervisor metrics telemetry unavailable' };

const sandboxCheckFallback = {
  ok: false,
  version: '0.1.0-alpha',
  profile: 'strict',
  landlock_abi: -1,
  seccomp_available: false,
  rlimit_nofile: 0,
  rlimit_core: -1,
  ready: false,
  error: 'Sandbox readiness telemetry unavailable',
};

const sandboxCheck =
  sandboxCheckData && typeof sandboxCheckData === 'object'
    ? sandboxCheckData
    : sandboxCheckFallback;

const liveSnapshot = {
  '/api/health': healthData,
  '/api/status': statusData,
  '/api/security': securityData,
  '/api/sandbox-audit': sandboxAuditData && typeof sandboxAuditData === 'object'
    ? sandboxAuditData
    : { ok: false, error: 'Sandbox audit telemetry unavailable' },
  '/api/sandbox-check': sandboxCheck,
  sandboxCheck,
  '/api/doctor': doctorData && typeof doctorData === 'object'
    ? doctorData
    : { ok: false, error: 'Doctor telemetry unavailable' },
  '/api/pkg-manifest': pkgManifestData && typeof pkgManifestData === 'object'
    ? pkgManifestData
    : {
        ok: false,
        version: '0.1.0-alpha',
        count: 0,
        packages: [],
        storeExists: false,
        error: 'Package manifest telemetry unavailable',
      },
  '/api/pkg-audit': pkgAuditData && typeof pkgAuditData === 'object'
    ? pkgAuditData
    : {
        ok: false,
        version: '0.1.0-alpha',
        checked: 0,
        passed: 0,
        failed: 0,
        store_mode: '0000',
        issues: [],
        error: 'Package store audit telemetry unavailable',
      },
  '/api/services': servicesData,
  '/api/supervisor/metrics': supervisorMetricsData,
  '/api/gaming-env': gamingEnvData,
  '/api/shader-cache': shaderCacheData && typeof shaderCacheData === 'object'
    ? shaderCacheData
    : { ok: false, error: 'Shader cache telemetry unavailable' },
  '/api/files': filesRoot,
  '/api/inspect': inspectData,
  '/api/run-plan:Cyberpunk2077.exe': runPlanCp,
  '/api/run-plan:GTA6.exe': runPlanGta,
  '/api/ai/health': aiHealthData && typeof aiHealthData === 'object'
    ? aiHealthData
    : {
        ok: false,
        version: '0.1.0-alpha',
        mcp_version: 2,
        tool_count: 0,
        gguf_parser: 'unavailable',
        ipc_hardening: '0600+SO_PEERCRED',
        error: 'KiraAI health telemetry unavailable',
      },
  '/api/ai/tools': aiToolsData,
  '/api/ai': aiGta,
  '/api/wm/watchdog': wmWatchdogData,
  '/api/glass/policy': glassPolicyData,
  '/api/execMap': execMap,
};

// 2. Build self-contained render bundle in /tmp/kira_shell_render/index.html
fs.mkdirSync(renderDir, { recursive: true });

let tokensCss = fs.readFileSync(path.join(pubDir, 'css', 'tokens.css'), 'utf8');
tokensCss = tokensCss.replace(/url\((['"]?)\/fonts\/([^'")]+)\1\)/g, (m, q, fname) => {
  const fpath = path.join('/usr/share/fonts/opentype/inter', fname);
  if (fs.existsSync(fpath)) {
    return `url("data:font/otf;base64,${fs.readFileSync(fpath).toString('base64')}")`;
  }
  return m;
});
const inlineAssets = (css) =>
  css.replace(/url\((['"]?)\/assets\/([^'")]+)\1\)/g, (m, q, fname) => {
    const fpath = path.join(pubDir, 'assets', fname);
    if (fs.existsSync(fpath)) {
      const ext = path.extname(fname).toLowerCase();
      const mime =
        ext === '.png'
          ? 'image/png'
          : ext === '.webp'
            ? 'image/webp'
            : ext === '.svg'
              ? 'image/svg+xml'
              : 'image/jpeg';
      return `url("data:${mime};base64,${fs.readFileSync(fpath).toString('base64')}")`;
    }
    return m;
  });
tokensCss = inlineAssets(tokensCss);
const desktopCss = inlineAssets(fs.readFileSync(path.join(pubDir, 'css', 'desktop.css'), 'utf8'));
const w42GlassCss = fs.existsSync(path.join(pubDir, 'css', 'w42_aluminium_glass.css')) ? inlineAssets(fs.readFileSync(path.join(pubDir, 'css', 'w42_aluminium_glass.css'), 'utf8')) : '';
const w45GlassCss = fs.existsSync(path.join(pubDir, 'css', 'w45_continuity_glass.css')) ? inlineAssets(fs.readFileSync(path.join(pubDir, 'css', 'w45_continuity_glass.css'), 'utf8')) : '';
const themesCss = fs.existsSync(path.join(pubDir, 'css', 'themes.css')) ? inlineAssets(fs.readFileSync(path.join(pubDir, 'css', 'themes.css'), 'utf8')) : '';
const indexHtml = fs.readFileSync(path.join(pubDir, 'index.html'), 'utf8');

function stripModuleSyntax(code, varExports = []) {
  let out = code
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/^\s*export\s+default\s+.*?;?\s*$/gm, '')
    .replace(/^\s*export\s*\{[^}]*\};?\s*$/gm, '')
    .replace(/\bexport\s+(async\s+)?function\s+/g, '$1function ')
    .replace(/\bexport\s+class\s+/g, 'class ')
    .replace(/\bexport\s+const\s+/g, 'const ');
  return `(function(){\n${out}\n${varExports.map((n) => `window.${n} = ${n};`).join('\n')}\n})();`;
}

const wmJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'wm.js'), 'utf8'), ['KiraWM']);
const chromeJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'dock_topbar.js'), 'utf8'), ['initChrome']);
const hubJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'app_hub.js'), 'utf8'), ['createHubApp']);
const termJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'app_terminal.js'), 'utf8'), ['createTerminalApp']);
const sysmonJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'app_sysmon.js'), 'utf8'), ['createSysMonApp']);
const filesJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'app_files.js'), 'utf8'), ['createFilesApp']);
const gamingJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'app_gaming.js'), 'utf8'), ['createGamingApp']);
const settingsJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'app_settings.js'), 'utf8'), ['createSettingsApp']);
const servicesJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'app_services.js'), 'utf8'), ['createServicesApp']);
const themeEngineJs = fs.existsSync(path.join(pubDir, 'js', 'theme_engine.js')) ? fs.readFileSync(path.join(pubDir, 'js', 'theme_engine.js'), 'utf8') : '';
const mainJs = stripModuleSyntax(fs.readFileSync(path.join(pubDir, 'js', 'main.js'), 'utf8'), ['api']);

const fetchShim = `
window.__KIRA_VIEW = ${JSON.stringify(viewMode)};
window.__KIRA_THEME = ${JSON.stringify(themeMode)};
window.__KIRA_ACCENT = ${JSON.stringify(accentMode)};
window.__KIRA_WALLPAPER = ${JSON.stringify(wallpaperMode)};
window.__KIRA_LIVE_SNAPSHOT = ${JSON.stringify(liveSnapshot)};
window.__KIRA_API_SNAPSHOT = window.__KIRA_LIVE_SNAPSHOT;
(function(){
  const snap = window.__KIRA_API_SNAPSHOT;
  window.fetch = async function(input, init) {
    const url = typeof input === 'string' ? input : (input?.url || '');
    let payload = { ok: true };
    if (url.startsWith('/api/health')) payload = snap['/api/health'];
    else if (url.startsWith('/api/status')) payload = snap['/api/status'];
    else if (url.startsWith('/api/security')) payload = snap['/api/security'];
    else if (url.startsWith('/api/sandbox-audit')) {
      payload = snap['/api/sandbox-audit'] || { ok: false, error: 'Sandbox audit telemetry unavailable' };
    }
    else if (url.startsWith('/api/sandbox-check')) {
      payload = snap['/api/sandbox-check'] || snap.sandboxCheck || {
        ok: false,
        version: '0.1.0-alpha',
        profile: 'strict',
        landlock_abi: -1,
        seccomp_available: false,
        rlimit_nofile: 0,
        rlimit_core: -1,
        ready: false,
        error: 'Sandbox readiness telemetry unavailable',
      };
    }
    else if (url.startsWith('/api/doctor')) {
      payload = snap['/api/doctor'] || { ok: false, error: 'Doctor telemetry unavailable' };
    }
    else if (url.startsWith('/api/pkg-manifest')) {
      payload = snap['/api/pkg-manifest'] || {
        ok: false,
        version: '0.1.0-alpha',
        count: 0,
        packages: [],
        storeExists: false,
        error: 'Package manifest telemetry unavailable',
      };
    }
    else if (url.startsWith('/api/pkg-audit')) {
      payload = snap['/api/pkg-audit'] || {
        ok: false,
        version: '0.1.0-alpha',
        checked: 0,
        passed: 0,
        failed: 0,
        store_mode: '0000',
        issues: [],
        error: 'Package store audit telemetry unavailable',
      };
    }
    else if (url.startsWith('/api/services')) payload = snap['/api/services'];
    else if (url.startsWith('/api/supervisor/metrics')) {
      payload = snap['/api/supervisor/metrics'] || { ok: false, error: 'Supervisor metrics telemetry unavailable' };
    }
    else if (url.startsWith('/api/gaming-env')) payload = snap['/api/gaming-env'];
    else if (url.startsWith('/api/shader-cache')) {
      payload = snap['/api/shader-cache'] || { ok: false, error: 'Shader cache telemetry unavailable' };
    }
    else if (url.startsWith('/api/files')) payload = snap['/api/files'];
    else if (url.startsWith('/api/inspect')) payload = snap['/api/inspect'];
    else if (url.startsWith('/api/run-plan')) {
      payload = url.includes('GTA') ? snap['/api/run-plan:GTA6.exe'] : snap['/api/run-plan:Cyberpunk2077.exe'];
    }
    else if (url.startsWith('/api/ai/health')) {
      payload = snap['/api/ai/health'] || {
        ok: false,
        version: '0.1.0-alpha',
        mcp_version: 2,
        tool_count: 0,
        gguf_parser: 'unavailable',
        ipc_hardening: '0600+SO_PEERCRED',
        error: 'KiraAI health telemetry unavailable',
      };
    }
    else if (url.startsWith('/api/ai/tools')) payload = snap['/api/ai/tools'];
    else if (url.startsWith('/api/ai')) payload = snap['/api/ai'];
    else if (url.startsWith('/api/exec')) {
      let reqCmd = 'uname -sr';
      try { reqCmd = JSON.parse(init?.body || '{}').cmd || reqCmd; } catch {}
      payload = snap['/api/execMap']?.[reqCmd] || snap['/api/execMap']?.['kira-ctl status'] || { ok: true, stdout: '' };
    }
    const body = JSON.stringify(payload ?? { ok: true });
    return {
      ok: true,
      status: 200,
      headers: new Headers({ 'Content-Type': 'application/json' }),
      text: async () => body,
      json: async () => JSON.parse(body),
    };
  };
})();
`;

const bodyMatch = indexHtml.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
const bodyInner = (bodyMatch ? bodyMatch[1] : '').replace(/<script[\s\S]*?<\/script>/gi, '');

const bundledHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="color-scheme" content="light dark" />
  <title>KiraOS v0.1.0-alpha — kira-shell</title>
  <style>${tokensCss}\n${desktopCss}\n${w42GlassCss}\n${w45GlassCss}\n${themesCss}</style>
</head>
<body>
${bodyInner}
<script>${fetchShim}</script>
<script>${wmJs}</script>
<script>${chromeJs}</script>
<script>${hubJs}</script>
<script>${termJs}</script>
<script>${sysmonJs}</script>
<script>${filesJs}</script>
<script>${gamingJs}</script>
<script>${settingsJs}</script>
<script>${servicesJs}</script>
<script>${themeEngineJs}</script>
<script>${mainJs}</script>
</body>
</html>`;

const bundlePath = path.join(renderDir, 'index.html');
fs.writeFileSync(bundlePath, bundledHtml, 'utf8');

// 3. Connect to Chromium CDP and capture 1920x1080 HiDPI PNG
async function getPageWsUrl() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
      if (res.ok) {
        const list = await res.json();
        const page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for Chromium CDP on port ${cdpPort}`);
}

const wsUrl = await getPageWsUrl();
const ws = new WebSocket(wsUrl);

let nextId = 1;
const pending = new Map();
const consoleErrors = [];
const pageErrors = [];

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject, method });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

ws.addEventListener('message', (ev) => {
  const msg = JSON.parse(String(ev.data));
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) reject(new Error(`${msg.error.message} (${msg.error.code})`));
    else resolve(msg.result);
    return;
  }
  if (msg.method === 'Runtime.exceptionThrown') {
    const details = msg.params?.exceptionDetails;
    pageErrors.push(details?.exception?.description || details?.text || 'Unknown exception');
  } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
    const text = (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
    consoleErrors.push(text);
  }
});

await new Promise((resolve, reject) => {
  ws.addEventListener('open', resolve, { once: true });
  ws.addEventListener('error', reject, { once: true });
});

await send('Page.enable');
await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride', {
  width,
  height,
  deviceScaleFactor: 1,
  mobile: false,
});

const tree = await send('Page.getFrameTree');
await send('Page.setDocumentContent', { frameId: tree.frameTree.frame.id, html: bundledHtml });
await new Promise((r) => setTimeout(r, 2500));

const domCheck = await send('Runtime.evaluate', {
  expression: `JSON.stringify({
    title: document.title,
    ready: Boolean(window.__KIRA_SHELL_READY),
    shellError: window.__KIRA_SHELL_ERROR || null,
    windows: document.querySelectorAll('.kira-window').length,
    dockItems: document.querySelectorAll('.dock-item, .kira-dock-item, [data-app]').length,
    fontsLoaded: document.fonts ? document.fonts.size : 0,
    bodyTextLen: (document.body.innerText || '').trim().length
  })`,
  returnByValue: true,
});

const shot = await send('Page.captureScreenshot', {
  format: 'png',
  fromSurface: true,
});

fs.mkdirSync(path.dirname(outPng), { recursive: true });
fs.writeFileSync(outPng, Buffer.from(shot.data, 'base64'));

// 4. Non-destructive post-capture DOM/CSS Visual QA assertions (X3 Mica + X2 Daylight)
const visualQaEval = await send('Runtime.evaluate', {
  expression: `(() => {
    const unfocusedWins = Array.from(document.querySelectorAll('.kira-window:not(.focused)'));
    const unfocused_mica_flat = unfocusedWins.some(
      (el) => getComputedStyle(el).backdropFilter === 'none'
    );

    const rootEl = document.documentElement;
    const hadThemeAttr = rootEl.hasAttribute('data-theme');
    const prevTheme = rootEl.dataset.theme;
    let daylight_theme_ok = false;
    try {
      rootEl.dataset.theme = 'daylight';
      const colorScheme = getComputedStyle(rootEl).colorScheme || '';
      daylight_theme_ok = colorScheme.includes('light');
    } finally {
      if (hadThemeAttr) {
        rootEl.dataset.theme = prevTheme;
      } else {
        delete rootEl.dataset.theme;
      }
    }

    return JSON.stringify({
      unfocused_mica_flat,
      daylight_theme_ok,
    });
  })()`,
  returnByValue: true,
});

let visualQaParsed = {
  unfocused_mica_flat: false,
  daylight_theme_ok: false,
};
try {
  if (visualQaEval?.result?.value) {
    visualQaParsed = JSON.parse(visualQaEval.result.value);
  }
} catch {}

const qaSummary = {
  unfocused_mica_flat: Boolean(visualQaParsed.unfocused_mica_flat),
  daylight_theme_ok: Boolean(visualQaParsed.daylight_theme_ok),
  console_errors: consoleErrors.length,
  page_errors: pageErrors.length,
};

console.log('[kira-capture] DOM QA:', domCheck?.result?.value);
console.log('[kira-capture] QA Summary:', JSON.stringify(qaSummary));
console.log('[kira-capture] Console errors:', consoleErrors.length);
for (const e of consoleErrors) console.error('  [console.error]', e);
console.log('[kira-capture] Page exceptions:', pageErrors.length);
for (const e of pageErrors) console.error('  [exception]', e);
console.log(`[kira-capture] Saved ${outPng} (${fs.statSync(outPng).size} bytes)`);

ws.close();
if (consoleErrors.length > 0 || pageErrors.length > 0) {
  console.error(
    `[kira-capture] FAILED: ${consoleErrors.length} console error(s), ${pageErrors.length} page exception(s)`
  );
  process.exit(1);
}
process.exit(0);
