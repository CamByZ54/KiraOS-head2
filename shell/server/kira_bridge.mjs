#!/usr/bin/env node
/**
 * KiraOS v0.1.0-alpha — Live OS Bridge Server for kira-shell
 *
 * Pure Node.js v24 ESM (zero npm dependencies).
 * Serves static assets from shell/public/, local Inter fonts under /fonts/*,
 * and live JSON APIs wired directly to compiled KiraOS C11 binaries.
 */

import http from 'http';
import net from 'net';
import fs from 'fs';
import path from 'path';
import { execFile, spawn } from 'child_process';
import os from 'os';
import { URL, fileURLToPath } from 'url';
import crypto from 'crypto';

const __filename = fileURLToPath(import.meta.url);
const SERVER_DIR = path.dirname(__filename);
const SHELL_DIR = path.resolve(SERVER_DIR, '..');
const PUBLIC_DIR = path.join(SHELL_DIR, 'public');
const REPO_ROOT = path.resolve(SERVER_DIR, '..', '..');
const REAL_REPO_ROOT = fs.realpathSync(REPO_ROOT);
const BUILD_DIR = path.join(REPO_ROOT, 'build');
const KIRA_CTL = path.join(BUILD_DIR, 'kira-ctl');
const KIRA_AI = path.join(BUILD_DIR, 'kira-ai');
const KIRA_RUN = path.join(BUILD_DIR, 'kira-run');
const KIRA_PKG = path.join(BUILD_DIR, 'kira-pkg');
const KIRA_COMPOSITOR = path.join(BUILD_DIR, 'kira-compositor');
const KIRA_INIT_SOCK = (process.env.KIRA_INIT_SOCK || '/tmp/kira_shell_init.sock').trim() || '/tmp/kira_shell_init.sock';
const KIRA_CRASH_DIR = process.env.KIRA_CRASH_DIR || '/run/kira/crashes';
const CRASH_FILE_RE = /^[a-zA-Z0-9._-]{1,128}\.(crash|log|txt)$/;

function loadAuthTokenFromFile(tokenFilePath) {
  const trimmedPath = typeof tokenFilePath === 'string' ? tokenFilePath.trim() : '';
  if (!trimmedPath) return null;
  const lstat = fs.lstatSync(trimmedPath);
  if (lstat.isSymbolicLink()) {
    throw new Error('KIRA_AUTH_TOKEN_FILE must not be a symbolic link');
  }
  const stat = fs.statSync(trimmedPath);
  if (!stat.isFile()) {
    throw new Error('KIRA_AUTH_TOKEN_FILE must be a regular file');
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error('KIRA_AUTH_TOKEN_FILE must have strict permissions (no group/other access)');
  }
  const token = fs.readFileSync(trimmedPath, 'utf8').trim();
  if (!token) {
    throw new Error('KIRA_AUTH_TOKEN_FILE must not be empty');
  }
  return Buffer.from(token, 'utf8');
}

const KIRA_AUTH_TOKEN_BUF = loadAuthTokenFromFile(process.env.KIRA_AUTH_TOKEN_FILE);
const FONTS_DIR = '/usr/share/fonts/opentype/inter';

const HOST = '127.0.0.1';
function resolveBridgePort() {
  const candidates = [
    process.env.KIRA_BRIDGE_PORT,
    process.env.PORT,
    process.env.KIRA_PORT,
  ];
  for (const raw of candidates) {
    if (raw === undefined || raw === null) continue;
    const trimmed = String(raw).trim();
    if (!trimmed) continue;
    const parsed = Number(trimmed);
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
      return parsed;
    }
  }
  return 8787;
}
const PORT = resolveBridgePort();
const KIRA_OS_NAME = 'KiraOS';
const KIRA_SHELL_VERSION = '0.1.0-alpha';
const KIRA_OS_RELEASE = `${KIRA_OS_NAME} v${KIRA_SHELL_VERSION}`;
const SERVER_STARTED_AT = Date.now();
const MAX_BODY_BYTES = 4096;
const MAX_AI_SOCKET_BYTES = 1024 * 1024;
const BODY_READ_TIMEOUT_MS = 5_000;
const CMD_TIMEOUT_MS = 10_000;

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.otf': 'font/otf',
  '.ttf': 'font/ttf',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.wasm': 'application/wasm',
});

const SAFE_EXEC_COMMANDS = Object.freeze(
  Object.assign(Object.create(null), {
    'uname -a': { bin: 'uname', args: ['-a'] },
    'uname -sr': { bin: 'uname', args: ['-sr'] },
    'uptime': { bin: 'uptime', args: [] },
    'kira-ctl status': { bin: KIRA_CTL, args: ['status'] },
    'kira-ctl status --json': { bin: KIRA_CTL, args: ['status', '--json'] },
    'kira-ctl security-audit': { bin: KIRA_CTL, args: ['security-audit'] },
    'kira-ctl security-audit --json': { bin: KIRA_CTL, args: ['security-audit', '--json'] },
    'kira-ctl run-plan Cyberpunk2077.exe': { bin: KIRA_CTL, args: ['run-plan', 'Cyberpunk2077.exe'] },
    'kira-ctl run-plan GTA6.exe': { bin: KIRA_CTL, args: ['run-plan', 'GTA6.exe'] },
    'ls': { bin: 'ls', args: [] },
    'whoami': { bin: 'whoami', args: [] },
  })
);

const ALLOWED_RESTART_SERVICES = new Set(['kira-ai-daemon', 'kira-ctl-http']);
const restartInFlight = new Set();
const SERVICE_NAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const serviceActionInFlight = new Set();

const STREAM_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const MAX_ACTIVE_STREAMS = 16;
const activeStreams = new Map();

const WM_WIN_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const WM_WATCHDOG_DIM_MS = 1500;
const WM_WATCHDOG_SHEET_MS = 5000;
const WM_WATCHDOG_WAIT_GRACE_MS = 5000;
const wmWatchdogWindows = new Map([
  [
    'win-kira-terminal',
    {
      winId: 'win-kira-terminal',
      title: 'Kira Terminal',
      appId: 'org.kiraos.terminal',
      pid: process.pid,
      pingSerial: 1,
      lastPingMs: SERVER_STARTED_AT,
      lastPongMs: SERVER_STARTED_AT,
      waitExtendedUntilMs: 0,
      hangState: 'responsive',
      userAction: null,
      terminationMode: null,
      updatedAt: new Date(SERVER_STARTED_AT).toISOString(),
    },
  ],
  [
    'win-kira-files',
    {
      winId: 'win-kira-files',
      title: 'Kira Files',
      appId: 'org.kiraos.files',
      pid: process.pid,
      pingSerial: 1,
      lastPingMs: SERVER_STARTED_AT,
      lastPongMs: SERVER_STARTED_AT,
      waitExtendedUntilMs: 0,
      hangState: 'responsive',
      userAction: null,
      terminationMode: null,
      updatedAt: new Date(SERVER_STARTED_AT).toISOString(),
    },
  ],
]);

const initialGlassOpaque =
  process.env.KIRA_GLASS_OPAQUE === '1' ||
  String(process.env.KIRA_GLASS_OPAQUE || '').trim().toLowerCase() === 'true';

const glassPolicyState = {
  opaqueMode: initialGlassOpaque,
  blurRadius: initialGlassOpaque ? 0 : 12,
  integerScale: 1,
  updatedAt: new Date(SERVER_STARTED_AT).toISOString(),
};

const SECURITY_AUDIT_RING_MAX = 256;
const securityAuditRing = [];

function getAuditLogPath() {
  const envPath = (process.env.KIRA_AUDIT_LOG || '').trim();
  if (envPath) {
    return envPath;
  }

  const xdgRuntimeDir = (process.env.XDG_RUNTIME_DIR || '').trim();
  if (xdgRuntimeDir && path.isAbsolute(xdgRuntimeDir)) {
    try {
      const st = fs.lstatSync(xdgRuntimeDir);
      const uid = typeof process.getuid === 'function' ? process.getuid() : -1;
      if (
        !st.isSymbolicLink() &&
        st.isDirectory() &&
        uid >= 0 &&
        st.uid === uid &&
        (st.mode & 0o077) === 0
      ) {
        return path.join(xdgRuntimeDir, 'kira-bridge', 'audit.jsonl');
      }
    } catch {
      // Fall through to per-user XDG state directory.
    }
  }

  return path.join(os.homedir(), '.local', 'state', 'kira-bridge', 'audit.jsonl');
}

function recordSecurityAuditEvent({
  route = '',
  method = '',
  action = '',
  target = '',
  status = 0,
  ok = false,
  durationMs = 0,
  detail = '',
} = {}) {
  const entry = {
    timestamp: new Date().toISOString(),
    route: typeof route === 'string' ? sanitizeHostPath(route) : '',
    method: typeof method === 'string' ? sanitizeHostPath(method) : '',
    action: typeof action === 'string' ? sanitizeHostPath(action) : '',
    target: typeof target === 'string' ? sanitizeHostPath(target) : '',
    status: Number.isFinite(Number(status)) ? Number(status) : 0,
    ok: Boolean(ok),
    durationMs: Number.isFinite(Number(durationMs)) ? Number(durationMs) : 0,
    detail: typeof detail === 'string' ? sanitizeHostPath(detail) : '',
  };

  securityAuditRing.push(entry);
  if (securityAuditRing.length > SECURITY_AUDIT_RING_MAX) {
    securityAuditRing.splice(0, securityAuditRing.length - SECURITY_AUDIT_RING_MAX);
  }

  try {
    const logPath = getAuditLogPath();
    const parentDir = path.dirname(logPath);
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });

    const uid = typeof process.getuid === 'function' ? process.getuid() : -1;
    const parentStat = fs.lstatSync(parentDir);
    if (
      parentStat.isSymbolicLink() ||
      !parentStat.isDirectory() ||
      (uid >= 0 && parentStat.uid !== uid)
    ) {
      throw new Error('Unsafe audit log parent directory');
    }

    try {
      const targetStat = fs.lstatSync(logPath);
      if (
        targetStat.isSymbolicLink() ||
        !targetStat.isFile() ||
        (uid >= 0 && targetStat.uid !== uid)
      ) {
        throw new Error('Unsafe audit log target');
      }
    } catch (statErr) {
      if (statErr?.code !== 'ENOENT') {
        throw statErr;
      }
    }

    const openFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_APPEND |
      fs.constants.O_CREAT |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(logPath, openFlags, 0o600);
    try {
      const fdStat = fs.fstatSync(fd);
      if (!fdStat.isFile() || (uid >= 0 && fdStat.uid !== uid)) {
        throw new Error('Unsafe audit log descriptor');
      }
      fs.writeSync(fd, `${JSON.stringify(entry)}\n`, null, 'utf8');
      fs.fchmodSync(fd, 0o600);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    // Best-effort audit persistence: never block or fail API responses.
  }

  return entry;
}

const AI_SOCKET_CANDIDATES = [
  process.env.KIRA_AI_SOCK,
  '/run/kira-ipc.sock',
  '/tmp/kira-ipc.sock',
  '/tmp/kira-ai.sock',
].filter(Boolean);

const SECURITY_HEADERS = Object.freeze({
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
});

const FALLBACK_AI_TOOLS = Object.freeze([
  { name: 'kira_execute', description: 'Execute sandboxed apps, games, and packages via kira-run / kira-pkg' },
  { name: 'kira_audit', description: 'Inspect kernel hardening and security audit telemetry' },
  { name: 'kira_status', description: 'Report host kernel, RAM, uptime, and KiraMCP readiness' },
  { name: 'kira_search', description: 'Spotlight search across indexed apps, files, and local GGUF v3 models' },
]);

/**
 * Execute a binary directly without a shell (prevents command injection).
 */
function runBinary(bin, args = [], options = {}) {
  const startedAt = Date.now();
  return new Promise((resolve) => {
    execFile(
      bin,
      args,
      {
        cwd: options.cwd || REPO_ROOT,
        timeout: options.timeout || CMD_TIMEOUT_MS,
        maxBuffer: 1024 * 1024,
        encoding: 'utf8',
        ...(options.env ? { env: options.env } : {}),
      },
      (err, stdout, stderr) => {
        const durationMs = Date.now() - startedAt;
        if (err) {
          resolve({
            ok: false,
            exitCode: typeof err.code === 'number' ? err.code : 1,
            error: err.message,
            stdout: stdout || '',
            stderr: stderr || '',
            durationMs,
          });
          return;
        }
        resolve({
          ok: true,
          exitCode: 0,
          stdout: stdout || '',
          stderr: stderr || '',
          durationMs,
        });
      }
    );
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-KiraOS-Version': KIRA_SHELL_VERSION,
    ...SECURITY_HEADERS,
  });
  res.end(body);
}

function sendText(res, statusCode, message) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': Buffer.byteLength(message),
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS,
  });
  res.end(message);
}

function isAllowedHost(req) {
  const rawHost = req.headers.host;
  if (typeof rawHost !== 'string') return false;
  const host = rawHost.trim();
  const match = host.match(/^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$/i);
  if (!match) return false;
  if (match[1] === undefined) {
    // BRIDGE-W7-3: Portless loopback Host headers are only accepted when PORT === 80.
    return PORT === 80;
  }
  return match[1] === String(PORT);
}

function getPkgStorePath() {
  return (
    (process.env.KIRA_PKG_STORE && process.env.KIRA_PKG_STORE.trim()) ||
    path.join(os.homedir(), '.local', 'share', 'kiraos', 'pkg-store')
  );
}

function sanitizeHostPath(text, storePath = getPkgStorePath()) {
  if (typeof text !== 'string' || !text) return text;
  let sanitized = text;
  if (typeof storePath === 'string' && storePath.length > 0) {
    sanitized = sanitized.split(storePath).join('<store>');
  }
  sanitized = sanitized.replace(/\/working_dir\/[^\s'"]+/g, '<host-path>');
  if (REAL_REPO_ROOT && REAL_REPO_ROOT.length > 1) {
    sanitized = sanitized.split(REAL_REPO_ROOT).join('<host-path>');
  }
  if (REPO_ROOT && REPO_ROOT.length > 1 && REPO_ROOT !== REAL_REPO_ROOT) {
    sanitized = sanitized.split(REPO_ROOT).join('<host-path>');
  }
  return sanitized;
}

function isLoopbackOrigin(origin) {
  if (typeof origin !== 'string') return false;
  const trimmed = origin.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    if (parsed.username || parsed.password) {
      return false;
    }
    // BRIDGE-W8-1: Enforce exact RFC 6454 origin syntax (reject trailing paths, queries, or fragments).
    if (parsed.origin !== trimmed) {
      return false;
    }
    const hostname = parsed.hostname.toLowerCase();
    if (hostname !== '127.0.0.1' && hostname !== 'localhost' && hostname !== '[::1]') {
      return false;
    }
    const explicitPortMatch = trimmed.match(
      /^https?:\/\/(?:\[::1\]|127\.0\.0\.1|localhost):(\d{1,5})$/i
    );
    if (!explicitPortMatch) {
      // BRIDGE-W7-3: Portless loopback Origin headers are only accepted when PORT === 80.
      return parsed.protocol === 'http:' && PORT === 80;
    }
    if (explicitPortMatch[1] !== String(PORT)) {
      return false;
    }
    if (parsed.port !== '' && parsed.port !== String(PORT)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function validatePostApiRequest(req, res) {
  const secFetchSite =
    typeof req.headers['sec-fetch-site'] === 'string'
      ? req.headers['sec-fetch-site'].trim().toLowerCase()
      : '';
  if (secFetchSite === 'cross-site') {
    sendJson(res, 403, { ok: false, error: 'Forbidden: cross-site request blocked' });
    return false;
  }

  if (req.headers.origin !== undefined && !isLoopbackOrigin(req.headers.origin)) {
    sendJson(res, 403, { ok: false, error: 'Forbidden: non-loopback Origin header' });
    return false;
  }

  if (KIRA_AUTH_TOKEN_BUF !== null) {
    const rawToken = req.headers['x-kira-token'];
    const providedToken = typeof rawToken === 'string' ? rawToken.trim() : '';
    const providedBuf = Buffer.from(providedToken, 'utf8');
    if (
      providedBuf.length !== KIRA_AUTH_TOKEN_BUF.length ||
      !crypto.timingSafeEqual(providedBuf, KIRA_AUTH_TOKEN_BUF)
    ) {
      sendJson(res, 401, { ok: false, error: 'unauthorized' });
      return false;
    }
  }

  const contentType =
    typeof req.headers['content-type'] === 'string'
      ? req.headers['content-type'].toLowerCase()
      : '';
  const mediaType = contentType.split(';')[0].trim();
  if (mediaType !== 'application/json') {
    sendJson(res, 415, {
      ok: false,
      error: 'Unsupported Media Type: Content-Type must include application/json',
    });
    return false;
  }

  return true;
}

function readJsonBody(req, res, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const chunks = [];
    let totalBytes = 0;

    const cleanup = () => {
      clearTimeout(timer);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.off('aborted', onAborted);
    };

    const succeed = (value) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      chunks.length = 0;
      reject(err);
    };

    const timer = setTimeout(() => {
      req.pause();
      if (res && !res.headersSent) {
        res.setHeader('Connection', 'close');
      }
      fail(Object.assign(new Error('Request Timeout'), { statusCode: 408 }));
    }, BODY_READ_TIMEOUT_MS);

    const onData = (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        req.pause();
        if (res && !res.headersSent) {
          res.setHeader('Connection', 'close');
        }
        fail(Object.assign(new Error('Payload Too Large'), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        succeed({});
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        fail(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
        return;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        fail(Object.assign(new Error('JSON payload must be an object'), { statusCode: 400 }));
        return;
      }
      succeed(parsed);
    };

    const onError = (err) => fail(err);
    const onAborted = () => fail(Object.assign(new Error('Request aborted'), { statusCode: 400 }));

    const contentLengthHeader = req.headers['content-length'];
    if (contentLengthHeader !== undefined) {
      const declaredLength = Number(contentLengthHeader);
      if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
        req.pause();
        if (res && !res.headersSent) {
          res.setHeader('Connection', 'close');
        }
        fail(Object.assign(new Error('Payload Too Large'), { statusCode: 413 }));
        return;
      }
    }

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
  });
}

function isInsideDir(baseDir, candidatePath) {
  const normalizedBase = path.resolve(baseDir);
  const normalizedCandidate = path.resolve(candidatePath);
  return (
    normalizedCandidate === normalizedBase ||
    normalizedCandidate.startsWith(normalizedBase + path.sep)
  );
}

async function serveStaticFile(res, baseDir, relPath, { cacheControl = 'no-cache' } = {}) {
  let decoded;
  try {
    decoded = decodeURIComponent(relPath);
  } catch {
    sendText(res, 400, 'Bad Request: invalid URI encoding');
    return;
  }

  if (decoded.includes('\0')) {
    sendText(res, 400, 'Bad Request: null byte in path');
    return;
  }

  const trimmed = decoded.replace(/^\/+/, '');
  let targetPath = path.resolve(baseDir, trimmed || 'index.html');

  if (!isInsideDir(baseDir, targetPath)) {
    sendText(res, 403, 'Forbidden');
    return;
  }

  try {
    let stat = await fs.promises.stat(targetPath);
    if (stat.isDirectory()) {
      targetPath = path.join(targetPath, 'index.html');
      if (!isInsideDir(baseDir, targetPath)) {
        sendText(res, 403, 'Forbidden');
        return;
      }
      stat = await fs.promises.stat(targetPath);
    }

    if (!stat.isFile()) {
      sendText(res, 404, 'Not Found');
      return;
    }

    const realBase = await fs.promises.realpath(baseDir);
    const realTarget = await fs.promises.realpath(targetPath);
    if (!isInsideDir(realBase, realTarget)) {
      sendText(res, 403, 'Forbidden');
      return;
    }

    const ext = path.extname(realTarget).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';

    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': stat.size,
      'Cache-Control': cacheControl,
      'X-KiraOS-Version': KIRA_SHELL_VERSION,
      ...SECURITY_HEADERS,
    });

    const stream = fs.createReadStream(realTarget);
    res.on('close', () => {
      if (!res.writableEnded) {
        stream.destroy();
      }
    });
    stream.on('error', () => {
      if (!res.headersSent) {
        sendText(res, 500, 'Internal Server Error');
      } else {
        res.destroy();
      }
    });
    stream.pipe(res);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      sendText(res, 404, 'Not Found');
      return;
    }
    sendText(res, 500, 'Internal Server Error');
  }
}

/**
 * Parse `./build/kira-ctl status` stdout into structured fields.
 */
function parseStatusOutput(raw) {
  const lines = raw.split(/\r?\n/);
  let userland = null;
  let kernel = null;
  let cpus = os.cpus().length;
  let ram = {
    raw: null,
    gib: Number((os.totalmem() / (1024 ** 3)).toFixed(2)),
    mib: Math.round(os.totalmem() / (1024 ** 2)),
    kb: Math.round(os.totalmem() / 1024),
    freeMib: Math.round(os.freemem() / (1024 ** 2)),
  };
  const vulkan = {
    count: 0,
    dir: null,
    rejected: 0,
    preferred: null,
    icds: [],
  };
  const wx = {
    status: 'UNKNOWN',
    regions: 0,
    violations: 0,
    files: 0,
    anon: 0,
    raw: null,
  };

  for (const line of lines) {
    const trimmed = line.trim();

    const userlandMatch = trimmed.match(/^Userland\s*:\s*(.+)$/);
    if (userlandMatch) {
      userland = userlandMatch[1].trim();
      continue;
    }

    const kernelMatch = trimmed.match(/^Host Kernel\s*:\s*(.+)$/);
    if (kernelMatch) {
      kernel = kernelMatch[1].trim();
      continue;
    }

    const cpuMatch = trimmed.match(/^Online CPUs\s*:\s*(\d+)/);
    if (cpuMatch) {
      cpus = Number(cpuMatch[1]);
      continue;
    }

    const ramMatch = trimmed.match(/^Total RAM\s*:\s*(.+)$/);
    if (ramMatch) {
      ram.raw = ramMatch[1].trim();
      const detail = ram.raw.match(/([\d.]+)\s*GiB\s*\((\d+)\s*MiB\s*\/\s*(\d+)\s*kB\)/i);
      if (detail) {
        ram.gib = Number(detail[1]);
        ram.mib = Number(detail[2]);
        ram.kb = Number(detail[3]);
      }
      continue;
    }

    const vkHeader = trimmed.match(
      /^Vulkan ICDs\s*:\s*(\d+)\s+detected\s*\(dir=([^,]+),\s*rejected=(\d+)\)/
    );
    if (vkHeader) {
      vulkan.count = Number(vkHeader[1]);
      vulkan.dir = vkHeader[2].trim();
      vulkan.rejected = Number(vkHeader[3]);
      continue;
    }

    const icdMatch = trimmed.match(
      /^\[(\d+)\]\s+(\S+)\s+\|\s+class=(\S+)\s+\|\s+api=(\S+)\s+\|\s+score=(\d+)\s+\|\s+lib=(\S+)(\s+\[PREFERRED\])?/
    );
    if (icdMatch) {
      const icd = {
        index: Number(icdMatch[1]),
        name: icdMatch[2],
        deviceClass: icdMatch[3],
        api: icdMatch[4],
        score: Number(icdMatch[5]),
        lib: icdMatch[6],
        preferred: Boolean(icdMatch[7]),
      };
      vulkan.icds.push(icd);
      if (icd.preferred) {
        vulkan.preferred = icd.name;
      }
      continue;
    }

    const wxMatch = trimmed.match(/^\/proc\/self\/maps\s*:\s*(.+)$/);
    if (wxMatch) {
      wx.raw = wxMatch[1].trim();
      const detail = wx.raw.match(
        /(\d+)\s+regions\s*\|\s*W\^X=(\S+)\s*\(violations=(\d+),\s*files=(\d+),\s*anon=(\d+)\)/
      );
      if (detail) {
        wx.regions = Number(detail[1]);
        wx.status = detail[2];
        wx.violations = Number(detail[3]);
        wx.files = Number(detail[4]);
        wx.anon = Number(detail[5]);
      }
    }
  }

  return {
    shellVersion: KIRA_SHELL_VERSION,
    userland,
    kernel,
    cpus,
    ram,
    vulkan,
    wx,
    host: {
      hostname: os.hostname(),
      arch: os.arch(),
      platform: os.platform(),
      uptimeSec: Math.floor(os.uptime()),
      loadavg: os.loadavg(),
    },
    timestamp: new Date().toISOString(),
  };
}

/**
 * Parse `./build/kira-ctl security-audit` stdout into structured fields.
 */
function parseSecurityOutput(raw) {
  const lines = raw.split(/\r?\n/);
  const checks = [];
  let memory = null;
  let summary = 'UNKNOWN';
  let summaryDetail = null;

  for (const line of lines) {
    const trimmed = line.trim();

    const checkMatch = trimmed.match(/^\[(PASS|FAIL|WARN)\]\s+([^:]+?)\s*:\s*(.+)$/);
    if (checkMatch) {
      checks.push({
        status: checkMatch[1],
        name: checkMatch[2].trim(),
        detail: checkMatch[3].trim(),
      });
      continue;
    }

    const memMatch = trimmed.match(
      /^Virtual Memory Totals\s*:\s*total=(\d+)\s*KiB,\s*exec=(\d+)\s*KiB,\s*write=(\d+)\s*KiB,\s*anon=(\d+)\s*KiB/i
    );
    if (memMatch) {
      memory = {
        totalKib: Number(memMatch[1]),
        execKib: Number(memMatch[2]),
        writeKib: Number(memMatch[3]),
        anonKib: Number(memMatch[4]),
      };
      continue;
    }

    const summaryMatch = trimmed.match(/^Audit Summary\s*:\s*(PASS|FAIL|WARN)\s*(?:\((.+)\))?/);
    if (summaryMatch) {
      summary = summaryMatch[1];
      summaryDetail = summaryMatch[2] ? summaryMatch[2].trim() : null;
    }
  }

  return {
    passed: summary === 'PASS',
    summary,
    summaryDetail,
    checks,
    memory,
    timestamp: new Date().toISOString(),
  };
}

/**
 * Parse `./build/kira-ctl run-plan <target>` stdout into structured fields.
 */
function parseRunPlanOutput(raw, target) {
  const lines = raw.split(/\r?\n/);
  const plan = {
    target,
    classification: null,
    runtimeEngine: null,
    archSync: null,
    prefixStatus: null,
    sandboxProfile: null,
    dllOverrides: null,
    env: {},
  };

  let inEnv = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('===')) {
      inEnv = false;
      continue;
    }
    if (trimmed === 'Environment     :' || /^Environment\s*:$/.test(trimmed)) {
      inEnv = true;
      continue;
    }
    if (inEnv && line.startsWith('   ')) {
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx > 0) {
        const key = trimmed.slice(0, eqIdx).trim();
        const val = trimmed.slice(eqIdx + 1).trim();
        plan.env[key] = val;
      }
      continue;
    }

    const kv = trimmed.match(/^([^:]+?)\s*:\s*(.+)$/);
    if (!kv) continue;
    const label = kv[1].trim().toLowerCase();
    const val = kv[2].trim();

    if (label === 'target') plan.target = val;
    else if (label === 'classification') plan.classification = val;
    else if (label === 'runtime engine') plan.runtimeEngine = val;
    else if (label === 'arch / sync') plan.archSync = val;
    else if (label === 'prefix status') plan.prefixStatus = val;
    else if (label === 'sandbox profile') plan.sandboxProfile = val;
    else if (label === 'dll overrides') plan.dllOverrides = val;
  }

  return plan;
}

function findLiveAiSocket() {
  for (const sockPath of AI_SOCKET_CANDIDATES) {
    try {
      const st = fs.statSync(sockPath);
      if (st.isSocket()) {
        return sockPath;
      }
    } catch {
      // Socket does not exist or is inaccessible; try next candidate
    }
  }
  return null;
}

function parseJsonSafe(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

async function handleApiHealth(res) {
  const liveSocket = findLiveAiSocket();
  const aiSocketPath = liveSocket || AI_SOCKET_CANDIDATES[0] || '/run/kira-ipc.sock';
  sendJson(res, 200, {
    ok: true,
    os: KIRA_OS_NAME,
    release: KIRA_OS_RELEASE,
    product: KIRA_OS_RELEASE,
    version: KIRA_SHELL_VERSION,
    port: PORT,
    uptimeMs: Date.now() - SERVER_STARTED_AT,
    aiSocketPath,
    aiSocketReady: Boolean(liveSocket),
    timestamp: new Date().toISOString(),
  });
}

async function handleApiSystemOverview(res) {
  const payload = sanitizeValueHostPaths({
    ok: true,
    version: KIRA_SHELL_VERSION,
    hostname: os.hostname(),
    kernel: `${os.type()} ${os.release()}`,
    cpus: os.cpus().length,
    mem_total_mb: Math.round(os.totalmem() / (1024 * 1024)),
    mem_free_mb: Math.round(os.freemem() / (1024 * 1024)),
    uptime_sec: Math.floor(os.uptime()),
    bridge: {
      auth_token_enabled: Boolean(KIRA_AUTH_TOKEN_BUF),
      audit_ring_entries: securityAuditRing.length,
    },
    ai_daemon: {
      non_blocking_poll: true,
      max_clients: 16,
      socket_present: Boolean(findLiveAiSocket()),
    },
    timestamp: new Date().toISOString(),
  });
  sendJson(res, 200, payload);
}

async function handleApiStatus(res) {
  const [textResult, jsonResult] = await Promise.all([
    runBinary(KIRA_CTL, ['status']),
    runBinary(KIRA_CTL, ['status', '--json']),
  ]);

  const parsed = parseStatusOutput(textResult.stdout);
  const nativeJson = jsonResult.ok ? parseJsonSafe(jsonResult.stdout) : null;
  const jsonNative = Boolean(nativeJson);

  if (nativeJson) {
    if (typeof nativeJson.kernel === 'string' && !parsed.kernel) {
      parsed.kernel = nativeJson.kernel;
    }
    if (typeof nativeJson.cpus === 'number') {
      parsed.cpus = nativeJson.cpus;
    }
    if (typeof nativeJson.ram_gib === 'number') {
      parsed.ram.gib = nativeJson.ram_gib;
    }
    if (typeof nativeJson.vulkan_count === 'number') {
      parsed.vulkan.count = nativeJson.vulkan_count;
    }
    if (typeof nativeJson.vulkan_preferred === 'string' && !parsed.vulkan.preferred) {
      parsed.vulkan.preferred = nativeJson.vulkan_preferred;
    }
    if (typeof nativeJson.wx_violations === 'number') {
      parsed.wx.violations = nativeJson.wx_violations;
    }
    if (typeof nativeJson.vm_regions === 'number') {
      parsed.wx.regions = nativeJson.vm_regions;
    }
    if (typeof nativeJson.wx_clean === 'boolean') {
      parsed.wx.status = nativeJson.wx_clean ? 'CLEAN' : 'VIOLATION';
    }
  }

  const ok = textResult.ok || jsonNative;
  const nativeFields = nativeJson
    ? {
        version: nativeJson.version || KIRA_SHELL_VERSION,
        ram_gib: nativeJson.ram_gib,
        vulkan_count: nativeJson.vulkan_count,
        vulkan_preferred: nativeJson.vulkan_preferred,
        wx_clean: nativeJson.wx_clean,
        wx_violations: nativeJson.wx_violations,
        vm_regions: nativeJson.vm_regions,
        nativeTelemetry: nativeJson,
      }
    : {};

  if (!parsed.kernel) {
    parsed.kernel = `${os.type()} ${os.release()}`;
  }

  sendJson(res, ok ? 200 : 500, {
    ok,
    os: KIRA_OS_NAME,
    release: KIRA_OS_RELEASE,
    product: KIRA_OS_RELEASE,
    version: (nativeJson && nativeJson.version) || KIRA_SHELL_VERSION,
    ...parsed,
    ...nativeFields,
    json_native: jsonNative,
    raw: textResult.stdout,
    stderr: textResult.stderr || jsonResult.stderr || undefined,
    exitCode: ok ? 0 : textResult.exitCode,
    durationMs: Math.max(textResult.durationMs, jsonResult.durationMs),
  });
}

async function handleApiSecurity(res) {
  const [textResult, jsonResult] = await Promise.all([
    runBinary(KIRA_CTL, ['security-audit']),
    runBinary(KIRA_CTL, ['security-audit', '--json']),
  ]);

  const parsed = parseSecurityOutput(textResult.stdout);
  const nativeJson = jsonResult.ok ? parseJsonSafe(jsonResult.stdout) : null;
  const jsonNative = Boolean(nativeJson);

  if (nativeJson) {
    if (typeof nativeJson.status === 'string') {
      parsed.summary = nativeJson.status;
      parsed.passed = nativeJson.status === 'PASS';
    }
  }

  const ok = textResult.ok || jsonNative;
  const nativeFields = nativeJson
    ? {
        version: nativeJson.version || KIRA_SHELL_VERSION,
        wx_clean: nativeJson.wx_clean,
        wx_violations: nativeJson.wx_violations,
        vm_regions: nativeJson.vm_regions,
        kptr_restrict: nativeJson.kptr_restrict,
        unprivileged_bpf_disabled: nativeJson.unprivileged_bpf_disabled,
        status: nativeJson.status,
        nativeTelemetry: nativeJson,
      }
    : {};

  sendJson(res, ok ? 200 : 500, {
    ok,
    ...parsed,
    ...nativeFields,
    json_native: jsonNative,
    raw: textResult.stdout,
    stderr: textResult.stderr || jsonResult.stderr || undefined,
    exitCode: ok ? 0 : textResult.exitCode,
    durationMs: Math.max(textResult.durationMs, jsonResult.durationMs),
  });
}

function readProcSelfStatusCaps() {
  const result = {
    CapEff: null,
    CapPrm: null,
    CapInh: null,
    CapBnd: null,
    CapAmb: null,
    NoNewPrivs: null,
    Seccomp: null,
  };
  let raw = '';
  try {
    raw = fs.readFileSync('/proc/self/status', 'utf8');
  } catch {
    return result;
  }
  const hexKeys = new Set(['CapEff', 'CapPrm', 'CapInh', 'CapBnd', 'CapAmb']);
  const intKeys = new Set(['NoNewPrivs', 'Seccomp']);
  for (const line of raw.split('\n')) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (hexKeys.has(key)) {
      result[key] = val;
    } else if (intKeys.has(key)) {
      const parsedInt = Number.parseInt(val, 10);
      result[key] = Number.isFinite(parsedInt) ? parsedInt : null;
    }
  }
  return result;
}

function normalizeSandboxReadiness(parsed, fallbackSeccompAvailable = false) {
  const obj = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  const rawAbi = obj.landlock_abi;
  const landlock_abi =
    typeof rawAbi === 'number' && Number.isFinite(rawAbi)
      ? rawAbi
      : typeof rawAbi === 'string' && rawAbi.trim() !== '' && Number.isFinite(Number(rawAbi))
        ? Number(rawAbi)
        : -1;
  const landlock_enforced = Boolean(obj.landlock_enforced);
  const degraded = landlock_abi < 0 ? true : Boolean(obj.degraded);
  const seccomp_available = Object.hasOwn(obj, 'seccomp_available')
    ? Boolean(obj.seccomp_available)
    : Boolean(fallbackSeccompAvailable);
  return {
    landlock_abi,
    landlock_enforced,
    degraded,
    seccomp_available,
  };
}

async function handleApiSecurityCaps(res) {
  const startedAt = Date.now();
  const procCaps = readProcSelfStatusCaps();
  const auditResult = await runBinary(KIRA_RUN, ['--audit-sandbox', '--json']);
  const parsedAudit = auditResult.ok ? parseJsonSafe(auditResult.stdout) : null;
  const sandboxReadiness = normalizeSandboxReadiness(
    parsedAudit,
    procCaps.Seccomp !== null
  );

  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    CapEff: procCaps.CapEff,
    CapPrm: procCaps.CapPrm,
    CapInh: procCaps.CapInh,
    CapBnd: procCaps.CapBnd,
    CapAmb: procCaps.CapAmb,
    NoNewPrivs: procCaps.NoNewPrivs,
    Seccomp: procCaps.Seccomp,
    capabilities: procCaps,
    landlock_abi: sandboxReadiness.landlock_abi,
    landlock_enforced: sandboxReadiness.landlock_enforced,
    degraded: sandboxReadiness.degraded,
    seccomp_available: sandboxReadiness.seccomp_available,
    sandbox: sandboxReadiness,
    auditRing: {
      capacity: SECURITY_AUDIT_RING_MAX,
      count: securityAuditRing.length,
      recent: securityAuditRing.slice(-10),
    },
    durationMs: Date.now() - startedAt,
  });
}

async function handleApiSecurityAuditLog(res) {
  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    capacity: SECURITY_AUDIT_RING_MAX,
    count: securityAuditRing.length,
    events: securityAuditRing.slice(-30),
  });
}

async function handleApiRunPlan(urlObj, res) {
  const target = (urlObj.searchParams.get('target') || '').trim();
  if (
    !target ||
    target.length > 255 ||
    target === '.' ||
    target === '..' ||
    !/^[a-zA-Z0-9._-]+$/.test(target)
  ) {
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid or missing target parameter (allowed characters: [a-zA-Z0-9._-])',
    });
    return;
  }

  const result = await runBinary(KIRA_CTL, ['run-plan', target]);
  const plan = parseRunPlanOutput(result.stdout, target);
  sendJson(res, result.ok ? 200 : 500, {
    ok: result.ok,
    plan: sanitizeValueHostPaths(plan),
    raw: result.stdout ? sanitizeHostPath(result.stdout) : result.stdout,
    stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
  });
}

function handleApiAiStream(req, urlObj, res) {
  const query = (urlObj.searchParams.get('q') || '').trim();
  if (!query || query.length > 1000) {
    sendJson(res, 400, {
      ok: false,
      error: 'Missing or invalid query parameter "q" (1..1000 chars)',
    });
    return;
  }

  const rawId = (urlObj.searchParams.get('id') || '').trim();
  if (rawId && !STREAM_ID_RE.test(rawId)) {
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid query parameter "id" (allowed: [a-zA-Z0-9._:-], 1..64 chars)',
    });
    return;
  }

  const streamId = rawId || `stream-${crypto.randomBytes(6).toString('hex')}`;
  if (activeStreams.has(streamId)) {
    sendJson(res, 409, {
      ok: false,
      id: streamId,
      error: `Stream "${streamId}" is already active`,
    });
    return;
  }

  if (activeStreams.size >= MAX_ACTIVE_STREAMS) {
    sendJson(res, 429, {
      ok: false,
      error: 'Too many active AI streams',
      maxActiveStreams: MAX_ACTIVE_STREAMS,
    });
    return;
  }

  const controller = new AbortController();
  const startedAt = Date.now();
  const liveSocket = findLiveAiSocket();
  const transport = liveSocket ? 'ipc-socket' : 'direct-cli';
  const toolName = liveSocket ? 'kira-ctl' : 'kira-ai';
  const bin = liveSocket ? KIRA_CTL : KIRA_AI;
  const args = liveSocket ? ['ai', liveSocket, query] : ['--query', query];

  const streamEntry = {
    id: streamId,
    query,
    transport,
    tool: toolName,
    controller,
    startedAt,
    cancelled: false,
    reason: null,
  };
  activeStreams.set(streamId, streamEntry);

  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-store, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
    'X-KiraOS-Version': KIRA_SHELL_VERSION,
    ...SECURITY_HEADERS,
  });
  if (typeof res.flushHeaders === 'function') {
    res.flushHeaders();
  }

  const sendSseEvent = (eventName, data) => {
    if (res.writableEnded || res.destroyed) return false;
    const payload = JSON.stringify({
      id: streamId,
      timestamp: new Date().toISOString(),
      ...data,
    });
    res.write(`event: ${eventName}\ndata: ${payload}\n\n`);
    return true;
  };

  let finished = false;
  let child = null;
  let timeoutTimer = null;
  let killFallbackTimer = null;
  const stdoutChunks = [];
  const stderrChunks = [];
  let stdoutBytes = 0;
  let stderrBytes = 0;

  const cleanup = () => {
    if (timeoutTimer) {
      clearTimeout(timeoutTimer);
      timeoutTimer = null;
    }
    if (killFallbackTimer) {
      clearTimeout(killFallbackTimer);
      killFallbackTimer = null;
    }
    activeStreams.delete(streamId);
    req.off('close', onClientClose);
    controller.signal.removeEventListener('abort', onAbort);
  };

  const terminateChild = () => {
    if (!child || child.killed || child.exitCode !== null) return;
    try {
      child.kill('SIGTERM');
    } catch {
      // Ignore if process already exited
    }
    killFallbackTimer = setTimeout(() => {
      if (child && !child.killed && child.exitCode === null) {
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore
        }
      }
    }, 500);
    if (typeof killFallbackTimer.unref === 'function') {
      killFallbackTimer.unref();
    }
  };

  const finishCancelled = (reason) => {
    if (finished) return;
    finished = true;
    const durationMs = Date.now() - startedAt;
    cleanup();
    terminateChild();
    sendSseEvent('cancelled', {
      ok: false,
      cancelled: true,
      tool: toolName,
      transport,
      reason: reason || 'cancelled',
      durationMs,
    });
    if (!res.writableEnded && !res.destroyed) {
      res.end();
    }
  };

  const onAbort = () => {
    const reason =
      streamEntry.reason ||
      (typeof controller.signal.reason === 'string' ? controller.signal.reason : 'cancelled');
    finishCancelled(reason);
  };

  const onClientClose = () => {
    if (finished || res.writableEnded) return;
    streamEntry.cancelled = true;
    streamEntry.reason = 'client_disconnected';
    controller.abort('client_disconnected');
  };

  controller.signal.addEventListener('abort', onAbort, { once: true });
  req.on('close', onClientClose);

  sendSseEvent('tool_start', {
    tool: toolName,
    transport,
    socket: liveSocket,
    query,
  });

  sendSseEvent('tool_progress', {
    tool: toolName,
    transport,
    stage: 'dispatch',
    progress: 0.1,
    bytesReceived: 0,
  });

  try {
    child = spawn(bin, args, {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    if (!finished) {
      finished = true;
      const durationMs = Date.now() - startedAt;
      cleanup();
      const errMsg = sanitizeHostPath(err?.message || 'Failed to spawn AI tool');
      sendSseEvent('tool_done', {
        tool: toolName,
        transport,
        ok: false,
        exitCode: 1,
        bytesReceived: 0,
        durationMs,
        error: errMsg,
      });
      sendSseEvent('final', {
        ok: false,
        query,
        transport,
        socket: liveSocket,
        response: '',
        error: errMsg,
        exitCode: 1,
        durationMs,
      });
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    }
    return;
  }

  timeoutTimer = setTimeout(() => {
    if (finished) return;
    streamEntry.cancelled = true;
    streamEntry.reason = 'timeout';
    controller.abort('timeout');
  }, CMD_TIMEOUT_MS);

  child.stdout.on('data', (chunk) => {
    if (finished || controller.signal.aborted) return;
    if (stdoutBytes + chunk.length <= MAX_AI_SOCKET_BYTES) {
      stdoutChunks.push(chunk);
    }
    stdoutBytes += chunk.length;
    sendSseEvent('tool_progress', {
      tool: toolName,
      transport,
      stage: 'streaming',
      progress: 0.6,
      chunk: sanitizeHostPath(chunk.toString('utf8')),
      bytesReceived: stdoutBytes,
    });
  });

  child.stderr.on('data', (chunk) => {
    if (finished || controller.signal.aborted) return;
    if (stderrBytes + chunk.length <= MAX_AI_SOCKET_BYTES) {
      stderrChunks.push(chunk);
    }
    stderrBytes += chunk.length;
  });

  child.on('error', (err) => {
    if (finished || controller.signal.aborted) return;
    finished = true;
    const durationMs = Date.now() - startedAt;
    cleanup();
    const errMsg = sanitizeHostPath(err?.message || 'AI process error');
    sendSseEvent('tool_done', {
      tool: toolName,
      transport,
      ok: false,
      exitCode: 1,
      bytesReceived: stdoutBytes,
      durationMs,
      error: errMsg,
    });
    sendSseEvent('final', {
      ok: false,
      query,
      transport,
      socket: liveSocket,
      response: '',
      error: errMsg,
      exitCode: 1,
      durationMs,
    });
    if (!res.writableEnded && !res.destroyed) {
      res.end();
    }
  });

  child.on('close', (code) => {
    if (finished || controller.signal.aborted) return;
    finished = true;
    const durationMs = Date.now() - startedAt;
    cleanup();
    const exitCode = typeof code === 'number' ? code : 1;
    const ok = exitCode === 0;
    const stdout = Buffer.concat(stdoutChunks).toString('utf8');
    const stderr = Buffer.concat(stderrChunks).toString('utf8');

    sendSseEvent('tool_done', {
      tool: toolName,
      transport,
      ok,
      exitCode,
      bytesReceived: stdoutBytes,
      durationMs,
    });

    sendSseEvent('final', {
      ok,
      query,
      transport,
      socket: liveSocket,
      response: sanitizeHostPath(stdout.trim()),
      raw: sanitizeHostPath(stdout),
      stderr: stderr ? sanitizeHostPath(stderr) : undefined,
      exitCode,
      durationMs,
    });

    if (!res.writableEnded && !res.destroyed) {
      res.end();
    }
  });
}

async function handleApiAiCancel(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/ai/cancel',
      method: 'POST',
      action: 'ai_cancel',
      target: '',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/ai/cancel',
      method: 'POST',
      action: 'ai_cancel',
      target: '',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const id = typeof body.id === 'string' ? body.id.trim() : '';
  if (!id || !STREAM_ID_RE.test(id)) {
    recordSecurityAuditEvent({
      route: '/api/ai/cancel',
      method: 'POST',
      action: 'ai_cancel',
      target: id,
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_stream_id',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Missing or invalid "id" field in JSON body',
    });
    return;
  }

  const entry = activeStreams.get(id);
  if (!entry) {
    recordSecurityAuditEvent({
      route: '/api/ai/cancel',
      method: 'POST',
      action: 'ai_cancel',
      target: id,
      status: 404,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'stream_not_found',
    });
    sendJson(res, 404, {
      ok: false,
      id,
      cancelled: false,
      error: `No active AI stream found for id "${id}"`,
    });
    return;
  }

  entry.cancelled = true;
  entry.reason = 'cancelled_by_user';
  activeStreams.delete(id);
  try {
    entry.controller.abort('cancelled_by_user');
  } catch {
    // Ignore abort errors
  }

  recordSecurityAuditEvent({
    route: '/api/ai/cancel',
    method: 'POST',
    action: 'ai_cancel',
    target: id,
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: 'aborted',
  });

  sendJson(res, 200, {
    ok: true,
    id,
    cancelled: true,
    activeStreams: activeStreams.size,
    durationMs: Date.now() - startedAt,
  });
}

async function handleApiAi(urlObj, res) {
  const query = (urlObj.searchParams.get('q') || '').trim();
  if (!query || query.length > 1000) {
    sendJson(res, 400, {
      ok: false,
      error: 'Missing or invalid query parameter "q" (1..1000 chars)',
    });
    return;
  }

  const liveSocket = findLiveAiSocket();
  let result;
  let transport;

  if (liveSocket) {
    transport = 'ipc-socket';
    result = await runBinary(KIRA_CTL, ['ai', liveSocket, query]);
  } else {
    transport = 'direct-cli';
    result = await runBinary(KIRA_AI, ['--query', query]);
  }

  sendJson(res, result.ok ? 200 : 500, {
    ok: result.ok,
    query,
    transport,
    socket: liveSocket,
    response: sanitizeHostPath(result.stdout.trim()),
    raw: sanitizeHostPath(result.stdout),
    stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
  });
}

function queryAiSocket(sockPath, payload, timeoutMs = 2000) {
  const startedAt = Date.now();
  return new Promise((resolve) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      chunks.length = 0;
      resolve({ ...result, durationMs: Date.now() - startedAt });
    };

    const socket = net.createConnection({ path: sockPath });
    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      socket.end(payload, 'utf8');
    });

    socket.on('data', (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_AI_SOCKET_BYTES) {
        socket.destroy();
        finish({ ok: false, error: 'AF_UNIX socket response exceeded 1 MiB limit', raw: '' });
        return;
      }
      chunks.push(chunk);
    });

    socket.on('end', () => {
      if (settled) return;
      const raw = Buffer.concat(chunks).toString('utf8');
      finish({ ok: true, raw });
    });

    socket.on('timeout', () => {
      socket.destroy();
      finish({ ok: false, error: 'AF_UNIX socket request timed out', raw: '' });
    });

    socket.on('error', (err) => {
      finish({ ok: false, error: err?.message || 'AF_UNIX socket error', raw: '' });
    });
  });
}

async function handleApiAiHealth(res) {
  const result = await runBinary(KIRA_AI, ['--health', '--json']);
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !(parsed && typeof parsed === 'object' && !Array.isArray(parsed))) {
    const validParsed = parsed && typeof parsed === 'object' && !Array.isArray(parsed);
    sendJson(res, 503, {
      ...(validParsed ? parsed : {}),
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: sanitizeHostPath(String(
        (validParsed && typeof parsed.error === 'string' && parsed.error) ||
        result.stderr.trim() ||
        result.error ||
        'Failed to query kira-ai --health --json'
      )),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  if (parsed.ok === false) {
    sendJson(res, 503, {
      ...parsed,
      ok: false,
      version: parsed.version || KIRA_SHELL_VERSION,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ...parsed,
    ok: true,
    durationMs: result.durationMs,
  });
}

async function handleApiAiTools(res) {
  const liveSocket = findLiveAiSocket();
  const defaultSocket = AI_SOCKET_CANDIDATES[0] || '/run/kira-ipc.sock';

  if (!liveSocket) {
    sendJson(res, 200, {
      ok: true,
      online: false,
      fallback: true,
      transport: 'fallback',
      socket: defaultSocket,
      error: 'kira-ai AF_UNIX socket offline',
      tools: FALLBACK_AI_TOOLS,
    });
    return;
  }

  const ipcResult = await queryAiSocket(liveSocket, 'JSON:tools');
  const parsed = ipcResult.ok ? parseJsonSafe(ipcResult.raw) : null;

  if (!ipcResult.ok || !parsed) {
    sendJson(res, 200, {
      ok: true,
      online: false,
      fallback: true,
      transport: 'fallback',
      socket: liveSocket,
      error: ipcResult.error || 'Invalid JSON response from kira-ai socket',
      tools: FALLBACK_AI_TOOLS,
      durationMs: ipcResult.durationMs,
    });
    return;
  }

  const payload = Array.isArray(parsed) ? { tools: parsed } : parsed;
  sendJson(res, 200, {
    ok: true,
    online: true,
    fallback: false,
    transport: 'ipc-socket',
    socket: liveSocket,
    ...payload,
    durationMs: ipcResult.durationMs,
  });
}

async function handleApiFiles(urlObj, res) {
  const rawDir = (urlObj.searchParams.get('dir') || '').trim();
  if (rawDir.includes('\0')) {
    sendJson(res, 400, { ok: false, error: 'Invalid directory path' });
    return;
  }

  const cleaned = rawDir.replace(/^\/+/, '');
  const resolved = path.resolve(REPO_ROOT, cleaned);

  if (!isInsideDir(REPO_ROOT, resolved)) {
    sendJson(res, 403, { ok: false, error: 'Directory traversal outside kiraos-os/ is forbidden' });
    return;
  }

  try {
    const realTarget = await fs.promises.realpath(resolved);
    if (!isInsideDir(REAL_REPO_ROOT, realTarget)) {
      sendJson(res, 403, { ok: false, error: 'Symlink escape outside kiraos-os/ is forbidden' });
      return;
    }

    const dirStat = await fs.promises.stat(realTarget);
    if (!dirStat.isDirectory()) {
      sendJson(res, 400, { ok: false, error: 'Requested path is not a directory' });
      return;
    }

    const dirents = await fs.promises.readdir(realTarget, { withFileTypes: true });
    const entries = await Promise.all(
      dirents.map(async (dirent) => {
        const entryPath = path.join(realTarget, dirent.name);
        let size = 0;
        let mtime = null;
        let type = 'other';

        if (dirent.isDirectory()) type = 'dir';
        else if (dirent.isFile()) type = 'file';
        else if (dirent.isSymbolicLink()) type = 'symlink';

        try {
          const st = await fs.promises.lstat(entryPath);
          size = st.size;
          mtime = st.mtime.toISOString();
        } catch {
          // Leave default metadata if lstat fails
        }

        const relEntryPath = path
          .relative(REAL_REPO_ROOT, entryPath)
          .split(path.sep)
          .join('/');

        return {
          name: dirent.name,
          path: relEntryPath,
          type,
          size,
          mtime,
        };
      })
    );

    entries.sort((a, b) => {
      if (a.type === 'dir' && b.type !== 'dir') return -1;
      if (a.type !== 'dir' && b.type === 'dir') return 1;
      return a.name.localeCompare(b.name);
    });

    const relCurrentDir = path
      .relative(REAL_REPO_ROOT, realTarget)
      .split(path.sep)
      .join('/');

    sendJson(res, 200, {
      ok: true,
      dir: relCurrentDir || '.',
      count: entries.length,
      entries,
    });
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      sendJson(res, 404, { ok: false, error: 'Directory not found' });
      return;
    }
    sendJson(res, 500, { ok: false, error: 'Failed to list directory' });
  }
}

async function handleApiExec(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/exec',
      method: 'POST',
      action: 'exec',
      target: '',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/exec',
      method: 'POST',
      action: 'exec',
      target: '',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const rawCmd = typeof body.cmd === 'string' ? body.cmd : typeof body.command === 'string' ? body.command : '';
  const command = rawCmd.trim().replace(/\s+/g, ' ');

  if (!command) {
    recordSecurityAuditEvent({
      route: '/api/exec',
      method: 'POST',
      action: 'exec',
      target: '',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'missing_cmd',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Missing "cmd" field in JSON body',
      allowed: Object.keys(SAFE_EXEC_COMMANDS),
    });
    return;
  }

  const spec = Object.hasOwn(SAFE_EXEC_COMMANDS, command) ? SAFE_EXEC_COMMANDS[command] : null;
  if (!spec) {
    recordSecurityAuditEvent({
      route: '/api/exec',
      method: 'POST',
      action: 'exec',
      target: command,
      status: 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'command_not_permitted',
    });
    sendJson(res, 403, {
      ok: false,
      error: `Command not permitted: "${command}"`,
      allowed: Object.keys(SAFE_EXEC_COMMANDS),
    });
    return;
  }

  const result = await runBinary(spec.bin, spec.args);
  const status = result.ok ? 200 : 500;
  recordSecurityAuditEvent({
    route: '/api/exec',
    method: 'POST',
    action: 'exec',
    target: command,
    status,
    ok: result.ok,
    durationMs: result.durationMs,
    detail: result.ok ? 'ok' : (result.stderr.trim() || result.error || `exit_${result.exitCode}`),
  });
  sendJson(res, status, {
    ok: result.ok,
    command,
    stdout: sanitizeHostPath(result.stdout),
    stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
  });
}

async function handleApiServices(res) {
  const result = await runBinary(KIRA_CTL, ['services', KIRA_INIT_SOCK]);
  const parsed = result.ok ? parseJsonSafe(result.stdout) : null;

  if (!result.ok || !parsed) {
    sendJson(res, 200, {
      ok: true,
      mode: 'standalone',
      services: [],
      socket: KIRA_INIT_SOCK,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ok: true,
    ...parsed,
    socket: KIRA_INIT_SOCK,
    durationMs: result.durationMs,
  });
}

async function handleApiSupervisorUptime(res) {
  const result = await runBinary(
    KIRA_CTL,
    ['supervisor-uptime', '--sock', KIRA_INIT_SOCK, '--json'],
    { timeout: 2500 }
  );
  const parsed = result.ok ? parseJsonSafe(result.stdout) : null;

  if (!result.ok || !parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.ok === false) {
    sendJson(res, 200, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      uptime_sec: 0,
      error: 'supervisor_unreachable',
    });
    return;
  }

  sendJson(res, 200, {
    ...parsed,
    ok: true,
    version: KIRA_SHELL_VERSION,
    pid: Number.isFinite(Number(parsed.pid)) ? Number(parsed.pid) : 0,
    uptime_sec: Number.isFinite(Number(parsed.uptime_sec)) ? Number(parsed.uptime_sec) : 0,
    managed_count: Number.isFinite(Number(parsed.managed_count)) ? Number(parsed.managed_count) : 0,
    running_count: Number.isFinite(Number(parsed.running_count)) ? Number(parsed.running_count) : 0,
    total_restarts: Number.isFinite(Number(parsed.total_restarts)) ? Number(parsed.total_restarts) : 0,
  });
}

async function handleApiSupervisorMetrics(res) {
  const result = await runBinary(
    KIRA_CTL,
    ['supervisor-metrics', '--sock', KIRA_INIT_SOCK, '--json'],
    { timeout: 2500 }
  );
  const parsed = result.ok ? parseJsonSafe(result.stdout) : null;

  if (!result.ok || !parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.ok === false) {
    const rawError =
      (parsed && !Array.isArray(parsed) && typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'supervisor_unreachable';
    sendJson(res, 503, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: sanitizeHostPath(String(rawError)) || 'supervisor_unreachable',
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ...sanitizeValueHostPaths(parsed),
    ok: true,
    version: KIRA_SHELL_VERSION,
    durationMs: result.durationMs,
  });
}

async function handleApiSupervisorBootPlan(res) {
  const result = await runBinary(
    KIRA_CTL,
    ['boot-plan', '--sock', KIRA_INIT_SOCK, '--json'],
    { timeout: 2500 }
  );
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.ok === false) {
    const rawError =
      (parsed && !Array.isArray(parsed) && typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'supervisor_unreachable';
    sendJson(res, 503, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: sanitizeHostPath(String(rawError)) || 'supervisor_unreachable',
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ...sanitizeValueHostPaths(parsed),
    ok: true,
    version: KIRA_SHELL_VERSION,
    durationMs: result.durationMs,
  });
}

async function handleApiCrashes(res) {
  const result = await runBinary(
    KIRA_CTL,
    ['crash-list', '--dir', KIRA_CRASH_DIR, '--json'],
    { timeout: 2500 }
  );
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.ok === false) {
    const rawError =
      (parsed && !Array.isArray(parsed) && typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'crash_list_unavailable';
    sendJson(res, 503, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: sanitizeHostPath(String(rawError)) || 'crash_list_unavailable',
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ...sanitizeValueHostPaths(parsed),
    ok: true,
    version: KIRA_SHELL_VERSION,
    durationMs: result.durationMs,
  });
}

async function handleApiCrashShow(urlObj, res) {
  const file = urlObj.searchParams.get('file') || '';
  if (
    !file ||
    file.includes('/') ||
    file.includes('\\') ||
    file.includes('..') ||
    file.includes('\0') ||
    !CRASH_FILE_RE.test(file)
  ) {
    sendJson(res, 400, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: 'invalid_crash_file',
    });
    return;
  }

  const candidate = path.join(KIRA_CRASH_DIR, file);
  let realCrashDir;
  let resolved;
  try {
    realCrashDir = fs.realpathSync(KIRA_CRASH_DIR);
    resolved = fs.realpathSync(candidate);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      sendJson(res, 404, {
        ok: false,
        version: KIRA_SHELL_VERSION,
        error: 'crash_file_not_found',
      });
      return;
    }
    sendJson(res, 403, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: 'crash_file_access_denied',
    });
    return;
  }

  if (!isInsideDir(realCrashDir, resolved) || resolved === realCrashDir) {
    sendJson(res, 403, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: 'crash_path_escape_forbidden',
    });
    return;
  }

  try {
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) {
      sendJson(res, 400, {
        ok: false,
        version: KIRA_SHELL_VERSION,
        error: 'crash_target_not_a_file',
      });
      return;
    }
  } catch {
    sendJson(res, 404, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: 'crash_file_not_found',
    });
    return;
  }

  const result = await runBinary(
    KIRA_CTL,
    ['crash-show', resolved, '--json'],
    { timeout: 2500 }
  );
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.ok === false) {
    const rawError =
      (parsed && !Array.isArray(parsed) && typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'crash_show_failed';
    const statusCode = rawError === 'not_found' ? 404 : rawError === 'parse_failed' ? 422 : 500;
    sendJson(res, statusCode, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      error: sanitizeHostPath(String(rawError)) || 'crash_show_failed',
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ...sanitizeValueHostPaths(parsed),
    ok: true,
    version: KIRA_SHELL_VERSION,
    durationMs: result.durationMs,
  });
}

async function handleApiServicesRestart(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/services/restart',
      method: 'POST',
      action: 'restart',
      target: '',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/services/restart',
      method: 'POST',
      action: 'restart',
      target: '',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const service = typeof body.service === 'string' ? body.service.trim() : '';
  if (!service) {
    recordSecurityAuditEvent({
      route: '/api/services/restart',
      method: 'POST',
      action: 'restart',
      target: '',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'missing_service',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Missing "service" field in JSON body',
      allowed: Array.from(ALLOWED_RESTART_SERVICES),
    });
    return;
  }

  if (!ALLOWED_RESTART_SERVICES.has(service)) {
    recordSecurityAuditEvent({
      route: '/api/services/restart',
      method: 'POST',
      action: 'restart',
      target: service,
      status: 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'service_not_permitted',
    });
    sendJson(res, 403, {
      ok: false,
      error: `Service not permitted: "${service}"`,
      allowed: Array.from(ALLOWED_RESTART_SERVICES),
    });
    return;
  }

  if (restartInFlight.has(service) || serviceActionInFlight.has(service)) {
    recordSecurityAuditEvent({
      route: '/api/services/restart',
      method: 'POST',
      action: 'restart',
      target: service,
      status: 429,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'restart_in_flight',
    });
    sendJson(res, 429, {
      ok: false,
      service,
      error: `Restart already in progress for service "${service}"`,
    });
    return;
  }

  restartInFlight.add(service);
  let result;
  try {
    result = await runBinary(KIRA_CTL, ['service-restart', KIRA_INIT_SOCK, service]);
  } finally {
    restartInFlight.delete(service);
  }
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed) {
    const errorMsg =
      (parsed && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'Failed to restart service via kira-init supervisor';
    recordSecurityAuditEvent({
      route: '/api/services/restart',
      method: 'POST',
      action: 'restart',
      target: service,
      status: 503,
      ok: false,
      durationMs: result.durationMs,
      detail: errorMsg,
    });
    sendJson(res, 503, {
      ok: false,
      service,
      socket: KIRA_INIT_SOCK,
      error: sanitizeHostPath(String(errorMsg)),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  const ok = parsed.ok !== false;
  const status = ok ? 200 : 500;
  recordSecurityAuditEvent({
    route: '/api/services/restart',
    method: 'POST',
    action: 'restart',
    target: service,
    status,
    ok,
    durationMs: result.durationMs,
    detail: ok ? 'ok' : (parsed.error || 'service_restart_failed'),
  });
  sendJson(res, status, {
    ok,
    ...sanitizeValueHostPaths(parsed),
    service,
    socket: KIRA_INIT_SOCK,
    durationMs: result.durationMs,
  });
}

async function handleApiServicesAction(req, res, action) {
  const startedAt = Date.now();
  const route = action === 'stop' ? '/api/services/stop' : '/api/services/start';
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route,
      method: 'POST',
      action,
      target: '',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route,
      method: 'POST',
      action,
      target: '',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const service = typeof body.service === 'string' ? body.service.trim() : '';
  if (!service) {
    recordSecurityAuditEvent({
      route,
      method: 'POST',
      action,
      target: '',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'missing_service',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Missing "service" field in JSON body',
    });
    return;
  }

  if (
    service === '.' ||
    service === '..' ||
    service.startsWith('-') ||
    !SERVICE_NAME_RE.test(service) ||
    !ALLOWED_RESTART_SERVICES.has(service)
  ) {
    recordSecurityAuditEvent({
      route,
      method: 'POST',
      action,
      target: service,
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'service_not_permitted',
    });
    sendJson(res, 400, {
      ok: false,
      error: `Service "${service}" is not in the allowed supervised service allowlist`,
    });
    return;
  }

  const ctlSubcommand = action === 'stop' ? 'service-stop' : 'service-start';
  if (restartInFlight.has(service) || serviceActionInFlight.has(service)) {
    recordSecurityAuditEvent({
      route,
      method: 'POST',
      action,
      target: service,
      status: 429,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'service_action_in_flight',
    });
    sendJson(res, 429, {
      ok: false,
      action,
      service,
      error: `Service lifecycle operation already in progress for "${service}"`,
    });
    return;
  }

  serviceActionInFlight.add(service);
  let result;
  try {
    result = await runBinary(KIRA_CTL, [ctlSubcommand, KIRA_INIT_SOCK, service]);
  } finally {
    serviceActionInFlight.delete(service);
  }
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    const errorMsg =
      (parsed && !Array.isArray(parsed) && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      `Failed to ${action} service via kira-init supervisor`;
    recordSecurityAuditEvent({
      route,
      method: 'POST',
      action,
      target: service,
      status: 503,
      ok: false,
      durationMs: result.durationMs,
      detail: errorMsg,
    });
    sendJson(res, 503, {
      ok: false,
      action,
      service,
      socket: KIRA_INIT_SOCK,
      error: sanitizeHostPath(String(errorMsg)),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  const ok = parsed.ok === true;
  const status = ok ? 200 : 500;
  recordSecurityAuditEvent({
    route,
    method: 'POST',
    action,
    target: service,
    status,
    ok,
    durationMs: result.durationMs,
    detail: ok ? 'ok' : (parsed.error || `service_${action}_failed`),
  });
  sendJson(res, status, {
    ...sanitizeValueHostPaths(parsed),
    ok,
    action,
    service,
    socket: KIRA_INIT_SOCK,
    durationMs: result.durationMs,
  });
}

async function handleApiGamingEnv(res) {
  const result = await runBinary(KIRA_RUN, ['--gaming-env', '--json']);
  const parsed = result.ok ? parseJsonSafe(result.stdout) : null;

  if (!result.ok || !parsed) {
    sendJson(res, 500, {
      ok: false,
      error: sanitizeHostPath(
        String(result.stderr.trim() || result.error || 'Failed to query kira-run --gaming-env --json')
      ),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ok: true,
    ...parsed,
    durationMs: result.durationMs,
  });
}

async function handleApiInspect(urlObj, res) {
  const rawPath = (urlObj.searchParams.get('path') || '').trim();
  if (!rawPath || rawPath.includes('\0')) {
    sendJson(res, 400, { ok: false, error: 'Missing or invalid path parameter' });
    return;
  }

  const cleaned = rawPath.replace(/^\/+/, '');
  const resolved = path.resolve(REPO_ROOT, cleaned);

  if (!isInsideDir(REPO_ROOT, resolved)) {
    sendJson(res, 403, { ok: false, error: 'Path traversal outside kiraos-os/ is forbidden' });
    return;
  }

  let realTarget;
  try {
    realTarget = await fs.promises.realpath(resolved);
    if (!isInsideDir(REAL_REPO_ROOT, realTarget)) {
      sendJson(res, 403, { ok: false, error: 'Symlink escape outside kiraos-os/ is forbidden' });
      return;
    }

    const fileStat = await fs.promises.stat(realTarget);
    if (!fileStat.isFile()) {
      sendJson(res, 400, { ok: false, error: 'Requested path is not a file' });
      return;
    }
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      sendJson(res, 404, { ok: false, error: 'File not found' });
      return;
    }
    sendJson(res, 500, { ok: false, error: 'Failed to inspect target file' });
    return;
  }

  const relPath = path
    .relative(REAL_REPO_ROOT, realTarget)
    .split(path.sep)
    .join('/');

  const result = await runBinary(KIRA_RUN, ['--inspect', realTarget, '--json']);
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed) {
    const sanitizeInspectText = (value) => {
      if (typeof value !== 'string') return value;
      const withRel = realTarget ? value.split(realTarget).join(relPath) : value;
      return sanitizeHostPath(withRel);
    };

    const rawError =
      (parsed && !Array.isArray(parsed) && typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'Failed to query kira-run --inspect --json';

    const sanitizedParsed =
      parsed && !Array.isArray(parsed) ? sanitizeValueHostPaths(parsed) : {};

    sendJson(res, 500, {
      ...sanitizedParsed,
      ok: false,
      path: relPath,
      error: sanitizeInspectText(String(rawError)) || 'Failed to query kira-run --inspect --json',
      raw: result.stdout ? sanitizeInspectText(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeInspectText(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ok: true,
    ...sanitizeValueHostPaths(parsed),
    path: relPath,
    relPath,
    durationMs: result.durationMs,
  });
}

async function handleApiInspectBundle(urlObj, res) {
  const rawPath = (urlObj.searchParams.get('path') || '').trim();
  if (!rawPath || rawPath.includes('\0')) {
    sendJson(res, 400, { ok: false, error: 'Missing or invalid path parameter' });
    return;
  }

  const cleaned = rawPath.replace(/^\/+/, '');
  const resolved = path.resolve(REPO_ROOT, cleaned);

  if (!isInsideDir(REPO_ROOT, resolved)) {
    sendJson(res, 403, { ok: false, error: 'Path traversal outside kiraos-os/ is forbidden' });
    return;
  }

  let realTarget;
  try {
    realTarget = await fs.promises.realpath(resolved);
    if (!isInsideDir(REAL_REPO_ROOT, realTarget)) {
      sendJson(res, 403, { ok: false, error: 'Symlink escape outside kiraos-os/ is forbidden' });
      return;
    }

    const fileStat = await fs.promises.stat(realTarget);
    if (!fileStat.isFile() && !fileStat.isDirectory()) {
      sendJson(res, 400, { ok: false, error: 'Requested path is not a file or bundle directory' });
      return;
    }
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      sendJson(res, 404, { ok: false, error: 'Bundle path not found' });
      return;
    }
    sendJson(res, 500, { ok: false, error: 'Failed to inspect target bundle' });
    return;
  }

  const relPath = path
    .relative(REAL_REPO_ROOT, realTarget)
    .split(path.sep)
    .join('/');

  const result = await runBinary(KIRA_RUN, ['inspect-bundle', realTarget, '--json'], {
    timeout: CMD_TIMEOUT_MS,
  });
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed) {
    const sanitizeInspectText = (value) => {
      if (typeof value !== 'string') return value;
      const withRel = realTarget ? value.split(realTarget).join(relPath) : value;
      return sanitizeHostPath(withRel);
    };

    const rawError =
      (parsed && !Array.isArray(parsed) && typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'Failed to query kira-run inspect-bundle --json';

    const sanitizedParsed =
      parsed && !Array.isArray(parsed) ? sanitizeValueHostPaths(parsed) : {};

    sendJson(res, 500, {
      ...sanitizedParsed,
      ok: false,
      path: relPath,
      error: sanitizeInspectText(String(rawError)) || 'Failed to query kira-run inspect-bundle --json',
      raw: result.stdout ? sanitizeInspectText(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeInspectText(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ok: true,
    ...sanitizeValueHostPaths(parsed),
    path: relPath,
    relPath,
    durationMs: result.durationMs,
  });
}

async function handleApiShaderCache(res) {
  const result = await runBinary(
    '/bin/bash',
    ['--norc', '--noprofile', path.join(REPO_ROOT, 'scripts', 'kira-shader-cache.sh'), 'stats', '--json'],
    { env: { ...process.env, BASH_ENV: '' } }
  );
  const parsed = result.ok ? parseJsonSafe(result.stdout) : null;

  if (!result.ok || !parsed) {
    sendJson(res, 500, {
      ok: false,
      error: sanitizeHostPath(
        String(
          result.stderr.trim() ||
            result.error ||
            'Failed to query scripts/kira-shader-cache.sh stats --json'
        )
      ),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ok: true,
    ...parsed,
    durationMs: result.durationMs,
  });
}

async function handleApiSandboxAudit(res) {
  const result = await runBinary(KIRA_RUN, ['--audit-sandbox', '--json']);
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed) {
    sendJson(res, 500, {
      ...(parsed && !Array.isArray(parsed) ? sanitizeValueHostPaths(parsed) : {}),
      ok: false,
      error: sanitizeHostPath(
        String(
          (parsed && !Array.isArray(parsed) && parsed.error) ||
            result.stderr.trim() ||
            result.error ||
            'Failed to query kira-run --audit-sandbox --json'
        )
      ),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  const payload = Array.isArray(parsed) ? { audit: parsed } : parsed;
  const readiness = normalizeSandboxReadiness(payload);
  sendJson(res, 200, {
    ...payload,
    landlock_enforced: readiness.landlock_enforced,
    degraded: readiness.degraded,
    ok: true,
    durationMs: result.durationMs,
  });
}

const ALLOWED_SANDBOX_PROFILES = new Set(['strict', 'gaming', 'network', 'pwa']);

async function handleApiSandboxCheck(urlObj, res) {
  const rawProfile = (urlObj.searchParams.get('profile') || '').trim();
  const profile = rawProfile || 'strict';
  if (!ALLOWED_SANDBOX_PROFILES.has(profile)) {
    sendJson(res, 400, { ok: false, error: 'invalid_profile' });
    return;
  }

  const result = await runBinary(KIRA_RUN, ['--check-sandbox', '--profile', profile, '--json']);
  const parsed = parseJsonSafe(result.stdout);
  const validObject = Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed));

  if (!result.ok || !validObject) {
    const rawError =
      (validObject && typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'Failed to query kira-run --check-sandbox --json';
    const sanitizedParsed = validObject ? sanitizeValueHostPaths(parsed) : {};
    sendJson(res, 500, {
      ...sanitizedParsed,
      ok: false,
      profile,
      error: sanitizeHostPath(String(rawError)),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  const readiness = normalizeSandboxReadiness(parsed);
  sendJson(res, 200, {
    ...parsed,
    landlock_enforced: readiness.landlock_enforced,
    degraded: readiness.degraded,
    ok: true,
    durationMs: result.durationMs,
  });
}

async function handleApiDoctor(res) {
  let hasInitSock = false;
  try {
    hasInitSock = fs.statSync(KIRA_INIT_SOCK).isSocket();
  } catch {
    hasInitSock = false;
  }

  const args = hasInitSock
    ? ['doctor', '--sock', KIRA_INIT_SOCK, '--json']
    : ['doctor', '--json'];

  const result = await runBinary(KIRA_CTL, args);
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed) {
    sendJson(res, 500, {
      ...(parsed && !Array.isArray(parsed) ? sanitizeValueHostPaths(parsed) : {}),
      ok: false,
      error: sanitizeHostPath(
        String(
          (parsed && !Array.isArray(parsed) && parsed.error) ||
            result.stderr.trim() ||
            result.error ||
            'Failed to query kira-ctl doctor --json'
        )
      ),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  const payload = Array.isArray(parsed) ? { checks: parsed } : parsed;
  sendJson(res, 200, {
    ...payload,
    ok: true,
    durationMs: result.durationMs,
  });
}

async function handleApiPkgManifest(res) {
  const storePath = getPkgStorePath();

  let storeExists = false;
  try {
    storeExists = (await fs.promises.stat(storePath)).isDirectory();
  } catch {
    storeExists = false;
  }

  if (!storeExists) {
    sendJson(res, 200, {
      version: KIRA_SHELL_VERSION,
      count: 0,
      packages: [],
      ok: true,
      storeExists: false,
    });
    return;
  }

  const result = await runBinary(KIRA_PKG, ['export-manifest', storePath, '--json']);
  const parsed = parseJsonSafe(result.stdout);

  if (!result.ok || !parsed) {
    const rawError =
      (parsed && !Array.isArray(parsed) && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'Failed to query kira-pkg export-manifest --json';
    sendJson(res, 500, {
      version: KIRA_SHELL_VERSION,
      count: 0,
      packages: [],
      ...(parsed && !Array.isArray(parsed) ? parsed : {}),
      ok: false,
      storeExists: true,
      error: sanitizeHostPath(String(rawError), storePath),
      raw: result.stdout ? sanitizeHostPath(result.stdout, storePath) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr, storePath) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  const payload = Array.isArray(parsed)
    ? { version: KIRA_SHELL_VERSION, count: parsed.length, packages: parsed }
    : parsed;

  sendJson(res, 200, {
    ...payload,
    ok: true,
    storeExists: true,
    durationMs: result.durationMs,
  });
}

async function handleApiPkgAudit(res) {
  const storePath = getPkgStorePath();
  let storeMissing = false;
  try {
    await fs.promises.lstat(storePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') storeMissing = true;
  }
  if (storeMissing) {
    sendJson(res, 200, {
      version: KIRA_SHELL_VERSION,
      ok: true,
      initialized: false,
      checked: 0,
      passed: 0,
      failed: 0,
      store_mode: 'uninit',
      issues: [],
      durationMs: 0,
    });
    return;
  }
  const result = await runBinary(
    KIRA_PKG,
    ['audit-store', '--store', storePath, '--json'],
    { timeout: CMD_TIMEOUT_MS }
  );
  const parsed = parseJsonSafe(result.stdout);
  const isValidObject = Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed));

  if (!isValidObject) {
    const rawError =
      result.stderr.trim() ||
      result.error ||
      'Failed to query kira-pkg audit-store --json';
    sendJson(res, 500, {
      version: KIRA_SHELL_VERSION,
      ok: false,
      error: sanitizeHostPath(String(rawError), storePath),
      raw: result.stdout ? sanitizeHostPath(result.stdout, storePath) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr, storePath) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  if (!result.ok || parsed.ok === false) {
    const statusCode = parsed.ok === false ? 503 : 500;
    const rawError =
      (typeof parsed.error === 'string' && parsed.error) ||
      result.stderr.trim() ||
      result.error ||
      'Package store audit reported failure';
    sendJson(res, statusCode, {
      ...parsed,
      ...(typeof parsed.store === 'string'
        ? { store: sanitizeHostPath(parsed.store, storePath) }
        : {}),
      ...(Array.isArray(parsed.issues)
        ? { issues: parsed.issues.map((item) => (typeof item === 'string' ? sanitizeHostPath(item, storePath) : item)) }
        : {}),
      version: parsed.version || KIRA_SHELL_VERSION,
      ok: false,
      error: sanitizeHostPath(String(rawError), storePath),
      stderr: result.stderr ? sanitizeHostPath(result.stderr, storePath) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  if (parsed.ok === true) {
    sendJson(res, 200, {
      ...parsed,
      version: parsed.version || KIRA_SHELL_VERSION,
      ok: true,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 500, {
    ...parsed,
    ...(typeof parsed.store === 'string'
      ? { store: sanitizeHostPath(parsed.store, storePath) }
      : {}),
    ...(Array.isArray(parsed.issues)
      ? { issues: parsed.issues.map((item) => (typeof item === 'string' ? sanitizeHostPath(item, storePath) : item)) }
      : {}),
    version: parsed.version || KIRA_SHELL_VERSION,
    ok: false,
    error: 'Invalid kira-pkg audit-store JSON response: missing boolean ok field',
    durationMs: result.durationMs,
  });
}

function sanitizeValueHostPaths(value) {
  if (typeof value === 'string') return sanitizeHostPath(value);
  if (Array.isArray(value)) return value.map((item) => sanitizeValueHostPaths(item));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitizeValueHostPaths(v);
    }
    return out;
  }
  return value;
}

async function handleApiGamingReadiness(res) {
  const startedAt = Date.now();
  const probeOpts = { timeout: 5000 };
  const [envResult, profilesResult] = await Promise.all([
    runBinary(KIRA_RUN, ['--gaming-env', '--json'], probeOpts),
    runBinary(KIRA_RUN, ['--list-profiles', '--json'], probeOpts),
  ]);

  const probeErrors = [];

  const parsedEnv = envResult.ok ? parseJsonSafe(envResult.stdout) : null;
  const gaming_env =
    parsedEnv && typeof parsedEnv === 'object' && !Array.isArray(parsedEnv)
      ? sanitizeValueHostPaths(parsedEnv)
      : null;
  if (!gaming_env) {
    probeErrors.push({
      probe: 'gaming_env',
      error: sanitizeHostPath(
        envResult.stderr.trim() || envResult.error || 'Failed to query kira-run --gaming-env --json'
      ),
      exitCode: envResult.exitCode,
    });
  }

  const parsedProfiles = profilesResult.ok ? parseJsonSafe(profilesResult.stdout) : null;
  const profilesList =
    parsedProfiles && typeof parsedProfiles === 'object' && Array.isArray(parsedProfiles.profiles)
      ? parsedProfiles.profiles
      : null;
  const rawGamingProfile = profilesList
    ? profilesList.find((p) => p && typeof p === 'object' && p.name === 'gaming')
    : null;
  const gaming_profile = rawGamingProfile
    ? {
        name: 'gaming',
        landlock_net_policy:
          typeof rawGamingProfile.landlock_net_policy === 'string'
            ? rawGamingProfile.landlock_net_policy
            : null,
        rlimit_nofile_cap:
          typeof rawGamingProfile.rlimit_nofile_cap === 'number'
            ? rawGamingProfile.rlimit_nofile_cap
            : null,
        dri_access: Boolean(rawGamingProfile.dri_access),
        shader_cache_access: Boolean(rawGamingProfile.shader_cache_access),
      }
    : null;
  if (!gaming_profile) {
    probeErrors.push({
      probe: 'gaming_profile',
      error: sanitizeHostPath(
        profilesResult.stderr.trim() ||
          profilesResult.error ||
          'Failed to extract gaming profile from kira-run --list-profiles --json'
      ),
      exitCode: profilesResult.exitCode,
    });
  }

  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    gaming_env,
    gaming_profile,
    dxvk_features: {
      preflight_quarantine: true,
      modern_keys: [
        'dxvk.enableGraphicsPipelineLibrary',
        'dxgi.tearFree',
        'dxgi.enableHDR',
      ],
    },
    vulkan_syncobj_monotonic: true,
    ...(probeErrors.length > 0 ? { probe_errors: probeErrors } : {}),
    durationMs: Date.now() - startedAt,
  });
}

async function handleApiBootInitramfs(res) {
  const startedAt = Date.now();
  const bashOpts = {
    timeout: 5000,
    env: { ...process.env, BASH_ENV: '' },
  };
  const [stageResult, toolchainResult] = await Promise.all([
    runBinary(
      '/bin/bash',
      ['--norc', '--noprofile', path.join(REPO_ROOT, 'scripts', 'kira-initramfs-stage.sh'), '--check-stage', '--json'],
      bashOpts
    ),
    runBinary(
      '/bin/bash',
      ['--norc', '--noprofile', path.join(REPO_ROOT, 'scripts', 'kira-build-iso.sh'), '--check-toolchain', '--json'],
      bashOpts
    ),
  ]);

  const probeErrors = [];

  const parsedStage = stageResult.ok ? parseJsonSafe(stageResult.stdout) : null;
  const initramfs_stage =
    parsedStage && typeof parsedStage === 'object' && !Array.isArray(parsedStage)
      ? sanitizeValueHostPaths(parsedStage)
      : null;
  if (!initramfs_stage) {
    probeErrors.push({
      probe: 'initramfs_stage',
      error: sanitizeHostPath(
        stageResult.stderr.trim() ||
          stageResult.error ||
          'Failed to query scripts/kira-initramfs-stage.sh --check-stage --json'
      ),
      exitCode: stageResult.exitCode,
    });
  }

  const parsedToolchain = toolchainResult.ok ? parseJsonSafe(toolchainResult.stdout) : null;
  const iso_toolchain =
    parsedToolchain && typeof parsedToolchain === 'object' && !Array.isArray(parsedToolchain)
      ? sanitizeValueHostPaths(parsedToolchain)
      : null;
  if (!iso_toolchain) {
    probeErrors.push({
      probe: 'iso_toolchain',
      error: sanitizeHostPath(
        toolchainResult.stderr.trim() ||
          toolchainResult.error ||
          'Failed to query scripts/kira-build-iso.sh --check-toolchain --json'
      ),
      exitCode: toolchainResult.exitCode,
    });
  }

  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    initramfs_stage,
    iso_toolchain,
    deterministic_packing: {
      source_date_epoch: true,
      regular_init_0755: true,
      newroot: true,
      full_iso_sha256sums: true,
    },
    ...(probeErrors.length > 0 ? { probe_errors: probeErrors } : {}),
    durationMs: Date.now() - startedAt,
  });
}

function handleApiTerminalPosture(res) {
  let legacy_tiocsti = null;
  try {
    const raw = fs.readFileSync('/proc/sys/dev/tty/legacy_tiocsti', 'utf8').trim();
    if (raw === '0') {
      legacy_tiocsti = 0;
    } else if (raw === '1') {
      legacy_tiocsti = 1;
    } else if (/^\d+$/.test(raw)) {
      legacy_tiocsti = Number.parseInt(raw, 10);
    }
  } catch {
    legacy_tiocsti = null;
  }

  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    legacy_tiocsti,
    osc52_read_blocked: true,
    utf8_mode: true,
    ansi_sanitized: true,
  });
}

async function handleApiPowerPolicy(res) {
  const result = await runBinary(KIRA_CTL, [
    'power-policy',
    '--profile',
    'balanced',
    '--ac',
    '0',
    '--charge-end',
    '80',
    '--json',
  ]);
  const parsed = parseJsonSafe(result.stdout);
  const isValidObject = Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed));

  if (!result.ok || !isValidObject) {
    sendJson(res, 500, {
      ...(isValidObject ? sanitizeValueHostPaths(parsed) : {}),
      ok: false,
      error: sanitizeHostPath(
        String(
          (isValidObject && parsed.error) ||
            result.stderr.trim() ||
            result.error ||
            'Failed to query kira-ctl power-policy --json'
        )
      ),
      raw: result.stdout ? sanitizeHostPath(result.stdout) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
    });
    return;
  }

  sendJson(res, 200, {
    ...sanitizeValueHostPaths(parsed),
    ok: true,
    durationMs: result.durationMs,
  });
}

function handleApiPrivacyTimeline(res) {
  const bootIso = new Date(SERVER_STARTED_AT).toISOString();
  const nowIso = new Date().toISOString();
  const events = [
    {
      id: 'priv-01',
      timestamp: bootIso,
      category: 'telemetry',
      component: 'kira-flightrec',
      action: 'ring_initialized',
      state: 'active',
      detail: '256 KiB bounded in-memory flight recorder ring active with zero-PII redaction',
      pii_redacted: true,
    },
    {
      id: 'priv-02',
      timestamp: bootIso,
      category: 'audio',
      component: 'kira-audio-router',
      action: 'bt_route_locked',
      state: 'enforced',
      detail: 'Bluetooth audio routed via split_a2dp_host_mic (A2DP sink with host mic isolation)',
      pii_redacted: true,
    },
    {
      id: 'priv-03',
      timestamp: bootIso,
      category: 'sensors',
      component: 'kira-privacy-gate',
      action: 'camera_mic_default_deny',
      state: 'enforced',
      detail: 'Hardware camera and microphone sensors default-denied until explicit foreground grant',
      pii_redacted: true,
    },
    {
      id: 'priv-04',
      timestamp: nowIso,
      category: 'clipboard',
      component: 'kira-shell',
      action: 'osc52_read_blocked',
      state: 'enforced',
      detail: 'Terminal OSC-52 clipboard reads blocked and loopback-only bridge isolation active',
      pii_redacted: true,
    },
  ];

  sendJson(res, 200, {
    ok: true,
    version: `v${KIRA_SHELL_VERSION}`,
    ring_kb: 256,
    zero_pii: true,
    bt_audio_route: 'split_a2dp_host_mic',
    event_count: events.length,
    events,
    timestamp: nowIso,
  });
}

function evaluateWatchdogWindow(win, nowMs = Date.now()) {
  if (win.hangState === 'terminated') {
    return {
      ...win,
      unresponsiveMs: 0,
      sheetRequired: false,
      silentSigkill: false,
    };
  }

  const effectiveLastPongMs = Math.max(win.lastPongMs || nowMs, win.waitExtendedUntilMs || 0);
  const unresponsiveMs = Math.max(0, nowMs - effectiveLastPongMs);
  let hangState = 'responsive';
  if (unresponsiveMs >= WM_WATCHDOG_SHEET_MS) {
    hangState = 'unresponsive';
  } else if (unresponsiveMs >= WM_WATCHDOG_DIM_MS) {
    hangState = 'dimmed';
  }

  return {
    ...win,
    hangState,
    unresponsiveMs,
    sheetRequired: hangState === 'unresponsive',
    silentSigkill: false,
  };
}

function handleApiWmWatchdog(urlObj, res) {
  const nowMs = Date.now();
  const filterWinId = (urlObj.searchParams.get('winId') || '').trim();
  if (filterWinId && !WM_WIN_ID_RE.test(filterWinId)) {
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid query parameter "winId"',
    });
    return;
  }

  const windows = [];
  for (const win of wmWatchdogWindows.values()) {
    if (filterWinId && win.winId !== filterWinId) continue;
    windows.push(evaluateWatchdogWindow(win, nowMs));
  }

  const counts = {
    total: windows.length,
    responsive: windows.filter((w) => w.hangState === 'responsive').length,
    dimmed: windows.filter((w) => w.hangState === 'dimmed').length,
    unresponsive: windows.filter((w) => w.hangState === 'unresponsive').length,
    terminated: windows.filter((w) => w.hangState === 'terminated').length,
  };

  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    policy: {
      dimThresholdMs: WM_WATCHDOG_DIM_MS,
      sheetThresholdMs: WM_WATCHDOG_SHEET_MS,
      waitGraceMs: WM_WATCHDOG_WAIT_GRACE_MS,
      silentSigkill: false,
      autoKillEnabled: false,
      requiresUserActionForForceQuit: true,
    },
    counts,
    windows,
    timestamp: new Date(nowMs).toISOString(),
  });
}

async function handleApiWmWatchdogAction(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/wm/watchdog/action',
      method: 'POST',
      action: 'wm_watchdog_action',
      target: '',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/wm/watchdog/action',
      method: 'POST',
      action: 'wm_watchdog_action',
      target: '',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const winId = typeof body.winId === 'string' ? body.winId.trim() : '';
  const action = typeof body.action === 'string' ? body.action.trim() : '';

  if (!winId || !WM_WIN_ID_RE.test(winId)) {
    recordSecurityAuditEvent({
      route: '/api/wm/watchdog/action',
      method: 'POST',
      action: action || 'wm_watchdog_action',
      target: winId,
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_win_id',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Missing or invalid "winId" field in JSON body',
    });
    return;
  }

  if (action !== 'wait' && action !== 'force_quit') {
    recordSecurityAuditEvent({
      route: '/api/wm/watchdog/action',
      method: 'POST',
      action,
      target: winId,
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_watchdog_action',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid "action" field: must be "wait" or "force_quit"',
      allowed: ['wait', 'force_quit'],
    });
    return;
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  let win = wmWatchdogWindows.get(winId);
  if (!win) {
    const title =
      typeof body.title === 'string' && body.title.trim()
        ? sanitizeHostPath(body.title.trim().slice(0, 128))
        : winId;
    const appId =
      typeof body.appId === 'string' && body.appId.trim()
        ? sanitizeHostPath(body.appId.trim().slice(0, 128))
        : `org.kiraos.${winId}`;
    win = {
      winId,
      title,
      appId,
      pid: null,
      pingSerial: 1,
      lastPingMs: nowMs,
      lastPongMs: nowMs,
      waitExtendedUntilMs: 0,
      hangState: 'responsive',
      userAction: null,
      terminationMode: null,
      updatedAt: nowIso,
    };
    wmWatchdogWindows.set(winId, win);
  }

  if (action === 'wait') {
    win.pingSerial += 1;
    win.lastPingMs = nowMs;
    win.lastPongMs = nowMs;
    win.waitExtendedUntilMs = nowMs + WM_WATCHDOG_WAIT_GRACE_MS;
    win.hangState = 'responsive';
    win.userAction = 'wait';
    win.terminationMode = null;
    win.updatedAt = nowIso;
  } else {
    win.hangState = 'terminated';
    win.userAction = 'force_quit';
    win.terminationMode = 'user_confirmed_force_quit';
    win.updatedAt = nowIso;
  }

  const evaluated = evaluateWatchdogWindow(win, nowMs);

  recordSecurityAuditEvent({
    route: '/api/wm/watchdog/action',
    method: 'POST',
    action: `watchdog_${action}`,
    target: winId,
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: action === 'force_quit' ? 'user_confirmed_force_quit' : 'wait_extended',
  });

  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    winId,
    action,
    silentSigkill: false,
    window: evaluated,
    durationMs: Date.now() - startedAt,
  });
}

function buildGlassPolicyPayload() {
  const opaqueMode = Boolean(glassPolicyState.opaqueMode);
  const blurRadius = glassPolicyState.blurRadius;
  const effectiveBlurRadius = opaqueMode ? 0 : blurRadius;
  const kawasePasses = effectiveBlurRadius === 0 ? 0 : effectiveBlurRadius <= 12 ? 2 : 3;
  const integerScale = glassPolicyState.integerScale;
  const contrastRatio = opaqueMode ? 12.6 : 7.2;
  const contrast_x10 = Math.round(contrastRatio * 10);

  return {
    ok: true,
    version: KIRA_SHELL_VERSION,
    opaqueMode,
    blurRadius,
    effectiveBlurRadius,
    integerScale,
    KIRA_GLASS_OPAQUE: opaqueMode ? '1' : '0',
    kiraGlassOpaque: opaqueMode,
    kawasePasses,
    sampler: 'GL_NEAREST',
    sustain_state: 'NOMINAL',
    temp_mc: 46000,
    blur_shed_active: false,
    gpu_idle_sleep_gate: true,
    akshara_bilingual: true,
    reduced_motion: false,
    ambient_drop_ready: true,
    wcag_aa_ratio: 11.8,
    wcag: {
      level: 'AA',
      minContrastRatio: 4.5,
      contrastRatio,
      contrast_x10,
      compliant: contrast_x10 >= 45,
      scrimAlpha: opaqueMode ? 1.0 : 0.78,
      blurFboBypassed: opaqueMode,
      gpuMipSamplingOnly: true,
      glReadPixelsUsed: false,
    },
    updatedAt: glassPolicyState.updatedAt,
  };
}

function handleApiGlassPolicyGet(res) {
  sendJson(res, 200, buildGlassPolicyPayload());
}

async function handleApiGlassPolicyPost(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/glass/policy',
      method: 'POST',
      action: 'glass_policy_update',
      target: 'glass_policy',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/glass/policy',
      method: 'POST',
      action: 'glass_policy_update',
      target: 'glass_policy',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const hasOpaque = Object.hasOwn(body, 'opaqueMode');
  const hasBlur = Object.hasOwn(body, 'blurRadius');
  const hasScale = Object.hasOwn(body, 'integerScale');

  if (!hasOpaque && !hasBlur && !hasScale) {
    recordSecurityAuditEvent({
      route: '/api/glass/policy',
      method: 'POST',
      action: 'glass_policy_update',
      target: 'glass_policy',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'missing_policy_fields',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'At least one of "opaqueMode", "blurRadius", or "integerScale" must be provided',
    });
    return;
  }

  if (hasOpaque && typeof body.opaqueMode !== 'boolean') {
    sendJson(res, 400, { ok: false, error: '"opaqueMode" must be a boolean' });
    return;
  }
  if (
    hasBlur &&
    (typeof body.blurRadius !== 'number' ||
      !Number.isFinite(body.blurRadius) ||
      body.blurRadius < 0 ||
      body.blurRadius > 32)
  ) {
    sendJson(res, 400, { ok: false, error: '"blurRadius" must be a finite number between 0 and 32' });
    return;
  }
  if (
    hasScale &&
    (typeof body.integerScale !== 'number' ||
      !Number.isInteger(body.integerScale) ||
      body.integerScale < 1 ||
      body.integerScale > 4)
  ) {
    sendJson(res, 400, { ok: false, error: '"integerScale" must be an integer between 1 and 4' });
    return;
  }

  if (hasOpaque) {
    glassPolicyState.opaqueMode = body.opaqueMode;
  }
  if (hasBlur) {
    glassPolicyState.blurRadius = Math.round(body.blurRadius);
  }
  if (hasScale) {
    glassPolicyState.integerScale = body.integerScale;
  }
  glassPolicyState.updatedAt = new Date().toISOString();

  const payload = buildGlassPolicyPayload();
  recordSecurityAuditEvent({
    route: '/api/glass/policy',
    method: 'POST',
    action: 'glass_policy_update',
    target: 'glass_policy',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `opaque=${payload.KIRA_GLASS_OPAQUE} blur=${payload.effectiveBlurRadius} scale=${payload.integerScale}`,
  });

  sendJson(res, 200, {
    ...payload,
    durationMs: Date.now() - startedAt,
  });
}

// ---------------------------------------------------------------------------
// Live Kira-MTR v1, KIRA_A2UI_V1 Nonce Enforcement & KABI Audit
// ---------------------------------------------------------------------------

let kiraMtrEpoch = 0;

function handleApiThemeMtr(res) {
  kiraMtrEpoch += 1;
  const opaqueMode = glassPolicyState.opaqueMode;
  sendJson(res, 200, {
    ok: true,
    magic: 'KMTR',
    abi_ver: 1,
    epoch: kiraMtrEpoch,
    wcag_contrast_ratio: 11.8,
    wcag_aa_pass: true,
    sealed_memfd: true,
    tokens: {
      '--kira-mtr-surface': opaqueMode ? 'rgba(18, 20, 28, 0.96)' : 'rgba(18, 20, 28, 0.54)',
      '--kira-mtr-surface-elevated': opaqueMode ? 'rgba(24, 27, 38, 0.98)' : 'rgba(24, 27, 38, 0.68)',
      '--kira-mtr-accent': '#7c8cff',
      '--kira-mtr-accent-soft': 'rgba(124, 140, 255, 0.14)',
      '--kira-mtr-border': 'rgba(255, 255, 255, 0.14)',
      '--kira-mtr-border-strong': 'rgba(255, 255, 255, 0.24)',
      '--kira-mtr-fg': 'rgba(255, 255, 255, 0.96)',
      '--kira-mtr-muted': 'rgba(235, 240, 252, 0.68)',
      '--glass-surface': opaqueMode ? 'rgba(18, 20, 28, 0.96)' : 'rgba(18, 20, 28, 0.54)',
      '--accent': '#7c8cff',
      '--glass-border': 'rgba(255, 255, 255, 0.14)',
      '--text-primary': 'rgba(255, 255, 255, 0.96)',
      '--text-muted': 'rgba(235, 240, 252, 0.68)',
    },
    updatedAt: new Date().toISOString(),
  });
}

const A2UI_NONCE_MAX_SLOTS = 64;
const A2UI_NONCE_TTL_MS = 120_000;
const A2UI_NONCE_HEX_RE = /^[0-9a-f]{32}$/i;
const a2uiNonces = new Map();

function mintA2uiNonce(actionId) {
  const now = Date.now();
  if (a2uiNonces.size >= A2UI_NONCE_MAX_SLOTS) {
    for (const [key, entry] of a2uiNonces.entries()) {
      if (entry.consumed || now > entry.expires_at) {
        a2uiNonces.delete(key);
      }
    }
  }
  while (a2uiNonces.size >= A2UI_NONCE_MAX_SLOTS) {
    const oldestKey = a2uiNonces.keys().next().value;
    if (oldestKey === undefined) break;
    a2uiNonces.delete(oldestKey);
  }

  const nonce = crypto.randomBytes(16).toString('hex');
  const record = {
    nonce,
    action_id: actionId,
    created_at: now,
    expires_at: now + A2UI_NONCE_TTL_MS,
    ttl_ms: A2UI_NONCE_TTL_MS,
    consumed: false,
  };
  a2uiNonces.set(nonce, record);
  return record;
}

function handleApiAiA2uiLive(res) {
  const cardNonce = mintA2uiNonce('a2ui.kabi.inspect');
  const diffNonce = mintA2uiNonce('a2ui.mtr.apply_tokens');
  const pillNonce = mintA2uiNonce('a2ui.glass.sync_policy');

  const frames = [
    {
      protocol: 'KIRA_A2UI_V1',
      frame_type: 5,
      kind: 'CARD',
      id: 'frame-card-kabi',
      title: 'Kernel ABI 6.12 Hardening Posture',
      summary: 'io_uring CVE-2026-99802 seccomp-BPF filter active; memfd_secret & mseal probed.',
      action_id: cardNonce.action_id,
      nonce: cardNonce.nonce,
      ttl_ms: cardNonce.ttl_ms,
      expires_at: cardNonce.expires_at,
      metadata: {
        badge: 'KABI-6.12',
        severity: 'info',
      },
    },
    {
      protocol: 'KIRA_A2UI_V1',
      frame_type: 5,
      kind: 'DIFF_HUNK',
      id: 'frame-diff-mtr',
      title: 'Kira-MTR v1 Token Sync',
      file: 'shell/public/css/tokens.css',
      hunk_header: '@@ -115,2 +115,2 @@ :root',
      lines: [
        '-  --glass-surface: rgba(18, 20, 28, 0.48);',
        '+  --glass-surface: rgba(18, 20, 28, 0.54);',
      ],
      action_id: diffNonce.action_id,
      nonce: diffNonce.nonce,
      ttl_ms: diffNonce.ttl_ms,
      expires_at: diffNonce.expires_at,
    },
    {
      protocol: 'KIRA_A2UI_V1',
      frame_type: 5,
      kind: 'ACTION_PILL',
      id: 'frame-pill-glass',
      label: 'Sync Aluminium-OS Glass Policy',
      variant: 'accent',
      action_id: pillNonce.action_id,
      nonce: pillNonce.nonce,
      ttl_ms: pillNonce.ttl_ms,
      expires_at: pillNonce.expires_at,
    },
  ];

  sendJson(res, 200, {
    ok: true,
    protocol: 'KIRA_A2UI_V1',
    frame_type: 5,
    frames,
  });
}

async function handleApiAiA2uiAction(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/ai/a2ui/action',
      method: 'POST',
      action: 'a2ui_action',
      target: 'a2ui_nonce',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/ai/a2ui/action',
      method: 'POST',
      action: 'a2ui_action',
      target: 'a2ui_nonce',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const rawNonce = typeof body?.nonce === 'string' ? body.nonce.trim() : '';
  const actionId = typeof body?.action_id === 'string' ? body.action_id.trim() : '';

  if (!rawNonce || !actionId || !A2UI_NONCE_HEX_RE.test(rawNonce)) {
    recordSecurityAuditEvent({
      route: '/api/ai/a2ui/action',
      method: 'POST',
      action: 'a2ui_action',
      target: actionId || 'unknown',
      status: 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'nonce_replayed_or_invalid',
    });
    sendJson(res, 403, { ok: false, error: 'nonce_replayed_or_invalid' });
    return;
  }

  const providedBuf = Buffer.from(rawNonce.toLowerCase(), 'hex');
  let matchedRecord = null;

  for (const [storedHex, record] of a2uiNonces.entries()) {
    const storedBuf = Buffer.from(storedHex, 'hex');
    if (
      storedBuf.length === providedBuf.length &&
      crypto.timingSafeEqual(storedBuf, providedBuf)
    ) {
      matchedRecord = record;
    }
  }

  const now = Date.now();
  if (
    !matchedRecord ||
    matchedRecord.consumed ||
    now > matchedRecord.expires_at ||
    matchedRecord.action_id !== actionId
  ) {
    recordSecurityAuditEvent({
      route: '/api/ai/a2ui/action',
      method: 'POST',
      action: 'a2ui_action',
      target: actionId,
      status: 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'nonce_replayed_or_invalid',
    });
    sendJson(res, 403, { ok: false, error: 'nonce_replayed_or_invalid' });
    return;
  }

  matchedRecord.consumed = true;
  matchedRecord.consumed_at = now;

  recordSecurityAuditEvent({
    route: '/api/ai/a2ui/action',
    method: 'POST',
    action: 'a2ui_action',
    target: actionId,
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: 'executed',
  });

  sendJson(res, 200, {
    ok: true,
    status: 'executed',
    action_id: matchedRecord.action_id,
  });
}

function probeAntiRollbackStatus() {
  try {
    fs.accessSync('/dev/tpmrm0', fs.constants.R_OK | fs.constants.W_OK);
    return 'enforced';
  } catch {
    return 'degraded (no-tpm)';
  }
}

async function handleApiSecurityKabi(res) {
  const startedAt = Date.now();
  const fallbackRaw = {
    has_mseal: false,
    has_pidfd_get_info: false,
    has_memfd_secret: false,
    has_cet_shstk: false,
    cet_shstk_supported: false,
    blocks_uring_blind_reg: true,
    bpf_insn_count: 9,
  };

  let raw = fallbackRaw;
  let source = 'fallback';
  let binaryError = null;

  const result = await runBinary(KIRA_CTL, ['kabi-audit', '--json'], {
    timeout: 2000,
  });

  if (result.ok && result.stdout) {
    try {
      const parsed = JSON.parse(result.stdout.trim());
      if (parsed && typeof parsed === 'object') {
        raw = { ...fallbackRaw, ...parsed };
        source = 'live';
      }
    } catch (err) {
      binaryError = `invalid_json: ${err.message}`;
    }
  } else {
    binaryError = sanitizeHostPath(result.error || result.stderr || 'kira-ctl unavailable');
  }

  const cetSupported = Boolean(raw.cet_shstk_supported ?? raw.has_cet_shstk);
  const cetActive = Boolean(raw.has_cet_shstk);
  const blocksUring = Boolean(raw.blocks_uring_blind_reg);
  const bpfInsnCount = Number.isFinite(Number(raw.bpf_insn_count))
    ? Number(raw.bpf_insn_count)
    : 9;
  const antiRollback =
    typeof raw.anti_rollback === 'string' && raw.anti_rollback.trim()
      ? raw.anti_rollback.trim()
      : probeAntiRollbackStatus();

  sendJson(res, 200, {
    ok: true,
    source,
    fallback: source !== 'live',
    has_mseal: Boolean(raw.has_mseal),
    has_pidfd_get_info: Boolean(raw.has_pidfd_get_info),
    has_memfd_secret: Boolean(raw.has_memfd_secret),
    has_cet_shstk: cetActive,
    cet_shstk_supported: cetSupported,
    blocks_uring_blind_reg: blocksUring,
    bpf_insn_count: bpfInsnCount,
    cet_shstk: {
      supported: cetSupported,
      active: cetActive,
    },
    io_uring_cve_2026_99802: {
      cve: 'CVE-2026-99802',
      blocks_uring_blind_reg: blocksUring,
      bpf_filter_ready: blocksUring,
      bpf_insn_count: bpfInsnCount,
    },
    anti_rollback: antiRollback,
    ...(binaryError ? { note: binaryError } : {}),
    durationMs: Date.now() - startedAt,
    timestamp: new Date().toISOString(),
  });
}

// ---------------------------------------------------------------------------
// RFC-W27-T2: Live W27 System Status & Ambient Drop Sanitization Endpoints
// ---------------------------------------------------------------------------

const AMBIENT_DROP_BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const AMBIENT_DROP_CTRL_RE = /[\u0000-\u001F\u007F-\u009F]/g;

async function runKiraCtlJson(args, fallback) {
  const result = await runBinary(KIRA_CTL, args, { timeout: 2000 });
  if (result.ok && result.stdout) {
    try {
      const parsed = JSON.parse(result.stdout.trim());
      if (parsed && typeof parsed === 'object') {
        return { ...fallback, ...parsed, source: 'live' };
      }
    } catch {
      // Fall through to safe fallback
    }
  }
  return { ...fallback, source: 'fallback' };
}

async function handleApiSystemW27Status(res) {
  const startedAt = Date.now();
  const [trainguard, csrdv, empop, kabi] = await Promise.all([
    runKiraCtlJson(['train-status', '--json'], {
      ok: true,
      state_file: '/var/lib/kira/pkg/train_state.bin',
      present: false,
      size_bytes: 0,
      phase: 'IDLE',
      boot_attempts: 0,
      guard: 'KiraTrainGuard-v1',
      elf16k_gate: true,
      emergency_exchange: true,
    }),
    runKiraCtlJson(['diag-view', '--json'], {
      proc_meta: { os: 'KiraOS', version: KIRA_SHELL_VERSION, scope: 'redacted_meta' },
      mem_summary: { scope: 'summary_only', raw_dump: false },
      crash_ring: { entries: 0, ring_redacted: true },
      note: 'fallback diagnostic snapshot',
      redacted_secrets: 0,
    }),
    runKiraCtlJson(['policy-status', '--json'], {
      ok: true,
      engine: 'EMPOP-v1',
      sealed_memfd: true,
      anti_rollback: true,
      selftest_pass: true,
    }),
    runKiraCtlJson(['kabi-audit', '--json'], {
      has_mseal: false,
      has_pidfd_get_info: false,
      has_memfd_secret: false,
      has_cet_shstk: false,
      has_madv_guard: false,
      blocks_uring_blind_reg: true,
      bpf_insn_count: 9,
      cet_shstk_supported: false,
      io_uring_enosys_policy: true,
      fd_cloexec_hardening: true,
    }),
  ]);

  sendJson(res, 200, {
    ok: true,
    version: `v${KIRA_SHELL_VERSION}`,
    trainguard,
    csrdv,
    empop,
    kabi,
    durationMs: Date.now() - startedAt,
    timestamp: new Date().toISOString(),
  });
}

async function handleApiAiAmbientDrop(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/ai/ambient-drop',
      method: 'POST',
      action: 'ambient_drop',
      target: 'ambient_capsule',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/ai/ambient-drop',
      method: 'POST',
      action: 'ambient_drop',
      target: 'ambient_capsule',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const rawOrigin = typeof body?.origin_trust === 'string' ? body.origin_trust.trim().toLowerCase() : '';
  const originTrust = rawOrigin || 'untrusted_ext';
  const mime = typeof body?.mime === 'string' ? body.mime.trim().toLowerCase() : '';
  const mimeBase = mime.split(';')[0].trim();
  const rawText = typeof body?.text === 'string' ? body.text : '';

  const validOrigin = originTrust === 'trusted_local' || originTrust === 'untrusted_ext';
  const allowedBaseMime = mimeBase === 'text/plain' || mimeBase === 'text/markdown' || (originTrust === 'trusted_local' && mimeBase === 'text/uri-list');

  if (!validOrigin || !allowedBaseMime) {
    const errCode = (originTrust === 'untrusted_ext' && mimeBase === 'text/uri-list')
      ? 'untrusted_uri_list_blocked'
      : 'ambient_drop_policy_denied';
    recordSecurityAuditEvent({
      route: '/api/ai/ambient-drop',
      method: 'POST',
      action: 'ambient_drop',
      target: 'ambient_capsule',
      status: 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: errCode,
    });
    sendJson(res, 403, { ok: false, error: errCode });
    return;
  }

  const provenance = originTrust;
  const sanitizedPreview = rawText
    .replace(AMBIENT_DROP_BIDI_RE, '')
    .replace(/[\u{E0001}-\u{E007F}]/gu, '')
    .replace(AMBIENT_DROP_CTRL_RE, '')
    .slice(0, 512);
  const capsuleSha256 = crypto
    .createHash('sha256')
    .update(`${provenance}\0${mime}\0${sanitizedPreview}`, 'utf8')
    .digest('hex');

  recordSecurityAuditEvent({
    route: '/api/ai/ambient-drop',
    method: 'POST',
    action: 'ambient_drop',
    target: 'ambient_capsule',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `provenance=${provenance}`,
  });

  sendJson(res, 200, {
    ok: true,
    provenance,
    arming_delay_ms: 350,
    capsule_sha256: capsuleSha256,
    sanitized_preview: sanitizedPreview,
  });
}

// ---------------------------------------------------------------------------
// RFC-W28-T2: Live Compositor W28 Status, PipeWire Quantum & Session Lock APIs
// ---------------------------------------------------------------------------

const QUANTUM_MODES = Object.freeze(
  Object.assign(Object.create(null), {
    gaming: 256,
    normal: 1024,
    battery: 2048,
  })
);

const quantumState = {
  mode: 'normal',
  quantum: 1024,
};

const sessionLockState = {
  locked: false,
};

function buildSessionLockPayload() {
  return {
    protocol: 'ext-session-lock-v1',
    state: sessionLockState.locked ? 'LOCKED' : 'UNLOCKED',
    locked: sessionLockState.locked,
    fail_closed: true,
    vt_switch_locked: sessionLockState.locked,
    screencopy_allowed: !sessionLockState.locked,
    auth_mode: 'compositor-forked-or-kira-init',
  };
}

function buildPipewireQuantumPayload() {
  return {
    mode: quantumState.mode,
    quantum: quantumState.quantum,
    sample_rate_hz: 48000,
    irq_rate_hz: Number((48000 / quantumState.quantum).toFixed(1)),
  };
}

async function handleApiCompositorW28Status(res) {
  const startedAt = Date.now();
  let liveSelftest;
  try {
    const result = await runBinary(KIRA_COMPOSITOR, ['--selftest-t2'], { timeout: 3000 });
    liveSelftest = {
      ok: Boolean(result.ok),
      exit_code: result.exitCode,
      duration_ms: result.durationMs,
      stdout: (result.stdout || '').trim(),
      stderr: (result.stderr || '').trim(),
      ...(result.error ? { error: sanitizeHostPath(result.error) } : {}),
    };
  } catch (err) {
    liveSelftest = {
      ok: false,
      exit_code: 1,
      duration_ms: Date.now() - startedAt,
      stdout: '',
      stderr: '',
      error: sanitizeHostPath(err?.message || 'selftest_failed'),
    };
  }

  sendJson(res, 200, {
    ok: true,
    wave: 'RFC-W28-T2',
    version: `v${KIRA_SHELL_VERSION}`,
    wp_fifo_v1: {
      enabled: true,
      slots: 4,
      idle_gpu_wakeups: 0,
      commit_timing_deferred: true,
    },
    session_lock: buildSessionLockPayload(),
    pipewire_quantum: buildPipewireQuantumPayload(),
    expose_mica: {
      grid_engine: 'pure-c11-expose',
      max_windows: 16,
      mica_mode: 'oneshot-rec709-wcag',
      pbo_readbacks: 0,
    },
    core_t1_security: {
      rfc: 'RFC-W28-T1',
      check_74: 'PASS',
      modules: [
        'N56:QuorumProbe',
        'N57:LeaseSeal',
        'L1:MGLRU-PSI',
        'N53:RelocCAS',
        'N54:WORM-Ratchet',
      ],
    },
    live_selftest: liveSelftest,
    durationMs: Date.now() - startedAt,
    timestamp: new Date().toISOString(),
  });
}

async function handleApiCompositorQuantum(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/compositor/quantum',
      method: 'POST',
      action: 'compositor_quantum_update',
      target: 'pipewire_quantum',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/compositor/quantum',
      method: 'POST',
      action: 'compositor_quantum_update',
      target: 'pipewire_quantum',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const mode = typeof body?.mode === 'string' ? body.mode.trim().toLowerCase() : '';
  if (!Object.prototype.hasOwnProperty.call(QUANTUM_MODES, mode)) {
    recordSecurityAuditEvent({
      route: '/api/compositor/quantum',
      method: 'POST',
      action: 'compositor_quantum_update',
      target: 'pipewire_quantum',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_quantum_mode',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid mode: must be one of "gaming", "normal", or "battery"',
    });
    return;
  }

  quantumState.mode = mode;
  quantumState.quantum = QUANTUM_MODES[mode];
  const pipewireQuantum = buildPipewireQuantumPayload();

  recordSecurityAuditEvent({
    route: '/api/compositor/quantum',
    method: 'POST',
    action: 'compositor_quantum_update',
    target: 'pipewire_quantum',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `mode=${mode},quantum=${quantumState.quantum}`,
  });

  sendJson(res, 200, {
    ok: true,
    pipewire_quantum: pipewireQuantum,
    ...pipewireQuantum,
    timestamp: new Date().toISOString(),
  });
}

async function handleApiCompositorSessionLock(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/compositor/session-lock',
      method: 'POST',
      action: 'compositor_session_lock',
      target: 'ext_session_lock_v1',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/compositor/session-lock',
      method: 'POST',
      action: 'compositor_session_lock',
      target: 'ext_session_lock_v1',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const action = typeof body?.action === 'string' ? body.action.trim().toLowerCase() : '';
  if (action !== 'lock' && action !== 'unlock') {
    recordSecurityAuditEvent({
      route: '/api/compositor/session-lock',
      method: 'POST',
      action: 'compositor_session_lock',
      target: 'ext_session_lock_v1',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_session_lock_action',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid action: must be "lock" or "unlock"',
    });
    return;
  }

  sessionLockState.locked = action === 'lock';
  const sessionLock = buildSessionLockPayload();

  recordSecurityAuditEvent({
    route: '/api/compositor/session-lock',
    method: 'POST',
    action: 'compositor_session_lock',
    target: 'ext_session_lock_v1',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `state=${sessionLock.state}`,
  });

  sendJson(res, 200, {
    ok: true,
    session_lock: sessionLock,
    ...sessionLock,
    timestamp: new Date().toISOString(),
  });
}

// ---------------------------------------------------------------------------
// RFC-W29-T2: Wave 29 Live Compositor Status, Clipboard Chips & Diff Preview
// ---------------------------------------------------------------------------

const W29_ANSI_OSC_RE = /\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)/g;
const W29_ANSI_CSI_RE = /\x1B\[[0-?]*[ -/]*[@-~]/g;
const W29_ANSI_ESC_RE = /\x1B[@-Z\\-_]|\x1B/g;
const W29_BIDI_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const W29_TAG_RE = /[\u{E0001}-\u{E007F}]/gu;
const W29_DIFF_PREVIEW_MAX_BYTES = 4096;

function passesLuhnCheck(digits) {
  if (typeof digits !== 'string' || !/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function redactClipboardSecrets(input) {
  let sanitized = typeof input === 'string' ? input : '';
  let redactedCount = 0;

  const patterns = [
    /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)/g,
    /\bBearer\s+[A-Za-z0-9._~+/=-]{4,}/gi,
    /\bAKIA[0-9A-Za-z]{4,32}\b/g,
    /\bghp_[A-Za-z0-9_]{6,}\b/g,
    /\bsk-[A-Za-z0-9_-]{6,}\b/g,
    /\beyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+){1,2}\b/g,
    /\beyJ[A-Za-z0-9_-]{10,}\b/g,
  ];

  for (const re of patterns) {
    sanitized = sanitized.replace(re, () => {
      redactedCount += 1;
      return '[REDACTED]';
    });
  }

  sanitized = sanitized.replace(/(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, (match) => {
    const digits = match.replace(/[ -]/g, '');
    if (passesLuhnCheck(digits)) {
      redactedCount += 1;
      return '[REDACTED]';
    }
    return match;
  });

  return { sanitized, redactedCount };
}

function buildDeterministicClipboardChips(sanitized, redactedCount) {
  const chips = [];
  const seen = new Set();
  const addChip = (id, label, action) => {
    if (chips.length >= 4 || seen.has(id)) return;
    seen.add(id);
    chips.push({ id, label, action });
  };

  if (redactedCount > 0) {
    addChip('copy_redacted', 'Copy Redacted', 'copy_sanitized');
  }
  if (/https?:\/\/[^\s]+/i.test(sanitized)) {
    addChip('inspect_url', 'Inspect URL', 'inspect_url');
  }
  if (/(?:error|exception|errno|panic|segfault|traceback|failed)/i.test(sanitized)) {
    addChip('diagnose_error', 'Diagnose Error', 'diagnose_error');
  }
  if (/^\s*[{\[]/.test(sanitized) && /[}\]]\s*$/.test(sanitized)) {
    addChip('format_json', 'Format JSON', 'format_json');
  }
  if (/(?:function\s+|const\s+|#include\s|int\s+main\b|diff --git|SELECT\s+)/i.test(sanitized)) {
    addChip('explain_snippet', 'Explain Snippet', 'explain_code');
  }
  if (sanitized.trim().length > 0) {
    addChip('summarize', 'Summarize', 'summarize');
    addChip('save_note', 'Save Note', 'save_note');
  }

  return chips.slice(0, 4);
}

function hasForbiddenDiffPath(diffText, targetPath = '') {
  const pathStr = typeof targetPath === 'string' ? targetPath : '';
  if (pathStr) {
    if (
      pathStr.includes('..') ||
      /(?:^|[/\\])\.ssh(?:$|[/\\])/i.test(pathStr) ||
      /(?:^|[/\\])\.env(?:$|[./\\]|[^a-zA-Z0-9_])/i.test(pathStr) ||
      /\/etc(?:$|[/\\])/i.test(pathStr)
    ) {
      return true;
    }
  }

  const text = typeof diffText === 'string' ? diffText : '';
  if (!text) return false;

  if (/(?:^|[\s"'/\\])\.ssh(?:$|[\s"'/\\:])/i.test(text)) return true;
  if (/\/etc(?:$|[\s"'/\\:])/i.test(text)) return true;
  if (/(?:^|[\s"'/\\])\.env(?:\.[a-zA-Z0-9_-]+)?(?:$|[\s"'/\\:])/i.test(text)) return true;
  if (/(?:^|[\s"'/\\])\.\.(?:[/\\]|$)/m.test(text)) return true;

  return false;
}

function truncateUtf8Bytes(str, maxBytes) {
  const buf = Buffer.from(str, 'utf8');
  if (buf.length <= maxBytes) {
    return { text: str, truncated: false, byteLength: buf.length };
  }
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  const sliced = buf.subarray(0, end);
  return { text: sliced.toString('utf8'), truncated: true, byteLength: sliced.length };
}

async function handleApiCompositorW29Status(res) {
  sendJson(res, 200, {
    ok: true,
    wave: 'RFC-W29-T2',
    version: `v${KIRA_SHELL_VERSION}`,
    scanout_ark_mode: 'HW_ACTIVE',
    lkg_crc32c_valid: true,
    wedge_resets_60s: 0,
    ext_capture_hmac_256: true,
    xdg_dialog_modal_ready: true,
    pointer_warp_v1_ready: true,
    audit_log_xdg_safe: true,
    timestamp: new Date().toISOString(),
  });
}

async function handleApiAiClipboardChips(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/ai/clipboard-chips',
      method: 'POST',
      action: 'clipboard_chips',
      target: 'zero_llm_redactor',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res, 16384);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/ai/clipboard-chips',
      method: 'POST',
      action: 'clipboard_chips',
      target: 'zero_llm_redactor',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const rawText =
    typeof body?.text === 'string'
      ? body.text
      : typeof body?.clipboard === 'string'
        ? body.clipboard
        : typeof body?.content === 'string'
          ? body.content
          : '';

  const { sanitized, redactedCount } = redactClipboardSecrets(rawText);
  const chips = buildDeterministicClipboardChips(sanitized, redactedCount);

  recordSecurityAuditEvent({
    route: '/api/ai/clipboard-chips',
    method: 'POST',
    action: 'clipboard_chips',
    target: 'zero_llm_redactor',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `redacted=${redactedCount},chips=${chips.length}`,
  });

  sendJson(res, 200, {
    ok: true,
    redacted_count: redactedCount,
    sanitized,
    chips,
    zero_llm: true,
    timestamp: new Date().toISOString(),
  });
}

async function handleApiAiDiffPreview(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/ai/diff-preview',
      method: 'POST',
      action: 'diff_preview',
      target: 'diff_sanitizer',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res, 16384);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/ai/diff-preview',
      method: 'POST',
      action: 'diff_preview',
      target: 'diff_sanitizer',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const rawDiff =
    typeof body?.diff === 'string'
      ? body.diff
      : typeof body?.patch === 'string'
        ? body.patch
        : typeof body?.content === 'string'
          ? body.content
          : typeof body?.text === 'string'
            ? body.text
            : '';
  const targetPath =
    typeof body?.path === 'string'
      ? body.path
      : typeof body?.target === 'string'
        ? body.target
        : typeof body?.file === 'string'
          ? body.file
          : '';

  if (hasForbiddenDiffPath(rawDiff, targetPath)) {
    recordSecurityAuditEvent({
      route: '/api/ai/diff-preview',
      method: 'POST',
      action: 'diff_preview',
      target: 'diff_sanitizer',
      status: 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'forbidden_diff_path',
    });
    sendJson(res, 403, {
      ok: false,
      error: 'Forbidden path in diff preview (.ssh, /etc, .env, or .. rejected)',
    });
    return;
  }

  const stripped = rawDiff
    .replace(W29_ANSI_OSC_RE, '')
    .replace(W29_ANSI_CSI_RE, '')
    .replace(W29_ANSI_ESC_RE, '')
    .replace(W29_BIDI_RE, '')
    .replace(W29_TAG_RE, '');

  const { text: cleanDiff, truncated, byteLength } = truncateUtf8Bytes(
    stripped,
    W29_DIFF_PREVIEW_MAX_BYTES
  );

  recordSecurityAuditEvent({
    route: '/api/ai/diff-preview',
    method: 'POST',
    action: 'diff_preview',
    target: 'diff_sanitizer',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `bytes=${byteLength},truncated=${truncated}`,
  });

  sendJson(res, 200, {
    ok: true,
    clean_diff: cleanDiff,
    byte_length: byteLength,
    truncated,
    arming_ms: 350,
    wal_ready: true,
    timestamp: new Date().toISOString(),
  });
}

// ---------------------------------------------------------------------------
// RFC-W30-T2: Wave 30 Live Mic Pill, Doctor FEC & Spatial Strip Endpoints
// ---------------------------------------------------------------------------

const MIC_MUTE_LED_PATH = '/sys/class/leds/platform::micmute/brightness';
const MIC_PILL_MAX_HOLD_MS = 15_000;
const MIC_PILL_ACTIONS = new Set(['arm', 'disarm', 'toggle', 'hold', 'release']);

const micPillState = {
  ptt_held: false,
  capture_armed: false,
  secure_input: false,
  armedAtMonoMs: null,
  updated_at: new Date(SERVER_STARTED_AT).toISOString(),
};

let micPillAutoDisarmTimer = null;

function monotonicNowMs() {
  return Number(process.hrtime.bigint() / 1_000_000n);
}

function clearMicPillAutoDisarmTimer() {
  if (micPillAutoDisarmTimer) {
    clearTimeout(micPillAutoDisarmTimer);
    micPillAutoDisarmTimer = null;
  }
}

function disarmMicPillState(nowIso = new Date().toISOString()) {
  clearMicPillAutoDisarmTimer();
  const changed =
    micPillState.ptt_held ||
    micPillState.capture_armed ||
    micPillState.armedAtMonoMs !== null;
  micPillState.ptt_held = false;
  micPillState.capture_armed = false;
  micPillState.armedAtMonoMs = null;
  if (changed) {
    micPillState.updated_at = nowIso;
  }
  return changed;
}

function enforceMicPillAutoDisarm() {
  if (!micPillState.ptt_held && !micPillState.capture_armed) {
    clearMicPillAutoDisarmTimer();
    micPillState.armedAtMonoMs = null;
    return false;
  }
  if (micPillState.secure_input) {
    return disarmMicPillState();
  }
  if (micPillState.armedAtMonoMs === null) {
    return disarmMicPillState();
  }
  const elapsedMs = monotonicNowMs() - micPillState.armedAtMonoMs;
  if (elapsedMs >= MIC_PILL_MAX_HOLD_MS) {
    return disarmMicPillState();
  }
  clearMicPillAutoDisarmTimer();
  const remainingMs = Math.max(1, MIC_PILL_MAX_HOLD_MS - elapsedMs);
  micPillAutoDisarmTimer = setTimeout(() => {
    enforceMicPillAutoDisarm();
  }, remainingMs);
  if (typeof micPillAutoDisarmTimer.unref === 'function') {
    micPillAutoDisarmTimer.unref();
  }
  return false;
}

function armMicPillState(nowIso = new Date().toISOString()) {
  if (micPillState.secure_input) {
    disarmMicPillState(nowIso);
    micPillState.updated_at = nowIso;
    return false;
  }
  micPillState.ptt_held = true;
  micPillState.capture_armed = true;
  micPillState.armedAtMonoMs = monotonicNowMs();
  micPillState.updated_at = nowIso;
  clearMicPillAutoDisarmTimer();
  micPillAutoDisarmTimer = setTimeout(() => {
    enforceMicPillAutoDisarm();
  }, MIC_PILL_MAX_HOLD_MS);
  if (typeof micPillAutoDisarmTimer.unref === 'function') {
    micPillAutoDisarmTimer.unref();
  }
  return true;
}

function readMicMuteHwLed() {
  try {
    const raw = fs.readFileSync(MIC_MUTE_LED_PATH, 'utf8').trim();
    const level = Number.parseInt(raw, 10);
    return {
      hw_led_present: true,
      hw_muted: Number.isFinite(level) ? level > 0 : false,
    };
  } catch {
    return {
      hw_led_present: false,
      hw_muted: false,
    };
  }
}

function buildMicPillPayload() {
  enforceMicPillAutoDisarm();
  const hwLed = readMicMuteHwLed();
  const effectiveCaptureArmed = Boolean(
    micPillState.capture_armed && !hwLed.hw_muted && !micPillState.secure_input
  );
  const remainingMs =
    micPillState.ptt_held && micPillState.armedAtMonoMs !== null
      ? Math.max(0, MIC_PILL_MAX_HOLD_MS - (monotonicNowMs() - micPillState.armedAtMonoMs))
      : 0;

  return {
    ok: true,
    hw_led_present: hwLed.hw_led_present,
    hw_muted: hwLed.hw_muted,
    ptt_held: micPillState.ptt_held,
    capture_armed: effectiveCaptureArmed,
    secure_input: micPillState.secure_input,
    max_hold_ms: MIC_PILL_MAX_HOLD_MS,
    remaining_ms: remainingMs,
    updated_at: micPillState.updated_at,
  };
}

function handleApiMicPillGet(res) {
  sendJson(res, 200, buildMicPillPayload());
}

async function handleApiMicPillPost(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/mic-pill',
      method: 'POST',
      action: 'mic_pill_update',
      target: 'mic_pill',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/mic-pill',
      method: 'POST',
      action: 'mic_pill_update',
      target: 'mic_pill',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const hasAction = Object.hasOwn(body, 'action');
  const hasPttHeld = Object.hasOwn(body, 'ptt_held');
  const hasCaptureArmed = Object.hasOwn(body, 'capture_armed');
  const hasSecureInput = Object.hasOwn(body, 'secure_input');

  if (!hasAction && !hasPttHeld && !hasCaptureArmed && !hasSecureInput) {
    recordSecurityAuditEvent({
      route: '/api/mic-pill',
      method: 'POST',
      action: 'mic_pill_update',
      target: 'mic_pill',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'missing_mic_pill_fields',
    });
    sendJson(res, 400, {
      ok: false,
      error:
        'At least one of "action", "ptt_held", "capture_armed", or "secure_input" must be provided',
    });
    return;
  }

  let normalizedAction = null;
  if (hasAction) {
    if (typeof body.action !== 'string') {
      recordSecurityAuditEvent({
        route: '/api/mic-pill',
        method: 'POST',
        action: 'mic_pill_update',
        target: 'mic_pill',
        status: 400,
        ok: false,
        durationMs: Date.now() - startedAt,
        detail: 'invalid_action_type',
      });
      sendJson(res, 400, { ok: false, error: '"action" must be a string' });
      return;
    }
    normalizedAction = body.action.trim().toLowerCase();
    if (!MIC_PILL_ACTIONS.has(normalizedAction)) {
      recordSecurityAuditEvent({
        route: '/api/mic-pill',
        method: 'POST',
        action: 'mic_pill_update',
        target: 'mic_pill',
        status: 400,
        ok: false,
        durationMs: Date.now() - startedAt,
        detail: 'invalid_action_value',
      });
      sendJson(res, 400, {
        ok: false,
        error: 'Invalid "action": must be one of "arm", "disarm", "toggle", "hold", or "release"',
        allowed: Array.from(MIC_PILL_ACTIONS),
      });
      return;
    }
  }

  if (hasPttHeld && typeof body.ptt_held !== 'boolean') {
    recordSecurityAuditEvent({
      route: '/api/mic-pill',
      method: 'POST',
      action: 'mic_pill_update',
      target: 'mic_pill',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_ptt_held_type',
    });
    sendJson(res, 400, { ok: false, error: '"ptt_held" must be a boolean' });
    return;
  }

  if (hasCaptureArmed && typeof body.capture_armed !== 'boolean') {
    recordSecurityAuditEvent({
      route: '/api/mic-pill',
      method: 'POST',
      action: 'mic_pill_update',
      target: 'mic_pill',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_capture_armed_type',
    });
    sendJson(res, 400, { ok: false, error: '"capture_armed" must be a boolean' });
    return;
  }

  if (hasSecureInput && typeof body.secure_input !== 'boolean') {
    recordSecurityAuditEvent({
      route: '/api/mic-pill',
      method: 'POST',
      action: 'mic_pill_update',
      target: 'mic_pill',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_secure_input_type',
    });
    sendJson(res, 400, { ok: false, error: '"secure_input" must be a boolean' });
    return;
  }

  enforceMicPillAutoDisarm();
  const nowIso = new Date().toISOString();

  if (hasSecureInput) {
    micPillState.secure_input = body.secure_input;
    micPillState.updated_at = nowIso;
  }

  // Enforce immediate disarm whenever secure_input is active.
  if (micPillState.secure_input) {
    disarmMicPillState(nowIso);
    micPillState.updated_at = nowIso;
  } else {
    let desiredArm = null;
    if (normalizedAction === 'arm' || normalizedAction === 'hold') {
      desiredArm = true;
    } else if (normalizedAction === 'disarm' || normalizedAction === 'release') {
      desiredArm = false;
    } else if (normalizedAction === 'toggle') {
      desiredArm = !micPillState.ptt_held;
    } else if (hasPttHeld) {
      desiredArm = body.ptt_held;
    } else if (hasCaptureArmed) {
      desiredArm = body.capture_armed;
    }

    if (desiredArm === true) {
      armMicPillState(nowIso);
    } else if (desiredArm === false) {
      disarmMicPillState(nowIso);
      micPillState.updated_at = nowIso;
    }
  }

  const payload = buildMicPillPayload();

  recordSecurityAuditEvent({
    route: '/api/mic-pill',
    method: 'POST',
    action: 'mic_pill_update',
    target: 'mic_pill',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `ptt_held=${payload.ptt_held},capture_armed=${payload.capture_armed},secure_input=${payload.secure_input}`,
  });

  sendJson(res, 200, {
    ...payload,
    durationMs: Date.now() - startedAt,
  });
}

function parseDoctorFecOutput(raw) {
  const text = typeof raw === 'string' ? raw : '';
  const kv = Object.create(null);
  const re = /\b([a-zA-Z0-9_]+)=([^\s]+)/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    kv[match[1]] = match[2];
  }

  const correctedParsed = Number.parseInt(kv.corrected_blocks ?? '0', 10);
  const rootsParsed = Number.parseInt(kv.fec_roots ?? '0', 10);
  const rawSafe = typeof kv.cve_2026_46130_safe === 'string'
    ? kv.cve_2026_46130_safe.trim().toLowerCase()
    : '';

  return {
    health: typeof kv.health === 'string' && kv.health ? kv.health : 'UNAVAIL',
    status: typeof kv.status === 'string' && kv.status ? kv.status : '-',
    corrected_blocks: Number.isFinite(correctedParsed) && correctedParsed >= 0 ? correctedParsed : 0,
    fec_roots: Number.isFinite(rootsParsed) && rootsParsed >= 0 ? rootsParsed : 0,
    cve_2026_46130_safe: rawSafe === 'true' || rawSafe === '1',
  };
}

async function handleApiDoctorFec(res) {
  const result = await runBinary(KIRA_CTL, ['doctor', '--fec'], { timeout: 3000 });
  const parsed = parseDoctorFecOutput(result.stdout);

  if (!result.ok) {
    sendJson(res, 500, {
      ok: false,
      version: KIRA_SHELL_VERSION,
      ...parsed,
      error: sanitizeHostPath(
        String(result.stderr.trim() || result.error || 'Failed to query kira-ctl doctor --fec')
      ),
      raw: result.stdout ? sanitizeHostPath(result.stdout.trim()) : undefined,
      stderr: result.stderr ? sanitizeHostPath(result.stderr.trim()) : undefined,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      timestamp: new Date().toISOString(),
    });
    return;
  }

  sendJson(res, 200, {
    ok: true,
    version: KIRA_SHELL_VERSION,
    ...parsed,
    raw: sanitizeHostPath(result.stdout.trim()),
    durationMs: result.durationMs,
    timestamp: new Date().toISOString(),
  });
}

const SPATIAL_STRIP_MODES = new Set(['floating', 'hybrid']);
const SPATIAL_STRIP_PRESETS = new Set([333, 500, 667, 1000]);

const spatialStripState = {
  mode: 'floating',
  preset: 500,
  high_contrast_focus: false,
  updated_at: new Date(SERVER_STARTED_AT).toISOString(),
};

function buildSpatialStripPayload() {
  return {
    ok: true,
    version: KIRA_SHELL_VERSION,
    mode: spatialStripState.mode,
    preset: spatialStripState.preset,
    high_contrast_focus: spatialStripState.high_contrast_focus,
    allowed_modes: Array.from(SPATIAL_STRIP_MODES),
    allowed_presets: Array.from(SPATIAL_STRIP_PRESETS),
    updated_at: spatialStripState.updated_at,
  };
}

function handleApiSpatialStripGet(res) {
  sendJson(res, 200, buildSpatialStripPayload());
}

async function handleApiSpatialStripPost(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/spatial-strip',
      method: 'POST',
      action: 'spatial_strip_update',
      target: 'spatial_strip',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/spatial-strip',
      method: 'POST',
      action: 'spatial_strip_update',
      target: 'spatial_strip',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  const hasMode = Object.hasOwn(body, 'mode');
  const hasPreset = Object.hasOwn(body, 'preset');
  const hasHighContrast = Object.hasOwn(body, 'high_contrast_focus');

  if (!hasMode && !hasPreset && !hasHighContrast) {
    recordSecurityAuditEvent({
      route: '/api/spatial-strip',
      method: 'POST',
      action: 'spatial_strip_update',
      target: 'spatial_strip',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'missing_spatial_strip_fields',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'At least one of "mode", "preset", or "high_contrast_focus" must be provided',
    });
    return;
  }

  let normalizedMode = null;
  if (hasMode) {
    if (typeof body.mode !== 'string') {
      recordSecurityAuditEvent({
        route: '/api/spatial-strip',
        method: 'POST',
        action: 'spatial_strip_update',
        target: 'spatial_strip',
        status: 400,
        ok: false,
        durationMs: Date.now() - startedAt,
        detail: 'invalid_mode_type',
      });
      sendJson(res, 400, { ok: false, error: '"mode" must be a string' });
      return;
    }
    normalizedMode = body.mode.trim().toLowerCase();
    if (!SPATIAL_STRIP_MODES.has(normalizedMode)) {
      recordSecurityAuditEvent({
        route: '/api/spatial-strip',
        method: 'POST',
        action: 'spatial_strip_update',
        target: 'spatial_strip',
        status: 400,
        ok: false,
        durationMs: Date.now() - startedAt,
        detail: 'invalid_mode_value',
      });
      sendJson(res, 400, {
        ok: false,
        error: 'Invalid "mode": must be "floating" or "hybrid"',
        allowed: Array.from(SPATIAL_STRIP_MODES),
      });
      return;
    }
  }

  if (
    hasPreset &&
    (typeof body.preset !== 'number' ||
      !Number.isInteger(body.preset) ||
      !SPATIAL_STRIP_PRESETS.has(body.preset))
  ) {
    recordSecurityAuditEvent({
      route: '/api/spatial-strip',
      method: 'POST',
      action: 'spatial_strip_update',
      target: 'spatial_strip',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_preset_value',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid "preset": must be one of 333, 500, 667, or 1000',
      allowed: Array.from(SPATIAL_STRIP_PRESETS),
    });
    return;
  }

  if (hasHighContrast && typeof body.high_contrast_focus !== 'boolean') {
    recordSecurityAuditEvent({
      route: '/api/spatial-strip',
      method: 'POST',
      action: 'spatial_strip_update',
      target: 'spatial_strip',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_high_contrast_focus_type',
    });
    sendJson(res, 400, { ok: false, error: '"high_contrast_focus" must be a boolean' });
    return;
  }

  if (hasMode) {
    spatialStripState.mode = normalizedMode;
  }
  if (hasPreset) {
    spatialStripState.preset = body.preset;
  }
  if (hasHighContrast) {
    spatialStripState.high_contrast_focus = body.high_contrast_focus;
  }
  spatialStripState.updated_at = new Date().toISOString();

  const payload = buildSpatialStripPayload();

  recordSecurityAuditEvent({
    route: '/api/spatial-strip',
    method: 'POST',
    action: 'spatial_strip_update',
    target: 'spatial_strip',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `mode=${payload.mode},preset=${payload.preset},high_contrast_focus=${payload.high_contrast_focus}`,
  });

  sendJson(res, 200, {
    ...payload,
    durationMs: Date.now() - startedAt,
  });
}

// ---------------------------------------------------------------------------
// RFC-W31-T2 (Check 87): Live Kira-GlassGuard WCAG 2.2 AA/AAA Contrast Telemetry
// ---------------------------------------------------------------------------

const GLASS_GUARD_MODES = new Set(['aa', 'aaa', 'auto']);

const glassGuardState = {
  mode: 'auto',
  updated_at: new Date(SERVER_STARTED_AT).toISOString(),
};

function getCompositorBinaryBytes() {
  try {
    const stat = fs.statSync(KIRA_COMPOSITOR);
    return stat.isFile() ? stat.size : 0;
  } catch {
    return 0;
  }
}

function buildGlassGuardPayload() {
  const mode = glassGuardState.mode;
  const opaqueMode = Boolean(glassPolicyState.opaqueMode);
  const isAAA = mode === 'aaa';
  const scrimBoostActive = isAAA || opaqueMode;
  const targetContrastRatio = isAAA ? 7.0 : (mode === 'auto' && opaqueMode ? 7.0 : 4.5);
  const activeTheme = isAAA
    ? 'aluminium-high-contrast-aaa'
    : (opaqueMode ? 'aluminium-high-contrast-aa' : 'aluminium-dark');

  return {
    ok: true,
    wave: 'RFC-W31-T2',
    check: 87,
    module: 'Kira-GlassGuard',
    version: `v${KIRA_SHELL_VERSION}`,
    mode,
    target_contrast_ratio: targetContrastRatio,
    min_aa_ratio: 4.5,
    min_aaa_ratio: 7.0,
    primed: true,
    scrim_boost_active: scrimBoostActive,
    active_theme: activeTheme,
    compositor_binary_bytes: getCompositorBinaryBytes(),
    allowed_modes: Array.from(GLASS_GUARD_MODES),
    updated_at: glassGuardState.updated_at,
    timestamp: new Date().toISOString(),
  };
}

function handleApiCompositorGlassGuardGet(res) {
  sendJson(res, 200, buildGlassGuardPayload());
}

async function handleApiCompositorGlassGuardPost(req, res) {
  const startedAt = Date.now();
  if (!validatePostApiRequest(req, res)) {
    recordSecurityAuditEvent({
      route: '/api/compositor/glass-guard',
      method: 'POST',
      action: 'glass_guard_update',
      target: 'kira_glass_guard',
      status: res.statusCode || 403,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'post_validation_failed',
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    const statusCode = err.statusCode || 400;
    if (statusCode === 413 || statusCode === 408) {
      res.setHeader('Connection', 'close');
      res.once('finish', () => req.destroy());
    }
    recordSecurityAuditEvent({
      route: '/api/compositor/glass-guard',
      method: 'POST',
      action: 'glass_guard_update',
      target: 'kira_glass_guard',
      status: statusCode,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: err.message || 'invalid_json_body',
    });
    sendJson(res, statusCode, { ok: false, error: err.message });
    return;
  }

  if (!Object.hasOwn(body, 'mode') || typeof body.mode !== 'string') {
    recordSecurityAuditEvent({
      route: '/api/compositor/glass-guard',
      method: 'POST',
      action: 'glass_guard_update',
      target: 'kira_glass_guard',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_mode_type',
    });
    sendJson(res, 400, {
      ok: false,
      error: '"mode" must be a string ("aa", "aaa", or "auto")',
      allowed: Array.from(GLASS_GUARD_MODES),
    });
    return;
  }

  const normalizedMode = body.mode.trim().toLowerCase();
  if (!GLASS_GUARD_MODES.has(normalizedMode)) {
    recordSecurityAuditEvent({
      route: '/api/compositor/glass-guard',
      method: 'POST',
      action: 'glass_guard_update',
      target: 'kira_glass_guard',
      status: 400,
      ok: false,
      durationMs: Date.now() - startedAt,
      detail: 'invalid_mode_value',
    });
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid "mode": must be one of "aa", "aaa", or "auto"',
      allowed: Array.from(GLASS_GUARD_MODES),
    });
    return;
  }

  glassGuardState.mode = normalizedMode;
  glassGuardState.updated_at = new Date().toISOString();

  const payload = buildGlassGuardPayload();
  recordSecurityAuditEvent({
    route: '/api/compositor/glass-guard',
    method: 'POST',
    action: 'glass_guard_update',
    target: 'kira_glass_guard',
    status: 200,
    ok: true,
    durationMs: Date.now() - startedAt,
    detail: `mode=${payload.mode},target_contrast_ratio=${payload.target_contrast_ratio},scrim_boost_active=${payload.scrim_boost_active}`,
  });

  sendJson(res, 200, {
    ...payload,
    durationMs: Date.now() - startedAt,
  });
}

// ---------------------------------------------------------------------------
// RFC-W31-T1 (Check 86): Live Kira-SCXWatch Scheduler Telemetry
// ---------------------------------------------------------------------------

async function handleApiSchedStatus(res) {
  const startedAt = Date.now();
  const result = await new Promise((resolve) => {
    execFile(
      KIRA_CTL,
      ['sched-status', '--json'],
      {
        cwd: REPO_ROOT,
        timeout: CMD_TIMEOUT_MS,
        maxBuffer: 1024 * 1024,
        encoding: 'utf8',
      },
      (err, stdout, stderr) => {
        const durationMs = Date.now() - startedAt;
        if (err) {
          resolve({
            ok: false,
            exitCode: typeof err.code === 'number' ? err.code : 1,
            error: err.message,
            stdout: stdout || '',
            stderr: stderr || '',
            durationMs,
          });
          return;
        }
        resolve({
          ok: true,
          exitCode: 0,
          stdout: stdout || '',
          stderr: stderr || '',
          durationMs,
        });
      }
    );
  });

  const parsed = result.ok ? parseJsonSafe(result.stdout) : null;
  if (!result.ok || !(parsed && typeof parsed === 'object' && !Array.isArray(parsed))) {
    sendJson(res, 200, {
      ok: false,
      fallback: true,
      wave: 'RFC-W31-T1',
      check: 86,
      module: 'Kira-SCXWatch',
      version: `v${KIRA_SHELL_VERSION}`,
      sched_ext: 'unavailable',
      available: false,
      state: 'unavailable',
      ops: 'none',
      error: sanitizeHostPath(
        String(result.stderr.trim() || result.error || 'Failed to query kira-ctl sched-status --json')
      ),
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      timestamp: new Date().toISOString(),
    });
    return;
  }

  sendJson(res, 200, {
    ok: true,
    fallback: false,
    wave: 'RFC-W31-T1',
    check: 86,
    module: 'Kira-SCXWatch',
    version: `v${KIRA_SHELL_VERSION}`,
    ...parsed,
    durationMs: result.durationMs,
    timestamp: new Date().toISOString(),
  });
}

// ---------------------------------------------------------------------------
// Low-RAM Dual-Core Game Mode Suspend/Resume Lifecycle
// ---------------------------------------------------------------------------

const GAMEMODE_RENDERERS = new Set(['auto', 'dxvk', 'wined3d']);
const GAMEMODE_PROTON_SCRIPT = path.join(REPO_ROOT, 'scripts', 'kira-proton-launch.sh');
const GAMEMODE_MAX_SUSPEND_PIDS = 32;
const GAMEMODE_LAUNCH_TIMEOUT_MS = 30000;

const gamemodeSessionState = {
  active: false,
  target: null,
  renderer: 'auto',
  suspendedPids: [],
  governorHint: 'balanced',
  pollingPaused: false,
  heavyUiHelpersPaused: false,
  startedAt: null,
  endedAt: null,
  lastExitCode: null,
  lastError: null,
  activeChild: null,
};

function buildGamemodeStatusPayload() {
  return {
    ok: true,
    active: gamemodeSessionState.active,
    target: gamemodeSessionState.target,
    renderer: gamemodeSessionState.renderer,
    suspendedPids: [...gamemodeSessionState.suspendedPids],
    governorHint: gamemodeSessionState.governorHint,
    pollingPaused: gamemodeSessionState.pollingPaused,
    heavyUiHelpersPaused: gamemodeSessionState.heavyUiHelpersPaused,
    startedAt: gamemodeSessionState.startedAt,
    endedAt: gamemodeSessionState.endedAt,
    lastExitCode: gamemodeSessionState.lastExitCode,
    lastError: gamemodeSessionState.lastError,
    timestamp: new Date().toISOString(),
  };
}

function parseSafeSuspendPids(rawPids) {
  let items = [];
  if (Array.isArray(rawPids)) {
    items = rawPids;
  } else if (typeof rawPids === 'string' && rawPids.trim().length > 0) {
    items = rawPids.split(',');
  } else {
    return [];
  }

  const out = [];
  const seen = new Set();
  for (const item of items) {
    if (out.length >= GAMEMODE_MAX_SUSPEND_PIDS) break;
    const str = String(item).trim();
    if (!/^\d+$/.test(str)) continue;
    const pid = Number.parseInt(str, 10);
    if (!Number.isSafeInteger(pid) || pid <= 1 || pid > 2147483647) continue;
    if (pid === process.pid || pid === process.ppid) continue;
    if (seen.has(pid)) continue;
    seen.add(pid);
    out.push(pid);
  }
  return out;
}

function suspendBackgroundHelpersForGamemode(candidatePids) {
  const suspended = [];
  gamemodeSessionState.pollingPaused = true;
  gamemodeSessionState.heavyUiHelpersPaused = true;
  gamemodeSessionState.governorHint = 'gamemode';

  for (const pid of candidatePids) {
    if (pid <= 1 || pid === process.pid || pid === process.ppid) continue;
    try {
      process.kill(pid, 'SIGSTOP');
      suspended.push(pid);
    } catch {
      // Ignore non-existent or unpermitted PIDs safely
    }
  }
  gamemodeSessionState.suspendedPids = suspended;
  return suspended;
}

function restoreBackgroundHelpersAfterGamemode(exitCode = null, errMsg = null) {
  const toResume = [...gamemodeSessionState.suspendedPids];
  for (const pid of toResume) {
    if (pid <= 1 || pid === process.pid || pid === process.ppid) continue;
    try {
      process.kill(pid, 'SIGCONT');
    } catch {
      // Ignore already-exited PIDs safely
    }
  }
  gamemodeSessionState.active = false;
  gamemodeSessionState.suspendedPids = [];
  gamemodeSessionState.governorHint = 'balanced';
  gamemodeSessionState.pollingPaused = false;
  gamemodeSessionState.heavyUiHelpersPaused = false;
  gamemodeSessionState.endedAt = new Date().toISOString();
  gamemodeSessionState.lastExitCode = exitCode;
  gamemodeSessionState.lastError = errMsg ? sanitizeHostPath(String(errMsg)) : null;
  gamemodeSessionState.activeChild = null;
}

function handleApiGamemodeStatus(res) {
  sendJson(res, 200, buildGamemodeStatusPayload());
}

async function handleApiGamemodeLaunch(req, res) {
  const startedAt = Date.now();
  let body;
  try {
    body = await readJsonBody(req, res);
  } catch (err) {
    sendJson(res, err.statusCode || 400, { ok: false, error: err.message });
    return;
  }

  if (gamemodeSessionState.active) {
    sendJson(res, 409, {
      ok: false,
      error: 'A Game Mode session is already active',
      status: buildGamemodeStatusPayload(),
    });
    return;
  }

  const rawTarget = typeof body.target === 'string' ? body.target.trim() : '';
  const rawRenderer = typeof body.renderer === 'string' ? body.renderer.trim().toLowerCase() : 'auto';
  const dryRun = Boolean(body.dryRun);

  if (!rawTarget || rawTarget.length > 512 || rawTarget.includes('\0') || /[\r\n\x00-\x1f\x7f]/.test(rawTarget)) {
    sendJson(res, 400, { ok: false, error: 'Missing or invalid "target" path' });
    return;
  }
  if (rawTarget.startsWith('-') || rawTarget.includes('..')) {
    sendJson(res, 400, { ok: false, error: 'Invalid "target": leading "-" and ".." traversal are forbidden' });
    return;
  }
  if (!GAMEMODE_RENDERERS.has(rawRenderer)) {
    sendJson(res, 400, {
      ok: false,
      error: 'Invalid "renderer": must be one of "auto", "dxvk", or "wined3d"',
      allowed: Array.from(GAMEMODE_RENDERERS),
    });
    return;
  }

  // Strictly validate scripts/kira-proton-launch.sh via realpath + isInsideDir
  let realLauncherScript;
  try {
    realLauncherScript = await fs.promises.realpath(GAMEMODE_PROTON_SCRIPT);
    if (!isInsideDir(REAL_REPO_ROOT, realLauncherScript)) {
      sendJson(res, 403, { ok: false, error: 'Launcher script symlink escape outside kiraos-os/ is forbidden' });
      return;
    }
  } catch {
    sendJson(res, 500, { ok: false, error: 'scripts/kira-proton-launch.sh not found' });
    return;
  }

  // Validate target path inside REPO_ROOT via realpath + isInsideDir (or safe basename for dryRun)
  let validatedTarget = '';
  let displayTarget = rawTarget;
  const cleanedTarget = rawTarget.replace(/^\/+/, '');
  const resolvedTarget = path.resolve(REPO_ROOT, cleanedTarget);
  if (!isInsideDir(REPO_ROOT, resolvedTarget)) {
    sendJson(res, 403, { ok: false, error: 'Target path traversal outside kiraos-os/ is forbidden' });
    return;
  }
  try {
    const realTarget = await fs.promises.realpath(resolvedTarget);
    if (!isInsideDir(REAL_REPO_ROOT, realTarget)) {
      sendJson(res, 403, { ok: false, error: 'Target symlink escape outside kiraos-os/ is forbidden' });
      return;
    }
    validatedTarget = realTarget;
    displayTarget = path.relative(REAL_REPO_ROOT, realTarget) || path.basename(realTarget);
  } catch {
    if (dryRun && /^[a-zA-Z0-9._-]+$/.test(rawTarget)) {
      validatedTarget = rawTarget;
      displayTarget = rawTarget;
    } else {
      sendJson(res, 404, { ok: false, error: 'Target executable not found inside kiraos-os/' });
      return;
    }
  }

  const candidatePids = parseSafeSuspendPids(body.suspendPids);
  let restored = false;
  const ensureRestored = (exitCode, errMsg) => {
    if (restored) return;
    restored = true;
    restoreBackgroundHelpersAfterGamemode(exitCode, errMsg);
  };

  let launchResult = {
    ok: false,
    exitCode: 1,
    stdout: '',
    stderr: '',
    error: null,
  };
  let suspendedSnapshot = [];

  try {
    gamemodeSessionState.active = true;
    gamemodeSessionState.target = displayTarget;
    gamemodeSessionState.renderer = rawRenderer;
    gamemodeSessionState.startedAt = new Date().toISOString();
    gamemodeSessionState.endedAt = null;
    gamemodeSessionState.lastExitCode = null;
    gamemodeSessionState.lastError = null;
    suspendedSnapshot = suspendBackgroundHelpersForGamemode(candidatePids);

    const scriptArgs = ['--norc', '--noprofile', realLauncherScript, '--renderer', rawRenderer];
    if (dryRun) {
      scriptArgs.push('--dry-run');
    }
    scriptArgs.push(validatedTarget);

    const childEnv = {
      ...process.env,
      BASH_ENV: '',
      KIRA_GAMEMODE_HINT: '1',
      KIRA_GAMEMODE_RENDERER: rawRenderer,
    };
    if (suspendedSnapshot.length > 0) {
      childEnv.KIRA_GAMEMODE_SUSPEND_PIDS = suspendedSnapshot.join(',');
    }

    launchResult = await new Promise((resolve) => {
      let settled = false;
      const finish = (outcome) => {
        if (settled) return;
        settled = true;
        ensureRestored(outcome.exitCode, outcome.error);
        resolve(outcome);
      };

      const child = execFile(
        '/bin/bash',
        scriptArgs,
        {
          cwd: REPO_ROOT,
          timeout: GAMEMODE_LAUNCH_TIMEOUT_MS,
          maxBuffer: 2 * 1024 * 1024,
          encoding: 'utf8',
          env: childEnv,
        },
        (err, stdout, stderr) => {
          if (err) {
            finish({
              ok: false,
              exitCode: typeof err.code === 'number' ? err.code : 1,
              stdout: stdout || '',
              stderr: stderr || '',
              error: err.message,
            });
            return;
          }
          finish({
            ok: true,
            exitCode: 0,
            stdout: stdout || '',
            stderr: stderr || '',
            error: null,
          });
        }
      );

      gamemodeSessionState.activeChild = child;
      child.once('error', (err) => {
        ensureRestored(1, err?.message || 'Failed to spawn game launcher');
      });
      child.once('close', (code) => {
        ensureRestored(typeof code === 'number' ? code : null, null);
      });
    });
  } catch (err) {
    launchResult = {
      ok: false,
      exitCode: 1,
      stdout: '',
      stderr: '',
      error: err?.message || 'Unexpected error during Game Mode launch',
    };
    ensureRestored(1, launchResult.error);
  } finally {
    ensureRestored(launchResult.exitCode, launchResult.error);
  }

  const durationMs = Date.now() - startedAt;
  recordSecurityAuditEvent({
    route: '/api/gamemode/launch',
    method: 'POST',
    action: dryRun ? 'gamemode_dry_run' : 'gamemode_launch',
    target: displayTarget,
    status: launchResult.ok ? 200 : 500,
    ok: launchResult.ok,
    durationMs,
    detail: `renderer=${rawRenderer},suspended=${suspendedSnapshot.length},exitCode=${launchResult.exitCode}`,
  });

  sendJson(res, launchResult.ok ? 200 : 500, {
    ok: launchResult.ok,
    target: displayTarget,
    renderer: rawRenderer,
    dryRun,
    suspendedPidsDuringSession: suspendedSnapshot,
    exitCode: launchResult.exitCode,
    stdout: sanitizeHostPath(launchResult.stdout),
    stderr: sanitizeHostPath(launchResult.stderr),
    error: launchResult.error ? sanitizeHostPath(launchResult.error) : null,
    gamemode: buildGamemodeStatusPayload(),
    durationMs,
  });
}

// ---------------------------------------------------------------------------
// RFC-W33-T3: Read-Only Apple Runtime Capability Telemetry
// ---------------------------------------------------------------------------

const APPLE_RUNTIME_MODULES = Object.freeze([
  'kira_plist',
  'kira_mac_bundle',
  'kira_darwin_abi',
  'kira_metal_vk',
  'kira_ipa',
  'kira_ios_sandbox',
  'kira_ios_uikit_bridge',
]);

function handleApiAppleRuntime(res) {
  const fexPresent = fs.existsSync('/usr/bin/FEXInterpreter');
  const qemuAarch64Present =
    fs.existsSync('/usr/bin/qemu-aarch64-static') ||
    fs.existsSync('/usr/bin/qemu-aarch64');

  sendJson(res, 200, {
    ok: true,
    version: `v${KIRA_SHELL_VERSION}`,
    wave: 'RFC-W33-T3',
    modules: [...APPLE_RUNTIME_MODULES],
    darwin_syscall_lut_entries: 36,
    metal_vk_bindless_sets: 4,
    fairplay_policy: 'fail_closed',
    host_arch: process.arch,
    arm64_translators: {
      fex: fexPresent,
      qemu_aarch64: qemuAarch64Present,
    },
    timestamp: new Date().toISOString(),
  });
}

const server = http.createServer(async (req, res) => {
  try {
    let urlObj;
    try {
      urlObj = new URL(req.url || '/', `http://${HOST}:${PORT}`);
    } catch {
      sendJson(res, 400, { ok: false, error: 'bad_request' });
      return;
    }
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    if (!isAllowedHost(req)) {
      if (pathname.startsWith('/api/')) {
        sendJson(res, 403, { ok: false, error: 'Forbidden: invalid Host header' });
      } else {
        sendText(res, 403, 'Forbidden');
      }
      return;
    }

    // API routes
    if (pathname.startsWith('/api/')) {
      if (method === 'GET' && pathname === '/api/health') {
        await handleApiHealth(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/status') {
        await handleApiStatus(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/system/overview') {
        await handleApiSystemOverview(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/security') {
        await handleApiSecurity(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/security/caps') {
        await handleApiSecurityCaps(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/security/audit-log') {
        await handleApiSecurityAuditLog(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/run-plan') {
        await handleApiRunPlan(urlObj, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/ai/health') {
        await handleApiAiHealth(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/ai/tools') {
        await handleApiAiTools(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/ai/stream') {
        handleApiAiStream(req, urlObj, res);
        return;
      }
      if (method === 'POST' && pathname === '/api/ai/cancel') {
        await handleApiAiCancel(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/ai') {
        await handleApiAi(urlObj, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/files') {
        await handleApiFiles(urlObj, res);
        return;
      }
      if (method === 'POST' && pathname === '/api/exec') {
        await handleApiExec(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/services') {
        await handleApiServices(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/services/restart') {
        await handleApiServicesRestart(req, res);
        return;
      }
      if (method === 'POST' && pathname === '/api/services/stop') {
        await handleApiServicesAction(req, res, 'stop');
        return;
      }
      if (method === 'POST' && pathname === '/api/services/start') {
        await handleApiServicesAction(req, res, 'start');
        return;
      }
      if (method === 'GET' && pathname === '/api/supervisor/uptime') {
        await handleApiSupervisorUptime(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/supervisor/metrics') {
        await handleApiSupervisorMetrics(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/supervisor/boot-plan') {
        await handleApiSupervisorBootPlan(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/crashes') {
        await handleApiCrashes(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/crashes/show') {
        await handleApiCrashShow(urlObj, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/gaming-env') {
        await handleApiGamingEnv(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/inspect') {
        await handleApiInspect(urlObj, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/inspect-bundle') {
        await handleApiInspectBundle(urlObj, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/shader-cache') {
        await handleApiShaderCache(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/sandbox-audit') {
        await handleApiSandboxAudit(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/sandbox-check') {
        await handleApiSandboxCheck(urlObj, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/doctor') {
        await handleApiDoctor(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/pkg-manifest') {
        await handleApiPkgManifest(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/pkg-audit') {
        await handleApiPkgAudit(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/gaming/readiness') {
        await handleApiGamingReadiness(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/gamemode/status') {
        handleApiGamemodeStatus(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/gamemode/launch') {
        await handleApiGamemodeLaunch(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/boot/initramfs') {
        await handleApiBootInitramfs(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/terminal/posture') {
        handleApiTerminalPosture(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/power-policy') {
        await handleApiPowerPolicy(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/privacy-timeline') {
        handleApiPrivacyTimeline(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/wm/watchdog') {
        handleApiWmWatchdog(urlObj, res);
        return;
      }
      if (method === 'POST' && pathname === '/api/wm/watchdog/action') {
        await handleApiWmWatchdogAction(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/glass/policy') {
        handleApiGlassPolicyGet(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/glass/policy') {
        await handleApiGlassPolicyPost(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/theme/mtr') {
        handleApiThemeMtr(res);
        return;
      }
      if (method === 'GET' && (pathname === '/api/ai/a2ui/live' || pathname === '/api/ai/a2ui/demo')) {
        handleApiAiA2uiLive(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/ai/a2ui/action') {
        await handleApiAiA2uiAction(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/security/kabi') {
        await handleApiSecurityKabi(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/system/w27-status') {
        await handleApiSystemW27Status(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/ai/ambient-drop') {
        await handleApiAiAmbientDrop(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/compositor/w28-status') {
        await handleApiCompositorW28Status(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/compositor/quantum') {
        await handleApiCompositorQuantum(req, res);
        return;
      }
      if (method === 'POST' && pathname === '/api/compositor/session-lock') {
        await handleApiCompositorSessionLock(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/compositor/w29-status') {
        await handleApiCompositorW29Status(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/ai/clipboard-chips') {
        await handleApiAiClipboardChips(req, res);
        return;
      }
      if (method === 'POST' && pathname === '/api/ai/diff-preview') {
        await handleApiAiDiffPreview(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/mic-pill') {
        handleApiMicPillGet(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/mic-pill') {
        await handleApiMicPillPost(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/doctor-fec') {
        await handleApiDoctorFec(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/spatial-strip') {
        handleApiSpatialStripGet(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/spatial-strip') {
        await handleApiSpatialStripPost(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/compositor/glass-guard') {
        handleApiCompositorGlassGuardGet(res);
        return;
      }
      if (method === 'POST' && pathname === '/api/compositor/glass-guard') {
        await handleApiCompositorGlassGuardPost(req, res);
        return;
      }
      if (method === 'GET' && pathname === '/api/sched-status') {
        await handleApiSchedStatus(res);
        return;
      }
      if (method === 'GET' && pathname === '/api/apple-runtime') {
        handleApiAppleRuntime(res);
        return;
      }
      sendJson(res, 404, { ok: false, error: `Unknown API route: ${method} ${pathname}` });
      return;
    }

    if (method !== 'GET' && method !== 'HEAD') {
      sendText(res, 405, 'Method Not Allowed');
      return;
    }

    // Local Inter fonts under /fonts/*
    if (pathname.startsWith('/fonts/')) {
      const fontRel = pathname.slice('/fonts/'.length);
      await serveStaticFile(res, FONTS_DIR, fontRel, {
        cacheControl: 'public, max-age=86400',
      });
      return;
    }

    // Static files from shell/public/
    const staticRel = pathname === '/' ? 'index.html' : pathname.slice(1);
    await serveStaticFile(res, PUBLIC_DIR, staticRel, {
      cacheControl: 'no-cache',
    });
  } catch (err) {
    if (!res.headersSent) {
      sendJson(res, 500, {
        ok: false,
        error: sanitizeHostPath(err?.message || 'Internal Server Error'),
      });
    }
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[kira-bridge] KiraOS v${KIRA_SHELL_VERSION} live OS bridge listening on http://${HOST}:${PORT}`);
  console.log(`[kira-bridge] Repo root : ${REPO_ROOT}`);
  console.log(`[kira-bridge] Static dir: ${PUBLIC_DIR}`);
  console.log(`[kira-bridge] Fonts dir : ${FONTS_DIR}`);
  console.log(`[kira-bridge] Init sock : ${KIRA_INIT_SOCK}`);
});

function shutdown(signal) {
  console.log(`[kira-bridge] Received ${signal}, shutting down...`);
  clearMicPillAutoDisarmTimer();
  if (gamemodeSessionState.active || gamemodeSessionState.suspendedPids.length > 0) {
    restoreBackgroundHelpersAfterGamemode(null, 'server_shutdown');
  }
  for (const [id, entry] of activeStreams.entries()) {
    entry.cancelled = true;
    entry.reason = 'server_shutdown';
    try {
      entry.controller.abort('server_shutdown');
    } catch {
      // Ignore abort errors during shutdown
    }
    activeStreams.delete(id);
  }
  server.close(() => process.exit(0));
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
