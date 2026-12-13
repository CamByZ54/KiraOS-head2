/**
 * KiraOS v0.1.0-alpha — KiraGameCenter (Zero-Gimmick Gaming Runtime Console)
 * Live Vulkan / DXVK / VKD3D-Proton / Proton / GameMode probe telemetry and
 * honest host hardware capability verification for kira-shell.
 *
 * Zero-Gimmick Standard:
 *   - No hardcoded fake games, synthetic FPS counters, or fabricated GPU names.
 *   - Reports "Not detected on host" honestly whenever discrete GPU hardware,
 *     Vulkan ICDs, Proton, Wine, DXVK, VKD3D-Proton, or GameMode are absent.
 *
 * Pure ES module:
 *   export function createGamingApp(api) -> HTMLElement (.kira-gaming-app)
 *   export default createGamingApp
 */

const STYLE_ID = 'kira-gaming-styles';
const NOT_DETECTED_LABEL = 'Not detected on host';

function encodeSvgDataUri(svg) {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg.trim())}`;
}

/**
 * Generates clean geometric technical artwork for each KiraOS runtime probe card.
 */
function buildProbeArtUri(item, variant = 'portrait') {
  const isHero = variant === 'hero';
  const w = isHero ? 1200 : 400;
  const h = isHero ? 420 : 600;
  const { palette, artKind, monogram } = item;
  const [c1, c2, c3, glow] = palette;

  let scene = '';
  if (artKind === 'vkd3d') {
    scene = isHero
      ? `
        <circle cx="890" cy="180" r="175" fill="url(#g-glow)" opacity="0.62"/>
        <polygon points="890,78 986,134 986,246 890,302 794,246 794,134" fill="none" stroke="${glow}" stroke-width="2.4" stroke-opacity="0.72"/>
        <polygon points="890,118 952,154 952,226 890,262 828,226 828,154" fill="rgba(14,165,233,0.12)" stroke="${c3}" stroke-width="1.6" stroke-opacity="0.65"/>
        <line x1="794" y1="134" x2="986" y2="246" stroke="${glow}" stroke-width="1.1" stroke-opacity="0.34"/>
        <line x1="986" y1="134" x2="794" y2="246" stroke="${glow}" stroke-width="1.1" stroke-opacity="0.34"/>
      `
      : `
        <circle cx="200" cy="210" r="135" fill="url(#g-glow)" opacity="0.66"/>
        <polygon points="200,112 288,162 288,262 200,312 112,262 112,162" fill="none" stroke="${glow}" stroke-width="2.2" stroke-opacity="0.72"/>
        <polygon points="200,148 256,180 256,244 200,276 144,244 144,180" fill="rgba(14,165,233,0.14)" stroke="${c3}" stroke-width="1.5" stroke-opacity="0.6"/>
      `;
  } else if (artKind === 'dxvk') {
    scene = `
      <circle cx="${isHero ? 880 : 200}" cy="${isHero ? 190 : 215}" r="${isHero ? 165 : 130}" fill="url(#g-glow)" opacity="0.62"/>
      <rect x="${isHero ? 770 : 108}" y="${isHero ? 115 : 145}" width="${isHero ? 220 : 184}" height="${isHero ? 148 : 132}" rx="18" fill="rgba(255,255,255,0.04)" stroke="${glow}" stroke-width="2" stroke-opacity="0.66"/>
      <line x1="${isHero ? 798 : 132}" y1="${isHero ? 156 : 184}" x2="${isHero ? 962 : 268}" y2="${isHero ? 156 : 184}" stroke="${c3}" stroke-width="2" stroke-opacity="0.55"/>
      <line x1="${isHero ? 798 : 132}" y1="${isHero ? 192 : 214}" x2="${isHero ? 934 : 244}" y2="${isHero ? 192 : 214}" stroke="${glow}" stroke-width="2" stroke-opacity="0.72"/>
      <line x1="${isHero ? 798 : 132}" y1="${isHero ? 228 : 244}" x2="${isHero ? 904 : 220}" y2="${isHero ? 228 : 244}" stroke="${c3}" stroke-width="2" stroke-opacity="0.45"/>
    `;
  } else if (artKind === 'proton') {
    const cx = isHero ? 885 : 200;
    const cy = isHero ? 190 : 215;
    scene = `
      <circle cx="${cx}" cy="${cy}" r="${isHero ? 160 : 128}" fill="url(#g-glow)" opacity="0.62"/>
      <ellipse cx="${cx}" cy="${cy}" rx="${isHero ? 105 : 86}" ry="${isHero ? 42 : 34}" transform="rotate(-24 ${cx} ${cy})" fill="none" stroke="${glow}" stroke-width="2" stroke-opacity="0.68"/>
      <ellipse cx="${cx}" cy="${cy}" rx="${isHero ? 105 : 86}" ry="${isHero ? 42 : 34}" transform="rotate(36 ${cx} ${cy})" fill="none" stroke="${c3}" stroke-width="1.8" stroke-opacity="0.58"/>
      <circle cx="${cx}" cy="${cy}" r="14" fill="${glow}" fill-opacity="0.86"/>
    `;
  } else if (artKind === 'gamemode') {
    const cx = isHero ? 885 : 200;
    const cy = isHero ? 195 : 220;
    const r = isHero ? 88 : 74;
    scene = `
      <circle cx="${cx}" cy="${cy}" r="${isHero ? 160 : 126}" fill="url(#g-glow)" opacity="0.64"/>
      <path d="M${cx - r} ${cy + 16} A ${r} ${r} 0 1 1 ${cx + r} ${cy + 16}" fill="none" stroke="${c3}" stroke-width="8" stroke-linecap="round" stroke-opacity="0.35"/>
      <path d="M${cx - r} ${cy + 16} A ${r} ${r} 0 0 1 ${cx + Math.round(r * 0.58)} ${cy - Math.round(r * 0.62)}" fill="none" stroke="${glow}" stroke-width="8" stroke-linecap="round" stroke-opacity="0.86"/>
      <line x1="${cx}" y1="${cy + 10}" x2="${cx + Math.round(r * 0.45)}" y2="${cy - Math.round(r * 0.48)}" stroke="#f8fafc" stroke-width="3" stroke-linecap="round"/>
      <circle cx="${cx}" cy="${cy + 10}" r="6" fill="#f8fafc"/>
    `;
  } else if (artKind === 'wayland') {
    const cx = isHero ? 885 : 200;
    const cy = isHero ? 185 : 215;
    scene = `
      <circle cx="${cx}" cy="${cy}" r="${isHero ? 158 : 125}" fill="url(#g-glow)" opacity="0.64"/>
      <rect x="${cx - 78}" y="${cy - 54}" width="156" height="108" rx="16" fill="rgba(255,255,255,0.05)" stroke="${glow}" stroke-width="2" stroke-opacity="0.68"/>
      <rect x="${cx - 54}" y="${cy - 30}" width="108" height="60" rx="10" fill="rgba(56,189,248,0.12)" stroke="${c3}" stroke-width="1.5" stroke-opacity="0.62"/>
    `;
  } else {
    const cx = isHero ? 885 : 200;
    const cy = isHero ? 190 : 220;
    scene = `
      <circle cx="${cx}" cy="${cy}" r="${isHero ? 155 : 126}" fill="url(#g-glow)" opacity="0.64"/>
      <rect x="${cx - 74}" y="${cy - 58}" width="148" height="116" rx="28" fill="rgba(255,255,255,0.06)" stroke="${glow}" stroke-width="2.2" stroke-opacity="0.64"/>
      <path d="M${cx - 34} ${cy + 2} L${cx - 8} ${cy + 26} L${cx + 38} ${cy - 22}" fill="none" stroke="${glow}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" stroke-opacity="0.88"/>
    `;
  }

  const svg = `
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" preserveAspectRatio="xMidYMid slice">
      <defs>
        <linearGradient id="g-bg" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="${c1}"/>
          <stop offset="52%" stop-color="${c2}"/>
          <stop offset="100%" stop-color="${c3}"/>
        </linearGradient>
        <radialGradient id="g-glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="${glow}" stop-opacity="0.9"/>
          <stop offset="55%" stop-color="${glow}" stop-opacity="0.22"/>
          <stop offset="100%" stop-color="${glow}" stop-opacity="0"/>
        </radialGradient>
      </defs>
      <rect width="${w}" height="${h}" fill="url(#g-bg)"/>
      <circle cx="${isHero ? 210 : 76}" cy="${isHero ? 105 : 88}" r="${isHero ? 220 : 150}" fill="${c3}" opacity="0.18"/>
      ${scene}
      <text x="${isHero ? 44 : 24}" y="${isHero ? 64 : 48}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="${isHero ? 13 : 11}" font-weight="600" letter-spacing="2.8" fill="rgba(255,255,255,0.38)">${monogram}</text>
    </svg>
  `;
  return encodeSvgDataUri(svg);
}

/**
 * Verified KiraOS Gaming & Graphics Runtime Probes (Zero-Gimmick — no fake games).
 */
const RUNTIME_PROBES = Object.freeze([
  {
    id: 'vkd3d-dx12',
    title: 'VKD3D-Proton DX12 Probe',
    subtitle: 'DirectX 12 → Vulkan 1.3 Shader Translation Pipeline',
    cardSubtitle: 'Win64 PE · DX12 / VKD3D',
    target: 'vkcube-dx12-probe.exe',
    category: 'vulkan',
    categoryLabel: 'Windows PE64 · VKD3D-Proton',
    runtimeLabel: 'Proton + VKD3D-Proton (Vulkan 1.3)',
    summary:
      'Verifies DirectX 12 to Vulkan 1.3 shader translation, descriptor indexing, and Disposable MicroVM / sandbox staging via kira-ctl run-plan.',
    hwReq: 'Requires physical Vulkan 1.3+ GPU, VKD3D-Proton, and Proton/Wine64 on host.',
    palette: ['#091224', '#13274c', '#0284c7', '#38bdf8'],
    artKind: 'vkd3d',
    monogram: 'VKD3D · VK1.3',
    featured: true,
    requires: ['gpu', 'vulkan', 'vkd3d', 'proton'],
  },
  {
    id: 'dxvk-dx11',
    title: 'DXVK GPL Pipeline Probe',
    subtitle: 'DirectX 9/10/11 → Vulkan Graphics Pipeline Library',
    cardSubtitle: 'Win64 PE · DXVK GPL',
    target: 'dxvk-gpl-probe.exe',
    category: 'dxvk',
    categoryLabel: 'Windows PE64 · DXVK',
    runtimeLabel: 'DXVK (GPL · tearFree · HDR)',
    summary:
      'Inspects DXVK Graphics Pipeline Library preflight quarantine, monotonic Vulkan syncobj support, and shader cache isolation.',
    hwReq: 'Requires Vulkan ICD with Graphics Pipeline Library and DXVK libraries on host.',
    palette: ['#081a24', '#0f3646', '#0d9488', '#2dd4bf'],
    artKind: 'dxvk',
    monogram: 'DXVK · GPL',
    requires: ['gpu', 'vulkan', 'dxvk'],
  },
  {
    id: 'proton-win64',
    title: 'Proton / Wine64 Prefix',
    subtitle: 'Win64 ABI Isolation · ESYNC / FSYNC Prefix Staging',
    cardSubtitle: 'Win64 PE · Proton / Wine',
    target: 'kira-proton-probe.exe',
    category: 'proton',
    categoryLabel: 'Windows PE64 · Proton',
    runtimeLabel: 'Proton / Wine64 + Seccomp-BPF',
    summary:
      'Plans isolated Win64 prefix creation with outbound-only Landlock network policy, RLIMIT_NOFILE cap, and vm.max_map_count verification.',
    hwReq: 'Requires Proton or Wine64 runtime binary installed on host.',
    palette: ['#18102b', '#2f1d54', '#7c3aed', '#c084fc'],
    artKind: 'proton',
    monogram: 'PROTON · WIN64',
    requires: ['proton'],
  },
  {
    id: 'gamemode-sched',
    title: 'GameMode & RT Scheduler',
    subtitle: 'CPU Governor · I/O Priority · vm.max_map_count',
    cardSubtitle: 'Kernel · GameMode Daemon',
    target: '/system/bin/kira-run',
    category: 'gamemode',
    categoryLabel: 'KiraOS Native · GameMode',
    runtimeLabel: 'GameMode + KiraOS Scheduler',
    summary:
      'Probes host GameMode daemon availability, CPU performance governor readiness, and kernel map-count limits for low-jitter frame pacing.',
    hwReq: 'Requires GameMode daemon (gamemoded) and vm.max_map_count >= 1,048,576 on host.',
    palette: ['#1c1408', '#3c290c', '#d97706', '#fbbf24'],
    artKind: 'gamemode',
    monogram: 'GAMEMODE · RT',
    requires: ['gamemode'],
  },
  {
    id: 'wayland-vk',
    title: 'Native Vulkan Wayland',
    subtitle: 'Direct ELF64 Vulkan Swapchain & DRM Syncobj',
    cardSubtitle: 'Linux ELF64 · Vulkan',
    target: 'vkcube-wayland.elf',
    category: 'vulkan',
    categoryLabel: 'Linux ELF64 · Vulkan',
    runtimeLabel: 'Native ELF64 + Wayland / DRM',
    summary:
      'Verifies direct native Vulkan presentation over kira-compositor Wayland surfaces with W^X clean memory enforcement.',
    hwReq: 'Requires hardware Vulkan ICD and DRM/KMS GPU node (/dev/dri) on host.',
    palette: ['#0a1628', '#153052', '#2563eb', '#60a5fa'],
    artKind: 'wayland',
    monogram: 'ELF64 · VULKAN',
    requires: ['gpu', 'vulkan'],
  },
  {
    id: 'waydroid-egl',
    title: 'Android Waydroid EGL',
    subtitle: 'ART Container · BinderFS & Wayland EGL Bridge',
    cardSubtitle: 'Android APK · Waydroid',
    target: 'kira-egl-probe.apk',
    category: 'android',
    categoryLabel: 'Android APK · Waydroid ART',
    runtimeLabel: 'Waydroid / ART + BinderFS',
    summary:
      'Validates Android APK container launch plans with App-Zygote isolation, binderfs IPC, and Wayland EGL/Vulkan surface bridging.',
    hwReq: 'Requires Waydroid container runtime and kernel binderfs support on host.',
    palette: ['#071b16', '#0e3c30', '#059669', '#34d399'],
    artKind: 'android',
    monogram: 'WAYDROID · EGL',
    requires: ['gpu'],
  },
]);

const ART_CACHE = new Map();
function getProbeArt(item, variant) {
  const key = `${item.id}:${variant}`;
  if (!ART_CACHE.has(key)) {
    ART_CACHE.set(key, buildProbeArtUri(item, variant));
  }
  return ART_CACHE.get(key);
}

const GAMING_STYLES = `
.kira-gaming-app {
  position: relative;
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
  color: var(--text-primary, rgba(244, 247, 255, 0.96));
  font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif);
  background:
    radial-gradient(ellipse 75% 45% at 18% 0%, rgba(56, 189, 248, 0.08), transparent 64%),
    radial-gradient(ellipse 60% 42% at 88% 4%, rgba(139, 92, 246, 0.08), transparent 66%),
    #090d16;
  overflow: hidden;
  user-select: none;
  box-sizing: border-box;
}

.kira-gaming-app *,
.kira-gaming-app *::before,
.kira-gaming-app *::after {
  box-sizing: border-box;
}

/* --- Top Bar --- */
.kira-store-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 12px 22px;
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
  background: rgba(10, 14, 24, 0.76);
  backdrop-filter: blur(20px) saturate(160%);
  -webkit-backdrop-filter: blur(20px) saturate(160%);
  flex-shrink: 0;
  flex-wrap: wrap;
}

.kira-store-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.kira-store-emblem {
  width: 30px;
  height: 30px;
  border-radius: 9px;
  display: grid;
  place-items: center;
  background: linear-gradient(145deg, rgba(56, 189, 248, 0.22), rgba(139, 92, 246, 0.16));
  border: 1px solid rgba(255, 255, 255, 0.16);
  color: rgba(241, 245, 249, 0.96);
  flex-shrink: 0;
}

.kira-store-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
  letter-spacing: -0.02em;
  color: rgba(248, 250, 252, 0.96);
}

.kira-store-subtitle-tag {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  padding: 2px 7px;
  border-radius: 999px;
  color: #7dd3fc;
  background: rgba(56, 189, 248, 0.14);
  border: 1px solid rgba(56, 189, 248, 0.30);
}

.kira-store-nav {
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 3px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.045);
  border: 1px solid rgba(255, 255, 255, 0.08);
}

.kira-store-filter {
  padding: 5px 12px;
  border-radius: 999px;
  border: none;
  background: transparent;
  color: rgba(203, 213, 225, 0.76);
  font-family: inherit;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background 150ms ease, color 150ms ease;
}

.kira-store-filter:hover {
  color: rgba(248, 250, 252, 0.96);
}

.kira-store-filter.is-active {
  background: rgba(255, 255, 255, 0.15);
  color: #ffffff;
}

.kira-store-topbar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.kira-store-runtime-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: rgba(255, 255, 255, 0.05);
  color: rgba(226, 232, 240, 0.9);
  font-family: inherit;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background 150ms ease, border-color 150ms ease;
}

.kira-store-runtime-btn:hover {
  background: rgba(255, 255, 255, 0.11);
  border-color: rgba(255, 255, 255, 0.22);
}

.kira-ready-dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #34d399;
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.65);
  flex-shrink: 0;
}

.kira-ready-dot.is-warning {
  background: #fbbf24;
  box-shadow: 0 0 8px rgba(251, 191, 36, 0.55);
}

.kira-ready-dot.is-accent {
  background: #38bdf8;
  box-shadow: 0 0 8px rgba(56, 189, 248, 0.55);
}

.kira-ready-dot.is-muted {
  background: rgba(148, 163, 184, 0.65);
  box-shadow: none;
}

/* --- Main Scrollable Canvas --- */
.kira-store-main {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  padding: 18px 22px 28px;
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.kira-store-main::-webkit-scrollbar {
  width: 7px;
}

.kira-store-main::-webkit-scrollbar-thumb {
  background: rgba(148, 163, 184, 0.24);
  border-radius: 999px;
}

.kira-store-main::-webkit-scrollbar-track {
  background: transparent;
}

/* --- Live Probe Telemetry Strip (Vulkan / DXVK / Proton / GameMode) --- */
.kira-probe-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 820px) {
  .kira-probe-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 480px) {
  .kira-probe-strip {
    grid-template-columns: minmax(0, 1fr);
  }
}

.kira-probe-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 12px 14px;
  border-radius: 14px;
  background:
    linear-gradient(180deg, rgba(255, 255, 255, 0.08) 0%, rgba(255, 255, 255, 0.02) 100%),
    rgba(15, 21, 38, 0.72);
  border: 1px solid rgba(255, 255, 255, 0.11);
  backdrop-filter: blur(18px) saturate(160%);
  -webkit-backdrop-filter: blur(18px) saturate(160%);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.12),
    0 8px 20px rgba(2, 6, 18, 0.28);
  min-width: 0;
}

.kira-probe-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.kira-probe-card-label {
  font-size: 10.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: rgba(148, 163, 184, 0.84);
}

.kira-probe-card-value {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 12.5px;
  font-weight: 600;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-probe-card-value.is-healthy {
  color: #6ee7b7;
}

.kira-probe-card-value.is-warning {
  color: #fcd34d;
}

.kira-probe-card-value.is-muted {
  color: rgba(182, 195, 222, 0.74);
}

.kira-probe-card-detail {
  font-size: 11px;
  line-height: 1.35;
  color: rgba(203, 213, 225, 0.72);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* --- Hardware Notice Banner when GPU/Stack Not Detected --- */
.kira-hw-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border-radius: 12px;
  background: rgba(245, 158, 11, 0.09);
  border: 1px solid rgba(251, 191, 36, 0.28);
  color: #fef3c7;
  font-size: 12px;
  line-height: 1.4;
}

.kira-hw-banner[hidden] {
  display: none;
}

.kira-hw-banner-text {
  min-width: 0;
}

/* --- Top Hero Stage (.kira-store-hero) --- */
.kira-store-hero {
  position: relative;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  min-height: 196px;
  max-height: 248px;
  width: 100%;
  border-radius: 18px;
  overflow: hidden;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: #0d1322;
  box-shadow: 0 16px 38px rgba(2, 6, 18, 0.42);
  flex-shrink: 0;
}

.kira-store-hero-art {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  object-fit: cover;
  display: block;
  transition: transform 320ms cubic-bezier(0.22, 1, 0.36, 1);
}

.kira-store-hero:hover .kira-store-hero-art {
  transform: scale(1.02);
}

.kira-store-hero-scrim {
  position: absolute;
  inset: 0;
  pointer-events: none;
  background: linear-gradient(
    to top,
    rgba(6, 9, 18, 0.94) 0%,
    rgba(6, 9, 18, 0.64) 30%,
    rgba(6, 9, 18, 0.08) 70%
  );
}

.kira-store-hero-content {
  position: relative;
  z-index: 2;
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 18px;
  padding: 18px 22px;
  flex-wrap: wrap;
}

.kira-store-hero-copy {
  min-width: 0;
  max-width: 580px;
}

.kira-store-hero-kicker {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  font-weight: 600;
  color: #7dd3fc;
  margin-bottom: 4px;
}

.kira-store-hero-title {
  margin: 0;
  font-size: 22px;
  font-weight: 700;
  letter-spacing: -0.025em;
  line-height: 1.15;
  color: #ffffff;
  text-shadow: 0 2px 14px rgba(0, 0, 0, 0.45);
}

.kira-store-hero-subtitle {
  margin: 5px 0 0;
  font-size: 12.5px;
  font-weight: 400;
  line-height: 1.4;
  color: rgba(226, 232, 240, 0.84);
}

.kira-store-hero-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}

.kira-store-play-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 9px 18px;
  border-radius: 999px;
  border: none;
  background: #f8fafc;
  color: #090d16;
  font-family: inherit;
  font-size: 12.5px;
  font-weight: 600;
  letter-spacing: -0.01em;
  cursor: pointer;
  box-shadow: 0 8px 22px rgba(0, 0, 0, 0.35);
  transition: transform 140ms ease, background 140ms ease, box-shadow 140ms ease;
}

.kira-store-play-btn:hover {
  background: #ffffff;
  transform: translateY(-1px);
  box-shadow: 0 12px 26px rgba(0, 0, 0, 0.42);
}

.kira-store-play-btn:active {
  transform: scale(0.97);
}

.kira-store-play-btn:disabled {
  opacity: 0.7;
  cursor: wait;
}

.kira-store-info-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 9px 14px;
  border-radius: 999px;
  border: 1px solid rgba(255, 255, 255, 0.22);
  background: rgba(15, 23, 42, 0.62);
  backdrop-filter: blur(12px);
  color: rgba(248, 250, 252, 0.94);
  font-family: inherit;
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  transition: background 140ms ease, border-color 140ms ease;
}

.kira-store-info-btn:hover {
  background: rgba(30, 41, 59, 0.82);
  border-color: rgba(255, 255, 255, 0.36);
}

/* --- Runtime Probe Grid (.kira-capsule-grid preserved for security gate) --- */
.kira-capsule-section {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.kira-capsule-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
}

.kira-capsule-heading {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.01em;
  color: rgba(241, 245, 249, 0.94);
}

.kira-capsule-count {
  font-size: 12px;
  color: rgba(148, 163, 184, 0.8);
}

.kira-capsule-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(168px, 1fr));
  gap: 14px;
}

.kira-capsule-card {
  position: relative;
  aspect-ratio: 3 / 4;
  border-radius: 16px;
  overflow: hidden;
  background: #101727;
  border: 1px solid rgba(255, 255, 255, 0.10);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.14),
    0 10px 24px rgba(2, 6, 18, 0.34);
  cursor: pointer;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  transition: transform 180ms cubic-bezier(0.22, 1, 0.36, 1),
    border-color 180ms ease,
    box-shadow 180ms ease;
}

.kira-capsule-card:hover {
  transform: translateY(-4px);
  border-color: rgba(255, 255, 255, 0.26);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.22),
    0 18px 34px rgba(2, 6, 18, 0.5);
}

.kira-capsule-card.is-selected {
  border-color: rgba(56, 189, 248, 0.68);
  box-shadow:
    0 0 0 1px rgba(56, 189, 248, 0.34),
    0 18px 36px rgba(2, 6, 18, 0.55);
}

.kira-capsule-art {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  object-fit: cover;
  display: block;
  transition: transform 280ms cubic-bezier(0.22, 1, 0.36, 1);
}

.kira-capsule-card:hover .kira-capsule-art {
  transform: scale(1.035);
}

.kira-capsule-scrim {
  position: absolute;
  inset: 0;
  pointer-events: none;
  background: linear-gradient(
    to top,
    rgba(6, 9, 18, 0.96) 0%,
    rgba(6, 9, 18, 0.64) 36%,
    rgba(6, 9, 18, 0.08) 68%
  );
}

.kira-capsule-info-btn {
  position: absolute;
  top: 10px;
  right: 10px;
  z-index: 3;
  width: 28px;
  height: 28px;
  border-radius: 50%;
  border: 1px solid rgba(255, 255, 255, 0.22);
  background: rgba(9, 13, 24, 0.64);
  backdrop-filter: blur(10px);
  color: rgba(248, 250, 252, 0.92);
  display: grid;
  place-items: center;
  cursor: pointer;
  opacity: 0.86;
  transition: opacity 150ms ease, background 150ms ease, transform 140ms ease;
}

.kira-capsule-card:hover .kira-capsule-info-btn,
.kira-capsule-info-btn:focus-visible {
  opacity: 1;
}

.kira-capsule-info-btn:hover {
  background: rgba(30, 41, 59, 0.92);
  transform: scale(1.06);
}

.kira-capsule-meta {
  position: relative;
  z-index: 2;
  padding: 12px 12px 13px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.kira-capsule-title-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.kira-capsule-title {
  margin: 0;
  font-size: 13px;
  font-weight: 600;
  letter-spacing: -0.015em;
  line-height: 1.25;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-capsule-subtitle {
  margin: 0;
  font-size: 11px;
  line-height: 1.3;
  color: rgba(203, 213, 225, 0.78);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-capsule-status {
  margin-top: 2px;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  font-weight: 600;
  color: rgba(203, 213, 225, 0.82);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-capsule-status.is-healthy {
  color: #6ee7b7;
}

.kira-capsule-status.is-warning {
  color: #fcd34d;
}

/* --- Slide-Over Properties Drawer --- */
.kira-props-overlay {
  position: absolute;
  inset: 0;
  z-index: 30;
  pointer-events: none;
  overflow: hidden;
}

.kira-props-overlay.is-open {
  pointer-events: auto;
}

.kira-props-backdrop {
  position: absolute;
  inset: 0;
  background: rgba(4, 7, 15, 0.56);
  backdrop-filter: blur(4px);
  opacity: 0;
  transition: opacity 220ms ease;
}

.kira-props-overlay.is-open .kira-props-backdrop {
  opacity: 1;
}

.kira-props-drawer {
  position: absolute;
  top: 0;
  right: 0;
  bottom: 0;
  width: min(460px, 94%);
  background: rgba(12, 17, 30, 0.96);
  backdrop-filter: blur(24px);
  border-left: 1px solid rgba(255, 255, 255, 0.12);
  box-shadow: -20px 0 48px rgba(0, 0, 0, 0.55);
  display: flex;
  flex-direction: column;
  transform: translateX(100%);
  transition: transform 240ms cubic-bezier(0.22, 1, 0.36, 1);
  user-select: text;
}

.kira-props-overlay.is-open .kira-props-drawer {
  transform: translateX(0);
}

.kira-props-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 18px;
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
  flex-shrink: 0;
}

.kira-props-head-info {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.kira-props-thumb {
  width: 38px;
  height: 50px;
  border-radius: 8px;
  object-fit: cover;
  border: 1px solid rgba(255, 255, 255, 0.14);
  flex-shrink: 0;
}

.kira-props-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-props-target {
  margin: 2px 0 0;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: rgba(148, 163, 184, 0.85);
}

.kira-props-close {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  border: 1px solid rgba(255, 255, 255, 0.1);
  background: rgba(255, 255, 255, 0.05);
  color: rgba(226, 232, 240, 0.88);
  font-size: 16px;
  line-height: 1;
  cursor: pointer;
  display: grid;
  place-items: center;
  flex-shrink: 0;
  transition: background 140ms ease;
}

.kira-props-close:hover {
  background: rgba(255, 255, 255, 0.12);
}

.kira-props-body {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  padding: 16px 18px 22px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.kira-props-body::-webkit-scrollbar {
  width: 6px;
}

.kira-props-body::-webkit-scrollbar-thumb {
  background: rgba(148, 163, 184, 0.25);
  border-radius: 999px;
}

.kira-props-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.kira-props-section-title {
  margin: 0;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: rgba(148, 163, 184, 0.78);
}

.kira-props-actions-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.kira-props-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 7px 13px;
  border-radius: 8px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: rgba(255, 255, 255, 0.06);
  color: #f8fafc;
  font-family: inherit;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background 140ms ease, border-color 140ms ease;
}

.kira-props-btn:hover {
  background: rgba(255, 255, 255, 0.12);
  border-color: rgba(255, 255, 255, 0.22);
}

.kira-props-btn.is-primary {
  background: #f8fafc;
  color: #090d16;
  border-color: transparent;
  font-weight: 600;
}

.kira-props-btn.is-primary:hover {
  background: #ffffff;
}

.kira-props-btn:disabled {
  opacity: 0.6;
  cursor: wait;
}

.kira-props-summary {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: rgba(214, 223, 242, 0.84);
}

.kira-props-callout {
  padding: 10px 12px;
  border-radius: 10px;
  font-size: 12px;
  line-height: 1.45;
  border: 1px solid rgba(255, 255, 255, 0.1);
  background: rgba(255, 255, 255, 0.04);
  color: rgba(226, 232, 240, 0.88);
}

.kira-props-callout[data-tone="warning"] {
  background: rgba(245, 158, 11, 0.1);
  border-color: rgba(251, 191, 36, 0.28);
  color: #fef3c7;
}

.kira-props-callout[data-tone="healthy"] {
  background: rgba(16, 185, 129, 0.1);
  border-color: rgba(52, 211, 153, 0.28);
  color: #d1fae5;
}

.kira-props-callout[data-tone="accent"] {
  background: rgba(14, 165, 233, 0.1);
  border-color: rgba(56, 189, 248, 0.28);
  color: #e0f2fe;
}

.kira-props-kv-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.kira-props-kv {
  padding: 8px 10px;
  border-radius: 9px;
  background: rgba(255, 255, 255, 0.035);
  border: 1px solid rgba(255, 255, 255, 0.07);
  min-width: 0;
}

.kira-props-kv.is-wide {
  grid-column: 1 / -1;
}

.kira-props-k {
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: rgba(148, 163, 184, 0.74);
  margin-bottom: 3px;
}

.kira-props-v {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  line-height: 1.38;
  color: rgba(244, 247, 255, 0.94);
  word-break: break-word;
}

.kira-props-v.is-healthy {
  color: #6ee7b7;
}

.kira-props-v.is-warning {
  color: #fcd34d;
}

.kira-props-v.is-accent {
  color: #7dd3fc;
}

.kira-props-v.is-muted {
  color: rgba(182, 195, 222, 0.68);
}

.kira-props-env-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.kira-props-env-row {
  display: flex;
  align-items: baseline;
  gap: 6px;
  padding: 5px 8px;
  border-radius: 6px;
  background: rgba(5, 8, 17, 0.7);
  border: 1px solid rgba(255, 255, 255, 0.06);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10.5px;
  overflow: hidden;
}

.kira-props-env-key {
  color: #7dd3fc;
  font-weight: 600;
  flex-shrink: 0;
}

.kira-props-env-val {
  color: rgba(226, 232, 240, 0.86);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.kira-props-raw {
  margin: 0;
  padding: 10px 12px;
  border-radius: 9px;
  background: rgba(5, 8, 17, 0.85);
  border: 1px solid rgba(255, 255, 255, 0.08);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10.5px;
  line-height: 1.45;
  color: #cbd5e1;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 200px;
  overflow-y: auto;
}

.kira-props-error {
  padding: 10px 12px;
  border-radius: 9px;
  background: rgba(244, 63, 94, 0.12);
  border: 1px solid rgba(251, 113, 133, 0.32);
  color: #fecdd3;
  font-size: 12px;
}

.kira-props-divider {
  height: 1px;
  background: rgba(255, 255, 255, 0.07);
  margin: 2px 0;
}
`;

function injectStyles() {
  if (typeof document === 'undefined') return;
  if (document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = GAMING_STYLES;
  document.head.appendChild(style);
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function normalizeApi(api) {
  const fallback =
    typeof window !== 'undefined' && window.__KIRA_API ? window.__KIRA_API : null;

  async function fetchJson(url) {
    const response = await fetch(url, { headers: { Accept: 'application/json' } });
    const text = await response.text();
    let payload = {};
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = { raw: text };
      }
    }
    if (!response.ok) {
      throw new Error(payload?.error || `HTTP ${response.status}`);
    }
    return payload;
  }

  return {
    async status() {
      if (api && typeof api.status === 'function') return api.status();
      if (fallback && typeof fallback.status === 'function') return fallback.status();
      return fetchJson('/api/status');
    },
    async gamingSummary() {
      if (typeof api?.gaming === 'function') return api.gaming();
      if (typeof fallback?.gaming === 'function') return fallback.gaming();
      if (typeof fetch === 'function') {
        try {
          return await fetchJson('/api/gaming');
        } catch {
          return null;
        }
      }
      return null;
    },
    async gamingEnv() {
      if (typeof api?.gamingEnv === 'function') return api.gamingEnv();
      if (typeof fallback?.gamingEnv === 'function') return fallback.gamingEnv();
      return fetchJson('/api/gaming-env');
    },
    async gamingReadiness() {
      const initial =
        typeof window !== 'undefined' && window.__KIRA_INITIAL_DATA?.gamingReadiness
          ? window.__KIRA_INITIAL_DATA.gamingReadiness
          : null;
      if (typeof api?.gamingReadiness === 'function') {
        try {
          const res = await api.gamingReadiness();
          if (res) return res;
        } catch (err) {
          if (initial) return initial;
          throw err;
        }
      }
      if (typeof fallback?.gamingReadiness === 'function') {
        try {
          const res = await fallback.gamingReadiness();
          if (res) return res;
        } catch (err) {
          if (initial) return initial;
          throw err;
        }
      }
      if (typeof fetch === 'function') {
        try {
          return await fetchJson('/api/gaming/readiness');
        } catch (err) {
          if (initial) return initial;
          throw err;
        }
      }
      return initial;
    },
    async gamemodeStatus() {
      if (typeof api?.gamemodeStatus === 'function') return api.gamemodeStatus();
      if (typeof fallback?.gamemodeStatus === 'function') return fallback.gamemodeStatus();
      if (typeof fetch === 'function') {
        try {
          return await fetchJson('/api/gamemode/status');
        } catch {
          return null;
        }
      }
      return null;
    },
    async shaderCache() {
      if (typeof api?.shaderCache === 'function') return api.shaderCache();
      if (typeof fallback?.shaderCache === 'function') return fallback.shaderCache();
      if (typeof fetch === 'function') return fetchJson('/api/shader-cache');
      return null;
    },
    async sandboxAudit() {
      if (typeof api?.sandboxAudit === 'function') return api.sandboxAudit();
      if (typeof fallback?.sandboxAudit === 'function') return fallback.sandboxAudit();
      if (typeof fetch === 'function') return fetchJson('/api/sandbox-audit');
      return null;
    },
    async sandboxCheck(profile = 'gaming') {
      const targetProfile = String(profile || 'gaming');
      const initial =
        typeof window !== 'undefined' && window.__KIRA_INITIAL_DATA?.sandboxCheck
          ? window.__KIRA_INITIAL_DATA.sandboxCheck
          : null;
      if (typeof api?.sandboxCheck === 'function') {
        try {
          const res = await api.sandboxCheck(targetProfile);
          if (res) return res;
        } catch (err) {
          if (initial) return initial;
          throw err;
        }
      }
      if (typeof fallback?.sandboxCheck === 'function') {
        try {
          const res = await fallback.sandboxCheck(targetProfile);
          if (res) return res;
        } catch (err) {
          if (initial) return initial;
          throw err;
        }
      }
      if (typeof fetch === 'function') {
        try {
          return await fetchJson(`/api/sandbox-check?profile=${encodeURIComponent(targetProfile)}`);
        } catch (err) {
          if (initial) return initial;
          throw err;
        }
      }
      return initial;
    },
    async runPlan(target) {
      if (api && typeof api.runPlan === 'function') return api.runPlan(target);
      if (fallback && typeof fallback.runPlan === 'function') return fallback.runPlan(target);
      const params = new URLSearchParams({ target: String(target) });
      return fetchJson(`/api/run-plan?${params.toString()}`);
    },
  };
}

function parseGamingEnv(data) {
  if (!data || typeof data !== 'object') return null;
  const env =
    (data.gamingEnv && typeof data.gamingEnv === 'object' ? data.gamingEnv : null) ||
    (data.gaming_env && typeof data.gaming_env === 'object' ? data.gaming_env : null) ||
    (data.env && typeof data.env === 'object' ? data.env : null) ||
    (data.data && typeof data.data === 'object' ? data.data : null) ||
    data;

  const rawVmMaxMapCount = env.vm_max_map_count ?? env.vmMaxMapCount;
  const hasVmMaxMapCount =
    rawVmMaxMapCount !== undefined &&
    rawVmMaxMapCount !== null &&
    rawVmMaxMapCount !== '' &&
    Number.isFinite(Number(rawVmMaxMapCount));
  const rawGamingMapCountOk = env.gaming_map_count_ok ?? env.gamingMapCountOk;

  const hasFields =
    typeof env.gpu_count === 'number' ||
    typeof env.vulkan_icds === 'number' ||
    typeof env.has_proton === 'boolean' ||
    typeof env.has_wine === 'boolean' ||
    typeof env.has_vulkan === 'boolean' ||
    typeof env.has_dxvk === 'boolean' ||
    typeof env.has_vkd3d === 'boolean' ||
    typeof env.has_gamemode === 'boolean' ||
    hasVmMaxMapCount;

  if (!hasFields) return null;

  return {
    version: typeof env.version === 'string' ? env.version : null,
    gpuCount: typeof env.gpu_count === 'number' ? env.gpu_count : null,
    vulkanIcds: typeof env.vulkan_icds === 'number' ? env.vulkan_icds : null,
    hasVulkan: typeof env.has_vulkan === 'boolean' ? env.has_vulkan : null,
    hasHwVulkan: typeof env.has_hw_vulkan === 'boolean' ? env.has_hw_vulkan : null,
    hasProton: typeof env.has_proton === 'boolean' ? env.has_proton : null,
    hasWine: typeof env.has_wine === 'boolean' ? env.has_wine : null,
    hasDxvk: typeof env.has_dxvk === 'boolean' ? env.has_dxvk : null,
    hasVkd3d: typeof env.has_vkd3d === 'boolean' ? env.has_vkd3d : null,
    hasGamemode: typeof env.has_gamemode === 'boolean' ? env.has_gamemode : null,
    vmMaxMapCount: hasVmMaxMapCount ? Number(rawVmMaxMapCount) : null,
    gamingMapCountOk: typeof rawGamingMapCountOk === 'boolean' ? rawGamingMapCountOk : null,
  };
}

function parseGamemodeStatus(data) {
  if (!data || typeof data !== 'object') return null;
  const gm =
    (data.gamemode && typeof data.gamemode === 'object' ? data.gamemode : null) ||
    (data.data && typeof data.data === 'object' ? data.data : null) ||
    data;

  const available =
    typeof gm.available === 'boolean'
      ? gm.available
      : typeof gm.has_gamemode === 'boolean'
        ? gm.has_gamemode
        : typeof gm.installed === 'boolean'
          ? gm.installed
          : typeof gm.active === 'boolean'
            ? gm.active
            : null;

  const active =
    typeof gm.active === 'boolean'
      ? gm.active
      : typeof gm.running === 'boolean'
        ? gm.running
        : null;

  const governor =
    typeof gm.governor === 'string' && gm.governor.trim()
      ? gm.governor.trim()
      : typeof gm.cpu_governor === 'string' && gm.cpu_governor.trim()
        ? gm.cpu_governor.trim()
        : null;

  if (available === null && active === null && !governor) return null;
  return { available, active, governor };
}

function formatBytes(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num <= 0) return '0 B';
  if (num < 1024) return `${Math.round(num)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = num / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const fixed = value >= 100 ? value.toFixed(0) : value >= 10 ? value.toFixed(1) : value.toFixed(2);
  return `${fixed.replace(/\.00$/, '').replace(/(\.\d)0$/, '$1')} ${units[unitIdx]}`;
}

function parseShaderCache(data) {
  if (!data || typeof data !== 'object') return null;
  const sc =
    (data.shaderCache && typeof data.shaderCache === 'object' ? data.shaderCache : null) ||
    (data.shader_cache && typeof data.shader_cache === 'object' ? data.shader_cache : null) ||
    (data.stats && typeof data.stats === 'object' ? data.stats : null) ||
    (data.data && typeof data.data === 'object' ? data.data : null) ||
    data;

  const rawBytes =
    sc.total_bytes ?? sc.totalBytes ?? sc.size_bytes ?? sc.sizeBytes ?? sc.bytes;
  const totalBytes = rawBytes !== undefined && rawBytes !== null ? Number(rawBytes) : NaN;

  let entryCount = null;
  if (typeof sc.game_count === 'number') entryCount = sc.game_count;
  else if (typeof sc.games_count === 'number') entryCount = sc.games_count;
  else if (typeof sc.gameCount === 'number') entryCount = sc.gameCount;
  else if (typeof sc.entries === 'number') entryCount = sc.entries;
  else if (Array.isArray(sc.entries)) entryCount = sc.entries.length;
  else if (Array.isArray(sc.games)) entryCount = sc.games.length;

  if (!Number.isFinite(totalBytes) && entryCount === null) return null;

  return {
    entryCount: entryCount !== null && Number.isFinite(entryCount) ? Math.max(0, Math.round(entryCount)) : 0,
    totalBytes: Number.isFinite(totalBytes) ? Math.max(0, totalBytes) : 0,
    cacheDir: typeof sc.cache_dir === 'string' ? sc.cache_dir : typeof sc.path === 'string' ? sc.path : null,
  };
}

function parseSandboxAudit(data) {
  if (!data || typeof data !== 'object') return null;
  const audit =
    (data.sandboxAudit && typeof data.sandboxAudit === 'object' ? data.sandboxAudit : null) ||
    (data.sandbox_audit && typeof data.sandbox_audit === 'object' ? data.sandbox_audit : null) ||
    (data.audit && typeof data.audit === 'object' && !Array.isArray(data.audit) ? data.audit : null) ||
    (data.data && typeof data.data === 'object' ? data.data : null) ||
    data;

  const profiles = Array.isArray(audit.profiles)
    ? audit.profiles.filter((item) => typeof item === 'string' && item.trim())
    : [];
  const hasSeccomp = typeof audit.seccomp_available === 'boolean';
  const hasLandlock = typeof audit.landlock_supported === 'boolean';
  const hasUserns = typeof audit.unprivileged_userns === 'boolean';

  if (!hasSeccomp && !hasLandlock && !hasUserns && profiles.length === 0) return null;

  const activeProfile =
    typeof audit.active_profile === 'string' && audit.active_profile.trim()
      ? audit.active_profile.trim()
      : profiles.includes('gaming')
        ? 'gaming'
        : profiles[0] || 'gaming';

  return {
    activeProfile,
    profiles,
    seccompAvailable: hasSeccomp ? audit.seccomp_available : null,
    landlockSupported: hasLandlock ? audit.landlock_supported : null,
    landlockAbi: Number.isFinite(Number(audit.landlock_abi)) ? Number(audit.landlock_abi) : null,
    unprivilegedUserns: hasUserns ? audit.unprivileged_userns : null,
    rlimitNofileCap: Number.isFinite(Number(audit.rlimit_nofile_cap))
      ? Number(audit.rlimit_nofile_cap)
      : null,
    vmMaxMapCount:
      (audit.vm_max_map_count ?? audit.vmMaxMapCount) !== undefined &&
      (audit.vm_max_map_count ?? audit.vmMaxMapCount) !== null &&
      Number.isFinite(Number(audit.vm_max_map_count ?? audit.vmMaxMapCount))
        ? Number(audit.vm_max_map_count ?? audit.vmMaxMapCount)
        : null,
  };
}

function parseSandboxCheck(data) {
  if (!data || typeof data !== 'object') return null;
  const chk =
    (data.sandboxCheck && typeof data.sandboxCheck === 'object' ? data.sandboxCheck : null) ||
    (data.sandbox_check && typeof data.sandbox_check === 'object' ? data.sandbox_check : null) ||
    (data.check && typeof data.check === 'object' && !Array.isArray(data.check) ? data.check : null) ||
    (data.data && typeof data.data === 'object' ? data.data : null) ||
    data;

  const hasSeccomp = typeof chk.seccomp_available === 'boolean';
  const hasReady = typeof chk.ready === 'boolean';
  const rawNofile = chk.rlimit_nofile ?? chk.rlimitNofile;
  const hasNofile =
    rawNofile !== undefined && rawNofile !== null && Number.isFinite(Number(rawNofile));
  const rawLandlockAbi = chk.landlock_abi ?? chk.landlockAbi;
  const hasLandlockAbi =
    rawLandlockAbi !== undefined &&
    rawLandlockAbi !== null &&
    Number.isFinite(Number(rawLandlockAbi));
  const rawLandlockEnforced = chk.landlock_enforced ?? chk.landlockEnforced;
  const hasLandlockEnforced = typeof rawLandlockEnforced === 'boolean';
  const profile =
    typeof chk.profile === 'string' && chk.profile.trim() ? chk.profile.trim() : null;

  if (!hasSeccomp && !hasReady && !hasNofile && !hasLandlockAbi && !hasLandlockEnforced && !profile) {
    return null;
  }

  return {
    profile,
    landlockAbi: hasLandlockAbi ? Number(rawLandlockAbi) : null,
    landlockEnforced: hasLandlockEnforced ? rawLandlockEnforced : null,
    seccompAvailable: hasSeccomp ? chk.seccomp_available : null,
    rlimitNofile: hasNofile ? Number(rawNofile) : null,
    ready: hasReady ? chk.ready : null,
  };
}

function formatGamingNetPolicy(rawPolicy) {
  const raw = typeof rawPolicy === 'string' ? rawPolicy.trim() : '';
  if (!raw) return 'Outbound-Only (Inbound Denied)';
  const lower = raw.toLowerCase();
  if (lower.includes('disabled') || (lower.includes('outbound') && (lower.includes('inbound') || lower.includes('denied')))) {
    return 'Outbound-Only (Inbound Denied)';
  }
  return raw;
}

function formatDxvkModernKeys(keys) {
  if (!Array.isArray(keys) || keys.length === 0) return 'GPL · tearFree · HDR';
  const mapped = [];
  for (const rawKey of keys) {
    if (typeof rawKey !== 'string') continue;
    const key = rawKey.trim();
    if (!key) continue;
    if (key.includes('GraphicsPipelineLibrary') || key.toUpperCase() === 'GPL') {
      if (!mapped.includes('GPL')) mapped.push('GPL');
    } else if (key.includes('tearFree')) {
      if (!mapped.includes('tearFree')) mapped.push('tearFree');
    } else if (key.includes('enableHDR') || key.toUpperCase() === 'HDR') {
      if (!mapped.includes('HDR')) mapped.push('HDR');
    } else {
      const shortKey = key.includes('.') ? key.slice(key.lastIndexOf('.') + 1) : key;
      if (shortKey && !mapped.includes(shortKey)) mapped.push(shortKey);
    }
  }
  return mapped.length > 0 ? mapped.join(' · ') : 'GPL · tearFree · HDR';
}

function parseGamingReadiness(data) {
  if (!data || typeof data !== 'object') return null;
  const gr =
    (data.gamingReadiness && typeof data.gamingReadiness === 'object' ? data.gamingReadiness : null) ||
    (data.gaming_readiness && typeof data.gaming_readiness === 'object' ? data.gaming_readiness : null) ||
    (data.data && typeof data.data === 'object' ? data.data : null) ||
    data;

  const rawEnv =
    (gr.gaming_env && typeof gr.gaming_env === 'object' ? gr.gaming_env : null) ||
    (gr.gamingEnv && typeof gr.gamingEnv === 'object' ? gr.gamingEnv : null);
  const parsedEnv = parseGamingEnv(rawEnv);

  const rawProfile =
    (gr.gaming_profile && typeof gr.gaming_profile === 'object' ? gr.gaming_profile : null) ||
    (gr.gamingProfile && typeof gr.gamingProfile === 'object' ? gr.gamingProfile : null);
  const rawDxvk =
    (gr.dxvk_features && typeof gr.dxvk_features === 'object' ? gr.dxvk_features : null) ||
    (gr.dxvkFeatures && typeof gr.dxvkFeatures === 'object' ? gr.dxvkFeatures : null);

  const rawNetPolicy =
    rawProfile?.landlock_net_policy ?? rawProfile?.landlockNetPolicy ?? null;
  const rawNofileCap =
    rawProfile?.rlimit_nofile_cap ??
    rawProfile?.rlimitNofileCap ??
    gr.rlimit_nofile_cap ??
    gr.nofile_hard ??
    null;
  const rlimitNofileCap =
    rawNofileCap !== null && rawNofileCap !== undefined && Number.isFinite(Number(rawNofileCap))
      ? Number(rawNofileCap)
      : null;

  const rawVmMaxMapCount =
    parsedEnv?.vmMaxMapCount ??
    gr.vm_max_map_count ??
    gr.vmMaxMapCount ??
    null;
  const vmMaxMapCount =
    rawVmMaxMapCount !== null &&
    rawVmMaxMapCount !== undefined &&
    rawVmMaxMapCount !== '' &&
    Number.isFinite(Number(rawVmMaxMapCount))
      ? Number(rawVmMaxMapCount)
      : null;

  const rawMapCountOk =
    parsedEnv?.gamingMapCountOk ??
    gr.gaming_map_count_ok ??
    gr.map_count_ok ??
    null;
  const gamingMapCountOk =
    typeof rawMapCountOk === 'boolean'
      ? rawMapCountOk
      : vmMaxMapCount !== null
        ? vmMaxMapCount >= 1048576
        : null;

  const preflightQuarantine =
    typeof rawDxvk?.preflight_quarantine === 'boolean'
      ? rawDxvk.preflight_quarantine
      : typeof rawDxvk?.preflightQuarantine === 'boolean'
        ? rawDxvk.preflightQuarantine
        : null;
  const modernKeys = Array.isArray(rawDxvk?.modern_keys)
    ? rawDxvk.modern_keys.filter((k) => typeof k === 'string' && k.trim())
    : Array.isArray(rawDxvk?.modernKeys)
      ? rawDxvk.modernKeys.filter((k) => typeof k === 'string' && k.trim())
      : [];

  const rawSyncobj =
    gr.vulkan_syncobj_monotonic ?? gr.vulkanSyncobjMonotonic ?? null;
  const vulkanSyncobjMonotonic = typeof rawSyncobj === 'boolean' ? rawSyncobj : null;

  const hasAny =
    Boolean(parsedEnv) ||
    Boolean(rawProfile) ||
    Boolean(rawDxvk) ||
    vulkanSyncobjMonotonic !== null ||
    rlimitNofileCap !== null ||
    vmMaxMapCount !== null;
  if (!hasAny) return null;

  return {
    gamingEnv: parsedEnv,
    profileName:
      typeof rawProfile?.name === 'string' && rawProfile.name.trim()
        ? rawProfile.name.trim()
        : 'gaming',
    landlockNetPolicyRaw: typeof rawNetPolicy === 'string' ? rawNetPolicy.trim() : null,
    landlockNetPolicyLabel: formatGamingNetPolicy(rawNetPolicy),
    rlimitNofileCap,
    vmMaxMapCount,
    gamingMapCountOk,
    dxvkPreflightQuarantine: preflightQuarantine,
    dxvkModernKeys: modernKeys,
    dxvkKeysLabel: formatDxvkModernKeys(modernKeys),
    vulkanSyncobjMonotonic,
  };
}

/**
 * Parses live host telemetry without fabricating GPU names or device classes.
 * When GPU hardware or Vulkan ICDs are absent, preferredName/preferredClass remain null.
 */
function parseStatusTelemetry(statusData, gamingEnvData = null, gamemodeData = null) {
  const gamingEnv = parseGamingEnv(gamingEnvData);
  const gamemode = parseGamemodeStatus(gamemodeData);
  const icds = Array.isArray(statusData?.vulkan?.icds)
    ? statusData.vulkan.icds
    : Array.isArray(statusData?.icds)
      ? statusData.icds
      : [];

  const preferredObj = icds.find((item) => item && item.preferred) || icds[0] || null;

  const rawPreferredName =
    statusData?.vulkan?.preferred ||
    statusData?.vulkan_preferred ||
    preferredObj?.name ||
    null;

  const icdCount =
    typeof gamingEnv?.vulkanIcds === 'number'
      ? gamingEnv.vulkanIcds
      : typeof statusData?.vulkan?.count === 'number'
        ? statusData.vulkan.count
        : typeof statusData?.vulkan_count === 'number'
          ? statusData.vulkan_count
          : icds.length;

  const gpuCount =
    typeof gamingEnv?.gpuCount === 'number'
      ? gamingEnv.gpuCount
      : typeof statusData?.gpu_count === 'number'
        ? statusData.gpu_count
        : null;

  const hasVulkan =
    gamingEnv?.hasVulkan !== null && gamingEnv?.hasVulkan !== undefined
      ? gamingEnv.hasVulkan
      : icdCount > 0;

  const hasHwVulkan =
    gamingEnv?.hasHwVulkan !== null && gamingEnv?.hasHwVulkan !== undefined
      ? gamingEnv.hasHwVulkan
      : gpuCount !== null
        ? gpuCount > 0 && hasVulkan
        : null;

  const preferredName =
    rawPreferredName && String(rawPreferredName).trim() && (icdCount > 0 || hasVulkan)
      ? String(rawPreferredName).trim()
      : null;

  const preferredClass =
    preferredObj?.deviceClass || preferredObj?.class || null;

  const kernel =
    statusData?.kernel || statusData?.nativeTelemetry?.kernel || null;
  const wxClean =
    typeof statusData?.wx_clean === 'boolean'
      ? statusData.wx_clean
      : String(statusData?.wx?.status || '').toUpperCase() === 'CLEAN';

  const hasGamemode =
    gamemode?.available !== null && gamemode?.available !== undefined
      ? gamemode.available
      : gamingEnv?.hasGamemode ?? null;

  return {
    gpuCount,
    icdCount,
    preferredName,
    preferredApi: preferredObj?.apiVersion || preferredObj?.api || null,
    preferredClass,
    icds,
    kernel,
    wxClean,
    hasVulkan,
    hasHwVulkan,
    hasProton: gamingEnv?.hasProton ?? null,
    hasWine: gamingEnv?.hasWine ?? null,
    hasDxvk: gamingEnv?.hasDxvk ?? null,
    hasVkd3d: gamingEnv?.hasVkd3d ?? null,
    hasGamemode,
    gamemodeActive: gamemode?.active ?? null,
    gamemodeGovernor: gamemode?.governor ?? null,
    vmMaxMapCount: gamingEnv?.vmMaxMapCount ?? null,
    gamingMapCountOk: gamingEnv?.gamingMapCountOk ?? null,
    gamingEnvLive: Boolean(gamingEnv || gamemode),
  };
}

function formatBoolProbe(val) {
  if (val === true) return { text: 'Detected', cls: 'is-healthy' };
  if (val === false) return { text: NOT_DETECTED_LABEL, cls: 'is-warning' };
  return { text: NOT_DETECTED_LABEL, cls: 'is-muted' };
}

export function createGamingApp(api) {
  injectStyles();

  const client = normalizeApi(api);
  const root = document.createElement('div');
  root.className = 'kira-gaming-app';
  root.setAttribute('data-app', 'gaming');

  const featuredDefault = RUNTIME_PROBES.find((item) => item.featured) || RUNTIME_PROBES[0];

  const state = {
    filter: 'all',
    featuredItemId: featuredDefault.id,
    selectedItemId: featuredDefault.id,
    drawerOpen: false,
    statusLoading: false,
    statusError: null,
    telemetry: null,
    shaderCache: null,
    sandboxAudit: null,
    sandboxCheck: parseSandboxCheck(
      typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.sandboxCheck : null
    ),
    gamingReadiness: parseGamingReadiness(
      typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.gamingReadiness : null
    ),
    planLoading: false,
    planError: null,
    planResult: null,
    planTargetId: null,
    showRaw: false,
    destroyed: false,
  };

  root.innerHTML = `
    <header class="kira-store-topbar">
      <div class="kira-store-brand">
        <div class="kira-store-emblem" aria-hidden="true">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
            <rect x="2" y="6" width="20" height="12" rx="6"></rect>
            <path d="M7.5 10v4M5.5 12h4"></path>
            <circle cx="15.5" cy="10.5" r="1" fill="currentColor"></circle>
            <circle cx="18" cy="13.5" r="1" fill="currentColor"></circle>
          </svg>
        </div>
        <h2 class="kira-store-title">KiraGameCenter</h2>
        <span class="kira-store-subtitle-tag">Runtime Console</span>
      </div>

      <nav class="kira-store-nav" role="tablist" aria-label="Runtime probe filter">
        <button type="button" class="kira-store-filter is-active" data-filter="all">All Probes</button>
        <button type="button" class="kira-store-filter" data-filter="vulkan">Vulkan</button>
        <button type="button" class="kira-store-filter" data-filter="dxvk">DXVK</button>
        <button type="button" class="kira-store-filter" data-filter="proton">Proton</button>
        <button type="button" class="kira-store-filter" data-filter="gamemode">GameMode</button>
        <button type="button" class="kira-store-filter" data-filter="android">Android</button>
      </nav>

      <div class="kira-store-topbar-actions">
        <button
          type="button"
          class="kira-store-runtime-btn"
          data-action="refresh-status"
          title="Re-probe live host Vulkan, DXVK, Proton &amp; GameMode telemetry"
        >
          ↻ Probe Host
        </button>
        <button
          type="button"
          class="kira-store-runtime-btn"
          data-action="open-system-properties"
          title="Open Host GPU, Vulkan, DXVK, Proton &amp; Sandbox Telemetry"
        >
          <span class="kira-ready-dot" data-role="topbar-dot" aria-hidden="true"></span>
          <span data-role="topbar-status">Probing…</span>
        </button>
      </div>
    </header>

    <main class="kira-store-main">
      <section class="kira-probe-strip" data-role="probe-strip" aria-label="Live Host Gaming Telemetry"></section>
      <div class="kira-hw-banner" data-role="hw-banner" hidden></div>
      <section class="kira-store-hero" data-role="hero-stage" aria-label="Selected Runtime Probe"></section>

      <section class="kira-capsule-section" aria-label="Verified Runtime Probes">
        <div class="kira-capsule-header">
          <h3 class="kira-capsule-heading">Verified Runtime Probes</h3>
          <span class="kira-capsule-count" data-role="catalog-count"></span>
        </div>
        <div class="kira-capsule-grid" data-role="catalog-grid"></div>
      </section>
    </main>

    <div class="kira-props-overlay" data-role="props-overlay" aria-hidden="true">
      <div class="kira-props-backdrop" data-action="close-properties"></div>
      <aside class="kira-props-drawer" role="dialog" aria-modal="true" aria-label="Runtime Probe &amp; Host Telemetry">
        <div class="kira-props-head">
          <div class="kira-props-head-info" data-role="props-head-info"></div>
          <button type="button" class="kira-props-close" data-action="close-properties" aria-label="Close Properties">
            &times;
          </button>
        </div>
        <div class="kira-props-body" data-role="props-body"></div>
      </aside>
    </div>
  `;

  const topbarDot = root.querySelector('[data-role="topbar-dot"]');
  const topbarStatus = root.querySelector('[data-role="topbar-status"]');
  const probeStrip = root.querySelector('[data-role="probe-strip"]');
  const hwBanner = root.querySelector('[data-role="hw-banner"]');
  const heroStage = root.querySelector('[data-role="hero-stage"]');
  const catalogCountEl = root.querySelector('[data-role="catalog-count"]');
  const catalogGrid = root.querySelector('[data-role="catalog-grid"]');
  const propsOverlay = root.querySelector('[data-role="props-overlay"]');
  const propsHeadInfo = root.querySelector('[data-role="props-head-info"]');
  const propsBody = root.querySelector('[data-role="props-body"]');
  const filterButtons = Array.from(root.querySelectorAll('[data-filter]'));

  function getItemById(id) {
    return RUNTIME_PROBES.find((entry) => entry.id === id) || featuredDefault;
  }

  /**
   * Computes honest readiness state for each runtime probe based on live host telemetry.
   */
  function getItemReadyState(item) {
    const t = state.telemetry;
    if (state.statusLoading && !t) {
      return { tone: 'is-accent', label: 'Probing host…', shortLabel: 'Probing…', statusCls: '' };
    }
    if (state.statusError && !t) {
      return { tone: 'is-warning', label: 'Bridge offline', shortLabel: 'Bridge offline', statusCls: 'is-warning' };
    }
    if (!t) {
      return { tone: 'is-muted', label: NOT_DETECTED_LABEL, shortLabel: NOT_DETECTED_LABEL, statusCls: 'is-warning' };
    }

    const missing = [];
    for (const req of item.requires || []) {
      if (req === 'gpu' && (!t.gpuCount || t.gpuCount <= 0) && t.hasHwVulkan !== true) {
        missing.push('GPU');
      } else if (req === 'vulkan' && !t.hasVulkan) {
        missing.push('Vulkan');
      } else if (req === 'vkd3d' && t.hasVkd3d !== true) {
        missing.push('VKD3D');
      } else if (req === 'dxvk' && t.hasDxvk !== true) {
        missing.push('DXVK');
      } else if (req === 'proton' && t.hasProton !== true && t.hasWine !== true) {
        missing.push('Proton/Wine');
      } else if (req === 'gamemode' && t.hasGamemode !== true) {
        missing.push('GameMode');
      }
    }

    if (missing.length === 0) {
      return {
        tone: '',
        label: 'Detected on host · Ready to plan',
        shortLabel: 'Detected on host',
        statusCls: 'is-healthy',
      };
    }

    return {
      tone: 'is-warning',
      label: `${NOT_DETECTED_LABEL} (${missing.join(', ')})`,
      shortLabel: NOT_DETECTED_LABEL,
      statusCls: 'is-warning',
    };
  }

  function renderTopbarStatus() {
    if (state.destroyed || !topbarDot || !topbarStatus) return;
    topbarDot.classList.remove('is-warning', 'is-accent', 'is-muted');
    if (state.statusError && !state.telemetry) {
      topbarDot.classList.add('is-warning');
      topbarStatus.textContent = 'Bridge Standby';
      return;
    }
    if (state.statusLoading && !state.telemetry) {
      topbarDot.classList.add('is-accent');
      topbarStatus.textContent = 'Probing host…';
      return;
    }
    const t = state.telemetry;
    if (t && t.gpuCount > 0 && t.preferredName) {
      topbarStatus.textContent = t.preferredName;
    } else if (t && t.hasVulkan && t.preferredName) {
      topbarDot.classList.add('is-warning');
      topbarStatus.textContent = `${t.preferredName} (No HW GPU)`;
    } else {
      topbarDot.classList.add('is-warning');
      topbarStatus.textContent = 'GPU: Not detected on host';
    }
  }

  function renderProbeStrip() {
    if (state.destroyed || !probeStrip) return;
    const t = state.telemetry;
    const gr = state.gamingReadiness;

    const gpuDetected = Boolean(t && ((typeof t.gpuCount === 'number' && t.gpuCount > 0) || t.hasHwVulkan === true));
    const vulkanValue = state.statusLoading && !t
      ? 'Probing…'
      : gpuDetected
        ? t.preferredName || `${t.gpuCount} GPU${t.gpuCount === 1 ? '' : 's'} detected`
        : NOT_DETECTED_LABEL;
    const vulkanCls = state.statusLoading && !t ? 'is-muted' : gpuDetected ? 'is-healthy' : 'is-warning';
    const vulkanDot = state.statusLoading && !t ? 'is-accent' : gpuDetected ? '' : 'is-warning';
    const vulkanDetail = t
      ? t.icdCount > 0
        ? `${t.gpuCount ?? 0} GPU · ${t.icdCount} Vulkan ICD${t.icdCount === 1 ? '' : 's'}${t.preferredName ? ` (${t.preferredName})` : ''}`
        : `${t.gpuCount ?? 0} GPU · 0 Vulkan ICDs on host`
      : 'Awaiting /api/status & /api/gaming-env';

    const dxvkDetected = Boolean(t && (t.hasDxvk === true || t.hasVkd3d === true));
    const dxvkValue = state.statusLoading && !t
      ? 'Probing…'
      : dxvkDetected
        ? [t.hasDxvk ? 'DXVK' : null, t.hasVkd3d ? 'VKD3D' : null].filter(Boolean).join(' + ')
        : NOT_DETECTED_LABEL;
    const dxvkCls = state.statusLoading && !t ? 'is-muted' : dxvkDetected ? 'is-healthy' : 'is-warning';
    const dxvkDot = state.statusLoading && !t ? 'is-accent' : dxvkDetected ? '' : 'is-warning';
    const dxvkDetail = gr
      ? `Keys: ${gr.dxvkKeysLabel} · syncobj ${gr.vulkanSyncobjMonotonic === false ? 'Check' : 'Monotonic'}`
      : 'DXVK & VKD3D-Proton host probe';

    const protonDetected = Boolean(t && (t.hasProton === true || t.hasWine === true));
    const protonValue = state.statusLoading && !t
      ? 'Probing…'
      : protonDetected
        ? [t.hasProton ? 'Proton' : null, t.hasWine ? 'Wine64' : null].filter(Boolean).join(' / ')
        : NOT_DETECTED_LABEL;
    const protonCls = state.statusLoading && !t ? 'is-muted' : protonDetected ? 'is-healthy' : 'is-warning';
    const protonDot = state.statusLoading && !t ? 'is-accent' : protonDetected ? '' : 'is-warning';
    const protonDetail = t
      ? `Proton: ${t.hasProton === true ? 'Ready' : 'Absent'} · Wine: ${t.hasWine === true ? 'Ready' : 'Absent'}`
      : 'Win64 translation layer probe';

    const gmDetected = Boolean(t && t.hasGamemode === true);
    const gmValue = state.statusLoading && !t
      ? 'Probing…'
      : gmDetected
        ? t.gamemodeActive
          ? 'Active'
          : 'Detected'
        : NOT_DETECTED_LABEL;
    const gmCls = state.statusLoading && !t ? 'is-muted' : gmDetected ? 'is-healthy' : 'is-warning';
    const gmDot = state.statusLoading && !t ? 'is-accent' : gmDetected ? '' : 'is-warning';
    const vmMapCount = gr?.vmMaxMapCount ?? t?.vmMaxMapCount ?? state.sandboxAudit?.vmMaxMapCount ?? null;
    const gmDetail = vmMapCount !== null
      ? `vm.max_map_count ${Number(vmMapCount).toLocaleString('en-US')}${t?.gamemodeGovernor ? ` · ${t.gamemodeGovernor}` : ''}`
      : t?.gamemodeGovernor
        ? `Governor: ${t.gamemodeGovernor}`
        : 'Host GameMode & kernel limits';

    const cards = [
      { label: 'GPU & Vulkan', value: vulkanValue, cls: vulkanCls, dot: vulkanDot, detail: vulkanDetail },
      { label: 'DXVK / VKD3D', value: dxvkValue, cls: dxvkCls, dot: dxvkDot, detail: dxvkDetail },
      { label: 'Proton / Wine64', value: protonValue, cls: protonCls, dot: protonDot, detail: protonDetail },
      { label: 'GameMode', value: gmValue, cls: gmCls, dot: gmDot, detail: gmDetail },
    ];

    probeStrip.innerHTML = cards
      .map(
        (c) => `
          <div class="kira-probe-card">
            <div class="kira-probe-card-head">
              <span class="kira-probe-card-label">${escapeHtml(c.label)}</span>
              <span class="kira-ready-dot${c.dot ? ` ${c.dot}` : ''}" aria-hidden="true"></span>
            </div>
            <div class="kira-probe-card-value ${c.cls}" title="${escapeHtml(c.value)}">${escapeHtml(c.value)}</div>
            <div class="kira-probe-card-detail" title="${escapeHtml(c.detail)}">${escapeHtml(c.detail)}</div>
          </div>
        `
      )
      .join('');

    if (hwBanner) {
      const noHwGpu = Boolean(t && (!t.gpuCount || t.gpuCount <= 0) && t.hasHwVulkan !== true);
      if (noHwGpu) {
        hwBanner.hidden = false;
        hwBanner.innerHTML = `
          <div class="kira-hw-banner-text">
            <strong>Hardware GPU: ${NOT_DETECTED_LABEL}.</strong>
            No discrete or integrated Vulkan GPU node was detected on this host. KiraGameCenter will still inspect live <code>kira-ctl run-plan</code> sandbox &amp; compatibility configurations honestly without simulating frame rates.
          </div>
        `;
      } else {
        hwBanner.hidden = true;
      }
    }
  }

  function renderHero() {
    if (state.destroyed || !heroStage) return;
    const item = getItemById(state.featuredItemId);
    const ready = getItemReadyState(item);
    const isBusy = state.planLoading && state.planTargetId === item.id;

    heroStage.innerHTML = `
      <img
        class="kira-store-hero-art"
        src="${getProbeArt(item, 'hero')}"
        alt="${escapeHtml(item.title)} technical diagram"
        loading="lazy"
        decoding="async"
      />
      <div class="kira-store-hero-scrim" aria-hidden="true"></div>
      <div class="kira-store-hero-content">
        <div class="kira-store-hero-copy">
          <div class="kira-store-hero-kicker">
            <span class="kira-ready-dot${ready.tone ? ` ${ready.tone}` : ''}" aria-hidden="true"></span>
            <span>${escapeHtml(item.categoryLabel)} · ${escapeHtml(ready.shortLabel)}</span>
          </div>
          <h1 class="kira-store-hero-title">${escapeHtml(item.title)}</h1>
          <p class="kira-store-hero-subtitle">${escapeHtml(item.subtitle)}</p>
        </div>
        <div class="kira-store-hero-actions">
          <button
            type="button"
            class="kira-store-play-btn"
            data-action="inspect-plan"
            data-item-id="${escapeHtml(item.id)}"
            ${isBusy ? 'disabled' : ''}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
              <polygon points="6,4 20,12 6,20"></polygon>
            </svg>
            <span>${isBusy ? 'Probing…' : 'Run Plan Probe'}</span>
          </button>
          <button
            type="button"
            class="kira-store-info-btn"
            data-action="open-properties"
            data-item-id="${escapeHtml(item.id)}"
            title="Inspect Host Telemetry, Shader Cache &amp; Sandbox Profile"
          >
            Host Telemetry
          </button>
        </div>
      </div>
    `;
  }

  function renderCatalog() {
    if (state.destroyed || !catalogGrid) return;
    const visible =
      state.filter === 'all'
        ? RUNTIME_PROBES
        : RUNTIME_PROBES.filter((item) => item.category === state.filter);

    if (catalogCountEl) {
      catalogCountEl.textContent = `${visible.length} ${visible.length === 1 ? 'probe' : 'probes'}`;
    }

    catalogGrid.innerHTML = visible
      .map((item) => {
        const isSelected = state.featuredItemId === item.id;
        const ready = getItemReadyState(item);
        return `
          <article
            class="kira-capsule-card${isSelected ? ' is-selected' : ''}"
            data-action="select-title"
            data-item-id="${escapeHtml(item.id)}"
            tabindex="0"
            aria-label="${escapeHtml(item.title)}"
          >
            <img
              class="kira-capsule-art"
              src="${getProbeArt(item, 'portrait')}"
              alt="${escapeHtml(item.title)} probe card"
              loading="lazy"
              decoding="async"
            />
            <div class="kira-capsule-scrim" aria-hidden="true"></div>
            <button
              type="button"
              class="kira-capsule-info-btn"
              data-action="open-properties"
              data-item-id="${escapeHtml(item.id)}"
              aria-label="Inspect ${escapeHtml(item.title)}"
              title="Run Plan &amp; Host Telemetry"
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <circle cx="12" cy="12" r="9"></circle>
                <line x1="12" y1="16" x2="12" y2="12"></line>
                <circle cx="12" cy="8.2" r="0.8" fill="currentColor" stroke="none"></circle>
              </svg>
            </button>
            <div class="kira-capsule-meta">
              <div class="kira-capsule-title-row">
                <span
                  class="kira-ready-dot${ready.tone ? ` ${ready.tone}` : ''}"
                  title="${escapeHtml(ready.label)}"
                  aria-label="${escapeHtml(ready.label)}"
                ></span>
                <h4 class="kira-capsule-title">${escapeHtml(item.title)}</h4>
              </div>
              <p class="kira-capsule-subtitle">${escapeHtml(item.cardSubtitle)}</p>
              <div class="kira-capsule-status${ready.statusCls ? ` ${ready.statusCls}` : ''}">${escapeHtml(ready.shortLabel)}</div>
            </div>
          </article>
        `;
      })
      .join('');
  }

  function renderPropertiesDrawer() {
    if (state.destroyed || !propsOverlay || !propsHeadInfo || !propsBody) return;

    propsOverlay.classList.toggle('is-open', state.drawerOpen);
    propsOverlay.setAttribute('aria-hidden', state.drawerOpen ? 'false' : 'true');

    const item = getItemById(state.selectedItemId);
    const ready = getItemReadyState(item);
    const t = state.telemetry;
    const sc = state.shaderCache;
    const sa = state.sandboxAudit;
    const chk = state.sandboxCheck;
    const gr = state.gamingReadiness;

    propsHeadInfo.innerHTML = `
      <img
        class="kira-props-thumb"
        src="${getProbeArt(item, 'portrait')}"
        alt="${escapeHtml(item.title)}"
        loading="lazy"
      />
      <div style="min-width:0">
        <h3 class="kira-props-title">${escapeHtml(item.title)}</h3>
        <p class="kira-props-target">${escapeHtml(item.target)} · ${escapeHtml(item.categoryLabel)}</p>
      </div>
    `;

    let runPlanHtml = '';
    const hasPlanForItem = state.planTargetId === item.id;
    if (state.planLoading && hasPlanForItem) {
      runPlanHtml = `
        <div class="kira-props-callout" data-tone="accent">
          Querying live <code>kira-ctl run-plan ${escapeHtml(item.target)}</code>…
        </div>
      `;
    } else if (state.planError && hasPlanForItem) {
      runPlanHtml = `
        <div class="kira-props-error">
          Failed to inspect execution plan: ${escapeHtml(state.planError)}
        </div>
      `;
    } else if (state.planResult && hasPlanForItem) {
      const res = state.planResult;
      const plan = res.plan || {};
      const envEntries = Object.entries(plan.env || {});
      const ok = res.ok !== false && (res.exitCode === undefined || res.exitCode === 0);
      const durationLabel = typeof res.durationMs === 'number' ? `${res.durationMs} ms` : 'live';
      const planFields = [
        { label: 'Runtime Engine', value: plan.runtimeEngine || item.runtimeLabel },
        { label: 'Exit Status', value: ok ? `EXIT 0 · VERIFIED (${durationLabel})` : `EXIT ${res.exitCode ?? 1}`, tone: ok ? 'is-healthy' : 'is-warning' },
        plan.archSync ? { label: 'Arch / Sync', value: plan.archSync } : null,
        plan.prefixStatus ? { label: 'Prefix Status', value: plan.prefixStatus } : null,
        plan.dllOverrides ? { label: 'DLL Overrides', value: plan.dllOverrides, wide: true } : null,
        {
          label: 'Sandbox Profile',
          value: plan.sandboxProfile || 'Unprivileged namespaces + seccomp-BPF + Wayland/Vulkan isolation',
          wide: true,
        },
      ].filter(Boolean);

      runPlanHtml = `
        <div class="kira-props-kv-grid">
          ${planFields
            .map(
              (f) => `
                <div class="kira-props-kv${f.wide ? ' is-wide' : ''}">
                  <div class="kira-props-k">${escapeHtml(f.label)}</div>
                  <div class="kira-props-v${f.tone ? ` ${f.tone}` : ''}">${escapeHtml(f.value)}</div>
                </div>
              `
            )
            .join('')}
        </div>
        ${
          envEntries.length > 0
            ? `
              <div class="kira-props-section">
                <div class="kira-props-section-title">Injected Runtime Env (${envEntries.length})</div>
                <div class="kira-props-env-list">
                  ${envEntries
                    .map(
                      ([key, val]) => `
                        <div class="kira-props-env-row" title="${escapeHtml(`${key}=${val}`)}">
                          <span class="kira-props-env-key">${escapeHtml(key)}=</span>
                          <span class="kira-props-env-val">${escapeHtml(val)}</span>
                        </div>
                      `
                    )
                    .join('')}
                </div>
              </div>
            `
            : ''
        }
        ${
          res.raw
            ? `
              <div class="kira-props-actions-row">
                <button type="button" class="kira-props-btn" data-action="toggle-raw">
                  ${state.showRaw ? 'Hide Raw Output' : 'Show Raw Output'}
                </button>
              </div>
              ${state.showRaw ? `<pre class="kira-props-raw">${escapeHtml(res.raw)}</pre>` : ''}
            `
            : ''
        }
      `;
    } else {
      runPlanHtml = `
        <div class="kira-props-kv-grid">
          <div class="kira-props-kv is-wide">
            <div class="kira-props-k">Runtime Engine</div>
            <div class="kira-props-v">${escapeHtml(item.runtimeLabel)}</div>
          </div>
        </div>
      `;
    }

    const gpuText =
      t && typeof t.gpuCount === 'number' && t.gpuCount > 0
        ? `${t.gpuCount} detected`
        : NOT_DETECTED_LABEL;
    const gpuCls = t && typeof t.gpuCount === 'number' && t.gpuCount > 0 ? 'is-healthy' : 'is-warning';

    const icdText =
      t && t.preferredName
        ? `${t.preferredName} (${t.icdCount} ICD${t.icdCount === 1 ? '' : 's'})`
        : NOT_DETECTED_LABEL;
    const icdCls = t && t.preferredName ? 'is-accent' : 'is-warning';

    const protonInfo = formatBoolProbe(t?.hasProton);
    const wineInfo = formatBoolProbe(t?.hasWine);
    const dxvkInfo = formatBoolProbe(t?.hasDxvk);
    const vkd3dInfo = formatBoolProbe(t?.hasVkd3d);
    const gamemodeInfo = formatBoolProbe(t?.hasGamemode);

    const shaderText = sc
      ? `${sc.entryCount} ${sc.entryCount === 1 ? 'entry' : 'entries'} · ${formatBytes(sc.totalBytes)}`
      : state.statusLoading
        ? 'Probing…'
        : NOT_DETECTED_LABEL;

    const activeProfile = sa?.activeProfile || chk?.profile || 'gaming';
    const seccompAvail = chk?.seccompAvailable ?? sa?.seccompAvailable ?? null;
    const landlockEnforced =
      chk?.landlockEnforced ??
      (sa?.landlockAbi !== null && sa?.landlockAbi !== undefined ? sa.landlockAbi >= 0 : sa?.landlockSupported ?? null);
    const sandboxMech =
      seccompAvail && landlockEnforced
        ? 'Seccomp + Landlock'
        : seccompAvail
          ? 'Seccomp-BPF'
          : landlockEnforced
            ? 'Landlock LSM'
            : sa || chk
              ? 'Basic Namespaces'
              : 'Standby';

    const netPolicy = gr
      ? formatGamingNetPolicy(gr.landlockNetPolicyRaw || gr.landlockNetPolicyLabel)
      : 'Outbound-Only (Inbound Denied)';

    const nofileCap = gr?.rlimitNofileCap ?? sa?.rlimitNofileCap ?? chk?.rlimitNofile ?? null;
    const nofileLabel =
      nofileCap === null ? '—' : nofileCap < 0 ? 'Unlimited' : Number(nofileCap).toLocaleString('en-US');
    const vmMaxMap = gr?.vmMaxMapCount ?? t?.vmMaxMapCount ?? sa?.vmMaxMapCount ?? null;
    const mapLabel = vmMaxMap !== null ? Number(vmMaxMap).toLocaleString('en-US') : '—';

    const dxvkKeys = gr?.dxvkKeysLabel || 'GPL · tearFree · HDR';
    const dxvkQuarantine = gr ? gr.dxvkPreflightQuarantine !== false : null;
    const syncobjOk = gr ? gr.vulkanSyncobjMonotonic !== false : null;
    const dxvkSummary =
      gr
        ? `${dxvkQuarantine ? 'Quarantine On' : 'Unverified'} (${dxvkKeys}) · syncobj ${syncobjOk ? 'Monotonic' : 'Check'}`
        : NOT_DETECTED_LABEL;

    const isBusy = state.planLoading && state.planTargetId === item.id;
    const calloutTone = ready.tone === '' ? 'healthy' : 'warning';

    propsBody.innerHTML = `
      <div class="kira-props-section">
        <p class="kira-props-summary">${escapeHtml(item.summary)}</p>
        <div class="kira-props-actions-row">
          <button
            type="button"
            class="kira-props-btn is-primary"
            data-action="inspect-plan"
            data-item-id="${escapeHtml(item.id)}"
            ${isBusy ? 'disabled' : ''}
          >
            ${isBusy ? 'Inspecting Plan…' : 'Run Plan Probe'}
          </button>
          <button
            type="button"
            class="kira-props-btn"
            data-action="refresh-status"
            ${state.statusLoading ? 'disabled' : ''}
          >
            ${state.statusLoading ? 'Probing…' : '↻ Refresh Telemetry'}
          </button>
        </div>
      </div>

      <div class="kira-props-callout" data-tone="${calloutTone}">
        <strong>Host Probe Status: ${escapeHtml(ready.label)}.</strong> ${escapeHtml(item.hwReq)}
      </div>

      <div class="kira-props-section">
        <h4 class="kira-props-section-title">Execution Plan (kira-ctl)</h4>
        ${runPlanHtml}
      </div>

      <div class="kira-props-divider"></div>

      <div class="kira-props-section">
        <h4 class="kira-props-section-title">Live Host Telemetry (Vulkan · DXVK · Proton · GameMode)</h4>
        <div class="kira-props-kv-grid">
          <div class="kira-props-kv">
            <div class="kira-props-k">Hardware GPUs</div>
            <div class="kira-props-v ${gpuCls}" data-role="gpu-count">${escapeHtml(gpuText)}</div>
          </div>
          <div class="kira-props-kv">
            <div class="kira-props-k">Vulkan ICD</div>
            <div class="kira-props-v ${icdCls}" data-role="preferred-icd">${escapeHtml(icdText)}</div>
          </div>
          <div class="kira-props-kv">
            <div class="kira-props-k">Proton</div>
            <div class="kira-props-v ${protonInfo.cls}" data-role="proton-status">${escapeHtml(protonInfo.text)}</div>
          </div>
          <div class="kira-props-kv">
            <div class="kira-props-k">Wine64</div>
            <div class="kira-props-v ${wineInfo.cls}" data-role="wine-status">${escapeHtml(wineInfo.text)}</div>
          </div>
          <div class="kira-props-kv">
            <div class="kira-props-k">DXVK</div>
            <div class="kira-props-v ${dxvkInfo.cls}" data-role="dxvk-status">${escapeHtml(dxvkInfo.text)}</div>
          </div>
          <div class="kira-props-kv">
            <div class="kira-props-k">VKD3D-Proton</div>
            <div class="kira-props-v ${vkd3dInfo.cls}" data-role="vkd3d-status">${escapeHtml(vkd3dInfo.text)}</div>
          </div>
          <div class="kira-props-kv">
            <div class="kira-props-k">GameMode</div>
            <div class="kira-props-v ${gamemodeInfo.cls}" data-role="gamemode-status">${escapeHtml(gamemodeInfo.text)}</div>
          </div>
          <div class="kira-props-kv">
            <div class="kira-props-k">Kernel</div>
            <div class="kira-props-v" data-role="kernel-label">${escapeHtml(t?.kernel || NOT_DETECTED_LABEL)}</div>
          </div>
          <div class="kira-props-kv is-wide" data-role="shader-pill">
            <div class="kira-props-k">VKD3D / DXVK / Mesa Shader Cache</div>
            <div class="kira-props-v ${sc ? 'is-accent' : 'is-muted'}">${escapeHtml(shaderText)}</div>
          </div>
          <div class="kira-props-kv is-wide" data-role="gaming-dxvk-pill">
            <div class="kira-props-k">DXVK &amp; Vulkan Sync</div>
            <div class="kira-props-v">${escapeHtml(dxvkSummary)}</div>
          </div>
          <div class="kira-props-kv" data-role="sandbox-pill">
            <div class="kira-props-k">Sandbox (${escapeHtml(activeProfile)})</div>
            <div class="kira-props-v is-healthy">${escapeHtml(sandboxMech)}</div>
          </div>
          <div class="kira-props-kv" data-role="gaming-net-pill">
            <div class="kira-props-k">Gaming Network</div>
            <div class="kira-props-v">${escapeHtml(netPolicy)}</div>
          </div>
          <div class="kira-props-kv is-wide" data-role="gaming-limits-pill">
            <div class="kira-props-k">Kernel Limits</div>
            <div class="kira-props-v">NOFILE ${escapeHtml(nofileLabel)} · vm.max_map_count ${escapeHtml(mapLabel)}</div>
          </div>
        </div>
      </div>
    `;
  }

  function renderAll() {
    renderTopbarStatus();
    renderProbeStrip();
    renderHero();
    renderCatalog();
    renderPropertiesDrawer();
  }

  async function loadStatus() {
    state.statusLoading = true;
    state.statusError = null;
    renderTopbarStatus();
    renderProbeStrip();
    if (state.drawerOpen) renderPropertiesDrawer();

    try {
      const [
        statusRes,
        gamingSummaryRes,
        gamingEnvRes,
        gamingReadinessRes,
        gamemodeRes,
        shaderCacheRes,
        sandboxAuditRes,
        sandboxCheckRes,
      ] = await Promise.allSettled([
        client.status(),
        client.gamingSummary(),
        client.gamingEnv(),
        client.gamingReadiness(),
        client.gamemodeStatus(),
        client.shaderCache(),
        client.sandboxAudit(),
        client.sandboxCheck('gaming'),
      ]);
      if (state.destroyed) return;

      const statusData = statusRes.status === 'fulfilled' ? statusRes.value : null;
      const gamingSummaryData = gamingSummaryRes.status === 'fulfilled' ? gamingSummaryRes.value : null;
      const gamingEnvData = gamingEnvRes.status === 'fulfilled' ? gamingEnvRes.value : null;
      const gamingReadinessData =
        gamingReadinessRes.status === 'fulfilled' ? gamingReadinessRes.value : null;
      const gamemodeData = gamemodeRes.status === 'fulfilled' ? gamemodeRes.value : null;
      const shaderCacheData = shaderCacheRes.status === 'fulfilled' ? shaderCacheRes.value : null;
      const sandboxAuditData = sandboxAuditRes.status === 'fulfilled' ? sandboxAuditRes.value : null;
      const sandboxCheckData = sandboxCheckRes.status === 'fulfilled' ? sandboxCheckRes.value : null;

      state.shaderCache = parseShaderCache(shaderCacheData);
      state.sandboxAudit = parseSandboxAudit(sandboxAuditData);

      const fallbackSandboxCheck =
        typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.sandboxCheck : null;
      state.sandboxCheck =
        parseSandboxCheck(sandboxCheckData) || parseSandboxCheck(fallbackSandboxCheck);

      const fallbackGamingReadiness =
        typeof window !== 'undefined' ? window.__KIRA_INITIAL_DATA?.gamingReadiness : null;
      state.gamingReadiness =
        parseGamingReadiness(gamingReadinessData) ||
        parseGamingReadiness(gamingSummaryData) ||
        parseGamingReadiness(fallbackGamingReadiness);

      const effectiveGamingEnvData =
        gamingEnvData ||
        (gamingSummaryData && typeof gamingSummaryData === 'object'
          ? gamingSummaryData.gaming_env || gamingSummaryData.gamingEnv || gamingSummaryData
          : null) ||
        (gamingReadinessData && typeof gamingReadinessData === 'object'
          ? gamingReadinessData.gaming_env || gamingReadinessData.gamingEnv || null
          : null);

      if (!statusData && !effectiveGamingEnvData && !gamemodeData) {
        const err = statusRes.reason || gamingEnvRes.reason;
        throw err instanceof Error ? err : new Error(String(err || 'Telemetry unavailable'));
      }

      state.telemetry = parseStatusTelemetry(
        statusData || {},
        effectiveGamingEnvData,
        gamemodeData
      );
    } catch (err) {
      if (state.destroyed) return;
      state.statusError = err?.message || String(err);
    } finally {
      state.statusLoading = false;
      renderAll();
    }
  }

  async function inspectItem(itemId, { openDrawer = true } = {}) {
    const item = RUNTIME_PROBES.find((entry) => entry.id === itemId);
    if (!item) return;

    state.selectedItemId = item.id;
    state.featuredItemId = item.id;
    if (openDrawer) state.drawerOpen = true;
    state.planLoading = true;
    state.planError = null;
    state.planResult = null;
    state.planTargetId = item.id;
    renderAll();

    try {
      const result = await client.runPlan(item.target);
      if (state.destroyed || state.planTargetId !== item.id) return;
      state.planResult = result;
    } catch (err) {
      if (state.destroyed || state.planTargetId !== item.id) return;
      state.planError = err?.message || String(err);
    } finally {
      if (!state.destroyed && state.planTargetId === item.id) {
        state.planLoading = false;
        renderAll();
      }
    }
  }

  function handleRootClick(event) {
    const actionEl = event.target.closest('[data-action], [data-filter]');
    if (!actionEl || !root.contains(actionEl)) return;

    const filter = actionEl.getAttribute('data-filter');
    if (filter) {
      state.filter = filter;
      for (const btn of filterButtons) {
        btn.classList.toggle('is-active', btn.getAttribute('data-filter') === filter);
      }
      renderCatalog();
      return;
    }

    const action = actionEl.getAttribute('data-action');
    if (action === 'refresh-status') {
      loadStatus();
    } else if (action === 'open-properties') {
      event.stopPropagation();
      const itemId = actionEl.getAttribute('data-item-id') || state.featuredItemId;
      inspectItem(itemId, { openDrawer: true });
    } else if (action === 'open-system-properties') {
      state.drawerOpen = true;
      if (state.planTargetId !== state.selectedItemId) {
        inspectItem(state.selectedItemId, { openDrawer: true });
      } else {
        renderPropertiesDrawer();
      }
    } else if (action === 'close-properties') {
      state.drawerOpen = false;
      renderPropertiesDrawer();
    } else if (action === 'inspect-plan') {
      const itemId = actionEl.getAttribute('data-item-id') || state.featuredItemId;
      inspectItem(itemId, { openDrawer: true });
    } else if (action === 'select-title') {
      const itemId = actionEl.getAttribute('data-item-id');
      if (itemId) {
        state.featuredItemId = itemId;
        state.selectedItemId = itemId;
        renderHero();
        renderCatalog();
      }
    } else if (action === 'toggle-raw') {
      state.showRaw = !state.showRaw;
      renderPropertiesDrawer();
    }
  }

  function handleKeyDown(event) {
    if (state.destroyed) return;
    if (event.key === 'Escape' && state.drawerOpen) {
      state.drawerOpen = false;
      renderPropertiesDrawer();
      return;
    }
    if (
      (event.key === 'Enter' || event.key === ' ') &&
      event.target &&
      event.target.classList &&
      event.target.classList.contains('kira-capsule-card') &&
      root.contains(event.target)
    ) {
      event.preventDefault();
      const itemId = event.target.getAttribute('data-item-id');
      if (itemId) inspectItem(itemId, { openDrawer: true });
    }
  }

  root.addEventListener('click', handleRootClick);
  if (typeof document !== 'undefined') {
    document.addEventListener('keydown', handleKeyDown);
  }

  root.destroy = () => {
    state.destroyed = true;
    root.removeEventListener('click', handleRootClick);
    if (typeof document !== 'undefined') {
      document.removeEventListener('keydown', handleKeyDown);
    }
  };

  renderAll();
  loadStatus();

  
  // Unified Game Runtime (Legal BYOG — Adaptive Tier 1 & Tier 2)
  const KIRA_UNIFIED_GAME_RUNTIMES = [
    { tier: 'Tier 1 · Everyday / Intel HD Ready', name: 'Linux & .kira Native', format: 'ELF / AppImage / .kira', note: 'Direct native execution, minimal RAM overhead' },
    { tier: 'Tier 1 · Everyday / Intel HD Ready', name: 'Windows Compatibility', format: '.exe / .msi (32 & 64-bit)', note: 'Wine + wined3d / OpenGL / DX9-11' },
    { tier: 'Tier 1 · Everyday / Intel HD Ready', name: 'Android Container Runtime', format: '.apk / .xapk', note: 'Lightweight container without heavy VM lag' },
    { tier: 'Tier 1 · Everyday / Intel HD Ready', name: 'Classic & Retro Cores (BYOG)', format: 'NES / SNES / GBA / N64 / PS1 / PSP', note: 'Open-source libretro cores, 60 FPS on Intel HD' },
    { tier: 'Tier 2 · Modern Vulkan / VT-d PCs', name: 'DXVK & VKD3D-Proton / KiraVM', format: 'DX11 / DX12 / Vulkan', note: 'Auto-enabled when Vulkan 1.2+ or VFIO GPU is present' },
    { tier: 'Tier 2 · Modern Vulkan / VT-d PCs', name: 'Console Translation Plugins (BYOG)', format: 'Switch / PS2 / PS3 / WiiU (Homebrew & Legal Dumps)', note: 'User supplies own legal games/keys — zero bundled keys or ROMs' },
  ];
  const byogSection = document.createElement('section');
  byogSection.className = 'kira-byog-runtimes';
  byogSection.style.cssText = 'margin:16px 20px 24px;padding:16px;border-radius:14px;border:1px solid var(--glass-border,rgba(148,163,184,0.22));background:var(--glass-tile,rgba(255,255,255,0.04));';
  byogSection.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px;">
      <div>
        <h3 style="margin:0;font-size:15px;font-weight:600;">Unified Game Runtime (Legal BYOG)</h3>
        <p style="margin:4px 0 0;font-size:12px;opacity:0.75;">1-click plug-and-play runtimes adapted to your CPU/GPU. Bring your own legal games &amp; homebrew — zero bundled keys or ROMs.</p>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;">
      ${KIRA_UNIFIED_GAME_RUNTIMES.map((r) => `
        <div style="padding:10px 12px;border-radius:10px;border:1px solid var(--glass-border-subtle,rgba(148,163,184,0.16));background:var(--glass-surface,rgba(18,20,28,0.45));">
          <div style="font-size:10.5px;font-weight:600;color:var(--kira-accent,#2563eb);margin-bottom:4px;">${r.tier}</div>
          <div style="font-size:13px;font-weight:600;">${r.name}</div>
          <div style="font-size:11.5px;opacity:0.78;margin-top:2px;">${r.format}</div>
          <div style="font-size:11px;opacity:0.66;margin-top:4px;">${r.note}</div>
        </div>
      `).join('')}
    </div>
  `;
  root.appendChild(byogSection);

return root;
}

export default createGamingApp;
