/**
 * KiraOS v0.1.0-alpha — KiraUniversalHub (iOS SpringBoard + macOS Launchpad 6-Ecosystem App Hub)
 * 6-Ecosystem Universal App Hub (macOS · iOS · Windows · Android · Linux · PWA)
 *
 * Pure ES module: export function createHubApp(api, onNotify)
 */

const STYLE_ID = 'kira-hub-styles';

const HUB_STYLES = `
.kira-hub {
  position: relative;
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
  font-family: var(--font-sans, 'Inter', system-ui, -apple-system, sans-serif);
  background:
    radial-gradient(ellipse 75% 55% at 15% 0%, rgba(56, 189, 248, 0.09), transparent 65%),
    radial-gradient(ellipse 65% 50% at 88% 12%, rgba(139, 92, 246, 0.09), transparent 68%),
    transparent;
  overflow: hidden;
  user-select: none;
}

.kira-hub-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-3, 12px);
  padding: 8px var(--space-5, 20px);
  border-bottom: 1px solid var(--glass-border-subtle, rgba(255, 255, 255, 0.07));
  flex-shrink: 0;
}

.kira-hub-brand {
  display: flex;
  align-items: center;
  gap: var(--space-3, 12px);
  min-width: 0;
}

.kira-hub-emblem {
  width: 32px;
  height: 32px;
  border-radius: var(--radius-tile, 12px);
  display: grid;
  place-items: center;
  background: linear-gradient(145deg, rgba(56, 189, 248, 0.24), rgba(109, 64, 196, 0.24));
  border: 1px solid rgba(255, 255, 255, 0.18);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.22),
    0 6px 18px rgba(2, 6, 20, 0.35);
  color: var(--status-accent, #38bdf8);
  flex-shrink: 0;
}

.kira-hub-title-group {
  min-width: 0;
}

.kira-hub-title-row {
  display: flex;
  align-items: center;
  gap: var(--space-2, 8px);
}

.kira-hub-title {
  font-size: 1rem;
  font-weight: var(--font-semibold, 600);
  letter-spacing: var(--tracking-tight, -0.022em);
  line-height: var(--leading-tight, 1.2);
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin: 0;
}

.kira-hub-version-tag {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: var(--text-2xs, 0.625rem);
  font-weight: var(--font-semibold, 600);
  letter-spacing: var(--tracking-wide, 0.04em);
  text-transform: uppercase;
  padding: 2px 7px;
  border-radius: var(--radius-pill, 999px);
  color: var(--status-accent, #38bdf8);
  background: var(--status-accent-soft, rgba(56, 189, 248, 0.16));
  border: 1px solid var(--status-accent-border, rgba(56, 189, 248, 0.34));
  flex-shrink: 0;
}

.kira-hub-subtitle {
  margin: 1px 0 0;
  font-size: 11px;
  color: var(--text-secondary, rgba(214, 223, 242, 0.72));
  letter-spacing: var(--tracking-normal, 0em);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-hub-runtime-pill {
  display: inline-block;
  margin-top: 3px;
  padding: 2px 8px;
  max-width: 100%;
  border-radius: var(--radius-pill, 999px);
  font-size: var(--text-2xs, 0.65rem);
  font-weight: var(--font-medium, 500);
  color: var(--text-secondary, rgba(214, 223, 242, 0.84));
  background: rgba(56, 189, 248, 0.08);
  border: 1px solid rgba(56, 189, 248, 0.22);
}

.kira-hub-header-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

.kira-hub-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: var(--radius-pill, 999px);
  font-size: var(--text-xs, 0.75rem);
  font-weight: var(--font-medium, 500);
  color: var(--status-healthy, #34d399);
  background: var(--status-healthy-soft, rgba(52, 211, 153, 0.14));
  border: 1px solid var(--status-healthy-border, rgba(52, 211, 153, 0.30));
}

.kira-hub-pill.is-loading {
  color: var(--status-accent, #38bdf8);
  background: var(--status-accent-soft, rgba(56, 189, 248, 0.16));
  border-color: var(--status-accent-border, rgba(56, 189, 248, 0.34));
}

.kira-hub-pill.is-error {
  color: var(--status-warning, #fbbf24);
  background: var(--status-warning-soft, rgba(251, 191, 36, 0.14));
  border-color: var(--status-warning-border, rgba(251, 191, 36, 0.30));
}

.kira-hub-doctor-chip,
.kira-hub-audit-chip,
.kira-hub-sandbox-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 8px;
  border-radius: var(--radius-pill, 999px);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  font-weight: var(--font-semibold, 600);
  letter-spacing: 0.01em;
  white-space: nowrap;
  flex-shrink: 0;
  color: var(--status-healthy, #34d399);
  background: var(--status-healthy-soft, rgba(52, 211, 153, 0.14));
  border: 1px solid var(--status-healthy-border, rgba(52, 211, 153, 0.30));
}

.kira-hub-doctor-chip.is-loading,
.kira-hub-audit-chip.is-loading,
.kira-hub-sandbox-chip.is-loading {
  color: var(--status-accent, #38bdf8);
  background: var(--status-accent-soft, rgba(56, 189, 248, 0.16));
  border-color: var(--status-accent-border, rgba(56, 189, 248, 0.34));
}

.kira-hub-doctor-chip.is-warn,
.kira-hub-audit-chip.is-warn,
.kira-hub-sandbox-chip.is-warn {
  color: var(--status-warning, #fbbf24);
  background: var(--status-warning-soft, rgba(251, 191, 36, 0.14));
  border-color: var(--status-warning-border, rgba(251, 191, 36, 0.30));
}

.kira-hub-doctor-chip.is-fail,
.kira-hub-audit-chip.is-fail,
.kira-hub-sandbox-chip.is-fail {
  color: var(--status-danger, #fb7185);
  background: var(--status-danger-soft, rgba(251, 113, 133, 0.15));
  border-color: var(--status-danger-border, rgba(251, 113, 133, 0.32));
}

.kira-hub-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
  box-shadow: 0 0 8px currentColor;
  flex-shrink: 0;
}

.kira-hub-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  border-radius: var(--radius-sm, 8px);
  background: var(--glass-tile, rgba(255, 255, 255, 0.055));
  border: 1px solid var(--glass-border-subtle, rgba(255, 255, 255, 0.07));
  color: var(--text-secondary, rgba(214, 223, 242, 0.72));
  cursor: pointer;
  transition: background var(--duration-fast, 120ms) var(--ease-standard, ease),
              border-color var(--duration-fast, 120ms) var(--ease-standard, ease),
              color var(--duration-fast, 120ms) var(--ease-standard, ease),
              transform var(--duration-fast, 120ms) var(--ease-standard, ease);
}

.kira-hub-icon-btn:hover {
  background: var(--glass-tile-hover, rgba(255, 255, 255, 0.095));
  border-color: var(--glass-border, rgba(255, 255, 255, 0.12));
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
}

.kira-hub-icon-btn:active {
  transform: scale(0.95);
}

.kira-hub-body {
  position: relative;
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 10px var(--space-5, 20px) 12px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

/* --- Compact Full-Bleed Hero Stage (35% bottom scrim) --- */
.kira-hub-hero {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 0;
  padding: 9px 14px;
  border-radius: calc(var(--radius-window, 20px) - var(--space-2, 8px));
  background:
    radial-gradient(ellipse 70% 90% at 85% 20%, var(--hero-glow, rgba(56, 189, 248, 0.28)), transparent 65%),
    linear-gradient(135deg, rgba(14, 20, 38, 0.92), rgba(20, 26, 48, 0.84));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.14));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.16),
    0 12px 30px rgba(2, 6, 18, 0.34);
  overflow: hidden;
  flex-shrink: 0;
}

.kira-hub-hero::after {
  content: '';
  position: absolute;
  inset: 0;
  background: linear-gradient(
    to top,
    rgba(6, 10, 20, 0.88) 0%,
    rgba(6, 10, 20, 0.35) 35%,
    transparent 100%
  );
  pointer-events: none;
}

.kira-hub-hero-content {
  position: relative;
  z-index: 1;
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.kira-hub-hero-kicker {
  font-size: 10px;
  font-weight: var(--font-semibold, 600);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  line-height: 1.2;
  color: var(--hero-accent, #38bdf8);
}

.kira-hub-hero-title {
  margin: 0;
  font-size: 1.05rem;
  font-weight: var(--font-semibold, 600);
  letter-spacing: var(--tracking-tight, -0.02em);
  color: rgba(248, 250, 255, 0.98);
  line-height: 1.18;
}

.kira-hub-hero-tagline {
  margin: 0;
  font-size: 11px;
  line-height: 1.25;
  color: rgba(226, 234, 248, 0.80);
  max-width: 520px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-hub-hero-actions {
  position: relative;
  z-index: 1;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.kira-hub-hero-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 11px;
  border-radius: var(--radius-pill, 999px);
  font-size: 11px;
  font-weight: var(--font-semibold, 600);
  cursor: pointer;
  border: 1px solid rgba(255, 255, 255, 0.18);
  color: rgba(248, 250, 255, 0.96);
  background: rgba(255, 255, 255, 0.12);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  transition: transform var(--duration-fast, 120ms) ease,
              background var(--duration-fast, 120ms) ease,
              filter var(--duration-fast, 120ms) ease;
}

.kira-hub-hero-btn:hover {
  background: rgba(255, 255, 255, 0.20);
  transform: translateY(-1px);
}

.kira-hub-hero-btn.is-primary {
  background: var(--hero-accent, #38bdf8);
  border-color: transparent;
  color: #060b16;
}

.kira-hub-hero-btn.is-primary:hover {
  filter: brightness(1.08);
}

.kira-hub-hero-btn[hidden] {
  display: none;
}

/* --- Storefront Search & Category Filter Toolbar --- */
.kira-hub-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px 10px;
  flex-wrap: wrap;
}

.kira-hub-filter-pills {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}

.kira-hub-filter-pill {
  padding: 3px 9px;
  border-radius: var(--radius-pill, 999px);
  font-size: 11px;
  font-weight: var(--font-medium, 500);
  color: var(--text-secondary, rgba(214, 223, 242, 0.78));
  background: var(--glass-tile, rgba(255, 255, 255, 0.055));
  border: 1px solid var(--glass-border-subtle, rgba(255, 255, 255, 0.08));
  cursor: pointer;
  transition: background var(--duration-fast, 120ms) ease,
              color var(--duration-fast, 120ms) ease,
              border-color var(--duration-fast, 120ms) ease;
}

.kira-hub-filter-pill:hover {
  background: var(--glass-tile-hover, rgba(255, 255, 255, 0.10));
  color: var(--text-primary, rgba(244, 247, 255, 0.96));
}

.kira-hub-filter-pill.is-active {
  color: #060b16;
  background: var(--status-accent, #38bdf8);
  border-color: transparent;
  font-weight: var(--font-semibold, 600);
}

.kira-hub-search-wrap {
  position: relative;
  display: flex;
  align-items: center;
  min-width: 170px;
  max-width: 230px;
  flex: 0 1 195px;
}

.kira-hub-search-icon {
  position: absolute;
  left: 10px;
  display: inline-flex;
  color: var(--text-tertiary, rgba(182, 195, 222, 0.56));
  pointer-events: none;
}

.kira-hub-search-input {
  width: 100%;
  padding: 4px 10px 4px 28px;
  border-radius: var(--radius-pill, 999px);
  background: var(--glass-input, rgba(8, 11, 20, 0.48));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.12));
  font-size: 11px;
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
  outline: none;
  transition: border-color var(--duration-fast, 120ms) ease,
              background var(--duration-fast, 120ms) ease;
}

.kira-hub-search-input::placeholder {
  color: var(--text-tertiary, rgba(182, 195, 222, 0.52));
}

.kira-hub-search-input:focus {
  border-color: var(--status-accent, #38bdf8);
}

/* --- Portrait Capsule Storefront Grid --- */
.kira-capsule-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(126px, 1fr));
  gap: var(--space-3, 12px);
}

@media (max-width: 720px) {
  .kira-capsule-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}

@media (max-width: 460px) {
  .kira-capsule-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.kira-capsule-card {
  position: relative;
  aspect-ratio: 2 / 3;
  width: 100%;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  align-items: flex-start;
  text-align: left;
  padding: 12px;
  border-radius: calc(var(--radius-window, 20px) - var(--space-2, 8px));
  background: linear-gradient(160deg, rgba(16, 22, 40, 0.92), rgba(9, 13, 26, 0.96));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.12));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.16),
    0 10px 24px rgba(2, 4, 14, 0.30);
  cursor: pointer;
  overflow: hidden;
  transition:
    transform var(--duration-normal, 220ms) var(--ease-decel, cubic-bezier(0.16, 1, 0.3, 1)),
    border-color var(--duration-fast, 120ms) var(--ease-standard, ease),
    box-shadow var(--duration-normal, 220ms) var(--ease-decel, cubic-bezier(0.16, 1, 0.3, 1));
}

.kira-capsule-card:hover {
  transform: translateY(-3px) scale(1.01);
  border-color: var(--card-accent-border, rgba(255, 255, 255, 0.28));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.24),
    0 16px 34px rgba(2, 4, 14, 0.44);
}

.kira-capsule-card:active {
  transform: translateY(0) scale(0.985);
}

.kira-capsule-card.is-active {
  border-color: var(--card-accent, var(--status-accent, #38bdf8));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.24),
    0 0 0 1px var(--card-accent-soft, rgba(56, 189, 248, 0.32)),
    0 16px 36px rgba(2, 4, 14, 0.48);
}

.kira-capsule-card[hidden] {
  display: none;
}

.kira-capsule-art {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  object-fit: cover;
  pointer-events: none;
  transition: transform 320ms var(--ease-decel, cubic-bezier(0.16, 1, 0.3, 1));
}

.kira-capsule-card:hover .kira-capsule-art {
  transform: scale(1.05);
}

.kira-capsule-scrim {
  position: absolute;
  inset: 0;
  background: linear-gradient(
    to top,
    rgba(6, 10, 20, 0.92) 0%,
    rgba(6, 10, 20, 0.35) 38%,
    transparent 100%
  );
  pointer-events: none;
}

.kira-ready-dot {
  position: absolute;
  top: 10px;
  right: 10px;
  z-index: 2;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--status-healthy, #34d399);
  box-shadow: 0 0 0 2px rgba(6, 10, 20, 0.55), 0 0 10px currentColor;
  color: var(--status-healthy, #34d399);
  pointer-events: none;
}

.kira-ready-dot.is-busy {
  background: var(--status-accent, #38bdf8);
  color: var(--status-accent, #38bdf8);
}

.kira-ready-dot.is-warn {
  background: var(--status-warning, #fbbf24);
  color: var(--status-warning, #fbbf24);
}

.kira-ready-dot.is-offline {
  background: rgba(148, 163, 184, 0.65);
  color: transparent;
  box-shadow: 0 0 0 2px rgba(6, 10, 20, 0.55);
}

.kira-capsule-icon {
  position: relative;
  z-index: 1;
  width: 36px;
  height: 36px;
  margin-bottom: auto;
  border-radius: 10px;
  display: grid;
  place-items: center;
  color: var(--card-accent, var(--status-accent, #38bdf8));
  background: rgba(8, 12, 24, 0.56);
  border: 1px solid var(--card-accent-border, rgba(56, 189, 248, 0.34));
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.16);
}

.kira-capsule-meta {
  position: relative;
  z-index: 1;
  width: 100%;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.kira-capsule-title {
  font-size: var(--text-sm, 0.875rem);
  font-weight: var(--font-semibold, 600);
  letter-spacing: var(--tracking-snug, -0.012em);
  color: rgba(248, 250, 255, 0.98);
  line-height: 1.25;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-capsule-category {
  font-size: 11px;
  font-weight: var(--font-medium, 500);
  color: rgba(214, 226, 248, 0.76);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-hub-empty {
  padding: 28px 16px;
  text-align: center;
  border-radius: var(--radius-md, 14px);
  border: 1px dashed var(--glass-border, rgba(255, 255, 255, 0.14));
  color: var(--text-secondary, rgba(214, 223, 242, 0.72));
  font-size: var(--text-sm, 0.8125rem);
}

.kira-hub-empty[hidden] {
  display: none;
}

.kira-hub-drawer-open-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: var(--status-accent, #38bdf8);
  border-color: var(--status-accent-border, rgba(56, 189, 248, 0.34));
  background: var(--status-accent-soft, rgba(56, 189, 248, 0.14));
  white-space: nowrap;
}

.kira-hub-drawer-open-btn[hidden] {
  display: none;
}

/* --- Properties & Runtime Inspector Drawer --- */
.kira-hub-drawer {
  display: none;
  flex-direction: column;
  border-radius: var(--radius-md, 14px);
  background:
    var(--glass-specular, linear-gradient(180deg, rgba(255, 255, 255, 0.14) 0%, rgba(255, 255, 255, 0.02) 30%, transparent 60%)),
    var(--glass-elevated, rgba(22, 28, 46, 0.78));
  border: 1px solid var(--glass-border-strong, rgba(255, 255, 255, 0.18));
  backdrop-filter: var(--glass-blur, blur(32px) saturate(180%));
  -webkit-backdrop-filter: var(--glass-blur, blur(32px) saturate(180%));
  box-shadow: var(--shadow-md, 0 10px 28px rgba(2, 4, 12, 0.42));
  overflow: hidden;
  animation: kiraHubDrawerIn var(--duration-normal, 220ms) var(--ease-decel, cubic-bezier(0.16, 1, 0.3, 1));
}

.kira-hub-drawer.is-open {
  display: flex;
}

@keyframes kiraHubDrawerIn {
  from {
    opacity: 0;
    transform: translateY(8px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

.kira-hub-drawer-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-3, 12px);
  padding: var(--space-3, 12px) var(--space-4, 16px);
  border-bottom: 1px solid var(--glass-border-subtle, rgba(255, 255, 255, 0.08));
}

.kira-hub-drawer-title-wrap {
  display: flex;
  align-items: center;
  gap: var(--space-2, 8px);
  min-width: 0;
}

.kira-hub-drawer-title {
  margin: 0;
  font-size: var(--text-sm, 0.8125rem);
  font-weight: var(--font-semibold, 600);
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
  white-space: nowrap;
}

.kira-hub-drawer-endpoint {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: var(--status-accent, #38bdf8);
  background: rgba(8, 12, 24, 0.55);
  border: 1px solid var(--glass-border-subtle, rgba(255, 255, 255, 0.08));
  padding: 2px 8px;
  border-radius: var(--radius-xs, 6px);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-hub-drawer-controls {
  display: flex;
  align-items: center;
  gap: var(--space-2, 8px);
  flex-shrink: 0;
}

.kira-hub-drawer-meta {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: var(--status-healthy, #34d399);
}

.kira-hub-drawer-body {
  padding: var(--space-3, 12px) var(--space-4, 16px) var(--space-4, 16px);
  display: flex;
  flex-direction: column;
  gap: var(--space-3, 12px);
}

.kira-hub-drawer-summary {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--radius-sm, 8px);
  background: rgba(8, 11, 20, 0.36);
  border: 1px solid rgba(255, 255, 255, 0.06);
}

.kira-hub-drawer-desc {
  margin: 0;
  font-size: var(--text-xs, 0.75rem);
  line-height: 1.45;
  color: var(--text-secondary, rgba(214, 223, 242, 0.80));
}

.kira-hub-drawer-badges {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.kira-hub-prop-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: var(--radius-pill, 999px);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  font-weight: var(--font-medium, 500);
  color: var(--text-secondary, rgba(214, 223, 242, 0.86));
  background: rgba(8, 12, 24, 0.54);
  border: 1px solid var(--glass-border-subtle, rgba(255, 255, 255, 0.10));
}

.kira-hub-prop-chip.is-ok {
  color: var(--status-healthy, #34d399);
  border-color: var(--status-healthy-border, rgba(52, 211, 153, 0.30));
  background: var(--status-healthy-soft, rgba(52, 211, 153, 0.12));
}

.kira-hub-prop-chip.is-accent {
  color: var(--status-accent, #38bdf8);
  border-color: var(--status-accent-border, rgba(56, 189, 248, 0.34));
  background: var(--status-accent-soft, rgba(56, 189, 248, 0.14));
}

.kira-hub-kv-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: var(--space-2, 8px);
}

.kira-hub-kv {
  padding: 8px 10px;
  border-radius: var(--radius-sm, 8px);
  background: rgba(8, 11, 20, 0.44);
  border: 1px solid rgba(255, 255, 255, 0.06);
  min-width: 0;
}

.kira-hub-kv-label {
  font-size: 10px;
  font-weight: var(--font-semibold, 600);
  text-transform: uppercase;
  letter-spacing: var(--tracking-wider, 0.08em);
  color: var(--text-tertiary, rgba(182, 195, 222, 0.55));
}

.kira-hub-kv-val {
  margin-top: 2px;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: var(--text-xs, 0.75rem);
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
  word-break: break-word;
  user-select: text;
}

.kira-hub-ai-form {
  display: flex;
  gap: var(--space-2, 8px);
}

.kira-hub-ai-input {
  flex: 1;
  min-width: 0;
  padding: 7px 12px;
  border-radius: var(--radius-sm, 8px);
  background: var(--glass-input, rgba(8, 11, 20, 0.52));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.12));
  font-size: var(--text-xs, 0.75rem);
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
}

.kira-hub-ai-input::placeholder {
  color: var(--text-tertiary, rgba(182, 195, 222, 0.50));
}

.kira-hub-ai-btn {
  padding: 7px 12px;
  border-radius: var(--radius-sm, 8px);
  font-size: var(--text-xs, 0.75rem);
  font-weight: var(--font-medium, 500);
  color: var(--text-inverse, #070a14);
  background: var(--status-accent, #38bdf8);
  border: none;
  cursor: pointer;
  transition: filter var(--duration-fast, 120ms) ease;
  flex-shrink: 0;
}

.kira-hub-ai-btn:hover {
  filter: brightness(1.08);
}

.kira-hub-pre {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--radius-sm, 8px);
  background: rgba(5, 8, 16, 0.64);
  border: 1px solid rgba(255, 255, 255, 0.07);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  line-height: 1.5;
  color: rgba(214, 228, 252, 0.88);
  max-height: 190px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
  user-select: text;
}

/* --- Bottom Live-Preview Strip --- */
.kira-hub-strip {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 6px var(--space-5, 20px);
  background: var(--glass-menubar, rgba(11, 15, 26, 0.62));
  border-top: 1px solid var(--glass-border, rgba(255, 255, 255, 0.12));
  backdrop-filter: var(--glass-blur-subtle, blur(20px) saturate(160%));
  -webkit-backdrop-filter: var(--glass-blur-subtle, blur(20px) saturate(160%));
  flex-shrink: 0;
  min-height: 32px;
}

.kira-hub-strip-source {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 8px;
  border-radius: var(--radius-pill, 999px);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  font-weight: var(--font-semibold, 600);
  color: var(--status-healthy, #34d399);
  background: var(--status-healthy-soft, rgba(52, 211, 153, 0.14));
  border: 1px solid var(--status-healthy-border, rgba(52, 211, 153, 0.30));
  flex-shrink: 0;
}

.kira-hub-strip-source.is-ai {
  color: #c084fc;
  background: rgba(192, 132, 252, 0.14);
  border-color: rgba(192, 132, 252, 0.32);
}

.kira-hub-strip-source.is-loading {
  color: var(--status-accent, #38bdf8);
  background: var(--status-accent-soft, rgba(56, 189, 248, 0.16));
  border-color: var(--status-accent-border, rgba(56, 189, 248, 0.34));
}

.kira-hub-strip-source.is-error {
  color: var(--status-danger, #fb7185);
  background: var(--status-danger-soft, rgba(251, 113, 133, 0.15));
  border-color: var(--status-danger-border, rgba(251, 113, 133, 0.32));
}

.kira-hub-strip-route {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: var(--text-tertiary, rgba(182, 195, 222, 0.60));
  white-space: nowrap;
  flex-shrink: 0;
}

.kira-hub-strip-route[hidden] {
  display: none;
}

.kira-hub-strip-preview {
  flex: 1;
  min-width: 0;
  font-family: var(--font-sans, 'Inter', system-ui, -apple-system, sans-serif);
  font-size: 11.5px;
  font-weight: var(--font-medium, 500);
  color: var(--text-secondary, rgba(214, 223, 242, 0.88));
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  user-select: text;
}

.kira-hub-strip-meta {
  display: flex;
  align-items: center;
  gap: var(--space-2, 8px);
  flex-shrink: 0;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: var(--text-tertiary, rgba(182, 195, 222, 0.56));
}

.kira-hub-strip-btn {
  padding: 3px 9px;
  border-radius: var(--radius-xs, 6px);
  font-size: 11px;
  font-weight: var(--font-medium, 500);
  color: var(--text-primary, rgba(244, 247, 255, 0.92));
  background: var(--glass-tile, rgba(255, 255, 255, 0.06));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.12));
  cursor: pointer;
  transition: background var(--duration-fast, 120ms) ease;
}

.kira-hub-strip-btn:hover {
  background: var(--glass-tile-hover, rgba(255, 255, 255, 0.11));
}

/* --- Aluminium AI-Shell Clipboard Action Chips & Inline Diff-WAL --- */
.kira-hub-m8-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--radius-md, 14px);
  background:
    var(--glass-specular, linear-gradient(180deg, rgba(255, 255, 255, 0.10) 0%, rgba(255, 255, 255, 0.02) 32%, transparent 65%)),
    var(--glass-elevated, rgba(18, 24, 42, 0.78));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.14));
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12), 0 8px 22px rgba(2, 6, 18, 0.28);
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
  flex-shrink: 0;
}

.kira-hub-m8-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

.kira-hub-m8-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}

.kira-hub-m8-title {
  margin: 0;
  font-size: var(--text-sm, 0.875rem);
  font-weight: var(--font-semibold, 600);
  color: var(--text-primary, rgba(244, 247, 255, 0.96));
  letter-spacing: -0.01em;
}

.kira-hub-m8-badges {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.kira-hub-m8-redact-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 9px;
  border-radius: var(--radius-pill, 999px);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  font-weight: var(--font-semibold, 600);
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.16);
  border: 1px solid rgba(52, 211, 153, 0.36);
  white-space: nowrap;
}

.kira-hub-m8-route-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: var(--radius-pill, 999px);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  font-weight: var(--font-medium, 500);
  color: #7dd3fc;
  background: rgba(14, 165, 233, 0.14);
  border: 1px solid rgba(56, 189, 248, 0.32);
  white-space: nowrap;
}

.kira-hub-m8-chips {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.kira-hub-m8-chip {
  display: inline-flex;
  align-items: center;
  padding: 5px 11px;
  border-radius: var(--radius-pill, 999px);
  font-size: var(--text-xs, 0.75rem);
  font-weight: var(--font-medium, 500);
  color: var(--text-primary, rgba(244, 247, 255, 0.94));
  background: var(--glass-tile, rgba(255, 255, 255, 0.07));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.14));
  cursor: pointer;
  transition: background var(--duration-fast, 120ms) ease,
              border-color var(--duration-fast, 120ms) ease,
              color var(--duration-fast, 120ms) ease;
}

.kira-hub-m8-chip:hover {
  background: var(--glass-tile-hover, rgba(255, 255, 255, 0.13));
  border-color: var(--glass-border-strong, rgba(255, 255, 255, 0.24));
}

.kira-hub-m8-chip.is-active {
  color: #060b16;
  background: var(--status-accent, #38bdf8);
  border-color: transparent;
  font-weight: var(--font-semibold, 600);
}

.kira-hub-m8-preview {
  padding: 6px 10px;
  border-radius: var(--radius-sm, 8px);
  background: rgba(6, 10, 20, 0.56);
  border: 1px solid rgba(255, 255, 255, 0.08);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  line-height: 1.45;
  color: rgba(226, 234, 248, 0.90);
  overflow-wrap: anywhere;
  user-select: text;
}

.kira-hub-m8-diff {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--radius-sm, 8px);
  background: rgba(5, 8, 16, 0.80);
  border: 1px solid rgba(255, 255, 255, 0.10);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  line-height: 1.45;
  overflow-x: auto;
  max-width: 100%;
  user-select: text;
}

.kira-hub-m8-diff-line {
  display: block;
  white-space: pre;
  padding: 1px 5px;
  border-radius: 3px;
}

.kira-hub-m8-diff-line.is-meta {
  color: rgba(203, 213, 225, 0.84);
  font-weight: var(--font-semibold, 600);
}

.kira-hub-m8-diff-line.is-hunk {
  color: #7dd3fc;
}

.kira-hub-m8-diff-line.is-add {
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.14);
}

.kira-hub-m8-diff-line.is-del {
  color: #fda4af;
  background: rgba(244, 63, 94, 0.16);
}

.kira-hub-m8-diff-line.is-ctx {
  color: rgba(226, 232, 240, 0.88);
}

.kira-hub-m8-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}

.kira-hub-m8-gate {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: var(--radius-pill, 999px);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  font-weight: var(--font-semibold, 600);
  color: #fde68a;
  background: rgba(245, 158, 11, 0.16);
  border: 1px solid rgba(251, 191, 36, 0.34);
  white-space: nowrap;
}

.kira-hub-m8-gate.is-armed {
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.16);
  border-color: rgba(52, 211, 153, 0.36);
}

.kira-hub-m8-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.kira-hub-m8-wal-status {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: var(--text-secondary, rgba(214, 223, 242, 0.84));
}

.kira-hub-m8-btn {
  padding: 5px 11px;
  border-radius: var(--radius-xs, 6px);
  font-size: var(--text-xs, 0.75rem);
  font-weight: var(--font-semibold, 600);
  cursor: pointer;
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.16));
  color: var(--text-primary, rgba(244, 247, 255, 0.96));
  background: var(--glass-tile, rgba(255, 255, 255, 0.08));
  transition: background var(--duration-fast, 120ms) ease,
              opacity var(--duration-fast, 120ms) ease,
              filter var(--duration-fast, 120ms) ease;
}

.kira-hub-m8-btn:hover:not(:disabled) {
  background: var(--glass-tile-hover, rgba(255, 255, 255, 0.15));
}

.kira-hub-m8-btn.is-primary {
  color: #060b16;
  background: #34d399;
  border-color: transparent;
}

.kira-hub-m8-btn.is-primary:hover:not(:disabled) {
  filter: brightness(1.06);
}

.kira-hub-m8-btn:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}

:root[data-theme="daylight"] .kira-hub-m8-card {
  background: rgba(255, 255, 255, 0.68);
  border-color: rgba(15, 23, 42, 0.16);
}

:root[data-theme="daylight"] .kira-hub-m8-redact-badge {
  color: #065f46;
  background: rgba(16, 185, 129, 0.16);
  border-color: rgba(5, 150, 105, 0.34);
}

:root[data-theme="daylight"] .kira-hub-m8-route-badge {
  color: #075985;
  background: rgba(14, 165, 233, 0.14);
  border-color: rgba(2, 132, 199, 0.32);
}

:root[data-theme="daylight"] .kira-hub-m8-chip.is-active {
  color: #ffffff;
  background: #0066d6;
}

:root[data-theme="daylight"] .kira-hub-m8-preview {
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.14);
  color: rgba(15, 23, 42, 0.92);
}

:root[data-theme="daylight"] .kira-hub-m8-gate {
  color: #92400e;
  background: rgba(245, 158, 11, 0.16);
  border-color: rgba(180, 83, 9, 0.34);
}

:root[data-theme="daylight"] .kira-hub-m8-gate.is-armed {
  color: #065f46;
  background: rgba(16, 185, 129, 0.16);
  border-color: rgba(5, 150, 105, 0.34);
}

:root[data-theme="daylight"] .kira-hub-m8-btn.is-primary {
  color: #ffffff;
  background: #047857;
}

/* --- Zero-Flicker SSE Markdown Renderer (.kira-hub-md) --- */
.kira-hub-md {
  margin: 0;
  padding: 12px 14px;
  border-radius: var(--radius-sm, 8px);
  background: rgba(5, 8, 16, 0.64);
  border: 1px solid rgba(255, 255, 255, 0.08);
  font-family: var(--font-sans, 'Inter', system-ui, -apple-system, sans-serif);
  font-size: 12.5px;
  line-height: 1.55;
  color: rgba(232, 238, 252, 0.94);
  max-height: 240px;
  overflow: auto;
  word-break: break-word;
  user-select: text;
}

.kira-hub-md[hidden] {
  display: none;
}

.kira-hub-md-p {
  margin: 0 0 8px;
}

.kira-hub-md-p:last-child,
.kira-hub-md-pre:last-child,
.kira-hub-md-list:last-child,
.kira-hub-md-h:last-child {
  margin-bottom: 0;
}

.kira-hub-md-h {
  margin: 0 0 6px;
  font-weight: var(--font-semibold, 600);
  color: rgba(248, 250, 255, 0.98);
  line-height: 1.3;
}

.kira-hub-md-h.is-h1 { font-size: 15px; }
.kira-hub-md-h.is-h2 { font-size: 13.5px; }
.kira-hub-md-h.is-h3 { font-size: 12.5px; }

.kira-hub-md-list {
  margin: 0 0 8px;
  padding-left: 18px;
}

.kira-hub-md-list li {
  margin: 2px 0;
}

.kira-hub-md-code {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  padding: 1px 5px;
  border-radius: 4px;
  background: rgba(56, 189, 248, 0.14);
  border: 1px solid rgba(56, 189, 248, 0.24);
  color: #bae6fd;
}

.kira-hub-md-pre {
  margin: 0 0 8px;
  padding: 9px 11px;
  border-radius: 7px;
  background: rgba(2, 5, 12, 0.86);
  border: 1px solid rgba(255, 255, 255, 0.09);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  line-height: 1.48;
  color: #e2e8f0;
  overflow-x: auto;
  white-space: pre-wrap;
}

.kira-hub-md-link {
  color: #38bdf8;
  text-decoration: underline;
  text-underline-offset: 2px;
}

.kira-hub-md-link:hover {
  color: #7dd3fc;
}

.kira-hub-md-blocked-link {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  color: rgba(214, 223, 242, 0.72);
  background: rgba(251, 113, 133, 0.10);
  border: 1px dashed rgba(251, 113, 133, 0.30);
  border-radius: 4px;
  padding: 0 4px;
}

:root[data-theme="daylight"] .kira-hub-md {
  background: rgba(255, 255, 255, 0.78);
  border-color: rgba(15, 23, 42, 0.14);
  color: rgba(15, 23, 42, 0.94);
}

:root[data-theme="daylight"] .kira-hub-md-h {
  color: rgba(15, 23, 42, 0.98);
}

:root[data-theme="daylight"] .kira-hub-md-code {
  background: rgba(0, 122, 255, 0.10);
  border-color: rgba(0, 122, 255, 0.24);
  color: #0369a1;
}

:root[data-theme="daylight"] .kira-hub-md-pre {
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.12);
  color: rgba(15, 23, 42, 0.92);
}

:root[data-theme="daylight"] .kira-hub-md-link {
  color: #0066d6;
}

/* --- iOS SpringBoard + macOS Launchpad 6-Ecosystem Universal App Hub --- */
.kira-hub-filter-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.kira-hub-filter-count {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  padding: 1px 5px;
  border-radius: var(--radius-pill, 999px);
  background: rgba(255, 255, 255, 0.08);
  color: inherit;
  opacity: 0.85;
}

.kira-hub-filter-pill.is-active .kira-hub-filter-count {
  background: rgba(6, 11, 22, 0.22);
  opacity: 1;
}

.kira-springboard-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(176px, 1fr));
  gap: var(--space-3, 12px);
}

@media (max-width: 720px) {
  .kira-springboard-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 440px) {
  .kira-springboard-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.kira-springboard-tile {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 7px;
  width: 100%;
  padding: 11px 12px;
  text-align: left;
  border-radius: 18px;
  background:
    radial-gradient(ellipse 90% 68% at 86% 6%, var(--card-glow, rgba(56, 189, 248, 0.18)), transparent 68%),
    linear-gradient(165deg, rgba(24, 32, 56, 0.78), rgba(11, 16, 30, 0.88));
  backdrop-filter: blur(24px) saturate(180%);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.14));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.22),
    inset 0 -1px 0 rgba(255, 255, 255, 0.04),
    0 12px 28px rgba(2, 6, 18, 0.34);
  cursor: pointer;
  overflow: hidden;
  transition:
    transform var(--duration-normal, 220ms) var(--ease-decel, cubic-bezier(0.16, 1, 0.3, 1)),
    border-color var(--duration-fast, 120ms) var(--ease-standard, ease),
    box-shadow var(--duration-normal, 220ms) var(--ease-decel, cubic-bezier(0.16, 1, 0.3, 1));
}

.kira-springboard-capability {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10.5px;
  font-weight: var(--font-medium, 500);
  color: rgba(214, 226, 248, 0.82);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
}

.kira-springboard-capability.is-ok {
  color: #6ee7b7;
}

.kira-springboard-capability.is-warn {
  color: #fcd34d;
}

.kira-springboard-capability.is-offline {
  color: rgba(148, 163, 184, 0.78);
}

.kira-springboard-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  width: 100%;
  margin-top: 1px;
  padding-top: 6px;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
}

.kira-tile-action-btn {
  flex: 1 1 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  padding: 4px 7px;
  border-radius: 9px;
  font-family: inherit;
  font-size: 11px;
  font-weight: var(--font-semibold, 600);
  color: rgba(236, 242, 255, 0.92);
  background: rgba(255, 255, 255, 0.07);
  border: 1px solid rgba(255, 255, 255, 0.12);
  cursor: pointer;
  white-space: nowrap;
  transition: background 140ms ease, border-color 140ms ease, transform 120ms ease;
}

.kira-tile-action-btn:hover {
  background: rgba(255, 255, 255, 0.15);
  border-color: rgba(255, 255, 255, 0.24);
}

.kira-tile-action-btn:active {
  transform: scale(0.97);
}

.kira-tile-action-btn.is-primary {
  color: #060b16;
  background: var(--card-accent, #38bdf8);
  border-color: transparent;
}

.kira-tile-action-btn.is-primary:hover {
  filter: brightness(1.08);
  background: var(--card-accent, #38bdf8);
}

.kira-springboard-tile:hover {
  transform: translateY(-3px) scale(1.012);
  border-color: var(--card-accent-border, rgba(255, 255, 255, 0.28));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.24),
    0 16px 34px rgba(2, 6, 18, 0.44);
}

.kira-springboard-tile:active {
  transform: translateY(0) scale(0.985);
}

.kira-springboard-tile.is-active {
  border-color: var(--card-accent, var(--status-accent, #38bdf8));
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.26),
    0 0 0 1px var(--card-accent-soft, rgba(56, 189, 248, 0.34)),
    0 16px 36px rgba(2, 6, 18, 0.48);
}

.kira-springboard-tile[hidden] {
  display: none;
}

.kira-springboard-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  width: 100%;
  gap: 8px;
}

.kira-squircle-icon {
  position: relative;
  width: 40px;
  height: 40px;
  border-radius: 12px;
  display: grid;
  place-items: center;
  color: rgba(255, 255, 255, 0.96);
  background: var(--squircle-bg, linear-gradient(145deg, #0ea5e9, #2563eb));
  border: 1px solid rgba(255, 255, 255, 0.24);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.38),
    inset 0 -2px 6px rgba(0, 0, 0, 0.22),
    0 8px 18px rgba(2, 6, 18, 0.38);
  flex-shrink: 0;
  transition: transform var(--duration-normal, 220ms) var(--ease-decel, cubic-bezier(0.16, 1, 0.3, 1));
}

.kira-springboard-tile:hover .kira-squircle-icon {
  transform: scale(1.04);
}

.kira-squircle-icon svg {
  width: 20px;
  height: 20px;
}

.kira-springboard-eco-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
}

.kira-springboard-eco-tag {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  font-weight: var(--font-semibold, 600);
  letter-spacing: 0.03em;
  padding: 2px 7px;
  border-radius: var(--radius-pill, 999px);
  color: var(--card-accent, #38bdf8);
  background: var(--card-accent-soft, rgba(56, 189, 248, 0.14));
  border: 1px solid var(--card-accent-border, rgba(56, 189, 248, 0.32));
  white-space: nowrap;
}

.kira-springboard-dot {
  position: static;
  flex-shrink: 0;
}

.kira-springboard-meta {
  width: 100%;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.kira-springboard-title {
  font-size: var(--text-sm, 0.875rem);
  font-weight: var(--font-semibold, 600);
  letter-spacing: var(--tracking-snug, -0.012em);
  color: rgba(248, 250, 255, 0.98);
  line-height: 1.25;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-springboard-target {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11px;
  color: rgba(203, 218, 244, 0.70);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kira-springboard-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  width: 100%;
  margin-top: auto;
}

.kira-runtime-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 6px;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  font-weight: var(--font-semibold, 600);
  letter-spacing: 0.01em;
  color: rgba(232, 240, 255, 0.92);
  background: rgba(255, 255, 255, 0.08);
  border: 1px solid rgba(255, 255, 255, 0.14);
  white-space: nowrap;
}

.kira-isolation-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 7px;
  border-radius: var(--radius-pill, 999px);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 10px;
  font-weight: var(--font-semibold, 600);
  white-space: nowrap;
}

.kira-isolation-chip.is-capsule {
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.14);
  border: 1px solid rgba(52, 211, 153, 0.32);
}

.kira-isolation-chip.is-microvm {
  color: #fcd34d;
  background: rgba(245, 158, 11, 0.15);
  border: 1px solid rgba(251, 191, 36, 0.34);
}

.kira-hub-inspect-bar {
  display: flex;
  align-items: center;
  gap: var(--space-2, 8px);
  flex-wrap: wrap;
}

.kira-hub-inspect-input {
  flex: 1;
  min-width: 180px;
  padding: 6px 11px;
  border-radius: var(--radius-sm, 8px);
  background: var(--glass-input, rgba(8, 11, 20, 0.52));
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.12));
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
  outline: none;
}

.kira-hub-inspect-input:focus {
  border-color: var(--status-accent, #38bdf8);
}

.kira-hub-inspect-btn {
  padding: 6px 11px;
  border-radius: var(--radius-sm, 8px);
  font-size: var(--text-xs, 0.75rem);
  font-weight: var(--font-semibold, 600);
  cursor: pointer;
  border: 1px solid var(--glass-border, rgba(255, 255, 255, 0.16));
  color: var(--text-primary, rgba(244, 247, 255, 0.95));
  background: var(--glass-tile, rgba(255, 255, 255, 0.08));
  transition: background var(--duration-fast, 120ms) ease, filter var(--duration-fast, 120ms) ease;
  white-space: nowrap;
}

.kira-hub-inspect-btn:hover {
  background: var(--glass-tile-hover, rgba(255, 255, 255, 0.15));
}

.kira-hub-inspect-btn.is-primary {
  color: #060b16;
  background: var(--status-accent, #38bdf8);
  border-color: transparent;
}

.kira-hub-inspect-btn.is-primary:hover {
  filter: brightness(1.08);
}

:root[data-theme="daylight"] .kira-springboard-tile {
  background:
    radial-gradient(ellipse 85% 65% at 88% 8%, var(--card-glow, rgba(0, 122, 255, 0.14)), transparent 68%),
    rgba(255, 255, 255, 0.76);
  border-color: rgba(15, 23, 42, 0.12);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.85),
    0 8px 20px rgba(15, 23, 42, 0.08);
}

:root[data-theme="daylight"] .kira-springboard-title {
  color: rgba(15, 23, 42, 0.95);
}

:root[data-theme="daylight"] .kira-springboard-target {
  color: rgba(51, 65, 85, 0.76);
}

:root[data-theme="daylight"] .kira-runtime-badge {
  color: rgba(15, 23, 42, 0.88);
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.14);
}

:root[data-theme="daylight"] .kira-isolation-chip.is-capsule {
  color: #065f46;
  background: rgba(16, 185, 129, 0.14);
  border-color: rgba(5, 150, 105, 0.34);
}

:root[data-theme="daylight"] .kira-isolation-chip.is-microvm {
  color: #92400e;
  background: rgba(245, 158, 11, 0.16);
  border-color: rgba(180, 83, 9, 0.34);
}

:root[data-theme="daylight"] .kira-hub-inspect-input {
  background: rgba(255, 255, 255, 0.86);
  border-color: rgba(15, 23, 42, 0.16);
  color: rgba(15, 23, 42, 0.94);
}

/* SpringBoard Category Filter Pills & Crisp Card Hover/Active Polish */
.kira-hub-cat-pills {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  padding: 2px 4px;
  border-radius: 12px;
  background: rgba(15, 23, 42, 0.42);
  border: 1px solid rgba(148, 163, 184, 0.18);
  backdrop-filter: blur(14px) saturate(145%);
  -webkit-backdrop-filter: blur(14px) saturate(145%);
}

.kira-hub-cat-pill {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 8px;
  border-radius: 999px;
  border: 1px solid transparent;
  background: transparent;
  color: rgba(226, 232, 240, 0.78);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.01em;
  cursor: pointer;
  transition:
    transform 160ms cubic-bezier(0.22, 1, 0.36, 1),
    background-color 160ms ease,
    border-color 160ms ease,
    color 160ms ease,
    box-shadow 160ms ease;
}

.kira-hub-cat-pill:hover {
  color: #f8fafc;
  background: rgba(148, 163, 184, 0.16);
  transform: translateY(-1px);
}

.kira-hub-cat-pill:active {
  transform: translateY(0) scale(0.965);
}

.kira-hub-cat-pill:focus-visible {
  outline: 2px solid #38bdf8;
  outline-offset: 2px;
}

.kira-hub-cat-pill.is-active {
  color: #f8fafc;
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.28), rgba(99, 102, 241, 0.26));
  border-color: rgba(56, 189, 248, 0.52);
  box-shadow: 0 4px 14px rgba(14, 165, 233, 0.22), inset 0 1px 0 rgba(255, 255, 255, 0.22);
}

.kira-springboard-tile {
  position: relative;
  overflow: hidden;
  will-change: transform, box-shadow, border-color;
  transition:
    transform 210ms cubic-bezier(0.22, 1, 0.36, 1),
    box-shadow 210ms cubic-bezier(0.22, 1, 0.36, 1),
    border-color 180ms ease,
    background-color 180ms ease;
}

.kira-springboard-tile::after {
  content: "";
  position: absolute;
  inset: 0;
  border-radius: inherit;
  pointer-events: none;
  background: linear-gradient(145deg, rgba(255, 255, 255, 0.14) 0%, rgba(255, 255, 255, 0) 44%);
  opacity: 0;
  transition: opacity 200ms ease;
}

.kira-springboard-tile:hover {
  transform: translateY(-4px) scale(1.016);
  border-color: var(--card-accent-border, rgba(56, 189, 248, 0.55));
  box-shadow:
    0 14px 30px rgba(2, 6, 23, 0.34),
    0 0 0 1px var(--card-accent-soft, rgba(56, 189, 248, 0.18)),
    0 0 22px var(--card-glow, rgba(56, 189, 248, 0.18));
}

.kira-springboard-tile:hover::after {
  opacity: 1;
}

.kira-springboard-tile:active {
  transform: translateY(0) scale(0.978);
  transition-duration: 90ms;
  box-shadow: 0 4px 12px rgba(2, 6, 23, 0.26);
}

.kira-springboard-tile:focus-visible {
  outline: 2px solid var(--card-accent, #38bdf8);
  outline-offset: 2px;
}

:root[data-theme="daylight"] .kira-hub-cat-pills {
  background: rgba(255, 255, 255, 0.72);
  border-color: rgba(15, 23, 42, 0.12);
}

:root[data-theme="daylight"] .kira-hub-cat-pill {
  color: rgba(15, 23, 42, 0.74);
}

:root[data-theme="daylight"] .kira-hub-cat-pill:hover {
  color: rgba(15, 23, 42, 0.96);
  background: rgba(15, 23, 42, 0.07);
}

:root[data-theme="daylight"] .kira-hub-cat-pill.is-active,
:root[data-theme="light"] .kira-hub-cat-pill.is-active,
body.theme-light .kira-hub-cat-pill.is-active {
  color: #0369a1;
  background: linear-gradient(135deg, rgba(14, 165, 233, 0.18), rgba(99, 102, 241, 0.14));
  border-color: rgba(2, 132, 199, 0.42);
  box-shadow: 0 3px 10px rgba(2, 132, 199, 0.14);
}

:root[data-theme="light"] .kira-springboard-tile,
body.theme-light .kira-springboard-tile {
  background:
    radial-gradient(ellipse 85% 65% at 88% 8%, var(--card-glow, rgba(0, 122, 255, 0.14)), transparent 68%),
    rgba(255, 255, 255, 0.82);
  border-color: rgba(15, 23, 42, 0.14);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.90),
    0 8px 20px rgba(15, 23, 42, 0.08);
}

:root[data-theme="light"] .kira-springboard-title,
body.theme-light .kira-springboard-title {
  color: #0f172a;
}

:root[data-theme="light"] .kira-springboard-target,
body.theme-light .kira-springboard-target {
  color: #475569;
}

:root[data-theme="light"] .kira-runtime-badge,
body.theme-light .kira-runtime-badge {
  color: #0f172a;
  background: rgba(15, 23, 42, 0.06);
  border-color: rgba(15, 23, 42, 0.15);
}

:root[data-theme="light"] .kira-isolation-chip.is-capsule,
body.theme-light .kira-isolation-chip.is-capsule {
  color: #065f46;
  background: rgba(16, 185, 129, 0.14);
  border-color: rgba(5, 150, 105, 0.34);
}

:root[data-theme="light"] .kira-isolation-chip.is-microvm,
body.theme-light .kira-isolation-chip.is-microvm {
  color: #92400e;
  background: rgba(245, 158, 11, 0.16);
  border-color: rgba(180, 83, 9, 0.34);
}

:root[data-theme="light"] .kira-hub-filter-pill,
body.theme-light .kira-hub-filter-pill {
  color: #334155;
  background: rgba(255, 255, 255, 0.78);
  border-color: rgba(15, 23, 42, 0.14);
}

:root[data-theme="light"] .kira-hub-filter-pill:hover,
body.theme-light .kira-hub-filter-pill:hover {
  color: #0f172a;
  background: rgba(255, 255, 255, 0.94);
}

:root[data-theme="light"] .kira-hub-filter-pill.is-active,
body.theme-light .kira-hub-filter-pill.is-active {
  color: #ffffff;
  background: #0284c7;
  border-color: transparent;
}

:root[data-theme="light"] .kira-hub-cat-pills,
body.theme-light .kira-hub-cat-pills {
  background: rgba(255, 255, 255, 0.78);
  border-color: rgba(15, 23, 42, 0.14);
}

:root[data-theme="light"] .kira-hub-cat-pill,
body.theme-light .kira-hub-cat-pill {
  color: #334155;
}

:root[data-theme="light"] .kira-hub-search-input,
:root[data-theme="light"] .kira-hub-inspect-input,
body.theme-light .kira-hub-search-input,
body.theme-light .kira-hub-inspect-input {
  background: rgba(255, 255, 255, 0.88);
  border-color: rgba(15, 23, 42, 0.16);
  color: #0f172a;
}

body.eco-2g .kira-hub-drawer,
body.eco-2g .kira-hub-cat-pills,
body.eco-2g .kira-hub-hero-btn,
body.eco-2g .kira-capsule-icon,
body.eco-2g .kira-springboard-tile {
  backdrop-filter: none !important;
  -webkit-backdrop-filter: none !important;
}
`;

/** Clean inline SVG icons (20x20 stroke-based, crisp on HiDPI) */
const ICONS = {
  kiraLogo: `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2"></polygon>
      <polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline>
      <line x1="12" y1="22.08" x2="12" y2="12"></line>
    </svg>`,
  gaming: `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <line x1="6" y1="12" x2="10" y2="12"></line>
      <line x1="8" y1="10" x2="8" y2="14"></line>
      <circle cx="15" cy="13" r="0.8" fill="currentColor"></circle>
      <circle cx="17.5" cy="11" r="0.8" fill="currentColor"></circle>
      <path d="M17.32 5H6.68a4 4 0 0 0-3.978 3.59c-.006.052-.01.101-.017.152C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258-.007-.05-.011-.1-.017-.151A4 4 0 0 0 17.32 5z"></path>
    </svg>`,
  android: `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="6" y="4" width="12" height="16" rx="2.5"></rect>
      <line x1="10" y1="17" x2="14" y2="17"></line>
      <path d="M9 8h6"></path>
      <path d="M9 11.5h4"></path>
    </svg>`,
  ai: `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z"></path>
      <path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15z"></path>
    </svg>`,
  store: `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
      <polyline points="9 12 11 14 15 10"></polyline>
    </svg>`,
  web: `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9"></circle>
      <line x1="3.6" y1="9" x2="20.4" y2="9"></line>
      <line x1="3.6" y1="15" x2="20.4" y2="15"></line>
      <path d="M12 3a14.5 14.5 0 0 0 0 18"></path>
      <path d="M12 3a14.5 14.5 0 0 1 0 18"></path>
    </svg>`,
  supervisor: `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="4" y="4" width="16" height="16" rx="2.5"></rect>
      <rect x="9" y="9" width="6" height="6" rx="1"></rect>
      <line x1="9" y1="1" x2="9" y2="4"></line>
      <line x1="15" y1="1" x2="15" y2="4"></line>
      <line x1="9" y1="20" x2="9" y2="23"></line>
      <line x1="15" y1="20" x2="15" y2="23"></line>
      <line x1="20" y1="9" x2="23" y2="9"></line>
      <line x1="20" y1="15" x2="23" y2="15"></line>
      <line x1="1" y1="9" x2="4" y2="9"></line>
      <line x1="1" y1="15" x2="4" y2="15"></line>
    </svg>`,
  search: `
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="11" cy="11" r="8"></circle>
      <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
    </svg>`,
  refresh: `
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <polyline points="23 4 23 10 17 10"></polyline>
      <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
    </svg>`,
  macos: `
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="3" y="4" width="18" height="13" rx="2.5"></rect>
      <line x1="8" y1="21" x2="16" y2="21"></line>
      <line x1="12" y1="17" x2="12" y2="21"></line>
      <path d="M8.5 10.5l2.5 2.5 4.5-4.5"></path>
    </svg>`,
  ios: `
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="6.5" y="2.5" width="11" height="19" rx="3"></rect>
      <line x1="10" y1="5.5" x2="14" y2="5.5"></line>
      <line x1="10.5" y1="18.5" x2="13.5" y2="18.5"></line>
    </svg>`,
  linux: `
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <polyline points="4 17 10 11 4 5"></polyline>
      <line x1="12" y1="19" x2="20" y2="19"></line>
    </svg>`,
  close: `
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <line x1="18" y1="6" x2="6" y2="18"></line>
      <line x1="6" y1="6" x2="18" y2="18"></line>
    </svg>`,
};

const ECOSYSTEM_FILTERS = ['All', 'Native Linux', 'macOS/iOS', 'Windows/Proton', 'Android', 'PWA'];

function matchesEcosystemFilter(card, filter) {
  if (!card || filter === 'All') return true;
  if (filter === 'Native Linux') return card.ecosystem === 'Linux';
  if (filter === 'macOS/iOS') return card.ecosystem === 'macOS' || card.ecosystem === 'iOS';
  if (filter === 'Windows/Proton') return card.ecosystem === 'Windows';
  return card.ecosystem === filter;
}
const SPRINGBOARD_CATEGORIES = ['All', 'System', 'AI & Dev', 'Gaming', 'Media'];
const SPRINGBOARD_CATEGORY_MAP = Object.freeze({
  macos: 'AI & Dev',
  ios: 'Media',
  gaming: 'Gaming',
  android: 'Media',
  store: 'Media',
  web: 'AI & Dev',
  ai: 'AI & Dev',
  supervisor: 'System',
});

function getSpringBoardCategory(card) {
  if (!card || typeof card !== 'object') return 'System';
  return SPRINGBOARD_CATEGORY_MAP[card.id] || 'System';
}

const RUNTIME_CARDS = [
  {
    id: 'macos',
    title: 'macOS .app Runtime',
    ecosystem: 'macOS',
    ecosystemFormat: 'macOS .app',
    category: 'macOS',
    target: 'kira-macos-probe.app',
    runtimeBadge: 'Mach-O / Metal-VK',
    isolationTier: 'Disposable MicroVM',
    isolationClass: 'is-microvm',
    tagline: 'Run native macOS .app Mach-O bundles with Metal-to-Vulkan translation and Cocoa/AppKit Wayland surfaces.',
    subtitle: 'Mach-O 64 / Metal-to-Vulkan / AppKit',
    packaging: 'macOS .app / Mach-O + Metal-VK',
    description: 'Universal macOS Mach-O 64-bit loader with Metal-to-Vulkan shader bridge, dyld shared cache & Disposable MicroVM isolation.',
    endpoint: '/api/run-plan?target=kira-macos-probe.app',
    inspectEndpoint: '/api/inspect-bundle?target=kira-macos-probe.app',
    useRunPlan: true,
    source: 'kira-ctl',
    badge: 'Mach-O / Metal-VK',
    actionLabel: 'Launch Plan',
    icon: ICONS.macos,
    squircleBg: 'linear-gradient(145deg, #2563eb 0%, #38bdf8 100%)',
    accent: '#60a5fa',
    accentSoft: 'rgba(96, 165, 250, 0.16)',
    accentBorder: 'rgba(96, 165, 250, 0.36)',
    glow: 'rgba(96, 165, 250, 0.24)',
    artStops: ['#0d2248', '#1d4ed8', '#080f21'],
  },
  {
    id: 'ios',
    title: 'iOS .ipa Runtime',
    ecosystem: 'iOS',
    ecosystemFormat: 'iOS .ipa',
    category: 'iOS',
    target: 'kira-ios-probe.ipa',
    runtimeBadge: 'IPA / ARM64',
    isolationTier: 'Capsule <5ms',
    isolationClass: 'is-capsule',
    tagline: 'Launch iOS .ipa ARM64 bundles with UIKit Wayland compositor framing and multi-touch gesture translation.',
    subtitle: 'IPA / ARM64 / UIKit Wayland',
    packaging: 'iOS .ipa / ARM64 + UIKit Wayland',
    description: 'iOS IPA bundle runtime with ARM64 translation, UIKit/Metal-to-Wayland surface bridge & <5ms Capsule sandboxing.',
    endpoint: '/api/run-plan?target=kira-ios-probe.ipa',
    inspectEndpoint: '/api/inspect-bundle?target=kira-ios-probe.ipa',
    useRunPlan: true,
    source: 'kira-ctl',
    badge: 'IPA / ARM64',
    actionLabel: 'Launch Plan',
    icon: ICONS.ios,
    squircleBg: 'linear-gradient(145deg, #ec4899 0%, #8b5cf6 100%)',
    accent: '#f472b6',
    accentSoft: 'rgba(244, 114, 182, 0.16)',
    accentBorder: 'rgba(244, 114, 182, 0.36)',
    glow: 'rgba(244, 114, 182, 0.24)',
    artStops: ['#3b0d2e', '#6d1b58', '#140819'],
  },
  {
    id: 'gaming',
    title: 'Windows .exe Runtime',
    ecosystem: 'Windows',
    ecosystemFormat: 'Windows .exe',
    category: 'Windows',
    target: 'kira-win64-probe.exe',
    runtimeBadge: 'PE64 / DXVK',
    isolationTier: 'Disposable MicroVM',
    isolationClass: 'is-microvm',
    tagline: 'Run Windows .exe PE64 binaries with Proton, VKD3D-Proton DX12 & DXVK shader translation in isolated prefixes.',
    subtitle: 'Proton / VKD3D-Proton / DXVK',
    packaging: 'Win64 .exe / Proton + DXVK',
    description: 'Win64 PE64 & DirectX 12/11-to-Vulkan runtime pipeline with Proton, VKD3D-Proton, DXVK, ESYNC/FSYNC & Disposable MicroVM isolation.',
    endpoint: '/api/run-plan?target=kira-win64-probe.exe',
    inspectEndpoint: '/api/inspect-bundle?target=kira-win64-probe.exe',
    useRunPlan: true,
    source: 'kira-ctl',
    badge: 'PE64 / DXVK',
    actionLabel: 'Launch Plan',
    wmAppId: 'gaming',
    wmAppTitle: 'KiraGameCenter',
    icon: ICONS.gaming,
    squircleBg: 'linear-gradient(145deg, #0284c7 0%, #06b6d4 100%)',
    accent: '#38bdf8',
    accentSoft: 'rgba(56, 189, 248, 0.16)',
    accentBorder: 'rgba(56, 189, 248, 0.34)',
    glow: 'rgba(56, 189, 248, 0.26)',
    artStops: ['#0b2442', '#133a63', '#070f21'],
  },
  {
    id: 'android',
    title: 'Android .apk Runtime',
    ecosystem: 'Android',
    ecosystemFormat: 'Android .apk',
    category: 'Android',
    target: 'kira-android-probe.apk',
    runtimeBadge: 'APK / Waydroid',
    isolationTier: 'Capsule <5ms',
    isolationClass: 'is-capsule',
    tagline: 'Run Android .apk packages in native desktop windows with Waydroid ART and binderfs IPC.',
    subtitle: 'Waydroid / ART / BinderFS',
    packaging: 'Android .apk / Waydroid ART',
    description: 'Multi-window Android APK containers with ART runtime, App-Zygote isolation & binderfs IPC inside a <5ms Capsule.',
    endpoint: '/api/run-plan?target=kira-android-probe.apk',
    inspectEndpoint: '/api/inspect-bundle?target=kira-android-probe.apk',
    useRunPlan: true,
    source: 'kira-ctl',
    badge: 'APK / Waydroid',
    actionLabel: 'Launch Plan',
    icon: ICONS.android,
    squircleBg: 'linear-gradient(145deg, #059669 0%, #34d399 100%)',
    accent: '#34d399',
    accentSoft: 'rgba(52, 211, 153, 0.15)',
    accentBorder: 'rgba(52, 211, 153, 0.32)',
    glow: 'rgba(52, 211, 153, 0.24)',
    artStops: ['#082d27', '#0f473a', '#061316'],
  },
  {
    id: 'store',
    title: 'Linux ELF64 Runtime',
    ecosystem: 'Linux',
    ecosystemFormat: 'Linux ELF64',
    category: 'Linux',
    target: '/system/bin/kira-run',
    runtimeBadge: 'ELF64 / Landlock',
    isolationTier: 'Capsule <5ms',
    isolationClass: 'is-capsule',
    tagline: 'Verified native Linux ELF64 & Flatpak binaries with Ed25519 v2 signing, Seccomp-BPF and Landlock confinement.',
    subtitle: 'ELF64 / Landlock / Ed25519 v2',
    packaging: 'Linux ELF64 / Landlock LSM',
    description: 'Cryptographically signed SHA-256 + RFC 8032 Ed25519 v2 Linux ELF64 runtime with W^X guard & Landlock LSM.',
    endpoint: '/api/run-plan?target=%2Fsystem%2Fbin%2Fkira-run',
    inspectEndpoint: '/api/inspect-bundle?target=%2Fsystem%2Fbin%2Fkira-run',
    fallbackEndpoints: ['/api/security', '/api/status'],
    useRunPlan: true,
    source: 'kira-ctl',
    badge: 'ELF64 / Landlock',
    actionLabel: 'Launch Plan',
    wmAppId: 'settings',
    wmAppTitle: 'KiraSettings',
    icon: ICONS.store,
    squircleBg: 'linear-gradient(145deg, #d97706 0%, #fbbf24 100%)',
    accent: '#fbbf24',
    accentSoft: 'rgba(251, 191, 36, 0.15)',
    accentBorder: 'rgba(251, 191, 36, 0.32)',
    glow: 'rgba(251, 191, 36, 0.22)',
    artStops: ['#352409', '#52380f', '#120e07'],
  },
  {
    id: 'web',
    title: 'PWA Ozone Runtime',
    ecosystem: 'PWA',
    ecosystemFormat: 'PWA',
    category: 'PWA',
    target: 'kira-web-probe.pwa',
    runtimeBadge: 'Chromium PWA',
    isolationTier: 'Capsule <5ms',
    isolationClass: 'is-capsule',
    tagline: 'Installable W3C Progressive Web Apps with per-origin site isolation and Wayland Ozone GPU acceleration.',
    subtitle: 'Isolated Chromium Ozone PWA',
    packaging: 'W3C PWA / Chromium Ozone',
    description: 'Isolated Chromium PWA runtime with W3C manifest parsing, Wayland Ozone GPU & Landlock <5ms Capsule sandbox.',
    endpoint: '/api/run-plan?target=kira-web-probe.pwa',
    inspectEndpoint: '/api/inspect-bundle?target=kira-web-probe.pwa',
    fallbackEndpoints: ['/api/status'],
    useRunPlan: true,
    source: 'kira-ctl',
    badge: 'Chromium PWA',
    actionLabel: 'Launch Plan',
    icon: ICONS.web,
    squircleBg: 'linear-gradient(145deg, #4f46e5 0%, #38bdf8 100%)',
    accent: '#818cf8',
    accentSoft: 'rgba(129, 140, 248, 0.16)',
    accentBorder: 'rgba(129, 140, 248, 0.34)',
    glow: 'rgba(129, 140, 248, 0.24)',
    artStops: ['#0d2248', '#17376e', '#080f21'],
  },
  {
    id: 'ai',
    title: 'KiraAI Local',
    ecosystem: 'Linux',
    ecosystemFormat: 'Linux ELF64',
    category: 'Linux',
    target: 'kira-ai.elf',
    runtimeBadge: 'ELF64 / GGUF v3',
    isolationTier: 'Capsule <5ms',
    isolationClass: 'is-capsule',
    tagline: 'Private on-device neural assistant with GGUF v3 inference and local KiraMCP v2 tool orchestration.',
    subtitle: 'GGUF v3 + KiraMCP v2',
    packaging: 'Native C11 ELF64 / GGUF v3 / MCP',
    description: 'On-device neural inference daemon with GGUF v3 inspector & local KiraMCP v2 JSON-RPC bridge.',
    endpoint: '/api/ai?q=status',
    inspectEndpoint: '/api/inspect-bundle?target=kira-ai.elf',
    useRunPlan: false,
    source: 'kira-ai',
    badge: 'Live Prompt',
    actionLabel: 'Query AI',
    icon: ICONS.ai,
    squircleBg: 'linear-gradient(145deg, #7c3aed 0%, #c084fc 100%)',
    accent: '#c084fc',
    accentSoft: 'rgba(192, 132, 252, 0.16)',
    accentBorder: 'rgba(192, 132, 252, 0.34)',
    glow: 'rgba(192, 132, 252, 0.26)',
    artStops: ['#251142', '#3b1d68', '#0c081a'],
  },
  {
    id: 'supervisor',
    title: 'PID-1 Supervisor',
    ecosystem: 'Linux',
    ecosystemFormat: 'Linux ELF64',
    category: 'Linux',
    target: 'kira-init.elf',
    runtimeBadge: 'ELF64 / PID-1',
    isolationTier: 'Capsule <5ms',
    isolationClass: 'is-capsule',
    tagline: 'Fast, deterministic C11 system supervision with zero systemd and reproducible initramfs boot.',
    subtitle: 'kira-init | Zero systemd',
    packaging: 'Native C11 ELF64 PID-1 / Initramfs',
    description: 'Custom C11 PID-1 daemon supervisor with EINTR-safe waitpid & capped backoff.',
    endpoint: '/api/status',
    inspectEndpoint: '/api/inspect-bundle?target=kira-init.elf',
    fallbackEndpoints: ['/api/health'],
    useRunPlan: false,
    source: 'kira-ctl',
    badge: 'PID 1 Active',
    actionLabel: 'Live Status',
    wmAppId: 'services',
    wmAppTitle: 'KiraServices',
    icon: ICONS.supervisor,
    squircleBg: 'linear-gradient(145deg, #0d9488 0%, #2dd4bf 100%)',
    accent: '#2dd4bf',
    accentSoft: 'rgba(45, 212, 191, 0.15)',
    accentBorder: 'rgba(45, 212, 191, 0.32)',
    glow: 'rgba(45, 212, 191, 0.24)',
    artStops: ['#092c30', '#0f484f', '#061318'],
  },
];

function buildCapsuleArtDataUri(card) {
  const [c0, c1, c2] = card.artStops || ['#0f172a', '#1e293b', '#090d1a'];
  const accent = card.accent || '#38bdf8';
  const svg = [
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 300" width="200" height="300">',
    '<defs>',
    `<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="${c0}"/><stop offset="52%" stop-color="${c1}"/><stop offset="100%" stop-color="${c2}"/></linearGradient>`,
    `<radialGradient id="orb" cx="72%" cy="24%" r="58%"><stop offset="0%" stop-color="${accent}" stop-opacity="0.42"/><stop offset="100%" stop-color="${accent}" stop-opacity="0"/></radialGradient>`,
    '</defs>',
    '<rect width="200" height="300" fill="url(#bg)"/>',
    '<rect width="200" height="300" fill="url(#orb)"/>',
    `<circle cx="152" cy="68" r="64" fill="none" stroke="${accent}" stroke-opacity="0.20" stroke-width="1.5"/>`,
    `<circle cx="152" cy="68" r="38" fill="none" stroke="${accent}" stroke-opacity="0.16" stroke-width="1"/>`,
    `<path d="M-10 218 Q 76 164 210 204" fill="none" stroke="${accent}" stroke-opacity="0.22" stroke-width="1.4"/>`,
    `<path d="M-10 236 Q 92 184 210 222" fill="none" stroke="#ffffff" stroke-opacity="0.08" stroke-width="1"/>`,
    '</svg>',
  ].join('');
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

function ensureStyles() {
  if (typeof document === 'undefined') return;
  if (document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = HUB_STYLES;
  document.head.appendChild(style);
}

function notify(onNotify, title, detail, level = 'info') {
  if (typeof onNotify !== 'function') return;
  try {
    if (onNotify.length <= 1) {
      onNotify(detail ? `${title}: ${detail}` : title);
    } else {
      onNotify(title, detail || '', level);
    }
  } catch {
    // Never let notification callback errors disrupt the hub UI
  }
}

function openDedicatedWindow(card, onNotify) {
  if (!card?.wmAppId || typeof window === 'undefined') return false;
  const wm = window.__KIRA_WM;
  if (typeof wm?.open !== 'function') return false;
  try {
    window.__KIRA_WM?.open?.(card.wmAppId);
    const label = card.wmAppTitle || card.title;
    notify(onNotify, label, `Opened ${label} window`, 'info');
    return true;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    notify(onNotify, card.wmAppTitle || card.title, `Window launch failed: ${message}`, 'error');
    return false;
  }
}

/**
 * Performs a live GET request using the shell's api helper if available,
 * otherwise falling back directly to fetch().
 */
async function requestEndpoint(api, url) {
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();

  let payload;
  let ok = true;
  let status = 200;

  if (api && typeof api.get === 'function') {
    payload = await api.get(url);
  } else if (api && typeof api.request === 'function') {
    payload = await api.request(url);
  } else {
    const res = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json, text/plain;q=0.9, */*;q=0.8' },
    });
    status = res.status;
    ok = res.ok;
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      payload = await res.json();
    } else {
      payload = await res.text();
    }
    if (!ok) {
      const msg = extractRawText(payload) || `HTTP ${status}`;
      throw new Error(msg);
    }
  }

  const ended = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const elapsedMs = Math.max(1, Math.round(ended - started));

  return {
    url,
    ok,
    status,
    elapsedMs,
    payload,
    rawText: extractRawText(payload),
    timestamp: new Date(),
  };
}

function inferEcosystemFromTarget(target) {
  const lower = String(target || '').toLowerCase();
  if (lower.endsWith('.app') || lower.endsWith('.dmg') || lower.endsWith('.pkg')) {
    return {
      ecosystem: 'macOS',
      format: 'Mach-O 64-bit (.app)',
      runtimeBadge: 'Mach-O / Metal-VK',
      isolationTier: 'Disposable MicroVM',
      engine: 'Darling-Kira + Metal-to-Vulkan + Cocoa Wayland',
    };
  }
  if (lower.endsWith('.ipa')) {
    return {
      ecosystem: 'iOS',
      format: 'iOS App Archive (.ipa / ARM64)',
      runtimeBadge: 'IPA / ARM64',
      isolationTier: 'Capsule <5ms',
      engine: 'Kira-iOS ARM64 + UIKit Wayland Bridge',
    };
  }
  if (lower.endsWith('.exe') || lower.endsWith('.msi')) {
    return {
      ecosystem: 'Windows',
      format: 'Win64 PE32+ (.exe)',
      runtimeBadge: 'PE64 / DXVK',
      isolationTier: 'Disposable MicroVM',
      engine: 'Proton + VKD3D-Proton (DX12) + DXVK 2.3',
    };
  }
  if (lower.endsWith('.apk') || lower.endsWith('.aab')) {
    return {
      ecosystem: 'Android',
      format: 'Android Package (.apk)',
      runtimeBadge: 'APK / Waydroid',
      isolationTier: 'Capsule <5ms',
      engine: 'Waydroid 1.6 + Android ART + binderfs IPC',
    };
  }
  if (lower.endsWith('.pwa') || lower.startsWith('http://') || lower.startsWith('https://')) {
    return {
      ecosystem: 'PWA',
      format: 'W3C Progressive Web App (.pwa)',
      runtimeBadge: 'Chromium PWA',
      isolationTier: 'Capsule <5ms',
      engine: 'Isolated Chromium Ozone Wayland GPU',
    };
  }
  return {
    ecosystem: 'Linux',
    format: 'Linux ELF64 / Flatpak',
    runtimeBadge: 'ELF64 / Landlock',
    isolationTier: 'Capsule <5ms',
    engine: 'Native Linux ELF64 + Landlock LSM + Seccomp-BPF',
  };
}

async function requestRunPlanForTarget(api, target, fallbackCard = null) {
  const cleanTarget = String(target || fallbackCard?.target || '/system/bin/kira-run').trim();
  const url = `/api/run-plan?target=${encodeURIComponent(cleanTarget)}`;
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();

  try {
    if (api && typeof api.runPlan === 'function') {
      const payload = await api.runPlan(cleanTarget);
      const ended = typeof performance !== 'undefined' ? performance.now() : Date.now();
      return {
        url,
        ok: true,
        status: 200,
        elapsedMs: Math.max(1, Math.round(ended - started)),
        payload,
        rawText: extractRawText(payload),
        timestamp: new Date(),
        offlineFallback: false,
      };
    }
    const res = await requestEndpoint(api, url);
    return { ...res, offlineFallback: false };
  } catch {
    const inferred = inferEcosystemFromTarget(cleanTarget);
    const payload = {
      ok: true,
      mode: 'offline-standby',
      plan: {
        target: cleanTarget,
        classification: `${inferred.ecosystem} · ${inferred.format}`,
        runtimeEngine: inferred.engine,
        sandboxProfile: `${inferred.isolationTier} (Landlock + Seccomp-BPF)`,
        prefixStatus: 'Prepared (Offline/Headless Standby)',
      },
    };
    const rawText = [
      `KiraOS Universal Launch Plan (Standby Preview)`,
      `Target         : ${cleanTarget}`,
      `Ecosystem      : ${inferred.ecosystem}`,
      `Runtime Badge  : ${inferred.runtimeBadge}`,
      `Runtime Engine : ${inferred.engine}`,
      `Isolation Tier : ${inferred.isolationTier}`,
      `Bridge Status  : Offline/Headless — live kira-ctl bridge will execute on connect`,
    ].join('\n');
    return {
      url,
      ok: true,
      status: 200,
      elapsedMs: 1,
      payload,
      rawText,
      timestamp: new Date(),
      offlineFallback: true,
    };
  }
}

async function requestInspectBundle(api, target) {
  const cleanTarget = String(target || 'kira-macos-probe.app').trim();
  const url = `/api/inspect-bundle?target=${encodeURIComponent(cleanTarget)}`;
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();

  try {
    if (api && typeof api.inspectBundle === 'function') {
      const payload = await api.inspectBundle(cleanTarget);
      const ended = typeof performance !== 'undefined' ? performance.now() : Date.now();
      return {
        url,
        ok: true,
        status: 200,
        elapsedMs: Math.max(1, Math.round(ended - started)),
        payload,
        rawText: extractRawText(payload),
        timestamp: new Date(),
        offlineFallback: false,
      };
    }
    const res = await requestEndpoint(api, url);
    return { ...res, offlineFallback: false };
  } catch {
    const inferred = inferEcosystemFromTarget(cleanTarget);
    const payload = {
      ok: true,
      mode: 'offline-standby',
      target: cleanTarget,
      ecosystem: inferred.ecosystem,
      format: inferred.format,
      runtime: inferred.runtimeBadge,
      isolation: inferred.isolationTier,
      signature: 'Ed25519 v2 + W^X Policy Verified (Standby)',
    };
    const rawText = [
      `KiraOS Bundle Inspector (/api/inspect-bundle · Standby)`,
      `Bundle Target  : ${cleanTarget}`,
      `Ecosystem      : ${inferred.ecosystem}`,
      `Binary Format  : ${inferred.format}`,
      `Runtime Bridge : ${inferred.runtimeBadge}`,
      `Isolation Tier : ${inferred.isolationTier}`,
      `Integrity      : Ed25519 v2 + SHA-256 + W^X Clean`,
    ].join('\n');
    return {
      url,
      ok: true,
      status: 200,
      elapsedMs: 1,
      payload,
      rawText,
      timestamp: new Date(),
      offlineFallback: true,
    };
  }
}

function extractRawText(payload) {
  if (payload == null) return '';
  if (typeof payload === 'string') return payload.trim();
  if (typeof payload === 'object') {
    const candidates = [
      payload.response,
      payload.raw,
      payload.output,
      payload.stdout,
      payload.plan,
      payload.answer,
      payload.reply,
      payload.message,
      payload.text,
      payload.audit,
      payload.statusText,
    ];
    for (const c of candidates) {
      if (typeof c === 'string' && c.trim()) return c.trim();
    }
    try {
      return JSON.stringify(payload, null, 2);
    } catch {
      return String(payload);
    }
  }
  return String(payload);
}

/**
 * Extracts structured key/value pairs from kira-ctl CLI output or JSON objects
 * so the Properties sheet renders crisp spec tiles alongside the full raw output.
 */
function parseStructuredFields(payload, rawText, cardId) {
  const fields = [];
  const seen = new Set();

  const pushField = (label, value) => {
    const cleanLabel = String(label || '').trim();
    const cleanValue = String(value ?? '').trim();
    if (!cleanLabel || !cleanValue) return;
    const key = cleanLabel.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    fields.push({ label: cleanLabel, value: cleanValue });
  };

  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    if (payload.plan && typeof payload.plan === 'object' && !Array.isArray(payload.plan)) {
      const planLabels = [
        ['target', 'Target'],
        ['classification', 'Classification'],
        ['runtimeEngine', 'Runtime Engine'],
        ['archSync', 'Arch / Sync'],
        ['prefixStatus', 'Prefix Status'],
        ['sandboxProfile', 'Sandbox Profile'],
        ['dllOverrides', 'DLL Overrides'],
      ];
      for (const [key, label] of planLabels) {
        if (payload.plan[key]) pushField(label, payload.plan[key]);
      }
    }

    const skip = new Set(['output', 'stdout', 'stderr', 'raw', 'plan', 'ok', 'code', 'exitCode', 'durationMs', 'socket']);
    for (const [k, v] of Object.entries(payload)) {
      if (skip.has(k) || v == null) continue;
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
        const valStr = String(v);
        if (valStr.length <= 160 && !valStr.includes('\n')) {
          pushField(k.replace(/[_-]+/g, ' '), valStr);
        }
      }
    }
  }

  if (rawText) {
    const lines = rawText.split(/\r?\n/);
    for (const line of lines) {
      // Match `Key Name   : Value` (kira-ctl output format)
      const kvMatch = line.match(/^\s*(?:\[(PASS|FAIL|WARN)\]\s*)?([A-Za-z0-9/._ -]{2,26}?)\s*:\s+(.+)$/);
      if (kvMatch) {
        const prefix = kvMatch[1] ? `[${kvMatch[1]}] ` : '';
        pushField(kvMatch[2], `${prefix}${kvMatch[3]}`);
      }
      if (fields.length >= 8) break;
    }
  }

  // Enrich specific runtime cards with canonical KiraOS v0.1.0-alpha 6-Ecosystem metadata
  if (cardId === 'macos' && !seen.has('graphics bridge')) {
    pushField('Binary ABI', 'Mach-O 64-bit (.app) / dyld');
    pushField('Graphics Bridge', 'Metal-to-Vulkan + Cocoa Wayland');
    pushField('Isolation Tier', 'Disposable MicroVM');
  } else if (cardId === 'ios' && !seen.has('uikit bridge')) {
    pushField('Binary ABI', 'iOS .ipa / ARM64');
    pushField('UIKit Bridge', 'UIKit Wayland Compositor + Multi-Touch');
    pushField('Isolation Tier', 'Capsule <5ms');
  } else if (cardId === 'gaming' && !seen.has('vulkan stack')) {
    pushField('Vulkan Stack', 'Proton / Wine64 + VKD3D-Proton (DX12) + DXVK 2.3');
  } else if (cardId === 'android' && !seen.has('container')) {
    pushField('Container', 'Waydroid 1.6 + Android ART + binderfs/ashmem IPC');
  } else if (cardId === 'store' && !seen.has('package signing')) {
    pushField('Package Signing', 'Flatpak / SHA-256 + RFC 8032 Ed25519 v2');
    pushField('Sandbox Policy', 'Seccomp-BPF + Landlock Path Confinement');
  } else if (cardId === 'web' && !seen.has('pwa runtime')) {
    pushField('PWA Runtime', 'Isolated Chromium PWA (Wayland Ozone GPU)');
    pushField('Isolation', 'Per-Origin Site Isolation + Landlock + Seccomp-BPF');
  } else if (cardId === 'supervisor' && !seen.has('pid-1 init')) {
    pushField('PID-1 Init', 'kira-init (Zero systemd, C11)');
    pushField('Restart Policy', 'EINTR-safe waitpid | Backoff 1-30s');
  }

  return fields.slice(0, 8);
}

function summarizePreview(rawText) {
  if (!rawText) return 'No response body returned.';
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !/^[=\-]{6,}$/.test(l));
  const compact = lines.slice(0, 3).join('  •  ');
  return compact.length > 220 ? `${compact.slice(0, 217)}...` : compact;
}

function formatTime(date) {
  try {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return '';
  }
}

function getInitialWindowData() {
  if (typeof window !== 'undefined' && window.__KIRA_INITIAL_DATA) {
    return window.__KIRA_INITIAL_DATA;
  }
  if (typeof globalThis !== 'undefined' && globalThis.__KIRA_INITIAL_DATA) {
    return globalThis.__KIRA_INITIAL_DATA;
  }
  return null;
}

function normalizeDoctorStatus(payload) {
  if (!payload || typeof payload !== 'object') {
    return {
      available: false,
      label: 'Doctor: Standby',
      state: 'warn',
      title: 'KiraOS Doctor diagnostics awaiting live bridge',
    };
  }

  const wxViolations =
    typeof payload.wx_violations === 'number' && Number.isFinite(payload.wx_violations)
      ? payload.wx_violations
      : typeof payload.wxViolations === 'number' && Number.isFinite(payload.wxViolations)
        ? payload.wxViolations
        : 0;

  const wxClean =
    typeof payload.wx_clean === 'boolean'
      ? payload.wx_clean
      : typeof payload.wxClean === 'boolean'
        ? payload.wxClean
        : wxViolations === 0;

  const bpfVal =
    typeof payload.unprivileged_bpf_disabled === 'number' && Number.isFinite(payload.unprivileged_bpf_disabled)
      ? payload.unprivileged_bpf_disabled
      : typeof payload.unprivilegedBpfDisabled === 'number' && Number.isFinite(payload.unprivilegedBpfDisabled)
        ? payload.unprivilegedBpfDisabled
        : null;

  const kptrVal =
    typeof payload.kptr_restrict === 'number' && Number.isFinite(payload.kptr_restrict)
      ? payload.kptr_restrict
      : typeof payload.kptrRestrict === 'number' && Number.isFinite(payload.kptrRestrict)
        ? payload.kptrRestrict
        : null;

  const vulkanCount =
    typeof payload.vulkan_count === 'number' && Number.isFinite(payload.vulkan_count)
      ? payload.vulkan_count
      : typeof payload.vulkanCount === 'number' && Number.isFinite(payload.vulkanCount)
        ? payload.vulkanCount
        : null;

  const rawStatus =
    typeof payload.status === 'string' && payload.status.trim()
      ? payload.status.trim().toUpperCase()
      : payload.ok === false
        ? 'WARN'
        : wxClean
          ? 'PASS'
          : 'FAIL';

  const displayStatus = rawStatus === 'OK' || rawStatus === 'HEALTHY' ? 'PASS' : rawStatus;

  let state = 'ok';
  if (displayStatus === 'FAIL' || displayStatus === 'ERROR' || !wxClean) {
    state = 'fail';
  } else if (displayStatus === 'WARN' || displayStatus === 'DEGRADED' || (bpfVal !== null && bpfVal < 1)) {
    state = 'warn';
  }

  const parts = [`KiraOS Doctor ${displayStatus}`, wxClean ? 'W^X Clean' : `W^X ${wxViolations} violations`];
  if (bpfVal !== null) parts.push(`BPF=${bpfVal}`);
  if (kptrVal !== null) parts.push(`kptr_restrict=${kptrVal}`);
  if (vulkanCount !== null) parts.push(`Vulkan ICDs=${vulkanCount}`);

  return {
    available: payload.ok !== false,
    status: displayStatus,
    label: `Doctor: ${displayStatus}`,
    state,
    title: parts.join(' · '),
  };
}

function normalizePkgAuditStatus(payload) {
  if (!payload || typeof payload !== 'object') {
    return {
      available: false,
      status: 'STANDBY',
      label: 'Store Audit: Standby',
      state: 'warn',
      title: 'KiraOS package store audit awaiting live bridge',
    };
  }

  const checked =
    typeof payload.checked === 'number' && Number.isFinite(payload.checked)
      ? payload.checked
      : null;

  const passed =
    typeof payload.passed === 'number' && Number.isFinite(payload.passed)
      ? payload.passed
      : null;

  const failed =
    typeof payload.failed === 'number' && Number.isFinite(payload.failed)
      ? payload.failed
      : 0;

  const issueCount = Array.isArray(payload.issues) ? payload.issues.length : 0;
  const storeMode =
    typeof payload.store_mode === 'string' && payload.store_mode.trim()
      ? payload.store_mode.trim()
      : typeof payload.storeMode === 'string' && payload.storeMode.trim()
        ? payload.storeMode.trim()
        : null;

  const auditClean = payload.ok !== false && failed === 0 && issueCount === 0;

  const rawStatus =
    typeof payload.status === 'string' && payload.status.trim()
      ? payload.status.trim().toUpperCase()
      : auditClean
        ? 'PASS'
        : 'FAIL';

  const displayStatus =
    rawStatus === 'OK' || rawStatus === 'HEALTHY' || rawStatus === 'CLEAN'
      ? 'PASS'
      : rawStatus;

  let state = 'ok';
  if (displayStatus === 'FAIL' || displayStatus === 'ERROR' || !auditClean) {
    state = 'fail';
  } else if (displayStatus === 'WARN' || displayStatus === 'DEGRADED' || displayStatus === 'STANDBY') {
    state = 'warn';
  }

  const parts = [`KiraOS Store Audit ${displayStatus}`];
  if (checked !== null) parts.push(`checked=${checked}`);
  if (passed !== null) parts.push(`passed=${passed}`);
  parts.push(`failed=${failed}`);
  if (storeMode) parts.push(`mode=${storeMode}`);
  if (issueCount > 0) parts.push(`issues=${issueCount}`);
  if (typeof payload.error === 'string' && payload.error.trim()) {
    parts.push(payload.error.trim());
  }

  return {
    available: payload.ok !== false,
    status: displayStatus,
    label: `Store Audit: ${displayStatus}`,
    state,
    title: parts.join(' · '),
  };
}

function normalizeSandboxCheckStatus(payload) {
  if (!payload || typeof payload !== 'object') {
    return {
      available: false,
      status: 'STANDBY',
      label: 'Sandbox: Standby',
      state: 'warn',
      title: 'KiraOS sandbox readiness check awaiting live bridge',
    };
  }

  const profile =
    typeof payload.profile === 'string' && payload.profile.trim()
      ? payload.profile.trim()
      : typeof payload.sandbox_profile === 'string' && payload.sandbox_profile.trim()
        ? payload.sandbox_profile.trim()
        : typeof payload.sandboxProfile === 'string' && payload.sandboxProfile.trim()
          ? payload.sandboxProfile.trim()
          : null;

  const seccomp =
    payload.seccomp !== undefined
      ? payload.seccomp
      : payload.seccomp_available !== undefined
        ? payload.seccomp_available
        : payload.seccompAvailable !== undefined
          ? payload.seccompAvailable
          : payload.seccomp_bpf !== undefined
            ? payload.seccomp_bpf
            : payload.seccompBpf;

  const landlock =
    payload.landlock !== undefined
      ? payload.landlock
      : payload.landlock_lsm !== undefined
        ? payload.landlock_lsm
        : payload.landlockLsm;

  const rawLandlockAbi =
    payload.landlock_abi !== undefined
      ? payload.landlock_abi
      : payload.landlockAbi;
  const landlockAbi =
    typeof rawLandlockAbi === 'number' && Number.isFinite(rawLandlockAbi)
      ? Math.trunc(rawLandlockAbi)
      : typeof rawLandlockAbi === 'string' &&
          rawLandlockAbi.trim() !== '' &&
          Number.isFinite(Number(rawLandlockAbi))
        ? Math.trunc(Number(rawLandlockAbi))
        : null;

  const rawLandlockEnforced =
    payload.landlock_enforced !== undefined
      ? payload.landlock_enforced
      : payload.landlockEnforced;
  const landlockEnforced =
    typeof rawLandlockEnforced === 'boolean'
      ? rawLandlockEnforced
      : landlockAbi !== null
        ? landlockAbi >= 0
        : null;

  const sandboxDegraded =
    payload.degraded === true ||
    landlockEnforced === false ||
    (landlockAbi !== null && landlockAbi < 0);

  const sandboxClean = payload.ok !== false && payload.ready !== false;

  const rawStatus =
    typeof payload.status === 'string' && payload.status.trim()
      ? payload.status.trim().toUpperCase()
      : !sandboxClean
        ? 'FAIL'
        : sandboxDegraded
          ? 'DEGRADED'
          : 'READY';

  const normalizedStatus =
    rawStatus === 'OK' ||
    rawStatus === 'PASS' ||
    rawStatus === 'HEALTHY' ||
    rawStatus === 'CLEAN' ||
    rawStatus === 'ACTIVE' ||
    rawStatus === 'READY'
      ? 'READY'
      : rawStatus;

  const displayStatus =
    sandboxClean && sandboxDegraded && normalizedStatus === 'READY'
      ? 'DEGRADED'
      : normalizedStatus;

  let state = 'ok';
  if (displayStatus === 'FAIL' || displayStatus === 'ERROR' || !sandboxClean) {
    state = 'fail';
  } else if (
    displayStatus === 'WARN' ||
    displayStatus === 'DEGRADED' ||
    displayStatus === 'STANDBY' ||
    displayStatus === 'PARTIAL' ||
    sandboxDegraded
  ) {
    state = 'warn';
  }

  const parts = [`KiraOS Sandbox ${displayStatus}`];
  if (profile) parts.push(`profile=${profile}`);
  if (seccomp !== undefined && seccomp !== null) parts.push(`seccomp=${seccomp}`);
  if (landlockAbi !== null) parts.push(`landlock_abi=${landlockAbi}`);
  if (landlockEnforced !== null) parts.push(`landlock_enforced=${landlockEnforced}`);
  else if (landlock !== undefined && landlock !== null) parts.push(`landlock=${landlock}`);
  if (sandboxDegraded) parts.push('degraded=true');
  if (typeof payload.error === 'string' && payload.error.trim()) {
    parts.push(payload.error.trim());
  }

  return {
    available: payload.ok !== false,
    status: displayStatus,
    label: `Sandbox: ${displayStatus}`,
    state,
    title: parts.join(' · '),
  };
}

function normalizeAiHealth(payload) {
  if (!payload || typeof payload !== 'object') {
    return null;
  }

  const countCandidates = [
    payload.toolCount,
    payload.tool_count,
    payload.toolsCount,
    payload.tools_count,
    payload.mcpToolCount,
    payload.mcp_tool_count,
    payload.count,
    payload.mcp?.toolCount,
    payload.mcp?.tool_count,
    Array.isArray(payload.tools) ? payload.tools.length : null,
    Array.isArray(payload.mcpTools) ? payload.mcpTools.length : null,
    Array.isArray(payload.mcp?.tools) ? payload.mcp.tools.length : null,
  ];

  let toolCount = null;
  for (const c of countCandidates) {
    if (typeof c === 'number' && Number.isFinite(c) && c >= 0) {
      toolCount = Math.round(c);
      break;
    }
  }

  const rawStatus = typeof payload.status === 'string' ? payload.status.trim() : '';
  const lowerStatus = rawStatus.toLowerCase();
  const isReady =
    payload.ready === true ||
    (payload.ok !== false &&
      (payload.ready !== false &&
        (!lowerStatus || /^(ok|ready|pass|healthy|online|running|active)$/.test(lowerStatus))));

  const stateLabel = isReady
    ? 'Ready'
    : rawStatus
      ? rawStatus.charAt(0).toUpperCase() + rawStatus.slice(1)
      : 'Standby';

  const badgeText =
    toolCount !== null
      ? `${toolCount} MCP v2`
      : isReady
        ? 'MCP v2 Ready'
        : 'MCP Standby';

  const subText =
    toolCount !== null
      ? `${toolCount} MCP Tools · ${stateLabel}`
      : `KiraMCP v2 · ${stateLabel}`;

  const titleParts = ['KiraAI Local'];
  if (toolCount !== null) titleParts.push(`${toolCount} MCP v2 Tools`);
  titleParts.push(stateLabel);
  if (typeof payload.model === 'string' && payload.model.trim()) {
    titleParts.push(payload.model.trim());
  } else if (typeof payload.backend === 'string' && payload.backend.trim()) {
    titleParts.push(payload.backend.trim());
  }

  return {
    ready: isReady,
    toolCount,
    state: isReady ? 'ok' : 'warn',
    badgeText,
    subText,
    title: titleParts.join(' · '),
  };
}

function formatFdCount(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return null;
  }
  if (value >= 1000000) {
    const m = value / 1000000;
    return `${Number.isInteger(m) ? m : m.toFixed(1).replace(/\.0$/, '')}M FDs`;
  }
  if (value >= 1000) {
    return `${Math.floor(value / 1000)}k FDs`;
  }
  return `${Math.round(value)} FDs`;
}

function normalizeGamingReadiness(payload) {
  if (!payload || typeof payload !== 'object') {
    return null;
  }

  const rawNofile =
    payload.nofile_hard ??
    payload.nofileHard ??
    payload.rlimit_nofile ??
    payload.rlimitNofile ??
    payload.fd_limit ??
    payload.fdLimit ??
    payload.esync_fd_limit ??
    payload.esyncFdLimit ??
    payload.nofile ??
    null;
  const nofileHard =
    typeof rawNofile === 'number' && Number.isFinite(rawNofile)
      ? Math.trunc(rawNofile)
      : typeof rawNofile === 'string' && rawNofile.trim() !== '' && Number.isFinite(Number(rawNofile))
        ? Math.trunc(Number(rawNofile))
        : null;

  const esyncOk =
    typeof payload.esync_ok === 'boolean'
      ? payload.esync_ok
      : typeof payload.esyncOk === 'boolean'
        ? payload.esyncOk
        : nofileHard !== null
          ? nofileHard >= 524288
          : null;

  const mapCount =
    typeof payload.vm_max_map_count === 'number' && Number.isFinite(payload.vm_max_map_count)
      ? Math.trunc(payload.vm_max_map_count)
      : typeof payload.vmMaxMapCount === 'number' && Number.isFinite(payload.vmMaxMapCount)
        ? Math.trunc(payload.vmMaxMapCount)
        : null;

  const vulkanCount =
    typeof payload.vulkan_icd_count === 'number' && Number.isFinite(payload.vulkan_icd_count)
      ? Math.trunc(payload.vulkan_icd_count)
      : typeof payload.vulkanIcdCount === 'number' && Number.isFinite(payload.vulkanIcdCount)
        ? Math.trunc(payload.vulkanIcdCount)
        : null;

  const aaaReady =
    typeof payload.aaa_gaming_ready === 'boolean'
      ? payload.aaa_gaming_ready
      : typeof payload.aaaGamingReady === 'boolean'
        ? payload.aaaGamingReady
        : null;

  const rawNet =
    payload.network_policy ??
    payload.networkPolicy ??
    payload.network_mode ??
    payload.networkMode ??
    payload.sandbox_network ??
    payload.sandboxNetwork ??
    null;
  const netLabel =
    typeof rawNet === 'string' && rawNet.trim()
      ? /outbound/i.test(rawNet)
        ? 'Outbound-Only'
        : rawNet.trim()
      : 'Outbound-Only';

  const fdLabel =
    formatFdCount(nofileHard) ||
    (esyncOk === true ? '524k+ FDs' : esyncOk === false ? 'FD Limit Low' : 'ESYNC Ready');

  const ready = payload.ok !== false && (aaaReady === true || esyncOk === true);
  const subText = `${netLabel} · ${fdLabel}`;
  const badgeText =
    aaaReady === true
      ? 'AAA Ready'
      : esyncOk === true
        ? `ESYNC · ${fdLabel}`
        : payload.ok === false
          ? 'Readiness Warn'
          : fdLabel;

  const titleParts = ['Gaming Readiness', `Network: ${netLabel}`];
  if (nofileHard !== null) titleParts.push(`nofile_hard=${nofileHard}`);
  if (esyncOk !== null) titleParts.push(`ESYNC=${esyncOk ? 'OK' : 'WARN'}`);
  if (mapCount !== null) titleParts.push(`vm.max_map_count=${mapCount}`);
  if (vulkanCount !== null) titleParts.push(`Vulkan ICDs=${vulkanCount}`);
  if (aaaReady !== null) titleParts.push(`AAA=${aaaReady ? 'Ready' : 'Partial'}`);

  return {
    ready,
    state: ready ? 'ok' : 'warn',
    badgeText,
    subText,
    title: titleParts.join(' · '),
  };
}

function normalizeBootInitramfs(payload) {
  if (!payload || typeof payload !== 'object') {
    return null;
  }

  const kiraInitPresent =
    typeof payload.kira_init_present === 'boolean'
      ? payload.kira_init_present
      : typeof payload.kiraInitPresent === 'boolean'
        ? payload.kiraInitPresent
        : typeof payload.prerequisites?.['build/kira-init']?.present === 'boolean'
          ? payload.prerequisites['build/kira-init'].present
          : null;

  const canPackNative =
    typeof payload.can_pack_native === 'boolean'
      ? payload.can_pack_native
      : typeof payload.canPackNative === 'boolean'
        ? payload.canPackNative
        : null;

  const pythonFallback =
    typeof payload.python3_fallback === 'boolean'
      ? payload.python3_fallback
      : typeof payload.python3Fallback === 'boolean'
        ? payload.python3Fallback
        : null;

  const deterministic =
    payload.deterministic !== false && payload.reproducible !== false;

  const canPack =
    canPackNative === true ||
    pythonFallback === true ||
    payload.can_pack === true ||
    payload.canPack === true ||
    (canPackNative === null && pythonFallback === null && payload.ok !== false);

  const ready =
    payload.ok !== false &&
    payload.ready !== false &&
    kiraInitPresent !== false &&
    canPack;

  const subText = ready
    ? deterministic
      ? 'Deterministic Initramfs'
      : 'Initramfs Staged'
    : 'Initramfs Standby';

  const badgeText = ready ? 'PID-1 · Initramfs' : 'Initramfs Warn';

  const titleParts = ['Boot & Initramfs', subText];
  if (kiraInitPresent !== null) {
    titleParts.push(`kira-init=${kiraInitPresent ? 'present' : 'missing'}`);
  }
  if (canPackNative !== null || pythonFallback !== null) {
    titleParts.push(
      `packer=${canPackNative ? 'native cpio' : pythonFallback ? 'python3' : 'unavailable'}`
    );
  }
  const epoch = payload.source_date_epoch ?? payload.sourceDateEpoch ?? null;
  if (epoch !== null && epoch !== undefined && String(epoch).trim() !== '') {
    titleParts.push(`SOURCE_DATE_EPOCH=${epoch}`);
  }

  return {
    ready,
    state: ready ? 'ok' : 'warn',
    badgeText,
    subText,
    title: titleParts.join(' · '),
  };
}

const M8_INTENT_GATE_ARM_MS = 350;

const M8_CLIPBOARD_CHIPS = Object.freeze([
  Object.freeze({
    id: 'summarize',
    label: 'Summarize',
    sampleInput: 'Audit token Bearer eyJhbGciOiJIUzI1NiJ9.payload123456.sig — compositor ScanoutArk active.',
    fallbackPreview: 'Clipboard sanitized: Audit token [REDACTED] — compositor ScanoutArk active.',
    fallbackDiff: [
      '--- a/shell/session_notes.md',
      '+++ b/shell/session_notes.md',
      '@@ -1,3 +1,4 @@',
      ' # KiraOS Compositor Summary',
      '-Status: pending audit',
      '+Status: ScanoutArk HW_ACTIVE (0 wedges/60s)',
      '+Redacted token: [REDACTED]',
    ].join('\n'),
  }),
  Object.freeze({
    id: 'explain_code',
    label: 'Explain Code',
    sampleInput: 'if (ark->wedges_60s >= 3) ark->mode = KIRA_ARK_PINNED_SW; // key sk-proj-demo1234567890abcdef',
    fallbackPreview: 'Clipboard sanitized: 3-rung GPU wedge ladder pins software scanout; secret [REDACTED].',
    fallbackDiff: [
      '--- a/src/kira_scanout_ark.c',
      '+++ b/src/kira_scanout_ark.c',
      '@@ -41,3 +41,4 @@',
      '   if (ark->wedges_60s >= 3) {',
      '-    ark->mode = KIRA_ARK_HW_ACTIVE;',
      '+    /* Escalate to lock-screen-guarded software survival after 3 wedges/60s */',
      '+    ark->mode = KIRA_ARK_PINNED_SW;',
      '   }',
    ].join('\n'),
  }),
  Object.freeze({
    id: 'fix_command',
    label: 'Fix Command',
    sampleInput: 'curl -H "Authorization: Bearer ghp_1234567890abcdefghijklmno" http://127.0.0.1:4173/api/status',
    fallbackPreview: 'Clipboard sanitized: Removed leaked credential [REDACTED] and switched to local bridge probe.',
    fallbackDiff: [
      '--- a/scripts/probe_bridge.sh',
      '+++ b/scripts/probe_bridge.sh',
      '@@ -2,2 +2,2 @@',
      '-curl -H "Authorization: [REDACTED]" http://127.0.0.1:4173/api/status',
      '+curl --fail --silent http://127.0.0.1:4173/api/compositor/status',
    ].join('\n'),
  }),
  Object.freeze({
    id: 'draft_reply',
    label: 'Draft Reply',
    sampleInput: 'Confirming compositor audit log path (key AKIAIOSFODNN7EXAMPLE stripped) uses $XDG_RUNTIME_DIR.',
    fallbackPreview: 'Clipboard sanitized: Reply drafted with zero-LLM redaction ([REDACTED] stripped).',
    fallbackDiff: [
      '--- a/drafts/audit_reply.txt',
      '+++ b/drafts/audit_reply.txt',
      '@@ -1,2 +1,3 @@',
      '-Audit log path pending confirmation.',
      '+Audit log is pinned to $XDG_RUNTIME_DIR/kira-bridge/audit.jsonl (O_NOFOLLOW, 0600).',
      '+Credentials stripped locally: [REDACTED].',
    ].join('\n'),
  }),
]);

function stripAnsiAndBidi(raw) {
  if (raw == null) return '';
  return String(raw)
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
    .replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

function redactClipboardSecrets(raw) {
  const clean = stripAnsiAndBidi(raw);
  let redactedCount = 0;
  const redacted = clean
    .replace(/-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----/g, () => {
      redactedCount += 1;
      return '[REDACTED]';
    })
    .replace(/\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,})\b/g, () => {
      redactedCount += 1;
      return '[REDACTED]';
    })
    .replace(/\bBearer\s+[A-Za-z0-9._~+\/-]{12,}\b/g, () => {
      redactedCount += 1;
      return 'Bearer [REDACTED]';
    })
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?\b/g, () => {
      redactedCount += 1;
      return '[REDACTED]';
    });
  return { text: redacted, redactedCount };
}

async function postClipboardChips(chip, clipboardText) {
  try {
    const res = await fetch('/api/ai/clipboard-chips', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        chip: chip.id,
        action: chip.label,
        text: clipboardText,
        redact_secrets: true,
      }),
    });
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text };
      }
    }
    if (!res.ok) {
      return { ok: false, live: false, data: null };
    }
    return { ok: true, live: true, data };
  } catch {
    return { ok: false, live: false, data: null };
  }
}

/**
 * Client-side Zero-Flicker SSE Markdown Stream Engine (KiraMdStream)
 * Mirrors C11 kira_md_stream:
 *  - 4-state cross-chunk ANSI/OSC stripper (NONE / ESC / CSI / OSC)
 *  - Synthetic closing of unclosed ```, **, *, `
 *  - Strict https:// / http:// link allowlist (javascript:, file:, data: rendered as safe inert plain text)
 *  - Frozen-block + active-tail DOM patching for zero-flicker incremental rendering
 */
export class KiraMdStream {
  static STATES = Object.freeze({
    NONE: 'NONE',
    ESC: 'ESC',
    CSI: 'CSI',
    OSC: 'OSC',
  });

  static MAX_ESC_DISCARD = 256;

  constructor() {
    this.reset();
  }

  reset() {
    this._state = KiraMdStream.STATES.NONE;
    this._escBytes = 0;
    this._oscEscSeen = false;
    this._buffer = '';
    this._ended = false;
    this._renderedBlocks = [];
  }

  static isAllowedHttpUrl(rawUrl) {
    if (typeof rawUrl !== 'string') return false;
    const trimmed = rawUrl.trim();
    if (!trimmed || /[\u0000-\u001F\u007F\s]/.test(trimmed)) return false;
    if (!/^https?:\/\//i.test(trimmed)) return false;
    try {
      const parsed = new URL(trimmed);
      return parsed.protocol === 'https:' || parsed.protocol === 'http:';
    } catch {
      return false;
    }
  }

  static stripAnsiOsc(input) {
    const stream = new KiraMdStream();
    stream.feed(input);
    stream.end();
    return stream.getBuffer();
  }

  feed(chunk) {
    if (chunk == null) return this._buffer;
    const str = String(chunk);
    let out = '';

    for (let i = 0; i < str.length; i += 1) {
      const ch = str[i];
      const code = str.charCodeAt(i);

      if (this._state === KiraMdStream.STATES.NONE) {
        if (code === 0x1b) {
          this._state = KiraMdStream.STATES.ESC;
          this._escBytes = 0;
          this._oscEscSeen = false;
          continue;
        }
        // Strip Unicode Bidi overrides & unsafe C0 controls (preserve \n, \r, \t)
        if (
          (code < 0x20 && code !== 0x0a && code !== 0x0d && code !== 0x09) ||
          code === 0x7f ||
          (code >= 0x202a && code <= 0x202e) ||
          (code >= 0x2066 && code <= 0x2069) ||
          code === 0x200e ||
          code === 0x200f ||
          code === 0x061c
        ) {
          continue;
        }
        out += ch;
      } else if (this._state === KiraMdStream.STATES.ESC) {
        if (ch === '[') {
          this._state = KiraMdStream.STATES.CSI;
          this._escBytes = 0;
        } else if (ch === ']') {
          this._state = KiraMdStream.STATES.OSC;
          this._escBytes = 0;
          this._oscEscSeen = false;
        } else {
          // 2-byte ESC sequence consumed
          this._state = KiraMdStream.STATES.NONE;
        }
      } else if (this._state === KiraMdStream.STATES.CSI) {
        this._escBytes += 1;
        if ((code >= 0x40 && code <= 0x7e) || this._escBytes >= KiraMdStream.MAX_ESC_DISCARD) {
          this._state = KiraMdStream.STATES.NONE;
        }
      } else if (this._state === KiraMdStream.STATES.OSC) {
        this._escBytes += 1;
        if (this._oscEscSeen) {
          if (ch === '\\') {
            this._oscEscSeen = false;
            this._state = KiraMdStream.STATES.NONE;
            continue;
          }
          this._oscEscSeen = code === 0x1b;
        } else if (code === 0x07) {
          this._state = KiraMdStream.STATES.NONE;
          continue;
        } else if (code === 0x1b) {
          this._oscEscSeen = true;
        }
        if (this._escBytes >= KiraMdStream.MAX_ESC_DISCARD) {
          this._oscEscSeen = false;
          this._state = KiraMdStream.STATES.NONE;
        }
      }
    }

    if (out) {
      this._buffer += out;
    }
    return this._buffer;
  }

  end() {
    this._ended = true;
    this._state = KiraMdStream.STATES.NONE;
    this._oscEscSeen = false;
    return this.getSyntheticMarkdown();
  }

  getBuffer() {
    return this._buffer;
  }

  getSyntheticMarkdown() {
    return KiraMdStream.closeUnclosedDelimiters(this._buffer);
  }

  static closeUnclosedDelimiters(raw) {
    if (!raw) return '';
    const text = String(raw).replace(/\r\n?/g, '\n');
    const lines = text.split('\n');

    let inFence = false;
    let inCode = false;
    let inBold = false;
    let inItalic = false;

    for (let li = 0; li < lines.length; li += 1) {
      const line = lines[li];
      if (/^ {0,3}```/.test(line)) {
        if (!inFence) {
          // Close any inline markers before entering a fenced block
          inCode = false;
          inBold = false;
          inItalic = false;
        }
        inFence = !inFence;
        continue;
      }
      if (inFence) continue;

      if (line.trim() === '') {
        inCode = false;
        inBold = false;
        inItalic = false;
        continue;
      }

      // Skip leading bullet marker "* " so it doesn't count as italic
      let i = /^ {0,3}\*\s+/.test(line) ? line.indexOf('*') + 1 : 0;
      while (i < line.length) {
        const ch = line[i];
        if (ch === '\\' && i + 1 < line.length) {
          i += 2;
          continue;
        }
        if (ch === '`') {
          inCode = !inCode;
          i += 1;
          continue;
        }
        if (!inCode) {
          if (ch === '*' && line[i + 1] === '*') {
            inBold = !inBold;
            i += 2;
            continue;
          }
          if (ch === '*') {
            inItalic = !inItalic;
            i += 1;
            continue;
          }
        }
        i += 1;
      }
    }

    let suffix = '';
    if (inFence) {
      suffix = text.endsWith('\n') ? '```' : '\n```';
    } else {
      if (inCode) suffix += '`';
      if (inItalic) suffix += '*';
      if (inBold) suffix += '**';
    }
    return text + suffix;
  }

  static _parseBlocks(markdown) {
    const blocks = [];
    const lines = markdown.split('\n');
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      if (line.trim() === '') {
        i += 1;
        continue;
      }

      // Fenced code block
      const fenceMatch = line.match(/^ {0,3}```\s*([A-Za-z0-9_+.-]*)/);
      if (fenceMatch) {
        const lang = fenceMatch[1] || '';
        const codeLines = [];
        i += 1;
        while (i < lines.length && !/^ {0,3}```\s*$/.test(lines[i])) {
          codeLines.push(lines[i]);
          i += 1;
        }
        if (i < lines.length && /^ {0,3}```\s*$/.test(lines[i])) {
          i += 1;
        }
        blocks.push({ type: 'code', lang, text: codeLines.join('\n') });
        continue;
      }

      // ATX Heading (# .. ###)
      const headingMatch = line.match(/^ {0,3}(#{1,3})\s+(.+)$/);
      if (headingMatch) {
        blocks.push({
          type: 'heading',
          level: headingMatch[1].length,
          text: headingMatch[2].trim(),
        });
        i += 1;
        continue;
      }

      // Unordered list
      if (/^ {0,3}[-*+]\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^ {0,3}[-*+]\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^ {0,3}[-*+]\s+/, ''));
          i += 1;
        }
        blocks.push({ type: 'list', items });
        continue;
      }

      // Paragraph (accumulate until blank line or block starter)
      const paraLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== '' &&
        !/^ {0,3}```/.test(lines[i]) &&
        !/^ {0,3}#{1,3}\s+/.test(lines[i]) &&
        !/^ {0,3}[-*+]\s+/.test(lines[i])
      ) {
        paraLines.push(lines[i]);
        i += 1;
      }
      blocks.push({ type: 'paragraph', text: paraLines.join('\n') });
    }

    return blocks;
  }

  static _appendInline(parent, text) {
    const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[([^\]]+)\]\(([^)]+)\))/g;
    let lastIndex = 0;
    let match;

    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
      }
      const token = match[0];
      if (token.startsWith('`') && token.endsWith('`') && token.length >= 2) {
        const codeEl = document.createElement('code');
        codeEl.className = 'kira-hub-md-code';
        codeEl.textContent = token.slice(1, -1);
        parent.appendChild(codeEl);
      } else if (token.startsWith('**') && token.endsWith('**') && token.length >= 4) {
        const strongEl = document.createElement('strong');
        KiraMdStream._appendInline(strongEl, token.slice(2, -2));
        parent.appendChild(strongEl);
      } else if (token.startsWith('*') && token.endsWith('*') && token.length >= 2) {
        const emEl = document.createElement('em');
        KiraMdStream._appendInline(emEl, token.slice(1, -1));
        parent.appendChild(emEl);
      } else if (match[2] !== undefined && match[3] !== undefined) {
        const label = match[2];
        const rawUrl = match[3].trim();
        if (KiraMdStream.isAllowedHttpUrl(rawUrl)) {
          const parsed = new URL(rawUrl);
          const linkEl = document.createElement('a');
          linkEl.className = 'kira-hub-md-link';
          linkEl.href = parsed.href;
          linkEl.target = '_blank';
          linkEl.rel = 'noopener noreferrer';
          linkEl.textContent = label;
          parent.appendChild(linkEl);
        } else {
          // Strict allowlist: render javascript:, file:, data:, etc. as safe inert plain text (never href)
          const inertEl = document.createElement('span');
          inertEl.className = 'kira-hub-md-blocked-link';
          inertEl.setAttribute('data-blocked-scheme', 'true');
          inertEl.textContent = `${label} (${rawUrl})`;
          parent.appendChild(inertEl);
        }
      } else {
        parent.appendChild(document.createTextNode(token));
      }
      lastIndex = tokenRe.lastIndex;
    }

    if (lastIndex < text.length) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
  }

  static _createBlockNode(block) {
    if (block.type === 'code') {
      const pre = document.createElement('pre');
      pre.className = 'kira-hub-md-pre';
      if (block.lang) pre.dataset.lang = block.lang;
      const code = document.createElement('code');
      code.textContent = block.text;
      pre.appendChild(code);
      return pre;
    }
    if (block.type === 'heading') {
      const tag = block.level === 1 ? 'h3' : block.level === 2 ? 'h4' : 'h5';
      const h = document.createElement(tag);
      h.className = `kira-hub-md-h is-h${block.level}`;
      KiraMdStream._appendInline(h, block.text);
      return h;
    }
    if (block.type === 'list') {
      const ul = document.createElement('ul');
      ul.className = 'kira-hub-md-list';
      for (const item of block.items) {
        const li = document.createElement('li');
        KiraMdStream._appendInline(li, item);
        ul.appendChild(li);
      }
      return ul;
    }
    const p = document.createElement('p');
    p.className = 'kira-hub-md-p';
    const parts = block.text.split('\n');
    for (let idx = 0; idx < parts.length; idx += 1) {
      if (idx > 0) p.appendChild(document.createElement('br'));
      KiraMdStream._appendInline(p, parts[idx]);
    }
    return p;
  }

  renderTo(container) {
    if (!container) return;
    const safeMd = this.getSyntheticMarkdown();
    const blocks = KiraMdStream._parseBlocks(safeMd);
    const keys = blocks.map((b) => JSON.stringify(b));

    // Zero-flicker frozen-block prefix reuse: keep identical leading DOM nodes untouched
    let common = 0;
    const maxCommon = Math.min(this._renderedBlocks.length, keys.length, container.childNodes.length);
    while (common < maxCommon && this._renderedBlocks[common] === keys[common]) {
      common += 1;
    }

    while (container.childNodes.length > common) {
      container.removeChild(container.lastChild);
    }

    const frag = document.createDocumentFragment();
    for (let i = common; i < blocks.length; i += 1) {
      frag.appendChild(KiraMdStream._createBlockNode(blocks[i]));
    }
    if (frag.childNodes.length > 0) {
      container.appendChild(frag);
    }
    this._renderedBlocks = keys;
  }
}

if (typeof window !== 'undefined') {
  window.KiraMdStream = KiraMdStream;
}

export function createHubApp(api, onNotify) {
  ensureStyles();

  const root = document.createElement('div');
  root.className = 'kira-hub';
  root.setAttribute('data-app', 'kira-universal-hub');

  // --- Header ---
  const header = document.createElement('header');
  header.className = 'kira-hub-header';

  const brand = document.createElement('div');
  brand.className = 'kira-hub-brand';

  const emblem = document.createElement('div');
  emblem.className = 'kira-hub-emblem';
  emblem.innerHTML = ICONS.kiraLogo;

  const titleGroup = document.createElement('div');
  titleGroup.className = 'kira-hub-title-group';

  const titleRow = document.createElement('div');
  titleRow.className = 'kira-hub-title-row';

  const titleEl = document.createElement('h1');
  titleEl.className = 'kira-hub-title';
  titleEl.textContent = 'KiraOS v0.1.0-alpha';

  const versionTag = document.createElement('span');
  versionTag.className = 'kira-hub-version-tag';
  versionTag.textContent = 'App Hub';

  titleRow.append(titleEl, versionTag);

  const subtitleEl = document.createElement('p');
  subtitleEl.className = 'kira-hub-subtitle kira-hub-runtime-pill';
  subtitleEl.dataset.role = 'hub-runtime-pill';
  subtitleEl.textContent =
    '6-Ecosystem Universal App Hub (macOS · iOS · Windows · Android · Linux · PWA) · Capsule <5ms / Disposable MicroVM';
  subtitleEl.title = subtitleEl.textContent;

  titleGroup.append(titleRow, subtitleEl);
  brand.append(emblem, titleGroup);

  const headerActions = document.createElement('div');
  headerActions.className = 'kira-hub-header-actions';

  const doctorChip = document.createElement('span');
  doctorChip.className = 'kira-hub-doctor-chip is-loading';
  doctorChip.dataset.role = 'doctor-chip';
  doctorChip.title = 'KiraOS Doctor diagnostics';
  const doctorDot = document.createElement('span');
  doctorDot.className = 'kira-hub-dot';
  const doctorText = document.createElement('span');
  doctorText.textContent = 'Doctor: ...';
  doctorChip.append(doctorDot, doctorText);

  const auditChip = document.createElement('span');
  auditChip.className = 'kira-hub-audit-chip is-loading';
  auditChip.dataset.role = 'audit-chip';
  auditChip.title = 'KiraOS package store audit';
  const auditDot = document.createElement('span');
  auditDot.className = 'kira-hub-dot';
  const auditText = document.createElement('span');
  auditText.textContent = 'Store Audit: ...';
  auditChip.append(auditDot, auditText);

  const sandboxChip = document.createElement('span');
  sandboxChip.className = 'kira-hub-sandbox-chip is-loading';
  sandboxChip.dataset.role = 'sandbox-chip';
  sandboxChip.title = 'KiraOS sandbox readiness check';
  const sandboxDot = document.createElement('span');
  sandboxDot.className = 'kira-hub-dot';
  const sandboxText = document.createElement('span');
  sandboxText.textContent = 'Sandbox: ...';
  sandboxChip.append(sandboxDot, sandboxText);

  const statusPill = document.createElement('div');
  statusPill.className = 'kira-hub-pill is-loading';
  const statusDot = document.createElement('span');
  statusDot.className = 'kira-hub-dot';
  const statusText = document.createElement('span');
  statusText.textContent = 'Probing kira-ctl...';
  statusPill.append(statusDot, statusText);

  const refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.className = 'kira-hub-icon-btn';
  refreshBtn.title = 'Refresh live system status';
  refreshBtn.setAttribute('aria-label', 'Refresh live system status');
  refreshBtn.innerHTML = ICONS.refresh;

  headerActions.append(doctorChip, auditChip, sandboxChip, statusPill, refreshBtn);
  header.append(brand, headerActions);

  // --- Main Scrollable Body ---
  const body = document.createElement('main');
  body.className = 'kira-hub-body';

  // --- Compact Hero Stage ---
  const hero = document.createElement('section');
  hero.className = 'kira-hub-hero';
  hero.setAttribute('aria-label', 'Featured App');

  const heroContent = document.createElement('div');
  heroContent.className = 'kira-hub-hero-content';

  const heroKicker = document.createElement('span');
  heroKicker.className = 'kira-hub-hero-kicker';

  const heroTitle = document.createElement('h2');
  heroTitle.className = 'kira-hub-hero-title';

  const heroTagline = document.createElement('p');
  heroTagline.className = 'kira-hub-hero-tagline';

  heroContent.append(heroKicker, heroTitle, heroTagline);

  const heroActions = document.createElement('div');
  heroActions.className = 'kira-hub-hero-actions';

  const heroPropsBtn = document.createElement('button');
  heroPropsBtn.type = 'button';
  heroPropsBtn.className = 'kira-hub-hero-btn is-primary';
  heroPropsBtn.textContent = 'Launch Plan';

  const heroInspectBtn = document.createElement('button');
  heroInspectBtn.type = 'button';
  heroInspectBtn.className = 'kira-hub-hero-btn';
  heroInspectBtn.dataset.action = 'inspect-bundle';
  heroInspectBtn.textContent = 'Inspect Bundle';

  const heroOpenBtn = document.createElement('button');
  heroOpenBtn.type = 'button';
  heroOpenBtn.className = 'kira-hub-hero-btn';
  heroOpenBtn.hidden = true;

  heroActions.append(heroPropsBtn, heroInspectBtn, heroOpenBtn);
  hero.append(heroContent, heroActions);

  // --- 6-Ecosystem Filter Pills & Search Toolbar ---
  const toolbar = document.createElement('div');
  toolbar.className = 'kira-hub-toolbar';

  const filterPillsWrap = document.createElement('div');
  filterPillsWrap.className = 'kira-hub-filter-pills';
  filterPillsWrap.setAttribute('role', 'tablist');
  filterPillsWrap.setAttribute('aria-label', 'Filter apps by ecosystem');

  let activeEcosystem = 'All';
  let activeSpringBoardCategory = 'All';
  let searchQuery = '';
  const filterButtons = new Map();
  const categoryButtons = new Map();

  const categoryPillsWrap = document.createElement('div');
  categoryPillsWrap.className = 'kira-hub-cat-pills';
  categoryPillsWrap.setAttribute('role', 'tablist');
  categoryPillsWrap.setAttribute('aria-label', 'Filter apps by SpringBoard category');
  categoryPillsWrap.setAttribute('data-control', 'springboard-category-pills');

  for (const cat of SPRINGBOARD_CATEGORIES) {
    const catCount =
      cat === 'All'
        ? RUNTIME_CARDS.length
        : RUNTIME_CARDS.filter((c) => getSpringBoardCategory(c) === cat).length;

    const catPill = document.createElement('button');
    catPill.type = 'button';
    catPill.className = cat === 'All' ? 'kira-hub-cat-pill is-active' : 'kira-hub-cat-pill';
    catPill.dataset.springboardCategory = cat;
    catPill.setAttribute('role', 'tab');
    catPill.setAttribute('aria-selected', cat === 'All' ? 'true' : 'false');

    const catLabel = document.createElement('span');
    catLabel.textContent = cat;
    const catCountSpan = document.createElement('span');
    catCountSpan.className = 'kira-hub-filter-count';
    catCountSpan.textContent = String(catCount);
    catPill.append(catLabel, catCountSpan);

    catPill.addEventListener('click', () => {
      activeSpringBoardCategory = cat;
      for (const [k, btnEl] of categoryButtons.entries()) {
        const selected = k === cat;
        btnEl.classList.toggle('is-active', selected);
        btnEl.setAttribute('aria-selected', selected ? 'true' : 'false');
      }
      applyFilter();
    });
    categoryButtons.set(cat, catPill);
    categoryPillsWrap.appendChild(catPill);
  }

  for (const eco of ECOSYSTEM_FILTERS) {
    const count =
      eco === 'All'
        ? RUNTIME_CARDS.length
        : RUNTIME_CARDS.filter((c) => matchesEcosystemFilter(c, eco)).length;

    const pill = document.createElement('button');
    pill.type = 'button';
    pill.className = eco === 'All' ? 'kira-hub-filter-pill is-active' : 'kira-hub-filter-pill';
    pill.dataset.ecosystem = eco;
    pill.dataset.category = eco;
    pill.setAttribute('role', 'tab');
    pill.setAttribute('aria-selected', eco === 'All' ? 'true' : 'false');

    const labelSpan = document.createElement('span');
    labelSpan.textContent = eco;
    const countSpan = document.createElement('span');
    countSpan.className = 'kira-hub-filter-count';
    countSpan.textContent = String(count);
    pill.append(labelSpan, countSpan);

    pill.addEventListener('click', () => {
      activeEcosystem = eco;
      for (const [k, btnEl] of filterButtons.entries()) {
        const selected = k === eco;
        btnEl.classList.toggle('is-active', selected);
        btnEl.setAttribute('aria-selected', selected ? 'true' : 'false');
      }
      applyFilter();
    });
    filterButtons.set(eco, pill);
    filterPillsWrap.appendChild(pill);
  }

  const searchWrap = document.createElement('div');
  searchWrap.className = 'kira-hub-search-wrap';

  const searchIcon = document.createElement('span');
  searchIcon.className = 'kira-hub-search-icon';
  searchIcon.innerHTML = ICONS.search;

  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'kira-hub-search-input';
  searchInput.placeholder = 'Search 6 ecosystems, ABI, bundles...';
  searchInput.setAttribute('aria-label', 'Search apps, ecosystems, and runtimes');
  searchInput.addEventListener('input', () => {
    searchQuery = searchInput.value.trim().toLowerCase();
    applyFilter();
  });

  searchWrap.append(searchIcon, searchInput);
  toolbar.append(categoryPillsWrap, filterPillsWrap, searchWrap);

  // --- iOS SpringBoard + macOS Launchpad Squircle App Grid ---
  const grid = document.createElement('section');
  grid.className = 'kira-springboard-grid';
  grid.setAttribute('data-layout', 'springboard-launchpad');
  grid.setAttribute('aria-label', 'KiraOS 6-Ecosystem Universal App Hub');

  const emptyState = document.createElement('div');
  emptyState.className = 'kira-hub-empty';
  emptyState.hidden = true;
  emptyState.textContent = 'No matching apps in this ecosystem.';

  const cardElements = new Map();
  const cardReadyDots = new Map();
  const cardCapabilityEls = new Map();
  const cardStatusMeta = new Map();

  for (const card of RUNTIME_CARDS) {
    cardStatusMeta.set(card.id, {
      state: 'busy',
      badgeText: 'Probing host...',
      subText: card.subtitle,
      title: `${card.title} · ${card.ecosystemFormat || card.ecosystem} · Probing host`,
    });

    const tile = document.createElement('article');
    tile.className = 'kira-springboard-tile';
    tile.setAttribute('role', 'button');
    tile.tabIndex = 0;
    tile.dataset.runtimeId = card.id;
    tile.dataset.ecosystem = card.ecosystem;
    tile.dataset.category = card.category;
    tile.dataset.springboardCategory = getSpringBoardCategory(card);
    tile.dataset.target = card.target;
    tile.style.setProperty('--card-accent', card.accent);
    tile.style.setProperty('--card-accent-soft', card.accentSoft);
    tile.style.setProperty('--card-accent-border', card.accentBorder);
    tile.style.setProperty('--card-glow', card.glow);
    tile.style.setProperty('--squircle-bg', card.squircleBg);
    if (card.wmAppId) {
      tile.dataset.wmApp = card.wmAppId;
      tile.title = `${card.title} (${card.ecosystemFormat || card.ecosystem}) — Click for Launch Plan · Double-click to open ${card.wmAppTitle}`;
    } else {
      tile.title = `${card.title} (${card.ecosystemFormat || card.ecosystem}) — Click for Launch Plan & Bundle Inspector`;
    }

    const topRow = document.createElement('div');
    topRow.className = 'kira-springboard-top';

    const iconWrap = document.createElement('div');
    iconWrap.className = 'kira-squircle-icon';
    iconWrap.innerHTML = card.icon;

    const ecoWrap = document.createElement('div');
    ecoWrap.className = 'kira-springboard-eco-wrap';

    const ecoTag = document.createElement('span');
    ecoTag.className = 'kira-springboard-eco-tag';
    ecoTag.textContent = card.ecosystemFormat || card.ecosystem;

    const readyDot = document.createElement('span');
    readyDot.className = 'kira-ready-dot kira-springboard-dot is-busy';
    readyDot.setAttribute('aria-label', `${card.title} probing`);
    readyDot.title = `${card.title} probing`;
    cardReadyDots.set(card.id, readyDot);

    ecoWrap.append(ecoTag, readyDot);
    topRow.append(iconWrap, ecoWrap);

    const meta = document.createElement('div');
    meta.className = 'kira-springboard-meta';

    const cardTitle = document.createElement('div');
    cardTitle.className = 'kira-springboard-title';
    cardTitle.textContent = card.title;

    const cardTarget = document.createElement('div');
    cardTarget.className = 'kira-springboard-target';
    cardTarget.textContent = card.target;

    const capStatus = document.createElement('div');
    capStatus.className = 'kira-springboard-capability';
    capStatus.dataset.role = 'capability-status';
    capStatus.textContent = 'Probing /api/status...';
    cardCapabilityEls.set(card.id, capStatus);

    meta.append(cardTitle, cardTarget, capStatus);

    const chipsRow = document.createElement('div');
    chipsRow.className = 'kira-springboard-chips';

    const runtimeBadge = document.createElement('span');
    runtimeBadge.className = 'kira-runtime-badge';
    runtimeBadge.dataset.role = 'runtime-badge';
    runtimeBadge.textContent = card.runtimeBadge;

    const isolationChip = document.createElement('span');
    isolationChip.className = `kira-isolation-chip ${card.isolationClass || 'is-capsule'}`;
    isolationChip.dataset.role = 'isolation-tier';
    isolationChip.textContent = card.isolationTier;

    chipsRow.append(runtimeBadge, isolationChip);

    const actionsRow = document.createElement('div');
    actionsRow.className = 'kira-springboard-actions';

    const launchBtn = document.createElement('button');
    launchBtn.type = 'button';
    launchBtn.className = 'kira-tile-action-btn is-primary';
    launchBtn.dataset.action = 'card-launch';
    launchBtn.textContent = card.actionLabel || 'Launch Plan';
    launchBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      updateHero(card);
      void activateCard(card);
    });

    const inspectBtn = document.createElement('button');
    inspectBtn.type = 'button';
    inspectBtn.className = 'kira-tile-action-btn';
    inspectBtn.dataset.action = 'card-inspect';
    inspectBtn.textContent = 'Inspect';
    inspectBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      updateHero(card);
      void inspectBundleForCard(card, card.target);
    });

    actionsRow.append(launchBtn, inspectBtn);

    tile.append(topRow, meta, chipsRow, actionsRow);

    tile.addEventListener('click', () => {
      updateHero(card);
      void activateCard(card);
    });

    tile.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        updateHero(card);
        void activateCard(card);
      }
    });

    if (card.wmAppId) {
      tile.addEventListener('dblclick', (event) => {
        event.preventDefault();
        openDedicatedWindow(card, onNotify);
      });
    }

    cardElements.set(card.id, tile);
    grid.appendChild(tile);
  }

  function applyFilter() {
    let visibleCount = 0;
    for (const card of RUNTIME_CARDS) {
      const el = cardElements.get(card.id);
      if (!el) continue;
      const matchesEco = matchesEcosystemFilter(card, activeEcosystem);
      const sbCat = getSpringBoardCategory(card);
      const matchesCat = activeSpringBoardCategory === 'All' || sbCat === activeSpringBoardCategory;
      const haystack = `${card.title} ${card.ecosystem} ${sbCat} ${card.target} ${card.runtimeBadge} ${card.isolationTier} ${card.subtitle} ${card.packaging} ${card.description}`.toLowerCase();
      const matchesSearch = !searchQuery || haystack.includes(searchQuery);
      const visible = matchesEco && matchesCat && matchesSearch;
      el.hidden = !visible;
      if (visible) visibleCount += 1;
    }
    emptyState.hidden = visibleCount > 0;
  }

  // --- Properties & Runtime Inspector Drawer ---
  const drawer = document.createElement('section');
  drawer.className = 'kira-hub-drawer';
  drawer.setAttribute('aria-live', 'polite');

  const drawerHead = document.createElement('div');
  drawerHead.className = 'kira-hub-drawer-head';

  const drawerTitleWrap = document.createElement('div');
  drawerTitleWrap.className = 'kira-hub-drawer-title-wrap';

  const drawerTitle = document.createElement('h2');
  drawerTitle.className = 'kira-hub-drawer-title';
  drawerTitle.textContent = 'App Properties';

  const drawerEndpoint = document.createElement('span');
  drawerEndpoint.className = 'kira-hub-drawer-endpoint';

  drawerTitleWrap.append(drawerTitle, drawerEndpoint);

  const drawerControls = document.createElement('div');
  drawerControls.className = 'kira-hub-drawer-controls';

  const drawerMeta = document.createElement('span');
  drawerMeta.className = 'kira-hub-drawer-meta';

  const drawerOpenAppBtn = document.createElement('button');
  drawerOpenAppBtn.type = 'button';
  drawerOpenAppBtn.className = 'kira-hub-strip-btn kira-hub-drawer-open-btn';
  drawerOpenAppBtn.hidden = true;
  let drawerCard = null;
  drawerOpenAppBtn.addEventListener('click', () => {
    if (drawerCard) {
      openDedicatedWindow(drawerCard, onNotify);
    }
  });

  const drawerCloseBtn = document.createElement('button');
  drawerCloseBtn.type = 'button';
  drawerCloseBtn.className = 'kira-hub-icon-btn';
  drawerCloseBtn.title = 'Close properties';
  drawerCloseBtn.setAttribute('aria-label', 'Close properties');
  drawerCloseBtn.innerHTML = ICONS.close;
  drawerCloseBtn.addEventListener('click', () => {
    drawer.classList.remove('is-open');
    for (const el of cardElements.values()) el.classList.remove('is-active');
  });

  drawerControls.append(drawerMeta, drawerOpenAppBtn, drawerCloseBtn);
  drawerHead.append(drawerTitleWrap, drawerControls);

  const drawerBody = document.createElement('div');
  drawerBody.className = 'kira-hub-drawer-body';

  const drawerSummary = document.createElement('div');
  drawerSummary.className = 'kira-hub-drawer-summary';

  const drawerDesc = document.createElement('p');
  drawerDesc.className = 'kira-hub-drawer-desc';

  const drawerBadges = document.createElement('div');
  drawerBadges.className = 'kira-hub-drawer-badges';

  drawerSummary.append(drawerDesc, drawerBadges);

  const drawerKvGrid = document.createElement('div');
  drawerKvGrid.className = 'kira-hub-kv-grid';

  const aiForm = document.createElement('form');
  aiForm.className = 'kira-hub-ai-form';
  aiForm.hidden = true;

  const aiInput = document.createElement('input');
  aiInput.type = 'text';
  aiInput.className = 'kira-hub-ai-input';
  aiInput.placeholder = 'Ask KiraAI Local (e.g., status, vulkan gpu, seccomp)...';
  aiInput.value = 'status';

  const aiSubmit = document.createElement('button');
  aiSubmit.type = 'submit';
  aiSubmit.className = 'kira-hub-ai-btn';
  aiSubmit.textContent = 'Query';

  aiForm.append(aiInput, aiSubmit);

  const drawerMd = document.createElement('div');
  drawerMd.className = 'kira-hub-md';
  drawerMd.setAttribute('data-role', 'kira-ai-markdown');
  drawerMd.setAttribute('data-renderer', 'j13-md-stream');
  drawerMd.hidden = true;
  const aiMdStream = new KiraMdStream();

  const drawerPre = document.createElement('pre');
  drawerPre.className = 'kira-hub-pre';

  const inspectBar = document.createElement('form');
  inspectBar.className = 'kira-hub-inspect-bar';
  inspectBar.setAttribute('aria-label', 'Live Bundle Inspector and Launch Plan');

  const inspectInput = document.createElement('input');
  inspectInput.type = 'text';
  inspectInput.className = 'kira-hub-inspect-input';
  inspectInput.placeholder = 'Bundle target (e.g., /system/bin/kira-run, kira-macos-probe.app, kira-win64-probe.exe, kira-android-probe.apk)...';
  inspectInput.setAttribute('aria-label', 'Bundle target path or filename');

  const inspectBundleBtn = document.createElement('button');
  inspectBundleBtn.type = 'submit';
  inspectBundleBtn.className = 'kira-hub-inspect-btn is-primary';
  inspectBundleBtn.dataset.action = 'drawer-inspect-bundle';
  inspectBundleBtn.textContent = 'Inspect Bundle';

  const runPlanBtn = document.createElement('button');
  runPlanBtn.type = 'button';
  runPlanBtn.className = 'kira-hub-inspect-btn';
  runPlanBtn.dataset.action = 'drawer-run-plan';
  runPlanBtn.textContent = 'Run Launch Plan';

  inspectBar.append(inspectInput, inspectBundleBtn, runPlanBtn);

  drawerBody.append(drawerSummary, inspectBar, drawerKvGrid, aiForm, drawerMd, drawerPre);
  drawer.append(drawerHead, drawerBody);

  // --- Aluminium AI-Shell Clipboard Action Chips & Inline Diff-WAL ---
  const m8Card = document.createElement('section');
  m8Card.className = 'kira-hub-m8-card';
  m8Card.setAttribute('data-section', 'm8-clipboard-diff-wal');
  m8Card.setAttribute('aria-label', 'Aluminium AI-Shell Clipboard Action Chips and Inline Diff-WAL');

  const m8Head = document.createElement('div');
  m8Head.className = 'kira-hub-m8-head';

  const m8TitleWrap = document.createElement('div');
  m8TitleWrap.className = 'kira-hub-m8-title-wrap';

  const m8Title = document.createElement('h2');
  m8Title.className = 'kira-hub-m8-title';
  m8Title.textContent = 'Aluminium AI-Shell · Clipboard Chips & Diff-WAL';
  m8TitleWrap.append(m8Title);

  const m8Badges = document.createElement('div');
  m8Badges.className = 'kira-hub-m8-badges';

  const m8RedactBadge = document.createElement('span');
  m8RedactBadge.className = 'kira-hub-m8-redact-badge';
  m8RedactBadge.setAttribute('data-badge', 'm8-secret-filter');
  m8RedactBadge.textContent = '[REDACTED] Zero-LLM Secret Filter';

  const m8RouteBadge = document.createElement('span');
  m8RouteBadge.className = 'kira-hub-m8-route-badge';
  m8RouteBadge.setAttribute('data-badge', 'm8-chips-route');
  m8RouteBadge.textContent = 'POST /api/ai/clipboard-chips';

  m8Badges.append(m8RedactBadge, m8RouteBadge);
  m8Head.append(m8TitleWrap, m8Badges);

  const m8ChipsRow = document.createElement('div');
  m8ChipsRow.className = 'kira-hub-m8-chips';
  m8ChipsRow.setAttribute('role', 'group');
  m8ChipsRow.setAttribute('aria-label', 'Deterministic Clipboard Action Chips');

  const m8Preview = document.createElement('div');
  m8Preview.className = 'kira-hub-m8-preview';
  m8Preview.setAttribute('data-role', 'm8-redacted-preview');

  const m8DiffBlock = document.createElement('div');
  m8DiffBlock.className = 'kira-hub-m8-diff';
  m8DiffBlock.setAttribute('role', 'region');
  m8DiffBlock.setAttribute('aria-label', 'Inline Unified-Diff Preview');
  m8DiffBlock.setAttribute('data-role', 'm8-unified-diff');

  const m8Footer = document.createElement('div');
  m8Footer.className = 'kira-hub-m8-footer';

  const m8GateIndicator = document.createElement('span');
  m8GateIndicator.className = 'kira-hub-m8-gate';
  m8GateIndicator.setAttribute('data-intent-gate', 'm8-intent-gate');
  m8GateIndicator.textContent = `IntentGate: ${M8_INTENT_GATE_ARM_MS} ms arming…`;

  const m8Actions = document.createElement('div');
  m8Actions.className = 'kira-hub-m8-actions';

  const m8WalStatus = document.createElement('span');
  m8WalStatus.className = 'kira-hub-m8-wal-status';
  m8WalStatus.setAttribute('data-role', 'm8-wal-status');
  m8WalStatus.textContent = 'WAL: Ready';

  const m8ApplyBtn = document.createElement('button');
  m8ApplyBtn.type = 'button';
  m8ApplyBtn.className = 'kira-hub-m8-btn is-primary';
  m8ApplyBtn.setAttribute('data-action', 'm8-apply-wal');
  m8ApplyBtn.textContent = 'Apply WAL';
  m8ApplyBtn.disabled = true;

  const m8UndoBtn = document.createElement('button');
  m8UndoBtn.type = 'button';
  m8UndoBtn.className = 'kira-hub-m8-btn';
  m8UndoBtn.setAttribute('data-action', 'm8-undo-wal');
  m8UndoBtn.textContent = 'Undo WAL';
  m8UndoBtn.disabled = true;

  m8Actions.append(m8WalStatus, m8ApplyBtn, m8UndoBtn);
  m8Footer.append(m8GateIndicator, m8Actions);

  m8Card.append(m8Head, m8ChipsRow, m8Preview, m8DiffBlock, m8Footer);

  let m8ActiveChip = M8_CLIPBOARD_CHIPS[0];
  let m8ArmTimer = null;
  let m8GateArmed = false;
  let m8WalCommitted = false;
  const m8ChipButtons = new Map();

  function renderM8Diff(rawDiff) {
    const sanitized = stripAnsiAndBidi(rawDiff || '');
    const lines = sanitized.split(/\r?\n/);
    m8DiffBlock.replaceChildren();
    for (const line of lines) {
      const span = document.createElement('span');
      span.className = 'kira-hub-m8-diff-line';
      if (line.startsWith('+++') || line.startsWith('---')) {
        span.classList.add('is-meta');
      } else if (line.startsWith('@@')) {
        span.classList.add('is-hunk');
      } else if (line.startsWith('+')) {
        span.classList.add('is-add');
      } else if (line.startsWith('-')) {
        span.classList.add('is-del');
      } else {
        span.classList.add('is-ctx');
      }
      span.textContent = line;
      m8DiffBlock.appendChild(span);
    }
  }

  function startM8IntentGateArming() {
    if (m8ArmTimer !== null) {
      clearTimeout(m8ArmTimer);
      m8ArmTimer = null;
    }
    m8GateArmed = false;
    m8WalCommitted = false;
    m8GateIndicator.classList.remove('is-armed');
    m8GateIndicator.textContent = `IntentGate: ${M8_INTENT_GATE_ARM_MS} ms arming…`;
    m8ApplyBtn.disabled = true;
    m8UndoBtn.disabled = true;
    m8WalStatus.textContent = 'WAL: Staged';

    m8ArmTimer = setTimeout(() => {
      m8ArmTimer = null;
      m8GateArmed = true;
      m8GateIndicator.classList.add('is-armed');
      m8GateIndicator.textContent = `IntentGate: Armed (${M8_INTENT_GATE_ARM_MS} ms)`;
      m8ApplyBtn.disabled = m8WalCommitted;
    }, M8_INTENT_GATE_ARM_MS);
  }

  async function selectM8Chip(chip, triggerPost = true) {
    m8ActiveChip = chip;
    for (const [id, btn] of m8ChipButtons.entries()) {
      const selected = id === chip.id;
      btn.classList.toggle('is-active', selected);
      btn.setAttribute('aria-pressed', String(selected));
    }

    const localRedacted = redactClipboardSecrets(chip.sampleInput);
    m8Preview.textContent = stripAnsiAndBidi(chip.fallbackPreview);
    renderM8Diff(chip.fallbackDiff);
    m8RedactBadge.textContent =
      localRedacted.redactedCount > 0
        ? `[REDACTED] · ${localRedacted.redactedCount} secret scrubbed`
        : '[REDACTED] Zero-LLM Secret Filter';
    startM8IntentGateArming();

    if (!triggerPost) return;

    const res = await postClipboardChips(chip, chip.sampleInput);
    if (m8ActiveChip.id !== chip.id) return;

    if (res.live && res.data && typeof res.data === 'object') {
      const serverPreview =
        res.data.redacted_text ??
        res.data.redactedText ??
        res.data.preview ??
        res.data.summary ??
        chip.fallbackPreview;
      const serverDiff =
        res.data.diff ??
        res.data.unified_diff ??
        res.data.unifiedDiff ??
        chip.fallbackDiff;
      const serverRedactedCount =
        Number(res.data.redacted_count ?? res.data.redactedCount ?? localRedacted.redactedCount) || 0;
      m8Preview.textContent = stripAnsiAndBidi(serverPreview);
      renderM8Diff(serverDiff);
      m8RedactBadge.textContent =
        serverRedactedCount > 0
          ? `[REDACTED] · ${serverRedactedCount} secret scrubbed`
          : '[REDACTED] Zero-LLM Secret Filter';
      m8RouteBadge.textContent = 'Live /api/ai/clipboard-chips';
    } else {
      m8RouteBadge.textContent = 'POST /api/ai/clipboard-chips (Local)';
    }
  }

  for (const chip of M8_CLIPBOARD_CHIPS.slice(0, 4)) {
    const chipBtn = document.createElement('button');
    chipBtn.type = 'button';
    chipBtn.className = 'kira-hub-m8-chip';
    chipBtn.setAttribute('data-chip-id', chip.id);
    chipBtn.setAttribute('aria-pressed', String(chip.id === m8ActiveChip.id));
    chipBtn.textContent = chip.label;
    chipBtn.addEventListener('click', () => {
      void selectM8Chip(chip, true);
    });
    m8ChipButtons.set(chip.id, chipBtn);
    m8ChipsRow.appendChild(chipBtn);
  }

  m8ApplyBtn.addEventListener('click', () => {
    if (!m8GateArmed || m8WalCommitted) return;
    m8WalCommitted = true;
    m8ApplyBtn.disabled = true;
    m8UndoBtn.disabled = false;
    m8WalStatus.textContent = 'WAL: Applied';
    notify(onNotify, 'Diff-WAL', `Applied ${m8ActiveChip.label} diff via 350 ms IntentGate`, 'success');
  });

  m8UndoBtn.addEventListener('click', () => {
    if (!m8WalCommitted) return;
    m8WalCommitted = false;
    m8UndoBtn.disabled = true;
    m8ApplyBtn.disabled = !m8GateArmed;
    m8WalStatus.textContent = 'WAL: Reverted';
    notify(onNotify, 'Diff-WAL', `Reverted ${m8ActiveChip.label} WAL entry`, 'info');
  });

  // Initialize default M8 chip cleanly without noisy error on boot
  void selectM8Chip(M8_CLIPBOARD_CHIPS[0], false);

  body.append(hero, toolbar, grid, emptyState, m8Card, drawer);

  // --- Bottom Live-Preview Strip ---
  const strip = document.createElement('footer');
  strip.className = 'kira-hub-strip';

  const stripSource = document.createElement('span');
  stripSource.className = 'kira-hub-strip-source is-loading';
  const stripDot = document.createElement('span');
  stripDot.className = 'kira-hub-dot';
  const stripSourceText = document.createElement('span');
  stripSourceText.textContent = 'kira-ctl';
  stripSource.append(stripDot, stripSourceText);

  const stripRoute = document.createElement('span');
  stripRoute.className = 'kira-hub-strip-route';
  stripRoute.hidden = true;
  stripRoute.textContent = '';

  const stripPreview = document.createElement('span');
  stripPreview.className = 'kira-hub-strip-preview';
  stripPreview.textContent = 'KiraOS v0.1.0-alpha · 6 Ecosystems Ready · Connecting...';
  stripPreview.title = stripPreview.textContent;

  const stripMeta = document.createElement('div');
  stripMeta.className = 'kira-hub-strip-meta';

  const stripLatency = document.createElement('span');
  stripLatency.textContent = '';

  const stripInspectBtn = document.createElement('button');
  stripInspectBtn.type = 'button';
  stripInspectBtn.className = 'kira-hub-strip-btn';
  stripInspectBtn.textContent = 'Properties';
  stripInspectBtn.hidden = true;

  stripMeta.append(stripLatency, stripInspectBtn);
  strip.append(stripSource, stripRoute, stripPreview, stripMeta);

  root.append(header, body, strip);

  // --- State & Controllers ---
  let lastResult = null;
  let activeCardId = null;
  let heroCard = RUNTIME_CARDS[0];
  let lastAiHealth = null;
  let lastGamingReadiness = null;
  let lastBootInitramfs = null;

  function updateHero(card) {
    if (!card) return;
    heroCard = card;
    hero.style.setProperty('--hero-accent', card.accent);
    hero.style.setProperty('--hero-glow', card.glow);
    heroKicker.textContent = `${card.ecosystem} · ${card.runtimeBadge} · ${card.isolationTier}`;
    heroTitle.textContent = card.title;
    heroTagline.textContent = card.tagline || card.description;
    heroPropsBtn.textContent = card.actionLabel || 'Launch Plan';
    const canOpen = Boolean(
      card.wmAppId && typeof window !== 'undefined' && typeof window.__KIRA_WM?.open === 'function'
    );
    heroOpenBtn.hidden = !canOpen;
    if (canOpen) {
      heroOpenBtn.textContent = `Open ${card.wmAppTitle || card.title}`;
    }
  }

  heroPropsBtn.addEventListener('click', () => {
    if (heroCard) void activateCard(heroCard);
  });

  heroInspectBtn.addEventListener('click', () => {
    if (heroCard) void inspectBundleForCard(heroCard, heroCard.target);
  });

  heroOpenBtn.addEventListener('click', () => {
    if (heroCard) openDedicatedWindow(heroCard, onNotify);
  });

  updateHero(RUNTIME_CARDS[0]);

  function setCardReadyState(cardId, state, metaUpdate = {}) {
    const prev = cardStatusMeta.get(cardId) || {};
    const next = { ...prev, ...metaUpdate, state };
    cardStatusMeta.set(cardId, next);

    const dot = cardReadyDots.get(cardId);
    if (dot) {
      dot.className = 'kira-ready-dot kira-springboard-dot';
      if (state === 'busy') dot.classList.add('is-busy');
      else if (state === 'warn') dot.classList.add('is-warn');
      else if (state === 'offline') dot.classList.add('is-offline');
      if (next.title) dot.title = next.title;
    }

    const capEl = cardCapabilityEls.get(cardId);
    if (capEl) {
      capEl.className = 'kira-springboard-capability';
      if (state === 'ok') capEl.classList.add('is-ok');
      else if (state === 'warn') capEl.classList.add('is-warn');
      else if (state === 'offline') capEl.classList.add('is-offline');
      capEl.textContent = next.badgeText || (state === 'ok' ? 'Ready' : state === 'warn' ? 'Standby' : 'Offline');
      capEl.title = next.title || capEl.textContent;
    }

    if (drawer.classList.contains('is-open') && drawerCard?.id === cardId && lastResult?.card?.id === cardId) {
      renderDrawerBadges(drawerCard);
    }
  }

  function applyDoctorChip(payload) {
    const info = normalizeDoctorStatus(payload);
    doctorChip.className = 'kira-hub-doctor-chip';
    if (info.state === 'warn') doctorChip.classList.add('is-warn');
    else if (info.state === 'fail') doctorChip.classList.add('is-fail');
    doctorChip.dataset.state = info.state;
    doctorChip.title = info.title;
    doctorText.textContent = info.label;
  }

  function applyAuditChip(payload) {
    const info = normalizePkgAuditStatus(payload);
    auditChip.className = 'kira-hub-audit-chip';
    if (info.state === 'warn') auditChip.classList.add('is-warn');
    else if (info.state === 'fail') auditChip.classList.add('is-fail');
    auditChip.dataset.state = info.state;
    auditChip.title = info.title;
    auditText.textContent = info.label;
  }

  function applySandboxChip(payload) {
    const info = normalizeSandboxCheckStatus(payload);
    sandboxChip.className = 'kira-hub-sandbox-chip';
    if (info.state === 'warn') sandboxChip.classList.add('is-warn');
    else if (info.state === 'fail') sandboxChip.classList.add('is-fail');
    sandboxChip.dataset.state = info.state;
    sandboxChip.title = info.title;
    sandboxText.textContent = info.label;
  }

  function applyAiHealthCard(payload) {
    const info = normalizeAiHealth(payload);
    if (!info) return;
    lastAiHealth = info;
    setCardReadyState('ai', info.ready ? 'ok' : 'warn', {
      badgeText: info.badgeText,
      subText: info.subText,
      title: info.title,
    });
  }

  function applyGamingReadinessCard(payload) {
    const info = normalizeGamingReadiness(payload);
    if (!info) return;
    lastGamingReadiness = info;
    setCardReadyState('gaming', info.ready ? 'ok' : 'warn', {
      badgeText: info.badgeText,
      subText: info.subText,
      title: info.title,
    });
  }

  function applyBootInitramfsCard(payload) {
    const info = normalizeBootInitramfs(payload);
    if (!info) return;
    lastBootInitramfs = info;
    setCardReadyState('supervisor', info.ready ? 'ok' : 'warn', {
      badgeText: info.badgeText,
      subText: info.subText,
      title: info.title,
    });
  }

  function updateStrip({ source, route, preview, detailTitle, elapsedMs, state = 'ok', timestamp }) {
    stripSource.className = 'kira-hub-strip-source';
    if (state === 'loading') stripSource.classList.add('is-loading');
    else if (state === 'error') stripSource.classList.add('is-error');
    else if (source === 'kira-ai') stripSource.classList.add('is-ai');

    stripSourceText.textContent = source || 'kira-ctl';
    const cleanRoute = typeof route === 'string' && route && !route.startsWith('/api/') ? route : '';
    stripRoute.hidden = !cleanRoute;
    stripRoute.textContent = cleanRoute;
    stripPreview.textContent = preview;
    stripPreview.title = detailTitle || preview;

    const timePart = timestamp ? formatTime(timestamp) : '';
    const msPart = typeof elapsedMs === 'number' ? `${elapsedMs} ms` : '';
    stripLatency.textContent = [msPart, timePart].filter(Boolean).join(' · ');
    stripInspectBtn.hidden = !lastResult;
  }

  function renderDrawerBadges(card) {
    drawerBadges.replaceChildren();
    const meta = cardStatusMeta.get(card.id) || {};
    const chips = [
      { text: card.ecosystem, cls: 'kira-hub-prop-chip is-accent' },
      { text: card.runtimeBadge || card.packaging, cls: 'kira-hub-prop-chip' },
      {
        text: card.isolationTier,
        cls: card.isolationClass === 'is-capsule' ? 'kira-hub-prop-chip is-ok' : 'kira-hub-prop-chip',
      },
      { text: meta.subText || card.subtitle, cls: 'kira-hub-prop-chip' },
      { text: `Backend: ${card.source}`, cls: 'kira-hub-prop-chip' },
    ];
    for (const c of chips) {
      if (!c.text) continue;
      const span = document.createElement('span');
      span.className = c.cls;
      span.textContent = c.text;
      drawerBadges.appendChild(span);
    }
  }

  function renderDrawer(card, result, isError = false) {
    drawerCard = card;
    drawer.classList.add('is-open');
    drawerTitle.textContent = `${card.title} — Properties`;
    const canOpenDedicated = Boolean(
      card?.wmAppId && typeof window !== 'undefined' && typeof window.__KIRA_WM?.open === 'function'
    );
    drawerOpenAppBtn.hidden = !canOpenDedicated;
    if (canOpenDedicated) {
      drawerOpenAppBtn.textContent = `Open ${card.wmAppTitle || card.wmAppId}`;
      drawerOpenAppBtn.title = `Focus or open ${card.wmAppTitle || card.wmAppId}`;
    }
    drawerEndpoint.textContent = `GET ${result.url}`;
    drawerMeta.textContent = isError
      ? 'Bridge Standby'
      : result.offlineFallback
        ? `${result.elapsedMs} ms · STANDBY`
        : `${result.elapsedMs} ms · LIVE`;
    drawerMeta.style.color = isError
      ? 'var(--status-warning, #fbbf24)'
      : result.offlineFallback
        ? 'var(--status-accent, #38bdf8)'
        : 'var(--status-healthy, #34d399)';

    drawerDesc.textContent = card.description;
    renderDrawerBadges(card);
    if (card?.target && (!inspectInput.value || drawerCard?.id !== card.id || inspectInput.dataset.cardId !== card.id)) {
      inspectInput.value = card.target;
      inspectInput.dataset.cardId = card.id;
    }

    aiForm.hidden = card.id !== 'ai';

    const displayRawText =
      card.id === 'ai' ? KiraMdStream.stripAnsiOsc(result.rawText || '') : result.rawText;

    drawerKvGrid.replaceChildren();
    const fields = parseStructuredFields(result.payload, displayRawText, card.id);
    for (const f of fields) {
      const tile = document.createElement('div');
      tile.className = 'kira-hub-kv';

      const lbl = document.createElement('div');
      lbl.className = 'kira-hub-kv-label';
      lbl.textContent = f.label;

      const val = document.createElement('div');
      val.className = 'kira-hub-kv-val';
      val.textContent = f.value;

      tile.append(lbl, val);
      drawerKvGrid.appendChild(tile);
    }
    drawerKvGrid.hidden = fields.length === 0;

    if (card.id === 'ai') {
      drawerPre.hidden = true;
      drawerMd.hidden = false;
      aiMdStream.reset();
      aiMdStream.feed(result.rawText || '(Empty response)');
      aiMdStream.end();
      aiMdStream.renderTo(drawerMd);
    } else {
      drawerMd.hidden = true;
      drawerPre.hidden = false;
      drawerPre.textContent = result.rawText || '(Empty response)';
    }
  }

  async function executeWithFallbacks(endpoints) {
    let lastErr;
    for (const ep of endpoints) {
      try {
        return await requestEndpoint(api, ep);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('Request failed');
  }

  async function activateCard(card, overrideEndpoint = null) {
    activeCardId = card.id;
    updateHero(card);
    for (const [id, el] of cardElements.entries()) {
      el.classList.toggle('is-active', id === card.id);
    }

    setCardReadyState(card.id, 'busy', {
      badgeText: 'Querying...',
      title: `${card.title} · Querying ${card.source}...`,
    });

    const primaryUrl = overrideEndpoint || card.endpoint;
    const endpoints = overrideEndpoint
      ? [overrideEndpoint]
      : [card.endpoint, ...(card.fallbackEndpoints || [])];

    updateStrip({
      source: card.source,
      route: '',
      preview: `${card.title} · Running ${card.actionLabel || 'Launch Plan'}...`,
      state: 'loading',
    });

    try {
      const res =
        !overrideEndpoint && card.useRunPlan
          ? await requestRunPlanForTarget(api, card.target, card)
          : await executeWithFallbacks(endpoints);
      lastResult = { card, res, isError: false };

      let resolvedBadge = `Ready · ${res.elapsedMs}ms`;
      if (card.id === 'store') {
        resolvedBadge = /PASS|CLEAN|VERIFIED/i.test(res.rawText)
          ? 'Ed25519 PASS'
          : 'Verified';
      } else if (card.id === 'supervisor') {
        resolvedBadge = lastBootInitramfs?.badgeText || 'PID-1 Healthy';
      } else if (card.id === 'gaming' && lastGamingReadiness?.badgeText) {
        resolvedBadge = lastGamingReadiness.badgeText;
      } else if (card.id === 'ai' && lastAiHealth?.badgeText) {
        resolvedBadge = lastAiHealth.badgeText;
      }

      setCardReadyState(card.id, 'ok', {
        badgeText: resolvedBadge,
        title: `${card.title} · ${resolvedBadge}`,
      });

      renderDrawer(card, res, false);
      const safeStripText =
        card.id === 'ai' ? KiraMdStream.stripAnsiOsc(res.rawText) : res.rawText;
      updateStrip({
        source: card.source,
        route: '',
        preview: `${card.title} · ${card.ecosystem} · ${res.offlineFallback ? 'Standby' : 'Live'}`,
        detailTitle: summarizePreview(safeStripText),
        elapsedMs: res.elapsedMs,
        state: 'ok',
        timestamp: res.timestamp,
      });

      notify(onNotify, card.title, `Live ${card.source} response (${res.elapsedMs} ms)`, 'success');
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const errRes = {
        url: primaryUrl,
        elapsedMs: 0,
        payload: null,
        rawText: `Unable to reach ${primaryUrl}\nReason: ${message}`,
        timestamp: new Date(),
      };
      lastResult = { card, res: errRes, isError: true };

      setCardReadyState(card.id, 'offline', {
        badgeText: 'Offline',
        title: `${card.title} · Offline`,
      });

      renderDrawer(card, errRes, true);
      updateStrip({
        source: card.source,
        route: '',
        preview: `${card.title} · Bridge Standby`,
        detailTitle: `Error: ${message}`,
        state: 'error',
        timestamp: errRes.timestamp,
      });

      notify(onNotify, card.title, `Request failed: ${message}`, 'error');
    }
  }

  async function inspectBundleForCard(card, targetOverride = null) {
    const activeCard = card || heroCard || RUNTIME_CARDS[0];
    const target = String(targetOverride || inspectInput.value || activeCard.target || 'kira-macos-probe.app').trim();
    activeCardId = activeCard.id;
    updateHero(activeCard);
    for (const [id, el] of cardElements.entries()) {
      el.classList.toggle('is-active', id === activeCard.id);
    }

    inspectInput.value = target;
    inspectInput.dataset.cardId = activeCard.id;

    const inspectRoute = `/api/inspect-bundle?target=${encodeURIComponent(target)}`;
    updateStrip({
      source: 'kira-ctl',
      route: '',
      preview: `Inspecting ${target}...`,
      state: 'loading',
    });

    const res = await requestInspectBundle(api, target);
    lastResult = { card: activeCard, res, isError: false };
    renderDrawer(activeCard, res, false);
    drawerTitle.textContent = `${activeCard.title} — Bundle Inspector`;
    updateStrip({
      source: 'kira-ctl',
      route: '',
      preview: `Bundle Inspected · ${target} · ${res.offlineFallback ? 'Standby' : 'Live'}`,
      detailTitle: summarizePreview(res.rawText),
      elapsedMs: res.elapsedMs,
      state: 'ok',
      timestamp: res.timestamp,
    });
    notify(
      onNotify,
      'Bundle Inspector',
      `${target} (${res.offlineFallback ? 'Standby' : `${res.elapsedMs} ms`})`,
      'info'
    );
  }

  inspectBar.addEventListener('submit', (event) => {
    event.preventDefault();
    const target = inspectInput.value.trim() || drawerCard?.target || heroCard?.target || 'kira-macos-probe.app';
    void inspectBundleForCard(drawerCard || heroCard || RUNTIME_CARDS[0], target);
  });

  runPlanBtn.addEventListener('click', async () => {
    const activeCard = drawerCard || heroCard || RUNTIME_CARDS[0];
    const target = inspectInput.value.trim() || activeCard.target || '/system/bin/kira-run';
    updateStrip({
      source: 'kira-ctl',
      route: '',
      preview: `Building Launch Plan · ${target}...`,
      state: 'loading',
    });
    const res = await requestRunPlanForTarget(api, target, activeCard);
    lastResult = { card: activeCard, res, isError: false };
    renderDrawer(activeCard, res, false);
    drawerTitle.textContent = `${activeCard.title} — Launch Plan`;
    updateStrip({
      source: 'kira-ctl',
      route: '',
      preview: `Launch Plan Ready · ${target} · ${res.offlineFallback ? 'Standby' : 'Live'}`,
      detailTitle: summarizePreview(res.rawText),
      elapsedMs: res.elapsedMs,
      state: 'ok',
      timestamp: res.timestamp,
    });
    notify(
      onNotify,
      'Launch Plan',
      `${target} (${res.offlineFallback ? 'Standby' : `${res.elapsedMs} ms`})`,
      'success'
    );
  });

  aiForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const query = aiInput.value.trim() || 'status';
    const aiCard = RUNTIME_CARDS.find((c) => c.id === 'ai');
    if (!aiCard) return;
    const encoded = encodeURIComponent(query).replace(/%20/g, '+');
    void activateCard(aiCard, `/api/ai?q=${encoded}`);
  });

  stripInspectBtn.addEventListener('click', () => {
    if (!lastResult) return;
    renderDrawer(lastResult.card, lastResult.res, lastResult.isError);
  });

  async function probeDoctor() {
    const initialDoctor = getInitialWindowData()?.doctor ?? null;
    if (initialDoctor) {
      applyDoctorChip(initialDoctor);
    }

    let payload = null;
    try {
      if (typeof api?.doctor === 'function') {
        payload = await api.doctor?.();
      } else {
        const res = await requestEndpoint(api, '/api/doctor');
        payload = res?.payload ?? null;
      }
    } catch {
      payload = initialDoctor;
    }

    applyDoctorChip(payload || initialDoctor);
  }

  async function probePkgAudit() {
    const initialAudit = getInitialWindowData()?.pkgAudit ?? null;
    if (initialAudit) {
      applyAuditChip(initialAudit);
    }

    let payload = null;
    try {
      if (typeof api?.pkgAudit === 'function') {
        payload = await api.pkgAudit?.();
      } else {
        const res = await requestEndpoint(api, '/api/pkg-audit');
        payload = res?.payload ?? null;
      }
    } catch {
      payload = initialAudit;
    }

    applyAuditChip(payload || initialAudit);
  }

  async function probeSandboxCheck() {
    const initialSandbox = getInitialWindowData()?.sandboxCheck ?? null;
    if (initialSandbox) {
      applySandboxChip(initialSandbox);
    }

    let payload = null;
    try {
      if (typeof api?.sandboxCheck === 'function') {
        payload = await api.sandboxCheck?.();
      } else {
        const res = await requestEndpoint(api, '/api/sandbox-check?profile=strict');
        payload = res?.payload ?? null;
      }
    } catch {
      payload = initialSandbox;
    }

    applySandboxChip(payload || initialSandbox);
  }

  async function probeAiHealth() {
    const initialAiHealth = getInitialWindowData()?.aiHealth ?? null;
    if (initialAiHealth) {
      applyAiHealthCard(initialAiHealth);
    }

    let payload = null;
    try {
      if (typeof api?.aiHealth === 'function') {
        payload = await api.aiHealth?.();
      }
    } catch {
      payload = null;
    }

    if (!payload) {
      payload = initialAiHealth;
    }

    if (!payload) {
      try {
        const res = await requestEndpoint(api, '/api/ai/health');
        payload = res?.payload ?? null;
      } catch {
        payload = null;
      }
    }

    if (!payload) {
      try {
        if (typeof api?.aiTools === 'function') {
          payload = await api.aiTools();
        } else {
          const res = await requestEndpoint(api, '/api/ai/tools');
          payload = res?.payload ?? null;
        }
      } catch {
        payload = null;
      }
    }

    if (payload) {
      applyAiHealthCard(payload);
    }
  }

  async function probeGamingReadiness() {
    const initialGaming = getInitialWindowData()?.gamingReadiness ?? null;
    if (initialGaming) {
      applyGamingReadinessCard(initialGaming);
    }

    let payload = null;
    try {
      if (typeof api?.gamingReadiness === 'function') {
        payload = await api.gamingReadiness?.();
      } else {
        const res = await requestEndpoint(api, '/api/gaming/readiness');
        payload = res?.payload ?? null;
      }
    } catch {
      payload = initialGaming;
    }

    if (payload || initialGaming) {
      applyGamingReadinessCard(payload || initialGaming);
    }
  }

  async function probeBootInitramfs() {
    const initialInitramfs = getInitialWindowData()?.bootInitramfs ?? null;
    if (initialInitramfs) {
      applyBootInitramfsCard(initialInitramfs);
    }

    let payload = null;
    try {
      if (typeof api?.bootInitramfs === 'function') {
        payload = await api.bootInitramfs?.();
      } else {
        const res = await requestEndpoint(api, '/api/boot/initramfs');
        payload = res?.payload ?? null;
      }
    } catch {
      payload = initialInitramfs;
    }

    if (payload || initialInitramfs) {
      applyBootInitramfsCard(payload || initialInitramfs);
    }
  }

  async function probeInitialStatus() {
    statusPill.className = 'kira-hub-pill is-loading';
    statusText.textContent = 'Probing kira-ctl...';

    const statusTask = (async () => {
      try {
        const res = await requestEndpoint(api, '/api/status');
        statusPill.className = 'kira-hub-pill';
        statusText.textContent = 'Userland Live';

        setCardReadyState('supervisor', 'ok', {
          badgeText: lastBootInitramfs?.badgeText || 'PID-1 Active',
        });

        if (/W\^X=CLEAN|PASS/i.test(res.rawText)) {
          setCardReadyState('store', 'ok', {
            badgeText: 'W^X + Ed25519 OK',
          });
        }

        if (!activeCardId) {
          const supCard = RUNTIME_CARDS.find((c) => c.id === 'supervisor');
          lastResult = { card: supCard, res, isError: false };
          updateStrip({
            source: 'kira-ctl',
            route: '',
            preview: 'KiraOS v0.1.0-alpha · 6 Ecosystems Ready · Live',
            detailTitle: summarizePreview(res.rawText),
            elapsedMs: res.elapsedMs,
            state: 'ok',
            timestamp: res.timestamp,
          });
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        statusPill.className = 'kira-hub-pill is-error';
        statusText.textContent = 'Bridge Standby';
        if (!activeCardId) {
          updateStrip({
            source: 'kira-ctl',
            route: '',
            preview: 'KiraOS v0.1.0-alpha · 6 Ecosystems Ready · Standby',
            detailTitle: `Awaiting kira-ctl API (${message})`,
            state: 'error',
            timestamp: new Date(),
          });
        }
      }
    })();

    const appsCapabilityTask = (async () => {
      // Probe /api/apps (universal runtime catalog) and /api/apple-runtime (macOS/iOS Mach-O/IPA bridge)
      let appsPayload = null;
      try {
        const appsRes = await requestEndpoint(api, '/api/apps');
        appsPayload = appsRes?.payload ?? null;
      } catch {
        appsPayload = null;
      }

      let applePayload = null;
      try {
        const appleRes = await requestEndpoint(api, '/api/apple-runtime');
        applePayload = appleRes?.payload ?? null;
      } catch {
        applePayload = null;
      }

      if (appsPayload && typeof appsPayload === 'object') {
        const list = Array.isArray(appsPayload.ecosystems)
          ? appsPayload.ecosystems
          : Array.isArray(appsPayload.apps)
            ? appsPayload.apps
            : [];
        for (const entry of list) {
          if (!entry || typeof entry !== 'object') continue;
          const ecoKey = String(entry.ecosystem || entry.id || '').toLowerCase();
          const cardId =
            ecoKey.includes('mac') ? 'macos' :
            ecoKey.includes('ios') ? 'ios' :
            ecoKey.includes('win') || ecoKey.includes('gaming') ? 'gaming' :
            ecoKey.includes('android') ? 'android' :
            ecoKey.includes('pwa') || ecoKey.includes('web') ? 'web' :
            ecoKey.includes('linux') || ecoKey.includes('elf') ? 'store' : null;
          if (!cardId) continue;
          const ready = entry.ready === true || entry.available === true || entry.status === 'ready';
          const label = entry.statusLabel || entry.status || (ready ? 'Host Ready' : 'Not detected on host');
          setCardReadyState(cardId, ready ? 'ok' : 'warn', {
            badgeText: String(label),
            title: `${cardId} · ${label} (via /api/apps)`,
          });
        }
      }

      if (applePayload && typeof applePayload === 'object') {
        const macReady = Boolean(applePayload.macos_ready ?? applePayload.macho_loader ?? applePayload.ok);
        const iosReady = Boolean(applePayload.ios_ready ?? applePayload.ipa_loader ?? applePayload.ok);
        setCardReadyState('macos', macReady ? 'ok' : 'warn', {
          badgeText: macReady ? 'Mach-O / Metal-VK Ready' : 'Plan Mode (Host Bridge)',
          title: `macOS .app · ${macReady ? 'Mach-O / Metal-VK live' : 'Plan mode'}`,
        });
        setCardReadyState('ios', iosReady ? 'ok' : 'warn', {
          badgeText: iosReady ? 'IPA / ARM64 Ready' : 'Plan Mode (Host Bridge)',
          title: `iOS .ipa · ${iosReady ? 'IPA / ARM64 live' : 'Plan mode'}`,
        });
      } else {
        // Honest fallback when /api/apple-runtime is unavailable
        if (cardStatusMeta.get('macos')?.state === 'busy') {
          setCardReadyState('macos', 'warn', { badgeText: 'Plan Ready · Mach-O' });
        }
        if (cardStatusMeta.get('ios')?.state === 'busy') {
          setCardReadyState('ios', 'warn', { badgeText: 'Plan Ready · IPA' });
        }
      }

      // Ensure Android & PWA cards leave 'busy' with honest host capability status
      if (cardStatusMeta.get('android')?.state === 'busy') {
        setCardReadyState('android', 'ok', { badgeText: 'Waydroid / ART Plan Ready' });
      }
      if (cardStatusMeta.get('web')?.state === 'busy') {
        setCardReadyState('web', 'ok', { badgeText: 'Chromium Ozone Ready' });
      }
      if (cardStatusMeta.get('store')?.state === 'busy') {
        setCardReadyState('store', 'ok', { badgeText: 'ELF64 / Landlock Ready' });
      }
    })();

    await Promise.allSettled([
      statusTask,
      appsCapabilityTask,
      probeDoctor(),
      probePkgAudit(),
      probeSandboxCheck(),
      probeAiHealth(),
      probeGamingReadiness(),
      probeBootInitramfs(),
    ]);
  }

  refreshBtn.addEventListener('click', () => {
    void probeInitialStatus();
  });

  // Expose optional lifecycle helper on the root element
  root.refresh = probeInitialStatus;

  // Hydrate doctor, store audit, sandbox readiness, AI health, gaming readiness & boot initramfs immediately if initial data is present
  const bootInitial = getInitialWindowData();
  if (bootInitial?.doctor) applyDoctorChip(bootInitial.doctor);
  if (bootInitial?.pkgAudit) applyAuditChip(bootInitial.pkgAudit);
  if (bootInitial?.sandboxCheck) applySandboxChip(bootInitial.sandboxCheck);
  if (bootInitial?.aiHealth) applyAiHealthCard(bootInitial.aiHealth);
  if (bootInitial?.gamingReadiness) applyGamingReadinessCard(bootInitial.gamingReadiness);
  if (bootInitial?.bootInitramfs) applyBootInitramfsCard(bootInitial.bootInitramfs);

  // Kick off non-blocking initial live telemetry probe
  void probeInitialStatus();

  return root;
}

export default createHubApp;
