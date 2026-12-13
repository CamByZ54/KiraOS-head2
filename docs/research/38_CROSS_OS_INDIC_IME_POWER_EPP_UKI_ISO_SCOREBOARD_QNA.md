# Study 38: Cross-OS Systems Frontier — Bilingual Indic IME/A11y, Power EPP/Battery Health, Bootable UKI/EROFS ISO & Full Wave 13 Scoreboard (`X1`, `X7`, `X8`) (`v0.1.0-alpha`)

**Wave:** Research Wave 13 (Cross-OS Live Internet Deep Research — Cycle 3, 8 Researchers + 2 Peer-Reward Critics `0–100`)  
**Date:** 2026-12-08

---

## 1. Live Web-Grounded Systems Frontier (2025–2026)

- **Bilingual Hindi/English IME & A11y (`X8`, **81.0** = 76/86, `BUILD_NOW` #3):** [`zwp_text_input_v3`](https://wayland.app/protocols/text-input-unstable-v3) + [`zwp_input_method_v2`](https://wayland.app/protocols/input-method-unstable-v2) bridge `fcitx5` cleanly in `kira-compositor` with UTF-8 code-point boundary validation and compositor `cursor_rect` anchoring. In CSS (`tokens.css`), [`unicode-range: U+0900-097F`](https://developer.mozilla.org/en-US/docs/Web/CSS/Reference/At-rules/@font-face/unicode-range) + `size-adjust: 106%` pairs [Noto Sans Devanagari](https://fonts.google.com/noto/specimen/Noto+Sans+Devanagari) seamlessly with Inter (zero vertical line jumps), alongside `--kira-type-scale` (clamped `<= 1.5` in fixed chrome) and `prefers-reduced-motion`/`prefers-contrast` ([W3C Media Queries 5](https://www.w3.org/TR/mediaqueries-5/)).
- **Cross-OS Power Efficiency & Battery Longevity (`X7`, **71.0** = 54/88, `BUILD_NEXT`):** Linux [`amd-pstate`](https://docs.kernel.org/admin-guide/pm/amd-pstate.html) / [`intel_pstate`](https://docs.kernel.org/admin-guide/pm/intel_pstate.html) EPP (`balance_power`/`balance_performance` probed from `energy_performance_available_preferences`), [`sysfs-class-power`](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-class-power) `charge_control_end_threshold=80` (with read-back & `Long Life` fallback), and `PR_SET_TIMERSLACK` App Nap ([Apple App Nap](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/power_efficiency_guidelines_osx/AppNap.html)). **Critic Safety Trim:** Cut raw userspace `kira_fan` PWM writes (EC thermal lockup risk); use `/sys/firmware/acpi/platform_profile` + read-only `hwmon` RPM.
- **Bootable EROFS/UKI ISO & QEMU CI (`X1`, **66.5** = 42/91, `BUILD_NEXT`):** [UAPI.5 UKI](https://uapi-group.org/specifications/specs/unified_kernel_image/) (`ukify` PCR 11 w/ non-TPM fallback) + standard 32-bit Zstd EROFS + [`composefs`](https://github.com/composefs/composefs) + [QEMU `virtio-gpu-gl`](https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html) (`egl-headless` + `llvmpipe` CI fallback) for our upcoming `2 GB+` real bootable KiraOS ISO.

---

## 2. Full Wave 13 2-Critic Peer-Reward Scoreboard (`X1`–`X8`, `0–100`)

| Rank | ID | Cross-OS Proposal | Critic 1 (UX) | Critic 2 (Sys) | Combined | Verdict & Exact Trim |
| :---: | :---: | :--- | :---: | :---: | :---: | :--- |
| **1** | **X3** | Win11 Mica-Calm Unfocused Flatten + `Meta+Z` Snap (`wm.js`) | 91 | 84 | **87.5** | **`BUILD_NOW`** — Unified `--kira-surf-*`, flatten `:not(.focused)`, 4–6 snap grids (`330px` min) |
| **2** | **X6** | Aluminium/SteamOS Consumer Hub & `2:3` Game Capsules | 89 | 76 | **82.5** | **`BUILD_NOW`** — Hero Stage + `2:3` capsules (`loading="lazy"`), hide `runtimeMeta` in App Info; drop gesture scrub |
| **3** | **X8** | Wayland `text-input-v3` + `KiraDevanagari` + A11y Tokens | 76 | 86 | **81.0** | **`BUILD_NOW`** — Ship CSS Devanagari + reduced-motion/contrast now; delegate IME popups to `fcitx5` |
| **4** | **X2** | macOS Tahoe Light (`0.53`) + Dark Liquid Glass + Concentric Radii | 92 | 58 | **75.0** | **`BUILD_NOW` (Trimmed)** — Concentric `calc(R_outer - pad)` radii, `@media (color-gamut: p3)`, merge cards w/ `X6` |
| 5 | **X4** | `KiraChroma` `<2 ms` OKLCH Wallpaper Accent Seeder | 81 | 64 | **72.5** | `BUILD_NEXT` — ~40-LOC seed extractor feeding `X2`/`X3` accents; drop 5-step M3 conflict |
| 6 | **X7** | `KiraPowerCoalesce` (EPP + 80% Charge + `platform_profile`) | 54 | 88 | **71.0** | `BUILD_NEXT` — Probe valid EPP strings; cut raw fan PWM writes (use ACPI `platform_profile`) |
| 7 | **X1** | 32-bit Zstd EROFS + `composefs` + UKI + QEMU Boot CI | 42 | 91 | **66.5** | `BUILD_NEXT` — 32-bit EROFS (not 48-bit), non-TPM fallback, `llvmpipe` CI fallback |
| 8 | **X5** | `LivePillController` + `StageGroupManager` | 86 | 42 | **64.0** | `TRIM_HEAVILY` — Cut Stage Manager rail & `relevanceScore`; keep 1 transient toast/media pill + `Ctrl+Up` |
