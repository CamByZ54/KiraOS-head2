# Study 37: Cross-OS Design Language & Consumer UX Frontier — macOS Tahoe Liquid Glass, Windows 11 Mica/Snap, Pixel Material 3 & SteamOS/Aluminium Store (`X2`, `X3`, `X4`, `X5`, `X6`) (`v0.1.0-alpha`)

**Wave:** Research Wave 13 (Cross-OS Live Internet Deep Research — Cycle 3, 8 Researchers + 2 Peer-Reward Critics `0–100`)  
**Date:** 2026-12-08 | **Goal:** Make `kira-shell` genuinely beautiful, serene, and consumer-grade like macOS Tahoe, Windows 11, Pixel OS, and Aluminium OS — zero DevOps debug-pill clutter.

---

## 1. Live Web-Grounded Design Frontier (2025–2026)

- **Windows 11 Mica & Snap Layouts (`X3`, **87.5** = 91/84, `BUILD_NOW` #1):** [Mica](https://learn.microsoft.com/en-us/windows/apps/design/style/mica) paints long-lived window bodies with calm wallpaper tinting that flattens to solid neutral on `:not(.focused)` (cutting iGPU fill-rate!), reserving live [Acrylic](https://learn.microsoft.com/en-us/windows/apps/design/style/acrylic) for transient flyouts. [Fluent 2 Elevation](https://fluent2.microsoft.design/elevation) pairs 1px hairline strokes with soft dual shadows, and [Snap Layouts](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/ui/apply-snap-layout-menu) trigger on `Meta+Z` / 350 ms maximize hover (`330px` min width).
- **Aluminium OS / SteamOS Consumer App & Game Storefront (`X6`, **82.5** = 89/76, `BUILD_NOW` #2):** [ChromeOS Desktop PWAs](https://developers.google.com/chromeos/app-development/learn/desktop-progressive-web-apps) and [Steamworks Library Assets](https://partner.steamgames.com/doc/store/assets/libraryassets) hide Proton/Waydroid/PWA plumbing behind one unified launcher, a clean **Hero Stage**, and **2:3 portrait capsule cards** (`600×900`) with only a subtle Ready indicator (moving runtime overrides into a per-title Properties sheet).
- **macOS Tahoe Daylight Light + Dark Liquid Glass (`X2`, **75.0** = 92/58, `BUILD_NOW` Trimmed #4):** [Apple HIG Materials](https://developer.apple.com/design/human-interface-guidelines/materials) restricts Liquid Glass to floating chrome/navigation (`0.53` white-lift in Light Mode, saturating tone curve in Dark Mode, `35%` bottom scrim over hero art) and enforces concentric radii (`R_inner = R_outer - pad`, [Adopting Liquid Glass](https://developer.apple.com/documentation/technologyoverviews/adopting-liquid-glass)). **Critic Trim:** Use concentric `border-radius` (skip fragile `corner-shape: squircle`), gate Display P3 behind `@media (color-gamut: p3)`, and unify hero cards with `X6`.
- **Pixel OS Material 3 Expressive (`X4`, **72.5** = 81/64, `BUILD_NEXT`):** [M3 Color System](https://m3.material.io/styles/color/system/how-the-system-works) extracts a wallpaper seed color; `KiraChroma` computes `--kira-seed-h`/`--kira-seed-c` in `<2 ms` via a 32×32 `OffscreenCanvas` -> OKLCH and feeds `X2`/`X3` accents directly (dropping conflicting 5-step M3 container tiers and overshoot springs).
- **iOS Live Activities / Stage Manager (`X5`, **64.0** = 86/42, `TRIM_HEAVILY`):** Cut the Stage Manager left rail and `relevanceScore` engine; keep only a single transient topbar media/activity pill + `Ctrl+Up` overview ([Apple HIG Live Activities](https://developer.apple.com/design/human-interface-guidelines/live-activities)).

---

## 2. Clean-Room Unified `kira-shell` Visual Architecture (`X3` + `X6` + `X2`)
1. **Calm Material Hierarchy:** Floating chrome (dock, topbar, Spotlight, popovers) uses **Liquid Glass** (`X2` Light `0.53` / Dark `0.56`); long-lived window interiors use **Mica-calm surfaces** (`X3`) that flatten on `:not(.focused)` to slash iGPU power and visual noise.
2. **Concentric Geometry & `Meta+Z` Snapping:** Apply `R_inner = R_outer - pad` across windows/cards/dock and wire 4–6 clean Snap Layout presets (`330px` min width) in `wm.js`.
3. **Zero-Clutter `KiraGameCenter` & `KiraHub`:** Replace debug-pill walls in `app_gaming.js` and `app_hub.js` with a single full-bleed **Hero Stage** + clean `2:3` cover-art capsule grid (`loading="lazy"`), tucking Proton/Waydroid/Vulkan details into an App Info drawer.
