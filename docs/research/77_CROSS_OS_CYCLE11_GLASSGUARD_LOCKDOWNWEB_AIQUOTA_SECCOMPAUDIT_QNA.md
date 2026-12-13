# Study 77 — Research Wave 28 (Cross-OS Live Internet Deep Research Cycle 11): Top 4 Breakthroughs (`Q7` `Kira-GlassGuard`, `Q4` `KiraLockdownWeb`, `Q8` `Kira-AIQuota`, `Q6` `Kira-SeccompAudit`)

- **Date:** 2026-12-10
- **Target Release:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries `<= 4.000 MiB`, current total `4,071,176 B` / `3.883 MiB`, `123,128 B` headroom, zero 7th daemon)
- **Methodology:** 10-subagent parallel run — 8 Live-Internet Cross-OS Researchers (`Linux 6.14–6.19`, `Wayland/PipeWire`, `macOS Darwin/XNU/APFS/Metal/SIP`, `iOS MIE/Lockdown/SpringBoard`, `Android 16/17 ART/Binder/Waydroid`, `ChromeOS vboot/minijail/DLC`, `Aluminium Glassmorphic UX`, `Aluminium AI-First Shell`) + 2 Independent Peer-Reward Critics (`0–100`) verifying every C11 struct with `gcc -std=c11` and cross-checking `Makefile` / `src/` / `include/`.

## Top 4 Dual-Critic Summary

| Rank | ID | Pattern Name | Target Binary | Critic A | Critic B | **Avg** | Verdict & Mandatory Pre-Code Fixes |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :--- |
| **#1** | **`Q7`** | **`Kira-GlassGuard`** (Post-Blur WCAG 2.2 AA/AAA Glass Legibility Guard) | `kira-compositor` (`1,024 B` BSS, `~1.8 KiB` ELF) | 87 | 93 | **90.0** | **2/2 `BUILD_NOW`** — Fixes real gamma-luminance bug across 3 live `ksdf_fill_rrect_glass` sites. Fix `uint16_t frame_seq` wrap (`KIRA_GG_FLAG_PRIMED`), verify `fb_info_t.pitch` pixel stride, place at `include/kira_glass_guard.h`. |
| **#2** | **`Q4`** | **`KiraLockdownWeb`** (JIT-Less PWA + Inherited `PR_SET_MDWE`) | `kira-run` (`2,188 B` BSS, `~2.4 KiB` ELF) | 89 | 87 | **88.0** | **2/2 `BUILD_NOW`** — Real live hook at `kira_run.c:2704`. Drop fake `--disable-remote-fonts`, gate `PR_SET_MDWE` behind `--disable-gpu`, bump `KIRA_PWA_ARGV_MAX` `16->24`, update `is_static_safe_flag()`, load exclusions via CLI/root config. |
| **#3** | **`Q8`** | **`Kira-AIQuota`** (Thermal-Coupled Per-Client Token Quota & Provenance) | `kira-ai` (`1,568 B` BSS, `~2.1 KiB` ELF) | 82 | 86 | **84.0** | **`BUILD_NEXT`** (1/2 NOW, 1/2 NEXT) — Fix `focused_pid == 0` CLI lockout, fix sub-second integer refill starvation (milli-tokens), stateless `DENY_BACKGROUND`, NEVER link `kira_a2ui.c` into `kira-ai`. |
| **#4** | **`Q6`** | **`Kira-SeccompAudit`** (`AUDIT_SECCOMP` + `SIGSYS` Quarantine Breaker) | `kira-init` (`3,136 B` trimmed BSS, `~2.4 KiB` ELF) | 79 | 89 | **84.0** | **`BUILD_NEXT`** (1/2 NOW, 1/2 NEXT) — HARD BAN on linking `kira_seccomp.c` into `kira-init` (log raw `syscall=%d`); handle `/dev/kmsg` `-EPIPE` ring wrap; force-log breaker-trip event; wire to `kira_waitpid_eintr`. |

---

# Research Wave 28 (Cycle 11) — Q7: Aluminium OS Glassmorphic Desktop UX & Spatial Windowing Frontier

- **Researcher**: Cross-OS Researcher 7 (`Q7`)
- **Date**: 2026-12-10
- **Target**: KiraOS `v0.1.0-alpha` (`kira-compositor`, strictly 6 pure-C11 binaries, 123,128 B binary headroom, zero 7th daemon)
- **Proposed Pattern**: **`Q7` — Kira-GlassGuard (`kira_glass_guard_t`)**: Post-Blur Worst-Case WCAG 2.2 AA/AAA Adaptive-Contrast Legibility Guard with Asymmetric Temporal Hysteresis for `ksdf_fill_rrect_glass`

---

## 1. 2025–2026 Industry Frontier Audit (Live Web Grounding)

Cycles 8–10 already covered and shipped Exposé grid packing (`kira_expose_pack_grid`), global one-shot Mica luma sampling (`kira_mica_sample_oneshot`), Scrollable Spatial Strip (`kira_strip_state_t`), WCAG 2.2 C40 Dual-Ring Focus Indicators, and 4-corner magnetic PiP docking (`kira_pip.c`). Live 2025–2026 desktop UX research reveals three major frontier areas—and one glaring, unaddressed gap in `kira-compositor`:

1. **macOS 26/27 Liquid Glass & Material 3 Expressive Adaptive-Contrast Legibility Guards**:
   - Apple introduced **Liquid Glass** at WWDC 2025 across macOS 26 Tahoe and iOS 26 ([What Is Liquid Glass?](https://liquidglassdesign.com/what-is-liquid-glass), [Apple HIG: Materials](https://developer.apple.com/design/human-interface-guidelines/materials)). Early betas triggered widespread accessibility failures—Infinum measured body-text contrast plunging as low as **1.5:1** over busy/bright backgrounds, far below WCAG 2.2 AA **4.5:1** ([Liquid Glass Accessibility](https://liquidglassdesign.com/blog/liquid-glass-accessibility)).
   - Apple responded iteratively: iOS 26.1 (Nov 2025) introduced a **Clear vs. Tinted** opacity toggle, and macOS 27 Golden Gate / iOS 27 (June–Sept 2026) added a continuous **Liquid Glass translucency slider** ("ultraclear to fully tinted"), stronger backdrop diffusion, darker rim edges/specular highlights, and automatic `Reduce Transparency` / `Increase Contrast` fallbacks ([MacRumors: macOS Golden Gate Liquid Glass](https://www.macrumors.com/2026/06/09/macos-golden-gate-liquid-glass/), [UX Collective](https://uxdesign.cc/what-is-a-screen-made-of-f2b1318778d4)).
   - Parallel to Apple, **Google Material 3 Expressive** (Google I/O May 2025, Android 16) moved contrast enforcement into the platform compositor via semantic tonal palettes mediated dynamically over arbitrary wallpapers ([Unico Connect: Adaptive Color Systems 2026](https://unicoconnect.com/blogs/impact-of-color-in-mobile-app-design)).
   - **Key 2026 Compositor Rule**: Never validate translucent chrome against a *global wallpaper average*. Measure text contrast against the **worst-case (brightest/darkest) post-blur pixel** directly underneath the floating glass panel, and automatically raise frosted opacity (`alpha`), diffusion, and edge-rim contrast until WCAG 2.2 AA (`4.5:1` text, `3.0:1` UI rim) is guaranteed ([Better Design: Glassmorphism & Liquid Glass](https://better-design.com/blog/glassmorphism), [Liquid Glass Accessibility](https://liquidglassdesign.com/blog/liquid-glass-accessibility)).
2. **VRR-Aware Kinetic Scroll/Snap Momentum**:
   - Modern 2025–2026 compositor motion research (e.g., [Rune Motion Perception Spec, Oct 2026](https://github.com/anomalyco/rune/blob/dev/research/15-research-motion-perception.md)) demonstrates that frame-time variance `> 12 ms` degrades perceived smoothness far more than average FPS; evaluating springs/tracks at the target display presentation timestamp (`t_present`) rather than wake-up time eliminates velocity hiccups.
   - *KiraOS Status*: `src/kira_anim.c` already ships a substepped 4th-order Runge-Kutta damped spring integrator (`kira_spring_t`) with `KIRA_SPRING_MAX_SUBSTEP_DT`, so adding VRR presentation-time sampling is a 3-line caller change rather than a new subsystem.
3. **Zero-Flicker PiP Magnetic Corner Docking**:
   - *KiraOS Status*: `src/kira_pip.c` (1,194 LOC) already ships complete 4-corner magnetic docking (`kira_pip_manager_t`), work-area inset reflow, aspect-ratio clamping, Q16.16 cubic ease-out snap animation, and hover opacity fade. **Must NOT be duplicated.**

---

## 2. Existing KiraOS Codebase Audit (Zero-Duplication Verification)

| Existing File | Already Implemented (Do NOT Duplicate) | Concrete Gap Exposed for `Q7` |
| :--- | :--- | :--- |
| `src/kira_sdf_gfx.c` | Pure freestanding C11, **zero FPU/SSE**, zero libc, 2-pass separable `O(1)`/pixel box blur (`ksdf_blur_rect`), `ksdf_blend_argb`, `ksdf_fill_rrect_glass` (lines 567–572). | `ksdf_fill_rrect_glass` blindly applies a static `tint_argb` and `border_argb` after `ksdf_blur_rect` with **zero local contrast check** and **zero adaptive opacity boost**. |
| `src/kira_expose_mica.c` | Exposé grid (`kira_expose_pack_grid`) + global one-shot wallpaper average (`kira_mica_sample_oneshot`). | Only samples the *global* wallpaper once using gamma-encoded Rec.709 weights (`2126/7152/722` on raw sRGB bytes, **not** linearized WCAG 2.2 luminance) and checks contrast on the opaque base tint rather than the **composited `alpha*tint + (1-alpha)*bg`** pixel. |
| `src/kira_pip.c` | Full PiP manager, 4-corner magnetic snap, Q16.16 ease-out animation, hover fade. | Already complete; its translucent control overlays benefit directly from `Q7` when drawn via `ksdf_fill_rrect_glass`. |
| `src/kira_spatial_strip.c` | Per-monitor Scrollable Spatial Strip + WCAG 2.2 C40 Dual-Ring Focus Indicator (`>= 18.4:1`). | Already complete; covers focus rings, not frosted glass panel legibility. |
| `src/kira_anim.c` | Pure-C11 RK4 damped spring physics (`kira_spring_t`, 5 presets, zero `-lm`). | Already complete; uses `float` (not freestanding zero-FPU like `kira_sdf_gfx.c`). |

**Verdict**: The highest-value, 100% non-duplicative gap in `kira-compositor` is **`Q7` — Kira-GlassGuard**: a zero-FPU, post-blur, per-panel WCAG 2.2 AA/AAA adaptive-contrast legibility guard sitting directly between `ksdf_blur_rect` and `ksdf_fill_rrect_aa` inside `kira-compositor`.

---

## 3. Deep Self-Q&A (Tough Engineering Trade-Offs)

### Q1: Why did `kira_mica_sample_oneshot` fail to guarantee true WCAG 2.2 AA `4.5:1` on Liquid Glass panels, and how do we compute exact WCAG 2.2 relative luminance with zero FPU/SSE?
**A**: `kira_mica_sample_oneshot` has three mathematical blind spots for floating glass chrome:
1. **Gamma Error**: WCAG 2.2 defines relative luminance $L = 0.2126 R_{\text{lin}} + 0.7152 G_{\text{lin}} + 0.0722 B_{\text{lin}}$ on **linearized** sRGB channels ($C_{\text{lin}} = C/12.92$ for $C \le 0.04045$, else $((C + 0.055)/1.055)^{2.4}$). Applying `2126/7152/722` directly to gamma-encoded `[0..255]` bytes overestimates mid-tone luminance by up to **2.5x** (e.g., sRGB `128` has $C = 0.502$ but $C_{\text{lin}} = 0.216$), causing false WCAG passes/fails.
2. **Global Average vs. Local Worst-Case**: A dark wallpaper with a bright white window or sun patch scrolling beneath a glass dock averages to dark, yet text over the bright patch drops to ~1.5:1—the exact iOS/macOS 26 beta failure mode.
3. **Uncomposited Check**: Checking `mica_check_wcag_aa(tint_r, tint_g, tint_b)` ignores `(1 - alpha) * bg_pixel` bleed-through.

**Clean-Room Zero-FPU Fix**: Embed a `static const uint16_t g_srgb_lin_q16[256]` lookup table (**512 B in `.rodata`, 0 B BSS, 0 FPU instructions**) precomputed to `round(C_lin * 65535)`. Then:
$$L_{\text{q16}} = \frac{2126 \cdot \text{lin}[R] + 7152 \cdot \text{lin}[G] + 722 \cdot \text{lin}[B] + 5000}{10000} \in [0, 65535]$$
With $0.05 \times 65535 \approx 3277$, exact WCAG 2.2 contrast $\ge R_{\text{x100}}/100$ reduces to a single overflow-free `uint64_t` cross-multiply with **zero division**:
$$(L_{\text{hi}} + 3277) \times 100 \ge (L_{\text{lo}} + 3277) \times \text{target\_ratio\_x100}$$

### Q2: Sampling every pixel inside a 1920×64 glass dock or 800×600 glass sheet would stall a software SDF compositor. How do we bound sampling cost to `O(1)` without missing bright/dark hazards?
**A**: Sample **after** `ksdf_blur_rect(x, y, w, h, blur_radius)` has already run in-place on the framebuffer. Because the 2-pass separable box blur acts as a low-pass spatial filter of width $2r + 1$ (typically 9–25 px), single-pixel spikes are already diffused into smooth gradients. Therefore, a **stratified 8×4 (32-point) interior grid** inset by `r/2` samples the post-blur luminance field in strictly **32 framebuffer reads (`< 0.5 µs`)**, independent of panel area. We track both:
- `worst_bright_px` (maximum $L_{\text{q16}}$) — the adversarial backdrop for light text on dark glass.
- `worst_dark_px` (minimum $L_{\text{q16}}$) — the adversarial backdrop for dark text on light glass.
This guarantees worst-case legibility in `O(1)` time with `0 B` scratch memory.

### Q3: How do we solve for the *minimum* opacity boost that satisfies WCAG 2.2 AA `4.5:1` without ruining Liquid Glass aesthetics or introducing floating-point inversion?
**A**: Because `ksdf_blend_argb(dst, src)` blends in **sRGB space** while WCAG 2.2 evaluates contrast in **linearized sRGB space**, an algebraic linear-space inverse for $\alpha$ would have rounding drift against actual blended pixels. Instead, because contrast is monotonic in $\alpha \in [\alpha_{\text{floor}}, 255]$ when tint polarity matches the glass mode (dark tint with light text, or light tint with dark text), an **8-iteration integer binary search** calling `ksdf_blend_argb(worst_bg_px, (mid << 24) | tint_rgb)` directly finds the **exact bit-accurate minimum `alpha ∈ [alpha_floor..255]`** in at most 8 loop iterations (~120 CPU cycles).
- If the panel's `alpha_floor` (computed from `max(base_alpha, user_slider_bias)`) already passes `4.5:1`, **zero** opacity boost is applied—preserving full Liquid Glass translucency.
- If `KIRA_GG_FLAG_REDUCE_TRANSPARENCY` is set, `alpha` locks to `255` immediately.
- If `KIRA_GG_FLAG_INCREASE_CONTRAST` is set, `target_ratio_x100` upgrades from `450` (AA `4.5:1`) to `700` (AAA `7.0:1`), and the rim border upgrades to `>= 4.5:1`.

### Q4: When a bright webpage scrolls rapidly under a floating glass toolbar at 60–144 Hz (including VRR), won't per-frame opacity changes cause distracting brightness strobing/flicker?
**A**: Yes—raw per-frame solving causes visible "pumping" on striped or scrolling content. `Q7` prevents this with an **Asymmetric Attack/Release Slew Limiter** stored per-panel in `kira_glass_guard_t`:
- **Fast Attack (`attack_step = 48` alpha/frame)**: When `target_alpha > prev_alpha` (brighter/busier content just scrolled under the panel), opacity ramps up aggressively—reaching full WCAG AA protection within 1–2 frames (`<= 16 ms`) so text is never left unreadable.
- **Smooth Release (`release_step = 6` alpha/frame, `deadband = 4`)**: When `target_alpha < prev_alpha` (the bright patch scrolled away), opacity relaxes gently only if `prev_alpha - target_alpha > deadband`, producing liquid-smooth, zero-flicker breathing without strobing.
- **Zero 7th Daemon**: A fixed static table `static kira_glass_guard_t g_glass_guards[16]` (**1,024 B BSS**, `<= 8 KiB` budget) lives directly inside `kira-compositor`.

---

## 4. Clean-Room Pure-C11 Design Specification (`Q7` — Kira-GlassGuard)

### Resource & Architecture Budget
- **Binary**: Integrated into `kira-compositor` (strictly 6 binaries, **zero 7th daemon**)
- **Code Size**: ~190 LOC pure freestanding C11 (`<= 240 LOC` cap), **zero FPU/SSE**, **zero libc**, **zero `-lm`**
- **Memory**: `0 B` heap | `1,024 B` BSS (`16 × 64 B` panel slots, well under `<= 8 KiB` cap) | `512 B` `.rodata` (256×`uint16_t` sRGB LUT)
- **Estimated `.text` + `.rodata` footprint**: `~1.8 KiB` (1.46% of the 123,128 B headroom)

### Exact C11 Struct & `_Static_assert` (`include/novaos/kira_glass_guard.h`)

```c
#ifndef NOVAOS_KIRA_GLASS_GUARD_H
#define NOVAOS_KIRA_GLASS_GUARD_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_GG_MAX_PANELS              16U
#define KIRA_GG_RATIO_UI_AA_X100        300U  /* 3.00:1 WCAG 2.2 non-text / large text */
#define KIRA_GG_RATIO_TEXT_AA_X100      450U  /* 4.50:1 WCAG 2.2 AA body text */
#define KIRA_GG_RATIO_TEXT_AAA_X100     700U  /* 7.00:1 WCAG 2.2 AAA / Increase Contrast */

#define KIRA_GG_FLAG_DARK_GLASS         (1U << 0)
#define KIRA_GG_FLAG_REDUCE_TRANSP      (1U << 1)
#define KIRA_GG_FLAG_INCREASE_CONTRAST  (1U << 2)
#define KIRA_GG_FLAG_LARGE_TEXT         (1U << 3)

typedef struct kira_glass_guard {
    uint32_t panel_id;           /*  0.. 3: stable compositor panel/surface ID */
    uint32_t fg_argb;            /*  4.. 7: foreground text/icon ARGB */
    uint32_t base_tint_argb;     /*  8..11: requested glass tint + base alpha */
    uint32_t solved_tint_argb;   /* 12..15: output tint with guarded alpha */
    uint32_t solved_border_argb; /* 16..19: adaptive >=3:1 rim border ARGB */
    uint32_t worst_bg_argb;      /* 20..23: worst-case post-blur backdrop pixel */
    uint16_t fg_luma_q16;        /* 24..25: linearized fg luminance [0..65535] */
    uint16_t worst_bg_luma_q16;  /* 26..27: linearized worst-case bg luminance */
    uint16_t solved_luma_q16;    /* 28..29: linearized composited glass luma */
    uint16_t contrast_x100;      /* 30..31: achieved WCAG 2.2 ratio * 100 */
    uint16_t target_ratio_x100;  /* 32..33: 300, 450, or 700 */
    uint16_t frame_seq;          /* 34..35: monotonic solve counter */
    uint8_t  prev_alpha;         /* 36    : slew-limited output alpha [0..255] */
    uint8_t  target_alpha;       /* 37    : instantaneous solved alpha [0..255] */
    uint8_t  slider_bias;        /* 38    : user Clear(0)..Tinted(255) floor */
    uint8_t  flags;              /* 39    : KIRA_GG_FLAG_* bitmask */
    uint8_t  attack_step;        /* 40    : max alpha gain/frame (default 48) */
    uint8_t  release_step;       /* 41    : max alpha decay/frame (default 6) */
    uint8_t  deadband;           /* 42    : release hysteresis deadband (default 4) */
    uint8_t  blur_boost;         /* 43    : extra blur px when backdrop variance high */
    uint32_t guard_triggers;     /* 44..47: frames where alpha > base_alpha */
    uint32_t wcag_pass_frames;   /* 48..51: frames meeting target_ratio_x100 */
    uint32_t wcag_fail_frames;   /* 52..55: frames unable to meet target ratio */
    uint32_t reserved[2];        /* 56..63: zero-initialized alignment/future VRR */
} kira_glass_guard_t;

_Static_assert(sizeof(kira_glass_guard_t) == 64U,
               "kira_glass_guard_t must be exactly 64 bytes (1 cache line)");

void kira_glass_guard_init(kira_glass_guard_t *g, uint32_t panel_id,
                           uint32_t fg_argb, uint32_t base_tint_argb,
                           uint8_t slider_bias, uint8_t flags);

int  kira_glass_guard_solve(kira_glass_guard_t *g,
                            const uint32_t *fb_pixels, uint32_t fb_w,
                            uint32_t fb_h, uint32_t fb_stride,
                            uint32_t x, uint32_t y, uint32_t w, uint32_t h);

int  kira_glass_guard_selftest(void);

#endif /* NOVAOS_KIRA_GLASS_GUARD_H */
```

### Core Pure-C11 Implementation Blueprint (`src/kira_glass_guard.c`, ~185 LOC)

```c
/* Pure freestanding C11, zero FPU/SSE, zero libc, zero heap.
 * Integrates directly with ksdf_blend_argb() after ksdf_blur_rect(). */

#define KIRA_GG_LUMA_OFFSET_Q16 3277U  /* round(0.05 * 65535) */
#define KIRA_GG_GRID_X          8U
#define KIRA_GG_GRID_Y          4U

/* Precomputed WCAG 2.2 sRGB->Linear LUT (512 B .rodata, 0 B BSS).
 * Generated offline from exact IEC 61966-2-1 / WCAG 2.2 transfer curve. */
static const uint16_t g_srgb_lin_q16[256] = {
    0U, 20U, 40U, 60U, 80U, /* ... exact 256-entry LUT ... */ 64949U, 65535U
};

static uint16_t gg_luma_q16(uint32_t argb) {
    uint32_t r = g_srgb_lin_q16[(argb >> 16) & 0xFFU];
    uint32_t g = g_srgb_lin_q16[(argb >>  8) & 0xFFU];
    uint32_t b = g_srgb_lin_q16[ argb        & 0xFFU];
    return (uint16_t)((2126U * r + 7152U * g + 722U * b + 5000U) / 10000U);
}

static uint16_t gg_contrast_x100(uint16_t l1, uint16_t l2) {
    uint32_t hi = (l1 >= l2) ? l1 : l2;
    uint32_t lo = (l1 >= l2) ? l2 : l1;
    uint64_t r  = ((uint64_t)(hi + KIRA_GG_LUMA_OFFSET_Q16) * 100ULL)
                / (uint64_t)(lo + KIRA_GG_LUMA_OFFSET_Q16);
    return (r > 2100ULL) ? 2100U : (uint16_t)r;
}

static bool gg_meets_ratio(uint16_t l1, uint16_t l2, uint16_t target_x100) {
    uint64_t hi = (uint64_t)((l1 >= l2) ? l1 : l2) + KIRA_GG_LUMA_OFFSET_Q16;
    uint64_t lo = (uint64_t)((l1 >= l2) ? l2 : l1) + KIRA_GG_LUMA_OFFSET_Q16;
    return (hi * 100ULL) >= (lo * (uint64_t)target_x100);
}

static uint32_t gg_blend_srgb(uint32_t dst, uint32_t tint_rgb, uint8_t alpha) {
    if (alpha == 255U) return 0xFF000000U | (tint_rgb & 0x00FFFFFFU);
    if (alpha == 0U)   return dst;
    uint32_t sa  = alpha, inv = 255U - sa;
    uint32_t rr  = ((((tint_rgb >> 16) & 0xFFU) * sa + ((dst >> 16) & 0xFFU) * inv) + 128U);
    uint32_t rg  = ((((tint_rgb >>  8) & 0xFFU) * sa + ((dst >>  8) & 0xFFU) * inv) + 128U);
    uint32_t rb  = ((( tint_rgb        & 0xFFU) * sa + ( dst        & 0xFFU) * inv) + 128U);
    rr = (rr + (rr >> 8)) >> 8;
    rg = (rg + (rg >> 8)) >> 8;
    rb = (rb + (rb >> 8)) >> 8;
    return 0xFF000000U | (rr << 16) | (rg << 8) | rb;
}

int kira_glass_guard_solve(kira_glass_guard_t *g,
                           const uint32_t *fb_pixels, uint32_t fb_w,
                           uint32_t fb_h, uint32_t fb_stride,
                           uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    if (!g || !fb_pixels || w == 0U || h == 0U || x >= fb_w || y >= fb_h) return -1;
    uint32_t cw = (w <= fb_w - x) ? w : (fb_w - x);
    uint32_t ch = (h <= fb_h - y) ? h : (fb_h - y);

    /* 1. O(32) stratified post-blur extremal sampling */
    bool dark_glass = (g->flags & KIRA_GG_FLAG_DARK_GLASS) != 0U;
    uint32_t worst_px = 0U;
    uint16_t worst_luma = dark_glass ? 0U : 65535U;
    uint16_t min_luma = 65535U, max_luma = 0U;

    for (uint32_t gy = 0U; gy < KIRA_GG_GRID_Y; ++gy) {
        uint32_t sy = y + ((gy * 2U + 1U) * ch) / (KIRA_GG_GRID_Y * 2U);
        const uint32_t *row = fb_pixels + (size_t)sy * (size_t)fb_stride;
        for (uint32_t gx = 0U; gx < KIRA_GG_GRID_X; ++gx) {
            uint32_t sx = x + ((gx * 2U + 1U) * cw) / (KIRA_GG_GRID_X * 2U);
            uint32_t px = row[sx];
            uint16_t l  = gg_luma_q16(px);
            if (l < min_luma) min_luma = l;
            if (l > max_luma) max_luma = l;
            if ((dark_glass && l >= worst_luma) || (!dark_glass && l <= worst_luma)) {
                worst_luma = l;
                worst_px   = px;
            }
        }
    }

    /* 2. Resolve accessibility target ratio & opacity floor */
    uint16_t target = (g->flags & KIRA_GG_FLAG_INCREASE_CONTRAST)
                    ? KIRA_GG_RATIO_TEXT_AAA_X100
                    : ((g->flags & KIRA_GG_FLAG_LARGE_TEXT)
                       ? KIRA_GG_RATIO_UI_AA_X100
                       : KIRA_GG_RATIO_TEXT_AA_X100);
    uint8_t base_a  = (uint8_t)((g->base_tint_argb >> 24) & 0xFFU);
    uint8_t floor_a = (g->slider_bias > base_a) ? g->slider_bias : base_a;
    uint32_t tint_rgb = g->base_tint_argb & 0x00FFFFFFU;

    /* 3. Exact 8-step binary search for minimum compliant alpha */
    uint8_t solved_a = floor_a;
    if ((g->flags & KIRA_GG_FLAG_REDUCE_TRANSP) != 0U) {
        solved_a = 255U;
    } else {
        uint32_t c0 = gg_blend_srgb(worst_px, tint_rgb, floor_a);
        if (!gg_meets_ratio(g->fg_luma_q16, gg_luma_q16(c0), target)) {
            uint32_t lo = floor_a, hi = 255U;
            while (lo < hi) {
                uint32_t mid = (lo + hi) >> 1;
                uint32_t cm  = gg_blend_srgb(worst_px, tint_rgb, (uint8_t)mid);
                if (gg_meets_ratio(g->fg_luma_q16, gg_luma_q16(cm), target)) {
                    hi = mid;
                } else {
                    lo = mid + 1U;
                }
            }
            solved_a = (uint8_t)hi;
        }
    }

    /* 4. Asymmetric temporal slew limiter (fast attack, smooth release) */
    uint8_t out_a = solved_a;
    if (g->frame_seq > 0U && (g->flags & KIRA_GG_FLAG_REDUCE_TRANSP) == 0U) {
        if (solved_a > g->prev_alpha) {
            uint32_t step = (uint32_t)g->prev_alpha + (uint32_t)g->attack_step;
            out_a = (step < solved_a) ? (uint8_t)step : solved_a;
        } else if (g->prev_alpha > solved_a + g->deadband) {
            uint32_t step = (g->prev_alpha > g->release_step)
                          ? (uint32_t)(g->prev_alpha - g->release_step) : 0U;
            out_a = (step > solved_a) ? (uint8_t)step : solved_a;
        } else {
            out_a = g->prev_alpha;
        }
    }

    /* 5. Commit output tint, adaptive >=3:1 rim border, and telemetry */
    uint32_t comp_px = gg_blend_srgb(worst_px, tint_rgb, out_a);
    uint16_t comp_l  = gg_luma_q16(comp_px);
    g->worst_bg_argb     = worst_px;
    g->worst_bg_luma_q16 = worst_luma;
    g->target_ratio_x100 = target;
    g->target_alpha      = solved_a;
    g->prev_alpha        = out_a;
    g->solved_tint_argb  = ((uint32_t)out_a << 24) | tint_rgb;
    g->solved_luma_q16   = comp_l;
    g->contrast_x100     = gg_contrast_x100(g->fg_luma_q16, comp_l);
    g->blur_boost        = ((uint32_t)(max_luma - min_luma) > 26214U) ? 4U : 0U;
    g->solved_border_argb = dark_glass
        ? ((g->flags & KIRA_GG_FLAG_INCREASE_CONTRAST) ? 0xFFF8FAFCU : 0xA8E2E8F0U)
        : ((g->flags & KIRA_GG_FLAG_INCREASE_CONTRAST) ? 0xFF080B10U : 0xA81E293BU);
    g->frame_seq++;
    if (out_a > base_a) g->guard_triggers++;
    if (gg_meets_ratio(g->fg_luma_q16, comp_l, target)) g->wcag_pass_frames++;
    else g->wcag_fail_frames++;
    return 0;
}
```

### Integration Hook in `ksdf_fill_rrect_glass` (2-line Call Site)
```c
/* Inside kira-compositor when rendering any guarded Liquid Glass panel: */
if (blur_radius > 0U) ksdf_blur_rect(x, y, w, h, blur_radius + guard->blur_boost);
kira_glass_guard_solve(guard, surf.pixels, surf.width, surf.height, surf.stride, x, y, w, h);
ksdf_fill_rrect_aa(x, y, w, h, r, guard->solved_tint_argb);
ksdf_draw_rrect_border_aa(x, y, w, h, r, guard->solved_border_argb);
```

---

## 5. Verification & Selftest Plan (Next Implementation Wave)

1. **Adversarial Bright Patch under Dark Glass**: White `#FFFFFF` patch (`L=65535`) under dark glass (`#14181E`, `base_alpha=120`, white text `#F8FAFC`). Verify `solved_alpha` auto-boosts so `contrast_x100 >= 450` (`>= 4.50:1`) and `guard_triggers == 1`.
2. **Clean Dark Wallpaper Passthrough**: Dark `#10141C` backdrop under dark glass (`base_alpha=120`). Verify `solved_alpha == 120` (zero unnecessary frosting, `guard_triggers == 0`).
3. **Accessibility Modes**: Verify `KIRA_GG_FLAG_REDUCE_TRANSP` locks `out_a == 255`, and `KIRA_GG_FLAG_INCREASE_CONTRAST` enforces `contrast_x100 >= 700` (`>= 7.00:1` AAA).
4. **Anti-Flicker Slew Hysteresis**: Alternate bright/dark frames; verify fast attack (`+48`/frame) and smooth release (`-6`/frame with `deadband=4`) produce zero 1-frame strobing.
5. **Compile-Time Invariants**: `_Static_assert(sizeof(kira_glass_guard_t) == 64U)`, `-mno-sse -mno-mmx` clean build, `0 B` heap, `1,024 B` BSS (`<= 8 KiB`), strictly 6 binaries.

---

# Wave 28 (Cycle 11) — Cross-OS Researcher 4 (`Q4`)
## iOS 18/19/26 Secure Enclave / App Sandbox / SpringBoard Frontier → Clean-Room Linux 6.x Pattern: `KiraLockdownWeb`

- **Date**: 2026-12-10
- **Target Repo**: `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` (KiraOS `v0.1.0-alpha`)
- **Hard Ceilings**: Strictly 6 pure-C11 binaries, `123,128 B` remaining binary headroom, zero 7th daemon, `<= 240 LOC`, `<= 8 KiB` BSS, `0 B` heap
- **Scope Exclusions (Cycles 8–10 already shipped/covered)**: BlastDoor, RunningBoard, KiraLockVault (`fscrypt` v2 eviction), PAC/BTI/ARM64 MTE probe (`L4_mte`), `mseal(2)` arena (`kira_mseal.c`), `PR_MDWE_NO_INHERIT` (`P1`).

---

## 1. 2025–2026 Live Internet Research Synthesis (iOS 18/26 Security & SpringBoard Frontier)

### 1.1 iOS 26 Memory Integrity Enforcement (MIE / EMTE)
- **Apple Security Research (Sept 9, 2025)** — [Memory Integrity Enforcement: A complete vision for memory safety in Apple devices](https://security.apple.com/blog/memory-integrity-enforcement/): Apple shipped hardware-enforced, always-on synchronous **Enhanced Memory Tagging Extension (EMTE)** paired with typed secure allocators (`xzone malloc`) across iOS 26 kernel and key userspace surfaces, plus developer opt-in via Xcode Enhanced Security.
- **8kSec Kernel Deep Dive (Jan 27, 2026)** — [Memory Integrity Enforcement (MIE) on iOS Deep Dive – Part 1](https://www.8ksec.io/mie-deep-dive-kernel/): Details A19/A19 Pro/M5 silicon extensions over baseline ARMv8.5 MTE: 4-bit granule tags (16-byte granules) inserted via `IRG`/`STG`, **synchronous** fault raising on tag mismatch (closing buffer overflows, UAF, and intra-bucket type confusion), **timing-safe tag evaluation** (preventing speculative TikTag side-channels), and frequent cryptographic reseeding of the tag PRNG.
- **ElcomSoft Analysis (Apr 29, 2026)** — [New Security Features and Low-Level Extraction of iOS 26](https://blog.elcomsoft.com/2026/04/new-and-updated-security-features-in-ios-26-and-their-forensic-implications/): Confirms MIE is hardware-exclusive to A19 / A19 Pro / M5 devices (iPhone 17 family, M5 iPads) and underpinned Germany BSI's formal certification of iOS 26 up to NATO Restricted level.
- **KiraOS Takeaway**: Commodity x86-64 4–8 GiB laptops lack ARMv9 EMTE silicon. Emulating 16-byte tag checks in software would burn 30–80% CPU and RAM and violate KiraOS's anti-bloat budget. Instead, Linux 6.x already exposes `mseal(2)` (already implemented in `src/kira_mseal.c`) and `PR_SET_MDWE` (`PR_MDWE_REFUSE_EXEC_GAIN`, already in `src/kira_run.c` for BlastDoor) — which remain **unused for Chromium PWAs** until paired with JIT-less WebContent.

### 1.2 iOS Lockdown Mode: JIT-Less WebContent & Font/Parser Hardening
- **Apple Support (Oct 15, 2025)** — [Harden your devices with Lockdown Mode](https://support.apple.com/en-in/guide/personal-safety/ipsd5baf79d0/web): Lockdown Mode disables complex web technologies — specifically JavaScriptCore JIT compilation, remote web fonts (`@font-face`), and complex media/attachment parsers — while permitting **per-site trusted exclusions** so users can whitelist a specific domain without lowering global protection.
- **iOS 26.5.2 Emergency Out-of-Band Patch (June 29, 2026)** — [Apple iPhone Security Update Fixes 25+ Bugs and WebKit Flaw](https://www.cryptus.in/hackingnews/apple-iphone-security-update-fixes-25-bugs-webkit-flaw/): Pulled forward from the iOS 26.6 beta to patch 25+ active/high-risk vulnerabilities centered on **WebKit, `libxslt`, WebRTC, and Web Extensions** where merely opening a webpage could leak clipboard secrets or corrupt memory — proving that JIT + font/XML/WebRTC parsers remain the #1 zero-click/1-click attack surface in 2026.
- **WebKit JIT-Less Trade-off** — [Apple Disables WebKit's JIT in Lockdown Mode (Daring Fireball)](https://daringfireball.net/2024/06/apple_disables_webkits_jit_in_lockdown_mode): Speedometer drops roughly two-thirds without JIT, an acceptable trade-off for high-risk browsing/banking/mail PWAs, and crucially **frees the JIT code cache** and allows kernel-enforced W^X (`PR_SET_MDWE`).

### 1.3 SpringBoard Live Activities (`ActivityKit`) & Background Assets Strict Time + Memory Quotas
- **Apple Developer Documentation (ActivityKit)** — [Displaying live data with Live Activities](https://developer.apple.com/documentation/activitykit/displaying-live-data-with-live-activities) & [iOS Code Lab (Aug 23, 2026)](https://ioscodelab.com/blog/live-activities-widgetkit-activitykit-guide-2026): Event-scoped surfaces across Lock Screen, Dynamic Island, StandBy, CarPlay, and Mac (iOS 26) enforce hard system caps: **8-hour active ceiling** (immediate Dynamic Island eviction at 8h), **+4-hour stale Lock Screen grace** (12h absolute max), **4 KiB combined static+dynamic payload ceiling** (`ActivityAttributes` + `ContentState`), and foreground-only creation unless push-initiated.
- **Apple Background Assets (iOS 26 Managed Asset Packs)** — [Background Assets Documentation](https://developer.apple.com/documentation/backgroundassets), [Ideaxecution (Nov 15, 2026)](https://www.ideaxecution.com/on-demand-resources-to-background-assets-ios/), and [Stefan Schmitt (May 20, 2026)](https://schmittsfn.com/blog/2026/background-assets-in-production): Apple deprecated On-Demand Resources (effective early 2027) in favor of OS-owned Background Assets extensions (`essential`, `prefetch`, `on-demand` manifests with `BAManifestURL` byte caps), while standard app background tasks (`beginBackgroundTask`) remain strictly bounded to ~30 seconds before suspension ([AppsOnAir, Feb 7, 2026](https://www.appsonair.com/blogs/background-execution-limits-in-ios-what-every-developer-must-know)).
- **KiraOS Takeaway**: Live Activities and Background Assets are valuable multi-device UX patterns, but on a 4–8 GiB Linux desktop with 123 KiB remaining binary headroom, a full widget-extension / asset-pack daemon is unnecessary scope creep. By contrast, **Lockdown Mode JIT-less WebContent + `PR_SET_MDWE` enforcement for `kira-run` PWAs** directly closes a live, exploitable security gap AND reduces renderer RAM on 4–8 GiB laptops.

---

## 2. Existing KiraOS Code Audit (Zero Duplication Guarantee)

Inspected directly in `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`:
- **`src/kira_pwa.c` (1,621 LOC) & `include/kira_pwa.h`**:
  - Already implements W3C manifest parsing, strict URL/origin validation (`kira_pwa_validate_url`, `kira_pwa_validate_scope_match`), isolated `--user-data-dir` containment, `kira_pwa_build_argv()` (`KIRA_PWA_ARGV_MAX = 16U`, currently emitting at most 10 args + trailing `NULL`), and Wave 21 `L6` `fscrypt` v2 probing (`kira_pwa_probe_fscrypt_v2`).
  - **Gap**: Zero Lockdown Mode profile. `kira_pwa_build_argv()` launches Chromium with full V8 JIT, WebAssembly, remote `@font-face` fonts, WebGL/3D shader compilers, SwiftShader software JIT fallback, and unproxied WebRTC UDP — making it **impossible** to apply `PR_SET_MDWE` to PWA processes without crashing V8.
- **`src/kira_run.c` (6,747 LOC)**:
  - Already implements `PR_SET_MDWE` (`PR_MDWE_REFUSE_EXEC_GAIN`, line 2212) for BlastDoor `--worker` confinement, `M4_blastdoor_prot_exec`, `M4_jetfuel_15m`, `N28 KiraJobRing` (`clone3` + `CLONE_INTO_CGROUP`), and `L4_mte` (`kira_kabi_mte_selftest`).
  - **Gap**: `PR_SET_MDWE` is confined to internal BlastDoor workers; PWA launches do not receive a coordinated JIT-less argv + inherited `PR_SET_MDWE` pre-exec gate.
- **`src/kira_seccomp.c` (1,293 LOC)**, **`src/kira_mseal.c`**, **`src/kira_kabi612.c`**:
  - Already implement seccomp-BPF compilation/verification, `io_uring` `ENOSYS` filtering, `mseal(2)` (`SYS_mseal = 462`) read-only arena sealing, and ARM64 MTE probing. **Zero** duplication needed.
- **`src/kira_notify.c` (468 LOC) & `include/kira_notify.h`**:
  - Implements a 64-slot static notification center (`kira_notify_center_t`) with priority ordering, DND, and TTL expiry. Untouched by `Q4`.

---

## 3. Clean-Room Linux 6.x Pure-C11 Design: `Q4` (`KiraLockdownWeb`)

### 3.1 Architecture & Placement
- **Target Binary**: Existing **`kira-run`** (`src/kira_pwa.c` + `include/kira_pwa.h` + 8-line pre-exec hook in `src/kira_run.c`). **Zero 7th daemon.**
- **Footprint**:
  - **Code**: `~185 LOC` pure C11 (`<= 240 LOC` cap)
  - **Static BSS**: `2,188 B` (`2.14 KiB`, `<= 8 KiB` cap)
  - **Heap**: `0 B` (zero `malloc`/`calloc`/`realloc`)
  - **ABI Impact**: Zero change to `kira_pwa_argv_t` (`KIRA_PWA_ARGV_MAX = 16U` accommodates worst-case 10 existing args + 5 Lockdown flags + 1 trailing `NULL` = 16 slots; `KIRA_PWA_ARG_BUF_MAX = 2048U` easily holds the ~168 bytes of new flags).
  - **Estimated Stripped `.text` Delta**: `~2.4 KiB` (`< 2.0%` of the `123,128 B` binary headroom).

### 3.2 Exact C11 Data Structures (`_Static_assert` Verified)

```c
#define KIRA_LOCKDOWN_MAX_EXCLUDED  16U
#define KIRA_LOCKDOWN_ORIGIN_MAX   128U

/* iOS-Lockdown-inspired web attack-surface reduction flags */
#define KIRA_LD_JITLESS            (1U << 0) /* --js-flags=--jitless,--no-expose-wasm */
#define KIRA_LD_NO_REMOTE_FONTS    (1U << 1) /* --disable-remote-fonts */
#define KIRA_LD_NO_3D_APIS         (1U << 2) /* --disable-3d-apis */
#define KIRA_LD_NO_SW_RASTER_JIT   (1U << 3) /* --disable-software-rasterizer */
#define KIRA_LD_NO_WEBRTC_UDP      (1U << 4) /* --force-webrtc-ip-handling-policy=disable_non_proxied_udp */
#define KIRA_LD_ENFORCE_MDWE       (1U << 5) /* prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, ...) */

/* All bits required before kernel PR_SET_MDWE can be safely inherited by Chromium */
#define KIRA_LD_MDWE_PREREQ_MASK   (KIRA_LD_JITLESS | KIRA_LD_NO_3D_APIS | KIRA_LD_NO_SW_RASTER_JIT)
#define KIRA_LD_DEFAULT_MASK       (KIRA_LD_JITLESS | KIRA_LD_NO_REMOTE_FONTS | \
                                    KIRA_LD_NO_3D_APIS | KIRA_LD_NO_SW_RASTER_JIT | \
                                    KIRA_LD_NO_WEBRTC_UDP | KIRA_LD_ENFORCE_MDWE)

typedef struct {
    char     origin[KIRA_LOCKDOWN_ORIGIN_MAX]; /* Canonical "https://host[:port]", NUL-terminated */
    uint32_t flags_override;                   /* 0 = full exclusion; or reduced bitmask */
    uint8_t  origin_len;                       /* Cached strlen (1..127), 0 = unused slot */
    uint8_t  active;                           /* 1 = occupied, 0 = free */
    uint16_t reserved;                         /* Explicit zero padding */
} kira_lockdown_excl_entry_t;

_Static_assert(sizeof(kira_lockdown_excl_entry_t) == 136U,
               "kira_lockdown_excl_entry_t must be exactly 136 bytes");

typedef struct {
    kira_lockdown_excl_entry_t entries[KIRA_LOCKDOWN_MAX_EXCLUDED]; /* 16 * 136 = 2176 B */
    uint32_t                   global_mask;    /* Active Lockdown bitmask when enabled */
    uint32_t                   mem_cap_mib;    /* Advisory/cgroup memory.max cap (0 = default) */
    uint8_t                    enabled;        /* 1 = Lockdown Mode active globally */
    uint8_t                    count;          /* Occupied exclusion slots (0..16) */
    uint16_t                   reserved;       /* Explicit zero padding */
} kira_lockdown_policy_t;

_Static_assert(sizeof(kira_lockdown_policy_t) == 2188U,
               "kira_lockdown_policy_t must be exactly 2188 bytes");
_Static_assert(sizeof(kira_lockdown_policy_t) <= 8192U,
               "Q4 static BSS footprint must remain <= 8 KiB");
```

### 3.3 Core Pure-C11 API Contract (`<= 185 LOC` in `src/kira_pwa.c`)
1. `void kira_pwa_lockdown_init(kira_lockdown_policy_t *pol, bool enabled, uint32_t mem_cap_mib)`
   - Zeroes `pol`, sets `global_mask = KIRA_LD_DEFAULT_MASK`, `enabled = enabled ? 1U : 0U`, `mem_cap_mib` (clamped to `[128U, 4096U]` when non-zero for 4–8 GiB laptops).
2. `int kira_pwa_lockdown_exclude_origin(kira_lockdown_policy_t *pol, const char *origin, uint32_t flags_override)`
   - Strictly validates `origin` as canonical lowercase ASCII `https://host[:port]` with **no path, no query, no fragment, no wildcards (`*`), no whitespace/control chars**, length `9..127`. Rejects `http://`, `file://`, `javascript:`, punycode-bypass spaces, and duplicates (updates existing entry in place). Fails closed with `KIRA_PWA_ERR_OVERFLOW` when all 16 slots are full.
3. `uint32_t kira_pwa_lockdown_effective_mask(const kira_lockdown_policy_t *pol, const char *start_url)`
   - If `!pol || !pol->enabled`, returns `0U`.
   - Extracts canonical `scheme://host[:port]` from `start_url` (reusing `parse_validated_url()` already in `src/kira_pwa.c` — zero duplicated parser logic!).
   - Performs exact length + lowercase byte comparison against active `entries[]`. If matched, returns `entry->flags_override`; otherwise returns `pol->global_mask` (default-locked-down).
4. `bool kira_pwa_lockdown_mdwe_safe(uint32_t effective_mask)`
   - Returns `(effective_mask & KIRA_LD_ENFORCE_MDWE) != 0U && (effective_mask & KIRA_LD_MDWE_PREREQ_MASK) == KIRA_LD_MDWE_PREREQ_MASK`.
   - Prevents self-DoS: `kira-run` only invokes `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)` (intentionally **without** `PR_MDWE_NO_INHERIT` so the browser and all forked/zygote renderers inherit W^X!) when V8 JIT, WebAssembly, 3D shader compilers, and SwiftShader software JIT are all disabled.
5. `int kira_pwa_lockdown_append_argv(uint32_t effective_mask, kira_pwa_argv_t *argv)`
   - Appends only the static constant flags enabled in `effective_mask` via existing `argv_push()`:
     - `KIRA_LD_JITLESS` → `"--js-flags=--jitless,--no-expose-wasm"`
     - `KIRA_LD_NO_REMOTE_FONTS` → `"--disable-remote-fonts"`
     - `KIRA_LD_NO_3D_APIS` → `"--disable-3d-apis"`
     - `KIRA_LD_NO_SW_RASTER_JIT` → `"--disable-software-rasterizer"`
     - `KIRA_LD_NO_WEBRTC_UDP` → `"--force-webrtc-ip-handling-policy=disable_non_proxied_udp"`
   - Returns `KIRA_PWA_OK` or `KIRA_PWA_ERR_OVERFLOW` (fail-closed if argv budget exceeded; never silently drops a security flag).
6. **Pre-Exec Hook in `src/kira_run.c` (~8 LOC)**:
   - Immediately before `execve(argv[0], argv, envp)` for a PWA child, if `kira_pwa_lockdown_mdwe_safe(eff_mask)` is true, call `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)`. On kernels `< 6.3` returning `EINVAL`, log a single structured warning and continue with the Chromium JIT-less flags active (honest degradation, never silent false claims).

---

## 4. Deep Self-Q&A (Adversarial Systems Engineering Review)

### Q1: Why NOT emulate iOS 26 MIE/EMTE in userspace on x86-64, and why pick Lockdown Mode (`KiraLockdownWeb`) over SpringBoard Live Activities or Background Assets?
**A**: iOS 26 MIE relies on A19/M5 hardware EMTE (`IRG`/`STG` instructions + dedicated tag RAM + speculative-side-channel-free silicon). On KiraOS's primary target (commodity 4–8 GiB x86-64 laptops), software memory tagging (HWASan-style) incurs 30–80% CPU/RAM overhead and breaks the `<= 4.0 MiB` / zero-bloat architecture; meanwhile Linux's real hardware-free memory integrity primitives (`mseal(2)` in `src/kira_mseal.c`, `PR_SET_MDWE` in `src/kira_run.c`, and ARM64 MTE probing in `src/kira_kabi612.c`) are **already built**. SpringBoard Live Activities and Background Assets are rich mobile UX systems that would add compositor/downloader complexity without fixing a security or RAM bottleneck. By contrast, `KiraLockdownWeb` closes the single largest unhardened attack surface left in KiraOS (Chromium PWA JIT + font/WebGL/WebRTC parsers), unlocks kernel `PR_SET_MDWE` for real PWAs, and actually **reduces** RAM consumption on 4–8 GiB machines.

### Q2: Will `PR_SET_MDWE` (`PR_MDWE_REFUSE_EXEC_GAIN`) crash Chromium even with `--js-flags=--jitless,--no-expose-wasm`? What about `dlopen()`, Mesa, and SwiftShader?
**A**: In Linux 6.3+ (`mm/mmap.c`), `PR_MDWE_REFUSE_EXEC_GAIN` blocks: (1) any `mmap()` with both `PROT_WRITE | PROT_EXEC`, (2) anonymous `mmap()` with `PROT_EXEC`, and (3) `mprotect()` adding `PROT_EXEC` to a VMA that was not already `PROT_EXEC`. Crucially, **file-backed `mmap(..., PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0)` remains permitted**, so ELF dynamic linking (`ld.so`) and `dlopen()` of shared libraries continue to work. However, Chromium's software WebGL fallback (**SwiftShader**) uses a Subzero/LLVM JIT that allocates anonymous `RW -> RX` pages and **would crash** under `PR_SET_MDWE` if WebGL were left enabled. That is why `KIRA_LD_MDWE_PREREQ_MASK` strictly gates `PR_SET_MDWE` on **all three** of `KIRA_LD_JITLESS | KIRA_LD_NO_3D_APIS | KIRA_LD_NO_SW_RASTER_JIT` — preventing self-DoS crash loops by construction.

### Q3: How does the 16-slot per-origin exclusion table prevent wildcard bypasses, port confusion, and `KIRA_PWA_ARGV_MAX` overflow?
**A**:
1. **No wildcards, no path prefixes**: Only exact canonical ASCII `https://host[:port]` origins are accepted (`https://mail.example.com` does not match `https://evil.mail.example.com` or `https://mail.example.com:8443`).
2. **Reuse of audited parser**: Origin extraction reuses `parse_validated_url()` in `src/kira_pwa.c` (which already rejects `file://`, `javascript:`, `..`, control bytes, and shell metacharacters).
3. **Exact `argv` ceiling proof**: `kira_pwa_build_argv()` emits at most 10 arguments (`browser`, `--app=`, `--user-data-dir=`, `--class=`, `--new-window`, `--enable-features=...`, `--no-first-run`, `--no-default-browser-check`, `--disable-default-apps`, `--kira-theme-color=`). Adding all 5 Lockdown flags yields `10 + 5 = 15` arguments + `1` trailing `NULL` = `16 == KIRA_PWA_ARGV_MAX`. If a future change ever exceeds `15`, `kira_pwa_lockdown_append_argv()` fails closed (`KIRA_PWA_ERR_OVERFLOW`) rather than silently dropping a hardening flag.

### Q4: What is the measured user trade-off on a 4–8 GiB laptop, and how does `Q4` fit the `123,128 B` headroom and selftest contract?
**A**: Disabling V8 JIT + WebAssembly + 3D/WebGL shader caches reduces JavaScript throughput by ~50–67% (consistent with published Lockdown Mode Speedometer data), which is imperceptible for email, banking, docs, and news PWAs while saving an estimated **40–120 MiB RAM per renderer** on 4–8 GiB laptops. Heavy interactive web apps (e.g., a local IDE or Figma) can be explicitly added to the 16-slot exclusion table without weakening other PWAs. Implementation requires `~185 LOC`, `2,188 B` static BSS, `0 B` heap, and `~2.4 KiB` stripped `.text` (`< 2.0%` of the `123,128 B` headroom), with a deterministic offline selftest (`kira_pwa_lockdown_selftest()`) covering default mask, origin exclusion matching, wildcard/HTTP rejection, MDWE prerequisite gating, and 16-slot argv boundary verification.

---

# Wave 28 (Cycle 11) — Cross-OS Research Draft Q8: Aluminium OS AI-First Shell & Agentic Privacy Frontier

- **Researcher**: Cross-OS Researcher 8 (`Q8`)
- **Date**: 2026-12-10
- **Target Baseline**: KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries, `123,128 B` size headroom, zero 7th daemon)
- **Target Binary**: `kira-ai` (zero new daemon; links directly alongside `src/kira_thermal_router.c`)
- **Proposed Pattern**: **`Q8` — `Kira-AIQuota` (Thermal-Coupled Foreground & Per-Client Token-Rate Quota Governor with Zero-Retention Provenance Verdict)**

---

## 1. Cross-OS 2025–2026 Research Synthesis (Cycles 8–10 Exclusions Respected)

*Excluded (already shipped/covered in Cycles 8–10)*: clipboard secret-redaction, clipboard action chips, diff-WAL, OS-Doctor, micmute pill.

### 1.1 Apple Intelligence — App Intents `AssistantSchema` & Foundation Models `@Generable` Schema Boundaries (2025–2026)
- **Architectural Shift**: At WWDC 2025–2026, Apple formalized the **App Intents `AssistantSchema`** domain contracts ([Apple Developer Documentation — App Intents](https://developer.apple.com/documentation/appintents), [AssistantSchema](https://developer.apple.com/documentation/appintents/assistantschema)) and the **Foundation Models framework** ([Apple Developer Documentation — Foundation Models](https://developer.apple.com/documentation/foundationmodels), [WWDC26 App Schemas](https://www.youtube.com/watch?v=mqoX8zhM8zQ)). Rather than letting an on-device ~3B-parameter model scrape UI trees or emit unconstrained free-form strings, Apple enforces a strict two-sided boundary:
  1. **Domain-scoped intent/entity contracts**: Apps expose only user-visible entities and one-action-per-intent verbs via predefined system domains, with compile-time metadata extraction and isolated CI testing ([Johnny Bytes, Aug 2026](https://www.johnnybytes.com/en/blog/app-intents-how-your-ios-app-becomes-part-of-siri-spotlight-and-apple-intelligence/)).
  2. **Guided generation (`@Generable` / `@Guide`)**: The on-device model is constrained at decode time to emit typed structures with bounded cardinality rather than unbounded prose ([Apple ML Research, June 2025](https://machinelearning.apple.com/research/apple-foundation-models-2025-updates); [Stackademic, Oct 2025](https://blog.stackademic.com/foundation-models-framework-on-ios-26-a-simple-guide-to-guided-generation-streaming-and-tool-3bdbb1374441)).
- **Takeaway for KiraOS**: Unbounded free-form token generation from an OS daemon is both a security liability and a latency/thermal hazard. Every AI request entering `kira-ai` should declare a bounded **schema class** (e.g., `INTENT_SLOT` <= 128 tokens, `WRITING_TOOL` <= 512 tokens, `SUMMARY_CARD` <= 1024 tokens, `AGENT_PLAN` <= 2048 tokens) that caps output budget *before* inference starts, independent of the raw thermal context window.

### 1.2 Android AICore — On-Device Thermal, Foreground-Only & Per-App Token-Rate Quota Governor (2025–2026)
- **Architectural Shift**: Android's **AICore** system service (managing shared on-device Gemini Nano v2/v3/v4 across Pixel 9/10/11 and Galaxy S25/S26 via ML Kit GenAI / Prompt API) demonstrated the hard operational reality of shared local SLMs on consumer hardware ([Fora Soft, Nov 2026](https://www.forasoft.com/blog/article/neural-networks-on-android-369); [Hokai, 2026](https://hokai.io/hub/models/gemini-nano); [Capawesome, Sep 2026](https://capawesome.io/blog/how-to-use-gemini-nano-in-a-capacitor-app/); [Tart Labs, Dec 2026](https://www.tartlabs.com/blog/on-device-ai-vs-cloud-ai-for-mobile-apps-when-to-run-models-locally-2027)):
  1. **Foreground-only admission**: AICore restricts on-device inference to the top foreground app, preventing background summarization loops from silently draining battery and heating the chassis.
  2. **Per-app inference & battery quota with `BUSY` + exponential backoff**: Rapid callers receive a deterministic `BUSY` quota error requiring exponential backoff rather than queuing unbounded requests into the NPU/CPU.
  3. **Thermal-coupled degradation**: Sustained on-device inference triggers thermal throttling within minutes; during gaming or high thermal load, the NPU/CPU must deprioritize background AI work and shed budget gracefully ([Devin Rosario, Feb 2026](https://devin-rosario.medium.com/implementing-on-device-slms-a-2026-guide-to-gemini-nano-911da096a471)).
- **Takeaway for KiraOS**: A shared OS AI daemon (`kira-ai`) without per-client token-rate limiting, foreground verification, and `BUSY` backoff can be trivially starved or thermally DoS'd by any single misbehaving app—even if each individual turn obeys `kira_thermal_route_turn()`.

### 1.3 Windows Click-to-Do / Recall — Zero-Retention Screen-Context Privacy & UI Provenance Lessons (2025–2026)
- **Architectural Shift**: Microsoft's 2025–2026 redesign of **Windows Recall** and **Click-to-Do** ([Microsoft Support — Privacy and control over your Recall experience](https://support.microsoft.com/en-us/windows/privacy/privacy-and-control-over-your-recall-experience); [Microsoft Support — Click to Do in Recall](https://support.microsoft.com/en-us/windows/ai/ai-features/click-to-do-in-recall-do-more-with-what-s-on-your-screen); [HP Recall Privacy Guide](https://www.hp.com/us-en/tech-takes/ai/explainer/windows-11-recall-feature-privacy-guide.html)) crystallized three hard privacy lessons for OS-native AI shells:
  1. **Opt-in & zero-retention ephemeral mode ("Click to Do Now")**: Users demanded on-screen AI actions *without* persistent screenshot timelines. Even when snapshot saving is disabled or paused, "Now" mode analyzes the current screen ephemerally and notifies the user that the snapshot is not saved.
  2. **Explicit local-vs-external egress boundary**: Local analysis stays on-device; content crosses the boundary only on explicit user action (e.g., Search the web) — and temporary staging files (`AppData\Local\Temp`) became a documented privacy surface that must be avoided in favor of zero-retention memory.
  3. **Visible provenance & state signaling**: System tray indicators and on-card notices communicate whether capture is active, paused, local-only, or zero-retention, preventing silent background surveillance or unattributed AI-generated UI.
- **Takeaway for KiraOS**: KiraOS should never persist screen-context snapshots to disk. Every admitted inference turn should emit an explicit, immutable **provenance bitmask** (`LOCAL_ONLY`, `ZERO_RETENTION`, `FOREGROUND_VERIFIED`, `SCHEMA_BOUNDED`, `THERMAL_THROTTLED`) that `kira-compositor` can render directly as a minimal provenance badge on `kira_a2ui_frame_t` cards.

---

## 2. Existing KiraOS Code Audit (Zero Duplication Check)

Inspected directly in `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`:

| Existing Module | What It Already Implements | Verified Gap (No Duplication) |
|---|---|---|
| `src/kira_a2ui.c` + `include/kira_a2ui.h` (326 + 72 LOC) | 64-slot one-shot CSPRNG nonce gate (`kira_a2ui_mint`, `kira_a2ui_consume_nonce`), constant-time nonce/action comparison, TTL expiry (`<= 300000 ms`), JSON escaping for `CARD`, `DIFF_HUNK`, `ACTION_PILL`, `DECLASS_PILL`. | No AI-origin or zero-retention provenance metadata; no quota admission check before minting frames. |
| `src/kira_ai_shell_gate.c` (321 LOC) | `mlock`/`MADV_DONTDUMP`/`explicit_bzero` clipboard secret redaction (PEM, Bearer, Luhn PAN, API prefixes, Shannon entropy >= 4.2), 4 clipboard action chips, ANSI/BiDi diff sanitization + `kira_intent_gate_verify` diff-WAL apply. | Scoped strictly to clipboard redaction and file diff-WAL; zero rate-limiting, zero foreground exclusivity, zero token accounting. |
| `src/kira_thermal_router.c` + `include/kira_thermal_router.h` (137 + 72 LOC) | 64 B seqlock SHM (`kira_thermal_shm_t`: `temp_mc`, `on_ac`, `battery_pct`, `psi_tier`, `sustain_state`), stateless per-turn tier routing (`FULL` 8192 / `BALANCED` 4096 / `EFFICIENT` 2048), blur-shedding predicate (`>= SERIOUS`). | **Completely stateless**: does not track per-client token consumption over time, does not distinguish foreground vs. background PIDs, does not enforce `BUSY` exponential backoff, and cannot stop a single client from hammering `kira-ai` at 100% duty cycle. |
| `src/kira_action_registry.c` + `include/kira_action_registry.h` (199 + 82 LOC) | 64-entry Quick-Key (`<ns>.<verb>`) registry mapping to `mcp_tool[48]`, `label[64]`, single `kira_action_param_t` enum, and `requires_confirm`. | Static action discovery table only; no per-schema token ceilings or runtime admission quotas. |

**Conclusion**: The single sharpest, zero-duplication architectural gap across all four inspected modules is a **stateful, thermal-coupled foreground & per-client token-rate quota governor** in `kira-ai` that consumes `kira_thermal_shm_t` directly, enforces Apple-style schema token ceilings, applies Android AICore-style foreground exclusivity + `BUSY` exponential backoff, and emits a Windows Click-to-Do-inspired zero-retention provenance bitmask on every admitted turn.

---

## 3. Deep Self-Q&A (Tough Engineering Trade-Offs)

### Q1: Why not just extend `kira_thermal_router.c` with a global rate limit instead of a per-client PID/UID table?
**A**: A global rate limit creates a **noisy-neighbor denial-of-service vector**: one runaway background daemon (or a compromised Electron/PWA app) spamming `kira-ai` would exhaust the global bucket and starve the user's focused foreground editor or Spotlight bar. By keying a fixed 32-slot table on `(client_pid, client_uid)` obtained directly from `SO_PEERCRED` on the existing UDS socket—and comparing `client_pid == focused_pid` from `kira-compositor`—a background spammer only burns its own slot and hits exponential `BUSY` backoff, while the foreground app retains uninterrupted access to its full thermal-scaled token bucket. When all 32 slots are occupied, deterministic LRU eviction (`oldest last_seen_ns`, preferring non-foreground slots) guarantees `O(32)` worst-case lookup with `0 B` heap allocation.

### Q2: How do we couple token refill rates to `kira_thermal_shm_t` without floating-point math, lock contention, or clock wrap bugs?
**A**: Use pure `uint64_t` integer arithmetic with monotonic nanoseconds (`CLOCK_MONOTONIC`) and a single lock-free `kira_thermal_shm_read()` snapshot per admission call:
- Scale `effective_tps = (base_rate_tps * scale_pct) / 100U` using `sustain_state`:
  - `KIRA_THERMAL_NOMINAL` (`< 65°C`): `100%`
  - `KIRA_THERMAL_FAIR` (`65–78°C`): `75%`
  - `KIRA_THERMAL_SERIOUS` (`78–88°C`): `40%`
  - `KIRA_THERMAL_CRITICAL` (`>= 88°C`): `0%` (hard deny `KIRA_QUOTA_DENY_THERMAL_CRIT`, zero inference until cooled)
- Apply an additional battery-saver multiplier (`50%`) when `!on_ac && battery_pct <= KIRA_THERM_BATT_EFF_MAX_PCT` (`25%`).
- Refill calculation: `elapsed_ns = (now_ns > slot->last_refill_ns) ? (now_ns - slot->last_refill_ns) : 0ULL;`, capped at `60s` (`60000000000ULL`) before multiplying by `effective_tps` and dividing by `1000000000ULL` so `elapsed_ns * effective_tps` can never overflow `uint64_t` (max `60e9 * 10000 = 6e14 << 1.84e19`).

### Q3: How should foreground exclusivity interact with legitimate background OS tasks (e.g., passive indexing) without recreating Windows Recall's privacy backlash?
**A**: Adopt Android AICore's **foreground-first rule** combined with Windows Click-to-Do's **zero-retention default**:
1. Any non-foreground caller (`client_pid != focused_pid`) is **immediately denied** (`KIRA_QUOTA_DENY_BACKGROUND`) whenever `sustain_state >= KIRA_THERMAL_FAIR`, `!on_ac`, `psi_tier >= 1`, or the request asks for `KIRA_SCHEMA_AGENT_PLAN` (heavy multi-step reasoning).
2. Even in `NOMINAL + on_ac + psi_tier == 0`, background callers are capped to `25%` of `base_burst_tokens` and strictly forbidden from setting persistence flags—every admitted verdict carries `KIRA_PROV_ZERO_RETENTION | KIRA_PROV_LOCAL_ONLY` unless explicitly elevated through the compositor's existing `kira_a2ui` consent nonce gate.
3. On any `BUSY` or `BACKGROUND` denial, `consecutive_busy` increments (saturating at `6`), computing `retry_after_ms = min(30000U, 250U << min(consecutive_busy, 6U))` (`500 ms -> 1 s -> 2 s -> 4 s -> 8 s -> 16 s -> 30 s`) and setting `backoff_until_ns = now_ns + retry_after_ms * 1000000ULL`. Polling before `backoff_until_ns` returns immediately without refilling or resetting the backoff timer, eliminating retry storms.

### Q4: How does this enforce Apple-style structured schema boundaries without duplicating `kira_action_registry.c`?
**A**: `kira_action_registry.c` maps Quick-Keys to MCP tools (`quick_key -> mcp_tool + param_type`). `Kira-AIQuota` sits upstream of inference and classifies every turn into one of 4 closed `kira_schema_class_t` buckets with hard compile-time token ceilings:
- `KIRA_SCHEMA_INTENT_SLOT` (`128` tokens): structured command/entity extraction
- `KIRA_SCHEMA_WRITING_TOOL` (`512` tokens): rewrite/proofread/tone transforms
- `KIRA_SCHEMA_SUMMARY_CARD` (`1024` tokens): bounded A2UI card summarization
- `KIRA_SCHEMA_AGENT_PLAN` (`2048` tokens): foreground-only multi-step tool planning

If `requested_tokens == 0` or exceeds the schema ceiling, `kira_ai_quota_admit()` rejects with `KIRA_QUOTA_DENY_SCHEMA_OVERCAP` before touching any token bucket. Otherwise, `granted_tokens = min(requested_tokens, schema_cap, thermal_max_ctx)`, guaranteeing that thermal caps (`kira_thermal_route_turn`), schema caps, and per-client rate budgets compose monotonically.

---

## 4. Clean-Room Pure-C11 Design: **`Q8` (`Kira-AIQuota`)**

### 4.1 Budget & Footprint Verification
- **Target Binary**: `kira-ai` (zero 7th daemon)
- **Source Footprint**: `include/kira_ai_quota.h` (~72 LOC) + `src/kira_ai_quota.c` (~148 LOC) = **`220 LOC`** (`<= 240 LOC`)
- **Static BSS**: `sizeof(kira_ai_quota_gov_t) = 1,568 B` (`1.53 KiB`, `<= 8 KiB`)
- **Heap Usage**: **`0 B`** (zero `malloc`/`calloc`/`realloc`)
- **Estimated `.text` + `.rodata` Delta**: `~2.1 KiB` (consumes `< 1.8%` of the `123,128 B` headroom)

### 4.2 Exact C11 Header Specification (`include/kira_ai_quota.h`)

```c
#ifndef KIRA_AI_QUOTA_H
#define KIRA_AI_QUOTA_H

#include "kira_thermal_router.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_QUOTA_MAX_CLIENTS        32U
#define KIRA_QUOTA_DEFAULT_RATE_TPS   64U
#define KIRA_QUOTA_DEFAULT_BURST      1024U
#define KIRA_QUOTA_BACKOFF_BASE_MS    250U
#define KIRA_QUOTA_BACKOFF_MAX_MS     30000U
#define KIRA_QUOTA_MAX_REFILL_NS      60000000000ULL

/* Provenance bitmask for zero-retention UI badge rendering (kira-compositor) */
#define KIRA_PROV_LOCAL_ONLY          (1U << 0)
#define KIRA_PROV_ZERO_RETENTION      (1U << 1)
#define KIRA_PROV_FOREGROUND_VERIFIED (1U << 2)
#define KIRA_PROV_SCHEMA_BOUNDED      (1U << 3)
#define KIRA_PROV_THERMAL_THROTTLED   (1U << 4)

typedef enum {
    KIRA_SCHEMA_INTENT_SLOT  = 1, /* max 128 tokens  */
    KIRA_SCHEMA_WRITING_TOOL = 2, /* max 512 tokens  */
    KIRA_SCHEMA_SUMMARY_CARD = 3, /* max 1024 tokens */
    KIRA_SCHEMA_AGENT_PLAN   = 4  /* max 2048 tokens (foreground-only) */
} kira_schema_class_t;

typedef enum {
    KIRA_QUOTA_ALLOW             = 0,
    KIRA_QUOTA_DENY_BUSY         = 1,
    KIRA_QUOTA_DENY_BACKGROUND   = 2,
    KIRA_QUOTA_DENY_THERMAL_CRIT = 3,
    KIRA_QUOTA_DENY_SCHEMA_CAP   = 4,
    KIRA_QUOTA_DENY_INVALID      = 5
} kira_quota_status_t;

typedef struct {
    uint64_t last_refill_ns;
    uint64_t last_seen_ns;
    uint64_t backoff_until_ns;
    uint32_t client_pid;
    uint32_t client_uid;
    uint32_t tokens_avail;
    uint32_t burst_cap;
    uint32_t total_denied;
    uint16_t consecutive_busy;
    uint8_t  in_use;
    uint8_t  reserved;
} kira_quota_slot_t;

_Static_assert(sizeof(kira_quota_slot_t) == 48U,
               "kira_quota_slot_t must be 48 bytes");

typedef struct {
    kira_quota_slot_t slots[KIRA_QUOTA_MAX_CLIENTS];
    uint64_t global_tokens_issued;
    uint64_t global_denials;
    uint32_t base_rate_tps;
    uint32_t base_burst_tokens;
    uint32_t active_clients;
    uint32_t flags;
} kira_ai_quota_gov_t;

_Static_assert(sizeof(kira_ai_quota_gov_t) == 1568U,
               "kira_ai_quota_gov_t must be 1568 bytes");

typedef struct {
    uint32_t status;
    uint32_t granted_tokens;
    uint32_t retry_after_ms;
    uint32_t max_ctx_tokens;
    uint32_t provenance_flags;
    uint8_t  thermal_tier;
    uint8_t  sustain_state;
    uint8_t  schema_class;
    uint8_t  reserved;
} kira_quota_verdict_t;

_Static_assert(sizeof(kira_quota_verdict_t) == 24U,
               "kira_quota_verdict_t must be 24 bytes");

void kira_ai_quota_init(kira_ai_quota_gov_t *gov,
                        uint32_t base_rate_tps,
                        uint32_t base_burst_tokens);

uint32_t kira_ai_quota_schema_cap(kira_schema_class_t schema_class);

int kira_ai_quota_admit(kira_ai_quota_gov_t *gov,
                        const kira_thermal_shm_t *therm_shm,
                        uint32_t client_pid,
                        uint32_t client_uid,
                        uint32_t focused_pid,
                        kira_schema_class_t schema_class,
                        uint32_t requested_tokens,
                        uint64_t now_ns,
                        kira_quota_verdict_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AI_QUOTA_H */
```

### 4.3 Core Admission Algorithm (`src/kira_ai_quota.c` — ~148 LOC)
1. **Validate inputs**: Reject `NULL` pointers, `client_pid == 0`, or invalid `schema_class` (`kira_ai_quota_schema_cap() == 0`) with `KIRA_QUOTA_DENY_INVALID` (`-EINVAL`).
2. **Schema ceiling gate**: If `requested_tokens == 0 || requested_tokens > schema_cap`, fail fast with `KIRA_QUOTA_DENY_SCHEMA_CAP` (zero bucket mutation).
3. **Thermal snapshot**: Call `kira_thermal_shm_read(therm_shm, &snap)` (falling back to conservative `KIRA_THERMAL_FAIR`, `!on_ac`, `battery_pct = 25`, `psi_tier = 1` if `therm_shm == NULL` or seqlock torn). Call `kira_thermal_route_turn(&snap, &max_ctx)`.
4. **Critical thermal kill-switch**: If `snap.sustain_state >= KIRA_THERMAL_CRITICAL`, set `status = KIRA_QUOTA_DENY_THERMAL_CRIT`, `retry_after_ms = 5000U`, increment `gov->global_denials`, return `0`.
5. **Foreground exclusivity gate**: Let `is_fg = (focused_pid != 0U && client_pid == focused_pid)`. If `!is_fg` and (`snap.sustain_state >= KIRA_THERMAL_FAIR || !snap.on_ac || snap.psi_tier >= 1U || schema_class == KIRA_SCHEMA_AGENT_PLAN`), apply exponential backoff to the client's slot and return `KIRA_QUOTA_DENY_BACKGROUND`.
6. **Slot lookup / LRU eviction**: Scan `gov->slots[0..31]` for matching `(client_pid, client_uid)`. If absent, claim an unused slot or evict the oldest `last_seen_ns` slot (preferring non-foreground slots). Initialize `tokens_avail = effective_burst` and `last_refill_ns = now_ns`.
7. **Active backoff enforcement**: If `now_ns < slot->backoff_until_ns`, return `KIRA_QUOTA_DENY_BUSY` with `retry_after_ms = (uint32_t)((slot->backoff_until_ns - now_ns + 999999ULL) / 1000000ULL)` without modifying tokens.
8. **Thermal-scaled integer refill**: Compute `scale_pct` (`100`/`75`/`40`), halve if `!snap.on_ac && snap.battery_pct <= KIRA_THERM_BATT_EFF_MAX_PCT`, and cap background burst to `25%`. Refill `tokens_avail = min(effective_burst, tokens_avail + (min(elapsed_ns, 60s) * effective_tps) / 1e9)`.
9. **Charge or `BUSY` backoff**: Let `grant = min(requested_tokens, max_ctx)`. If `slot->tokens_avail < grant`, increment `slot->consecutive_busy` (saturating at `6`), compute `retry_after_ms = min(30000U, 250U << shift)`, set `slot->backoff_until_ns`, increment `slot->total_denied` and `gov->global_denials`, and return `KIRA_QUOTA_DENY_BUSY`.
10. **Admit & stamp provenance**: Subtract `grant` from `slot->tokens_avail`, reset `slot->consecutive_busy = 0`, increment `gov->global_tokens_issued += grant`, and populate `out->provenance_flags = KIRA_PROV_LOCAL_ONLY | KIRA_PROV_ZERO_RETENTION | KIRA_PROV_SCHEMA_BOUNDED | (is_fg ? KIRA_PROV_FOREGROUND_VERIFIED : 0U) | (scale_pct < 100U ? KIRA_PROV_THERMAL_THROTTLED : 0U)`.

---

## 5. Verification & Integration Plan (For Implementation Wave)
- **Zero-Regression Wiring**: `kira-ai` holds a single `static kira_ai_quota_gov_t g_ai_quota;` (`1,568 B` BSS) and calls `kira_ai_quota_admit()` right after `SO_PEERCRED` extraction and before invoking inference or minting a `kira_a2ui_frame_t`.
- **Unit & Adversarial QA Matrix** (8 deterministic tests):
  1. `_Static_assert` exact struct sizes (`48 B`, `1568 B`, `24 B`).
  2. Schema ceiling enforcement (`129` tokens on `INTENT_SLOT` -> `DENY_SCHEMA_CAP`).
  3. Foreground vs. background admission under `FAIR` thermal state and battery mode (`DENY_BACKGROUND` for background PID; `ALLOW` for `focused_pid`).
  4. Thermal scaling (`NOMINAL` 100% -> `FAIR` 75% -> `SERIOUS` 40% -> `CRITICAL` hard `DENY_THERMAL_CRIT`).
  5. `BUSY` exponential backoff progression (`500 ms -> 1 s -> 2 s -> ... -> 30 s`) and early-retry rejection without token refill.
  6. 33rd-client LRU eviction preferring non-foreground slots (`0 B` heap, `active_clients == 32`).
  7. Monotonic clock safety (`now_ns < last_refill_ns` and `> 60 s` jump without `uint64_t` overflow).
  8. Provenance bitmask accuracy (`LOCAL_ONLY | ZERO_RETENTION | SCHEMA_BOUNDED | FOREGROUND_VERIFIED | THERMAL_THROTTLED`).

---

# Research Wave 28 (Cycle 11) — Cross-OS Researcher 6 (Q6)
## ChromeOS Verified Boot / Crosvm / Containerized Apps Frontier → `Q6: Kira-SeccompAudit`

- **Date:** 2026-12-10
- **Target Baseline:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries, 123,128 B headroom, zero 7th daemon)
- **Scope Exclusions (Cycles 8–10 already covered):** Lacros-free PWA, CoD, `pcrlock`, KiraWash, FEC.
- **Primary Deliverable:** One clean-room Linux-6.x-native pure-C11 pattern **`Q6`** (`kira_seccomp_audit`) for `kira-init` (`<= 240 LOC`, `5,184 B` BSS `<= 8 KiB`, `0 B` heap, zero 7th daemon).

---

## 1. Live Web Research & ChromeOS 2025–2026 Frontier Delta

### 1.1 ChromeOS `vboot` A/B Firmware-Slot & `tpm_rollback` Monotonic Counter
- **Upstream Architecture:** ChromeOS `vboot_reference` stores firmware and kernel anti-rollback state in dedicated TPM NV indices—`secdata_firmware` (`0x1007`) and `secdata_kernel` (`0x1008`), with the TPM 2.0 `v1` `secdata_kernel` layout gated by firmware version checks in [`vboot_reference/utility/chromeos-tpm-recovery`](https://chromium.googlesource.com/chromiumos/platform/vboot_reference/+/master/utility/chromeos-tpm-recovery)—paired with A/B firmware/kernel slot try-counters and recovery fallbacks.
- **Existing KiraOS Coverage (Inspected — DO NOT DUPLICATE):**
  - `src/kira_tpm2.c` & `include/kira_tpm2.h` **already ship** `RFC-W26-T1 (Q5): ChromeOS-Style TPM2 NV Anti-Rollback Floor & WriteLock`, including `KIRA_TPM2_NV_ANTIRB_IDX` (`0x01400401u`), `TPM2_CC_NV_READ` (`0x14E`), `TPM2_CC_NV_WRITE` (`0x137`), `TPM2_CC_NV_WRITELOCK` (`0x138`), 16+16-bit packed kernel/package floor (`KIRA_RB_PACK`), `kira_tpm2_nv_read_floor()`, and `kira_tpm2_nv_promote_and_lock()`.
  - `src/kira_ota.c` & `include/kira_ota.h` **already ship** CRC32-protected A/B slot state (`SLOT_A`/`SLOT_B`), `priority`, `tries_remaining`, `successful_boot`, `min_security_epoch`, `kira_ota_check_nv_floor()`, and `kira_ota_anti_rollback_status()`.
- **Verdict:** **Already ~95% covered.** Re-implementing A/B slot switching or TPM2 NV rollback floors would violate DRY and waste binary headroom.

### 1.2 ChromeOS `crosvm` & Scaled DLC (`dlcservice` + `imageloader`) `dm-verity` Runtime Integrity
- **Upstream Architecture:** ChromeOS Scaled DLCs separate lifecycle management (`dlcservice` + LVM/compressed archives + post-powerwash integrity verification) from secure runtime mounting (`imageloader.cc` configuring kernel `dm-verity` Merkle trees over read-only images), enabling dynamic OS extensions and AI/ML payloads without bloating rootfs ([Extending rootfs space on ChromeOS using DLC](https://chromeos.dev/en/posts/extending-rootfs-space-on-chromeos-using-dlc)). By 2026, read-only `dm-verity` block-level roots with signed root hashes are standard across immutable Linux systems ([dm-verity and dm-integrity, April 2026](https://www.systemshardening.com/articles/linux/dm-verity/)), while `crosvm` (`0.1.0~git20261117`, BSD-3-Clause) continues to anchor microVM isolation boundaries ([SSTIC 2024 microVM boundary analysis](https://actes.sstic.org/SSTIC24/sstic-2024-actes.pdf)).
- **Existing KiraOS Coverage (Inspected — DO NOT DUPLICATE):**
  - `src/kira_dlc.c` & `include/kira_dlc.h` **already ship** `.kdlc v2` `dm-verity` descriptors (`KIRA-DLC-V2` domain-separated Ed25519 signing transcript), `kira_dlc_v2_validate_desc()` (fail-closed `KIRA_DLC_CORRUPT_EIO`), `kira_dlc_policy_check()` TOML allowlist, `kira_dlc_check_file_perms()` (anti-truncation-DoS check before `LOOP_SET_FD`), and `kira_dlc_mount_slot_t` refcounting + idle/PSI unmount predicates.
  - `src/kira_dmverity.c` **already ships** full SHA-256 Merkle tree verification, and `src/kira_ctl_main.c:2324` already queries `ioctl(fd, DM_TABLE_STATUS, ...)`.
- **Verdict:** **Already ~90% covered.** No new DLC verification layer is needed in `v0.1.0-alpha`.

### 1.3 ChromeOS `minijail` Seccomp-BPF Audit & Violation Telemetry — **THE TRUE GAP**
- **Upstream Architecture:** ChromeOS enforces its "Forbidden Intersection" rule (never combining root/`CAP_SYS_ADMIN` + init namespaces + no seccomp/SELinux) via `minijail0`, pairing kernel `SECCOMP_RET_LOG` (`minijail0 -L`, Linux `>= 4.14`) with `AUDIT_SECCOMP` (`type=1326`) kernel audit records (`comm`, `exe`, `sig=31`, `syscall=<nr>`, `compat`, `ip`, `code`) to capture every offending syscall for profile-guided policy refinement and violation telemetry ([Sandboxing ChromeOS system services](https://www.chromium.org/chromium-os/developer-library/guides/development/sandboxing/), [ChromiumOS sandboxing.md](https://chromium.googlesource.com/chromiumos/docs/+/master/sandboxing.md), [google/minijail tools README](https://github.com/google/minijail/blob/main/tools/README.md)).
- **Existing KiraOS Coverage (Inspected):**
  - `src/kira_seccomp.c` & `include/kira_seccomp.h` implement cBPF compilation, static verification, software evaluation, `KIRA_SECCOMP_LOG()` (`SECCOMP_RET_LOG`), `madvise` arg filtering, and `io_uring` profile selection.
  - `src/kira_run.c` **already installs** seccomp filters with `SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG` (lines 1723, 1791) and tests `SIGSYS` kills (lines 4387, 4689).
  - **MISSING GAP (Verified via `grep` across `src/` and `include/`):** Zero `AUDIT_SECCOMP` (`type=1326`) parser, zero seccomp violation telemetry ring, zero per-service violation rate-budgeting, and zero fail-closed quarantine/circuit-breaker when a confined service repeatedly trips `SECCOMP_RET_LOG` or `SIGSYS`. Today, `SECCOMP_FILTER_FLAG_LOG` emits kernel audit records into the void, and a compromised service can crash-loop on `SIGSYS` or probe syscalls under `SECCOMP_RET_LOG` with zero structured visibility in `kira-init`.

---

## 2. Deep Self-Q&A (Engineering Trade-offs & Adversarial Edge Cases)

### Q1: Why integrate seccomp violation telemetry into `kira-init` instead of `kira-pkg` or a dedicated `auditd` daemon?
- **Answer:** KiraOS enforces a hard **6-binary ceiling** (zero 7th daemon) and `123,128 B` headroom. `kira-init` is already PID 1 and the sole service supervisor: it owns the `waitid()` child-reaper loop (receiving `CLD_KILLED` + `SIGSYS` immediately on `SECCOMP_RET_KILL_PROCESS` with zero extra syscalls) and already holds the privileges required to open `/dev/kmsg` non-blocking (`O_RDONLY | O_NONBLOCK | O_CLOEXEC`) on Linux 6.x to harvest `audit: type=1326` (`AUDIT_SECCOMP`) records emitted by `SECCOMP_FILTER_FLAG_LOG`. `kira-pkg` is short-lived and unprivileged during normal runtime, so placing persistent telemetry in `kira-init` avoids both a 7th daemon and IPC races.

### Q2: How do we prevent a hostile confined process from flooding `/dev/kmsg` or `SIGSYS` to overflow `kira-init` memory or evict real alerts?
- **Answer:** Three layered defenses with **0 B heap**:
  1. **Fixed-size power-of-two ring (`64` slots × `64 B` = `4,096 B` BSS):** Oldest entries overwrite cleanly via `head & 63u`; `total_dropped` tracks ring wraps without ever allocating or blocking PID 1.
  2. **Per-service 100 ms deduplication + 60 s sliding-window budget (`32` service slots × `32 B` = `1,024 B` BSS):** Identical `(svc_slot, syscall_nr)` bursts within `100 ms` increment the service counter and set `KIRA_SAUDIT_F_DEDUPED` instead of consuming new ring slots.
  3. **Fail-closed circuit-breaker (`max_viol_per_window = 5`):** Once a service exceeds 5 seccomp violations inside its 60 s window, `svcs[slot].quarantined` latches to `1` (`total_quarantines++`) and `kira-init` refuses automatic respawn until an operator clears quarantine via `kira-ctl`, stopping both `SIGSYS` crash-loop DoS and `SECCOMP_RET_LOG` syscall-probing loops.

### Q3: Why parse Linux `type=1326` (`AUDIT_SECCOMP`) lines with a bounded pure-C11 scanner instead of `netlink` (`NETLINK_AUDIT`) or `sscanf`?
- **Answer:** `NETLINK_AUDIT` requires claiming the global `audit_pid` singleton (which conflicts if an operator attaches external audit tooling) and adds ~150+ LOC of netlink framing/ACK boilerplate. Reading kernel-emitted `type=1326` lines from `/dev/kmsg` (or passing synthetic lines directly in unit tests) is completely passive, non-blocking, and works identically on minimal initramfs/QEMU kernels without `auditd`. A hand-written O(n) key-value scanner avoids `sscanf` format-string hazards, handles untrusted/truncated `comm="..."` strings safely (stripping control chars, NUL-terminating at `sizeof(comm)-1`), and runs in deterministic bounded time (`<= 512 B` line cap).

### Q4: How does `Q6` compose with existing `kira_seccomp.c` and `kira_run.c` without duplicating syscall tables or breaking existing tests?
- **Answer:** `kira_seccomp.c` already exports `kira_seccomp_syscall_name_x86_64(int32_t nr)`. `Q6` stores raw `syscall_nr` (`int32_t`) and `arch` (`uint32_t`) in the 64 B event struct and calls `kira_seccomp_syscall_name_x86_64()` only when formatting operator summaries—zero duplicated syscall tables. And because `kira_run.c` already passes `SECCOMP_FILTER_FLAG_LOG`, `Q6` immediately turns existing kernel audit emissions into structured telemetry and breaker enforcement with zero changes to cBPF compilation.

---

## 3. Clean-Room Linux-6.x Pure-C11 Design: **`Q6` (`kira_seccomp_audit`)**

- **Target Binary:** `kira-init` (new module `include/kira_seccomp_audit.h` + `src/kira_seccomp_audit.c` linked into `kira-init`)
- **Budgets:** `~210 LOC` (`<= 240 LOC`), `5,184 B` BSS (`<= 8 KiB`), `0 B` heap, `~2.4 KiB` `.text` (well within `123,128 B` headroom), zero 7th daemon.

### 3.1 Exact C11 Structs & `_Static_assert` Contracts

```c
#ifndef KIRA_SECCOMP_AUDIT_H
#define KIRA_SECCOMP_AUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_SAUDIT_MAGIC           0x4B534136u /* "KSA6" */
#define KIRA_SAUDIT_RING_CAP        64u
#define KIRA_SAUDIT_MAX_SVCS        32u
#define KIRA_SAUDIT_COMM_LEN        20u
#define KIRA_SAUDIT_DEDUP_NS        100000000ULL /* 100 ms */
#define KIRA_SAUDIT_DEFAULT_WIN_SEC 60u
#define KIRA_SAUDIT_DEFAULT_MAX_VIOL 5u
#define KIRA_SAUDIT_SVC_UNMATCHED   0xFFFFu

/* Event flags */
#define KIRA_SAUDIT_F_FROM_AUDIT      (1u << 0) /* Parsed from AUDIT_SECCOMP type=1326 */
#define KIRA_SAUDIT_F_FROM_SIGSYS     (1u << 1) /* Reaped via waitid() CLD_KILLED/SIGSYS */
#define KIRA_SAUDIT_F_BREAKER_TRIPPED (1u << 2) /* Event latched service quarantine */
#define KIRA_SAUDIT_F_DEDUPED         (1u << 3) /* Burst-collapsed within 100 ms */

typedef struct {
    uint64_t ts_mono_ns;                    /* 0..7   */
    uint64_t ip;                            /* 8..15  */
    uint32_t pid;                           /* 16..19 */
    uint32_t uid;                           /* 20..23 */
    uint32_t arch;                          /* 24..27 */
    uint32_t seccomp_code;                  /* 28..31 */
    int32_t  syscall_nr;                    /* 32..35 */
    uint16_t sig;                           /* 36..37 */
    uint16_t svc_slot;                      /* 38..39 */
    uint32_t flags;                         /* 40..43 */
    char     comm[KIRA_SAUDIT_COMM_LEN];    /* 44..63 */
} kira_seccomp_viol_event_t;

typedef struct {
    uint64_t window_start_ns;               /* 0..7   */
    uint64_t last_seen_ns;                  /* 8..15  */
    uint32_t total_violations;              /* 16..19 */
    uint32_t window_violations;             /* 20..23 */
    int32_t  last_syscall_nr;               /* 24..27 */
    uint16_t svc_slot;                      /* 28..29 */
    uint8_t  quarantined;                   /* 30     */
    uint8_t  reserved;                      /* 31     */
} kira_seccomp_svc_budget_t;

typedef struct {
    uint64_t total_ingested;                /* 0..7   */
    uint64_t total_dropped;                 /* 8..15  */
    uint64_t total_parse_errors;            /* 16..23 */
    uint64_t total_quarantines;             /* 24..31 */
    uint32_t head;                          /* 32..35 */
    uint32_t count;                         /* 36..39 */
    uint32_t window_sec;                    /* 40..43 */
    uint32_t max_viol_per_window;           /* 44..47 */
    uint32_t magic;                         /* 48..51 */
    uint32_t reserved[3];                   /* 52..63 */
    kira_seccomp_viol_event_t events[KIRA_SAUDIT_RING_CAP]; /* 64..4159  (4096 B) */
    kira_seccomp_svc_budget_t svcs[KIRA_SAUDIT_MAX_SVCS];   /* 4160..5183 (1024 B) */
} kira_seccomp_audit_ring_t;

_Static_assert(sizeof(kira_seccomp_viol_event_t) == 64u,
               "kira_seccomp_viol_event_t must be 64 B (1 cache line)");
_Static_assert(sizeof(kira_seccomp_svc_budget_t) == 32u,
               "kira_seccomp_svc_budget_t must be 32 B");
_Static_assert(sizeof(kira_seccomp_audit_ring_t) == 5184u,
               "kira_seccomp_audit_ring_t must be 5184 B (<= 8 KiB BSS)");
_Static_assert((KIRA_SAUDIT_RING_CAP & (KIRA_SAUDIT_RING_CAP - 1u)) == 0u,
               "KIRA_SAUDIT_RING_CAP must be power of two");

void kira_seccomp_audit_init(kira_seccomp_audit_ring_t *ring,
                             uint32_t window_sec,
                             uint32_t max_viol_per_window);

/* Parse a Linux kernel AUDIT_SECCOMP (type=1326) line into *out (0 on ok, -EINVAL/-ENOENT). */
int  kira_seccomp_audit_parse_line(const char *line,
                                   size_t line_len,
                                   uint64_t now_mono_ns,
                                   kira_seccomp_viol_event_t *out);

/* Record a violation (from AUDIT_SECCOMP or waitid SIGSYS); returns 1 if breaker tripped, 0 ok, <0 err. */
int  kira_seccomp_audit_record(kira_seccomp_audit_ring_t *ring,
                               const kira_seccomp_viol_event_t *ev);

bool kira_seccomp_audit_is_quarantined(const kira_seccomp_audit_ring_t *ring,
                                       uint16_t svc_slot);

int  kira_seccomp_audit_clear_quarantine(kira_seccomp_audit_ring_t *ring,
                                         uint16_t svc_slot);

#endif /* KIRA_SECCOMP_AUDIT_H */
```

### 3.2 Core Algorithm & Bounded Implementation Outline (`<= 210 LOC`)
1. **`kira_seccomp_audit_parse_line()` (~85 LOC):**
   - Rejects `NULL`, `line_len == 0`, or `line_len > 512u`.
   - Scans for `type=1326` (Linux `AUDIT_SECCOMP`); returns `-ENOENT` for non-seccomp kmsg lines (fast-path ignore).
   - Extracts decimal `pid=`, `uid=`, `sig=`, `syscall=` and hex `arch=`, `ip=`, `code=` using overflow-checked manual integer parsing (zero `strtoul` locale overhead, zero `sscanf`).
   - Extracts `comm="..."`, sanitizing any byte `< 0x20` or `>= 0x7F` to `'?'` and NUL-terminating within `KIRA_SAUDIT_COMM_LEN`.
   - Sets `flags = KIRA_SAUDIT_F_FROM_AUDIT`, `svc_slot = KIRA_SAUDIT_SVC_UNMATCHED` (resolved by `kira-init` from its PID->service table before calling `record`).
2. **`kira_seccomp_audit_record()` (~70 LOC):**
   - Validates `ring->magic == KIRA_SAUDIT_MAGIC`.
   - If `ev->svc_slot < KIRA_SAUDIT_MAX_SVCS`:
     - Resets `window_start_ns` / `window_violations` if `ev->ts_mono_ns - b->window_start_ns >= (uint64_t)ring->window_sec * 1000000000ULL`.
     - Increments `b->total_violations` and `b->window_violations`.
     - Checks dedup: if `b->last_syscall_nr == ev->syscall_nr && (ev->ts_mono_ns - b->last_seen_ns) < KIRA_SAUDIT_DEDUP_NS`, skips ring insertion and updates `b->last_seen_ns` (still enforces breaker threshold).
     - If `!b->quarantined && b->window_violations >= ring->max_viol_per_window`: latches `b->quarantined = 1`, increments `ring->total_quarantines`, sets `KIRA_SAUDIT_F_BREAKER_TRIPPED`, and returns `1`.
   - Inserts into `ring->events[ring->head & (KIRA_SAUDIT_RING_CAP - 1u)]`, incrementing `head`, saturating `count` at `64u` (incrementing `total_dropped` on wrap), and incrementing `total_ingested`.
3. **`kira-init` Integration Hook (~35 LOC):**
   - In `kira-init`'s child reaper: on `WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS`, construct a `KIRA_SAUDIT_F_FROM_SIGSYS` event and call `kira_seccomp_audit_record()`; if quarantined, transition service state to `KIRA_SVC_QUARANTINED` (blocking auto-restart).
   - In `kira-init`'s epoll loop: register non-blocking `/dev/kmsg` fd (if accessible) and drain up to 16 lines per tick into `kira_seccomp_audit_parse_line()` -> `kira_seccomp_audit_record()`.

---

## 4. Verification & Acceptance Criteria (for Implementation Wave)
1. **Compile-time invariants:** All 4 `_Static_assert` checks pass under `-std=c11 -Wall -Wextra -Werror`.
2. **Parser fuzz/unit vectors:** Valid `type=1326` line (x86_64 `syscall=130`, `sig=31`, `code=0x7ffc0000`, `comm="kira-worker"`) parses cleanly; non-1326 kmsg lines return `-ENOENT`; control characters in `comm` are sanitized; integer overflow/truncation returns `-EINVAL`.
3. **Breaker & dedup vectors:** 10 identical violations within 50 ms collapse into 1 ring slot while still tripping quarantine at violation #5 (`rc == 1`, `is_quarantined() == true`); `clear_quarantine()` resets window cleanly; 70 distinct events wrap the 64-slot ring with `total_dropped == 6`.
4. **Zero-heap & binary budget:** Zero `malloc`/`calloc`/`realloc`/`free` symbols in `kira_seccomp_audit.o`; BSS `<= 5,184 B`; total 6-binary image stays well under `123,128 B` headroom.
