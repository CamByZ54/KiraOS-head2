# RFC: Wave 45 Team 2 — Compositor & Shell Engineering Implementation (`v0.1.0-alpha`)

- **Document ID:** `RFC_WAVE45_TEAM2_COMPOSITOR_SHELL_v0.1.0-alpha`
- **Target Release:** KiraOS `v0.1.0-alpha` (Wave 45 — Team 2: Aluminium-OS / macOS-Grade Compositor & Shell)
- **Author:** Wave 45 Team 2 Subagent T2-10
- **Date:** 2026-12-12
- **Status:** Engineering Specification & Gate Contract

---

## 1. Executive Summary

Wave 45 Team 2 delivers four pure-C11 compositor subsystems, a unified zero-allocation bridge, framebuffer visual polish for Dynamic Island and Signed Distance Field (SDF) text kerning, and additive `1920x1080` HiDPI upgrades to `kira-shell`. Every native C11 component is engineered to compile cleanly under GCC 15 with strict ISO C11 and `_FORTIFY_SOURCE=3`, zero `.bss` footprint, zero heap allocations, and a minimal `DT_NEEDED` surface (`libc.so.6,libm.so.6`).

### 1.1 Pure-C11 Wave 45 Team 2 Modules

| Module ID | Component | Core Responsibility | Key Architectural Guarantees |
| :--- | :--- | :--- | :--- |
| **N185** | `Kira-WindowServerIOSurface` | Shared framebuffer and IOSurface-compatible surface registry, double/triple-buffer swapchain state, HiDPI (`2.0x`) backing scale metadata, pixel format descriptors (`BGRA8888`, `RGBA1010102`, `NV12`), and monotonic fence/generation tracking. | Bounded static-capacity surface table; deterministic O(1) acquire/commit/release; zero dynamic allocation. |
| **N184** | `Kira-CoreAudioHAL` | Deterministic CoreAudio HAL / AudioServerPlugin-compatible device, stream, and ring-buffer state engine (48 kHz / 96 kHz, Float32/Int32 PCM), monotonic sample-clock synchronization, and buffer-underrun/jitter telemetry. | Real-time safe, lock-free ring indices; zero heap allocation on audio paths; strict bounds validation on frame counts. |
| **N192** | `Kira-AluminiumContinuity` | macOS/Aluminium-OS Continuity subsystem implementing Handoff activity descriptors, Universal Clipboard slot versioning, peer discovery/proximity state, and Sidecar/Continuity Camera session lifecycles. | Fixed-size peer and session tables; monotonic epoch/nonce guards; deterministic state machine transitions. |
| **N190** | `Kira-AndroidDesktopInput` | Unified Android Desktop Mode & macOS/iOS input router supporting multi-pointer touch-to-mouse synthesis, stylus hover/pressure/tilt axes, IME composition state, and modifier remapping (`Command`/`Option` ↔ `Meta`/`Alt`). | Fixed-capacity input event ring buffer; zero-drop coalescing for high-rate pointer motion; strict coordinate clamping. |

### 1.2 Unified Bridge (`kira_w45_t2_bridge`)

`kira_w45_t2_bridge` provides a single, deterministic integration facade inside `kira-compositor` that orchestrates `N185`, `N184`, `N192`, and `N190` without exposing module-internal state layouts to the compositor core:

- **Caller-Owned State:** All bridge and module contexts live inside caller-allocated stack or static-arena structs (`0 B` `.bss`), eliminating file-scope mutable globals.
- **Lifecycle Entrypoints:** Deterministic `init`, `step`/`tick`, `selftest`, and `format_status_json` routines with explicit buffer-length bounds on every string write (`snprintf` with truncation checks).
- **Cross-Module Coherence:** Synchronizes `N185` surface frame epochs with `N184` audio clock timestamps, surfaces active `N192` Continuity activities to the Dynamic Island renderer, and routes `N190` desktop input focus transitions cleanly.

### 1.3 Framebuffer Dynamic Island & SDF Kerning Polish (`kira_w45_render_polish`)

`kira_w45_render_polish` implements pure-C11 software/framebuffer visual polish exercised directly by `kira-compositor --render-ppm`:

- **Dynamic Island Geometry & States:** Renders the top-center Dynamic Island pill using continuous squircle/rounded-rectangle SDF evaluation with anti-aliased edge coverage, smooth spring-damped width/height interpolation across compact, expanded-media (`N184`), and continuity-handoff (`N192`) states.
- **SDF Kerning & Subpixel Glyph Polish:** Evaluates signed-distance glyph fields with pairwise optical kerning tables and subpixel coverage blending, preventing clipping, baseline drift, or uneven letter spacing at `1920x1080` HiDPI resolution.
- **Deterministic Output:** Pure integer/IEEE-754 math using only `libm.so.6`, guaranteeing bit-reproducible PPM framebuffer output across CI and local verification runs.

### 1.4 Additive `1920x1080` HiDPI `kira-shell` Upgrades

The desktop shell upgrades are strictly additive and target crisp `1920x1080` HiDPI presentation without modifying or overwriting legacy Wave 1–44 shell assets:

- **`w45_continuity_glass.css`:** Adds layered translucent glassmorphism surfaces (`backdrop-filter`, specular top-edge highlights, adaptive contrast scrims), Dynamic Island pill expansion transitions, and HiDPI typography/spacing tokens calibrated for `1920x1080`.
- **`w45_continuity_hud.js`:** Non-destructive HUD controller that binds to `kira-compositor --w45-status --json` telemetry, rendering live Continuity Handoff badges (`N192`), CoreAudio HAL route/level indicators (`N184`), IOSurface compositor health (`N185`), and Android Desktop input-mode status (`N190`) with defensive DOM mounting and zero console errors.

---

## 2. Strict Engineering Invariants

All Wave 45 Team 2 native C11 code and resulting ELF artifacts must satisfy every invariant below prior to merge or release promotion.

| Invariant | Mandatory Requirement | Verification Mechanism | Failure Policy |
| :--- | :--- | :--- | :--- |
| **Language Standard** | ISO C11 (`-std=c11`) strict conformance; zero GNU extensions required in W45 modules. | Compiler invocation & header audit | Hard build failure (`-Werror`) |
| **Compiler & Hardening Flags** | GCC 15 with `-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3` | CI & local build logs; zero warnings permitted | Hard gate failure (`Check 99a`) |
| **Static Uninitialized Data (`.bss`)** | `0 B` `.bss` across Wave 45 Team 2 object files (caller-owned state structs only). | `size` / `readelf -S` section inspection on W45 `.o` and linked target | Hard gate failure (`Check 99a`) |
| **Dynamic Heap Allocation** | Zero heap allocations (`0` calls to `malloc`, `calloc`, `realloc`, `free`, `strdup`, `asprintf`). | Symbol table audit (`nm -u`) + source grep | Hard gate failure (`Check 99a`) |
| **Shared Library Dependencies (`DT_NEEDED`)** | Strictly `libc.so.6,libm.so.6` (no extra runtime shared libraries). | `readelf -d kira-compositor \| grep NEEDED` | Hard gate failure (`Check 99a`) |
| **6-Binary ELF Size Cap** | Cumulative size of the 6 core KiraOS ELF binaries `<= 4.000 MiB` (`<= 4,194,304` bytes). | `stat -c%s` sum across all 6 core ELF binaries | Hard gate failure (`Check 99a`) |
| **Zero-Overwrite Shell Hygiene** | `w45_continuity_glass.css` and `w45_continuity_hud.js` are purely additive; prior shell assets remain intact. | `git diff --stat` & asset manifest verification | Hard gate failure (`Check 99b`) |

---

## 3. Live CLI & Security Gate Contract (`Checks 99a` & `99b`)

### 3.1 `kira-compositor` Wave 45 CLI Contract

#### `kira-compositor --w45-status --json`
- **Behavior:** Initializes the `kira_w45_t2_bridge` context on the stack, collects live telemetry snapshots from `N185`, `N184`, `N192`, `N190`, and `kira_w45_render_polish`, and prints a single well-formed JSON object to `stdout`.
- **Exit Code:** `0` on success; non-zero on internal invariant violation.
- **Required Top-Level JSON Contract:**
  - `wave`: `"45"`
  - `team`: `"T2"`
  - `version`: `"v0.1.0-alpha"`
  - `modules.n185_iosurface`: surface pool capacity, active surfaces, HiDPI scale, fence epoch
  - `modules.n184_coreaudio_hal`: sample rate, frame quantum, ring-buffer health, underrun count
  - `modules.n192_continuity`: peer count, active handoff state, clipboard generation
  - `modules.n190_android_input`: pointer/stylus queue depth, active modifier profile, coalesced event count
  - `render_polish`: Dynamic Island state, SDF kerning enabled flag, target resolution (`1920x1080`)
  - `invariants`: `bss_bytes: 0`, `heap_allocs: 0`, `fortify_source: 3`

#### `kira-compositor --w45-selftest`
- **Behavior:** Executes deterministic unit and integration assertions across all four modules, the unified bridge, and the render polish pipeline:
  1. `N185`: Surface allocation up to static cap, overflow rejection, pixel-format validation, atomic fence increment, and release reuse.
  2. `N184`: Ring-buffer write/read wrap-around, sample-clock monotonicity, invalid sample-rate rejection, and underrun accounting.
  3. `N192`: Peer registration/eviction, Handoff state transitions, Universal Clipboard epoch conflict resolution, and invalid nonce rejection.
  4. `N190`: Multi-pointer coalescing, stylus pressure/tilt clamping `[0.0, 1.0]`, modifier remapping (`Command` ↔ `Meta`), and queue full handling.
  5. `kira_w45_t2_bridge` & `kira_w45_render_polish`: End-to-end bridge snapshot serialization, JSON truncation safety, Dynamic Island SDF bounds, and pairwise glyph kerning verification.
- **Exit Code:** `0` if and only if 100% of assertions pass; non-zero immediately on any failure.

#### `kira-compositor --render-ppm`
- **Behavior:** Renders a deterministic `1920x1080` framebuffer image (PPM format) exercising `kira_w45_render_polish` (Dynamic Island squircle geometry, anti-aliased edges, and SDF-kerned HUD typography) to the requested output path or `stdout`.
- **Verification Criteria:** Valid PPM header (`P6` or `P3`), exact dimensions `1920 1080`, maxval `255`, exact expected payload byte count, and non-trivial pixel variance confirming rendered Dynamic Island and glyph regions.

### 3.2 Security & Verification Gates

#### `Check 99a` — Native Build, Binary Hardening & CLI Gate
1. **Strict Compilation:** Confirms GCC 15 builds all Wave 45 Team 2 translation units with `-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3` and zero diagnostics.
2. **ELF & Memory Hygiene:** Verifies `0 B` `.bss`, `0` dynamic heap symbol imports, `DT_NEEDED` strictly equal to `libc.so.6,libm.so.6`, and total 6-binary ELF footprint `<= 4.000 MiB`.
3. **Live CLI Execution:** Runs `kira-compositor --w45-selftest` (must exit `0`), `kira-compositor --w45-status --json` (must exit `0` and parse cleanly as strict JSON matching the contract), and `kira-compositor --render-ppm` (must produce a valid `1920x1080` PPM frame).

#### `Check 99b` — `1920x1080` Headless Chromium Visual QA Gate
1. **Viewport & DPI:** Launches Headless Chromium at `1920x1080` (`--window-size=1920,1080`) loading `kira-shell` with additive `w45_continuity_glass.css` and `w45_continuity_hud.js`.
2. **Runtime Cleanliness:** Asserts zero `console.error` messages, zero uncaught `pageerror` exceptions, and zero failed local asset requests (`404`/MIME errors).
3. **Layout & Visual Integrity:** Verifies the Dynamic Island and Continuity HUD elements are mounted within viewport bounds without clipping or overlapping system chrome, glassmorphism styles are active, and captures a `1920x1080` PNG screenshot for visual inspection.

---

## 4. macOS/iOS First-Class Hard Gate Compliance (`M1`–`M6`) & Zero-Overwrite Hygiene

### 4.1 Hard Gate Compliance Matrix (`M1`–`M6`)

| Gate | Requirement Domain | Wave 45 Team 2 Implementation Mapping | Compliance Evidence |
| :--- | :--- | :--- | :--- |
| **M1** | **WindowServer & IOSurface Parity** | `N185 Kira-WindowServerIOSurface` implements IOSurface-compatible pixel formats, `2.0x` HiDPI backing metadata, and lockless fence/generation tracking. | Verified via `--w45-selftest` (`N185` suite) and `--w45-status --json`. |
| **M2** | **CoreAudio HAL Real-Time Determinism** | `N184 Kira-CoreAudioHAL` delivers zero-allocation PCM ring buffers, deterministic sample-clock synchronization, and underrun telemetry. | Verified via `--w45-selftest` (`N184` suite) and zero-heap symbol audit (`Check 99a`). |
| **M3** | **Continuity & Ecosystem Handoff** | `N192 Kira-AluminiumContinuity` + `w45_continuity_hud.js` provide Handoff activities, Universal Clipboard epochs, and live HUD indicators. | Verified via `--w45-selftest` (`N192` suite) and `Check 99b` HUD mount assertions. |
| **M4** | **Aluminium-OS / macOS Visual & Typographic Polish** | `kira_w45_render_polish` + `w45_continuity_glass.css` implement Dynamic Island squircle SDF rendering, pairwise SDF kerning, and `1920x1080` HiDPI glassmorphism. | Verified via `--render-ppm` (`Check 99a`) and `1920x1080` Headless Chromium Visual QA (`Check 99b`). |
| **M5** | **Cross-Runtime Input Cohesion (macOS/iOS + Android Desktop)** | `N190 Kira-AndroidDesktopInput` normalizes multi-pointer, stylus, IME, and `Command`/`Option` ↔ `Meta`/`Alt` shortcut routing in a bounded ring buffer. | Verified via `--w45-selftest` (`N190` suite) and bridge integration checks. |
| **M6** | **Security, Hardening & Binary Footprint** | GCC 15 `-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3`, `0 B` `.bss`, zero heap allocations, `DT_NEEDED: libc.so.6,libm.so.6`, 6-binary ELF `<= 4.000 MiB`. | Verified via automated binary/ABI checks in `Check 99a`. |

### 4.2 Zero-Overwrite Hygiene Verification

Wave 45 Team 2 enforces strict zero-overwrite hygiene across both native C11 and web-shell layers:

1. **Isolated Native Modules:** `N185`, `N184`, `N192`, `N190`, `kira_w45_t2_bridge`, and `kira_w45_render_polish` are introduced as dedicated Wave 45 source/header units; integration into `kira-compositor` is confined to minimal CLI flag dispatch (`--w45-status`, `--w45-selftest`, `--render-ppm`) without altering existing Wave 1–44 compositor code paths or breaking PID-1 headless standby behavior.
2. **Purely Additive Shell Assets:** `w45_continuity_glass.css` and `w45_continuity_hud.js` are loaded as additive modules on top of the existing `kira-shell` DOM, scoped with `w45-` class prefixes and namespaced state to prevent CSS cascade collisions or global JS symbol overwrites.
3. **Rollback Safety:** Removing the Wave 45 additive `<link>`/`<script>` hooks or omitting the `--w45-*` CLI flags leaves all prior KiraOS `v0.1.0-alpha` compositor and shell functionality completely intact.
