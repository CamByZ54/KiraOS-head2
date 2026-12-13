# Subsystem 07: Win32 / USER32 / GDI Windowing & Graphics Architecture vs Linux Wayland / DRM-KMS / Vulkan / Wine / Proton
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural synthesis of Windows NT 5.0/5.1 kernel-mode windowing and graphics (`ntuser`, `ntgdi/gre`, `dxkernel/dxg`, and `drivers/video` XPDM/WDDM-precursor layouts from `win2k-master.zip` and `nt5src-master.zip`) cross-compared against Linux Wayland, DRM/KMS atomic modesetting, DMA-BUF, Vulkan, Wine/Proton (`winewayland.drv`, DXVK, VKD3D-Proton), and KiraOS `v0.1.0-alpha` (`kira_compositor.c`, `kira_drm_atomic.c`, `kira_wayland_proto.c`, `kira_wayland_dmabuf.c`, `kira_wayland_frac.c`, `kira_wayland_seat.c`, `kira_vk_sync2.c`, `kira_dxvk.c`, `kira_wine.c`, and `shell/public/js/`).
- **Clean-Room Compliance:** Inspected archive directory layouts in-memory via Python `zipfile` (zero extraction to disk). Zero proprietary source code, zero verbatim comments, and zero private struct definitions are reproduced. Only high-level OS invariants, trade-offs, failure modes, and Linux-native engineering actions are documented.

## 1. High-Level Architectural Synthesis

### 1.1 Windows NT 5.0/5.1: Kernel-Mode `win32k`, Per-Thread Message Queues, HWND/DC/GDI & WDDM Precursors
Starting in NT 4.0 and matured across NT 5.0 (`private/ntos/w32/`) and NT 5.1 (`windows/core/`), Windows relocated the window manager and GDI out of user-mode `csrss.exe` into Ring 0 (`win32k.sys`) to eliminate LPC context-switch overhead on high-frequency GUI operations:
- **Windowing & Per-Thread Message Queues (`ntuser/kernel`, `ntuser/client`, `ntuser/server`):**
  - Every GUI thread lazily converts into a Win32 thread owning a kernel-managed message queue and a tree of `HWND` window objects scoped to a **Window Station** and **Desktop** (`desktop.c`, `createw.c`, `focusact.c`).
  - A dedicated raw input thread consumes hardware events and routes them into per-thread queues; `AttachThreadInput` can couple two threads' input states, introducing shared focus/capture dependencies.
  - Synchronous `SendMessage` blocks the caller until the target thread's `WndProc` completes; hung threads trigger kernel-synthesized ghost windows (`ghost.c`) so the user can still drag or terminate unresponsive applications.
- **GDI & Device Contexts (`ntgdi/gre`, `ntgdi/client`, `ntgdi/fondrv`, `ntgdi/icm`):**
  - Applications render through opaque Device Context (`HDC`) handles encapsulating clip regions, pens, brushes, fonts, and coordinate transforms.
  - The Graphics Rendering Engine (`gre`) dispatches drawing primitives to kernel display drivers (XPDM DDI) or falls back to CPU rasterization, while `ntgdi/client` batches small GDI calls in user space to amortize syscall transitions.
  - Font rasterizers (`fondrv`), color management (`icm`), and printer/display DDIs all execute with kernel privileges inside the session address space.
- **DirectX Kernel & WDDM Precursors (`dxkernel/dxg`, `drivers/video`, `multimedia/directx/dxg`):**
  - NT 5.1 separated DirectDraw/Direct3D kernel surface and AGP heap management into `dxg.sys` (`dxkernel/dxg`) alongside vendor display miniports (`drivers/video/ms/*`).
  - Under XPDM, however, there was no GPU preemption, no virtualized VRAM scheduler, and no desktop compositor: windowed applications painted directly into a shared primary framebuffer using clip-rect invalidation (`WM_PAINT`), while fullscreen Direct3D seized exclusive hardware control.
  - These structural limits—driver BSODs, tearing, broken Alt-Tab mode switches, and lack of multi-app GPU time-slicing—directly motivated Vista's WDDM + Desktop Window Manager (DWM).

### 1.2 Linux Wayland, DRM/KMS, DMA-BUF, Vulkan & KiraOS `v0.1.0-alpha`
Modern Linux rejects both Ring-0 window managers (`win32k`) and X11's global-coordinate network server. The Linux kernel owns **only** hardware modesetting, GPU command submission, and cross-process buffer/fence handles (DRM/KMS + DMA-BUF + `drm_syncobj`), while an unprivileged Ring-3 Wayland compositor owns window layout, input routing, and composition:
- **Live Display Path (`src/kira_compositor.c`, `src/kira_drm.c`):**
  - Implements KiraOS `v0.1.0-alpha`'s live Ring-3 DRM/KMS and `/dev/fb0` glassmorphic Silk-Aurora SDF compositor with `mmap` framebuffers, real `/dev/input/event*` (`evdev`) input handling, and live kernel telemetry.
- **DRM Atomic & Wayland Protocol Engines (`src/kira_drm_atomic.c`, `src/kira_wayland_*.c`):**
  - `src/kira_drm_atomic.c`: Pure-C11 DRM atomic state machine (4 CRTCs, 8 connectors, 16 planes, 32 FBs, `TEST_ONLY` and `NONBLOCK` commit validation, 16.16 fixed-point up to 4x scaling)—currently an in-memory QA-verified model not yet bound to live `DRM_IOCTL_MODE_ATOMIC` ioctls.
  - `src/kira_wayland_proto.c`: Binary Wayland wire framing encoder/decoder and object registry (`wl_display`, `wl_registry`, `wl_compositor`, `xdg_toplevel`).
  - `src/kira_wayland_dmabuf.c`: `zwp_linux_dmabuf_v1` v4 16-byte format-modifier table and feedback tranche negotiator (`SCANOUT` vs `RENDER`, compressed/tiled/linear tier scoring) for zero-copy direct scanout.
  - `src/kira_wayland_frac.c`: `wp_fractional_scale_v1` (1/120th integer scale arithmetic + Euclidean floor edge-snapping) and `wp_viewporter` (`24.8` `wl_fixed_t` UV crop/scale) double-buffered surface state machine.
  - `src/kira_wayland_seat.c`: `wl_seat` capability dispatch, hit-testing, keyboard/pointer focus, `zwp_pointer_constraints_v1` (`lock_pointer`, `confine_pointer`, `set_cursor_position_hint`), and relative pointer motion.
- **Vulkan Sync, Shader Cache & Wine/Proton Runtime (`src/kira_vk_sync2.c`, `src/kira_dxvk.c`, `src/kira_wine.c`, `shell/public/js/`):**
  - `src/kira_vk_sync2.c`: `VK_KHR_timeline_semaphore` strictly monotonic 64-bit timeline pool and `VK_KHR_synchronization2` render-graph dependency compiler.
  - `src/kira_dxvk.c`: Binary DXVK/VKD3D-Proton state-cache parser/builder using 20-byte SHA-1 pipeline keys and stage masks.
  - `src/kira_wine.c`: Wine prefix lifecycle, DLL override rules (`n`, `b`, `n,b`, `b,n`, `d`), and Proton/DXVK/VKD3D-Proton/`esync`/`fsync` environment provisioning.
  - `shell/public/js/wm.js` (`KiraWM`) and `shell/public/js/app_gaming.js` (`KiraGameCenter`): Chromium-hosted glass desktop shell and Proton/DXVK/Waydroid/PWA launcher UI.

### 1.3 Cross-Architecture Matrix
| Dimension | NT 5.0/5.1 (`win32k` + XPDM) | Linux Wayland + DRM/KMS + Vulkan | KiraOS `v0.1.0-alpha` Reality |
| :--- | :--- | :--- | :--- |
| **Window Manager Privilege** | Ring 0 (`win32k.sys` / `ntuser/kernel`) | Ring 3 compositor over DRM/KMS | Ring 3 (`kira_compositor.c` + `KiraWM`) |
| **Buffer Sharing & Scanout** | Shared primary FB + `HDC` clip rects | Zero-copy DMA-BUF + `zwp_linux_dmabuf_v1` | `kira_wayland_dmabuf.c` (engine); `/dev/dri` + `/dev/fb0` (live) |
| **Modesetting & Page Flip** | Kernel miniport + `dxg.sys` | Atomic KMS (`DRM_IOCTL_MODE_ATOMIC`) | `kira_drm.c` (legacy live); `kira_drm_atomic.c` (model) |
| **Synchronization** | Implicit driver sync (pre-WDDM) | Explicit `drm_syncobj` + timeline semaphores | `kira_vk_sync2.c` (render-graph/timeline engine) |
| **Scaling & DPI** | 96-DPI integer coords + bitmap virtualization | `wp_fractional_scale_v1` (1/120) + `wp_viewporter` | `kira_wayland_frac.c` (edge-snapped engine) |
| **Win32 / Direct3D Execution** | Native `user32` / `gdi32` / `d3d8` | Wine (`winewayland.drv`) + DXVK + VKD3D-Proton | `kira_wine.c` + `kira_dxvk.c` + `app_gaming.js` |

## 2. Eight Deep Self-Q&A Architectural Studies

### Q1: Why did NT 4.0/5.x move USER and GDI into Ring 0 (`win32k.sys`), what crash-isolation failure mode did it create, and why does Wayland achieve low latency in Ring 3?
- **Historical Driver:**
  - In NT 3.51, `csrss.exe` hosted USER/GDI in user space, forcing two context switches and an LPC copy on every draw primitive or window query.
  - Relocating `ntuser/kernel` and `ntgdi/gre` into `win32k.sys` turned GUI calls into direct syscalls (with client-side GDI batching), slashing latency on 1990s CPUs.
- **Failure Mode (Blast Radius):**
  - Running font parsers (`ntgdi/fondrv`), display DDIs (`drivers/video`), and complex window-hook state in Ring 0 meant a single memory-corruption bug or driver hang caused an immediate kernel BugCheck (BSOD) or local privilege escalation.
- **Why Wayland Succeeds in Ring 3:**
  - Wayland changes **IPC granularity**: clients never send per-primitive draw commands over IPC.
  - Instead, clients render complete frames into GPU-backed DMA-BUF memory (or `wl_shm` pools) and transmit a tiny asynchronous commit carrying an FD once per frame (60–240 Hz).
- **KiraOS Benefit:**
  - A Ring-3 compositor (`kira_compositor.c`) achieves zero-copy direct scanout with full process-level crash isolation—if the compositor faults, the Linux kernel stays alive and can restart the session cleanly.

### Q2: How do Win32 per-thread message queues and synchronous `SendMessage` compare to Wayland's asynchronous event dispatch and double-buffered commits?
- **Win32 Coupling & Deadlock Hazard:**
  - Every `HWND` is strictly affine to its creating thread's message queue (`GetMessage` / `DispatchMessage`).
  - Cross-thread or cross-process `SendMessage` is **synchronous**: the caller blocks until the target thread executes its `WndProc`.
  - A stalled UI loop blocks callers and forces `ntuser/kernel` (`ghost.c`) to synthesize fake "Not Responding" ghost windows so the user can still drag or close the app.
- **Wayland Asynchronous Isolation:**
  - Wayland prohibits cross-client synchronous callbacks; every protocol event and request is asynchronous.
  - All surface mutations (buffer attach, damage regions, viewport crop, opaque region) accumulate as **pending state** and atomically swap to **current state** only on `wl_surface.commit`.
- **Responsiveness Probing:**
  - A hung Wayland client cannot stall the compositor or sibling windows; the compositor continues displaying the last valid buffer and probes liveness asynchronously via `xdg_wm_base.ping` / `pong`.
- **KiraOS Alignment:**
  - `src/kira_wayland_proto.c` and `src/kira_wayland_frac.c` enforce this double-buffered commit invariant (`pending` -> `current` swap), eliminating partial-frame tearing and cross-app UI deadlocks.

### Q3: How do GDI Device Contexts (`HDC`) and NT 5.1's `dxkernel/dxg` compare to Linux DRM/KMS atomic modesetting (`kira_drm_atomic.c`) and `zwp_linux_dmabuf_v1` (`kira_wayland_dmabuf.c`)?
- **XPDM Shared-Framebuffer Friction:**
  - Under NT 5.1, GDI (`ntgdi/gre`) and DirectDraw (`dxkernel/dxg`) shared one primary scanout buffer.
  - Windowed apps clipped against overlapping `HWND` regions, while fullscreen games seized exclusive display ownership—triggering flicker, resolution-switch blackouts, and fragile Alt-Tab transitions.
- **Transactional Atomic KMS:**
  - Linux DRM/KMS atomic modesetting groups CRTC, connector, and hardware overlay-plane updates into one atomic transaction.
  - The compositor dry-runs candidate layouts with `DRM_MODE_ATOMIC_TEST_ONLY` before issuing a non-blocking flip (`DRM_MODE_ATOMIC_NONBLOCK`) synchronized to vblank (`src/kira_drm_atomic.c`).
- **Zero-Copy Direct Scanout:**
  - Using `zwp_linux_dmabuf_v1` v4 feedback tranches (`src/kira_wayland_dmabuf.c`), the compositor advertises scanout-capable FourCC formats and tiled/compressed GPU modifiers (`KIRA_WLDMA_TRANCHE_SCANOUT`) separately from GPU-composition fallbacks (`KIRA_WLDMA_TRANCHE_RENDER`).
- **Seamless Fullscreen Promotion:**
  - When a fullscreen game allocates from the scanout tranche, the compositor places its DMA-BUF directly on a KMS hardware plane—zero extra GPU copy, zero composition latency, and instant Alt-Tab demotion back to composited mode.

### Q4: Why did Win32 DPI scaling suffer from blur and 1-pixel seams, and how does `kira_wayland_frac.c` solve fractional HiDPI scaling?
- **Win32 Legacy Debt:**
  - Win32 assumed 96 DPI globally; later per-monitor DPI awareness (`DPI_AWARENESS_CONTEXT`) layered scaling atop integer `HWND` coordinates, causing blurry bitmap upscaling for unaware apps and rounding seams when sibling windows computed independent scaled extents.
- **Early Wayland Integer Limit:**
  - Original Wayland only supported integer `buffer_scale` (1x, 2x), forcing 125% or 150% displays to render at 2x and downscale—wasting 1.78x–2.56x GPU fillrate and softening crisp UI text.
- **Exact 1/120th Arithmetic in `kira_wayland_frac.c`:**
  - Implements `wp_fractional_scale_v1` in exact integer 1/120th units (`120` = 1.0x, `150` = 1.25x, `180` = 1.5x, `210` = 1.75x, `240` = 2.0x), eliminating floating-point drift between compositor and client.
- **Seam-Free Edge Snapping & `wp_viewporter`:**
  - Tiled windows transform via Euclidean floor edge snapping (`x1 = round(x * s)`, `x2 = round((x + w) * s)`, `w_phys = x2 - x1`), mathematically guaranteeing **zero 1-pixel gaps or overlaps** at any fractional scale.
  - `wp_viewporter` (`24.8` `wl_fixed_t` UV rects) maps exact physical-resolution buffers cleanly onto logical layouts without supersampling waste.

### Q5: How do tearing, VRR (Variable Refresh Rate), and explicit GPU synchronization work across `drm_syncobj`, `wp_tearing_control_v1`, and `kira_vk_sync2.c`?
- **Implicit Sync Bottlenecks:**
  - NT 5.x XPDM hid CPU/GPU/scanout sync inside kernel drivers (leading to judder until WDDM added VidSch and Flip Model).
  - Similarly, early Linux implicit DMA-BUF fences serialized unrelated Vulkan queues against compositor reads, while mandatory VSync added 1–2 frames of input latency.
- **Explicit Timeline Synchronization (`drm_syncobj`):**
  - Via `wp_linux_drm_syncobj_v1`, clients attach 64-bit timeline sync points per commit: an **acquire point** (signaled when GPU rendering completes so the compositor may sample/scan out) and a **release point** (signaled when the compositor finishes reading so the swapchain may reuse the buffer).
- **Render-Graph Barrier Scheduling (`kira_vk_sync2.c`):**
  - Models `VK_KHR_timeline_semaphore` (strictly monotonically increasing 64-bit signal values) and `VK_KHR_synchronization2` dependency compilation so graphics, async compute, and transfer queues execute concurrently without coarse `vkDeviceWaitIdle` stalls.
- **VRR & Controlled Tearing:**
  - VRR (`VRR_ENABLED` on the KMS CRTC) dynamically aligns display scanout to frame completion for zero-tear low latency.
  - When a competitive game explicitly requests tearing on a fixed-refresh panel, `wp_tearing_control_v1` permits `DRM_MODE_PAGE_FLIP_ASYNC` on fullscreen scanout planes.

### Q6: Why are input focus, raw mouse motion, and pointer lock fragile in AAA Proton games, and how do `kira_wayland_seat.c` and `winewayland.drv` handle them?
- **Win32 Input Assumptions:**
  - PC games rely on `SetCapture`, `ClipCursor` (screen-space cursor confinement), per-frame `SetCursorPos` center-warping for 3D cameras, and `WM_INPUT` Raw Input—often tangled with `AttachThreadInput`.
- **Wayland Security Invariant:**
  - Wayland deliberately forbids clients from querying global cursor coordinates or warping the pointer arbitrarily to block keyloggers and clickjacking.
  - Naive `SetCursorPos` emulation without pointer constraints hits the window edge and breaks 360-degree camera control.
- **Native Constraint & Relative Motion Protocols:**
  - `zwp_pointer_constraints_v1` (`kira_seat_lock_pointer`, `kira_seat_confine_pointer`, `kira_seat_set_cursor_position_hint` in `src/kira_wayland_seat.c`) locks or confines the cursor strictly while the game surface holds active focus, auto-releasing on Alt-Tab or surface destroy.
  - `zwp_relative_pointer_v1` (`kira_seat_pointer_motion_rel`) delivers unaccelerated `evdev` hardware deltas directly to `winewayland.drv`, which maps them straight into Win32 `WM_INPUT` Raw Mouse events—eliminating XWayland warp hacks and X11 round-trips.

### Q7: How do Wine (`kira_wine.c`), DXVK (`kira_dxvk.c`), and VKD3D-Proton translate Win32/Direct3D onto Wayland + Vulkan without a kernel Win32 subsystem?
- **Userspace ABI Translation:**
  - Rather than porting `win32k.sys` into Ring 0 (reintroducing kernel fragility and ABI maintenance debt), Wine/Proton translates Win32 strictly in user space onto native Linux primitives.
- **Windowing & Wait Primitives:**
  - `winewayland.drv` maps top-level Win32 `HWND`s directly to `xdg_toplevel` surfaces and `VK_KHR_wayland_surface`.
  - High-frequency Win32 waits (`WaitForMultipleObjects`, mutexes, events) bypass `wineserver` IPC via `esync` (`eventfd`), `fsync` (`futex_waitv`), and Linux 6.14+ `ntsync` (`/dev/ntsync`), provisioned in KiraOS by `src/kira_wine.c` (prefix health, DLL overrides `n,b`/`b,n`, Proton env).
- **Direct3D -> Vulkan 1.3 & Stutter Mitigation:**
  - DXVK translates D3D8–11 and VKD3D-Proton translates D3D12 (DXIL/DXBC, bindless descriptors, timeline semaphores) to Vulkan 1.3.
  - To prevent mid-frame SPIR-V compilation stutter, `src/kira_dxvk.c` parses and builds binary state caches keyed by 20-byte SHA-1 digests and pipeline stage masks alongside `VK_EXT_graphics_pipeline_library` (GPL).

### Q8: Why does a Chromium-based `kira-shell` (`shell/public/js/`) bridged over a native Wayland/DRM compositor (`kira_compositor.c` + `kira_wayland_*`) work well—and where must the boundary sit?
- **Why Chromium Works for the Shell:**
  - Reimplementing a modern desktop shell (complex text shaping, RTL/IME, accessibility trees, CSS grid/blur, DevTools, and multi-process PWA sandboxing) in raw C/OpenGL duplicates thousands of engineering-years.
  - Hosting `shell/public/js/wm.js` (`KiraWM`), `app_gaming.js` (`KiraGameCenter`), and `dock_topbar.js` on Chromium's Ozone-Wayland backend delivers rapid UI iteration and native PWA isolation.
- **The Non-Negotiable Architectural Boundary:**
  - Chromium (`kira-shell`) must run as a **privileged Wayland layer-shell client** (`zwlr_layer_shell_v1` via `kira_wayland_layer.c`), **never** as the display server for native or Proton apps.
- **Performance Guarantee:**
  - Native Linux apps, Waydroid containers, and AAA Proton/DXVK/VKD3D-Proton games submit DMA-BUFs directly to KiraOS's C11 Wayland/DRM compositor, achieving zero-copy direct scanout, VRR, and sub-millisecond `evdev` input latency without routing game pixels through a browser DOM.

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

### Honest `v0.1.0-alpha` Status
KiraOS `v0.1.0-alpha` currently ships a **live Ring-3 DRM/KMS + `/dev/fb0` compositor** (`kira_compositor.c`, `kira_drm.c`), the Chromium `kira-shell` UI (`shell/public/js/`), and a **QA-verified suite of pure-C11 protocol/scheduler engines** (`kira_drm_atomic.c`, `kira_wayland_proto.c`, `kira_wayland_dmabuf.c`, `kira_wayland_frac.c`, `kira_wayland_seat.c`, `kira_vk_sync2.c`, `kira_dxvk.c`, `kira_wine.c`). What is **not yet wired** in `v0.1.0-alpha` is the live `AF_UNIX` `WAYLAND_DISPLAY` socket daemon bridging those protocol engines to real `DRM_IOCTL_MODE_ATOMIC` and `drm_syncobj` kernel ioctls.

### Team 2 (Shell & Compositor) — Concrete Linux-Native Steps
1. **Wire `kira_drm_atomic.c` to Live Kernel KMS Ioctls:**
   - Build a thin ioctl backend (`kira_drm_atomic_ioctl.c`) issuing `DRM_IOCTL_MODE_ATOMIC` (`TEST_ONLY` + `NONBLOCK`), `DRM_CAP_ADDFB2_MODIFIERS`, `VRR_ENABLED`, and `DRM_MODE_PAGE_FLIP_ASYNC` so `kira_compositor.c` graduates from legacy `drmModeSetCrtc`/`/dev/fb0` to atomic direct scanout.
2. **Stand Up the Live `WAYLAND_DISPLAY` Socket Daemon:**
   - Connect `kira_wayland_proto.c`, `kira_wayland_dmabuf.c`, `kira_wayland_frac.c`, `kira_wayland_seat.c`, and `kira_wayland_layer.c` to an `epoll`-driven `AF_UNIX` `SOCK_STREAM` server (`SCM_RIGHTS` FD passing), keeping `kira-shell` anchored on `zwlr_layer_shell_v1`.
3. **Integrate Explicit Sync & Tearing Extensions:**
   - Extend `kira_wayland_dmabuf.c` + `kira_vk_sync2.c` with `wp_linux_drm_syncobj_v1` and `wp_tearing_control_v1`, passing Vulkan timeline `drm_syncobj` FDs directly into atomic plane `IN_FENCE_FD` / `OUT_FENCE_PTR` commits.

### Team 3 (Native ABI, AAA Gaming & Wine/Proton) — Concrete Linux-Native Steps
1. **Enable Native `winewayland.drv` Profile in `kira_wine.c`:**
   - Add a `KIRA_WINE_DISPLAY_WAYLAND` prefix preset that unsets `DISPLAY` (no XWayland dependency), enables `winewayland.drv`, and validates `zwp_pointer_constraints_v1` + `zwp_relative_pointer_v1` lock/focus handoff against `kira_wayland_seat.c`.
2. **Harden Sync & Shader-Cache Pre-Flight (`kira_wine.c` + `kira_dxvk.c`):**
   - Probe `/dev/ntsync` at launch (falling back to `fsync` -> `esync`) and wire `kira_dxvk.c`'s SHA-1 cache validator into `app_gaming.js` pre-launch checks to quarantine corrupt `.dxvk-cache` / `vkd3d-proton.cache` files before spawning a title.
3. **Automate Direct-Scanout & Frame-Pacing QA:**
   - Add a Team 3/QA gate verifying that fullscreen Vulkan/DXVK/VKD3D-Proton surfaces negotiate a `KIRA_WLDMA_TRANCHE_SCANOUT` modifier and bypass GPU composition whenever no `kira-shell` HUD/dock overlay intersects the output.
