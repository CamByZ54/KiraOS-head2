# Subsystem 20: The Great Ring-3 to Ring-0 GUI Pivot — NT 3.5 CSRSS USER/GDI -> NT 5.x `win32k.sys` -> KiraOS Ring-3 Wayland/DRM/Vulkan
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room structural evolution study of Win32 `USER`, `GDI`, `BASE`, `ntuser`, `ntgdi`, and `CSRSS` directory topologies across `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip`, cross-referenced against KiraOS `v0.1.0-alpha`'s Ring-3 compositor and graphics stack (`src/kira_compositor.c`, `include/kira_drm.h`, `include/kira_drm_atomic.h`, `include/kira_drm_atomic_ioctl.h`, `include/kira_dmabuf.h`, `include/kira_wayland_proto.h`, `include/kira_wayland_shm.h`, `include/kira_wayland_dmabuf.h`, `include/kira_wayland_xdg.h`, `include/kira_wayland_layer.h`, `include/kira_wayland_seat.h`, `include/kira_wayland_frac.h`, `include/kira_vk.h`, `include/kira_vk_sync2.h`, `include/kira_vulkan_pipeline.h`, `include/kira_edid_hdr.h`, `include/kira_hdr_tonemap.h`, `include/kira_wine.h`, `include/kira_dxvk.h`, `include/kira_steam_compat.h`, `include/kira_seccomp.h`).
- **Clean-Room Compliance:** Zero archives extracted to disk; inspected exclusively via Python `zipfile` directory listings. Zero proprietary code, comments, or struct definitions are reproduced; analysis is strictly limited to high-level directory layout, privilege boundaries, IPC/buffer mechanics, and Linux-native engineering trade-offs.

## 1. Archive Topology Evidence: Watching the GUI Cross the Privilege Boundary

Inspecting directory trees directly inside the three historical ZIP archives reveals the exact structural footprint of the Ring-3 -> Ring-0 migration and its earliest partial reversal:

| Subsystem | NT 3.5 (`windows_nt_3_5_source_code-master.zip`) | Win2K (`win2k-master.zip`) | NT 5.1 / XP SP1 (`nt5src-master.zip`) |
|---|---|---|---|
| **CSRSS Runtime** | `PRIVATE/CSR/SERVER/` (29), `INC/` (1) — hosts full USER/GDI server | Minimal CSR glue; GUI evacuated from CSRSS | `Source/XPSP1/NT/base/subsys/csr/` (24: `server/` 17, `csrss/` 5) |
| **USER (Windowing)** | `PRIVATE/WINDOWS/USER/` (832: `SERVER/` 287, `CLIENT/` 75, `KBDLYOUT/` 264; **no `kernel/`**) | `private/ntos/w32/ntuser/` (1,319: **`kernel/` 153**, `client/` 203, `server/` 45, `kdexts/` 69) | `windows/core/ntuser/` (2,165: **`kernel/` 151**, `client/` 175, `server/` 29, `kbd/` 1,545, `kdexts/` 37) |
| **GDI (Graphics)** | `PRIVATE/WINDOWS/GDI/` (11,429: `GRE/` 248, `DISPLAYS/` 593, `PRINTERS/` 8,437, `FONDRV/` 147, `OPENGL/` 1,044) | `private/ntos/w32/ntgdi/` (451: `icm/` 446, `doc/` 4 — relocated inside `ntos/`) | `windows/core/ntgdi/` (2,583: `gre/` 272, **`fondrv/` 315**, `fonts/` 608, `icm/` 549, `halftone/` 94, **`umpdproxy/` 4**) |
| **Kernel Dispatch** | None (Ring-0 limited to video miniport drivers) | `private/ntos/w32/` (`win32k.sys` inside NT kernel tree) | `windows/core/kmode/` (49: `services.tab`, `w32init.c`, `win32k.src`) + `dxkernel/` (50) |
| **Win32 BASE** | `PRIVATE/WINDOWS/BASE/` (152: `CLIENT/` 103, `ADVAPI/` 20, `SERVER/` 15) | `private/windows/base/` (329: `client/` 147, `ntcrypto/` 131, `advapi/` 50) | `base/win32/` (2,555: `client/` 196, `server/` 18, `fusion/` 1,252, `winnls/` 1,010) |

Key structural takeaways from the directory evolution:
- **NT 3.5 -> Win2K:** `USER/SERVER` (287) and `GDI/GRE` (248) disappear from `PRIVATE/WINDOWS/` and re-emerge inside the kernel tree under `private/ntos/w32/` with brand-new `kernel/` and `kdexts/` (kernel-debugger extension) directories, while `USER/SERVER` shrinks from 287 entries to a 45-entry stub.
- **Win2K -> NT 5.1:** `windows/core/kmode/` formalizes the `win32k.sys` shadow syscall table (`services.tab`) and pulls DirectDraw/D3D hooks (`dxkernel/`) into Ring 0, while `ntgdi/umpdproxy/` signals the first defensive retreat of printer drivers back to Ring 3 after NT 4.0 kernel crashes.
- **Invariant User-Mode Core:** `BASE` (`kernel32`/`advapi`/`fusion`/`winnls`) never moved into Ring 0; only the latency-sensitive graphics and windowing servers crossed the boundary.

## 2. Three-Era GUI Architecture Evolution

| Dimension | NT 3.5 Ring-3 CSRSS (`USER`/`GDI`) | NT 4 / Win2K / NT 5.x Ring-0 (`win32k.sys`) | KiraOS `v0.1.0-alpha` Ring-3 Wayland + DRM/KMS + Vulkan |
|---|---|---|---|
| **Privilege Domain** | Ring-3 `csrss.exe` server; Ring-0 video miniports only | Ring-0 `win32k.sys` shadow SSDT (`NtUser*`/`NtGdi*`, `0x1000+`) | Ring-3 `kira-compositor` + `kira-shell`; minimal Ring-0 DRM/KMS + GPU driver |
| **Client-to-Server Transport** | Synchronous LPC (`CsrClientCallServer`) + shared section + GDI batching | Direct `INT 2E`/`SYSENTER` trap into `win32k.sys` + shared handle table | Async Unix socket Wayland wire (`kira_wayland_proto.h`) + `memfd` SHM + `SCM_RIGHTS` DMA-BUF FDs |
| **Rendering & Pixel Path** | CPU immediate-mode GDI calls marshaled across process boundary | CPU immediate-mode `ntgdi/gre` + `dxkernel` in Ring 0; user-mode callbacks | Client-side Vulkan rendering (`kira_vk.h`) + zero-copy DMA-BUF (`kira_dmabuf.h`) + DRM Atomic (`kira_drm_atomic.h`) |
| **IPC Frequency per Frame** | Hundreds to thousands of fine-grained draw/query RPCs per repaint | Hundreds of direct syscalls per repaint (no `CR3` swap) | **1** async `wl_surface.commit` + FD/fence handoff per 60–240 Hz frame |
| **Font / Input / Driver Parsing** | Ring-3 `FONDRV`/`DISPLAYS`/`PRINTERS` inside `csrss.exe` | Ring-0 `ntgdi/fondrv` (TrueType/OpenType/Type1) + `ntuser/kernel` hooks | Ring-3 per-app font rasterization + `kira_wayland_seat.h` input, sandboxed via `kira_seccomp.h` |
| **Failure Blast Radius** | `csrss.exe` crash fatal to session, but display/font bugs isolated from kernel pool | Single UAF/integer overflow in `ntuser`/`ntgdi`/`fondrv` = instant Ring-0 LPE or BSOD | Client crash kills only client; compositor crash restarts user-space session with zero kernel panic |
| **Synchronization Model** | Synchronous server-thread rendezvous per unbatched RPC | Global `USER` critical section + `KeUserModeCallback` re-entrancy hazards | Explicit Vulkan timeline/syncobj fences (`kira_vk_sync2.h`) + atomic KMS page-flip commits |
| **HDR & Scaling Model** | None (integer pixel coords, 8-bit palettized/RGB) | CPU-side `ntgdi/icm` color profiles; integer DPI | GPU HDR10/PQ tone-mapping (`kira_edid_hdr.h`, `kira_hdr_tonemap.h`) + fractional scaling (`kira_wayland_frac.h`) |

## 3. Deep Adversarial Self-Q&A

### Q1: Why did NT 3.5's clean Ring-3 USER/GDI architecture suffer crippling LPC context-switch latency?

**Immediate-Mode Fine-Grained RPC vs. 1994 Microarchitecture:**
- NT 3.5 inherited the Win16/Win32 **immediate-mode** API contract (`LineTo`, `BitBlt`, `TextOut`, `GetWindowRect`, `SendMessage`, `PeekMessage`), where a single UI repaint issued hundreds to thousands of tiny synchronous calls per frame.
- Even though `GDI/CLIENT` batched void drawing commands into a shared memory section to amortize IPC, every state-returning query, synchronous `SendMessage`, or batch flush forced a full **client -> kernel (LPC) -> `csrss.exe` -> kernel -> video miniport -> `csrss.exe` -> client** round-trip.
- **Hardware Amplification:** On mid-1990s x86 CPUs (486/Pentium, no PCID/ASID TLB tagging, tiny 8–16 KB L1 caches), every `CR3` address-space switch into `csrss.exe` flushed the entire TLB and polluted L1/L2 caches, costing hundreds to thousands of cycles per unbatched transition.
- **Memory & Scheduling Tax:** Duplicated client/server shared heaps and LPC port buffers bloated per-process working sets on 16–32 MB workstations, while thread-scheduling handoffs into `csrss.exe` added jitter that caused NT 3.5 to visibly lag behind Windows 95 on window drags, scrolling, and GDI benchmarks.

### Q2: Why did moving `win32k.sys` into Ring 0 fix 1996 GDI speed yet create three decades of kernel-mode GUI CVEs?

**Why It Delivered Instant 1996 Speedups:**
- Relocating `USER/SERVER` and `GDI/GRE` into Ring-0 `win32k.sys` (`windows/core/kmode` + `ntuser/kernel` + `ntgdi/gre`) eliminated the `csrss.exe` address-space switch completely.
- Every `NtUser*`/`NtGdi*` call became a direct Ring-3 -> Ring-0 syscall through `KeServiceDescriptorTableShadow` (`services.tab`), executing on the calling thread's stack with zero `CR3` swap and direct function-pointer calls into kernel display drivers.

**Why It Created a Three-Decade Kernel CVE Factory:**
- **Complex Untrusted Parsers in Ring 0:** Pulling `ntgdi/fondrv` (315 files in NT 5.1) into kernel space meant untrusted TrueType, OpenType, Type 1, and ATM font files downloaded from the web were parsed directly in Ring 0—yielding years of zero-click kernel LPE/RCE vulnerabilities until Windows 10 finally evicted font parsing back to Ring 3 (UMFD).
- **Kernel-to-User Re-Entrancy (`KeUserModeCallback`):** Win32 window procedures (`WndProc`), global hooks, and menu notifications forced `ntuser/kernel` to *call back up into Ring 3* mid-syscall while holding kernel object references. Malicious callbacks could destroy windows, unlink menus, or free tag structures underneath the suspended kernel frame, generating an endless stream of Ring-0 Use-After-Free (UAF) and double-free exploits.
- **Shared Handle-Table & Desktop-Heap Leaks:** Exposing `USER`/`GDI` handle tables and mapped desktop heaps to user-mode read-only views leaked kernel pointer addresses that reliably defeated KASLR in local privilege-escalation chains.
- **Third-Party Driver Instability:** Moving `PRINTERS` and `DISPLAYS` into Ring 0 turned buggy OEM printer/graphics drivers into instant BSODs—forcing Microsoft to retreat incrementally via `umpdproxy` (NT 5.x) and later WDDM (Vista+), proving the 1996 Ring-0 pivot was a hardware-era tactical trade-off rather than a timeless architectural optimum.

### Q3: How do Linux DRM/KMS + DMA-BUF + `memfd` + Vulkan let KiraOS keep `kira-compositor` and `kira-shell` in Ring 3 at zero-copy speed?

**Retained Frame Buffers Eliminate Per-Draw-Call IPC:**
- NT 3.5 failed in Ring 3 because it shipped *individual draw calls* across IPC. KiraOS `v0.1.0-alpha` keeps 100% of window management, scene-graph composition, fractional scaling (`kira_wayland_frac.h`), layer-shell chrome (`kira_wayland_layer.h`), seat input (`kira_wayland_seat.h`), and HDR tone-mapping (`kira_hdr_tonemap.h`) in Ring 3 because **draw calls never cross an IPC boundary**:
  1. **Direct Client-to-GPU Submission:**
     - Applications record Vulkan/OpenGL command buffers in Ring 3 (`kira_vk.h`, `kira_vulkan_pipeline.h`) and submit directly to kernel DRM render nodes, completely bypassing `kira-compositor` during rasterization.
  2. **Zero-Copy Frame Handoff (`DMA-BUF` & `memfd`):**
     - Once a frame is complete, the client transfers a single file descriptor (`kira_dmabuf.h` / `kira_wayland_dmabuf.h` for GPU-backed buffers, or sealed `memfd` via `kira_wayland_shm.h` for CPU buffers) over an async Unix socket (`SCM_RIGHTS`). Zero pixel bytes are copied across IPC—only one message per 60–240 Hz frame.
  3. **Explicit Fence Synchronization (`kira_vk_sync2.h`):**
     - Clients attach `dma_fence`/timeline syncobjs so `kira-compositor` schedules GPU composition or hardware scanout asynchronously without blocking the CPU on synchronous server rendezvous.
  4. **Minimal Ring-0 KMS Surface (`kira_drm_atomic_ioctl.h`):**
     - The kernel enforces only memory isolation, GPU scheduling, and atomic display plane commits. Fullscreen games and video bypass compositing entirely via DRM atomic direct scanout—beating `win32k.sys` latency while keeping the kernel GUI attack surface at zero.

### Q4: What clean-room lessons apply directly to KiraOS's Wayland, HDR, and Wine/Proton GUI bridge?

- **Quarantine Legacy Win32 Semantics Inside Per-Prefix User-Space Wine:**
  - In `kira_wine.h`, `kira_dxvk.h`, and `kira_steam_compat.h`, Windows `USER32`/`GDI32` semantics (HWND hierarchies, synchronous `SendMessage`, window hooks) must stay strictly isolated inside Wine's user-mode `wineserver` + native Wayland driver (`winewayland`).
  - Only finished DXVK/VKD3D Vulkan swapchain buffers cross into `kira-compositor` as `zwp_linux_dmabuf_v1` surfaces—never add Win32-specific synchronous hooks or kernel ioctls to the compositor.
- **Surface-Granular HDR Metadata & Direct Scanout Fast Path:**
  - Rather than NT 5.x's CPU-bound `ntgdi/icm` transforms, attach parsed EDID/CTA-861 display capabilities (`kira_edid_hdr.h`) and per-surface transfer/primaries descriptors so `kira-compositor` passes fullscreen HDR10 games directly to DRM atomic plane properties (zero-copy scanout) and falls back to single-pass Vulkan tone-mapping (`kira_hdr_tonemap.h`) only when compositing mixed SDR/HDR windows.
  - Pair direct scanout with optional tearing-control / VRR (`DRM_MODE_PAGE_FLIP_ASYNC`) for AAA gaming latency without sacrificing desktop tear-free composition.
- **Defend Ring-3 SHM Paths Against `SIGBUS` & Truncation DoS:**
  - A Ring-3 compositor mapping client `memfd` buffers (`kira_wayland_shm.h`) can be crashed by a hostile client calling `ftruncate()` mid-read.
  - Require `F_SEAL_SHRINK` on accepted `memfd` FDs (or guard SHM reads with `SIGBUS` handlers + strict stride/offset overflow checks) and bound all `kira_wayland_proto.h` wire lengths.
- **Strictly Asynchronous Protocol (Zero `KeUserModeCallback` Equivalent):**
  - Keep `kira_wayland_xdg.h`, `kira_wayland_dnd_proto.h`, and `kira_wayland_screencopy.h` strictly event-driven with bounded per-client send queues so a hung or malicious client can never stall `kira-compositor` or `kira-shell`.

### Q5: What over-engineering traps must KiraOS avoid?

1. **No Kernel-Mode GUI, Font, or Window-Tree Helpers:**
   - Never move window hit-testing, software cursor blitting, font rasterization, or Win32 message routing into a Linux kernel module or eBPF display hook—hardware DRM planes + Ring-3 Vulkan already saturate 240 Hz+ displays.
2. **No Server-Side Immediate-Mode Drawing Opcodes (X11/GDI Clone):**
   - Never add line, polygon, or glyph-rendering requests to `kira_wayland_proto.h`; clients own their pixel generation and submit complete retained buffers.
3. **No Monolithic `csrss`/`win32k` Omnibus Daemon:**
   - Keep `kira-compositor` (buffer/input/KMS routing) strictly separate from `kira-shell` (panels, launcher, notifications) and `kira-wine` (Win32 prefix runtime) so a shell UI crash never tears down active GPU surfaces or games.
4. **No Unbounded Per-Client Resource Tables:**
   - NT `win32k` suffered kernel-pool exhaustion until arbitrary `10,000`-handle caps were bolted on. Enforce strict per-client quotas on Wayland object IDs, `memfd` mappings, and DMA-BUF FDs in `kira_compositor.c` + `kira_seccomp.h` from day one.
5. **No Premature Multi-Process Split Inside the Compositor Hot Path:**
   - Separating `kira-shell` from `kira-compositor` is essential, but splitting scene-graph layout and DRM atomic commit across extra IPC hops reintroduces NT 3.5-style frame-pacing jitter.

## 4. Actionable KiraOS `v0.1.0-alpha` Design Invariants

| Invariant | Target KiraOS Modules | Historical Failure Mode Prevented |
|---|---|---|
| **100% Ring-3 GUI & Font Stack** | `src/kira_compositor.c`, `kira_wayland_seat.h`, `kira_seccomp.h` | NT 5.x `ntgdi/fondrv` & `ntuser/kernel` Ring-0 LPEs / BSODs |
| **Zero-Copy DMA-BUF Direct Scanout** | `kira_dmabuf.h`, `kira_vk_sync2.h`, `kira_drm_atomic_ioctl.h` | NT 3.5 per-draw-call LPC context-switch & TLB-flush latency |
| **Sealed SHM + Per-Client Quotas** | `kira_wayland_shm.h`, `kira_wayland_proto.h`, `kira_compositor.c` | `SIGBUS` truncation DoS & `win32k` handle-table exhaustion |
| **Async-Only Surface Protocol** | `kira_wayland_xdg.h`, `kira_wayland_dnd_proto.h`, `kira_wayland_layer.h` | `KeUserModeCallback` re-entrancy UAF & wedged-client stalls |
| **Isolated User-Space Wine Bridge** | `kira_wine.h`, `kira_dxvk.h`, `kira_steam_compat.h`, `kira_hdr_tonemap.h` | Win32 HWND/GDI leakage into compositor core or kernel KMS |

## 5. Clean-Room Verification Summary

- **Archives Inspected (Read-Only via Python `zipfile`, Zero Extraction):**
  - `windows_nt_3_5_source_code-master.zip` (63,218 entries)
  - `win2k-master.zip` (27,454 entries)
  - `nt5src-master.zip` (302,535 entries)
- **Proprietary Code Reproduced:** None (0 lines).
