# Study 92 — Wave 36 Live-Internet Cross-OS Architecture Study (`N123`–`N127`)

- **Date:** 2026-12-11
- **Target Release:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries, currently `1.450 MiB` / `4.000 MiB` cap, zero 7th daemon)
- **Scope:** Fresh non-repetitive live-internet study (building on Studies 89–91) covering:
  1. **macOS / iOS (First-Class Priority):** Darwin Mach Port / XPC Bootstrap Server -> Linux `AF_UNIX`+`SCM_RIGHTS` (`N123`), Metal 3 Argument Buffers / Mesh Shaders -> Vulkan `VK_EXT_descriptor_buffer` (`N124`), and iOS SpringBoard / `UIApplicationScene` Instant Privacy Veil (`N125`).
  2. **Linux 6.12+/7.0, Wayland, Android 16 & ChromeOS/Aluminium OS:** Wayland `wp_linux_drm_syncobj_v1` Explicit Sync (`N126`), Linux 6.19/7.0 `sched_ext` (`scx_lavd`) RSS-Leak Watchdog + Android 16 QPR2 GPU IOCTL Filtering (`N127`).

---

## 1. Peer-Reward Master Scoreboard (`N123`–`N127`)

| ID | Clean-Room Module | Target Binary | Estimated Delta | Peer-Reward Score | Decision |
| :---: | :--- | :--- | ---: | :---: | :--- |
| **`N123`** | `Kira-MachBridge` (Mach Port `SEND`/`RECEIVE` + XPC Bootstrap -> `AF_UNIX` `SCM_RIGHTS`) | `kira-run`, `kira-init` | `<= 6 KiB` `.text`, `0 B` BSS | **90 / 100** | **BUILD_NOW** |
| **`N126`** | `Kira-SyncObj` (`wp_linux_drm_syncobj_v1` Explicit Timeline Sync + `CAMetalLayer` `dma-buf`) | `kira-compositor` | `<= 5 KiB` `.text`, `0 B` BSS | **89 / 100** | **BUILD_NOW** |
| **`N127`** | `Kira-ScxGuard` (`scx_lavd` RSS/Spinloop Watchdog -> `EEVDF` Fallback + GPU IOCTL Filter) | `kira-ctl`, `kira-run` | `<= 4 KiB` `.text`, `0 B` BSS | **91 / 100** | **BUILD_NOW** |
| **`N124`** | `Kira-ArgBufVK` (Metal 3 64-bit Argument Buffer -> `VK_EXT_descriptor_buffer` Spec-Const Map) | `kira-run` | `<= 5 KiB` `.text`, `0 B` BSS | **86 / 100** | **BUILD_NEXT** |
| **`N125`** | `Kira-SceneVeil` (Pre-warmed O(1) Privacy Mask on `applicationWillResignActive` / App Switcher) | `kira-compositor` | `<= 3 KiB` `.text`, `0 B` BSS | **85 / 100** | **BUILD_NEXT** |

---

## 2. Grounded Findings & Adversarial Self-Q&A

### Track A — macOS / iOS First-Class Priority (`N123`, `N124`, `N125`)

- **Q1 (`N123` — Darwin Mach Port / XPC Bootstrap Server vs Linux `AF_UNIX`):**
  - *Grounded Source:* [Darling Mach Ports Internals](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html), [macOS IPC — HackTricks](https://hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-ipc-inter-process-communication/index.html), [Mach IPC Security on macOS](https://karol-mazurek.medium.com/mach-ipc-security-on-macos-63ee350cb59b).
  - *Adversarial Question:* Can KiraOS emulate macOS XPC / `launchd` bootstrap lookup (`bootstrap_check_in` + `SEND`/`RECEIVE` port rights + `EXC_BAD_ACCESS` exception ports) without adding a 7th daemon or a custom kernel module?
  - *Answer:* **Yes, with an explicit scope boundary.** Map each Mach `RECEIVE` right to a `SOCK_SEQPACKET` `AF_UNIX` socket fd owned by the service, and each transferable `SEND` right to a duplicated peer fd passed via `SCM_RIGHTS` with `SO_PEERCRED` verification inside `kira-init`'s existing supervisor socket (zero 7th daemon). Translate Linux `SIGSEGV`/`SIGBUS` into synthetic `EXC_BAD_ACCESS` records over the task's exception fd. *Boundary:* Kernel-only Mach VM manipulation (`task_for_pid` across UIDs) stays **fail-closed (`EPERM`)** to preserve KiraOS W^X and Landlock isolation.

- **Q2 (`N124` — Metal 3 Argument Buffers & Mesh Shaders -> Vulkan `VK_EXT_descriptor_buffer`):**
  - *Grounded Source:* [Khronos `VK_EXT_descriptor_buffer`](https://www.khronos.org/blog/vk-ext-descriptor-buffer), [No Graphics API (Dec 2025)](https://sebastianaaltonen.com/blog/no-graphics-api/).
  - *Adversarial Question:* Metal 3 indirect argument buffers represent every resource as a uniform 64-bit GPU VA/ID, whereas Vulkan hardware descriptor sizes vary across AMD RADV, Intel ANV, and NVIDIA. How do we avoid a 50x descriptor-pool allocation slowdown on dual-core 4–8 GiB systems?
  - *Answer:* Never allocate one `MTLBuffer` per descriptor set. Instead, extend `src/runtime/apple/kira_metal_vk.c` with a contiguous descriptor-heap layout descriptor parameterized by SPIR-V specialization constants (`SAMPLED_IMAGE_WORD_COUNT`, `STORAGE_IMAGE_WORD_COUNT`, `UNIFORM_BUFFER_WORD_COUNT`) and a 32-bit base-index table per stage, falling back cleanly to descriptor indexing when `VK_EXT_descriptor_buffer` is absent on older Intel ANV iGPUs.

- **Q3 (`N125` — iOS SpringBoard Privacy Veil & App Switcher Timing):**
  - *Grounded Source:* [iOS SpringBoard Security Timing Analysis](https://medium.com/@dfplaughton/ios-springboard-security-revisited-f55d7f057e4a).
  - *Adversarial Question:* Why do apps leak sensitive framebuffers into the App Switcher / Mission Control thumbnail during rapid switching?
  - *Answer:* Loading a splash/lock image asynchronously during `applicationWillResignActive` loses the race against the compositor's snapshot timer. In `kira-compositor`, surfaces tagged `KIRA_SURF_SENSITIVE` (banking, keychain, TCC prompts) must pre-bind a zero-allocation solid/blurred privacy veil drawn synchronously on the compositor thread before thumbnail capture—zero disk I/O, zero race window.

### Track B — Linux 6.12+/7.0, Wayland, Android 16 & ChromeOS/Aluminium OS (`N126`, `N127`)

- **Q4 (`N126` — Wayland `wp_linux_drm_syncobj_v1` Explicit Sync):**
  - *Grounded Source:* [Wayland `wp_linux_drm_syncobj_v1` Protocol](https://wayland.app/protocols/linux-drm-syncobj-v1).
  - *Adversarial Question:* Why does implicit synchronization still cause frame jitter on mixed Vulkan (Proton/DXVK, Metal-VK) and Wayland surfaces?
  - *Answer:* Implicit sync forces coarse kernel-level buffer locks across GPU queues. Supporting `wp_linux_drm_syncobj_manager_v1` + `wp_linux_drm_syncobj_surface_v1` in `kira-compositor` pairs every `dma-buf` commit with explicit DRM timeline acquire/release syncobj points—directly accelerating both DXVK/VKD3D gaming and `CAMetalLayer` `dma-buf` presentation.

- **Q5 (`N127` — Linux 6.19/7.0 `sched_ext` `scx_lavd` Memory-Leak Guard & Android 16 QPR2 GPU IOCTL Filtering):**
  - *Grounded Source:* [`sched-ext/scx` Issue #3340 (Feb–May 2026)](https://github.com/sched-ext/scx/issues/3340), [Automatic CPU Scheduler Switching with `sched_ext` (May 2026)](https://blog.foulkes.cloud/arch-linux-gaming-scx-scheduler/), [Android 16 QPR2 Release Notes (Dec 2026)](https://source.android.com/docs/whatsnew/android-16-release), [Android Virtualization Framework (AVF) Overview (Dec 2026)](https://source.android.com/docs/core/virtualization), [LPC 2025: A Linux VM on Android via AVF](https://lpc.events/event/19/contributions/2123/attachments/1730/3786/LPC%202025%20-%20A%20Linux%20VM%20on%20Android%20via%20AVF%20(Android%20MC).pdf).
  - *Adversarial Question:* In 2026, `scx_lavd` on Linux 6.19/7.0 hybrid CPUs exhibited a real-world `pd_cpu_order` bug causing **5–34 GB RSS leaks** and 100% single-core spinloops, while Android 16 QPR2 introduced production GPU driver IOCTL filtering and pKVM/crosvm AVF isolation. What must KiraOS adopt vs reject?
  - *Answer:*
    1. **Adopt `Kira-ScxGuard` in `kira-ctl` (`kira_scx_watch.c`):** Enforce a hard RSS ceiling (`<= 64 MiB`) and CPU-burn watchdog on any active `sched_ext` scheduler; on breach, immediately detach BPF scheduler and fall back to kernel `EEVDF` (`SCHED_OTHER`) so 4–8 GiB dual-core hosts never OOM-freeze.
    2. **Adopt Android 16 QPR2 GPU IOCTL Filtering in `kira-run`:** Block deprecated/debug/profiling DRM IOCTLs in production seccomp-BPF profiles (allowing them only in explicit debug mode), mirroring Android 16 QPR2's hardened GPU driver stance.
    3. **Reject mandatory full-VM `crosvm`/pKVM for everyday apps on 4–8 GiB dual-core hosts:** Unlike Android 16's AVF Debian VM (which requires ARM64 pKVM + 600 MiB+ guest image + ballooning overhead), KiraOS runs a native glibc/C11 Linux userland directly; reserve lightweight Landlock V6 + seccomp-BPF + Waydroid for low-RAM speed, and only invoke optional KVM isolation for untrusted high-risk workloads when RAM `>= 8 GiB`.
