# Cross-OS Live Internet Deep Research (Part B): Linux 6.12+/7.0, Android 15–17, ChromeOS & Aluminium OS

- **Study ID:** 137
- **Date:** 2026-12-13
- **Target Baseline:** KiraOS `v0.1.0-alpha` (C11, GCC 15, `_FORTIFY_SOURCE=3`, 6 binaries `<= 4.000 MiB`, `0 B` new static `.bss`, clean-room only)
- **Scope:** 4 parallel live-internet researchers covering Linux 6.12+/7.0, Android 15–17 / Waydroid, ChromeOS vboot2/Ti50/Crosvm, and Aluminium OS desktop convergence, paired with Study 136 (`10-Agent Combined Mean: 78.30 / 100`).

## Part B & Combined 10-Agent Peer-Reward Scoreboard (Part B Mean: 79.25 / 100)

| Agent | Subsystem | Target KiraOS Files (In-Place Merge, `0 B` `.bss`) | Score | Verdict |
| :---: | :--- | :--- | :---: | :---: |
| **B10** | Aluminium OS / Googlebook OS Desktop Snapping, Glass Budget & AI Intent Router | `src/compositor/kira_aluminium_shell.c`, `shell/` | **84** | `BUILD_NEXT` |
| **B9** | ChromeOS `vboot2` A/B Rollback, Ti50 GSC TPM & Crosvm Balloon + Venus | `src/init/kira_firmware_recovery.c`, `src/common/kira_tpm2.c`, `src/runtime/vm/kira_cros_mvm.c` | **81** | `BUILD_NEXT` |
| **B8** | Android 15–17 16 KiB ELF Alignment, Binder Freezer & Waydroid ART Bridge | `src/runtime/android/kira_art16_gate.c`, `kira_binderbox.c`, `kira_waydroid_art.c` | **78** | `BUILD_NEXT` |
| **B7** | Linux 6.12+/7.0 Landlock v6–v8, `io_uring` PBUF Rings & PipeWire Pro-Audio | `src/init/kira_linux7_landlock.c`, `src/init/kira_iouring.c`, `src/compositor/kira_pipewire.c` | **74** | `BUILD_NEXT` |

---

## Agent B7 — Linux 6.12+/7.0 Landlock v6–v8, `io_uring` PBUF Rings & PipeWire Pro-Audio (`74/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **Landlock ABI v6–v8:** ABI v6 (Linux 6.12) added `scoped` (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, `LANDLOCK_SCOPE_SIGNAL`); ABI v7 (Linux 6.15) added audit logging flags + `LANDLOCK_CREATE_RULESET_ERRATA`; ABI v8 (Linux 7.0) added `LANDLOCK_RESTRICT_SELF_TSYNC` for atomic cross-thread restriction ([landlock.io/news/5](https://landlock.io/news/5/), [Linux 7.0 Landlock Docs](https://docs.kernel.org/7.0/userspace-api/landlock.html)).
- **`io_uring` & Seccomp:** `IOU_PBUF_RING_INC` (6.12) enables incremental buffer consumption (incompatible with `IOSQE_ASYNC`), while `IOU_PBUF_RING_MMAP` saw early-2025 page-UAF bugs ([io_uring(7)](https://man7.org/linux/man-pages/man7/io_uring.7.html), [pbuf UAF writeup](https://u1f383.github.io/linux/2025/03/02/a-series-of-io_uring-pbuf-vulnerabilities.html)). Allowing `io_uring_setup` inside seccomp bypasses syscall filtering unless rings are restricted (`IORING_SETUP_R_DISABLED` + `IORING_REGISTER_RESTRICTIONS`) before seccomp install ([LWN 1054411](https://lwn.net/Articles/1054411/)).
- **PipeWire 1.4.8+:** Forces IRQ-driven ALSA scheduling (`api.alsa.disable-tsched`) with 3 ALSA periods in Pro-Audio mode ([PipeWire Props](https://docs.pipewire.org/page_man_pipewire-props_7.html), [PipeWire 1.4.8](https://9to5linux.com/pipewire-1-4-8-brings-low-latency-to-firewire-devices-using-the-alsa-drivers)).

### Adversarial Self-Q&A
1. **What breaks assuming Landlock v6–v8 on Debian Bookworm 6.1/6.12?** Passing oversized `struct landlock_ruleset_attr` or v7/v8 flags returns `E2BIG`/`EINVAL`; probe ABI dynamically and fail closed on unexpected errors.
2. **How does `io_uring` defeat seccomp or crash in containers?** Unfiltered `io_uring_setup` bypasses syscall policies; create, restrict, and enable the ring *before* installing seccomp, and fall back to `epoll` on `ENOSYS`/`EPERM`.
3. **Where do `IOU_PBUF_RING_INC` rings fail unsafely?** Combining with `IOSQE_ASYNC` breaks kernel locking, and `IOU_PBUF_RING_MMAP` risks page-UAF on unpatched 6.12; use user-allocated anonymous `mmap` rings only.
4. **Why does PipeWire IRQ Pro-Audio xrun on dual-core CPUs?** Tight 64–128 frame quanta contend directly with compositor submits and USB/NVMe IRQs; require `ncpu >= 4` + verified RT priority for IRQ mode, defaulting `<= 2` cores to timer-driven 512–1024 frame floor.

### Clean-Room C11 Design Note
- Merge in-place into `src/init/kira_linux7_landlock.c` (ABI v6–v8 + errata probing), `src/init/kira_iouring.c` (opt-in restricted user-`mmap` ring behind `epoll` fallback), and `src/compositor/kira_pipewire.c` (CPU-count/RT gated IRQ mode), `0 B` `.bss`.
- **Deductions (-26):** `-10` `io_uring` attack surface vs small alpha init gain, `-8` dual-core PipeWire IRQ xrun risk, `-5` 4-kernel ABI test matrix fragmentation, `-3` thin direct syscall wrappers required to protect 4 MiB cap.

---

## Agent B8 — Android 15–17 16 KiB ELF Alignment, Binder Freezer & Waydroid ART Bridge (`78/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **16 KiB ELF Alignment:** Enforced by Google Play since Nov 2025 (`targetSdk 35+`): every `PT_LOAD` segment in `arm64-v8a`/`x86_64` `.so` requires `p_align >= 0x4000` and 16 KiB uncompressed APK zip alignment ([Android 16 KB Guide](https://developer.android.com/guide/practices/page-sizes), [AOSP 16 KB Docs](https://source.android.com/docs/core/architecture/16kb-page-size/16kb)).
- **Binder Freezer & Kernel 6.8+ UAPI:** Cached apps freeze via cgroup v2 + `BINDER_FREEZE`/`BINDER_GET_FROZEN_INFO`; `oneway` async calls share ~50% (~508 KiB) of the 1 MiB mmap pool and kill frozen targets with `REASON_FREEZER` / `-ENOSPC` on overflow ([AOSP Freezer](https://source.android.com/docs/core/perf/cached-apps-freezer), [Perfetto Binder Analysis](https://androidperformance.com/en/2025/11/16/Android-Perfetto-10-Binder/)). Kernel 6.8+ moved binder ioctls to `enum`s, breaking `#ifndef BINDER_FREEZE` guards ([linux_binder_idl #86](https://github.com/rdkcentral/linux_binder_idl/issues/86)).
- **Waydroid 1.6.x:** Bridges `/dev/dri/renderD128` (`gbm`/`mesa`/`radeon`) and host Wayland/PipeWire sockets, but still relies on privileged LXC containers where kernel 7.x AppArmor `move_mount` denials pressure users into disabling confinement ([waydroid #2472](https://github.com/waydroid/waydroid/issues/2472)).

### Adversarial Self-Q&A
1. **Why do 4 KiB-aligned `.so` files crash on 16 KiB kernels?** Adjacent `PF_X` and `PF_W` segments share a 16 KiB page or violate `(p_offset & 0x3fff) == (p_vaddr & 0x3fff)`, aborting load.
2. **How does `oneway` spam kill frozen Android 16/17 services?** Async calls queue silently until exhausting the ~50% async slice, killing the server with `-ENOSPC`/`REASON_FREEZER`.
3. **Why do C11 host tools fail on Linux 6.8+ `<linux/android/binder.h>`?** `enum` constants defeat `#ifndef` macros; detect via `LINUX_VERSION_CODE >= KERNEL_VERSION(5,13,0)`.
4. **What is Waydroid's host escape surface?** Privileged UID 0 + bind-mounted host Wayland/audio sockets + disabled AppArmor; replace with unprivileged userns + private `binderfs` + filtered Wayland proxy + PipeWire portal FD.

### Clean-Room C11 Design Note
- Merge in-place (`0 B` `.bss`, caller-owned stack/arena structs) into `src/runtime/android/kira_art16_gate.c` (streaming `pread` ELF64 `PT_LOAD` + APK zip 16 KiB validator), `kira_binderbox.c` (per-container `binderfs`, 384 KiB async watermark, `enum`-safe UAPI), and `kira_waydroid_art.c` (unprivileged userns + `seccomp-bpf` + filtered Wayland/PipeWire proxy).
- **Deductions (-22):** `-10` upstream Waydroid remains privileged-LXC-first, `-7` legacy 4 KiB-only APKs still need fallback/translator, `-5` kernel 6.8–7.x UAPI/AppArmor matrix overhead.

---

## Agent B9 — ChromeOS `vboot2` A/B Rollback, Ti50 GSC TPM & Crosvm Balloon + Venus (`81/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **`vboot2` & Ti50 GSC:** `vboot_reference` anchors anti-rollback in TPM NV `0x1007`/`0x1008` ([Chromium Verified Boot](https://www.chromium.org/chromium-os/chromiumos-design-docs/verified-boot/)). Ti50 runs on Titan C2/C3 (OpenTitan Earl Grey) with EUCC certification, DICE keys, and SPHINCS+ PQC boot, but exposes only a ChromeOS-tailored TPM 2.0 subset ([Google EUCC Titan C](https://support.google.com/product-documentation/answer/18481645?hl=en-CA), [MrChromebox Known Issues, Oct 2026](https://docs.mrchromebox.tech/docs/known-issues.html)).
- **Crosvm Balloon & Venus Vulkan:** Crosvm supports MGLRU Working Set Reporting (`--balloon-ws-reporting`, 4 bins) and `VIRTIO_BALLOON_F_DEFLATE_ON_OOM` ([crosvm cmdline.rs](https://crosvm.dev/doc/src/crosvm/crosvm/cmdline.rs.html)). Late-2025 moved `rutabaga_gfx` standalone while `vhost-device-gpu` targets `virglrenderer` Venus directly (`resource_blob` + `host_visible`) ([rutabaga_gfx #24](https://github.com/magma-gpu/rutabaga_gfx/issues/24)).

### Adversarial Self-Q&A
1. **How does A/B rollback brick devices on interrupted OTAs?** Ratcheting TPM NV before userspace health confirmation invalidates the known-good slot; decrement `tries_remaining` first and bump NV *only* after `HEALTH_OK`.
2. **What happens on pre-2016 PCs without TPM2 or Ti50 partial subsets?** Probe `/dev/tpmrm0` via `TPM2_GetCapability` and degrade explicitly to `KIRA_TPM_DEGRADED` (signed Ed25519 + visible audit warning, never silent pass).
3. **Why does `virtio-balloon` cause OOM thrashing on 4 GiB hosts?** Aggressive inflation outpaces guest reclaim; enforce an anonymous WS floor, enable `DEFLATE_ON_OOM`, and rate-limit inflation ticks to `>= 30–60 s`.
4. **Should KiraOS embed Rust `rutabaga_gfx`?** No—use a thin C11 `dlopen`/IPC shim to `libvirglrenderer` Venus to stay under the 4 MiB C11 ceiling and isolate GPU crashes.

### Clean-Room C11 Design Note
- Merge in-place (`0 B` `.bss`, stack/pointer-owned structs) into `src/init/kira_firmware_recovery.c` (two-phase A/B `tries_remaining` -> `HEALTH_OK` NV commit), `src/common/kira_tpm2.c` (raw `/dev/tpmrm0` `GetCapability`/`NV_Increment`/`Quote` + degraded fallback), and `src/runtime/vm/kira_cros_mvm.c` (`kira_balloon_ctl_t` 30 s hysteresis + 4-bin WSR + optional `dlopen` Venus probe).
- **Deductions (-19):** `-7` generic x86 lacks OEM Ti50 endorsement chains, `-6` tight 4 GiB host BAR/balloon headroom, `-6` Venus lacks non-SR-IOV VM save/restore.

---

## Agent B10 — Aluminium OS / Googlebook OS Desktop Snapping, Glass Budget & AI Intent Router (`84/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **Aluminium OS / Googlebook OS Convergence:** Confirmed Jul 2025 and shipped Oct 4, 2026 as Googlebook OS (ARM64/x64, APK-native + isolated Linux dev VM) ([Wikipedia](https://en.wikipedia.org/wiki/Googlebook_OS)). AOSP desktop windowing reached connected-display GA in Android 16 QPR3 and per-display desktop windowing in Android 17 (`config_maxDesktopWindowingActiveTasks`, header insets) ([AOSP Desktop Windowing](https://source.android.com/docs/core/display/desktop-windowing)).
- **Glass Budgeting & Local AI Intent Routing:** Android's `addCrossWindowBlurEnabledListener` dynamically disables cross-window blur on low-end GPUs/battery saver, while Linux/Wayland compositors use 1-pass 4x-downsampled Dual Kawase blur (~94% fewer pixels) ([AOSP Window Blurs](https://source.android.com/docs/core/display/window-blurs), [Hyprland Wiki](https://wiki.hypr.land/0.52.0/configuring/variables/)). Jetpack `androidx.appfunctions 1.0.0` (Nov 2026) gates OS-indexed local tool providers behind `EXECUTE_APP_FUNCTIONS` with 150–200 ms local routing latency ([Android Developers AppFunctions](https://developer.android.com/ai/appfunctions)).

### Adversarial Self-Q&A
1. **Won't frosted glass cause overdraw on integrated/tile GPUs?** Yes if stacked; hard-cap active blur layers to 2 (dock + active overlay), use 1-pass 4x Kawase, and auto-degrade to opaque tint whenever frame time `> 11 ms`.
2. **How do we prevent notification fatigue and spoofed alerts?** Stamp every toast with kernel `SO_PEERCRED` UID/signed bundle ID, collapse per-PID bursts, and reserve verified system badges exclusively for privileged daemons.
3. **Does an on-device AI intent router break KiraOS's latency/RAM cap?** Never load an SLM inside the compositor; handle deterministic shell intents in `< 2 ms` via a C11 static trie and dispatch ambiguous natural-language queries asynchronously to out-of-process `kira-ai` with a 250 ms timeout.
4. **Can malicious apps hijack AI intent routing via prompt-injected descriptions?** Enforce capability-scoped static manifest allowlists, `<= 64 B` verb schemas, and explicit user confirmation for state-mutating actions.

### Clean-Room C11 Design Note
- Merge in-place into `src/compositor/kira_aluminium_shell.c` (`kira_shell_ctx_t` arena-allocated, `0 B` `.bss`, fixed-slot `FREEFORM`/`SNAP_HALF`/`SNAP_QUAD`/`FULLSCREEN` integer rect math, 2-layer `kira_blur_budget_t` EWMA guard) and `shell/kira_shell_ipc.h` (packed `_Static_assert` `kira_notif_msg_t` and `kira_intent_req_t`).
- **Deductions (-16):** `-6` 1-pass 4x Kawase still needs real `llvmpipe`/iGPU microbenchmark under 1.5 ms, `-5` offline minimal images lack SLM weights so deterministic C11 routing must carry 100% of core UX, `-5` verified notification badges depend on finalizing KiraOS app-signing manifests.
