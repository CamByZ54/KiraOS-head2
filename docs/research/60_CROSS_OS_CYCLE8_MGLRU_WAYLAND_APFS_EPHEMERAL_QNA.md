# Study 60 — Cross-OS Live Internet Cycle 8 (Wave 21): Linux MGLRU/PSI/`memfd_secret`, Wayland `wp_fifo_v1`/Session-Lock/PipeWire, macOS APFS/`dyld4` & iOS Ephemeral Sandbox

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries, 0 7th daemon, 4–8 GiB laptop) | **Methodology:** 4 Live-Internet Researchers (`L1`–`L4`) + 2 Independent Adversarial Critics (`C1` Kernel/Security, `C2` Perf/Anti-Bloat)

---

## 1. `L1` — Linux `MGLRU`, `PSI` `EPOLLPRI`, `process_mrelease(2)` & `memfd_secret(2)` (**88.5/100** — `BUILD_NOW`, #1)

- **Live Internet Evidence:**
  - Kernel MGLRU & PSI: [Multi-Gen LRU](https://docs.kernel.org/admin-guide/mm/multigen_lru.html), [PSI Accounting](https://docs.kernel.org/accounting/psi.html), [cgroup v2 Memory](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- **Architectural Gap in Wave 27 Codebase:** `src/kira_kabi612.c:339` only *probes* `SYS_memfd_secret`, while `src/kira_zram.c:1066` and `include/kira_cgroupv2.h` only *poll* `/proc/pressure/memory` rather than using zero-CPU `EPOLLPRI` triggers.
- **Clean-Room Design (`kira-init` + `kira-evloop.c` + `kira-vault.c`, ~305 LOC, `<12 KiB` RAM, `0%` idle CPU):**
  1. Enable MGLRU bitmask `0x0007` and `min_ttl_ms=1000` in `/sys/kernel/mm/lru_gen/` at PID-1 boot to prevent thrashing on 4–8 GiB laptops.
  2. Register `EPOLLPRI` on `/proc/pressure/memory` (`some 70000 2000000` — using 2s multiples required for unprivileged/non-`CAP_SYS_RESOURCE` testing) inside `kira_evloop.c` (never adding a 7th OOM daemon).
  3. On critical pressure, verify victim cgroup/comm via `pidfd_open(pid, 0)` (preventing PID-reuse TOCTOU), issue `SIGKILL`, and call `process_mrelease(pidfd, 0)` (capped to 1 attempt/2s so PID 1 never stalls on a `D`-state `mmap_lock` victim).
  4. Use `memfd_secret(MFD_CLOEXEC)` (fallback `memfd_create` + `mlock` + `MADV_WIPEONFORK`) strictly **0s-dwell** (alloc → sign → `explicit_bzero` → `munmap` per op) with `madvise(MADV_DONTFORK)` so `fork()` never leaks `MAP_SHARED` secrets into child capsules.
- **Critic Adjustments:** `C1` (86) & `C2` (91) cut the 60s dwell timer and pre-S4 IPC hook, keeping `memfd_secret` strictly transient inside `kira_vault.c`.

---

## 2. `L2` — Wayland `wp_fifo_v1`, `ext-session-lock-v1` & PipeWire Adaptive Quantum (**83.5/100** — `BUILD_NOW`, #3)

- **Live Internet Evidence:**
  - [Wayland `fifo-v1.xml`](https://code.hyprland.org/fdo-mirrors/wayland-protocols/src/tag/1.39/staging/fifo/fifo-v1.xml), [PipeWire Latency & Quantum Docs](https://docs.pipewire.org/1.6/page_latency.html), [Niri `wp_commit_timing` / VRR notes](https://github.com/niri-wm/niri/issues/2986)
- **Architectural Gap in Wave 27 Codebase:** `src/kira_wayland_layer.c:24` and `src/kira_wm.c:121` already track `session_locked`, and `src/kira_pipewire.c:1269` already exposes `kira_pw_clamp_quantum()`; they need protocol-level frame-pacing & lock-isolation wiring without duplicating state.
- **Clean-Room Design (`kira-compositor`, ~420 LOC after critic trim, `~7.1 KiB` static RAM):**
  1. **`wp_fifo_v1` 4-Slot Ring:** Eliminates Vulkan FIFO swapchain stalls without waking the GPU at idle.
  2. **Fail-Closed `ext-session-lock-v1`:** Restricts lockscreen binding strictly to a compositor-forked child PID or `kira-init`-authenticated binary (never `uid == euid` `SO_PEERCRED`), gates `kira_wayland_screencopy.c` when `state != UNLOCKED`, and applies `VT_LOCKSWITCH` to block physical VT-switch bypass.
  3. **PipeWire 3-State Quantum Hint:** Dynamically shifts `clock.min-quantum` (`256` gaming/pro-audio, `1024` normal, `2048` battery idle — cutting idle audio IRQs 8x from `187.5/s` to `23.4/s`).
- **Critic Cut (`C1=81, C2=86`):** **Defer** `wp_commit_timing_v1` mid-frame `timerfd` until real VRR DRM scanout hardware QA (avoiding idle timer wakeups).

---

## 3. `L3` — macOS APFS Purgeable Clones, `dyld4` & Metal I/O (**54.0/100** — `REJECT / SALVAGE_ONLY`)

- **Live Internet Evidence:**
  - [Metal `MTLIOCommandQueue`](https://developer.apple.com/documentation/metal/mtliocommandqueue), [Linux EROFS](https://docs.kernel.org/filesystems/erofs.html), [Apple WWDC26 Games Guide](https://developer.apple.com/wwdc26/guides/games/)
- **Adversarial Self-Q&A & Critic Verdict (`C1=44, C2=64`):**
  - **Rejected Duplication:** `FICLONE` is already shipped in 4 files (`kira_txpkg.c:808`, `kira_pkg.c:1298`, `kira_fs_atomic.c:590`, `kira_overlay.c:489`).
  - **Broken Design Cut:** Calling `MADV_POPULATE_READ` before `execve()` wastes CPU/RAM because `execve()` discards the entire process VMA map; `KiraAssetStream` (`io_uring` 2 MiB scratch pool) conflicts with Wave 27 `KIRA_URING_POLICY_ENOSYS` and unmodified Proton/DXVK games never call custom KiraOS C APIs.
  - **Salvage Only (~50 LOC + 1 LDFLAG):** Add `-Wl,-z,pack-relative-relocs` (`DT_RELR`) to `Makefile` + honest `statvfs` free-vs-purgeable reporting in `kira_txpkg.c`.

---

## 4. `L4` — iOS Secure Enclave Attestation, `LockedCameraCapture` & `PAC/BTI/MTE` (**52.5/100** — `REJECT / SALVAGE_ONLY`)

- **Live Internet Evidence:**
  - [Apple `LockedCameraCapture`](https://developer.apple.com/documentation/lockedcameracapture/creating-a-camera-experience-for-the-lock-screen), [DeviceCheck / AppAttest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)
- **Adversarial Self-Q&A & Critic Verdict (`C1=56, C2=49`):**
  - **Rejected TCB Bloat:** Shoving `TPM2_Certify`/`TPM2_Quote` state machines into **PID 1 (`kira-init`)** risks stalling PID 1 for 80–250 ms on SPI/CRB TPM locality locks with zero remote verifier consumer; lockscreen camera capture has near-zero laptop demand.
  - **Salvage Only (~25 LOC):** Add `-mbranch-protection=standard` (AArch64 `PAC`/`BTI` in `Makefile`) + `PR_MTE_TCF_SYNC` startup `prctl` in `kira_run.c`.
