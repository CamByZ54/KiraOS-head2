# Study 61 — Cross-OS Live Internet Cycle 8 (Wave 21): Waydroid `0 MiB` Idle, `fscrypt` v2 PWA, Glassmorphic Overview, Zero-Screenshot Recall & Scoreboard

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries, 0 7th daemon, 4–8 GiB laptop) | **Methodology:** 4 Live-Internet Researchers (`L5`–`L8`) + 2 Independent Adversarial Critics (`C1` Kernel/Security, `C2` Perf/Anti-Bloat)

---

## 1. Master Cycle 8 (Wave 21) 2-Critic Adversarial Scoreboard (`0–100`)

| Rank | ID | Cross-OS Subsystem | C1 (Sec/Sys) | C2 (Perf/Bloat) | Avg | Verdict | Action for KiraOS |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **1** | **L1** | Linux `MGLRU` + `PSI` `EPOLLPRI` + `process_mrelease` + `memfd_secret` | 86 | 91 | **88.5** | `BUILD_NOW` | Wire into `kira_evloop.c` & `kira_vault.c` (0s-dwell `memfd_secret`) |
| **2** | **L8** | Zero-Screenshot Event-Driven Recall + Undoable OS Action WAL | 89 | 85 | **87.0** | `BUILD_NOW` | Wire `kira_undo_journal_t` into `kira_ai.c` + reuse `kira_fs_inotify.c` |
| **3** | **L2** | Wayland `wp_fifo_v1` + `ext-session-lock-v1` + PipeWire Quantum | 81 | 86 | **83.5** | `BUILD_NOW` | Extend `kira_wayland_layer.c` / `kira_pipewire.c`; defer VRR timer |
| **4** | **L5** | Waydroid `0 MiB` Idle + Private `binderfs` + `memfd` + ART `.dm` | 78 | 88 | **83.0** | `BUILD_NOW` | Extend `kira_waydroid.c` + `kira-waydroid-bridge.sh` (drop `.so` scan) |
| **5** | **L6** | Lacros-Free PWA Capsules + `fscrypt` v2 + `seccomp(-ENOSYS)` | 75 | 82 | **78.5** | `BUILD_NEXT` | Add `fscrypt` v2 `ioctl` w/ FS probe; cut duplicate seccomp/QUIC |
| **6** | **L7** | Aluminium Dynamic Glass + 60/120Hz Spatial Overview | 36 | 73 | **54.5** | `SALVAGE` | Cut 10Hz GL/PBO & CSS IPC; salvage ~80 LOC Exposé grid + Mica luma |
| **7** | **L3** | macOS APFS Purgeable Clone + `dyld4` `.kclosure` + `KiraAssetStream` | 44 | 64 | **54.0** | `REJECT` | Salvage `DT_RELR` LDFLAG + `statvfs` check only |
| **8** | **L4** | iOS Lockscreen Capsule + PID-1 TPM2 Attest + MIE Slabs | 56 | 49 | **52.5** | `REJECT` | Salvage `-mbranch-protection=standard` + `PR_MTE_TCF_SYNC` only |

---

## 2. `L8` — Zero-Screenshot Local Recall & Undoable OS Action WAL (**87.0/100** — `BUILD_NOW`, #2)

- **Live Internet Evidence:**
  - [Apple AppIntents `IndexedEntity`](https://developer.apple.com/documentation/appintents/indexedentity), [CoreSpotlight](https://developer.apple.com/documentation/corespotlight), [AI Agent Rollback Design](https://aioperator.io/blog/ai-agent-rollback-design)
- **Clean-Room Design (`kira-ai` + `kira-ctl` + `kira_fs_inotify.c`, ~380 LOC, `<400 KiB` RAM, `0%` idle CPU):**
  1. **Deterministic Undo Journal (`kira_undo_journal_t`, 48 KiB ring, `0600` WAL):** Records inverse operations for AI-executed actions (`KIRA_OP_FILE_MOVE`, `KIRA_OP_CTL_SET`, `KIRA_OP_PKG_TX` delegating via `txpkg_gen_id` to `kira-pkg` rollback). Before `renameat2(dst, src, RENAME_NOREPLACE)`, pins parent dirfds (`O_DIRECTORY|O_NOFOLLOW`), rejects world-writable parents, and verifies `(st_dev, st_ino)` + SHA-256 drift.
  2. **Opt-In Zero-Screenshot Recall:** Default-OFF; indexes text/metadata only inside `<=8` user-selected directories (`<=64` watches) via existing `src/kira_fs_inotify.c`, rejecting `st_nlink > 1`, `st_dev != dir_dev`, FUSE mounts, `*.env`, and `~/.ssh`, feeding `KIRA_RAG_TAINT_QUARANTINED` in `kira_rag_index.c`.

---

## 3. `L5` — Android ART `.dm` Profiles, `memfd`-Only & Private `binderfs` (**83.0/100** — `BUILD_NOW`, #4)

- **Live Internet Evidence:**
  - [Android Baseline Profiles](https://developer.android.com/topic/performance/baselineprofiles/overview), [Linux `binderfs` Admin Guide](https://docs.kernel.org/admin-guide/binderfs.html), [`memfd_create` Sealing](https://dev.to/lyraalishaikh/the-buffer-that-never-touches-tmp-practical-memfdcreate-and-file-sealing-on-linux-2e49)
- **Clean-Room Design (`kira_waydroid.c` + `kira_android_art.c` + `scripts/kira-waydroid-bridge.sh`):**
  1. **Zero-Idle Teardown (`0 MiB` RAM):** After a 90s post-window-exit grace period, issues `cgroup.kill = 1` and waits for `populated 0` before `umount2(..., 0)` (avoiding `MNT_DETACH` FD-leak zombies), reclaiming **350–650 MiB** of idle Zygote/SystemServer RAM.
  2. **`memfd` & `binderfs` Modernization:** Enforces `sys.use_memfd=true`, `suspend_action=none` (fixing Wayland freeze #1940), probes `binderfs` `features/` (including Linux 6.18+ `rust_binder` readiness), and extracts `.dm` Baseline Profiles via `kira_zip.c` with strict ZIP-bomb + `../` path guards (cutting `.so` string scanning).

---

## 4. `L6` — Lacros-Free PWA Capsules, `fscrypt` v2 & `seccomp(-ENOSYS)` (**78.5/100** — `BUILD_NEXT`)

- **Live Internet Evidence:**
  - [ChromeOS Lacros Ending Lessons](https://9to5google.com/2024/07/12/chromeos-lacros-ending/), [Chromium Linux Seccomp Baseline Policy](https://chromium.googlesource.com/chromium/src.git/+/refs/heads/main/sandbox/linux/seccomp-bpf-helpers/baseline_policy.cc)
- **Clean-Room Design (`kira_init.c` + `kira_pwa.c`, ~160 LOC after critic trim):**
  - Avoids Lacros's double-Chromium RAM tax and `crosvm`'s 350–600 MiB VM overhead. Adds in-kernel `fscrypt` v2 (`FS_IOC_ADD_ENCRYPTION_KEY` / `FS_IOC_REMOVE_ENCRYPTION_KEY`) per-PWA profile locking with explicit `ENOTTY`/`EOPNOTSUPP` fallback warning on non-ext4/f2fs roots, plus `cgroup.kill` key eviction on profile lock. Cuts duplicate seccomp/QUIC wrappers.

---

## 5. `L7` — Aluminium Glassmorphic Overview (`54.5/100` — `SALVAGE_ONLY`)

- **Live Internet Evidence:**
  - [Apple Liquid Glass Materials](https://developer.apple.com/design/human-interface-guidelines/materials), [Windows Mica](https://learn.microsoft.com/en-us/windows/apps/design/style/mica), [Android `RegionSamplingThread`](https://android.googlesource.com/platform/frameworks/native/+/master/services/surfaceflinger/RegionSamplingThread.cpp)
- **Why Rejected / What Was Salvaged (`C1=36, C2=73`):** `kira_compositor.c` is a pure-C11 DRM/KMS + software compositor (zero OpenGL/PBO `glReadPixels`), `kira-shell` is a static UI layer (not a 7th IPC daemon), and `kira_compositor.c:272` + `kira_blur.c:636` already implement WCAG-verified luminance tinting. **Salvage only:** ~80 LOC of pure-C11 Exposé grid-packing math inside `kira_wm.c`/`kira_gesture.c` + one-shot wallpaper luminance sampling (zero 10Hz PBO readbacks).
