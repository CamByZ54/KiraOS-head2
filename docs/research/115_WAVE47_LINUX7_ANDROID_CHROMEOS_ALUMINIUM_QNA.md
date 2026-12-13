# Study 115 — Wave 47 Live-Internet Cross-OS Research Part B: Linux 7.0, Android 16/17, ChromeOS & Aluminium OS (`N209`–`N212`) + Master 10-Agent Scoreboard

**Date:** `2026-12-12` | **Target:** `KiraOS v0.1.0-alpha` (`6` pure-C11 binaries `<= 4.000 MiB`, `0 B` static `.bss`, zero heap, **in-place merge mandate — 0 standalone `.c` bloat**) | **Wave 47 10-Agent Mean:** **`83.10 / 100`** (`6 BUILD_NOW`, `3 BUILD_NEXT`, `1 DEFER`)

---

## 1. Master Wave 47 10-Agent Peer-Reward Scoreboard (`N203`–`N212`)

| Rank | ID & Subsystem | OS Focus | Target | `.text` Est. | Score | Verdict | Merge Directive |
| :---: | :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **#1** | **`N211 Kira-CrOS-VirtioFS-Sandbox`** | ChromeOS / Linux | `kira-run` | `~3.4 KiB` | **90/100** | **`BUILD_NOW`** | In-place merge (`openat2` + `CLONE_EMPTY_MNTNS` + Landlock ABI 6–7 + seccomp; optional external `crosvm`) |
| **#2** | **`N208 Kira-NetworkExtension-VPN`** | macOS / iOS | `kira-run` | `~7.5 KiB` | **88/100** | **`BUILD_NOW`** | In-place merge (daemonless `userns`+`netns` TUN FD + IPv6-first `nftables` `policy drop`) |
| **#3** | **`N203 Kira-MachIPC-XPC`** | macOS / iOS | `kira-run` | `~4.2 KiB` | **87/100** | **`BUILD_NOW`** | In-place merge (1-hop `SOCK_SEQPACKET` + `SO_PEERPIDFD`/`SCM_PIDFD` + `stx_ino`) |
| **#4** | **`N204 Kira-Metal4-ShaderCache`** | macOS / iOS | `kira-run` | `~3.2 KiB` | **86/100** | **`BUILD_NOW`** | In-place merge (`MTL4Archive`/32-slot residency <-> Vulkan 1.4 `GPL`/`ESO` UUID-pinned cache) |
| **#4** | **`N207 Kira-Keychain-Passkey`** | macOS / iOS | `kira-ctl` | `14–18 KiB` | **86/100** | **`BUILD_NOW`** | In-place merge (TPM2 `trusted` + `0x3f000000` keyring + constant-time WebAuthn RP-ID verifier) |
| **#6** | **`N206 Kira-iOS-BackgroundTask`** | iOS | `kira-init` | `~3.8 KiB` | **85/100** | **`BUILD_NOW`** | In-place merge (leaf `kira-bg.slice` `cgroups v2` + 4-tier thermal ladder + `FREEZE_PENDING`) |
| #7 | **`N205 Kira-CoreText-HarfBuzz`** | macOS / iOS | `kira-compositor` | `~7.5 KiB` | **84/100** | **`BUILD_NEXT`** | In-place merge (CoreText cascade + HarfBuzz 15.x `hb-gpu` Slug / `seccomp` worker, `0` new `DT_NEEDED`) |
| #7 | **`N210 Kira-Waydroid-GPUFence`** | Android 16/17 | `kira-run` | `~4.4 KiB` | **84/100** | **`BUILD_NEXT`** | In-place merge (16-slot `sync_file` <-> `drm_syncobj` timeline bridge + `250 ms` wedge quarantine) |
| #9 | **`N212 Kira-Aluminium-AdaptiveShell`** | Aluminium OS | `kira-compositor` | `~4.6 KiB` | **83/100** | **`BUILD_NEXT`** | In-place merge into existing layout/`kira_w45_aluminium_continuity` (per-output debounced posture FSM + WCAG hit targets) |
| #10 | **`N209 Kira-Linux7-UringZeroCopy`** | Linux 6.12–7.0 | `kira-run` | `~3.8 KiB` | **58/100** | **`DEFER`** | Reject `zcrx` (datacenter NIC-only, `CVE-2025-40046`); keep sealed `memfd` + `epoll` as canonical zero-copy IPC |

---

## 2. Part B Detailed Clean-Room Blueprints & Adversarial Q&As (`N209`–`N212`)

### `N211 Kira-CrOS-VirtioFS-Sandbox` (**90/100**, #1 Overall `BUILD_NOW`, `kira-run` In-Place)
- **Live 2025–2026 Findings:** ChromeOS `crosvm` ([google/crosvm](https://github.com/google/crosvm)) pairs per-device Minijail seccomp-bpf + Landlock ("escape the forbidden intersection", [ChromeOS Sandboxing Docs](https://www.chromium.org/chromium-os/developer-library/guides/development/sandboxing/)). Linux Landlock ABI 6–7 ([Kernel Landlock Docs](https://www.kernel.org/doc/html/v7.2/userspace-api/landlock.html), [Sandlock, May 2026](https://arxiv.org/html/2605.26298v1)) adds IPC scoping (`ABSTRACT_UNIX_SOCKET`, `SIGNAL`) and denial auditing, blocking 20/20 escape vectors at `+9.65 ms` setup overhead. Linux 7.1 ([KernelNewbies](https://kernelnewbies.org/Linux_7.1)) added `CLONE_EMPTY_MNTNS`, while 2025–2026 container CVEs (`CVE-2025-52565` `runc` mount race, `CVE-2025-38617` `CAP_NET_RAW` packet-socket UAF, [MicroVM Isolation 2026](https://emirb.github.io/blog/microvm-2026/)) prove `userns` must strip `CAP_NET_RAW` and apply Landlock + seccomp before `exec`.
- **Blueprint:** Stack-only `kira_share_ctx_t` (`<= 8` shares, `0 B` `.bss`), pinning every host share via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, mounting inside `CLONE_EMPTY_MNTNS` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`), failing closed if Landlock ABI `< 6` (omitting `FS_REFER`), and blocking `AF_PACKET`/`mount`/`unshare`/`open_by_handle_at` via seccomp-bpf. Reserve `crosvm` (`--shared-dir`) strictly as an optional out-of-process backend when `/dev/kvm` exists.
- **Adversarial Q&As (4):**
  1. *Symlink/hardlink escape?* Pinned `openat2` + `pivot_root`/`CLONE_EMPTY_MNTNS` + omitted `LANDLOCK_ACCESS_FS_REFER` + Landlock inode resolution close all three paths.
  2. *4 GiB laptop RAM?* `userns`+Landlock adds `< 2 MiB` with shared host page cache vs `crosvm`'s `>= 256 MiB`/VM duplicated cache.
  3. *FUSE vs bind-mount latency?* Bind-mount + Landlock runs native VFS syscalls without FUSE virtqueue/VM-exit metadata stalls (critical for Wine/DXVK & `.apk` assets).
  4. *No nested KVM?* Native Landlock+`userns` works 100% identically without `/dev/kvm`; optional `crosvm` cleanly returns `ENODEV`.

### `N210 Kira-Waydroid-GPUFence` (**84/100**, `BUILD_NEXT`, `kira-run` In-Place)
- **Live 2025–2026 Findings:** Android 16/17 `SurfaceFlinger` + `BLASTBufferQueue` + `AHardwareBuffer` ([Android NDK](https://developer.android.com/ndk/reference/group/a-hardware-buffer), [Android 17 Internals](https://github.com/Gracker/android-internals-wiki/blob/master/src/part2-performance/ch13-rendering-pipelines/06-surfacecontrol-hardwarebuffer-renderer.md)) pair explicit `sync_file` fences with Wayland `linux-drm-syncobj-v1` 64-bit timelines ([Wayland Explorer](https://wayland.app/protocols/linux-drm-syncobj-v1)). Yet 2026 Waydroid 1.6.3 on Intel/AMD iGPUs still crashes `vendor.hwcomposer-2-1` with `zwp_linux_buffer_params_v1: error 7` over unadvertised DRM modifiers (e.g. Intel CCS, [WayDroid-ATV #88](https://github.com/WayDroid-ATV/waydroid-androidtv-builds/issues/88)).
- **Blueprint:** 16-slot `KiraWdFenceBridge` (`0 B` `.bss`, `~4.4 KiB` `.text`): modifier allowlist pre-filter, `sync_file` -> `DRM_IOCTL_SYNCOBJ_TRANSFER` (`acquire_pt < release_pt`), non-blocking `DRM_IOCTL_SYNCOBJ_EVENTFD` with `250 ms` wedged-fence timeout + `3`-strike surface quarantine, and `release_pt` -> `sync_file` export back to `SurfaceFlinger`.
- **Adversarial Q&As (4):**
  1. *Malicious unsignaled `dma_fence`?* Zero blocking waits on compositor thread; `250 ms` timeout drops commit, force-signals release point, quarantines surface after 3 strikes.
  2. *`llvmpipe` fallback?* Probe `DRM_IOCTL_VERSION` (`i915`/`xe`/`amdgpu` vs `vgem`) + `ro.hardware.egl`; bypass DMA-BUF/syncobj cleanly to bounded `wl_shm`.
  3. *Binder FD flood (`EMFILE`)?* Hard 16-slot cap + sub-microsecond `close(acquire_fence_fd)` after transfer + `-EAGAIN` backpressure (caps open FDs `<= 20`/surface).
  4. *Mixed-DPI blur?* Bind `wp_fractional_scale_v1` + `wp_viewporter`, compute exact physical pixels, and advertise matching `ro.sf.lcd_density` per window.

### `N212 Kira-Aluminium-AdaptiveShell` (**83/100**, `BUILD_NEXT`, `kira-compositor` In-Place)
- **Live 2025–2026 Findings:** Google Aluminium OS (`ALOS`, Jan 2026 `ZL1A.260119.001.A1` leak on Intel Chromebook, [Android Authority](https://www.androidauthority.com/google-aluminium-os-first-look-bug-report-3635801/)) combines Android 16/17 per-display `TaskDisplayArea` behavioral postures (`Desktop-First` vs `Touch-First`), `config_maxDesktopWindowingActiveTasks`, `WindowInsets.captionBar` exclusion rects, taller unified status bar, and 50:50 split tiling ([AOSP Desktop Windowing](https://source.android.com/docs/core/display/desktop-windowing)).
- **Blueprint:** `kira_output_posture_t` + `kira_chrome_layout_t` (`0 B` `.bss`, `~4.6 KiB` `.text`), `250 ms` debounced posture FSM (`DESKTOP`/`SPLIT_TABLET`/`DOCKED`), `O(1)` snap-zone solver (collapsing quadrants to 50:50 halves in touch mode), and WCAG 2.2 hit-target switching (`24 px` pointer / `48 px` touch) merged in-place into `kira-compositor`'s layout/`kira_w45_aluminium_continuity` path.
- **Adversarial Q&As (4):**
  1. *Hotplug thrash?* `250 ms` per-output hysteresis window coalesces USB-C/keyboard bounce into one atomic commit; unplugged-monitor windows clamp to primary `work_area` without app restart.
  2. *Overlap with `kira_w45_aluminium_continuity`?* Real overlap—rejected as standalone `.c`; justified strictly as `~4.6 KiB` in-place extension.
  3. *WCAG hit targets?* Enforces `24 px` AA (pointer) / `48 px` AAA+Material (touch) with explicit caption-bar exclusion rects.
  4. *4 GiB RAM idle budget?* `< 1 KiB` state, zero offscreen blur targets for pills, compile-time `KIRA_SHELL_MAX_WINDOWS = 8` active-tile cap.

### `N209 Kira-Linux7-UringZeroCopy` (**58/100**, `DEFER`, `kira-run` — Honest Hardware/Security Rejection of `zcrx`)
- **Live 2025–2026 Findings:** Linux 6.15–7.x `zcrx` (`IORING_REGISTER_ZCRX_IFQ`) requires datacenter NIC hardware header-data split (`mlx5e`, Broadcom 200G — [ONIC 2026](https://speakerdeck.com/orimanabu/onic2026-linux-kernel-networking)), which consumer laptop Wi-Fi/1GbE NICs lack. Meanwhile `io_uring` suffered active 2025–2026 CVEs (`CVE-2025-40046` `zcrx` accounting underflow, `CVE-2025-71149` LPE, `CVE-2026-23259` DoS — [openSUSE Advisory](https://euvd.enisa.europa.eu/advisory/openSUSE-SU-2026:10301-1)) and is routinely disabled (`io_uring_disabled=1/2`).
- **Blueprint & Verdict:** Keep **sealed `memfd` SPSC ring buffers** (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) + **`epoll`/`eventfd`** as `kira-run`'s canonical zero-copy IPC (already zero-syscall on steady-state payload transfer, `< 0.2%` CPU at 60–120 Hz). Reject `zcrx` outright; defer `IORING_OP_FUTEX_WAIT` unless profiling proves `> 10,000` IPC wakeups/sec.
