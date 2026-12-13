# Study 26: Cross-OS App Runtimes, Verified Boot & AAA Gaming (Android/Waydroid, ChromeOS, SteamOS/Proton/NTSYNC)

**Date:** 2026-12-08 | **Target:** KiraOS `v0.1.0-alpha` | **Mode:** Live Internet Deep Research + Peer-Reward Synthesis (`0–100`)

---

## 1. Peer-Critiqued Reward Scoreboard (Top Actionable Patterns)

| Rank | Clean-Room Pattern | Source OS | KiraOS Target Modules | Peer Reward Score | Over-Engineering Rejected |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **1** | **Scoped `binderfs` (`max=8`) + Split-Privilege Wayland `hwcomposer` Bridge** | Android + Waydroid | `kira_binder`, `kira_waydroid` | **94 / 100** | Userspace Binder broker or X11 nested fallback |
| **2** | **GPT `priority`/`tries`/`successful` A/B State Machine + Trailing `dm-verity` Verify** | ChromeOS (`update_engine`) | `kira_ota`, `kira_dmverity`, `kira_initramfs` | **94 / 100** | Custom RO firmware (`vboot2` flashmap/EC sync) |
| **3** | **`/dev/ntsync` Auto-Negotiation + Memory-Bounded (`<=2 GB`) `kira_shader` Cache** | SteamOS + Linux 6.14+ | `kira_wine`, `kira_dxvk`, `kira_shader`, `kira_vk_sync2` | **94 / 100** | Out-of-tree sync module or unbounded `.foz` cloud daemon |
| **4** | **Install-Time Baseline Profile PGO Pipeline (`dex2oat` AOT on hot paths)** | Android ART | `kira_android_aab`, `kira_android_art` | **89 / 100** | Full-app install-time AOT or Cloud Profile backend |
| **5** | **`minijail0`-Style Unified Sandbox + DRM/KMS Direct-Scanout HDR/VRR Fast-Path** | ChromeOS + Gamescope | `kira-run`, `kira_pwa`, `kira_gaming`, `kira_gamemode` | **89 / 100** | KVM microVMs for trusted PWAs; in-compositor ReShade |

---

## 2. Verified Cross-OS Architectural Findings & Sources

- **Android & Waydroid**:
  - `binderfs` allocates isolated per-container binder nodes inside user namespaces (`BINDER_CTL_ADD`, `max=<count>`) and modern Linux includes `rust_binder` ([Linux binderfs Docs](https://docs.kernel.org/admin-guide/binderfs.html), [ArchWiki Waydroid](https://wiki.archlinux.org/title/Waydroid)).
  - Baseline Profiles in APKs/AABs trigger install-time `dex2oat` PGO (~30% faster first launch) without cloud telemetry ([Android Baseline Profiles](https://developer.android.com/topic/performance/baselineprofiles/overview)); Project Mainline APEX mounts read-only loopback+`dm-verity` modules ([AOSP APEX](https://source.android.com/docs/core/ota/apex)).
  - Waydroid splits privileged LXC container management from an unprivileged session bind-mounting the host Wayland socket into Android `hwcomposer` ([Waydroid Docs](https://docs.waydro.id/)).
- **ChromeOS (`vboot2`, `update_engine`, `crosvm`, `minijail0`)**:
  - Dual `KERN-A`/`ROOT-A` and `KERN-B`/`ROOT-B` slots use GPT `priority`, `tries`, and `successful` attributes verified against trailing SHA-256 `dm-verity` trees ([ChromeOS Disk Format](https://www.chromium.org/chromium-os/developer-library/reference/device/disk-format/), [Update Engine](https://chromium.googlesource.com/aosp/platform/system/update_engine/+/HEAD/README.md)).
  - `crosvm` isolates untrusted guests via KVM + `virtio-gpu` cross-domain Wayland passthrough (`sommelier`), while host daemons run under `minijail0` + scoped `/run/daemon-store/<daemon>/<user_hash>` bind mounts ([ChromeOS Sandboxing](https://chromium.googlesource.com/chromiumos/docs/+/master/sandboxing.md)).
- **SteamOS / Proton / Gamescope / `NTSYNC`**:
  - Linux 6.14 mainlined `/dev/ntsync` for kernel-space NT semaphores/mutexes/events; Wine 11.0 / Proton 11.0 beta (2026) adopted it to slash frame-time variance ([Linux NTSYNC Docs](https://docs.kernel.org/userspace-api/ntsync.html), [Phoronix](https://www.phoronix.com/news/Linux-6.14-NTSYNC-Driver-Ready)).
  - Gamescope flips fullscreen games directly over DRM/KMS using hardware color-management planes for VRR+HDR ([ValveSoftware/gamescope](https://github.com/ValveSoftware/gamescope)). DXVK relies on `VK_EXT_graphics_pipeline_library` (GPL), while Fossilize 2026 field bugs exposed 22–23 GB RAM OOM kills ([Fossilize #312](https://github.com/ValveSoftware/Fossilize/issues/312)).

---

## 3. Deep Self-Q&A for KiraOS `v0.1.0-alpha`

1. **Q: How should `kira_wine` and `kira_shader` deliver SteamOS-class 1% lows without OOM kills?**
   **A:** Auto-probe `/dev/ntsync` in `kira_wine` with clean `fsync`/`futex2` fallback; rely on GPL in `kira_dxvk` for DX9–11 and cap local DX12 shader replay in `kira_shader` under a `<= 2 GB` cgroup memory ceiling with per-worker timeouts.
2. **Q: When should KiraOS use namespaces (`kira-run`) vs. KVM microVMs (`crosvm`)?**
   **A:** Run native apps, PWAs, and host daemons in lightweight `minijail0`-style seccomp + Landlock + namespace sandboxes (zero 200 MB VM overhead); reserve KVM/`virtio-gpu` cross-domain VMs strictly for untrusted guest OS workloads.
3. **Q: How does `kira_ota` guarantee zero-brick upgrades like ChromeOS?**
   **A:** Enforce GPT `priority`/`tries`/`successful` transitions across A/B slots, verify the inactive slot's trailing `dm-verity` tree before switching `priority`, and commit `successful=1` only after `kira-init` health checks pass.
