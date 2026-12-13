# Study 33: Cross-OS Live Internet Frontier — Aluminium OS / Liquid Glass UX, Hardware Privacy Dot / USB4 DMA, NPU/`dmem` AI Scheduling & Wave 11 Peer-Reward Scoreboard (`v0.1.0-alpha`)

**Wave:** Research Wave 11 (10-Agent Cross-OS Live Internet Deep Research, 8 Researchers + 2 Peer-Reward Critics)  
**Date:** December 8, 2026 | **Clean-Room Policy:** Upstream documentation & clean-room C11 architecture only.

---

## 1. Live Web-Grounded Frontier Summary

### A. Aluminium OS, Apple Liquid Glass, Niri/COSMIC & GNOME Newton
- **Aluminium OS (2025–2026):** Google's Android-based AI-first desktop OS targeting trusted testers in 2026, full release in 2028, and ChromeOS phase-out by 2034 ([9to5Google, Nov 2025](https://9to5google.com/2025/11/24/google-android-pc-aluminium-os/), [9to5Google, Feb 2026](https://9to5google.com/2026/02/03/chromeos-phased-out-court-docs-android-desktop-pcs/)).
- **Apple Liquid Glass Legibility Lesson:** macOS Tahoe 26.0's high-transparency glass caused contrast failures, forcing Apple to add a Clear/Tinted toggle in 26.1 ([Apple Support](https://support.apple.com/en-in/122868)) and a continuous opacity slider in macOS 27 beta; Apple HIG strictly confines glass to chrome/controls, never content ([Apple HIG Materials](https://developer.apple.com/design/human-interface-guidelines/materials)).
- **Niri & COSMIC Windowing:** [Niri](https://github.com/niri-wm/niri) scrollable tiling prevents resize thrash on window open and uses shared-wallpaper Xray blur during motion ([Niri Window Effects](https://github.com/niri-wm/niri/wiki/Window-Effects)). [COSMIC](https://system76.com/cosmic) bug history (`#1911`, `#3647`) proves floating rules must match unified Wayland + Xwayland + PiP metadata.
- **GNOME Newton & Android AppFunctions:** [Newton](https://blogs.gnome.org/a11y/2024/06/18/update-on-newton-the-wayland-native-accessibility-project/) replaces D-Bus AT-SPI2 with compositor-brokered push accessibility over Wayland, while [Android AppFunctions](https://developer.android.com/ai/appfunctions) exposes permission-gated typed local actions without screen-scraping.

### B. Zero-Copy Camera Privacy Dot, Bluetooth LE Audio (`BTPROTO_ISO`) & USB4 DMA Guard
- **`libcamera` + PipeWire + Hardware Privacy Indicators:** [`org.freedesktop.portal.Camera`](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Camera.html) brokers scoped PipeWire FDs carrying `libcamera` `SPA_DATA_DmaBuf` planes ([PipeWire SPA](https://docs.pipewire.org/group__spa__param.html)). Apple's MacBook Neo couples A18 Pro silicon with on-screen indicators ([Apple Platform Security, Mar 2026](https://support.apple.com/guide/security/mac-on-screen-camera-indicator-light-sec75a2d237d/web)) prioritizing Green (Camera) > Orange (Mic) > Purple (System Audio).
- **Linux `BTPROTO_ISO` (LC3):** `socket(AF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_ISO)` + `BT_ISO_QOS` + `SOF_TIMESTAMPING_TX_COMPLETION` enables controller-clock-locked 10–20 ms LC3 pacing ([Linux `bluetooth.h`](https://github.com/torvalds/linux/blob/master/include/net/bluetooth/bluetooth.h)).
- **USB4 / Thunderbolt IOMMU Protection:** Linux exposes `/sys/bus/thunderbolt/devices/domainX/iommu_dma_protection`, `security` (`user`/`secure`), and `deauthorization`, paired with `iommu=force`, `iommu.strict=1`, and `swiotlb` granule alignment ([Kernel USB4/Thunderbolt Docs](https://docs.kernel.org/admin-guide/thunderbolt.html), [`swiotlb`](https://docs.kernel.org/core-api/swiotlb.html)).

### C. Local AI NPU/GPU Scheduling & Unified Memory QoS (`dmem` Cgroup)
- **Apple MLX & CoreML:** `set_wired_limit` prevents UMA swap thrash ([MLX Docs](https://ml-explore.github.io/mlx/build/html/python/_autosummary/mlx.core.set_wired_limit.html)); `MLComputeUnits.cpuAndNeuralEngine` keeps GPU queues 100% clear during rendering.
- **Linux `accel` (`amdxdna` / `ivpu`) & Vulkan Preemption:** `amdxdna` provides PASID-isolated columns + 30 ms HWS quantum ([Kernel AMD NPU Docs](https://docs.kernel.org/accel/amdxdna/amdnpu.html)); Intel `ivpu` caps non-root apps at 64 contexts / 127 doorbells in Linux 7.1 ([Phoronix](https://www.phoronix.com/news/Intel-NPU-Restrictions-Linux-71)). Vulkan 1.4 promotes `VK_QUEUE_GLOBAL_PRIORITY_LOW` (128) ([Khronos](https://registry.khronos.org/vulkan/specs/latest/man/html/VkQueueGlobalPriority.html)) and `VK_KHR_cooperative_matrix`.
- **Linux `dmem` Cgroup (6.14–7.3+):** Accounts VRAM per DRM region ([Kernel cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)); Linux 7.3 landed asymmetric TTM eviction (protected compositor/game evicts unprotected background LLM buffers) ([Phoronix](https://www.phoronix.com/news/More-Aggressive-TTM-Linux-7.3)) and synchronous `dmem.max` reclaim ([LWN](https://lwn.net/Articles/1084450/)).

---

## 2. Full Wave 11 2-Critic Peer-Reward Scoreboard (`C1`–`C16`, `0–100`)

| Rank | ID | Proposal | Critic 1 (Sec/Bloat) | Critic 2 (UX/Perf) | Combined | Final Verdict & Exact Trim |
| :---: | :---: | :--- | :---: | :---: | :---: | :--- |
| **1** | **C7** | `kira-ipc-shm` (`libkiraipc.a`) | 90 | 91 | **90.5** | **`BUILD_NOW`** — Trim `AF_VSOCK`; ~850-LOC `AF_UNIX` + sealed `memfd` + `SO_PEERCRED` quotas |
| **2** | **C13** | Max-`zpos` DRM Privacy Dot + Camera Gate | 87 | 83 | **85.0** | **`BUILD_NOW`** — Add 0-overlay compositor top-layer fallback + 50 ms non-blocking timeout |
| **3** | **C5** | `kira-blastdoor` Compute-Only Parser | 86 | 84 | **85.0** | **`BUILD_NOW`** — Fold into `kira-run --worker`; warm pool for known, fresh `execve` for unknown |
| **4** | **C1** | `mseal(2)` RO Arena + Zero-`/proc` Audit | 88 | 81 | **84.5** | **`BUILD_NOW`** — Runtime `ENOSYS` probe; audit on capsule spawn only |
| **5** | **C3** | `open_tree` Firmlinks + `FICLONE` + `fs-verity` | 84 | 76 | **80.0** | **`BUILD_NOW`** — Ship firmlinks + `FICLONE` (ext4 fallback); single-path `fs-verity` exec gate |
| 6 | **C10** | `kira-sync-handoff` (`uint16_t` -> `N8`) | 82 | 66 | **74.0** | `BUILD_NEXT` — EFI/pstore reason codes + advisory ESRT; drop `cros_ec` & hard PCR latch |
| 7 | **C14** | `kira_usb` USB4/TBT Netlink DMA Guard | 83 | 62 | **72.5** | `BUILD_NEXT` — Fold into `kira-init`; advisory IOMMU; block *new* tunnels while locked |
| 8 | **C4** | Global CFI/PAC Flags + `dxil-spirv` Worker | 71 | 74 | **72.5** | `BUILD_NEXT` — Land CFI/PAC compiler flags now; drop `kira_upscale_desc_t` |
| 9 | **C11** | `kira-glass-luma` WCAG Contrast Chrome | 48 | 86 | **67.0** | `BUILD_NEXT` — Ship `<100`-LOC 4x4 mip WCAG `>=4.5:1` luma solver; defer heavy shaders/Xray |
| 10 | **C16** | Preemptive NPU + Vulkan `LOW` Dispatcher | 34 | 79 | **56.5** | `DEFER_TRIM` — Keep `/dev/accel` + standard `VK_QUEUE_GLOBAL_PRIORITY_LOW`; drop `VK_NV_*` & audio-quantum coupling |
| 11 | **C2** | `DAMON_RECLAIM` + `iou-zcrx` NIC Rx | 54 | 44 | **49.0** | `DEFER_TRIM` — Drop `iou-zcrx`; benchmark 80-LOC `DAMON_RECLAIM` vs zram+MGLRU |
| 12 | **C15** | `dmem` Cgroup + Linux 7.3+ TTM Governor | 42 | 55 | **48.5** | `DEFER_TRIM` — Fold PSI + `memory.high`/`low` into `N2`; defer Linux 7.3+ `dmem` handshakes |
| 13 | **C12** | `kira-semctx` Semantic Tree & Actions | 58 | 34 | **46.0** | `DEFER_TRIM` — Defer to v0.2+; bridge AT-SPI2/portals & reuse `N6` tickets |
| 14 | **C6** | `kira-lockdown` + `kira-ai-attest` TEE | 38 | 38 | **38.0** | `REJECT` — Salvage only opt-in `KIRA_LOCKDOWN=1` + `KIRA_IPC_SCENE_QUIET` |
| 15 | **C8** | `kira-sysmodd` APEX Live-Swap Daemon | 22 | 28 | **25.0** | `REJECT` — Duplicates `N5` + live-swap mmap races |
| 16 | **C9** | `kira-vmm-gfx` Custom C11 KVM VMM | 12 | 19 | **15.5** | `REJECT` — 30k+ LOC `crosvm` rewrite & VM-escape trap |
