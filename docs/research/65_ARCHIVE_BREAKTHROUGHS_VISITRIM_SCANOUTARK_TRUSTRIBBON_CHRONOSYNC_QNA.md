# Study 65 — Wave 23 (Cycle 8) 3-Layer Local Archive Breakthroughs: `Kira-VisiTrim`, `Kira-ScanoutArk`, `Kira-TrustRibbon` & `Kira-Chronosync`

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; zero 7th daemon; 4–8 GiB RAM laptops)
**Clean-Room Policy:** Strict architectural analysis from local archives (`win2k-master.zip`, `nt5src-master.zip`); **zero** proprietary source copy-paste. All 16 sampled archive paths verified via Python `zipfile` by Critic C1.

---

## 1. Study N68 — Win2K Memory Manager (`private/ntos/mm/`) $\to$ **`Kira-VisiTrim`** (**87.0 / 100 — #1, 2/2 `BUILD_NOW`**)

### Layer 1: Clean-Room Archive Deep Dive (`win2k-master.zip`)
- **Scope:** `win2k-master/private/ntos/mm/` (`109` files verified).
- **Mechanisms & Failure Modes:**
  - **Working Set Trimmer (`wsmanage.c`, `wslist.c`, `wstree.c`, `mi.h`):** `MmWorkingSetManager` walks `MmWorkingSetExpansionHead`, clears PTE access bits via `MiAgeAndEstimateAvailableInWorkingSet`, and calls `MiTrimWorkingSet` when `MmAvailablePages < DesiredFreeGoal`. Suffers a **high-priority thrash loop** when `MM_WS_EXPANSION_IN_PROGRESS` blocks expansion while a high-priority thread repeatedly faults, plus **suspend-APC deadlocks** requiring APCs disabled under WS locks.
  - **VAD Splay Tree (`vadtree.c`, `addrsup.c`):** Unbalanced splay rotations mutate pointers even on read lookups (`MiLocateAddress`), forcing exclusive `AddressCreationMutex` + `WorkingSetMutex` serialization.
  - **Prototype PTEs & Page Coloring (`pagfault.c`, `sectsup.c`, `pfnlist.c`, `modwrite.c`):** Shared `MMPTE_PROTOTYPE` arrays suffer nested-fault self-deadlocks (`NestedFaultCount`/`ApcNeeded`) and 20-retry I/O purge livelocks; dirty mapped-file writeback can fault for free frames under zero-free-page exhaustion, forcing a split `MiMappedPageWriter`.

### Layer 2: 2025–2026 Live Internet Frontier
- **Linux MGLRU, Maple Tree VMA & `process_madvise(2)`:** RCU-safe 256 B Maple Tree VMAs (`lock_vma_under_rcu()`, [Linux Kernel Docs](https://docs.kernel.org/mm/process_addrs.html)); `process_madvise(2)` (`MADV_COLD`/`MADV_PAGEOUT` via `pidfd`, [man7 Sep 2026](https://man7.org/linux/man-pages/man2/process_madvise.2.html)); Linux 7.3 zsmalloc/zswap lock splits ([LWN Mar 2026](https://lwn.net/Articles/1060967/), [Phoronix Aug/Oct 2026](https://www.phoronix.com/news/Linux-7.3-MM), [Zswap Batch Writeback](https://www.phoronix.com/news/Faster-Zswap-Batch-Writeback-IO)). `CVE-2026-143560` ([Threat Radar Dec 2026](https://radar.offseq.com/threat/cve-2026-143560-mmvma-undo-userfaultfd-unmap-preparation-when-unmapping-fails-in-linux-kernel-a19e2d5a841e0efa)) cautions against `userfaultfd` in PID 1.
- **macOS Jetsam & Android LMKD:** XNU compressor + Jetsam still SIGKILLs workloads like `oMLX` on `vm-compressor-space-shortage` ([oMLX #702, Apr 2026](https://github.com/jundot/omlx/issues/702)); Android LMKD pairs PSI + `pidfd` ([Android Developers Oct 2026](https://developer.android.com/topic/performance/memory/guide/kswapd-lmkd-interaction)) but falls back to destructive `SIGKILL`.
- **LLM GGUF `mmap` Thrashing Cliff:** Under 2–7 GiB RAM pressure, indiscriminate `mmap` suffers a page-cache hit-ratio cliff (`42%` $\to$ `<1%`); **DUAL-BLADE** ([arXiv:2604.26557, Apr 2026](https://arxiv.org/pdf/2604.26557)) cuts prefill 33.1% and decode 42.4% by separating hot vs. cold tensors.

### Layer 3: KiraOS-First Novel Invention — `Kira-VisiTrim` (Hardened Post-Critic Spec)
- **Why Novel:** Extends Wave 28's `Kira-MGLRU-PSI` and `kira_gguf_shard_win` by coupling **Compositor Surface Occlusion (`FOCUSED`/`VIS_BG`/`OCCLUDED`/`MINIMIZED`) + Live Local LLM Phase (`IDLE`/`PREFILL`/`DECODE`) + Surgical `process_madvise` Trimming with 2000 ms Refault Hysteresis**—eliminating Jetsam/LMKD `SIGKILL` and the `<1%` GGUF page-cache cliff with zero 7th daemon.
- **Mandatory Critic C1 + C2 Hardening Directives (Before Merge in Wave 29):**
  1. **Split-Page Anti-Livelock Ledger (C1):** Split the ledger into **two** 4 KiB `memfd` pages—`compositor_vis.shm` (`kira-compositor` RW, `kira-init`/`kira-ctl` RO) and `ai_phase.shm` (`kira-ai` RW, `kira-init`/`kira-ctl` RO)—so a compromised `kira-ai` can never leave `seq` odd to livelock PID 1; cap seqlock reads at `<=3` retries with fail-safe skip. Consolidate all future cross-binary telemetry into this single shared ledger (preventing 5x SHM proliferation).
  2. **PID-Reuse TOCTOU & `/proc` Cap (C1 + C2):** Verify `/proc/<pid>/stat` `starttime` before `process_madvise()`; cap `/proc/<pid>/maps` scans to `<=1 Hz` reusing `kira_proc_maps.c`; handle `ENOSYS`/`EPERM` gracefully.
- **Final Budget & KPIs:** `<=240 LOC` pure C11 across `kira-init`/`kira-compositor`/`kira-ai`/`kira-ctl`; `16 KiB` total RAM; `0` OOM kills on 4 GiB RAM with 4-tab browser + 4B Q4 GGUF; `>=35%` lower p95 decode latency under 85% RAM pressure; `<0.8 ms` trim tick.

---

## 2. Study N63 — NT5 Display Miniport / VideoPort (`drivers/video/ms/`) $\to$ **`Kira-ScanoutArk`** (**86.0 / 100 — #2, 2/2 `BUILD_NOW`**)

### Layer 1: Clean-Room Archive Deep Dive (`nt5src-master.zip`)
- **Scope:** `nt5src-master/Source/XPSP1/NT/drivers/video/ms/` (`1,221` files across 21 subdirs: `port/`, `3dlabs/`, `ati/`, `s3/`, `vga/`, `framebuf/`).
- **Mechanisms & Failure Modes:**
  - **Synchronous `IRP -> VRP` Pipeline (`port/videoprt.c`, `3dlabs/perm2/disp/enable.c`, `mini/permedia.c`):** GDI DDI hooks (`DrvEnablePDEV`, `DrvAssertMode`) issue `EngDeviceIoControl` translated into serialized synchronous `VIDEO_REQUEST_PACKET`s (`HwStartIO`), causing head-of-line blocking on slow I2C/DDC reads and non-atomic mode-setting without `TEST_ONLY`.
  - **Pre-TDR `0xEA` Hang Architecture (`port/videoprt.c`, `port/ops.c`, `port/dump.c`):** Uses `\BaseNamedObjects\StuckThreadEvent`, registry `ShutdownCount`, and `KeRegisterBugCheckReasonCallback` for BSOD `0xEA` (`THREAD_STUCK_IN_DEVICE_DRIVER`), synchronously flushing `MEMORY.DMP` while wedged. Static `HwResetHw[6]` only restores VGA on reboot—zero live engine/client isolation.

### Layer 2: 2025–2026 Live Internet Frontier
- **Linux DRM Device Wedging (`drm_dev_wedged_event`):** Structured `WEDGED=rebind,bus-reset` uevents + `drm_wedge_task_info` ([Kernel DRM UAPI](https://docs.kernel.org/gpu/drm-uapi.html), [DRM Internals](https://docs.kernel.org/gpu/drm-internals.html)), yet 2026 `flip_done timed out` / Linux 7.2 DRM scheduler regressions still kill Wayland sessions ([Linux Journal Aug 2026](https://www.linuxjournal.com/content/linux-72-reverts-drm-scheduler-change-after-serious-gpu-regressions)).
- **Explicit Sync & Fault-Class Standby Recovery:** `linux-drm-syncobj-v1` ([Wayland Explorer](https://wayland.app/protocols/linux-drm-syncobj-v1)) eliminates implicit-sync races; macOS WindowServer still deadlocks after repeated `gpuRestart` storms ([WhateverXe #126, Nov 2026](https://github.com/b00t0x/WhateverXe/issues/126)); [arXiv:2605.26461 (Oct 2026)](https://arxiv.org/abs/2605.26461) proves fault-class separation + standby state sharing yields `355 ms` zero-outage recovery.

### Layer 3: KiraOS-First Novel Invention — `Kira-ScanoutArk` (Hardened Post-Critic Spec)
- **Why Novel:** Orthogonal to Wave 28's `Kira-WaylandFifoLock` and `Kira-ExposeMica`. Unifies (1) non-blocking `timeout_nsec=0` per-surface explicit-sync **Fence-Lease Quarantine** (`250 ms` UI / `1000 ms` gaming, 3 strikes), (2) a **256 B LKG Atomic KMS Blueprint + Zero-Blackout CPU Survival Scanout** inside `kira-compositor` keeping 100% of Wayland client fds alive across GPU hangs, and (3) a **Bounded 3-Rung Wedge Recovery Ladder** (`<=3` resets / `60 s` $\to$ `ARK_PINNED_SW`) inside `kira-init`.
- **Mandatory Critic C1 + C2 Hardening Directives (Before Merge in Wave 29):**
  1. **`pidfd` & DRM-Class PCI Allowlist (C1):** Replace raw `client_pid` IPC with `pidfd` (`SCM_RIGHTS`) + `pidfd_send_signal` (anti-PID-reuse TOCTOU); allow `kira-init` PCI `unbind`/`reset` **only** for PCI BDFs received via kernel-origin (`nl_pid == 0`) DRM class `0x0300xx` uevents (prevents NVMe/NIC DoS).
  2. **Lock-Screen Privacy Guard (C1):** Survival Scanout (`/dev/fb0`/dumb-buffer) **must** check `kira_wl_fifo_lock` session-lock state first so locked desktop frames never leak.
  3. **Anti-Bloat Trim (C2):** Reuse existing `kira_sdf_gfx.c`/`fb.c` for Survival Mode (zero new renderer) and replace the 32 B SHA-256 mode hash with 8 B CRC32C.
- **Final Budget & KPIs:** `<=320 LOC` trimmed across `kira_scanout_ark.c` + `kira_uevent.c`/`kira_init.c`; `<=4.5 KiB` static RAM (`0 B` frame-loop heap); `0 ms` main-thread stall on hung client; `<33 ms` wedge-to-survival handoff; `<180 ms` HW re-promotion via `DRM_MODE_ATOMIC_TEST_ONLY`.

---

## 3. Study N61 — NT5 CryptoAPI / Authenticode (`ds/security/cryptoapi/`) $\to$ **`Kira-TrustRibbon`** (**75.0 / 100 — #3, 2/2 `BUILD_NEXT`**)

### Layer 1: Clean-Room Archive Deep Dive (`nt5src-master.zip`)
- **Scope:** `nt5src-master/Source/XPSP1/NT/ds/security/cryptoapi/` (`2,121` non-dir files audited).
- **Mechanisms & Failure Modes:** `CCertChainEngine::LockEngine()` (`pki/chain/chain.h`, `chain.cpp`), `OfflineUrlCacheCriticalSection` (`pki/rpor/offurl.cpp`), and `catcache.cpp` serialize concurrent verifications. `MSREVOKE_TIMEOUT` (`15,000 ms`, `pki/rpor/msrevoke.cpp`) and `20,000 ms` URL retrieval timeouts (`callctx.h`) stall execution/login on captive portals and silently soft-fail. `mincrypt/lib/verfile.cpp` hardcodes MD5/SHA1 with zero revocation; DPAPI (`secstor/dpapisvc/dpapi.cpp`, `keyman.cpp`) uses SID-only isolation without binary-identity binding.

### Layer 2: 2025–2026 Live Internet Frontier
- **Offline Bundles, `fs-verity`, PQ-MTC & CRLite Clubcard:** Cosign v3.1.3 offline bundles ([sigstore/cosign](https://github.com/sigstore/cosign), [OneUptime Aug 2026](https://oneuptime.com/blog/post/2026-08-11-verify-cosign-air-gapped-sigstore-bundles/view)); Linux `fs-verity` `O(1)` `FS_IOC_MEASURE_VERITY` + `composefs` sealing ([Kernel Docs](https://docs.kernel.org/filesystems/fsverity.html), [Scrivano Jun 2026](https://scrivano.org/posts/2026-06-05-sealing-with-composefs/)); Apple Static Trust Caches ([Apple Security](https://support.apple.com/en-in/guide/security-pdf/sec7d38fbf97/web)); RFC 9881 ML-DSA `>12 KiB` chain bloat vs. Merkle Tree Certificates ([ML-DSA Guide 2026](https://fullyqualified.eu/en/guides/ml-dsa-certificates/)); Mozilla CRLite 2-level Ribbon cascades (`Clubcard`, [Mozilla Hacks Aug 2025](https://hacks.mozilla.org/2025/08/crlite-fast-private-and-comprehensive-certificate-revocation-checking-in-firefox/), [SIGCOMM '26](https://taejoong.github.io/files/publications/fooda-2026-tls.pdf)).

### Layer 3: `Kira-TrustRibbon` (Queued for Wave 30 After Mandatory Hardening)
- **Core Idea:** Zero-ASN.1 fixed-size Merkle Inclusion Tickets stapled to ELF binaries + lock-free `mmap()` 2-level Ribbon revocation + execution-coupled vault HKDF (`HKDF(master_key, fsverity_root || signer_id || epoch_id)`), instantly locking out revoked publisher binaries offline.
- **Why `BUILD_NEXT` (Wave 30) & Required Fixes:** (1) Codebase has `kira_ed25519.c` only—**drop ML-DSA-65** (`~1,800 LOC` hidden bloat) and keep a reserved PQ flag for now; (2) raise `KIRA_MTC_DEPTH` from `4` (16 leaves!) to `>=16` with RFC 6962 `0x00`/`0x01` domain separation; (3) enforce `execveat(fd, "", ..., AT_EMPTY_PATH)` + `FS_IOC_MEASURE_VERITY` + `kira_tpm2.h` monotonic epoch anti-rollback; (4) cap Ribbon at `<=64 KiB`.

---

## 4. Study N67 — NT5 DirectX (`multimedia/directx/`) $\to$ **`Kira-Chronosync`** (**71.5 / 100 — #4, `DEFER` / Salvage**)

### Layer 1: Clean-Room Archive Deep Dive (`nt5src-master.zip`)
- **Scope:** `nt5src-master/Source/XPSP1/NT/multimedia/directx/` (`7,501` files).
- **Mechanisms & Failure Modes:** `CD3DDDIDX6::FlushStates` (`dxg/d3d8/fe/ddi.cpp`, `ddidx8.cpp`) busy-spins on `DDERR_WASSTILLDRAWING` without timeline wait-fds; `CDriverSurface::InternalLockRect` (`fw/surface.cpp`) drains the full GPU pipeline; `DD_Surface_Flip` (`dd/ddraw/main/ddsurf.c`) holds global `ENTER_DDRAW`/`Win16Lock`; `CSwapChain::Present` (`fw/swapchan.cpp`) lacks target presentation timestamps; `CDirectSoundSecondaryBuffer` (`dsound/dsound/dsbuf.cpp`, `dsclock.cpp`, `synch.cpp`) decouples audio phase from VBlank.

### Layer 2: 2025–2026 Live Internet Frontier
- `VK_KHR_present_wait2` & `VK_EXT_present_timing` ([Khronos Dec 2025](https://www.khronos.org/blog/vk-ext-present-timing-the-journey-to-state-of-the-art-frame-pacing-in-vulkan), [Android Frame Pacing Jun 2026](https://developer.android.com/games/develop/vulkan/frame-pacing-extensions)); Wayland `linux-drm-syncobj-v1` & `wp-tearing-control-v1` ([Wayland Explorer](https://wayland.app/protocols/tearing-control-v1), [Gamescope #1631](https://github.com/ValveSoftware/gamescope/issues/1631)); DXVK GPL & VKD3D-Proton cache ([DXVK](https://github.com/doitsujin/dxvk/releases), [vkd3d-proton](https://github.com/HansKristian-Work/vkd3d-proton/blob/master/libs/vkd3d/cache.c)); Apple `CAMetalDisplayLink` ([Apple Docs](https://developer.apple.com/documentation/quartzcore/cametaldisplaylink)) & [arXiv:2611.17294](https://arxiv.org/html/2611.17294).

### Layer 3: `Kira-Chronosync` Verdict — `DEFER` & Surgical Salvage
- **Critic Verdict (C1: 76, C2: 67):** **Cut** the `16 MiB` PSO-delta LRU cache (too heavy for 4 GiB laptops), noisy PSO-time predictor, unauth CPU boost, and audio-phase coupling. Enforce `F_SEAL_SHRINK|F_SEAL_GROW` on any shared `memfd` (prevents malicious game `ftruncate` $\to$ `SIGBUS` compositor crash). **Salvage only `~130 LOC`** of adaptive `<0.8 ms` single-frame `wp-tearing-control-v1` hysteresis inside `kira_wl_fifo_lock.c` after `N63` settles `drm_syncobj`.
