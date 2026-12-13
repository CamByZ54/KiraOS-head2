# Study 124 — Linux 6.12+/7.0, Android 15/16, ChromeOS & Aluminium OS Live-Internet Research (`v0.1.0-alpha`)

**Date:** 2026-12-12  
**Scope:** Part B of 10-Agent Live-Internet Cross-OS Study (`R7`–`R10`, plus Master 10-Agent Scoreboard uniting Studies `123`–`124`).  
**10-Agent Mean Score:** **`83.40 / 100`** (`3` `BUILD_NOW`, `7` `BUILD_NEXT`, `0` `DEFER`, `0` `REJECT`).  
**Charter Alignment:** Strict `v0.1.0-alpha`, clean-room modular C11 (`0 B` static `.bss`, caller-owned state), adaptive Tier 1 (Haswell 2C/2T, 8 GB RAM, ~113 MB VRAM, no TPM 2.0 required) & Tier 2 (modern multi-core P/E-core, TPM 2.0, Vulkan 1.3/1.4 dGPU).

---

## R7 — `Kira-Linux7-SchedExt-Energy` (Score: **81 / 100** — Verdict: **`BUILD_NEXT`**)

### 1. Linux `6.12+/7.0` `sched_ext` vs EEVDF (Tier 1 2C/2T & Tier 2 Hybrid)
- Upstream `sched_ext` landed in 6.12 ([Kernel Docs](https://docs.kernel.org/scheduler/sched-ext.html), [sched-ext/scx](https://github.com/sched-ext/scx)); 6.19 added per-CPU bypass DSQs and hardlockup hooks ([Phoronix 6.19](https://www.phoronix.com/news/Linux-6.19-sched-ext)); 7.0–7.1 hardened scalability ([Phoronix 7.0](https://www.phoronix.com/news/Linux-7.0-Changes), [Phoronix 7.1](https://www.phoronix.com/news/Linux-7.1-AI-Sched-Ext-Fixes)); 7.3 flattened EEVDF cgroups onto one runqueue to cut frametime spikes on older CPUs ([Phoronix 7.3](https://www.phoronix.com/news/Linux-7.3-Flattens-The-Pick)).
- **`scx_lavd`** excels on Tier 2 hybrid P/E-core CPUs via latency-criticality deadlines and Energy Model Aware Scheduling (EMAS) core compaction ([Igalia LAVD](https://blogs.igalia.com/changwoo/sched-ext-a-sketch-of-the-scx-lavd-scheduler-part-3/), [LWN 2026](https://lwn.net/Articles/1078380/)). On Tier 1 2C/2T Haswell, native **EEVDF** with flat cgroups avoids BPF overhead while `scx_bpfland` serves optional gaming mode ([CachyOS Wiki](https://github.com/CachyOS/wiki/blob/next/src/content/docs/configuration/sched-ext.mdx)).

### 2. Adversarial Self-Q&As
1. **BPF Stall / Watchdog Fallback:** Default 30 s `watchdog_timeout_ms` freezes interactive desktops ([Kernel Docs](https://docs.kernel.org/scheduler/sched-ext.html), [scx #1202](https://github.com/sched-ext/scx/issues/1202)). **Mitigation:** Enforce `watchdog_timeout_ms = 5000`, log fallback events locally, and lock a 60 s EEVDF cooldown after 2 stalls.
2. **2C/2T Audio/Compositor Starvation Under Compiles:** Background `make -j4` saturates both Haswell threads and pollutes interactive queues. **Mitigation:** Flat 2-level cgroup separation (`kira-interactive` weight 400 vs `kira-batch` weight 50 + `cpu.max` 75% during active media/compositor sessions).
3. **Unprivileged Cgroup / Sleep-Wake Spoofing:** Hostile threads inflate `cpu.weight` or issue micro-sleeps to spoof high `wait_freq`. **Mitigation:** Clamp untrusted slices (`cpu.weight <= 100`, no `CAP_SYS_NICE`) and decay interactive boost if sustained utilization exceeds 40% over 250 ms.

### 3. Clean-Room Layer-3 C11 Architecture
Caller-owned `kira_sched_ctx_t` (`0 B` `.bss`): `topology.c` (Tier 1 vs Tier 2 capacity probe), `policy.c` (EEVDF default on 2C/2T, `scx_lavd` EMAS on hybrid), `watchdog.c` (5 s stall detector + EEVDF cooldown), and `cgroup_guard.c` (anti-spoof weight caps).

---

## R8 — `Kira-Android-Binder-Freezer` (Score: **86 / 100** — Verdict: **`BUILD_NEXT`**)

### 1. Android `15/16` Cached App Freezer & `BINDER_FREEZE` vs Waydroid on 8 GB PCs
- Android moves `CACHED` (`oom_score_adj >= 900`) apps into `cgroup.freeze` after 10 s while trimming memory beforehand ([Cached Apps Freezer](https://source.android.com/docs/core/perf/cached-apps-freezer), [Process Splitting](https://developer.android.com/topic/performance/memory/guide/process-splitting)).
- Kernel UAPI provides `BINDER_FREEZE`, `BINDER_GET_FROZEN_INFO`, and `BINDER_ENABLE_ONEWAY_SPAM_DETECTION` ([Linux binder.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/android/binder.h)); 2026 patched `CVE-2026-23184` (UAF on concurrent thaw after `BR_TRANSACTION_PENDING_FROZEN`) ([NVD CVE-2026-23184](https://nvd.nist.gov/vuln/detail/cve-2026-23184)). Freezing the entire Waydroid container stalls host Wayland compositors ([Waydroid #1940](https://github.com/waydroid/waydroid/issues/1940)), making per-app Binder-aware freezing + `memory.reclaim` essential on 8 GB hosts.

### 2. Adversarial Self-Q&As
1. **Sync Binder Deadlock vs Frozen Service:** Freezing `cgroup.freeze` before draining Binder causes deadlocks ([kernel/common binder.c](https://android.googlesource.com/kernel/common/+/3af7a2f61023/drivers/android/binder.c)). **Mitigation:** Strict two-phase sequence: `BINDER_FREEZE(timeout_ms=50)` -> check `sync_recv == 0` -> `cgroup.freeze=1`, aborting on `-EAGAIN` and auto-thawing on `BR_FROZEN_REPLY`.
2. **Async Oneway Ring Exhaustion / OOM:** Spamming `TF_ONE_WAY` fills the frozen target's async mmap buffer ([libhwbinder](https://android.googlesource.com/platform/system/libhwbinder/+/5006d0b4fdcf660c8fb73f97d317cdbe6b1aa6b6%5E%21/)). **Mitigation:** Enable oneway spam detection, coalesce redundant broadcasts, soft-thaw-drain at 50% async occupancy, and evict `CACHED` tier at 80%.
3. **Wake-Lock / Foreground-Service Abuse:** Apps pin `oom_score_adj = 200` via idle FGS/wake-locks ([Service Bindings](https://developer.android.com/topic/performance/memory/guide/service-bindings)). **Mitigation:** Host-authoritative FGS lease timeouts tied to KiraOS Wayland focus + active audio sinks, plus leaf `memory.reclaim`.

### 3. Clean-Room Layer-3 C11 Architecture
Caller-owned `kira_bfz_ctx_t` (`0 B` `.bss`, injected ops vtable for deterministic offline unit/fuzz tests): `kira_bfz_fsm.c` (two-phase freeze/thaw FSM), `kira_bfz_async.c` (async watermark + spam limiter), and `kira_bfz_policy.c` (FGS/wake-lock lease enforcer + `memory.reclaim`).

---

## R9 — `Kira-CrOS-VerifiedBoot-Rollback` (Score: **85 / 100** — Verdict: **`BUILD_NEXT`**)

### 1. ChromeOS `vboot_reference` vs UEFI Secure Boot & Non-TPM Haswell PCs
- Late-2026 [vboot_reference](https://chromium.googlesource.com/chromiumos/platform/vboot_reference/) hardened GPT header validation (`2c9d91f`), body signature checks (`4997bf4`), and `fw_other_slot_failed` tracking, pairing RO GBB flags ([2gbb_flags.h](https://chromium.googlesource.com/chromiumos/platform/vboot_reference/+/HEAD/firmware/2lib/include/2gbb_flags.h)) with TPM NV rollback spaces (`secdata_firmware`/`secdata_kernel`) and RW-A/B GPT `priority`/`tries`/`successful` attributes ([ChromeOS Boot Design](https://www.chromium.org/chromium-os/chromiumos-design-docs/boot-design/)).
- Commodity UEFI relies on `dbx` + `shim` SBAT ([HPE SBAT Advisory](https://support.hpe.com/hpesc/public/docDisplay?docId=a00134564en_us&docLocale=en_US)); June 2026 `CVE-2026-8863` showed pre-SBAT shims allow BYOVD downgrade until revoked ([Gigabyte Advisory 2423](https://www.gigabyte.com/in/security/security-advisory/2423)). Non-TPM Haswell PCs require honest tiered posture reporting.

### 2. Adversarial Self-Q&As
1. **Bricking a Solo PC via Strict Rollback Lock:** Advancing TPM NV or `dbx` before confirming boot health locks out unsigned recovery USBs ([Microsoft CVE-2023-24932](https://support.microsoft.com/en-us/servicing/os/windows/2023/03/how-to-manage-the-windows-boot-manager-revocations-for-secure-boot-changes-associated-with-cve-2023-24932)). **Mitigation:** Defer floor commit until healthy userspace calls `kira_vboot_bless()`, and provide a physically-present pre-boot Recovery Override that boots RAM-only recovery without unsealing user keys.
2. **Kernel Downgrade Without TPM 2.0:** Offline attackers can flip GPT priority back to an older signed kernel. **Mitigation:** Use UEFI authenticated NVRAM/SBAT when present; on legacy BIOS/non-TPM Haswell, enforce a signed Stage-2 floor manifest and surface an explicit `KIRA_POSTURE_SOFT_ONLY` indicator.
3. **Torn GPT Write on Power Loss:** Mid-update power loss corrupts Primary GPT CRC ([cgptlib GptRepair](https://chromium.googlesource.com/chromiumos/platform/vboot_reference/+/39910d062dffcd16683e0626dac1e7064991c7e5%5E!/)). **Mitigation:** Write inactive slot first, `fsync` Primary GPT + CRC32, then mirror Secondary GPT; verify header size, LBA bounds, and dual-CRC repair at boot.

### 3. Clean-Room Layer-3 C11 Architecture
Caller-owned `kira_vboot_ctx_t` (`0 B` `.bss`, zero `malloc`): `kira_slot_attr_t` (`priority`/`tries`/`successful`/`other_failed`/`rollback_ver`), `kira_rollback_ops_t` (`tpm2_nv`, `uefi_sbat`, `soft_signed`), `kira_gpt_verify_and_repair()`, and deferred `kira_vboot_bless()`.

---

## R10 — `Kira-Aluminium-WindowTiling-Shell` (Score: **89 / 100** — Verdict: **`BUILD_NOW`**)

### 1. Aluminium OS / ChromeOS Desktop Windowing vs macOS Tiling & Stage Manager
- Google converged ChromeOS and Android desktop windowing into Aluminium OS / Googlebook OS (Oct 2026, ARM64 + x64) ([Googlebook OS — Wikipedia](https://en.wikipedia.org/wiki/Googlebook_OS)), adopting ChromeOS `Partial Split` (2/3 + 1/3 zones) ([Chromium Partial Split](https://chromium.googlesource.com/chromium/src/+/37b823771a..9063d86518)) and `Faster Split Screen` Overview pairing ([Chromebook Help](https://support.google.com/chromebook/answer/177891?hl=en)).
- Android 16/17 override rigid app orientation/resizability restrictions on large screens (`sw >= 600dp`, games excluded) ([Android Developers](https://developer.android.com/develop/adaptive-apps/guides/app-orientation-aspect-ratio-resizability), [Android Developers Blog](https://android-developers.googleblog.com/2026/02/prepare-your-app-for-resizability-and.html)). Meanwhile, macOS Sequoia/Tahoe tiling omits thirds, Stage Manager adds overlapping clutter ([Apple Support](https://support.apple.com/guide/mac-help/use-stage-manager-mchl534ba392/mac)), and heavy translucent blur spikes `WindowServer` GPU load ([Reddit r/MacOS](https://www.reddit.com/r/MacOS/comments/1wgek2q/macos_27_golden_gate_bugs_and_issues_megathread/)).

### 2. Adversarial Self-Q&As
1. **Android `.apk` Resize Crash / Letterboxing:** Rapid drag-resize floods Activity recreation and clips top controls ([Android Media3 Scaling](https://developer.android.com/media/media3/ui/compose-scaling)). **Mitigation:** Coalesce drag-resize configures into 16 ms buckets (or commit-on-release for legacy `.apk`), render compositor-scaled preview during drag, and inject desktop caption-bar safe insets.
2. **Divider Drag Input-Region vs Visual Desync:** Visual transforms outpace client layout commits ([Analyze Split Screen](https://utzcoz.github.io/2020/05/29/Analyze-split-screen.html)). **Mitigation:** Hold pointer grab exclusively on the compositor divider surface during drag, clip client input regions to last committed buffers, and swap visual + input geometry atomically on VSync.
3. **Intel HD Haswell Blur Jank:** Multi-pass Gaussian/Kawase blur drops Haswell Wayland desktops to 30–45 fps ([KDE Bug 452119](https://bugs.kde.org/show_bug.cgi?id=452119)). **Mitigation:** Default to Fast Graphics zero-blur mode — opaque Light/Dark multi-accent surfaces, 1 px borders, dirty-rect damage tracking, and 0 ms snap outlines.

### 3. Clean-Room Layer-3 C11 Architecture
Caller-owned `KiraTilingShell` (`0 B` `.bss`): `kira_tiling_zone.c` (`1/2+1/2`, `2/3+1/3`, `1/3+2/3`, quarters, PiP with exact divider subtraction), `kira_tiling_divider.c` (atomic pointer-grab + VSync commit), `kira_tiling_compat.c` (APK resize throttling + caption insets), and `kira_tiling_theme.c` (Fast Graphics zero-blur Light/Dark multi-accent chrome).

---

## Master 10-Agent Peer-Reward Scoreboard (Studies `123`–`124`)

**10-Agent Mean Score:** **`83.40 / 100`** (`3` `BUILD_NOW`, `7` `BUILD_NEXT`, `0` `DEFER`, `0` `REJECT`)

| Rank | Agent | Layer-3 Invention | Primary Cross-OS Focus | Score | Verdict |
| :---: | :---: | :--- | :--- | :---: | :---: |
| **#1** | R5 | **`Kira-iOS-Entitlement-CodeDir`** | Apple AMFI `CodeDirectory`/`CDHash`/DER vs Linux `fs-verity`/`IMA`/`EVM` + JIT W^X | **90 / 100** | **`BUILD_NOW`** |
| **#2** | R1 | **`Kira-Darwin-VFS-Sandbox`** | macOS Seatbelt SBPL + Gatekeeper Quarantine vs Linux Landlock v6–v8 + `fanotify` + `memfd` | **89 / 100** | **`BUILD_NOW`** |
| **#2** | R10 | **`Kira-Aluminium-WindowTiling-Shell`** | Aluminium OS `Partial Split` (2/3+1/3) + Android 16/17 freeform vs macOS Tiling/Stage Manager | **89 / 100** | **`BUILD_NOW`** |
| **#4** | R8 | **`Kira-Android-Binder-Freezer`** | Android 15/16 `cgroup.freeze` + two-phase `BINDER_FREEZE` + async watermark (8 GB Waydroid) | **86 / 100** | **`BUILD_NEXT`** |
| **#5** | R9 | **`Kira-CrOS-VerifiedBoot-Rollback`** | ChromeOS `vboot_reference` GBB/TPM `secdata`/RW-A-B vs UEFI SBAT & non-TPM Haswell | **85 / 100** | **`BUILD_NEXT`** |
| **#6** | R2 | **`Kira-Metal-Mesh-Barriers`** | Metal 4 `MTLResidencySet`/barriers + KosmicKrisp vs Vulkan 1.3 + Haswell `crocus` 79 MB | **81 / 100** | **`BUILD_NEXT`** |
| **#6** | R7 | **`Kira-Linux7-SchedExt-Energy`** | Linux 6.12–7.3 `sched_ext` `scx_lavd`/`scx_bpfland` vs flat EEVDF (2C/2T & Hybrid P/E) | **81 / 100** | **`BUILD_NEXT`** |
| **#8** | R4 | **`Kira-iOS-MetalANGLE-UIKit`** | iOS `CATransaction`/`CADisplayLink` VRR vs Wayland `wp_presentation`/`commit-timing`/`fifo` | **80 / 100** | **`BUILD_NEXT`** |
| **#9** | R3 | **`Kira-Darling-Mach-Bootstrap`** | XNU `bootstrap_look_up`/`commpage`/Darling vs pure userspace `SOCK_SEQPACKET` + `vDSO` | **79 / 100** | **`BUILD_NEXT`** |
| **#10** | R6 | **`Kira-Mac-AudioUnit-MIDI2`** | CoreAudio `AUv3` XPC + `os_workgroup_t` + MIDI 2.0 UMP vs PipeWire 1.6 `pw-filter` | **74 / 100** | **`BUILD_NEXT`** |
