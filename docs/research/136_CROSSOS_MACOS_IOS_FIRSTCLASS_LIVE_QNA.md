# Cross-OS Live Internet Deep Research (Part A): macOS & iOS First-Class Architecture

- **Study ID:** 136
- **Date:** 2026-12-13
- **Target Baseline:** KiraOS `v0.1.0-alpha` (C11, GCC 15, `_FORTIFY_SOURCE=3`, 6 binaries `<= 4.000 MiB`, `0 B` new static `.bss`, clean-room only)
- **Scope:** 6 parallel live-internet researchers covering macOS & iOS first-class runtime, graphics, cryptography, virtualization, and shell IPC boundaries.

## Part A Peer-Reward Scoreboard (6 Agents — Mean: 77.67 / 100)

| Agent | Subsystem | Target KiraOS Files (In-Place Merge, `0 B` `.bss`) | Score | Verdict |
| :---: | :--- | :--- | :---: | :---: |
| **A3** | macOS WindowServer `CADisplayLink` / ProMotion VRR & ColorSync EDR | `src/compositor/kira_color_pipe.c`, `src/compositor/kira_drm_atomic.c` | **82** | `BUILD_NEXT` |
| **A6** | iOS SpringBoard ActivityKit / Dynamic Island IPC & WidgetKit Budgets | `src/init/kira_springboard.c`, `shell/` | **82** | `BUILD_NEXT` |
| **A2** | macOS `dyld4` Chained Fixups, ARM64e PAC & Hardened Runtime `MAP_JIT` | `src/runtime/apple/kira_dyld4_fixups.c`, `src/runtime/apple/kira_macho.c` | **78** | `BUILD_NEXT` |
| **A4** | macOS APFS Volume Keybags, Extent Encryption & FileVault Crypto-Shredding | `src/init/kira_seclave_vault.c`, `src/init/kira_apfs_clone.c` | **78** | `BUILD_NEXT` |
| **A5** | iOS `.ipa` `@rpath` Frameworks, `Assets.car` (`BOMStore`) & Launch Closures | `src/runtime/apple/kira_ipa.c`, `src/runtime/apple/kira_mac_bundle.c` | **78** | `BUILD_NEXT` |
| **A1** | macOS XNU Conclaves, `Virtualization.framework` & `Hypervisor.framework` | `src/runtime/vm/kira_cros_mvm.c`, `kira-run` | **68** | `BUILD_NEXT` |

---

## Agent A1 — macOS XNU Conclaves, `Virtualization.framework` & `Hypervisor.framework` (`68/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **XNU Conclaves & Secure Exclaves:** Apple's Nov 2026 architecture writeup confirms ExclaveKit address spaces are managed by per-conclave ExclaveCore launchers bound 1:1 to XNU tasks (`task_add_conclave()`); SPTM at Guarded Level 2 (GL2) enforces page-frame retyping (`SK_DEFAULT`, `SK_IO`, `SK_SHARED_RO`, `SK_SHARED_RW`) over `xnuproxy`/Tightbeam IPC ([Apple Security Research](https://security.apple.com/blog/secure-exclaves/), [arXiv 2510.09272](https://www.emergentmind.com/papers/2510.09272)).
- **Hypervisor & Virtualization Updates:** June 2025 Hypervisor.framework added 4 KiB Intermediate Physical Address (IPA) granularity ([Apple Hypervisor Updates](https://developer.apple.com/documentation/updates/hypervisor)). macOS 27 (WWDC26 Session 224) added Custom Virtio Devices (`VZCustomVirtioDeviceConfiguration`), DiskImageKit stacked CoW overlays (`.asifLayer`), USB passthrough, and built-in Linux Rosetta binary translation ([WWDC26 Session 224](https://wwdc.ai/2026/224), [Apple Rosetta Docs](https://developer.apple.com/documentation/virtualization/running-intel-binaries-in-linux-vms)). `virtiofs` still hits heavy-I/O `ENOENT` flakes, favoring CoW block overlays for build trees ([tart #567](https://github.com/openai/tart/issues/567)).

### Adversarial Self-Q&A
1. **Can KiraOS replicate XNU Conclave isolation on x86_64 Linux?** No GL2/SPTM hardware equivalent exists; mirror the 1:1 domain pattern via `seccomp-bpf` + Landlock + sealed `memfd` rings (`RO`/`RW` split) to contain VMM userspace escapes.
2. **Why does `virtiofs` fail on 4 GiB / 2-core hosts?** Double page-caching plus FUSE/virtqueue contention triggers OOM kills and `ENOENT` races; restrict `virtiofs` to small read-only translator shares and use CoW `virtio-blk` overlays for writable disks.
3. **What breaks with nested virt + VirGL 3D on 2-core / 4 GiB hosts?** L1/L2 exit storms starve physical cores and host shader compiler heaps push VMM RSS past 1.5 GiB; both must be capability-gated and disabled by default on `<= 4 GiB`.
4. **Does a Rosetta-style shared translator directory create a privilege escalation risk?** Yes—mount read-only (`O_RDONLY | MS_NOSUID`) with SHA-256 verification before VM launch.

### Clean-Room C11 Design Note
- Merge in-place (`~140 LOC`) into `src/runtime/vm/kira_cros_mvm.c` with a cacheline-aligned 64-byte stack-owned `kira_mvm_domain_cfg_t` (`0 B` `.bss`, `_Static_assert(sizeof == 64)`): `ipa_granularity_bytes` (`4096`/`16384`), `guest_ram_limit_bytes <= host_ram/2`, CoW base/overlay FDs, read-only share FD, and `seccomp_notify_fd`.
- **Deductions (-32):** `-12` hardware GL2 gap, `-8` 2-core/4 GiB nested/3D overcommit, `-7` `virtiofs` I/O reliability limits, `-5` VirGL command-stream scope risk.

---

## Agent A2 — macOS `dyld4` Chained Fixups, ARM64e PAC & Hardened Runtime `MAP_JIT` (`78/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **Chained Fixups & PAC:** `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`) encodes 64-bit rebase/bind chains (`DYLD_CHAINED_PTR_64`, `_64_OFFSET`) and ARM64e PAC metadata (`diversity:16`, `addrDiv:1`, `key:2`, `next:11`), capping `imports_count` below `0xFFFF`/`0xFFFFFF` ([dyld `fixup-chains.h`](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/fixup-chains.h), [`MachOAnalyzer.cpp`](https://github.com/apple-oss-distributions/dyld/blob/main/common/MachOAnalyzer.cpp)).
- **W^X & Linux Equivalents:** Apple Silicon toggles `MAP_JIT` pages per-thread via `pthread_jit_write_protect_np()` (SPRR/APRR) ([Apple Porting JITs](https://developer.apple.com/documentation/apple-silicon/porting-just-in-time-compilers-to-apple-silicon)). On Linux, `mseal()` (6.10+) seals VMAs read-only, while `pkey_mprotect()` gates execute permissions on ARM64 `FEAT_S1POE` (Linux 6.12+)—but x86_64 PKU (`PKRU`) **does not restrict instruction fetches** ([Linux `protection-keys.html`](https://docs.kernel.org/core-api/protection-keys.html)).

### Adversarial Self-Q&A
1. **How can crafted chained fixups cause OOB writes?** Malicious `next` strides can step past page/segment bounds or loop forever; enforce strictly monotonic forward offsets (`cur_off < next_off`) bounded by `min(page_size, seg_filesize)`.
2. **What breaks on `target + slide` + `high8` overflow?** Unchecked addition carries into bits `[63:56]` corrupting tag/canonical bits; validate `target < seg_vmsize` and use `__builtin_add_overflow`.
3. **Why does x86_64 `WRPKRU` silently break `MAP_JIT` W^X?** `PKRU` ignores instruction fetches; x86_64 requires dual-mapped `memfd` (`rw-` + `r-x`) aliases or serialized `mprotect()`, reserving `pkey_mprotect()` for ARM64 `FEAT_S1POE`.
4. **What happens with forged `imports_count`?** Unchecked multiplication overflows heap allocations; cap `imports_count` per format and validate `imports_offset + count * entry_size <= linkedit_size`.

### Clean-Room C11 Design Note
- Merge in-place into `src/runtime/apple/kira_dyld4_fixups.c` + `kira_macho.c` (`0 B` `.bss`, caller-stack `kira_fixup_ctx_t`). Decode bitfields via `memcpy` + shift/mask (zero bitfield UB under GCC 15 `_FORTIFY_SOURCE=3`). Seal `__DATA_CONST` with `mprotect(PROT_READ)` + `mseal()`.
- **Deductions (-22):** `-10` no native PAC hardware CFI on x86_64, `-7` x86_64 dual-mapped `memfd` TLB overhead, `-5` separate `dyld_shared_cache` stubbing still required for full GUI apps.

---

## Agent A3 — macOS WindowServer `CADisplayLink` / ProMotion VRR & ColorSync EDR (`82/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **Adaptive Sync & Pacing:** `CAMetalDisplayLink.Update` separates `targetTimestamp` (present deadline) from `targetPresentationTimestamp` (scanout) ([Apple `CAMetalDisplayLink.Update`](https://developer.apple.com/documentation/quartzcore/cametaldisplaylink/update)). Wayland pairs `presentation-time` (`variable_rate` flag `0x20`) with `fifo-v1` and `commit-timing-v1` ([Wayland `presentation-time`](https://wayland.app/protocols/presentation-time), [Wayland `fifo-v1`](https://wayland.app/protocols/fifo-v1)).
- **EDR Headroom & DRM Color Pipeline:** macOS computes live EDR headroom relative to current SDR white ([Apple EDR Docs](https://developer.apple.com/documentation/appkit/nsscreen/maximumextendeddynamicrangecolorcomponentvalue)). Linux 6.19-rc1 merged the prescriptive **DRM Color Pipeline API** (`COLOR_PIPELINE` + `drm_colorop` with explicit `BYPASS`) ([Linux `color_pipeline.html`](https://docs.kernel.org/gpu/rfc/color_pipeline.html)). Late-2026 Wayland client bugs show hardcoding 80 cd/m² SDR white or clamping `max_cll` to `reference_luminance` breaks HDR highlights ([SDL #16460](https://github.com/libsdl-org/SDL/issues/16460), [Brave #61967](https://github.com/brave/brave-browser/issues/61967)).

### Adversarial Self-Q&A
1. **Why does desktop VRR cause OLED/VA flicker?** Varying blanking intervals drift black-level gamma; default `VRR_ENABLED=0` for desktop composition and enable only for direct-scanout fullscreen media/games with hysteresis.
2. **What happens below `min_vfreq` (LFC cliff)?** Sudden 2x frame doubling spikes luminance; lock compositor pacing to integer `2x` repeat within 5% of EDID `vrr_min_hz`.
3. **How do low-end iGPUs collapse under 120 Hz HDR?** FP16 shader compositing exhausts memory bandwidth; probe `DRM_MODE_ATOMIC_TEST_ONLY` for plane offload and shed headroom to `1.0` (SDR) / 60 Hz after 3 consecutive frame misses.
4. **Why do EDR highlights clamp?** Compute `edr_headroom = out_max_nits / max(out_ref_nits, 1.0f)` dynamically and never overwrite client `max_cll`.

### Clean-Room C11 Design Note
- Merge in-place into `src/compositor/kira_drm_atomic.c` (per-CRTC `struct kira_vrr_state` inside heap output struct) and `src/compositor/kira_color_pipe.c` (`COLOR_PIPELINE` `drm_colorop` walker with legacy CRTC LUT fallback, `0 B` `.bss`, `.rodata` LUTs).
- **Deductions (-18):** `-8` DRM `COLOR_PIPELINE` kernel >= 6.19 maturity lag, `-6` panel-specific OLED flicker requires hardware QA beyond QEMU, `-4` staging Wayland protocol client quirks.

---

## Agent A4 — macOS APFS Volume Keybags, Extent Encryption & Crypto-Shredding (`78/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **APFS Keybags & Effaceable Storage:** FileVault wraps 256-bit per-file/extent keys under Secure Enclave class keys and an anti-replay effaceable wrapping key; wiping the effaceable key cryptographically shreds flash extents instantaneously ([Apple FileVault](https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web), [Apple Data Protection](https://support.apple.com/guide/security/data-protection-sece8608431d/web)). macOS 26 (Jan 2026) deprecates Institutional Recovery Keys in favor of escrowed Personal Recovery Keys (PRKs) ([Managing FileVault](https://support.apple.com/en-in/guide/security/sec8447f5049/web)).
- **Linux `fscrypt` v2 & LUKS2:** Linux `fscrypt` v2 merged hardware-wrapped key support (Apr 2025) with `blk-crypto` inline encryption ([Linux `fscrypt` Docs](https://docs.kernel.org/filesystems/fscrypt.html)). `FS_IOC_REMOVE_ENCRYPTION_KEY` reports `FILES_BUSY` if inodes remain open.

### Adversarial Self-Q&A
1. **Does zeroing a userspace buffer stop cold-boot/swap leaks?** No—use `mlock()` + `MADV_DONTDUMP`, `explicit_bzero()`, kernel `logon` keyrings, or `blk-crypto` hardware-wrapped keys.
2. **How do CoW snapshots break crypto-shredding?** Snapshots retain prior extent references and wrapped keys; fail with `EBUSY` or atomically purge referencing snapshots before destroying the epoch salt.
3. **Why isn't `FS_IOC_REMOVE_ENCRYPTION_KEY` instant?** Open FDs and dirty page-cache folios keep plaintext mapped (`FILES_BUSY`) until processes terminate or unmount completes.
4. **What causes silent TPM2 recovery-key lockout?** Wiping passphrase slots before verifying a TPM2 reboot or storing the recovery key inside the encrypted volume; require verified out-of-band PRK enrollment first.

### Clean-Room C11 Design Note
- Merge in-place into `src/init/kira_seclave_vault.c` (two-tier volume/extent keybag + `kira_vault_shred_epoch()` failing closed on `FILES_BUSY`) and `src/init/kira_apfs_clone.c` (snapshot `epoch_id` tracking). All keybag state in `mlock()` + `MADV_DONTDUMP` `mmap` pages (`0 B` `.bss`).
- **Deductions (-22):** `-8` hardware TPM2/`blk-crypto` offload gap on generic PCs, `-6` crash-safe CoW snapshot key-eviction edge cases, `-5` VFS `FILES_BUSY` revocation race, `-3` early-boot PRK UX friction.

---

## Agent A5 — iOS `.ipa` `@rpath` Frameworks, `Assets.car` (`BOMStore`) & Launch Closures (`78/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **`.ipa` Frameworks & FairPlay:** Embedded frameworks live under `Payload/<App>.app/Frameworks/<Name>.framework/<Name>` using `@executable_path/Frameworks` (`LC_RPATH`), must carry no entitlements/provisioning profiles, and App Store IPAs encrypt `__TEXT` in both the app and nested frameworks (`LC_ENCRYPTION_INFO_64.cryptid == 1`) ([Apple Bundle Resources](https://developer.apple.com/documentation/bundleresources/placing-content-in-a-bundle), [Ostorlab 2026](https://blog.ostorlab.co/how-fairplay-protects-ios-app-binaries.html)).
- **`Assets.car` & `dyld4` Closures:** `Assets.car` uses big-endian `BOMStore` indexing `CARHEADER` (`CTAR`) and 184-byte `csiheader` renditions ([Timac](https://blog.timac.org/2018/1018-reverse-engineering-the-car-file-format/)). `dyld4` validates `PrebuiltLoaderSet` and falls back to `JustInTimeLoader` on any mismatch ([dyld4.md](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)). 2026 Zip-Slip CVEs (`CVE-2026-29509`, `CVE-2026-32805`, `CVE-2026-48055`) highlight sibling-prefix and symlink escapes.

### Adversarial Self-Q&A
1. **How does a crafted `.ipa` bypass naive `Payload/` extraction?** Sibling prefixes (`Payload/App.app_evil`), `..`, backslashes, NUL bytes, or `S_IFLNK` ZIP entries; parse Central Directory in memory and enforce strict component-wise containment.
2. **What if the main binary has `cryptid == 0` but a framework is FairPlay-encrypted?** Scan every resolved `@rpath` Mach-O `arm64` slice and fail closed with `KIRA_ERR_FAIRPLAY_ENCRYPTED`.
3. **How can malformed `Assets.car` trigger OOB reads?** 32-bit unsigned wraps in `BOMStore` offsets or `184 + tlv_len + rawDataLength`; promote all arithmetic to `uint64_t` with `__builtin_add_overflow` and cap block counts.
4. **Can `LC_RPATH` escape the bundle?** Normalize `@executable_path`/`@loader_path` expansions and enforce strict trailing-slash bundle-root confinement; use clean-room JIT closure validation only.

### Clean-Room C11 Design Note
- Merge in-place into `src/runtime/apple/kira_ipa.c` (`kira_ipa_validate_entry_path()`, `kira_ipa_inspect_frameworks()`, `kira_ipa_inspect_assets_car()` metadata-only parser) and `src/runtime/apple/kira_mac_bundle.c` (shared `@rpath` + JIT closure validator), `0 B` `.bss`, caller-owned structs.
- **Deductions (-22):** `-8` App Store FairPlay binaries remain unexecutable without user decryption, `-6` pixel codec extraction (`LZFSE`/`ASTC`) out of scope to avoid bloat, `-5` private Apple `PrebuiltLoaderSet` serialization rev-lock, `-3` iOS flat vs macOS `Versions/A` bundle branching.

---

## Agent A6 — iOS SpringBoard ActivityKit / Dynamic Island IPC & WidgetKit Budgets (`82/100` — `BUILD_NEXT`)

### Verified 2025–2026 Findings
- **ActivityKit Limits & Lifecycle:** Live Activity static + dynamic payloads are capped at **4,096 bytes** (height `<= 160 pt`), active up to **8 hours** in Dynamic Island + **4 hours** Lock Screen retention (`ActivityUIDismissalPolicy` `.immediate`/`.default`/`.after`) ([Apple Live Activities](https://developer.apple.com/documentation/activitykit/displaying-live-data-with-live-activities)). 2026 field reports (`FB24763792`) show JSON numeric reserialization silently breaching 4,096 B.
- **WidgetKit Reload Budgets:** Out-of-process rendering gives active widgets **40–70 refreshes/24h** (~5 min minimum spacing) with system coalescing; iOS 26 `WidgetPushHandler` remains strictly budgeted and opportunistic ([Apple WidgetKit](https://developer.apple.com/documentation/widgetkit/keeping-a-widget-up-to-date), [WidgetKit Push](https://developer.apple.com/documentation/WidgetKit/Updating-widgets-with-widgetkit-push-notifications)).

### Adversarial Self-Q&A
1. **How can a rogue app DoS `kira_springboard` via IPC?** Streaming 4 KiB updates rapidly; enforce strict 4,096 B frame cap, per-UID leaky-bucket rate limits, and `O(1)` latest-wins coalescing per `activity_id`.
2. **How could HTML/SVG injection compromise Dynamic Island in `shell/`?** Never transport markup over IPC; accept only fixed binary structs (enum `template_id`, sanitized UTF-8 text, integer `progress_permille`, predefined icon ID).
3. **What causes 20+ widgets to trigger battery wake storms?** Uncoordinated timers; enforce 40–70/day budgets, 300 s minimum spacing, single monotonic `timerfd` coalescing, and pause off-screen widgets.
4. **How do we eliminate `FB24763792` reserialization failures and ghost activities?** Use `_Static_assert`-checked binary structs (`<= 4096 B`) with mandatory monotonic `stale_mono_ns` and hard 8h/4h eviction timers.

### Clean-Room C11 Design Note
- Merge in-place into `src/init/kira_springboard.c` (caller-stack/`mmap` `kira_sb_ctx_t`, `0 B` `.bss`, `struct kira_island_pkt` `<= 4096 B`, fixed-slot `(uid, activity_id)` coalescer + 24h budget table) and `shell/` typed template dispatch (zero HTML/SVG parsing).
- **Deductions (-18):** `-6` `shell/` visibility feedback loop not yet wired, `-5` read-only power/reduced-luminance hook needed, `-4` keep Dynamic Island & WidgetKit timeline coalescing strictly minimal, `-3` in-memory 24h budgets reset across daemon restart.
