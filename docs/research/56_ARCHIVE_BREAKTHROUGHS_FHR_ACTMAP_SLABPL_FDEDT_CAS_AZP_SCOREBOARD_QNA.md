# Study 56 — 3-Layer Local Archive Audit (`N49`, `N46`, `N47`, `N44`, `N43`, `N52`) & Wave 19 Dual-Critic Peer-Reward Scoreboard (`v0.1.0-alpha`)

**Date:** 2026-12-09 | **Wave:** Research Wave 19 (3-Layer Archive Breakthroughs Cycle 6 — `BUILD_NEXT` & `DEFER` Audit + Full Scoreboard)
**Clean-Room Policy:** Strict clean-room inspection of `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip` via Python `zipfile` (zero code copy-paste) paired with 2025–2026 live internet & arXiv research.

---

## 1. `BUILD_NEXT` Candidates (`77.5–84.5`)

### `N49` — `Kira-FHR`: Focus-Gated Capability SHM Input Ring & Deadline-Paced Haptic Multiplexer — **Peer Score: 84.5 (`BUILD_NEXT`, #5)**
- **Archive (`multimedia/directx/dinput/`):** Inspected `dx8/dll/{didev.c,diexcl.c,disubcls.c,diem.c,diemk.c,diemm.c,diemh.c,didevdf.c,dihid.c,dieff.c}` + `pid/{pideff.c,pidop.c,pidhid.c}`. Failure modes: `DISCL_BACKGROUND` `WH_KEYBOARD_LL` keylogging by design; `DIERR_INPUTLOST` stuck keys on `WM_ACTIVATE` deactivation; synchronous `WriteFile`/`HidD_SetFeature` stalls in EM worker APC loop.
- **2025–2026 Frontier:** Wayland [`zwp_pointer_constraints_v1`](https://wayland.app/protocols/pointer-constraints-unstable-v1) isolates keyboard/mouse, yet SDL3/Steam Input still demand raw `/dev/hidraw*` `uaccess` for DualSense ([OpenGOAL #4478](https://github.com/open-goal/jak-project/issues/4478); Linux 6.12.96 `hidraw` `SET_REPORT` overflow fix [ChangeLog-6.12.96](https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.96)); 8 kHz mouse polling causes socket wakeup storms; *EventGate* ([arXiv:2612.07298](https://arxiv.org/html/2612.07298v1)) and [arXiv:2610.29511](https://arxiv.org/html/2610.29511v1) validate coalescing + low-jitter local haptic loops.
- **Novel Invention:** Compositor-exclusive `/dev/input` + `/dev/hidraw` ownership; per-surface 2-page `memfd` SPSC Input Ring + Haptic Command Ring; focus-loss atomic `focus_epoch++` + synthetic `KIRA_EV_FOCUS_NEUTRAL` all-release frame (zero stuck keys, zero background keylogging); adaptive `want_wake` flag for 0-syscall 8 kHz polling; 250 Hz deadline-paced haptic mux (~1,250 LOC trimmed across `kira-compositor` + `kira-run`).
- **Critic Deduction:** Vendor HID protocol parsing inside `kira-compositor` expands display-server TCB; trim strictly to `evdev` + generic HID PID + DualSense `0x02`/`0x31` (defer UAC audio-haptics to PipeWire) and replace raw `SCHED_FIFO` with budgeted `io_uring`.

### `N46` — `Kira-ActMap`: Zero-XML Cryptographic Multi-ABI Sealed Activation Contexts — **Peer Score: 82.5 (`BUILD_NEXT`, #6)**
- **Archive (`base/win32/fusion/`):** Inspected `sxs/{sxsactctx.cpp,actctxgen.cpp,dllredir.cpp,probedassemblyinformation.cpp,nodefactory.cpp,hashfile.cpp,sxsprotect.cpp}`, `xmlparser/{xmlparser.cxx,xmlstream.cxx}`, `ntdll/sxsactctx.c`. Failure modes: 6,507 LOC manual C++ XML parser attack surface; install-time-only SHA-1/MD5 hashing; private-dir probing DLL side-loading.
- **2025–2026 Frontier:** Flatpak 2026 deploy/isolation flaws ([CVE-2026-97024](https://github.com/flatpak/flatpak/security/advisories/GHSA-8xgq-v545-vgvf), `CVE-2026-96279`, `CVE-2026-96281`); macOS `dyld` zero-day ([CVE-2026-20700](https://thehackernews.com/2026/02/apple-fixes-exploited-zero-day.html)); loader-resolution authenticity ([arXiv:2605.26665v1](https://arxiv.org/html/2605.26665v1)).
- **Novel Invention:** Offline-compiled, Ed25519-signed flat binary `.kact` activation map (`kira-pkg`) sealed into `memfd` + `openat2(RESOLVE_BENEATH)` (`kira-run`) projecting one signed dependency graph across Linux ELF (`LD_AUDIT`), Proton PE (`WINEDLLOVERRIDES`/RO view), and Android Bionic/PWA (~850 LOC after cutting 16-frame TLS stack).
- **Critic Deduction:** `LD_AUDIT` is ignored by musl/static binaries and stripped on `AT_SECURE`, so mount-namespace CAS remains the real security boundary; partial overlap with `N29` `KiraTxPkg` & `N33` `KiraCompatCapsule`.

### `N47` — `KiraSlab-PL`: Zero-VMA Epoch-Tombstone Type Slabs + Embedded Futex PushLocks — **Peer Score: 80.5 (`BUILD_NEXT`, #7)**
- **Archive (`base/ntos/rtl/heap*`, `base/ntos/ex/pushlock.c`):** Inspected `heaplowf.c`, `heappriv.h`, `heap.c`, `heappage.c`, `pushlock.c`. Failure modes: inline `HEAP_FREE_ENTRY`/`BLOCK_ENTRY` metadata corruption; deterministic same-size UAF type confusion; $O(N)$ LIFO PushLock release convoying and stack-lifetime UAF on abnormal thread termination.
- **2025–2026 Frontier:** Linux 6.13/6.15 `MADV_GUARD_INSTALL` zero-VMA PTE guard pages ([LWN](https://lwn.net/Articles/1011366/)); *Fence2Pwn* ([USENIX Security 2026](https://www.usenix.org/system/files/usenixsecurity26-garcia.pdf)) showing shared guard pools break type isolation; *KVGuard* ([arXiv:2611.06138v1](https://arxiv.org/html/2611.06138v1)) exposing LLM KV-cache allocator UAF/OOB bugs; Linux `KMALLOC_PARTITION_TYPED` (Dec 2026).
- **Novel Invention:** Compile-time C11 type-isolated arenas (`KIRA_SLAB_DEFINE`) with out-of-line bitmaps, `MADV_GUARD_INSTALL` inter-slab fences, and **1-epoch zero-RAM temporal UAF tombstoning** coupled to an 8-byte `WAKING`-bit futex PushLock (~520 LOC static `libkira_slabpl.a` for `kira-ai` KV tables & `kira-compositor` scene nodes).
- **Critic Deduction:** High subtle-bug risk in lock-free `WAKING`-bit PushLock on weak memory models + TLB shootdown storms if `MADV_GUARD_INSTALL` runs per-free instead of batched (`>= 8` drained slabs); cut `futex_waitv` and forbid `pthread_cancel`.

### `N44` — `FD-EDT`: Frame-Deadline & Inference-Phase Coupled eBPF EDT — **Peer Score: 77.5 (`BUILD_NEXT`, #8)**
- **Archive (`net/qos/`):** Inspected `inc/{ntddgpc.h,pktsched.h}`, `pclass/gpc/{gpcdb.c,rhizome.c}`, `psched/sys/{config.c,cmvc.c,conformr.c,drrseq.c,send.c}`, `tc/dll/api.c`. Failure modes: `DEFAULT_MAX_OUTSTANDING_SENDS = 0xFFFFFFFF` silently bypasses DRR by default; global `ExSetTimerResolution` power inflation; per-packet `PsAllocateAndCopyPacket` hot-path overhead; static link-speed admission brittleness.
- **2025–2026 Frontier:** Linux 6.17 `sch_dualpi2` L4S + Linux 7.0 `tcp_ecn=3` AccECN; *SNAS* ([arXiv:2606.17533](https://arxiv.org/pdf/2606.17533), DSN 2026) proving eBPF EDT hits ±2% accuracy vs TBF ±8%.
- **Novel Invention:** Lock-free `BPF_F_MMAPABLE` `kira_qos_epoch_t` coupling `kira-compositor` VSync deadlines, `kira-run` audio periods, and `kira-ai` `TOKEN_STREAM`/`BULK_SYNC` phases into a `tcx` EDT pacer above `sch_fq` (using `bpf_skb_cgroup_id(skb)`, `<= 12 ms` max deferral clamp, ~700 LOC).
- **Critic Deduction:** Egress-only EDT cannot throttle asymmetric home-link inbound downloads without cooperative `kira-ai` rate-capping; raw `bpf()`/netlink loader in `kira-init` adds kernel-verifier maintenance friction across containers.

---

## 2. `DEFER_FOLD / DEFER_TRIM` Candidates (`<= 75.0`)

### `N43` — `KiraCAS-Aligned`: Page-Aligned Semantic Extent Manifests (`.kxm`) — **Peer Score: 75.0 (`DEFER_FOLD`, #9)**
- **Archive (`base/fs/sis/`):** Inspected `filter/{sis.h,sip.h,sicreate.c,siread.c,siwrite.c,cow.c,copyfile.c,refcount.c,sicheck.c,sifsctl.c}`, `groveler/{groveler.cpp,database.cpp,partctrl.cpp}`. Failure modes: weak 64-bit "131 hash"; `:sisBackpointers$` delete/undelete refcount races; oplock-break copy aborts; `IsFileMapped` merge blocks.
- **2025–2026 Frontier:** Linux EROFS chunk dedup, `composefs` + `fs-verity`, `FICLONE` SMB race ([CVE-2026-98682](https://nvd.nist.gov/vuln/detail/CVE-2026-98682)), AI container dedup critical-path lookup cost ([arXiv:2612.05677](https://arxiv.org/pdf/2612.05677)).
- **Critic Verdict:** XFS lacks `fs-verity` while ext4 lacks `FICLONERANGE`, and sub-file cloning fragments Proton registries/SQLite DBs. Heavy overlap with already-shipped `N29` `KiraTxPkg` & `Z5` EROFS DLC -> **fold only `FICLONERANGE` + ZIP/PAK aligned-entry reuse into `N29`/`Z5`**, do not introduce a standalone `.kxm` format.

### `N52` — `AZP-Broker`: Scanout-Coupled Epoch-Sealed Peripheral Broker — **Peer Score: 72.5 (`DEFER_TRIM`, #10)**
- **Archive (`printscan/wia/` & `drivers/smartcrd/`):** Inspected `wia/core/server/{lockmgr.cpp,drvwrap.cpp,ipropitm.cpp,iitem.cpp}`, `smartcrd/{inc/smclib.h,smclib/smcioctl.c,smclib/smcnt.c,stcusb/stcusbnt.c}`. Failure modes: silent camera capture (`DeviceCommand` lacks focus/indicator gate); 60 s `StiLockMgr` starvation + in-proc minidriver SEH contamination; decoupled SmartCard `NotificationIrp` stale sessions.
- **2025–2026 Frontier:** XDG Camera Portal WirePlumber race ([xdg-desktop-portal #2143](https://github.com/flatpak/xdg-desktop-portal/issues/2143)); CTAP 2.3 (Feb 2026) + XDG USB Portal v1; Apple A18 Pro silicon camera indicator ([Apple Security](https://support.apple.com/en-in/guide/security/sec75a2d237d/web)).
- **Critic Verdict:** Putting V4L2 `ioctl`s + netlink hotplug + CTAPHID reassembly directly inside `kira-compositor` dangerously inflates display-server TCB, while userspace KMS coupling cannot match Apple silicon against root attackers. KiraOS already ships `C13` max-`zpos` DRM privacy dot + `Z3` `SO_PEERPIDFD` sensor gating -> **defer broker; salvage only the `epoch_id` atomic revocation + 3-command CTAP2 focus gate** into a future `kira-run` helper.

---

## 3. Wave 19 Dual-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Novel Invention | Archive Source | Target Binaries | Est. LOC | Critic 1 (Sec/Nov) | Critic 2 (Fit/Simp) | **Final Score** | Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **1** | **`N50`** | **`Kira-Akshara` Dual-Rail `PAK` + Security Skeleton (`libkiranls`)** | `base/win32/winnls` | `kira-ai`, `kira-compositor`, `kira-ctl` | ~1,050 | 93 | 91 | **92.0** | **`BUILD_NOW`** |
| **2** | **`N48`** | **`CS-RDV` Capability-Scoped Redacted Diagnostic Views** | `base/ntos/dbgk` | `kira-run`, `kira-ctl` | ~520* | 90 | 89 | **89.5** | **`BUILD_NOW`** |
| **3** | **`N45`** | **`Kira-HorizonDNS` Capsule DNS + Connect-Bound Egress Leases** | `ds/dns` | `kira-init`, `kira-run`, `kira-ctl` | ~1,290 | 90 | 86 | **88.0** | **`BUILD_NOW`** |
| **4** | **`N51`** | **`EMPOP` Epoch-Merkle Policy Overlays & Ephemeral CoW Profiles** | `ds/security/gina/userenv` | `kira-init`, `kira-ctl`, `kira-run` | ~1,040 | 87 | 87 | **87.0** | **`BUILD_NOW`** |
| **5** | **`N49`** | `Kira-FHR` Focus-Gated SHM Input Ring & Haptic Mux | `multimedia/directx/dinput` | `kira-compositor`, `kira-run` | ~1,250* | 87 | 82 | **84.5** | `BUILD_NEXT` |
| **6** | **`N46`** | `Kira-ActMap` Zero-XML Multi-ABI Sealed Activation Contexts | `base/win32/fusion` | `kira-pkg`, `kira-run` | ~850* | 85 | 80 | **82.5** | `BUILD_NEXT` |
| **7** | **`N47`** | `KiraSlab-PL` Zero-VMA Epoch-Tombstone Type Slabs + PushLocks | `rtl/heap`, `ex/pushlock.c` | `kira-ai`, `kira-compositor`, `kira-init` | ~520 | 85 | 76 | **80.5** | `BUILD_NEXT` |
| **8** | **`N44`** | `FD-EDT` Frame-Deadline & Inference-Phase Coupled eBPF EDT | `net/qos` | `kira-init`, `kira-run`, `kira-compositor`, `kira-ai` | ~700 | 82 | 73 | **77.5** | `BUILD_NEXT` |
| **9** | **`N43`** | `KiraCAS-Aligned` Page-Aligned Semantic Extent Manifests (`.kxm`) | `base/fs/sis` | `kira-pkg`, `kira-run` | ~820 | 76 | 74 | **75.0** | `DEFER_FOLD` |
| **10** | **`N52`** | `AZP-Broker` Scanout-Coupled Peripheral Broker (V4L2 + CTAP2) | `printscan/wia`, `smartcrd` | `kira-compositor`, `kira-run` | ~880 | 77 | 68 | **72.5** | `DEFER_TRIM` |

*\*Trimmed v0.1.0-alpha LOC budget after applying Dual-Critic cuts.*
