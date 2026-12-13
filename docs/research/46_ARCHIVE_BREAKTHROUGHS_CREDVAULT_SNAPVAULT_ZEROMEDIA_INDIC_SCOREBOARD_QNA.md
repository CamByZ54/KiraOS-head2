# Study 46: Local Archive Wave 15 — Deferred/Cut Proposals (`N30`, `N25`, `N27`, `N26`) & Full 2-Critic Peer-Reward Scoreboard

- **Wave:** Local Archive 3-Layer Research — Wave 15 (`N25`–`N32`)
- **Date:** 2026-12-09
- **Baseline:** KiraOS `v0.1.0-alpha` (6-binary pure C11 architecture; zero 7th daemon)
- **Purpose:** Document the honest architectural audit of the 4 lower-scoring proposals (`DEFER` / `CUT_TRAP`), explain *why* they were cut or deferred, preserve salvageable micro-patterns, and publish the complete 2-Critic Peer-Reward Scoreboard for Wave 15.

---

## 1. Wave 15 Master 2-Critic Peer-Reward Scoreboard (`N25`–`N32`)

| Rank | ID & Name | Target Binary | Critic A (Sec/Scope) | Critic B (Perf/Maint) | Avg Score | Verdict | Action Plan |
|---:|---|---|---:|---:|---:|---|---|
| **1** | **`N28` `KiraJobRing`** | `kira-run` | 82 | 91 | **86.5** | **`BUILD_NOW`** | Queue for Wave 24 Team 1/3 (`epoll`+`pidfd` default, `cgroup.kill`, pipe-lease) |
| **2** | **`N29` `KiraTxPkg`** | `kira-pkg` | 77 | 84 | **80.5** | **`BUILD_NOW`** | Queue for Wave 24 Team 1 (SHA-256 CAS + `fs-verity`, `RENAME_EXCHANGE`, absorb `FICLONE` from `N25`) |
| **3** | **`N32` `KiraRescue16K`** | `kira-init` | 85 | 71 | **78.0** | **`BUILD_NOW`** | Queue for Wave 24 Team 1 (trimmed 3-key `[F]/[R]/[P]` menu, `-Wl,-z,now`, PCR-11 cap) |
| **4** | **`N31` `KiraFastLPC`** | `kira_ipc` | 74 | 79 | **76.5** | **`BUILD_NEXT`** | Queue after `N28`/`N29`/`N32` (per-peer SPSC slab ring, copy-before-validate) |
| **5** | **`N30` `KiraCredVault`** | `kira-ctl` | 59 | 75 | **67.0** | **`DEFER`** | Redesign around in-chip `TPM2_Sign` (0 ms RAM residency); drop `< 2 ms` TPM2 unseal claim |
| **6** | **`N25` `KiraSnapVault`** | `kira-pkg` | 66 | 52 | **59.0** | **`CUT_TRAP`** | Cut standalone daemon/subsystem; fold optional `FICLONE` fast-path into `N29` |
| **7** | **`N27` `KiraIndicShape`** | `kira-compositor` | 42 | 61 | **51.5** | **`CUT_TRAP`** | Do NOT hand-roll OpenType GSUB/GPOS in C11; keep HarfBuzz + caret-cluster hit-test map only |
| **8** | **`N26` `KiraZeroMedia`** | `kira-compositor` | 56 | 46 | **51.0** | **`CUT_TRAP`** | Cut GPU `drm_syncobj` audio coupling; salvage only `< 1 ms` atomic privacy kill-switch |

---

## 2. `N30` `KiraCredVault` (`kira-ctl`) — **67.0 / 100** (`Critic A: 59`, `Critic B: 75`) — **`DEFER` (Redesign Required)**

### Layer 1: Local Archive Evidence (`nt5src-master.zip`)
- **`ds/security/base/lsa/server/{klpc,credapi,encrypt}.cxx` & `driver/encmem.cxx`:** LSASS encrypted credential memory using a single boot-global DESX-CBC key with predictable IV derivation (`RtlEncryptMemory`), enabling offline credential harvesting (`Mimikatz`-class dumps) once process memory was read.
- **`kerberos/client2/{logonses,tktcache,kerbutil}.cxx`:** Long-lived plaintext ticket caches in user/service RAM widened the post-compromise blast radius.

### Layer 2: 2025–2026 Frontier
- **`memfd_secret(2)`:** [memfd_secret(2)](https://man7.org/linux/man-pages/man2/memfd_secret.2.html) removes secret pages from the kernel direct map (requires boot parameter `secretmem.enable=1`).
- **`systemd-creds` & Linux v6.19 protected keys:** Move long-term sealing keys into hardware TPM2 / kernel-managed keyrings.

### Why Deferred (Critic Findings)
- **Physics Violation (`< 2 ms` TPM2 Unseal):** Real-world SPI/LPC discrete TPM2 chips and firmware TPMs take **15–150 ms** per `TPM2_Unseal` operation. Designing a per-request `< 2 ms` unseal path would stall login/IPC paths by 10–75x.
- **Correct Redesign Path:** Move signing operations **into the TPM2 chip (`TPM2_Sign`)** so private keys achieve true **0 ms RAM residency**, own the vault strictly inside `kira-ctl`, and ship an automatic `mlock()` + `MADV_DONTDUMP` + `explicit_bzero()` fallback when `secretmem.enable=1` is not enabled in the kernel cmdline.

---

## 3. `N25` `KiraSnapVault` (`kira-pkg`/`kira-ctl`) — **59.0 / 100** (`Critic A: 66`, `Critic B: 52`) — **`CUT_TRAP` (Merged into `N29`)**

### Layer 1: Local Archive Evidence (`nt5src-master.zip`)
- **`drivers/storage/volsnap/driver/{volsnap.h,volsnap.cxx,snaplog.mc}`:** 16 KiB block-level copy-on-write diff-area; when the diff-area fills, VSS triggers a global snapshot abort cascade.
- **`vss/modules/coord/src/lovelace.cxx` & `base/fs/ntfs/{devctrl.c,flush.c}`:** Hard-coded 60-second freeze / 10-second thaw timeouts cause brittle backup failures under heavy disk I/O.

### Why Cut (Critic Findings)
- **Redundant Scope:** Overlaps directly with `N29` (`KiraTxPkg`) and already-shipped `N23` (`KiraQuotaCap`).
- **Broken Atomicity Claim:** `ioctl(FICLONE)` clones **one file at a time** (leaving multi-file directory trees torn on crash) and returns `EOPNOTSUPP` on ext4/tmpfs.
- **Weak Crash Trigger:** `F_OFD_SETLK` releases on process death, but does *not* actively roll back partially mutated directory trees.
- **Salvaged Component:** Fold optional per-file `FICLONE` fast-path (with hardlink fallback) into `N29` `KiraTxPkg`.

---

## 4. `N27` `KiraIndicShape` (`kira-compositor`/`kira-shell`) — **51.5 / 100** (`Critic A: 42`, `Critic B: 61`) — **`CUT_TRAP`**

### Layer 1: Local Archive Evidence (`nt5src-master.zip`)
- **`usp10.h`, `lpk_edit.c`:** Disabled `#if 0` `EditAdjustCaret` logic broke Devanagari/Indic conjunct caret movement and selection boundaries.
- **`otls/{multisub,ligasub,chaining}.cpp`:** Unchecked 16-bit OpenType table offsets led directly to remote code execution vulnerabilities (e.g., MS17-011 class bugs).

### Why Cut (Critic Findings)
- **CVE Magnet:** Hand-rolling an OpenType Devanagari/Indic `GSUB`/`GPOS` shaping engine in pure C11 inside the privileged compositor is a multi-year memory-safety and spec-compliance liability.
- **Salvaged Component:** Keep text shaping inside sandboxed HarfBuzz / browser engine (already isolated via `N21 KiraFontDoor`) and add only a tiny, bounds-checked **caret-cluster hit-test map** in `kira-shell` for smooth Hindi/Devanagari cursor stepping.

---

## 5. `N26` `KiraZeroMedia` (`kira-compositor`) — **51.0 / 100** (`Critic A: 56`, `Critic B: 46`) — **`CUT_TRAP` (Salvage Kill-Switch Only)**

### Layer 1: Local Archive Evidence (`nt5src-master.zip`)
- **`drivers/ksfilter/ks/{shpipe,shqueue,shpin}.cpp`, `portcls/main/irpstrm.cpp`, `wavecyc/pin.cpp`, `wavepci/pin.cpp`, `dsound/ksvad.cpp`:** Kernel-streaming audio pin graphs suffered from complex IRP queueing latency and fragile buffer-underrun recovery.

### Why Cut (Critic Findings)
- **Kernel `dma_fence` Violation:** Coupling userspace audio buffer delivery to GPU `drm_syncobj` fences violates Linux `dma_fence` forward-progress rules and couples audio glitches directly to display DPMS/compositor frame hitches.
- **Salvaged Component:** Keep PipeWire audio completely decoupled from GPU frame fences; salvage only the **`< 1 ms` atomic privacy kill-switch sentinel** (shared-memory atomic mute/blank flag) in `kira-ctl`/`kira-run` so mic/camera kill-switches take effect instantaneously.
