# Study 152 — Gold Archive Runtime Contracts, Memory Arenas & Cross-ABI Layer-3 Q&A

- **Date:** 2026-12-21
- **Scope:** Team 3 & Team 7 (`src/runtime/*`) — Pure ISO C11, `0 >= 64 KiB` stack frames, `2 MiB` `MADV_HUGEPAGE` slabs, **NO `4 MiB` cap**, `0-float` hot-path INT8 LSM guard (`llm.asm` pattern), replayable `truss`-style contract proofs, zero wave/ticket jargon.
- **Archives Inspected (in-memory Python `zipfile`, zero disk extraction):** `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`.
- **2026 Modern Baselines:** Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (2 MiB HugePage, AVX2 INT8xINT8, 0-float INT8 LSM guard), `truss` (formal contracts + replayable proof traces).
- **Combined 10-Lane Mean Score:** **82.80 / 100** (`84 + 84 + 84 + 84 + 84 + 86 + 88 + 78 + 78 + 78 = 828 / 10`).

> **Scoring Note:** Researchers inspected Gold Archive zip members in memory without reading live `src/runtime/*` files directly. Point deductions reflect pending live integration, fuzzing, and on-device benchmarking against `HEAD` (`6f3ec92`).

## 1. Scoreboard

| Lane | Domain | Target File | Score | Primary Upgrade Pattern |
| :--- | :--- | :--- | ---: | :--- |
| S1 | VFS / Handle / Path | `src/runtime/core/kira_portal_fd.c` | 84 / 100 | Unbounded 2 MiB HugePage `portal_fd_slot_t` arena + `curdir_end` root clamp |
| S2 | PE / COFF Loader | `src/runtime/win32/kira_pe.c` | 84 / 100 | `kira_pe_map_and_seal()` RW→RX/RO transition + `ImgDelayDescrV2` (`dlattrRva`) |
| S3 | NT Registry Hive & `.LOG` | `src/runtime/win32/kira_reg.c` | 84 / 100 | Append-only WAL hive + per-`hbin` CRC32C trailer + atomic `DirtyVector` |
| S4 | WoW64 / Cross-ABI Trap Dispatch | `src/runtime/abi/kira_fault_bridge.c` | 84 / 100 | Growable 2 MiB `(abi_id, trap_vec)` table + strict `idx < limit` check |
| S5 | Display Queues / Pacing | `src/runtime/win32/kira_dxvk.c` | 84 / 100 | Heap-backed `kira_dxvk_present_ring` + monotonic `uint64_t` `syncobj` deadlines |
| S6 | AppCompat / ShimDB | `src/runtime/win32/kira_shimdb.c` | 86 / 100 | HugePage bounded tag arena + read-only thunk tables + AVX2 INT8 scan |
| S7 | Object Manager / Handle Table | `src/runtime/core/kira_obj_table.c` | 88 / 100 | Dynamic 2 MiB radix directory + RCU snapshots + 64-bit packed atomics |
| S8 | Job Objects / Scheduler / Topology | `src/runtime/win32/kira_gamemode.c` | 78 / 100 | `kira_gm_epoch_apply()` + SMT/NUMA foreground/background mask split |
| S9 | LPC / ALPC & Binder IPC | `src/runtime/android/kira_binderbox.c` | 78 / 100 | `kira_alpc_view_ring_t` (`memfd` slabs) + per-txn epoch/port capability binding |
| S10 | Memory Pool / Arena & GPU Slab | `src/runtime/gpu/kira_vk_mem.c` | 78 / 100 | Typed 2 MiB slab-arena + balanced free-range tree + `kalloc_type` tag |
| **Mean** | **10 Disjoint Lanes** | **`src/runtime/*`** | **82.80 / 100** | **Zero `>= 64 KiB` stack frames, no `4 MiB` cap, 0-float guards** |

## 2. Lane-by-Lane Findings & Layer-3 ISO C11 Designs

### S1 — VFS, Handle & Path Resolution (`src/runtime/core/kira_portal_fd.c`, 84/100)
- **Gold Archive Evidence:**
  - `MS-DOS-main.zip`: `v4.0/src/INC/CURDIR.INC` (`curdir_end` root-clamp forbidding `..`, 67-byte `DIRSTRLEN`, `curdir_flags`, `curdir_ID=-1`), `v4.0/src/DOS/PATH.ASM` (`OpenBuf[128]`, `Curr_Dir_End`, `fSplice`), `v4.0/src/DOS/FCB.ASM`, `v4.0/src/DOS/HANDLE.ASM`, `v4.0/src/DOS/OPEN.ASM`, `v4.0/src/CMD/IFSFUNC/IFSDIR.ASM`.
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/EX/HANDLE.C`, `OB/OBLINK.C`, `IO/PARSE.C`, `OB/OBHANDLE.C`.
- **2026 Comparison:** Modern Linux `openat2` (`RESOLVE_BENEATH | O_NOFOLLOW`) and Darwin `O_NOFOLLOW_ANY` replace fixed 67-byte or 128-byte path buffers with step-wise `dirfd` confinement while preserving the `curdir_end` invariant.
- **Layer-3 ISO C11 Design:** Unbounded `2 MiB` HugePage arena holding LSB-tagged power-of-2 `portal_fd_slot_t` entries with an immutable `curdir_end`-style root-depth clamp, 0-float INT8 AVX2 separator/`..` scan into `< 4 KiB` stack scratch, step-wise `dirfd` traversal with `RESOLVE_BENEATH | O_NOFOLLOW`, bounded reparse depth, and `truss`-style status receipts.

### S2 — PE/COFF Loader (`src/runtime/win32/kira_pe.c`, 84/100)
- **Gold Archive Evidence:**
  - `windows_nt_3_5_source_code-master.zip`: `LDRSNAP.C` (L286, L1139–1174), `LDRRELOC.C` (L114–153, `HIGHLOW` only).
  - `win2k-master.zip`: `private/ntos/dll/ldrsnap.c` (L467, L1102 `PAGE_READWRITE`, L1389), `private/ntos/rtl/ldrreloc.c` (L194–394, adds `DIR64`).
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntdll/ldrsnap.c` (L2406, L5104–5165 `LdrpSetProtection`), `base/ntos/rtl/ldrreloc.c` (L65–540 `LdrProcessRelocationBlockLongLong`), `public/sdk/inc/delayimp.h` (L31–66 `ImgDelayDescrV2`, `dlattrRva = 0x1`).
- **2026 Comparison:** Aligns with Linux `mseal`, Apple hardened runtime W^X, and Windows 11 strict section sealing rather than leaving relocated import regions writable.
- **Layer-3 ISO C11 Design:** `kira_pe_map_and_seal()` with heap-backed section/reloc ledger (`>= 16 KiB` alignment, `2 MiB` HugePage opt-in), strict `HIGHLOW`/`DIR64` + `ImgDelayDescrV2` (`dlattrRva`) decoding in RW-only staging, monotonic `RW -> RX/RO` sealed transition, 0-float INT8 section-policy guard, and replayable proof tuple `(base, size, reloc_count, wx_mask, delay_rva_digest)`.

### S3 — NT Registry Hive & `.LOG` Recovery (`src/runtime/win32/kira_reg.c`, 84/100)
- **Gold Archive Evidence:**
  - `windows_nt_3_5_source_code-master.zip`: `PRIVATE/NTOS/CONFIG/{HIVE.H,HIVECELL.C,HIVEINIT.C,HIVELOAD.C,HIVESYNC.C}`.
  - `win2k-master.zip`: `private/ntos/inc/hivedata.h`, `private/ntos/config/{hivecell,hiveload,hivesync}.c`.
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/inc/hivedata.h`, `config/{hivecell,hiveinit,hiveload,hivesum,hivesync}.c`.
  - Key Gap: `HvpDoAllocateCell` allocates inside `HBIN` (`0x6e696268`), and `HvpHeaderCheckSum` (`hivesum.c`) computes only a 32-bit XOR over the first 127 DWORDs of `regf`; **`_HBIN` has zero per-bin checksums**.
- **2026 Comparison:** Matches modern WAL-backed databases and APFS/ext4 metadata checksumming, closing silent single-bin corruption missed by the legacy XOR header sum.
- **Layer-3 ISO C11 Design:** Append-only WAL hive in a `2 MiB` HugePage dynamic slab arena, CRC32C per-`hbin` trailer, atomic `DirtyVector` + `fsync` commit sequence, 0-float INT8 cell-size anomaly guard, optional AVX2 INT8 scan accelerator, and `truss`-style `(seq, offset, crc)` proof log.

### S4 — WoW64 / Cross-ABI Trap Dispatch (`src/runtime/abi/kira_fault_bridge.c`, 84/100)
- **Gold Archive Evidence:**
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/wow64/wow64/wow64.c` (`ServiceTables[NUMBER_SERVICE_TABLES]` checks `ApiNumber > Limit`, an off-by-one bug, plus per-API `ErrorCases`), `raiseex.c` (`InterruptToNtStatus[]` collapses vectors 2 and 7–16 to `STATUS_ACCESS_VIOLATION`).
  - `win2k-master.zip`: `private/ntos/ke/ia64/ia32trap.c` (`KiIA32CommonArgs`), `private/ntos/rtl/error.c` (`RtlNtStatusToDosErrorNoTeb` linear `RtlpRunTable`).
- **2026 Comparison:** Replaces linear status scans and lossy trap collapsing with strict O(1) indexed dispatch compatible with Linux Syscall User Dispatch / `SIGSEGV` fault bridges and Rosetta-style cross-ABI metadata.
- **Layer-3 ISO C11 Design:** `2 MiB` HugePage-aligned growable `(abi_id, trap_vec) -> (status, errno, action)` dispatch table with strict `idx < limit` bounds checking, flat `kira_fault_frame_t` (`< 512 B`), pure INT8/AVX2 guard, and replayable contract hash per fault transition.

### S5 — Display Queues & Frame Pacing (`src/runtime/win32/kira_dxvk.c`, 84/100)
- **Gold Archive Evidence:**
  - `nt5src-master.zip`: `Source/XPSP1/NT/drivers/video/ms/s3/disp/ddraw.c` (`DdFlip` L972, `DdGetFlipStatus` L1281, `DdWaitForVerticalBlank` L1314 polling `DDERR_WASSTILLDRAWING`), `windows/core/dxkernel/dxg/ddheap.h`, `ddagp.h` (`DEFAULT_AGP_COMMIT_DELTA` 256 KiB, `AGP_CLUSTER_SIZE` 1 MiB), `drivers/video/ms/port/{agp.c,dma.c,sync.c}`.
  - `win2k-master.zip`: `private/ntos/inc/videoagp.h`.
- **2026 Comparison:** Modern DRM `syncobj` timeline semaphores, Wayland `wp_linux_drm_syncobj_v1`, and `CAMetalLayer` VRR eliminate busy-polling `WASSTILLDRAWING` loops.
- **Layer-3 ISO C11 Design:** Heap-allocated `kira_dxvk_present_ring` backed by `2 MiB` HugePage slabs with monotonic `uint64_t` `syncobj`-style present deadlines, 0-float INT8 frame-time/VRAM-budget controller (optional AVX2 INT8xINT8), and compact replayable commit/drop proofs.

### S6 — AppCompat / ShimDB (`src/runtime/win32/kira_shimdb.c`, 86/100)
- **Gold Archive Evidence:**
  - `nt5src-master.zip`: `Source/XPSP1/NT/windows/appcompat/doc/binary format.txt`, `sdbapi/{read.c,index.c,sdbapi.c,sdbapiplus.c}`, `shimengines/engiat/shimeng.c` (unchecked `wcscpy(g_wszShimDllInLoading, ...)` and `PAGE_READWRITE` IAT patching).
  - Verified `win2k-master.zip` contains no SDB/shimeng sources.
- **2026 Comparison:** Hardens legacy mutable IAT rewriting into immutable, verified dispatch tables consistent with 2026 W^X and signed-extension policies.
- **Layer-3 ISO C11 Design:** HugePage-aligned bounded tag arena and proof-gated dispatcher with checked `TAG`/`SIZE` parent-bound contracts, AVX2 INT8xINT8 EXE-feature index scan, 0-float INT8 LSM risk guard gating ShimDLL loads (read-only thunk tables replacing `PAGE_READWRITE` IAT writes), and deterministic replayable proof entries.

### S7 — Object Manager & Handle Table (`src/runtime/core/kira_obj_table.c`, 88/100)
- **Gold Archive Evidence:**
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/{EX/HANDLE.C,OB/OBREF.C}`.
  - `win2k-master.zip`: `private/ntos/ex/handle.c`.
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/{ex/handle.c,ex/rundown.c,ob/obref.c}` (3-level `TableCode`, striped `EX_PUSH_LOCK`, CAS `EX_RUNDOWN_ACTIVE` + `EX_RUNDOWN_COUNT_INC`, lock-free `ObpRemoveObjectList`).
- **2026 Comparison:** Mirrors Linux 6.12+/7.0 RCU fdtable snapshots and lock-free handle teardown, avoiding global mutex contention during high-churn process workloads.
- **Layer-3 ISO C11 Design:** Dynamically growing `2 MiB` HugePage-aligned radix directory (`< 4 KiB` stack) with RCU-published snapshots, per-slot packed `(ptr, rights_mask, rundown_bit)` 64-bit atomics, AVX2 INT8xINT8 sweep/expiry scanning (0-float guard), and `truss`-style invariant audit traces.

### S8 — Job Objects, Scheduler & Topology (`src/runtime/win32/kira_gamemode.c`, 78/100)
- **Gold Archive Evidence:**
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/KE/THREDOBJ.C` (L1230, L1395, L1510).
  - `win2k-master.zip`: `private/ntos/ke/thredobj.c` (L912–926, L934), `ps/psjob.c`.
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/ps/psjob.c` (L1564–1590, L1640–1647), `ke/thredobj.c` (L246–253 `NT_SMT`, L260–284 `KE_MULTINODE`).
- **2026 Comparison:** Adapts NT SMT/multi-node affinity concepts to hybrid P/E-core topologies, Linux `sched_ext`/cgroup v2 QoS hints, and Android ADPF foreground isolation.
- **Layer-3 ISO C11 Design:** `kira_gm_epoch_apply()` with `2 MiB`-aligned dynamic arena (`< 2 KiB` stack), INT8-only core-pressure vector (0-float guard, optional AVX2 dot-product), SMT/NUMA foreground/background mask split, `PriorityDecrement`-safe boost clamp, and replayable proof asserting `fg_mask != 0 && (fg_mask & bg_mask) == 0`.

### S9 — LPC / ALPC & Binder IPC (`src/runtime/android/kira_binderbox.c`, 78/100)
- **Gold Archive Evidence:**
  - `win2k-master.zip`: `private/ntos/lpc/{lpcp.h,lpcpriv.c}`.
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/lpc/{lpcp.h,lpcpriv.c,lpcsend.c,lpcconn.c,lpccompl.c}` (`LpcpValidateClientPort` added in XP SP1 to block cross-port spoofing; `DataInfoOffset`/`CountDataEntries` TOCTOU re-checks).
- **2026 Comparison:** Maps directly to Android 15–17 Binder zero-copy `memfd`/epoch validation and hardened Linux `AF_UNIX`/`io_uring` IPC rings.
- **Layer-3 ISO C11 Design:** `kira_alpc_view_ring_t` backed by `2 MiB` HugePage `memfd` slabs with `PORT_DYNAMIC_SECURITY`-style per-txn epoch+port capability binding, AVX2 INT8xINT8 payload CRC/guard (0-float), and replayable contract log verifying `(port_id, msg_id, view_offset, count)`.

### S10 — Memory Pool, Arena & GPU Slab (`src/runtime/gpu/kira_vk_mem.c`, 78/100)
- **Gold Archive Evidence:**
  - `MS-DOS-main.zip`: `v4.0/src/INC/ARENA.INC`, `v4.0/src/DOS/ALLOC.ASM`.
  - `win2k-master.zip`: `private/ntos/{ex/pool.c,mm/allocpag.c,mm/vadtree.c}`.
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/{ex/pool.c,mm/allocpag.c,mm/vadtree.c}` (`CHECK_POOL_HEADER`, `InterlockedPopEntrySList`, `POOL_BUDDY_MAX`, `MiInsertVad`/`MiLocateAddressInTree`/`MiRemoveVad`).
- **2026 Comparison:** Combines XNU `kalloc_type` isolation, Linux folio/mTHP sizing, and classic NT pool header verification without artificial upper size caps.
- **Layer-3 ISO C11 Design:** Typed `2 MiB` slab-arena + balanced free-range tree chaining slabs `> 2 MiB` with `arena`/`CHECK_POOL_HEADER` magic/prev/next checks, `kalloc_type` tag, `16 KiB`/`2 MiB` alignment masks, 0-float INT8 canary/checksum, and replayable `truss` free/coalesce logs.

## 3. Shared Engineering Invariants & Next Integration Actions

1. **No `4 MiB` artificial ceiling:** All arenas chain `2 MiB` `MADV_HUGEPAGE` slabs dynamically (`S1`, `S2`, `S3`, `S4`, `S5`, `S6`, `S7`, `S8`, `S9`, `S10`).
2. **Bounded stack frames (`0 >= 64 KiB`):** Scratch buffers stay `< 4 KiB` (`< 2 KiB` in `S8`, `< 512 B` fault frames in `S4`).
3. **Zero-float hot paths:** Every policy/guard path (`S1`–`S10`) uses integer/INT8 arithmetic with optional AVX2 INT8xINT8 acceleration.
4. **Priority live-repo follow-ups:** Wire `S7` (`kira_obj_table.c`, 88/100) and `S6` (`kira_shimdb.c`, 86/100) proof gates first, followed by `S4` off-by-one/trap-collapse regression tests (`idx < limit`), `S3` per-`hbin` CRC32C trailer tests, and `S8`/`S9`/`S10` contract harnesses.
