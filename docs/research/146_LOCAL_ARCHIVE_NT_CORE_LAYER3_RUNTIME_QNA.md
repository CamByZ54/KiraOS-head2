# Study 146 — 2.4 GB Gold Archive NT Core & MS-DOS -> 2026 Cross-OS Layer-3 ISO C11 Runtime Synthesis (`Q1`–`Q10`)

**Date:** `2026-12-15`  
**Scope:** 10-subagent clean-room synthesis of in-memory Gold Archive sources (`nt5src-master.zip`, `win2k-master.zip`, `windows_nt_3_5_source_code-master.zip`, `MS-DOS-main.zip`) compared against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB` HugePage, `AVX2 INT8xINT8`, `0-float` INT8 LSM guard), and `truss` formal contracts (`requires`/`ensures`/`terminates`/`effects`), targeting Team 3 & Team 7 `src/runtime/*` modules.  
**Hard Invariants:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), `0` stack frames `>= 64 KiB`, **NO `4 MiB` cap**, `0 B` new `.bss`, `0-float` hot paths, and zero wave/ticket jargon.

---

## Executive Scorecard (10-Lane Research Matrix)

| Lane | Subsystem & Target Modules | Gold Archive Sources Inspected | Baseline Score | Layer-3 Target | Key Bottleneck / Upgrade |
| :---: | :--- | :--- | :---: | :---: | :--- |
| **R1** | **PE/Image Loader & Section Mapping**<br>`kira_pe.c`, `kira_exec_pe64.c` | `nt5src`: `mm/creasect.c`, `mm/sectsup.c`, `mm/sysload.c`, `mm/mapview.c`; `win2k`: `mm/sectsup.c`, `mm/sysload.c` | **68 / 100** | **95 / 100** | Unify `kira_exec_pe64_load` with `kira_pe_build_map_plan`, bind `2 MiB` `kira_huge_alloc_tier`, wire `mseal(2)` + `.pdata` + `KnownDlls` + `AVX2` hashing + INT8 anomaly guard |
| **R2** | **Registry Hive WAL & Transactioning**<br>`kira_reg.c`, `kira_hive_wal.c` | `nt5src`: `inc/hivedata.h`, `config/{cmp.h,hive.h,hivesync.c,hiveload.c,hiveinit.c,hivebin.c,hivecell.c,hivesum.c}`; `NT3.5`: `CONFIG/{HIVE.H,HIVESYNC.C,HIVELOAD.C,HIVESUM.C}` | **72 / 100**<br>(`78` / `66`) | **93 / 100** | Unify into `kira_hive_v3` (`<= 160 B` handle), unbounded `2 MiB` bins, dual rotating `.wal0`/`.wal1`, `SSE4.2` CRC32C, `AVX2` 8-way hash probe, `openat2`, `0-float` INT8 guard |
| **R3** | **AppCompat ShimDB & PE Attestation**<br>`kira_shimdb.c` | `nt5src`: `client/process.c`, `appcompat/apphelp/check.c`, `ntdll/ldrinit.c`, `inc/shimdb.h`, `sdbapi/{sdbp.h,index.c,dbaccess.c,attributes.c}`; `win2k`: `badapp.c`, `badapps.c` | **74 / 100** | **94 / 100** | `kira_shimdb_arena_t` (`2 MiB` HugePage, `PDB_MAIN`/`TEST`/`LOCAL`), payload CRC32C, collision-safe lower-bound lookup, `CPUID`/`XGETBV`-gated `AVX2` INT8×INT8 policy scorer, 2026 flags (`NTSYNC`, `16K_BACKCOMPAT`, `ROSETTA2`) |
| **R4** | **SEH/VEH Exception & Trap-Frame Unwind**<br>`kira_fault_bridge.c`, `kira_abins.c` | `nt5src`: `ke/amd64/{trap.asm,exceptn.c}`, `rtl/amd64/exdsptch.c`, `ke/i386/{trap.asm,exceptn.c}`, `rtl/i386/exdsptch.c`; `NT3.5`: `KE/I386/EXCEPTN.C`, `RTL/I386/EXDSPTCH.C` | **—** | **91 / 100** | Ordered VEH/VCH 16-slot ring, 1-shot `altstack` pivot, sorted Guard `ehcont_view_t` under seqlock, cross-namespace `kira_abins_ctx_t` handler check, MTE/PAC subcodes, `_Static_assert(< 65536)` |
| **R5** | **Object Manager & CapVault**<br>`kira_obj_table.c`, `kira_t3_run_wiring.c` | `nt5src`: `ob/{obhandle.c,obref.c,obdir.c,obp.h}`; `win2k`: `ob/{obhandle.c,obref.c,obdir.c,obp.h}` | **58 / 100** | **88 / 100** | 2-level radix of `2 MiB` HugePage slabs (`32,768` × `64 B` slots/slab, `O(1)` free-list, no 128-slot or 4 MiB cap), NT5 `0 -> 1` CAS refcount guard, deferred-delete ring, per-slot `CapVault` MAC, bounded `O(1)` namespace lookup |
| **R6** | **Virtual Memory, Guard Pages & HugePage Slab**<br>`kira_proto_vm.c`, `kira_hugepage.h` | `nt5src`: `mm/{mi.h,allocvm.c,pagfault.c}`; `NT3.5`: `MM/{MI.H,ALLOCVM.C,PAGFAULT.C}` | **71 / 100** | **96 / 100** | Replace `64`-VAD inline array with chained `2 MiB` HugePage arenas (`32,760` × `64 B` VADs/arena), two-phase `RESERVE`/`COMMIT`, one-shot `GUARD`, `mTHP` (`64K`/`512K`/`2M`) wiring, `0-float` INT8 fault-storm scorer |
| **R7** | **Sync Primitives, PushLock & Sync2**<br>`kira_gaming.c`, `kira_vk_sync2.c` | `nt5src`: `ex/{pushlock.c,mutant.c,event.c}`, `ke/{wait.c,eventobj.c}`, `inc/{ex.h,ke.h}`; `win2k`: `ex/{mutant.c,event.c}`, `ke/wait.c` | **—** | **87 / 100** | Single-word `kira_pushlock_t` (FIFO `WAKING` + `WRITER_PENDING`), `kira_mutant_t` with `kira_wait_graph_t` deadlock guard, `kira_event_t`, HugePage-backed `kira_wait_many` raising `futex_waitv` from `16` -> `128`, `16 KiB`-agnostic fan-out |
| **R8** | **LPC/ALPC, RingPTY & Zero-Copy I/O**<br>`kira_uring_netpipe.c`, `kira_t3_run_wiring.c` | `nt5src`: `lpc/{lpcp.h,lpcsend.c,lpcrecv.c,lpcreply.c,lpcqueue.c,amd64/lpcmove.asm}`, `inc/lpc.h`, `sdk/inc/ntlpcapi.h`; `MS-DOS`: `v2.0/{DEVSYM.ASM,DEV.ASM,BUF.ASM}`, `v4.0/{MSAUX.ASM,MSCON.ASM}` | **64 / 100** | **91 / 100** | `kira_l3_ring_t` unifying `netpipe` + `RingPTY`: `2 MiB` HugePage arena (unbounded `cap_bytes`), cacheline-padded SPSC `_Atomic size_t head/tail`, 2-segment wraparound `memcpy`, `0-float` INT8 Q7 pressure guard (`16`/`96`/`120`) |
| **R9** | **FAT/USN Journal & OmniBTree Storage**<br>`kira_t3_run_wiring.c`, `kira_portal_fd.c` | `MS-DOS`: `v2.0/FAT.ASM`, `v4.0/{MSDISK.ASM,MSBIO1.ASM}`; `nt5src`: `fsrtl/{largemcb.c,stackovf.c,tunnel.c}`, `fs/ntfs/{ntfs.h,ntfsstru.h,index.h,indexsup.c,usnsup.c}` | **64.8 / 100** | **94.8 / 100** | `kira_l3_mcb_run_t` (24 B VCN->LCN CoW runs) + `512 B` `"INDX"` B+Tree nodes + `64 B` `kira_l3_usn_event_t` in `2 MiB` HugePage arenas, CRC32C, `16 KiB` page awareness, `openat2`/`SO_PEERCRED` -> INT8 FS anomaly gate |
| **R10** | **Job Objects, Security Token & Sandbox**<br>`kira_gamemode.c`, `kira_landlock.c`, `kira_seccomp.c`, `kira_android_zygote.c` | `nt5src` & `win2k`: `ps/{psjob.c,psp.h}`, `se/{token.c,sep.h,accessck.c}` | **—** | **84 / 100** | Unified `kira_job_token` coordinator in `2 MiB+` HugePage arena: nested monotonic `EJOB` hierarchy, dual-pass `UserAndGroups` ∩ `RestrictedSids` `SepAccessCheck`, `JIT_ADMIN` auto-revoke, `pidfd` + cgroup v2 + Landlock + Seccomp + Zygote binding |

---

## Q&A Deep-Dive Synthesis (`Q1`–`Q10`)

### Q1 (R1): How do NT5 `sectsup.c` / `sysload.c` section mappings compare with `kira_pe.c` + `kira_exec_pe64.c`, and how should they unify under Layer-3?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/mm/creasect.c` (`NtCreateSection`, `MmCreateSection`, `MiCreateImageFileMap`, `MiVerifyImageHeader`), `sectsup.c` (`MiSegmentDelete`, `MiSectionDelete`, `MmForceSectionClosed`, `MiCleanSection`, `MiCheckControlArea`), `sysload.c` (`MmLoadSystemImage`, `MiLoadImageSection`, `MiResolveImageReferences`, `MiSnapThunk`, `MiWriteProtectSystemImage`), and `mapview.c` (`MiMapViewOfImageSection`). `win2k-master/private/ntos/mm/{sectsup.c,sysload.c}` mirrors the two-stage `CONTROL_AREA` + `SUBSECTION` + prototype `MMPTE` model, applying `MiWriteProtectSystemImage` only *after* relocation and IAT snapping.
* **2026 & KiraOS Gap:** Win11 24H2/25H2 enforces VBS-gated hotpatching + CFG/XFG; Linux 6.12+ provides `mseal(2)` (`SYS_mseal` 462) and mTHP; Android 15–17 mandates `16,384 B` ELF `LOAD` alignment; Darwin enforces `MH_PIE` and `LC_CODE_SIGNATURE`. Currently `kira_pe.c` enforces `W^X`, IAT isolation, and `mseal(2)`, whereas `kira_exec_pe64.c` duplicates header/import parsing, uses raw `mmap` without `kira_hugepage.h`, omits `mseal(2)` and `.pdata` registration, resolves only 3 `kernel32.dll` stubs, and carries zero `truss` contracts.
* **Layer-3 C11 Upgrade (`68 -> 95`):**
  1. Route `kira_exec_pe64_load` directly through `kira_pe_parse()` + `kira_pe_build_map_plan()`, allocating `>= 64 KiB` / `>= 2 MiB` images via `kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)` and sealing via `kira_pe_apply_map_plan(..., true)` with `SIZE_MAX`-checked virtual spans (no `4 MiB` or `256 MiB` hard caps).
  2. Add runtime-CPUID-gated `__AVX2__` SHA-256 / section-hash kernels (`llm.asm` alignment) and `int8_t kira_pe_truss_anomaly_score_i8()` (`0-float` Q0.7 weighted scoring of `W^X`, missing `NX_COMPAT`/`DYNAMIC_BASE`, un-isolated IAT, and section overlaps).
  3. Back `KnownDlls` with a `2 MiB`-aligned read-only export hash table supporting ordinal (`bit 63`) + named thunks, register `.pdata` `RUNTIME_FUNCTION` entries with `kira_fault_bridge.c`, and annotate `kira_exec_pe64.h`/`.c` with full `truss` contracts.

---

### Q2 (R2): How do NT `hivesync.c` / `hiveload.c` WAL mechanics bridge `kira_reg.c` and `kira_hive_wal.c` into `kira_hive_v3`?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/inc/hivedata.h` (`_HBASE_BLOCK` `"regf"`, `Sequence1`/`Sequence2`, `HLOG_DV_SIGNATURE` `"DIRT"`), `config/cmp.h` (`_CMHIVE`, `CmLockHive`), `config/hive.h`, `config/hivesync.c` (`HvMarkCellDirty`, 512 B `HSECTOR_SIZE` `DirtyVector`, `HvpDoWriteHive` `Sequence1++ -> flush -> Sequence2++`, `HvpWriteLog`), `config/hiveload.c` (`HvpRecoverData`, `HvCloneHive`, `HvShrinkHive`), `config/hivebin.c`/`hivecell.c`/`hivesum.c` (`HvpHeaderCheckSum`), plus `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/CONFIG/{HIVE.H,HIVESYNC.C,HIVELOAD.C,HIVESUM.C}`.
* **2026 & KiraOS Gap:** `kira_reg.c` (`78/100`) already uses `2 MiB` HugePage bins, `SSE4.2` CRC32C, dual-hash `O(1)` lookup, and `truss` contracts, but lacks WAL persistence, domain isolation, and compaction. `kira_hive_wal.c` (`66/100`) has `seq1`/`seq2` + `app_domain_hash`, but hard-caps at 64 entries / 64 B values, uses bit-by-bit scalar CRC32C, allocates `~20.5 KiB` on the stack, lacks `truss` contracts, and retains ticket jargon.
* **Layer-3 C11 Upgrade (`72 -> 93`):**
  1. Unify into `kira_hive_v3` with a compact `<= 160 B` handle (`_Static_assert`) and unbounded `2 MiB` HugePage arenas (`kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)` + `MADV_COLLAPSE` / `MADV_DONTNEED`, no `4 MiB` cap, `< 1 KiB` stack frames).
  2. Standardize `SSE4.2` CRC32C + Slicing-by-8 fallback and add `__AVX2__` 8-way open-addressing hash probe (`_mm256_cmpeq_epi32`) over packed `uint32_t key_hashes[8]`.
  3. Implement dual rotating WALs (`.wal0`/`.wal1` by `seq1 & 1u`), arena-backed dirty-bin bitmaps, `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH)` atomic persistence, iterative `kira_hive_v3_compact()`, and a `0-float` `int8_t` `[0, 127]` anomaly guard rejecting domain-mismatch or `seq1 != seq2` replay probes at `>= 64`.

---

### Q3 (R3): How do Windows `sdbapi` / `Apphelp` internals inform a 2026-ready `kira_shimdb.c` upgrade?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/win32/client/process.c` (`BasepCheckBadapp`), `windows/appcompat/apphelp/check.c` (`ApphelpCheckExe`, `SdbGetMatchingExe`), `base/ntdll/ldrinit.c` (`LdrpLoadShimEngine`, 7 `SE_*` exports), `public/internal/windows/inc/shimdb.h` (`SHIMDB_MAGIC` `'sdbf'`, `DB_HEADER`, `INDEX_RECORD`), `windows/appcompat/sdbapi/{sdbp.h,index.c,dbaccess.c,attributes.c}` (`PDB_MAIN`/`TEST`/`LOCAL`, `SdbMakeIndexKeyFromString` 8-char prefix packing + `SdbpBinarySearchFirst` collision chaining), and `win2k-master/private/{ntos/w32/ntuser/client/badapp.c,shell/lib/badapps/badapps.c}`.
* **2026 & KiraOS Gap:** `kira_shimdb.c` (`74/100`) uses 64-bit `(fnv1a<<32)|crc32c` sorted keys, `uint64_t` offsets (no `4 MiB` cap), `< 8 KiB` stack, and `0-float` INT8 scalar scoring, but checks only header CRC32C (no payload CRC), stops on first `key64` match without collision scanning, lacks `2 MiB` HugePage binding, misses 2026 OS quirks (`NTSYNC`, Android 16 KiB backcompat, Darwin Rosetta 2), and lacks `AVX2` vector scoring.
* **Layer-3 C11 Upgrade (`74 -> 94`):**
  1. Add `KIRA_SHIM_USE_NTSYNC`, `KIRA_SHIM_ANDROID_16K_BACKCOMPAT`, `KIRA_SHIM_DARWIN_ROSETTA2_GAME`, and `KIRA_SHIM_BINFMT_EBPF_HOOK`.
  2. Introduce `kira_shimdb_arena_t` (`kira_huge_buf_t` + `layer_id` `MAIN`/`TEST`/`LOCAL`) and `64 B` `kira_shimdb_blob_hdr_v2_t` with `payload_crc32c` and `feature_vec_offset`.
  3. Replace single-hit `bsearch` break with lower-bound binary search + bounded collision scan (`<= 16` candidates) and add `1024`-entry `ShimCache` ring telemetry.
  4. Add `CPUID`/`XGETBV`-gated `AVX2` INT8×INT8 dot-product scorer `kira_shimdb_score_vec_i8()` (`0-float`, clamped `[0, 127]`, fail-closed `127`) with `truss` contracts.

---

### Q4 (R4): How do NT5 `trap.asm` / `exdsptch.c` SEH/VEH mechanics harden `kira_fault_bridge.c` and `kira_abins.c`?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/ke/amd64/{trap.asm,exceptn.c}` (`KiExceptionDispatch`, `KeContextFromKframes`/`ToKframes`, `KiDispatchException`), `rtl/amd64/exdsptch.c` (`RtlDispatchException` invoking `RtlCallVectoredExceptionHandlers` before `RtlVirtualUnwind`, 16-byte `EstablisherFrame` alignment), `ke/i386/{trap.asm,exceptn.c}`, `rtl/i386/exdsptch.c` (`FS:[0]` walk, non-stack handler rejection, `DpcRoutineActive` stack-limit pivot), and `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/{KE,RTL}/I386/{EXCEPTN.C,EXDSPTCH.C}`.
* **2026 & KiraOS Gap:** `kira_fault_bridge.c` maps POSIX signals -> Mach/NTSTATUS and enforces CET/GCS shadow-stack checks + `SYSCALL_USER_DISPATCH`, and `kira_abins.c` enforces SipHash-2-4 pinning + 1-hop `allow_mask` isolation. However, `kira_fault_bridge.c` lacks a pre-unwind VEH/VCH ring, Guard EH Continuation (`ehcont`) target verification, `altstack` pivot support, Android MTE / ARM64e PAC `si_code` mapping, `_Static_assert(< 65536)` frame guards, and cross-checking faulted handlers against `kira_abins_ctx_t`.
* **Layer-3 C11 Upgrade (`Target: 91`):**
  1. Add `kira_fb_veh_ring_t` (`<= 16` slots under 64-bit seqlock) for ordered pre-unwind VEH and post-unwind VCH dispatch.
  2. Add `kira_fb_altstack_t` (1-shot bounded pivot) and `kira_fb_ehcont_view_t` (sorted Guard EH continuation targets under seqlock), plus `KIRA_FB_SEGV_MTESERR`/`MTEAERR` and `KIRA_FB_ILL_PACAUTH`.
  3. Wire `kira_fb_arena_view_bind_huge()` to `kira_huge_truss_buf_valid()` (no `4 MiB` cap), bind `kira_abins_ctx_t` handler namespace verification into `kira_fb_step_unwind_l3()`, add `0-float` `kira_fb_score_dispatch_guard_i8()`, and enforce `_Static_assert(sizeof(...) < 65536u)`.

---

### Q5 (R5): How do NT5 `obhandle.c` / `obref.c` / `obdir.c` patterns scale `kira_obj_table.c` and `CapVault` past 128 slots with `0` UAF?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/ob/{obhandle.c,obref.c,obdir.c,obp.h}` (`ExCreateHandle`, `ObpSafeInterlockedIncrement` `0 -> 1` CAS guard, `ObReferenceObjectSafe`, `ObDereferenceObjectDeferDelete`, `ObpProcessRemoveObjectQueue`, `EX_PUSH_LOCK` directory locking, `OBP_LOOKUP_CONTEXT`, `ObpGetShadowDirectory`, `ObpEncodeProtectClose`) contrasted with `win2k-master/private/ntos/ob/*` (which lacked `0 -> 1` CAS protection and per-directory `EX_PUSH_LOCK`).
* **2026 & KiraOS Gap:** `kira_obj_table.c` (`58/100`) hard-caps `KIRA_OBJ_MAX_SLOTS = 128u`, uses $O(N)$ linear scans, has non-atomic `uint32_t refcount` with no `0 -> 1` CAS guard or deferred-delete queue, and is decoupled from `CapVault`'s MAC/epoch checks in `kira_t3_run_wiring.c`.
* **Layer-3 C11 Upgrade (`58 -> 88`):**
  1. Replace the 128-slot flat array with a 2-level radix directory of **`2 MiB` HugePage slabs** (`32,768` × `64 B` `_Alignas(64)` `kira_l3_slot_t` per slab, `O(1)` free-list, `<= 200 B` stack manager, scaling up to `134M` handles with no `4 MiB` cap).
  2. Pack `[DELETING:1 | PROTECT_CLOSE:1 | refcnt:30]` into `_Atomic uint32_t refcnt_state` and implement NT5 `0 -> 1` CAS `kira_l3_retain_safe()` + asynchronous `kira_l3_defer_q_t`.
  3. Bind `CapVault` `mac_tag` directly per slot (preserving constant-time compare + 5-retry lockout), add `0-float` `int8_t prio_guard`, and implement a bounded `O(1)` Robin-Hood namespace directory (`MAX_PROBE = 8`, `MAX_DEPTH = 16`, `MAX_SYMLINKS = 8`) blocking Win11 `ObpLookupObjectName` race amplification.

---

### Q6 (R6): How do NT5 `allocvm.c` / `pagfault.c` / `mi.h` VAD mechanics upgrade `kira_proto_vm.c` with `kira_hugepage.h`?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/mm/mi.h` (`MMVAD`, `MMVAD_SHORT`, `MMVAD_FLAGS` `LargePages`/`MemCommit`/`WriteWatch`/`NoChange`, `MiLocateAddressInTree`, `MiInsertVad`), `allocvm.c` (`NtAllocateVirtualMemory`, `64 KiB` `X64K` granularity, `MM_MAX_COMMIT`), `pagfault.c` (`MiDispatchFault`, `MiResolveDemandZeroFault`, `MiResolveProtoPteFault`, `LARGE_PAGES` `KeFillLargeEntryTb`), and `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/MM/{MI.H,ALLOCVM.C,PAGFAULT.C}`.
* **2026 & KiraOS Gap:** `kira_proto_vm.c` (`71/100`) hard-caps `KIRA_PVM_MAX_REGIONS = 64u` with $O(N)$ linear scans, rejects page sizes `> 16 KiB` in `is_valid_page_size()`, lacks `RESERVE` vs `COMMIT` tracking and `PAGE_GUARD` (`MADV_GUARD_INSTALL`) one-shot traps, is completely unwired from `kira_hugepage.h` (`64K`/`512K`/`2M` mTHP + `MADV_COLLAPSE`/`MADV_DONTNEED`), and lacks a `0-float` INT8 fault-storm scorer.
* **Layer-3 C11 Upgrade (`71 -> 96`):**
  1. Replace inline `regions[64]` with chained `2 MiB` HugePage arenas (`32,760` × `64 B` VADs per `2 MiB` arena, sorted VPN index for $O(\log N)$ lookup, `<= 256 B` `kira_proto_vm_t` on stack, no `4 MiB` cap).
  2. Add `KIRA_PVM_FLAG_RESERVE`, `COMMIT`, `GUARD`, and `LARGE_2M` / `MTHP_512K` / `MTHP_64K` wired to `kira_huge_alloc_tier` / `kira_huge_advise_tier` / `kira_huge_dontneed`.
  3. Upgrade `kira_pvm_fault()` to handle one-shot `GUARD` clearing, demand-zero `RESERVE -> COMMIT`, and mTHP-aligned CoW byte conservation (`shared + private_dirty == committed`).
  4. Add `0-float` `int8_t kira_pvm_anomaly_score_i8()` with `truss` `kira_huge_truss_*` assertions.

---

### Q7 (R7): How do NT5 `pushlock.c` / `wait.c` / `mutant.c` primitives upgrade `kira_gaming.c` and `kira_vk_sync2.c`?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/ex/pushlock.c` (`EX_PUSH_LOCK`, `EX_PUSH_LOCK_WAIT_BLOCK`, `ExfAcquirePushLockExclusive`/`Shared`, `ExAllocateCacheAwarePushLock`), `ke/wait.c` (`KeWaitForMultipleObjects`, `MAXIMUM_WAIT_OBJECTS` `64` bugcheck), `ex/mutant.c` (`ExpDeleteMutant` abandoned release), `ke/eventobj.c`, and `win2k-master/private/ntos/{ex/mutant.c,ke/wait.c,ex/event.c}` (pre-PushLock baseline).
* **2026 & KiraOS Gap:** NT 5.1 PushLocks suffer LIFO writer starvation and a 64-object `KeWaitForMultipleObjects` ceiling; `kira_gaming.c` caps `futex_waitv` at `16U` instead of Linux's `128`; `kira_vk_sync2.c` leaves `waiter_ring_dispatch()` unlocked and implements `wait_all`/`wait_any` as non-blocking poll predicates.
* **Layer-3 C11 Upgrade (`Target: 87`):**
  1. Create `kira_nt_sync.h`/`.c` with single-word `kira_pushlock_t` (`WAKING` FIFO reversal + `WRITER_PENDING` anti-starvation, `<= 64 B` stack waiter), `kira_mutant_t` (deadlock detection via `kira_wait_graph_t` + abandoned recovery), `kira_event_t` (Auto/Manual reset + optional `eventfd`), and `0-float` INT8 backoff/boost deltas.
  2. Implement `kira_wait_many()` (`<= 16` stack-local, `17..128` backed by `2 MiB` HugePage arena) dispatching to `/dev/ntsync` -> `SYS_futex_waitv` -> `kira_pushlock_t` fallback, and derive cache-aware fan-out from `sysconf(_SC_PAGESIZE)` (Android 16 KiB agnostic).
  3. Guard `kira_vk_sync2.c` `waiter_ring_dispatch()` with `kira_pushlock_t` and raise `kira_gaming.c` `KIRA_FUTEX_WAITV_MAX` to `128U` via `kira_wait_many()`.

---

### Q8 (R8): How do NT5 LPC and MS-DOS ring/char I/O unify `kira_uring_netpipe.c` and `RingPTY` into `kira_l3_ring`?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/{lpcp.h,lpcsend.c,lpcrecv.c,lpcreply.c,lpcqueue.c,amd64/lpcmove.asm}` (`LpcpLock` global `FAST_MUTEX`, `LpcpMessagesLookaside`, `PORT_MAXIMUM_MESSAGE_LENGTH` 512 B inline / `PORT_VIEW` sections) and `MS-DOS-main/v2.0/source/{DEVSYM.ASM,DEV.ASM,BUF.ASM}` + `v4.0/src/BIOS/{MSAUX.ASM,MSCON.ASM}` (`SYSDEV`, `SRHEAD`, 1–2 B `AUXBUF`/`ALTAH` polling).
* **2026 & KiraOS Gap:** `kira_uring_netpipe.c` enforces `SINGLE_ISSUER | DEFER_TASKRUN`, `SEND_ZC >= 4096`, and `0 B` `.bss`, while `RingPTY` in `kira_t3_run_wiring.c` uses a 256 B inline array with non-atomic `head`/`tail` and byte-by-byte copy loops, disconnected from `kira_hugepage.h` and retaining ticket jargon.
* **Layer-3 C11 Upgrade (`64 -> 91`):**
  1. Introduce `kira_l3_ring_t` (`< 4 KiB` descriptor, `0 B` `.bss`) backed by `kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)` with unbounded power-of-two `cap_bytes` (`>= 4096`, no `4 MiB` cap).
  2. Isolate producer `head` and consumer `tail` on separate `_Alignas(64)` cachelines with C11 `<stdatomic.h>` `acquire`/`release`, copying in at most 2 contiguous wraparound `memcpy` segments and bridging `SEND_ZC` (`>= 4096 B`) to `kira_unp_ctx_t`.
  3. Compute `0-float` INT8 Q7 pressure (`pressure_q7 = (used_bytes * 127ULL) / cap_bytes`) with thresholds `16` (idle `MADV_DONTNEED` shrink), `96` (`FLUSH_BATCH` / `SEND_ZC`), and `120` (non-blocking `BACKPRESSURE`), all guarded by `truss` contracts.

---

### Q9 (R9): How do MS-DOS FAT + NT `FsRtl`/`NTFS` B-Tree/USN internals upgrade `OmniBTree-Journal` and `kira_portal_fd.c`?
* **Gold Archive Findings:** `MS-DOS-main/v2.0/source/FAT.ASM` (`UNPACK`, `PACK`, `MAPCLUSTER`), `v4.0/src/BIOS/{MSDISK.ASM,MSBIO1.ASM}` (`MEDIA$CHK`, `GET$BPB`, `STRATEGY`, `DSK$IN`), `nt5src-master/Source/XPSP1/NT/base/ntos/fsrtl/{largemcb.c,stackovf.c,tunnel.c}` (`NONOPAQUE_MCB`, `FsRtlPostStackOverflow`), `fs/ntfs/{ntfs.h,ntfsstru.h,index.h,indexsup.c}` (`INDEX_ROOT` -> `"INDX"` `INDEX_ALLOCATION_BUFFER` + `LSN` + `NtfsGrowLookupStack`), and `fs/ntfs/usnsup.c` (`USN_RECORD`, `USN_PAGE_SIZE`, `NtfsPostUsnChange`, `NtfsValidateUsnPage`).
* **2026 & KiraOS Gap:** `kira_portal_fd.c` (`88/100`) already enforces `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, `O_TMPFILE`, `SCM_RIGHTS` + `SO_PEERCRED`, and `truss` contracts, but `OmniBTree-Journal` in `kira_t3_run_wiring.c` (`42–55/100`) is a single-node stub (`kira_btree_promote_nonresident`) with a 64-entry stack USN ring, no MCB extent runs, no B+Tree splits, no CRC32C, and no INT8 FS anomaly guard.
* **Layer-3 C11 Upgrade (`64.8 -> 94.8`):**
  1. Define `24 B` `kira_l3_mcb_run_t` (64-bit VCN->LCN CoW runs) and `512 B` `kira_l3_btree_node_t` (`"INDX"` magic, `ORDER=16`, `lsn`, `cow_refcnt`) + `64 B` `kira_l3_usn_event_t` (`crc32c`, `page_order_bytes = sysconf(_SC_PAGESIZE)` for Android 16 KiB parity) stored in `2 MiB` HugePage `node_arena` and `usn_arena` (no `4 MiB` cap, `0 >= 64 KiB` stack frames).
  2. Implement `kira_l3_mcb_clone_cow()` and `kira_l3_usn_append()` with `truss` contracts.
  3. Wire `kira_portal_commit_tmpfile()` / `kira_portal_broker_redeem_fd()` to emit USN events and feed `0-float` `kira_l3_score_fs_anomaly_i8()` (`>= 64` blocks `kira_portal_broker_mint_uri()`).

---

### Q10 (R10): How do NT5 `psjob.c` / `token.c` / `accessck.c` unify `kira_gamemode`, `kira_landlock`, `kira_seccomp`, and `kira_android_zygote`?
* **Gold Archive Findings:** `nt5src-master/Source/XPSP1/NT/base/ntos/ps/{psjob.c,psp.h}` (`NtCreateJobObject`, `NtAssignProcessToJobObject`, `PspCaptureTokenFilter`, `NtTerminateJobObject`, `PspFoldProcessAccountingIntoJob`), `se/{token.c,sep.h,accessck.c}` (`_TOKEN` `UserAndGroups` + `RestrictedSids`, `SepDuplicateToken`, `SepAccessCheck`, `SepSidInTokenEx`), and `win2k-master/private/ntos/{ps/psjob.c,ps/psp.h,se/token.c,se/accessck.c}`.
* **2026 & KiraOS Gap:** KiraOS has strong isolated enforcers (`kira_gamemode.c` `pidfd`/cgroup v2, `kira_landlock.c` ABI v1–v9, `kira_seccomp.c` BPF + `USER_NOTIF`, `kira_android_zygote.c` UID/GID isolation), but no unified **Layer-3 Job + Restricted Token Coordinator** binding NT dual-pass `RestrictedSids` evaluation and nested monotonic `EJOB` limits across them.
* **Layer-3 C11 Upgrade (`Target: 84`):**
  1. Introduce `kira_job_token.h`/`.c` backed by a caller-owned `2 MiB+` `kira_huge_buf_t` arena (`0 B` `.bss`, `0` heap, `< 4 KiB` stack, no `4 MiB` cap, `0-float` INT8 `trust_q7` `[0..127]`).
  2. Support nested monotonic `kira_job_create()` (child can only tighten `security_limit_flags`, `active_memory_limit`, and `integrity_level`), `kira_token_filter_restrict()` (`NO_ADMIN` / `KIRA_TOK_JIT_ADMIN` auto-revoked on job exit), and dual-pass `kira_se_access_check()` (`UserAndGroups` pass 1, `RestrictedSids` pass 2, deny-wins).
  3. Bind `kira_job_assign_pidfd()` to `pidfd_open`, cgroup v2 `cpu.weight`/`memory.max`, Zygote UID/GID policy, Landlock domain, and Seccomp BPF filter, with bounded depth-first `kira_job_terminate_tree()` via `pidfd_send_signal`.

---

## Cross-Cutting Priority Remediation Order (Team 3 & Team 7)

1. **Unify `kira_hugepage.h` & Eliminate Inline Array Caps:** Wire `kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)` into `kira_exec_pe64.c` (R1), `kira_hive_v3` (R2), `kira_shimdb.c` (R3), `kira_obj_table.c` (R5, removing 128-slot cap), `kira_proto_vm.c` (R6, removing 64-VAD cap), `kira_wait_many` (R7, raising 16 -> 128), `kira_l3_ring` (R8, removing 256 B RingPTY cap), `kira_omnibtree_l3` (R9), and `kira_job_token` (R10) — preserving **NO `4 MiB` cap** and **`0 >= 64 KiB` stack frames**.
2. **Deploy `0-Float` INT8 Guards & `AVX2` Kernels:** Add `CPUID`/`XGETBV`-gated `__AVX2__` paths in R1/R2/R3 and deterministic `[0, 127]` `0-float` INT8 anomaly/pressure scorers across R1, R2, R3, R4, R6, R8, R9, and R10.
3. **Close Cross-Module Security & `truss` Contract Gaps:** Add `truss` contracts to `kira_exec_pe64.c` and `kira_hive_wal.c`/`kira_t3_run_wiring.c`, bind `kira_abins_ctx_t` to `kira_fault_bridge.c`, bind `CapVault` per-slot in `kira_obj_table.c`, guard `kira_vk_sync2.c` waiter rings with `kira_pushlock_t`, and wire `kira_portal_fd.c` rejections into `kira_l3_score_fs_anomaly_i8()`.
