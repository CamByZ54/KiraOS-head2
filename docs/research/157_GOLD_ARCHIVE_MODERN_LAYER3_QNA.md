# Study 157: Gold Archive & 2026 Cross-OS Layer-3 Runtime Q&A

**Date:** 2026-12-26  
**Scope:** Team 3 & Team 7 (`src/runtime/*`) — 10 parallel disjoint read-only architects inspecting `MS-DOS-main.zip` (`118.1 MiB`, 1,645 entries), `windows_nt_3_5_source_code-master.zip` (`215.0 MiB`, 63,218 entries), `win2k-master.zip` (`87.7 MiB`, 27,454 entries), and `nt5src-master.zip` (`2,015.3 MiB`, 302,535 entries) in-memory via Python `zipfile` (zero extraction to disk), compared against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB` `MADV_HUGEPAGE`, AVX2 `INT8xINT8`, `0-float` INT8 LSM guard), and `truss` (formal 4-clause contracts + replayable proofs).  
**Constraints:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), `0` stack frames `>= 64 KiB`, **no `4 MiB` cap**, `0-float` INT8 guards, zero wave/ticket jargon.  
**10-Lane Proposed Layer-3 Mean:** **85.70 / 100** (`89 + 86 + 86 + 86 + 87 + 93 + 84 + 84 + 76 + 86 = 857`).

---

## Summary Matrix

| Lane | Target Module | Gold Archive Primary Source | Proposed Layer-3 C11 Upgrade | Score |
| :--- | :--- | :--- | :--- | ---: |
| 1 | `src/runtime/win32/kira_pe.c` | `MS-DOS` `EXEC.ASM`; NT 3.5 `LDRRELOC.C`; Win2K `ldrreloc.c`, `dload.c`; NT5 `ldrreloc.c`, `delayimp.h`, `ldrinit.c` (`LdrpInitializeTls`) | `kira_pe_rt_phase_*` — staged W^X relocation + `align_mask`/overlap fix + protected delay-load binder + `InLoadOrder` TLS lifecycle & proof | **89 / 100** *(base 68)* |
| 2 | `src/runtime/win32/kira_reg.c` | NT 3.5 `CMP.H`; Win2K `hivedata.h` (`DIRT`), `cmdata.h`; NT5 `hivecell.c` (`HHIVE_FREE_DISPLAY_SIZE=24`), `hiveload.c`, `hivesync.c`, `cmsecache.c` | `kira_nt_freelist_t` + `kira_nt_sk_cache_t` + `kira_nt_hive_recover_to_arena()` (24-bin free list, `sk` dedup cache, atomic persist) | **86 / 100** |
| 3 | `src/runtime/win32/kira_gamemode.c` | NT 3.5 `BALMGR.C`, `WAITSUP.C`; Win2K `psjob.c`; NT5 `psp.h` (`PSP_NUMBER_OF_SCHEDULING_CLASSES=10`), `psjob.c`, `balmgr.c` | `kira_gm_job_ledger_t` (`<= 128 B`) + `kira_gm_job_ledger_step_l3()` — `ActiveProcessLimit`, saturating `JobTime`, `IDLE` quantum block, FNV-1a64 proof | **86 / 100** |
| 4 | `src/runtime/core/kira_fast_acl.c` | `MS-DOS` `HANDLE.ASM`; NT 3.5 `EX/HANDLE.C`, `OBP.H`; Win2K `obse.c`; NT5 `ex.h` (`LEVEL_CODE_MASK=3`), `ob.h` (`NUMBER_HASH_BUCKETS=37`), `obdir.c`, `obhandle.c` | `kira_l3_handle_ns_t` (`2 MiB` slabs up to 8.3M handles) — 16 B generation-tagged entries, 37-bucket silo directory + shadow fallback, `token_epoch` cache | **86 / 100** |
| 5 | `src/runtime/gpu/kira_vk_mem.c` | `MS-DOS` `ARENA.INC`; NT 3.5 `MI.H`; Win2K `vadtree.c`; NT5 `mi.h` (`MM_WRITECOPY=5`, `SecNoChange`), `mapview.c`, `sectsup.c`, `forksup.c`, `pagfault.c` | `kira_vkmem_section_t` — refcounted shared section, `WRITECOPY`/`SECRET` CoW break (`pressure_q7 >= 112` fail-closed), mTHP tier alignment (`64K/512K/2M`) | **87 / 100** |
| 6 | `src/runtime/win32/kira_shimdb.c` | NT 3.5/Win2K `wowcmpat.h`, `lcompat.c`; NT5 `shimdb.h` (`'sdbf'`, `SDB_MAX_LAYERS=8`, `TAG_MATCH_MODE`), `read.c`, `index.c`, `sdbapi.c`, `check.c`, `wshimdb.c` | `kira_sdb_match_set_t` (`<= 88 B`) + `kira_shimdb_resolve_match_set()` — unified indexed/sequential eval, hoisted `visited`, `UNIQUE_KEY`, AVX2 `shimdb_risk_dot_i8` | **93 / 100** *(base 78)* |
| 7 | `src/runtime/gpu/kira_vk_sync2.c` | NT 3.5 `KE.H` (`_DISPATCHER_HEADER`, `_KWAIT_BLOCK`); Win2K/NT5 `wait.c` (`THREAD_WAIT_OBJECTS=3`), `mutntobj.c`, `eventobj.c`, `semphobj.c` | Unified 64 B `kira_vksync_disp_slot_t` + 24 B `kira_vksync_wait_block_t` — `O(n log n)` heapsort, `WAIT_ALL`/`WAIT_ANY`, two-phase satisfy, SHA-256 proof | **84 / 100** |
| 8 | `src/runtime/win32/kira_dxvk.c` | NT 3.5 `GDICSR.DOC`, `CSRGDI.H`, `BATCHINF.H`, `SUBBATCH.H`, `GLTEB.H`; NT5 `local.h` (`GdiTebBatch`, `NtGdiFlush`), `ntgdi.h` | `kira_dxvk_ipc_ring_t` (`128 B` `KIPC` + `64 B` `KIPR`) — release/acquire SPSC ring, `OOB_PTR` flag, `chain_sha256`, fence-gated `retire_and_reclaim` | **84 / 100** |
| 9 | `src/runtime/core/kira_uring_netpipe.c` | NT 3.5 `QUEUEOBJ.C`, `COMPLETE.C`; Win2K `io.h`, `ke.h` (`_KQUEUE`), `queueobj.c`, `complete.c`; NT5 `npstruc.h` (`_DATA_QUEUE`), `datasup.c` | `kira_l3_ioport_v2_t` (`< 512 B`) + 40 B Vyukov MPSC `kira_l3_cqe_v2_t` + `_KQUEUE` worker caps + NPFS byte quota + public `kira_l3_proof_emit_public` | **76 / 100** |
| 10 | `src/runtime/abi/kira_abins.c` | `MS-DOS` `DISPATCH.ASM`; NT 3.5 `EXDSPTCH.C`, `INT21MAP.C`; Win2K `exceptn.c`, `vdmint21.c`; NT5 amd64 `exdsptch.c` (`.pdata`), `ntxcapi.h` | `kira_abins_thunk_gate` — 1-hop `allow_mask`, `4K`/`16K` alignment (Android 15–17), CET/PAC flags, 0-float INT8 Q7 trap-storm lockout, SipHash-2-4 proof | **86 / 100** |

---

## Detailed Q&A Designs & Verified Gaps

### Q1 — Staged W^X Relocations, Protected Delay-Load & TLS Lifecycle (`src/runtime/win32/kira_pe.c`, **89/100**, baseline 68/100)
- **Gold Archive Sources:** `MS-DOS-main/v4.0/src/DOS/EXEC.ASM` (`exec_do_reloc`, `exec_reloc_one`); NT 3.5 `LDRRELOC.C` (`LdrRelocateImage`, `LdrProcessRelocationBlock`); Win2K `private/ntos/rtl/ldrreloc.c` and `private/sdktools/imagehlp/dload.c`; NT5 `base/ntos/rtl/ldrreloc.c` (`LdrRelocateImageWithBias`, `IMAGE_FILE_RELOCS_STRIPPED` conflict check at L238), `public/sdk/inc/delayimp.h` (`ImgDelayDescrV2`, `dlattrRva`, `UnloadInfo`), and `base/ntdll/ldrinit.c` (`LdrpInitializeTls`, `LdrpCallTlsInitializers`).
- **2026 Cross-OS:** Windows 11 validates CFG/XFG/CET shadow stacks and isolates delay-load IATs (`ProtectDelayloadIAT`); macOS/iOS `dyld4` applies linear chained fixups with ARM64e PAC before freezing `__DATA_CONST`; Linux 6.12+/7.0 enforces `RELRO` + `mseal(2)` (syscall 462).
- **Verified Gaps in `kira_pe.c`:**
  1. `validate_basereloc_directory` (L1566) discards `align_mask` via `(void)align_mask;`, while `kira_pe_apply_relocations` (L3057) rejects misaligned targets.
  2. `kira_pe_apply_relocations` (L3073–L3078) requires `init_prot == RW && final_prot != EXEC`, blocking legitimate `.text`/`.rdata` fixups (vtables, jump tables, TLS callback arrays).
  3. Missing `HIGHADJ` (type 4), explicit `IMAGE_FILE_RELOCS_STRIPPED` handling, and self-overlap checks against `[dir_rva, dir_rva + dir_size)`.
  4. Delay-load and TLS directories are validate-only with no binding state machine, `pUnloadIAT` rollback, `InLoadOrder` slot allocation, or forward/reverse attach/detach schedule.
- **Layer-3 C11 Upgrade:** Monotonic `kira_pe_rt_phase_t` (`PARSED -> RELOCATED -> IAT_FROZEN -> TLS_READY -> WX_SEALED`) with:
  - `kira_pe_relocate_staged()` allowing `RO`/`RX` final targets during RW-only staging before `mseal(2)` freeze.
  - `kira_pe_plan_delay_imports()` producing `kira_pe_delay_slot_record_t` with `dlattrRva`, CFG check flag, and `slot_digest`.
  - `kira_pe_plan_tls_lifecycle()` & `kira_pe_tls_schedule_order()` pinning TLS modules, verifying callbacks post-relocation via `kira_pe_verify_cfg_target`, and emitting forward `*_ATTACH` / reverse `*_DETACH` schedules.
  - `kira_pe_commit_rt_proof()` emitting `kira_pe_rt_proof_t` with `lsm_guard_score_i8` (0-float INT8, fail-closed `>= 64`), `mseal_applied`, and FNV-1a/CRC32 chain digest.

### Q2 — NT Registry Segregated Free-List, `sk` Dedup Cache & Persistent Recovery (`src/runtime/win32/kira_reg.c`, **86/100**)
- **Gold Archive Sources:** NT 3.5 `NT-782/PRIVATE/NTOS/CONFIG/CMP.H` (`_CM_KEY_SECURITY`, `_CELL_DATA`); Win2K `hivedata.h` (`HCELL_TABLE_SHIFT=21`, `HBLOCK_SIZE=0x1000`, `HLOG_DV_SIGNATURE="DIRT"`), `cmdata.h`; NT5 `hivedata.h` (`HHIVE_FREE_DISPLAY_SIZE=24`, shift `3`, bias `7`), `hivecell.c` (`HvAllocateCell`), `hiveload.c` (`HvpRecoverData`), `hivesync.c` (`HvSyncHive`, `HvpWriteLog`), `cmse.c`, `cmsecache.c` (`CmpInitSecurityCache`, `CmpFindSecurityCellCacheIndex`).
- **Verified Gaps:** Bump-only allocator strands interior freed cells; zero `CM_KEY_SECURITY` (`sk` / `0x6B73`) validation or dedup cache; `kira_nt_hive_recover_and_verify` discards its staged buffer instead of persisting/returning it.
- **Layer-3 C11 Upgrade:** Segregated 24-bin free-list index (`kira_nt_freelist_t`) + refcounted `_CM_KEY_SECURITY` dedup cache (`kira_nt_sk_cache_t`) + persistent `kira_nt_hive_recover_to_arena()` using atomic temp file + `fdatasync` + `rename` + `reg_fsync_parent_dir`.

### Q3 — Aggregate Job-Object Scheduling Ledger (`src/runtime/win32/kira_gamemode.c`, **86/100**)
- **Gold Archive Sources:** `MS-DOS` `EXEC.ASM`/`PROC.ASM` (non-preemptive); NT 3.5 `BALMGR.C` (`KeBalanceSetManager`), `WAITSUP.C` (`KiUnwaitThread`); Win2K `psjob.c` (first `EJOB`); NT5 `psp.h` (`PSP_NUMBER_OF_SCHEDULING_CLASSES=10`, default `5`), `psinit.c`, `psjob.c` (`PspApplyJobLimitsToProcess`, `IDLE` quantum-override block at L2380–2395), `balmgr.c` (`KiScanReadyQueues`).
- **Layer-3 C11 Upgrade:** `kira_gm_job_ledger_t` (`<= 128 B`) with `O(1)` `kira_gm_job_ledger_step_l3()` enforcing `ActiveProcessLimit`, saturating folded `JobTime`/`ProcessTime` math, `IDLE`-class `disable_quantum_eff` prohibition, `scheduling_class > 5` privilege gate, bounded `scan_budget`, and FNV-1a64 proof digest.

### Q4 — Generation-Tagged Handle Table & Silo Directory (`src/runtime/core/kira_fast_acl.c`, **86/100**)
- **Gold Archive Sources:** `MS-DOS` `HANDLE.ASM` (`FreeJFN`, `$ExtHandle`); NT 3.5 `EX/HANDLE.C`, `OBP.H`; Win2K `ex/handle.c`, `ob/obse.c`; NT5 `ex.h` (`_HANDLE_TABLE_ENTRY`, `HANDLE_TRACE_DB_MAX_STACKS=4096`), `ex/handle.c` (`LEVEL_CODE_MASK=3`), `ob.h` (`NUMBER_HASH_BUCKETS=37`, `_DEVICE_MAP`), `obdir.c` (`ObpGetShadowDirectory`), `obhandle.c` (`ObpComputeGrantedAccessIndex`).
- **Layer-3 C11 Upgrade:** `kira_l3_handle_ns_t` (`< 64 KiB`, `2 MiB` chained slabs scaling to ~8.3M handles) with 16 B generation-tagged `kira_l3_handle_entry_t`, 32 B `kira_l3_dir_entry_t` with 37-bucket FNV-1a silo directory + shadow fallback, `O(1)` cached `granted_caps` with `token_epoch` invalidation, monotonic `dup` attenuation, delayed-reuse FIFO, `PROTECT_CLOSE`, and audit proof hooks.

### Q5 — Shared Section Objects, `WRITECOPY` CoW & mTHP Tier Alignment (`src/runtime/gpu/kira_vk_mem.c`, **87/100**)
- **Gold Archive Sources:** `MS-DOS` `ARENA.INC`; NT 3.5 `MI.H` (`_MMVAD`, `_CONTROL_AREA`, `_SEGMENT`); Win2K `mi.h`, `vadtree.c` (`VadHint`/`VadFreeHint`); NT5 `mi.h` (`MM_WRITECOPY=5`, `SecNoChange`, `_SUBSECTION`), `mapview.c`, `sectsup.c` (`MiCheckControlArea`), `forksup.c`, `pagfault.c`.
- **Verified Gaps:** No shared section object, no `WRITECOPY` CoW break path, and `extpool_*` hardcodes `VPN_SHIFT=12` and `2 MiB` instead of mTHP tier alignment (`64K`/`512K`/`2M`).
- **Layer-3 C11 Upgrade:** Refcounted `kira_vkmem_section_t` with `KIRA_VKMEM_PROT_WRITECOPY`/`SECRET`, `kira_vkmem_section_create`, `map_view`, fail-closed `ext_break_cow` (`pressure_q7 >= 112`), `release_view` (free only at zero refs), and runtime mTHP tier alignment fix.

### Q6 — Unified AppCompat ShimDB Match Set & AVX2 Risk Dot (`src/runtime/win32/kira_shimdb.c`, **93/100**, baseline 78/100)
- **Gold Archive Sources:** NT 3.5/Win2K `wowcmpat.h` (`WOWCF_*`), `lcompat.c`; NT5 `shimdb.h` (`'sdbf'`, `SDB_MAX_LAYERS=8`, `SDB_MAX_EXES=4`, `TAG_MATCH_MODE`, `TAG_FLAG_MASK_*`, `TAG_FLAGS_NTVDM1..3`), `read.c`, `index.c` (`SHIMDB_INDEX_UNIQUE_KEY`), `sdbapi.c`, `check.c`, `wshimdb.c`.
- **Verified Gaps:** `sdb_lookup_native` sequential fallback ignores `TAG_SHIM_TAGID`/`TAG_LAYER_TAGID`/`PE_CHECKSUM`/`LINK_DATE`; `sdb_tagid_visited_t` resets inside the loop per `TAGID`; `TAG_INDEX_FLAGS`/`TAG_MATCH_MODE`/`NTVDM` masks are unparsed; shallow native anomaly score.
- **Layer-3 C11 Upgrade:** `kira_sdb_match_set_t` (`<= 88 B`) + `kira_shimdb_resolve_match_set()` unifying indexed and sequential paths through `sdb_eval_exe_record_ex`, hoisting `visited`, enforcing `UNIQUE_KEY`, implementing `MATCH_NORMAL`/`EXCLUSIVE`/`ADDITIVE`, parsing all 6 flag masks, and feeding 32 B structural features into 0-float AVX2/scalar `shimdb_risk_dot_i8`.

### Q7 — Unified Dispatcher Wait Ledger & Canonical Heapsort (`src/runtime/gpu/kira_vk_sync2.c`, **84/100**)
- **Gold Archive Sources:** NT 3.5 `KE.H` (`_DISPATCHER_HEADER`, `_KWAIT_BLOCK`, `_KMUTANT`, `_KSEMAPHORE`); Win2K/NT5 `wait.c` (`KeWaitForMultipleObjects`, `THREAD_WAIT_OBJECTS=3`, `MINLONG` recursion guard), `mutntobj.c` (`Abandoned`), `eventobj.c`, `semphobj.c`.
- **Verified Gaps:** Split-brain between `owner_ledger` (`O(N)`) and `mwait_ledger` (`poll_all` `O(count^2)`, `WAIT_ALL` only), with no replayable proof digest on the wait ledger.
- **Layer-3 C11 Upgrade:** Unified 64 B `kira_vksync_disp_slot_t` (`TIMELINE`/`EVENT_NOTIFY`/`EVENT_SYNC`/`MUTANT`), 24 B `kira_vksync_wait_block_t` (`inline[4]` fast path, unbounded slab for `> 4`), canonical `O(count log count)` iterative heapsort supporting both `WAIT_ALL` and `WAIT_ANY`, two-phase check-then-satisfy, poison priority, and SHA-256 `kira_vksync_disp_proof_t`.

### Q8 — Lock-Free Shared-Section GDI/DXVK IPC Ring (`src/runtime/win32/kira_dxvk.c`, **84/100**)
- **Gold Archive Sources:** NT 3.5 `GDICSR.DOC`, `CSRGDI.H` (`PCSR_QLPC_STACK`, `MIN_BATCH_LEAVE=1024`), `BATCHINF.H` (`GLMSGBATCHINFO`), `SUBBATCH.H` (`GLCLIENT_BEGIN_LARGE`), `GLTEB.H`; NT5 `local.h` (`GdiTebBatch`, `NtGdiFlush`), `ntgdi.h`.
- **Verified Gaps:** No lock-free SPSC publish/retire atomic ring; legacy 20 B SHA-1 (versus `kira_vulkan_pipeline.c` SHA-256); fixed 256-slot stack-copied tracker; unfenced `MADV_DONTNEED`.
- **Layer-3 C11 Upgrade:** `kira_dxvk_ipc_ring_t` (`128 B` `KIPC` header + `64 B` `KIPR` packet) with release/acquire `producer_off`/`producer_fence`/`consumer_off`/`consumer_fence`, `OOB_PTR` flag, `chain_sha256`, and fence-gated `kira_dxvk_ipc_ring_retire_and_reclaim()`.

### Q9 — MPSC-Safe IOCP Completion Ring & NPFS Quota (`src/runtime/core/kira_uring_netpipe.c`, **76/100**)
- **Gold Archive Sources:** NT 3.5 `QUEUEOBJ.C`, `COMPLETE.C`; Win2K `io.h` (`_IRP`), `ke.h` (`_KQUEUE`), `queueobj.c` (`CurrentCount < MaximumCount`), `complete.c` (`IOP_MINI_COMPLETION_PACKET` lookaside); NT5 `npstruc.h` (`_DATA_QUEUE` `Quota`/`QuotaUsed`), `datasup.c` (`Unbuffered` vs `Buffered`).
- **Verified Concurrency Bug (`kira_uring_netpipe.c:2010–2066`):** `kira_l3_ioport_complete_and_post` uses a relaxed `tail` load + write + `tail + 1` store, which is **SPSC-only** and silently drops completions under concurrent MPSC completers; `ioport`/`csq_arena`/`proof_rec` are also `static`-only.
- **Layer-3 C11 Upgrade:** Export `kira_l3_ioport_v2_t` (`< 512 B`), 40 B Vyukov per-slot `seq` `kira_l3_cqe_v2_t` for true MPSC safety, `_KQUEUE`-style `active_workers`/`max_workers`, NPFS-style `pipe_quota_bytes`/`quota_used_bytes` (zero-copy bypasses quota), and public `kira_l3_proof_emit_public()`.

### Q10 — Cross-ABI Thunk Gate, 16 KiB Alignment & Storm Guard (`src/runtime/abi/kira_abins.c`, **86/100**)
- **Gold Archive Sources:** `MS-DOS` `DISPATCH.ASM`; NT 3.5 `EXDSPTCH.C`, `INT21MAP.C` (`ApiXlatTable`); Win2K `exdsptch.c`, `exceptn.c` (`KiDispatchException`), `vdmint21.c` (warns of missing handler check); NT5 amd64 `exdsptch.c` (`RUNTIME_FUNCTION` `.pdata`, 16 B stack alignment), `exceptn.c`, `ntxcapi.h`.
- **Layer-3 C11 Upgrade:** `kira_abins_thunk_gate` (`32 B` `kira_abins_thunk_entry_t`, `16 B` `kira_abins_storm_guard_t`, `48 B` SipHash-2-4 `kira_abins_thunk_proof_t`) enforcing 1-hop `allow_mask`, `4096u`/`16384u` page alignment (Android 15–17 16 KiB ABI), CET/PAC flags, 0-float INT8 Q7 EWMA trap-storm lockout (`>= 64` throttle, `127` lockout), and keyed SipHash-2-4 proof chaining.

---

## Priority Remediation & Next Verification Targets
1. **P0 Concurrency Fix:** Replace SPSC `kira_l3_ioport_complete_and_post` (`src/runtime/core/kira_uring_netpipe.c:2010–2066`) with Vyukov per-slot `seq` MPSC `kira_l3_cqe_v2_t`.
2. **P0 Correctness Fixes:** Unify `align_mask` + `.text`/`.rdata` staged relocation in `kira_pe.c`; hoist `sdb_tagid_visited_t` & unify indexed/sequential eval in `kira_shimdb.c`; fix `kira_vk_mem.c` mTHP tier alignment (`64K`/`512K`/`2M`).
3. **P1 Persistence & Security:** Persist recovered hive in `kira_reg.c` with `sk` dedup cache; upgrade `kira_dxvk.c` IPC ring from SHA-1 to SHA-256 with fence-gated reclaim; wire `kira_abins_thunk_gate` 16 KiB page check + SipHash-2-4 proof chain.
