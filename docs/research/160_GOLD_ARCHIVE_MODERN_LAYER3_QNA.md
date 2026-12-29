# Study 160 — Gold Archive & 2026 Cross-OS Layer-3 Runtime Q&A (2026-12-29)

**Method:** 10 parallel disjoint read-only researchers inspected primary source archives inside `/working_dir/gold_research/extracted/` (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) strictly in memory via Python `zipfile` (zero extraction to disk), cross-referenced against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (2 MiB HugePage, AVX2 INT8×INT8, 0-float INT8 LSM guard), and `truss` (4-clause formal contracts + replayable proofs), and checked live targets in `src/runtime/*` and `include/`.

**Standing Constraints:** Pure ISO C11, `0` stack frames `>= 64 KiB`, `NO 4 MiB cap`, zero wave/ticket jargon.

## Executive Summary & Scorecard

| Slot | Domain & Primary Target | Correctness | Security | Performance | Readiness | Mean |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| 1 | PE/Image Loader, CFG/XFG & Delay-Import (`kira_pe.c`, `kira_exec_pe64.c`) | 88 | 90 | 84 | 82 | **86.00** |
| 2 | Registry Hive Cell Alloc, CoW Bins & Delta WAL (`kira_reg.c`) | 84 | 88 | 86 | 76 | **83.50** |
| 3 | Object Manager, Handle Audit Latch & LPAC/Scope ACL (`kira_obj_table.c`, `kira_fast_acl.c`) | 88 | 84 | 90 | 78 | **85.00** |
| 4 | VM/VAD Splay→Balanced, `MADV_DONTFORK` Policy & Trim (`include/kira_hugepage.h`, `kira_vk_mem.c`) | 88 | 84 | 92 | 82 | **86.50** |
| 5 | LPC/ALPC Port Messaging & Pinned View Dispatch (`kira_binderbox.c`) | 88 | 90 | 84 | 86 | **87.00** |
| 6 | IRP/Sync/IOCP LIFO Wake Stack & Win-Before-Charge (`kira_uring_netpipe.c`) | 88 | 90 | 86 | 80 | **86.00** |
| 7 | AppCompat/SDB Profiles & Env-Block Proof Chaining (`kira_shimdb.c`) | 88 | 82 | 93 | 78 | **85.25** |
| 8 | SEH/Unwind Stack-PC Exclusion, Alt-Stack Switch & Storm Guard (`kira_fault_bridge.c`) | 88 | 90 | 84 | 79 | **85.25** |
| 9 | Display/DX/SPIR-V Type, Storage-Class, AccessChain, Phi & Call-Graph (`kira_shader_spirv.c`) | 88 | 90 | 82 | 76 | **84.00** |
| 10 | Process/Job/Thermal & ART Audit Genesis Replay (`kira_android_art.c`) | 93 | 88 | 96 | 82 | **89.75** |
| **All** | **10-Lane Combined Mean** | **88.1** | **87.6** | **87.7** | **79.9** | **85.83** |

---

## Slot 1/10 — PE/Image Loader, CFG/XFG, Delay-Import & Section Relocations

### Gold Archive Evidence
- `windows_nt_3_5_source_code-master.zip` :: `.../NT-782/PRIVATE/NTOS/RTL/LDRRELOC.C` (217 L): `LdrRelocateImage` / `LdrProcessRelocationBlock` (`IMAGE_REL_BASED_HIGHLOW`, `HIGH`, `HIGHADJ`, `LOW`, `MIPS_JMPADDR`, `ABSOLUTE`) — unguarded pointer casts, no `SizeOfBlock` overflow check.
- `win2k-master.zip` :: `win2k-master/private/ntos/mm/sysload.c` (5,809 L): `MmLoadSystemImage`, `MmCheckSystemImage` (pre-map bounds check), `MiSnapThunk`, `MiReloadBootLoadedDrivers` (`IMAGE_DIRECTORY_ENTRY_BASERELOC`, `MiReserveSystemPtes`).
- `nt5src-master.zip` :: `Source/XPSP1/NT/base/ntdll/ldrsnap.c` (5,328 L), `ldrapi.c`, `ldrinit.c`: `LdrpWalkImportDescriptor`, `LdrpHandleOneNewFormatImportDescriptor` (bound imports + `StaleBinding`), `LdrpSnapIAT`, `LdrpSnapThunk`, `LdrLoadDll`, `LdrGetProcedureAddress`, `LdrVerifyImageMatchesChecksum`.

### Layer-3 Upgrade Design (`kira_pe.c`, `kira_exec_pe64.c`)
- **Note:** `src/runtime/exec/kira_exec_pe32.c` does not exist; the live loader is `kira_exec_pe64.c`.
1. Reject unmapped non-zero `xfg_chk_va` in `parse_load_config_directory` (L928–L932) instead of silently passing.
2. Record `chpe_metadata_rva`, `dvrt_rva`/`dvrt_size`, `cet_extended_flags`, and `eh_continuation_table_rva`/`count` in `kira_pe_info_t` (staying under `_Static_assert(sizeof(kira_pe_info_t) + sizeof(kira_pe_map_plan_t) < 32768U)`).
3. Wire `KIRA_PE_DIR_DELAY_IMPORT` into `kira_exec_pe64.c` while pages are still RW, validating `pIAT`/`pINT`/`phmod` bounds.
4. Move `kira_pe_emit_proof` + `kira_pe_verify_proof` **before** `kira_pe_apply_map_plan(..., true)` (`mseal(2)`) to eliminate the un-unmappable post-seal error-path leak.
5. Add portable 16 KiB section-alignment floor check (`effective_page_sz = max(host_page_size(), 16384U)` in strict mode) for Android 15–17 / Apple Silicon portability.
6. Add clamped 0-float INT8 relocation/delay-import density terms inside `kira_pe_truss_anomaly_score_i8`.

---

## Slot 2/10 — Registry Hive / Configuration Manager (`cm`): Cell Allocation, CoW Bins & Delta WAL

### Gold Archive Evidence
- `MS-DOS-main.zip`: flat `CONFIG.SYS` / `SM.INI` only; zero hive/transaction code.
- `windows_nt_3_5_source_code-master.zip` :: `.../NT-782/PRIVATE/NTOS/CONFIG/HIVE.H`, `HIVECELL.C`, `HIVEBIN.C`, `HIVESYNC.C`, `HIVELOAD.C`: 31-bit `HCELL_INDEX` (table/block/offset), signed `LONG Size` `HCELL` with `0xB2` alloc / `0xFC` free fill, `"hbin"`/`"regf"`/`"DIRT"`, dual `Sequence1`/`Sequence2` parity.
- `win2k-master.zip` :: `private/ntos/config/hivecell.c`, `hivebin.c`, `hivesync.c`: adds `HvReallocateCell`, `HvpCoalesceDiscardedBins` (`FREE_HBIN_DISCARDABLE`), `HvpTruncateBins`.
- `nt5src-master.zip` :: `Source/XPSP1/NT/base/ntos/config/hiveload.c`, `hivesync.c`, `cmalloc.c`: adds `CmDoSelfHeal()` (can silently drop corrupted subtrees), `CmRegistryLogSizeLimit`, and page-slotted KCB allocator.

### Layer-3 Upgrade Design (`kira_reg.c`)
- Preserves existing 2 MiB `MADV_HUGEPAGE` arenas, fail-closed `MADV_DONTFORK`, AVX2 INT8×INT8 LSM guard, and `reg_wal_commit_guard_verify`.
1. Replace signed `LONG` cell sizes with 16 B unsigned `kira_hive_cell_ref_t` (`bin_id`, `offset`, `gen`, `size`) + 16 segregated power-of-two free-list buckets (`0xB2` alloc fill / `0xFC` free poison).
2. Add immutable CoW bin retirement (`kira_hive_v2_coalesce_discarded_bins`): copy live cells into a fresh 2 MiB HugePage bin when `dead_bytes >= capacity / 2u`, atomically swap `dir_ptr` under epoch bump, verify `bin_crc32c`, retire old bin only after WAL commit verification.
3. Add dirty-range delta WAL (`kira_hive_dirty_run_t` with `pre_crc32c`/`post_crc32c`) emitting a 32 B `kira_hive_proof_t` witness; fail closed on mismatch (never silently drop subtrees like XP SP1 `SelfHeal`).

---

## Slot 3/10 — Object Manager, Handle Table & Security Token / ACL Evaluation

### Gold Archive Evidence
- `windows_nt_3_5_source_code-master.zip` :: `.../NT-782/PRIVATE/NTOS/OB/OBHANDLE.C`, `SE/ACCESSCK.C`: `ObpCreateHandle`, `RtlMapGenericMask` (`MAXIMUM_ALLOWED -> GENERIC_ALL`), single-pass `SepAccessCheck`.
- `win2k-master.zip` :: `private/ntos/ob/obref.c`, `se/accessck.c`: `ObReferenceObjectByHandle` with `SeComputeDeniedAccesses`, dual-pass `Token->RestrictedSids`, `SE_GROUP_USE_FOR_DENY_ONLY`.
- `nt5src-master.zip` :: `Source/XPSP1/NT/base/ntos/ob/obhandle.c`, `obref.c`, `se/accessck.c`, `se/token.c`, `se/seaudit.c`: `ObpEncodeProtectClose`, post-map handle identity re-check, lock-free `InterlockedCompareExchange` one-shot `AuditMask` latch, `SeTokenIsRestricted`.

### Layer-3 Upgrade Design (`kira_obj_table.c`, `kira_fast_acl.c`)
1. Keep `sizeof(kira_l3_obj_slot_t) == 64u`; add parallel per-slab sidecar (`_Atomic uint32_t audit_mask`, `uint32_t scope_tag`).
2. Add `kira_l3_obj_audit_latch()` using `atomic_compare_exchange_weak_explicit` for NT5-style one-shot audit emission per handle right.
3. Add `kira_l3_map_generic_rights()` (NT 3.5 `MAXIMUM_ALLOWED` + `.rodata` generic mapping) and `kira_l3_obj_duplicate_scoped()` (monotonic attenuation, cross-silo deny, `expires_epoch`).
4. Replace O(total_slots) scan in `kira_l3_obj_revoke_object` with a dynamically sized object-id head-slot bucket table (no 4 MiB cap).
5. In `kira_fast_acl.c`: add `DENY_ONLY` group attrs, `KIRA_L3_TOK_FLAG_LPAC` (`S-1-15-2-1` opt-out), `KIRA_L3_TOK_FLAG_DEBUG_ALLOWED` TCC guard, Landlock ABI v6 one-way `kira_l3_ipc_scope_check` (with same-PID thread exemption), and `KIRA_ACL_RULE_QUIET` anti-log-flood flag. Document optional SipHash-2-4 upgrade path for `kira_l3_cap_sign`.

---

## Slot 4/10 — Virtual Memory, VAD Trees, Section Objects & `MADV_DONTFORK` Hardening

### Gold Archive Evidence
- **Primary-source correction:** All three NT archives (`windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) implement the VAD tree as a **self-adjusting splay tree** (`MiReorderTree` in `addrsup.c`), not an AVL tree.
- `windows_nt_3_5_source_code-master.zip` :: `MM/VADTREE.C`, `ADDRSUP.C`, `ALLOCVM.C`, `MAPVIEW.C`: byte-addressed VADs, 2× eager `CopyOnWriteCharge`, `MM_EXECUTE_WRITECOPY` for image views.
- `win2k-master.zip` :: `mm/vadtree.c`, `addrsup.c`, `mapview.c`: VPN-keyed VADs (`StartingVpn`/`EndingVpn`) for PAE/64-bit headroom.
- `nt5src-master.zip` :: `Source/XPSP1/NT/base/ntos/mm/vadtree.c`, `allocvm.c`, `mapview.c`, `sectsup.c`: adds 64 KiB `VadBitMap`, `MMVAD_SHORT`, and `PsChangeJobMemoryUsage`.

### Layer-3 Upgrade Design (`include/kira_hugepage.h`, `kira_vk_mem.c`)
- **Verified real defect (`include/kira_hugepage.h:263–265`):** `madvise(base, aligned_len, MADV_DONTFORK)` and prefix/suffix `munmap()` return values are silently discarded.
1. Extend `kira_huge_buf_t` (`<= 40 B`) with `dontfork_ok`, `trim_verified`, and `last_advise_err`.
2. Add `kira_huge_advise_dontfork()` (captures `errno` / `ENOTSUP`), `kira_huge_truss_dontfork_enforced()`, and `kira_huge_alloc_tier_policy(..., KIRA_HUGE_FORK_BEST_EFFORT | KIRA_HUGE_FORK_STRICT)` wrapping the existing `kira_huge_alloc_tier` ABI.
3. Verify `tier_align >= page_bytes && (tier_align % page_bytes) == 0` via `sysconf(_SC_PAGESIZE)` (4 KiB / 16 KiB / 64 KiB safe).
4. On partial `munmap()` failure, tear down the original `raw`/`reserve_len` rather than leaking guard pages.

---

## Slot 5/10 — LPC/ALPC Fast IPC Port Messaging & Shared Section View Dispatch

### Gold Archive Evidence
- `windows_nt_3_5_source_code-master.zip` :: `NTOS/LPC/LPCSEND.C`, `LPCQUEUE.C`, `LPCCOMPL.C`: synchronous request/reply ports, extendable port zone, two-phase connect handshake.
- `win2k-master.zip` :: `private/ntos/lpc/lpcp.h`, `lpcconn.c`: global recursive `LpcpLock`; pins section object via `ObReferenceObjectByHandle` **before** `MmMapViewOfSection` to block handle-swap TOCTOU.
- `nt5src-master.zip` :: `Source/XPSP1/NT/base/ntos/lpc/lpcqueue.c`, `lpcsend.c`: paged lookaside list (`'McpL'`, depth 32), `DataInfo` save/find, `DataLength + sizeof(PORT_MESSAGE) <= TotalLength`, rejects `CallbackRequest` with `MessageId == 0`.

### Layer-3 Upgrade Design (`kira_binderbox.c`)
1. Add 64 B `_Static_assert`-locked `kira_bbox_port_msg_hdr_t` (non-wrapping 64-bit `msg_id`/`callback_id`, `caller_uid/pid/lsm_sid`, `crc32c`) with capture-once validation mirroring `nt5src` `lpcsend.c`.
2. Add `kira_bbox_port_view_t` pinning views via `kira_bbox_cap_acquire_ref` before binding 2 MiB HugePage / sealed-`memfd` slices (`sealed_ro` enforcement, `release_ref` drain).
3. Replace global `LpcpLock` with per-port `kira_bbox_port_state_t` + lookaside envelope ring paired with `kira_bbox_reply_arena_t` (`MADV_DONTNEED`).
4. Gate every send/reply/map via `kira_bbox_ipc_pool_admit` + `kira_bbox_lsm_txn_guard_admit` (`127` fail-closed) and record hash-chained 64 B proofs in `kira_bbox_audit_log_t`.
5. Follow-up: widen `cap_id` from 32-bit packed epoch to 128-bit `{uint64_t epoch; uint32_t idx; uint32_t flags;}`.

---

## Slot 6/10 — IRP, Sync Primitives, Wait Queues & Completion Ports

### Gold Archive Evidence
- `MS-DOS-main.zip` :: `v2.0/source/DEVSYM.ASM`, `DEV.ASM`: `SRHEAD` packet header + `DEVIOCALL`/`DEVIOCALL2`.
- `windows_nt_3_5_source_code-master.zip` :: `NTOS/KE/WAIT.C`, `IO/COMPLETE.C`: intrusive `KWAIT_BLOCK`, `MAXIMUM_WAIT_OBJECTS`, early `NtRemoveIoCompletion`.
- `win2k-master.zip` :: `private/ntos/ke/mutntobj.c`, `semphobj.c`, `io/complete.c`: `STATUS_ABANDONED` mutex poisoning, overflow-checked `KeReleaseSemaphore`, `KQUEUE`-backed IOCP (`' pcI'`).
- `nt5src-master.zip` :: `Source/XPSP1/NT/base/ntos/io/iomgr/iosubs.c`, `ke/wait.c`: race-free `InterlockedExchangePointer(&Irp->CancelRoutine, NULL)` cancellation.

### Layer-3 Upgrade Design (`kira_uring_netpipe.c`)
- **Verified gaps:** Flat `active_workers` counter (no LIFO idle-worker handoff) and pre-CAS quota charging inside `kira_l3_ioport_v2_complete_and_post`.
1. Add 32 B `kira_l3_worker_node_t` (`_Atomic uint64_t next_tag` ABA-safe Treiber LIFO stack, `min_complete` wake threshold, `worker_tid`, `wake_seq`) backed by `kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)`.
2. Switch to **Win-Before-Charge** ordering: execute `kira_l3_csq_arena_cancel`/`complete` CAS **before** charging `pipe_quota_bytes`, then pop at most one parked worker from the LIFO stack.
3. Add 0-float INT8 Q7 `kira_l3_ioport_wake_guard_i8()` (`[0..126]`, fail-closed `127`).

---

## Slot 7/10 — AppCompat Shims, Version/DOS/Win32 Emulation & Environment/Prefix Parsing

### Gold Archive Evidence
- `MS-DOS-main.zip` :: `v4.0/src/DOS/EXEC.ASM` (931 L): `Scan_Special_Entries`, `Fake_Count` version-lie countdown, 32 KiB `07FFFh` env scan cap.
- `windows_nt_3_5_source_code-master.zip` :: `SETVER/SETVER.C`, `EX/SYSENV.C`: persistent lie table (`IsValidEntry`), kernel `MAXIMUM_ENVIRONMENT_VALUE` (1024).
- `win2k-master.zip` / `nt5src-master.zip` :: `rtl/environ.c`, `apphelp/check.c`, `apphelp/match.c`, `sdbapi/sdbapi.c`, `shimengines/engiat/shimeng.c`: `RtlAcquirePebLock`, `ApphelpCheckExe`, `SdbGetMatchingExe`, `GUID_SYSMAIN_SDB`, `MAX_DYNAMIC_SHIMS` (128).

### Layer-3 Upgrade Design (`kira_shimdb.c`)
- **Verified gap:** `kira_shimdb_init_ver_lie` only knows one hardcoded lie (`10.0.19045` vs `10.0.26100`), and there is no replayable binding between `kira_shimdb.c`'s `KTP3` proof (CRC32C) and `kira_steam_compat.c`'s env-block audit (`proof_hash`, FNV-1a).
1. Add 16 B `kira_shim_compat_profile_t` (`major`, `minor`, `build`, `change_mask`, `fake_budget`, `flags`) with Android Change-ID style explicit quirk bits.
2. Add 64 B `kira_shim_env_chain_t` (`"KET1"` magic, `shim_receipt_crc`, `exe_key64`, `env_proof_fnv1a`, unbounded `uint64_t env_block_len`, saturating INT8 risk fields, zero `reserved[16]`, trailing `chain_crc32c`).
3. Add `kira_shimdb_select_compat_profile`, `kira_shimdb_bind_env_chain`, and `kira_shimdb_verify_env_chain` to prevent post-lookup `WINEDLLOVERRIDES` / `__COMPAT_LAYER` / `PROTON_USE_NTSYNC` tampering.

---

## Slot 8/10 — Exception Dispatch, SEH, Stack Unwinding & Fault Containment

### Gold Archive Evidence
- `windows_nt_3_5_source_code-master.zip` :: `RTL/I386/EXDSPTCH.C`, `KE/I386/EXCEPTN.C`, `RTL/ALPHA/EXDSPTCH.C`: stack-linked `EXCEPTION_REGISTRATION_RECORD` walk + early Alpha table-driven unwind.
- `win2k-master.zip` :: `rtl/i386/exdsptch.c`, `rtl/ia64/exdsptch.c`: DPC stack limit switch + IA64 backing-store bounds.
- `nt5src-master.zip` :: `Source/XPSP1/NT/base/ntos/rtl/i386/exdsptch.c`, `rtl/amd64/exdsptch.c`, `ke/amd64/exceptn.c`: **handler-on-stack rejection** (i386 L184–L187), 16-byte AMD64 frame alignment, `UNWIND_HISTORY_TABLE`, first/second-chance routing.

### Layer-3 Upgrade Design (`kira_fault_bridge.c`)
- **Verified gaps:** `kira_fb_step_unwind_impl` does not reject `next_pc` / handler pointers inside `[stack_low_limit, stack_high_limit)`; `kira_fb_veh_ring_dispatch` does not gate callbacks against `ehcont` or a fault-storm throttle; `kira_fb_step_unwind_l3` does not emit a 48 B replayable step proof.
1. Add `kira_fb_l3_pc_not_on_stack()` rejecting continuation/handler PCs inside either primary stack or armed alt-stack.
2. Add 8 B `kira_fb_storm_guard_t` + `kira_fb_storm_guard_update()`: 0-float INT8 EWMA `((prev * 7 + delta) >> 3)` tripping fail-closed at `96/127`.
3. Add `kira_fb_veh_ring_dispatch_l3()` checking both stack exclusion and `ehcont` membership before each callback.
4. Add 48 B `kira_fb_step_proof_t` + `kira_fb_step_unwind_l3_proved()` chaining step witnesses with FNV-1a.

---

## Slot 9/10 — Graphics/Display Surface Validation, Shader/Command Verification & GDI Bounds

### Gold Archive Evidence
- `windows_nt_3_5_source_code-master.zip` :: `GDI/GRE/SURFOBJ.CXX`, `SURFDDI.CXX`, `DIBAPI.CXX`: staged header-size-first bounds check (`GreCreateDIBitmap`), multi-lock `bDeleteSurface()`.
- `win2k-master.zip`: contains only `ntos/w32/ntgdi/icm/` subset and user-mode `cldib.c`.
- `nt5src-master.zip` :: `ddraw/main/ddsurf.c`, `d3d8/fw/surface.cpp`, `d3d/dx6/d3dim/dp2hal.cpp`, `perm3/disp/dx/d3ddp2op.c`, `ntgdi/gre/ddsup.cxx`: D3D8 4×4 block alignment & format checks, `FlushStates()` / `CheckSurfaces()`, centralized `DxEng*` dispatch choke point.

### Layer-3 Upgrade Design (`kira_shader_spirv.c`)
- **Verified gaps:** `0` occurrences of `OP_TYPE_STRUCT`, `OP_TYPE_ARRAY`, `OP_TYPE_RUNTIME_ARRAY`, `OP_ACCESS_CHAIN`, `OP_STORE`, `OP_FUNCTION_CALL`, `OP_PHI`, `OP_TYPE_POINTER`, `OP_VARIABLE`, or `StorageClass`.
1. Extend `k_kira_spv_op_descs[]` (preserving sorted 8 B layout) with those 10 opcodes.
2. Add 5 deterministic witness rules (`15u`–`19u`) to `kira_spv_cfg_proof_gate`:
   - `KIRA_SPV_CFG_RULE_STORE_READONLY (15u)`
   - `KIRA_SPV_CFG_RULE_ACCESS_OOB (16u)`
   - `KIRA_SPV_CFG_RULE_PHI_PLACEMENT (17u)`
   - `KIRA_SPV_CFG_RULE_CALL_RECURSION (18u)` (iterative 3-color DFS over HugePage-backed CSR edges, zero recursion)
   - `KIRA_SPV_CFG_RULE_VAR_ALIGN_STRIDE (19u)`
3. Keep all tables in the existing 2 MiB HugePage dynamic arena (no 4 MiB cap), `kira_spv_cfg_state_t <= 4 KiB`, 0-float INT8 sentinel `127`, and streaming SHA-256 fail witness.

---

## Slot 10/10 — Process/Job Quotas, Affinity Masks, Thermal Throttling & ART Audit Genesis Replay

### Gold Archive Evidence
- `MS-DOS-main.zip` :: `v2.0/source/EXEC.ASM`, `PROC.ASM`: single-active-process `CurrentPDB` with zero quota/thermal accounting.
- `windows_nt_3_5_source_code-master.zip` :: `KE/THREDSUP.C`, `KE/BALMGR.C`: `KiFindReadyThread` affinity mask + anti-starvation boost.
- `win2k-master.zip` :: `ps/psjob.c`, `ke/thredsup.c`, `ps/psquery.c`: Job Object limits, `IdealProcessor` soft affinity, foreground priority classes.
- `nt5src-master.zip` :: `po/paction.c`, `i386/throttle.c`, `acpi/driver/nt/thermal.c`: `PopSetPowerAction`, ACPI `PBLK_THT_EN` duty-cycle clamping, `ACPIThermalCalculateProcessorMask`.

### Layer-3 Upgrade Design (`kira_android_art.c`)
- **Verified P0 defect (`kira_art_audit_log_replay_verify`, L1835–L1874):** Empty logs return `KIRA_ART_OK` without checking `last_digest == 0x9E3779B97F4A7C15ULL`, `next_seq == 0`, `head == 0`; non-empty logs initialize `expected_prev = 0ULL` and skip `prev_chain` check at `i == 0U`; `seq` continuity and final `expected_prev == log->last_digest` are unverified.
1. Define `#define KIRA_ART_AUDIT_GENESIS_DIGEST 0x9E3779B97F4A7C15ULL` and enforce empty-log state, `count <= next_seq`, `head == next_seq % CAP`, genesis linkage when `expected_seq == 0ULL`, monotonic `rec->seq`, and trailing `expected_prev == log->last_digest`.
2. Add pure-integer `kira_art_alloc_guard_t` (`<= 32 B`) and `kira_art_huge_admit_i8()` gating 2 MiB HugePage staging against thermal cutoff and RSS budget (no 4 MiB cap), emitting `KIRA_ART_AUDIT_OP_ADMIT` records on both allow and deny.
