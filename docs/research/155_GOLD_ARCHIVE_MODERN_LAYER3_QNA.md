# Study 155 — Gold Archive & 2026 Cross-OS Layer-3 Runtime Synthesis Q&A

**Date:** 2026-12-24  
**Scope:** Team 3 & Team 7 (`src/runtime/win32/*`, `src/runtime/gpu/*`)  
**Mode:** 100% local-first clean-room synthesis (no extraction to disk; archives read in-memory via Python `zipfile`)  
**Archives:** `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`  
**Standing Engineering Constraints:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), `0 >= 64 KiB` stack frames, `2 MiB` `MADV_HUGEPAGE` arenas (`include/kira_hugepage.h`), 0-float INT8 LSM anomaly guards, formal 4-part contracts (`requires`/`ensures`/`terminates`/`effects`) + replayable proofs, **no `4 MiB` cap**, zero proprietary code copying.

## 10-Lane Honest Scoreboard

| Lane | Target File | Subsystem Focus | Score |
| :---: | :--- | :--- | :---: |
| 1 | `src/runtime/win32/kira_pe.c` | PE/COFF image loader, section mapping, relocations, imports & delay-imports | **86/100** |
| 2 | `src/runtime/win32/kira_reg.c` | NT Configuration Manager hive cell allocation, `.LOG` recovery, sequence check & rollback | **84/100** |
| 3 | `src/runtime/win32/kira_shimdb.c` | DOS/Win32 path canonicalization, 8.3/LFN aliases, device namespace & shims | **84/100** |
| 4 | `src/runtime/gpu/kira_vk_sync2.c` | NT Executive sync, wait queues, mutant/semaphore/event & priority inheritance | **86/100** |
| 5 | `src/runtime/gpu/kira_vk_mem.c` | NT Memory Manager VAD trees, pool guards, lookaside lists & protection checks | **84/100** |
| 6 | `src/runtime/win32/kira_dxvk.c` | Win32/NT GDI/DirectX surface allocation & command buffer batch submission | **86/100** |
| 7 | `src/runtime/win32/kira_gamemode.c` | NT process/job objects, priority boost/decay, quantum & CPU affinity masks | **86/100** |
| 8 | `src/runtime/win32/kira_steam_compat.c` | NT LPC/ALPC messaging, PEB environment blocks, token/SID ACL isolation | **74/100** |
| 9 | `src/runtime/gpu/kira_vulkan_pipeline.c` | NT binary cache serialization, integrity checksums & transactional rollback | **86/100** |
| 10 | `src/runtime/gpu/kira_shader_spirv.c` | Bytecode/opcode validation, structured binary parsers & trap dispatch tables | **78/100** |

**10-Lane Mean:** **83.40 / 100** (sum `834 / 10`)

---

## Lane 1 — PE/COFF Image Loader, Section Mapping, Relocations & Imports (`kira_pe.c`, 86/100)

- **Archive Sources (in-memory `zipfile`):**
  - `MS-DOS-main.zip`: `v4.0/src/DOS/EXEC.ASM:517` (`exec_reloc_one` segment fixup loop).
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/MM/SECTSUP.C` (`MiFindEmptySectionBaseDown:152`, `MiSectionInitialization:757`); `NT-782/PRIVATE/NTOS/RTL/LDRRELOC.C` (`LdrRelocateImage:31`, `LdrProcessRelocationBlock:126` for 32-bit `HIGHLOW`/`HIGHADJ`/`MIPS_JMPADDR`).
  - `win2k-master.zip`: `private/ntos/mm/sectsup.c` (`MiCheckProtoPtePageState:34`, `MiSectionInitialization:768`), `private/ntos/dll/ldrsnap.c`, `private/ntos/rtl/ldrreloc.c`.
  - `nt5src-master.zip`: `base/ntos/mm/mapview.c` (`MiMapViewOfImageSection:2014`, `MI_64K_ALIGN` / `STATUS_IMAGE_NOT_AT_BASE:2164`); `base/ntos/mm/sectsup.c` (`MiCleanSection:1196`, `MmGetFileNameForAddress:2043`); `base/ntos/rtl/ldrreloc.c` (`LdrRelocateImageWithBias:161`, `IMAGE_REL_BASED_DIR64:540`); `base/ntdll/ldrsnap.c` (`LdrpWalkImportDescriptor:702`, `LdrpSnapIAT:3511`, `LdrpSnapThunk:3743`); `enduser/stuff/delayimp/delayimp.c` (`ImgDelayDescrV2:13`, `dlattrRva:31`, `__FUnloadDelayLoadedDLL2:84`).
- **2026 Comparison:** `kira_pe.c` (5,207 lines) already supports `DIR64`, `DELAY_IMPORT`, `BOUND_IMPORT`, W^X, `KIRA_PE_SYS_MSEAL` (Linux 6.12+/7.0 `mseal(2)` with 462 fallback), `kira_hugepage.h`, `kira_pe_hash_avx2` (`u64` lanes), and replayable proofs (`proof`: 165, `replay`: 13 hits), aligning with Windows 11 / Darwin `dyld4` / Android 15–17 16 KiB pages. **Gap:** 0 `LSM` INT8 guard hits.
- **Layer-3 ISO C11 Upgrade:** Add `kira_pe_lsm_guard_i8()` (stack `< 1 KiB`, no 4 MiB cap): pack section-entropy, RWX-flag, relocation-density, and import/delay-import-count into `int8_t feat[32]`, run AVX2 integer dot-product via `_mm256_maddubs_epi16` (runtime-gated with scalar fallback) against signed policy weights, fold the score into the replayable proof digest, and fail closed before `mprotect` + `mseal(2)`.
- **Unverified / Gaps:** Full `MiCreateImageFileMap` resides outside `SECTSUP.C` in NT sources.

## Lane 2 — NT Configuration Manager Registry Hive Allocation & Recovery (`kira_reg.c`, 84/100)

- **Archive Sources (in-memory `zipfile`):**
  - `nt5src-master.zip` (`Source/XPSP1/NT/base/ntos/config/`) & `win2k-master.zip` (`private/ntos/config/`):
    - `hivecell.c`: `HvpDoAllocateCell` (XP L1189, 2K L468), `HvpEnlistFreeCell` (XP L789, 2K L952), `HvpDelistFreeCell` (XP L1050, 2K L1208), `HvpIsFreeNeighbor` (2K L837).
    - `hivebin.c`: `HvpAddBin`, `HvpCoalesceDiscardedBins`.
    - `hivesync.c`: `HvMarkCellDirty`, `HvpWriteLog` (XP L2542: guards `Sequence1 != Sequence2`, increments `Sequence1`, writes `HFILE_TYPE_LOG`, increments `Sequence2`), `HvpDoWriteHive` (XP L2073: dual-sequence bracket).
    - `hivesum.c`: `HvpHeaderCheckSum` (L31: 127-DWORD XOR; maps `0->1`, `-1->-2`).
    - `hiveload.c`: `HvpRecoverData` (XP L1509, 2K L847: validates `DIRT` signature & `RTL_BITMAP` `DirtyVector`).
  - `windows_nt_3_5_source_code-master.zip`: 0 matching `/config/` hive/CM files.
- **2026 Comparison:** Windows 11 keeps dual-sequence `.LOG1`/`.LOG2` + TxR; macOS/iOS uses `cfprefsd` binary plists + atomic rename; Linux 6.12+/7.0 uses `dm-verity` + `renameat2`/`RWF_ATOMIC`; Android 15–17 uses Keystore2 SQLite/WAL + signed APEX. `llm.asm` / `truss` require 2 MiB HugePage arenas, 0-float INT8 guards, and 4-part contracts.
- **Layer-3 ISO C11 Upgrade:** `reg_nt_arena_alloc_cell` (`kira_reg.c:5861`) is bump-only and `reg_nt_mutlog_flush_atomic` (`kira_reg.c:6263`) persists whole logs without in-arena free-cell coalescing or dirty-sector rollback. Add `reg_nt_arena_tx_begin` / `reg_nt_arena_free_cell` / `reg_nt_arena_tx_commit_or_rollback` backed by `kira_huge_alloc_tier` (2 MiB HugePage, no 4 MiB cap) undo ring + 512 B `DIRT` sector bitmap with `HvpIsFreeNeighbor`-style coalescing, dual-sequence check, 0-float INT8 LSM anomaly guard, temp+`fsync`+`rename`, and O(dirty) backward undo replay on failure.
- **Unverified / Gaps:** `windows_nt_3_5_source_code-master.zip` had 0 `/config/` files; `kira_reg.c` sampled at L1–250, L5861–5910, L6255–6305.

## Lane 3 — DOS/Win32 Path Canonicalization, 8.3/LFN & Shims (`kira_shimdb.c`, 84/100)

- **Archive Sources (in-memory `zipfile`):**
  - `MS-DOS-main.zip`: `v4.0/src/DOS/PATH.ASM` (`Check_PathLen`, `DirStrLen`, L349–360); `PARSE.ASM` (`$PARSE_FILE_DESCRIPTOR`, `$PathParse`); `DEV.ASM` (`IOFUNC`, `DEV_OPEN_SFT`, `DEV_CLOSE_SFT`).
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/OB/OBDIR.C` (`ObpLookupObjectName`, `ObpLookupDirectoryEntry`), `OBLINK.C` (`ObpParseSymbolicLink`), `IO/PARSE.C` (`IopParseDevice`).
  - `win2k-master.zip`: `private/ntos/ob/obdir.c` (L1485–1510, 8-byte `ObpDosDevicesShortNamePrefix` fast-path into `DeviceMap->DosDevicesDirectory`), `oblink.c` (`ObpProcessDosDeviceSymbolicLink`).
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/ob/oblink.c` (L1244–1268, `ObpDosDevicesShortName`), `windows/appcompat/sdbapi/sdbapiplus.c` (`SdbGetMatchingExe`, L1764–1782), `base/mvdm/dos/v86/doskrnl/dos/path.asm`.
- **2026 Comparison:** Modern VFS (Linux `openat2` `RESOLVE_BENEATH`/`RESOLVE_IN_ROOT` + Landlock, Android Scoped Storage, Darwin VFS) enforces canonical prefix containment; Windows 11 still carries `\??\`, `\\?\`, reserved DOS devices, and 8.3 alias hazards. `kira_shimdb.c` already uses 2 MiB HugePage arenas, `sdb_lsm_policy_gate_i8`, and `kira_shim_truss_proof_verify`.
- **Layer-3 ISO C11 Upgrade:** Add `kira_shimdb_canon_dos_path()` ahead of `extract_bounded_basename()` (L596–633): strip/classify `\??\`, `\\?\`, `\\.\`, `\\?\UNC\` (fail-closed on malformed prefixes or NUL/control bytes); reject reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, ignoring trailing dots/spaces and `.ext`); normalize 8.3 tilde aliases (`~[1-9]`) and trailing dots/spaces; stack `<= 4 KiB`, zero BSS, no 4 MiB cap, binding a canonicalization-mode bit into `kira_shim_truss_proof_t`.
- **Unverified / Gaps:** `win2k-master.zip` lacks `private/mvdm/.*path.*` and `appcompat/.*\.c$`.

## Lane 4 — NT Executive Sync, Wait Queues & Priority Inheritance (`kira_vk_sync2.c`, 86/100)

- **Archive Sources (in-memory `zipfile`):**
  - `nt5src-master.zip` (`Source/XPSP1/NT/base/ntos/ke/`): `wait.c` (1324L: `KeWaitForMultipleObjects`, `KeWaitForSingleObject`, `MAXIMUM_WAIT_OBJECTS`, `KiWaitSatisfyMutant`, `KiWaitSatisfyAll`, `KiWaitSatisfyOther`); `waitsup.c` (449L: `KiWaitTest`, `KiUnwaitThread`, `KeBoostCurrentThread`); `mutntobj.c` (353L: `KeReleaseMutant`, `OwnerThread`, `Abandoned`, `STATUS_ABANDONED`, `STATUS_MUTANT_NOT_OWNED`); `semphobj.c` (225L: `KeReleaseSemaphore`, `STATUS_SEMAPHORE_LIMIT_EXCEEDED`); `eventobj.c` (626L: `KeSetEvent`, `KeSetEventBoostPriority`, `KePulseEvent`); `thredsup.c` (1481L: `KiFindReadyThread`, `KiReadyThread`, `KiSetPriorityThread`, `KiSwapThread`).
  - `win2k-master.zip` (`private/ntos/ke/`): `KeWaitForMultipleObjects` + `MAXIMUM_WAIT_OBJECTS` (1219L).
  - `windows_nt_3_5_source_code-master.zip` (`NT-782/PRIVATE/NTOS/KE/WAIT.C`, 1890L): `KeReleaseWaitForSemaphore`/`KiContinueClientWait`.
- **2026 Comparison:** XNU uses `waitq` prepost + turnstiles (full priority inheritance); Linux 6.12+/7.0 provides `futex2` (`futex_waitv`) + `ntsync` without the 64-object bugcheck; Android 15–17 uses Binder PI + `sync_file`. `kira_vk_sync2.c` (5,285 lines) has `kira_hugepage.h`, 4-part contracts, `< 32 KiB` stack `_Static_assert`s, `wait_all`/`wait_any`, and deadlock checks, but lacks abandoned-owner tracking and waiter priority boost (FIFO `waiter_ring_dispatch`, fixed `4096u` guard).
- **Layer-3 ISO C11 Upgrade:** Add a HugePage-backed **Owner & Abandonment Ledger + Bounded INT8 Priority-Boost Dispatch** inside `waiter_ring_dispatch` / `kira_vksync_sem_t`: track `owner_id` and `abandoned` state (emitting `KIRA_VKSYNC_ERR_ABANDONED` on dead owner), promote the highest-priority blocked waiter on unlock, replace the fixed `4096u` guard with dynamic ring sizing (`0` float, `0 >= 64 KiB` stack frames, no 4 MiB cap).

## Lane 5 — NT Memory Manager VAD Trees, Pool Guards & Lookasides (`kira_vk_mem.c`, 84/100)

- **Archive Sources (in-memory `zipfile`):**
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/MM/VADTREE.C` (`MiInsertVad` L31, `MiRemoveVad` L207, `MiLocateAddress` L307 with `VadHint` MRU); `EX/POOL.C` (`ExAllocatePoolWithTag` L822, `PPOOL_HEADER` adjacency L211–225); `MM/ALLOCPAG.C` (`MiRemoveAnyPage` L341).
  - `win2k-master.zip`: `private/ntos/mm/vadtree.c` (`StartingVpn`/`EndingVpn` L64, `MiFindEmptyAddressRange` L431); `private/ntos/ex/pool.c` (`ExpSmall{N,}PagedPoolLookasideLists` L483–485, `PoolBigPageTable` L356, `CHECK_POOL_HEADER` L184); `allocpag.c` (color-indexed `MiRemoveAnyPage` L3638).
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/mm/vadtree.c` (`MiCheckForConflictingVad` L668, `VadHint` fast-path L562–571); `ex/pool.c` (`BAD_POOL_HEADER` L127–144, `GENERAL_LOOKASIDE` L468–470); `mm/mi.h` (`MM_READWRITE` 0x4, `MM_GUARD_PAGE` 0x10, `MM_NOACCESS` 0x18, `MM_PROTECTION_OPERATION_MASK` 0x7).
- **2026 Comparison:** Windows 11 uses AVL VAD + segmented heap; XNU uses RB VM map + zones; Linux 6.12+/7.0 uses RCU maple tree + mTHP/`MADV_HUGEPAGE`; Android 15–17 enforces 16 KiB page alignment. `kira_vk_mem.c` has `kira_vkmem_check_neighbor_guards`, iterative AVL `kira_vkmem_vpn_tree_*`, `buddy_cache`, 2 MiB arenas, and INT8 guards, but lacks `VadHint` MRU and protection-bit enforcement on VPN lookups.
- **Layer-3 ISO C11 Upgrade:** Add `kira_vkmem_ext_node_t *vad_hint` + `uint32_t prot_mask` (`KIRA_VKMEM_PROT_{R,W,X,GUARD,NOACCESS}`) to `kira_vkmem_extpool_t`/nodes; fast-path `vad_hint` in `kira_vkmem_vpn_tree_find_overlap` (invalidate on remove/rebalance); reject `GUARD`/`NOACCESS` spans fail-closed and fold events into a deterministic `uint64_t proof_hash` + 0-float INT8 anomaly feed (`_Static_assert < 64 KiB`, no 4 MiB cap).

## Lane 6 — NT GDI/DirectX Surface Allocation & Command Batching (`kira_dxvk.c`, 86/100)

- **Archive Sources (in-memory `zipfile`):**
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/WINDOWS/GDI/GRE/SURFDDI.CXX` (`EngCreateDeviceBitmap` L33, `EngCreateDeviceSurface` L64, `EngCreateBitmap` L108, `EngAssociateSurface` L269).
  - `win2k-master.zip`: `private/ntos/w32/ntgdi/` contains only `doc` and `icm` (no `gre/`/`client/` source).
  - `nt5src-master.zip`: `Source/XPSP1/NT/windows/core/ntgdi/gre/surfddi.cxx` (`EngCreateBitmap` L157, `EngCreateDeviceSurface` L189, `EngLockSurface` L259); `surfobj.cxx` (`pvAllocateKernelSection` L112 via `SEC_COMMIT` + `MmMapViewInSystemSpace`); `directx/dxg/d3d/dx6/d3dim/dp2hal.cpp` (`CDirect3DDeviceIDP2::FlushStates` L111, L255 -> `DrawPrimitives2`); `d3d8/fw/ddgdi32.c` (`DdCreateSurface` L1932 -> `OsThunkDdCreateSurface*`).
- **2026 Comparison:** Modern WDDM/D3D12, Metal 3/4, Vulkan 1.4/DXVK/VKD3D-Proton, and Android 15–17 ANGLE replace synchronous kernel thunks and per-surface `SEC_COMMIT` allocations with heap suballocation, explicit state tracking, batched submission, and timeline fences. `kira_dxvk.c` already has 2 MiB HugePage `kira_dxvk_cmd_chain_t`, 64 B records, and SHA-1 `replay_hash`, but validates `pre_state_mask`/`post_state_mask` per record only.
- **Layer-3 ISO C11 Upgrade:** Add `kira_dxvk_surface_state_tracker_t` + `kira_dxvk_cmd_chain_flush_batch()` (stack `< 64 KiB`, no 4 MiB cap): open-addressed `surface_id -> last_post_state_mask` table verifying `rec.pre_state_mask` against live state before commit; coalesce compatible adjacent `BARRIER`/`DRAW`/`COPY` records into one batch proof digest; score batch cost with AVX2 INT8xINT8 + 0-float INT8 `pressure_i8` reclaim guard under a 4-part contract.

## Lane 7 — NT Process/Job Objects, Priority Boost & Quantum Scheduling (`kira_gamemode.c`, 86/100)

- **Archive Sources (in-memory `zipfile`):**
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/KE/THREDOBJ.C:211-212,473` (`Affinity`, `Quantum`, `KiBoostPriorityThread`), `WAITSUP.C:125-155` (`KiWaitQuantumDecrement`, `PriorityDecrement` decay).
  - `win2k-master.zip`: `private/ntos/ps/psjob.c:34-35,119,1010-1011` (`PspApplyJobLimitsToProcess`, `SchedulingClass`, `Job->Affinity`), `ps/create.c:835` (`PspForegroundQuantum[0]`), `ke/thredobj.c:145-148,621` (`UserAffinity`, `KeRevertToUserAffinityThread`).
  - `nt5src-master.zip`: `Source/XPSP1/NT/base/ntos/ke/dpcsup.c:42,90-118` (`KiQuantumEnd`: `DisableQuantum` sets `MAXCHAR` for `>= LOW_REALTIME_PRIORITY`, else resets `ThreadQuantum` and decays `Priority`), `ke/thredobj.c:423-432` (`SoftAffinity` via `ParentNode->ProcessorMask`), `ps/psjob.c:1079-1095` (`JobObjectBasicLimitInformation`).
- **2026 Comparison:** Modern systems pair grouping (Win11 EcoQoS/GameMode, macOS Task Coalition/QoS, Linux 6.12+/7.0 cgroup v2 + `sched_ext`, Android 15–17 ADPF) with deadline/slice control (`uclamp`, EEVDF). `kira_gamemode.c` (3,099 lines) implements `kira_gm_apply_job_batch_l3` and `kira_gm_apply_affinity_boost_l3`, but lacks `KiQuantumEnd`, `SchedulingClass` (0–9), and job-wide runtime budget enforcement.
- **Layer-3 ISO C11 Upgrade:** Add `kira_gm_quantum_step_l3(kira_gm_job_quantum_t *jobs, size_t count, int8_t thermal_i8, uint64_t *out_digest)` (2 MiB `kira_huge_alloc_tier`, no 4 MiB cap, 0 heap/float, `< 4 KiB` stack): map `scheduling_class` (0–9) to EEVDF slice (`1–16 ms`), honor `disable_quantum` only for unthrottled `GAME_FG` (`thermal_i8 < 64`), otherwise decay to `base_nice` and `uclamp_min` on quantum expiry or `job_time_ns > job_budget_ns`, chaining FNV-1a replay digests under a 4-part contract.

## Lane 8 — NT LPC/ALPC, PEB Environment & Restricted-SID ACL Isolation (`kira_steam_compat.c`, 74/100)

- **Archive Sources (in-memory `zipfile`):**
  - `nt5src-master.zip` (`Source/XPSP1/NT/base/ntos/`): `lpc/{lpcp.h,lpccreat.c,lpcsend.c}` (`LpcpCreatePort` L139, `NtCreatePort` L46, `NtCreateWaitablePort` L89, `LpcpRequestWaitReplyPort` L1497, `LpcpGetMaxMessageLength()`, `LPCP_VALIDATE_REASON_IMPERSONATION/REPLY/WRONG_DATA`); `se/{accessck.c,capture.c}` (`SepSidInTokenEx` L866 evaluating `Token->RestrictedSids` L949 + `DenyAce`, `SeAccessCheckByType` L74, `SeCaptureSecurityDescriptor` L58, `SeCaptureSecurityQos` L980); `rtl/environ.c` (`RtlCreateEnvironment` L38, `RtlQueryEnvironmentVariable_U` L255, `RtlSetEnvironmentVariable` L508 rejecting interior `=`, holding `RtlAcquirePebLock()`).
  - `windows_nt_3_5_source_code-master.zip`: `NT-782/PRIVATE/NTOS/LPC/LPCCREAT.C` (`NtCreatePort` L28); `ACCESSCK.C` (lacked `SepSidInTokenEx`).
  - `win2k-master.zip`: `private/ntos/lpc/lpccreat.c` (`LpcpCreatePort` L103); added `SeAccessCheckByType`.
- **2026 Comparison:** Windows 11 AppContainer, macOS TCC+AppSandbox, Android 15–17 SELinux+`isolatedProcess`, and Linux 6.12+/7.0 Landlock + `seccomp-BPF` + namespaces use dual-pass capability/deny checks. `kira_steam_compat.c` (4,348 lines) validates env blocks (`kira_steam_validate_env_block_l3` L3165), but has 0 LPC/ALPC, token/SID, or sandbox gating logic.
- **Layer-3 ISO C11 Upgrade:** Add `kira_nt_port_and_token_gate_l3()`: dual-pass restricted-SID ACL evaluator (Pass 1 normal SIDs, Pass 2 `RestrictedSids` intersection, `DenyAce` fail-closed) + LPC/ALPC frame/QoS validator (`LPCP_VALIDATE_REASON_*` semantics, non-inheritable port policy). Stack `<= 4 KiB`, `0 B` `.bss`, `kira_huge_buf_t` for large tables (no 4 MiB cap), 0-float INT8 `sandbox_risk_i8` (`127` on deny), 4-part contract + FNV-1a proof.
- **Score Note (74/100):** Userspace policy validation cannot substitute for kernel Landlock/`seccomp-BPF`/namespace enforcement at `execve` time.

## Lane 9 — NT Binary Cache Serialization, Integrity & Rollback (`kira_vulkan_pipeline.c`, 86/100)

- **Archive Sources (in-memory `zipfile`):**
  - `nt5src-master.zip` (`Source/XPSP1/NT/base/ntos/`), `win2k-master.zip`, `windows_nt_3_5_source_code-master.zip`: `rtl/checksum.c` (`ChkSum` 16-bit ones'-complement fold, `LdrVerifyMappedImageMatchesChecksum`, XP-only `RtlComputeCrc32`; user-mode path fails open when `HeaderSum == 0`); `ex/handle.c` (3-level paged table, `EXHANDLE_TABLE_ENTRY_LOCK_BIT`, `EX_ADDITIONAL_INFO_SIGNATURE`, `ExpIsValidObjectEntry`); `rtl/i386/xcptmisc.asm` (`_RtlpExecuteHandlerForException`, `_RtlpExecuteHandlerForUnwind`); `cache/vacbsup.c` (`CcGetVacbMiss`, `CcGetVacbLargeOffset`).
- **2026 Comparison:** Windows 11 Shader Cache (HMAC), macOS/iOS Metal binary archives, Linux 6.12+/7.0 Vulkan pipeline caches, and Android 15–17 shader prewarm require keyed cryptographic integrity and atomic swaps. `kira_vulkan_pipeline.c` already has SHA-256, RFC 2104 HMAC-SHA256 (`kira_vkpipe_auth_tag_hmac256`), 2 MiB HugePage slabs, 0-float INT8 stream checks, and 4-part contracts.
- **Layer-3 ISO C11 Upgrade:** **Defect found:** In `kira_vkpipe_slab_deserialize` (L2068–L2084), records are inserted directly into `store` via `kira_vkpipe_slab_put`, so a mid-loop error (`KIRA_VKPIPE_ERR_NO_MEM`) leaves records `0..k-1` committed (torn state). Replace with a **2-phase transactional commit** using a staging `kira_vkpipe_slab_store_t` on 2 MiB HugePage slabs (stack `< 1 KiB`), verifying `kira_huge_truss_buf_valid` + entry-count invariant, then atomically swapping store header/bucket/slab pointers on success or calling `kira_vkpipe_slab_destroy(&staging)` on any failure.

## Lane 10 — Bytecode/Opcode Validation, Binary Parsers & Trap Dispatch (`kira_shader_spirv.c`, 78/100)

- **Archive Sources (in-memory `zipfile`):**
  - `MS-DOS-main.zip`: `v4.0/src/DOS/MSDISP.ASM` (17-line wrapper); actual bounds-checked dispatch in `v4.0/src/DOS/DISP.ASM` (`CALL_ENTRY`: `CMP CL,MAXCALL / JA BADCALL`; `COMMAND`: `CMP AH,MAXCOM / JA BadCall`).
  - `nt5src-master.zip`: `rtl/image.c` absent across all 4 zips; structured PE parsing lives in `Source/XPSP1/NT/base/ntos/rtl/imagedir.c` (`RtlImageNtHeader` validating `IMAGE_DOS_SIGNATURE`, `MM_HIGHEST_USER_ADDRESS`, `IMAGE_NT_SIGNATURE`; `RtlSectionTableFromVirtualAddress`); `base/ntos/vdm/i386/vdmop0f.asm` (`VdmOpcode0f` -> `CheckEip`, `SpecialRegTab[edx * 4]`).
  - `win2k-master.zip`: `private/ntos/ke/i386/trap.asm` (`_KiTrap0D`, `_KiSystemService`, `dtBEGIN V86DispatchTable,V86PassThrough`).
- **2026 Comparison:** Windows 11 DXIL/SM6, macOS/iOS AIR/Metal IR, Linux 6.12+/7.0 eBPF verifier + SPIR-V, and Android 15–17 Vulkan SPIR-V combine table-driven opcode/arity validation with bounded CFG/dominance checks. `kira_shader_spirv.c` (`kira_spv_validate_upload_i8`, L3059–3210+) drops the 4 MiB cap with dynamic ID sets, 2 MiB HugePage staging, streaming SHA-256, and 0-float INT8 Q7 scoring, but duplicates two monolithic `switch (op)` blocks.
- **Layer-3 ISO C11 Upgrade:** Add a unified `static const kira_spv_op_desc_t` binary-searched descriptor table (`{opcode, min_phase, min_wc, max_wc, id_operand_mask}`) invoked ahead of both `switch (op)` paths, backed by 4-part formal contracts, canonical SHA-256 proof digest, `0 >= 64 KiB` stack frames, no 4 MiB cap, and fail-closed 0-float INT8 rejection.
- **Unverified / Gaps:** Lines 801–3045 and 3211–4231 of `kira_shader_spirv.c` were not read in full; no CFG dominance/reachability pass yet.
