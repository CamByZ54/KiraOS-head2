# Study 162: Gold Archive & 2026 Cross-OS Layer-3 Runtime Q&A

**Date:** 2026-12-31  
**Mode:** 100% local-first read-only research (zero external GitHub, PR, Issue, or Drive calls; zero zip extraction to disk — all archive inspections performed in-memory via Python `zipfile`).  
**Archives Verified (`/working_dir/gold_research/extracted/`):** `MS-DOS-main.zip` (119M), `nt5src-master.zip` (2.0G), `win2k-master.zip` (88M), `windows_nt_3_5_source_code-master.zip` (216M).  
**Target Scope:** 10 disjoint Layer-3 ISO C11 runtime modules (Team 3 & Team 7), preserving `0 >= 64 KiB` stack frames (`-Wstack-usage=65536`), `2 MiB MADV_HUGEPAGE` arenas (`include/kira_hugepage.h`), `0-float` INT8 guards (`[0..126]` allow / `127` fail-closed), **no 4 MiB cap**, 4-clause formal contracts (`requires`/`ensures`/`terminates`/`effects`), and zero wave/ticket jargon.

## Executive Summary & 10-Lane Scorecard

- **10-Lane Baseline/Composite Mean:** **84.10 / 100** (sum `841 / 10`; pure baseline mean excluding design-readiness composites for `kira_shimdb.c` [88] and `kira_binderbox.c` [84] is **83.50 / 100**).
- **Projected Post-Upgrade Range:** **91–95 / 100** across all 10 lanes.
- **Cross-Cutting High-Leverage Findings:**
  1. **Shared AVX2 `INT8xINT8` Batch Scorer (`llm.asm` pattern):** Multiple lanes (`kira_vk_mem.c`, `kira_vk_sync2.c`, `kira_binderbox.c`, `kira_portal_fd.c`, `kira_fast_acl.c`, `kira_gamemode.c`) currently rely on scalar `0-float` INT8 loops; wiring a runtime-dispatched `_mm256_maddubs_epi16`/`_mm256_madd_epi16` kernel with bit-exact scalar ISO C11 parity unlocks huge throughput across 2 MiB HugePage arenas.
  2. **Deterministic Replayable Proof Verification (`truss` pattern):** Several lanes already emit chained CRC32C, FNV-1a64, or SHA-256 digests (`kira_pe.c`, `kira_reg.c`, `kira_binderbox.c`, `kira_fast_acl.c`, `kira_gamemode.c`, `kira_vk_mem.c`), but lack standalone pure-read replay verifiers or drop `lsm_digest` before chaining.
  3. **NT5/Win2K Security & Correctness Closures:** Closing `kira_pe_apply_reloc_stream` missing `HIGH`/`LOW`/`HIGHADJ` + overflow checks, `kira_reg.c` missing `vk`/`li`/`db` (`CM_BIG_DATA`) codecs, `kira_binderbox.c` missing `LpcpValidateClientPort` + `ObDuplicateObject` attenuated marshal/ABA re-check, `kira_portal_fd.c` missing depth cap and `(st_dev, st_ino)` cycle detection, and `kira_dxvk.c` missing fail-closed `DD_HANDLE` + alignment-aware reserve/commit `KVMH` heap.

| # | Target Module (`src/runtime/...`) | Gold Archives Inspected | Reported Score | Projected | Primary Layer-3 Upgrade |
|---:|---|---|---:|---:|---|
| 1 | `win32/kira_pe.c` | `nt5src`, `win2k` | **84** | 95 | `strict_16k` opt-in, overflow-safe `HIGH`/`LOW`/`HIGHADJ` stream reloc, bind `lsm_digest` into proof chain, discardable page-sharing guard |
| 2 | `win32/kira_reg.c` | `nt3.5`, `nt5src` | **81** | 94 | `vk`/`li`/`db` (`CM_BIG_DATA`) codecs, `Volatile`/`Stable` dual-store map, unified 24-bin `FreeDisplay`, `0xB2`/`0xFC` scrub, `DIRT` proof replay |
| 3 | `win32/kira_shimdb.c` | `MS-DOS`, `win2k` | **90** *(base 88)* | — | 48 B multi-plane compat descriptor (`WOWCF*`/`GACF*`), `BOP`/`SVC_DEM*` fail-closed gate, batched AVX2 `INT8xINT8` arena scorer |
| 4 | `win32/kira_dxvk.c` | `nt5src`, `win2k` | **84** | — | Alignment-aware reserve/commit Video-Memory Heap (`KVMH`, 64 B blocks, 2 MiB HugePage, no `ghDirectDraw` fallback, SHA-256 replay) |
| 5 | `gpu/kira_vk_mem.c` | `nt5src`, `nt3.5` | **78** | 91 | Public `extpool`/`section` Layer-3 API, L2 color/NUMA affinity, 4-gen MGLRU aging, typed quarantine ring, public proof verifier |
| 6 | `gpu/kira_vk_sync2.c` | `nt5src`, `win2k` | **86** | 95 | `WaitNext` signal-and-wait token, O(1) head-waiter fast path, recursive `KMUTANT`/`INT32_MIN` guard, `futex_waitv`/`os_sync_wait_on_address` |
| 7 | `android/kira_binderbox.c` | `nt5src`, `nt3.5` | **88** *(base 84)* | 91 | `LpcpValidateClientPort` 4-way binding, attenuated marshal + ABA re-check, nested `PORT_DATA_INFORMATION` bounds, AVX2 dot + proof replay |
| 8 | `core/kira_portal_fd.c` | `MS-DOS`, `nt5src` | **84** | 94 | `KIRA_PORTAL_MAX_DEPTH` (64) + `seen_ino[]` cycle guard, wildcard reject, open-path anomaly gate + USN denial log, ASCII case-fold hash |
| 9 | `core/kira_fast_acl.c` | `nt5src`, `win2k` | **82** | 95 | `INHERIT_ONLY`/`OBJECT_TYPE`/`PRINCIPAL_SELF`/`COMPOUND` ACEs, right-to-privilege bridge, `SeFastTraverseCheck`, AVX2 `dim`-general guard |
| 10 | `win32/kira_gamemode.c` | `win2k`, `nt3.5` | **84** | — | Atomic two-resource job quota rollback, `IDLE_IDEAL→LAST→CURRENT→ANY` selector + wake hint, 2 MiB HugePage AVX2 batch scorer, proof replay |

---

## 1. PE Loader & Image Mapping (`src/runtime/win32/kira_pe.c`) — **84 / 100** (→ 95)

- **Archive Paths & Symbols:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/mm/sysload.c`: `MmLoadSystemImage`, `MiLoadImageSection`, `MmFreeDriverInitialization` (trailing-only `IMAGE_SCN_MEM_DISCARDABLE` scan), `MiResolveImageReferences`, `MiSnapThunk`, `MiWriteProtectSystemImage`, `MiSetSystemCodeProtection`.
  - `nt5src-master/Source/XPSP1/NT/base/ntos/rtl/ldrreloc.c`: `LdrRelocateImageWithBias`, `LdrProcessRelocationBlockLongLong` (`HIGHLOW`, `HIGH`, `HIGHADJ` with `LDRP_RELOCATION_INCREMENT`/`LDRP_RELOCATION_FINAL`, `DIR64`, `ABSOLUTE`).
  - `nt5src-master/Source/XPSP1/NT/base/ntdll/ldrsnap.c`: `LdrpWalkImportDescriptor`, `LdrpMapDll`, `LdrpCreateDllSection`, `LdrpSnapIAT` (`ForwarderChain`), `LdrpSetProtection`.
  - `win2k-master/private/ntos/mm/sysload.c` & `win2k-master/private/ntos/rtl/ldrreloc.c` (lacks `DIR64` and `LdrRelocateImageWithBias`).
- **2026 Cross-OS Delta:** Aligns against Windows 11 CHPE/Arm64EC hybrid metadata (`CHPEMetadataPointer`), macOS `dyld4` chained fixups (16 KiB arm64e), Linux 6.12+/7.0 ELF64 `RELR` + `mseal(2)`, and Android 15–17 mandatory **16 KiB** `PT_LOAD` floor. Current `kira_pe.c` (8,390 L) compiles cleanly under `-Wstack-usage=16384` with no 4 MiB cap and working `mseal(2)` + AVX2 hash, but hardcodes `strict_16k = false` (L2733), omits `HIGH`/`LOW`/`HIGHADJ` and overflow-checked math in `kira_pe_apply_reloc_stream`, and discards `lsm_digest` (L5106).
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_pe_build_map_plan_ex`: exposes `strict_16k`; `requires` non-NULL `info`/`plan` and pow2 `page_size >= 4096`; `ensures` non-overlapping strict-W^X regions aligned to effective page floor; `terminates` `O(section_count^2)` (`<= 64`); `effects` writes `*plan` only.
  - `kira_pe_apply_reloc_stream`: reuses `compute_reloc_fixup` overflow checks, adds `HIGH(1)`/`LOW(2)`/paired `HIGHADJ(4)`, checks target falls inside writable non-discardable region; `terminates` in 2 bounded passes of 16 KiB heap chunks; `effects` mutates `img` only after Pass-1 validation and writes `proof_out[32]`.
  - `kira_pe_freeze_post_reloc_wx_mseal`: binds `lsm_digest` into `out_proof->record_crc32` and `out_proof->chain_digest` (replacing `(void)lsm_digest;`); `terminates` bounded by `image_bytes` and `region_count <= 64`.
  - `kira_pe_release_discardable`: releases only fully discardable, unsealed page spans disjoint from non-discardable neighbors rounded to `plan->page_size`.

---

## 2. Registry Hive Engine (`src/runtime/win32/kira_reg.c`) — **81 / 100** (→ 94)

- **Archive Paths & Symbols:**
  - `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/CONFIG/HIVE.H` (`HCELL_INDEX`, `HCELL_TYPE_MASK=0x80000000`, `HCELL_ALLOCATE_FILL=0xb2`, `HCELL_FREE_FILL=0xfc`, `HBIN_SIGNATURE=0x6e696268`) & `HIVESYNC.C` (`HvpWriteLog`, `HvpDiscardBins`, `HvpTruncateBins`, `HvSyncHive`).
  - `nt5src-master/Source/XPSP1/NT/base/ntos/inc/hivedata.h` (`"regf"`, `"DIRT"`, `HHIVE_FREE_DISPLAY_SIZE=24`), `hivecell.c`, `hivemap.c`, `hivesync.c` (dual `Sequence1`/`Sequence2`), `hiveload.c`, `hivesum.c` (XOR-127 `HvpHeaderCheckSum`), `cmindex.c` (`37 * h + upcase(c)`), `cmvalue.c` (`PCM_BIG_DATA`).
- **2026 Cross-OS Delta:** Compares NT5/Win11 `regf` 1.3–1.6 dual-log hives, macOS `cfprefsd`/`bplist00` atomic swap, Linux `dconf` GVDB + `memfd`, and Android `SettingsProvider` SQLite WAL. Current `kira_reg.c` (9,987 L) has HugePage arenas (no 4 MiB cap), AVX2 `INT8xINT8`, `0-float` LSM guard, `sk`/`lh`/`ri`/`DIRT`, and `0 >= 64 KiB` stack frames, but has **0 hits** for `db` (`0x6264`), `vk` (`0x6B76`), and `li` (`0x6C69`), duplicates 24-bin and 16-bucket free-lists, lacks full `Volatile`/`Stable` isolation, and lacks an offline `DIRT` proof verifier.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `reg_nt_db_read` / `reg_nt_vk_decode`: chunked `CM_BIG_DATA` (`> 16344 B`, up to `UINT16_MAX` segments, no 4 MiB cap) and inline `vk` bit-31 handling; `requires` aligned `db_cell_idx`; `ensures` unsigned bounds + `lsm_score < 127`; `terminates` `O(total_bytes)`.
  - `reg_nt_discard_tail_bins`: after `Sequence1 == Sequence2`, scrubs reclaimed trailing all-free bins with `0xFC` (allocations with `0xB2`), updates `Length` and XOR-127 `CheckSum`; `terminates` `O(tail_bin_count)`.
  - `reg_nt_verify_wal_proof`: pure read-only verifier checking `seq_after == seq_before + 2`, XOR-127 header, CRC32C of `DIRT` payload, absence of volatile cells, and `0 <= lsm_score_i8 < 127`.

---

## 3. AppCompat ShimDB & DOS Thunking (`src/runtime/win32/kira_shimdb.c`) — **90 / 100** (baseline **88**)

- **Archive Paths & Symbols:**
  - `MS-DOS-main/v4.0/src/DOS/EXEC.ASM` (`$Exec`, `4D5A`, `exec_scan_env` 32 KiB `07FFFh` bound, `exec_com_filej`, `exec_func_overlay`), `v2.0/source/EXEC.ASM`, `v4.0/src/MAPPER/EXECPGM.ASM` (`dosexecpgm`), `v4.0/src/INC/VERSION.INC`.
  - `win2k-master/private/mvdm/inc/wowcmpat.h` (`WOWCF_*`, `WOWCFEX_*`, `GACF_*`, `FE_SB`), `bop.h` (`BOP_DOS=0x50..BOP_NOTIFICATION=0x5E`, `BOP_NOSUPPORT=0x59`), `dossvc.h` (`SVC_DEM*` `0x00..0x4A`), `wow32/wdos.c` (`DosWowDoDirectHDPopup`), `private/windows/base/client/lcompat.c`.
- **2026 Cross-OS Delta:** Aligns against Windows 11 SDB tag trees, macOS Rosetta 2 translation hints, Linux `binfmt_misc`, and Android `CompatChanges`. Current `kira_shimdb.c` (6,670 L) has HugePage arenas (no 4 MiB cap), AVX2 exact widening dot product, `0-float` LSM gate, `KTP3` proof, and `< 2 KiB` stack, but lacks multi-plane compat bitmasks, `BOP`/`SVC_DEM*` deny gating, multi-era version lies, and batched AVX2 row scoring.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - Compact `kira_shim_exec_planes_t` (`<= 48 B`, trailing CRC32C) unifying binary class (`MZ_EXE`/`COM_FLAT`/`MZ_OVERLAY`/`PE32`/`PE32PLUS`), `WOWCF*`/`GACF*` masks, `env_scan_cap_bytes` (`0x7FFFu`), `ver_era_id`, and `bop_svc_allow_mask`.
  - `kira_shimdb_classify_exec_header` (`O(1)`, fail-closed on `< 28 B` or overflowing `e_lfanew`), `kira_shimdb_validate_dos_env` (double-NUL within `min(env_len, max_scan)`), `kira_shimdb_gate_bop_svc` (0-float INT8 `< 64` + `planes_crc32c` check), and `shimdb_risk_dot_batch_avx2` (exact scalar-parity dot products over 2 MiB HugePage rows).

---

## 4. DirectX / Video-Memory Heap (`src/runtime/win32/kira_dxvk.c`) — **84 / 100**

- **Archive Paths & Symbols:**
  - `nt5src-master/Source/XPSP1/NT/multimedia/directx/ddraw/dmemmgr.h` (`FLATPTR`, `_HEAPALIGNMENT`, `_VMEMHEAP` with 32-bit `DWORD` size limit and pointer-linked lists), `windows/core/ntgdi/client/ddstub.h` (`DD_HANDLE` global `ghDirectDraw` fallback), `client/ddraw.c` (`NtGdiDd*`), `gre/surfddi.cxx` (`EngLockSurface`/`EngUnlockSurface`), `multimedia/directx/dxg/d3d8/fw/ddgdi32.c`.
  - `win2k-master/private/ntos/inc/videoagp.h` (`_VIDEO_PORT_AGP_SERVICES`: reserve/commit physical & virtual split), `private/ntos/w32/ntgdi/doc/sync.doc`.
- **2026 Cross-OS Delta:** Compares Win11 D3D12 `ID3D12Heap` + DXGI budgets, Metal 4 Argument Buffers + `MTLResidencySet`, Vulkan 1.4/DXVK `VK_EXT_memory_budget`, and Android ANGLE/Vulkan. Current `kira_dxvk.c` (7,729 L) already provides `KSB1` (AVX2), `KDC1`, `surf_table`, `KIPC`/`KIPR`, `KPRP`, and `stage_guard`, but lacks an alignment-aware reserve/commit video-memory heap (`KVMH`) and fail-closed `DD_HANDLE` thunk validation.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_dxvk_vmh_t` (`<= 256 B`) backed by 2 MiB `MADV_HUGEPAGE` arenas with 64 B pointer-free `kira_dxvk_vmh_block_t` (`base_off`, `dev_off`, 64-bit `size_bytes`, `generation`, `heap_class`, `hotness_i8`) and chained `chain_sha256[32]`.
  - `kira_dxvk_vmh_init`, `kira_dxvk_vmh_alloc_aligned` (rejects `device_handle == 0`, AVX2 INT8xINT8 block scoring, sentinel `127` fail-closed), `kira_dxvk_vmh_free_and_reclaim` (ABA-safe gen bump, coalesce, `kira_huge_dontneed()`), and `kira_dxvk_vmh_verify_replay` (pure constant-time SHA-256 chain check).

---

## 5. Vulkan / Virtual Memory Pool (`src/runtime/gpu/kira_vk_mem.c`) — **78 / 100** (→ 91)

- **Archive Paths & Symbols:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/mm/allocpag.c` (`MiAllocatePoolPages`, `MiFreePoolPages`), `vadtree.c` (`MiInsertVad`, `MiRemoveVad`, `MiLocateAddress` O(1) `VadHint`, `VAD_BITMAP_SPACE`), `pfnlist.c` (`MiRemoveAnyPage(Color)` L2/NUMA affinity), `sectsup.c`, `mi.h` (`MM_LARGE_PAGES`, `_MMPFNENTRY`, `_MMSECTION_FLAGS`).
  - `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/MM/{ALLOCPAG.C,VADTREE.C,PFNLIST.C,SECTSUP.C}`.
- **2026 Cross-OS Delta:** Compares Win11 `MmLargePages`, macOS Mach VM typed zones, Linux 6.12+/7.0 MGLRU & mTHP (`64K/512K/2M`), and Android 16 KiB Scudo. Current `kira_vk_mem.c` (5,427 L) already contains `static`-only `kira_vkmem_extpool_t` (AVL + `vad_hint` + `prot_mask` + proof ring + `0-float` INT8 guards, no 4 MiB cap, `< 64 KiB` `_Static_assert`), but lacks public exposure, color/NUMA affinity, MGLRU aging, typed quarantine ring, and batch INT8×INT8 scoring.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_vkmem_extpool_alloc_colored` (`color_node` L2/NUMA preference + `2M -> 64K -> 16K -> base_shift` fallback; O(1) bucket + O(log N) AVL).
  - `kira_vkmem_extpool_reclaim_cold` (4-gen MGLRU aging reclaiming only unpinned/free extents with `gen_age >= max_gen`).
  - `kira_vkmem_guard_score_batch_i8` (pure `0-float` INT32 dot product clamped to `[0, 126]`, `127` fail-closed).
  - `kira_vkmem_extpool_verify_proof_chain` (public pure replay verifying monotonic `seq` and `chain_hash`).

---

## 6. GPU Synchronization & Wait Queues (`src/runtime/gpu/kira_vk_sync2.c`) — **86 / 100** (→ 95)

- **Archive Paths & Symbols:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/ke/wait.c` (`KeWaitForMultipleObjects`, `Thread->WaitNext` lock-carry handoff, circular `KWAIT_BLOCK`), `mutntobj.c` (`KMUTANT` signed `SignalState` down to `MINLONG`, `ApcDisable`), `eventobj.c` (`KeSetEvent` direct single-waiter `SynchronizationEvent` fast path), `semphobj.c` (carry guard).
  - `win2k-master/private/ntos/ke/{wait.c,eventobj.c,mutntobj.c,semphobj.c}`.
- **2026 Cross-OS Delta:** Compares Win11 `WaitOnAddress`, macOS `os_sync_wait_on_address`, Linux `futex_waitv` (1–128 vector) / `drm_syncobj`, and Android `TimelineSync` fences. Current `kira_vk_sync2.c` (9,274 L) has FIPS 180-4 SHA-256, `/dev/ntsync`, `eventfd`, 2 MiB HugePage slabs, `0-float` guards, and owner/abandonment/wait-for-graph/deadline checks, but lacks `WaitNext` handoff, recursive `KMUTANT`/`INT32_MIN` overflow guard, `ApcDisable` deferral, native `futex_waitv`/`os_sync_wait_on_address` backends, and AVX2 batch scoring.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_vksync_disp_signal_and_wait` (lock-carry handoff token, bounded spin, appends SHA-256 proof step).
  - `vksync_mutant_release_guarded` (owner/abandonment + `signal_state < 1` guard + `callback_disable` nesting + O(1) head-waiter unwait).
  - `vksync_score_batch_i8` (AVX2/scalar bit-exact INT8 dot product in `[-126, 126]`, `127` fail-closed).
  - `vksync_os_wait_addr_u32` (compile-time dispatch to `futex_waitv` / `os_sync_wait_on_address` / `WaitOnAddress` with `ENOSYS` fallback).

---

## 7. Binder & IPC Security (`src/runtime/android/kira_binderbox.c`) — **88 / 100** (baseline **84**, → 91)

- **Archive Paths & Symbols:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/{lpcp.h,lpcreply.c,lpcpriv.c,lpcsend.c,lpcconn.c}` (`LpcpValidateClientPort`, `NtImpersonateClientOfPort`, overflow-safe `DataInfoOffset`, `NtSecureConnectPort` + `RequiredServerSid`) and `ntos/ob/obhandle.c` (`ObDuplicateObject`, `DUPLICATE_SAME_ACCESS`, `ObpEncodeProtectClose`, post-insert ABA re-check).
  - `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/LPC/{LPCP.H,LPCPRIV.C,LPCCONN.C}` (baseline lacking `LpcpValidateClientPort` and `RequiredServerSid`) & `OB/OBHANDLE.C`.
- **2026 Cross-OS Delta:** Compares Win11 ALPC, XNU Mach vouchers (unverified 2026 primary docs), Linux/Rust Binder, and Android 15–17 Binder RPC. Current `kira_binderbox.c` (4,043 L) has 2 MiB HugePage (64 MiB max), constant-time SID checks, generation-tagged caps, CRC32C headers, and FNV-1a proof append, but lacks `LpcpValidateClientPort`, attenuated handle marshaling + ABA check, nested `PORT_DATA_INFORMATION` bounds, AVX2 dot product, and proof replay verification.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_bbox_validate_client_port` (O(1) 4-way port-identity + non-zero `reply_msg_id` match).
  - `kira_bbox_cap_marshal_attenuated` (rights subset only, `PROTECT_CLOSE`, post-insert `object_id`/`epoch` ABA re-check).
  - `kira_bbox_validate_data_info` (overflow-safe `data_info_offset` + `entry_count * entry_stride <= total_len`).
  - `kira_bbox_proof_replay_verify` (pure FNV-1a chain replay rejecting `overflowed != 0` or sequence/digest mismatch) + `kira_bbox_dot_i8_x32` (AVX2/scalar bit-exact parity).

---

## 8. Path Canonicalization & Portal FD (`src/runtime/core/kira_portal_fd.c`) — **84 / 100** (→ 94)

- **Archive Paths & Symbols:**
  - `MS-DOS-main/v4.0/src/DOS/{PARSE.ASM,PATH.ASM,DIRCALL.ASM}` (`$PathParse`, `drive:`, `.`/`..` rules, `TransPathNoSet`, `0x2E2E` directory integrity).
  - `nt5src-master/Source/XPSP1/NT/base/ntos/ob/{obdir.c,oblink.c}` (`ObpLookupDirectoryEntry` case-fold hash, `SearchShadow`, `ObpLookupObjectName` `OBJ_MAX_REPARSE_ATTEMPTS`, `ObpParseSymbolicLink`) & `ntos/io/iomgr/parse.c` (`IO_FORCE_ACCESS_CHECK`, `FILE_TRAVERSE`).
- **2026 Cross-OS Delta:** Compares Win11 Object Manager namespaces (`OBJ_DONT_REPARSE`), macOS APFS firmlinks, Linux `openat2(RESOLVE_BENEATH)` + Landlock ABI v6–v9, and Android Scoped Storage. Current `kira_portal_fd.c` (3,374 L) has `openat2` + fallback `st_dev` check, DOS reserved-device checks, `0-float` guards, and uncapped 2 MiB HugePage audit/USN arenas, but lacks fallback depth/`st_ino` cycle checks, open-time anomaly gate + USN denial emission, wildcard rejection, and AVX2 batch audit scanning.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_portal_fold_hash_u32` (pure ASCII case-fold hash matching NT5 mixing).
  - `open_beneath_fallback` (upgraded: `KIRA_PORTAL_MAX_DEPTH=64` + `seen_ino[64]` acyclic check returning `-ELOOP` on cycles).
  - `kira_portal_open_beneath` (upgraded: checks `kira_l3_fs_anomaly_blocked()`, rejects `*?"<>|`, emits 64 B CRC32C USN audit event on denial).
  - `kira_portal_audit_batch_max_i8` (pure `0-float` AVX2/scalar max scan over `kira_portal_audit_ring_slot_t[]`).

---

## 9. Fast ACL & Security Reference Monitor (`src/runtime/core/kira_fast_acl.c`) — **82 / 100** (→ 95)

- **Archive Paths & Symbols:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/se/accessck.c` (`SepSidInTokenEx` with `PrincipalSelfSid`, `SepNormalAccessCheck` skipping `INHERIT_ONLY_ACE` + `OBJECT_ACE`, `SePrivilegePolicyCheck` right-to-privilege bridge, `SeFastTraverseCheck`), `privileg.c` (`SepPrivilegeCheck` ALL/ANY), `token.c` (`SeTokenIsRestricted`).
  - `win2k-master/private/ntos/se/accessck.c` (`ACCESS_ALLOWED_COMPOUND_ACE_TYPE` dual-token check) & `token.c`.
- **2026 Cross-OS Delta:** Compares Win11 AppContainer/MIC/LPAC, macOS TCC/Entitlements, Linux Landlock/seccomp-BPF, and Android SELinux/WorkProfile. Current `kira_fast_acl.c` (2,999 L) has MIC-before-DACL, 2 MiB HugePage proof/handle slabs (no 4 MiB cap), `LPAC`/`QUIET`, Landlock ABI v6 socket checks, and chained FNV-1a proofs, but lacks `INHERIT_ONLY`/`OBJECT_TYPE`/`PRINCIPAL_SELF`/`COMPOUND` ACEs, right-to-privilege bridging, `dim`-general AVX2 INT8 guard, and semantic proof replay.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_l3_srm_eval_ext_aces` (16 B `kira_l3_ext_ace_t`; fail-closed on absent/empty ACL — never adopting NT allow-all NULL DACL; dual-token check for `COMPOUND`).
  - `kira_l3_srm_apply_priv_policy` (strictly post-MIC right-to-privilege transfer recording `used_privs`).
  - `kira_l3_srm_guard_dot_i8_ex` (arbitrary `dim`, AVX2/scalar bit-exact parity, `127` fail-closed).
  - `kira_l3_srm_replay_verify` (pure re-evaluation confirming recorded `decision`, `granted_caps`, and `anomaly_score`).

---

## 10. Game Mode, Jobs & Scheduler (`src/runtime/win32/kira_gamemode.c`) — **84 / 100**

- **Archive Paths & Symbols:**
  - `win2k-master/private/ntos/ps/psjob.c` (`NtCreateJobObject`, `PspAddProcessToJob`, `NtSetInformationJobObject` privilege check on `SchedulingClass > 5`), `psp.h` (`PSP_NUMBER_OF_SCHEDULING_CLASSES=10`), `ke/thredsup.c` (`KiFindReadyThread` `READY_SKIP_QUANTUM+1`, `KiReadyThread` `IdleIdeal→Last→Current→Any` + IPI wakeup).
  - `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/KE/{THREDSUP.C,PROCOBJ.C}` & `PS/PSQUOTA.C` (`PsChargeSharedPoolQuota` two-resource overflow/limit rollback).
- **2026 Cross-OS Delta:** Compares Win11 Game Mode/EcoQoS, macOS QoS/Coalitions, Linux 6.12+/7.0 `sched_ext`/cgroupv2, and Android ADPF. Current `kira_gamemode.c` (4,755 L) has `SCHED_EXT == 7`, `pidfd_open`, cgroup v2 `uclamp`/`cpu.weight`, ADPF hints, INT8 thermal headroom, `kira_gm_admit_boost`, and FNV-1a64 `proof_digest` (no 4 MiB cap, `< 64 KiB` stack), but has **0** AVX2 code, no standalone replay verifier, no atomic two-resource quota rollback, and no explicit sleeping-core wake selector.
- **Layer-3 Upgrade & 4-Clause Contracts:**
  - `kira_gm_job_quota_commit_l3` (atomic two-resource check for `cpu_ns_delta` and `mem_pages_delta`; zero partial mutation on wrap/limit).
  - `kira_gm_select_cpu_l3` (O(1) 64-bit scan implementing `IDLE_IDEAL → LAST → CURRENT → ANY`, `skip_quantum` starvation bound, and `wake_ipi`).
  - `kira_gm_score_batch_i8_l3` (2 MiB HugePage chunked AVX2/scalar bit-exact INT8×INT8 scorer, fail-closed on `127`).
  - `kira_gm_verify_proof_chain_l3` (pure FNV-1a64 chain replay verifying monotonic `seq`/`now_ns`, class boost caps, and returning first offending index).
