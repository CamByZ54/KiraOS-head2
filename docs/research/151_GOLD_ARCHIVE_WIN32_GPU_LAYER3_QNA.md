# Study 151 — Gold Archive & 2026 Cross-OS Layer-3 Win32/GPU Runtime Q&A

**Date:** 2026-12-20  
**Scope:** 100% local-first, read-only `zipfile` inspection of `/working_dir/gold_research/extracted/` (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`, zero extraction to disk) mapped against Team 3 & Team 7 Win32/GPU runtime modules (`src/runtime/win32/*`, `src/runtime/gpu/*`).  
**Baseline Repo State:** `db89f48` (`lane/head-2/runtime-btree-vault-hive-pty`), pure ISO C11, `0` stack frames `>= 64 KiB`, `2 MiB` `MADV_HUGEPAGE`, no `4 MiB` cap, zero wave/ticket jargon.  
**10-Lane Mean Score:** **84.40 / 100** (range: `78`–`88`).

## Executive Scorecard

| Lane | Target Module | Proposed Layer-3 Upgrade | Key Gold Archive Lineage | Score |
| :--- | :--- | :--- | :--- | :---: |
| 1 | `src/runtime/win32/kira_pe.c` | Unbounded `DIR_DELAY_IMPORT` validator + `PE32+` `dlattrRva` + section perm checks (`phmod`/`pIAT`/`pBoundIAT`/`pUnloadIAT`) | NT3.5 `LDRRELOC.C`, Win2k `dload.c`, NT5 `ldrsnap.c` | **78 / 100** |
| 2 | `src/runtime/win32/kira_reg.c` | `kira_nt_hive_recover_and_verify()` — atomic staged `.LOG` `DIRT` replay + `hivechek` accounting + dynamic HugePage `'ir'` set + `KRGR` receipt | NT3.5 `HIVE.H`, Win2k `hivechek.c`, NT5 `hivesum.c`/`hiveload.c`/`cmindex.c` | **86 / 100** |
| 3 | `src/runtime/win32/kira_shimdb.c` | **P0 fix:** `0x3802`/`0x3803`/`0x4016` tag IDs + dual-mode `PREFIX64`/`HASH64` `TAG_INDEX_BITS` lookup + live `sdb_lsm_policy_gate_i8()` | NT5 `shimdb.h`, `sdbp.h`, `index.c`, `dbaccess.c`, `hash.c` | **84 / 100** |
| 4 | `src/runtime/win32/kira_steam_compat.c` | `kira_steam_validate_env_block_l3()` — DOS/Win32 double-NUL env validator, case-insensitive dup reject, loader denylist, FNV-1a proof | MS-DOS `EXEC.ASM`/`FCB.ASM`, NT3.5 `ENVIRON.C`, Win2k/NT5 `environ.c`/`curdir.c` | **86 / 100** |
| 5 | `src/runtime/win32/kira_dxvk.c` | Offset-indexed pointer-free state-block packer + sequence-stamped `kira_dxvk_cmd_ring_t` + AVX2 INT8xINT8 scorer + chained SHA-1 proof | NT5 `d3dbuff.c`, `dma.h`, `d3dsset.h`, `d3dsset.c`, Win2k `videoagp.h` | **84 / 100** |
| 6 | `src/runtime/win32/kira_gamemode.c` | `kira_gm_qos_step_l3()` — unified QoS class tuple + `PspForegroundQuantum[3]` scaling + thermal dwell hysteresis + FNV-1a chain | NT3.5 `THREDOBJ.C`/`PROCOBJ.C`, Win2k/NT5 `psquery.c`, NT5 `po/thermal.c`/`throttle.c` | **86 / 100** |
| 7 | `src/runtime/gpu/kira_vulkan_pipeline.c` | 32-byte self-validating `kira_vkpipe_blk_hdr_t` slab coalescer + O(1) owner back-pointer + segregated free-lists + health guard | NT3.5/Win2k/NT5 `pool.h`/`pool.c`, NT5 `pooltrk.cxx`/`fntcache.cxx` | **84 / 100** |
| 8 | `src/runtime/gpu/kira_vk_sync2.c` | `kira_vksync_wait_group_t` circular `WAIT_ALL`/`WAIT_ANY` ring + 64-bucket deadline wheel + atomic cancel CAS | NT3.5 `WAIT.C`/`TIMEROBJ.C`, Win2k `ke.h`/`wait.c`/`waitsup.c`, NT5 `eventobj.c` | **84 / 100** |
| 9 | `src/runtime/gpu/kira_vk_mem.c` | Inline symmetric neighbor-boundary guards (`CHECK_POOL_HEADER` analog) + 1-byte zero-padding `zeroed` provenance flag | NT3.5/Win2k/NT5 `vadtree.c`, NT5 `ex/pool.c`, `pfnlist.c`, `zeropage.c`, `specpool.c` | **84 / 100** |
| 10 | `src/runtime/gpu/kira_shader_spirv.c` | **P0 soundness fix:** public canonical raw-stream SHA-256 `kira_spv_proof_t` + SPIR-V §2.4 section ordering + function/label ID resolution | NT5 `d3d8/shval/*`, Win2k `range.h`/`validate.c`, NT3.5 `VALIDATE.C` | **88 / 100** |

## Highest-Priority Verified Defects Found

1. **P0 — `src/runtime/win32/kira_shimdb.c:1233-1234` (Off-by-one SDB tag IDs & key mismatch):** Uses `0x3801`/`0x3802` instead of canonical NT5 `shimdb.h:2449-2451` (`TAG_TAG = 0x3801`, `TAG_INDEX_TAG = 0x3802`, `TAG_INDEX_KEY = 0x3803`, `TAG_INDEX_FLAGS = 0x4016`), and hashes keys instead of NT5's 8-byte uppercased byte-reversed prefix key (`SdbMakeIndexKeyFromString`, `index.c:1274-1382`). `sdb_lsm_policy_gate_i8()` is also unwired on live lookup paths.
2. **P0 — `src/runtime/gpu/kira_shader_spirv.c:1416-1505` (Metadata-only proof digest):** `kira_spv_proof_t` hashes only truncated metadata (`capabilities[64]`, `entry_points[16]`, `decorations[256]`), allowing mutated instruction bodies or decorations `> 256` to collide on the same SHA-256 digest. Also lacks SPIR-V §2.4 section-order enforcement and `OpEntryPoint`/`OpBranch` ID resolution.
3. **P1 — `src/runtime/win32/kira_gamemode.c:1625-1629` (Thermal oscillation):** Clears `thermal_guard_tripped` immediately below `92000 mC` with zero hysteresis or dwell (unlike NT5 `po/thermal.c:208-230`). Also lacks EcoQoS background demotion.
4. **P1 — `src/runtime/gpu/kira_vulkan_pipeline.c:644-791` (Bump-only slab pinning):** Freed holes in 2 MiB slabs cannot be reused until `live_bytes == 0`; `release` scans linearly and silently clamps `live_bytes = 0` on underflow.
5. **P1 — `src/runtime/win32/kira_reg.c:3052-3054,4275-4376` (Torn replay & fixed 512 `'ir'` cap):** Pass 2 of journal recovery mutates in place; raw NT `HLOG_DV_SIGNATURE` (`"DIRT"`) `.LOG` recovery is absent; `'ir'` cycle set is fixed at `512` nodes.
6. **P1 — `src/runtime/gpu/kira_vk_mem.c:524-549,1262-1291` (Missing hot-path neighbor guards & zero provenance):** `alloc`/`free`/`bucket_remove` skip symmetric `prev->next`/`next->prev` and byte-continuity checks; recycled blocks lack a `zeroed` provenance bit.

## Lane Summaries & Primary-Source Evidence

### Lane 1 — `src/runtime/win32/kira_pe.c` (Score: 78/100)
- **Gold Archive:** `windows_nt_3_5_source_code-master/.../NTOS/RTL/LDRRELOC.C:104-114` (unbounded `SizeOfBlock` subtraction), `win2k-master/private/ntos/rtl/ldrreloc.c:91-199` (`ULONG_PTR` widening), `win2k-master/private/sdktools/imagehlp/dload.c:1-55` (`ImgDelayDescr`), `nt5src-master/.../base/ntdll/ldrsnap.c:291-441,655-687` (`NtProtectVirtualMemory` around IAT snapping).
- **2026 Comparison:** Windows 11 requires `dlattrRva` on `PE32+` and protects IATs/delay-IATs; Darwin `dyld4` uses chained fixups; Android 15-17 uses 16 KiB granules; `llm.asm` requires 2 MiB HugePages + 0-float INT8 guard; `truss` requires formal contracts.
- **Upgrade:** Remove fixed `64U` descriptor / `2048U` thunk caps in `parse_delay_import_directory`, enforce `(attrs & 1U) != 0U` on `PE32+`, add `validate_delay_slot_section()` enforcing writable/non-exec `phmod` and non-exec `pIAT`, and validate `pBoundIAT`/`pUnloadIAT`. Pure ISO C11, zero heap, `< 64 KiB` stack.
- **Deductions (-22):** No CHPE/DVRT parsing (-8), un-unified reloc validator/applier (-6), no 16 KiB cross-section granule merge reporting (-5), `kira_pe.h` not co-located in `src/runtime/win32/` (-3).

### Lane 2 — `src/runtime/win32/kira_reg.c` (Score: 86/100)
- **Gold Archive:** `windows_nt_3_5_source_code-master/.../NTOS/CONFIG/HIVE.H:212,328-330,348-379` (`regf`/`hbin`/`DIRT`), `nt5src-master/.../config/hivesum.c:30-64` (XOR-only 508 B header sum), `win2k-master/private/ntos/config/hivechek.c:246-391` (`OldCell.Last` and exact bin accounting), `nt5src-master/.../config/hiveload.c:1646-1670` (dirty-vector recovery), `nt5src-master/.../config/cmindex.c:3151-3188` (base-37 `lh` hash).
- **2026 Comparison:** Win11 VReg uses layered deltas + `.LOG1`/`.LOG2`; Darwin `cfprefsd` uses atomic write+rename; Linux 6.12+/7.0 uses atomic FS/`dm-verity`.
- **Upgrade:** `kira_nt_hive_recover_and_verify()` replays raw NT `"DIRT"` 512 B dirty sectors atomically into a `kira_huge_alloc_tier()` buffer, enforces `allocated + freespace + 32 == hbin_size`, replaces fixed `visited[512]` with a tiered HugePage cycle set (no 4 MiB cap), and emits a 64 B `kira_nt_recovery_receipt_t` (`"KRGR"`, CRC32C, 0-float INT8 `anomaly_i8`).
- **Deductions (-14):** Legacy NT `.LOG` header remains XOR (-6), contiguous-buffer staging for multi-GiB hives (-4), full `lh`-vs-`nk` name cross-check deferred (-4).

### Lane 3 — `src/runtime/win32/kira_shimdb.c` (Score: 84/100)
- **Gold Archive:** `nt5src-master/.../public/internal/windows/inc/shimdb.h:108-120,284-308,2375,2436-2451` (`TAG_TAG=0x3801`, `TAG_INDEX_TAG=0x3802`, `TAG_INDEX_KEY=0x3803`, `TAG_INDEX_FLAGS=0x4016`), `nt5src-master/.../windows/appcompat/sdbapi/index.c:294-391,1059-1382` (`SdbMakeIndexKeyFromString`), `dbaccess.c:403` (32-bit `dwOffset + dwSize` wrap bug).
- **2026 Comparison:** Matches Win11 SDB v2 index tag IDs, Darwin AMFI typed keys, Android change IDs, and `truss` fail-closed policy gating.
- **Upgrade:** Fix `0x3801`/`0x3802` -> `0x3802`/`0x3803` and add `0x4016`/`UNIQUE_KEY`; implement dual-mode `PREFIX64`/`HASH64` lookup with full basename verification; wire `sdb_lsm_policy_gate_i8()` live onto every table span and candidate `TAG_EXE`. Zero heap, `< 1 KiB` stack, no 4 MiB cap.
- **Deductions (-16):** ASCII basenames only vs UTF-16LE `RtlUpcaseUnicodeString` (-6), `KTP3` receipt layout unchanged without version bump (-5), AVX2 INT8xINT8 bucket scan optional (-5).

### Lane 4 — `src/runtime/win32/kira_steam_compat.c` (Score: 86/100)
- **Gold Archive:** `MS-DOS-main/v2.0/source/EXEC.ASM:18-32,220-255` (double-NUL env block, device-exec refuse), `MS-DOS-main/v2.0/source/FCB.ASM:30-60`, `windows_nt_3_5_source_code-master/.../NTOS/RTL/ENVIRON.C:226-260`, `win2k-master/private/ntos/rtl/environ.c:351-389` (leading-`=` drive CWD vars, case-insensitive keys), `nt5src-master/.../base/win32/client/curdir.c:102-153`.
- **2026 Comparison:** Win11 long paths/MSIX isolation, Darwin `DYLD_*` stripping, Linux `openat2 RESOLVE_BENEATH`, Android Scoped Storage.
- **Upgrade:** `kira_steam_validate_env_block_l3()` validates double-NUL framing, rejects leading-`=` drive vars by default, performs ASCII case-insensitive duplicate rejection (1 KiB stack table promoting to 2 MiB HugePage above 64 entries, no 32 KiB / 4 MiB cap), blocks `LD_*`/`DYLD_*`/`COMSPEC`/`IFS`, and emits FNV-1a `proof_hash` + 0-float `env_risk_i8`.
- **Deductions (-14):** Transient arena allocation above 64 entries (-5), `WINEDLLOVERRIDES` grammar deferred to flag (-5), 7-bit ASCII only (-4).

### Lane 5 — `src/runtime/win32/kira_dxvk.c` (Score: 84/100)
- **Gold Archive:** `nt5src-master/.../drivers/video/ms/3dlabs/perm3/disp/dx/d3dbuff.c:30-68,600-670` (monotonic `dwSequenceID` queue + LRU), `dma.h:31-110`, `d3dsset.h:42-145` (compact offset-indexed state blocks), `d3dsset.c:45-58` (`dwHandle == 0` underflow bug), `win2k-master/private/ntos/inc/videoagp.h:21-70`.
- **2026 Comparison:** Win11 D3D12 PSO cache, Darwin Metal binary archives, Linux Mesa Fossilize single-file cache, Android ANGLE/Vk cache.
- **Upgrade:** Pointer-free offset-indexed state-block packer + sequence-stamped `kira_dxvk_cmd_ring_t` inside 2 MiB HugePage arena (up to 2 GiB, no 4 MiB cap), 32-lane AVX2 INT8xINT8 hotness scorer (bit-identical scalar C11 fallback) feeding 0-float LSM guard, and chained SHA-1 proof digest.
- **Deductions (-16):** Not yet wired to live `vkCreatePipelineCache` (-6), RFC 3174 SHA-1 vs BLAKE3/XXH3 (-5), single-producer ring (-5).

### Lane 6 — `src/runtime/win32/kira_gamemode.c` (Score: 86/100)
- **Gold Archive:** `windows_nt_3_5_source_code-master/.../NTOS/KE/THREDOBJ.C:432-483` (`< LOW_REALTIME_PRIORITY`), `PROCOBJ.C:139-148`, `win2k-master/private/ntos/ps/psinit.c:79`, `psquery.c:2658-2696` (`PspForegroundQuantum[3]`), `nt5src-master/.../base/ntos/po/thermal.c:208-230` (dwell hysteresis), `throttle.c:53-69,545-570`.
- **2026 Comparison:** Win11 EcoQoS/Game Mode, Darwin QoS classes, Linux 6.12+/7.0 `sched_ext`/cgroup v2 `cpu.weight`, Android 15-17 ADPF.
- **Upgrade:** Cache-line-sized `kira_gm_qos_step_l3()` (`<= 64 B` `_Static_assert`) unifying `IDLE`/`BACKGROUND_ECO`/`INTERACTIVE`/`FOREGROUND` QoS classes, `quantum_sep` `{0,1,2}` -> `{2,3,4} ms`, `dyn_boost <= 15`, thermal hysteresis (`92 C` trip, `87 C` clear, `2000 ms` dwell), and replayable FNV-1a `proof_digest`.
- **Deductions (-14):** Background sibling PID syscall adapter separate (-6), FNV-1a non-cryptographic (-5), no AVX2 batch scorer (-3).

### Lane 7 — `src/runtime/gpu/kira_vulkan_pipeline.c` (Score: 84/100)
- **Gold Archive:** `windows_nt_3_5_source_code-master/.../NTOS/INC/POOL.H:156-175`, `win2k-master/private/ntos/ex/pool.c:187-197,1460`, `nt5src-master/.../base/ntos/ex/pool.c:127-144` (`CHECK_POOL_HEADER` -> `BAD_POOL_HEADER`), `ntgdi/gre/pooltrk.cxx:71-83`, `fntcache.cxx:66,1182-1194`.
- **2026 Comparison:** Win11 `DXCache`, Metal 4 pipeline cache, Linux Vulkan GPL/cache control, Android Vulkan blob cache.
- **Upgrade:** 32-byte aligned `kira_vkpipe_blk_hdr_t` (`owner`, `block_sz`, `prev_sz`, `magic`, `pool_tag`) with 16 segregated free-lists inside 2 MiB HugePage slabs (no 4 MiB cap), O(1) owner release, fail-closed neighbor cross-check (replacing silent `live_bytes` clamp), and 0-float `kira_vkpipe_slab_health_i8()`.
- **Deductions (-16):** Public save/load still uses ephemeral root key (-10), 32 B/block overhead + external locking (-6).

### Lane 8 — `src/runtime/gpu/kira_vk_sync2.c` (Score: 84/100)
- **Gold Archive:** `windows_nt_3_5_source_code-master/.../NTOS/KE/WAIT.C:280-291,518-521,603-604`, `TIMEROBJ.C:131-134,245-260`, `win2k-master/private/ntos/inc/ke.h:225-232` (`KWAIT_BLOCK`), `waitsup.c:31-79,277-372` (`KiUnwaitThread`), `nt5src-master/.../base/ntos/ke/wait.c:549-560,699-714`, `eventobj.c:96,230-235,416-435`.
- **2026 Comparison:** Win11 `WaitOnAddress`/D3D12 multi-fence, Darwin `MTLSharedEvent`, Linux `drm_syncobj` timeline, Android `VkSemaphore`/AHB fence.
- **Upgrade:** `kira_vksync_wait_group_t` embedding circular `next_group_node` for `WAIT_ANY`/`WAIT_ALL`, 64-bucket hierarchical deadline wheel (`O(1)` amortized poll), atomic CAS terminal state ensuring at-most-once callback delivery, and optional SHA-256 transition digest hook.
- **Deductions (-16):** No kernel IRQL/priority-boost semantics (-2), lock-order sorting required on rollback (-2), fallback kernel blocking via `poll`/`/dev/ntsync` (-3), AVX2 not profitable for small groups (-5), wheel + race tests add complexity (-4).

### Lane 9 — `src/runtime/gpu/kira_vk_mem.c` (Score: 84/100)
- **Gold Archive:** `windows_nt_3_5_source_code-master/.../NTOS/MM/VADTREE.C:30-115`, `nt5src-master/.../base/ntos/mm/vadtree.c:44-155,583-665` (64 KiB `VAD_BITMAP_SPACE` hint), `ex/pool.c:93-99,127-144,318-326`, `pfnlist.c:1864-1903` (`MiRemoveZeroPage`), `zeropage.c:28-55`, `specpool.c:1-60`.
- **2026 Comparison:** Win11 WDDM 3.2 GPU VA, Darwin `MTLHeap`/`VM_FLAGS_SUPERPAGE`, Linux THP/MGLRU, Android 16 KiB DMA-BUF.
- **Upgrade:** Inline `kira_vkmem_check_neighbor_guards()` on `alloc`/`free`/`bucket_remove` hot paths (fail-closed `KIRA_VKMEM_ERR_CORRUPTED` before mutating lists) + 1-byte zero-overhead LP64 `bool zeroed` provenance bit + `kira_vkmem_block_is_zeroed()`.
- **Deductions (-16):** Linear bucket scan for fragmented `> 64 KiB` workloads (-7), whole-block zero granularity (-5), linear `res_advance_timeline` (-4).

### Lane 10 — `src/runtime/gpu/kira_shader_spirv.c` (Score: 88/100)
- **Gold Archive:** `nt5src-master/.../multimedia/directx/dxg/d3d8/shval/pshdrval.hpp:12-14,84-107`, `vshdrval.hpp:12-14,53-63`, `valbase.hpp:140-168`, `valbase.cpp:388-400` (unbounded heap linked list to avoid), `vshdrval.cpp:199-238,1739-1752` (mutable static `s_OpCount` to avoid), `psval10.cpp:1144-1161`, `win2k-master/private/ntos/rtl/range.h:214-226`, `ntuser/kernel/validate.c:52-99`, `windows_nt_3_5_source_code-master/.../USER/SERVER/VALIDATE.C:25-71`.
- **2026 Comparison:** Win11 signed DXIL containers, Darwin AIR/Metal compiler checks, Linux Mesa `nir_validate`/`spirv_to_nir`, Android SPIR-V conformance.
- **Upgrade:** Public canonical raw-stream SHA-256 `kira_spv_proof_t` fed during 2 MiB HugePage ring streaming, monotonic SPIR-V §2.4 `section_phase` enforcement, and zero-allocation bounded `OpFunction`/`OpLabel` ID resolution (64 KiB slice inside ring or 4 KiB stack fallback).
- **Deductions (-12):** Full `OpType*` checking, dominator-tree SSA value def-before-use, and cryptographic container signing remain future layers.

## Recommended Next Implementation Order

1. **P0 Correctness & Soundness:** `kira_shimdb.c` (`0x3802`/`0x3803`/`0x4016` + dual-mode `PREFIX64` + live `sdb_lsm_policy_gate_i8`) and `kira_shader_spirv.c` (raw-stream SHA-256 `kira_spv_proof_t` + §2.4 section order + `OpFunction`/`OpLabel` resolution).
2. **P1 Runtime Hardening:** `kira_gamemode.c` (thermal dwell hysteresis + EcoQoS tuple), `kira_vulkan_pipeline.c` (32 B slab block coalescer), `kira_vk_mem.c` (hot-path neighbor guards + `zeroed` bit), `kira_reg.c` (atomic `.LOG` `"DIRT"` recovery + HugePage `'ir'` cycle set).
3. **P2 Feature Parity:** `kira_pe.c` (unbounded delay-import + `PE32+` `dlattrRva` checks), `kira_steam_compat.c` (double-NUL env-block validator), `kira_vk_sync2.c` (`WAIT_ALL`/`WAIT_ANY` wait group + 64-bucket wheel), `kira_dxvk.c` (offset-indexed state-block packer + sequence-stamped ring).
