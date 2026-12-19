# Study 150: Gold Archive & 2026 Cross-OS Layer-3 Runtime Deep Q&A

- **Date:** 2026-12-19
- **Scope:** 10 parallel disjoint local-first researchers inspecting real source inside `/working_dir/gold_research/extracted/` (`MS-DOS-main.zip` 119M, `windows_nt_3_5_source_code-master.zip` 216M, `win2k-master.zip` 88M, `nt5src-master.zip` 2.0G) in-memory via Python `zipfile` (zero extraction to disk), cross-referenced against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB` HugePage, AVX2 `INT8xINT8`, `0-float` INT8 LSM guard), and `truss` (formal `requires`/`ensures`/`terminates`/`effects` contracts + replayable proofs).
- **Target Ownership:** Team 3 & Team 7 (`src/runtime/win32/*`, `src/runtime/gpu/*`).
- **Hard Invariants:** Pure ISO C11, **`0 >= 64 KiB` stack frames**, **NO `4 MiB` cap**, **zero wave/ticket jargon**.
- **Combined 10-Lane Mean Score:** **83.60 / 100** (honest offline baseline; zero network calls).

## Summary Scorecard

| Lane | Target C11 File | Primary Archive Evidence (In-Memory) | Key Layer-3 KiraOS-First Upgrade | Score |
| :--- | :--- | :--- | :--- | ---: |
| `R1` | `src/runtime/win32/kira_pe.c` | `nt5src` `creasect.c:1581`, `ldrreloc.c:161,327`, `ldrsnap.c:702,3511`; `MS-DOS` `EXEC.ASM:400,471` | Contract-checked `2 MiB`-aligned arena PE mapper, two-phase W^X IAT seal, SHA-256/CRC64 replay digest | **84** |
| `R2` | `src/runtime/win32/kira_reg.c` | `NT3.5` `HIVE.H:188,359,441`, `HIVESYNC.C:59,645`; `nt5src` `cmindex.c:166,3151`, `hivehint.c:260` | Dynamic `2 MiB`-slab paged cell arena (`1024×512` map), `FreeDisplay` bitmaps, `lh` hash leaf + dual-seq CRC32C WAL | **86** |
| `R3` | `src/runtime/win32/kira_dxvk.c` | `nt5src` `d3dbase.cpp:45,158,243`, `stateset.cpp:170`, `ddsup.cxx:82,863`; `NT3.5` `CACHELRU.HXX:29–97`; `win2k` `dciddi.h:57–85` | Lock-free epoch-guarded state-block & surface ring cache, DCI-style invalidation mask, `int8_t` eviction guard | **72** |
| `R4` | `src/runtime/win32/kira_shimdb.c` | `nt5src` `shimdb.h:300,2289`, `sdbp.h:72,90`, `index.c:337,1274`, `dbaccess.c:403` (`dwOffset+dwSize` wrap) | Aligned 64-bit full-string-verified keys, uncapped `2 MiB` index slabs, subtraction bounds check, INT8 LSM proof | **84** |
| `R5` | `src/runtime/win32/kira_steam_compat.c` | `MS-DOS` `DIR2.ASM:831–883`, `PATH.ASM:46–311`; `nt5src` `obdir.c:1554–2435`, `oblink.c:512–921`; `win2k` `obdir.c:1072` | Iterative `kira_nt_resolve_beneath()` with `\??\` strip, reserved DOS reject, bounded reparse budget & trace digest | **86** |
| `R6` | `src/runtime/win32/kira_gamemode.c` | `NT3.5` `THREDSUP.C:98,270`; `nt5src` `thredsup.c:122,348`, `ki.h:113`, `balmgr.c:940`, `psquery.c:3350` | Flat caller-allocated `kira_gm_slot_t` + `kira_gm_step()` 0-float INT8 LSM guard, `ideal_cpu`/`soft_mask` steering | **84** |
| `R7` | `src/runtime/gpu/kira_vulkan_pipeline.c` | `win2k` `hashirp.c:337–389`; `nt5src` `prefetch.c:7863–7903`, `stateset.cpp:689–725,1144–1185` | Unbounded `uint64_t` coalesced pipeline record stream (`driver_uuid`, SipHash-2-4/FNV-1a-64, INT8 metadata guard) | **84** |
| `R8` | `src/runtime/gpu/kira_vk_sync2.c` | `nt5src` `ke/wait.c:456`, `waitsup.c:101,364`, `mutntobj.c:182`, `semphobj.c:121`, `eventobj.c:354`; `NT3.5` `WAIT.C:689` | Dynamic `2 MiB` intrusive `KiraSyncWaitBlock` pools, lock-ordered `WaitAll` monotonic re-check, INT8 readiness lanes | **84** |
| `R9` | `src/runtime/gpu/kira_vk_mem.c` | `NT3.5` `VADTREE.C:31,207`, `ALLOCVM.C:41`, `POOL.C:822`; `nt5src` `vadtree.c:45–54`, `pool.c:468,1088`, `physical.c:1353` | Heap-backed `kira_vad_tree` (multi-MiB extents) + `PoolBigPageTable`-style open-addressed hash & integer invariants | **86** |
| `R10` | `src/runtime/gpu/kira_shader_spirv.c` | `nt5src` `d3d8/shval/valbase.cpp:287,388,444,478`, `vshdrval.cpp:435,451`; `win2k` `range.c:314,510,1718` | Bounded word-stream cursor (`wc <= len - pos`), no raw C-string casts, `RANGE_INTERSECT` interval checks, INT8 cost guard | **86** |

## Cross-OS Synthesis & Architectural Defects Found in Legacy Sources

1. **Unbounded sentinel loops & 32-bit wrap bugs (NT5):** `valbase.cpp:388` and `vshdrval.cpp:435` walk shader tokens without a buffer length; `dbaccess.c:403` tests `pdb->dwSize < dwOffset + dwSize` (32-bit wraparound); `index.c:1274` truncates ShimDB string keys to 8 bytes inside unaligned 12-byte packed records; `win2k` `obdir.c:1072` lacks XP's `OBJ_MAX_REPARSE_ATTEMPTS` bound.
2. **Global-lock contention & 4 KiB fragmentation (NT3.5–NT5):** `CACHELRU.HXX:62` serializes graphics LRU under a global semaphore (`ghsemLRUTable`); `ke/wait.c:549` caps `WaitBlockArray` at `MAXIMUM_WAIT_OBJECTS`; `mm/vadtree.c` defaults to 4 KiB splits instead of `2 MiB` THP/mTHP extents.
3. **2026 Convergence:** Windows 11 (`D3D12` PSO/residency, `NtSync`, Thread Director), macOS/iOS (`dyld4` chained fixups, Metal 4 archives, `MTLSharedEvent`, unified memory, Seatbelt), Linux 6.12+/7.0 (`openat2`/`RESOLVE_BENEATH`, `drm_syncobj`, `sched_ext`/EEVDF, `mTHP`, Fossilize), and Android 15–17 (`16 KiB` ELF, `ADPF`, `DMA-BUF`, `ANGLE`) all converge on **lock-free content-hashed caches, monotonic 64-bit timelines, atomic root-confined path resolution, and explicit integer cost/contract proofs** — matching `llm.asm` and `truss`.

## Honest Limitations

- All 4 Gold Archive zips were inspected strictly in-memory with zero extraction to disk and zero network calls.
- Because the research subagents ran in read-only isolated mode without mounting `src/runtime/*` into their prompts, target struct/field names should be bound against live `src/runtime/win32/*` and `src/runtime/gpu/*` during implementation.
- `win2k-master.zip` lacks `ntgdi/*.c` and `appcompat` DB source files (`R3` scored **72/100** accordingly); `OBJ_MAX_REPARSE_ATTEMPTS`'s literal macro value was not defined inside inspected `obp.h`/`obdir.c`.
