# Study 145: 2.4 GB Gold Archive & Modern Cross-OS Runtime Layer-3 Synthesis Q&A

- **Date:** 2026-12-14
- **Mode:** 100% Local-First Clean-Room Synthesis (10 Parallel Disjoint Subagents)
- **Baseline Repo:** `KiraOS` (`lane/head-2/runtime-btree-vault-hive-pty` @ `358e6ea`)
- **Primary Sources:** `/working_dir/gold_research/extracted/{MS-DOS-main.zip,windows_nt_3_5_source_code-master.zip,win2k-master.zip,nt5src-master.zip}` + 2026 Cross-OS (Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17) + `llm.asm` (`2 MiB` HugePage, `AVX2 INT8xINT8`, `0-float INT8 LSM guard`) + `truss` formal contracts
- **Invariants:** Pure ISO C11 (`-std=c11 -Wvla -Wall -Wextra -Werror`), **NO 4 MiB cap**, `2 MiB` `MADV_HUGEPAGE` arenas, `0 >= 64 KiB` stack frames, `0-float` hot paths, `0 B` `.bss`, zero wave/ticket jargon
- **10-Lane Current Mean Score:** **72.90 / 100** (Target Layer-3: **94–98 / 100**)

---

## Summary Scorecard

| # | Lane & Target Files | Primary Gold Archive Sources | Current Score | Layer-3 Target | Key Bottleneck / Upgrade |
|---|---|---|---|---|---|
| 1 | PE32+ & KnownDlls/CFG/XFG (`src/runtime/win32/kira_pe.{c,h}`) | `nt5src` `ntdll/{ldrapi.c,ldrsnap.c}`, `mm/mapview.c`; `win2k` `dll/{ldrapi.c,ldrsnap.c}` | 67/100 | 98/100 | Remove `64 MiB` cap via `mmap` + `2 MiB` HugePage; add `DIR_LOAD_CONFIG (10)` CFG/XFG, `DIR_BOUND_IMPORT (11)`, `DIR_IAT (12)`, `W^X` + `mseal()` |
| 2 | Registry Hive & Bin Cache (`src/runtime/win32/kira_reg.{c,h}`) | `NT 3.5` & `nt5src` `config/{hivemap.c,cmchek.c,hivesync.c}` | 74/100 | 94/100 | Replace 4 KiB/64-cell ceiling & bit-by-bit CRC32C with `2 MiB` HugePage `kira_hive_v2_t`, per-bin CRC32C, slicing-by-8/`SSE4.2`, FNV-1a/XXH32 index |
| 3 | ShimDB & AppCompat INT8 (`src/runtime/win32/kira_shimdb.{c,h}`) | `MS-DOS` `GETSET.ASM`, `GETVER.ASM`; `win2k` `ldrwx86.c`; `nt5src` `sdbapi/*`, `apphelp/match.c` | 68/100 | 92/100 | PE attribute/hash pinning (`<= 64 B`), sorted 64-bit `(fnv1a<<32)\|crc32c` index, unbounded blob lookup, `0-float` `int8_t` risk scorer |
| 4 | DXVK & SPIR-V Streaming (`kira_dxvk.c`, `kira_shader_spirv.c`) | `nt5src` `d3d8/{vvm.cpp,pshader.cpp,d3dbase.cpp,devstate.cpp,stateset.cpp}`; `win2k` `validate.c` | 71/100 | 94/100 | `2 MiB` sliding staging ring + incremental SHA-1; lift `4 MiB` `KIRA_SPV_MAX_BOUND` to `uint32_t`, callback visitor (`~9 KiB` struct) |
| 5 | GPU Sync2 & Pipeline Cache (`kira_vulkan_pipeline.c`, `kira_vk_sync2.c`) | `NT 3.5` & `nt5src` `ke/{wait.c,eventobj.c,waitsup.c}`, `ex/mutant.c` | 68/100 | — | Move **`65,552 B >= 64 KiB`** `kira_vksync_graph_t` to `2 MiB` HugePage arena; full `sha256[32]`/`hmac_sha256[32]`, poison status, waiter ring |
| 6 | Vulkan Suballocator & Folios (`kira_vk_mem.c`, `kira_hugepage.h`) | `NT 3.5` & `nt5src` `mm/{allocpag.c,mi.h}`, `ex/pool.c` | 66/100 | 95/100 | mTHP tiers (`64 KiB`/`512 KiB`/`2 MiB`) + `MADV_COLLAPSE`; 32 power-of-two buckets + `uint32_t` bitmap, `0-float` Q16.16 stats |
| 7 | Cross-OS Syscall & Fault Bridge (`kira_abins.c`, `kira_fault_bridge.c`) | `MS-DOS` `MSDOS.ASM`, `DISPATCH.ASM`; `NT 3.5` & `nt5src` `trap.asm`, `exceptn.c`, `PSCTX.C` | 74/100 | 94/100 | External segment/unwind arenas (no 64-entry cap); continuable `SYSCALL_USER_DISPATCH` `SIGSYS`; `0-float` INT8 anomaly scorers |
| 8 | Darwin Mach-O, Dyld4 & Metal-VK (`apple/{kira_macho,kira_dyld4_fixups,kira_metal_vk}.c`) | `nt5src` & `win2k` `rtl/ldrreloc.c`, `ps/psquery.c` | 74/100 | 96/100 | Replace `~108 KiB` struct with `~512 B` index + `16 KiB` `pread`; lift `4096` page cap & `1 MiB` Metal4 cache cap; `W^X` + `arm64e` PAC |
| 9 | Android 16 KiB ART & BinderBox (`android/{kira_android_art,kira_binderbox,kira_art16_gate}.c`) | `NT 3.5` & `nt5src` `mm/vadtree.c`, `lpc/{lpcp.h,lpcconn.c,lpcsend.c,lpcrecv.c}` | 89/100 | — | Cross-segment `16 KiB` overlap & `p_align` congruence; lift `1 MiB` parcel/inspect caps via `2 MiB` HugePage + `F_SEAL_*` `memfd` |
| 10 | Sandbox, Landlock v6/v8 & `io_uring` (`kira_run.c`, `kira_landlock.c`, `kira_uring_netpipe.c`, `kira_cros_mvm.c`) | `nt5src` `se/accessck.c`, `io/iomgr/{parse.c,create.c,complete.c,cancelapi.c,ioverifier.c}`; `win2k` `accessck.c` | 78/100 | 94/100 | Break **`70,960 B >= 64 KiB`** stack chain via `2 MiB` HugePage ruleset; `IORING_REGISTER_RING_FDS`, `LANDLOCK_RESTRICT_SELF_TSYNC`, INT8 seccomp scorer |

---

## Detailed Findings & Layer-3 Designs (Q1–Q10)

### Q1. PE32+ Loader, KnownDlls, CFG/XFG & `W^X` Sealing (`src/runtime/win32/kira_pe.{c,h}`)
- **Gold Archive Grounding:**
  - `nt5src-master.zip`: `base/ntdll/ldrapi.c` (L98–342, L1373, L1495), `base/ntdll/ldrsnap.c` (L1835–1985; `LdrpCheckForKnownDll` L4893; `LdrpCreateDllSection` L3326; `LdrpSetProtection` L5134; `LdrpSnapIAT` L3511), `base/ntos/mm/mapview.c` (`MEM_LARGE_PAGES` L1538–1693).
  - `win2k-master.zip`: `private/ntos/dll/{ldrapi.c,ldrsnap.c}`, `private/ntos/mm/mapview.c`.
- **Cross-OS Comparison (2026):** Windows 11 couples `LdrpSnapIAT` with Control Flow Guard (CFG), eXtended Flow Guard (XFG) type-hash checks, and `MEM_LARGE_PAGES` section backing; Linux 6.12+/7.0 provides `mseal()` for immutable `RO`/`RX` mappings; Darwin/XNU enforces strict `W^X` and signed `__LINKEDIT` constraints.
- **Layer-3 C11 Upgrade (67/100 -> 98/100):**
  - Remove `KIRA_PE_MAX_FILE_SIZE = 64 MiB` (`kira_pe.h:99`, `kira_pe.c:1205`) via read-only `mmap` backed by `kira_huge_advise_region` (`2 MiB` `MADV_HUGEPAGE`).
  - Parse `DIR_LOAD_CONFIG (10)` (Win11 `GuardFlags`, `GuardCFFunctionTable`, `GuardXFGCheckFunctionPointer`), `DIR_BOUND_IMPORT (11)`, and `DIR_IAT (12)` isolation.
  - Introduce KnownDlls pre-resolved bitmask and `kira_pe_map_plan_t` (`~3.1 KiB`, total stack `< 12 KiB`) enforcing strict `W^X` page transitions and `mseal()` sealing.

### Q2. Registry Hive & `2 MiB` HugePage Bin Cache (`src/runtime/win32/kira_reg.{c,h}`)
- **Gold Archive Grounding:**
  - `windows_nt_3_5_source_code-master.zip`: `NTOS/CONFIG/{HIVEMAP.C,CMCHEK.C,HIVESYNC.C}`.
  - `nt5src-master.zip`: `base/ntos/config/{hivemap.c,cmchek.c,hivesync.c}` (`HBLOCK_SIZE` 4 KiB, `HBIN`/`HCELL` layout, `CmDoSelfHeal`, `CM_BIG_DATA`, iterative `CheckStack` verification).
- **Cross-OS Comparison (2026):** NT Config Manager separates `HBLOCK` (4 KiB dirty-bit granularity) from `HBIN` containers and uses iterative `CheckStack` to prevent kernel stack overflow on deep key trees, paralleling Darwin `launchd`/CFPreferences binary plist mmap caches and Linux `dcache`/EROFS hash-verified metadata blocks.
- **Layer-3 C11 Upgrade (74/100 -> 94/100):**
  - Replace the inline 4 KiB / 64-cell ceiling (`kira_hive_kv_t`) and bit-by-bit CRC32C loop with `kira_hive_v2_t` (`~128 B` handle) managing `2 MiB` `MADV_HUGEPAGE` bins via `kira_huge_alloc`.
  - Add per-bin `bin_crc32c` + `dir_crc32c` integrity headers, slicing-by-8 / `__SSE4_2__` hardware CRC32C, iterative `kira_hive_verify()` (zero recursion), and an O(1) FNV-1a/XXH32 hash index.

### Q3. ShimDB & `0-Float` AppCompat INT8 Risk Scorer (`src/runtime/win32/kira_shimdb.{c,h}`)
- **Gold Archive Grounding:**
  - `MS-DOS-main.zip`: `v4.0/src/DOS/GETSET.ASM` (L72–114 `Fake_Count`), `MAPPER/GETVER.ASM`.
  - `win2k-master.zip`: `private/ntos/dll/ldrwx86.c`, `private/ntos/rtl/version.c`.
  - `nt5src-master.zip`: `windows/appcompat/sdbapi/{sdbp.h,attributes.c,index.c,hash.c}`, `windows/appcompat/apphelp/match.c`.
- **Cross-OS Comparison (2026):** Evolves MS-DOS `SETVER` `Fake_Count` and NT `sdbapi` tag-indexed attribute matching into modern `dyld`/AppCompat manifest-pinned compatibility layers with `llm.asm`-style deterministic INT8 risk scoring.
- **Layer-3 C11 Upgrade (68/100 -> 92/100):**
  - Add PE attribute/hash pinning (`kira_shim_pe_attr_t <= 64 B`) and a sorted 64-bit `(fnv1a << 32) | crc32c` index (`O(log N)` lookup).
  - Replace bounded blob reads with unbounded `kira_shimdb_lookup_blob`, structured `kira_shim_ver_lie_t` (`16 B` + `fake_query_budget` + `\sys32x86` flags), and a `0-float` `int8_t kira_shimdb_risk_score_i8()` (`[0, 127]`, fail-closed `127`).

### Q4. DXVK State Caching & SPIR-V Streaming Validator (`src/runtime/win32/kira_dxvk.c`, `src/runtime/gpu/kira_shader_spirv.c`)
- **Gold Archive Grounding:**
  - `nt5src-master.zip`: `multimedia/directx/dxg/d3d8/{tnl/vvm.cpp,fe/pshader.cpp,fe/d3dbase.cpp,fe/devstate.cpp,fe/stateset.cpp}`.
  - `win2k-master.zip`: `private/ntos/w32/ntuser/kernel/validate.c` (`HANDLEF_DESTROY`).
- **Cross-OS Comparison (2026):** Mirrors D3D8 `stateset` canonical dirty-state tracking and `ntuser` generation-tagged handle validation (`HANDLEF_DESTROY`), updated for Vulkan PSO keys and Android/Linux streaming SPIR-V verification.
- **Layer-3 C11 Upgrade (71/100 -> 94/100):**
  - Replace `kira_dxvk.c:618` `64 MiB` whole-file slurp with a `2 MiB` sliding staging ring + incremental SHA-1, order-independent `kira_dxvk_pso_key_t`, and generation-tagged state handles.
  - In `kira_shader_spirv.h:90`, lift `KIRA_SPV_MAX_BOUND (4u * 1024u * 1024u)` to full `uint32_t`, replace `decorations[256]` overflow with `kira_spv_visitor_fn` + summary counters (`~9 KiB` struct), validate `OpExtension`/`OpMemoryModel`/`OpExecutionModeId`/`OpSpecConstant`, and stream via `2 MiB` HugePage `kira_spv_parse_fd()`.

### Q5. GPU Sync2 Timeline & Vulkan Pipeline Cache (`src/runtime/gpu/kira_vulkan_pipeline.c`, `src/runtime/gpu/kira_vk_sync2.c`)
- **Gold Archive Grounding:**
  - `windows_nt_3_5_source_code-master.zip`: `NTOS/KE/{WAIT.C,EVENTOBJ.C,WAITSUP.C}`, `NTOS/EX/MUTANT.C`.
  - `nt5src-master.zip`: `base/ntos/ke/{wait.c,eventobj.c,mutntobj.c,waitsup.c}`, `base/ntos/ex/mutant.c`.
- **Cross-OS Comparison (2026):** Maps NT `KWAIT_BLOCK` intrusive waiter rings and `Mutant->Abandoned` poison propagation onto Vulkan `VK_KHR_synchronization2` timeline semaphores and Wayland `wp_linux_drm_syncobj_v1`.
- **Layer-3 C11 Upgrade (68/100 -> target >= 94/100):**
  - Eliminate the **`65,552 B >= 64 KiB`** stack-allocated `kira_vksync_graph_t` by moving it into a `kira_huge_alloc`-backed `kira_vksync_graph_arena_t` (`<= 64 B` handle).
  - Add `materialized_value` (`WAIT_AVAIL`), `poison_status`, intrusive `KWAIT_BLOCK` waiter ring + deadline/callback, split barriers, and `schedule_sha256[32]`.
  - In `kira_vulkan_pipeline.c`, replace 64-bit SHA-256 truncation and FNV-1a helpers with full 256-bit `key_sha256[32]` / `hmac_sha256[32]` and a `2 MiB` HugePage slab store (stripping `RFC-W13 T3-W13-B` jargon at `kira_vk_sync2.h:206`).

### Q6. Vulkan Suballocator & `2 MiB` Folio Arenas (`src/runtime/gpu/kira_vk_mem.c`, `include/kira_hugepage.h`)
- **Gold Archive Grounding:**
  - `windows_nt_3_5_source_code-master.zip`: `NTOS/MM/{ALLOCPAG.C,MI.H}`, `NTOS/EX/POOL.C`.
  - `nt5src-master.zip`: `base/ntos/mm/{allocpag.c,mi.h}`, `base/ntos/ex/pool.c` (`MI_MAX_FREE_LIST_HEADS`, per-CPU lookaside lists).
- **Cross-OS Comparison (2026):** Combines NT `MI_MAX_FREE_LIST_HEADS` segregated free lists and lookaside caches with Linux 6.12+/7.0 multi-size THP (`64 KiB`, `512 KiB`, `2 MiB`) + `MADV_COLLAPSE` and `llm.asm` `0-float` fixed-point telemetry.
- **Layer-3 C11 Upgrade (66/100 -> 95/100):**
  - Add mTHP order tiers (`64 KiB`, `512 KiB`, `2 MiB`), `MADV_DONTNEED`/`MADV_COLLAPSE`, and `truss` invariants to `kira_hugepage.h`.
  - In `kira_vk_mem.{c,h}`, replace `O(N)` list scans with 32 power-of-two free buckets + `uint32_t` bitmap + O(1) `alloc_id` hash table, chain multi-`2 MiB` metadata arenas, add a `<= 64 KiB` integer buddy/slab fast path, and replace `double` stats (`kira_vk_mem.h:89-90`) with `0-float` Q16.16/basis-points.

### Q7. Cross-OS Syscall & Fault Bridge (`src/runtime/abi/kira_abins.c`, `src/runtime/abi/kira_fault_bridge.c`)
- **Gold Archive Grounding:**
  - `MS-DOS-main.zip`: `v1.25/MSDOS.ASM`, `v4.0/DISPATCH.ASM`.
  - `windows_nt_3_5_source_code-master.zip`: `NTOS/KE/I386/{TRAP.ASM,EXCEPTN.C}`, `NTOS/PS/PSCTX.C`.
  - `nt5src-master.zip`: `base/ntos/ke/amd64/{trap.asm,exceptn.c}`.
- **Cross-OS Comparison (2026):** Bridges NT `KiDispatchException` user-stack/alignment probing and MS-DOS `DISPATCH.ASM` vectoring with Linux `PR_SET_SYSCALL_USER_DISPATCH` (`SIGSYS`) and Darwin `exc_server` / `.eh_frame` / `.pdata` unwinding.
- **Layer-3 C11 Upgrade (74/100 -> 94/100):**
  - Add caller-owned external segment/unwind tables (`ext_libs` / `kira_fb_arena_view_t`) removing 64-entry caps with no `4 MiB` limit.
  - Wire `SYSCALL_USER_DISPATCH` exclusion bounds + continuable `SIGSYS` (`KIRA_FB_SYS_USER_DISPATCH`) in `kira_fb_map_posix_signal` (currently terminates on `SIGSYS` at `L376-380`).
  - Add `KiDispatchException` user-stack/alignment probe (`kira_fb_prepare_user_dispatch`) and `0-float` INT8 anomaly scorers (`kira_abins_score_open_anomaly_i8`, `kira_fb_score_unwind_anomaly_i8`).

### Q8. Darwin Mach-O, Dyld4 Chained Fixups & Metal-VK (`src/runtime/apple/{kira_macho.c,kira_dyld4_fixups.c,kira_metal_vk.c}`)
- **Gold Archive Grounding:**
  - `nt5src-master.zip`: `base/ntos/rtl/ldrreloc.c`, `base/ntos/ps/psquery.c`.
  - `win2k-master.zip`: `private/ntos/rtl/ldrreloc.c`, `private/ntos/ps/psquery.c`.
- **Cross-OS Comparison (2026):** Adapts NT base-relocation page-walking (`LdrRelocateImageWithBias`) and process query safeguards to Apple `dyld4` chained fixups, `arm64e` PAC pointer signing, and Metal 4 argument/BDA residency buffers.
- **Layer-3 C11 Upgrade (74/100 -> 96/100):**
  - Replace `~108 KiB` `kira_macho_image_t` with `~512 B` `kira_macho_fat_index_t` + `<= 8 KiB` single-slice view + `16 KiB` `pread` streaming (eliminating `64 MiB` full-file `malloc`); prove `__LINKEDIT` containment + fail-closed `W^X` (`kira_macho_verify_truss_wx`).
  - Lift `KIRA_DYLD4_MAX_PAGES (4096U)` via chunked page windows + `RO_CONST` seal + `arm64e` PAC tuple digest.
  - Remove the `1 MiB` `KIRA_W47_METAL4_CACHE_MAX_BYTES` cap & `W47` jargon in `kira_metal_vk.{h,c}` and add Tier-2 nested `MTLBuffer` BDA residency validation.

### Q9. Android 16 KiB ART & BinderBox IPC (`src/runtime/android/{kira_android_art.c,kira_binderbox.c,kira_art16_gate.c}`)
- **Gold Archive Grounding:**
  - `nt5src-master.zip`: `base/ntos/mm/vadtree.c`, `base/ntos/lpc/{lpcp.h,lpcinit.c,lpcqueue.c,lpcconn.c,lpcsend.c,lpcrecv.c,amd64/lpcmove.asm}`.
  - `windows_nt_3_5_source_code-master.zip`: `NTOS/MM/VADTREE.C`, `NTOS/LPC/{LPCP.H,LPCCONN.C}`.
- **Cross-OS Comparison (2026):** Combines NT VAD non-overlapping address range invariants and LPC bounded section/port handoffs with Android 15–17 `16 KiB` ELF page alignment, `F_SEAL_*` `memfd` Binder parcels, and OAT/ART executable offset alignment.
- **Layer-3 C11 Upgrade (89/100 -> target >= 96/100):**
  - Add cross-segment `16 KiB` page overlap & full `p_align` congruence to `kira_art16_gate.c` and deduplicate `kira_binderbox.c` ELF64/ZIP checks.
  - Lift `1 MiB` `KIRA_BBOX_MAX_PARCEL_BYTES` & `KIRA_ART_MAX_FILE_INSPECT_BYTES` caps via `2 MiB` `kira_huge_alloc` + non-mutating sorted `kira_bbox_view_table_t` (`~2 KiB`) + `F_SEAL_*` `memfd` tracking; enforce OAT `executable_offset % 16384 == 0`.

### Q10. Universal Sandbox, Landlock ABI v6/v8 & `io_uring` (`src/runtime/core/{kira_run.c,kira_landlock.c}`, `src/runtime/io/kira_uring_netpipe.c`, `src/runtime/vm/kira_cros_mvm.c`)
- **Gold Archive Grounding:**
  - `nt5src-master.zip`: `base/ntos/se/accessck.c`, `base/ntos/io/iomgr/{parse.c,create.c,complete.c,cancelapi.c,ioverifier.c,iomgr.h}`.
  - `win2k-master.zip`: `private/ntos/se/accessck.c`.
- **Cross-OS Comparison (2026):** Maps NT `SeAccessCheck` & I/O Manager IRP cancellation/verification onto Linux 6.12+/7.0 Landlock ABI v6/v8 (`LANDLOCK_RESTRICT_SELF_TSYNC`), `IORING_REGISTER_RING_FDS`, and `llm.asm` INT8 seccomp anomaly scoring.
- **Layer-3 C11 Upgrade (78/100 -> 94/100):**
  - Break the **`70,960 B` (`> 64 KiB`)** `kira_run.c` (`32,832 B`) + `kira_landlock.c` (`38,128 B`) stack chain via caller-owned `2 MiB` HugePage `kira_ll_ruleset_init_at()` (`< 4 KiB` frames).
  - Fix `kira_unp_select_backend()` to validate flags/`landlock_abi` before mutating `*ctx`.
  - Wire `IORING_REGISTER_RING_FDS` + `LANDLOCK_RESTRICT_SELF_TSYNC` + `kira_seccomp_syscall_anomaly_score_i8()` into `kira_run.c`/`kira_cros_mvm.c`, and strip `RUN-W3-1/W4-1/W5-1` jargon at `kira_run.c:2181`.
