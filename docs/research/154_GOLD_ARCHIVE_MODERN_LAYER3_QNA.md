# Study 154: Gold Archive & 2026 Cross-OS Layer-3 Runtime Research Q&A

**Date:** 2026-12-23  
**Scope:** Team 3 & Team 7 (`src/runtime/*`) — 10 parallel disjoint researchers inspecting `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip` via in-memory Python `zipfile` (zero extraction to disk).  
**Baselines Compared:** 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB` HugePage, AVX2 INT8×INT8, 0-float INT8 guard), and `truss` (formal `requires`/`ensures`/`terminates`/`effects` contracts + replayable proofs).  
**Constraints:** Pure ISO C11, `0 >= 64 KiB` stack frames, **no `4 MiB` cap**, zero wave/ticket jargon, 100% local-first.  
**10-Lane Mean Score:** **`81.90/100`** (`819 / 10`).

---

## 1. Scoreboard Summary

| Lane | Target Module(s) | Gold Archive Reference | Layer-3 KiraOS-First ISO C11 Upgrade | Score |
| :--- | :--- | :--- | :--- | :---: |
| **1. ShimDB** | `src/runtime/win32/kira_shimdb.c` | `nt5src-master`: `shimdb.h`, `dbaccess.c`, `findtag.c`, `index.c`, `apphelp/match.c` | Stack-flat (`<2 KiB`) negated-predicate & include/exclude evaluator (`TAG_MATCH_LOGIC_NOT`/`TAG_INEXCLUDE`) emitting `kira_shim_truss_proof_t` | **87/100** |
| **2. Vulkan Sync2** | `src/runtime/gpu/kira_vk_sync2.c`, `kira_vulkan_pipeline.c` | `nt5src-master`: `ke/wait.c`, `ke/semphobj.c`, `ke/eventobj.c` | 2 MiB HugePage growable barrier arena, per-queue atomic masks, 0-float INT8 cost guard, contract digest ring | **86/100** |
| **3. PE Loader** | `src/runtime/win32/kira_pe.c` | `NT 3.5`: `MAPVIEW.C`, `LDRSNAP.C`; `nt5src`: `mapview.c`, `ldrsnap.c` | Stream-mapped arbitrary-size PE files, 2 MiB alignment, post-reloc/IAT W^X freeze + `mseal` hook, per-section CRC proof record | **84/100** |
| **4. GameMode** | `src/runtime/win32/kira_gamemode.c` | `NT 3.5`/`nt5src`: `ke/waitsup.c`, `balmgr.c`, `thredsup.c` | `kira_gm_apply_affinity_boost_l3()` intersecting `IdealProcessor ∩ SoftAffinity ∩ idle-SMT` with bounded starvation-boost recovery & replay ledger | **84/100** |
| **5. Android Binder/ART** | `src/runtime/android/kira_binderbox.c`, `kira_android_art.c` | `nt5src-master`: `lpc/lpcconn.c`, `lpcpriv.c`, `ob/obref.c`, `obhandle.c`, `obse.c` | 2 MiB HugePage 16 KiB-strided arenas gated by `(sid_hash, granted_mask, gen_epoch)` handle checks, INT8 guard, replayable logs | **84/100** |
| **6. DXVK Graphics** | `src/runtime/win32/kira_dxvk.c` | `nt5src-master`: `d3d/dx6/d3dim/dp2hal.cpp`, `ntgdi/gre/surfobj.hxx`, `d3d8/fw/surface.cpp` | Chained 2 MiB HugePage command/surface arena, 64 B-aligned records, explicit pre/post state masks, replay hash | **82/100** |
| **7. Vulkan Mem / SPIR-V** | `src/runtime/gpu/kira_vk_mem.c`, `kira_shader_spirv.c` | `NT 3.5`/`nt5src`: `mm/allocpag.c`, `mm/vadtree.c` | Unbounded 2 MiB segregated extent pool, VPN-keyed iterative range tree, alloc-site tags, heap-backed SPIR-V INT8 validator | **82/100** |
| **8. NT Registry Hive** | `src/runtime/win32/kira_reg.c` | `win2k`: `hivebin.c`, `hivesum.c`; `nt5src`: `hivecell.c`, `hivesync.c`, `cmindex.c` | Expandable 2 MiB-aligned arena, dual-sequence+XOR header, append-only `RWF_ATOMIC` log, `CM_KEY_HASH_LEAF` indexing, mutation replay log | **78/100** |
| **9. DOS / Steam Compat** | `src/runtime/win32/kira_steam_compat.c` | `MS-DOS`: `EXEC.ASM`, `PATH.ASM`; `nt5src`: `mvdm/dos/command/cmdenv.c`, `cmdexec.c` | Dynamic `kira_env_block` with checked `size_t` math, double-NUL check, optional 2 MiB slab + INT8 policy guard, hash-chained launch proof | **78/100** |
| **10. Apple dyld4 / Seccomp** | `src/runtime/apple/kira_dyld4_fixups.c`, `src/runtime/core/kira_seccomp.c` | `MS-DOS`: `EXEC.ASM`; `nt5src`: `se/token.c`, `accessck.c`, `ps/security.c`, `psjob.c` | 2 MiB HugePage arena carrying dual-pass `RestrictedSids` intersection, monotonic thread-synced seal (`LANDLOCK_RESTRICT_SELF_TSYNC`), fixup/syscall contract digests | **74/100** |

---

## 2. Detailed Lane Syntheses

### 2.1 ShimDB (`kira_shimdb.c` — 87/100)
- **Archive**: `nt5src-master/Source/XPSP1/NT/public/internal/windows/inc/shimdb.h` defines `'sdbf'` v2 TLV tags (`TAG_MATCH_LOGIC_NOT` `0x1003`, `TAG_INEXCLUDE` `0x7003`, `TAG_FLAG_MASK_{KERNEL,USER,SHELL}`, `TAG_INDEX_BITS` `0x9801`). `windows/appcompat/sdbapi/{dbaccess,findtag,index}.c` walk mmapped TLVs with `SdbpBinarySearchFirst` over colliding 64-bit keys from `SdbMakeIndexKeyFromString` (8-char uppercase prefix); `apphelp/match.c` checks `TAG_SXS_MANIFEST`.
- **2026 Delta**: Win11 SDB uses signed `cloudsdb/apppatch.sdb` via `PcaSvc` (no per-rule replay proof); macOS LWCR enforces signed `self/parent/responsible` predicates in AMFI; Android PlatformCompat gates toggleable integer change IDs by `targetSdkVersion`.
- **Upgrade**: Stack-flat (`<2 KiB`), 0-float INT8, 2 MiB HugePage-backed negated-predicate and include/exclude evaluator emitting `TAG_MATCH_LOGIC_NOT`/`TAG_INEXCLUDE` bitmasks into `kira_shim_truss_proof_t`.

### 2.2 Vulkan Sync2 & Pipeline (`kira_vk_sync2.c`, `kira_vulkan_pipeline.c` — 86/100)
- **Archive**: `nt5src-master/Source/XPSP1/NT/base/ntos/ke/{wait,semphobj,eventobj}.c` serialize `KeWaitForMultipleObjects`, `KeReleaseSemaphore`, and `KeSetEvent`/`KePulseEvent` under global `KiLockDispatcherDatabaseAtSynchLevel()`.
- **2026 Delta**: D3D12 Enhanced Barriers (`SyncBefore`/`SyncAfter`), Metal 4 (`MTL4CommandBuffer` producer-consumer barriers), and Vulkan Sync2 (`VkPipelineStageFlags2`/`VkAccessFlags2`) avoid global locks and state decay.
- **Upgrade**: 2 MiB HugePage-aligned growable barrier arena, per-queue atomic stage/access masks, 0-float INT8 cost guard, and contract digest ring for replayable transition proofs.

### 2.3 PE Loader (`kira_pe.c` — 84/100)
- **Archive**: `NT-782/PRIVATE/NTOS/MM/MAPVIEW.C` marks `ImageMap=1`, `MM_EXECUTE_WRITECOPY`, `MI_64K_ALIGN`; `nt5src-master/Source/XPSP1/NT/base/ntos/mm/mapview.c` adds `MEM_LARGE_PAGES`. `LDRSNAP.C`/`ldrsnap.c` drive `LdrpMapDll`, `LdrRelocateImage`, `LdrpSnapIAT`.
- **2026 Delta**: Win11 24H2 adds SCPCFG extension pages; XNU/dyld4 enforces `RNX` + `VM_FLAGS_PERMANENT`; Linux `mseal` irreversibly locks `mprotect`/`munmap`/`mremap`.
- **Upgrade**: Stream-map arbitrary-size PE images (no 4 MiB cap) with INT8-checked 2 MiB alignment, post-reloc/IAT W^X freeze + `mseal` hook, and per-section CRC/contract proof records.

### 2.4 GameMode & Scheduler (`kira_gamemode.c` — 84/100)
- **Archive**: `NT-782/PRIVATE/NTOS/KE/{WAITSUP,BALMGR,THREDSUP}.C` use `KiReadySummary` bitmasks, `PriorityDecrement` decay, and starvation boosts. `nt5src-master/Source/XPSP1/NT/base/ntos/ke/{waitsup,balmgr,thredsup}.c` add `PsPrioritySeperation`, `IdealProcessor`, `SoftAffinity`, and `FavoredSMTSet`.
- **2026 Delta**: Win11 hybrid adds Thread Director/QoS; Linux 6.12+ uses EEVDF and `sched_ext`; Android ADPF manages frame budgets.
- **Upgrade**: `kira_gm_apply_affinity_boost_l3()` (`<4 KiB` state, 0-float integer math) intersecting `IdealProcessor ∩ SoftAffinity ∩ idle-SMT` with bounded starvation-boost recovery via `uclamp_min`/nice and a replayable proof ledger.

### 2.5 Android BinderBox & ART (`kira_binderbox.c`, `kira_android_art.c` — 84/100)
- **Archive**: `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/{lpcconn,lpcpriv}.c` verify `PORT_CONNECT`, `RequiredServerSid`, and `PORT_DYNAMIC_SECURITY`. `ob/{obref,obhandle,obse}.c` enforce `SeComputeDeniedAccesses`, `OBJ_KERNEL_HANDLE`, and `OBJ_PROTECT_CLOSE`.
- **2026 Delta**: Android 15–17 require 16 KiB ART/page alignment; Darwin Mach uses kernel-revoked send/receive port rights.
- **Upgrade**: 2 MiB HugePage-aligned, 16 KiB-strided arenas gated by `(sid_hash, granted_mask, gen_epoch)` handle checks, integer-only INT8 guard, and replayable contract logs.

### 2.6 DXVK Graphics (`kira_dxvk.c` — 82/100)
- **Archive**: `nt5src-master/Source/XPSP1/NT/multimedia/directx/dxg/d3d/dx6/d3dim/dp2hal.cpp` caps vertex/command batches at 8 KiB / 16 KiB; `ntgdi/gre/surfobj.hxx` uses coarse `USE_DEVLOCK_SURFACE` locking; `d3d8/fw/surface.cpp` validates 4×4 DXT alignment.
- **2026 Delta**: D3D12 Work Graphs / Enhanced Barriers, Metal 4 residency sets, and Vulkan 1.4 dynamic rendering + push descriptors remove coarse lock stalls.
- **Upgrade**: Chained 2 MiB HugePage command-and-surface arena with 64 B-aligned records, explicit pre/post surface state masks, 0-float validation, and replay hash.

### 2.7 Vulkan Memory & SPIR-V (`kira_vk_mem.c`, `kira_shader_spirv.c` — 82/100)
- **Archive**: `NT-782/PRIVATE/NTOS/MM/{ALLOCPAG,VADTREE}.C` use a single free list and raw-VA splay tree; `nt5src-master/Source/XPSP1/NT/base/ntos/mm/{allocpag,vadtree}.c` move to segregated `MmNonPagedPoolFreeListHead[MI_MAX_FREE_LIST_HEADS]` with free-pool protection and VPN-keyed VADs.
- **2026 Delta**: Win11 WDDM 3.2 GPU/NPU residency and Linux 6.12+ MGLRU, maple trees, and `CONFIG_MEM_ALLOC_PROFILING`.
- **Upgrade**: Unbounded 2 MiB-aligned segregated extent pool, VPN-keyed iterative range tree, alloc-site profiling tags, replayable bounds-proof log, and heap-backed SPIR-V INT8 contract validation before upload.

### 2.8 NT Registry Hive (`kira_reg.c` — 78/100)
- **Archive**: `win2k-master/private/ntos/config/{hivebin,hivesum}.c` grow hives in `HBLOCK_SIZE` `HBIN_SIGNATURE` bins and XOR 127 `ULONG`s (`0->1`, `-1->-2`). `nt5src-master/Source/XPSP1/NT/base/ntos/config/{hivecell,hivesync,cmindex}.c` track dirty blocks, bump `Sequence1`/`Sequence2`, and dispatch `CM_KEY_HASH_LEAF`.
- **2026 Delta**: Win11 TxR adds multi-hive transactions (higher complexity); Darwin plist relies on whole-file replace; Linux 6.12+ adds `pwritev2(RWF_ATOMIC)`.
- **Upgrade**: Expandable 2 MiB-aligned arena, dual-sequence+checksum header, append-only `RWF_ATOMIC` log (temp+rename fallback), `CM_KEY_HASH_LEAF` indexing, and deterministic mutation replay log.

### 2.9 DOS / Steam Compat (`kira_steam_compat.c` — 78/100)
- **Archive**: `MS-DOS-main/v4.0/src/DOS/{EXEC,PATH}.ASM` cap environment scans at `0x7FFF` (32 KiB) and CWD at 64 bytes. `nt5src-master/Source/XPSP1/NT/base/mvdm/dos/command/{cmdenv,cmdexec}.c` risk `USHORT NewEnvLen` wrap and rely on `MAX_PATH+1` buffers.
- **2026 Delta**: Windows 11 drops NTVDM; Linux 6.14+ NTSYNC (6.12 DKMS) fixes Wine/Proton sync jitter but not env/path marshaling.
- **Upgrade**: Dynamic `kira_env_block` with checked `size_t` arithmetic, sorted UTF-8/UTF-16 entries, double-NUL validation, optional 2 MiB slab + 0-float INT8 policy guard, and hash-chained launch contract log.

### 2.10 Apple dyld4 / Linux Seccomp (`kira_dyld4_fixups.c`, `kira_seccomp.c` — 74/100)
- **Archive**: `nt5src-master/Source/XPSP1/NT/base/ntos/se/{token,accessck}.c` intersect primary + `RestrictedSids` when `TOKEN_IS_RESTRICTED` is set; `ps/{security,psjob}.c` enforce `JOB_OBJECT_LIMIT_*`; `MS-DOS-main/v4.0/src/DOS/EXEC.ASM` has no token/MMU isolation.
- **2026 Delta**: XNU `dyld4` locks chained fixups with PPL/PAC; Linux 6.12 Landlock ABI v6 + Linux 7.0 `LANDLOCK_RESTRICT_SELF_TSYNC` layer with seccomp.
- **Upgrade**: 2 MiB HugePage arena carrying dual-pass `RestrictedSids` intersection, 0-float INT8 guard scoring, monotonic thread-synced seal, and replayable contract digests per fixup/syscall rule.
