# Study 153: Gold Archive & Modern Architecture Layer-3 Runtime Q&A

- **Date**: 2026-12-22
- **Mode**: 100% local-first read-only research (in-memory `zipfile` inspection of `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`; zero disk extraction)
- **Scope**: 10 disjoint `src/runtime/*` lanes (Team 3 & Team 7)
- **Invariants**: Pure ISO C11, `0 >= 64 KiB` stack frames, `2 MiB` `MADV_HUGEPAGE` arenas, **no `4 MiB` cap**, `0-float` INT8 guards, formal `requires`/`ensures`/`terminates`/`effects` contracts, replayable proof digests
- **10-Lane Mean Score**: **85.90 / 100** (sum `859 / 10`)

## Summary Matrix

| Lane | Target Files | Historical Anchor (`zipfile`) | Layer-3 KiraOS-First ISO C11 Upgrade | Score |
| :--- | :--- | :--- | :--- | :---: |
| 1. PE Loader | `src/runtime/win32/kira_pe.c` | `NT-782/.../LDRRELOC.C`, `LDRSNAP.C`, `win2k/.../ldrinit.c`, `nt5src/.../ldrreloc.c` | Two-pass atomic `kira_pe_apply_relocations` (`HIGH`/`LOW`/`HIGHLOW`/`DIR64`, zero partial writes on error, digest in `kira_pe_proof_t`) | **91** |
| 2. Vulkan Sync2 & Pipeline | `src/runtime/gpu/kira_vulkan_pipeline.c`, `kira_vk_sync2.c` | `win2k/.../ke/wait.c`, `waitsup.c`, `nt5src/.../ke/mutntobj.c`, `semphobj.c`, `NT-782/.../KE/WAIT.C` | Fail-closed `kira_vksync_schedule_verify_digest` + ascending-`sem_id` validation on `kira_vksync_schedule_execute`; fix `signaled_queue_sem` multi-fanout drop | **91** |
| 3. Steam & GameMode | `src/runtime/win32/kira_steam_compat.c`, `kira_gamemode.c` | `NT-782/.../KE/THREDOBJ.C`, `THREDSUP.C`, `win2k/.../ke/thredsup.c`, `ps/psjob.c`, `nt5src/.../ps/psjob.c` | `kira_gm_job_contract_t` + `kira_gm_apply_job_batch_l3()` separating `GAME_FG` vs `HELPER_ECO` in a 2 MiB arena with privilege-gated `uclamp`/affinity & FNV-1a replay proof | **89** |
| 4. VkMem & SPIR-V | `src/runtime/gpu/kira_vk_mem.c`, `kira_shader_spirv.c` | `nt5src/.../mm/vadtree.c`, `allocvm.c`, `ex/pool.c`, `win2k/.../mm/vadtree.c`, `NT-782/.../MM/VADTREE.C` | Bounded `selector_width` (32 vs 64-bit) table inside `kira_spv_cfg_state_t` (`<=4096 B`) for exact `OpSwitch` stride `2u`/`3u` validation | **88** |
| 5. DXVK Pipeline | `src/runtime/win32/kira_dxvk.c` | `nt5src/.../3dlabs/perm3/disp/dx/d3dbuff.c`, `d3ddp2op.c`, `NT-782/.../GDI/GRE/SURFDDI.CXX`, `win2k/.../dispsurface.cxx` | Fence-guarded `kira_dxvk_cmd_ring_t` (`retired_seq_id`, `read_off`) + `kira_dxvk_sb_retire_verify()` preventing silent wrap overwrite & premature `reclaim_hint` | **86** |
| 6. Core Sandbox & SRM | `src/runtime/core/kira_landlock.c`, `kira_seccomp.c`, `kira_portal_fd.c` | `nt5src/.../se/accessck.c`, `token.c`, `ob/obdir.c`, `win2k/.../se/accessck.c`, `NT-782/.../SE/ACCESSCK.C` | `kira_ll_restricted_eval()` dual-token primary+restricted+deny intersection with 64 B CRC32C-chained proof ring + optional `PR_SET_MDWE` toggle in `kira_seccomp_install_filter()` | **86** |
| 7. Registry Hive | `src/runtime/win32/kira_reg.c` | `NT-782/.../CONFIG/HIVESUM.C`, `win2k/.../hiveload.c`, `nt5src/.../hivesync.c`, `cmmapvw.c`, `hivemap.c` | Add `sections_mapped_len`, `values_mapped_len`, `bins_mapped_len` (2 MiB `kira_huge_alloc_tier`) + 2-phase `kira_hive_v2_journal_receipt_t` rollback in `kira_hive_v2_journal_recover` | **84** |
| 8. Apple Mach-O & Metal-VK | `src/runtime/apple/kira_macho.c`, `kira_metal_vk.c` | `MS-DOS-main/v4.0/src/DOS/EXEC.ASM`, `EXE.INC`, `NT-782/.../NEWEXE.H`, `LDRRELOC.C`, `nt5src/.../ntimage.h`, `ldrreloc.c` | Streaming zero-malloc `kira_macho_apply_chained_fixups()` verifying `dyld_chained_fixups_header` inside `__LINKEDIT` with INT8 stride guard & `kira_truss_apple_proof_t` fold | **84** |
| 9. Android BinderBox & ART16 | `src/runtime/android/kira_binderbox.c`, `kira_art16_gate.c` | `win2k/.../ob/obref.c`, `lpc/lpcqueue.c`, `nt5src/.../ex/handle.c`, `NT-782/.../LPC/LPCSEND.C` | `kira_bbox_cap_acquire_ref` / `kira_bbox_cap_release_ref` + `inflight_refs`/`draining` and 64-bit monotonic epoch (eliminates `UINT32_MAX -> 1U` wrap aliasing) | **84** |
| 10. ShimDB Policy | `src/runtime/win32/kira_shimdb.c` | `MS-DOS-main/v4.0/src/DOS/EXEC.ASM`, `nt5src/.../shimdb.h`, `sdbapi/index.c`, `hash.c`, `wshimdb.c`, `win2k/.../lcompat.c` | Export `kira_shim_truss_proof_t`, `kira_shimdb_lookup_with_proof`, and `kira_shim_truss_proof_verify` in `include/kira_shimdb.h`; add AVX2 `_mm256_maddubs_epi16` INT8xINT8 risk dot path | **76** |

## Detailed Findings & Cross-OS Synthesis

### 1. PE Loader & Section Mapping (`kira_pe.c` — **91/100**)
- **Gold Archive**: `windows_nt_3_5_source_code-master.zip` (`NT-782/PRIVATE/NTOS/RTL/LDRRELOC.C:104-165`, `LDRSNAP.C:1487-1505`), `win2k-master.zip` (`private/ntos/dll/ldrinit.c:1256-1294`), and `nt5src-master.zip` (`XPSP1/NT/base/ntos/rtl/ldrreloc.c:236-265,540-544`) mutate fixups in place with unchecked `TotalCountBytes -= SizeOfBlock` and permit partial snaps on error.
- **2026 Comparison**: Windows 11/Darwin XNU enforce chained-fixup immutability; Linux 6.12+/7.0 pairs `mseal(2)` with 2 MiB THP; Android 15–17 enforces W^X. `kira_pe.c` already wires `mseal(2)`, 2 MiB `MADV_HUGEPAGE`, AVX2 INT8 LSM guard, and proof emission.
- **Gap & Upgrade**: `kira_pe_apply_relocations` mutates `image_buf` in one pass (leaving partial writes on later `KIRA_PE_ERR_WX_VIOLATION`/overflow) and rejects `HIGH`/`LOW` despite `validate_basereloc_directory` accepting them. Convert to a two-pass atomic engine (Pass 1 read-only validation, Pass 2 apply `HIGH`/`LOW`/`HIGHLOW`/`DIR64`) with `ensures: image_buf unchanged on error`.

### 2. Vulkan Pipeline Cache & Sync2 (`kira_vulkan_pipeline.c`, `kira_vk_sync2.c` — **91/100**)
- **Gold Archive**: `win2k-master.zip` (`private/ntos/ke/wait.c:395,561,575-580`, `waitsup.c:228,277`), `nt5src-master.zip` (`XPSP1/NT/base/ntos/ke/mutntobj.c:267-268`, `semphobj.c:189,201`), and `NT-782/PRIVATE/NTOS/KE/WAIT.C:779` enforce atomic multi-object wait satisfaction and limit bounds under the dispatcher lock.
- **2026 Comparison**: `WaitOnAddress` (Win11), `os_sync_wait_on_address` (XNU), `futex_waitv`/`drm_syncobj` (Linux 6.12+/7.0), and `sync_file` (Android 15–17) replace lock contention with CAS rings and monotonic timeline waits.
- **Gap & Upgrade**: `kira_vksync_schedule_execute` omits `kira_vksync_schedule_verify_digest` (allowing tampered/stale schedules), and `signaled_queue_sem` drops multi-fanout `queue_sync` edges from the same `src_pass`. Enforce fail-closed digest verification + ascending-`sem_id` validation at entry and remove the early skip.

### 3. Proton Prefix & GameMode Scheduling (`kira_steam_compat.c`, `kira_gamemode.c` — **89/100**)
- **Gold Archive**: `NT-782/PRIVATE/NTOS/KE/THREDOBJ.C:432-470`, `THREDSUP.C:98-135`, `win2k-master/private/ntos/ke/thredsup.c:50-115,223`, `ps/psjob.c:119,1000-1011`, and `nt5src/.../ps/psjob.c:1562-1596` introduce `SchedulingClass`, `Affinity`, `IdealProcessor`, and privilege-gated `JOB_OBJECT_LIMIT_PRIORITY_CLASS`.
- **2026 Comparison**: Win11 EEVDF/EcoQoS, Darwin QoS classes, Linux 6.12+/7.0 `sched_ext`/EEVDF, and Android 15–17 ADPF/`uclamp` separate foreground frame threads from background helpers.
- **Gap & Upgrade**: `kira_gm_apply_plan_batch_l3` applies one flat `(plan, uclamp_min, uclamp_max)` across every PID in a batch. Add `kira_gm_job_contract_t` + `kira_gm_apply_job_batch_l3()` tagging `GAME_FG` vs `HELPER_ECO` in a 2 MiB `kira_huge_alloc_tier` arena with capped affinity/`uclamp`/ioprio and FNV-1a replay proof.

### 4. Vulkan Memory Arenas & SPIR-V (`kira_vk_mem.c`, `kira_shader_spirv.c` — **88/100**)
- **Gold Archive**: `nt5src-master` (`mm/vadtree.c:45,89,138-176`, `mm/allocvm.c:278-332`, `ex/pool.c:32,127-144`), `win2k-master/private/ntos/mm/vadtree.c:64,243-245`, and `NT-782/PRIVATE/NTOS/MM/VADTREE.C:64,195-196` enforce VPN ordering, fail-closed flag validation, and bidirectional pool header integrity.
- **2026 Comparison**: Matches Win11 AVL VAD/large pages, Linux 6.12+/7.0 maple tree/mTHP, and `llm.asm` 2 MiB `MADV_HUGEPAGE`.
- **Gap & Upgrade**: `kira_vk_mem.c` already uses chained 2 MiB `MADV_HUGEPAGE` arenas and neighbor guards, but `KIRA_SPV_OP_SWITCH` in `kira_shader_spirv.c` hardcodes a 2-word stride (`32-bit`), misparsing or rejecting 64-bit selector `OpSwitch` tuples. Add a bounded `selector_width` table in `kira_spv_cfg_state_t` (`<= 4096 B`) dispatching stride `2u`/`3u`.

### 5. DXVK Command & Shader Pipeline (`kira_dxvk.c` — **86/100**)
- **Gold Archive**: `nt5src-master` (`drivers/video/ms/3dlabs/perm3/disp/dx/d3dbuff.c:221,268-269,723-726`, `d3ddp2op.c:9`), `NT-782/PRIVATE/WINDOWS/GDI/GRE/SURFDDI.CXX:209-217`, and `win2k-master/private/inet/mshtml/src/site/display/dispsurface.cxx:112` rely on blocking `bWait` flushes and handle locks.
- **2026 Comparison**: Modern D3D12/Vulkan/Metal/Android use monotonic timeline fences (`ID3D12Fence`, `VK_KHR_timeline_semaphore`, `MTLSharedEvent`) to prevent ring overwrite.
- **Gap & Upgrade**: `kira_dxvk_sb_pack_commit` wraps `hdr_off = 0ULL` unconditionally without a consumer fence, risking silent overwrite of unconsumed records, and `hdr.reclaim_hint` is never gated on idle state. Add `retired_seq_id`/`read_off` and `kira_dxvk_sb_retire_verify()` enforcing backpressure (`KIRA_DXVK_ERR_TABLE_FULL`) and constant-time `ct_equal_20` proof checks.

### 6. Core Sandbox, LSM & Portal FD (`kira_landlock.c`, `kira_seccomp.c`, `kira_portal_fd.c` — **86/100**)
- **Gold Archive**: `nt5src-master` (`se/accessck.c:949,1667,2363`, `se/token.c:229`, `ob/obdir.c:2164-2175`), `win2k-master/private/ntos/se/accessck.c:775-783`, and `NT-782/PRIVATE/NTOS/SE/ACCESSCK.C:632-642` enforce `TOKEN_IS_RESTRICTED` intersection, short-circuiting deny ACEs, and traverse checks. (`sddata.c` absent in all three zips.)
- **2026 Comparison**: Landlock ABI v6 adds IPC/signal scoping; Linux 6.12+/7.0 pairs it with seccomp-BPF and `PR_SET_MDWE`.
- **Gap & Upgrade**: Add `kira_ll_restricted_eval()` for constant-time `(desired & ~deny_mask) ⊆ (primary_mask & restricted_mask)` evaluation with per-component traverse checks and 64 B CRC32C-chained proof records in a 2 MiB `MADV_HUGEPAGE` ring, plus an optional `PR_SET_MDWE` toggle in `kira_seccomp_install_filter()`.

### 7. NT Registry Hive & Transaction Log (`kira_reg.c` — **84/100**)
- **Gold Archive**: `NT-782/PRIVATE/NTOS/CONFIG/HIVESUM.C:27-31` (32-bit XOR checksum), `win2k-master/private/ntos/config/hiveload.c:60,273,441-483,749,830-847` (`HBLOCK_SIZE`, `Sequence1 == Sequence2`), and `nt5src-master` (`hivesync.c:2172-2189,2446-2447,3686`, `cmmapvw.c:504-511`, `hivemap.c:107-111,322-326`).
- **Gap & Upgrade**: `include/kira_reg.h` lacks `mapped_len` for `sections`, `values`, and `bins` (keeping raw `realloc()` in `kira_reg.c`), and `kira_hive_v2_journal_recover` lacks rollback if `kira_hive_v2_put` fails mid-batch. Add `sections_mapped_len`/`values_mapped_len`/`bins_mapped_len` backed by `kira_huge_alloc_tier` plus a 2-phase `kira_hive_v2_journal_receipt_t` rollback receipt.

### 8. Apple Mach-O, dyld4 & Metal-to-Vulkan (`kira_macho.c`, `kira_metal_vk.c` — **84/100**)
- **Gold Archive**: `MS-DOS-main/v4.0/src/DOS/EXEC.ASM:104-116`, `EXE.INC:34-37`, `NT-782/PRIVATE/OS2/LDR/NEWEXE.H:91-118`, `LDRRELOC.C:139-165`, and `nt5src-master` (`ntimage.h:48-52`, `ldrreloc.c:65-69,161-168`).
- **2026 Comparison**: macOS/iOS 26 dyld4 uses in-place `LC_DYLD_CHAINED_FIXUPS` + PAC (with hardened load-command/slide bounds in 26.3 for CVE-2026-20700).
- **Gap & Upgrade**: `kira_macho.c` records `chained_fixups_off`/`size` and `__LINKEDIT` bounds but never walks/validates chained rebase/bind/PAC chains. Add streaming zero-malloc `kira_macho_apply_chained_fixups()` with `range_ok()` checks, 0-float INT8 delta-stride guard, and `kira_truss_apple_proof_t` folding.

### 9. Android BinderBox & 16K Page Gate (`kira_binderbox.c`, `kira_art16_gate.c` — **84/100**)
- **Gold Archive**: `win2k-master/private/ntos/ob/obref.c:739-745`, `lpc/lpcqueue.c:298`, `nt5src-master/Source/XPSP1/NT/base/ntos/ex/handle.c:698`, and `NT-782/PRIVATE/NTOS/LPC/LPCSEND.C:103,163` isolate port zones and lock teardown before decrementing object pointer counts.
- **2026 Comparison**: Android 15–17 enforces 16 KiB `PT_LOAD`/`GNU_RELRO` alignment; Linux 6.12+/7.0 Rust Binder replaces fragile C refcounts.
- **Gap & Upgrade**: `kira_binderbox.c` lacks in-flight refcount/rundown teardown and wraps `generation` at `UINT32_MAX -> 1U`. Add `kira_bbox_cap_acquire_ref` / `kira_bbox_cap_release_ref`, `inflight_refs`/`draining`, an O(1) intrusive freelist, and a 64-bit monotonic epoch.

### 10. AppCompat Shim Database & Policy (`kira_shimdb.c` — **76/100**)
- **Gold Archive**: `MS-DOS-main/v4.0/src/DOS/EXEC.ASM:4-5,882-930` (`Fake_Count`, `Reset_Version`), `nt5src-master` (`shimdb.h:21-27`, `sdbapi/index.c:38-39`, `hash.c:34`, `wshimdb.c:27-31`), and `win2k-master/private/windows/base/client/lcompat.c:17-43`.
- **Gap & Upgrade**: `kira_shim_truss_proof_t`, `kira_shimdb_lookup_with_proof`, and `kira_shim_truss_proof_verify` are unexported in `include/kira_shimdb.h`; risk scoring is scalar-only without an AVX2 INT8xINT8 dot path or runtime HugePage blob binder. Export the proof API with formal contracts and add a scalar+AVX2 (`_mm256_maddubs_epi16`) scorer over an unbounded `MADV_HUGEPAGE` view.
