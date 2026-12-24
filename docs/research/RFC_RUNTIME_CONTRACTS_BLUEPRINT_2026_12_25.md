# KiraOS Runtime Formal Contracts & Real-OS Upgrade Blueprint (2026-12-25)

Consolidated read-only architecture audit across **10 disjoint lanes** covering **62 C11 source files** in `src/runtime/{win32,gpu,apple,android,core,abi,io,vm}/` (cross-referenced against `docs/research/QNA_INDEX.md` Studies `144`–`155`, `llm.asm` principles, and `truss` 4-clause formal contracts).

## 1. Hard-Invariant Baseline (Verified Across All 10 Lanes)

- **Stack frames `>= 64 KiB`:** **0** found across all 62 audited files. Largest single production frames:
  - `kira_landlock.c:506` (`kira_ll_ruleset_init`, `19,024 B`, by-value return; in-place `kira_ll_ruleset_init_at` exists at `:531`)
  - `kira_metal_vk.c:2928` / `:2794` (`kira_metal4_cache_load`/`store`, `16,816 B` / `16,720 B`, `chunk[4096 * 4]`)
  - `kira_macho.c:1116` (`kira_macho_parse_slice_fd`, `16,768 B`, 16 KiB stream window)
  - `kira_elf_loader.c:1311` (`kira_elr_build_stack`, `16,640 B`, `argv_vaddrs` + `envp_vaddrs`)
  - `kira_shader_spirv.c:3176` (`kira_spv_validate_upload_i8`, `9,712 B`, stack `kira_spv_module_t tmp_hdr`)
  - `kira_pwa.c:1643` (`kira_pwa_build_argv`, `8,064 B`)
- **Artificial `4 MiB` binary/arena caps:** **0 active caps** across all 62 files. Multi-MiB (`6 MiB`–`64 MiB`) arenas are verified directly.
- **Floating-point hot paths:** Clean except `kira_ios_uikit_bridge.c` (`clamp_cgfloat_to_q16`, `validate_frame_pacing_fp`, `kira_uikit_validate_view_desc`), `kira_plist.c` (`xml_parse_real_str`/`xml_parse_date_str`), `kira_shader.c:1067` (`kira_shader_cache_hit_rate`), and wire serialization in `kira_binder.c:182,194`.
- **Static `.bss`:** `0 B` across ABI/IO/VM/Core/Apple/GPU modules (only `kira_vulkan_pipeline.c:248–249` holds `36 B` for ephemeral HMAC root state; `kira_run.c` holds `1,488 B` initialized `.data`).
- **`truss` 4-clause contracts (`requires`/`ensures`/`terminates`/`effects`):** ~90%+ across the runtime, with concentrated gaps in:
  - `kira_binder.c` (8/43), `kira_android_binder_rpc.c` (10/44), `kira_adb.c` (8/19), `kira_gpu_ioctl.c` (5/9) — **84 missing**
  - `kira_pwa.c` (26/54) — **28 missing**
  - `kira_apk_manifest.c` (~30 static helpers), `kira_apk.c` (16), `kira_flatpak.c` (14), `kira_android_aab.c` (10), `kira_android_art.c` (5), `kira_dex.c` (4)
- **Vectorized `AVX2 INT8xINT8`:** Only **4 files** dispatch runtime-gated AVX2 (`kira_pe.c`, `kira_reg.c`, `kira_shimdb.c`, `kira_dxvk.c`). All Apple, Android, GPU, Core, ABI, IO, and VM modules remain scalar C11.

## 2. Priority Security & Correctness Defects Identified

| Priority | File & Location | Defect / Risk | Required Contract & Fix |
| :--- | :--- | :--- | :--- |
| **P0** | `src/runtime/core/kira_elf_reloc.c:480,529,561` | Single-pass relocation writes into `image` before validating all entries; partial mutation on late failure. | Split into Pass 1 dry-run + Pass 2 write. `ensures`: on error, `image` is byte-identical to pre-call state. |
| **P0** | `src/runtime/android/kira_android_art.c:1816–1844` | `kira_art_audit_log_replay_verify` skips checking genesis `prev_chain == 0x9E3779B97F4A7C15ULL` when non-wrapped at `i == 0`. | Unconditionally assert genesis seed on `!wrapped && i == 0`. |
| **P0** | `src/runtime/apple/kira_ios_sandbox.c:4570` | Live `seccomp(SECCOMP_SET_MODE_FILTER, 0U, &fprog)` omits `SECCOMP_FILTER_FLAG_TSYNC`, risking unsynchronized sibling threads. | Pass `SECCOMP_FILTER_FLAG_TSYNC` and fail closed on non-zero return. |
| **P0** | `src/runtime/core/kira_fhr_ring.c:104–208` | Non-atomic `shm->magic`, `shm->version`, and `shm->last_haptic_ns` reads/writes allow peer bypass of the 250 Hz haptic rate limit. | Keep `last_haptic_ns` compositor-private; validate headers with `_Atomic uint32_t` acquire loads and CAS on `in_head`. |
| **P1** | `src/runtime/win32/kira_pe.c:1726–1772` | `kira_pe_hash_avx2` uses a 4-lane mix while the scalar fallback uses FNV-1a, breaking cross-CPU digest determinism. | Align AVX2 and scalar twins bit-for-bit (or split API names explicitly). |
| **P1** | `src/runtime/win32/kira_pe.c:4558–4562` | Out-of-bounds `size_of_headers` silently skips `memcpy` instead of failing closed. | Unmap, free arena, zero outputs, and return `KIRA_PE_ERR_OPT_HEADER`. |
| **P1** | `src/runtime/apple/kira_macho.c:3082` | `kira_macho_apply_chained_fixups` ignores `symbols_format` via `(void)symbols_format;`. | Reject `symbols_format != 0U` fail-closed (`KIRA_MACHO_ERR_LINKEDIT`). |
| **P1** | `src/runtime/apple/kira_dyld4_fixups.c:478–489` | Overlap check covers only the 4-byte `seg_count` field, not `4 + seg_count * 4`. | Validate overlap against full `starts_table_end`. |
| **P1** | `src/runtime/apple/kira_ipa.c:4450–4599` | Outer DER envelope permits trailing unparsed bytes; `kira_ipa_check_entitlement_bool` permits `dict_depth == 0` key matches and duplicate keys. | Require `hdr_len + der_len == mp_len` (`der_len > 0`), parse CMS `SignedData` OIDs, and delegate XML entitlements to strict `kira_plist.c`. |
| **P1** | `src/runtime/android/kira_apk_manifest.c:687–719,1023` | Silently replaces duplicate `RES_STRING_POOL_TYPE`/`RES_XML_RESOURCE_MAP_TYPE`, drops oversized `res_map`, and clamps `perm_n`. | Fail closed with `KIRA_AXML_ERR_BOUNDS` on duplicates, overflow, or invalid UTF-8 / `strings_start` alignment. |
| **P1** | `src/runtime/android/kira_binder.c:943–965` & `kira_binderbox.c:888` | `kira_binder_sm_route` dispatches without caller/LSM check; `kira_bbox_score_ipc_anomaly` drops `k_bias = -48` when scaling `risk_score`. | Wire fail-closed SELinux + INT8 anomaly gate before handler dispatch; scale `raw_logit` consistently. |
| **P1** | `src/runtime/win32/kira_vdf.c:544,557,909` | `kira_vdf_parse` bypasses `vdf_arena_t` (`2 MiB` HugePage); `kira_vdf_free` falls back to recursion on OOM. | Pass `vdf_arena_t` through `kira_vdf_parse_arena`; replace OOM recursion with intrusive `O(1)` stack free-list. |

## 3. Cross-Lane Architectural Unifications (High-ROI Real-OS Upgrades)

### A. Canonical Proof-Record ABI & Cross-Module Export
- **Problem:** `kira_truss_apple_proof_t` has **3 incompatible layouts** across `kira_macho.c` (`40 B` `uint16_t`), `kira_dyld4_fixups.c` (`40 B`, magic `"KRP1"` vs `"KTRA"`), `kira_dyld_cache.c` (`48 B` + `crc32c`), and `kira_trie_bind.c` (`40 B` `uint32_t`). Receipt/proof emit/verify helpers are duplicated across `kira_abins.c`, `kira_uring_netpipe.c`, `kira_cros_mvm.c`, and `kira_proto_vm.c`, and missing from `kira_fault_bridge.c`, `kira_obj_table.c`, `kira_compat_capsule.c`, `kira_pwa.c`, and `kira_vk_desc.c`. `kira_art16_gate.c` uses IEEE CRC32 while `kira_android_art.c` uses Castagnoli CRC32C.
- **Blueprint:** Define a single `_Static_assert`-checked `48 B` proof record header (`magic`, `version`, `domain`, `item_count`, `flags_mask`, `digest_lo/hi`, `crc32c`, `reserved`) in `include/`. Export shared emit/verify helpers and add replayable corruption/tamper selftests across all missing lanes.

### B. Shared `0-Float` Batched `AVX2 INT8xINT8` LSM Guard Kernel
- **Problem:** Dead uncalled scalar guards exist in `kira_elf_dyn.c:104`, `kira_elf_reloc.c:179`, and `kira_ebpf_elf.c:141`. `kira_apk_zip_pressure_i8` (`kira_apk.c:1019`) and `kira_art_lsm_guard_score_i8` (`kira_android_art.c`) are selftest-only. Every non-Win32 module runs scalar dot products.
- **Blueprint:** Extract one runtime-CPUID-dispatched `kira_lsm_dot_i8x32()` helper (`_mm256_maddubs_epi16` + `_mm256_madd_epi16`, exact scalar C11 fallback for non-AVX2 CPUs, clamped `[0, 127]`, `127` fail-closed). Wire the dead/selftest-only guards directly into live loader, relocation, eBPF, APK, ART, and Binder dispatch paths with differential selftests asserting `avx2 == scalar`.

### C. Eliminating Remaining Stack & Raw-Heap Hotspots (`2 MiB` HugePage Everywhere)
- **Targets:**
  - `kira_shader_spirv.c`: replace `tmp_hdr` (`9,712 B` -> `< 1 KiB`) with a 20-byte header struct and migrate 12 raw `calloc`/`realloc`/`free` calls to `kira_huge_alloc`.
  - `kira_metal_vk.c`: shrink `KIRA_M4_CHUNK_WORDS` (`4096 -> 512`, frames `16.8 KiB -> < 2.5 KiB`) and upgrade cache authentication from CRC32/hash to streaming HMAC-SHA256.
  - `kira_dxvk.c`: replace full-struct stack copy `scratch = *tracker` (`6,656 B`) in `kira_dxvk_cmd_chain_flush_batch` with a compact touched-slot undo log.
  - `kira_landlock.c` & `kira_elf_loader.c`: route callers to in-place `kira_ll_ruleset_init_at` (`19 KiB -> < 1 KiB`) and arena-backed `argv_vaddrs`/`envp_vaddrs` (`16.6 KiB -> < 2 KiB`).
  - `kira_gaming.c`, `kira_pwa.c`, `kira_apk.c`, `kira_ebpf_elf.c`, `kira_oci_image.c`, `kira_flatpak.c`: add `kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)` arena backing (no `4 MiB` cap) and replace `LONG_MAX` `fseek`/`malloc` in `kira_apk_inspect` with `mmap` + `uint64_t` offsets.

### D. Cross-OS Binary Execution Readiness (Beyond Linux Skin)
1. **Android:** Unified ZIP64 + CD/LFH cross-verified APK/ART16 parser; multi-stride `16 KiB`-aligned ART staging arena; unify DEX version rules (`035`–`041`) with pairwise overlap & `map_item` validation; POSIX single-quote paths in `kira_aab_format_waydroid_install_cmd`.
2. **Apple/iOS:** Streaming `LC_DYLD_CHAINED_FIXUPS` walker in `kira_darwin_abi.c` with cycle/PAC checks; `O(1)` handle-indexed guarded-port lookup in `kira_mach_guard.c`; honor `timeout_ms` and `DEAD_NAME` notifications in `kira_mach_msg`; `pidfd_send_signal` + per-scene `cgroup_dir` in `kira_scene_fsm.c`; Q16.16 `0-float` migration in `kira_ios_uikit_bridge.c` and `kira_plist.c`.
3. **Win32/GPU:** `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` + `renameat` atomic directory pinning for `kira_pe.c` and `kira_reg.c`; strict root-prefix allowlist in `kira_vdf_parse_libraryfolders`; `_Static_assert` + replayable fuzz harness in `kira_vk_desc.c`; basis-point integer hit-rate helper in `kira_shader.c`.

## 4. Recommended Implementation Order

1. **Batch 1 (Safety & Correctness):** Two-pass atomic `kira_elf_reloc.c`, `kira_android_art.c` genesis check, `kira_ios_sandbox.c` `TSYNC`, `kira_fhr_ring.c` atomic rate-limit isolation, `kira_pe.c` digest parity + fail-closed header copy, `kira_macho.c` `symbols_format`, `kira_dyld4_fixups.c` full `seg_count` overlap check.
2. **Batch 2 (Proof & SIMD Unification):** Canonical `48 B` proof-record header + shared `kira_lsm_dot_i8x32()` helper; wire dead/selftest-only INT8 guards; close the remaining 160+ missing 4-clause helper contracts (`kira_binder.c`, `kira_android_binder_rpc.c`, `kira_adb.c`, `kira_gpu_ioctl.c`, `kira_pwa.c`, `kira_flatpak.c`, `kira_apk_manifest.c`, `kira_apk.c`).
3. **Batch 3 (HugePage, Stack & Live Format Upgrades):** `kira_shader_spirv.c` raw-heap removal, `kira_metal_vk.c` HMAC-SHA256 + stack shrink, `kira_dxvk.c` undo log, `kira_apk.c` ZIP64 + CD/LFH cross-check, `kira_darwin_abi.c` streaming chained-fixup walker, and `openat2` directory pinning in `kira_pe.c` / `kira_reg.c`.
4. **Hygiene:** Rename legacy wave-numbered selftest symbols in `kira_shader.c:1632`, `kira_gaming.c:1571,1678`, and `kira_android_art.c:1279` after verifying external callers.
