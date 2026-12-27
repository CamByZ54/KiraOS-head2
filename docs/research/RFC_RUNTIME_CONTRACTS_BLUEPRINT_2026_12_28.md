# KiraOS Runtime Contracts, HugePage & Cross-OS Blueprint RFC (`2026-12-28`, `RFC-Runtime-4`)

**Baseline:** `f38780c` (`lane/head-2/runtime-btree-vault-hive-pty`) — 10-architect read-only cross-reference of `docs/research/QNA_INDEX.md`, `llm.asm` principles (`2 MiB` HugePage, AVX2 `INT8xINT8`, `0-float` INT8 LSM guard), and `truss` formal contracts (`requires`/`ensures`/`terminates`/`effects` + replayable fuzz/proofs) across Team 3 & Team 7 (`src/runtime/`).

**Standing Invariants Verified:**
- **Artificial `4 MiB` binary caps:** `0` active caps across all 10 audited domains.
- **Stack frames `>= 64 KiB`:** `0` violations (`-Wstack-usage=65536`). Largest frames: `kira_macho_selftest` (`25,360 B`), `kira_ll_ruleset_init` (`19,024 B`, production max; `kira_ll_ruleset_init_at` stays `< 4 KiB`), `kira_metal4_cache_load` (`16,752 B`), `kira_macho_parse_slice_fd` (`16,688 B`), `kira_elr_build_stack` (`16,640 B`), `kira_metal4_cache_store` (`16,656 B`).
- **4-clause contract coverage:** Complete across Win32 (`pe`, `reg`, `shimdb`, `dxvk`, `gamemode`, `steam_compat`), GPU (`shader_spirv`, `vk_mem`, `vk_sync2`, `vulkan_pipeline`), Apple (`dyld4`, `dyld_cache`, `macho`, `metal_vk`, `plist`, `ios_sandbox`, `uikit`, `ipa`, `mach_bridge`, `mach_guard`), Android runtime (`art16_gate`, `binderbox`, `waydroid`), and Core/VM (`elf_loader`, `elf_sym`, `landlock`, `ns`, `portal_fd`, `run`, `seccomp`, `cros_mvm`). Remaining gaps concentrated in Android packaging/RPC and `include/kira_hugepage.h`.

---

## 1. Domain Health Matrix

| Domain | Files | Missing `.c` Contracts | Active `4 MiB` Caps | Max Stack Frame | Key Defect / Priority Gap |
| :--- | ---: | ---: | ---: | ---: | :--- |
| 1. Win32 Core (`pe`, `reg`, `shimdb`) | 3 | 0 | 0 | `10,832 B` | **P0** fail-open delay-bound CFG on `>4 GiB` delta (`kira_pe.c:6145-6156`); no mapped loader in `kira_shimdb.c`; 6 raw `malloc`/`realloc` in `kira_reg.c` |
| 2. Win32 Gaming (`dxvk`, `gamemode`, `steam_compat`) | 3 | 0 | 0 | `7,280 B` | Repeated `cpuid`/`xgetbv` in `kira_dxvk_dot_i8x32` (`:3953-4010`); `kira_gamemode.c:2737` contract-vs-tier drift; 24 `Study`/`Layer` comment hits |
| 3. GPU Memory (`shader_spirv`, `vk_mem`) | 2 | 0 | 0 | `7,984 B` | **P0** `kira_vkmem_ext_break_cow` (`:3911-3942`) omits `~KIRA_VKMEM_PROT_X` and skips AVL node re-lookup after allocation |
| 4. GPU Sync (`vk_sync2`, `vulkan_pipeline`) | 2 | 0 | 0 | `9,376 B` | Uninitialized `kira_huge_buf_t` before `kira_huge_free` (`kira_vk_sync2.c:4705,6315,6841`); `KIRA_HUGE_TIER_64K` floor in `kira_vulkan_pipeline.c:4438` |
| 5. Apple Loader (`dyld4`, `dyld_cache`, `macho`, `metal_vk`, `plist`) | 5 | 0 | 0 | `25,360 B` | **P0** 3-way `KIRA_TRUSS_APPLE_MAGIC` drift (`"KRP1"` vs `"KTRA"` vs `"KMSP"`); 5 untiered `kira_huge_alloc` in `dyld4_fixups.c`; `<math.h>` in `plist.c` |
| 6. Apple Sandbox (`ios_sandbox`, `uikit`, `ipa`, `mach_bridge`, `mach_guard`) | 5 | 0 | 0 | `4,272 B` | Raw `mmap` bypass `<64 KiB` in `kira_mach_bridge.c:2578`; 33 `double`/`isfinite` lines in `kira_ios_uikit_bridge.c`; stale `contract_proof.json` |
| 7. Android Security (`binder_rpc`, `keystore`, `selinux`, `apk`, `apk_manifest`) | 5 | 74 (`37`+`7`+`30`) | 0 | `13,056 B` | 5 raw `malloc`/`calloc`/`realloc` in `kira_apk_manifest.c`; `find_eocd` `malloc` in `kira_apk.c:440`; no INT8 guard in `binder_rpc.c` / `apk_manifest.c` |
| 8. Android Runtime (`art16_gate`, `binderbox`, `dex`, `waydroid`) | 4 | 2 (`kira_dex.c`) | 0 | `9,984 B` | `calloc` stride slot metadata in `kira_binderbox.c:1945`; missing `rd_le32`/`is_ascii_digit` contracts in `kira_dex.c:30,37` |
| 9. Core Sandbox & VM (`elf`, `landlock`, `ns`, `portal_fd`, `run`, `seccomp`, `cros_mvm`) | 8 | 0 | 0 | `19,024 B` | `kira_elf_sym.c` has 0 selftests & uses `aligned_alloc`/`calloc`; 20 raw `malloc`/`calloc` in `kira_run.c`; 1 raw `malloc` in `kira_landlock.c:1883` |
| 10. Research & QA Matrix | — | `include/kira_hugepage.h` | 0 | `4,800 B` | `AXML`/`SDB`/`HIVE` absent from `make test-exec` & `make security-audit`; `test_hugepage_rss.c` orphaned; 0 `truss_proof`/INT8-guard harnesses |

---

## 2. Prioritized P0 Defects (Fix First)

### P0-1 — Fail-Open Delay-Bound CFG & 32-bit Digest Aliasing (`src/runtime/win32/kira_pe.c:6145-6156`)
When `slot_val > info->image_base` and `target_delta > 0xFFFFFFFFULL`, `kira_pe_verify_delay_bound_chain` skips `kira_pe_verify_cfg_target()`, still increments `out->cfg_verified_count++`, and hashes only `(uint32_t)target_delta`.
```c
/*
 * Contract: kira_pe_verify_delay_bound_slot
 *   requires:   info != NULL && out != NULL && h != NULL.
 *   ensures:    if slot_val > info->image_base, fails closed with
 *               KIRA_PE_ERR_OPT_HEADER | KIRA_PE_DL_BOUND_CFG_FAIL whenever
 *               target_delta > 0xFFFFFFFFULL, target_delta >= image_bytes, or
 *               !kira_pe_verify_cfg_target(...). Increments cfg_verified_count
 *               and mixes full uint64_t target_delta into *h ONLY on pass.
 *   terminates: O(1).
 *   effects:    mutates *out and *h.
 */
```
Also reconcile `kira_pe_lsm_dot32_avx2` (`kira_pe.c:2158-2167`) doc wording to reflect pairwise `int16_t` saturation (`_mm256_maddubs_epi16`) or adopt exact widening math matching `kira_shimdb.c:3460-3463`.

### P0-2 — `WRITECOPY | X` Break-CoW W^X Violation & Stale AVL Pointer (`src/runtime/gpu/kira_vk_mem.c:3911-3942`)
`kira_vkmem_ext_break_cow` clears only `KIRA_VKMEM_PROT_WRITECOPY` (leaving `KIRA_VKMEM_PROT_X` set on a writable extent) and does not re-resolve `node` after `kira_vkmem_extpool_alloc()` may rotate the AVL tree. Mirror `kira_vkmem_ext_handle_fault` (`:4082-4092`): clear `WRITECOPY | X` and re-lookup `node` immediately after allocation.

### P0-3 — Apple Proof-Header Magic Drift (`KIRA_TRUSS_APPLE_MAGIC`)
Unify `src/runtime/apple/kira_dyld4_fixups.c:3805` (`0x4B525031U`, `"KRP1"`), `kira_macho.c:2692` (`"KRP1"`), and `kira_dyld_cache.c:1490` (`0x4B545241U`, `"KTRA"`) under a single `include/kira_apple_truss_proof.h` verifier (`kira_apple_truss_proof_verify`), rejecting mismatched stage magic fail-closed.

---

## 3. High-ROI Real OS Upgrades (P1)

1. **Shared `kira_lsm_dot_i8x32()` AVX2 + Bit-Exact Scalar Kernel (`include/kira_lsm_simd.h`):**
   Replace ad-hoc scalar weighted sums across GPU (`kira_shader_spirv.c:2933`, `kira_vk_mem.c:1841`), Apple (`kira_plist.c:446`, `kira_ios_sandbox.c:706`, `kira_mach_guard.c:194`), and Android (`kira_binderbox.c:897`) with a single `0-float` 32-lane kernel with cached CPUID/XGETBV dispatch (fixing per-call `cpuid`/`xgetbv` stalls in `kira_dxvk.c:3953-4010`).
2. **Eliminate Remaining Raw Heap / `mmap` Bypasses onto `kira_huge_alloc_tier`:**
   - `kira_apk_manifest.c:280,310,417,743,839` — replace 5 raw `malloc`/`calloc`/`realloc` sites with `kira_axml_arena_alloc_2m()` + `kira_axml_complexity_guard_i8()`.
   - `kira_shimdb.c` — add zero-copy `O_NOFOLLOW` `mmap` + `kira_huge_advise_region()` loader matching `kira_pe.c:4084-4115` and `kira_reg.c:1878-1889`.
   - `kira_reg.c:4357,4624,4633` — move NT freelist and `SK` dedup tables onto `kira_huge_alloc_tier` (`kira_nt_arena_grow_table`).
   - `kira_mach_bridge.c:2578` — route sub-64 KiB VM regions through `kira_huge_alloc_tier` instead of raw `mmap`.
   - `kira_binderbox.c:1945`, `kira_apk.c:440`, `kira_elf_sym.c:588`, `kira_landlock.c:1883`, and `kira_run.c` (20 launcher scratch sites) — unify onto `kira_huge_buf_t` / caller scratch buffers.
3. **Pure `0-float` Q16.16 Geometry & Pacing (`src/runtime/apple/kira_ios_uikit_bridge.c:288-371,489-524,2075-2105`):**
   Replace the 33 `double`/`isfinite` lines in hot view/touch/pacing paths with overflow-checked 64-bit integer Q16.16 math (`clamp_q16_points_to_px_q16`), removing FPU/MXCSR sensitivity.
4. **Close Remaining 4-Clause Contract & Init-Before-Free Gaps:**
   - Add formal contracts to `include/kira_hugepage.h:223,290,310` guaranteeing `*out` zeroed on `false` return, and zero-init `kira_huge_buf_t` at `kira_vk_sync2.c:4705,6315,6841`.
   - Backfill contracts in `kira_android_binder_rpc.c` (37), `kira_apk_manifest.c` (30), `kira_apk.c` (7), and `kira_dex.c` (2: `rd_le32`, `is_ascii_digit`).
   - Move `kira_ll_ruleset_init()` callers (`kira_landlock.c:506`, `19,024 B`) onto `kira_ll_ruleset_init_at()` (`< 4 KiB`), and add caller-scratch `kira_elr_build_stack_scratch()` (`kira_elf_loader.c:2004`).

---

## 4. Verification & Proof-Harness Roadmap (P1/P2)

1. **`tests/runtime/test_truss_proof_replay.c`** (wire into `make test-exec`): deterministic replayable seed vectors verifying FNV-1a64/SHA-256 `proof_digest` / `chained_proof` trailers across PE, SDB, Hive, Sync2, SPIR-V, and `kira_elf_sym.c` (`kira_elfsym_selftest_with_proof`); bit-flipping any step must fail closed.
2. **`tests/runtime/test_int8_lsm_guards.c`** (wire into `make test-exec`): enforces `0-float` compilation, `[0..126]`/`127` fail-closed saturation, AVX2-vs-scalar bit-exact parity, and non-zero risk propagation.
3. **Close `AXML` / `SDB` / `HIVE` Parser Coverage & Wire `tests/runtime/test_hugepage_rss.c`:** add binary `AXML`, `SDB` `TAG_INDEX_BITS`, and `HIVE` `seq1 != seq2` `.LOG` recovery regressions to `make test-exec` / `make security-audit`; wire orphaned `test_hugepage_rss.c` with `6 MiB` / `16 MiB` / `4 MiB + 1 B` churn, full-range `MADV_DONTNEED` zero-fill checks, and `SIZE_MAX` overflow rejection.
4. **Refresh `docs/contracts/contract_proof.json`** (currently anchored at `cd00299`) to include all audited runtime modules, and scrub the 24 remaining `Study`/`Layer` comment labels in `kira_dxvk.c`, `kira_gamemode.c`, and `kira_steam_compat.c`.

---

## 5. Doc Hygiene Notes Caught During Audit

- `docs/research/QNA_INDEX.md:5` heading reads `82 OS Subsystems Complete` while the table reaches Study `158` (updated in this commit).
- `docs/research/158_GOLD_ARCHIVE_MODERN_LAYER3_QNA.md`: Lane 2 computed mean is `86.75` (printed `87.0`) and Lane 9 is `91.25` (printed `91.0`); the `+0.25`/`-0.25` cancel so the overall `86.45` mean is exact.
