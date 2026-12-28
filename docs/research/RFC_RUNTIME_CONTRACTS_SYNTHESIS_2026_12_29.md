# RFC: Cross-OS Runtime Contracts, Memory-Tier & Security Synthesis (2026-12-29)

**Status:** Draft (local architecture synthesis)  
**Scope:** `src/runtime/*`, `include/kira_hugepage.h`, `docs/contracts/contract_proof.json`  
**Standards:** ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), `0` stack frames `>= 64 KiB` (`-Wstack-usage=65536`), `2 MiB MADV_HUGEPAGE` backing tiers, `0-float` INT8 LSM guards (`[0..126]` / `127` fail-closed), formal 4-clause contracts (`requires` / `ensures` / `terminates` / `effects`). No artificial memory ceiling applies to runtime arenas or mapped binary images.

---

## 1. Executive Summary

A 10-domain read-only audit of the live C11 runtime across Win32 Core, Win32 Gaming, GPU Runtime, Apple Mach-O/dyld4, Apple Darwin/iOS/Metal-VK, Android APK/DEX/ART16, Android Waydroid/Binder/Keystore, Core ELF Loader/Symbols, Core Security/Sandbox/Isolation, and ABI/IO/HugePage/Proof established the following baseline:

- **Stack hygiene:** `0` frames `>= 64 KiB` across all audited translation units. Largest measured frame is `25,360 B` (`kira_macho.c` selftest).
- **Artificial memory caps:** `0` active `4 MiB` caps in executable `.c`/`.h` code (one stale documentation mention remains in an older research note).
- **Contract & HugePage penetration:** `13,727` contract clause hits in `src/runtime/` and `466` HugePage/MADV_HUGEPAGE hits across `src/runtime/` and `include/`.
- **Proof freshness:** `docs/contracts/contract_proof.json` (`kiraos.contract_proof.v1`) is stale by 16 days (`2026-12-13T16:16:32Z`, commit `cd00299`, `128,000` fuzzer inputs, `242` passing checks, `0` failures).

Three **P0** correctness/fail-open defects require immediate remediation before adding further compatibility surface, followed by **P1** unification of AVX2 INT8xINT8 LSM scoring, wiring of dormant INT8 guards, removal of remaining executable floating-point paths, and concrete kernel-level OS upgrades.

---

## 2. Prioritized Defect & Contract Matrix

### 2.1 P0 — Fail-Open & Missing-Contract Defects

| Priority | Location | Symbol / Area | Defect Summary | Required Fix |
| :--- | :--- | :--- | :--- | :--- |
| **P0** | `src/runtime/win32/kira_pe.c:6034–6177` | `kira_pe_verify_delay_bound_chain` | Inspects only the first delay-IAT slot; silently skips `slot_val <= info->image_base`; returns `KIRA_PE_OK` when `cfg_required && out->cfg_verified_count == 0U`. | Iterate all valid delay-IAT slots, fail closed on invalid/out-of-range slot values, and return an error when `cfg_required` is set with zero verified CFG targets. |
| **P0** | `src/runtime/android/kira_android_art.c:1845–1861` | `kira_art_audit_log_replay_verify` | Skips `prev_chain` verification at index `i == 0U` instead of anchoring against the genesis seed. | Enforce `prev_chain == 0x9E3779B97F4A7C15ULL` on entry `0` before stepping the hash chain. |
| **P0** | `src/runtime/exec/kira_exec_macho64.c:74–185,247` | Mach-O 64-bit exec loader | Bypasses `kira_hugepage.h`; `0` formal contract blocks; omits `maxprot` bitmask checks, `initprot <= maxprot`, per-section bounds, and VM overlap checks. | Add full 4-clause contracts, route arena allocations through `kira_huge_alloc_tier()`, and enforce segment/section protection and non-overlap invariants. |
| **P0** | `src/runtime/exec/kira_exec_elf64.c` | ELF64 exec loader | Bypasses `kira_hugepage.h`; `0` formal contract blocks. | Add full 4-clause contracts and back mapped ELF load arenas through `kira_huge_alloc_tier()`. |

### 2.2 P1 — SIMD Unification, Dormant Guards, Remaining FP Paths & Missing Contracts

1. **Unify AVX2 `INT8xINT8` LSM scorer (`include/kira_lsm_simd.h`):**  
   Currently absent. `kira_pe.c:2167` and `kira_reg.c:3332` use saturating `_mm256_maddubs_epi16` gated by `__builtin_cpu_supports`, while `kira_shimdb.c:3659` uses exact widening `int32_t` with explicit CPUID + `XGETBV(0)`. GPU, ABI/IO, and `kira_dyld_cache.c` remain scalar-only. Extract a shared header using exact widening `int32_t`, explicit CPUID + `XGETBV(0)` runtime dispatch, and a deterministic scalar fallback.

2. **Wire dormant `0-float` INT8 guards into live hot paths:**  
   - `elr_lsm_load_anomaly_guard_i8()` (`src/runtime/core/kira_elf_loader.c:1654`) is currently selftest-only.
   - `elfdyn_security_anomaly_guard_i8()` (`src/runtime/core/kira_elf_dyn.c:104`) has `0` call sites.
   - `reloc_entry_anomaly_guard_i8()` (`src/runtime/core/kira_elf_reloc.c:179`) has `0` call sites.
   - `kira_apk_zip_pressure_i8` / `kira_apk_rss_guard_i8` (`src/runtime/android/kira_apk.c`) are selftest-only.
   - Add INT8 LSM guards to `kira_android_binder_rpc.c`, `kira_vk_desc.c`, `kira_vdf.c`, `kira_dyld_cache.c`, and `kira_apk_manifest.c`.

3. **Eliminate remaining executable floating-point / `strtod` paths:**  
   - `src/runtime/gpu/kira_shader.c:1067` — `kira_shader_cache_hit_rate` returns `double` (replace with integer basis-point or Q16 fixed-point rate).
   - `src/runtime/apple/kira_ios_uikit_bridge.c` — `24` lines using `double` (`clamp_cgfloat_to_q16`, `validate_frame_pacing_fp`, etc.).
   - `src/runtime/apple/kira_plist.c` — `21` lines using `double` / `strtod` (`xml_parse_real_str`, `xml_parse_date_str`, etc.).  
   All other audited runtime modules are already `0-float` in executable code.

4. **Backfill missing 4-clause contracts:**  
   - `include/kira_hugepage.h` (`6/15` documented; `9` missing).
   - `include/kira_cgroup.h` (`0` contracts in header).
   - `include/kira_fast_acl.h` (`0` contracts in header).
   - `src/runtime/io/kira_uring_netpipe.c` (`77/80`; missing `kira_l3_mdl_pack_sg`, `kira_l3_mdl_pack_token`, `kira_l3_mdl_next_gen`).
   - `src/runtime/exec/kira_exec_elf64.c` (`0`) and `src/runtime/exec/kira_exec_macho64.c` (`0`).

### 2.3 P2 — HugePage Tiering & Proof Replay Hygiene

- `include/kira_hugepage.h`: `kira_huge_alloc()` skips `64 KiB` / `512 KiB` mTHP tiers; `kira_huge_alloc_tier()` discards the return value of `MADV_DONTFORK`.
- Refresh `docs/contracts/contract_proof.json` to schema v2 against the current HEAD commit.
- Add standalone regression tests: `tests/runtime/test_int8_lsm_guards.c` and `tests/runtime/test_truss_proof_replay.c`.

---

## 3. Domain Audit Coverage & Largest Stack Frames

All 10 audited domains report **`0` frames `>= 64 KiB`**.

| Domain | Files Audited | Contract Coverage Notes | Largest Stack Frame |
| :--- | :--- | :--- | :--- |
| Win32 Core | `kira_pe.c`, `kira_reg.c`, `kira_shimdb.c` (no `kira_wow64*.c`) | `95/95`, `153/153`, `66/66` | `kira_pe_selftest_layer3_impl` (`10,832 B`) |
| Win32 Gaming | `kira_dxvk.c`, `kira_vdf.c`, `kira_gamemode.c`, `kira_steam_compat.c`, `kira_gaming.c` (no `kira_d3d*.c`) | `146/146`, `32/32`, `61/61`, `77/77`, `52/52` | `< 64 KiB` |
| GPU Runtime | `kira_shader.c`, `kira_shader_spirv.c`, `kira_vk_desc.c`, `kira_vk_mem.c`, `kira_vk_sync2.c`, `kira_vulkan_pipeline.c` | `52/52`, `87/87`, `29/29`, `91/91`, `170/170`, `113/113` | `< 64 KiB` |
| Apple Mach-O/dyld4 | `kira_macho.c`, `kira_dyld4_fixups.c`, `kira_dyld_cache.c`, `kira_trie_bind.c`, `kira_exec_macho64.c` (no `kira_codesign*.c`) | `0` in `kira_exec_macho64.c`; others audited | `kira_macho_parse_slice_fd` (`16,688 B`), `kira_dyld4_fixups.c` selftest (`14,736 B`) |
| Apple Darwin/iOS/Metal-VK | `kira_ios_sandbox.c`, `kira_ios_uikit_bridge.c`, `kira_ipa.c`, `kira_mac_bundle.c`, `kira_mach_bridge.c`, `kira_mach_guard.c`, `kira_macho.c`, `kira_metal_vk.c`, `kira_plist.c` | `825/825` top-level functions | `kira_macho.c` selftest (`25,360 B`) |
| Android APK/DEX/ART16 | `kira_apk.c`, `kira_apk_manifest.c`, `kira_dex.c`, `kira_art16_gate.c`, `kira_android_art.c`, `kira_waydroid_art.c`, `kira_exec_dex_vm.c` (no `kira_oat*.c`) | `kira_android_art.c` genesis-seed gap | `kira_art_layer3_selftest` (`23,360 B`) |
| Android Waydroid/Binder/Keystore | `kira_waydroid.c`, `kira_waydroid_art.c`, `kira_binder.c`, `kira_binderbox.c`, `kira_android_binder_rpc.c`, `kira_android_keystore.c`, `kira_android_selinux.c` (`20,868` LOC; no `kira_ashmem*.c`) | `100/100`, `18/18`, `15/15`, `76/76`, `13/13`, `124/124`, `92/92` | `kira_binder_view_selftest` (`14,320 B`), `kira_selinux_selftest` (`13,056 B`) |
| Core ELF Loader/Symbols | `kira_elf_dyn.c`, `kira_elf_ldso.c`, `kira_elf_loader.c`, `kira_elf_reloc.c`, `kira_elf_sym.c`, `kira_exec_elf64.c` | `16/16`, `50/50`, `40/40`, `20/20`, `35/35`, `0` in `kira_exec_elf64.c` | `kira_elf_wx_selftest` (`25,072 B`), `kira_elr_build_stack` (`16,640 B`) |
| Core Security/Sandbox/Isolation | `kira_ns.c`, `kira_seccomp.c`, `kira_landlock.c`, `kira_portal_fd.c`, `kira_cgroup.c`, `kira_fast_acl.c`, `kira_obj_table.c` | `66`, `70`, `76`, `54`, `39`, `48`, `57` | `kira_ll_ruleset_init` (`19,024 B`; prefer `kira_ll_ruleset_init_at`), `kira_fast_acl_selftest` (`12,400 B`) |
| ABI/IO/HugePage/Proof | `kira_abins.c`, `kira_fault_bridge.c`, `kira_uring_netpipe.c`, `include/kira_hugepage.h`, `docs/contracts/contract_proof.json`, `docs/research/QNA_INDEX.md` | `40/40`, `49/49`, `77/80`, `6/15` | `kira_abins_layer3_selftest` (`20,768 B`), `kira_unp_selftest` (`16,288 B`), `kira_fb_layer3_selftest` (`14,224 B`) |

---

## 4. High-ROI Real OS Upgrades (Beyond Linux-Skin)

These upgrades replace shim-level checks with authentic OS-kernel, cryptographic, and loader semantics:

1. **Apple Code Signing (`kira_codesign.c`):** Implement `CS_SuperBlob` / `CodeDirectory` parsing and SHA-256 CDHash verification so Mach-O images carry cryptographic identity enforcement rather than structural checks alone.
2. **Android APK Signing Block (`kira_apk_verify_signing_block`):** Implement full V2/V3 digest and signature verification over archive sections, plus fail-closed `RES_XML_RESOURCE_MAP_TYPE` and duplicate string-pool checks in `kira_apk_manifest.c`.
3. **Android DEX v041 Support:** Advance `KIRA_DEX_VERSION_MAX` in `kira_dex.c` to cover v041 container layouts with strict header and section bounds checks.
4. **Linux Kernel Hardening Chain:** Integrate `SO_PEERPIDFD`, `mseal(2)` immutable mappings, `MADV_GUARD_INSTALL`, `clone3(CLONE_INTO_CGROUP)`, and `LANDLOCK_RESTRICT_SELF_TSYNC` into the sandboxed exec transition path.
5. **Unified ELF Relocation & 16 KiB Page Parameterization:** Unify `DT_RELR`, TLS, and IFUNC resolution in `kira_elf_reloc.c`, and parameterize `AT_PAGESZ` in `kira_elf_loader.h` for 16 KiB-page targets.
6. **Win32/Valve Runtime Hardening:**
   - `kira_vdf.c`: strict duplicate-key and slot-limit rejection, plus zero-on-error cleanup.
   - `kira_reg.c:1878`: enforce `MADV_DONTFORK` on mapped hive arenas.
   - `kira_dxvk.c`: verify SHA-256 manifest digests before loading cached shader/pipeline state.
7. **Metal-to-Vulkan HugePage Adoption:** Replace `13` raw `calloc()` calls in `src/runtime/apple/kira_metal_vk.c` with `kira_huge_alloc_tier()`.

---

## 5. Cross-OS Binary Execution Priorities

1. **Close P0 loaders & fail-open guards first:** `kira_pe_verify_delay_bound_chain`, `kira_art_audit_log_replay_verify`, `kira_exec_macho64.c`, and `kira_exec_elf64.c`.
2. **Extract `include/kira_lsm_simd.h` and wire dormant INT8 guards:** Establish one deterministic, widening `int32_t` AVX2+scalar scorer across PE, Registry, ShimDB, ELF, APK, Binder RPC, and Vulkan descriptors.
3. **Complete kernel-backed signing & isolation:** Ship `kira_codesign.c`, APK V2/V3 digest verification, `DT_RELR`/TLS/IFUNC relocation, and the `mseal(2)` / `MADV_GUARD_INSTALL` / `LANDLOCK_RESTRICT_SELF_TSYNC` exec hardening chain.
4. **Convert remaining FP sites & refresh proofs:** Replace `double`/`strtod` in `kira_shader.c`, `kira_ios_uikit_bridge.c`, and `kira_plist.c`, add `test_int8_lsm_guards.c` and `test_truss_proof_replay.c`, and regenerate `docs/contracts/contract_proof.json` (v2).
