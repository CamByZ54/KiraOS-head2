# KiraOS Runtime Architect Blueprints & Formal Contract Synthesis (2026-12-20)

## Scope & Verified Baseline

All **78 live ISO C11 modules** under `src/runtime/{apple,win32,android,core,gpu,abi,io,vm}/` were audited across 10 disjoint architect lanes against `docs/research/QNA_INDEX.md`, `llm.asm` principles (2 MiB HugePage / `include/kira_hugepage.h`, AVX2 INT8×INT8, zero-float INT8 anomaly guards), and `truss` formal contract principles (`requires` / `ensures` / `terminates` / `effects` plus replayable fuzz/proof harnesses).

- **Compile gate:** `78/78` files pass `gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536 -Iinclude -c` with **0 errors**, **0 warnings**, **0 VLAs**, and **0 stack frames `>= 64 KiB`**.
- **Design invariants:** Pure ISO C11, **no artificial 4 MiB binary cap**, 2 MiB `MADV_HUGEPAGE` backing where hot arenas benefit from TLB consolidation, and zero-float integer paths for kernel-adjacent and admission-gate logic.

## 1. Peak Stack-Frame Telemetry (`-fstack-usage` / `-Wstack-usage`)

Zero functions approach the `65,536 B` ceiling. The largest frames are predominantly selftests, with a small set of production functions above `8 KiB` worth keeping off recursive or small-stack paths:

| Lane | Module & Function | Line | Bytes | Notes |
| :--- | :--- | ---: | ---: | :--- |
| Win32 Core | `src/runtime/win32/kira_pe.c` (`kira_pe_selftest_layer3`) | 3665 | 21,488 | static, test-only |
| Android ART | `src/runtime/android/kira_android_art.c` (`kira_art_layer3_selftest`) | 1256 | 20,992 | static, test-only |
| ABI | `src/runtime/abi/kira_abins.c` (`kira_abins_layer3_selftest`) | 973 | 20,784 | static, test-only |
| Apple Core | `src/runtime/apple/kira_macho.c` (`kira_macho_selftest`) | 2890 | 19,488 | static, test-only |
| Core Sandbox | `src/runtime/core/kira_landlock.c` (`kira_ll_ruleset_init`) | 493 | 19,024 | static, returns struct by value |
| Apple Core | `src/runtime/apple/kira_macho.c` (`kira_macho_parse_slice_fd`) | 1095 | 16,784 | dynamic,bounded (`win[]` buffer) |
| Apple Metal | `src/runtime/apple/kira_metal_vk.c` (`kira_metal4_cache_load`) | 2461 | 16,800 | static (`chunk[]` buffer) |
| Apple Metal | `src/runtime/apple/kira_metal_vk.c` (`kira_metal4_cache_store`) | 2327 | 16,736 | static (`chunk[]` buffer) |
| Core ELF | `src/runtime/core/kira_elf_loader.c` (`kira_elr_build_stack`) | 1291 | 16,640 | static, production |
| Core ELF | `src/runtime/core/kira_elf_loader.c` (`kira_elr_map_elf_arena`) | 1585 | 8,944 | upper bound, production |
| Android APK | `src/runtime/android/kira_apk.c` (`scan_central_directory`) | 413 | 8,432 | static, production |
| Core Net/Sys | `src/runtime/core/kira_shot.c` (`kira_shot_inspect_fd`) | 538 | 8,384 | static, production |
| Core Net/Sys | `src/runtime/core/kira_pwa.c` (`kira_pwa_build_argv`) | 1640 | 8,064 | static, production |
| Android IPC | `src/runtime/android/kira_waydroid.c` (`kira_waydroid_ctrl_load_cfg`) | 1929 | 7,664 | static, production |

**Immediate refactor target:** Convert `kira_ll_ruleset_init` (`src/runtime/core/kira_landlock.c:493`) from by-value struct return to a caller-provided out-parameter to eliminate the `19,024 B` stack-copy pressure across deep sandbox call chains.

## 2. Priority Security & Formal Contract Findings

1. **Fail-open SUD trapping (`src/runtime/apple/kira_darwin_abi.c:341-351`)** — `kira_sud_should_trap` returns `false` when `mode == ON` and `excl_start`/`excl_len` is zero or overflows. Corrupt region state must fail closed (`return true`).
2. **Unproven binary-search partition (`src/runtime/apple/kira_darwin_abi.c:186-205`)** — `kira_darwin_syscall_lookup` hardcodes `hi = 32U` with no `_Static_assert` proving `k_darwin_syscall_lut[0..31]` are strictly sorted BSD entries.
3. **Postcondition mismatch on cache corruption (`src/runtime/apple/kira_metal_vk.c:2457` vs. `:2519-2555`)** — `kira_metal4_cache_load` documents that it zeroes `out_spirv` on corruption, yet early returns on bad magic (`:2521`), version/key mismatch (`:2526`), truncated size (`:2547`), and hash mismatch (`:2554`) leave `out_spirv` untouched.
4. **Unbounded symbol scan (`src/runtime/apple/kira_trie_bind.c:223,233`)** — `kira_trie_lookup_symbol` calls `strlen(symbol)` without a caller `max_sym_len` bound or `requires:` cap.
5. **Non-recursion contract contradiction (`src/runtime/win32/kira_vdf.c:512,541,554`)** — `kira_vdf_free` claims purely iterative traversal yet falls back to recursive `kira_vdf_free(ch)` when worklist allocation fails.
6. **Silent import-table truncation (`src/runtime/win32/kira_pe.c:502-557,624-686`)** — `parse_import_directory` (cap `128U`) and `parse_delay_import_directory` (cap `64U`) return `KIRA_PE_OK` when hitting the cap without flagging truncation or validating trailing descriptors.
7. **Duplicate-element spoofing & missing CD/LFH parity (`src/runtime/android/kira_apk_manifest.c:204,241,486`, `src/runtime/android/kira_apk.c:413,564,915`, `src/runtime/android/kira_android_art.c:1043-1165`)** — Duplicate `<manifest>` / `<uses-sdk>` elements overwrite silently (last-write-wins); `kira_apk_verify_signing_block` skips digest/X.509 checks and assumes first CD LFH offset `== 0`; `kira_art_validate_dm_profile` sets `out->valid = true` without verifying compression method, CRC32, `pro\0` magic, or unexpected extra entries.
8. **Uncontracted IPC / ADB / GPU helpers (`src/runtime/android/kira_binder.c:32-194`, `src/runtime/android/kira_android_binder_rpc.c:43-226,1539`, `src/runtime/android/kira_adb.c:31,112-144`, `src/runtime/android/kira_gpu_ioctl.c:94-112`)** — 24 parcel primitives in `kira_binder.c` and 21 path/URI helpers in `kira_android_binder_rpc.c` lack `requires`/`ensures`/`terminates`/`effects` headers.
9. **Unwired zero-float INT8 guards (`src/runtime/core/kira_ebpf_elf.c:141`, `src/runtime/core/kira_elf_dyn.c:104`, `src/runtime/core/kira_elf_reloc.c:179`)** — `ebpf_prog_anomaly_guard_i8`, `elfdyn_security_anomaly_guard_i8`, and `reloc_entry_anomaly_guard_i8` are defined with contracts but never invoked in runtime paths or selftests.
10. **Unbounded NUL-terminated JSON input (`src/runtime/core/kira_oci_image.c:200,542,1040,1226`)** — `kira_oci_parse_manifest` and `kira_oci_parse_index` take `const char *json` without an explicit `size_t len` parameter. Similarly, `kira_gaming_scan_vulkan_icds` (`src/runtime/win32/kira_gaming.c:889-955`) relies on `strstr`-based `json_extract_string` (`:422-474`) instead of a depth-aware lexer.
11. **Coarse network/input parser contracts (`src/runtime/core/kira_vpn.c:671,704,865`, `src/runtime/core/kira_dhcp.c:855`, `src/runtime/core/kira_hid.c:264`, `src/runtime/core/kira_sockmon.c:299`)** — Generic boilerplate contract text omits exact truncation rules (DHCP Options 108/114), HID report depth limits, and IPv4/IPv6 delimiter invariants.

## 3. Replayable Fuzz & Proof Coverage Gaps

- **Zero standalone fuzz harnesses:** `kira_ipa.c`, `kira_plist.c`, `kira_mac_bundle.c`, `kira_metal_vk.c`, `kira_argbuf_vk.c`, `kira_trie_bind.c`, `kira_mesh_icb.c`, `kira_scene_fsm.c`, `kira_vdf.c`, `kira_oci_image.c`, `kira_flatpak.c`, `kira_compat_capsule.c`, `kira_portal_fd.c`, `kira_shot.c`, `kira_uad.c`, `kira_vk_desc.c` (also zero selftests), `kira_vk_sync2.c`, and `kira_vulkan_pipeline.c`.
- **Partial fuzz coverage requiring expansion:** `tests/runtime/test_adversarial_apple.c` omits `kira_darwin_abi`, `kira_mach_bridge`, and `kira_mach_guard`; `tests/runtime/test_adversarial_elf_core.c` omits `kira_elr_build_stack`, `kira_elr_map_elf_arena`, `kira_proto_vm`, and `kira_obj_table`.
- **Differential chunk-split fuzzing needed:** `kira_dxvk_cache_preflight_file` (`src/runtime/win32/kira_dxvk.c:904-1158`) vs. `kira_dxvk_cache_inspect` across ring-buffer wrap boundaries; `kira_steam_parse_acf_n` (`src/runtime/win32/kira_steam_compat.c:1307-1467`) duplicate-key overwrite and `openat2(RESOLVE_BENEATH)` equivalence.

## 4. High-ROI Real OS Upgrades (Beyond Linux-Skin)

1. **Kernel-enforced cross-OS execution primitives**
   - Wire `kira_sud_region_t` (`src/runtime/apple/kira_darwin_abi.c`) to real Linux `PR_SET_SYSCALL_USER_DISPATCH` trapping instead of policy simulation.
   - Add `SO_PEERSEC` SELinux context verification and real per-container `BINDER_CTL_ADD` instance provisioning alongside `SO_PEERCRED` in `src/runtime/android/kira_binderbox.c:796`.
   - Extend `kira_pe.c` beyond section/CFG validation to live IAT/delay-import thunk resolution, TLS callback execution, and `.pdata`/SEH unwind registration.
   - Wire `kira_gm_step_contract` (`src/runtime/win32/kira_gamemode.c:1944`) directly to a live `epoll`+`pidfd` ADPF frame-deadline loop (with cgroup v2 `cpu.uclamp` / `/dev/ntsync` integration), and bind `kira_ebpf_exec` (`src/runtime/core/kira_ebpf_elf.c:414`) to a once-verified sealed program descriptor.
2. **Unified 2 MiB HugePage / mTHP arena consolidation (`include/kira_hugepage.h`)**
   - Replace per-call `mmap`/`munmap` churn in `kira_dxvk.c:973` and `kira_gaming.c:1817` with persistent per-session 2 MiB THP pools reclaimed via `MADV_DONTNEED`.
   - Extend `kira_huge_alloc_tier` to currently unbacked modules: `kira_argbuf_vk.c`, `kira_trie_bind.c`, `kira_mesh_icb.c`, `kira_scene_fsm.c`, `kira_vdf.c`, `kira_apk.c`, `kira_apk_manifest.c`, `kira_binder.c`, `kira_android_binder_rpc.c`, `kira_oci_image.c`, `kira_flatpak.c`, `kira_cgroup.c`, `kira_ebpf_elf.c`, `kira_vk_mem.c` (replace raw `calloc` at `:555`), and slab-packed `kira_fhr_ring.c`.
   - Upgrade raw `<2 MiB` `mmap` in `src/runtime/apple/kira_mach_bridge.c:2444` to `kira_huge_alloc_tier()` with `MADV_DONTFORK` isolation.
3. **Zero-float fixed-point & AVX2 INT8×INT8 guard parity**
   - Migrate remaining non-comment floating-point paths to deterministic Q16.16/INT64 integer math: `kira_ios_uikit_bridge.c` (26 hits), `kira_plist.c:1717` (`strtod`), `kira_hud.c` (32 hits), `kira_gamepad.c` (46 hits), and `kira_shader.c:1067` (`kira_shader_cache_hit_rate` → basis-points).
   - Wire the 3 dormant INT8 guards (`ebpf_prog_anomaly_guard_i8`, `elfdyn_security_anomaly_guard_i8`, `reloc_entry_anomaly_guard_i8`) as fail-closed admission gates, and add runtime-dispatched AVX2 (`_mm256_maddubs_epi16`) with scalar ISO C11 fallback for burst scoring in `kira_mach_guard.c:1422-1435`, `kira_adb.c`, `kira_gpu_ioctl.c`, and OCI/Flatpak/capsule admission gates.
4. **Cross-OS binary execution priority order**
   1. **Native fail-closed admission:** Close `kira_darwin_abi.c` SUD fail-open, `kira_metal_vk.c` corruption zeroing, `kira_apk_manifest.c` duplicate-tag spoofing, and `kira_oci_image.c` length-bounded JSON parsing.
   2. **Live execution hooks:** Real `PR_SET_SYSCALL_USER_DISPATCH`, `SO_PEERSEC`+`BINDER_CTL_ADD`, Win32 IAT/TLS/SEH binding, and sealed eBPF descriptors.
   3. **Replayable proof closure:** Add deterministic fuzz corpora and `KTP3`/SHA-256 proof receipts to `kira_vk_desc.c`, `kira_vdf.c`, `kira_ipa.c`, `kira_plist.c`, `kira_oci_image.c`, `kira_shot.c`, and `kira_uad.c`.
   4. **Memory & SIMD polish:** Persistent 2 MiB THP pools, zero-float Q16.16 migrations, and AVX2 INT8×INT8 burst scoring.
