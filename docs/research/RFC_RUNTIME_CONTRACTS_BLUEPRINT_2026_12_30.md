# RFC: 10-Architect Runtime Contracts, HugePage & Cross-OS Blueprint (2026-12-30)

**Scope:** 56 live C11 modules across `src/runtime/{android,apple,win32,gpu,core,abi,io,vm}/` (baseline commit `874e8b1`), cross-referenced against `docs/research/QNA_INDEX.md`, `llm.asm` (`2 MiB MADV_HUGEPAGE`, zero artificial `4 MiB` cap, 0-float INT8 LSM guard `[0..126]` / `127` fail-closed), and `truss` (4-clause `requires`/`ensures`/`terminates`/`effects` contracts + replayable fuzz invariants).

## Executive Baseline

- **Stack frames `>= 64 KiB`:** **0** confirmed across all audited translation units (Android Core compiled with `-Wstack-usage=65536`; Core Networking/Policy compiled with `-Wstack-usage=16384`; remaining lanes statically audited with `_Static_assert` guards).
- **Artificial `4 MiB` caps:** **0** active production caps across all 10 lanes (`DEX=64 MiB`, `Binder=16 MiB`, `ELF=64 MiB`, `OCI=4 GiB`).
- **4-clause contracts:** High coverage across all 10 lanes; targeted gaps identified below (`kira_vpn_parse_config`, `kira_fast_acl.c` handle helpers, `kira_intent_dispatch`, `kira_binder_parcel_{write,read}_f32`).

## Priority P0 Findings (Fix First)

| Priority | File & Function | Finding | Concrete Fix |
| :--- | :--- | :--- | :--- |
| P0 | `src/runtime/apple/kira_ipa.c:421` (`ipa_int8_risk_guard_allows`) | Allows fail-closed sentinel `127` when `max_allowed == 127` | Reject `risk_score >= 127U` unconditionally |
| P0 | `src/runtime/abi/kira_fault_bridge.c` (`kira_fb_storm_guard_update`) | `delta_q7 == 127` does not trip immediately when `prev == 0` (`next = 127 >> 3 = 15`) | Trip immediately (`storm.tripped = 1; return false`) on `delta_q7 == 127` |
| P0 | `src/runtime/io/kira_uring_netpipe.c:2012,2647,2667` | `memory_order_relaxed` on `port->tail`/`port->head` risks reordering under concurrent producers | Upgrade to `acquire`/`release` pairing matching Vyukov/SPSC invariants |
| P0 | `src/runtime/gpu/kira_shader_spirv.c` (`kira_spv_check_op_desc`) | Returns `KIRA_SPV_OK` when `desc == NULL` (permits unknown opcodes) | Fail closed on unknown opcode descriptors |
| P0 | `src/runtime/android/kira_waydroid_art.c` (`kira_wart_audit_elf16k`) | Missing `p_offset + p_filesz <= elf_len` check on truncated payloads | Add overflow-safe payload bounds validation |
| P0 | `src/runtime/android/kira_binder.c:1357` (`kira_binder_view_channel_init`, `g_sm_pins`) | `rw_base`/`ro_base` alias the same pointer; `g_sm_pins` leaks on `sm_remove` | Back with distinct sealed `memfd` mappings; clear pin entry on removal |
| P0 | `src/runtime/apple/kira_macho.c` / `kira_dyld4_fixups.c` / `kira_dyld_cache.c` / `kira_trie_bind.c` | Divergent proof magics (`"KRP1"`, `"KTRA"`, `"KMSP"`); `kira_mac_bundle.c` emits none | Unify onto a single `KIRA_TRUSS_APPLE_MAGIC` + SipHash-2-4-128 chain |

## P1 Architectural Gaps (0-Float, INT8 Guard Wiring & HugePage Migration)

- **0-Float Violations (3 files):**
  - `src/runtime/gpu/kira_shader.c:1067` (`double kira_shader_cache_hit_rate`) — replace with integer bps / Q16.16.
  - `src/runtime/apple/kira_ios_uikit_bridge.c` (`clamp_cgfloat_to_q16`, `validate_frame_pacing_fp`) — replace `<math.h>`/`double` with pure Q16.16 fixed-point.
  - `src/runtime/apple/kira_plist.c` (`xml_parse_real_str`, `bplist_decode_real_val`, `strtod`/`isnan`/`isinf`) — isolate software float bit-parsing without host FP math for deterministic parsing.
- **Unwired / Misaligned `[0..126]` / `127` INT8 LSM Guards:**
  - Dead (never invoked): `elfdyn_security_anomaly_guard_i8` (`kira_elf_dyn.c`), `reloc_entry_anomaly_guard_i8` (`kira_elf_reloc.c`), `ebpf_prog_anomaly_guard_i8` (`kira_ebpf_elf.c`).
  - Missing entirely: `kira_oci_image.c`, `kira_vdf.c`, `kira_vk_desc.c`, `kira_argbuf_vk.c`, `kira_mesh_icb.c`, `kira_scene_fsm.c`.
  - Misaligned fail-closed sentinel (`!= 127` or clamped `[-127..127]` or saturating to `127`): `kira_art_lsm_guard_score_i8` (emits `0..100`), `plist_complexity_guard_int8` (triggers at `100`), `kira_darwin_abi.c:718` (`100`), `kira_ios_uikit_bridge.c:2937` (`[-127..127]`), `kira_mach_bridge.c:3661` (`int32_t`), `dxvk_cache_residency_should_reclaim_i8`, `kira_l3_obj_score_guard_i8`, `kira_pvm_anomaly_score_i8`.
  - `kira_elfsym_lookup` passes hardcoded `chain_probes=0u` (disabling probe-flood scoring); `lookup_gnu`/`sysv` bypass the guard.
- **Non-HugePage Heap & Raw `mmap` Sites:**
  - `kira_run.c` (18 `malloc`/`calloc` sites), `kira_metal_vk.c` (13 `calloc` sites + 64 KiB tier), `kira_vdf.c` (6 `malloc`/`calloc`/`realloc` sites; `kira_vdf_parse` passes `arena=NULL`), `kira_apk_manifest.c` (`malloc`/`realloc` string/res pools), `kira_apk.c:440` (`find_eocd`), `kira_art_stride_arena_alloc` (`calloc`), `kira_elf_sym.c` (`realloc`/`malloc`/`calloc`), `kira_vpn.c`/`kira_cgroup.c`/`kira_flatpak.c`/`kira_pwa.c`.
  - Raw `mmap` missing `MADV_HUGEPAGE` for `>= 2 MiB`: `kira_pe.c:4127,5148`, `kira_reg.c:1879`, `kira_shimdb.c:3384`, `kira_mach_bridge.c:2593`.
  - Explicit `KIRA_HUGE_TIER_NONE` in `kira_dxvk.c:4859,5812` and 64 KiB tiers in `kira_ipa.c:1231`, `kira_ios_sandbox.c:5666`.
- **Missing 4-Clause Formal Contracts:**
  - `kira_vpn_parse_config` (`kira_vpn.c:1169`), `kira_l3_hns_*` / `kira_l3_handle_*` / `kira_l3_next_gen` (`kira_fast_acl.c:1531-1679`), `kira_intent_dispatch` (`kira_android_binder_rpc.c`), `kira_binder_parcel_{write,read}_f32` (`kira_binder.c`).
- **Path, Parser & Input-Bound Hardening:**
  - `kira_art_validate_dm_profile` & `kira_apk.c` (`scan_central_directory`/`verify_local_header_match`): enforce full LFH↔CD parity and reject duplicate ZIP entry names.
  - `kira_art_oat_parse`: enforce Adler-32 internally; `kira_dex_parse`: add SHA-1, `map_list` item-type, and section-overlap checks.
  - `kira_aab_path_is_safe`: reject double-encoded `%252e`; `kira_zygote_parse_spawn_args`: reject unknown `--*` flags.
  - `kira_gaming.c:422` (`json_extract_string`): replace raw `strstr()` with structured JSON key parsing; unify `has_shell_metachar` (5 vs 17 chars).
  - `kira_compat_capsule.c` (`is_safe_actmap_path`, `compat_capsule_anomaly_score_i8`): reject `.`/`//`/trailing `/` and DOS/ADS names; add case-insensitive `DYLD_INSERT_LIBRARIES`.
  - `kira_cros_mvm.c` (`validate_rootfs_path`): match `abins_segment_is_portable_safe()` rules.
  - `kira_oci_image.c` (`kira_oci_parse_manifest`/`index`): accept explicit `size_t len` and reject duplicate digests.
  - `kira_pe.c` (`parse_import_directory`/`validate_import_thunk_table`): remove 128-descriptor/2048-thunk caps and reject executable IAT overlap.
  - `kira_vk_desc.c` (`kira_vkdesc_validate_layout`): bound the `for (;;)` linear-probe loop.
  - `kira_pwa_parse_file` / `kira_flatpak_parse_metadata_file`: migrate leaf `O_NOFOLLOW` opens to `openat2(RESOLVE_BENEATH)`.
  - `kira_run.c`: add combined `_Static_assert` bounding stacked `KIRA_LL_MAX_PATH_LEN` locals below `65536 B`.

## Top Real-OS / Cross-OS Execution Upgrades

1. **Live Syscall/Fault Interception:** Connect `kira_fb_prepare_user_dispatch()`, `kira_abins_subsys_dispatch_gate()`, and `kira_darwin_abi.c` to live `PR_SET_SYSCALL_USER_DISPATCH` + `sigaltstack` + `.pdata`/compact-unwind/`.eh_frame` stepping.
2. **Unified `drm_syncobj` & Frame-Deadline Scheduling:** Bind `kira_vk_sync2.c`, `kira_dxvk_present_pacer_t`, `kira_metal_vk.c`, and `kira_waydroid_art.c` to explicit `wp_linux_drm_syncobj_v1` fences, per-capsule GPU wedge quarantine, and `uclamp`/`futex_waitv` wakeup pacing.
3. **Zero-`sh` Capability-Scoped Execution:** Replace shell-command builders (`kira_waydroid_*_cmd`, `kira_aab_format_waydroid_install_cmd`) with `argv[]`/`execveat`, `clone3(CLONE_INTO_CGROUP)`, private `binderfs`, `dm-verity`/EROFS capsules, and `openat2(RESOLVE_BENEATH)` + `SO_PEERCRED`/`SO_PEERSEC` FD passing.
4. **Hardware CFI & Sealed Loaders:** Parse `PT_GNU_PROPERTY` (`IBT`/`SHSTK`/`PAC`/`BTI`) in `kira_elfdyn_parse_buf`, gate 16 KiB `PT_LOAD` alignment, and seal GOT/RELRO/`dyld4` prebuilt images with `mseal` + `PR_SET_MDWE`.
5. **Cross-API Authenticated Shader/PSO Cache:** Standardize HMAC-SHA256 + epoch-bound V3 pipeline blobs across Vulkan, DXVK/VKD3D, Android-VK, and Metal-VK (`kira_vulkan_pipeline.c`, replacing CRC32-only `kira_shader.c`).
6. **Kernel-Enforced Egress & Capsule DNS:** Wire `kira_horizon_resolve()` and `kira_fw_evaluate()` to atomic `nftables` sets and quarantine routing tables (Option 114/108, zero `CAP_NET_ADMIN`).

## Replayable Fuzz & Proof Invariants

1. **Android DM / Intent (`kira_art_validate_dm_profile`, `kira_intent_parse_uri`):** Valid return implies LFH↔CD parity (`<= 16 MiB`, ratio `<= 32x`), deterministic `parse(format(parse(u))) == parse(u)`, and `kira_art_huge_admit_i8 ∈ [0..126] ∪ {127}`.
2. **Binder View Channel:** Any `guard_score ∉ [0..126]` or UID/generation/correlation mismatch returns `KIRA_BINDER_ERR_CONFLICT`; active slots never overlap; `out_parcel.read_only == true`; zero stale `g_sm_pins` on teardown.
3. **Apple Chained Fixups & IPA Guard:** `kira_chained_apply_fixups == OK` implies `kira_trie_bind_verify_proof == OK`, any 1-bit flip fails with `KIRA_TRIE_ERR_FORMAT`, and `ipa_int8_risk_guard_allows(r, m) == false` for all `r >= 127`.
4. **Win32 VDF & DXVK Stream:** `kira_vdf_parse` yields `lsm_score_i8 ∈ [0..126]` iff `rc == 0` (`127` on reject) and non-recursive `O(nodes)` `kira_vdf_free`; `dxvk_cache_stream_classify` strictly advances `offset` with zero allocations.
5. **GPU Descriptor & SPIR-V:** Random `alloc_set`/`free_set`/`reset_pool`/`bindless_*` preserves `pool_verify == OK && bindless_verify == OK` with stale-handle rejection; unknown/malformed `kira_spv_check_op_desc` inputs return non-`OK`.
6. **ELF Relocations & ABI Path/Storm Parity:** `kira_reloc_validate_table == OK` guarantees writes strictly within `[0, image_size)` and `reloc_entry_anomaly_guard_i8 < 127`; path validators (`is_safe_actmap_path`, `abins_segment_is_portable_safe`, `kira_compat_handle_addfd`) maintain strict parity; `delta_q7 == 127` trips `kira_fb_storm_guard_update` on step 1.
7. **DNS / DHCP:** `kira_dhcp_parse_reply` terminates in `<= len` steps with zero over-reads; `kira_horizon_resolve` rejects rebinding IPs (`127.0.0.0/8`, RFC1918) for non-horizon qnames with `-EACCES`.
