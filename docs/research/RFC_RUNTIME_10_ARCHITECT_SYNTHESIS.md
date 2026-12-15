# KiraOS 10-Architect Runtime Synthesis & Formal Contract Blueprint

**Scope:** `src/runtime/{android,core,win32,apple,gpu,abi,io,vm}/*` (Team 3 & Team 7)  
**Standards:** Pure ISO C11 (`-std=c11`), 2 MiB `MADV_HUGEPAGE` arenas (`include/kira_hugepage.h`, no 4 MiB cap), AVX2 INT8xINT8 SIMD dispatch, 0-float INT8 LSM anomaly guards, formal `requires` / `ensures` / `terminates` / `effects` contracts, replayable PRNG fuzzing, and `0 >= 64 KiB` stack frames (`-Wstack-usage=65536`).  
**Cross-References:** `docs/research/QNA_INDEX.md`, `include/kira_hugepage.h`, `tests/security/test_parser_fuzz_audit.c`, `tests/runtime/test_adversarial_*.c`.

---

## 1. Executive Summary

Across all 68+ C11 modules in `src/runtime/*`, foundational primitives (2 MiB `MADV_HUGEPAGE` arenas, 0-float INT8 LSM anomaly scoring, and formal `requires`/`ensures`/`terminates`/`effects` contracts) are well established in the newly hardened Android Waydroid/Binder/ART16/Keystore/SELinux and Linux Landlock/Seccomp/ELF/Namespace/PortalFD layers. However, the 10-architect cross-reference reveals four systemic gaps blocking full production parity beyond a Linux-skin runtime:

1. **In-Memory Engines Disconnected from Live Execution:** High-value engines (`kira_l3_obj_mgr_t`, `kira_l3_pvm_t`, `kira_dxvk_state_table_t`, `kira_macho_prepare_exec_arena`, `kira_darwin_abi` SUD tables, `kira_android_zygote` plans, `kira_fw`, `kira_perm`) operate as `static` selftest layers or passive policy structs rather than driving `kira-init`, `fexecve`/`execveat`, `clone3`, `io_uring_setup`, `libvulkan.so.1`, `NETLINK_SOCK_DIAG`/`nftables`, or `PR_SET_SYSCALL_USER_DISPATCH`.
2. **Oversized `>= 64 KiB` Stack Structs & Call Chains:** While individual `.c` functions compile under `-Wstack-usage=65536`, **six public structs and two call chains** exceed or breach 64 KiB when instantiated on the stack in callers/tests (`kira_prof_t` 134.52 KiB, `kira_fw_engine_t` 116.87 KiB, `kira_sockmon_snapshot_t` 80.06 KiB, `kira_perm_broker_t` 78.09 KiB, `kira_vksync_graph_t` 64.02 KiB, `kira_run.c` 4× `kira_ll_ruleset_t` 74.2 KiB, `kira_vpn_manager_load_conf_str -> kira_vpn_parse_config` 65,776 B).
3. **Fail-Open Parser Bugs & Boilerplate Contracts:** Critical validation gaps (`kira_run.c` `sizeof(buf)==8` ELF inspect bug, `kira_pe.c:parse_import_directory` returning `KIRA_PE_OK` on bad RVA, `kira_apk.c` LFH fallback on missing EOCD, `kira_seccomp.c` x86_64-only syscall table for non-x86_64 arches, `kira_reg.c` hash-only hive keys, `kira_gm_parse_cpulist` breaking silently on invalid chars) plus boilerplate or missing contracts in `kira_perm.c`, `kira_vpn.c`, `kira_adb.c`, `kira_trie_bind.c`, `kira_darwin_abi.c`, `kira_argbuf_vk.c`, and `kira_scene_fsm.c`.
4. **HugePage, 0-Float, AVX2 & Fuzzing Gaps:** 19+ runtime modules still use raw `malloc`/`calloc` or lack `kira_hugepage.h` 2 MiB arenas; `kira_gamepad.c`, `kira_hud.c`, `kira_prof.c`, `kira_ios_uikit_bridge.c`, and `kira_shader.c` still use `float`/`double` on hot paths; zero runtime modules dispatch `AVX2 INT8xINT8` SIMD; and `tests/security/test_parser_fuzz_audit.c` covers only 3 of the 68+ runtime modules.

---

## 2. High-ROI Real OS Upgrades (Beyond Linux-Skin)

| Domain | Key Modules | Priority OS Upgrades |
| :--- | :--- | :--- |
| **Android & Binder** | `kira_waydroid.c`, `kira_binderbox.c`, `kira_apk.c`, `kira_android_zygote.c`, `kira_android_keystore.c`, `kira_android_selinux.c`, `kira_adb.c` | Host `kira_wd_binder_freeze_two_phase` and 90 s zero-idle `cgroup.kill` in persistent `kira-init`; wire `kira_binder`/`kira_binderbox` to live `binderfs`/`AF_UNIX` + `SO_PEERPIDFD`; add real APK v2/v3 Merkle SHA-256 + Ed25519/ECDSA verification and drop LFH fallback on missing EOCD; fail closed on `getrandom(2)` in `aks_provision_seed`; wire `kira_android_zygote` to `clone3(CLONE_INTO_CGROUP)` + `seccomp` + Landlock; add `i915`/`xe`/`amdgpu` render-node IOCTLs to `kira_gpu_ioctl.c`. |
| **Linux Sandbox & Core** | `kira_landlock.c`, `kira_seccomp.c`, `kira_ns.c`, `kira_portal_fd.c`, `kira_cgroup.c`, `kira_fw.c`, `kira_perm.c`, `kira_flatpak.c`, `kira_oci_image.c` | Fix `kira_seccomp.c` per-arch syscall tables (`aarch64`/`i386`/`riscv64`) + `TSYNC`/`SPEC_ALLOW`/`USER_NOTIF`; bind `kira_perm` tokens to `SO_PEERPIDFD` + `kira_portal_fd` sealed FDs; wire `kira_fw` to `AF_NETLINK` `nftables` + IPv6; add `memory.high` + PSI `EPOLLPRI` + `io.max` to `kira_cgroup.c`; wire `kira_oci_image`/`kira_flatpak` to streaming SHA-256, `EROFS`+`fs-verity`, and `MOUNT_ATTR_IDMAP`. |
| **ELF & Core VM/ABI/IO** | `kira_elf_loader.c`, `kira_elf_reloc.c`, `kira_ebpf_elf.c`, `kira_run.c`, `kira_obj_table.c`, `kira_proto_vm.c`, `kira_uring_netpipe.c`, `kira_cros_mvm.c` | Fix `kira_run.c:cmd_inspect` `sizeof(buf)==8` bug and wire pre-exec `kira_elr_validate_wx_phdrs`/`kira_ldso_audit_runpath`; add `PT_GNU_RELRO`, sparse `PT_LOAD` (`PROT_NONE` + `MADV_GUARD_INSTALL`), `DT_RELR`, `IRELATIVE`, and TLS relocs; promote `kira_l3_obj_mgr_t` and `kira_l3_pvm_t` from `static` selftests to public APIs; bind `kira_l3_ring_t` to live `io_uring_setup` and `kira_trapvmm_t` to `/dev/kvm` or `crosvm` sockets; wire `kira_fhr_ring.c` `eventfd` wakeups. |
| **Core Peripherals & PWA** | `kira_pwa.c`, `kira_sockmon.c`, `kira_dhcp.c`, `kira_gamepad.c`, `kira_haptics.c`, `kira_hid.c`, `kira_hud.c`, `kira_prof.c`, `kira_uad.c`, `kira_shot.c` | Replace `/usr/bin/chromium` CLI strings in `kira_pwa.c` with `openat2` + Landlock + seccomp + `AF_UNIX` portals; replace `/proc/net/*` scraping in `kira_sockmon.c` with `NETLINK_SOCK_DIAG`; wire `kira_gamepad`/`kira_haptics` to `evdev`/`hidraw`/`ff_memless`; convert `kira_gamepad`/`kira_hud`/`kira_prof` float math to 0-float fixed-point/INT8; expand `kira_uad`/`kira_shot` beyond 4 KiB/7.6 KiB head peeks using 2 MiB HugePage windows. |
| **Win32 & DXVK** | `kira_pe.c`, `kira_reg.c`, `kira_shimdb.c`, `kira_vdf.c`, `kira_dxvk.c`, `kira_gaming.c`, `kira_gamemode.c`, `kira_steam_compat.c` | Fix `kira_pe.c:parse_import_directory` fail-open `KIRA_PE_OK` and build real PE32+ user-space mapping (relocs, ILT/IAT, `.pdata` SEH/VEH, TLS callbacks); store exact key bytes in `kira_hive_v2_t` (eliminate hash-only collisions), add CRC32C WAL persistence, and index `.reg` sections; wire `kira_gaming`/`kira_steam_compat` to `fexecve`/`execveat` + `PROTON_USE_NTSYNC`; fix `kira_gamemode` to use `pidfd` for affinity/`sched_setattr`/`ioprio_set`; align `kira_dxvk` cache env (`2G`) with `KIRA_DXVK_MAX_CACHE_BYTES`. |
| **Apple, Metal-VK & GPU** | `kira_macho.c`, `kira_dyld_cache.c`, `kira_dyld4_fixups.c`, `kira_trie_bind.c`, `kira_darwin_abi.c`, `kira_mach_bridge.c`, `kira_ios_uikit_bridge.c`, `kira_ipa.c`, `kira_scene_fsm.c`, `src/runtime/gpu/*` | Deduplicate `kira_exec_macho64.c` onto `kira_macho.c` + `kira_dyld4_fixups.c` + `kira_trie_bind.c`; add `ARM64E` chained fixups (`stride=8`) and bound `kira_dyld4_exports_trie_table_build` to `trie_len`; activate `prctl(PR_SET_SYSCALL_USER_DISPATCH)` in `kira_darwin_abi.c`; bridge `kira_mach_bridge` OOL to `memfd` + `SCM_RIGHTS`; wire `kira_ios_uikit_bridge`/`kira_vulkan_pipeline`/`kira_vk_mem` to `DMA_BUF_IOCTL_SYNC`, `DRM_IOCTL_SYNCOBJ_*`, and `libvulkan.so.1`; purge `double` from `kira_ios_uikit_bridge` and `kira_shader`. |

---

## 3. Formal Parser Contracts & Replayable Fuzz Gaps

### 3.1 Critical Fail-Open & Validation Bugs
* `src/runtime/core/kira_run.c:4078`: `cmd_inspect()` checks `n < sizeof(buf)` (`8` bytes) on a `calloc(1, 4096)` pointer, breaking ELF64 inspection.
* `src/runtime/win32/kira_pe.c:398`: `parse_import_directory()` returns `KIRA_PE_OK` when `kira_pe_rva_to_offset()` fails; `size_of_image == 0` bypasses bounds checks; TLS callback array and ARM64 `.pdata` are under-validated.
* `src/runtime/android/kira_apk.c:656`: Falls back to `scan_local_headers()` when `find_eocd()` fails (Janus/MasterKey parser differential).
* `src/runtime/android/kira_binder.c:593,836`: `read_interface_token` ignores `strict_policy` and accepts empty strings; `sm_handle_builtin_txn` allows unprivileged service handle overwrites.
* `src/runtime/core/kira_seccomp.c:662`: `parse_syscall_token()` hardcodes x86_64 syscall numbers regardless of target `arch`.
* `src/runtime/core/kira_elf_ldso.c:448`: `$ORIGIN` expansion with relative `origin_dir` is not rejected under `AT_SECURE`; `DT_RELR` promised in module contract is unimplemented.
* `src/runtime/win32/kira_gamemode.c:715`: `kira_gm_parse_cpulist()` breaks silently on invalid trailing chars instead of failing closed.
* `src/runtime/win32/kira_steam_compat.c:323,854`: `kira_steam_openat2_nosym` downgrades silently to `openat(O_NOFOLLOW)` on `ENOSYS`; `kira_steam_parse_acf` takes unbounded `acf_text` instead of `(buf, len)`.
* `src/runtime/apple/kira_dyld_cache.c:238` & `kira_trie_bind.c:108`: Unbounded `O(mapping_count^2)` loop in mapping validation; `visited[256]` misclassifies deep tries (>256 nodes) as cycles.

### 3.2 Missing / Boilerplate `truss` Contracts (`requires`/`ensures`/`terminates`/`effects`)
* **Zero or Minimal Per-Function Contracts:** `kira_binder.c`, `kira_gpu_ioctl.c`, `kira_adb.c`, `kira_trie_bind.c`, `kira_darwin_abi.c`, `kira_argbuf_vk.c`, `kira_mesh_icb.c`, `kira_scene_fsm.c`.
* **Boilerplate / Copy-Pasted Contracts:** `kira_perm.c` (64+ functions), `kira_vpn.c` (43+ functions), `kira_fw.c` (23+ functions), `kira_gamepad.c`, `kira_haptics.c`, `kira_uad_is_apple_format` (inaccurate output-buffer claim).
* **Under-Contracted Helpers:** `kira_apk.c`, `kira_apk_manifest.c`, `kira_dex.c`, `kira_android_art.c`, `kira_flatpak.c` (17 helpers), `kira_oci_image.c` (9 JSON helpers), `kira_pwa.c` (~15 URL/path helpers), `kira_vdf.c`, `kira_mac_bundle.c` (`kira_dmg_parse_koly`, `verify_cdhash_fd`).

### 3.3 Replayable Fuzzing Priorities
`tests/security/test_parser_fuzz_audit.c` currently covers only 3 runtime parsers (`kira_elf`, `kira_pe`, `kira_macho`, `kira_plist`, `kira_dex`). Immediate deterministic PRNG-seeded fuzz targets (multi-KiB buffers `1–64 KiB`, not capped at 256 B) are required for:
1. **Android/Binder:** `kira_binder_txn_decode`, `kira_intent_parse_uri`, `kira_apk_inspect`, `kira_art16_verify_*`, `kira_android_keystore` DER/blob parsers, `kira_android_selinux` context/glob parsers, `kira_adb_stream_feed`.
2. **Core/VM:** `kira_landlock`, `kira_ns` (`mountinfo`), `kira_vpn_parse_config`, `kira_horizon_normalize_dns_name`, `kira_dhcp_parse_reply`, `kira_hid_parse`, `kira_shot_inspect_fd`, `kira_uad_classify_fd`, `kira_elf_loader` (`elr_parse_ehdr`, `elr_plan_segments`), `kira_compat_verify_capsule`.
3. **Win32/Apple/GPU:** `kira_shimdb_lookup_blob`, `kira_hive_v2_{put,get,verify}`, `kira_vdf_parse_{appmanifest,libraryfolders}`, `kira_gm_parse_cpulist`, `kira_steam_parse_acf`, `kira_mac_bundle` (`koly`/`CodeDirectory`), `kira_dyld4_*`, `kira_mach_guard_*`, `kira_shader`, `kira_vk_mem`, `kira_vk_sync2`.

---

## 4. `>= 64 KiB` Stack Frame Risks & Remediation

All `src/runtime/*/*.c` compilation units pass `-Wstack-usage=65536` individually, but the following exposed structs and call chains violate or threaten the `< 64 KiB` stack budget:

| Symbol / Location | Size | Risk Type | Remediation |
| :--- | :---: | :--- | :--- |
| `kira_prof_t` (`include/kira_prof.h`, `tests/runtime/test_prof.c`) | **134.52 KiB** | Stack-allocated 9× in tests | Convert to opaque `kira_huge_alloc_tier` arena handle |
| `kira_fw_engine_t` (`include/kira_fw.h`, `tests/runtime/test_fw.c`) | **116.87 KiB** | Stack-allocated 5× in tests; no `_Static_assert` | Move rule/audit tables to 2 MiB `MADV_HUGEPAGE` arena |
| `kira_sockmon_snapshot_t` (`include/kira_sockmon.h`, `tests/runtime/test_sockmon.c`) | **80.06 KiB** | Stack-allocated 4× in tests | Back socket array with `kira_huge_alloc_tier` |
| `kira_perm_broker_t` (`include/kira_perm.h`, `tests/runtime/test_perm.c`) | **78.09 KiB** | Stack-allocated 7× in tests; no `_Static_assert` | Move 52 KiB audit log & grant table to HugePage arena |
| `kira_run.c:3256-3259` (4× `kira_ll_ruleset_t`) | **74.20 KiB** | 4 × 18.55 KiB locals in one frame | Heap/arena-allocate or reuse single `ruleset` via `init_at` |
| `kira_vpn_manager_load_conf_str -> kira_vpn_parse_config` | **65,776 B** | Combined call-chain frame (`32,800 + 32,976 B`) | Parse directly into caller/arena `out_cfg` |
| `kira_vksync_graph_t` (`include/kira_vk_sync2.h`, `tests/runtime/test_vk_sync2.c`) | **64.02 KiB** | Stack-allocated 14× in tests (`90–98 KiB` frames) | Deprecate raw-pointer init; enforce `kira_vksync_graph_arena_init` |
| `kira_vdf_library_list_t` (`include/kira_vdf.h`) | **49.51 KiB** | Crosses 64 KiB when paired with `kira_pe_info_t` | Heap/arena-allocate via `kira_huge_alloc_tier` |
| `kira_selinux_fc_db_t` (`include/kira_android_selinux.h`), `kira_ldso_graph_t` (`include/kira_elf_ldso.h`), `kira_hive_kv_t` | **192 KiB – 2 MiB** | Latent header struct hazards | Add `_Static_assert`/opaque handles so callers cannot stack-alloc |

---

## 5. Cross-OS Binary Execution Priorities

1. **Linux ELF64 / AArch64 / 16 KiB:** Fix `cmd_inspect()`, wire pre-exec `kira_elr_validate_wx_phdrs` + `PT_GNU_RELRO` + `kira_ldso_audit_runpath`, replace hardcoded 4 KiB page assumptions with `sysconf(_SC_PAGESIZE)` + 16 KiB alignment checks, and add `EM_AARCH64` / `EM_RISCV` relocations (`DT_RELR`, `IRELATIVE`, TLS).
2. **Android APK / ART16 / Waydroid:** Unify `kira_exec_dex_vm.c` and the triplicated 16 KiB validators onto `kira_dex.c` + `kira_art16_gate.c`; enforce real APK v2/v3 cryptographic verification; host `binderfs` provisioning, two-phase `BINDER_FREEZE`, and 90 s zero-idle teardown in `kira-init`.
3. **Win32 PE32+ / Proton / DXVK:** Close `parse_import_directory` and `KSDB` validation gaps; build real PE32+ user-space section/reloc/IAT/`.pdata` mapping via `kira_l3_pvm_t` + `kira_fb_arena_t`; wire `kira_gaming`/`kira_steam_compat` to `fexecve` + `PROTON_USE_NTSYNC` + `pidfd`-pinned `kira_gamemode` and 2 GiB `kira_dxvk_state_table_t`.
4. **macOS / iOS (Mach-O / Dyld4 / Metal-VK):** Unify `kira_exec_macho64.c` onto `src/runtime/apple/*`; enable `PR_SET_SYSCALL_USER_DISPATCH` in `kira_darwin_abi.c` gated by `kira_mach_guard_seq_score_trap`; add `ARM64E` chained fixups; wire `kira_ios_uikit_bridge` and `src/runtime/gpu/*` to `DMA_BUF_IOCTL_SYNC`, `DRM_IOCTL_SYNCOBJ_*`, and `libvulkan.so.1`.
5. **Universal 2 MiB HugePage, 0-Float & AVX2 Baseline:** Migrate remaining `malloc`/`calloc` parser/table buffers to `include/kira_hugepage.h` (no 4 MiB cap), eliminate remaining `double` math in hot paths (`kira_gamepad`, `kira_hud`, `kira_prof`, `kira_ios_uikit_bridge`, `kira_shader`), and add `CPUID`-guarded AVX2 `INT8xINT8` kernels for batch LSM/ACL/PSO scoring.
