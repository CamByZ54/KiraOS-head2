# KiraOS Runtime Research-to-Code & Formal Contract Blueprint

**Scope:** `src/runtime/{apple,win32,android,core,gpu,abi,io,vm,exec}/` and `include/kira_*.h` (Team 3 & Team 7)  
**Cross-Reference:** `docs/research/QNA_INDEX.md`, `docs/contracts/contract_proof.json`, `llm.asm` (`2 MiB` HugePage, `AVX2` INT8xINT8, zero-float INT8 LSM guard), and `truss` (`requires` / `ensures` / `terminates` / `effects` + replayable proofs).

---

## 1. Compiler, Stack-Frame & Static Memory Hygiene

- **Per-Function Stack Frames (`-Wstack-usage=65536`):** **0 functions >= 64 KiB** across all audited `.c` translation units in `src/runtime/`.
  - Largest measured frames to trim further: `kira_horizon_selftest` (`42,032 B`, `src/runtime/core/kira_horizon_dns.c:443`), `kira_ldso_resolve_soname` (`33,664 B`, `src/runtime/core/kira_elf_ldso.c:384`), `kira_vpn_parse_config` (`33,088 B`, `src/runtime/core/kira_vpn.c:953`), and `kira_vksync_selftest_layer3` (`30,752 B`, `src/runtime/gpu/kira_vk_sync2.c:2080`).
- **Header Mega-Structs `>= 64 KiB` (Must Not Be Stack-Allocated):**
  - `kira_intent_registry_t` (`287,240 B`, `include/kira_android_binder_rpc.h`) and `kira_selinux_fc_db_t` (`192,520 B`, `include/kira_android_selinux.h`) are stack-allocated in their unit tests; move both to `kira_huge_alloc` arenas.
  - `kira_ldso_graph_t` (`~768 KiB`, `include/kira_elf_ldso.h`) and `kira_ll_domain_t` (`~304 KiB`, `include/kira_landlock.h`) must remain heap/arena-backed.
- **ISO C11 Build Defect:**
  - `src/runtime/exec/kira_exec_elf64.c:216` uses `MAP_ANONYMOUS` without `-D_GNU_SOURCE`, breaking strict `-std=c11` compilation under `Makefile` `CFLAGS`.
- **Residual `.data` Lookup Tables:**
  - Mark `static` lookup tables `const` to eliminate mutable `.data` in `kira_darwin_abi.c` (`864 B`), `kira_landlock.c` (`576 B`), `kira_pe.c` (`592 B`), `kira_shimdb.c` (`240 B`), and move `g_picker_state` (`kira_portal_fd.c`) / `g_wd_state` (`kira_waydroid.c`) into caller-owned context structs.

---

## 2. `llm.asm` Alignment (`2 MiB` HugePage, Zero-Float INT8 Guard, `AVX2`)

- **No Artificial `4 MiB` Binary/Buffer Cap:**
  - `kira_pe_parse_file`, `kira_plist`, `kira_elf_dyn`, `kira_shader`, `kira_ipa`, and `src/runtime/exec/` enforce `64 MiB`–`2 GiB` or `SIZE_MAX` bounds.
  - **One residual cap to lift:** `KIRA_CS_MAX_SUPERBLOB_BYTES` in `src/runtime/apple/kira_mac_bundle.c:184` is still `4u * 1024u * 1024u` (`4 MiB`), and `KIRA_CS_MAX_CODE_SLOTS` (`include/kira_mac_bundle.h:23`) caps Mach-O code slots at `4096`.
- **`2 MiB` HugePage (`include/kira_hugepage.h`) Adoption:**
  - **Wired:** `kira_macho.c`, `kira_dyld4_fixups.c`, `kira_dyld_cache.c`, `kira_mach_bridge.c`, `kira_mach_guard.c`, `kira_plist.c`, `kira_ipa.c`, `kira_ios_sandbox.c`, `kira_ios_uikit_bridge.c`, `kira_metal_vk.c`, `kira_pe.c`, `kira_reg.c`, `kira_dxvk.c`, `kira_steam_compat.c`, `kira_android_selinux.c`, `kira_binderbox.c`, `kira_android_keystore.c`, `kira_art16_gate.c`, `kira_waydroid.c`, `kira_elf_{dyn,sym,reloc}.c`, `kira_portal_fd.c`, `kira_landlock.c`, `kira_seccomp.c`, `kira_shader_spirv.c`, `kira_vk_mem.c`, `kira_vk_sync2.c`, `kira_vulkan_pipeline.c`, `kira_cros_mvm.c`.
  - **Gaps:** `src/runtime/exec/` (`kira_exec_{elf64,pe64,macho64,sandbox}.c`), `kira_vdf.c`, `kira_flatpak.c`, `kira_pwa.c`, `kira_shader.c`, `kira_vk_desc.c`, `kira_apk.c`, `kira_dex.c`, `kira_binder.c`, and `kira_hive_init` (`include/kira_reg.h:154`, where `KIRA_HIVE_ARENA_BYTES` = `4096` causes `kira_huge_advise_region` to no-op).
- **Zero-Float Hot-Path Violations:**
  - Replace `float`/`double` with Q16.16 fixed-point, `uint32_t` IEEE-754 bit patterns, or integer basis points (`bps` / `mHz`) in:
    1. `include/kira_ios_uikit_bridge.h:124-127` & `src/runtime/apple/kira_ios_uikit_bridge.c:204,250,424-440`
    2. `include/kira_binder.h:86,97` & `src/runtime/android/kira_binder.c:182,194`
    3. `include/kira_hud.h` & `src/runtime/core/kira_hud.c` (`<math.h>`)
    4. `include/kira_prof.h` & `src/runtime/core/kira_prof.c` (`<math.h>`)
    5. `include/kira_gamepad.h` & `src/runtime/core/kira_gamepad.c` (deadzone/Newton-Raphson `sqrt`)
    6. `include/kira_shader.h:182` & `src/runtime/gpu/kira_shader.c:818` (`kira_shader_cache_hit_rate`)
- **Zero-Float INT8 Anomaly Guard & `AVX2` Expansion:**
  - `[0, 127]` fail-closed INT8 scorers exist in `kira_seccomp.c`, `kira_landlock.c`, `kira_mach_guard.c`, `kira_shimdb.c`, `kira_android_selinux.c`, `kira_binderbox.c`, `kira_abins.c`, `kira_fault_bridge.c`, and `kira_cros_mvm.c`.
  - **Wire into hot boundaries:** Invoke `kira_seccomp_syscall_anomaly_score_i8` inside `kira_abi_dispatch` (`src/runtime/exec/kira_exec_abi_bridge.c`), `kira_sandbox_apply` (`src/runtime/exec/kira_exec_sandbox.c`), `kira_fast_acl.c`, `kira_portal_fd.c`, and `kira_darwin_abi.c` -> `kira_mach_guard_seq_score_trap`. Add `__AVX2__` fast paths for CRC32C/Adler32/FNV-1a scans in `kira_dex.c`, `kira_shader.c`, and `kira_vk_desc.c`.

---

## 3. `truss` Formal Contracts & Replayable Fuzzing Gaps

| Slice | Missing Per-Function `truss` Contracts | Security / Parser Hardening Gaps |
| :--- | :--- | :--- |
| **Apple / iOS** | `kira_darwin_abi.c` (11), `kira_trie_bind.c` (4), `kira_mac_bundle.c` (47), `kira_metal_vk.c` (66), `kira_argbuf_vk.c` (22), `kira_mesh_icb.c` (9), `kira_scene_fsm.c` (22) | `kira_mac_bundle.c:619` `CodeResources` `strstr` fallback bypasses `files2` SHA-256 verification; `resolve_macho_slice` hardcodes slice 0; `kira_ipa.c` duplicates `kira_plist.c` parsing. |
| **Win32** | `kira_shimdb_hash64_basename`, `kira_vdf_find`, internal `kira_vdf.c` / `kira_reg.c` / `kira_dxvk.c` / `kira_gamemode.c` parsers | `kira_steam_build_launch_cmd` builds shell strings instead of `argv`/`openat2`; `kira_vdf.c` uses recursive `parse_object_body` + per-node `malloc`. |
| **Android** | 11 of 16 modules lack per-function contracts (`kira_apk`, `kira_apk_manifest`, `kira_dex`, `kira_binder`, `kira_adb`, `kira_gpu_ioctl`, `kira_android_*`, `kira_waydroid_art`) | `kira_apk.c:511` `scan_local_headers` fallback bypasses Central Directory UNIX mode checks; 3 duplicate 16 KiB ELF64 validators should consolidate on `kira_art16_verify_elf64`. |
| **Core ELF & Containers** | `kira_elfsym_gnu_hash` (`kira_elf_sym.c:118`); 71 static helpers across `kira_oci_image.c`, `kira_flatpak.c`, `kira_pwa.c`, `kira_fast_acl.c`, `kira_compat_capsule.c` | `kira_elf_dyn.c` lacks `DT_RELR` & `PT_GNU_PROPERTY` (CET/BTI); `kira_ebpf_elf.c` lacks ELF64 `EM_BPF` & `.BTF` parsing; `kira_landlock.c:772` `kira_ll_check_path` skips `kira_ll_is_symlink_path`; `kira_pwa.c:1840` ignores `kira_lw_load_root_config` return code. |
| **Core Sys, GPU, ABI, Exec** | 12 funcs in Core Sys; 44 public funcs in `kira_shader.c`, `kira_shader_spirv.c`, `kira_vk_desc.c`, `kira_vk_sync2.c`, `kira_vulkan_pipeline.c`; 5 helpers in `kira_abins.c`; all `src/runtime/exec/` | `kira_shader.c` uses CRC32 instead of HMAC-SHA256 for disk cache; `kira_cap_compute_mac` (`kira_t3_run_wiring.c:350`) uses SplitMix64 instead of `kira_hmac_sha256` (`kira_mach_cap_vault_seal`). |

**Fuzzing (`tests/security/test_parser_fuzz_audit.c`):** Expand coverage beyond `kira_pe`, `kira_macho`, `kira_plist`, `kira_dyld4_fixups`, and `kira_dex` to wire `kira_reg_parse`, `kira_vdf_parse`, `kira_dxvk_cache_inspect`, `kira_apk_manifest`, `kira_dyld_cache`, `kira_trie_bind`, and all `src/runtime/exec/` loaders (`kira_exec_{elf64,pe64,macho64,ipa_inspect_zip,dex_verify}`).

---

## 4. Cross-OS Execution Priorities & High-ROI Real OS Upgrades

1. **Wire Universal Execution (`src/runtime/exec/` -> `build/kira-run`):**
   - Fix `MAP_ANONYMOUS` in `kira_exec_elf64.c`, link `src/runtime/exec/*.c` into `build/kira-run` in `Makefile`, and route `kira_run.c` / `kira_uad.c` through `kira_exec_classify`'s 6-tier priority (`ELF64` -> `PE32+` -> `Mach-O 64` -> `Mach-O Fat` -> `DEX` -> `APK` -> `IPA`).
2. **Live Trap-Frame & Syscall Interception (`kira_abins`, `kira_fault_bridge`, `kira_darwin_abi`, `kira_exec_abi_bridge`):**
   - Replace synthetic emulation and `"planned"` Mach-O routes (`kira_run.c:4288`) with `prctl(PR_SET_SYSCALL_USER_DISPATCH)` + `SA_SIGINFO` `SIGSYS`/`SIGSEGV` unwinding (`.pdata` SEH + Mach-O `compact_unwind` + `.eh_frame`), sealed with `mseal()`.
3. **Real Kernel Sandboxing, IPC & Sync (`kira_android_zygote`, `kira_binder`, `kira_ios_sandbox`, `kira_landlock`, `kira_exec_sandbox`):**
   - Enforce `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH)` without `openat` fallback, live `SYS_landlock_create_ruleset` + `seccomp-bpf`, `clone3(CLONE_INTO_CGROUP)` + `pidfd_open`, `/dev/binderfs` + `BC_FREEZE`, and `/dev/ntsync` -> `SYS_futex_waitv`.
4. **Native Netlink, GPU Syncobj & KVM/VirtioFS (`kira_sockmon`, `kira_fw`, `kira_vpn`, `kira_vk_sync2`, `kira_uring_netpipe`, `kira_cros_mvm`):**
   - Replace `/proc/net/*` and CLI generators with `NETLINK_SOCK_DIAG`, `NETLINK_NETFILTER`, `NETLINK_GENERIC` (WireGuard), `DRM_IOCTL_SYNCOBJ_*`, `io_uring_setup(IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)`, and `/dev/kvm` backed by `2 MiB` `kira_huge_alloc` slabs.

---

## 5. Symbol & Header Hygiene Cleanup

Rename residual wave/ticket identifiers to clean domain names:
- `kira_w47_xpc_*` (`include/kira_mach_bridge.h:399-469`, `src/runtime/apple/kira_mach_bridge.c:1764-1808`) -> `kira_xpc_*`
- `KIRA_W47_IOS_ENT_*` (`include/kira_ios_sandbox.h:643-647`) -> `KIRA_IOS_ENT_*`
- `kira_gaming_w29_selftest` / `kira_gaming_w30_selftest` (`include/kira_gaming.h:205,222`) -> `kira_gaming_shader_path_selftest` / `kira_gaming_futex_waitv_selftest`
- `kira_shader_w32_selftest` (`include/kira_shader.h:246`) -> `kira_shader_cache_selftest`
- Legacy wave/ticket comments in `include/kira_capsule.h`, `include/kira_seccomp_audit.h`, and `include/kira_cgroupv2.h`.
