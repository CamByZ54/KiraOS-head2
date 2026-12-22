# KiraOS Runtime Architect Blueprints & Formal Contract Synthesis (2026-12-23)

**Scope:** Team 3 & Team 7 (`src/runtime/*`) cross-referenced against `docs/research/QNA_INDEX.md`, `2 MiB` transparent huge-page arenas (`include/kira_hugepage.h`), AVX2 INT8xINT8 / 0-float INT8 LSM anomaly guard discipline, and formal `requires`/`ensures`/`terminates`/`effects` contracts.
**Baseline Commit:** `9d5fa87` (`lane/head-2/runtime-btree-vault-hive-pty`)
**Constraints:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), `0 >= 64 KiB` stack frames, no artificial `4 MiB` binary cap, zero external calls.

---

## 1. Cross-Domain Audit Matrix

| Domain | Live Execution vs. Validation | 2 MiB HugePage Gaps | 0-Float / INT8 Guard Gaps | Missing Formal Contracts | Stack Watchpoints (`< 64 KiB`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ELF64 & `ld.so`** (`core/kira_elf_*`, `kira_ebpf_elf.c`) | Live `PT_LOAD` W^X, `getrandom` ASLR, `auxv`, `DT_RELR`, 128-bit `RELA`, GNU/SysV hash. Missing: unified `e_entry`/`PT_INTERP` handoff, `.eh_frame`, real ELF/BTF parse in `kira_ebpf_elf.c`. | `kira_elf_sym.c:577` raw `aligned_alloc`; `kira_elf_dyn.c:682` `realloc` `< 2 MiB`; `kira_ebpf_elf.c` omits header. | Dead/uncalled scorers: `kira_elf_dyn.c:104`, `kira_elf_reloc.c:179`, `kira_ebpf_elf.c:141`. `kira_elf_sym.c:1284` checks only `== 127`. | 0 missing (160/160). | Clean (`_Static_assert` at `kira_elf_loader.c:36-41`; `kira_elf_ldso.c:558` streams paths). |
| **Linux Sandbox** (`core/kira_landlock.c`, `seccomp`, `ns`, `cgroup`, `portal_fd`, `perm`, `compat_capsule`) | Landlock v1–v9, `openat2`, `SECCOMP_IOCTL_NOTIF_ID_VALID`, `cgroup.freeze`/`kill`/`memory.reclaim`. Missing: `CLONE_INTO_CGROUP` + `openat2` in `kira_cgroup.c`. | Absent in `kira_cgroup.c`, `kira_perm.c`. | 0 floats. Missing INT8 guards in `kira_cgroup.c`, `kira_perm.c`. | `kira_perm.c`: 8 missing (`:358,488,624,653,1166,1187,1295,1378`), 44 boilerplate stubs. | Watch `kira_landlock.c:499` (value-return), `kira_seccomp.c:2927,3089,3129`, `kira_ns.c:771,869` (16-hop recursion). |
| **Core Dispatcher** (`core/kira_pwa.c`, `oci_image`, `flatpak`, `obj_table`, `proto_vm`, `fast_acl`, `run`) | Only `kira_pwa.c` wired into `kira_run.c:1738,3666,3701,8568,8810`. 0 call sites for `oci_image`, `flatpak`, `obj_table`, `proto_vm`, `fast_acl`. | Absent in `kira_pwa.c`, `kira_oci_image.c`, `kira_flatpak.c`. | 0 floats. Missing INT8 guards in `kira_pwa.c`, `kira_oci_image.c`, `kira_flatpak.c`. | `kira_pwa.c`: 34/59 missing; `kira_flatpak.c`: 17/31 missing (51 total). | Clean (`kira_proto_vm.c:544` HugePage-backed). |
| **Android ART / Waydroid** (`android/kira_waydroid*`, `art16_gate`, `android_art`, `aab`, `zygote`) | Strong 16 KiB ELF/RELRO/OAT validation; `BINDER_CTL_ADD`/`BINDER_FREEZE` ioctls only. No `execve`/`fork`/`dex2oat` launch path yet. | Absent in `kira_android_aab.c`. | Missing INT8 guards in `kira_android_art.c`, `kira_android_aab.c`. | `kira_android_art.c`: 13 missing; `kira_android_aab.c`: 8 missing (21 total). | Audit macro locals at `kira_waydroid.c:4201,4428`, `kira_art16_gate.c:556`. |
| **Android IPC / APK / Keystore** (`android/kira_binder*`, `keystore`, `selinux`, `apk*`, `dex`, `adb`, `gpu_ioctl`) | `explicit_bzero`+fence in keystore, overflow guards in SELinux, alignment checks in BinderBox. Raw `malloc`/`calloc`/`realloc` in `kira_apk.c:347`, `kira_apk_manifest.c:229-777`. | Absent in `kira_binder.c`, `kira_android_binder_rpc.c`, `kira_apk.c`, `kira_apk_manifest.c`, `kira_adb.c`, `kira_gpu_ioctl.c`. | `kira_binder.c:182,194` expose `float` (`write_f32`/`read_f32`). 0 floats in the other 9 files. | 137/459 missing (`binder_rpc` 38, `binder` 35, `apk_manifest` 29, `adb` 15, `apk` 12, `dex` 4, `gpu_ioctl` 4). | Clean (largest literal `kira_apk.c:322`, 4096 B). |
| **Apple Mach-O / dyld4** (`apple/kira_macho.c`, `dyld4_fixups`, `dyld_cache`, `trie_bind`, `plist`, `mac_bundle`) | Live W^X `mprotect` + entry call, rebase patching, dyld4 bind/rebase/PAC/RO-seal, RW→RO `mmap` gate. Missing: live Darwin SUD + unified verifier wiring. | Absent in `kira_trie_bind.c`. | `kira_plist.c:1727-4576` has 22 `double`/`float`/`strtod`/`isnan`/`isinf` hits. Missing INT8 guards in `trie_bind`, `plist`, `mac_bundle`. | 0 missing (350/350 definitions; `kira_plist.c:1938,1942` are decls). | Clean (largest `kira_macho.c:1102`, 16 KiB). |
| **Darwin / iOS / Metal-VK** (`apple/kira_darwin_abi.c`, `ipa`, `ios_*`, `mach_*`, `metal_vk`, `argbuf_vk`, `mesh_icb`, `scene_fsm`) | Fail-closed `-ENOSYS` on missing `openat2`/Landlock/seccomp in `kira_ios_sandbox.c`. `argbuf_vk`, `mesh_icb`, `scene_fsm` validate layouts/FSMs without live Vulkan submission. | Absent in `kira_argbuf_vk.c`, `kira_mesh_icb.c`, `kira_scene_fsm.c`. | `kira_ios_uikit_bridge.c:288-524,2066` uses `double` for coordinate/scale math. Missing INT8 guards in `argbuf_vk`, `mesh_icb`, `scene_fsm`. | Balanced docblocks in all 10 files (prose-only). | Missing `_Static_assert` in `ipa`, `ios_uikit_bridge`, `argbuf_vk`, `mesh_icb`, `scene_fsm`. |
| **Win32 / Proton / DXVK** (`win32/kira_pe.c`, `reg`, `shimdb`, `vdf`, `dxvk`, `gaming`, `gamemode`, `steam_compat`) | Active HugePages across all 8 files. `kira_dxvk.c:21,3766` uses compile-time `#if defined(__AVX2__)` without runtime CPUID dispatch. | Residual heap calls in `kira_reg.c:68-2120`, `kira_vdf.c:205-879`. | 0 floats. Missing INT8 anomaly guard in `kira_vdf.c`. | 0 missing (468/468). | Clean (`kira_vdf_library_list_t` arena-backed at `kira_steam_compat.c:2139`). |
| **Vulkan GPU / SPIR-V** (`gpu/kira_shader*`, `vulkan_pipeline`, `vk_sync2`, `vk_mem`, `vk_desc`) | `kira_shader_spirv.c:238-242,283-287` silently drop `OpTypeInt`/selector widths past 32/128 entries. `kira_vulkan_pipeline.c:325-353` spins without retry cap during CSPRNG init. | `kira_shader_spirv.c:2877,2986` selftest uses `calloc`/`malloc`. | Sole float: `double kira_shader_cache_hit_rate` (`kira_shader.c:1067-1072`). 0 AVX2/SIMD lanes yet. | 0 missing. | Clean (`_Static_assert` guards present). |
| **ABI / IO / MicroVM / Exec** (`abi/`, `io/`, `vm/`, `exec/`) | `abins`, `fault_bridge`, `uring_netpipe`, `cros_mvm` are policy/ring models (0 `io_uring_enter`/`KVM_RUN`). Live `mmap`/`mprotect`/`prctl` exist in `exec/elf64`, `macho64`, `pe64`, `sandbox`. | Absent in 7/8 `src/runtime/exec/*.c` (only `pe64` uses `kira_hugepage.h`). | 0 floats. Missing INT8 guards in 7/8 `exec/*.c`. | 51 missing in `exec/` (`dispatch` 15, `ipa` 14, `macho64` 8, `dex_vm` 7, `elf64` 4, `abi_bridge` 3). | `exec/*.c` lack `_Static_assert(< 65536)` guards. |

---

## 2. Quantitative Summary of Remaining Gaps

- **Missing Formal Contracts (`requires`/`ensures`/`terminates`/`effects`):** **268 definitions** across 17 files (`android_ipc` 137, `core_dispatcher` 51, `exec` 51, `android_art` 21, `kira_perm.c` 8). Every other audited module is at 100% contract coverage.
- **Residual Floating-Point Sites:** Concentrated in **4 files** — `kira_plist.c` (22 hits), `kira_ios_uikit_bridge.c` (`double` coordinate/scale math), `kira_binder.c:182,194` (`write_f32`/`read_f32`), and `kira_shader.c:1067` (`double kira_shader_cache_hit_rate`).
- **Uncalled or Missing INT8 Anomaly Guards:** 3 uncalled (`kira_elf_dyn.c:104`, `kira_elf_reloc.c:179`, `kira_ebpf_elf.c:141`), 1 truncated check (`kira_elf_sym.c:1284`), and 22 missing across dispatcher/Android/Apple/VDF/`exec/` modules.
- **2 MiB HugePage Migration Candidates:** Replace residual `malloc`/`calloc`/`realloc`/`aligned_alloc` in `kira_elf_sym.c:577`, `kira_elf_dyn.c:682`, `kira_apk.c:347`, `kira_apk_manifest.c:229-777`, `kira_reg.c:652,740`, `kira_vdf.c:484,549`, and `kira_shader_spirv.c:2877,2986`, and wire `kira_huge_alloc_tier` into `kira_exec_elf64.c` and `kira_exec_macho64.c`.

---

## 3. Prioritized High-ROI C11 Upgrades (No `4 MiB` Cap)

### P0 — Correctness & Fail-Closed Security
1. **SPIR-V `OpSwitch` & CSPRNG Bounded Init (`src/runtime/gpu/`):** Make `kira_shader_spirv.c:238-242,283-287` fail closed (or grow via `kira_huge_alloc`) instead of silently dropping `OpTypeInt`/selector widths past 32/128 entries; add a bounded retry cap to `kira_vulkan_pipeline.c:325-353`.
2. **Wire Dead INT8 Guards (`src/runtime/core/`):** Invoke the existing INT8 anomaly scorers in `kira_elf_dyn.c:104`, `kira_elf_reloc.c:179`, and `kira_ebpf_elf.c:141`, and propagate full `chain_probes` scoring in `kira_elf_sym.c:1284`.
3. **Iterative Path Canonicalization & `openat2` (`src/runtime/core/`):** Convert `kira_ns.c:771` 16-hop recursion to an iterative loop and add `CLONE_INTO_CGROUP` + `openat2` (`RESOLVE_BENEATH`) to `kira_cgroup.c`.
4. **Eliminate Residual `malloc`/`realloc` in Untrusted Parsers (`src/runtime/android/`):** Migrate `kira_apk.c:347` and `kira_apk_manifest.c:229-777` to bounded `kira_huge_alloc_tier` arenas with strict overflow checks.

### P1 — Real Cross-OS Execution & Zero-Float/AVX2 Performance
5. **Runtime Dispatch & Unified Loaders:**
   - Wire `kira_oci_image.h`, `kira_flatpak.c`, `kira_obj_table.c`, `kira_proto_vm.c`, and `kira_fast_acl.c` into `kira_run.c`.
   - Integrate `kira_elf_loader.c` → `kira_elf_ldso.c` → `kira_elf_reloc.c` → `RELRO` → `e_entry` handoff, and add real `Elf64`/BTF section parsing to `kira_ebpf_elf.c`.
   - Bind `kira_dyld4_fixups.c` directly into `kira_macho_exec_arena_run`.
   - Add a `dex2oat`/Zygote `execveat`+`pidfd` launch path and replace the fixed inspection cap in `kira_android_art.c:773` with a streamed `2 MiB` HugePage mapping.
6. **Runtime AVX2 Dispatch & Integer Fixed-Point:**
   - Switch `kira_dxvk.c:3766` from compile-time `#if defined(__AVX2__)` to runtime `__builtin_cpu_supports("avx2")` dispatch (matching `kira_pe.c`, `kira_reg.c`, `kira_shimdb.c`).
   - Convert `kira_plist.c`, `kira_ios_uikit_bridge.c:288-524`, `kira_binder.c:182,194`, and `kira_shader.c:1067` to Q16.16 / bps / `uint32_t` bit APIs so `src/runtime/` reaches strict zero-float parity.
   - Add optional runtime-dispatched AVX2 lanes for ID/hash scans in `kira_shader_spirv.c:126`, `kira_vk_sync2.c:256`, and `kira_shader.c:232`.

### P2 — Formal Contract Closure & Stack Assertions
7. **Complete Remaining 268 Formal Contracts:** Target `android_ipc` (137), `core_dispatcher` (51: `kira_pwa.c`, `kira_flatpak.c`), `src/runtime/exec/` (51), `android_art` (21), and `kira_perm.c` (8 missing + 44 boilerplate stubs).
8. **Enforce `_Static_assert(< 65536)` Across Unguarded Files:** Add compile-time struct/buffer ceiling assertions to `src/runtime/exec/*.c`, `kira_ipa.c`, `kira_ios_uikit_bridge.c`, `kira_argbuf_vk.c`, `kira_mesh_icb.c`, and `kira_scene_fsm.c`.
