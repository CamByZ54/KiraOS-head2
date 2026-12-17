# RFC: KiraOS Runtime Research-to-Code & Formal Contract Blueprints (2026-12-18)

**Status:** Local-First Architect Synthesis (10 disjoint read-only C11 audits against `HEAD fd58794`)
**Scope:** `src/runtime/{core,abi,io,vm,gpu,win32,apple,android}` + `docs/research/QNA_INDEX.md` + `llm.asm` + `truss` formal contract standards
**Hard Invariants:** Pure ISO C11, `0` stack frames `>= 64 KiB`, `2 MiB` `MADV_HUGEPAGE` via `include/kira_hugepage.h` (no `4 MiB` cap), scalar/integer `0-float` hot-path guards, fail-closed parser contracts (`requires`/`ensures`/`terminates`/`effects`).

---

## 1. Cross-Subsystem Contract & Pattern Matrix

| Domain Slice | Files Audited | 4-Clause Contract Coverage | `>= 64 KiB` Stack Frames | `llm.asm` (`2 MiB` THP / `0-float` INT8 / AVX2) | Replayable Fuzz / Proof Gaps |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **GPU & Vulkan** (`src/runtime/gpu/`) | 6 | **314/314** (100%: `kira_shader` 52, `spirv` 49, `vkpipe` 71, `vksync2` 76, `vkmem` 37, `vkdesc` 29) | **0** (max `2,128 B` in `kira_vkmem_selftest`) | THP wired; `double` violation in `kira_shader_cache_hit_rate` (`kira_shader.c:1064-1069`); `0` AVX2 | Missing built-in selftest & `_Static_assert` in `kira_vk_desc.c` |
| **Android APK, ART & Binder** (`src/runtime/android/`) | 9 | **199/265** (`art16` 39/39, `binderbox` 41/41, `aab` 24/26, `dex` 13/16, `art` 29/36, `apk` 15/24, `manifest` 14/39, `binder_rpc` 14/49, `binder` 10/44) | **0** (max `20,992 B` in `kira_art_layer3_selftest`) | THP missing in `kira_apk.c` & `kira_binder.c`; `0-float` INT8 in `art16`/`binderbox`; `0` AVX2 | **0/9** have replayable fuzz harnesses |
| **Android Container, SELinux & Keystore** (`src/runtime/android/`) | 7 | **361/380** (`waydroid` 94/94, `waydroid_art` 17/17, `selinux` 89/89, `keystore` 116/116, `zygote` 29/29, `adb` 12/26, `gpu_ioctl` 4/9) | **0** (max `7,680 B` in `kira_waydroid.c:1919`) | THP + `0-float` INT8 on 5/7; missing in `kira_adb.c` & `kira_gpu_ioctl.c`; `0` AVX2 | **0/7** have replayable PRNG fuzz harnesses |
| **ELF & Containers** (`src/runtime/core/`) | 8 | **179/196** (`loader` 20/20, `dyn` 16/16, `reloc` 16/16, `sym` 35/35, `ldso` 41/41, `ebpf_elf` 15/15, `oci_image` 23/23, `flatpak` 14/31) | **0** (max `16,640 B` in `kira_elr_build_stack`) | THP missing in `ebpf_elf`, `oci_image`, `flatpak`; `0-float` INT8 missing in `oci_image`, `flatpak`; `0` AVX2 | No fuzz on `kira_elf_ldso.c`, `kira_oci_image.c`, `kira_flatpak.c` |
| **Sandbox & Isolation** (`src/runtime/core/`) | 9 | **363/393** (8/9 at 100%; `kira_perm.c` has 14/44 specific, 30/44 boilerplate) | **0** (max `18,992 B` in `kira_ll_ruleset_init`) | THP missing in `cgroup`, `fast_acl`, `perm`; `0` AVX2 | No fuzz on `ns`, `cgroup`, `portal_fd`, `fast_acl`, `obj_table`, `proto_vm`, `perm` |
| **Win32 Runtime** (`src/runtime/win32/`) | 8 | **441/441** (100% across all 8 files) | **0** (max `11,856 B` in `kira_pe_selftest_layer3`) | All 8 include `kira_hugepage.h`; `0-float` INT8 Q7 guards in 4 modules; `0` AVX2 | Only `kira_pe.c` has mutational fuzz + proof chain; 7/8 unfuzzed |
| **Apple Mach-O & Loader** (`src/runtime/apple/`) | 7 | **319/319** (100% across all 7 files) | **0** (max `16,768 B` in `kira_macho_parse_slice_fd`) | THP missing in `trie_bind`, `darwin_abi`; `0-float` INT8 missing in `trie_bind`, `darwin_abi`, `mach_bridge`; `0` AVX2 | 5/7 unfuzzed (`dyld_cache`, `trie_bind`, `darwin_abi`, `mach_bridge`, `mach_guard`); 3 lack proof emit/verify |
| **Apple Bundles, iOS & Metal** (`src/runtime/apple/`) | 9 | **505/505** (100% across all 9 files) | **0** (max `16,816 B` in `kira_metal4_cache_load`) | THP missing in `argbuf_vk`, `mesh_icb`, `scene_fsm`; `double` in `kira_ios_uikit_bridge.c` hot path; `0` AVX2 | 7/9 unfuzzed; `kira_ipa.c` only partially fuzzed |
| **ABI, Fault, `io_uring`, MicroVM & Dispatcher** (`abi/`, `io/`, `vm/`, `kira_run.c`) | 5 | **284/284** (100% across all 5 files) | **0** (max `20,768 B` in `kira_abins_layer3_selftest`) | All 5 wire `kira_hugepage.h` + `0-float` INT8; `0` AVX2 | `kira_fault_bridge.c` missing `kira_l3_proof_rec_t` + seeded fuzz |
| **Networking, PWA, HID & Telemetry** (`src/runtime/core/`) | 18 | **422/479** (14/18 at 100%; `vpn` 59/60, `pwa` 27/59, `t3_run_wiring` 0/23, `t3_w42_wiring` 0/2) | **0** (max `8,384 B` in `kira_shot_inspect_fd`) | Only `kira_compat_capsule.c` uses THP; `float`/`double` in `gamepad` (70), `hud` (49), `prof` (3); `0` AVX2 | **0/18** in `contract_proof.json` or `test_parser_fuzz_audit.c` |

*Cross-cutting finding:* Every audited slice achieves **zero `>= 64 KiB` stack frames** under `-O2 -Wstack-usage=65536`. Across all 76 audited C11 translation units, **zero AVX2 `INT8xINT8` intrinsics** are active yet; all INT8 LSM anomaly guards use portable scalar C11 integer dot-products.

---

## 2. High-ROI Real OS Upgrades (Beyond Linux-Skin)

1. **Live Kernel Syscall User Dispatch (SUD) & Fault Bridge Integration**
   - `kira_fault_bridge.c:678` (`kira_fb_prepare_user_dispatch`) and `kira_darwin_abi.c:248-341` (`kira_sud_region_init`) are currently pure struct/policy helpers.
   - Install live `sigaction(SIGSYS, SA_SIGINFO)` + `prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, ...)` inside `src/runtime/core/kira_run.c:3214-3241` (`exec_sandboxed_elf_profile_ex`) before `fexecve()` for non-native binaries.
   - Replace the hardcoded zero telemetry passed to `kira_mvm_syscall_anomaly_score_i8(0u, 0u, 0u, true)` at `src/runtime/core/kira_run.c:2501` with live trapped syscall numbers and argument flags.

2. **Real Kernel Sandboxing, `mseal(2)`, and `SO_PEERPIDFD` Capability Broker**
   - Remove the silent `KIRA_LL_ERR_INVALID_PATH` skip (`kira_landlock.c:2865-2867`) and silent `restrict_flags = 0U` downgrade (`kira_landlock.c:2931-2933`) so Landlock fails closed.
   - Wire `SECCOMP_IOCTL_NOTIF_RECV`/`SEND` + `SECCOMP_ADDFD_FLAG_SEND` for `kira_seccomp.c:2255-2257`, upgrade `kira_portal_fd.c:722,1611` from `SO_PEERCRED` to `SO_PEERPIDFD` to eliminate PID-reuse TOCTOU, and move `g_picker_state` (`224 B` mutable `.data` at `kira_portal_fd.c:148`) into caller-owned context.
   - Back `kira_proto_vm.c:38-41,105-120` W^X/immutable regions with real `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` and `mseal(2)`.
   - Replace path-string bind mounts in `kira_ns.c:2511-2574` with FD-pinned `open_tree(OPEN_TREE_CLONE)` + `mount_setattr(MOUNT_ATTR_IDMAP)` + `move_mount`, and add `O_NOFOLLOW` on `/tmp` opens at `kira_ns.c:2207,3491,3507,3535`.

3. **Real GPU Sync, Deferred-Free Memory, and Vulkan ICD Dispatch**
   - Upgrade `kira_vk_sync2.c:1500-1625` from software-only `/dev/ntsync` probing to live `DRM_IOCTL_SYNCOBJ_TIMELINE_*` / `NTSYNC_IOC_*` ioctls with `SYS_futex` backoff replacing the 65,536-iteration spin in `waiter_ring_lock` (`:347-366`).
   - Add a timeline-guarded deferred-free queue and `kira_huge_alloc_tier()` backing to `kira_vk_mem.c:1208` (replacing raw `calloc`/`free` fallbacks at `:280,377,554`).
   - Wire `dlopen("libvulkan.so.1")` + `vkQueueSubmit2` into `kira_metal_cmd_queue_submit` (`kira_metal_vk.c:5141-5174`), and cut `KIRA_M4_CHUNK_WORDS` (`kira_metal_vk.c:1905`) from `4096U` to `1024U` to shrink `kira_metal4_cache_load`/`store` stack frames from `16.8 KiB` to `< 4.5 KiB`.

4. **Real Android Isolation, `binderfs` IPC & `memfd_secret(2)` Keystore**
   - Promote `kira_android_zygote.c:1012,1120,1167` and `kira_waydroid_art.c:633-661` from plan validators to live `clone3(CLONE_INTO_CGROUP)`, private `binderfs` mount/unmount pre-`pivot_root`, `capset` + `PR_CAP_AMBIENT_CLEAR_ALL`, `PR_SET_DUMPABLE=0`, and `seccomp-bpf`.
   - Wire live `/dev/binderfs` `BINDER_CTL_ADD`/`BINDER_FREEZE`/`BINDER_WRITE_READ` transport in `kira_binder.c` and `kira_binderbox.c`.
   - Back `kira_android_keystore.c:495,3723-3733` root keys with `memfd_secret(FD_CLOEXEC)` (fallback `mlock` + `MADV_DONTDUMP`), TPM2 sealing, and AEAD sealing replacing the XOR stream + separate MAC at `:925-988`.
   - Compile `kira_gpu_ioctl.c:32-92` (`k_gpu_rules`) into a kernel-enforced `seccomp-bpf` / `USER_NOTIF` filter blocking `DRM_IOCTL_SET_MASTER`, `GEM_FLINK`, and `GEM_OPEN`.

5. **Real `io_uring`, MicroVM Launch & Atomic Networking/PWA Confinement**
   - Connect `kira_uring_netpipe.c:493-860` and `kira_run.c:2948-2974` to live `SYS_io_uring_setup` (`SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN`) + `SYS_io_uring_enter`.
   - Promote `kira_cros_mvm.c:876,1446` to launch `crosvm --sandbox` over `/dev/kvm` with `memfd`-backed `2 MiB` `MADV_HUGEPAGE` guest RAM and `virtio-fs` IDMap enforcement.
   - Upgrade `kira_sockmon.c:300-355,446-520` to `NETLINK_INET_DIAG` + IPv6 (`/proc/net/tcp6|udp6`), commit `kira_fw.c` / `kira_horizon_dns.c` egress leases via atomic `nftables` (`NFNETLINK`), and wire `kira_pwa.c:2131-2153` to real `fscrypt` v2 key eviction + `cgroup.kill`.

---

## 3. Cross-OS Binary Execution Priorities

| Target OS / Format | Primary Execution Blocker | Exact Anchor & Required Action |
| :--- | :--- | :--- |
| **Linux ELF64 & Containers** | Standalone loader modules unwired from `kira_run.c`; `kira_ebpf_elf.c` lacks ELF/BTF parsing; OCI/Flatpak metadata-only | Wire `kira_elr_map_elf_arena` (`kira_elf_loader.c:1535`) -> `kira_elr_enforce_arena_wx` (`:1660`) -> `kira_ldso_apply_relr` (`kira_elf_ldso.c:1734`) / `kira_reloc_apply_table` (`kira_elf_reloc.c:520`) -> `kira_elr_build_stack` (`:1252`). Fail closed on `NULL`/`<4 B` in `validate_elf64_image_headers` (`kira_elf_loader.c:405-412`) and on `has_wx_segment` (`:910-913`). Add streaming SHA-256/512 + `openat2` extraction in `kira_oci_image.c`. |
| **Windows PE64 / NT / DXVK** | Validation-only PE directories; text-only `.reg`; custom `KDXV` cache only | Add `kira_pe_apply_relocs()` before `mprotect`+`mseal` in `kira_pe_apply_map_plan` (`kira_pe.c:2057-2133`) for ASLR PE64 EXEs/DLLs. Add binary NT `regf`/`hbin` importer + `fsync` WAL to `kira_reg.c:3296-3370`. Add `.dxvk-cache`/`.foz` ingestion into `kira_dxvk_state_table_init` (`kira_dxvk.c:2537,2835`) and pre-warm `VK_EXT_graphics_pipeline_library` (`:1372`). |
| **macOS Mach-O / dyld4** | Metadata-only `kira_run.c:4990`; no CDHash verification or slide application | Chain `kira_macho_prepare_exec_arena` (`kira_macho.c:1987`) -> `kira_dyld4_apply_segment_fixups` (`kira_dyld4_fixups.c:1491`) -> `kira_trie_lookup_symbol` (`kira_trie_bind.c:223`). Add `CS_SuperBlob`/`CS_CodeDirectory` SHA-256 CDHash checks (`kira_macho.c:651`), `__unwind_info` parsing (`:1305`), and `slide_info` v2/v3/v5 rebase (`kira_dyld_cache.c:1073`). Expand `k_darwin_syscall_lut` (`kira_darwin_abi.c:21-61`) beyond 36 entries. |
| **iOS IPA / UIKit / Metal** | No built-in DEFLATE or ZIP64 in `.ipa`; no AIR/MSL-to-SPIR-V lowering | Add bounded in-tree RFC 1951 inflate fallback + ZIP64 extra-field parsing in `kira_ipa.c:848-854,940,992-994`. Wire `memfd_create`/`DMA_BUF_IOCTL_SYNC` drawables in `kira_ios_uikit_bridge.c` and convert `double` hot-path math (`:204-265,429-440,1988`) to `Q16.16` integer arithmetic. |
| **Android APK / ART16 / Binder** | Missing `extractNativeLibs`/`pageSizeCompat` AXML & `DT_RELR` checks; no APK Sig v2/v3 crypto | Add APK Sig v2/v3 verification + `mmap`/`kira_hugepage.h` in `kira_apk.c`, wire `DT_RELR` checks in `kira_art16_gate.c`, and enforce bounded `dex2oat` compilation in `kira_android_art.c`. |

---

## 4. Security Parser Contracts, `0-Float` Fixes & Hygiene Backlog

- **Missing 4-Clause Contracts (`truss`):** Complete `kira_apk.c` (9), `kira_apk_manifest.c` (25), `kira_android_binder_rpc.c` (35), `kira_binder.c` (34), `kira_android_art.c` (7), `kira_dex.c` (3), `kira_android_aab.c` (2), `kira_adb.c` (14), `kira_gpu_ioctl.c` (5), `kira_flatpak.c` (17), `kira_pwa.c` (32 static), `kira_vpn.c` (`:1169`), `kira_t3_run_wiring.c` (23), `kira_t3_w42_wiring.c` (2), and replace 30 boilerplate docblocks in `kira_perm.c`.
- **Parser & Concurrency Hardening:** Cap `KIRA_HID_GLOBAL_REPORT_COUNT` in `kira_hid.c:342,441,493`. Eliminate mutable `.bss` `g_spv_persistent_ring`/`g_spv_ring_busy` (`kira_shader_spirv.c:1014-1015`), hardcoded `.rodata` `root_key[32]` (`kira_vulkan_pipeline.c:251-259`), non-atomic `g_picker_state` (`kira_portal_fd.c:148`), and non-atomic slot refcounts (`kira_obj_table.c:107-117`). Note latent mega-struct `sizeof(kira_ldso_graph_t) = 927,760 B` (`include/kira_elf_ldso.h:118`) must remain heap/arena-allocated only.
- **`0-Float` Hot-Path Violations:** Replace `float`/`double` with integer microsecond / `Q16.16` / `bps` math in `kira_shader.c:1064-1069`, `kira_ios_uikit_bridge.c:204-265,429-440,1988`, `kira_gamepad.c:17-97` (70 sites), `kira_hud.c:14-110` (49 sites), and `kira_prof.c:125` (3 sites).
- **Replayable Fuzz & Proof Parity:** Wire deterministic seeded PRNG fuzz harnesses + `kira_l3_proof_rec_t` verification for `kira_fault_bridge.c`, all 16 audited Android `.c` files, 7/8 Win32 modules, 12/16 Apple modules, 3/8 ELF/Container modules, 7/9 Sandbox modules, and all 18 Networking/PWA/HID/Telemetry modules.
- **Retired Legacy Naming Cleanup:** Scrub stale `"no 4 MiB cap"` / `"> 4 MiB"` comments across audited runtime headers/sources and rename legacy prefixed symbols (`kira_shader_w32_selftest`, `kira_art_w28_selftest`, `kira_w47_xpc_*`, `kira_w47_virtiofs_*`, `w47_is_valid_*`, `kira_t3_w42_wiring.c`, and legacy selftest/comment tags in `kira_run.c`).

---

## 5. Verification Baseline

Verified against `HEAD fd58794`:
- `make clean && make -j$(nproc)`: PASS (ISO C11, `-D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`)
- `make test`: PASS `6/6`
- `make bench`: `6/6 PASS | TOTAL TIME: 742 ms` (`kira-compositor` `46 ms`, `kira-pkg` `102 ms`, `kira-run` `124 ms`, `kira-ai` `51 ms`, `kira-init` `417 ms`, `kira-ctl status --json` `2 ms`)
- `scripts/kira-security-gate.sh`: `PASS=222  FAIL=20`
- 6-binary ELF total size: `2,914,920 B`
