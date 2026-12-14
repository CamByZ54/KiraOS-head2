# KiraOS Runtime Contracts, `llm.asm` Alignment & Cross-OS Execution Synthesis RFC (`v0.1.0-alpha`)

- **Status:** `CONDITIONAL GO` (10-Architect Local-First Synthesis)
- **Branch / Baseline:** `lane/head-2/runtime-btree-vault-hive-pty` (`c211173`, rebased on `upstream/main` `c9712ca`)
- **Verified Baseline Metrics (`docs/contracts/contract_proof.json`):**
  - `artificial_4mib_cap`: `"REMOVED"` (no ELF size cap; optimize for low memory footprint and `0 >= 64 KiB` stack frames)
  - `total_elf_bytes`: `2,417,024 B` (`6/6` binaries)
  - `fleet_bss_bytes`: `33,832 B` (`build/kira-run`: `1,160 B`; `build/kira-compositor`: `28,672 B`)
  - `parser_fuzzer_inputs`: `128,000` (`secgate_team3_runtime_fail`: `0`)
- **Design Invariants:** Pure ISO C11 (`-std=c11 -Wvla -Wall -Wextra -Werror`), `0 B` new `.bss`, `0 >= 64 KiB` stack frames, `2 MiB HugePage` (`MADV_HUGEPAGE | MADV_DONTFORK`), `0-float` hot paths, `truss` formal contracts (`requires`/`ensures`/`terminates`/`effects`), and zero wave/ticket jargon.

---

## 1. High-ROI Real OS Upgrades Beyond Linux-Skin

### 1.1 Live Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`) & Fault Bridge
- **Current Gap:** `src/runtime/apple/kira_darwin_abi.c` (`k_darwin_syscall_lut`, `kira_sud_region_init`), `src/runtime/apple/kira_mach_guard.c`, `src/runtime/abi/kira_abins.c`, `src/runtime/abi/kira_fault_bridge.c` (`kira_fb_step_unwind`), and `src/init/kira_mem_arena.c` (`kira_sud_gate_t`) exist in-tree but are un-wired in `src/runtime/core/kira_run.c` (`0` live syscalls). `kira_run.c:4173` still prints `"planned"` for Mach-O `--inspect`, and Win32 `kira_pe_classify()` delegates only to external Wine/Proton.
- **Upgrade Target:**
  1. Wire live `PR_SET_SYSCALL_USER_DISPATCH` with `SIGSYS` `ucontext_t` register translation into `kira_run.c` and `kira_abins.c`.
  2. Connect `kira_fb_step_unwind()` to `.pdata` (PE/SEH), `compact_unwind` (Mach-O), and `.eh_frame` (ELF) tables for deterministic cross-ABI fault recovery.
  3. Add in-tree Win32 `ntdll` / COM-ROT shims and Darwin `kqueue`/`kevent64_s`, IOKit/DriverKit, and Swift/ObjC ABI dispatch tables so non-Linux binaries execute via kernel-backed dispatch rather than stubbed metadata inspection.

### 1.2 Kernel-Backed Isolation, IPC & MicroVM Acceleration
- **Landlock & Path Containment:** Wire `kira_ll_prepare_enforcement()` (`src/runtime/core/kira_landlock.c`) to live `SYS_landlock_create_ruleset` / `SYS_landlock_restrict_self`. Enforce `SYS_openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` in `src/runtime/core/kira_compat_capsule.c:316` without falling back to `openat`.
- **Async I/O & Binder IPC:** Wire `src/runtime/io/kira_uring_netpipe.c` to `io_uring_setup` (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`), `src/runtime/android/kira_binder.c` to `/dev/binderfs` + `AF_UNIX`/`SCM_RIGHTS`, `src/runtime/android/kira_android_zygote.c` to `clone3` + `seccomp`, and `src/runtime/gpu/kira_gpu_ioctl.c` to `seccomp-bpf` ioctl allowlists.
- **Kernel Object Handles & Venus DMA-BUF:** Back `kira_obj_table.c` with `pidfd`/`memfd`/`eventfd`, and bridge `src/runtime/vm/kira_cros_mvm.c` (`/dev/kvm` + `KIRA_TRAPVMM_GPU_VENUS_DMABUF`) into `src/runtime/gpu/kira_vk_sync2.c` timeline semaphores.

---

## 2. `llm.asm` Alignment (`2 MiB HugePage`, `AVX2 INT8xINT8`, `0-Float` Hot Paths)

### 2.1 `2 MiB HugePage` Arena Expansion
`include/kira_hugepage.h` (`MADV_HUGEPAGE` + `MADV_DONTFORK`) currently has only **4 callers** in `src/runtime/core/` (`kira_ns.c:116`, `kira_run.c:153`, `kira_t3_run_wiring.c:77,153`) and `kira_cros_mvm.c:189`, with **0 callers** across `apple/`, `win32/`, `android/`, and `gpu/`.
- **High-ROI Targets:** `kira_elf_loader.c` (segment arenas), `kira_pe.c` (PE image mapping), `kira_dyld_cache.c` (shared cache slices), `kira_dxvk.c` (state/shader caches), `kira_apk.c` / `kira_dex.c` (DEX/ART arenas), and `kira_vk_mem.c` (staging/descriptor pools).

### 2.2 `0-Float` Hot-Path Remediation & INT8 LSM Scoring
- **Eliminate Float/Double on Hot Paths:** Convert floating-point math to Q16.16 fixed-point, INT8, or integer basis-points in:
  - `src/runtime/apple/kira_ios_uikit_bridge.c:94-146, 251-267`
  - `src/runtime/gpu/kira_hud.c`, `src/runtime/gpu/kira_gamepad.c`
  - `src/runtime/gpu/kira_vk_mem.c:524, 528` and `src/runtime/gpu/kira_shader.c:769-774`
  - `src/runtime/android/kira_binder.c:182, 194`
- **Expand `0-Float` INT8 LSM Guard:** Generalize `kira_seccomp_syscall_anomaly_score_i8()` (`src/runtime/core/kira_seccomp.c:1532`) to score anomalous sequences across Landlock path probes, ACL checks, SUD traps, Win32 handle elevations, and GPU ioctl boundaries.

### 2.3 `AVX2 INT8xINT8` / SIMD Vectorization
Zero `__AVX2__` code paths exist in `src/runtime/*`. Add runtime-CPUID-gated `__AVX2__` fast paths (with scalar C11 fallback) for:
- `kira_dex_adler32` and `kira_adb_checksum` (`src/runtime/android/`)
- `kira_shader.c` SHA-256 / CRC32 and `kira_vulkan_pipeline.c` FNV-1a (`src/runtime/gpu/`)
- `kira_mac_bundle.c` CDHash verification (`src/runtime/apple/`)

---

## 3. `truss` Formal Contracts, Security Parser Bugs & Fuzzing Gaps

### 3.1 Unfuzzed Parser Inventory
`tests/security/test_parser_fuzz_audit.c` currently fuzzes only 16 parsers (`kira_elf`, `kira_pe`, `kira_macho`, `kira_plist`, `kira_dyld4_fixups`, `kira_dex` in the runtime subset). The following **24 parsers** lack ASAN+UBSAN fuzzing and formal `truss` (`requires`/`ensures`/`terminates`/`effects`) annotations:
- **Core / Net / IO:** `kira_seccomp_policy_parse`, `kira_ll_compile_policy`, `kira_compat_verify_capsule`, `kira_actmap_verify_and_seal_memfd`, `kira_elr_plan_segments`, `kira_vpn_parse_config`, `kira_dhcp_ipv4_parse`, `kira_hid_parse`, `kira_pwa_parse_json`, `kira_uring_netpipe`
- **Apple / Win32:** `kira_dyld_cache`, `kira_trie_bind`, `kira_ipa`, `kira_mac_bundle`, `kira_metal_mtlb_parse`, `kira_reg_parse`, `kira_vdf_parse`, `kira_dxvk_cache_inspect`, `kira_sbpe_authenticode_sha256`
- **Android / GPU:** `kira_apk`, `kira_apk_manifest`, `kira_android_art`, `kira_vkpipe_deserialize`, `kira_spv_parse_bytes`

### 3.2 Critical Per-Function Contract Bugs
| Component / Location | Contract Defect | Required Remediation |
| :--- | :--- | :--- |
| `src/runtime/core/kira_elf_loader.c:146-152` | `validate_elf64_image_headers` returns `KIRA_ELR_OK` on `NULL`/non-ELF; `kira_elr_plan_segments` flags `has_wx_segment` without failing; `kira_elr_build_stack` falls back to deterministic `splitmix64_next`. | Fail closed (`-EINVAL`/`-EACCES`) on invalid headers or `PF_W\|PF_X`; require `getrandom(2)` / CSPRNG for stack canary & ASLR entropy. |
| `src/runtime/core/kira_landlock.c:650-700` | `kira_ll_check_path` documents symlink rejection but omits `kira_ll_is_symlink_path`. | Enforce `lstat`/`O_NOFOLLOW`/`openat2(RESOLVE_NO_SYMLINKS)` check in `kira_ll_check_path`. |
| `src/runtime/core/kira_t3_run_wiring.c:350-401` | `kira_cap_compute_mac` uses non-cryptographic SplitMix XOR-multiply; `kira_shadow_elevate` bumps `current_epoch` globally (DoS). | Replace with HMAC-SHA256 / SipHash-2-4 keyed MAC; scope epoch bumps per-domain/capsule. |
| `src/runtime/win32/kira_reg.c:1512-1579` | `kira_hive_super_t.crc32c` hashes only the 12 B superblock, leaving `cells[]` and `arena[]` unauthenticated. | Compute CRC32C / SHA-256 over superblock + `cells[]` + `arena[]` bounds before commit. |
| `src/runtime/apple/kira_ipa.c:12` | Residual **`4 MiB` cap**: `KIRA_IPA_INFO_PLIST_MAX_BYTES (4U * 1024U * 1024U)`. | Remove the artificial `4 MiB` cap; validate against dynamic HugePage/arena budget and ZIP bounds. |
| `src/runtime/apple/kira_mac_bundle.c:620-632` | `strstr` `CodeResources` check without hashing `Contents/Resources/*`. | Parse `CodeResources` plist seal and verify SHA-256 digests of `Contents/Resources/*`. |
| `src/runtime/android/kira_apk.c:511-649` | `scan_local_headers()` fallback skips Central Directory symlink/special-file checks; zero APK v2/v3 signature verification; triplicated 16 KiB ELF validators (`kira_art16_gate.c`, `kira_binderbox.c`, `kira_waydroid_art.c`). | Require Central Directory validation (`S_ISLNK`/mode check), enforce APK Signature Scheme v2/v3 block verification, and unify the 16 KiB ELF validator into one shared helper. |
| `src/runtime/android/kira_android_keystore.c:505-516` | Predictable PRNG fallback (`fallback_counter`). | Fail closed if `getrandom(2)` / `/dev/urandom` fails; remove `fallback_counter` `.bss` state. |
| `src/runtime/io/kira_uring_netpipe.c:98-163` | Mutates `ctx->backend` before rejecting invalid flags; ignores `caps->landlock_abi`. | Validate flags and `caps->landlock_abi` *before* mutating `ctx`; enforce `truss` atomicity. |
| `src/runtime/io/kira_pwa.c:722-774,1812` & `include/kira_lockdown_web.h:143-182` | Permits numeric/hex/octal IPv4 host spoofing, `http://[::1]` inconsistency, silent `(void)kira_lw_load_root_config`, and `"https://"` exclusion-bypass bug. | Canonicalize hostnames/IPv4/IPv6 strictly, check `kira_lw_load_root_config` return code, and fix scheme-prefix matching in `kira_lockdown_web.h`. |
| `src/runtime/gpu/kira_shader.c:980`, `kira_vulkan_pipeline.c:672`, `kira_shader_spirv.c:386-391` | Cache validation uses CRC32 / FNV-1a instead of SHA-256; `kira_shader_spirv.c` hard-rejects SPIR-V > `16 KiB` (`4096` words). | Upgrade shader/pipeline cache keys to SHA-256; raise SPIR-V bound to HugePage-backed streaming validation. |

---

## 4. `>= 64 KiB` Stack Frame, Mega-Struct & `.bss` Remediation Plan

### 4.1 Mega-Structs (`>= 64 KiB`) Allocated on Stack
Move the following 5 structures off the stack into `kira_hugepage.h` / arena-backed allocations (and update their unit tests):
1. `kira_ll_domain_t` (`include/kira_landlock.h`): **~304 KiB**
2. `kira_intent_registry_t` (`include/kira_android_binder_rpc.h:142`): **287,240 B** (stack-allocated in `test_android_binder_rpc.c`)
3. `kira_selinux_fc_db_t` (`include/kira_android_selinux.h:97`): **192,520 B** (stack-allocated in `test_android_selinux.c`)
4. `kira_macho_image_t` (`include/kira_macho.h:241`): **117,328 B** (stack-allocated 8x in `test_macho.c`)
5. `kira_vksync_graph_t` (`include/kira_vk_sync2.h:290`): **65,552 B** (stack-allocated 16x in `test_vk_sync2.c`)

### 4.2 High-Water Call-Chain & Standalone Stack Frames
- `exec_sandboxed_elf_profile_ex` (`19,648 B`) -> `apply_app_seccomp` (`32,896 B`) -> `kira_seccomp_policy_parse` (`31,136 B`) = **`83,680 B`**
- `exec_sandboxed_elf_profile_ex` (`19,648 B`) -> `build_profile_app_ruleset` (`19,824 B`) -> `kira_ll_compile_policy` (`38,192 B`) = **`77,664 B`**
- Standalone peak in `src/runtime/`: `kira_horizon_selftest` (**`42,032 B`**)
- **Fix:** Allocate seccomp/Landlock parser scratchpads and `kira_ll_domain_t` from a caller-owned HugePage/arena buffer passed by pointer, bringing every call chain well under `32 KiB`.

### 4.3 Residual `.bss` in `src/runtime/`
All Apple, GPU, VM, and IO runtime modules already hold `0 B` `.bss`. Eliminate the remaining `1,081 B` `.bss` across 6 runtime files:
- `src/runtime/io/kira_portal_fd.c:922` (`1,024 B`)
- `src/runtime/core/kira_run.c` (`33 B`)
- `src/runtime/win32/kira_reg.c:1350` (`8 B`)
- `src/runtime/android/kira_android_keystore.c:507` (`8 B`)
- `src/runtime/core/kira_compat_capsule.c:343` (`4 B`)
- `src/runtime/android/kira_waydroid.c:1940` (`4 B`)

---

## 5. Cross-OS Binary Execution Priorities

1. **Priority 1 — Security & Fail-Closed Contracts:** Fix the 11 parser/crypto/isolation defects in Section 3.2 (including removing `KIRA_IPA_INFO_PLIST_MAX_BYTES` `4 MiB` cap), eliminate `>= 64 KiB` stack frames/mega-structs and `1,081 B` runtime `.bss`, and add ASAN+UBSAN fuzz harnesses for all 24 unfuzzed parsers.
2. **Priority 2 — Live SUD & Kernel-Backed Runtime:** Wire `PR_SET_SYSCALL_USER_DISPATCH` + `SIGSYS` fault bridge + `.pdata`/`compact_unwind`/`.eh_frame` unwinding into `kira_run.c`, enable `SYS_landlock_restrict_self`, `SYS_openat2`, `io_uring_setup`, and `/dev/binderfs`.
3. **Priority 3 — `llm.asm` Performance & Zero-Float Parity:** Roll out `include/kira_hugepage.h` to `apple/`, `win32/`, `android/`, `gpu/`, eliminate remaining `float`/`double` hot paths, vectorize hash/checksum loops with `__AVX2__`, and extend `kira_seccomp_syscall_anomaly_score_i8()` across all runtime boundaries.
4. **Priority 4 — Native Cross-OS ABI Depth:** Replace `"planned"` Mach-O `--inspect` stubs and Wine-only PE routing with in-tree `ntdll`/COM-ROT shims, `kqueue`/`kevent64_s`, Swift/ObjC ABI thunks, and unified 16 KiB Android ELF validation.
