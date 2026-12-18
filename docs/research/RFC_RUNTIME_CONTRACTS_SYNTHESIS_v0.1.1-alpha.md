# RFC: KiraOS Runtime Contracts, `llm.asm` & Cross-OS Execution Synthesis (`v0.1.1-alpha`)

- **Date:** 2026-12-19
- **Baseline:** `lane/head-2/runtime-btree-vault-hive-pty @ 624c08c` (6-binary ELF total `2,971,480 B`, Security Gate `PASS=222 FAIL=20`)
- **Scope:** Team 3 & Team 7 (`src/runtime/*`, `include/*`, `tests/runtime/test_adversarial_vm.c`), 10-architect read-only cross-reference against `docs/research/QNA_INDEX.md` (Studies `144`–`149`), `llm.asm` (`2 MiB` `MADV_HUGEPAGE`, AVX2 `INT8xINT8`, `0-float` INT8 LSM guard), and `truss` (formal `requires`/`ensures`/`terminates`/`effects` contracts + replayable proof/fuzz).
- **Hard Invariants:** **NO `4 MiB` cap** (all arenas `>= 2 MiB` `MADV_HUGEPAGE` and uncapped/chained), **`0 >= 64 KiB` stack frames**, **zero wave/ticket jargon** in new code/comments, **100% local-first ISO C11**.

## 1. Hard-Gate Delta vs. `v0.1.0-alpha` (`c211173` -> `624c08c`)

| Gate | `v0.1.0-alpha` (`2026-12-14`) | `v0.1.1-alpha` (`2026-12-19`) | Remaining Delta |
| :--- | :--- | :--- | :--- |
| **`>= 64 KiB` stack frames** | 5 mega-structs (`<= 83,680 B`) | **0 violations** across all 10 domains | Trim 3 `10–21 KiB` outliers (`kira_android_art.c:1303`, `kira_landlock.c:493`, `kira_macho.c:1328`) to `< 8 KiB`; add `_Static_assert` guards to `kira_cros_mvm.c`, `kira_dyld_cache.c`, `kira_ios_uikit_bridge.c`, `kira_ipa.c`, `kira_mach_bridge.c`. |
| **Artificial `4 MiB` cap** | Removed in core, residual in `kira_ipa.c` | **0 violations** across all 10 domains | Lift secondary fixed limits: `KIRA_WAYDROID_MAX_PROPS = 32U` (`include/kira_waydroid.h:19`), `KIRA_SELINUX_MAX_RULES = 256U` (`include/kira_android_selinux.h:43`), `KIRA_METAL_ARENA_MAX_SLABS = 64` (`include/kira_metal_vk.h:651`). |
| **`2 MiB` `MADV_HUGEPAGE`** | 4 callers | Live in Core, Win32, GPU, Apple, Android, VM | Wire `kira_exec_elf64.c:220-244` (raw `mmap`), `kira_apk_manifest.c:229-777`, and `kira_apk.c:347`; replace `kira_huge_dontneed` zeroing assumptions (`kira_abins.c:929-936`, `kira_fault_bridge.c:1174-1181`). |
| **`0-float` INT8 LSM guard** | Partial | Live in most modules | Purge remaining `double`/`math.h` in `kira_ios_uikit_bridge.c:12,29,204-268,429-440,1992` (use Q16.16 `int64_t`), `kira_shader.c:1067-1072`, and unguarded `strtod` `NaN`/`Inf` in `kira_plist.c:1652`. Add guards to `kira_ios_uikit_bridge.c`, `kira_mach_bridge.c`, `kira_android_keystore.c`, `kira_exec_elf64.c`. |
| **Legacy wave-numbered symbols** | Present | **4 exact hits left** in audited files | Rename `kira_ll_w29_selftest` (`kira_landlock.c:1951`), `kira_landlock_w31_selftest` (`kira_landlock.c:2154`), `kira_ns_w29_selftest` (`kira_ns.c:1908`), `kira_ns_mountark_w30_selftest` (`kira_ns.c:2194`). |

## 2. P0 Fail-Closed Security & Contract Defects

1. **`kira_vkmem_res_table_init` & selftest UB (`src/runtime/gpu/kira_vk_mem.c:1734-1763, 2218-2222`):** Contract guarantees `*tbl` is zeroed on error, but `memset(tbl, 0, sizeof(*tbl))` runs at `:1763` *after* four early error returns (`:1742-1761`). Coupled with uninitialized `kira_vkmem_res_table_t res_tbl;` at `:2218`, an early error passes garbage `tbl->arena` to `kira_huge_free`/`free` at `:2222`. **Fix:** Validate `tbl != NULL`, `memset` immediately before `:1742`, and initialize `res_tbl = {0};`.
2. **Keystore predictable CSPRNG fallback (`src/runtime/android/kira_android_keystore.c:537-557`):** `aks_provision_seed()` falls back to `CLOCK_MONOTONIC`/`getpid()`/pointer entropy if `getrandom(2)` and `/dev/urandom` fail. **Fix:** Fail closed with an error; add 0-float INT8 LSM guard on KeyMint ops (`:1126-1154`).
3. **Darwin SUD fail-open trap (`src/runtime/apple/kira_darwin_abi.c:341-359`):** `kira_sud_should_trap()` returns `false` (allow) on invalid/overflowed `reg`. **Fix:** Return `true` (fail-closed) whenever `mode != OFF`.
4. **Unenforced INT8 anomaly score & dead guard (`src/runtime/core/kira_fast_acl.c:1082,1100`, `src/runtime/core/kira_elf_reloc.c:179`):** `kira_fast_acl.c` logs `anomaly_score` without blocking at `>= 64` (unlike `kira_portal_fd.c:87,1846`); `reloc_entry_anomaly_guard_i8()` in `kira_elf_reloc.c` is defined but never called. **Fix:** Enforce fail-closed rejection in both paths.
5. **Path validation & `O_PATH` parity (`src/runtime/core/kira_compat_capsule.c:304-343`, `src/runtime/core/kira_fast_acl.c:347,832,1155`, `src/runtime/vm/kira_cros_mvm.c:832-834`):** Add `RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`, `st_dev` invariance, and `S_ISREG` checks; replace `strlen` before validation with `strnlen`; unify `//` handling between `kira_cros_mvm.c` and `kira_abins.c:299-301`.
6. **IOCP / MPSC & HugePage zeroing (`src/runtime/io/kira_uring_netpipe.c:1940-1975, 2057`, `src/runtime/abi/kira_abins.c:929-936`, `src/runtime/abi/kira_fault_bridge.c:1174-1181`):** Replace relaxed `port->tail` with atomic/MPSC ordering, reserve a cancel/backpressure CQE slot, guard `used * 127ULL` overflow, and add explicit zero-verify/fallback `memset` instead of assuming `kira_huge_dontneed` zeroes shared or unsupported mappings.

## 3. Formal `truss` Contract & Proof-Chain Gaps

| Domain | Exact Contract / Proof Gap | Required Closure |
| :--- | :--- | :--- |
| **Core ELF** | `kira_exec_elf64.{h,c}` lacks all `Contract:` blocks; missing `e_ehsize`, `p_align`, and `PT_GNU_STACK` (`PF_X`) checks (`kira_exec_elf64.c:79-86,121-170`). | Mirror `kira_elf_loader.c` contracts & header checks; add `exec_elf64_phdr_guard_i8()`. |
| **Core ACL / Capsule** | `include/kira_fast_acl.h:127-190,283-304` and `include/kira_compat_capsule.h:53-169` omit header contracts; `kira_portal_fd.c:442` trusts `ev->prev_crc32c` after ring wrap. | Mirror `.c` contracts into headers; persist USN base-hash anchor and synchronize `g_picker_state`/`g_portal_audit`. |
| **Win32 PE / Hive** | `kira_reg.c:3064-3144` caps `steps <= 65536` without a visited-cell cycle set; `kira_exec_pe64.c:786` discards redundant hash. | Add compact visited-hash check + deterministic `kira_hive_proof_t`; fail closed on PE overlap before `map_plan`. |
| **Apple Mach-O / Darwin** | Only 3/8 Apple TUs emit/verify proofs (all `static`); `kira_darwin_abi.c:800-824` wraps `seq` at `UINT32_MAX`; `kira_darwin_abi.c:562-582` skips pairwise chained-fixup overlap checks. | Export proof APIs across all 8 TUs; widen KDP1 `seq` to `uint64_t` with chain verifier; add pairwise `seg_off` overlap check. |
| **Android Parsers** | **90 of 203** functions lack contracts: `kira_android_binder_rpc.c` (34), `kira_apk_manifest.c` (26), `kira_apk.c` (11), `kira_android_art.c` (8), `kira_gpu_ioctl.c` (5), `kira_android_aab.c` (3), `kira_dex.c` (3). | Close helper/accessor contracts + bound `string_count`/`res_map` allocations in `kira_apk_manifest.c`. |
| **Proof Deduplication & Fuzz** | Copy-pasted 48 B `kira_l3_proof_rec_t` using non-cryptographic FNV-1a (`kira_abins.c:1315`, `kira_uring_netpipe.c:2095`, `kira_cros_mvm.c:1900`); **0** `LLVMFuzzerTestOneInput` harnesses across audited TUs. | Unify into one shared SipHash-2-4/HMAC proof helper; expand `tests/runtime/test_adversarial_vm.c` to cover `kira_abins`, `kira_fault_bridge`, `kira_uring_netpipe`, and seeded corpus replay. |

## 4. High-ROI Real OS Upgrades (Beyond Linux-Skin)

1. **Cross-OS Win64 Execution (`src/runtime/exec/kira_exec_pe64.c:320-334, 827-938`):** Isolate untrusted PE32+ images in a disposable one-shot worker (avoiding permanent `mseal(2)` VMA leaks on unload) and seal PE headers alongside RO/RX sections. Expand the 13-stub IAT (`VirtualAlloc`, `HeapAlloc`, `TlsAlloc`, `GetModuleHandle`, `GetProcAddress`, `WriteFile`) with a guarded `TEB`/`PEB` (`gs:[0x30]/[0x60]`) + `.pdata` unwind bridge (`Kira-UnwindBridge`).
2. **Core Kernel Security Primitives (`kira_ns.c`, `kira_landlock.c`, `kira_seccomp.c`):** Wire `mseal(2)` + `ARCH_SHSTK_LOCK` CET shadow-stack enforcement and `openat2(..., RESOLVE_BENEATH)` into path gates; deprecate by-value `kira_ll_ruleset_init()` (`19,024 B` frame at `kira_landlock.c:493`) in favor of `kira_ll_ruleset_init_at()` (`:518`).
3. **Android 16 Real Transport & Lifecycle (`kira_android_selinux.c`, `kira_binderbox.c`, `kira_waydroid.c`, `kira_art16_gate.c`):** Bind SELinux/BinderBox to `/sys/fs/selinux` (`security_compute_av`), `SO_PEERSEC`, and live `BINDER_WRITE_READ`/`SCM_RIGHTS`. Replace `waydroid` CLI string formatting with `clone3`+`execve`+`cgroup.freeze`/`cgroup.kill` and `wp_linux_drm_syncobj_v1` fences; add APK Signature Scheme v2/v3 verification alongside `kira_art16_gate.c`.
4. **Apple Syscall & Vectorized Hot Paths (`kira_darwin_abi.c`, `kira_abins.c`, `kira_uring_netpipe.c`, `kira_cros_mvm.c`):** Wire live `PR_SET_SYSCALL_USER_DISPATCH` with compile-time sortedness check on the 36-entry Darwin LUT; replace O(N) 65,536-slot scan in `kira_l3_csq_arena_insert` (`kira_uring_netpipe.c:1534-1575`) with a 64-bit hierarchical bitmap; align `kira_mvm_balloon_step` (`kira_cros_mvm.c:493`) to `2 MiB` THP; vectorize scalar `int32_t` guards (`kira_abins.c:823-896`) to AVX2 `INT8xINT8` batch scoring.

## 5. Execution Order (Next Local Runs)

1. **Patch P0 fail-closed defects:** `kira_vk_mem.c:1738-1763,2218`, `kira_android_keystore.c:537-557`, `kira_darwin_abi.c:341-359`, `kira_fast_acl.c:1082`, `kira_elf_reloc.c:179`, `kira_uring_netpipe.c:1940-1975,2057`.
2. **Close `llm.asm` & `truss` gaps:** `kira_exec_elf64.c` HugePage + contracts, `kira_ios_uikit_bridge.c` Q16.16 `0-float` + INT8 guard, `kira_plist.c` `isfinite`, 90 missing Android parser/helper contracts, and 4 wave-symbol renames.
3. **Wire proof & fuzz parity:** Unify `kira_l3_proof_rec_t`, export Apple/Android proof APIs, add `kira_hive_proof_t`, and expand `tests/runtime/test_adversarial_vm.c` with replayable seed logging.
4. **Upgrade execution surface:** Disposable PE32+ worker + `TEB`/`PEB` stubs, live `mseal`/CET/`openat2`, SELinux/Binder `SO_PEERSEC`, `clone3`+`cgroup` Waydroid lifecycle, and hierarchical CSQ bitmap.

*Note on verification:* Static read-only cross-reference across 10 disjoint architect lanes; standalone `llm.asm`/`truss` sibling repos are absent outside `KiraOS/`, so alignment was verified against `docs/research/QNA_INDEX.md` and live in-repo primitives.
