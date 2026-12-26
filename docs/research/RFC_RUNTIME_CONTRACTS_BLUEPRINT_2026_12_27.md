# RFC: KiraOS Runtime Contracts, HugePage, and INT8 Architecture Blueprint

- **Date:** 2026-12-27
- **Baseline Commit:** `8b0a878` (`lane/head-2/runtime-btree-vault-hive-pty`)
- **Scope:** 10-lane parallel audit across `src/runtime/` (94 `.c` files, 0 `.h`), `include/` (452 `.h` files), `src/ai/` (60 `.c` files), `Makefile`, and `docs/research/QNA_INDEX.md` (214 indexed files through Study 157)
- **Standards:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), 0 stack frames >= 64 KiB, `2 MiB` `MADV_HUGEPAGE` via `include/kira_hugepage.h`, 0-float INT8 guards, no artificial `4 MiB` binary size cap, and formal `truss` 4-clause contracts (`requires` / `ensures` / `terminates` / `effects`).

## 1. Executive Summary

At commit `8b0a878`, KiraOS passes all core hygiene invariants across the audited runtime lanes:

- **0 active artificial `4 MiB` buffer caps** across all 10 lanes (`0x400000` matches are test virtual addresses or `__X32_SYSCALL_BIT`).
- **0 stack frames >= 64 KiB (`65,536 B`), 0 VLAs, and 0 `alloca()` calls** across all audited runtime and AI files.
- **85 / 94 `.c` files (90.4%) in `src/runtime/`** carry 4-clause `truss` contracts.
- **Build & Test Baseline:** `make clean && make -j$(nproc)` builds with 0 warnings/errors, `make test` passes 6/6, `make bench` passes 6/6 (`849 ms`), and the security gate baseline is `PASS=222 / FAIL=20` with zero regressions.

Three structural gaps dominate the next engineering cycle:

1. **Formal Contract & Proof Coverage Gap:** `src/runtime/exec/` is at 1/8 files covered (7/8 at `0/0/0/0`), `src/ai/` is at 0/60 `.c` files (0/59 headers), `include/kira_lockdown_web.h` is at 0 contracts, and `docs/contracts/contract_proof.json` is stale (generated `2026-12-13T16:16:32Z` at commit `cd00299`).
2. **P0 Correctness & Security Bugs:** Three concrete P0 defects exist in `src/runtime/kira_exec_sandbox.c` (fail-open `/proc/self/maps` audit), `src/runtime/kira_uring_netpipe.c` (relaxed SPSC `tail` in `kira_l3_ioport_complete_and_post`), and the 3-way Mach-O/dyld proof struct mismatch (`"KRP1"` vs. `48 B` `"KTRA"` vs. `40 B` `"KTRA"`).
3. **`llm.asm` Kernel & Memory Convergence:** `AVX2 INT8xINT8` (`_mm256_maddubs_epi16` + `_mm256_madd_epi16`) lives only as duplicated `static` helpers in Win32 (`kira_pe.c`, `kira_reg.c`). Other runtime lanes and `src/ai/` lack a shared kernel, and `35 / 60` `src/ai/*.c` files still use `float`/`double` (including `kira_int8_dot` promoting through `double`).

Standalone `llm.asm` and `truss` sibling repositories are absent outside `KiraOS/`, so all contract schemas, proofs, and SIMD kernels must remain self-contained inside the repository.

## 2. Prioritized P0 / P1 Real-OS Upgrade Table

| Priority | Lane | File / Symbol | Defect / Gap | Concrete Fix |
| :--- | :--- | :--- | :--- | :--- |
| **P0** | Security Sandbox | `src/runtime/kira_exec_sandbox.c:371-374` (`audit_proc_maps_wx`) | Fails open if `/proc/self/maps` cannot be opened; `0/0/0/0` contracts; zero `PR_SET_MDWE`, `mseal`, Landlock, or seccomp enforcement | Fail closed with explicit error code; wire `PR_SET_MDWE`/`mseal`/Landlock/seccomp gates; add `truss` contracts |
| **P0** | IPC / HugePage | `src/runtime/kira_uring_netpipe.c:1997-2069` (`kira_l3_ioport_complete_and_post`) | Relaxed SPSC `tail` update under concurrent posting; Vyukov MPSC `kira_l3_ioport_v2_t` (`:2359-2640+`) is `static`-only | Export `kira_l3_ioport_v2_t` in `include/kira_uring_netpipe.h` and migrate completion callers to the MPSC path |
| **P0** | Mach-O / dyld | `kira_macho.c` / `kira_dyld4_fixups.c` vs. `kira_dyld_cache.c` vs. `kira_trie_bind.c` | 3-way proof struct mismatch: `0x4B525031U` (`"KRP1"`), `0x4B545241U` (`"KTRA"`, `48 B`), and `"KTRA"` (`40 B`) | Unify canonical proof struct magic, layout, and `static_assert(sizeof(...) == ...)` in a single header |
| **P1** | Build Harness | `Makefile` | `-Wstack-usage=65536` is absent from global `CFLAGS` (only in `test-exec` and shell scripts); no TSan or libFuzzer targets | Add `-Wstack-usage=65536` to global `CFLAGS`; add opt-in `test-tsan` and `fuzz-parsers` targets |
| **P1** | Exec Dispatch | `src/runtime/exec/kira_exec_{abi_bridge,dex_vm,dispatch,elf64,ipa,macho64,sandbox}.c` | 7/8 files have `0/0/0/0` contracts; `elf64`, `abi_bridge`, `macho64`, `ipa`, `sandbox` lack HugePage/`mseal` | Add 4-clause contracts, wire `kira_hugepage.h`, and deduplicate `kira_exec_dex_vm.c` and `kira_exec_ipa.c` |
| **P1** | HugePage Guard | `include/kira_hugepage.h:120-129,242` | Skips tier alignment check when `mapped_len == 0` and falls back silently for allocations `< 64 KiB` | Enforce explicit alignment assertion or documented non-HP return status for `mapped_len == 0` |
| **P1** | PWA / Web | `include/kira_lockdown_web.h` (`kira_pwa.c:1843`, `kira_run.c:3693`) | `0` contracts; return value silently cast `(void)`; exclusions lack strict `https://` origin validation | Check return codes, validate `https://` origins strictly, add contracts and `kira_hugepage.h` support |
| **P1** | Linux ELF / NS | `kira_elf_ldso.h:21-23`, `kira_landlock.c:3201-3228`, `kira_ns.c` | Static `64` DSO / `64` symbol / `128` hash caps; 5 mutable globals (`56 B .bss`) + bit-loop CRC32C in Landlock; `184 B .data` in `kira_ns.c` | Dynamic/arena-backed symbol tables, const/table CRC32C, remove mutable `.bss`, move `kira_ns.c` tables to `.rodata` |
| **P1** | iOS UIKit | `src/runtime/kira_ios_uikit_bridge.c:288,334` | `24` `double` code lines (`clamp_cgfloat_to_q16`, `validate_frame_pacing_fp`); `kira_mesh_icb.c` and `kira_trie_bind.c` lack HugePage | Replace `double` with Q16.16 fixed-point integer arithmetic; add `kira_hugepage.h` backing where mappings exceed `64 KiB` |
| **P1** | Vulkan / Mem | `src/runtime/kira_vk_mem.c:2256` | `kira_vkmem_section_t` is `static`-only; `KIRA_VKMEM_VPN_SHIFT` hardcoded to `12u` | Export section descriptor if shared across runtimes and parameterize VPN shift for `2 MiB` / `64 KiB` pages |
| **P1** | AI Inference | `src/ai/*.c` (`60` files, `60,981 LOC` total across `64` files) | `0/60` contracts; only `2/60` (`kira_gguf.c`, `kira_kvcache.c`) use `kira_hugepage.h`; `35/60` use `float`/`double` | Convert `kira_int8_dot` away from `double`, add HugePage backing to tensor arenas, add contracts to parsers and guards |
| **P1** | Residual `malloc` | `kira_reg.c` (`:77,:337,:522,:4521`), `kira_mac_bundle.c:1993`, `kira_elf_dyn.c:689`, `kira_elf_sym.c` (`:404,:442,:448,:590`) | Raw heap allocations bypass HugePage/arena lifecycle | Migrate hot/large buffers to `kira_hugepage.h` or caller-owned arenas with explicit teardown |

Additional targeted cleanup items:
- `src/runtime/kira_darwin_abi.c` has `0` live `prctl(PR_SET_SYSCALL_USER_DISPATCH)` calls (still stubbed).
- `src/runtime/kira_exec_pe64.c` carries 13 built-in Win64 stubs and in-process `setjmp`/`longjmp`.
- `src/runtime/kira_exec_macho64.c` lacks CDHash/fixups/trie/sandbox and silently skips unknown load commands.
- Zero `futex_waitv` wrappers exist in `src/runtime/`.
- Legacy symbol/filename cleanup: rename `kira_w47_*` (`kira_mach_bridge.c:5253-5297`), `kira_pwa_w28_selftest`, `kira_abi_contract_w32_selftest` (`include/kira_abi_contract.h:57`), and remove legacy wave references (`29` hits) across `kira_t3_run_wiring.c` and `kira_t3_w42_wiring.c`.

## 3. Lane-by-Lane Audit Summary

| Lane | Scope & Size | `truss` Contract State | HugePage / `0-float` / Notable Findings |
| :--- | :--- | :--- | :--- |
| 1. PE/COFF & Win32 | `18,510 .c LOC`, 6 core files | `kira_pe.c` `91/91/91/91`, `kira_reg.c` `162/162/162/162`, `kira_exec_pe64.c` `24/24/24/24`; `exec/{dispatch,abi_bridge,sandbox}` at `0` | `0-float` clean; `MADV_SEQUENTIAL` live at `kira_pe.c:4097`; AVX2 INT8 helpers live in `kira_pe.c:2151` & `kira_reg.c:3325`; 4 residual `malloc` sites in `kira_reg.c` |
| 2. Mach-O & macOS | `34,223 .c LOC`, 10 files | 9/10 full (`586` blocks); `kira_exec_macho64.c` (`402` LOC) at `0/0/0/0` | P0 3-way `"KRP1"`/`"KTRA"` mismatch; `kira_plist.c` floats are wire-format `<real>`/`<date>` only; 1 raw `malloc` in `kira_mac_bundle.c:1993` |
| 3. Android ELF & ART | `31,244 .c LOC`, 17 files, `0 B .bss` | `kira_exec_dex_vm.c` at `0/0/0/0`; low ratios in `kira_binder.c` (`7/44`), `kira_android_binder_rpc.c` (`11/51`), `kira_apk_manifest.c` (`10/41`), `kira_adb.c` (`10/26`) | 8 files lack `kira_hugepage.h`; `kira_binder.c:182,194` float is wire-format `memcpy` only; `dex_vm` duplicates `adler32`/ZIP scanning |
| 4. Linux ELF & NS | `30,852 .c LOC`, 15 files | `kira_exec_elf64.c` (`357`) and `kira_exec_abi_bridge.c` (`472`) at `0/0/0/0` | `0-float` clean; `kira_elf_ldso.h` static `64/64/128` caps; `kira_landlock.c` 5 mutable globals (`56 B .bss`) + bit-loop CRC32C |
| 5. Security Sandbox | `28,088 .c LOC`, 10 files | `kira_exec_sandbox.c` at `0/0/0/0` | `0-float` clean; P0 fail-open `audit_proc_maps_wx`; `kira_cgroup.c`, `kira_perm.c`, `kira_exec_sandbox.c` lack `kira_hugepage.h`; `kira_ns.c` has `184 B .data` |
| 6. iOS UIKit & Mobile | 17 files | `kira_exec_ipa.c` (`1,013`) at `0/0/0/0` with `0` selftests | `kira_exec_ipa.c` duplicates `kira_ipa.c`; `24` `double` lines in `kira_ios_uikit_bridge.c`; `kira_mesh_icb.c` & `kira_trie_bind.c` lack `kira_hugepage.h` |
| 7. PWA, WASM & Web | `kira_pwa.c` (`2,256`), `kira_apk_manifest.c` (`1,316`) | `include/kira_lockdown_web.h` (`233`) at `0` blocks | `0-float` clean; no standalone WASM/WASI runtime in `src/runtime/`; `0` `kira_hugepage.h` refs; `0` `contract_proof.json` entries |
| 8. IPC, Shm & Sched | `kira_uring_netpipe.c`, `kira_vk_mem.c`, wiring | `kira_t3_run_wiring.c` and `kira_t3_w42_wiring.c` at `0` | P0 SPSC `tail` bug; Vyukov MPSC `v2` internal only; hardcoded `VPN_SHIFT = 12u`; zero `futex_waitv` wrappers |
| 9. KiraAI & INT8 | 64 files, `60,981 LOC` | `0 / 60` `.c` and `0 / 59` `.h` have `truss` contracts | Only `2 / 60` use `kira_hugepage.h`; `35 / 60` use `float`/`double`; `kira_quant_iq4.c:33` has CPUID+XGETBV gate only |
| 10. ABI, Docs & Build | `Makefile`, `include/kira_abi_contract.h`, `QNA_INDEX.md` | `docs/contracts/contract_proof.json` stale (`cd00299`, `2026-12-13`) | `make security-audit` fuzzes `16` parsers only; `-Wstack-usage=65536` missing from global `CFLAGS` |

## 4. `truss` 4-Clause Contract Gaps & Fuzz Seed Matrix

### Contract Remediation Priority
1. **`src/runtime/exec/` (7 files, currently `0/0/0/0`):** `kira_exec_sandbox.c`, `kira_exec_abi_bridge.c`, `kira_exec_elf64.c`, `kira_exec_macho64.c`, `kira_exec_dex_vm.c`, `kira_exec_ipa.c`, `kira_exec_dispatch.c`.
2. **Low-ratio Android/Web headers & modules:** `kira_binder.c` (`7/44`), `kira_android_binder_rpc.c` (`11/51`), `kira_apk_manifest.c` (`10/41`), `kira_adb.c` (`10/26`), `include/kira_lockdown_web.h` (`0`).
3. **Wiring modules:** `kira_t3_run_wiring.c`, `kira_t3_w42_wiring.c`.
4. **AI parsers & INT8 guards:** Begin with `kira_gguf.c`, `kira_kvcache.c`, `kira_quant_iq4.c`, and JSON-RPC entrypoints before expanding across the remaining `src/ai/*.c` files.

### Fuzz Seed Matrix Expansion
Currently `make security-audit` fuzzes `16` parsers, and `test_parser_fuzz_audit.c` covers only `kira_gguf` and `kira_jsonrpc`. Expand deterministic replayable fuzz seeds to:

| Target Parser / Gate | Seed Corpus Classes | Primary Invariant |
| :--- | :--- | :--- |
| `kira_exec_sandbox.c` | Truncated/unreadable `/proc/self/maps`, overlapping `rwxp` mappings, NUL-injected paths | Fail-closed (`!= 0`), zero `W^X` bypass |
| `kira_exec_macho64.c` / `kira_dyld_cache.c` / `kira_trie_bind.c` | Unknown load commands, mismatched `"KRP1"`/`"KTRA"` headers, cyclic trie nodes | Explicit rejection, zero OOB read, bounded recursion/iteration |
| `kira_exec_elf64.c` / `kira_elf_ldso.h` | `> 64` DSOs, `> 64` symbols, colliding ELF hash chains, malformed `PT_INTERP` | No static-table overflow, explicit `ENOMEM`/`EINVAL` |
| `kira_exec_dex_vm.c` / `kira_apk_manifest.c` | Corrupted ZIP central directory, bad `adler32`, nested AXML string pools | Bounded decode, no duplicate-parser drift |
| `kira_lockdown_web.h` | Non-`https://` origins, `javascript:` URLs, trailing dots, punycode/IPv6 edge cases | Strict origin allow-list rejection |
| `kira_uring_netpipe.c` | Multi-producer concurrent submit/complete rings, wraparound sequence numbers | No lost completions, zero torn reads under TSan |
| `src/ai/` (`kira_gguf`, `kira_quant_iq4`, `kira_jsonrpc`) | Zero-length/huge tensor shapes, NaN/Inf floats in GGUF metadata, truncated IQ4 blocks | Integer-overflow guard, zero unguarded `float`/`double` promotion |

Regenerate `docs/contracts/contract_proof.json` in CI/local-audit runs so proof timestamps and commit hashes track `HEAD`.

## 5. Stack-Frame Watch-List (`< 64 KiB` Enforced)

All audited functions remain strictly under the `65,536 B` ceiling. Keep the following watch-list functions from growing, and add `-Wstack-usage=65536` to global `CFLAGS` to lock this invariant:

| Function | File / Lane | Stack Frame (`B`) | Headroom to `64 KiB` | Action |
| :--- | :--- | ---: | ---: | :--- |
| `kira_ai_run_daemon` | `src/ai/` (Lane 9) | `43,712` | `21,824` | Move daemon scratch state to caller/HugePage arena |
| `kira_undo_wal_selftest` | `src/ai/` (Lane 9) | `42,048` | `23,488` | Move test buffers to static/heap fixture |
| `kira_aishell_selftest` | `src/ai/` (Lane 9) | `42,048` | `23,488` | Move test buffers to static/heap fixture |
| `kira_macho_selftest` | Mach-O / iOS (Lanes 2, 6) | `25,296` | `40,240` | Monitor |
| `kira_art_layer3_selftest` | Android ART (Lane 3) | `23,360` | `42,176` | Monitor |
| `kira_abins_layer3_selftest` | Linux ABI/NS (Lane 4) | `20,704` | `44,832` | Monitor |
| `kira_ll_ruleset_init` | Landlock (Lanes 4, 5) | `18,992` – `19,024` | `46,512` | Prefer `kira_ll_ruleset_init_into` for new callers |
| `kira_elf_wx_selftest` | Linux ELF (Lane 4) | `18,112` | `47,424` | Monitor |
| `kira_metal4_cache_load` | iOS Metal (Lane 6) | `16,816` | `48,720` | Monitor |
| `kira_macho_parse_slice_fd` | Mach-O (Lane 2) | `16,768` | `48,768` | Monitor (production max in Lane 2) |
| `kira_metal4_cache_store` | iOS Metal (Lane 6) | `16,720` | `48,816` | Monitor |
| `kira_elr_build_stack` | Linux ELF (Lane 4) | `16,576` | `48,960` | Monitor |
| `kira_pe_lsm_*` / `kira_pe.c` max | Win32 PE (Lane 1) | `10,768` | `54,768` | OK |
| `kira_exec_pe64.c` max | Win64 Exec (Lane 1) | `10,320` | `55,216` | OK |
| `kira_lw_load_root_config` | PWA / Web (Lane 7) | `4,352` | `61,184` | OK |
| `kira_reg.c` max | Win32 Reg (Lane 1) | `4,056` | `61,480` | OK |

## 6. `llm.asm` Integration Roadmap

1. **Extract Shared `kira_lsm_dot_i8x32()` Kernel:**
   - Promote the duplicated `static` AVX2 INT8xINT8 (`_mm256_maddubs_epi16` + `_mm256_madd_epi16`) dot-product kernels from `kira_pe.c:2151` (`kira_pe_lsm_dot32_avx2`) and `kira_reg.c:3325` (`reg_nt_hive_dot32_avx2`) into a single header/unit (e.g., `include/kira_lsm_simd.h`) gated by the CPUID + XGETBV pattern already present in `src/ai/kira_quant_iq4.c:33` (`kira_iq4_has_avx2()`).
   - Provide a pure ISO C11 `int32_t` scalar fallback with identical saturation and accumulation semantics so non-AVX2 builds match bit-for-bit.
   - Adopt the shared kernel across Apple, Android, Linux core, Security, iOS, PWA, IPC, and `src/ai/`.
2. **Eliminate Unnecessary `float`/`double` Promotions:**
   - Replace `double` accumulation in `kira_int8_dot` (`src/ai/`) with pure `int32_t`/`int64_t` integer accumulation.
   - Convert `kira_ios_uikit_bridge.c` (`clamp_cgfloat_to_q16`, `validate_frame_pacing_fp`) to pure Q16.16 fixed-point integer math.
   - Keep floating-point strictly isolated to wire-format serialization boundaries (`kira_plist.c` `<real>`/`<date>`, `kira_binder.c` `memcpy` float payloads).
3. **Standardize `2 MiB` `MADV_HUGEPAGE` Arenas:**
   - Tighten `include/kira_hugepage.h:120-129,242` so zero-length or sub-`64 KiB` fallback behavior is explicit.
   - Wire `kira_hugepage.h` into `src/runtime/exec/` (`elf64`, `abi_bridge`, `macho64`, `ipa`, `sandbox`), Security (`kira_cgroup.c`, `kira_perm.c`), iOS (`kira_mesh_icb.c`, `kira_trie_bind.c`), PWA (`kira_pwa.c`), and the remaining large tensor/index arenas in `src/ai/` (`2/60` currently).

## 7. Concrete Next-Sprint File Targets

1. **Batch 1 — P0 Safety, Concurrency & ABI Fixes:**
   - `src/runtime/kira_exec_sandbox.c` (fail-closed `audit_proc_maps_wx`, add contracts)
   - `include/kira_uring_netpipe.h` + `src/runtime/kira_uring_netpipe.c` (export `kira_l3_ioport_v2_t`, switch `kira_l3_ioport_complete_and_post`)
   - `src/runtime/kira_macho.c`, `kira_dyld4_fixups.c`, `kira_dyld_cache.c`, `kira_trie_bind.c` (unify `"KRP1"`/`"KTRA"` proof struct)
2. **Batch 2 — Build Gate & Shared SIMD Kernel:**
   - `Makefile` (add `-Wstack-usage=65536` to global `CFLAGS`)
   - `include/kira_hugepage.h` (explicit `mapped_len == 0` / `< 64 KiB` handling)
   - `include/kira_lsm_simd.h` + `src/runtime/kira_pe.c` + `src/runtime/kira_reg.c` + `src/ai/kira_quant_iq4.c` (shared `kira_lsm_dot_i8x32()`)
3. **Batch 3 — Contract Closure & Regeneration:**
   - `src/runtime/exec/kira_exec_{abi_bridge,dex_vm,dispatch,elf64,ipa,macho64}.c`
   - `include/kira_lockdown_web.h` + `src/runtime/kira_pwa.c` + `src/runtime/kira_run.c`
   - Regenerate `docs/contracts/contract_proof.json` against `HEAD`
