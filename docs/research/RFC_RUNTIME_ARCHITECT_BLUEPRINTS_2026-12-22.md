# KiraOS Runtime 10-Architect Synthesis & Formal Contract Blueprints (2026-12-22)

**Scope:** Read-only cross-reference of `src/runtime/*` against `docs/research/QNA_INDEX.md`, `llm.asm` invariants (`2 MiB MADV_HUGEPAGE` via `include/kira_hugepage.h`, AVX2 INT8xINT8 hot paths, 0-float INT8 LSM guard), and `truss` formal contracts (`requires`/`ensures`/`terminates`/`effects` + replayable fuzz/proof harnesses).
**Policy:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536`), `0` stack frames ≥ 64 KiB, **no 4 MiB cap**, zero wave/ticket jargon.

## Executive Summary & Live Verification Matrix

Every audited runtime translation unit passed `-Wstack-usage=65536 -fsyntax-only` with **0 warnings, 0 errors, and 0 stack frames ≥ 64 KiB**. Zero active 4 MiB arena caps exist anywhere in the runtime tree.

| Lane | Subsystem | Files | LOC | Compile / Stack | Contract Notes | HugePage / INT8 / AVX2 Gaps |
| :--- | :--- | ---: | ---: | :--- | :--- | :--- |
| 1 | Win32 PE/Registry/Compat | 8 | 26,490 | 8/8 PASS (0 ≥64 KiB) | 479/480 (`kira_steam_compat.c:2777` missing) | HugePage 8/8 (residual `malloc` in `reg`/`vdf`); AVX2 in `pe`/`reg` only (`dxvk` scalar) |
| 2 | Apple Mach-O/Dyld4 | 7 | 19,362 | 7/7 PASS (0 ≥64 KiB) | 361 balanced 4-tuples (0 missing single-line) | HugePage 6/7 (`kira_trie_bind.c` missing); 0-float PASS; 0 AVX2 |
| 3 | Apple Metal/iOS/Sandbox | 9 | 28,723 | 9/9 PASS (0 ≥64 KiB) | 543 balanced 4-tuples | HugePage 6/9 (3 caller-buf modules); FP in `plist`/`uikit_bridge`; 0 AVX2 |
| 4 | Android Package/ART | 8 | 9,599 | 8/8 PASS (0 ≥64 KiB) | 166/166 balanced 4-tuples | HugePage 5/8 (`apk`/`manifest`/`aab` missing); 0-float PASS; 0 AVX2 |
| 5 | Android Binder/Waydroid/Sec | 8 | 18,137 | 8/8 PASS (0 ≥64 KiB) | 359/448 (89 gaps in `binder`, `rpc`, `adb`, `gpu_ioctl`) | HugePage 4/8 (`binder`/`rpc`/`adb`/`gpu_ioctl` missing); `f32` in `kira_binder.c`; 0 AVX2 |
| 6 | GPU/Vulkan/SPIR-V | 6 | 17,036 | 6/6 PASS (0 ≥64 KiB) | 365/365 balanced 4-tuples | HugePage 6/6 (`vk_mem.c:345` `calloc`); `double` in `kira_shader.c:1067`; 0 AVX2 |
| 7 | Core ELF/eBPF/OCI Loader | 8 | 10,402 | 8/8 PASS (0 ≥64 KiB) | 198 balanced 4-tuples | HugePage 5/8 (`ebpf`/`oci`/`flatpak` missing); 3 dead INT8 guards (`dyn`/`reloc`/`ebpf`); 0 AVX2 |
| 8 | Core Sandbox/Isolation | 8 | 19,065 | 8/8 PASS (0 ≥64 KiB) | 399/400 (`kira_perm.c:1378` missing) | HugePage 6/8 (`cgroup`/`perm` missing); 0-float PASS; 0 AVX2 |
| 9 | Core Runtime/Net/Device | 18 | 26,267 | 18/18 PASS (0 ≥64 KiB) | 527/559 (gaps in `kira_pwa.c` & `kira_vpn.c`) | HugePage 4/18; FP in `gamepad`/`hud`/`prof` telemetry only; 0 AVX2 |
| 10 | ABI/IO/MicroVM + Cross-Cut | 4 | 8,765 | 4/4 PASS (0 ≥64 KiB) | 174 balanced 4-tuples | HugePage 4/4 (`zero_init` comment/behavior gap); 0-float PASS; 0 AVX2 |

## Priority Security & Parser Contract Defects

1. **Keystore entropy fallback (`src/runtime/android/kira_android_keystore.c:537-557`)**: `aks_provision_seed()` falls back to `CLOCK_MONOTONIC` + `getpid()` + pointer entropy on CSPRNG failure. Must fail closed immediately.
2. **Dead / unenforced INT8 anomaly guards (`src/runtime/core/`)**: `elfdyn_security_anomaly_guard_i8()` (`kira_elf_dyn.c:104`), `reloc_entry_anomaly_guard_i8()` (`kira_elf_reloc.c:179`), and `ebpf_prog_anomaly_guard_i8()` (`kira_ebpf_elf.c:141`) are defined but never called; `kira_oci_image.c` and `kira_flatpak.c` lack guards entirely.
3. **Fault-bridge guard drift (`src/runtime/abi/kira_fault_bridge.c:1836-1839`)**: `kira_pb_send_and_verify_impersonation` checks `load_q7 >= 120` directly instead of calling `kira_pb_score_port_guard_i8()` (`< 64`).
4. **SPIR-V parser gaps (`src/runtime/gpu/kira_shader_spirv.c`)**: `OpSwitch` (`:1088-1111`) skips `(literal, label_id)` bound checks and target registration; `kira_spv_decode_literal_string` (`:377,397-426`) omits UTF-8 validation despite its contract; `default:` (`:1145-1147`) advances blindly without phase/ID checks.
5. **Android manifest & ART16 gaps**: `kira_apk_manifest.c:366-391` lacks cumulative decoded string-pool cap and duplicate-offset checks, allows duplicate chunk overwrites (`:661-693`), and skips `body % 4` alignment (`:676`). `kira_art16_gate.c:81-88` omits `O_NONBLOCK` before `fstat()`.
6. **Apple Mach-O / plist / bundle / IPA gaps**:
   - `kira_mach_bridge.c:2542-2557`: `mprotect` updates the entire region instead of splitting sub-range `[addr, req_end)` and lacks explicit `PROT_WRITE | PROT_EXEC` rejection when `max_prot` allows both.
   - `kira_trie_bind.c:427`: rebase `(load_base + target) | (high8 << 56)` does not reject `high8` overwriting non-zero high bits.
   - `kira_plist.c:1719,3081-3100`: `strtod` and raw IEEE-754 decoding accept `NaN`/`Inf`/hex floats and skip `ERANGE`.
   - `kira_ipa.c:192-199`: deflate ratio check skipped when `uncomp_sz <= 1 MiB` with no cumulative expansion cap.
   - `kira_mac_bundle.c:1578`: `openat(O_NOFOLLOW)` guards only the leaf component instead of `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
7. **Win32 recursive teardown & unchecked growth**: `kira_vdf.c:544,557` falls back to recursive `kira_vdf_free(ch)` on worklist OOM; `kira_reg.c:225-231` doubles buffer capacity without a `SIZE_MAX` ceiling check.
8. **Core parser hygiene (`kira_cgroup.c`, `kira_ns.c`, `kira_seccomp.c`, `kira_compat_capsule.c`, `kira_abins.c`, `kira_uring_netpipe.c`)**:
   - `kira_cgroup.c:185,231,1154`: `sscanf` ignores trailing tokens, `%llu` wraparound, and `ERANGE`.
   - `kira_ns.c:2927,3243,3250`: `sscanf` / `strtol` omit `*endp` trailing-char checks and octal escape normalization.
   - `kira_seccomp.c:626`: `strtoul(..., 0)` accepts silent octal literals.
   - `kira_compat_capsule.c:478`: `strstr(r->value, "..")` falsely rejects `foo..bar` and misses symlink escapes.
   - `kira_abins.c:250-267,279-326`: unbounded `envp[i]` prefix matching and lexical-only path confinement.
   - `kira_uring_netpipe.c:211-224`: lacks an explicit `sqe_flags` allowlist mask.
9. **Missing formal contract headers**: `kira_steam_compat.c:2777`, `kira_perm.c:1378`, `kira_pwa.c` (9 parser/validator functions including `:65,:128,:266,:462,:666,:1446,:1915,:1928,:2156`), `kira_vpn.c:1169`, and 89 helpers across `kira_binder.c` (34), `kira_android_binder_rpc.c` (37), `kira_adb.c` (13), and `kira_gpu_ioctl.c` (4).

## `llm.asm` Alignment Blueprint

- **2 MiB `MADV_HUGEPAGE` unification**: Route remaining raw `malloc`/`calloc`/`realloc` sites (`kira_reg.c`, `kira_vdf.c`, `kira_apk.c`, `kira_apk_manifest.c`, `kira_vk_mem.c:345`, `kira_elf_dyn.c:682`, `kira_run.c`, `kira_vpn.c`, `kira_horizon_dns.c`, `kira_pwa.c`) and missing modules (`kira_trie_bind.c`, `kira_android_aab.c`, `kira_ebpf_elf.c`, `kira_oci_image.c`, `kira_flatpak.c`, `kira_cgroup.c`, `kira_perm.c`) onto `kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)`. Clarify `zero_init` semantics on the `mmap` path in `include/kira_hugepage.h:266-270`.
- **0-float enforcement in control/security paths**: Convert `kira_shader.c:1067` (`double` cache hit rate) to Q16.16/bps, drop `float` math from `kira_ios_uikit_bridge.c` pacing, and gate `kira_plist.c` real decoding against `NaN`/`Inf`. Telemetry-only floats in `kira_gamepad.c`/`kira_hud.c`/`kira_prof.c` remain isolated from LSM/security logic.
- **Runtime-dispatched AVX2 INT8xINT8**: Only `kira_pe.c` and `kira_reg.c` currently dispatch `_mm256_maddubs_epi16`. Add optional runtime-checked AVX2 kernels (preserving scalar ISO C11 parity) for `kira_dxvk.c:3756` (`kira_dxvk_dot_i8x32`), `kira_seccomp.c:2588`, Android LSM/Adler-32 scans, and `dyld4`/export-trie batch validation.

## Top Real-OS Execution Upgrades (Beyond Linux-Skin)

1. **In-Process Win32 & Apple Loaders + Hard W^X**: Pair `kira_pe.c` zero-copy `mmap` and `/dev/ntsync` with transactional `RENAME_EXCHANGE` Registry hives; add sub-range `mprotect` splitting in `kira_mach_bridge.c`, top-byte rebase masking in `kira_trie_bind.c`, and expanded Darwin syscall LUT coverage.
2. **Real Kernel Isolation & Zero-`CAP_NET_ADMIN` Egress**: Wire `kira_uring_netpipe.c` to `io_uring_setup(SINGLE_ISSUER|DEFER_TASKRUN)` with `seccomp(-ENOSYS)` fallback; bind `kira_abins.c`, `kira_mac_bundle.c`, and `kira_compat_capsule.c` to `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and `MADV_GUARD_INSTALL`; promote `kira_horizon_dns.c` + `kira_dhcp.c` + `kira_fw.c` into connect-bound DNS leases; isolate Waydroid containers with `clone3(CLONE_INTO_CGROUP)` + `cgroup.freeze` and `drm_syncobj` explicit-sync fences.
3. **Hardened eBPF, Sealed Shader Vault & Out-of-Process Parsers**: Extend `kira_ebpf_elf.c` with BTF/register-liveness verification and `memfd` seal handoff; back `kira_metal_vk`/`kira_shader_spirv` with SHA-256 `F_SEAL_WRITE` shader vaults; run `kira_plist`/`kira_ipa`/`kira_apk_manifest` inside `PROT_EXEC==0` worker sandboxes with cumulative decompression budgets and native ZIP64 + APK v2/v3 verification.

## `truss` Replayable Fuzz & Proof Roadmap

Extend `tests/security/test_parser_fuzz_audit.c` (plus dedicated ASan+UBSan corpus runners and `docs/contracts/contract_proof.json` entries) to cover:
- **Win32**: `kira_shimdb.c` SDB tags, `kira_vdf.c` OOM/deep-tree iterative teardown, `kira_reg.c` hive `bin`/`cell` bounds.
- **Apple**: `kira_plist.c` (`NaN`/`Inf`/locale/depth), `kira_ipa.c` cumulative deflate bomb, `kira_mac_bundle.c` symlinked `CFBundleExecutable`, `kira_trie_bind.c` export-terminal + chained-fixup FNV-1a replay digest.
- **Android**: `kira_apk_manifest.c` string-pool aliasing/chunk balance, `kira_apk.c` CD/LFH overlaps, `kira_dex.c` ULEB128, `kira_binder.c`/`kira_android_binder_rpc.c`/`kira_adb.c`/`kira_gpu_ioctl.c`.
- **GPU & Core**: `kira_spv_parse_bytes_ex()` (`OpSwitch`, strict UTF-8, `pos += wc >= 1`), `kira_elr_parse_ehdr`, `kira_ebpf_verify`, `kira_oci_parse_manifest`, `kira_flatpak_parse_metadata`, `kira_cgroup.c`/`kira_ns.c`/`kira_pwa.c`/`kira_vpn.c`, and all 4 ABI/IO/VM modules (`kira_abins.c`, `kira_fault_bridge.c`, `kira_uring_netpipe.c`, `kira_cros_mvm.c`).
