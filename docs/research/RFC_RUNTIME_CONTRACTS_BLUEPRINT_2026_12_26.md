# KiraOS Runtime Contracts & Real-OS Blueprint RFC (2026-12-26)

**Baseline:** `HEAD = f2fc776` on `lane/head-2/runtime-btree-vault-hive-pty`  
**Scope:** 10-architect read-only synthesis across `src/runtime/{apple,win32,android,core,abi,io,gpu,vm}/*` and matching `include/*.h` headers, cross-referenced against `docs/research/QNA_INDEX.md`, `llm.asm` principles (`2 MiB` HugePage arena, runtime-dispatched `AVX2 INT8xINT8`, `0-float` INT8 LSM guard, **no `4 MiB` cap**), and `truss` principles (4-clause `requires`/`ensures`/`terminates`/`effects` contracts + replayable fuzz/proof harnesses).  
**Mode:** 100% local-first synthesis. Zero external GitHub, PR, Issue #1, or Drive calls.

---

## 1. Executive Summary

- **4-clause `truss` contracts (`.c`):** Public APIs are consistently contracted across Win32, Apple, ABI/IO, GPU/VM, and core sandbox modules. Total remaining uncontracted `.c` helpers across the audited tree are **180 `static`/internal functions**: Android APK/DEX/ART (`48` in `kira_apk.c`, `kira_apk_manifest.c`, `kira_android_aab.c`, `kira_android_art.c`), Android Binder/RPC/ADB/GPU-ioctl (`88` in `kira_binder.c`, `kira_android_binder_rpc.c`, `kira_adb.c`, `kira_gpu_ioctl.c`), and Core Flatpak/PWA (`44` in `kira_flatpak.c`, `kira_pwa.c`). Public headers (`include/*.h`) still omit mirrored 4-clause contracts in several subsystems.
- **Stack-frame safety (`>= 64 KiB`):** **0 frames `>= 64 KiB`** across all 10 audited slices. Largest compiled/reported frames are `23,360 B` (`kira_art_layer3_selftest`), `19,024 B` (`kira_ll_ruleset_init`), `17,872 B` (`kira_elf_wx_selftest`), `16,640 B` (`kira_elr_build_stack`), and two `16,384 B` stack chunk arrays (`kira_metal_vk.c:2801,2936`).
- **No `4 MiB` cap:** **0 active `4 MiB` hard caps** remain across any audited runtime module. Multi-MiB (`5 MiB`–`512 MiB`) paths are active and selftested across Apple, Win32, Android, Core, ABI/IO, GPU, and MicroVM modules.
- **`0-float` & `AVX2 INT8xINT8` status:** Policy and LSM scoring paths are strictly `0-float` across the fleet. Residual non-scoring floating-point code exists only in `kira_ios_uikit_bridge.{c,h}` (`double`), `kira_plist.{c,h}` (`double`/`float`/`strtod`), `kira_binder.c:182,194` (wire-format `f32` APIs), and `kira_shader.c:1067` (`double kira_shader_cache_hit_rate`). Runtime-dispatched **AVX2 `INT8xINT8`** is live only in **4 Win32 modules** (`kira_pe.c`, `kira_reg.c`, `kira_shimdb.c`, `kira_dxvk.c`); all other INT8 LSM guards remain scalar C11.
- **`2 MiB` HugePage alignment & heap hygiene:** `include/kira_hugepage.h:242` allows silent `calloc`/`malloc` fallback (`mapped_len = 0`) when `size < 65536` even when `KIRA_HUGE_TIER_2M` is requested, and `kira_huge_truss_buf_valid` (`:120-129`) skips tier alignment checks when `mapped_len == 0`. Several secondary parsers still bypass HugePage arenas entirely (`kira_trie_bind.c`, `kira_apk.c`, `kira_apk_manifest.c`, `kira_ebpf_elf.c`, `kira_oci_image.c`, `kira_flatpak.c`, `kira_pwa.c`, `kira_cgroup.c`, `kira_perm.c`, `kira_fw.c`, `kira_binder.c`, `kira_android_binder_rpc.c`, `kira_gpu_ioctl.c`, `kira_adb.c`, `kira_argbuf_vk.c`, `kira_mesh_icb.c`, `kira_scene_fsm.c`).
- **Proof-record ABI fragmentation:** Multiple incompatible local proof structs exist (`KRP1` 40 B, `KTRA` 48 B with CRC32C, `KTRA` 40 B without CRC32C, `KDP1`, `KL3P` FNV-1a-64, and HMAC-SHA256 in `kira_vulkan_pipeline.c` / keyed SipHash-2-4 in `kira_fault_bridge.c`), alongside zero standalone `fuzz/` or `proofs/` corpus directories.

---

## 2. Ten-Architect Coverage Matrix

| Slice | Modules Audited | `.c` 4-Clause Coverage | `2 MiB` HugePage | `4 MiB` Cap | `float`/`double` Code | `AVX2 INT8xINT8` | Max Stack Frame | Key Unexported / Missing Proofs |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **1. Apple Mach-O / dyld4 / IPA** | `kira_macho`, `kira_dyld_cache`, `kira_dyld4_fixups`, `kira_trie_bind`, `kira_ipa`, `kira_darwin_abi` | **316/316 (100%)** | 5/6 (`kira_trie_bind` missing) | None | 0 | Scalar only (`kira_trie_bind` missing guard) | `< 64 KiB` (`16,768 B` stream window) | Fragmented `KRP1`/`KTRA`/`KDP1` proof ABIs |
| **2. Apple GPU / Sandbox / Mach IPC** | `kira_metal_vk`, `kira_argbuf_vk`, `kira_mesh_icb`, `kira_ios_sandbox`, `kira_ios_uikit_bridge`, `kira_mac_bundle`, `kira_plist`, `kira_mach_bridge`, `kira_mach_guard`, `kira_scene_fsm` | **100% of defs** | 7/10 (`argbuf_vk`, `mesh_icb`, `scene_fsm` missing) | None | `kira_ios_uikit_bridge` (`double`), `kira_plist` (`double`/`float`/`strtod`) | Scalar only | `< 64 KiB` (`16,384 B` x2 in `kira_metal_vk`) | 0 `_Static_assert` in `argbuf_vk`, `mesh_icb`, `scene_fsm`, `mac_bundle` |
| **3. Win32 PE / Reg / ShimDB / VDF** | `kira_pe`, `kira_reg`, `kira_shimdb`, `kira_vdf` | **280/280 (100%)** | 2 full, 2 partial (`shimdb`, `vdf`) | None | 0 | **Live AVX2** in `pe`, `reg` (partial), `shimdb`; none in `vdf` | `< 64 KiB` (0 arrays `>= 4096`) | 0 proof/fuzz exports in `kira_reg.h`, `kira_vdf.h` |
| **4. Win32 Gaming / DXVK** | `kira_dxvk`, `kira_gaming`, `kira_gamemode`, `kira_steam_compat` | **294/294 (100%)** | Active (raw `calloc`/`malloc` in undo & env blocks) | None | 0 | **Live AVX2** in `kira_dxvk.c:3891,3936` only | `< 64 KiB` (`4,096 B` JSON buf) | 0 in-module selftest in `kira_gamemode.c` |
| **5. Android APK / DEX / ART** | `kira_apk`, `kira_apk_manifest`, `kira_android_aab`, `kira_dex`, `kira_art16_gate`, `kira_android_art` | **145/193** (`48` `static` missing) | 3/6 (`apk`, `apk_manifest` use heap; `aab` pure stack) | None | 0 | Scalar only | `23,360 B` (`kira_art_layer3_selftest`) | Embedded selftests only; no replayable fuzz API |
| **6. Android Binder / Waydroid / Keystore** | `kira_binder`, `kira_binderbox`, `kira_android_binder_rpc`, `kira_waydroid`, `kira_waydroid_art`, `kira_android_selinux`, `kira_android_keystore`, `kira_android_zygote`, `kira_gpu_ioctl`, `kira_adb` | **464/552** (`88` missing) | 6/10 (`binder`, `binder_rpc`, `gpu_ioctl`, `adb` missing) | None | `kira_binder.c:182,194` (wire `f32` only) | Scalar only | `9,216 B` (`kira_waydroid_selftest`) | 0 selftests in `binder`, `binder_rpc`, `adb` |
| **7. Core ELF / OCI / eBPF / Flatpak / PWA** | `kira_elf_loader`, `kira_elf_dyn`, `kira_elf_sym`, `kira_elf_reloc`, `kira_elf_ldso`, `kira_ebpf_elf`, `kira_oci_image`, `kira_flatpak`, `kira_pwa` | **227/271** (`44` missing in `flatpak`/`pwa`) | 5/9 (`ebpf`, `oci`, `flatpak`, `pwa` missing) | None | 0 | Scalar only | `17,872 B` (`kira_elf_wx_selftest`) | `fuzz/` & `proofs/` absent; 7/9 lack in-file selftest |
| **8. Core Sandbox / Dispatch** | `kira_run`, `kira_landlock`, `kira_seccomp`, `kira_ns`, `kira_cgroup`, `kira_portal_fd`, `kira_perm`, `kira_fw`, `kira_compat_capsule`, `kira_fast_acl`, `kira_obj_table`, `kira_proto_vm` | **623/623 (100%)** | 9/12 (`cgroup`, `perm`, `fw` missing) | None | 0 | Scalar only | `19,024 B` (`kira_ll_ruleset_init`) | 0 selftest/proof in `kira_fw.c`; 5 `.h` lack contracts |
| **9. ABI Namespace / Fault Bridge / `io_uring`** | `kira_abins`, `kira_fault_bridge`, `kira_uring_netpipe` | **100% in `.c`** (`.h` prose only) | Yes (`64 KiB`–`2 MiB`; silent `calloc` < 64 KiB) | None | 0 | Scalar only | `< 64 KiB` (combined assert missing in `unp`) | Static-only FNV-1a proofs in `abins` & `unp` |
| **10. GPU Vulkan / SPIR-V / MicroVM** | `kira_vulkan_pipeline`, `kira_shader_spirv`, `kira_vk_sync2`, `kira_vk_mem`, `kira_vk_desc`, `kira_shader`, `kira_cros_mvm` | **495/495 (100%)** | 5 full, 2 untiered (`vk_desc`, `shader`) | None | `kira_shader.c:1067` (`double`) | Scalar only | `< 64 KiB` (`4,096 B` fallback) | 0 proof/fuzz/guard in `kira_vk_desc.c` |

---

## 3. Prioritized Real-OS Upgrades (Beyond Linux-Skin)

### P0 — Security & Kernel-Boundary Hardening
1. **Synchronized seccomp thread lockdown (`kira_ios_sandbox.c:4631`):** Pass `SECCOMP_FILTER_FLAG_TSYNC` when calling `syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, ...)` so sibling threads created before installation cannot bypass the sandbox filter.
2. **Fail-closed Apple binary & provisioning parsers:**
   - Reject `symbols_format != 0U` in `kira_macho_apply_chained_fixups` (`kira_macho.c:3096-3097`).
   - Validate full `seg_info_offset[seg_count]` table span (`4 + seg_count * 4`) against `imports_offset`/`symbols_offset` in `kira_dyld4_fixups.c:477-489`.
   - Enforce `hdr_len + der_len == mp_len` (no trailing unparsed bytes) in `kira_ipa_extract_mobileprovision_plist` (`kira_ipa.c:4525-4550`) and delegate `kira_ipa_check_entitlement_bool` (`:4592-4610`) to strict `kira_plist.c`.
3. **Eliminate PID-reuse & mutable `.bss` races:**
   - Replace raw `kill((pid_t)pid, sig)` (`kira_scene_fsm.c:378`) with `pidfd_send_signal` paired with `O_NOFOLLOW` `cgroup.freeze`.
   - Move the 5 mutable file-scope globals in `kira_landlock.c:3201-3205` (`g_kira_ll_rproof_*`) into a caller-owned `kira_ll_rproof_ctx_t` allocated in a `2 MiB` `MADV_HUGEPAGE` arena, restoring `0 B` mutable `.bss` across core dispatch.
4. **Live Android isolation primitives:** Wire `BINDER_CTL_ADD` private `binderfs`, `SO_PEERSEC` matching against `kira_android_selinux.c` rules, `SCM_RIGHTS` `memfd` seal verification, `clone3(CLONE_INTO_CGROUP)` + `cgroup.freeze`/`cgroup.kill` in `kira_android_zygote.c`/`kira_waydroid.c`, and `memfd_secret`/`mlock` + `MADV_DONTDUMP` key backing in `kira_android_keystore.c`.

### P1 — Unified Formal Contract, Proof-Record ABI & `2 MiB` Arena Strictness
5. **Single canonical `48 B` cryptographic proof-record ABI:** Replace divergent `KRP1` (`40 B`), `KTRA` (`40 B`/`48 B`), `KDP1`, and FNV-1a-64 `KL3P` records (`kira_macho.c:2671`, `kira_dyld4_fixups.c:3793`, `kira_dyld_cache.c:1490`, `kira_trie_bind.c:78`, `kira_darwin_abi.h:220`, `kira_abins.c:1548`, `kira_uring_netpipe.c:2256`, `kira_cros_mvm.c:2063`) with one `_Static_assert`-verified `48 B` header using keyed SipHash-2-4 or HMAC-SHA256 (matching `kira_fault_bridge.c:1879` and `kira_vulkan_pipeline.c:246`), attesting live runtime state (`ext_lib_count`, real `mapped_len >= 2 MiB`, actual `PROT_EXEC` absence) instead of hardcoded constants.
6. **Close strict `2 MiB` HugePage allocation & `mmap` validation gaps:**
   - Update `include/kira_hugepage.h:120-129,242` so explicit `KIRA_HUGE_TIER_2M` callers never silently accept `calloc` fallback (`mapped_len == 0`), and surface `MADV_COLLAPSE` retry (`:180`) where THP residency is required.
   - Add `kira_huge_truss_range_valid(mapped, file_len)` after `mmap` in `kira_android_art.c:834-839` (matching `kira_dex.c:496`).
   - Add `MADV_SEQUENTIAL` alongside `kira_huge_advise_region` in `kira_pe.c:4089-4098` (matching `kira_pe.c:4924`).
   - Add optional `2 MiB` THP-preserving reclaim mode in `kira_cros_mvm.c:531-532` so ballooning does not fracture host `2 MiB` PMD pages on `4 KiB` targets.
   - Replace residual raw heap allocations with HugePage/caller-owned arenas in `kira_apk.c:382`, `kira_apk_manifest.c:256,286,393,719,815`, `kira_android_art.c:1502`, `kira_vdf.c:879` (`tok_buf`), `kira_reg.c:7027`, `kira_dxvk.c:4773,5716`, `kira_steam_compat.c:3617,3701`, `kira_elf_dyn.c:689`, `kira_elf_sym.c:582`, `kira_flatpak.c:842`, `kira_pwa.c:1375`, `kira_binderbox.c:1891`, and `kira_shader_spirv.c:4336,4374`.
7. **Stack, cache MAC & `0-float` boundary hygiene:**
   - Replace return-by-value `kira_ll_ruleset_init()` (`19,024 B`, `kira_landlock.c:506`) with in-place `kira_ll_ruleset_init_at()` (`:531`).
   - Shrink `KIRA_M4_CHUNK_WORDS` in `kira_metal_vk.c:2801,2936` (`16,384 B` stack arrays -> `< 2.5 KiB`) and upgrade cache authentication (`:2861-2867`) from CRC32+ARX to streaming HMAC-SHA256.
   - Add an integer basis-point replacement for `double kira_shader_cache_hit_rate` (`kira_shader.c:1067`, `include/kira_shader.h:263`), migrate `kira_ios_uikit_bridge.{h,c}` descriptors to Q16.16 fixed-point / integer mHz, and separate raw IEEE-754 `uint64_t` bit storage from `double`/`strtod` arithmetic in `kira_plist.{h,c}`.
   - Fix `kira_uring_netpipe.c:2016` token-validation ordering in `kira_l3_ioport_complete_and_post` (validate token *before* returning `KIRA_UNP_ERR_FULL` / incrementing `dropped_total`).

### P2 — Shared `AVX2 INT8xINT8` Guard, Missing Contracts & Replayable Fuzz Suite
8. **Shared runtime-dispatched `kira_lsm_dot_i8x32()` kernel:** Unify scalar INT8 anomaly scorers across Apple, Android, Core, ABI/IO, GPU, and MicroVM into a single CPUID/XGETBV-gated AVX2 (`_mm256_maddubs_epi16` + `_mm256_madd_epi16`) kernel with bit-identical scalar C11 fallback (`[0, 127]`, fail-closed `127`) and differential selftests.
9. **Accelerate `kira_landlock.c` CRC32C & enforce silent/unused guards:** Replace the 8-iterations-per-byte bit loop at `kira_landlock.c:3215-3228` with table/SSE4.2 CRC32C, and wire enforcement sites for `kira_elf_dyn.c:104`, `kira_elf_reloc.c:179`, and `kira_ebpf_elf.c:141`. Add INT8 guards to `kira_trie_bind.c`, `kira_reg.c`, `kira_vdf.c`, `kira_oci_image.c`, `kira_flatpak.c`, `kira_pwa.c`, and `kira_vk_desc.c`.
10. **Close remaining `truss` contract & replayable harness gaps:**
    - Add 4-clause contracts to the 180 uncontracted `.c` helpers (`kira_apk.c`: 12, `kira_apk_manifest.c`: 28, `kira_android_aab.c`: 4, `kira_android_art.c`: 4, `kira_binder.c`: 34, `kira_android_binder_rpc.c`: 37, `kira_adb.c`: 13, `kira_gpu_ioctl.c`: 4, `kira_flatpak.c`: 13, `kira_pwa.c`: 31) and mirror contracts into caller-facing `include/*.h` headers.
    - Add deterministic replayable selftests/fuzz harnesses where absent: `kira_gamemode.c`, `kira_fw.c`, `kira_binder.c`, `kira_android_binder_rpc.c`, `kira_adb.c`, `kira_vk_desc.c`, `kira_reg.c` (export proof API), `kira_vdf.c` (export proof API).
    - Add `futex_waitv` + `/dev/ntsync` ceiling/overflow hardening in `kira_gaming.c:1780,1797` (`KIRA_GAMING_WAITV_L3_MAX = 128U` and `TIME_MAX` guard on `ts.tv_sec`), fix `kira_abins.c:645-675` overwrite check, and lift fixed linker caps (`KIRA_LDSO_MAX_DSOS=64`, `KIRA_LDSO_MAX_SYMBOLS=64`, `KIRA_LDSO_HASH_CAP=128`) in `include/kira_elf_ldso.h:21-23` / `kira_elf_ldso.c:881` to arena-backed dynamic capacities.
    - Rename stale doc macro `KIRA_ART_MAX_INSPECT_BYTES` -> `KIRA_ART_MAX_FILE_INSPECT_BYTES` (`include/kira_android_art.h:287`), and schedule caller-checked cleanup of legacy public names (`kira_shader_w32_selftest`, `kira_w47_virtiofs_*`).

---

## 4. Replayable Proof & Verification Roadmap

1. **Corpus-replayable parser harness (`tests/security/`):** Drive deterministic mutated seed buffers through `kira_macho`, `kira_dyld4_fixups`, `kira_ipa`, `kira_plist`, `kira_pe`, `kira_reg`, `kira_shimdb`, `kira_vdf`, `kira_apk`, `kira_apk_manifest`, `kira_dex`, `kira_binder`, `kira_adb`, `kira_elf_loader`, `kira_elf_ldso`, `kira_ebpf_elf`, `kira_oci_image`, `kira_flatpak`, `kira_pwa`, `kira_abins`, `kira_fault_bridge`, `kira_uring_netpipe`, `kira_vk_desc`, and `kira_cros_mvm` — asserting 4-clause postconditions, termination bounds, `0`-float determinism, and fail-closed `guard == 127` on malformed inputs.
2. **Differential SIMD proof:** Assert bit-exact `avx2 == scalar` equivalence across randomized `INT8` vectors and boundary clamping (`-128`, `0`, `127`) for every LSM scorer.
3. **Proof-chain tamper suite:** Exercise truncation, bit-flip, sequence-gap, and wrong-key verification across the unified `48 B` proof-record ABI with keyed SipHash-2-4 / HMAC-SHA256 verification.
4. **Live-kernel capability probes:** Replace compile-time checks (`kira_uring_netpipe.c:1190-1194` `#ifdef IORING_REGISTER_ZCRX_IFQ`) with runtime feature probes that report truthful capability state without hardcoded `wx_enforced = 1u` / `sealed = 1u`.

---

## 5. Verification Baseline

- All 10 architect audits executed strictly read-only against `HEAD = f2fc776`.
- Local build & test verification performed immediately after authoring this RFC via `make clean && make -j$(nproc) && make test` on `lane/head-2/runtime-btree-vault-hive-pty`.
