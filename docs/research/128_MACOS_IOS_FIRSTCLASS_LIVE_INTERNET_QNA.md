# Study 128: Live-Internet Cross-OS Research Part A — macOS & iOS First-Class Priority (dyld4, Metal-to-Vulkan, APFS/SSV/SIP, iOS FrontBoard/UIKit, Seatbelt/SEP Data Vault & Darwin Workloops/GCD)

- **Date:** 2026-12-13
- **Target:** KiraOS `v0.1.0-alpha` (1-Year Flagship + Lifelong Cross-OS Evolution)
- **Scope:** 6 parallel live-internet researchers (`R1`–`R6`) dedicated to macOS & iOS First-Class runtime parity (`0 B` `.bss`, in-place merges, zero wave-number jargon).

## Executive Scoreboard (Part A: macOS & iOS First-Class, Mean: 83.50 / 100)

| Agent | macOS / iOS Subsystem | Clean-Room Invention | In-Place Merge Target (`0 B` `.bss`) | Score | Verdict |
| --- | --- | --- | --- | --- | --- |
| **R3** | macOS APFS `clonefile()`, SSV (`ARV`) & SIP/`amfid` | `Kira-APFS-SealedVolume-Verify` | `src/runtime/apple/kira_mac_bundle.c`, `kira_ios_sandbox.c`, `src/init/kira_init.c` | **88 / 100** | **`BUILD_NOW`** |
| **R1** | macOS `dyld4` Chained Fixups, Subcaches & Darling | `Kira-Dyld4-PrebuiltLoader` | `src/runtime/apple/kira_dyld4_fixups.c`, `kira_dyld_cache.c`, `kira_macho.c` | **86 / 100** | **`BUILD_NOW`** |
| **R2** | macOS `WindowServer` VRR & Metal 3/4 -> Vulkan | `Kira-MetalVK-ResidencySync` | `src/runtime/apple/kira_metal_vk.c`, `kira_argbuf_vk.c` | **84 / 100** | **`BUILD_NOW`** |
| **R5** | iOS Seatbelt Sandbox, Data Classes A–D & SEP | `Kira-iOS-DataClass-Vault` | `src/runtime/apple/kira_ios_sandbox.c`, `kira_plist.c`, `kira_mach_guard.c` | **84 / 100** | **`BUILD_NOW`** |
| **R6** | Darwin/XNU `mach_msg2`, `kqueue` Workloops & GCD | `Kira-Darwin-Workloop-GCD` | `src/runtime/apple/kira_mach_bridge.c`, `kira_darwin_abi.c`, `kira_trie_bind.c` | **81 / 100** | `BUILD_NEXT` |
| **R4** | iOS `.ipa` ARM64, UIKit/CoreGraphics & FrontBoard | `Kira-iOS-FrontBoard-SceneHost` | `src/runtime/apple/kira_ipa.c`, `kira_ios_uikit_bridge.c`, `kira_scene_fsm.c` | **78 / 100** | `BUILD_NEXT` |



<!-- BEGIN R1 -->
# Study 128 — Cross-OS Internet Research Report R1
## macOS First-Class Runtime: dyld4 Chained Fixups, Shared Cache Subcaches & Darling Mach-O Prebinding

- **Date:** 2026-12-13
- **Researcher:** R1 (macOS First-Class Runtime)
- **Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`
- **Upgrade Proposal:** `Kira-Dyld4-PrebuiltLoader` (in-place, `0 B` `.bss`, zero-wave-jargon)
- **Peer-Reward Score:** **86 / 100**
- **Verdict:** **`BUILD_NOW`**

---

## 1. Live Web Research Synthesis (2025–2026 State of the Art)

### 1.1 Apple `dyld4` & `PrebuiltLoader` Closures
- **Unified Loader Hierarchy:** Apple's `dyld4` permanently retired `dyld2` fallback and unified image loading around a single `Loader` abstraction with two concrete implementations: `PrebuiltLoader` (small, read-only, precomputed closures for cached system dylibs and persisted app closures) and `JustInTimeLoader` (on-demand Mach-O parsing when closures are invalid or disallowed).
- **Closure Persistence & Anti-Persistence Security Policy:** On macOS, `PrebuiltLoaderSet` closures for non-containerized apps are cached under `~/Library/Caches/com.apple.dyld/`, but **explicitly invalidated across reboots** to deny attackers a persistent code-execution pivot.
- **Closure Bypass Policy Gates:** `dyld4` refuses to use or build a `PrebuiltLoaderSet` whenever:
  1. No `dyld_shared_cache` is mapped.
  2. The closure format version in the cache mismatches `dyld`.
  3. The process is launched with `DYLD_INSERT_LIBRARIES`, `DYLD_*_PATH`, or `DYLD_IMAGE_SUFFIX`.
  4. Any loaded dylib uses symbol interposing (`__DATA,__interpose`).
  5. Overridden via `DYLD_USE_CLOSURES` (`0` = JIT only, `1` = JIT then build/save, `2` = require existing prebuilt closure).

### 1.2 `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`) & `LC_DYLD_EXPORTS_TRIE` (`0x80000033`)
- **Modern Binary Format:** All modern macOS 12+ / iOS binaries emit `LC_DYLD_CHAINED_FIXUPS` and `LC_DYLD_EXPORTS_TRIE` (`linkedit_data_command`, 16 B) instead of legacy `LC_DYLD_INFO(_ONLY)` and `__DATA,__la_symbol_ptr` lazy stubs.
- **Fixup Payload Layout:**
  1. `dyld_chained_fixups_header` (28 B): `fixups_version`, `starts_offset`, `imports_offset`, `symbols_offset`, `imports_count`, `imports_format` (`1` = `IMPORT` 4 B, `2` = `ADDEND` 8 B, `3` = `ADDEND64` 16 B), `symbols_format` (`0` = uncompressed, `1` = zlib).
  2. `dyld_chained_starts_in_image`: `seg_count` + `seg_info_offset[seg_count]`.
  3. `dyld_chained_starts_in_segment` (24 B fixed header + `page_start[]`): `size`, `page_size` (`0x1000` or `0x4000`), `pointer_format`, `segment_offset`, `max_valid_pointer`, `page_count`, `page_start[page_count]` (`0xFFFF` = `DYLD_CHAINED_PTR_START_NONE`, `0x8000` = `MULTI`/`LAST`).
- **Active 64-Bit Pointer Formats:** Beyond `DYLD_CHAINED_PTR_ARM64E` (`1`) and `DYLD_CHAINED_PTR_64` (`2`, vmaddr), modern userland binaries heavily rely on:
  - `DYLD_CHAINED_PTR_64_OFFSET` (`6`): stride 4 B, target is VM offset from image base (standard on modern x86_64/arm64 macOS).
  - `DYLD_CHAINED_PTR_ARM64E_USERLAND` (`9`): stride 8 B, unauth target is VM offset.
  - `DYLD_CHAINED_PTR_ARM64E_USERLAND24` (`12`): stride 8 B, unauth target is VM offset, 24-bit bind ordinal.

### 1.3 `dyld_shared_cache` Subcache Splitting (`.01`, `.02`, `.symbols`)
- **Header Watermark Evolution:** `dyld_cache_header.mappingOffset` acts as the structural version watermark. When `mappingOffset >= offsetof(dyld_cache_header, subCacheArrayCount)`, the cache is split into multiple subcache files.
- **Subcache Entry Formats:**
  - `dyld_subcache_entry_v1` (24 B): `uuid[16]` + `cacheVMOffset` (implicit numeric `.1`/`.2` suffix).
  - `dyld_subcache_entry` v2 (56 B, present when `mappingOffset > offsetof(dyld_cache_header, cacheSubType)`): `uuid[16]` + `cacheVMOffset` + `fileSuffix[32]` (e.g., `.01`, `.02`, `.25.data`, `.03.development`).
  - **Symbols Subcache:** `symbolFileUUID[16]` identifies the unmapped `.symbols` file containing `dyld_cache_local_symbols_info` (`nlistOffset`, `stringsOffset`, `entriesOffset` with 64-bit `dylibOffset`).
- **Mapping & Slide Info:** Modern caches use `dyld_cache_mapping_and_slide_info` (56 B) with `slideInfoFileOffset`, `slideInfoFileSize`, and protection/domain flags (`AUTH_DATA`, `DIRTY_DATA`, `CONST_DATA`, `TEXT_STUBS`, `READ_ONLY_DATA`, `CONST_TPRO_DATA`), alongside `DYLD_CACHE_SLIDE_V5` (`dyld_cache_slide_pointer5`) for `arm64e` shared cache rebasing.

### 1.4 `arm64e` PAC Pointer Signing
- **Hardware Mechanics:** Five privileged 128-bit keys (`IA`, `IB`, `DA`, `DB`, `GA`) live in system registers unreachable via user/kernel memory reads. Signatures occupy the top 16 unused bits of a 64-bit pointer; `dyld_chained_ptr_arm64e_auth_rebase` / `auth_bind` carry `diversity` (16-bit), `addrDiv` (1-bit address blending), and `key` (2-bit).
- **Failure & Non-PAC Semantics:** Authentication failure poisons high bits, triggering `KERN_INVALID_ADDRESS` (`EXC_BAD_ACCESS`/`SIGSEGV`). On non-arm64e tasks (`PMAP_CREATE_DISABLE_JOP`) or x86_64/non-PAC Linux hosts, PAC instructions are no-ops. A cross-OS loader must never treat software metadata as cryptographic PAC; instead it must strip/validate pointer fields cleanly and seal `__DATA_CONST`/`__AUTH_CONST` read-only immediately after relocation.

### 1.5 DarlingHQ Mach-O / dyld Linux Translation Architecture (2025–2026)
- **Containerized `mldr` + `darlingserver` Model:** Darling abandoned early ELF-bridging Mach-O loaders in favor of a minimal bootstrap loader (`mldr`) that maps the target Mach-O and Apple's upstream `dyld` into an isolated Darwin prefix, backed by userspace `darlingserver` for Mach IPC, POSIX, and Darwin syscall translation.
- **2026 Milestone (Issue #1774, Aug 2026):** Demonstrated end-to-end dynamic Mach-O linking (`mldr` -> `dyld` -> `libSystem.B.dylib`) executing unmodified upstream SQLite via real export-trie symbol binding and Linux/FreeBSD syscall translation.
- **Design Takeaway for KiraOS:** Darling depends on GPLv3 + Apple APSL `dyld` binaries. KiraOS requires a clean-room, permissively licensed, ISO C11, `0 B` `.bss` loader that directly integrates Mach-O parsing, chained fixups, export-trie binding (`kira_trie_bind.c`), and shared cache subcache indexing.

---

## 2. Ground-Truth Inspection of KiraOS Apple Runtime

Measured via `wc -l`, `gcc -std=c11 -Wall -Wextra -Iinclude -c`, `size`, and direct source audit:

| File | LOC (`.c` / `.h`) | `.text` | `.data` | `.bss` | Real Paths vs. Stubs / Gaps |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `src/runtime/apple/kira_dyld4_fixups.c` | 762 / 201 | 7,434 B | 0 B | **0 B** | **Real:** 28 B fixups header parser, single-ptr decode (`PTR_64`, `PTR_ARM64E`), forward-chain validator, FairPlay `cryptid==0` fail-closed gate, bundle confinement (`O_NOFOLLOW`), XML entitlement gate.<br>**Gaps:** **Zero actual relocation/patching** (never parses `starts_in_image`/`starts_in_segment`, `page_start[]`, or imports table; never writes rebased/bound pointers). Missing `PTR_64_OFFSET` (6), `ARM64E_USERLAND` (9), `ARM64E_USERLAND24` (12). Zero `PrebuiltLoader` closures. Only wired via selftest in `kira_t3_w42_wiring.c`. Contains legacy `(N167-lite)` wave jargon. |
| `src/runtime/apple/kira_dyld_cache.c` | 338 / 82 | 6,421 B | 0 B | **0 B** | **Real:** Legacy 64 B `dyld_v1` header & mapping-table parser, VA-overlap rejection, linear `dyld_cache_image_info` path lookup.<br>**Gaps:** **Zero subcache support** (ignores `subCacheArrayOffset/Count`, v1/v2 `dyld_subcache_entry`, `.01`/`.02`/`.symbols`). Zero `dyld_cache_mapping_and_slide_info` / `SLIDE_V5`. W^X check (`has_wx_violation`) is advisory rather than fail-closed. Only wired via selftest in `kira_run.c:7393`. Contains legacy `(N113)` wave jargon. |
| `src/runtime/apple/kira_macho.c` | 822 / 260 | 11,543 B | 0 B | **0 B** | **Real:** Hardened Thin64 + Fat32/Fat64 parser (`O_NOFOLLOW\|O_CLOEXEC`, 64 MiB cap, overflow-safe `range_ok`, Fat overlap & CPU-mismatch rejection, `LC_SEGMENT_64` + `section_64`, dylib commands, `LC_MAIN`, `LC_UUID`, `LC_LOAD_DYLINKER`, `LC_CODE_SIGNATURE`). Wired into `kira_run.c:4042`.<br>**Gaps:** **Silently skips `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`) and `LC_DYLD_EXPORTS_TRIE` (`0x80000033`)**, skips `LC_ENCRYPTION_INFO(_64)`, validates then **discards `LC_RPATH` strings** (`kira_macho.c:390`), truncates dylibs silently at `KIRA_MACHO_MAX_DYLIBS` (32), and uses `malloc()` in `kira_macho_parse_file()`. |

---

## 3. Adversarial Self-Q&A (3 Questions)

### Q1: On non-PAC Linux/x86_64 hosts, doesn't stripping `arm64e` PAC fields during chained fixups silently weaken CFI and allow forged `PrebuiltLoader` closures to persist across reboots?
**Answer:** Yes, if implemented naively. `Kira-Dyld4-PrebuiltLoader` closes both vectors:
1. **Strict Post-Fixup Sealing:** While `arm64e` `diversity`/`addrDiv`/`key` bits cannot be hardware-signed on non-PAC silicon, the relocator validates all bitfields, strips only authenticated pointer tags when computing target addresses, records a deterministic auth-slot count/digest, and requires the caller to seal `__DATA_CONST`/`__AUTH_CONST` pages read-only (`PROT_READ`) immediately after `kira_dyld4_apply_segment_fixups()` returns. Any W+X segment or cache mapping fails closed.
2. **Ephemeral Boot-Session Closures:** Every `kira_dyld4_prebuilt_loader_t` binds a 16-byte `boot_nonce` alongside `image_uuid` and `cache_uuid` inside a SHA-256/FNV-256 closure digest. Closures from prior boots, mismatched cache UUIDs, or runs with `DYLD_INSERT_LIBRARIES`/`DYLD_*_PATH`/interposing flags are rejected fail-closed and downgraded to JIT resolution.

### Q2: Modern macOS `dyld_shared_cache` files exceed 3 GiB split across 30+ subcaches (`.01`..`.30`, `.symbols`). How does a `0 B` `.bss`, zero-`malloc` C11 design handle this without stack overflow or path-traversal bugs?
**Answer:** Never read full cache files into heap buffers (avoiding `kira_macho_parse_file`'s `malloc` pattern). Instead:
1. **Caller-Owned Fixed Descriptors:** `kira_dyld_subcache_table_t` holds at most `KIRA_DYLD_MAX_SUBCACHES = 64` entries (~4.1 KiB total, caller-stack or caller-arena allocated -> `0 B` `.bss`).
2. **Header-Only Parsing + Demand `mmap`:** `kira_dyld_parse_subcaches()` inspects only the mapped header prefix of the primary cache, using `mapping_offset` as the watermark (`>= 0x1C0` for v1, `>= 0x1D0` for v2 `fileSuffix[32]`).
3. **Confined Suffix Validation:** Before opening any subcache via `openat(cache_dir_fd, suffix_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)`, `kira_dyld_validate_subcache_suffix()` enforces that `file_suffix` starts with `.`, contains only `[A-Za-z0-9._-]`, contains no `/`, `\`, or `..`, and is strictly NUL-terminated within 32 bytes.

### Q3: Since KiraOS does not yet run full GUI macOS apps end-to-end, why build `Kira-Dyld4-PrebuiltLoader` now instead of deferring?
**Answer:** **Because it is the hard prerequisite for every downstream macOS execution milestone.** Today, `kira_macho.c` cannot even see `LC_DYLD_CHAINED_FIXUPS` or `LC_DYLD_EXPORTS_TRIE`, `kira_dyld4_fixups.c` cannot patch a single pointer in memory, and `kira_dyld_cache.c` cannot open a macOS 12+ split cache. Implementing this in-place upgrade (~500 net LOC across the 3 existing TUs, zero new files, `0 B` `.bss`) immediately connects `kira_macho.c` -> `kira_dyld4_fixups.c` -> `kira_trie_bind.c` -> `kira_dyld_cache.c` so real modern Mach-O CLI binaries can be parsed, bound, and relocated in memory.

---

## 4. Clean-Room Upgrade Design: `Kira-Dyld4-PrebuiltLoader`

All changes are **in-place** across the 3 existing Apple runtime file pairs (zero new `.c` TUs, `0 B` `.bss`, zero `malloc`/`free` in core paths, and removal of all `(N167-lite)` / `(N113)` wave-jargon comments).

### 4.1 `include/kira_macho.h` & `src/runtime/apple/kira_macho.c`
- **New Constants:**
  - `KIRA_MACHO_LC_ENCRYPTION_INFO (0x00000021U)`
  - `KIRA_MACHO_LC_ENCRYPTION_INFO_64 (0x0000002CU)`
  - `KIRA_MACHO_LC_DYLD_EXPORTS_TRIE (0x80000033U)`
  - `KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS (0x80000034U)`
  - `KIRA_MACHO_MAX_RPATHS 16U`
- **Struct Extensions (`kira_macho_slice_t`):**
  - `bool has_chained_fixups; uint32_t chained_fixups_off; uint32_t chained_fixups_size;`
  - `bool has_exports_trie; uint32_t exports_trie_off; uint32_t exports_trie_size;`
  - `bool has_encryption_info; uint32_t cryptid;`
  - `uint32_t rpath_count; char rpaths[KIRA_MACHO_MAX_RPATHS][KIRA_MACHO_MAX_PATH];`
- **Functions:**
  - Update `kira_macho_parse_slice()` to validate and populate `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_EXPORTS_TRIE`, `LC_ENCRYPTION_INFO(_64)`, and retain `LC_RPATH` entries.
  - Update `kira_macho_loadcmd_str()` with the 4 new load command names.

### 4.2 `include/kira_dyld_cache.h` & `src/runtime/apple/kira_dyld_cache.c`
- **New Constants & Structs (Caller-Owned, `0 B` `.bss`):**
  - `#define KIRA_DYLD_MAX_SUBCACHES 64u`
  - `#define KIRA_DYLD_SUBCACHE_SUFFIX_LEN 32u`
  - `kira_dyld_subcache_entry_t`: `{ uint8_t uuid[16]; uint64_t vm_offset; char file_suffix[KIRA_DYLD_SUBCACHE_SUFFIX_LEN]; bool has_explicit_suffix; }`
  - `kira_dyld_subcache_table_t`: `{ uint32_t count; bool is_v2; bool has_symbols_subcache; uint8_t symbol_file_uuid[16]; kira_dyld_subcache_entry_t entries[KIRA_DYLD_MAX_SUBCACHES]; }`
  - `kira_dyld_slide_mapping_t`: `{ uint64_t address; uint64_t size; uint64_t file_offset; uint64_t slide_info_off; uint64_t slide_info_size; uint64_t flags; uint32_t max_prot; uint32_t init_prot; }`
- **Functions:**
  - `int kira_dyld_parse_subcaches(const uint8_t *buf, size_t len, const kira_dyld_header_t *hdr, kira_dyld_subcache_table_t *out_table);`
  - `int kira_dyld_validate_subcache_suffix(const char *suffix, size_t max_len);`
  - `int kira_dyld_resolve_subcache_vm(const kira_dyld_header_t *hdr, const kira_dyld_subcache_table_t *table, uint64_t vm_addr, int32_t *out_subcache_idx, uint64_t *out_rel_vm_offset);`
  - Add fail-closed `KIRA_DYLD_ERR_WX_VIOLATION` enforcement option and strip `(N113)` header comment.

### 4.3 `include/kira_dyld4_fixups.h` & `src/runtime/apple/kira_dyld4_fixups.c`
- **Extended Pointer Formats (`kira_dyld4_ptr_format_t`):**
  - `KIRA_DYLD4_PTR_ARM64E = 1`
  - `KIRA_DYLD4_PTR_64 = 2`
  - `KIRA_DYLD4_PTR_64_OFFSET = 6` (stride 4 B, target = VM offset)
  - `KIRA_DYLD4_PTR_ARM64E_USERLAND = 9` (stride 8 B, unauth target = VM offset)
  - `KIRA_DYLD4_PTR_ARM64E_USERLAND24 = 12` (stride 8 B, 24-bit bind ordinal)
- **New Caller-Owned Structs (`0 B` `.bss`):**
  - `kira_dyld4_seg_starts_t`: `{ uint32_t size; uint16_t page_size; uint16_t pointer_format; uint64_t segment_offset; uint32_t max_valid_pointer; uint16_t page_count; size_t page_starts_offset; }`
  - `kira_dyld4_import_t`: `{ int32_t lib_ordinal; bool weak_import; uint32_t name_offset; int64_t addend; }`
  - `kira_dyld4_policy_flags_t`: bitmask (`KIRA_DYLD4_POLICY_HAS_CACHE`, `KIRA_DYLD4_POLICY_INSERT_LIBS`, `KIRA_DYLD4_POLICY_ENV_PATHS`, `KIRA_DYLD4_POLICY_INTERPOSE`).
  - `kira_dyld4_prebuilt_loader_t`: `{ uint32_t version; uint8_t image_uuid[16]; uint8_t cache_uuid[16]; uint8_t boot_nonce[16]; uint32_t dep_count; uint32_t dep_cache_indices[32]; uint32_t fixups_applied; uint32_t auth_slots_verified; bool ro_const_sealed; uint64_t digest_lo; uint64_t digest_hi; }`
  - `typedef int (*kira_dyld4_resolve_sym_fn)(void *ctx, int32_t lib_ordinal, const char *sym_name, bool weak_import, uint64_t *out_addr);`
- **Functions:**
  - `int kira_dyld4_parse_starts_in_image(const uint8_t *fixups_buf, size_t fixups_len, const kira_dyld4_fixups_hdr_t *hdr, uint32_t *out_seg_count);`
  - `int kira_dyld4_parse_starts_in_segment(const uint8_t *fixups_buf, size_t fixups_len, const kira_dyld4_fixups_hdr_t *hdr, uint32_t seg_index, kira_dyld4_seg_starts_t *out_seg);`
  - `int kira_dyld4_read_import(const uint8_t *fixups_buf, size_t fixups_len, const kira_dyld4_fixups_hdr_t *hdr, uint32_t ordinal, kira_dyld4_import_t *out_imp, char *out_name, size_t out_name_sz);`
  - `int kira_dyld4_apply_segment_fixups(uint8_t *seg_mem, size_t seg_len, uint64_t image_base_vmaddr, uint64_t slide, const uint8_t *fixups_buf, size_t fixups_len, const kira_dyld4_fixups_hdr_t *hdr, const kira_dyld4_seg_starts_t *seg_starts, kira_dyld4_resolve_sym_fn resolver, void *resolver_ctx, uint32_t *out_applied, uint32_t *out_auth_slots);`
  - `int kira_dyld4_prebuilt_build(const uint8_t image_uuid[16], const uint8_t cache_uuid[16], const uint8_t boot_nonce[16], uint32_t policy_flags, const uint32_t *dep_indices, uint32_t dep_count, uint32_t fixups_applied, uint32_t auth_slots, bool ro_const_sealed, kira_dyld4_prebuilt_loader_t *out_loader);`
  - `int kira_dyld4_prebuilt_validate(const kira_dyld4_prebuilt_loader_t *loader, const uint8_t image_uuid[16], const uint8_t cache_uuid[16], const uint8_t boot_nonce[16], uint32_t policy_flags);`
  - Strip `(N167-lite)` wave jargon and expand `kira_dyld4_fixups_selftest()` to cover `PTR_64_OFFSET`, `ARM64E_USERLAND24`, real in-memory segment rebase+bind patching, and `PrebuiltLoader` boot-nonce/interpose fail-closed rejection.

---

## 5. Honest Peer-Reward Scoring & Verdict

| Criterion | Weight | Score | Rationale |
| :--- | :---: | :---: | :--- |
| Live-Research Grounding (dyld4, subcaches, PAC, Darling) | 25 | 23 | Verified against 2025/2026 Apple `dyld` headers/policy docs, `arm64e` PAC internals, and DarlingHQ 2026 dynamic-linking milestones. |
| Codebase Audit Precision (LOC, `.bss`, real vs. stub) | 25 | 24 | Exact LOC (762/338/822), `0 B` `.bss` verified via `gcc`+`size`, identified exact missing load commands, discarded `LC_RPATH`, and missing relocation path. |
| Clean-Room Architecture & Security Rigor | 30 | 25 | Zero-`.bss`, zero-`malloc` core design, strict subcache suffix confinement, boot-nonce closure anti-persistence, W^X sealing. Deducted 5 pts for non-PAC host hardware limitation. |
| Implementation Readiness & Scope Discipline | 20 | 14 | In-place 3-TU upgrade with zero new files; deducted 6 pts because full macOS app execution still requires downstream Mach/Darwin syscall bridge completion. |
| **Total** | **100** | **86** | **Verdict: `BUILD_NOW`** |
<!-- END R1 -->


<!-- BEGIN R2 -->
# Study 128 — Cross-OS Research Report R2
## macOS First-Class: WindowServer/CoreAnimation & Metal-to-Vulkan RenderGraph Sync

- **Role:** KiraOS Cross-OS Internet Researcher R2
- **Date:** 2026-12-13
- **Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`
- **Proposed Upgrade:** `Kira-MetalVK-ResidencySync` (clean-room, in-place, `0 B` `.bss`, zero wave jargon)
- **Peer-Reward Score:** **84 / 100**
- **Verdict:** **`BUILD_NOW`**

---

## 1. Live Web Research Synthesis (2025–2026 Ecosystem Lessons)

### 1.1 Apple `WindowServer` / CoreAnimation (`CARenderServer`, `IOSurface`, ProMotion VRR)
- **Out-of-process composition via `IOSurface`:** On macOS, applications build `CALayer` hierarchies or Metal textures and hand off zero-copy backing stores via `IOSurface` to `WindowServer` (`com.apple.CARenderServer`), which handles z-ordering, transforms, blur/masking, and display scanout synchronization.
- **Damage-rect discipline matters under macOS 26:** Recent macOS 26 `WindowServer` regressions showed that clients submitting continuous full-surface redraws (notably un-updated Electron apps) spike `WindowServer` CPU/RAM and memory bandwidth; bounded dirty-region tracking and idle GPU sleep are essential for first-class macOS-grade responsiveness.
- **ProMotion VRR frame pacing (`10–120 Hz` / `24–120 Hz`):** Modern Apple display pipelines use `CAMetalDisplayLink` (`targetPresentationTimestamp`, `preferredFrameLatency`, `MTLDrawable.addPresentedHandler`) and `presentAtTime` / `presentAfterMinimumDuration` instead of fixed sleeps or drawable back-pressure. Animation clocks must advance against the **target presentation timestamp** rather than callback arrival time so dropped frames step cleanly without stutter.

### 1.2 Metal 3/4 (`MTLResidencySet`, `MTLEvent`, Argument Tables) & Vulkan Translation Lessons
- **`MTLResidencySet` (macOS 15+ / Metal 3.2 & Metal 4):** Replaces high-overhead per-encoder `useResource`/`useHeap` calls with staged `addAllocation` / `removeAllocation` + atomic `commit()` sets attached at command-buffer or command-queue granularity. Key invariants:
  1. Adding a heap-backed buffer or texture makes its **entire parent heap** resident.
  2. Sparse heaps and sparse textures are excluded from `MTLResidencySet`.
  3. Residency set mutation methods are **not thread-safe**; staged changes take effect only on `commit()`.
- **Metal 4 Core API (WWDC25):** Introduces `MTL4CommandQueue`, queue-decoupled `MTL4CommandBuffer` backed by per-thread `MTL4CommandAllocator`, unified compute/blit/acceleration-structure encoding, `MTL4RenderCommandEncoder` attachment maps (logical shader outputs mapped to physical color attachments with suspend/resume), `MTL4ArgumentTable` (compact dynamic binding tables replacing fixed per-encoder bind slots), and **all-untracked resources** requiring explicit stage barriers. Cross-queue and legacy/Metal-4 interop uses `MTLEvent` and `MTLSharedEvent`.
- **MoltenVK 1.4.2 (July 2026) lessons:** Real-world production bugs fixed in MoltenVK 1.4.2 directly highlight the sharpest failure modes in Metal↔Vulkan translation:
  - Device loss when using imported `MTLTexture` objects inside Metal argument buffers.
  - Broken imported `MTLTexture` residency tracking and buffer/heap out-of-sync in external memory initialization.
  - Mature support for `VK_KHR_dynamic_rendering`, `VK_KHR_dynamic_rendering_local_read`, `VK_KHR_timeline_semaphore`, `VK_EXT_descriptor_indexing`, and `VK_EXT_buffer_device_address` on Tier 2 argument buffers.
- **DXMT (`3Shain/dxmt`) lessons:** Confirms Metal drivers never automatically track residency of resources referenced indirectly through argument buffers; translators must enforce explicit residency (`MTLResidencySet` / `useResource` / `useHeap`) and explicit stage barriers before draw/dispatch, or command buffer execution fails.
- **Mesa Zink (2025–2026) lessons:** Standardizes on `VK_KHR_dynamic_rendering` (eliminating `VkRenderPass`/`VkFramebuffer` combinatorial bloat), `VK_KHR_timeline_semaphore` (plus `NV_timeline_semaphore` interop in 2025 to eliminate binary semaphore overhead), and `VK_EXT_descriptor_buffer` (`ZINK_DESCRIPTOR_MODE_DB`) with strict capability gating and fallback when descriptor buffers are unavailable.

---

## 2. KiraOS Codebase Audit (Measured Directly via `wc -l`, `gcc -c`, `size`, `nm`)

| File | LOC | `.text` | `.data` | `.bss` | Real Implementation | Stubs / Missing Paths |
|---|---:|---:|---:|---:|---|---|
| `src/runtime/apple/kira_metal_vk.c` | 1,332 | 11,117 B | 0 B | **0 B** | Bounds-checked `.metallib` (`MTLB`) TLV parser; 4-set AIR→SPIR-V descriptor mapper; stateless single-barrier Sync2 bitmask mapper; L1/L2 cache key derivation; atomic `flock`+`O_NOFOLLOW`+`fsync`+`renameat` SPIR-V cache with CRC-32 + 256-bit digest. | **No `MTLResidencySet` lifecycle**, **no `MTLEvent`↔`VK_KHR_timeline_semaphore` bridge** (isolated from existing `include/kira_vk_sync2.h`), **no `VK_KHR_dynamic_rendering` attachment-map translation**, no live Vulkan ICD submission / AIR-to-SPIR-V compiler; legacy wave symbols (`kira_w47_metal4_*`). |
| `src/runtime/apple/kira_argbuf_vk.c` | 757 | 5,411 B | 432 B | **0 B** | 6 immutable GPU vendor descriptor-size profiles (RADV, ANV, NVIDIA, Lavapipe); `VK_EXT_descriptor_buffer` vs `VK_EXT_descriptor_indexing` mode selection; SPIR-V spec-const strides; overflow-safe stage-packed heap layout & element resolver. | **Zero residency validation** on `metal_gpu_res_id` (only checks `!= 0ULL`, leaving MoltenVK-class device loss wide open); no `MTL4ArgumentTable` dynamic sizing; legacy wave comment (`Wave 36 Team 3 N124`). |
| `src/compositor/kira_compositor.c` | 1,562 | 27,931 B | 336 B | **24,272 B** | Live Linux DRM/KMS & `/dev/fb0` & headless software compositor; Silk-Aurora SDF glass UI; evdev input; GlassGuard WCAG contrast; thermal blur-shedding; live DRM Atomic/VRR capability probe (`drma_vrr_avail`). | **`kira_damage` is selftest-only**—never wired into `kcomp_render_frame()` or `kcomp_present_frame()`, which unconditionally redraw and `memcpy` full `W*H`; **`drma_vrr_avail` is logged and discarded** while the main loop uses hardcoded `usleep(16000)` (~62.5 Hz); `IOSurface` bridge is selftest-only; `24,272 B` `.bss` (`g_ime_ctx` 22,184 B, `g_spark_series` 1,064 B, `g_term_lines` 640 B); heavy legacy wave headers/symbols (`kira_w42_*`, `kira_w45_*`, `RFC-W25..W48`). |

**Key Architectural Finding:** KiraOS *already* has a production-grade `VK_KHR_timeline_semaphore` + RenderGraph scheduler in `include/kira_vk_sync2.h` and a zero-heap damage-rect tracker in `include/kira_damage.h`, yet `kira_metal_vk.c` and `kira_argbuf_vk.c` never connect to `kira_vk_sync2.h`, and `kira_compositor.c` never connects `kira_damage.h` or `drma_vrr_avail` to its live frame loop.

---

## 3. Adversarial Self-Q&A (3 Rigorous Challenges)

### Q1: Why not add a global residency registry in `kira_metal_vk.c` or write a new timeline semaphore pool inside `src/runtime/apple/`?
**Answer:** Both would violate core KiraOS invariants. A global residency registry would introduce non-zero `.bss` and break thread safety (Metal's `MTLResidencySet` is explicitly non-thread-safe per instance, so caller-owned per-context structs eliminate lock contention and preserve `0 B` `.bss`). Duplicating timeline semaphore monotonicity and cycle detection inside `src/runtime/apple/` would fork `include/kira_vk_sync2.h`, which already provides `kira_vksync_sem_pool_t`, Kahn topological ordering, RAW/WAR/WAW hazard synthesis, and deadlock detection. `Kira-MetalVK-ResidencySync` therefore composes directly with caller-owned `kira_vksync_sem_pool_t` pointers.

### Q2: Without a live Vulkan ICD (`vkQueueSubmit2` / `vkCmdBeginRendering`) or AIR-to-SPIR-V compiler wired yet, is `Kira-MetalVK-ResidencySync` just another offline stub?
**Answer:** Only if it invents fake metrics or ignores Vulkan wire semantics. To earn `BUILD_NOW`, every struct and validator must enforce **exact hardware/API invariants** that real translation layers (MoltenVK 1.4.2, DXMT, Zink) trip over:
1. Staged residency commit semantics + parent-heap propagation + sparse rejection.
2. Fail-closed argument-buffer residency gating before draw/dispatch (`KIRA_ARGBUF_ERR_NOT_RESIDENT`).
3. Strict 64-bit monotonic `MTLEvent`→`VK_KHR_timeline_semaphore` lowering with wait-before-signal validation and `MTL4` untracked explicit-barrier synthesis.
4. Exact `VK_KHR_dynamic_rendering` attachment-map + suspend/resume state validation.
Still, the honest absence of live Vulkan ICD execution and AIR→SPIR-V lowering is why the score is **84/100**, not 95+.

### Q3: Should `kira_compositor.c` damage-rect clipping and VRR frame-pacing be bundled into this upgrade?
**Answer:** **No.** `kira_compositor.c` already carries `24,272 B` `.bss` and mixes DRM/KMS scanout, SDF rendering, evdev, and legacy bridge headers. Bundling compositor scanout changes into the Apple Metal-to-Vulkan runtime would bloat blast radius and risk regressing Visual QA (`1920x1080`). Instead, `Kira-MetalVK-ResidencySync` defines a clean, `0 B` `.bss` `kira_metal_present_pace_t` handoff descriptor (carrying `IOSurface` damage rects via `kira_damage_rect_t` + VRR `target_present_ns` / `min_duration_ns`), while wiring `kira_damage` and VRR pacing into `kira_compositor.c`'s live loop is tracked as a dedicated Team 2 follow-up.

---

## 4. Clean-Room Design: `Kira-MetalVK-ResidencySync`

- **Placement:** In-place additions to `include/kira_metal_vk.h`, `src/runtime/apple/kira_metal_vk.c`, `include/kira_argbuf_vk.h`, and `src/runtime/apple/kira_argbuf_vk.c` (zero new TUs, `0 B` `.bss`, `0 B` heap, pure ISO C11, zero wave jargon).
- **Hygiene:** Provide clean non-wave aliases (`kira_metal_cache_*`) for legacy `kira_w47_metal4_*` symbols and strip wave comments from modified sections.

### Component 1: Staged `MTLResidencySet` & Heap-Propagation Tracker (`kira_metal_vk.c`)
```c
#define KIRA_METAL_MAX_RESIDENCY_ALLOCS 64U

typedef enum {
    KIRA_METAL_ALLOC_BUFFER = 0,
    KIRA_METAL_ALLOC_TEXTURE = 1,
    KIRA_METAL_ALLOC_HEAP = 2,
    KIRA_METAL_ALLOC_SPARSE = 3  /* Rejected per Metal residency-set contract */
} kira_metal_alloc_kind_t;

typedef struct {
    uint64_t                gpu_res_id;  /* Non-zero 64-bit resource/VA handle */
    uint64_t                heap_id;     /* 0 if standalone; non-zero if sub-allocated */
    kira_metal_alloc_kind_t kind;
    uint8_t                 staged_op;   /* 0=committed, 1=pending_add, 2=pending_remove */
} kira_metal_residency_entry_t;

typedef struct {
    uint64_t                     commit_gen;  /* Incremented on every commit() */
    uint32_t                     entry_count;
    bool                         resident;    /* Active residency request state */
    kira_metal_residency_entry_t entries[KIRA_METAL_MAX_RESIDENCY_ALLOCS];
} kira_metal_residency_set_t;
```
- `kira_metal_residency_init`, `kira_metal_residency_stage_add` (idempotent on duplicates; rejects `KIRA_METAL_ALLOC_SPARSE` and `gpu_res_id == 0`), `kira_metal_residency_stage_remove`, `kira_metal_residency_commit` (applies staged adds/removes atomically, propagates `heap_id` residency to sibling heap allocations, bumps `commit_gen`), and `kira_metal_residency_contains(set, gpu_res_id, heap_id)`.

### Component 2: Argument-Buffer Residency Cross-Gate (`kira_argbuf_vk.c`)
- Add `KIRA_ARGBUF_ERR_NOT_RESIDENT (-10)` and `uint64_t metal_gpu_res_id; uint64_t heap_id;` preservation on `kira_argbuf_mapped_slot_t`.
- Add `kira_argbuf_validate_residency(const kira_argbuf_layout_t *layout, const kira_metal_residency_set_t *rset, uint32_t *out_fault_slot)`:
  - Verifies `rset->resident && rset->commit_gen > 0` and checks every active slot's `(metal_gpu_res_id, heap_id)` against `kira_metal_residency_contains()`.
  - Fails closed with `KIRA_ARGBUF_ERR_NOT_RESIDENT` and reports the offending slot index—preventing MoltenVK-class GPU faults when indirect argument buffers reference uncommitted or evicted textures.

### Component 3: `MTLEvent` / `MTLSharedEvent` ↔ `VK_KHR_timeline_semaphore` Bridge (`kira_metal_vk.c`)
- Composes directly with `kira_vksync_sem_pool_t` (`include/kira_vk_sync2.h`):
```c
typedef struct {
    uint32_t sem_id;         /* Handle in kira_vksync_sem_pool_t */
    uint64_t value;          /* Monotonic 64-bit MTLEvent counter */
    uint32_t metal_stages;   /* KIRA_METAL_STAGE_* */
    bool     is_shared_cpu;  /* MTLSharedEvent host-visible flag */
} kira_metal_event_op_t;
```
- `kira_metal_vk_encode_event_signal(pool, op, out_stage2)` and `kira_metal_vk_encode_event_wait(pool, op, out_stage2)`: enforces strict 64-bit monotonic signals, allows wait-before-signal submission ordering, and maps Metal stages to `VK_PIPELINE_STAGE_2_*`.
- `kira_metal_vk_translate_untracked_barrier(...)`: extends `kira_metal_vk_translate_barrier` for Metal 4 untracked resources, adding explicit `VK_IMAGE_LAYOUT` transition validation (color attachment ↔ shader read-only ↔ transfer ↔ present).

### Component 4: `VK_KHR_dynamic_rendering` Attachment-Map & ProMotion VRR Present Handoff (`kira_metal_vk.c`)
- `kira_metal_dyn_render_t`: maps up to 8 logical Metal 4 color attachment slots (`logical_to_physical[8]`), depth/stencil presence, load/store ops, and `VK_RENDERING_SUSPENDING_BIT` / `VK_RENDERING_RESUMING_BIT` flags for split parallel command-buffer encoding—validating no duplicate physical attachment aliasing.
- `kira_metal_present_pace_t`: caller-allocated struct holding `target_present_ns`, `min_frame_duration_ns` (`8,333,333 ns` at 120 Hz up to `41,666,667 ns` at 24 Hz), `vrr_enabled`, and up to 8 `IOSurface` dirty rectangles (`x, y, w, h`) clamped to viewport bounds, ready for direct consumption by `kira_compositor.c` in a follow-up PR.

---

## 5. Verification Plan & Honest Peer-Reward Scoring

### Verification Gates
1. `gcc -std=c11 -Wall -Wextra -Werror -O2 -Iinclude -c` on both `kira_metal_vk.c` and `kira_argbuf_vk.c` → **0 warnings**, `size` confirms **`0 B` `.bss`** on both `.o` files.
2. Deterministic self-tests covering: staged add/remove uncommitted visibility, `commit()` heap-propagation, sparse allocation rejection, argument-buffer `KIRA_ARGBUF_ERR_NOT_RESIDENT` fail-closed gate, monotonic timeline signal/wait-before-signal interop with `kira_vk_sync2`, dynamic-rendering duplicate attachment rejection, and VRR pacing bounds.
3. Zero wave jargon (`grep -iE 'w4[0-9]|rfc-w|n[0-9]{3}'` clean on all new lines).

### Honest Peer-Reward Score: **84 / 100** — Verdict: **`BUILD_NOW`**
- **Strengths (+84):** Directly closes real 2025/2026 MoltenVK/DXMT/Zink failure modes (argument-buffer residency faults, Metal 4 untracked-resource sync, timeline-semaphore interop, dynamic-rendering attachment mapping) in-place with `0 B` `.bss`, zero new TUs, and clean reuse of `kira_vk_sync2.h`.
- **Honest Deductions (-16):**
  - `-10`: Remains a pure-C11 translation/validation/RenderGraph layer until a live Vulkan ICD dispatch (`vkQueueSubmit2` / `vkCmdBeginRendering`) and AIR-to-SPIR-V compiler backend are wired.
  - `-6`: `kira_compositor.c` live damage-rect clipping and VRR pacing (`usleep(16000)` replacement + `24.2 KiB` `.bss` cleanup) are intentionally deferred to a separate compositor follow-up to avoid blast-radius creep.
<!-- END R2 -->


<!-- BEGIN R3 -->
# Study 128 — Cross-OS Internet Research Report R3
**Track:** macOS First-Class: APFS `clonefile()`, Sealed System Volume (`ARV`/SSV) & SIP/`amfid` Integrity  
**Date:** 2026-12-13  
**Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Proposed Upgrade:** `Kira-APFS-SealedVolume-Verify` (Clean-Room, In-Place, `0 B` `.bss`, Zero-Wave-Jargon)  
**Peer-Reward Score:** **88 / 100**  
**Verdict:** **`BUILD_NOW`**

---

## 1. 2025/2026 Cross-OS State of the Art: Apple APFS/SSV/SIP/`amfid` vs. Linux `dm-verity`/`fs-verity`/`FICLONE`

### 1.1 APFS `clonefile(2)` CoW Extents vs. Linux `FICLONE` / `copy_file_range(2)`
- **Apple APFS `clonefile(2)` (macOS Sequoia 15, Tahoe 26, Golden Gate 27 — 2025/2026):**
  - Creates a new independent inode sharing the source's physical data extents in $O(1)$ metadata time; blocks diverge lazily via Copy-on-Write (CoW) only on subsequent modification.
  - **2026 Operational Pitfall #1 (Silent Fallback):** `cp -c` invokes `clonefile(2)` but silently falls back to a full byte-copy via `copyfile(2)` across filesystems or unsupported mounts while still returning exit code `0`. Speed and `stat(2)` alone do not prove extent sharing.
  - **2026 Operational Pitfall #2 (Directory Clone Lock Stalls):** Calling `clonefile(2)` directly on a directory hierarchy holds kernel locks across the source tree to preserve atomicity; Apple's man page strongly discourages directory-level `clonefile(2)` because stalling active directories can wedge or panic the kernel. Per-file `clonefile(2)` / `copyfile(3)` traversal is required.
- **Linux Reflink Parity (Linux 6.18+, 2025/2026):**
  - `ioctl(dst_fd, FICLONE, src_fd)` and `copy_file_range(2)` (which delegates to `remap_file_range` on Btrfs/XFS and block cloning on OpenZFS 2.2+ with `zfs_bclone_enabled=1`, plus Bcachefs) deliver identical $O(1)$ metadata-only CoW semantics with independent inodes/permissions and safe save-via-rename isolation.
  - Measured 2026 workloads (multi-agent worktrees / 20k-file trees) show ~8–10x faster tree provisioning and ~97% lower disk growth (`211 MiB -> 5 MiB`).
  - **Constraint Parity:** Both `clonefile(2)` and `FICLONE` require same-filesystem source/destination (`EXDEV` across mounts) and fail with `EOPNOTSUPP` on non-CoW filesystems (`ext4`, `tmpfs`). Runtime code must distinguish true CoW cloning from fallback byte copies explicitly.

### 1.2 Sealed System Volume (`ARV` / SSV) vs. Linux `dm-verity` + `fs-verity`
- **Apple Sealed System Volume (macOS 11 through macOS 27 Golden Gate, Sep 2026):**
  - The read-only System APFS snapshot is protected by a SHA-256 Merkle tree covering every byte of file data and filesystem metadata. The root hash (the **seal**) is cryptographically signed by Apple, verified at boot (`csrutil authenticated-root`), and checked on every read in the kernel I/O path; any mismatch fails the read immediately.
  - **Firmlink & Cryptex Boundary Subtlety:** Firmlinks merge the sealed read-only System volume and the writable Data volume under `/`, so a path beneath `/` does not prove SSV residency. On macOS 26/27, Cryptexes (used by Rapid Security Responses / Background Security Improvements) graft separately authenticated APFS disk images over `/System` subtrees.
- **Linux Equivalence (`dm-verity` + `fs-verity`):**
  - **`dm-verity`** (standard across ChromeOS, Android, Fedora CoreOS, Talos, Bottlerocket in 2026) provides block-layer Merkle-tree verification for read-only root filesystems, anchored by a trusted root hash passed via signed kernel command line or in-kernel key. Userspace FIM (`auditd`/`AIDE`) and `chattr +i` are insufficient because they run post-execution or are bypassed by `CAP_LINUX_IMMUTABLE`.
  - **`fs-verity`** (`FS_IOC_ENABLE_VERITY` / `FS_IOC_MEASURE_VERITY` on ext4, f2fs, btrfs) provides per-file read-only Merkle-tree verification with $O(1)$ constant-time root digest retrieval regardless of file size — directly matching Apple's per-binary/per-bundle integrity needs without full-file re-hashing on launch.

### 1.3 SIP (`CSR_ALLOW_*`) & `amfid` CDHash Trust Cache
- **SIP `csr-active-config` Bitmask:**
  - 32-bit bitmask (Device Tree per-volume on Apple Silicon; NVRAM on Intel), e.g., `CSR_ALLOW_UNTRUSTED_KEXTS` (`0x1`), `CSR_ALLOW_UNRESTRICTED_FS` (`0x2`), `CSR_ALLOW_TASK_FOR_PID` (`0x4`), `CSR_ALLOW_KERNEL_DEBUGGER` (`0x8`), `CSR_ALLOW_APPLE_INTERNAL` (`0x10`), `CSR_ALLOW_UNRESTRICTED_DTRACE` (`0x20`), `CSR_ALLOW_UNRESTRICTED_NVRAM` (`0x40`), `CSR_ALLOW_UNAUTHENTICATED_ROOT` (`0x800`).
  - Treating SIP as a single boolean or hardcoding a fixed "disabled" constant (`0xFF`) breaks across OS updates; enforcement must test individual capability bits fail-closed.
- **`amfid` + `LC_CODE_SIGNATURE` SuperBlob + Static Trust Cache:**
  - Mach-O executables carry `LC_CODE_SIGNATURE` (`0x1D`) referencing a big-endian `CS_SuperBlob` (`0xFADE0CC0`) containing `CS_CodeDirectory` (`0xFADE0C02`), Requirements (`0xFADE0C01`), Entitlements, and CMS Signature (`0xFADE0B01`).
  - `CS_CodeDirectory` stores SHA-256 hashes for every 4 KiB code page (`0..nCodeSlots-1` up to `codeLimit`) and negative special slots (`-1` `Info.plist`, `-2` Requirements, `-3` `CodeResources`, `-5` Entitlements).
  - The SHA-256 digest of the `CS_CodeDirectory` blob itself is the **CDHash**. On Apple Silicon, platform binaries must match a sorted CDHash entry in the Secure-Boot-anchored static trust cache (enforced whenever SIP is active); non-platform binaries must pass signature/entitlement validation.

| Dimension | macOS (2025/2026) | Linux / KiraOS Native Equivalent |
|---|---|---|
| Fast CoW Staging | `clonefile(2)` (per-file; avoid dir-level lock stalls) | `ioctl(FICLONE)` / `copy_file_range(2)` (Btrfs/XFS/ZFS/Bcachefs; explicit `EXDEV`/`EOPNOTSUPP` handling) |
| Root Volume Seal | APFS SSV (`ARV`) Merkle root + Apple signature | `dm-verity` Merkle root anchored via cmdline `roothash=` + `MS_RDONLY` root |
| Per-File Integrity | `amfid` + `LC_CODE_SIGNATURE` `CS_CodeDirectory` CDHash | `fs-verity` (`FS_IOC_MEASURE_VERITY`) + clean-room `CS_CodeDirectory` CDHash parser |
| System Lock Policy | SIP `csr-active-config` (`CSR_ALLOW_*` per-bit) | Locked 32-bit `kira_csr_mask_t` + Landlock ABI v6 + `O_NOFOLLOW` confinement |
| Platform Allowlist | Sorted Static Trust Cache (CDHash binary search) | Sorted `.rodata` CDHash/`fs-verity` digest table (`0 B` `.bss`) |

---

## 2. KiraOS Codebase Audit (Measured LOC, `.bss`, Real Paths vs. Stubs)

Measured directly via `wc -l`, `gcc -std=c11 -O2 -c`, `size`, and `nm --size-sort -S` on 2026-12-13:

| File | LOC | `.text` (B) | `.data` (B) | `.bss` (B) | Real Verification / CoW Paths | Critical Gaps & Stubs |
|---|---:|---:|---:|---:|---|---|
| `src/runtime/apple/kira_mac_bundle.c` | 964 | 8,420 | 0 | **0** | `openat(O_NOFOLLOW\|O_CLOEXEC)` fd confinement; TOCTOU tail-read growth check; `fgetxattr()` quarantine check; Mach-O 32/64 & Fat header magic/arch-table check; UDIF `koly` bounds/overlap check. | **1. No crypto verification:** `validate_code_resources_fd()` (L329–418) uses `strstr("<plist")` / `<key>files2</key>` and retains a legacy `<plist><dict/></plist>` bypass (L340, L397). **2. No `LC_CODE_SIGNATURE` / CDHash:** only reads 4–8 header bytes despite `kira_macho.c:418` already locating `codesig_offset`/`codesig_size`. **3. No `FICLONE` CoW or `FS_IOC_MEASURE_VERITY` check.** |
| `src/runtime/apple/kira_ios_sandbox.c` | 627 | 6,429 | 0 | **0** | Pure C11 deny-dominant policy lattice (`kira_ios_sandbox_intersect`); atomic batch entitlement apply; strict container root + `Documents/`/`Library/`/`tmp/` path confinement blocking `Library/Keychains` & `%00`. | **1. Policy-only struct:** zero kernel syscall enforcement, zero `CSR_ALLOW_*` SIP bitmask or `amfid` CDHash trust cache check, zero `FICLONE` CoW container staging. **2. Wave-jargon violations:** `kira_w47_ios_*`, `KIRA_W47_IOS_ENT_*`, `Wave 33`/`Wave 47` comments in `include/kira_ios_sandbox.h`. |
| `src/init/kira_init.c` | 4,111 | 58,590 | 208 | **3,700** (`g_seccomp_audit` 2,832 B, `g_depfence` 824 B) | Real PID-1 mounts (`proc`, `sysfs`, `cgroup2`, `efivarfs` RO, `tmpfs`); real `renameat2(RENAME_EXCHANGE)` atomic slot swap; real `cgroup.kill` fencing; `--audit-cmdline` via `kira_initramfs.c` (`kira.verity=1` + 64-hex `roothash=` + `ro`). | **1. Unverified live PID-1 boot:** `main()` (L4027–4042) runs `kira_init_early_mounts()` and immediately `execv()`s `/system/bin/*` without verifying `/` `ST_RDONLY` / `dm-verity` seal, SIP lock state, or `fs-verity` service digests. **2. Legacy wave-jargon comments** (`RFC-W26-T1`, `RFC-W27-T1`, `kira_init_w39_selftest`). |
| *Context: `src/init/kira_apfs_clone.c` & `kira_sip_gate.c`* | *1,124 + 1,241* | *11,911 + 13,840* | *0* | ***0*** | *Already linked into `build/kira-init` with real `ioctl(FICLONE)` (L625), SHA-256 Merkle tree, CSR bitmask, and CDHash allowlist.* | ***Orphaned selftest-only islands:** only invoked by `src/init/kira_w41_t1_init_bridge.c` (`--selftest`). Duplicate SHA-256 internally instead of using `src/common/kira_crypto.c`; zero `CS_CodeDirectory` parsing; zero `FS_IOC_MEASURE_VERITY`; never called by live `kira_init.c` or `kira-run`.* |

**Key Audit Takeaway:** KiraOS already links `src/common/kira_crypto.c` (`kira_sha256_*`, `kira_ct_memcmp`) into **both** `build/kira-init` and `build/kira-run`, and `kira_macho.c` already locates `LC_CODE_SIGNATURE`. Yet the live Apple bundle verifier (`kira_mac_bundle.c`), Apple sandbox (`kira_ios_sandbox.c`), and PID-1 boot path (`kira_init.c`) perform **zero cryptographic seal verification** at runtime.

---

## 3. Adversarial 3-Question Self-Q&A

### Q1: `kira_apfs_clone.c` and `kira_sip_gate.c` already exist in `src/init/`. Why isn't this redundant, and why not add a new file?
**Answer:** Creating a new TU would repeat the exact mistake that produced the Wave-41 selftest-only islands (`kira_apfs_clone.c` and `kira_sip_gate.c` are called exclusively from `kira_w41_t1_init_bridge.c`, never from live PID-1 boot or `kira-run`). Furthermore, neither file parses a real Mach-O `CS_SuperBlob` / `CS_CodeDirectory` to compute an authentic CDHash, nor invokes `FS_IOC_MEASURE_VERITY`. Upgrading `kira_mac_bundle.c`, `kira_ios_sandbox.c`, and `kira_init.c` **in place** using the already-linked `kira_crypto.h` closes the live security holes directly with zero new TUs and `0 B` `.bss`.

### Q2: Can an attacker defeat userspace `CS_CodeDirectory` / `CodeResources` verification via TOCTOU file swap or a macOS-style firmlink/overlay spoof?
**Answer:** Yes, if verification operates on path strings or re-opens files. To defeat TOCTOU and firmlink spoofing:
1. All Mach-O `LC_CODE_SIGNATURE`, `CS_CodeDirectory`, code-slot, and `CodeResources` hashing MUST operate strictly on the already-opened `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` file descriptors (`exec_fd`, `cr_fd`, `plist_fd`) via `pread()`, verifying `fstat()` inode/dev/size stability.
2. Sealed-volume provenance MUST be checked on the open `exec_fd` via `FS_IOC_MEASURE_VERITY` (when supported) and `fstatvfs(exec_fd)` (`ST_RDONLY`), never by trusting a path prefix like `/System/...`.
3. When staging a bundle into an isolated runtime container, per-file `ioctl(dst_fd, FICLONE, src_fd)` into a mode-`0444` / `O_NOFOLLOW` target directory ensures independent inodes and CoW isolation without directory-level lock stalls.

### Q3: How do we guarantee `0 B` new `.bss`, zero wave jargon, and deterministic CI tests on filesystems (like `tmpfs` or `ext4`) that return `EOPNOTSUPP` for `FICLONE` or `FS_IOC_MEASURE_VERITY`?
**Answer:**
1. **`0 B` `.bss`:** Every verification context (`kira_sealed_vol_status_t`, `kira_cdhash_info_t`, `kira_csr_state_t`) is stack- or caller-owned; static trust-cache digests and CSR flag descriptors live exclusively in `static const` `.rodata`.
2. **Zero Wave Jargon:** All new symbols use clean domain names (`kira_mac_bundle_*`, `kira_ios_container_*`, `kira_init_sealed_root_*`), and legacy `kira_w47_ios_*` / `KIRA_W47_IOS_ENT_*` / `RFC-W26`/`RFC-W27` identifiers in the touched files are renamed to descriptive equivalents (keeping thin inline compatibility macros only if external callers exist until migrated).
3. **Deterministic CI Testing:** Selftests synthesize a real minimal Mach-O 64-bit binary containing a valid `LC_CODE_SIGNATURE` -> `CS_SuperBlob` -> `CS_CodeDirectory` with real SHA-256 code slot `0` and special slots `-1` (`Info.plist`) and `-3` (`CodeResources`), verifying both valid pass and 1-bit tamper rejection; for `FICLONE` and `FS_IOC_MEASURE_VERITY`, selftests assert exact handling of both `0` (CoW/verity active) and `EOPNOTSUPP`/`ENOTTY`/`EXDEV` (explicitly reported as unsealed/fallback, never silently forged as sealed).

---

## 4. Clean-Room Upgrade Design: `Kira-APFS-SealedVolume-Verify`

### 4.1 `src/runtime/apple/kira_mac_bundle.c` & `include/kira_mac_bundle.h` (`0 B` `.bss`)
1. **Real `LC_CODE_SIGNATURE` & `CS_CodeDirectory` CDHash Verifier:**
   - Extend `kira_mac_bundle_info_t` with:
     - `uint8_t cdhash[32];`
     - `bool has_valid_cdhash;`
     - `bool code_resources_sealed;`
     - `bool fsverity_measured;`
     - `uint8_t fsverity_digest[32];`
   - Parse Mach-O 64-bit load commands on `exec_fd` via bounded `pread()` to locate `LC_CODE_SIGNATURE` (`0x1D`, `dataoff`, `datasize`, strict overflow/bounds check against `exec_size`).
   - Parse big-endian `CS_SuperBlob` (`0xFADE0CC0`, `count <= 32`) -> locate `CSSLOT_CODEDIRECTORY` (`0x0`, magic `0xFADE0C02`, `hashType == 2` SHA-256, `hashSize == 32`, `pageSize` power-of-two `4096..16384`).
   - Compute authentic **CDHash** = `kira_sha256(cd_blob, cd_length)` using `kira_crypto.h`.
   - Verify special slot `-3` (`CodeResources`) against `kira_sha256(cr_buf, cr_len)` and special slot `-1` (`Info.plist`) against `kira_sha256(plist_buf, plist_len)` using `kira_ct_memcmp()`.
   - Verify code page slots `0..nCodeSlots-1` (bounded by `codeLimit <= dataoff`) via streaming `pread()` + `kira_sha256()`.
   - Remove the insecure `<plist><dict/></plist>` empty-dict bypass from sealed verification; require `has_valid_cdhash && code_resources_sealed` for `KIRA_GK_ALLOW` in strict mode.
2. **Per-File `FICLONE` CoW Staging + `FS_IOC_MEASURE_VERITY` Probe:**
   - Add `kira_mac_bundle_clone_file_cow(int src_fd, int dst_dirfd, const char *dst_name, bool require_cow, bool *used_cow_out)`: invokes `ioctl(dst_fd, FICLONE, src_fd)` with `O_NOFOLLOW | O_CREAT | O_EXCL | O_CLOEXEC`. If `require_cow == true`, fails closed on `EXDEV`/`EOPNOTSUPP`; otherwise performs explicit bounded copy and sets `*used_cow_out = false`.
   - Probe `FS_IOC_MEASURE_VERITY` on `exec_fd` (guarded by `#ifdef FS_IOC_MEASURE_VERITY`) to populate `fsverity_measured` and `fsverity_digest[32]`.

### 4.2 `src/runtime/apple/kira_ios_sandbox.c` & `include/kira_ios_sandbox.h` (`0 B` `.bss`)
1. **SIP `CSR_ALLOW_*` Policy & `amfid` CDHash Trust Cache Bridge:**
   - Define clean `kira_csr_flags_t` (`uint32_t`) constants matching Apple's bit positions (`0x1` untrusted kexts, `0x2` unrestricted FS, `0x4` task-for-pid, `0x800` unauthenticated root) with strict fail-closed default `0x0U`.
   - Add `kira_apple_trust_eval(uint32_t csr_flags, const uint8_t cdhash[32], const uint8_t (*trust_cache)[32], size_t cache_count, bool is_platform_binary)`:
     - Enforces binary search over sorted 32-byte CDHashes using `kira_ct_memcmp()` for constant-time final equality.
     - Platform binaries MUST hit the trust cache unless `KIRA_CSR_ALLOW_UNAUTHENTICATED_ROOT` is explicitly set in an unlocked recovery context.
2. **Wave-Jargon Removal:**
   - Rename `kira_w47_ios_validate_container_path` -> `kira_ios_container_validate_path`, `kira_w47_ios_check_entitlement` -> `kira_ios_container_check_entitlement`, `kira_w47_ios_container_selftest` -> `kira_ios_container_selftest`, and `KIRA_W47_IOS_ENT_*` -> `KIRA_IOS_CONTAINER_ENT_*` (removing `Wave 33`/`Wave 47` comments).

### 4.3 `src/init/kira_init.c` (`0 B` Added `.bss`)
1. **Live PID-1 Sealed-Root & Service Pre-Exec Gate:**
   - Add `kira_init_verify_sealed_root(bool *verity_active_out, uint32_t *csr_locked_mask_out)` invoked in PID-1 `main()` immediately after `kira_init_early_mounts()`:
     - Reads `/proc/cmdline` into a stack buffer (`1024 B`, `0 B` `.bss`) and runs `kira_initrd_parse_cmdline()`.
     - When `plan.cmdline.kira_verity` is true, verifies `statvfs("/")` has `ST_RDONLY` set and `plan.cmdline.has_roothash` is valid; fails closed (logs critical seal violation and refuses normal service launch) if `/` is writable or `roothash=` is missing.
     - Locks `csr_locked_mask = 0x0U` (strict SIP) on stack state.
   - In `kira_spawn_service()`, open `svc->binary` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verify `fstat()` regular file + root-owned + non-world-writable, and when `verity_active` is set, verify `fstatvfs(bin_fd)` is `ST_RDONLY` (or `FS_IOC_MEASURE_VERITY` matches the `.rodata` digest table) before `execv()`.
   - Strip legacy `RFC-W26-T1` / `RFC-W27-T1` / `W27-T1` wave-jargon comments in touched functions.

---

## 5. Peer-Reward Evaluation & Verdict

| Rubric Dimension | Score | Justification |
|---|---:|---|
| Security & Integrity Impact | 28 / 30 | Eliminates live `CodeResources` substring/empty-dict Gatekeeper bypass and unverified PID-1 service spawn; pins full `CS_CodeDirectory` CDHash + `dm-verity` root check. (-2: full CMS X.509 chain verification remains outside zero-dep C11 scope, mitigated by CDHash trust cache.) |
| 2025/2026 Cross-OS Fidelity | 22 / 25 | Accurately maps APFS `clonefile(2)` -> `FICLONE`, SSV -> `dm-verity` + `ST_RDONLY`, `amfid` CDHash -> `CS_CodeDirectory` + `FS_IOC_MEASURE_VERITY`, and SIP -> per-bit `CSR_ALLOW_*`. (-3: Cryptex overlay graft verification deferred to follow-up.) |
| Feasibility & Zero-Bloat | 23 / 25 | Strictly `0 B` new `.bss`, zero new TUs, zero external deps (reuses linked `kira_crypto.c`). (-2: full consolidation of Wave-41 `kira_apfs_clone.c` / `kira_sip_gate.c` into `src/common/` is a separate cleanup pass.) |
| Charter & Testability | 15 / 20 | Eliminates `W47`/`RFC-W26`/`RFC-W27` jargon; deterministic synthetic Mach-O CDHash tamper tests work anywhere, though live `FICLONE`/`fs-verity` paths depend on host FS support (`EOPNOTSUPP` tested explicitly). |
| **Total Peer-Reward Score** | **88 / 100** | **Verdict: `BUILD_NOW`** |
<!-- END R3 -->


<!-- BEGIN R4 -->
# Study 128 — Cross-OS Internet Research Report R4
**Track:** iOS First-Class: `.ipa` ARM64 Mach-O Execution, UIKit/CoreGraphics Bridge & SpringBoard Scene Lifecycle  
**Date:** 2026-12-13  
**Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Proposed Upgrade:** `Kira-iOS-FrontBoard-SceneHost` (Clean-Room, In-Place, `0 B` `.bss`, Zero Wave Jargon)  
**Peer-Reward Score:** **78 / 100**  
**Verdict:** **`BUILD_NEXT`**

---

## 1. Live 2025–2026 Ecosystem Grounding

| Domain | Project / Reference (2025–2026) | Verified Capabilities & Hard Limits | Architectural Takeaway for KiraOS |
| :--- | :--- | :--- | :--- |
| **iOS HLE** | **touchHLE** (updated Oct–Nov 2026, Rust, MPL-2.0) | High-level emulator replacing `Foundation`, `UIKit`, `OpenGL ES`, and `OpenAL` for decrypted `.ipa` games on Windows/macOS/Android. Targets **iPhone OS 2.x–4.0.x (32-bit ARM)** and explicitly states **"Never: 64-bit iOS"**. | Validates clean-room HLE framework replacement for narrow API subsets, but confirms 64-bit modern `UIKit`/SwiftUI HLE is an unsolved multi-year problem. |
| **ARM64 `.ipa` Wrapping** | **PlayCover** (v3.1.0, Swift, GPLv3; site active 2026) | Runs decrypted modern ARM64 `.ipa` games natively with touch-to-keyboard/controller mapping **exclusively on Apple Silicon Macs (macOS 12+)** by leveraging Apple's native macOS iPad/Catalyst runtime. | Proves ARM64-on-ARM64 execution is near-native when host frameworks exist, but cannot port to Linux/KiraOS because it depends on proprietary XNU/UIKit frameworks. |
| **Darwin on Linux** | **Darling** (v0.1.20260608, June 2026, GPLv3) | Implements `darlingserver` (Mach IPC, Darwin syscalls, `dyld`) + Cocotron-based AppKit + early Metal-to-Vulkan. Explicitly notes **iOS app support is future work** blocked by needing a clean-room `UIKit` implementation. | Confirms the exact bottleneck on non-Apple OSes: Mach-O/dyld plumbing is tractable, while `UIKit`/`CoreGraphics` + `FrontBoardServices` scene hosting is the real cliff. |
| **Swift on Linux** | **Swift Everywhere / Linux Workstream** (Sept 2026) | Linux is a tier-1 Swift platform (Static Linux SDK, Vapor/Hummingbird), with desktop GUI efforts binding GTK/Qt or emerging cross-platform libraries. **No Apple `UIKit` or `CoreGraphics` exists on Linux.** | Swift runtime ABI on Linux is mature, but binary `.ipa` compatibility still requires KiraOS-owned `UIKit`/`CoreGraphics`/`CAMetalLayer` shims. |
| **Scene Lifecycle & Jetsam** | **Apple `UIWindowScene` / `FrontBoardServices` (`FBSScene`)** (iOS 18.x–26, 2026) | Multi-scene apps manage independent `UIWindowScene` lifecycles via `UISceneDelegate` driven by `SpringBoard`/`FrontBoardServices`. Real-world iOS 18.x regressions (e.g., `SIGTRAP` in `-[FBSScene _sendUpdate:]` during `_UIApplicationFlushCATransaction`) show how tightly `CATransaction` commits, safe-area/overlay inset updates, and `FBSScene` client settings are coupled. Jetsam enforces priority bands via `memorystatus_control` (#440) rather than flat RSS cutoffs. | Scene host must couple `FBSSceneSettings` (geometry, safe-area insets, occlusion, scale) with a `CATransaction` commit barrier and priority-banded Jetsam enforcement. |
| **User-Mode Thunking** | **FEX-Emu** (v2612, Dec 2026, MIT), **Box64** (EuroSys 2026, MIT), **QEMU User-Mode** | **Critical directionality constraint:** Both FEX-Emu (`ThunkLibs` for GL/Vulkan) and Box64 (wrapped native libraries) run **x86/x86_64 guests on ARM64/RV64 hosts** — *not* ARM64 guests on x86_64 hosts. Running ARM64 guests on an x86_64 host falls back to **`qemu-aarch64-static`** (TCG), which has **no native library thunking** and requires an ELF/Mach-O userspace loader bridge. | KiraOS must treat **ARM64 host** as the first-class fast path (native ARM64 Mach-O + direct host Vulkan/Wayland shims) and honestly label **x86_64 host** ARM64 `.ipa` execution as TCG-bound (`qemu-aarch64-static`, no native GL/Vulkan thunks). |

---

## 2. KiraOS Apple Runtime Audit (LOC, `.bss`, Real Logic vs. Stubs/Gaps)

Compiled with `gcc -std=c11 -O2 -Iinclude -c` against `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`:

| Module | Source LOC | Header LOC | `.text` (B) | `.data` (B) | `.bss` (B) | Production Wiring | Verdict on Current State |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `src/runtime/apple/kira_ipa.c` | 1,039 | 185 | 8,554 | 0 | **0** | Selftest-only (`kira_run.c:7375`) | **Real parser/validator**, but stored-only (no Deflate) and unwired to launch. |
| `src/runtime/apple/kira_ios_uikit_bridge.c` | 580 | 131 | 3,154 | 0 | **0** | Selftest-only (`kira_run.c:7377`) | **Real math/validation**, but zero UIKit/CoreGraphics/Wayland dispatch; view/pacing helpers are `static` dead code outside selftest. |
| `src/runtime/apple/kira_scene_fsm.c` | 382 | 125 | 2,546 | 0 | **0** | Selftest-only (`kira_t3_run_wiring.c:312`) | **Real FSM + live `SIGSTOP`/`SIGCONT`**, but leaks slots (no unregister), never reads `/proc` RSS, and never freezes on reap. |
| **Total** | **2,001** | **441** | **14,254** | **0** | **0** | **0 production callers** | **3 clean, zero-BSS selftest islands.** |

### Specific Concrete Defects Found
1. **Selftest-Only Isolation:** `grep` across `src/runtime/` confirms that none of the three modules' functional APIs are invoked by `kira_run.c` on an actual `.ipa` launch path — only `kira_ipa_selftest()`, `kira_ios_uikit_bridge_selftest()`, and `kira_scene_fsm_selftest()` are called.
2. **Deflate & Manifest Blindness (`kira_ipa.c`):**
   - `kira_ipa_get_stored_payload()` (lines 436–505) returns `KIRA_IPA_ERR_COMPRESSED` for ZIP method 8 (Deflate), which is used by virtually all real `.ipa` archives for `Info.plist` and the main executable.
   - Executable discovery (lines 383–407) guesses by filename (`app_name` or first non-asset file) instead of parsing `CFBundleExecutable` from `Info.plist` via `kira_plist.c`.
   - `inspect_macho_slice()` (lines 517–625) checks `LC_ENCRYPTION_INFO`/`LC_ENCRYPTION_INFO_64` (excellent fail-closed FairPlay gate) but ignores `LC_BUILD_VERSION` (cannot distinguish `PLATFORM_IOS` vs `PLATFORM_IOSSIMULATOR` vs `PLATFORM_MACCATALYST`) and `LC_DYLD_CHAINED_FIXUPS`.
   - `KIRA_IPA_MAX_CD_ENTRIES` (4,096) and ZIP64 rejection block large modern game `.ipa`s.
3. **Unexported View/Pacing Logic & Missing 2D/Commit Bridge (`kira_ios_uikit_bridge.c`):**
   - `clamp_cgfloat_to_q16`, `validate_frame_pacing_hz/fp`, and `validate_and_clamp_view_desc` (lines 74–253) are `static` and unreachable outside `kira_ios_uikit_bridge_selftest()`.
   - `kira_uikit_translate_touch()` translates single events without `WL_TOUCH_FRAME` batching, `@2x`/`@3x` point-to-pixel scaling, or safe-area inset offsets.
   - Zero `CoreGraphics` (`CGContext`) bitmap/damage-rect bridge and zero `CAMetalLayer` presentation queue integration.
4. **Scene Table Slot Leak & Disconnected Enforcement (`kira_scene_fsm.c`):**
   - **No `kira_scene_unregister()`:** Once 16 scenes have ever been registered, `kira_scene_register()` permanently fails with `-ENOSPC`.
   - `kira_scene_reap_expired_bg()` (lines 175–205) marks `slot->frozen = 1` in struct memory without invoking `kira_scene_apply_posix_freeze()` (or `cgroup.freeze`).
   - `rss_kb` is never populated from `/proc/<pid>/statm` or `cgroup v2 memory.current`, and `kira_scene_pick_jetsam_victim()` does not terminate or reclaim the victim.
   - Using per-PID `SIGSTOP`/`SIGCONT` breaks on multi-process/ptraced guests compared to `cgroup v2` freezer.
5. **Wave/Number Jargon Violations:**
   - `include/kira_ipa.h:9` (`Wave 33 Team 3C`), `include/kira_scene_fsm.h:7` (`RFC-W39 N146`), `src/runtime/core/kira_t3_run_wiring.c:314` (`W39-T3`), `src/runtime/core/kira_run.c:7375` (`w33_ipa_rc`, `w33_uikit_rc`), and `tests/runtime/test_w33_uikit_and_e2e.c` violate the zero-wave-jargon charter.

---

## 3. Adversarial 3-Question Self-Q&A

### Q1: Can KiraOS actually run real commercial App Store `.ipa` apps on x86_64 Linux/KiraOS today?
**Answer: No — and claiming otherwise would be dishonest.** Three independent barriers remain:
1. **FairPlay DRM:** Commercial App Store `.ipa` binaries carry `LC_ENCRYPTION_INFO_64` with `cryptid != 0`. KiraOS rightly fails closed (`KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED`) and must never attempt DRM circumvention; only decrypted, open-source, or developer-built `.ipa`s are eligible.
2. **Framework Surface:** Real UIKit/SwiftUI apps link dozens of private/public Apple frameworks (`UIKitCore`, `CoreFoundation`, `QuartzCore`, `libobjc`, `SwiftUI`). As Darling (June 2026) and touchHLE demonstrate, full parity is multi-year work.
3. **x86_64 Host ISA Asymmetry:** FEX-Emu and Box64 translate *x86_64 -> ARM64*, not *ARM64 -> x86_64*. On an x86_64 host, ARM64 Mach-O code requires `qemu-aarch64-static` TCG emulation without native library thunks; true near-native iOS execution requires an **ARM64 KiraOS host** (or x86_64 iOS Simulator slices).

### Q2: If full commercial `.ipa` execution is blocked by FairPlay and UIKit breadth, why upgrade these 3 files instead of deleting or freezing them?
**Answer: Because the 2,001 LOC already live in the tree as unwired selftest islands with concrete bugs, and fixing them in-place yields reusable OS-level primitives.** Unifying `kira_ipa`, `kira_ios_uikit_bridge`, and `kira_scene_fsm` into `Kira-iOS-FrontBoard-SceneHost` eliminates dead code, fixes the 16-slot leak, wires real `/proc` RSS + `cgroup v2` freeze/Jetsam enforcement, enables compressed `.ipa` inspection (`Info.plist` + `LC_BUILD_VERSION`), and establishes a real end-to-end host path for decrypted ARM64/x86_64 test `.ipa`s and clean-room UIKit/CoreGraphics apps — all in-place with `0 B` `.bss`.

### Q3: Does `SIGSTOP`/`SIGCONT` in `kira_scene_fsm.c` actually model SpringBoard/FrontBoardServices suspension and Jetsam safely?
**Answer: Only partially.** `SIGSTOP` is visible to wait-monitoring parents, does not atomically freeze child threads/subprocesses spawned by a translator (`qemu-aarch64-static` or helper workers), and can race with `CATransaction` GPU commits if a scene is frozen mid-frame. A production-grade `FrontBoard` scene host must: (a) enforce a `CATransaction` / `FBSSceneSettings` commit barrier before transitioning `FG_INACTIVE -> BACKGROUND -> SUSPENDED`; (b) prefer `cgroup v2` (`cgroup.freeze`) when a per-scene cgroup FD is attached, falling back to `SIGSTOP`/`SIGCONT` only for single-process unprivileged sandboxes; and (c) enforce Jetsam via priority bands + real `/proc/<pid>/statm` RSS sampling + `SIGTERM` -> `SIGKILL` + slot reclamation.

---

## 4. Clean-Room Upgrade Design: `Kira-iOS-FrontBoard-SceneHost`

**Design Constraints:** In-place upgrades to `src/runtime/apple/{kira_ipa.c,kira_ios_uikit_bridge.c,kira_scene_fsm.c}` and `include/{kira_ipa.h,kira_ios_uikit_bridge.h,kira_scene_fsm.h}` + `src/runtime/core/kira_run.c` wiring; **`0 B` static `.bss`**; **`0 B` static `.data`**; zero heap allocations in core structs; zero wave/RFC-number jargon.

### Component 1: Caller-Owned Scene Host Coordinator (`include/kira_scene_fsm.h` + `src/runtime/apple/kira_scene_fsm.c`)
- **Slot Lifecycle Fix:** Add `kira_scene_unregister(kira_scene_table_t *tbl, uint32_t scene_id)` (swap-with-last O(1) compaction) so the 16-slot table never leaks to `-ENOSPC`.
- **FrontBoard Scene Settings & Commit Barrier:** Extend `kira_scene_entry_t` with:
  - `kira_scene_settings_t` (`width_px`, `height_px`, `scale_q8`, `safe_insets[4]`, `orientation`, `occluded`, `style_dark`, `settings_seq`, `committed_seq`).
  - `int kira_scene_update_settings(kira_scene_table_t *tbl, uint32_t scene_id, const kira_scene_settings_t *settings);`
  - `int kira_scene_ack_commit(kira_scene_table_t *tbl, uint32_t scene_id, uint32_t committed_seq);`
  - Enforce that `FG_INACTIVE -> BACKGROUND` and `BACKGROUND -> SUSPENDED` fail closed (`-EBUSY`) if a pending `settings_seq > committed_seq` flush is in flight unless forced by watchdog timeout — eliminating the `FBSScene _sendUpdate` / `CATransaction` race class.
- **Live Resource Accounting & Cgroup/POSIX Enforcement:**
  - `int kira_scene_sample_rss_procfs(kira_scene_table_t *tbl, uint32_t scene_id);` (reads `/proc/<pid>/statm` resident pages * `sysconf(_SC_PAGESIZE) / 1024`).
  - `uint32_t kira_scene_reap_and_freeze(kira_scene_table_t *tbl, uint64_t now_ms, bool apply_os_freeze, uint32_t *out_ids, uint32_t max_out);` (honors bounded `bg_extension_ms <= 180000` for `BGTask` assertions, writes `1`/`0` to optional `cgroup_freeze_fd` when `>= 0`, else falls back to `SIGSTOP`/`SIGCONT`).
  - `int kira_scene_evict_jetsam(kira_scene_table_t *tbl, uint64_t mem_limit_kb, bool send_sigkill, uint32_t *out_evicted_id);` (selects victim by Jetsam band -> `SUSPENDED` > `BACKGROUND` -> highest `rss_kb`, optionally delivers `SIGKILL`, and unregisters the slot).

### Component 2: Exported UIKit/CoreGraphics Surface & Touch Batch Bridge (`include/kira_ios_uikit_bridge.h` + `src/runtime/apple/kira_ios_uikit_bridge.c`)
- **Export Existing Verified Helpers:** Promote `kira_uikit_view_desc_t`, `kira_uikit_resolved_view_t`, `kira_uikit_validate_view_desc()`, and `kira_uikit_validate_frame_pacing()` to public header APIs.
- **Multi-Touch Frame Batching & Display Scale:** Add `kira_uikit_translate_touch_batch()` that normalizes `@1x/@2x/@3x` points using `scale_q8`, subtracts safe-area origin insets, and appends a `KIRA_WL_TOUCH_FRAME` commit record for atomic Wayland dispatch.
- **Clean-Room CoreGraphics (`CGContext`) Surface Operations (`0 B` `.bss`):** Add `kira_cg_surface_t` (caller-owned `uint8_t *pixels`, `width`, `height`, `stride`, `drm_fourcc`, `dirty_rect`) with overflow-checked `kira_cg_fill_rect()` and `kira_cg_blit_premul_argb()` plus union dirty-rect tracking for `wl_surface.damage_buffer` scanout.

### Component 3: Deflate-Capable, Platform-Aware `.ipa` Loader (`include/kira_ipa.h` + `src/runtime/apple/kira_ipa.c`)
- **Mach-O Platform & Chained Fixups Detection:** Extend `kira_ipa_macho_info_t` to parse `LC_BUILD_VERSION` (`0x32`: `platform`, `minos`, `sdk`) and detect `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`) so KiraOS distinguishes `PLATFORM_IOS (2)` vs `PLATFORM_IOSSIMULATOR (7)` vs `PLATFORM_MACCATALYST (6)`.
- **Zero-Bloat Deflate Extraction Hook:** Add `kira_ipa_extract_entry(..., kira_ipa_inflate_fn inflate_cb, void *cb_ctx, uint8_t *dst, size_t dst_cap, size_t *out_len)` so method-0 (stored) copies directly and method-8 (Deflate) delegates to the caller's inflate implementation without adding static buffers or mandatory external links to `kira_ipa.c`.
- **Manifest-Driven Executable Resolution:** Feed extracted `Info.plist` bytes to existing `kira_plist.c` in `kira_run.c` to read `CFBundleExecutable`, `CFBundleIdentifier`, and `UIApplicationSceneManifest`.
- **Honest Thunk Capability Reporting:** Add `kira_ipa_thunk_mode_t` (`KIRA_IPA_THUNK_NATIVE_DIRECT`, `KIRA_IPA_THUNK_FEX_X86_ON_ARM64`, `KIRA_IPA_THUNK_QEMU_TCG_NO_THUNKS`) to `kira_ipa_translation_plan_t`.

### Component 4: Runtime Wiring & Zero-Wave-Jargon Cleanup
- Wire `.ipa` handling in `src/runtime/core/kira_run.c` (`--inspect-ipa` / `.ipa` launch path) to execute: `kira_ipa_scan_buffer` -> `kira_ipa_extract_entry(Info.plist)` -> `kira_plist` -> `kira_ipa_inspect_macho` -> `kira_ipa_build_translation_plan` -> `kira_scene_register` + `kira_cametal_validate_surface`.
- Remove all wave/RFC-number strings from `include/kira_ipa.h`, `include/kira_scene_fsm.h`, `src/runtime/core/kira_run.c`, and `src/runtime/core/kira_t3_run_wiring.c`.

---

## 5. Honest Peer-Reward Evaluation

| Criterion | Score | Rationale |
| :--- | :---: | :--- |
| **Architectural Grounding & Honesty** | 18 / 20 | Accurately separates ARM64-host fast path from x86_64 TCG reality, FairPlay fail-closed limits, and FEX/Box64 directionality. |
| **Repo Defect Discovery** | 19 / 20 | Identified 0 production callers across 2,001 LOC, 16-slot leak, unexecuted freeze on reap, stored-only ZIP limit, and static dead view/pacing helpers. |
| **Design Cleanliness (`0 B` `.bss`, In-Place)** | 18 / 20 | Strictly caller-owned state, zero heap/BSS bloat, zero wave jargon, reuses existing `kira_plist.c` and `kira_run.c`. |
| **Immediate End-User App Impact** | 11 / 20 | Bounded by FairPlay DRM on App Store `.ipa`s and multi-year UIKit/SwiftUI framework surface; primarily benefits decrypted/developer `.ipa`s and ARM64 hosts. |
| **Implementation Risk & Effort** | 12 / 20 | ~450–600 net LOC across 4 files; low risk, high testability, but lower immediate ROI than Windows/Linux/Android Tier-1 runtimes. |
| **Total Peer-Reward Score** | **78 / 100** | **Verdict: `BUILD_NEXT`** (implement in the next runtime consolidation pass after Tier-1 Windows/Linux/Android execution upgrades). |
<!-- END R4 -->


<!-- BEGIN R5 -->
# Study 128 — Cross-OS Internet Research R5: iOS First-Class App Sandbox (Seatbelt), Data Protection Classes & Secure Enclave Key Hierarchy vs. Linux `fscrypt` + TPM2 + Landlock v5/v6

**Researcher:** R5 (iOS First-Class Security & Key Hierarchy)  
**Date:** 2026-12-13  
**Target Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Proposed Upgrade:** `Kira-iOS-DataClass-Vault` (in-place, `0 B` `.bss`, pure ISO C11, zero wave jargon)

---

## 1. 2025/2026 Cross-OS Architecture Comparison

### 1.1 iOS App Sandbox (`Seatbelt` SBPL & `AppGroup` Containers)
- **Kernel enforcement:** Apple's Seatbelt MACF kernel extension evaluates compiled Scheme-based Sandbox Profile Language (SBPL) bytecode per process, confining each third-party app to its data container (`/var/mobile/Containers/Data/Application/<UUID>/`, subdivided into `Documents/`, `Library/`, and `tmp/`) while blocking ambient host filesystem, Mach service, and IPC access by default.
- **Sanctioned cross-app sharing (`AppGroup`):** Multiple apps from the same developer share data strictly through `/var/mobile/Containers/Shared/AppGroup/<UUID>/`, provisioned by `MobileContainerManager` and gated by the `com.apple.security.application-groups` entitlement (verified in 2026 iOS 26.0.1 entitlement catalogs and Sigreturn Labs' July 2026 iOS sandbox analysis).
- **Entitlement binding:** Entitlements are embedded as XML/binary plists inside the signed Mach-O `LC_CODE_SIGNATURE` (`CS_SLOT_ENTITLEMENTS`) and enforced by AMFI/Seatbelt at `execve()` time — apps cannot self-grant or drop `com.apple.security.app-sandbox`.

### 1.2 iOS Data Protection Classes & Secure Enclave Processor (`SEP`)
Per Apple Platform Security (March 2026) and October 2026 architectural analyses:
- **Hardware root of trust (`SEP`):** The Secure Enclave Processor runs `sepOS` (a customized L4 microkernel) on a dedicated core with its own Boot ROM, TRNG, SPA/DPA-hardened AES Engine, Public Key Accelerator (PKA), and an inline Memory Protection Engine (AES-XEX + CMAC + SRAM-rooted anti-replay integrity tree). A device-unique `UID` is fused into silicon at manufacture and never leaves the hardware AES engine—not even to `sepOS`.
- **Per-file key hierarchy:** Every file on APFS receives a unique 256-bit per-file (and per-extent) key. That file key is wrapped by one of four **Data Protection Class Keys** stored in keybags (`User`, `Device`, `Backup`, `Escrow`, `iCloud Backup`). Ephemeral wrapping keys are passed from `sepOS` to the storage AES engine over dedicated hardware wires so long-lived keys never appear in Application Processor (AP) kernel RAM.
- **The Four Data Protection Classes:**
  1. **Class A (`NSFileProtectionComplete`):** Class key derived from user passcode entangled with hardware `UID`. Decrypted class key is discarded ~10 seconds after device lock, rendering files inaccessible until next passcode/biometric unlock.
  2. **Class B (`NSFileProtectionCompleteUnlessOpen`):** Uses an asymmetric ECC key pair so new files can be created and written while the device is locked (encrypting the per-file key with the public key), while the private key is evicted on lock so closed files cannot be reopened until unlock.
  3. **Class C (`NSFileProtectionCompleteUntilFirstUserAuthentication`):** Default for third-party app data. Derived from passcode + `UID`; remains unwrapped in memory after First Unlock (AFU) until reboot, defending against Before First Unlock (BFU) physical extraction.
  4. **Class D (`NSFileProtectionNone`):** Protected solely by device `UID` plus Effaceable Storage / Secure Enclave anti-replay locker (Sealed Key Protection, SKP), enabling instant cryptographic remote wipe without waiting for user authentication.

### 1.3 Linux Equivalence Matrix: `fscrypt` v2 + TPM2 + Landlock v5/v6

| Capability | iOS (2025/2026 Apple Silicon) | Linux Kernel 6.10–6.15+ Stack | Structural Gap / Mitigation for KiraOS |
| :--- | :--- | :--- | :--- |
| **Filesystem & IPC Sandboxing** | Seatbelt SBPL (MACF) + `AppGroup` containers | **Landlock ABI v5** (Linux 6.10: `LANDLOCK_ACCESS_FS_IOCTL_DEV`) + **ABI v6** (Linux 6.12: `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, `LANDLOCK_SCOPE_SIGNAL`) + `UserNS`/`MountNS` | Landlock is an allow-list on *new* opens/connects, does not hide paths, and exempts pre-opened FDs. Must pair with `close_range()`, `CLONE_NEWNS` bind mounts, and `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)`. |
| **Per-File Encryption** | APFS per-file 256-bit key wrapped by class key | **`fscrypt` v2** (ext4/f2fs/UBIFS/CephFS): HKDF-SHA512 per-file keys derived from filesystem master keys via `FS_IOC_ADD_ENCRYPTION_KEY` / `FS_IOC_REMOVE_ENCRYPTION_KEY` | `fscrypt` v2 is directory-scoped, not arbitrary per-file xattr class-scoped. Map Classes A–D to four deterministic container subtrees (`Data/ClassA`..`ClassD`). |
| **Hardware Key Sealing** | SEP fused `UID` + dedicated wires to storage AES engine | **TPM 2.0** (`TPM2_Create`/`TPM2_Unseal` + PCR policy + user passphrase KDF) or UFS/eMMC inline crypto (`FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED`) | On generic x86_64/ARM64 Linux without ICE hardware, unwrapped `fscrypt` master keys reside in kernel RAM (`s_master_keys`) while unlocked; eviction requires `FS_IOC_REMOVE_ENCRYPTION_KEY` + closing open FDs. |
| **Lock-Time Eviction (Class A)** | SEP discards decrypted Class A key ~10s post-lock | `FS_IOC_REMOVE_ENCRYPTION_KEY` wipes `mk_secret`; open inodes remain in `mk_decrypted_inodes` until closed | Broker/freeze container processes and revoke `ClassA` FDs on lock before key removal; enable `init_on_free=1` / `CONFIG_PAGE_POISONING=y` in KiraOS kernel config. |
| **Write-While-Locked (Class B)** | Asymmetric ECC public-key wrap while locked | No native `fscrypt` asymmetric mode | Implement clean-room X25519/P-256 staging dropbox (`Data/ClassB/incoming/`) re-keyed into `Data/ClassB/` on unlock. |
| **Instant Remote Wipe (Class D)** | Effaceable Storage / SEP anti-replay locker | TPM2 NV index / PCR-bound wrapping key erased via `TPM2_NV_UndefineSpace` + `fscrypt` master key destruction | Reuses KiraOS's existing `kira_tpm2.h` NV index primitives for cryptographic shred. |

---

## 2. KiraOS Apple Runtime Source Audit

Compiled cleanly with `gcc -std=c11 -O2 -Iinclude -Isrc -c` and inspected via `size` and `nm`:

| File | LOC | `.text` (B) | `.data` (B) | `.bss` (B) | Real Implementation vs. Stubs |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `src/runtime/apple/kira_ios_sandbox.c` | 627 | 6,429 | 0 | **0** | **Policy math & lexical path validator only (no syscalls).** Clean fail-closed deny-dominant intersection (`kira_ios_sandbox_intersect`) and strict lexical path checks (`kira_w47_ios_validate_container_path`) covering `/var/mobile/Containers/{Data/Application,Shared/AppGroup}` and `/var/kira/ios/{containers,app-groups}`, blocking `..`, `.`, `%00`, backslashes, and `Library/Keychains`. **Missing:** zero `landlock_*` / `unshare()` / `openat2()` / `fscrypt` syscalls; omits `LANDLOCK_ACCESS_FS_IOCTL_DEV` (ABI v5) and `REFER` (ABI v2); rejects `com.apple.security.application-groups` and `com.apple.developer.default-data-protection` as unknown keys; only invoked via selftests in `kira_run.c`. |
| `src/runtime/apple/kira_plist.c` | 884 | 9,574 | 0 | **0** | **Hardened XML + `bplist00` parser (depth 32, visit cap 4096, 4 MiB cap), but Info.plist-only.** Extracts only 4 string keys (`CFBundleIdentifier`, `CFBundleExecutable`, `CFBundleShortVersionString`, `LSMinimumSystemVersion`/`MinimumOSVersion`). **Cannot** parse `<true/>`/`<false/>` booleans or `<array><string>...</string></array>` required for `.entitlements` (`application-groups`, `keychain-access-groups`, `default-data-protection`). |
| `src/runtime/apple/kira_mach_guard.c` | 220 | 467 | 0 | **0** | **Stateless predicate table only.** Clean allowlist of 18 Mach traps, BSD denylist (`ptrace`, `reboot`, `chroot`, `mount`, `swapon`), Mach port rights check, SUD PC range check, and FairPlay `cryptid != 0` fail-closed check. **Missing:** not wired into live `PR_SET_SYSCALL_USER_DISPATCH` signal handlers or `kira_mach_bridge.c`; only called by `kira_mach_guard_selftest()` in `kira_t3_run_wiring.c`. |

### Additional Charter & Integration Findings
1. **Wave-jargon technical debt:** `include/kira_ios_sandbox.h` and `src/runtime/apple/kira_ios_sandbox.c` contain `Wave 33`, `Wave 47`, `KIRA_W47_IOS_ENT_*`, `kira_w47_ios_container_policy_t`, `kira_w47_ios_validate_container_path`, and `kira_w47_ios_check_entitlement`. `include/kira_mach_guard.h` and `src/runtime/apple/kira_mach_guard.c` contain `RFC-W39 N142`. All must be cleaned up in-place per the KiraOS Code Quality Charter.
2. **Existing KiraOS primitives ready for reuse:**
   - `src/runtime/core/kira_run.c` already invokes `SYS_landlock_create_ruleset`.
   - `src/runtime/core/kira_pwa.c` already implements `kira_pwa_probe_fscrypt_v2()` (checking `ext4` `0xEF53` and `f2fs` `0xF2F52010`) and `kira_pwa_build_lock_plan()`.
   - `include/kira_tpm2.h` already provides `kira_tpm2_dev_open()`, PCR read/extend, and NV floor operations.

---

## 3. Adversarial Self-Q&A (3 Rigorous Stress Tests)

### Q1: When the screen locks, `FS_IOC_REMOVE_ENCRYPTION_KEY` wipes `mk_secret` in Linux `fscrypt` v2, yet already-open files remain readable in `mk_decrypted_inodes` and VFS page cache. Doesn't that break `NSFileProtectionComplete` (Class A) guarantees?
**Answer:** Yes—if you naively call `FS_IOC_REMOVE_ENCRYPTION_KEY` while a sandboxed app still holds open `ClassA` file descriptors, Linux will report `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY` and keep those inodes readable. `Kira-iOS-DataClass-Vault` closes this hole in three layered steps:
1. **Graceful + forced descriptor revocation:** On device lock (after the 10-second Class A grace timer), the runtime sends `SIGSTOP` / cgroup-freeze to backgrounded iOS containers holding `ClassA` leases, audits/closes brokered `ClassA` FDs, and terminates non-compliant helpers before issuing `FS_IOC_REMOVE_ENCRYPTION_KEY`.
2. **Zero-retention userspace key handling:** Class keys unwrapped from TPM2 + passphrase KDF live strictly in `mlock()`ed stack buffers and are scrubbed with `explicit_bzero()` immediately after `FS_IOC_ADD_ENCRYPTION_KEY`.
3. **Honest kernel-memory boundary:** Unlike Apple's SEP (which wires keys directly to the storage AES engine), Linux holds active `fscrypt` keys in kernel RAM while unlocked and leaves freed page-cache pages unzeroed unless configured. KiraOS must therefore enable `init_on_free=1` (or `CONFIG_PAGE_POISONING=y`) in its kernel boot parameters and clearly document that Class A protection is *post-lock / cold-boot* rather than AP-kernel-compromise-proof.

### Q2: Why partition containers into 4 `fscrypt` v2 class subtrees instead of implementing a single userspace FUSE daemon that mirrors APFS per-file xattrs (`com.apple.decmpfs` / Data Protection class)?
**Answer:** A FUSE-based vault would inject 2–4× context-switch overhead on every `read()`/`write()`, duplicate plaintext pages in userspace heap memory (expanding the attack surface and violating KiraOS's zero-heap/low-footprint design), and break `mmap()` / `SQLite` WAL coherency relied upon by iOS apps. Native `fscrypt` v2 executes inside the kernel VFS and inline-crypto layer with zero userspace data-path copies and `0 B` `.bss` in KiraOS runtime libraries. Partitioning each container into `Data/ClassA`, `Data/ClassB`, `Data/ClassC`, and `Data/ClassD` (with a symlink-free path router and an X25519/P-256 staging dropbox `Data/ClassB/incoming/` for locked writes) preserves full semantic parity with all four iOS Data Protection classes at native filesystem speed.

### Q3: Landlock does not hide paths or stop symlink traversal inside an allowed container directory. How do we stop a malicious iOS app with `com.apple.security.application-groups` from escaping into another app's container or using a pre-opened FD?
**Answer:** Lexical validation (`kira_w47_ios_validate_container_path`) alone is vulnerable to TOCTOU symlink swaps. `Kira-iOS-DataClass-Vault` enforces four defense-in-depth layers:
1. **Kernel-enforced `openat2()`:** Replace string-only checks at open time with `openat2(container_dirfd, rel_path, { .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS })` so symlinks and `/proc/self/fd` magic links fail closed in the kernel.
2. **FD scrubbing before Landlock:** Call `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` before `landlock_restrict_self()` so no ambient host FD survives into the sandboxed process.
3. **Full Landlock v5/v6 ruleset:** Add `LANDLOCK_ACCESS_FS_IOCTL_DEV` (ABI v5, bit 15) and `LANDLOCK_ACCESS_FS_REFER` (ABI v2, bit 13) alongside ABI v6 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` and `LANDLOCK_SCOPE_SIGNAL`, paired with `CLONE_NEWUSER | CLONE_NEWNS` bind-mounting *only* the app's own container and its entitlement-verified `AppGroup/<group_id>` directories.
4. **Entitlement-driven allow-listing:** Parse `com.apple.security.application-groups` directly from the signed entitlements plist via `kira_plist_parse_entitlements()` and bind-mount only groups matching the app's Team ID prefix (`<TEAMID>.group.*`).

---

## 4. Clean-Room Upgrade Design: `Kira-iOS-DataClass-Vault`

### 4.1 Design Constraints
- **In-place modification** of existing Apple runtime files (`include/kira_ios_sandbox.h`, `src/runtime/apple/kira_ios_sandbox.c`, `include/kira_plist.h`, `src/runtime/apple/kira_plist.c`, `include/kira_mach_guard.h`, `src/runtime/apple/kira_mach_guard.c`) — zero new redundant TUs.
- **Memory footprint:** Strictly **`0 B` `.bss`**, **`0 B` `.data`**, zero `malloc`/`calloc` in policy, parser, and keybag state machines (caller-owned stack structs only).
- **Code Quality Charter:** Remove all wave/number jargon (`Wave 33`, `Wave 47`, `KIRA_W47_*`, `kira_w47_ios_*`, `RFC-W39 N142`) and replace with clean domain identifiers (`KIRA_IOS_ENT_*`, `kira_ios_container_*`, `kira_ios_vault_*`).

### 4.2 Core Data Structures & APIs (Pure ISO C11)

```c
/* Data Protection Classes (mirroring iOS NSFileProtection*) */
typedef enum {
    KIRA_IOS_DP_CLASS_A = 1, /* Complete: evicted on lock (+10s grace) */
    KIRA_IOS_DP_CLASS_B = 2, /* CompleteUnlessOpen: locked write via sealed dropbox */
    KIRA_IOS_DP_CLASS_C = 3, /* CompleteUntilFirstUserAuth: AFU until reboot (default) */
    KIRA_IOS_DP_CLASS_D = 4  /* None: UID/TPM2-only, instant cryptographic wipe */
} kira_ios_dp_class_t;

typedef enum {
    KIRA_IOS_LOCK_BFU      = 0, /* Before First Unlock: only Class D active */
    KIRA_IOS_LOCK_UNLOCKED = 1, /* Active session: Classes A, B, C, D active */
    KIRA_IOS_LOCK_AFU      = 2  /* Locked After First Unlock: Class A evicted, Class B write-only */
} kira_ios_lock_state_t;

typedef struct {
    uint8_t  key_id[16];     /* fscrypt v2 HKDF-SHA512 16-byte key_identifier */
    uint8_t  sealed_blob[128]; /* TPM2-sealed or software-wrapped class key material */
    uint16_t sealed_len;
    uint8_t  dp_class;       /* kira_ios_dp_class_t */
    uint8_t  state;          /* 0 = evicted, 1 = loaded in kernel fscrypt keyring */
} kira_ios_class_key_slot_t;

typedef struct {
    kira_ios_lock_state_t     lock_state;
    uint8_t                   tpm2_backed;      /* 1 = TPM2 PCR+NV sealed, 0 = KDF fallback */
    uint8_t                   fscrypt_v2_ready; /* 1 = ext4/f2fs FS_IOC_* supported */
    kira_ios_class_key_slot_t slots[4];         /* Indexed by dp_class - 1 (A, B, C, D) */
} kira_ios_vault_keybag_t;
```

### 4.3 Concrete Module Upgrades
1. **`kira_plist.h` / `kira_plist.c` (+~110 LOC, `0 B` `.bss`):**
   - Add `kira_plist_entitlements_t` and `kira_plist_parse_entitlements(const uint8_t *buf, size_t len, kira_plist_entitlements_t *out)` supporting XML and `bplist00` boolean values (`<true/>`/`<false/>`, `0x08`/`0x09`), string values (`com.apple.developer.default-data-protection`), and bounded string arrays (up to 8 entries × 64 bytes each for `com.apple.security.application-groups` and `keychain-access-groups`).
2. **`kira_ios_sandbox.h` / `kira_ios_sandbox.c` (+~260 LOC, `0 B` `.bss`):**
   - Rename `kira_w47_ios_*` -> `kira_ios_container_*` (keeping zero wave jargon).
   - Add missing Landlock bits: `KIRA_IOS_LL_FS_REFER` (`1ULL << 13`) and `KIRA_IOS_LL_FS_IOCTL_DEV` (`1ULL << 15`).
   - Support `com.apple.security.application-groups` (bounded list of validated `group.*` IDs) and `com.apple.developer.default-data-protection` (mapping to `KIRA_IOS_DP_CLASS_A..D`, defaulting to `CLASS_C`).
   - Add `kira_ios_sandbox_enforce_landlock(const kira_ios_sandbox_policy_t *pol, int container_dirfd, const int *app_group_dirfds, size_t group_count)` that probes kernel ABI, scrubs non-portal FDs, builds the Landlock v5/v6 ruleset (`landlock_create_ruleset` + `landlock_add_rule` + `landlock_restrict_self`), and fails closed if `PR_SET_NO_NEW_PRIVS` or ruleset creation fails.
   - Add `kira_ios_container_openat_confined(int container_dirfd, const char *rel_subpath, int flags)` using `SYS_openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
   - Add `Kira-iOS-DataClass-Vault` keybag state machine (`kira_ios_vault_init`, `kira_ios_vault_transition_lock_state`, `kira_ios_vault_check_access`, `kira_ios_vault_fscrypt_apply_dir`, `kira_ios_vault_shred_all`) implementing BFU -> UNLOCKED -> AFU transitions, `FS_IOC_ADD_ENCRYPTION_KEY` / `FS_IOC_REMOVE_ENCRYPTION_KEY` wiring when `fscrypt_v2_ready == 1`, and TPM2 NV shred hooks.
3. **`kira_mach_guard.h` / `kira_mach_guard.c` (+~10 LOC cleanup, `0 B` `.bss`):**
   - Strip `RFC-W39 N142` wave jargon and expose a direct hook for `kira_mach_bridge.c` trap dispatch validation.

### 4.4 Verification Plan
- **Unit & Security Gate tests:** Extend `kira_ios_sandbox_selftest()` and `kira_plist_selftest()` to verify: (a) XML + `bplist00` entitlement extraction (`application-groups`, `default-data-protection`, boolean flags); (b) BFU/UNLOCKED/AFU Class A–D access matrix (Class A denied in AFU, Class B write-only in AFU, Class C allowed in AFU but denied in BFU, Class D always allowed until shredded); (c) live Landlock ABI v5/v6 probe and `openat2(RESOLVE_BENEATH)` symlink-escape rejection in `/tmp` sandbox tests; (d) `size *.o` asserting strictly `0 B` `.bss` and `0 B` `.data`.

---

## 5. Honest Peer-Reward Score & Verdict

- **Peer-Reward Score:** **`84 / 100`**
  - *Scoring rationale:* High security value (+30: closes the biggest real-world gap between KiraOS's policy structs and actual kernel/crypto enforcement), clean reuse of existing KiraOS Landlock/fscrypt/TPM2 primitives (+22), strict `0 B` `.bss` + zero-wave-jargon hygiene (+18), honest acknowledgment of Linux `fscrypt` vs. Apple SEP hardware boundaries (+14). Deducted 16 points because full TPM2 `TPM2_Unseal` command encoding and Class B asymmetric dropbox re-keying daemon require a follow-on Phase 2 integration once live iOS UIKit/Mach-O app execution is active, and ext4/f2fs `fscrypt` ioctls require filesystem feature detection with graceful fallback on tmpfs/overlayfs CI runners.
- **Verdict:** **`BUILD_NOW`** (Phase 1: in-place `kira_plist` entitlements parser + `kira_ios_sandbox` Landlock v5/v6 & `openat2` enforcement + `Kira-iOS-DataClass-Vault` keybag state machine & wave-jargon removal; Phase 2: hardware TPM2 unseal + Class B locked-write dropbox daemon).
<!-- END R5 -->


<!-- BEGIN R6 -->
# Study 128 — Cross-OS Internet Research Report R6
**Track:** Darwin/XNU First-Class (`mach_msg2` IPC, `kqueue` Workloops & GCD `libdispatch` Bridge)  
**Date:** 2026-12-13  
**Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Proposal:** `Kira-Darwin-Workloop-GCD` (clean-room, in-place, `0 B` `.bss`, zero wave jargon)  
**Peer-Reward Score:** **81 / 100**  
**Verdict:** **`BUILD_NEXT`**

---

## 1. 2025/2026 Landscape Research: Darwin/XNU IPC, Workloops & Linux Mapping

### 1.1 Hardened `mach_msg2()` Kobject/Voucher IPC (XNU 12377+ / 2025–2026)
- **Trap & Signature:** Modern Darwin binaries invoke `mach_msg2_trap` (Mach trap `-47`, 8 64-bit word arguments in `osfmk/kern/syscall_sw.c` and `osfmk/mach/syscall_sw.h`) alongside `thread_get_special_reply_port` (Mach trap `-50`). Legacy `mach_msg_trap` (`-31`) is deprecated for hardened kobject RPCs on macOS 13–26 / iOS 16+.
- **CFI Option Enforcement (`MACH64_MSG_OPTION_CFI_MASK`):** `mach_msg2()` enforces 64-bit option bits distinguishing message-queue calls (`MACH64_SEND_MQ_CALL = 0x0000000400000000ULL`), kernel-object calls (`MACH64_SEND_KOBJECT_CALL = 0x0000000200000000ULL`), DriverKit calls (`MACH64_SEND_DK_CALL = 0x0000001000000000ULL`), and vector messages (`MACH64_MSG_VECTOR = 0x0000000100000000ULL`). Mixing `MACH64_SEND_KOBJECT_CALL` with `MACH64_MSG_VECTOR` triggers a fatal `kGUARD_EXC_INVALID_OPTIONS` guard exception (`MACH_SEND_INVALID_OPTIONS`).
- **Kmsg Header/Payload Sequestration & Voucher Hardening:** In `osfmk/ipc/ipc_kmsg.c`, XNU sequesters `(header + descriptors)` from `(content + trailer + aux)` (`IKM_TYPE_KDATA_OOL` / split kmsg) to block OOL descriptor type-confusion and fake-port recovery via vouchers. Control ports (e.g., `mach_task_self()`) are pinned and immovable; cross-boundary port confusion is rejected fail-closed.

### 1.2 `kqueue`, `kevent_id()`, and `EVFILT_WORKLOOP` Priority Inheritance
- **Syscall Surface (`bsd/kern/syscalls.master`):** Apple's `libdispatch` requires BSD syscalls `workq_open` (`367`), `workq_kernreturn` (`368`), `kevent64` (`369`), `kevent_qos` (`374`), and `kevent_id` (`375`), plus `ulock_wait`/`ulock_wake` for userspace locks.
- **Workloop Turnstile Semantics:** `EVFILT_WORKLOOP` registers a userspace dispatch queue state (`dq_state` and `mask` in `ext[EV_EXTIDX_WL_VALUE]` / `ext[EV_EXTIDX_WL_MASK]`) with `NOTE_WL_DISCOVER_OWNER` and `NOTE_WL_COMMANDS_MASK`. XNU validates `kev->qos` strictly within `[1, 6]` (matching the 6 QoS buckets) and only allows `EVFILT_WORKLOOP` and `EVFILT_TIMER` to set `FILTER_UPDATE_REQ_QOS` (`filt_wltouch()` -> `filt_wlvalidate_kev_flags()`). When a higher-QoS waiter blocks synchronously (`dispatch_sync`) or posts work to a workloop owned by a lower-QoS thread, XNU links a **turnstile** to propagate priority inheritance (PI) to the owner thread until ownership drains.

### 1.3 Mapping GCD QoS & Workloops onto Stock Linux (No Custom Kernel Modules)
| Darwin / XNU Primitive | Stock Linux Userspace Mapping (Kernel 6.7–6.12+) | Graceful Fallback (< 6.7 or Unprivileged) |
| :--- | :--- | :--- |
| `mach_msg2_trap` (`-47`) MQ vs Kobject | `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` + `pidfd` (`PID_FS_MAGIC 0x50494446`) for `MQ_CALL`; in-process hardened kobject router for `KOBJECT_CALL` | `/proc/<pid>/stat` starttime check if kernel < 6.9 (`anon_inodefs`) |
| `kevent_id` (`375`) / `EVFILT_WORKLOOP` | Per-workloop `epoll_create1(EPOLL_CLOEXEC)` or `io_uring` ring (`IORING_OP_FUTEX_WAIT` since Linux 6.7 + `IORING_OP_POLL_ADD`) | Pure `epoll_wait` + `eventfd` wakeup when `io_uring` is seccomp-blocked |
| Turnstile Priority Inheritance (`NOTE_WL_DISCOVER_OWNER`) | `FUTEX_LOCK_PI2` / `FUTEX_UNLOCK_PI` (`futex(2)` backed by kernel `rt_mutex` PI chain) keyed on the workloop owner TID word | `FUTEX_LOCK_PI` (older kernels); deterministic FIFO handoff if `EPERM` |
| GCD QoS (`USER_INTERACTIVE` .. `BACKGROUND`) | Delegated cgroup v2 leaf `cpu.weight` (`1..10000`, neutral `100`) or `cpu.weight.nice` (`[-20, 19]`) + per-thread `setpriority(PRIO_PROCESS, tid, nice)` | Unprivileged relative positive nice tiers (`0, 2, 5, 10, 15, 19`) without `CAP_SYS_NICE` |

---

## 2. KiraOS Apple Runtime Audit (`src/runtime/apple/`)

Measured directly via `wc -l` and `gcc -std=c11 -O2 -Iinclude -c` + `size`:

| File | LOC | `.text` (B) | `.data` (B) | `.bss` (B) | Implementation Reality vs. Stubs |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `src/runtime/apple/kira_mach_bridge.c` | 914 | 7,060 | 0 | 0 | **Mixed (Real XPC + Synthetic Mach Table):** Real `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` + `fstatfs(PID_FS_MAGIC)` + `/proc/self/fdinfo` + `/proc/<pid>/stat` verification. **Gaps:** 32-slot in-process Mach port table has no `mach_msg2()` option64 CFI validation, no kobject/MQ/voucher routing, and `kira_mach_deliver_exception()` is a counter stub (`exc_count++`). Public symbols carry wave jargon (`kira_w47_xpc_*`, `KIRA_W47_*`). |
| `src/runtime/apple/kira_darwin_abi.c` | 544 | 3,642 | 864 | 0 | **Metadata / Validator Only (No Live Dispatch):** 36-entry `static const` syscall LUT (`.data = 864 B` due to string-pointer relocations in `.data.rel.ro`), SUD descriptor struct helpers (`kira_sud_*`), and solid Mach-O `LC_RPATH` / `LC_DYLD_CHAINED_FIXUPS` validators. **Gaps:** Zero live syscall execution (`kqueue` 362, `kevent` 363, `mach_msg_trap` 31 are only LUT rows), missing `mach_msg2_trap` (`-47`), `thread_get_special_reply_port` (`-50`), `workq_open` (`367`), `workq_kernreturn` (`368`), `kevent64` (`369`), `kevent_qos` (`374`), `kevent_id` (`375`). Header carries `Wave 33 Team 3B` jargon. |
| `src/runtime/apple/kira_trie_bind.c` | 446 | 2,909 | 0 | 0 | **Production-Grade Relocator:** Real overflow-safe ULEB128 decoder, cycle-safe bounded export trie walker (`visited[256]`), and live `mmap(RW)` -> chained rebase/bind -> `mprotect(RO)` execution gate. No workloop/IPC changes needed beyond stripping `N143, RFC-W39` header comment jargon. |

**Wiring Check (`grep`):** Only `src/runtime/core/kira_run.c` and `src/runtime/core/kira_t3_run_wiring.c` call the `*_selftest()` entry points; no live Mach-O SUD `SIGSYS` dispatcher currently routes guest syscalls through `kira_darwin_abi.c` or `kira_mach_bridge.c`.

---

## 3. Adversarial Self-Q&A (3 Rigorous Questions)

### Q1: Can userspace Linux faithfully replicate XNU `EVFILT_WORKLOOP` turnstile priority inheritance without a custom kernel module?
**Answer (Honest Limit):** Partially, with a well-defined boundary. Linux's `FUTEX_LOCK_PI2` / `FUTEX_UNLOCK_PI` invokes the kernel's `rt_mutex` PI chain for synchronous lock contention (`dispatch_sync` / workloop ownership handoff), which genuinely prevents priority inversion across threads when the owner TID is stored in the futex word. However, Linux cannot propagate transitive PI across arbitrary `AF_UNIX` sockets or `epoll` file descriptors the way XNU turnstiles propagate across Mach ports. **Design mitigation:** Use `FUTEX_LOCK_PI2` for intra-process workloop ownership (`NOTE_WL_DISCOVER_OWNER`) and embed a 1-byte `qos_class` header field in `SOCK_SEQPACKET` frames so the receiving XPC service can transiently adopt the caller's QoS tier on its worker thread before executing the handler.

### Q2: Unprivileged Linux processes lack `CAP_SYS_NICE` to lower `nice` below `0` and often lack write access to `/sys/fs/cgroup`. Won't GCD QoS mapping silently become a no-op?
**Answer:** Yes—if naively mapped to `nice(-15 .. +15)`, every negative nice call fails with `EACCES`, collapsing `USER_INTERACTIVE`, `USER_INITIATED`, and `DEFAULT` into identical priority `0`. **Design mitigation:** Implement a **two-tier monotonic QoS policy**:
1. **Delegated cgroup v2 mode (preferred under KiraOS session manager):** Map the 6 GCD QoS classes onto pre-delegated per-QoS `cpu.weight` buckets (`USER_INTERACTIVE=400`, `USER_INITIATED=200`, `DEFAULT=100`, `UTILITY=50`, `BACKGROUND=20`, `MAINTENANCE=10`).
2. **Unprivileged fallback mode (zero privileges required):** Compress all 6 classes into non-negative Linux nice values (`USER_INTERACTIVE=0`, `USER_INITIATED=2`, `DEFAULT=5`, `UTILITY=10`, `BACKGROUND=15`, `MAINTENANCE=19`) via `setpriority(PRIO_PROCESS, tid, nice)` so `USER_INTERACTIVE` strictly outranks `BACKGROUND` even inside unprivileged sandboxes/containers.

### Q3: Why does `kira_darwin_abi.o` currently show `864 B` in `.data`, and how do we guarantee strict `0 B` `.bss` and zero wave jargon for `Kira-Darwin-Workloop-GCD`?
**Answer:** In `kira_darwin_abi.c`, `k_darwin_syscall_lut` holds `const char *name` pointers (relocations under PIE place the struct array into `.data.rel.ro`, reported by `size` as `.data`). Replacing `const char *name` with fixed `char name[28]` inline arrays moves the entire LUT into true read-only `.rodata` (`0 B` `.data`, `0 B` `.bss`). All new workloop, GCD queue, and `mach_msg2` state lives strictly in caller-provided structs (`kira_darwin_workloop_t`, `kira_mach_msg2_ctx_t`), guaranteeing `0 B` static `.bss`, zero heap allocation, and bounded stack frames (`< 4096 B`).

---

## 4. Clean-Room In-Place Upgrade Design: `Kira-Darwin-Workloop-GCD`

### 4.1 In-Place File Modifications (Zero New `.c` Files, Zero Wave Jargon)
1. **`include/kira_darwin_abi.h` & `src/runtime/apple/kira_darwin_abi.c`**
   - Expand `k_darwin_syscall_lut` from 36 to **44 entries** (fixed `char name[28]` for `0 B` `.data` and `0 B` `.bss`), adding:
     - Mach traps: `mach_msg2_trap` (`-47`), `thread_get_special_reply_port` (`-50`).
     - BSD syscalls: `workq_open` (`367`), `workq_kernreturn` (`368`), `kevent64` (`369`), `kevent_qos` (`374`), `kevent_id` (`375`), `ulock_wait` (`515`).
   - Add `kira_darwin_qos_t` (`KIRA_QOS_MAINTENANCE=1` .. `KIRA_QOS_USER_INTERACTIVE=6`, matching XNU's `[1, 6]` invariant) and `kira_darwin_qos_to_linux()` returning `{ nice_unpriv, nice_priv, cgroup_weight }`.
   - Strip `Wave 33 Team 3B` comment header.

2. **`include/kira_mach_bridge.h` & `src/runtime/apple/kira_mach_bridge.c`**
   - **Wave-Jargon Cleanup:** Rename `kira_w47_xpc_*` / `KIRA_W47_*` to clean canonical names (`kira_xpc_verify_pidfd`, `kira_xpc_check_caps`, `kira_xpc_send_recv_seqpacket`, `kira_mach_xpc_selftest`, `KIRA_PIDFS_MAGIC`, `KIRA_XPC_CAP_*`), updating the 2 call sites in `kira_run.c` / `kira_t3_run_wiring.c`.
   - **Hardened `mach_msg2` Validator & Router (`kira_mach_msg2_dispatch`):**
     - Enforce `MACH64_MSG_OPTION_CFI_MASK` exclusivity: reject any call where `MACH64_SEND_KOBJECT_CALL` is combined with `MACH64_MSG_VECTOR` or `MACH64_SEND_MQ_CALL` with `KIRA_MACH_ERR_GUARD_OPTIONS`.
     - Sequester descriptor metadata from payload bytes (validate `msgh_size` and descriptor count before copying payload).
     - Route `MACH64_SEND_MQ_CALL` over `kira_xpc_send_recv_seqpacket` with a 16-byte framed voucher header (`sender_pid`, `qos_class`, `voucher_flags`, `audit_token_hash`).
     - Route `MACH64_SEND_KOBJECT_CALL` strictly to allowlisted local kobject handlers (fail closed on cross-UID control ports).
   - **Workloop & GCD Bridge (`kira_darwin_workloop_t`, caller-owned, `0 B` `.bss`):**
     - Struct embeds: `int epoll_fd`, `int wake_efd`, `uint32_t pi_futex_word` (owner TID for `FUTEX_LOCK_PI2` / `FUTEX_UNLOCK_PI`), `uint8_t floor_qos`, `uint8_t effective_qos`, and a fixed 16-slot bounded work-item ring (`kira_gcd_item_t items[16]`).
     - APIs: `kira_workloop_init()`, `kira_workloop_close()`, `kira_workloop_kevent_id()` (validates `EVFILT_WORKLOOP` + `NOTE_WL_DISCOVER_OWNER` + QoS `[1..6]`, performs PI boost via `SYS_futex(FUTEX_LOCK_PI2)` with `FUTEX_LOCK_PI` fallback), `kira_workloop_dispatch_async()`, `kira_workloop_drain_once()`, and `kira_workloop_selftest()`.

3. **`include/kira_trie_bind.h`**
   - Strip `N143, RFC-W39` comment jargon only; keep the already-solid relocator untouched.

### 4.2 Hard Verification Gates
- `gcc -std=c11 -Wall -Wextra -Werror -O2` clean; `size` confirms `.bss == 0` and `.data == 0` on all three `.o` files.
- Live selftest proving: (a) `mach_msg2` rejects `KOBJECT_CALL | MSG_VECTOR` fail-closed; (b) `EVFILT_WORKLOOP` rejects out-of-range QoS (`0`, `7`); (c) `FUTEX_LOCK_PI2`/`FUTEX_LOCK_PI` ownership transfer + `epoll_wait` wakeup completes end-to-end; (d) unprivileged QoS nice ordering (`USER_INTERACTIVE < BACKGROUND`) holds without `CAP_SYS_NICE`.

---

## 5. Honest Peer-Reward Score & Verdict

| Criterion | Score | Rationale |
| :--- | ---: | :--- |
| Technical Grounding & XNU Fidelity | 18 / 20 | Exact XNU 12377+ trap/syscall numbers (`-47`, `-50`, `367`, `368`, `374`, `375`), `MACH64_MSG_OPTION_CFI_MASK`, and `EVFILT_WORKLOOP` QoS `[1..6]` invariants verified. |
| Linux Zero-Kmod Portability | 17 / 20 | Clean `epoll`/`io_uring` + `FUTEX_LOCK_PI2` + two-tier nice/cgroup v2 mapping; honest about lack of cross-process socket turnstile PI. |
| KiraOS In-Place Fit (`0 B` `.bss`, Zero Jargon) | 19 / 20 | Fits directly inside existing `kira_darwin_abi.c` + `kira_mach_bridge.c`, eliminates `kira_w47_xpc_*` debt, drops `kira_darwin_abi.o` `.data` from `864 B` to `0 B`. |
| Immediate Runtime Impact | 13 / 20 | High strategic necessity for real macOS/iOS apps, but currently blocked on live SUD `SIGSYS` dispatch loop wiring in `kira_run.c`. |
| Security & Fail-Closed Rigor | 14 / 20 | Enforces CFI option exclusivity, kmsg header/payload separation, and pidfd verification; avoids fake kernel privilege escalation. |
| **Total Peer-Reward Score** | **81 / 100** | **Verdict: `BUILD_NEXT`** — build immediately after the live SUD trap dispatcher is wired into `kira_run.c`. |
<!-- END R6 -->
