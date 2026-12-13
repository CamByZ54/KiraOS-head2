# Study 83 — Wave 33: macOS & iOS First-Class Runtime, Metal-to-Vulkan, `.app`/`.dmg`/`.ipa` & Shell UX (25 Q&As)

> **Date:** 2026-12-11 | **Target:** KiraOS `v0.1.0-alpha` | **Constraint:** Strictly 6 pure-C11 binaries `<= 4.000 MiB` (current `1.381 MiB` / `1,448,008 B`; headroom `2.619 MiB`), zero 7th daemon, zero external libraries in `kira-ai`, strict clean-room C11.

---

## 1. Executive Summary & Binary Budget Impact

| Wave 33 Pillar | Target Binary | New / Extended Modules | Est. `.text`+`.rodata` | Static `.bss` |
| :--- | :--- | :--- | ---: | ---: |
| **1A. macOS Mach-O, `dyld4` & Darling-Style SUD Syscall Layer** | `kira-run` | `src/kira_macho.c`, `src/kira_darwin_abi.c` | `+23.5 KiB` | `0 B` |
| **1B. macOS `.app` / `.dmg` / Plist / Gatekeeper Policy** | `kira-run` | `src/kira_plist.c`, `src/kira_mac_bundle.c` | `+16.0 KiB` | `0 B` |
| **1C. Metal-to-Vulkan (`KIRA_SHADER_API_METAL_VK`)** | `kira-run` | `src/kira_metal_vk.c`, `src/kira_shader.c`, `src/kira_shader_spirv.c` | `+32.0 KiB` | `12.0 KiB` |
| **1D. iOS `.ipa`, ARM64 Mach-O, App Sandbox & UIKit Bridge** | `kira-run` + `kira-compositor` | `src/kira_ipa.c`, `src/kira_ios_sandbox.c`, `src/kira_ios_uikit_bridge.c` | `+24.0 KiB` | `1.5 KiB` |
| **1E. macOS + iOS Shell UX & 3 Visual QA Bug Fixes** | `kira-compositor` + `shell/` | `src/kira_sdf_gfx.c`, `src/kira_compositor.c`, `shell/public/js/` | `+8.0 KiB` | `< 2.0 KiB` |
| **Total Wave 33 Delta** | **6 Existing Binaries** | **Zero 7th daemon** | **`~103.5 KiB`** | **`~15.5 KiB`** |

Projected post-Wave 33 6-binary total: **`~1.48 MiB`** (`~37%` of the `4.000 MiB` cap, leaving **`~2.52 MiB`** headroom).

---

## 2. Verified Current Gaps & Exact Visual QA Root Causes

1. **Mach-O & Darwin ABI (`src/kira_macho.c`, `src/kira_run.c`):** `LC_RPATH` is declared (`include/kira_macho.h:121`) but never parsed; `LC_DYLD_INFO_ONLY`, `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_EXPORTS_TRIE`, `LC_BUILD_VERSION`, and `LC_ENCRYPTION_INFO_64` are absent; `LC_CODE_SIGNATURE` records offset/size only without `CS_SuperBlob`/`CodeDirectory`/CDHash parsing; `src/kira_run.c:3797` places `kira_macho_image_t` (~84 KiB) on the stack.
2. **macOS `.app` & `.dmg` (`src/kira_run.c:5847`, `src/kira_uad.c`):** `cmd_inspect_bundle()` rejects directories (`!S_ISREG`), blocking `.app/` bundles; `.dmg` checks only 4-byte `"koly"` magic without UDIF `blkx`/`mish` or HFS+/APFS probing; `trusted_sig` is hardcoded `false`.
3. **Metal-to-Vulkan (`src/kira_shader.c`):** `KIRA_SHADER_API_METAL_VK` is enum-only; no `.metallib` (`MTLB`) demuxer, no AIR->SPIR-V transcoder, `kira_shader_key_t` omits `api_origin`/`capsule_id` in live LRU `keys_equal()`, and `kira_spv_parse_bytes()` caps at 4,096 words on stack.
4. **iOS `.ipa` & ARM64 (`src/kira_uad.c:121-163`, `src/kira_run.c:625-646`):** Shallow 4 KiB `"Payload/"` scan misses valid IPAs and is spoofable; `detect_format()` routes all ZIPs only to `kira_apk_inspect()`; `KIRA_MACHO_MAX_DYLIBS=32` misses frameworks on real iOS apps; zero iOS sandbox or UIKit-to-Wayland bridge.
5. **3 Verified `kiraos_desktop.png` Visual QA Bugs:**
   - **SDF Kerning Jitter (`Gam es`, `W indow s`, `Im m utable Store`):** `src/kira_sdf_gfx.c:679-686, 867-895` — uncompensated per-glyph left sidebearing (`min_col` 0–2) + mismatched hardcoded `g_ksdf_font_adv` (`9` for `m/w`, `4` for `I`). Fix: derive tight `lsb = min_col` and `adv = (max_col - min_col + 1) + 1` once in `ksdf_init()`.
   - **`KiraTerminal` Overlap & Clipping `Hardware GPU Ready`:** `src/kira_compositor.c:469, 530, 583` — hardcoded overlapping coordinates (`Universal Hub` `x=[40,614)`, `KiraTerminal` `x=[312,712)`, `GPU Widget` `x=[638,984)`). Fix: deterministic `kcomp_layout_t` responsive disjoint grid solver shared by render & evdev hit-testing.
   - **Cryptic `GG:BST` Topbar Badge:** `src/kira_compositor.c:631-643` — prints raw debug shorthand in the Menu Bar. Fix: remove from Menu Bar and expose human-readable `Contrast: Auto AA / High AAA` in Control Center.

---

## 3. Technical Q&A Bank (25 Verified Q&As)

### Part A: macOS Mach-O, `dyld4` & Darling-Style Syscall Translation
1. **Q1: Why does KiraOS use Linux `PR_SET_SYSCALL_USER_DISPATCH` (SUD) instead of a Darling-style LKM (`darling-mach`) or `ptrace`?**
   **A:** Out-of-tree LKMs violate KiraOS's zero-LKM and 6-binary userspace invariants and break across Linux 6.12+ updates; `ptrace` adds ~5–15 µs context-switch overhead per syscall and conflicts with `PR_SET_DUMPABLE=0`. Linux SUD traps `SYSCALL` instructions strictly from the guest Mach-O `__TEXT` VMA range into an in-process `SIGSYS` handler while letting KiraOS's C11 shim outside that range execute real Linux syscalls natively under existing Landlock + Seccomp-BPF confinement.
2. **Q2: How do `LC_DYLD_CHAINED_FIXUPS` and `LC_DYLD_EXPORTS_TRIE` differ from `LC_DYLD_INFO_ONLY`, and how does `kira-run` stay safe?**
   **A:** Modern macOS 12+ (`dyld4`) embeds chained 64-bit rebase/bind descriptors inside `__DATA`/`__DATA_CONST` indexed per page by `dyld_chained_starts_in_segment`. `kira_macho_apply_chained_fixups()` enforces `fixups_version == 0`, overflow-checked `range_ok()`, `imports_count <= 65536`, writable non-exec segment bounds, and a `page_size / 4` step cap to prevent cyclic DoS.
3. **Q3: How is `@rpath` / `@executable_path` / `@loader_path` resolution hardened against dylib hijacking?**
   **A:** `kira_macho_resolve_rpath()` normalizes paths lexically, rejects `..`/NUL/control bytes, opens dylibs via `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` inside the pinned bundle or `/var/lib/kira/darwin/rootfs`, and ignores `DYLD_INSERT_LIBRARIES` / `DYLD_LIBRARY_PATH` whenever `CS_RUNTIME` or `KIRA_PROFILE_STRICT` is active.
4. **Q4: How do Darwin BSD syscall numbers, `errno`, `open()`/`mmap()` flags, and Mach traps translate with 0 B static BSS?**
   **A:** Darwin encodes syscall classes in bits `[31:24]` (`0x02000000` BSD, `0x01000000` Mach, `0x03000000` MDep) and diverges on `O_CREAT`/`O_TRUNC`/`O_NONBLOCK`/`O_CLOEXEC`/`MAP_ANON` and `errno` (`EAGAIN` 35 vs 11, `ENOSYS` 78 vs 38). KiraOS uses immutable `.rodata` tables (36-entry syscall LUT + 134 B errno LUT) and a 64 B stack `kira_darwin_ctx_t` (`0 B` static BSS), while strictly blocking `PROT_WRITE|PROT_EXEC`.
5. **Q5: How does `LC_CODE_SIGNATURE` SuperBlob parsing gate Capsule vs. MicroVM isolation in `kira_uad_build_envelope()`?**
   **A:** Because `codesign -s -` sets `CS_ADHOC (0x0002)` with no trust chain, `kira_macho_parse_codesig()` parses `CSMAGIC_EMBEDDED_SIGNATURE` (`0xFADE0CC0`) and `CSMAGIC_CODEDIRECTORY` (`0xFADE0C02`), computes SHA-256 CDHash via `src/kira_crypto.c`, and sets `trusted_sig = true` only when `!is_adhoc`, CDHash is verified, and `!has_wx_segment`; ad-hoc/unsigned binaries fail closed to `KIRA_TIER_MICROVM_DISPOSABLE`.

### Part B: macOS `.app` Bundles, `.dmg` Containers & Gatekeeper Policy
6. **Q6: How does Wave 33 fix `.app` directory inspection and prevent symlink-escape TOCTOU attacks?**
   **A:** Replace the `S_ISREG` rejection in `src/kira_run.c:5847` with `open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and walk `Contents/Info.plist`, `Contents/MacOS/<CFBundleExecutable>`, and `Contents/_CodeSignature/CodeResources` strictly via `openat(..., O_NOFOLLOW)`. Any `/` or `..` in `CFBundleExecutable` or symlink escape triggers `KIRA_GK_DENY_TAMPERED`.
7. **Q7: How does `kira_plist.c` parse both XML and `bplist00` without `libxml2`/`libplist` or heap DoS?**
   **A:** XML uses a bounded depth-16 state machine rejecting `<!ENTITY` (XXE immunity); `bplist00` validates the 32-byte trailer (`num_objects <= 4096`) and uses a 512-byte stack visited bitset (`4096` bits) to reject cyclic offset-table graphs in $O(1)$ with `0 B` heap and `0 B` static BSS.
8. **Q8: Why shouldn't arbitrary `.dmg` files be mounted directly by host Linux kernel filesystem drivers?**
   **A:** Kernel HFS+/APFS drivers carry high untrusted-image attack surface and lack native UDIF `blkx` decompression (`zlib`/`bzip2`/`lzfse`/`lzma`). `kira_mac_dmg_inspect_fd()` validates the 512 B `koly` trailer, rejects `"encrcdsa"` encrypted images fail-closed, decodes `mish` chunk tables, and routes compressed/APFS DMGs to a disposable BlastDoor/MicroVM extractor into `kira_txpkg` CAS.
9. **Q9: How do macOS entitlements map onto KiraOS Landlock, Seccomp, MDWE, and `kira_uad`?**
   **A:** Entitlements feed `cap_manifest` into monotonic attenuation `cap_effective = cap_profile & KIRA_UAD_CAP_CEIL_MACOS & cap_manifest & cap_user_grant`: `network.server` is stripped by the ceiling, `files.user-selected.*` routes through `KiraPortalFD`, and `cs.allow-jit` cannot relax host `PR_SET_MDWE` unless non-adhoc CMS + `CodeResources` seal both pass.
10. **Q10: How does KiraOS enforce Gatekeeper-equivalent policy offline without a 7th daemon?**
    **A:** Inline inside `kira-run`, combining `CodeDirectory` flags/CDHash, `CodeResources` SHA-256 verification, `user.kira.quarantine`/`com.apple.quarantine` xattrs, and `KiraTrainGuard` denylist checks. Tampered bundles fail closed (`KIRA_GK_DENY_TAMPERED`); ad-hoc/quarantined/unsandboxed bundles run in `KIRA_TIER_MICROVM_DISPOSABLE`.

### Part C: Metal-to-Vulkan (`KIRA_SHADER_API_METAL_VK`)
11. **Q11: Why decode `.metallib`/AIR bitcode with a streaming C11 parser instead of linking LLVM or `spirv-cross`?**
    **A:** Linking LLVM would add `>50 MiB`, blowing past the `4.000 MiB` 6-binary cap. A clean-room streaming LLVM bitstream cursor targeting the AIR subset (`TYPE_BLOCK`, `FUNCTION_BLOCK`, `!air.*` metadata) fits in `~16 KiB` `.text` inside `kira-run` and emits verified SPIR-V 1.5.
12. **Q12: How does `KIRA_SHADER_API_METAL_VK` prevent cross-API and cross-capsule shader cache poisoning?**
    **A:** L1 caches driver-independent SPIR-V keyed by `SHA-256("KIRA-MTL-AIRv1" || air_sha256 || spec_flags)`; L2 binds Wave 32 N100's `kira_shader_compute_vault_key()` (domain-separating `capsule_id`, `api_origin`, `vendor_id`, `driver_ver`, `spirv_hash`, `pipeline_hash`) directly into `kira_shader_cache_t` (`KSHD`) and `kira_vulkan_pipeline.c` (`KVPC`).
13. **Q13: How do Metal flat slots and `MTLArgumentBuffer` heaps map onto Vulkan descriptors?**
    **A:** Inverse MoltenVK/DXMT layout: Set 0 (`[[buffer(0..30)]]`), Set 1 (`[[texture(0..127)]]`), Set 2 (`[[sampler(0..15)]]`), push constants for `set*Bytes` (`<=128 B`), and Set 3 (`MTLArgumentBuffer`) routed through `kira_vk_desc.c`'s generational `(gen << 16) | idx` bindless table for O(1) ABA safety.
14. **Q14: How do `MTLCommandBuffer` encoders and `MTLEvent` map onto KiraOS's Vulkan sync stack?**
    **A:** Render/Compute/Blit encoders append passes to `kira_vk_sync2.c`'s `kira_vksync_graph_t` for Kahn topological sorting and coalesced `VK_PIPELINE_STAGE_2`/`VK_ACCESS_2` barriers, while `MTLEvent`/`MTLSharedEvent` map 1:1 to monotonic 64-bit `kira_vksync` timeline semaphores.
15. **Q15: What happens on headless CI hosts or software-only `llvmpipe` machines?**
    **A:** `kira_shader_icd_policy_check()` fails closed (`-EPERM`) on `MESA_LVPIPE` when `!allow_software_fallback`; when permitted, `MTLDevice` clamps to `GPUFamily1` (16 KiB threadgroup memory, VRAM `<= max_vram_mb`). On zero-ICD hosts, `KIRA_MTL_BACKEND_HEADLESS_DRYRUN` allows offline AIR->SPIR-V validation and L1 cache warming, returning `-ENODEV` only on GPU submit.

### Part D: iOS `.ipa`, ARM64 Mach-O, App Sandbox & UIKit-to-Wayland Bridge
16. **Q16: Why does `kira_uad.c`'s 4 KiB `"Payload/"` scan fail on real `.ipa` files, and how does Wave 33 fix it?**
    **A:** `iTunesMetadata.plist` or `META-INF/` can push `Payload/` past 4 KiB, and arbitrary ZIPs can spoof `"Payload/"`. Wave 33 reuses `kira_zip.h` Central Directory (`EOCD`/`CDFH`) verification with Zip-Slip and overlapping-LFH bomb rejection on a pinned `pread()` FD.
17. **Q17: How does `kira_macho.c` separate iOS ARM64 binaries from macOS ARM64 and FairPlay-encrypted App Store IPAs?**
    **A:** Decode `LC_BUILD_VERSION` (`0x32`, requiring `PLATFORM_IOS=2` or `PLATFORM_IOSSIMULATOR=7`), `LC_VERSION_MIN_IPHONEOS` (`0x25`), and `LC_ENCRYPTION_INFO_64` (`0x2C`). Any slice with `cryptid != 0` sets `is_encrypted_fairplay = true` and fails closed (`-EACCES`) before execution.
18. **Q18: How are `embedded.mobileprovision` and Mach-O `LC_CODE_SIGNATURE` entitlements reconciled?**
    **A:** Strict bitwise intersection: `provision_ent & codesig_ent & KIRA_UAD_CAP_CEIL_IOS & cap_user_grant`. Expired profiles or `get-task-allow == true` automatically escalate to `KIRA_TIER_MICROVM_DISPOSABLE`.
19. **Q19: How does `kira_ios_sandbox.c` map Darwin App Sandbox onto Linux without FUSE or a 7th daemon?**
    **A:** Unprivileged `CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWIPC` mounts `Payload/<App>.app` `MS_RDONLY|MS_NOSUID|MS_NODEV` and `Documents/Library/tmp` `MS_NOEXEC|MS_NOSUID|MS_NODEV` under Landlock-V6 + Seccomp-BPF + `KiraJobRing` kill-on-close leases; `UIDocumentPicker`/`PHPicker` uses `KiraPortalFD` (`openat2(RESOLVE_BENEATH)` + `SCM_RIGHTS`).
20. **Q20: How does `kira_ios_uikit_bridge.c` handle `CAMetalLayer` frame pacing and ARM64-on-x86_64 translation under `PR_SET_MDWE`?**
    **A:** Inside `kira-compositor`, `dma-buf` FDs arrive over `SOCK_SEQPACKET` + `SCM_RIGHTS` and pace via `wp_fifo_v1`, while `wl_touch` Q24.8 + `wp_fractional_scale_v1` map to 10-contact `UITouch` events. On `x86_64`, `FEXInterpreter`/`qemu-aarch64-static` is pinned via `O_NOFOLLOW` + `fexecve()` after arming Landlock/Seccomp, keeping `data_rw_dir` `MS_NOEXEC`.

### Part E: macOS + iOS Shell UX & Compositor Visual Fixes
21. **Q21: Why did `kira_sdf_gfx.c` render `Gam es`, `W indow s`, and `Im m utable`, and how is it fixed cleanly?**
    **A:** Varying `min_col` bit-offsets in `g_ksdf_font8x12` were blitted without subtracting left sidebearing alongside mismatched hardcoded advances. Computing `lsb = min_col` and `adv = (max_col - min_col + 1) + 1` once in `ksdf_init()` fixes all kerning jitter in `<30` lines of freestanding C11.
22. **Q22: How does Wave 33 prevent `KiraTerminal` from ever overlapping `Universal Hub` or `Hardware GPU Ready`?**
    **A:** Replace hardcoded coordinates in `src/kira_compositor.c` with a single `kcomp_layout_t` workspace solver derived from `(W, H)`, `KCOMP_TOPBAR_H`, and `KCOMP_DOCK_H`, consumed identically by both rendering and `kcomp_process_evdev()` hit-testing.
23. **Q23: Why remove `GG:BST` from the Menu Bar while preserving WCAG 2.2 AA/AAA GlassGuard observability?**
    **A:** `GG:BST` was internal debug shorthand in consumer chrome; Wave 33 moves it to a human-readable `Contrast: Auto AA / High AAA` Control Center tile while keeping `kira_gg_evaluate_region()` active and observable via `--selftest-t2` and `/api/compositor/glass-guard`.
24. **Q24: How are macOS Dock magnification and iOS Dynamic Island built within the `4.000 MiB` pure-C11 cap?**
    **A:** Wire the existing integer Q16.16 `kira_dock.h` parabolic magnification engine and consolidate `kira_ptt_mic_pill_t` + `kira_notify_center_t` into a centered `210×26 px` Dynamic Island obsidian glass pill (`< 8 KiB` delta, zero 7th daemon).
25. **Q25: How does the SpringBoard Universal App Hub unify all 6 OS ecosystems?**
    **A:** Both `kira-compositor` and `shell/public/js/app_hub.js` display **macOS, iOS, Windows, Android, Linux, and PWA** tiles side-by-side in a squircle grid with ecosystem badges and filter pills, dispatching through `kira-run` under uniform Landlock/Seccomp/MicroVM isolation.
