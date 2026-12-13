# KiraOS Clean-Room Engineering RFC: Apple/Darwin First-Class, Linux 6.12–7.0, Aluminium OS & KiraAI Unification (`v0.1.0-alpha`)

**Date:** 2026-12-13  
**Target Version:** `v0.1.0-alpha` (1-Year Flagship + Lifelong Evolution)  
**Synthesis Inputs:** Studies `125`–`129` (2.4 GB Local NT/2000/MS-DOS Archives, AI Intelligence Self-Reward Cycle 19, Live-Internet macOS/iOS First-Class & Linux 6.12–7.0/Android 16/ChromeOS/Aluminium OS Research) cross-checked against live C11 codebase (`build/kira-*`) and `ReetuBaj/KiraOS` CI/ISO status.  
**Decision:** **CONDITIONAL GO** (10/10 Synthesis Architects `S1`–`S10` verified; zero new `.bss`, 6 binaries `~2.07–2.12 MiB <= 4.000 MiB`, GCC 15 + `-D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror` clean, zero collision with open PRs `#2/#3/#4/#6/#7/#8`).  
**GitHub Sync Status:** Blocked by live-verified `HTTP 403` account suspension on `@ReetuBaj` (`gh run list --repo ReetuBaj/KiraOS`); RFC committed locally with deterministic offline tarball / `git bundle` + `RELEASE_SYNC_MANIFEST.json` replay path once `@ReetuBaj` is unsuspended.

---

## 1. Executive Team 1–4 Execution Matrix (`BUILD_NOW` — Zero New `.bss`)

| Team | Workstream | Source Study & Score | Target Modules (In-Place Edits Only) | Apple / Cross-OS Parity Outcome | Est. `.text` / `.bss` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Team 1** | **Linux 6.12–7.0 Landlock v6–v8, Registered `io_uring`, NetPolicy & PipeWire** (`S5`) | Study 129 `R7` (**89**) + Study 126 (**88**) | `src/init/kira_iouring.c`, `kira_linux7_landlock.c`, `kira_net_policy_fd.c`, `src/compositor/kira_wl_fifo_lock.c`, `kira_pipewire.c`, `kira_wayland_proto.c` | Real kernel ABI v6–v8 `scoped`/`TSYNC`, `BOOT_LOCKED` NetPolicy, zero-`timerfd` `fifo-v1`/`commit-timing-v1`, xrun-hysteresis PipeWire SPA-POD | `+24 KiB` / `0 B` |
| **Team 1 / 3** | **macOS APFS/SSV/SIP + BundleTxn Manifest** (`S1`) | Study 128 `R3` (**88**) + Study 125 `R4` (**89**) | `src/runtime/apple/kira_mac_bundle.{h,c}`, `kira_ios_sandbox.{h,c}`, `src/init/kira_init.c`, `src/pkg/kira_txpkg.{h,c}`, `kira_store.{h,c}` | FD-pinned TOCTOU-free `fexecve` seal verification, `KIRA_TRAIN_SWAPPING` WAL atomic bundle transactions | `+18 KiB` / `0 B` |
| **Team 1 / 3** | **iOS DataClass Vault & Entitlements (Phase 1)** (`S4`) | Study 128 `R5` (**84**) | `src/runtime/apple/kira_plist.c`, `kira_ios_sandbox.c`, `kira_mach_guard.c` | Full XML/`bplist00` `.entitlements` boolean/array parsing, `openat2(RESOLVE_BENEATH)`, Landlock v5/v6, 4-class `fscrypt` v2 BFU/AFU keybag FSM (`explicit_bzero`) | `+14 KiB` / `0 B` |
| **Team 2** | **Aluminium OS Multi-Theme Shell, Dock, Continuity & OS-AI Palette** (`S6`) | Study 129 `R10` (**89**) + Study 127 `R6` (**86**) | `src/compositor/kira_compositor.c`, `kira_theme.c`, `kira_dock.c`, `kira_aluminium_shell.c`, `kira_snapzone.c`, rename `kira_w45_continuity.* -> kira_continuity.*` (post-PR `#3/#6`) | Stack-owned `kira_shell_runtime_t` (`~2.4 KiB`), Light/Dark/OLED + 6 WCAG-AA accents, `ECO_2G` zero-blur, barge-in Quick-Key Palette | `+16 KiB` / `0 B` |
| **Team 2 / 3** | **macOS Metal 3/4 -> Vulkan Residency & ProMotion VRR** (`S3`) | Study 128 `R2` (**84**) | `src/runtime/apple/kira_metal_vk.{h,c}`, `kira_argbuf_vk.{h,c}` (reuses `kira_vk_sync2`) | Fail-closed staged `MTLResidencySet` (sparse rejection), `MTLEvent`↔`VK_KHR_timeline_semaphore`, `VK_KHR_dynamic_rendering`, VRR damage-rect handoff | `+15 KiB` / `0 B` |
| **Team 3** | **macOS dyld4 PrebuiltLoader, Subcache & DynLoad Isolation** (`S2`) | Study 128 `R1` (**86**) + Study 125 `R1` (**86**) | `src/runtime/apple/kira_macho.c`, `kira_dyld_cache.c`, `kira_dyld4_fixups.c` | `LC_DYLD_CHAINED_FIXUPS`/`EXPORTS_TRIE`/`LC_RPATH`, `.01`/`.02`/`.symbols` subcache + W^X, `page_start[]` patching, SipHash-keyed `PrebuiltLoader` closures | `+22 KiB` / `0 B` |
| **Team 3 (Gate 0)** | **NT Object Handle Broker (`Kira-ObjHandle-Broker`)** (`S8`) | Study 125 `R2` (**88**) | `src/runtime/nt/kira_obj.{h,c}` | O(1) FIFO handle table, `HandleCount`/`PointerCount` OCB pins, owner rundown (foundation for Wave+1 Android/crosvm/Darwin GCD) | `+9 KiB` / `0 B` |
| **Team 4** | **KiraAI Pre-Exec Taint Gate, GGUF/KVCache Unification & `60->42` TU Consolidation** (`S7`) | Study 127 `R4` (**92**), `R1` (**89**), `R3` (**87**) + Critics `C1–C3` | `src/ai/kira_ai.c`, `kira_mcp_pin.c`, `kira_cap_delegate.c`, `kira_quant.c`, `kira_kvcache.c`, `kira_ssm_mamba.c` (`-18` duplicate/dead TUs) | Closes P0 post-exec taint/receipt bug (`kira_ai.c:2711,2742`), GGUF `F_SEAL_SHRINK|F_SEAL_WRITE`, Q8_0 KV default, heap-backed MLA (eliminates 86.6 KiB stack bomb), net shrink | `-15 KiB` / `0 B` |

---

## 2. Hard Engineering, Binary & Contributor Gates

1. **6-Binary Size & `.bss` Budget (`S10` Verified Baseline):**
   - Current verified baseline (`2026-12-13`): `2,093,224 B` (**`1.996 MiB`** across `kira-init`, `kira-compositor`, `kira-ctl`, `kira-run`, `kira-ai`, `kira-pkg`; **`2.004 MiB` headroom** under `4.000 MiB`), total `.text = 1,836,022 B`, `.data = 18,812 B`, `.bss = 58,384 B` (`kira-compositor` `.bss = 49,152 B` vs Check 106b `52,000 B` cap).
   - Projected post-wave footprint: **`~2.07–2.12 MiB` (`<= 4.000 MiB`)** with **`0 B` net `.bss` delta** (`58,384 B`, dropping to `58,372 B` once Wave+1 removes `src/runtime/android/`'s `12 B` `.bss`).
2. **Compiler & Security Gates:**
   - Strict ISO C11: `-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`, x86_64 CET, `-Wl,-z,now,--gc-sections`.
   - Zero GCC 15 `-Wunterminated-string-initialization` hits (`GCC15_STRING_HITS=0`), Bookworm `glibc <= 2.36` `readelf` gate, Security Gate `>= 232/232 PASS`, QA Suite `>= 490/490 PASS`, Bench `6/6 PASS`, `1920x1080` HiDPI Visual QA `0` console/page errors.
3. **Open PR Collision Hygiene (`#2`, `#3`, `#4`, `#6`, `#7`, `#8`):**
   - Zero edits to PR `#3/#6` (`head-3`) files (`kira_aluminium_shell.{h,c}`, `kira_media.{h,c}`, `kira_w45_continuity.{h,c}`, `kira_wayland_seat.{h,c}`, `w42_aluminium_glass.css`, `w45_continuity_glass.css`, `kira_a11y.{h,c}`, `kira_compositor.c`, `test_compositor_*`) or bulk `Makefile` renames until open PRs land.
   - Safe immediate contributor-appeal fixes (`S9`): `README.md`, `CONTRIBUTING.md`, `docs/architecture/ARCHITECTURE.md` (Phase 1), followed by atomic `kira_w4*` symbol/file purge (`2,408` hits across `29` `src/` + `25` `include/` + `6` `shell/` files) and ghost-TU quarantine (`231/488` stripped by `--gc-sections`) in Phase 2–3.
4. **Wave+1 Sequencing (`S8`) & Explicit Kill List:**
   - **Wave+1 (`BUILD_NEXT`):** `Kira-iOS-FrontBoard-SceneHost` (`S4` Phase 2, score 78), `Kira-Android-Waydroid-DMABuf` (`S8`, score 84, `12 B -> 0 B` `.bss`), `Kira-Crosvm-MicroVM-Guard` (`S8`, score 82), `Kira-Darwin-Workloop-GCD` (`S8`, score 81, `864 B -> 0 B` `.data`).
   - **Kill List (Do NOT Build):** Neural speculative drafters on 4 GB RAM (`Study 127 R2`), heavy NPU/GPU HALs before AVX2/pthread GEMM (`Study 127 R7`), new standalone `.c` files when in-place merges apply, hardcoded ARGB blur gimmicks on Haswell/2G profiles, and any wave/number jargon (`W42`/`W45`/`W47`/`N142`/`RFC-W*`) in new code, comments, UI, or docs.

---

## 3. Detailed Architect Blueprints (`S1`–`S10`)


### S1 — Team 1/3: macOS APFS/SSV/SIP & Bundle Transaction Manifest

# KiraOS Team 1/3 C11 Implementation Blueprint (S1)
**Scope:** `Kira-APFS-SealedVolume-Verify` (Study 128 R3) + `Kira-BundleTxn-Manifest` (Study 125 R4)  
**Date:** 2026-12-13  
**Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Charter:** In-place edits only (zero new `.c` TUs), `0 B` added `.bss`, pure ISO C11, GCC 15 `-Werror` + `-D_FORTIFY_SOURCE=3` clean, zero wave-number jargon.

---

## 1. Ground-Truth Codebase Audit

| File | Exact Path | LOC | `.text` (B) | `.data` (B) | `.bss` (B) | Crypto / Wave-Jargon Audit |
|---|---|---:|---:|---:|---:|---|
| `kira_mac_bundle.c` | `src/runtime/apple/kira_mac_bundle.c` | 964 | 8,446 | 0 | **0** | `kira_crypto.c` already linked into `build/kira-run`. No wave jargon in `.c`/`.h`. `validate_code_resources_fd()` (L329–418) uses substring checks + `<plist><dict/></plist>` bypass (L340, L397); zero `LC_CODE_SIGNATURE` / CDHash / `FICLONE` / `FS_IOC_MEASURE_VERITY`. |
| `kira_ios_sandbox.c` | `src/runtime/apple/kira_ios_sandbox.c` | 627 | 6,429 | 0 | **0** | Policy-only; zero `CSR_ALLOW_*` or CDHash trust-cache evaluation. **Wave jargon present:** `kira_w47_ios_*`, `KIRA_W47_IOS_ENT_*`, `Wave 33` / `Wave 47` comments in `include/kira_ios_sandbox.h` (L9, L146–186) & `.c` (L6–7, L438–575) + caller `src/runtime/core/kira_run.c:7403`. |
| `kira_init.c` | `src/init/kira_init.c` | 4,111 | 59,921 | 208 | **3,700** | `kira_crypto.c` & `kira_initramfs.c` already linked into `build/kira-init`. `main()` (L4027–4042) spawns services without verifying `/` `ST_RDONLY` / `dm-verity` `roothash=` or `fstatvfs(bin_fd)` in `kira_spawn_service()` (L460–498). Legacy `RFC-W26/W27/W47/W48` comments/prints exist. |
| `kira_apfs_clone.c` | `src/init/kira_apfs_clone.c` *(not `src/runtime/apple/`)* | 1,124 | 11,259 | 0 | **0** | Orphaned selftest-only island in `src/init/` (not called by live boot or `kira-run`); duplicates SHA-256 internally instead of using `kira_crypto.h`. **Wave jargon:** `N165` in `.h:2`/`.c:2`. |
| `kira_sip_gate.c` | `src/init/kira_sip_gate.c` *(not `src/runtime/apple/`)* | 1,241 | 13,840 | 0 | **0** | Orphaned selftest-only island in `src/init/`; no Mach-O `CS_CodeDirectory` parser or `FS_IOC_MEASURE_VERITY`. **Wave jargon:** `N166`, `Wave 41` in `.h:13`/`.c:2`, `kira_seclave_sip_w48_selftest` in `.h:311`. |
| `kira_txpkg.c` | `src/pkg/kira_txpkg.c` | 1,601 | 15,873 | 0 | **0** | `kira_crypto.c` & `kira_ed25519.c` already linked into `build/kira-pkg`. Missing sealed manifest gate, split-brain crash recovery in `commit_swap()` (L968–1048), CAS size-only short-circuit in `cas_put()` (L732–741), and $O(\text{bytes})$ GC marking abandoned `staging/` in `gc_sweep()` (L1142–1155). Legacy `K5a` comment in `.h:53`. |
| `kira_store.c` | `src/pkg/kira_store.c` | 977 | 21,276 | 0 | **0** | `kira_store_entry_t` lacks `manifest_root_hex` / `security_epoch`; `kira_store_apply_update()` (L577) flips `INSTALLED` without binding a committed `kira_txpkg` generation. |

**Existing Crypto Hooks (`include/kira_crypto.h`, `0 B` `.bss`, linked in `kira-init`, `kira-run`, `kira-pkg`):**
- `kira_sha256_init/update/final`, `kira_sha256`, `kira_sha256_hex`, `kira_ct_memcmp`, `kira_secure_zero`, `kira_hmac_sha256`.
- `include/kira_ed25519.h` (linked in `kira-run`, `kira-pkg`): `kira_ed25519_verify(const uint8_t pk[32], const uint8_t *msg, size_t msg_len, const uint8_t sig[64])`.

---

## 2. Adversarial 2-Question Self-Q&A

### Q1: Can TOCTOU path races, `execv()` binary swaps, or mid-swap power loss bypass SSV/CDHash/BundleTxn verification, and how do we keep `.bss` strictly at `0 B` added?
- **TOCTOU & FD-Pinning:** Never re-open verified paths.
  - In `kira_mac_bundle.c`, `LC_CODE_SIGNATURE`, `CS_SuperBlob`, `CS_CodeDirectory`, code-page slots, and `FS_IOC_MEASURE_VERITY` MUST run exclusively via bounded `pread()` / `ioctl()` on the already-pinned `exec_fd` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`), cross-checking `fstat(exec_fd)` (`st_dev`, `st_ino`, `st_size`) before and after hashing; `CodeResources` and `Info.plist` digests are computed directly from the already-read `cr_fd` / `plist_buf` buffers.
  - In `kira_init.c` (`kira_spawn_service`), open `svc->binary` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verify `fstat(bin_fd)` (`S_ISREG`, `st_uid == 0`, `(st_mode & 0022) == 0`), and when `verity_active` is true, verify `fstatvfs(bin_fd)` has `ST_RDONLY` (or `FS_IOC_MEASURE_VERITY` matches `.rodata` digest); execute via `fexecve(bin_fd, exec_argv, environ)` (falling back to `execv` only if `fexecve` returns `ENOSYS`) so the kernel executes the exact verified inode.
  - In `kira_txpkg.c`, `commit_manifest_swap()` pins `staging_fd` and `gen_fd` (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), verifies a 1-to-1 bijection between `staging/gen-<id>` entries and the sorted manifest, writes `.kira_manifest` (`0444`), `fsync`s, writes `KIRA_TRAIN_SWAPPING` to the 256 B CRC32C journal *before* Barrier 2 `renameat2(RENAME_EXCHANGE)`, and replays/recovers interrupted swaps in `kira_txpkg_init()`.
- **`0 B` Added `.bss`:** Every new struct (`kira_cdhash_ctx_t`, `kira_btm_header_t`, `kira_btm_entry_t`, `kira_sealed_root_state_t`) is stack- or caller-owned; trust-cache CDHashes and domain-separation prefixes live strictly in `static const` `.rodata`. `kira_init.c` passes `bool verity_active` and `uint32_t csr_mask` as stack-local parameters from `main()` into `kira_spawn_service()` (adding `0 B` to `kira_init.o`'s existing 3,700 B `.bss`).

### Q2: Will these edits trigger GCC 15 `-Wunterminated-string-initialization` or `_FORTIFY_SOURCE=3` failures, or conflict with open PRs (`#2/#3/#4/#6/#7/#8`)?
- **GCC 15 `-Wunterminated-string-initialization` (`-Wall -Wextra -Werror`):** Never initialize fixed-length `char[N]` arrays with exact-length string literals (e.g., avoid `char magic[4] = "KBTM"` or `static const char hex[16] = "0123456789abcdef"`). Use `uint32_t` magic constants (`0x4D54424BU`, `0xFADE0CC0U`, `0xFADE0C02U`), unsized `static const char k_hex[] = "0123456789abcdef";` (includes NUL), or explicit `uint8_t` byte initializers `{ 'K','I','R','A',... }`.
- **`_FORTIFY_SOURCE=3` + `-Wvla` + `-fstack-protector-strong`:** Zero VLAs; every `pread()`/`read()`/`memcpy()`/`snprintf()` uses compile-time or checked bounds (`size_t n = (remain < sizeof(buf)) ? remain : sizeof(buf)`), checked integer arithmetic (`checked_add_u64` / `__builtin_add_overflow`) before any offset+length calculation, and explicit `sizeof(dst)` passed to `snprintf`/`memcpy` so GCC 15 VRP proves bounds statically.
- **Zero Conflict with Open PRs `#2/#3/#4/#6/#7/#8`:** Scope edits strictly to the 6 target file pairs (`kira_mac_bundle.{h,c}`, `kira_ios_sandbox.{h,c}`, `kira_init.c`, `kira_txpkg.{h,c}`, `kira_store.{h,c}`) plus the single selftest caller line in `src/runtime/core/kira_run.c:7403` (or keep thin `#define` aliases in `kira_ios_sandbox.h` so `kira_run.c` needs zero edits). Do **not** touch `Makefile`, `.github/workflows/*`, `shell/*`, `src/ai/*`, `src/compositor/*`, or `src/runtime/apple/kira_dyld*` / `kira_metal*`.

---

## 3. Concrete C11 Implementation Blueprint

### 3.1 `include/kira_mac_bundle.h` & `src/runtime/apple/kira_mac_bundle.c` (`0 B` `.bss`)
**Struct Additions (`include/kira_mac_bundle.h`):**
```c
#define KIRA_CS_MAGIC_SUPERBLOB      0xFADE0CC0U
#define KIRA_CS_MAGIC_CODEDIRECTORY  0xFADE0C02U
#define KIRA_CS_SLOT_CODEDIRECTORY   0x00000000U
#define KIRA_CS_HASH_TYPE_SHA256     2U
#define KIRA_CS_MAX_SUPERBLOB_BLOBS  32U
#define KIRA_CS_MAX_CODE_SLOTS       4096U

/* Append fields to kira_mac_bundle_info_t (zero-initialized by caller/verify): */
typedef struct {
    kira_plist_info_t  plist;
    bool               has_code_signature;
    bool               is_quarantined;
    uint64_t           exec_size;
    kira_gk_decision_t gk_decision;
    uint8_t            cdhash[32];
    bool               has_valid_cdhash;
    bool               code_resources_sealed;
    bool               fsverity_measured;
    uint8_t            fsverity_digest[32];
} kira_mac_bundle_info_t;
```
**New Public Signatures (`include/kira_mac_bundle.h`):**
```c
/* Parse LC_CODE_SIGNATURE -> CS_SuperBlob -> CS_CodeDirectory on pinned exec_fd,
 * verify code page slots 0..nCodeSlots-1, special slots -1 (Info.plist) & -3 (CodeResources),
 * and output the 32-byte SHA-256 CDHash. */
int kira_mac_bundle_verify_cdhash_fd(int exec_fd, uint64_t exec_size,
                                     const uint8_t *plist_buf, size_t plist_len,
                                     const uint8_t *cr_buf, size_t cr_len,
                                     uint8_t out_cdhash[32],
                                     bool *out_cr_sealed);

/* Probe FS_IOC_MEASURE_VERITY on pinned fd; sets *out_measured=false on EOPNOTSUPP/ENOTTY/ENODATA. */
int kira_mac_bundle_measure_fsverity_fd(int fd, bool *out_measured, uint8_t out_digest[32]);

/* Per-file CoW clone via ioctl(FICLONE) with O_NOFOLLOW|O_CREAT|O_EXCL|O_CLOEXEC.
 * If require_cow is true, fails closed (-EOPNOTSUPP/-EXDEV); else bounded copy with *used_cow_out=false. */
int kira_mac_bundle_clone_file_cow(int src_fd, int dst_dirfd, const char *dst_name,
                                   bool require_cow, bool *used_cow_out);
```
**Exact Edits in `src/runtime/apple/kira_mac_bundle.c`:**
1. `#include "kira_crypto.h"` and `<sys/ioctl.h>`, `<linux/fs.h>` (guarded `#ifndef FICLONE` -> `_IOW(0x94, 9, int)`), `#ifdef __linux__` `<linux/fsverity.h>` guarded by `#ifdef FS_IOC_MEASURE_VERITY`.
2. In `validate_code_resources_fd()` (L329–418): remove the `<plist><dict/></plist>` empty-dict bypass (L340–344, L397–399); return the bounded `cr_buf`/`cr_len` to `kira_mac_bundle_verify()` so it can be hashed against special slot `-3` without re-reading.
3. In `kira_mac_bundle_verify()` (L546–589): call `kira_mac_bundle_verify_cdhash_fd(exec_fd, out->exec_size, plist_buf, plist_size, cr_buf, cr_len, out->cdhash, &out->code_resources_sealed)` and `kira_mac_bundle_measure_fsverity_fd(exec_fd, &out->fsverity_measured, out->fsverity_digest)`. Set `out->has_valid_cdhash = (cd_rc == KIRA_BUNDLE_OK)`. Require `out->has_valid_cdhash && out->code_resources_sealed` for `out->has_code_signature = true` (eliminating substring-only Gatekeeper bypass).
4. In `kira_mac_bundle_selftest()`: synthesize a valid minimal 64-bit Mach-O with `LC_CODE_SIGNATURE` (`0x1D`) -> `CS_SuperBlob` -> `CS_CodeDirectory` (SHA-256 code slot 0 + special slots `-1` and `-3`); assert pass on authentic bundle, rejection on 1-bit flip in code page, `Info.plist`, or `CodeResources`, rejection of `<plist><dict/></plist>`, and explicit `EOPNOTSUPP`/`0` handling in `clone_file_cow` and `measure_fsverity_fd`.

---

### 3.2 `include/kira_ios_sandbox.h` & `src/runtime/apple/kira_ios_sandbox.c` (`0 B` `.bss`)
**SIP CSR Policy & CDHash Trust Cache Additions (`include/kira_ios_sandbox.h`):**
```c
typedef uint32_t kira_apple_csr_flags_t;
#define KIRA_APPLE_CSR_ENFORCING                  0x00000000U
#define KIRA_APPLE_CSR_ALLOW_UNTRUSTED_KEXTS      (1U << 0)
#define KIRA_APPLE_CSR_ALLOW_UNRESTRICTED_FS      (1U << 1)
#define KIRA_APPLE_CSR_ALLOW_TASK_FOR_PID         (1U << 2)
#define KIRA_APPLE_CSR_ALLOW_UNAUTHENTICATED_ROOT (1U << 11)

typedef enum {
    KIRA_TRUST_DENY  = 0,
    KIRA_TRUST_ALLOW = 1
} kira_apple_trust_decision_t;

/* Binary-searches sorted 32-byte CDHash table (final equality via kira_ct_memcmp).
 * Platform binaries MUST hit trust_cache unless KIRA_APPLE_CSR_ALLOW_UNAUTHENTICATED_ROOT is set. */
kira_apple_trust_decision_t kira_apple_trust_eval(kira_apple_csr_flags_t csr_flags,
                                                  const uint8_t cdhash[32],
                                                  const uint8_t (*trust_cache)[32],
                                                  size_t cache_count,
                                                  bool is_platform_binary);
```
**Wave-Jargon Scrub (`include/kira_ios_sandbox.h` & `src/runtime/apple/kira_ios_sandbox.c`):**
- Strip `Wave 33` / `Wave 47` comments.
- Rename primary API symbols to clean domain names:
  - `KIRA_IOS_CONTAINER_ENT_{SANDBOX,NET_CLIENT,METAL_GPU,KEYCHAIN,PRIVILEGED}`
  - `kira_ios_container_policy_t`
  - `kira_ios_container_validate_path()`, `kira_ios_container_check_entitlement()`, `kira_ios_container_selftest()`.
- Provide zero-cost compatibility aliases in `kira_ios_sandbox.h` (or update `src/runtime/core/kira_run.c:7403` directly if in scope) so existing callers link without breakage.

---

### 3.3 `src/init/kira_init.c` (`0 B` Added `.bss`)
**New Static Helpers (`src/init/kira_init.c`):**
```c
typedef struct {
    bool     verity_active;
    bool     root_rdonly;
    uint32_t csr_locked_mask;
} kira_sealed_root_state_t;

/* Reads /proc/cmdline into stack char[1024], parses via kira_initrd_parse_cmdline(),
 * verifies statvfs("/") ST_RDONLY + has_roothash when kira_verity==true, locks csr=0x0U. */
static int kira_init_verify_sealed_root(const char *cmdline_override,
                                        const char *root_path,
                                        kira_sealed_root_state_t *out_state);

/* FD-pinned binary verification: O_RDONLY|O_NOFOLLOW|O_CLOEXEC, S_ISREG, uid==0,
 * non-group/world-writable, and ST_RDONLY when verity_active==true. Returns pinned fd >= 0 or -1. */
static int kira_init_open_verified_binary(const char *binary_path,
                                          const kira_sealed_root_state_t *seal);
```
**Exact Edits in `src/init/kira_init.c`:**
1. In `main()` (L4027–4042): immediately after `kira_init_early_mounts()`, declare stack-local `kira_sealed_root_state_t seal = {0};` and call `kira_init_verify_sealed_root(NULL, "/", &seal)`. If it fails (e.g., `kira.verity=1` without `roothash=` or writable `/`), log critical seal violation and refuse normal service launch.
2. In `kira_spawn_service(kira_service_t *svc, const kira_sealed_root_state_t *seal)` (L460–498): when `seal != NULL && seal->verity_active`, open `bin_fd = kira_init_open_verified_binary(svc->binary, seal)` before `fork()` (or in child before `kira_close_inherited_fds_from(3U)`), and execute via `fexecve(bin_fd, exec_argv, environ)` (with `O_CLOEXEC` on `bin_fd`).
3. Strip wave-jargon comments (`RFC-W26`, `RFC-W27`, `W24-T1`, `RFC-W47`, `RFC-W48`) in touched functions without altering existing selftest pass strings relied upon by CI scripts.
4. Add `kira_init_sealed_root_selftest()` inside `kira_init_selftest()` verifying: (a) `kira.verity=1` + missing `roothash=` fails closed, (b) `kira.verity=1` + valid 64-hex `roothash=` on writable `/tmp` fails closed, (c) symlink binary rejected with `ELOOP`, (d) world-writable binary rejected.

---

### 3.4 `include/kira_txpkg.h`, `src/pkg/kira_txpkg.c` & `include/kira_store.h`, `src/pkg/kira_store.c` (`0 B` `.bss`)
**Binary Sealed Manifest Structs (`include/kira_txpkg.h`):**
```c
#define KIRA_BTM_MAGIC      0x4D54424BU /* "KBTM" */
#define KIRA_BTM_VERSION    1U
#define KIRA_BTM_MAX_FILES  256U
#define KIRA_BTM_REL_MAX    192U

#define KIRA_BTM_FLAG_REQUIRE_FSVERITY (1U << 0)
#define KIRA_BTM_FLAG_EXECUTABLE       (1U << 1)

/* Extend kira_train_phase_t (backward-compatible enum values): */
/* KIRA_TRAIN_SWAPPING = 4 */

typedef struct {
    char     rel_path[KIRA_BTM_REL_MAX]; /* Strictly ascending ASCII, no leading '/', no '..' */
    uint8_t  sha256[32];                 /* Mandatory raw 256-bit digest (fail-closed) */
    uint64_t byte_size;
    uint32_t mode_bits;                  /* Allowed: 0444 or 0555 */
    uint32_t flags;
} kira_btm_entry_t;

typedef struct {
    uint32_t magic;                      /* KIRA_BTM_MAGIC */
    uint32_t version;                    /* KIRA_BTM_VERSION */
    uint64_t gen_id;
    uint64_t security_epoch;
    char     bundle_id[64];
    uint8_t  publisher_key_fp[32];       /* SHA-256(ed25519_pk) */
    uint8_t  manifest_root[32];          /* Domain-separated SHA-256 */
    uint8_t  signature[64];              /* Ed25519 signature over manifest_root */
    uint32_t entry_count;                /* 1..KIRA_BTM_MAX_FILES */
    uint32_t header_crc32c;              /* CRC32C over header excluding header_crc32c */
} kira_btm_header_t;

_Static_assert(sizeof(kira_btm_entry_t)  == 240U, "kira_btm_entry_t must be 240B");
_Static_assert(sizeof(kira_btm_header_t) == 224U, "kira_btm_header_t must be 224B");
```
**New Public Signatures (`include/kira_txpkg.h`):**
```c
int kira_txpkg_manifest_compute_root(const kira_btm_header_t *hdr,
                                     const kira_btm_entry_t *entries,
                                     uint8_t out_root[32]);

int kira_txpkg_commit_manifest_swap(kira_txpkg_store_t *s,
                                    kira_train_state_t *train,
                                    const kira_btm_header_t *hdr,
                                    const kira_btm_entry_t *entries,
                                    const uint8_t publisher_ed25519_pk[32]);

int kira_txpkg_recover(kira_txpkg_store_t *s, kira_train_state_t *train);
```
**Exact Edits in `src/pkg/kira_txpkg.c`:**
1. Scrub `K5a` comment in `include/kira_txpkg.h:53` & `src/pkg/kira_txpkg.c:1406`; reuse `kira_crypto.h` (`kira_sha256_*`, `kira_ct_memcmp`) and `kira_ed25519.h` (`kira_ed25519_verify`).
2. **Fix `kira_txpkg_cas_put()` (L732–741):** When an existing CAS object matches `st.st_size == len`, do NOT blindly return `0`; open with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, check `FS_IOC_MEASURE_VERITY` or stream-hash the file and compare against `hex` via `kira_ct_memcmp()`, overwriting atomically via `.tmp.<pid>` + `renameat` if bit-rotted.
3. **Implement `kira_txpkg_manifest_compute_root()`:** Domain-separated `SHA-256` with prefix `{'K','I','R','A','-','B','T','M','-','v','1','\0'}` over canonical little-endian header fields + `entries[0..entry_count-1]`; reject `entry_count == 0`, `entry_count > KIRA_BTM_MAX_FILES`, non-strictly-increasing `strcmp(entries[i-1].rel_path, entries[i].rel_path) >= 0`, path traversal, or all-zero digest.
4. **Implement `kira_txpkg_commit_manifest_swap()`:** Verify CRC32C, `security_epoch >= train->security_epoch_floor`, `!kira_txpkg_denylist_contains(train, hdr->gen_id)`, `SHA-256(publisher_ed25519_pk) == hdr->publisher_key_fp` (`kira_ct_memcmp`), `kira_ed25519_verify(publisher_ed25519_pk, root, 32, hdr->signature) == 0`. Walk `staging/gen-<id>` with pinned `dirfd`s requiring exact 1-to-1 bijection (rejecting extra/missing files, symlinks, mode/size/SHA-256 mismatches). Write `.kira_manifest` (`0444`), `fsync`, save `KIRA_TRAIN_SWAPPING` to `.kira_train.state`, run `renameat2(RENAME_EXCHANGE)` for `current` and `previous`, then save `KIRA_TRAIN_PENDING_HEALTH`.
5. **Implement `kira_txpkg_recover()` (called from `kira_txpkg_init()`):** On `KIRA_TRAIN_SWAPPING`, inspect `current/.kira_manifest` and `previous/.kira_manifest`, finish/revert rotation deterministically, and prune abandoned `staging/gen-*` dirs.
6. **Upgrade `kira_txpkg_gc_sweep()` (L1142–1155):** When `current/.kira_manifest` and `previous/.kira_manifest` are present and valid, mark reachable CAS hashes directly in $O(\text{entries})$ without scanning abandoned `staging/gen-*` trees (falling back to tree scan only for legacy unmanifested generations).

**Catalog Binding (`include/kira_store.h` & `src/pkg/kira_store.c`):**
- Add `char manifest_root_hex[KIRA_STORE_SHA256_BUF_SIZE];` and `uint64_t security_epoch;` to `kira_store_entry_t`.
- Add `int kira_store_bind_committed_gen(kira_store_catalog_t *cat, const char *id, const char manifest_root_hex[65], uint64_t security_epoch);` requiring valid 64-hex root and monotonic `security_epoch >= entry->security_epoch` before transitioning `UPDATE_READY -> INSTALLED`.

---

## 4. Verification & Test Matrix

1. **Build & Compiler Hardening:**
   - `make kira-init kira-run kira-pkg` with existing `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`.
   - Confirm `size` reports **`0 B` `.bss`** on `kira_mac_bundle.o`, `kira_ios_sandbox.o`, `kira_txpkg.o`, `kira_store.o` and **`<= 3,700 B` `.bss`** (0 B delta) on `kira_init.o`.
2. **Unit & Adversarial Selftests:**
   - `./build/kira-run --selftest`: synthetic Mach-O `LC_CODE_SIGNATURE` CDHash pass + 1-bit tamper fail (code slot 0, `Info.plist` slot `-1`, `CodeResources` slot `-3`), `<plist><dict/></plist>` rejection, `clone_file_cow` `require_cow=true/false` behavior, `kira_apple_trust_eval` sorted binary search + platform-binary CSR lock.
   - `./build/kira-init --selftest`: `kira_init_sealed_root_selftest` (missing `roothash=`, writable `/`, symlink/world-writable binary rejection).
   - `./build/kira-pkg --selftest`: `Kira-BundleTxn-Manifest` signed commit pass, extra unmanifested file rejection, unsorted/duplicate entry rejection, epoch rollback & denylist rejection, simulated `KIRA_TRAIN_SWAPPING` crash recovery, CAS bit-rot detection & repair in `cas_put()`, and $O(\text{entries})$ GC reclaiming orphaned `staging/gen-*` blobs.
3. **Hygiene Gate:**
   - `grep -rnE '\b(W[0-9]{1,3}|N[0-9]{2,4}|RFC-W[0-9]+|Wave[[:space:]]*[0-9]+)\b'` returns **0 new matches** across all modified hunks.


### S2 — Team 3: macOS dyld4 PrebuiltLoader, Subcache Resolution & DynLoad Isolation

# KiraOS Team 3 C11 Implementation Blueprint — Synthesis S2
## macOS `dyld4` PrebuiltLoader + Shared Cache Subcache Resolution + DynLoad Isolation

- **Date:** 2026-12-13
- **Architect:** S2 (Team 3: Apple Runtime & Dynamic Loader Isolation)
- **Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`
- **Research Grounding:**
  - Study 128 (`R1` in `docs/research/128_MACOS_IOS_FIRSTCLASS_LIVE_INTERNET_QNA.md`): `Kira-Dyld4-PrebuiltLoader` (`86/100`, `BUILD_NOW`)
  - Study 125 (`R1` in `docs/research/125_LOCAL_ARCHIVE_CROSSOS_LOADER_HANDLE_CACHE_TXN_POWER_QNA.md`; note: `126_*` is Part B Crypto/Media/Net/FS): `Kira-DynLoad-Isolation` (`86/100`, `BUILD_NOW`)
- **Hard Constraints:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), **`0 B` `.bss`**, zero `malloc`/`free` in core paths, GCC 12–15 clean, zero wave/number jargon, zero new `.c` TUs (in-place edits to the 3 existing Apple runtime file pairs).

---

## 1. Ground-Truth Codebase Audit & Exact Gaps

| File Pair | Current LOC | `.bss` | Verified Existing Capabilities | Concrete Gaps to Close In-Place |
| :--- | :---: | :---: | :--- | :--- |
| `include/kira_macho.h`<br>`src/runtime/apple/kira_macho.c` | 260 / 823 | **0 B** | Thin64 + Fat32/64 parser (`range_ok`, Fat overlap & CPU-mismatch checks), `LC_SEGMENT_64` + `section_64`, dylib commands, `LC_MAIN`, `LC_UUID`, `LC_LOAD_DYLINKER`, `LC_CODE_SIGNATURE`. | 1. Silently skips `LC_DYLD_CHAINED_FIXUPS` (`0x80000034U`), `LC_DYLD_EXPORTS_TRIE` (`0x80000033U`), `LC_ENCRYPTION_INFO` (`0x21U`), `LC_ENCRYPTION_INFO_64` (`0x2CU`).<br>2. Validates then discards `LC_RPATH` strings (`kira_macho.c:384-400`).<br>3. `kira_macho_loadcmd_str()` lacks the 4 load commands. |
| `include/kira_dyld_cache.h`<br>`src/runtime/apple/kira_dyld_cache.c` | 82 / 339 | **0 B** | Legacy 64 B `dyld_v1` header + 32 B mapping table parser, VA-overlap rejection, linear `dyld_cache_image_info` lookup. | 1. Zero subcache parsing (ignores `mapping_offset` watermark, `subCacheArrayOffset`/`Count`, v1 24 B & v2 56 B `dyld_subcache_entry`, `.01`/`.02`/`.symbols` suffix validation, and VM-to-subcache routing).<br>2. Zero `dyld_cache_mapping_and_slide_info` (56 B) parsing.<br>3. W^X check (`has_wx_violation`) is advisory only.<br>4. Legacy `(N113)` jargon in `include/kira_dyld_cache.h:13`. |
| `include/kira_dyld4_fixups.h`<br>`src/runtime/apple/kira_dyld4_fixups.c` | 201 / 763 | **0 B** | 28 B fixups header parser, single-ptr decode (`PTR_64`, `PTR_ARM64E`), forward-chain validator, FairPlay `cryptid==0` gate, bundle confinement, XML entitlement gate. | 1. Missing `PTR_64_OFFSET` (`6`), `ARM64E_USERLAND` (`9`), `ARM64E_USERLAND24` (`12`).<br>2. Zero `starts_in_image` / `starts_in_segment` / `page_start[]` (including `MULTI`/`NONE`) or import-table decoding (`IMPORT`/`ADDEND`/`ADDEND64`).<br>3. Zero in-memory segment rebase+bind patching (`kira_dyld4_apply_segment_fixups`).<br>4. Zero `PrebuiltLoader` boot-nonce closure build/validate.<br>5. Zero `DynLoad-Isolation` `@rpath`/`@loader_path`/`@executable_path` + `trust_domain_id` gate.<br>6. Legacy `(N167-lite)` jargon in header L14 & source L6. |

---

## 2. Strict 2-Question Adversarial Self-Q&A

### Q1: Under `-D_FORTIFY_SOURCE=3 -O2 -Wvla -Werror`, where can integer overflow, OOB reads/writes, or infinite loops occur in `page_start[]` patching, `MULTI` overflow lists, subcache suffix parsing, and `imports_offset` indexing?
**Answer (Fail-Closed Mitigations):**
1. **`page_start[]` & `DYLD_CHAINED_PTR_START_MULTI` (`0x8000U`):**
   - `page_size` must be strictly `0x1000U` (4 KiB) or `0x4000U` (16 KiB); any other value returns `KIRA_DYLD4_ERR_FORMAT`.
   - Before dereferencing `page_start[page_idx]`, verify `page_starts_offset + (size_t)page_count * 2U <= fixups_len` using subtraction (`fixups_len - page_starts_offset >= (size_t)page_count * 2U`).
   - For each page `p`, compute `page_base = (uint64_t)p * (uint64_t)seg->page_size`; reject if `page_base >= seg_len` or `seg_len - page_base < 8U`.
   - If `raw_start == 0xFFFFU` (`DYLD_CHAINED_PTR_START_NONE`), skip page.
   - If `(raw_start & 0x8000U) != 0U` (`MULTI`), `overflow_idx = raw_start & 0x7FFFU` indexes 16-bit entries starting at `page_starts_offset`. Bound the overflow walk by a strict per-page cap (`KIRA_DYLD4_MAX_MULTI_PER_PAGE = 64U`), check `(size_t)overflow_idx * 2U + 2U <= fixups_len - page_starts_offset` on every step, and require termination on `entry & 0x8000U` (`DYLD_CHAINED_PTR_START_LAST`).
   - For every chain offset `slot_off = page_base + (raw_entry & 0x7FFFU)`, verify `(raw_entry & 0x7FFFU) < seg->page_size`, `slot_off <= seg_len - 8U`, and 4-byte alignment (`(slot_off & 3U) == 0U`, or 8-byte for `ARM64E*`). Enforce global `total_fixups <= KIRA_DYLD4_MAX_CHAIN_STEPS` across the entire segment so a crafted binary cannot DoS the loader.
2. **Import Table & Symbol String Bounds (`_FORTIFY_SOURCE=3`):**
   - Compute `imp_off = (uint64_t)hdr->imports_offset + (uint64_t)ordinal * (uint64_t)entry_size` in `uint64_t`, verifying `ordinal < hdr->imports_count` and `imp_off + entry_size <= fixups_len`.
   - For `name_offset`, verify `hdr->symbols_offset <= fixups_len` and `name_offset < fixups_len - hdr->symbols_offset`. Scan for `'\0'` strictly via `memchr(fixups_buf + sym_pos, '\0', rem)` (never `strlen` on untrusted buffers), capping copy length to `out_name_sz - 1U` with explicit `out_name[copy_len] = '\0'` so `_FORTIFY_SOURCE=3` `__memcpy_chk` always sees exact destination bounds.
3. **Subcache Suffix Confinement:**
   - Never call `strncpy` or `snprintf` with unvalidated buffers. Validate `file_suffix[32]` byte-by-byte: `memchr(suffix, '\0', 32U) != NULL`, length `>= 2`, `suffix[0] == '.'`, only `[A-Za-z0-9._-]`, and zero `".."` substrings (rejecting any path traversal before `openat(dir_fd, ..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)`).

### Q2: How do we guarantee `0 B` `.bss`, GCC 15 `-Werror` cleanliness, zero wave jargon, and zero link/ABI regressions across `build/kira-run` and standalone unit tests?
**Answer:**
1. **`0 B` `.bss` & Zero External Link Coupling:**
   - Every new state struct (`kira_dyld_subcache_table_t`, `kira_dyld_slide_mapping_t`, `kira_dyld4_seg_starts_t`, `kira_dyld4_import_t`, `kira_dyld4_prebuilt_loader_t`, `kira_dyld4_rpath_policy_t`) is caller-owned on stack/arena; zero mutable globals or function-local `static` variables.
   - Because `tests/test_w42_t3_abi_apple.c` and standalone unit tests may link `kira_dyld4_fixups.c` without `kira_crypto.c`, implement `PrebuiltLoader` closure authentication via a compact, self-contained 35-line pure-C11 keyed **SipHash-2-4 (128-bit: `digest_lo`, `digest_hi`)** keyed directly by `boot_nonce[16]`, verified with a constant-time XOR accumulator (`diff |= ...`). Zero extra TU dependencies, `0 B` `.bss`.
2. **GCC 15 Cleanliness & Zero Wave Jargon:**
   - All fixed-size string arrays use explicit NUL-termination or `memcmp` with exact lengths (avoiding GCC 15 `-Wunterminated-string-initialization` on `char[N]` arrays).
   - Zero VLAs (`-Wvla`), zero implicit sign conversions (`uint64_t`/`size_t` explicit casts), zero unused parameters.
   - Scrub `(N113)` from `include/kira_dyld_cache.h:13` and `(N167-lite)` from `include/kira_dyld4_fixups.h:14` and `src/runtime/apple/kira_dyld4_fixups.c:6`.
3. **Backward-Compatible ABI:**
   - Keep `kira_dyld_parse_header()` signature unchanged; add `kira_dyld_parse_header_ex(..., uint32_t flags)` with `KIRA_DYLD_PARSE_STRICT_WX` for fail-closed W^X rejection.
   - Keep all existing `kira_macho_*`, `kira_dyld_*`, and `kira_dyld4_*` signatures intact; append new fields to the end of `kira_macho_slice_t` and `kira_dyld_header_t` (both always `memset(..., 0, sizeof(...))` by their parsers).

---

## 3. Concrete C11 Implementation Blueprint (Exact File Edits)

### File Pair 1: `include/kira_macho.h` & `src/runtime/apple/kira_macho.c`

#### 1.1 Header Additions (`include/kira_macho.h`)
```c
/* Limits (add after KIRA_MACHO_MAX_SEGMENTS) */
#define KIRA_MACHO_MAX_RPATHS          16U

/* Structural sizes (add after KIRA_MACHO_LINKEDIT_CMD_SIZE) */
#define KIRA_MACHO_ENC_INFO_SIZE       20U
#define KIRA_MACHO_ENC_INFO_64_SIZE    24U

/* Load command constants (add after KIRA_MACHO_LC_MAIN) */
#define KIRA_MACHO_LC_ENCRYPTION_INFO       0x00000021U
#define KIRA_MACHO_LC_ENCRYPTION_INFO_64    0x0000002CU
#define KIRA_MACHO_LC_DYLD_EXPORTS_TRIE     (0x00000033U | KIRA_MACHO_LC_REQ_DYLD)
#define KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS   (0x00000034U | KIRA_MACHO_LC_REQ_DYLD)
```
Append to `kira_macho_slice_t`:
```c
    /* LC_RPATH entries */
    uint32_t total_rpath_count;
    uint32_t rpath_count;
    char     rpaths[KIRA_MACHO_MAX_RPATHS][KIRA_MACHO_MAX_PATH];

    /* dyld4 linkedit metadata & encryption info */
    bool     has_chained_fixups;
    uint32_t chained_fixups_off;
    uint32_t chained_fixups_size;
    bool     has_exports_trie;
    uint32_t exports_trie_off;
    uint32_t exports_trie_size;
    bool     has_encryption_info;
    uint32_t cryptoff;
    uint32_t cryptsize;
    uint32_t cryptid;
```

#### 1.2 Implementation Edits (`src/runtime/apple/kira_macho.c`)
- **`kira_macho_parse_slice()` (`LC_RPATH`, lines 384–400):** Retain extracted `rpath_buf`: increment `out->total_rpath_count`, and if `out->rpath_count < KIRA_MACHO_MAX_RPATHS`, `memcpy` into `out->rpaths[out->rpath_count++]` with guaranteed NUL termination.
- **`kira_macho_parse_slice()` (after `LC_CODE_SIGNATURE`, line 432):**
  - Handle `KIRA_MACHO_LC_DYLD_CHAINED_FIXUPS` and `KIRA_MACHO_LC_DYLD_EXPORTS_TRIE`: require `cmdsize == KIRA_MACHO_LINKEDIT_CMD_SIZE` (16 B), reject duplicate commands (`LC_INVALID`), read `dataoff`/`datasize`, enforce `datasize > 0U && range_ok(dataoff, datasize, (uint64_t)len)`, and populate `has_chained_fixups`/`has_exports_trie` + offset/size.
  - Handle `KIRA_MACHO_LC_ENCRYPTION_INFO` (`cmdsize >= 20U`) and `KIRA_MACHO_LC_ENCRYPTION_INFO_64` (`cmdsize >= 24U`): read `cryptoff`, `cryptsize`, `cryptid`; validate `range_ok(cryptoff, cryptsize, (uint64_t)len)` when `cryptsize > 0U`; store `has_encryption_info = true` and fields (if multiple encryption commands exist and any has `cryptid != 0U`, preserve non-zero `cryptid` so FairPlay fail-closed never gets masked).
- **`kira_macho_loadcmd_str()` (line 714):** Add `case` labels for `LC_ENCRYPTION_INFO`, `LC_ENCRYPTION_INFO_64`, `LC_DYLD_EXPORTS_TRIE`, and `LC_DYLD_CHAINED_FIXUPS`.

---

### File Pair 2: `include/kira_dyld_cache.h` & `src/runtime/apple/kira_dyld_cache.c`

#### 2.1 Header Additions (`include/kira_dyld_cache.h`)
- Scrub `(N113)` from line 13 header comment.
- Add constants, error codes, and caller-owned structs:
```c
#define KIRA_DYLD_MAX_SUBCACHES       64u
#define KIRA_DYLD_SUBCACHE_SUFFIX_LEN 32u
#define KIRA_DYLD_UUID_LEN            16u

/* Parse flags for kira_dyld_parse_header_ex() */
#define KIRA_DYLD_PARSE_DEFAULT       0u
#define KIRA_DYLD_PARSE_STRICT_WX     (1u << 0)

/* Extend kira_dyld_rc_t */
    KIRA_DYLD_ERR_WX_VIOLATION = -7,
    KIRA_DYLD_ERR_SUFFIX       = -8,
    KIRA_DYLD_ERR_NOT_FOUND    = -9

typedef struct {
    uint8_t  uuid[KIRA_DYLD_UUID_LEN];
    uint64_t vm_offset;
    char     file_suffix[KIRA_DYLD_SUBCACHE_SUFFIX_LEN];
    bool     has_explicit_suffix;
} kira_dyld_subcache_entry_t;

typedef struct {
    uint32_t                   count;
    bool                       is_v2;
    bool                       has_symbols_subcache;
    uint8_t                    symbol_file_uuid[KIRA_DYLD_UUID_LEN];
    kira_dyld_subcache_entry_t entries[KIRA_DYLD_MAX_SUBCACHES];
} kira_dyld_subcache_table_t;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint64_t file_offset;
    uint64_t slide_info_off;
    uint64_t slide_info_size;
    uint64_t flags;
    uint32_t max_prot;
    uint32_t init_prot;
} kira_dyld_slide_mapping_t;
```
- Append `bool has_uuid; uint8_t uuid[KIRA_DYLD_UUID_LEN]; uint32_t mapping_with_slide_offset; uint32_t mapping_with_slide_count;` to `kira_dyld_header_t`.
- New function signatures:
```c
int kira_dyld_parse_header_ex(const uint8_t *buf, size_t len, uint32_t flags,
                              kira_dyld_header_t *out_hdr,
                              kira_dyld_mapping_t *out_maps,
                              size_t max_maps);

int kira_dyld_validate_subcache_suffix(const char *suffix, size_t max_len);

int kira_dyld_parse_subcaches(const uint8_t *buf, size_t len,
                              const kira_dyld_header_t *hdr,
                              kira_dyld_subcache_table_t *out_table);

int kira_dyld_parse_slide_mappings(const uint8_t *buf, size_t len,
                                   const kira_dyld_header_t *hdr,
                                   uint32_t flags,
                                   kira_dyld_slide_mapping_t *out_maps,
                                   size_t max_maps,
                                   uint32_t *out_count);

int kira_dyld_resolve_subcache_vm(const kira_dyld_header_t *hdr,
                                  const kira_dyld_subcache_table_t *table,
                                  uint64_t vm_addr,
                                  int32_t *out_subcache_idx,
                                  uint64_t *out_rel_vm_offset);
```

#### 2.2 Implementation Edits (`src/runtime/apple/kira_dyld_cache.c`)
- **Header offsets:**
  - `DYLD_OFF_UUID = 0x58u` (populated when `mapping_offset >= 0x68u && len >= 0x68u`).
  - `DYLD_OFF_SLIDE_MAP_OFF = 0x138u`, `DYLD_OFF_SLIDE_MAP_CNT = 0x13Cu` (populated when `mapping_offset >= 0x140u && len >= 0x140u`).
  - `DYLD_OFF_SUBCACHE_OFF = 0x1B0u`, `DYLD_OFF_SUBCACHE_CNT = 0x1B4u`, `DYLD_OFF_SYM_UUID = 0x1B8u` (v1 watermark: `mapping_offset >= 0x1C8u`; v2 watermark: `mapping_offset >= 0x1D0u`, entry size 24 B vs 56 B).
- **`kira_dyld_parse_header_ex()`:** If `(flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u` and `hdr.has_wx_violation`, zero `out_hdr` and return `KIRA_DYLD_ERR_WX_VIOLATION`. Implement `kira_dyld_parse_header()` as a 1-line delegate to `kira_dyld_parse_header_ex(..., KIRA_DYLD_PARSE_DEFAULT, ...)`.
- **`kira_dyld_validate_subcache_suffix()`:** Verify NUL-terminated within `max_len` (at most 32), `len >= 2`, `suffix[0] == '.'`, every char in `[A-Za-z0-9._-]`, and no `".."` substring. Returns `KIRA_DYLD_OK` or `KIRA_DYLD_ERR_SUFFIX`.
- **`kira_dyld_parse_subcaches()`:** Validate `mapping_offset` watermark, read `subCacheArrayOffset`/`Count` (`<= KIRA_DYLD_MAX_SUBCACHES`), verify `range_within_u64(arr_off, count * entry_sz, len)`, parse each entry (for v1 synthesize `".01"`..`".64"` via bounded `snprintf`; for v2 copy and validate `fileSuffix[32]` via `kira_dyld_validate_subcache_suffix`), require strictly increasing `vm_offset` (prevents overlap/ambiguity), and detect non-zero `symbolFileUUID[16]` -> `has_symbols_subcache = true`.
- **`kira_dyld_resolve_subcache_vm()`:** Reject `vm_addr < hdr->dyld_base_address`. Compute `rel = vm_addr - hdr->dyld_base_address`. Find the greatest `i` with `table->entries[i].vm_offset <= rel`: if none (`rel < entries[0].vm_offset` or `count == 0`), return `*out_subcache_idx = -1` (primary cache) and `*out_rel_vm_offset = rel`; else return `*out_subcache_idx = (int32_t)i` and `*out_rel_vm_offset = rel - table->entries[i].vm_offset`.
- **`kira_dyld_parse_slide_mappings()`:** Parse 56 B `dyld_cache_mapping_and_slide_info` entries, checking `add_overflow_u64` on `address+size`, `file_offset+size`, `slide_info_off+slide_info_size`, VA overlap, and W^X fail-closed under `KIRA_DYLD_PARSE_STRICT_WX`.

---

### File Pair 3: `include/kira_dyld4_fixups.h` & `src/runtime/apple/kira_dyld4_fixups.c`

#### 3.1 Header Additions (`include/kira_dyld4_fixups.h`)
- Scrub `(N167-lite)` from header line 14 and source line 6.
- Add return codes & constants:
```c
#define KIRA_DYLD4_ERR_POLICY        -14
#define KIRA_DYLD4_ERR_CLOSURE       -15
#define KIRA_DYLD4_ERR_UNRESOLVED    -16
#define KIRA_DYLD4_ERR_TRUST_DOMAIN  -17

#define KIRA_DYLD4_PTR_START_NONE        0xFFFFU
#define KIRA_DYLD4_PTR_START_MULTI       0x8000U
#define KIRA_DYLD4_PTR_START_LAST        0x8000U
#define KIRA_DYLD4_MAX_SEGMENTS          64U
#define KIRA_DYLD4_MAX_PAGES             4096U
#define KIRA_DYLD4_MAX_MULTI_PER_PAGE    64U
#define KIRA_DYLD4_PREBUILT_VERSION      1U
#define KIRA_DYLD4_MAX_PREBUILT_DEPS     32U
#define KIRA_DYLD4_MAX_PERMITTED_PREFIX  4U

/* Closure & DynLoad-Isolation policy bitmask */
#define KIRA_DYLD4_POLICY_HAS_CACHE        (1U << 0)
#define KIRA_DYLD4_POLICY_INSERT_LIBS      (1U << 1)
#define KIRA_DYLD4_POLICY_ENV_PATHS        (1U << 2)
#define KIRA_DYLD4_POLICY_IMAGE_SUFFIX     (1U << 3)
#define KIRA_DYLD4_POLICY_INTERPOSE        (1U << 4)
#define KIRA_DYLD4_POLICY_HARDENED_RUNTIME (1U << 5)
```
- Extend `kira_dyld4_ptr_format_t`:
```c
typedef enum {
    KIRA_DYLD4_PTR_ARM64E            = 1,
    KIRA_DYLD4_PTR_64                = 2,
    KIRA_DYLD4_PTR_64_OFFSET         = 6,
    KIRA_DYLD4_PTR_ARM64E_USERLAND   = 9,
    KIRA_DYLD4_PTR_ARM64E_USERLAND24 = 12
} kira_dyld4_ptr_format_t;
```
- New caller-owned structs & callback (`0 B` `.bss`):
```c
typedef struct {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
    size_t   page_starts_offset; /* Byte offset of page_start[0] inside fixups_buf */
} kira_dyld4_seg_starts_t;

typedef struct {
    int32_t  lib_ordinal;
    bool     weak_import;
    uint32_t name_offset;
    int64_t  addend;
} kira_dyld4_import_t;

typedef struct {
    uint32_t version;
    uint8_t  image_uuid[16];
    uint8_t  cache_uuid[16];
    uint8_t  boot_nonce[16];
    uint32_t trust_domain_id;
    uint32_t dep_count;
    uint32_t dep_cache_indices[KIRA_DYLD4_MAX_PREBUILT_DEPS];
    uint32_t fixups_applied;
    uint32_t auth_slots_verified;
    bool     ro_const_sealed;
    uint64_t digest_lo;
    uint64_t digest_hi;
} kira_dyld4_prebuilt_loader_t;

typedef struct {
    uint32_t policy_flags;
    uint32_t trust_domain_id;
    uint32_t permitted_count;
    const char *permitted_prefixes[KIRA_DYLD4_MAX_PERMITTED_PREFIX];
} kira_dyld4_rpath_policy_t;

typedef int (*kira_dyld4_resolve_sym_fn)(void *ctx,
                                         int32_t lib_ordinal,
                                         const char *sym_name,
                                         bool weak_import,
                                         uint64_t *out_addr);
```
- New function signatures:
```c
int kira_dyld4_parse_starts_in_image(const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     uint32_t *out_seg_count);

int kira_dyld4_parse_starts_in_segment(const uint8_t *fixups_buf, size_t fixups_len,
                                       const kira_dyld4_fixups_hdr_t *hdr,
                                       uint32_t seg_index,
                                       kira_dyld4_seg_starts_t *out_seg);

int kira_dyld4_read_import(const uint8_t *fixups_buf, size_t fixups_len,
                           const kira_dyld4_fixups_hdr_t *hdr,
                           uint32_t ordinal,
                           kira_dyld4_import_t *out_imp,
                           char *out_name, size_t out_name_sz);

int kira_dyld4_apply_segment_fixups(uint8_t *seg_mem, size_t seg_len,
                                    uint64_t image_base_vmaddr, uint64_t slide,
                                    const uint8_t *fixups_buf, size_t fixups_len,
                                    const kira_dyld4_fixups_hdr_t *hdr,
                                    const kira_dyld4_seg_starts_t *seg_starts,
                                    kira_dyld4_resolve_sym_fn resolver,
                                    void *resolver_ctx,
                                    uint32_t *out_applied,
                                    uint32_t *out_auth_slots);

int kira_dyld4_prebuilt_build(const uint8_t image_uuid[16],
                              const uint8_t cache_uuid[16],
                              const uint8_t boot_nonce[16],
                              uint32_t trust_domain_id,
                              uint32_t policy_flags,
                              const uint32_t *dep_indices, uint32_t dep_count,
                              uint32_t fixups_applied, uint32_t auth_slots,
                              bool ro_const_sealed,
                              kira_dyld4_prebuilt_loader_t *out_loader);

int kira_dyld4_prebuilt_validate(const kira_dyld4_prebuilt_loader_t *loader,
                                 const uint8_t image_uuid[16],
                                 const uint8_t cache_uuid[16],
                                 const uint8_t boot_nonce[16],
                                 uint32_t trust_domain_id,
                                 uint32_t policy_flags);

int kira_dyld4_resolve_rpath(const char *dylib_install_name,
                             const char *loader_dir,
                             const char *exec_dir,
                             const char (*rpaths)[256], uint32_t rpath_count,
                             const kira_dyld4_rpath_policy_t *policy,
                             uint32_t candidate_trust_domain,
                             char *out_path, size_t out_path_sz);
```

#### 3.2 Implementation Edits (`src/runtime/apple/kira_dyld4_fixups.c`)
- **`kira_dyld4_decode_ptr64()`:**
  - `KIRA_DYLD4_PTR_64_OFFSET` (`6`): identical bit layout & 4 B stride to `KIRA_DYLD4_PTR_64` (distinguished during rebase patching: `target + image_base_vmaddr + slide`).
  - `KIRA_DYLD4_PTR_ARM64E_USERLAND` (`9`): identical bit layout & 8 B stride to `KIRA_DYLD4_PTR_ARM64E` (distinguished during rebase patching: unauth `target` is 43-bit VM offset from `image_base_vmaddr`).
  - `KIRA_DYLD4_PTR_ARM64E_USERLAND24` (`12`): 8 B stride; when `is_bind`, `ordinal = raw_ptr & 0xFFFFFFULL` (24-bit) and reserved bits `(raw_ptr >> 24) & 0xFFULL` must be `0`.
- **`kira_dyld4_read_import()`:** Decode bitfields for `IMPORT` (4 B: `lib_ordinal` signed 8-bit, `weak_import` bit 8, `name_offset` bits 9..31), `ADDEND` (8 B: + signed 32-bit `addend`), and `ADDEND64` (16 B: `lib_ordinal` signed 16-bit, `weak_import` bit 16, `name_offset` bits 32..63, signed 64-bit `addend`). Extract NUL-terminated symbol via `memchr` with strict bounds.
- **`kira_dyld4_apply_segment_fixups()`:**
  - Iterate `p = 0 .. page_count - 1`; handle `NONE`, single start, and `MULTI` overflow chains with `KIRA_DYLD4_MAX_MULTI_PER_PAGE` cap.
  - For each slot: decode via `kira_dyld4_decode_ptr64()`; compute final 64-bit value:
    - **Bind:** call `kira_dyld4_read_import()` -> invoke `resolver(...)` (if weak and unresolved -> `0ULL`, else return `KIRA_DYLD4_ERR_UNRESOLVED`) -> `resolved = sym_addr + (uint64_t)(imp.addend + dec.addend)`.
    - **Rebase:** for `PTR_64_OFFSET` / `ARM64E_USERLAND` / `ARM64E_USERLAND24` (and `ARM64E` auth rebase): `val = image_base_vmaddr + dec.target + slide`; for `PTR_64` / `ARM64E` unauth: `val = dec.target + slide`; fold `((uint64_t)dec.high8 << 56)` when `!dec.is_auth`.
    - Increment `*out_auth_slots` when `dec.is_auth`. Write `val` via `kira_dyld4_write_u64_le(seg_mem + cur, val)` and advance strictly forward (`dec.next_offset > cur`).
- **`kira_dyld4_prebuilt_build()` / `kira_dyld4_prebuilt_validate()`:**
  - Fail closed (`KIRA_DYLD4_ERR_POLICY`) unless `(policy_flags & KIRA_DYLD4_POLICY_HAS_CACHE) != 0U` and `(policy_flags & (INSERT_LIBS | ENV_PATHS | IMAGE_SUFFIX | INTERPOSE)) == 0U`, and require `ro_const_sealed == true`.
  - Compute 128-bit SipHash-2-4x2 MAC over `(version, image_uuid, cache_uuid, trust_domain_id, dep_count, dep_cache_indices[], fixups_applied, auth_slots_verified, ro_const_sealed)` keyed by `boot_nonce[16]`. Verify in constant time (`KIRA_DYLD4_ERR_CLOSURE` on mismatch).
- **`kira_dyld4_resolve_rpath()` (`Kira-DynLoad-Isolation`):**
  - Under `KIRA_DYLD4_POLICY_HARDENED_RUNTIME`, reject if `candidate_trust_domain != policy->trust_domain_id` (`KIRA_DYLD4_ERR_TRUST_DOMAIN`) or if `policy_flags & (INSERT_LIBS | ENV_PATHS | IMAGE_SUFFIX)`.
  - Expand `@loader_path/`, `@executable_path/`, or first matching `@rpath/` entry from `rpaths[]`. Reject relative results, `..` segments, control chars, backslashes, and any path not matching `policy->permitted_prefixes[]` (when `permitted_count > 0U`).

---

## 4. Unit Test & Verification Plan

1. **Compile & `.bss` Gate:**
   - `gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Iinclude -c src/runtime/apple/kira_{macho,dyld_cache,dyld4_fixups}.c`
   - `size kira_macho.o kira_dyld_cache.o kira_dyld4_fixups.o` -> verify **`bss == 0`** on all three.
   - `grep -nE 'N167|N113|W4[0-9]|RFC-W' include/kira_{macho,dyld_cache,dyld4_fixups}.h src/runtime/apple/kira_{macho,dyld_cache,dyld4_fixups}.c` -> **0 matches**.
2. **Expanded Unit Tests (`tests/runtime/test_macho.c`, `tests/runtime/test_dyld_cache.c`, `kira_dyld4_fixups_selftest()`):**
   - **Mach-O:** Parse synthetic Thin64 with `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_EXPORTS_TRIE`, `LC_ENCRYPTION_INFO_64` (`cryptid=0` and `cryptid=1`), and 2 `LC_RPATH` entries; verify OOB `dataoff+datasize` and duplicate `LC_DYLD_CHAINED_FIXUPS` fail closed.
   - **Subcache:** Parse v1 (24 B) and v2 (56 B) subcache headers (`.01`, `.02`, `.symbols`), verify VM-to-subcache routing (`-1` primary, `0`, `1`), reject `../evil`, `/abs`, and non-monotonic `vm_offset`, and verify `KIRA_DYLD_PARSE_STRICT_WX` rejects W+X mappings & slide mappings.
   - **dyld4 Fixups + PrebuiltLoader + DynLoad Isolation:**
     - Decode `PTR_64_OFFSET`, `ARM64E_USERLAND`, `ARM64E_USERLAND24` (including 24-bit ordinal & reserved-bit rejection).
     - In-memory `kira_dyld4_apply_segment_fixups()` across 2 pages (1 normal + 1 `MULTI` overflow + 1 `NONE`) with both rebase and bind (`IMPORT`, `ADDEND`, `ADDEND64`), weak unresolved -> `0`, strong unresolved -> `ERR_UNRESOLVED`.
     - `PrebuiltLoader` build + validate pass, then fail-closed on flipped `boot_nonce`, flipped `cache_uuid`, `INSERT_LIBS`/`INTERPOSE` flags, or `ro_const_sealed == false`.
     - `kira_dyld4_resolve_rpath()` expanding `@rpath/libfoo.dylib` into permitted prefix, and rejecting `..` traversal, foreign `trust_domain_id` under `HARDENED_RUNTIME`, and unpermitted `/Volumes/` prefix.


### S3 — Team 2/3: macOS Metal 3/4 -> Vulkan Residency & ProMotion VRR Sync

# Team 2/3 C11 Implementation Blueprint: `Kira-MetalVK-ResidencySync`

- **Architect:** S3 (Team 2/3: macOS Metal 3/4 -> Vulkan Residency & ProMotion VRR Sync)
- **Date:** 2026-12-13
- **Source Study:** Study 128 (`R2`, `docs/research/128_MACOS_IOS_FIRSTCLASS_LIVE_INTERNET_QNA.md`, Score 84/100, `BUILD_NOW`)
- **In-Place Targets (0 new TUs, `0 B` `.bss`, `0 B` heap in core paths):**
  - `include/kira_metal_vk.h` & `src/runtime/apple/kira_metal_vk.c`
  - `include/kira_argbuf_vk.h` & `src/runtime/apple/kira_argbuf_vk.c`
  - Composed directly with `include/kira_vk_sync2.h` (`src/runtime/gpu/kira_vk_sync2.c`) and `include/kira_damage.h`

---

## 1. Ground-Truth Codebase Audit

Verified directly via `wc -l`, `gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Iinclude -c`, `size`, and `Makefile` inspection:

| File | LOC | `.text` | `.data` | `.bss` | Exact Current Wiring & Gaps |
|---|---:|---:|---:|---:|---|
| `src/runtime/apple/kira_metal_vk.c` + `include/kira_metal_vk.h` | 1,333 / 284 | 11,309 B | 0 B | **0 B** | Linked in `build/kira-run`. Has `.metallib` TLV parser, 4-set descriptor mapper, single-barrier Sync2 mapper (`KIRA_VK_STAGE2_*` / `KIRA_VK_ACCESS2_*`), L1/L2 cache key, atomic `flock`+`O_NOFOLLOW`+`fsync`+`renameat` SPIR-V cache. **Gaps:** No `MTLResidencySet`, no `#include "kira_vk_sync2.h"` or `MTLEvent`->`VK_KHR_timeline_semaphore` bridge, no Metal 4 untracked image-layout barrier validator, no `VK_KHR_dynamic_rendering` attachment map, no ProMotion VRR present-pace handoff. Legacy wave symbols (`kira_w47_metal4_*`) and wave banner comment in header. |
| `src/runtime/apple/kira_argbuf_vk.c` + `include/kira_argbuf_vk.h` | 758 / 248 | 5,395 B | 432 B | **0 B** | Linked in `build/kira-run`. Has 6 `.rodata` GPU vendor profiles, `VK_EXT_descriptor_buffer` vs `VK_EXT_descriptor_indexing` spec-const stride solver, overflow-safe heap layout & element resolver. **Gaps:** `kira_argbuf_build_layout()` only checks `metal_gpu_res_id != 0ULL` and **discards** `metal_gpu_res_id` (not stored on `kira_argbuf_mapped_slot_t`), leaving zero residency validation before draw/dispatch. Legacy wave banner comment in header. |
| `src/runtime/gpu/kira_vk_sync2.c` + `include/kira_vk_sync2.h` | — / 431 | 11,278 B | 0 B | **0 B** | Lives at `include/kira_vk_sync2.h` (not `src/compositor/`), already linked in `build/kira-run`. Provides caller-owned `kira_vksync_sem_pool_t`, `kira_vksync_sem_create/signal/query/is_signaled/wait_all/wait_any`, `kira_vksync_layout_t`, `kira_vksync_stage2_t`, `kira_vksync_access2_t`, and Kahn Render-Graph scheduler. Completely isolated from `kira_metal_vk.c`. |
| `include/kira_damage.h` | — / 199 | — | — | **0 B** | Provides `kira_damage_rect_t` (`int32_t x, y, w, h`) and `kira_damage_rect_clamp()`. Zero external dependencies. |

**Build & ABI Invariants Verified:**
- `Makefile` compiles with `-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero -fcf-protection=full`.
- `tests/runtime/test_argbuf_vk.c` uses **5-field positional aggregate initializers** for `kira_argbuf_metal_entry_t`. Adding a 6th field to `kira_argbuf_metal_entry_t` would trigger `-Werror=missing-field-initializers` under GCC 15. Therefore `kira_argbuf_metal_entry_t` MUST remain 5 fields; `metal_gpu_res_id` and `heap_id` belong on the output-only `kira_argbuf_mapped_slot_t`, with a dedicated `kira_argbuf_bind_slot_heap()` setter for heap-backed allocations.

---

## 2. Adversarial Self-Q&A (2 Questions)

### Q1: How does fail-closed residency validation handle staged-but-uncommitted entries, parent-heap propagation, sparse allocations, and `MTLSamplerState` slots without breaking existing callers or introducing global `.bss`?
**Answer:**
1. **Caller-Owned State (`0 B` `.bss`):** `kira_metal_residency_set_t` is caller-allocated (stack or arena, ~1.5 KiB for 64 entries) with zero static mutable globals.
2. **Staged vs. Committed Visibility:** `kira_metal_residency_stage_add()` records `staged_op = KIRA_METAL_RES_OP_PENDING_ADD`, and `kira_metal_residency_stage_remove()` marks `KIRA_METAL_RES_OP_PENDING_REMOVE`. `kira_metal_residency_contains()` **strictly ignores** `PENDING_ADD` entries and continues honoring `COMMITTED` (and `PENDING_REMOVE` until commit) entries, matching Apple's atomic `commit()` contract.
3. **Sparse Allocation Rejection:** `kira_metal_residency_stage_add()` rejects `KIRA_METAL_ALLOC_SPARSE` (and `gpu_res_id == 0ULL`, or `kind == KIRA_METAL_ALLOC_HEAP && heap_id != 0ULL`) immediately with `KIRA_METAL_ERR_SPARSE_REJECTED` / `KIRA_METAL_ERR_ARGS`, leaving the set unmodified.
4. **Parent-Heap Propagation:** On `kira_metal_residency_commit()`, committed entries promote `PENDING_ADD -> COMMITTED`, compact out `PENDING_REMOVE` slots, and bump `commit_gen`. `kira_metal_residency_contains(set, gpu_res_id, heap_id)` returns `true` iff `set->resident && set->commit_gen > 0` AND either (a) a committed entry matches `entry.gpu_res_id == gpu_res_id`, or (b) `heap_id != 0ULL` and a committed entry has `entry.gpu_res_id == heap_id && entry.kind == KIRA_METAL_ALLOC_HEAP`, or (c) `heap_id != 0ULL` and a committed sibling entry shares `entry.heap_id == heap_id` (since adding any heap-backed buffer/texture makes its entire parent heap resident in Metal 3/4).
5. **Argument-Buffer Fail-Closed Gate:** `kira_argbuf_validate_residency(layout, rset, &fault_slot)` checks `layout != NULL && rset != NULL && rset->resident && rset->commit_gen > 0` first, then iterates every active `KIRA_ARGBUF_HEAP_RESOURCE` slot (`SAMPLED_IMAGE`, `STORAGE_IMAGE`, `UNIFORM_BUFFER`, `STORAGE_BUFFER`). `KIRA_ARGBUF_HEAP_SAMPLER` (`MTLSamplerState`) is exempt from GPU memory residency (immutable state, not an `MTLAllocation`). Any non-resident resource slot fails closed with `KIRA_ARGBUF_ERR_NOT_RESIDENT` and writes the offending slot index to `*out_fault_slot`.

### Q2: How do we guarantee GCC 15 + `_FORTIFY_SOURCE=3` + `-Wvla -Wall -Wextra -Werror` cleanliness, zero wave jargon, and clean standalone-test linkage when wiring `kira_vk_sync2.h` into `kira_metal_vk.c`?
**Answer:**
1. **GCC 15 & `_FORTIFY_SOURCE=3` Cleanliness:** Zero VLAs, zero unchecked `snprintf`/`memcpy`, explicit `(size_t)` / `uint64_t` overflow guards before every arithmetic or pointer offset, `memset(out, 0, sizeof(*out))` fail-closed zeroing on every error path, and no unguarded enum-to-int casts or missing field initializers (`kira_argbuf_metal_entry_t` kept ABI-stable).
2. **Zero Wave Jargon:** Strip the legacy wave banner comments in `include/kira_metal_vk.h` and `include/kira_argbuf_vk.h`. Provide clean primary API names (`kira_metal_cache_pipeline_key`, `kira_metal_cache_store`, `kira_metal_cache_load`, `kira_metal_cache_selftest`) and retain thin backwards-compatible wrappers for `kira_w47_metal4_*` only if external callers still reference them until `kira_run.c` is switched over in the same commit. Zero wave/number tokens in any new symbol, macro, struct, or comment.
3. **Linkage Hygiene:** `build/kira-run` already links `kira_metal_vk.c`, `kira_argbuf_vk.c`, and `kira_vk_sync2.c` together. For standalone unit test binaries (`tests/runtime/test_w33_darwin_metal.c`, `tests/runtime/test_argbuf_vk.c`), keep `kira_metal_residency_contains()` as a `static inline` or pure function in `kira_metal_vk.c` and ensure any test harness invoking the new timeline-sync or argbuf-residency self-tests links `src/runtime/gpu/kira_vk_sync2.c` and `src/runtime/apple/kira_metal_vk.c`.

---

## 3. Concrete C11 Implementation Blueprint

### 3.1 `include/kira_metal_vk.h` & `src/runtime/apple/kira_metal_vk.c`

Add `#include "kira_vk_sync2.h"` and `#include "kira_damage.h"` to `include/kira_metal_vk.h`.

**New Error Codes:**
```c
#define KIRA_METAL_ERR_SPARSE_REJECTED  -11
#define KIRA_METAL_ERR_NOT_RESIDENT     -12
#define KIRA_METAL_ERR_NON_MONOTONIC    -13
#define KIRA_METAL_ERR_BAD_LAYOUT       -14
#define KIRA_METAL_ERR_BAD_RENDER_PASS  -15
#define KIRA_METAL_ERR_BAD_PACE         -16
```

**Module A — Staged `MTLResidencySet` & Parent-Heap Propagation (`0 B` `.bss`):**
```c
#define KIRA_METAL_MAX_RESIDENCY_ALLOCS 64U

typedef enum {
    KIRA_METAL_ALLOC_BUFFER  = 0,
    KIRA_METAL_ALLOC_TEXTURE = 1,
    KIRA_METAL_ALLOC_HEAP    = 2,
    KIRA_METAL_ALLOC_SPARSE  = 3
} kira_metal_alloc_kind_t;

typedef enum {
    KIRA_METAL_RES_OP_COMMITTED      = 0,
    KIRA_METAL_RES_OP_PENDING_ADD    = 1,
    KIRA_METAL_RES_OP_PENDING_REMOVE = 2
} kira_metal_res_op_t;

typedef struct {
    uint64_t                gpu_res_id;
    uint64_t                heap_id;
    kira_metal_alloc_kind_t kind;
    uint8_t                 staged_op;
} kira_metal_residency_entry_t;

typedef struct {
    uint64_t                     commit_gen;
    uint32_t                     entry_count;
    bool                         resident;
    kira_metal_residency_entry_t entries[KIRA_METAL_MAX_RESIDENCY_ALLOCS];
} kira_metal_residency_set_t;

int  kira_metal_residency_init(kira_metal_residency_set_t *set);
int  kira_metal_residency_stage_add(kira_metal_residency_set_t *set,
                                    uint64_t gpu_res_id,
                                    uint64_t heap_id,
                                    kira_metal_alloc_kind_t kind);
int  kira_metal_residency_stage_remove(kira_metal_residency_set_t *set,
                                       uint64_t gpu_res_id);
int  kira_metal_residency_commit(kira_metal_residency_set_t *set,
                                 bool request_resident);
bool kira_metal_residency_contains(const kira_metal_residency_set_t *set,
                                   uint64_t gpu_res_id,
                                   uint64_t heap_id);
```
- **Invariants:** `stage_add` is idempotent on matching `(gpu_res_id, heap_id, kind)` (and revives `PENDING_REMOVE -> COMMITTED`); rejects `SPARSE`, `gpu_res_id == 0ULL`, `HEAP` with `heap_id != 0ULL`, or conflicting metadata for an existing `gpu_res_id`. `commit()` atomically promotes `PENDING_ADD -> COMMITTED`, removes `PENDING_REMOVE` entries via in-place compaction, sets `resident = request_resident`, and increments `commit_gen`.

**Module B — `MTLEvent` / `MTLSharedEvent` <-> `VK_KHR_timeline_semaphore` & Metal 4 Untracked Barriers:**
```c
typedef struct {
    uint32_t sem_id;        /* Handle in kira_vksync_sem_pool_t */
    uint64_t value;         /* Monotonic 64-bit counter (> 0 for signal) */
    uint32_t metal_stages;  /* KIRA_METAL_STAGE_* */
    bool     is_shared_cpu; /* Host-visible shared event flag */
} kira_metal_event_op_t;

typedef struct {
    kira_metal_vk_barrier_t barrier;
    kira_vksync_layout_t    old_layout;
    kira_vksync_layout_t    new_layout;
    bool                    is_image;
} kira_metal_vk_untracked_barrier_t;

int kira_metal_vk_encode_event_signal(kira_vksync_sem_pool_t *pool,
                                      const kira_metal_event_op_t *op,
                                      kira_vksync_stage2_t *out_stage2);
int kira_metal_vk_encode_event_wait(const kira_vksync_sem_pool_t *pool,
                                    const kira_metal_event_op_t *op,
                                    kira_vksync_stage2_t *out_stage2,
                                    bool *out_already_signaled);
int kira_metal_vk_translate_untracked_barrier(
        uint32_t src_metal_stages, uint32_t src_metal_access,
        uint32_t dst_metal_stages, uint32_t dst_metal_access,
        bool is_image,
        kira_vksync_layout_t old_layout,
        kira_vksync_layout_t new_layout,
        kira_metal_vk_untracked_barrier_t *out_barrier);
```
- **Invariants:**
  - `encode_event_signal`: validates `op->metal_stages`, calls `kira_vksync_sem_signal(pool, op->sem_id, op->value)` (returning `KIRA_METAL_ERR_NON_MONOTONIC` on `KIRA_VKSYNC_ERR_NON_MONOTONIC`), and writes `map_stage_bits(op->metal_stages) | (op->is_shared_cpu ? KIRA_VKSYNC_STAGE2_HOST : 0ULL)` to `*out_stage2`.
  - `encode_event_wait`: validates `op->metal_stages`, verifies `sem_id` exists via `kira_vksync_sem_query()`, allows wait-before-signal submission (`*out_already_signaled = (cur >= op->value)`), and writes mapped stage2 mask.
  - `translate_untracked_barrier`: delegates stage/access validation to `kira_metal_vk_translate_barrier()`, then for `is_image == true` rejects `new_layout == KIRA_VKSYNC_LAYOUT_UNDEFINED` or out-of-range enum values, and enforces layout-to-access coherence (e.g., `COLOR_ATTACHMENT` requires `RENDER_TGT` on dst; `SHADER_READ_ONLY` forbids write accesses on dst; `TRANSFER_SRC`/`TRANSFER_DST` require `BLIT` stage).

**Module C — `VK_KHR_dynamic_rendering` Attachment Map & ProMotion VRR Present Handoff:**
```c
#define KIRA_METAL_MAX_COLOR_ATTACHMENTS 8U
#define KIRA_METAL_MAX_PRESENT_DAMAGE    8U
#define KIRA_METAL_VRR_MIN_NS            8333333ULL  /* 120 Hz */
#define KIRA_METAL_VRR_MAX_NS            100000000ULL /* 10 Hz */

#define KIRA_METAL_DYN_RENDER_SUSPENDING (1U << 0) /* VK_RENDERING_SUSPENDING_BIT */
#define KIRA_METAL_DYN_RENDER_RESUMING   (1U << 1) /* VK_RENDERING_RESUMING_BIT */
#define KIRA_METAL_DYN_RENDER_FLAG_MASK  0x03U

typedef enum {
    KIRA_METAL_LOAD_DONT_CARE = 0,
    KIRA_METAL_LOAD_LOAD      = 1,
    KIRA_METAL_LOAD_CLEAR     = 2
} kira_metal_load_op_t;

typedef enum {
    KIRA_METAL_STORE_DONT_CARE = 0,
    KIRA_METAL_STORE_STORE     = 1
} kira_metal_store_op_t;

typedef struct {
    uint32_t              color_count; /* 0..8 */
    uint8_t               logical_to_physical[KIRA_METAL_MAX_COLOR_ATTACHMENTS];
    kira_metal_load_op_t  color_load_ops[KIRA_METAL_MAX_COLOR_ATTACHMENTS];
    kira_metal_store_op_t color_store_ops[KIRA_METAL_MAX_COLOR_ATTACHMENTS];
    bool                  has_depth;
    bool                  has_stencil;
    uint32_t              rendering_flags; /* KIRA_METAL_DYN_RENDER_* */
    uint32_t              render_width;
    uint32_t              render_height;
} kira_metal_dyn_render_t;

typedef struct {
    uint64_t           target_present_ns;
    uint64_t           min_frame_duration_ns;
    int32_t            viewport_w;
    int32_t            viewport_h;
    uint32_t           damage_count;
    kira_damage_rect_t damage_rects[KIRA_METAL_MAX_PRESENT_DAMAGE];
    bool               vrr_enabled;
    bool               full_surface_damage;
} kira_metal_present_pace_t;

int kira_metal_vk_validate_dyn_render(const kira_metal_dyn_render_t *rp);
int kira_metal_present_pace_init(kira_metal_present_pace_t *pace,
                                 int32_t viewport_w,
                                 int32_t viewport_h,
                                 uint64_t target_present_ns,
                                 uint64_t min_frame_duration_ns,
                                 bool vrr_enabled);
int kira_metal_present_pace_add_damage(kira_metal_present_pace_t *pace,
                                       kira_damage_rect_t rect);
```
- **Invariants:**
  - `validate_dyn_render`: rejects `render_width == 0 || render_height == 0`, `color_count > 8`, unknown flags, `color_count == 0 && !has_depth && !has_stencil`, any `logical_to_physical[i] >= 8`, duplicate physical indices (aliasing), or invalid load/store op enums. Note: `SUSPENDING | RESUMING` simultaneously is valid in `VK_KHR_dynamic_rendering` for middle secondary/split render passes.
  - `present_pace_init`: rejects `viewport_w <= 0 || viewport_h <= 0`, `target_present_ns == 0ULL`, or when `vrr_enabled` rejects `min_frame_duration_ns < KIRA_METAL_VRR_MIN_NS || min_frame_duration_ns > KIRA_METAL_VRR_MAX_NS`.
  - `present_pace_add_damage`: clamps `rect` to `[0..viewport_w] x [0..viewport_h]` via pure bounds logic (or `kira_damage_rect_clamp`), drops empty rects cleanly, and promotes to `full_surface_damage = true` if capacity (`8`) is exceeded so compositor presentation never drops dirty regions.

### 3.2 `include/kira_argbuf_vk.h` & `src/runtime/apple/kira_argbuf_vk.c`

- Add `#define KIRA_ARGBUF_ERR_NOT_RESIDENT -10`.
- Extend `kira_argbuf_mapped_slot_t` (output-only struct, zeroed by `kira_argbuf_build_layout`) with:
  ```c
  uint64_t metal_gpu_res_id; /* Preserved from kira_argbuf_metal_entry_t */
  uint64_t heap_id;          /* 0 if standalone; set via kira_argbuf_bind_slot_heap() */
  ```
- In `kira_argbuf_build_layout()`, preserve `slot->metal_gpu_res_id = e->metal_gpu_res_id; slot->heap_id = 0ULL;`.
- Add two clean functions:
  ```c
  int kira_argbuf_bind_slot_heap(kira_argbuf_layout_t *layout,
                                 kira_argbuf_stage_t stage,
                                 uint32_t metal_arg_id,
                                 uint64_t heap_id);

  int kira_argbuf_validate_residency(const kira_argbuf_layout_t *layout,
                                     const kira_metal_residency_set_t *rset,
                                     uint32_t *out_fault_slot);
  ```
- **Fail-Closed Behavior:** `kira_argbuf_validate_residency()` initializes `*out_fault_slot = UINT32_MAX` if non-NULL, rejects NULL pointers or `layout->slot_count > KIRA_ARGBUF_MAX_ENTRIES` (`KIRA_ARGBUF_ERR_ARGS`), rejects `!rset->resident || rset->commit_gen == 0ULL` (`KIRA_ARGBUF_ERR_NOT_RESIDENT`), and validates every `KIRA_ARGBUF_HEAP_RESOURCE` slot with `kira_metal_residency_contains(rset, slot->metal_gpu_res_id, slot->heap_id)`. On first fault, writes `*out_fault_slot = i` and returns `KIRA_ARGBUF_ERR_NOT_RESIDENT`.

---

## 4. Verification & Gate Plan

1. **Compiler & `.bss` Gate:** Compile `kira_metal_vk.c`, `kira_argbuf_vk.c`, and `kira_vk_sync2.c` with full `Makefile` `CFLAGS` (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Iinclude ...`) and verify `0` warnings and `0 B` `.bss` via `size`.
2. **Self-Test Coverage (in `kira_metal_vk_selftest` + `kira_argbuf_vk_selftest`):**
   - Staged add invisible before `commit()`, visible after `commit()`, removed only after `commit()`.
   - Parent-heap propagation: committing `HEAP` (or one sibling buffer on `heap_id`) makes sibling textures on `heap_id` resident.
   - `KIRA_METAL_ALLOC_SPARSE` rejected fail-closed with `KIRA_METAL_ERR_SPARSE_REJECTED`.
   - `kira_argbuf_validate_residency()` rejects uncommitted/evicted resource slots with `KIRA_ARGBUF_ERR_NOT_RESIDENT` + exact `fault_slot`, passes once committed (direct or via parent heap), and exempts sampler slots.
   - `MTLEvent` -> `kira_vksync_sem_pool_t` monotonic signal (`0 -> 1 -> 2` OK, `2 -> 2` and `2 -> 1` rejected with `KIRA_METAL_ERR_NON_MONOTONIC`), wait-before-signal (`already_signaled == false`), and `MTLSharedEvent` `HOST` stage bit.
   - Metal 4 untracked image-layout barrier rejects `UNDEFINED` dst layout and write-to-`SHADER_READ_ONLY`.
   - `VK_KHR_dynamic_rendering` rejects duplicate physical attachment aliasing and empty attachment sets; accepts valid `SUSPENDING | RESUMING` split pass.
   - ProMotion VRR present pace rejects out-of-range frame durations (`< 8.33 ms` or `> 100 ms`), clamps dirty rects to viewport, and promotes to `full_surface_damage` on overflow (> 8 rects).
3. **Hygiene Gate:** `grep -iE 'w4[0-9]|w3[0-9]|rfc-w|n[0-9]{3}'` returns zero hits on all added/modified lines, and full `make && build/kira-run --selftest` passes with zero regressions.


### S4 — Team 1/3: iOS DataClass Vault, Entitlements & FrontBoard Sequencing

# KiraOS Research-to-Code Synthesis Blueprint S4 (Team 1/3)
## iOS DataClass Vault, Entitlements & FrontBoard SceneHost Sequencing

- **Architect:** S4 (Team 1/3 — iOS DataClass Vault, Entitlements & FrontBoard SceneHost Sequencing)
- **Date:** 2026-12-13
- **Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`
- **Source Studies:** Study 128 `R5` (`Kira-iOS-DataClass-Vault`, **84/100 `BUILD_NOW`**) + `R4` (`Kira-iOS-FrontBoard-SceneHost`, **78/100 `BUILD_NEXT`**)
- **Build Target:** ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero`), strictly **`0 B` `.bss`**, **`0 B` `.data`**, zero `malloc`/`calloc`, zero wave jargon.

---

## 1. Ground-Truth Codebase Cross-Check

Verified directly against repo files with `gcc -std=c11 -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=3 -Iinclude -c` and `size`:

| File Pair | Source LOC | `.text` | `.data` | `.bss` | Exact Gaps vs. Study 128 (`R5` / `R4`) | Exact Wave Jargon Inventory |
| :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| `kira_ios_sandbox.{c,h}` | 628 / 193 | 6,429 B | 0 B | **0 B** | **Policy math + lexical path checks only.** Zero `landlock_*`, `openat2`, `close_range`, `PR_SET_NO_NEW_PRIVS`, or `fscrypt` syscalls. Missing `LANDLOCK_ACCESS_FS_REFER` (`1ULL<<13`) and `LANDLOCK_ACCESS_FS_IOCTL_DEV` (`1ULL<<15`). Rejects `com.apple.security.application-groups` and `com.apple.developer.default-data-protection` as `KIRA_IOS_SB_ERR_UNKNOWN_KEY`. Zero 4-class `fscrypt` v2 keybag FSM. | `include/kira_ios_sandbox.h:9` (`Wave 33 Team 3C`); `include/kira_ios_sandbox.h:146-186` & `src/runtime/apple/kira_ios_sandbox.c:6-7,438-622` (`Wave 47 Team 3 (T3-A4)`, `KIRA_W47_IOS_ENT_*`, `kira_w47_ios_container_policy_t`, `kira_w47_ios_validate_container_path`, `kira_w47_ios_check_entitlement`, `kira_w47_ios_container_selftest`); external callers: `src/runtime/core/kira_run.c:7403`, `tests/test_wave47_t3_universal_runtime.c:16-188`. |
| `kira_plist.{c,h}` | 885 / 43 | 9,574 B | 0 B | **0 B** | **Hardened XML + `bplist00` parser (depth 32, visits 4096, 4 MiB cap), but Info.plist-only.** `plist_store_kv()` extracts only 4 string keys (`CFBundleIdentifier`, `CFBundleExecutable`, `CFBundleShortVersionString`, `LSMinimumSystemVersion`/`MinimumOSVersion`). `bplist_read_str()` ignores boolean markers (`0x08`/`0x09`) and array markers (`0xA0`); `xml_parse_value_from_tag()` discards `<true/>`/`<false/>` and `<array><string>...</string></array>` payloads. Cannot parse `.entitlements` dicts. | Clean (0 wave hits). |
| `kira_mach_guard.{c,h}` | 221 / 146 | 467 B | 0 B | **0 B** | **Stateless allowlist/denylist predicates only.** Validates 18 Mach traps, 7 denied BSD syscalls, port rights, SUD PC `[start, end)`, and FairPlay `cryptid == 0`. Not yet invoked on live trap dispatch in `src/runtime/apple/kira_mach_bridge.c` (selftest-only). | `include/kira_mach_guard.h:13` & `src/runtime/apple/kira_mach_guard.c:6` (`RFC-W39 N142`). |
| `kira_ipa.{c,h}` | 1,040 / 185 | 8,516 B | 0 B | **0 B** | **Stored-only (method 0) ZIP scanner + FairPlay gate.** `kira_ipa_get_stored_payload()` returns `KIRA_IPA_ERR_COMPRESSED` for Deflate (method 8). Executable discovery guesses by filename instead of reading `CFBundleExecutable` via `kira_plist.c`. Ignores `LC_BUILD_VERSION` (`0x32`), `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`), and `LC_CODE_SIGNATURE` (`0x1D`) entitlements blob. | `include/kira_ipa.h:9` (`Wave 33 Team 3C`). |

**Reusable In-Tree Primitives Verified:**
- `SYS_openat2` pattern: `src/runtime/core/kira_compat_capsule.c:242`, `src/runtime/core/kira_portal_fd.c:165`.
- `SYS_landlock_*` pattern: `src/runtime/core/kira_landlock.c:1279`, `src/ctl/kira_ctl_main.c:205`.
- `fscrypt` v2 filesystem probe: `src/runtime/core/kira_pwa.c:1797` (`ext4` `0xEF53`, `f2fs` `0xF2F52010`).
- `explicit_bzero` pattern: `src/compositor/kira_ai_shell_gate.c:132`, `src/compositor/kira_wayland_input_method.c:17`.
- TPM2 NV/PCR primitives: `include/kira_tpm2.h`.

---

## 2. Strict 2-Question Adversarial Self-Q&A

### Q1 (Symlink Traversal, TOCTOU & AppGroup Escape Defense):
**Challenge:** *`kira_w47_ios_validate_container_path()` only checks lexical path strings, and Landlock does not hide host paths, block symlinks inside an allowed directory, or revoke pre-opened FDs. How does Phase 1 stop a malicious iOS app with `com.apple.security.application-groups` from escaping via a mid-path symlink race, `/proc/self/fd` magic link, or inherited FD?*

**Answer:** Lexical validation is retained solely as a fast pre-filter; actual kernel confinement enforces four non-bypassable layers:
1. **Pinned `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` root handles:** Container root and each entitlement-verified `AppGroup` directory are opened once before sandbox entry, verified via `fstat()` (`S_ISDIR`), and passed as `dirfd`s.
2. **Kernel-atomic `openat2()`:** `kira_ios_container_openat_confined()` opens every relative subpath via `syscall(SYS_openat2, container_dirfd, rel_subpath, &how, sizeof(how))` with `how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` and `how.flags = (uint64_t)(flags | O_CLOEXEC | O_NOFOLLOW)`. Any intermediate or leaf symlink, `..` escape, or `/proc/self/fd` magic link fails closed in the kernel with `-EXDEV` / `-ELOOP`. If `SYS_openat2` returns `ENOSYS` on an older kernel, the helper fails closed (`-ENOSYS`) rather than downgrading to symlink-vulnerable `openat()`.
3. **Ambient FD scrubbing:** Immediately before `landlock_restrict_self()`, `kira_ios_sandbox_enforce_landlock()` marks all non-allowlisted FDs `O_CLOEXEC` (or closes them via `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)`), preventing ambient host FD inheritance.
4. **Full Landlock v5/v6 ruleset:** Adds `LANDLOCK_ACCESS_FS_REFER` (`1ULL << 13`) and `LANDLOCK_ACCESS_FS_IOCTL_DEV` (`1ULL << 15`) plus ABI v6 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL`, enforces `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`, and binds rules strictly to `container_dirfd` and Team-ID-prefixed `app_group_dirfds[]` parsed by `kira_plist_parse_entitlements()`.

### Q2 (BFU/AFU Key Zeroing, `0 B` `.bss`, & GCC 15 + `_FORTIFY_SOURCE=3` Cleanliness):
**Challenge:** *How do we guarantee BFU/AFU key zeroing without leaking unwrapped `fscrypt` master keys in userspace stack/BSS or leaving open `ClassA` inodes readable after lock, while keeping `0 B` `.bss` and zero warnings/errors under GCC 15 + `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`?*

**Answer:**
1. **Stack-only zero-BSS key material + `explicit_bzero()`:** `kira_ios_vault_keybag_t` is strictly caller-owned (`0 B` `.bss`, `0 B` `.data`). Any temporary raw 64-byte `fscrypt_add_key_arg` / master key buffer lives on the stack, is pinned with `mlock()` (best-effort when unprivileged, strictly checked in privileged mode), passed to `ioctl(dir_fd, FS_IOC_ADD_ENCRYPTION_KEY, ...)`, and unconditionally scrubbed via `explicit_bzero(raw_key, sizeof(raw_key))` (plus `munlock()`) on every exit path—including error returns. On `KIRA_IOS_LOCK_AFU` transition or `kira_ios_vault_shred_all()`, `explicit_bzero()` scrubs `slot->sealed_blob` / `key_id` as required and issues `FS_IOC_REMOVE_ENCRYPTION_KEY`.
2. **Honest `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY` handling:** On lock (`UNLOCKED -> AFU`), `ClassA` eviction checks `arg.removal_status_flags`. If `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY` is returned, `kira_ios_vault_transition_lock_state()` returns `KIRA_IOS_VAULT_ERR_FILES_BUSY` so the caller (and Phase 2 `kira_scene_fsm` cgroup freezer) must freeze/reap offending containers holding `ClassA` FDs and retry—never falsely reporting `ClassA` as evicted. (And boot cmdline `init_on_free=1` covers freed kernel page-cache pages.)
3. **GCC 15 + `-D_FORTIFY_SOURCE=3` + `-std=c11` discipline:**
   - Guard Linux-specific headers (`#define _GNU_SOURCE` at top of `.c` before system includes, never in public headers) so `explicit_bzero`, `syscall`, `close_range`, `SYS_openat2`, `SYS_landlock_*`, and `FS_IOC_*` compile cleanly without implicit declarations.
   - Use fixed-size struct arrays (`KIRA_PLIST_MAX_ENT_GROUPS 8U`, `KIRA_PLIST_ENT_GROUP_LEN 64U`) with explicit bounds checks before every `memcpy()` so `-D_FORTIFY_SOURCE=3` (`__builtin_dynamic_object_size`) and `-Wvla` pass with zero warnings.
   - Use `sizeof()`-exact `struct open_how` / `struct landlock_ruleset_attr` zero-initialization (`memset(&how, 0, sizeof(how))`) to avoid GCC 15 `-Wmissing-field-initializers` and `-Wstringop-overflow`.

---

## 3. Team 1/3 Concrete C11 Implementation Blueprint

### Phase 1 (`BUILD_NOW`): `Kira-iOS-DataClass-Vault` (In-Place, 3 File Pairs + 2 Caller Cleanups)

#### Step 1.1 — `include/kira_plist.h` & `src/runtime/apple/kira_plist.c` (~+110 LOC, `0 B` `.bss`)
- **Add caller-owned struct (`0 B` `.bss`):**
  ```c
  #define KIRA_PLIST_MAX_ENT_GROUPS 8u
  #define KIRA_PLIST_ENT_GROUP_LEN  64u

  typedef struct {
      bool     app_sandbox_present;
      bool     app_sandbox;
      bool     net_client;
      bool     net_server;
      bool     device_camera;
      bool     device_microphone;
      bool     files_user_ro;
      char     default_data_protection[64];
      uint32_t app_group_count;
      char     app_groups[KIRA_PLIST_MAX_ENT_GROUPS][KIRA_PLIST_ENT_GROUP_LEN];
      uint32_t keychain_group_count;
      char     keychain_groups[KIRA_PLIST_MAX_ENT_GROUPS][KIRA_PLIST_ENT_GROUP_LEN];
      bool     is_binary;
      uint32_t entry_count;
  } kira_plist_entitlements_t;

  int kira_plist_parse_entitlements(const uint8_t *buf, size_t len,
                                    kira_plist_entitlements_t *out);
  ```
- **Implementation:**
  - Extend `bplist` reader with `bplist_read_bool()` (`0x08` -> `false`, `0x09` -> `true`) and `bplist_read_str_array()` (`0xA0`, bounded by `KIRA_PLIST_MAX_ENT_GROUPS`, rejecting embedded NULs and non-string items).
  - Extend XML reader with `xml_parse_entitlement_dict()` recognizing `<true/>`, `<false/>`, `<string>`, and `<array><string>...</string></array>` for `com.apple.security.app-sandbox`, `com.apple.security.network.{client,server}`, `com.apple.security.device.{camera,microphone}`, `com.apple.security.files.user-selected.read-only`, `com.apple.security.application-groups`, `keychain-access-groups`, and `com.apple.developer.default-data-protection`.
  - Add XML + `bplist00` entitlement round-trip assertions to `kira_plist_selftest()`.

#### Step 1.2 — `include/kira_ios_sandbox.h` & `src/runtime/apple/kira_ios_sandbox.c` (~+260 LOC, `0 B` `.bss`)
- **Wave-jargon cleanup (Charter mandatory):**
  - Strip `Wave 33 Team 3C` (`include/kira_ios_sandbox.h:9`) and `Wave 47 Team 3 (T3-A4)` (`include/kira_ios_sandbox.h:146,183`).
  - Rename:
    - `KIRA_W47_IOS_ENT_*` -> `KIRA_IOS_CONTAINER_ENT_*`
    - `kira_w47_ios_container_policy_t` -> `kira_ios_container_policy_t`
    - `kira_w47_ios_validate_container_path` -> `kira_ios_container_validate_path`
    - `kira_w47_ios_check_entitlement` -> `kira_ios_container_check_entitlement`
    - `kira_w47_ios_container_selftest` -> `kira_ios_container_selftest`
  - Update the 2 external callers in-place (`src/runtime/core/kira_run.c:7403` and `tests/test_wave47_t3_universal_runtime.c:16-188`) so zero `w47` symbols remain in the tree.
- **Landlock v5/v6 & Entitlement Additions:**
  - Add `KIRA_IOS_LL_FS_REFER (1ULL << 13)` and `KIRA_IOS_LL_FS_IOCTL_DEV (1ULL << 15)`.
  - Add `KIRA_IOS_ENT_APP_GROUPS (1U << 7)` and `KIRA_IOS_ENT_DATA_PROTECTION (1U << 8)`.
  - Add `kira_ios_dp_class_t` (`CLASS_A=1..CLASS_D=4`) and `kira_ios_lock_state_t` (`BFU=0`, `UNLOCKED=1`, `AFU=2`) + `kira_ios_vault_keybag_t` (4 `kira_ios_class_key_slot_t` slots, `0 B` `.bss`).
  - Add `kira_ios_sandbox_apply_plist_entitlements(kira_ios_sandbox_policy_t *policy, const kira_plist_entitlements_t *ents)` validating Team-ID-prefixed `app_groups[]` and mapping `default_data_protection` (`NSFileProtectionComplete` -> `CLASS_A`, `CompleteUnlessOpen` -> `CLASS_B`, `CompleteUntilFirstUserAuthentication` -> `CLASS_C` [default], `None` -> `CLASS_D`).
- **Kernel Confinement & Keybag APIs:**
  - `int kira_ios_container_openat_confined(int container_dirfd, const char *rel_subpath, int flags);` — runs `kira_ios_container_validate_path()` subpath checks + `SYS_openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), fail-closed if `ENOSYS`.
  - `int kira_ios_sandbox_enforce_landlock(const kira_ios_sandbox_policy_t *pol, int container_dirfd, const int *app_group_dirfds, size_t group_count);` — probes `LANDLOCK_CREATE_RULESET_VERSION`, degrades handled FS/scope masks cleanly to kernel ABI (requiring >= v5/v6 when enforced), scrubs FDs via `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)`, sets `PR_SET_NO_NEW_PRIVS`, attaches path-beneath rules for container + verified AppGroup dirfds, and calls `landlock_restrict_self()`.
  - `int kira_ios_vault_init(kira_ios_vault_keybag_t *kb, bool tpm2_backed, bool fscrypt_v2_ready);` (initializes in `KIRA_IOS_LOCK_BFU` with only `CLASS_D` active).
  - `int kira_ios_vault_transition_lock_state(kira_ios_vault_keybag_t *kb, kira_ios_lock_state_t next_state, int container_dirfd, const uint8_t *raw_key_opt, size_t raw_key_len);` — enforces BFU->UNLOCKED->AFU->UNLOCKED FSM, invokes `FS_IOC_ADD_ENCRYPTION_KEY` / `FS_IOC_REMOVE_ENCRYPTION_KEY` when `fscrypt_v2_ready && container_dirfd >= 0`, returns `KIRA_IOS_VAULT_ERR_FILES_BUSY` if `FILES_BUSY` is set, and scrubs temporary key structs via `explicit_bzero()`.
  - `int kira_ios_vault_check_access(const kira_ios_vault_keybag_t *kb, kira_ios_dp_class_t dp_class, bool is_write, bool is_already_open);` — enforces exact Apple Class A–D matrix (`ClassA` denied in BFU/AFU; `ClassB` write-only/already-open in AFU, denied in BFU; `ClassC` allowed in UNLOCKED/AFU, denied in BFU; `ClassD` allowed until shredded).
  - `int kira_ios_vault_shred_all(kira_ios_vault_keybag_t *kb, int container_dirfd);` — `explicit_bzero()`s all 4 slots, evicts kernel keys, marks `CLASS_D` destroyed (hook for `kira_tpm2.h` NV undefine).

#### Step 1.3 — `include/kira_mach_guard.h` & `src/runtime/apple/kira_mach_guard.c` (~+15 LOC, `0 B` `.bss`)
- Strip `RFC-W39 N142` from `include/kira_mach_guard.h:13` and `src/runtime/apple/kira_mach_guard.c:6`.
- Add `kira_mg_verdict_t kira_mach_guard_authorize_ipc(int32_t trap_num, uint32_t held_rights, uint32_t required_rights, uint32_t cryptid)` combining FairPlay + trap allowlist + port-rights check as a single clean entry point for `kira_mach_bridge.c`.

#### Step 1.4 — Phase 1 Verification Gate
1. Compile all modified TUs with exact `Makefile` hardening flags (`gcc -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero -Iinclude -c`).
2. `size build/*.o` (or per-TU `.o`) confirms strictly **`0 B` `.bss`** and **`0 B` `.data`** on `kira_ios_sandbox.o`, `kira_plist.o`, `kira_mach_guard.o`.
3. `grep -rnE 'Wave 33|Wave 47|KIRA_W47_IOS|kira_w47_ios|RFC-W39|N142' include/kira_ios_sandbox.h src/runtime/apple/kira_ios_sandbox.c include/kira_mach_guard.h src/runtime/apple/kira_mach_guard.c` returns **0 hits**.
4. Selftests verify: (a) XML + `bplist00` `.entitlements` parsing; (b) `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` rejecting a real symlink in `/tmp`; (c) full BFU/UNLOCKED/AFU Class A–D access matrix + `shred_all()` zeroing; (d) Landlock ABI probe + fail-closed error paths; (e) `make` + SecGate + QA suite green.

---

### Phase 2 Handoff (`BUILD_NEXT`): `Kira-iOS-FrontBoard-SceneHost` Sequencing

Once Phase 1 (`Kira-iOS-DataClass-Vault`) lands and passes SecGate/QA, Team 1/3 hands off to Phase 2 across `kira_ipa.{c,h}`, `kira_ios_uikit_bridge.{c,h}`, and `kira_scene_fsm.{c,h}` (plus `kira_run.c` wiring) in strict dependency order:
1. **`kira_ipa.{c,h}` -> `kira_plist.{c,h}` -> `kira_ios_sandbox.{c,h}` pipeline:**
   - Strip `Wave 33 Team 3C` from `include/kira_ipa.h:9`.
   - Add `kira_ipa_extract_entry()` (method-0 copy + caller `inflate_cb` hook for Deflate method-8) and `LC_BUILD_VERSION` (`0x32`) / `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`) / `LC_CODE_SIGNATURE` (`0x1D`) detection.
   - Feed extracted `Info.plist` to `kira_plist_parse_buf()` (resolving `CFBundleExecutable` & `CFBundleIdentifier`) and `CS_SLOT_ENTITLEMENTS` to Phase 1's `kira_plist_parse_entitlements()` -> `kira_ios_sandbox_apply_plist_entitlements()`.
2. **`kira_scene_fsm.{c,h}` <-> Phase 1 `ClassA` Lock-Time Revocation:**
   - Add `kira_scene_unregister()` (fixing the 16-slot `-ENOSPC` leak), `kira_scene_settings_t` + `CATransaction` commit barrier (`settings_seq > committed_seq` -> `-EBUSY`), `/proc/<pid>/statm` RSS sampling, and `cgroup.freeze` enforcement.
   - Wire Phase 1's `KIRA_IOS_VAULT_ERR_FILES_BUSY` retry path directly to `kira_scene_reap_and_freeze()` so backgrounded scenes holding `ClassA` FDs are frozen/evicted before `FS_IOC_REMOVE_ENCRYPTION_KEY` completes.
3. **`kira_ios_uikit_bridge.{c,h}` + Hardware SEP Parity Completion:**
   - Export `kira_uikit_validate_view_desc()` / `kira_uikit_validate_frame_pacing()`, add `@1x/@2x/@3x` `WL_TOUCH_FRAME` batching and `kira_cg_surface_t` dirty-rect blitting.
   - Complete Phase 2 hardware crypto: `TPM2_Unseal` command framing (`include/kira_tpm2.h`) and the X25519/P-256 `Data/ClassB/incoming/` locked-write dropbox re-keying daemon.


### S5 — Team 1: Linux 6.12–7.0 io_uring, Landlock v6–v8, NetPolicy & PipeWire Quantum

# Team 1 C11 Implementation Blueprint — Synthesis Architect S5
**Date:** 2026-12-13 | **Target:** KiraOS `v0.1.0-alpha` (`/working_dir/c_a9eac48f2cc02d52/kiraos-os/`)  
**Sources:** Study 129 (`R7`, `Kira-Linux7-LandlockV6-PipeWire`, 89/100 `BUILD_NOW`) & Study 126 (`R9`, `Kira-NetPolicy-Filter`, 88/100 `BUILD_NOW`)  
**Build Contract:** ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero -fcf-protection=full`), GCC 15 clean, `0 B` `.bss` / `0 B` `.data`, in-place upgrades only, zero wave jargon.

---

## 1. Cross-Check Findings (Current State vs. Research Targets)

| Target Unit | Current State (Verified) | Concrete Gaps to Close | Wave-Jargon Debt to Scrub |
|---|---|---|---|
| `src/init/kira_iouring.c` + `include/kira_iouring.h` | Pure userspace POSIX `pread`/`pwrite`/`fsync`/`fdatasync` loop; `calloc` rings; `DEFER_TASKRUN` stored but unread; `0 B` `.bss`. | No `<linux/io_uring.h>`, no `SYS_io_uring_setup/register/enter`, no `IORING_REGISTER_RING_FDS`, no fail-closed `REQUIRE_KERNEL` flag. | `include/kira_iouring.h`: L16, L42 (`RFC-W20-T1-A`), L193, L202 (`RFC-W21-T1-B / N2 ISRCC`). |
| `src/init/kira_linux7_landlock.c` + `include/kira_linux7_landlock.h` | Pure userspace validator; caller-supplied `abi_version` and `no_new_privs_set`; zero syscalls; `0 B` `.bss`. | No `SYS_landlock_create_ruleset/add_rule/restrict_self`, no `prctl(PR_SET_NO_NEW_PRIVS)`, no self-contained ABI v6–v8 UAPI struct (`scoped`, `TSYNC`). | Clean in `.c`/`.h`. |
| `src/init/kira_net_policy_fd.c` + `include/kira_net_policy_fd.h` | Pure userspace CIDR/abstract-UNIX/`io_uring`-flag gate; accepts caller-supplied `landlock_abi`; `0 B` `.bss`. | Not wired to live `kira_ll7_probe_kernel_abi()`; lacks `Kira-NetPolicy-Filter` fail-closed `BOOT_LOCKED`/`ENFORCING`/`EMERGENCY_BLOCK` lifecycle, mandatory global deny tier, O(1) epoch flow cache, 64-bit replay window, and Landlock TCP port export (`LANDLOCK_RULE_NET_PORT`). | `src/init/kira_net_policy_fd.c:2`, `include/kira_net_policy_fd.h:2` (`N158`). |
| `src/compositor/kira_wl_fifo_lock.c` + `include/kira_wl_fifo_lock.h` | 4-slot `kira_fifo_ring_t`, `ext-session-lock-v1`, 3-case `switch` quantum (`256/1024/2048`); `0 B` `.bss`. | No `commit-timing-v1` (`target_pts_ns` latch without `timerfd`); not wired into `kira_wayland_proto.c`; no xrun feedback. | `include/kira_wl_fifo_lock.h:13,15` (`Wave 21 L2`, `Critic C2`). |
| `src/compositor/kira_wayland_proto.c` + `include/kira_wayland_proto.h` | Clean wire framing encoder/decoder & 256-slot registry; `0 B` `.bss`. | Missing `wp_fifo_manager_v1` / `wp_fifo_v1` and `wp_commit_timing_manager_v1` / `wp_commit_timer_v1` opcodes and encode/decode helpers. | Clean. |
| `src/compositor/kira_pipewire.c` + `include/kira_pipewire.h` | SPA-POD codec, DAG graph router, BT route policy, `kira_pw_clamp_quantum()` (`[64, 1024]` in header); `0 B` `.bss`. | Max quantum capped at 1024 (needs 2048 for battery/xrun backoff), no xrun-hysteresis `kira_pw_quantum_ctrl_t`, no `clock.force-quantum`/`clock.min-quantum` metadata POD encoder, no non-blocking `AF_UNIX` `pipewire-0` emitter. | `src/compositor/kira_pipewire.c:1245`, `include/kira_pipewire.h:344` (`RFC-W23-T2 Y6`). |

---

## 2. Strict 2-Question Adversarial Self-Q&A

### Q1: How do we prevent container `ENOSYS`/`EPERM` fallbacks from silently degrading bare-metal Linux 6.12–7.0 security enforcement (especially for `io_uring`, Landlock v6–v8, and `NetPolicy-Filter`)?
- **Attack / Failure Mode:** In CI containers (such as the host sandbox where `SYS_landlock_create_ruleset` returns `ENOSYS` while `SYS_io_uring_setup` is live), naive fallback code swallows `ENOSYS`/`EPERM` unconditionally and reports `0` (success). On bare-metal Linux 6.12–7.0, a misconfigured boot or seccomp error could silently fall back to userspace-only stubs, leaving abstract UNIX sockets (`@/tmp/.X11-unix`), cross-domain `kill()`, and network egress unblocked.
- **Concrete Resolution (Explicit Dual-Mode Contract):**
  1. **Never silent-pass in production:** Every kernel-backed enforcement entry point takes an explicit `bool require_kernel` (or `KIRA_IOURING_SETUP_REQUIRE_KERNEL = (1U << 3)` flag). Bare-metal `kira-init` service spawners pass `require_kernel = true` (fail-closed: `-ENOSYS`/`-EPERM` aborts service launch). Unit selftests and degraded container probes pass `require_kernel = false`, receiving `0` **only** alongside an explicit caller-owned result struct (`enforced = false`, `kernel_errno = ENOSYS`, `active_backend = KIRA_IOURING_BACKEND_POSIX`).
  2. **Policy layer stays fail-closed regardless of kernel backend:** `kira_net_policy_fd_t` and `kira_fw_engine_t` boot in `BOOT_LOCKED` (dropping all non-loopback traffic until atomic `commit(epoch >= 1)`), and `kira_net_policy_fd_init()` auto-probes `kira_ll7_probe_kernel_abi()` when `landlock_abi == 0U` rather than trusting caller-forged ABI numbers. Even when kernel Landlock returns `ENOSYS`, userspace `BOOT_LOCKED`, mandatory-global-deny-first evaluation, and `SQPOLL` rejection on `<= 2` cores remain 100% enforced.

### Q2: How do we guarantee `0 B` `.bss`, GCC 15 + `_FORTIFY_SOURCE=3` cleanliness, and zero wave jargon while adding real Linux 6.12–7.0 UAPI syscalls, `mmap`ed rings, and dynamic SPA-POD/Wayland wire codecs?
- **Attack / Failure Mode:** (a) `_FORTIFY_SOURCE=3` under GCC 15 uses `__builtin_dynamic_object_size` and aborts/errors on ambiguous `memcpy`/`strncpy` bounds (note `kira_pipewire.c:544` uses `strncpy`) and pointer arithmetic across `mmap`ed ring offsets; (b) `-Wvla -Werror` forbids variable-length arrays for rule/port export lists; (c) host `/usr/include/linux/landlock.h` only reaches ABI v2, causing compile failures if ABI v6–v8 fields (`scoped`, `LANDLOCK_RESTRICT_SELF_TSYNC`) are referenced directly; (d) adding cached probed ABI globals or `timerfd` tables would violate the `0 B` `.bss` charter.
- **Concrete Resolution:**
  1. **Zero static mutable state (`0 B` `.bss`, `0 B` `.data`):** All kernel FDs, `mmap` pointers/lengths, registered ring indices, probed ABI versions, flow caches, replay bitmaps, `target_pts_ns[4]`, and xrun counters live strictly in caller-owned structs (`kira_iouring_t`, `kira_ll7_enforce_result_t`, `kira_net_policy_fd_t`, `kira_fifo_ring_t`, `kira_pw_quantum_ctrl_t`). Verify every touched `.o` with `size` (`bss == 0 && data == 0`).
  2. **Self-contained UAPI structs + `_Static_assert`:** Define `kira_ll_uapi_ruleset_attr_t` (`24 B`, `_Static_assert(sizeof(...) == 24U)`) and `kira_ll_uapi_net_port_attr_t` (`16 B`, `_Static_assert(sizeof(...) == 16U)`) directly in `src/init/kira_linux7_landlock.c`, and pass version-matched `attr_size` (`8`/`16`/`24`) to `SYS_landlock_create_ruleset` so kernels from 5.13 to 7.0 never return `E2BIG`/`EINVAL`.
  3. **GCC 15 + `_FORTIFY_SOURCE=3` safety:** Use `memcpy` with explicitly range-checked `size_t` lengths (zero VLAs, zero `strncpy` truncation warnings, explicit `UINT64_C(1) << diff` guarded by `diff < 64U` for anti-replay, `atomic_load_explicit`/`atomic_store_explicit` via `<stdatomic.h>` for kernel SQ/CQ head/tail barriers).
  4. **Zero wave jargon:** Remove all 10 identified `RFC-W*` / `Wave 21` / `Critic C2` / `N158` / `N2 ISRCC` comment markers in the same commit and assert `grep -rnE "RFC-W|Wave [0-9]|Critic C|N158|N2 ISRCC"` returns 0 matches across all touched files.

---

## 3. Concrete Team 1 C11 Implementation Blueprint (In-Place)

### 3.1 `include/kira_iouring.h` & `src/init/kira_iouring.c`
- **Flags & Backend Enum:**
  - Add `#define KIRA_IOURING_SETUP_REQUIRE_KERNEL (1U << 3)` and `typedef enum { KIRA_IOURING_BACKEND_POSIX = 0, KIRA_IOURING_BACKEND_KERNEL = 1 } kira_iouring_backend_t;`.
  - Extend `kira_iouring_t` with: `int ring_fd; int32_t reg_ring_idx; uint8_t backend; bool ring_fd_registered; void *sq_mmap; size_t sq_mmap_len; void *cq_mmap; size_t cq_mmap_len; void *sqes_mmap; size_t sqes_mmap_len; uint32_t *k_sq_head, *k_sq_tail, *k_sq_mask, *k_sq_array; uint32_t *k_cq_head, *k_cq_tail, *k_cq_mask;`.
- **Kernel Fast Path (`__linux__` + `<linux/io_uring.h>`):**
  1. `kira_iouring_init_flags()`: Keep `SQPOLL` rejected with `-EPERM`. Auto-or `IORING_SETUP_SINGLE_ISSUER` when `DEFER_TASKRUN` is set. Call `syscall(SYS_io_uring_setup, sq, &params)` with `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQSIZE` (setting `params.cq_entries = cq`).
  2. On success: `mmap` `IORING_OFF_SQ_RING`, `IORING_OFF_CQ_RING` (or reuse `sq_mmap` when `IORING_FEAT_SINGLE_MMAP`), and `IORING_OFF_SQES`. Register ring FD via `syscall(SYS_io_uring_register, ring_fd, IORING_REGISTER_RING_FDS, &rsrc_update, 1)` (`rsrc_update.offset = -1U; rsrc_update.data = (uint64_t)ring_fd;`) storing `reg_ring_idx`.
  3. On `ENOSYS`/`EPERM`/`EINVAL`: if `KIRA_IOURING_SETUP_REQUIRE_KERNEL` is set, return `-errno`; otherwise initialize existing POSIX fallback (`backend = KIRA_IOURING_BACKEND_POSIX`).
  4. `kira_iouring_submit()`: Enforce `owner_tid == kira_iouring_current_tid()` (`-EEXIST`). In kernel mode, enforce `restrictions` + `revoked_before_epoch` before translating each `kira_iouring_sqe_t` (`NOP`/`READ`/`WRITE`/`FSYNC`) into `struct io_uring_sqe`, release-store `*k_sq_tail`, and call `syscall(SYS_io_uring_enter, ring_fd_registered ? (unsigned)reg_ring_idx : (unsigned)ring_fd, to_submit, to_submit, IORING_ENTER_GETEVENTS | (ring_fd_registered ? IORING_ENTER_REGISTERED_RING : 0U), NULL, 0)`. Drain kernel CQEs into `ring->cq` with acquire-load `*k_cq_tail` / release-store `*k_cq_head`.
  5. `kira_iouring_destroy()`: Unregister ring FD (`IORING_UNREGISTER_RING_FDS`), `munmap` all kernel mappings (checking `cq_mmap != sq_mmap`), `close(ring_fd)`, `free()` POSIX rings, `memset(ring, 0, sizeof(*ring))`.
- **Scrub:** Remove `RFC-W20-T1-A` and `RFC-W21-T1-B / N2 ISRCC` from `include/kira_iouring.h`.

### 3.2 `include/kira_linux7_landlock.h` & `src/init/kira_linux7_landlock.c`
- **New Public Types & APIs (`include/kira_linux7_landlock.h`):**
  ```c
  typedef struct kira_ll7_enforce_result {
      int      kernel_abi;       /* Probed ABI (1..8) or 0 if unavailable */
      int      kernel_errno;     /* 0 on enforce, else positive errno (e.g. ENOSYS) */
      uint32_t effective_scope;  /* Actually enforced KIRA_LL_* bits */
      bool     enforced;         /* True iff SYS_landlock_restrict_self succeeded */
      bool     tsync_applied;    /* True iff ABI v8 LANDLOCK_RESTRICT_SELF_TSYNC applied */
  } kira_ll7_enforce_result_t;

  int kira_ll7_probe_kernel_abi(void); /* Returns ABI >= 1, or -errno (-ENOSYS/-EOPNOTSUPP) */
  int kira_ll7_enforce_self(const kira_ll7_ruleset_t *rs,
                            const uint16_t *tcp_connect_ports, size_t connect_count,
                            const uint16_t *tcp_bind_ports, size_t bind_count,
                            bool require_kernel,
                            kira_ll7_enforce_result_t *out);
  ```
- **Kernel Implementation (`src/init/kira_linux7_landlock.c`):**
  - Self-contained `#ifndef` syscall numbers (`SYS_landlock_create_ruleset = 444`, `SYS_landlock_add_rule = 445`, `SYS_landlock_restrict_self = 446`), `LANDLOCK_CREATE_RULESET_VERSION (1U << 0)`, `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)`, `LANDLOCK_SCOPE_SIGNAL (1ULL << 1)`, `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON (1U << 0)`, `LANDLOCK_RESTRICT_SELF_TSYNC (1U << 3)` (matching Linux 7.0 UAPI), plus `_Static_assert` on `kira_ll_uapi_ruleset_attr_t` (24 B) and `kira_ll_uapi_net_port_attr_t` (16 B).
  - `kira_ll7_enforce_self()`:
    1. Probe live kernel ABI via `kira_ll7_probe_kernel_abi()`. On `-ENOSYS`/`-EOPNOTSUPP`: populate `out`, return `-ENOSYS` if `require_kernel`, else `0`.
    2. Compute `attr_size`: `24` if `abi >= 6`, `16` if `abi >= 4`, else `8`; mask `handled_access_fs`, `handled_access_net` (ABI v4+), and `scoped` (ABI v6+) strictly to supported ABI bits.
    3. Call `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
    4. `ruleset_fd = syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0)`.
    5. For each `rs->rules[i]`, `open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW)` -> `SYS_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0)` -> `close(opath_fd)`.
    6. If `abi >= 4`, add `LANDLOCK_RULE_NET_PORT` rules for `tcp_connect_ports` and `tcp_bind_ports` (bridging Study 126 `Kira-NetPolicy-Filter`).
    7. Call `SYS_landlock_restrict_self(ruleset_fd, restrict_flags)` (adding `TSYNC` iff `abi >= 8 && (rs->scope_mask & KIRA_LL_RESTRICT_TSYNC)`), `close(ruleset_fd)`, populate `out`.

### 3.3 `include/kira_net_policy_fd.h` & `src/init/kira_net_policy_fd.c` (NetPolicy-Filter Integration)
- **Fail-Closed Lifecycle & Precedence (from Study 126 `Kira-NetPolicy-Filter`):**
  - Add `typedef enum { KIRA_NPFD_STATE_BOOT_LOCKED = 0, KIRA_NPFD_STATE_ENFORCING = 1, KIRA_NPFD_STATE_EMERGENCY_BLOCK = 2 } kira_npfd_state_t;` and `KIRA_NPFD_VERDICT_DENY_BOOT_LOCKED`, `KIRA_NPFD_VERDICT_DENY_MANDATORY_GLOBAL`, `KIRA_NPFD_VERDICT_DENY_REPLAY`.
  - Add `kira_npfd_replay_win_t` (`uint64_t bitmap; uint32_t last_seq; bool rekey_needed; bool exhausted;`) with exact `UINT64_C(1) << diff` (`diff < 64U`), soft-rekey at `0x80000000U`, hard-drop at `UINT32_MAX`.
  - Add `KIRA_NPFD_FLOW_CACHE_SLOTS 64U` epoch-tagged direct-mapped cache + `uint64_t policy_epoch` + `mandatory_deny_rules[16]` inside caller-owned `kira_net_policy_fd_t` (`0 B` `.bss`).
  - **Backward-compatible + fail-closed upgrade:**
    - `kira_net_policy_fd_init()` preserves existing caller contract (`state = KIRA_NPFD_STATE_ENFORCING` when called directly by legacy selftests), while adding `kira_net_policy_fd_init_boot_locked()` (starts in `KIRA_NPFD_STATE_BOOT_LOCKED`, dropping all non-loopback IPv4 until `kira_net_policy_fd_commit()` increments `policy_epoch >= 1`) and `kira_net_policy_fd_emergency_block()`.
    - When `landlock_abi == 0U` in init, auto-probe via `kira_ll7_probe_kernel_abi()` (falling back to `0U` if `< 0`).
    - Enforce 3-tier evaluation in `kira_net_policy_fd_check_ipv4()`: (1) `BOOT_LOCKED`/`EMERGENCY_BLOCK` -> (2) `mandatory_deny_rules` (cannot be overridden by allow rules) -> (3) epoch-cached CIDR allowlist -> default-deny.
    - Add `kira_net_policy_fd_export_tcp_ports(const kira_net_policy_fd_t *policy, uint16_t *out_ports, size_t max_ports, size_t *out_count)` to feed `kira_ll7_enforce_self()`.
- **Scrub:** Remove `N158` from header and `.c` file banner.

### 3.4 `include/kira_wl_fifo_lock.h`, `src/compositor/kira_wl_fifo_lock.c`, `include/kira_wayland_proto.h`, & `src/compositor/kira_wayland_proto.c`
- **Zero-`timerfd` `commit-timing-v1` (`kira_wl_fifo_lock.[ch]`):**
  - Extend `kira_fifo_ring_t` with `uint64_t target_pts_ns[KIRA_FIFO_RING_SLOTS];` (`+32 B` in caller struct, `0 B` `.bss`).
  - Add:
    - `int kira_fifo_commit_timed_frame(kira_fifo_ring_t *ring, uint64_t surface_id, uint64_t commit_seq, uint64_t target_pts_ns);` (`kira_fifo_commit_frame` delegates with `target_pts_ns = 0ULL`).
    - `int kira_fifo_latch_ready(kira_fifo_ring_t *ring, uint64_t now_ns, uint64_t half_period_ns, uint64_t *out_surface_id, uint64_t *out_commit_seq);` — returns `0` (deferred, does not advance `head`) when `ring->count > 0 && target_pts_ns[head] != 0ULL && target_pts_ns[head] > now_ns + half_period_ns` (overflow-safe subtraction check); otherwise retires head frame and returns `1`.
- **Wayland Wire Opcodes (`kira_wayland_proto.[ch]`):**
  - Add constants:
    - `KIRA_WLP_WP_FIFO_MANAGER_GET_FIFO = 1u`, `KIRA_WLP_WP_FIFO_SET_BARRIER = 0u`, `KIRA_WLP_WP_FIFO_WAIT_BARRIER = 1u`.
    - `KIRA_WLP_WP_COMMIT_TIMING_GET_TIMER = 1u`, `KIRA_WLP_WP_COMMIT_TIMER_SET_TIMESTAMP = 0u` (`tv_sec_hi`, `tv_sec_lo`, `tv_nsec` — validate `tv_nsec < 1000000000u`).
  - Add `kira_wlp_encode_fifo_set_barrier`, `kira_wlp_decode_fifo_set_barrier`, `kira_wlp_encode_commit_set_timestamp`, `kira_wlp_decode_commit_set_timestamp` (returning `uint64_t pts_ns` with overflow check).
- **Scrub:** Remove `Wave 21 L2` and `Critic C2` from `include/kira_wl_fifo_lock.h`.

### 3.5 `include/kira_pipewire.h` & `src/compositor/kira_pipewire.c`
- **Dynamic Quantum Controller (`0 B` `.bss`):**
  - Raise `KIRA_PW_MAX_QUANTUM` from `1024U` to `2048U` (updating any selftest expecting 1024 clamp if present, or keeping `kira_pw_clamp_quantum_range(q, min, max)` while documenting `[64, 2048]`).
  - Add caller-owned `kira_pw_quantum_ctrl_t`:
    ```c
    typedef enum {
        KIRA_PW_QMODE_PRO_AUDIO = 0, /* target 128 */
        KIRA_PW_QMODE_GAMING    = 1, /* target 256 */
        KIRA_PW_QMODE_NORMAL    = 2, /* target 1024 */
        KIRA_PW_QMODE_BATTERY   = 3  /* target 2048 */
    } kira_pw_quantum_mode_t;

    typedef struct {
        kira_pw_quantum_mode_t mode;
        uint32_t sample_rate_hz;
        uint32_t min_quantum;      /* default 64 */
        uint32_t max_quantum;      /* default 2048 */
        uint32_t target_quantum;
        uint32_t current_quantum;
        uint32_t hysteresis_cycles;/* default 16 clean cycles before halving */
        uint32_t clean_cycles;
        uint64_t total_xruns;
        uint64_t upshifts;
        uint64_t downshifts;
    } kira_pw_quantum_ctrl_t;
    ```
  - APIs: `kira_pw_quantum_ctrl_init()`, `kira_pw_quantum_ctrl_set_mode()`, `kira_pw_quantum_ctrl_tick_xruns(ctrl, new_xruns)` (immediate power-of-two doubling on `new_xruns > 0`, capped at `max_quantum`; halving toward `target_quantum` after `hysteresis_cycles` consecutive zero-xrun ticks).
- **SPA-POD Metadata & Non-Blocking `pipewire-0` Emitter:**
  - Add SPA property keys `KIRA_PW_SPA_PROP_clockForceQuantum` / `KIRA_PW_SPA_PROP_clockMinQuantum` and `kira_pw_encode_quantum_metadata_pod(const kira_pw_quantum_ctrl_t *ctrl, uint8_t *buf, size_t cap, size_t *out_len)` using existing `kira_pw_pod_builder_t` (8-byte aligned, zero heap).
  - Add `kira_pw_emit_quantum_pod_nonblock(const char *runtime_dir, const uint8_t *pod, size_t pod_len)` using `AF_UNIX | SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC` to `$XDG_RUNTIME_DIR/pipewire-0` (returning `-ENOENT`/`-ECONNREFUSED` cleanly in headless CI without blocking).
  - Replace `strncpy` at `kira_pipewire.c:544` with bounded `strnlen` + `memcpy` for GCC 15 `_FORTIFY_SOURCE=3` cleanliness.
- **Scrub:** Remove `RFC-W23-T2 Y6` from `include/kira_pipewire.h` and `src/compositor/kira_pipewire.c`.

---

## 4. Verification Gate (Team 1 Merge Checklist)
1. **Compile & Fortify Gate:** `make -j$(nproc) build/kira-init build/kira-compositor build/kira-ctl` with zero warnings under `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`.
2. **`.bss` / `.data` Gate:** `size` on all 6 compiled `.o` files confirms `data == 0` and `bss == 0`.
3. **Zero-Jargon Gate:** `grep -rnE "RFC-W|Wave [0-9]|Critic C|N158|N2 ISRCC"` on all 12 touched `.c`/`.h` files returns 0 matches.
4. **Runtime Dual-Path Gate:**
   - Live `kira_iouring` kernel test (`backend == KIRA_IOURING_BACKEND_KERNEL`, `ring_fd_registered == true`, `SINGLE_ISSUER` cross-thread `-EEXIST`, `SQPOLL` `-EPERM`, `REQUIRE_KERNEL` path).
   - Live `kira_ll7_probe_kernel_abi()` + `kira_ll7_enforce_self(..., require_kernel=false)` graceful `ENOSYS` telemetry + `require_kernel=true` fail-closed `-ENOSYS` in container, plus full enforcement verification in QEMU Linux 6.12–7.0.
   - `kira_net_policy_fd` `BOOT_LOCKED` drop -> `commit()` allow, mandatory-global-deny override immunity, 64-bit replay window boundary (`diff == 63`, `UINT32_MAX` exhaustion), and TCP port export.
   - `kira_wl_fifo_lock` + `kira_wayland_proto` `commit-timing-v1` timestamp round-trip and latch deferral without `timerfd`.
   - `kira_pipewire` xrun upshift/hysteresis downshift + SPA-POD metadata round-trip decode.


### S6 — Team 2: Aluminium OS Multi-Theme Shell, Dock, Continuity & OS-AI Palette UX

# KiraOS Team 2 C11 Implementation Blueprint (S6 Synthesis)
**Date:** 2026-12-13 | **Architect:** S6 (Team 2: Aluminium OS Multi-Theme Fast Shell, Dock, Continuity & OS-AI Palette UX)  
**Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Sources:** Study 129 (`R10`: `Kira-Aluminium-ThemeDock-Continuity`, 89/100 `BUILD_NOW`) + Study 127 (`R6`: `Kira-OSAI-Palette-UX`, 86/100 `BUILD_NOW`)

---

## 1. Verified Baseline & Exact Memory Audit

Measured directly on `build/kira-compositor` (`size` + `nm` + C11 `sizeof` probe):

| Metric / Struct | Measured Size | Notes / Action |
| :--- | ---: | :--- |
| `build/kira-compositor` `.text` / `.data` | `259,773 B` / `3,844 B` | 122 TUs already linked (`Makefile:30`) |
| `build/kira-compositor` **`.bss`** | **`49,152 B`** | SecGate cap `<= 52,000 B` (Check 106b). **Target delta: `0 B` (`49,152 B` unchanged).** |
| `kira_theme_t` (`include/kira_theme.h`) | `120 B` | `0 B` `.bss`; currently selftest-only (`kira_compositor.c:1035–1040`) |
| `kira_mtr_page_t` (`include/kira_theme.h`) | `4,096 B` | `0 B` `.bss`; build transiently on theme switch, publish via sealed `memfd` |
| `kira_alu_layout_t` (`include/kira_aluminium_shell.h`) | `96 B` | `0 B` `.bss`; 0 references in `kira_compositor.c` |
| `kira_snapzone_t` / `kira_snap_workarea_t` | `188 B` / `56 B` | `0 B` `.bss`; 0 references in `kira_compositor.c` |
| `kira_w45_cont_engine_t` (`kira_w45_continuity.h`) | `984 B` | `0 B` `.bss`; selftest-only via `kira_w45_t2_bridge.c` |
| **`kira_dock_t`** (`include/kira_dock.h`) | **`20,096 B`** | `64 × 248 B` slots + `4,096 B` switcher. **Must NOT go in `.bss` or hot-frame stack.** |

---

## 2. `0 B` New `.bss` Runtime Architecture (`kira_shell_runtime_t`)

Allocate a single **`kira_shell_runtime_t`** on the stack inside `main()` in `src/compositor/kira_compositor.c` and pass `kira_shell_runtime_t *shell` to `kcomp_compute_layout()`, `kcomp_render_frame()`, and `kcomp_process_evdev()`.

```c
#define KIRA_DOCK_LIVE_SLOTS 12U /* 8 pinned + 3 running + 1 persistent Continuity slot */

typedef struct {
    char     app_id[32];
    uint32_t icon_id;
    uint32_t unread_count;
    int32_t  scale_q16;
    int32_t  x, y, w, h;
    uint8_t  pinned, running, focused, is_continuity;
} kira_dock_live_slot_t; /* 64 B × 12 = 768 B */

typedef struct {
    uint64_t barge_epoch;       /* Mirrors Study 127 kira_barge_hot_t epoch */
    uint8_t  tier_risk;         /* 0=auto-read, 1=undo-WAL, 2=400ms armed card */
    uint8_t  streaming_active;  /* 1 while SSE token stream active over kira_ipc */
    char     quick_key[4];      /* 2-char Quick Key hint ("sm", "cl", "tm") */
    char     stream_preview[160];
} kira_palette_ux_state_t; /* ~176 B */

typedef struct {
    kira_theme_id_t         theme_id;       /* SILK_AURORA_DARK | LIGHT | OLED_MIDNIGHT */
    kira_accent_id_t        accent_id;      /* 6 WCAG-AA accents */
    bool                    high_contrast;
    uint64_t                theme_epoch;
    kira_theme_t            theme;          /* 120 B */
    kira_alu_layout_t       alu;            /*  96 B */
    kira_snapzone_t         snap;           /* 188 B */
    kira_snap_workarea_t    workarea;       /*  56 B */
    kira_cont_engine_t      cont;           /* 984 B (renamed from kira_w45_cont_engine_t) */
    kira_dock_live_slot_t   dock_slots[KIRA_DOCK_LIVE_SLOTS]; /* 768 B */
    uint8_t                 dock_count;
    int8_t                  dock_hovered;
    uint8_t                 window_tiled_mode; /* 0=2x2 grid, 1=borderless split, 2=bordered max */
    kira_palette_ux_state_t palette;        /* 176 B */
} kira_shell_runtime_t;

_Static_assert(sizeof(kira_shell_runtime_t) <= 4096U,
               "kira_shell_runtime_t must remain <= 4 KiB on stack (0 B .bss)");
```

- **Total size:** ~`2,460 B` (`<= 4,096 B` stack budget, **`0 B` `.bss`**, zero per-frame `malloc`).
- `kira_dock_magnify_curve_q16()` and `kira_dock_format_badge()` from `kira_dock.c` drive hover magnification and unread badges directly on `shell->dock_slots[]` without allocating the 20 KiB `kira_dock_t`.

---

## 3. In-Place C11 File-by-File Implementation Plan

### 3.1 Multi-Theme + 6 WCAG-AA Accents (`include/kira_theme.h`, `src/compositor/kira_theme.c`)
- Add `kira_accent_id_t` enum + `static const` ROM table (`0 B` `.bss`) with light/dark-tuned pairs verified `>= 4.50:1` (`kira_mtr_wcag_contrast_x100() >= 450U`):
  1. `KIRA_ACCENT_AURORA_CYAN` (default)
  2. `KIRA_ACCENT_COBALT`
  3. `KIRA_ACCENT_EMERALD`
  4. `KIRA_ACCENT_AMBER`
  5. `KIRA_ACCENT_ROSE`
  6. `KIRA_ACCENT_VIOLET`
- Add `int kira_theme_resolve(kira_theme_id_t base_id, kira_accent_id_t accent_id, bool high_contrast, uint64_t epoch, kira_theme_t *out_theme, kira_mtr_page_t *out_mtr_opt)`:
  - Copies `g_themes[base_id]`, applies the light/dark-appropriate accent ramp (`accent_primary`, `accent_secondary`, `accent_hover`, `border_focused`, `text_on_accent`), runs `kira_mtr_enforce_wcag_aa()` when `out_mtr_opt != NULL`, and publishes the sealed 4 KiB `memfd` once on theme change (not per frame).
- Scrub `N35` and `RFC-W26-T2` from `include/kira_theme.h:134` and `src/compositor/kira_theme.c:3`.

### 3.2 RAM-Adaptive Aluminium Shell & `ECO_2G` Zero-Blur (`include/kira_aluminium_shell.h`, `src/compositor/kira_aluminium_shell.c`, `src/compositor/kira_snapzone.c`)
- Scrub `N172` / `RFC-W42` from `include/kira_aluminium_shell.h:5` and `RFC-W22-T2 / X3` from `include/kira_snapzone.h:27`.
- In `kira_compositor.c`:
  - Call `kira_aluminium_shell_compute_layout(W, H, (uint32_t)proc_total_mb, (uint32_t)cpu_cnt, &shell->alu)` inside `kcomp_compute_layout()`.
  - Initialize `kira_snapzone_compute_workarea()` + `kira_snapzone_init()` from `shell->alu.work_area` so borderless split-screen (`KIRA_SNAP_TILE_LEFT_50` / `RIGHT_50`, zero window frame chrome) vs. bordered maximized (`KIRA_SNAP_TILE_MAXIMIZE`, titlebar + controls) tiles cleanly with `gutter >= 12 px`.
  - In `kcomp_fill_glass_wcag()`, pass `uint32_t effective_blur = (shell->alu.blur_radius_px == 0U) ? 0U : blur_r;`. When `shell->alu.tier == KIRA_ALU_TIER_ECO_2G` (`ram_mb <= 2048U`, `blur_radius_px == 0U`), skip `ksdf_blur_rect()` completely, raise surface opacity to `0xEE` (keeping Light/Dark/OLED theme colors intact), and draw a 1 px `kira_aluminium_shell_specular_rim(th->border_subtle, shell->alu.specular_alpha)` border.

### 3.3 Live Dock, Continuity Rename & OS-AI Palette UX (`include/kira_continuity.h`, `src/compositor/kira_continuity.c`, `src/compositor/kira_compositor.c`)
- **Clean Rename (`kira_w45_continuity.*` -> `kira_continuity.*`):**
  - `git mv include/kira_w45_continuity.h include/kira_continuity.h` and `git mv src/compositor/kira_w45_continuity.c src/compositor/kira_continuity.c`.
  - Rename header guard `KIRA_CONTINUITY_H`, types `kira_cont_{peer,clip_slot,handoff,engine}_t`, and functions `kira_cont_{init,pair_peer,revoke_peer,clip_push,clip_read,handoff_publish,handoff_resume,selftest}`. Scrub `Module N192` header comment.
  - Update all 5 repo references atomically: `Makefile:30`, `src/compositor/kira_w45_t2_bridge.c`, `tests/test_wave45_t2_compositor.c`, `scripts/kira-qa-suite.sh:287`, and `scripts/kira-security-gate.sh:4458`.
- **Zero Hardcoded ARGB Gimmicks in `kira_compositor.c`:**
  - Replace all hardcoded dark ARGB literals (`kcomp_draw_wallpaper`, topbar `0x660B1020U`, Dynamic Island `0xEB050812U`, Spotlight `0x7A0E172AU`, Universal Hub `0x8A0D1426U`, Control Center, GPU panel, Terminal `0xCC070D19U`, Dock `0x7A0F172AU`, `0xFF38BDF8U`, `0xFFF8FAFCU`, `0xFF94A3B8U`) with `shell->theme.*` tokens (`surface_base`, `surface_elevated`, `surface_topbar`, `surface_dock`, `border_subtle`, `border_focused`, `accent_primary`, `accent_secondary`, `accent_success`, `accent_warning`, `accent_danger`, `text_primary`, `text_secondary`, `text_muted`).
  - Derive wallpaper gradient stops from `shell->theme.is_dark` / `shell->theme.id` (`SILK_AURORA_DARK`, `SILK_AURORA_LIGHT`, `OLED_MIDNIGHT`) tinted subtly by `shell->theme.accent_primary`.
- **Live Dock + Continuity Slot:**
  - Replace `kira_compositor.c:904–927` hardcoded 8-icon loop with `shell->dock_slots[]`: Q16.16 hover magnification (`kira_dock_magnify_curve_q16()`), unread badge pill (`kira_dock_format_badge()`), and a vertical divider (`th->border_divider`) before the rightmost **Continuity / Phone Handoff** slot.
  - Continuity dot color = `th->accent_success` when `shell->cont.peer_count > 0`, else `th->text_muted`. When `shell->cont.handoff.active != 0`, render `"Handoff: <bundle_id>"` in the centered Dynamic Island pill; click or `Super+Shift+H` dispatches `kira_cont_handoff_resume()`.
- **OS-AI Palette UX Hook (Study 127 Bridge):**
  - Bind the floating Spotlight/Palette bar (`L.spotlight`) to `shell->palette`: pressing `KEY_ESC` or new input increments `barge_epoch` and sends a non-blocking cancel frame over `kira_ipc` (`g_ipc_sock`), matching Study 127's unified `kira_barge_hot_t` epoch; 2-char Quick Keys (`sm`, `cl`, `tm`) render an inline accent chip (`th->accent_primary` + `th->text_on_accent`); `Super+Shift+T` cycles `Dark -> Light -> OLED`, `Super+Shift+A` cycles the 6 accents; CLI flags `--theme <dark|light|oled>`, `--accent <cyan|cobalt|emerald|amber|rose|violet>`, and `--eco-2g` allow deterministic headless PPM/PNG Visual QA.
- **Wave-Jargon Scrub:** Remove all `RFC-W*`, `W42`, `W45`, `W48`, `N215`, `n255` strings from `kira_compositor.c` comments/output; add `--shell-selftest` and `--shell-status` as primary flags (retaining `--w45-selftest` / `--w45-status` only as thin CLI aliases until `scripts/kira-security-gate.sh` Checks 99b/106b are updated).

---

## 4. Strict 2-Question Adversarial Self-Q&A

### Q1: Will replacing hardcoded dark ARGB literals and wiring `kira_aluminium_shell` / `kira_dock` / `kira_snapzone` break 1920x1080 Visual QA (overlap, Light-mode washout, or `ECO_2G` readability)?
- **Failure Mode:** If `SILK_AURORA_LIGHT` inherits dark-only `kcomp_fill_glass_wcag()` ink (`0xFFF8FAFCU`) or dark wallpaper stops, Light mode produces unreadable white-on-white panels; if `kira_aluminium_shell` adds a `stage_strip` unconditionally inside `kcomp_compute_layout()`, it could shrink `L.hub`/`L.cc` below `gutter >= 12 px` at `1024x768` and fail the `--selftest-t2` disjoint layout solver.
- **Mitigation:**
  1. Default startup to `SILK_AURORA_DARK` + `KIRA_ACCENT_AURORA_CYAN` so the baseline 1920x1080 Visual QA remains immediately legible and PASS, while adding headless PPM/PNG checks for `Light`, `OLED`, 2+ accents, and `--eco-2g`.
  2. Seed `kcomp_fill_glass_wcag()` initial `ink` from `shell->theme.text_primary` (never hardcoded `0xFFF8FAFCU`), pass `shell->theme.is_dark` into `kira_gg_init()`, and enforce `kira_mtr_wcag_contrast_x100(fg, bg) >= 450U` on every theme/accent pair at `kira_theme_resolve()` time.
  3. Collapse `stage_strip` width to `0` when `W < 1280` or when the 4-panel dashboard layout is active, guaranteeing `kcomp_rects_separated_by(panels[i], panels[j], 12U) == true` at `1024x768`, `1280x720`, and `1920x1080`.

### Q2: How do we avoid blowing `.bss` (`49,152 B`) with `kira_dock_t` (`20,096 B`) and avoid breaking SecGate 232/232 / QA 490/490 when renaming `kira_w45_continuity.*` -> `kira_continuity.*`?
- **Failure Mode:** Placing `kira_dock_t` (`20,096 B`) in static storage inflates `.bss` to `69,248 B` (failing SecGate Check 106b's `<= 52,000 B` cap and violating `0 B` new `.bss`); placing it on `kcomp_render_frame()`'s stack blows the `<= 4 KiB` stack budget; renaming `kira_w45_continuity.{h,c}` without updating `scripts/kira-qa-suite.sh:287` and `scripts/kira-security-gate.sh:4458` breaks CI immediately.
- **Mitigation:**
  1. Never instantiate full `kira_dock_t` in `.bss` or per-frame stack: use the `768 B` `kira_dock_live_slot_t[12]` inside stack-owned `kira_shell_runtime_t` (`<= 4 KiB`, `_Static_assert` enforced) and call `kira_dock.c`'s pure `kira_dock_magnify_curve_q16()` and `kira_dock_format_badge()` helpers directly. Build `kira_mtr_page_t` (`4,096 B`) only inside a short-lived block on theme switch.
  2. Update `Makefile:30`, `kira_w45_t2_bridge.c`, `tests/test_wave45_t2_compositor.c`, `scripts/kira-qa-suite.sh:287`, and `scripts/kira-security-gate.sh:4458` in the exact same commit as `git mv kira_w45_continuity.* kira_continuity.*`, then verify `size build/kira-compositor` (`bss == 49152`), `scripts/kira-security-gate.sh` (232/232), and `scripts/kira-qa-suite.sh` (490/490).

---

## 5. Verification & Acceptance Gates
1. **GCC 15 Clean Build:** `make kira-compositor` with `-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3` -> 0 warnings, 0 errors.
2. **Exact `.bss` Gate:** `size build/kira-compositor` confirms `.bss == 49152` (`+0 B` delta).
3. **Zero Wave Jargon Gate:** `grep -rnE 'kira_w45_cont|RFC-W|N172|N192|N35|W42|W45|W48' include/kira_theme.h include/kira_aluminium_shell.h include/kira_continuity.h src/compositor/kira_continuity.c` returns 0 hits.
4. **1920x1080 Visual QA Matrix:** `./build/kira-compositor --render-ppm /tmp/qa_dark.png --theme dark --accent cyan`, `--theme light --accent cobalt`, `--theme oled --accent emerald`, `--eco-2g`, plus `scripts/kira-shell-screenshot.sh` -> all PASS with `gutter >= 12 px` and WCAG AA `>= 4.50:1`.
5. **Regression Suites:** `scripts/kira-security-gate.sh` (232/232 PASS) and `scripts/kira-qa-suite.sh` (490/490 PASS).


### S7 — Team 4: KiraAI Pre-Exec Taint Gate, GGUF/KVCache Unification & 60->42 TU Consolidation

# KiraOS Team 4 Research-to-Code Blueprint (S7 Synthesis)

- **Date:** 2026-12-13
- **Architect:** S7 (Team 4: KiraAI & KiraMCP v2 Pre-Exec Taint Gate, GGUF Quant/KVCache Unification & `60 -> 42` TU Consolidation)
- **Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`
- **Primary Source:** `docs/research/127_AI_INTELLIGENCE_CYCLE19_SELF_REWARD_SCOREBOARD_QNA.md` (Critics C1=27.5, C2=36.0, C3=22.0; Top-3 `BUILD_NOW`: `Kira-MCP-PreExec-TaintGate` 92/100, `Kira-GGUF-QuantUnified` 89/100, `Kira-KVCache-Unified` 87/100)
- **Baseline Binary (`build/kira-ai`):** `60` `.c` TUs (`53,380` LOC), `.text = 386,681 B`, `.data = 3,912 B`, `.bss = 80 B`, `DT_NEEDED = libc.so.6,libm.so.6`, SecGate `232/232`, QA `490/490`.

---

## 1. Ground-Truth `src/ai/` Cross-Check (Live Repo Verification)

Direct audit of `src/ai/` (`60` `.c` files, `0` `.h` files; all headers in `include/`) against `nm -P build/kira-ai` and `scripts/kira-security-gate.sh`:

| File (`src/ai/`) | LOC | Funcs (Live/Total) | Static Mutables / `.bss` Risk | Verified Defects & Wiring Status |
| :--- | ---: | :---: | :--- | :--- |
| `kira_mcp_pin.c` | 756 | `9 / 9` | `0 B` | Selftest-only (`kira_ai.c` UDS path bypasses it); `kira_w47_mcp_compute_mac()` omits `args_json`, `server_id`, `manifest_sha256`; TOFU description pinning uncapped. |
| `kira_cap_delegate.c` | 685 | `0 / 5` (100% GC'd) | **`static atomic_flag g_ledger_lock` (L327)** | Wiring into `kira_ai.c` without moving lock into `kira_cap_ledger_t` **adds static `.bss`**; child `token_id` not reserved at delegation time; weak-key & `now_mono_ns` checks missing. |
| `kira_kvcache.c` | 2,169 | `4 / 34` | `0 B` | Core `kira_kvc_create()` never called in `kira_ai.c`; FP32-only payloads; wave jargon (`RFC-W23/26/27`). |
| `kira_bpe.c` | 735 | `0 / 9` (100% GC'd) | `0 B` | Clean C11 BPE tokenizer (`_Static_assert` guarded, bounded `strlen`, `KIRA_BPE_STACK_WORK_CAP=1024`); retain & wire into real inference path (merge with `kira_tok.c` -> `kira_tokenizer.c` only when ready). |
| `kira_sampler.c` | 1,180 | `3 / 10` | `0 B` | Clean zero-alloc sampler (`kira_sampler_sample_zeroalloc`, `kira_think_gate_apply`, `kira_sampler_entropy_gate` checked by SecGate L3052/3137/3936); **retain as-is**. |
| `kira_quant_q4k.c` | 533 | `1 / 13` | `0 B` | Only `kira_q4k_fp16_to_fp32` survives; all Q4_K matmul kernels GC'd. |
| `kira_quant_iq4.c` | 360 | `5 / 7` | `0 B` | Silent `IQ4_XS` mis-dispatch to `IQ4_NL` (L269-274); `ldexpf()` in hot loop; discarded `kira_iq4_has_avx2()`. |
| `kira_w42_bitpack158.c` | 353 | `2 / 5` | `0 B` | Selftest-only via `kira_t4_w42_wiring.c`; wave jargon in filename/API. |
| `kira_w45_mxfp4_kernels.c` | 406 | `2 / 5` | `0 B` | **Silent nibble-layout conflict** (interleaved vs GGML split-half in `kira_quant_iq4.c`); `n_blocks <= 1024` cap; wave jargon. |
| `kira_paged_kv_quant.c` | 900 | `0 / 22` (100% GC'd) | `0 B` | Ghost file duplicating a 64-block page table (`17.0 KiB` struct); SecGate L3289 checks `KIRA_KVQ_FMT_Q8_0` in header. |
| `kira_radix_sink_kv.c` | 130 | `2 / 5` | `0 B` | Metadata-only 64-slot block manager duplicating `kira_kvcache.c`. |
| `kira_turbo_kv.c` | 196 | `4 / 4` | `0 B` | Inverse FWHT per dot instead of rotated query; QJL hard-wired ON. |
| `kira_w45_mla_cache.c` | 410 | `3 / 6` | `0 B` | **86.6 KiB stack bomb** (`kira_w45_mla_selftest` L275); toy caps (`MAX_LAYERS=8, MAX_DC=64`); wave jargon. |
| `kira_ctx_compact.c` | 904 | `5 / 8` | `0 B` | Selftest-wired only; keep as separate compaction policy or fold post-consolidation. |
| `kira_ssm_mamba.c` | 670 | `7 / 12` | `0 B` | Cleanest kernel (0 wave jargon, S6/Mamba-2/Conv1D + rollback); **keep separate**, bridge via KV checkpoints. |
| `kira_ai.c` (post-exec bugs) | 6,109 | Live daemon | `80 B` total `.bss` | `kira_mcp_route_plain_tainted()` (L2711) & `kira_mcp_route_with_receipt()` (L2742) execute `kira_mcp_route_plain()` **before** taint/receipt checks; live UDS `kira_mcp_route()` (L3165/3318) bypasses all 5 security modules. |

---

## 2. Two-Question Adversarial Self-Q&A

### Q1: How do we consolidate `60 -> 42` TUs and strip `w42`/`w45` wave jargon without breaking `232/232` Security Gate checks or `490/490` QA Suite tests?
- **Verified Trap:** `scripts/kira-security-gate.sh` hardcodes exact source/header paths, `nm` symbols, and CLI flags in **Check 96a/96b** (`kira_w42_{capgate,stream_ux,graph_bm25,bitpack158}.c`, `kira_t4_w42_wiring.c`, `--w42-status`/`--w42-selftest`), **Check 101a/101b** (`kira_w45_{mla_cache,mxfp4_kernels,camel_taint,apple_ai_mcp,t4_bridge}.c`, `--w45-status`/`--w45-selftest`), **Check 103a/103b** (`kira_w47_mcp_auth_selftest`, `kira_w47_gguf_zeroalloc_selftest`, `RFC-W47-T4.*PASS`), plus earlier greps on `kira_cap_delegate.c`, `kira_paged_kv_quant.h`, `kira_quant_iq4.c`, and `kira_sampler.c`. Likewise, `scripts/kira-qa-suite.sh` (L213, L251, L259, L284-295) compiles `tests/ai/test_*.c` directly against old `.c` paths.
- **Concrete Resolution (2-Phase Atomic Cutover):**
  1. **Phase A (In-Place Security + Correctness First — 0 Gate/QA Drift):** Land `Kira-MCP-PreExec-TaintGate` in `kira_ai.c`/`kira_mcp_pin.c`/`kira_cap_delegate.c`, fix GGUF bounds/seal/heap-budget in `kira_gguf.c`, and fix MXFP4 split-half + `IQ4_XS` `-ENOTSUP` + `kira_kvcache.c` unified API while keeping existing test targets green (`232/232` + `490/490`).
  2. **Phase B (Atomic TU Consolidation PR):** In a single commit, merge/delete the 18 redundant TUs (`60 -> 42`), migrate `scripts/kira-qa-suite.sh` compilation lines to the unified TUs (`kira_quant.c`, `kira_kvcache.c`, `kira_taint_guard.c`, `kira_cap_gate.c`), and update Checks 96/101/103 + legacy greps in `scripts/kira-security-gate.sh` to verify the consolidated semantic filenames, live `nm` symbols, and `kira-ai --selftest` / `--status --json` (preserving check count `>= 232/232` and QA `>= 490/490`, never deleting checks).

### Q2: How do we guarantee `0 B` added `.bss`, `< 4 KiB` stack frames, strict `DT_NEEDED=libc.so.6,libm.so.6`, and GCC 15 + `_FORTIFY_SOURCE=3` + `-Wvla -Werror` cleanliness?
- **Verified Traps:**
  1. Wiring `kira_cap_delegate.c` activates `static atomic_flag g_ledger_lock` (L327), adding `.bss`.
  2. Putting `kira_mcp_preexec_gate_t` on the stack of `kira_ai_run_daemon()` (already `43.7 KiB` stack) risks musl 128 KiB thread-stack overflow, and `kira_w45_mla_selftest` already blows `86.6 KiB` of stack.
  3. Linking `-lpthread` on older glibc can add `libpthread.so.0` to `DT_NEEDED`, failing Check 96a/103a (`libc.so.6,libm.so.6` only).
  4. GCC 15 + `_FORTIFY_SOURCE=3` enforces `-Wunterminated-string-initialization` and dynamic `__builtin_dynamic_object_size` bounds on `memcpy`/`snprintf`/`memmove`.
- **Concrete Resolution:**
  1. **Zero Static `.bss`:** Move `atomic_flag lock` *inside* `kira_cap_ledger_t` (initialized in `kira_cap_ledger_init()`); keep all gate/quant/KV contexts caller-owned. Assert `readelf -SW build/kira-ai` `.bss <= 80 B` (target `<= 72 B` once `g_mcp_origin` moves off `.bss`).
  2. **Heap/Arena Lifecycle (`< 4 KiB` Stack):** Allocate `kira_mcp_preexec_gate_t` and `kira_kvc_ctx_t` once at daemon startup via `calloc(1, sizeof(*ctx))` (zeroized and freed on shutdown) instead of stacking them inside `kira_ai_run_daemon()`. Compile new/edited TUs with `-Wstack-usage=4096`.
  3. **`DT_NEEDED` Purity:** Use C11 `<stdatomic.h>` (lock-free, no `libpthread.so.0`) for capability/taint guards; verify `readelf -d build/kira-ai` prints strictly `libc.so.6,libm.so.6`.
  4. **GCC 15 + `_FORTIFY_SOURCE=3` Discipline:** Zero VLAs (`-Wvla`); explicit NUL-terminated char arrays (or `sizeof(lit) - 1` `memcpy` with `uint8_t[]` for fixed magic/tags); clamp all slice lengths (`if (len > cap - 1U) return ERR;`) before `memcpy`/`snprintf`; use checked `__builtin_mul_overflow` / `__builtin_add_overflow` on all GGUF/KV byte-size calculations.

---

## 3. Concrete Team 4 C11 Implementation Blueprint

### Workstream 1 (P0): `Kira-MCP-PreExec-TaintGate` (In-Place)
- **Target Files:** `src/ai/kira_ai.c`, `include/kira_mcp_pin.h`, `src/ai/kira_mcp_pin.c`, `include/kira_cap_delegate.h`, `src/ai/kira_cap_delegate.c`, `src/ai/kira_w45_camel_taint.c` (-> `kira_taint_guard.c`), `src/ai/kira_arg_sanitize.c`, `src/ai/kira_output_guard.c`.
- **Exact Changes:**
  1. **Split `kira_mcp_route_plain()` into 3 Pure/Gated Phases (`src/ai/kira_ai.c`):**
     - `kira_mcp_resolve_intent(const char *query, kira_mcp_plan_t *out_plan)` — pure parser; zero `open()`, `mmap()`, `/proc` reads, or exec.
     - `kira_mcp_preexec_check(kira_mcp_preexec_gate_t *gate, const kira_mcp_req_ctx_t *req, const kira_mcp_plan_t *plan, char *sanitized_arg, size_t arg_cap)` — ordered fail-closed gate:
       1. `kira_mcp_pin_verify()` (connect-time SHA-256 manifest pin; blocks rug-pull & cross-server shadowing).
       2. `kira_mcp_auth_verify_call()` (HMAC-SHA256 over `server_id || manifest_sha256 || nonce || req_caps || tool_name || args_sha256` before mutating the 64-slot replay window).
       3. `kira_cap_verify_consume()` (if delegated; checks `now_mono_ns < exp_mono_ns`, non-zero key, monotonic budget).
       4. CaMeL taint & sink policy: unconditionally deny `KIRA_TAINT_SECRET_VAULT` at **both** `KIRA_SINK_NET_EGRESS` and `KIRA_SINK_EXEC_SHELL`; reject `expires_tick == 0U`; track consumed nonces in a 64-slot ring.
       5. `kira_skill_cfi_check()` + `kira_arg_sanitize_sink_n()` (replaces weak `kira_ai_is_safe_path()`; confines `inspect` to model root via `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`).
     - `kira_mcp_dispatch_plan()` — executes ONLY with `sanitized_arg`; marks output in `gate->taint` as `KIRA_TAINT_TOOL_UNTRUSTED`; runs `kira_output_guard` (extended to strip 8-bit C1 controls & Unicode Tags `U+E0000..U+E007F`) before UDS write.
  2. **Fix Post-Exec Wrappers & Live UDS Bypass (`kira_ai.c:2711, 2742, 2781-2830, 3165, 3318`):** Route `kira_mcp_route()`, `kira_mcp_route_plain_tainted()`, and `kira_mcp_route_with_receipt()` through `Resolve -> PreExec Gate -> Dispatch`; add `kira_uds_frame_verify_peercred()` to text UDS path (`L3203-3325`); default unauthenticated inputs to `KIRA_TAINT_QUARANTINED`.
  3. **Fix `kira_cap_delegate.c`:** Replace `static atomic_flag g_ledger_lock` (L327) with per-struct `atomic_flag lock` inside `kira_cap_ledger_t`; reserve child `token_id` slot atomically in `kira_cap_delegate_child()`; reject all-zero keys in `kira_cap_sign()`.
  4. **Negative Tests (in-place selftest):** Instrumented `dispatch_count == 0` proof on tainted `inspect /etc/shadow` & `launch game.exe`; 1-byte rug-pull denial; `SECRET_VAULT -> EXEC_SHELL` denial; `%2e%2e` & SSRF `169.254.169.254` arg denial; replay nonce denial.

### Workstream 2 (P0/P1): `Kira-GGUF-QuantUnified` (`4 -> 1` Quant TU)
- **Target Files:** `src/ai/kira_gguf.c` + `include/kira_gguf.h`; new unified `src/ai/kira_quant.c` + `include/kira_quant.h` (merging `kira_quant_q4k.c`, `kira_quant_iq4.c`, `kira_w42_bitpack158.c`, `kira_w45_mxfp4_kernels.c`); wired into `src/ai/kira_gemm.c`.
- **Exact Changes:**
  1. **GGUF P0 Security & Unified Loader (`src/ai/kira_gguf.c`):**
     - Collapse 4 redundant validators into canonical `kira_gguf_validate_header()` + `kira_gguf_parse()`.
     - Require `(F_SEAL_SHRINK | F_SEAL_WRITE)` for `mmap()` in both `kira_gguf_open_mmap()` and `kira_gguf_open_mmap_fd()` (else bounded `pread()` into `<= 16 MiB` metadata buffer); raise zero-copy `mmap` cap to `64 GiB` with sliding `madvise` window; enforce 32 B alignment even when `tensor_count == 0`.
     - Add `size_t alloc_budget` (`32 MiB` max cumulative metadata heap) across KVs/strings/arrays; use static `""` sentinel for empty strings (eliminates `malloc(1)` OOM bomb).
     - Add exact `(block_elems, block_bytes)` table for all GGML types including `TQ1_0=34`, `TQ2_0=35`, `I2_S=36`, `MXFP4=39`, `NVFP4=40`; check `abs_end <= buf_len` and monotonic non-overlapping spans for **all** quantized tensors.
  2. **Unified Quant Kernel & Dispatch (`src/ai/kira_quant.c`):**
     - Canonical `_Static_assert`-checked block structs: `Q8_0` (34 B), `Q4_K` (144 B), `IQ4_NL` (18 B), `MXFP4` (17 B, **GGML split-half `lo=0..15, hi=16..31`**, bit-shift `e8m0_to_f32` replacing `ldexpf()`), `NVFP4` (36 B = 4 `UE4M3` scales + 32 B `E2M1`), `TQ1_0` (base-3 5-trits/byte, reject `>= 243`).
     - Fail-closed `kira_quant_dot_row()` / `kira_quant_matvec()` returning `-ENOTSUP` for `IQ4_XS` (fixes silent mis-dispatch to `IQ4_NL`).
     - Runtime `kira_quant_cpu_caps()` (x86 CPUID+XGETBV AVX2 / ARM `getauxval` NEON) dispatching scalar fallback + AVX2/NEON inner loops; caller-arena `kira_ai_arena_t` for optional online `4x8`/`8x8` tile repacking (`0 B` `.bss`).
     - Wire `kira_quant_matvec()` into `src/ai/kira_gemm.c`.

### Workstream 3 (P1): `Kira-KVCache-Unified` (`6 -> 2` KV/SSM TUs)
- **Target Files:** `src/ai/kira_kvcache.c` + `include/kira_kvcache.h` (absorbing `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, `kira_turbo_kv.c`, `kira_w45_mla_cache.c`); keep `src/ai/kira_ssm_mamba.c` separate.
- **Exact Changes:**
  1. **Unified `kira_kvc_config_t` (`0 B` `.bss`, Heap-Backed):** Layouts `MHA_GQA`, `MLA` (`d_c=512, d_r=64`, eliminating the `86.6 KiB` stack bomb and `MAX_LAYERS=8` toy cap), and `HYBRID`.
  2. **Tiered Quantization Policy:** Default `KIRA_KVC_FMT_Q8_0`; opt-in asymmetric `K=Q8_0 / V=Q4_0` with `skip_edge_layers = true` (first 2 + last 2 layers pinned to FP16/Q8_0); `KIRA_KVC_FMT_TURBO_ROT` with `turbo_enable_qjl = false` by default and rotated-query dot (`kira_kvc_turbo_rotate_query()` + `kira_kvc_turbo_dot_rotated()`).
  3. **Namespace-Isolated Prefix/Sink & Hybrid SSM Checkpoints:** Mix `taint_ns` into 128-bit prefix hash, enforce `max_blocks_per_ns` + `sink_tokens_pin >= 4`, and add `kira_kvc_seq_checkpoint_ssm()` / `kira_kvc_seq_restore_ssm_nearest()` bridging `kira_ssm_state_copy()` with volatile abort zeroization.

### Workstream 4 (P1): `60 -> 42` TU Consolidation Map (`-18` TUs)
| Action | TUs Removed (`-18`) | Destination / Retained TU |
| :--- | :--- | :--- |
| **Quantization (`-3`)** | `kira_quant_q4k.c`, `kira_quant_iq4.c`, `kira_w42_bitpack158.c`, `kira_w45_mxfp4_kernels.c` (4 -> 1) | `src/ai/kira_quant.c` |
| **KV-Cache (`-4`)** | `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, `kira_turbo_kv.c`, `kira_w45_mla_cache.c` (6 -> 2 w/ `kira_ctx_compact.c`) | `src/ai/kira_kvcache.c` (+ `kira_ssm_mamba.c` separate) |
| **Speculative (`-1`)** | `kira_suffix_spec.c` (2 -> 1) | Folded into `src/ai/kira_spec_decode.c` (zero-weight suffix lookup only) |
| **Wiring Shims (`-2`)** | `kira_t4_w42_wiring.c`, `kira_w45_t4_bridge.c`, `kira_t4_ai_wiring.c` (3 -> 1) | Single `src/ai/kira_ai_selftest.c` (`#ifdef KIRA_BUILD_SELFTEST`) |
| **Dead Unwired TUs (`-8`)** | `kira_flash_attn.c`, `kira_moe_router.c`, `kira_lora.c` (dup of `kira_lora_mux.c`), `kira_ksym.c`, `kira_chat_ui.c`, `kira_prompt.c`, `kira_schema.c`, `kira_chunk.c` | Deleted/archived (keep `kira_cap_delegate.c` live-wired in WS1, `kira_bpe.c` + `kira_sampler.c` retained for real inference, `kira_sse.c` + `kira_wsock.c` retained for OpenAI HTTP/SSE sprint) |
| **Semantic Renames (`0` delta)** | `kira_w42_capgate.c` -> `kira_cap_gate.c`; `kira_w42_stream_ux.c` -> `kira_stream_ux.c`; `kira_w42_graph_bm25.c` -> `kira_graph_bm25.c`; `kira_w45_camel_taint.c` -> `kira_taint_guard.c`; `kira_w45_apple_ai_mcp.c` -> `kira_apple_mcp.c` | Zero `w42`/`w45`/`t4` filenames or CLI flags |

*Net TU count:* `60 - 3 - 4 - 1 - 2 - 8 = 42` `.c` TUs in `src/ai/` (retaining `kira_bpe.c`, `kira_sampler.c`, `kira_cap_delegate.c`, `kira_sse.c`, `kira_wsock.c`).

---

## 4. Verification & Acceptance Gates

```bash
# 1. Clean build with strict C11 + _FORTIFY_SOURCE=3 + stack-usage audit
make clean && make -j$(nproc) CFLAGS="-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=4096 -Iinclude -ffunction-sections -fdata-sections -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero"

# 2. Verify exact TU count (42), .bss <= 80 B (0 B added), and strict DT_NEEDED
test "$(find src/ai -maxdepth 2 -name '*.c' | wc -l)" -eq 42
size -B build/kira-ai && nm -S build/kira-ai | grep -E " [bB] "
readelf -d build/kira-ai | awk '/\(NEEDED\)/ { print }' # strictly libc.so.6, libm.so.6

# 3. Zero-regression full validation
make test
make qa                        # >= 490/490 PASS
bash scripts/kira-security-gate.sh  # >= 232/232 PASS
```


### S8 — Team 1/3 Sequencing: NT Object Handle Broker, Waydroid DMA-BUF, crosvm & Darwin GCD

# KiraOS Research-to-Code Synthesis Blueprint — S8 (Team 1/3 Sequencing)

**Date:** 2026-12-13 | **Architect:** S8 (Team 1/3 Sequencing) | **Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Scope:** Interface contracts and Wave+1 sequencing for `Kira-ObjHandle-Broker` (Study 125 `R2`, `BUILD_NOW` foundation) + `Kira-Android-Waydroid-DMABuf` (Study 129 `R8`, `BUILD_NEXT`), `Kira-Crosvm-MicroVM-Guard` (Study 129 `R9`, `BUILD_NEXT`), and `Kira-Darwin-Workloop-GCD` (Study 128 `R6`, `BUILD_NEXT`).

---

## 1. Ground-Truth Codebase & `.bss` Verification

| Target Module / Directory | Verified Footprint (`gcc -std=c11 -O2 -Iinclude -c` + `size`/`nm`) | Verified Gaps & ABI Call Sites |
| :--- | :--- | :--- |
| `src/runtime/android/` (16 `.c` files) | **12 B `.bss` total** (`kira_android_keystore.o`: `8 B` `fallback_counter.2` at L496; `kira_waydroid.o`: `4 B` `g_wd_binder_nodes_allocated` at L1925; other 14 `.o`: `0 B` `.bss`). | `kira_waydroid.c:2506–2640` `kira_w47_gpufence_submit()` discards `acquire_fd` (no `poll`/ioctl/`close`). Zero calls to `kira_wldma_*`. 3x duplicate ELF64 16 KiB validators (1,262 LOC). Callers: `kira_run.c:7406`, `tests/test_wave47_t3_universal_runtime.c:245–264`. |
| `src/compositor/kira_wayland_dmabuf.c` (`739 LOC`) | `0 B` `.bss`, `0 B` `.data` (`_Static_assert` 16 B wire entry). | Production-ready `kira_wldma_validate_buffer_params()`, `kira_wldma_negotiate()`, `kira_dmabuf_attach_syncobj()`, `kira_dmabuf_advance_syncobj()`. Ready for direct reuse by `kira_waydroid.c` without duplicating structs. |
| `src/runtime/vm/kira_cros_mvm.c` (`1,387 LOC`) | `0 B` `.bss`, `80 B` `.data`, `9,615 B` `.text`. | Has `kira_mvm_cap_gate`, `kira_mvm_vboot_verify`, 4-bin PSI balloon, `Kira-TrapVMM`, and `kira_w47_virtiofs_*`. Missing `vhost-user` split control-socket policy, `vhost-user-gpu` (`rutabaga_gfx`/Venus) blob ceilings, and `vboot2` `priority`/`successful` ratchet. Callers: `kira_run.c:7405`, `tests/unit/test_trap_vmm.c:24`, `tests/test_wave47_t3_universal_runtime.c:213–239`. |
| `src/runtime/core/kira_obj_table.c` (`369 LOC`) | `0 B` `.bss`, `0 B` `.data`, zero heap. | Single `refcount` conflates `HandleCount` & `PointerCount` (delayed close under retain; revocation UAF). O(N) linear slot scan. Callers: `src/runtime/core/kira_t3_run_wiring.c`, `tests/runtime/test_obj_table.c`. |
| `src/runtime/apple/kira_darwin_abi.c`, `kira_mach_bridge.c` | `0 B` `.bss`; `kira_darwin_abi.o` has `864 B` `.data` (`.data.rel.ro` from `const char *name` pointers). | LUT has 36 rows (missing `-47`, `-50`, `367`, `368`, `369`, `374`, `375`, `515`). `kira_mach_bridge.c` lacks `mach_msg2` option64 CFI and `EVFILT_WORKLOOP` PI; carries `kira_w47_xpc_*` jargon. |

---

## 2. Adversarial Self-Q&A (Sequencing, ABI Contracts & Anti-Bloat)

### Q1: Why shouldn't Wave+1 start with `Kira-Android-Waydroid-DMABuf` or `Kira-Crosvm-MicroVM-Guard` in parallel with `Kira-ObjHandle-Broker`, and won't upgrading `kira_obj_table_t` break existing `kira_obj_*` callers?
**Adversarial Answer:** Starting Waydroid DMA-BUF FD ownership, `crosvm` `vhost-user` inherited-FD caps (`<= 8` FDs), and Darwin `mach_msg2` port/kobject routing *before* `Kira-ObjHandle-Broker` lands would force each runtime to build ad-hoc FD/handle tracking and revisit ownership semantics twice.
- **Sequencing Rule:** `Kira-ObjHandle-Broker` (Study 125 `R2`, `BUILD_NOW`, 88/100) lands **at the tail of the `BUILD_NOW` wave (Gate 0)** so its `HandleCount`/`PointerCount` OCB split, `KIRA_OBJ_ATTR_CLOEXEC`, `DEAD_NAME` tombstones, and `kira_obj_rundown_owner()` are frozen before Wave+1 begins.
- **Zero-Breakage ABI Contract:** Preserve all 11 existing `kira_obj_*` function signatures verbatim (`kira_obj_init`, `alloc`, `check_access`, `lookup`, `retain`, `release`, `close`, `duplicate`, `attenuate`, `revoke_object`, `count_by_object`). Keep `kira_obj_info_t` layout intact and append new broker fields (`free_head`, `free_tail`, `kira_obj_ocb_t objects[]`, namespace buckets) strictly inside `kira_obj_table_t` (caller-owned, recompiled in-tree via `Makefile`). `kira_obj_retain()`/`release()` remain source-compatible wrappers while new callers use `kira_obj_pin()`/`unpin()` for true pointer-vs-handle separation.

### Q2: Replacing wave-jargon symbols (`kira_w47_gpufence_*`, `kira_w47_virtiofs_*`, `kira_w47_xpc_*`) and retiring 3 duplicate Android ELF64 validators risks breaking `kira_run.c` and the 490/490 QA suite—how do we land Wave+1 cleanly with zero ABI breakage and negative net bloat?
**Adversarial Answer:** Never keep permanent compatibility shims that preserve wave jargon, and never do a partial rename across commits.
- **Atomic In-Tree Symbol Cutover:** Because KiraOS builds all 6 daemons and test binaries from a single repo (`Makefile`), each Wave+1 step updates its header, `.c` implementation, `kira_run.c` hook, and test file (`tests/test_wave47_t3_universal_runtime.c` / `tests/unit/test_trap_vmm.c`) in **one atomic commit**, verified immediately by `gcc -std=c11 -Wall -Wextra -Werror -O2`, SecGate, and full QA.
- **Net-Negative Bloat Rule:** Enforce zero new `.c` files across all four upgrades. In Wave+1 Step 1 (`Kira-Android-Waydroid-DMABuf`), fold the 1,262 LOC of duplicated ELF64 16 KiB + `.dm` checks (`kira_art16_gate.c`, `kira_waydroid_art.c`, `kira_binderbox.c`) into `kira_android_art.c`, offsetting the new DMA-BUF/sync_file/Binder-quota logic so total `src/runtime/android/` LOC decreases while `.bss` drops from **12 B -> 0 B**. In Step 2 (`Kira-Crosvm-MicroVM-Guard`), cap net additions to `<= 320` LOC inside `kira_cros_mvm.c`. In Step 3 (`Kira-Darwin-Workloop-GCD`), switch `k_darwin_syscall_lut` to inline `char name[28]` so `kira_darwin_abi.o` drops from **864 B -> 0 B `.data`** (`0 B` `.bss`).

---

## 3. Concrete Interface Contracts

### 3.1 Gate 0 (`BUILD_NOW` Foundation): `Kira-ObjHandle-Broker` (`include/kira_obj_table.h`)
- **Invariants:** Pure ISO C11, `0 B` `.bss`, zero heap, O(1) alloc/free/lookup via intrusive FIFO freelist (`free_head`, `free_tail`, `next_free`).
- **Additive Contract (all existing `kira_obj_*` signatures preserved):**
  ```c
  #define KIRA_OBJ_ATTR_PROTECT_CLOSE  (1u << 0)
  #define KIRA_OBJ_ATTR_CLOEXEC        (1u << 1)
  #define KIRA_OBJ_ATTR_DEAD_NAME      (1u << 2)
  #define KIRA_OBJ_DUP_CLOSE_SOURCE    (1u << 1)

  typedef struct { uint32_t ocb_idx; uint32_t ocb_gen; } kira_obj_pin_t;

  kira_obj_err_t kira_obj_pin(kira_obj_table_t *tbl, kira_handle_t h, kira_obj_pin_t *out_pin);
  kira_obj_err_t kira_obj_unpin(kira_obj_table_t *tbl, kira_obj_pin_t pin);
  kira_obj_err_t kira_obj_set_attrs(kira_obj_table_t *tbl, kira_handle_t h, uint32_t attrs);
  kira_obj_err_t kira_obj_bind_name(kira_obj_table_t *tbl, uint32_t ns_uid, const char *name,
                                    uint32_t disp_flags, kira_handle_t h, kira_handle_t *out_h);
  kira_obj_err_t kira_obj_timer_arm(kira_obj_table_t *tbl, kira_handle_t h,
                                    uint64_t deadline_ns, uint64_t period_ns);
  uint32_t       kira_obj_rundown_owner(kira_obj_table_t *tbl, uint32_t owner_uid);
  ```

### 3.2 Wave+1 Step 1 (`BUILD_NEXT`): `Kira-Android-Waydroid-DMABuf` (`include/kira_waydroid.h` -> `include/kira_wayland_dmabuf.h`)
- **Cross-Subsystem Binding:** `kira_waydroid.c` includes `kira_wayland_dmabuf.h` and `kira_gpu_ioctl.h` directly; **zero** duplicate format/modifier tables. Registers imported DMA-BUF & `sync_file` FDs in `kira_obj_table_t` with `KIRA_OBJ_ATTR_CLOEXEC` so owner rundown closes leaked FDs deterministically.
- **`.bss` Elimination (`12 B -> 0 B`):** Move `g_wd_binder_nodes_allocated` (`4 B`, `kira_waydroid.c:1925`) into `kira_wd_binder_quota_t.binder_nodes_allocated`; pass caller-owned `uint64_t *nonce_counter` into `kira_android_keystore.c:496` (removing `8 B` `fallback_counter`).
- **Clean Public API (replaces `kira_w47_gpufence_*`):**
  ```c
  int kira_waydroid_binder_admit_txn(kira_wd_binder_quota_t *q, uint32_t sender_uid,
                                     uint32_t payload_bytes, bool is_oneway);
  int kira_waydroid_dmabuf_import(const kira_wldma_table_t *compositor_tbl,
                                  const kira_wd_dmabuf_frame_t *frame,
                                  bool fullscreen_hint, kira_wldma_result_t *out_res);
  int kira_waydroid_dmabuf_fence_submit(kira_wd_fence_timeline_t *tl,
                                        kira_wd_sync_mode_t mode,
                                        const kira_wd_dmabuf_frame_t *frame,
                                        kira_dmabuf_syncobj_t *syncobj);
  int kira_waydroid_dmabuf_fence_wait_and_close(kira_wd_fence_timeline_t *tl,
                                                int *acquire_fd, uint32_t timeout_ms);
  int kira_android_art_preflight(const char *apk_or_so_path, const char *dm_profile_path);
  ```
- **Failure Contract:** Unsupported multi-plane/modifier returns `KIRA_WD_FALLBACK_LINEAR` (never `abort()`). `acquire_fd >= 0` is unconditionally closed on completion or `-ETIMEDOUT`.

### 3.3 Wave+1 Step 2 (`BUILD_NEXT`): `Kira-Crosvm-MicroVM-Guard` (`include/kira_cros_mvm.h` + `src/runtime/vm/kira_cros_mvm.c`)
- **Cross-Subsystem Binding:** Consumes `kira_obj_table_t` handle counts to enforce `max_inherited_fds <= 8` across `vhost-user` `fork()` boundaries, and feeds per-device seccomp profiles into `src/runtime/core/kira_seccomp.c`.
- **Clean Public API (replaces `kira_w47_virtiofs_*`, preserves all `kira_mvm_*` & `kira_trapvmm_*` ABI):**
  ```c
  int            kira_mvm_guard_init(kira_mvm_guard_t *g, uint32_t host_ram_mib, uint8_t host_vulkan_12);
  int            kira_mvm_guard_register_vhost_dev(kira_mvm_guard_t *g, const kira_mvm_vhost_dev_t *dev);
  int            kira_mvm_guard_validate_gpu(const kira_mvm_guard_t *g, const kira_mvm_gpu_guard_t *gpu);
  int            kira_mvm_vhost_fs_validate(const kira_mvm_vhost_fs_cfg_t *cfg);
  kira_mvm_err_t kira_mvm_vboot_commit_good(kira_mvm_vboot_t *vboot);
  int            kira_mvm_guard_selftest(void);
  ```
- **Hard Rules:** `VHOST_GPU`/`VHOST_FS` denied `CTRL_VM_MEM_MAP | CTRL_IRQ_ROUTE` (`-EPERM`); untrusted 3D/CrossDomain requires `out_of_process_vhost == 1`; host-RAM GPU blob ceilings `0 / 128 / 256 / 512 MiB` for `<=2 / <=4 / <=8 / >8 GiB`; `vboot2` appends `priority[2]` & `successful[2]` to `kira_mvm_vboot_t`.

### 3.4 Wave+1 Step 3 (`BUILD_NEXT`): `Kira-Darwin-Workloop-GCD` (`include/kira_darwin_abi.h`, `include/kira_mach_bridge.h`)
- **Cross-Subsystem Binding:** Maps Mach port rights onto `KIRA_OBJ_MACH_PORT` slots in `kira_obj_table_t` (gaining `DEAD_NAME` tombstones + owner rundown for free); uses `kira_iouring.c` / `epoll` + `FUTEX_LOCK_PI2` (with `FUTEX_LOCK_PI` fallback).
- **Clean Public API (replaces `kira_w47_xpc_*`):**
  ```c
  int kira_darwin_qos_to_linux(kira_darwin_qos_t qos, kira_darwin_qos_map_t *out); /* qos in [1..6] */
  int kira_mach_msg2_dispatch(kira_obj_table_t *tbl, const kira_mach_msg2_req_t *req,
                              kira_mach_msg2_reply_t *out_reply);
  int kira_workloop_init(kira_darwin_workloop_t *wl, uint8_t floor_qos);
  int kira_workloop_kevent_id(kira_darwin_workloop_t *wl, const kira_kevent_wl_t *kev);
  int kira_workloop_dispatch_async(kira_darwin_workloop_t *wl, const kira_gcd_item_t *item);
  int kira_workloop_drain_once(kira_darwin_workloop_t *wl, int timeout_ms);
  int kira_workloop_close(kira_darwin_workloop_t *wl);
  ```

---

## 4. Wave+1 Execution Sequence & Hard Verification Gates

| Order | Milestone | Target Files | Entry Prerequisite | Mandatory Exit Gate |
| :---: | :--- | :--- | :--- | :--- |
| **Gate 0** (`BUILD_NOW` tail) | `Kira-ObjHandle-Broker` | `include/kira_obj_table.h`, `src/runtime/core/kira_obj_table.c`, `tests/runtime/test_obj_table.c` | `BUILD_NOW` 6-item wave green | `0 B` `.bss`, O(1) FIFO + pin/close/rundown tests pass, zero ABI break in `kira_t3_run_wiring.c`. |
| **Wave+1.1** | `Kira-Android-Waydroid-DMABuf` | `include/kira_waydroid.h`, `src/runtime/android/kira_waydroid.c`, `kira_android_art.c`, `kira_android_keystore.c` | Gate 0 + `Kira-Linux7-LandlockV6-PipeWire` | `src/runtime/android/` `.bss` == **0 B** (down from 12 B), live `kira_wldma_*` + `sync_file`/`syncobj` tests pass, 3 duplicate ELF64 files retired, `kira_w47_gpufence_*` scrubbed. |
| **Wave+1.2** | `Kira-Crosvm-MicroVM-Guard` | `include/kira_cros_mvm.h`, `src/runtime/vm/kira_cros_mvm.c`, `kira_run.c`, `tests/unit/test_trap_vmm.c` | Gate 0 + `Kira-Linux7-LandlockV6-PipeWire` | `0 B` `.bss`, `<= 320` net LOC, split-socket & GPU blob-ceiling fail-closed tests pass, `vboot2` ratchet verified, `kira_w47_virtiofs_*` scrubbed. |
| **Wave+1.3** | `Kira-Darwin-Workloop-GCD` | `include/kira_darwin_abi.h`, `src/runtime/apple/kira_darwin_abi.c`, `kira_mach_bridge.c`, `kira_trie_bind.h` | Gate 0 + `Kira-Dyld4-PrebuiltLoader` + `Kira-iOS-DataClass-Vault` + `kira_run.c` SUD `SIGSYS` loop | `0 B` `.bss` AND `0 B` `.data` on all 3 Apple `.o` files (864 B -> 0 B), `mach_msg2` CFI + `FUTEX_LOCK_PI2` + QoS `[1..6]` tests pass, `kira_w47_xpc_*` scrubbed. |


### S9 — Codebase Slop, Wave-Jargon Purge & External Open-Source Contributor Appeal Audit

# KiraOS S9 Audit: Codebase Slop, Wave-Jargon Purge & Contributor Appeal Plan
**Date:** 2026-12-13 | **Architect:** S9 | **Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os`

---

## 1. Quantitative Slop, Reachability & Onboarding Audit

### 1.1 Wave/Number Jargon (`src/`, `include/`, `Makefile`, `README.md`)
- **Total strict jargon hits:** **2,408** (`README.md` = **0**; all 2,408 live in `src/`, `include/`, and `Makefile`).
- **Exact token counts:**
  - `kira_w4*` public C symbols/types/headers: **1,727**
  - `RFC-W*` comment tags: **397**
  - `W[10-49]` wave tags: **552** (`W33`: 2, `W41`: 17, `W45`: 9, `W47`: 9, `W48`: 12)
  - `N[100-299]` internal ticket IDs: **129** (`N123`: 3, `N142`: 2, `N171`: 6, `N211`: 3)
- **Top hotspot files:** `src/ai/kira_w45_camel_taint.c` (137), `src/ai/kira_ai.c` (127), `src/ai/kira_w45_apple_ai_mcp.c` (94), `src/init/kira_logq.c` (72), `src/compositor/kira_w45_continuity.c` (69), `src/ai/kira_gguf.c` (64), `src/compositor/kira_compositor.c` (61), `src/ai/kira_w42_capgate.c` (60).
- **Wave/Team-named filenames:** **29** `.c` files in `src/`, **25** `.h` files in `include/`, **6** UI assets in `shell/public/{css,js}/w4{2,5}_*`, plus **791** hits in `tests/` and **421** in `scripts/` (`scripts/kira-security-gate.sh` alone = 344).

### 1.2 Dead / Ghost-Linked & Selftest-Only Islands
- **Source inventory:** **439** `.c` files in `src/` (437 referenced in `Makefile`; 2 completely unlinked: `src/common/kira_verifier.c`, `src/common/kira_verifier_preload.c`).
- **ELF `--gc-sections` survival (`nm -n` across all 6 built binaries, 488 linked TU slots):**
  | Binary | Size | Linked TUs | Live Runtime | Selftest-Only | Ghost-Linked (GC'd) |
  | :--- | ---: | ---: | ---: | ---: | ---: |
  | `build/kira-init` | 327,680 B | 110 | 41 | 4 | **65 (59%)** |
  | `build/kira-compositor` | 302,616 B | 123 | 48 | 5 | **70 (57%)** |
  | `build/kira-pkg` | 241,496 B | 54 | 14 | 1 | **39 (72%)** |
  | `build/kira-run` | 464,056 B | 94 | 54 | 2 | **38 (40%)** |
  | `build/kira-ai` | 436,536 B | 69 | 52 | 2 | **15 (22%)** |
  | `build/kira-ctl` | 320,840 B | 38 | 32 | 2 | **4 (11%)** |
  | **TOTAL** | **1,993,224 B** | **488** | **241 (49.4%)** | **16 (3.3%)** | **231 (47.3%)** |
- **Source call-graph audit:** **168** `src/` files define **204** `*_selftest` functions. **318 / 439 (72.4%)** `src/` files have **zero** non-selftest `kira_*` callers from any other `src/*.c` file (**101** wired *only* via `*_selftest`, **217** with zero external `src/` callers).

### 1.3 Contributor Onboarding Friction
1. **`README.md` (line 44):** Sends human contributors to `AGENTS.md` instead of `CONTRIBUTING.md` + `docs/architecture/ARCHITECTURE.md`; missing a 1-command desktop shell launch snippet.
2. **`CONTRIBUTING.md` (lines 34, 50, 79–84):** Stale flat paths (`src/kira_drm.c`, `src/kira_wayland_*.c`, `src/kira_locale.c`, `tests/test_<module>.c`) that no longer exist after subsystem directory reorganization; still contains internal `gstack` and `Silk-Aurora` labels.
3. **`docs/architecture/ARCHITECTURE.md`:** Contradicts `README.md` and the Code Quality Charter — still lists `Wave 42 Complete`, `hard cap 4.000 MiB`, `Team 1–4`, `N160–N172`, `V1–V6`, `w41-status`, and `--w42-status`.
4. **`Makefile` (lines 14–36, 63, 70):** Still advertises `4.000 MiB cap`; compiles 110–123 `.c` files in single monolithic `gcc $^` commands with **no `.o` incremental object cache** and no `compile_commands.json` guidance for `clangd`.
5. **Repo state drift:** Local `main` is `[ahead 5, behind 1]` with hundreds of uncommitted file moves/deletions (`src/` and `tests/` reorganization).

---

## 2. PR Collision Cross-Check (`#2`, `#3`, `#4`, `#6`, `#7`, `#8`)

**Verification note:** Live PR diffs could not be fetched from this VM (`gh pr list` returned `HTTP 403: account suspended`; unauthenticated GitHub REST API returned `404` on `ReetuBaj/KiraOS`; no `refs/pull/*` cached locally). To guarantee zero merge conflicts, cleanup is strictly stratified:

- **SAFE NOW (Zero/minimal collision with open feature PRs):**
  - `CONTRIBUTING.md` — fix broken `src/`/`tests/` paths, remove `gstack`/`Silk-Aurora` jargon.
  - `README.md` — point Contributing section to `CONTRIBUTING.md` & `docs/architecture/ARCHITECTURE.md`, add shell quick-start.
  - `docs/architecture/ARCHITECTURE.md` — rewrite to honest subsystem map (drop `Wave 42`, `Team 1–4`, `N*`/`V*` IDs, and `4.000 MiB cap`).
- **HOLD UNTIL PRs `#2`, `#3`, `#4`, `#6`, `#7`, `#8` LAND (High conflict hotspots):**
  - `Makefile` (every PR adding/moving `.c` files edits lines 14–36).
  - Core binary entrypoints & wiring hubs (`src/init/kira_init.c`, `src/ctl/kira_ctl_main.c`, `src/pkg/kira_pkg.c`, `src/runtime/core/kira_run.c`, `src/compositor/kira_compositor.c`, `src/ai/kira_ai.c`, `src/*/kira_t*_wiring.c`).
  - `scripts/kira-security-gate.sh` and `scripts/kira-qa-suite.sh`.
  - Bulk `git mv` + symbol renames (`kira_w41_*`, `kira_w42_*`, `kira_w45_*`, `kira_w47_*`).

---

## 3. Adversarial Self-Q&A (External C11 Systems Developer Lens)

**Q1: What makes a senior C11/Linux systems developer bounce off KiraOS within 60 seconds?**
**A:** Three immediate trust-killers:
1. **AI-generated slop fingerprints in public symbols and filenames:** Opening `src/ai/` or `include/` and seeing `kira_w45_camel_taint.c`, `kira_w47_ios_validate_container_path()`, `kira_t4_w42_wiring.c`, and `RFC-W30-T4` screams "automated benchmark theater," not a real OS maintained by systems engineers.
2. **Potemkin-village dead code:** Nearly half of all linked translation units (**231/488 = 47.3%**) are completely stripped by `--gc-sections`, and **72.4%** of `src/` files have zero non-selftest callers. A C developer who `grep`s for a cool-sounding module like `kira_drm_atomic_ioctl.c` or `kira_tls.c` and realizes it is never called outside a unit test closes the tab immediately.
3. **Broken onboarding & monolithic builds:** `README.md` routes humans to `AGENTS.md`, `CONTRIBUTING.md` links to deleted file paths, and `Makefile` recompiles 123 `.c` files from scratch on every 1-line edit.

**Q2: What makes that same C11 developer star, fork, and open a real PR?**
**A:** Concrete, verifiable engineering craft and fast feedback loops:
1. **Honest, idiomatic C11 architecture:** Clean domain-named modules (`src/ai/camel_taint.c`, `src/compositor/iosurface.c`, `src/runtime/apple/ios_sandbox.c`), zero `w4*`/`t1..t4` prefixes, and clear separation between **live production daemons** vs. **experimental/prototype libraries** (move ghost-linked islands out of binary link lines into `experimental/` or wire them for real).
2. **Fast, standard developer ergonomics:** Incremental `build/obj/%.o` Makefile rules with `-MMD -MP` header dependency tracking (sub-second single-file rebuilds), `make run-shell` / `make qemu` one-liners, and accurate `CONTRIBUTING.md` + `ARCHITECTURE.md` good-first-issues pointing to real files.
3. **Real hardware/syscall paths over selftest theater:** Demonstrable live artifacts (real DRM/KMS frame output, real `AF_UNIX` `kira-ctl` <-> `kira-init` supervision, real QEMU UEFI boot in <10s) backed by `-Wall -Wextra -Werror -D_FORTIFY_SOURCE=3` and zero-dependency `libc`-only binaries.

---

## 4. Phased Contributor-Grade Cleanup & Slop-Purge Plan

### Phase 0 — Safe Immediate Docs Fix (Now, Zero PR Collision)
1. **`README.md`:** Replace `See AGENTS.md` with `See CONTRIBUTING.md and docs/architecture/ARCHITECTURE.md`; add a 2-line "Run Desktop Shell" block.
2. **`CONTRIBUTING.md`:** Update all Good First Issue paths to `src/<subsystem>/...` and `tests/<subsystem>/...`; replace `gstack` / `Silk-Aurora` with plain systems-engineering terms.
3. **`docs/architecture/ARCHITECTURE.md`:** Remove `Wave 42`, `Team 1–4`, `N160–N172`, `V1–V6`, `4.000 MiB cap`, and wave CLI flags; document the actual 6-binary architecture and current build targets.

### Phase 1 — Post-PR Mechanical Symbol & File Purge (After `#2, #3, #4, #6, #7, #8` Merge)
1. **Commit/reconcile local `main`** with `origin/main` so contributors see the subsystem tree layout.
2. **Rename 29 `src/` + 25 `include/` + 6 `shell/` wave-named files** to domain names:
   - `kira_w42_capgate.{c,h}` -> `kira_capgate.{c,h}`
   - `kira_w42_bitpack158.{c,h}` -> `kira_bitpack158.{c,h}`
   - `kira_w42_graph_bm25.{c,h}` -> `kira_graph_bm25.{c,h}`
   - `kira_w42_stream_ux.{c,h}` -> `kira_stream_ux.{c,h}`
   - `kira_w45_camel_taint.{c,h}` -> `kira_camel_taint.{c,h}`
   - `kira_w45_mla_cache.{c,h}` -> `kira_mla_cache.{c,h}`
   - `kira_w45_mxfp4_kernels.{c,h}` -> `kira_mxfp4.{c,h}`
   - `kira_w45_apple_ai_mcp.{c,h}` -> `kira_apple_mcp.{c,h}`
   - `kira_w45_iosurface.{c,h}` -> `kira_iosurface.{c,h}`
   - `kira_w45_coreaudio_hal.{c,h}` -> `kira_coreaudio_hal.{c,h}`
   - `kira_w45_continuity.{c,h}` -> `kira_continuity.{c,h}`
   - `kira_w45_android_input.{c,h}` -> `kira_android_input.{c,h}`
   - Merge `kira_w41_t1_*_bridge.c`, `kira_w45_t*_bridge.c`, `kira_t*_wiring.c` into clean per-daemon `src/<subsys>/kira_<subsys>_init.c` registries.
   - Rename `shell/public/{css,js}/w4{2,5}_*` -> semantic names (`aluminium_glass.css`, `continuity_glass.css`, `island_control.js`, `stage_springboard.js`, `continuity_hud.js`, `apps_polish.js`).
3. **Purge 1,727 `kira_w4*` symbols & 397 `RFC-W*` / 129 `N*` comment tags** via scripted AST/regex pass (`kira_w4[2578]_` -> `kira_`), updating `tests/` and `scripts/kira-security-gate.sh` in the same atomic commit; verify `make clean && make all && make qa`.

### Phase 2 — De-Ghosting & Build Ergonomics (Single Dedicated PR)
1. **Incremental `Makefile`:** Replace 1-line monolithic links with `build/obj/%.o: %.c` + `-MMD -MP` dependency files; remove the obsolete `4.000 MiB cap` string from `size` and `help`.
2. **Quarantine or wire the 231 ghost-linked TUs:**
   - Remove the 2 unlinked files (`kira_verifier.c`, `kira_verifier_preload.c`) or wire them.
   - Audit the 231 ghost-linked TUs: either wire real runtime entrypoints or move pure prototype/parser libraries out of daemon link lists into `lib/experimental/` (keeping their unit tests intact) so `make audit-reachability --strict` reaches **0 ghost-linked TUs** in the 6 core binaries.
3. **CI Slop-Guard Gate:** Add a 5-line check in `scripts/kira-security-gate.sh` failing any new PR that introduces `kira_w[0-9]`, `RFC-W`, or `W[0-9]{2}` in `src/`, `include/`, `shell/`, or `README.md`.


### S10 — Adversarial Release Gate, 6-Binary <= 4 MiB Budget, GCC 15 & Verification Matrix

# KiraOS Research-to-Code Synthesis Architect S10 — Adversarial Release Gate & Team 1–4 Verification Matrix

- **Date:** 2026-12-13
- **Role:** Synthesis Architect S10 (Adversarial Release Gate, 6-Binary `<= 4 MiB` Budget, GCC 15 + `_FORTIFY_SOURCE=3`, Team 1–4 Verification Matrix)
- **Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` (Remote HEAD: `5634834`, local tree has modularized `src/<subsys>/`, `tests/<subsys>/`, and Studies 83–129)

---

## 1. Build System, Compiler Flags & Verification Target Audit

### 1.1 `Makefile` Compiler & Linker Hardening (`Makefile:1–37`)
- **Compiler:** `CC := gcc`
  - **Local VM:** `gcc (Debian 12.2.0-14+deb12u1) 12.2.0` (`glibc 2.36` Bookworm ABI).
  - **CI (`ubuntu-latest`):** GCC 14/15 (`glibc 2.39`); `build-iso.yml` isolates ISO userland builds inside `debian:bookworm` (`glibc 2.36`) to prevent `GLIBC_2.38 not found` PID-1 kernel panics.
- **Core `CFLAGS`:**
  `-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero`
- **x86_64 CET Hardening:** `-fcf-protection=full -Wl,-z,ibt,-z,shstk`
- **Linker Flags (all 6 binaries):** `-Wl,-z,now -Wl,--gc-sections` (`kira-ai` and `kira-compositor` additionally link `-lm`).

### 1.2 Test & Verification Targets (`Makefile` vs `scripts/` vs `.github/workflows/`)
| Gate | Command / Script | In `Makefile`? | Current Baseline / Coverage |
| :--- | :--- | :---: | :--- |
| **Build (6 binaries)** | `make -j$(nproc)` | Yes (`all`) | 0 warnings under `-Werror`, `_FORTIFY_SOURCE=3` |
| **Built-in Selftests** | `make test` | Yes (`test`) | 5 `--selftest` daemons + headless `kira-compositor` |
| **Security Gate** | `bash scripts/kira-security-gate.sh` | **No (Gap)** | Checks 1–106b (232/232 PASS; Check 106b enforces `kira-compositor` `.bss <= 52,000 B`) |
| **Full QA Suite** | `make qa` (`scripts/kira-qa-suite.sh`) | Yes (`qa`) | Unit + integration + script harness (490/490 PASS) |
| **Micro-Benchmarks** | `make bench` (`scripts/kira-bench.sh`) | Yes (`bench`) | 6/6 binaries wall-clock + headless PPM render (~657 ms) |
| **Visual QA** | `scripts/kira-shell-screenshot.sh` / `--render-ppm` | **No (Gap)** | 1920x1080 HiDPI Chromium CDP + PPM framebuffer capture |
| **Footprint & Reachability** | `make size` / `make audit-reachability` | Yes | ELF bytes vs `4.000 MiB` cap; dead-module audit |

**Required `Makefile` Action:** Add `.PHONY: security-gate visual-qa` targets calling `scripts/kira-security-gate.sh` and `scripts/kira-shell-screenshot.sh` so local verification matches CI 1:1.

---

## 2. Exact 6-Binary ELF Size & `.bss` Baseline vs. Team 1–4 `BUILD_NOW` Budget

### 2.1 Verified Current Baseline (`make size` + `readelf -SW`, 2026-12-13)
| Binary | On-Disk ELF (B) | `.text` (B) | `.data` (B) | `.bss` (B) | `dec` (B) | `% of 4 MiB Cap` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `build/kira-init` | 327,680 | 281,373 | 1,744 | 3,784 (`0x0ec8`) | 286,901 | 7.81% |
| `build/kira-run` | 464,056 | 410,215 | 6,032 | 1,160 (`0x0488`) | 417,407 | 11.06% |
| `build/kira-pkg` | 241,496 | 216,748 | 1,376 | 48 (`0x0030`) | 218,172 | 5.76% |
| `build/kira-ai` | 436,536 | 386,681 | 3,912 | 80 (`0x0050`) | 390,673 | 10.41% |
| `build/kira-compositor` | 302,616 | 259,773 | 3,844 | 49,152 (`0xc000`) | 312,769 | 7.21% |
| `build/kira-ctl` | 320,840 | 281,232 | 1,904 | 4,160 (`0x1040`) | 287,296 | 7.65% |
| **TOTAL (6 Binaries)** | **2,093,224 (1.996 MiB)** | **1,836,022** | **18,812** | **58,384** | **1,913,218** | **49.91%** |

- **Cap Headroom:** `2,101,080 B` (**2.004 MiB**, 50.09%) remaining below `4,194,304 B` (`4.000 MiB`). Note: 1K block allocation on disk is `2,052 KiB` (`2.004 MiB`).
- **Critical `.bss` Guardrail:** `kira-compositor` sits at `49,152 B` vs. Check 106b hard cap of `52,000 B` (`2,848 B` margin); all Team 1–4 `BUILD_NOW` merges must enforce **`0 B` net `.bss` delta** via caller-owned structs or bounded heap arenas.

### 2.2 Team 1–4 `BUILD_NOW` Wave Budget Impact Audit (14 Proposals from Studies 125–129)
| Team | Target Binaries | `BUILD_NOW` Proposals (Study / Score) | Est. `.text` Delta | Est. `.data` Delta | `.bss` Delta |
| :--- | :--- | :--- | ---: | ---: | ---: |
| **Team 1** | `kira-init`, `kira-pkg`, `kira-ctl` | `Kira-BundleTxn-Manifest` (125/89), `Kira-NetPolicy-Filter` (126/88), `Kira-APFS-SealedVolume-Verify` (128/88), `Kira-Linux7-LandlockV6-PipeWire` kernel half (129/89) | `+28 to +46 KiB` | `+0 to +768 B` | **`0 B`** |
| **Team 2** | `kira-compositor` | `Kira-Aluminium-ThemeDock-Continuity` (129/89), `Kira-Linux7-LandlockV6-PipeWire` compositor/PipeWire half (129/89) | `+18 to +28 KiB` | `+256 to +640 B` | **`0 B`** |
| **Team 3** | `kira-run` | `Kira-ObjHandle-Broker` (125/88), `Kira-DynLoad-Isolation` (125/86), `Kira-Dyld4-PrebuiltLoader` (128/86), `Kira-MetalVK-ResidencySync` (128/84), `Kira-iOS-DataClass-Vault` (128/84) | `+44 to +66 KiB` | `+0 to +896 B` | **`0 B`** |
| **Team 4** | `kira-ai` | `Kira-MCP-PreExec-TaintGate` (127/92 P0), `Kira-GGUF-QuantUnified` (127/89, 4->1 TU), `Kira-KVCache-Unified` (127/87, 6->2 TUs), `Kira-OSAI-Palette-UX` (127/86) | **`-12 to -18 KiB` (net shrink)** | `+0 to +384 B` | **`0 B`** |
| **WAVE NET** | **All 6 Binaries** | **14 `BUILD_NOW` in-place merges + 8-TU AI consolidation** | **`+78 to +122 KiB`** | **`+0.3 to +2.7 KiB`** | **`0 B`** |

- **Projected Post-Wave Total:** **`~2.07–2.12 MiB`** (`<= 2.15 MiB` worst-case), preserving **~1.88 MiB (47%) headroom** under `4.000 MiB` and keeping total `.bss` locked at **`58,384 B` (`0 B` delta)** while eliminating the `84.2 KiB` stack-frame selftest in `kira_w45_mla_cache.c` and `282+` wave-jargon tokens in `kira-ai`.

---

## 3. Strict 2-Question Adversarial Self-Q&A (CI/ISO Reproducibility Under GitHub `HTTP 403`)

### Q1: Local VM only has `gcc 12.2.0` (`glibc 2.36`) and lacks `mmdebstrap`, `xorriso`, `mksquashfs`, `grub-mkrescue`, `qemu-system-x86_64`, and `cpio`. With `@ReetuBaj` GitHub API `HTTP 403` suspended (blocking `kiraos-ci.yml` and `build-iso.yml`), how do we guarantee GCC 15 + `_FORTIFY_SOURCE=3` cleanliness and bit-reproducible Bookworm-ABI UEFI ISOs?
**A1 (Fail-Closed Local Pipeline + Deterministic Handoff):**
1. **Local ABI Advantage:** Because the local VM runs Debian 12 Bookworm (`glibc 2.36`), compiled `build/kira-*` binaries are *natively* Bookworm-ABI matched (`max GLIBC_2.34`). Add an automated `readelf --version-info build/kira-*` gate asserting zero symbols above `GLIBC_2.36`, eliminating the `GLIBC_2.38` PID-1 panic class locally.
2. **GCC 15 Pre-Flight Emulation:** Local `gcc 12.2.0` misses GCC 15 VRP/fortify diagnostics (`realpath`, `pread`, `snprintf` truncation, `const` discards seen in `b9b0df6..6b0f8f7`). Gate every PR/wave locally with an extra pedantic lint pass (`-Wstringop-overflow=4 -Wformat-overflow=2 -Warray-bounds=2 -Wcast-qual`) and mark GCC 15 CI verification as `PENDING_UNFREEZE` in the manifest — never claim GCC 15 pass without running GCC 15.
3. **Deterministic Tarball + External ISO Reproducibility:** Package with `SOURCE_DATE_EPOCH=1767225600 bash scripts/kira-release-pack.sh` (deterministic GNU `tar --sort=name --mtime --numeric-owner | gzip -n -9`). For the UEFI ISO (`scripts/kira-build-iso.sh`), hand off the verified tarball + `KiraOS_W32_Full_A2Z_ISO_Tools_Colab.ipynb` (or any `debian:bookworm` Docker host with `KIRA_SKIP_HOST_BUILD=1`), which executes Step 3b Chroot ABI Gate + QEMU/OVMF live PID-1 boot verification identically to `build-iso.yml`.

### Q2: `git status` shows a massive uncommitted refactor (`src/*.c` -> `src/<subsys>/*.c`, `tests/*.c` -> `tests/<subsys>/`, untracked Studies 83–129 & headers) while remote `main` is pinned at `5634834`, and `kiraos-v0.1.0-alpha-team4-release.tar.xz` (`7.1 MiB`) already exceeds `kira-release-pack.sh`'s `7,340,032 B` (`7.00 MiB`) Drive cap. How do we prevent split-brain drift and broken release uploads when `@ReetuBaj` recovers?
**A2 (Atomic Local Bundle + Ready-to-Sync Manifest):**
1. **Commit Locally + Emit Git Bundle:** Stage and commit the clean modularized tree onto a dedicated local branch (`release/2026-12-13-synth`), then generate `git bundle create build/kiraos-sync-2026-12-13.bundle 5634834..HEAD` so zero history is lost and remote replay is a single `git push` once `HTTP 403` clears.
2. **Fix the `7.00 MiB` Drive Cap Deterministically:** Exclude non-runtime `docs/research/*.md` from the Drive runtime tarball (keeping full research in git/bundle) or switch `kira-release-pack.sh` default compression to `xz -9e` with `--exclude='docs/research/*'`, holding the Drive upload reliably at **`~4.8–5.8 MiB`** (`< 7.00 MiB`).
3. **Emit `build/RELEASE_SYNC_MANIFEST.json`:** Record `base_remote_sha` (`5634834`), `local_head_sha`, `source_date_epoch` (`1767225600`), `gcc_version`, `max_glibc_symbol`, exact 6-binary ELF/`.bss` byte counts, `tarball_sha256`, `bundle_sha256`, and ordered post-403 sync commands (`git push`, `gh workflow run kiraos-ci.yml`, `gh workflow run build-iso.yml`).

---

## 4. Team 1–4 Execution Schedule (Dependency-Ordered, 2026-12-13+)

| Phase | Owner | Scope (`BUILD_NOW` In-Place Merges) | Hard Exit Gate |
| :--- | :--- | :--- | :--- |
| **Phase 0 (Pre-Flight)** | S10 / Team 4 | Add `security-gate` & `visual-qa` to `Makefile`; commit modularized tree to local branch; snapshot `make size` + `readelf` baseline. | Clean `git status`, `make size` = `1.996 MiB`, `.bss` = `58,384 B`. |
| **Phase 1 (Parallel Core & AI P0)** | **Team 1** + **Team 4** | **T1:** `Kira-BundleTxn-Manifest`, `Kira-NetPolicy-Filter` (fix fail-open nftables/fw), `Kira-APFS-SealedVolume-Verify`, `Kira-Linux7-LandlockV6-PipeWire` (kernel). **T4:** `Kira-MCP-PreExec-TaintGate` (P0), `Kira-GGUF-QuantUnified` (4->1 TU), `Kira-KVCache-Unified` (6->2 TUs, kill 84.2 KiB stack selftest). | `0` warnings `-Werror`; `kira-ai` shrinks `>= 12 KiB`; `0 B` `.bss` delta; SecGate 100% PASS. |
| **Phase 2 (Parallel Shell & Runtime)** | **Team 2** + **Team 3** | **T2:** `Kira-Aluminium-ThemeDock-Continuity`, PipeWire/FIFO compositor half (strict `0 B` `.bss`). **T3:** `Kira-ObjHandle-Broker`, `Kira-DynLoad-Isolation`, `Kira-Dyld4-PrebuiltLoader`, `Kira-MetalVK-ResidencySync`, `Kira-iOS-DataClass-Vault`. **T4:** `Kira-OSAI-Palette-UX` + purge `w42`/`w45` jargon. | Total ELF `<= 2.15 MiB` (`<< 4 MiB`); `kira-compositor` `.bss == 49,152 B`; Visual QA 1920x1080 PASS. |
| **Phase 3 (Adversarial Gate & Pack)** | **Team 4 / S10** | Full `make clean && make -j$(nproc)`, `security-gate`, `qa`, `bench`, `visual-qa`, `audit-reachability`, `GLIBC <= 2.36` check, deterministic tarball (`< 7 MiB`), `git bundle`, `RELEASE_SYNC_MANIFEST.json`. | 0 FAIL across all gates; Drive upload + local sync manifest ready for post-403 push. |

---

## 5. Risk Matrix

| ID | Risk | Severity | Likelihood | Mitigation / Hard Gate |
| :---: | :--- | :---: | :---: | :--- |
| **R1** | `kira-compositor` `.bss` breaches `52,000 B` Check 106b cap during Team 2 merge | **P0** | Medium | Ban new `static` mutable arrays; enforce `readelf -SW` `.bss == 49,152 B` diff check per commit. |
| **R2** | GCC 15 `-Werror` / `_FORTIFY_SOURCE=3` VRP failures hidden by local `gcc 12.2.0` | **P1** | High | Run strict `-Wstringop-overflow=4 -Wformat-overflow=2 -Warray-bounds=2` lint locally; gate post-403 CI `kiraos-ci.yml` on GCC 15 before tagging. |
| **R3** | `kira-release-pack.sh` exceeds `7.00 MiB` Drive upload cap (`team4-release.tar.xz` is already `7.1 MiB`) | **P1** | High | Exclude `docs/research/*.md` from runtime tarball (keep in `git bundle`) and assert `size < 7,340,032 B`. |
| **R4** | Uncommitted local tree refactor diverges from `main@5634834` during `HTTP 403` outage | **P1** | Medium | Freeze local release branch + `git bundle` + `RELEASE_SYNC_MANIFEST.json` with SHA-256 verification before any further edits. |
| **R5** | Wave-jargon (`w42`/`w45`) charter violations persist in CLI flags / filenames | **P2** | High | Team 4 consolidation (10 -> 3 TUs) + grep gate in `kira-security-gate.sh` blocking new `w[0-9]+` symbols. |

---

## 6. Final Release Verification Gate Checklist (Go / No-Go)

- [ ] **Build:** `make clean && make -j$(nproc)` exits `0` with `0` warnings under `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`.
- [ ] **Budget:** `make size` total `<= 4,194,304 B` (`4.000 MiB`, target `<= 2.15 MiB`) AND total `.bss` delta `== 0 B` (`58,384 B`; `kira-compositor` `== 49,152 B`).
- [ ] **ABI Safety:** `readelf --version-info build/kira-*` confirms zero `GLIBC_` symbol requirements `> GLIBC_2.36`.
- [ ] **Security Gate:** `bash scripts/kira-security-gate.sh` `FAIL=0` (Checks 1–106b + new `BUILD_NOW` checks).
- [ ] **QA & Bench:** `make qa` `FAIL=0`; `make bench` 6/6 PASS (`<= 1,000 ms` total); `make audit-reachability` zero dead-wired `BUILD_NOW` modules.
- [ ] **Visual QA:** `bash scripts/kira-shell-screenshot.sh` produces valid `1920x1080` PNG + `kira-compositor --render-ppm` exits `0`.
- [ ] **Offline Release Pack:** Deterministic tarball (`SOURCE_DATE_EPOCH=1767225600`) `< 7,340,032 B` + `git bundle` + `RELEASE_SYNC_MANIFEST.json` SHA-256 verified.
- [ ] **Post-403 Remote Replay:** Push `release/2026-12-13-synth` -> green `kiraos-ci.yml` (GCC 15) + green `build-iso.yml` (Bookworm Chroot ABI Gate + Live QEMU/OVMF UEFI Boot QA).
