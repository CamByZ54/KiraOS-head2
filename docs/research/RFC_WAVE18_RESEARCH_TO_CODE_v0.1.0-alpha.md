# KiraOS Clean-Room Engineering RFC — Wave 18 (`RFC-W18`)
**Version Target:** `v0.1.0-alpha` (strictly honest versioning — zero fake bumps)  
**Synthesis Scope:** Clean-room cross-check of Research Wave 7 Microsoft OS Evolution Series (Notes `19`–`21`: MS-DOS → Windows NT 3.5 → Win2K → NT 5.x Kernel/HAL, Win32/USER/GDI, and Storage/NTFS/Boot) + previously un-audited live C11 modules across Teams 1–4 (`kira-init`, `kira-ctl`, `kira-compositor`, `kira-run`, `kira-pkg`).  
**Clean-Room Policy:** Zero proprietary source code copied. Only architectural invariants, failure-mode prevention, and C11 hardening contracts derived from live KiraOS source inspection.

---

## 1. Executive Summary Matrix

| Proposal ID | Owner | Primary Modules (`src/` / `include/`) | Core Gap / Risk Addressed | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **RFC-W18-T1-A** | Team 1 (Core/Security) | `kira_acpi.c`, `kira_tpm2.c`, `kira_ctl.c` | Symlink/TOCTOU on ACPI lid & power-state writes; short-read & `EV_NO_ACTION` corruption in TPM2 event-log replay | Unit tests + `kira-ctl` hardware telemetry + Security Gate |
| **RFC-W18-T1-B** | Team 1 (Core/Security) | `kira_ota_verity_bundle.c`, `kira_dmverity.c`, `kira_initramfs.c`, `kira_efi_gpt_boot.c`, `kira_ext4_sb.c`, `kira_init.c` | 1-block dm-verity Merkle root divergence; `rw`+`kira.verity=1` bypass; missing GPT header/array CRC32; invalid ext4 superblock invariants | `kira-init --selftest` bootchain test + unit tests |
| **RFC-W18-T2-A** | Team 2 (Shell/Compositor) | `kira_wayland_xdg.c`, `kira_wayland_frac.c`, `kira_damage.c`, `kira_wayland_screencopy.c` | `int32_t` popup positioner overflow; `NaN`/non-positive scale handling; damage area overflow; stale screencopy damage rect after output resize | Compositor unit tests + `1920x1080` Chromium Visual QA |
| **RFC-W18-T2-B** | Team 2 (Shell/Compositor) | `kira_drm_atomic_ioctl.c`, `kira_drm_atomic.c` | Missing `S_ISCHR` check on DRM fd; silent fallback on non-atomic real DRM; HDR10/FP16 `bpp` miscalculation; partial-mutation atomic reqs & `ASYNC\|ALLOW_MODESET` | DRM atomic mock & error-path unit tests |
| **RFC-W18-T3-A** | Team 3 (Runtime/Sandbox) | `kira_seccomp.c`, `kira_cgroup.c`, `kira_ns.c`, `kira_fw.c` | **x32 ABI (`__X32_SYSCALL_BIT`) seccomp denylist bypass**; cgroup symlink TOCTOU & zero quota; `manifest.env` symlink/perm race; non-canonical CIDR & control chars | Sandbox security unit tests + Security Gate |
| **RFC-W18-T3-B** | Team 3 (Runtime/Gaming) | `kira_gaming.c`, `kira_steam_compat.c`, `kira_dxvk.c`, `kira_gamemode.c` | **OOB read when `game_arg_count > 8`**; ICD/manifest symlink traversal; DXVK conf injection (`\n`/`=`/`#`) & TOCTOU quarantine; un-restored `PR_SET_TIMERSLACK` | Gaming/runtime unit tests + `kira-run` regression |
| **RFC-W18-T4-A** | Team 4 (`kira-pkg` Archives) | `kira_tar.c`, `kira_zip.c`, `kira_lz4.c`, `kira_zstd_hdr.c` | TAR extraction symlink/chmod TOCTOU; ZIP overlapping-LFH bombs & duplicate names; unbounded LZ4/Zstd decompression/RLE bombs | Bounded archive/decompression fuzz-style tests |
| **RFC-W18-T4-B** | Team 4 (`kira-pkg` Transport) | `kira_http.c`, `kira_dns.c` | HTTP/1.1 `TE`+`CL` request smuggling, duplicate `CL`, `204`/`304` framing, trailer smuggling; forward/cyclic DNS compression pointers & control chars in labels | HTTP smuggling + DNS wire-format unit tests |

---

## 2. Adversarial Self-Q&A (Where KiraOS Wins vs. Real Gaps vs. Over-Engineering)

### Q1: Where is KiraOS (`v0.1.0-alpha`) already architecturally stronger than the NT 3.5 / Win2K / NT 5.x patterns studied in Notes 19–21?
- **User-space Isolation vs. Kernel-Mode GDI/USER (`win32k.sys`)**: NT 4.0/5.x moved USER/GDI into Ring 0 for 1990s IPC performance, creating decades of kernel LPE surface. KiraOS keeps `kira-compositor` (Wayland/DRM atomic), `kira-shell`, and `kira-ai` strictly in unprivileged user space with explicit IPC boundaries.
- **Immutable A/B OTA + dm-verity vs. Mutable System Registry/NTFS**: NT 3.5/5.x booted off mutable `C:\WINNT` partitions where driver/update drift corrupted the OS. KiraOS already implements A/B slot state, `flock`-guarded OTA transitions, and dm-verity root verification.
- **Explicit C11 Capability & Sandbox Primitives**: Unlike legacy Win32 ambient authority, KiraOS already pairs seccomp-BPF, cgroups v2, namespaces, and firewall rules in modular C11 libraries.

### Q2: What are the highest-severity real gaps found in the live C11 codebase?
1. **Seccomp x32 ABI Bypass (`src/kira_seccomp.c:644`)**: Filtering `AUDIT_ARCH_X86_64` without rejecting `__X32_SYSCALL_BIT` (`0x40000000U`) allows a sandboxed process to invoke denylisted syscalls via x32 numbering.
2. **Gaming Argument OOB Read (`src/kira_gaming.c:627`)**: Unchecked `req->game_arg_count` can read past the fixed 8-slot argument array.
3. **1-Block dm-verity Merkle Root Mismatch (`kira_ota_verity_bundle.c` vs. `kira_dmverity.c`)**: Single-block images diverge between bundle generation and runtime verification, breaking minimal test/recovery images.
4. **HTTP Smuggling & Archive Bombs (`kira_http.c`, `kira_zip.c`, `kira_tar.c`, `kira_lz4.c`, `kira_zstd_hdr.c`)**: `kira-pkg` parsers lack strict RFC 9112 framing rejection (`TE`+`CL`, duplicate `CL`, `204`/`304`) and bounded decompression/overlap-bomb guards.

### Q3: What over-engineering must we explicitly avoid?
- **No Kernel-Mode Compositor / GDI Rewrite**: Never pull windowing or rendering into kernel space.
- **No Custom NTFS / Legacy FAT/DOS Compatibility Layer**: KiraOS stays on Linux `ext4`/`btrfs`/`overlayfs`/`dm-verity` rather than reimplementing NT MFT/USN journaling.
- **No Full Recursive DNS Resolver or Custom TLS Stack**: Harden `kira_dns.c` wire parsing and `kira_http.c` framing strictly as bounded C11 parser libraries without bloating `kira-pkg` into a full browser/resolver engine.
- **No Speculative HAL Abstraction Layers**: Keep ACPI/TPM2/DRM atomic interfaces direct over Linux sysfs/devnodes with strict `O_NOFOLLOW` + `fstat()` validation.

---

## 3. Detailed Engineering Proposals (Teams 1–4)

### Team 1 — Core Kernel, Bootchain & Hardware Security

#### `RFC-W18-T1-A`: ACPI Symlink Hardening & TPM2 Event-Log Replay Integrity
- **Target Files**: `src/kira_acpi.c`, `src/kira_tpm2.c`, `include/kira_tpm2.h`, `src/kira_ctl.c`
- **Concrete Changes**:
  1. `src/kira_acpi.c` (lines ~55, 535, 605, 643):
     - Route lid-state and power-state reads through `read_small_file_nofollow()` (`open(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` + `fstat()` `S_ISREG` + bounded read).
     - In `kira_acpi_write_power_state()`, remove the `lstat()` + `O_CREAT` TOCTOU pattern; open existing sysfs node directly with `O_WRONLY | O_NOFOLLOW | O_CLOEXEC`, verify `fstat()` is `S_ISREG`, and write atomically.
  2. `src/kira_tpm2.c` (lines ~749, 895, 933):
     - In `kira_tpm2_dev_transceive()`, loop `poll()` + `read()` until the full 10-byte TPM2 response header and declared `responseSize` are received (with `CLOCK_MONOTONIC` timeout), preventing short-read truncation.
     - In `kira_tpm2_replay_eventlog()`, skip PCR extend/hash on `KIRA_TPM2_EV_NO_ACTION` (`0x00000003`) per TCG PC Client Profile spec.
     - Add `kira_tpm2_replay_log_only()` so event logs can be verified offline/in-selftest without requiring `/dev/tpmrm0`.
  3. `src/kira_ctl.c`:
     - Wire ACPI power/lid health and TPM2 event-log replay status into `collect_hardware_telemetry()`.
- **Verification Criteria**:
  - Symlinked mock sysfs paths rejected with `ELOOP`/`EINVAL`; short-read mock TPM2 stream reassembled cleanly; `EV_NO_ACTION` entry does not alter simulated PCR digest; `kira-ctl` telemetry prints ACPI + TPM2 replay summary.

#### `RFC-W18-T1-B`: Verified Bootchain Parity (dm-verity, Initramfs, GPT CRC32, Ext4 SB)
- **Target Files**: `src/kira_ota_verity_bundle.c`, `src/kira_dmverity.c`, `src/kira_initramfs.c`, `src/kira_efi_gpt_boot.c`, `include/kira_efi_gpt_boot.h`, `src/kira_ext4_sb.c`, `src/kira_init.c`
- **Concrete Changes**:
  1. `src/kira_ota_verity_bundle.c` (~558–608) & `src/kira_dmverity.c` (~494–567):
     - Align 1-block Merkle root calculation so bundle builder and runtime verifier produce identical root digests for single-block images.
     - Reject invalid `verity_block_size` (must be power of two in `[512, 65536]`) and overlapping data/hash partition ranges.
  2. `src/kira_initramfs.c` (~693, 826, 986):
     - Reject kernel cmdlines combining `rw` with `kira.verity=1`.
     - Require `dm_verity` and `overlay` modules in the verified boot manifest before allowing verity mount transition.
  3. `src/kira_efi_gpt_boot.c` (~782, 879):
     - Add `KIRA_EFIBOOT_ERR_CRC = -7` and `kira_efigpt_verify_table_crc32()` validating both GPT header CRC32 (with `HeaderCRC32` zeroed) and partition entry array CRC32.
  4. `src/kira_ext4_sb.c` (~275):
     - Reject `s_inodes_count == 0` and invalid `s_first_data_block` (must be `1` for 1024-byte blocks, `0` for `>= 2048`-byte blocks).
  5. `src/kira_init.c`:
     - Wire `kira_init_selftest_bootchain()` into `kira-init --selftest` exercising GPT CRC32, ext4 SB, initramfs policy, and 1-block verity parity.
- **Verification Criteria**:
  - `kira-init --selftest` passes with new bootchain sub-check; corrupted GPT header/array returns `KIRA_EFIBOOT_ERR_CRC`; `rw kira.verity=1` rejected.

---

### Team 2 — Compositor, Wayland & DRM Atomic

#### `RFC-W18-T2-A`: Wayland Popup Overflow, Fractional Scale, Damage & Screencopy Sync
- **Target Files**: `src/kira_wayland_xdg.c`, `include/kira_wayland_xdg.h`, `src/kira_wayland_frac.c`, `src/kira_damage.c`, `src/kira_wayland_screencopy.c`
- **Concrete Changes**:
  1. `src/kira_wayland_xdg.c` (~139–213, 780–901):
     - Widen popup anchor/offset/flip/slide arithmetic to `int64_t` and clamp final coordinates to `[INT32_MIN, INT32_MAX]`.
     - Define `KIRA_XDG_CONSTRAINT_ALL_MASK (0x3Fu)` and reject unknown constraint adjustment bits.
  2. `src/kira_wayland_frac.c` (~72, 101, 526):
     - Guard floating-point scale inputs against `NaN`/`!isfinite()` and reject `buffer_scale <= 0`.
  3. `src/kira_damage.c` (~338):
     - Use saturating `uint64_t` arithmetic for sweep-line damage area accumulation to eliminate overflow on huge synthetic rects.
  4. `src/kira_wayland_screencopy.c` (~492–523):
     - Synchronize `frame->region` and `frame->damage` to `cap.captured_rect` after output resize so clients never receive out-of-bounds damage rectangles.
- **Verification Criteria**:
  - Extreme `INT32_MAX` popup positioner inputs do not trigger UB/wrap; `NaN` and `buffer_scale=0` rejected; post-resize screencopy frame damage stays within `captured_rect`.

#### `RFC-W18-T2-B`: DRM Atomic Device Validation, HDR10/FP16 BPP & Commit Atomicity
- **Target Files**: `src/kira_drm_atomic_ioctl.c`, `include/kira_drm_atomic_ioctl.h`, `src/kira_drm_atomic.c`
- **Concrete Changes**:
  1. `src/kira_drm_atomic_ioctl.c` (~177, 458, 572, 824, 888):
     - Enforce `fstat()` `S_ISCHR` in DRM `open()` so non-character files cannot be passed as DRM devices.
     - Return `-EOPNOTSUPP` when `!is_mock && !atomic_capable` rather than silently continuing.
     - Fix `fourcc_min_bpp()` for HDR10 (`XRGB2101010`/`ARGB2101010` = `4 bpp` / 32-bit packed) and FP16 (`XRGB16161616F`/`ARGB16161616F` = `8 bpp` / 64-bit).
     - Probe `KIRA_DRM_CAP_ADDFB2_MODIFIERS` and store `bool modifiers_capable` on device state.
     - Use `CLOCK_MONOTONIC` deadline loop on `EINTR` in `wait_flip()`.
  2. `src/kira_drm_atomic.c` (~248–335, 455):
     - Pre-check `prop_count + needed <= KIRA_DRMA_MAX_PROPS` before mutating request arrays so failed additions leave the atomic request completely unmodified.
     - Reject invalid flag combination `KIRA_DRMA_FLAG_ASYNC | KIRA_DRMA_FLAG_ALLOW_MODESET` in `kira_drma_req_commit()`.
- **Verification Criteria**:
  - Regular-file open fails; non-atomic non-mock returns `-EOPNOTSUPP`; HDR10/FP16 stride checks match 4/8 bytes per pixel; `ASYNC|ALLOW_MODESET` rejected; full atomic request remains clean on capacity failure.

---

### Team 3 — Universal Runtime, Sandbox & Gaming

#### `RFC-W18-T3-A`: Seccomp x32 Bypass Closure & Sandbox Isolation Hardening
- **Target Files**: `src/kira_seccomp.c`, `src/kira_cgroup.c`, `src/kira_ns.c`, `src/kira_fw.c`
- **Concrete Changes**:
  1. `src/kira_seccomp.c` (~644):
     - Emit BPF check rejecting `nr & __X32_SYSCALL_BIT` (`0x40000000U`) when `arch == AUDIT_ARCH_X86_64` to close the x32 denylist bypass.
     - Check `errno == ERANGE` and trailing garbage in `parse_u32_token()`.
  2. `src/kira_cgroup.c` (~40, 62, 591, 647):
     - Pin cgroup directory FD and use `openat(dirfd, file, O_NOFOLLOW | O_CLOEXEC)` + `fstat()` `S_ISREG` for all cgroup controller writes.
     - Reject `cpu_quota_usec == 0` (invalid zero-quota stall).
  3. `src/kira_ns.c` (~279, 702):
     - Open `manifest.env` with `O_NOFOLLOW | O_CLOEXEC` and strict `0600` mode; loop `read()`/`write()` across `EINTR` and partial transfers on sync pipes.
  4. `src/kira_fw.c` (~21, 217):
     - Canonicalize IPv4/IPv6 CIDR network addresses by masking host bits; reject ASCII control characters (`< 0x20` or `0x7F`) in `app_id`.
- **Verification Criteria**:
  - BPF verifier/unit test confirms `SYS_ptrace | 0x40000000U` is blocked; cgroup symlink escape fails; `cpu_quota_usec == 0` rejected; non-canonical CIDR masked cleanly and control-char `app_id` rejected.

#### `RFC-W18-T3-B`: Gaming OOB Fix, Steam/DXVK Injection Guards & GameMode Restoration
- **Target Files**: `src/kira_gaming.c`, `src/kira_steam_compat.c`, `src/kira_dxvk.c`, `src/kira_gamemode.c`
- **Concrete Changes**:
  1. `src/kira_gaming.c` (~92, 171, 627):
     - Enforce `req->game_arg_count <= 8` before indexing `req->game_args[]` (fixes OOB read).
     - Scan Vulkan ICD manifests with `O_NOFOLLOW | O_CLOEXEC` + `fstat()` `S_ISREG` and reject control characters in launch arguments/paths.
  2. `src/kira_steam_compat.c` (~211, 459):
     - Open Steam appmanifest files via `openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` and reject truncated/unterminated ACF quoted tokens.
  3. `src/kira_dxvk.c` (~504, 783):
     - In `kira_dxvk_conf_set()`, reject keys/values containing `\n`, `\r`, `=`, or `#` to prevent config-line injection.
     - Verify `(st_dev, st_ino)` before cache quarantine rename and generate unique collision-free quarantine paths.
  4. `src/kira_gamemode.c` (~493, 550):
     - Restore `PR_SET_TIMERSLACK` to `0UL` (kernel default reset) on `deactivate()`.
     - Add AMD CCD0 topology and battery power-supply sysfs probes for safe governor decisions.
- **Verification Criteria**:
  - `game_arg_count = 9` returns `-EINVAL` cleanly; truncated ACF fails parse; DXVK `\n`/`=` injection rejected; GameMode deactivate restores timerslack.

---

### Team 4 — `kira-pkg` Archive, Compression & Network Parser Hardening

#### `RFC-W18-T4-A`: Bounded Archive Extraction & Decompression Bomb Defense
- **Target Files**: `src/kira_tar.c`, `include/kira_tar.h`, `src/kira_zip.c`, `include/kira_zip.h`, `src/kira_lz4.c`, `include/kira_lz4.h`, `src/kira_zstd_hdr.c`, `include/kira_zstd_hdr.h`
- **Concrete Changes**:
  1. `src/kira_tar.c` (~869–1011):
     - Extract using pinned directory FDs with `openat(..., O_NOFOLLOW | O_CLOEXEC)` and `fchmod()` on the opened FD (eliminating path-based symlink/chmod TOCTOU).
     - Add `kira_tar_extract_bounded()` enforcing max entry count, max single-file bytes, and max total extracted bytes.
  2. `src/kira_zip.c` (~542–719):
     - Add `kira_zip_reader_open_bounded()` with `KIRA_ZIP_ERR_BOMB` (overlapping LFH byte ranges / excessive expansion ratio) and `KIRA_ZIP_ERR_DUPLICATE` (duplicate normalized entry names).
     - Reject `DATA_DESC` / encrypted-flag mismatches between Central Directory and Local File Header, and cap allocations before `malloc()`.
  3. `src/kira_lz4.c` (~47, 246):
     - Add `kira_lz4_decompress_bounded()` returning `KIRA_LZ4_ERR_BOMB` when expansion exceeds configured output cap or ratio.
  4. `src/kira_zstd_hdr.c` (~71, 336):
     - Add `kira_zstd_scan_stream_bounded()` enforcing `max_window_size <= 128 MiB`, `block_size <= min(window_size, 128 KiB)`, and RLE block bomb ratio limits.
- **Verification Criteria**:
  - Synthetic overlapping-LFH ZIP bomb returns `KIRA_ZIP_ERR_BOMB`; duplicate ZIP entry returns `KIRA_ZIP_ERR_DUPLICATE`; LZ4/Zstd RLE bombs rejected before large allocation; TAR symlink-swap test blocked.

#### `RFC-W18-T4-B`: RFC 9112 HTTP Anti-Smuggling & Strict DNS Wire-Format Validation
- **Target Files**: `src/kira_http.c`, `include/kira_http.h`, `src/kira_dns.c`, `include/kira_dns.h`
- **Concrete Changes**:
  1. `src/kira_http.c` (~662–1056):
     - Reject **any** message containing both `Transfer-Encoding` and `Content-Length`.
     - Reject multi-value `Transfer-Encoding` where `chunked` is not the final coding, unknown transfer codings, `HTTP/1.0` with `Transfer-Encoding`, duplicate `Content-Length` headers, and `204`/`304` responses carrying framing headers.
     - Reject trailing whitespace after chunk-size without `;` extension delimiter and forbidden framing headers inside chunk trailers (`Content-Length`, `Transfer-Encoding`, `Host`).
     - Add `kira_http_decode_chunked_bounded()` enforcing total decoded size and chunk-count limits.
  2. `src/kira_dns.c` (~441–793):
     - Enforce strict backward-only DNS compression pointers (`ptr < cur`) to prevent forward/cyclic pointer loops.
     - Reject embedded `.` and ASCII control characters in wire labels; replace addition-based bounds checks with overflow-safe subtraction (`end - cur < needed`); reject trailing garbage bytes after the last RR.
     - Add `kira_dns_validate_response()` verifying TXID, QR bit, and question echo match the outgoing query.
- **Verification Criteria**:
  - All HTTP smuggling vectors (`CL+TE`, `TE+CL`, `dup-CL`, `HTTP/1.0+TE`, `204+CL`, trailer `CL`) return parse error; forward/cyclic DNS pointers, embedded-dot labels, and trailing bytes rejected.

---

## 4. Recommended Execution Order & Security Gate Plan
1. **Queue Order**: Complete remaining `RFC-W17` build waves (`RFC-W17-T1/T2/T3-A/B`) first, then execute `RFC-W18` across Teams 1–4 (`RFC-W18-T1/T2/T3/T4-A/B`).
2. **Global Acceptance Bar per Wave**:
   - `make clean && make all` with **0 warnings** (`-std=c11 -O2 -Wall -Wextra -Werror`).
   - Full `make qa` 100% PASS (0 FAIL, 0 SKIP) + new dedicated unit tests per proposal.
   - New static Security Gate checks (`scripts/kira-security-gate.sh` Checks 45+) enforcing x32 seccomp rejection, `game_arg_count <= 8`, `TE`+`CL` rejection, and backward-only DNS pointers.
   - `make bench` + `scripts/kira-live-demo.sh` + `1920x1080` Chromium Visual QA (when Team 2 touches shell/compositor).
