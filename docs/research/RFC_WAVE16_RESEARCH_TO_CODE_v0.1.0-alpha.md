# RFC-W16: Delta Research-to-Code Synthesis Blueprint (`v0.1.0-alpha`)

**Date:** 2026-12-08  
**Baseline:** Post-Team-1-Wave-16 & Post-Team-3-Wave-12 (`make clean && make all` 0 warnings, `make qa` 348/348 PASS, Security Gate `PASS=105/0`, `make bench` 6/6 580 ms)  
**Scope:** Strictly **delta-only** clean-room cross-check of newly audited live modules across Teams 1–4 against Subsystems `01`–`15` (`docs/research/QNA_INDEX.md`), without duplicating `RFC-W15-T1/T3` (already 100% closed) or `RFC-W15-T2/T4` (queued for upcoming Team 2/4 runs).  
**Clean-Room Rule:** Strictly `v0.1.0-alpha`, zero proprietary code, zero new unwired stubs — every proposal fixes verified P1/P2 bugs or wires existing linked modules into live paths.

---

## 1. Executive Cross-Check Summary (Adversarial Self-Q&A)

| Pillar | Where KiraOS `v0.1.0-alpha` Is Already Stronger | Top Newly Verified P1/P2 Bugs & Wiring Gaps | Over-Engineering to Avoid |
| :--- | :--- | :--- | :--- |
| **Team 1** (`Storage/Boot/OTA`) | `kira_ota.c` already has `0600` `O_EXCL`+`fsync`+`rename`+dir-`fsync` + CT hash compare; `kira_overlay.c` supports `FICLONE` CoW; `kira_btrfs.c` validates Castagnoli CRC32C padding; `kira_gpt.c` has >2 TiB protective MBR saturation & backup fallback. | `kira_gpt.c:812-866,645-649` small-disk underflow/OOB write & unbounded `last_usable_lba`; `kira_fstab.c:56-121,559` raw `fopen`, `\012` injection, `/mnt/../etc` bypass & unvalidated `overlay` opts; `kira_overlay.c:666,922,1172` `stat()` symlink roots, whiteout unlink-before-create resurrection & overflow drop; `kira_ota.c:716,854` staging while `BOOTING_UNVERIFIED` & dead-slot resurrection + 0 live callers in `kira-init`/`kira-ctl`. | No custom kernel FS/HAL or userspace page cache, no dual A/B state machines, no `libmount` clone. |
| **Team 2** (`Wayland/HDR/Shell`) | `kira_wayland_dmabuf.c` v4 feedback + scanout scoring; `kira_wayland_shm.c` overflow-safe stride/offset checks; `kira_wayland_xdg.c` async ping/pong + 6-step positioner; pure-C11 PQ/HLG/ACES/FSR kernels. | `kira_hdr_tonemap.c:189-376` `+Inf` `Inf/Inf=NaN` highlight-to-black inversion & negative BT.2020 phantom luminance; `kira_wayland_shm.c:204,31` pool destroy UAF & missing `memfd` `F_SEAL_SHRINK`; `kira_wayland_dmabuf.c` missing plane-params validator; `kira_wayland_xdg.c` signed `int32_t` overflow UB; `app_sysmon.js:2534,3057` live 404 typo (`/api/pkg/audit` vs `/api/pkg-audit`); `boot-plan` & `crash-list`/`crash-show` unwired in `kira-shell`. | No full `libwayland-server`/XWayland rewrite yet, no ICC v4/Dolby Vision, no Vulkan FSR2 rewrite before GPU bring-up. |
| **Team 3** (`Android/OCI/Landlock`) | `kira_binder.c` overflow-safe parcel bounds; `kira_oci_image.c` strict digest grammar + depth-32 JSON; `kira_android_selinux.c` MLS lattice; `kira_android_keystore.c` UID isolation + CT compare. | `kira_android_keystore.c:41,286-353,474` elidable `memset()`, missing `store_destroy()`, stale hardcoded `"v3.1.0"` root key, raw SHA-256 length-extension MAC; `kira_android_selinux.c:652-756` unbounded ReDoS + escaped prefix mismatch; `kira_landlock.c:360-377` longest-match diverges from Linux kernel union (`|=`) semantics; `kira_oci_image.c:509` unsanitized `ref.name` traversal + duplicate key overwrite + missing blob FD verifier. | No full PCRE engine, no SQLite/ASN.1 X.509 `keystore2` clone, no HTTP OCI registry client inside `kira_oci_image.c`. |
| **Team 4** (`AI Kernels/IPC/QA`) | `kira_ssm_mamba.c` stable activations + finite checks; `kira_gemm.c` zero-`-lm` math; `kira_rope.c` stack-first GQA; `kira_ipc.c` `SOCK_CLOEXEC` + `MSG_CMSG_CLOEXEC` + `MSG_CTRUNC` FD reclamation. | `kira_gemm.c:64-152,295-492` `NaN`/`Inf` -> `(int32_t)(NaN)` C11 UB in `expf`/Q4_0/Int8/`softmax`/`silu`; `kira_rope.c:43,220` `half_dim * sizeof(double)` overflow & `float` softmax overflow; `kira_ssm_mamba.c:302` byte-size overflow & non-atomic state corruption on error; `kira_ipc.c:37-96,132,315` per-syscall `SO_RCVTIMEO` trickle DoS, `recv_fd` single-shot truncation & `umask()` race; `kira-qa-suite.sh` & `test_team3_wave10_rfc13.c` parallel `make qa` collision. | No SIMD/OpenMP before real GGUF profiling, no `io_uring`/IOCP rewrite for small `AF_UNIX` control IPC, no `mlockall()` tensor pinning. |

---

## 2. Concrete Clean-Room Engineering Proposals (8 Delta Proposals Across Teams 1–4)

### Team 1 — Storage, Boot & Live OTA Wiring

#### `RFC-W16-T1-A`: Storage Parser & Overlay Security Hardening
- **Target Files:** `src/kira_gpt.c`, `include/kira_gpt.h`, `src/kira_fstab.c`, `include/kira_fstab.h`, `src/kira_overlay.c`, `include/kira_overlay.h`, `src/kira_btrfs.c`
- **C11 APIs & Fixes:**
  - `kira_gpt.c`: Add `kira_gpt_validate_layout_bounds()` enforced in `kira_gpt_build_image()` (`total_lbas >= 2 + 2*array_sectors + 2`) and bound `last_usable_lba < total_lbas` in `parse_gpt_at_lba()`.
  - `kira_fstab.c`: Switch `kira_fstab_parse_file()` to `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` + `S_ISREG` + 256 KiB cap; reject `< 0x20`/`0x7F` in `unescape_fstab_field()` and `.`/`..` in `normalize_mountpoint()`; add `kira_fstab_validate_security_policy()` blocking `overlay` option traversal and `suid`/`dev`/`exec` on `/tmp`.
  - `kira_overlay.c`: Pin `lower_fd`/`upper_fd` via `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (rejecting symlinked/nested roots) + `kira_overlay_close()`; reject `readlink()` truncation; return `KIRA_OVERLAY_ERR_OVERFLOW` on whiteout saturation; stage replacement opaque dir before unlinking `.wh.<name>`.
  - `kira_btrfs.c`: Reject `total_bytes == 0`, unaligned `total_bytes % sectorsize != 0`, `num_devices == 0`, `root == 0`, and non-standard `bytenr`.
- **Verification:** Adversarial unit suite covering GPT underflow + `UINT64_MAX`, `fstab` symlink/FIFO/`\012`/`..`, `overlay` symlink root & whiteout overflow, and Btrfs zero/unaligned superblocks; `make clean && make all` (0 warnings) + `make qa` PASS.

#### `RFC-W16-T1-B`: OTA State Machine Hardening & Live PID-1 / `kira-ctl` Wiring
- **Target Files:** `src/kira_ota.c`, `include/kira_ota.h`, `src/kira_init.c`, `src/kira_ctl_main.c`, `Makefile`
- **C11 APIs & Fixes:**
  - `kira_ota.c`: Reject `kira_ota_stage_update()` with `KIRA_OTA_ERR_STATE` while active slot has `successful_boot == false`; require `active->priority > 0`, non-empty `expected_sha256`, and `BOOTING_UNVERIFIED` in `kira_ota_mark_boot_successful()`; fix `parse_u64()` `ERANGE`, add 21-bit `seen_mask` + zero trailing bytes in `kira_ota_load()`, make `s_tmp_seq` `_Atomic uint64_t`, wrap disk writes in `flock(LOCK_EX)`, and add `kira_ota_commit_if_stable()`.
  - Wire `kira_ota_commit_if_stable()` into `kira-init --supervise` 300s stability window; link `src/kira_ota.c` into `build/kira-ctl` and expose live `kira-ctl ota-status` / `kira-ctl ota-rollback` (`--json`).
- **Verification:** Tests prove unverified-slot staging rejection, demoted-slot resurrection rejection, `ERANGE`/duplicate-key/trailing-byte rejection, and live `kira-ctl ota-status --json` round-trip.

---

### Team 2 — Wayland Buffer/HDR Hardening & `kira-shell` Wiring

#### `RFC-W16-T2-A`: Wayland Buffer/Geometry & HDR/FSR Numeric Hardening
- **Target Files:** `include/kira_wayland_dmabuf.h`, `src/kira_wayland_dmabuf.c`, `include/kira_wayland_shm.h`, `src/kira_wayland_shm.c`, `src/kira_wayland_xdg.c`, `src/kira_hdr_tonemap.c`, `src/kira_fsr_upscale.c`
- **C11 APIs & Fixes:**
  - `kira_wayland_dmabuf`: Add `kira_wldma_validate_buffer_params()` validating overflow-safe `width * bpp`, `stride * height`, `offset + plane_bytes <= size_bytes` (including `NV12`/`P010` chroma), and make wire deserialization atomic + deduplicated.
  - `kira_wayland_shm`: Add `refcount` to `kira_wlshm_pool_t` (defer `munmap`/`free` until `refcount == 0`), prefer `memfd_create(..., MFD_CLOEXEC | MFD_ALLOW_SEALING)` + `F_SEAL_SHRINK`, and roll back `ftruncate` on `mmap` failure.
  - `kira_wayland_xdg`: Widen popup positioner math to `int64_t` with `INT32_MIN..INT32_MAX` clamping and add a pending-serial ring to `kira_xdg_popup_t`.
  - `kira_hdr_tonemap` & `kira_fsr_upscale`: Replace `isnan` with `!isfinite` (mapping `+Inf` in ACES/Reinhard to `1.0f`, rejecting negative BT.2020 inputs, bounding `lw2 >= 1e-12`, guarding `nominal_peak_nits`/`target_peak_nits`); guard `NaN` & max stride in `kira_fsr_upscale.c`.
- **Verification:** Adversarial tests for `UINT32_MAX` DMA-BUF/SHM params, pool-destroy-before-buffer-destroy lifecycle, `INT32_MAX` popups, and `NaN`/`±Inf`/negative HDR & FSR inputs.

#### `RFC-W16-T2-B`: Live `boot-plan` & `crash-list`/`crash-show` Wiring in `kira-shell` + 404 Route Fix
- **Target Files:** `shell/server/kira_bridge.mjs`, `shell/public/js/main.js`, `shell/public/js/app_services.js`, `shell/public/js/app_sysmon.js`
- **JS APIs & Fixes:**
  - Add `GET /api/supervisor/boot-plan`, `GET /api/crashes`, and `GET /api/crashes/show?file=<basename>` (strict basename regex + `realpath` containment inside `KIRA_CRASH_DIR` + `sanitizeValueHostPaths()`) in `kira_bridge.mjs`.
  - Fix the live 404 typo in `app_sysmon.js:2534, 3057` (`/api/pkg/audit` -> `/api/pkg-audit`) and stale fallback fetches in `app_services.js:1156, 1231`.
  - Surface compact DAG Boot Plan waves & Crash Reports pill/inspector in `KiraServices` (`app_services.js`) and crash-count indicator in `KiraSystemMonitor` (`app_sysmon.js`).
- **Verification:** Live HTTP tests verify `200` JSON schemas, `400`/`403` traversal rejection, zero 404s on `/api/pkg-audit`, and `1920x1080` Chromium Visual QA with 0 errors/0 clipping.

---

### Team 3 — Android Keystore/SELinux/Binder & Landlock/OCI Parity

#### `RFC-W16-T3-A`: Hardened Keystore Crypto/Zeroization & SELinux/Intent Bounds
- **Target Files:** `include/kira_android_keystore.h`, `src/kira_android_keystore.c`, `src/kira_android_selinux.c`, `src/kira_android_binder_rpc.c`
- **C11 APIs & Fixes:**
  - `kira_android_keystore`: Add volatile `kira_aks_zeroize()` + `kira_aks_store_destroy()` (wiping `root_attest_key`, key slots, and stack SHA-256 contexts), replace hardcoded `"v3.1.0"` root key with `getrandom(2)` + `kira_aks_store_init_with_seed()`, and switch raw keyed-prefix SHA-256 to **RFC 2104 HMAC-SHA256**.
  - `kira_android_selinux`: Add `KIRA_SELINUX_MAX_MATCH_DEPTH (64)` and `KIRA_SELINUX_MAX_MATCH_STEPS (4096)` to `match_pattern_rec()`, reject unclosed `[` / dangling `\` in `add_rule()`, unescape `\` in prefix matches, and clamp `db->count`.
  - `kira_android_binder_rpc`: Validate `value` length before incrementing `extra_count`, percent-encode `host`/`path`/`query` in `kira_intent_format_uri()`, and clamp filter/registry counts.
- **Verification:** RFC 4231 HMAC-SHA256 vectors + `store_destroy()` zeroing; ReDoS pattern terminates `< 1 ms`; `#Intent;` round-trip injection blocked.

#### `RFC-W16-T3-B`: Landlock Union-Semantics Parity, Live `kira_ll_prepare_enforcement` Wiring & OCI Blob Verifier
- **Target Files:** `src/kira_landlock.c`, `src/kira_run.c`, `include/kira_oci_image.h`, `src/kira_oci_image.c`
- **C11 APIs & Fixes:**
  - `kira_landlock` & `kira_run`: Fix `kira_ll_check_path()` (`L360-377`) to union (`|=`) all matching ancestor rules (matching Linux kernel Landlock); wire `kira_ll_prepare_enforcement()` into `kira_run.c` and enforce `O_NOFOLLOW` on both RO and RW leaf opens (`kira_run.c:1328`).
  - `kira_oci_image`: Reject duplicate required keys, lone UTF-16 surrogates, and `../`/`/` in `ref.name`; skip long unknown annotation keys safely; add `kira_oci_blob_relpath()` and `kira_oci_verify_blob_fd()` (streaming FD SHA-256 + size check).
- **Verification:** `kira_ll_check_path()` matches kernel union semantics on `/tmp` (RW) + `/tmp/sub` (RO); `kira_oci_verify_blob_fd()` validates clean blobs and rejects tampered/oversized blobs.

---

### Team 4 — AI Numerical Safety, Monotonic-Deadline IPC & Parallel-Safe QA Harness

#### `RFC-W16-T4-A`: Numerical & Overflow Hardening + Live `--selftest` Wiring for `kira_gemm`, `kira_rope`, `kira_ssm_mamba`
- **Target Files:** `include/kira_gemm.h`, `src/kira_gemm.c`, `include/kira_rope.h`, `src/kira_rope.c`, `src/kira_ssm_mamba.c`, `src/kira_ai.c`
- **C11 APIs & Fixes:**
  - Add `KIRA_GEMM_ERR_NUMERIC (-3)` and `KIRA_ROPE_ERR_NUMERIC (-3)`; add bit-level `f32_is_finite()` in `kira_gemm.c` to eliminate `NaN`/`Inf` UB in `expf`/Q4_0/Int8/`rmsnorm`/`silu`/`softmax` and guard matrix/block overflows.
  - Guard `half_dim * sizeof(double)` & stride overflows in `kira_rope.c`, reject non-finite Q/K/V, and accumulate GQA `scores` + `out_vec` in `double`.
  - Guard `* sizeof(float)` overflow & `d_inner == 0` in `kira_ssm_mamba.c`, fix `kira_ssm_silu(-INFINITY) == 0.0f`, and pre-validate inputs before mutating `conv_state`/`ssm_state` (atomic on error); wire compact smoke vector into `kira-ai --selftest`.
- **Verification:** Adversarial `NaN`/`±Inf`/subnormal/`SIZE_MAX` tests pass with zero UB; failed Mamba step leaves recurrent state bit-identical; `./build/kira-ai --selftest` exits 0.

#### `RFC-W16-T4-B`: Monotonic-Deadline `kira_ipc.c` + Parallel-Safe `kira-qa-suite.sh` & `test_team3_wave10_rfc13.c`
- **Target Files:** `include/kira_ipc.h`, `src/kira_ipc.c`, `scripts/kira-qa-suite.sh`, `tests/test_team3_wave10_rfc13.c`
- **C11 & Harness Fixes:**
  - `kira_ipc`: Add `kira_ipc_request_timeout()` and `kira_ipc_recv_fd_exact()` using end-to-end `CLOCK_MONOTONIC` `poll()` deadlines (defeating 1-byte trickle DoS), fix `recv_ipc_response()` `MSG_DONTWAIT`/`resp_cap == 1` race, reset `msg_controllen`/`msg_flags` on `EINTR` in `kira_ipc_recv_fd()`, and remove process-wide `umask(0077)` mutation in `kira_ipc_listen()`.
  - `scripts/kira-qa-suite.sh` & `tests/test_team3_wave10_rfc13.c`: Isolate QA logs & compiled test binaries in `mktemp -d` with `flock` around `make test`/`build/kira-*` reads, and switch `test_team3_wave10_rfc13.c` from predictable `./build/tmp_team3_w10_rfc13_<pid>` to atomic `mkdtemp("/tmp/kira_rfc13_XXXXXX")`.
- **Verification:** Trickle server times out cleanly at `<= timeout_ms`; split `SCM_RIGHTS` + payload received intact; concurrent `make qa` runs complete with 0 `sha256sum` or `ETXTBSY` collisions.
