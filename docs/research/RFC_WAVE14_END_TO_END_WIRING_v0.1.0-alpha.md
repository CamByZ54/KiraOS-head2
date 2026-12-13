# RFC-W14: Post-Wave-13 End-to-End Live Wiring & Bug-Closure Blueprint (`v0.1.0-alpha`)

- **Status:** Proposed for Teams 1–4 Wave 14 (`v0.1.0-alpha`, zero version jump)
- **Source Studies Cross-Checked:** All 9/9 Core OS Subsystem Clean-Room Q&A Docs (`docs/research/01`–`09`) against live post-Wave-13 tree (`340/340` QA PASS, Security Gate `90/0`)
- **Clean-Room Guarantee:** 100% Linux-native C11/ESM engineering. Zero proprietary code, zero Ring-0 windowing, zero custom userspace TCP/IP or kernel HAL, and **zero new standalone unwired parser modules** — this RFC focuses strictly on wiring already-hardened modules into live binaries and fixing concrete live bugs.

---

## 1. Executive Summary & Top Live Bugs / Wiring Gaps Found

Post-Wave-13 cross-checks confirmed that KiraOS already has strong crash-safe `fsync` package storage, 4-profile Landlock/Seccomp-BPF (`TSYNC|LOG`), reproducible `SOURCE_DATE_EPOCH` initramfs packing, non-blocking `poll()` HTTP in `kira-ctl`, and hardened pure-C11 engines (`kira_tpm2`, `kira_acpi`, `kira_nftables`, `kira_drm_atomic_ioctl`, `kira_dxvk`, `kira_waydroid`, `kira_pwa`, `kira_zram`, `kira_ipc` `SCM_RIGHTS`) — while uncovering **12 concrete live bugs & unwired-module gaps**:

1. **Unwired Team 1 Hardware/Netfilter Modules (`Makefile:10,30`, `src/kira_init.c`, `src/kira_ctl_main.c`):** `kira_tpm2`, `kira_acpi` S0ix, `kira_netlink`, and `kira_nftables` have 0 live CLI/HTTP/IPC callers; `kira_tpm2_dev_open()`/`transceive()` return raw `-errno` colliding with `kira_tpm2_err_t` (`-ENOENT == KIRA_TPM2_ERR_BUF_TOO_SMALL`); `kira_acpi_write_power_state()` (`src/kira_acpi.c:640`) uses `fopen("wb")` without `O_NOFOLLOW|O_CLOEXEC`; `kira_nft_serialize_nl_batch()` omits `NLM_F_ACK` (causing a 100 ms stall in `kira_nl_nft_commit()`).
2. **`kira-ctl` HTTP `poll()` & Auth-Token Bugs (`src/kira_ctl_main.c:2304–2350, 2857, 3078–3134`, `src/kira_init.c:1337–1348`):** `kira_http_load_auth_token()` allows spaces while header extraction strips OWS (silent `401` mismatch); stack token buffers are never scrubbed via volatile `memzero`; 0-byte TCP disconnects burn `--max-reqs`; `send_all_nosignal()` still blocks inside the `poll()` loop; `kira-init --supervise --spawn-http` omits `--auth-token-file` forwarding.
3. **Unwired Atomic KMS & DRM Stride/Leak Bugs (`src/kira_drm_atomic_ioctl.c:148–221, 420–452`, `src/kira_drm.c:194–249`, `src/kira_compositor.c:99, 518–579`):** `kira_drm_atomic_ioctl.c` has 0 callers in `kira_compositor.c` and sends an empty `DRM_IOCTL_MODE_ATOMIC` property array (never probing `vrr_capable`/`active_plane_id`); `kira_drm_close()` omits `DRM_IOCTL_MODE_RMFB`; `SETCRTC` return value is ignored; `kira_compositor.c` ignores `drm_disp.pitch`/`line_length`.
4. **`kira-shell` Bridge & Frontend Bugs (`shell/server/kira_bridge.mjs:81–83, 287–316, 1497, 1545–1994`, `shell/public/js/main.js:14–21`):** Missing `GET /api/supervisor/metrics` and `X-Kira-Token` support; `handleApiServicesRestart()` omits `serviceActionInFlight` check (concurrent `stop`+`restart` race); raw `/working_dir/...` error leakage in error branches; `requestJSON()` spreads `...options` *after* `headers`, clobbering `Accept: application/json` on `POST`.
5. **Unwired Team 3 Preflights & Duplicate `kira-run` Bugs (`src/kira_run.c:873–888, 2334, 2486–2499, 3203–3372`, `src/kira_dxvk.c:344–406`, `src/kira_initramfs.c:827–939`):** `kira_dxvk_cache_preflight_file()`, `kira_waydroid_validate_apk_file()`, and `kira_pwa` validators have 0 callers in `kira_run.c`; `kira_dxvk_cache_preflight_file()` uses `fopen("rb")` without `O_NOFOLLOW`/`S_ISREG`; `kira-run --inspect` accepts APKs on raw `memmem` without Zip-Slip checks; `kira-run --pwa` allows `https://good.com@evil.com` and breaks on `--require-landlock --pwa <url>`; `kira_initramfs.c` marks `kira.verity=1` valid even without `roothash=`.
6. **Unwired Team 4 `SCM_RIGHTS` & `kira_zram` + `kira-ai` Daemon HoL Stall (`Makefile:22`, `src/kira_ai.c:136–198, 696, 1664–1737`, `src/kira_ipc.c:251–355`, `src/kira_zram.c:1063`):** `kira_ipc_send_fd()`/`recv_fd()` have 0 live callsites and `recv_fd()` does a single `recvmsg()` on `SOCK_STREAM`; `src/kira_zram.c` is not linked into `build/kira-ai`; `/proc/vmstat` is truncated at 16 KB; `kira_zram.c:1063` hardcodes `4096.0` page size; `kira_ai_run_daemon()` is still a blocking single-client loop (2 s HoL stall) and `kira_ai_inspect_gguf_file_ex()` re-opens `path` on fallback (TOCTOU).

---

## 2. Over-Engineering Guardrails

- **No new standalone unwired C11 modules:** Wire existing hardened code (`kira_tpm2`, `kira_acpi`, `kira_drm_atomic_ioctl`, `kira_dxvk`, `kira_waydroid`, `kira_pwa`, `kira_zram`, `kira_ipc` `SCM_RIGHTS`) before creating new libraries.
- **No userspace TCP/IP, Ring-0 windowing, custom kernel HAL, or Chromium DOM game compositing.**
- **No outer seccomp rules that break Chromium's internal `CLONE_NEWUSER` sandbox** (confine PWAs via per-app Landlock profile directories and XDG portals).
- **No blanket `mlockall()` for GGUF weights or multi-threaded thread pools for loopback daemons** (use non-blocking `poll()` / `kira_evloop` + cgroup v2 memory controls).

---

## 3. Team-by-Team Clean-Room RFC-W14 Blueprint

### Team 1 — Live Hardware Telemetry, `kira-ctl` Auth/`poll()` Fixes & `nftables` ACK Parity

#### T1-W14-A: Live `kira-ctl hardware-telemetry` & `GET /api/hardware` (`kira_tpm2` + `kira_acpi`)
- **Target files:** `Makefile` (`:30`), `include/kira_tpm2.h`, `src/kira_tpm2.c`, `src/kira_acpi.c`, `src/kira_ctl_main.c`, `tests/test_tpm2.c`, `tests/test_acpi.c`.
- **Changes:**
  - Add non-colliding `KIRA_TPM2_ERR_IO = -8`, `KIRA_TPM2_ERR_NOT_FOUND = -9`, `KIRA_TPM2_ERR_PERM = -10`, `KIRA_TPM2_ERR_TIMEOUT = -11` and map `errno` cleanly in `kira_tpm2_dev_open()` / `transceive()`.
  - Replace `fopen("wb")` in `kira_acpi_write_power_state()` (`src/kira_acpi.c:640`) with `open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)` + `fstat` non-symlink check.
  - Link `src/kira_tpm2.c` & `src/kira_acpi.c` into `build/kira-ctl` and expose `kira-ctl hardware-telemetry [--sys-power <dir>] [--tpm-dev <path>] [--eventlog <path>] [--json]` + `GET /api/hardware`.
- **Verification:** `test_tpm2` verifies `KIRA_TPM2_ERR_NOT_FOUND` on nonexistent path; `test_acpi` rejects symlinked power-state target; `kira-ctl hardware-telemetry --json` returns valid JSON on synthetic `/sys/power` + TCG Event03 fixtures.

#### T1-W14-B: `kira-ctl` HTTP `poll()` / Auth-Token Fixes + `kira-init` Token Forwarding + `nftables` `NLM_F_ACK`
- **Target files:** `src/kira_ctl_main.c`, `src/kira_init.c`, `src/kira_nftables.c`, `tests/test_nftables.c`, `tests/test_netlink.c`.
- **Changes:**
  - Reject any whitespace in `kira_http_load_auth_token()`, scrub stack token buffers with volatile `kira_ctl_memzero()`, drive HTTP writes via per-client `POLLOUT` buffers in `cmd_serve_http()`, and stop incrementing `requests_served`/`handled` on 0-byte EOF disconnects.
  - Forward `--auth-token-file <path>` from `kira-init --supervise --spawn-http` (`src/kira_init.c:1337–1348`).
  - Set `NLM_F_ACK` on `NFNL_MSG_BATCH_END` in `kira_nft_serialize_nl_batch()` (`src/kira_nftables.c:1587–1678`).
- **Verification:** Whitespace-padded token file rejected; 0-byte TCP connect/close does not burn `--max-reqs 1`; `test_nftables` asserts `NLM_F_ACK` bit set.

---

### Team 2 — Live Atomic KMS Property Marshaling & `kira-shell` Bridge/Client Hardening

#### T2-W14-A: Atomic KMS Property Discovery + Stride-Safe `kira-compositor` Wiring
- **Target files:** `include/kira_drm_atomic_ioctl.h`, `src/kira_drm_atomic_ioctl.c`, `src/kira_drm.c`, `src/kira_compositor.c`, `tests/test_drm_atomic_ioctl.c`.
- **Changes:**
  - Add `kira_drma_ioctl_discover_props()` to resolve primary `active_plane_id`, `vrr_capable`, and property IDs (`FB_ID`, `CRTC_ID`, `SRC_*`, `CRTC_*`, `IN_FENCE_FD`, `OUT_FENCE_PTR`, `VRR_ENABLED`), and marshal them into `struct kira_uapi_drm_mode_atomic` in `kira_drma_ioctl_commit()`.
  - Fix `kira_drm.c` (`DRM_IOCTL_MODE_RMFB` cleanup + checked `SETCRTC`) and wire `kira_drma_ioctl_open()` -> `kira_drm_open()` -> `/dev/fb0` (respecting `pitch`/`line_length`) -> headless `calloc` in `src/kira_compositor.c`.
- **Verification:** `test_drm_atomic_ioctl` verifies non-empty property-array marshaling & `TEST_ONLY` rollback; `./build/kira-compositor` headless render & `--demo-evdev` pass.

#### T2-W14-B: `kira-shell` `GET /api/supervisor/metrics`, `X-Kira-Token` & Live Bug Closures
- **Target files:** `shell/server/kira_bridge.mjs`, `shell/public/js/main.js`, `shell/public/js/app_services.js`.
- **Changes:**
  - Expose `GET /api/supervisor/metrics` in `kira_bridge.mjs` and `api.supervisorMetrics()` in `main.js`.
  - Add optional `KIRA_AUTH_TOKEN_FILE` (`0600` check + `crypto.timingSafeEqual` on `X-Kira-Token` for mutating `POST` routes).
  - Fix 3 live bugs: (1) check both `restartInFlight` & `serviceActionInFlight` in `handleApiServicesRestart()`, (2) apply `sanitizeValueHostPaths()` to all error responses and remove the shadowed helper in `handleApiInspect()`, (3) fix `requestJSON()` in `main.js:14–21` (`const { headers = {}, ...rest } = options`) so `POST` calls never clobber `Accept: application/json`.
- **Verification:** `GET /api/supervisor/metrics` returns valid JSON; concurrent `stop` + `restart` returns `429`; zero `/working_dir/` substrings in error responses; `1920x1080` Chromium visual QA passes with 0 console/page errors.

---

### Team 3 — Live-Wiring `kira_pwa`, `kira_waydroid`, `kira_dxvk` & Fail-Closed `kira.verity=1`

#### T3-W14-A: Wire Hardened `kira_pwa`, `kira_waydroid`, and `kira_dxvk` into `kira-run`
- **Target files:** `src/kira_run.c`, `src/kira_dxvk.c`, `tests/test_dxvk.c`.
- **Changes:**
  - Harden `kira_dxvk_cache_preflight_file()` (`src/kira_dxvk.c:344–406`) with `open(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` + `fstat(S_ISREG)` before reading or renaming.
  - Wire into `src/kira_run.c`: replace ad-hoc PWA URL/argv helpers with `kira_pwa_validate_url()`, `kira_pwa_resolve_profile_dir("/var/lib/kira/pwa/profiles", ...)`, and `kira_pwa_build_argv()`; fix `--require-landlock --pwa <url>` CLI ordering; wire `kira_waydroid_validate_apk_file()` into `detect_format()`, `cmd_inspect()` (adding `O_NOFOLLOW`), and `--preflight-apk <file> [--json]`; wire `kira-run --preflight-dxvk <cache> [--quarantine] [--json]`.
- **Verification:** `--pwa https://good.com@evil.com --dry-run` fails non-zero while `--require-landlock --pwa https://example.com --dry-run` succeeds; `--inspect` & `--preflight-apk` reject Zip-Slip & symlinked APKs; `--preflight-dxvk --quarantine --json` quarantines corrupted cache and rejects symlinks.

#### T3-W14-B: Fail-Closed `kira.verity=1` Plan Enforcement & `kira-init --audit-cmdline`
- **Target files:** `src/kira_initramfs.c`, `src/kira_init.c`, `scripts/kira-qemu-boot.sh`, `tests/test_initramfs.c`.
- **Changes:**
  - Check all `plan_append_step()` return values; reject `kira.verity=1` without valid 64-hex `roothash=` and require `dm_verity` module in `kira_initrd_validate_plan()`.
  - Expose `kira-init --audit-cmdline <cmdline> [--json]` and add ephemeral `OVMF_VARS`, `-no-reboot`, and `--with-tpm` (`swtpm`) options to `scripts/kira-qemu-boot.sh`.
- **Verification:** `test_initramfs` rejects `kira.verity=1` without `roothash=`; `kira-init --audit-cmdline ... --json` exits 0 on valid verity cmdline and non-zero when `roothash=` is missing.

---

### Team 4 — Link `kira_zram` into `kira-ai`, Non-Blocking `kira_evloop` Daemon & Live `SCM_RIGHTS`

#### T4-W14-A: Link `kira_zram.c` into `build/kira-ai` & Expose Full PSI/ZRAM in `JSON:mem`
- **Target files:** `Makefile` (`:22`), `include/kira_zram.h`, `src/kira_zram.c`, `src/kira_ai.c`, `tests/test_zram.c`.
- **Changes:**
  - Fix `src/kira_zram.c:1063` to use `(double)sysconf(_SC_PAGESIZE)` and stream `/proc/vmstat` line-by-line (eliminating the 16 KB truncation ceiling).
  - Add `kira_zram_format_ext_kv()`, link `src/kira_zram.c` into `build/kira-ai`, replace duplicate `read_proc_mem_extra()` in `src/kira_ai.c`, and widen `plain[768]`/`escaped_res[1024]`/`resp[1536]` so `JSON:mem` exposes `psi_full10`, `zram_pressure`, `zram_eff`, `huge_pages_pct`, and `compression_collapse` cleanly.
- **Verification:** `kira-ai --selftest` verifies all ZRAM/PSI fields in `JSON:mem` with intact closing `"}`; `test_zram` passes on >32 KB synthetic `/proc/vmstat`.

#### T4-W14-B: Non-Blocking `kira_evloop` Daemon + Live `SCM_RIGHTS` `FD_INSPECT`
- **Target files:** `Makefile` (`:22`, add `src/kira_evloop.c`), `include/kira_ipc.h`, `src/kira_ipc.c`, `include/kira_gguf.h`, `src/kira_gguf.c`, `src/kira_ai.c`, `src/kira_ctl_main.c`.
- **Changes:**
  - Add `kira_gguf_open_mmap_fd(int fd, kira_gguf_mmap_t *out)` (eliminating the double-open TOCTOU and invoking `kira_gguf_advise_range(..., KIRA_GGUF_ADVISE_SEQUENTIAL)` on the header window) and length-framed `kira_ipc_request_fd()` over `kira_ipc_send_fd()`/`recv_fd()`.
  - Deduplicate `kira_ai_ipc_listen_hardened()` -> `kira_ipc_listen()`, refactor `kira_ai_run_daemon()` onto `kira_evloop` (non-blocking, up to 64 concurrent clients, 2 s per-client timers, `FD_INSPECT` handler), and wire `kira-ctl ai-inspect <sock> <gguf_path>`.
- **Verification:** Idle Client A (1.5 s) does not delay Client B `JSON:status` (`< 20 ms`); `kira-ctl ai-inspect` returns `mode=mmap`, `arch=`, `quant=` via `SCM_RIGHTS` with zero leaked FDs in `/proc/<daemon_pid>/fd`.
