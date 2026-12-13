# RFC-W15: Research-to-Code Synthesis Blueprint (`v0.1.0-alpha`)

**Date:** 2026-12-08  
**Baseline:** Post-Team-1-Wave-15 & Post-Team-4-Wave-15 (`make clean && make all` 0 warnings, `make qa` 346/346 PASS, Security Gate `PASS=101/0`, `make bench` 6/6 584 ms)  
**Research Scope:** Clean-room cross-check of Subsystems `10`–`15` (Waves 4 & 5: Registry/TOML/KV, PE/ELF64 Loader & SEH, BugCheck/ETW vs `pstore`/Audit, PnP/HID/Input vs `udev`/`evdev`/`wl_seat`, Audio `KS`/`KMixer` vs `ALSA`/`PipeWire`, and `SCM` vs PID-1 `kira-init`/DAG) against the live `v0.1.0-alpha` codebase.  
**Clean-Room Rule:** Strictly zero proprietary code copied, strictly zero version jumps (`v0.1.0-alpha`), and strictly zero new unwired stub modules — every proposal wires existing linked libraries or closes verified P1/P2 bugs.

---

## 1. Executive Cross-Check Summary (Adversarial Self-Q&A)

| Pillar | Where KiraOS `v0.1.0-alpha` Is Already Stronger | Top Verified P1/P2 Live Gaps & Bugs | Over-Engineering to Avoid |
| :--- | :--- | :--- | :--- |
| **Team 1** (`Core/Init/Pkg/Ctl`) | `0600` `AF_UNIX` + `SO_PEERCRED` + `AUDIT` control plane (`kira_init.c:348-411,682-721`); per-service `setsid()` + `close_range(3)` + bounded PGID teardown (`162-330`); `0600` CRC32 WAL `kira_kv` (`kira_kv.c:383-682`). | `kira_dag`/`kira_svc`/`kira_crash` compiled into `build/kira-init` but 0 live call sites; `kira_dag.c:509-562` OOB `dep_indices` & `UINT32_MAX` false-cycle; `kira_crash.c:915-990` missing `sigaltstack`/`SA_ONSTACK`, stale `"v0.9.0"`, report format breaks parser; `kira_toml.c:1115` unbounded `fopen("rb")`; `kira_telemetry.c:222` non-atomic `fopen("wb")`. | No binary Windows Registry hive, no `systemd`/`dbus-daemon` clone, no `svchost` shared DLL hosts. |
| **Team 2** (`Compositor/Audio/Shell`) | Zero Ring-0 audio mixing (`kira_pipewire.c` 64-node Kahn DAG + `kira_alsa.c`); `wl_seat` focus/lock/touch primitives (`kira_wayland_seat.c:84-1445`); hardened `kira_bridge.mjs` CSRF + `X-Kira-Token` auth. | `kira_abuf.c:68-69,105-306` non-atomic SPSC cursors & `rb->stats` data race; `kira_pipewire.c:1056-1068` orphans game streams on last-sink unplug & hardcodes `256U` SPA-POD latency; `kira_wayland_seat.c:551-566,709-720` stuck modifiers on `KBD_ENTER` & `accepts_input=false` fails to revoke kbd/lock/touch; 0 audio/input routes in `kira_bridge.mjs`. | No kernel-mode `KMixer` clone, no full `libinput`/`systemd-udevd` rewrite, no global same-session keystroke hooks. |
| **Team 3** (`Runtime/Gaming/Boot`) | 4-profile seccomp-BPF + Landlock omitting `/dev/input` (`kira_run.c:122-330`); zero-dep `kira_pe.c`/`kira_elf_dyn.c`/`kira_elf_ldso.c` + `kira_hid.c`/`kira_gamepad.c` already built; `0700` per-game Wine prefixes. | `kira-run --inspect` (`2472-2602`) bypasses `kira_elf_dyn`/`kira_pe` (no RELRO/NX/ASLR/CFG/Proton route, fails on `e_lfanew>=4096`); `kira_elf_ldso.c:162-217` skips empty `:` CWD segment; `kira_reg.c:898,1239` non-atomic `fopen("wb")` & uncapped `fopen("rb")`; `kira-wine-prefix.sh:677,686-692` broken `--check-wine --json` quoting & unverified `.reg` symlinks; `kira_gamepad.c:64-83` 32-bit signed UB & ignored `SYN_DROPPED`. | No custom PE/Wine loader or `binfmt_pe`, no custom production `ld.so`, no shared system-wide Wine registry hive. |
| **Team 4** (`KiraAI/Telemetry/QA`) | 24-tool KiraMCP v2 (`kira_io`, `kira_zram`), non-blocking `poll()` `AF_UNIX` daemon + live `FD_INSPECT` (`kira_ai.c:1794-2111`), Security Gate `PASS=101/0` (Checks 1–37). | `kira_gguf.c:1452-1482` `FD_INSPECT` `SIGBUS` DoS on unsealed `memfd` truncation + uncapped `mmap`; `kira_ai.c` lacks `PR_SET_DUMPABLE=0`/`RLIMIT_CORE=0` & structured `0600` JSONL audit ring; `kira_ebpf_elf.c:286-388` signed `int64_t` overflow UB in `ctx_offs`; `kira_udev_rules.c:156,509-544` allows `MODE="4777"` SUID & `../` in `SYMLINK`/`ATTRS` + `# comment \` rule-swallow; `kira_uevent.c:202-327` `DEVPATH`/`DEVNAME` traversal & log forging. | No kernel eBPF verifier/JIT clone, no multi-threaded/SQLite bloat in `kira-ai`, no `udev` `RUN=` command execution. |

---

## 2. Concrete Clean-Room Engineering Proposals (8 Proposals Across Teams 1–4)

### Team 1 — Core, PID-1 Init, Security & CLI

#### `RFC-W15-T1-A`: Wire Static `kira_dag` Wave Boot, Reverse-Wave Teardown & Stability Reset into `kira-init`
- **Target Files:** `src/kira_init.c`, `src/kira_dag.c`, `include/kira_dag.h`, `src/kira_svc.c`, `src/kira_ctl_main.c`, `tests/test_dag.c`
- **Design & APIs:**
  - Fix `src/kira_dag.c`: bounds-check `dep_count`/`dep_indices` in `kira_dag_simulate_workers()` (`L509-510`) and replace `UINT32_MAX` sentinel with `bool have_next` (`L554-562`) to eliminate false cycle errors on saturation.
  - Fix `src/kira_svc.c`: add `setsid()`, `SIGPIPE` reset, and `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` in `kira_svc_start()`, send `kill(-target, ...)` in `kira_svc_stop()`, and stop double-counting reaps on `ECHILD`.
  - Wire `kira_sup_dag_boot()` & `kira_sup_dag_shutdown()` in `src/kira_init.c` (wave 0: `kira-ai-daemon`; wave 1: `kira-compositor`, `kira-ctl-http` depending on `kira-ai-daemon`), waiting up to 500 ms for wave-0 socket readiness and shutting down in reverse wave order.
  - Add `KIRA_STABILITY_RESET_SEC = 300` (`started_mono` in `kira_sup_service_t`) to reset `restarts` & `backoff_sec` after sustained healthy uptime.
  - Expose IPC command `boot-plan` in `kira-init` and CLI route `kira-ctl boot-plan [--sock <path>] [--json]`.
- **Verification:** `kira-init --selftest` verifies cycle rejection, wave-0-before-wave-1 boot, reverse-wave PGID teardown, and stability reset; `tests/test_dag.c` covers `UINT32_MAX` & OOB `dep_indices`; `make clean && make all` 0 warnings.

#### `RFC-W15-T1-B`: Harden & Wire `kira_crash` + Atomic `0600` `kira_telemetry` & Bounded `kira_toml`
- **Target Files:** `include/kira_crash.h`, `src/kira_crash.c`, `src/kira_toml.c`, `include/kira_toml.h`, `src/kira_init.c`, `src/kira_ctl_main.c`, `Makefile`
- **Design & APIs:**
  - Update `KIRA_CRASH_OS_VERSION` to `"KiraOS v0.1.0-alpha"`; allocate static `sigaltstack` (`>= 16 KiB`) + `SA_ONSTACK` and pre-warm `backtrace()` inside `kira_crash_install_handlers()`; emit parser-compatible `frame[i]=0x...` lines and open crash files with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600`.
  - Link `src/kira_crash.c` into `build/kira-ctl` (`Makefile:30`) and expose `kira-ctl crash-list [--dir <path>] [--json]` and `kira-ctl crash-show <file> [--json]`.
  - Enforce `KIRA_TOML_MAX_FILE_BYTES (1 MiB)` + `O_NOFOLLOW | O_CLOEXEC` + `S_ISREG` in `kira_toml_parse_file()` (`src/kira_toml.c:1115`) and add `kira_toml_load_layered()` for `/usr/lib/kiraos` -> `/etc/kiraos` overlay merging.
- **Verification:** Forked `SIGSEGV` test writes a `0600` crash report that round-trips through `kira_crash_read_report_file()` with `frame_count > 0` and displays cleanly via `kira-ctl crash-list/crash-show --json`; symlink and `>1 MiB` TOML files are rejected.

---

### Team 2 — Compositor, Input, Audio & `kira-shell`

#### `RFC-W15-T2-A`: Lock-Free C11 SPSC `kira_abuf` + XRUN-Adaptive ALSA & Null-Sink PipeWire Failover
- **Target Files:** `include/kira_abuf.h`, `src/kira_abuf.c`, `include/kira_pipewire.h`, `src/kira_pipewire.c`, `include/kira_alsa.h`, `src/kira_alsa.c`, `tests/test_team2_wave15_audio_spsc_hotswitch.c`
- **Design & APIs:**
  - Convert `kira_abuf_t` `write_pos`/`read_pos` to `_Alignas(64) _Atomic uint64_t` with `memory_order_acquire`/`memory_order_release` (matching `src/kira_ring_mpsc.c`), make `rb->stats` counters `_Atomic uint64_t`, and make RT peak metering opt-in via `kira_abuf_set_metering(rb, bool)`.
  - Add `uint32_t latency_frames` to `kira_pw_node_t` (replacing hardcoded `256U` in `kira_pw_node_encode_pod()`), `kira_pw_graph_ensure_null_sink()` (auto-attaching `KIRA_PW_TRANSPORT_VIRTUAL` on last physical sink disconnect so Proton/Wine streams never stall), and `kira_pw_graph_hotplug_source_disconnect()`.
  - Add `kira_alsa_step_quantum_on_xrun(kira_alsa_hw_params_t *params, uint32_t consecutive_xruns)` stepping `period_frames` by powers of two (`64 -> 128 -> 256 -> 512 -> 1024`).
- **Verification:** 2-thread `pthread` SPSC stress test passes 1M frames across wrap boundaries with 0 corruption; last-sink unplug auto-routes active streams to virtual null sink (`rerouted > 0`); `kira_alsa` quantum step-up maintains power-of-two `buffer_frames == period_frames * periods`.

#### `RFC-W15-T2-B`: `wl_seat` Focus/Modifier/Repeat Hardening & Live `GET /api/hardware/io` Telemetry
- **Target Files:** `include/kira_wayland_seat.h`, `src/kira_wayland_seat.c`, `src/kira_compositor.c`, `src/kira_ctl_main.c`, `shell/server/kira_bridge.mjs`, `tests/test_team2_wave15_seat_bridge_io.c`
- **Design & APIs:**
  - In `kira_wayland_seat.c`: always emit `KIRA_SEAT_EVENT_KBD_MODIFIERS` on `KBD_ENTER` (even when zeroed); revoke `kbd_focus_surface`, `ptr_constraint`, and `touch_slots` in `kira_seat_set_surface_accepts_input(..., false)`; re-clamp `CONFINED` rects on surface move/resize; replace `ptr_pressed_buttons` counter with `uint64_t ptr_button_mask`; add `KIRA_SEAT_STATE_REPEAT = 2` & `kira_seat_set_repeat_info()`.
  - Wire a live `kira_seat_t` instance into `src/kira_compositor.c` for focus-isolated surface routing and `-ENODEV` hot-unplug cleanup.
  - Expose `kira-ctl hardware-io --json` (live `kira_input_discover()` + `kira_alsa_scan_host_cards()`) and read-only `GET /api/hardware/io` in `shell/server/kira_bridge.mjs` with host-path sanitization.
- **Verification:** Unit tests verify zeroed-modifier `KBD_ENTER`, `accepts_input=false` teardown, `CONFINED` re-clamp, and repeat-state safety; `GET /api/hardware/io` returns HTTP 200 valid JSON with zero host-path leaks and 1920x1080 Visual QA stays 0 errors/0 clipping.

---

### Team 3 — App Runtime, Proton/Gaming, Waydroid & Boot

#### `RFC-W15-T3-A`: Live-Wire ELF/PE Security & Proton Route Preflight into `kira-run --inspect`
- **Target Files:** `src/kira_run.c`, `include/kira_pe.h`, `src/kira_pe.c`, `include/kira_elf_ldso.h`, `src/kira_elf_ldso.c`, `tests/test_team3_w15_inspect_hardening.c`
- **Design & APIs:**
  - Harden `kira_pe_parse_file()` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` + `S_ISREG` and add `kira_pe_get_security()` reporting `nx_compat`, `dynamic_base`, `high_entropy`, `guard_cf`, `no_seh`, and `has_wx_section`.
  - Add `kira_ldso_audit_runpath()` in `kira_elf_ldso.c` flagging deprecated `DT_RPATH`, empty `:` CWD segments, relative paths, and untrusted `$ORIGIN` under `is_secure`.
  - Upgrade `cmd_inspect()` in `src/kira_run.c` to invoke `kira_elfdyn_parse_file()` + `kira_ldso_audit_runpath()` (for ELF64) and `kira_pe_parse_file()` + `kira_pe_get_security()` (for PE32/PE32+), emitting backward-compatible JSON with full hardening & Proton route fields.
- **Verification:** `kira-run --inspect build/kira-run --json` reports `"relro":"full"`, `"bind_now":true`, `"nx_stack":true`, `"runpath_safe":true`; synthetic PE32+ (`e_lfanew > 4096`) reports exact DEP/ASLR/CFG & Proton route; symlinks fail closed.

#### `RFC-W15-T3-B`: Crash-Safe Wine `.reg` Isolation & Hardened HID/Gamepad Bounds
- **Target Files:** `src/kira_reg.c`, `include/kira_reg.h`, `scripts/kira-wine-prefix.sh`, `src/kira_hid.c`, `include/kira_hid.h`, `src/kira_gamepad.c`, `Makefile`, `tests/test_team3_w15_reg_hid_hardening.c`
- **Design & APIs:**
  - Link `src/kira_fs_atomic.c` into `build/kira-run` (`Makefile:14`), switch `kira_reg_write_file()` to `kira_fs_write_atomic(path, buf, len, 0600, KIRA_FS_SYNC_NOFOLLOW)`, and guard `kira_reg_parse_file()` with `O_NOFOLLOW | O_CLOEXEC`, `S_ISREG`, and `KIRA_REG_MAX_FILE_SIZE` (`16 MiB`).
  - Fix malformed JSON quoting (`""$(json_escape ...)""` -> `"\"$(json_escape ...)\""`) in `scripts/kira-wine-prefix.sh` (`L677, 686-692`), verify `pfx/{system,user,userdef}.reg` symlink/mode/header hygiene in `cmd_verify()`, and check `! -L "${target_dir}/pfx"` in `cmd_status()`.
  - Add `KIRA_HID_MAX_DESC_BYTES (4096U)`, `KIRA_HID_MAX_REPORT_SIZE_BITS (256U)`, and `fields_truncated`/`usages_truncated` flags in `kira_hid.c`; promote `gp_normalize_*` subtractions in `kira_gamepad.c` to `int64_t`/`double`, validate `raw_min <= raw_center <= raw_max`, and surface `SYN_DROPPED` (`code == 3`) to callers.
- **Verification:** `kira-wine-prefix.sh --check-wine --json` validates with `python3 -m json.tool`; `verify` rejects symlinked `pfx/user.reg`; `kira_reg_write_file()` refuses symlinks & preserves `0600`; `kira_gamepad` passes `INT32_MIN..INT32_MAX` with zero UB.

---

### Team 4 — KiraAI, Telemetry & Adversarial QA

#### `RFC-W15-T4-A`: Atomic `0600` Telemetry/Audit Ring & `kira-ai` `SIGBUS`-Safe `FD_INSPECT`
- **Target Files:** `src/kira_telemetry.c`, `include/kira_telemetry.h`, `src/kira_ai.c`, `src/kira_gguf.c`, `tests/test_team4_rfc_w15_telemetry_ai_audit.c`, `scripts/kira-security-gate.sh` (Check 38)
- **Design & APIs:**
  - Harden `kt_write_all_to_file()` in `src/kira_telemetry.c` with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600` + `fsync()` + atomic `rename()`, guard `needed == SIZE_MAX`, bound `frame->tag` via `strnlen()`, and add `kira_telem_audit_append_jsonl()` (2-file rotating `0600` `O_NOFOLLOW` JSONL ring).
  - Call `prctl(PR_SET_DUMPABLE, 0)` + `setrlimit(RLIMIT_CORE, {0,0})` at `kira_ai_run_daemon()` startup and emit non-secret JSONL audit events on `SO_PEERCRED` denials, timeouts, oversized payloads, and `FD_INSPECT` outcomes.
  - Eliminate `FD_INSPECT` `SIGBUS` DoS in `src/kira_gguf.c`: check `fcntl(dup_fd, F_GET_SEALS)` for `F_SEAL_SHRINK` and enforce `KIRA_GGUF_MAX_MMAP_BYTES` (64 MiB), falling back to bounded `pread()` metadata parsing for unsealed FDs; immediately close unexpected `SCM_RIGHTS` FDs on non-`FD_INSPECT` requests.
- **Verification:** Unsealed `memfd` truncated mid-`FD_INSPECT` returns clean JSON error without `SIGBUS`; exported telemetry & rotating JSONL audit logs are `0600` and reject symlinks (`ELOOP`); Security Gate Check 38 PASS.

#### `RFC-W15-T4-B`: Adversarial Hardening of `kira_ebpf_elf.c`, `kira_uevent.c` & `kira_udev_rules.c`
- **Target Files:** `src/kira_ebpf_elf.c`, `src/kira_uevent.c`, `include/kira_uevent.h`, `src/kira_udev_rules.c`, `tests/test_team4_rfc_w15_ebpf_uevent_udev_fuzz.c`, `scripts/kira-security-gate.sh` (Check 39)
- **Design & APIs:**
  - `src/kira_ebpf_elf.c`: Replace signed `ctx_offs` math (`L287,290,299,388`) with `__builtin_add_overflow`/`__builtin_sub_overflow` returning `KIRA_EBPF_ERR_OOB_MEM`; enforce unused `imm==0`/`src_reg==0` in `kira_ebpf_verify()`; reject runtime `ALU64_REG` shifts `rhs >= 64` with `KIRA_EBPF_ERR_INVALID_SHIFT`.
  - `src/kira_uevent.c`: Validate `DEVPATH` (leading `/`, no `..`, no control chars) and `DEVNAME` (no leading `/`, no `..`, no control chars); sanitize `kira_uevent_format_summary()` against `\n`/`\r` log forging; reject malformed `MAJOR`/`MINOR`; unify duplicate `props[]` handling to last-write-wins; add `bool kira_uevent_is_kernel_origin(uint32_t nl_pid)` (`nl_pid == 0`).
  - `src/kira_udev_rules.c`: Cap `kira_udev_parse_octal_mode()` at `0777U` (rejecting SUID/SGID/sticky); reject `..`, leading `/`, and control chars in `SYMLINK`, `ATTRS{...}`, `OWNER`, `GROUP`; fix `# comment \` continuation swallowing next active rule.
- **Verification:** Adversarial tests prove `INT64_MAX` eBPF wrap returns `KIRA_EBPF_ERR_OOB_MEM`, `MODE="4777"` / `SYMLINK+="../../pwn"` / `# comment \` / `DEVPATH=/../../etc` are all rejected; `make qa` 0 FAIL and Security Gate Check 39 PASS.
