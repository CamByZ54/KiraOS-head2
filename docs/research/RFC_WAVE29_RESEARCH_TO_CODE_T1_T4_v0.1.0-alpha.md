# RFC-W29: Research-to-Code Synthesis Blueprint — Wave 29 (Teams 1–4, `KiraOS v0.1.0-alpha`)

- **Date:** 2026-12-10
- **Version Lock:** Strictly **`KiraOS v0.1.0-alpha`** (zero fake version bumps; zero proprietary code copy)
- **Synthesized Studies:** Studies **65–66** (Wave 23 Local Archive Cycle 8: `N68`, `N63`), **67–68** (Wave 24 Cross-OS Cycle 9: `M2`, `M8`, `M1`, `M5`, `M4` salvage), **69** (AI Intelligence Self-Reward Cycle 9: `I2`, `I12`, `I8`, `I1`), plus **4 Live-Codebase P1 Audit Closures** (`kira_kabi612.c`, `kira_cap_delegate.c`, `kira_bridge.mjs`, `kira-build-iso.sh`).
- **Verified Wave 28 Baseline:** Strictly **6** pure-C11 binaries (`3.8 MiB` total: `kira-init` 815K, `kira-run` 704K, `kira-pkg` 605K, `kira-ai` 480K, `kira-compositor` 910K, `kira-ctl` 293K), `make qa` **399/399 PASS**, `scripts/kira-security-gate.sh` **177/177 PASS (Checks 1–77)**, `make bench` **6/6 PASS (597 ms)**.

---

## 1. Hard Architectural Invariants (Non-Negotiable Merge Blockers)

1. **Strictly 6 Pure-C11 Binaries (`<= 4.0 MiB` Total):** `Makefile` `BINS` stays `{kira-init, kira-run, kira-pkg, kira-ai, kira-compositor, kira-ctl}`. Zero 7th OS daemon, zero phantom `kira-shell` binary (UI stays inside `kira-compositor` + stateless `shell/server/kira_bridge.mjs`), zero standalone `Kira-ZeroFS-Helper`.
2. **`kira-ai` Linkage Purity:** `ldd build/kira-ai` MUST list only `libc.so.6`, `libm.so.6`, `linux-vdso`, and `ld-linux` (zero `libllama`, `libstdc++`, SQLite, Python, FAISS).
3. **Compiler & Hardware CFI:** `gcc -std=c11 -O2 -Wall -Wextra -Werror -Iinclude` (zero warnings); `IBT, SHSTK` (`readelf -n`) on all 6 x86_64 binaries; `BIND_NOW` (`-Wl,-z,now`) on `build/kira-init`.
4. **4–8 GiB RAM Laptop Envelope & Single-Ledger SHM Rule:** Consolidate cross-daemon telemetry into `N68`'s single split `2×4 KiB` sealed `memfd` (`compositor_vis.shm` + `ai_phase.shm`). No `mlockall()` in `kira-compositor`, no `>=64 KiB` stack arrays (`I2`), `0%` idle CPU when idle/locked, and net-negative real RSS on `kira-ai` (`+9.7 KiB` BSS vs. `-12..-28 MiB` vocab RSS saved).
5. **Strict Clean-Room Policy:** Zero code, headers, or verbatim structs copied from proprietary archives or GPL-incompatible projects.

---

## 2. Adversarial Self-Q&A: Already Better vs. Verified Gaps vs. Cut Over-Engineering

| Team | Already Stronger in `v0.1.0-alpha` | Verified Real Gaps (File:Line) | Cut Over-Engineering |
| :--- | :--- | :--- | :--- |
| **Team 1** | `kira_kabi612.c:252-257` kills x32 in `enosys` filter; `kira_cap_delegate.c:422` burns tokens atomically; `kira_mglru_psi.c` & `kira_cgroupv2.c` ship MGLRU/PSI/focus-bands; `kira_landlock.c` ships ABI v1–v6. | `kira_kabi612.c:159-190` (`uring_cve_filter`) misses `KIRA_X32_SYSCALL_BIT`; `kira_cap_delegate.c:332-382` (`delegate_child`) never debits parent ledger; `kira_mglru_psi.c` lacks `process_madvise` + `MADV_DONTFORK`/`WIPEONFORK` + split vis/AI ledger; `kira_landlock.h:38` caps at ABI v6; `kira_ns.c` lacks `MOUNT_ATTR_IDMAP`. | Reject `userfaultfd` in PID 1 (`CVE-2026-143560`), `BPF_PROG_TYPE_LSM`, `N62`/`N65`/`N66`, and `M6` (`1,180 LOC` PID-1 `reboot()` OEM brick hazard). Defer `M3` (`dmem`) & `N64` fold to Wave 30. |
| **Team 2** | `kira_drm_atomic_ioctl.h` ships atomic flips/fences; `kira_uevent.c:171` checks `nl_pid==0`; `kira_wayland_screencopy.c` masks secrets; `kira_clipboard_mime.h` honors password hints; `kira_ambient_drop.h` ships HMAC+350ms `kira_intent_gate_sign()`; `kira_damage.h` ships 65% fallback + `FB_DAMAGE_CLIPS`. | No `kira_scanout_ark.h/.c` (`timeout_nsec=0` 3-strike fence quarantine, 256B LKG CRC32C, lock-guarded CPU survival, 3-rung wedge ladder); `kira_wayland_screencopy.h` lacks `ext-image-copy-capture-v1` + `SO_PEERPIDFD` 256-bit HMAC; `kira_wayland_seat.c:123` omits `ptr_enter_serial` + `wp-pointer-warp-v1`; `kira_wayland_xdg.h` lacks `xdg-dialog-v1`; `shell/server/kira_bridge.mjs:171-205` defaults audit log to `/tmp/kira_bridge_audit.jsonl` without `O_NOFOLLOW`. | Cut PipeWire Auracast BAP & MIDI 2.0 UMP (`M2`), forgeable CRC32 tokens, `N67` 16 MiB PSO cache, `M7` 65% duplicate damage tracker, and phantom 7th `kira-shell` binary. |
| **Team 3** | `kira_run.c:2143` BlastDoor (`PR_SET_DUMPABLE=0`, `PR_SET_MDWE`, Landlock v6, seccomp allowlist); `KiraJobRing` (`kira_run.c:4329`) `clone3(CLONE_PIDFD\|INTO_CGROUP)`; `kira_waydroid.c:1754` probes `rust_binder_ready` + 0 MiB idle teardown. | `kira_run.c:1529,1535` allows `__NR_mmap`/`__NR_mprotect` without `(prot & PROT_EXEC)==0` BPF arg filter; `KiraJobRing` lacks 15-min jet-fuel CPU bucket + `/proc/<pid>/stat` `starttime` pin; `kira_waydroid.c` lacks dynamic `BINDER_CTL_ADD` ioctl for Linux 7.4 Rust Binder; `kira_wayland_seat.c:741` lacks `host_escape_mask` & `held_keys_bitmap[2]` release flush; `scripts/kira-build-iso.sh:583,1102,1240` lacks symlink/root/`EUID==0` guards. | Reject standalone `Kira-ZeroFS-Helper` (`M4` 75% dup), 64 KiB `apex-info-list.xml` parser (`M5`), duplicate `rust_binder_ready`, and `M6` ChromeOS CoD. |
| **Team 4** | `kira_schema.h:253` (`E7`) covers `I7`; `kira_chunk.h` (248L) covers `I10`; `kira_gguf.h:269` validates MXFP4 metadata; `kira_undo_wal.c` pins `dirfd` + `RENAME_NOREPLACE`; `kira_ifc.c` + `kira_tripwire.c` exist. | `kira_gguf.c:535-551` heap-allocates 128k–256k vocab (`12–28 MiB` RSS) & `open_mmap` (`:1550`) lacks `F_SEAL_WRITE`/`pread` anti-`SIGBUS` & monotonic tensor-span checks; `kira_tripwire.c:8` misses `<16 B`/base64 leaks; `kira_ai.c` lacks affine budget/CUSUM loop breaker; `kira_quant_iq4.c` lacks `17 B` MXFP4 dequant/dot; `kira_undo_wal.c` lacks zero-LLM redactor & pre-apply diff preview. | Reject standalone `I7`, `I10`, `I4` (`8× lm_head` waste), `I6` (dead 48–96 MiB SSM pool); cut `cusum_lat` (`I12`), AVX-512 (`I1`), 64 KiB stack array (`I2`), recursive handle expansion (`I8`). |

---

## 3. Team-by-Team Implementation Blueprints

### 3.1 `RFC-W29-T1` — Team 1 Core Kernel-Boundary, Security & Memory (`~595 runtime LOC`, `~13.1 KiB` SHM/BSS)
- **P1-A (`include/kira_kabi612.h`, `src/kira_kabi612.c`, `+85 LOC`):**
  - Insert 2 `sock_filter` instructions (`#if defined(__x86_64__)`) in `kira_kabi_build_uring_cve_filter()` rejecting `nr >= KIRA_X32_SYSCALL_BIT` (`0x40000000U`) with `SECCOMP_RET_KILL_PROCESS` before `__NR_io_uring_register`.
  - Add `M1` `KIRA_PIDFD_INFO_EXIT` / `KIRA_PIDFD_INFO_COREDUMP` and 64-slot × 64 B `kira_kabi_crash_ring_t` (`kira_kabi_pidfd_record_exit()`).
- **P1-B (`include/kira_cap_delegate.h`, `src/kira_cap_delegate.c`, `+45 LOC`):**
  - Update `kira_cap_delegate_child(kira_cap_ledger_t *ledger, ...)` to reject `child_token_id == parent->token_id` and atomically debit `slot.remaining -= child_budget` under `ledger_lock()` (closing `N×budget` amplification).
- **`N68` `Kira-VisiTrim` (`include/kira_visitrim.h`, `src/kira_visitrim.c`, `+220 LOC`, `8.5 KiB` SHM/state):**
  - Split `2×4 KiB` sealed `memfd`s (`F_SEAL_SHRINK | F_SEAL_GROW`): `kira_vis_ledger_page_t` (`compositor_vis.shm`, `<=64` slots) and `kira_ai_phase_page_t` (`ai_phase.shm`), `<=3`-retry seqlock reader (`-EAGAIN`), `/proc/<pid>/stat` `starttime` PID-reuse guard, `2000 ms` refault hysteresis, `<=1 Hz` `kira_proc_maps` cap, `process_madvise(MADV_COLD | MADV_PAGEOUT)`.
  - Fix `kira_secret_alloc()` in `src/kira_mglru_psi.c` (`+15 LOC`) with `MADV_DONTFORK` + `MADV_WIPEONFORK`.
- **`M1` `Kira-ScopeSeal` Delta (`include/kira_landlock.h/.c`, `include/kira_ns.h/.c`, `+185 LOC`):**
  - Extend `KIRA_LL_ABI_MAX` `6 -> 9` (`LOG_NEW_EXEC_ON` debug helper, `LANDLOCK_ADD_RULE_QUIET`).
  - Add fail-closed `kira_ns_mount_idmap_beneath()` (`open_tree(OPEN_TREE_CLONE)` + `mount_setattr(MOUNT_ATTR_IDMAP)` + `PIDFD_GET_USER_NAMESPACE` + `RESOLVE_BENEATH`, plus `tmpfs noswap`).
- **Wiring (`src/kira_init.c`, `Makefile`, `+45 LOC`):** Link `src/kira_visitrim.c`; emit `RFC-W29-T1 PASS` in `--selftest`.

### 3.2 `RFC-W29-T2` — Team 2 Shell UI, Compositor & Bridge (`<= 1,100 C11 LOC`, `<= 46.5 KiB` BSS + `~360` JS/CSS LOC)
- **`N63` `Kira-ScanoutArk` (`include/kira_scanout_ark.h`, `src/kira_scanout_ark.c`, `<= 270 LOC`, `<= 4.5 KiB` BSS; `src/kira_uevent.c`, `<= 50 LOC`):**
  - Non-blocking `timeout_nsec=0` fence-lease quarantine (`250 ms` UI / `1000 ms` gaming, 3 strikes, `pidfd` `SCM_RIGHTS`), 256 B LKG atomic KMS blueprint (`8 B` CRC32C), lock-screen-guarded CPU Survival Scanout (`KIRA_SLOCK_UNLOCKED` check), 3-rung wedge ladder (`<=3` resets / `60 s` -> `KIRA_ARK_PINNED_SW`), kernel-origin (`nl_pid==0`) DRM PCI class `0x0300xx` BDF allowlist (`kira_uevent_extract_drm_wedge_bdf()`).
- **`M2` Wayland Capture, Dialog & Pointer Warp (`kira_wayland_screencopy.{h,c}`, `kira_wayland_xdg.{h,c}`, `kira_wayland_seat.{h,c}`, `<= 390 LOC`, `<= 10 KiB` BSS):**
  - `ext-image-capture-source-v1` (per-toplevel) & `ext-image-copy-capture-v1` with `SO_PEERPIDFD` + 256-bit HMAC-SHA256 consent + immediate `KIRA_SLOCK_*` auto-revoke.
  - `xdg-dialog-v1` (`modal`, `system_trusted`, parent-subtree input block).
  - Save `ptr_enter_serial` in `kira_seat_t` + `wp-pointer-warp-v1` (`wl_fixed_t >> 8` bounds, serial check, `-EACCES` on active `system_trusted` modal).
- **`M8` Aluminium AI-Shell Gate (`include/kira_ai_shell_gate.h`, `src/kira_ai_shell_gate.c`, `<= 320 LOC`, `<= 32 KiB` BSS):**
  - Zero-LLM secret DFA (`AKIA`, `ghp_`, `sk-`, `eyJ`, `Bearer `, PEM, Luhn PAN) + Shannon entropy ($L \ge 20, H \ge 4.2$) in `mlock()+MADV_DONTDUMP` + `explicit_bzero()` scratch; deterministic `<=4` Action Chips; `kira_diff_preview_t` (`parent_dirfd`, `O_NOFOLLOW`, `~/.ssh`/`/etc` deny, ANSI/BiDi strip, `4 KiB` cap) reusing `kira_intent_gate_sign()` and `kira_undo_wal.h`.
- **P1 Bridge Fix & Shell UI (`shell/server/kira_bridge.mjs`, `shell/public/js/{app_settings,app_hub}.js`, `desktop.css`):**
  - Replace `/tmp/kira_bridge_audit.jsonl` default with `$XDG_RUNTIME_DIR/kira-bridge/audit.jsonl` (`0700` dir, `uid` + `lstatSync` no-symlink, `O_NOFOLLOW`, `0600` file; fallback `~/.local/state/kira-bridge/audit.jsonl`, never `/tmp`).
  - Add `/api/compositor/w29-status`, `/api/ai/clipboard-chips`, `/api/ai/diff-preview` + live ScanoutArk/Capture/Chip/Diff UI.

### 3.3 `RFC-W29-T3` — Team 3 Runtime, Waydroid Binder/Freeform & ISO Hardening (`~495 LOC`, `<= 3.5 KiB` BSS, `0 B` heap)
- **`M4` Salvage (`src/kira_run.c`, `~180 LOC`, `<= 2 KiB` BSS):**
  - Replace unconditional `__NR_mmap`/`__NR_mprotect` in BlastDoor `apply_worker_seccomp()` with `KIRA_SECCOMP_CMP_MASKED_EQ` `(prot & PROT_EXEC) == 0` + `KIRA_SECCOMP_KILL()` fallback.
  - Add `~140 LOC` RunningBoard 15-min (`900000 ms`) jet-fuel CPU token bucket (`kira_jetfuel_bucket_t`, 16 static slots) + `/proc/<pid>/stat` `starttime_ticks` PID-reuse verification.
- **`M5` Trimmed (`include/kira_waydroid.h`, `src/kira_waydroid.c`, `~110 LOC`; `include/kira_wayland_seat.h`, `src/kira_wayland_seat.c`, `~160 LOC`):**
  - Dynamic Linux 6.18+/7.4 `BINDER_CTL_ADD` ioctl allocator (`kira_wd_binder_ctl_add()`, `O_NOFOLLOW`, max 8 nodes, clean `ENOSPC`/`EEXIST`/`ENOTTY`).
  - Freeform keyboard router: `host_escape_mask` (`SUPER`, `ALT_TAB`, `ALT_F4`, `CTRL_ALT`) + `held_keys_bitmap[2]` synthetic release flush (`kira_seat_flush_held_keys()`) before `KIRA_SEAT_EVENT_KBD_LEAVE`.
- **P1 ISO Script Hardening (`scripts/kira-build-iso.sh`, `~45 LOC`):**
  - Add `assert_safe_target_dir()` (rejects empty, `/`, `..`, host system dirs, symlinks on target & subpaths) in `stage_kira_overlay()` & `run_stage_rootfs()`, plus `(( EUID != 0 ))` root guard and `WORK_DIR`/`ISO_OUT` symlink checks in `run_full_iso_build()`.

### 3.4 `RFC-W29-T4` — Team 4 KiraAI Cycle 9 Top-4 + `M8` Diff-WAL (`~1,000 LOC`, `<= 25.7 KiB` BSS vs. `-12..-28 MiB` RSS)
- **`I2` `kira_gguf_zc_hardened` (`include/kira_gguf.h`, `src/kira_gguf.c`, `~170 LOC`, `0 B` heap):**
  - Zero-copy `kira_gguf_vocab_slice_t` (`16 B`), `kira_gguf_zc_open_fd()` (`(F_SEAL_SHRINK | F_SEAL_WRITE)` for `mmap`, else bounded `pread()` anti-`SIGBUS`), $O(1)$-space monotonic tensor-span validator (no `64 KiB` stack array, `__builtin_add/mul_overflow`), UTF-8 check via `kira_utf8_validate()` (link `src/kira_utf8.c` into `build/kira-ai`). Saves `12–28 MiB` RSS on 128k–256k vocabs; closes `CVE-2026-27940`/`126974`/`133710`.
- **`I12` `KiraLoopBreaker` (`include/kira_loop_breaker.h`, `src/kira_loop_breaker.c`, `~170 LOC`, `1.2 KiB` L1d BSS):**
  - Affine single-spend token budget with 64-slot `spent_nonces[]` ring + failure/repeat-only CUSUM (`cusum_lat` omitted), `uint64_t cooldown_until_ms[64]`, `tool_id < 64U` bounds guard, numeric-only `kira_lb_located_hint_t` (`<180 ns`/step).
- **`I8` `KiraTaintSlot` (`include/kira_ifc.h`, `src/kira_ifc.c`, `~180 LOC`, `8.5 KiB` BSS):**
  - `16 × 512 B` opaque handle table (`$KSLOT_<id>_<hex16>` CSPRNG nonces), single-pass non-recursive `kira_taint_slot_expand_once()` blocking `conf != 0 && integ == 0` on `NET_EXFIL`/`SHELL_EXEC` without dual `kira_ifc_declassify()` + `kira_ifc_verify_intent_approval()`, `kira_taint_table_wipe_on_steer()` (`explicit_bzero`), and `KIRA_TSLOT_FLAG_PORTAL_FD` delegation for `>512 B`.
- **`I1` `kira_quant_mxfp4` (`include/kira_quant_iq4.h`, `src/kira_quant_iq4.c`, `~150 LOC`, `0 B` heap):**
  - `17 B` packed `kira_mxfp4_block_t` (`E8M0` + `16 B` E2M1 nibbles via 2× static LUT), fail-closed `e == 0xFF` NaN rejection, `n_elems % 32 == 0` & `isfinite(act_scale)` checks, scalar C11 + AVX2/NEON (zero AVX-512), and `kira_quant_dot_row_dispatch()`.
- **`M8` `kira-ai` Side (`include/kira_undo_wal.h`, `src/kira_undo_wal.c`, `~220 LOC`, `<= 16 KiB` scratch):**
  - `kira_m8_redact_secrets()`, `kira_m8_stage_diff_preview()` (pinned `parent_dirfd`, `~/.ssh`/`/etc`/`.env` reject, ANSI/BiDi strip), and `kira_m8_apply_diff_with_wal()` bound to `kira_intent_gate_verify()`.

---

## 4. Deferred Wave 30 Queue (Explicitly Out of Wave 29 Scope)

1. **`N61` `Kira-TrustRibbon` (`75.0`):** Ed25519-first MTC (`<=64 KiB` Ribbon, RFC 6962 prefixes, `execveat` + TPM2 anti-rollback; drop ML-DSA-65).
2. **`I3` `kira_sd_samdag` (`80.7`):** `52 KiB` trimmed Suffix-Automaton DAG feeding `H3` `kira_sd_mtree`, `kira_flow_label_t` guard.
3. **`I5` `kira_kv_polar_asym` (`79.0`):** 3-bit angle LUT Polar-2D Key + KIVI Value (`seq_len >= 2048`).
4. **`I11` `KiraFadeMem` (`78.3`):** Split `sem_arena[8192]` / `epi_aud_arena[16384]`, fixed `112 B` slots, `expf(-lam*dt)`.
5. **`I14` Devanagari GB9c Salvage (`77.7`):** `~110 LOC` UAX #29 GB9c virama conjunct buffer only (zero VSync pacer).
6. **`M3` `dmem` / `fdinfo` Fold (`78.0`):** `~165 LOC` Linux 6.14 `dmem.current`/`dmem.max` + `drm-client-id` dedup in `kira_cgroupv2.c`.
7. **`N64` 32-bit Quarantine Fold (`65.0`):** `~140 LOC` `>=32-bit` `epoch_gen` fold into `src/kira_iouring.c`.

---

## 5. Mandatory Wave 29 Verification Matrix (Checks 78–81)

| Gate | Exact Command (`export BASH_ENV=""`) | Pass Criteria |
| :--- | :--- | :--- |
| **Build & 6-Binary Cap** | `make clean && make all` | Exit `0`, **0 warnings** (`-std=c11 -O2 -Wall -Wextra -Werror`), strictly **6** binaries, total `<= 4.0 MiB`. |
| **ELF / Linkage / Version** | `readelf -n build/*`, `ldd build/kira-ai`, `grep v0.1.0-alpha include/kira_crash.h` | `IBT, SHSTK` on all 6 binaries; `kira-init` `BIND_NOW`; `kira-ai` = `libm`+`libc` only; version `v0.1.0-alpha`. |
| **Security Gate Checks 78–81** | `bash scripts/kira-security-gate.sh` | **`>= 185/185` PASS, `0` FAIL** (`Check 78` T1, `Check 79` T2, `Check 80` T3, `Check 81` T4 — both static `a` & live `b` sub-checks). |
| **Full QA Suite** | `make qa` | **`>= 405/405` PASS, `0` FAIL, `0` SKIP**. |
| **Benchmarks & Demo** | `make bench && bash scripts/kira-live-demo.sh` | `6/6` bench PASS (`<= 650 ms`), live demo exit `0`. |
| **`1920x1080` Visual QA** | `bash scripts/kira-shell-screenshot.sh /tmp/kira_w29_1920x1080.png default aurora` | Exit `0`, `0` console/page/5xx errors, visible ScanoutArk/Capture/M8 Chip+Diff UI, WCAG AA `>= 4.5:1`. |
