# Study 78 — Research Wave 28 (Cross-OS Live Internet Deep Research Cycle 11): Audit of `Q1`/`Q5`/`Q2`/`Q3` & Complete Dual-Critic Peer-Reward Scoreboard (`0–100`)

- **Date:** 2026-12-10
- **Target Release:** KiraOS `v0.1.0-alpha` (`4,071,176 B` / `3.883 MiB` 6-binary baseline, `123,128 B` headroom)

## Master Dual-Critic Peer-Reward Scoreboard (`Q1`–`Q8`)

| Rank | ID | Pattern Name | Cross-OS Domain | Host Binary | Critic A | Critic B | **Combined Avg** | **Final Verdict** |
| :---: | :---: | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **1** | **`Q7`** | `Kira-GlassGuard` | Aluminium Glassmorphic UX | `kira-compositor` | 87 | 93 | **90.0** | **2/2 `BUILD_NOW`** (`~1.8 KiB` ELF) |
| **2** | **`Q4`** | `KiraLockdownWeb` | iOS Lockdown / WebContent | `kira-run` (`kira_pwa.c`) | 89 | 87 | **88.0** | **2/2 `BUILD_NOW`** (`~2.4 KiB` ELF) |
| **3** | **`Q8`** | `Kira-AIQuota` | Aluminium AI-First Shell | `kira-ai` | 82 | 86 | **84.0** | **`BUILD_NEXT`** (1/2 NOW, 1/2 NEXT) |
| **4** | **`Q6`** | `Kira-SeccompAudit` | ChromeOS `minijail`/audit | `kira-init` | 79 | 89 | **84.0** | **`BUILD_NEXT`** (1/2 NOW, 1/2 NEXT) |
| **5** | **`Q1`** | `Kira-SCXWatch` | Linux 6.14–6.19 `sched_ext` | `kira-ctl` | 72 | 84 | **78.0** | **`BUILD_NEXT / SALVAGE`** (`~90 LOC` stateless probe after delta/flap bug fixes) |
| **6** | **`Q5`** | `Kira-BinderFreezeGuard` | Android 16/17 Binder Freeze | `kira-run` (`kira_waydroid.c`) | 76 | 79 | **77.5** | **2/2 `BUILD_NEXT`** (stateless two-phase freeze/thaw + rollback) |
| **7** | **`Q2`** | `Kira-ColorTimingSync` | Wayland Color/Timing + PW 1.6 | `kira-compositor` | 69 | 66 | **67.5** | **2/2 `DEFER / SALVAGE`** (4-protocol kitchen sink, zero wire opcodes) |
| **8** | **`Q3`** | `Kira-ExecCache` | macOS EndpointSecurity Cache | `kira-run` | 54 | 48 | **51.0** | **2/2 `REJECT`** (0% hit rate in one-shot `fexecve()` launcher, `7.06 KiB` BSS waste, `RESOLVE_NO_SYMLINKS` breaks `/bin/*`) |

**Wave 31 ELF-Budget Impact:** Implementing the 2/2 `BUILD_NOW` pair (`Q7` + `Q4`) adds **`~4.2 KiB`** total ELF (`~1.8 KiB` in `kira-compositor`, `~2.4 KiB` in `kira-run`), and even combining with Wave 27's `N81` + `N80` (`~7–11 KiB` in `kira-init`) stays under **`~15.2 KiB`** total — leaving **`> 105 KiB`** headroom below `4.000 MiB`!

---

# KiraOS v0.1.0-alpha — Research Wave 28 (Cycle 11): Peer-Reward Critic A Report
## Systems, Security, ELF-Budget & Anti-Duplication Audit (`Q1`–`Q8`)

- **Auditor:** Peer-Reward Critic A (Systems, Security, ELF-Budget & Anti-Duplication)
- **Date:** 2026-12-10
- **Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` (`v0.1.0-alpha`)
- **Verified 6-Binary ELF Baseline:**
  - `build/kira-init`: `856,568 B`
  - `build/kira-run`: `747,080 B`
  - `build/kira-pkg`: `628,096 B`
  - `build/kira-ai`: `558,088 B`
  - `build/kira-compositor`: `967,896 B` (heaviest binary — 23.8% of total)
  - `build/kira-ctl`: `313,448 B`
  - **Total:** `4,071,176 B` (`3.883 MiB`) / `4,194,304 B` (`4.000 MiB`) -> **`123,128 B` (`120.2 KiB`) remaining headroom**
- **Host Kernel & Headers Verified:** Linux `6.12.105+`, `/usr/include/linux/openat2.h` present, `/usr/include/linux/android/binder.h` present.
- **Hard Constraints Checked:** Strictly 6 pure-C11 binaries, strictly zero 7th daemon, strictly `v0.1.0-alpha`, `<= 240 LOC`, `<= 8 KiB` BSS, `0 B` heap, zero link bombs across `Makefile` targets.

---

## 1. Master Peer-Reward Scoreboard (`Q1`–`Q8`)

| ID | Pattern Name | Target Binary | C11 Compile (`-std=c11 -Iinclude`) | BSS / Heap | Est. ELF Delta | Critic A Score | Verdict | Primary Audit Finding |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Q4** | `KiraLockdownWeb` | `kira-run` (`kira_pwa.c`) | **PASS** | `2,188 B` / `0 B` | `~2.4 KiB` | **89** | **BUILD_NOW** | Highest security-per-byte ROI; real live hook at `src/kira_run.c:2704`; needs `is_static_safe_flag()` + `KIRA_PWA_ARGV_MAX` bump & MDWE opt-out safety. |
| **Q7** | `Kira-GlassGuard` | `kira-compositor` | **PASS** (hdr + impl) | `1,024 B` / `0 B` | `~1.8 KiB` | **87** | **BUILD_NOW** | Closes real WCAG 2.2 gamma/local-contrast flaw across 3 live `ksdf_fill_rrect_glass` call sites; fix `fb_info_t.pitch` unit check & `uint16_t frame_seq` wrap. |
| **Q8** | `Kira-AIQuota` | `kira-ai` | **PASS** | `1,568 B` / `0 B` | `~2.1 KiB` | **82** | **BUILD_NEXT** | True persistent daemon (`SO_PEERCRED` at `kira_ai.c:3423`), zero link bomb; blocked on `focused_pid == 0` headless/CLI lockout bug & unplumbed focus IPC. |
| **Q6** | `Kira-SeccompAudit` | `kira-init` | **PASS** | `5,184 B` / `0 B` | `~2.4 KiB` | **79** | **BUILD_NEXT** | Real PID-1 `SIGSYS` quarantine gap; **link-bomb trap** if calling `kira_seccomp_syscall_name_x86_64()` (`kira_seccomp.c` not in `kira-init`!). |
| **Q5** | `Kira-BinderFreezeGuard` | `kira-run` (`kira_waydroid.c`) | **PASS** (UAPI exact) | `1,064 B` / `0 B` | `~2.2 KiB` | **76** | **BUILD_NEXT** | Exact Linux 6.x `binder.h` UAPI & rollback safety; **lifecycle mismatch**: `kira-run` is a one-shot CLI, so `kira_bfg_table_t` state dies on exit. |
| **Q1** | `Kira-SCXWatch` | `kira-ctl` / `kira-init` | **PASS*** | `2,080 B` / `0 B` | `~3.0 KiB` | **72** | **DEFER / SALVAGE** | **Cumulative-vs-delta bug** at line 314 permanently latches `DEGRADED_EV`; 16-slot ring & flap detector are dead code in transient `kira-ctl`. |
| **Q2** | `Kira-ColorTimingSync` | `kira-compositor` | **PASS** | `2,112 B` / `0 B` | `~2.4 KiB` | **69** | **DEFER / SALVAGE** | Over-bundles 4 protocols with zero Wayland wire opcodes in heaviest binary (`967 KiB`); partial dup of Study 43 `Y5`; cannot enforce `commit_timer_exists`. |
| **Q3** | `Kira-ExecCache` | `kira-run` | **PASS** | `7,232 B` / `0 B` | `~3.2 KiB` | **54** | **REJECT** | **Fatal lifecycle flaw**: `7.06 KiB` BSS exec cache inside one-shot `fexecve()` launcher (`kira_run.c:2330`) has a **0% hit rate**; overlaps `N71` `Kira-ObjPin`. |

*\*Note on `Q1` compile check:* Header compiles standalone cleanly; implementation block requires `#define _GNU_SOURCE` before `#include "kira_scx_watch.h"` (which is standard in a `.c` file and verified to pass with `-std=c11 -Wall -Wextra -Werror`).

---

## 2. Verification Matrix (Compile, Link-Bomb & Duplication Audit)

### 2.1 C11 Syntax & `_Static_assert` Verification (`gcc -std=c11 -Wall -Wextra -Iinclude -fsyntax-only`)
All 8 drafts' C11 headers and `_Static_assert` contracts were extracted and verified directly against the repo's `include/` directory:
- **`Q1`**: `kira_scx_snapshot_t == 128 B`, `kira_scx_watcher_t == 2,080 B` — **PASS**. Impl compiles cleanly with `-Werror` when `#define _GNU_SOURCE` precedes includes.
- **`Q2`**: `kira_q2_surface_t == 64 B`, `kira_q2_ctx_t == 2,112 B` (includes `kira_hdr_tonemap.h`) — **PASS**.
- **`Q3`**: `kira_exec_id_t == 56 B`, `kira_exec_verdict_slot_t == 96 B`, `kira_exec_mute_rule_t == 64 B`, `kira_exec_cache_t == 7,232 B` — **PASS**.
- **`Q4`**: `kira_lockdown_excl_entry_t == 136 B`, `kira_lockdown_policy_t == 2,188 B` — **PASS**.
- **`Q5`**: `kira_binder_freeze_info_t == 12 B`, `kira_binder_frozen_status_t == 12 B`, `kira_bfg_slot_t == 32 B`, `kira_bfg_table_t == 1,064 B` — **PASS**. Cross-checked against `/usr/include/linux/android/binder.h`: `BINDER_FREEZE` (`'b', 14`), `BINDER_GET_FROZEN_INFO` (`'b', 15`), `BINDER_ENABLE_ONEWAY_SPAM_DETECTION` (`'b', 16`) match kernel UAPI verbatim.
- **`Q6`**: `kira_seccomp_viol_event_t == 64 B`, `kira_seccomp_svc_budget_t == 32 B`, `kira_seccomp_audit_ring_t == 5,184 B` — **PASS**.
- **`Q7`**: `kira_glass_guard_t == 64 B` + full `kira_glass_guard_solve()` implementation — **PASS**.
- **`Q8`**: `kira_quota_slot_t == 48 B`, `kira_ai_quota_gov_t == 1,568 B`, `kira_quota_verdict_t == 24 B` (includes `kira_thermal_router.h`) — **PASS**.

### 2.2 `Makefile` Link-Bomb & Cross-Binary Dependency Audit
- **Link Bomb Caught in `Q6`:** `Q6` Q4 (line 51) proposes calling `kira_seccomp_syscall_name_x86_64()` from `kira-init`. `Makefile` line 14 proves `src/kira_seccomp.c` (`45,725 B` source, `~12–18 KiB` `.text`) is linked **only** into `build/kira-run`, NOT `build/kira-init`. Pulling it into `kira-init` would waste `10–15%` of the remaining `123,128 B` headroom.
- **Cross-Binary Boundary Caught in `Q8`:** `Q8` references `kira_a2ui_frame_t` (`src/kira_a2ui.c`), which is linked into `build/kira-compositor` (`Makefile` line 30), NOT `build/kira-ai` (`Makefile` line 26). `Q8` must emit `provenance_flags` over `kira-ai`'s existing UDS/JSON-RPC wire framing without linking `kira_a2ui.c` into `kira-ai`.
- **Transient-vs-Persistent Daemon Mismatch (`Q3`, `Q5`, `Q1`):** Verified via `src/kira_run.c` (`line 2330` `fexecve`, `line 5792` `main`) and `src/kira_ctl_main.c` that both `kira-run` and `kira-ctl` are **short-lived one-shot CLI executables**, whereas `kira-init`, `kira-ai`, and `kira-compositor` are persistent daemons. Any multi-call BSS state table (`Q3` 64-slot exec cache, `Q5` anti-flap cooldown/burst table, `Q1` 16-slot flap-storm ring) placed in `kira-run` or `kira-ctl` loses all state on process exit/`fexecve()`.

---

## 3. Detailed Per-Draft Audits (`Q1`–`Q8`)

### `Q4` — `KiraLockdownWeb` (Score: **89 / 100** — `BUILD_NOW`)
- **Strengths:**
  - Directly closes the highest-risk unhardened user-facing attack surface in KiraOS (Chromium PWA V8 JIT + WebAssembly + remote fonts + WebGL/SwiftShader + WebRTC UDP) while actively **reducing** per-renderer RAM on 4–8 GiB laptops.
  - Genuine, verified live integration path: `src/kira_run.c:2704` already calls `kira_pwa_build_argv()` before launching Chromium, and `src/kira_run.c:2212` already invokes `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, ...)`.
  - Zero parser duplication: reuses audited `parse_validated_url()` and `argv_push()` in `src/kira_pwa.c`.
  - Disciplined footprint: `~185 LOC`, `2,188 B` BSS, `0 B` heap, `~2.4 KiB` `.text` (`< 2%` of headroom), zero link bombs.
  - Fail-closed origin matching (exact `https://host[:port]`, zero wildcards) and prerequisite gating (`KIRA_LD_MDWE_PREREQ_MASK`) before enabling `PR_SET_MDWE`.
- **Flaws:**
  1. **Internal validator breakage (`src/kira_pwa.c:1412`):** `is_static_safe_flag()` in `src/kira_pwa.c` only whitelists the 6 existing static flags. Appending the 5 new Lockdown flags without updating `is_static_safe_flag()` will cause existing PWA argv validation to reject Lockdown launches.
  2. **Zero `argv` headroom:** Verified `kira_pwa_build_argv()` pushes up to 10 args; `10 + 5 + 1(NULL) == 16 == KIRA_PWA_ARGV_MAX` leaves zero slack.
  3. **Chromium `PR_SET_MDWE` real-world compatibility risk:** Some Chromium builds (or Mesa/Skia/PDFium/libffi paths) can still attempt anonymous `PROT_EXEC` or `mprotect(PROT_EXEC)` even with `--js-flags=--jitless,--no-expose-wasm --disable-3d-apis --disable-software-rasterizer`.
  4. **One-shot `kira-run` exclusion persistence:** Since `kira-run` is transient, `kira_lockdown_policy_t` exclusions cannot live only in BSS; they need a root-owned static config file or CLI argument loader.
- **Mandatory Pre-Code Trims:**
  1. Bump `KIRA_PWA_ARGV_MAX` from `16U` to `24U` (costs 64 B stack only) and whitelist the 5 exact Lockdown flags in `is_static_safe_flag()`.
  2. Keep `KIRA_LD_ENFORCE_MDWE` independently toggleable (e.g., `--lockdown-no-mdwe` escape hatch) and verify graceful `EINVAL` degradation on `< 6.3` kernels.
  3. Load exclusion origins from a bounded root-owned config path (or CLI flag) in `kira-run` rather than assuming persistent BSS across invocations.

---

### `Q7` — `Kira-GlassGuard` (Score: **87 / 100** — `BUILD_NOW`)
- **Strengths:**
  - Pinpoints a **mathematically verified bug** in existing `src/kira_expose_mica.c` (raw gamma-encoded sRGB luminance weights instead of linearized WCAG 2.2 luminance, plus global average vs. local post-blur worst-case).
  - Direct live wiring into 3 active `ksdf_fill_rrect_glass()` call sites verified in `src/kira_compositor.c` (lines `291`, `446`, `569`).
  - Both header (`64 B` cache-line struct) and full `144`-LOC pure-C11 integer implementation compile cleanly with zero warnings, zero FPU/SSE, zero heap, `1,024 B` BSS (`16 × 64 B`), and `~1.8 KiB` `.text + .rodata`.
  - O(32) post-blur stratified sampling + 8-step binary search over exact `gg_blend_srgb()` + asymmetric attack/release slew limiter is genuinely sharp systems graphics engineering.
- **Flaws:**
  1. **`fb_stride` vs `fb_info_t.pitch` unit hazard:** `include/novaos/fb.h` exposes `u32 pitch`. If `pitch` is in **bytes** rather than `u32` pixels, `fb_pixels + (size_t)sy * (size_t)fb_stride` (line 212) will read 4× out-of-bounds!
  2. **`uint16_t frame_seq` wraparound flash:** Line 259 (`if (g->frame_seq > 0U ...)`) bypasses the slew limiter for 1 frame every 65,536 frames (~7.5 min at 144 Hz, ~18 min at 60 Hz) when `uint16_t` wraps to `0`.
  3. **Hardcoded `solved_border_argb`:** Lines 284–286 return static border ARGB constants without checking `>= 3.0:1` contrast against `worst_bg_argb`, contradicting Section 1 & line 107.
  4. **Inaccurate `-mno-sse -mno-mmx` claim:** `Makefile` builds `kira-compositor` with `-O2 -lm` (not `-mno-sse`), and draft elides `g_srgb_lin_q16[5..253]`.
- **Mandatory Pre-Code Trims:**
  1. Verify `fb_info_t.pitch` units in `src/fb.c` and document/assert pixel stride explicitly (`fb_stride_px`).
  2. Replace `g->frame_seq > 0U` with a sticky `KIRA_GG_FLAG_PRIMED` bit (or saturate `frame_seq`) to eliminate wraparound flashes.
  3. Compute `solved_border_argb` contrast against `worst_bg_luma_q16` (or explicitly document it as a two-tier contrast preset) and materialize all 256 verified entries of `g_srgb_lin_q16[256]`.

---

### `Q8` — `Kira-AIQuota` (Score: **82 / 100** — `BUILD_NEXT`)
- **Strengths:**
  - Targets a **true persistent daemon** (`kira-ai`, which already uses `SO_PEERCRED` at `src/kira_ai.c:3423` and already links `src/kira_thermal_router.c` in `Makefile` line 26 — zero link bomb).
  - Clean, overflow-safe integer token-bucket refill (`elapsed_ns` clamped to `60s`), deterministic 32-slot LRU eviction preferring non-foreground slots, `1,568 B` BSS, `0 B` heap, `~2.1 KiB` `.text`.
  - Cleanly composes with `kira_thermal_shm_t` and `kira_thermal_route_turn()` without duplicating `kira_action_registry.c` or `kira_ai_shell_gate.c`.
- **Flaws:**
  1. **Critical `focused_pid == 0` lockout bug:** `grep` confirms `src/kira_ai.c` has **zero** `focused_pid` plumbing from `kira-compositor`. Step 5 (`is_fg = (focused_pid != 0U && client_pid == focused_pid)`) treats **every** caller (including CLI `kira-ctl` and headless sessions) as background whenever `focused_pid == 0`, denying all `AGENT_PLAN` and battery/`FAIR`-thermal requests with `KIRA_QUOTA_DENY_BACKGROUND`.
  2. **Cross-binary `kira_a2ui` assumption:** `src/kira_a2ui.c` is linked into `kira-compositor`, not `kira-ai`.
  3. **Naming drift:** Prose uses `KIRA_QUOTA_DENY_SCHEMA_OVERCAP` (line 80) while header defines `KIRA_QUOTA_DENY_SCHEMA_CAP` (line 135).
- **Mandatory Pre-Code Trims:**
  1. Fix step 5: when `focused_pid == 0U` (no compositor focus channel connected), bypass background-exclusivity denial (or allow `client_uid == 0` / interactive session UID) and clear `KIRA_PROV_FOREGROUND_VERIFIED` instead of locking out CLI/headless users.
  2. Never link `kira_a2ui.c` into `kira-ai`; transmit `provenance_flags` in `kira-ai`'s existing UDS/JSON-RPC response payload.
  3. Standardize on `KIRA_QUOTA_DENY_SCHEMA_CAP` and add a lightweight compositor->`kira-ai` focus-PID update message (or RO SHM slot in `kira_thermal_shm_t.reserved[]`).

---

### `Q6` — `Kira-SeccompAudit` (Score: **79 / 100** — `BUILD_NEXT`)
- **Strengths:**
  - Targets a **true persistent supervisor** (`kira-init`, PID 1) where `KIRA_SVC_MAX_SERVICES == 32` matches `KIRA_SAUDIT_MAX_SVCS == 32u`.
  - Closes a genuine observability & resilience gap: `kira_run.c` already passes `SECCOMP_FILTER_FLAG_LOG`, yet PID 1 currently ignores `SIGSYS` quarantine and `type=1326` audit records.
  - Zero-heap power-of-two ring + 100 ms dedup + fail-closed quarantine breaker prevents both `/dev/kmsg` log flooding and `SIGSYS` crash-loop DoS.
- **Flaws:**
  1. **Link-bomb trap (Section 2 Q4, line 51):** Calling `kira_seccomp_syscall_name_x86_64()` from `kira-init` would force linking `src/kira_seccomp.c` (`45.7 KiB` source, `~12–18 KiB` `.text`) into `build/kira-init`, which currently does NOT link it (`Makefile` line 14).
  2. **Non-existent enum / API mismatches:** `include/kira_svc.h` has only `KIRA_SVC_STOPPED/RUNNING/BACKOFF/FAILED` (no `KIRA_SVC_QUARANTINED`), and `kira-init` reaps children via `waitpid()` (`kira_waitpid_eintr`), not `waitid()`.
  3. **`/dev/kmsg` `auditd` blind spot:** If an external `auditd` claims `NETLINK_AUDIT`, Linux stops echoing `AUDIT_SECCOMP` (`type=1326`) to `/dev/kmsg`; `SIGSYS` reaping still works, but `SECCOMP_RET_LOG` harvesting silently goes dark.
- **Mandatory Pre-Code Trims:**
  1. **Hard ban on linking `src/kira_seccomp.c` into `build/kira-init`:** Log raw `syscall=%d arch=0x%x` in `kira-init`; resolve names only in `kira-ctl` if ever needed.
  2. Wire into `kira_init.c`'s existing `kira_waitpid_eintr()` reaper (`WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS`) and map quarantine to `KIRA_SVC_FAILED` (or add `KIRA_SVC_QUARANTINED` cleanly to `include/kira_svc.h`).
  3. Trim ring capacity from `64` (`5,184 B`) to `32` (`3,136 B` BSS) and document the `auditd` caveat clearly.

---

### `Q5` — `Kira-BinderFreezeGuard` (Score: **76 / 100** — `BUILD_NEXT`)
- **Strengths:**
  - Verified 100% UAPI-exact against host `/usr/include/linux/android/binder.h` (`BINDER_FREEZE`, `BINDER_GET_FROZEN_INFO`, `BINDER_ENABLE_ONEWAY_SPAM_DETECTION`, exact 12-byte structs).
  - Sound kernel safety engineering: strict `BINDER_FREEZE` before `cgroup.freeze=1`, immediate `BINDER_FREEZE(enable=0)` rollback if cgroup write fails, reverse order on thaw, `openat(O_NOFOLLOW)` + `S_ISREG` anti-symlink guard, and `2000 ms` anti-flap cooldown mitigating `CVE-2026-23184` freeze/thaw races.
  - Tiny footprint (`1,064 B` BSS, `0 B` heap, `~2.2 KiB` `.text`) and disciplined anti-duplication (explicitly skipped duplicating `kira_elf.c`'s 16 KiB gate).
- **Flaws:**
  1. **Lifecycle mismatch in `kira-run`:** `kira-run` is a one-shot CLI launcher with no persistent Waydroid tick loop (`src/kira_run.c` only calls `kira_waydroid_*` for APK checks and selftests). Placing `kira_bfg_table_t` in `kira-run` BSS means `last_transition_ms` cooldowns and `async_burst_ticks` evaporate when `kira-run` exits.
  2. **Partial overlap with Study 47 (`Z4` `KiraAppFreeze`):** `cgroup.freeze` mechanics were already designed in `Z4`; only the Binder-specific two-phase ioctls are novel.
  3. **Wrong expected errno in Section 5:** `openat(..., O_NOFOLLOW)` on a symlink returns `-ELOOP`, not `-EINVAL` (line 189).
- **Mandatory Pre-Code Trims:**
  1. Either house the stateful `kira_bfg_table_t` tick/watchdog inside persistent `kira-init` (or a future Waydroid session supervisor loop) OR trim `kira_waydroid.c` to the stateless two-phase `freeze()`/`thaw()` with rollback + `BINDER_ENABLE_ONEWAY_SPAM_DETECTION` (~110 LOC).
  2. Fix selftest assertion from `-EINVAL` to `-ELOOP` for `O_NOFOLLOW` symlink rejection.

---

### `Q1` — `Kira-SCXWatch` (Score: **72 / 100** — `DEFER / SALVAGE`)
- **Strengths:**
  - Zero duplication (`sched_ext` is completely absent from `src/`).
  - Clean `SYS_openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` confined sysfs reader with `ENOSYS` fallback, graceful handling of kernels without `CONFIG_SCHED_CLASS_EXT`, and exact `_Static_assert` sizes (`128 B` / `2,080 B`).
- **Flaws:**
  1. **Logic bug — cumulative counter checked as delta (line 314):** Prose Q1.2 promises *"delta above threshold"*, but code checks `out->ev_select_cpu_fallback + out->ev_dispatch_dsq_offline >= 64` on raw boot-lifetime counters. Any healthy machine that accumulates 64 lifetime fallbacks permanently latches `KIRA_SCX_HEALTH_DEGRADED_EV` forever!
  2. **Dead BSS ring in transient `kira-ctl`:** `kira-ctl sched-status` exits after one probe, so `ring[16]` (`2,048 B`) and `KIRA_SCX_HEALTH_FLAP_STORM` (`>= 3` transitions in 60s) can never trigger in `kira-ctl`.
  3. **First-probe false flap increment:** Starting with `last_enable_seq == 0` counts an already-running `enable_seq == 1` scheduler as `flap_count = 1`.
  4. **Low near-term utility on `6.12.105+`:** `root/events` is Linux 6.15+ only, and KiraOS ships no `scx_lavd` loader. Also `scx_parse_events_615` uses `sscanf` over a small `1024 B` buffer.
- **Mandatory Pre-Code Trims (Salvage Path):**
  1. Compute `root/events` **deltas** between consecutive snapshots (resetting baseline whenever `enable_seq` changes), and initialize `last_enable_seq` on the first probe without incrementing `flap_count`.
  2. Salvage a `~90 LOC` stateless `kira-ctl sched-status --json` probe now, and defer the `2,080 B` stateful flap-storm ring until `kira-init` supervises an actual `scx_lavd` workload on Linux 6.15+.

---

### `Q2` — `Kira-ColorTimingSync` (Score: **69 / 100** — `DEFER / SALVAGE`)
- **Strengths:**
  - Clever zero-`timerfd` vblank-latch design for `wp-commit-timing-v1` (directly addresses Wave 21 Critic C2's FD-pressure objection).
  - Clean 64 B cache-line struct (`kira_q2_surface_t`), exact `kira_tonemap_config_t` field alignment (`include/kira_hdr_tonemap.h:63`), zero heap, `2,112 B` BSS.
- **Flaws:**
  1. **4-protocol kitchen-sink bundling with zero wire plumbing:** Bundles `wp-color-management-v1`, `wp-color-representation-v1`, `wp-commit-timing-v1`, and PipeWire 1.6 `RELEASE` into a standalone table, yet `src/kira_compositor.c` has no live Wayland surface presentation loop dispatching these requests—turning it into selftest-only scaffolding inside the **heaviest binary (`967,896 B`)**.
  2. **Partial duplication with Study 43 (`Y5`) & Wave 21 (`L2`):** `wp_color_management_v1` was already studied in `Y5`, and `wp_commit_timing_v1` was explicitly deferred in `include/kira_wl_fifo_lock.h:15`.
  3. **Broken `commit_timer_exists` protocol enforcement:** `kira_q2_set_commit_time(ctx, surface_id, not_before_ns)` lacks a timer object ID/binding flag separate from `TIMER_ARMED`, so it cannot distinguish duplicate `get_timer` binding (`commit_timer_exists` protocol error) from updating `set_timestamp` on an existing timer.
  4. **No `.c` implementation sketch provided** (unlike `Q1`/`Q7`), and Q1 prose (line 51) self-corrects its latch inequality mid-sentence.
- **Mandatory Pre-Code Trims (Salvage Path):**
  1. Unbundle PipeWire `sync_timeline` `RELEASE` into `kira_pipewire.c` (where PipeWire lives) instead of cramming it into a Wayland surface struct.
  2. Defer full 4-protocol state table until `kira-compositor` has live `wl_surface` wire dispatch; salvage only the `~60 LOC` `not_before_ns <= next_vblank_ns` vblank-latch helper + `kira_q2_derive_tonemap_cfg()` bridge when HDR Wayland surfaces are wired.

---

### `Q3` — `Kira-ExecCache` (Score: **54 / 100** — `REJECT`)
- **Strengths:**
  - Clean C11 struct packing (`56 B` / `96 B` / `64 B` / `7,232 B`), zero compiler warnings, solid Linux 6.x `statx(STATX_MNT_ID_UNIQUE)` + `FS_IOC_GETVERSION` + `FS_IOC_MEASURE_VERITY` + fail-closed `ST_RDONLY` + `uid == 0` mute-path concepts.
- **Fatal Flaws:**
  1. **0% hit rate in `kira-run` (disqualifying architectural mismatch):** Verified directly in `src/kira_run.c` (`line 2330` `fexecve()`, `line 5792` `main()`): `kira-run` is a **transient one-shot launcher**, NOT a persistent daemon! A `7,232 B` (`7.06 KiB`) static BSS 4-way set-associative verdict cache inside `kira-run` starts empty on every launch and is wiped milliseconds later when `fexecve()` replaces the process image. Likewise, `kira_exec_cache_invalidate()` (`policy_epoch++`) has no persistent consumer.
  2. **Heavy BSS footprint for zero runtime gain:** Consumes `7,232 B` (`88.3%` of the `8 KiB` BSS cap) plus `~3.2 KiB` `.text` in `kira-run` for a cache that can only hit inside `--selftest`.
  3. **Duplication with existing codebase:** `src/kira_run.c` already implements `O_NOFOLLOW` + `fexecve()` (lines 2325, 2368, 2659) to eliminate path-swap TOCTOU, and `src/kira_fs_atomic.c` (`N71` `Kira-ObjPin`, Study 70) already implements 96 B `(dev, ino, mnt_id, gen, sha256)` fd-bound file identity pinning.
  4. **Mute-path string/fd decoupling & truncation:** `KIRA_EXEC_MUTE_PATH_MAX = 56U` truncates realistic `/var/lib/kira/...` or `/usr/libexec/...` paths, and passing a separate `abs_path` string alongside `id` risks path-vs-fd mismatch unless strictly paired with `openat2(RESOLVE_NO_SYMLINKS)` in the same helper.
- **Verdict Rationale:** **REJECT** for `kira-run`. Pre-exec verdict caching only makes architectural sense inside a **persistent** kernel policy engine (Linux `IPE` + `fs-verity`) or a persistent broker daemon—never as a `7.06 KiB` BSS table in a one-shot `fexecve()` binary.

---

## 4. Wave 31 ELF-Budget Impact Summary

- **Recommended `BUILD_NOW` (`Q4` + `Q7`):** `~2.4 KiB` (`kira-run`) + `~1.8 KiB` (`kira-compositor`) = **`~4.2 KiB`** (`3.4%` of `123,128 B` headroom -> **`~118.8 KiB` remaining**).
- **If `BUILD_NEXT` (`Q8` + `Q6` + `Q5`, post-trim) are also scheduled:** `+~6.7 KiB` -> **`~10.9 KiB` total** (`8.9%` of headroom -> **`~112.2 KiB` remaining**), strictly 6 binaries, zero 7th daemon, zero link bombs.

---

# KiraOS v0.1.0-alpha — Research Wave 28 (Cycle 11): Peer-Reward Critic B Report

**Auditor:** Peer-Reward Critic B (Clean-Room, Linux 6.13–6.19 Feasibility & Anti-Over-Engineering Auditor)  
**Date:** 2026-12-10  
**Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Verified Baseline:** 6 pure-C11 ELF binaries = `4,071,176 B` (`3.883 MiB`) / `4,194,304 B` (`4.000 MiB`) → `123,128 B` (`120.2 KiB`) remaining headroom; strictly zero 7th daemon; strictly `v0.1.0-alpha`.

---

## 1. Executive Summary & Scoring Matrix

| ID | Proposal | Target Binary | Est. `.text` / BSS / Heap | Clean-Room | Linux 6.13–6.19 Feasibility | Impact | Anti-Over-Eng | Score | Verdict |
|---|---|---|---|---:|---:|---:|---:|---:|---|
| **Q7** | `Kira-GlassGuard` (Post-Blur WCAG 2.2 AA/AAA Glass Legibility Guard) | `kira-compositor` | ~1.8 KiB / 1,024 B / 0 B | 25/25 | 24/25 | 23/25 | 21/25 | **93** | **BUILD_NOW** |
| **Q6** | `Kira-SeccompAudit` (`AUDIT_SECCOMP` + `SIGSYS` Quarantine Breaker) | `kira-init` | ~2.4 KiB / 5,184 B / 0 B | 25/25 | 21/25 | 22/25 | 21/25 | **89** | **BUILD_NOW** |
| **Q4** | `KiraLockdownWeb` (JIT-Less PWA + Inherited `PR_SET_MDWE`) | `kira-run` | ~2.4 KiB / 2,188 B / 0 B | 25/25 | 19/25 | 23/25 | 20/25 | **87** | **BUILD_NOW** |
| **Q8** | `Kira-AIQuota` (Thermal-Coupled Per-Client Token Quota & Provenance) | `kira-ai` | ~2.1 KiB / 1,568 B / 0 B | 25/25 | 20/25 | 21/25 | 20/25 | **86** | **BUILD_NOW** |
| **Q1** | `Kira-SCXWatch` (`sched_ext` / `scx_lavd` 6.15+ Health Sentinel) | `kira-ctl` (+ `kira-init`) | ~3.0 KiB / 2,080 B / 0 B | 25/25 | 20/25 | 19/25 | 20/25 | **84** | **BUILD_NEXT** |
| **Q5** | `Kira-BinderFreezeGuard` (Two-Phase `BINDER_FREEZE` + `cgroup.freeze`) | `kira-run` | ~2.2 KiB / 1,064 B / 0 B | 25/25 | 19/25 | 16/25 | 19/25 | **79** | **BUILD_NEXT** |
| **Q2** | `Kira-ColorTimingSync` (Color Mgmt + Repr + Commit Timing + PW 1.6) | `kira-compositor` | ~2.4 KiB / 2,112 B / 0 B | 25/25 | 15/25 | 13/25 | 13/25 | **66** | **DEFER / SALVAGE** |
| **Q3** | `Kira-ExecCache` (In-Process BSS Pre-Exec Verdict Cache + Mute-Paths) | `kira-run` | ~3.2 KiB / 7,232 B / 0 B | 25/25 | 9/25 | 6/25 | 8/25 | **48** | **REJECT** |

**Headroom Impact of `BUILD_NOW` Quartet (`Q7 + Q6 + Q4 + Q8`):** `~8.7 KiB` stripped `.text`/`.rodata` (`7.1%` of the `123,128 B` remaining headroom), `9,964 B` combined static BSS across 4 separate binaries, `0 B` heap, strictly 6 binaries, zero 7th daemon.

---

## 2. Independent Codebase & Linux 6.13–6.19 Audit per Proposal

### Q7 — `Kira-GlassGuard` (Score: **93 / 100** — **BUILD_NOW**)
- **Clean-Room Purity (25/25):** 100% original freestanding C11 (`-mno-sse -mno-mmx`, zero libc, zero `-lm`, zero FPU). Implements standard IEC 61966-2-1 / WCAG 2.2 relative luminance via a 512 B `.rodata` `uint16_t[256]` LUT.
- **Linux 6.13–6.19 & Codebase Feasibility (24/25):** Directly verified against `src/kira_compositor.c` (lines 291, 446, 569) and `src/kira_sdf_gfx.c` (lines 259, 567–572). `ksdf_fill_rrect_glass()` already runs `ksdf_blur_rect()` in-place on `ksdf_surface_t` before `ksdf_fill_rrect_aa()` and `ksdf_draw_rrect_border_aa()`. Zero syscalls, zero privilege requirements, zero PID-1 interaction, O(32) pixel reads (`< 0.5 µs`) + 8-step integer binary search.
- **User/Developer Impact (23/25):** Immediately fixes a real, visible legibility defect in `kira-compositor`'s live glassmorphic chrome (replacing gamma-distorted global wallpaper averages in `kira_mica_sample_oneshot` with local worst-case linearized WCAG 2.2 AA/AAA enforcement).
- **Anti-Over-Engineering (21/25):** Lean 64 B cache-line struct, `1,024 B` BSS, `~1.8 KiB` binary delta.
- **Required Surgical Trims Before Merge:**
  1. **Fix `uint16_t frame_seq` wrap bug:** Line 259 checks `if (g->frame_seq > 0U)`. A `uint16_t` wraps to `0` every 65,536 frames (~7.5 min at 144 Hz, ~18 min at 60 Hz), momentarily disabling the slew limiter. Replace with a `KIRA_GG_FLAG_PRIMED` bit (or widen `frame_seq` to `uint32_t` using one of `reserved[2]`).
  2. **Add stride bounds guard:** Enforce `if (fb_stride < fb_w) return -1;` in `kira_glass_guard_solve()` to prevent OOB reads on malformed callers, and verify `fb_stride` is in pixels (matching `ksdf_surface_t`).
  3. **Fix header path convention:** Place at `include/kira_glass_guard.h` (matching all Wave 28–30 headers) instead of `include/novaos/kira_glass_guard.h`.
  4. **Cap `blur_radius + blur_boost`:** Clamp effective blur radius (e.g. `<= 24U`) at the call site and document that `blur_boost` applies on the subsequent frame (avoiding double-blur).

---

### Q6 — `Kira-SeccompAudit` (Score: **89 / 100** — **BUILD_NOW**)
- **Clean-Room Purity (25/25):** 100% clean-room C11. Parses standard Linux kernel `AUDIT_SECCOMP` (`type=1326`) kmsg lines and `SIGSYS` reap statuses without copying `minijail` or `auditd`.
- **Linux 6.13–6.19 & Codebase Feasibility (21/25):** Verified `src/kira_run.c` already installs filters with `SECCOMP_FILTER_FLAG_LOG` (lines 1723, 1791), and `src/kira_init.c` is PID 1 (already holds privilege to read `/dev/kmsg` with `O_RDONLY | O_NONBLOCK | O_CLOEXEC`). When no `auditd` claims `audit_pid` (KiraOS's exact 6-binary architecture), Linux's `kernel/audit.c` genuinely falls back to emitting `audit: type=1326 ...` to `/dev/kmsg`. Capping drain to 16 records per `epoll` tick prevents PID-1 starvation. Even if a kernel boots with `audit=0`, the `SIGSYS` reap path works unconditionally.
- **User/Developer Impact (22/25):** High. Closes a genuine security/ops blind spot where `SECCOMP_FILTER_FLAG_LOG` records went nowhere and `SIGSYS`-killed services could crash-loop indefinitely without quarantine.
- **Anti-Over-Engineering (21/25):** Avoids `NETLINK_AUDIT` singleton conflicts and reuses `kira_seccomp_syscall_name_x86_64()`.
- **Required Surgical Trims Before Merge:**
  1. **Handle `/dev/kmsg` `-EPIPE` ring-wrap & record framing:** Linux `/dev/kmsg` returns `-EPIPE` when the kernel printk ring overwrites unread records; PID 1 must retry `read()` on `-EPIPE` (not close the fd) and skip the `<prio>,<seq>,<ts_usec>,<flags>;` prefix cleanly before scanning for `type=1326`.
  2. **Do not drop the breaker-tripping event during dedup:** In `kira_seccomp_audit_record()`, if violation #5 within 100 ms trips `b->quarantined = 1`, force ring insertion (bypassing 100 ms dedup) so the `KIRA_SAUDIT_F_BREAKER_TRIPPED` event is never lost.
  3. **Align `kira-init` reaper & timestamp guards:** `src/kira_init.c` uses `kira_waitpid_eintr(-1, &st, WNOHANG)` (not `waitid()`). Initialize `b->window_start_ns = ev->ts_mono_ns` on first violation and guard `ev->ts_mono_ns >= b->window_start_ns` against unsigned underflow. Optionally shrink ring from 64 to 32 slots (`2,048 B` saved BSS) if desired.

---

### Q4 — `KiraLockdownWeb` (Score: **87 / 100** — **BUILD_NOW**)
- **Clean-Room Purity (25/25):** 100% clean-room C11. Uses Chromium CLI switches and Linux 6.3+ `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)`.
- **Linux 6.13–6.19 & Codebase Feasibility (19/25):** `PR_SET_MDWE` without `PR_MDWE_NO_INHERIT` is 100% unprivileged on Linux 6.3+ and cleanly inherits into Chromium's zygote/renderers. Reuses `parse_validated_url()` and `argv_push()` in `src/kira_pwa.c`. **However, three real Linux/Chromium traps were caught:**
  1. **Flag vaporware (`--disable-remote-fonts`):** Upstream Chromium does **not** honor a `--disable-remote-fonts` CLI switch (it is silently ignored). Remove this fake flag or replace it with a verified Chromium policy/switch.
  2. **Mesa / GPU process JIT crash under `PR_SET_MDWE`:** Even with `--disable-3d-apis --disable-software-rasterizer`, Chromium's GPU process still initializes Mesa/GL/Vulkan for 2D compositing (and `llvmpipe`/shader JITs or `libffi` trampolines can allocate anonymous `PROT_EXEC` and crash with `EACCES` under `PR_SET_MDWE`). Require `--disable-gpu` inside `KIRA_LD_MDWE_PREREQ_MASK` (or gate `PR_SET_MDWE` strictly behind `--disable-gpu` + `--js-flags=--jitless,--no-expose-wasm`).
  3. **Zero `argv` headroom + one-shot config wiring:** Verified `src/kira_pwa.c:1344-1395` emits up to 10 args; `10 + 5 = 15` hits `KIRA_PWA_ARGV_MAX = 16U` (15 args + `NULL`) with **zero spare slots**. Bump `KIRA_PWA_ARGV_MAX` to `24U` (64 B stack, 0 B BSS) and wire CLI `--lockdown` / `--lockdown-exclude=<origin>` in `src/kira_run.c` so the exclusion table is actually usable across one-shot `kira-run` invocations.
- **User/Developer Impact (23/25):** High. Shrinks KiraOS's largest real-world attack surface (V8 JIT/Wasm/WebGL/WebRTC in Chromium PWAs) while saving 40–120 MiB RAM/renderer on 4–8 GiB laptops.
- **Anti-Over-Engineering (20/25):** Very compact (`~185 LOC`, `2,188 B` BSS, `0 B` heap).

---

### Q8 — `Kira-AIQuota` (Score: **86 / 100** — **BUILD_NOW**)
- **Clean-Room Purity (25/25):** 100% clean-room C11. Synthesizes schema ceilings, foreground-first throttling, `BUSY` backoff, and zero-retention provenance flags cleanly.
- **Linux 6.13–6.19 & Codebase Feasibility (20/25):** Verified `src/kira_ai.c` is a real resident UDS daemon extracting `SO_PEERCRED` (`cred.pid`, `cred.uid` at line 3423) and already includes `kira_thermal_router.h` (line 41). Zero root, zero FPU, `1,568 B` BSS, `0 B` heap. **Three real bugs/gaps must be trimmed:**
  1. **Sub-second integer token-bucket starvation bug:** At `64 tps`, if a client polls every `10 ms`, `(10e6 * 64) / 1e9 == 0` tokens. If `slot->last_refill_ns` is unconditionally overwritten with `now_ns`, fractional tokens are discarded forever and the bucket never refills under steady traffic! Fix by either advancing `last_refill_ns += (added * 1000000000ULL) / effective_tps` only when `added > 0`, or tracking balance in milli-tokens (`tokens_milli`).
  2. **`focused_pid == 0` self-DoS trap:** Verified `focused_pid` currently exists only in `src/kira_clipboard_mime.c`, NOT yet in `src/kira_ai.c`. Under Q8's rule `is_fg = (focused_pid != 0 && client_pid == focused_pid)`, whenever compositor focus isn't wired (or CLI `kira-ctl` calls `kira-ai` on battery/`FAIR`), **every** client is denied with `DENY_BACKGROUND`! Fix: when `focused_pid == 0U`, treat focus as unknown (do not trigger `DENY_BACKGROUND`, and leave `KIRA_PROV_FOREGROUND_VERIFIED` clear).
  3. **Slot-churn DoS on `DENY_BACKGROUND`:** Step 5 applies backoff to a client's slot *before* Step 6 looks up the slot, and allocating slots for rejected background callers lets 33 spammers evict legitimate clients. Return a stateless `retry_after_ms` on `DENY_BACKGROUND` without allocating/evicting a slot (and reconcile `DENY_SCHEMA_OVERCAP` vs `DENY_SCHEMA_CAP` enum naming).
- **User/Developer Impact (21/25):** High. Prevents noisy-neighbor thermal/token starvation in the live `kira-ai` daemon.
- **Anti-Over-Engineering (20/25):** Clean 48 B slots, `1,568 B` BSS, `~2.1 KiB` `.text`.

---

### Q1 — `Kira-SCXWatch` (Score: **84 / 100** — **BUILD_NEXT**)
- **Clean-Room Purity (25/25):** 100% clean-room C11 reading standard Linux sysfs ABI via `SYS_openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`).
- **Linux 6.13–6.19 & Codebase Feasibility (20/25):** `/sys/kernel/sched_ext/{state,enable_seq,root/ops}` (6.12+) and `root/events` (6.15+) are real world-readable (`0444`) sysfs endpoints—**unprivileged `kira-ctl` works without root** and never blocks PID 1. **Three concrete logic bugs found in the draft code:**
  1. **Cumulative vs. delta `root/events` bug (line 314):** `SCX_EV_SELECT_CPU_FALLBACK` and `SCX_EV_DISPATCH_LOCAL_DSQ_OFFLINE` are cumulative since scheduler enable. Comparing raw totals `>= 64` permanently traps `health` in `DEGRADED_EV` after a few hours of normal desktop uptime. Must compare **per-interval delta** within the same `enable_seq`.
  2. **Sticky `FLAP_STORM` bug (line 311):** `w->flap_count` is never cleared when `out->mono_ns - w->flap_window_start_ns > KIRA_SCX_FLAP_WINDOW_NS` if `enable_seq` stops changing—so `FLAP_STORM` latches permanently forever! Must expire `flap_count` when the 60 s window elapses.
  3. **`root/events` buffer truncation (line 269):** `char buf[1024]` is too small for Linux 6.15+ `root/events` (25+ lines can exceed 1 KiB). Increase stack buffer to `4096 B` (0 B BSS impact).
- **User/Developer Impact (19/25):** Medium-High on Linux 6.15+ systems using `scx_lavd`; no-op (`EEVDF_OK`) on 6.12 hosts.
- **Anti-Over-Engineering (20/25):** Lean, though for one-shot `kira-ctl sched-status` the 16-slot BSS ring (`2,080 B`) is unnecessary unless `kira-init` also polls it. Land in `kira-ctl` first after fixing the 3 bugs.

---

### Q5 — `Kira-BinderFreezeGuard` (Score: **79 / 100** — **BUILD_NEXT**)
- **Clean-Room Purity (25/25):** 100% clean-room C11 with Linux UAPI-compatible 12 B ioctl structs (`BINDER_FREEZE`, `BINDER_GET_FROZEN_INFO`, `BINDER_ENABLE_ONEWAY_SPAM_DETECTION`).
- **Linux 6.13–6.19 & Codebase Feasibility (19/25):** The ioctl numbers (`_IOW('b', 14/15/16)`) and two-phase ordering (`BINDER_FREEZE(1)` → `cgroup.freeze=1`, with rollback on failure; `cgroup.freeze=0` → `BINDER_FREEZE(0)`) are 100% real Linux 6.x kernel mechanics. **Two feasibility caveats:**
  1. **No resident Waydroid tick loop in `kira-run` today:** Verified `src/kira_waydroid.c` currently ships stateless planning/probing helpers (`kira_wd_plan_zero_idle_teardown`, `kira_wd_probe_binderfs`), NOT a persistent Waydroid session tick loop. Until a resident supervisor loop holds `kira_bfg_table_t`, `cooldown_ms` and `async_burst_ticks >= 3` only exercise in selftests.
  2. **Privilege & namespace constraint:** Both `BINDER_FREEZE` (on Waydroid's `/dev/binderfs/binder`) and writing `cgroup.freeze` require root or delegated cgroup/binderfs ownership. Also guard `now_ms >= slot->last_transition_ms` against unsigned subtraction underflow in the cooldown check.
- **User/Developer Impact (16/25):** Medium (high once live Waydroid container supervision is active; selftest-only until then).
- **Anti-Over-Engineering (19/25):** Very compact (`1,064 B` BSS, `~2.2 KiB` `.text`), clean rollback semantics.

---

### Q2 — `Kira-ColorTimingSync` (Score: **66 / 100** — **DEFER / SALVAGE**)
- **Clean-Room Purity (25/25):** Clean-room C11 structs and state transitions.
- **Linux 6.13–6.19 & Codebase Feasibility (15/25):**
  1. **Premature / Vaporware Wiring:** Verified `src/kira_compositor.c` is currently a software SDF framebuffer renderer with DRM atomic selftests—it does **not** yet dispatch `wp-color-management-v1`, `wp-color-representation-v1`, or `wp-commit-timing-v1` Wayland wire opcodes, nor does it export DMA-BUFs to a PipeWire 1.6 `sync_timeline` consumer.
  2. **Direct-Scanout False Positive:** Setting `KIRA_Q2_FLAG_DIRECT_SCANOUT` merely when primaries/TF match ignores YCbCr `coeffs != IDENTITY` (needs DRM `COLOR_ENCODING`/`COLOR_RANGE` plane properties not yet in `kira_drm_atomic.c`) and ignores luminance mismatch (`max_lum_nits > output_max_nits` still requires tonemapping).
  3. **Incomplete FIFO Interleaving:** `wp-commit-timing-v1` requires blocking subsequent untimed commits on the same surface while a timed commit is deferred; Q2 states this in prose but has no hook into `kira_fifo_ring_t`.
- **User/Developer Impact (13/25):** Low in `v0.1.0-alpha` — would add another isolated selftest-only table with zero live compositor frames touching it.
- **Anti-Over-Engineering (13/25):** Bundles 4 orthogonal protocols (3 Wayland + 1 PipeWire) into one struct before any of the 4 has wire-protocol or DMA-BUF plumbing.
- **Salvage Plan:** Defer Q2; salvage only the ~50 LOC `kira_q2_derive_tonemap_cfg()` adapter once `kira-compositor` actually speaks `wp-color-management-v1` on the wire.

---

### Q3 — `Kira-ExecCache` (Score: **48 / 100** — **REJECT**)
- **Clean-Room Purity (25/25):** Clean-room C11 using Linux `openat2`, `statx`, `FS_IOC_GETVERSION`, `fstatvfs`, `FS_IOC_MEASURE_VERITY`, `execveat`.
- **FATAL Feasibility & Architectural Flaws (9/25):**
  1. **0% Cross-Launch Hit Rate (Fatal Architectural Mismatch):** Verified `src/kira_run.c` is a **short-lived one-shot launcher** that prepares a sandbox and replaces itself via `fexecve()` (line 2330). Placing a `7,232 B` in-process static BSS verdict cache inside `kira-run` means the cache starts empty on every invocation and is wiped the instant `execveat()` succeeds! Without a forbidden 7th daemon (or shared persistent state), the core premise ("cuts repeat-launch verification to `< 3 µs`") is **impossible**.
  2. **`RESOLVE_NO_SYMLINKS` Breaks Modern Linux Binaries:** Passing `RESOLVE_NO_SYMLINKS` to `openat2()` rejects any symlink along the entire path—breaking usr-merged `/bin/*`, `/usr/bin/python3`, `/etc/alternatives/*`, and Flatpak/Nix symlinks (note `kira_run.c` intentionally used `O_NOFOLLOW` on the leaf only).
  3. **`O_CLOEXEC` + `execveat(AT_EMPTY_PATH)` Breaks `#!` Scripts:** Opening `fd` with `O_CLOEXEC` and passing it to `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` fails with `ENOENT` on Linux for `#!` interpreter scripts (which is why `kira_run.c:2325` explicitly clears `FD_CLOEXEC` before `fexecve()`).
  4. **Undersized Mute Path:** `KIRA_EXEC_MUTE_PATH_MAX = 56` truncates standard multiarch paths (`/usr/lib/x86_64-linux-gnu/...`).
- **User/Developer Impact (6/25):** Effectively zero in `kira-run`'s actual execution model.
- **Anti-Over-Engineering (8/25):** Burns `7,232 B` BSS (largest in Wave 28) and `~3.2 KiB` `.text` on a 4-way set-associative cache that gets destroyed on `execveat()`. **Hard REJECT.**

---

# KiraOS v0.1.0-alpha — Research Wave 28 (Cycle 11): Q1 Linux Kernel 6.14–6.19 Frontier

**Author:** Cross-OS Researcher 1 (`Q1`)  
**Date:** 2026-12-10  
**Target Release:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries, `4,071,176 B / 4,194,304 B` -> `123,128 B` binary headroom, zero 7th daemon)  
**Scope:** 2025–2026 Linux Kernel 6.14–6.19 breakthroughs not covered in Cycles 8–10 (skipping MGLRU, PSI, MDWE, `PIDFD_INFO_EXIT`, and `futex_waitv`).

---

## 1. Live 2025–2026 Linux Kernel 6.14–6.19 Frontier Findings

### 1.1 `sched_ext` (`scx_lavd`), Core Event Counters & Energy-Model Scheduling (Linux 6.15–6.19)
- **Built-in Fallback Safety & Sysfs Control Surface:** Introduced in 6.12 (`CONFIG_SCHED_CLASS_EXT`), `sched_ext` inserts a BPF scheduler class between RT (`SCHED_FIFO`/`SCHED_RR`) and EEVDF (`&fair_sched_class`). If a BPF scheduler stalls or errors, the kernel queues `scx_ops_disable_workfn()`, immediately activates `scx_ops_bypass(true)` (hardcoded global FIFO for instant forward progress), and tears down tasks back to EEVDF; operators also have an unconditional `SysRq-S` emergency abort ([Linux Kernel Internals — sched_ext](https://kernel-internals.org/sched/sched-ext/), [Extensible Scheduler Class Docs](https://docs.kernel.org/scheduler/sched-ext.html)).
- **Linux 6.15 (May 2025) — Sysfs `events` Counters & Per-NUMA Idle Masks:** Linux 6.15 added `/sys/kernel/sched_ext/root/events` exposing kernel-maintained core event counters (`SCX_EV_SELECT_CPU_FALLBACK`, `SCX_EV_DISPATCH_LOCAL_DSQ_OFFLINE`, `SCX_EV_DISPATCH_KEEP_LAST`, `SCX_EV_ENQ_SKIP_EXITING`) and split the global idle cpumask into per-NUMA cpumasks with `scx_bpf_select_cpu_and()` allowed-CPU filtering ([Linux 6.15 — KernelNewbies](https://kernelnewbies.org/Linux_6.15), [LWN — sched_ext allowed CPUs](https://lwn.net/Articles/1016586/), [Extensible Scheduler Class Docs](https://docs.kernel.org/scheduler/sched-ext.html)).
- **Linux 6.16–6.17 (Mid–Late 2025) — Hardening & Cleanup:** Linux 6.16 fixed migration-disabled task handling in default idle selection and spurious unlocked `update_locked_rq()` writes ([ChangeLog-6.16](https://www.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.16)); Linux 6.17 dropped deprecated 6.15 kfuncs and added `dl_bw_dump.py` for `SCHED_DEADLINE` bandwidth accounting ([Linux 6.17 — KernelNewbies](https://kernelnewbies.org/Linux_6.17)).
- **Linux 6.19 (Feb 2026) — Energy Model–Aware Scheduling (EMAS) for `scx_lavd`:** Linux 6.19 landed `PM: EM` performance-domain netlink/debugfs plumbing and changed `scx_bpf_dsq_insert*()` to return `bool`, enabling `scx_lavd` (Latency-criticality Aware Virtual Deadline, deployed for desktop/gaming & Steam Deck microstutter elimination) to consume live energy-model topology ([Linux 6.19 Released — Igalia](https://www.igalia.com/2026/02/09/Linux-619-Released.html), [MocaccinoOS sched_ext rollout](https://www.mocaccino.org/blog/2026/11/08/new-sched-ext-support-optional-and-off-by-default/)).

### 1.2 `statmount(2)` / `listmount(2)` v2 + `openat2(2)` (Linux 6.14–6.19)
- **Idmapped Mount Inspection (Linux 6.15):** `statmount(2)` gained `STATMOUNT_MNT_UIDMAP` and `STATMOUNT_MNT_GIDMAP` (`smbuf.mnt_uidmap`, `smbuf.mnt_gidmap`, and `*_num` counts) to inspect UID/GID mappings on idmapped mounts without parsing `/proc/self/mountinfo`, alongside VFS mount notifications and detached-mount-on-detached-mount support ([statmount(2) man page](https://man7.org/linux/man-pages/man2/statmount.2.html), [Linux 6.15 — KernelNewbies](https://kernelnewbies.org/Linux_6.15)).
- **Cross-Namespace Enumeration:** Combined with `NS_MNT_GET_INFO` nsfs ioctls (6.12) and `LISTMOUNT_REVERSE`, privileged supervisors can enumerate unique 64-bit mount IDs (`LSMT_ROOT`) without 32-bit ID reuse races ([listmount(2) man page](https://man7.org/linux/man-pages/man2/listmount.2.html), [Christian Brauner — Listing all mounts](https://brauner.io/2024/12/16/list-all-mounts.html)).
- **`openat2(2)` Symlink-Free Confined Reads:** Using `openat2(dirfd, rel, {flags=O_RDONLY|O_CLOEXEC, resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS})` prevents TOCTOU/symlink escapes when reading sysfs trees like `/sys/kernel/sched_ext`.

### 1.3 `PR_SET_VMA_ANON_NAME` & Kernel Memory/Cgroup v2 Observability
- **Anonymous VMA Naming:** `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, start, len, (unsigned long)name)` (`PR_SET_VMA = 0x53564d41`, `PR_SET_VMA_ANON_NAME = 0`) labels private (`[anon:<name>]`, since 5.17) and shared (`[anon_shmem:<name>]`, since 6.2+) anonymous `mmap()` arenas in `/proc/<pid>/maps` and `/proc/<pid>/smaps`, allowing zero-overhead residency auditing by arena name ([Android Page Advice Docs](https://developer.android.com/topic/performance/memory/guide/page-advice), [Linux 5.17 — KernelNewbies](https://kernelnewbies.org/Linux_5.17), [LWN — anonymous shared memory naming](https://lwn.net/Articles/913935/)).
- **Linux 6.19 `mm/page_owner`:** Added `show_handles` and `show_stacks_handles` debugfs endpoints for page-granularity residency attribution ([Linux 6.19 Released — Igalia](https://www.igalia.com/2026/02/09/Linux-619-Released.html)).

---

## 2. Existing KiraOS Codebase Deduplication Audit

Inspected files in `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` to guarantee zero duplication:

| Existing File | Already Implemented | Gap / Non-Overlap with `Q1` |
|---|---|---|
| `src/kira_sched_edf.c` (564 LOC) | Fixed 32-task userspace `SCHED_DEADLINE` EDF admission controller (`kira_edf_scheduler_t`, Liu–Layland ppm utilization, slack tracking). | Zero kernel `sched_ext` (`scx_lavd` / `/sys/kernel/sched_ext`) observability, fallback detection, or event-counter telemetry. |
| `src/kira_kabi612.c` (1221 LOC) & `include/kira_kabi612.h` | Linux 6.12–6.14 security/process KABI: `SYS_mseal`, `PIDFD_GET_INFO`/`PIDFD_INFO_EXIT`, `SYS_memfd_secret`, `CET shstk`, `MADV_GUARD_INSTALL`, `PR_SET_MDWE`, `io_uring` seccomp BPF filter, ARM64 MTE. | Zero `sched_ext` state/events probing, zero `statmount`, zero `PR_SET_VMA_ANON_NAME`. |
| `src/kira_ctl_main.c` (5858 LOC) | Live CLI (`status`, `security-audit`, `hardware-telemetry`, `power-policy`, `doctor`, `serve-http`, etc.); reads sysctls via plain `fopen()`. | No `sched-status` subcommand; cannot report whether `scx_lavd` is active, degraded, or silently ejected back to EEVDF. |
| `src/kira_run.c`, `src/kira_portal_fd.c`, `src/kira_compat_capsule.c` | `kira_run.c` already calls `SYS_listmount` (Wave 21 BlastDoor mount audit); `kira_portal_fd.c` & `kira_compat_capsule.c` already wrap `SYS_openat2`. | `listmount` and `openat2` are already covered for sandboxed app launch; `sched_ext` sysfs health is **100% absent** across the entire repo (`grep` returned 0 matches). |

---

## 3. Deep Self-Q&A (Tough Engineering Trade-Offs)

### Q1.1: Why build a `sched_ext` safety/observability sentinel in `kira-ctl` / `kira-init` instead of embedding a `libbpf` `scx_lavd` loader inside KiraOS's 6 binaries?
**Answer:** Embedding `libbpf` + BTF relocation + ELF BPF bytecode inside `kira-init` or `kira-ctl` would violate KiraOS's `123,128 B` binary headroom budget (a static `libbpf` + `scx_lavd` payload exceeds `400+ KiB`), introduce external library/verifier coupling, and violate separation of concerns. `sched_ext` schedulers (`scx_lavd`, `scx_bpfland`) are hot-swappable policy payloads managed externally or by host tooling; what the **OS supervisor (`kira-init`) and control plane (`kira-ctl`)** actually lack is a tiny, zero-dependency pure-C11 sentinel that verifies scheduler health, detects silent fallback to EEVDF, and surfaces Linux 6.15+ `root/events` anomalies without spawning a 7th daemon.

### Q1.2: How can KiraOS reliably distinguish an intentional EEVDF system from a silent `scx_lavd` crash/watchdog ejection or a reload flap-storm—without scraping `dmesg`?
**Answer:** Combine three kernel-guaranteed monotonic/atomic sysfs signals under `/sys/kernel/sched_ext/`:
1. **`enable_seq == 0 && state == "disabled"`** -> `KIRA_SCX_HEALTH_EEVDF_OK` (no BPF scheduler was ever loaded since boot; pure EEVDF is intentional).
2. **`enable_seq > 0 && state == "disabled"`** -> `KIRA_SCX_HEALTH_FALLBACK_ALERT` (a BPF scheduler *was* loaded earlier in this boot, and is now gone—indicating a watchdog timeout, BPF error ejection via `scx_ops_bypass()`, `SysRq-S`, or daemon crash).
3. **`enable_seq` increments $\ge 3$ times within a 60-second monotonic window** -> `KIRA_SCX_HEALTH_FLAP_STORM` (crash-looping scheduler supervisor causing repeated bypass stalls).
4. **`state == "enabled"` with rising 6.15+ `root/events`** (`SCX_EV_SELECT_CPU_FALLBACK` or `SCX_EV_DISPATCH_LOCAL_DSQ_OFFLINE` delta above threshold) -> `KIRA_SCX_HEALTH_DEGRADED_EV` (early warning of CPU-affinity or hotplug misbehavior before a full watchdog stall).

### Q1.3: Why use `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` on `/sys/kernel/sched_ext` instead of `fopen()`, and how does it handle older kernels (like the current `6.12.105+` host)?
**Answer:** `kira-ctl` and `kira-init` run with elevated privileges or inspect operator-supplied test roots (`--sys-scx <dir>` for selftests). Opening the base directory once with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and resolving relative leaves (`state`, `enable_seq`, `root/ops`, `root/events`) via `SYS_openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`) eliminates symlink-swap TOCTOU attacks and guarantees we never escape the sysfs subtree. On kernels without `CONFIG_SCHED_CLASS_EXT` (`ENOENT` on `/sys/kernel/sched_ext`), `Kira-SCXWatch` returns `KIRA_SCX_STATE_UNSUPPORTED` + `KIRA_SCX_HEALTH_EEVDF_OK` cleanly; on Linux 6.12–6.14 where `root/events` does not yet exist (`ENOENT` on `root/events` only), it keeps `KIRA_SCX_F_EVENTS_615` clear and still reports `state`, `enable_seq`, and `root/ops` accurately. If `SYS_openat2` returns `ENOSYS`, it falls back to `openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` after verifying no `..` components.

### Q1.4: Why choose `Kira-SCXWatch` as Pattern `Q1` over `statmount(2)` v2 (`STATMOUNT_MNT_UIDMAP`) or `PR_SET_VMA_ANON_NAME`?
**Answer:**
- `listmount(2)` and `openat2(2)` already exist in `kira_run.c`, `kira_portal_fd.c`, and `kira_compat_capsule.c`; adding `STATMOUNT_MNT_UIDMAP` only benefits idmapped-container setups (`CAP_SYS_ADMIN`), which is secondary to desktop/gaming latency safety on KiraOS.
- `PR_SET_VMA_ANON_NAME` is a great 10-line micro-utility for tagging `mmap()` arenas (e.g., `kira-compositor` framebuffer / `kira-ai` GGUF scratch), but does not warrant a standalone subsystem by itself—it can be added later as a one-line helper in `kira_kabi612.c`.
- **`Kira-SCXWatch`** addresses a genuinely unaddressed Linux 6.15–6.19 desktop/gaming frontier (`sched_ext` + `scx_lavd` + 6.15 `root/events` + `openat2` confined reads), fits comfortably in `<= 210 LOC` and `2,080 B` BSS (`0 B` heap), and immediately upgrades both `kira-ctl` (`kira-ctl sched-status [--json]`) and `kira-init` health supervision.

---

## 4. Pattern `Q1` Design: `Kira-SCXWatch` (Clean-Room Pure-C11)

### 4.1 Placement & Resource Budget
- **Target Binaries:** `kira-ctl` (new subcommand `kira-ctl sched-status [--sys-scx <dir>] [--json]`) and optional hook in `kira-init` periodic health loop. **Zero 7th daemon.**
- **Files (for future implementation wave):** `include/kira_scx_watch.h` (~55 LOC) + `src/kira_scx_watch.c` (~175 LOC) = **~230 LOC total** (`<= 240 LOC` cap).
- **Memory Budget:**
  - `sizeof(kira_scx_snapshot_t) == 128 B` (exact 2 cache lines, zero implicit padding).
  - `sizeof(kira_scx_watcher_t) == 2,080 B` (`~2.03 KiB` static BSS, well within `<= 8 KiB` cap).
  - **Heap allocations:** `0 B` (strictly stack + fixed static BSS ring).
  - **Estimated stripped binary delta:** `~2.6–3.4 KiB` (consumes `< 2.8%` of the `123,128 B` remaining headroom).

### 4.2 Exact C11 ABI & `_Static_assert` Header (`include/kira_scx_watch.h`)

```c
#ifndef KIRA_SCX_WATCH_H
#define KIRA_SCX_WATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_SCX_DEFAULT_SYSFS_ROOT "/sys/kernel/sched_ext"
#define KIRA_SCX_RING_SLOTS         16U
#define KIRA_SCX_FLAP_WINDOW_NS     (60ULL * 1000000000ULL)
#define KIRA_SCX_FLAP_THRESHOLD     3U
#define KIRA_SCX_FALLBACK_EV_WARN   64ULL

#define KIRA_SCX_F_OPENAT2          (1U << 0) /* Used SYS_openat2 RESOLVE_BENEATH */
#define KIRA_SCX_F_EVENTS_615       (1U << 1) /* Linux 6.15+ root/events parsed */
#define KIRA_SCX_F_LAVD_OPS         (1U << 2) /* Active ops matches scx_lavd ("lavd") */

typedef enum {
    KIRA_SCX_STATE_UNSUPPORTED = 0,
    KIRA_SCX_STATE_DISABLED    = 1,
    KIRA_SCX_STATE_ENABLING    = 2,
    KIRA_SCX_STATE_ENABLED     = 3,
    KIRA_SCX_STATE_DISABLING   = 4,
    KIRA_SCX_STATE_UNKNOWN     = 5
} kira_scx_state_t;

typedef enum {
    KIRA_SCX_HEALTH_EEVDF_OK       = 0,
    KIRA_SCX_HEALTH_BPF_ACTIVE     = 1,
    KIRA_SCX_HEALTH_DEGRADED_EV    = 2,
    KIRA_SCX_HEALTH_FALLBACK_ALERT = 3,
    KIRA_SCX_HEALTH_FLAP_STORM     = 4
} kira_scx_health_t;

typedef struct {
    uint64_t mono_ns;                  /*  0.. 7  CLOCK_MONOTONIC timestamp */
    uint64_t enable_seq;               /*  8..15  /sys/kernel/sched_ext/enable_seq */
    uint64_t ev_select_cpu_fallback;   /* 16..23  SCX_EV_SELECT_CPU_FALLBACK (6.15+) */
    uint64_t ev_dispatch_dsq_offline;  /* 24..31  SCX_EV_DISPATCH_LOCAL_DSQ_OFFLINE (6.15+) */
    uint64_t ev_dispatch_keep_last;    /* 32..39  SCX_EV_DISPATCH_KEEP_LAST (6.15+) */
    uint64_t ev_enq_skip_exiting;      /* 40..47  SCX_EV_ENQ_SKIP_EXITING (6.15+) */
    uint32_t state;                    /* 48..51  kira_scx_state_t */
    uint32_t health;                   /* 52..55  kira_scx_health_t */
    uint32_t flags;                    /* 56..59  KIRA_SCX_F_* bitmask */
    uint32_t probe_errno;              /* 60..63  0 or errno on partial failure */
    char     ops_name[64];             /* 64..127 NUL-terminated root/ops */
} kira_scx_snapshot_t;

_Static_assert(sizeof(kira_scx_snapshot_t) == 128U,
               "kira_scx_snapshot_t must be exactly 128 bytes");

typedef struct {
    uint64_t last_enable_seq;          /*  0.. 7  */
    uint64_t flap_window_start_ns;     /*  8..15  */
    uint32_t flap_count;               /* 16..19  */
    uint32_t ring_head;                /* 20..23  */
    uint32_t ring_count;               /* 24..27  */
    uint32_t reserved;                 /* 28..31  */
    kira_scx_snapshot_t ring[KIRA_SCX_RING_SLOTS]; /* 32..2079 */
} kira_scx_watcher_t;

_Static_assert(sizeof(kira_scx_watcher_t) == 2080U,
               "kira_scx_watcher_t must be exactly 2080 bytes (~2.03 KiB BSS)");

void kira_scx_watcher_init(kira_scx_watcher_t *w);
int  kira_scx_probe(kira_scx_watcher_t *w, const char *sysfs_root,
                    uint64_t now_ns, kira_scx_snapshot_t *out);
int  kira_scx_format_json(const kira_scx_snapshot_t *s, char *buf, size_t cap);
int  kira_scx_watch_selftest(void);

#endif
```

### 4.3 Clean-Room Implementation Sketch (`src/kira_scx_watch.c`, ~170 LOC)

```c
#define _GNU_SOURCE
#include "kira_scx_watch.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_openat2
#if defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_openat2 437
#endif
#endif

static uint64_t scx_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int scx_open_confined(int dirfd, const char *rel, bool *used_openat2) {
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags   = O_RDONLY | O_CLOEXEC;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

    long fd = syscall(SYS_openat2, dirfd, rel, &how, sizeof(how));
    if (fd >= 0) {
        if (used_openat2) *used_openat2 = true;
        return (int)fd;
    }
    if (errno == ENOSYS) {
        if (strstr(rel, "..") != NULL) { errno = EPERM; return -1; }
        return openat(dirfd, rel, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    }
    return -1;
}

static ssize_t scx_read_leaf(int dirfd, const char *rel, char *buf, size_t cap,
                             bool *used_openat2) {
    if (!buf || cap < 2U) return -EINVAL;
    int fd = scx_open_confined(dirfd, rel, used_openat2);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1U);
    int saved = errno;
    close(fd);
    if (n < 0) return -saved;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    return n;
}

static uint32_t scx_parse_state(const char *s) {
    if (strcmp(s, "disabled")  == 0) return KIRA_SCX_STATE_DISABLED;
    if (strcmp(s, "enabling")  == 0) return KIRA_SCX_STATE_ENABLING;
    if (strcmp(s, "enabled")   == 0) return KIRA_SCX_STATE_ENABLED;
    if (strcmp(s, "disabling") == 0) return KIRA_SCX_STATE_DISABLING;
    return KIRA_SCX_STATE_UNKNOWN;
}

static void scx_parse_events_615(const char *txt, kira_scx_snapshot_t *snap) {
    const char *p = txt;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[128];
        if (len > 0 && len < sizeof(line)) {
            memcpy(line, p, len);
            line[len] = '\0';
            char key[64];
            unsigned long long val = 0ULL;
            if (sscanf(line, "%63s %llu", key, &val) == 2) {
                if (strcmp(key, "SCX_EV_SELECT_CPU_FALLBACK") == 0)
                    snap->ev_select_cpu_fallback = (uint64_t)val;
                else if (strcmp(key, "SCX_EV_DISPATCH_LOCAL_DSQ_OFFLINE") == 0)
                    snap->ev_dispatch_dsq_offline = (uint64_t)val;
                else if (strcmp(key, "SCX_EV_DISPATCH_KEEP_LAST") == 0)
                    snap->ev_dispatch_keep_last = (uint64_t)val;
                else if (strcmp(key, "SCX_EV_ENQ_SKIP_EXITING") == 0)
                    snap->ev_enq_skip_exiting = (uint64_t)val;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
}

void kira_scx_watcher_init(kira_scx_watcher_t *w) {
    if (w) memset(w, 0, sizeof(*w));
}

int kira_scx_probe(kira_scx_watcher_t *w, const char *sysfs_root,
                   uint64_t now_ns, kira_scx_snapshot_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->mono_ns = (now_ns != 0ULL) ? now_ns : scx_now_ns();

    const char *root = (sysfs_root && sysfs_root[0]) ? sysfs_root : KIRA_SCX_DEFAULT_SYSFS_ROOT;
    int dirfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        out->state       = KIRA_SCX_STATE_UNSUPPORTED;
        out->health      = KIRA_SCX_HEALTH_EEVDF_OK;
        out->probe_errno = (uint32_t)errno;
        return 0; /* Graceful: CONFIG_SCHED_CLASS_EXT absent */
    }

    bool used_o2 = false;
    char buf[1024];

    if (scx_read_leaf(dirfd, "state", buf, 64U, &used_o2) > 0) {
        out->state = scx_parse_state(buf);
    } else {
        out->state = KIRA_SCX_STATE_UNKNOWN;
    }

    if (scx_read_leaf(dirfd, "enable_seq", buf, 64U, &used_o2) > 0) {
        char *endp = NULL;
        errno = 0;
        unsigned long long seq = strtoull(buf, &endp, 10);
        if (errno == 0 && endp != buf) out->enable_seq = (uint64_t)seq;
    }

    if (scx_read_leaf(dirfd, "root/ops", buf, sizeof(out->ops_name), &used_o2) > 0) {
        snprintf(out->ops_name, sizeof(out->ops_name), "%s", buf);
        if (strstr(out->ops_name, "lavd") != NULL) out->flags |= KIRA_SCX_F_LAVD_OPS;
    }

    if (scx_read_leaf(dirfd, "root/events", buf, sizeof(buf), &used_o2) >= 0) {
        out->flags |= KIRA_SCX_F_EVENTS_615;
        scx_parse_events_615(buf, out);
    }

    if (used_o2) out->flags |= KIRA_SCX_F_OPENAT2;
    close(dirfd);

    /* Classify health + flap-storm detection */
    if (w) {
        if (out->enable_seq > w->last_enable_seq) {
            if (w->flap_window_start_ns == 0ULL ||
                out->mono_ns - w->flap_window_start_ns > KIRA_SCX_FLAP_WINDOW_NS) {
                w->flap_window_start_ns = out->mono_ns;
                w->flap_count = 1U;
            } else {
                w->flap_count++;
            }
            w->last_enable_seq = out->enable_seq;
        }
    }

    if (w && w->flap_count >= KIRA_SCX_FLAP_THRESHOLD) {
        out->health = KIRA_SCX_HEALTH_FLAP_STORM;
    } else if (out->state == KIRA_SCX_STATE_ENABLED) {
        uint64_t anom = out->ev_select_cpu_fallback + out->ev_dispatch_dsq_offline;
        out->health = (anom >= KIRA_SCX_FALLBACK_EV_WARN)
                          ? KIRA_SCX_HEALTH_DEGRADED_EV
                          : KIRA_SCX_HEALTH_BPF_ACTIVE;
    } else if (out->state == KIRA_SCX_STATE_DISABLED && out->enable_seq > 0ULL) {
        out->health = KIRA_SCX_HEALTH_FALLBACK_ALERT;
    } else {
        out->health = KIRA_SCX_HEALTH_EEVDF_OK;
    }

    if (w) {
        w->ring[w->ring_head] = *out;
        w->ring_head = (w->ring_head + 1U) % KIRA_SCX_RING_SLOTS;
        if (w->ring_count < KIRA_SCX_RING_SLOTS) w->ring_count++;
    }
    return 0;
}
```

### 4.4 Verification & Selftest Plan
1. **Live Host Probe (`6.12.105+`):** Running `kira-ctl sched-status --json` must succeed with exit code `0`, reporting `state: "unsupported"` or `"disabled"`, `health: "eevdf_ok"`, and `0 B` heap allocations.
2. **Deterministic Synthetic Sysfs Unit Tests (`kira_scx_watch_selftest()`):** Using a temporary directory under `/tmp` with synthetic `state`, `enable_seq`, `root/ops`, and `root/events` files:
   - Case A: `state="enabled"`, `enable_seq="1"`, `root/ops="lavd"`, zero anomalies -> `KIRA_SCX_HEALTH_BPF_ACTIVE` + `KIRA_SCX_F_LAVD_OPS | KIRA_SCX_F_EVENTS_615`.
   - Case B: `SCX_EV_SELECT_CPU_FALLBACK 96` -> `KIRA_SCX_HEALTH_DEGRADED_EV`.
   - Case C: `state="disabled"`, `enable_seq="1"` -> `KIRA_SCX_HEALTH_FALLBACK_ALERT`.
   - Case D: `enable_seq` transitions `1 -> 2 -> 3` within 10s -> `KIRA_SCX_HEALTH_FLAP_STORM`.
   - Case E: Symlink planted at `root/ops -> /etc/passwd` -> rejected by `RESOLVE_NO_SYMLINKS` (`ELOOP`), `ops_name` remains empty.

---

## 5. Recommendation & Readiness Score

- **Pattern ID:** `Q1` — **`Kira-SCXWatch`**
- **Target Integration:** `kira-ctl` (`sched-status [--json]`) + `kira-init` supervisor health loop
- **Verdict:** **BUILD_NOW (Wave 31 candidate)** — Zero duplication with `kira_sched_edf.c` or `kira_kabi612.c`, `~230 LOC`, `2,080 B` BSS, `0 B` heap, zero 7th daemon, real Linux 6.15–6.19 `sched_ext` + `openat2` ABI with graceful `6.12` fallback.

---

# Research Wave 28 (Cycle 11) — Draft Q5: Android 16/17 ART, Binder Freeze & Mainline/AVF Frontier

**Researcher:** Cross-OS Researcher 5 (`Q5`)  
**Date:** 2026-12-10  
**Target Binary:** `kira-run` (`src/kira_waydroid.c` + `include/kira_waydroid.h`)  
**Release Constraint:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries, 123,128 B headroom, zero 7th daemon)  
**Proposed Pattern:** **`Q5` — `Kira-BinderFreezeGuard`** (Two-Phase Binder-Before-Cgroup Freeze Orchestrator, Frozen Async Buffer Overflow Guard & Oneway Spam Watchdog)

---

## 1. Live 2025–2026 Frontier Survey (Android 16/17 + Linux 6.x)

Skipped topics already covered in Cycles 8–10: 0-MiB idle teardown, `BINDER_CTL_ADD`, Scoped URI-FD Picker, PSI-v2 `readahead(2)`.

### 1.1 Android 16/17 16 KiB ELF Page-Size Enforcement (`PT_LOAD` `p_align` & Linker Compat)
- **Android 16 (API 36) / Android 17 (API 37, `android17-6.18`)**: Google Play enforces 16 KiB (`0x4000`) alignment for 64-bit native `.so` libraries, and Android 16+ adds `<application android:pageSizeCompat="enabled|disabled">` for per-app bionic linker compatibility control ([android-internals-wiki 16 KiB page size](https://github.com/Gracker/android-internals-wiki/blob/master/src/part1-fundamentals/ch04-memory/05-16kb-page-size.md)).
- **Beyond `p_align >= 16384`**: In Bionic `ElfReader::Read()`, `CheckProgramHeaderAlignment()` computes `min_align_` from `PT_LOAD` `p_align`, then `FixMinAlignFor16KiB()` downgrades effective alignment if (a) `PT_GNU_RELRO` end is not 16 KiB aligned, (b) `p_offset % 16384 != p_vaddr % 16384` congruence fails ([blint METADATA.md](https://github.com/owasp-dep-scan/blint/blob/main/docs/METADATA.md)), or (c) adjacent `PT_LOAD` segments overlap within the same 16 KiB page (which causes silent `mmap` overlap / `DT_GNU_HASH` corruption on 16 KiB kernels, as documented on Android 16 Pixel 8 16 KiB builds in [Xamarin Android 16kb Page Size Fix](https://apeshift.com/)).
- **KiraOS Gap Check**: `src/kira_elf.c:458-620` **already implements** `K5c KiraElf16kGate` (`kira_elf_check_16k_compat_buf` / `_fd`), checking `p_align >= 16384` and `PT_GNU_RELRO` 16 KiB boundary safety. Creating a new 16 KiB ELF module would duplicate existing code; only a ~25-LOC follow-up patch to `check_16k_phdrs()` is needed later if `mod_16384` congruence or adjacent `PT_LOAD` overlap checks are desired.

### 1.2 Linux 6.x / Android 16–17 Binder Freeze, Oneway Spam & Frozen Async Buffer Protection
- **Kernel UAPI (verified against `/usr/include/linux/android/binder.h`)**:
  - `BINDER_FREEZE` (`_IOW('b', 14, struct binder_freeze_info)`): freezes/thaws a target PID's Binder state with a bounded `timeout_ms` drain window for in-flight synchronous transactions.
  - `BINDER_GET_FROZEN_INFO` (`_IOWR('b', 15, struct binder_frozen_status_info)`): queries `sync_recv` (bit 0: sync txn received after freeze; bit 1: new pending sync txn during freezing) and `async_recv` (async/oneway txns queued while frozen).
  - `BINDER_ENABLE_ONEWAY_SPAM_DETECTION` (`_IOW('b', 16, __u32)`): enables kernel `BR_ONEWAY_SPAM_SUSPECT` (`_IO('r', 19)`) reporting when a caller's oneway calls push the target's allocated async buffer over threshold ([kernel-headers UAPI](https://android.googlesource.com/platform/external/kernel-headers/+/refs/tags/aml_tet_331312080%5E1..refs/tags/aml_tet_331312080/)).
  - Newer Android 15–17 Binder return codes add `BR_TRANSACTION_PENDING_FROZEN` (`_IO('r', 20)`) and `BR_FROZEN_BINDER` (`_IOR('r', 21, struct binder_frozen_state_info)`) for async delivery to frozen targets ([Android GoogleSource binder UAPI](https://android.googlesource.com/platform/prebuilts/gcc/linux-x86/host/x86_64-linux-glibc2.17-4.8/+/refs/tags/studio-2025.3.4%5E1..refs/tags/studio-2025.3.4/)).
- **2026 Kernel Security Reality (`CVE-2026-23184` & `CVE-2026-23194`)**:
  - `CVE-2026-23184` (Feb 2026): Use-After-Free in Linux kernel `binder_proc_transaction()` when oneway transactions hit frozen targets returning `BR_TRANSACTION_PENDING_FROZEN` during a freeze/thaw race ([SentinelOne CVE-2026-23184](https://www.sentinelone.com/vulnerability-database/cve-2026-23184/)).
  - `CVE-2026-23194` (Feb 2026): Out-of-bounds buffer overflow in Linux 6.18+ Rust Binder (`drivers/android/binder/thread.rs`) with zero-length FDA objects ([SentinelOne CVE-2026-23194](https://www.sentinelone.com/vulnerability-database/cve-2026-23194/)).
  - **Architectural takeaway**: Uncoordinated `cgroup.freeze` without `BINDER_FREEZE` causes sync caller deadlocks and silent async buffer exhaustion; conversely, rapid freeze/thaw oscillation under oneway traffic widens kernel freeze-thaw race windows (`CVE-2026-23184`). Userspace must enforce **strict two-phase ordering**, **monotonic anti-flap hysteresis**, and **bounded frozen-async drain**.

### 1.3 Project Mainline APEX / AVF Microdroid / pKVM Integrity (Android 16–17)
- **Android 16/17**: KeyMint 4.0 adds `moduleHash` in `KeyDescription` attestation certificates to attest loaded APEX modules; Android 16 QPR2 adds an SELinux macro restricting GPU driver IOCTLs; AVF/pKVM gains LL-NDK vendor VM launch, early-boot VMs, and Android 17 AISeal/pKVM isolation ([Android 16 Release Notes](https://source.android.com/docs/whatsnew/android-16-release), [2026 Android Security Paper Review](https://bayton.org/blog/2026/03/reviewing-the-2026-security-paper/)).
- **KiraOS Gap Check**: KiraOS already implements dm-verity superblock validation (`src/kira_dmverity.c`), OTA Merkle root verification (`src/kira_ota_verity_bundle.c`), fs-verity CAS (`src/kira_pkg.c`), and `.kdlc` v2 dm-verity EROFS (`src/kira_dlc.c`). Meanwhile, KiraOS runs Waydroid via Linux containers/binderfs rather than an EL2 pKVM hypervisor, so adding APEX/AVF hypervisor parsing in `kira-run` would either duplicate verity or become dead scaffolding.

---

## 2. Existing KiraOS Codebase Audit (Zero-Duplication Verification)

| Inspected File | Existing Capabilities | Confirmed Gap for `Q5` |
| :--- | :--- | :--- |
| `src/kira_waydroid.c` (2,216 LOC) | State enum has `KIRA_WAYDROID_STATE_FROZEN` label only; Wave 28 zero-idle teardown & binderfs probe; Wave 29 `BINDER_CTL_ADD`; Wave 30 PSI-v2 `readahead(2)` prefetcher. | **Zero** `BINDER_FREEZE`, **zero** `BINDER_GET_FROZEN_INFO`, **zero** `BINDER_ENABLE_ONEWAY_SPAM_DETECTION`, **zero** `cgroup.freeze` + Binder two-phase ordering, **zero** frozen async buffer overflow guard. |
| `src/kira_elf.c` (749 LOC) | Already ships `K5c KiraElf16kGate` (`kira_elf_check_16k_compat_buf`/`_fd`) checking `PT_LOAD` `p_align >= 16384` and `PT_GNU_RELRO` 16 KiB boundary safety. | Do **not** duplicate 16 KiB ELF gate. |
| `src/kira_android_art.c` (953 LOC) | VDEX/OAT header parser/builder, Adler-32 checksum, `.dm` profile ZIP validator (`kira_art_validate_dm_profile`). | Unrelated to Binder freeze lifecycle; keep untouched. |
| `src/kira_android_binder_rpc.c` (1,474 LOC) & `src/kira_binder.c` | Pure userspace Android Intent URI/filter dispatcher and Parcel/ServiceManager codecs. | **Zero** kernel `/dev/binder` `ioctl(2)` freeze/spam controls. |

---

## 3. Deep Self-Q&A (Engineering Adversary Stress Test)

### Q1: Why must `BINDER_FREEZE` run strictly BEFORE `cgroup.freeze = 1`, and strictly AFTER `cgroup.freeze = 0` on thaw?
**A:** If `kira-run` writes `"1"` to `cgroup.freeze` first, the target Android process stops dequeuing Binder work immediately, yet the kernel Binder driver still considers the process runnable. Any synchronous `BC_TRANSACTION` from Waydroid's `system_server` or host bridge blocks indefinitely (ANR/watchdog kill) instead of receiving immediate `BR_FROZEN_REPLY`. Conversely, issuing `BINDER_FREEZE(enable=1, timeout_ms)` first instructs the kernel driver to reject new sync transactions with `BR_FROZEN_REPLY` and wait up to `timeout_ms` for in-flight sync transactions to complete. If the ioctl returns `-EAGAIN`, an in-flight sync call is still active, so `kira-run` **aborts** and never freezes the cgroup. On thaw, reversing the order (`cgroup.freeze = 0` first, then `BINDER_FREEZE(enable=0)`) guarantees target threads are schedulable before the Binder driver resumes synchronous delivery and drains pending async (`BR_TRANSACTION_PENDING_FROZEN`) queues.

### Q2: How does `Q5` prevent frozen-app async (`TF_ONE_WAY`) buffer overflow without adding a 7th daemon or polling `/proc`?
**A:** In Linux Binder, asynchronous transactions share `async_free_space` (half of the target's mmap'd Binder buffer, typically 512 KiB). While frozen, oneway broadcasts/callbacks accumulate in that fixed pool; when it exhausts, the kernel fails transactions with `FAILED_TRANSACTION` (`-ENOSPC`/`BR_FAILED_REPLY`) and can destabilize the app on thaw. `Q5` combines two zero-daemon mechanisms:
1. **Kernel-side spam guard at binder open**: `ioctl(binder_fd, BINDER_ENABLE_ONEWAY_SPAM_DETECTION, &one)` arms kernel `BR_ONEWAY_SPAM_SUSPECT` tracking on the binder instance.
2. **Piggybacked `BINDER_GET_FROZEN_INFO` watchdog**: `kira-run` invokes `kira_wd_bfg_poll_slot()` on its existing Waydroid session tick (zero new threads/daemons). If `sync_recv & 0x3U` is non-zero, it returns `KIRA_BFG_ACT_THAW_SYNC`. If `async_recv != 0U`, it increments `slot->async_burst_ticks`; once `async_burst_ticks >= max_async_burst` (default `3`), it returns `KIRA_BFG_ACT_THAW_ASYNC` (or `KIRA_BFG_ACT_EVICT` when `KIRA_BFG_FLAG_IDLE_TEARDOWN` is set) so the target thaws briefly to drain its `async_free_space` before overflow.

### Q3: How does `Q5` mitigate kernel freeze/thaw race windows (like `CVE-2026-23184`) and TOCTOU / symlink attacks on `cgroup.freeze`?
**A:** Three deterministic guardrails:
1. **Monotonic anti-flap cooldown (`KIRA_BFG_COOLDOWN_MS = 2000U`)**: After any thaw, `kira_wd_bfg_freeze()` refuses to re-freeze the same PID for at least `2000 ms` (`CLOCK_MONOTONIC`), returning `-EBUSY`. This eliminates rapid freeze/thaw oscillation loops that trigger kernel `BR_TRANSACTION_PENDING_FROZEN` UAF races.
2. **Strict PID & `EINTR` deadline bounding**: Rejects `pid <= 1` (`-EINVAL`) and caps `timeout_ms` at `KIRA_BFG_MAX_TIMEOUT_MS` (`5000 ms`). Retries `EINTR` on `BINDER_FREEZE` using remaining monotonic time so a signal storm cannot hang `kira-run` indefinitely.
3. **Dirfd + `O_NOFOLLOW` cgroup writes**: `cgroup.freeze` is opened strictly via `openat(cgroup_dirfd, "cgroup.freeze", O_WRONLY | O_NOFOLLOW | O_CLOEXEC)` with `fstat()` regular-file verification, preventing symlink-swap privilege escapes in `/sys/fs/cgroup`.

### Q4: What happens on non-Waydroid hosts, containers without `binderfs`, or offline unit selftests (`kira_wd_w31_selftest`)?
**A:** Every ioctl wrapper cleanly maps kernel `ENOTTY` / `EINVAL` / `ENOSYS` (e.g., `/dev/null` or host without `CONFIG_ANDROID_BINDERFS`) to deterministic negative errno values without crashing or mutating slot state. The pure-C11 state machine (`kira_wd_bfg_classify_poll()`, cooldown enforcement, slot table bounds, and `openat(O_NOFOLLOW)` cgroup freeze-file helper on a temp directory) is 100% testable in `kira-run --selftest` with zero root privileges and zero live `/dev/binder` dependency.

---

## 4. Clean-Room Pure-C11 Design: **`Q5` (`Kira-BinderFreezeGuard`)**

### 4.1 Budget & Architecture Fit
- **Target files:** Append to `include/kira_waydroid.h` and `src/kira_waydroid.c` (linked **only** into `kira-run`).
- **LOC estimate:** `~210 LOC` total (`~55 LOC` header + `~155 LOC` implementation, well within `<= 240 LOC`).
- **Memory footprint:** **`1,064 B` BSS** (`1.04 KiB`, well within `<= 8 KiB`), **`0 B` heap** (`malloc`/`calloc`/`free` strictly forbidden).
- **Binary size delta:** `~2.2 KiB` stripped `.text` in `kira-run` (`< 1.8%` of `123,128 B` headroom).
- **Daemons added:** **0** (runs synchronously inside `kira-run` Waydroid control/tick path).

### 4.2 Exact C11 ABI & State Structs (`_Static_assert` Verified)

```c
#include <stdint.h>
#include <stdbool.h>
#include <sys/ioctl.h>

#define KIRA_BFG_MAX_SLOTS        32U
#define KIRA_BFG_COOLDOWN_MS      2000U
#define KIRA_BFG_DEFAULT_TIMEOUT  500U
#define KIRA_BFG_MAX_TIMEOUT_MS   5000U
#define KIRA_BFG_MAX_ASYNC_BURST  3U

/* Bit masks matching Linux UAPI struct binder_frozen_status_info */
#define KIRA_BFG_SYNC_AFTER_FREEZE   (1U << 0)
#define KIRA_BFG_SYNC_DURING_FREEZE  (1U << 1)

/* Per-slot policy flags */
#define KIRA_BFG_FLAG_IDLE_TEARDOWN  (1U << 0)

/* Linux 6.x UAPI-compatible structs (no mandatory <linux/android/binder.h>) */
typedef struct {
    uint32_t pid;
    uint32_t enable;
    uint32_t timeout_ms;
} kira_binder_freeze_info_t;
_Static_assert(sizeof(kira_binder_freeze_info_t) == 12U,
               "kira_binder_freeze_info_t must match Linux UAPI 12 B");

typedef struct {
    uint32_t pid;
    uint32_t sync_recv;
    uint32_t async_recv;
} kira_binder_frozen_status_t;
_Static_assert(sizeof(kira_binder_frozen_status_t) == 12U,
               "kira_binder_frozen_status_t must match Linux UAPI 12 B");

#define KIRA_BINDER_FREEZE \
    _IOW('b', 14, kira_binder_freeze_info_t)
#define KIRA_BINDER_GET_FROZEN_INFO \
    _IOWR('b', 15, kira_binder_frozen_status_t)
#define KIRA_BINDER_ENABLE_ONEWAY_SPAM_DETECTION \
    _IOW('b', 16, uint32_t)

typedef enum {
    KIRA_BFG_STATE_EMPTY    = 0U,
    KIRA_BFG_STATE_ACTIVE   = 1U,
    KIRA_BFG_STATE_FROZEN   = 2U,
    KIRA_BFG_STATE_DRAINING = 3U
} kira_bfg_state_t;

typedef enum {
    KIRA_BFG_ACT_NONE       = 0U,
    KIRA_BFG_ACT_THAW_SYNC  = 1U,
    KIRA_BFG_ACT_THAW_ASYNC = 2U,
    KIRA_BFG_ACT_EVICT      = 3U
} kira_bfg_action_t;

typedef struct {
    uint64_t last_transition_ms; /* offset  0: CLOCK_MONOTONIC ms */
    uint32_t pid;                /* offset  8: target PID (> 1) */
    uint32_t state;              /* offset 12: kira_bfg_state_t */
    uint32_t sync_recv_flags;    /* offset 16: last sync_recv bitmask */
    uint32_t async_recv_flags;   /* offset 20: last async_recv flag */
    uint16_t async_burst_ticks;  /* offset 24: consecutive async_recv polls */
    uint16_t freeze_count;       /* offset 26: saturating freeze count */
    uint32_t flags;              /* offset 28: KIRA_BFG_FLAG_* */
} kira_bfg_slot_t;
_Static_assert(sizeof(kira_bfg_slot_t) == 32U,
               "kira_bfg_slot_t must be exactly 32 bytes");

typedef struct {
    kira_bfg_slot_t slots[KIRA_BFG_MAX_SLOTS]; /* offset    0: 1024 B */
    uint64_t total_freezes;                    /* offset 1024:    8 B */
    uint64_t total_aborts_eagain;              /* offset 1032:    8 B */
    uint64_t total_async_drain_thaws;          /* offset 1040:    8 B */
    uint32_t active_frozen_count;              /* offset 1048:    4 B */
    uint32_t cooldown_ms;                      /* offset 1052:    4 B */
    uint32_t default_timeout_ms;               /* offset 1056:    4 B */
    uint8_t  oneway_spam_enabled;              /* offset 1060:    1 B */
    uint8_t  max_async_burst;                  /* offset 1061:    1 B */
    uint8_t  reserved[2];                      /* offset 1062:    2 B */
} kira_bfg_table_t;
_Static_assert(sizeof(kira_bfg_table_t) == 1064U,
               "kira_bfg_table_t must be exactly 1064 bytes");
```

### 4.3 Public API Surface (Pure C11, Zero Heap)
1. `void kira_wd_bfg_init(kira_bfg_table_t *tbl);`  
   Zeroes table, sets `cooldown_ms = 2000`, `default_timeout_ms = 500`, `max_async_burst = 3`.
2. `int kira_wd_bfg_arm_spam_guard(kira_bfg_table_t *tbl, int binder_fd);`  
   Issues `ioctl(binder_fd, KIRA_BINDER_ENABLE_ONEWAY_SPAM_DETECTION, &one)`; sets `tbl->oneway_spam_enabled = 1` on success, returns `-errno` on `ENOTTY`/`EINVAL`.
3. `int kira_wd_bfg_freeze(kira_bfg_table_t *tbl, int binder_fd, int cgroup_dirfd, uint32_t pid, uint32_t timeout_ms, uint64_t now_ms, uint32_t flags);`  
   - Validates `pid > 1`, `timeout_ms <= KIRA_BFG_MAX_TIMEOUT_MS`, anti-flap cooldown (`now_ms - slot->last_transition_ms >= tbl->cooldown_ms` if previously thawed -> else `-EBUSY`).
   - **Step A**: `BINDER_FREEZE` (`enable=1`) with `EINTR` retry bounded by monotonic deadline. On `-EAGAIN`, increments `tbl->total_aborts_eagain` and returns `-EAGAIN` **without touching `cgroup.freeze`**.
   - **Step B**: Writes `"1"` to `openat(cgroup_dirfd, "cgroup.freeze", O_WRONLY | O_NOFOLLOW | O_CLOEXEC)` after `S_ISREG` check. If cgroup write fails, rolls back by issuing `BINDER_FREEZE(enable=0)` immediately so Binder is never stranded frozen!
   - Updates slot to `KIRA_BFG_STATE_FROZEN`, increments `active_frozen_count` & `total_freezes`.
4. `int kira_wd_bfg_thaw(kira_bfg_table_t *tbl, int binder_fd, int cgroup_dirfd, uint32_t pid, uint64_t now_ms);`  
   - **Step A**: Writes `"0"` to `cgroup.freeze` via `openat(O_NOFOLLOW)` FIRST.
   - **Step B**: Issues `BINDER_FREEZE(enable=0, timeout_ms=0)` (maps `-ESRCH` to clean slot eviction).
   - Transitions slot to `KIRA_BFG_STATE_ACTIVE`, resets `async_burst_ticks = 0`, stamps `last_transition_ms = now_ms`.
5. `kira_bfg_action_t kira_wd_bfg_classify_poll(kira_bfg_table_t *tbl, kira_bfg_slot_t *slot, const kira_binder_frozen_status_t *st);`  
   Pure deterministic policy classifier (called by `kira_wd_bfg_poll_frozen()` after `BINDER_GET_FROZEN_INFO`):
   - `st->sync_recv & (KIRA_BFG_SYNC_AFTER_FREEZE | KIRA_BFG_SYNC_DURING_FREEZE)` -> `KIRA_BFG_ACT_THAW_SYNC`.
   - `st->async_recv != 0U` -> increments `slot->async_burst_ticks`; if `>= tbl->max_async_burst`, increments `total_async_drain_thaws` and returns `(slot->flags & KIRA_BFG_FLAG_IDLE_TEARDOWN) ? KIRA_BFG_ACT_EVICT : KIRA_BFG_ACT_THAW_ASYNC`.
   - Otherwise resets `slot->async_burst_ticks = 0` and returns `KIRA_BFG_ACT_NONE`.

---

## 5. Verification Plan (Offline-Safe Selftest `kira_wd_w31_selftest`)
1. **ABI & Layout**: `_Static_assert` verifies `sizeof(kira_binder_freeze_info_t) == 12`, `sizeof(kira_binder_frozen_status_t) == 12`, `sizeof(kira_bfg_slot_t) == 32`, `sizeof(kira_bfg_table_t) == 1064`.
2. **Negative/Adversarial Guards**: `pid == 0`, `pid == 1`, `timeout_ms == 5001` -> `-EINVAL`; `/dev/null` passed as `binder_fd` -> `-ENOTTY`; symlinked `cgroup.freeze` inside temp dir -> `-EINVAL` (`O_NOFOLLOW` rejection).
3. **Policy & Anti-Flap State Machine**: Simulate `sync_recv = 0x1` -> `KIRA_BFG_ACT_THAW_SYNC`; simulate 3 consecutive `async_recv = 1` polls -> `KIRA_BFG_ACT_THAW_ASYNC` (and `KIRA_BFG_ACT_EVICT` when `KIRA_BFG_FLAG_IDLE_TEARDOWN` is set); simulate re-freeze at `now_ms + 500` (< `2000 ms` cooldown) -> `-EBUSY`.
4. **Rollback Safety**: Confirm that if `cgroup.freeze` write fails (missing file / read-only dir), slot never enters `KIRA_BFG_STATE_FROZEN`.

---

# Research Wave 28 (Cycle 11) — Q2: Wayland & PipeWire 2025–2026 Frontier

**Role:** Cross-OS Researcher 2 (Q2 — Wayland & PipeWire 2025–2026 Frontier)  
**Target:** KiraOS `v0.1.0-alpha` (`kira-compositor` inside the strict 6-binary budget; 123,128 B headroom; zero 7th daemon)  
**Date:** 2026-12-10  
**Status:** Draft for Wave 28 Synthesis (`_w28_draft_Q2.md`)

---

## 1. Frontier Reconnaissance (2025–2026 Live Web Findings)

Excluding protocols already covered in Cycles 8–10 (`wp_fifo_v1`, `ext-session-lock-v1`, `ext-image-copy-capture`, `xdg-dialog`, `wp-pointer-warp`, `ext-workspace`, `xdg-toplevel-icon`), three 2025–2026 Wayland and PipeWire advances directly close high-impact gaps in `kira-compositor`:

1. **Wayland Color Management (`wp-color-management-v1`) & Color Representation (`wp-color-representation-v1`)**
   - **Ecosystem convergence (2025–2026):** `wp-color-management-v1` moved into mainstream production across players and compositors: [MPV 0.40 (March 2025)](https://www.phoronix.com/news/MPV-0.40-Released) added native Wayland HDR and ICC support via `wp-color-management-v1` ([mpv issue #8151](https://github.com/mpv-player/mpv/issues/8151)), [Gamescope 3.16.7 (May 2025)](https://build.opensuse.org/projects/openSUSE:Factory/packages/gamescope/files/gamescope.changes?expand=0) shipped `wp-color-management-v1` with HDR metadata forwarding, [MPV 0.41 (December 2025)](https://www.phoronix.com/news/MPV-0.41-Released) added `wp-color-representation-v1` alongside `libplacebo` `gpu-next` as default, and [Sway 1.12 (May 2026)](https://9to5linux.com/sway-1-12-wayland-compositor-released-with-hdr10-support-via-vulkan-renderer) shipped HDR10 Vulkan rendering with both `color-management-v1` and `color-representation-v1`.
   - **Protocol split ([Wayland Color Management Book](https://wayland.freedesktop.org/docs/book/Color.html)):** Color handling is cleanly split into two orthogonal protocols:
     - [`wp-color-management-v1`](https://wayland.app/protocols/color-management-v1): Places color management responsibility on the compositor via immutable `wp_image_description_v1` objects (primaries, white point, transfer function, dynamic range / reference white) and compositor-to-client preferred description feedback. Crucially, v2 deprecated ambiguous `srgb` and `ext_srgb` in favor of explicit `gamma22` (video/CG) vs. `compound_power_2_4` (ICC calibrated print) alongside `st2084_pq`.
     - [`wp-color-representation-v1`](https://wayland.app/protocols/color-representation-v1): Describes pixel-level encoding—`alpha_mode` (`premultiplied_electrical`, `premultiplied_optical`, `straight`), YCbCr matrix `coefficients` (`identity`, `bt709`, `fcc`, `bt601`, `smpte240`, `bt2020`, `bt2020_cl`, `ictcp`), range, and chroma siting—with strict protocol errors (`alpha_mode`, `coefficients`, `pixel_format`, `inert`, `chroma_location`).

2. **Wayland Commit Timing (`wp-commit-timing-v1`)**
   - Standardized in staging ([Wayland Protocols 1.38](https://www.phoronix.com/news/Wayland-Protocols-1.38) and tracked across compositors in 2025–2026 via [Wayland Explorer `commit-timing-v1`](https://wayland.app/protocols/commit-timing-v1)), `wp_commit_timing_manager_v1::get_timer` attaches at most one `wp_commit_timer_v1` per `wl_surface` (emitting `commit_timer_exists` on duplicate binding).
   - It adds a **"present as closely as possible to, but not before, timestamp T"** constraint without violating Wayland's strict FIFO commit ordering (even when timed and untimed commits interleave).

3. **PipeWire 1.4 → 1.5.x → 1.6.0 Explicit Sync & Clock/Xrun Hardening (2025–2026)**
   - [PipeWire 1.4.0 (March 2025)](https://github.com/PipeWire/pipewire/blob/master/NEWS) added follower clock reporting in the profiler, improved resampler delay reporting, and concurrent multi-thread invoke queues, while unifying `client-rt.conf` into `client.conf` ([Linuxiac](https://linuxiac.com/pipewire-1-4-delivers-broad-midi2-and-bluetooth-improvements/)).
   - [PipeWire 1.5.81–1.5.85 → 1.6.0 (Oct 2025 – Feb 2026)](https://github.com/PipeWire/pipewire/blob/master/NEWS) ([Phoronix](https://www.phoronix.com/news/PipeWire-1.6), [9to5Linux](https://9to5linux.com/pipewire-1-6-promises-bluetooth-audio-streaming-for-hearing-aid-support)) introduced four high-value systems primitives:
     1. **Metadata features for `sync_timeline` `RELEASE` negotiation:** Producers can now negotiate whether a consumer signals explicit-sync release points, enabling a deterministic reliable fallback instead of stalling GPU/DMA-BUF rings when a consumer does not support `RELEASE`.
     2. **Safe parsing and building of PODs in shared memory** with integer-overflow/UB checks (1.5.81 / 1.6.0).
     3. **Priority-inversion-aware loop locking & configurable ALSA DLL bandwidth** alongside `min.quantum` tuning (`256/48000` default floor in 1.5.84) to eliminate xruns without forcing static 2048-sample latency.
     4. **Expanded HDR colorimetry** support across video streams.

---

## 2. Existing KiraOS Codebase Audit (Zero-Duplication Check)

Direct inspection of `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` confirms what is **already built** vs. what is **genuinely missing**:

| Existing File | LOC | Already Implemented (DO NOT DUPLICATE) | Actual Gap for Q2 |
|---|---:|---|---|
| `src/kira_hdr_tonemap.c` + `include/kira_hdr_tonemap.h` | 459 | Full PQ (`st2084`), HLG (`ARIB STD-B67`), BT.2020→BT.709 matrix, IEC sRGB, ACES Filmic & Extended Reinhard, 10-bit `ARGB2101010`→`ARGB32` scanline pipelines (`kira_tonemap_config_t`). | No per-surface Wayland color description (`wp-color-management-v1`) or pixel representation (`wp-color-representation-v1`) state table to populate `kira_tonemap_config_t` or gate DRM direct scanout. |
| `src/kira_pipewire.c` + `include/kira_pipewire.h` | 1,278 | 8-byte aligned SPA-POD binary builder/parser + 64-node/128-link DAG routing planner. | No PipeWire 1.6 `sync_timeline` `RELEASE` capability flag or compositor-side fallback counter for DMA-BUF video handoff. |
| `include/kira_wl_fifo_lock.h` (Wave 21 L2) | 90 | `wp_fifo_v1` 4-slot ring (`kira_fifo_ring_t`), fail-closed `ext-session-lock-v1`, 3-state PipeWire adaptive quantum (`GAMING`/`NORMAL`/`BATTERY`). | Line 15 explicitly records: `zero wp_commit_timing_v1 timerfd (deferred per Critic C2)`. |
| `src/kira_wayland_proto.c` + `src/kira_drm_atomic.c` | 726 / 942 | Wire framing encoder/decoder & object registry; DRM CRTC/connector/plane/FB atomic commit validator (`kira_drma_ctx_t`). | No vblank-tick commit-timing readiness gate or color-match direct-scanout eligibility bit feeding `kira_drma_req_t`. |

---

## 3. Deep Self-Q&A (Engineering Trade-Offs & Adversarial Pushback)

### Q1: Critic C2 in Wave 21 deferred `wp_commit_timing_v1` because per-surface `timerfd`s add FD pressure and spurious wakeups. How can Q2 support `wp_commit_timing_v1` with **zero `timerfd`s** and **zero extra syscalls**?
**A1:** A Wayland compositor already has a single authoritative hardware clock tick: the DRM CRTC vblank / pageflip cadence (`last_vblank_ns`, `vblank_period_ns`). Because `wp_commit_timing_v1` specifies *"as closely as possible to, but not before, timestamp T"*, waking mid-frame via `timerfd` cannot present earlier than the next vblank anyway. Instead, `kira-compositor` stores `uint64_t not_before_ns` directly in the per-surface 64-byte slot and evaluates readiness in O(1) during the existing vblank latch pass:
- **Latch condition:** `not_before_ns == 0 || not_before_ns <= next_vblank_ns + (vblank_period_ns >> 1)` (Wait: strict "not before" requires `not_before_ns <= next_vblank_ns`; we only latch when the target timestamp has been reached by the predicted scanout time `next_vblank_ns`, never prematurely).
- **Late detection:** If `not_before_ns > 0 && next_vblank_ns > not_before_ns + vblank_period_ns`, the commit is latched immediately and `late_streak` increments (saturating at 255) for compositor pacing telemetry.
- **Result:** 0 `timerfd`s, 0 `epoll_ctl` churn, 0 heap allocations, and strict FIFO ordering preserved alongside `kira_fifo_ring_t`.

### Q2: Why combine `wp-color-management-v1`, `wp-color-representation-v1`, `wp-commit-timing-v1`, and PipeWire 1.6 `sync_timeline` `RELEASE` state into ONE per-surface struct instead of 4 separate registries?
**A2:** Because all four are **per-surface commit-latch metadata** queried on the exact same hot path (once per active surface per vblank inside `kira-compositor`). Splitting them into 4 hash/linear tables quadruples surface-ID lookups, wastes cache lines, and risks desynchronized lifetime cleanup when a `wl_surface` is destroyed. Packing all four into a single **64-byte cache-line-aligned `kira_q2_surface_t`** means one O(N) scan over 32 contiguous slots (2,048 B total—fits inside L1D cache in 32 cache lines) resolves: (1) commit-timing readiness, (2) PipeWire `sync_timeline` release-fallback status, (3) direct-scanout eligibility vs. `kira_tonemap_config_t` derivation, and (4) `inert` / protocol-error validation.

### Q3: How do we handle `wp-color-management-v1` v2's deprecation of ambiguous `srgb` and `wp-color-representation-v1`'s `alpha_mode` without writing a heavy ICC parser or duplicating `kira_hdr_tonemap.c`?
**A3:**
1. **No ICC parser in v0.1.0-alpha:** Advertise parametric image descriptions (`wp_image_description_creator_params_v1`: named primaries `BT.709/sRGB`, `DCI-P3`, `BT.2020`; transfer functions `gamma22`, `compound_power_2_4`, `st2084_pq`, `hlg`, `ext_linear`; mastering min/max luminance, MaxCLL, MaxFALL, reference white). Reject unsupported ICC-file features cleanly via `unsupported_feature` protocol error—zero liblcms2 dependency, zero heap.
2. **Explicit transfer disambiguation:** Map legacy `srgb` requests to `gamma22` for video/desktop consistency (matching Sway 1.12's default behavior) while supporting `compound_power_2_4` explicitly when requested.
3. **Zero tonemap duplication:** `kira_q2_derive_tonemap_cfg()` simply translates `kira_q2_surface_t` + output capabilities into the existing `kira_tonemap_config_t` struct (`max_white_nits`, `target_peak_nits`, `hlg_nominal_peak_nits`, `convert_bt2020_to_bt709`) and flags `direct_scanout_ok` when surface primaries/TF match output and `alpha_mode` does not require optical-linear premultiplication blending.

### Q4: How does Q2 integrate PipeWire 1.6's explicit-sync `sync_timeline` `RELEASE` feature without pulling in `libpipewire` or duplicating `kira_pipewire.c`?
**A4:** When a surface is also streamed to a PipeWire screencopy/video consumer (`pw_node_id != 0`), PipeWire 1.6 negotiates a metadata feature bit indicating whether the consumer will signal `sync_timeline` `RELEASE` points. Q2 stores a single flag bit `KIRA_Q2_FLAG_PW_SYNC_RELEASE` and `uint64_t pw_release_point` in the surface slot:
- If `KIRA_Q2_FLAG_PW_SYNC_RELEASE` is set, the compositor advances `pw_release_point` monotonically and waits for that timeline point before recycling the DMA-BUF.
- If unset (legacy consumer), `kira_q2_arm_pw_release()` immediately selects the reliable synchronous copy/fence fallback and increments `ctx->pw_release_fallbacks`, guaranteeing zero deadlocked framebuffers and zero xrun stalls on the compositor's vblank loop.

---

## 4. Clean-Room Pattern `Q2`: `Kira-ColorTimingSync`

**Target Binary:** `kira-compositor` (linked statically; **zero 7th daemon**)  
**Budget Compliance:**
- **LOC:** ~205 LOC (`<= 240 LOC` ceiling; header ~95 LOC + `.c` ~110 LOC)
- **BSS:** `sizeof(kira_q2_ctx_t) == 2112 B` (**2.06 KiB**, well under `<= 8 KiB` ceiling)
- **Heap:** **0 B** (`malloc`/`calloc`/`realloc` completely absent)
- **Binary Size Impact:** ~2.4 KiB `.text` (less than 2% of the 123,128 B headroom)

### 4.1 Exact C11 Data Structures & Compile-Time Invariants (`include/kira_wl_color_timing.h`)

```c
#ifndef KIRA_WL_COLOR_TIMING_H
#define KIRA_WL_COLOR_TIMING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "kira_hdr_tonemap.h"

#define KIRA_Q2_MAX_SURFACES 32U

/* Surface state flags */
#define KIRA_Q2_FLAG_HAS_COLOR_DESC   (1U << 0)
#define KIRA_Q2_FLAG_HAS_COLOR_REPR   (1U << 1)
#define KIRA_Q2_FLAG_TIMER_ARMED      (1U << 2)
#define KIRA_Q2_FLAG_PW_SYNC_RELEASE  (1U << 3) /* PipeWire 1.6 sync_timeline RELEASE supported */
#define KIRA_Q2_FLAG_DIRECT_SCANOUT   (1U << 4) /* Surface color matches output; bypass tonemap */
#define KIRA_Q2_FLAG_INERT            (1U << 5) /* wl_surface destroyed; reject further requests */

typedef enum {
    KIRA_Q2_PRIM_SRGB_BT709 = 0,
    KIRA_Q2_PRIM_DCI_P3     = 1,
    KIRA_Q2_PRIM_BT2020     = 2
} kira_q2_primaries_t;

typedef enum {
    KIRA_Q2_TF_GAMMA22          = 0, /* Wayland color-mgmt v2 default for video/CG */
    KIRA_Q2_TF_COMPOUND_2_4     = 1, /* Explicit IEC 61966-2-1 piece-wise */
    KIRA_Q2_TF_ST2084_PQ        = 2, /* HDR10 PQ */
    KIRA_Q2_TF_HLG              = 3, /* ITU-R BT.2100 HLG */
    KIRA_Q2_TF_EXT_LINEAR       = 4  /* scRGB / optical linear */
} kira_q2_tf_t;

typedef enum {
    KIRA_Q2_ALPHA_PREMUL_ELECTRICAL = 0,
    KIRA_Q2_ALPHA_PREMUL_OPTICAL    = 1,
    KIRA_Q2_ALPHA_STRAIGHT          = 2
} kira_q2_alpha_t;

typedef enum {
    KIRA_Q2_COEFF_IDENTITY = 0,
    KIRA_Q2_COEFF_BT709    = 1,
    KIRA_Q2_COEFF_BT601    = 2,
    KIRA_Q2_COEFF_BT2020   = 3,
    KIRA_Q2_COEFF_ICTCP    = 4
} kira_q2_coeffs_t;

typedef enum {
    KIRA_Q2_LATCH_READY    = 0, /* Present on next_vblank_ns */
    KIRA_Q2_LATCH_DEFER    = 1, /* Hold commit: not_before_ns > next_vblank_ns */
    KIRA_Q2_LATCH_LATE     = 2, /* Missed target by >1 vblank; latch immediately */
    KIRA_Q2_LATCH_ERR_INERT = -1
} kira_q2_latch_t;

/* Exactly 1 cache line (64 B), zero implicit padding */
typedef struct {
    uint64_t surface_id;        /*  0..7 : Wayland wl_surface ID (0 = free slot) */
    uint64_t not_before_ns;     /*  8..15: wp_commit_timer_v1 MONOTONIC target ns */
    uint64_t pw_release_point;  /* 16..23: PipeWire 1.6 sync_timeline RELEASE point */
    uint32_t max_lum_nits;      /* 24..27: Mastering display peak (cd/m^2) */
    uint32_t max_cll_nits;      /* 28..31: MaxCLL (cd/m^2) */
    uint32_t max_fall_nits;     /* 32..35: MaxFALL (cd/m^2) */
    uint32_t ref_white_nits;    /* 36..39: Reference white (default 203 cd/m^2) */
    uint16_t min_lum_10000;     /* 40..41: Mastering min lum in 0.0001 cd/m^2 */
    uint16_t flags;             /* 42..43: KIRA_Q2_FLAG_* bitmask */
    uint8_t  primaries;         /* 44    : kira_q2_primaries_t */
    uint8_t  transfer_fn;       /* 45    : kira_q2_tf_t */
    uint8_t  alpha_mode;        /* 46    : kira_q2_alpha_t */
    uint8_t  coeffs;            /* 47    : kira_q2_coeffs_t */
    uint8_t  range;             /* 48    : 0=limited, 1=full */
    uint8_t  chroma_loc;        /* 49    : 0=RGB/none, 1..6=chroma siting */
    uint8_t  render_intent;     /* 50    : 0=perceptual, 1=relative, 2=sat, 3=abs */
    uint8_t  late_streak;       /* 51    : saturating missed-vblank counter */
    uint32_t desc_gen;          /* 52..55: monotonic wp_image_description_v1 gen */
    uint32_t pw_node_id;        /* 56..59: optional PipeWire consumer node ID */
    uint32_t reserved;          /* 60..63: explicit zero padding */
} kira_q2_surface_t;

_Static_assert(sizeof(kira_q2_surface_t) == 64U,
               "kira_q2_surface_t must be exactly 64 bytes (1 cache line)");

typedef struct {
    kira_q2_surface_t slots[KIRA_Q2_MAX_SURFACES]; /* 2048 B */
    uint64_t last_vblank_ns;                       /* 2048..2055 */
    uint64_t vblank_period_ns;                     /* 2056..2063 */
    uint32_t output_max_nits;                      /* 2064..2067 */
    uint32_t output_ref_white_nits;                /* 2068..2071 */
    uint32_t active_count;                         /* 2072..2075 */
    uint32_t next_desc_gen;                        /* 2076..2079 */
    uint32_t commits_deferred;                     /* 2080..2083 */
    uint32_t commits_latched;                      /* 2084..2087 */
    uint32_t commits_late;                         /* 2088..2091 */
    uint32_t pw_release_fallbacks;                 /* 2092..2095 */
    uint8_t  output_primaries;                     /* 2096 */
    uint8_t  output_tf;                            /* 2097 */
    uint8_t  output_hdr_capable;                   /* 2098 */
    uint8_t  pad[13];                              /* 2099..2111 */
} kira_q2_ctx_t;

_Static_assert(sizeof(kira_q2_ctx_t) == 2112U,
               "kira_q2_ctx_t must be exactly 2112 bytes (<= 8 KiB BSS)");

/* Core API (all O(N<=32), zero heap, zero syscalls) */
void kira_q2_init(kira_q2_ctx_t *ctx, uint64_t vblank_period_ns,
                  uint8_t out_prim, uint8_t out_tf, uint32_t out_max_nits);
int  kira_q2_bind_surface(kira_q2_ctx_t *ctx, uint64_t surface_id);
int  kira_q2_unbind_surface(kira_q2_ctx_t *ctx, uint64_t surface_id);
int  kira_q2_set_color_desc(kira_q2_ctx_t *ctx, uint64_t surface_id,
                            uint8_t primaries, uint8_t tf,
                            uint32_t max_lum_nits, uint32_t max_cll,
                            uint32_t ref_white_nits);
int  kira_q2_set_color_repr(kira_q2_ctx_t *ctx, uint64_t surface_id,
                            uint8_t alpha_mode, uint8_t coeffs,
                            uint8_t range, uint8_t chroma_loc);
int  kira_q2_set_commit_time(kira_q2_ctx_t *ctx, uint64_t surface_id,
                             uint64_t not_before_ns);
kira_q2_latch_t kira_q2_eval_vblank_latch(kira_q2_ctx_t *ctx,
                                          uint64_t surface_id,
                                          uint64_t next_vblank_ns);
int  kira_q2_arm_pw_release(kira_q2_ctx_t *ctx, uint64_t surface_id,
                            uint32_t pw_node_id, bool consumer_supports_release,
                            uint64_t *out_release_point);
bool kira_q2_derive_tonemap_cfg(const kira_q2_ctx_t *ctx,
                                uint64_t surface_id,
                                kira_tonemap_config_t *out_cfg);

#endif /* KIRA_WL_COLOR_TIMING_H */
```

### 4.2 Integration Contract with Existing KiraOS Modules
1. **`kira_hdr_tonemap.c`:** `kira_q2_derive_tonemap_cfg()` calls `kira_tonemap_config_default(out_cfg)`, then overrides `max_white_nits` (`max_cll_nits ? max_cll_nits : max_lum_nits`), `target_peak_nits` (`ctx->output_max_nits`), `hlg_nominal_peak_nits`, and `convert_bt2020_to_bt709 = (s->primaries == KIRA_Q2_PRIM_BT2020 && ctx->output_primaries == KIRA_Q2_PRIM_SRGB_BT709)`. Returns `false` when `KIRA_Q2_FLAG_DIRECT_SCANOUT` is set (zero tonemap needed).
2. **`kira_drm_atomic.c`:** On each CRTC vblank, `kira-compositor` checks `kira_q2_eval_vblank_latch(ctx, sid, next_vblank_ns)` right before submitting the plane FB in `kira_drma_req_t`; if `KIRA_Q2_LATCH_DEFER`, the surface keeps its previous committed FB for one vblank without touching `kira_fifo_ring_t` ordering.
3. **`kira_pipewire.c`:** When screencopy/video streaming attaches a PipeWire consumer node, `kira_q2_arm_pw_release()` gates explicit-sync timeline release points vs. safe synchronous fallback, matching PipeWire 1.6's metadata feature negotiation.

### 4.3 Verification & Self-Test Plan (for future implementation wave)
- **Unit selftest (`kira_q2_selftest()`):** Verify `_Static_assert` sizes (64 B / 2,112 B), duplicate `wp_commit_timer_v1` / inert rejection, `DEFER` → `READY` → `LATE` vblank transitions with zero `timerfd`s, `BT.2020+PQ` → `kira_tonemap_config_t` derivation vs. `sRGB+gamma22` direct-scanout bypass, and PipeWire `RELEASE` point monotonic increment vs. legacy fallback counter.

---

# KiraOS v0.1.0-alpha — Research Wave 28 (Cycle 11): Cross-OS Researcher 3 (`Q3`)
## macOS Sequoia / Tahoe (2025–2026) Darwin · XNU · APFS · Metal 4 · EndpointSecurity Frontier

- **Date:** 2026-12-10
- **Target Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` (strictly 6 pure-C11 binaries, 123,128 B headroom, zero 7th daemon, strictly `v0.1.0-alpha`)
- **Pattern ID:** `Q3` — **Kira-ExecCache** (Pre-Exec Code-Identity Verdict Cache & Fail-Closed Scoped Mute-Paths for `kira-run`)
- **Recommendation:** `BUILD_NOW` (Target: `kira-run`, ~210 LOC pure C11, 7,232 B static BSS, 0 B heap, ~3.2 KiB `.text`)

---

## 1. 2025–2026 macOS Sequoia / Tahoe Frontier Survey (Post-Cycles 8–10)

Skipping previously studied Darwin mechanisms (`dyld4`, `KiraLocalSnap`, `dmem`), three major 2025–2026 macOS Sequoia (15.x) and macOS Tahoe (26.x) systems-engineering frontiers were audited via live web search:

### 1.1 XNU Exclaves, Conclaves, SPTM, TXM & Tightbeam IPC (M4/A18, 2025–2026)
- **Mechanism:** Apple compartmentalized monolithic XNU using the **Secure Page Table Monitor (SPTM)** as sole authority over physical frame retyping and memory mapping rules, isolating **TXM** (Trusted Execution Monitor, responsible for code-signing and entitlement verification) and **Exclaves** (pre-defined isolated services running under the **Secure Kernel `SK`**, communicating with XNU via `xnuproxy` and the **Tightbeam** IPC framework) so even a full XNU kernel compromise cannot directly read or tamper with exclave memory ([Steffin & Classen, arXiv:2510.09272, Oct 2025](https://arxiv.org/abs/2510.09272); [Michael Tsai, Mar 2026](https://mjtsai.com/blog/2026/03/18/apple-exclaves/); [Eclectic Light](https://eclecticlight.co/2024/08/20/sonomas-unfinished-business-exclaves-conclaves-and-the-kernel/)).
- **KiraOS Takeaway:** Hardware SPTM/SK requires Apple Silicon EL2/GXF hardware, and KiraOS already implements Linux-native process/memory isolation (`kira_mseal.c`, `kira_landlock.c`, `kira_seccomp.c`, `kira_cap_delegate.c`, `kira_worm_ratchet.c`). However, **TXM's separation of code-identity verification from general execution** directly informs our clean-room Linux design in `kira-run`.

### 1.2 EndpointSecurity Pre-Exec Verdict Caching & Scoped Mute-Paths (Sequoia / Tahoe)
- **Mechanism:** macOS `EndpointSecurity` gates every `execve` via [`ES_EVENT_TYPE_AUTH_EXEC`](https://developer.apple.com/documentation/endpointsecurity/es_event_type_auth_exec) under a strict kernel deadline, avoiding repeated full-binary signature/hash recomputation through three cooperating primitives:
  1. **Kernel-invalidated verdict caching** via `es_respond_auth_result(client, msg, result, cache=true)` and `es_clear_cache()` on policy mutation ([gomac EndpointSecurity bindings, Apr 2026](https://pkg.go.dev/github.com/gatkinso/gomac/endpointsecurity)).
  2. **Scoped literal/prefix mute-paths** via [`es_mute_path_events(_:_:_:_:_:)`](https://developer.apple.com/documentation/endpointsecurity/es_mute_path_events(_:_:_:_:_:)) and `es_invert_muting()` to exempt verified immutable system paths from redundant auth callbacks.
  3. **Override telemetry** such as `ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE` (macOS 15+, [TAOMM Vol. 2 Ch. 9](https://taomm.org/vol2/pdfs/CH%209%20Muting%20and%20Authorization%20Events.pdf)) to audit any bypass of default policy.
- **KiraOS Gap:** `grep` across `src/` and `include/` confirms KiraOS has **zero** pre-exec verdict caching or mute-path gating. `kira-run` spawns native apps, Wine/DXVK helpers, and Waydroid/Flatpak bridges without a bounded `(dev, ino, mnt_id, gen, ctime, size, policy_epoch)` exec-identity cache.

### 1.3 Metal 4 Shader Compilation (`MTL4Compiler`) & APFS Dataless Eviction (WWDC 2025 / Tahoe)
- **Mechanism:** Announced at WWDC 2025 for macOS Tahoe, **Metal 4** decouples shader compilation into dedicated `MTL4Compiler` contexts that inherit thread QoS and introduce **flexible unspecialized render pipelines** (compiling shared Metal IR once, then specializing color/blend state on demand) alongside binary archives and placement-sparse heaps ([WWDC25 Discover Metal 4](https://www.youtube.com/watch?v=t18z64iecZM); [Metal by Example, Jul 2025](https://metalbyexample.com/metal-4/); [WWDC25 Transcripts](https://gist.github.com/auramagi/9c040c2233dfe71c24c76942e186f788)). On storage, APFS **dataless files** (`SF_DATALESS`) allow cold blobs to be evicted to metadata-only stubs under disk pressure and re-materialized on demand ([Eclectic Light, Apr 2026](https://eclecticlight.co/2026/04/06/understanding-and-testing-icloud/); [Arq 7.53 Release Notes, Dec 2026](https://www.arqbackup.com/download/arqbackup/arq7_release_notes.html)).
- **KiraOS Gap & Deferral Rationale:** `src/kira_shader.c` already implements a 964-line heap-backed hash+LRU shader pipeline cache (`kira_shader_cache_t`, 2 GiB cap, CRC32), and `src/kira_dlc.c` already implements PSI-driven idle unmount (`kira_dlc_should_unmount`). Adding `FALLOC_FL_PUNCH_HOLE` sparse eviction to `kira_shader.c` is useful later, but carries lower security-per-byte impact than closing `kira-run`'s pre-exec verification fast-path gap.

---

## 2. Anti-Duplication Audit of Existing KiraOS Modules

Inspected directly in `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`:

| Existing File | What It Already Does | How `Q3` Avoids Duplication |
|---|---|---|
| `src/kira_shader.c` / `include/kira_shader.h` | Heap-allocated hash+LRU shader pipeline index (`KSHD`), FNV-1a64 + CRC32, 2 GiB cgroup replay policy | `Q3` does not touch shader caching or replay policies. |
| `src/kira_txpkg.c` / `include/kira_txpkg.h` | CAS package store, `renameat2(RENAME_EXCHANGE)` generation swaps, `FS_IOC_MEASURE_VERITY` probe, `kira_train_state_t` (K5a) | `Q3` reuses the Linux `FS_IOC_MEASURE_VERITY` ioctl pattern for **runtime exec verification** in `kira-run`, not package staging. |
| `src/kira_fs_atomic.c` / `include/kira_fs_atomic.h` | Atomic writes, `KiraTxConfig` (N19), `kira_objpin_t` (N71, 96 B single-file inode pin + directory healing) | `Q3` does not duplicate single-file pinning/healing; it builds a **64-slot 4-way set-associative pre-exec verdict cache + 16-rule fail-closed mute-path table** with O(1) `policy_epoch` invalidation. |
| `src/kira_dlc.c` / `include/kira_dlc.h` | Signed EROFS DLC verification (Z5) & `.kdlc` v2 dm-verity descriptors + PSI unmount (K6a) | `Q3` operates on individual executable FDs prior to `execveat(AT_EMPTY_PATH)`, complementary to DLC image mounts. |
| `include/kira_verifier.h` | Deterministic fault-injection config (`enomem`, `enospc`, `eintr`, `short-read`) | Unrelated to binary code-identity caching. |

---

## 3. Deep Self-Q&A (4 Tough Engineering Questions)

### Q1: Why choose EndpointSecurity/TXM-style `Kira-ExecCache` (`kira-run`) over an Exclaves-style memory sandbox or APFS sparse shader eviction?
**A:** KiraOS already has strong Linux-native sandboxing (`kira_mseal.c`, `kira_landlock.c`, `kira_seccomp.c`, `kira_cap_delegate.c`) and a 964-LOC shader cache (`kira_shader.c`). By contrast, `kira-run` executes frequent child binaries (native ELF apps, Wine/DXVK helpers, container shims) with **no pre-exec verdict cache**. Re-hashing a 20 MiB binary on every `execve` burns ~15–30 ms per launch, incentivizing developers to weaken enforcement. `Kira-ExecCache` cuts repeat-launch verification to `< 3 µs` (one `openat2` + `statx` + 4-way cache probe) while preserving strict cryptographic integrity via `FS_IOC_MEASURE_VERITY` or SHA-256 on cache miss, fitting in **7,232 B static BSS** and **~210 LOC**.

### Q2: How do we eliminate exec-time TOCTOU and inode-reuse spoofing on Linux 6.x without a 7th daemon or kernel module?
**A:** Never verify a path string and then call `execve(path, ...)`. Instead, `kira-run` follows a strict **fd-pinned pipeline**:
1. Open the target with `openat2(AT_FDCWD, path, &how, sizeof(how))` using `O_RDONLY | O_CLOEXEC` and `RESOLVE_NO_SYMLINKS` (blocks symlink races along the entire traversal).
2. Extract an immutable 6-tuple identity directly from `fd`:
   - `statx(fd, "", AT_EMPTY_PATH, STATX_INO | STATX_SIZE | STATX_CTIME | STATX_MNT_ID_UNIQUE, &stx)` → `(dev_u64, ino_u64, mnt_id_u64, ctime_ns, size_u64)`.
   - `ioctl(fd, FS_IOC_GETVERSION, &gen_u32)` → inode generation number (blocks ext4/xfs/btrfs inode-number recycling across unlink/create).
3. Probe the 4-way set-associative cache using all 6 identity fields **plus** `cache->policy_epoch`.
4. On miss, verify code identity directly on `fd` (`ioctl(fd, FS_IOC_MEASURE_VERITY, &meas)` if `FS_VERITY_FL` is set, else streaming SHA-256 over `fd` against trusted policy), insert verdict (`ALLOW` or `DENY`), and finally execute **that exact `fd`** via `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`. Because the kernel executes the already-open inode (and `ETXTBSY` / `FS_VERITY_FL` prevents in-place writes), path-swap TOCTOU is structurally impossible.

### Q3: How do we prevent macOS-style mute-path bypasses (e.g., `/usr/bin` prefix spoofing or writable-directory abuse) and support instant `es_clear_cache`?
**A:** Mute-path matching is **fail-closed by construction**:
1. **Path boundary safety:** A `PREFIX` rule `/usr/lib/kira` ONLY matches `/usr/lib/kira/...` (requiring `path[rule.path_len] == '/'`), never `/usr/lib/kira_evil/payload`. Any path containing `..` or non-absolute paths is rejected before lookup.
2. **Kernel-enforced immutability gates:** Every mute rule carries `req_flags` defaulting to `KIRA_MUTE_REQ_RO_MNT | KIRA_MUTE_REQ_ROOT_OWNED` (and optionally `KIRA_MUTE_REQ_FSVERITY`). Before honoring a mute hit, `kira-run` checks `fstatvfs(fd, &stv)` for `ST_RDONLY`, checks `stx.stx_uid == 0` and `(stx.stx_mode & 0022U) == 0` (no group/world write bits), and rejects `S_ISREG` failures. A writable `/tmp` or user-owned mount can **never** silently pass a mute rule.
3. **O(1) Global Invalidation (`es_clear_cache` analogue):** Calling `kira_exec_cache_invalidate(cache)` simply increments `cache->policy_epoch` (handling wrap-around from `UINT32_MAX` to `1` by `memset`ting `slots`). Every prior slot immediately misses in O(1) time with zero iteration overhead.

### Q4: Why 4-way set-associative (16 sets × 4 ways = 64 slots) instead of linear probing or a hash-linked LRU?
**A:** Linear probing suffers from tombstone clustering under churn and requires O(N) scans on worst-case misses; pointer-based LRU needs extra `prev`/`next` indices and complexity. A **16-set × 4-way set-associative** table gives:
- Strict **O(1) worst-case lookup** (at most 4 comparisons per exec, all within 6 cache lines).
- **Zero tombstones** (eviction replaces either an `EMPTY` way, a stale `policy_epoch` way, or the way with minimum `last_hit_ns` within the 4-way set).
- **Exact, compile-time-verified static BSS** of `7,232 B <= 8,192 B` (`0 B` heap, `0` dynamic allocations).

---

## 4. Clean-Room Pure-C11 Design: `Q3` (`Kira-ExecCache`)

- **Target Binary:** `kira-run` (added as a small module `include/kira_exec_cache.h` + `src/kira_exec_cache.c` linked into `kira-run`; **zero 7th daemon**).
- **Budgets:** ~210 LOC total, **7,232 B** BSS (`<= 8 KiB`), **0 B** heap, ~3.2 KiB `.text` (2.6% of remaining 123,128 B headroom).

### 4.1 Exact C11 Data Structures & `_Static_assert` Contracts

```c
#ifndef KIRA_EXEC_CACHE_H
#define KIRA_EXEC_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_EXEC_CACHE_MAGIC     0x4B455843U /* "KEXC" */
#define KIRA_EXEC_CACHE_SETS      16U
#define KIRA_EXEC_CACHE_WAYS      4U
#define KIRA_EXEC_CACHE_SLOTS     (KIRA_EXEC_CACHE_SETS * KIRA_EXEC_CACHE_WAYS) /* 64 */
#define KIRA_EXEC_MUTE_MAX        16U
#define KIRA_EXEC_MUTE_PATH_MAX   56U

/* Verdict values */
#define KIRA_EXEC_VERDICT_EMPTY   0U
#define KIRA_EXEC_VERDICT_ALLOW   1U
#define KIRA_EXEC_VERDICT_DENY    2U

/* Slot metadata flags */
#define KIRA_EXEC_F_HAS_VERITY    (1U << 0)
#define KIRA_EXEC_F_HAS_GEN       (1U << 1)
#define KIRA_EXEC_F_RO_MOUNT      (1U << 2)
#define KIRA_EXEC_F_MUTED_ORIGIN  (1U << 3)

/* Mute rule kinds */
#define KIRA_MUTE_UNUSED          0U
#define KIRA_MUTE_LITERAL         1U
#define KIRA_MUTE_PREFIX          2U

/* Fail-closed mute requirements */
#define KIRA_MUTE_REQ_RO_MNT      (1U << 0)
#define KIRA_MUTE_REQ_FSVERITY    (1U << 1)
#define KIRA_MUTE_REQ_ROOT_OWNED  (1U << 2)

/* Immutable Linux 6.x file identity captured from an open O_RDONLY fd */
typedef struct {
    uint64_t dev_u64;
    uint64_t ino_u64;
    uint64_t mnt_id_u64;
    uint64_t ctime_ns;
    uint64_t size_u64;
    uint32_t gen_u32;
    uint32_t uid_u32;
    uint32_t mode_u32;
    uint32_t flags;       /* KIRA_EXEC_F_* */
} kira_exec_id_t;

_Static_assert(sizeof(kira_exec_id_t) == 56U, "kira_exec_id_t must be 56B");

/* 96-byte cache slot: zero implicit padding on LP64 */
typedef struct {
    uint64_t dev_u64;
    uint64_t ino_u64;
    uint64_t mnt_id_u64;
    uint64_t ctime_ns;
    uint64_t size_u64;
    uint64_t last_hit_ns;
    uint32_t gen_u32;
    uint32_t policy_epoch;
    uint32_t hits;
    uint8_t  verdict;     /* KIRA_EXEC_VERDICT_* */
    uint8_t  flags;       /* KIRA_EXEC_F_* */
    uint16_t reserved;
    uint8_t  digest[32];  /* FS_IOC_MEASURE_VERITY or SHA-256 code digest */
} kira_exec_verdict_slot_t;

_Static_assert(sizeof(kira_exec_verdict_slot_t) == 96U,
               "kira_exec_verdict_slot_t must be 96B");

/* 64-byte scoped mute-path rule */
typedef struct {
    char     path[KIRA_EXEC_MUTE_PATH_MAX];
    uint32_t path_len;
    uint16_t kind;        /* KIRA_MUTE_LITERAL | KIRA_MUTE_PREFIX */
    uint16_t req_flags;   /* KIRA_MUTE_REQ_* */
} kira_exec_mute_rule_t;

_Static_assert(sizeof(kira_exec_mute_rule_t) == 64U,
               "kira_exec_mute_rule_t must be 64B");

/* 7,232-byte (7.06 KiB) zero-heap static BSS cache instance */
typedef struct {
    uint32_t magic;
    uint32_t policy_epoch;
    uint32_t mute_count;
    uint32_t evictions;
    uint64_t hits;
    uint64_t misses;
    uint64_t mute_hits;
    uint64_t invalidations;
    uint64_t denied;
    uint8_t  flags;       /* bit0: invert_mute */
    uint8_t  reserved[7];
    kira_exec_verdict_slot_t slots[KIRA_EXEC_CACHE_SLOTS];
    kira_exec_mute_rule_t    mutes[KIRA_EXEC_MUTE_MAX];
} kira_exec_cache_t;

_Static_assert(sizeof(kira_exec_cache_t) == 7232U,
               "kira_exec_cache_t must be exactly 7232B");
_Static_assert(sizeof(kira_exec_cache_t) <= 8192U,
               "kira_exec_cache_t BSS must not exceed 8 KiB");

/* Core API (~175 LOC implementation, 0 B heap) */
void kira_exec_cache_init(kira_exec_cache_t *c);
void kira_exec_cache_invalidate(kira_exec_cache_t *c);
int  kira_exec_cache_add_mute(kira_exec_cache_t *c, const char *path,
                              uint16_t kind, uint16_t req_flags);
bool kira_exec_cache_is_muted(kira_exec_cache_t *c, const char *abs_path,
                              const kira_exec_id_t *id);
int  kira_exec_cache_capture_fd(int fd, kira_exec_id_t *out_id,
                                uint8_t out_verity_digest[32]);
int  kira_exec_cache_lookup(kira_exec_cache_t *c, const kira_exec_id_t *id,
                            uint64_t now_ns, uint8_t out_digest[32]);
int  kira_exec_cache_store(kira_exec_cache_t *c, const kira_exec_id_t *id,
                           uint8_t verdict, const uint8_t digest[32],
                           uint64_t now_ns);
int  kira_exec_cache_selftest(void);

#endif /* KIRA_EXEC_CACHE_H */
```

### 4.2 Core Algorithm Summary (`src/kira_exec_cache.c`, ~210 LOC)
1. **Set Index Hash (64-bit SplitMix fold):**
   `h = (dev_u64 * 0x9e3779b97f4a7c15ULL) ^ (ino_u64 * 0xbf58476d1ce4e5b9ULL) ^ (mnt_id_u64 * 0x94d049bb133111ebULL);`
   `set_base = (uint32_t)((h ^ (h >> 32)) & (KIRA_EXEC_CACHE_SETS - 1U)) * KIRA_EXEC_CACHE_WAYS;`
2. **`kira_exec_cache_capture_fd(fd, out_id, out_verity_digest)`:**
   - Calls `statx(fd, "", AT_EMPTY_PATH, STATX_INO | STATX_SIZE | STATX_CTIME | STATX_UID | STATX_MODE | STATX_MNT_ID_UNIQUE, &stx)` (falls back to `STATX_MNT_ID` on kernels < 6.8). Rejects `!S_ISREG(stx.stx_mode)`.
   - Queries `ioctl(fd, FS_IOC_GETVERSION, &gen)` (sets `KIRA_EXEC_F_HAS_GEN` if supported; `-ENOTTY`/`-EOPNOTSUPP` is non-fatal).
   - Queries `fstatvfs(fd, &stv)` and sets `KIRA_EXEC_F_RO_MOUNT` iff `(stv.f_flag & ST_RDONLY) != 0`.
   - Probes `ioctl(fd, FS_IOC_MEASURE_VERITY, &meas)` (SHA-256, 32 B); if it succeeds, copies `meas.digest` to `out_verity_digest` and sets `KIRA_EXEC_F_HAS_VERITY`.
3. **`kira_exec_cache_is_muted(c, abs_path, id)` (Fail-Closed):**
   - Rejects NULL, non-leading `'/'`, or any `".."` component.
   - Matches `KIRA_MUTE_LITERAL` (`strcmp == 0`) or `KIRA_MUTE_PREFIX` (`memcmp == 0` AND `(abs_path[len] == '/' || abs_path[len] == '\0')`).
   - Enforces all `req_flags` on `id`:
     - `KIRA_MUTE_REQ_RO_MNT` → `(id->flags & KIRA_EXEC_F_RO_MOUNT) != 0`
     - `KIRA_MUTE_REQ_FSVERITY` → `(id->flags & KIRA_EXEC_F_HAS_VERITY) != 0`
     - `KIRA_MUTE_REQ_ROOT_OWNED` → `id->uid_u32 == 0U && (id->mode_u32 & 0022U) == 0U`
   - Increments `c->mute_hits` only if all gates pass.
4. **`kira_exec_cache_lookup` & `kira_exec_cache_store`:**
   - Scans the 4 ways in `[set_base, set_base + 4)`.
   - Exact match requires `verdict != EMPTY`, `policy_epoch == c->policy_epoch`, and equality on `(dev_u64, ino_u64, mnt_id_u64, ctime_ns, size_u64, gen_u32)`.
   - On hit: updates `last_hit_ns`, saturating-increments `hits`, returns `verdict` (`ALLOW` or `DENY`).
   - On store: overwrites matching slot, else first `EMPTY`/stale-epoch slot, else minimum `last_hit_ns` victim (incrementing `evictions`).
5. **Wiring in `kira-run`:**
   - `openat2(..., RESOLVE_NO_SYMLINKS)` → `kira_exec_cache_capture_fd` → `kira_exec_cache_is_muted` / `kira_exec_cache_lookup` → (on miss: verify fs-verity/SHA-256 + Ed25519 policy and `kira_exec_cache_store`) → if `ALLOW`, `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`.

---

## 5. Verification & Selftest Plan (for Implementation Wave)

`kira_exec_cache_selftest()` validates 6 deterministic invariants without requiring root or external fixtures:
1. `_Static_assert` checks (`56B`, `96B`, `64B`, `7232B <= 8192B`).
2. Cache miss → store `ALLOW` → O(1) hit with exact 32-byte digest match.
3. Mutation invalidation: changing `ctime_ns`, `size_u64`, or `gen_u32` forces an immediate cache miss (anti-TOCTOU & anti-inode-reuse).
4. `kira_exec_cache_invalidate()` bumps `policy_epoch` and invalidates all 64 slots in O(1).
5. 4-way set-associative LRU eviction: inserting 5 distinct inodes mapping to the same set evicts the oldest `last_hit_ns` entry and increments `evictions == 1`.
6. Fail-closed mute-path checks: `/usr/lib/kira` prefix rejects `/usr/lib/kira_evil/bin`, rejects `uid != 0`, rejects `mode & 0022`, rejects non-`ST_RDONLY` mounts, and accepts only root-owned non-writable read-only matches.
