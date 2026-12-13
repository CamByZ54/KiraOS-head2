# RFC Wave 34 — Research-to-Code Synthesis Plan (`KiraOS v0.1.0-alpha`, Teams 1–4)

- **Date:** 2026-12-11
- **Status:** `CONDITIONAL GO` (10-Subagent Adversarial Cross-Check across Wave 34 Local Archive Studies 87–88, Wave 35 Live-Internet Cross-OS Studies 89–90, AI Cycle 12 Self-Reward Scoreboard Study 91, 347 `src/*.c` files, 6 ELF binaries, and live GitHub Actions logs)
- **Target Baseline (`main` @ `0802d137`):**
  - **6 Pure-C11 Binaries:** `1,492,280 B` (`1.423 MiB` / `4.000 MiB` hard cap; `2.577 MiB` headroom; zero 7th daemon)
  - **`build/kira-ai`:** `289,232 B` (`283 KiB`), strictly `libm.so.6` + `libc.so.6`
  - **Live CI Status (`ReetuBaj/KiraOS`):**
    - `KiraOS v0.1.0-alpha CI` (run `48800622398`): **PASS** (`418` QA checks, `204/204` `kira-security-gate.sh`)
    - `KiraOS Build, Visual QA & Bootable UEFI ISO` (run `48800622457`): **FAIL** (`scripts/kira-build-iso.sh:682` `[FAIL] Manifest target must not be a symlink: .../rootfs/etc/os-release` caused by Debian Bookworm `base-files` shipping `/etc/os-release -> ../usr/lib/os-release` and `>` redirection dereferencing it).

## Executive Synthesis: Wave 34 Team 1–4 Concrete Build Scope

| Team | Modules & Fixes Promoted into Wave 34 | Target Binary / Files | Reconciled Delta | Key Gate / Prerequisite |
|---|---|---|---|---|
| **Team 1A** (Kernel / Init) | `N117 Kira-JetBoard` (`91/100`) + `N119 Kira-UringSched` (`87/100`) | `kira-init`, `kira-run` | `+14.2 KiB` ELF, `0 B` BSS | Reuse `kira_mglru_psi.c` & `kira_scx_watch.c`; zero stutter during gaming |
| **Team 1B** (Apple Security) | `N115 Kira-TCC-Gate` (`89/100`) + `N118 Kira-EnclaveKey` (`89/100`); `N114` deferred | `kira-run`, `kira-ctl`, `kira-init`, `kira-pkg` | `+18.1 KiB` ELF, `0 B` BSS | Landlock V6 + graceful Debian 12 fallback + `kira-security-gate.sh` checks |
| **Team 2** (Compositor / UX) | `N116 Kira-LayerTree` (`87/100`) + Apple/TCC UX in `shell/` (`N108` MTR v2 deferred) | `kira-compositor`, `shell/*` | `+8.0 KiB` ELF, `0 B` BSS | Hard `<= 6,144 B` `.text` at `-O2`; keep `<= 16.6 ms` 60 Hz dual-core frame time |
| **Team 3A** (macOS/iOS Runtime) | **Phase 34A:** Fix P0/P1 audit defects in 7 Wave 33 Apple modules; **Phase 34B:** `N113 Kira-DyldCache` (`87/100`) | `kira-run`, `kira-ctl`, `src/kira_*` Apple modules | `+12.0 KiB` ELF, `0 B` BSS | Eliminate any mocks/gaps in Wave 33 Apple parsers; honest Darling/Mach-O boundary |
| **Team 3B** (Win/Android/Gaming) | `N103 Kira-ShimDB` (`89/100`) + `N120 Kira-BinderBox` (`87/100`) | `kira-run` | `+12.0 KiB` ELF, `-4 B` BSS | Per-PE shim table + 16 KiB-page Waydroid/binderfs profile |
| **Team 4A** (`kira-ai` Cycle 12) | `S2 Kira-SuffixSpec` (`79.0` `BUILD_NOW`) + `S6 Kira-XGramMask` (`79.7` `BUILD_NEXT`) + prefix-only `S3 Kira-RadixSinkKV` (`75.7`); **`S1`/`S4`/`S5`/`S7` excluded** | `kira-ai` | `<= +14 KiB` ELF, net BSS reduction via selftest heap move | `explicit_bzero` on session switch, `>131k` vocab `scratch_mask` fix, per-NS quotas |
| **Team 4B** (CI, ISO & DevEx) | Fix `scripts/kira-build-iso.sh` `rm -f` before `etc/os-release` write + explicit `-D_FORTIFY_SOURCE=3` in `Makefile` + README/OSS DevEx cleanup + selftest BSS hygiene | `Makefile`, `scripts/kira-build-iso.sh`, `README.md`, `docs/`, `tests/` | `0 B` bloat (net **`-318 KiB` BSS** cleanup available) | Turn **both** GitHub Actions workflows 100% GREEN |

---

## Section 1 — Team 1A: Core Kernel & Init (`N117 Kira-JetBoard`, `N119 Kira-UringSched`)

# Team 1 (Core Kernel / Init) — Wave 34 Research-to-Code Synthesis Plan (`N117` + `N119`)

- **Subagent:** Syn-1 (Team 1 Core Kernel/Init Synthesis)
- **Date:** 2026-12-11
- **Target Release:** KiraOS `v0.1.0-alpha` (6-binary architecture, **zero 7th binary**)
- **Primary Sources Audited:**
  - `docs/research/89_WAVE35_MACOS_IOS_LIVE_INTERNET_DYLD_APFS_TCC_QUARTZ_JETSAM_SEP_QNA.md` (`N117: Kira-JetBoard`, **91/100**)
  - `docs/research/90_WAVE35_LINUX7_ANDROID16_CHROMEOS_ALUMINIUM_OS_QNA.md` (`N119: Kira-UringSched`, **87/100**)
  - Live C11 codebase: `Makefile`, `src/kira_init.c`, `src/kira_cgroupv2.c`, `src/kira_mglru_psi.c`, `src/kira_visitrim.c`, `src/kira_iouring.c`, `src/kira_kabi612.c`, `src/kira_scx_watch.c`, `src/kira_landlock.c`, `scripts/kira-qa-suite.sh`

---

## 1. Real-Codebase Audit & Deduplication Baseline

Before writing a single line of Wave 34 C11, cross-checking the live repository against Studies 89–90 reveals **five critical ground-truth constraints** that must shape the implementation:

1. **Current `build/kira-init` Footprint & Link Graph (`Makefile` line 14):**
   - Binary size on disk: **`184,784 B`** (`180.45 KiB`), linking 87 `.c` files with:
     `gcc -std=c11 -O2 -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero -fcf-protection=full -Wl,-z,ibt,-z,shstk -Wl,-z,now -Wl,--gc-sections`.
   - Measured ELF sections (`size -A build/kira-init`): **`.text = 107,183 B`**, **`.rodata = 25,136 B`**, **`.data = 224 B`**, **`.bss = 69,344 B`**.
   - **Flat Source Layout:** KiraOS uses flat `src/kira_*.c` and `include/kira_*.h` (NOT `src/init/kira_jetboard.c` as drafted in Study 89).
2. **Supervisor Event Loop Reality (`src/kira_init.c:2011–2036`):**
   - `kira-init` currently drives its AF_UNIX supervisor loop with **`poll(&pfd, 1, KIRA_POLL_TICK_MS)`** (100 ms tick), **not** `epoll` and **not** a kernel `io_uring` loop.
   - Expanding `poll()` from `1` fd to `4` fds (`listen_fd`, `psi_mem_some_fd` with `POLLPRI`, `psi_mem_full_fd` with `POLLPRI`, `psi_cpu_some_fd` with `POLLPRI`) integrates both `N117` and `N119` with **zero event-loop rewrite** and **zero busy-polling**.
3. **Existing `N117` Overlap in `kira-init` (Reuse, Do Not Duplicate):**
   - `src/kira_mglru_psi.c` **already** implements `KIRA_MGLRU_ENABLE_MASK (0x0007U)`, `KIRA_MGLRU_MIN_TTL_MS (1000U)`, `kira_mglru_apply_live()`, `kira_psi_format_trigger()`, and `kira_process_mrelease_pidfd()`. `N117` **must call** `kira_mglru_apply_live()` and `kira_psi_format_trigger()` directly instead of re-implementing sysfs MGLRU/PSI formatting.
   - `src/kira_cgroupv2.c` **already** implements `kira_cg2_validate_relpath()`, `kira_cg2_build_path()`, `kira_cg2_parse_psi()`, and RFC-W20-T1-B 4-band `kira_cg2_jetsam_compute_tier()` / `kira_cg2_jetsam_select_victim()`. What is **missing** is the live 8-band iOS `RunningBoard`/`Jetsam` state machine: bounded assertion leases (`lease_expire_ns`), game coalition protection (`JB_FLAG_GAME_COALITION`), non-blocking `cgroup.freeze` + async `cgroup.events` (`frozen 1`) + 500 ms D-state abort, `O_NONBLOCK` `memory.high` reclaim, atomic `cgroup.kill`, and ghost-snapshot slot retention (`snap_slot` + `JB_OP_SNAPSHOT_REQ`).
   - `src/kira_visitrim.c` **already** maintains a 4 KiB sealed SHM page (`kira_vis_ledger_page_t`, 64 slots) for `kira-compositor` visibility -> `process_madvise(MADV_COLD/MADV_PAGEOUT)`. `N117` must coordinate with `visitrim` (skipping `process_madvise` on `JB_FLAG_FROZEN` slots to avoid redundant refault storms).
4. **Existing `N119` Overlap Across `kira-init`, `kira-ctl`, and `kira-run`:**
   - `src/kira_scx_watch.c` **already** reads `/sys/kernel/sched_ext/state` and `root/ops`, but is currently linked **only into `build/kira-ctl`**, not `build/kira-init`. Adding `src/kira_scx_watch.c` to `build/kira-init` in `Makefile` gives `N119` zero-duplication `sched_ext` state probing (`~0.6 KiB` `.text` already audited).
   - `src/kira_iouring.c` is a userspace SQ/CQ ring abstraction (no raw kernel `__NR_io_uring_setup` / `IORING_REGISTER_ZCRX_IFQ` / `IORING_REGISTER_BUFFERS_UPDATE` probes), while `src/kira_kabi612.c` **already** owns `kira_kabi_build_uring_cve_filter()` and `kira_kabi_validate_uring_restrictions()`.
   - `src/kira_landlock.c` (linked in `build/kira-run`) **already** implements Landlock ABI v6–v9 scope masks (`KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET`, `KIRA_LL_SCOPE_SIGNAL`). Therefore `N119` in Team 1 must **not** duplicate Landlock ruleset construction in `kira-init`; instead, Team 1 exposes the `kira_uring_sched` profile/probe API in `kira-init` and a thin `kira_us_run_prepare()` hook for `kira-run` that delegates Landlock ABI v6–v8 scoping directly to `kira_landlock.c`.

---

## 2. Concrete Team 1 Wave 34 Implementation Plan (`N117` + `N119`)

### 2.1 Exact New & Modified Files

| Action | File Path | Target Binary | Responsibility |
| :--- | :--- | :--- | :--- |
| **NEW** | `include/kira_jetboard.h` | `kira-init` | Public C11 API for `N117`: 8-band `kira_jb_band_t` constants, 64-byte `kira_jb_slot_t`, 4096-byte `kira_jb_state_t` (`_Static_assert` verified), 16-byte IPC wire structs (`JB_OP_FOCUS`, `JB_OP_LEASE`, `JB_OP_SNAPSHOT_REQ`), lifecycle & PSI trigger APIs. |
| **NEW** | `src/kira_jetboard.c` | `kira-init` | Clean-room `Kira-JetBoard`: `mmap`-backed 1-page state (`0 B` `.bss`), `POLLPRI` registration on `/proc/pressure/memory` (reusing `kira_psi_format_trigger()` + `kira_mglru_apply_live()`), 60-slot band arbiter, `openat()` cgroup v2 `cgroup.freeze` / `cgroup.events` (500 ms D-state watchdog abort) / `O_NONBLOCK` `memory.high` / `memory.low` / `cgroup.kill` / `oom_score_adj`, foreground 3 s runaway guard, and `kira_jetboard_selftest()`. |
| **NEW** | `include/kira_uring_sched.h` | `kira-init`, `kira-run` | Public C11 API for `N119`: immutable `.rodata` `kira_us_profile_t[3]` (`DESKTOP`, `DUALCORE_GAME`, `PRO_AUDIO`), stack-owned `kira_us_ctx_t` (`0 B` `.bss`), `io_uring` fixed-buffer + opportunistic `IORING_REGISTER_ZCRX_IFQ` (32 KiB -> 4 KiB fallback) probe, `sched_ext` BPF pinned-map / cgroupv2 fallback coordinator, ALSA non-batch check + PipeWire `256 <-> 512` hysteresis FSM, Linux 7.0 `rseq` slice-ext + `io_uring` cBPF probe. |
| **NEW** | `src/kira_uring_sched.c` | `kira-init`, `kira-run` | Clean-room `Kira-UringSched` implementation calling `kira_scx_watch_read()` (no duplicate sysfs parser), `kira_cg2_validate_relpath()`, raw `syscall(__NR_io_uring_register, ...)` / `syscall(__NR_bpf, ...)` guarded by `#ifdef` + `ENOSYS`/`EOPNOTSUPP` graceful degradation, and `kira_uring_sched_selftest()`. |
| **MOD** | `src/kira_init.c` | `kira-init` | (1) `#include "kira_jetboard.h"` and `#include "kira_uring_sched.h"`; (2) wire PSI `POLLPRI` fds into the existing `poll()` supervisor loop (`pfd[4]`) with stack-allocated `kira_us_ctx_t` and `mmap`'d `kira_jb_state_t *`; (3) register `kira_jetboard_selftest()` and `kira_uring_sched_selftest()` inside `kira_init_selftest()` (`RFC-W34-T1 PASS`). |
| **MOD** | `Makefile` | `kira-init`, `kira-run` | Add `src/kira_jetboard.c src/kira_uring_sched.c src/kira_scx_watch.c` to `build/kira-init`; add `src/kira_uring_sched.c src/kira_scx_watch.c` to `build/kira-run` (for `kira_us_run_prepare()`). Zero new binaries. |
| **NEW** | `tests/test_w34_t1_jetboard_uring.c` | QA harness | Standalone deterministic C11 unit + mock-sysfs/cgroupfs/procfs test suite exercising every `N117` and `N119` state transition, edge case, and failure path without requiring root or Linux 7.0 host kernel. |
| **MOD** | `scripts/kira-qa-suite.sh` | QA harness | Add `elif [[ "$base" == "test_w34_t1_jetboard_uring" ]]; then ...` linking `src/kira_jetboard.c`, `src/kira_uring_sched.c`, `src/kira_scx_watch.c`, `src/kira_mglru_psi.c`, `src/kira_cgroupv2.c`, `src/kira_crypto.c` under `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`. |

### 2.2 Detailed Module Design

#### A. `N117: Kira-JetBoard` (`include/kira_jetboard.h`, `src/kira_jetboard.c`)
- **Single-Page State (`4,096 B`, `0 B` `.bss`):**
  - `kira_jb_slot_t`: exact 64 bytes (`_Static_assert(sizeof(kira_jb_slot_t) == 64U, ...)`), 60 slots = `3,840 B` + `256 B` header (`kira_jb_hdr_t`: magic, version, active_slots, fg_slot_idx, psi_some_fd, psi_full_fd, fg_stall_start_ns, total_ram_kib, zram_used_pct, counters) = **`4,096 B`** (`_Static_assert(sizeof(kira_jb_state_t) == 4096U, ...)`).
  - Allocated via `mmap(NULL, 4096U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)` (or sealed `memfd` via `kira_vis_shm_create_sealed()` when sharing read-only telemetry with `kira-compositor`).
- **8-Band Deterministic Policy Table (`.rodata`, `8 × 16 B = 128 B`):**
  - Maps `JB_BAND_IDLE (0)` (`oom_score_adj = +900`) through `JB_BAND_FROZEN_SNAP (50)` (`+400`), `JB_BAND_MEDIA_AUDIO (70)` (`+150`), `JB_BAND_FG_SUPPORT (85)` (`-200`), `JB_BAND_FOREGROUND (100)` (`-500`), `JB_BAND_CRITICAL (190)` (`-1000`).
  - Game coalition (`JB_FLAG_GAME_COALITION`): elevates foreground game (`100`) and paired helper (`85`, e.g., `wineserver`/DXVK/audio bridge) with `memory.low = 65%` RAM (4 GiB) or `70%` RAM (8 GiB).
- **Non-Blocking Freeze + Reclaim + Evict Pipeline:**
  1. **Boot Init:** Calls `kira_mglru_apply_live()` (`0x0007`, `min_ttl_ms = 1000`) and opens `/proc/pressure/memory` (`O_RDWR | O_NONBLOCK | O_CLOEXEC`) twice, writing triggers formatted by `kira_psi_format_trigger()` (`some 70000 1000000` and `full 100000 1000000`).
  2. **Trigger A (`some` stall) / Lease Expiry:** Picks lowest-band unfrozen slot (`< JB_BAND_MEDIA_AUDIO`, oldest `last_focus_ns`), emits 16-byte `JB_OP_SNAPSHOT_REQ` to compositor socket (`MSG_DONTWAIT`), writes `"1"` to `openat(cg_dirfd, "cgroup.freeze", O_WRONLY | O_CLOEXEC)`, sets `JB_FLAG_FREEZING` + `freeze_start_ns`.
  3. **Async Freeze Completion & D-State Guard:** On subsequent ticks (or `cgroup.events` poll), parses `frozen 1` -> clears `JB_FLAG_FREEZING`, sets `JB_FLAG_FROZEN`, promotes band to `JB_BAND_FROZEN_SNAP (50)`, and writes target cap to `openat(cg_dirfd, "memory.high", O_WRONLY | O_NONBLOCK | O_CLOEXEC)` (bypassing synchronous PID 1 reclaim; MGLRU ages frozen PTEs to `zram` passively). If `frozen 1` is not reached within **500 ms**, aborts (`cgroup.freeze = 0`) and sets a 30 s unfreezable cooldown.
  4. **Trigger B (`full` stall) / `zram >= 90%`:** Walks bands strictly bottom-up (`0 -> 20 -> 30 -> 50`, tie-break oldest `last_focus_ns`, then largest `rss_kib`), writes `"1"` to `openat(cg_dirfd, "cgroup.kill", O_WRONLY | O_CLOEXEC)`, marks `JB_FLAG_EVICTED_SNAP` while preserving `snap_slot` for instant click-to-relaunch. If Trigger B fires continuously for `> 3 s` with zero lower-band slots remaining, drops foreground `memory.low = 0` and performs clean foreground `cgroup.kill` to prevent hard lockup.

#### B. `N119: Kira-UringSched` (`include/kira_uring_sched.h`, `src/kira_uring_sched.c`)
- **Zero-BSS Stack Context (`kira_us_ctx_t`, `<= 256 B` on `kira-init` stack) + Immutable `.rodata` Profile Table (`3 × 64 B = 192 B`):**
  - `KIRA_PROF_DESKTOP (0)`, `KIRA_PROF_DUALCORE_GAME (1)`, `KIRA_PROF_PRO_AUDIO (2)`.
- **Four Decoupled, Testable Sub-Functions:**
  1. `kira_us_probe_uring(int ring_fd, uint32_t if_idx, uint32_t *out_caps)`: Probes fixed-buffer registration (`IORING_REGISTER_BUFFERS_UPDATE`) and opportunistically probes Linux 6.15+/7.0 `IORING_REGISTER_ZCRX_IFQ` (`rx_buf_len = 32768`, falling back to `0` / 4 KiB, then `MULTISHOT` on `EOPNOTSUPP`/`ENOSYS`). Zero `liburing` dependency.
  2. `kira_us_scx_and_cgroup_apply(const char *sys_root, const char *cg_root, const char *bpf_map_path, kira_us_prof_id_t prof, uint32_t game_tgid, kira_us_apply_res_t *out)`: Calls `kira_scx_watch_read(sys_root, &st)`. If `st.available && strcmp(st.state, "enabled") == 0` and `bpf_map_path` opens via `bpf(BPF_OBJ_GET)`, updates the 8-byte `{prof_id, game_tgid}` map entry; otherwise (or on `scx` watchdog ejection) writes deterministic `cpu.weight` (`game=300, audio=200, bg=10`) and `cpu.max` (`bg=15000 100000`) via validated cgroupv2 paths.
  3. `kira_us_pw_quantum_guard(kira_us_ctx_t *ctx, const char *asound_hw_params, bool cpu_psi_tripped, uint32_t xrun_count, uint64_t now_ns)`: Checks `hw_params` for non-batch DMA eligibility before allowing `disable-batch=true`, enforces PipeWire `min.quantum = 256/48000` (`5.33 ms`) floor in `DUALCORE_GAME`, and runs the hysteresis FSM (`256 -> 512` for 5 s cooldown on CPU PSI `some 150000 1000000` or XRUN delta > 0).
  4. `kira_us_run_prepare(kira_us_prof_id_t prof, bool legacy_x11_abstract, kira_us_run_plan_t *out)` (for `kira-run`): Probes Linux 7.0 `rseq` time-slice extension support, selects the 18-insn `.rodata` `io_uring` cBPF opcode allowlist (coordinating with `kira_kabi612.c`), and outputs the `PIPEWIRE_LATENCY` string + Landlock ABI v6–v8 scope mask for `kira_landlock.c` (zero Landlock code duplication).

---

## 3. Exact `.text` / `.rodata` / `.bss` Byte Budgets

| Component / Symbol Group | Target Binary | `.text` Budget | `.rodata` Budget | `.bss` Budget |
| :--- | :--- | ---: | ---: | ---: |
| **Baseline `build/kira-init`** (measured `size -A`) | `kira-init` | `107,183 B` | `25,136 B` | `69,344 B` |
| `N117`: `kira_jetboard.c` (PSI reg, 60-slot arbiter, `openat` freeze/reclaim/kill, IPC, selftest) | `kira-init` | `<= 4,800 B` (`4.69 KiB`) | `<= 384 B` | **`0 B`** |
| `N119`: `kira_uring_sched.c` (probe, `scx`/cgroupv2 apply, PW hysteresis FSM, selftest) | `kira-init` | `<= 3,400 B` (`3.32 KiB`) | `<= 512 B` | **`0 B`** |
| `N119`: `kira_scx_watch.c` (shared link into `kira-init`) | `kira-init` | `~620 B` (`0.61 KiB`) | `~160 B` | **`0 B`** |
| `kira_init.c` `poll()` 4-fd + selftest glue | `kira-init` | `<= 420 B` (`0.41 KiB`) | `~128 B` | **`0 B`** |
| **Total Team 1 Wave 34 Delta (`N117` + `N119` in `kira-init`)** | **`kira-init`** | **`<= 9,240 B` (`9.02 KiB`)** | **`<= 1,184 B`** | **`0 B`** |
| **Projected `build/kira-init` Post-Wave 34** | **`kira-init`** | **`~116,423 B` (`113.7 KiB`)** | **`~26,320 B`** | **`69,344 B` (+0 B)** |
| **Projected `build/kira-init` On-Disk Size** | **`kira-init`** | **~`195,500 B` (`+10.7 KiB` from `184,784 B`)** | — | — |
| `N119` launcher hook (`kira_us_run_prepare`) in `kira-run` | `kira-run` | `<= 1,560 B` (`1.52 KiB`) | `<= 256 B` | **`0 B`** |

- **Per-invention ceiling check:** `N117` (`4.69 KiB <= 6.00 KiB` `.text`, `0 B` `.bss`), `N119` combined (`3.32 + 1.52 = 4.84 KiB <= 6.00 KiB` `.text`, `0 B` `.bss`), zero 7th binary, keeping total 6-binary footprint at `~1.434 MiB` (`< 36%` of the `4.000 MiB` hard cap).

---

## 4. GCC 15 `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Werror` Safety Checklist

Compiling cleanly under **GCC 15** with `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -fstack-clash-protection -ftrivial-auto-var-init=zero -fcf-protection=full` requires **six explicit C11/Fortify fixes** over the raw research drafts:

1. **Eliminate C23 Enum Syntax (Critical Catch from Study 89):**
   - Study 89 drafted `typedef enum : uint8_t { ... } kira_jb_band_t;`. Under GCC 15 `-std=c11 -Werror`, fixed-underlying-type enums fail with `error: ISO C does not support specifying 'enum' underlying types before C23`.
   - **Fix:** Define `typedef uint8_t kira_jb_band_t;` with `enum { JB_BAND_IDLE = 0U, ... };` and store `uint8_t band;` inside `kira_jb_slot_t`, preserving the exact 64-byte ABI layout (`_Static_assert(sizeof(kira_jb_slot_t) == 64U, ...)`).
2. **Avoid Packed-Member Unaligned Pointer UB:**
   - Do **not** use `__attribute__((packed))` on `kira_jb_slot_t`. Order fields by descending alignment (`uint64_t` -> `uint32_t`/`int32_t` -> `uint16_t` -> `uint8_t`) with explicit `uint8_t _pad[18]` so natural C11 alignment equals **64 bytes exact** with zero `-Waddress-of-packed-member` warnings.
3. **`_FORTIFY_SOURCE=3` Dynamic Object-Size & `open`/`openat` Compliance:**
   - Always pass explicit `mode_t` when `O_CREAT` is used, and pass only 2/3 args cleanly without variadic macros.
   - Check every `snprintf()` return value (`if (n < 0 || (size_t)n >= sizeof(buf)) return -ENOSPC;`) and never pass dynamic/non-provable buffer sizes to `memcpy()`/`read()` without bounding against `sizeof(dst)` so `__builtin_dynamic_object_size(..., 1)` never aborts at runtime or emits `-Wstringop-overflow`.
   - Never ignore `write()` / `read()` / `ftruncate()` return values (`-Werror=unused-result` under `_FORTIFY_SOURCE=3`).
4. **Feature-Test Macros & Kernel UAPI Header Isolation:**
   - Place `#define _GNU_SOURCE` at line 1 of `.c` files (for `openat`, `O_PATH`, `O_CLOEXEC`, `O_NOFOLLOW`, `syscall`, `clock_gettime`, `MAP_ANONYMOUS`).
   - Do **not** rely on `<linux/io_uring.h>` or `<linux/bpf.h>` having Linux 6.15/7.0 structs on Debian 12/13 build hosts; define guarded local ABI mirrors (`#ifndef IORING_REGISTER_ZCRX_IFQ` -> `struct kira_io_uring_zcrx_ifq_reg`) with `_Static_assert` on struct sizes so GCC 15 compiles identically on Linux 6.1, 6.12, and 7.0 headers.
5. **Strict `0 B` `.bss` Enforcement:**
   - Zero file-scope mutable statics or globals in `src/kira_jetboard.c` and `src/kira_uring_sched.c`. All lookup tables (`jb_band_table`, `kira_us_profiles`, `kira_us_cbpf_insns`) must be `static const` (`.rodata`). Verified via `nm -S --size-sort build/kira_jetboard.o` showing zero `B`/`b`/`C` symbols.
6. **Symlink & Path-Traversal Hardening (`O_NOFOLLOW | O_CLOEXEC`):**
   - Every sysfs/procfs/cgroupfs write uses `openat(dirfd, leaf, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)` after `kira_cg2_validate_relpath()`, preventing TOCTOU symlink redirection in `/sys/fs/cgroup/kira/`.

---

## 5. Unit & QA Verification Plan

1. **New Standalone Test Binary (`tests/test_w34_t1_jetboard_uring.c`):**
   - **Mock `cgroupfs`/`sysfs`/`procfs` harness** (`mkdtemp("/tmp/kira_w34_t1_XXXXXX")`):
     - `T1`: `kira_jb_state_t` size (`4096 B`), `kira_jb_slot_t` size (`64 B`), 0 B `.bss` invariant.
     - `T2`: 8-band focus transition (`FOCUS -> 5s grace lease -> IDLE`), `JB_FLAG_GAME_COALITION` elevation (`oom_score_adj = -500` / `-200`, `memory.low` = 65% on 4 GiB / 70% on 8 GiB).
     - `T3`: Async freeze state machine (`cgroup.freeze = 1` -> `cgroup.events` `"frozen 1"` -> `O_NONBLOCK` `memory.high` write -> `JB_BAND_FROZEN_SNAP`) AND 500 ms D-state freeze-abort (`cgroup.freeze = 0` + 30 s cooldown).
     - `T4`: Trigger B bottom-up eviction (`IDLE -> BG_OPPORTUNISTIC -> BG_ACTIVE -> FROZEN_SNAP`) -> `cgroup.kill = 1` + `JB_FLAG_EVICTED_SNAP` retaining `snap_slot`, plus 3 s runaway foreground fallback kill.
     - `T5`: `N119` `kira_us_probe_uring()` graceful degradation (`EOPNOTSUPP`/`ENOSYS` -> fixed-buf/multishot), `sched_ext` enabled vs disabled/ejected cgroupv2 fallback (`cpu.weight`/`cpu.max`), and PipeWire `256 <-> 512` 5 s hysteresis FSM with ALSA `hw_params` batch vs non-batch gating.
     - `T6`: Negative/adversarial inputs (`NULL` pointers, `../` cgroup relpath injection, 61st slot overflow, `UINT64_MAX` timestamp wrap, invalid band IDs).
2. **In-Binary Selftest & CI Gates:**
   - `./build/kira-init --selftest` must print `[kira-init] RFC-W34-T1 PASS (N117_jetboard=ok N119_uring_sched=ok)`.
   - Compile check with `-D_FORTIFY_SOURCE=3 -std=c11 -O2 -Wall -Wextra -Werror`.
   - `scripts/kira-qa-suite.sh` (`make qa`) + ELF budget gate verifying `kira_jetboard.o` + `kira_uring_sched.o` have **`0 B` `.bss`** and combined `.text <= 10 KiB`.

---

## 6. Three Sharp Adversarial Self-Q&As

### Q1: Doesn't `N117` (`Kira-JetBoard`) directly overlap `kira_cgroupv2.c` (RFC-W20-T1-B jetsam), `kira_mglru_psi.c` (MGLRU/PSI), and `kira_visitrim.c` (visibility SHM trimmer) — risking double-reclaim thrashing and dead code?
- **Adversarial Reality Check:** Yes — if implemented naively as a parallel stack, `kira_visitrim` would call `process_madvise(MADV_PAGEOUT)` on a background app at the exact same moment `kira_jetboard` freezes it and lowers `memory.high`, causing redundant page-table walks and refault jitter on dual-core CPUs, while duplicating MGLRU/PSI formatting already in `kira_mglru_psi.c`.
- **Architectural Resolution:** Establish a strict **single-owner layering contract**:
  1. `kira_mglru_psi.c` remains the sole owner of MGLRU sysfs writes (`kira_mglru_apply_live()`) and PSI trigger string formatting (`kira_psi_format_trigger()`).
  2. `kira_cgroupv2.c` remains the sole owner of cgroup path validation (`kira_cg2_validate_relpath()`) and PSI text parsing.
  3. `kira_visitrim.c` handles **soft, active-background** `MADV_COLD`/`MADV_PAGEOUT` trimming during the 5-second grace window (`JB_BAND_BG_ACTIVE`), while `kira_jetboard.c` owns **hard lifecycle state** (focus leases, `cgroup.freeze`, `O_NONBLOCK` `memory.high`, `cgroup.kill`, and ghost snapshots) and suppresses `visitrim` once `JB_FLAG_FROZEN` is set.

### Q2: `kira_init.c` uses a 100 ms `poll()` tick (`KIRA_POLL_TICK_MS`), whereas Studies 89–90 assume an `epoll` / `io_uring` loop. Won't a 100 ms `poll()` tick add unacceptable latency to PSI spikes or steal dual-core CPU cycles during GTA V?
- **Adversarial Reality Check:** A 100 ms polling loop that *actively reads* `/proc/pressure/*` every 100 ms would indeed cause 10 wakeups/sec and up to 100 ms detection lag. However, Linux PSI triggers deliver **`POLLPRI` directly to `poll(2)`** as well as `epoll(7)`!
- **Architectural Resolution:** Register `psi_mem_some_fd`, `psi_mem_full_fd`, and `psi_cpu_some_fd` directly in `kira_init.c`'s `struct pollfd pfds[4]` with `.events = POLLPRI`. When a PSI stall crosses its threshold, the kernel wakes `poll()` **immediately in sub-millisecond time** (not waiting for the 100 ms timeout), and during normal GTA V gameplay with zero stall, `kira-init` performs **zero `/proc/pressure/*` reads** — keeping `kira-init` CPU overhead `< 0.02%` on a dual-core CPU without rewriting the audited supervisor loop.

### Q3: Could `N117`'s `cgroup.freeze` or `N119`'s `sched_ext`/PipeWire transitions actually *cause* a 1% low frame-time spike in GTA V on a 2-core iGPU laptop?
- **Adversarial Reality Check:** Yes — three specific failure modes could hurt 1% lows if unguarded: (1) freezing a Wine/Proton helper (`wineserver`, `dxvk` shader worker, or PipeWire bridge) stalls the main render thread; (2) synchronous `memory.reclaim` blocks PID 1; (3) mid-frame PipeWire quantum thrashing (`256 <-> 512`) or an aggressive `sched_ext` watchdog ejection causes a 30–80 ms stutter.
- **Architectural Resolution:**
  1. `JB_FLAG_GAME_COALITION` pins both the game cgroup (`JB_BAND_FOREGROUND = 100`) and its helper cgroup (`JB_BAND_FG_SUPPORT = 85`, `wineserver`/audio/XWayland) as **strictly unfreezable** with `memory.low` protection.
  2. `kira_jetboard` **never** calls synchronous `memory.reclaim` in PID 1; it uses `openat(..., "memory.high", O_WRONLY | O_NONBLOCK | O_CLOEXEC)` plus passive MGLRU aging.
  3. `kira_uring_sched` enforces a **5-second hysteresis cooldown** on PipeWire `256 -> 512` transitions (preventing oscillation), never drops below `256/48000` in `DUALCORE_GAME`, and keeps `cgroupv2` `cpu.weight`/`cpu.max` pre-applied so a `sched_ext` watchdog ejection to EEVDF produces zero policy discontinuity.

---

## Section 2 — Team 1B: macOS & iOS Security (`N115 Kira-TCC-Gate`, `N118 Kira-EnclaveKey`)

# Wave 34 Team 1 Synthesis — macOS/iOS Security Sprint (`N115: Kira-TCC-Gate`, `N118: Kira-EnclaveKey`, `N114: Kira-FirmSeal` Triage)

- **Subagent:** Syn-2 (Team 1 macOS/iOS Security Synthesis)
- **Date:** 2026-12-11
- **Baseline Verified:** KiraOS `v0.1.0-alpha` — 6 pure-C11 binaries (`1,492,280 B` / `1.423 MiB` total ELF vs. `4.000 MiB` cap; `2,702,024 B` headroom), `204/204` Security Gate (`scripts/kira-security-gate.sh`, 4,135 LOC, Checks 1–91b), Linux `6.12.105+` host kernel, zero 7th binary.

---

## 1. Cross-Check Against Live KiraOS Security Codebase (`src/`, `include/`, `Makefile`, `scripts/kira-security-gate.sh`)

Direct audit of Study 89 (`docs/research/89_WAVE35_MACOS_IOS_LIVE_INTERNET_DYLD_APFS_TCC_QUARTZ_JETSAM_SEP_QNA.md`) against the real repository reveals four concrete integration gaps and exact linkage boundaries:

| Study 89 Module | Score & Priority | Existing Repo Primitives Verified | Concrete Gaps Found in Live Code |
| :--- | :--- | :--- | :--- |
| **`N115: Kira-TCC-Gate`** | **89/100** (`BUILD_NOW` — Wave 34 T1 #1) | `src/kira_ios_sandbox.c` (298 LOC, 7 Apple entitlements, deny-dominant `kira_ios_sandbox_intersect`), `src/kira_landlock.c` (ABI v1–v9 + `kira_ll_prepare_enforcement`), `src/kira_portal_fd.c` (`openat2` + `SCM_RIGHTS` + `SO_PEERCRED`), `src/kira_seccomp.c`, `src/kira_seccomp_audit.c` (3,136 B BSS cap in `kira-init`), `src/kira_worm_ratchet.c`, `src/kira_proc_maps.c`, `src/kira_ed25519.c`. | 1. `src/kira_run.c:2181` (`kira_landlock_enforce_ex`) only populates 2-field `{handled_access_fs, handled_access_net}` (ABI v4 max) and **never wires `attr.scoped` (ABI v6 IPC scope)** or `kira_ll_prepare_enforcement()`, even though `kira_ios_sandbox.c` sets `KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX \| SIGNAL` (only `kira_landlock_enforce_empty_v6` at line 2380 uses the 3-field ABI v6 struct).<br>2. `kira_ios_sandbox_policy_t` is evaluated statically (`kira_ios_sandbox_selftest`) with no runtime Ed25519-signed capability lease, no `kira-run` pre-`execveat` env-allowlist scrubber, and no `/proc/<pid>/maps` DSO check before `kira_portal_grant_fd()`.<br>3. `build/kira-init` (`Makefile:14`) links `kira_crypto.c`, `kira_worm_ratchet.c`, `kira_proc_maps.c`, `kira_seccomp_audit.c`, and `kira_tpm2.c`, but does **not** link `src/kira_ed25519.c` — whereas `kira-run`, `kira-pkg`, and `kira-ctl` already link `src/kira_ed25519.c`. |
| **`N118: Kira-EnclaveKey`** | **89/100** (`BUILD_NOW` — Wave 34 T1 #2) | `src/kira_tpm2.c` (`kira_tpm2_dev_open` `/dev/tpmrm0`, `Startup`, `GetRandom`, `PCR_Read`/`Extend`, PCR-11 cap, NV `0x01400401` anti-rollback in `kira-init` + `kira-ctl`), `src/kira_vault.c`, `src/kira_fido2_cbor.c`, `src/kira_passkey_ecdsa.c`, `src/kira_x509.c` (all linked in `kira-pkg`). | 1. `src/kira_tpm2.c` lacks `TPM2_StartAuthSession` (`0x176`), `TPM2_PolicyPCR` (`0x17F`), `TPM2_Create` (`0x153`), `TPM2_Load` (`0x157`), `TPM2_Unseal` (`0x15E`), `TPM2_Sign` (`0x15D`), `TPM2_Certify` (`0x148`), and `TPM2_FlushContext` (`0x165`), and currently uses empty PWAP (`TPM_RS_PW`) without salted session encryption.<br>2. `src/kira_vault.c` uses a flat 64-entry array with zero `SO_PEERCRED` + `exe_sha256` `keychain-access-groups` isolation or `kSecAttrAccessible*` lock-state classes. |
| **`N114: Kira-FirmSeal`** | **87/100** (`DEFER_TO_W35` — Stage after N115/N118) | `src/kira_dmverity.c`, `src/kira_ota_verity_bundle.c`, `src/kira_overlay.c`, `src/kira_fs_atomic.c`, `src/kira_btrfs.c` (already in `kira-init` / `kira-pkg`). | `kira-init` already has `dm-verity` and OTA verity bundle primitives; adding `/etc/kira/firmlinks.tbl` + `open_tree`/`move_mount` + `FICLONE` checkpoints requires initramfs + ISO partition layout changes (`scripts/kira-initramfs-stage.sh`, `scripts/kira-build-iso.sh`). Keeping `N114` cleanly staged for Wave 35 avoids destabilizing the Wave 34 security sprint while `N115` + `N118` ship end-to-end with zero stubs. |

### Current 6-Binary ELF Baseline (`size build/kira-*` & `stat -c%s`)

| Binary | File Size (B) | `.text` (B) | `.data` (B) | `.bss` (B) | Wave 34 T1 Target Role |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `build/kira-init` | 184,784 | 157,523 | 1,576 | 69,344 | `N115` audit sink (`kira_seccomp_audit` + `kira_worm_ratchet` TCC violation ingestion) & boot-time `KIRA_TCC_SYS_KEY` seal |
| `build/kira-run` | 329,776 | 287,058 | 5,152 | 1,160 | `N115` pre-`execveat` env scrub, `kira_ios_sandbox` -> Landlock V6 `attr.scoped` wiring, `kira_tcc_gate` client & helper-manifest check |
| `build/kira-ctl` | 248,824 | 216,132 | 1,720 | 69,696 | `N115` privileged TCC broker (peer attest + Ed25519 grant + WORM ratchet) & `N118` TPM 2.0 `/dev/tpmrm0` key/sign/certify broker |
| `build/kira-pkg` | 205,272 | 181,796 | 1,344 | 48 | `N118` `kira_enclavekey.c` (Access Group ACL resolver, `.kek` v1 dual-key store, offline `Kira-AppAttest` CBOR builder) |
| `build/kira-ai` | 289,232 | 250,053 | 2,936 | 199,840 | Untouched (pure C11 + `-lm` invariant preserved) |
| `build/kira-compositor` | 234,392 | 195,383 | 3,804 | 49,152 | Untouched in T1 (Team 2 wires SAS modal `evdev` HMAC hook against `include/kira_tcc_gate.h` wire contract) |
| **Total (6 Binaries)** | **1,492,280** | **1,287,945** | **16,532** | **389,240** | **Strict 6-binary invariant; `2.577 MiB` headroom under `4.000 MiB` cap** |

---

## 2. Concrete Wave 34 Team 1 macOS/iOS Security Sprint Plan

### Sprint Priority 1: `N115` (`Kira-TCC-Gate`) Wired into `kira-init` + `kira-run` + `kira-ctl` + `kira-ios-sandbox`

#### Exact Files to Create / Modify
1. **New Header:** `include/kira_tcc_gate.h` — `_Static_assert`-locked wire, subject, grant, helper-delegation, and audit-record contracts (`0 B` `.bss`).
2. **New Source:** `src/kira_tcc_gate.c` — Pure C11, zero heap, zero static mutable globals (`0 B` `.bss`), compiled into `build/kira-run`, `build/kira-ctl`, and (audit/verify slice via `--gc-sections`) `build/kira-init`.
3. **Modify `src/kira_ios_sandbox.c` & `include/kira_ios_sandbox.h`:**
   - Add `kira_ios_sandbox_to_tcc_cap_mask(const kira_ios_sandbox_policy_t *p)` mapping `KIRA_IOS_PORTAL_CAMERA_FD | MIC_FD | FILES_RO_FD | KEYCHAIN_FD` deterministically onto `KIRA_TCC_CAP_*` bits (deny-dominant: any bit in `portal_cap_deny` hard-clears the corresponding TCC capability).
   - Add `kira_ios_sandbox_to_landlock_ruleset(const kira_ios_sandbox_policy_t *p, const char *container_root, int kernel_abi, bool require_landlock, kira_ll_ruleset_t *out_rs, kira_ll_abi_plan_t *out_plan)` bridging `kira_ios_sandbox_policy_t` directly into `kira_ll_prepare_enforcement()`.
4. **Modify `src/kira_run.c`:**
   - Upgrade `kira_landlock_enforce_ex()` (`src/kira_run.c:2181`) from the 2-field ABI v4 struct to the 3-field ABI v6 `{ handled_access_fs, handled_access_net, scoped }` struct, delegating ABI negotiation to `kira_ll_prepare_enforcement()`, setting `attr_size` dynamically (`8 B` for ABI v1–v3, `16 B` for v4–v5, `24 B` for v6+), and passing `kira_ll_select_restrict_flags()` to `landlock_restrict_self`.
   - Wire `kira_tcc_scrub_env_exec()` on the Apple/iOS/sandboxed launch path before `execveat(exe_fd, "", argv, clean_envp, AT_EMPTY_PATH)` with a strict 6-key `.rodata` allowlist (`PATH`, `HOME`, `XDG_RUNTIME_DIR`, `LANG`, `TERM`, `WAYLAND_DISPLAY`), unconditionally stripping `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH`, `PYTHONHOME`, `PYTHONPATH`, `NODE_OPTIONS`, and all `DYLD_*`.
   - Wire `kira_tcc_selftest()` into `kira-run --selftest` (`RFC-W34-T1`).
5. **Modify `src/kira_init.c`:**
   - Add `kira_tcc_audit_ingest_record()` bridge into `kira_seccomp_audit` + `kira_worm_ratchet` so PID 1 records `KIRA_TCC_EV_HIJACK_BLOCK` / `KIRA_TCC_EV_HELPER_DENY` events into the forward-secure WORM epoch ledger and triggers `kira_sa_record_event()` quarantine on repeated TCC violation bursts (`>= 5` within `60 s`).
   - Wire `kira_tcc_init_selftest()` into `kira-init --selftest` (`RFC-W34-T1`).
6. **Modify `src/kira_ctl_main.c`:**
   - Wire `kira_tcc_gate_authorize()` (peer attestation via `SO_PEERCRED` + `pidfd_open` + `/proc/<pid>/stat` `starttime` + `/proc/<pid>/maps` `kira_proc_maps` executable-mapping check + constant-time `sas_hmac16` check + `kira_ed25519_sign` + `kira_worm_ratchet` append) and expose `kira-ctl tcc-status --json`.
7. **New Test:** `tests/test_w34_t1_tcc_gate.c` — Standalone host unit test covering env-scrubbing, deny-dominant `kira_ios_sandbox` -> TCC intersection, Landlock V6->V3 degradation matrix, helper-manifest allow/deny, forged SAS HMAC rejection, and expired lease rejection.

#### Exact Struct Contracts (`include/kira_tcc_gate.h`)
```c
#define KIRA_TCC_MAGIC           0x4B544343U /* "KTCC" */
#define KIRA_TCC_VERSION         1U
#define KIRA_TCC_MAX_HELPERS     4U
#define KIRA_TCC_MAX_TTL_SEC     86400U
#define KIRA_TCC_SCREEN_MAX_TTL  3600U
#define KIRA_TCC_JIT_MAX_TTL     300U

#define KIRA_TCC_CAP_CAMERA      (1U << 0)
#define KIRA_TCC_CAP_MIC         (1U << 1)
#define KIRA_TCC_CAP_SCREEN      (1U << 2)
#define KIRA_TCC_CAP_SYSAUDIO    (1U << 3)
#define KIRA_TCC_CAP_FILES_RO    (1U << 4)
#define KIRA_TCC_CAP_FILES_RW    (1U << 5)
#define KIRA_TCC_CAP_KEYCHAIN    (1U << 6)
#define KIRA_TCC_CAP_INPUT_INJ   (1U << 7)   /* Mutually exclusive with SAS */

#define KIRA_TCC_FLAG_ONE_SHOT       (1U << 0)
#define KIRA_TCC_FLAG_HELPER_DELEG   (1U << 1)
#define KIRA_TCC_FLAG_JIT_DEGRADED   (1U << 2)

typedef struct {
    uint8_t  exe_sha256[32];    /* SHA-256 of openat2-verified executable FD */
    uint8_t  dyn_digest[16];    /* Truncated SHA-256 of PT_DYNAMIC + DT_NEEDED */
    uint32_t uid;
    uint32_t pid;
    uint64_t proc_starttime;    /* /proc/<pid>/stat field 22 */
} kira_tcc_subject_t;
_Static_assert(sizeof(kira_tcc_subject_t) == 64U, "kira_tcc_subject_t == 64B");

typedef struct {
    uint8_t  helper_sha256[32]; /* Pinned child helper binary digest */
    uint32_t sub_cap_mask;      /* Strict subset of parent cap_mask */
    uint32_t flags;             /* Must never grant KEYCHAIN or FILES_RW blindly */
} kira_tcc_helper_rule_t;
_Static_assert(sizeof(kira_tcc_helper_rule_t) == 40U, "kira_tcc_helper_rule_t == 40B");

typedef struct {
    uint32_t magic;             /* KIRA_TCC_MAGIC */
    uint16_t version;           /* KIRA_TCC_VERSION */
    uint16_t flags;             /* KIRA_TCC_FLAG_* */
    uint32_t cap_mask;          /* Granted KIRA_TCC_CAP_* subset */
    uint32_t ttl_sec;           /* Bounded by KIRA_TCC_MAX_TTL_SEC */
    uint64_t issued_mono_ns;
    uint64_t expires_mono_ns;
    uint8_t  subject_sha256[32];
    uint8_t  scope_nonce[16];   /* Single-use CSPRNG challenge */
    uint8_t  sas_hmac16[16];    /* HMAC-SHA256(sas_key, subj||cap||nonce||hw_seq)[0..15] */
    uint8_t  ed25519_sig[64];   /* RFC 8032 sig over bytes [0..95] */
} kira_tcc_grant_t;
_Static_assert(sizeof(kira_tcc_grant_t) == 160U, "kira_tcc_grant_t == 160B");

typedef struct {
    uint8_t  event_kind;        /* 1=GRANT, 2=DENY, 3=REVOKE, 4=HIJACK_BLOCK, 5=HELPER_DENY */
    uint8_t  decision;          /* 0=DENY, 1=ALLOW */
    uint16_t flags;
    uint32_t cap_mask;
    uint32_t ttl_sec;
    uint32_t pid;
    uint64_t mono_ns;
    uint8_t  exe_sha256_prefix[16];
    uint8_t  sas_hmac_prefix[8];
    uint8_t  sig_prefix[16];
} kira_tcc_audit_rec_t;
_Static_assert(sizeof(kira_tcc_audit_rec_t) == 64U, "kira_tcc_audit_rec_t == 64B");
```

---

### Sprint Priority 2: `N118` (`Kira-EnclaveKey`) — Stub-Free TPM 2.0 + Keychain Access Groups Path

#### Exact Files to Create / Modify
1. **Modify `include/kira_tpm2.h` & `src/kira_tpm2.c` (`kira-ctl` + `kira-init`):**
   - Add TCG Part 2 command codes (`KIRA_TPM2_CC_START_AUTH_SESS = 0x00000176u`, `POLICY_PCR = 0x0000017Fu`, `CREATE = 0x00000153u`, `LOAD = 0x00000157u`, `UNSEAL = 0x0000015Eu`, `SIGN = 0x0000015Du`, `CERTIFY = 0x00000148u`, `FLUSH_CONTEXT = 0x00000165u`) and NV indices (`KIRA_EK_NV_BIO_EPOCH_IDX = 0x01400402u`, `KIRA_EK_NV_ASSERT_CTR_IDX = 0x01400403u`).
   - Implement real big-endian wire encoders/decoders and `/dev/tpmrm0` transceive execution (plus deterministic `"mock://enclave"` software-TPM path in `kira_tpm2_exec_command()` for CI/selftest without hardware TPM) — **zero stubs, zero `return 0` placeholders**.
   - Implement salted HMAC/Policy session framing (`TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT`) for `WHEN_PASSCODE_SET_THIS_DEV` and `WHEN_UNLOCKED_THIS_DEV` so `authValue` never crosses discrete LPC/SPI TPM buses in plaintext; always issue `TPM2_FlushContext` in a cleanup path to prevent `TPM_RC_OBJECT_MEMORY (0x902)`.
2. **New Header & Source:** `include/kira_enclavekey.h` + `src/kira_enclavekey.c` (linked into `build/kira-pkg` and `build/kira-ctl`; `0 B` `.bss`):
   - Implements `kira_ek_resolve_access_group()` (`SO_PEERCRED` + `/proc/<pid>/exe` `fstat`/SHA-256 + Ed25519 manifest lookup; fail-closed `-ENOENT` if requested group is absent from signed entitlements).
   - Implements `kira_ek_record_seal()` / `kira_ek_record_verify()` for the exact 1,024-byte packed `.kek` v1 record (`KIRA_EK_MAGIC = 0x4B454B31u`, HMAC-SHA256 authenticated metadata, `TPM2B_PUBLIC || TPM2B_PRIVATE` blobs, `pcr_mask = 0x00000895u` covering PCRs `{0, 2, 4, 7, 11}`).
   - Implements `kira_ek_build_appattest_cbor()` reusing `src/kira_fido2_cbor.c` and `src/kira_passkey_ecdsa.c` to pack offline-verifiable `fmt: "kira-tpm2-attest"` CBOR objects (`rpIdHash`, monotonic NV counter, `aaguid = "kiraenclave00001"`, `credentialId`, COSE ES256 pubkey, `TPMS_ATTEST` + AK signature).
3. **Modify `src/kira_pkg.c` & `src/kira_ctl_main.c`:**
   - Wire `kira_enclavekey_selftest()` into `kira-pkg --selftest` and `kira-ctl --selftest`; add `kira-ctl enclave-status --json` reporting TPM presence, SRK/AK handle readiness, and NV epoch index state.
4. **New Test:** `tests/test_w34_t1_enclavekey.c` — Tests `.kek` v1 round-trip, unauthorized `keychain-access-groups` fail-closed denial, `BIOMETRY_CURRENT_SET` epoch rotation invalidation, `TPM2_Create`/`Load`/`Sign`/`Certify`/`Flush` wire framing + `mock://enclave` execution, and offline CBOR `kira-tpm2-attest` verification.

#### Exact Struct Contracts (`include/kira_enclavekey.h`)
```c
#define KIRA_EK_MAGIC                0x4B454B31u /* "KEK1" */
#define KIRA_EK_VERSION              1u
#define KIRA_EK_SRK_HANDLE           0x81000001u
#define KIRA_EK_AK_HANDLE            0x81000002u
#define KIRA_EK_NV_BIO_EPOCH_IDX     0x01400402u
#define KIRA_EK_NV_ASSERT_CTR_IDX    0x01400403u
#define KIRA_EK_DEFAULT_PCR_MASK     0x00000895u /* PCRs 0, 2, 4, 7, 11 */

typedef struct __attribute__((packed)) {
    uint32_t magic;                  /* KIRA_EK_MAGIC */
    uint16_t version;                /* KIRA_EK_VERSION */
    uint8_t  prot_class;             /* kira_ek_class_t (1..5) */
    uint8_t  key_type;               /* 1=P256_SIGN, 2=P256_ECDH, 3=SEALED_SECRET */
    uint32_t acl_flags;              /* KIRA_EK_ACL_* */
    uint32_t pcr_mask;               /* Default KIRA_EK_DEFAULT_PCR_MASK */
    uint8_t  access_group_hash[32];  /* SHA256("KIRA-AG-v1" || access_group_str) */
    uint8_t  item_tag_hash[32];      /* SHA256(service || account || app_tag) */
    uint8_t  policy_digest[32];      /* Expected TPM2 PolicyPCR + PolicyNV digest */
    uint8_t  pubkey_x962[65];        /* 0x04 || X(32) || Y(32) */
    uint16_t tpm_pub_len;
    uint16_t tpm_priv_len;
    uint8_t  tpm_blobs[768];         /* TPM2B_PUBLIC || TPM2B_PRIVATE */
    uint8_t  record_hmac[32];        /* HMAC-SHA256(metadata_key, bytes[0..991]) */
} kira_ek_record_t;
_Static_assert(sizeof(kira_ek_record_t) == 1024U, "kira_ek_record_t == 1024B");
```

---

## 3. Exact `.text`, `.rodata`, and `.bss` Budgets (Makefile `-O2 -ffunction-sections -fdata-sections -Wl,--gc-sections`)

| Module & File | Linked Binaries (`Makefile`) | Est. `.text` Delta | Est. `.rodata` Delta | `.bss` Delta | Budget Cap & Margin |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `N115`: `src/kira_tcc_gate.c` + `kira_ios_sandbox.c` + `kira_run.c` V6 `scoped` wiring | `kira-run`, `kira-ctl`, `kira-init` (`--gc-sections` prunes unused paths per binary) | `~4,480 B` (`4.38 KiB`) | `~320 B` | **`0 B`** | `<= 6,144 B` `.text` (`+1,664 B` headroom) |
| `N118`: `src/kira_tpm2.c` extensions (Create/Load/Unseal/Sign/Certify/PolicyPCR/Flush) | `kira-ctl` (pruned in `kira-init` via `--gc-sections`) | `~2,560 B` (`2.50 KiB`) | `~192 B` | **`0 B`** | Combined `N118` `<= 6,144 B` `.text` (`+364 B` headroom) |
| `N118`: `src/kira_enclavekey.c` (AccessGroup ACL, `.kek` v1, offline CBOR AppAttest) | `kira-pkg`, `kira-ctl` | `~3,220 B` (`3.14 KiB`) | `~384 B` | **`0 B`** | Reuses `kira_fido2_cbor.c`, `kira_passkey_ecdsa.c`, `kira_vault.c` |
| **Total Wave 34 Team 1 Delta** | **4 Existing Binaries (0 7th binary)** | **`~10,260 B` (`10.02 KiB`)** | **`~896 B`** | **`0 B`** | **Total 6-binary ELF `~1.434 MiB <= 4.000 MiB` (`2.566 MiB` free)** |

---

## 4. New `scripts/kira-security-gate.sh` Assertions (Check 92a & Check 92b — `204 -> 206` Checks)

Appended directly after Check 91b (`scripts/kira-security-gate.sh:4125`) following the exact repo convention:

1. **Check 92a (Static, ABI, Zero-BSS & Zero-7th-Daemon Guardrails):**
   - Verify `include/kira_tcc_gate.h`, `src/kira_tcc_gate.c`, `include/kira_enclavekey.h`, `src/kira_enclavekey.c`, `tests/test_w34_t1_tcc_gate.c`, and `tests/test_w34_t1_enclavekey.c` exist.
   - Verify `Makefile` strictly defines exactly **6 binaries** (`BINS := build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-compositor build/kira-ctl`) and `ls build/kira-* | wc -l` equals `6`.
   - Verify `src/kira_run.c` `kira_landlock_enforce_ex()` wires `attr.scoped` + `kira_ll_prepare_enforcement()` (zero silent ABI v6 drop under `--require-landlock`), and `src/kira_tcc_gate.c` enforces `LD_PRELOAD`/`DYLD_` stripping and `O_CLOEXEC` / `MSG_CMSG_CLOEXEC` (no `p_responsible_pid` blind inheritance).
   - Verify `src/kira_tpm2.c` implements real `KIRA_TPM2_CC_CREATE` (`0x00000153u`), `KIRA_TPM2_CC_SIGN` (`0x0000015Du`), `KIRA_TPM2_CC_CERTIFY` (`0x00000148u`), `KIRA_TPM2_CC_FLUSH_CONTEXT` (`0x00000165u`), and `TPMA_SESSION_DECRYPT` (no plaintext PWAP for passcode/unlocked enclave classes).
   - Verify `nm -S build/kira-run build/kira-pkg build/kira-ctl build/kira-init | grep -E ' [bB] (kira_tcc_|kira_ek_)'` returns **empty** (`0 B` `.bss` strictly enforced).
2. **Check 92b (Live Selftest, CLI JSON & ELF Cap Guardrails):**
   - Run `./build/kira-run --selftest`, `./build/kira-init --selftest`, `./build/kira-pkg --selftest`, and `./build/kira-ctl --selftest` and assert exit `0` + `RFC-W34-T1` PASS banners (covering `kira_tcc_selftest`, `kira_tcc_init_selftest`, and `kira_enclavekey_selftest` including `mock://enclave`).
   - Run `./build/kira-ctl tcc-status --json` and `./build/kira-ctl enclave-status --json` and assert valid JSON with `landlock_abi_v6_scoped`, `zero_7th_daemon: true`, and `tpm2_enclave_ready`.
   - Assert 6-binary ELF total `<= 4,194,304 B` (`4.000 MiB`) and per-module `.text` deltas (`N115 <= 6,144 B`, `N118 <= 6,144 B`).

---

## 5. Three Sharp Adversarial Self-Q&As

### Q1 (Landlock V6 Fallback on Debian 12 / Linux 6.12 Kernels): *Debian 12 (Bookworm) ships Linux 6.1 LTS (Landlock ABI **v3**: FS + `FS_REFER` + `FS_TRUNCATE` only — no ABI v4 TCP net, no ABI v5 `FS_IOCTL_DEV`, no ABI v6 IPC `scoped`), whereas KiraOS targets Linux 6.12+ (Landlock ABI **v6**). When `kira_ios_sandbox.c` sets `landlock_abi_version = 6` and `landlock_ipc_scope = ABSTRACT_UNIX | SIGNAL`, won't `kira_ll_prepare_enforcement()` either brick every iOS/macOS app on Debian 12 or silently drop IPC/network isolation?*
**Answer:** This is a real hazard exposed directly by our code cross-check (`src/kira_landlock.c:164-174` vs. `src/kira_run.c:2181`). Passing a 24-byte `landlock_ruleset_attr` (`handled_access_fs + handled_access_net + scoped`) to Linux 6.1's `landlock_create_ruleset()` returns **`-EINVAL`/`-E2BIG`**, and `kira_ll_prepare_enforcement()` fails closed (`KIRA_LL_ERR_UNSUPPORTED_ABI`) when `require_landlock == true` and `kernel_abi < 6`. Wave 34 Team 1 resolves this deterministically with **zero silent downgrade**:
1. **Dynamic `attr_size` Negotiation:** `kira_landlock_enforce_ex()` queries `LANDLOCK_CREATE_RULESET_VERSION` once and passes `attr_size = 24` on Linux 6.12+ (ABI >= 6), `16` on Linux 6.7–6.11 (ABI 4–5), and `8` on Debian 12 / Linux 6.1 (ABI 1–3).
2. **Compensating Kernel Isolation on ABI < 6 (No Silent Gap):** When `kernel_abi < 6` (`plan.scope_degraded == true` or `plan.net_degraded == true`), `kira-run` enforces **mandatory compensating UserNS + PIDNS + NETNS + seccomp-bpf guards**:
   - Missing ABI v6 `LANDLOCK_SCOPE_SIGNAL` is compensated by `CLONE_NEWPID` (`KIRA_IOS_USERNS_UNSHARE_PID`, already in `KIRA_IOS_USERNS_BASE_ISOLATION`), preventing cross-sandbox `kill()`/`tgkill()`.
   - Missing ABI v6 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` is compensated by `CLONE_NEWNET` (`KIRA_IOS_USERNS_UNSHARE_NET`, because Linux abstract UNIX sockets are scoped to the network namespace!) whenever `landlock_net_allow == 0`, or by a seccomp-bpf `AF_UNIX` abstract-socket filter when client networking is enabled.
   - Missing ABI v4 TCP rules on Debian 12 (`kernel_abi == 3`) **still fail closed** when `--require-landlock` is set and the app requests `network.client`/`network.server` (preserving existing `kira_run.c:4557` security-gate invariants); on non-strict dev hosts (`!require_landlock`), `kira_tcc_gate` tags the grant `KIRA_TCC_FLAG_LL_DEGRADED` and logs an explicit warning into `kira_worm_ratchet`.

### Q2 (TCC Bypass via Helper Binaries): *On macOS, CVE-2025-4280 (Poedit bundled Python) and CVE-2025-4412 (Viscosity LaunchAgent) bypassed TCC because child helper binaries inherited the parent bundle's `p_responsible_pid` identity. If a sandboxed app under `Kira-TCC-Gate` spawns a bundled helper (or abuses `/usr/bin/env`, `python3`, or a `memfd` trampoline), how does Wave 34 Team 1 stop helper-based TCC escalation without breaking legitimate multi-process apps?*
**Answer:** `Kira-TCC-Gate` breaks every step of the macOS helper-inheritance chain:
1. **Zero Implicit Inheritance:** All portal `SOCK_SEQPACKET` FDs and granted device/file FDs are created with `O_CLOEXEC` / `MSG_CMSG_CLOEXEC`. `kira-ctl` **never** walks `/proc/<pid>/stat` PPID chains to inherit a parent's `kira_tcc_grant_t` — every connecting peer is attested strictly by its own `SO_PEERCRED` + `pidfd_open()` + `/proc/<pid>/exe` SHA-256 + `proc_starttime`.
2. **Signed, Narrowed Helper Manifest (`<= 4` Helpers):** A signed `.kira` package manifest may declare up to `KIRA_TCC_MAX_HELPERS` (4) pinned `kira_tcc_helper_rule_t` entries (`helper_sha256[32]`, `sub_cap_mask`). Even when declared, `sub_cap_mask` is intersected with the parent's active grant (`parent_cap & helper.sub_cap_mask`) and **hard-forbids delegating `KIRA_TCC_CAP_KEYCHAIN`, `KIRA_TCC_CAP_FILES_RW`, or `KIRA_TCC_CAP_INPUT_INJ`** to any child helper.
3. **Interpreter & Writable-DSO Rejection:** `kira_tcc_attest_peer()` runs `kira_proc_maps` on the helper itself, rejecting any executable mapping backed by user-writable paths, `(deleted)` inodes, or `memfd`, while `kira-run`'s pre-`execveat` 6-var allowlist strips `PYTHONHOME`, `PYTHONPATH`, `NODE_OPTIONS`, `LD_PRELOAD`, and `DYLD_*`. Any generic interpreter (`/usr/bin/python3`, `/bin/sh`) lacks a pinned single-purpose `helper_sha256` entry and fails closed with `KIRA_TCC_EV_HELPER_DENY` logged to `kira_worm_ratchet`.

### Q3 (Keeping Zero 7th Daemon): *macOS splits SIP/TCC/Keychain across 5+ daemons (`tccd` system/user, `securityd`, `syspolicyd`, `endpointsecurityd`, `amfid`), and Linux desktop stacks add `xdg-desktop-portal` + `xdg-document-portal` + `gnome-keyring-daemon`. How do we host both `N115` (`Kira-TCC-Gate`) and `N118` (`Kira-EnclaveKey`) inside KiraOS's 6 existing binaries without creating a 7th daemon, circular IPC deadlocks, or binary bloat?*
**Answer:** KiraOS's 6-binary privilege boundaries already map cleanly onto the exact trust domains needed — no 7th binary is required:
1. **Strict Acyclic Privilege Topology (Zero Deadlock):**
   - `kira-run` (unprivileged/sandboxed launcher) -> `kira-ctl` (privileged broker for `N115` TCC attestation/granting & `N118` `/dev/tpmrm0` hardware ops).
   - `kira-pkg` (package/keychain manager, `N118` `.kek` v1 metadata + CBOR `Kira-AppAttest`) -> `kira-ctl` (TPM2 hardware ops only).
   - `kira-ctl` -> `kira-init` (one-way WORM audit & seccomp/TCC violation quarantine ring; `kira-init` never blocks on `kira-ctl` or `kira-pkg`).
   - Because all edges are strictly acyclic (`{kira-run, kira-pkg} -> kira-ctl -> kira-init` and `kira-ctl -> kira-compositor` for SAS modal with a bounded 15 s timeout), no circular IPC deadlock can occur.
2. **Link-Time Dead-Code Elimination (`-ffunction-sections -fdata-sections -Wl,--gc-sections`):** `Makefile` already compiles every binary with section-level GC and `-Wl,-z,now`. Linking `src/kira_tcc_gate.c` into `kira-run`/`kira-ctl`/`kira-init` and `src/kira_enclavekey.c` into `kira-pkg`/`kira-ctl` emits **only the functions actually called by each binary** (`~10.02 KiB` total `.text` delta across all 4 binaries, `0 B` `.bss`), keeping the 6-binary total at `~1.434 MiB` (`35.8%` of the `4.000 MiB` cap) and verified automatically by Check 92a (`ls build/kira-* | wc -l == 6`).

---

## Section 3 — Team 2: macOS/Aluminium Compositor & Shell (`N116 Kira-LayerTree`)

# Wave 34 Team 2 Synthesis: macOS/Aluminium Compositor & Shell (`Kira-LayerTree` + Zero-Bloat Apple Badge & TCC UX)

- **Subagent:** Syn-3 (Team 2 — macOS/Aluminium Compositor & Shell Synthesis)
- **Date:** 2026-12-11
- **Target Release:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries `<= 4.000 MiB`, zero 7th daemon)
- **Research Inputs:** Study 89 (`N116: Kira-LayerTree`, `87/100`; `N115: Kira-TCC-Gate`, `89/100`) and Study 88 (`N108: Kira-ThemeIR`, `87/100`)

---

## 1. Ground-Truth Codebase Cross-Check (`kira-compositor`, `shell/`, `Makefile`)

Direct inspection of `/working_dir/c_a9eac48f2cc02d52/kiraos-os` surfaces four concrete discrepancies between research assumptions and the real shipped tree that shape the Wave 34 Team 2 build plan:

| Area | Actual Measured Repo State | Impact on Wave 34 Team 2 Plan |
| :--- | :--- | :--- |
| **`build/kira-compositor` ELF** | File size **`234,392 B`**; `size`: `.text = 195,383 B` (`190.8 KiB`), `.data = 3,804 B`, `.bss = 49,152 B` (`48.0 KiB`), `dec = 248,339 B`. | Hard cap for `N116` is **`<= 6,144 B` `.text` (`<= 6.0 KiB`)** and **`0 B` `.bss`** (`build/kira-compositor` `.text` stays `<= 201.5 KiB`, `.bss` stays strictly `49,152 B`). |
| **`Makefile` Compiler Flags** | Compiles with **`-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero`** (+ `-fcf-protection=full -Wl,-z,ibt,-z,shstk` on `x86_64`), linked with `-Wl,-z,now -Wl,--gc-sections ... -lm`. | Study 89 estimated `5,820 B` under `-Os -flto`; under real `-O2` without `-flto`, unrolled loops and inlined helpers expand by ~15–25%. `src/kira_layertree.c` must use compact table-driven integer loops and `static` non-inlined helpers so `-O2` `.text` stays `<= 6,144 B`. |
| **Spring & Glass Source Layout** | There are **no** `src/kira_spring*.c` or `src/kira_glass*.c` files. Spring physics live in `src/kira_anim.c` (`24,527 B`, IEEE-754 `float` RK4); glass/blur/WCAG live in `include/kira_glass_guard.h` (`18,145 B`, header-only 9-tap WCAG 2.2 AA/AAA scrim guard), `src/kira_blur.c` (`39,597 B`, Kawase/separable blur + thermal opaque bypass), `src/kira_expose_mica.c` (`11,454 B`, 1-shot WCAG-AA Mica tint + Exposé grid), and `src/kira_sdf_gfx.c` (`50,930 B`, freestanding zero-FPU `ksdf_*`). | `Kira-LayerTree` wires directly into `kcomp_fill_glass_wcag()` (`src/kira_compositor.c:485`), `ksdf_blur_rect()`, `kira_mica_sample_oneshot()`, `kira_damage.c`, `kira_wl_fifo_lock.c`, and `kira_scanout_ark.c`. No redundant float spring or duplicate WCAG LUT is added. |
| **`N108: Kira-ThemeIR` vs. Existing `N35: Kira-MTR`** | `src/kira_theme.c` (`24,084 B`) **already implements `N35 Kira-MTR`** (`kira_mtr_build_page()`, `kira_mtr_enforce_wcag_aa()`, `kira_mtr_publish_sealed_memfd()` using `memfd_create("kira-mtr-v1", MFD_CLOEXEC \| MFD_ALLOW_SEALING)` + `F_SEAL_*`, wired to `GET /api/theme/mtr`). | **Do not build a second competing 4 KiB theme slab.** Wave 34 Team 2 ships **`N116: Kira-LayerTree` (`BUILD_NOW`)** as the sole C11 compositor addition (`<= 6 KiB` `.text`, `0 B` BSS), and folds `N108: Kira-ThemeIR`'s 6-ecosystem ABI projection tables into `src/kira_theme.c` as an in-place **MTR v2** follow-up (`<= 1.8 KiB` incremental `.text`) once `N116` passes QA. |
| **`shell/` Architecture** | `shell/public/index.html` (`3,510 B`) + ES modules (`main.js`, `wm.js` `140 KiB`, `dock_topbar.js` `311 KiB`, `app_hub.js`, `app_settings.js`, etc.) + Node bridge `shell/server/kira_bridge.mjs` (`183 KiB`). Already ships `GET /api/apple-runtime`, `GET/POST /api/compositor/glass-guard`, `GET/POST /api/mic-pill`, `KIRA_PRIVACY_MASK` (`MIC: 2`, `CAMERA: 4`), `#dynamic-island`, `#topbar-mic-pill`, and `Z3 KiraWatchdogUX` glass modal sheets. | All macOS/iOS app badges, runtime origin pills, and TCC permission prompt sheets belong strictly in `shell/` (`wm.js`, `dock_topbar.js`, `desktop.css`, `kira_bridge.mjs`) — **`0 B` added to `build/kira-compositor`**. |

---

## 2. Concrete Wave 34 Team 2 Engineering Plan

### 2.1 Part A — `N116: Kira-LayerTree` in `build/kira-compositor` (`<= 6 KiB` `.text`, `0 B` `.bss`)

**Files:**
- **New:** `include/kira_layertree.h` (~160 LOC), `src/kira_layertree.c` (~430 LOC)
- **Edited:** `src/kira_compositor.c` (wire caller-owned `kira_lt_tree_t` into compositor frame loop + add `RFC-W34-T2` selftest block under `--selftest-t2`), `Makefile` (append `src/kira_layertree.c` to `build/kira-compositor` target).

#### Core Design & Zero-BSS State Ownership
1. **Strictly `0 B` `.bss` and `0 B` heap:** Zero file-scope mutable globals inside `src/kira_layertree.c`. A single `kira_lt_tree_t` (`9,240 B`, 64 fixed `kira_lt_node_t` entries x `144 B` + 24 B header) is owned by `kira_compositor.c`'s session/frame state (stack-allocated in `main()`'s run loop and passed by pointer to `kcomp_render_frame()` and `kira_lt_*` APIs — keeping `build/kira-compositor` `.bss` pinned at `49,152 B`).
2. **Integer-Only Q24.8 Symplectic Euler Springs (`kira_lt_tick`):**
   - 6 spring channels per node (`x, y, w, h, radius, opacity`) in `Q24.8` fixed-point (`int32_t cur_q8, vel_q8, tgt_q8`; `uint16_t stiff_q4 ∈ [16, 4096]`, `damp_q4 ∈ [8, 512]`).
   - Clamps `dt_us ∈ [1000, 33333]`, substeps at `4 ms` (`<= 4` substeps/frame), snaps to `tgt_q8` when `|tgt - cur| <= 64` (`0.25 px`) and `|vel| <= 128` (`0.5 px/s`), and short-circuits in `O(1)` when `KIRA_LT_A11Y_REDUCE_MOTION` is set.
   - Zero FPU/SSE instructions — compatible with `src/kira_sdf_gfx.c` and `KIRA_ARK_CPU_SURVIVAL` (`src/kira_scanout_ark.c`).
3. **Stall-Proof Out-of-Process Buffer Latching (`kira_lt_latch_surface`):**
   - Integrates with `kira_wl_fifo_lock.c` (`wp_fifo_v1`) and explicit syncobj acquire points. If a client fails to signal a new buffer by `T_vsync - 2.5 ms`, the compositor sets `KIRA_LT_FLAG_STALLED` and latches `last_ready_seq`, continuing 60 Hz geometry/opacity/glass springs for Exposé, Dock morphs, workspace switches, and sheets.
   - For `KIRA_LT_FLAG_RESIZE_SYNC`, applies aspect-preserving anchor gravity (`CALayer.contentsGravity` semantics) and fills exposed margin with the node's cached WCAG-AA `tint_argb` from `kira_mica_sample_oneshot()` (`src/kira_expose_mica.c`).
4. **No-Glass-on-Glass + Memoized SDF Signature + Front-to-Back Culling (`kira_lt_cull_and_damage`):**
   - Walks `active_mask` descending by `z_order` using a stack-local `kira_damage_rect_t occ_rects[4]` cover (`0 B` BSS); fully occluded nodes are skipped before any blur or blend.
   - Propagates a 1-bit `ancestor_is_glass` flag down the parent DAG (validated `depth <= 8`, zero cycles, `<= 16` nodes/client at `kira_lt_commit_tx()`). Any glass child beneath a glass ancestor — or under `REDUCE_TRANSPARENCY` or `blur_quality_tier == 0` — is demoted to `KIRA_LT_GLASS_MICA` (`0` blur passes, Porter-Duff alpha fill + `kira_gg_evaluate_region` WCAG AA/AAA scrim).
   - Computes `mask_sig_u64 = fnv1a64(w, h, radius, elev, glass_style)` to skip redundant SDF border/shadow recomputation (immune to macOS 26's `_cornerMask` shadow-thrashing bug).
   - Expands `union(prev_bounds, cur_bounds)` by `effective_blur_px` and inserts into `kira_damage.c`'s 64-rect merger so `ksdf_blur_rect()` blurs only merged dirty rects.
5. **Closed-Loop Dual-Core Thermal & Frame-Time Governor (`kira_lt_govern_frame`):**
   - Aggregates per-node `(min_hz, max_hz, pref_hz)` into `resolved_hz` (`0` idle / `30` / `60` / `120` VRR).
   - Measures actual `last_frame_us`: if `last_frame_us > 12000 us` for 2 consecutive frames (or `kira_blur_effective_opaque(&g_kcomp_thermal_shm)` / `KIRA_ARK_CPU_SURVIVAL` is active), steps down `blur_quality_tier`:
     - **Tier 2 (Full):** `blur_radius <= 20 px`, 2-pass separable `ksdf_blur_rect` + 1 px specular rim.
     - **Tier 1 (Half):** `blur_radius <= 10 px` (halved halo, ~50% fewer blur taps).
     - **Tier 0 (Mica-Only):** `blur_radius = 0 px`, one-shot `kira_mica_sample_oneshot()` + `Kira-GlassGuard` scrim.
   - Promotes back up by 1 tier only after 60 consecutive frames `< 8000 us` (hysteresis prevents visible blur pumping).

#### Exact `-O2` Binary & BSS Budget (`src/kira_layertree.c`)

| Function / Component (`-O2 -ffunction-sections`) | Target `.text` | `.rodata` | `.bss` | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `kira_lt_init` + `kira_lt_commit_tx` (DAG depth `<= 8`, quota `<= 16`, clamping) | `1,080 B` | `32 B` | `0 B` | Fixed POD `kira_lt_tx_t`, `-EINVAL` on cycle/overflow |
| `kira_lt_tick` (Q24.8 symplectic spring + `REDUCE_MOTION` + VRR arbitrate) | `1,260 B` | `40 B` | `0 B` | 5 preset `(k, c)` Q12.4 pairs in `.rodata` matching `kira_anim.c` |
| `kira_lt_cull_and_damage` (4-rect occlusion + blur-halo union + `mask_sig_u64`) | `1,180 B` | `0 B` | `0 B` | Stack-local `occ_rects[4]`, feeds `kira_damage.c` |
| `kira_lt_composite_pass` + `kira_lt_govern_frame` (no-glass-on-glass + tiering) | `1,320 B` | `0 B` | `0 B` | Reuses `kcomp_fill_glass_wcag`, `ksdf_blur_rect`, `kira_expose_mica` |
| `kira_lt_selftest` (cycle, stall latch, occlusion, glass-on-glass, tier shed) | `640 B` | `0 B` | `0 B` | Invoked from `kira-compositor --selftest-t2` (`RFC-W34-T2`) |
| **Total `N116` Delta (`-O2`)** | **`5,480 B` (`5.35 KiB`)** | **`72 B`** | **`0 B`** | **`664 B` headroom under `<= 6,144 B` (`6 KiB`) `.text` cap; `0 B` `.bss`** |

---

### 2.2 Part B — Zero-Compositor-Bloat macOS/iOS App Badge & TCC Permission UX in `shell/`

All user-facing Apple runtime badges and interactive TCC consent dialogs live strictly in `shell/` (HTML/CSS/JS + `kira_bridge.mjs`), keeping `build/kira-compositor` free of UI string tables, icon assets, or modal state machines (`0 B` compositor delta):

1. **Bridge API Extensions (`shell/server/kira_bridge.mjs`):**
   - `GET /api/compositor/layertree`: returns live/polled `Kira-LayerTree` telemetry (`active_nodes`, `blur_quality_tier` `0|1|2`, `last_frame_us`, `resolved_hz`, `stalled_nodes`, `no_glass_on_glass_demotions`) from `kira-compositor` IPC / status snapshot.
   - `GET /api/tcc/pending` & `POST /api/tcc/decision`: bridges `N115: Kira-TCC-Gate` (`kira-ctl` / `kira-init` consent queue) to the shell. Each pending request includes `{ request_id, bundle_id, runtime: "macos"|"ios"|"linux"|"win32"|"android", exe_sha256_prefix, capability: "CAMERA"|"MIC"|"SCREEN"|"FILES_RW"|"KEYCHAIN", sas_nonce, ttl_options: [900, "session", 0] }`. `POST /api/tcc/decision` submits `{ request_id, decision: "allow_15m"|"allow_session"|"deny", sas_nonce }` and updates the active privacy ledger (`/api/privacy-timeline`).
   - Enrich `GET /api/apple-runtime` (`shell/server/kira_bridge.mjs:5949`) with `active_bundles[]` (running `.app`/`.ipa` bundle IDs, arch `arm64|x86_64`, translator `native|fex|qemu`, and granted `tcc_caps[]`).

2. **macOS / iOS App Runtime Badges (`shell/public/js/wm.js` + `shell/public/js/dock_topbar.js` + `shell/public/css/desktop.css`):**
   - **Window Titlebar Origin Pill (`wm.js`):** Every window launched via `eco-macos-app` or `eco-ios-ipa` (or carrying `meta.runtime`) renders a compact, WCAG-AA verified pill beside the window title: `macOS · Mach-O` (indigo-slate rim) or `iOS · UIKit` (cyan-slate rim), plus a hover tooltip showing `bundle_id`, `exe_sha256` prefix, and active TCC capabilities (`CAM`, `MIC`, `FS`).
   - **Dock Running Dot & Capability Pip (`dock_topbar.js`):** App icons in `#dock-wrap` display a 4 px runtime-colored dot when running and reuse existing `KIRA_PRIVACY_MASK` (`CAMERA: 4` green, `MIC: 2` orange) to show an active-capture pip synchronized with `#topbar-mic-pill` and `#dynamic-island`.
   - **Compositor Tier Sync (`desktop.css` + `tokens.css`):** Binds `document.documentElement.dataset.glassTier = "2"|"1"|"0"` from `/api/compositor/layertree` so CSS `backdrop-filter` scales down in lockstep (`blur(20px)` -> `blur(10px)` -> `none` opaque Mica fallback) — preventing the web shell itself from violating the dual-core GPU budget.

3. **Non-Spoofable TCC Permission Prompt Sheet (`shell/public/js/wm.js` + `dock_topbar.js`):**
   - Mounted inside a dedicated top-level `#tcc-sheet-host` overlay (above `#window-layer`, sibling to `#topbar`, never inside an untrusted app iframe/container) so no guest app can cover, clickjack, or forge the prompt.
   - Displays: (a) verified app name + `macOS .app` / `iOS .ipa` runtime badge + truncated `exe_sha256`, (b) plain-language capability scope (e.g., *"Access Camera — 15-minute lease, revocable from Top Bar"*), (c) **Allow Once (15m)**, **Allow for Session**, and **Deny** (default-focused safe action; `Esc` always denies).
   - **Clickjacking & Automation Guard:** Enforces a `400 ms` button-arming delay after sheet appearance and requires `event.isTrusted === true` before posting `sas_nonce` to `POST /api/tcc/decision`.

---

## 3. Three Sharp Adversarial Self-Q&As

### Q1: Dual-Core 60 Hz Frame-Time Budget (`<= 16.6 ms`) — Can `kira-compositor` actually hit 60 Hz when `kcomp_render_frame()` currently polls `/proc/loadavg`, `/proc/meminfo`, `sysinfo()`, and redraws full-screen wallpaper + glass on every frame?
**Attack:** Look at `src/kira_compositor.c:559-620` right now: `kcomp_render_frame()` synchronously calls `uname()`, `sysinfo()`, `kira_net_collect()`, `kira_proc_read_loadavg()`, `kira_proc_read_meminfo()`, `kira_hw_read_cpu()`, redraws the full wallpaper (`kcomp_draw_wallpaper(W, H)`), and runs CPU blur on every frame. Adding `Kira-LayerTree` on top of an unthrottled full-frame redraw loop on a dual-core CPU will blow past `16.6 ms` regardless of how fast `kira_lt_tick()` is.  
**Defense & Concrete Fix:** That codebase cross-check caught a real bottleneck. In Wave 34 Team 2, `Kira-LayerTree` is paired with two mandatory frame-loop fixes in `src/kira_compositor.c`:
1. **Decouple Telemetry Polling to 1 Hz:** Move `sysinfo()`/`/proc/*`/`kira_net_collect()`/`kira_hw_read_cpu()` behind a `1000 ms` monotonic timestamp gate (`now_ms - last_poll_ms >= 1000`), cutting per-frame syscall overhead from `~1.8–3.2 ms` to `~0.01 ms`.
2. **Enforce the 12.0 ms Compositor Budget (`4.6 ms` VSync + scanout safety margin inside `16.67 ms`):**
   - `kira_lt_tick()` (64 nodes x 6 Q24.8 springs, <= 4 substeps): **`<= 0.15 ms`**
   - `kira_lt_cull_and_damage()` (4-rect occlusion + 64-rect `kira_damage` union): **`<= 0.12 ms`**
   - Wallpaper + opaque surface blit strictly clipped to `kira_damage` dirty rects (never full 1080p redraw when idle/small damage): **`<= 2.5 ms`**
   - Bounded `ksdf_blur_rect()` + `Kira-GlassGuard` 9-tap WCAG eval + SDF rims (Tier 2 `<= 20%` viewport dirty area, or auto-shed to Tier 1/0): **`<= 5.5 ms`**
   - `kcomp_present_frame()` / DRM atomic page-flip commit: **`<= 2.2 ms`**
   - **Total budgeted worst-case active frame:** **`<= 10.47 ms`** (`< 12.0 ms` governor threshold, leaving `> 6.2 ms` headroom before the `16.67 ms` 60 Hz deadline).

### Q2: Glass-on-Glass Bandwidth Caps — What stops 4–6 stacked translucent windows, Stage Manager cards, and a TCC modal sheet from saturating dual-core LPDDR4/UMA memory bandwidth?
**Attack:** A 2-pass separable box blur over a full `1920x1080` ARGB32 surface reads + writes `4 * 1920 * 1080 * 4 B ≈ 33.2 MB` per layer. Stacking 4 overlapping glass surfaces (desktop wallpaper -> frosted window -> Stage Manager rail -> TCC modal sheet) naive-style would demand `> 132 MB/frame` (`~7.9 GB/s` at 60 Hz), starving a budget dual-core iGPU sharing a `15–25 GB/s` single-channel LPDDR4 bus with the CPU and audio/video DMA.  
**Defense & Hard Bandwidth Ceiling:** Four interlocking caps enforce a strict memory-bandwidth envelope:
1. **Structural No-Glass-on-Glass (`ancestor_is_glass`):** `Kira-LayerTree` forbids recursive backdrop blur. When a TCC sheet or popover opens over a frosted window, the child surface (or occluded parent region) is automatically demoted to `KIRA_LT_GLASS_MICA` (`0` blur passes, pure Porter-Duff tint + `Kira-GlassGuard` 9-tap WCAG AA/AAA scrim).
2. **Merged Dirty-Rect Blur Ceiling (`<= 1.0x` Viewport Max):** `kira_damage.c` merges overlapping expanded blur halos before invoking `ksdf_blur_rect()`, so no pixel is blurred twice in a single frame. Combined with the `20 px` Tier 2 radius cap, worst-case blur traffic is hard-capped at `<= 1.0x` damaged area (`~4–12 MB/frame` typical for UI chrome, `< 0.75 GB/s` at 60 Hz).
3. **Closed-Loop `blur_quality_tier` Governor:** Two consecutive frames `> 12.0 ms` drop `blur_radius` from `20 px` -> `10 px` (Tier 1) and then to `0 px` Mica-only (Tier 0, `0 B` blur bandwidth), locking 60 Hz motion over blur softness.
4. **Shell CSS Parity (`data-glass-tier`):** `shell/public/css/desktop.css` and `wm.js` (which currently hardcode `backdrop-filter: blur(24px)`–`blur(28px)` on multiple overlays) read `data-glass-tier` from `/api/compositor/layertree` and disable nested `backdrop-filter` under Tier 0/1 so the browser shell cannot silently bypass the compositor's bandwidth cap.

### Q3: Real vs. Cosmetic UI Polish — How do we ensure Wave 34 Team 2 delivers genuine macOS/iOS-grade systems UX rather than superficial CSS glass theater?
**Attack:** Adding translucent pills, rounded corners, and a "macOS" badge in HTML/CSS is easy to fake and visually impressive in screenshots, yet users immediately feel the fraud when an app freezes the whole desktop, a modal can be spoofed by a rogue window, or contrast collapses over a bright wallpaper.  
**Defense & Non-Negotiable Engineering Bar:** Every Wave 34 Team 2 deliverable is gated by a **functional systems invariant**, not a screenshot:

| Feature | Cosmetic Theater (Rejected) | Real Systems UX (Shipped in Wave 34 Team 2) | Automated Verification Gate |
| :--- | :--- | :--- | :--- |
| **Spring Animations & Glass** | Client-side JS/toolkit timers that freeze whenever an app stalls; static `blur(28px)` that drops to 18 FPS on dual-core. | Out-of-process `Kira-LayerTree` Q24.8 springs inside `kira-compositor` with `T_vsync - 2.5 ms` syncobj latching and closed-loop 12 ms tier shedding. | `kira-compositor --selftest-t2`: stalled client test proves spring advances to target & latches `last_ready_seq`; `last_frame_us > 12000` twice triggers Tier 2 -> 1 -> 0. |
| **macOS/iOS App Badges** | Hardcoded decorative text tags with no link to the binary loader. | Runtime badge (`macOS · Mach-O` / `iOS · UIKit`), arch, and SHA-256 prefix sourced directly from `kira-run` / `/api/apple-runtime` + active `N115` capability mask. | Bridge API + `wm.js` DOM assertion confirming badge matches real `/api/apple-runtime` payload and updates on capability revoke. |
| **TCC Permission Prompt** | In-window JavaScript `confirm()` dialog spoofable by any app and disconnected from kernel enforcement. | Top-layer shell-owned `#tcc-sheet-host` modal with `400 ms` anti-clickjack arming, `event.isTrusted` check, `exe_sha256` display, and `sas_nonce` bound to `N115: Kira-TCC-Gate` + `KIRA_PRIVACY_MASK`. | Security QA test verifying untrusted synthetic clicks or mismatched `sas_nonce` are rejected (`403`), and Deny leaves `cap_mask == 0`. |
| **Glass Legibility** | Hand-tuned dark-wallpaper alpha values that fail on light wallpapers. | `Kira-GlassGuard` (`include/kira_glass_guard.h`) 9-tap WCAG 2.2 AA (`4.5:1`) / AAA (`7.0:1`) scrim enforcement + `REDUCE_TRANSPARENCY` / `REDUCE_MOTION` O(1) fast paths. | `RFC-W34-T2` selftest verifies bright-backdrop `contrast_milli >= 4500` (AA) and `>= 7000` (AAA) with `0 B` `.bss` delta (`size build/kira-compositor` check). |

---

## Section 4 — Team 3A: macOS & iOS Runtime Audit + `N113 Kira-DyldCache`

# Team 3 macOS/iOS Runtime Deep Code Audit & Wave 34 Deepening Plan (`N113: Kira-DyldCache`)

- **Synthesis Track:** Subagent Syn-4 (Team 3 macOS/iOS Runtime Deep Code Audit + `N113 Kira-DyldCache`)
- **Date:** 2026-12-11
- **Target Baseline:** KiraOS `v0.1.0-alpha` (`build/kira-run`: `329,776 B` ELF; `.text = 287,058 B`, `.data = 5,152 B`, `.bss = 1,160 B`; 6-binary total `1,492,280 B` / `1.423 MiB`, zero 7th daemon)
- **Research Cross-Check:** Study 89 (`docs/research/89_WAVE35_MACOS_IOS_LIVE_INTERNET_DYLD_APFS_TCC_QUARTZ_JETSAM_SEP_QNA.md`, `N113: Kira-DyldCache`, Peer-Reward Score `87/100`)

---

## 1. Executive Verdict: Wave 33 Team 3 Audit Summary

All 7 Wave 33 Team 3 C11 modules (`3,179` LOC across `src/kira_{plist,mac_bundle,darwin_abi,metal_vk,ipa,ios_sandbox,ios_uikit_bridge}.c`, plus `377` LOC in `scripts/kira-apple-launch.sh` and `119` LOC in `src/kira_ctl_main.c`) compile cleanly with `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror` and pass `--selftest`. **However, a ruthless code-level audit exposes a critical architectural reality:**

> **Zero live-execution wiring:** Every single one of the 7 C11 modules is currently invoked **exclusively from `kira-run --selftest`** (`src/kira_run.c:7348–7354`). None are called by `cmd_inspect_bundle()`, `kira-run` dispatch, `kira-ctl apple-audit`, or `kira-apple-launch.sh`. Today, Wave 33 Team 3 is a **self-tested library of validators, metadata parsers, and policy calculators**—not yet a live macOS/iOS execution path.

### Cross-Cutting Integration Defects Found

1. **Broken `kira-apple-launch.sh` <-> `kira-run inspect-bundle` contract (`src/kira_run.c:6064–6135`, `scripts/kira-apple-launch.sh:284–293`):**
   - `cmd_inspect_bundle()` enforces `if (!S_ISREG(st.st_mode)) return 1;` (`src/kira_run.c:6082`), so passing any macOS `.app` directory (`--dry-run Foo.app`) immediately fails with `is not a regular file`.
   - `cmd_inspect_bundle()` only calls `kira_shot_inspect_fd()` and `kira_uad_classify_fd()`; it **never** calls `kira_mac_bundle_verify()`, `kira_ipa_scan_buffer()`, `kira_ipa_inspect_macho()`, or `kira_plist_parse_buf()`, and never emits `"fairplay":true` or `"fairplay_encrypted":true`. Therefore, `kira-apple-launch.sh:290`'s FairPlay fail-closed JSON grep is **dead code**.
2. **Inverted FEX-Emu architecture logic (`scripts/kira-apple-launch.sh:119–125`):**
   - On an `x86_64` host, `probe_arm64_translator()` selects `FEXInterpreter` first to run **ARM64** guests. FEX-Emu translates `x86_64` guests on `ARM64` hosts—never the reverse. (`src/kira_ipa.c:509–538` gets the matrix right: `x86_64` host -> `qemu-aarch64-static`; `ARM64` host -> `FEXInterpreter` or `qemu-x86_64-static`.)
   - `kira_assert_safe_path()` (`line 66`) uses `[[ "$p" == *".."* ]]`, falsely rejecting legitimate filenames like `App..v2.ipa` instead of component-wise `..` checking.
   - `kira-apple-launch.sh` only implements `--w33-check` and `--dry-run <path>`—there is no actual launch verb.
3. **Shallow magic-byte sniffing in `kira-ctl apple-audit` (`src/kira_ctl_main.c:4508–4626`):**
   - Rejects `.app` bundle directories (`!S_ISREG`).
   - Unconditionally tags `0xCAFEBABE` (`line 4566`) as `macho_universal` without distinguishing Java `.class` files (`nfat_arch >= 20` / classfile version `>= 45`).
   - Tags *any* ZIP (`0x504B0304`, `line 4570`)—including `.apk`, `.jar`, `.docx`—as `ipa_zip` without verifying `Payload/<App>.app/`.
   - Uses `memmem(tail, tail_want, "koly", 4)` (`line 4594`), falsely classifying any file containing the ASCII substring `"koly"` anywhere in its last 512 bytes as `udif_dmg` instead of checking `st_size >= 512` and exact header at `st_size - 512` (`ver == 4`, `hsz == 512`).
   - Omits 32-bit Mach-O (`0xFEEDFACE`/`0xCEFAEDFE`) and 64-bit Fat (`0xCAFEBABF`/`0xBFBAFECAU`).
4. **Silent selftest reporting omission (`src/kira_run.c:7357`):** `w33_uikit_rc` is checked in `w33_rc` (`line 7356`) but omitted from the `printf` diagnostic string (`line 7357`).

---

## 2. Module-by-Module Ruthless Code Audit (7 C11 Files)

| Module | LOC | Real Today | Critical Stubs, Bugs & Edge Cases | GCC 15 `-D_FORTIFY_SOURCE=3` Audit |
| :--- | ---: | :--- | :--- | :--- |
| **`src/kira_plist.c`** | 647 | Zero-BSS `bplist00` + XML plist parser with bounds-checked offsets. | **1. Exponential DAG DoS (`bplist_validate_obj`, L144–232):** Checks `depth > 32` only, with **no visited-object bitset or visit budget**. A 33-object (<500 B) binary plist DAG where each container references the next twice triggers $2^{32}$ recursive calls (instant CPU hang).<br>**2. Only 4 string keys extracted (`L8–28`):** Drops `CFBundlePackageType`, `CFBundleVersion`, `UIDeviceFamily`, `LSRequiresIPhoneOS`, and boolean/array entitlements needed by `kira_ios_sandbox.c`.<br>**3. UTF-16BE mangling (`L137`):** Non-ASCII code units become `'?'` instead of UTF-8, breaking localized `CFBundleExecutable` names.<br>**4. XML gaps:** No UTF-8 BOM (`EF BB BF`), no `<!DOCTYPE ... [...]>` internal subset, no `<![CDATA[...]]>`, no numeric entities (`&#x..;`), and `xml_read_tag` (`L398`) breaks if `>` appears inside quoted attribute values. Top-level `<array>` rejected (`L274`, `L561`). | Clean on current callers, **but** `bplist_read_str` (`L106`, `L123`) writes `dst[0] = '\0'` and computes `dst_cap - 1u` without guarding `dst_cap == 0`. Add `if (dst_cap == 0u) return KIRA_PLIST_ERR_INVAL;`. |
| **`src/kira_mac_bundle.c`** | 339 | `openat(..., O_NOFOLLOW\|O_CLOEXEC)` confinement for `.app`, quarantine xattr check, UDIF `koly` trailer parser. | **1. Stub Code Signature Gate (`L198–210`):** Sets `has_code_signature = true` solely because `Contents/_CodeSignature/CodeResources` exists with `st_size > 0`! Dropping a 1-byte dummy file bypasses `kira_gk_evaluate()` to `KIRA_GK_ALLOW`. Never parses `LC_CODE_SIGNATURE` SuperBlob (`0xFADE0CC0`) or CodeDirectory SHA-256 (`0xFADE0C02`).<br>**2. No Mach-O check on `exec_fd` (`L187–196`):** Only `fstat`s for `S_ISREG && st_size > 0`; a shell script or ELF passes.<br>**3. No iOS flat `.app` layout:** Requires `Contents/Info.plist` and `Contents/MacOS/<exec>`.<br>**4. DMG `koly` trailer-only:** Does not parse `blkx` XML plist, verify `data_fork_checksum`/`master_checksum`, or reject overlapping `data_fork` & `xml` ranges.<br>**5. Dead syscall (`L71`):** `fgetxattr(fd, "com.apple.quarantine", ...)` always fails on Linux VFS (missing `user.` namespace prefix). | `read_fd_all` (`L78`) uses `malloc(expected_size)` (breaks zero-heap discipline and risks size-growth TOCTOU). Prefer `mmap(PROT_READ, MAP_PRIVATE)` or bounded stack/buffer read. `trailer[KIRA_DMG_KOLY_SIZE]` array parameter is `-Warray-parameter` safe. |
| **`src/kira_darwin_abi.c`** | 455 | `.rodata` 36-entry LUT, SUD struct + predicate, `LC_RPATH` & `LC_DYLD_CHAINED_FIXUPS` header validators. | **1. Zero live SUD / syscall dispatch:** Never calls `prctl(PR_SET_SYSCALL_USER_DISPATCH, ...)`, never installs `SIGSYS` handler, and implements **zero** `FLAGS_SHIM` (`O_CREAT`/`O_NONBLOCK`/`MAP_ANON`), `STRUCT_SHIM` (`stat`/`sockaddr`), `RET_PAIR` (`pipe` `rax`/`rdx`), or `EMULATED` (`kqueue`/`kevent`/`sysctl`/`mach_msg_trap`) shims.<br>**2. x86_64-only Linux syscall numbers (`L9–49`):** Hardcodes `open=2`, `stat64=4`, `fork=57`, `exit=60`—**silently broken on `aarch64` Linux** (where `open`/`stat`/`fork`/`pipe`/`dup2` do not exist).<br>**3. Removed Linux syscall (`L38`):** Maps Darwin `sysctl` (202) to Linux x86_64 `156` (`_sysctl`, removed in Linux 5.5 -> `ENOSYS`).<br>**4. Mach traps (`L45–48`):** Maps `mach_msg_trap` -> `sendmsg(46)` without port-right/OOL translation; ignores negative ARM64 `x16` Mach trap numbers.<br>**5. `LC_RPATH` real-world breakage (`L253`):** `has_dotdot_segment()` blanket-rejects `@executable_path/../Frameworks` and `@loader_path/../Frameworks`, which nearly **every real macOS `.app` bundle** uses.<br>**6. `LC_DYLD_CHAINED_FIXUPS` header-only (`L274–373`):** Never validates `seg_info_offset[i]`, `dyld_chained_starts_in_segment`, `page_start[]`, import `name_offset` NUL termination, or `symbols_format == 1` (zlib). | Clean (`path_len < 256` checked at `L250` before `memcpy` at `L269`). |
| **`src/kira_metal_vk.c`** | 539 | `MTLB` TLV parser, 4-set Metal->Vk layout mapper, Sync2 barrier mapper, software-renderer check, cache-key hasher. | **1. No AIR -> SPIR-V compiler:** Metadata/layout planner only; never parses LLVM/AIR bitcode (`BC\xC0\xDE`) or emits SPIR-V.<br>**2. Real `MTLB` `fn_list` format mismatch (`L92`):** Reads `fn_count = rd_u32_le(fn_sec)` as a leading count. In real Xcode-compiled `default.metallib` files, `fn_list` is a sequence of `[uint32_t entry_size][TAG][u16 len][data]...["ENDT"]` records terminated by `0x00000000` (no leading `fn_count`), so real `.metallib` files will fail parsing!<br>**3. Descriptor/stage bugs:** Maps read-only `KIRA_METAL_RES_BUFFER` to `UNIFORM_BUFFER` (`L225`), breaking Metal `device const` buffers `> 64 KiB` (`maxUniformBufferRange`); unconditionally ORs `COLOR_ATTACH` into `FRAGMENT` (`L277`); omits Mesh/Object stages in `map_stage_bits` (`L271–289`).<br>**4. Non-crypto L2 hash (`L389–455`):** Uses custom ARX with SHA-256 IVs instead of `kira_sha256()` already linked into `kira-run`. | `kira_metal_vk_derive_cache_key` (`L423`) calls `strlen(fn->name)` without `strnlen(fn->name, KIRA_METAL_FN_NAME_MAX)`—traps under `_FORTIFY_SOURCE=3` if a caller passes a non-NUL-terminated struct. |
| **`src/kira_ipa.c`** | 655 | Zero-heap ZIP EOCD/CDFH scanner, Zip-Slip filter, stored payload getter, Mach-O FairPlay (`cryptid != 0`) detector, arch translator planner. | **1. No DEFLATE decompression (`L299`):** `kira_ipa_get_stored_payload()` fails with `KIRA_IPA_ERR_COMPRESSED` for `method != 0`. Virtually **100% of real Xcode/App Store `.ipa` files** DEFLATE-compress (`method == 8`) both `Info.plist` and the main Mach-O executable, blocking inspection on real `.ipa`s.<br>**2. ZIP64 & entry-cap gap (`L173`):** `KIRA_IPA_MAX_CD_ENTRIES = 4096` rejects real iOS apps/games with 5k–20k assets, and ZIP64 (`0x07064b50`) is unsupported.<br>**3. Heuristic executable bug (`L242–259`):** Does not read `CFBundleExecutable` from `Info.plist`; picks the first non-asset root file (`PkgInfo`, `.metallib`, `.json`, `.strings` are NOT excluded -> misidentifies `PkgInfo` as executable).<br>**4. Missing ZIP symlink rejection:** Does not check CDFH `external_file_attributes >> 16` for `S_IFLNK` (`0120000`), allowing symlink-based extraction escapes.<br>**5. Fat slice validation gaps:** Does not reject overlapping Fat slices, `fat_arch.cputype` vs `mach_header.cputype` mismatch, or distinguish `CPU_SUBTYPE_ARM64E` (PAC). | `memcpy(out->exec_path, fname, fname_len)` (`L236`, `L252`) relies indirectly on `kira_ipa_is_safe_entry()` (`L53`). Under GCC 15 `-D_FORTIFY_SOURCE=3`, add explicit `fname_len < sizeof(out->exec_path)` right before `memcpy` to satisfy `__builtin_dynamic_object_size` flow analysis. |
| **`src/kira_ios_sandbox.c`** | 297 | Zero-heap, deny-dominant entitlement->Landlock-V6/UserNS/Portal policy algebra. | **1. Zero kernel enforcement:** Pure struct calculator; never invokes `landlock_create_ruleset()`, `landlock_add_rule()`, `landlock_restrict_self()`, `unshare()`, or `kira_landlock.c`/`kira_ns.c`.<br>**2. Only 7 entitlement keys (`L41–154`):** Every real signed iOS `.ipa` contains `application-identifier`, `com.apple.developer.team-identifier`, `get-task-allow`, and often `files.user-selected.read-write` or `cs.allow-jit`—all currently **fail closed with `KIRA_IOS_SB_ERR_UNKNOWN_KEY`**.<br>**3. No `CSMAGIC_EMBEDDED_ENTITLEMENTS` (`0xFADE7171`) extractor** from `LC_CODE_SIGNATURE` or `.mobileprovision`.<br>**4. No path-scoped Landlock container rules** (`$CONTAINER/{Documents,Library,tmp}`). | Clean (bitmask + `strcmp` only; zero buffer copies). |
| **`src/kira_ios_uikit_bridge.c`** | 247 | Zero-heap `CAMetalLayer` dmabuf validator + `UITouch` (Q16.16) -> `wl_touch` (fixed24.8) translator. | **1. Zero Wayland/compositor wiring:** Never imports `dmabuf_fd` via `zwp_linux_dmabuf_v1`, never checks `fstat`/`fcntl(F_GETFD)` on `dmabuf_fd` (selftest passes fake fd `3`), and never emits Wayland events.<br>**2. Missing `BGRA8888` (`MTLPixelFormatBGRA8Unorm`):** The default `CAMetalLayer` pixel format on macOS/iOS is rejected (`L6–10`), along with `ABGR2101010` / `RGBA16F` HDR.<br>**3. `UITouch` semantics:** Maps `STATIONARY -> WL_TOUCH_MOTION` (`L83–84`, spurious IPC), ignores Retina `contentScaleFactor` (clamps points against physical pixels), drops `pressure_q16`. | Clean (pure arithmetic; zero string/memory copies). |

---

## 3. Cross-Check Against Study 89 (`N113: Kira-DyldCache`, `87/100`)

Cross-checking Study 89 (`docs/research/89_WAVE35_MACOS_IOS_LIVE_INTERNET_DYLD_APFS_TCC_QUARTZ_JETSAM_SEP_QNA.md`) against the actual `kira-run` codebase reveals exact alignment points and 3 concrete prerequisites before `N113` can ship:

1. **Zero-BSS `mmap` `.kdc` Solves `Q3`'s 0% Hit Rate:** `build/kira-run` is currently `329,776 B` (`.text = 287,058 B`, `.bss = 1,160 B`). Adding `src/kira_dyld_cache.c` (`~4.57 KiB` `.text`, `640 B` `.rodata`, `0 B` `.bss`) brings `kira-run` to `~335 KiB` (well within the 6-binary `<= 4.000 MiB` cap, zero 7th binary). Both `kira_ed25519_verify()` (`include/kira_ed25519.h:59`) and `kira_sha256()` / `kira_hmac_sha256_verify()` (`include/kira_crypto.h:31,48`) are **already linked into `kira-run`**, so `N113` incurs **zero crypto library bloat**.
2. **Required `src/kira_macho.c` Refactor:** `kira_macho_parse_file()` (`src/kira_macho.c:434`) currently opens `path`, `fstat`s it, `malloc`s the entire file (up to 64 MiB), and closes `fd` without exposing `(st_dev, st_ino, st_mtime)` or keeping `fd` open. To preserve `N113`'s **FD-pinned TOCTOU elimination** (Study 89 Q1), Wave 34 must add `kira_macho_parse_fd(int fd, const struct stat *st, kira_macho_image_t *out)` so `kira_kdc_lookup()` validates `(st_dev, st_ino, st_mtime_sec)` on the exact open `fd`.
3. **Required `LC_DYLD_CHAINED_FIXUPS` Depth:** Study 89 (`Section 2.2`) relies on `kira_darwin_validate_chained_fixups()` as the JIT fallback when `.kdc` misses. Because our audit proved `kira_darwin_validate_chained_fixups()` (`src/kira_darwin_abi.c:274–373`) is currently **header-only**, Wave 34 must complete `dyld_chained_starts_in_segment` + strictly monotonic forward `next`-delta chain validation so JIT fallback is safe against cyclic fixup DoS.
4. **Dual-Core iGPU Cold-Start Guardrail (Study 89 Q3):** Enforce `.kdc` soft cap `<= 256 KiB` for `/run/kira/dyld_sys.kdc` (hard cap `4 MiB`), use `FS_IOC_MEASURE_VERITY` fast path when supported, and never pass `MAP_POPULATE` to `mmap()`.

---

## 4. Wave 34 Team 3 macOS/iOS Deepening Plan

### Phase 34A — Fix Critical Audit Defects & Wire Live `kira-run` / `kira-ctl` Paths (Budget: `~3.8 KiB` `.text`, `0 B` `.bss`)

1. **`src/kira_plist.c` hardening:**
   - Add a `uint8_t visited[KIRA_PLIST_MAX_OBJS / 8]` (8 KiB stack or bounded `visit_budget = 65536` counter) in `bplist_validate_obj()` to kill the $2^{32}$ DAG DoS.
   - Encode UTF-16BE (including surrogate pairs) to valid UTF-8 instead of `'?'`; add UTF-8 BOM skip, `dst_cap == 0` guard, and quote-aware XML attribute skipping.
   - Add `kira_plist_extract_entitlements()` (for top-level `<true/>`/`<false/>`/`<array><string>`) to feed `kira_ios_sandbox.c`.
2. **`src/kira_mac_bundle.c` & `src/kira_ipa.c` real-world fidelity:**
   - Replace fake `CodeResources` presence check with `LC_CODE_SIGNATURE` SuperBlob (`0xFADE0CC0`) + `CodeDirectory` (`0xFADE0C02`) + `CSMAGIC_EMBEDDED_ENTITLEMENTS` (`0xFADE7171`) parser, and verify `exec_fd` via `kira_macho_parse_fd()`. Remove dead `"com.apple.quarantine"` `fgetxattr` call.
   - Support iOS flat `.app` bundles (`<App>.app/Info.plist`), ZIP symlink (`S_IFLNK`) rejection in `kira_ipa_scan_buffer()`, `CFBundleExecutable`-driven executable lookup, and minimal streaming **RFC 1951 DEFLATE** (`kira_inflate_bounded()`, ~1.8 KiB `.text`, 0 B `.bss`, capped output window) so real compressed `.ipa` `Info.plist` + Mach-O headers (first 64 KiB) can be inspected without decompressing multi-GB archives.
3. **`src/kira_darwin_abi.c`, `src/kira_metal_vk.c`, `src/kira_ios_sandbox.c`, `src/kira_ios_uikit_bridge.c`:**
   - Fix `LC_RPATH` to resolve `@loader_path`/`@executable_path` relative to bundle root (allowing `../Frameworks` while blocking escapes above bundle root).
   - Split Darwin syscall LUT by host arch (`#if defined(__x86_64__)` vs `#elif defined(__aarch64__)`), replace dead `_sysctl` (`156`) with emulated user-space handler tag (`linux_nr = -1`), and extend `kira_darwin_validate_chained_fixups()` to walk `seg_info_offset[]` + `page_start[]` with monotonic forward-delta checks.
   - Fix `MTLB` `fn_list` parser to support real Xcode `[entry_size][TLV]...ENDT` stream format (retaining backward-compat check), map `device` read-only buffers to `STORAGE_BUFFER`, add `BGRA8888`/`ABGR2101010` to `kira_cametal_validate_surface()`, drop `STATIONARY -> MOTION`, and add `strnlen` in `kira_metal_vk_derive_cache_key()`.
   - Add standard iOS entitlement keys (`application-identifier`, `com.apple.developer.team-identifier`, `get-task-allow`, `files.user-selected.read-write`, `cs.allow-jit`) to `kira_ios_sandbox.c` and wire `kira_ios_sandbox_policy_t` directly into `kira_landlock.c` + `kira_ns.c`.
4. **Live CLI & Launcher Wiring (`src/kira_run.c`, `src/kira_ctl_main.c`, `scripts/kira-apple-launch.sh`):**
   - Extend `kira-run inspect-bundle <path> --json` to handle `.app` directories (via `kira_mac_bundle_verify`), `.dmg` (via `kira_dmg_parse_koly`), `.ipa` (via `kira_ipa_scan_buffer` + `kira_ipa_inspect_macho`), and Mach-O binaries, emitting real `"fairplay_encrypted"`, `"bundle_id"`, `"gk_decision"`, and `"translator"` JSON fields.
   - Fix `scripts/kira-apple-launch.sh` FEX/QEMU arch matrix (`x86_64` host -> `qemu-aarch64-static`; `aarch64` host -> `FEXInterpreter` for x86_64 Mach-O), component-wise `..` check, and add `--exec` routing to `kira-run`.
   - Upgrade `kira-ctl apple-audit` to reject Java `.class` false positives on `0xCAFEBABE`, verify exact `st_size - 512` `koly` trailer, and support `.app` directories.

### Phase 34B — Implement `N113: Kira-DyldCache` (`.kdc` `mmap` Cache in `kira-run`)

- **New Files:** `include/kira_dyld_cache.h` + `src/kira_dyld_cache.c` (compiled into `build/kira-run`, **zero 7th binary**).
- **Exact Budget:** `<= 5.0 KiB` `.text` (`~4.57 KiB` target), `~640 B` `.rodata`, **`0 B` `.bss`**. Projected `build/kira-run` size after Phase 34A+34B: `~339 KiB` (`+9 KiB` delta, `< 0.7%` of 6-binary total).
- **Core Components:**
  1. `kira_kdc_open(&view, path, boot_id)`: `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, `fstat` ownership/mode check (`mode & 0022 == 0`, size `<= 4 MiB`, soft target `<= 256 KiB`), lazy `mmap(PROT_READ, MAP_SHARED)`, `boot_id[16]` match against `/proc/sys/kernel/random/boot_id`, and `kira_ed25519_verify()` (or `FS_IOC_MEASURE_VERITY` fast path) for `KDC_SET_SYSTEM` (`/run/kira/dyld_sys.kdc`) / per-boot `kira_hmac_sha256_verify()` for `KDC_SET_APP` (`$XDG_RUNTIME_DIR/kira/dyld_app.kdc`, mode `0600`).
  2. `kira_kdc_lookup(&view, uuid, cputype, &st)`: `<= 8`-slot Robin-Hood probe (2 L1 cache lines, `~20 ns`), FD-pinned `(st_dev, st_ino, st_mtime_sec)` freshness check, and `DYLD_INSERT_LIBRARIES`/`DYLD_*_PATH` bypass.
  3. `kira_kdc_validate_closure(&sys, &app, img)`: 16-bit `kdc_loader_ref_t` transitive validation with 32-byte stack cycle bitset (`<= 256` deps), enforcing `dyld4`'s invariant (`Prebuilt` depends only on `Prebuilt`).
  4. `kira_kdc_apply_fixups(img, seg_bases, slide)`: Page-size-aware `(seg_index, seg_offset)` rebase/bind + `.rodata` Darwin-shim ordinal dispatch, rejecting 4 KiB-on-16 KiB unaligned file `mmap` in favor of W^X-safe anonymous `MAP_PRIVATE` copy-in + `mprotect(__DATA_CONST, PROT_READ)`.
  5. **CLI & QA Gate:** `kira-run --build-dyld-cache` (atomic `O_TMPFILE` + `rename` into `/run/kira/dyld_sys.kdc`) + `kira_dyld_cache_selftest()` (valid hit, stale `mtime` miss, `boot_id` mismatch, bad Ed25519 signature, cyclic `LoaderRef`, 4 KiB-on-16 KiB segment-split fallback) + malformed `.kdc` fuzz corpus.

---

## 5. Three Sharp Adversarial Self-Q&As on Honest Runtime Boundaries

### Q1: *Can KiraOS `v0.1.0-alpha` (or Wave 34) natively run macOS AppKit/SwiftUI apps (Safari, Xcode, Logic Pro) or App Store `.ipa` apps directly in `kira-run` without Darling or a VM?*
**A: No—and KiraOS must never claim it does.** Clean-room C11 modules in `kira-run` provide **deterministic offline inspection, fail-closed security gating, Mach-O/plist/IPA/MTLB parsing, Landlock-V6/UserNS sandboxing, and `N113` `.kdc` pre-bound closure caching**, plus narrow **BSD/POSIX CLI Mach-O** translation via Linux SUD (`PR_SET_SYSCALL_USER_DISPATCH`) for static/minimal-dylib binaries. Running full macOS GUI apps requires Apple's proprietary frameworks (`AppKit`, `Foundation`, `CoreGraphics`, `CoreFoundation`, `QuartzCore`, `SwiftUI`), Objective-C/Swift runtime ABI + `dyld_shared_cache` (~3 GiB), and XNU Mach IPC (`launchd`, `WindowServer`, `notifyd`). Similarly, App Store `.ipa` binaries are encrypted with **FairPlay DRM (`cryptid != 0`)**, which KiraOS **intentionally rejects fail-closed** (`KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED`)—never attempting DRM circumvention. Full macOS GUI workloads must either delegate to an external compatibility layer (**Darling** for open-source/unbundled Mach-O trees where supported) or an isolated macOS/Darwin VM where legally licensed; KiraOS's job is to be the **fast, hardened, zero-bloat host gatekeeper, inspector, sandboxer, and CLI/shim dispatcher**.

### Q2: *Does `kira_metal_vk.c` actually execute Metal shaders on Linux GPUs, or is it only a planner?*
**A: Today it is strictly a metadata inspector, descriptor/barrier planner, and cache-key generator—it does NOT compile Apple AIR bitcode to SPIR-V.** Translating real Metal `.metallib` shaders to Vulkan requires a full LLVM/AIR bitcode reader -> SPIR-V emitter (comparable in complexity to `DXMT` or `Metal-Shader-Converter` in reverse), which does not fit inside a `<= 6 KiB` pure-C11 module without an external LLVM/SPIR-V toolchain. In Wave 34, KiraOS should state this boundary explicitly: `kira_metal_vk.c` provides **clean-room `MTLB` validation, deterministic Vulkan Sync2/descriptor layout contracts, software-renderer (`llvmpipe` -> OpenGL) fallback detection, and shader-cache keying**, while actual AIR->SPIR-V compilation is delegated to an optional external translator pipeline (or MoltenVK/KosmicKrisp-style host-side Vulkan layers) rather than faked inside `kira-run`.

### Q3: *Why build `N113: Kira-DyldCache` and clean-room `kira_darwin_abi.c` inside `kira-run` if full macOS GUI apps still need external runtimes?*
**A: Because the high-leverage, legally clean, zero-bloat surface is huge even without proprietary Apple frameworks:** (1) **Security & Supply-Chain Inspection (100% Native):** Offline Gatekeeper verification (`LC_CODE_SIGNATURE` + quarantine xattr + Zip-Slip + FairPlay fail-closed) protects Linux/KiraOS users inspecting or staging `.app`/`.dmg`/`.ipa`/Mach-O files before any external runtime or VM touches them. (2) **Deterministic CLI / Developer Tooling & Cross-ABI Execution:** With Apple retiring Rosetta 2 in macOS 27–28 (Aug 2026 advisory), clean-room x86_64/ARM64 Mach-O loading + Linux SUD + `N113` `.kdc` pre-bound shims enable fast, sandboxed execution of unencrypted BSD/POSIX Mach-O CLI binaries and open-source Darwin tools (and unencrypted developer-signed iOS/Darwin test binaries via `qemu-aarch64-static` / `FEXInterpreter`) with `< 0.4 ms` cold-start closure lookup, `0 B` `.bss`, and kernel-enforced Landlock-V6 isolation—zero false claims, zero 7th binary, and zero proprietary code.

---

## Section 5 — Team 3B: Universal Windows, Android & Gaming (`N103 Kira-ShimDB`, `N120 Kira-BinderBox`)

# Subagent Syn-5 — Team 3 Universal Windows / Android / Gaming Runtime Synthesis (`N103` + `N120`)

- **Date:** 2026-12-11 | **Target:** KiraOS `v0.1.0-alpha` (`build/kira-run`, 6-binary architecture, zero 7th daemon)
- **Research Inputs Verified:**
  - `docs/research/87_WAVE34_LOCAL_ARCHIVE_APPCOMPAT_TXGRAPH_MEDIA_OLE_CRASH_QNA.md` (`N103: Kira-ShimDB`, **89/100**; referenced in task brief as Study 87)
  - `docs/research/90_WAVE35_LINUX7_ANDROID16_CHROMEOS_ALUMINIUM_OS_QNA.md` (`N120: Kira-BinderBox`, **87/100**)
- **Live Codebase Baseline Verified (`/working_dir/c_a9eac48f2cc02d52/kiraos-os`):**
  - `build/kira-run`: **`329,776 B`** on-disk ELF (`size`: `287,058 B` `.text`, `5,152 B` `.data`, `1,160 B` `.bss`, `293,370 B` dec; 72 C11 translation units in `Makefile:18`)
  - Total 6-binary suite: `1,492,280 B` (`1.423 MiB` vs `4.000 MiB` hard ceiling; `2.577 MiB` headroom)

---

## 1. Live Codebase Cross-Check & Zero-Overlap Audit (`kira-run`)

All existing Windows, Android, and Gaming modules linked into `build/kira-run` (`Makefile:18`) were audited to guarantee **zero functional or symbol overlap** before designing `N103` and `N120`:

| Existing `kira-run` Module (LoC) | Verified Responsibility in Live Tree | Overlap with `N103: Kira-ShimDB`? | Overlap with `N120: Kira-BinderBox`? |
| :--- | :--- | :--- | :--- |
| `src/kira_run.c` (`7,399`) | CLI dispatcher, `detect_format()` (`:635`), `kira_run_select_game_renderer()` (`:774`), `k_kernel_escape_syscalls[]` (`:251`), `--inspect` (`:3888`), `--preflight-apk` (`:3476`), `--selftest` (`:7212`). | **None** — consumer of `kira_shimdb_lookup_pe()` right after `kira_pe_parse_file()`. | **None** — consumer of `kira_bbox_preflight_apk()` in `--preflight-apk` and Waydroid launch. |
| `src/kira_pe.c` (`751`) + `include/kira_pe.h` | Parses DOS/COFF/Optional headers (`timestamp`, `size_of_image`, `subsystem`, `linker_major/minor`, `gfx_api_mask`, `imports[]`), classifies `kira_pe_route_t` (`PROTON_VKD3D`, `PROTON_DXVK`, `WINE_GUI`, etc.). | **None** — `N103` takes `const kira_pe_info_t *` as read-only input to hash `(timestamp, size_of_image, subsystem, basename)` without re-parsing PE headers. | **None** (PE vs. ELF/APK). |
| `src/kira_wine.c` (`939`) + `include/kira_wine.h` | Prefix layout/validation, `WINEDLLOVERRIDES` parser/formatter/validator, `/dev/ntsync` probe (`kira_wine_probe_ntsync()`), `kira_wine_build_env()`. | **None** — `N103` mutates a caller-owned `kira_wine_config_t` (and optional `WINE_OS_VERSION` / `PROTON_*` env tokens) using existing `kira_wine_validate_env_token()`. | **None**. |
| `src/kira_compat_capsule.c` (`751`) + `include/kira_compat_capsule.h` | `N33b` per-app Ed25519 `KiraCompatCapsule` (`ERRNO_STUB`, `ENV_LOCK`, `ADDFD_RO` + `SECCOMP_IOCTL_NOTIF_ID_VALID`) and `N46` `Kira-ActMap` sealed memfd (`soname -> path + SHA-256`). | **Zero overlap** — `KiraCompatCapsule` holds per-app seccomp-unotify/FD rules (16-rule struct); `Kira-ActMap` maps ELF/DLL SONAMEs. `N103` is a **compact, read-only O(1) hash-indexed PE quirk table** (`<= 4 KiB`) driving Wine/DXVK/VKD3D declarative flags. | **Zero overlap** — `N46` seals static SONAME maps; `N120` seals transient `>= 4 KiB` Binder IPC parcels (`KBTX-ZC`) and audits 16 KiB ELF/RELRO/ZIP alignment. |
| `src/kira_dxvk.c` (`1,251`), `src/kira_gaming.c` (`1,074`), `src/kira_gamemode.c` (`946`), `src/kira_gamepad.c` (`835`), `src/kira_steam_compat.c` (`894`) | DXVK `.dxvk-cache` preflight & `dxvk.conf` serializer, gaming env/renderer policy, GameMode CPU governor/niceness, evdev/HID gamepad mapping, Steam `compatdata` + anticheat verdict (`kira_steam_resolve_compat_verdict()`). | **None** — `N103` feeds per-PE quirk bits (`NO_ESYNC`, `FORCE_WINED3D`, `VKD3D_NO_UPLOAD_HVV`, `DXVK_GPL_OFF`) into `kira_dxvk_conf_t` and `kira_run_select_game_renderer()`. | **None**. |
| `src/kira_binder.c` (`923`) + `src/kira_android_binder_rpc.c` (`1,473`) | Pure-C11 LE parcel codec, 28-byte `KBTX` frame encode/decode (currently 100% `memcpy` at `kira_binder.c:638`; `KIRA_BINDER_TF_ACCEPT_FDS = 0x10` defined at `kira_binder.h:35` but unimplemented), 64-slot `IServiceManager` router, RPC framing. | **None**. | **Zero overlap** — `N120` adds `KIRA_BINDER_TF_MEMFD_ZC (0x40)` zero-copy `memfd` + `SCM_RIGHTS` transport layered on top of `kira_binder_parcel_init_ro()`. |
| `src/kira_waydroid.c` (`2,404`) + `include/kira_waydroid.h` | `waydroid.cfg` parser, APK ZIP validator (no 16 KiB `-P 16` check), W21 `rust_binder` probe + 90s idle teardown, W29 `BINDER_CTL_ADD` (uses **4 B static BSS** `g_wd_binder_nodes_allocated` at `:1902/:1924`), W30 PSI-v2 `readahead`, W31 two-phase freeze/thaw. | **None**. | **Zero overlap** — `N120` consumes `kira_wd_probe_psi_mem()`, replaces the 4 B static BSS counter with caller-owned `kira_bbox_ctx_t`, and adds 16 KiB ZIP alignment + single-planar DMA-BUF filter + 150 ms hotplug debounce. |
| `src/kira_android_art.c` (`952`) + `src/kira_android_{aab,keystore,selinux,zygote}.c` | VDEX/OAT header parsing, `kira_art_validate_dm_profile()` (`:794`, ZIP-bomb guard only; no `"pro\0"` magic check), AAB/Keystore/SELinux/Zygote models. | **None**. | **Zero overlap** — `N120` adds 16 KiB `PT_LOAD`/`GNU_RELRO` ELF audit, `"pro\0"` `.dm` magic check, and dual-core PSI-aware `dex2oat` planner producing `kira_art_compiler_filter_t`. |
| `src/kira_ed25519.c` + `src/kira_crypto.c` | Already linked into `build/kira-run` (`Makefile:18`): `kira_ed25519_verify()` (`include/kira_ed25519.h:59`) and `kira_sha256()` (`include/kira_crypto.h:31`). | **Reused at 0 B crypto cost** by `N103` for `.ksdb` signature and PE key hashing. | **Reused** if optional signed profile policy is enabled. |

---

## 2. Wave 34 Team 3 Concrete Upgrade Designs

### 2.1 Upgrade A — `N103: Kira-ShimDB` Compact Per-PE Compatibility Shim Table (`<= 4 KiB`, `0 B` `.bss`)

To meet the tightened Wave 34 **`<= 4 KiB`** budget (down from Study 87's `5.58 KiB` 5-format estimate) while preserving every cryptographic and O(1) guarantee from Study 87, Wave 34 scopes `N103` cleanly to **`include/kira_shimdb.h` + `src/kira_shimdb.c`** for Windows PE32/PE32+ executables in `kira-run` (with format enum reserved for Mach-O/IPA/APK/ELF expansion in Phase 2 without breaking `.ksdb` v1 wire compatibility).

#### Binary Layout & Core C11 Data Structures (`0 B` `.bss`)
```c
/* include/kira_shimdb.h — Clean-room N103 compact PE shim table (<= 4 KiB) */
#define KSDB_MAGIC               0x4244534BU /* "KSDB" */
#define KSDB_VERSION             1U
#define KSDB_MAX_PROBE           8U          /* Bounded Robin-Hood PSL <= 7 -> O(1) */
#define KSDB_DOMAIN_SEP          "KIRA-SHIMDB-V1"

/* Declarative PE Quirk Bitmask (non-escalating: can NEVER relax seccomp/Landlock) */
#define KSDB_Q_PE_VER_WIN7       (1ULL << 0) /* WINE_OS_VERSION=win7 */
#define KSDB_Q_PE_VER_WIN10      (1ULL << 1) /* WINE_OS_VERSION=win10 */
#define KSDB_Q_PE_VER_WIN95      (1ULL << 2) /* Legacy Win9x version-lie */
#define KSDB_Q_PE_HEAP_TOLERANT  (1ULL << 3) /* Deferred-free + slop-pad Wine heap */
#define KSDB_Q_PE_FORCE_WINED3D  (1ULL << 4) /* Override kira_run_select_game_renderer() */
#define KSDB_Q_PE_NO_ESYNC       (1ULL << 5) /* Force sync_mode=NONE/FSYNC for legacy DX9 */
#define KSDB_Q_PE_DXVK_GPL_OFF   (1ULL << 6) /* dxvk.enableGraphicsPipelineLibrary=False */
#define KSDB_Q_PE_VKD3D_LOW_VRAM (1ULL << 7) /* VKD3D_CONFIG=no_upload_hvv (4-8GB iGPU) */
#define KSDB_Q_PE_LARGE_ADDR_CAP (1ULL << 8) /* Cap heap/VA for 32-bit LAA-buggy PEs */
#define KSDB_Q_PE_OVERRIDE_CLASS (1ULL << 63)/* Suppress linker-class tier (DRM guard) */

typedef struct __attribute__((packed)) {
    uint32_t magic;            /* KSDB_MAGIC */
    uint16_t version;          /* KSDB_VERSION */
    uint16_t flags;            /* bit0: strict_deny_unsigned */
    uint32_t bucket_count;     /* Power of 2 (16..4096) */
    uint32_t entry_count;      /* <= 0.75 * bucket_count */
    uint64_t db_epoch;         /* Monotonic anti-rollback floor */
    uint8_t  key_id[8];        /* Signing key fingerprint */
    uint8_t  ed25519_sig[64];  /* Ed25519(domain || header[0..31] || buckets) */
} ksdb_hdr_t;                  /* 96 bytes (compact vs 128B full) */

typedef struct __attribute__((packed)) {
    uint64_t key_hash;         /* SHA-256[0..7] of PE identity tuple */
    uint8_t  app_fmt;          /* 1=PE (2..5 reserved for Phase 2) */
    uint8_t  match_kind;       /* 0=empty, 1=exact_pe, 2=linker_class */
    uint16_t linker_min;       /* (linker_major << 8) | linker_minor */
    uint16_t linker_max;       /* 0xFFFF = unbounded */
    uint16_t psl_flags;        /* Robin-Hood probe sequence length */
    uint64_t quirk_mask;       /* KSDB_Q_PE_* declarative bitmask */
    uint64_t reserved;         /* 0; keeps 32B bucket (2 per L1 cache line) */
} ksdb_bucket_t;               /* 32 bytes */

typedef struct {
    const ksdb_bucket_t *buckets; /* Points to verified RO mmap or .rodata fallback */
    uint32_t             bucket_count;
    uint64_t             db_epoch;
    uint8_t              from_fallback;
} ksdb_view_t; /* Caller-allocated on stack -> 0 B .bss */
```

#### Key Algorithm & Integration Flow in `kira-run`
1. **Verified Zero-Copy Open (`kira_shimdb_open()`):** Opens `/etc/kira/shimdb.ksdb` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verifies `fstat()` bounds (`sizeof(ksdb_hdr_t) + bucket_count * 32`, power-of-2 `bucket_count <= 4096`, `entry_count <= bucket_count`), `mmap(..., PROT_READ, MAP_PRIVATE, ...)`, checks `db_epoch >= min_epoch`, and calls already-linked `kira_ed25519_verify()` against a `.rodata`-pinned 32-byte root key. Any signature/format error **fails closed** (logs warning, falls back to the compiled-in 12-entry `.rodata` mini-table of critical PE quirks, never loads unsigned entries).
2. **Zero-Reopen PE Identity Key (`kira_shimdb_pe_key()`):** Consumes the already-parsed `kira_pe_info_t` from `kira_pe_parse_file()` (`kira_run.c:3892`) + lowercased basename, feeding `(pe->timestamp, pe->size_of_image, pe->subsystem, pe->machine, basename_lower)` into `kira_sha256()` and taking the first 8 bytes (LE `uint64_t`). Eliminates Windows SDB's 8-char prefix collisions and directory-crawl disk I/O.
3. **O(1) Two-Tier Lookup & Safe Application (`kira_shimdb_lookup_pe()` + `kira_shimdb_apply_pe()`):**
   - Probes at most `KSDB_MAX_PROBE = 8` contiguous 32-byte slots (`<= 4` L1 cache lines) for `exact_pe`, then optionally merges a `linker_class` bucket via `quirk_mask = exact | class` unless `KSDB_Q_PE_OVERRIDE_CLASS` is set (handling DRM/SafeDisc-style exceptions without Windows `SeiConstructChain` shadowing).
   - Applies matched bits strictly to caller-owned `kira_wine_config_t` (e.g., `sync_mode`, `vkd3d_config`), `kira_dxvk_conf_t` (`enable_graphics_pipeline_library`), and `kira_run_select_game_renderer()` (`use_wined3d`). **Never** patches PE IAT pages (`PAGE_READWRITE`), never touches `k_kernel_escape_syscalls[]` (`kira_run.c:251`), and never weakens Landlock or `PR_SET_NO_NEW_PRIVS`.

#### Exact `N103` Footprint Budget (`-O2 -ffunction-sections -fdata-sections -Wl,--gc-sections`)
| Function / Asset (`src/kira_shimdb.c`) | `.text` | `.rodata` | `.bss` |
| :--- | ---: | ---: | ---: |
| `kira_shimdb_open()` + `kira_shimdb_close()` (header/bounds + `kira_ed25519_verify`) | `920 B` | `64 B` | `0 B` |
| `kira_shimdb_pe_key()` (`kira_sha256` over `kira_pe_info_t` + basename) | `540 B` | `0 B` | `0 B` |
| `kira_shimdb_lookup_pe()` (8-slot Robin-Hood probe + 2-tier merge) | `480 B` | `0 B` | `0 B` |
| `kira_shimdb_apply_pe()` (declarative `kira_wine_config_t` / DXVK / renderer flags) | `860 B` | `128 B` | `0 B` |
| `kira_shimdb_w34_selftest()` (Ed25519 tamper, epoch rollback, O(1) collision, override) | `580 B` | `0 B` | `0 B` |
| Embedded 12-entry fallback PE mini-table (`12 × 32 B` `static const`) + 32 B root pubkey | `0 B` | `416 B` | `0 B` |
| **Total `N103: Kira-ShimDB` Delta** | **`3,380 B`** | **`608 B`** | **`0 B`** |
| **Combined `.text` + `.rodata`** | **`3,988 B` (`3.89 KiB` `<= 4.00 KiB` cap)** | — | **`0 B`** |

---

### 2.2 Upgrade B — `N120: Kira-BinderBox` 16 KiB-Page-Aware Waydroid / `binderfs` Profile (`<= 6 KiB`, `0 B` `.bss`)

Implemented in **`include/kira_binderbox.h` + `src/kira_binderbox.c`** (linked into `build/kira-run`), plus a 10-line refactor in `src/kira_waydroid.c` moving `g_wd_binder_nodes_allocated` (`:1902/:1924`) into caller-owned context to **reclaim `4 B` of existing `.bss`**.

#### Three Coupled Sub-Components
1. **Adaptive Zero-Copy `memfd` Binder-over-IPC (`KBTX-ZC`) with FD-Exhaustion Guard:**
   - Adds `#define KIRA_BINDER_TF_MEMFD_ZC 0x00000040U` (next free bit after `KIRA_BINDER_TF_CLEAR_BUF = 0x20U` in `include/kira_binder.h:36`).
   - Parcels `< 4096 B` remain inline on the existing 28-byte `KBTX` frame (avoiding 5–8 syscall tax on small RPCs).
   - Parcels `4096 B .. 16 MiB` allocate `memfd_create("kira-parcel", MFD_CLOEXEC | MFD_ALLOW_SEALING)`, write directly, apply `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL`, and transmit via `sendmsg()` + `SCM_RIGHTS` over `AF_UNIX` `SOCK_SEQPACKET`.
   - **Closes Study 90's `-3 pt` Security Deduction:** `kira_bbox_txn_recv_zc()` enforces an explicit per-context `max_inflight_memfds` token cap (default `16`, bounded well below `RLIMIT_NOFILE`) and rejects any `memfd` missing all 4 seals or exceeding `16 MiB` before `mmap(PROT_READ | MAP_SHARED)` into `kira_binder_parcel_init_ro()`.
2. **16 KiB-Page-Aware ELF / `GNU_RELRO` / APK ZIP Preflight & PSI-v2 `dex2oat` Planner:**
   - `kira_bbox_check_elf_16k()`: Bounded `Elf64_Ehdr` / `Elf64_Phdr` parser (zero extraction, caps `e_phnum <= 64`) verifying:
     1. Every `PT_LOAD` segment has `p_align >= 0x4000` (16 KiB);
     2. If `PT_GNU_RELRO` exists, `(p_vaddr + p_memsz) % 0x4000 == 0` OR it terminates flush with its enclosing writable `PT_LOAD` end (preventing `mprotect(PROT_READ)` from marking adjacent `.data`/`.bss` read-only and causing `SIGSEGV` on 16 KiB kernels);
     3. Uncompressed `lib/<abi>/*.so` ZIP local-file data offset satisfies `data_offset % 0x4000 == 0` (`zipalign -P 16`).
   - Policy split via `host_page_size = sysconf(_SC_PAGESIZE)` and `allow_4k_compat`: on 4 KiB x86_64 hosts, non-16 KiB APKs return `KIRA_BBOX_COMPAT_4K_ONLY` (permitted with warning); on 16 KiB ARM64 hosts, they route to Android 16 `pageSizeCompat` or fail fast pre-launch.
   - `kira_bbox_plan_dex2oat()`: Checks `"pro\0"` magic on stored `primary.prof` inside `.dm` (after `kira_art_validate_dm_profile()` ZIP-bomb guard) and maps live `kira_wd_probe_psi_mem()` pressure to dual-core low-RAM `dex2oat` limits:
     - `KIRA_MGLRU_PSI_NONE` + valid `.dm` -> `KIRA_ART_FILTER_SPEED_PROFILE`, `-j2`, `64 MiB` heap cap;
     - `KIRA_MGLRU_PSI_ELEVATED` + valid `.dm` -> `KIRA_ART_FILTER_SPACE_PROFILE`, `-j1`, `32 MiB` heap cap;
     - `KIRA_MGLRU_PSI_CRITICAL` or no `.dm` -> `KIRA_ART_FILTER_VERIFY`, `-j1` (defer AOT to idle).
3. **Deadlock-Free Waydroid `hwcomposer` & `binderfs` Profile:**
   - `kira_bbox_filter_dmabuf_mod()`: Strips multi-planar compressed modifiers (Intel CCS, AMD DCC) leaving only single-planar linear/tiled modifiers (`DRM_FORMAT_MOD_LINEAR` + allowlisted single-plane modifiers) to prevent `zwp_linux_buffer_params_v1 error 7` / `vendor.hwcomposer-2-1` `SIGABRT` (`WayDroid-ATV#88`).
   - Dispatches `setFocusedTask` and `setIdleInhibit` strictly as `KIRA_BINDER_TF_ONE_WAY` with a `150 ms` monotonic hotplug debounce window in `kira_bbox_ctx_t`, breaking the Waydroid `1.6.3` `#2436` `windowsMutex <-> WindowManagerGlobalLock` AB-BA deadlock.
   - Tracks `binderfs` node allocation (`max = KIRA_WAYDROID_BINDERFS_MAX_NODES = 8U`) inside `kira_bbox_ctx_t.active_nodes`, eliminating the 4 B static global in `src/kira_waydroid.c`.

#### Exact `N120` Footprint Budget (`-O2 -ffunction-sections -fdata-sections -Wl,--gc-sections`)
| Function (`src/kira_binderbox.c`) | `.text` | `.rodata` | `.bss` |
| :--- | ---: | ---: | ---: |
| `kira_bbox_txn_send_zc()` + `kira_bbox_txn_recv_zc()` (`KBTX-ZC` + 4-seal + FD cap) | `2,250 B` | `64 B` | `0 B` |
| `kira_bbox_check_elf_16k()` + `kira_bbox_check_apk_zip_16k()` (`PT_LOAD`/`RELRO`/ZIP) | `1,350 B` | `32 B` | `0 B` |
| `kira_bbox_plan_dex2oat()` (`"pro\0"` magic + PSI-v2 dual-core planner) | `780 B` | `32 B` | `0 B` |
| `kira_bbox_filter_dmabuf_mod()` + hotplug debounce + `binderfs` node counter | `620 B` | `32 B` | `0 B` |
| `kira_bbox_w34_selftest()` (TOCTOU seal, FD-cap DoS, 16K RELRO, PSI, DMA-BUF, debounce) | `640 B` | `0 B` | `0 B` |
| **Total `N120: Kira-BinderBox` Delta** | **`5,640 B`** | **`160 B`** | **`0 B` (`-4 B` net)** |

---

### 2.3 Build, CLI, and Total Footprint Integration

- **`Makefile` (`line 18`):** Append `src/kira_shimdb.c src/kira_binderbox.c` to `build/kira-run` prerequisites. Zero new compiler flags, zero external libraries, zero 7th binary.
- **`src/kira_run.c` Integration Hooks:**
  1. `--inspect <pe>` (`:3892`): After `kira_pe_parse_file(path, &pe)`, run `kira_shimdb_lookup_pe()` and emit `shimdb_quirk_mask` + effective route in text/JSON output.
  2. `--gaming-env` / `--plan` (`:934`, `:1066`): Apply `kira_shimdb_apply_pe()` before `kira_run_select_game_renderer()` and `kira_wine_build_env()`.
  3. `--preflight-apk <apk>` (`:3478`): After `kira_waydroid_validate_apk_file()`, run `kira_bbox_check_apk_zip_16k()` + `kira_bbox_plan_dex2oat()` and report 16 KiB readiness + dual-core `dex2oat` plan.
  4. `--w34-selftest` & `--selftest` (`:7212`): Invoke `kira_shimdb_w34_selftest()` and `kira_bbox_w34_selftest()`.
- **Projected `build/kira-run` Delta:** `+9,788 B` (`+9.56 KiB` combined `.text`+`.rodata` for `N103` + `N120`), moving `build/kira-run` from `329,776 B` to `~339,600 B` (`~331.6 KiB`) and total 6-binary suite from `1.423 MiB` to **`~1.432 MiB`** (`< 36%` of the `4.000 MiB` cap), with **`-4 B` net `.bss`**.

---

## 3. Three Sharp Adversarial Self-Q&As (Real-World Boundaries & Dual-Core 4–8 GB RAM Limits)

### Q1 (GTA V Real-World Boundary): If a user launches GTA V (`110+ GB` `.rpf`, Rockstar Games Launcher, BattlEye) on a dual-core 4–8 GB RAM KiraOS laptop, what does `Kira-ShimDB` actually fix—and where does it hit a hard wall?
**Answer:** `Kira-ShimDB` deterministically fixes **PE launch routing and compatibility friction** with zero IAT CoW dirtying: it maps `GTA5.exe` / `PlayGTAV.exe` to `KIRA_PE_ROUTE_PROTON_DXVK` (DX11 preferred over DX12 on iGPUs), disables buggy sync modes if `/dev/ntsync` is absent, and emits `KSDB_Q_PE_VKD3D_LOW_VRAM` / `DXVK_GPL_OFF` when needed—all in `< 40 ns` and `0 B` `.bss`. **Hard walls it cannot magic away:**
1. **Kernel Anti-Cheat (GTA Online / BattlEye):** Neither `Kira-ShimDB` nor Wine/Proton can run Windows ring-0 `BEDaisy.sys`; `kira_steam_resolve_compat_verdict()` must honestly flag GTA Online as blocked unless the publisher enables Linux Proton BattlEye runtime, leaving Story Mode / offline play as the supported path.
2. **4 GB RAM Physics Wall:** On a 4 GB dual-core iGPU system (where `512 MiB–1 GiB` is UMA VRAM), GTA V's RAGE engine consumes `2.8–3.8 GiB` working set alone. Even with KiraOS's `1.43 MiB` OS binaries and `kira_zram`, a 4 GB host will hit heavy zram/swap thrashing and 1% low stalls during fast driving unless running 720p low textures with `zram` + background apps suspended (`--suspend-pids`); **8 GB RAM is the real floor for playable dual-core GTA V**.

### Q2 (DX12 / `vkd3d-proton` vs. `N103 <= 4 KiB` Scope): Modern DX12 games and DRM-packed PEs dynamically resolve APIs (`GetProcAddress`) and encrypt `.text`. Doesn't dropping Windows's IAT hook engine (`shimeng.c`) and byte-patching (`SeiApplyPatch`) make `Kira-ShimDB` toothless for DX12 titles?
**Answer:** No—attempting IAT hooking or in-memory byte patching inside `kira-run` would be both **security-hostile** (breaking W^X / `PR_SET_MDWE` and splitting shared CoW pages on 4–8 GB RAM) and **architecturally wrong** on Linux, where Wine/Proton's own `ntdll`/`kernelbase` and `vkd3d-proton` already own the Win32/DX12 boundary. `Kira-ShimDB`'s PE identity key hashes COFF/Optional header invariants (`timestamp`, `size_of_image`, `subsystem`, `machine`, `basename_lower`), which remain unencrypted even on UPX/DRM-packed PEs. For DX12 titles on 4–8 GB dual-core iGPUs, the #1 real-world failure mode is not a missing Win32 API hook—it is **`vkd3d-proton` exhausting UMA VRAM (`VK_ERROR_OUT_OF_DEVICE_MEMORY`)** or saturating both CPU cores during PSO compilation. `Kira-ShimDB` directly targets that boundary via declarative quirks (`KSDB_Q_PE_VKD3D_LOW_VRAM` -> `VKD3D_CONFIG=no_upload_hvv`, `KSDB_Q_PE_FORCE_WINED3D` / DX11 fallback flags, and `dxvk.numCompilerThreads=1` via `kira_dxvk_conf_t`), while honestly deferring engine-level DX12 shader bugs to upstream `vkd3d-proton` updates rather than fragile binary hot-patching.

### Q3 (Android APK Execution Boundary on Dual-Core 4–8 GB RAM): Does `Kira-BinderBox` mean any Android 15/16 APK will run smoothly alongside desktop apps or games on a 4 GB dual-core x86_64 KiraOS machine?
**Answer:** No—and claiming so would hide three real-world execution walls:
1. **ISA Mismatch (`arm64-v8a`-only APKs on x86_64):** `Kira-BinderBox` audits 16 KiB ELF `PT_LOAD`/`GNU_RELRO` alignment and prevents silent `SIGSEGV`, but if an APK ships only `lib/arm64-v8a/*.so` on an x86_64 host, execution still depends on an external binary translator (`libndk_translation` / `libhoudini`) inside Waydroid, which adds `200–400 MiB` RAM and `30–50%` CPU overhead on a 2-core chip.
2. **Container Memory Floor vs. Co-Residency:** Even with `Kira-BinderBox`'s zero-copy `KBTX-ZC` (`0 B` extra parcel copy) and `PSI_CRITICAL -> dex2oat --compiler-filter=verify -j1` throttling, a booted LineageOS/Waydroid Android container (`zygote64` + `system_server` + `surfaceflinger` + 1 app) occupies **`~650–950 MiB` RSS**. On a 4 GB laptop, Android apps and lightweight desktop apps can coexist, but launching GTA V or a heavy DX12 game requires `kira-run` to trigger `kira_waydroid`'s two-phase `Kira-BinderFreezeGuard` / 90 s idle `cgroup.kill` teardown first rather than keeping both resident.
3. **Host-Compositor Coupling & Kernel Trust:** Single-planar `zwp_linux_dmabuf_v1` modifier filtering requires `kira-compositor` (`src/kira_wayland_dmabuf.c`) to honor the per-client single-plane policy flag from `kira-run`; and unlike ARM64 EL2 `pKVM`/Microdroid, namespace + `binderfs` isolation shares the host Linux kernel (a kernel Binder CVE like CVE-2025-68260 remains a host-kernel boundary, mitigated—not eliminated—by `KBTX-ZC` keeping desktop IPC off `/dev/binder`).

---

## Section 6 — Team 4A: `kira-ai` Cycle 12 Winners (`S2`, `S6`, Prefix-Only `S3`)

# Wave 34 — Team 4 (`kira-ai`) Synthesis: AI Intelligence Cycle 12 Winners (`S2`, `S6`, Prefix-Only `S3`)

**Date:** 2026-12-11 | **Target Binary:** `build/kira-ai` (`v0.1.0-alpha`, pure C11, dual-core x86_64 iGPU laptop, 4–8 GB RAM)  
**Primary Inputs:** `docs/research/91_AI_INTELLIGENCE_CYCLE12_SELF_REWARD_SCOREBOARD_QNA.md` (Study 91) cross-checked against live `build/kira-ai` ELF sections, `Makefile`, and C11 sources (`src/kira_ai.c`, `src/kira_spec_decode.c`, `src/kira_kvcache.c`, `src/kira_paged_kv_quant.c`, `src/kira_schema.c`, `src/kira_jsonrpc.c`, `src/kira_sampler.c`, `src/kira_utf8.c`).

---

## 1. Real `build/kira-ai` Baseline & Cycle 12 3-Critic Gate

Live inspection of `build/kira-ai` and `Makefile` establishes the exact pre-Wave-34 envelope:

| Metric | Live Verified Value (`build/kira-ai`) | Build & Runtime Contract |
| :--- | :--- | :--- |
| **ELF Size on Disk** | `289,232 B` (`282.5 KiB` / `283 KiB`) | 48 C11 translation units linked via `Makefile` |
| **Section Sizes (`size`)** | `.text = 250,053 B` · `.data = 2,936 B` · `.bss = 199,840 B` (`dec = 452,829 B`) | `gcc -std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero -fcf-protection=full -Wl,-z,ibt,-z,shstk -Wl,-z,now -Wl,--gc-sections` |
| **Dynamic Deps (`readelf -d`)** | Strictly `libm.so.6` + `libc.so.6` | Zero Python, C++, Rust, OpenSSL, or third-party `.so` links |
| **Existing Core Modules** | `kira_ai.c` (6,032 LoC), `kira_jsonrpc.c` (2,011 LoC), `kira_kvcache.c` (1,960 LoC), `kira_spec_decode.c` (1,747 LoC), `kira_schema.c` (1,592 LoC), `kira_sampler.c` (1,106 LoC), `kira_paged_kv_quant.c` (861 LoC), `kira_bpe.c` (646 LoC), `kira_ifc.c` (563 LoC), `kira_utf8.c` (548 LoC) | `--selftest` currently passes through `RFC-W31-T4` (`R4_prov_lease`, `Q8_ai_quota`, `R5_wrrf_k10`, `gguf_v3`, `jsonrpc_v2`) |

### Cycle 12 3-Critic Scoreboard Disposition

| Rank | ID | Proposal | Critic 1 (Systems) | Critic 2 (Security) | Critic 3 (Latency/ROI) | **Mean** | **Wave 34 Action** |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **1** | `S6` | `Kira-XGramMask` | 77 (`BUILD_NEXT`) | 74 (`BUILD_NEXT`) | **88** (`BUILD_NOW`) | **79.7** | **SHIP v1 in Wave 34** (with `>131k` vocab fix, arena GC, compiler cap, `TagDispatch` lock) |
| **2** | `S2` | `Kira-SuffixSpec` | **84** (`BUILD_NOW`) | 80 (`BUILD_NOW`) | 73 (`BUILD_NEXT`) | **79.0** | **SHIP FIRST in Wave 34** (with `explicit_bzero`, `0xFFFF` fix, `recycle_valid_mask`, `_Static_assert`) |
| **3** | `S3` | `Kira-RadixSinkKV` | 66 (`BUILD_NEXT`) | 76 (`BUILD_NEXT`) | 85 (`BUILD_NOW`) | **75.7** | **SHIP PREFIX-ONLY in Wave 34** (with per-NS quotas + `SO_PEERCRED`; defer 4-bit RoPE compaction) |
| 4 | `S4` | `Kira-CaMeL-Cap` | 63 (`DEFER`) | 79 (`BUILD_NEXT`) | 44 (`REJECT`) | **62.0** | **DEFER** (Dual-LLM doubles 2-core latency/battery; `.bss` HMAC security theater) |
| 5 | `S1` | `Kira-TernaryLUT` | 45 (`DEFER`) | **84** (`BUILD_NOW`) | 45 (`DEFER`) | **58.0** | **DEFER** (fatal `vpsignb` two's-complement bug; 438 MB heap repack; niche 1.58-bit ecosystem) |
| 6 | `S5` | `Kira-MmapHybridRAG` | 45 (`REJECT`) | 66 (`DEFER`) | 62 (`DEFER`) | **57.7** | **REJECT** (60–90 KiB `-O2` `.text` bloat; `MADV_DONTNEED` no-op on `MAP_SHARED`; multi-hour ingest) |
| 7 | `S7` | `Kira-AmbientPrewarm` | 55 (`DEFER`) | 42 (`REJECT`) | 36 (`REJECT`) | **44.3** | **REJECT** (fail-open clipboard/title snooping; 136 KiB `.bss` bloat; C-state/battery drain) |

---

## 2. Wave 34 Team 4 (`kira-ai`) Concrete Sprint Plan

Execution order follows risk-adjusted ROI and Critic 1/2/3 gating: **`S2` -> Prefix-Only `S3` -> Hardened v1 `S6`**. All three work across *every* standard Q4/IQ4 GGUF model, require `0 B` of extra model weights, preserve `libm.so.6` + `libc.so.6` exclusively, and compile cleanly under the existing `Makefile` `-std=c11 -O2 -Wall -Wextra -Werror` flags.

### Workstream 1 (`W34-T4-A`): `S2 Kira-SuffixSpec` — Zero-Draft-Weight Suffix Speculative Drafter
- **Target Files:** `include/kira_spec_decode.h`, `src/kira_spec_decode.c` (sits alongside existing `kira_sd_mtree_t` and feeds `kira_sd_mtree_verify_prob()` / greedy verifier; KV rollback wired to existing `kira_kvc_seq_truncate()`).
- **Mandatory Critic 1 & Critic 2 Fixes Applied:**
  1. **Session/Namespace Isolation & Volatile Scrub (`Critic #2`):** Add `uint32_t session_ns_id` to `kira_suffix_spec_t`. Expose `kira_ss_scrub(kira_suffix_spec_t *ss)` using a volatile-pointer byte wipe (`volatile uint8_t *p`) — ISO C11 compliant without requiring `_GNU_SOURCE` `explicit_bzero` — invoked automatically on session switch, `session_ns_id` mismatch, and across untrusted-RAG -> confidential-prompt boundaries.
  2. **`0xFFFF` Sentinel Collision Fix (`Critic #1`):** Trigger the `< 200 ns` `head[]`/`prev[]` epoch clear when `(ss->total_len & 0xFFFFu) == 0xFFFEu` (every `65,534` tokens instead of `65,536`) so monotonic `uint16_t` positions stored in `head[]`/`prev[]` stay strictly in `[0x0000u..0xFFFDu]` and **never** collide with `KIRA_SS_INVALID_POS = 0xFFFFu`.
  3. **BPE Token ID `0` Valid-Bit Fix (`Critic #1`):** Add `uint32_t recycle_valid_mask` (1 bit per 32 direct-mapped `recycle_key[32]`/`recycle_val[32]` slots) so valid BPE token `0` is never confused with an empty slot.
  4. **Strict `_Static_assert` & API Bounds (`Critic #1/#2`):**
     - Exact struct size becomes **`3,880 B`** (`2048 ring + 256 recycle + 28 counters/masks/ns_id + 1024 prev + 512 head + 12 state/pad`), locked with `_Static_assert(sizeof(kira_suffix_spec_t) == 3880u, ...)` and `_Static_assert(sizeof(kira_suffix_spec_t) <= 4096u, ...)`.
     - Guard `kira_ss_verify_stochastic()` with `isfinite(p) && isfinite(u) && p >= 0.0f && p <= 1.0f`, clamping `1.0f - p` against `0.0f` division when `p == 1.0f`, and clamp `k <= KIRA_SS_MAX_DRAFT` (`8u`) on all entry points.
  5. **Dual-Core `beta` Calibration (`Critic #1/#3`):** Default `max_k = 4` (instead of `6`) on 2-core CPUs and expose runtime `ema_accept_q8` threshold `102` ($\alpha \ge 0.40$) to protect against real-world dual-core $\beta \approx 0.20\text{–}0.30$ verification cost; pair with streaming argmax verification to avoid unbudgeted `9 × 128k × 4 B = 4.5 MiB` scratch logits.

### Workstream 2 (`W34-T4-B`): Prefix-Only `S3 Kira-RadixSinkKV` — Isolated OS System-Prompt Prefix Reuse
- **Target Files:** New `include/kira_radix_sink_kv.h` + implementation in `src/kira_kvcache.c` (integrated with existing `kira_kvc_pin_safety_prefix()`, `kira_kvc_seq_abort_zeroize()`, `kira_kvguard_teardown_page()`, and `SO_PEERCRED` peer extraction in `src/kira_ai.c` / `src/kira_ipc.c`).
- **Explicit Scope Cut (`Critic #1/#3`):** Ship **strict prefix-only radix reuse + Sink/Recency pinning** (61%–97% TTFT and prefill energy win on repeated 512–1,024-token KiraOS system prompts). **Defer middle-page `KIVI-4S` RoPE delta-rotation compaction** and `NoHairCache` power-law attention-mass eviction (`decay_lut_q16`, `kira_rskv_observe_attn`) to v0.2 so Wave 34 incurs zero inner-loop attention-score overhead and zero 4-bit dequant-rotate-requant precision drift.
- **Mandatory Critic 1 & Critic 2 Fixes Applied:**
  1. **Per-Namespace Quotas (`Critic #2`):** Expand `KiraNsSlot` to `32 B` (`keyed_salt[2]`, `peer_uid`, `peer_pid`, `max_nodes`, `used_nodes`, `max_pages`, `used_pages`). Partition the 64-node / 192-page pool with hard quotas (e.g., `KIRA_NS_OS_SYS = 0`: 32 nodes / 64 pages reserved; each of 7 app NSes capped at `<= 8` nodes / `<= 24` pages), neutralizing cross-NS Prime+Probe eviction side-channels and pinning DoS.
  2. **`SO_PEERCRED` Authentication & Disconnect-Safe Reaping (`Critic #2`):** `kira_rskv_ns_register()` binds `(peer_uid, peer_pid)` obtained from kernel `SO_PEERCRED` on the `AF_UNIX` daemon socket—never trusting a client-supplied raw `ns_id`. Guard `ref_count` against `0xFFFFu` overflow (`-EOVERFLOW`) and add `kira_rskv_reap_peer(st, peer_pid, evict_cb, ctx)` invoked on socket EOF/`POLLRDHUP` to release leaked pins and zeroize private pages.
  3. **Salt & Token-Collision Hygiene (`Critic #2`):** Apply `madvise(..., MADV_DONTDUMP)` (best-effort) + volatile scrub on `KiraNsSlot.keyed_salt`, and store both `first_token` and a 32-bit full-block token CRC32C alongside 64-bit SipHash-2-4 `prefix_hash` (plus verify full block tokens when backing token ring is present) to close 64-bit hash collision risks.
  4. **Capacity & Struct Precision (`Critic #1`):** Default `page_tokens = 32u` (64 nodes × 32 tokens = 2,048 radix tokens across namespaces; 192 pages × 32 = 6,144 resident tokens). Drop deferred `NoHairCache` LUT/PRNG fields so exact `sizeof(KiraRadixSinkState) == 3,896 B` (`2048 nodes + 1536 pages + 256 ns + 56 scalars/pad`), locked with `_Static_assert(sizeof(KiraRadixSinkState) == 3896u, ...)` and `_Static_assert(sizeof(KiraRadixSinkState) <= 4096u, ...)`.

### Workstream 3 (`W34-T4-C`): Hardened v1 `S6 Kira-XGramMask` — Fail-Closed KiraMCP v2 Structured Masking
- **Target Files:** New `include/kira_xgram_mask.h`, `src/kira_xgram_mask.c` (added to `build/kira-ai` in `Makefile`), hooking into `src/kira_schema.c` (tool schema registration), `src/kira_sampler.c` (`kira_sampler_sample_zeroalloc` masked sparse/dense sampling path), and `src/kira_utf8.c`.
- **Explicit Scope Cut (`Critic #1/#3`):** Scope Wave 34 v1 to **flat KiraMCP v2 tool schemas** (objects, typed primitives, enums, bounded arrays, `oneOf` tool-name dispatch, `KXG_MAX_JSON_DEPTH = 16`, fail-closed `KXG_ERR_UNSUPPORTED_SCHEMA`), **Adaptive Token Mask Cache** (`ACCEPT_LIST` / `REJECT_LIST` / `BITSET`), **9-state RFC 3629 UTF-8 byte DFA**, and **precompiled primitive-rule cache** (`json_string`, `json_number`, `json_bool`, `json_ws`). Defer BPE greedy multi-token fast-forward jumping to v1.1 (eliminating BPE merge-boundary risk and keeping GCC 15 `-O2` `.text` tightly bounded).
- **Mandatory Critic 1 & Critic 2 Fixes Applied:**
  1. **`>131k` Vocab OOB Fix (`Critic #2`):** Raise `KXG_MAX_VOCAB` to `262144u` (`KXG_BITSET_WORDS = 4096u`, `32 KiB` max `scratch_mask` inside heap/arena-allocated `KxgRuntime`, `0 B` static `.bss`) **and** enforce fail-closed `if (vocab_size == 0 || vocab_size > KXG_MAX_VOCAB) return KXG_ERR_VOCAB_TOO_LARGE;` at both compile and `kxg_apply_logits()` entry. Active loops iterate only `bitset_words = (vocab_size + 63u) / 64u` (`512` words for 32k, `2048` for 128k, `2374` for Qwen2.5 151,936, `4000` for Gemma-3 256k), keeping 128k hot working set in L1d.
  2. **Arena Compaction & Compiler DoS Cap (`Critic #1/#2`):** Add `kxg_arena_compact()` (mark-and-sweep live nodes reachable from `heads[0..head_count-1]`) triggered whenever `arena_used >= 448u`, plus hard fail-closed `KXG_ERR_ARENA_EXHAUSTED` if all 512 nodes are live. Cap schema compilation at `KXG_MAX_STATES = 256u`, `KXG_MAX_COMPILE_OPS = 4000000u`, `KXG_MAX_SCHEMA_RAM = 1048576u` (`1 MiB`), and reuse precompiled primitive rules across schemas to avoid both `O(|S|·|V|)` hang DoS and a 4–8 MiB BPE prefix trie.
  3. **`TagDispatch` & `Q-LLM` Isolation (`Critic #2`):** Allow transition out of `KXG_MODE_CONSTRAINED` on `</tool_call>` **strictly** when `rt->mode == KXG_MODE_DONE`. Add `KXG_RT_F_QUARANTINED` runtime flag that permanently masks `trigger_token_id` (`<tool_call>`) to `-INFINITY` in `PASSTHROUGH` mode during untrusted/quarantined runs.
  4. **ISO C11 & Struct Hygiene (`Critic #1`):** Replace `#pragma once` with strict `#ifndef KIRA_XGRAM_MASK_H` guards; add `uint32_t state_flags` to `KxgStateCache` so `_Static_assert(sizeof(KxgStateCache) == 32u)` and `_Static_assert(sizeof(KxgStackNode) == 8u)` compile cleanly under `-std=c11 -Werror`.

---

## 3. Exact `.text` / `.bss` Budgets & `build/kira-ai` Projection

All `.text` estimates are calibrated to **real `Makefile` flags (`GCC 15 -std=c11 -O2 -ffunction-sections -fdata-sections -fcf-protection=full`)**, correcting the optimistic `-Os` estimates flagged by Critic #1.

| Component | Target File(s) | `.text` Delta (`-O2` Budget) | `.bss` Delta (Exact) | Heap / Arena Cap | Hard Gate |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Current Baseline** | `build/kira-ai` (48 `.c` files) | `250,053 B` | `199,840 B` | Existing session | `289,232 B` ELF |
| **`S2 Kira-SuffixSpec`** | `src/kira_spec_decode.c` | `+1,600 – 2,200 B` (`<= 3.0 KiB`) | `+3,880 B` (`_Static_assert`) | `0 B` heap | `0` extra deps |
| **`S3 Kira-RadixSinkKV` (Prefix-Only)** | `src/kira_kvcache.c` | `+2,600 – 3,400 B` (`<= 4.0 KiB`) | `+3,896 B` (`_Static_assert`) | `0 B` heap | `SO_PEERCRED` bound |
| **`S6 Kira-XGramMask` (v1 Hardened)** | `src/kira_xgram_mask.c` + hooks | `+18,000 – 24,000 B` (`<= 26.0 KiB`) | `0 B` static `.bss` | `36.4 KiB` session `KxgRuntime` + `<= 1.0 MiB` compiled schema | `<= 262,144` vocab |
| **Wave 34 Total Delta** | **3 modules (`+1` new `.c`)** | **`+22.2 – 29.6 KiB` (`<= 33.0 KiB`)** | **`+7,776 B` (`+7.59 KiB`)** | **`<= 1.04 MiB` peak** | Strictly `libm` + `libc` |
| **Projected Post-W34 `build/kira-ai`** | `build/kira-ai` (49 `.c` files) | **`~273 – 280 KiB`** | **`207,616 B` (`202.8 KiB`)** | `~312 – 320 KiB` stripped ELF | `< 330 KiB` ELF ceiling |

---

## 4. Mandatory `RFC-W34-T4` `--selftest` Verification Suite (`src/kira_ai.c`)

Add `kira_ai_selftest_w34_t4_ai_winners(void)` to `src/kira_ai.c` emitting:
`[kira-ai] RFC-W34-T4 selftest PASS (S2_suffix_spec=ok S3_radix_prefix=ok S6_xgram_mask=ok)`

1. **`S2_suffix_spec` Checks (6 assertions):**
   - `sizeof(kira_suffix_spec_t) == 3880u` compile-time `_Static_assert`.
   - Bit-exact lossless greedy equivalence across synthetic JSON/C11 repeated streams and 512-identical-token adversarial DoS stream (proving `<= 8` probes, no cycle).
   - Epoch wraparound across `70,000` continuous ingested tokens crossing `65,534`/`65,536` (`0xFFFF` never aliased).
   - BPE token ID `0` micro-recycle hit vs. uninitialized slot miss via `recycle_valid_mask`.
   - `kira_ss_scrub()` + session `session_ns_id` switch leaves `0` nonzero bytes in `ring[]`/`recycle_*[]`.
   - `kira_ss_verify_stochastic()` rejects `NaN`, `p > 1.0f`, handles `p == 1.0f` without `0/0`, and rejects `k > 8`.
2. **`S3_radix_prefix` Checks (6 assertions):**
   - `sizeof(KiraRadixSinkState) == 3896u` compile-time `_Static_assert`.
   - Cross-namespace isolation: identical token prefix inserted under `NS_1` (UID 1000, PID A) returns `0` matched pages under `NS_2` (UID 1000, PID B), while `KIRA_NS_OS_SYS = 0` matches read-only across both.
   - Per-NS quota enforcement: `NS_1` attempting to allocate `> max_nodes` (`8`) or `> max_pages` (`24`) returns `-ENOSPC` and increments `stat_quota_denies` without evicting `KIRA_NS_OS_SYS` or `NS_2`.
   - `ref_count` overflow guard at `0xFFFFu` returns `-EOVERFLOW`.
   - Disconnect-safe `kira_rskv_reap_peer()` drops all pins for a crashed `peer_pid` and invokes `evict_cb` with `secure_zero = true`.
   - `model_sig_hash` mismatch invalidates stale prefixes cleanly.
3. **`S6_xgram_mask` Checks (6 assertions):**
   - `sizeof(KxgStateCache) == 32u` and `sizeof(KxgStackNode) == 8u` `_Static_assert`.
   - Vocab bounds: `vocab_size = 151936` (Qwen2.5) and `256000` (Gemma-3) succeed without OOB; `vocab_size = 262145` fails closed with `KXG_ERR_VOCAB_TOO_LARGE`.
   - Arena GC compaction: feeding `> 1,000` valid flat JSON array tokens compacts `arena[512]` cleanly without `KXG_ERR_ARENA_EXHAUSTED`; depth `17` nested `{` is masked out (`KXG_MAX_JSON_DEPTH = 16`).
   - Compiler DoS & fail-closed: unsupported `patternProperties` returns `KXG_ERR_UNSUPPORTED_SCHEMA`; state explosion `> 256` fails closed.
   - 9-state RFC 3629 UTF-8 DFA: split 3-byte Devanagari / 4-byte emoji token sequence passes; overlong `0xC0 0xAF`, surrogate `0xED 0xA0 0x80`, and lone continuation `0x80` are masked to `-INFINITY`.
   - `TagDispatch` security: `</tool_call>` is masked until `KXG_MODE_DONE`; under `KXG_RT_F_QUARANTINED`, `<tool_call>` stays masked to `-INFINITY`.

---

## 5. Three Sharp Adversarial Self-Q&As: Why `S1`, `S4`, `S5`, and `S7` Stay Out of Wave 34

### Q1: `S1` (`Kira-TernaryLUT`, 58.0) scored the highest Security grade (`84/100`) and promises 4×–5× CPU GEMV speedups—aren't we leaving free dual-core performance on the table by deferring it?
**Answer:** No—shipping `S1` in Wave 34 would ship a **mathematically broken kernel for <2% of models while blowing 4 GB laptop RAM**. First, Critic #1 caught a fatal SIMD arithmetic bug: applying `_mm256_sign_epi8` (`vpsignb`) independently to split `lut_lo` and `lut_hi` corrupts two's-complement negation (`-((hi<<8)|lo) != ((-hi)<<8)|(-lo)` for every non-zero low byte), requiring unpacking to `int16` + `vpsignw`. Second, load-time `TQ1_0 -> TL2` repacking turns file-backed evictable `mmap` pages into `~438 MB` of dirty anonymous heap RAM—causing immediate swap thrash on 4 GB laptops. Third, `TQ1_0`/`TQ2_0` collapse on standard Q4_K_M/IQ4_NL GGUFs and only run rare native 1.58-bit models (`BitNet b1.58`) that also need unbudgeted `ReLU²`/`subln` runtime wiring. `S2`+`S3`+`S6` accelerate **100%** of standard GGUFs with zero heap repack.

### Q2: `S4` (`Kira-CaMeL-Cap`, 62.0) scored `79/100` on Security—why defer an IFC capability system when `kira-ai` already handles KiraMCP v2 tool calls?
**Answer:** Because `S4`'s architecture is **both cryptographically mislayered and economically unviable on a dual-core laptop**. Computing SHA-256 + HMAC-SHA256 over a 16-slot `.bss` table does not defend against in-process memory corruption (the same `.bss` holds `g_cap_ctx.session_key`), and its `Check 4` actually had a confused-deputy bypass (omitting `arg.label.integ_level` integrity verification). Worse, `CaMeL`'s real security boundary requires running a **Dual-LLM (`P-LLM` + `Q-LLM`)** on untrusted tool outputs—doubling inference latency, battery draw, and KV-cache churn on a 6–15 tok/s 2-core CPU while degrading 1.5B–3B local model utility under opaque `$kvar_id` handles. `kira-ai` already enforces deterministic `src/kira_ifc.c` taint labels + `R4` provenance leases + `KXG_RT_F_QUARANTINED` tool-call masking without Dual-LLM doubling.

### Q3: Why were `S5` (`Kira-MmapHybridRAG`, 57.7) and `S7` (`Kira-AmbientPrewarm`, 44.3) outright `REJECT`ed instead of merely `DEFER`red?
**Answer:** Both violate core KiraOS systems, privacy, and battery invariants at the architectural level rather than needing minor bugfixes:
- **`S5` (`REJECT`):** Claims 1,250 LoC / 22 KiB for IVF-RaBitQ + FWHT + BM25F + `inotify` + WAL + compactor + `SIGBUS` handler, when realistic GCC 15 `-O2` cost is **60–90 KiB** (+25–30% binary bloat). Its RSS enforcement relies on `madvise(MADV_DONTNEED)` over `MAP_SHARED` (a **no-op** for Linux file page cache), uses async-signal-unsafe `siglongjmp` from `SIGBUS` in a multi-threaded daemon, widens Landlock/seccomp with `inotify`/`openat2`/`renameat2`, omits `.env`/SSH-key secret filtering, and ignores multi-hour 2-core CPU embedding ingestion. A local RAG indexer belongs in a separate unprivileged helper process, never inside `kira-ai`.
- **`S7` (`REJECT`):** Performs **fail-open ambient clipboard and window-title snooping** (bypassed trivially by passphrases, OTPs, non-English incognito titles, and XWayland) that injects untrusted webpage titles directly into `kira-ai`'s KV prefix before the user presses `Super+Space` (zero-click indirect prompt injection). It burns **`136 KiB` of static `.bss`** (34× over budget), underestimates single-core 256-token prefill latency by **20×** (`2.1–4.3 s` actual vs. `<= 120 ms` claimed), wakes CPU 1 out of C8/C10 sleep on 95%+ unused window switches, and is made redundant by `S3` (`Kira-RadixSinkKV`).

---

## Section 7 — Team 4B: CI, GCC 15 `_FORTIFY_SOURCE=3` & Live UEFI ISO Failure Fix

# Subagent Syn-7 — Team 4 CI, GCC 15 `_FORTIFY_SOURCE=3` & Live UEFI ISO Failure Fix

**Scope**: KiraOS `v0.1.0-alpha` Wave 34 Team 4 Synthesis (`2026-12-11`)  
**Repository**: `/working_dir/c_a9eac48f2cc02d52/kiraos-os` (HEAD `5634834`)  
**Target Workflows**: `.github/workflows/kiraos-ci.yml` (`KiraOS v0.1.0-alpha CI`) and `.github/workflows/build-iso.yml` (`KiraOS Build, Visual QA & Bootable UEFI ISO`)

---

## 1. Exact Root Cause of Live GitHub Actions Run `48800622457`

### Culprit Script & Failure Chain
The error `[FAIL] Manifest target must not be a symlink: .../build/iso_work/rootfs/etc/os-release` is emitted by **`scripts/kira-build-iso.sh` line 682** inside `verify_sha256sums_manifest()`:

1. **Debian Bookworm `base-files` creates a symlink**: In `run_full_iso_build()` (`scripts/kira-build-iso.sh:1724–1725`), `mmdebstrap --variant=minbase ... bookworm "${ROOTFS}"` installs Debian Bookworm's `base-files`, which ships:
   - `${ROOTFS}/usr/lib/os-release` (regular file, `0644`)
   - `${ROOTFS}/etc/os-release -> ../usr/lib/os-release` (**symlink**, verified on local Bookworm host: `lrwxrwxrwx /etc/os-release -> ../usr/lib/os-release`)
2. **Bash redirection follows symlinks**: `run_full_iso_build()` calls `stage_kira_overlay "${ROOTFS}"` (`line 1728`). Inside `stage_kira_overlay()` (`line 807`):
   ```bash
   render_os_release > "${target_dir}/etc/os-release"
   ```
   Shell output redirection `>` calls `open(..., O_WRONLY|O_CREAT|O_TRUNC)` without `O_NOFOLLOW`. It follows the pre-existing symlink, overwrites `${ROOTFS}/usr/lib/os-release`, and **leaves `${ROOTFS}/etc/os-release` as a symlink**. `chmod 0644` (`line 810`) likewise dereferences the symlink.
3. **Manifest verification trips on `-L`**: Lines `812–831` add `"etc/os-release"` to `etc/kira/SHA256SUMS` (`sha256sum` follows symlinks and succeeds), then line `834` invokes `verify_sha256sums_manifest "${target_dir}" "etc/kira/SHA256SUMS"`. At lines `680–684`:
   ```bash
   check_path="${tree_root}/${rel_path}"
   if [[ -L "${check_path}" ]]; then
     echo "  [FAIL] Manifest target must not be a symlink: ${check_path}" >&2
     return 1
   fi
   ```
   `run_verify_rootfs()` (`line 1601`) enforces the exact same `-L` rejection for `etc/os-release`.
4. **Why offline CI never caught it**: `--stage-rootfs <empty-dir>` stages into an empty directory where `etc/os-release` does not pre-exist, so `>` creates a regular file. Only live `mmdebstrap bookworm` pre-populates the `base-files` symlink.

### Complete Symlink Audit of `rootfs/etc/*` and All Manifest Targets
Auditing every path in `stage_kira_overlay()` (`rel_files`, lines `777–830`), `assert_safe_target_dir()` (`lines 732–742`), and Debian Bookworm `minbase` + `MMDEBSTRAP_GAMING_DESKTOP_PACKAGES`:

| Path / Directory | Debian Bookworm Type | In `SHA256SUMS`? | Risk / Guard Status |
| :--- | :--- | :--- | :--- |
| `etc/os-release` | **Symlink** (`../usr/lib/os-release`) | **Yes** (`line 816`) | **P0 LIVE FAILURE** — must safely replace known `base-files` symlink with regular file & sync `usr/lib/os-release` |
| `etc/kira/{pwa-lockdown.conf,services.conf}` | Not in Debian | Yes (`lines 813–814`) | Safe — KiraOS-only dir, guarded by `-L` fail-closed check at `line 794` |
| `etc/udev/rules.d/70-kira-hardware.rules` | `/etc/udev` & `rules.d` are real dirs (`drwxr-xr-x`); file is KiraOS-only | Yes (`line 815`) | Safe — guarded at `line 794`; add `-L` check on `etc/udev` and `etc/udev/rules.d` parent dirs |
| `system/bin/kira-*` (6 ELF64 binaries) | Not in Debian | Yes (`line 779`) | Safe — KiraOS-only `/system` tree |
| `system/shell/**` | Not in Debian | Yes (`line 827`) | Safe — `rm -rf` recreated + `find system/shell -type f` excludes symlinks |
| `boot/grub/grub.cfg`, `boot/loader/entries/kiraos.conf` | Not shipped as symlinks in `mmdebstrap` rootfs | Yes (`lines 817–818`) | Low risk — add `-L` fail-closed guard on `boot`, `boot/grub`, `boot/loader`, `boot/loader/entries`, and both files before `>` |
| `etc/mtab`, `etc/localtime`, `etc/rmt`, `etc/alternatives/*`, `etc/rc*.d/*`, `etc/modules-load.d/modules.conf` | Symlinks in Bookworm | **No** | Safe — never hashed into `etc/kira/SHA256SUMS` or `iso/SHA256SUMS` |
| `bin`, `sbin`, `lib`, `lib64` (usrmerge) | Symlinks to `usr/*` | **No** | Safe — `assert_safe_target_dir()` only checks `""`, `usr`, `etc`, `usr/local`, `usr/local/bin` (all real dirs in Bookworm) |

**Conclusion**: `etc/os-release` is the **sole** Bookworm symlink colliding with `verify_sha256sums_manifest`.

---

## 2. Audit of `Makefile`, `.github/workflows/*.yml`, GCC 15 `_FORTIFY_SOURCE=3`, 4.000 MiB Cap & Security Gate

### A. `Makefile` Audit
- **Current `CFLAGS` (`Makefile:2`)**:
  ```makefile
  CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero
  ```
- **Finding 1 (Missing `_FORTIFY_SOURCE=3` parity)**: `-D_FORTIFY_SOURCE=3` is **absent** from `Makefile`. Ubuntu GitHub Actions runners (`ubuntu-latest`) enable `_FORTIFY_SOURCE=3` by default under `-O2`, whereas Debian 12 (local VM, `gcc 12.2.0`) does not. This parity gap let the P0 `realpath()` overflow in `src/kira_run.c` (fixed in `6b0f8f7`) slip past local builds.
  - **Critical GCC/Ubuntu subtlety**: Passing bare `-D_FORTIFY_SOURCE=3` on Ubuntu runners where GCC already predefines `_FORTIFY_SOURCE` triggers `error: "_FORTIFY_SOURCE" redefined [-Werror]`. The portable, zero-warning flag pair is **`-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3`**.
- **Finding 2 (Empirical `_FORTIFY_SOURCE=3` & GCC 15 verification on HEAD `5634834`)**:
  - Compiled all 6 binaries cleanly with `-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror` (`0` warnings, `0` errors).
  - Scanned all `src/*.c` and `include/*.h` for GCC 15 `-Wunterminated-string-initialization` (`char x[N] = "..."` where `strlen == N`): **0 hits**.
  - **Exact 6-binary ELF size delta**:
    - `kira-init`: `184,784 B -> 185,120 B` (`+336 B`)
    - `kira-run`: `329,776 B -> 334,400 B` (`+4,624 B`)
    - `kira-pkg`: `205,272 B -> 209,672 B` (`+4,400 B`)
    - `kira-ai`: `289,232 B -> 289,976 B` (`+744 B`)
    - `kira-compositor`: `234,392 B -> 234,776 B` (`+384 B`)
    - `kira-ctl`: `248,824 B -> 249,408 B` (`+584 B`)
    - **Total**: `1,492,280 B (1.423 MiB)` -> **`1,503,352 B (1.434 MiB)`** (`+11,072 B` / `+0.74%`), leaving **2.566 MiB headroom** under the `4,194,304 B (4.000 MiB)` cap.
- **Finding 3 (No `Makefile` size-cap target)**: The `<= 4,194,304 B` 6-binary cap is only checked inside `kira-security-gate.sh` and `kira-build-iso.sh --w31-check`, not in `Makefile` or `build-iso.yml`.

### B. `.github/workflows/kiraos-ci.yml` Audit
- **Stale step labels**: Line 27 says `Run security gate (Checks 1-90b)` (actual HEAD is Checks 1–91b, 204/204; Wave 34 will be Checks 1–92b) and line 30 says `Run QA suite (414/414)` (actual HEAD is 418/418).
- **Missing ISO symlink regression test**: `kiraos-ci.yml` never tests `kira-build-iso.sh --stage-rootfs` against a pre-existing Bookworm-style `etc/os-release -> ../usr/lib/os-release` symlink, so regressions would only surface later in `build-uefi-iso`.
- **No explicit compiler/size telemetry**: Adding `gcc --version` and `make size-check` makes GCC 15 + `_FORTIFY_SOURCE=3` + `<= 4.000 MiB` enforcement visible in CI logs.

### C. `.github/workflows/build-iso.yml` Audit
- **`build-userland` job**: Compiles and runs `make test` + PPM->PNG render, but does not run `make size-check` or `bash scripts/kira-build-iso.sh --w31-check`.
- **`build-uefi-iso` job**: Has `debian-archive-keyring` (`5634834`) and all required ISO tools (`mmdebstrap`, `squashfs-tools`, `grub-pc-bin`, `grub-efi-amd64-bin`, `xorriso`, `mtools`). Once `scripts/kira-build-iso.sh` fixes the `/etc/os-release` symlink in `stage_kira_overlay()`, `sudo bash scripts/kira-build-iso.sh` will pass Step 3, pack `filesystem.squashfs`, verify `iso/SHA256SUMS`, run `grub-mkrescue`, and upload `KiraOS-v0.1.0-alpha-x86_64-uefi.iso`.

---

## 3. Exact Surgical Patch Specification (Wave 34 Team 4)

### Patch 1 — `scripts/kira-build-iso.sh` (`stage_kira_overlay`, lines `791–811`)
Preserve fail-closed anti-symlink security while explicitly recognizing and replacing Debian Bookworm `base-files`'s `/etc/os-release -> ../usr/lib/os-release` (or `/usr/lib/os-release`) symlink, and synchronize `/usr/lib/os-release` when `/usr/lib` exists:

```diff
--- a/scripts/kira-build-iso.sh
+++ b/scripts/kira-build-iso.sh
@@ -791,10 +791,10 @@ stage_kira_overlay() {
   local pwa_lockdown_path="${target_dir}/etc/kira/pwa-lockdown.conf"
   local services_conf_path="${target_dir}/etc/kira/services.conf"
   local udev_rules_path="${target_dir}/etc/udev/rules.d/70-kira-hardware.rules"
-  if [[ -L "${target_dir}/etc/kira" || -L "${pwa_lockdown_path}" || -L "${services_conf_path}" || -L "${udev_rules_path}" ]]; then
-    echo "ERROR: Refusing symlink under /etc/kira or /etc/udev/rules.d" >&2
+  if [[ -L "${target_dir}/etc/kira" || -L "${target_dir}/etc/udev" || -L "${target_dir}/etc/udev/rules.d" || -L "${pwa_lockdown_path}" || -L "${services_conf_path}" || -L "${udev_rules_path}" ]]; then
+    echo "ERROR: Refusing symlink under /etc/kira or /etc/udev/rules.d" >&2
     return 1
   fi
   chmod 0755 -- "${target_dir}/etc/kira"
   render_pwa_lockdown_conf   > "${pwa_lockdown_path}"
   render_services_conf       > "${services_conf_path}"
@@ -804,10 +804,35 @@ stage_kira_overlay() {
     chown 0:0 -- "${target_dir}/etc/kira" "${pwa_lockdown_path}" "${services_conf_path}" "${udev_rules_path}"
   fi
 
+  # Debian Bookworm base-files ships /etc/os-release as a symlink to ../usr/lib/os-release.
+  # Allow replacing ONLY that known base-files symlink with a regular file; reject all other symlinks.
+  local os_release_path="${target_dir}/etc/os-release"
+  local grub_cfg_path="${target_dir}/boot/grub/grub.cfg"
+  local sboot_entry_path="${target_dir}/boot/loader/entries/kiraos.conf"
+  if [[ -L "${os_release_path}" ]]; then
+    local os_rel_target
+    os_rel_target="$(readlink -- "${os_release_path}" 2>/dev/null || true)"
+    if [[ "${os_rel_target}" != "../usr/lib/os-release" && "${os_rel_target}" != "/usr/lib/os-release" ]]; then
+      echo "ERROR: Refusing unexpected symlink at /etc/os-release -> '${os_rel_target}'" >&2
+      return 1
+    fi
+    rm -f -- "${os_release_path}"
+  fi
+  if [[ -L "${target_dir}/boot" || -L "${target_dir}/boot/grub" || -L "${target_dir}/boot/loader" || -L "${target_dir}/boot/loader/entries" || -L "${grub_cfg_path}" || -L "${sboot_entry_path}" ]]; then
+    echo "ERROR: Refusing symlink under /boot/grub or /boot/loader/entries" >&2
+    return 1
+  fi
+
-  render_os_release         > "${target_dir}/etc/os-release"
-  render_grub_cfg           > "${target_dir}/boot/grub/grub.cfg"
-  render_systemd_boot_entry > "${target_dir}/boot/loader/entries/kiraos.conf"
-  chmod 0644 -- "${target_dir}/etc/os-release" "${target_dir}/boot/grub/grub.cfg" "${target_dir}/boot/loader/entries/kiraos.conf"
+  render_os_release         > "${os_release_path}"
+  render_grub_cfg           > "${grub_cfg_path}"
+  render_systemd_boot_entry > "${sboot_entry_path}"
+  chmod 0644 -- "${os_release_path}" "${grub_cfg_path}" "${sboot_entry_path}"
+  if (( EUID == 0 )); then
+    chown 0:0 -- "${os_release_path}" "${grub_cfg_path}" "${sboot_entry_path}"
+  fi
+  # Keep /usr/lib/os-release consistent with KiraOS branding on Debian base-files rootfs
+  if [[ -d "${target_dir}/usr/lib" && ! -L "${target_dir}/usr/lib" && ! -L "${target_dir}/usr/lib/os-release" ]]; then
+    install -m 0644 -- "${os_release_path}" "${target_dir}/usr/lib/os-release"
+    if (( EUID == 0 )); then
+      chown 0:0 -- "${target_dir}/usr/lib/os-release"
+    fi
+  fi
```

### Patch 2 — `Makefile` (lines `2`, `10`, and new `size-check` target)
Add `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` to `CFLAGS` and add a `size-check` target enforcing strictly 6 binaries `<= 4,194,304 B`:

```diff
--- a/Makefile
+++ b/Makefile
@@ -1,5 +1,5 @@
 CC := gcc
-CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero
+CFLAGS := -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero
 ARCH := $(shell uname -m)
 ifeq ($(ARCH),x86_64)
 CFLAGS += -fcf-protection=full -Wl,-z,ibt,-z,shstk
@@ -7,7 +7,7 @@ endif
 
 BINS := build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-compositor build/kira-ctl
 
-.PHONY: all test qa bench clean
+.PHONY: all test qa bench size-check clean
 
 all: $(BINS)
@@ -48,6 +48,14 @@ qa:
 bench: all
 	/bin/bash $(CURDIR)/scripts/kira-bench.sh
 
+size-check: all
+	@set -e; total=0; count=0; \
+	for b in $(BINS); do \
+	  sz=$$(stat -c%s "$$b"); total=$$((total + sz)); count=$$((count + 1)); \
+	done; \
+	test "$$count" -eq 6; test "$$total" -le 4194304; \
+	printf "6-binary ELF total: %d B / 4194304 B (<= 4.000 MiB PASS)\n" "$$total"
+
 clean:
 	rm -rf build
```

### Patch 3 — `.github/workflows/kiraos-ci.yml` & `.github/workflows/build-iso.yml`
1. **`.github/workflows/kiraos-ci.yml`**:
   - Log `gcc --version` and run `make clean && make all && make size-check` under `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`.
   - Update step names to honest current counts (`Run security gate (Checks 1-92b)` and `Run QA suite`).
   - Add an offline **Debian Bookworm `/etc/os-release` symlink regression test** step (creates `/tmp/kira_iso_symlink_test/usr/lib/os-release` + symlink `etc/os-release -> ../usr/lib/os-release`, runs `kira-build-iso.sh --stage-rootfs` and `--verify-rootfs`, asserts regular file + KiraOS branding in both `etc/os-release` and `usr/lib/os-release`, and asserts an adversarial symlink `etc/os-release -> /etc/passwd` is rejected with non-zero exit).
2. **`.github/workflows/build-iso.yml`**:
   - In `build-userland`, run `make -j$(nproc) && make size-check` and `bash scripts/kira-build-iso.sh --w31-check` so binary budget and ISO builder integrity are gated before `build-uefi-iso` starts.
   - Keep `build-uefi-iso` invoking `sudo bash scripts/kira-build-iso.sh`; it will now pass Step 3 cleanly and upload `KiraOS-v0.1.0-alpha-x86_64-uefi.iso`.

### Patch 4 — `scripts/kira-security-gate.sh` (Check 92a/92b for Wave 34 Team 4)
Add **Check 92a** (static: `Makefile` contains `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` and `size-check`; `kira-build-iso.sh` checks `readlink` on `etc/os-release` before unlinking and guards `/boot/grub` symlinks) and **Check 92b** (live: offline `--stage-rootfs` + `--verify-rootfs` passes on a simulated Bookworm `etc/os-release -> ../usr/lib/os-release` tree, fails closed on an unexpected symlink target `-> /etc/shadow`, and `make size-check` passes `<= 4,194,304 B`).

---

## 4. Three Sharp Adversarial Self-Q&As

**Q1: Doesn't unlinking `${target_dir}/etc/os-release` weaken the symlink-attack guard that `verify_sha256sums_manifest` was written to enforce?**  
**A1:** No, because the patch uses an **exact allowlist check** on `readlink -- "${os_release_path}"` (`../usr/lib/os-release` or `/usr/lib/os-release` only) before `rm -f`, and never relaxes `verify_sha256sums_manifest` (`line 681`) or `run_verify_rootfs` (`line 1601`). Any adversarial symlink pointing elsewhere (e.g., `/etc/shadow` or `/tmp/pwn`) still fails closed immediately, and the final staged `etc/os-release` is strictly a root-owned `0644` regular file verified by SHA-256.

**Q2: Why `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` instead of just `-D_FORTIFY_SOURCE=3` in `Makefile`, and could GCC 15 break anything else?**  
**A2:** Ubuntu's GCC driver (`ubuntu-latest`) injects `-D_FORTIFY_SOURCE=3` (or `=2`) by default at `-O2`; adding bare `-D_FORTIFY_SOURCE=3` without `-U_FORTIFY_SOURCE` triggers a macro-redefinition error under `-Werror`. Prefixing `-U_FORTIFY_SOURCE` makes the flag idempotent across Debian 12 (GCC 12), Ubuntu 24.04 (GCC 13), and GCC 15. A full codebase scan also confirmed `0` GCC 15 `-Wunterminated-string-initialization` hazards, and all 6 binaries compile cleanly at `1,503,352 B` (`1.434 MiB`), well inside the `4.000 MiB` cap.

**Q3: If we only unlink `etc/os-release` and leave Debian's `/usr/lib/os-release` untouched, what breaks at runtime?**  
**A3:** Per `os-release(5)`, `systemd`, `hostnamectl`, and third-party diagnostic tools treat `/etc/os-release` and `/usr/lib/os-release` as a paired specification (falling back to `/usr/lib/os-release` when inspecting immutable `/usr` trees). Leaving Debian Bookworm's original `/usr/lib/os-release` behind would cause split-brain OS identity (`KiraOS` in `/etc` vs `Debian GNU/Linux 12` in `/usr/lib`). Installing the rendered KiraOS `os-release` into `/usr/lib/os-release` (only when `/usr/lib` exists as a non-symlink directory and `/usr/lib/os-release` is not a symlink) eliminates identity drift without breaking offline `--stage-rootfs` trees that lack `/usr/lib`.

---

## Section 8 — Slop, Dead Code & Binary Bloat Audit

# Syn-8 Audit: Slop, Dead Code & Binary Bloat (KiraOS v0.1.0-alpha)

**Auditor:** Subagent Syn-8 (Slop, Dead Code & Binary Bloat Auditor)
**Repository:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os`
**Audit Date:** 2026-12-11 (Read-Only Inspection)
**Scope:** 347 `src/*.c`, 341 `include/*.h`, `Makefile`, 6 ELF binaries (`1,492,280 B` / `1.423 MiB` total), 396 `tests/`, 22 `scripts/`, `tools/`

---

## 1. Executive Telemetry & Structural Findings

### 1.1 Orphaned / Uncompiled `src/*.c` & `include/*.h` Audit

- **Truly orphaned `src/*.c` files:** **0 / 347**
- **Truly unused `include/*.h` files:** **0 / 341**
- **Files in `src/` excluded from `Makefile` (2 / 347 — both intentional, NOT slop):**
  1. `src/kira_verifier.c` (`3,071 B`, `123 L`): Not referenced by literal string in `Makefile` or `tests/`, which triggers a naive-grep false positive. In reality, `scripts/kira-qa-suite.sh` (L67–71) dynamically compiles `tests/test_<mod>.c` against `src/kira_<mod>.c`, linking `tests/test_verifier.c` with `src/kira_verifier.c`.
  2. `src/kira_verifier_preload.c` (`5,819 B`, `212 L`): CI-only `LD_PRELOAD` fault-injection interposer (`build/libkiraverify.so`), compiled exclusively by `scripts/kira-security-gate.sh` (`-shared -fPIC -ldl`). Security Gate L2964 explicitly asserts `KIRA_VERIFY_FAULT` never leaks into `build/kira-run`.
- **Makefile Compile-Only / Link-Time GC'd Entries:**
  Because `Makefile` compiles with `-ffunction-sections -fdata-sections -Wl,--gc-sections`, **233** source entries across the 6 binary rules (`kira-init`: 64/87, `kira-run`: 34/71, `kira-pkg`: 34/49, `kira-ai`: 14/48, `kira-compositor`: 68/105, `kira-ctl`: 4/25) have **0 surviving function symbols** in the linked ELF binaries. Every single one of those 233 entries is covered by `tests/` or `scripts/` (**0** have neither binary symbols nor test coverage). They add **0 B** to ELF binary size, only cold-build compilation time.

### 1.2 ELF Binary Bloat Breakdown (`readelf -SW` / `size -B` / `nm --size-sort`)

| Binary | On-Disk ELF | `.text` | `.rodata` | `.data` | `.bss` | `.eh_frame*` | `.symtab`+`.strtab` | Selftest `.text` (funcs) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `build/kira-run` | `329,776 B` | `202,135 B` | `43,920 B` | `24 B` | `1,160 B` | `23,716 B` | `28,361 B` | `28,187 B` (40) |
| `build/kira-ai` | `289,232 B` | `177,326 B` | `35,872 B` | `8 B` | **`199,840 B`** | `20,980 B` | `24,690 B` | `33,730 B` (32) |
| `build/kira-ctl` | `248,824 B` | `141,481 B` | `43,280 B` | `8 B` | **`69,696 B`** | `18,556 B` | `21,071 B` | `19,786 B` (13) |
| `build/kira-compositor` | `234,392 B` | `148,910 B` | `13,408 B` | `196 B` | `49,152 B` | `17,292 B` | `22,907 B` | `13,195 B` (14) |
| `build/kira-pkg` | `205,272 B` | `126,558 B` | `34,266 B` | `8 B` | `48 B` | `12,244 B` | `14,461 B` | `28,198 B` (5) |
| `build/kira-init` | `184,784 B` | `107,183 B` | `25,136 B` | `224 B` | **`69,344 B`** | `14,364 B` | `18,259 B` | `32,278 B` (15) |
| **TOTAL** | **`1,492,280 B`** | **`903,593 B`** | **`195,882 B`** | **`468 B`** | **`389,240 B`** | **`107,152 B`** | **`129,749 B`** | **`155,374 B` (119)** |

#### Top `.bss` Contributors (81.6% is Selftest-Only Static Local Arrays!)
- **`build/kira-ai` (`199,840 B` `.bss`, 93.3% selftest bloat):**
  - `src/kira_ai.c:4635` `max_wire.10` = `65,552 B` (inside `kira_ai_selftest_w25_t4_uds_and_receipts`)
  - `src/kira_ai.c:4634` `max_payload.11` = `65,536 B` (inside `kira_ai_selftest_w25_t4_uds_and_receipts`)
  - `src/kira_ai.c:4470` `big_src.14` = `51,200 B` (inside `kira_ai_selftest_w23_t4_guardrails`)
  - `src/kira_ai.c:4471` `cap_dst.13` = `4,112 B` (inside `kira_ai_selftest_w23_t4_guardrails`)
  - *Subtotal selftest `.bss` in `kira-ai`:* **`186,400 B`** (`182.0 KiB`) permanently mapped into every live `kira-ai` daemon process.
  - Legitimate runtime `.bss`: `src/kira_skill_cfi.c:363` `g_mcp_origin` (`13,312 B`).
- **`build/kira-init` & `build/kira-ctl` (`139,040 B` combined `.bss`, 94.3% selftest bloat):**
  - `src/kira_quorum_probe.c:237` `static uint8_t buf[KIRA_PROBE_SNAP_BYTES]` (`buf.1`) = `65,536 B` inside `kira_qprobe_selftest()`, linked into **both** `kira-init` and `kira-ctl` = **`131,072 B`** (`128.0 KiB`) combined `.bss`!
  - `src/kira_quorum_probe.c:431` declares a second `static uint8_t buf[KIRA_PROBE_SNAP_BYTES]` (`65,536 B`) inside `kira_mountark_w30_selftest()` (currently GC'd only when uncalled).
  - Legitimate runtime `.bss`: `src/kira_ctl_main.c:2251` `g_dm_fec_buf` (`4,096 B`), `src/kira_init.c:161` `g_seccomp_audit` (`2,832 B`).
- **`build/kira-compositor` (`49,152 B` `.bss` — all runtime):** `g_ime_ctx` (`22,184 B`, `src/kira_compositor.c:397`), `g_ksdf_scratch_line` (`16,384 B`, `src/kira_sdf_gfx.c:36`), `g_aishell_scratch` (`4,096 B`, `src/kira_ai_shell_gate.c:15`), `g_spark_series` (`1,064 B`), `g_crc32_table` (`1,024 B`).
- **Top `.data` Contributors:** Negligible (`468 B` total `.data`; `k_uad_format_descs` `1,152 B`, `k_darwin_syscall_lut` `864 B`, `k_hindi_lexicon` `928 B` reside in `.data.rel.ro`/`.rodata`).

#### Top `.text` & Disk Bloat Contributors
1. **Unstripped Symbol & String Tables (`.symtab` + `.strtab`):** All 6 binaries are built unstripped, adding **`130,624 B`** (`8.8%` of on-disk ELF total; measured via `strip --strip-unneeded` on `/tmp` copies: `1,492,280 B -> 1,361,656 B`).
   - **Security Gate Constraint:** `scripts/kira-security-gate.sh` L3661 & L3902 invoke `nm build/kira-init` (Check 86a). Therefore, stripping **must never** run in `make all`; it belongs strictly in a post-gate release/ISO packaging target (`make release-strip` / `scripts/kira-release-pack.sh`).
2. **Embedded `--selftest` Suites:** `119` selftest functions consume **`155,374 B`** of `.text` (`17.2%` of total `.text`) plus associated `.rodata` strings (~`25–45 KiB`). Required by `make test` and `scripts/kira-security-gate.sh` (Check 3 + 224 selftest references), so they must remain enabled in default `make all` and only be compiled out under a dedicated release macro (`-DKIRA_NO_SELFTEST`).
3. **Duplicate Crypto / Hash Primitives Linked Side-by-Side:**
   - **22** `src/*.c` files contain independent SHA-256 implementations (`0x6a09e667`), even though `src/kira_crypto.c` is linked into all 6 binaries. Three duplicates survive `--gc-sections` right alongside `kira_sha256_*`:
     - `build/kira-pkg`: `tx_sha256_transform` (`1,027 B`) + `tx_sha256_final_hex` (`396 B`) + `tx_sha256_update` (`161 B`) + `k_sha256` (`256 B`) in `src/kira_txpkg.c` = **`1,840 B`** redundant.
     - `build/kira-ai`: `kira_ai_sha256_transform` (`1,030 B`) + `kira_ai_sha256_final` (`382 B`) + `kira_ai_sha256_update.part.0` (`217 B`) in `src/kira_ai.c` = **`1,629 B`** redundant.
     - `build/kira-run`: `sha256_transform` (`1,027 B`) in `src/kira_shader.c` = **`1,027 B`** redundant (while `src/kira_crypto.c` is already on `kira-run`'s link line).
   - Across all `src/*.c`: **13** independent CRC32 (`0xEDB88320`), **9** CRC32C (`0x82F63B78`), **10** FNV-1a-64, and **5** Base64 implementations.

### 1.3 Slop, Stubs, Duplicated Helpers & Macro Hygiene

- **Stub / Placeholder Functions & Marker Comments:** Exceptionally clean codebase. Only **4** marker comment hits (`src/kira_android_art.c:517`, `src/kira_apk_manifest.c:1005`, `src/kira_compat_capsule.c:314`, `src/kira_run.c:7225`) — all 4 are legitimate binary-format header-offset placeholders or test fixture strings, **0** unfinished `TODO`/`FIXME` stubs. Only **5** trivial one-line functions exist (4 constant getters + 1 selftest callback `selftest_always_valid` in `src/kira_compat_capsule.c:276`).
- **Duplicated Static Helpers (Genuine Maintenance Slop):** **40** distinct `static` helper names are copy-pasted `>= 4` times across `src/*.c`, led by `ascii_tolower` (`15x`) + `ascii_lower` (`6x`), `read_u32_le`/`read_le32` (`20x` combined), `read_u16_le`/`read_le16` (`16x` combined), `hex_val` (`12x`) + `hex_nibble` (`6x`), `copy_str` (`10x`), `write_all_fd` (`8x`), `read_be32` (`8x`), `ascii_ieq` (`8x`), `write_be32` (`7x`), `skip_ws` (`7x`), `parse_u64_strict` (`7x`), and `has_control_chars` (`7x`).
- **Unused `#define` Macros:** **503** single-occurrence `#define` constants across 134 `include/*.h` headers (top: `kira_android_zygote.h` 29, `kira_netlink.h` 20, `kira_hid.h` 19, `kira_elf_loader.h` 19, `kira_vdf.h` 17, `kira_elf_unwind.h` 17). Inspection confirms these are standard ABI/wire-protocol enumerations (ELF `PT_*`, Netlink `RTM_*`, HCI packet types, VT100 colors, x86-64 DWARF registers) rather than dead code.
- **Misplaced Docs in `tools/`:** `tools/w33_t3_fortify3_audit.md` and `tools/w33_t3_qemu_verify.md` are Markdown audit logs in `tools/`, **but** `scripts/kira-security-gate.sh` asserts their exact paths — do **not** move without updating the gate.

---

## 2. Wave 34 Slop-Removal & Hygiene Checklist

All items below are engineered to preserve **418/418 QA tests** and **204/204 Security Gate checks** with zero regressions.

| Priority | Action & Exact File Paths | Est. Savings | Gate / QA Safety Plan |
| :--- | :--- | :--- | :--- |
| **P0** | **Heap-allocate selftest `.bss` buffers** in `src/kira_ai.c:4470-4471,4634-4635` (`big_src`, `cap_dst`, `max_payload`, `max_wire`) and `src/kira_quorum_probe.c:237,431` (`buf[KIRA_PROBE_SNAP_BYTES]`) via `calloc()` + `free()` (with OOM check). | **`-317,472 B` `.bss`** (`-81.6%` total RAM `.bss` across `kira-ai`, `kira-init`, `kira-ctl`) | Zero API/symbol change; run `make test && make qa && bash scripts/kira-security-gate.sh`. |
| **P0** | **Add `release-strip` / ISO-stage stripping** in `Makefile` (`strip --strip-unneeded` on a staging copy in `scripts/kira-release-pack.sh` and `scripts/kira-build-iso.sh`, **NOT** in `make all`). | **`-130,624 B` ELF disk** (`1,492,280 B -> 1,361,656 B`, `-8.8%`) | Keeps `build/kira-*` unstripped so `nm build/kira-init` in Security Gate Check 86a (L3902) & L3661 stays 100% green. |
| **P1** | **Deduplicate surviving SHA-256 copies** in `src/kira_txpkg.c` (`tx_sha256_*`, `k_sha256`), `src/kira_ai.c` (`kira_ai_sha256_*`), and `src/kira_shader.c` (`sha256_transform`) to call `kira_sha256*` from `include/kira_crypto.h` / `src/kira_crypto.c`. | **`-4,496 B` `.text`/`.rodata`** (`-1,840 B` `kira-pkg`, `-1,629 B` `kira-ai`, `-1,027 B` `kira-run`) | Add `src/kira_crypto.c` to `extra_srcs` in `scripts/kira-qa-suite.sh` for `test_txpkg`, `test_txpkg_w29_audit`, and `test_shader` before removing local copies. |
| **P1** | **Introduce header-only `include/kira_common.h`** (`static inline` endian `kira_read_le{16,32,64}`/`be{16,32}`, `kira_ascii_tolower`, `kira_hex_val`, `kira_write_all_fd`, `kira_parse_u64_strict`) and migrate the 19 remaining non-linked SHA-256/CRC32C callers incrementally in Wave 34–35. | **`~1,800–2,500 LOC`** maintenance slop removed; `0 B` binary growth (`static inline`) | Header-only preserves single-TU `gcc tests/test_<mod>.c src/kira_<mod>.c` builds in `kira-qa-suite.sh` with zero new link flags. |
| **P2** | **Add opt-in `KIRA_NO_SELFTEST` release build flag** (`Makefile` target `release: CFLAGS += -DKIRA_NO_SELFTEST`) gating `--selftest` handlers in `kira_{ai,init,run,pkg,ctl_main,compositor}.c` and module `*_selftest()` entrypoints. | **`~155,374 B` `.text`** + **`~30–45 KiB` `.rodata`** (`~185–200 KiB` on release ISOs) | Default `make all` keeps `--selftest` compiled in, preserving `make test` and all 224 selftest assertions in `kira-security-gate.sh`. |
| **P3** | **Do NOT delete** `src/kira_verifier.c`, `src/kira_verifier_preload.c`, the 233 GC'd `Makefile` entries, `tools/w33_t3_*.md`, or the 503 ABI `#define` constants. Optionally split `Makefile` cold-build speed via `build/obj/*.o` caching instead of deleting entries. | Faster incremental rebuilds (`~3–5x`) with **0** gate breakage | Avoids breaking `kira-qa-suite.sh` dynamic test mapping, Security Gate Check 86a `Makefile` greps, and `tools/w33_t3_*` path checks. |

**Combined Safe Footprint Reduction (Release ISO / Post-Gate):**
- **Runtime `.bss`:** `389,240 B -> 71,768 B` (**`-317,472 B` / `-81.6%`**)
- **On-Disk ELF (P0+P1, keeping `--selftest`):** `1,492,280 B -> ~1,357,160 B` (**`-135,120 B` / `-9.1%`**)
- **On-Disk ELF (P0+P1+P2 release build without `--selftest`):** `1,492,280 B -> ~1.16 MiB` (**`~325 KiB` / `~22%` smaller**)

---

## 3. Adversarial Self-Q&As: Clean-Room Scaffolding vs. Genuine Slop

### Q1: 233 of 385 `Makefile` source entries compile to zero surviving symbols in the 6 ELF binaries—isn't that massive dead code we should purge immediately?
**A:** No—that is **clean-room library scaffolding**, not dead slop. Cross-referencing all 233 GC'd entries against `tests/` and `scripts/` shows **100% test coverage (0 untested files)**. They are compiled into the `Makefile` rules as compile-time ABI/warning regression guards (`-Wall -Wextra -Werror`) and future daemon integration surfaces, while `-Wl,--gc-sections` already guarantees **0 bytes** of binary bloat. Purging them saves zero binary bytes and risks breaking explicit `Makefile` grep checks in `scripts/kira-security-gate.sh` (e.g., Check 86a L3900–3913). The real fix for compile-time cost is per-object `build/obj/%.o` incremental compilation, not deletion.

### Q2: Why keep 503 unused `#define` macros across 134 headers, yet flag 22 SHA-256 copies and 5 selftest `static` buffers as genuine slop?
**A:** Apply the **blast-radius and zero-cost test**:
- **503 ABI `#define` constants** (`KIRA_ELR_PT_DYNAMIC`, `KIRA_NL_RTM_DELLINK`, `KIRA_HCI_PKT_ACL_DATA`, etc.) cost **0 bytes** in `.text`/`.rodata`/`.bss`, encode authoritative external specifications (ELF, Netlink, USB HID, DWARF, Vulkan, PE), and prevent magic-number regressions when future waves implement adjacent opcodes.
- By contrast, **22 copy-pasted SHA-256 implementations** and **40 duplicated static helpers** carry active security/maintenance blast radius (a constant-time or bounds-check fix in `src/kira_crypto.c` silently misses `kira_txpkg.c`, `kira_ai.c`, and `kira_shader.c`) and leak **4,496 B** of duplicate machine code into shipped binaries. Likewise, **5 selftest `static` arrays** (`317,472 B` `.bss`) inflate resident memory of every production daemon for code that only executes under `--selftest`.

### Q3: Stripping all 6 binaries in `make all` saves `130,624 B` (`8.8%`) instantly—why not just add `-s` to `Makefile` `CFLAGS`?
**A:** Adding `-s` to `make all` would **immediately fail the 204-check Security Gate** (specifically Check 86a at `scripts/kira-security-gate.sh:3902` and the `userfaultfd` audit at L3661, which inspect `build/kira-init` with `nm`). Stripping debug/symbol tables is genuine release hygiene, *not* a dev-build default: keep `build/kira-*` unstripped for CI introspection, and strip copies exclusively during ISO/tarball packaging (`scripts/kira-release-pack.sh` / `scripts/kira-build-iso.sh`) after the security gate passes.

---

## Section 9 — External Open-Source Developer Experience & Flagship Appeal Plan

# Syn-9: External Open-Source Developer Experience & Flagship Appeal Audit (`ReetuBaj/KiraOS`)

**Auditor:** Subagent Syn-9 (External OSS DevEx & Flagship Appeal)  
**Target Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os` (`v0.1.0-alpha`, HEAD `5634834`)  
**Audit Date:** 2026-12-11  
**Lens:** First-time skeptical external systems / macOS / Linux open-source developer evaluating whether `ReetuBaj/KiraOS` is worth starring, cloning, building, and contributing to.

---

## 1. First-60-Seconds External Audit Findings (Verified Repo Evidence)

What an external systems developer actually sees when landing on `ReetuBaj/KiraOS` today:

- **Genuine technical strengths (currently buried):** 6 standalone `-std=c11 -O2 -Wall -Wextra -Werror` binaries totaling **1.423 MiB** (`1,492,280 B`: `kira-init` 181K, `kira-pkg` 201K, `kira-compositor` 229K, `kira-ctl` 243K, `kira-ai` 283K, `kira-run` 323K) linking only `libc` (+ `-lm`), backed by **396** `tests/test_*.c` suites, a **201 KB** Security Gate (`scripts/kira-security-gate.sh`, Checks 1–91b), and a live `1920x1080` HiDPI desktop shell (`shell/` + `docs/screenshots/kiraos_v0.1.0-alpha_shell_w28_final_1920x1080.png`).
- **Immediate visual & structural impression:** Zero CI/license badges and zero screenshots in `README.md`; `Quickstart` is buried at **line 96** behind 95 lines of stale Wave 3–8 team summaries; the repo root exposes 4 AI agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.agents/`) alongside `docs/` containing **188 Markdown files** (71 files directly in `docs/` root + 115 in `docs/research/`).

---

## 2. Top 5 Friction Points & Credibility Gaps

### Gap 1 — Severe README / CI / Guide Drift Creates an "AI-Churn, Unmaintained Front Door" Signal
- `README.md` (last touched Dec 7) still advertises **301** test suites, a **21-check** Security Gate, and outdated linked-module counts (`71 / 54 / 42 / 28 / 92 / 5`)—whereas the actual repo at `5634834` has **396** test files (`~418` QA checks), **91b / 204** Security Gate checks, and **`87 / 71 / 49 / 48 / 105 / 25`** linked `.c` modules across the 6 binaries.
- `.github/workflows/kiraos-ci.yml` still labels steps `Run security gate (Checks 1-90b)` and `Run QA suite (414/414)`, while `.github/workflows/build-iso.yml` only just added `debian-archive-keyring` in `5634834` to fix `mmdebstrap` failures and has no README badge or QEMU smoke-boot verification.
- `docs/PC_LIVE_TEST_AND_QEMU_GUIDE.md` tells external GitHub visitors to *"Download ... from Google Drive"* (line 9), gives broken `kira-init --supervise --socket ... --ai-bin ...` flags (line 19) that do not match `kira-init --help` (`--supervise <sock_path> [--spawn-ai <ai_sock>]`), and includes an internal *"KiraOS vs. Faude OS"* section (line 46) with stale `354/354` numbers.

### Gap 2 — Documentation & Wave-Artifact Avalanche Buries Quickstart and Triggers Skepticism
- `docs/` has **71 files** in its root (13 `GSTACK_AUDIT_*`, 51 `TEAM{1..4}_WAVE*`, 4 `RELEASE_*`, and only 3 evergreen docs: `ARCHITECTURE_v050.md`, `KIRAOS_MASTER_ROADMAP.md`, `PC_LIVE_TEST_AND_QEMU_GUIDE.md`) plus **115 files** in `docs/research/` (Studies 1–91 + Wave 24–33 RFCs).
- `tests/` contains **40 wave-named tests** (`test_w29_*` through `test_w33_*`), and `./build/kira-run --help` prints a single **1,600+ character** unformatted line exposing internal `--w28-selftest | --w29-selftest | --w30-selftest | --w31-selftest | --w32-selftest` flags. To a Linux/macOS systems engineer, wave-numbered tests and 188 unindexed docs look like internal agent logs rather than an approachable open-source codebase.

### Gap 3 — Missing 60-Second Contributor Loop (`Makefile`, Sequential QA, Hardcoded Local Paths)
- `Makefile` has **no `help` target**, **no incremental `.o` object compilation** (every `make` recompiles 385 `.c` source references across 6 binaries from scratch), **no single-test runner** (e.g., `make test-unit TEST=plist`), and **no `make shell` target** to launch `kira-shell` locally.
- `scripts/kira-qa-suite.sh` compiles and runs all 396 `tests/test_*.c` **sequentially** (forcing `timeout 240 make qa` in CI instead of a ~20–30s parallel run), omits `kira-apple-launch.sh` and `kiraon-install.sh` from its `bash -n` checks, and hardcodes a developer-machine fallback path `/home/spark/toolchain/tools/node/bin/node` (also hardcoded 3 times in `scripts/kira-security-gate.sh` lines 3461, 3692, 3806). On a clean Linux box without Node.js installed, `make qa` hard-fails on `node --check` instead of gracefully skipping or documenting Node as a prerequisite.

### Gap 4 — Unclear / Unstated Execution Reality for macOS & iOS vs. Linux, Windows & Android
- Wave 33 landed 7 Apple-ecosystem C11 modules (`kira_plist.c`, `kira_mac_bundle.c`, `kira_darwin_abi.c`, `kira_metal_vk.c`, `kira_ipa.c`, `kira_ios_sandbox.c`, `kira_ios_uikit_bridge.c`) and `scripts/kira-apple-launch.sh`, yet `README.md` has **zero mention** of macOS/iOS—while `kira-apple-launch.sh` header reads *"macOS (.app/.dmg) & iOS (.ipa) First-Class Launcher"* even though it currently only implements `--w33-check` and `--dry-run <path>` (bundle inspection + deterministic launch-plan emission, **not** live execution of macOS/iOS binaries).
- Without an upfront, brutally honest **Execution Maturity Matrix** distinguishing *Runs Live Today* (Linux ELF64 + Landlock/seccomp, `.kira` v2, `kira-init` supervisor, `kira-ctl` HTTP/IPC, `kira-shell`), *Host-Runtime Bridged* (Windows PE via Proton/DXVK, Android APK via Waydroid, HTTPS PWAs via Chromium Ozone), and *Parser / Plan / Dry-Run Foundation Only* (macOS `.app`/`.dmg`/Mach-O, iOS `.ipa`/UIKit bridge, bare-metal UEFI ISO boot), external macOS/Linux engineers will either assume vaporware or feel misled upon inspecting `kira-apple-launch.sh`.

### Gap 5 — Missing Open-Source Trust & Visual Polish Primitives
- **No above-the-fold visual proof:** Two crisp `1920x1080` desktop renders already exist in `docs/screenshots/kiraos_v0.1.0-alpha_shell_w28_final_1920x1080.png`, yet `README.md` embeds zero images.
- **Missing GitHub community health files:** No `SECURITY.md` (critical for an OS claiming Landlock/seccomp/Ed25519 hardening), no `CODE_OF_CONDUCT.md`, no `.github/ISSUE_TEMPLATE/` (hardware/DRM/Wayland bug reports), and no `.github/PULL_REQUEST_TEMPLATE.md` (with `make qa` / `-Werror` checklist).

---

## 3. Wave 34 External OSS Developer Polish Plan (High-ROI, Zero Hype)

### A. Exact Files to Tighten / Add (Priority Order)

| Priority | File(s) | Exact Concrete Change |
| :--- | :--- | :--- |
| **P0** | `README.md` | Restructure top-down: (1) Title + 3 live badges (`KiraOS CI`, `UEFI ISO Build`, `MIT License`) + 1-paragraph elevator pitch; (2) Embed `docs/screenshots/kiraos_v0.1.0-alpha_shell_w28_final_1920x1080.png`; (3) **60-Second Quickstart** right at line ~25 (`git clone` -> `make -j$(nproc)` -> `make test` -> `make shell`); (4) **Honest Feature-Support Matrix** (Section 3B below); (5) Sync all counts (`6` binaries / `1.423 MiB`, `396` C11 test suites, `91b` Security Gate) dynamically or accurately to Wave 34; (6) Link to `docs/INDEX.md` instead of dumping Wave 3–8 changelogs. |
| **P0** | `Makefile` | Add `help` as documented target (`make help`), add `build/obj/` incremental `.o` compilation so single-file edits rebuild in `< 1s`, add `make test-unit TEST=<name>` (compile & run one `tests/test_<name>.c`), add `make qa-fast` (parallel `xargs -P $(nproc)` unit suite + selftests in `< 25s`), and add `make shell` (starts `kira-init --supervise` + `kira_bridge.mjs` with clean `trap` teardown). |
| **P0** | `scripts/kira-qa-suite.sh`, `scripts/kira-security-gate.sh` | Remove all 4 hardcoded `/home/spark/toolchain/tools/node/bin/node` paths; use `command -v node` with a clean warning/skip (or explicit `KIRA_REQUIRE_NODE=1` in CI). Add `kira-apple-launch.sh` and `kiraon-install.sh` to `bash -n`. Support `KIRA_QA_JOBS=$(nproc)` parallel test execution in `kira-qa-suite.sh`. |
| **P1** | `docs/INDEX.md` + `docs/archive/` | Create a concise `docs/INDEX.md` (Quickstart, Architecture, Hardware/QEMU Guide, Contributing, Research Archive). Move the 68 historical `GSTACK_AUDIT_*`, `TEAM*_WAVE*`, and `RELEASE_v*` logs from `docs/` root into `docs/archive/waves/` so `docs/` root contains only 4–5 clean, evergreen user/contributor docs. |
| **P1** | `docs/PC_LIVE_TEST_AND_QEMU_GUIDE.md` | Replace Google Drive tarball instructions with `git clone https://github.com/ReetuBaj/KiraOS.git`, fix `kira-init --supervise` flags to match actual CLI (`--supervise /tmp/kira_init.sock --spawn-ai /tmp/kira_ai.sock`), and remove the internal *"KiraOS vs. Faude OS"* comparison block. |
| **P1** | `src/kira_run.c`, `scripts/kira-apple-launch.sh` | Format `kira-run --help` into readable grouped sections (Execution, Inspection, Sandbox, Diagnostics) and move internal `--w28..w32-selftest` flags behind `--selftest` or `--help-internal`. Update `kira-apple-launch.sh` header/help to accurately state *"Bundle Inspector & Dry-Run Launch Planner (Foundation — live Darwin/iOS execution post-alpha)"*. |
| **P1** | `.github/workflows/kiraos-ci.yml`, `.github/workflows/build-iso.yml` | Update stale step names (`Checks 1-91b`, dynamic QA count) so CI logs match reality. Add a non-blocking `qemu-system-x86_64` OVMF headless serial-console smoke test (or explicit ISO artifact manifest check) to `build-iso.yml` so the ISO badge proves more than `xorriso` exit 0. |
| **P2** | `SECURITY.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/{bug_report,hardware_test}.md` | Add vulnerability disclosure policy (`SECURITY.md`), PR verification template (`make -j$(nproc)`, `make qa-fast`, `-Werror` check), and a Hardware/DRM/QEMU test report issue template to convert curious readers into bare-metal testers. |

### B. Proposed Honest Feature-Support Matrix (for `README.md`)

| Platform / Subsystem | Current Status (`v0.1.0-alpha`) | Verified Live Today (No Mocks) | Known Boundary / Not Yet Live |
| :--- | :--- | :--- | :--- |
| **Linux Native (`ELF64`)** | **Live (Alpha)** | `kira-run --exec` & `--exec-pkg` with Landlock v3/v4+, `seccomp-BPF`, `setrlimit`, `PR_SET_NO_NEW_PRIVS` | Full user/mount/net namespace isolation & cgroups v2 delegation |
| **Core Daemons & Packages** | **Live (Alpha)** | `kira-init --supervise`, `kira-ctl` (`AF_UNIX` + loopback HTTP), `kira-pkg` Ed25519 + SHA-256 v2 A/B store | Real PID-1 bare-metal boot & fleet PKI key rotation |
| **Desktop (`kira-shell` / `kira-compositor`)** | **Live Headless** | `1920x1080` HiDPI 7-app 2-workspace `kira-shell` + headless `--render-ppm` SDF compositor | Physical DRM/KMS scanout (`/dev/dri/card*`) & real Wayland clients |
| **Windows / AAA Gaming (`PE32+`)** | **Host-Bridged** | `PE32+` inspection, `--gaming-env`, Wine prefix & shader-cache management, Proton/DXVK launch scripts | Requires host Vulkan 1.3+ GPU, Mesa/driver, and installed Proton/Wine |
| **Android (`APK`) & Web (`PWA`)** | **Host-Bridged** | APK manifest/DEX/ABI inspection, Waydroid kernel/binder probe, strict HTTPS Chromium Ozone launcher | Requires host `binderfs` + initialized Waydroid image / active display |
| **macOS (`.app`/`.dmg`) & iOS (`.ipa`)** | **Foundation / Dry-Run** | C11 Mach-O/plist/bundle/IPA parsers, Darwin ABI & Metal-VK mapping unit tests, `kira-apple-launch.sh --dry-run` | **No live execution** of macOS/iOS apps yet (no live dyld/ObjC/Cocoa/UIKit runtime) |
| **Local AI (`kira-ai`)** | **Live Control Plane** | GGUF v3 header/tensor inspector, 22-tool KiraMCP v2 `AF_UNIX` JSON-RPC 2.0 daemon | Multi-GB LLM token generation (requires external `.gguf` weights + compute backend) |
| **Bootable UEFI ISO & Installer** | **CI-Built / Dry-Run** | `kira-rootfs-bundle.sh`, `kira-initramfs-stage.sh --verify`, `kira-install.sh --dry-run`, GH Actions ISO build | Bare-metal UEFI + QEMU/OVMF interactive boot verification on real hardware |

---

## 4. Adversarial Self-Q&A (3 Sharp External Maintainer Challenges)

### Q1: "You have 347 `.c` files, 396 tests, and 188 docs—why shouldn't I dismiss this as AI-generated code bloat where most modules are dead code?"
**Answer:** That is the #1 objection a systems developer will raise, and hiding it makes it worse. The honest answer is that `Makefile` uses `-ffunction-sections -fdata-sections -Wl,--gc-sections`, so the 6 linked binaries stay **1.423 MiB total**, meaning unreferenced auxiliary C11 modules add zero runtime bloat—*but* they do add cognitive bloat for contributors. Wave 34 must explicitly separate **Live Wired Subsystems** (reachable via CLI/IPC/daemons) from **Unit-Tested Building Blocks** in `README.md` and `docs/INDEX.md`, and stop adding new wave-numbered `test_wXX_*.c` files in favor of feature-named tests.

### Q2: "If `kira-apple-launch.sh` only does `--dry-run` and `--w33-check`, isn't calling it a 'First-Class Launcher' in the script header actively harmful to credibility?"
**Answer:** Yes—100%. External macOS/Linux devs will click `scripts/kira-apple-launch.sh` within 30 seconds of hearing "macOS/iOS support." Seeing *"First-Class Launcher"* above a script that cannot actually launch a `.app` or `.ipa` destroys trust in the rest of the repo (including the real Landlock/seccomp/Ed25519 C11 code that *does* work live). Renaming its banner to *"Apple Bundle Inspector & Dry-Run Launch Planner (Foundation)"* and marking macOS/iOS as **Foundation / Dry-Run** in the README matrix turns a credibility liability into a respected, transparent engineering milestone.

### Q3: "Why bother with `Makefile` incremental `.o` builds, parallel `make qa-fast`, and `SECURITY.md` before finishing bare-metal DRM/KMS boot?"
**Answer:** Because bare-metal DRM/KMS, EDID, and UEFI testing is **literally what KiraOS needs external contributors with diverse hardware to help test** (as `CONTRIBUTING.md` itself asks). Right now, a contributor who clones `ReetuBaj/KiraOS` hits a stale README, a 3-minute sequential `make qa` that fails if `node` isn't installed at `/home/spark/...`, no `make help`, and a 1,600-char `kira-run --help`. Fixing the 60-second contributor loop takes <1 day of Wave 34 polish and directly unlocks external stars, hardware bug reports, and real PRs.

---

## Section 10 — Adversarial Red-Team Cross-Wave Judge & Budget/Risk Arbiter

# RFC Wave 34 — Adversarial Red-Team Cross-Wave Judge & Budget/Risk Arbiter (`Syn-10`)

- **Role:** Subagent Syn-10 (Adversarial Red-Team Cross-Wave Judge & Release/Architecture Arbiter)
- **Date:** 2026-12-11
- **Target Release:** KiraOS `v0.1.0-alpha` (`RFC-WAVE34`, Teams 1–4)
- **Evidence Audited:** Live `build/kira-*` ELFs (`size`, `stat`, `readelf`), `Makefile`, `.github/workflows/kiraos-ci.yml`, `scripts/kira-security-gate.sh` (`204/204`, Checks 1–91b), `scripts/kira-qa-suite.sh` (`395` test sources / `418+` QA assertions), `docs/research/QNA_INDEX.md` (`91` studies), `docs/research/RFC_WAVE33_MACOS_IOS_FIRSTCLASS_v0.1.0-alpha.md`, `docs/research/91_AI_INTELLIGENCE_CYCLE12_SELF_REWARD_SCOREBOARD_QNA.md`, and Wave 34 synthesis specs `syn_w34_01` through `syn_w34_05`.
- **Arbiter Verdict:** **CONDITIONAL GO** — Proceed to Wave 34 implementation **only** under the hard P0/P1 release gates below (most critically: explicit `-D_FORTIFY_SOURCE=3` in `Makefile`, live wiring + P0 defect closure of the 7 Wave 33 Apple C11 modules, and cross-team `kira-run` ELF aggregation).

---

## 1. Ground-Truth 6-Binary Size Math & Zero-7th-Binary Audit

### 1.1 Measured Live Baseline (`build/kira-*`, 2026-12-11)

| Binary | On-Disk Size (B) | `.text` (B) | `.data` (B) | `.bss` (B) | `NEEDED` / Hardening Audit |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `build/kira-init` | `184,784` | `157,523` | `1,576` | `69,344` | `0` `_chk@` symbols (host GCC 12 lacks default `_FORTIFY_SOURCE`) |
| `build/kira-run` | `329,776` | `287,058` | `5,152` | `1,160` | `0` `_chk@` symbols; 72 `.c` units linked (`Makefile:18`) |
| `build/kira-pkg` | `205,272` | `181,796` | `1,344` | `48` | `0` `_chk@` symbols |
| `build/kira-ai` | `289,232` | `250,053` | `2,936` | `199,840` | `readelf -d`: strictly `libm.so.6` + `libc.so.6` (**PASS**) |
| `build/kira-compositor` | `234,392` | `195,383` | `3,804` | `49,152` | `0` `_chk@` symbols |
| `build/kira-ctl` | `248,824` | `216,132` | `1,720` | `69,696` | `0` `_chk@` symbols |
| **Total (6 Binaries)** | **`1,492,280` (`1.423 MiB`)** | **`1,287,945`** | **`16,532`** | **`389,240`** | **6 binaries exact (`2.577 MiB` / `64.4%` headroom under `4.000 MiB` cap)** |

### 1.2 Cross-Team Wave 34 Delta Reconciliation (Correcting Per-Subagent Blind Spots)

Individual subagents budgeted their own modules in isolation, overlooking **multi-binary link duplication** (`kira_tcc_gate.c` linked into 3 binaries; `kira_enclavekey.c` into 2), **4 KiB ELF segment alignment**, and **four-way collision on `build/kira-run`**. The reconciled cross-team budget is:

| Team & Synthesis Scope | Target Binary(s) | Claimed Raw `.text`+`.rodata` | Reconciled Worst-Case On-Disk Delta | Net `.bss` Delta | Arbiter Cap / Ruling |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Team 1A (`syn_w34_01`)**: `N117 Kira-JetBoard` + `N119 Kira-UringSched` | `kira-init`, `kira-run` | `+12,240 B` (`11.95 KiB`) | `+14,500 B` (`14.2 KiB`) | **`0 B`** | **PASS** (reuses `kira_mglru_psi.c`, `kira_scx_watch.c`) |
| **Team 1B (`syn_w34_02`)**: `N115 Kira-TCC-Gate` + `N118 Kira-EnclaveKey` (`N114` deferred to W35) | `kira-run`, `kira-ctl`, `kira-init`, `kira-pkg` | `+11,156 B` (`10.89 KiB`) | `+18,500 B` (`18.1 KiB`) | **`0 B`** | **PASS** (accounts for `--gc-sections` per-binary slice duplication) |
| **Team 2 (`syn_w34_03`)**: `N116 Kira-LayerTree` + 1 Hz telemetry decouple (`N108` MTR v2 deferred; Apple/TCC UX in `shell/`) | `kira-compositor` (`shell/` = `0 B` ELF) | `+5,552 B` (`5.42 KiB`) | `+8,192 B` (`8.0 KiB`) | **`0 B`** | **PASS** (hard cap `<= 6,144 B` `.text` at `-O2`) |
| **Team 3A (`syn_w34_04`)**: Wave 33 Apple Audit P0/P1 Fixes (Ph 34A) + `N113 Kira-DyldCache` (Ph 34B) | `kira-run`, `kira-ctl` | `+9,800 B` (`9.57 KiB`) | `+12,288 B` (`12.0 KiB`) | **`0 B`** | **PASS** (mandatory before any new Apple claims) |
| **Team 3B (`syn_w34_05`)**: `N103 Kira-ShimDB` (`<= 4 KiB`) + `N120 Kira-BinderBox` (`<= 6 KiB`) | `kira-run` | `+9,788 B` (`9.56 KiB`) | `+12,288 B` (`12.0 KiB`) | **`-4 B`** | **PASS** (reclaims 4 B static global in `kira_waydroid.c`) |
| **Team 4 (`Study 91` Cycle 12)**: `S2 Kira-SuffixSpec` (`BUILD_NOW`), trimmed `S6 Kira-XGramMask` (`BUILD_NEXT`), prefix-only `S3 Kira-RadixSinkKV` (`BUILD_NEXT`) | `kira-ai` | `+18,300 B` (`17.87 KiB`) | `+22,528 B` (`22.0 KiB`) | **`+7,672 B`** | **CONDITIONAL** (`S6` hard-capped `<= 12 KiB` `.text` at `-O2`; `S1`/`S4`/`S5`/`S7` **BLOCKED**) |
| **`_FORTIFY_SOURCE=3` + Alignment Overhead** | All 6 binaries | — | `+12,000 B` (`11.7 KiB`) | `0 B` | Mandatory `Makefile` hardening tax |
| **Grand Total Wave 34 Delta (Teams 1–4)** | **6 Existing Binaries (Zero 7th Binary)** | **`+66,836 B` (`65.3 KiB`)** | **`+100,296 B` (`~0.096 MiB`)** | **`+7,668 B`** | **Projected Total: `1,592,576 B` (`1.519 MiB`) `<= 4.000 MiB` (`62.0%` / `2.481 MiB` headroom)** |

- **Per-Binary Collision Alert (`build/kira-run`):** Four tracks touch `kira-run` simultaneously (`syn_w34_01` `+1.8 KiB` + `syn_w34_02` `+4.5 KiB` + `syn_w34_04` `+9.0 KiB` + `syn_w34_05` `+9.8 KiB` ≈ `+25.1 KiB` raw / `+30 KiB` on-disk -> `~360 KiB` total). Still well within budget, but **Team 1 and Team 3 must merge `src/kira_run.c` sequentially** (`T1` Landlock V6 + env-scrub first, then `T3A` Apple live wiring + `N113`, then `T3B` `N103`/`N120`) to prevent merge-conflict regressions.
- **Zero-7th-Binary Invariant:** Enforced both in `Makefile:8` (`BINS` strictly 6 targets) and Check 92a (`ls build/kira-* | wc -l == 6`). **No** `kira-tccd`, `kira-dyldd`, `kira-enclaved`, or `kira-layertreed` daemon is permitted.

---

## 2. Compiler, Hardening, Security Gate & QA Invariant Audit

Direct inspection of the live repository uncovered **four concrete toolchain/CI discrepancies** that Wave 34 must close as P0/P1 prerequisites:

1. **P0 — Missing Explicit `-D_FORTIFY_SOURCE=3` in `Makefile` & `scripts/kira-qa-suite.sh`:**
   - **Live Finding:** `Makefile:2` compiles with `-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero` (+ CET on `x86_64`), **omitting `-D_FORTIFY_SOURCE=3`**. Because local Debian 12 GCC 12.2.0 does not enable `_FORTIFY_SOURCE` by default (`gcc -O2 -dM -E` returns empty), `readelf -sW build/kira-* | grep -c '_chk@'` returns **`0` across all 6 locally built binaries**. Ubuntu `ubuntu-latest` (GCC 15) injects `-D_FORTIFY_SOURCE=3` via distro specs, creating a local-vs-CI blind spot (the exact reason commit `6b0f8f7` had to hotfix `realpath()` in `src/kira_run.c` post-push).
   - **Mandatory Fix:** Add `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` to `Makefile:2` and `scripts/kira-qa-suite.sh`, and add a Check 92a assertion requiring `readelf -sW build/kira-* | grep -c '_chk@' > 0` on every binary.
2. **P0 — C23 Fixed-Enum Syntax & Packed-Member Traps Under GCC 15 `-std=c11 -Werror`:**
   - `syn_w34_01` caught `typedef enum : uint8_t` (illegal in C11) in Study 89's `N117` draft; **Arbiter extends this check to `syn_w34_02` (`kira_ek_record_t`) and `syn_w34_05` (`ksdb_hdr_t`/`ksdb_bucket_t`)**: never take addresses of members inside `__attribute__((packed))` structs (`-Werror=address-of-packed-member`), and validate all `snprintf`/`memcpy`/`strnlen` bounds (`kira_metal_vk.c:423`, `kira_plist.c:106`, `kira_ipa.c:236`) so GCC 15 `__builtin_dynamic_object_size(..., 1)` never aborts.
3. **P1 — Security Gate (`204 -> 210+` Checks) & QA Suite (`418 -> 430+` Tests) Drift:**
   - `scripts/kira-security-gate.sh` currently executes `204/204` checks (Checks 1–91b), and `tests/` has `395` standalone `.c` test files (`418` QA assertions). However, `.github/workflows/kiraos-ci.yml:27,30` still carries stale labels (`Checks 1-90b`, `414/414`) and `docs/research/QNA_INDEX.md:5` still says `82 OS Subsystems Complete` despite listing **91 studies**.
   - **Mandatory Wave 34 Gates:** Extend `scripts/kira-security-gate.sh` with Checks **92a–95b** (`>= 212` total checks: 92 T1 `Kira-TCC-Gate`/`Kira-JetBoard`/`Kira-EnclaveKey` + `_FORTIFY_SOURCE=3`, 93 T2 `Kira-LayerTree` 0-BSS + 12 ms tiering, 94 T3 Apple live-wiring + `N113`/`N103`/`N120`, 95 T4 `S2`/`S6`/`S3` + `ldd kira-ai == libc+libm`), and extend `scripts/kira-qa-suite.sh` with Wave 34 host tests (`>= 430` passing QA invariants).
4. **P1 — `kira-ai` Dependency & `.bss` Purity:**
   - Verified via `readelf -d build/kira-ai`: strictly `libm.so.6` + `libc.so.6`. Wave 34 Team 4 must preserve this invariant and enforce `<= 8 KiB` net `.bss` increase (`S2` `3,872 B` + `S3` `3,800 B`; `S6` arena heap/mmap-capped, zero `136 KiB` static buffers).

---

## 3. Concrete macOS & iOS First-Class Progress Verification (Anti-Vaporware Audit)

The red-team audit of `syn_w34_01..04` confirms that Wave 34 turns macOS & iOS first-class support from **selftest-only libraries** into **live, kernel-enforced C11 subsystems**—*provided* the following non-negotiable concrete wiring ships:

| Pillar | What Exists Today (Honest Baseline) | What Wave 34 Ships in Live C11 (Non-Doc Proof) | Verification Gate (Reject if Missing) |
| :--- | :--- | :--- | :--- |
| **Team 1: `Kira-TCC-Gate` (`N115`) & `Kira-JetBoard` (`N117`) + `Kira-EnclaveKey` (`N118`)** | `kira_ios_sandbox.c` is a static policy calculator; `kira_run.c:2181` silently drops Landlock ABI v6 `attr.scoped`; `kira_tpm2.c` lacks `Create/Sign/Certify/Flush`; `kira_cgroupv2.c` has only 4-band static jetsam. | `kira_tcc_gate.c` (`SO_PEERCRED` + `pidfd` + `kira_proc_maps` + Ed25519 grant + pre-`execveat` `DYLD_*`/`LD_PRELOAD` scrub); `kira_run.c` upgraded to 3-field Landlock V6 + compensating PIDNS/NETNS on Linux 6.1; `kira_jetboard.c` 8-band `POLLPRI` PSI + async `cgroup.freeze` (500 ms D-state abort) + `O_NONBLOCK` `memory.high` + `cgroup.kill`; real `TPM2_Create/Load/Sign/Certify/Flush` + `.kek` v1. | Check 92a/92b: `nm` proves `0 B` `.bss`; `kira-ctl tcc-status --json` & `enclave-status --json` live; `test_w34_t1_tcc_gate` + `test_w34_t1_jetboard_uring` + `test_w34_t1_enclavekey` PASS. |
| **Team 2: `Kira-LayerTree` (`N116`) + `shell/` Apple/TCC UX** | `kcomp_render_frame()` synchronously polls `/proc/*` and redraws full wallpaper every frame; glass/spring logic is scattered; `shell/` hardcodes `blur(28px)` with no TCC sheet. | `src/kira_layertree.c` (`<= 6 KiB` `.text`, `0 B` `.bss`, caller-owned `9,240 B` tree, Q24.8 springs, `T_vsync - 2.5 ms` stall latch, `ancestor_is_glass` no-glass-on-glass, 12 ms dual-core Tier 2->1->0 shed) + 1 Hz telemetry decouple in `kira_compositor.c` + top-layer `#tcc-sheet-host` (`400 ms` arming, `event.isTrusted`, `sas_nonce`) & `/api/apple-runtime` live badges in `shell/`. | Check 93a/93b: `kira-compositor --selftest-t2` proves stalled-client spring progress, 12 ms tier shed, WCAG `>= 4.5:1` AA scrim, and `0 B` `.bss` delta (`49,152 B` pinned). |
| **Team 3: `Kira-DyldCache` (`N113`) + Wave 33 Apple Audit Fixes** | **Critical Gap Caught by Syn-4:** All 7 Wave 33 Apple C11 modules (`3,179` LOC) are invoked **only in `--selftest`**; `cmd_inspect_bundle()` rejects `.app` dirs & never checks FairPlay; `kira-apple-launch.sh` inverts FEX/QEMU arch; `kira_plist.c` has $2^{32}$ DAG DoS; `kira_mac_bundle.c` trusts 1-byte `CodeResources`; `kira_ipa.c` cannot read DEFLATE `.ipa`s; `kira_metal_vk.c` misparses real Xcode `MTLB`. | **Phase 34A:** Fix all 7 P0/P1 defects (DAG visit budget, `LC_CODE_SIGNATURE` SuperBlob `0xFADE0CC0`, streaming `kira_inflate_bounded()` for real `.ipa`s, bundle-relative `LC_RPATH` `../Frameworks`, real Xcode `MTLB` TLV, `BGRA8888` `CAMetalLayer`, fixed FEX/QEMU arch matrix) AND wire live `kira-run inspect-bundle` / `kira-ctl apple-audit` / `kira-apple-launch.sh --exec`. **Phase 34B:** Ship `src/kira_dyld_cache.c` (`<= 5 KiB` `.text`, `0 B` `.bss`, FD-pinned `mtime`/`ino` + Ed25519 `.kdc` cache + `kira-run --build-dyld-cache`). | Check 94a/94b: real `.app` dir + DEFLATE-compressed `.ipa` + adversarial 33-obj `bplist00` DAG + tampered `.kdc` fuzz vectors PASS live CLI & `--w34-selftest`. |

---

## 4. Strict Go / No-Go Risk Matrix (RFC Wave 34)

| ID | Risk / Failure Mode | Severity | Affected Teams | Go / No-Go Gate Condition | Concrete Mitigation |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **R1** | **Local vs. CI `_FORTIFY_SOURCE=3` Divergence** (Debian 12 local builds emit `0` `_chk@` symbols; Ubuntu GCC 15 CI traps runtime overflows) | **P0 (NO-GO if open)** | All (T1–T4) | **NO-GO** until `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` is in `Makefile` + `kira-qa-suite.sh` and verified by Check 92a. | Add flag to `Makefile:2`; audit `kira_plist.c:106`, `kira_ipa.c:236`, `kira_metal_vk.c:423` for `dst_cap == 0` / `strnlen`. |
| **R2** | **Wave 33 Apple Modules Dead-Wired + Security Bypasses** ($2^{32}$ `bplist00` DAG DoS, 1-byte `CodeResources` bypass, FairPlay grep dead code, inverted FEX arch) | **P0 (NO-GO if open)** | Team 3 | **NO-GO** for Wave 34 release if `N113` ships without Phase 34A defect closure & live `cmd_inspect_bundle()` / `apple-audit` wiring. | Execute Phase 34A before Phase 34B; require live `.app` dir + compressed `.ipa` + DAG-bomb regression tests in Check 94b. |
| **R3** | **Landlock ABI v6 Silent Downgrade / Breakage on Debian 12 (Linux 6.1 ABI v3)** | **P0 (NO-GO if open)** | Team 1, Team 3 | **NO-GO** if `kira_landlock_enforce_ex()` either drops `attr.scoped` on Linux 6.12+ or bricks apps without compensating isolation on Linux 6.1. | Dynamic `attr_size` (`8/16/24 B`) via `LANDLOCK_CREATE_RULESET_VERSION`; mandatory `CLONE_NEWPID` + `CLONE_NEWNET`/seccomp fallback when ABI < 6; fail closed under `--require-landlock`. |
| **R4** | **Dual-Core 60 Hz Frame-Budget Blowout & Glass Bandwidth Starvation** (`kcomp_render_frame()` polling `/proc/*` every frame + nested CSS `blur(28px)`) | **P1 (HOLD)** | Team 2 | **HOLD** merge of `N116` unless 1 Hz telemetry gate + `data-glass-tier` CSS sync ship in the same PR. | Decouple `/proc/*`/`sysinfo()` to `1000 ms` gate; enforce `ancestor_is_glass` demotion + 12 ms 2-frame Tier 2->1->0 shed. |
| **R5** | **Double-Reclaim Thrashing (`kira_visitrim` vs `kira_jetboard`) & GTA V 1% Low Stutter** | **P1 (HOLD)** | Team 1, Team 3 | **HOLD** `N117` unless `JB_FLAG_FROZEN` suppresses `visitrim` and `JB_FLAG_GAME_COALITION` protects game + `wineserver`/audio helpers. | Single-owner layering contract; `O_NONBLOCK` `memory.high` only (never synchronous `memory.reclaim` in PID 1); 5 s PipeWire `256 <-> 512` hysteresis. |
| **R6** | **`build/kira-ai` `-O2` `.text`/`.bss` Bloat from `S6 Kira-XGramMask` or Rejected Cycle 12 Proposals (`S1`/`S4`/`S5`/`S7`)** | **P1 (HOLD)** | Team 4 | **NO-GO** if `S6` exceeds `12 KiB` `.text` at `-O2`, adds `> 0 B` unbounded `.bss`, or if `S1`/`S4`/`S5`/`S7` are merged. | Ship `S2` (`~1.8 KiB`) + prefix-only `S3` (`~4.5 KiB`) + bounded flat-DFA `S6` (`<= 12 KiB`, `>131k` vocab fix); hard-reject `S1`/`S4`/`S5`/`S7`. |
| **R7** | **`build/kira-run` 4-Track Merge Conflict & Scope Creep** (`syn_w34_01/02/04/05` all edit `src/kira_run.c` & `Makefile:18`) | **P2 (MITIGATE)** | Team 1, Team 3 | **MITIGATE** via strict merge order (`T1 -> T3A -> T3B`) and per-PR ELF delta check (`<= +32 KiB` total on `kira-run`). | Enforce `make clean && make all && bash scripts/kira-security-gate.sh && make qa` after each sequential merge. |
| **R8** | **Overclaiming Native macOS GUI / FairPlay / AIR->SPIR-V Execution** | **P2 (MITIGATE)** | Team 3, Release Docs | **NO-GO** on any release note claiming native AppKit/SwiftUI GUI execution, FairPlay decryption, or in-binary AIR->SPIR-V compilation. | State honest scope verbatim: hardened offline Gatekeeper/inspector/sandboxer + POSIX/BSD Mach-O CLI/SUD + `.kdc` cache; external runtime/VM required for proprietary Apple frameworks. |

---

## 5. Five Sharp Adversarial Self-Q&As for the Final RFC

### Q1: *If our local builds compile cleanly with `0` warnings and `204/204` Security Gate passes, why did Syn-10 flag `_FORTIFY_SOURCE=3` as a P0 NO-GO blocker?*
**A:** Because `readelf -sW build/kira-* | grep -c '_chk@'` proved **every single locally compiled binary has `0` fortified libc calls**. Debian 12's GCC 12.2.0 does not enable `_FORTIFY_SOURCE` unless `Makefile` explicitly passes `-D_FORTIFY_SOURCE=3`, whereas GitHub Actions `ubuntu-latest` (GCC 15) injects it automatically. Shipping Wave 34 without adding `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` to `Makefile` guarantees that buffer-size bugs (like `kira_plist.c:106` `dst_cap == 0`, `kira_metal_vk.c:423` unbounded `strlen`, and `kira_ipa.c:236` unguarded `memcpy`) pass local QA and then crash or fail `-Werror` on CI—exactly as `6b0f8f7` just did.

### Q2: *Wave 33 scored 90/100 in Study 86, yet Syn-4 found all 7 Apple C11 modules are only called from `--selftest` and contain a $2^{32}$ `bplist00` DoS and 1-byte `CodeResources` bypass. Was Wave 33 theater, and how does Wave 34 prevent a repeat?*
**A:** Wave 33 built genuine, zero-warning clean-room C11 foundations (`3,179` LOC), but Study 86 graded unit selftests instead of live end-to-end CLI invocation—allowing dead wiring and real-world format gaps (DEFLATE `.ipa`, Xcode `MTLB` TLV, bundle-relative `LC_RPATH`, inverted FEX arch) to slip through. Wave 34 permanently closes this loophole with an **Anti-Theater Gate (Check 94b)**: no Apple module counts as shipped unless invoked through live `kira-run inspect-bundle` / `kira-ctl apple-audit` / `kira-apple-launch.sh` against **adversarial + real-format test fixtures** (a real `.app` directory, a DEFLATE-compressed `.ipa`, a 33-object cyclic `bplist00` DAG bomb, and a fake 1-byte `CodeResources` bundle that must be rejected).

### Q3: *Why defer `N114: Kira-FirmSeal` (87/100) and `N108: Kira-ThemeIR` (87/100) when we still have `2.48 MiB` of binary headroom under the `4.000 MiB` cap?*
**A:** Binary size is not the only scarce resource—**integration blast radius and zero-regression discipline** are. `N114` requires initramfs and ISO partition-table changes (`scripts/kira-initramfs-stage.sh`, `scripts/kira-build-iso.sh`) right as Team 1 is landing `N115` (`Kira-TCC-Gate`), `N117` (`Kira-JetBoard`), `N118` (`Kira-EnclaveKey`), and `N119` (`Kira-UringSched`). Similarly, `src/kira_theme.c` already ships `N35 Kira-MTR` (`memfd` sealed theme slab), so building a competing `N108` slab in parallel with `N116` (`Kira-LayerTree`) invites duplication. Deferring `N114` to Wave 35 and folding `N108` as an incremental MTR v2 patch keeps Wave 34 100% focused on **stub-free, live-wired deliverables**.

### Q4: *Four separate Wave 34 tracks modify `build/kira-run` and `src/kira_run.c`. Won't `kira-run` become a monolithic "god binary" that defeats the 6-binary architecture?*
**A:** At `~360 KiB` post-Wave 34 (`9.0%` of the `4.000 MiB` 6-binary cap, `~1.16 KiB` `.bss`), `kira-run` is still smaller than a single GNU `bash` binary (`~1.4 MiB`) and remains strictly single-purpose: **unprivileged app inspection, sandbox construction, and launch dispatch**. Splitting out a 7th daemon (`kira-tccd` or `kira-dyldd`) would add permanent RSS overhead, extra IPC round-trips, and systemd-style daemon sprawl on 4 GB laptops. Keeping `kira-run` as a short-lived `execveat()` launcher with `-ffunction-sections -Wl,--gc-sections` and acyclic privilege delegation (`kira-run -> kira-ctl -> kira-init`) preserves both security isolation and `< 1.52 MiB` total OS footprint.

### Q5: *If a dual-core 4 GB laptop user runs GTA V (via Proton/DXVK), an Android APK (via Waydroid), a macOS `.app` CLI tool, and `kira-ai` locally, what actually fails first—and does Wave 34 honestly handle it?*
**A:** **Physical RAM (`4 GB` minus `512 MiB–1 GiB` UMA VRAM) fails long before KiraOS's `1.52 MiB` binaries do.** Running GTA V (`2.8–3.8 GiB` working set) simultaneously with a booted Waydroid container (`650–950 MiB` RSS) and a local GGUF model (`1–2 GiB` mmap) is physically impossible on 4 GB RAM without thrashing. Wave 34 handles this **honestly and deterministically** instead of pretending otherwise: `N117` (`Kira-JetBoard`) pins the active game coalition (`JB_FLAG_GAME_COALITION`, `memory.low = 65%`), freezes and evicts idle background apps bottom-up via `cgroup.freeze` / `cgroup.kill` while retaining ghost snapshots, `N120` (`Kira-BinderBox`) throttles `dex2oat` to `verify -j1` under `PSI_CRITICAL` and yields to Waydroid's 90 s idle teardown, `N116` (`Kira-LayerTree`) sheds blur to Tier 0 Mica to hold 60 Hz, and `N103` (`Kira-ShimDB`) disables VRAM-blowing DX12/GPL features—while documentation states plainly that **8 GB RAM is the real floor for simultaneous gaming + Android/AI workloads**.

---
