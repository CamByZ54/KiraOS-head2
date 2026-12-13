# RFC-W47: KiraOS Wave 47 Research-to-Code Engineering Synthesis (`v0.1.0-alpha`)

- **Status:** **CONDITIONAL GO** (Gate: Stage 0 CI/ISO Green Fix on `main` FIRST)
- **Date:** 2026-12-12
- **Baseline:** `ReetuBaj/KiraOS@16afaf03` | Live `src/`: `439` `.c` files | 6-Binary ELF Total: `1.846 MiB` (`1,890.3 KiB` vs `4.000 MiB` cap) | Open PRs: `0`
- **Source Studies Audited:** Studies `111`–`115` (Wave 46 Local Archive Cross-OS, AI Self-Reward Cycle 17, Wave 47 Live-Internet Cross-OS with macOS/iOS First-Class Priority)
- **Synthesis Coverage:** 10/10 Parallel Research-to-Code Subagents (`S1`–`S10`, 0 blocks; cumulative 260/260 consecutive zero-block streak)

---

## 0. Executive Verdict & Stage 0 Gate (`CONDITIONAL GO`)

Wave 47 is **CONDITIONAL GO**. No Wave 47 feature PR may merge onto `main` until **Stage 0 (CI/ISO Green Fix)** lands cleanly on `ReetuBaj/KiraOS@main` and establishes `BASE_SHA_0` with green CI + green UEFI ISO.

### Verified Root Causes of `16afaf03` CI/ISO Failures (3-Point Remediation)

1. **CI Run `48953605873` (`Run full QA suite`, exit `124`):**
   - **Root Cause:** `scripts/kira-qa-suite.sh` ran serially from `08:43:58` to `08:47:58` (exact `240 s` timeout) and was killed on test `471/473` (`test_wave45_t1_core_security.c`, `SIGTERM` -> exit `143`). Its `EXIT`/`TERM` trap deleted `/tmp/kira_qa_GjcIGY/out.log` mid-loop, cascading `No such file or directory` into tests `472`–`473` (`test_wave45_t4_ai_bench.c`, `test_wave45_t4_ai_qa.c`). All `470/470` tests prior to timeout PASSED.
   - **Fix:** Split `kira-qa-suite.sh` into **Phase A (parallel unit/integration tests via `xargs -0 -P $(nproc)`)** and **Phase B (serial latency/RSS benchmarks)**; give every test its own `$QA_TMP/$name.log`; make cleanup traps signal-safe (never unlink active logs while children run); add a `30 s` per-test watchdog, a `180 s` CI regression warning, and a `420 s` outer CI ceiling. Expected runtime drops from `>240 s` to `~25–35 s`.

2. **UEFI ISO Run `48953605862` (`build-uefi-iso`, exit `1`):**
   - **Root Cause:** `build-userland` PASSED, and inside the Debian Bookworm rootfs chroot (`uid=0`), `/system/bin/kira-init --selftest` passed `W24-T1 HARDENING` and `RFC-W28-T1`, then failed `[kira-init] SELFTEST FAIL: RFC-W29-T1 selftest failed`. Under `uid=0`, `CAP_DAC_OVERRIDE` bypasses negative `EACCES` DAC checks, and raw build chroots lack mounted `/proc` or `/sys/fs/cgroup`.
   - **Fix:** (a) Add granular per-subcheck `errno` telemetry to `RFC-W29-T1`; (b) fork a `uid=65534` (`nobody`) child for negative DAC/permission checks instead of testing as `uid=0`; (c) bind minimal `/proc` and `/dev` during rootfs chroot build; (d) support explicit `--selftest-mode=chroot-build` which marks kernel-live-only checks as `DEFERRED_TO_LIVE_BOOT` (never fake `PASS`) and hard-enforces them in QEMU live-boot verification.

3. **Local Script Mode & Line-Ending Hygiene (`head-2` `scripts/kira-security-gate.sh` failure):**
   - **Root Cause:** `gh_sync_commit.py` uploaded shell scripts with git mode `100644` instead of `100755` (and risked CRLF line endings), causing direct execution to fail with `No such file or directory`.
   - **Fix:** Preserve `100755` for `scripts/*.sh` and `*.py` executables in `gh_sync_commit.py`, strip CRLF (`\r\n` -> `\n`), add `.gitattributes` enforcing `eol=lf`, and invoke scripts via `bash scripts/*.sh` in `Makefile`.

---

## 1. Team-by-Team Clean-Room Engineering Blueprint (`0` New Standalone `.c` Files)

All Wave 47 capabilities MUST merge **in-place** into existing domain `.c` files with **`0 B` new `.bss`**, zero dynamic heap on hot paths, and strict GCC 15 + `-D_FORTIFY_SOURCE=3` compliance.

### Team 1 — Core Kernel & Security (`kira-init`, `kira-ctl`, `kira-pkg`)
- **Current Footprint:** `src/init` (`90` `.c`, `kira-init`: `282 KiB`), `src/ctl` (`8` `.c`, `kira-ctl`: `305 KiB`), `src/pkg` (`48` `.c`, `kira-pkg`: `232 KiB`).
- **In-Place Merges:**
  - **`N206 Kira-iOS-BackgroundTask` (Score 85 -> `kira-init`, target `<= 288 KiB`):** Leaf `kira-bg.slice` on `cgroups v2`, 4-tier thermal ladder (`Nominal` -> `Fair` -> `Serious` -> `Critical`), and deterministic `FREEZE_PENDING` -> `FROZEN` FSM with grace-window checkpointing.
  - **`N207 Kira-Keychain-Passkey` (Score 86 -> `kira-ctl`, target `<= 313 KiB`):** `SecItem`-equivalent CRUD mapped to Linux Kernel Keyring (`0x3f000000` user/session scopes) backed by TPM2 `trusted` keys, plus constant-time WebAuthn RP-ID hash verifier (`CT_MEMEQ`, zero early-exit timing leaks).
  - **Wave 46 Carry-In (`N197`/`N199`/`N200`):** Merge into existing `kira-init`/`kira-pkg` hardening TUs without adding new `.c` files.
  - **Chroot Selftest Fix:** `kira_env_probe()` + forked `uid=65534` negative DAC test in `RFC-W29-T1`.

### Team 2 — Compositor & Adaptive Shell (`kira-compositor`)
- **Current Footprint:** `src/compositor` (`116` `.c`, `kira-compositor`: `292 KiB`).
- **In-Place Merges:**
  - **`N205 Kira-CoreText-HarfBuzz` (Score 84 -> existing text renderer TU):** Immutable system font registry, Devanagari syllable-cluster ink-bbox shaping, `hb-gpu` Slug path with 4-phase subpixel CPU fallback, and `seccomp-bpf` isolated worker for untrusted user fonts (`0` new `DT_NEEDED` shared libs).
  - **`N212 Kira-Aluminium-AdaptiveShell` (Score 83 -> `kira_w45_aluminium_continuity.c`):** `250 ms` debounced posture FSM (`Laptop` / `Tablet` / `Tent` / `Dock`), `±12°` hinge hysteresis, flap rate-limiter, `O(1)` window snap solver, and WCAG `24 px` pointer / `48 px` touch hit targets.
  - **`N201 Kira-ShellAssoc` (Score 94, Wave 46):** MIME/URI handler table with immutable system defaults.
- **2-for-1 Consolidation Target:** Reduce `src/compositor` from `116` -> `<= 96` `.c` files while keeping binary `<= 312 KiB` and idle RSS `<= 48 MiB`.

### Team 3 — Multi-OS Native Runtime (`kira-run`)
- **Current Footprint:** `src/runtime` (`86` `.c`, `kira-run`: `411 KiB`).
- **Fleet Sequencing Rule:** Strictly sequenced **AFTER `head-2` (`@CamByZ54`) Wave 45 Team 3 PR merges** to guarantee zero merge conflict. All `kira_w47_*` symbols isolated at EOF of existing host `.c` files (`0 B` `.bss`).
- **Phase 1 (`+~18.3 KiB` `.text` -> `~430.1 KiB`):**
  1. **`N211 Kira-CrOS-VirtioFS-Sandbox` (Score 90, Priority #1):** Landlock + `seccomp-bpf` + virtiofsd-compatible unprivileged directory passthrough with strict UID/GID map validation.
  2. **`N208 Kira-NetworkExtension-VPN` (Score 88):** Per-app `netns` / `SO_BINDTODEVICE` + `NFT` kill-switch policy daemon hook with zero leak on tunnel drop.
  3. **`N203 Kira-MachIPC-XPC` (Score 87):** Capability-scoped `AF_UNIX` `SEQPACKET` + `SCM_RIGHTS` + `pidfd` broker with `fstatfs` `PID_FS_MAGIC` (`0x50494446`) verification and `< 6.9` kernel `pidfd_starttime` fallback.
  4. **`N204 Kira-Metal4-ShaderCache` (Score 86):** Content-addressed precompiled SPIR-V / Fossilize pipeline cache with `flock`-safe atomic rename and cold-start warm loader.
- **Phase 2 (`+~2.5 KiB` `.text` -> `~432.6 KiB`):**
  5. **`N210 Kira-Waydroid-GPUFence` (Score 84):** Explicit `dma_fence` / `sync_file` timeline handoff between Android guest buffers and `kira-compositor`.

### Team 4 — KiraAI & QA Infrastructure (`kira-ai`, `scripts/kira-qa-suite.sh`)
- **Current Footprint:** `src/ai` (`60` `.c`, `kira-ai`: `372 KiB`).
- **In-Place Merges (AI Cycle 17 Winners):**
  - **`X4 Kira-MCPZeroTrust` (Score 89.0 -> `kira_mcp_pin.c` + `kira_w42_capgate.c`):** Capability-pinned MCP tool allowlists, SHA-256 manifest verification, and egress domain gate.
  - **`X6 Kira-HybridSSMState` (Score 84.3 -> `kira_ssm_mamba.c`):** Fixed-arena recurrent SSM + sliding-window attention state ring capped at `<= 16 MiB` RSS.
  - **`X7 Kira-PrewarmUX` (Score 77.0 -> scheduler TU):** Speculative model/socket prewarm gated strictly on `MemAvailable >= 512 MiB` and thermal state `<= Fair`.
  - **`X3 Kira-SnapKIVI` (Score 22.7):** **REJECTED** (killed).
- **C1 Consolidation Target:** Merge micro-TUs in `src/ai` from `60` -> `48` `.c` files (`-12` TUs), binary `<= 372 KiB`, enforce CI file-count gate `<= 50`.

---

## 2. Footprint Budget & GCC 15 + `_FORTIFY_SOURCE=3` Hardening

| Binary | Live (`16afaf03`) | Projected Post-W47 | Headroom Note |
| :--- | :---: | :---: | :--- |
| `build/kira-init` | `282 KiB` | `<= 288 KiB` | `N206` + W46 + chroot probe |
| `build/kira-ctl` | `305 KiB` | `<= 313 KiB` | `N207` keyring + WebAuthn CT |
| `build/kira-pkg` | `232 KiB` | `<= 235 KiB` | W46 minor hardening |
| `build/kira-compositor` | `292 KiB` | `<= 312 KiB` | `N205` + `N212` + `N201` (2-for-1 merge) |
| `build/kira-run` | `411 KiB` | `<= 433 KiB` | `N211`+`N208`+`N203`+`N204`+`N210` |
| `build/kira-ai` | `372 KiB` | `<= 372 KiB` | `X4`+`X6`+`X7` offset by `-12` TU merge |
| **6-Binary Total** | **`1.846 MiB`** (`1,890.3 KiB`) | **`1.900–1.912 MiB`** (worst-case page-aligned **`1.936 MiB`**) | **`< 49%` of `4.000 MiB` cap (`> 2.06 MiB` free)** |

### Top 5 Mandatory GCC 15 + `_FORTIFY_SOURCE=3` Patterns
1. **Bounded string formatting:** Use `%.*s` with explicit cursor-remaining bounds in `snprintf` chains (no unchecked pointer arithmetic).
2. **Interface names (`IFNAMSIZ`):** Use `strnlen` + `memcpy` + explicit `'\0'` terminator — **never** `strncpy`.
3. **Ancillary socket buffers (`SCM_RIGHTS`):** Declare `_Alignas(struct cmsghdr)` control buffers and access `CMSG_DATA` via `memcpy` (zero strict-aliasing UB).
4. **Raw syscalls:** Wrap `syscall()` calls (`pidfd_open`, `landlock_*`, `keyctl`) in typed `static inline` wrappers.
5. **Sensitive zeroization & stack safety:** Compile with `-D_DEFAULT_SOURCE`, provide `explicit_bzero` fallback, enforce `-fno-common`, object-level `SHT_NOBITS == 0` gate, and `-fstack-clash-protection -Wstack-usage=4096 -Wvla`.

---

## 3. macOS / iOS First-Class Parity — Honest Architectural Boundary

`N203`–`N208` form a cohesive 4-daemon vertical stack (`kira-init` -> `kira-run` -> `kira-ctl` -> `kira-compositor`) delivering Apple-grade **OS architectural discipline and UX smoothness on Linux**:
- **What KiraOS Delivers:** Capability-scoped IPC (`N203`), precompiled GPU shader cache (`N204`), crisp CoreText-class shaping with Devanagari support (`N205`), disciplined thermal/cgroup background suspension (`N206`), TPM2-backed Keychain + Passkey verification (`N207`), and leak-proof per-app VPN routing (`N208`).
- **Honest Non-Goals (Never Claimed):** KiraOS does **NOT** execute unmodified macOS `.app` / iOS `.ipa` binaries, Mach-O executables, SwiftUI/UIKit frameworks, or Apple Secure Enclave Processor (SEP) firmware.
- **Dependency Execution Order:** **`N203` -> `N206` -> `N208`** first, followed by **`N207` -> `N205` -> `N204`**.

---

## 4. Anti-Slop, OSS Attractiveness & Multi-Head Fleet Coordination

### Anti-Slop Cleanup Rules (5 Mandates)
1. **Zero wave/study filenames in `src/`:** Never introduce `w47_*` or `N###` filenames; use clean domain names.
2. **Micro-file consolidation:** Merge `< 150`-LOC micro-files to bring `src/` from `439` -> `<= 300` `.c` files across Waves 47–48.
3. **Honest kernel tests:** Real syscall integration tests with explicit `SKIP` on `ENOSYS`/`EPERM` — never fake mock `PASS`.
4. **Contributor onboarding:** Add root `CONTRIBUTING.md` + `make quick-check` (`< 15 s` local smoke test).
5. **Research archival:** Quarantine 115+ internal study logs under `docs/archive/` while keeping active RFCs clean in `docs/research/`.
- **Top 5 External "Good First Issues":** `N211` (VirtioFS Sandbox), `N208` (Per-App VPN), `N203` (MachIPC/XPC Broker), `N205` (HarfBuzz/Devanagari Shaping), `N206` (cgroups v2 Thermal/Background FSM).

### Multi-Head Fleet Disjoint Ownership & Merge Order
- **Drop-In Orchestrators (Stage 0):** Convert root `Makefile`, `scripts/kira-qa-suite.sh`, and `scripts/kira-security-gate.sh` into drop-in orchestrators (`mk.d/*.mk`, `scripts/qa.d/*.sh`, `scripts/security.d/*.sh`) + `scripts/check-lane-scope.sh` so parallel Heads never collide on shared root files.
- **Exact Merge Sequence:**
  1. **Stage 0 (`head-1`):** CI/ISO 3-point green fix + drop-in orchestrators -> establishes `BASE_SHA_0`.
  2. **Stage 1 (`head-2` `@CamByZ54`):** Wave 45 Team 3 Runtime PR (`lane/head-2/w45-team3-runtime`).
  3. **Stage 2 (`head-3`):** Team 4 AI Cycle 17 (`X4`/`X6`/`X7` + C1 `-12` TU consolidation).
  4. **Stage 3 (`head-4`):** Team 1/2 Wave 46–47 (`N206`/`N207`/`N205`/`N212`).
- **Sync Safety:** Mandatory `gh api` sparse-overlay re-anchor onto live `UPSTREAM_TREE_SHA` + GitHub branch protection ("Require branches to be up to date before merging").

---

## 5. Hard Kill List & Scope Guardrails (`wave47_kill_list.json`)

The following items are **explicitly blocked** from Wave 47 PRs and enforced via `scripts/scope_gate.sh` (pinned on `[Fleet HQ]` Issue #1):

| Item | Decision | Reason |
| :--- | :---: | :--- |
| `N209` (`io_uring zcrx`, Score 58/100) | **DEFER** | Requires NIC hardware header-split + Linux 6.15+ driver matrix; premature for `v0.1.0-alpha`. |
| `X3` (`Kira-SnapKIVI`, Score 22.7/100) | **REJECT** | Unproven KV-cache quantization accuracy loss and high complexity vs `X6` SSM state cap. |
| New standalone `.c` files in `src/` | **REJECT** | Violates `0`-new-file anti-slop rule (`439` -> `<= 300` consolidation target). |
| Bundled `crosvm`, Pango, GTK, `gnome-keyring`, D-Bus, or `/dev/mach` LKM | **REJECT** | Violates `< 4.000 MiB` static C11 footprint, zero-bloat, and upstream kernel safety rules. |
