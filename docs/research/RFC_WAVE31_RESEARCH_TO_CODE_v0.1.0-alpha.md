# KiraOS v0.1.0-alpha — Engineering RFC Wave 31: Research-to-Code Synthesis (`RFC-W31`)

- **Target Release:** `v0.1.0-alpha` (strict — zero version bumps)
- **Status:** `READY_FOR_EXECUTION` (Synthesized from Studies 75–79 across 30 independent researchers & critics)
- **Source Studies:**
  - **Studies 75–76** (Local Archive Breakthroughs Cycle 10 — `N77`–`N84`)
  - **Studies 77–78** (Cross-OS Live Deep Research Cycle 11 — `Q1`–`Q8`)
  - **Study 79** (AI Intelligence Self-Reward Cycle 11 — `R1`–`R7`)
- **Live Post-Wave 30 Baseline (`Checks 1–85`):**
  - 6 pure-C11 binaries: `4,071,176 B` (`3.883 MiB`) / `4,194,304 B` (`4.000 MiB`) → **`123,128 B` (`120.2 KiB`) headroom**
  - `kira-compositor` `967,896 B` | `kira-init` `856,568 B` | `kira-run` `747,080 B` | `kira-pkg` `628,096 B` | `kira-ai` `558,088 B` (`ldd`: `libm.so.6` + `libc.so.6` only) | `kira-ctl` `313,448 B`
  - `make qa`: `409/409 PASS` | `kira-security-gate.sh`: `193/193 PASS` (Checks 1–85) | `make bench`: `6/6 PASS` (`644 ms`)
- **Projected Wave 31 Budget (`Checks 86–89`):**
  - **Total ELF Delta:** `~20–26 KiB` across the 6 existing binaries → projected total **`~4.091–4.097 MB` (`<= 3.91 MiB`)**, retaining **`~97–103 KiB` headroom** under the hard `4.000 MiB` (`4,194,304 B`) ceiling.
  - **Zero 7th daemon**, **zero external dependencies**, **strict clean-room C11**.

---

## 1. Executive Synthesis & Critic-Verified Triage

Wave 31 promotes **only** critic-validated `BUILD_NOW` and high-ROI `BUILD_NEXT`/salvage designs that wire directly into **live, active execution paths** in KiraOS `v0.1.0-alpha`, while applying every P0 bug fix mandated by the independent critics.

| Proposal | Study | Score (0–100) | Verdict | Target Binary / Live Hook | BSS | Est. ELF | Team / Check |
| :--- | :---: | :---: | :--- | :--- | :---: | :---: | :---: |
| **`N81` `Kira-DepFence`** | 75–76 | **91.5** | `2/2 BUILD_NOW` | `kira-init` (`src/kira_init.c:1958`) | `1,336 B` | `~3–5 KiB` | **T1 / Check 86** |
| **`N80` `Kira-PnPArb`** | 75–76 | **86.5** | `2/2 BUILD_NOW` | `kira-init` + `src/kira_uevent.c` | `4,176 B` | `~4–6 KiB` | **T1 / Check 86** |
| **`Q6` `Kira-SeccompAudit`** (trimmed) | 77–78 | **84.0** | `BUILD_NEXT` (trimmed) | `kira-init` (`kira_waitpid_eintr`, `/dev/kmsg`) | `3,136 B` | `~2.4 KiB` | **T1 / Check 86** |
| **`Q1` `Kira-SCXWatch`** (salvage) | 77–78 | **78.0** | `SALVAGE (~90 LOC)` | `kira-ctl` (`sched-status --json`) | `0 B` | `~1.0 KiB` | **T1 / Check 86** |
| **`Q7` `Kira-GlassGuard`** | 77–78 | **90.0** | `2/2 BUILD_NOW` | `kira-compositor` (`src/kira_compositor.c:291,446,569`) | `1,024 B` | `~1.8 KiB` | **T2 / Check 87** |
| **`Q4` `KiraLockdownWeb`** | 77–78 | **88.0** | `2/2 BUILD_NOW` | `kira-run` (`kira_pwa.c`, `src/kira_run.c:2704`) | `2,188 B` | `~2.4 KiB` | **T3 / Check 88** |
| **`Q5` `Kira-BinderFreezeGuard`** (trimmed) | 77–78 | **77.5** | `BUILD_NEXT` (stateless) | `kira-run` (`src/kira_waydroid.c`, `~110 LOC`) | `0 B` | `~1.2 KiB` | **T3 / Check 88** |
| **`N84` `Kira-LanGate`** (salvage) | 75–76 | **65.0** | `SALVAGE (~100 LOC)` | `kira-run` (`kira_mdns.c`, `kira_landlock.c`) | `0 B` | `~1.0 KiB` | **T3 / Check 88** |
| **`R4` `KiraArgProvenanceLease`** | 79 | **83.0** | `2/3 BUILD_NOW` | `kira-ai` (live `kira_mcp_route()`) | `2,616 B` | `~2.8 KiB` | **T4 / Check 89** |
| **`Q8` `Kira-AIQuota`** | 77–78 | **84.0** | `BUILD_NEXT` | `kira-ai` (live `SO_PEERCRED`, `src/kira_ai.c:3423`) | `1,568 B` | `~2.1 KiB` | **T4 / Check 89** |
| **`R5` `F9` `k=10` WRRF wire-up** (salvage) | 79 | **53.3** (full) | `SALVAGE (~15 LOC)` | `kira-ai` (`kira_rag_index.c`) | `0 B` | `~0.2 KiB` | **T4 / Check 89** |

---

## 2. Anti-Over-Engineering Red Lines (Hard Bans)

Every Wave 31 implementation PR/commit MUST obey these non-negotiable critic guardrails:
1. **ZERO cross-binary bloat linkage:**
   - **NEVER** link `src/kira_seccomp.c` into `build/kira-init` (`Q6` must log raw `syscall=%d`, zero syscall-name string tables).
   - **NEVER** link `src/kira_power.c` into `build/kira-init` (`N77` remains deferred to Wave 32).
   - **NEVER** link `src/kira_a2ui.c` into `build/kira-ai` (`Q8` reads focused PID via lightweight state/IPC, zero UI linkage).
2. **ZERO hidden BSS bombs:**
   - **NEVER** add `static kira_rag_index_t` (`272,928 B` BSS) into `src/kira_ai.c` (`R5` full design is **REJECTED**; salvage only the `~15 LOC` `F9` `k=10` adaptive-WRRF tuning).
   - `build/kira-ai` `.bss` must remain strictly bounded and `ldd build/kira-ai` MUST remain `libm.so.6` + `libc.so.6` only.
3. **ZERO selftest-only AI/ML scaffolding:**
   - Defer `R1` (`KiraFWHT-RotQ`, 82.3), `R6` (`KiraTieredMemGate`, 82.3), `R2` (`kira_sd_sft_t`, 74.7), `R7` (`KiraTurnSync`, 74.0), and `R3` (`KIVI-4S`, 69.7) until live `Q4_K` decode / multi-turn `kira_prompt_ctx_t` loops exist in `kira-ai`.
4. **Explicit Permanent Rejections (Do Not Build):**
   - `N82` `kira_iogov` (49.5 — userspace NVMe vaporware), `N83` `KiraPacer` (54.0 — duplicate of Study 56 `N44`), `Q3` `Kira-ExecCache` (51.0 — 0% hit rate in one-shot `fexecve` `kira-run`), `R5` full `KiraMatryoshkaBQRRF` (53.3 — 34.8× BSS cap overflow).
   - Deferred to Wave 32+: `N77` `kira_wakeq` (84.5), `N79` `Kira-DenyLattice` (79.0), `N78` `KiraGHT` (69.0), `Q2` `Kira-ColorTimingSync` (67.5).

---

## 3. Team-by-Team Clean-Room Specifications

### Team 1 (`RFC-W31-T1`, Security Gate Check 86) — PID-1 Boot Quorum, USB/USB4 Pre-Bind Quarantine, Seccomp Audit & Stateless SCX Telemetry
**Target Binaries:** `build/kira-init`, `build/kira-ctl` | **Combined Budget:** `~8,648 B` BSS, `~10–14 KiB` ELF

1. **`N81` `Kira-DepFence` (`include/kira_depfence.h`, `src/kira_depfence.c`, wired at `src/kira_init.c:1958`)**
   - **Problem:** `kira_ota_commit_if_stable()` currently commits OTA slots on flat uptime rather than verifying that critical services actually reached readiness without cascading upstream restarts.
   - **Design (`1,336 B` BSS, `<= 280 LOC`):**
     - Tracks critical-DAG service readiness states (`BOOTING`, `READY`, `PARKED_UPSTREAM`, `FAULTED`).
     - Implements a `500 ms` upstream-blame shield: when an upstream dependency crashes, dependent services transition to `PARKED_UPSTREAM` instead of burning their own restart budgets.
     - Gates `kira_ota_commit_if_stable()` on critical-DAG boot-commit quorum (all required critical services `READY` + soak timer satisfied).
   - **Mandatory Critic P0 Fixes:**
     - Add `KIRA_DF_FLAG_LEGACY_SPAWN` for non-readiness-pipe daemons so legacy services are not falsely held in `BOOTING`.
     - Align the quorum soak timer with existing `kira-init` monotonic boot-commit cadence.
     - Keep implementation strictly `<= 280 LOC`.

2. **`N80` `Kira-PnPArb` (`include/kira_pnparb.h`, `src/kira_pnparb.c`, wired into `src/kira_uevent.c` + `Kira-MountArk`)**
   - **Problem:** Hotplugged USB/USB4 peripherals can bind HID/storage drivers before policy verification or morph device classes (BadUSB).
   - **Design (`4,176 B` BSS):**
     - Enforces `authorized_default=0` pre-bind quarantine scoped strictly to USB/USB4 host controllers (never touching PCIe/internal buses).
     - Seals an immutable `sealed_class_mask` per device topology slot on first enumeration; any class-morph re-enumeration triggers an immediate BadUSB kill-switch (`authorized=0`) and bounded-veto subtree quarantine bridged to `Kira-MountArk` (`kira_mark_quarantine_dev`).
   - **Mandatory Critic P0 Fixes:**
     - Add a `~15 LOC` `INTERFACE=` key parser in `src/kira_uevent.c` to capture interface class/subclass/protocol directly from kernel uevents.
     - Scope all `authorized` sysfs writes strictly to USB/USB4 device nodes using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` to prevent symlink traversal.

3. **`Q6` `Kira-SeccompAudit` (trimmed, `include/kira_seccomp_audit.h`, `src/kira_seccomp_audit.c`, wired to `kira_waitpid_eintr`)**
   - **Design (`3,136 B` BSS — trimmed `64 -> 32` slots, `~2.4 KiB` ELF):**
     - Non-blocking PID-1 `/dev/kmsg` `AUDIT_SECCOMP` parser + `SIGSYS` exit-status hook in `kira_waitpid_eintr`.
     - Per-service sliding-window quarantine breaker that stops crash-looping seccomp violators.
   - **Mandatory Critic P0 Fixes:**
     - **HARD BAN** on linking `src/kira_seccomp.c` into `kira-init`; emit raw numeric `syscall=%d` in structured logs.
     - Handle `/dev/kmsg` `-EPIPE` ring-buffer wrap cleanly (reset cursor and continue without stall).
     - Force-log the breaker-trip event even if rate-limiting is active.

4. **`Q1` `Kira-SCXWatch` (salvage, `src/kira_ctl.c`, `~90 LOC`, `0 B` BSS)**
   - Stateless `kira-ctl sched-status --json` command reading `/sys/kernel/sched_ext/state` and `/sys/kernel/sched_ext/root/ops` (gracefully reporting `"sched_ext": "unavailable"` when kernel lacks `sched_ext`), fixing the delta/flap bugs from the stateful draft by remaining 100% stateless.

---

### Team 2 (`RFC-W31-T2`, Security Gate Check 87) — Post-Blur WCAG Glass Legibility Guard & Shell Status Sync
**Target Binary:** `build/kira-compositor` | **Combined Budget:** `1,024 B` BSS, `~1.8–2.5 KiB` ELF

1. **`Q7` `Kira-GlassGuard` (`include/kira_glass_guard.h`, wired at `src/kira_compositor.c:291, 446, 569`)**
   - **Problem:** Translucent frosted-glass surfaces (`ksdf_fill_rrect_glass`) over bright/high-contrast wallpaper or window content can drop text contrast below WCAG 2.2 AA (`4.5:1`) or AAA (`7.0:1`).
   - **Design (`1,024 B` BSS, `~1.8 KiB` ELF):**
     - Header-only / lightweight C11 post-blur luminance sampler integrated at all 3 live `ksdf_fill_rrect_glass` call sites (`src/kira_compositor.c:291`, `:446`, `:569`).
     - Computes relative luminance (`L`) across bounded sample taps and dynamically adjusts scrim alpha + foreground ink polarity to guarantee WCAG 2.2 AA (`>= 4.5:1`) and AAA (`>= 7.0:1` high-contrast mode) with hysteresis to avoid flicker.
   - **Mandatory Critic P0 Fixes:**
     - Replace `frame_seq > 0U` readiness check with an explicit `KIRA_GG_FLAG_PRIMED` bit so frame 0 / wrapped `uint32_t` counters never misbehave.
     - Verify `fb_info_t.pitch` byte-to-pixel stride (`pitch / sizeof(uint32_t)`) before every tap so padded scanlines never read out of bounds.
     - Place public contract at `include/kira_glass_guard.h`.

2. **Shell Adaptive-Contrast & AI-Quota/Provenance Badge Sync (`src/kira_compositor.c`)**
   - Surface a compact, zero-allocation top-bar status indicator reflecting active `Kira-GlassGuard` scrim boost and `kira-ai` thermal-quota / provenance-lease denial telemetry (read-only status state, zero extra daemons).

---

### Team 3 (`RFC-W31-T3`, Security Gate Check 88) — JIT-Less Lockdown PWA Sandbox, Stateless Binder Freeze Rollback & mDNS/Landlock Network Hardening
**Target Binary:** `build/kira-run` | **Combined Budget:** `2,188 B` BSS, `~4.6 KiB` ELF

1. **`Q4` `KiraLockdownWeb` (`include/kira_lockdown_web.h`, wired in `src/kira_pwa.c` & `src/kira_run.c:2704`)**
   - **Problem:** Isolated PWAs running untrusted web content remain exposed to V8 JIT/Wasm exploit chains and W^X memory corruption.
   - **Design (`2,188 B` BSS, `~2.4 KiB` ELF):**
     - Applies `--js-flags=--jitless` / Wasm-disabled lockdown flags and inherited `PR_SET_MDWE` (`PR_MDWE_REFUSE_EXEC_GAIN`) strictly gated behind `--disable-gpu` (preventing Mesa/Vulkan shader-JIT false kills) at the live PWA launch hook `src/kira_run.c:2704`.
   - **Mandatory Critic P0 Fixes:**
     - **Drop** the non-existent `--disable-remote-fonts` Chromium flag.
     - Bump `KIRA_PWA_ARGV_MAX` from `16` to `24` so lockdown flags never truncate user/PWA args.
     - Update `is_static_safe_flag()` allowlist to admit the exact lockdown flags.
     - Load per-origin JIT exclusions from CLI or root-owned config (`/etc/kira/pwa-lockdown.conf`), never user-writable paths.

2. **`Q5` `Kira-BinderFreezeGuard` (trimmed stateless, `src/kira_waydroid.c`, `~110 LOC`, `0 B` BSS)**
   - Implements UAPI-exact two-phase Android/Waydroid freeze: (1) `ioctl(BINDER_FREEZE)` with bounded timeout, (2) `cgroup.freeze = 1`; if either step fails or pending sync transactions remain, atomically rolls back (`cgroup.freeze = 0` + `BINDER_FREEZE` unfreeze) so binder clients never deadlock.

3. **`N84` `Kira-LanGate` (salvage, `src/kira_mdns.c` & `src/kira_landlock.c`, `~100 LOC`, `0 B` BSS)**
   - **`src/kira_mdns.c`:** Enable `IP_RECVTTL` (and `IPV6_RECVHOPLIMIT`) and drop any mDNS packet whose received TTL/hop-limit != `255` (RFC 6762 anti-spoofing).
   - **`src/kira_landlock.c`:** Add Landlock ABI v4+ TCP loopback-port pin (`LANDLOCK_ACCESS_NET_CONNECT_TCP` / `BIND_TCP`) with graceful kernel-ABI fallback and `kira-ai` callback SSRF loopback guard.

---

### Team 4 (`RFC-W31-T4`, Security Gate Check 89) — Live MCP Argument Provenance Lease, Thermal-Coupled AI Quota & Adaptive-WRRF Wire-Up
**Target Binary:** `build/kira-ai` (`ldd` = `libm.so.6` + `libc.so.6` ONLY) | **Combined Budget:** `4,184 B` BSS, `~5.1 KiB` ELF

1. **`R4` `KiraArgProvenanceLease` (`include/kira_arg_prov.h`, `src/kira_arg_prov.c`, wired into live `kira_mcp_route()`)**
   - **Problem:** Indirect prompt injection can copy untrusted URLs/paths/hosts from retrieved content into privileged MCP tool arguments ("Copied-Argument Confused Deputy").
   - **Design (`2,616 B` BSS, `~2.8 KiB` `.text`):**
     - Tracks tainted spans from untrusted tool/RAG outputs in a fixed-size ring buffer and verifies every privileged `kira_mcp_route()` argument against a signed/ephemeral provenance lease before dispatch.
   - **Mandatory Critic P0 Fixes (ALL 6 REQUIRED):**
     1. Terminate `host_len` strictly at `?`, `#`, `:`, `\`, or `@` (closes authority/userinfo smuggling).
     2. Reject percent-encoded traversal/separators (`%2e`, `%2f`, `%5c`, case-insensitive).
     3. Add explicit `is_host` tag and enforce full `host/path` prefix matching (never bare substring match).
     4. Add `untrusted_head` ring cursor so ring wrap overwrites oldest untrusted spans deterministically.
     5. Key FNV-1a token hashes with per-session `epoch + salt` (from `getrandom()`).
     6. **Drop** the dead `include/kira_schema.h` edit from the original draft.

2. **`Q8` `Kira-AIQuota` (`include/kira_ai_quota.h`, `src/kira_ai_quota.c`, wired into live `SO_PEERCRED` at `src/kira_ai.c:3423`)**
   - **Problem:** Background clients can starve foreground interactive AI requests or drive sustained thermal throttling.
   - **Design (`1,568 B` BSS, `~2.1 KiB` ELF):**
     - Per-client (`SO_PEERCRED` PID/UID) token-bucket quota coupled to thermal pressure zones, tagging responses with provenance/throttle flags.
   - **Mandatory Critic P0 Fixes (ALL 4 REQUIRED):**
     1. Bypass `DENY_BACKGROUND` whenever `focused_pid == 0U` (headless/CLI/startup safety).
     2. Use integer **milli-tokens** for refill math to eliminate sub-second integer-division refill starvation.
     3. Make `DENY_BACKGROUND` completely stateless (do not allocate/evict a client quota slot on rejected background probes, preventing slot-churn DoS).
     4. **HARD BAN** on linking `src/kira_a2ui.c` into `build/kira-ai`.

3. **`R5` `F9` `k=10` Adaptive-WRRF Wire-Up (salvage, `src/kira_rag_index.c`, `~15 LOC`, `0 B` BSS)**
   - Wire the empirically verified `k=10` weighted reciprocal rank fusion (`WRRF`) smoothing constant into the existing `kira_rag_index.c` hybrid scorer without adding any new static index structs or BSS arrays.

---

## 4. Verification Plan (`Checks 86–89`) & Hard Acceptance Gates

Wave 31 is **NOT** complete until all of the following pass cleanly on the live repo:
1. **`make clean && make all`:** Zero compiler warnings (`-Wall -Wextra -Werror`), strictly 6 binaries, total ELF size `<= 4,194,304 B` (`4.000 MiB`, target `<= 3.91 MiB`).
2. **`ldd build/kira-ai`:** Strictly `libm.so.6` and `libc.so.6` (zero extra shared libraries).
3. **`scripts/kira-qa-suite.sh` (`make qa`):** Add `test_w31_t1`, `test_w31_t2`, `test_w31_t3`, `test_w31_t4` covering every P0 critic fix (including `KIRA_DF_FLAG_LEGACY_SPAWN`, `INTERFACE=` uevent + BadUSB class-morph veto, `/dev/kmsg` `-EPIPE` wrap, `KIRA_GG_FLAG_PRIMED` + stride bounds, `--disable-gpu`-gated `PR_SET_MDWE` + `KIRA_PWA_ARGV_MAX=24`, `BINDER_FREEZE` rollback, `IP_RECVTTL==255`, `R4` `%2e`/`@` smuggling rejection, `Q8` `focused_pid==0` bypass + milli-token refill + zero slot churn). Target: **0 FAIL, 0 SKIP**.
4. **`scripts/kira-security-gate.sh`:** Add **Check 86** (`RFC-W31-T1`), **Check 87** (`RFC-W31-T2`), **Check 88** (`RFC-W31-T3`), and **Check 89** (`RFC-W31-T4`), including automated ELF symbol/linkage checks enforcing the `kira_seccomp.c` / `kira_power.c` / `kira_a2ui.c` hard bans and BSS cap checks.
5. **`make bench`:** All benchmarks PASS with no regression.
