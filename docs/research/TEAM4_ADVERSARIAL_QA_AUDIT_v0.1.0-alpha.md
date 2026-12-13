# KiraOS v0.1.0-alpha — Team 4 Adversarial Self-Q&A & Security Audit

**Auditor:** Team 4 Subagent T4-A10 (Adversarial QA & Security Audit)  
**Target Workspace:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Audit Date:** 2026-12-13  
**Scope:** Static security & hygiene scan (`src/` — 439 `.c`/`.h` files; `shell/public/js/` — 15 `.js` files), live read-only CLI selftests (`build/kira-ai`, `build/kira-run`, `build/kira-init`), and honest capability audit of `kira-ai` (GGUF v3 + KiraMCP v2) and all 5 native runtimes (Linux, Windows, Android, macOS, iOS).

---

## 1. Executive Verdict

- **P0 (Critical / Release Blocker):** **0** findings. All 7 live CLI selftest invocations exited `0`, zero unguarded heap allocations were found across 271 assigned `malloc`/`calloc`/`realloc`/`strdup` sites in `src/`, zero `gets`/`strcat`/`sprintf`/`vsprintf` or unbounded `sscanf` calls exist, and zero `eval()`/`new Function()` calls exist in `shell/public/js/`.
- **P1 (High / Functional & Policy Honesty):** **3** findings — (1) `kira_execute` in `kira-ai` formats a dispatch string rather than executing `kira-run`/`kira-pkg`, and `kira_mcp_route()` uses keyword matching rather than end-to-end GGUF token generation; (2) macOS and iOS runtimes are currently inspection/translation/policy primitives (`Darling / Darwin-MachO translation (planned)` at `src/runtime/core/kira_run.c:4025`) with no live Mach-O/IPA process execution; (3) Windows and Android live execution require external host Proton/Wine (`proton=no, wine=no` in sandbox) and Waydroid/ART runtimes.
- **P2 (Medium / Hardening & Charter Hygiene):** **5** findings — (1) 2 raw `strcpy()` calls in `src/init/kira_initramfs.c:370,373` (pre-checked for overflow at L365, should be replaced with bounded `memcpy`); (2) 16 leftover game-gimmick string hits across `src/ai/kira_ai.c` (including `"gta"` in production router L2126) and `src/runtime/win32/kira_shimdb.c`; (3) `./build/kira-ai --w45-selftest` exits `0` with empty stdout (silent pass); (4) 83 `innerHTML` sinks across `shell/public/js/` requiring continuous XSS/escaping verification; (5) 426 internal wave/number jargon tokens (`W##`/`RFC-W##`/`N###`) in `src/` and 4 `w42_`/`w45_` JS filenames.

---

## 2. Static Adversarial Scan Results

| Check Category | Scope Scanned | Measured Hits | Severity | Evidence & Assessment |
| --- | --- | ---: | --- | --- |
| Unsafe C (`gets`, `strcat`, `sprintf`, `vsprintf`) | `src/` (439 `.c`/`.h`) | **0** | Clean | None found. |
| Unsafe C (`strcpy`) | `src/` (439 `.c`/`.h`) | **2** | **P2** | `src/init/kira_initramfs.c:370,373`. Guarded by `if (dir_len + 1U + strlen(entry->link_target) >= sizeof(combined))` at L365 (not an active overflow), but should use bounded `memcpy` with precomputed length. |
| Unbounded `sscanf`/`fscanf` (`%s`, `%[`) | `src/` (439 `.c`/`.h`) | **0** | Clean | All 32 `sscanf` calls use numeric specifiers or explicit width bounds (`%31s`, `%63s`, `%127s`). |
| Unguarded `malloc`/`calloc`/`realloc`/`strdup` | `src/` (271 assigned sites) | **0** | Clean | Every heap allocation is checked for `NULL` within immediate control flow. |
| Leftover gimmick strings (`Cyberpunk2077.exe`, `run gta`, etc.) | `src/` + `shell/public/js/` | **16** (`src/`), **0** (JS) | **P2** | Production router `src/ai/kira_ai.c:2126` matches `str_contains_ci(query, "gta")`. Selftests in `src/ai/kira_ai.c` (L3931, 3983–3984, 4250, 4258, 4325, 4355, 4373, 4770, 5398, 5403, 5442) use `"run gta"`, `"launch gta.exe"`, `"launch cyberpunk.exe"`. `src/runtime/win32/kira_shimdb.c:16,23,30,37` hardcodes `"gtavlauncher.exe"`, `"eldenring.exe"`, `"cyberpunk2077.exe"`, `"valorant.exe"`. |
| Unwired / orphan `.c` files vs. `Makefile` | `src/` (439 `.c`) | **2** | Info | `src/common/kira_verifier.c` and `src/common/kira_verifier_preload.c` are intentionally CI-only `LD_PRELOAD` fault-injection interposers (`build/libkiraverify.so`), never linked into release binaries. Not dead stubs. |
| JS dynamic code execution (`eval`, `new Function`) | `shell/public/js/` (15 `.js`) | **0** | Clean | None found. |
| JS `innerHTML` DOM sinks | `shell/public/js/` (15 `.js`) | **83** | **P2** | Highest concentration in `app_files.js` (23), `dock_topbar.js` (9), `w42_stage_springboard.js` (9), `app_gaming.js` (8), `app_sysmon.js` (8). Audit dynamic interpolations for strict HTML escaping. |
| Wave/number jargon (`W##`, `RFC-W##`, `N###`) | `src/` + `shell/public/js/` | **426** (`src/`), **0** (JS bodies, **4** JS filenames) | **P2** | `src/ai` (150), `src/runtime/core` (69), `src/init` (59), `src/compositor` (39), `src/pkg` (39), `src/common` (29), `src/ctl` (29), other `src/runtime/*` (12); JS filenames `w42_*.js` (3) and `w45_continuity_hud.js` (1). |

---

## 3. Live CLI Selftest Baseline (Verbatim Health)

All 7 read-only CLI selftest commands were executed against the existing binaries in `build/` on Linux kernel `6.12.105+` (`x86_64`, 2 cores, 7947 MiB RAM).

| Command | Exit Code | Key Verbatim Output / Status |
| --- | ---: | --- |
| `./build/kira-ai --selftest` | **0** | `[kira-ai] GGUF v3 verified (version=3, tensors=256, kv=32)`; 22 JSON-RPC 2.0 checks + AF_UNIX roundtrip + Embedded-NUL (`invalid_payload`) + Oversized (`payload_too_large`) + GEMM/RoPE/GQA/SSM kernels + taint/receipt/origin guardrails; `[kira-ai] SELFTEST PASS (GGUF v3 + KiraMCP v2 + JSON-RPC 2.0 + AF_UNIX daemon + inference kernels ready)` |
| `./build/kira-ai --w42-selftest` | **0** | `[kira-ai] W42-T4 WIRING PASS (capgate=ok stream_ux=ok graph_bm25=ok bitpack158=ok)` |
| `./build/kira-ai --w45-selftest` | **0** | *(empty stdout — silent pass; logged as P2 observability gap)* |
| `./build/kira-ai --w45-status --json` | **0** | `{"wave":45,"team":4,"modules":4,"mla_cache":true,"mxfp4_kernels":true,"camel_taint":true,"apple_ai_mcp":true,"all_ok":true}` |
| `./build/kira-run --selftest` | **0** | ELF64/PE32+/ZIP/APK format detection; Landlock/seccomp-BPF/rlimit/BlastDoor/JobRing/Apple/Android/CrOS/VPN selftests PASS; `Gaming probe: 0 PCI GPU(s), 4 Vulkan ICD(s), proton=no, wine=no`; `LIVE sandboxed fexecve() of .../build/kira-ai inside Landlock + seccomp-BPF returned rc=0!`; `[kira-run] SELFTEST PASS` |
| `./build/kira-run --w42-selftest` | **0** | `[kira-run] W42-T3 WIRING PASS (abins=ok fault_bridge=ok uring_netpipe=ok waydroid_art16=ok cros_mvm=ok dyld4_fixups=ok)` |
| `./build/kira-init --selftest` | **0** | Supervision lifecycle, auth deny (`uid=4294967295`), restart cap (10) & stability reset (300s), 2 core services (`kira-ai-daemon`, `kira-compositor`), all hardening/bridge checks PASS; `[kira-init] SELFTEST PASS (PID=187112, services=2, live-reap=ok, backoff=1,2,4,8,16,30, zero-systemd supervisor ready)` |

---

## 4. Adversarial Self-Q&A: `kira-ai` & 5 Native Runtimes

### 4.1 `kira-ai` (GGUF v3 + KiraMCP v2)

- **Q: Does `kira-ai` run an end-to-end local LLM chat loop over GGUF v3 weights today?**  
  **A (Honest): No.** `kira-ai` links real, bounds-checked GGUF v3 header/KV/tensor parsing (`src/ai/kira_gguf.c`) and standalone inference micro-kernels (Q4_0/Q4_K/IQ4/MXFP4 GEMM, RoPE/GQA, SSM/Mamba, paged KV cache, BPE, zero-alloc sampler), all verified via selftests. However, `--query` and the AF_UNIX JSON-RPC 2.0 daemon dispatch natural-language prompts via deterministic keyword matching in `kira_mcp_route()` (`src/ai/kira_ai.c:2105–2155`), not autoregressive transformer decoding.
- **Q: Are KiraMCP v2 tools live, and does `kira_execute` actually spawn processes?**  
  **A (Honest): Telemetry tools are live; `kira_execute` is a dry-run route formatter.** The 24 read-only MCP tools (`kira_status`, `kira_audit`, `kira_mem`, `kira_cpu`, `kira_net`, `kira_mounts`, `kira_caps`, `kira_io`, `kira_zram`, etc.) read live `/proc`, `/sys`, `statvfs`, and `rlimit` state. By contrast, `kira_execute` only formats a quoted routing string (e.g. `kira_execute(kira-run, mode=proton_vk, target="...")`) and enforces taint, opaque value-handle, UUIDv4 receipt, and origin guardrails; it does not fork/exec `kira-run` or `kira-pkg`.

### 4.2 Five Native Runtimes Capability & Honesty Matrix

| Runtime | Verified Live Today | Honest Gaps / External Dependencies | Highest Finding |
| --- | --- | --- | --- |
| **Linux (ELF64)** | Live `fexecve()` inside Landlock + hardened seccomp-BPF (4 profiles) + `setrlimit`, BlastDoor sealed `memfd` worker, `KiraJobRing` (`pidfd`/`clone3`/`epoll`), ELF64 loader/reloc/sym selftests. | Host kernel Landlock ABI `< 4` fails closed on network rules under `--require-landlock` (verified live in `--selftest`). | Clean (expected fail-closed) |
| **Windows (PE32/PE32+)** | PE32+ format detection/parsing (`kira_pe.c`), DXVK state-cache preflight (`kira_dxvk.c`), Wine/Proton env sanitization, low-RAM dual-core GameMode (`SIGSTOP`/`SIGCONT` PID guard), VDF/registry parsers. | Live `.exe` execution delegates to host Proton/Wine (`proton=no, wine=no` in sandbox). `kira_shimdb.c` hardcodes 4 named game `.exe` entries. | **P1** (host Proton/Wine dep) / **P2** (gimmick shims) |
| **Android (APK / ART)** | Hardened APK/ZIP inspection with Zip-Slip rejection, AXML manifest parser, DEX/ART16/BinderBox/SELinux/Zygote/Waydroid policy selftests. | Live APK execution requires an external host Waydroid/ART container runtime; not self-hosted in `kira-run`. | **P1** (host Waydroid dep) |
| **macOS (Mach-O / `.app`)** | Thin 32/64-bit and Fat Mach-O parsing (`kira_macho.c`), `.app` bundle/plist inspection, dyld4 chained fixups, dyld cache, Darwin ABI, and Metal-to-Vulkan layout selftests. | No live Mach-O process execution; `src/runtime/core/kira_run.c:4025` explicitly labels the route `"Darling / Darwin-MachO translation (planned)"`. | **P1** (inspection/translation only) |
| **iOS (`.ipa` / UIKit)** | IPA archive validation (`kira_ipa.c`), iOS sandbox policy (`kira_ios_sandbox.c`), UIKit bridge, scene FSM, and XPC selftests. | No live iOS binary execution engine in `kira-run`; inspection, sandbox policy, and bridge primitives only. | **P1** (inspection/policy only) |

---

## 5. Prioritized Findings Register (P0 / P1 / P2)

| ID | Priority | Component | Exact Location | Finding & Recommended Remediation |
| --- | --- | --- | --- | --- |
| T4-F01 | **P1** | `kira-ai` | `src/ai/kira_ai.c:2126–2135` | `kira_execute` returns formatted route strings rather than invoking `kira-run`/`kira-pkg`, and `--query` relies on keyword routing rather than GGUF token decode. Wire real GGUF forward-pass inference or explicitly label `kira_execute` as plan-only in JSON-RPC responses. |
| T4-F02 | **P1** | macOS / iOS Runtimes | `src/runtime/core/kira_run.c:4025`, `src/runtime/apple/` | Mach-O and IPA paths perform inspection, policy validation, and translation selftests only (`Darling / Darwin-MachO translation (planned)`). Keep user-facing docs/UI honest about inspection-only status until live Darwin execution is wired. |
| T4-F03 | **P1** | Windows / Android Runtimes | `src/runtime/core/kira_run.c`, `src/runtime/win32/`, `src/runtime/android/` | Live execution depends on host Proton/Wine (`proton=no, wine=no`) and Waydroid/ART. Ensure runtime preflight surfaces actionable install/remediation hints when host bridges are absent. |
| T4-F04 | **P2** | `kira-init` | `src/init/kira_initramfs.c:370,373` | Replace the 2 raw `strcpy()` calls with `memcpy(..., target_len + 1U)` using the length already computed at L365 to achieve 0 `strcpy` hits repo-wide. |
| T4-F05 | **P2** | `kira-ai` & `kira-run` | `src/ai/kira_ai.c:2126,3931,4250,5398`, `src/runtime/win32/kira_shimdb.c:16–37` | Remove `"gta"` keyword matching from production `kira_mcp_route()`, replace `"run gta"` / `"launch cyberpunk.exe"` selftest payloads with generic synthetic targets (e.g. `sample_app.exe`), and externalize game shims out of hardcoded C structs. |
| T4-F06 | **P2** | `kira-ai` | `src/ai/kira_ai.c` (`--w45-selftest`) | `./build/kira-ai --w45-selftest` exits `0` with empty stdout. Emit a single structured PASS summary line consistent with `--selftest` and `--w42-selftest`. |
| T4-F07 | **P2** | Shell JS | `shell/public/js/*.js` (83 `innerHTML` sites) | Audit all dynamic template interpolations into `innerHTML` (especially `app_files.js` with 23 sites) to guarantee HTML-entity escaping or migrate to `textContent`/DOM node builders. |
| T4-F08 | **P2** | Repo Hygiene | `src/` (426 wave tokens), `shell/public/js/w42_*.js`, `w45_continuity_hud.js` | Progressively strip internal wave/number jargon (`W##`, `RFC-W##`, `N###`) from CLI output, filenames, and comments per the KiraOS code quality charter. |
