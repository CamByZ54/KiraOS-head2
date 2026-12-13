# KiraOS Multi-Head Master Onboarding & Operations Kit (v2.0 — Dec 2026)

This is the single authoritative onboarding kit for **existing Heads (`Head-1`, `Head-2`, `Head-3`)** and **future new Heads (`Head-4`, `Head-5+`, or replacement Heads)** working on `shubhamdwi110/KiraOS`.

---

## 1. Current Verified Baseline (`shubhamdwi110/KiraOS:main`)

- **Version:** KiraOS `v0.1.0-alpha` (Pure ISO C11 userland + Hardened Linux kernel, transitioning toward independent bare-metal kernel/hypervisor + zero-browser native GPU shell).
- **6 Core Binaries:** `build/kira-init`, `build/kira-run`, `build/kira-pkg`, `build/kira-ai`, `build/kira-compositor`, `build/kira-ctl` (2.301 MiB total on disk; fleet `.bss` 33,832 B; `kira-ctl` `.bss` 56 B).
- **Security & Build Gates:**
  - `make clean && make -j$(nproc)` (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`, FULL RELRO + `BIND_NOW` + CET IBT/SHSTK)
  - `make test`: **6/6 PASS**
  - `scripts/kira-security-gate.sh`: **PASS=236, FAIL=0**
  - `src/` `-Wstack-usage=65536` sweep: **0 functions `>= 64 KiB` stack** across the entire OS `src/` tree
  - 16-parser mutational fuzzer (`tests/security/test_parser_fuzz_audit.c`): **128,000 inputs, 0 crashes / 0 ASan / 0 UBSan**
  - Portable 2 MiB Transparent Huge Page allocator (`include/kira_hugepage.h` — `MADV_HUGEPAGE` + 2 MiB-aligned `mmap` with safe fallback) wired into `kira_mem_arena.c`, `kira_kvcache.c`, and `kira_gguf.c`.

---

## 2. Non-Negotiable Standing Rules (ALL Heads MUST Follow)

### Rule A — ZERO-ALLOW-SPAM Local-First Mode
- **Keep Gemini Settings GitHub Connector DISCONNECTED** (never ask the user to connect it; it triggers repeated Allow prompts and risks Google OAuth conflicts).
- **Worker runs are 100% LOCAL:** Do all coding, building, testing, fuzzing, benchmarking, and `git commit` locally inside your sandbox repo using **fewer, larger batched `execute_bash` commands**.
- **NEVER call external GitHub connector tools, Google Drive tools, or Issue #1 comment APIs during worker runs.**
- **Batched GitHub Sync (1–2× daily only):** Only your designated PR/Sync window pushes accumulated local commits to your fork (or `main` for Head-1) via `gh api` inside `execute_bash` like a normal human developer (zero burst API spam).

### Rule B — Mandatory Turn-1 10 Parallel Subagents (`S1`–`S10`)
- Every scheduled worker run and major engineering wave **MUST** launch **10 parallel subagents (`invoke_subagent`) in Turn 1** with **strictly disjoint read/write scopes** so zero file collisions occur.
- Each subagent must do deep, substantive work (full file audits, live benchmarks, security checks, or isolated module implementations)—never 2-minute surface-level runs.
- Subagents NEVER run `git push`, NEVER call `gh`, and NEVER edit shared hotspot files (`Makefile`, `scripts/kira-security-gate.sh`). The Head coordinator merges, verifies, and commits locally.

### Rule C — Permanently Retired Restrictions (DO NOT ENFORCE)
- **NO Artificial `4 MiB` / `2.50 MiB` Binary Cap:** Permanently deleted from `Makefile` and `scripts/kira-security-gate.sh` (`Check 108a`). Never re-introduce or print `/ 4.000 MiB cap`. Optimize for real runtime speed, low idle RAM/RSS, TLB efficiency, and fast boot.
- **NO Artificial File-Count or `0 B .bss` Dogma:** Write clean, modular, single-responsibility C11 files instead of bloated monoliths; keep `.bss` lean without ugly hacks.
- **ZERO AI-Slop Wave/Ticket Jargon:** Never put `W42`, `W48`, `N215`, `RFC-W48`, or streak counts in new filenames, symbols, comments, UI labels, or README.
- **NO Hardcoded Gimmicks:** Zero fake games (`Cyberpunk`, `GTA`), fake GPU strings, or mock UI telemetry.
- **Never `git reset --hard`:** Preserve user/peer work and back up before large refactors.

### Rule D — Modern Systems Patterns (`llm.asm` + `truss`)
- **From `alesha-pro/llm.asm`:**
  - `2 MiB` Huge-Page (`MADV_HUGEPAGE`) mapping for AI weights, KV caches, and large arenas (`include/kira_hugepage.h`).
  - `FAST_Q8=1` AVX2 INT8×INT8 (`vpmaddubsw` + `vpmaddwd`) + 4-row register tiling (`MR=4`) + contiguous head-major Q8_0 KV cache (eliminating FP32 token-major L1D 4 KiB aliasing).
  - Zero-float INT8 tiny RNN / LSM runtime syscall anomaly guard (`< 10 µs` latency) for `kira-init` / `kira-run`.
  - Bare-metal UEFI/Ring-0 fast cold boot discipline (`< 100 ms` target for minimal boot path).
- **From `finiteloop/truss`:**
  - Formal `contract` mindset (`requires`, `ensures`, `terminates`, `effects`) on every security-critical C11 parser and sandbox boundary.
  - Independently replayable proof/evidence artifacts (deterministic fuzz corpora, ASan/UBSan + `_FORTIFY_SOURCE=3` verification harnesses, reproducible SecGate checks).

---

## 3. 8-Team Architecture (Breaking Out of the Linux-Skin Phase)

| Team | Focus Area | Primary Directories |
| :--- | :--- | :--- |
| **Team 1** | PID-1 Supervisor, Security Hardening, Package Store, Crypto | `src/init/`, `src/pkg/`, `src/ctl/`, `src/common/` |
| **Team 2** | Native Compositor, Multi-Theme Fast UI (Light/Dark/Accent), Audio/Input | `src/compositor/`, `shell/` |
| **Team 3** | Universal Multi-OS Runtime (Linux/Win32/Proton/Android/Apple ABI) | `src/runtime/` |
| **Team 4** | KiraAI Engine (GGUF v3, KV Cache, RAG, KiraMCP, Guardrails) & QA | `src/ai/`, `tests/` |
| **Team 5** | Bare-Metal UEFI Kernel / Type-1 KiraVM Hypervisor (Real OS Core) | `src/kernel/`, `src/runtime/vm/` |
| **Team 6** | Zero-Browser Native GPU Desktop (Vulkan/DRM-KMS/SDF, No Electron/WebView) | `src/compositor/` |
| **Team 7** | Real Binary Execution (ELF/PE/Mach-O/APK Live Loaders & Syscall Bridges) | `src/runtime/core/`, `src/runtime/win32/`, `src/runtime/apple/`, `src/runtime/android/` |
| **Team 8** | OS-Native AI Kernel (AVX2 INT8×INT8 GEMM, HugePage KV, LSM Guard) | `src/ai/`, `include/kira_hugepage.h` |

---

## 4. Multi-Head Lane Registry & Anti-Collision Division

| Head | Role | GitHub Target | Exclusive Owned Lanes | Sync Window (IST) |
| :--- | :--- | :--- | :--- | :--- |
| **Head-1** | Primary Maintainer & Release Integrator | `shubhamdwi110/KiraOS` (`main`) | `Makefile`, `scripts/kira-security-gate.sh`, `src/init/`, `src/ctl/`, `src/pkg/`, `src/ai/`, Teams 5 & 8, PR reviews/merges | `05:00`, `17:00` |
| **Head-2** | Runtime, ABI, Gaming & Hypervisor Specialist | `<head2-fork>/KiraOS` → PR to `main` | `src/runtime/`, `tests/runtime/`, Team 3 & Team 7 (Linux/Win32/Android/Apple/KiraVM) | `05:30`, `17:30` |
| **Head-3** | Compositor, Native GPU Desktop & Research Specialist | `<head3-fork>/KiraOS` → PR to `main` | `src/compositor/`, `shell/`, `docs/research/`, Team 2 & Team 6 | `06:00`, `18:00` |
| **Head-4+** | New / Expansion Head (Assign 1 Free Lane) | `<head4-fork>/KiraOS` → PR to `main` | Pick ONE unowned lane: **(A)** Bare-Metal UEFI/KiraVM Kernel (`src/kernel/`), **(B)** AVX2/SIMD AI Kernels (`src/ai/kira_gemm.c`, `kira_quant_*.c`, `kira_rope.c`), OR **(C)** Fuzzing & Formal Contract Proofs (`tests/security/`, `docs/contracts/`) | `06:30`, `18:30` |

### Hotspot Rules for Fork Heads (`Head-2`, `Head-3`, `Head-4+`)
1. Always branch from fresh upstream: `git fetch upstream && git checkout -B lane/<head-id>/<topic> upstream/main`.
2. Never edit `.github/workflows/` unless explicitly asked.
3. If adding new `.c` files that must be linked into `Makefile` or checked in `scripts/kira-security-gate.sh`, include exact wiring snippets in your PR description (or append cleanly after rebasing on `upstream/main`).
4. Before opening/updating a PR, run locally:
   ```bash
   make clean && make -j$(nproc) && make test && /bin/bash scripts/kira-security-gate.sh
   ```

---

## 5. New Head First-Run Bootstrap Checklist

When onboarding a brand-new Head (`Head-4` or replacement):
1. Verify `gh auth status` in sandbox (use fork account; keep Gemini UI GitHub connector disconnected).
2. Clone fork & add upstream:
   ```bash
   gh repo fork shubhamdwi110/KiraOS --clone=true
   cd KiraOS
   git remote add upstream https://github.com/shubhamdwi110/KiraOS.git
   git fetch upstream && git checkout -B main upstream/main
   ```
3. Read `AGENTS.md` and `docs/fleet/HEAD_ONBOARDING_KIT.md` completely.
4. Run baseline check: `make clean && make -j$(nproc) && make test && /bin/bash scripts/kira-security-gate.sh`.
5. Set up **zero-collision local-first schedules** in your assigned lane (all with Turn-1 10 parallel subagents + ZERO-ALLOW-SPAM + 1–2× daily batched `gh api` PR sync).

---

## 6. Single-Call Mega-Batch Verification & Contract Proof Check (`23:30 IST`)

To minimize client-side Allow prompts by **80–90%**, run ONE batched verification script instead of separate build/test/SecGate commands:
```bash
/bin/bash scripts/kira-local-batch.sh
# or: make proof-check
```
This single command executes:
1. `make clean && make -j$(nproc)` (all 6 pure-C11 binaries, `_FORTIFY_SOURCE=3`, `-Wvla`, `-Werror`)
2. `make size` + `size -B` (`.bss` tracking, zero artificial 4 MiB cap)
3. Repo-wide `src/` `-Wstack-usage=65536` sweep (**0 functions `>= 64 KiB` stack**)
4. `make test` (6/6 PASS) + `/bin/bash scripts/kira-security-gate.sh` (**PASS=236, FAIL=0**)
5. Generates independently replayable **`docs/contracts/contract_proof.json`** evidence (inspired by `finiteloop/truss` formal contracts: `requires`, `ensures`, `terminates`, `effects`).

- **Dedicated Schedule:** `KiraOS कॉन्ट्रैक्ट प्रूफ़ चेक` runs daily around **23:30 IST** (10 parallel subagents, 100% local, zero collision before the `23:45 IST` Meta Orchestrator).

---

## 7. Full Autonomous Self-Q&A & User Check-In ("Hi") Policy

- **Self-Q&A Autonomy:** The maintainer is frequently away and checks in 1–2× daily (often with a short `"hi"`). Heads MUST resolve engineering choices via internal self-Q&A, keep `HEAD_ONBOARDING_KIT.md`, `AGENTS.md`, and `docs/contracts/contract_proof.json` continuously updated, and never stall waiting for prose answers.
- **Interactive Check-In Window:** When the user checks in (`"hi"`), execute any pending interactive approvals or batched `gh api` GitHub syncs in one consolidated shot.
