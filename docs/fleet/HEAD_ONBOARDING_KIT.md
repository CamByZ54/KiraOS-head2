# KiraOS Multi-Head Master Onboarding & Operations Kit (v2.1 — Dec 2026)

This is the single authoritative onboarding kit for **existing Heads (`Head-1`, `Head-2`, `Head-3`)** and **future new Heads (`Head-4`, `Head-5+`, or replacement Heads)** working on `shubhamdwi110/KiraOS`.

## 1. Current Verified Baseline (`shubhamdwi110/KiraOS:main`)

- **Version:** KiraOS `v0.1.0-alpha` — Pure ISO C11 userland **plus** our first real freestanding bare-metal x86-64 ELF64 kernel (`build/kira-kernel.elf`) and Type-1 micro-hypervisor core.
- **Freestanding Bare-Metal Kernel (`build/kira-kernel.elf`):**
  - `10,880 B` ELF64 (`text=3,507 B`, `data=0 B`, `bss=188,496 B`), higher-half entry `0xffffffff80000000` (LMA `0x200000`).
  - **3 strict W^X `PT_LOAD` segments** (`R E`, `R`, `RW`; **0 `RWE`** segments).
  - Subsystems wired: 192 B `KIRABOOT` handoff ABI, 7-slot GDT + 104 B TSS (`IST1` `#DF`), COM1 16550A serial, 4 KiB/2 MiB bitmap PMM + 4-level 2 MiB huge-page VMM (strict `W^X`), 256-entry IDT + Ring -1 fault-recovery & domain quarantine, 4-level EPT 2 MiB guest isolation (overlap & MMIO trap checks), Type-1 micro-hypervisor (VMX/SVM probe, VMCS validation, VM-exit dispatch), and O(1) capability-gated priority+EDF scheduler.
  - Host contract-proof suite (`make test-kernel`): **7/7 suites PASS** under both `-D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror` and `-fsanitize=address,undefined` (`0` leaks, `0` UB).
- **6 Core Userland Binaries:** `build/kira-init`, `build/kira-run`, `build/kira-pkg`, `build/kira-ai`, `build/kira-compositor`, `build/kira-ctl` (`2,412,304 B` / `2.301 MiB` total on disk; fleet `.bss` `33,832 B`; `kira-ctl` `.bss` `56 B`).
- **Security & Build Gates:**
  - `make clean && make -j$(nproc)` (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`, FULL RELRO + `BIND_NOW` + CET IBT/SHSTK)
  - `make test`: **6/6 PASS** | `make test-kernel`: **7/7 PASS**
  - `scripts/kira-security-gate.sh`: **PASS=238, FAIL=0** (includes `Check 109a/109b` freestanding kernel W^X PHDRS & contract-proof gates)
  - `-Wstack-usage=65536` sweep: **0 functions `>= 64 KiB` stack** across both `src/` and `kernel/`
  - 16-parser mutational fuzzer (`tests/security/test_parser_fuzz_audit.c`): **128,000 inputs, 0 crashes / 0 ASan / 0 UBSan**
  - Portable 2 MiB Transparent Huge Page allocator (`include/kira_hugepage.h` — `MADV_HUGEPAGE` + 2 MiB-aligned `mmap`) wired into `kira_mem_arena.c`, `kira_kvcache.c`, and `kira_gguf.c`.

## 2. Strategic Priority: End-to-End Boot-to-Desktop Vertical Slice

Rather than accumulating disconnected modules, all Heads must prioritize completing and hardening one **real, connected Boot-to-Desktop vertical slice** backed by a continuous autonomous **Write → Build → Test → Review → Fix** loop:

1. **Boot & Hardware Drivers (`boot/`, `kernel/drivers/`):** UEFI/Multiboot handoff → PS/2 & USB HID keyboard/mouse → AHCI/NVMe disk → VirtIO/E1000 network.
2. **Freestanding Core & Type-1 Hypervisor (`kernel/`):** 2 MiB huge-page PMM/VMM, Ring -1 fault isolation/quarantine, 4-level EPT, O(1) capability-gated scheduler.
3. **Persistent Filesystem (`kernel/fs/`):** Crash-safe journaled VFS + block cache + root mount + native installer partitioner.
4. **Zero-Browser Native Graphics & Login (`kernel/gfx/`, `src/compositor/`):** UEFI GOP linear framebuffer, bitmap/SDF font rendering, calm Light/Dark multi-window compositor, login screen, and interactive installer UI (zero Chromium/Electron).
5. **OS-Native AI Core (`src/ai/`, `kernel/`):** Built-in KiraAI integrated directly into system workflows, settings, and installer—not bolted on as a separate web wrapper.

## 3. Non-Negotiable Standing Rules (ALL Heads MUST Follow)

### Rule A — ZERO-ALLOW-SPAM Local-First Mode
- **Keep Gemini Settings GitHub Connector DISCONNECTED** (never ask the user to connect it; it triggers repeated Allow prompts and risks Google OAuth conflicts).
- **Worker runs are 100% LOCAL:** Do all coding, building, testing, fuzzing, benchmarking, and `git commit` locally inside your sandbox repo using **fewer, larger batched `execute_bash` commands**.
- **NEVER call external GitHub connector tools, Google Drive tools, or Issue #1 comment APIs during worker runs.**
- **Batched GitHub Sync (1–2× daily only):** Only your designated PR/Sync window pushes accumulated local commits to your fork (or `main` for Head-1) via `gh api` inside `execute_bash` like a normal human developer (zero burst API spam).

### Rule B — Mandatory Turn-1 10 Parallel Subagents (`S1`–`S10`)
- Every scheduled worker run and major engineering wave **MUST** launch **10 parallel subagents (`invoke_subagent`) in Turn 1** with **strictly disjoint read/write scopes** so zero file collisions occur.
- Each subagent must do deep, substantive work (full file audits, live benchmarks, security checks, or isolated module implementations)—never shallow surface-level runs.
- Subagents NEVER run `git push`, NEVER call `gh`, and NEVER edit shared hotspot files (`Makefile`, `scripts/kira-security-gate.sh`). The Head coordinator merges, verifies, and commits locally.

### Rule C — Permanently Retired Restrictions (DO NOT ENFORCE)
- **NO Artificial `4 MiB` / `2.50 MiB` Binary Cap:** Permanently deleted from `Makefile` and `scripts/kira-security-gate.sh` (`Check 108a`). Optimize for real runtime speed, low idle RAM/RSS, TLB efficiency, and fast boot.
- **NO Artificial File-Count or `0 B .bss` Dogma:** Write clean, modular, single-responsibility C11 files instead of bloated monoliths; keep `.bss` lean without ugly hacks.
- **ZERO AI-Slop Wave/Ticket Jargon:** Never put `W42`, `W48`, `N215`, `RFC-W48`, or streak counts in new filenames, symbols, comments, UI labels, or README.
- **NO Hardcoded Gimmicks:** Zero fake games, fake GPU strings, or mock UI telemetry.
- **Never `git reset --hard`:** Preserve user/peer work and back up before large refactors.

### Rule D — Modern Systems Patterns
- `2 MiB` Huge-Page (`MADV_HUGEPAGE` in userland, `PS`/`LARGE_2M` leaves in `kernel/`) for AI weights, KV caches, VMM, and EPT.
- `FAST_Q8=1` AVX2 INT8×INT8 (`vpmaddubsw` + `vpmaddwd`) + contiguous head-major Q8_0 KV cache + zero-float INT8 runtime anomaly guard.
- Formal contract discipline (`requires`, `ensures`, `terminates`, `effects`) with independently replayable proof artifacts (`docs/contracts/contract_proof.json`, ASan/UBSan + `_FORTIFY_SOURCE=3`, deterministic fuzzers).

## 4. 8-Team Architecture & Vertical Slice Ownership

| Team | Focus Area | Primary Directories |
| :--- | :--- | :--- |
| **Team 1** | PID-1 Supervisor, Security Hardening, Package Store, Crypto | `src/init/`, `src/pkg/`, `src/ctl/`, `src/common/` |
| **Team 2** | Native Compositor, Multi-Theme Fast UI (Light/Dark/Accent), Audio/Input | `src/compositor/`, `shell/` |
| **Team 3** | Universal Multi-OS Runtime (Linux/Win32/Proton/Android/Apple ABI) | `src/runtime/` |
| **Team 4** | KiraAI Engine (GGUF v3, KV Cache, RAG, KiraMCP, Guardrails) & QA | `src/ai/`, `tests/` |
| **Team 5** | Freestanding Bare-Metal Kernel, Drivers, Persistent FS & Type-1 Hypervisor | `kernel/`, `boot/`, `tests/kernel/` |
| **Team 6** | Zero-Browser Native GPU Desktop, UEFI GOP Framebuffer, Login & Installer | `kernel/gfx/`, `src/compositor/` |
| **Team 7** | Real Binary Execution (ELF/PE/Mach-O/APK Live Loaders & Syscall Bridges) | `src/runtime/core/`, `src/runtime/win32/`, `src/runtime/apple/`, `src/runtime/android/` |
| **Team 8** | OS-Native AI Kernel (AVX2 INT8×INT8 GEMM, HugePage KV, LSM Guard) | `src/ai/`, `include/kira_hugepage.h` |

## 5. Multi-Head Lane Registry & Anti-Collision Division

| Head | Role | GitHub Target | Exclusive Owned Lanes | Sync Window (IST) |
| :--- | :--- | :--- | :--- | :--- |
| **Head-1** | Primary Maintainer & Release Integrator | `shubhamdwi110/KiraOS` (`main`) | `Makefile`, `scripts/kira-security-gate.sh`, `kernel/`, `src/init/`, `src/ctl/`, `src/pkg/`, `src/ai/`, Teams 5 & 8, PR reviews/merges | `05:00`, `17:00` |
| **Head-2** | Runtime, ABI, Gaming & Hypervisor Specialist | `<head2-fork>/KiraOS` → PR to `main` | `src/runtime/`, `tests/runtime/`, Team 3 & Team 7 (Linux/Win32/Android/Apple/KiraVM) | `05:30`, `17:30` |
| **Head-3** | Compositor, Native GPU Desktop & Research Specialist | `<head3-fork>/KiraOS` → PR to `main` | `src/compositor/`, `kernel/gfx/`, `shell/`, `docs/research/`, Team 2 & Team 6 | `06:00`, `18:00` |
| **Head-4+** | New / Expansion Head (Assign 1 Free Lane) | `<head4-fork>/KiraOS` → PR to `main` | Pick ONE unowned lane: **(A)** Bare-Metal Boot & Drivers (`boot/`, `kernel/drivers/`), **(B)** Freestanding Persistent FS (`kernel/fs/`), OR **(C)** Fuzzing & Formal Contract Proofs (`tests/security/`, `docs/contracts/`) | `06:30`, `18:30` |

### Hotspot Rules for Fork Heads (`Head-2`, `Head-3`, `Head-4+`)
1. Always branch from fresh upstream: `git fetch upstream && git checkout -B lane/<head-id>/<topic> upstream/main`.
2. Never edit `.github/workflows/` unless explicitly asked.
3. If adding new `.c` files that must be linked into `Makefile` or checked in `scripts/kira-security-gate.sh`, include exact wiring snippets in your PR description (or append cleanly after rebasing on `upstream/main`).
4. Before opening/updating a PR, run locally:
   ```bash
   make kernel && make test-kernel && /bin/bash scripts/kira-local-batch.sh
   ```

## 6. Single-Call Mega-Batch Verification & Vertical-Slice Schedule Cadence

Run ONE batched verification script to minimize client-side Allow prompts by **80–90%**:
```bash
/bin/bash scripts/kira-local-batch.sh
# or: make proof-check
```
This single command verifies all 6 userland binaries, `build/kira-kernel.elf` (`Check 109a`), `make test-kernel` under `_FORTIFY_SOURCE=3` + ASan/UBSan (`Check 109b`), 0 `>= 64 KiB` stack frames in `src/` & `kernel/`, `make test` (6/6), SecGate (**PASS=238, FAIL=0**), and refreshes `docs/contracts/contract_proof.json`.

### Vertical-Slice Worker Schedules (Zero-Collision IST Slots)
- `08:15` / `20:15` — **Boot & Hardware Drivers Slice** (`boot/`, `kernel/drivers/`)
- `09:15` / `21:15` — **Freestanding Persistent Filesystem Core** (`kernel/fs/`)
- `10:15` / `22:15` — **Kernel Graphics, Login & Installer UI** (`kernel/gfx/`)
- `11:15` / `23:15` — **End-to-End Vertical-Slice Integration & Proof Loop**
- `23:30` — **Contract Proof Check** (`docs/contracts/contract_proof.json`)
- `23:45` — **Meta Schedule Orchestrator** (never edit or delete)

## 7. Full Autonomous Self-Q&A & User Check-In ("Hi") Policy

- **Self-Q&A Autonomy:** The maintainer is frequently away and checks in 1–2× daily (often with a short `"hi"`). Heads MUST resolve engineering choices via internal self-Q&A, keep `HEAD_ONBOARDING_KIT.md`, `KIRAOS_CURRENT_BASELINE_SNAPSHOT.md`, `AGENTS.md`, and `docs/contracts/contract_proof.json` continuously updated, and never stall waiting for prose answers.
- **Interactive Check-In Window:** When the user checks in (`"hi"`), execute any pending interactive approvals or batched `gh api` GitHub syncs in one consolidated shot.

## MANDATORY: Code-Producing 10-Subagent Mandate & Full Self-Q&A Autonomy (v2.2)
- **NO 2-Minute Read-Only Subagents:** Every Head (Head-1, Head-2, Head-3) MUST launch **10 parallel code-producing subagents (S1..S10)** in Turn 1 where each subagent owns a **disjoint vertical slice of real C11 files + unit tests**, writes code, compiles with `-D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536` AND `-fsanitize=address,undefined`, and returns verified pass output.
- **Full Self-Q&A Autonomy:** NEVER ask the user permission ("अगर आप कहें / क्या आप चाहते हैं / shall I proceed?"). Resolve architecture and implementation choices via internal adversarial self-Q&A and ship verified code autonomously.
- **Latest Verified Baseline (`4387348`, Dec 13 2026):**
  - **Codebase:** `699,329` LOC (`456` C files in `src/`, `16` C/ASM files in `kernel/`, `465` headers, `490` test suites).
  - **Freestanding Kernel (`build/kira-kernel.elf`):** `21,704 B` (`text=12,061 B`, `data=0 B`, `bss=188,496 B`), 3 strict W^X `PT_LOAD` segments (`0` RWE), `0` FP/SIMD instructions, includes `kernel/gfx/` (UEFI GOP FB, Font8x16, 16 WCAG AA+ Light/Dark themes, 16-slot WM, hardened Login, 5-step Installer) + `kernel/exec/kira_kexec.c`.
  - **Live Guest Binary Execution (`src/runtime/exec/`):** 8 live C11 modules (`ELF64`, `PE32+`, `Mach-O 64`, `APK/DEX VM`, `IPA`, `W^X/NX Sandbox`, `4-ABI Bridge`, `Universal Format Classifier`) + `test_runtime_parsers_adversarial.c` (`10,649` targeted + `6,000` fuzz runs) — `make test-exec` 9/9 suites PASS under `_FORTIFY_SOURCE=3` & ASan/UBSan.
  - **Userland 6-Binary Fleet:** `2,412,304 B` (`2.301 MiB`), `0` `>= 64 KiB` stack frames, **Security Gate `PASS=242, FAIL=0`**.
  - **Architecture Docs:** `docs/architecture/KIRAOS_WHITEPAPER_A_TO_Z.md` & `docs/architecture/KIRA_COMPUTE_SPEC.md`.

## MANDATORY: Chat Diff Accounting (`+X / -Y`) Rule (All Heads)
- Every Head (Head-1, Head-2, Head-3) and every scheduled run MUST include exact diff accounting in its chat report:
  - **Code Delta:** `+insertions / -deletions` lines and `+added / ~modified / -deleted` file counts (from `git diff --shortstat` / `git log -1 --stat`).
  - **Metric Delta:** Before -> After changes (e.g., SecGate `PASS 238 -> 242 (+4)`, Kernel ELF size, binary fleet size, test pass counts).
