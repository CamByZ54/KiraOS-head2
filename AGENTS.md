# KiraOS Engineering & Multi-Head Contributor Guide (v0.1.0-alpha)

This repository is developed collaboratively by human maintainers and autonomous engineering heads. Every contributor (human or AI) MUST follow these standards.

## 1. Product Architecture: One Unified Adaptive OS

Do **NOT** split KiraOS into two competing projects. Build **one unified KiraOS** with two adaptive hardware tiers:

1. **Tier 1 — Lightweight Native Mode (Default, Always Supported):**
   - Must run smoothly on older everyday PCs: **Intel Pentium G3240 / 2013 Celeron-class dual-core CPUs, 8 GB RAM, integrated Intel HD Graphics (~113 MB VRAM), HDD & SSD**, as well as modern 64-bit hardware.
   - Keep idle RAM/CPU usage low and avoid GPU-heavy effects that lag on integrated graphics (provide clean CSS fallbacks / reduced-transparency mode).
   - Support 64-bit x86_64 core with 32-bit application compatibility (`multilib` / `WoW64`) so legacy apps and lightweight/indie/esports games run cleanly.
2. **Tier 2 — Built-in KiraVM Hypervisor Module (Optional, Auto-Detected):**
   - Only activates when the host hardware exposes Intel VT-x/AMD-V + sufficient RAM/GPU (and VFIO/IOMMU where available).
   - Lets users attach and boot Windows, Linux, or Android ISOs/disks directly from KiraOS without bloating or slowing down Tier 1 machines.

   - **Unified Game Runtime (Legal BYOG):** See `docs/GAME_RUNTIME_ARCHITECTURE.md`. Support 1-click Retro (`libretro`), Linux, Windows (`.exe`/`.msi`), and Android (`.apk`) runtimes on Tier 1 hardware, and optional open-source Switch/PS2/PS3/WiiU translation plugins on Tier 2 Vulkan hardware. Never bundle proprietary keys (`prod.keys`), firmware, or copyrighted ROMs.

## 2. Retired Rules (DO NOT ENFORCE ANYMORE)

- **RETIRED:** The old `4.000 MiB` 6-binary ELF cap is **permanently dropped**. Optimize for real speed, low idle RAM, fast boot, and clean architecture—not arbitrary tiny-binary limits.
- **RETIRED:** The old `0 new .c files` and `0 B .bss` restrictions are **permanently dropped**. Create clean, modular, single-responsibility source files instead of stuffing unrelated features into giant monoliths.
- **RETIRED:** Blind "zero diagnostics" dogma is replaced by **Privacy-First Diagnostics**: zero silent background tracking/profiling, 100% local crash/diagnostic logs by default, and explicit user opt-in before sending any anonymized crash report.

## 3. Zero AI-Slop Code & Documentation Standard

Any experienced C or UI engineer opening this repo must see clean, idiomatic open-source code:

- **No Wave/Ticket Jargon:** Never put wave numbers, internal IDs, or AI streak counts (`internal-sprint-tag`, `internal-sprint-tag`, `internal-sprint-tag`, `internal-sprint-tag`, `M9`, `internal-sprint-tag`, `350/350`, `Check 232/232`) in new filenames, function names, code comments, UI badges, or `README.md`.
- **Clean Refactoring:** Actively break up oversized monolithic files (`dock_topbar.js`, `desktop.css`, `app_settings.js`, etc.) into small, readable, well-scoped modules.
- **No Hardcoded Gimmicks:** Never hardcode fake games (`Cyberpunk`, `GTA`, `Elden Ring`), fake GPU strings (`AMD_RADV`), or simulated mock widgets.
- **Honest Docs:** Keep `README.md` and `docs/` factual, concise, and grounded in what actually builds and runs today.
- **Preserve Guides:** Never delete `AGENTS.md`, `GEMINI.md`, or `SKILL.md` files during cleanups.

## 4. UI / UX Standard (`shell/` & `compositor/`)

- **Multi-Theme First:** Full support for **Light Mode**, **Dark Mode**, **Auto (System/Day-Night)**, and multiple clean color accents (Ocean Blue, Emerald, Coral, Violet, Amber, Monochrome). Never ship a dark-only UI.
- **Fast & Bloat-Free:** Prioritize snappy responsiveness, clean typography, generous spacing, and zero clutter so the desktop feels effortless on both integrated Intel HD Graphics and 4K displays.

## 5. Multi-Head Coordination & Build Gates

- Coordinate lanes and check in on GitHub Issue #1 (`[Fleet HQ] KiraOS Multi-Head Live Coordination`) before starting work so Heads never collide on the same files.
- Always verify locally before opening a PR:
  - `make clean && make all` (GCC `-std=c11 -O2 -Wall -Wextra -Werror`, zero warnings)
  - `make qa` (100% pass)
  - `bash scripts/kira-security-gate.sh` (0 failures)
  - `node --check` on all modified `.js`/`.mjs` files
- Never touch `.github/workflows/` in fork PRs unless explicitly requested by the maintainer.

## 6. Autonomous Multi-Head Execution Standard (ZERO-ALLOW-SPAM & 10 Subagents)

See **`docs/fleet/HEAD_ONBOARDING_KIT.md`** for the complete onboarding kit, lane matrix, and future Head bootstrap checklist.

- **ZERO-ALLOW-SPAM Local-First Mode:** Worker schedules run 100% locally using batched `execute_bash` commands and local `git commit` only. Never call external GitHub connector tools, Google Drive, or Issue #1 comments during worker runs; keep the Gemini Settings GitHub connector disconnected. Batch-sync to GitHub via `gh api` only 1–2× daily during your designated PR/Sync window.
- **Mandatory Turn-1 10 Parallel Subagents:** Every worker schedule and major engineering run must launch 10 parallel subagents in Turn 1 with disjoint file scopes for deep, full-context work.
- **Modern Systems Discipline (`llm.asm` + `truss`):** Prefer 2 MiB Transparent Huge Pages (`include/kira_hugepage.h`), AVX2 INT8×INT8 vectorization + head-major KV cache, 0 functions `>= 64 KiB` stack in `src/`, and formal contract + replayable proof/fuzzer evidence (`tests/security/test_parser_fuzz_audit.c`).
- **Single-Call Verification & Contract Proof:** Run `/bin/bash scripts/kira-local-batch.sh` (or `make proof-check`) to verify build, 0 `>=64 KiB` `src/` stack frames, `make test`, SecGate (`PASS=236 FAIL=0`), and refresh `docs/contracts/contract_proof.json` in one command.
- **Full Self-Q&A Autonomy:** Resolve engineering trade-offs internally without blocking on user replies; use user check-ins (`"hi"`) to consolidate any interactive approvals or batched GitHub syncs.

## Freestanding Kernel & Boot-to-Desktop Vertical Slice (v2.1)
- Freestanding bare-metal ELF64 kernel (`build/kira-kernel.elf`, 3 strict W^X `PT_LOAD` segments, 0 `RWE`, `make kernel && make test-kernel`) is now active alongside the 6 userland C11 binaries (`PASS=238, FAIL=0`).
- Priority focus across all Heads: complete the end-to-end **Boot-to-Desktop Vertical Slice** (UEFI/Multiboot Boot → Freestanding Kernel & Type-1 Hypervisor → PS/2/USB/NVMe/Network Drivers → Persistent Journaled VFS → UEFI GOP Native Framebuffer Windows/Login/Installer → Built-in KiraAI) via continuous Write → Build → Test → Review loops.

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
