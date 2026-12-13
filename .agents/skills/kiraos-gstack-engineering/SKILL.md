---
name: kiraos-gstack-engineering
description: Disciplined, evidence-driven lifelong engineering workflow for KiraOS (office-hours pushback, disjoint parallel planning, adversarial code review, careful guardrails, visual and functional QA, documentation hygiene, benchmarking, and evidence-backed shipping).
---

# KiraOS gstack Engineering Skill

An evidence-driven lifelong engineering workflow for **KiraOS** that replaces blind module accumulation with sharp product pushback, real open-source integration, adversarial bug review, visual QA, thorough documentation, and measurable shipping.

## Core Workflow

### 1. Office Hours (Pushback Before Coding)
Before writing C11 or shell code, challenge every proposal:
- Does a battle-tested open-source component already solve this better? If yes, integrate cleanly instead of writing a fragile toy clone.
- Does this change improve an actual user-facing path (booting UEFI ISO, running real macOS/iOS/Windows/Android/Linux/PWA apps, crisp desktop UI, live CLI/IPC, or real security enforcement)?
- Reject isolated stubs with zero wiring into `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, or `kira-ctl`.

### 2. Autoplan & Disjoint Parallel Execution
- Decompose every milestone into strictly disjoint file sets with zero overlapping edits.
- Never allow two parallel agents to edit `Makefile`, shared headers, or `scripts/kira-security-gate.sh` simultaneously.
- Integrate shared build files (`Makefile`, compositor wiring, QA harness) in a single coordinator pass after parallel tasks finish.

### 3. Careful Guardrails
- Never run destructive commands (`rm -rf` on project roots, force-push, dropping user data) without explicit approval.
- Never delete AI onboarding guides (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.agents/skills/*`) or developer documentation (`README.md`, `docs/*`).
- Never dump raw credentials or tokens into logs or committed files.
- Always wrap daemon or compositor invocations with `timeout` so background sockets never hang CI.
- Maintain strict compiler hygiene: `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wall -Wextra -Werror` with 0 warnings across GCC 12–15.

### 4. Adversarial Review (Bug Hunt Before Ship)
Inspect diffs and binaries like a skeptical senior systems reviewer:
- Hunt real memory & security bugs: unchecked `malloc`, uninitialized stack buffers (`-Werror=maybe-uninitialized`), off-by-one NUL terminators, undersized `realpath()` buffers, integer overflows, unclosed FDs, `env_count` truncation bypasses, XML entity/CDATA smuggling, stale `vboot`/`dm-verity` flags, or compositor work-area overlap.
- Hunt dead wiring: confirm new features are reachable from live binaries or CLI commands (`--w42-status`, `--selftest`), not just unit tests.
- Run `make clean && make -j$(nproc) all && make size`, `bash scripts/kira-security-gate.sh`, `timeout 220 make qa`, and `make bench`.

### 5. Visual QA, Documentation & Evidence-Backed Shipping
- Never claim a UI or compositor change works without rendering and visually inspecting the output PNG.
- Update `README.md`, `docs/architecture/ARCHITECTURE.md`, `docs/DEVELOPER_GUIDE.md`, `AGENTS.md`, and `GEMINI.md` whenever architecture, CLI flags, or verification totals change.
- Record real build sizes, test counts, and live CI/ISO run URLs verbatim before shipping.
