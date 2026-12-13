# KiraOS Current Baseline Snapshot (v2.2 — 2026-12-13)
- **Verified Commit:** `4387348` (local `main`, ready for next batched GitHub sync)
- **Codebase Scale:** `699,329` LOC (`456` `src/*.c`, `16` `kernel/*.{c,S}`, `465` headers, `490` test files)
- **Freestanding Kernel (`build/kira-kernel.elf`):** `21,704 B` (`text=12,061 B`, `data=0 B`, `bss=188,496 B`), 3 strict W^X `PT_LOAD` (`R E`, `R`, `RW`; `0` RWE), higher-half `0xffffffff80000000`, `0` FP/SIMD instructions.
  - Includes: Bootinfo, GDT/TSS/COM1, 2 MiB PMM/VMM W^X, IDT Ring -1, 4-level EPT, Type-1 Micro-Hypervisor, O(1) Scheduler, `kernel/gfx/` (UEFI GOP FB, Font8x16, 16 WCAG AA+ Light/Dark themes, 16-slot WM, hardened Login, 5-step Installer), and `kernel/exec/kira_kexec.c`.
- **Live Guest Binary Execution (`src/runtime/exec/`):** 8 live modules (`ELF64`, `PE32+`, `Mach-O 64`, `APK/DEX VM`, `IPA`, `W^X/NX Sandbox`, `4-ABI Bridge`, `Universal Classifier`) + adversarial fuzzer (`10,649` targeted + `6,000` fuzz runs) — `make test-exec` 9/9 suites PASS (`_FORTIFY_SOURCE=3` + ASan/UBSan).
- **Userland 6-Binary Fleet:** `2,412,304 B` (`2.301 MiB`), `0` `>= 64 KiB` stack frames across `src/`, `kernel/gfx/`, `kernel/exec/`.
- **Security Gate:** `PASS = 242, FAIL = 0` (`docs/contracts/contract_proof.json`).
- **Execution Mandate:** Code-Producing 10-Subagent Mandate (zero 2-minute read-only summaries) + Full Self-Q&A Autonomy (never ask user permission).
- **Key Specs:** `docs/architecture/KIRAOS_WHITEPAPER_A_TO_Z.md`, `docs/architecture/KIRA_COMPUTE_SPEC.md`.
