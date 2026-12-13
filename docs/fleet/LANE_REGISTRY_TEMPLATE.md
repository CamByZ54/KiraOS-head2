# KiraOS Disjoint Lane Registry (Scale 2 to 5+ Heads Safely)

Assign **1 unique lane per Head** at bootstrap time. Never assign two active Heads to the same lane simultaneously.

| Lane ID | Recommended Head Slot | Owned Directories & Files | Primary Binary / Output |
| --- | --- | --- | --- |
| `LANE_CORE_SECURITY` | `HEAD-1` (Default Integrator) or dedicated Core Head | `src/init/`, `src/ctl/`, `src/pkg/`, `include/kira_*init*`, `include/kira_*sec*` | `build/kira-init`, `build/kira-ctl`, `build/kira-pkg` |
| `LANE_COMPOSITOR_SHELL` | `HEAD-2` (or any Fork Head) | `src/compositor/`, `shell/public/css/w*.css`, `shell/public/js/w*.js`, `include/kira_*comp*` | `build/kira-compositor`, `1920x1080` HiDPI `kira-shell` |
| `LANE_RUNTIME_MULTI_OS` | `HEAD-2` / `HEAD-3` | `src/runtime/apple/`, `src/runtime/win32/`, `src/runtime/android/`, `src/runtime/abi/`, `src/runtime/io/`, `src/runtime/vm/` | `build/kira-run` (macOS/iOS/Win32/Android/Linux/PWA) |
| `LANE_AI_ENGINE` | `HEAD-3` / `HEAD-4` | `src/ai/`, `include/kira_*ai*`, `include/kira_*mla*`, `include/kira_*mxfp4*`, `include/kira_*camel*` | `build/kira-ai` (GGUF v3, KiraMCP v2, MLA, MXFP4, CaMeL) |
| `LANE_QA_BOOT_RESEARCH` | `HEAD-4` / `HEAD-5` | `tests/test_*.c`, `docs/research/*.md`, live QEMU + OVMF UEFI ISO boot QA, PR red-team reviews | Live UEFI Boot Proofs, Adversarial QA, Clean-Room RFCs |

## Shared Hotspot Files (PR-Only Integration via HEAD-1)
- `Makefile`
- `scripts/kira-security-gate.sh`
- `scripts/kira-qa-suite.sh`
- `docs/research/QNA_INDEX.md`
- `.github/workflows/*.yml`
- Protected Core Docs (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `README.md`, `docs/DEVELOPER_GUIDE.md`, `docs/architecture/ARCHITECTURE.md`) — **NEVER DELETE**.

## Scaling Matrix
- **2 Heads:** `HEAD-1` = Integrator + Core + Compositor; `HEAD-2` = `LANE_RUNTIME_MULTI_OS` + `LANE_AI_ENGINE`.
- **3 Heads:** `HEAD-1` = Integrator + Core; `HEAD-2` = `LANE_COMPOSITOR_SHELL` + `LANE_RUNTIME_MULTI_OS`; `HEAD-3` = `LANE_AI_ENGINE` + `LANE_QA_BOOT_RESEARCH`.
- **5 Heads:** 1 dedicated Head per row in the table above — maximum parallel throughput with zero merge collisions.
