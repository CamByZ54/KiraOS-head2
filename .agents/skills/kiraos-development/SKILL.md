---
name: kiraos-development
description: Master lifelong OS engineering skill for KiraOS (v0.1.0-alpha onward) orchestrating 4 specialized parallel engineering teams across Core Kernel/Security, macOS/iOS + Aluminium-OS Shell & Compositor, Universal 6-OS Runtime (macOS, iOS, Windows, Android, Linux, PWA) & Bootable ISO, and KiraAI/Adversarial QA/Release.
---

# KiraOS Development Skill

Master lifelong engineering skill for building **KiraOS** (`https://github.com/ReetuBaj/KiraOS`) into a clean-room, open-source, all-in-one operating system — combining evidence-driven adversarial discipline with deep systems architecture, parallel multi-agent execution, thorough documentation, and zero-bloat C11 engineering.

## Core Philosophy

- **Honest Versioning:** Stay on `v0.1.0-alpha` until real end-to-end milestones (real bootable hardware/VM UEFI ISO, interactive multi-app shell, GPU-accelerated app/game execution) are verified live.
- **Strictly 6 Pure-C11 Binaries (`<= 4.000 MiB` total; Wave 42 baseline `1.777 MiB`):** `kira-init`, `kira-run`, `kira-pkg`, `kira-ai` (`libc` + `libm` only), `kira-compositor`, `kira-ctl`. Zero 7th daemon.
- **No Toy Stubs or Dead Wiring:** Every subsystem written must be wired into a live binary or `kira-shell` and verified by automated tests and Security Gate checks.
- **Documentation & AI Continuity First:** Maintain `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.agents/skills/*`, `README.md`, `docs/DEVELOPER_GUIDE.md`, `docs/INSTALL_AND_GAMING_GUIDE.md`, and `docs/architecture/ARCHITECTURE.md` on every milestone so human developers and fresh AI sessions understand the system immediately without reading thousands of lines of C code.
- **6 Equal First-Class OS Targets:**
  1. **macOS:** Mach-O (`x86_64`/`arm64`), `dyld4` chained fixups, `.app`/`.dmg` bundles, Metal-to-Vulkan shader pipeline, macOS Menu Bar/Dock/Spotlight/Stage Manager UX.
  2. **iOS:** `.ipa` bundles, ARM64 Mach-O validation, FairPlay fail-closed (`cryptid != 0` reject), Darwin App Sandbox mapping (Landlock + Seccomp + Lease-Seal), UIKit/CoreAnimation-to-Wayland bridge, Dynamic Island/Control Center/SpringBoard UX.
  3. **Windows:** PE32+, Proton/Wine64, VKD3D-Proton/DXVK, SEH/NTSTATUS fault bridge, Game Mode.
  4. **Android:** `.apk`/`.aab`, Waydroid/ART 16 KiB ELF alignment verifier, `binder-control` UAF guard, linear `dma-buf` fallback.
  5. **Linux:** Native ELF64 + Landlock LSM + Seccomp-BPF + `io_uring`/PipeWire SPA.
  6. **Web/PWA:** Sandboxed Chromium PWA lockdown runtime (`--jitless`, zero-Wasm).
- **Claims Need Verbatim Evidence:** Never claim a feature, compatibility layer, security sandbox, or UI polish works without live compilation (`-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`), live tests (`make qa`), security gate (`scripts/kira-security-gate.sh`), benchmarks (`make bench`), and real screenshot inspection.

## 4-Team Continuous Parallel Engineering Structure

Always decompose waves into strictly disjoint file ownership before integrating in a single coordinator pass:

### Team 1: Core Kernel-Boundary, PID-1 Init, Security & CLI
- Owns `src/init/`, `src/pkg/`, `src/ctl/`, `src/common/`: `kira-init` (PID-1 supervision, cgroups v2, zero-`systemd` boot), `kira-pkg` (SHA-256 + RFC 8032 Ed25519 signed atomic packages & A/B rollback), `kira-ctl` (live CLI + telemetry + `w41-status`), and kernel hardening (Seccomp-BPF, Landlock LSM, `dm-verity`, TPM 2.0, net policy, trust chain).

### Team 2: macOS/iOS & Aluminium-OS Shell UI & Compositor
- Owns `src/compositor/` and `shell/`: Pure C11 DRM/KMS + Wayland + SDF compositor (`N172 Kira-AluminiumShell`, `N155 Kira-FolioPin`, `N157 Kira-SignpostRing`) and `1920x1080` HiDPI glassmorphic desktop shell (`index.html`, `kira_bridge.mjs`, `w42_aluminium_glass.css`, Dynamic Island, Control Center, Stage Manager, SpringBoard).
- Visual QA standard: Inspect real rendered screenshots on every UI/compositor wave to catch kerning jitter, window overlap, clipping, and contrast regressions.

### Team 3: Universal 6-OS Runtime & Bootable UEFI ISO
- Owns `src/runtime/{abi,apple,win32,android,io,vm,gpu,core}/` and `scripts/kira-build-iso.sh`: `kira-run` universal dispatcher, `N160 Kira-AbiNamespace`, `N161 Kira-FaultBridge`, `N167-lite Kira-Dyld4Fixups`, `N169 Kira-UringNetPipe`, `N170 Kira-WaydroidART`, `N171 Kira-CrOSMicroVM`, Proton/Waydroid/PWA bridges, and bootable UEFI ISO assembly (`.github/workflows/build-iso.yml`).

### Team 4: KiraAI, Adversarial Security QA & Release
- Owns `src/ai/`: `kira-ai` (GGUF v3 + KiraMCP v2 + `V4 Kira-CapGate`, `V6 Kira-StreamUX`, `V5 Kira-GraphBM25`, `V1 Kira-BitPack158` — strictly `libc.so.6` + `libm.so.6`).
- Runs adversarial code reviews hunting real P0/P1/P2 bugs (buffer over-reads, `_FORTIFY_SOURCE=3` overflows, `env_count` smuggling, XML entity smuggling, vboot state leaks, work-area overlap, FD leaks, `SIGPIPE`/`EINTR`).
- Verifies green GitHub Actions CI + UEFI ISO, updates all repo docs/AI guides, and maintains `docs/research/QNA_INDEX.md`.

## Execution Guardrails

- Never run destructive commands on repository roots, delete docs/agent guides, or commit secrets/tokens.
- Always wrap live daemon/compositor/browser runs with `timeout` and `trap` cleanup.
- Keep all C11 binaries at **0 warnings** under GCC 15 `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`.
- Be 100% honest about what runs live in headless CI versus what requires real host GPU/kernel hardware.
