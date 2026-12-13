# RFC-Wave36 — KiraOS `v0.1.0-alpha` Research-to-Code Synthesis (Teams 1–4 Blueprint)

- **Date:** 2026-12-12
- **Status:** `GO` (Hard-Veto Gates: `6/6` binaries `<= 4.000 MiB`, GCC 15 `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`, zero 7th daemon, `kira-ai` strictly `libm.so.6` + `libc.so.6`, Linux/NT-grade subsystem tree)
- **Live GitHub Baseline (`ReetuBaj/KiraOS` `main` @ `81ff9e06`):**
  - `KiraOS v0.1.0-alpha CI` (Run `48816930900`): `completed | success` (`6m16s`)
  - `KiraOS Build, Visual QA & Bootable UEFI ISO` (Run `48816931046`): `completed | success` (`5m43s`, `702.3 MiB` UEFI ISO)
- **Local Verified Telemetry (incl. Wave 34 Team 3+4):**
  - 6 pure-C11 binaries: `1,520,784 B` (**`1.450 MiB` / `4.000 MiB` cap**) — `kira-init` `185,120 B`, `kira-run` `343,224 B`, `kira-pkg` `209,672 B`, `kira-ai` `298,672 B`, `kira-compositor` `234,776 B`, `kira-ctl` `249,320 B`.
  - Verification: `make test` `6/6` PASS | `kira-security-gate.sh` `204/204` PASS | `make bench` `6/6` PASS (`623 ms`) | `make qa` `424/424` PASS (`0` FAIL, `0` SKIP).
- **Synthesized Source Studies:**
  - **Study 92 (`N123`–`N127`):** Wave 36 Live-Internet Cross-OS (macOS/iOS Mach/XPC, Metal 3 Argument Buffers, SpringBoard Privacy Veil, Wayland `wp_linux_drm_syncobj_v1`, Linux `sched_ext` `scx_lavd` watchdog + Android 16 QPR2 GPU IOCTL filter).
  - **Study 93 (`N128`–`N131`):** Wave 36 Local 2.4 GB Archive Clean-Room Synthesis (`nt5src-master.zip` `ntos/lpc`, `lsa/dpapi`, `fs/ntfs`, `ntos/po` mapped against Darwin/Linux).
  - **Study 94 (`T1`–`T7`):** AI Intelligence Self-Reward Cycle 13 (`OWASP MCP03` pinning, `TurboQuant` ICLR 2026 KV compression, WWDC 2026 shared-base LoRA, ACORN filtered RAG).

---

## 1. Team 1–4 Executable Build Queue (Wave 36)

| Team | Priority | Module ID & Name | Target Subsystem Path(s) | Target Binary | Budget (`.text` / BSS) | Peer Score |
| :--- | :---: | :--- | :--- | :--- | :--- | :---: |
| **Team 1** (Core/Sec/IPC) | P0 | `N127` `Kira-ScxGuard` | `src/ctl/kira_scx_guard.c`, `src/runtime/android/kira_gpu_ioctl.c` | `kira-ctl`, `kira-run` | `<= 4 KiB` / `0 B` | **91** |
| **Team 1** (Core/Sec/IPC) | P0 | `N129` `Kira-FastLPC` | `src/init/kira_fast_lpc.c`, `include/kira_fast_lpc.h` | `kira-init`, `kira-run` | `<= 5 KiB` / `0 B` | **91** |
| **Team 1** (Core/Sec/IPC) | P0 | `N128` `Kira-KeySeal` | `src/pkg/kira_keyseal.c`, `include/kira_keyseal.h` | `kira-pkg`, `kira-ctl` | `<= 5 KiB` / `0 B` | **90** |
| **Team 1** (Core/Sec/IPC) | P1 | `N131` `Kira-PowerTree` | `src/init/kira_power_tree.c`, `include/kira_power_tree.h` | `kira-init`, `kira-ctl` | `<= 4 KiB` / `0 B` | **88** |
| **Team 2** (Shell/Comp) | P0 | `N126` `Kira-SyncObj` | `src/compositor/kira_syncobj.c`, `include/kira_syncobj.h` | `kira-compositor` | `<= 5 KiB` / `0 B` | **89** |
| **Team 2** (Shell/Comp) | P1 | `N125` `Kira-SceneVeil` | `src/compositor/kira_scene_veil.c`, `include/kira_scene_veil.h` | `kira-compositor` | `<= 3 KiB` / `0 B` | **85** |
| **Team 3** (macOS/iOS RT) | P0 | `N123` `Kira-MachBridge` | `src/runtime/apple/kira_mach_bridge.c`, `include/kira_mach_bridge.h` | `kira-run` | `<= 6 KiB` / `0 B` | **90** |
| **Team 3** (macOS/iOS RT) | P1 | `N124` `Kira-ArgBufVK` | `src/runtime/apple/kira_metal_vk.c` (extend) | `kira-run` | `<= 5 KiB` / `0 B` | **86** |
| **Team 4** (KiraAI/QA) | P0 | `T1` `Kira-MCPPin` | `src/ai/kira_mcp_pin.c`, `include/kira_mcp_pin.h`, `src/ai/kira_jsonrpc.c` | `kira-ai` | `<= 2.6 KiB` / `0 B` | **89.7** |
| **Team 4** (KiraAI/QA) | P0 | `T2` `Kira-TurboKV` | `src/ai/kira_paged_kv_quant.c` (FWHT + 3-bit Lloyd-Max + 1-bit QJL) | `kira-ai` | `<= 3.8 KiB` / `0 B` | **86.0** |

- **Projected Total Delta:** `<= 43.4 KiB` `.text` (`+0.042 MiB`), `0 B` static `.bss`.
- **Projected 6-Binary Footprint:** `~1.493 MiB / 4.000 MiB` (`37.3%` of cap — over `2.5 MiB` headroom remaining).
- **Follow-On (`BUILD_NEXT` after P0/P1 Green):** `N130 Kira-VfsJournal` (`86`), `T3 Kira-LoRAMux` (`83.7`), `T4 Kira-FilteredRAG` (`80.7`).

---

## 2. Adversarial Self-Q&A & Hard-Veto Gates

1. **Q1 (macOS/iOS First-Class Progress):** *Are macOS and iOS advancing in lockstep across IPC, GPU, and Compositor—not just static binary parsers?*
   - **A1:** Yes. Wave 36 lands `N123 Kira-MachBridge` (Mach `SEND`/`RECEIVE` + XPC bootstrap over `N129` `AF_UNIX`/`SCM_RIGHTS` with `SO_PEERCRED` and `EPERM` fail-closed on cross-UID `task_for_pid`), `N124 Kira-ArgBufVK` (Metal 3 64-bit Argument Buffers -> `VK_EXT_descriptor_buffer` spec-constant map with descriptor-indexing fallback for older Intel ANV iGPUs), `N126 Kira-SyncObj` (explicit timeline sync for iOS `CAMetalLayer` `dma-buf` frames), and `N125 Kira-SceneVeil` (O(1) privacy veil on `applicationWillResignActive`).
2. **Q2 (Transport Unification — Zero Redundancy):** *Why build both `N129 Kira-FastLPC` and `N123 Kira-MachBridge`?*
   - **A2:** `N129` is the **single** zero-copy `AF_UNIX` `SOCK_SEQPACKET` + sealed-`memfd` (`F_SEAL_SEAL|SHRINK|GROW|WRITE`, max 8 in-flight fds/peer) transport layer. `N123` is a thin Mach/XPC protocol adapter layered directly on top of `N129`—eliminating duplicated socket/fd-quota code across NT LPC, Darwin XPC, and Android Binder (`N120`).
3. **Q3 (KiraAI Security & Dual-Core Budget):** *Does `T1` + `T2` preserve `kira-ai`'s strict `libm.so.6` + `libc.so.6` linkage and zero-bloat discipline?*
   - **A3:** Yes. `T1 Kira-MCPPin` reuses existing SHA-256 primitives with canonicalized JSON schema hashing and `explicit_bzero` teardown (`0` new libs). `T2 Kira-TurboKV` uses integer/float branchless FWHT (power-of-2 `head_dim` `64`/`128` only, `isfinite()` guards) + static 8-level codebook + 1-bit QJL sign residual.
4. **Q4 (Explicit Rejections — Anti-Slop Discipline):** *What was deliberately kept OUT of Wave 36?*
   - **A4:** `T7 Kira-AIOS-Kernel` (`47.3`, `REJECT` — multi-agent KV OOM & `OWASP MCP10` context oversharing), `T6 Kira-BitNetEmbed` (`61.3`, `DEFER` — `>8 KiB` multi-ISA ternary embedder bloat), and `T5 Kira-AsyncSSD` (`64.7`, `DEFER` — 2-core L2/L3 cache thrashing vs already-shipped `S2 Kira-SuffixSpec`).
5. **Q5 (Open-Source Contributor Hygiene Gate):** *What must every PR/commit satisfy before merging?*
   - **A5:** Every `.c` file belongs in its subsystem directory (`src/{init,runtime/{core,apple,win32,android,gpu},pkg,ai,compositor,ctl,common}/`) with matching unit test in `tests/{init,runtime,pkg,ai,compositor,ctl,common}/`; zero root AI files (`AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`.agents/`); zero wave-numbered clutter docs; `make clean && make -j$(nproc)` with `0` warnings; `make test`, `make bench`, `make qa`, and `scripts/kira-security-gate.sh` 100% PASS.

---

## 3. Go / No-Go Verdict
**`GO`** — All 10 Wave 36 items (`N123`–`N129`, `N131`, `T1`, `T2`) fit cleanly inside the 6-binary `<= 4.000 MiB` cap (`~1.493 MiB` projected), advance macOS/iOS, Linux, Windows, Android, and `kira-ai` symmetrically, and uphold strict open-source repository hygiene.
