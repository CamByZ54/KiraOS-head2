# RFC: Cross-OS Darwin/iOS Security, Aluminium Window Tiling & Multi-OS Runtime (`v0.1.0-alpha`)

**Date:** 2026-12-13  
**Status:** **CONDITIONAL GO** (10-Subagent Adversarial Research-to-Code Synthesis across Studies `120`–`124`)  
**Scope:** Concrete, clean-room ISO C11 engineering plan for Teams 1–4 (`0 B` static `.bss` delta, zero out-of-tree kernel modules, zero wave-number jargon, zero PR collisions with active fleet PRs `#2`, `#3`, `#4`, `#6`, `#7`, and `waydroid-privacy`).

---

## 1. Executive Summary & Live Baseline

- **Binary Footprint (`build/`, 6 daemons):** `1.769 MiB` (`1,854,623 B` text+data+bss across `kira-init`, `kira-ctl`, `kira-pkg`, `kira-run`, `kira-compositor`, `kira-ai`; `kira-ai` `.bss` = `80 B`).
- **Verification Baseline:** GCC 15 C11 (`-std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla`), `make qa` **487/487 PASS**, `scripts/kira-security-gate.sh` **232/232 PASS**, `make bench` **6/6 PASS (653 ms)**.
- **Tier 1 vs Tier 2 Hardware Contract:**
  - **Tier 1 (Intel Haswell 2C/2T, 8 GB RAM, ~113 MB VRAM, non-conformant `hasvk`, no TPM 2.0):** Flat EEVDF cgroups, Mesa `crocus` OpenGL 4.6 (`<= 79 MB` residency, `<= 24 MB` offscreen `CALayer` FBO), `wp_fifo_v1`, Fast Graphics zero-blur chrome, global `RWX` denial, and honest `KIRA_POSTURE_SOFT_ONLY` rollback posture.
  - **Tier 2 (Modern Multi-Core P/E-Core, 16+ GB RAM, Vulkan 1.3/1.4 dGPU, TPM 2.0):** `scx_lavd` EMAS compaction, Vulkan 1.3/1.4 descriptor buffers + `VK_KHR_synchronization2`, `wp_presentation` + `wp_commit_timer_v1` 120+ Hz VRR, and TPM 2.0 NV rollback counters.

---

## 2. Stage 1 (`BUILD_NOW` — Immediate In-Place Hardening, Zero PR Overlap)

### Team 1 — Core Kernel-Boundary & macOS/iOS First-Class Security
1. **`Kira-iOS-Entitlement-CodeDir` (Study 123 R5, `90/100`, `BUILD_NOW`)** — In-place hardening of `include/kira_sip_gate.h` & `src/init/kira_sip_gate.c`:
   - Add canonical DER entitlement decoder rejecting BER indefinite lengths (`0x80`), non-minimal lengths, trailing bytes, and duplicate keys, plus bit-for-bit XML-vs-DER differential parity verification.
   - Add fd-bound `FS_IOC_MEASURE_VERITY` + per-page 4 KiB SHA-256 `CodeDirectory` verification enforcing `KIRA_CS_HARD | KIRA_CS_KILL | KIRA_CS_RESTRICT`.
   - Enforce Tier 1 Haswell global `RWX` denial (`allow-unsigned-executable-memory` rejected) with dual-mapped `memfd` (`RW` + `RX`) JIT `W^X` allowlist gating.
2. **`Kira-Darwin-VFS-Sandbox` (Study 123 R1, `89/100`, `BUILD_NOW`)** — In-place hardening of `include/kira_linux7_landlock.h` & `src/init/kira_linux7_landlock.c`:
   - Raise `KIRA_LL7_ABI_MAX` from `6U` to `8U` (Linux 6.15 v7 audit + Linux 7.0 v8 `LANDLOCK_RESTRICT_SELF_TSYNC`).
   - Add SBPL-subset rule validation stripping `LANDLOCK_ACCESS_FS_EXECUTE | REFER` on writable paths (`/tmp`, `~/Downloads`), requiring `MS_NOEXEC|MS_NOSUID|MS_NODEV` + private `<= 64 MiB` `tmpfs` for untrusted `.dmg`/`.pkg`/`.ipa` staging, and fd-bound `FAN_OPEN_EXEC_PERM` sealed-`memfd` (`F_SEAL_WRITE|SHRINK|GROW|SEAL`) `execveat` handoff.
- **Unit Test:** `tests/unit/test_darwin_codedir_vfs.c` (0 B `.bss`, covers ABI v6–v8, symlink/`..` rejection, sealed `memfd`, DER duplicate/indefinite-length rejection, XML/DER mismatch fail-closed, per-page tamper -> `KIRA_CS_KILL`, Haswell `RWX` deny).

### Team 2 — Aluminium OS Desktop Shell & Compositor
3. **`Kira-Aluminium-WindowTiling-Shell` (Study 124 R10, `89/100`, `BUILD_NOW`)** — In-place hardening of `src/compositor/kira_snapzone.c`, `src/compositor/kira_compositor.c`, `shell/public/js/wm.js`:
   - Add mirrored `1/3+2/3` alongside `2/3+1/3` Partial Split with exact integer divider math (`left_w + divider_w + right_w == work_w`, `330 px` minimum floor), exclusive pointer-grab divider FSM, and atomic VSync visual+input swap.
   - Add `16 ms` APK drag-resize coalescing + desktop caption-bar safe insets.
   - Gate `ksdf_blur_rect()` topbar/dock draws in `kira_compositor.c:628` through `kira_surface_gpu_budget_step()` so Intel HD Haswell defaults to Fast Graphics zero-blur chrome.

### Team 4 — KiraAI Hardening, Open-Source Readiness & CI/QA Gates
4. **KiraAI P0 Pre-Exec Gate & CapFlow (Study 120):**
   - Move taint/receipt/pin verification strictly *before* `kira_mcp_route_plain()` in `src/ai/kira_ai.c:2711,2742`, enforce deny-by-default `kira_mcp_taint_allows_tool()`, strip C1/ESC/Unicode-Tag bytes in `kira_output_guard.c`, and wire `kira_barge_ux.c` 48-bit epoch bump + PSI `150 ms` TTFT guard (`0 B` `.bss`).
5. **QA & Security Gate Hardening:**
   - Unify `QA_CFLAGS` in `scripts/kira-qa-suite.sh` (`-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero`) and glob `scripts/*.sh` for `bash -n`.
   - Enforce `0 B` `.bss` checks for stateless modules and add live negative-path macOS/iOS SIP/CodeDir/Landlock checks in `scripts/kira-security-gate.sh`.
6. **Open-Source Contributor Cleanup (Zero-AI-Slop):**
   - Rename `/api/ai/a2ui/demo` -> `/api/ai/a2ui/live` and strip wave-prefixed routes/fields in `shell/server/kira_bridge.mjs` & `shell/public/js/app_hub.js`.
   - Progressively remove remaining wave-prefixed filenames/log literals (61 files, 156 CLI literals) and add a CI regression check preventing new wave/ticket identifiers.

---

## 3. Stage 2 (`BUILD_NEXT` — Queued After Active Fleet PRs `#2/#3/#4/#6/#7` & `waydroid-privacy`)

1. **Team 1 — `Kira-CrOS-VerifiedBoot-Rollback` (`85/100`) & `Kira-Linux7-SchedExt-Energy` (`81/100`):**
   - Upgrade `src/init/kira_gpt_backup.c` for mutable partition-entry array repair + `header_size` (`92..sector_sz`) validation, add `kira_rollback_ops_t` (`TPM2_NV` / `UEFI_SBAT` / `SOFT_ONLY`), deferred `kira_vboot_bless()`, and RAM-only Recovery Override.
   - Add CPU topology probe (`2C/2T` Haswell -> flat EEVDF; hybrid P/E -> `scx_lavd` EMAS), `5000 ms` watchdog cap, 2-stall `60 s` EEVDF cooldown, and untrusted cgroup `cpu.weight <= 100` clamp.
2. **Team 3 — `Kira-Android-Binder-Freezer` (`86/100`):**
   - Wait for `waydroid-privacy` PR merge, then land injected-ops two-phase FSM (`BINDER_FREEZE(50 ms)` -> `BINDER_GET_FROZEN_INFO(sync_recv == 0)` -> `cgroup.freeze=1`), 50%/80% async oneway watermarks, and Wayland-focus/audio-sink FGS lease enforcement.
3. **Team 2/3 — `Kira-Metal-Mesh-Barriers` (`81/100`) & `Kira-iOS-MetalANGLE-UIKit` (`80/100`):**
   - Land `79 MB` Haswell `crocus` LRU residency bucket + 64-bit timeline-semaphore descriptor UAF ring, plus `24 MB` `CALayer` FBO slab + `wp_presentation`/`wp_commit_timer_v1` PLL (`frames_in_flight <= 1`).

---

## 4. Ruthless Kill List (Rejected / Deferred)

- **DEFER `Kira-Mac-AudioUnit-MIDI2` (`74/100`):** Premature AUv3 XPC + MIDI 2.0 UMP; core audio in `kira_audio.c` suffices for `v0.1.0-alpha`.
- **DEFER `Kira-Darling-Mach-Bootstrap` (`79/100`):** Do not add a fourth Mach broker alongside `kira_darling_mach.c`/`kira_mach_bridge.c`/`kira_mach_guard.c`; fold `SO_PEERCRED` + sealed `memfd` commpage into `kira_mach_bridge.c` in Stage 2 instead.
- **BAN:** Out-of-tree kernel modules (`darling-mach` LKM), multi-pass Haswell compositor blur, `scx_lavd` default on 2C/2T Haswell, mandatory TPM 2.0 on Tier 1, and any new wave/ticket identifiers (`W##`/`N###`/`RFC-W##`).
