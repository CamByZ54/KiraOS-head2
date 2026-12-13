# RFC-WAVE33: macOS & iOS First-Class Runtime, Metal-to-Vulkan, Shell UX & CET P0 Fix (`v0.1.0-alpha`)

> **Status:** Approved Blueprint (10-Subagent Kickoff Wave Complete — 2026-12-11)  
> **Horizon:** 1-Year Flagship Milestone + Lifelong Continuous Evolution  
> **Companion Studies:** `83_WAVE33_MACOS_IOS_FIRSTCLASS_RUNTIME_METAL_VK_UX_QNA.md` (Study 83), `84_LOCAL_ARCHIVE_2_4GB_CROSS_OS_KERNEL_SEC_GFX_IO_QNA.md` (Study 84)  
> **Hard Constraints:** Strictly `v0.1.0-alpha`, 6 pure-C11 binaries `<= 4.000 MiB` (baseline `1.381 MiB` / `1,448,008 B`, headroom `2.619 MiB`), zero 7th daemon, `ldd build/kira-ai` = `libc`+`libm` only, 0 warnings under GCC 15 `-std=c11 -O2 -Wall -Wextra -Werror`.

---

## 1. P0 CI Bug Diagnosis: Intermittent `kira-init --selftest` `SIGSEGV (exit 139)`

- **Symptom:** On GitHub Actions Ubuntu / Kernel 7.0 runners, `kira-init --selftest` intermittently crashed with `SIGSEGV (139)` immediately after printing `[kira-init] supervised 'kira-ai-daemon' stable for 300s` (written to unbuffered `stderr`, while later banners wrote to block-buffered `stdout`).
- **Root Cause (`src/kira_kabi612.c:450–479` + `Makefile:5`):**
  - `Makefile:5` compiles with `-fcf-protection=full -Wl,-z,ibt,-z,shstk`.
  - Immediately after line 3423, `kira_init_selftest()` calls `kira_kabi_selftest()` -> `kira_kabi_lock_shstk()` (`src/kira_kabi612.c:450–479`), which invokes `syscall(SYS_arch_prctl, KIRA_ARCH_SHSTK_ENABLE, KIRA_ARCH_SHSTK_SHSTK)` **from inside a nested C function frame**.
  - On CET-capable CPUs (Intel Sapphire/Emerald Rapids, AMD Zen 4+) running Linux 6.6+, enabling shadow stack mid-stack allocates an empty shadow stack missing `kira_kabi_lock_shstk()`'s return address; the very next `RET` triggers a hardware `#CP` fault -> **`SIGSEGV` (`SEGV_CPERR`)**. On non-CET runners it returns `-EOPNOTSUPP` and soft-passes, explaining the intermittency.
- **Team 1 P0 Fix Spec:**
  1. Query `ARCH_SHSTK_STATUS` (`0x5005`) first; call `ARCH_SHSTK_LOCK` **only** if shadow stack was already enabled by the kernel/loader at `_start` via `-Wl,-z,shstk`, never calling `ARCH_SHSTK_ENABLE` inside a returning C stack frame (or isolate enable probes inside a `fork()`ed child exiting via `_exit(0)`).
  2. Call `setvbuf(stdout, NULL, _IOLBF, 0)` at `--selftest` entry so CI logs pinpoint exact phases.

---

## 2. Adversarial Peer-Reward Scoring Rubric (0–100, Pass >= 88)

### 5 Hard-Veto Gates (Any Failure Caps Score at 59/100 — REJECT)
1. **Clean-Room Provenance Breach:** Zero copied proprietary OS code, private Apple SDK headers, or copyrighted structs.
2. **Build / Hardening Regression:** Zero warnings under GCC 15 `-Wall -Wextra -Werror`, zero dropped CET/RELRO/FORTIFY flags, green `make test`.
3. **Vaporware / Dead Wiring:** Zero no-op shims returning `0` without real state transitions; all code wired into the 6 live binaries.
4. **Binary Budget Violation:** Total 6-binary size `<= 4.000 MiB`; no single Wave 33 PR `> 96 KiB`; zero 7th daemon.
5. **Security Boundary Erosion:** Overflow-checked Mach-O/plist/DMG/IPA bounds, `O_NOFOLLOW`/`openat()` confinement, fail-closed entitlements.

### Weighted Scoring Table (100 Points)
| Dimension | Weight | Pass Criteria |
| :--- | :-: | :--- |
| 1. macOS + iOS Runtime & Bundle Integrity (`.app`/`.dmg`/`.ipa`/Mach-O) | **25** | Real `LC_RPATH`, `LC_DYLD_CHAINED_FIXUPS`, `LC_CODE_SIGNATURE`, XML/`bplist00`, UDIF `koly`/HFS+/APFS, `.ipa` `EOCD`/`CDFH`, FairPlay `cryptid` fail-closed |
| 2. Metal-to-Vulkan Pipeline (`KIRA_SHADER_API_METAL_VK`) | **20** | `.metallib` demuxer, AIR->SPIR-V transcoder, Set 0–3 bindless mapping, `kira_vk_sync2` barriers, L1/L2 Merkle cache, headless/lvpipe fallback matrix |
| 3. macOS & iOS Shell UX + Visual QA Fixes (`kira-compositor` + `shell/`) | **18** | Fix all 3 `kiraos_desktop.png` bugs (SDF kerning, `KiraTerminal` overlap, `GG:BST`), plus Menu Bar, Dynamic Island, Dock magnification, Control Center, 6-OS SpringBoard Hub |
| 4. Security, Sandboxing & P0 CET Fix | **15** | Fix `kira_kabi_lock_shstk` CET `SIGSEGV`, dual-pass deny-dominant capability intersection, `kira-run` <-> `kira-lease-seal` binding, `KiraPortalFD` |
| 5. 2.4 GB Archive Clean-Room Synthesis (Studies 83–84) | **12** | Verified architectural mappings from `nt5src`/`win2k`/`NT 3.5`/`MS-DOS` into Wave 33 C11 modules & `QNA_INDEX.md` |
| 6. Verification Evidence & Binary Discipline | **10** | Deterministic `--w33-selftest` positive + adversarial fuzz vectors, visual PNG diff verification, exact byte-delta reporting |

---

## 3. Four-Team Execution Roadmap (Projected Post-Wave 33 Total: ~1.50 MiB / 4.000 MiB)

- **Team 1 (Core/Security — `<= +28 KiB`):** Fix `kira_kabi_lock_shstk()` CET `SIGSEGV` + line-buffered `--selftest`; wire `kira-run` <-> `kira-lease-seal` HMAC quarantine binding; add `kira-ctl apple-audit <bundle>`; add `KIRA_BSD` UEFI boot-status recovery spec.
- **Team 2 (macOS/iOS Shell & Compositor — `<= +36 KiB`):** Fix SDF `lsb`/`adv` kerning in `src/kira_sdf_gfx.c` + pre-baked 95-glyph atlas; replace hardcoded panel rects in `src/kira_compositor.c` with `kcomp_layout_t` disjoint solver; remove `GG:BST` from Menu Bar; add Dynamic Island, Q16.16 Dock magnification, Control Center `Contrast` tile, and 6-OS SpringBoard Universal Hub; wire `kira_ios_uikit_bridge.c` (`CAMetalLayer` `dma-buf` + `UITouch`).
- **Team 3 (Universal 6-OS Runtime & ISO — `<= +68 KiB`):** Ship `src/kira_darwin_abi.c` (SUD + 36-entry Darwin syscall LUT), `src/kira_plist.c` + `src/kira_mac_bundle.c` (`.app`/`.dmg`/Gatekeeper), `src/kira_metal_vk.c` (`.metallib`/AIR->SPIR-V/Vulkan), `src/kira_ipa.c` + `src/kira_ios_sandbox.c` (`.ipa`/ARM64/Darwin Sandbox/FEX-QEMU hook), and green Bootable UEFI ISO CI.
- **Team 4 (KiraAI, Adversarial QA & Release — `<= +16 KiB`):** Index `.app`/`.ipa` intents into `kira-ai` under `KiraArgProvenanceLease`; run 50× CET-safe `kira-init --selftest` stress loops + malformed Mach-O/plist/DMG/IPA/AIR fuzz suite; enforce `>= 88/100` rubric and sync clean releases to `ReetuBaj/KiraOS`.
