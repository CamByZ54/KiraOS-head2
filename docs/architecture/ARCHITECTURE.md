# KiraOS `v0.1.0-alpha` Architecture Blueprint

**Status:** Active (`v0.1.0-alpha`, Wave 42 Complete)  
**Target Platform:** `x86_64` UEFI (`Hardened Linux Kernel` + `100% Clean-Room ISO C11 Userland`)  
**Design Model:** Android / ChromeOS / SteamOS architecture — an immutable Linux kernel strictly as a hardware/driver layer paired with **six minimal pure-C11 binaries** under `/system/bin/*` (`1.777 MiB` combined, hard cap `4.000 MiB`).

## 1. System Stack Overview

KiraOS eliminates heavy traditional desktop stacks (`systemd`, `X11`, `GNOME/KDE`, `D-Bus`, `apt/dpkg/rpm`) and boots directly into `/system/bin/kira-init` on top of an immutable SquashFS root filesystem (`KiraOS-v0.1.0-alpha-x86_64-uefi.iso`).

| Layer | Binary | Source Tree | Verified Size | Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| **PID-1 Supervisor** | `build/kira-init` | `src/init/` | `266,192 B` | Early mounts, cgroups v2, PSI/MGLRU, trust chain, net policy FD, rescue shell |
| **6-OS App Runtime** | `build/kira-run` | `src/runtime/` | `420,216 B` | Magic-byte dispatch (`ELF64`, `PE32+`, `Mach-O`/`dyld4`, `APK`/`ART16K`, `IPA`, `PWA`), Landlock/seccomp-BPF, MicroVM |
| **Atomic Packages** | `build/kira-pkg` | `src/pkg/` | `236,744 B` | `.kira` bundles, SHA-256 + RFC 8032 Ed25519 signatures, A/B rollback, CAS, fs-verity |
| **Local AI & MCP** | `build/kira-ai` | `src/ai/` | `366,184 B` | Local GGUF v3, KiraMCP v2, `CapGate`, `StreamUX`, `GraphBM25`, `BitPack158` (**strictly `libc` + `libm` only**) |
| **Display & Shell** | `build/kira-compositor` | `src/compositor/` + `shell/` | `275,600 B` | DRM/KMS + Wayland + SDF Aluminium-glass compositor, FolioPin, SignpostRing, PipeWire/ALSA, `1920x1080` HiDPI shell |
| **Control Plane** | `build/kira-ctl` | `src/ctl/` | `298,472 B` | Live CLI (`w41-status`, `apple-audit`, hardware/Vulkan probe), W^X/sysctl audit, OTA |

All six binaries share minimal C11 primitives in `src/common/` (SHA-256, Ed25519, SipHash-2-4, `AF_UNIX` IPC framing, UTF-8).

## 2. Subsystem Architecture (Wave 41–42)

### 2.1 `kira-init`, `kira-pkg` & `kira-ctl` (Team 1 — Core & Security)
- **PID-1 Supervision (`src/init/`):** Mounts `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, preserves read-only SquashFS rootfs, supervises core daemons with exponential backoff, and reaps orphans via `waitpid()`.
- **Cryptographic Packages (`src/pkg/`):** Verifies SHA-256 payload digests and RFC 8032 Ed25519 signatures before transactional A/B activation.
- **Wave 41 Core Modules (`kira-ctl w41-status`):** Darling Mach port semantics, network policy FD mediation, trust-chain verification, coalition wait queues, casefold guard, and boot DAG orchestration.

### 2.2 `kira-compositor` & `shell/` (Team 2 — Aluminium-Glass UI)
- **Direct DRM/KMS & SDF Engine (`src/compositor/`):** Uses Linux UAPI DRM ioctls (`/dev/dri/card0`) with `/dev/fb0` and offscreen CI fallbacks, rendering anti-aliased SDF rounded glass panels and vector icons without X11/GTK/Qt.
- **Wave 42 Compositor Modules:** `N172 Kira-AluminiumShell`, `N155 Kira-FolioPin` (strictly bounded to `layout.work_area`), `N157 Kira-SignpostRing`, and `kira_w42_render_polish`.
- **`1920x1080` HiDPI Web Shell (`shell/`):** Local Node IPC bridge (`shell/server/kira_bridge.mjs`) driving Aluminium glass CSS (`w42_aluminium_glass.css`), Dynamic Island & Control Center (`w42_island_control.js`), Stage Manager & SpringBoard (`w42_stage_springboard.js`), and desktop apps (`w42_apps_polish.js`).

### 2.3 `kira-run` (Team 3 — Universal 6-OS Runtime)
Dispatches heterogeneous binaries through a unified isolation boundary (`PR_SET_NO_NEW_PRIVS`, `seccomp-BPF`, Landlock LSM, `O_NOFOLLOW` confinement):
- **`N160 Kira-AbiNamespace` (`src/runtime/abi/kira_abins.c`):** Isolated Darwin `dyld`, iOS AppEx, Win32 SxS, Android Bionic, and ELF namespaces with fail-closed `env_count` cap blocking `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` smuggling.
- **`N161 Kira-FaultBridge` (`src/runtime/abi/kira_fault_bridge.c`):** Maps Darwin Mach `EXC_*`, Windows SEH/NTSTATUS, and Linux POSIX/SEHOP/CET/GCS unwind semantics.
- **`N167-lite Kira-Dyld4Fixups` (`src/runtime/apple/kira_dyld4_fixups.c`):** Mach-O `dyld4` chained fixups (`ARM64E`/`PTR_64`), FairPlay fail-closed (`cryptid != 0` reject), and entitlement XML verification (rejecting `&` and `<!` entity/CDATA smuggling).
- **`N169 Kira-UringNetPipe` (`src/runtime/io/kira_uring_netpipe.c`):** `io_uring`/`epoll` backend selector (`SINGLE_ISSUER|DEFER_TASKRUN`), Landlock v6–v8 masking, and PipeWire SPA adaptive quantum (`128..1024`).
- **`N170 Kira-WaydroidART` (`src/runtime/android/kira_waydroid_art.c`):** Android 15/16 `binder-control` unmount UAF guard, 16 KiB (`16384 B`) ELF alignment verifier, linear `DRM_FORMAT_XRGB8888` `dma-buf` fallback, and `kira-android.slice` budgets.
- **`N171 Kira-CrOSMicroVM` (`src/runtime/vm/kira_cros_mvm.c`):** TPM 2.0 NV monotonic anti-rollback A/B slot FSM (resetting `vboot.verified` and `dm_verity_ok` on cap-gate/fallback) and PSI + `virtio-balloon` governor.

### 2.4 `kira-ai` (Team 4 — Local AI & Tool Safety)
Strictly links **only `libc.so.6` and `libm.so.6`** over the local `AF_UNIX` IPC bus:
- **GGUF v3 & KiraMCP v2:** Local on-device model inspection and structured JSON-RPC tool routing with zero cloud requirement.
- **Wave 42 Team 4 Modules (`./build/kira-ai --w42-status --json`):**
  - `V4 Kira-CapGate` (`src/ai/kira_w42_capgate.c`): Capability-scoped tool-call authorization gate.
  - `V6 Kira-StreamUX` (`src/ai/kira_w42_stream_ux.c`): Deterministic streaming token pacing and framing.
  - `V5 Kira-GraphBM25` (`src/ai/kira_w42_graph_bm25.c`): Local hybrid graph + BM25 context retrieval.
  - `V1 Kira-BitPack158` (`src/ai/kira_w42_bitpack158.c`): 1.58-bit ternary weight packing/unpacking.

## 3. Build, Security Gate & Bootable UEFI ISO Pipeline

- **Strict Compilation (`Makefile`):** `gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wall -Wextra -Werror -Iinclude` -> `0` warnings across GCC 12–15.
- **Security Gate (`scripts/kira-security-gate.sh`):** Static + live binary checks covering ELF hardening, `kira-ai` `DT_NEEDED` isolation, size cap (`<= 4.000 MiB`), and subsystem invariants (`214+` checks).
- **QA & Benchmarks (`make qa`, `make bench`):** `470/470` automated unit/integration/script checks + `6/6` binary benchmarks (`~649 ms`).
- **UEFI ISO (`.github/workflows/build-iso.yml` & `scripts/kira-build-iso.sh`):** Stages Debian Bookworm kernel/Mesa/PipeWire driver layer via `mmdebstrap`, installs `/system/bin/kira-*`, packs `zstd` `filesystem.squashfs`, and outputs `KiraOS-v0.1.0-alpha-x86_64-uefi.iso` (`~702.5 MiB`).
