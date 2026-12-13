# KiraOS Master Roadmap Ledger (`v0.1.0-alpha`)

**Version:** `v0.1.0-alpha`  
**Locked Date:** `2026-12-08`  
**Scope:** Permanent architectural ledger unifying local OS research archives, the 3-Layer Breakthrough Engine, and the PC/QEMU bootable ISO milestone plan.

---

## 1. Local Research Archive Inventory (2.4 GB / 394,852 Files)

KiraOS performs clean-room architectural study across four local historical OS corpora totaling **2.4 GB** and **394,852 files**. No legacy source code is copied; every studied subsystem yields documented design invariants, threat-model lessons, and failure-mode scar tissue.

| Archive | Era / Lineage | Primary Architectural Focus |
| :--- | :--- | :--- |
| `MS-DOS-main.zip` | DOS v1.25 / v2.0 / v4.0 (`v4.0-ozzie`) | Minimalist kernel footprint, FAT/filesystem simplicity, early multitasking & memory banking |
| `windows_nt_3_5` | Windows NT 3.5 (NT 3.x) | Executive/Kernel split, Object Manager, HAL, LPC, CSRSS, Security Reference Monitor |
| `win2k` | Windows 2000 (NT 5.0) | WDM/PnP, Job Objects, IOCP, DirectX, MSI, Uniscribe, Kerberos/SSPI |
| `nt5src` | Windows Server 2003 (NT 5.2) | Hardened executive, VSS shadow snapshots, WMI/ETW telemetry, RPC/LSASS defense-in-depth |

### Remaining High-Value Un-Studied Subsystems
1. **VSS Shadow Snapshots** — Writer/provider quiesce protocol, copy-on-write diff areas, and crash-consistent volume snapshotting.
2. **DirectX / WDM Zero-Copy Media** — Kernel streaming pin graphs, DMA surface sharing, and deterministic low-latency A/V pipelines.
3. **Uniscribe / Indic Shaping** — Complex-script OpenType `GSUB`/`GPOS` shaping, Devanagari matra/conjunct reordering, cluster-safe cursoring, and font fallback.
4. **Job Objects / IOCP** — Hierarchical CPU/memory/process accounting, kill-on-close containment, and lock-minimized completion-port I/O dispatch.
5. **MSI Transactional Rollback** — Two-phase install/commit scripting, rollback journaling, and self-healing file/state verification.
6. **WMI Telemetry** — Structured kernel/user provider schemas, low-overhead event tracing, and queryable health diagnostics.
7. **Kerberos / SSPI** — Pluggable security provider interfaces, scoped ticket delegation, and explicit mutual-authentication boundaries.
8. **MS-DOS `v4.0-ozzie`** — Preemptive multitasking DOS architecture, ultra-lean scheduler state, and strict byte-budget discipline.

---

## 2. The 3-Layer Breakthrough Engine

KiraOS does not clone legacy operating systems. Every major capability is synthesized through a three-layer architectural pipeline:

### Layer 1 — Archive Scar Tissue (1981–2003 Production Lessons)
- Extract proven abstractions (object namespaces, completion ports, transactional installers, quiesced snapshots, complex-script shaping) alongside decades of real-world failure modes (ambient privilege abuse, DLL/package drift, compositor stalls, parser memory corruption).
- Encode every extracted lesson as an explicit invariant in C11 headers and automated regression/security gates.

### Layer 2 — 2026 Cross-OS & On-Device AI Frontier
- Pair Linux 6.14+ kernel primitives (`/dev/ntsync`, Landlock ABI v6 IPC scoping, `io_uring`, `binderfs`, `memfd`/DMA-BUF, seccomp-BPF) with Wayland/DRM/Mesa, Proton/Waydroid runtimes, and deterministic local AI.
- Embed bounded, verifiable on-device inference inside `kira-ai` (`kira_spec_ngram_drafter_t` n-gram speculative decoding, `kira_vec_rescore_int8_pread` int8 `pread` vector rescoring, and `kira_gguf_validate_histogram` GGUF histogram validation).

### Layer 3 — KiraOS-First Novel Inventions
1. **Intent-Bound Semantic Capability Tokens**
   - Replace ambient user privileges with short-lived, cryptographically attested tokens scoped to explicit user or agent intent.
   - Enforced jointly across Landlock ABI v6, seccomp-BPF (with x32 rejection), and `kira-ai` policy mediation.
2. **Predictive Time-Travel Shadow FS**
   - Combine VSS-style transactional quiesce and MSI rollback semantics with lightweight local risk prediction to trigger automatic pre-mutation snapshots and instant, verifiable rollback.
3. **Zero-Copy AI-Native Compositor Layer**
   - Merge WDM/DirectX DMA buffer discipline with Wayland/DRM scanout so `kira-shell` and `kira-ai` share structured semantic scene graphs with zero pixel-readback latency.
4. **First-Class Indic / Devanagari Typography**
   - Native OpenType shaping, conjunct/matra integrity, and crisp HiDPI subpixel layout baked directly into the core `kira-shell` rendering stack from `v0.1.0-alpha` onward.

---

## 3. Concrete PC / QEMU Bootable ISO Milestone Plan

| Phase | Target Environment | Primary Boot / Runtime Owner | Exit Artifact |
| :--- | :--- | :--- | :--- |
| **Phase A** | Linux / WSL2 Host-Native | Host kernel + `make all` + live `kira-shell` | Verified `build/` daemons + Security Gate `FAIL=0` |
| **Phase B** | QEMU / KVM Virtual Machine | Linux 6.14+ kernel + initramfs + `kira-init` (PID 1) | `build/kiraos-qemu.img` + `make qemu-smoke` |
| **Phase C** | Bare-Metal x86_64 PC | UEFI/BIOS hybrid live/installer `.iso` | Signed `kiraos-v0.1.0-alpha-x86_64.iso` |

### Phase A — Linux / WSL2 Host-Native Bring-Up (`make all` + Live `kira-shell`)
- **Goal:** Reproducible, zero-warning C11 build of all core daemons and tools (`kira-init`, `kira-shell`, `kira-ai`, `kira-run`, `kira-pkg`) on standard Linux and WSL2 hosts.
- **Verification Gate:** `make all` compiles with zero warnings; `make qa` passes 100%; `scripts/kira-security-gate.sh` (Checks 1–47+) passes with `FAIL=0`; live `kira-shell` and `kira-ai --selftest` execute natively.
- **Exit Artifact:** Host-runnable `build/` toolchain and verified regression/security gate ledger.

### Phase B — QEMU-Bootable Kernel + Initramfs + `kira-init` PID-1
- **Goal:** Boot KiraOS inside QEMU/KVM as an independent OS image with `kira-init` owning PID 1.
- **Core Stack:**
  - Hardened Linux 6.14+ kernel config (`CONFIG_NTSYNC`, Landlock ABI v6, `binderfs`, VirtIO-GPU/Input/Blk/Net, zram).
  - Minimal reproducible `initramfs` mounting root/overlay, launching `kira-init` as PID 1, bringing up `KiraBus`, security policies, and `kira-ai`.
- **Verification Gate:** Headless QEMU boot smoke test asserts PID-1 `kira-init` readiness, daemon supervision recovery, IPC health, and `kira-ai --selftest` exit 0 inside the guest VM.
- **Exit Artifact:** `build/kiraos-qemu.img` + `vmlinuz` + `initramfs.cpio.zst` with automated `make qemu-smoke`.

### Phase C — Bare-Metal PC Bootable `.iso` (Wayland / DRM / Mesa / Proton / Waydroid)
- **Goal:** Ship a real hardware-bootable UEFI/BIOS hybrid live & installer `.iso` for modern x86_64 PCs.
- **Core Stack:**
  - Native DRM/KMS + Mesa (Vulkan/OpenGL) driving the full `kira-shell` Wayland compositor with zero-copy scanout and Indic/Devanagari typography.
  - Gaming & cross-OS compatibility: Proton/Wine with `/dev/ntsync` auto-negotiation and `<= 2 GiB` shader replay caps; Waydroid Android runtime over isolated `binderfs` (`max <= 8`) and split-privilege Wayland socket.
  - Transactional OS image & package updates (`kira-pkg` signed certs + Predictive Time-Travel Shadow FS rollback).
- **Verification Gate:** UEFI QEMU+OVMF and bare-metal hardware boot tests validating GPU compositor frame pacing, network/audio bring-up, Proton/Waydroid launch, and atomic rollback recovery.
- **Exit Artifact:** Signed, reproducible `kiraos-v0.1.0-alpha-x86_64.iso` with SHA-256 manifest.

---

## 4. Governance & Security Gate Invariant

- Version string remains strictly `v0.1.0-alpha` until Phase C bare-metal `.iso` verification gates pass.
- Every architectural wave must land with unit/selftest coverage and a corresponding check in `scripts/kira-security-gate.sh` (Check 47 verifies Team 4 Wave 19 AI engine invariants and the permanence of this roadmap ledger).
- No subsystem from Section 1 may be marked complete without an audit record, clean-room C11 implementation, and passing security gate check.
