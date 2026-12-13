# KiraOS Wave 45 — Team 4 Adversarial Security & Zero-Slop QA Audit

| Field | Value |
| :--- | :--- |
| **Audit Scope** | KiraOS Wave 45 (Teams 1–4 integration: Core Kernel/Security, C11 Compositor & Shell UI, Universal 5-Runtime ABI, KiraAI / KiraMCP v2) |
| **Owning Team** | Wave 45 Team 4 — KiraAI, Adversarial QA & Release Engineering |
| **Audit Date** | 2026-12-12 |
| **Methodology** | Threat modeling across 5 execution runtimes, sink-to-source taint auditing, binary/ABI gate inspection, fail-closed numerical & memory-safety review, and zero-slop release gating |
| **Release Posture** | Fail-closed; merge blocked on any open P0/P1 or failed binary/ABI/doc-integrity gate |

---

## 1. Adversarial Self-Q&A & Threat Model Across 5 Runtimes

### 1.1 Attacker Model & Trust Boundaries

KiraOS executes untrusted third-party workloads across five distinct ABI/container runtimes while simultaneously exposing local AI orchestration (`KiraMCP v2`) and a C11 compositor shell (`Aluminium-OS` / Continuity UI). Adversarial review assumes four concurrent threat actors:

1. **Hostile Workload / Bundle Attacker:** Supplies crafted `.app`/`.dmg`, `.ipa`, PE/DX12, APK, or ELF64 binaries designed to exploit loader parsers, GPU/surface sharing, or IPC marshaling.
2. **Indirect Prompt-Injection Attacker:** Embeds adversarial instructions inside web content, documents, clipboard/Continuity payloads, or tool outputs consumed by `KiraAI`, attempting to pivot into `KiraMCP v2` shell, network, or macOS-TCC sinks.
3. **Malformed Model / Tensor Attacker:** Supplies poisoned OCP MXFP4 scale factors (`E8M0 == 255`) or oversized MLA latent metadata to induce `NaN` propagation, integer overflow, or out-of-bounds KV-cache writes inside `W1`/`W3` inference kernels.
4. **Build/Packaging Drift & Slop Failure:** Host toolchain leakage (`glibc 2.38+` into Debian Bookworm `glibc 2.36` ISO), unstripped/bloated binaries, non-zero `.bss` state leakage, or silent layout regressions in the C11 compositor.

### 1.2 Five-Runtime Threat Matrix

| Runtime | Artifact & ABI Surface | Primary Isolation Boundary | High-Impact Escape / Abuse Vectors | KiraOS Fail-Closed Control |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | `.app` bundle, `.dmg` HFS+/APFS image, Mach-O (`LC_LOAD_DYLIB`, `LC_RPATH`, fat binaries), `IOSurface`, TCC | Mach-O loader validation, isolated surface handles, explicit TCC entitlement broker | Malformed `.dmg` mount traversal; `DYLD_INSERT_LIBRARIES` / `@rpath` hijacking; cross-process `IOSurface` ID guessing / framebuffer scrape; confused-deputy TCC abuse via `KiraMCP v2` | Strip/reject untrusted `DYLD_*` env vars; validate Mach-O load commands before map; bind `IOSurface` handles to unforgeable per-client capability tokens; gate all TCC-adjacent MCP sinks via `W4 Kira-CaMeLTaint` + `kira_w45_apple_ai_mcp` |
| **iOS** | `.ipa` ZIP archive, Darwin Mach-O ARM64, Darwin Seatbelt sandbox, `ExtensionKit` XPC extensions | App container root, Seatbelt profile, ExtensionKit process/entitlement boundary | Zip-slip during `.ipa` extraction; `ExtensionKit` XPC message type confusion or oversized Mach port/OOL descriptors; sandbox escape via shared App Group symlinks | Canonicalize and jail `.ipa` extraction paths (no `..`, no symlinks escaping container); enforce strict XPC schema + payload cap; disallow raw filesystem handles across ExtensionKit boundary |
| **Windows** | PE32+/COFF, DX12 (`vkd3d-proton` / Vulkan), Wine/Proton prefix & wineserver IPC | Per-app Wine/Proton prefix, isolated `drive_c`, DX12-to-Vulkan translation boundary, no host `/` symlink (`Z:\` restricted) | Path escape via default `Z:\` drive mapping; malformed PE import/relocation table parser OOB; DX12 root signature / descriptor heap OOB triggering host GPU hang or Vulkan driver crash | Disable or read-only-jail `Z:\` host mapping; strict PE section/directory bounds checks; isolate Proton prefixes per workload with Landlock/seccomp + GPU timeout/reset watchdogs |
| **Android** | `.apk` (ZIP/DEX/ELF JNI), Android Binder IPC, Waydroid LXC container & Wayland bridge | LXC user/mount/net namespaces, SELinux/seccomp inside Waydroid, Binder transaction validation | Malicious Binder `parcel` FD smuggling; Waydroid shared-folder symlink escape to host `$HOME`; APK signature/manifest spoofing; rogue Wayland client input/clipboard injection | Restrict Waydroid host mounts to dedicated non-exec staging dir; disable ambient host clipboard read for background Waydroid surfaces; enforce Binder FD allowlist and Wayland compositor focus gating |
| **Linux** | ELF64 (`PT_LOAD`, `DT_NEEDED`, `SHT_NOBITS`), Landlock LSM, `seccomp-bpf` | Landlock filesystem rulesets, `seccomp-bpf` syscall allowlist, non-root UID/GID & dropped capabilities | `io_uring` / `ptrace` / `userfaultfd` sandbox bypass; `GLIBC_2.38+` host ABI drift breaking Bookworm ISO boot; `LD_PRELOAD` / `RPATH` injection; uninitialized `.bss` cross-session residue | Deny `io_uring`, `ptrace`, `bpf`, `mount`, `unshare` in default `seccomp-bpf`; enforce `NO_NEW_PRIVS` + Landlock; Bookworm `glibc 2.36` hermetic build + `chroot` ABI gate + `0 B` `.bss` discipline |

### 1.3 Adversarial Self-Q&A (Cross-Runtime & System Boundaries)

**Q1 (macOS — `.app`/`.dmg`/Mach-O/IOSurface/TCC): Can a hostile `.dmg` or `.app` exploit the Mach-O loader or harvest screen/TCC data via `IOSurface` or `KiraMCP v2`?**
- **Attack Analysis:** A crafted `.dmg` can embed symlink loops or resource-fork traps; a Mach-O binary can abuse overlapping `LC_SEGMENT_64` ranges or `@loader_path` traversal; a guest process with raw `IOSurfaceID` enumeration could attempt to read another app's backing store; and an untrusted document viewed in a macOS app can attempt indirect prompt injection to invoke a `KiraMCP v2` tool holding TCC-backed permissions.
- **Required Invariant:** `.dmg` unpacking runs unprivileged with symlink-escape rejection. Mach-O segment ranges are checked for non-overlap and page alignment before mapping. `IOSurface` sharing uses per-session opaque capabilities rather than global sequential IDs. Any TCC-sensitive action (Screen Recording, Accessibility, Full Disk Access, Contacts/Photos) requires both an untainted control plane (`W4 Kira-CaMeLTaint`) and explicit `kira_w45_apple_ai_mcp` policy approval.

**Q2 (iOS — `.ipa`/Darwin sandbox/ExtensionKit): What stops a malicious `.ipa` extension from breaking out of its Darwin sandbox or escalating privileges over `ExtensionKit`?**
- **Attack Analysis:** `.ipa` archives are ZIP containers vulnerable to zip-slip (`../../`) and zip-bomb resource exhaustion. `ExtensionKit` hosts out-of-process extensions that communicate over XPC; if the host runtime trusts extension-supplied file paths, entitlements, or unbounded OOL buffers, the extension can pivot into host-side parsers.
- **Required Invariant:** `.ipa` extraction enforces strict uncompressed size caps, rejects absolute paths and `..` traversals, and verifies Mach-O code-directory hashes before execution. `ExtensionKit` brokers treat every extension as untrusted: capabilities are least-privilege, XPC messages are strictly schema-validated with bounded sizes, and host-side file access is mediated via pre-opened read-only descriptors rather than raw paths.

**Q3 (Windows — PE/DX12/Proton): Can a Windows PE binary running under Proton/DX12 escape the Wine prefix or DoS the KiraOS C11 compositor via GPU command submission?**
- **Attack Analysis:** Standard Wine/Proton prefixes map host `/` to `Z:\`, allowing any Windows payload to read `~/.ssh`, configs, or KiraOS state. Malformed DX12 shaders or infinite compute loops translated via `vkd3d-proton` can wedge the GPU queue and freeze the host compositor.
- **Required Invariant:** KiraOS Proton profiles remove unrestricted `Z:\` host access (exposing only an explicit per-app sandbox root), wrap `wineserver` and wine processes in Landlock + `seccomp-bpf`, and enforce Vulkan/DRM GPU hang recovery so a wedged DX12 workload is terminated without stalling the C11 compositor.

**Q4 (Android — APK/Binder/Waydroid): How are Binder IPC, Waydroid host bridges, and clipboard/input boundaries hardened against malicious APKs?**
- **Attack Analysis:** A hostile APK inside Waydroid can spam Binder transactions with malformed file descriptors, attempt symlink traversal through Waydroid's shared media directory, or sniff host clipboard contents synchronized across the Wayland bridge.
- **Required Invariant:** Waydroid executes inside unprivileged LXC namespaces with host directory sharing disabled by default (or scoped to an isolated `noexec,nosuid,nodev` exchange directory with symlink dereference blocked). Clipboard reads from Waydroid are gated on active window focus and explicit user paste intent, preventing silent background exfiltration.

**Q5 (Linux — ELF64/Landlock/seccomp): Why is `seccomp-bpf` alone insufficient, and what closes ABI/loader and kernel-surface gaps?**
- **Attack Analysis:** `seccomp-bpf` cannot inspect pointer-dereferenced filesystem paths (vulnerable to TOCTOU), while newer kernel interfaces (`io_uring`, `userfaultfd`, unprivileged `clone3`/`unshare`) frequently bypass syscall-level assumptions. Separately, host-built ELF64 binaries can silently acquire `GLIBC_2.38+` symbol versions that crash on Debian Bookworm (`glibc 2.36`).
- **Required Invariant:** Linux workloads combine Landlock (kernel-enforced path/FD access control) with a strict `seccomp-bpf` allowlist (blocking `io_uring_setup`, `ptrace`, `userfaultfd`, `bpf`, `kexec_load`, `mount`) and `PR_SET_NO_NEW_PRIVS`. All KiraOS native ELF64 binaries are built inside the Debian Bookworm `glibc 2.36` sysroot and verified by the `chroot` ABI gate before ISO assembly.

**Q6 (Cross-Runtime Continuity & Compositor Surface): Can an untrusted workload in one runtime spoof system UI chrome or hijack Continuity handoff?**
- **Attack Analysis:** If a client surface can position itself over the top bar / Dynamic Island or inject synthetic Continuity events, it can phish credentials or trigger privileged shell actions.
- **Required Invariant:** System shell layers (top bar, Dynamic Island, modal consent sheets) render on a reserved compositor layer with strict z-order and geometry exclusion enforced in the C11 compositor. Continuity payloads are tagged as untrusted data (`tainted`) before entering any `KiraAI` / `KiraMCP v2` pipeline.

---

## 2. P0 / P1 / P2 Findings & Mitigations in Wave 45

### 2.1 Findings Summary

| ID | Severity | Component / Wave Scope | Finding | Wave 45 Mitigation | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **W45-F01** | **P0** | `KiraMCP v2` / `W4` / `kira_w45_apple_ai_mcp` | Untrusted prompt-injection reaching shell, network, and macOS-TCC sinks | `W4 Kira-CaMeLTaint` data/control-flow taint enforcement + `kira_w45_apple_ai_mcp` capability & consent gate | **Mitigated (Gate-Enforced)** |
| **W45-F02** | **P0** | Build System / Live ISO / `glibc` ABI | Debian Bookworm (`glibc 2.36`) vs. host `glibc 2.38+` ISO ABI mismatch | Hermetic Bookworm container build + `chroot` ABI gate + CI live UEFI QEMU boot QA | **Mitigated (Gate-Enforced)** |
| **W45-F03** | **P1** | `W1` MXFP4 Kernels & `W3` MLA Attention | OCP MXFP4 `E8M0 == 255` NaN scale propagation & MLA latent dimension overflow | Fail-closed `E8M0 == 0xFF` guard in `W1` + checked overflow/bounds validation in `W3` | **Mitigated (Gate-Enforced)** |
| **W45-F04** | **P2** | Wave 45 Team 2 C11 Compositor UI | Top-bar Dynamic Island geometry overlap at 1920x1080 HiDPI | Caught & fixed in W45-T2 visual self-critique via layout reservation & bounding-box invariants | **Fixed & Verified** |

---

### 2.2 Detailed Finding Analysis

#### W45-F01 [P0] — Untrusted Prompt-Injection Reaching `KiraMCP v2` Shell / Network / macOS-TCC Sinks

- **Vulnerability Mechanics:**
  When `KiraAI` ingests untrusted external inputs (web pages, email/chat text, third-party files, Continuity clipboard payloads, or untrusted MCP tool outputs), an adversarial prompt can instruct the model to invoke `KiraMCP v2` tools with attacker-controlled arguments targeting:
  1. **Shell sinks:** arbitrary command execution, argument injection (`;`, `$(...)`, `--` flag smuggling), or environment variable tampering.
  2. **Network sinks:** SSRF to loopback/metadata endpoints, DNS/HTTP exfiltration of local secrets, or unapproved outbound connections.
  3. **macOS-TCC sinks:** unauthorized access to Screen Recording, Accessibility automation, Full Disk Access, Camera/Mic, or user data stores via Apple AI / Continuity bridges.
- **Wave 45 Mitigation:**
  1. **`W4 Kira-CaMeLTaint`:** Enforces capability-based provenance and taint tracking inspired by CaMeL (separating the privileged control-flow planner from untrusted data values). Every external input is tagged with an explicit provenance/taint label; tainted values are blocked from flowing into privileged sink parameters (shell argv, network destination hosts/URLs, filesystem paths outside sandbox, TCC entitlement scopes) unless explicitly declassified through a deterministic policy rule or human confirmation boundary.
  2. **`kira_w45_apple_ai_mcp`:** Implements a strict, deny-by-default macOS/Apple AI MCP capability broker. High-impact sinks require explicit capability grants, canonicalized argument validation (no shell interpolation; `execve`-style argv arrays only), egress allowlisting, and non-bypassable user consent for any TCC-protected resource.
- **Adversarial Verification Requirements:**
  - Indirect prompt-injection payloads embedded in untrusted documents/tool outputs attempting shell execution, `curl` exfiltration, or TCC read must be blocked with a deterministic taint-violation error before reaching the sink.
  - Multi-hop taint propagation (e.g., untrusted text -> variable assignment / summary -> tool call argument) must preserve taint bits without silent laundering.

#### W45-F02 [P0] — Debian Bookworm (`glibc 2.36`) vs. Host `glibc 2.38+` ISO ABI Mismatch

- **Vulnerability Mechanics:**
  Compiling KiraOS C11 binaries directly on a newer host distribution (`glibc 2.38+`, e.g., Ubuntu 24.04 or Debian Trixie/Sid) causes GCC/glibc headers to redirect standard C23-affected functions (`strtol`, `sscanf`, `strtoul`, etc.) to `GLIBC_2.38` symbol versions (`__isoc23_strtol@GLIBC_2.38`, `__isoc23_sscanf@GLIBC_2.38`). When those ELF64 binaries are packaged into the Debian Bookworm (`glibc 2.36`) live ISO rootfs, `ld-linux-x86-64.so.2` aborts immediately at process startup with `version 'GLIBC_2.38' not found`, causing unbootable compositor/daemon crash loops despite passing all host-side unit tests.
- **Wave 45 Mitigation:**
  1. **Hermetic Bookworm Container Build:** All release ELF64 binaries destined for the ISO are compiled and linked strictly inside a pinned Debian Bookworm (`glibc 2.36`) container toolchain, preventing host header/symbol contamination.
  2. **`chroot` ABI Gate:** Prior to SquashFS/ISO packaging, an automated gate inspects every target ELF binary inside the Bookworm `chroot` (`readelf --version-info` and `ldd`/dynamic loader resolution inside `chroot`) and hard-fails if any symbol requires `GLIBC_2.37` or newer, or if any shared object fails to resolve.
  3. **CI Live UEFI QEMU Boot QA:** The built ISO is booted end-to-end in CI under QEMU with OVMF UEFI firmware, verifying kernel boot, initramfs mount, Bookworm userland startup, C11 compositor launch, and daemon health checks without symbol-resolution crashes.
- **Adversarial Verification Requirements:**
  - Zero occurrences of `GLIBC_2.37`, `GLIBC_2.38`, `GLIBC_2.39`, or `GLIBC_2.40` in `readelf -V` across all 6 core binaries and companion libs.
  - Live UEFI QEMU boot reaches active graphical/compositor ready state within timeout with zero dynamic linker errors in journal/serial logs.

#### W45-F03 [P1] — OCP MXFP4 `E8M0 == 255` NaN Scale Propagation & MLA Latent Dimension Overflow

- **Vulnerability Mechanics:**
  1. **OCP MXFP4 `E8M0 == 255` NaN Scale Propagation (`W1`):** Per the OCP Microscaling Formats (MX) v1.0 specification, an `E8M0` shared block scale byte of `0xFF` (`255`) encodes `NaN`, not $2^{128}$. Naive C11 dequantization code that computes `(e8m0 - 127)` directly into IEEE-754 float32 exponent bits (`((uint32_t)e8m0) << 23`) or calls `ldexpf()` without special-casing `0xFF` silently converts a reserved `NaN` scale into `Inf`/`NaN` or poisons downstream attention/FFN accumulators across an entire layer, creating numerical corruption or DoS via crafted quantized weights.
  2. **MLA Latent Dimension Overflow (`W3`):** Multi-Head Latent Attention (MLA) allocates KV-cache compression buffers and latent projection workspaces proportional to `seq_len * (kv_lora_rank + qk_rope_head_dim)` and `n_heads * (qk_nope_head_dim + qk_rope_head_dim)`. Unvalidated model headers or sequence extensions can wrap 32-bit/unsigned integer multiplications, causing undersized buffer allocations followed by heap/arena out-of-bounds writes during attention projection.
- **Wave 45 Mitigation:**
  1. **`W1` Fail-Closed MXFP4 Scale Guard:** Explicitly checks `if (scale_e8m0 == 0xFFu)` prior to dequantization and SIMD FMA accumulation, rejecting poisoned blocks deterministically (fail-closed error status) rather than propagating `NaN` or undefined float exponents. Enforces 32-element block alignment and input length divisibility.
  2. **`W3` Fail-Closed MLA Dimension & Allocation Bounds:** Enforces strict upper bounds on `kv_lora_rank`, `qk_nope_head_dim`, `qk_rope_head_dim`, `v_head_dim`, `n_heads`, and `max_seq_len`, and performs all stride/byte-size calculations using overflow-checked arithmetic (`__builtin_mul_overflow` / `__builtin_add_overflow` or explicit `SIZE_MAX` division guards) before any allocation or pointer offset.
- **Adversarial Verification Requirements:**
  - Unit/fuzz tests injecting `E8M0 = 0xFF` at block index `0`, mid-tensor, and tail-block must return explicit failure without producing silent `NaN` outputs or crashes.
  - Crafted MLA configs with `kv_lora_rank = 0`, `kv_lora_rank = UINT32_MAX`, or `seq_len * dim > SIZE_MAX` must fail closed prior to allocation with zero OOB reads/writes under ASan/UBSan.

#### W45-F04 [P2] — C11 Compositor Top-Bar Dynamic Island Overlap

- **Vulnerability Mechanics:**
  In early Wave 45 Team 2 builds, the Dynamic Island pill (and expanded Continuity notification state) collided horizontally with adjacent top-bar status clusters at `1920x1080` HiDPI, causing occluded indicators, ambiguous pointer hit-testing, and visual polish degradation.
- **Wave 45 Mitigation:**
  Caught and fixed during Wave 45 Team 2 visual self-critique:
  - Enforced deterministic reserved-zone layout geometry between the left app menu, centered Dynamic Island bounding box, and right status cluster.
  - Added non-overlap invariant checks on bounding boxes in the C11 compositor layout/render pass and verified the rendered `1920x1080` HiDPI output across collapsed and expanded Dynamic Island states.
- **Adversarial Verification Requirements:**
  - For all supported top-bar states (idle pill, expanded Continuity activity, maximum status icon density), `left_cluster.x2 < island.x1` and `island.x2 < right_cluster.x1` must hold with positive horizontal margin.

---

## 3. Zero-Slop Verification Checklist

All items below are mandatory release gates for Wave 45 sign-off. A failure in any `MUST` gate blocks batch sync and release promotion.

### 3.1 Binary Budget, Memory & Dynamic Linking Gates

| Gate ID | Requirement | Target Threshold / Invariant | Verification Method |
| :--- | :--- | :--- | :--- |
| **ZS-01** | **6-Binary Combined Footprint** | Combined stripped size of the 6 core KiraOS C11 binaries `<= 4.000 MiB` (`<= 4,194,304` bytes; Wave 45 Team 2 verified baseline: `1.833 MiB`) | `stat -c %s <6 binaries>` summed and asserted `<= 4194304` |
| **ZS-02** | **Zero-`.bss` Static State Discipline** | `0 B` `.bss` (`SHT_NOBITS`) on all zero-`.bss` audited C11 modules/daemons to eliminate hidden mutable global state, cross-request residue, and uninitialized RAM bloat | `readelf -S <bin>` verifying `.bss` section size == `0x0` (or absent) |
| **ZS-03** | **Strict `DT_NEEDED` Allowlist** | Only approved Bookworm base runtime libraries appear in `DT_NEEDED`; zero accidental C++/Electron/Python/unapproved host library linkage | `readelf -d <bin> \| grep NEEDED` diffed against pinned allowlist |
| **ZS-04** | **`glibc 2.36` ABI Ceiling** | Maximum required `GLIBC_*` symbol version `<= GLIBC_2.36`; zero `GLIBC_2.37+` symbols; clean `ldd` resolution inside Bookworm `chroot` | `readelf -V <bin>` + `chroot <bookworm_rootfs> ldd <bin>` |
| **ZS-05** | **ELF Hardening Flags** | Full `RELRO` + `BIND_NOW`, `NX` (`GNU_STACK` non-executable), `PIE`, and stack smash protection enabled on all native ELF64 binaries | `readelf -lW` / `readelf -d` / `checksec` gate |

### 3.2 Security, Runtime & Numerical Integrity Gates

| Gate ID | Requirement | Target Threshold / Invariant | Verification Method |
| :--- | :--- | :--- | :--- |
| **ZS-06** | **Taint & MCP Sink Isolation (`W45-F01`)** | 100% block rate on indirect prompt-injection test suite targeting shell, network, and macOS-TCC sinks via `KiraMCP v2` | `W4 Kira-CaMeLTaint` & `kira_w45_apple_ai_mcp` adversarial regression suite |
| **ZS-07** | **MXFP4 & MLA Fail-Closed Bounds (`W45-F03`)** | Deterministic rejection of `E8M0 == 255` NaN scales in `W1` and overflow/OOB MLA dimensions in `W3`; zero ASan/UBSan findings | Sanitizer-enabled C11 unit & fuzz suite (`-fsanitize=address,undefined`) |
| **ZS-08** | **Live UEFI QEMU Boot QA (`W45-F02`)** | Bookworm ISO boots cleanly under OVMF UEFI in QEMU to active C11 compositor and healthy daemons with zero `ld.so` ABI faults | CI QEMU UEFI boot harness + serial/journal assertion |
| **ZS-09** | **Compositor Visual & Geometry Gate (`W45-F04`)** | Zero bounding-box overlap between top-bar clusters and Dynamic Island at `1920x1080` HiDPI across collapsed and expanded states | C11 layout invariant tests + headless screenshot visual diff |

### 3.3 Protected Documentation & Anti-Slop Hygiene Gates

| Gate ID | Requirement | Target Threshold / Invariant | Verification Method |
| :--- | :--- | :--- | :--- |
| **ZS-10** | **`Checks 97a/97b` Protected Docs Integrity** | Protected architecture, security, and governance documents pass `Check 97a` (existence, non-truncation, required section headers) and `Check 97b` (no unauthorized mutation, broken cross-references, or policy drift) | Automated `Checks 97a/97b` doc-integrity validator |
| **ZS-11** | **Zero Placeholder / Stub Slop** | Zero `TODO`, `FIXME`, `TBD`, `stub`, or `NDEBUG`-stripped `assert()` security checks in production C11 paths or shipped docs | Static grep / AST gate across `src/` and `docs/` |
| **ZS-12** | **Fail-Closed Error Paths** | Every parser (Mach-O, PE, ELF, ZIP/IPA/APK, MXFP4, MLA, MCP JSON/XPC) returns explicit error codes on malformed input without silent fallback or partial commit | Negative-input fuzz corpus + code audit sign-off |

---

## 4. Wave 45 Team 4 Sign-Off Criteria

Wave 45 is cleared for single-batch GitHub synchronization **only when**:
1. All **P0** (`W45-F01`, `W45-F02`) and **P1** (`W45-F03`) mitigations pass automated adversarial verification in CI with zero skipped tests.
2. **P2** (`W45-F04`) remains regression-free under `1920x1080` HiDPI layout checks.
3. All twelve Zero-Slop gates (**ZS-01** through **ZS-12**), including the `<= 4.000 MiB` 6-binary cap, `0 B` `.bss`, `DT_NEEDED` allowlist, Bookworm `glibc 2.36` `chroot` ABI gate, and **`Checks 97a/97b`** protected-doc verification, report **PASS**.
