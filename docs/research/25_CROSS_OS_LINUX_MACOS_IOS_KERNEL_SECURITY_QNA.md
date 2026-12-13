# Study 25: Cross-OS Kernel, Security & Immutable Storage (Linux 6.12+, macOS XNU/SSV/SIP, iOS Secure Enclave, Fuchsia/bootc/NixOS)

**Date:** 2026-12-08 | **Target:** KiraOS `v0.1.0-alpha` | **Mode:** Live Internet Deep Research + Peer-Reward Synthesis (`0–100`)

---

## 1. Peer-Critiqued Reward Scoreboard (Top Actionable Patterns)

| Rank | Clean-Room Pattern | Source OS | KiraOS Target Modules | Peer Reward Score | Over-Engineering Rejected |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **1** | **Dual-Class TPM2 Keybag & 10s Post-Lock Zeroization** (`CLASS_COMPLETE` + `CLASS_AFTER_FIRST_UNLOCK`) | iOS Secure Enclave | `kira_tpm2`, `kira_vault`, `kira_passkey_ecdsa` | **94 / 100** | Custom Curve25519 Class-B write-while-locked FS |
| **2** | **Atomic Verity-Sealed Snapshot / `composefs` Generation Rollback** | macOS SSV + `bootc`/NixOS | `kira_ota`, `kira_oci_image`, `kira_store`, `kira_btrfs` | **94 / 100** | Full OSTree repo or Nix evaluator in C11 |
| **3** | **ABI-Probed Landlock v4–v6 Sandbox** (TCP + `IOCTL_DEV` + Signal/Abstract-Unix Scoping) | Linux 6.12+ | `kira_landlock`, `kira-run` | **92 / 100** | Custom BPF-LSM policy compiler |
| **4** | **Restricted `SINGLE_ISSUER | DEFER_TASKRUN` `io_uring` + On-Demand `scx_lavd`** | Linux 6.12+ (`sched_ext`) | `kira_iouring`, `kira_gamemode`, `kira-init` | **88 / 100** | `IORING_SETUP_SQPOLL`, custom BPF scheduler |
| **5** | **Manifest-Driven FD Capability Passing & Focus-Driven Cgroup v2 Jetsam** | Fuchsia/Zircon + iOS Jetsam | `kira-init`, `kira_cgroupv2` | **88 / 100** | Microkernel rewrite or full `runningboardd` broker |

---

## 2. Verified Cross-OS Architectural Findings & Sources

- **Linux 6.12+ (`io_uring`, Landlock v4–v6, EEVDF/`sched_ext`)**:
  - Landlock ABI v4 filters TCP bind/connect, ABI v5 gates `ioctl(2)` on devices (`LANDLOCK_ACCESS_FS_IOCTL_DEV`), and Linux 6.12 ABI v6 adds `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` and `LANDLOCK_SCOPE_SIGNAL` ([Linux Landlock Docs](https://docs.kernel.org/userspace-api/landlock.html), [landlock(7)](https://man7.org/linux/man-pages/man7/landlock.7.html)).
  - `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` + `IORING_REGISTER_RESTRICTIONS` is the secure, cache-local event-loop default; `SQPOLL` should be avoided for untrusted tasks ([io_uring_setup_flags(7)](https://man7.org/linux/man-pages/man7/io_uring_setup_flags.7.html), [io_uring Security](https://kernel-internals.org/io-uring/security/)).
  - `sched_ext` hot-loads verifier-checked BPF schedulers (like Valve/Meta's `scx_lavd` for low-latency gaming) with kernel watchdog auto-revert to EEVDF ([Igalia scx_lavd](https://blogs.igalia.com/changwoo/sched-ext-a-sketch-of-the-scx-lavd-scheduler-part-3/)).
- **macOS (Darwin/XNU, SSV, APFS, SIP)**:
  - Signed System Volume (SSV) boots from an immutable APFS snapshot whose data + metadata are recursively SHA-256 sealed ([Apple SSV Security](https://support.apple.com/en-in/guide/security/secd698747c9/web)); SIP restricts even `root` from modifying `/System` or `/usr` ([Apple SIP](https://support.apple.com/guide/security/system-integrity-protection-secb7ea06b49/web)).
- **iOS (Secure Enclave, Data Protection, Jetsam)**:
  - `NSFileProtectionComplete` discards class keys 10s after lock while `CompleteUntilFirstUserAuthentication` stays unlocked for background daemons ([Apple Data Protection](https://support.apple.com/en-in/guide/security/secb010e978a/web)). Jetsam tracks per-process and coalition limits under memory pressure ([Apple Jetsam Reports](https://developer.apple.com/documentation/xcode/identifying-high-memory-use-with-jetsam-event-reports)).
- **Fuchsia/Zircon, `bootc` (`composefs`), NixOS**:
  - Zircon enforces zero ambient authority via monotonically attenuated `zx_handle_t` rights ([Zircon Handles](https://fuchsia.dev/fuchsia-src/concepts/kernel/handles)). `bootc` seals OCI image layers into EROFS/`composefs` referencing `fs-verity` digests ([bootc-composefs](https://bootc.dev/bootc/bootc-composefs.7.html), [RHEL Cryptographic Sealing](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/install-understanding_cryptographic_sealing_of_bootc_images)).

---

## 3. Deep Self-Q&A for KiraOS `v0.1.0-alpha`

1. **Q: How do we get iOS-grade locked-device secret protection on standard PC hardware?**
   **A:** Seal a dual-class keybag in `kira_tpm2` (TPM2 PCRs + user passphrase KDF): `CLASS_COMPLETE` wipes `kira_vault` / `kira_passkey_ecdsa` keys from RAM 10 seconds after session lock, while `CLASS_AFTER_FIRST_UNLOCK` permits background daemons to run safely.
2. **Q: Should `kira-pkg` adopt Nix-style ELF `RPATH` rewriting or `bootc`/`composefs` immutable generations?**
   **A:** Use `bootc`/`composefs` + `kira_store` deduplication with standard FHS `/usr` inside read-only verified generations. Global `patchelf` rewriting breaks third-party Linux and Proton binaries.
3. **Q: How should `kira-init` bring Fuchsia capability safety and iOS Jetsam to Linux?**
   **A:** Pass pre-opened, least-privilege FDs (`O_RDONLY`, sealed `memfd`, scoped `AF_UNIX`) at spawn via declarative manifests + Landlock ABI v6+, and map compositor focus state into cgroup v2 `memory.high` + `oom_score_adj` tiers so background apps reclaim before focal apps under Linux PSI pressure.
