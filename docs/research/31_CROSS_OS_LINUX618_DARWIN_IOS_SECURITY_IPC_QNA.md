# Study 31: Cross-OS Live Internet Frontier — Linux 6.13–6.18+, macOS Darwin/APFS/BPF-LSM & iOS BlastDoor/Lockdown (`v0.1.0-alpha`)

**Wave:** Research Wave 11 (10-Agent Cross-OS Live Internet Deep Research, 8 Researchers + 2 Peer-Reward Critics)  
**Date:** December 8, 2026 | **Clean-Room Policy:** Upstream documentation & clean-room C11 architecture only; zero proprietary code copied.

---

## 1. Live Web-Grounded Frontier Summary

### A. Linux 6.13–6.18+ Kernel Frontier (`mseal`, `pidfd`/`statmount`, `DAMON`, `iou-zcrx`)
- **`mseal(2)` Permanent VMA Sealing:** 64-bit-only, idempotent until `execve`/exit ([docs.kernel.org/userspace-api/mseal.html](https://docs.kernel.org/userspace-api/mseal.html)); blocks `munmap`/`mprotect`/`mremap`/destructive `madvise` with `-EPERM`, though `/proc/self/mem` (`FOLL_FORCE`), `ptrace`, and `userfaultfd` still bypass RO mappings unless blocked via `PR_SET_DUMPABLE=0` + seccomp. Linux 6.15+ added `CONFIG_MSEAL_SYSTEM_MAPPINGS` ([Phoronix](https://www.phoronix.com/news/Linux-6.15-MSEAL-System-Mapping)). Critical Dec 2026 fix: [CVE-2026-143560](https://www.cve.org/CVERecord?id=CVE-2026-143560) (`mseal`+`userfaultfd`+`brk` wedge, fixed in `6.18.67` / `7.3.8`).
- **Zero-`/proc` `pidfd` + `statmount(2)`/`listmount(2)`:** Linux 6.13 added `STATMOUNT_FS_SUBTYPE` (FUSE disambiguation) and `STATMOUNT_OPT_ARRAY`; Linux 6.15 added `STATMOUNT_MNT_UIDMAP`/`SUPPORTED_MASK`; Linux 6.18 added `req.mnt_ns_fd` for direct foreign mount-namespace audits via `ioctl(pidfd, PIDFD_GET_MNT_NAMESPACE)` ([statmount(2)](https://man7.org/linux/man-pages/man2/statmount.2.html), [listmount(2)](https://man7.org/linux/man-pages/man2/listmount.2.html), [LWN `PIDFD_GET_INFO`](https://lwn.net/Articles/992991/)). `6.18.66` closed cross-pidns fd leaks ([CVE-2026-143175](https://nvd.nist.gov/vuln/detail/CVE-2026-143175)) and `PIDFD_GET_INFO` reap races ([CVE-2026-99839](https://www.cve.org/CVERecord?id=CVE-2026-99839)).
- **`DAMON_RECLAIM` & `iou-zcrx`/`dmabuf`:** Linux 6.15+ added `autotune_monitoring_intervals` and PSI-bounded reclaim (`quota_mem_pressure_us`) ([DAMON Reclaim Docs](https://docs.kernel.org/admin-guide/mm/damon/reclaim.html)). `IORING_REGISTER_ZCRX_IFQ` + `IORING_ZCRX_AREA_DMABUF` ([iou-zcrx Docs](https://docs.kernel.org/networking/iou-zcrx.html)) targets 200G datacenter NICs with L4 header-data split and breaks loopback/consumer Wi-Fi.

### B. macOS Darwin / XNU / APFS / Metal Frontier
- **APFS Firmlinks & CoW Clones:** APFS firmlinks (`com.apple.fs.firmlink`) provide bidirectional `..` traversal between RO System and RW Data volumes ([WWDC19 710](https://developer.apple.com/videos/play/wwdc2019/710/)); `clonefile(2)` strips setuid/setgid and defers `ENOSPC` to writeback. Linux clean-room equivalents: `open_tree(OPEN_TREE_CLONE|AT_RECURSIVE)` + `move_mount(2)` ([open_tree(2)](https://man7.org/linux/man-pages/man2/open_tree.2.html)) and `ioctl(FICLONE)` ([ioctl_ficlonerange(2)](https://man7.org/linux/man-pages/man2/ioctl_ficlonerange.2.html)).
- **ESF vs. Linux `BPF_PROG_TYPE_LSM`:** macOS Endpoint Security (`ES_EVENT_TYPE_AUTH_EXEC`) pays a synchronous userspace upcall with strict deadlines ([Apple ESF](https://developer.apple.com/documentation/endpointsecurity/es_event_type_auth_exec)). Linux `BPF_PROG_TYPE_LSM` (`lsm.s/bprm_check_security`) verifies `bpf_get_fsverity_digest()` in-kernel in nanoseconds ([Kernel BPF fs_kfuncs](https://docs.kernel.org/bpf/fs_kfuncs.html)).
- **XNU Mach Port Guard & PAC vs. Linux C11 CFI:** `pidfd_open(2)` + sealed `memfd_create(2)` eliminate integer handle reuse; GCC 15+ `-mbranch-protection=standard` (AArch64 PAC+BTI+GCS) and `-fcf-protection=full` (x86_64 CET) plus `prctl(PR_PAC_RESET_KEYS)` give ~1% overhead hardware CFI ([AArch64 PAC](https://docs.kernel.org/arch/arm64/pointer-authentication.html), [GCC 15 Changes](https://gcc.gnu.org/gcc-15/changes.html)).

### C. iOS / iPadOS BlastDoor, Lockdown Mode & SpringBoard Frontier
- **BlastDoor:** Isolates untrusted message/media/PDF parsers in a compute-only sandbox (`no dynamic-code-generation`, no network, delegated file extensions) with `POSIX_SPAWN_RESLIDE` and exponential crash throttling (`10s` -> `1200s`) to defeat ASLR crash oracles ([Apple Platform Security: BlastDoor](https://support.apple.com/en-in/guide/security/secd3c881cee/web), [Project Zero iMessage](https://projectzero.google/2021/01/a-look-at-imessage-in-ios-14.html)).
- **Lockdown Mode & SpringBoard:** Disables JIT, WebFonts, and locked-device USB data connections ([Apple Lockdown Mode](https://support.apple.com/en-in/105120)). SpringBoard `sceneDidEnterBackground` strips sensitive views before capturing switcher snapshots ([UIKit Background Prep](https://developer.apple.com/documentation/uikit/preparing-your-ui-to-run-in-the-background)). Private Cloud Compute (PCC) enforces hardware TEE attestation + transparency-log Merkle proofs + $k \le 4$ HPKE node caps ([Apple PCC Security](https://security.apple.com/documentation/private-cloud-compute/)).

---

## 2. Deep Self-Q&A (Clean-Room KiraOS Engineering Takeaways)

1. **Q: How does KiraOS get `mseal(2)` + `statmount(2)` security without breaking older developer kernels?**  
   **A:** Never hard-pin `6.18.67+` at build time. Seal only dedicated lifetime `mmap` arenas (never `malloc()` heaps) in `kira_vault`/`kira-init`, runtime-probe `SYS_mseal` and `SYS_statmount` with clean `ENOSYS` fallbacks, and pair `mseal` with `PR_SET_DUMPABLE=0` + seccomp-blocking `userfaultfd`/`ptrace`.
2. **Q: How should KiraOS replicate BlastDoor without Mach XPC or adding a 7th daemon?**  
   **A:** Fold `kira-blastdoor` into `kira-run --worker` using `AF_UNIX` `SOCK_SEQPACKET` + sealed `memfd` (`F_SEAL_WRITE|SHRINK|GROW|SEAL`), empty Landlock ruleset, `PR_SET_MDWE`, and `SECCOMP_RET_KILL_PROCESS`. Reuse a warm worker pool for trusted/local thumbnails (avoiding bursty `execve` jank), and force fresh `execve` + exponential crash backoff (`10s..1200s`) for untrusted network/external payloads.
3. **Q: Why did our Critics reject `C2` `iou-zcrx` and `C6` `kira-ai-attest`?**  
   **A:** `iou-zcrx`/`dmabuf` NIC Rx fails on loopback and consumer laptop Wi-Fi/GbE NICs (datacenter bloat). `C6`'s TEE/Merkle/HPKE cloud offload duplicates `N6` (`IB-HACT`) while requiring non-existent cloud TEE infrastructure, and global `PR_SET_MDWE` breaks desktop browsers/Electron/game launchers unless strictly opt-in (`KIRA_LOCKDOWN=1`).

---

## 3. Peer-Rewarded Proposals (`C1`–`C6`)

| ID | Proposal | Critic 1 / Critic 2 | Combined | Verdict & Exact Trim |
| :---: | :--- | :---: | :---: | :--- |
| **C5** | `kira-blastdoor` Compute-Only Parser | 86 / 84 | **85.0** | `BUILD_NOW` — Fold into `kira-run --worker`; warm pool for known, fresh `execve` for unknown |
| **C1** | `mseal(2)` RO Arena + Zero-`/proc` Mount Audit | 88 / 81 | **84.5** | `BUILD_NOW` — Runtime `ENOSYS` probe; audit on capsule spawn only |
| **C3** | `open_tree`/`move_mount` Firmlinks + `FICLONE` + `fs-verity` Gate | 84 / 76 | **80.0** | `BUILD_NOW` — Ship firmlinks + `FICLONE` (ext4 fallback); single-path `fs-verity` exec gate |
| **C4** | Global CFI/PAC Flags + Isolated `dxil-spirv` | 71 / 74 | **72.5** | `BUILD_NEXT` — Land CFI/PAC compiler flags now; drop `kira_upscale_desc_t` |
| **C2** | `DAMON_RECLAIM` + `iou-zcrx` NIC Rx | 54 / 44 | **49.0** | `DEFER_TRIM` — Cut `iou-zcrx` completely; benchmark 80-LOC `DAMON_RECLAIM` vs zram+MGLRU |
| **C6** | `kira-lockdown` + `kira-ai-attest` Cloud TEE | 38 / 38 | **38.0** | `REJECT` — Salvage only opt-in `KIRA_LOCKDOWN=1` + `KIRA_IPC_SCENE_QUIET` redaction |
