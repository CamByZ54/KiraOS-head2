# Study 45: Local Archive Wave 15 — Top 4 Clean-Room Breakthroughs (`N28` `KiraJobRing`, `N29` `KiraTxPkg`, `N32` `KiraRescue16K`, `N31` `KiraFastLPC`)

- **Wave:** Local Archive 3-Layer Research — Wave 15 (`N25`–`N32`)
- **Date:** 2026-12-09
- **Baseline:** KiraOS `v0.1.0-alpha` (6-binary pure C11: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; zero 7th daemon)
- **Methodology:** 3-Layer Clean-Room Synthesis (Layer 1: Local OS Source Archives in `gold_research/extracted/` → Layer 2: 2025–2026 Linux/OSS Frontier → Layer 3: KiraOS-First Novel C11 Invention), peer-scored (`0–100`) by 2 independent critics (`Critic A`: Security & Over-Engineering; `Critic B`: Performance & Maintainability).

---

## 1. `N28` `KiraJobRing` (`kira-run`) — **86.5 / 100** (`Critic A: 82`, `Critic B: 91`) — **`BUILD_NOW` (#1 Overall)**

### Layer 1: Local Archive Evidence (`nt5src-master.zip`)
- **`base/ntos/ps/psjob.c`:**
  - **Line 525 (Real Kernel Bug):** Tests `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` against `Job->JobFlags` instead of `Job->LimitFlags`, silently breaking kill-on-close guarantees in edge paths.
  - **Lines 834–844 (Premature Detach Race):** Sets `Job->CompletionPort = NULL` before draining final exit notifications, creating lost process-termination accounting.
- **`base/ntos/io/iomgr/complete.c`:** Uses lossy `NonPagedPool` mini-packets for IOCP job notifications—under memory pressure, critical exit events can drop without backpressure.
- **`base/ntos/ke/queueobj.c`:** Relies on a static `MaximumCount` LIFO queue for thread concurrency, which lacks dynamic pressure awareness (CPU/memory/IO stall feedback).

### Layer 2: 2025–2026 Frontier
- **Linux `cgroup.kill` & cgroup v2 freeze/kill semantics:** [Linux Kernel cgroup v2 Documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html) provides atomic subtree termination, hardened against race regressions such as [CVE-2026-100019](https://www.tenable.com/cve/CVE-2026-100019).
- **`PIDFD_GET_INFO` ioctl:** [LWN 992740](https://lwn.net/Articles/992740/) enables race-free exit status & credential queries directly from a `pidfd` without `/proc` PID-reuse races.
- **`IORING_OP_WAITID`:** [io_uring_prep_waitid(3)](https://man7.org/linux/man-pages/man3/io_uring_prep_waitid.3.html) allows asynchronous process reaping in `io_uring` on Linux `>= 6.7`.

### Layer 3: KiraOS-First Novel Design (`KiraJobRing` inside `kira-run`)
- **Dual-Channel Lifecycle Architecture:**
  1. **Mandatory Reap Table (Lossless):** Fixed-capacity C11 job slot table inside `kira-run` tracking `pidfd`, `cgroup_fd`, exit status, and lease-pipe fd—never drops a termination event even under OOM.
  2. **Drop-Oldest Telemetry Ring:** Lock-free SPSC ring buffer for non-critical UI/metric updates (CPU/RSS/PSI samples) so telemetry bursts never stall reaping.
- **Pipe-Lease Ownership:** `kira-run` holds the read-end of an inheritable `O_CLOEXEC`-cleared lease pipe per job; if `kira-run` crashes or closes the job handle, `cgroup.kill` fires atomically with zero `JobFlags`/`LimitFlags` confusion.
- **PSI-Gated Concurrency Cap:** Reads `/sys/fs/cgroup/.../cpu.pressure` and `memory.pressure` to throttle background batch jobs while reserving a guaranteed floor so core system jobs never starve.

### Critic Guardrails (Mandatory Before Implementation)
- Default event loop to **`epoll` + `pidfd`** (portable across all Linux 6.x kernels); gate `IORING_OP_WAITID` strictly behind runtime Linux `>= 6.7` capability probe.
- Keep mandatory reap state strictly separate from the drop-oldest telemetry ring.
- Cap PSI throttling floor (`>= 1` runnable slot for system/foreground jobs) to prevent priority-inversion starvation.

---

## 2. `N29` `KiraTxPkg` (`kira-pkg`) — **80.5 / 100** (`Critic A: 77`, `Critic B: 84`) — **`BUILD_NOW` (#2 Overall)**

### Layer 1: Local Archive Evidence (`nt5src-master.zip`)
- **`admin/darwin/src/engine/execute.cpp`, `script.cpp`, `iconfig.cpp`, `opcodes.h` (Windows Installer / MSI):**
  - **Unregister-Before-Replay Crash Window:** `.rbs` (rollback script) and `.rbf` (rollback backup) files leave a non-atomic window where a power loss during commit/unregister leaves the system half-mutated.
  - **Silent Rollback Error Swallowing:** Rollback opcodes swallow I/O failures, leaving orphan files and inconsistent registry state.
  - **`PendingFileRenameOperations` Split-Brain:** Deferred reboot renames decouple file state from metadata state across reboots.
  - **`SharedDLLs` Dual-Refcount Drift:** Manual reference counting drifts on aborted installs, causing premature deletion or permanent bloat.

### Layer 2: 2025–2026 Frontier
- **`bootc` 1.17.x & `composefs`:** [bootc Releases](https://github.com/containers/bootc/releases) demonstrate immutable content-addressed trees with atomic root switching and cryptographic verification.
- **`renameat2(RENAME_EXCHANGE)`:** [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html) enables single-syscall atomic directory swap; must pin parent `dirfd` (`O_DIRECTORY | O_NOFOLLOW`) to mitigate TOCTOU path-swap attacks (e.g., `CVE-2026-93753`).
- **Linux `fs-verity` UAPI Reality Check:** Stock Linux 6.12+ `fs-verity` supports **SHA-256 and SHA-512** (NOT BLAKE3).

### Layer 3: KiraOS-First Novel Design (`KiraTxPkg` inside `kira-pkg`)
- **Zero-Rollback-Script Atomic Generation Swap:**
  1. Stage new package generation into an immutable content-addressed store (CAS) keyed by **SHA-256** (SHA-NI hardware accelerated, 100% aligned with kernel `fs-verity`).
  2. Optionally use `ioctl(FICLONE)` fast-path on CoW filesystems (absorbed from cut `N25 KiraSnapVault`) with automatic hardlink fallback on ext4/tmpfs.
  3. `fsync()` every staged file, the staged generation directory, and the parent directory.
  4. Commit via pinned-`dirfd` `renameat2(parent_fd, "next", parent_fd, "current", RENAME_EXCHANGE)` followed by parent `fsync()`.
- **Zero Refcount Drift:** Garbage collection uses mark-and-sweep over reachable generation roots (`current`, `previous`, and open `/proc/*/fd` pins)—eliminating `SharedDLLs` refcount bugs permanently.

### Critic Guardrails (Mandatory Before Implementation)
- **Standardize on SHA-256** across CAS and `fs-verity` (do NOT use BLAKE3 for `fs-verity` in stock Linux 6.12+).
- **Drop blocking advisory `flock` quiescence** (or cap at `< 50 ms` non-blocking check): immutable hardlinked inodes already keep running `mmap()` binaries alive safely across `RENAME_EXCHANGE`.
- Enforce strict `fsync()` barrier order (`files` → `staging_dir` → `renameat2` → `parent_dir`) and pinned `dirfd`s.

---

## 3. `N32` `KiraRescue16K` (`kira-init`) — **78.0 / 100** (`Critic A: 85`, `Critic B: 71`) — **`BUILD_NOW` (#3 Overall, Trimmed Scope)**

### Layer 1: Local Archive Evidence (`MS-DOS-main.zip`)
- **`v4.0-ozzie/bin/DISK1/COMMAND.COM` (14,934 bytes) & `v4.0/src/CMD/COMMAND/{COMSEG,COMMAND1,COMMAND2,RUCODE,INIT}.ASM`:**
  - **Resident/Transient Split (`RESGROUP` / `TRANGROUP`):** Keeps a tiny, immutable resident core pinned in memory while reloading the transient shell only if checksum (`CHKSUM`) fails.
  - **`HALTMES` `COMSPEC` Deadlock:** When `COMSPEC` points to a corrupt or missing media path, `COMMAND.COM` halts the machine with `"Cannot load COMMAND, system halted"`—a classic single-point-of-failure trap.

### Layer 2: 2025–2026 Frontier
- **Initramfs Debug Shell TPM2/LUKS Bypass:** [oddlama.org TPM2 Bypass Analysis](https://oddlama.org/blog/bypassing-disk-encryption-with-tpm2-unlock/) shows that dropping to an unconstrained root rescue shell before extending TPM2 PCRs lets an attacker extract sealed disk keys.
- **UKI PCR-11 & UAPI.1 Automatic Boot Assessment:** [systemd Automatic Boot Assessment](https://systemd.io/AUTOMATIC_BOOT_ASSESSMENT/) defines atomic A/B boot-counter fallback without exposing a shell.

### Layer 3: KiraOS-First Novel Design (`KiraRescue16K` inside `kira-init`)
- **Pinned `< 16 KiB` `.kira_rescue` Section in PID 1:** Compiled with `-Wl,-z,now` and locked via `mlockall(MCL_CURRENT)` so even if rootfs vanishes or corrupts, PID 1 never page-faults on disk to enter recovery.
- **Zero-REPL 3-Key Raw-Syscall Menu:** Instead of a full shell (which is both bloat and a security bypass), displays a minimal raw-syscall console menu:
  - `[F]` Flip A/B boot slot (writes UAPI boot counter / slot marker)
  - `[R]` Clean reboot (`LINUX_REBOOT_CMD_RESTART`)
  - `[P]` Clean poweroff (`LINUX_REBOOT_CMD_POWER_OFF`)
- **Mandatory PCR-11 Lockout Before Prompt:** If `/dev/tpmrm0` is present, extends TPM2 PCR-11 with a rescue-mode cap *before* accepting any keystroke (making LUKS/vault keys un-unsealable in rescue mode); degrades gracefully with logged warning on non-TPM VMs.

### Critic Guardrails (Mandatory Before Implementation)
- Cut full interactive REPL entirely—ship ONLY the 3-key raw-syscall menu (`[F]`, `[R]`, `[P]`).
- Add a CI `nm` symbol-audit gate verifying zero external libc / PLT relocations inside `.kira_rescue`.
- Verify `-Wl,-z,now` + `mlockall(MCL_CURRENT)` in `kira-security-gate.sh`.

---

## 4. `N31` `KiraFastLPC` (`kira_ipc`) — **76.5 / 100** (`Critic A: 74`, `Critic B: 79`) — **`BUILD_NEXT` (#4 Overall)**

### Layer 1: Local Archive Evidence (`windows_nt_3_5_source_code-master.zip`)
- **`NT-782/PRIVATE/NTOS/LPC/{LPCINIT,LPCCONN,LPCCOMPL,LPCSEND,LPCRECV,LPCREPLY,LPCQUEUE,LPCCLOSE}.C`:**
  - **256-Byte `LpcpZone` 120-Second Global Stall:** Exhausting the global fixed-size LPC message zone stalls unrelated system services for up to 120 seconds.
  - **`LpcpDeletePort` Cross-Process Section Unmap Leak:** Calls unmap against `NtCurrentProcess()` rather than the peer process context during port teardown, leaking shared-section mappings.

### Layer 2: 2025–2026 Frontier
- **Linux `memfd` Sealing & `unix_gc()` `SCM_RIGHTS` CVEs:** Recent kernel vulnerabilities (`CVE-2026-23394`, `CVE-2026-98289`) highlight `SCM_RIGHTS` fd-passing cycle hazards in `unix_gc()`.
- **Rust-Only Binder in Linux 7.4:** [Phoronix Linux 7.4 Char-Misc](https://www.phoronix.com/news/Linux-7.4-Char-Misc) reinforces keeping KiraOS IPC in pure userspace C11 over standard Linux primitives rather than custom kernel modules.

### Layer 3: KiraOS-First Novel Design (`KiraFastLPC` inside `kira_ipc`)
- **Per-Peer Bounded SPSC Slab Ring (`memfd` + `eventfd`):** Eliminates global zone contention (no `LpcpZone` 120s stall) and keeps teardown strictly per-peer (unmaps only the peer's ring fd on `EPOLLHUP`).
- **Mandatory Full `memfd` Sealing:** Every ring `memfd` must verify `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL` (for immutable payload transfers) or strictly copy-before-validate for mutable SPSC rings.
- **Copy-Before-Validate Discipline:** Copies message header and payload into private heap/stack RAM *before* parsing length/type fields, defeating double-fetch TOCTOU races without fake shared-memory MACs.

### Critic Guardrails (Mandatory Before Implementation)
- Remove shared-memory SipHash integrity checks (security theater against a malicious writer who shares the page); use **CRC32C** for accidental corruption detection and **server-keyed SipHash** strictly for opaque capability handle cookies.
- Ship the simple per-peer SPSC slab ring first; defer multi-producer lock-free arenas until benchmarks prove contention.
