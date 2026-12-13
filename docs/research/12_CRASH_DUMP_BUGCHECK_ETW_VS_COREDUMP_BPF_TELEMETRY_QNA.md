# Subsystem 12: Crash Dumps, BugCheck & ETW vs Linux `pstore` / `coredump` / `eBPF` Ringbuf & KiraOS Telemetry

> **Clean-Room Research Provenance & Scope**
> This architectural study was produced under strict clean-room rules by inspecting high-level directory layouts and subsystem boundaries from archival MS-DOS 4.0 (`v4.0/src/DOS/CRIT.ASM`, `v4.0/src/H/ERROR.H`), Windows 2000 (`private/ntos/ke/bugcheck.c`, `private/ntos/io/dumpctl.c`, `private/ntos/ex/harderr.c`, `private/ntos/io/errorlog.c`), and Windows XP SP1 (`base/ntos/wmi/`, `base/wmi/`, `sdktools/trace/`, `sdktools/debuggers/drwatson/`) trees read in-memory via Python `zipfile` without extracting archives to disk. It cross-compares those fault and observability paradigms with modern Linux (`pstore`/`ramoops`, `coredump`, `eBPF` ringbuf) and the live **KiraOS `v0.1.0-alpha`** codebase (`src/kira_crash.c`, `src/kira_telemetry.c`, `src/kira_ring_mpsc.c`, `src/kira_ebpf_elf.c`, `src/kira_run.c`, `src/kira_init.c`, `src/kira_perm.c`, `src/kira_fs.c`). Zero proprietary source code, comments, identifiers, or struct definitions are reproduced.

---

## 1. High-Level Architectural Synthesis

Operating system fault handling and telemetry sit on a sharp fault-tolerance boundary: **the moment you most need diagnostic data is the moment memory, locks, filesystems, and security invariants are least trustworthy**. Across four decades of OS design, three distinct generations of crash and tracing architectures emerged:

### 1.1 From MS-DOS `INT 24h` to Windows NT BugCheck, Pagefile Dumps, ETW & Dr. Watson

- **MS-DOS Critical Error Handler (`INT 24h` — `DOS/CRIT.ASM`)**:
  - In real-mode MS-DOS, there was no kernel/user privilege split, no memory protection, and no non-volatile crash log. Hardware or media faults during a DOS syscall invoked interrupt `24h`, halting execution to prompt the human operator interactively (*"Abort, Retry, Fail?"*).
  - Because `INT 24h` ran inside a non-reentrant kernel stack while caller state was half-mutated, choosing *Abort* routinely leaked file handles and corrupted in-memory FAT buffers; there was no structured post-mortem artifact at all.
- **Windows NT BugCheck & Pagefile Crashdump (`ntos/ke/bugcheck.c`, `ntos/io/dumpctl.c`, `ntos/ex/harderr.c`)**:
  - NT replaced interactive kernel recovery with **fail-stop isolation**: unrecoverable kernel invariant violations halt all other CPUs via IPI, disable interrupts, display a stop code, and write a physical memory image (minidump, kernel dump, or full dump) through a **pre-allocated, dedicated crashdump storage miniport** directly onto the pre-mapped extents of the boot-volume pagefile—bypassing the normal filesystem, cache manager, and IRP stack that might itself be corrupted. On next boot, the Session Manager copies the raw pagefile sectors into a crash dump file.
  - Non-fatal kernel/system faults routed through a hard-error port (`ex/harderr.c`) to user-mode CSRSS, while user-mode unhandled exceptions were captured out-of-process by **Dr. Watson** (`sdktools/debuggers/drwatson/`), which attached as a post-mortem debugger (`AeDebug`) to record stack traces and full/mini user-memory dumps.
- **Windows NT WMI / ETW Lock-Free Per-CPU Tracing (`ntos/wmi/`, `base/wmi/`, `sdktools/trace/`)**:
  - To trace kernel and userland events at microsecond resolution without global lock contention, NT evolved WMI into **Event Tracing for Windows (ETW)**: controllers configure trace sessions, providers emit binary events into **per-CPU lock-free ring buffers** via atomic cursor increments, and a background logger flushes completed pages to `.etl` files or real-time consumers.

### 1.2 Linux `pstore`/`ramoops`, `coredump`, `eBPF` Ringbuf & KiraOS `v0.1.0-alpha`

Linux splits kernel crash persistence (`pstore`/`ramoops` + `kdump`), userland crash capture (`RLIMIT_CORE` / `core_pattern`), and high-rate tracing (`eBPF` `BPF_MAP_TYPE_RINGBUF`) into composable kernel primitives. Comparing MS-DOS, NT 5.x, Linux, and **KiraOS `v0.1.0-alpha`** honestly highlights both strong security defaults and un-wired userland modules:

| Diagnostic Layer | MS-DOS / Windows NT 5.x | Modern Linux Kernel Stack | KiraOS `v0.1.0-alpha` Actual State |
|---|---|---|---|
| **Kernel Panic Capture** | DOS `INT 24h` prompt -> NT BugCheck + dedicated crashdump miniport to pagefile | `pstore`/`ramoops` (EFI/NVRAM/reserved RAM) + `kdump` (`kexec` crash kernel) | `kira_fs.c` recognizes `pstore` as a virtual FS; relies on Linux `pstore`/serial console directly (no custom kernel dump driver) |
| **Userland Crash Capture** | Dr. Watson (`AeDebug`) attaching out-of-process to dump memory + stacks | `RLIMIT_CORE`, `PR_SET_DUMPABLE=0`, `core_pattern` pipe handler | **Live** `RLIMIT_CORE=0` enforced in `kira_run.c`; `kira_crash.c` implements structured text reports (`0600`, atomic rename) + POSIX signal handler, **not yet wired** into daemon `main()`s |
| **High-Rate Kernel Tracing** | NT `WMI`/`ETW` per-CPU lock-free buffers -> `.etl` binary logs | `eBPF` verifier + `BPF_MAP_TYPE_RINGBUF` (shared MPSC zero-copy ring) + `ftrace`/tracepoints | **Userland building blocks only**: `kira_ring_mpsc.c` (cache-line padded SPSC + Vyukov MPSC) and `kira_ebpf_elf.c` (4096-insn DAG verifier/interpreter) — no `bpf()` syscall loader yet |
| **Telemetry & Audit Rings** | NT Event Log + `tracelog`/`tracerpt` binary `.etl` pipeline | `journald` / Linux `auditd` / structured userland JSONL rings | **Partial**: `kira_telemetry.c` bounded ring + CSV/JSONL export (`fopen`, needs `0600` + `O_NOFOLLOW`); `kira_perm.c` bounded in-memory audit ring; `kira_init.c` logs `AUDIT` lines to `stderr` |

---

## 2. Eight Deep Self-Q&A Pairs

### Q1: Why did MS-DOS `INT 24h` ("Abort, Retry, Fail?") fail as an OS fault model, and what trade-offs did NT's BugCheck + pagefile dump introduce?

**Answer:**
MS-DOS's `INT 24h` assumed a single-user, single-tasking machine where a human could fix a missing floppy disk and resume execution mid-syscall. Once multitasking, virtual memory, and write-back caches arrived, pausing inside a half-completed kernel operation became untenable: continuing risked silent on-disk corruption, while aborting left shared kernel structures inconsistent.

Windows NT chose the opposite extreme—**strict fail-stop** (`KeBugCheck`). Writing the crash dump through a pre-initialized crashdump storage miniport directly to pre-resolved pagefile extents was a genuinely clever engineering solution because it avoided calling into the potentially corrupted filesystem or memory manager. However, that architecture carried heavy long-term maintenance costs:
1. **Duplicate Driver Surface**: Every storage controller vendor had to maintain a special polled-mode, non-paged dump miniport path that only executed during crashes—making it notoriously under-tested.
2. **Pagefile Coupling & Disk Footprint**: Crash dumps required a boot-volume pagefile at least as large as physical RAM for full dumps, conflicting with immutable, read-only, or small-flash appliances.
3. **Secret Exposure**: Full kernel dumps captured every decrypted TLS session key, credential cache, and user page in RAM as an unencrypted `.dmp` file on disk.

---

### Q2: How do Linux `pstore`/`ramoops` and `kdump` improve on NT's pagefile dump path, and what is the right fit for KiraOS `v0.1.0-alpha`?

**Answer:**
Linux decouples **lightweight panic persistence** from **full memory imaging**:
- **`pstore` / `ramoops`**: On kernel panic or oops, the kernel writes the last `dmesg` ring buffer (typically 64 KiB–1 MiB of stack traces, register dumps, and oops lines) into **UEFI NVRAM (`efi-pstore`)** or a **warm-reboot-preserved physical RAM region (`ramoops`)**. It requires zero storage drivers, works even when NVMe/block I/O or the root filesystem is completely dead, and is mounted automatically on the next boot at `/sys/fs/pstore`.
- **`kdump` (`kexec`)**: Only when deep kernel-developer post-mortem analysis is needed does Linux reserve a small crashkernel region (`crashkernel=256M`) to boot a secondary minimal kernel that reads `/proc/vmcore` using the *normal, well-tested* storage and network drivers.

- **KiraOS Reality Check**: `src/kira_fs.c` already classifies `pstore` as a standard virtual filesystem. For `v0.1.0-alpha`, KiraOS should enable `CONFIG_PSTORE`, `CONFIG_PSTORE_RAM`, and `CONFIG_EFI_PSTORE` in its kernel config, harvest `/sys/fs/pstore/*` into `0600` owner-only logs on boot inside `kira-init`, and clear the NVRAM/ramoops slots immediately so UEFI flash never fills up.

---

### Q3: Why are raw userland core dumps (and Dr. Watson full dumps) a severe secret-exfiltration hazard, and how does KiraOS's `RLIMIT_CORE=0` + `kira_crash.c` design mitigate it?

**Answer:**
A full userland core dump (Linux `core.<pid>` or Windows Dr. Watson `.dmp`) serializes a process's entire writable address space—including in-memory Ed25519 private keys, OAuth/bearer tokens, decrypted WireGuard/TLS session state, password buffers, and clipboard contents—onto persistent storage. If a crash collector stores dumps in a world-readable spool directory or uploads them automatically, a single forced `SIGSEGV` turns into a full credential dump.

KiraOS `v0.1.0-alpha` adopts the right security-first baseline:
1. **Zero Core Dumps by Default**: `src/kira_run.c` unconditionally enforces `setrlimit(RLIMIT_CORE, {0, 0})` in `apply_app_rlimits()` for every sandboxed app and audits it in `--inspect` and `--doctor`, preventing the kernel from ever writing raw heap/stack memory to disk.
2. **Metadata-Only Structured Crash Reports**: `src/kira_crash.c` records only bounded, redacted-by-design diagnostics—signal number/name, fault address (`si_addr`), PID/PPID/UID, kernel release, architecture, UTC timestamp, and up to 64 symbolized stack frames (`KIRA_CRASH_MAX_FRAMES`)—persisted with `0600` (`S_IRUSR | S_IWUSR`) permissions.
3. **Defense-in-Depth Gap**: Daemons handling sensitive keys (`kira-pkg`, `kira-init`, `kira-ai`, `kira-ctl`) should also call `prctl(PR_SET_DUMPABLE, 0)` at startup (blocking both core dumps *and* non-root `ptrace` attachment) and `madvise(addr, len, MADV_DONTDUMP)` on any secret key buffers.

---

### Q4: What concrete async-signal-safety and hardening bugs exist in `src/kira_crash.c` today?

**Answer:**
Inspecting `src/kira_crash.c` directly reveals a clean, self-contained C11 foundation (re-entrancy guard `g_in_crash_handler`, pre-cached `utsname` strings, custom `async_write_*` formatters, `SA_RESETHAND`, and `0600` atomic temp-file writes), alongside **four real gaps** that must be fixed before wiring `kira_crash_install_handlers()` into live KiraOS daemons:

1. **No Alternate Signal Stack (`sigaltstack` + `SA_ONSTACK`)**: `kira_crash_install_handlers()` sets `SA_SIGINFO | SA_RESETHAND` without `SA_ONSTACK`. If a daemon crashes from stack exhaustion (`SIGSEGV` on guard page), the kernel cannot push the signal frame onto the exhausted stack and terminates the process immediately—bypassing the handler entirely.
2. **Un-Warmed `backtrace()` Deadlock Hazard**: `kira_crash_signal_handler()` calls glibc `backtrace()` and `backtrace_symbols_fd()`. On glibc/Linux, the *first* call to `backtrace()` dynamically loads `libgcc_s.so.1` via `dlopen()`, which acquires internal loader/heap locks and is **not async-signal-safe**—risking deadlock if the crash occurred inside `malloc()` or the dynamic linker. Calling a dummy `backtrace()` once inside `kira_crash_install_handlers()` pre-loads `libgcc_s` safely before any crash.
3. **Missing `O_NOFOLLOW` on Crash File Creation**: Both `kira_crash_write_report_atomic()` (`O_CREAT | O_EXCL`) and `kira_crash_signal_handler()` (`O_CREAT | O_TRUNC`) omit `O_NOFOLLOW`, leaving a symlink-following risk if `output_dir` is ever shared; the handler should use `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` with a per-crash unique name.
4. **Un-Wired & Stale Version Constant**: `kira_crash_install_handlers()` is currently exercised only by unit tests (`tests/test_crash.c`), not yet called from `kira-init`, `kira-run`, `kira-ctl`, or `kira-ai`, and `KIRA_CRASH_OS_VERSION` still reads `"KiraOS v0.9.0"` instead of `"KiraOS v0.1.0-alpha"`.

---

### Q5: How does NT's out-of-process Dr. Watson (`AeDebug`) model compare to in-process `kira_crash.c` + `kira-init` supervision?

**Answer:**
Windows NT routed unhandled userland exceptions out-of-process to **Dr. Watson** (`sdktools/debuggers/drwatson/`) via the `AeDebug` registry hook because an in-process crash handler runs inside a potentially corrupted address space (corrupted heap, overwritten return addresses, or wedged locks). Out-of-process inspection (`ptrace` / `process_vm_readv` or Linux's `|/usr/lib/systemd/systemd-coredump` pipe) is strictly more resilient when a process dies from `SIGKILL` or severe stack corruption, **but** it requires a privileged helper with cross-process memory-read authority—re-introducing a high-value attack surface (CVE-prone ELF/DWARF parsing in a privileged context).

KiraOS `v0.1.0-alpha` gets the best balance by pairing two lightweight layers:
- **In-Process `kira_crash.c`** (hardened with `sigaltstack` + pre-warmed `backtrace()`) captures the symbolized stack trace and `si_addr` for recoverable fatal signals (`SIGSEGV`, `SIGABRT`, `SIGFPE`, `SIGBUS`, `SIGILL`) with zero extra privileges.
- **Out-of-Process `kira-init` Supervisor**: `src/kira_init.c` already tracks child exit codes, signal termination, restart cooldowns, and halt-on-crash-loop policy via `waitpid()`, emitting `AUDIT` events. Even if a daemon dies silently via `SIGKILL` or OOM-killer without running `kira_crash.c`, `kira-init` still records the authoritative termination signal and prevents restart storms.

---

### Q6: How does NT's lock-free per-CPU `WMI`/`ETW` tracing ring compare to Linux `eBPF` `BPF_MAP_TYPE_RINGBUF` and KiraOS's `kira_ring_mpsc.c`?

**Answer:**
Both ETW and Linux eBPF solved the same bottleneck: logging high-frequency kernel events without serializing all CPUs on a global mutex.
- **NT ETW (`ntos/wmi/`, `sdktools/trace/`)** allocates **per-CPU lock-free page rings**. Producers on CPU *N* bump a per-CPU pointer without cross-core cache-line bouncing, but consumers must later **merge-sort timestamps across all per-CPU streams** to reconstruct global event order—and variable-sized records still suffer memory waste when a buffer wraps or sits half-full on idle CPUs.
- **Linux `eBPF` Ring Buffer (`BPF_MAP_TYPE_RINGBUF`, Linux 5.8+)** improves on older per-CPU `BPF_MAP_TYPE_PERF_EVENT_ARRAY` buffers by providing a **single shared, memory-mapped MPSC ring** with **two-phase reserve/commit semantics** (`bpf_ringbuf_reserve()` -> populate -> `bpf_ringbuf_submit()`). Producers pay a brief atomic reservation (often faster than per-CPU memory bloat), events arrive in **strict global chronological order** without cross-CPU merge sorting, and `epoll()` wakes userland only when adaptive watermarks are crossed.

- **KiraOS Alignment**: `src/kira_ring_mpsc.c` already mirrors this exact architecture in userland C11:
  - Cache-line-aligned (`64 B`) **SPSC** (`kira_ring_spsc_t`) and **Vyukov-style MPSC** (`kira_ring_mpsc_t`) bounded rings with per-slot atomic sequence counters and **two-phase zero-copy `kira_ring_mpsc_reserve()` / `kira_ring_mpsc_commit()`** plus batch push/pop.
  - This makes `kira_ring_mpsc.c` ideal for intra-daemon userland event pipelines (e.g., compositor frame telemetry or MCP audit batching), while kernel-to-userland tracing should read Linux's native `BPF_MAP_TYPE_RINGBUF` directly via `mmap` + `epoll`.

---

### Q7: How should KiraOS harden its `0600` JSONL audit and telemetry rings across `kira_telemetry.c`, `kira_init.c`, and `kira_perm.c`?

**Answer:**
JSON Lines (JSONL / NDJSON) is a strong fit for KiraOS's local audit and telemetry rings: unlike NT's opaque binary `.etl` + MOF/TMF symbol decoding toolchain (`sdktools/trace/tracefmt`, `tracepdb`), JSONL is self-describing, appendable line-by-line, recoverable after a truncated crash write, and inspectable with standard Unix tools. However, `v0.1.0-alpha` has three concrete hardening gaps to close:

1. **Enforce `0600` + `O_NOFOLLOW` + Atomic Rename in `src/kira_telemetry.c`**: `kt_write_all_to_file()` currently calls `fopen(filepath, "wb")`, which inherits the caller's `umask` (often `0644`), follows symlinks, and truncates in place. Replace it with `open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)` + `fsync()` + `rename()`—matching `kira_ota.c` and `kira_pkg.c`.
2. **Persist `kira_init.c` & `kira_perm.c` Audit Rings to Bounded `0600` JSONL**: Today `kira_init.c`'s `kira_audit_log()` writes `AUDIT` records only to `stderr`, and `kira_perm.c`'s `kira_perm_audit_log_t` exists only in memory. Flushing both into a size-capped, rotating `0600` JSONL ring (e.g., `/run/kira/audit.jsonl`, 2×1 MiB rotation, `0700` parent dir) gives forensic persistence with bounded disk usage and zero unbounded log-fill DoS.
3. **Strict Non-Secret Schema**: Keep audit/telemetry schemas strictly to operational counters, timestamps, UID/PID, command/service names, and policy decisions—never logging raw command arguments, environment variables, or IPC payloads.

---

### Q8: What is the right architectural role for `src/kira_ebpf_elf.c`, and why must KiraOS avoid building a bespoke kernel tracing framework?

**Answer:**
`src/kira_ebpf_elf.c` implements a clean, deterministic 64-bit eBPF static DAG verifier (1..4096 instructions, R0..R10 checks, read-only R10 frame pointer, forward-only jumps, divide-by-zero/shift validation, mandatory `BPF_EXIT`), disassembler, and bounded userland interpreter. That is valuable as a **userland policy/filter evaluator and pre-flight bytecode validator**—not as a replacement for Linux's kernel eBPF subsystem.

Building a custom kernel tracing framework (analogous to re-implementing ETW's kernel provider registry, MOF schema compiler, and binary `.etl` pipeline from scratch) would be textbook over-engineering:
- Linux already ships a battle-tested **in-kernel eBPF verifier + JIT compiler**, `kprobes`/`tracepoints`/LSM hooks, and **`BPF_MAP_TYPE_RINGBUF`** with `unprivileged_bpf_disabled=1` (which `kira_ai.c`'s `kira_audit` tool already monitors).
- KiraOS should keep `kira_ebpf_elf.c` strictly for sandboxed userland filter evaluation and static pre-checks, and load a tiny, signed, CO-RE kernel eBPF program (only when `CAP_BPF` is present in a privileged telemetry daemon) to stream curated security/latency events into a `0600` JSONL ring via `BPF_MAP_TYPE_RINGBUF`.

---

## 3. Concrete Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

| Priority | Owner | Target KiraOS Files | Concrete Linux-Native Action (Zero Custom Kernel Tracer) |
|---|---|---|---|
| **P0** | **Team 1** | `src/kira_crash.c`, `include/kira_crash.h` | Register a static `sigaltstack()` (`SIGSTKSZ` + `SA_ONSTACK`), pre-warm `backtrace()` inside `kira_crash_install_handlers()`, add `O_NOFOLLOW` + `O_EXCL` on crash file opens, update `KIRA_CRASH_OS_VERSION` to `"KiraOS v0.1.0-alpha"`, and wire handlers into `kira-init`, `kira-run`, `kira-ctl`, and `kira-ai`. |
| **P0** | **Team 1** | `src/kira_telemetry.c` | Replace `fopen(filepath, "wb")` in `kt_write_all_to_file()` with `open(tmp, O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW \| O_CLOEXEC, 0600)` + `fsync()` + atomic `rename()` so exported JSONL/CSV rings never leak under permissive `umask` or symlink attacks. |
| **P1** | **Team 1** | `src/kira_init.c`, `src/kira_perm.c` | Back `kira_audit_log()` and `kira_perm_audit_log_t` with a size-capped rotating `0600` JSONL audit ring (`0700` dir, `O_NOFOLLOW`) and add a boot-time `/sys/fs/pstore` harvester in `kira-init` that archives panic oops logs to `0600` storage and clears NVRAM/ramoops slots. |
| **P1** | **Team 1** | `src/kira_pkg.c`, `src/kira_ai.c`, `src/kira_ctl_main.c` | Pair `kira_run.c`'s `RLIMIT_CORE=0` with `prctl(PR_SET_DUMPABLE, 0)` in all key-handling daemons and `madvise(..., MADV_DONTDUMP)` on Ed25519/token buffers. |
| **P2** | **Team 1 / 4** | `src/kira_ring_mpsc.c`, `src/kira_ebpf_elf.c` | Wire `kira_ring_mpsc.c` as the lock-free intra-daemon telemetry/audit batching bus feeding the `0600` JSONL writer; keep `kira_ebpf_elf.c` for userland filter pre-checks while delegating live kernel tracing to Linux `BPF_MAP_TYPE_RINGBUF` (gated by `CAP_BPF` and `unprivileged_bpf_disabled=1`). |

### Architectural Non-Goals (Over-Engineering to Avoid)
- **Never Dump Unredacted Core Files**: Never relax `RLIMIT_CORE=0` for general apps or persist raw process memory dumps containing keys, tokens, or user credentials; opt-in developer debugging belongs behind explicit, non-production `ptrace`/symbolized profiles.
- **Never Build a Bespoke Kernel Tracing or Dump Framework**: Never replicate NT's pagefile dump miniports or ETW's binary MOF/TMF/ETL stack; Linux `pstore`/`ramoops`, `ftrace`, and `eBPF` `BPF_MAP_TYPE_RINGBUF` already provide zero-copy, verifier-checked kernel observability.
- **Never Run Heap Allocations or Un-Warmed Dynamic Loads in Crash Handlers**: Keep signal-context crash capture strictly async-signal-safe (`sigaltstack`, pre-cached metadata, pre-warmed `libgcc_s`, raw `write()` syscalls).
- **Never Allow Unbounded Audit/Telemetry Disk Growth**: Every crash, telemetry, and audit sink must enforce fixed ring capacities or bounded file rotation with `0600` file / `0700` directory permissions.
