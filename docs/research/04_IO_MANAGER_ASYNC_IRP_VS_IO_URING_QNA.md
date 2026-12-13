# Subsystem 04: I/O Manager, Asynchronous IRPs, Layered Driver Stacks & Completion Ports vs Linux `io_uring` / `epoll`

> **Clean-Room Research Provenance & Scope**
> This architectural study was produced under strict clean-room rules by examining high-level module boundaries, control-flow invariants, and failure modes from the Windows 2000 and Windows XP SP1 I/O Manager (`ntos/io/iosubs.c`, `complete.c`, `read.c`, `write.c`, `devctrl.c`, `misc.c`, `objsup.c`, `ioverifier.c`, and XP's `iomgr/cancelapi.c`) read directly in-memory via Python `zipfile` from archival ZIP containers, cross-compared with modern Linux `io_uring`/`epoll` primitives and the live **KiraOS `v0.1.0-alpha`** userland codebase (`src/kira_iouring.c`, `src/kira_evloop.c`, `src/kira_nvme_io.c`, `src/kira_ai.c`, `src/kira_init.c`, `src/kira_wine.c`, `src/kira_steam_compat.c`). Zero proprietary source code, verbatim comments, or private structure definitions are reproduced.

---

## 1. High-Level Architectural Synthesis

Operating-system I/O architectures diverge around two foundational design choices: **(1) whether asynchronicity is packet-driven across every device and file from the ground up or layered over file-descriptor readiness**, and **(2) how completion notifications cross the kernel/user boundary without thrashing worker threads or copying buffers**. Comparing Windows NT's I/O Manager with Linux's `epoll` / `io_uring` and **KiraOS `v0.1.0-alpha`** exposes three distinct architectural paradigms.

### 1.1 Windows NT I/O Manager — Packet-Driven Proactor & Layered Device Stacks

From its original design, the Windows NT I/O Manager (`ntos/io/`) unified filesystem, storage, network, and device I/O under a **packet-driven asynchronous proactor**:

- **I/O Request Packets (IRPs) & Per-Layer Stack Locations**:
  - Every I/O operation (read, write, device control, flush, PnP/power) is represented by a kernel-allocated packet carrying a fixed header plus an array of stack locations sized to the target device stack's `StackSize`.
  - Each driver reads its current stack slot, optionally registers a completion routine, advances the stack pointer, and forwards the packet downward (`IoCallDriver`). When a lower driver finishes hardware or cache work, it calls `IoCompleteRequest`, unwinding completion routines upward in reverse order—frequently at elevated interrupt-dispatch priority (`DISPATCH_LEVEL`), where blocking and pageable memory access are forbidden.
- **Layered Device & Filter Stacks + Fast I/O Bypass**:
  - Device objects form a vertical chain (`AttachedDevice`), allowing filesystem filters, encryption layers, antivirus scanners, and bus/function drivers to attach dynamically (`IoAttachDeviceToDeviceStack`) without modifying lower drivers.
  - Because allocating and unwinding an IRP for a hot cache hit is expensive, `read.c` and `write.c` check a **Fast I/O** dispatch table (`FastIoDispatch`) first: if the target bytes are already resident in the Cache Manager, the kernel copies them synchronously and skips IRP allocation entirely.
- **Two-Stage Completion & I/O Completion Ports (IOCP)**:
  - Once driver-level completion finishes, the I/O Manager schedules a **Special Kernel APC** (`IopCompleteRequest`) back to the originating thread's process context to copy status and buffered data safely into user memory—or, when the file handle is associated with an **I/O Completion Port** (`complete.c`), inserts a completion packet into a kernel `KQUEUE` (`KeInsertQueue`).
  - IOCP couples completion delivery with **scheduler-aware concurrency throttling**: the `KQUEUE` tracks how many worker threads are currently runnable and wakes idle threads in **LIFO** order to preserve hot CPU caches while capping active concurrency near the core count.
- **Cancellation Evolution (Win2K -> XP)**:
  - Because any thread can cancel pending I/O (`NtCancelIoFile` / `IoCancelIrp`), Windows 2000 relied on a single system-wide cancel spinlock (`IoAcquireCancelSpinLock`), creating both an SMP scalability wall and fragile cancel-vs-completion race windows.
  - Windows XP (`iomgr/cancelapi.c`) introduced **Cancel-Safe Queues (CSQs)** to keep cancellation state inside the I/O Manager while delegating queue locking to per-device driver locks, closing the race systematically.

### 1.2 Linux `epoll` / `io_uring` & KiraOS `v0.1.0-alpha` Live Architecture

Linux historically split I/O into **synchronous blocking syscalls for regular files** and **readiness-based multiplexing (`poll`/`epoll`) for sockets and pipes**, before unifying both under **`io_uring`** (Linux 5.1+). Comparing NT, Linux, and **KiraOS `v0.1.0-alpha`** reveals where KiraOS already aligns with modern Linux and where critical gaps remain:

| Architectural Dimension | Windows NT (`ntos/io/`) | Linux `epoll` + `io_uring` | KiraOS `v0.1.0-alpha` Current State |
|---|---|---|---|
| **Core I/O Paradigm** | Packet-driven Proactor (IRPs everywhere) | Readiness Reactor (`epoll`) + True Async Proactor (`io_uring`) | Hybrid: `kira_evloop.c` (`epoll`), `kira_iouring.c` (userland ring emulator over `pread`/`pwrite`/`fsync`) |
| **Syscall Amortization** | 1 syscall per submit/reap (batched in Vista+ `GetQueuedCompletionStatusEx`) | Shared-memory SQ/CQ rings; 1 `io_uring_enter` per batch (or 0 with `SQPOLL`) | `kira_iouring_submit()` loops synchronous POSIX syscalls in userland; no `io_uring_enter` yet |
| **Layering / Extensibility** | Kernel Device/Filter stacks (`AttachedDevice` + `StackSize`) | VFS + `blk-mq` + Device Mapper + FUSE + eBPF/LSM hooks | Standard Linux kernel stack + `kira_nvme_io.c` (NVMe 64B SQE / 16B CQE codec) |
| **Buffer Transfer Model** | `DO_BUFFERED_IO` (copy), `DO_DIRECT_IO` (MDL pin), Neither | Page cache, `O_DIRECT`, `io_uring` registered fixed buffers, `splice()` | `kira_nvme_io.c` PRP1/PRP2 DMA encoding; `kira_iouring.c` copies via `pread`/`pwrite` |
| **Completion Dispatch** | Special Kernel APC or IOCP (`KQUEUE` LIFO + concurrency cap) | `epoll_wait()` readiness array or `io_uring` lockless CQ ring | `kira_evloop.c` (`epoll_wait` + gen-token hash table + min-heap timers) |
| **Daemon & Supervisor Loops** | Overlapped I/O + IOCP thread pools | Non-blocking FDs + `epoll`/`io_uring` + `pidfd`/`signalfd` | `kira_ai.c` blocking `accept4()` (`SO_RCVTIMEO=2s`) + `AI-W10-1` `O_NONBLOCK` FIFO fix; `kira_init.c` 100 ms `poll()` + `waitpid(WNOHANG)` |
| **Win32 Async Translation** | Native `OVERLAPPED` + IOCP | Wine/Proton `wineserver` + `epoll`/`eventfd`/`ntsync` | `kira_wine.c` / `kira_steam_compat.c` configure `esync`/`fsync` & Proton profiles |

---

## 2. Eight Deep Self-Q&A Pairs

### Q1: Why did Windows NT choose a packet-driven Proactor (IRPs + IOCP) while Linux started with a Readiness Reactor (`epoll`), and how does `io_uring` bridge the gap?

**Answer:**
A **Reactor** (`epoll`) notifies userland that *"this FD will not block if you read/write now."* That works well for sockets and pipes backed by finite kernel buffers, but breaks down for **regular disk files**: Linux `epoll` treats regular files as *always ready*, causing page-fault or storage reads to block the entire event loop unless offloaded to a thread pool. NT avoided this split by making every file and device request an asynchronous packet (IRP) that returns `STATUS_PENDING` immediately and signals userland upon **completion** (Proactor).

However, NT's per-IRP heap/lookaside allocation, layered stack unwinding, and kernel-mode APC transitions still incur per-operation syscall and allocation costs. Linux's **`io_uring`** achieves true Proactor semantics *without* per-request syscalls by sharing two lockless ring buffers—a **Submission Queue (SQ)** and **Completion Queue (CQ)**—mapped between user and kernel memory, mirroring NVMe's hardware SQ/CQ design.

- **KiraOS Reality Check**: `src/kira_iouring.c` already models the exact SQ/CQ ring geometry (`pow2` masking, `IO_LINK` chain cancellation, `cq_overflow` accounting, and batch CQE popping), but `kira_iouring_exec_sqe()` currently executes blocking `pread`/`pwrite`/`fsync`/`fdatasync` synchronously inside `kira_iouring_submit()`. That provides a clean, unit-testable API contract today, while leaving true asynchronous overlap and syscall amortization unrealized until backed by kernel `io_uring_setup(2)` + `io_uring_enter(2)`.

---

### Q2: What are the architectural trade-offs between NT's dynamic Device/Filter stacks (`AttachedDevice`) and Linux's VFS / `blk-mq` / eBPF layering?

**Answer:**
NT's uniform IRP + `StackSize` model lets any third-party filter driver attach seamlessly above a filesystem or storage device (`IoAttachDeviceToDeviceStack`) and intercept every `IRP_MJ_*` major function—enabling transparent antivirus, encryption, and compression filters. The cost is **fragile kernel-mode coupling**:

1. **Stack Exhaustion & BugChecks**: If a filter attaches after a device's `StackSize` was cached or an upper driver allocates an IRP with too few stack locations, forwarding panics the kernel (`NO_MORE_IRP_STACK_LOCATIONS`). NT required a dedicated runtime sanitizer (`ioverifier.c` — `IovCallDriver`/`IovCompleteRequest`) specifically to catch stack-location misuse, invalid IRQL transitions, and double completions.
2. **Subtle Pending-Bit Propagation**: Any driver returning `STATUS_PENDING` must call `IoMarkIrpPending` *before* handing the IRP off, and every upper completion routine must propagate `PendingReturned` upward—an invariant violation that caused decades of subtle race-induced Windows BSODs.

Linux deliberately rejects arbitrary binary kernel filter chains in favor of **typed subsystem boundaries**: VFS + OverlayFS/FUSE for filesystems, `dm-crypt`/`dm-verity` + `blk-mq` for block storage, and **verifier-checked eBPF/LSM** hooks for safe runtime observability and security policy. For KiraOS, this confirms the right path: **never** replicate NT's arbitrary kernel filter stack; compose storage and policy out of Linux's `dm-verity`, OverlayFS, Landlock, and `io_uring` userland pipelines.

---

### Q3: Why were NT IRP cancellation races so notoriously hard to get right, how did XP's Cancel-Safe Queues fix them, and how does this compare to `io_uring` cancellation and `kira_evloop.c`?

**Answer:**
Every pending asynchronous I/O packet has two competing owners: the **driver** completing it when hardware finishes, and a **cancelling thread** invoking `IoCancelIrp`. In Windows 2000, both paths synchronized on the single global `IoCancelSpinLock`. If a driver dequeued an IRP and released the lock while `IoCancelIrp` simultaneously dispatched its cancel routine, the IRP could be **double-completed or freed while still referenced** (kernel use-after-free).

Windows XP (`ntos/io/iomgr/cancelapi.c`) solved this with **Cancel-Safe Queues (CSQs)**: the I/O Manager owns the cancel routine (`IopCsqCancelRoutine`), while the driver supplies only minimal lock/insert/remove callbacks for its own per-device spinlock. The CSQ invariant guarantees that either the normal dequeue path or the cancel path wins atomically—never both—eliminating both global spinlock contention and cancel/complete UAF races.

Linux and KiraOS confront the exact same ownership duality:
- **`io_uring` Cancellation (`IORING_OP_ASYNC_CANCEL`)**: Because an SQE may already be executing on a hardware queue or `io-wq` worker thread, cancellation is itself asynchronous and produces a CQE (`-ECANCELED` or `-EALREADY`); userland must **never** free a request's buffer until the original SQE's CQE is reaped.
- **KiraOS `src/kira_evloop.c` ABA & Reentrancy Hygiene**: `kira_evloop.c` already enforces two strong clean-room invariants:
  1. Every registered FD carries a monotonic 32-bit generation counter packed into `epoll_event.data.u64` (`pack_fd_token(fd, gen)`), so if an FD is closed and immediately recycled by the kernel within the same `epoll_wait()` batch, stale events fail the `slot->gen != gen` check and are safely ignored.
  2. `active_timer_id` / `active_timer_cancelled` cleanly handles a periodic timer callback cancelling itself mid-dispatch without corrupting the binary min-heap.

---

### Q4: How do NT's `DO_BUFFERED_IO`, `DO_DIRECT_IO` (MDL), and Neither I/O compare to Linux `O_DIRECT`, `io_uring` Registered Buffers, and `kira_nvme_io.c` PRP DMA?

**Answer:**
When a user thread submits an async I/O request and returns, the kernel may complete that request in an **arbitrary thread context** (such as an interrupt DPC) where the originating process's virtual address space is not mapped. NT's `read.c` and `write.c` handle this via three explicit transfer modes on each `DEVICE_OBJECT`:

1. **`DO_BUFFERED_IO`**: The I/O Manager allocates a non-paged kernel system buffer and copies user data in/out. Safe for small/control I/O, but adds memory-bandwidth overhead at high throughput.
2. **`DO_DIRECT_IO`**: The I/O Manager builds a **Memory Descriptor List (MDL)** (`IoAllocateMdl`) and pins the caller's physical pages (`MmProbeAndLockPages`) so DMA controllers and arbitrary kernel contexts can read/write the user's pages zero-copy.
3. **Neither I/O**: Passes raw user virtual addresses directly—useful for synchronous Fast I/O cache hits, but hazardous outside the caller's thread context without strict exception probing.

Linux and KiraOS map cleanly onto this zero-copy spectrum:
- Standard `pread`/`pwrite` (currently inside `kira_iouring.c`) behaves like `DO_BUFFERED_IO` through the kernel page cache.
- **`O_DIRECT` + `io_uring` Registered Buffers (`IORING_REGISTER_BUFFERS`)** improves on `DO_DIRECT_IO`: user pages are pinned **once** at ring setup rather than per-IRP (`MmProbeAndLockPages` on every request), eliminating per-I/O page-table walks and page-refcount contention.
- **`src/kira_nvme_io.c`** already implements clean-room 64-byte NVMe SQE builders with explicit `prp1`/`prp2` physical-page DMA descriptors and `FUA`/`LR` flags—matching the exact command layout used by Linux's `IORING_OP_URING_CMD` NVMe passthrough (`/dev/ngXnY`), which bypasses the block layer altogether for low-latency NVMe access.

---

### Q5: Why does NT's I/O Completion Port (`complete.c`) scale better for thread-pool servers than naive multi-threaded `epoll`, and how should KiraOS structure daemon concurrency?

**Answer:**
In `ntos/io/complete.c`, `NtCreateIoCompletion` initializes a kernel `KQUEUE` with a target **concurrency limit** (typically equal to the CPU core count). When completions arrive (`KeInsertQueue`), the kernel checks how many worker threads associated with that port are currently *runnable* (not blocked). If active threads already meet the limit, the kernel keeps waiting workers asleep—preventing oversubscription and context-switch storms—and wakes an additional worker only if an active thread blocks on another I/O or lock. Crucially, `KQUEUE` wakes waiting threads in **LIFO** order so the most recently active thread (with warm L1/L2 caches) processes the next completion.

Naive multi-threaded `epoll` suffers from the **thundering herd** problem (multiple threads waking for one ready FD) and lacks kernel-tracked active-worker throttling. Linux addresses this with `EPOLLEXCLUSIVE` / `EPOLLONESHOT`—or better yet, **thread-per-core shared-nothing `io_uring` rings** (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`), which eliminate cross-core lock contention and preserve cache locality even more effectively than IOCP's shared `KQUEUE`. For KiraOS's lightweight desktop daemons, **one event-driven `kira_evloop` (or `io_uring`) thread per daemon** with non-blocking sockets and bounded worker offload for CPU-bound work (such as GGUF inference) delivers IOCP-grade responsiveness without thread-pool thrashing.

---

### Q6: What caused the Wave 10 `AI-W10-1` FIFO DoS vulnerability in `src/kira_ai.c`, and what remaining head-of-line blocking risks exist in its single-threaded daemon loop?

**Answer:**
On POSIX systems, calling `open(path, O_RDONLY)` on a **named pipe (FIFO)** without `O_NONBLOCK` **blocks indefinitely** until a writer opens the other end—before `fstat()` even gets a chance to inspect the file type. In `src/kira_ai.c`, `kira_ai_inspect_gguf_file()` runs inline inside the single-threaded MCP request handler. Prior to Wave 10 (`AI-W10-1`), passing a user-created FIFO path to a GGUF inspection tool could permanently hang the entire `kira-ai` daemon.

The Wave 10 fix (`src/kira_ai.c:74–81`) closes this cleanly using the canonical non-blocking open-then-verify invariant:
- `open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` returns immediately even on a FIFO, and `fstat(fd, &st)` immediately rejects non-regular files (`!S_ISREG(st.st_mode)`).

**Remaining Architectural Gap**: `kira_ai_run_daemon()` (`src/kira_ai.c:1348–1393`) still executes a **synchronous `accept4()` -> blocking `read_eintr()` -> `kira_mcp_route()` -> `send_all_nosignal()` loop** on a single thread. Although `SO_RCVTIMEO` and `SO_SNDTIMEO` are capped at 2 seconds, a single stalled same-UID client that connects and sends 0 bytes still **stalls every other MCP client (shell, compositor, CLI) for a full 2,000 ms**—a classic head-of-line blocking DoS. Moving `kira_ai_run_daemon()` onto `kira_evloop` with `SOCK_NONBLOCK` client sockets and per-connection state machines + 2 s monotonic deadlines eliminates head-of-line stalls completely.

---

### Q7: How does `src/kira_init.c`'s 100 ms `poll()` + `waitpid(WNOHANG)` supervisor loop compare to NT's waitable process objects and Linux's `pidfd_open` + `signalfd`?

**Answer:**
In Windows NT, processes, timers, and I/O completions are unified **kernel dispatcher objects** (`KEVENT`, `KPROCESS`, `KTIMER`)—a service supervisor sleeps with zero CPU wakeups in `WaitForMultipleObjects` or on an IOCP bound to a Job Object and wakes instantaneously the microsecond a child exits or a control message arrives.

In `src/kira_init.c:1121–1144`, the KiraOS PID-1 supervisor currently wakes up every **100 ms (`KIRA_POLL_TICK_MS`)** via `poll(&pfd, 1, KIRA_POLL_TICK_MS)` to scan `waitpid(..., WNOHANG)` and restart-backoff timestamps, and then processes accepted control-socket clients **synchronously** inside `kira_sup_handle_client()`. This introduces two avoidable weaknesses:
1. **Unnecessary 10 Hz Idle Wakeups**: Prevents deep CPU C-states on laptops/handhelds and adds up to 100 ms latency to crash restarts.
2. **Supervisor Blocking Risk**: A slow client on the control socket blocks child reaping and backoff scheduling until `kira_sup_handle_client()` completes.

Linux provides exact FD-based equivalents to NT's waitable objects: **`pidfd_open()`** (or `CLONE_PIDFD` at spawn time) returns a pollable descriptor that becomes readable the instant a child exits without PID-reuse races, and **`signalfd()`** turns `SIGTERM`/`SIGINT`/`SIGCHLD` into readable events. Wiring `listen_fd`, child `pidfd`s, `signalfd`, and backoff timers into `kira_evloop` gives `kira-init` **0 Hz idle wakeups**, sub-millisecond crash recovery, and non-blocking control-plane I/O.

---

### Q8: How do Wine and Proton translate Windows Overlapped I/O and IOCP onto Linux, and where do bottlenecks arise for KiraOS's gaming runtime (`kira_wine.c`, `kira_steam_compat.c`)?

**Answer:**
Modern Windows games and engines (DirectStorage, UE5 async asset streaming, multiplayer network stacks) rely heavily on `ReadFile`/`WriteFile` with `OVERLAPPED` structures, `GetOverlappedResult`, and IOCP (`GetQueuedCompletionStatus`). Because POSIX file descriptors do not natively carry NT's `OVERLAPPED` event/APC/IOCP semantics, Wine and Proton must translate them:

- **The `wineserver` Bottleneck**: Historically, async I/O registration, completion wakeup, and NT synchronization waits traversed a Unix socket RPC to the single-threaded `wineserver` daemon, which multiplexed FDs via `epoll` and sent completion replies back—turning a 1-microsecond kernel IRP into two context switches plus IPC serialization.
- **Sync vs. I/O Acceleration**: `src/kira_wine.c` and `src/kira_steam_compat.c` already probe and configure `esync` (`eventfd`) and `fsync` (`futex_waitv`), and Linux 6.14+ **`/dev/ntsync`** moves NT mutex/semaphore/event waits directly into the kernel. However, **file/socket Overlapped I/O and IOCP** still pay a `wineserver` tax unless paired with kernel-side async I/O (`io_uring` in Proton/Wine async paths) and DirectStorage-to-Vulkan/NVMe streaming.
- **KiraOS Opportunity**: Enabling `CONFIG_IO_URING=y`, `CONFIG_NTSYNC=y`, and generous `RLIMIT_NOFILE` / `vm.max_map_count` limits in KiraOS's gaming profile lets Proton/Wine run both NT synchronization and overlapped asset streaming with near-native Windows latency.

---

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

### Team 1 (Core Kernel, Security & Low-Level I/O Primitives)
1. **Upgrade `src/kira_iouring.c` to Dual-Backend (Real Kernel `io_uring` + Portable Fallback)**:
   - Preserve the existing `kira_iouring_*` API and ring structures while adding a Linux kernel backend using `io_uring_setup(2)` + `mmap()` + `io_uring_enter(2)` (enabling `IORING_SETUP_SINGLE_ISSUER` / `IORING_SETUP_DEFER_TASKRUN` where supported), falling back to the current POSIX `pread`/`pwrite` emulator only when `io_uring` is blocked by seccomp or kernel policy.
   - Add `kira_iouring_prep_cancel()` (`IORING_OP_ASYNC_CANCEL`) and `kira_iouring_register_buffers()` (`IORING_REGISTER_BUFFERS`) to match NT's `DO_DIRECT_IO` zero-copy pinning without per-request page-locking overhead.
2. **Extend `src/kira_evloop.c` with `EPOLLET` / `EPOLLONESHOT` & `signalfd` Helpers**:
   - Add opt-in `KIRA_EV_ET` (edge-triggered) and `KIRA_EV_ONESHOT` flags alongside the existing generation-token ABA guard so high-throughput daemons avoid level-triggered spin storms.
3. **Kernel Build & Seccomp Policy Baseline**:
   - Enforce `CONFIG_IO_URING=y`, `CONFIG_PIDFD=y`, `CONFIG_EPOLL=y`, and `CONFIG_NTSYNC=y` in KiraOS's kernel config, and keep `io_uring_setup` denied in `kira-run --profile strict` (minimizing kernel attack surface) while allowlisting it selectively in `gaming` and trusted system profiles.

### Team 2 (Shell, Compositor & Desktop Services)
1. **Unify Compositor & Shell I/O on `kira_evloop` Non-Blocking Pipelines**:
   - Drive Wayland client sockets, DRM/KMS page-flip FDs, `libinput` device FDs, and `kira-ai` IPC client FDs from a single non-blocking `kira_evloop` instance—never performing blocking file `open()`/`read()` (e.g., wallpaper, font, or icon loading) on the compositor's frame-pacing thread; offload asset reads to `kira_iouring` or a bounded I/O worker.

### Team 3 (Universal Native ABI, Gaming & Wine/Proton Runtime)
1. **Extend `src/kira_wine.c` & `src/kira_steam_compat.c` for `/dev/ntsync` + Async Storage Readiness**:
   - Probe `/dev/ntsync` alongside `esync`/`fsync` and prefer `ntsync` when available to eliminate `wineserver` wait bottlenecks.
   - Raise `RLIMIT_NOFILE` (e.g., `524288`) and verify `io_uring` availability in `kira-run --profile gaming` so Proton/DXVK/VKD3D-Proton and DirectStorage-style async asset loaders never hit FD exhaustion or synchronous fallback stalls.
2. **Leverage `src/kira_nvme_io.c` for NVMe Telemetry & Passthrough Diagnostics**:
   - Pair `kira_nvme_io.c`'s Identify Namespace (`CNS=0x00`) and CQE status decoders with `io_uring` `IORING_OP_URING_CMD` (or `NVME_IOCTL_ADMIN_CMD`) in a read-only storage health and tail-latency probe for `kira-ctl`.

### Team 4 (KiraAI, Supervisor & Adversarial QA)
1. **Eliminate Head-of-Line Blocking in `src/kira_ai.c` Daemon**:
   - Refactor `kira_ai_run_daemon()` from blocking `accept4()` + 2 s `SO_RCVTIMEO` to `kira_evloop` with `SOCK_NONBLOCK` client sockets, bounded per-connection read/write buffers (capped at e.g. 64 concurrent clients), and per-client 2 s monotonic deadlines via `kira_evloop_timer_add_oneshot()`.
   - Preserve the Wave 10 `AI-W10-1` `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat(S_ISREG)` invariant across *every* user-supplied file-inspection helper in `kira_ai.c`.
2. **Upgrade `src/kira_init.c` Supervisor Loop to Zero-Idle-Wakeup Event-Driven I/O**:
   - Replace `poll(&pfd, 1, KIRA_POLL_TICK_MS)` + periodic `waitpid(WNOHANG)` with `kira_evloop` monitoring `listen_fd`, `signalfd` (`SIGTERM`/`SIGINT`/`SIGCHLD`), and `pidfd_open()` per managed service, scheduling restart backoffs as `kira_evloop` oneshot timers and handling control clients non-blockingly.
3. **Add Adversarial I/O DoS Regression Tests**:
   - Add automated QA tests verifying (a) `kira-ai` remains responsive (`< 20 ms`) to Client B while Client A holds an idle open connection, (b) FIFO/device-node paths passed to file-inspection tools fail fast without blocking, and (c) `kira_iouring` `IO_LINK` cancellation and `cq_overflow` paths never leak or corrupt ring state.
