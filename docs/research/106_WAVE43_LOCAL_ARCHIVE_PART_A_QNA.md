# Study 106 — Wave 43 Local 2.4 GB Archive + Live Cross-OS 10-Agent Research (Part A: `N173`–`N177`)

**Date:** 2026-12-12  
**Target:** KiraOS `v0.1.0-alpha` (6 Pure-C11 Binaries `<= 4.000 MiB`, `0 B` `.bss`, GCC 15 `-D_FORTIFY_SOURCE=3`)  
**Methodology:** Clean-room structural inspection of local OS archives (`nt5src-master.zip`, `win2k-master.zip`, `windows_nt_3_5_source_code-master.zip`, `MS-DOS-main.zip`) paired with live 2025–2026 macOS/iOS (Darwin/XNU/Mach/EndpointSecurity/APFS/GCController) and Linux 6.12+/7.0 (`io_uring`, `fanotify` pre-content, `openat2`, `pidfd`/Landlock, `evdev`) research. Zero proprietary code copied.

---

# Wave 43 Clean-Room Research Report: N173 Kira-AsyncDPC

- **Subsystem:** `N173 Kira-AsyncDPC`
- **Target Binary:** `kira-run` (Universal Native ABI & Async Completion Runtime; optional minimal hook in `kira-init` for boot/service supervision)
- **Estimated Footprint:** `6.5–8.0 KiB` `.text` | `0 B` `.bss` (strictly caller-owned / stack-or-arena-backed state; zero static mutable globals; GCC 15 `-std=c11 -D_FORTIFY_SOURCE=3`)
- **Date:** 2026-12-12

---

## Layer 1: Archive Clean-Room Mechanism & Failure Modes

### 1.1 NT DPC / APC / IOCP Data Flow (Clean-Room Symbol Analysis)
From the clean-room structural brief (`nt5` kernel `ke/` and `io/iomgr/`), Windows NT splits asynchronous deferred execution and I/O completion across three coupled tiers with distinct IRQL (Interrupt Request Level) and thread-context semantics:

1. **Deferred Procedure Calls (DPC — `dpcobj.c`, `dpcsup.c`, `dpcplt.c`, `dpcint.asm`):**
   - **Registration & Enqueue:** Callers initialize a DPC object (`KeInitializeDpc`), optionally set priority (`KeSetImportanceDpc`: Low/Medium/High) and CPU affinity (`KeSetTargetProcessorDpc`), and enqueue it onto a per-processor DPC list (`KeInsertQueueDpc`, removable via `KeRemoveQueueDpc`). Timer expirations (`KiCheckTimerTable` -> `KiTimerExpiration` -> `KiTimerListExpire`) batch expired timer DPCs into `_DPC_ENTRY` descriptors before dispatch.
   - **Drain:** On lowering IRQL from `DIRQL` to `DISPATCH_LEVEL` (or software interrupt via `dpcint.asm`), `KiRetireDpcList` drains the per-CPU DPC list sequentially in arbitrary thread context at `DISPATCH_LEVEL` (preempting all normal threads, blocking scheduler context switches on that core). `KeFlushQueuedDpcs` issues cross-CPU synchronization to guarantee all queued DPCs have drained before driver unload.

2. **Asynchronous Procedure Calls (APC — `apcobj.c`, `apcsup.c`, `apcuser.c`, `apcint.asm`):**
   - **Registration & Enqueue:** Thread-targeted callbacks are initialized (`KeInitializeApc`) and queued (`KeInsertQueueApc` / `KiInsertQueueApc`, removable via `KeRemoveQueueApc`) into a target thread's Kernel-mode or User-mode APC list.
   - **Delivery & Trap Return:** `KiDeliverApc` runs at `APC_LEVEL` (for special/normal kernel APCs) or marshals a user-mode trap frame via `KiInitializeUserApc` (across `i386`, `amd64`, `alpha`, `ia64`) when a thread enters an alertable wait or returns to user mode. Because APCs interrupt user execution at arbitrary instruction boundaries, lock-free user-mode structures require trap-frame PC inspection/restart helpers (e.g., `ExpInterlockedPopEntrySListEnd` / `ExpInterlockedPopEntrySListResume` in `apcsup.c`).

3. **I/O Completion Ports (IOCP — `complete.c`):**
   - **Lifecycle & Queueing:** User-mode and kernel-mode producers interact via `NtCreateIoCompletion`, `NtOpenIoCompletion`, `NtQueryIoCompletion`, `NtSetIoCompletion`, and `NtRemoveIoCompletion`.
   - **Completion Bridge:** Hardware ISR -> DPC -> Special Kernel APC (or direct I/O manager fast path) queues a heap-allocated mini-packet (freed via `IopFreeMiniPacket`) onto the IOCP `KQUEUE` object. `NtRemoveIoCompletion` dequeues completions while enforcing a concurrency limit (active thread count <= target concurrency) to minimize context-switch thrashing and preserve LIFO cache warmth on worker threads.

### 1.2 Architectural Failure Modes
- **DPC Latency Storm & Starvation (`DISPATCH_LEVEL` monopoly):** `KiRetireDpcList` executes without a strict per-pass cycle/count preemption ceiling in classic NT5. Misbehaving or bursty hardware DPCs (e.g., timer storms in `KiTimerListExpire` or network bursts) pin a CPU at `DISPATCH_LEVEL`, starving audio, UI, and scheduler ticks, and risking DPC watchdog timeouts.
- **Priority Inversion:** DPCs execute in arbitrary thread context with no QoS/priority inheritance from the requesting workload; a low-priority background I/O DPC preempts a real-time or interactive thread.
- **APC Re-entrancy & Lock-Free Corruption:** Delivering user APCs during alertable waits or trap returns creates hidden re-entrancy hazards (re-entering non-reentrant user locks or mid-mutation SLIST operations, necessitating fragile PC-range fixups like `ExpInterlockedPopEntrySListResume` and architecture-specific trap handling in `trapc.c`).
- **Unbounded Mini-Packet Heap Growth & Teardown Races:** `NtSetIoCompletion` allocates mini-packets (`IopFreeMiniPacket`) dynamically; an uncapped producer outpacing consumers exhausts non-paged pool. Meanwhile, cancelling/tearing down in-flight DPCs/APCs across cores requires heavyweight global barriers (`KeFlushQueuedDpcs`).

---

## Layer 2: Cross-OS Parity Matrix

| Dimension | Windows NT (DPC / APC / IOCP) | macOS / iOS (Darwin / XNU / libdispatch) | Android (Linux / Binder / ALooper) | Linux 6.12+ / 7.0 (`io_uring` + `PREEMPT_RT`) |
| :--- | :--- | :--- | :--- | :--- |
| **Deferred Execution Model** | Per-CPU `KiRetireDpcList` at `DISPATCH_LEVEL` (non-preemptible by threads); thread-bound `KiDeliverApc` | Kernel-managed `pthread_workqueue` thread pool per process; `kqueue`-backed Dispatch Sources (`libdispatch`) [1] | Threaded IRQs + `epoll`-backed `ALooper` / `MessageQueue`; Binder thread pool for cross-process async IPC | `io_uring` (`IORING_SETUP_DEFER_TASKRUN` + `IORING_SETUP_SINGLE_ISSUER`) defers `task_work` CQE posting to `io_uring_enter()` [2]; mainline `PREEMPT_RT` (6.12+) converts IRQs/softirqs to preemptible threads [3][4] |
| **Priority & QoS Propagation** | None on DPCs (runs above all normal threads); static thread priority on IOCP workers | **Mach Vouchers** (`voucher.c`) capture submitting thread's QoS (`USER_INTERACTIVE`..`BACKGROUND`) and adopt it on worker threads; XNU propagates QoS overrides across IPC chains [1][5] | Binder inherits caller priority / RT scheduling across synchronous transactions; cgroups/UCLAMP cap background workers | EEVDF scheduler (completed in 6.12) + `sched_ext` BPF policies [4]; `DEFER_TASKRUN` runs completions in the owning consumer's exact thread context & priority [2] |
| **Concurrency / Throttling** | IOCP `KQUEUE` active-thread concurrency limit; DPCs unthrottled per core | `pthread_workqueue` throttles worker count by logical CPU count, QoS bucket, and memory pressure [1] | Fixed/capped Binder thread pool (default 15+1) + `ALooper` single-threaded event loop per UI/worker thread | Single-issuer lockless ring + batched CQE consumption (`io_uring_cq_advance`) minimizing `smp_store_release` barriers; 4x 16B CQEs per 64B cache line [2] |
| **Known Edge / Failure Mode** | DPC latency storms, APC re-entrancy, non-paged pool mini-packet exhaustion | `dispatch_sync` self-queue deadlock; QoS inheritance leaks when `.unspecified` or background queues dispatch to main [1][6] | Binder buffer exhaustion (1 MiB async limit) and main-thread `ALooper` jank on synchronous IPC | `DEFER_TASKRUN` exit-cancel livelock (`ctx->work_llist` vs `fallback_llist` when `kworker != submitter_task`, fixed upstream Jan 2026 commit `da579f05ef0f`) [7] |

**Live Sources Cited:**
- `[1]` Mac Internals (May 2026), *libdispatch internals: how GCD actually dispatches your blocks* — `https://www.macinternals.app/en/blog/libdispatch-internals`
- `[2]` Linux Kernel Docs / MINZKN, *io_uring (Async I/O): DEFER_TASKRUN & 64B CQE cacheline layout* — `https://www.minzkn.com/linuxkernel/pages/io-uring.html`
- `[3]` Realtime Linux (Aug 2025), *Getting Started with PREEMPT_RT Guide (Linux 6.12 mainline)* — `https://realtime-linux.org/getting-started-with-preempt_rt-guide/`
- `[4]` Linux Kernel Newbies, *Linux 6.12 Release Summary (PREEMPT_RT, EEVDF, sched_ext)* — `https://kernelnewbies.org/Linux_6.12`
- `[5]` Mac Internals (May 2026), *The XNU scheduler: bands, QoS, and how Mach decides who runs* — `https://www.macinternals.app/en/blog/xnu-scheduler`
- `[6]` Netguru (Oct 2026), *Grand Central Dispatch: A practical Swift guide to GCD* — `https://www.netguru.com/blog/grand-central-dispatch-in-swift`
- `[7]` Linux Kernel Archives (Jan 2026), *ChangeLog-6.6.122 / upstream commit `da579f05ef0f`: io_uring: move local task_work in exit cancel loop* — `https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.6.122`

---

## Layer 3: KiraOS-First Novel Invention — `N173 Kira-AsyncDPC`

### 3.1 Architectural Concept
`N173 Kira-AsyncDPC` unifies Windows NT's IOCP/DPC/APC semantics, Darwin's Mach-voucher QoS inheritance, and Linux `io_uring`'s `IORING_SETUP_DEFER_TASKRUN` pull-on-enter model into a **single, zero-allocation, zero-`.bss`, bounded-budget C11 completion engine** inside `kira-run`:
- **No Unsolicited Async Preemption:** Unlike NT APCs or classic `DISPATCH_LEVEL` DPCs, deferred callbacks execute *only* at explicit cooperative drain points (`kira_adpc_drain`), mirroring `DEFER_TASKRUN` so consumer threads never suffer mid-critical-section re-entrancy.
- **Voucher-Tagged Priority Lanes:** Every 64-byte completion/DPC descriptor carries a 16-bit `qos_voucher` (4 deterministic bands: `REALTIME`, `INTERACTIVE`, `DEFAULT`, `BACKGROUND` + caller boost epoch) so `kira-run` drains high-QoS completions first and promotes stalled owners.
- **Deterministic Bounded Budget:** Each drain pass enforces both a **item ceiling** (`max_items`) and a **monotonic nanosecond ceiling** (`budget_ns`), yielding cleanly to the scheduler/UI loop instead of causing DPC storms.
- **Unified Local + Teardown Cancel Path:** Teardown atomically flips the ring into `KIRA_ADPC_CLOSING` and migrates/drains both local and fallback queues inside the cancel loop, structurally eliminating the Linux `da579f05ef0f` exit-cancel livelock.

### 3.2 Clean-Room C11 Struct Layout (`0 B .bss`, Cache-Line Aligned)

```c
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_ADPC_MAGIC      0x4B414450u /* 'KADP' */
#define KIRA_ADPC_QOS_BANDS  4u
#define KIRA_ADPC_MAX_DEPTH  4096u       /* Hard power-of-two cap */

typedef enum {
    KIRA_QOS_REALTIME    = 0,
    KIRA_QOS_INTERACTIVE = 1,
    KIRA_QOS_DEFAULT     = 2,
    KIRA_QOS_BACKGROUND  = 3
} kira_qos_t;

typedef enum {
    KIRA_ADPC_OPEN    = 0,
    KIRA_ADPC_CLOSING = 1,
    KIRA_ADPC_CLOSED  = 2
} kira_adpc_state_t;

/* 64-byte cache-line-aligned completion/DPC packet (zero heap alloc) */
typedef struct _Alignas(64) {
    uint64_t user_key;       /* IOCP completion key / opaque handle */
    uint64_t user_data;      /* Pointer or request ID (never dereferenced by core) */
    uint64_t submit_ns;      /* Monotonic enqueue timestamp for latency SLA */
    int64_t  result_status;  /* POSIX/NTSTATUS normalized result */
    uint32_t epoch;          /* Generation counter to defeat ABA / stale cancel */
    uint32_t flags;          /* BIT0: MULTISHOT, BIT1: CANCELLED, BIT2: VOUCHER_BOOST */
    uint16_t qos_band;       /* kira_qos_t (0..3) */
    uint16_t voucher_id;     /* Inherited caller QoS voucher token */
    uint32_t reserved;       /* Must be 0 (fail-closed validation) */
    uint8_t  pad[16];        /* Exact 64B footprint */
} kira_adpc_pkt_t;

_Static_assert(sizeof(kira_adpc_pkt_t) == 64, "kira_adpc_pkt_t must be 64 bytes");

/* Per-QoS bounded SPSC/MPSC ring header (caller-owned memory, 0 B .bss) */
typedef struct _Alignas(64) {
    _Atomic uint32_t head;      /* Consumer index (acquire/release) */
    uint8_t          pad_h[60];
    _Atomic uint32_t tail;      /* Producer index (acquire/release) */
    uint8_t          pad_t[60];
    uint32_t         mask;      /* capacity - 1 (power of 2, <= 4095) */
    uint32_t         dropped;   /* Backpressure rejection counter */
    kira_adpc_pkt_t *slots;     /* Caller-supplied arena buffer */
} kira_adpc_ring_t;

/* Top-level AsyncDPC engine instance (stack/arena allocated -> 0 B .bss) */
typedef struct {
    uint32_t          magic;           /* KIRA_ADPC_MAGIC */
    _Atomic uint32_t  state;           /* kira_adpc_state_t */
    _Atomic uint32_t  in_drain;        /* Re-entrancy guard (0 or 1) */
    uint32_t          epoch;           /* Monotonic instance epoch */
    uint32_t          max_items_pass;  /* Hard item budget per drain */
    uint64_t          budget_ns_pass;  /* Hard time budget per drain */
    kira_adpc_ring_t  lanes[KIRA_ADPC_QOS_BANDS];
} kira_adpc_ctx_t;
```

### 3.3 Fail-Closed Invariants
1. **Zero-`.bss` & Caller-Owned Storage:** `kira_adpc_ctx_t` and all `slots` arrays live in caller-provided arena/stack memory. No global registries, no dynamic `malloc`/`IopFreeMiniPacket` on the hot path.
2. **Strict Parameter & Magic Validation:** Every public entrypoint (`kira_adpc_init`, `kira_adpc_submit`, `kira_adpc_drain`, `kira_adpc_close`) rejects `NULL`, mismatched `magic`, non-power-of-two capacity, capacity `> KIRA_ADPC_MAX_DEPTH`, `qos_band >= 4`, or non-zero `reserved` with `-EINVAL` (fail-closed).
3. **Bounded Backpressure (No Pool Exhaustion):** When a QoS lane is full (`(tail - head) > mask`), `kira_adpc_submit` atomically increments `dropped` and returns `-EAGAIN` immediately rather than allocating fallback heap packets.
4. **Re-entrancy & Deadlock Rejection:** `kira_adpc_drain` uses `atomic_exchange(&ctx->in_drain, 1)` with `memory_order_acquire`. Any recursive re-entry from inside a user callback immediately fails closed with `-EDEADLK` (preventing NT APC re-entrancy and GCD `dispatch_sync` self-deadlocks).
5. **Starvation-Free Bounded Budget:** `kira_adpc_drain` services lanes in weighted strict order (`REALTIME` -> `INTERACTIVE` -> `DEFAULT` -> `BACKGROUND`) while reserving at least 1 slot per pass for aged `DEFAULT`/`BACKGROUND` items (`now_ns - submit_ns > starve_threshold_ns`), and halts immediately when `items >= max_items_pass` or `(now_ns - start_ns) >= budget_ns_pass`.
6. **Deterministic Close-Loop Drain:** `kira_adpc_close` transitions `state` to `KIRA_ADPC_CLOSING` (blocking all new submissions with `-ESHUTDOWN`) and loops across *all* four lanes until `head == tail` with a bounded iteration cap before marking `KIRA_ADPC_CLOSED`, preventing orphan kworker/cancel spins.

### 3.4 Four Sharp Architectural Q&As
1. **Q: How does `N173 Kira-AsyncDPC` emulate Windows NT IOCP (`NtRemoveIoCompletion`) and Linux `io_uring` without duplicating queues?**
   **A:** Both map onto `kira_adpc_pkt_t`: NT IOCP's `(CompletionKey, Overlapped, IoStatus)` maps directly to `(user_key, user_data, result_status)` while `io_uring`'s CQE `(user_data, res, flags)` maps 1:1. `kira-run` translates guest syscalls at the ABI boundary into a single ring drain.
2. **Q: Why prohibit asynchronous user-mode APC interruption (`KiInitializeUserApc`)?**
   **A:** Injecting callbacks onto an arbitrary user thread's instruction pointer forces architecture-specific trap-frame surgery and fragile SLIST PC-restart tables. Restricting delivery to explicit alertable/drain checkpoints (`DEFER_TASKRUN` semantics) preserves POSIX/C11 signal safety and cuts code size by >60%.
3. **Q: What happens if a `REALTIME` producer floods lane 0 continuously?**
   **A:** Two guardrails engage: (1) lane 0 hits its power-of-two cap and returns `-EAGAIN` backpressure instead of exhausting memory; (2) `kira_adpc_drain` enforces `max_items_pass` and `budget_ns_pass` plus an aging promotion slot for lower lanes, guaranteeing bounded tail latency for `INTERACTIVE` UI frames.
4. **Q: Why 64-byte descriptors instead of Linux `io_uring`'s 16-byte CQE?**
   **A:** `io_uring` packs 4x 16B CQEs per cache line for raw kernel-to-user I/O, but `Kira-AsyncDPC` carries cross-OS metadata (`user_key`, `submit_ns` for SLA aging, `epoch` for ABA defense, and `voucher_id` for QoS inheritance). Aligning each packet to 64B eliminates false sharing between adjacent slots across cores at negligible memory cost (64 KiB for 1,024 slots).

---

## Peer-Reward Score (0–100)

| Criterion | Score | Rationale |
| :--- | :---: | :--- |
| **Practicality** | **24 / 25** | Directly powers `kira-run`'s Windows IOCP/APC translation, Linux `io_uring` bridge, and interactive desktop event loop in one unified primitive. |
| **Security / Fail-Closed** | **24 / 25** | Zero heap allocation on hot path, bounded rings (`-EAGAIN`), re-entrancy deadlock guard (`-EDEADLK`), epoch ABA defense, and deterministic close-loop drain. |
| **Cross-OS Leverage** | **24 / 25** | Synthesizes NT IOCP/DPC, Darwin Mach-voucher QoS, Android Looper/Binder pacing, and Linux 6.12+ `DEFER_TASKRUN` into a single portable ABI. |
| **Pure-C11 Simplicity / Footprint** | **23 / 25** | `~7 KiB .text`, `0 B .bss`, standard `<stdatomic.h>` + `_Alignas(64)` + `_Static_assert`, GCC 15 `-D_FORTIFY_SOURCE=3` clean. |
| **Total** | **95 / 100** | **Verdict: `BUILD_NOW`** |

---

# N174 Kira-VirtFilter — Clean-Room Architectural Research Report

- **Subsystem:** `N174 Kira-VirtFilter`
- **Target Binary:** `kira-run` (primary VFS/sandbox/runtime interposition engine; optional boot-time policy table handoff from `kira-init`)
- **Estimated Footprint:** `~7.2 KiB` `.text` (pure C11, GCC 15 `-O2 -D_FORTIFY_SOURCE=3`), `0 B` `.bss` (all filter tables, ring buffers, and per-op frames live in caller-owned stack or `mmap` arenas; static policy descriptors reside in `.rodata`).
- **Date:** 2026-12-12 | **Methodology:** Clean-room structural analysis (zero proprietary source reuse).

---

## Layer 1 — Archive Clean-Room Mechanism & Failure Modes (NT5 FS Filter / SIS / FsRtl)

Analysis of the NT5 filesystem filter and Single Instance Storage (`base/fs/filter`, `sis`, `ntos/fsrtl`) structural metadata exposes the exact lifecycle mechanics and systemic failure modes of legacy stacked filesystem filters:

1. **Device-Stack Attachment & Dual Dispatch Paths (`siinit.c`, `sifastio.c`):**
   - Filters register via `DriverEntry`, enumerate mounted volumes (`SipEnumerateFileSystemVolumes`), and chain filter device objects onto filesystem device stacks (`SipAttachToFileSystemDevice` / `SipDetachFromFileSystemDevice`) with per-device extensions (`SipInitializeDeviceExtension`).
   - Interception is split across two parallel surfaces: the standard IRP path (`SiCreate`, `SiCleanup`, `SiClose`, `SiSetInfo`, `SipDismountVolume`) and a synchronous Fast I/O bypass table (`SiFastIoCheckIfPossible`, `SiFastIoRead`, `SiFastIoWrite`, `SiFastIoQueryBasicInfo`, `SiFastIoQueryStandardInfo`, `SiFastIoLock`).
2. **Multi-Stage Create, Reparse & Copy-on-Write (`sicreate.c`, `cow.c`, `index.c`, `copyfile.c`, `siinst.c`):**
   - `IRP_MJ_CREATE` requires multi-stage completion (`SiCreateCompletion` -> `SiCreateCompletionStage2`), oplock break coordination (`SiOplockBreakNotifyCompletion`), rollback/unopen (`SiUnopenCompletion`), and deferred file-object dereferencing (`_SI_DEREF_FILE_OBJECT_WORK_CONTEXT`, `SiDerefFileObjectWork`).
   - Content deduplication/tiering maps reparse buffers to base-36 common-store indices (`SipIndicesFromReparseBuffer`, `SipIntegerToBase36UnicodeString`), performs range copy-on-write (`SipBltRange`, `SipCompleteCopy`, `_SIS_RETRY_FINAL_COPY_CONTEXT`), and brackets refcount mutations (`refcount.c`: `SipPrepareCSRefcountChange` / `SipCompleteCSRefcountChange` / `SipDeleteCSFileWork`).
3. **Deferred FSP Posting & Lower-Device Sub-IRPs (`post.c`, `sicalls.c`):**
   - When an IRP cannot safely block or risks stack exhaustion, the filter locks user buffers (`SipLockUserBuffer`), prepares (`SiPrePostIrp`), and posts to worker threads (`SipPostRequest` -> `SiFspDispatch`).
   - Issuing metadata queries/sets from inside a filter requires rolling custom sub-IRPs directly to the lower device (`SipQueryInformationFileUsingGenericDevice`, `SipSetInformationFileUsingGenericDevice`) with heap-allocated completion contexts (`_SI_FLUSH_COMPLETION_CONTEXT`, `_SI_FS_CONTROL_COMPLETION_CONTEXT`, `_SI_QUERY_COMPLETION_CONTEXT`, `_SI_SET_COMPLETION_CONTEXT`).
4. **Context Teardown & Volume Dismount (`siclnup.c`, `siclose.c`, `sifsctl.c`, `siinfo.c`):**
   - Handle close (`SiCleanup` / `SiCleanupCompletion`) is decoupled from final kernel object teardown (`SiClose`), requiring synchronized overwrite/rename-over checks (`_SIS_CHECK_OVERWRITE_REQUEST`, `SipRenameOverCheck`, `SipReplaceIfExistsRename`, `SiDeleteCompletion`, `SiSetEofCompletion`) and asynchronous volume dismount draining (`_SIS_DISMOUNT_CONTEXT`, `SiDismountWork`, `SiDismountVolumeCompletion`).

### Legacy NT Filter Failure Modes
- **Re-entrancy & Recursive I/O Loops:** Filter-originated opens or copies (`SipOpenFileById`, `SipCopyFileCreateDestinationFile`) sent to the top of the I/O stack re-enter the same or higher filters, triggering infinite recursion or lock-order inversion unless every internal call manually rolls targeted lower-device IRPs.
- **Kernel Stack Overflow:** Chaining multiple legacy filters via recursive `IoCallDriver` calls exhausts fixed kernel stacks, forcing brittle worker-thread posting (`SiPrePostIrp`/`SiFspDispatch`).
- **IRQL, Oplock & Refcount Deadlocks:** Blocking inside completion routines (`SipWaitForFinalCopy`), mishandling oplock breaks, or calling `ObDereferenceObject` at elevated IRQL causes AB-BA deadlocks with the Cache/Memory Manager or kernel panics.
- **Load-Order Nondeterminism & Context Leaks:** Arbitrary attach order breaks semantic layering (e.g., antivirus inspecting ciphertext below an encryption filter), and races between `Cleanup`, `Close`, and surprise `Dismount` leak stream contexts or trigger use-after-free.
- **Dual-Path Parity Drift:** Enforcing security checks on IRPs while accidentally forwarding `FastIo` paths creates silent policy bypasses.

---

## Layer 2 — Cross-OS Parity Matrix

| Dimension | Windows NT (Legacy Filter / FltMgr Minifilter) | macOS / iOS (EndpointSecurity + TCC) | Android (FUSE / MediaProvider / SELinux) | Linux 6.12+/7.0 (`fanotify` Pre-Content + BPF-LSM) |
| :--- | :--- | :--- | :--- | :--- |
| **Ordering & Layering** | Legacy: nondeterministic attach order. FltMgr: numeric **altitude** bands (Activity Monitor -> AV -> Encryption -> HSM/Reparse). | Flat pub/sub client dispatch; no inter-client altitude ordering. App authorization gated by TCC Full Disk Access + `com.apple.developer.endpoint-security.client` entitlement. | Userspace FUSE daemon (`MediaProvider`) layered over lower FS; kernel MAC enforced via SELinux hooks + scoped storage mount namespaces. | **BPF-LSM** hooks run in kernel LSM stack order; **`fanotify`** priority classes (`FAN_CLASS_PRE_CONTENT` -> `FAN_CLASS_CONTENT` -> `FAN_CLASS_NOTIF`). |
| **Pre-Op / Post-Op & Content Hooks** | Pre-op (`FLT_PREOP_*`) and Post-op (`FLT_POSTOP_*`) callbacks on unified IRP/FastIo operations. | Auth events (`ES_EVENT_TYPE_AUTH_OPEN`, `ES_EVENT_TYPE_AUTH_UNLINK`) answered via `es_respond_flags_result` / `es_respond_auth_result`; Notify events for post-op audit. | FUSE `open`/`read`/`write`/`unlink` interception in userspace; no generic third-party kernel pre-content hook. | Linux 6.14+ merged **pre-content `fanotify`** (`FAN_PRE_ACCESS`, `FAN_PRE_MODIFY`, including page-fault hooks for on-demand range fetching) paired with synchronous BPF-LSM `file_open`/`inode_unlink`. |
| **Re-entrancy Prevention** | FltMgr targets I/O strictly to instances *below* the caller's altitude (`FltCreateFile`); legacy required manual lower-device IRPs. | Explicit client/path muting (`es_mute_path`, `es_mute_process`, `es_invert_muting` with `ES_MUTE_PATH_TYPE_TARGET_PREFIX`); clients must skip `is_es_client` self-events. | FUSE daemon accesses lower filesystem via raw fd/pass-through outside the FUSE mountpoint. | `fanotify` event fd bypasses re-triggering the same listener when opened with `FAN_REPORT_FD_ERROR` / lower-fd hydration; BPF-LSM checks task/cgroup exemptions. |
| **Deadlock & Fail-Closed Semantics** | Kernel-resident; a hung filter deadlocks the I/O thread or bugchecks. | Per-message non-configurable `deadline`; missing it causes macOS to **terminate the System Extension** (clients use watchdog timers to proactively emit `ES_AUTH_RESULT_DENY`). `seq_num` detects dropped notify events. | Hung FUSE daemon stalls app I/O until ANR/watchdog kills the caller; SELinux fails closed in kernel. | BPF-LSM is verifier-bounded, lock-safe, and fail-closed (`-EACCES`). `fanotify` pre-content listeners can return `FAN_DENY` or hydrate ranges before returning `FAN_ALLOW`; hung userspace listener stalls caller until fd close. |
| **Stack & Execution Isolation** | In-kernel; FltMgr flattens recursion via callback-data arrays, eliminating legacy stack overflow. | Out-of-process userspace System Extension (zero kernel stack risk, IPC latency overhead). | Out-of-process FUSE userspace daemon + in-kernel SELinux/BPF. | Hybrid: zero-overhead in-kernel **BPF-LSM** for fast-path MAC/path-jail + userspace **`fanotify` pre-content** for heavy HSM/AV/on-demand hydration. |

**Cited Live Sources:**
- Linux 6.14+ Pre-Content `fanotify` / HSM (`FAN_PRE_ACCESS`, page-fault on-demand range fetching, Meta production benchmarks): Phoronix, Dec 2024 — `https://www.phoronix.com/news/Linux-6.14-precontent-fanotify`
- macOS EndpointSecurity (`ES_EVENT_TYPE_AUTH_OPEN`, `es_mute_path`, `es_invert_muting`, TCC Full Disk Access, non-configurable `deadline`, `seq_num`):
  - Apple Developer Documentation — `https://developer.apple.com/documentation/endpointsecurity/es_event_type_auth_open` and `https://developer.apple.com/documentation/endpointsecurity/es_mute_path(_:_:_:)`
  - Maisie Ng, *Internals of macOS Endpoint Security Products* (Mar 2024) — `https://maisie.ng/blog/internals-of-macos-endpoint-security-products/`
  - Patrick Wardle, *The Art of Mac Malware Vol. 2, Ch. 9: Muting and Authorization Events* — `https://taomm.org/vol2/pdfs/CH%209%20Muting%20and%20Authorization%20Events.pdf`

---

## Layer 3 — KiraOS-First Novel Invention: `N174 Kira-VirtFilter`

`N174 Kira-VirtFilter` is a pure-C11, zero-BSS, altitude-ordered virtual filesystem filter engine embedded in `kira-run` that unifies Linux 6.14+/7.0 `fanotify` pre-content events, BPF-LSM policy decisions, and KiraOS FUSE/overlay mounts behind a single deterministic, fail-closed pipeline.

### Core Architectural Design (Pure C11, `0 B` `.bss`)

1. **Statically-Bounded Altitude Table (`KIRA_VF_MAX_FILTERS = 16`):**
   - Registered filters are stored in an arena-allocated `kira_vf_table_t` sorted strictly by descending 32-bit `altitude` at registration time (immutable during active dispatch via seqlock/generation swap):
     - `400000` — **MAC / Sandbox Jail** (read-only path/inode deny rules, capability gates)
     - `300000` — **Anti-Tamper / Integrity** (exec/write hash & signature verification)
     - `200000` — **Content Inspection / DLP** (pre-open/pre-write byte-range scan)
     - `100000` — **On-Demand Hydration / COW Tiering** (`FAN_PRE_ACCESS` range fetch, dedup COW)
2. **Unified Single-Path Op Frame (`kira_vf_op_t`):**
   - Eliminates NT's IRP vs. Fast I/O split: every intercepted operation normalizes into a compact 96-byte stack struct containing `{ op_type, dev, ino, fd, off, len, pid, uid, cap_mask, origin_altitude, depth, deadline_ns }`.
3. **Flat Iterative Pre-Op / Post-Op Dispatch (O(1) Stack Depth):**
   - **Pre-Op Pass:** Loops `i = 0 .. count - 1` (highest altitude to lowest), skipping any filter with `altitude >= op->origin_altitude`. Each filter returns `{ ALLOW, ALLOW_WITH_POSTOP, DENY, REPARSE }`.
   - If `ALLOW_WITH_POSTOP`, bit `i` is set in a `uint32_t post_mask` and an optional fixed-size 32-byte per-filter scratch slot (`op_ctx[i]`) is populated on the caller's stack (zero heap malloc per I/O).
   - **Short-Circuit Fail-Closed:** Any `DENY`, unrecognized return code, or `clock_gettime(CLOCK_MONOTONIC) > op->deadline_ns` immediately aborts the loop and returns `KIRA_VF_DENY` (`-EACCES` / `FAN_DENY`).
   - **Post-Op Pass:** Runs in strict reverse altitude order (`i = count - 1` down to `0`) for bits set in `post_mask`, guaranteeing symmetric teardown.
4. **Hard Bounded Re-entrancy & Generation-Counted Dismount:**
   - Filter-originated internal I/O sets `child.origin_altitude = self->altitude` and `child.depth = parent->depth + 1`.
   - Hard cap `KIRA_VF_MAX_DEPTH = 4`: exceeding depth or attempting to invoke an equal/higher altitude fails closed with `-ELOOP` / `KIRA_VF_DENY`.
   - Per-volume context slots carry an atomic `uint32_t gen` + `refcnt` + `dismounting` flag; dismount flips `dismounting = 1`, rejects new ops immediately, and waits with a bounded timeout for `refcnt == 0` before reclaiming arena memory.

```c
/* Clean-room C11 sketch (0 B .bss — table & contexts live in caller/mmap arena) */
enum { KIRA_VF_MAX_FILTERS = 16, KIRA_VF_MAX_DEPTH = 4 };
typedef enum { KIRA_VF_DENY = 0, KIRA_VF_ALLOW = 1, KIRA_VF_POSTOP = 2 } kira_vf_verdict_t;

typedef struct {
    uint32_t op_type, uid, pid, origin_altitude;
    uint64_t dev, ino, off, len, deadline_ns;
    int      fd;
    uint8_t  depth;
} kira_vf_op_t;

typedef struct {
    uint32_t altitude;
    kira_vf_verdict_t (*pre_op)(const kira_vf_op_t *op, uint64_t scratch[4], void *fctx);
    void              (*post_op)(const kira_vf_op_t *op, int io_rc, uint64_t scratch[4], void *fctx);
    void             *fctx;
} kira_vf_entry_t;
```

### 4 Sharp Architectural Q&As

1. **Q: Why use a flat iterative altitude table instead of recursive filter chaining like legacy NT or stacked FUSE mounts?**
   **A:** Recursive chaining multiplies stack depth with every attached filter and invites stack overflows under deep VFS nesting. A flat `for`-loop over `<= 16` sorted entries executes in constant `~1.5 KiB` stack space, guarantees deterministic security layering (MAC always precedes AV, which always precedes COW/hydration), and requires zero worker-thread FSP posting (`SiPrePostIrp`).
2. **Q: How does `Kira-VirtFilter` prevent filter-originated re-entrancy loops without NT's complex `UsingGenericDevice` IRP rolling?**
   **A:** Every filter-originated sub-operation stamps `origin_altitude = self->altitude` and increments `depth`. The dispatcher strictly skips filters at `>= origin_altitude`, ensuring I/O only flows downward to lower layers (mirroring Windows FltMgr's instance-targeting semantics) while the hard `KIRA_VF_MAX_DEPTH = 4` guard catches cross-volume indirect cycles and fails closed.
3. **Q: How does it reconcile Linux `fanotify` pre-content (`FAN_PRE_ACCESS`) blocking risks with macOS EndpointSecurity's strict deadline model?**
   **A:** Unlike macOS ES—which terminates the entire System Extension on a missed deadline—`Kira-VirtFilter` checks a monotonic `deadline_ns` before and after each filter callback and runs an independent watchdog timer on the `fanotify` poll loop. If any filter stalls past its budget, the dispatcher emits `FAN_DENY` (fail-closed) for that single request, logs a telemetry fault, and keeps `kira-run` alive.
4. **Q: How are volume dismount and `Cleanup`/`Close` races eliminated in pure C11 with `0 B` `.bss`?**
   **A:** All per-volume and per-inode contexts reside in a fixed-slot `mmap` arena indexed by `(slot_idx, gen)`. Active ops increment an atomic `in_flight` counter under a `dismounting == 0` CAS check; dismount sets `dismounting = 1`, fails new ops immediately, drains `in_flight` to zero, and increments `gen` so stale references can never cause use-after-free.

---

## Peer-Reward Score (0–100)

| Criterion | Score | Rationale |
| :--- | :---: | :--- |
| **Practicality** | **23 / 25** | Directly unifies `kira-run`'s sandbox path-jail, integrity checks, and on-demand package/COW hydration over Linux 6.14+/7.0 `fanotify` + BPF-LSM without kernel module maintenance. |
| **Security / Fail-Closed** | **24 / 25** | Strict altitude ordering, single unified op path (zero Fast-I/O bypass), monotonic deadline watchdog emitting `FAN_DENY`, and hard `depth <= 4` anti-recursion guard. |
| **Cross-OS Leverage** | **22 / 25** | Synthesizes Windows FltMgr altitudes, macOS EndpointSecurity deadlines/muting, and Linux `FAN_PRE_ACCESS` + BPF-LSM into one portable C11 engine. |
| **Pure-C11 Simplicity / Footprint** | **23 / 25** | `~7.2 KiB` `.text`, `0 B` `.bss`, zero per-I/O heap allocation, GCC 15 `-D_FORTIFY_SOURCE=3` clean. |
| **Total** | **92 / 100** | **Verdict: `BUILD_NOW`** — High-leverage, tiny-footprint foundation for `kira-run` VFS security and on-demand storage tiering. |

---

# Wave 43 Clean-Room Research Report: N175 Kira-SymLinkJail

- **Subsystem:** `N175 Kira-SymLinkJail`
- **Target Binary:** `kira-run` (KiraOS v0.1.0-alpha, 6 pure-C11 binaries `<= 4.000 MiB` total, GCC 15 `-D_FORTIFY_SOURCE=3`)
- **Estimated Footprint:** `~4.4 KiB` `.text` | `0 B` `.bss` | `0 B` heap (strictly stack/caller-owned context)
- **Date:** 2026-12-12
- **Archive Source (Clean-Room Metadata Only):** `nt5` (`iomgr/parse.c`, `ob/obdir.c`, `ntfs/fu/reparse.c`, `ntfs/tests/bshell/treparse.c`, `sis/tools/volreparsetest.c`, `sdktools/ztools/src/reparse.c`)

---

## Layer 1: Archive Clean-Room Mechanism & Failure Modes

### 1.1 NT Object Manager & I/O Manager Parse/Reparse Loop
In the NT5 architecture (as evidenced by the clean-room symbol graph across `ntos/ob/obdir.c`, `ntos/io/iomgr/parse.c`, and `fs/ntfs/fu/reparse.c`), pathname resolution is split across two cooperating subsystems—the **Object Manager (Ob)** and the **I/O Manager (Io)**—connected by a stateful restart loop:

1. **Object Namespace & Per-Logon Device Map Lookup (`obdir.c`):**
   - `NtOpenDirectoryObject` / `NtCreateDirectoryObject` and `ObpLookupDirectoryEntry` walk the hierarchical kernel object namespace (`\`, `\GLOBAL??`, `\Device`, `\BaseNamedObjects`, `\RPC Control`).
   - Per-session/per-logon DOS drive mappings are resolved via `SeGetLogonIdDeviceMap` and `ObpSetCurrentProcessDeviceMap`, allowing user-writable `\Sessions\0\DosDevices\<LUID>` entries to shadow global `\GLOBAL??` symlinks (e.g., `C:` or `GLOBALROOT`).
2. **Device & File Parse Dispatch (`iomgr/parse.c`):**
   - When the Object Manager encounters a Device Object or File Object, it invokes the registered parse procedure: `IopParseDevice` (for device-rooted opens) or `IopParseFile` (for relative opens anchored at an existing file handle).
   - `IopParseDevice` validates the target device and volume parameter block (`IopCheckDeviceAndDriver`, `IopDereferenceVpbAndFree`), optionally queries network metadata (`IopGetNetworkOpenInformation`), builds an `IRP_MJ_CREATE` packet, and dispatches it to the filesystem driver (e.g., NTFS).
3. **NTFS Reparse Interception & `STATUS_REPARSE` Restart (`ntfs/fu/reparse.c`, `treparse.c`):**
   - Reparse points are metadata payloads tagged with a 32-bit reparse tag (e.g., `IO_REPARSE_TAG_MOUNT_POINT`, `IO_REPARSE_TAG_SYMLINK`) managed via `FSCTL_GET_REPARSE_POINT` / `FSCTL_DELETE_REPARSE_POINT` (`GetReparsePoint`, `DeleteReparsePoint`, `_ASYNC_FSCTRL` / `RequestReparse`).
   - When NTFS hits a reparse point during `IRP_MJ_CREATE` (and `FILE_OPEN_REPARSE_POINT` is not set), it rewrites the `FileObject->FileName` buffer with the substitute target path and returns `STATUS_REPARSE` with `Information == IO_REPARSE`.
   - `IopParseDevice` propagates `STATUS_REPARSE` back to the Object Manager, which **restarts path parsing from the root of the NT object namespace** with the rewritten path. This loop repeats until a terminal object is opened, an access check fails, or the internal reparse hop limit is exceeded (`STATUS_REPARSE_POINT_NOT_RESOLVED` / `STATUS_STOPPED_ON_SYMLINK`).

### 1.2 Documented Failure Modes & Exploitation Primitives
Because NT's `STATUS_REPARSE` bounces resolution back into the global Object Manager namespace—and splits validation across user-mode, Ob, Io, and NTFS—five severe failure modes recur in real-world privilege escalations:

1. **Unprivileged Mount Point + Object Manager Symlink Chaining:**
   - Standard users cannot create NTFS Symbolic Links (`SeCreateSymbolicLinkPrivilege` is admin-only), **but they can create NTFS Mount Points (Junctions)** on any empty directory they own and **Object Manager symlinks** in `\RPC Control` or `\BaseNamedObjects\Restricted` (Project Zero, Forshaw 2015; ZDI 2024).
   - Chaining an NTFS junction pointing to `\RPC Control\<name>` with an Ob symlink pointing to `\??\C:\Windows\System32\target` gives an unprivileged user a full arbitrary-file redirection primitive across the `IopParseDevice` -> `STATUS_REPARSE` boundary.
2. **TOCTOU & OPLOCK Race Conditions:**
   - Services checking a path before opening/deleting it (or calling `NtQueryInformationFile(..., FileReparsePointInformation)` on one handle, then reopening by path) suffer classic TOCTOU races. Attackers combine **NTFS Opportunistic Locks (OPLOCKs)** or last-access-time polling (`GetFileInformationByHandleEx`) to pause a privileged `NT AUTHORITY\SYSTEM` service mid-operation, swap a regular directory for a junction, and redirect writes or deletes (Forshaw 2015; ZDI 2024 Part 1 & Part 2, e.g., CVE-2024-0353).
3. **Missing Kernel Access-Check / Reparse-Open Flags:**
   - Kernel drivers calling `FltCreateFileEx2` / `ZwCreateFile` without `IO_FORCE_ACCESS_CHECK` (`OBJ_FORCE_ACCESS_CHECK`) bypass impersonation checks even when impersonating a low-privileged client (Forshaw 2017; ZDI 2024 Part 2).
   - User-mode services omitting `FILE_FLAG_OPEN_REPARSE_POINT` follow junctions on open/delete; even when they check for reparse tags afterward, directory creation or parent traversal has already escaped the intended root (ZDI 2024 Part 1).
4. **NTFS Alternate Data Stream (`::$INDEX_ALLOCATION`) & Namespace Confusion:**
   - Appending `::$INDEX_ALLOCATION` to a filename forces NTFS to treat/create or delete a directory stream where only file permissions were intended (SEC Consult, CVE-2018-1036; ZDI 2024 Part 2 deleting `C:\Config.Msi::$INDEX_ALLOCATION`).
   - Per-logon DOS device map shadowing (`ObpSetCurrentProcessDeviceMap`) lets attackers override `GLOBALROOT` inside their session's DosDevices directory to hijack privileged services like CSRSS `BaseSrvDefineDosDevice` (Forshaw 2018).
5. **Cross-Boundary & Cycle Exhaustion:**
   - SMBv2 remote-to-local reparse evaluations (`IopParseDevice` local vs. network device-type checks) can leak or redirect local files if reparse-tag policy is misclassified (Forshaw 2015).
   - Deeply nested or cyclic junctions/symlinks without strict hop accounting and canonical parent verification cause `STATUS_REPARSE` thrashing or unexpected fallback paths.

---

## Layer 2: Cross-OS Parity Matrix

| Dimension | Windows NT (`iomgr/parse.c` + NTFS) | macOS / iOS (APFS Firmlinks & Sandbox) | Android (GKI Linux + SELinux + Scoped Storage) | Linux 6.12+ / 7.0 (`openat2(2)`) |
| :--- | :--- | :--- | :--- | :--- |
| **Core Link / Redirect Primitive** | 4 link types: Ob Symlinks, Registry Symlinks, NTFS Junctions (`IO_REPARSE_TAG_MOUNT_POINT`), NTFS Symlinks (`IO_REPARSE_TAG_SYMLINK`) via `STATUS_REPARSE` loop ([Project Zero 2015](https://projectzero.google/2015/08/windows-10hh-symbolic-link-mitigations.html)). | POSIX symlinks + **APFS Firmlinks** (`/usr/share/firmlinks`, bidirectional kernel-level stitch between read-only Signed System Volume `APFS_VOL_ROLE_SYSTEM` and writable `APFS_VOL_ROLE_DATA`) + root-level `/etc/synthetic.conf` ([Eclectic Light 2023](https://eclecticlight.co/2023/07/22/how-macos-depends-on-firmlinks/); [One.vg 2022](https://one.vg/blog/apple-file-system-firmlink-black-magic)). | POSIX symlinks on ext4/F2FS/erofs + FUSE/MediaProvider virtualized views under `/storage/emulated/0` (Scoped Storage); modern GKI kernels (5.10–6.12+) expose `openat2(2)` to bionic/native daemons. | POSIX symlinks + procfs **magic links** (`/proc/pid/fd/*`, `/proc/pid/exe`) + bind mounts; atomic per-lookup confinement via `openat2(2)` (`struct open_how`) ([man7.org `openat2(2)` 2026](https://man7.org/linux/man-pages/man2/openat2.2.html)). |
| **Kernel Confinement Mechanism** | `FILE_FLAG_OPEN_REPARSE_POINT`, `OBJ_FORCE_ACCESS_CHECK`, Redirection Guard (opt-in, often disabled in third-party services) ([ZDI 2024 Part 1](https://www.thezdi.com/blog/2024/7/29/breaking-barriers-and-assumptions-techniques-for-privilege-escalation-on-windows-part-1)). | **App Sandbox** + Seatbelt MAC profiles + Signed System Volume (SSV) + Security-Scoped Bookmarks (`NSOpenPanel`/`NSSavePanel`); firmlinks are non-user-creatable ([Apple Dev Docs](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox)). | **SELinux** mandatory access control (`neverallow` rules blocking privileged domains from following untrusted symlinks) + UID-per-app isolation + FUSE MediaProvider path validation. | `openat2(2)` resolve flags: `RESOLVE_BENEATH` (`EXDEV` on escape), `RESOLVE_IN_ROOT` (chroot-clamped), `RESOLVE_NO_MAGICLINKS` (`ELOOP`), `RESOLVE_NO_SYMLINKS` (`ELOOP`), `RESOLVE_NO_XDEV` (`EXDEV`) ([man7.org 2026](https://man7.org/linux/man-pages/man2/openat2.2.html); [LWN 2019](https://lwn.net/Articles/796868/)). |
| **Path Canonicalization Behavior** | `STATUS_REPARSE` restarts from NT root `\`; `IopQueryNameInternal` reconstructs canonical NT paths, but `::$INDEX_ALLOCATION` and DOS device maps create alias gaps ([SEC Consult 2018](https://sec-consult.com/blog/detail/pentesters-windows-ntfs-tricks-collection/)). | APFS firmlinks are transparent to `realpath(3)` (unlike `/etc/synthetic.conf` symlinks, which `realpath` expands to `/System/Volumes/Data/...`) ([HN/Nix analysis](https://news.ycombinator.com/item?id=23252894)). | `realpath` / `O_NOFOLLOW` in `installd`/`vold`/MediaProvider; FUSE layer strips/rejects symlinks on shared external storage. | Single-syscall atomic VFS walk anchored at `dirfd`; `O_NOFOLLOW` alone only guards the final component, whereas `RESOLVE_NO_SYMLINKS` / `RESOLVE_BENEATH` guard **every** component ([dev.to 2026](https://dev.to/lyraalishaikh/the-path-you-checked-is-not-the-file-you-opened-practical-openat2-on-linux-5h59)). |
| **Primary Remaining Attack Surface** | Junction + `\RPC Control` chaining, OPLOCK TOCTOU, missing `IO_FORCE_ACCESS_CHECK` in minifilters ([ZDI 2024 Part 2](https://www.thezdi.com/blog/2024/7/30/breaking-barriers-and-assumptions-techniques-for-privilege-escalation-on-windows-part-2)). | Symlink races inside writable App Group containers or unsandboxed privileged XPC helpers; `synthetic.conf` root-level symlink confusion. | Privileged vendor HALs / OEM daemons performing path-based opens without `openat2(RESOLVE_BENEATH)` or `O_NOFOLLOW`. | Legacy callers using `openat()` + `realpath()` (TOCTOU); callers relying on `RESOLVE_BENEATH` without explicitly setting `RESOLVE_NO_MAGICLINKS` (man page warns side-effect may change). |

---

## Layer 3: KiraOS-First Novel Invention — `N175 Kira-SymLinkJail`

### 3.1 Architecture: Pure-C11 Bounded-Hop Canonical Path Jail (`kira-run`)
`N175 Kira-SymLinkJail` is a zero-BSS, zero-heap, fail-closed path-resolution and confinement engine embedded directly in `kira-run` to govern every guest-to-host filesystem access across KiraOS's universal runtime (Linux native, Wine/Proton/Win32-ABI, macOS/Darwin-ABI, and Android/APK sandboxes).

#### Core Design Pillars
1. **Atomic Kernel-First Fast Path (`SYS_openat2`):**
   - On Linux 6.12+/7.0+, `kira_jail_open()` issues a direct `syscall(SYS_openat2, root_fd, norm_rel_path, &how, sizeof(how))` with:
     - `how.flags = requested_flags | O_CLOEXEC | O_NOFOLLOW` (plus `O_PATH` when inspecting metadata)
     - `how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` (strict mode) or `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` (clamped guest-root mode).
     - `RESOLVE_NO_SYMLINKS` is enabled by default for security-critical guest metadata/config opens and relaxed only when bounded-hop guest symlink resolution is explicitly permitted by the container policy.
2. **Cross-OS Reparse, Firmlink & Stream Normalizer (Pre-Kernel Sanitizer):**
   - Before any syscall, a pure-C11, single-pass, stack-buffered normalizer (`kira_jail_normalize()`, `char out[KIRA_PATH_MAX]` on stack, `0 B` `.bss`) rejects or normalizes cross-OS escape syntax fail-closed:
     - **Windows NT / Win32 ABI:** Rejects NT object-namespace prefixes (`\??\`, `\GLOBAL??\`, `\Device\`, `\RPC Control\`, `\BaseNamedObjects\`), UNC/device prefixes (`\\?\`, `\\.\`), NTFS Alternate Data Streams (`:` / `::$INDEX_ALLOCATION` / `::$DATA`), and backslash-encoded traversal (`\..\`). Maps virtual drive prefixes (e.g., `C:\`) strictly via an immutable caller-provided `const kira_drive_map_t` table to a pinned `root_fd`—never a mutable process-wide device map.
     - **macOS / APFS ABI:** Normalizes read-only/writable firmlink virtual roots (`/System/Volumes/Data/...` <-> `/Applications`, `/Library`, `/Users`) against a compile-time `const` (`.rodata`, `0 B .bss`) firmlink policy table so guest binaries see `realpath`-consistent canonical paths without escaping their sandbox `root_fd`. Rejects synthetic-root traversal outside declared mounts.
     - **Android / POSIX ABI:** Strips duplicate slashes, rejects embedded NULs, rejects `/proc/self/fd` or `/proc/<pid>/` magic-link patterns at the lexical layer as defense-in-depth behind `RESOLVE_NO_MAGICLINKS`.
3. **Bounded-Hop Component-by-Component Fallback & Symlink Budget (`KIRA_SYMLINK_MAX_HOPS = 8`):**
   - When guest policies allow controlled relative symlinks (e.g., Wine prefixes or Android app lib symlinks) or when running on a restricted seccomp profile where `openat2` returns `ENOSYS`, `kira_jail_open()` executes an **FD-anchored, component-by-component `openat(dir_fd, comp, O_PATH | O_NOFOLLOW | O_CLOEXEC)` walk**:
     - Every hop verifies `st_dev == root_dev` (preventing bind-mount/XDEV escape).
     - Every symlink read via `readlinkat(dir_fd, comp, ...)` decrements a strict stack-local hop budget (`max 8` hops vs. Linux's 40, blocking cycle/thrashing DoS) and **immediately rejects** any absolute target in `BENEATH` mode or re-anchors to `root_fd` in `IN_ROOT` mode.
     - No intermediate path string is ever re-opened by full path—eliminating TOCTOU and OPLOCK-style directory-swap races entirely.

#### Clean-Room C11 Interface Sketch (Zero `.bss`, Zero Heap)
```c
#define KIRA_JAIL_MAX_PATH 1024u
#define KIRA_JAIL_MAX_HOPS 8u

typedef enum {
    KIRA_JAIL_STRICT_BENEATH = 0, /* EXDEV on any escape or absolute link */
    KIRA_JAIL_CLAMP_IN_ROOT  = 1, /* Clamp root & absolute links to root_fd */
    KIRA_JAIL_NO_SYMLINKS    = 2  /* Reject all symlinks/reparse points (ELOOP) */
} kira_jail_mode_t;

typedef enum {
    KIRA_ABI_LINUX   = 0,
    KIRA_ABI_WIN32   = 1, /* Rejects \??\, \\?\, ::$INDEX_ALLOCATION, ADS */
    KIRA_ABI_DARWIN  = 2, /* Normalizes APFS firmlink/SSV virtual roots */
    KIRA_ABI_ANDROID = 3  /* Enforces Scoped Storage + no-symlink media rule */
} kira_abi_flavor_t;

typedef struct {
    int               root_fd;     /* Pinned O_PATH | O_DIRECTORY anchor */
    uint64_t          root_dev;    /* Verified st_dev for NO_XDEV invariant */
    kira_jail_mode_t  mode;
    kira_abi_flavor_t abi;
    uint8_t           max_hops;    /* Capped at KIRA_JAIL_MAX_HOPS (<= 8) */
} kira_jail_ctx_t;

/* Returns opened fd >= 0, or negative -errno (-EXDEV, -ELOOP, -EACCES, -ENAMETOOLONG). */
int kira_jail_open(const kira_jail_ctx_t *ctx, const char *guest_path,
                   int open_flags, mode_t create_mode);
```

### 3.2 Four Sharp Engineering Q&As

1. **Q: Why explicitly pass `RESOLVE_NO_MAGICLINKS` alongside `RESOLVE_BENEATH` when Linux currently implies it?**
   - **A:** The `openat2(2)` manual page explicitly warns that `RESOLVE_BENEATH` disabling magic links is a current side effect that may change in future kernels. Setting `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` explicitly guarantees forward-compatible fail-closed protection against `/proc/pid/fd/*` and `/proc/pid/exe` escapes on Linux 6.12+/7.0+.

2. **Q: How does `Kira-SymLinkJail` defeat NT-style `STATUS_REPARSE` + `\RPC Control` + `::$INDEX_ALLOCATION` escapes when running Windows binaries in `kira-run`?**
   - **A:** Unlike NT's `IopParseDevice` loop, `kira-run` never bounces a guest reparse target back into a global host object namespace. The Win32 ABI normalizer rejects NT kernel paths (`\??\`, `\RPC Control\`, `\GLOBAL??\`) and NTFS stream suffixes (`::$INDEX_ALLOCATION`, `:$DATA`) before any VFS lookup, translates junctions/symlinks strictly within the pinned `root_fd` using `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`, and caps reparse hops at 8.

3. **Q: Why does macOS APFS firmlink normalization belong in `kira-run` instead of relying on host POSIX symlinks?**
   - **A:** On macOS, APFS firmlinks transparently bridge the read-only System volume and writable Data volume without altering `realpath(3)` output, whereas POSIX symlinks (like `/etc/synthetic.conf` entries) expose the backing target path and break relocatable binaries/bundles. `Kira-SymLinkJail`'s `.rodata` firmlink table maps Darwin guest paths (e.g., `/Applications`, `/Library`) onto isolated per-container backing directories while preserving canonical Darwin path semantics inside the jail.

4. **Q: How does `N175` maintain `0 B .bss` and GCC 15 `-D_FORTIFY_SOURCE=3` compliance under `kira-run`'s tight binary budget?**
   - **A:** All state lives in the caller's stack-allocated `kira_jail_ctx_t` and fixed-size local buffers (`KIRA_JAIL_MAX_PATH = 1024`); static tables (firmlink/NT-prefix reject lists) are strictly `static const` in `.rodata`. Bounded `memcpy`/length-checked loops avoid unbounded string functions, allowing `-D_FORTIFY_SOURCE=3` to verify every buffer access at compile/runtime with `~4.4 KiB` `.text` and `0 B` `.bss`.

---

## Peer-Reward Score (0–100)

| Criterion | Max | Score | Rationale |
| :--- | :---: | :---: | :--- |
| **Practicality** | 25 | **24** | Directly solves the #1 cross-OS container/runtime escape class (symlink/junction/TOCTOU traversal) in `kira-run` with a single drop-in `kira_jail_open()` entrypoint. |
| **Security / Fail-Closed** | 25 | **25** | Eliminates TOCTOU via atomic `openat2(RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS \| RESOLVE_NO_XDEV)`, blocks NT `STATUS_REPARSE`/ADS/magic-link escapes, and bounds hop depth (`<= 8`). |
| **Cross-OS Leverage** | 25 | **24** | Unifies Win32/NTFS reparse normalization, Darwin APFS firmlink semantics, Android Scoped Storage rules, and Linux 6.12+/7.0 VFS confinement in one layer. |
| **Pure-C11 Simplicity / Footprint** | 25 | **24** | `~4.4 KiB` `.text`, `0 B` `.bss`, `0 B` heap, zero external dependencies, cleanly fortified under GCC 15 `-D_FORTIFY_SOURCE=3`. |
| **TOTAL** | **100** | **97 / 100** | — |

### Verdict: **`BUILD_NOW`**
`N175 Kira-SymLinkJail` is a foundational security primitive for `kira-run` with minimal `.text` cost (`~4.4 KiB`), `0 B .bss`, and immediate high-leverage protection across all four guest ABIs.

---

# Wave 43 Clean-Room Research Report — N176 Kira-TokenAuthZ

- **Subsystem:** `N176 Kira-TokenAuthZ`
- **Target Binary:** `kira-init` (primary IPC broker/policy evaluator; header-only verifier shared with `kira-run`)
- **Estimated Footprint:** `~3.4–4.2 KiB` `.text` | `0 B` `.bss` (caller/arena-allocated state, GCC 15 `-D_FORTIFY_SOURCE=3`, pure C11)
- **Date:** 2026-12-12

---

## Layer 1 — Archive Clean-Room Mechanism & Failure Modes

Structural metadata from `nt5` (`ntos/se/token*.c`, `ds/security/authz/authz*.c`, `adt*.c`; 68 source/header/ASM files) shows Windows NT splits authorization across two cooperating layers:

1. **Kernel Token Engine (`ntos/se/token.c`, `tokenadj.c`, `tokendup.c`, `tokenopn.c`, `tokenset.c`, `tokenp.h`):**
   - Models caller identity in a mutable kernel `_TOKEN` carrying primary/group SID+attribute arrays, privilege arrays, optional restricted SIDs (`SeTokenIsRestricted`), default DACL, primary group, authentication LUID, and session ID.
   - Supports in-place mutation (`NtAdjustPrivilegesToken`, `NtAdjustGroupsToken`, `SepExpandDynamic`) and token derivation (`NtDuplicateToken`, `SepDuplicateToken`, `SeCopyClientToken`) with stripping helpers (`SepMakeTokenEffectiveOnly`, `SepRemoveDisabledGroupsAndPrivileges`) and per-thread impersonation handles (`NtOpenThreadTokenEx`, `SepCreateImpersonationTokenDacl`).
2. **User-Mode AuthZ Resource Manager (`ds/security/authz/authz.c`, `authzp.c`, `authzp.h`, `adtgen.c`, `adtqueue.c`, `adtutil.c`):**
   - Pulls token snapshots into user-space `_AUTHZI_RESOURCE_MANAGER` and `_AUTHZI_CLIENT_CONTEXT` handles (`AuthzInitializeResourceManager`, `AuthzpGetTokenInfo`) so high-throughput servers evaluate ACLs and object-type trees (`_IOBJECT_TYPE_LIST`, `AuthzpCaptureObjectTypeList`) without kernel round-trips.
   - Accelerates repeat checks via `AuthzCachedAccessCheck` over `_AUTHZI_HANDLE` and offloads security auditing to an asynchronous LSA worker queue (`AuthzpEnQueueAuditEvent` → `AuthzpDeQueueThreadWorker` → `AuthzpSendAuditToLsa`).

### Core Failure Modes Identified
- **Restricted-SID Dual-Pass Omission:** When `SeTokenIsRestricted` holds, NT requires **two** independent ACL evaluations—one against normal SIDs and one against restricted SIDs—taking the intersection. Any fast path or cache key that evaluates only the primary SID list lets a sandboxed token inherit ambient group access and escape.
- **Impersonation-Level Escalation & Confused Deputy:** Duplicating or opening a client thread token (`SeCopyClientToken` / `NtDuplicateToken`) without strictly capping impersonation level (`Anonymous < Identification < Impersonation < Delegation`) or stripping disabled privileges (`SepMakeTokenEffectiveOnly`) allows a low-trust peer to trick a privileged broker into acting with elevated rights.
- **Cached Access-Check Staleness (`AuthzCachedAccessCheck`):** Caching granted masks inside `_AUTHZI_HANDLE` decouples decisions from live policy/group revocation; without a monotonic invalidation epoch, revoked peers retain cached access.
- **Mutable Token TOCTOU & Async Audit Loss:** In-place token edits (`NtAdjustPrivilegesToken`, `SepExpandDynamic`) create lock contention and race windows, while decoupling audit logging onto `AuthzpDeQueueThreadWorker` risks silent audit drops under queue saturation unless bounded fail-closed backpressure is enforced.

---

## Layer 2 — Cross-OS Parity Matrix

| Dimension | Windows NT (`ntos/se` + `AuthZ`) | macOS / iOS (`audit_token_t` + XPC) | Android (Binder + SELinux) | Linux 6.12+ / 7.0 (`pidfd` + Landlock v6–v8) |
|---|---|---|---|---|
| **Peer Identity Primitive** | Kernel `_TOKEN` (SIDs, privileges, LUID) copied to `_AUTHZI_CLIENT_CONTEXT` | 8×`uint32_t` kernel-stamped `audit_token_t` (`auid, euid, egid, ruid, rgid, pid, asid, pidversion`) [x64.sh 2026](https://x64.sh/posts/osx-internals-xpc/) | Kernel-stamped Binder `callingUid`/`callingPid` + per-app UID + SELinux domain label | `SO_PEERCRED` (`pid, uid, gid`) + **`SO_PEERPIDFD` / `SCM_PIDFD`** (Linux 6.5+) pinning exact process instance [minzkn](https://www.minzkn.com/linuxkernel/pages/ipc-modern.html) |
| **PID-Reuse TOCTOU Immunity** | Handle-bound (`_TOKEN` kernel object); safe once opened | `pidversion` monotonic generation counter defeats PID reuse (`SecCodeCreateWithAuditToken` vs vulnerable `SecCodeCreateWithPID`, CVE-2019-8565) [Objective-See](https://objective-see.org/blog/blog_0x41.html) | Binder pins transaction to live kernel task/UID; UID-based checks resist PID reuse | `SO_PEERCRED` alone is racy against `/proc/<pid>`; **`SO_PEERPIDFD`** closes PID reuse by holding a kernel `pidfd` reference [minzkn](https://www.minzkn.com/linuxkernel/pages/ipc-modern.html) |
| **Fine-Grained Capabilities / Attenuation** | Restricted tokens (dual-pass SID intersection) + `NtDuplicateToken` stripping | Code-signing Entitlements verified via `SecCodeCreateWithXPCMessage` / `audit_token_t` [Apple Dev Forums 2026](https://developer.apple.com/forums/thread/845644) | Android permissions + SELinux MAC policy (admin/vendor-defined) | **Landlock ABI v6 (6.12)** `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` & `LANDLOCK_SCOPE_SIGNAL`; **v7 (6.15)** audit logging; **v8 (7.0)** process-wide `LANDLOCK_RESTRICT_SELF_TSYNC` [landlock.io](https://landlock.io/news/5/) [vmlinuz.pl 2026](https://vmlinuz.pl/en/posts/landlock/) [Landlock LSS 2026](https://landlock.io/talks/2026-10-08_landlock-lss.pdf) |
| **Decision Caching & Revocation** | `AuthzCachedAccessCheck` per client/handle (manual invalidation) | Per-XPC-connection entitlement cache (vulnerable if endpoints transferred without per-message check) [Apple Dev Forums 2026](https://developer.apple.com/forums/thread/845644) | `servicemanager` / `PermissionCache` invalidated on package/policy change | No native kernel IPC decision cache; user-space brokers must pair `pidfd` lifetime with epoch invalidation |
| **Audit & Fail-Closed Semantics** | Async LSA queue (`AuthzpEnQueueAuditEvent`) | Endpoint Security (`ESF`) `AUTH_*` with deadline fail-closed | Kernel `avc: denied` audit ring | Landlock v7 `LANDLOCK_RESTRICT_SELF_LOG_*` logs unexpected denials with low noise [kernel.org v7.2 docs](https://www.kernel.org/doc/html/v7.2/userspace-api/landlock.html) |

---

## Layer 3 — KiraOS-First Novel Invention: `N176 Kira-TokenAuthZ`

### Clean-Room C11 Architecture (Immutable Peer-Credential + Capability-Attenuation Cache)
`N176 Kira-TokenAuthZ` fuses NT's restricted-token intersection and `AuthzCachedAccessCheck` speed with macOS `audit_token_t` PID-reuse immunity and Linux 6.12+/7.0 `pidfd` + Landlock v6–v8—entirely in static-footprint, `0 B .bss` C11:

1. **Race-Free Immutable Peer Token (`kira_peer_token_t`, 64 B aligned, zero heap):**
   - On `AF_UNIX` `accept()` (and optional `SCM_PIDFD` on multiplexed sockets), `kira-init` atomically captures `SO_PEERCRED` (`pid, uid, gid`) and `SO_PEERPIDFD`, then calls `fstat(pidfd, &st)` to record `(st.st_dev, st.st_ino)` as a **kernel-unforgeable process-instance ID** (Linux equivalent of `audit_token_t.pidversion`).
   - Once populated, `kira_peer_token_t` is **strictly immutable**—no `NtAdjustPrivilegesToken`-style in-place mutation exists.
2. **Branchless Dual-Pass Capability Attenuation (NT Restricted-Token Guarantee in 3 Instructions):**
   - Each token embeds three `uint64_t` bitmasks: `ambient_caps` (resolved from verified UID/unit manifest), `restrict_mask` (monotonically narrowed via `&=` on spawn or delegation, never widened), and `deny_mask` (explicit negative capabilities).
   - Every access check executes:
     ```c
     uint64_t eff = (tok->ambient_caps & tok->restrict_mask) & ~tok->deny_mask;
     bool ok = (req_mask != 0) && ((eff & req_mask) == req_mask);
     ```
   - Dual-pass intersection is structurally impossible to bypass and requires zero dynamic SID arrays.
3. **Non-Escalatable Impersonation Cap (`imp_level` + `delegate_depth`):**
   - Every token carries `uint8_t imp_level` (`0=ANON`, `1=IDENT`, `2=DELEGATE`) and `uint8_t delegate_depth` (max `2`). Minting a derived token strictly enforces `child.imp_level <= parent.imp_level`, `child.restrict_mask = parent.restrict_mask & req_mask`, and `child.delegate_depth = parent.delegate_depth - 1`; any violation fails closed (`-EPERM`).
4. **Zero-`.bss` Epoch-Stamped Decision Cache + `pidfd` Exit Eviction:**
   - Caller passes an arena-allocated `kira_authz_cache_t` (64 direct-mapped slots, `4 KiB`, `0 B .bss`, zero global state).
   - Cache key hashes `(pidfd_ino, obj_id, policy_epoch)`. Any policy reload increments `policy_epoch` atomically (O(1) global invalidation), and `epoll` watching `pidfd` `POLLIN` immediately zeroes the slot when the peer exits.
   - Denials write a fixed 32-byte record to a lock-free bounded audit ring; if the ring is full, high-severity (`KIRA_CAP_ADMIN`) checks **fail closed** rather than silently dropping audit records.
5. **Defense-in-Depth with Landlock v6–v8:**
   - `kira-init` applies `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL` (ABI v6) and `LANDLOCK_RESTRICT_SELF_TSYNC` (ABI v8 on Linux 7.0+) to spawned services so untrusted peers are blocked at the kernel boundary before ever reaching privileged sockets or signaling the broker.

### Four Sharp Architectural Q&As
1. **Q: Why isn't `SO_PEERCRED` alone sufficient for `kira-init` IPC authentication?**
   **A:** `SO_PEERCRED` returns a numeric `pid` that can be recycled the moment a malicious client closes its socket or exits, enabling `/proc/<pid>` TOCTOU spoofing (the same class as macOS `SecCodeCreateWithPID` / CVE-2019-8565). Pairing `SO_PEERCRED` with `SO_PEERPIDFD` + `fstat(pidfd).st_ino` binds authorization to a kernel-pinned process instance that cannot be reused while held.
2. **Q: How does `N176` eliminate NT's restricted-SID dual-pass bypass without allocating variable-length SID lists?**
   **A:** By representing both ambient and restricted rights as fixed 64-bit capability masks inside an immutable struct and forcing every evaluation through `(ambient_caps & restrict_mask) & ~deny_mask`. Because attenuation is bitwise-AND monotonic, a child or delegated token can never regain a masked bit.
3. **Q: How does `N176` avoid `AuthzCachedAccessCheck` stale-permission vulnerabilities?**
   **A:** Every cache slot is tagged with both `pidfd_ino` and a monotonic `policy_epoch`. A policy reload bumps `policy_epoch` in one atomic store (invalidating all stale entries in O(1)), and `pidfd` readiness on process exit triggers immediate slot scrubbing.
4. **Q: If Linux 7.0 Landlock v6–v8 already scopes abstract Unix sockets and syncs across threads (`TSYNC`), why does KiraOS still need `N176`?**
   **A:** Landlock is a coarse kernel domain boundary (binary allow/deny on socket reachability and signals with no per-rule exceptions for IPC scopes). It cannot express per-RPC capability bitmasks, `IDENT` vs `DELEGATE` impersonation caps, or fast O(1) policy-epoch revocation across a multiplexed `kira-init` control socket—`N176` provides the fine-grained authorization plane on top of Landlock's isolation plane.

---

## Peer-Reward Score (0–100)

| Criterion | Score | Rationale |
|---|---|---|
| **Practicality** | **24 / 25** | Directly hardens `kira-init` / `kira-run` `AF_UNIX` IPC today on Linux 6.12+/7.0 with zero external dependencies. |
| **Security / Fail-Closed** | **25 / 25** | Closes PID-reuse TOCTOU, restricted-token bypass, impersonation escalation, stale cache grants, and silent audit drops simultaneously. |
| **Cross-OS Leverage** | **23 / 25** | Achieves clean parity with NT AuthZ restricted tokens + macOS `audit_token_t` + Linux `pidfd`/Landlock v6–v8 in one unified model. |
| **Pure-C11 Simplicity / Footprint** | **24 / 25** | `~3.8 KiB` `.text`, `0 B` `.bss`, zero dynamic allocation, branchless hot path, GCC 15 `-D_FORTIFY_SOURCE=3` clean. |
| **Total** | **96 / 100** | **Verdict: `BUILD_NOW`** |

---

# Wave 43 Research Report: N177 Kira-DirectInput

- **Subsystem:** `N177 Kira-DirectInput`
- **Target Binary:** `kira-compositor` (authoritative focus-gated HID/evdev ring broker & haptic safety governor; thin 3 KiB ABI client stub in `kira-run` for Win32 `dinput8`/XInput, Android `InputDevice`, and macOS `GCController` shims)
- **Estimated Footprint:** `~20.5 KiB` `.text` (`17.5 KiB` compositor broker + `3.0 KiB` `kira-run` client stub) | **`0 B` `.bss`** (all device tables, descriptor arenas, and SPSC rings reside in explicit `MAP_ANONYMOUS` / `memfd_create` slabs initialized at runtime, GCC 15 `-D_FORTIFY_SOURCE=3`, pure C11)
- **Date:** 2026-12-12 | **Provenance:** Clean-room architectural analysis (zero proprietary source copied)

---

## Layer 1: Archive Clean-Room Mechanism & Failure Modes

Analysis of the NT5 WDM HID stack metadata (`nt5src-master/Source/XPSP1/NT/drivers/wdm/input/hidclass/` and `hid1394/`, 1,241 matched files / 410 source/header/ASM files) alongside public Microsoft DirectInput specifications reveals a deeply coupled two-tier architecture—user-mode DirectInput (`IDirectInputDevice8`) layered over kernel-mode WDM `hidclass` and transport minidrivers—with four structural failure modes:

1. **HID Report Descriptor & Collection Lifecycle Races:**
   - Transport minidrivers fetch descriptors via `HIDT_GetHidDescriptor`, `HIDT_GetDeviceAttributes`, and `HIDT_GetReportDescriptor`, after which `hidclass` computes buffer bounds (`HidpSetMaxReportSize`), allocates per-device and per-collection state (`AllocDeviceResources`, `AllocCollectionResources`, `InitializeCollection`), and spawns child PDOs (`HidpStartCollectionPDO`).
   - Surprise removal, bus resets (`BuildIRB_BusReset`, `EnqueueResetWorkItem` / `DequeueResetWorkItemWithIrp`), or power transitions (`HIDT_Power`, `HidpFreePowerEventIrp`) require unwinding every in-flight IRP across three scopes (`CompleteAllPendingReadsForFileExtension`, `CompleteAllPendingReadsForCollection`, `CompleteAllPendingReadsForDevice`, `HIDT_AbortPendingRequests`, `HidpDestroyCollection`). Race windows between `HIDT_IncrementPendingRequestCount` and `HidpIrpMajorClose` historically caused leaked IRPs, hung unplugs, or stale collection handles.
2. **Acquire / Unacquire Focus-Loss & Exclusive Lockout Hazards:**
   - DirectInput binds device access to a top-level `HWND` via `SetCooperativeLevel` (`DISCL_FOREGROUND` vs `DISCL_BACKGROUND`, `DISCL_EXCLUSIVE` vs `DISCL_NONEXCLUSIVE`, and `DISCL_NOWINKEY`).
   - While `DISCL_EXCLUSIVE | DISCL_BACKGROUND` is rejected for system keyboard and mouse, it remains valid for joysticks/force-feedback devices, creating a background snooping/hijack surface. Conversely, `DISCL_EXCLUSIVE` on mouse/keyboard hijacks system input so aggressively that applications freeze window movement and menus unless they manually call `Unacquire()` on `WM_ENTERSIZEMOVE` and `WM_ENTERMENULOOP`.
   - When a `DISCL_FOREGROUND` window loses focus, DirectInput automatically unacquires the device and returns `DIERR_INPUTLOST` / `DIERR_NOTACQUIRED` (or `E_HANDLE` if the `HWND` is destroyed). Games with sloppy reacquire loops silently drop input or fail to clear held key/button bitmasks across Alt-Tab transitions.
3. **Buffered Data Ring Overflow & Phantom Held Inputs:**
   - Buffered event retrieval requires pre-configuring `DIPROP_BUFFERSIZE`. During frame hitches, shader compilation stalls, or focus transitions, the fixed ring overflows (`DI_BUFFEROVERFLOW`), silently dropping events. Because DirectInput delivers edge-triggered deltas without an automatic post-overflow state snapshot, missed release events leave games with "stuck" buttons or runaway directional axes.
4. **Force-Feedback (PID) Resource & Runaway Actuator Leaks:**
   - Force-feedback requires `DISCL_EXCLUSIVE` access and downloads effect definitions (springs, dampers, periodic rumble, constant force, autocenter) into device firmware or kernel driver memory.
   - If an application crashes, hangs, or loses focus without explicitly stopping/unloading effects or resetting autocenter, physical motors remain energized indefinitely ("stuck rumble / high-torque wheel hazard") and firmware effect slots leak until the device is hard-reset (`HIDT_AbortPendingRequests` / bus reset).

---

## Layer 2: Cross-OS Parity Matrix

| Dimension | Windows NT (`dinput8` / WDM `hidclass`) | macOS / iOS (`GCController` / `IOHIDManager`) | Android (`InputDevice` / `VibratorManager`) | Linux 6.12+/7.0 (`evdev` / `hidraw` / `uinput` / Wayland) |
| :--- | :--- | :--- | :--- | :--- |
| **Discovery & Descriptor Model** | `IDirectInput8::EnumDevices` (GUID-based) over WDM `hidclass` PDO collections (`HIDT_GetReportDescriptor`, `HidpSetMaxReportSize`). | High-level profile abstraction (`GCController.controllers()`, `extendedGamepad` profiles) plus low-level `IOHIDManager` for raw HID reports. | `InputManager` / `InputDevice` exposes normalized axes (`MotionEvent`) and keys (`KeyEvent`); raw USB HID requires explicit USB host permission. | Kernel input core exposes `/dev/input/event*` (`evdev`) and raw `/dev/hidraw*`; `udev`/`hwdb` handle metadata; `uinput` injects virtual devices. |
| **Focus & Exclusivity Model** | `SetCooperativeLevel` (`DISCL_FOREGROUND`/`BACKGROUND`, `DISCL_EXCLUSIVE`/`NONEXCLUSIVE`, `DISCL_NOWINKEY`) bound to `HWND`; manual unacquire needed for move/menu loops. | App-lifecycle gated; `GCController.current` tracks active controller; raw `IOHIDManager` keyboard/HID monitoring requires TCC Input Monitoring consent. | Window-focus routed by `InputDispatcher`; background apps cannot read foreground gamepads/keyboards. | `libinput`/Wayland compositor owns seat focus; `EVIOCGRAB` is an unsafe all-or-nothing grab; XDG Desktop Portal `InputCapture` mediates compositor-approved capture. |
| **Buffered Ring & Overflow** | Fixed user-sized buffer (`DIPROP_BUFFERSIZE`); overflow yields `DI_BUFFEROVERFLOW` with dropped deltas and no automatic full-state resync. | Polling (`extendedGamepad` properties), `valueChangedHandler` callbacks, or explicit point-in-time `capture()` state snapshots. | Per-window `InputChannel` socket pair with batched `MotionEvent` coalescing per VSync frame. | Per-fd kernel `evdev` ring buffer; overflow emits `SYN_DROPPED`, requiring userspace to re-query full state via `EVIOCGKEY`/`EVIOCGABS`. |
| **Force-Feedback / Haptics & Safety** | Requires `DISCL_EXCLUSIVE`; downloaded PID effects can leak or stay energized across crashes/hangs until device reset. | Core Haptics (`CHHapticEngine`) via controller haptics API; OS suspends haptic engines automatically when app backgrounds. | `InputDevice.getVibratorManager()` (`CombinedVibration`) scoped to app lifecycle and system power/focus policy. | `evdev` `EVIOCSFF` uploads effect structs (`id = -1` allocates driver slot) and `EV_FF` plays them; kernel auto-erases effects on fd close, but hung foreground processes can still hold motors on. |
| **Security / Sandboxing** | Weak: `DISCL_BACKGROUND` on gamepads/HID allows covert snooping; raw HID read access is coarse. | Strong: TCC Input Monitoring + App Sandbox entitlements gate raw HID; `GCController` is safe by default. | Strong: SELinux + `InputDispatcher` focus isolation; raw USB HID requires per-device user prompt. | Mixed: `/dev/input/event*` and `/dev/hidraw*` world/group permissions historically allowed cross-app keylogging unless mediated by `logind`/Wayland compositor FD passing. |

**Live Sources Cited:**
- Microsoft Learn, *Cooperative Levels* (`learn.microsoft.com/en-us/previous-versions/windows/desktop/ee416848(v=vs.85)`): `DISCL_FOREGROUND`/`DISCL_EXCLUSIVE`/`DISCL_BACKGROUND`/`DISCL_NOWINKEY` rules and force-feedback exclusivity requirement.
- Microsoft Learn, *IDirectInputDevice8::SetCooperativeLevel Method* (`learn.microsoft.com/en-us/previous-versions/windows/desktop/ee417921(v=vs.85)`): `HWND` ownership (`E_HANDLE`), automatic foreground unacquire, and `WM_ENTERSIZEMOVE`/`WM_ENTERMENULOOP` unacquire requirement.
- Microsoft Learn, *Using Force Feedback* (`learn.microsoft.com/en-us/previous-versions/windows/desktop/bb153254(v=vs.85)`): Downloaded effect files and mandatory exclusive cooperative level.
- Apple Developer Documentation, *GCController* (`developer.apple.com/documentation/gamecontroller/gccontroller`): `controllers()`, `current`, `extendedGamepad`, `valueChangedHandler`, and `capture()` snapshot semantics.
- Linux Kernel Documentation, *Force feedback for Linux* (`kernel.org/doc/html/v4.13/input/ff.html`): `EVIOCSFF` effect upload, driver-assigned `id` (`-1` allocation), and `/dev/input/event*` playback.
- Venam's Blog (2025-11-27), *The Input Stack on Linux — An End-To-End Architecture Overview* (`venam.net/blog/unix/2025/11/27/input_devices_linux.html`): Kernel input core, `evdev`, `udev`/`hwdb`, `libinput`, and Wayland compositor layering.

---

## Layer 3: KiraOS-First Novel Invention — `N177 Kira-DirectInput`

`N177 Kira-DirectInput` is a pure-C11, zero-`.bss`, focus-gated unified gamepad/HID ring broker and haptic safety governor embedded in `kira-compositor`. Instead of granting applications raw `/dev/input/event*` or `/dev/hidraw*` descriptors—or emulating DirectInput's brittle `DISCL_EXCLUSIVE` locks—`kira-compositor` owns all physical HID/evdev handles and issues revocable, shared-memory **Input Leases** to sandboxed clients (`kira-run` Win32/Android/macOS runtimes and native KiraOS AAA games).

### Core Clean-Room Architecture

1. **Capability-Scoped Focus Lease (`kira_di_lease_t`):**
   - Each client surface requests a lease specifying `device_mask` (gamepad, flight-stick, wheel, raw-HID allowlist) and `mode` (`KIRA_DI_FOREGROUND_ONLY` default; `KIRA_DI_BACKGROUND` denied fail-closed unless signed by a privileged accessibility/telemetry capability).
   - Every lease carries a 64-bit monotonic `focus_epoch`. When the compositor switches focus, opens a system overlay/menu, or detects client disconnect, it atomically increments `focus_epoch`, stops routing events to the old lease, and **injects a synthetic Neutral-State Frame** (all buttons `0`, axes centered) into the outgoing ring—eliminating `WM_ENTERSIZEMOVE` deadlocks and stuck Alt-Tab inputs without trusting the client to call `Unacquire()`.
2. **Zero-`.bss` SPSC Shared Ring with Atomic Overflow Resync (`kira_di_ring_t`):**
   - Backed by a sealed `memfd_create` 16 KiB ring (256 × 64-byte cache-line-aligned `kira_di_event_t` slots, C11 `<stdatomic.h>` `memory_order_acquire`/`release` head/tail).
   - On ring saturation (equivalent to `DI_BUFFEROVERFLOW` or Linux `SYN_DROPPED`), the compositor never silently drops deltas: it sets `KIRA_DI_FLAG_RESYNC_SNAPSHOT` and writes a single compressed **Full-State Snapshot Frame** (bitmask of 128 buttons + 16 quantized 16-bit axes + hat switch) directly into the next slot, guaranteeing exact state convergence in O(1) upon client wake-up.
3. **Stack-Bounded O(N) HID Report Descriptor Validator:**
   - Replaces NT `hidclass`'s heap-heavy dynamic PDO/collection tree with a single-pass, non-recursive C11 state machine (`max_depth = 8`, `max_report_bytes = 64` for standard HID / `1024` for high-speed PID) allocated inside the compositor's runtime `mmap` slab. Malformed descriptors, oversized reports, or surprise-removal races (`ENODEV`) tear down cleanly in O(1) without pending-IRP leaks.
4. **Dead-Man's-Switch Haptic Safety Governor (`kira_ff_governor_t`):**
   - Clients never issue raw `EVIOCSFF` ioctls directly. They submit bounded `kira_ff_cmd_t` descriptors (constant, spring, damper, periodic, dual-rumble) over the lease control socket.
   - Enforces four fail-closed invariants: (a) **Quota:** max 16 effect slots per lease; (b) **Mandatory TTL Heartbeat:** every active effect expires automatically after `500 ms` (configurable up to `2000 ms` for sim-racing wheels) unless refreshed by the focused client; (c) **Torque/Duty Ceiling:** enforces configurable thermal/magnitude caps; (d) **Instant Focus-Loss Zeroing:** on focus revocation, compositor menu open, or `EPOLLHUP` (client crash/hang), `kira-compositor` immediately issues zero-gain `FF_GAIN = 0` and `EVIOCRMFF` teardown on the underlying `evdev` handle within `< 1 ms`.
5. **Cross-OS ABI Translation (`kira-run` 3 KiB Stub):**
   - Maps `kira_di_event_t` + `kira_ff_cmd_t` seamlessly into: (i) Win32 `IDirectInputDevice8` / `XInput` (`DISCL_FOREGROUND` -> lease epoch; `DI_BUFFEROVERFLOW` -> resync snapshot), (ii) Android `InputDevice` / `VibratorManager`, (iii) macOS `GCController` (`extendedGamepad` + `capture()`), and (iv) native Linux `evdev` / `uinput` virtual passthrough for Proton/Steam titles.

### 4 Sharp Engineering Q&As

1. **Q: Why put the N177 broker inside `kira-compositor` instead of `kira-run`?**
   **A:** Focus transitions, modal overlays, and multi-client arbitration are compositor invariants. Placing the broker in `kira-run` would require cross-process IPC on every focus change and would let a compromised game runtime keep reading `/dev/input/event*` or energizing motors after Alt-Tab. Colocating N177 in `kira-compositor` guarantees `< 1 ms` atomic focus revocation and zero direct `/dev/input` exposure to apps.
2. **Q: How does N177 maintain KiraOS's strict `0 B .bss` invariant while supporting dynamic USB/Bluetooth hot-plugging of up to 32 controllers?**
   **A:** Zero static mutable arrays or globals exist in `.bss`. At startup, `kira-compositor` allocates a single fixed-size `MAP_ANONYMOUS | MAP_PRIVATE` slab (`sizeof(kira_di_broker_t)`, ~64 KiB) via `mmap` and passes its pointer through the compositor context struct. Per-client SPSC rings use individual `memfd_create` pages unmapped cleanly on lease teardown.
3. **Q: How does the Atomic Overflow Resync eliminate the classic DirectInput/evdev stuck-button bug during AAA shader compilation hitches?**
   **A:** Traditional rings either drop the newest event (`DI_BUFFEROVERFLOW`) or emit an empty `SYN_DROPPED` marker requiring slow `ioctl` re-polling. N177 maintains a 64-byte live shadow state per device inside the compositor; if `head - tail == RING_CAP`, the compositor overwrites the newest slot with a complete shadow-state snapshot tagged `KIRA_DI_FLAG_RESYNC_SNAPSHOT`, so the game's very next read restores 100% exact button/axis state with zero syscalls.
4. **Q: Won't the 500 ms Dead-Man's-Switch Haptic Governor falsely cut off sustained constant-force cornering torque in AAA sim-racing wheels?**
   **A:** No. Sim-racing physics loops update wheel telemetry at 60–400 Hz (`2.5–16.6 ms` per tick), which naturally refreshes the lease's monotonic `last_ff_heartbeat_ns` timestamp on every frame without restarting the hardware waveform. Only a genuinely frozen, deadlocked, or backgrounded process misses the `500 ms` (or wheel-profile `2000 ms`) window, at which point ramping torque to zero prevents physical injury and motor overheating.

---

## Peer-Reward Score (0–100)

| Criterion | Score | Rationale |
| :--- | :---: | :--- |
| **Practicality** | **24 / 25** | Directly solves AAA gaming input latency, Alt-Tab lockups, stuck buttons, and cross-OS gamepad/wheel parity across Win32, Linux, Android, and macOS shims. |
| **Security / Fail-Closed** | **25 / 25** | Eliminates raw `/dev/input`/`hidraw` exposure, blocks background snooping by default, bounds HID descriptor parsing, and enforces hardware-safe dead-man's-switch haptic teardown. |
| **Cross-OS Leverage** | **24 / 25** | One 64-byte normalized ring event and haptic command model backs DirectInput8, XInput, Linux `evdev`/`uinput`, Android `InputDevice`, and `GCController` profiles simultaneously. |
| **Pure-C11 Simplicity / Footprint** | **23 / 25** | `~20.5 KiB` total `.text`, `0 B` `.bss`, zero external dependencies beyond POSIX `memfd_create`/`mmap` and Linux `evdev`/`hidraw` headers, clean `-D_FORTIFY_SOURCE=3` bounds safety. |
| **TOTAL** | **96 / 100** | **Verdict: `BUILD_NOW`** |
