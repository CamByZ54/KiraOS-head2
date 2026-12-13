# Subsystem 02: Process, Thread & Priority Scheduling Architecture — Clean-Room Study & Deep Self-Q&A

**Target System:** KiraOS `v0.1.0-alpha` (Linux-native C11 OS: `kira-init`, `kira-run`, `kira-compositor`, `kira_sched_edf`, `kira_cgroup`/`kira_cgroupv2`, `kira_gamemode`, `kira_worksteal`)  
**Clean-Room Methodology:** Architectural concepts, scheduling invariants, and resource-grouping trade-offs were derived strictly by high-level structural inspection of historical NT5/Win2K kernel design (`ntos/ke`, `ntos/ps`) in memory without extracting archives to disk and without copying any proprietary code, comments, or private data structure definitions. All KiraOS recommendations are 100% Linux-native.

---

## 1. High-Level Architectural Synthesis

### 1.1 Priority-Driven 32-Level Dispatcher vs. Linux CFS/EEVDF

Classical NT-family kernels implement a **strictly preemptive, 32-level fixed/dynamic priority dispatcher** (levels `0–31`):

- **Priority Bands:** Level `0` is reserved for system zero-page/idle housekeeping; levels `1–15` form the **variable (dynamic) band** for normal interactive and background threads; levels `16–31` form the **real-time band** where dynamic boosts and decay are disabled and threads execute strictly in FIFO order per priority level until they block, yield, or are preempted by a strictly higher level.
- **$O(1)$ Ready-Queue Selection:** Ready threads are indexed into 32 per-priority doubly linked queues paired with a 32-bit ready-summary bitmask. Finding the highest-priority runnable thread reduces to a single bit-scan instruction (`O(1)`).
- **SMP Evolution (Win2K $\to$ NT5/XP):** Early Win2K designs serialized ready-queue manipulation behind a single global dispatcher lock and global ready queues, which became an SMP bottleneck as core counts grew. Subsequent NT5 iterations partitioned ready queues and ready-summary bitmasks into per-processor control blocks (PRCBs) with deferred ready lists, allowing cross-CPU wakeups to minimize global lock contention while preserving ideal-processor affinity.
- **Linux Evolution (CFS $\to$ EEVDF):** Linux's mainline fair scheduler (`SCHED_OTHER`) moved from Completely Fair Scheduler (CFS) to **Earliest Eligible Virtual Deadline First (EEVDF)** in Linux 6.6+. Instead of 32 discrete strict-priority queues with heuristic boosts, EEVDF assigns every task a continuous **virtual runtime (`vruntime`)**, a **weight** (derived from `nice` values `-20..+19`), and a **virtual deadline** ($vd_i = ve_i + \frac{r_i}{w_i}$, where $ve_i$ is virtual eligible time and $r_i$ is the task's requested slice). Only **eligible** tasks (those that have not over-consumed their fair share, i.e., lag $\ge 0$) compete, and among eligible tasks, the one with the earliest virtual deadline runs next. Short-slice interactive tasks naturally get earlier virtual deadlines without ad-hoc boost heuristics.
- **Linux Multi-Class Hierarchy (`sched_setscheduler` / `sched_setattr`):** Linux layers strict scheduling classes *above* EEVDF: `SCHED_DEADLINE` (EDF + Constant Bandwidth Server admission control) > `SCHED_FIFO` / `SCHED_RR` (POSIX real-time priorities `1–99`, guarded by `sched_rt_runtime_us` / `sched_rt_period_us` = 95% default cap) > `SCHED_OTHER` / `SCHED_BATCH` (EEVDF) > `SCHED_IDLE`.

### 1.2 Foreground Quantum Separation, I/O Priority Boosts & Starvation Avoidance

To preserve desktop responsiveness under a strict-priority model, NT-family dispatchers rely on three coupled heuristics:

1. **Wait-Completion & I/O Priority Boosts:** When a variable-band thread (`priority < 16`) wakes from a wait (disk I/O, network packet, UI input event, or mutex/semaphore release), the dispatcher applies a temporary priority increment (capped at level `15`, never crossing into real-time `16–31`). Upon each quantum expiration, the boosted priority decays by `1` until returning to the thread's base priority. This biases the scheduler toward I/O-bound and event-driven threads over CPU-bound loops.
2. **Foreground Quantum Separation:** A configurable quantum table adjusts time-slice lengths for processes in the active foreground window versus background processes (e.g., short/variable workstation quanta with 1x/2x/3x foreground multipliers vs. long/fixed server quanta). Longer foreground quanta reduce context-switch overhead and cache thrashing for active interactive or 3D workloads.
3. **Starvation Avoidance (Balance Set Manager):** Strict priority queues can permanently starve low-priority threads (and cause unbounded priority inversion when a low-priority thread holds a lock needed by a high-priority thread). A periodic kernel housekeeping thread scans ready queues for threads that have remained runnable without execution beyond a wait-tick threshold, temporarily boosting a bounded batch of starved threads to priority `15` with an extended quantum so they can make forward progress and release held locks.

By contrast, Linux EEVDF eliminates the need for separate starvation-avoidance scanners inside `SCHED_OTHER` because every runnable task's lag grows while waiting until it becomes eligible and its virtual deadline wins. However, Linux still requires **explicit priority inheritance** (`FUTEX_LOCK_PI`) for mutexes across `SCHED_FIFO`/`SCHED_DEADLINE` boundaries, and **explicit cgroup/nice/affinity policies** because the Linux kernel has no built-in concept of a "foreground desktop window" (window focus lives in user space inside `kira-compositor`).

### 1.3 Executive Job Objects vs. Linux cgroups v2

NT Executive **Job Objects** group a tree of processes into a single administrative and accounting unit with enforceable limits:

- Active process count cap, per-process and per-job CPU execution time limits, per-process and per-job virtual/commit memory limits, working-set min/max bounds, CPU affinity masks, priority/scheduling class overrides, unhandled-exception termination, breakaway permissions, and atomic **terminate-all-processes-in-job** semantics.

Linux **cgroups v2** (unified single hierarchy under `/sys/fs/cgroup`) provides a strictly stronger, hierarchical, kernel-enforced counterpart:

| Capability | NT Job Objects | Linux cgroups v2 | KiraOS `v0.1.0-alpha` Current State |
| :--- | :--- | :--- | :--- |
| **Process-Tree Grouping** | Job object assignment (with optional breakaway) | Hierarchical `cgroup.procs` (no unprivileged breakaway) | `kira-init` tracks single child `pid` only; `kira-run` forks 1 child |
| **Atomic Tree Teardown** | Terminate-all-processes-in-job | `cgroup.kill` (atomic `SIGKILL` to entire subtree, race-free) | `kira-init` signals individual `pid` + `waitpid(-1, WNOHANG)` orphan reap |
| **CPU Share & Throttling** | Scheduling class + per-job/process time caps | `cpu.weight` (1–10000), `cpu.max` (`quota period`), `cpu.idle` | `kira_cgroup.h` & `kira_cgroupv2.h` exist as libraries; **not yet wired** into `kira-init`/`kira-run` |
| **CPU Topology Pinning** | Job-level affinity bitmask | `cpuset.cpus` / `cpuset.cpus.partition` (isolated/root) | `kira_gamemode.h` computes P-core/CCD0 masks; **not yet applied** by `kira-run` |
| **Memory Protection & Caps** | Job/process commit & working-set limits | `memory.min` (hard protection), `memory.low`, `memory.high` (throttle), `memory.max` (OOM) | `kira-run` uses `setrlimit(RLIMIT_AS)` only (per-process virtual address space) |
| **Fork-Bomb Containment** | Active process limit | `pids.max` (strict hierarchical task/thread cap) | `kira_cgroup.h` parses `pids.max`; **not enforced** by `kira-init` or `kira-run` |
| **I/O QoS & Stall Visibility** | Basic I/O accounting | `io.weight`, `io.latency`, `io.max` + PSI (`/proc/pressure/{cpu,memory,io}`) | `kira_cgroup_io.h` & `kira_cgroupv2.h` PSI parsers exist; **not wired** into runtime |

### 1.4 KiraOS `v0.1.0-alpha` Gaming & Desktop Latency Goals

Inspecting `src/kira_init.c` (1,901 lines) and `src/kira_run.c` (2,968 lines) alongside KiraOS's standalone C11 modules reveals a clear architectural gap:

- **`kira-init`** already delivers reliable PID-1 and userland supervision (`KIRA_MAX_RESTARTS = 10`, exponential backoff `KIRA_BACKOFF_INIT_SEC = 1U` to `KIRA_BACKOFF_MAX_SEC = 30U`, `KIRA_RESTART_COOLDOWN_MS = 1000LL`, `service-info` and `reset-restarts` IPC commands, and EINTR-safe orphan reaping), but has **zero** cgroup v2, `setrlimit`, or `sched_setscheduler` integration.
- **`kira-run`** already enforces `--profile strict|gaming|network` via seccomp-BPF and Landlock, plus POSIX `setrlimit()` (`RLIMIT_AS` 16–65,536 MB, `RLIMIT_CPU` 1–86,400 s, `RLIMIT_CORE = 0`, `RLIMIT_NOFILE = 1024`), but does **not** yet attach children to cgroups v2 (`PROFILE_SANDBOX_APP` / `PROFILE_GAME_HIGH` / `PROFILE_SYSTEM_DAEMON` in `kira_cgroup.h`), apply `kira_gamemode.h` affinity/`IOPRIO_CLASS_RT` plans, or configure `SCHED_OTHER` nice/EEVDF weights and `RLIMIT_NOFILE` headroom for Proton/DXVK.
- Meanwhile, KiraOS already ships production-ready, zero-allocation C11 modules—`kira_sched_edf.h` (EDF + CBS 95% admission control for compositor/audio/input), `kira_worksteal.h` (Chase-Lev lock-free work-stealing deque), `kira_cgroup.h`, `kira_cgroupv2.h`, `kira_cgroup_io.h`, and `kira_gamemode.h`—that can be directly wired into `kira-init` and `kira-run`.

---

## 2. Eight Deep Self-Q&A Pairs

### Q1. Why does NT's foreground quantum boost + I/O wait boost feel snappy on desktops, and how should KiraOS replicate that responsiveness under Linux EEVDF without kernel patches?

**Answer:**  
NT achieves low input-to-photon latency by coupling two kernel-side signals: (1) waking a GUI/input thread from an event wait immediately boosts its priority above CPU-bound background threads, and (2) the foreground window's process receives longer quanta so it finishes rendering frames with fewer preemptions. Linux's EEVDF already solves half of this natively: an idle or event-driven task accumulates positive virtual lag while sleeping, so upon wakeup it becomes immediately eligible with an early virtual deadline. However, Linux has **no kernel awareness of window focus**. If a background shader compiler, `kira-ai` inference worker, or package extraction saturates all cores at `nice 0`, the focused Wayland client and `kira-compositor` still contend on equal footing.

KiraOS should replicate—and surpass—NT's foreground separation in user space using a **three-tier cgroup v2 hierarchy** driven by `kira-compositor` focus events:
1. **`/kira/rt-shell` (`kira-compositor`, input/audio pipeline):** `cpu.weight = 1000`, `memory.min` protection (e.g., 256–512 MiB so compositor framebuffers are never reclaimed), and `SCHED_RR` (low RT priority 10–20) or `SCHED_DEADLINE` via `kira_sched_edf` for vblank-critical commit threads.
2. **`/kira/foreground` (focused app / active game):** `cpu.weight = 400`, `io.weight = 500`, `nice = -5` (within `RLIMIT_NICE`). When window focus changes, `kira-compositor` migrates the newly focused PID/cgroup weight rather than moving all threads between cgroups (updating `cpu.weight` on the app's leaf cgroup is lock-light and avoids cross-cgroup migration overhead).
3. **`/kira/background` (unfocused apps, `kira-pkg`, indexing, background `kira-ai`):** `cpu.weight = 50` (or `cpu.idle = 1` for batch jobs), `io.weight = 50`. Under EEVDF, this guarantees immediate preemption for foreground wakeups while keeping 100% throughput when the foreground is idle.

---

### Q2. What causes 1% low FPS stutters in Proton/DXVK AAA gaming on Linux, and why does `kira-run --profile gaming` currently risk making them worse?

**Answer:**  
1% low FPS drops in Proton/DXVK are rarely caused by average CPU throughput; they are caused by **tail-latency spikes** from four sources: (1) background threads preempting the game's main render/command-submission thread right before `vkQueueSubmit`, (2) DXVK/Fossilize pipeline/shader compilation threads competing on the same physical cores as the game's render loop, (3) cross-CCD or P-core-to-E-core thread migrations blowing L2/L3 caches, and (4) file-descriptor exhaustion or slow `wineserver` IPC when `esync`/`fsync` runs out of descriptors.

Inspecting `src/kira_run.c` reveals two immediate hazards for `--profile gaming`:
- **`KIRA_RLIMIT_NOFILE_MAX` is hardcoded to `1024U`:** Modern Proton/Wine `esync` requires hundreds of thousands of `eventfd` descriptors (standard Linux gaming distros set soft/hard `RLIMIT_NOFILE` to `524288` or `1048576`). Capping `RLIMIT_NOFILE` at `1024` will force Wine to silently fall back from `esync` to slow `wineserver` RPCs—catastrophically degrading 1% lows—or crash DXVK asset streaming.
- **No `RLIMIT_AS` exemption or affinity/I/O-priority wiring:** Setting `RLIMIT_AS` (virtual address space) on Proton/DXVK breaks Wine's large virtual memory reservations (often 16–64+ GiB of uncommitted `PROT_NONE` mappings for Win64 address-space layout and Vulkan sparse bindings) long before physical RAM is exhausted.

Fixing this in `kira-run --profile gaming` means: raising `RLIMIT_NOFILE` to `524288` (or inheriting host hard limit), replacing `RLIMIT_AS` with cgroup v2 `memory.high`/`memory.max` (physical RSS + swap accounting), placing the game in `/kira/gaming` (`PROFILE_GAME_HIGH`), applying `kira_gamemode.h`'s `kira_gm_compute_plan()` P-core/CCD0 `sched_setaffinity()` + `IOPRIO_CLASS_RT`/`BE` priority, and clamping background shader-compilation helpers or non-game daemons to E-cores/secondary CCDs.

---

### Q3. How does NT's Balance Set Manager prevent starvation and priority inversion, and what is the Linux-native equivalent for KiraOS daemons and real-time threads?

**Answer:**  
In a strict 32-level priority dispatcher, a medium-priority CPU-bound thread can indefinitely preempt a low-priority thread holding a shared lock while a high-priority thread blocks on that lock (unbounded priority inversion). NT mitigates this in two ways: (1) mutexes/resources can propagate priority, and (2) the **Balance Set Manager** periodically scans ready queues (levels `1–14`), detects threads that have waited longer than a threshold (e.g., ~3–4 seconds of clock ticks), and temporarily boosts a small batch per scan to priority `15` with a doubled quantum so they can execute and release locks. This is effective as a safety net, but its multi-second detection latency is far too slow for 60–240 Hz desktop/audio frames (4.1–16.6 ms budgets).

Linux solves the two halves separately and with deterministic latency:
- **Within `SCHED_OTHER` (EEVDF):** Starvation is mathematically prevented at millisecond timescales because a waiting task's lag increases monotonically; once eligible, its virtual deadline overtakes CPU hogs without waiting seconds for a scanner thread.
- **Across Real-Time (`SCHED_FIFO`/`SCHED_RR`/`SCHED_DEADLINE`) and Lock Boundaries:** KiraOS must enforce three invariants:
  1. **Priority-Inheritance Futexes (`PTHREAD_PRIO_INHERIT` / `FUTEX_LOCK_PI`)** on any mutex shared between a real-time compositor/audio thread and a normal worker thread.
  2. **Lock-free IPC on hot paths:** Use `kira_ring_mpsc.h` or `kira_worksteal.h` between `kira-compositor`, input handlers, and `kira-ai` so real-time threads never block on non-RT locks.
  3. **RT Bandwidth Guardrail:** Preserve Linux's `sched_rt_runtime_us = 950000` / `sched_rt_period_us = 1000000` (95% cap, matching `KIRA_EDF_DEFAULT_RT_RUNTIME_US` in `kira_sched_edf.h`) so a runaway RT thread can never wedge `kira-init` or SSH/recovery shells.

---

### Q4. How do NT Job Objects and Linux cgroups v2 compare for crash-loop containment and fork-bomb defense in `kira-init`?

**Answer:**  
In `src/kira_init.c`, crash-loop protection currently uses `KIRA_MAX_RESTARTS = 10`, exponential backoff (`1s -> 2s -> 4s -> ... -> 30s`), `KIRA_RESTART_COOLDOWN_MS = 1000LL`, and `halted = true` once retries are exhausted (recoverable via the `reset-restarts` IPC command). However, `kira-init` tracks only the direct child `pid`. If a supervised daemon forks helper processes (or suffers a fork-loop before crashing) and exits, `kira-init` sends `SIGTERM`/`SIGKILL` only to `svc.pid`; escaped grandchildren survive until reaped as orphans, can hold sockets/files open, and can exhaust host PIDs or memory during a crash loop.

NT solved this cleanly via **Job Objects**: attaching a service to a Job Object with `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` guarantees that terminating the job atomically kills every descendant process with zero race conditions.

Linux cgroups v2 provides the exact native equivalent—and makes it even cleaner for PID 1:
- Place every supervised service `S` in its own leaf cgroup `/sys/fs/cgroup/kira.slice/svc-<name>.cgroup`.
- Set `pids.max` (e.g., `64` for `kira-compositor`, `128` for `kira-ai`, `32` for small daemons) to stop fork bombs *before* they touch global PID limits.
- On service stop, restart, or halt-after-max-restarts, write `1` to `cgroup.kill` (Linux 5.14+) instead of signaling only `svc.pid`. `cgroup.kill` atomically sends `SIGKILL` to the entire process tree—including concurrently forking grandchildren—eliminating zombie/orphan port-binding conflicts on restart.
- Expose cgroup live telemetry (`pids.current`, `memory.current`, `cpu.stat` throttled count, and PSI `some avg10`) directly in `kira-init`'s `service-info` JSON response so operators and `kira-doctor` can distinguish an OOM kill (`memory.events: oom_kill`) from a logic crash before running `reset-restarts`.

---

### Q5. Why are POSIX `setrlimit()` caps (`RLIMIT_AS`, `RLIMIT_CPU`) in `kira-run` insufficient as a primary isolation mechanism compared to cgroups v2?

**Answer:**  
`setrlimit()` is **per-process**, not **per-process-tree**, and operates on legacy virtual/cumulative metrics that mismatch modern Linux workloads:
1. **Multi-process bypass:** If a sandboxed app under `kira-run --mem-mb 512` forks 10 children (permitted unless `RLIMIT_NPROC` is also set, and `RLIMIT_NPROC` is per-UID rather than per-sandbox!), each child gets its own 512 MB `RLIMIT_AS` and its own `RLIMIT_CPU` budget—10x multiplication of resource usage.
2. **`RLIMIT_AS` penalizes virtual reservations, not physical memory:** Modern JITs (V8, ART, JVM), Rust/jemalloc arenas, Vulkan/Mesa drivers, and Wine/Proton reserve gigabytes of `PROT_NONE` or sparse virtual address space while touching only a few hundred MiB of physical RAM. `RLIMIT_AS` causes spurious `ENOMEM` failures on reservation.
3. **`RLIMIT_CPU` kills instead of throttling:** Hitting `RLIMIT_CPU` delivers `SIGXCPU`/`SIGKILL`, terminating a long-running legitimate app rather than capping its CPU utilization rate (e.g., 50% of 1 core).

**Clean-Room Fix:** Keep `setrlimit(RLIMIT_CORE, 0)` and profile-appropriate `RLIMIT_NOFILE` as fast per-process hygiene, but move memory, CPU, and task-count enforcement to **per-invocation cgroups v2** (`kira_cgroup.h` profiles):
- `memory.high` (soft throttle/reclaim trigger at ~85% of budget) + `memory.max` (hard physical RSS + cache cap) instead of `RLIMIT_AS`.
- `cpu.max` (e.g., `100000 100000` = 1 core for `strict` untrusted apps, `max 100000` for `gaming`) + `cpu.weight` instead of `RLIMIT_CPU`.
- `pids.max` (e.g., `64` for `strict`, `256` for `network`, `4096` for `gaming`) to prevent per-sandbox fork bombs without colliding with UID-wide `RLIMIT_NPROC`.

---

### Q6. What does the Win2K-to-NT5 dispatcher lock evolution teach KiraOS about SMP scalability in user-space schedulers (`kira_worksteal.h`) and daemon thread pools?

**Answer:**  
In Win2K, a single global dispatcher lock protected the 32 ready queues. On 4+ core SMP systems, every thread wakeup, quantum expiration, and wait operation bounced that single cache line across cores, causing superlinear lock-contention collapse under high-frequency I/O or micro-tasking. NT5/XP resolved this by moving ready queues into per-CPU PRCBs, introducing per-CPU deferred ready lists, and preferring the thread's **ideal processor** to preserve L1/L2 cache warmth while only scanning remote CPUs when local queues go empty.

KiraOS faces the exact same SMP physics in user space inside `kira-compositor` (damage tile rasterization), `kira-ai` (token/KV-cache batching), and `kira-pkg` (parallel decompression):
- A centralized mutex-protected task queue collapses above 8–16 cores due to cache-line ping-ponging.
- KiraOS's `kira_worksteal.h` already implements the optimal clean-room answer: a **Chase-Lev lock-free work-stealing deque** with `KIRA_WSDQ_CACHE_LINE = 64U` padding separating owner (`bottom`) and thief (`top`) atomic indices. Owners push/pop **LIFO** (maximizing L1/L2 cache locality, mirroring NT's ideal-processor locality), while idle thieves steal **FIFO** from the oldest/largest tasks at the top.
- **Key architectural invariant:** Pair per-worker Chase-Lev deques with **adaptive backoff + futex parking** (spin briefly for ~5–20 µs, then sleep on a per-worker `futex` woken in LIFO order). Never busy-spin idle thief threads on a desktop/gaming OS, or they will burn battery, raise CPU thermals, and steal EEVDF virtual runtime from active games.

---

### Q7. How do NT's Kernel Queue objects (IOCP active-thread throttling) compare with `kira_sched_edf.h` (EDF + CBS) for thread-pool vs. real-time frame workloads?

**Answer:**  
NT's Kernel Queue (`KQUEUE`, the kernel primitive behind I/O Completion Ports) solves **throughput-oriented thread-pool over-subscription**: it maintains a `MaximumCount` (typically equal to the number of logical CPUs) and wakes waiting worker threads in **LIFO** order *only* when the count of currently running threads attached to the queue drops below `MaximumCount`. If a running worker blocks on disk/network I/O, the kernel decrements the active count and immediately wakes another worker; once the first worker unblocks, it finishes its work item and re-enters the queue, naturally converging back to `N_active <= N_cpus` with minimal context switches and hot caches.

However, IOCP/LIFO concurrency throttling is **unsuitable for hard/firm deadline workloads** like 120 Hz display composition (8.33 ms frame budget) or 48 kHz / 128-sample PipeWire audio (2.67 ms period): a single long-running throughput task occupying a CPU slot can cause a frame or audio callback to miss its deadline.

KiraOS should cleanly separate the two scheduling domains:
1. **Deadline Domain (`kira_sched_edf.h` $\to$ Linux `SCHED_DEADLINE`):** Use `kira_sched_edf`'s Liu-Layland admission control ($\sum Q_i / P_i \le 0.95$) and CBS runtime throttling exclusively for periodic, bounded-runtime tasks (`KIRA_EDF_DOMAIN_COMPOSITOR`, `KIRA_EDF_DOMAIN_AUDIO`, `KIRA_EDF_DOMAIN_INPUT`). CBS guarantees temporal isolation—if a compositor plugin overruns its runtime $Q_i$, it is throttled until the next period rather than starving audio.
2. **Throughput Domain (`io_uring` + `kira_worksteal.h`):** For disk I/O, HTTP/MCP requests, and asset loading, use Linux `io_uring` (`kira_iouring.h`) with a bounded worker pool capped to `N_cores` (replicating IOCP's active-concurrency invariant without kernel-queue coupling) and `SCHED_OTHER` / `SCHED_BATCH`.

---

### Q8. How do timer resolution, wakeup slack, and hybrid CPU topologies (Intel P/E cores, AMD multi-CCD) interact with scheduling latency, and how should KiraOS configure them?

**Answer:**  
Classical NT kernels tied scheduling quanta and sleep wakeups to a global system clock tick (historically 10–15.6 ms, shortened to 0.5–1 ms by multimedia games via `timeBeginPeriod`), creating a painful global trade-off: coarse ticks caused frame-pacing jitter, while fine ticks prevented deep C-state sleep across the entire system.

Linux uses **tickless high-resolution timers (`hrtimers` + `NO_HZ_IDLE`)** paired with per-thread **timer slack** (`prctl(PR_SET_TIMERSLACK)`):
- By default, Linux coalesces normal `SCHED_OTHER` timer wakeups with a 50 µs slack to save power—which is fine for background daemons, but adds jitter to 240 Hz frame limiters, high-polling-rate (1000–8000 Hz) mice, and audio/VR pipelines.
- For `kira-run --profile gaming` and `kira-compositor`, setting `prctl(PR_SET_TIMERSLACK, 1)` (1 ns minimum slack) gives sub-microsecond wakeup precision *only* for latency-critical threads without waking idle background daemons or destroying battery life.
- On **hybrid CPUs** (Intel P-cores + E-cores) and **multi-CCD AMD Ryzen** (e.g., 3D V-Cache CCD0 vs. frequency CCD1), unrestricted EEVDF load balancing can migrate a game's render thread onto an E-core or across the Infinity Fabric interconnect, causing 10–30% frame-time spikes. KiraOS's `kira_gamemode.h` already models `pcore_mask`, `ccd0_mask`, `is_hybrid`, and thermal/battery state in `kira_gm_compute_plan()`. Wiring that plan into `cpuset.cpus` (cgroup v2) rather than just a single-thread `sched_setaffinity()` ensures **every thread spawned by the game** inherits the P-core/CCD0 mask while background services (`kira-ai`, `kira-pkg`) are pushed to the complementary `bg_mask` (E-cores / CCD1).

---

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

All recommendations below use **only standard Linux kernel APIs** (cgroups v2, `sched_setscheduler`/`sched_setattr`, `ioprio_set`, `prctl`, `setrlimit`) and existing KiraOS C11 headers—zero proprietary design borrowing.

### 3.1 `kira-init` (`src/kira_init.c`) — Job-Object-Grade Supervision via cgroups v2

1. **Per-Service Leaf Cgroups (`/sys/fs/cgroup/kira.slice/svc-<name>`):**
   - On startup (when `/sys/fs/cgroup` is writable, detected via `kira_cgroup.h`), create `kira.slice` and enable `+cpu +memory +pids +io` in `cgroup.subtree_control`.
   - Before `execv()` in the supervised child (or immediately after `fork()` using `CLONE_INTO_CGROUP` on Linux 5.7+ for race-free placement), place each service into its dedicated leaf cgroup.
2. **Atomic Subtree Teardown via `cgroup.kill`:**
   - Replace single-PID `kill(svc.pid, SIGKILL)` fallback with writing `"1"` to `<svc_cgroup>/cgroup.kill` (falling back to `-pgid` process-group signaling when cgroups v2 is unavailable in unprivileged container test modes). This guarantees zero escaped grandchildren during crash-loop restarts.
3. **Service-Class QoS Defaults & OOM Protection:**
   - **`kira-compositor` (`critical = true`):** `cpu.weight = 1000`, `memory.min = 256M`, `pids.max = 128`, `oom_score_adj = -500`, and `prctl(PR_SET_TIMERSLACK, 1)`.
   - **`kira-ai` (`critical = false`):** `cpu.weight = 100`, `memory.high = 70% RAM` (or configured cap), `pids.max = 256`, `oom_score_adj = +300` so LLM inference never OOM-kills the compositor or active game.
   - **Default daemons:** `cpu.weight = 100`, `pids.max = 64`, `memory.max = 512M`.
4. **Richer `service-info` IPC & Crash-Loop Diagnostics:**
   - Augment `service-info <name>` JSON output using `kira_cgroupv2.h` to report `memory_current_bytes`, `pids_current`, `oom_kills`, and PSI `cpu.some.avg10` / `memory.some.avg10`. If `oom_kills` incremented on exit, log an explicit `[OOM]` reason alongside the exponential backoff timer so `reset-restarts` decisions are evidence-backed.
5. **Backoff Reset on Healthy Uptime:**
   - Automatically decay/reset `svc.backoff_sec = 0` and `svc.restarts = 0` after a supervised service remains healthy continuously for `>= 300s` (5 minutes), preventing rare transient crashes days apart from falsely tripping `KIRA_MAX_RESTARTS = 10`.

### 3.2 `kira-run` (`src/kira_run.c`) — Profile-Driven Desktop & Gaming QoS

1. **Wire `--profile strict|gaming|network` to `kira_cgroup.h` Profiles:**
   - **`strict` (`PROFILE_SANDBOX_APP`):** Attach child to `/sys/fs/cgroup/kira.slice/run-<pid>`, enforce `pids.max = 64`, `cpu.weight = 50`, `cpu.max = 100000 100000` (1 core default unless overridden), `memory.high` = 85% of `--mem-mb`, `memory.max` = `--mem-mb` (keeping `RLIMIT_CORE = 0` and `RLIMIT_NOFILE = 1024`).
   - **`network` (`PROFILE_SANDBOX_APP` + relaxed FD cap):** `pids.max = 256`, `cpu.weight = 100`, `RLIMIT_NOFILE = 4096`, cgroup v2 `memory.high`/`memory.max`.
   - **`gaming` (`PROFILE_GAME_HIGH`):**
     - **Fix `RLIMIT_NOFILE`:** Raise soft/hard `RLIMIT_NOFILE` to `524288` (clamped to `/proc/sys/fs/nr_open`) so Wine/Proton `esync` and DXVK asset streaming never fall back to `wineserver` IPC.
     - **Avoid `RLIMIT_AS` for games:** Apply `--mem-mb` to cgroup v2 `memory.high`/`memory.max` instead of `RLIMIT_AS` so Win64/Vulkan sparse virtual address reservations succeed cleanly.
     - **Wire `kira_gamemode.h` (`kira_gm_compute_plan`):** Apply computed `cpuset.cpus` (P-cores / CCD0) to the game's cgroup, move background slice to `bg_mask` (E-cores / CCD1) while a game is active, set `cpu.weight = 800`, `nice = -5` (when permitted), `ioprio_set(IOPRIO_WHO_PGRP, 0, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_BE, 0))` (or `IOPRIO_CLASS_RT` level 4 if `CAP_SYS_NICE`), and `prctl(PR_SET_TIMERSLACK, 1)`.
2. **Real-Time Admission Bridge (`kira_sched_edf.h` $\to$ `sched_setattr`):**
   - Expose an opt-in `--rt-deadline <runtime_us>:<deadline_us>:<period_us>` flag (restricted to privileged/compositor/audio profiles) validated first through `kira_sched_edf.h`'s 95% Liu-Layland admission check before issuing `SYS_sched_setattr(SCHED_DEADLINE)`.
3. **PSI-Driven Dynamic Background Throttling:**
   - Poll `/proc/pressure/cpu` and `/proc/pressure/memory` via `kira_cgroupv2.h` in `kira-init`'s 100 ms supervisor tick (`KIRA_POLL_TICK_MS`). When `gaming` is active and `cpu.some.avg10 > 10.0` or `memory.some.avg10 > 5.0`, dynamically write `"1"` to `/sys/fs/cgroup/kira.slice/bg.slice/cpu.idle` to keep 1% low frame times flat without killing background services.

### 3.3 Implementation Priority Matrix

| Priority | Target File | Change | Primary Benefit |
| :--- | :--- | :--- | :--- |
| **P0** | `src/kira_run.c` | Raise `RLIMIT_NOFILE` to `524288` for `--profile gaming`; switch `--mem-mb` to cgroup v2 `memory.max` when available | Eliminates Proton `esync` fallback and Vulkan/Win64 `RLIMIT_AS` crashes |
| **P0** | `src/kira_init.c` | Per-service cgroup v2 leaf + `pids.max` + `cgroup.kill` teardown | Race-free crash-loop & fork-bomb containment (Job Object parity) |
| **P1** | `src/kira_run.c` | Wire `kira_gamemode.h` (`cpuset.cpus` P-core/CCD0, `ioprio_set`, `PR_SET_TIMERSLACK=1`, `cpu.weight=800`) | Maximizes 1% low FPS and prevents cross-CCD/E-core render migrations |
| **P1** | `src/kira_init.c` | Add cgroup v2 memory/PID/OOM/PSI fields to `service-info` + 300s healthy uptime backoff reset | Observable OOM vs. crash diagnosis; prevents false restart-cap halts |
| **P2** | `src/kira_init.c` + `kira_sched_edf.h` | PSI-driven `bg.slice/cpu.idle` throttling + `SCHED_DEADLINE` admission for `kira-compositor` / PipeWire | Sub-millisecond input-to-photon & glitch-free audio under heavy load |
