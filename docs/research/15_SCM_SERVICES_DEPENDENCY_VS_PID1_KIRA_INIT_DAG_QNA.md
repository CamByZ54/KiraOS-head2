# Subsystem 15: Service Control Manager (SCM) & Daemon Supervision vs. PID-1 `kira-init` + DAG
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural analysis of MS-DOS `SYSINIT`/`AUTOEXEC.BAT` TSR startup (`MS-DOS-main.zip`) and Windows NT 5.x Service Control Manager (`services.exe`, `svchost.exe`, `sc.exe`, dependency groups, readiness checkpoints, failure recovery, and RPC/named-pipe control plane in `nt5src-master.zip`), cross-referenced against KiraOS `v0.1.0-alpha` (`src/kira_init.c`, `include/kira_svc.h`, `include/kira_dag.h`, `include/kira_systemd_unit.h`, `include/kira_dbus_bridge.h`).
- **Clean-Room Compliance:** Zero proprietary source code, comments, or struct layouts are reproduced; strictly high-level architectural mechanisms, invariants, and Linux-native engineering trade-offs.

## 1. Architectural Layering Map

- **MS-DOS (`SYSINIT` + `COMMAND.COM` + `PROC.ASM`):** Real-mode linear boot; `SYSINIT` chains `CONFIG.SYS` device drivers, `COMMAND.COM` runs `AUTOEXEC.BAT`, and resident utilities pin conventional RAM via `INT 21h AH=31h` / `INT 27h` with zero supervision or fault isolation.
- **NT 5.x SCM (`services.exe` + `svchost.exe` + `sc.exe`):** Dedicated user-mode service manager owning the in-memory service database (`dataman`), load-order group & dependency resolver (`groupman`, `depend`), async start/status control pipe (`start`, `control`, `status`), crash recovery engine (`crash`), DACL enforcement (`scsec`), and shared DLL host (`svchost`).
- **KiraOS `v0.1.0-alpha` Native PID-1 Stack:**
  - `src/kira_init.c` — Minimal C11 PID-1 init & live userland `--supervise` daemon (`AF_UNIX` `0600`, `SO_PEERCRED`, `AUDIT` log, `setsid()` PGID teardown, monotonic backoff).
  - `include/kira_svc.h` — Pure-C11 watchdog registry (32 services, `STOPPED`/`RUNNING`/`BACKOFF`/`FAILED`, `NEVER`/`ON_FAILURE`/`ALWAYS` restart policies, ms backoff).
  - `include/kira_dag.h` — Zero-heap static DAG planner (64 services, 16 deps/service, Kahn's levelized boot waves, CPM critical-path timing, DFS cycle-path extraction).
  - `include/kira_systemd_unit.h` — Zero-systemd `.service` INI parser (`[Unit]`/`[Service]`/`[Install]`) translating third-party Linux daemons to native `kira-init` descriptors.
  - `include/kira_dbus_bridge.h` — Zero-D-Bus wire-header parser routing XDG Desktop Portal calls directly to native KiraBus topics.

## 2. Compact Architectural Comparison

| Dimension | MS-DOS `AUTOEXEC` / TSRs | NT 5.x SCM (`services.exe` + `svchost`) | Linux `systemd` | KiraOS `v0.1.0-alpha` (`kira-init` + `kira_dag`) |
|---|---|---|---|---|
| **Process Model** | Single real-mode space; TSRs stay resident (`INT 21h/31h`, `INT 27h`) | Per-service (`OWN_PROCESS`) or shared DLL host (`SHARE_PROCESS` via `svchost`) | Isolated per-unit processes in cgroupv2 slices | Isolated per-service PID-1 children (`setsid()` + own PGID; zero shared DLL hosts) |
| **Ordering & Graph** | Linear `CONFIG.SYS` + `AUTOEXEC.BAT` batch script | Registry `ServiceGroupOrder` list + `DependOnGroup` / `DependOnService` | Explicit unit DAG (`After=`, `Requires=`, `Wants=`) | Static `kira_dag` (Kahn's parallel waves + CPM critical path + DFS cycle detection) |
| **Readiness Signal** | None (synchronous return to `COMMAND.COM`) | Async `SERVICE_START_PENDING` with `dwCheckPoint` + `dwWaitHint` heartbeats | `sd_notify("READY=1")` or socket activation | `fork()`/`execv()` spawn + `health`/`service-info` JSON poll (`Type=notify` parsed in `kira_systemd_unit.h`) |
| **Crash & Shutdown** | None (hangs/corrupts global IVT) | Failure action table (`RESTART`/`RUN_COMMAND`/`REBOOT`) + `dwResetPeriod`; `STOP`/`SHUTDOWN`/`PRESHUTDOWN` | `Restart=` + burst limits; `SIGTERM` -> `SIGKILL` via cgroup | `KIRA_MAX_RESTARTS=10`, capped `1..30s` backoff, `1s` cooldown; `kill(-pid, SIGTERM)` -> `SIGKILL` + 50ms orphan drain |
| **Control Security** | None (unprivileged flat memory) | `SC_MANAGER_*` & per-service ACLs over RPC (`ncacn_np`/`\pipe\ntsvcs`) + `NtControlPipe` | D-Bus + Polkit over `AF_UNIX` | `AF_UNIX` `0600` (`umask 0077`) + `lstat` guard + `SO_PEERCRED` (`euid`/`root`) + structured `AUDIT` log |

## 3. Deep Architectural Self-Q&A

### Q1: How did daemon supervision evolve from MS-DOS TSRs to NT's SCM + `svchost`, and why does KiraOS reject shared-process hosts in favor of isolated PID-1 processes + a static DAG?

**MS-DOS (`SYSINIT` + `AUTOEXEC.BAT` + TSRs):**
- Early DOS booted strictly sequentially: `SYSINIT` relocated the kernel, parsed `CONFIG.SYS` to chain block and character device drivers onto a global linked list, and handed control to `COMMAND.COM` to interpret `AUTOEXEC.BAT`.
- Background utilities ("TSRs") hooked hardware/software interrupt vectors and exited via the terminate-and-stay-resident syscall (`INT 21h AH=31h` or legacy `INT 27h`), pinning memory paragraphs permanently in conventional RAM.
- Because DOS lacked memory protection, a dependency graph, and a supervising parent, any TSR fault corrupted the shared interrupt vector table (IVT) and could neither be reaped nor restarted.

**NT 5.x SCM & `svchost`:**
- Windows NT introduced a dedicated user-mode Service Control Manager (`services.exe`) backed by a registry service database (`HKLM\SYSTEM\CurrentControlSet\Services`).
- Boot ordering combined coarse load-order groups (`ServiceGroupOrder`) with explicit `DependOnGroup` and `DependOnService` edges, checking for circular dependencies during auto-start.
- To curb per-process overhead (kernel stacks, page tables, working-set floors) on 64–128 MB machines, NT 5.x multiplexed multiple `ServiceDll` modules into shared `svchost.exe` hosts (`SERVICE_WIN32_SHARE_PROCESS`) with unified COM security (`CoInitializeSecurity`).
- **The `svchost` Trade-Off:** Sharing an address space across unrelated services collapsed fault and security boundaries—an unhandled access violation or heap corruption in one DLL killed every co-hosted service in that group, and CPU/memory attribution became opaque. Modern Windows 10+ reversed course by splitting `svchost` back into per-service processes on systems with >3.5 GB RAM.

**KiraOS `v0.1.0-alpha`:**
- On modern Linux with copy-on-write ELF text pages, `svchost`-style DLL multiplexing is an anti-pattern.
- `src/kira_init.c` supervises every daemon (`kira-ai-daemon`, `kira-compositor`, `kira-ctl-http`) as an isolated child process in its own session (`setsid()`), scrubbing inherited FDs >= 3 via `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)`.
- Instead of coarse group lists, `include/kira_dag.h` models boot ordering as a static, zero-heap DAG (64 services, 16 deps/service) using Kahn's levelized topological sort for parallel boot waves, Critical Path Method (CPM) earliest/latest timing analysis, bounded-worker simulation, and deterministic DFS cycle-path extraction.

### Q2: How does NT SCM's `SERVICE_START_PENDING` checkpoint protocol compare to Linux `sd_notify` / socket activation and `kira-init`'s current readiness model?

**NT SCM Checkpoint Protocol:**
- Service startup in NT is asynchronous. After spawning a service image, SCM opens a kernel-mediated `NtControlPipe` and waits for the service to connect and report `SERVICE_START_PENDING`.
- Rather than enforcing a single rigid timeout, NT requires slow-starting services to periodically increment `dwCheckPoint` within their advertised `dwWaitHint` millisecond budget.
- If `dwCheckPoint` stalls past `dwWaitHint`, SCM treats startup as hung, aborts the service, and unblocks or fails dependent starts cleanly.

**Linux `sd_notify` & Socket Activation:**
- **Socket Activation:** PID 1 pre-binds listening sockets and passes the FDs across `exec`, letting dependent clients connect immediately (buffering in the kernel listen queue) without waiting for provider initialization.
- **Readiness & Watchdog Datagrams:** Daemons emit `READY=1`, `WATCHDOG=1`, or `EXTEND_TIMEOUT_USEC=...` over an `AF_UNIX` `NOTIFY_SOCKET`—functionally equivalent to NT's `dwCheckPoint`/`dwWaitHint` heartbeats.

**KiraOS `v0.1.0-alpha` Status & Gap:**
- `include/kira_systemd_unit.h` already parses `Type=simple|oneshot|forking|notify`, and `src/kira_init.c` exposes live `health`, `status`, `metrics`, and `service-info` JSON queries over its supervisor socket.
- However, `kira_spawn_service()` currently treats a successful `fork()` + `execv()` as immediately `"running"` (`svc->pid > 0`) without waiting for an application-level readiness handshake.
- **Architectural Implication:** Once parallel boot waves from `kira_dag` are wired into live PID-1 boot, lacking a readiness barrier (pre-bound socket FD passing or a `KIRA_NOTIFY_FD` pipe/datagram) risks transient `ECONNREFUSED` races when a consumer wave launches before a provider binds its `AF_UNIX` socket.

### Q3: How do NT SCM and KiraOS handle crash recovery, failure budgets, and clean shutdown without leaking orphan subprocesses?

**NT SCM Recovery & Phased Shutdown:**
- NT stores an ordered failure-action table per service (`cActions`: `SC_ACTION_RESTART`, `SC_ACTION_RUN_COMMAND`, `SC_ACTION_REBOOT`) with per-step delays and a `dwResetPeriod` timer that zeroes the failure count after sustained healthy operation.
- During shutdown, NT dispatches `SERVICE_CONTROL_SHUTDOWN` (and, from NT 6.0 onward, an earlier `SERVICE_CONTROL_PRESHUTDOWN` phase for long-flushing services) with bounded wait-hint extensions before hard teardown.

**KiraOS `v0.1.0-alpha` Supervision Mechanics:**
- **State Machine:** `kira_init.c` tracks `standby`, `running`, `backoff`, `stopped`, and `halted` per service; `include/kira_svc.h` formalizes `KIRA_SVC_STOPPED`, `RUNNING`, `BACKOFF`, and `FAILED` alongside `NEVER`, `ON_FAILURE`, and `ALWAYS` restart policies.
- **EINTR-Safe Non-Blocking Reaping:** `src/kira_init.c` reaps children via `waitpid(-1, &status, WNOHANG)` inside a 100 ms `poll()`/`nanosleep()` loop, preventing zombie accumulation in both PID-1 and `--supervise` modes.
- **Monotonic Exponential Backoff & Budgets:** `kira_next_backoff()` doubles delays (`1 -> 2 -> 4 -> 8 -> 16 -> 30s`, capped at `KIRA_BACKOFF_MAX_SEC=30`) anchored to `CLOCK_MONOTONIC` so NTP wall-clock jumps cannot freeze respawns.
- **Halt & Cooldown Guardrails:** After `KIRA_MAX_RESTARTS=10` crashes, the service transitions to `halted` until an operator invokes `reset-restarts` or `start-service`. Manual `restart` enforces `KIRA_RESTART_COOLDOWN_MS=1000` to block restart storms.
- **Process-Group Teardown & Orphan Drain:** Because every child calls `setsid()`, `kira_shutdown_services()` and `kira_sup_shutdown_children()` send `kill(-pid, SIGTERM)` to the entire process group, poll `waitpid(WNOHANG)` in 25 ms steps up to `KIRA_SHUTDOWN_WAIT_MS=250ms` (`500ms` on restart), escalate to `kill(-pid, SIGKILL)` (also sweeping `-orig_pids[i]` even if the leader already exited), and run a 50 ms drain loop verifying `kill(-orig_pids[i], 0) == -1 && errno == ESRCH`.

**Two Concrete Gaps vs. NT:**
1. **No Stability Reset Window:** `kira_init.c` never resets `svc.restarts` after sustained healthy uptime (NT's `dwResetPeriod`), so 10 isolated crashes over months will permanently halt a critical daemon.
2. **Flat Broadcast Shutdown:** Shutdown signals all services simultaneously rather than walking `kira_dag` waves in reverse order with a pre-shutdown flush phase.

### Q4: How does NT SCM's control-plane security (ACLs + named-pipe RPC) contrast with `kira-init`'s `AF_UNIX` + `SO_PEERCRED` + `AUDIT` design?

**NT SCM Control Plane:**
- Administrative tools (`sc.exe`, MMC) invoke `services.exe` over DCE/RPC bound to `\pipe\ntsvcs` (`ncacn_np`) and local LPC (`ncalrpc`), while internal SCM-to-service controls travel over `NtControlPipe`.
- Every API call passes through `ScAccessCheckAndAudit` (`scsec.cxx`) against the SCM database DACL (`SC_MANAGER_CONNECT`, `CREATE_SERVICE`, `LOCK`, `MODIFY_BOOT_CONFIG`) and per-service DACLs (`SERVICE_START`, `STOP`, `CHANGE_CONFIG`).
- Because `ncacn_np` is reachable remotely over SMB, NT's SCM RPC surface historically became a major vector for remote lateral movement and named-pipe impersonation.

**KiraOS `v0.1.0-alpha` Local-Only Hardening:**
- **Socket Binding Guards (`kira_sup_listen`):** Runs `lstat()` before `unlink()` (rejecting non-socket files or symlinks), binds `AF_UNIX` `SOCK_STREAM | SOCK_CLOEXEC` under `umask(0077)`, enforces `chmod(0600)`, and rejects `sun_path` truncation (`ENAMETOOLONG`).
- **Kernel Peer Credentials (`kira_sup_peer_auth_cred`):** Accepts clients with `accept4(..., SOCK_CLOEXEC)`, applies `SO_RCVTIMEO` (500 ms) and `SO_SNDTIMEO` (2 s), rejects embedded NUL bytes, and enforces `getsockopt(SO_PEERCRED)` allowing only `cred.uid == geteuid() || cred.uid == 0`.
- **Structured Audit Trail (`kira_audit_log`):** Every mutating command (`restart`, `stop-service`, `start-service`, `reset-restarts`, `stop`/`shutdown`) and auth denial logs `[kira-init] AUDIT cmd=... svc=... uid=... pid=... result=...` and increments `g_audit_events_logged` exported via `metrics`.
- **Early Mount Hardening (`kira_init_early_mounts`):** Mounts `/proc`, `/sys`, `/sys/fs/cgroup`, `/dev/shm`, `/tmp`, `/run` with `MS_NOSUID | MS_NODEV` (plus `MS_NOEXEC` where safe and `MS_RDONLY` on `efivarfs`).

### Q5: How does KiraOS achieve Linux ecosystem compatibility without importing `systemd` or `dbus-daemon`, and how does that compare to NT's monolithic SCM + registry model?

- **NT's Monolithic Coupling:** Service configuration, boot-verification ("Last Known Good" in `sclastgood.cxx` / `bootcfg.cxx`), kernel driver loading (`driver.cxx`), and RPC dispatch are tightly coupled to binary Registry hives and the Win32 service dispatcher contract.
- **`.service` Edge Translation (`include/kira_systemd_unit.h`):** Parses INI `[Unit]`, `[Service]`, and `[Install]` sections (`After=`, `Requires=`, `Wants=`, `Type=`, `ExecStart=`, `ExecStop=`, `Restart=`, `User=`, `WorkingDirectory=`, `Environment=`), normalizes targets (e.g., `network-online.target`, `multi-user.target`, `dbus.service`) to KiraInit milestones, and outputs deterministic `kira-init` configs with zero heap allocations.
- **Zero-D-Bus Portal Shim (`include/kira_dbus_bridge.h`):** Parses D-Bus binary wire headers (12-byte fixed header + `a(yv)` fields + 8-byte padding) and routes XDG Desktop Portal calls (`FileChooser`, `Notifications`, `Screenshot`, `OpenURI`) directly to native KiraBus topics without running `dbus-daemon`.
- **Immutable Boot Verification (`kira-init --audit-cmdline`):** Replaces NT's mutable registry Last-Known-Good fallback with cryptographic `dm-verity` root-hash verification (`kira_initrd_parse_cmdline`) before `switch_root`.

### Q6: What are the highest-leverage clean-room engineering upgrades for KiraOS `v0.1.0-alpha`'s supervision stack?

1. **Wire `kira_dag` + `kira_svc` into Live `kira-init`:** `src/kira_init.c` currently supervises a hardcoded 2-entry `g_services[]` array (`kira-ai-daemon`, `kira-compositor`) while `kira_dag.h` and `kira_svc.h` live as standalone engine modules. Connecting `kira_dag_plan()` into PID-1 boot (and reverse-wave traversal into `kira_shutdown_services()`) unlocks parallel boot waves, pre-launch cycle rejection, and ordered teardown (stopping `kira-compositor` before `kira-ai-daemon`).
2. **Add a Stability Reset Window (`reset_period_sec`) & Readiness Pipe (`KIRA_NOTIFY_FD`):** Adopt NT's `dwResetPeriod` invariant (zeroing `restarts` and `backoff_sec` after e.g. 300 s of healthy uptime) and implement `KIRA_NOTIFY_FD` (`READY=1` + bounded watchdog wait-hint) so `Type=notify` units from `kira_systemd_unit.h` synchronize cleanly across DAG waves.
3. **Move Supervised Children into Per-Service cgroupv2 Scopes:** `kira-init` already mounts `cgroup2` at `/sys/fs/cgroup`. Moving each child into `/sys/fs/cgroup/kira-<svc>.scope` before `execv()` guarantees leak-proof teardown via `cgroup.kill` even if a daemon double-forks or calls `setsid()` again, while enabling per-service CPU/memory caps without `svchost`-style process sharing.
4. **Tiered Read-Only vs. Mutating Control Capabilities:** Preserve `SO_PEERCRED` UID checks for mutating commands (`restart`, `stop-service`, `shutdown`), while optionally exposing read-only telemetry (`health`, `metrics`, `status`) to unprivileged diagnostics sockets with zero mutation surface.

## 4. Actionable Clean-Room Invariants Checklist for KiraOS

- [ ] **One Service = One Process Group + cgroupv2 Scope:** Never multiplex unrelated daemons into a `svchost`-like host; place each child in its own `setsid()` group and `/sys/fs/cgroup/kira-<name>.scope` for atomic `cgroup.kill` teardown.
- [ ] **DAG-Verified Wave Boot & Reverse-Wave Shutdown:** Validate service graphs via `kira_dag_plan()` (DFS cycle rejection before spawn); launch topological waves in parallel and tear down in reverse wave order with a bounded pre-shutdown flush grace window (`SIGTERM` -> `SIGKILL`).
- [ ] **Explicit Readiness & Watchdog Handshake:** Support pre-bound socket activation or `KIRA_NOTIFY_FD` (`READY=1` + bounded wait-hint heartbeats) before advancing dependent DAG waves, fulfilling `kira_systemd_unit.h`'s `Type=notify`.
- [ ] **Monotonic Backoff + Stability Reset Window:** Keep `CLOCK_MONOTONIC` exponential backoff (`1..30s`) and restart budgets (`KIRA_MAX_RESTARTS`), and add a `reset_period_sec` (e.g., 300 s healthy uptime) that zeroes crash counters so long-lived services do not exhaust budgets over months.
- [ ] **Strict Local Control Plane & Auditability:** Keep `kira-init` strictly local (`AF_UNIX` `0600`, `lstat` guard, `SO_PEERCRED` check, `SOCK_CLOEXEC`, `close_range(3, ~0U)`), and emit structured `AUDIT` records for every state transition and auth denial.
- [ ] **Thin Edge Compatibility Boundary:** Keep `.service` parsing (`kira_systemd_unit.h`) and XDG Portal bridging (`kira_dbus_bridge.h`) as pure-C11 translation layers at the edge so PID 1 stays minimal, zero-heap, and free of ambient RPC daemons.
- [ ] **Cryptographic Boot Integrity over Mutable Recovery State:** Continue verifying `dm-verity` root hashes via `kira-init --audit-cmdline` before `switch_root` rather than relying on mutable registry rollback states.
