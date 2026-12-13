# Subsystem 01: Object Manager & Handle-Based IPC / Capability Model
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural synthesis of the Windows NT Object Manager (`ob`) & Local Procedure Call (`lpc`) / Executive Handle Table (`ex/handle`) architecture (cross-referenced across NT 5.0 / Windows 2000 and NT 5.1 / Windows XP SP1 design invariants), compared against Linux kernel primitives and KiraOS `v0.1.0-alpha`'s live userland IPC stack (`kira-init`, `kira-ctl`, `kira-ai`, `kira-ipc`, `kira-wine`).
- **Clean-Room Compliance Statement:** Zero proprietary source code, zero verbatim comments, and zero private struct layouts are reproduced. This document captures strictly high-level OS architecture concepts, invariants, trade-offs, failure modes, and Linux-native engineering takeaways.

---

## 1. High-Level Architectural Synthesis

### 1.1 Unified Object Namespace vs. POSIX VFS & Disjoint Linux Namespaces
In the NT executive architecture, kernel-managed resources—processes, threads, sections (shared memory), events, mutexes, semaphores, timers, symbolic links, LPC ports, and device objects—are all first-class **Objects** managed by a single subsystem: the **Object Manager (OB)**.

- **Single Hierarchical In-Memory Namespace:** Named objects live in a rooted tree of *Directory Objects* (`\`, `\Device`, `\BaseNamedObjects`, `\RPC Control`, `\Sessions\<N>\BaseNamedObjects`). Each directory object uses a fixed-size hash table (37 hash buckets in NT 5.x) to resolve child names quickly without hitting a disk filesystem.
- **Pluggable Type System & Delegation (`ParseProcedure`):** Every object belongs to a registered *Object Type* carrying a uniform callback table (open, close, delete, parse, security, query-name, okay-to-close). When path traversal hits an object whose type defines a *Parse* callback (e.g., a device object or registry key), the Object Manager delegates the remaining path suffix to the owning subsystem (I/O Manager, Configuration Manager). Thus, filesystem paths and registry paths plug seamlessly into the same namespace.
- **Symbolic Links & Per-Session Device Maps:** Drive letters (`\??\C:`) and session-isolated namespaces are implemented via *Symbolic Link Objects* and per-logon/per-session *Device Maps*, enabling multi-user isolation without separate mount tables.

**Linux / KiraOS Contrast:** Linux follows the Unix philosophy ("everything is a file descriptor" *at the syscall boundary*, though not in a single unified kernel namespace). Named endpoints are split across the VFS (`/run`, `/dev`, `/proc`, `/sys`), abstract `AF_UNIX` socket namespaces, POSIX/SysV IPC tables, and per-namespace mount/PID/IPC/user trees (`unshare(2)` / `clone3(2)`). KiraOS `v0.1.0-alpha` operates entirely in Linux userland, anchoring its daemon endpoints in filesystem-backed `AF_UNIX` sockets (such as `kira-init` supervisor sockets and `kira-ai` KiraMCP v2 sockets) and inspecting kernel state through `/proc` and `/sys/fs/cgroup`.

### 1.2 Dual Reference Counting & Object Lifecycles
A defining invariant of the NT Object Manager is **two-tier reference counting** stored in every object's header:

1. **Handle Count (`HandleCount`):** The number of open user-mode or kernel-mode handles pointing to the object across all process handle tables.
2. **Pointer Count (`PointerCount`):** The total number of active kernel-mode pointer references, *which includes every open handle* (or, in optimized form, at least one bias per handle plus transient kernel references taken during syscalls and I/O).

**Lifecycle Invariants:**
- When `HandleCount` drops to `0`, the Object Manager invokes the type's *Close* callback (allowing subsystems to cancel pending I/O or release handle-scoped locks) and checks whether the object is **Temporary** (default) or **Permanent**. A temporary named object is automatically unlinked from its directory namespace the moment its last handle closes, preventing new opens while existing kernel pointers finish draining.
- Only when `PointerCount` drops to `0` is the type's *Delete* callback invoked and the object's memory freed (often deferred to a worker thread if the final dereference occurs at elevated IRQL or under locks).
- **Security Descriptor Deduplication:** Rather than duplicating identical ACLs on thousands of objects, NT maintains a reference-counted, hash-indexed **Security Descriptor Cache**, storing only a shared pointer in each object header.
- **NT 5.0 -> NT 5.1 Scalability Evolution:** Windows 2000 relied on heavier lock acquisition for reference-count updates and directory lookups. Windows XP (NT 5.1) introduced **Fast References** (packing a small reference-count cache into the low alignment bits of an aligned object pointer so common-path references can be acquired via a single atomic compare-exchange without touching the object header) and replaced coarse locks with lightweight **Push Locks** in directory and handle-table paths.

**Linux / KiraOS Contrast:** Linux achieves an analogous split via `struct file` (open file description, refcounted by `f_count` across FDs and `dup`/`fork`) versus `struct inode` (`i_count` for in-memory kernel references, `i_nlink` for directory links). Unlinking an open file removes its directory entry while keeping the inode alive until the last `struct file` closes. However, non-file synchronization primitives (e.g., `futex`) do not carry an Object Manager header at all—they operate directly on user-space virtual addresses, trading global introspectability for minimal latency.

### 1.3 Handle Tables & The Capability Model
In NT, a **Handle** is a per-process opaque index (granularity of 4 bytes, with the high bit reserved for kernel-only handles) into a process's **Handle Table** managed by the Executive (`ex/handle`):

- **Multi-Level Page-Backed Scaling:** To avoid contiguous kernel allocations and scale to millions of handles, NT 5.1 replaced flat/two-level arrays with a 3-level radix-like hierarchy (low-level page of handle entries, mid-level page of pointers, high-level table), encoded via the bottom 2 bits of the table root pointer.
- **Handle as a Capability:** Each handle table entry stores:
  - The target object header pointer (with low/high lock and attribute bits),
  - **Handle Attributes:** `OBJ_INHERIT` (opt-in inheritance across child creation), `OBJ_PROTECT_CLOSE` (closing the handle raises an exception/error rather than silently invalidating it), and `OBJ_AUDIT_OBJECT_CLOSE`,
  - **`GrantedAccess` Bitmask:** Computed *once* at open/create/duplicate time by evaluating the caller's security token against the object's security descriptor. Subsequent syscalls perform a fast bitmask test against `GrantedAccess` rather than re-walking the ACL.
- **Controlled Delegation (`NtDuplicateObject`):** Handles can be duplicated across processes (including cross-process capability attenuation—narrowing `GrantedAccess`—and atomic move semantics via close-source flags).

**Linux / KiraOS Contrast:** A Linux process's `files_struct` maps small integer FDs to `struct file *` pointers, with per-FD flags limited essentially to `FD_CLOEXEC`. Access rights (`O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_PATH`) live on the shared open file description (`struct file`), meaning two FDs duplicated via `dup()` share the same access mode and file offset. True fine-grained capability attenuation per FD does not exist in standard POSIX, though Linux provides targeted building blocks: `SCM_RIGHTS` FD passing over `AF_UNIX`, `memfd_create` seals (`F_SEAL_*`), `pidfd_open`, `O_PATH`, and process-wide sandboxing via `Landlock` and `seccomp-bpf`.

### 1.4 Local Procedure Call (LPC) vs. Linux `AF_UNIX` + KiraOS IPC
NT's **LPC** subsystem (`ntos/lpc`) is a connection-oriented, message-passing kernel IPC facility built directly on top of the Object Manager:

- **Four Port Object Roles:**
  1. *Server Connection Port* (named in the OB namespace; listens for connection requests),
  2. *Unconnected Communication Port* (server-side transient state during accept),
  3. *Server Communication Port* (per-client server endpoint),
  4. *Client Communication Port* (client endpoint).
- **Five-Step Handshake:** Server creates a named connection port -> server listens -> client requests connection (specifying security QoS and optional shared memory view) -> server accepts (mapping views and creating the server communication port) -> server completes connection (waking the client).
- **Three Payload Tiers:**
  1. *Short inline messages* (up to ~256 bytes of data) copied through kernel-managed message queues (backed by a bounded kernel zone/lookaside allocator),
  2. *Large shared-memory views* backed by an NT *Section Object* negotiated at connection time, mapped into both client and server address spaces for zero-copy bulk transfer,
  3. *Direct cross-process VM read/write* (`ReadRequestData` / `WriteRequestData`) for payloads exceeding both inline and mapped view limits.
- **Built-In Lifecycle & Security Semantics:** Kernel automatically enqueues `CLIENT_DIED` and `PORT_CLOSED` notifications when peers exit or close handles, and supports `ImpersonateClientOfPort` (static or dynamic security tracking).
- **Historical Limit (Why LPC Became ALPC):** Classical NT 5.x LPC suffered from a global LPC lock, synchronous request-reply thread pairing bottlenecks, lack of native I/O completion port integration for scalable async servers, and rigid 256-byte inline caps—leading NT 6.0 (Vista) to replace it with **ALPC (Asynchronous LPC)**.

**KiraOS `v0.1.0-alpha` Live IPC Architecture:**
KiraOS implements a clean, minimal Linux-native IPC plane across its C11 daemons:
- **`kira-init` (`src/kira_init.c`):** Supervisor daemon exposing an `AF_UNIX` (`SOCK_STREAM | SOCK_CLOEXEC`) control socket, bound under `umask(0077)` + `chmod(0600)`, accepting connections via `accept4(..., SOCK_CLOEXEC)`, enforcing `SO_PEERCRED` (`cred.uid == geteuid() || cred.uid == 0`), and bounding I/O with 2-second `SO_RCVTIMEO`/`SO_SNDTIMEO`.
- **`kira-ai` (`src/kira_ai.c`):** Hosts the **KiraMCP v2** 20-tool JSON-RPC interface (`kira_status`, `kira_audit`, `kira_gaming_env`, `kira_run_plan`, `kira_pkg_verify`, `kira_gguf_inspect`, `kira_mem`, `kira_version`, `kira_uptime`, `kira_disk`, `kira_sandbox`, `kira_cpu`, `kira_load`, `kira_net`, `kira_procs`, `kira_env`, `kira_mounts`, `kira_fd`, `kira_limits`, `kira_cgroup`) over an `AF_UNIX` stream socket with `0600` mode verification, `SO_PEERCRED`, `SOCK_CLOEXEC`, `O_NOFOLLOW | O_CLOEXEC` on `/proc/self/cgroup`, 2s socket timeouts, and embedded-NUL rejection (`memchr(req, '\0', n)`).
- **`kira-ctl` (`src/kira_ctl_main.c`) & `kira-ipc` (`src/kira_ipc.c`):** CLI/HTTP bridge and shared `AF_UNIX` client/server helper using `SOCK_CLOEXEC` and `accept4`. (Note: `kira_ipc_listen()` in `src/kira_ipc.c` currently lacks the `umask(0077)` + `chmod(0600)` + `lstat()` hardening already present in `kira_init.c` and `kira_ai.c`—a direct actionable finding below.)

### 1.5 Architectural Comparison Matrix

| Dimension | NT 5.x OB + LPC | Modern Linux Kernel Primitives | KiraOS `v0.1.0-alpha` (Current) |
| :--- | :--- | :--- | :--- |
| **Namespace** | Unified in-memory OB tree + `ParseProcedure` | VFS + abstract sockets + per-NS mounts | Filesystem `AF_UNIX` paths + `/proc` + `/sys/fs/cgroup` |
| **Capability Unit** | Handle Table Entry (`Object*` + `GrantedAccess`) | `struct file` (mode on description, not per-FD) | Socket `0600` + `SO_PEERCRED` UID check |
| **Reference Model** | Dual (`HandleCount` + `PointerCount`, fast-refs) | `file.f_count` + `inode.i_count`/`i_nlink` | Standard POSIX FD lifecycle |
| **Inheritance Default** | Opt-in (`OBJ_INHERIT`) | Opt-out (`O_CLOEXEC` / `SOCK_CLOEXEC`) | Explicit `SOCK_CLOEXEC` / `accept4` |
| **Small vs Large IPC** | 3-tier: <=256B inline, Section view, VM copy | `AF_UNIX` stream/seqpacket + `SCM_RIGHTS` + `memfd` | Fixed `AF_UNIX` stream buffers (`256B`/`512B`) |
| **Peer Auth / Identity** | Token capture + `ImpersonateClientOfPort` | `SO_PEERCRED`, `SO_PEERPIDFD`, `SO_PEERSEC` | `SO_PEERCRED` (`uid == euid \|\| uid == 0`) |
| **Wait Multiplexing** | Unified `WaitForMultipleObjects` on any handle | `epoll`, `io_uring`, `pidfd`, `eventfd`, `ntsync` | `poll`/`epoll` + blocking bounded-timeout `read` |

---

## 2. Eight Deep Self-Q&A Pairs

### Q1: Why does NT check ACLs once at handle-open time and cache `GrantedAccess` in the handle table, whereas POSIX mixes FD-bound access modes with ambient path authority—and what breaks when permissions are revoked mid-flight?

**Answer:**
Checking a full discretionary access control list (DACL) on every `ReadFile` or `SetEvent` syscall would be prohibitively expensive. By evaluating the caller's access token against the object's security descriptor once during `ObOpenObjectByName` (or `NtDuplicateObject`) and caching the resulting `GrantedAccess` bitmask directly inside the per-process handle table entry, NT turns every handle into a **kernel-enforced capability**. Subsequent operations only check `(entry.GrantedAccess & RequiredMask) == RequiredMask`—an $O(1)$ bitmask test.

**Honest Trade-Off & Failure Mode:**
- *Advantage:* Enables **least-privilege delegation** (`NtDuplicateObject` can hand a child process a handle to the same object with a strictly narrower `GrantedAccess` mask) and eliminates per-I/O ACL traversal.
- *Failure Mode (Revocation Lag):* Neither NT handles nor Linux open FDs automatically revoke access when an administrator tightens an ACL or runs `chmod 000` on an already-opened object. In both OSes, an existing handle/FD remains valid until closed.
- *KiraOS Implication:* KiraOS's `SO_PEERCRED` check in `kira-init` and `kira-ai` checks the connecting peer's `uid` at `accept4()` time—similar to NT's open-time check—but it grants *all-or-nothing* access to every RPC command on that socket (e.g., all 20 KiraMCP v2 tools). If a compromised UI helper runs under the same user UID, it holds full ambient authority over `kira-init` and `kira-ai`. Moving toward capability-scoped sockets (separate read-only telemetry socket vs. privileged mutation socket) or per-peer policy checks restores capability granularity without a kernel object manager.

---

### Q2: Why does the NT Object Manager maintain *two* separate reference counts (`HandleCount` and `PointerCount`) instead of one, and how does that prevent subtle resource-teardown bugs?

**Answer:**
A single reference count conflates **user-visible ownership** with **kernel-memory liveness**:
- Suppose Process A opens a named event or LPC port, and a kernel driver or IPC worker thread holds a raw pointer to that object while processing an in-flight request.
- When Process A closes its last handle (`HandleCount` -> `0`), user-mode semantics demand that:
  1. The object's name is immediately detached from the namespace (if temporary) so a new `Create` call does not collide with a dying object;
  2. Subsystem-level teardown hooks (`CloseProcedure`) fire immediately to cancel pending I/O, break LPC port pairings, and wake blocked peers with `PORT_CLOSED`.
- Yet the underlying memory **cannot** be freed until the in-flight kernel thread releases its pointer (`PointerCount` -> `0`). Separating the two counts lets NT decouple *logical closure* from *physical deallocation*.

**Honest Trade-Off & Failure Mode:**
- *Failure Mode (Permanent Object Leaks & Close-Hook Reentrancy):* If a buggy privileged caller creates an `OBJ_PERMANENT` object and crashes without calling `NtMakeTemporaryObject`, the object stays pinned in kernel pool memory forever even with `HandleCount == 0`. Conversely, invoking `CloseProcedure` while holding handle-table locks risks lock-order inversions unless carefully staged.
- *KiraOS Implication:* In userland C11 daemons like `kira-init`, a similar split occurs between a supervised child's *control socket lifetime* (closing the FD) and its *process/cgroup lifecycle* (reaping the zombie via `waitpid` / `pidfd` and draining in-flight `kira-ctl` requests). Never assume `close(cfd)` means the logical service transaction is complete; track explicit state transitions (`RUNNING -> DRAINING -> REAPED`) and hold a `pidfd` so the kernel cannot recycle the PID while `kira-init` is tearing down the service's cgroup.

---

### Q3: NT makes handle inheritance opt-in (`OBJ_INHERIT`) and supports `OBJ_PROTECT_CLOSE`, while POSIX makes FD inheritance opt-out (`FD_CLOEXEC`). What real-world vulnerabilities arise from this inversion, and how does KiraOS defend against them?

**Answer:**
In POSIX, any FD opened without `O_CLOEXEC` or `SOCK_CLOEXEC` is silently inherited across `fork()` + `execve()`. In a multi-threaded daemon, even a `socket()` followed by `fcntl(fd, F_SETFD, FD_CLOEXEC)` has a classic race window if another thread calls `fork()+execve()` between the two syscalls. Leaked FDs can hand an unprivileged child process:
- A listening `AF_UNIX` control socket (allowing it to accept and hijack commands),
- A writable `/proc` or config FD bypassing `Landlock` path restrictions,
- A secret key or vault FD.

NT avoids this entire class of leaks by defaulting every handle to **non-inheritable** unless `OBJ_INHERIT` is explicitly set—and goes further with `OBJ_PROTECT_CLOSE`, which prevents buggy or malicious in-process code (e.g., double-close of a reused handle value) from silently closing a critical handle out from under another thread.

**KiraOS Current Posture & Remaining Gap:**
- KiraOS `v0.1.0-alpha` already applies `SOCK_CLOEXEC` on `socket()`/`socketpair()`, `accept4(..., SOCK_CLOEXEC)`, and `O_CLOEXEC` on `open()` in `kira_init.c`, `kira_ai.c`, `kira_ctl_main.c`, and `kira_ipc.c`.
- **Remaining Edge Case:** Third-party libraries or future helper calls might still open FDs without `O_CLOEXEC`. In `kira-init` and `kira-run` right before `execve()`, calling Linux's `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` (kernel 5.9+, with a fallback loop over `/proc/self/fd`) guarantees zero accidental FD inheritance—giving KiraOS NT-grade opt-in inheritance semantics on Linux.

---

### Q4: Where do TOCTOU (Time-of-Check to Time-of-Use) races lurk in NT's namespace traversal versus Linux's `AF_UNIX` socket setup and `/proc` inspection in KiraOS?

**Answer:**
Both architectures face TOCTOU hazards whenever a *name* is resolved across multiple syscalls:
- **In NT OB:** Because `ObpLookupObjectName` traverses directory hash buckets and follows symbolic links before delegating to a `ParseProcedure`, a concurrent thread can swap a symbolic link target between a check and an open (the classic Windows symlink privilege-escalation class when a privileged service opens a path inside a user-writable directory). NT mitigates this via directory locks during single-step lookup and `OBJ_FORCE_ACCESS_CHECK` / impersonation, but multi-step check-then-open in user-mode services remains vulnerable.
- **In Linux / KiraOS `v0.1.0-alpha`:** Inspecting `src/kira_init.c` and `src/kira_ai.c` reveals three subtle Linux TOCTOU surfaces:
  1. **Socket Bind + `chmod(path, 0600)` + `umask(0077)`:** Calling process-global `umask(0077)` is **not thread-safe** (if a daemon becomes multi-threaded, another thread's file creation inherits the temporary mask, or vice versa). Furthermore, `chmod(sock_path, 0600)` operates on a *path* rather than an FD—if the parent directory is world-writable (e.g., `/tmp`), an attacker can race between `unlink()`, `bind()`, and `chmod()`.
  2. **`kira_ipc_listen()` Gap:** `src/kira_ipc.c` currently calls `unlink(addr.sun_path)` and `bind()` *without* `umask(0077)`, `chmod(0600)`, or `lstat()` verification—leaving any daemon using `kira_ipc_listen()` directly exposed to default-umask socket permissions.
  3. **PID Reuse after `SO_PEERCRED`:** `SO_PEERCRED` captures `{pid, uid, gid}` safely at `connect()` time, but if a daemon subsequently reads `/proc/<cred.pid>/exe` or `/proc/<cred.pid>/cgroup` to make an authorization decision, the original client can exit and a different process can reuse `<cred.pid>` in the gap.

**Linux-Native Fix:** Place all KiraOS runtime sockets inside a daemon-owned `0700` runtime directory (`/run/kiraos` or `$XDG_RUNTIME_DIR/kiraos`, verified via `O_DIRECTORY | O_NOFOLLOW` + `fstat()`), use `SO_PEERPIDFD` (Linux 6.5+) instead of raw `cred.pid` for any post-accept peer inspection, and apply `O_NOFOLLOW | O_CLOEXEC` (or `openat2` with `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`) uniformly.

---

### Q5: How do NT's multi-level handle tables, pool quotas, and LPC zone caps defend against resource exhaustion compared to Linux `RLIMIT_NOFILE`, `cgroup v2`, and KiraOS's `kira_limits`/`kira_cgroup`?

**Answer:**
A hostile local process can attempt denial-of-service by flooding handle tables or IPC queues:
- **NT Defenses:**
  - Every object creation charges paged/non-paged **Pool Quota** against the owning process's quota block (`EPROCESS` quota), preventing one unprivileged process from exhausting kernel non-paged pool via millions of events or ports.
  - Per-process handle tables cap out at ~$2^{24}$ (~16.7 million) handles, with 3-level demand-paged allocation so idle processes pay only 1 page (4 KB).
  - LPC bounds queued inline messages via a per-port/global **LPC Zone** limit (`LPCP_ZONE_MAX_POOL_USAGE`) and enforces `MaxMessageLength` at connect time.
- **Linux & KiraOS Defenses:**
  - Linux bounds per-process FDs via `RLIMIT_NOFILE`, socket buffer memory via `SO_SNDBUF`/`SO_RCVBUF` and `net.core.wmem_max`, and aggregate memory/PIDs via **`cgroup v2`** (`memory.max`, `pids.max`).
  - KiraOS `v0.1.0-alpha` already exposes `kira_fd`, `kira_limits` (`RLIMIT_NOFILE`, `RLIMIT_CORE`, `RLIMIT_NPROC`, `RLIMIT_AS`), and `kira_cgroup` through KiraMCP v2, and enforces `listen(fd, 16)` + 2s `SO_RCVTIMEO`/`SO_SNDTIMEO` in `kira-init` and `kira-ai`.
- **Honest Failure Mode in KiraOS Today:** Both `kira-init` and `kira-ai` currently handle connections **serially** inside an `accept4()` loop with a 2-second read timeout. A single authorized local client (same UID) that opens a connection and stalls for 1.9 seconds without sending bytes blocks all other clients for 1.9 seconds per request (head-of-line DoS). Migrating the IPC accept/read loop to non-blocking `epoll` with per-connection state machines, strict concurrent-client caps (e.g., max 64 active FDs), and per-UID rate limits closes this DoS vector cleanly.

---

### Q6: Why did NT LPC adopt a 3-tier payload architecture (inline queue vs. shared Section view vs. VM copy), and when should KiraOS evolve beyond fixed 256B/512B `AF_UNIX` streams?

**Answer:**
Copying data across address spaces has a sharp latency cliff:
1. **Small Control Messages (<= 256 bytes):** Mapping shared memory pages (TLB shootdowns, page-table updates) costs *more* than two `memcpy()` calls through a small kernel buffer. Thus NT LPC copies small messages inline.
2. **Medium/Large Repeated Transfers (4 KB – tens of MB):** Copying megabytes through the kernel trashes L1/L2/L3 caches and doubles memory bandwidth. NT LPC negotiates a **Section Object** view at connect time so client and server write/read shared pages with zero kernel copies, using the small LPC message solely as a doorbell/offset descriptor.
3. **Oversized One-Shot Transfers:** Direct cross-process VM copy avoids permanent VA-space consumption.

**KiraOS `v0.1.0-alpha` Trade-Off:**
KiraOS's current `req[256]` / `resp[512]` `AF_UNIX` stream framing in `kira-init` and `kira-ai` is ideal for Tier-1 control RPCs (JSON-RPC tool calls, service start/stop, health pings): zero setup overhead, trivial bounds checking, and immune to oversized-allocation DoS.
However, as KiraOS grows into **Tier-2 workloads**—streaming GGUF model metadata/KV-cache telemetry from `kira-ai`, passing compositor framebuffers (`kira-compositor`), or transferring large audit/telemetry snapshots to `kira-ctl`—fixed 512-byte buffers will force either awkward chunked text framing or heap-amplification DoS.

**Linux-Native Equivalent of LPC Section Views:**
Use `AF_UNIX` (`SOCK_SEQPACKET` for message boundaries) carrying small control metadata **plus `SCM_RIGHTS`** passing a **`memfd_create()`** file descriptor sealed with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL`.
- *Why Sealing Matters:* Without `F_SEAL_SHRINK`, a malicious sender can `ftruncate()` a shared `memfd` to 0 bytes while the receiver is reading it, triggering `SIGBUS` and crashing the daemon! Sealing prevents both `SIGBUS` crashes and TOCTOU payload mutation after handoff.

---

### Q7: NT LPC supports `NtImpersonateClientOfPort` so a privileged server can execute operations as the client. What is the "Confused Deputy" hazard here, and how does Linux's `SO_PEERCRED` + `SCM_RIGHTS` capability model compare?

**Answer:**
In NT, a `SYSTEM`-privileged LPC server often needs to open a file or registry key *on behalf of* a lower-privileged client. If the server opens the resource under its own `SYSTEM` token, it becomes a **Confused Deputy** (the client tricks `SYSTEM` into overwriting a protected file). NT's answer is `NtImpersonateClientOfPort`, which temporarily attaches the client's security token to the server thread—with `SecurityQos` controlling whether the server gets *Anonymous*, *Identification*, *Impersonation*, or *Delegation* level, and *Static* vs. *Dynamic* tracking.

**Honest Failure Mode of Impersonation:**
Impersonation is notoriously fragile: if a server forgets to `RevertToSelf()`, or if a higher-privileged client connects to an untrusted server that holds `SeImpersonatePrivilege`, the server can hijack the client's token (the root cause of countless Windows "Potato" privilege escalations).

**Why Linux's Capability-Passing Model Is Cleaner for KiraOS:**
Linux deliberately lacks thread-level peer token impersonation. Instead, KiraOS should follow the **Zero-Impersonation Capability Pattern**:
- For **identity-based policy** (`kira-init`, `kira-ai`): Verify the peer via `SO_PEERCRED` + `SO_PEERPIDFD` (and optionally cgroup membership via `/proc/<pidfd>/cgroup` or `SO_PEERSEC`), then execute only an explicit allowlist of operations.
- For **file/resource operations on behalf of a client** (e.g., `kira_gguf_inspect` inspecting a user's `.gguf` file or `kira-pkg` inspecting a package): Have the **client** open the file under its own unprivileged credentials and pass the open FD to the daemon via **`SCM_RIGHTS`**. The daemon calls `fstat()` on the received FD and reads it directly—completely eliminating path-traversal, symlink TOCTOU, and confused-deputy privilege escalation without ever needing impersonation.

---

### Q8: How do NT's unified waitable handle semantics (`WaitForMultipleObjects`) impact Wine/Proton handle mapping on Linux, and what does this dictate for KiraOS Team 3's gaming runtime?

**Answer:**
NT's Object Manager unifies synchronization primitives (Event, Mutex, Semaphore, Timer, Process, Thread, Waitable Port, File) under a single **Dispatcher Object** header, enabling `NtWaitForMultipleObjects` to atomically wait on *any* heterogeneous set of up to 64 handles—including **Wait-All** semantics (atomically acquiring all objects or none, with abandoned-mutex detection on thread death).

Linux has no native syscall that atomically acquires a mixed set of POSIX mutexes, semaphores, and process handles. This mismatch drove four generations of Wine/Proton architecture:

1. **Classic `wineserver` IPC:** Every Win32 handle lives in a single-threaded `wineserver` daemon; every `WaitForMultipleObjects` or `SetEvent` requires an `AF_UNIX` round-trip. Under modern DX12/AAA games (thousands of sync ops/frame), `wineserver` becomes a severe CPU bottleneck.
2. **`esync` (Eventfd Sync):** Maps each NT sync handle to a Linux `eventfd` FD shared via `SCM_RIGHTS`, letting threads wait directly via `poll()` without waking `wineserver`.
   - *Failure Mode:* **FD Table Exhaustion.** AAA games routinely allocate 50,000–200,000+ Win32 handles. With `esync`, every handle consumes an FD in both the game process and `wineserver`, crashing games with `EMFILE` unless `RLIMIT_NOFILE` is raised to `>= 524288` (and still hurting `poll()`/`fs.file-max` scalability, plus breaking true atomic Wait-All).
3. **`fsync` (Futex2 / `futex_waitv`):** Places sync state in a shared `memfd` shm region and uses Linux 5.16+'s `futex_waitv(2)` to wait on multiple futexes without consuming FDs—cutting frame-time jitter dramatically, though still approximating Wait-All and abandoned-mutex semantics in user space.
4. **Mainline Linux `ntsync` (`/dev/ntsync`, Linux 6.14+):** Moves NT semaphore, mutex (with owner-death abandonment), and manual/auto-reset event semantics into a tiny, dedicated kernel character device where each NT sync object is a lightweight kernel object supporting true atomic `NTSYNC_IOC_WAIT_ANY` and `NTSYNC_IOC_WAIT_ALL`.

**KiraOS Team 3 Implications (`src/kira_wine.c`, `scripts/kira-proton-launch.sh`):**
- `src/kira_wine.c` currently enables `enable_esync = true` and `enable_fsync = true` by default.
- KiraOS's gaming launcher and supervisor must:
  1. Auto-detect `/dev/ntsync` availability first (highest fidelity + zero `wineserver` bottleneck + no FD explosion), falling back cleanly to `fsync` (`futex_waitv`) and only lastly `esync`;
  2. Automatically raise `RLIMIT_NOFILE` to `524288` (soft & hard, capped by `/proc/sys/fs/nr_open`) inside `kira-run` / `kira-proton-launch.sh` whenever `esync` fallback is active, preventing silent `EMFILE` crashes;
  3. Expose the active sync backend (`ntsync` / `fsync` / `esync` / `wineserver`) and current `RLIMIT_NOFILE` headroom directly in `kira_gaming_env` and `kira_limits` so Team 4's KiraAI can diagnose handle-exhaustion regressions in one tool call.

---

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

All recommendations below are **100% open-source, Linux-native, userland-first improvements**—zero kernel reinvention required.

### Team 1: Core Daemons, Supervisor & Security (`kira-init`, `kira-ctl`, `kira-ipc`)
1. **Unify Socket Hardening in `src/kira_ipc.c`:** Bring `kira_ipc_listen()` up to parity with `kira_init.c` and `kira_ai.c`—and replace process-global `umask(0077)` + path-based `chmod(0600)` with a **private `0700` runtime directory** (`/run/kiraos` or `$XDG_RUNTIME_DIR/kiraos`, verified via `O_DIRECTORY | O_NOFOLLOW` + `fstat()`), eliminating both thread-safety races and bind-to-chmod TOCTOU windows.
2. **Eliminate FD Inheritance Leaks Before `execve()`:** In `kira-init` and `kira-run` child-spawn paths, invoke `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` (with `/proc/self/fd` fallback) so third-party libraries can never leak privileged FDs into supervised children.
3. **Adopt `pidfd` + `SO_PEERPIDFD` for Race-Free Lifecycle & Peer Auth:** Track supervised services in `kira-init` using `pidfd_open()` (eliminating PID-reuse races during `SIGKILL`/cgroup teardown) and upgrade `SO_PEERCRED` peer inspection to `SO_PEERPIDFD` on Linux 6.5+ whenever `/proc` metadata is queried.
4. **Non-Blocking `epoll` IPC Loop with Connection Caps:** Replace serial `accept4()` + blocking 2s-timeout `read()` in `kira-init` and `kira-ai` with a non-blocking `epoll` event loop, capped concurrent connections (e.g., 64), and per-connection read deadlines to eliminate head-of-line local DoS.
5. **Split Read-Only vs. Privileged Control Sockets:** Mirror NT's `GrantedAccess` capability separation by exposing a read-only telemetry socket (health, status, metrics) separately from the privileged mutation socket (`start`/`stop`/`restart`/`reload`), allowing unprivileged shell widgets to read status without holding mutation authority.

### Team 2: Compositor & Desktop Shell (`kira-compositor`, `shell/server/kira_bridge.mjs`)
1. **Zero-Copy Sealed `memfd` Transfers:** For compositor-to-shell screenshots, damage buffers, and large IPC snapshots, standardize on `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` passing `memfd_create()` FDs sealed with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL` to prevent `SIGBUS` crashes and post-handoff tampering.
2. **Least-Privilege Shell Bridge:** Ensure `kira_bridge.mjs` connects to the read-only telemetry socket for passive dashboard polling and only escalates to mutation RPCs through explicit user-triggered actions, keeping ambient authority minimal.

### Team 3: Universal Runtime, Gaming & Android (`kira-run`, `kira_wine.c`, `kira_binder.c`)
1. **Tiered Win32 Sync Backend Selection (`ntsync` -> `fsync` -> `esync`):** Update `src/kira_wine.c` and `scripts/kira-proton-launch.sh` to probe `/dev/ntsync` first, fall back to `fsync` (`futex_waitv`), and automatically raise `RLIMIT_NOFILE` to `524288` when `esync` is used.
2. **Containerized FD & Namespace Hygiene:** Pair `kira-run`'s `Landlock` + `seccomp-bpf` + `cgroup v2` isolation with `close_range()` and `PR_SET_NO_NEW_PRIVS` so Wine/Proton and Android/Waydroid runtimes cannot inherit host supervisor sockets or exhaust host `fs.file-max`.

### Team 4: KiraAI, KiraMCP v2 & Adversarial QA (`kira-ai`, Security Gate)
1. **FD-Passing (`SCM_RIGHTS`) for File-Inspection MCP Tools:** For tools like `kira_gguf_inspect` and `kira_pkg_verify`, support receiving an already-opened read-only FD over `SCM_RIGHTS` (validated via `fstat()` for regular file + size cap) in addition to path arguments, eliminating symlink/TOCTOU and confused-deputy risks.
2. **Expand Security Gate Checks for IPC & Handle Hygiene:** Add automated adversarial regression tests to `scripts/kira-security-gate.sh` covering:
   - `kira_ipc_listen()` `0600` mode and `0700` parent-dir enforcement,
   - Slowloris / stalled-peer head-of-line DoS resilience on `kira-init` and `kira-ai`,
   - Zero leaked non-`CLOEXEC` FDs in spawned child processes (`/proc/<child>/fd` audit),
   - `kira_gaming_env` + `kira_limits` reporting of `ntsync`/`fsync`/`esync` and `RLIMIT_NOFILE` headroom.
