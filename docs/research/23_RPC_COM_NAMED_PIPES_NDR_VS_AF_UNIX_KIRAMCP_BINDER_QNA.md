# Study #23: RPC, COM/DCOM, Named Pipes & Cross-Process Marshaling — MS-DOS to NT 5.x vs. KiraOS `AF_UNIX`, `KiraMCP v2` & `kira_binder`
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural study across four historical archives inspected strictly in memory via Python `zipfile` directory metadata (never extracted to disk; zero proprietary source code, comments, or struct layouts reproduced): `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip`, grounded against KiraOS `v0.1.0-alpha` (`include/kira_ipc.h`, `include/kira_binder.h`, `include/kira_schema.h`, `src/kira_ipc.c`, `src/kira_init.c`, `src/kira_ai.c`).

## 1. Archive Architecture Map (Clean-Room Metadata Audit)

- **`MS-DOS-main.zip` (1,645 entries — 16-bit Real-Mode TSR Multiplexing):**
  - Relevant trees: `v4.0/src/DOS` (87), `v4.0/src/CMD/SHARE` (9), `v4.0-ozzie` `MULT` (12), and `INT2F` multiplex hooks across `CMD/GRAPHICS` and `DEV/{DISPLAY,PRINTER}` (4).
  - Model: No kernel IPC primitive or address-space isolation. Resident extensions (TSRs) chain real-mode software interrupt `INT 2Fh` by 8-bit multiplex ID and pass raw segment:offset pointers in CPU registers.
- **`windows_nt_3_5_source_code-master.zip` (63,218 entries — NT `NPFS`, `LPC`, DCE RPC & Early OLE2/COM):**
  - Kernel transports: `PRIVATE/NTOS/NPFS` (37 — Named Pipe File System) and `PRIVATE/NTOS/LPC` (38 — Local Procedure Call ports).
  - RPC stack: `PRIVATE/RPC` (1,717 entries) spanning `RUNTIME/{MTRT,TRANS,RPCEPMPR,SECURITY/NTLMSSP}` (646), `MIDLNEW` (351), `MIDL20` (207), `LOCATOR` (101), `NDR20` (60), `NDRLIB` (41), and `NDRMEM` (17).
  - Early COM/OLE2: `PRIVATE/CAIROLE` (2,301 entries) spanning `OLEAUTO` (633), `STG` (566), `COM` (357), `OLETHUNK` (333), `OLE232` (168), and local Service Control Manager `SCM` (32).
- **`win2k-master.zip` (27,454 entries) & `nt5src-master.zip` (302,535 entries — NT 5.x DCOM & `RPCSS` Era):**
  - Kernel transports: `win2k` `private/ntos/lpc` (44); `nt5src` `base/fs/npfs` (47) and `base/ntos/lpc` (41).
  - RPC evolution: `com/rpc` (1,179 entries) consolidates transports in `runtime/{mtrt,trans,epmap}` and adds 64-bit `ndr64` (36) alongside `ndr20` (95) and `midl` (246).
  - DCOM activation & remoting: `com/ole32/dcomss` (253 entries: `objex` OXID Resolver [109], `olescm` COM Activation [90], `wrapper` [24]) and `com/ole32/com` (742 entries: `dcomrem` [93], `objact` [39], `rot` [30], `accctrl` [20]).

## 2. Cross-Era IPC & Marshaling Evolution Matrix

| Dimension | MS-DOS (`v4.0`) | Windows NT 3.5 (`NT-782`) | Win2K / NT 5.x (`XPSP1`) | Linux & KiraOS `v0.1.0-alpha` |
|---|---|---|---|---|
| **Primary Transport** | `INT 2Fh` TSR chains, global RAM | `NPFS` Named Pipes + kernel `LPC` | `ncalrpc` (LPC), `ncacn_np` (SMB), TCP/135 | Local `AF_UNIX` (`0600`), Wayland wire, Android Binder |
| **Activation / Discovery** | Hardcoded 8-bit multiplex IDs | `RPCEPMPR` + local `CAIROLE/SCM` | Unified `RPCSS` (`dcomss`: `objex` + `olescm` + `epmap`) | Static socket paths, `kira_binder_sm_t` (64 slots), Wayland `wl_registry` |
| **Wire Marshaling** | Raw registers & far pointers | MIDL-compiled binary `NDR20` | Dual `ndr20`/`ndr64` + ORPC `OBJREF` | Flat JSON-RPC (`kira_schema.h`), 4B-aligned Parcel (`kira_binder.h`) |
| **Bulk Data Transfer** | Shared physical memory | Buffered pipe/LPC copy or section view | Buffered NDR/SMB or local LPC section | Zero-copy FD passing via `SCM_RIGHTS` (`kira_ipc.h`) & `dmabuf`/`memfd` |
| **Peer Identity & Auth** | None | `NPFS`/`LPC` client token impersonation | Impersonation tokens + NTLM/Kerberos over RPC | Kernel `SO_PEERCRED` `(pid, uid, gid)` — **zero impersonation** |
| **Concurrency Model** | Single-threaded polling/ISR | Blocking `MTRT` worker thread pool | `MTRT` pool + COM STA/MTA apartments | Non-blocking `poll()` deadlines (`kira_ipc.c`), Wayland event loop, `TF_ONE_WAY` |

## 3. Deep Adversarial Self-Q&A

### Q1: Why did binary NDR marshaling (`ndr20`/`ndr64`) become a chronic vulnerability class, and how do `KiraMCP v2`, `SCM_RIGHTS`, and `kira_binder` eliminate it?
- **NDR Complexity Trap:** NT's DCE-derived RPC/DCOM stack relies on MIDL-generated format-string bytecode interpreted at runtime by `ndr20`/`ndr64` to serialize cyclic pointer graphs, conformant/varying arrays, discriminated unions, and nested `OBJREF` stubs.
- **Exploitation Mechanics:** Because wire lengths, element counts, and heap allocations are coupled across hundreds of interpreter opcodes inside `SYSTEM`-privileged servers, integer overflows, mismatched conformance checks, and uninitialized-pointer errors repeatedly yielded remote code execution.
- **KiraOS Control-Plane Split (`KiraMCP v2` / `kira_schema.h`):** Accepts only flat RFC 8259 JSON objects (`KIRA_SCHEMA_ERR_NESTED_UNSUPPORTED`), capped at `KIRA_SCHEMA_MAX_PARAMS` (64), rejecting duplicate keys (`KIRA_SCHEMA_ERR_DUPLICATE_KEY`), embedded NUL bytes, unknown fields by default, `int64_t` overflows/range errors, and UTF-8 byte-length violations before dispatch.
- **KiraOS Data-Plane Split (`kira_ipc.h` & `kira_binder.h`):**
  - Bulk buffers and GPU surfaces bypass serialization entirely via `kira_ipc_send_fd()` / `kira_ipc_recv_fd()` passing `memfd`/`dmabuf` FDs over single-FD `SCM_RIGHTS`.
  - Where binary framing is required for Android/Waydroid, `kira_binder_parcel_*` enforces 4-byte alignment, hard ceilings (`KIRA_BINDER_MAX_BYTES_LEN = 16 MiB`, `KIRA_BINDER_MAX_STRING16_UNITS = 1M`), and rollback-on-error reads with zero pointer graphs.

### Q2: How do Named Pipe impersonation (`NPFS`) and `RPCSS` (`dcomss`) amplify privilege-escalation blast radius compared to `SO_PEERCRED`?
- **Token Impersonation & Coercion:** Both `NPFS` and `LPC` allow a server to invoke `ImpersonateNamedPipeClient` / `RpcImpersonateClient` to adopt the connecting client's access token. Whenever a `SYSTEM` service opens an attacker-controlled pipe—or is coerced into an outbound SMB/RPC callback—the server hands its token to an unprivileged listener ("Potato" / token-relay privilege escalation).
- **Monolithic Activation Blast Radius:** Merging the Endpoint Mapper (`epmap`), OXID Resolver (`objex`), and COM Service Control Manager (`olescm`) into one network-reachable, `SYSTEM`-privileged `RPCSS` process meant a single memory-safety flaw in DCOM activation gave instant full-host compromise (e.g., Blaster / MS03-026).
- **KiraOS Non-Impersonating Identity:** Linux `AF_UNIX` has **no ambient token impersonation**. `kira-init` (`kira_sup_peer_auth_cred`) and `kira-ai` query kernel-verified `(pid, uid, gid)` via `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...)` on `0600`-permissioned sockets and enforce explicit UID/capability policy without ever lending server privileges to a peer.

### Q3: Why does synchronous RPC/COM suffer from thread-pool exhaustion and reentrancy deadlocks, and how does KiraOS's bounded async model avoid them?
- **Blocking Worker Pools:** NT's `MTRT` runtime dispatches synchronous RPC calls onto worker threads; slow or malicious peers hold threads open until server thread pools saturate and drop legitimate system requests.
- **COM STA Reentrancy Deadlocks:** COM Single-Threaded Apartments (STAs) pump a hidden Win32 message loop while blocked inside an outbound RPC call, allowing unexpected reentrant callbacks that trigger lock inversions and use-after-free bugs.
- **KiraOS Bounded Concurrency:**
  - `kira_ipc.c` enforces explicit per-operation `poll()` deadlines (`kira_ipc_request_timeout`, `kira_ipc_recv_fd_exact`) so stalled peers cannot pin daemon workers indefinitely.
  - High-frequency IPC avoids synchronous round-trips: Wayland uses pipelined, non-blocking event-loop framing over `AF_UNIX`, while `kira_binder.h` separates async fire-and-forget calls (`KIRA_BINDER_TF_ONE_WAY`) from bounded request-reply routing across a fixed 64-entry table (`KIRA_BINDER_SM_MAX_SERVICES`).

### Q4: How can KiraOS support Wine/Proton Named Pipes and COM/RPC for Windows apps & games without importing DCOM's network attack surface?
- **Per-Prefix Containment:** Windows games and apps require local `\\.\pipe\*` semantics, `CoCreateInstance`, and `ncalrpc` endpoints—not remote TCP/135 DCOM or SMB pipe exposure.
- **Unprivileged User-Mode Mapping:** Each Wine/Proton prefix runs its own unprivileged `wineserver` over a private `0700` `AF_UNIX` directory alongside a per-prefix user-mode `rpcss.exe` resolving COM/OXID tables strictly inside that sandbox.
- **Zero Host Bridging:** `NPFS` Named Pipes map to local `AF_UNIX` sockets/FIFOs with zero SMB listener and zero host-level impersonation. Host boundaries (GPU, audio, input, file portals) cross strictly via Wayland, PipeWire, Vulkan/DRM, and `KiraMCP v2`.

### Q5: Why does capability/FD passing (Wayland + `SCM_RIGHTS` + `kira_binder`) outperform NT's global object registries (`ROT`, `OXID`, `epmap`)?
- **Global Namespace Risk:** NT's `dcomss/objex` (OXID Resolver) and COM Running Object Table (`com/rot`) publish globally discoverable GUIDs and endpoint bindings, relying on per-object ACL hygiene to prevent confused-deputy hijacking and stale-registration leaks.
- **Unforgeable Kernel Capabilities:** Passing an open FD via `SCM_RIGHTS` or a scoped Binder handle grants access **exclusively** to that single kernel resource (`dmabuf`, `memfd`, or socket) to the exact peer process, with automatic kernel refcounting and cleanup on crash.

### Q6: What concrete clean-room invariants should KiraOS `v0.1.0-alpha` harden next based on this study?
1. **Centralize `SO_PEERCRED` in `kira_ipc.h`:** Currently `SO_PEERCRED` validation is duplicated inside `src/kira_init.c` and `src/kira_ai.c`, while `kira_ipc.h` exposes only `kira_ipc_listen` and `kira_ipc_request*`. Add a shared `kira_ipc_accept_peer(int listen_fd, struct ucred *out_cred, uid_t required_uid)` API so every daemon enforces uniform kernel peer auth and `0600` socket creation.
2. **Harden `SCM_RIGHTS` & `KIRA_BINDER_TF_ACCEPT_FDS`:** Reject any `recvmsg()` with `MSG_CTRUNC` set, cap in-flight FDs per connection, and close/reject unexpected FDs whenever `KIRA_BINDER_TF_ACCEPT_FDS` is unset.
3. **Stamp `kira_binder_txn_t` Identity from the Kernel:** Treat `sender_uid` and `sender_pid` in `kira_binder_txn_t` as kernel-populated ingress metadata (from `SO_PEERCRED` or `/dev/binder`), never trusting values decoded from untrusted client frames.
4. **Enforce Hard Frame Ceilings on `KiraMCP v2`:** Pair `kira_schema.h`'s flat-object, duplicate-key, and unknown-field rejection with a strict socket message-size cap (e.g., 64 KiB) before parsing to eliminate pre-validation memory DoS.
5. **Namespace-Lock Wine/Proton IPC:** Confine every Proton prefix's `wineserver` and `rpcss.exe` inside per-app mount/PID namespaces with `seccomp` blocking TCP/135 and SMB bind attempts so Win32 RPC/COM flaws remain trapped inside the unprivileged prefix.

## 4. Clean-Room Protocol Layering & Invariant Checklist

| Layer | Legacy NT 5.x Failure Surface | KiraOS `v0.1.0-alpha` Invariant | Enforcement Module |
|---|---|---|---|
| **Transport & Framing** | SMB Named Pipes + TCP/135 network listener | Local-only `AF_UNIX` (`0600`), explicit `poll()` timeouts | `include/kira_ipc.h`, `src/kira_ipc.c` |
| **Peer Authentication** | `NPFS`/`LPC` client token impersonation | Kernel `SO_PEERCRED` `(pid, uid, gid)`, zero impersonation | `src/kira_init.c`, `src/kira_ai.c` (promote to `kira_ipc.h`) |
| **Control Marshaling** | `ndr20`/`ndr64` cyclic pointer-graph VM | Flat RFC 8259 JSON, max 64 params, no dup/unknown keys | `include/kira_schema.h` (`KiraMCP v2`) |
| **Binary / Bulk Data** | Buffered NDR / ORPC `OBJREF` copying | Single-FD `SCM_RIGHTS` + 4B-aligned bounded Parcels | `include/kira_ipc.h`, `include/kira_binder.h` |
| **Win32 Compatibility** | Host `RPCSS` (`dcomss`) running as `SYSTEM` | Per-prefix unprivileged `wineserver` + isolated `rpcss.exe` | Wine/Proton sandbox profile |
