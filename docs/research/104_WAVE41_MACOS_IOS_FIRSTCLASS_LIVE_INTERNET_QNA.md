# Study 104 — Wave 41 Live-Internet Cross-OS Research (Part A: macOS & iOS First-Class Priority, `N163`–`N168`)

- **Date:** 2026-12-12 | **Target:** KiraOS `v0.1.0-alpha` (6-binary Pure-C11, `<= 4.000 MiB` cap, `0 B` new static `.bss`, dual-core `2–4 GiB` RAM baseline)
- **Methodology:** 6 parallel live-internet Cross-OS researchers (`N163`–`N168`, `0/6` blocked) with adversarial self-Q&As, clean-room C11 architecture specs, and calibrated Peer-Reward Scoring (`0–100`).
- **Part A Mean Score:** **76.75 / 100** (`4` `BUILD_NEXT`, `2` `DEFER`; `143` live-internet source citations).

## Part A Scoreboard — macOS & iOS First-Class (`N163`–`N168`)

| ID | Module | Domain (macOS / iOS First-Class) | Peer Score | Verdict | `.text` Delta | Static `.bss` |
|---|---|---|---:|---|---|---|
| `N165` | `Kira-APFSClone` | APFS `clonefile(2)` CoW, SSV Merkle tree & firmlinks -> `FICLONE`/EROFS/`composefs` | **82.0** | `BUILD_NEXT` | `<= 16.0 KiB` | `0 B` |
| `N166` | `Kira-SIPGate` | macOS Sequoia/Tahoe 26 SIP (`csr_config_t`), AMFI & ES -> `fanotify`+Landlock+`fs-verity` | **82.0** | `BUILD_NEXT` | `<= 24.0 KiB` | `0 B` |
| `N168` | `Kira-SpringBoard` | iOS SpringBoard / `FrontBoardServices`, Live Activities/Dynamic Island + Secure Enclave -> TPM2 | **81.5** | `BUILD_NEXT` | `38.0 KiB` | `0 B` |
| `N163` | `Kira-DarlingMach` | DarlingHQ userspace Mach IPC, `mach_msg2` hardening & zero-LKM XPC bootstrap | **79.0** | `BUILD_NEXT` | `~28.0 KiB` | `0 B` |
| `N164` | `Kira-MetalRayRT` | Metal 3.2/4 `MTLAccelerationStructure` & `MTLFX` -> Vulkan `VK_KHR_ray_query`/FSR fallback | **68.0** | `DEFER` | `~32.0 KiB` | `0 B` |
| `N167` | `Kira-iOSLink` | iOS `.ipa` ARM64/ARM64e `dyld4` chained-fixups/PAC & UIKit -> Wayland (harvest `14 KiB` fixups parser) | **68.0** | `DEFER` | `28.0 KiB` | `0 B` |

# Study 104 — N163 (`Kira-DarlingMach`): Userspace Mach IPC, `mach_msg2` Hardening & XPC Bootstrap Architecture for KiraOS v0.1.0-alpha

- **Researcher:** Cross-OS Researcher N163 (`Kira-DarlingMach`)
- **Wave:** Wave 41 Live-Internet Research (Study 104)
- **Date:** 2026-12-12
- **Target Baseline:** KiraOS v0.1.0-alpha (`1,703,048 B` / `1.624 MiB` across 6 pure-C11 binaries; `4.000 MiB` hard cap; `2.376 MiB` headroom; `0 B` new static `.bss`; `-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, `-fPIE -pie`, `0` GCC 15 warnings)
- **Peer-Reward Score:** **79.0 / 100**
- **Verdict:** **`BUILD_NEXT`**

---

## 1. Live-Internet Technical Findings

### 1.1 DarlingHQ Userspace Transition (`darlingserver`) & Linux Kernel Module Removal
Darling abandoned its out-of-tree Linux Kernel Module (`darling-newlkm`) in favor of `darlingserver`, a Wine-style userspace kernel server first merged in `v0.1.20220704` and consolidated through 2023–2025 releases after removing the legacy LKM submodule ([Darling Releases](https://github.com/darlinghq/darling/releases), [Darling Progress Report Q2 2023](https://blog.darlinghq.org/2023/08/21/progress-report-q2-2023/)). Key architectural takeaways from [Darling Docs — darlingserver](https://docs.darlinghq.org/internals/darlingserver/index.html) and [Darling Docs — Mach ports](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html):

- **Elimination of Kernel Panics & ABI Fragility:** Moving Mach port tables, task/thread state, and XNU IPC queues out of ring 0 eliminated host kernel panics and Linux kernel version lock-in.
- **Cooperative Microthreads (Fibers):** Instead of spawning one host Linux thread per emulated Darwin thread inside the server, `darlingserver` multiplexes managed threads onto cooperative userspace microthreads (fibers) to conserve host FDs, stacks, and scheduler overhead ([Darling Docs — darlingserver](https://docs.darlinghq.org/internals/darlingserver/index.html)).
- **Duct-Taped XNU Code Trade-Off:** Darling embeds and "duct-tapes" upstream APSL XNU C sources inside `darlingserver` ("why reinvent the wheel") ([Darling Docs — darlingserver](https://docs.darlinghq.org/internals/darlingserver/index.html)). While expedient for macOS parity, this pulls in heavy kernel-style locking, allocator assumptions, and APSL licensing friction—making it **unsuitable** for KiraOS's clean-room, `4.000 MiB` pure-C11 architecture.
- **Signal-to-Mach Exception Bridging:** Under Darling, Linux signals (`SIGSEGV`, etc.) are caught in-process and translated into Mach exception messages (`EXC_BAD_ACCESS`) sent to registered exception ports ([Darling Docs — Mach ports](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)).

### 1.2 Linux Userspace Syscall Interception: Syscall User Dispatch (SUD) vs. `seccomp_unotify`
For intercepting foreign Darwin/Mach traps (negative Mach trap numbers and `0x2000000`-class BSD syscalls) without a kernel module, modern Linux (including kernel 6.12+/7.x) provides two complementary primitives:

- **Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`):** Documented in [Linux Kernel Docs — Syscall User Dispatch](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html) and [PR_SET_SYSCALL_USER_DISPATCH(2const)](https://man7.org/linux/man-pages/man2/PR_SET_SYSCALL_USER_DISPATCH.2const.html), SUD enables thread-local, zero-syscall personality switching via an `int8_t *selector` byte (`SYSCALL_DISPATCH_FILTER_ALLOW` vs. `SYSCALL_DISPATCH_FILTER_BLOCK`) paired with a contiguous instruction-pointer range (`PR_SYS_DISPATCH_EXCLUSIVE_ON` for native `libc`/signal trampolines, or `PR_SYS_DISPATCH_INCLUSIVE_ON` for foreign Mach-O code regions). Foreign syscalls raise a thread-directed `SIGSYS` without relying on the Linux syscall ABI. **Critical security constraint:** Linux kernel docs explicitly warn that SUD is **not** a sandbox—malicious code can jump into the allowed dispatcher region or overwrite `*selector`, and `fork`/`exec` resets it to `PR_SYS_DISPATCH_OFF` ([Linux Kernel Docs — Syscall User Dispatch](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html)).
- **Seccomp User Notifications (`seccomp_unotify`):** Unlike `ptrace` (which forces context switches on every syscall), `seccomp_unotify` uses a kernel BPF filter (`SECCOMP_RET_USER_NOTIF`) to forward only targeted syscalls over a notification FD to a supervisor process ([Seccomp User Notifications Guide](https://medium.com/@mindo.robert1/using-seccomp-user-notifications-seccomp-unotify-as-an-alternative-to-ptrace-for-syscall-1c806a3e2960)). However, `seccomp_unotify` cannot safely dereference guest pointer arguments without TOCTOU races if another thread mutates guest memory, and incurs a cross-process round-trip per intercepted syscall.

### 1.3 XNU `mach_msg2` IPC Hardening & Enhanced Security Restrictions
Apple replaced legacy untyped `mach_msg` traps with `mach_msg2` (`MACH64_MACH_MSG2`) and runtime `EXC_GUARD` (`GUARD_TYPE_MACH_PORT`) enforcement to close long-standing Mach descriptor, reply-port, and kobject confusion bugs ([XNU `osfmk/mach/message.h`](https://fergofrog.com/code/codebrowser/xnu/osfmk/mach/message.h.html), [XNU `osfmk/ipc/ipc_kmsg.c`](https://newosxbook.com/src.php?tree=xnu&file=/osfmk/ipc/ipc_kmsg.c), [XNU `osfmk/ipc/mach_msg.c`](https://fergofrog.com/code/codebrowser/xnu/osfmk/ipc/mach_msg.c.html), [Sigreturn Labs — XNU Under the Hood](https://sigreturn.com/blog/xnu-under-the-hood/)):

- **Strict Call-Domain Separation (`mach_msg_option64_t`):** `mach_msg2` enforces explicit 64-bit destination tags: `MACH64_SEND_KOBJECT_CALL` (kernel-object MIG calls—disallowing auxiliary data), `MACH64_SEND_MQ_CALL` (user message-queue IPC), `MACH64_SEND_DK_CALL` (DriverKit), `MACH64_MSG_VECTOR` (split message + auxiliary data vectors), `MACH64_RCV_GUARDED_DESC` (guarded descriptor enforcement), and `MACH64_MSG_STRICT_REPLY` ([XNU `osfmk/mach/message.h`](https://fergofrog.com/code/codebrowser/xnu/osfmk/mach/message.h.html)). Mixing a kobject call with a user queue or carrying aux data on `IKM_TYPE_KDATA_OOL` triggers kernel rejection/panic ([XNU `osfmk/ipc/ipc_kmsg.c`](https://newosxbook.com/src.php?tree=xnu&file=/osfmk/ipc/ipc_kmsg.c)).
- **Apple Enhanced Security Mach Restrictions (2025–2026):** Processes adopting `com.apple.security.hardened-process.platform-restrictions` receive fatal `EXC_GUARD` / `GUARD_TYPE_MACH_PORT` crashes on six high-risk patterns ([Apple Developer — Conforming to Mach IPC Security Restrictions](https://developer.apple.com/documentation/xcode/conforming-to-mach-ipc-security-restrictions), [Enabling Enhanced Security](https://developer.apple.com/documentation/xcode/enabling-enhanced-security-for-your-app)):
  1. `REQUIRE_REPLY_PORT_SEMANTICS`: Prevents reply-port diversion when talking to `launchd`-managed services.
  2. `KOBJECT_REPLY_PORT_SEMANTICS`: Prevents reply-port hijacking on kernel calls.
  3. `OOL_PORT_ARRAY`: Blocks insecure out-of-line port-array descriptors (historically abused for kernel heap spraying and port reference leaks).
  4. `THREAD_SET_STATE`: Blocks raw thread control-flow hijacking via `thread_set_state`.
  5. `SET_EXCEPTION_BEHAVIOR`: Bans `EXCEPTION_DEFAULT` (which leaks raw task/thread ports) in favor of `EXCEPTION_IDENTITY_PROTECTED` / `EXCEPTION_STATE_IDENTITY_PROTECTED` using verifiable `task_identity_token` handles.
  6. `ILLEGAL_MOVE`: Terminates any attempt to move a send right to a task or thread control port to another process.

### 1.4 macOS `launchd` & XPC Bootstrap Port Architecture
On Darwin, tasks start with an empty Mach port namespace after `fork()`/`exec()`, inheriting only special ports (`task_self`, `host_self`, `TASK_BOOTSTRAP_PORT`) plus up to 3 registered ports (`mach_ports_register` / `mach_ports_lookup`), which Apple's XPC uses to pass the "XPC bootstrap port" ([Darling Docs — Mach ports](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):

- **Service Discovery Flow:** `launchd` (PID 1) allocates the root bootstrap port and assigns send rights to spawned tasks. Services claim receive rights via `bootstrap_check_in(bootstrap_port, name, &sp)` (replacing deprecated `bootstrap_register`), and clients obtain send rights via `bootstrap_look_up(bootstrap_port, name, &sp)` ([Mach IPC Security on macOS](https://karol-mazurek.medium.com/mach-ipc-security-on-macos-63ee350cb59b)).
- **Bootstrap Port MitM Hazard (CVE-2018-4237 Class):** Because `task_set_special_port(TASK_BOOTSTRAP_PORT)` historically survived `fork()`/`execve()`, a less-privileged parent could replace a child's bootstrap port before spawning a setuid/entitled binary (e.g., `sudo`), intercepting `bootstrap_look_up("opendirectoryd")` and spoofing authentication replies ([Samuel Groß — macOS IPC MitM](https://saelo.github.io/presentations/poc_18_macos_ipc_mitm.pdf)). Any clean-room KiraOS bootstrap broker **must** reset or pin `TASK_BOOTSTRAP_PORT` across privilege/sandbox transitions.

---

## 2. Cross-OS Comparison: macOS XNU/Darling vs. Linux SUD/`seccomp_unotify` vs. Android Binder

| Dimension | macOS XNU (`mach_msg2` + `launchd`/XPC) | DarlingHQ (`darlingserver` Userspace) | Linux SUD + `seccomp_unotify` | Android Binder (`/dev/binder`) |
| :--- | :--- | :--- | :--- | :--- |
| **Execution Domain** | Ring 0 (XNU `ipc_port` / `ipc_kmsg` + PID 1 `launchd`) ([Sigreturn Labs](https://sigreturn.com/blog/xnu-under-the-hood/)) | Ring 3 userspace daemon + cooperative microthreads + duct-taped XNU C ([Darling Docs](https://docs.darlinghq.org/internals/darlingserver/index.html)) | Ring 3 `SIGSYS` handler (SUD) or Ring 3 supervisor FD (`seccomp_unotify`) ([Linux SUD Docs](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html)) | Ring 0 kernel driver (`/dev/binder`) + `ServiceManager` (handle 0) ([Android Binder Docs](https://source.android.com/docs/core/architecture/ipc/binder-overview)) |
| **Data Copy Semantics** | Inline copy; page-aligned OOL uses VM copy-on-write ([Darling Docs](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)) | Multi-hop RPC over Unix sockets / shared buffers (2+ copies for inline) | In-process register/mem access (SUD); `process_vm_readv` (TOCTOU risk) for `seccomp_unotify` | **Single-copy** via receiver `mmap()` (`1 MiB - 8 KiB` = `1016 KiB` shared buffer per proc) |
| **Capability & Identity Model** | Port rights (`SEND`/`RECEIVE`/`SEND_ONCE`) + audit tokens + `EXC_GUARD` ([Apple Docs](https://developer.apple.com/documentation/xcode/conforming-to-mach-ipc-security-restrictions)) | Emulated Mach port namespaces in `darlingserver` | SUD has **zero** security isolation; `seccomp_unotify` enforces BPF policy + `SECCOMP_IOCTL_NOTIF_ID_VALID` | Kernel-injected unforgeable `UID`/`PID` + `flat_binder_object` refcounted handles ([HackTricks Binder](https://hacktricks.wiki/en/binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.html)) |
| **Discovery / Registry** | `launchd` (`bootstrap_check_in` / `bootstrap_look_up`) + XPC registered ports | Emulated `launchd` + `darlingserver` IPC | None built-in (requires custom Unix socket / broker) | `ServiceManager` (Binder handle `0`) + AIDL interfaces |
| **Primary Failure / Attack Surface** | Descriptor lifetime bugs, OOL port arrays, bootstrap port MitM (CVE-2018-4237) ([Apple Docs](https://developer.apple.com/documentation/xcode/conforming-to-mach-ipc-security-restrictions)) | Large APSL XNU surface in userspace; high complexity | SUD selector bypass if treated as sandbox; `seccomp_unotify` pointer TOCTOU | `binder_node`/`binder_ref`/`binder_buffer` UAF & lifetime races in ring 0 ([HackTricks Binder](https://hacktricks.wiki/en/binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.html)) |
| **KiraOS Fit (Dual-Core, 4 MiB Cap)** | Target ABI to emulate; cannot run XNU kernel | Too large/complex (APSL XNU duct-tape) | Ideal **trap layer** (SUD for fast foreign ABI + seccomp-BPF/Landlock for sandbox) | Complementary (Android runtime already uses kernel Binder; Mach needs userspace broker) |

---

## 3. Pure-C11 Clean-Room Design for `N163 Kira-DarlingMach`

### 3.1 Placement Within KiraOS's Strict 6-Binary Architecture
To preserve the strict 6-binary constraint (`kira-init`, `kira-core`, `kira-wm`, `kira-ai`, `kira-net`, `kira-pkg`) without adding a 7th daemon or any Linux kernel module:
- **`kira-init` (~4 KiB `.text` delta):** Creates the root XPC/Mach bootstrap Unix `SEQPACKET` listener (`@kira-mach-bootstrap` / abstract or `/run/kira/mach.sock` with `0600` + `SO_PEERCRED`), enforces privilege-boundary bootstrap pinning (preventing CVE-2018-4237), and hands an authenticated `pidfd` + bootstrap FD to `kira-core`.
- **`kira-core` (~24 KiB `.text` delta):** Hosts the clean-room **Kira-DarlingMach Broker (`kmach_broker`)** integrated directly into `kira-core`'s existing `epoll`/`io_uring` event loop—no separate daemon, no duct-taped XNU C files, and strictly `libc.so.6` only.
- **Guest Mach-O Shim (`libkira_mach_shim` / in-process trampoline):** Uses Linux `PR_SET_SYSCALL_USER_DISPATCH` (`PR_SYS_DISPATCH_INCLUSIVE_ON` over the mapped Mach-O `__TEXT` segments) to catch raw Darwin negative Mach traps (`mach_msg2_trap`, `mach_reply_port`, `task_self_trap`) via `SIGSYS`, while normal `libSystem` wrappers call the fast-path `kmach_send_recv()` ring directly without triggering `SIGSYS`.

### 3.2 Zero Static `.bss` (`0 B`) & Bounded `mmap` Slab Architecture
Every data structure adheres strictly to KiraOS's **`0 B` static `.bss`** rule:
- `kmach_broker_t` is allocated once at `kira-core` startup via a single `mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)` arena (default `512 KiB`, hard-capped at `4 MiB` total across all active Mach tasks).
- **Per-Task Port Namespace (`kmach_ipc_space_t`):** Fixed-stride flat open-addressed slab of `kmach_entry_t` (`24 B` each, matching XNU's `0x18` entry stride conceptually, storing `{ uint32_t obj_idx; uint32_t gen_and_bits; uint64_t guard; uint64_t urefs_and_flags; }`), initial capacity `256` entries (`6 KiB` per task), growing up to `4,096` entries (`96 KiB` max per task) via bounded slab expansion.
- **Zero-Copy OOL & Single-Copy Inline Transport:**
  - **Inline messages (`<= 4 KiB`):** Passed over a per-task `memfd_create("kmach_ring", MFD_CLOEXEC | MFD_ALLOW_SEALING)` SPSC/MPSC shared ring buffer (similar to Binder's single-copy `mmap` buffer, bounded at `64 KiB` per task) with `eventfd` wakeup—**1 memory copy** (sender → receiver ring via `kira-core` validation, or sealed `memfd` handoff).
  - **Out-of-Line (OOL) payloads (`> 4 KiB`):** Transferred as read-only sealed `memfd` FDs (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) over `SCM_RIGHTS`—true **zero-copy** COW semantics without `process_vm_readv` TOCTOU races.

### 3.3 Clean-Room `mach_msg2` Hardening & Bootstrap State Machine
```c
/* Pure-C11 clean-room Mach2 header & policy flags (0 B static .bss) */
typedef struct kmach_msg2_req {
    uint64_t option64;      /* KMACH64_SEND_MQ_CALL | KMACH64_SEND_KOBJECT_CALL | KMACH64_MSG_STRICT_REPLY */
    uint32_t msgh_bits;     /* remote/local/voucher dispositions */
    uint32_t msgh_size;     /* validated <= KMACH_MAX_INLINE (4096 B) */
    uint32_t remote_port;   /* caller-local mach_port_name_t */
    uint32_t local_port;    /* reply port name (must be SEND_ONCE under strict reply) */
    uint32_t voucher_port;  /* optional bounded voucher token */
    uint32_t msgh_id;       /* MIG/XPC routine ID */
    uint32_t aux_size;      /* MUST be 0 if KMACH64_SEND_KOBJECT_CALL is set */
    uint32_t desc_count;    /* bounded <= 16; OOL_PORT_ARRAY rejected in hardened mode */
} kmach_msg2_req_t;
```
- **Enforced Apple-Grade Guard Rules (`EXC_GUARD` equivalent -> `SIGKILL` + audit log):**
  1. **Domain Separation:** Reject `KMACH64_SEND_KOBJECT_CALL` targeting a user queue port, or `aux_size != 0` on a kobject call.
  2. **Strict Reply-Port Semantics:** Require `MAKE_SEND_ONCE` / `MOVE_SEND_ONCE` on reply ports for `launchd`/bootstrap and kobject calls; bind reply port to caller `pidfd` + generation guard.
  3. **No Raw Task-Port Export (`ILLEGAL_MOVE`):** Deny moving `task_self` or `thread_self` send rights across UID/sandbox boundaries.
  4. **Protected Exceptions:** Deliver exception notifications with an opaque `kmach_identity_token_t` (never raw task/thread control ports).
  5. **No `OOL_PORT_ARRAY`:** Reject `MACH_MSG_OOL_PORTS_DESCRIPTOR` by default for hardened tasks (forcing XPC/single-port descriptors), eliminating port-array spray surfaces.
  6. **Immutable Bootstrap Pinning:** `bootstrap_check_in` validates service-name ownership against `kira-init` manifest + `SO_PEERCRED` (`uid`/`pid`/`pidfd`); `task_set_special_port(TASK_BOOTSTRAP_PORT)` is denied across privilege escalation or sandboxed child `execve()`.

### 3.4 Exact `.text`, RAM & Dual-Core Latency Budget

| Metric | Budget / Target | KiraOS v0.1.0-alpha Constraint |
| :--- | :--- | :--- |
| **New `.text` Footprint** | `~28 KiB` (`24 KiB` in `kira-core` + `4 KiB` in `kira-init`) | `1.624 MiB -> 1.651 MiB` (`2.349 MiB` headroom under `4.000 MiB` cap) |
| **New Static `.bss`** | **`0 B`** (100% `mmap` arena) | Strict `0 B` policy |
| **RAM Footprint (Idle / 8 Mach Tasks)** | `512 KiB` base arena + `~80 KiB/task` (`~1.15 MiB` total for 8 tasks) | Fits comfortably in `2–4 GiB` target RAM |
| **Fast-Path `mach_msg2` RTT (libSystem shim → `memfd` ring → `kira-core`)** | **`~4–7 µs`** on dual-core x86_64/ARM64 | Well within `16.6 ms` (`60 Hz` `kira-wm`) frame budget |
| **Slow-Path Raw Trap RTT (SUD `SIGSYS` → trampoline → `kira-core`)** | **`~9–14 µs`** (`~2–3 µs` signal frame + broker hop) | Rare path (raw Mach traps); hot paths bypass SUD via `libSystem` |
| **Zero-Copy OOL Transfer (`1 MiB` buffer via sealed `memfd`)** | **`~12–18 µs`** (FD pass + `mmap`, 0 payload copies) | Avoids dual-core memory-bandwidth stall |

### 3.5 Security Failure Modes & Mitigations
1. **SUD Bypass (Guest Jumps to Native `libc` or Flips `*selector`):** *Mitigation:* Never treat SUD as a security boundary ([Linux Kernel Docs](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html)). Wrap every guest Mach-O process in a strict **seccomp-BPF** allowlist + **Landlock** filesystem policy so even if a guest flips `*selector = ALLOW`, it can only issue permitted Linux syscalls (`read`/`write`/`mmap`/`futex`/`epoll`/`memfd_create`) and cannot escape its sandbox.
2. **Broker DoS / Dead-Name Port Exhaustion:** *Mitigation:* Hard cap of `4,096` port rights and `256` queued messages per task; `ENOSPC` / `MACH_SEND_NO_BUFFER` returned cleanly without growing the `4 MiB` global arena.
3. **Bootstrap Spoofing / IPC MitM (CVE-2018-4237):** *Mitigation:* `kira-init` owns the root bootstrap registry; `bootstrap_check_in` is restricted to declared manifest services; `TASK_BOOTSTRAP_PORT` cannot be inherited across UID/capability elevation.
4. **Shared-Ring TOCTOU:** *Mitigation:* `kira-core` copies the `48 B` `kmach_msg2_req_t` header into private stack/arena memory *once* before validating `msgh_size`, `option64`, and port rights (preventing double-fetch races), and OOL payloads require `F_SEAL_WRITE` on the `memfd` before delivery.
5. **Dual-Core Head-of-Line Blocking:** *Mitigation:* Strictly non-blocking `O(1)` port lookups and bounded `16`-message batch drains per `epoll` tick in `kira-core`, preventing a chatty Mach client from starving `kira-wm` or `kira-ai`.

---

## 4. Adversarial Self-Q&As

### Q1: Why not just embed Darling's existing `darlingserver` or write a small Linux kernel module like Android Binder?
**A:** Embedding `darlingserver` imports tens of thousands of lines of duct-taped APSL XNU kernel C code ([Darling Docs](https://docs.darlinghq.org/internals/darlingserver/index.html)), blowing past KiraOS's `4.000 MiB` 6-binary budget, introducing C++/APSL/GCC-15 warning debt, and violating the clean-room pure-C11 architecture. Writing an out-of-tree Linux kernel module reintroduces the exact kernel-panic and kernel-version breakage that forced Darling to abandon `darling-newlkm` in 2022–2023 ([Darling Progress Report Q2 2023](https://blog.darlinghq.org/2023/08/21/progress-report-q2-2023/)). A `~28 KiB` clean-room `kmach_broker` inside `kira-core` using sealed `memfd` rings + SUD achieves near-Binder single-copy performance with zero ring-0 attack surface.

### Q2: Syscall User Dispatch (`SIGSYS`) adds microseconds of signal overhead—won't that cripple GUI/XPC latency on a dual-core 2 GiB laptop?
**A:** Only if every IPC call hits `SIGSYS`. On macOS, virtually all apps and frameworks call `mach_msg2` / XPC through `libSystem` (`libsystem_kernel.dylib` / `libxpc.dylib`), not inline `syscall` instructions. In `Kira-DarlingMach`, KiraOS's clean-room `libSystem` shim writes directly to the `memfd` ring and signals `kira-core` without ever triggering SUD (`~4–7 µs` RTT). SUD (`PR_SYS_DISPATCH_INCLUSIVE_ON`) is strictly a compatibility safety net for statically linked or hand-assembled Mach traps, matching how Wine uses SUD on Linux ([Linux Kernel Docs — Syscall User Dispatch](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html)).

### Q3: If `kira-core` is a single userspace broker handling Mach IPC for all macOS/iOS tasks, isn't a bug in `kmach_broker` an instant cross-app sandbox escape?
**A:** Yes—a memory-safety bug in `kmach_broker` is a high-severity trust-boundary risk, which is why the design intentionally strips out the most exploit-prone Mach features: no `OOL_PORT_ARRAY`, no raw `task_for_pid` across sandboxes, no `process_vm_readv` pointer chasing, single-fetch header validation, `F_SEAL_WRITE`-verified `memfd` OOL transfers, and compilation under KiraOS's mandatory `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie` + `scripts/kira-security-gate.sh` (`206/206`). Even compared to ring-0 Binder (where a `binder_node` UAF gives full kernel root), a userspace `kira-core` broker with Landlock/seccomp isolation reduces blast radius from kernel compromise to userspace IPC broker.

---

## 5. Calibrated Peer-Reward Score & Verdict

| Rubric Criterion | Weight | Score | Rationale |
| :--- | :---: | :---: | :--- |
| **Architectural Fit (6-Binary, `0 B` `.bss`, No LKM)** | 20 | **16.0** | Cleanly embeds into `kira-core` + `kira-init` with `0 B` static `.bss` and zero kernel modules; minor deduction because end-to-end `.app`/`.ipa` execution also depends on Mach-O/`dyld` + Metal->Vulkan layers. |
| **Dual-Core Footprint & Latency Realism** | 20 | **15.0** | `~28 KiB` `.text` and `~1.15 MiB` RAM for 8 tasks fit `2–4 GiB` hardware easily; `memfd` ring avoids SUD on hot paths. Deducted for single-broker dual-core contention risk under heavy XPC bursts and lack of kernel-enforced priority inheritance. |
| **Security & `mach_msg2` Hardening Rigor** | 25 | **21.0** | Incorporates Apple's 2025–2026 `EXC_GUARD` restrictions (`REQUIRE_REPLY_PORT_SEMANTICS`, `ILLEGAL_MOVE`, `OOL_PORT_ARRAY` ban), CVE-2018-4237 bootstrap pinning, single-fetch validation, and seccomp-BPF/Landlock defense-in-depth beyond SUD. |
| **Clean-Room C11 Feasibility & Scope** | 20 | **15.0** | Realistic ~2,000 LoC pure-C11 MVP without APSL XNU duct-taping; deducted for complex Mach edge cases (vouchers, port-set edge semantics, MIG reply lifecycles) requiring staged conformance tests. |
| **Strategic Value for KiraOS Cross-OS Roadmap** | 15 | **12.0** | Essential IPC backbone for first-class macOS/iOS app compatibility without LKM fragility; best sequenced immediately after `Kira-CapGate` capability integration. |
| **TOTAL** | **100** | **79.0** | **Verdict: `BUILD_NEXT`** |

### Final Verdict: **`BUILD_NEXT` (79.0 / 100)**
`N163 Kira-DarlingMach` delivers a hardened, zero-LKM, `0 B` `.bss`, `~28 KiB` `.text` pure-C11 Mach/XPC IPC backbone grounded in DarlingHQ's userspace transition, Linux SUD + seccomp-BPF, and Apple's `mach_msg2` / `EXC_GUARD` restrictions. It should be scheduled in the immediate next engineering wave (`BUILD_NEXT`) paired with `Kira-CapGate` and the Mach-O/`dyld` loader rather than ahead of core capability gating.

# Study 104 — N164 `Kira-MetalRayRT` (Cross-OS Metal 3.2/4 Ray Tracing, MetalFX & Vulkan Fallback Research)

- **Researcher:** Cross-OS Researcher N164 (`Kira-MetalRayRT`)
- **Target System:** KiraOS v0.1.0-alpha (`1,703,048 B` / `4.000 MiB` 6-binary pure-C11 footprint; `0 B` new static `.bss`; dual-core x86_64/ARM64 laptops with `2–4 GiB` RAM)
- **Date:** 2026-12-12 (Wave 41 Live-Internet Research)
- **Verdict:** **`DEFER` — Calibrated Peer-Reward Score: `68 / 100`**

---

## 1. Live-Internet Technical Findings (2025–2026)

### 1.1 Apple Metal 3.2 / Metal 4 (`MTLAccelerationStructure` & `MetalFX`)
- **Metal 4 Architecture (WWDC 2025, macOS 26 / iOS 26+):** Apple overhauled Metal's execution and compilation stack for Apple Silicon (M1+ / A14+), decoupling command buffers from queues (`MTL4CommandQueue` -> `MTL4CommandBuffer`) for parallel CPU encoding and consolidating compute, blit, and acceleration-structure work into unified encoders (`MTL4ComputeCommandEncoder`, `MTL4RenderCommandEncoder` with color-attachment mapping) — [Apple Metal Overview](https://developer.apple.com/metal/), [DEV Community WWDC 2025 Metal 4 Breakdown](https://dev.to/arshtechpro/wwdc-2025-discover-metal-4-23f2).
- **Modular Ahead-of-Time Compilation (`MTL4Compiler`):** Metal 4 introduces `MTL4Compiler`, `MTL4Archive`, and `MTL4BinaryFunction` with flexible render pipeline states and pipeline harvesting so apps avoid runtime shader compilation stalls — [Apple Developer: MTL4Compiler](https://developer.apple.com/documentation/metal/mtl4compiler), [Apple Developer: Using the Metal 4 Compilation API](https://developer.apple.com/documentation/metal/using-the-metal-4-compilation-api).
- **Ray Tracing (`MTLAccelerationStructure`):** Metal exposes a two-level BVH hierarchy via `MTLAccelerationStructureTriangleGeometryDescriptor`, `MTLAccelerationStructureBoundingBoxGeometryDescriptor`, `MTLPrimitiveAccelerationStructureDescriptor` (BLAS), and `MTLInstanceAccelerationStructureDescriptor` (TLAS), addressed in shaders via `gpuResourceID` (`MTLResourceID`). Metal 4 adds `MTL4AccelerationStructureDescriptor`, finer performance-vs-quality build trade-offs, and **intersection function buffers** specifically aimed at easing DirectX (DXR) porting and shader-table management — [Apple Developer: MTLAccelerationStructure](https://developer.apple.com/documentation/metal/mtlaccelerationstructure), [daily.dev WWDC25 Metal 4 Summary](https://daily.dev/posts/wwdc25-advancements-in-metal-4-for-machine-learning-and-gaming-graphics-xnlk5fvf4).
- **MetalFX Spatial, Temporal, Denoising & Frame Interpolation:** Beyond Metal 3's `MTLFXSpatialScaler` and `MTLFXTemporalScaler`, Metal 4 adds `MTL4FXTemporalDenoisedScaler` (fusing ML-based upscaling and ray-tracing denoising into a single pass without manual tuning) and `MTL4FXFrameInterpolator` (optical-flow/ML frame generation) — [Apple Developer: MTL4FXTemporalDenoisedScaler](https://developer.apple.com/documentation/metalfx/mtl4fxtemporaldenoisedscaler), [WWDC25: Render Complex Scenes with MetalFX](https://www.youtube.com/watch?v=th6zOtnJuRQ).

### 1.2 Metal-to-Vulkan, DXMT, Mullion & MoltenVK Ecosystem (2025–2026)
- **Direct Metal AIR -> Vulkan SPIR-V (`steelbrain/metal2vulkan`, Dec 2026):** Active open-source translator (`11,789` commits, Rust, `GPL-2.0-or-later OR LGPL-3.0-or-later`) that parses Metal AIR (`metallib` / LLVM bitcode) directly into Vulkan SPIR-V + pipeline layouts and implements a Metal Device API on Vulkan 1.3+. Key architectural lessons directly applicable to KiraOS clean-room design:
  1. **Identity Pointer/Handle Floor:** Requires Vulkan `bufferDeviceAddress` and `shaderInt64`; profiles lacking them are deterministically refused.
  2. **Typed Refusals & Precision Notes:** Never silently emits wrong math; unsupported Metal features fail with typed `FALLBACK` diagnostics naming the missing Vulkan feature, while minor numeric/sampler divergences are logged via stable `PrecisionNote` codes.
  3. **Bounded Compilation:** Every shader compile executes under explicit deadline, cancellation, work, and memory caps, followed by `spirv-val` verification — [GitHub: steelbrain/metal2vulkan](https://github.com/steelbrain/metal2vulkan).
- **Reverse-Direction & Direct3D-on-Metal Layers (`DXMT`, `Mullion`, `d3dmetal-native`, `MoltenVK`):**
  - **DXMT** (`LGPL-2.1`) implements D3D10/D3D11 on Metal for macOS/Wine and has begun staging a `d3d12` target — [GitHub: 3Shain/dxmt](https://github.com/3Shain/dxmt).
  - **Mullion** (Oct 2026 pre-release, built on DXMT) implements direct D3D10/11/12-to-Metal with a DXIL SM 6.6 front end and DXR Tier 1.1 (`acceleration structures`, inline ray queries, DXR pipelines) targeting M3+/macOS 15+ without routing through Vulkan — [Reddit r/macgaming: Mullion Pre-Release](https://www.reddit.com/r/macgaming/comments/1wyjfu7/mullion_opensource_direct3d_10_11_and_12_on_metal/).
  - **d3dmetal-native** hosts Apple's closed `D3DMetal.framework` natively on macOS by implementing its `GFXT` host interface — [GitHub: utmapp/d3dmetal-native](https://github.com/utmapp/d3dmetal-native).
  - **MoltenVK** (using SPIRV-Cross) and Mesa's **KosmicKrisp** translate Vulkan *onto* Metal (opposite of KiraOS's macOS/iOS-on-Linux Metal->Vulkan direction) — [GitHub: KhronosGroup/MoltenVK #203](https://github.com/KhronosGroup/MoltenVK/issues/203), [Phoronix: Mesa Turnip & KosmicKrisp](https://www.phoronix.com/news/Mesa-TURNIP-VK_KHR_ray_query).

### 1.3 Vulkan 1.3/1.4, `VK_KHR_ray_query`, Mesa 25–26.3 & AMD FSR Fallback on iGPUs
- **Mesa Vulkan 1.4 & Driver Maturity (2025–2026):** Mesa 25.0/25.1 through **Mesa 26.3.1** (Nov 2026) ships Vulkan 1.4 across `RADV` (AMD GCN–RDNA4 with ACO compiler), `ANV` (Intel, adopting the new **Jay** shader compiler by default in Mesa 26.3), `NVK` (NVIDIA), `Turnip` (Qualcomm Adreno 740+ with `VK_KHR_ray_query`), `Asahi`/`Honeykrisp`, and `Lavapipe` (CPU software Vulkan) — [9to5Linux: Mesa 25.0 Vulkan 1.4](https://9to5linux.com/mesa-25-0-linux-graphics-stack-brings-vulkan-1-4-support-on-radv-anv-and-nvk), [9to5Linux: Mesa 26.3.1](https://9to5linux.com/mesa-26-3-1-linux-graphics-stack-brings-fixes-for-radv-anv-and-nouveau), [Mesa RADV Documentation](https://docs.mesa3d.org/drivers/radv.html).
- **`VK_KHR_ray_query` Hardware Reality on Dual-Core iGPUs:** Both Mesa `RADV` and `ANV` expose `VK_KHR_ray_query` on RT-capable GPUs (AMD RDNA2+ and Intel Arc/Xe-HPG/Lunar Lake) — [Phoronix: RADV KHR_ray_query](https://www.phoronix.com/news/RADV-Lands-KHR_ray_query). However, KiraOS's primary target class (**dual-core x86_64/ARM64 laptops with 2–4 GiB RAM**, typically Intel HD/UHD Gen9–12, AMD Vega/GCN APUs, or Mali/Adreno mid-range SoCs) generally **lacks hardware BVH ray-box/ray-triangle units** and cannot sustain interactive BVH traversal without severe frame-time collapse or OOM under unified 2–4 GiB RAM.
- **Zero-ML Compute Upscaling Fallback (AMD FSR 2.3.3 / FSR 1 / CAS):** While AMD's newer **FSR 4.1** requires ML-capable RDNA4/Ryzen AI hardware ([AMD FSR Technologies](https://www.amd.com/en/products/graphics/technologies/fidelityfx/super-resolution.html)), **AMD FidelityFX Super Resolution 2.3.3** (MIT-licensed, Vulkan compute shaders: luminance pyramid, reconstruct & dilate, depth clip, locks, reproject & accumulate, RCAS) and **FSR 1 / CAS** require **no ML hardware** and run across Intel, AMD, NVIDIA, and ARM Vulkan GPUs — [GPUOpen: FSR 2](https://gpuopen.com/fidelityfx-superresolution-2/), [GPUOpen Manuals: FSR 2.3.3](https://gpuopen.com/manuals/fidelityfx_sdk/techniques/super-resolution-temporal/).

---

## 2. Cross-OS Comparison: Metal 3.2/4 vs. Vulkan 1.3/1.4 vs. DX12/DXMT

| Dimension | Apple Metal 3.2 / Metal 4 (macOS 26 / iOS 26) | Vulkan 1.3 / 1.4 (Linux Mesa RADV / ANV / Lavapipe) | Direct3D 12 / DXMT + Mullion (Windows / Wine-macOS) |
| :--- | :--- | :--- | :--- |
| **Command Encoding** | `MTL4CommandBuffer` decoupled from `MTL4CommandQueue`; unified `MTL4ComputeCommandEncoder` (compute + blit + AS) | `VkCommandBuffer` from per-thread `VkCommandPool`; explicit barriers (`VK_KHR_synchronization2` in core 1.3) | `ID3D12GraphicsCommandList` (multi-threaded); DXMT/Mullion lowers to Metal encoders |
| **Shader IR & Compilation** | Metal AIR (LLVM bitcode) in `.metallib`; `MTL4Compiler` + `MTL4Archive` harvesting | SPIR-V (`spirv_to_nir` -> ACO / Intel Jay); `VkPipelineCache` + `VK_EXT_graphics_pipeline_library` | DXIL (SM 6.0–6.6); Mullion compiles DXIL directly to Metal AIR |
| **Ray Tracing Model** | `MTLAccelerationStructure` (BLAS/TLAS), `gpuResourceID`, inline `intersector` + Metal 4 intersection function buffers | `VK_KHR_acceleration_structure` + `VK_KHR_ray_query` (inline) + `VK_KHR_ray_tracing_pipeline` (SBT) | DXR Tier 1.0/1.1 (`TraceRay`, inline `RayQuery`, SBT); Mullion maps Tier 1.1 to Metal 3+ |
| **Upscaling & Denoising** | `MTLFXSpatialScaler`, `MTLFXTemporalScaler`, `MTL4FXTemporalDenoisedScaler` (ML), `MTL4FXFrameInterpolator` | Vendor-agnostic compute: FSR 2.3.3 (temporal, zero-ML), FSR 1/CAS (spatial), FSR 4.1 (ML on RDNA4) | DirectSR / DLSS / XeSS / FSR 2–4; D3DMetal bridges to MetalFX on Apple Silicon |
| **Dual-Core 2–4 GiB iGPU Viability** | N/A (requires Apple Silicon M1+/A14+ unified memory) | **High for compute upscaling (FSR 1/2)**; **Low for HW RT** (most dual-core iGPUs lack RT units) | **Low on KiraOS** (DX12->Vulkan already served by vkd3d-proton; DXMT is macOS-hosted) |
| **Licensing & Clean-Room Status** | Proprietary Apple SDK | Open Khronos spec (Apache-2.0 headers); Mesa MIT | DXMT LGPL-2.1; `metal2vulkan` GPL-2.0/LGPL-3.0 -> **must write clean-room C11 for KiraOS** |

---

## 3. Pure-C11 Clean-Room Design: `N164 Kira-MetalRayRT`

### 3.1 Architectural Placement & Strict Footprint Budget
`N164 Kira-MetalRayRT` is designed as a **self-contained pure-C11 module** (`src/wm/kira_metalrayrt.h` + `src/wm/kira_metalrayrt.c`) linked into `kira-wm` (preserving KiraOS's strict 6-binary architecture: `kira-init`, `kira-core`, `kira-wm`, `kira-ai`, `kira-net`, `kira-pkg`). It requires **zero external runtime libraries** beyond `libc.so.6`, `libm.so.6`, and dynamic `dlopen("libvulkan.so.1")` (gracefully absent on non-Vulkan systems).

| Resource Metric | Budget Cap | Enforcement Mechanism |
| :--- | :--- | :--- |
| **Static `.bss` / `.data`** | **`0 B` static `.bss`** (`<= 512 B` `.rodata` tables) | All state lives inside caller-owned `kira_mrt_ctx_t` allocated via `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` |
| **Binary `.text` delta (`kira-wm`)** | **`<= 36 KiB`** (`~32 KiB` estimated) | Keeps 6-binary total at `~1.655 MiB` / `4.000 MiB` (`> 2.34 MiB` headroom) |
| **Host RAM Arena (`mmap` slab)** | **`<= 16 MiB` hard cap** (default `4 MiB` on `<= 2 GiB` RAM hosts) | Fixed-size arena for SPIR-V validation AST, BVH descriptor staging, and command-list scratch |
| **GPU / Shared iGPU VRAM Cap** | **`<= 24 MiB` at `1920x1080`** (upscaler history + motion + reactive) | Auto-drops from Temporal (`24 MiB`) to Spatial EASU+RCAS (`<= 8 MiB`) when `/proc/meminfo` `MemAvailable < 512 MiB` |
| **Compiler & Security Flags** | `-std=c11 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE` | `0` GCC 15 warnings, `secgate` clean, zero `malloc`/`system`/`popen` |

### 3.2 Core Clean-Room Subsystems & C11 Data Structures

```c
typedef enum {
    KIRA_MRT_TIER_0_CPU_FALLBACK   = 0, /* No Vulkan or Lavapipe: CPU Lanczos/bilinear */
    KIRA_MRT_TIER_1_IGPU_COMPUTE   = 1, /* Vulkan 1.2/1.3 compute: Spatial/Temporal upscaling, typed RT refusal */
    KIRA_MRT_TIER_2_VK_RAY_QUERY   = 2  /* Vulkan 1.3/1.4 + bufferDeviceAddress + shaderInt64 + VK_KHR_ray_query */
} kira_mrt_tier_t;

typedef enum {
    KIRA_MRT_OK                    = 0,
    KIRA_MRT_ERR_NO_HW_RT          = -1, /* Typed refusal: VK_KHR_ray_query / AS unavailable */
    KIRA_MRT_ERR_NO_BDA_INT64      = -2, /* Typed refusal: missing bufferDeviceAddress or shaderInt64 */
    KIRA_MRT_ERR_SHADER_INVALID    = -3, /* Fail-closed SPIR-V / AIR validation failure */
    KIRA_MRT_ERR_BUDGET_EXCEEDED   = -4  /* Arena, instruction count, or compile-time budget exceeded */
} kira_mrt_status_t;

typedef struct {
    uint8_t        *arena_base;       /* mmap-backed slab, 0 B static .bss */
    size_t          arena_cap;        /* <= 16 MiB */
    size_t          arena_used;
    kira_mrt_tier_t active_tier;
    uint32_t        precision_flags;  /* Bitmask of recorded Metal->Vulkan precision deltas */
    uint32_t        max_bvh_prims;    /* Clamped to 262,144 on 2-4 GiB unified RAM */
} kira_mrt_ctx_t;
```

1. **Three-Tier Graceful iGPU Fallback (`kira_mrt_probe_device`):**
   - **Tier 2 (`VK_KHR_ray_query` + `VK_KHR_acceleration_structure`):** Maps `MTLPrimitiveAccelerationStructureDescriptor` -> `VkAccelerationStructureGeometryKHR` (BLAS) and `MTLInstanceAccelerationStructureDescriptor` -> `VkAccelerationStructureInstanceKHR` (TLAS), with `gpuResourceID` backed by 64-bit `vkGetAccelerationStructureDeviceAddressKHR`. Enforces `VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR` vs. `PREFER_FAST_BUILD_BIT_KHR` mapping from Metal 4 build options.
   - **Tier 1 (Dual-Core Intel/AMD iGPU Compute Fallback):** When `VK_KHR_ray_query` or `bufferDeviceAddress` is absent, `kira_mrt_build_as()` returns `KIRA_MRT_ERR_NO_HW_RT` (typed refusal—never crashes or emits corrupted shaders) so guest macOS/iOS apps fall back to their raster/SSR path. Simultaneously, `MTLFXSpatialScaler` maps to a built-in pure-compute **EASU + RCAS** spatial shader, and `MTLFXTemporalScaler` / `MTL4FXTemporalDenoisedScaler` degrade cleanly to a **zero-ML temporal reprojection + luminance-guided bilateral denoise + RCAS** compute pass (dropping ML frame interpolation with a `KIRA_MRT_PREC_NO_ML_DENOISE` precision flag).
   - **Tier 0 (Software / Minimal Compositor):** Falls back to `kira-wm`'s existing bounded CPU scaler with zero Vulkan dependency.

2. **Fail-Closed Shader Validation & GPU Security Gate (`kira_mrt_validate_spirv`):**
   - Before any translated SPIR-V binary reaches `vkCreateShaderModule` (a historically high-value kernel/driver attack surface in Mesa/DRM), `kira_mrt_validate_spirv()` executes a linear-time, allocation-free pass inside `arena_base`:
     - Verifies magic (`0x07230203`), version `<= 1.6`, word-aligned length (`<= 512 KiB`), and `id_bound <= 65536`.
     - Rejects banned capabilities (`Kernel`, `Linkage`, `PhysicalStorageBufferAddresses` unless Tier 2 `bufferDeviceAddress` is explicitly enabled and bounds-checked).
     - Enforces a **hard control-flow & loop-nesting cap** (`max_cfg_depth = 16`, `max_instructions = 32768`) and rejects untrusted `OpSpecConstant` overrides or out-of-bounds descriptor set indices (`set >= 4`, `binding >= 32`) to prevent GPU TDR hangs, infinite shader loops, and driver memory corruption.
     - Enforces a **compile-time deadline** (`<= 25 ms` per shader via `CLOCK_MONOTONIC`) modeled after `metal2vulkan`'s bounded-work guarantee.

---

## 4. Three Adversarial Self-Q&As

### Q1: Why design a Metal 4 Ray-Tracing & MetalFX module when KiraOS's primary target hardware is dual-core x86_64/ARM64 laptops with 2–4 GiB RAM that almost never have RT cores or NPUs?
**A1:** That hardware mismatch is precisely why `N164` must **not** be rated `BUILD_NOW`. On a dual-core 2–4 GiB laptop with Intel UHD or AMD Vega iGPU, `VK_KHR_ray_query` is either unsupported or unplayable, and ML-based `MTL4FXTemporalDenoisedScaler` / `MTL4FXFrameInterpolator` cannot run within a `24 MiB` VRAM budget. The only immediately useful part on target hardware is the **Tier 1 compute upscaler (`MTLFXSpatialScaler` -> EASU+RCAS)** and the **typed-refusal ABI stub** that prevents macOS/iOS apps from crashing when probing `device.supportsRaytracing` or `MTLFX`. Building the full BVH/RT path today would add ~32 KiB of largely dormant code ahead of prerequisite Metal 2/3 rasterization.

### Q2: `steelbrain/metal2vulkan` took 11,789 commits in Rust to translate Metal AIR bitcode to SPIR-V. Isn't claiming a ~32 KiB pure-C11 module unrealistic?
**A2:** Yes—if `N164` claimed to be a full Metal AIR bitcode compiler, ~32 KiB would be completely fabricated. `N164 Kira-MetalRayRT` explicitly **does not** reimplement LLVM bitcode parsing or general AIR->SPIR-V translation; it is strictly the **runtime ray-tracing descriptor bridge (`MTLAccelerationStructure` -> `VkAccelerationStructureKHR`), MetalFX compute upscaler fallback, and fail-closed SPIR-V validation gate** that sits *downstream* of an AIR/MSL shader front end. Because KiraOS does not yet have a shipped core Metal-to-Vulkan rasterizer or AIR front end, `N164` is dependency-blocked, which directly penalizes its Feasibility & Dependency Readiness score (`11/20`) and drives the `DEFER` verdict.

### Q3: Could untrusted macOS/iOS `.metallib` shaders exploit Mesa `ANV`/`RADV` driver bugs or trigger GPU Denial-of-Service (TDR resets) that take down `kira-wm`?
**A3:** Yes—Linux DRM/Mesa shader compilers (`spirv_to_nir`, ACO, Intel Jay) have a non-trivial history of out-of-bounds reads and infinite loops on malformed SPIR-V, and a single runaway ray-query shader on an iGPU can freeze the shared display compositor (`kira-wm`) for seconds until the kernel GPU reset fires. `N164` mitigates this by (1) running `kira_mrt_validate_spirv()` fail-closed in a bounded `mmap` arena before `vkCreateShaderModule`, (2) clamping BVH primitive counts (`<= 262,144`) and ray-query loop iterations, and (3) isolating guest Vulkan contexts via `VK_EXT_robustness2` + `VK_EXT_device_fault` / DRM reset recovery so a misbehaving guest app is terminated without crashing `kira-wm`.

---

## 5. Calibrated Peer-Reward Score & Verdict

| Rubric Criterion | Weight | Score | Calibration Rationale |
| :--- | :---: | :---: | :--- |
| **1. Architectural Fit & Footprint** (`0 B` `.bss`, `<= 36 KiB` `.text`, 6-binary C11 purity) | 20 | **17** | Strictly obeys `0 B` static `.bss`, `mmap` arena, `libc+libm` + optional `dlopen(libvulkan)`. Minor deduction for dual-path complexity inside `kira-wm`. |
| **2. Target-Hardware Relevance** (Dual-core x86_64/ARM64, 2–4 GiB RAM iGPUs) | 20 | **9** | Heavy penalty: target iGPUs lack HW RT and ML tensor cores. Only Tier 1 `MTLFX` spatial/temporal compute fallback delivers day-1 value on 2–4 GiB laptops. |
| **3. Security & Fail-Closed Design** (SPIR-V validator, TDR/OOM guardrails, typed refusals) | 20 | **17** | Strong linear-time SPIR-V gate, `25 ms` compile cap, `24 MiB` VRAM cap, and typed `KIRA_MRT_ERR_*` refusals prevent silent corruption and compositor hangs. |
| **4. Cross-OS Compatibility Impact** (macOS/iOS Metal 3.2/4 app enablement) | 20 | **14** | High strategic value for Metal 3.2/4 apps once rasterization exists, especially graceful `supportsRaytracing=false` + `MTLFX` compute scaling. |
| **5. Implementation Feasibility & Dependency Readiness** | 20 | **11** | Blocked on core Metal->Vulkan rasterizer & AIR->SPIR-V front end; Metal 4 ML denoising (`MTL4FXTemporalDenoisedScaler`) cannot be faithfully replicated without ML weights/NPU. |
| **TOTAL** | **100** | **68** | **Verdict: `DEFER`** |

### Final Recommendation
- **Verdict:** **`DEFER` (`68 / 100`)**.
- **Actionable Next Step:** Do **not** build full `MTLAccelerationStructure` -> `VK_KHR_ray_query` or Metal 4 `MTL4FX` denoising in v0.1.0-alpha. Revisit `N164` only after KiraOS lands its core Metal-to-Vulkan rasterization and AIR->SPIR-V translation pipeline; in the interim, consider peeling off only the lightweight `~8 KiB` Tier 1 spatial upscaler (EASU/RCAS) + `supportsRaytracing` capability-probe stub if macOS/iOS app testing hits `MTLFX` symbol resolution blockers.

# Study 104 — N165 (`Kira-APFSClone`): Clean-Room APFS `clonefile(2)` CoW, Sealed System Volume & Linux Immutable-Root Equivalence

- **Researcher:** Cross-OS Researcher N165 (`Kira-APFSClone`)
- **Wave / Study:** KiraOS v0.1.0-alpha — Wave 41 Live-Internet Research (Study 104)
- **Date:** 2026-12-12
- **Architectural Baseline:** 6-Binary Pure-C11 (`kira-init`, `kira-core`, `kira-wm`, `kira-ai`, `kira-net`, `kira-pkg`), `1,703,048 B` (`1.624 MiB` / `4.000 MiB` cap), `0 B` static `.bss` policy, `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie`, `0` GCC 15 warnings, `2–4 GiB` RAM dual-core x86_64/ARM64 targets.

---

## 1. Live-Internet Technical Findings (2025–2026)

### 1.1 macOS APFS `clonefile(2)` Copy-on-Write Semantics & Hardening Flags
- **API Surface & Atomicity:** macOS provides `clonefile(src, dst, flags)`, `clonefileat(src_dirfd, src, dst_dirfd, dst, flags)`, and `fclonefileat(srcfd, dst_dirfd, dst, flags)` in `<sys/clonefile.h>` to create Copy-on-Write (CoW) clones sharing underlying APFS physical extents ([Darwin `clonefile(2)` Man Page](https://keith.github.io/xcode-man-pages/clonefile.2.html)). The syscall is specified as **atomic**: either all new objects are created or none are created, and `EEXIST` is returned if `dst` already exists ([Darwin `clonefile(2)` Man Page](https://keith.github.io/xcode-man-pages/clonefile.2.html)).
- **Privilege & Metadata Rules:**
  - `setuid` and `setgid` bits are unconditionally stripped on cloned regular files to prevent privilege-escalation cloning ([Darwin `clonefile(2)` Man Page](https://keith.github.io/xcode-man-pages/clonefile.2.html)).
  - Ownership defaults to the calling user (as if created by `openat(2)`), unless superuser privileges are held and `CLONE_NOOWNERCOPY` is not set; `CLONE_ACL` copies source ACLs in addition to inheriting target-directory ACLs ([Darwin `clonefile(2)` Man Page](https://keith.github.io/xcode-man-pages/clonefile.2.html)).
  - Directory cloning via `clonefile(2)` is explicitly discouraged in favor of `copyfile(3)`, and volumes must advertise `VOL_CAP_INT_CLONE` via `getattrlist(2)` ([Darwin `clonefile(2)` Man Page](https://keith.github.io/xcode-man-pages/clonefile.2.html)).
- **TOCTOU & Path-Traversal Flags:** `CLONE_NOFOLLOW` avoids following a terminal symlink on `src`; `CLONE_NOFOLLOW_ANY` rejects any symlink encountered during pathname resolution (`ELOOP`); and `CLONE_RESOLVE_BENEATH` confines resolution of `src` and `dst` to the hierarchy beneath the starting directory (`ENOTCAPABLE`), directly mirroring modern sandboxed path confinement ([Darwin `clonefile(2)` Man Page](https://keith.github.io/xcode-man-pages/clonefile.2.html)). Dataless/cloud-evicted files fail with `EDEADLK` if the thread I/O policy forbids materialization ([Darwin `clonefile(2)` Man Page](https://keith.github.io/xcode-man-pages/clonefile.2.html)).

### 1.2 macOS APFS Sealed System Volume (SSV), Merkle Tree, Firmlinks & Cryptex Grafts
- **Cryptographic Seal (Merkle Tree):** Introduced in macOS 11 and maintained through macOS 15 Sequoia, macOS 26 Tahoe (2025–2026), and macOS 27 Golden Gate (September 2026), SSV replaces APFS's non-cryptographic metadata checksums with per-file SHA-256 hashes stored in the filesystem metadata tree, recursively hashed up to a single root hash ("seal") signed by Apple ([Apple Platform Security — Signed System Volume](https://support.apple.com/en-my/guide/security-pdf/secd698747c9/web); [Safeguard.sh macOS Release History, Oct 2026](https://safeguard.sh/resources/blog/macos-release-history-security-changes-from-big-sur-to-the-current-release)).
- **Runtime Read-Path Enforcement & Snapshots:** Every block/file read from the booted APFS System snapshot is hashed in the kernel read path and rejected if it mismatches the seal; updates build a new APFS snapshot, recompute and verify the seal on-device against Apple's signature, and allow atomic rollback on failure ([Apple Platform Security — Signed System Volume](https://support.apple.com/en-my/guide/security-pdf/secd698747c9/web); [NHI Mgmt Group Apple Platform Security Guide, Nov 2026](https://nhimg.org/apple-platform-security-guide)). On Apple silicon, boot security (`Full`, `Reduced`, `Permissive`) is bound to a Secure-Enclave-signed `LocalPolicy` (`nsih` manifest hash), requiring physical presence in `recoveryOS` to downgrade ([NHI Mgmt Group Apple Platform Security Guide, Nov 2026](https://nhimg.org/apple-platform-security-guide)).
- **Firmlinks, `synthetic.conf`, and Cryptexes:** The immutable System snapshot (`/`) and writable Data volume (`/System/Volumes/Data`) form an APFS Volume Group stitched into a unified tree via kernel-enforced **bi-directional firmlinks** listed in `/usr/share/firmlinks` (e.g., `/Users`, `/Applications`, `/Library`, `/usr/local`), which appear as normal directories rather than symlinks, while `/etc`, `/tmp`, and `/var` are symlinks into firmlinked `/private` ([Eclectic Light — How macOS Depends on Firmlinks](https://eclecticlight.co/2023/07/22/how-macos-depends-on-firmlinks/); [Webiano — macOS Data Volume, Dec 2026](https://webiano.digital/knowledge-base/macos/macos-storage-backup/data-volume-macos/)). Administrators may declare root-level empty mountpoints or symlinks via `/etc/synthetic.conf` ([Eclectic Light — How macOS Depends on Firmlinks](https://eclecticlight.co/2023/07/22/how-macos-depends-on-firmlinks/)). For out-of-band security updates (e.g., Safari/WebKit), macOS grafts separately authenticated **Cryptex** APFS disk images over selected `/System` paths without rebuilding the base SSV seal ([HackTricks — macOS SSV & DataVault](https://hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-sealed-system-volume-and-datavault.html)).

### 1.3 Linux `FICLONE`, EROFS + `composefs` + `fs-verity` + `overlayfs`, and ChromeOS `dm-verity`
- **Linux `FICLONE` / `FICLONERANGE`:** Linux exposes CoW reflink cloning via `ioctl(dest_fd, FICLONE, src_fd)` and `ioctl(dest_fd, FICLONERANGE, &range)` (`<linux/fs.h>`) on reflink-capable filesystems (Btrfs, XFS with `reflink=1`, bcachefs, OCFS2) ([Linux `ioctl_ficlonerange(2)` — man7.org](https://man7.org/linux/man-pages/man2/ioctl_ficlonerange.2.html)). Both descriptors must reside on the same filesystem, clones are atomic with respect to concurrent writes, and `copy_file_range(2)` internally attempts `remap_file_range` before falling back to in-kernel copy ([Linux `ioctl_ficlonerange(2)` — man7.org](https://man7.org/linux/man-pages/man2/ioctl_ficlonerange.2.html); [Linux `ioctl_fs(2)` — man7.org, Sep 2026](https://man7.org/linux/man-pages/man2/ioctl_fs.2.html)).
- **Linux Immutable Root (`composefs` = EROFS + `overlayfs` + `fs-verity`):** `composefs` separates read-only filesystem metadata (stored in a reproducible loopback-mounted **EROFS** image) from deduplicated, content-addressed backing files in a shared lower store, mounted via **overlayfs** using `trusted.overlay.redirect` and `trusted.overlay.metacopy` xattrs ([composefs GitHub Repository](https://github.com/composefs/composefs)). When paired with **fs-verity**, each backing file's SHA-256 `fs-verity` digest is embedded in `trusted.overlay.metacopy`, and the EROFS metadata image itself is `fs-verity`-protected with its root digest passed on the kernel command line (`digest=...`)—closing `fs-verity`'s classic metadata-integrity gap while sharing page-cache pages across mounts and avoiding A/B disk-image duplication ([composefs GitHub Repository](https://github.com/composefs/composefs)).
- **ChromeOS `dm-verity` Verified Boot:** ChromeOS anchors trust in hardware write-protected read-only SPI firmware -> signed RW firmware -> signed kernel (`KERN-A`/`KERN-B`) -> block-level **`dm-verity`** Merkle tree hashing every 4 KiB block of read-only `ROOT-A`/`ROOT-B` on read, with A/B GPT slot fallback ([Safeguard.sh ChromeOS Release History, Oct 2026](https://safeguard.sh/resources/blog/chromeos-release-history-channels-verified-boot-and-auto-update-expiration)). Crucially, Chromium OS's own design analysis warns that verified read-only roots remain vulnerable to **persistent symlink/stateful-partition attacks** whenever boot-time code consumes unverified data from the writable stateful partition ([Chromium OS — Hardening Against Malicious Stateful Data](https://www.chromium.org/chromium-os/chromiumos-design-docs/hardening-against-malicious-stateful-data/)).

---

## 2. Cross-OS Architectural Comparison

| Dimension | macOS APFS SSV + Firmlinks | Linux EROFS + `composefs` + `fs-verity` | ChromeOS `dm-verity` (A/B Root) | KiraOS `N165` Synthesis Target |
| :--- | :--- | :--- | :--- | :--- |
| **Integrity Granularity** | File-data + FS-metadata SHA-256 Merkle tree ("seal") inside APFS snapshot | EROFS metadata image `fs-verity` digest + per-file `fs-verity` Merkle tree via `overlayfs` `metacopy` | Block-level (4 KiB) SHA-256 Merkle tree over raw block device (`ROOT-A`/`B`) | `composefs`/EROFS + `fs-verity` for immutable `/System`, plus SHA-256 manifest verification in `kira-pkg` |
| **Root of Trust** | Apple Silicon Boot ROM -> iBoot -> `LocalPolicy` (`nsih`) -> Signed SSV Seal | UEFI Secure Boot / UKI -> Signed Kernel Cmdline `composefs` `digest=` -> EROFS + `fs-verity` | HW Write-Protected RO SPI -> RW Firmware -> Signed Kernel -> `dm-verity` root hash | Signed UKI/initramfs root digest -> `kira-init` mounts sealed EROFS/`composefs` root |
| **Writable Data Split** | APFS Volume Group (shared container space) stitched by bi-directional kernel firmlinks | Lower content-addressed store + `overlayfs` upperdir or explicit bind-mounts (`/var`, `/home`) | Separate encrypted stateful partition (`/mnt/stateful_partition` + `cryptohome`) | Read-only `/System` + writable `/System/Volumes/Data` via strict read-only mount table + `MS_NOSUID\|MS_NODEV` bind-mounts |
| **CoW File Cloning** | Native `clonefile(2)` / `fclonefileat(2)` (atomic, strips SUID/SGID, `CLONE_RESOLVE_BENEATH`) | `ioctl(FICLONE)` on Btrfs/XFS/bcachefs; `copy_file_range(2)` fallback on ext4 | Not native on ext4 stateful; A/B partition block updates | `kira_clonefileat()` C11 shim: `openat2` + `O_TMPFILE` + `FICLONE` -> `copy_file_range` -> bounded copy |
| **Update & Rollback** | Atomic APFS snapshot + Cryptex grafts for fast security patches | Content-addressed object store + new EROFS image (deduplicated, instant switch) | Full A/B partition overwrite + GPT boot-try counter fallback | Deduplicated content store (`kira-pkg`) + atomic `composefs` EROFS image swap (fits `2–4 GiB` RAM & small SSDs) |
| **RAM / Storage Overhead** | Low RAM; zero storage duplication (APFS space sharing) | Very low RAM (shared page cache, no A/B duplication) | Low RAM; **2x rootfs storage** for A/B slots | Optimal for KiraOS: shared page cache, single content store, `< 64 KiB` userspace overhead |

**Key Trade-Off for KiraOS:** ChromeOS `dm-verity` is simple at the block layer but doubles rootfs disk usage and cannot share deduplicated extents across macOS `.app` / Linux / Android runtimes. macOS APFS SSV + firmlinks is architecturally ideal, and Linux **EROFS + `composefs` + `fs-verity`** is its closest native open-source equivalent—delivering cryptographic metadata+data sealing, shared page cache, and deduplicated atomic updates without requiring an out-of-tree APFS kernel driver.

---

## 3. Pure-C11 Clean-Room Design: `N165 Kira-APFSClone`

### 3.1 Placement, Static `.bss`, `.text`, and RAM Budget
To preserve the strict 6-binary architecture (`1,703,048 B` / `4.000 MiB` cap), `N165` is split cleanly as a zero-dependency C11 internal library (`libkira_apfsclone`, statically linked into `kira-core` for syscall/Mach-O shim dispatch and `kira-pkg` for atomic bundle/package CoW staging, plus a tiny boot-mount helper in `kira-init`):

| Resource Metric | Budget (Hard Cap) | Enforcement Mechanism |
| :--- | :--- | :--- |
| **Static `.bss` / `.data`** | **`0 B` `.bss`**, `<= 256 B` `.rodata` | All state passed via caller-owned `kira_clone_ctx_t` on stack or bounded `mmap` arena (`MAP_PRIVATE\|MAP_ANONYMOUS`). Verified by `nm`/`readelf` in `kira-security-gate.sh`. |
| **Combined `.text` Delta** | **`<= 16,384 B` (`16 KiB`)** across `kira-core` + `kira-pkg` + `kira-init` | Pure C11 + Linux syscalls (`libc.so.6` only); keeps 6-binary total at `~1.640 MiB` (`< 41%` of `4.000 MiB` cap). |
| **Runtime RAM (Steady / Peak)** | **`0 B` idle**; **`<= 68 KiB` peak** per active clone | Stack structs (`<= 4 KiB`) + single `64 KiB` `mmap` bounce slab allocated **only** on non-reflink/non-`copy_file_range` fallback and immediately `munmap`'d. |
| **Compiler & Gate Posture** | `-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie` | `0` GCC 15 warnings; zero `strcpy`/`sprintf`/unbounded `alloca`; explicit integer-overflow checks on `off_t`/`size_t`. |

### 3.2 Clean-Room C11 API Surface
```c
/* include/kira_apfsclone.h — Clean-room APFS clonefile(2) & SSV mount semantics */
#ifndef KIRA_APFSCLONE_H
#define KIRA_APFSCLONE_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

enum {
    KIRA_CLONE_NOFOLLOW        = 1u << 0, /* Clone terminal symlink itself */
    KIRA_CLONE_NOOWNERCOPY     = 1u << 1, /* Do not preserve uid/gid even as root */
    KIRA_CLONE_ACL             = 1u << 2, /* Copy POSIX.1e ACL xattrs if present */
    KIRA_CLONE_NOFOLLOW_ANY    = 1u << 3, /* Reject any symlink in path (ELOOP) */
    KIRA_CLONE_RESOLVE_BENEATH = 1u << 4, /* Confine resolution under dirfd (EXDEV/ENOTCAPABLE) */
    KIRA_CLONE_FSYNC_ATOMIC    = 1u << 5  /* Enforce fsync(file) + fsync(parent_dir) */
};

typedef enum {
    KIRA_CLONE_PATH_FICLONE        = 1, /* Zero-copy CoW reflink (Btrfs/XFS/bcachefs) */
    KIRA_CLONE_PATH_COPY_RANGE     = 2, /* In-kernel copy_file_range(2) */
    KIRA_CLONE_PATH_BOUNDED_COPY   = 3  /* 64 KiB mmap-slab read/write fallback */
} kira_clone_method_t;

typedef struct {
    uint64_t            bytes_cloned;
    kira_clone_method_t method_used;
    uint8_t             suid_sgid_stripped;
    uint8_t             _pad[7];
} kira_clone_stats_t;

int kira_clonefileat(int src_dirfd, const char *src_path,
                     int dst_dirfd, const char *dst_path,
                     uint32_t flags, kira_clone_stats_t *out_stats);

int kira_fclonefileat(int src_fd, int dst_dirfd, const char *dst_path,
                      uint32_t flags, kira_clone_stats_t *out_stats);

/* Verify a composefs EROFS image's fs-verity digest before mount (kira-init / kira-pkg) */
int kira_ssv_verify_verity_digest(int img_fd, const uint8_t expected_sha256[32]);

#endif
```

### 3.3 Core Execution Pipeline & Hardening (TOCTOU, Symlinks, Crash Recovery)
1. **Kernel-Enforced Path Resolution (`openat2(2)`):**
   - Translate `KIRA_CLONE_NOFOLLOW_ANY` -> `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, `KIRA_CLONE_RESOLVE_BENEATH` -> `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`, and `KIRA_CLONE_NOFOLLOW` -> `O_NOFOLLOW | O_PATH` (for terminal symlink inspection).
   - Because `openat2(2)` enforces confinement atomically in the kernel VFS, path-swap TOCTOU races between validation and open are eliminated.
   - Reject directories (`S_ISDIR` -> `-EISDIR`/`-ENOTSUP`, matching macOS `clonefile(2)` discouragement) and special files (FIFOs, sockets, devices -> `-EINVAL`).
2. **Atomic Staging & Crash Recovery (`O_TMPFILE` + `linkat`):**
   - Open an unnamed temporary inode in `dst_dirfd` via `openat(dst_dirfd, ".", O_TMPFILE | O_RDWR | O_EXCL, 0600)`. If the system crashes before publication, the kernel automatically reclaims the unlinked inode on remount—**zero orphan/partial files**.
   - **CoW Tier 1:** Issue `ioctl(tmp_fd, FICLONE, src_fd)`. On success, extents are shared atomically in $O(1)$ data-copy time.
   - **CoW Tier 2:** On `EOPNOTSUPP`/`EXDEV`/`EINVAL`, fall back to `copy_file_range(src_fd, NULL, tmp_fd, NULL, chunk, 0)` (which still triggers kernel `remap_file_range` when supported).
   - **CoW Tier 3:** On cross-FS failure, allocate one `64 KiB` `MAP_PRIVATE|MAP_ANONYMOUS` slab, loop `read`/`write` with `EINTR` handling, and `munmap` before return.
3. **Privilege & Metadata Sanitization:**
   - Read source `struct stat` via `fstat(src_fd, &st)`. Strip `S_ISUID | S_ISGID` unconditionally (`mode_t safe_mode = st.st_mode & ~(S_ISUID | S_ISGID) & 07777;`) and apply via `fchmod(tmp_fd, safe_mode)`.
   - Apply timestamps via `futimens(tmp_fd, times)` and (only if `geteuid() == 0` and `!(flags & KIRA_CLONE_NOOWNERCOPY)`) `fchown(tmp_fd, st.st_uid, st.st_gid)`.
   - If `KIRA_CLONE_ACL` is set, copy `system.posix_acl_access` xattr via `fgetxattr`/`fsetxattr` using a bounded `4 KiB` stack buffer (fail with `-E2BIG` if exceeded).
4. **Atomic Publication & Durability:**
   - If `KIRA_CLONE_FSYNC_ATOMIC` is set, call `fsync(tmp_fd)` before linking.
   - Publish atomically via `linkat(tmp_fd, "", dst_dirfd, dst_path, AT_EMPTY_PATH)` (with `CAP_DAC_READ_SEARCH`) or `linkat(AT_FDCWD, "/proc/self/fd/<N>", dst_dirfd, dst_path, AT_SYMLINK_FOLLOW)`—because `linkat(2)` **never overwrites an existing target**, it atomically enforces macOS `EEXIST` semantics without a `stat()` + `rename()` race.
   - Follow with `fsync(dst_dirfd)` when `KIRA_CLONE_FSYNC_ATOMIC` is active.
5. **SSV & Firmlink-Equivalent Table (`kira-init`):**
   - `kira-init` verifies the root EROFS image's `FS_IOC_MEASURE_VERITY` SHA-256 digest against the signed boot manifest (`kira_ssv_verify_verity_digest`), mounts `composefs` (`overlayfs` + `verity=require`) read-only at `/`, and binds a static `.rodata` table of writable Data paths (`/Users`, `/Applications`, `/Library`, `/private/var`, `/private/etc`, `/private/tmp`) from `/System/Volumes/Data` with `MS_BIND | MS_NOSUID | MS_NODEV` (and `MS_NOEXEC` on `/private/tmp` and caches).

---

## 4. Adversarial Self-Q&As

### Q1: `O_TMPFILE` + `linkat("/proc/self/fd/N", ...)` fails on filesystems without `O_TMPFILE` (e.g., certain FUSE/vfat/older overlayfs setups) or inside strict Landlock/proc-hidden sandboxes. Doesn't your crash-recovery claim break there?
**A:** Yes—relying solely on `O_TMPFILE` + `/proc/self/fd` would break on non-`O_TMPFILE` filesystems or when `/proc` is unmounted/restricted in `kira-core` sandboxes. **Mitigation:** Implement a deterministic two-path atomic fallback when `O_TMPFILE` returns `EOPNOTSUPP` or `linkat` on `/proc/self/fd` returns `ENOENT`/`EACCES`: create a sibling staging file `.kira_clone.<pid>.<64-bit-getrandom-hex>` in `dst_dirfd` with `O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR` (`0600`), run the exact same `FICLONE`/copy + `fchmod` + `fsync` sequence, publish atomically via `renameat2(dst_dirfd, tmp_name, dst_dirfd, dst_path, RENAME_NOREPLACE)` (which preserves `EEXIST` atomically without overwriting!), and `unlinkat(dst_dirfd, tmp_name, 0)` on any error path. On boot, `kira-init` sweeps stale `.kira_clone.*` files only inside `kira-pkg` staging directories.

### Q2: On macOS, APFS Volume Groups share one container, so `clonefile()` works across firmlinked paths on the Data volume, whereas Linux `composefs` (read-only EROFS) + writable `/System/Volumes/Data` are distinct mounts (`st_dev` differs). Won't `clonefile()` from `/System/...` to `/Users/...` fail with `EXDEV` and break macOS `.app` installers?
**A:** Strictly speaking, even on macOS, `clonefile(2)` across two different APFS volumes (System vs. Data) is not a single-volume CoW extent share (`EXDEV`), whereas cloning *within* the Data volume (e.g., `/Applications/Foo.app` -> `/Users/alice/Foo.app`, both reached via firmlinks onto the same Data volume) succeeds as true CoW. On KiraOS, because `/Applications`, `/Users`, `/Library`, and `/usr/local` are all bind-mounted from the **same** underlying `/System/Volumes/Data` filesystem (same `st_dev`), Linux `ioctl(FICLONE)` succeeds with true $O(1)$ CoW across all of them! When a caller clones from the read-only sealed `/System` (`composefs`) into `/System/Volumes/Data`, `FICLONE` returns `EXDEV`, and `kira_clonefileat()` transparently degrades to Tier 2 (`copy_file_range`) or Tier 3 (bounded `64 KiB` copy) while preserving identical atomic `EEXIST`, SUID/SGID-strip, and `openat2` security semantics—reporting `KIRA_CLONE_PATH_COPY_RANGE` in `out_stats` so callers can audit CoW hit rates.

### Q3: Both macOS SSV and ChromeOS `dm-verity` suffer from "stateful persistence" (malware planting symlinks or poisoned configs in the writable Data/stateful partition that boot-time privileged code reads). How does `N165` prevent a compromised Data volume from subverting `kira-init` or `kira-pkg`?
**A:** As documented in Chromium OS's stateful-hardening architecture, a sealed rootfs alone is defeated if privileged boot code follows symlinks into writable storage. `N165` enforces three concrete defenses: (1) every privileged read/clone from `/System/Volumes/Data` in `kira-init` and `kira-pkg` mandates `KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_RESOLVE_BENEATH` (kernel `openat2` rejects *any* symlink or `..` escape before returning an fd); (2) `kira-init` never executes binaries from `/System/Volumes/Data` during early boot and mounts all Data bind-targets with `MS_NOSUID | MS_NODEV` (plus `MS_NOEXEC` on `/private/tmp` and caches); and (3) `kira-pkg` verifies `fs-verity` SHA-256 digests (`FS_IOC_MEASURE_VERITY`) on every content-addressed blob before promoting a new EROFS `composefs` image, so tampered blobs in the writable store fail closed with `EIO`/`EKEYREJECTED` instead of poisoning the next boot.

---

## 5. Calibrated Peer-Reward Score & Verdict

| Rubric Criterion | Weight | Score | Rationale |
| :--- | :---: | :---: | :--- |
| **Architectural Fit & Footprint Discipline** | 25 | **23 / 25** | Fits cleanly into existing `kira-core`/`kira-pkg`/`kira-init` (`<= 16 KiB` `.text`, `0 B` `.bss`, `<= 68 KiB` peak RAM, `libc.so.6`-only). Minor deduction: `composefs` mount requires kernel `overlayfs` + `erofs` + `fs-verity` config flags enabled in KiraOS's Linux 6.12+/7.0 kernel. |
| **Cross-OS Fidelity (macOS/Linux/ChromeOS)** | 20 | **17 / 20** | Accurately maps `clonefile(2)` flags (`CLONE_NOFOLLOW_ANY`, `CLONE_RESOLVE_BENEATH`, SUID/SGID strip, atomic `EEXIST`) and SSV Merkle-seal semantics to `openat2` + `FICLONE` + `composefs`/`fs-verity`. Minor deduction: macOS Cryptex dynamic grafting and APFS space-sharing quotas are out of scope for v0.1.0-alpha. |
| **Security & Hardening Rigor** | 25 | **22 / 25** | Eliminates path-walk TOCTOU via `openat2`, eliminates partial-file crash corruption via `O_TMPFILE`/`RENAME_NOREPLACE` + `fsync`, strips SUID/SGID, and mitigates stateful-partition symlink persistence. |
| **Implementation Readiness & Testability** | 15 | **12 / 15** | Clean C11 API and deterministic `make qa` / `secgate` / `make bench` hooks; however, true `FICLONE` CoW benchmarks require Btrfs/XFS/bcachefs test loopback images in CI (ext4 exercises only Tier 2 fallback). |
| **Priority vs. Active Wave 41 Bottlenecks** | 15 | **8 / 15** | High strategic value for macOS `.app` compatibility and immutable-root security, but downstream of immediate Wave 41 `BUILD_NOW` security gates (`V4 Kira-CapGate`). |
| **Total Peer-Reward Score** | **100** | **82 / 100** | **Verdict: `BUILD_NEXT`** |

### Verdict: **`BUILD_NEXT` (`82 / 100`)**
Implement `libkira_apfsclone` (`kira_clonefileat`, `kira_fclonefileat`, `kira_ssv_verify_verity_digest`) in the next engineering wave right after `V4 Kira-CapGate`: ship the `openat2` + `O_TMPFILE`/`RENAME_NOREPLACE` + `FICLONE` CoW shim inside `kira-core` and `kira-pkg` first (zero kernel-config blockers), then wire `kira-init`'s EROFS+`composefs`+`fs-verity` sealed-root mount and Data-volume bind table once the Linux 6.12+/7.0 kernel config confirms `CONFIG_EROFS_FS`, `CONFIG_FS_VERITY`, and `CONFIG_OVERLAY_FS`.

# Study 104 — N166 (`Kira-SIPGate`): Cross-OS Integrity, Code-Signing & Synchronous Execution Gating

- **Researcher:** Cross-OS Researcher N166 (`Kira-SIPGate`)
- **Wave / Cycle:** KiraOS v0.1.0-alpha — Wave 41 Live-Internet Research (Study 104)
- **Date:** 2026-12-12
- **Target Architecture:** Strict 6-binary Pure-C11 (`kira-init`, `kira-core`, `kira-wm`, `kira-ai`, `kira-net`, `kira-pkg`), `1,703,048 B` (`1.624 MiB` / `4.000 MiB` cap), `0 B` new static `.bss`, dual-core x86_64/ARM64 with `2–4 GiB` RAM.
- **Peer-Reward Score & Verdict:** **82 / 100 — `BUILD_NEXT`**

---

## 1. Live-Internet Technical Findings (2025–2026)

### 1.1 macOS Sequoia (15) / Tahoe (26) SIP, AMFI & EndpointSecurity
- **macOS Tahoe (version 26, released September 15, 2025; 26.4 released March 24, 2026)** aligns macOS versioning with the release year and represents the final major release supporting select Intel Macs before Apple Silicon exclusivity ([Safeguard.sh macOS Release History](https://safeguard.sh/resources/blog/macos-release-history-security-changes-from-big-sur-to-the-current-release), [Comodo macOS Tahoe Overview](https://blog.comodo.com/pc-security/what-is-the-newest-os-for-mac/)).
- **System Integrity Protection (`csr_config_t`):** XNU reads SIP configuration from the booted Device Tree on Apple Silicon (enabling per-volume SIP) and enforces SIP inside `Sandbox.kext` as a global override that applies even to unsandboxed `root` processes ([System Integrity Protection Internals](https://karol-mazurek.medium.com/system-integrity-protection-sip-140562b07fea)). The `csr_config_t` bitmask in `bsd/sys/csr.h` exposes granular controls including `CSR_ALLOW_UNTRUSTED_KEXTS` (`0x1`), `CSR_ALLOW_UNRESTRICTED_FS` (`0x2`), `CSR_ALLOW_TASK_FOR_PID` (`0x4`), `CSR_ALLOW_KERNEL_DEBUGGER` (`0x8`), `CSR_ALLOW_APPLE_INTERNAL` (`0x10`, which XNU can reject at runtime regardless of NVRAM), `CSR_ALLOW_UNRESTRICTED_DTRACE` (`0x20`), `CSR_ALLOW_UNRESTRICTED_NVRAM` (`0x40`), `CSR_ALLOW_DEVICE_CONFIGURATION` (`0x80`), `CSR_ALLOW_ANY_RECOVERY_OS` (`0x100`), `CSR_ALLOW_UNAPPROVED_KEXTS` (`0x200`), `CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE` (`0x400`), and `CSR_ALLOW_UNAUTHENTICATED_ROOT` (`0x800`) ([SIP Flags Explained](https://github.com/5T33Z0/OC-Little-Translated/blob/main/Content/B_OC_Calculators/SIP_Flags_Explained.md), [py-sip-xnu](https://pypi.org/project/py-sip-xnu/)).
- **AMFI & Launch Constraints Hardening (2025–2026):** Apple's macOS Tahoe 26 and 26.4 security advisories show continuous tightening of `AppleMobileFileIntegrity` (AMFI) authorization state management (`CVE-2026-28824`, `CVE-2026-20696`), launch constraint enforcement (`CVE-2025-43320`), and root-resistant protected filesystem boundaries (`CVE-2026-28823`, `CVE-2025-46310`, `CVE-2025-43290`) ([macOS Tahoe 26 Security Content](https://support.apple.com/en-us/125110), [macOS Tahoe 26.4 Security Content](https://support.apple.com/en-us/126794)).
- **EndpointSecurity (`ES_EVENT_TYPE_AUTH_*`):** Synchronous authorization events such as `ES_EVENT_TYPE_AUTH_EXEC`, `ES_EVENT_TYPE_AUTH_OPEN`, `ES_EVENT_TYPE_AUTH_CREATE`, and `ES_EVENT_TYPE_AUTH_GET_TASK` deliver an `es_message_t` containing an `es_events_t` union and a non-configurable kernel `deadline` ([ES_EVENT_TYPE_AUTH_EXEC](https://developer.apple.com/documentation/endpointsecurity/es_event_type_auth_exec), [es_message_t](https://developer.apple.com/documentation/endpointsecurity/es_message_t)). Clients must reply via `es_respond_auth_result()` (or `es_respond_flags_result()` for `ES_EVENT_TYPE_AUTH_OPEN`) before `msg->deadline`, or XNU terminates/disconnects the unresponsive client to prevent system-wide deadlock ([EndpointSecurity Deadline Notes](https://gist.github.com/Omar-Ikram/8e6721d8e83a3da69b31d4c2612a68ba?permalink_comment_id=4157397)).

### 1.2 Linux 6.12+ / 6.14 / 7.0–7.2 `fanotify`, Landlock & `fs-verity`
- **`fanotify` Synchronous Permission & Pre-Content Events:**
  - `FAN_OPEN_EXEC_PERM`, `FAN_OPEN_PERM`, and `FAN_ACCESS_PERM` allow a privileged userspace gatekeeper to synchronously allow or deny (`FAN_ALLOW` / `FAN_DENY`) file open, read, and `execve` operations ([fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html)).
  - **Linux 6.14 Pre-Content Events (`FAN_CLASS_PRE_CONTENT` + `FAN_PRE_ACCESS`):** Merged for Linux 6.14 by Amir Goldstein and Josef Bacik (production-tested at Meta for Hierarchical Storage Management and on-demand binary range fetching), `FAN_PRE_ACCESS` fires before read/write/page-fault access and attaches `FAN_EVENT_INFO_TYPE_RANGE` (`struct fanotify_event_info_range { hdr, pad, offset, count }`) ([Phoronix Linux 6.14 Pre-Content fanotify](https://www.phoronix.com/news/Linux-6.14-precontent-fanotify), [fanotify_mark(2)](https://man.archlinux.org/man/fanotify_mark.2.en), [fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html)). In Bacik's `make -j4` kernel build benchmark, pre-content HSM added only ~17 seconds over a 9m49.7s baseline (~2.8% overhead) while shrinking local disk usage from 1.6 GiB to 125 MiB ([Phoronix](https://www.phoronix.com/news/Linux-6.14-precontent-fanotify)).
  - **Deadlock-Avoidance Primitives:** Every event `fd` delivered to the listener has the kernel-internal `FMODE_NONOTIFY` flag set, preventing recursive `fanotify` events when the listener inspects the file via that `fd`; `FAN_REPORT_PIDFD` and `meta->pid` enable self-process filtering, and evictable inode marks prevent pinning inodes in RAM ([fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html), [fanotify_mark(2)](https://man.archlinux.org/man/fanotify_mark.2.en)). Crucially, however, **`fanotify` has no kernel-enforced per-event deadline**: pending permission events remain blocked until written or the `fanotify` fd is closed.
- **Landlock LSM (ABI v6–v10 across Linux 6.12–7.2):**
  - Stackable unprivileged LSM configured via `landlock_create_ruleset(2)`, `landlock_add_rule(2)`, and `landlock_restrict_self(2)` after `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` ([Linux 7.0 Landlock Docs](https://docs.kernel.org/7.0/userspace-api/landlock.html), [Linux 7.2 Landlock Docs](https://www.kernel.org/doc/html/v7.2/userspace-api/landlock.html), [landlock(7)](https://man7.org/linux/man-pages/man7/landlock.7.html)).
  - Key modern ABI milestones: **ABI v4** (TCP bind/connect), **ABI v5** (`LANDLOCK_ACCESS_FS_IOCTL_DEV`), **ABI v6** (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` & `LANDLOCK_SCOPE_SIGNAL`), **ABI v7** (audit logging flags `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` / `SAME_EXEC_OFF` / `SUBDOMAINS_OFF`), **ABI v8** (`LANDLOCK_RESTRICT_SELF_TSYNC` for atomic multithreaded enforcement across sibling threads), **ABI v9** (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`), and **ABI v10** (`LANDLOCK_ACCESS_NET_BIND_UDP` / `CONNECT_SEND_UDP`) ([Linux 7.0 Landlock Docs](https://docs.kernel.org/7.0/userspace-api/landlock.html), [landlock::ABI](https://landlock.io/rust-landlock/landlock/enum.ABI.html)).
  - **OverlayFS Caveat:** Landlock propagates cleanly across bind mounts, but OverlayFS upper, lower, and merged directories are treated as separate hierarchies ([Linux 7.0 Landlock Docs](https://docs.kernel.org/7.0/userspace-api/landlock.html)).
- **`fs-verity` (`FS_IOC_MEASURE_VERITY` & `.fs-verity` Keyring):**
  - Provides transparent, read-only, per-file Merkle-tree integrity on `ext4`/`f2fs` (and modern filesystems), verifying every data block on page-in (returning `EIO` on `read()` or `SIGBUS` on `mmap()` if tampered) ([Linux fs-verity Docs](https://docs.kernel.org/filesystems/fsverity.html)).
  - `FS_IOC_MEASURE_VERITY` executes in **`O(1)` constant time** regardless of file size, returning `struct fsverity_digest { digest_algorithm, digest_size, digest[] }` ([Linux fs-verity Docs](https://docs.kernel.org/filesystems/fsverity.html)).
  - Verity files reject writes and `truncate()` with `EPERM`, though metadata changes, `rename()`, and `unlink()` remain permitted (unlike `FS_IMMUTABLE_FL`); setting `fs.verity.require_signatures=1` enforces PKCS#7 DER signatures against the `.fs-verity` keyring on open ([Linux fs-verity Docs](https://www.kernel.org/doc/html/v5.4/filesystems/fsverity.html)).

### 1.3 Android SELinux
- Android enforces Mandatory Access Control (MAC) in global enforcing mode over all processes—including `UID 0` (`root`)—using default-deny domain/type policies, compile-time `neverallow` invariants, and kernel `avc: denied` audit logging (`dmesg`/`logcat`) ([Android SELinux](https://source.android.com/docs/security/features/selinux), [Customize SELinux](https://source.android.com/docs/security/features/selinux/customize)). Combined with `dm-verity` (system partitions) and `fs-verity` (APK authenticity), Android achieves zero-IPC per-syscall enforcement, at the cost of rigid build-time policy compilation unsuitable for arbitrary user-installed desktop software.

---

## 2. Cross-OS Comparison

| Dimension | macOS Sequoia / Tahoe (SIP + AMFI + ES) | Linux 6.12+/7.0 (`fanotify` + Landlock + `fs-verity`) | Android (SELinux + `fs-verity` + `dm-verity`) | KiraOS `N166 Kira-SIPGate` Target |
| :--- | :--- | :--- | :--- | :--- |
| **Root-Resistant FS Protection** | Global `Sandbox.kext` SIP (`CSR_ALLOW_UNRESTRICTED_FS`) + Sealed System Volume (APFS) | `dm-verity` root + `fs-verity` read-only files + Landlock deny-write rules | Read-only `dm-verity` partitions + SELinux `neverallow` even for `root` | `dm-verity` / RO root + `fs-verity` + Landlock ABI v6–v10 + `fanotify` narrow subtree guard |
| **Exec & Code-Sign Gating** | In-kernel AMFI + `amfid` + Mach-O CDHash & Entitlements + Launch Constraints | `FAN_OPEN_EXEC_PERM` + `FS_IOC_MEASURE_VERITY` (`O(1)`) + `.fs-verity` PKCS#7 keyring | Kernel `fs-verity` + PackageManager APK v4 sig + SELinux `execute_no_trans` | `FAN_OPEN_EXEC_PERM` -> `FS_IOC_MEASURE_VERITY` + cached Mach-O/ELF entitlement check |
| **On-Demand / Pre-Access Hook** | `ES_EVENT_TYPE_AUTH_OPEN` / `AUTH_EXEC` / `FILE_PROVIDER_UPDATE` | Linux 6.14+ `FAN_CLASS_PRE_CONTENT` + `FAN_PRE_ACCESS` (`offset`, `count`) | Incremental FS (`incfs`) + `fs-verity` | Optional `FAN_PRE_ACCESS` (6.14+) for lazy `.app`/`.ipa` asset verification; fallback to `FAN_OPEN_EXEC_PERM` |
| **IPC & `ptrace` Isolation** | `CSR_ALLOW_TASK_FOR_PID`, `ES_EVENT_TYPE_AUTH_GET_TASK`, Hardened Runtime | Landlock ABI v6 (`SCOPE_SIGNAL`, `SCOPE_ABSTRACT_UNIX_SOCKET`) + Yama `ptrace_scope=2` | SELinux `ptrace` / `binder` MAC rules | Landlock ABI v6–v9 (`TSYNC` on v8+) + Yama `ptrace_scope=2` + `vm.memfd_noexec=2` |
| **Timeout / Deadlock Model** | Kernel-enforced `es_message_t.deadline`; client killed on expiry | **No kernel deadline**; `FMODE_NONOTIFY` + `FAN_MARK_EVICTABLE`; blocks until write or fd close | Zero userspace IPC (in-kernel AVC); zero userspace deadlock risk | `50 ms` `CLOCK_MONOTONIC` fail-closed `FAN_DENY` + `mlock()` 64 KiB slab + supervisor fd-close watchdog |
| **Userspace Policy Agility** | High (ES system extensions + MDM) | High (unprivileged Landlock + dynamic `fanotify` policy) | Low (compiled monolithic/modular sepolicy, CTS `neverallow`) | High (signed `kira_csr_t` bitmask + per-app entitlement cache in `kira-core`) |

---

## 3. Pure-C11 Clean-Room Design: `N166 Kira-SIPGate`

### 3.1 Binary Placement & Footprint Budget
To preserve KiraOS's strict **6-binary architecture** (`1,703,048 B` / `4.000 MiB`), `Kira-SIPGate` introduces **zero new binaries** and **`0 B` static `.bss`**:
- **`kira-core` (`src/core/sipgate.c`, `include/kira_sipgate.h`):** Hosts the `fanotify` gatekeeper loop, `FS_IOC_MEASURE_VERITY` digest verifier, Mach-O/ELF entitlement parser, and `kira_csr_t` policy engine.
- **`kira-init` (`src/init/sip_boot.c`):** Applies boot-time `kira_csr_t` lock, configures `kernel.yama.ptrace_scope=2` and `vm.memfd_noexec=2`, and enforces baseline Landlock ABI v6–v10 rulesets (with `LANDLOCK_RESTRICT_SELF_TSYNC` on ABI v8+) on spawned app domains.
- **`kira-pkg` (`src/pkg/verity_seal.c`):** Invokes `FS_IOC_ENABLE_VERITY` when installing verified `.app`, `.ipa`, or native packages.

| Resource | Budget | Notes |
| :--- | :--- | :--- |
| **Static `.bss`** | **`0 B`** | Zero global/static mutable arrays or structs; all state in `mmap` arena |
| **`.text` + `.rodata`** | **`~20–24 KiB`** (`0.023 MiB`) | Pure C11, `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE`, `libc.so.6` only (<1% of `2.376 MiB` headroom) |
| **Runtime RAM Slab** | **`64 KiB` (`16 x 4 KiB` pages)** | Single `mmap(PROT_READ\|PROT_WRITE, MAP_PRIVATE\|MAP_ANONYMOUS)` arena, `mlock()`-pinned |
| **Arena Layout** | `16 KiB` fanotify read buf + `32 KiB` 512-slot LRU `(dev, ino, ctime_ns) -> digest/entitlement` cache + `8 KiB` 64-slot pending-auth deadline ring + `8 KiB` `kira_csr_t` policy & lock-free audit ring | Strictly bounded; zero `malloc()`/`free()` inside the `fanotify` hot path |

### 3.2 Clean-Room Data Structures (Pure C11, `0 B` `.bss`)
```c
/* Clean-room KiraOS SIP/AMFI policy bitmask (boot-locked in kira-init) */
typedef uint32_t kira_csr_t;
enum {
    KIRA_CSR_ALLOW_UNTRUSTED_EXEC = (1u << 0), /* Mirrors CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE */
    KIRA_CSR_ALLOW_UNRESTRICTED_FS = (1u << 1), /* Mirrors CSR_ALLOW_UNRESTRICTED_FS */
    KIRA_CSR_ALLOW_TASK_INSPECT    = (1u << 2), /* Mirrors CSR_ALLOW_TASK_FOR_PID */
    KIRA_CSR_ALLOW_UNSIGNED_VERITY = (1u << 3), /* Dev-mode bypass for fs-verity */
    KIRA_CSR_LOCKED                = (1u << 31) /* Sticky bit: immutable until reboot */
};

typedef struct __attribute__((aligned(64))) {
    uint64_t dev;
    uint64_t ino;
    int64_t  ctime_sec;
    int64_t  ctime_nsec;
    uint8_t  sha256[32];       /* FS_IOC_MEASURE_VERITY digest */
    uint32_t entitlements;     /* Parsed Kira/Mach-O/ELF capability mask */
    uint8_t  verdict;          /* 1 = ALLOW, 0 = DENY */
    uint8_t  valid;
    uint8_t  _pad[10];
} kira_sip_cache_slot_t;       /* 80 B/slot; 512 slots = ~40 KiB or 384 slots in 32 KiB */

typedef struct {
    int        fan_fd;
    int        timer_fd;       /* CLOCK_MONOTONIC 10 ms tick for 50 ms deadline sweep */
    pid_t      self_pid;
    kira_csr_t csr_mask;
    uint32_t   landlock_abi;
    _Atomic uint64_t heartbeat_ns; /* Monitored by kira-core supervisor */
    uint8_t    *arena_base;    /* 64 KiB mlock()'d mmap slab */
} kira_sipgate_ctx_t;          /* Allocated inside arena_base, never static .bss */
```

### 3.3 Fail-Closed Timeout & Dual-Core Deadlock Prevention
On a **dual-core, `2–4 GiB` RAM** laptop, naive `fanotify` permission gating can wedge the entire OS. `Kira-SIPGate` enforces five hard invariants:
1. **Strict Scope Narrowing (Never Global `FAN_OPEN_PERM` on `/`):**
   - `FAN_OPEN_EXEC_PERM` is marked on executable mounts (with `FAN_MARK_EVICTABLE` on non-critical subtrees so inodes are not pinned in RAM).
   - `FAN_OPEN_PERM` is restricted strictly to SIP-protected system directories (`/system`, `/etc/kira`, `/boot`, `/var/lib/kira-pkg`), while `kira-init` and emergency recovery binaries are excluded via `FAN_MARK_IGNORED_MASK` + `FAN_MARK_IGNORED_SURV_MODIFY`.
2. **Zero Recursive VFS Lookups (`FMODE_NONOTIFY` + Self-PID Bypass):**
   - If `meta->pid == ctx->self_pid`, immediately write `FAN_ALLOW` and `close(meta->fd)`.
   - All inspection (`fstat(meta->fd)`, `ioctl(meta->fd, FS_IOC_MEASURE_VERITY, ...)`, and first-page ELF/Mach-O header reads via `pread(meta->fd, ...)`) operates **exclusively on `meta->fd`**, which the kernel opens with `FMODE_NONOTIFY`. The auth loop is statically forbidden from calling `open()`, `stat()`, `access()`, or `realpath()` on watched mounts.
3. **Hard `50 ms` Fail-Closed Deadline (`KIRA_SIP_DEADLINE_NS`):**
   - Every incoming `FAN_*_PERM` event is stamped with `clock_gettime(CLOCK_MONOTONIC)` on dequeue.
   - Because `FS_IOC_MEASURE_VERITY` is `O(1)` and the entitlement/signature table is pre-loaded in the `64 KiB` `mlock()` slab, typical auth latency is `< 40 µs`.
   - If any event exceeds `50 ms` (e.g., degraded storage I/O on first header `pread`) or fails verification (`ENODATA` when `KIRA_CSR_ALLOW_UNSIGNED_VERITY` is unset), the gatekeeper immediately writes `FAN_DENY` (fail-closed) and emits a compact audit entry.
4. **Swap-Thrash Immunity (`mlock()` + Priority):**
   - The `64 KiB` arena and worker thread stack (`16 KiB`) are pinned with `mlock()` so `kswapd` / memory pressure on `2 GiB` hardware cannot page out the gatekeeper while a process is blocked in VFS waiting for a `FAN_ALLOW`/`FAN_DENY` response.
   - The worker runs at `nice(-10)` (never `SCHED_FIFO` 99, avoiding starving kernel threads on dual-core).
5. **Supervisor Watchdog Against Catastrophic Freeze:**
   - Because Linux `fanotify` lacks a kernel-enforced `es_message_t.deadline`, the `kira-core` main supervisor polls `ctx->heartbeat_ns` every `250 ms`. If 2 consecutive ticks (`500 ms`) pass without progress, the supervisor **closes `fan_fd`** (immediately unblocking all kernel waiters rather than deadlocking the machine), logs a critical SIPGate fault, and leaves **Layer 1 (Landlock + `dm-verity`/`fs-verity` kernel keyring)** enforcing baseline integrity until `kira-core` respawns the worker.

---

## 4. Adversarial Self-Q&A

### Q1: `fs-verity` allows `rename()`, `unlink()`, and xattr/mode edits. Can an attacker swap a verified binary on disk or exploit OverlayFS to bypass `Kira-SIPGate`?
**Answer:** No, if Layer 1 and Layer 2 are coupled properly. First, `Kira-SIPGate` never re-opens by pathname: it runs `FS_IOC_MEASURE_VERITY` directly on the kernel-supplied `meta->fd` (the exact inode being executed), eliminating path-based TOCTOU swaps. Second, `fs-verity` rejects any in-place write or `truncate()` with `EPERM` and re-verifies every 4 KiB page on page-in, preventing post-open tampering. Third, to stop directory-level `rename`/`unlink` replacement of system binaries, `kira-init` applies Landlock rules denying `LANDLOCK_ACCESS_FS_REMOVE_FILE`, `LANDLOCK_ACCESS_FS_REFER`, and `LANDLOCK_ACCESS_FS_WRITE_FILE` on SIP-protected directories (and mounts `/system` read-only via `dm-verity`). Finally, because Landlock treats OverlayFS upper/lower/merged hierarchies separately, KiraOS must apply Landlock rules to the explicit mount namespace paths and mark the underlying superblock/mount with `fanotify` rather than assuming OverlayFS rule inheritance.

### Q2: On a 2-core, 2 GiB laptop under heavy `kira-ai` or browser memory pressure, could `Kira-SIPGate` deadlock the OOM killer or stall frame pacing in `kira-wm`?
**Answer:** That is the single highest operational risk of synchronous `fanotify` gating. Mitigation is four-fold: (1) `kira-wm`, `kira-ai`, and `kira-core` hot paths do not call `execve()` per frame, so `FAN_OPEN_EXEC_PERM` adds `0 µs` to steady-state 60 Hz rendering; (2) the `64 KiB` arena and worker stack are `mlock()`-pinned so `kswapd` cannot fault out the gatekeeper during OOM; (3) `kira-init` and OOM/recovery binaries are placed on `FAN_MARK_IGNORED_MASK` so they never wait on `kira-core`; and (4) the `500 ms` supervisor watchdog closes `fan_fd` if the worker ever stalls, trading a transient fail-open of Layer 2 (while Layer 1 Landlock + kernel `.fs-verity` keyring remain active) over a hard dual-core kernel freeze.

### Q3: Does `fanotify` + `fs-verity` actually achieve macOS SIP/AMFI parity for `task_for_pid`, `dyld` injection, and anonymous `memfd` execution?
**Answer:** **No—by itself, `fanotify` is strictly a VFS hook and cannot intercept non-VFS attack vectors.** Specifically, `fanotify` cannot block `ptrace(2)`, `process_vm_readv(2)`, `LD_PRELOAD` via already-allowed libraries, or fileless `memfd_create()` + `fexecve()`. Claiming `fanotify` alone equals macOS SIP/AMFI would be a dangerous illusion. `Kira-SIPGate` therefore treats `fanotify` strictly as the *VFS/exec verification layer* and mandates three kernel companions configured by `kira-init`: (1) `kernel.yama.ptrace_scope=2` (`CSR_ALLOW_TASK_FOR_PID` equivalent), (2) Landlock ABI v6+ `LANDLOCK_SCOPE_SIGNAL` and `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` (cross-domain IPC/signal isolation), and (3) `vm.memfd_noexec=2` + `PR_SET_MDWE` (blocking fileless anonymous execution).

---

## 5. Calibrated Peer-Reward Score & Verdict

| Rubric Dimension | Max | Score | Rationale |
| :--- | :---: | :---: | :--- |
| **1. Architectural Fit & Footprint** | 20 | **18** | Zero new binaries, `0 B` static `.bss`, `~22 KiB` `.text`, `64 KiB` `mlock()` slab fits well inside `2.376 MiB` headroom. |
| **2. Live-Internet Grounding (2025–2026)** | 20 | **18** | Verified against macOS Tahoe 26/26.4 advisories, XNU `csr_config_t`, ES `deadline`, Linux 6.14 `FAN_PRE_ACCESS`, Landlock ABI v6–v10, and `fs-verity`. |
| **3. Dual-Core Deadlock & Security Resilience** | 20 | **15** | Strong `FMODE_NONOTIFY` + `mlock()` + `50 ms` `FAN_DENY` + `500 ms` watchdog, but Linux `fanotify` still lacks a native kernel-enforced per-event deadline like macOS ES. |
| **4. Cross-OS Compatibility Value** | 20 | **16** | Directly enables macOS `.app`/iOS `.ipa` AMFI/entitlement & SIP semantics on Linux, honestly scoped with Yama + Landlock + `vm.memfd_noexec` companions. |
| **5. Implementation Readiness & Testability** | 20 | **15** | Clean C11 design, but requires `CAP_SYS_ADMIN` for `fanotify`, Landlock ABI fallback logic (`v6` on 6.12 LTS -> `v10` on 7.2), and depends on `Kira-CapGate` (V4) landing first. |
| **Total** | **100** | **82** | **Verdict: `BUILD_NEXT`** (Queue immediately after Wave 40 `#1 V4 Kira-CapGate` so Landlock/capability primitives and `kira-core` supervisor watchdog are shared.) |

# KiraOS v0.1.0-alpha — Wave 41 Live-Internet Research (Study 104)
## N167: `Kira-iOSLink` — Clean-Room iOS `.ipa` ARM64/ARM64e `dyld4` Loader, PAC/BTI Handling & UIKit-to-Wayland Bridge

- **Researcher Role:** Cross-OS Researcher N167 (`Kira-iOSLink`)
- **Date:** 2026-12-12
- **Architectural Baseline:** KiraOS v0.1.0-alpha (`1,703,048 B` / `1.624 MiB` combined across 6 pure-C11 binaries; `2.376 MiB` headroom under `4.000 MiB` cap; `0 B` new static `.bss`; `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie`; dual-core x86_64/ARM64 `2–4 GiB` RAM)
- **Peer-Reward Score:** **68.0 / 100** — **Verdict: `DEFER`** *(harvest shared Mach-O `dyld4` chained-fixups parser into macOS `.app` loader first; defer full iOS UIKit/SwiftUI runtime)*

---

## 1. Live-Internet Technical Findings (2024–2026)

### 1.1 iOS `.ipa` ARM64/ARM64e Mach-O `dyld4` & Chained Fixups
- **Mandatory `LC_DYLD_CHAINED_FIXUPS` Replacement of `LC_DYLD_INFO`:** Since iOS 14/15+, Apple's `dyld4` replaced opcode-based `LC_DYLD_INFO` rebase/bind streams and lazy binding (`__DATA,__la_symbol_ptr`) with self-referential pointer chains encoded under `LC_DYLD_CHAINED_FIXUPS` and symbol exports moved to `LC_DYLD_EXPORTS_TRIE` ([llios Chained Fixups](https://github.com/qyang-nj/llios/blob/main/dynamic_linking/chained_fixups.md), [Kanxue 2026 iOS Hook & PAC Guide](https://bbs.kanxue.com/thread-291522.htm)).
- **Binary Wire Format:** The `LC_DYLD_CHAINED_FIXUPS` payload begins with a 28-byte (`0x1c`) `dyld_chained_fixups_header` (`fixups_version == 0`, `starts_offset`, `imports_offset`, `symbols_offset`, `imports_count`, `imports_format`, `symbols_format`), followed by `dyld_chained_starts_in_image` and per-segment `dyld_chained_starts_in_segment` arrays indexing the first fixup offset per memory page ([Apple dyld `fixup-chains.h`](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/fixup-chains.h), [Shell-Storm Mach-O Format](http://www.shell-storm.org/formats/macho.html)).
- **Pointer Formats for ARM64 vs ARM64e:** In Apple's `dyld4` `Loader.cpp`, `fixupPage()` dispatches by `pointer_format`: `DYLD_CHAINED_PTR_64` (`2`) and `DYLD_CHAINED_PTR_64_OFFSET` (`6`) for standard `arm64` apps, versus `DYLD_CHAINED_PTR_ARM64E` (`1`), `DYLD_CHAINED_PTR_ARM64E_USERLAND` (`9`), and `DYLD_CHAINED_PTR_ARM64E_USERLAND24` for PAC-authenticated `arm64e` pointers (`__auth_got`, 8-byte stride, `auth == 1`, `bind == 0/1`) ([Apple dyld `Loader.cpp`](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)).
- **FairPlay DRM (`LC_ENCRYPTION_INFO_64`) Across Main Binary & Frameworks:** App Store `.ipa` bundles encrypt the `__TEXT` segment of both the main Mach-O executable and embedded `Frameworks/*.framework/*` binaries, flagging `LC_ENCRYPTION_INFO_64.cryptid == 1` (or `2` for Core ML `CRYPTID_MODEL_ENCRYPTION`), with per-user license material stored in `SC_Info/*.sinf` and `*.supf` decrypted only by Apple's `fairplayd`/kernel path (`vm_map_apple_protected`). Clean-room static or runtime loaders must verify `cryptid == 0` on every Mach-O slice and embedded framework ([OWASP MASTG-TECH-0158](https://mas.owasp.org/MASTG/techniques/ios/MASTG-TECH-0158/), [MobHunt iOS Decryption Docs](https://github.com/ivRodriguezCA/MobHunt/blob/main/docs/ios-decryption.md), [FairPlayed](https://github.com/morzelowski/FairPlayed)).

### 1.2 PAC / BTI & 16 KiB Page Alignment on Linux ARM64 and x86_64
- **Linux AArch64 PAC/BTI Kernel ABI:** Linux advertises ARMv8.3-A pointer authentication via `HWCAP_PACA` (address auth) and `HWCAP_PACG` (generic auth) and assigns random per-process keys (`APIAKey`, `APIBKey`, `APDAKey`, `APDBKey`, `APGAKey`) at `exec()`, re-initializable via `prctl(PR_PAC_RESET_KEYS, ...)` ([Linux Kernel Pointer Authentication Docs](https://docs.kernel.org/arch/arm64/pointer-authentication.html)). With a 48-bit virtual address space, PAC occupies `55 - 48 = 7` upper bits (queryable via `NT_ARM_PAC_MASK`), and HINT-space PAC/BTI instructions degrade cleanly to NOPs on non-PAC ARM64 cores ([Arm Community PAC & BTI Enablement](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/enabling-pac-and-bti-on-aarch64)).
- **Asymmetry of Apple `arm64e` PAC vs Linux PAC:** Apple's `arm64e` ABI uses non-HINT ARMv8.3-A signing/auth instructions (`BLRAA`, `RETAA`, `LDRAA`, `PACDA`) and Apple-specific signing diversifiers (`dyld_chained_ptr_arm64e_auth_bind`). On Linux ARM64 CPUs lacking `HWCAP_PACA`, non-HINT PAC instructions raise `SIGILL`; on x86_64 hosts, running any ARM64 iOS Mach-O requires an ARM64-to-x86_64 translator (the inverse of FEX-Emu/Box64).
- **16 KiB vs 4 KiB Page Size Boundary (FEX / Box64 / Asahi Lessons):** Apple Silicon / iOS strictly uses 16 KiB pages (`vm_page_shift = 14`), whereas standard Linux x86_64 and most Linux ARM64 kernels use 4 KiB pages. In the x86-on-Apple-Silicon direction (FEX-Emu on Fedora Asahi Remix), 4 KiB guest assumptions break on 16 KiB host kernels, requiring a `muvm` 4 KiB microVM workaround ([Fedora Project FEX Change](https://fedoraproject.org/wiki/Changes/FEX), [FEX-Emu Discussion #3267](https://github.com/FEX-Emu/FEX/discussions/3267)). Crucially, **the inverse direction (16 KiB iOS Mach-O on a 4 KiB Linux host) is strictly compatible**: every 16 KiB-aligned segment boundary is naturally 4 KiB-aligned (`16384 % 4096 == 0`), so `mmap()`/`mprotect()` W^X transitions succeed without a microVM, provided the loader enforces `0x4000` virtual-address alignment and never collapses `LC_SEGMENT_64` protections across 16 KiB boundaries.

### 1.3 Existing Compatibility Layers & UIKit / SwiftUI Bridging to Wayland
- **touchHLE (v0.3.0, Oct 2026):** High-level emulator written in Rust (MPL-2.0) replacing `Foundation`, `UIKit`, `OpenGL ES`, and `OpenAL` for 32-bit iPhone OS 2.x–iOS 4.0.x apps (now including iPad 768×1024 mode). Crucially, the maintainers permanently scoped out 64-bit iOS (GitHub issue #181) due to the exponential growth of modern UIKit, Swift, and Metal surfaces ([touchHLE GitHub](https://github.com/touchHLE/touchHLE), [touchHLE Overview](https://www.opensourcealternatives.to/item/touchhle), [touchHLE Wikipedia](https://en.wikipedia.org/wiki/TouchHLE)).
- **Darling (GPLv3):** Fully userspace (since 2022) Darwin/macOS translation layer on Linux x86_64 using Cocotron, Apportable Foundation, and GNUstep. As of 2025–2026, macOS GUI support remains experimental, ARM64 support is ongoing, and iOS `UIKit` support remains an unfulfilled long-term goal ([Darling Overview](https://unms.jibbajabba.uk.com/applet-k83449k-darling-software/), [Cider iOS-on-Android Paper](https://www.researchgate.net/publication/262249623_Cider_Native_Execution_of_iOS_Apps_on_Android)).
- **UIKit / SwiftUI -> Wayland Impedance Mismatch:** iOS apps run a `CFRunLoop` + `CADisplayLink` main thread driving an Objective-C `UIView` / CoreAnimation `CALayer` retained render tree (or SwiftUI's opaque `AttributeGraph` diffing into `UIKitCore`/Metal). Bridging this cleanly to `kira-wm` (Wayland) requires: (1) multiplexing `CFRunLoopSource` / `CFRunLoopTimer` onto Linux `epoll` + `timerfd` + `eventfd`, (2) mapping `CADisplayLink` to Wayland `wl_surface.frame` callbacks, (3) compositing `CALayer` surfaces into `wl_shm` / DMA-BUF buffers with `xdg_toplevel` lifecycle states (`UIApplicationStateActive` / `Background`), and (4) translating Wayland pointer/touch events into `UITouch` / `UIEvent` hit-testing.

---

## 2. Cross-OS Comparison: iOS `.ipa` vs macOS `.app` vs Android `.apk`

| Dimension | iOS `.ipa` (`dyld4` / UIKit) | macOS `.app` (`dyld4` / AppKit) | Android `.apk` (ART / Binder) |
| :--- | :--- | :--- | :--- |
| **Package & Binary Format** | ZIP `.ipa` -> `Payload/*.app` + ARM64/ARM64e Mach-O (`LC_DYLD_CHAINED_FIXUPS`) | `.app` bundle + Universal Fat Mach-O (`x86_64` + `arm64`/`arm64e`) | ZIP `.apk` -> DEX bytecode (ART AOT/JIT) + ELF `.so` (`arm64-v8a`/`x86_64`) |
| **DRM / Code-Signing Gate** | **Hard blocker:** App Store FairPlay (`LC_ENCRYPTION_INFO_64.cryptid == 1`, `SC_Info/*.sinf`) | Generally unencrypted Mach-O (`cryptid == 0`); Gatekeeper/notarization is policy-only | Unencrypted DEX/ELF; APK Signature Scheme v2/v3 verifiable clean-room |
| **CPU & Page Alignment** | ARM64/ARM64e only; 16 KiB pages (maps cleanly onto 4 KiB Linux host) | x86_64 native on x86_64 KiraOS; 4 KiB (x86_64) / 16 KiB (ARM64) | Dual-arch native ELF or arch-independent DEX bytecode |
| **System Framework Surface** | Closed `dyld_shared_cache` (`UIKitCore`, `SwiftUI`/`AttributeGraph`, `Metal`, `libobjc`, `libswiftCore`) | Closed `AppKit`/`Cocoa`, but POSIX/CLI/BSD/OpenGL/Vulkan subsets are huge and immediately useful | Open-source AOSP (`libart`, `SurfaceFlinger`, `Binder` via Waydroid/LXC) |
| **Event Loop & Display Bridge** | `CFRunLoop` + `CADisplayLink` -> `epoll` + `wl_surface.frame`; touch-first `UIResponder` | `NSRunLoop` / `CFRunLoop` -> `epoll`; desktop mouse/keyboard `NSWindow` matches `kira-wm` | Android `Looper` (`epoll`-native!) + `Choreographer` -> Wayland (`Waydroid`) |
| **KiraOS v0.1.0-alpha Viability** | **Low** for commercial `.ipa` (FairPlay + UIKit/SwiftUI wall); **High** for shared `dyld4` loader code | **Medium-High** (CLI/Mach-O/POSIX first, then AppKit/Metal->Vulkan) | **High** (AOSP/ART/Binder open-source stack, native `epoll`) |

---

## 3. Pure-C11 Clean-Room Design: `N167 Kira-iOSLink`

To respect KiraOS's strict 6-binary architecture, `Kira-iOSLink` is designed as a **zero-static-`.bss` library slice** linked into `kira-pkg` (IPA inspection & FairPlay gate) and `kira-core` / `kira-wm` (Mach-O `dyld4` loader, `CFRunLoop`-over-`epoll`, and minimal `CALayer`->Wayland surface bridge), targeting **decrypted/developer/clean-room ARM64 Mach-O `.ipa` binaries (`cryptid == 0`)**.

### 3.1 Footprint, Memory & Security Budget
- **New Static `.bss`:** **`0 B`** (all state lives in a single `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` `struct kira_ios_ctx` arena passed explicitly by pointer).
- **`.text` + `.rodata` Budget:** **`28,672 B` (`28.0 KiB`)** total across 4 C11 translation units (`ios_ipa_gate.c`: 6 KiB, `ios_dyld4_chain.c`: 10 KiB, `ios_pac_page.c`: 4 KiB, `ios_uikit_wl.c`: 8 KiB) — consuming only **1.18%** of the `2.376 MiB` binary headroom.
- **Runtime RAM Budget:** **`<= 12 MiB` bounded slab** per sandboxed `.ipa` process (64 KiB loader metadata arena + 4 MiB `wl_shm` double-buffered 720p/1080p surface + bounded Mach-O segment mappings), fitting comfortably inside `2–4 GiB` target hardware.
- **Hardening:** Compiled with `-std=c11 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie`, Landlock filesystem confinement to the unpacked `.ipa` container root, and `seccomp-bpf` syscall filtering.

### 3.2 Fail-Closed FairPlay `cryptid` & Mach-O Validation Pipeline
```c
/* Pure-C11 clean-room structures (0 B static .bss) */
#define KIRA_IOS_PAGE_SIZE      16384u  /* 16 KiB iOS/Apple Silicon granule */
#define KIRA_LC_SEGMENT_64      0x19u
#define KIRA_LC_ENCRYPTION_64   0x2Cu   /* LC_ENCRYPTION_INFO_64 */
#define KIRA_LC_DYLD_FIXUPS     0x80000034u

typedef enum {
    KIRA_IOS_OK = 0,
    KIRA_IOS_ERR_FAIRPLAY_ENCRYPTED = -10, /* cryptid != 0 -> fail closed */
    KIRA_IOS_ERR_UNSUPPORTED_PAC    = -11, /* arm64e on non-PAC / x86_64 host */
    KIRA_IOS_ERR_BAD_ALIGNMENT      = -12, /* segment not 16 KiB aligned */
    KIRA_IOS_ERR_BOUNDS             = -13
} kira_ios_rc_t;
```
1. **Recursive `.ipa` Manifest & FairPlay Audit (`ios_ipa_gate.c`):** Iterates the main executable from `Payload/*.app/Info.plist` (`CFBundleExecutable`) **and** every Mach-O under `Frameworks/*.framework/` and `PlugIns/`. If any load command `LC_ENCRYPTION_INFO_64` (or `LC_ENCRYPTION_INFO`) reports `cryptid != 0`, `Kira-iOSLink` immediately aborts with `KIRA_IOS_ERR_FAIRPLAY_ENCRYPTED` and zero partial mappings (fail-closed; no DRM circumvention).
2. **16 KiB Page Alignment & W^X Segment Mapper (`ios_pac_page.c`):**
   - Validates `fileoff`, `filesize`, `vmaddr`, and `vmsize` against overflow and `KIRA_IOS_PAGE_SIZE` (`0x4000`) alignment.
   - Maps `__PAGEZERO` as `PROT_NONE | MAP_PRIVATE | MAP_ANONYMOUS` to trap null dereferences.
   - Maps `__TEXT` (`PROT_READ | PROT_EXEC`), `__DATA_CONST` (temporarily `PROT_READ | PROT_WRITE` during fixups, then locked to `PROT_READ` via `mprotect`), and `__DATA` (`PROT_READ | PROT_WRITE`, strictly non-executable).
   - Works identically on 4 KiB and 16 KiB Linux kernels since `16384` is an exact multiple of `4096`.
3. **`dyld4` Chained Fixups & PAC Gate (`ios_dyld4_chain.c`):**
   - Walks `dyld_chained_fixups_header` -> `dyld_chained_starts_in_image` -> `dyld_chained_starts_in_segment` using strict bounds checks against `linkedit_size`.
   - Resolves `DYLD_CHAINED_PTR_64` and `DYLD_CHAINED_PTR_64_OFFSET` directly against KiraOS's clean-room shim symbol table.
   - For `arm64e` (`DYLD_CHAINED_PTR_ARM64E_USERLAND*`): checks `getauxval(AT_HWCAP) & HWCAP_PACA`. If hardware PAC is present on an ARM64 KiraOS host, authenticates/re-signs bound pointers under the Linux process key (`PR_PAC_RESET_KEYS` isolated); if absent (older ARM64 or x86_64 without an ARM64 binary translator), fails closed with `KIRA_IOS_ERR_UNSUPPORTED_PAC` rather than silently stripping signatures into broken `BLRAA`/`RETAA` traps.
4. **Minimal `CFRunLoop` & `UIWindow` -> `kira-wm` Wayland Bridge (`ios_uikit_wl.c`):**
   - Implements a bounded `epoll` loop (`kira_runloop_t` inside the arena) unifying Wayland display `fd`, `timerfd` (`NSTimer`), and `eventfd` (`dispatch_async` main queue).
   - Maps `UIWindow` / root `CALayer` backing store to a `kira-wm` `xdg_toplevel` + `wl_shm` double buffer, pacing `CADisplayLink` callbacks to `wl_surface.frame` and routing Wayland `wl_pointer`/`wl_touch` coordinates into `UIEvent` dispatch.

---

## 4. Adversarial Self-Q&As

### Q1: Why not silently strip PAC bits (`XPACI`) on `arm64e` binaries so they run on non-PAC Linux ARM64 CPUs?
**A:** Stripping PAC metadata during `LC_DYLD_CHAINED_FIXUPS` resolution only fixes data pointers in `__auth_got`; it does **not** rewrite the non-HINT ARMv8.3-A machine instructions (`BLRAA`, `RETAA`, `LDRAA`, `PACIA`) already compiled into `__TEXT`. On a Linux ARM64 CPU without `HWCAP_PACA`, executing those instructions triggers an immediate `SIGILL`. Therefore, `Kira-iOSLink` must fail closed (`KIRA_IOS_ERR_UNSUPPORTED_PAC`) unless the host advertises `HWCAP_PACA` (or the `.ipa` contains a non-PAC `arm64` slice).

### Q2: Since 99%+ of consumer App Store `.ipa` files have `LC_ENCRYPTION_INFO_64.cryptid == 1`, doesn't failing closed make `Kira-iOSLink` useless for normal users?
**A:** Yes — for encrypted App Store `.ipa` files, fail-closed is both legally mandatory (avoiding FairPlay DRM circumvention) and technically unavoidable without Apple's `fairplayd` + hardware keys. That reality is precisely why building a full iOS UIKit/SwiftUI runtime in KiraOS v0.1.0-alpha has poor ROI compared to macOS `.app` (where Mach-O binaries are unencrypted) and Android `.apk` (where AOSP/ART/Waydroid are open-source). `Kira-iOSLink`'s real near-term value is **code reuse**: its `dyld4` chained-fixups parser and 16 KiB segment mapper serve KiraOS's macOS `.app` loader directly.

### Q3: How does a 16 KiB iOS Mach-O behave on a 4 KiB Linux kernel if an app calls `vm_page_size` or performs `mmap` with 16 KiB assumptions?
**A:** Mapping 16 KiB-aligned Mach-O segments onto a 4 KiB Linux host succeeds cleanly (`16384 % 4096 == 0`), avoiding the FEX-on-Asahi `muvm` problem. However, guest code that queries `getpagesize()` / `vm_page_size` and expects `16384` — or maps anonymous buffers assuming 16 KiB guard pages — must see `16384` from `Kira-iOSLink`'s Darwin syscall shim, and the shim's `mmap` wrapper must round guest lengths up to `16384` so guard-page placement matches iOS semantics.

---

## 5. Calibrated Peer-Reward Score & Verdict

| Rubric Dimension | Weight | Score | Rationale |
| :--- | :---: | :---: | :--- |
| **Architectural & Security Rigor** | 25 | **21.0** | Clean-room C11 `dyld4` chained-fixups parser, strict `cryptid == 0` fail-closed across main binary + frameworks, W^X 16 KiB-aligned mapping, `0 B` `.bss`, Landlock/seccomp. |
| **v0.1.0-alpha End-User Utility** | 25 | **11.0** | FairPlay DRM blocks App Store `.ipa` files; modern `UIKitCore`/`SwiftUI`/`AttributeGraph` + `dyld_shared_cache` requires multi-year HLE (cf. `touchHLE` scoping out 64-bit iOS). |
| **Footprint & Resource Discipline** | 20 | **17.0** | `28.0 KiB` `.text` (1.18% of `2.376 MiB` headroom), `0 B` `.bss`, `<= 12 MiB` bounded runtime arena fits `2–4 GiB` dual-core targets. |
| **Cross-OS Synergy (macOS `.app`)** | 15 | **12.0** | ~75% of `ios_dyld4_chain.c`, `ios_pac_page.c`, and `CFRunLoop`-over-`epoll` is directly reusable for KiraOS's macOS `.app` loader. |
| **Maintenance & ABI Risk** | 15 | **7.0** | High churn in Apple private frameworks, `arm64e` PAC ABI, and Swift runtime; x86_64 hosts additionally need an ARM64 translator. |
| **Total** | **100** | **68.0** | **Verdict: `DEFER`** |

### Recommendation
**`DEFER` `N167 Kira-iOSLink` as a standalone iOS app runtime.** Extract and share the `14 KiB` Mach-O `LC_DYLD_CHAINED_FIXUPS` + `LC_ENCRYPTION_INFO_64` fail-closed parser and `CFRunLoop`-over-`epoll` bridge into KiraOS's higher-leverage **macOS `.app` loader** first, and revisit iOS `.ipa` UIKit/SwiftUI HLE only after KiraOS has a mature Objective-C/Swift/Metal->Vulkan foundation.

# Study 104 — N168 (`Kira-SpringBoard`): Clean-Room App Lifecycle, Bounded Live Activity IPC, and Hardware-Attested Keyring for KiraOS v0.1.0-alpha

- **Researcher ID:** N168 (`Kira-SpringBoard`)
- **Wave / Study:** Wave 41 Live-Internet Research (Study 104)
- **Date:** 2026-12-12
- **Target Baseline:** KiraOS v0.1.0-alpha (`6` pure-C11 binaries, `1,703,048 B` / `1.624 MiB` of `4.000 MiB` hard cap, `0 B` static `.bss` policy, `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie`, dual-core x86_64/ARM64 `2–4 GiB` RAM)

---

## 1. Live-Internet Technical Findings (2025–2026)

### 1.1 iOS SpringBoard, `FrontBoardServices`, and `RunningBoard` Lifecycle Architecture
Modern iOS separates visual shell hosting (`SpringBoard`), scene-lifecycle coordination (`FrontBoardServices`), and process resource/priority enforcement (`runningboardd` / `RunningBoardServices`) across distinct XPC boundaries:
- **Five-State Scene Lifecycle:** Apps transition through `Not Running -> Inactive -> Active -> Background -> Suspended`, with multi-window scene sessions mediated via `UIScene` / `SceneDelegate` ([iOS App Lifecycle: A Deep Dive, Feb 2025](https://medium.com/@adarsh.ranjan/ios-app-lifecycle-a-deep-dive-d46aec391f2a)).
- **Assertion-Driven Process Priority & Freezing:** Runtime traces show `SpringBoard` resolving process handles through `RunningBoardServices` and acquiring scoped assertions (e.g., `com.apple.frontboard.visibility`, `ForegroundActive`, and GPU priority `"allow"`) from `runningboardd` ([FrontBoard / RunningBoard Runtime Trace](https://github.com/microsoftconnect/ms-intune-app-sdk-ios/issues/137)). When a foreground scene yields, `runningboardd` drops assertions and moves unasserted helper processes into the `IDLE` jetsam band so they become eligible for the kernel freezer rather than remaining pinned by leaked XPC boost messages ([WebKit RunningBoard Priority & Jetsam Trac](https://trac.webkit.org/timeline?from=2020-12-11T15%3A38%3A50-08%3A00&precision=second)).
- **Hard Wall-Clock Scene Watchdog:** `SpringBoard` enforces strict real-time deadlines on scene launch and update transitions (e.g., `10.00 s` wall-clock allowance), terminating wedged processes with `0x8badf00d` (`scene-update watchdog transgression`) so a frozen client never stalls the compositor ([Apple Developer Forums: SpringBoard Watchdog](https://developer.apple.com/forums/thread/88529)).

### 1.2 ActivityKit Live Activities & Dynamic Island IPC (iOS 26 / iOS 27 / macOS 27.3+)
- **Two-Target Declarative Split:** ActivityKit splits static metadata (`ActivityAttributes`) from mutable state (`ContentState`, wrapped in `ActivityContent(state:staleDate:relevanceScore:)`) and executes rendering in a separate sandboxed Widget Extension rather than the host app process ([Apple Developer Documentation: Displaying live data with Live Activities](https://developer.apple.com/documentation/activitykit/displaying-live-data-with-live-activities), [SwiftUI Live Activities, July 2026](https://www.youtube.com/watch?v=mFJS-iFFF0c)).
- **Multi-Surface Expansion (2025–2026):** ActivityKit now spans `iOS 16.1+`, `iPadOS 16.1+`, `Mac Catalyst 16.1+`, and `macOS 27.3+` ([Apple Developer Documentation: ActivityKit](https://developer.apple.com/documentation/activitykit)). At WWDC26, Apple expanded Dynamic Island compact and minimal presentations to both portrait and landscape (introducing `isDynamicIslandLimitedInWidth` for narrow landscape slots), added edge-to-edge StandBy tinting at 200% scale, standardized `supplementalActivityFamilies([.small])` for Apple Watch Smart Stack and CarPlay, and used `LiveActivityIntent` for interactive controls without foregrounding the host app ([WWDC26: Live Activities essentials](https://www.youtube.com/watch?v=Wco2do-tfI4)).
- **Rate Limiting & Push Decoupling:** Frequent updates require explicit `NSSupportsLiveActivitiesFrequentUpdates` opt-in, and remote updates arrive via ActivityKit push tokens so backgrounded apps do not need persistent wake assertions ([Apple Developer Documentation: ActivityKit](https://developer.apple.com/documentation/activitykit)).

### 1.3 Android 16 SystemUI Live Updates & Anti-Abuse Constraints
- **Promoted Notifications Without `RemoteViews`:** Android 16 (API 36, Baklava) introduces promoted Live Update notifications rendered by `SystemUI` at the top of the notification shade, on the Lock Screen, and as a status-bar chip ([Android Developers: Create live update notifications, Dec 2026](https://developer.android.com/develop/ui/compose/notifications/live-update)).
- **Strict Declarative Guardrails:** To qualify for promotion, an app must hold `android.permission.POST_PROMOTED_NOTIFICATIONS`, set `FLAG_ONGOING_EVENT` and `setRequestPromotedOngoing`, and use only system-rendered templates (`Standard`, `BigTextStyle`, `CallStyle`, `ProgressStyle` with segments/points/tracker icons, or `MetricStyle`). Crucially, Android 16 **forbids `customContentView` (`RemoteViews`)** on promoted Live Updates to block untrusted layout injection into `SystemUI` ([Android Developers: Create live update notifications](https://developer.android.com/develop/ui/compose/notifications/live-update), [Jetpack Core Releases](https://developer.android.com/jetpack/androidx/releases/core)).

### 1.4 Apple Secure Enclave vs. Android StrongBox/KeyMint vs. Linux TPM 2.0 & Kernel Keyring
- **Apple Secure Enclave Hardware Attestation:** On managed or ACME attestation requests, the OS requests a hardware-bound attested key and a signed hardware attestation with a freshness nonce from the Secure Enclave ([Apple Platform Security: Attestation process security, Jan 2026](https://support.apple.com/guide/security/attestation-process-security-sec97eb9e2f2/web)). The attestation binds logic board identifiers, the attested public key, and boot-time software measurements stored in hardware registers (`sepOS`, LLB Image4 manifest, and OS Image4 manifest), backed by a dedicated isolated processor, Memory Protection Engine, fused UID, and encrypted Secure Storage Component ([TechTarget: Secure Enclave vs. TPM vs. HSM, July 2026](https://www.techtarget.com/news/Secure-Enclave-vs-TPM-vs-HSM-What-IT-should-know/848185/)).
- **Android 16 KeyMint & RKP-Only Attestation:** Android's `IKeyMintDevice` HAL explicitly classifies key storage into three `SecurityLevel` tiers: `Software (0)`, `TrustedEnvironment (1)` (ARM TrustZone TEE), and `StrongBox (2)` (dedicated secure element) ([AOSP Android 16 Security HAL README](https://android.googlesource.com/platform/hardware/interfaces/+show/android16-release/security/README.md), [AOSP Key and ID Attestation, Dec 2026](https://source.android.com/docs/security/features/keystore/attestation)). For devices launching with Android 16, factory-injected attestation keys are phased out in favor of **RKP-only** (Remote Key Provisioning) short-lived X.509 attestation chains bound to Verified Boot state and a backend freshness challenge ([Quarkslab: Bypassing Android Hardware Attestation, Aug 2026](https://blog.quarkslab.com/bypassing-android-hardware-attestation.html)).
- **Linux TPM 2.0 & Kernel Keyring (`trusted` / `encrypted` Keys):** The Linux kernel keyring natively provides `trusted` keys generated and sealed inside a hardware Trust Source (TPM 2.0 via persistent SRK handle e.g. `0x81000001`, OP-TEE, CAAM, or DCP) with optional PCR sealing and resealing across kernel updates (`keyctl update`), and `encrypted` keys as a universal kernel-AES fallback when no TPM is present; userspace sees only integrity-verified hex blobs, never plaintext key material ([Linux Kernel Documentation: Trusted and Encrypted Keys](https://docs.kernel.org/security/keys/trusted-encrypted.html)). Production Linux fleets increasingly rely on TPM 2.0 hardware attestation over `/dev/tpmrm0` to prove device provenance and replace static API secrets ([SecureW2: Best Practices for IoT Device TPM Attestation, Nov 2026](https://securew2.com/blog/linux-tpm-attestation)).

---

## 2. Cross-OS Comparison Matrix

| Dimension | iOS (`SpringBoard` + `RunningBoard` + Secure Enclave) | Android 16 (`SystemUI` + `ActivityManager` + StrongBox/KeyMint) | KiraOS `N168` (`kira-wm` + `kira-core` + TPM2/Keyring) |
| :--- | :--- | :--- | :--- |
| **Shell / Compositor Host** | `SpringBoard` + `BackBoard` / `WindowServer` | `SystemUI` + `SurfaceFlinger` | `kira-wm` (Aluminium-OS pure-C11 compositor; no 7th binary) |
| **App Lifecycle Broker** | `runningboardd` + `FrontBoardServices` XPC assertions | `ActivityManagerService` + `oom_adj` + App Freezer (`cgroup.freeze`) | `kira-core` assertion table + Linux `cgroup v2` freezer + `oom_score_adj` |
| **Freeze / Watchdog Policy** | Aggressive background suspend; `0x8badf00d` 10 s scene watchdog | Cached-app freezer; ANR 5 s input / 10 s broadcast | Opt-in mobile/sandbox freeze + desktop-safe soft-throttle; 5 s/10 s `CLOCK_MONOTONIC` scene watchdog |
| **Live Surface IPC** | ActivityKit XPC -> sandboxed Widget Extension (SwiftUI) | Binder `NotificationManager` -> `SystemUI` (`ProgressStyle`, **no `RemoteViews`**) | `AF_UNIX` `SOCK_SEQPACKET` + `SO_PEERCRED` -> `kira-wm` declarative-only binary schema (`<= 2,048 B`) |
| **Interactive Controls** | `LiveActivityIntent` (App Intents) | `PendingIntent` action buttons | Whitelisted `uint32_t intent_id` dispatched back via `kira-core` |
| **Hardware Key Isolation** | Secure Enclave (`sepOS`, fused UID, MPE) | `IKeyMintDevice` (`Software=0`, `TEE=1`, `StrongBox=2`) | 3-tier `kira_sec_level_t`: `TPM2_HW=2` (`/dev/tpmrm0` + `trusted` key), `KERNEL_KEYRING=1` (`encrypted` key), `SOFTWARE=0` (`mlock`/`MADV_DONTDUMP`) |
| **Attestation Format** | Apple-signed Image4 + sepOS hardware attestation | X.509 cert chain (Android 16 RKP-only) + Verified Boot hash | TPM2 `TPM2_Quote` (PCR `0,2,4,7` + 32 B nonce) or signed tier-stamped `kira_attest_blob_t` |
| **Memory / Binary Overhead** | Tens of MiB across daemons & SwiftUI extensions | Hundreds of MiB across `system_server` + `SystemUI` (ART) | **`~38.9 KiB` `.text`**, **`0 B` static `.bss`**, **`128 KiB` fixed `mmap` RAM** |

---

## 3. Pure-C11 Clean-Room Design: `N168 Kira-SpringBoard`

### 3.1 Strict 6-Binary Placement (Zero New Binaries, Zero New `.so` Dependencies)
To preserve KiraOS's strict 6-binary architecture (`kira-init`, `kira-core`, `kira-wm`, `kira-ai`, `kira-net`, `kira-pkg`) and `libc.so.6`-only minimalism:
1. **`kira-core` (Lifecycle, Assertions & Enclave Broker):**
   - `src/core/sb_lifecycle.c`: Maintains per-process scene/visibility assertions, bridges foreground/background transitions to Linux `cgroup v2` (`cgroup.freeze`, `cpu.weight`) and `/proc/<pid>/oom_score_adj`, and enforces watchdog termination actions requested by `kira-wm`.
   - `src/core/sb_enclave_tpm.c`: Implements the 3-tier Keychain & hardware attestation service using direct Linux syscalls (`SYS_add_key`, `SYS_keyctl`) and minimal C11 big-endian marshaling over `/dev/tpmrm0` (the Linux kernel's in-kernel TPM 2.0 resource manager), eliminating `libtss2` (~2 MiB+) completely.
2. **`kira-wm` (Declarative Live Pill / Dynamic Island & Watchdog):**
   - `src/wm/sb_island_ipc.c`: Non-blocking `epoll`-driven `AF_UNIX` `SOCK_SEQPACKET` server (`/run/kira/springboard.sock`) verifying `SO_PEERCRED` (`pid`, `uid`, `gid`), validating fixed-size `kira_live_activity_msg_t` frames, and enforcing per-UID token-bucket rate limits.
   - `src/wm/sb_island_render.c`: Renders compact (leading/trailing pill around top-center menu bar), minimal (dual-activity badge), and expanded (progress segments, timer/chronometer, up to 2 intent buttons) cards using `kira-wm`'s existing 2D compositor pass. **Zero untrusted code, zero custom shaders, and zero `RemoteViews`-style arbitrary layouts ever execute inside `kira-wm`.**

### 3.2 `0 B` Static `.bss` & Exact `.text` / RAM Budget
Every runtime structure is allocated from two page-aligned `mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)` arenas initialized at daemon startup—enforcing **`0 B` new static `.bss`**.

| Component | Target Binary | Est. `.text` + `.rodata` | Static `.bss` | Fixed `mmap` RAM Slab |
| :--- | :--- | ---: | ---: | ---: |
| `sb_lifecycle.c` (assertions, cgroup freezer, watchdog sink) | `kira-core` | `9,728 B` (`9.5 KiB`) | `0 B` | `24 KiB` (64 proc slots + event ring) |
| `sb_enclave_tpm.c` (`keyctl` + raw `/dev/tpmrm0` + fallback vault) | `kira-core` | `11,776 B` (`11.5 KiB`) | `0 B` | `40 KiB` (4 KiB TPM IO + 16 KiB attest cache + 20 KiB `mlock` vault) |
| `sb_island_ipc.c` (`SOCK_SEQPACKET`, `SO_PEERCRED`, rate limiter) | `kira-wm` | `6,656 B` (`6.5 KiB`) | `0 B` | `32 KiB` (16 slots x `2,048 B` validated payloads) |
| `sb_island_render.c` (compact/minimal/expanded pill + watchdog) | `kira-wm` | `10,752 B` (`10.5 KiB`) | `0 B` | `32 KiB` (bounded icon/glyph scratch atlas) |
| **Total `N168` Addition** | **`kira-core` + `kira-wm`** | **`38,912 B` (`38.0 KiB`)** | **`0 B`** | **`128 KiB` (`0.125 MiB`)** |

- **Footprint Headroom Impact:** Combined 6-binary size moves from `1,703,048 B` (`1.624 MiB`) to **`1,741,960 B` (`1.661 MiB`)**, consuming only **`1.6%`** of the remaining `2.376 MiB` budget below the `4.000 MiB` hard cap.

### 3.3 Core Pure-C11 Data Contracts & Bounded IPC Protocol
```c
/* Bounded Live Activity IPC frame: strictly <= 2,048 B over AF_UNIX SOCK_SEQPACKET */
#define KIRA_SB_MAX_ACTIVITIES   16u
#define KIRA_SB_MAX_SEGMENTS      8u
#define KIRA_SB_MAX_INTENTS       2u
#define KIRA_SB_ICON_ID_BUILTIN   0x8000u /* Built-in SF/Material-style vector glyph IDs */

typedef enum {
    KIRA_ACT_OP_REQUEST = 1,
    KIRA_ACT_OP_UPDATE  = 2,
    KIRA_ACT_OP_END     = 3
} kira_act_op_t;

typedef struct {
    uint16_t weight_permille;   /* 0..1000 segment proportion */
    uint32_t rgba8888;          /* Theme-clamped segment color */
} kira_progress_seg_t;

typedef struct {
    uint32_t magic;             /* 'KSB1' = 0x4B534231u */
    uint16_t version;           /* 1 */
    uint16_t op;                /* kira_act_op_t */
    uint64_t activity_id;       /* Assigned by kira-wm on REQUEST */
    uint64_t stale_mono_ms;     /* CLOCK_MONOTONIC expiry (capped at now + 8h) */
    uint32_t relevance_score;   /* 0..1000 tie-breaker for Dynamic Island slot */
    uint16_t leading_icon_id;   /* Built-in glyph ID (no raw bitmaps over IPC) */
    uint16_t trailing_icon_id;
    uint16_t progress_permille; /* 0..1000 overall progress */
    uint8_t  segment_count;     /* <= KIRA_SB_MAX_SEGMENTS */
    uint8_t  intent_count;      /* <= KIRA_SB_MAX_INTENTS */
    uint8_t  flags;             /* bit0: chronometer_countdown, bit1: alert_pulse */
    uint8_t  reserved[3];
    kira_progress_seg_t segments[KIRA_SB_MAX_SEGMENTS];
    uint32_t intent_ids[KIRA_SB_MAX_INTENTS];
    char     compact_text[24];  /* NUL-terminated UTF-8, landscape-width safe */
    char     title[64];         /* Lock-screen / expanded header */
    char     subtitle[128];     /* Secondary status line */
    char     intent_labels[KIRA_SB_MAX_INTENTS][24];
} kira_live_activity_msg_t;     /* Total: 376 bytes (well under 2,048 B cap) */
```

- **Rate-Limiting & Anti-Abuse:** `kira-wm` tracks a per-`uid` token bucket (`1` token / `5,000 ms`, burst `3`; elevated to `1` token / `1,000 ms` only when `kira-core` grants `KIRA_CAP_FREQUENT_ACTIVITY`). Excess frames return `-EAGAIN` immediately without waking the compositor render thread.
- **Scene Watchdog (`CLOCK_MONOTONIC`):** Each focused surface registers a `scene_ping` deadline (`5,000 ms` on cold launch, `10,000 ms` on interactive scene commit). If missed, `kira-wm` emits a 32-byte `KIRA_WD_TIMEOUT` datagram to `kira-core`, which records a structured diagnostic (`KIRA_TERM_SCENE_WATCHDOG`) and offers a non-blocking "Force Quit / Wait" pill before terminating or freezing the cgroup.

### 3.4 Three-Tier Hardware Keyring & TPM 2.0 Attestation Mapping
```c
typedef enum {
    KIRA_SEC_SOFTWARE_MLOCK = 0, /* Fallback: mlock + MADV_DONTDUMP + MADV_WIPEONFORK */
    KIRA_SEC_KERNEL_KEYRING = 1, /* Linux add_key("encrypted") in kernel memory */
    KIRA_SEC_TPM2_HW        = 2  /* /dev/tpmrm0 + add_key("trusted") PCR-sealed */
} kira_sec_level_t;

typedef struct {
    uint32_t magic;             /* 'KATT' */
    uint8_t  sec_level;         /* Honest kira_sec_level_t — never spoofed */
    uint8_t  pcr_mask[3];       /* Active SHA-256 PCR bitmask (e.g. PCR 0,2,4,7) */
    uint8_t  nonce[32];         /* Caller-supplied freshness challenge */
    uint8_t  pubkey_sha256[32]; /* Attested key digest */
    uint16_t quote_len;         /* Raw TPMS_ATTEST + TPMT_SIGNATURE (<= 1,024 B) */
    uint16_t sig_alg;           /* TPM_ALG_ECDSA / SHA256 */
    uint8_t  quote_blob[1024];
} kira_attest_resp_t;
```
- **Tier 2 (`KIRA_SEC_TPM2_HW`):** At startup, `kira-core` probes `/dev/tpmrm0`. If available, per-app Keychain sealing keys are created via `syscall(SYS_add_key, "trusted", desc, "new 32 keyhandle=0x81000001 ...", ...)` so plaintext master keys never leave kernel/TPM memory. Hardware attestation calls `TPM2_Quote` over `/dev/tpmrm0` using a fixed 22-byte command header + 32-byte caller nonce + PCR selection (`0,2,4,7`), returning the raw TPM2-signed quote blob.
- **Tier 1 (`KIRA_SEC_KERNEL_KEYRING`):** On TPM-less x86_64/ARM64 hardware, `kira-core` transparently falls back to `add_key("encrypted", ...)` backed by a boot-session master key in the kernel keyring with strict `KEYCTL_SETPERM` UID isolation, while stamping `sec_level = KIRA_SEC_KERNEL_KEYRING` on every attestation response.
- **Tier 0 (`KIRA_SEC_SOFTWARE_MLOCK`):** Inside restricted containers/sandboxes where `add_key(2)` returns `-EPERM`/`-ENOSYS`, `kira-core` allocates a `20 KiB` `mmap` vault hardened with `mlock()`, `MADV_DONTDUMP`, `MADV_WIPEONFORK`, and `explicit_bzero()` on teardown, stamping `sec_level = KIRA_SEC_SOFTWARE_MLOCK`.

---

## 4. Adversarial Self-Q&A

### Q1: Why not let apps draw Dynamic Island / Live Activity UI via Wayland subsurfaces or shared `memfd` pixel buffers instead of a rigid 376-byte declarative struct?
**Answer:** Allowing untrusted apps to submit arbitrary Wayland subsurfaces or pixel buffers into the top-center pill/Lock Screen reintroduces the exact attack surface Android 16 explicitly banned (`RemoteViews` prohibition on Live Updates) and invites UI spoofing (fake lock-screen permission prompts, overlapping system indicators), GPU memory exhaustion on `2 GiB` laptops, and compositor stalls when a client drops frames. By restricting `kira-wm` to a 376-byte schema with built-in vector glyph IDs (`leading_icon_id`/`trailing_icon_id`), theme-clamped RGBA segments, and `SO_PEERCRED` rate limiting, `kira-wm` guarantees 60 FPS deterministic compositing and `0` untrusted pixel/shader parsing in the privileged shell.

### Q2: Isn't hand-rolling raw TPM 2.0 command framing over `/dev/tpmrm0` brittle compared to linking `libtss2-esys`? And what happens when a kernel update changes PCR values?
**Answer:** Linking `libtss2-esys`/`libtss2-mu`/`libtss2-tcti` plus OpenSSL pulls in `> 2.5 MiB` of shared libraries, violating KiraOS's `libc`-only minimal runtime and `4.000 MiB` footprint philosophy. `kira-core` only needs **four** fixed-format TPM 2.0 primitives (`TPM2_GetCapability`, `TPM2_Create`, `TPM2_Load`, `TPM2_Quote`) because symmetric key sealing is offloaded entirely to the Linux kernel's battle-tested `trusted` key type (`add_key`/`keyctl`). For kernel updates that alter PCRs, `kira-core` mirrors the Linux kernel `trusted` key migration workflow (`keyctl update` with new predicted PCR hashes during `kira-pkg` atomic updates) and seals user Keychain keys by default to firmware/Secure Boot PCRs (`PCR 0, 7`) rather than volatile initramfs PCRs unless strict policy is enabled.

### Q3: iOS `RunningBoard` aggressively suspends background apps within seconds. Won't porting that model to `kira-core` break standard Linux desktop workflows (compilers, downloads, music players, terminals)?
**Answer:** Yes—blindly freezing all background processes would ruin a desktop OS. `N168` therefore enforces **class-aware lifecycle policies** in `kira-core`:
1. **Desktop / POSIX Class (default for native Linux apps & terminals):** Never auto-frozen; receives only gentle `cpu.weight` / `oom_score_adj` tuning when unfocused, plus an advisory (non-fatal) watchdog prompt if a GUI window stops responding.
2. **Mobile / Sandboxed Class (`.ipa` / Android Waydroid / PWA / untrusted Landlock apps):** Subject to strict `RunningBoard`-style assertion gating—when unfocused with zero active assertions (audio, active transfer, or Live Activity), `kira-core` writes `1` to `cgroup.freeze` after a 15-second grace period, reclaiming CPU and battery on `2–4 GiB` laptops without breaking POSIX desktop expectations.

---

## 5. Calibrated Peer-Reward Score & Verdict

| Rubric Criterion | Weight | Score | Rationale |
| :--- | ---: | ---: | :--- |
| **1. Architectural Fit & Footprint Discipline** | 25 | **22.0** | Zero new binaries, `0 B` static `.bss`, `~38.0 KiB` `.text` (`1.6%` of headroom), `128 KiB` bounded `mmap` RAM, zero new `.so` deps. Minor deduction (-3) for fuzzing/validation effort required on raw `/dev/tpmrm0` command marshaling. |
| **2. Cross-OS Strategic Value** | 25 | **21.0** | Cleanly unifies iOS `ActivityKit`/`SpringBoard`, Android 16 `SystemUI` Live Updates, and hardware-attested Keychain semantics into one Aluminium-OS substrate. Minor deduction (-4) because full `.ipa` SwiftUI translation remains a separate higher-layer effort. |
| **3. Security & Isolation Rigor** | 25 | **21.0** | Declarative-only pill IPC (no `RemoteViews`), kernel-verified `SO_PEERCRED`, honest 3-tier `kira_sec_level_t` (zero silent downgrade spoofing), `mlock`/`MADV_DONTDUMP`/`MADV_WIPEONFORK` fallback. Minor deduction (-4) because remote TPM2 verification still requires an external AK trust anchor/PKI. |
| **4. Implementation Feasibility & Maintenance** | 15 | **10.5** | `SOCK_SEQPACKET`, `cgroup.freeze`, and `add_key(2)` are standard Linux 6.12+ syscalls; raw `TPM2_Quote` framing and PCR migration during `kira-pkg` updates add moderate engineering complexity (-4.5). |
| **5. Immediate v0.1.0-alpha Impact** | 10 | **7.0** | Dynamic Island / Live Pill + scene watchdog immediately elevate Aluminium-OS desktop/mobile polish, while TPM2 attestation is foundational for Wave 42+ app sandboxing (-3.0). |
| **TOTAL** | **100** | **81.5** | **Verdict: `BUILD_NEXT`** (Queue immediately after `Kira-CapGate` so `KIRA_CAP_FREQUENT_ACTIVITY` and Keychain scopes plug directly into the capability gate; ship Phase 1 declarative Live Pill + `cgroup.freeze` lifecycle first, followed by Phase 2 `/dev/tpmrm0` attestation.) |
