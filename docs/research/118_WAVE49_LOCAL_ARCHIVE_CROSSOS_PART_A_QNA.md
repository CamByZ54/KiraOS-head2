# Study 118 — Wave 49: Local Archive (NT 3.5 / Win2K / XP SP1) + Cross-OS Deep Research & Q&A (Part A: N223–N227)

- **Date:** 2026-12-12
- **Wave:** Wave 49 (Local 2.4 GB Archive Clean-Room Study + Live 2025–2026 Darwin/macOS/iOS & Linux 6.12+/7.0 Comparison)
- **Methodology:** Strictly clean-room structural analysis via Python `zipfile` over local archives (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) — zero copy-paste — combined with live Darwin/XNU/macOS 26/iOS & Linux 6.12+/7.x verification.
- **Architectural Constraints:** Pure ISO C11, `0 B` new `.bss`, `0` new standalone `src/` `.c` files (in-place merges only), `<= 120 LOC` per Layer-3 module, GCC 15 + `_FORTIFY_SOURCE=3` + `-Wvla`.

---

## A1 — `N223`: `Kira-LPC-MachPort-FastIPC`
- **Peer-Reward Score:** `81 / 100`
- **Verdict:** `BUILD_NEXT`
- **In-Place Merge Target:** `src/common/kira_ipc.c` (`<= 110 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/{lpcp.h, lpcinit.c, lpcconn.c, lpcsend.c, lpcrecv.c, lpcreply.c, lpcclose.c, lpcpriv.c, lpcqueue.c}`
  - `windows_nt_3_5_source_code-master/.../NT-782/PRIVATE/NTOS/LPC/`
- **Core Mechanism & Data Flow:**
  - Windows NT LPC splits messages into two paths: short messages (`<= 256 B` on 32-bit, `<= 512 B` on 64-bit) copied inline through a kernel zone guarded by the global `LpcpLock`, and large payloads transferred via shared section views (`ClientSectionBase` / `ServerSectionBase`).
  - `NtImpersonateClientOfPort` enables server-side caller identity verification directly from the queued port message.
- **Failure Modes Identified:**
  - Global `LpcpLock` contention under high-fanout RPC storms.
  - Mutable shared section views expose TOCTOU (Time-Of-Check to Time-Of-Use) hazards if a client mutates a mapped view after queueing a request.
  - Unbounded reply-port lifecycles risk handle leaks or spoofed replies when clients crash mid-transaction.

### 2. Cross-OS Comparison (Darwin/XNU/Mach vs. Linux 6.12+/7.x)
- **macOS / iOS (XNU Mach Ports & XPC):** Mach ports enforce capability-based `send-once` reply rights and inline vs. out-of-line (OOL) VM descriptors ([XNU Internals](https://sigreturn.com/blog/xnu-under-the-hood/)), though kernel IPC port exhaustion or malformed OOL descriptors have historically triggered panics ([Apple XNU IPC Panic](https://seriot.ch/security/ipc_panic.html)).
- **Linux 6.12+/7.x & Android:** Android Binder is transitioning to a Rust-only implementation in Linux 7.4 ([Android Binder Rust-Only Linux 7.4](https://www.techveda.live/2026/09/22/android-binder-rust-only/)), while pure userspace Linux daemons achieve zero-copy TOCTOU-free large transfers using sealed `memfd` descriptors passed over `SCM_RIGHTS` ([Sealed memfd](https://github.com/gosub-io/poc-multi-process/)).

### 3. Layer-3 KiraOS-First Novel Invention (`N223`)
- **Design:** Caller-owned `kira_ipc_fast_port_t` (zero global `.bss`) embedding an 8-slot Mach-style `send-once` reply table keyed by `(nonce, SO_PEERCRED uid/pid)`.
- **Dual-Path Auto-Promotion:** Payloads `<= 256 B` execute on a single-syscall inline `AF_UNIX` `SOCK_SEQPACKET` fast path; payloads `> 256 B` automatically promote to a sealed `memfd` (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) transferred with `MSG_CMSG_CLOEXEC`, eliminating both `LpcpLock`-style global locks and shared-section TOCTOU races.

### 4. Q&A Summary
- **Q:** Why not emulate NT mutable LPC section views directly?
  **A:** Mutable shared views allow malicious clients to modify parameters after server validation; sealing a `memfd` with `F_SEAL_WRITE | F_SEAL_SEAL` guarantees immutability before the server reads a single byte.

---

## A2 — `N224`: `Kira-Win32k-DesktopStation-Isolation`
- **Peer-Reward Score:** `92 / 100` *(Wave 49 #1 Tie)*
- **Verdict:** `BUILD_NOW`
- **In-Place Merge Target:** `src/compositor/kira_wayland_seat.c` / `src/compositor/kira_wayland_proto.c` (`<= 120 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/windows/core/ntuser/kernel/{desktop.c (5899L), winsta.c (1607L), clipbrd.c, hooks.c}`
  - `win2k-master/private/ntos/w32/ntuser/kernel/{desktop.c (4975L), winsta.c (1430L)}`
- **Core Mechanism & Data Flow:**
  - Win32k isolates GUI object heaps (`pheapDesktop`) and input hook chains (`aphkStart`) per desktop (`Default` vs. `Winlogon` / `Disconnect`), preventing normal user apps from hooking secure attention sequence (SAS) password prompts.
- **Failure Modes Identified:**
  - Clipboard (`pClipBase`) is scoped to the Window Station (`WinSta0`), not the individual desktop — meaning `Default` and `Winlogon` historically shared a station-level clipboard boundary.
  - Legacy hook/input leases without dead-PID reclamation can leave secure input permanently wedged after a client crash.

### 2. Cross-OS Comparison (Darwin/macOS vs. Wayland/Linux)
- **macOS (Secure Event Input):** macOS uses `EnableSecureEventInput` ([Apple TN2150](https://leopard-adc.pepas.com/technotes/tn2007/tn2150.html)), but real-world bugs in macOS 26.5.2 `loginwindow` have leaked Secure Input locks across processes ([macOS 26.5.2 loginwindow Secure Input Leak #81585](https://github.com/anthropics/claude-code/issues/81585)) and left dead-PID Secure Input leases stuck ([Dead-PID Secure Input #22449](https://github.com/pingdotgg/t3code/issues/22449)).
- **Wayland / Linux:** `ext-session-lock-v1` ([ext-session-lock-v1](https://wayland.app/protocols/ext-session-lock-v1)) enforces compositor-level lock surfaces and blanking, but needs explicit per-desktop clipboard epochs and UIPI integrity gating for Windows/macOS-grade parity.

### 3. Layer-3 KiraOS-First Novel Invention (`N224`)
- **Design:** Heap-embedded `struct kira_desk_iso` inside the compositor seat state with 3 explicit desktop tiers (`KIRA_DESK_DEFAULT`, `KIRA_DESK_SECURE`, `KIRA_DESK_NOIO`).
- **Hardened Guarantees:**
  - Per-desktop `clip_epoch[3]` completely separates `DEFAULT` and `SECURE` clipboards (fixing NT `WinSta0` `pClipBase` leakage).
  - O(1) UIPI integrity-level comparison blocks lower-integrity clients from injecting input or reading hooks on higher-integrity desktops.
  - `locker_pid` verification with fail-closed screen blanking if the locker crashes, plus automatic dead-PID lease reclamation so Secure Input can never wedge.

### 4. Q&A Summary
- **Q:** How does `N224` avoid both Windows `WinSta0` clipboard leaks and macOS 26 Secure Input lockouts?
  **A:** It moves clipboard epochs down to the desktop tier (`clip_epoch[3]`) and binds every secure input lease to a live `locker_pid` that auto-reclaims on socket/PID death while failing closed to blanking on lock screens.

---

## A3 — `N225`: `Kira-NTFS-USN-Journal-Audit`
- **Peer-Reward Score:** `88 / 100`
- **Verdict:** `BUILD_NEXT`
- **In-Place Merge Target:** `src/init/kira_fs_inotify.c` (`<= 120 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/base/fs/ntfs/{usnsup.c (4952L), fu/reparse.c (337L), reparsup.c (92L), fsctrl.c}`
  - *(Note: `win2k-master.zip` contains only NTFS recognizer stubs, not full USN journal internals.)*
- **Core Mechanism & Data Flow:**
  - NTFS maintains a monotonic Update Sequence Number (`NextUsn`, `LowestValidUsn`) ring journal, coalescing mutations until `USN_REASON_CLOSE` and signaling truncation via `STATUS_JOURNAL_ENTRY_DELETED`.
  - Reparse points (`IO_REPARSE_TAG_*`) redirect traversal across mount points/symlinks and require explicit boundary checks to prevent escape.
- **Failure Modes Identified:**
  - Unbounded event queues or uncompacted journal metadata cause runaway daemon RSS.
  - Silent ring wrap hides forensic gaps (`STATUS_JOURNAL_ENTRY_DELETED` must be surfaced explicitly).
  - Reparse-point/symlink swaps during audit resolution allow path-escape attacks.

### 2. Cross-OS Comparison (Darwin/macOS vs. Linux 6.12+/7.x)
- **macOS (`fseventsd`):** Real-world macOS 26.7.1 reports documented `fseventsd` RSS leaking up to 2.31 GB ([Apple Forums FB25090184](https://developer.apple.com/forums/thread/849819)).
- **Linux 6.12+/7.x:** `fanotify(7)` ([fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html)) offers mount-wide fid/file-handle monitoring, while `ext4 data=journal` was deprecated in Linux 7.3 ([ext4 data=journal deprecated Linux 7.3](https://adgstudios.co.za/blog/ext4-data-journal-mode-deprecated-linux-7-3)). Explicit journal-gap detection is a core insider-threat defense ([Insider Threat Matrix](https://insiderthreatmatrix.org/detections/DT108)).

### 3. Layer-3 KiraOS-First Novel Invention (`N225`)
- **Design:** Caller-owned `kira_usn_audit_t` backed by a strictly capped **256 KiB circular binary WAL** of fixed 64-byte CRC32C-verified records (`0 B` `.bss`, immune to `fseventsd`-style GB RSS leaks).
- **Durability & Security:** Batches `fdatasync` on `CLOSE` or 500 ms timer; enforces `AT_SYMLINK_NOFOLLOW` + `root_dev` device-ID comparison to emit `KIRA_USN_REPARSE_ESCAPE` on mount/symlink escapes; converts `IN_Q_OVERFLOW` into an explicit `KIRA_USN_GAP` sentinel record so no audit gap is ever silent.

---

## A4 — `N226`: `Kira-SCM-Dependency-Watchdog`
- **Peer-Reward Score:** `88 / 100`
- **Verdict:** `BUILD_NOW`
- **In-Place Merge Target:** `src/init/kira_svc.c` (`<= 120 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/base/screg/sc/server/{depend.cxx, groupman.cxx, crash.cxx, bootcfg.cxx, sclastgood.cxx}`
  - `windows_nt_3_5_source_code-master/.../DEPEND.C`, `GROUPMAN.C`, `BOOTCFG.C` *(NT 3.5 lacks `crash.cxx` recovery actions)*
- **Core Mechanism & Data Flow:**
  - NT SCM enforces ordered group startup (`ServiceGroupOrder`), detects cycles (`ERROR_CIRCULAR_DEPENDENCY`), applies staged failure recovery (`SC_ACTION_RESTART`), and commits boot health via the LastKnownGood state machine (`AUTO_START_DONE` / `ACCEPT_DEFERRED`).
- **Failure Modes Identified:**
  - Runtime-only dependency resolution can stall boot mid-flight on hidden cycles.
  - Fixed-interval restart loops without burst limits cause fork-storm CPU starvation.
  - Missing steady-state liveness pings allow wedged daemons to pass boot verification.

### 2. Cross-OS Comparison (Darwin `launchd` vs. Linux `systemd`)
- **macOS (`launchd`):** Uses declarative `ThrottleInterval` and socket-activation semantics ([launchd.plist(5)](https://keith.github.io/xcode-man-pages/launchd.plist.5.html)), but lacks built-in topological DAG cycle rejection + OS-level LastKnownGood rollback barriers.
- **Linux (`systemd`):** Combines `StartLimitBurst`/`StartLimitIntervalSec` ([systemd.service(5)](https://www.freedesktop.org/software/systemd/man/systemd.service.html)) with `sd_watchdog_enabled(3)` liveness pings ([sd_watchdog_enabled(3)](https://www.freedesktop.org/software/systemd/man/sd_watchdog_enabled.html)).

### 3. Layer-3 KiraOS-First Novel Invention (`N226`)
- **Design:**
  - **Pre-Flight 64-Service 3-Color Bitmask DAG Validator (`kira_svc_topo_validate`)** — O(V+E) stack-only cycle check before any daemon forks (`0 B` `.bss`).
  - **Fused Restart Policy:** Sliding-window burst cap (`5 restarts / 10 s`) fused with capped exponential backoff (`250 ms .. 16 s`).
  - **Steady-State Watchdog & Atomic LKG Barrier:** `KIRA_PING` heartbeat check driving an atomic `LKG_PROBING -> LKG_COMMITTED | LKG_ROLLBACK_PENDING` boot-health transition.

---

## A5 — `N227`: `Kira-Registry-Hive-TxnLog`
- **Peer-Reward Score:** `84 / 100`
- **Verdict:** `BUILD_NOW`
- **In-Place Merge Target:** `src/init/kira_config.c` (`<= 115 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence & Repo Gap Uncovered
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/config/{hive.h, hiveinit.c, hiveload.c, hivesum.c, hivesync.c}`
  - `win2k-master/private/ntos/config/` *(no `hvfile.c`)*
- **Core Mechanism:** NT Registry hives protect against torn writes via `HBASE_BLOCK` dual sequence counters (`Sequence1` / `Sequence2`), dirty-page bitmaps (`DirtyVector`), write-ahead `.LOG` flushes (`HvSyncHive` / `HvpWriteLog`), and deterministic crash recovery (`HvpRecoverData`).
- **Real KiraOS Repo Gap Found:** Inspecting `src/init/kira_config.c` (764 LOC) revealed that it currently writes via `rename()` **without `fsync()`, without a CRC checksum, and without `O_NOFOLLOW`** — leaving system config vulnerable to power-loss zero-byte truncation and symlink-swap privilege escalation.

### 2. Cross-OS Comparison (macOS `cfprefsd` vs. Linux Crash-Consistent Stores)
- **macOS (`cfprefsd`):** Symlink-following preference writes have historically caused privilege escalation ([OffSec CVE-2021-1815](https://www.offsec.com/blog/macos-preferences-priv-escalation/)).
- **Linux / Modern Databases:** Crash-consistent atomic replacement requires `fsync(tmp)` + `renameat()` + `fsync(dirfd)` ([Crash Consistency 2026](https://prachub.com/resources/filesystem-crash-consistency-interview-questions-fsync-rename-and-durable-writes); [ClickHouse #96835](https://github.com/ClickHouse/ClickHouse/issues/96835)) alongside `O_NOFOLLOW` symlink protection ([Protected Symlinks](https://dfir.ch/posts/today_i_learned_protected_symlinks/)).

### 3. Layer-3 KiraOS-First Novel Invention (`N227`)
- **Design:** Dual-sequence framed config envelope (`seq1`, `crc32`, `len`, `seq2`) written via dirfd-pinned `openat(dirfd, tmp, O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)` -> `fsync(tmp)` -> `renameat()` -> `fsync(dirfd)`, with automatic self-healing `.txn` fallback if a primary config file fails `seq1 == seq2` or CRC32 verification on load.
