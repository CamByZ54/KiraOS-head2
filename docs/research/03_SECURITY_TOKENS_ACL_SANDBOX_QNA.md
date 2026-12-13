# Subsystem 03: Security Tokens, ACLs & Least-Privilege Sandboxing (with MS-DOS Single-Ring Contrast)

> **Clean-Room Research Provenance & Scope**
> This architectural study was produced under strict clean-room rules by inspecting high-level module boundaries and security concepts from the Windows 2000 Security Reference Monitor (`private/ntos/se/`) and authentication/SSPI boundary (`private/security/`), contrasted against the MIT-licensed MS-DOS v4.0 kernel (`v4.0/src/DOS/`), and cross-compared directly with Linux kernel primitives and the live **KiraOS `v0.1.0-alpha`** codebase (`kira-run`, `kira-pkg`, `kira-init`, `kira-landlock`, `kira-seccomp`). Zero proprietary source code, comments, or private structure definitions are reproduced.

---

## 1. High-Level Architectural Synthesis

The history of operating-system access control is a 40-year progression away from **unmediated physical trust** toward **kernel-enforced, composable, least-privilege sandboxing**. Examining MS-DOS v4.0, Windows NT (2000), and modern Linux/KiraOS reveals three distinct security paradigms.

### 1.1 Era 1: MS-DOS v4.0 — Single-Ring Zero-Isolation Flat Trust

In MS-DOS v4.0 (`v4.0/src/DOS/`), the CPU executes in x86 real mode with **no hardware privilege rings, no MMU memory protection, and no concept of a security principal**.

- **Direct Hardware & Kernel Coupling**: System calls enter via software interrupt (`INT 21h`, dispatched in `DISPATCH.ASM`) with the caller's register set passed directly into DOS internals. Any user program can bypass `INT 21h` entirely to issue raw `IN`/`OUT` port instructions, hook the interrupt vector table (IVT), or overwrite DOS's own data segment (`DOSGROUP`).
- **Cooperative Concurrency, Not Access Control**: File-open mediation (`OPEN.ASM`, `SHARE.ASM`, `LOCK.ASM`) implements *advisory/cooperative file sharing* (deny-read/deny-write modes and byte-range locks coordinated via `SHARE.EXE` and `CurrentPDB` / Process Data Block ownership). This prevents accidental corruption between concurrent programs, not malicious access—any process can forge its PSP/PDB or read disk sectors directly via BIOS `INT 13h`.
- **Flat Process Lineage**: `EXEC.ASM` and `PROC.ASM` load child binaries into the shared 640 KB address space and transfer execution without attenuating authority. A child inherits the exact same unrestricted physical machine access as its parent.
- **Architectural Lesson**: Without a hardware-enforced user/kernel boundary and an unforgeable principal identity, every policy check is merely advisory.

### 1.2 Era 2: Windows NT (2000) — Centralized Security Reference Monitor & Restricted Tokens

Windows NT (`private/ntos/se/` and `private/security/`) replaced flat trust with a **C2/B-level–inspired Reference Monitor** split across the kernel/user boundary:

- **Kernel Security Reference Monitor (SRM) + User-Mode LSA Split**:
  - The kernel SRM (`rmmain.c`, `accessck.c`, `token.c`, `privileg.c`, `seaudit.c`) is the single authoritative enforcement point for object access and privilege checks.
  - Authentication, logon session establishment, and credential validation (e.g., NTLM/SSPI packages under `private/security/msv_sspi/`) live in the user-mode Local Security Authority (LSA), communicating with the kernel SRM over a dedicated LPC command channel (`rmmain.c`). This keeps complex cryptographic and directory protocols out of Ring 0 while keeping enforcement inside Ring 0.
- **Unforgeable Access Tokens & Subject Contexts**:
  - Every process holds a kernel-managed **Primary Token** (`token.c`), and individual threads may additionally hold an **Impersonation Token** (`seclient.c`, `subject.c`) when acting on behalf of an IPC client.
  - A token encapsulates a User SID, Group SIDs (each with enable/deny-only attributes), a **Privileges** set (default-disabled until explicitly enabled via token adjustment, `tokenadj.c`), and an **Impersonation Level** (`Anonymous`, `Identification`, `Impersonation`, `Delegation`) that caps how far a server may act as its client.
- **Discretionary & System ACLs (DACL / SACL)**:
  - Every securable kernel object carries a Security Descriptor (`seassign.c`) containing an Owner SID, a **DACL** (ordered Access Control Entries evaluated top-down: explicit `ACCESS_DENIED` ACEs short-circuit before `ACCESS_ALLOWED` ACEs; an absent DACL grants full access, whereas an empty DACL denies all access), and a **SACL** (independent audit rules evaluated by `seaudit.c` to emit success/failure audit alarms to the LSA).
  - Access is evaluated **at handle-open time** (`accessck.c`), caching the granted access mask on the resulting kernel handle—turning subsequent reads/writes into O(1) capability checks on the handle itself.
- **Restricted Tokens (Early Least-Privilege Attenuation)**:
  - Introduced in Windows 2000 (`tokendup.c` / token filtering), a process can derive a **Restricted Token** from its own token by (1) stripping privileges, (2) marking existing group SIDs as **deny-only** (so they can still trigger `ACCESS_DENIED` ACEs but never grant access), and (3) attaching a list of **Restricting SIDs**.
  - When a token is marked restricted, the SRM runs a **dual-pass access check**: the requested access must be granted *both* by the normal SID list *and* independently by the Restricting SID list. The effective rights are the **intersection** of the two passes.

### 1.3 Era 3: Modern Linux & KiraOS `v0.1.0-alpha` — Composable Defense-in-Depth

Linux historically relied on coarse POSIX UID/GID/mode bits (`rwxr-xr-x`), which lacked NT's fine-grained per-object ACLs and restricted-token intersection model. Modern Linux—and **KiraOS `v0.1.0-alpha`** on top of it—closes this gap by stacking **orthogonal, monotonically attenuating kernel layers**:

| Security Dimension | MS-DOS v4.0 (`v4.0/src/DOS/`) | Windows NT 2000 (`ntos/se/`) | Linux & KiraOS `v0.1.0-alpha` |
|---|---|---|---|
| **Hardware Isolation** | None (Real Mode, Ring 0 flat) | Ring 0 kernel / Ring 3 user, MMU | Ring 0 kernel / Ring 3 user, MMU + Namespaces (`CLONE_NEW*`) |
| **Principal Identity** | None (cooperative PDB/PSP) | Kernel Access Token (User/Group SIDs + Privs) | UID/GID + POSIX Capabilities (`CAP_*`) + `SO_PEERCRED` |
| **Least-Privilege Attenuation** | Impossible | Restricted Tokens (dual-pass SID intersection + priv strip) | `PR_SET_NO_NEW_PRIVS` + Landlock LSM (stacked rulesets) + Seccomp-BPF + Cap bounding drop |
| **Filesystem Authorization** | Cooperative sharing (`SHARE.ASM`) | Per-object DACL evaluated at open time | Discretionary mode/ACL + Landlock `PATH_BENEATH` rulesets + `O_NOFOLLOW`/`openat` |
| **Syscall Attack Surface** | Unrestricted `INT 21h` + raw hardware | Native NT syscall table (filtered by token/privs) | Seccomp-BPF syscall allow/deny filters (`kira_run.c`, `kira_seccomp.c`) |
| **IPC Client Authentication** | None | LPC Security QoS + Impersonation Levels | Unix socket `SO_PEERCRED` (`kira_init.c`) + FD passing (`SCM_RIGHTS`) |
| **Package & Supply-Chain Trust** | None | Authenticode (user-space) | `kira-pkg` Ed25519 signatures + `audit-store` deep integrity checks |
| **Auditability** | None | Kernel SACL -> LSA Audit Alarm pipeline (`seaudit.c`) | `kira-pkg audit-store`, `kira-run --check-sandbox` / `--audit-sandbox` (kernel audit/seccomp log integration pending) |

In **KiraOS `v0.1.0-alpha`**, this defense-in-depth stack is already visible across three core binaries:
1. **`kira-run` (`src/kira_run.c`)**: Enforces `RLIMIT_CORE=0`, `RLIMIT_NOFILE`, optional `--mem-mb`/`--cpu-sec`, Landlock ABI v1–v4 path/network rulesets (`kira_landlock_enforce()`), `PR_SET_NO_NEW_PRIVS`, and profile-based Seccomp-BPF filters (`strict`, `gaming`, `network`), with `fexecve()` for `--exec-pkg` and live readiness probing via `--check-sandbox`.
2. **`kira-pkg` (`src/kira_pkg.c`)**: Verifies Ed25519 package headers before installation, uses `O_NOFOLLOW | O_CLOEXEC` and `openat()` extensively during store operations, and provides `audit-store` to detect permission drift, symlink escapes, stray files, and cross-slot tampering.
3. **`kira-init` (`src/kira_init.c`)**: Authenticates control-socket clients via kernel-verified `SO_PEERCRED` (`cred.uid == geteuid() || cred.uid == 0`) before dispatching supervisor commands.

---

## 2. Eight Deep Self-Q&A Pairs

### Q1: Why does "ambient authority" fail in both POSIX UIDs and standard NT Primary Tokens, and how do Restricted Tokens and Landlock/FD-capabilities solve it?

**Answer:**
Ambient authority means a process automatically exercises *every* right associated with its identity (its UID on Linux, or its Primary Token SIDs on NT) on every syscall without explicitly designating *which* authority authorizes *which* operation. If a PDF viewer or game runs under the user's normal UID or unmodified Primary Token, a single memory-corruption bug gives the attacker full read/write access to `~/.ssh`, browser cookies, and the user's `kira-init` control socket.

- **NT's solution (Restricted Tokens)**: Rather than forcing every app to run as a separate OS user account, NT 2000 allows a launcher to filter a token (`tokendup.c`) so that every object access must satisfy *both* the user's normal SIDs (with admin groups flipped to deny-only) *and* a narrow set of Restricting SIDs. Even if an object's DACL grants access to `Users`, it is denied unless it *also* grants access to the Restricting SID.
- **Linux/KiraOS's solution (Landlock + `fexecve`/FD capabilities)**: Landlock LSM (`landlock_create_ruleset` + `landlock_restrict_self`) implements an unprivileged, monotonic **intersection model** directly analogous to NT Restricted Tokens: each stacked ruleset can only *narrow* the process's filesystem and TCP port reachability, never widen it, and requires `PR_SET_NO_NEW_PRIVS` so setuid binaries cannot escape the restriction. Combined with capability-style file descriptors (`openat()`, `fexecve()`, `SCM_RIGHTS` FD passing from a broker), the sandboxed process operates only on explicitly granted handles rather than ambient path space.

---

### Q2: How do Confused-Deputy attacks arise across IPC boundaries, and how do NT's Impersonation Levels compare to Linux's `SO_PEERCRED`?

**Answer:**
A **confused deputy** occurs when a more-privileged service (the deputy) accepts a request from a less-privileged client and performs an action using the *deputy's own* authority instead of the client's.

- **Windows NT's approach (`seclient.c`, `subject.c`, `privileg.c`)**: NT built client-authority propagation directly into LPC/RPC via **Security Quality of Service (QoS)** and **Impersonation Levels**:
  - `SecurityAnonymous`: server cannot even see the client's identity.
  - `SecurityIdentification`: server can inspect the client's SIDs and run `AccessCheck` against an object, *without* being able to act as the client.
  - `SecurityImpersonation`: server can temporarily attach the client's token to its worker thread so kernel checks run with the *client's* authority.
  - `SecurityDelegation`: allows multi-hop network delegation.
  Crucially, NT's `AccessCheck` explicitly refuses to treat an `Identification`-level token as valid for impersonated object access, preventing a malicious server from hijacking a client's token.
- **Linux & KiraOS (`kira_init.c`)**: Linux Unix domain sockets do not carry impersonation tokens; instead, `getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, ...)` returns the kernel-verified `(pid, uid, gid)` captured at `connect()` time.
  - **The KiraOS pitfall**: In `src/kira_init.c`, `kira_sup_peer_authorized()` checks `cred.uid == geteuid() || cred.uid == 0`. While this blocks *other* users, **every process running under the user's own UID**—including a compromised desktop app or browser renderer if not UID/namespace-isolated—passes this check and can issue `stop`, `restart`, or `shutdown` commands to the supervisor! Because `SO_PEERCRED` only proves UID identity (not *which* app or *what* role), `kira-init` acts as a confused deputy for any same-UID sandboxed app that can reach the Unix socket path.
  - **Defense**: (1) Keep the supervisor socket outside every app's Landlock ruleset and mount namespace; (2) bind read-only (`status`/`health`/`list`) and mutating (`restart`/`stop`/`shutdown`) verbs to separate sockets or require explicit peer-cgroup / capability / scoped-token verification; (3) use `SO_PEERPIDFD` (Linux 6.5+) where available to eliminate PID-reuse races when inspecting peer `/proc` or cgroup identity.

---

### Q3: Why is `PR_SET_NO_NEW_PRIVS` an indispensable invariant for unprivileged sandboxing, and what happens if it is missing or bypassed?

**Answer:**
Without `PR_SET_NO_NEW_PRIVS`, an unprivileged process could install a restrictive Seccomp-BPF filter or Landlock ruleset and then `execve()` a `setuid-root` or file-capability-bearing binary (e.g., `su`, `sudo`, `mount`). If the attacker's filter causes specific syscalls inside the privileged binary to fail with attacker-chosen `errno` values (such as causing `setuid()` to fail while the binary assumes it dropped privileges, or redirecting `open()` via Landlock to bypass a config check), the attacker can **weaponize their own sandbox against a setuid binary** to escalate to root.

Both Linux Seccomp-BPF (`SECCOMP_MODE_FILTER`) and Landlock (`landlock_restrict_self`) therefore **kernel-enforce** that either the caller has `CAP_SYS_ADMIN` or `PR_SET_NO_NEW_PRIVS` is irreversibly set (`1`) for the thread and all future descendants across `fork()` and `execve()`.

In **KiraOS `v0.1.0-alpha`**, `kira-run` sets `PR_SET_NO_NEW_PRIVS` before both Landlock and Seccomp-BPF, which is correct. However, `kira-init` currently does **not** set `PR_SET_NO_NEW_PRIVS` on spawned system daemons that do not require setuid transitions—meaning any daemon compromise could still exploit a setuid binary on the rootfs.

---

### Q4: How do Symlink & TOCTOU (Time-of-Check to Time-of-Use) races defeat path-based security checks, and where is KiraOS still exposed?

**Answer:**
A path string is not an object; it is a mutable lookup expression resolved through a live directory tree. Any sequence of `stat(path)` -> validate -> `open(path)` or `execv(path)` creates a race window where an unprivileged attacker with write access to an intermediate directory can swap a benign file or directory for a symlink pointing to `/etc/shadow`, a privileged binary, or a malicious payload.

- **How NT mitigates it**: NT's Object Manager resolves paths into kernel object pointers/handles in a single kernel transition and binds security checks to the resolved object's Security Descriptor, with `OBJ_OPENLINK` and reparse-point controls.
- **How Linux/POSIX mitigates it**: Anchor every lookup to a directory file descriptor (`openat(dirfd, name, O_NOFOLLOW | O_CLOEXEC)`), verify metadata on the *opened descriptor* (`fstat(fd)` instead of `stat(path)`), use `openat2()` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` when available, and execute binaries via `fexecve(fd, ...)` rather than `execv(path, ...)`.
- **Exact KiraOS `v0.1.0-alpha` audit**:
  - `kira-pkg` (`src/kira_pkg.c`) already demonstrates strong discipline (`O_NOFOLLOW`: 27 sites, `O_CLOEXEC`: 27 sites, `openat`: 16 sites, `fstat`: 19 sites), and `kira-run` closed the `--exec-pkg` race using `fexecve(exec_fd, ...)` (RUN-W5-2).
  - **Two concrete residual gaps remain in `kira_run.c`**:
    1. `exec_sandboxed_elf_profile()` (used by `--exec <elf>`) passes `exec_fd = -1`, validating the path with `validate_app_exec_path()` and then calling `execv(path, argv_exec)` inside the forked child—a classic check-then-exec TOCTOU window. Opening the target with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` (or `O_PATH`) *before* validation and executing via `fexecve()` closes it completely.
    2. `kira_landlock_enforce()` (`src/kira_run.c:1091`) opens each Landlock rule path with `open(path, O_PATH | O_CLOEXEC)` *without* `O_NOFOLLOW`. If a writable parent directory is swapped for a symlink before ruleset construction, the Landlock rule can inadvertently grant access to an unintended target directory.

---

### Q5: Why does NT separate DACLs (Enforcement) from SACLs (Auditing), and why is "Fail-Open Sandboxing" dangerous for auditability?

**Answer:**
In Windows NT (`seassign.c`, `seaudit.c`), **enforcement (DACL)** and **auditing (SACL)** are decoupled by design:
- Even when access is *granted* by a DACL, a SACL can still record a high-assurance `SUCCESS` audit event (e.g., reading a signing key or modifying a service binary).
- Conversely, an `ACCESS_DENIED` event is emitted by the kernel Reference Monitor directly to the LSA audit queue (`SeAccessCheckAndAuditAlarm`), independent of whether the caller chooses to log an error.
- Modifying a SACL requires a distinct privilege (`SeSecurityPrivilege`), preventing an object's discretionary owner from silently blinding the audit log.

**Contrast with KiraOS `v0.1.0-alpha` fail-open behavior**:
- In `src/kira_run.c`, `kira_landlock_enforce()` returns `0` (success) on `ENOSYS` or `EOPNOTSUPP`, and `probe_sandbox_readiness()` (`cmd_check_sandbox`) computes:
  `ready = seccomp_available && has_nofile && has_core && ruleset_valid`
  — meaning `--check-sandbox` reports `"ready": true` even when `landlock_abi < 0` (Landlock disabled in kernel)!
- Under a `strict` security profile, silently failing open without Landlock violates the fail-closed principle of a Reference Monitor: the operator believes filesystem isolation is active when only Seccomp-BPF is enforced. `strict` must **fail closed** (or require an explicit `--allow-degraded-landlock` override logged to the audit stream), and `--check-sandbox` should surface a distinct `"landlock_enforced"` boolean and `"degraded"` status.

---

### Q6: Why can't a single sandbox profile fit Windows/Proton games, Android/Waydroid apps, and Chromium PWAs simultaneously?

**Answer:**
Each foreign workload class has a fundamentally different syscall, IPC, and device-node footprint:

1. **Windows / Proton / Wine (`kira_wine.c`, `kira_dxvk.c`, `kira_steam_compat.c`)**:
   - Needs 32-bit/64-bit WoW64 transitions or `modify_ldt`/futex2/`fsync`/`esync` eventfds, Vulkan/DRM render nodes (`/dev/dri/renderD*`), PipeWire/ALSA audio sockets, shader-cache write access, and a Wine prefix (`drive_c/`).
   - **Risk**: By default, Wine maps `Z:\` to the Linux root `/`, giving any Windows executable full ambient read access to the Linux host!
   - **Per-app sandbox requirement**: Private mount namespace (or Landlock ruleset) hiding host `/home` and `/etc`, disabling or remapping `Z:\` to the app's isolated prefix, blocking `ptrace`/`kexec`/`bpf`/`mount` via Seccomp-BPF (`gaming` profile), and zero access to `kira-init` or `kira-pkg` sockets.
2. **Android / Waydroid (`kira_waydroid.c`, `kira_binder.c`, `kira_android_selinux.c`)**:
   - Relies on Binder IPC (`/dev/binder`, `/dev/hwbinder`), ashmem/memfd, per-app Android UIDs (`10000+`), and Android's SELinux/seccomp zygote fork model.
   - **Risk**: A shared Waydroid container shares a single Linux mount/network boundary unless each APK's data directory and Binder service ACLs are isolated.
   - **Per-app sandbox requirement**: Distinct user/PID/network namespaces for the Android runtime container, strict Binder service allowlisting at the KiraOS bridge (`kira-waydroid-bridge.sh`), and explicit Landlock/mount scoping so Android apps only see their own scoped storage and exported media portals—never raw host home directories.
3. **Chromium PWAs (`kira_pwa.c`, `scripts/kira-pwa-launch.sh`)**:
   - Chromium already implements a multi-process internal sandbox (user namespaces + Seccomp-BPF + renderer site isolation), which *itself* requires `clone(CLONE_NEWUSER)` or SUID helper inside the outer launcher.
   - **Risk**: Wrapping Chromium in an overly naive outer Seccomp filter that blocks `unshare`/`clone(CLONE_NEW*)` forces users to pass `--no-sandbox`—catastrophically *weakening* total security!
   - **Per-app sandbox requirement**: Use a dedicated per-PWA `--user-data-dir` confined by Landlock, isolate the outer network/filesystem view via mount namespace + XDG portal broker for file pickers, and permit Chromium's internal user-namespace creation while blocking host-privileged syscalls (`mount` outside userns, `bpf`, `perf_event_open`, `io_uring` if unused).

---

### Q7: How does NT's Privilege Model (Default-Disabled Privileges + Explicit Enablement) compare to Linux Capabilities (`CAP_*`), and what is the "Bounding Set" trap?

**Answer:**
In Windows NT (`privileg.c`, `tokenadj.c`), holding a privilege in an Access Token does **not** automatically exercise it: most powerful privileges (e.g., `SeDebugPrivilege`, `SeBackupPrivilege`, `SeTakeOwnershipPrivilege`) are **present but disabled by default**. Code must explicitly call `AdjustTokenPrivileges` to enable a privilege for the minimal window needed, and disable it immediately afterward—reducing accidental misuse and making privilege-use auditing (`SePrivilegeObjectAuditAlarm`) high-signal.

In Linux, POSIX capabilities split `root` into ~41 bits across five sets (`Permitted`, `Effective`, `Inheritable`, `Ambient`, `Bounding`).
- **The Bounding Set Trap**: Simply dropping `Effective` and `Permitted` capabilities—or even calling `setuid(non_root)`—is insufficient if a daemon retains `CAP_SETUID` or leaves the **Bounding Set** (`PR_CAPBSET_DROP`) wide open without `PR_SET_NO_NEW_PRIVS`, because a child `execve()` of a file with file-capabilities (`setcap`) can re-acquire capabilities up to the bounding set.
- **KiraOS Takeaway**: Every daemon spawned by `kira-init` that does not need root privileges should drop to a dedicated non-root UID/GID, clear all `Inheritable`/`Ambient` capabilities, drop unused bits from the `Bounding` set, and lock `PR_SET_NO_NEW_PRIVS=1` before `execv()`.

---

### Q8: How do `kira-pkg`'s Ed25519 signing and `audit-store` defend against supply-chain and local-persistence tampering, and what threat models still bypass them?

**Answer:**
`kira-pkg` (`src/kira_pkg.c`) combines two strong primitives:
1. **Cryptographic Origin & Integrity (Ed25519)**: Package headers are signed over `offsetof(kira_pkg_hdr_t, sig)` and verified before extraction, defeating unauthenticated package tampering and transit modification.
2. **Post-Install Structural Verification (`audit-store`)**: `audit_store_deep()` validates store directory permissions, rejects symlink escapes (`active/escape.app`), stray files, path-traversal app IDs (`bad..id`), and cross-slot (`active/` vs `prev/`) inconsistencies, using `O_NOFOLLOW` and `openat()` to avoid symlink races.

**Three threat models that still bypass the current design**:
1. **Rollback / Freeze Attacks**: Ed25519 proves a package was *once* signed by a valid key, not that it is the *latest* non-vulnerable version. An attacker who can serve a stale signed `v1.0` bundle can downgrade a patched `v1.1` app unless `kira-pkg` enforces a monotonic security-epoch / version floor per `app_id`.
2. **Key-Compromise & Key-Trust Sprawl**: Without a pinned, read-only trust-root directory (e.g., `/etc/kira/keys.d/` owned by `root:root` mode `0755`, files `0644`) plus a signed revocation list (CRL/epoch), a compromised developer key remains valid indefinitely.
3. **Runtime TOCTOU Between `audit-store` and Execution**: `audit-store` is a point-in-time check. If the store root is writable by the same UID that runs sandboxed apps, a compromised app outside Landlock could modify `payload.bin` *after* `audit-store` passed. Enforcing read-only bind mounts (or `dm-verity` / `fs-verity` digests verified at `kira-run --exec-pkg` open time) binds install-time signature verification directly to exec-time kernel enforcement.

---

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

The following concrete, prioritized engineering upgrades translate the MS-DOS -> NT -> Linux security lessons directly into KiraOS `v0.1.0-alpha` (`kira-run`, `kira-pkg`, `kira-init`).

### 3.1 `kira-run` (`src/kira_run.c` & `src/kira_landlock.c`)

1. **Eliminate `--exec` Path-TOCTOU via Universal `fexecve()`**:
   - Currently `--exec-pkg` uses `fexecve(exec_fd, ...)` (RUN-W5-2), whereas `--exec <elf>` passes `exec_fd = -1` and falls back to `execv(path, argv_exec)` after `validate_app_exec_path()`.
   - **Action**: Open the target binary once with `open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` (verifying `S_ISREG` and ELF magic on the opened FD via `fstat`/`pread`), validate the canonical `/proc/self/fd/<fd>` path against Landlock, and unconditionally execute via `fexecve()`.
2. **Harden `kira_landlock_enforce()` Against Symlink Redirects & Silent Fail-Open**:
   - Add `O_NOFOLLOW` when opening leaf/rule paths in `kira_landlock_enforce()` (or resolve parent directories step-by-step via `openat(..., O_PATH | O_NOFOLLOW | O_CLOEXEC)`).
   - Change `KIRA_PROFILE_STRICT` to **fail closed** when Landlock returns `ENOSYS`/`EOPNOTSUPP` (requiring an explicit `--allow-degraded` flag for legacy kernels), and update `cmd_check_sandbox()` JSON output to report `"landlock_enforced"` and `"degraded"` explicitly so `ready` is never `true` on a degraded `strict` profile.
3. **Add Seccomp Audit Logging & Thread-Sync Flags + Capability Drop**:
   - Switch from `prctl(PR_SET_SECCOMP, ...)` to `syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG, &prog)` (falling back gracefully if `SECCOMP_FILTER_FLAG_LOG` is unsupported) so blocked syscalls emit kernel audit records analogous to NT's SACL failure alarms.
   - Drop all Linux capabilities from the bounding set (`PR_CAPBSET_DROP`) and clear ambient caps before `exec` in `kira-run`, and add a fourth profile (`pwa`) tailored for Chromium's nested user-namespace sandbox.

### 3.2 `kira-pkg` (`src/kira_pkg.c`)

1. **Enforce Atomic, Symlink-Safe File Creation Everywhere**:
   - Replace remaining `fopen(out_path, "wb")` calls during bundle creation/staging with `openat(dirfd, tmpname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)`, `fsync()`, and atomic `renameat()`.
2. **Add Anti-Rollback Epoch & Pinned Trust-Root Verification**:
   - Maintain a signed monotonic `security_epoch` (or semver floor) per `app_id` in the store metadata so `install` rejects valid-but-stale signed downgrades unless `--allow-downgrade` is explicitly passed and audited.
   - Verify signing public keys exclusively against a pinned trust-root directory with strict ownership/mode checks (`!S_IWGRP && !S_IWOTH`, no symlinks), rejecting ad-hoc untrusted keys in production mode.
3. **Append-Only Tamper-Evident Audit Log for Store Mutations**:
   - Emit structured JSONL audit records (`timestamp`, `op`, `app_id`, `pubkey_fpr`, `sha256`, `uid`, `pid`, `result`) to a dedicated audit log file (`O_APPEND | O_NOFOLLOW | O_CLOEXEC`) on every `install`, `rollback`, `remove`, and `audit-store` run, closing the observability gap between KiraOS and NT's SACL/LSA audit pipeline.

### 3.3 `kira-init` (`src/kira_init.c`)

1. **Per-Service Privilege Dropping & FD Hygiene on `fork()`/`execv()`**:
   - Extend `kira_sup_service_t` with explicit security attributes: `uid`, `gid`, `no_new_privs` (default `true`), `cap_mask` (default `0`), and optional `seccomp_profile` / `landlock_profile`.
   - In the child path of `fork()` (`src/kira_init.c:161-175`), before `execv()`:
     1. Close all inherited non-stdio file descriptors (`close_range(3, ~0U, 0)` with `/proc/self/fd` fallback) so daemons never inherit the supervisor control socket FD.
     2. Drop supplementary groups (`setgroups(0, NULL)`), drop `setresgid()`/`setresuid()` to the service's dedicated unprivileged account, drop unused bounding-set capabilities, and set `PR_SET_NO_NEW_PRIVS=1`.
     3. Apply the service's Landlock + Seccomp-BPF profile before `execv()`.
2. **Split Read-Only vs. Mutating Control Plane Authorization**:
   - Eliminate same-UID ambient authority on the `kira-init` control socket by either:
     - Exposing two sockets: `kira-init-ro.sock` (`0660`, read-only `list`/`status`/`health`) and `kira-init-admin.sock` (`0600`, root/admin-only `restart`/`stop`/`shutdown`), **and/or**
     - Checking `SO_PEERCRED` (`uid`, `gid`, `pid`) plus `SO_PEERPIDFD` / peer cgroup membership so sandboxed user apps (`user-app.slice`) are unconditionally denied mutating supervisor verbs even when running under the same UID.
3. **Structured Reference-Monitor Audit Trail on the Supervisor Socket**:
   - Log every accepted and rejected `SO_PEERCRED` command (`peer_pid`, `peer_uid`, `peer_gid`, `cmd`, `decision`, `reason`) to a ring-buffered audit log (with rate-limiting against log-flood DoS), bringing NT's `SeAccessCheckAndAuditAlarm` accountability to KiraOS's core service supervisor.
