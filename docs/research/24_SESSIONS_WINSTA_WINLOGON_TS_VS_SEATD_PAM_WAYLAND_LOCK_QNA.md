# Subsystem #24: Multi-User Sessions, Window Stations, Desktops & Secure Login — Clean-Room Deep Self-Q&A

**Date:** 2026-12-08 | **Target:** KiraOS `v0.1.0-alpha` | **Policy:** Strict Clean-Room Architectural Synthesis (zero proprietary code, comments, or structs copied)

## 1. Architectural Evolution Overview

| Era / System | Session & Isolation Model | Auth & Lock Boundary | Key Architectural Trade-off |
| :--- | :--- | :--- | :--- |
| **MS-DOS** (`1.x–4.x`) | Single-user real-mode; `COMMAND.COM` owns console, keyboard, and video hardware directly | None (no user identity, login gate, or screen lock) | Zero overhead, zero multi-user or input isolation |
| **Windows NT 3.5** | Single interactive session; user-mode `CSRSS` enforces `WinSta0` + `Default` / `Winlogon` / `Screen-saver` desktops | Monolithic `SYSTEM` `Winlogon` (`SAS`, `LSA`, `LOCK`, `SCRNSAVE`) traps `Ctrl+Alt+Del` and switches desktop | Spoof-proof login desktop and clear object ACLs, but hardcoded auth UI and single interactive session |
| **Win2K / NT 5.x (XP)** | Kernel-mode `win32k.sys` Window Stations/Desktops + **Terminal Services** (`hydra` / `termsrv`) per-session `csrss`/`winlogon` & Fast User Switching | Pluggable in-process **GINA** (`ginamgr`, `wlx`, `notify`, smartcard) inside `SYSTEM` `winlogon.exe` | Extensible multi-session & FUS, but in-process GINA DLLs widen `SYSTEM` TCB and `Session 0` shares UI with services |
| **Linux & KiraOS `v0.1.0-alpha`** | `seatd`/`logind` brokers DRM master & `evdev` FDs to unprivileged Ring-3 compositor; `kira-init` daemons are headless | Compositor-owned `ext-session-lock-v1`, `kira_wayland_seat` focus/grab revocation, `kira_passkey_ecdsa` FIDO2, `kira_vault` lock | Eliminates kernel GUI TCB, in-process auth plugins, and interactive service sessions; requires strict fail-closed lock state |

### Object Hierarchy & Trust-Boundary Shift
- **NT Hierarchy:** `Session (0..N)` -> `Window Station` (`WinSta0` interactive; `Service-0x0-...` non-interactive, scoping clipboard & global atom table) -> `Desktop` (`Default`, `Winlogon`, `Screen-saver`, scoping HWND trees, hooks, and input queues).
- **NT 3.5 -> Win2K Kernelization:** Moving `USER` window-station and desktop enforcement from user-mode `CSRSS` into kernel-mode `win32k.sys` reduced context-switch overhead but turned every desktop, hook, or window-message flaw into a Ring-0 privilege escalation.
- **KiraOS Hierarchy:** `Seat (seat0)` -> `Session (seatd/logind)` -> `Unprivileged Ring-3 Compositor` -> `Per-Client Wayland Connection` (isolated `wl_surface` namespace, explicit focus via `kira_wayland_seat`, zero cross-client window handles).

## 2. Deep Self-Q&A

### Q1. Why did NT's `Session 0` service-to-UI isolation matter (shatter attacks), and how does KiraOS avoid it?
In Windows NT 3.5 through NT 5.x, the first interactive console user logged into `Session 0` (`WinSta0\Default`), the same desktop where `SYSTEM` services marked interactive (`SERVICE_INTERACTIVE_PROCESS`) could create windows. Because Win32's window-message bus (`SendMessage`, `WM_TIMER`, `WM_COPYDATA`, edit-control messages) assumed cooperative desktop peers rather than strict per-window privilege boundaries, an unprivileged process on `WinSta0\Default` could inject messages or function-pointer payloads into an elevated service's window—classic **shatter attacks**. Microsoft ultimately had to enforce strict Session 0 Isolation in Vista (pushing all services into a non-interactive Session 0 and interactive users into Sessions `1+`).

KiraOS `v0.1.0-alpha` eliminates this vulnerability class by design:
- **Strictly headless daemons:** Background services supervised by `kira-init` run without any Wayland socket, display surface, or seat membership; any administrative UI must talk to daemons over authenticated IPC (Unix sockets/DBus) from an unprivileged user client.
- **No cross-client message bus:** Wayland exposes no global window handles (`HWND`), no cross-client `SendMessage`, and no global input hooks. Each client only manipulates its own `wl_surface` objects inside an unprivileged Ring-3 compositor.

### Q2. How does NT's Secure Attention Sequence (`Ctrl+Alt+Del`) compare to a Wayland compositor-owned lock screen (`ext-session-lock-v1`)?
NT's **SAS** (`Ctrl+Alt+Del`) is trapped by the keyboard driver/kernel input path and delivered exclusively to `Winlogon`, which switches the active desktop from `Default` to the ACL-protected `Winlogon` desktop. Because unprivileged apps on `Default` cannot intercept SAS, enumerate windows on `Winlogon`, or draw over it, a malicious fullscreen app cannot spoof the login prompt or log keystrokes.

On Wayland, the Ring-3 compositor directly owns the `evdev` input stream and KMS/DRM scanout, so `ext-session-lock-v1` builds an equivalent isolation boundary without a kernel-mode desktop object:
1. When a lock client binds `ext_session_lock_v1`, the compositor immediately halts presentation of normal client surfaces, blanks/occludes every output until the lock surface commits, and routes keyboard/pointer/touch events *exclusively* to the lock surface.
2. **Fail-closed crash invariant:** If the lock client crashes or disconnects while locked, the compositor MUST keep all outputs blanked and refuse to restore normal client focus until a trusted fallback greeter re-authenticates the user.
3. **Trusted path gap vs. SAS:** Unlike kernel-trapped `Ctrl+Alt+Del`, a rogue fullscreen app can still mimic a lock screen unless the user initiates lock via a compositor-reserved hardware chord (e.g., `Super+L` or a kernel-level Secure Attention Key) that clients can never grab or inhibit.

### Q3. What was the security blast radius of NT's in-process `GINA` DLL model, and how do isolated auth helpers, FIDO2, and `kira_vault` improve on it?
Win2K/NT 5.x replaced NT 3.5's hardcoded logon UI with **GINA** (`msgina.dll` or vendor replacements) plus `WLX` notification DLLs loaded directly into `winlogon.exe`'s `SYSTEM` address space. Any memory-safety bug, deadlock, or privilege-escalation flaw in a third-party biometric, smartcard, or VPN GINA DLL yielded immediate `SYSTEM` compromise or bricked interactive logon—leading Windows Vista to replace GINA with out-of-process Credential Providers.

KiraOS keeps the authentication TCB minimal, modular, and process-isolated:
- **Out-of-process auth helper:** The lock/greeter UI runs unprivileged and delegates verification over a narrow IPC boundary to a dedicated auth verifier (PAM or minimal auth daemon), never loading third-party auth DLLs into the compositor or `kira-init`.
- **Hardened hardware passkeys (`include/kira_passkey_ecdsa.h`):** Enforces strict canonical ASN.1 DER ECDSA P-256 decoding (`kira_pkecdsa_der_to_raw64`), low-S malleability normalization (`kira_pkecdsa_normalize_low_s`), affine P-256 on-curve checks (`kira_pkecdsa_p256_point_on_curve`), and `COSE_Key` (`ES256`/`EdDSA`) validation—eliminating ASN.1 and malleability bugs in passwordless FIDO2 unlock.
- **Vault-coupled lock (`include/kira_vault.h`):** Locking the session synchronously calls `kira_vault_lock()`, wiping `enc_key` and `mac_key` via non-optimizable `kira_vault_secure_zero()` and requiring constant-time verification (`kira_vault_ct_memcmp`) before re-deriving keys with PBKDF2-HMAC-SHA256 + ChaCha20/HMAC-SHA256 on unlock.

### Q4. How do Fast User Switching and DRM master/input revocation map to `kira_wayland_seat`?
NT 5.1 (XP) layered **Fast User Switching** onto Terminal Services (`termsrv` / `hydra`): each logged-in user occupies an isolated session with its own `win32k` session space, `csrss`, and `winlogon`, while switching users disconnects one session's console display/input drivers and reconnects another's.

On Linux and KiraOS, `seatd` or `systemd-logind` brokers shared console hardware across concurrent user sessions:
1. **Kernel-enforced device handoff:** On VT/session switch out, the seat broker invokes `drmDropMaster()` on the outgoing compositor's KMS FD and `EVIOCREVOKE` (or pause) on its `evdev` input FDs, guaranteeing a background session cannot sniff keystrokes or scan out frames.
2. **Deterministic seat revocation (`include/kira_wayland_seat.h`):** Before suspending, locking, or yielding DRM master, the compositor must sweep `kira_seat_t` state cleanly:
   - Call `kira_seat_unlock_pointer()` to break any fullscreen game `KIRA_SEAT_PTR_MODE_LOCKED` or `CONFINED` grab (`zwp_pointer_constraints_v1`).
   - Call `kira_seat_touch_cancel()` to flush all active touch slots (`KIRA_SEAT_MAX_TOUCH_SLOTS = 10`) with `KIRA_SEAT_EVENT_TOUCH_CANCEL`.
   - Call `kira_seat_set_keyboard_focus(seat, 0)` so the outgoing surface receives `KIRA_SEAT_EVENT_KBD_LEAVE` and no held keys leak across focus transitions.

### Q5. How does NT's Window Station scoping (clipboard, atoms, screen capture) compare to Wayland's security model?
In NT, the **Window Station** (`WinSta0`) is the boundary for the clipboard and global atom table, while **Desktops** partition input and window visibility—meaning any two apps on `WinSta0\Default` can silently read each other's clipboard or capture the entire desktop framebuffer via `BitBlt`.

Wayland narrows both surfaces by default:
- **Focus-gated clipboard:** `wl_data_device` only delivers clipboard selection offers to the surface currently holding keyboard focus in `kira_wayland_seat`, blocking background clipboard sniffers.
- **Explicit screen-capture consent:** Unprivileged clients cannot read back other clients' buffers or the composite framebuffer; screen capture requires explicit compositor/portal authorization and is automatically suspended whenever `ext-session-lock-v1` is active.

### Q6. What are the concrete clean-room engineering takeaways for KiraOS `v0.1.0-alpha`?
1. **Add atomic lock/suspend revocation to `kira_wayland_seat`:** Introduce `kira_seat_revoke_all_focus(kira_seat_t *seat)` to atomically release pointer constraints, cancel all 10 touch slots, clear `pressed_keys[]`, and emit `KBD_LEAVE`/`PTR_LEAVE` on `ext-session-lock-v1` activation or `seatd` VT switch.
2. **Enforce compositor-reserved SAS chords & fail-closed lock state:** Intercept lock/switch hotkeys (`Super+L`, `Ctrl+Alt+Fn`) inside compositor input dispatch *before* `kira_seat_keyboard_key()` routes to clients, and keep all outputs solid-blanked if the lock client dies abnormally.
3. **Couple session lock to `kira_vault_lock()`:** Invoke `kira_vault_lock()` synchronously on lock, idle-timeout, and suspend so `enc_key`/`mac_key` are zeroized in RAM before sleep or user switch.
4. **Keep auth out-of-process with `kira_passkey_ecdsa`:** Run password and FIDO2/WebAuthn verification inside an isolated helper enforcing canonical low-S DER and validated `COSE_Key` descriptors, keeping third-party auth parsing out of both the compositor and `kira-init`.
5. **Preserve strict daemon-to-UI separation:** Keep `kira-init` daemons permanently headless with no Wayland socket access, eliminating NT's Session 0 shatter-attack surface by architecture.

## 3. Session Lock & VT-Switch Sequence Contract (KiraOS `v0.1.0-alpha`)

### Lock Activation (`Super+L`, Idle, or Suspend)
1. Compositor intercepts reserved chord before `kira_seat_keyboard_key()` client delivery.
2. Compositor sweeps `kira_seat_t`: `kira_seat_unlock_pointer()`, `kira_seat_touch_cancel()`, `kira_seat_set_keyboard_focus(seat, 0)`.
3. Compositor halts normal surface presentation, suspends screencopy portals, and blanks outputs.
4. Session daemon synchronously executes `kira_vault_lock()` (`kira_vault_secure_zero()` wipes `enc_key` and `mac_key`).
5. Lock client binds `ext-session-lock-v1` and commits per-output lock surfaces; compositor routes input exclusively to the lock surface.

### Unlock Verification & VT/Session Switch
1. Lock client sends passphrase or WebAuthn assertion over IPC to isolated auth helper (`kira_passkey_ecdsa` validates canonical low-S DER + on-curve P-256 `COSE_Key`).
2. On verified auth, `kira_vault_unlock()` verifies constant-time MAC (`kira_vault_ct_memcmp`) and re-derives session keys; lock client sends `unlock_and_destroy`.
3. On Fast User Switch (`Ctrl+Alt+Fn`), `seatd`/`logind` calls `drmDropMaster()` + `EVIOCREVOKE` on outgoing session FDs before granting DRM master to the target session's compositor.

## 4. Historical Failure Modes -> KiraOS Defenses

| Legacy NT Failure Mode | Root Architectural Cause | KiraOS `v0.1.0-alpha` Clean-Room Defense | Primary Module / Protocol |
| :--- | :--- | :--- | :--- |
| **Session 0 Shatter Attacks** | Interactive `SYSTEM` services shared `WinSta0\Default` message bus | Headless `kira-init` daemons; zero cross-client window messages | `kira-init` + Ring-3 Wayland |
| **GINA `SYSTEM` Compromise** | Third-party auth DLLs loaded in-process inside `winlogon.exe` | Process-isolated auth helper + strict canonical FIDO2 codec | `include/kira_passkey_ecdsa.h` |
| **Spoofed Lock / Stuck Grabs** | Fullscreen apps grabbing input or mimicking password dialogs | Reserved compositor SAS chord, fail-closed blanking, atomic grab sweep | `ext-session-lock-v1`, `include/kira_wayland_seat.h` |
| **Plaintext Keys on Suspend** | Cached credentials left live in memory during lock/switch | Synchronous key zeroization on lock before sleep/VT switch | `include/kira_vault.h` (`kira_vault_lock`) |
| **Background Input Sniffing** | Global desktop hooks / shared console handles across sessions | Kernel `EVIOCREVOKE` + `drmDropMaster()` via seat broker | `seatd` / `logind` + `kira_wayland_seat` |
