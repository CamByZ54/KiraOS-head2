# Subsystem 13: Plug-and-Play (PnP) Device Enumeration, HID/Input & Hotplug vs Linux `udev` / `evdev` / `hidraw` / Wayland `wl_seat`

> **Clean-Room Research Provenance & Scope**
> This architectural study was produced under strict clean-room rules by inspecting high-level directory layouts and subsystem boundaries from archival MS-DOS 2.0/4.0 (`v2.0/source/DEVDRIV.txt`, `v4.0/src/BIOS/MSCON.ASM`), Windows XP SP1 (`base/ntos/io/pnpmgr/devnode.c`, `notify.c`, `drivers/wdm/input/hidclass/dispatch.c`, `drivers/wdm/input/hidparse/`, `drivers/wdm/input/hidusb/`, `drivers/input/kbdclass/kbdclass.c`, `drivers/input/mouclass/mouclass.c`), and Windows 2000 (`private/ntos/w32/ntuser/kernel/ntinput.c`, `input.c`, `desktop.c`) trees read in-memory via Python `zipfile` without extracting archives to disk. It cross-compares those models with modern Linux `udev`/`evdev`/`hidraw`/Wayland `wl_seat` and the live **KiraOS `v0.1.0-alpha`** headers (`include/kira_uevent.h`, `include/kira_udev_rules.h`, `include/kira_hid.h`, `include/kira_gamepad.h`, `include/kira_input.h`, `include/kira_wayland_seat.h`). Zero proprietary source code, comments, identifiers, or struct definitions are reproduced.

## 1. High-Level Architectural Synthesis

Device enumeration and human input sit at the intersection of **asynchronous hardware lifecycles** (USB/Bluetooth hotplug, composite peripherals, and sudden physical removal) and **high-trust security boundaries** (preventing background keyloggers and cross-session snooping while preserving sub-millisecond gaming latency).

### 1.1 From MS-DOS Static Driver Chains to Windows NT PnP, HIDClass & Win32k RIT

- **MS-DOS Linked Device Chain & BIOS `INT 16h` (`DEVDRIV.txt`, `MSCON.ASM`)**:
  - MS-DOS 2.0 replaced CP/M's fixed BIOS jump-table with a **static singly-linked list of installable device drivers** loaded at boot via `CONFIG.SYS`.
  - Each driver exposed a dual Strategy/Interrupt entry pair operating on request packets, but MS-DOS executed them synchronously on a single thread with no bus topology, dynamic arrival, or safe removal.
  - Console keyboard input (`MSCON.ASM`) polled/blocked directly on BIOS `INT 16h` (selecting standard `AH=00h` vs extended `AH=10h` scancode calls at boot, even colliding with `0E0h` extended-key prefixes vs codepage glyphs). Because real mode lacked privilege boundaries, any TSR could hook `INT 09h`/`INT 16h` globally.
- **Windows NT PnP Device Tree & Layered Input Stack (`pnpmgr/devnode.c`, `notify.c`, `hidclass/`, `kbdclass/`, `mouclass/`)**:
  - NT 5.x introduced a **hierarchical Device Node (`devnode`) tree** governed by an explicit finite state machine (`Initialized` -> `DriversAdded` -> `ResourcesAssigned` -> `Started` -> `QueryRemoved` / `RemovePendingCloses` -> `Removed` / `Deleted`).
  - Every physical device stack layers a parent-bus **PDO** (Physical Device Object), a function driver **FDO**, and optional upper/lower **Filter** objects.
  - **`HIDClass` (`hidclass/`, `hidparse/`, `hidusb/`)** acts as a bus-splitting class driver: a transport minidriver (`hidusb`) feeds raw USB HID reports into `HIDClass`'s FDO, `hidparse` compiles the USB HID 1.11 report descriptor into preparsed collection metadata, and `HIDClass` enumerates one **client PDO per Top-Level Application Collection** (splitting a composite keyboard+mouse+consumer-control receiver into independent logical stacks).
  - **`kbdclass` & `mouclass`** attach above keyboard/mouse port drivers (PS/2 or HID) and multiplex all hotplugged devices into a unified **"GrandMaster" class ring buffer** drained by Win32k's kernel-mode **Raw Input Thread (RIT)** (`ntinput.c`), which enforces Desktop/Window-Station isolation and intercepts the Secure Attention Sequence (`Ctrl+Alt+Del`).

### 1.2 Linux `udev`/`evdev`/`hidraw`/Wayland `wl_seat` & KiraOS `v0.1.0-alpha`

| Subsystem Layer | MS-DOS / Windows NT 5.x | Modern Linux Kernel & Compositor Stack | KiraOS `v0.1.0-alpha` Actual State |
|---|---|---|---|
| **Hotplug & Device Tree** | DOS static `CONFIG.SYS` list -> NT PnP `devnode` tree (`PDO`/`FDO`/`Filter`) + `notify.c` GUID events | Kernel `sysfs`/`kobject` tree + `NETLINK_KOBJECT_UEVENT` broadcast + userland `udev` rules | **Standalone C11 parsers**: `kira_uevent.h` (32-handler dispatcher, seqnum tracking) & `kira_udev_rules.h` (glob/attr rule evaluator) — not yet wired to a live netlink socket or `/dev` node manager |
| **HID & Input Abstraction** | `hidusb` -> `HIDClass` (per-collection PDOs) + `hidparse` -> `kbdclass`/`mouclass` GrandMaster | Kernel `hid-core` -> `/dev/hidraw*` (raw reports) + `input-core` -> `/dev/input/event*` (`evdev`) | **Standalone C11 libraries**: `kira_hid.h` (full HID 1.11 descriptor parser) & `kira_input.h` (`/proc/bus/input/devices` bitmap classifier) — no live `epoll`/`ioctl` reader yet |
| **Input Isolation & Focus** | Win32k RIT + Desktop/Session boundary + SAS (`Ctrl+Alt+Del`), weakened by same-desktop `SetWindowsHookEx` | Wayland `wl_seat` focus-only routing + `logind`/`seatd` FD passing (`EVIOCREVOKE`) + Landlock/cgroupv2 | **Strong arbiter core**: `kira_wayland_seat.h` (strict `LEAVE -> ENTER`, z-order hit-test, FPS pointer-lock, 10-slot touch); requires live compositor wiring + `kira_run` `/dev/input` denial |
| **Gaming & Haptics** | DirectInput / XInput / Raw Input over `HIDClass` PDOs | `evdev` (`EV_FF`/`EVIOCSFF`) + `hidraw` passthrough (`TAG+="uaccess"`) for Steam/Proton/Wine | `kira_gamepad.h` (radial deadzones, 6 curves, XInput/DualSense/evdev ingest, disconnect state clear); missing `EV_FF`/haptics output path & `hidraw` uevent subsystem enum |

## 2. Six Deep Self-Q&A Pairs

### Q1: How did NT's PnP `devnode` tree and surprise-removal state machine solve MS-DOS's static driver-chain limitations, and how does Linux `kobject_uevent` map onto that lifecycle?

**Answer:**
MS-DOS assumed every device existed before `CONFIG.SYS` finished and never vanished before power-off; unplugging hardware mid-I/O either hung the BIOS loop or corrupted memory. NT 5.x's PnP Manager (`devnode.c`, `notify.c`) solved hotplug by separating **physical presence** (owned by the parent bus driver's PDO) from **open client handles** (tracked via reference counts and `RemovePendingCloses` / `DeletePendingCloses` states):

1. **Graceful vs. Surprise Removal**:
   - Safe ejection sends a vetoable `QueryRemoved` notification (`GUID_TARGET_DEVICE_QUERY_REMOVE`) so apps can flush and close handles cleanly.
   - Physical yanking triggers `IRP_MN_SURPRISE_REMOVAL`, forcing drivers to fail pending I/O and release hardware immediately while keeping the zombie device object alive until the last open handle closes.
2. **Linux `sysfs` + `kobject_uevent` Equivalent**:
   - Linux splits topology (`sysfs`/`kobject`) from policy (userland `udev`). Kernel hotplug emits ordered `NETLINK_KOBJECT_UEVENT` messages (`add`, `bind`, `change`, `unbind`, `remove`) carrying monotonic `SEQNUM`s.
   - Open `evdev`/`hidraw` file descriptors transition cleanly to returning `-ENODEV` on surprise unplug without crashing readers.
3. **KiraOS Alignment (`include/kira_uevent.h`)**:
   - `kira_uevent.h` already models all 8 actions (`ADD`..`OFFLINE`), `devpath`/`devname`/`major`/`minor`, up to 32 auxiliary properties, and `out_of_order_seqnums` telemetry—providing the exact primitives for deterministic hotplug reconciliation once backed by a live `AF_NETLINK` socket and boot-time `/sys` coldplug scan.

### Q2: How do NT's `HIDClass` + `kbdclass`/`mouclass` compare to Linux's `evdev` + `hidraw` + `udev` split, and what gaps remain in KiraOS's `kira_hid.h` / `kira_input.h` / `kira_udev_rules.h`?

**Answer:**
NT's `HIDClass` (`dispatch.c`) + `hidparse` decompose a single USB HID device into per-Application-Collection child PDOs so `kbdhid` and `mouhid` can feed `kbdclass`/`mouclass`'s unified "GrandMaster" ring without knowing whether the underlying transport is USB, Bluetooth, or PS/2. Linux mirrors this separation cleanly: in-kernel `hid-core` parses report descriptors to expose normalized semantic events on `/dev/input/event*` (`evdev`, enumerated in `/proc/bus/input/devices`) while simultaneously exposing raw, unparsed HID report streams on `/dev/hidraw*` for specialized devices (DualSense haptics, macro keyboards, FIDO2 security keys).

Cross-referencing KiraOS `v0.1.0-alpha` shows strong pure-C11, zero-allocation foundations with three concrete integration gaps:

1. **`include/kira_hid.h`**:
   - Implements a complete, bounded USB HID 1.11 descriptor parser (8-deep Global Push/Pop stack, 16-deep collections, composite multi-collection bitmasking, up to 32 Report IDs and 128 fields, per-report bit/byte sizing).
   - **Gap**: Lacks a live `/dev/hidraw*` `HIDIOCGRDESCSIZE`/`HIDIOCGRDESC` loader and bit-field report unpacker.
2. **`include/kira_input.h`**:
   - Parses `/proc/bus/input/devices` (including 768-bit `KEY_*` bitmaps and `KIRA_EV_FF = 0x15U`) and classifies keyboards, mice, touchpads, and 6 gamepad families.
   - **Gap**: Does not yet open `/dev/input/event*` descriptors via `epoll` or handle `SYN_DROPPED` state resynchronization (`EVIOCGKEY`/`EVIOCGABS`).
3. **`include/kira_udev_rules.h` & `include/kira_uevent.h`**:
   - Evaluates `==`/`!=`/`=`/`+=`/`:=`, `ATTRS{}`/`ATTR{}`/`ENV{}`, wildcards, and octal `MODE`/`OWNER`/`GROUP`/`TAG[]`/`SYMLINK[]`.
   - **Gap**: `kira_uevent_subsystem_t` lacks a first-class `KIRA_UEVENT_SUBSYS_HIDRAW` enum (currently mapped to `OTHER`), and neither module yet applies `chmod`/`chown`/ACL changes to `/dev`.

### Q3: Why did NT's Desktop/Session input boundary still leave room for userland keyloggers, and how do Wayland `wl_seat` + Landlock/cgroupv2 device gating close that hole in KiraOS?

**Answer:**
In Windows NT (`ntinput.c`, `desktop.c`), Win32k's Raw Input Thread routes hardware input strictly to the active interactive Desktop (`Default` vs `Winlogon` secure desktop) and reserves `Ctrl+Alt+Del` (SAS) so untrusted apps cannot spoof credential prompts or sniff another user's session. However, **within the same user Desktop**, legacy Win32 APIs (`SetWindowsHookEx(WH_KEYBOARD_LL)`, `GetAsyncKeyState`, and background Raw Input `RIDEV_INPUTSINK`) allowed any unprivileged process to eavesdrop on keystrokes meant for a browser or password manager.

Wayland eliminates intra-session keylogging structurally when paired with Linux sandbox enforcement:

- **Compositor-Only Hardware Ownership**: Only the compositor opens `/dev/input/event*` (ideally via a minimal seat broker that calls `ioctl(fd, EVIOCREVOKE, 0)` on VT switch so background sessions lose hardware access immediately).
- **Focus-Only Routing (`include/kira_wayland_seat.h`)**: `wl_seat` delivers `KBD_KEY` and `PTR_MOTION` exclusively to the currently focused surface, emitting strict `KBD_LEAVE -> KBD_ENTER` transitions with pressed-key arrays, XKB modifiers, and wrap-safe monotonic `uint32_t` serials.
- **Sandbox Device Gating (`kira-run`)**: Because Wayland cannot stop a rogue app from opening `/dev/input/event*` directly if filesystem permissions allow it, `kira-run` must keep sandboxed apps out of the `input` group and deny `/dev/input` via Landlock + cgroupv2 device rules—granting narrow per-device ACLs only to explicit gamepads or FIDO2 `hidraw` nodes.

### Q4: How should KiraOS handle gaming controller hotplug, surprise unplug, force feedback/haptics, and Wine/Proton `hidraw` vs `evdev` passthrough?

**Answer:**
Modern Linux/Proton gaming relies on **two complementary controller paths**: standard XInput/DirectInput games consume normalized `evdev` + `EV_FF` (`EVIOCSFF` rumble effects), whereas Sony DualSense, DualShock 4, Switch Pro, and Steam Input require **direct `/dev/hidraw*` passthrough** for gyro/accelerometer telemetry, touchpads, lightbars, and adaptive trigger resistance.

KiraOS's `include/kira_gamepad.h` already implements the core input-shaping and surprise-removal invariants: pure-C11 radial deadzones, outer-ring clamping, 6 response curves, custom button remaps, rising/falling edge snapshots, VID/PID profile detection (Xbox `0x045E`, Sony DualSense `0x054C:0x0CE6`/`0x0DF2`, Valve Steam Deck `0x28DE:0x1205`), and `kira_gp_set_connected(ctx, false)` which immediately zeroes live axes and buttons on unplug so games never suffer stuck-stick spin. Two pieces remain for AAA gaming parity:

1. **Per-Device `hidraw` ACL Gating**: Match `SUBSYSTEM=="hidraw"` + whitelisted `ATTRS{idVendor}`/`ATTRS{idProduct}` in `kira_udev_rules.h` to grant `TAG+="uaccess"` *only* to gamepads and VR trackers—never keyboard/mouse `hidraw` nodes (which would re-open a keylogger vector).
2. **Haptics & Rumble Output**: Pair `kira_gamepad.h` with a thin `EV_FF` (`EVIOCSFF` upload / `EV_FF` play/stop) helper and DualSense HID output-report wrapper, ensuring all motors are unconditionally stopped on disconnect or focus loss.

### Q5: How does Wayland's pointer-lock/relative-pointer model in `kira_wayland_seat.h` improve on NT's cursor-clipping and mouse coalescing for FPS games?

**Answer:**
In NT (`input.c`), standard `WM_MOUSEMOVE` messages are coalesced (`QF_MOUSEMOVED`) and subject to desktop acceleration and screen-edge clamping, forcing FPS titles to rely on `ClipCursor` + `SetCursorPos` warps or `WM_INPUT` Raw Input. `include/kira_wayland_seat.h` implements the Wayland `zwp_pointer_constraints_v1` + `zwp_relative_pointer_v1` protocol pair directly:

- **Fullscreen Pointer Lock (`kira_seat_lock_pointer`)**: Rejects non-fullscreen surfaces (`KIRA_SEAT_ERR_NOT_FULLSCREEN`), pins the virtual cursor inside the locked surface, and emits unaccelerated `dx_unaccel`/`dy_unaccel` deltas with microsecond timestamps (`time_usec`) via `KIRA_SEAT_EVENT_PTR_RELATIVE_MOTION`.
- **Pointer Confinement (`kira_seat_confine_pointer`)**: Clamps strategy/MOBA cursors strictly inside a surface-local rectangle without hijacking global focus.
- **Unmap & Escape Invariant**: Whenever a locked surface unmaps, loses focus, or the user presses the compositor's reserved Secure Attention / Escape chord, `kira_seat_unlock_pointer()` must fire unconditionally and restore the cursor to `hint_sx`/`hint_sy`—preventing rogue fullscreen apps from trapping the user's pointer.

### Q6: How should KiraOS `v0.1.0-alpha` wire its 6 standalone C11 input/hotplug libraries into a minimal, zero-systemd pipeline without over-engineering?

**Answer:**
Today all six modules (`kira_uevent.c`, `kira_udev_rules.c`, `kira_hid.c`, `kira_gamepad.c`, `kira_input.c`, `kira_wayland_seat.c`) compile cleanly with unit tests but have zero cross-file call sites in `src/`. Rather than building a monolithic `systemd-udevd` clone or custom kernel input drivers, KiraOS should wire a **single lightweight hotplug + seat loop** (~300 lines of C11 glue):

1. **Coldplug + Live Netlink**: On startup, enumerate `/sys/class/input` and `/sys/class/hidraw` (plus `kira_input_discover()`), then poll an `AF_NETLINK` `NETLINK_KOBJECT_UEVENT` socket—strictly verifying `msg_name.nl_pid == 0` (kernel-origin only)—feeding `kira_uevent_dispatcher_ingest()`.
2. **Rule Evaluation & Safe Node Policy**: Bridge parsed `kira_uevent_t` properties into `kira_udev_eval_rules()` to apply `0660`/`uaccess` permissions exclusively to non-keyboard/non-mouse gamepads and FIDO2 `hidraw` nodes.
3. **Seat & Gamepad Dispatch**: Route keyboard/mouse/touch `/dev/input/event*` descriptors exclusively into `kira_seat_*` inside the compositor (handling `-ENODEV` surprise unplug and `SYN_DROPPED` resync), while routing gamepads through `kira_gamepad.h` + gated `hidraw` passthrough for Wine/Proton.

## 3. Clean-Room Invariants & Actionable Checklist for KiraOS `v0.1.0-alpha`

| Priority | Owner | Target KiraOS Files | Concrete Clean-Room Action |
|---|---|---|---|
| **P0** | **Team 1** | `include/kira_uevent.h`, `src/kira_uevent.c`, `src/kira_udev_rules.c` | Add `KIRA_UEVENT_SUBSYS_HIDRAW`; wire live `AF_NETLINK` (`NETLINK_KOBJECT_UEVENT`) listener enforcing `nl_pid == 0` + `/sys` coldplug into `kira_udev_eval_rules()` with strict `0600` default for keyboard/mouse nodes. |
| **P0** | **Team 1 / 2** | `src/kira_run.c`, `include/kira_wayland_seat.h` | Deny `/dev/input` to sandboxed apps via Landlock + cgroupv2 device rules; wire `kira_seat_*` into the live compositor loop with fullscreen-only pointer lock and an unbreakable compositor SAS/escape chord. |
| **P1** | **Team 2 / 3** | `src/kira_input.c`, `src/kira_gamepad.c` | Add live `epoll` `/dev/input/event*` reader handling `-ENODEV` surprise removal (`kira_gp_set_connected(ctx, false)` + `KBD_LEAVE`/`TOUCH_CANCEL`) and `SYN_DROPPED` (`EVIOCGKEY`/`EVIOCGABS`) state resync. |
| **P2** | **Team 3** | `src/kira_gamepad.c`, `src/kira_hid.c` | Add bounded `EV_FF` (`EVIOCSFF`) rumble upload/stop-on-disconnect and `/dev/hidraw*` `HIDIOCGRDESC` + DualSense output-report helpers for Wine/Proton haptics and adaptive triggers. |

### Actionable Clean-Room Invariants Checklist

- [ ] **Kernel-Origin Netlink Verification**: Reject any `NETLINK_KOBJECT_UEVENT` datagram where `nl_pid != 0` so unprivileged local processes cannot spoof fake `add`/`remove` hotplug events.
- [ ] **Zero Raw Keyboard/Mouse Access for Apps**: Keep all keyboard/mouse/touchpad `/dev/input/event*` and `/dev/hidraw*` nodes compositor-only (`0600`, `EVIOCREVOKE` on VT switch); allow `uaccess` only on explicitly matched gamepad/VR/FIDO2 VID:PID rules.
- [ ] **Zero Stuck Inputs on Surprise Removal**: On `-ENODEV` or `KIRA_UEVENT_ACTION_REMOVE`, immediately close the FD, call `kira_gp_set_connected(ctx, false)`, stop rumble motors, and emit `KBD_LEAVE` / `TOUCH_CANCEL` / `PTR_UNLOCKED`.
- [ ] **Mandatory `SYN_DROPPED` Resynchronization**: Whenever `evdev` signals `EV_SYN`/`SYN_DROPPED` under high load, re-query kernel bitmaps (`EVIOCGKEY`, `EVIOCGABS`) before forwarding further events to `kira_seat_*` or `kira_gamepad`.
- [ ] **Monotonic Seat Serials & Unbreakable Pointer Escape**: Preserve `kira_wayland_seat.h`'s non-zero wrap-safe serials and ensure fullscreen pointer lock is unconditionally released on surface unmap, focus loss, or compositor SAS chord.
- [ ] **Bounded HID Descriptor Parsing**: Keep `kira_hid.h`'s fixed stack/collection/field limits (`KIRA_HID_GLOBAL_STACK_MAX=8`, `KIRA_HID_MAX_COLLECTION_DEPTH=16`, `KIRA_HID_MAX_FIELDS=128`) strictly enforced against malicious USB descriptors.

### Architectural Non-Goals (Over-Engineering to Avoid)

- **Never Re-Implement Kernel HID/USB Transport Drivers**: Rely on Linux's in-kernel `hid-core`, `evdev`, and `hidraw` rather than duplicating NT's `hidusb`/`hidclass`/`kbdclass` stack in userland.
- **Never Expose Global Same-Session Keystroke Hooks**: Do not add X11 `XGrabKeyboard` or Win32 `SetWindowsHookEx(WH_KEYBOARD_LL)` equivalents; global shortcuts belong strictly in the trusted compositor shell.
- **Never Execute Arbitrary Shell Commands from Hotplug Rules**: Keep `kira_udev_rules.h` purely declarative (`MODE`, `OWNER`, `GROUP`, `TAG`, `SYMLINK`, `ENV`) with zero `RUN+=` shell execution surface.
- **Never Grant Broad `input` Group Membership to Apps**: Always gate gamepads and FIDO2 keys per-device rather than exposing the entire `/dev/input/` directory.
