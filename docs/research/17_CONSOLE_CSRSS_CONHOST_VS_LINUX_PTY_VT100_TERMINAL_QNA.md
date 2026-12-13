# Subsystem 17: Console Architecture (`CON`/`ANSI.SYS` -> `CSRSS`/`ConHost`/ConPTY) vs. Linux PTY & VT100
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural analysis of MS-DOS `CON`/`ANSI.SYS` (`MS-DOS-main.zip`) and Windows NT/2000 Console Subsystem (`csrss` / `winsrv` / `ntcon` LPC screen buffers, input record queues, and ConHost/ConPTY evolution in `nt5src-master.zip` and `win2k-master.zip`), cross-referenced against KiraOS `v0.1.0-alpha` (`include/kira_pty.h`, `include/kira_pty_vt100.h`, `include/kira_vt.h`, `include/kira_term_ui.h`).
- **Clean-Room Compliance:** Zero proprietary source code, comments, or struct layouts are reproduced; strictly high-level architectural concepts, layering, invariants, and Linux-native engineering trade-offs.

## 1. Architectural Layering Map

- **MS-DOS (`CON` + `ANSI.SYS`):**
  - Built-in real-mode character device driver (`CON`) layered directly over BIOS keyboard (`INT 16h`) and video (`INT 10h`) services.
  - Optional `ANSI.SYS` driver replaces `CON` to interpret a small CSI escape subset (cursor movement, SGR colors, video modes) and historically supported keyboard-string redefinition ("ANSI bombs") because input and output shared unprivileged real-mode memory.
- **NT/2000 Console Subsystem (`kernel32` <-> `csrss.exe`/`winsrv`):**
  - Client console APIs marshal requests over LPC to the privileged `csrss` subsystem server rather than kernel file I/O.
  - The server owns an authoritative 2D screen-buffer row array (character cells + run-length-encoded attribute runs + circular top-row index for O(1) full-screen scrolling), a circular typed input-event queue (keyboard, mouse, resize records), and synthesized console handles distinct from kernel `File` handles.
- **Linux PTY + Unprivileged Terminal Emulator:**
  - The kernel (`ptmx`/`devpts` + `n_tty` line discipline) provides only a bidirectional byte pipe, `termios` canonical/raw framing, `winsize` + `SIGWINCH`, and session/process-group job control (`setsid`, `TIOCSCTTY`, `tcsetpgrp`).
  - All escape-sequence parsing, cell-grid storage, scrollback, Unicode shaping, and GPU compositing live in an unprivileged user-space emulator.
- **KiraOS `v0.1.0-alpha` Current Terminal Stack:**
  - `include/kira_pty.h` / `src/kira_pty.c` — Pure-C11 Linux PTY wrapper (`posix_openpt`, `grantpt`, `unlockpt`, `ptsname_r`, `setsid`, `TIOCSCTTY`, `TIOCSWINSZ`, non-blocking master I/O) with an embedded 64x128 line ring and minimal 3-state CSI stripper.
  - `include/kira_pty_vt100.h` / `src/kira_pty_vt100.c` — Streaming VT100/CSI emulator (64x160 `uint32_t` UTF-8 cell grid, 3 parser states `GROUND`/`ESC`/`CSI_PARAM`, 16-color SGR).
  - `include/kira_vt.h` / `src/kira_vt.c` — Parallel 40x100 8-bit `char` VT emulator with `OSC`/`OSC_ESC`/`CHARSET` states, `?25h`/`?25l` cursor toggle, and Aurora ARGB palette mapping.
  - `include/kira_term_ui.h` — Fixed-capacity line-editing/scrollback UI widget (`128`-byte input, `256`-line scrollback, `64`-entry history, built-in commands) decoupled from the VT grid.

## 2. Compact Architectural Comparison

| Dimension | MS-DOS `CON` / `ANSI.SYS` | NT/2000 `CSRSS` (`ntcon`) | Windows `ConHost` + `ConPTY` | Linux PTY + Unprivileged Emulator |
|---|---|---|---|---|
| **Control & Data Plane** | Synchronous BIOS `INT 10h`/`16h` character driver | LPC RPCs to `csrss` (structured 2D buffers + input records) | Kernel `ConDrv` IRP broker -> per-console `conhost.exe` + VT pipe | Kernel `/dev/ptmx` <-> `/dev/pts/N` byte stream + `ioctl` |
| **Privilege Boundary** | None (real-mode ring 0 flat memory) | High-privilege `SYSTEM` subsystem process (`csrss.exe`) | Per-console unprivileged `conhost.exe` | Unprivileged terminal emulator; kernel enforces `devpts` UID/GID |
| **Screen & Input Model** | Direct video RAM + BIOS scan-code buffer | Authoritative 2D cell grid + typed input-event ring | Dual mode: legacy Win32 cell APIs or VT100/ANSI stream | Pure byte stream; emulator owns cell grid, scrollback, and fonts |
| **Signal / Resize** | Static video mode; `INT 23h` Ctrl+Break | Remote thread injection for `Ctrl+C`; resize input record | `Ctrl+C` event + ConPTY `ResizePseudoConsole` VT sync | Kernel `n_tty` `SIGINT`/`SIGTSTP` to fg PGID; `TIOCSWINSZ` -> `SIGWINCH` |
| **Compositor Fit** | Text-mode hardware framebuffer | Server-drawn GDI window (shatter-attack risk) | Out-of-process VT bridge to modern GPU terminals | Native Wayland/EGL surface; zero privileged UI code |

## 3. Deep Architectural Self-Q&A

### Q1. How did MS-DOS `CON`/`ANSI.SYS` evolve into NT's `CSRSS` LPC console architecture, and why did Win32 lack native PTYs until ConPTY?
MS-DOS modeled the console as a synchronous character device (`CON`) over BIOS `INT 10h`/`16h`, with `ANSI.SYS` interposing an optional CSI state machine on writes while full-screen TUI tools bypassed DOS to write directly to VGA text memory. Windows NT prohibited direct hardware access and moved console management into `csrss.exe` (`winsrv`/`ntcon`).

- **Why LPC + 2D screen buffers instead of byte streams:** Win32 exposed random-access 2D grid APIs (`WriteConsoleOutput`, `SetConsoleCursorPosition`, `ScrollConsoleScreenBuffer`) and typed input records (virtual-key codes, scan codes, mouse events) rather than an in-band escape stream. `kernel32` therefore routed tagged console handles over LPC messages to `csrss` instead of standard `NtReadFile`/`NtWriteFile` pipes.
- **Dual I/O paths inside `ntcon`:** Cooked line editing (`ReadConsole` with command history and line recall) and raw input-event reads (`ReadConsoleInput`) both pulled from the same server-side circular input ring, while `Ctrl+C`/`Ctrl+Break` delivery required `csrss` to inject a remote control thread into each attached client process.
- **Why Win32 lacked native PTYs until Windows 10 ConPTY:** Because console handles were not real kernel stream objects and apps could mutate arbitrary `(x, y)` cells directly, third-party emulators could not interpose a POSIX-style master/slave byte pair without breaking native binaries. Workarounds relied on hidden consoles and screen-scraping (`winpty`) until Windows 7 split rendering out of `csrss` into `conhost.exe`, Windows 8 introduced `condrv.sys` to turn console handles into real kernel file objects, and Windows 10 added **ConPTY** to translate legacy 2D buffer mutations into outbound VT sequences and inbound VT bytes back into Win32 input records.

### Q2. What privilege and isolation hazards plagued `CSRSS` consoles, and how does Linux's kernel PTY + unprivileged emulator model eliminate them?
In NT/2000, `csrss.exe` ran as `SYSTEM`, hosted console windows directly on the interactive desktop, processed GDI rendering/clipboard/font dialogs, and maintained every session's console handle table and screen buffers inside one critical system process.

- **NT/2000 `CSRSS` blast radius:**
  - Any parser defect, malformed LPC capture buffer, or Win32 window-message ("shatter") exploit targeting a `csrss` console window risked privilege escalation to `SYSTEM`.
  - Terminating `csrss` triggers an immediate kernel bugcheck, coupling unprivileged CLI/UI rendering directly to OS liveness.
  - Shared desktop/clipboard access inside a privileged server widened the cross-session attack surface.
- **Linux privilege inversion:**
  - The Linux kernel's `ptmx`/`devpts` driver handles only minimal, bounded byte transport, `termios` line discipline, and signal dispatch.
  - The terminal emulator runs as an ordinary unprivileged user process inside the Wayland session: a parser crash or GPU rendering fault kills only that window, never the kernel or peer sessions.
  - `grantpt`/`unlockpt` and `devpts` mount isolation (`ptmxmode=0666`, per-namespace instances) enforce strict UID/GID ownership on `/dev/pts/N`, and no privileged daemon ever parses untrusted escape sequences or rasterizes untrusted fonts.

### Q3. Why is the Paul Williams VT500 state machine essential for terminal parsers, and how do we defend against terminal-injection attacks (`OSC 52`, title spoofing, `TIOCSTI`)?
Ad-hoc `if/else` escape parsers desynchronize on split TCP/PTY reads, interleaved C0 controls (`0x00..0x1F`), `CAN`/`SUB` (`0x18`/`0x1A`) aborts, or unhandled `DCS`/`OSC`/`APC` strings—leaking control payloads onto the grid or wedging the terminal.

- **Paul Williams VT500 invariants:**
  - Defines total transitions for every byte `0x00..0xFF` across explicit states (`GROUND`, `ESCAPE`, `ESCAPE_INTERMEDIATE`, `CSI_ENTRY`, `CSI_PARAM`, `CSI_INTERMEDIATE`, `CSI_IGNORE`, `OSC_STRING`, `DCS_*`, `SOS_PM_APC_STRING`).
  - Guarantees O(1) bounded work per byte, clean `CAN`/`SUB`/`ESC` interruption from any state, and silent consumption of malformed sequences via `CSI_IGNORE` rather than printing stray parameter bytes.
  - Caps parameter counts (e.g., 16 params) and string payload lengths (`OSC`/`DCS` bounded buffers) to prevent unbounded memory growth.
- **Mandatory terminal-injection defenses:**
  1. **Clipboard (`OSC 52`) policy:** Permanently deny silent clipboard *reads* (`OSC 52;c;?`), and gate *writes* behind explicit user configuration plus a strict payload cap (e.g., 64 KiB) so untrusted logs or remote SSH sessions cannot exfiltrate or poison the clipboard.
  2. **Title spoofing & query-response injection:** Sanitize `OSC 0/2` window titles (strip C0/C1 controls, cap length) and disable legacy `CSI 21 t` (title readback) and `ENQ` answerback strings so untrusted stdout cannot synthesize keystrokes into stdin.
  3. **`TIOCSTI` input-queue injection:** Historically, a sandboxed child holding a controlling TTY could push fake keystrokes into a parent shell's input queue via `ioctl(fd, TIOCSTI, &ch)`. Enforce `dev.tty.legacy_tiocsti=0` (Linux 6.2+) system-wide and deny `TIOCSTI` in seccomp-BPF profiles for untrusted processes.

### Q4. How do `SIGWINCH`, canonical vs. raw `termios`, job control (`tcsetpgrp`), and UTF-8 wide-character/grapheme cell grids interact?
POSIX cleanly separates **line-discipline state** (kernel) from **visual grid layout** (user-space emulator):

- **Resize (`SIGWINCH`):** On compositor surface resize, the emulator recomputes `(cols, rows)`, reflows or clips its cell grid, and issues `ioctl(master_fd, TIOCSWINSZ, &ws)` (including `ws_xpixel`/`ws_ypixel` for Sixel/Kitty graphics). The kernel atomically updates PTY geometry and delivers `SIGWINCH` to the foreground process group.
- **Canonical vs. raw `termios`:** In canonical (`ICANON | ECHO | ISIG`) mode, the kernel buffers lines, handles erase/kill, and converts `Ctrl+C`/`Ctrl+Z` into `SIGINT`/`SIGTSTP`. Full-screen TUI apps (`vim`, `htop`, shells with line editors) switch the slave to raw mode (`cfmakeraw`) to read single bytes and escape sequences directly. Setting `IUTF8` on initial slave `termios` ensures canonical backspace erases full UTF-8 codepoints rather than single bytes.
- **Job control (`tcsetpgrp`):** In the forked child, `setsid()` + `TIOCSCTTY` creates a new session and controlling TTY; interactive shells then isolate pipelines into distinct process groups and switch the foreground group via `tcsetpgrp()`. On terminal close, signaling `-child_pid` (the full process group) prevents orphaned background jobs from surviving.
- **UTF-8 wide characters & graphemes:** Storing one `uint32_t` per cell breaks CJK double-width glyphs (`wcwidth == 2`), combining diacritics (`wcwidth == 0`), and emoji ZWJ clusters. A robust grid tags cells as `NORMAL`, `WIDE_LEAD`, or `WIDE_TRAIL` with an optional overflow cluster pool, and clears paired cells whenever either half of a wide glyph is overwritten.

### Q5. How do Wine and Proton bridge Win32 Console APIs onto Linux PTYs without `csrss`?
Wine/Proton implement a user-mode `conhost.exe` (coordinated with `wineserver` and `kernelbase`/`kernel32`) that mirrors modern Windows' `ConDrv`/`ConPTY` split on top of Linux PTYs:

- **Attachment & dual-mode bridging:** When a Win32 console binary runs inside a KiraOS terminal or Proton launcher, Wine attaches to the inherited POSIX TTY (or allocates a PTY pair for `CREATE_NEW_CONSOLE`) and maintains an in-memory Win32 screen buffer for legacy `WriteConsoleOutput`/`ReadConsoleOutput` calls.
- **Bidirectional translation:** `conhost.exe` diffs 2D buffer updates into outbound VT100/xterm escape sequences and translates inbound VT key/mouse sequences into Win32 `INPUT_RECORD` events, while mapping `SIGINT`/`SIGWINCH` to Win32 `CTRL_C_EVENT` and `WINDOW_BUFFER_SIZE_EVENT`.
- **Direct VT pass-through:** Modern Windows CLI tools and Proton helpers that enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` and `ENABLE_VIRTUAL_TERMINAL_INPUT` pass ANSI/UTF-8 streams almost directly through to the host Linux PTY—requiring the host emulator to reliably support `TERM=xterm-256color`, alternate screen (`?1049h/l`), `DECSTBM` scroll regions, and `SIGWINCH` propagation.

### Q6. What are the concrete clean-room engineering takeaways for KiraOS `v0.1.0-alpha`?
Cross-referencing `include/kira_pty.h`, `include/kira_pty_vt100.h`, `include/kira_vt.h`, and `include/kira_term_ui.h` identifies four high-leverage improvements:

1. **Unify three divergent parsers into one canonical VT500 engine:**
   - `kira_vt.h` (40x100, 8-bit `char`) supports `OSC`/`CHARSET` and `?25h`/`?25l`, whereas `kira_pty_vt100.h` (64x160, `uint32_t` UTF-8) has only 3 parser states so `OSC` sequences (`ESC ] ... BEL`) leak payload text onto the grid, and `kira_pty.c` duplicates a third CSI stripper.
   - Consolidating onto one Paul Williams VT500 parser eliminates drift, stops `OSC`/`DCS` leakage, and lets `kira_term_ui` render directly from the unified cell grid.
2. **Harden PTY lifecycle and security in `src/kira_pty.c`:**
   - Update `kira_pty_close()` to signal the full process group (`kill(-pty->child_pid, SIGHUP/SIGTERM/SIGKILL)`) instead of only `pty->child_pid` so background pipeline children are reaped cleanly.
   - Explicitly enable `IUTF8` in child `termios` during `kira_pty_spawn()`, pass `ws_xpixel`/`ws_ypixel` in `kira_pty_resize()`, and enforce `dev.tty.legacy_tiocsti=0` + `OSC 52` read-deny in KiraOS's security baseline.
3. **Add essential TUI and Wine/Proton capabilities:**
   - Implement alternate screen buffer (`CSI ?1049h/l`), scroll regions (`DECSTBM` `CSI t;b r`), 256-color/24-bit TrueColor SGR (`38;5;n`, `38;2;r;g;b`), bracketed paste (`CSI ?2004h/l`), and `wcwidth` wide-character lead/trail cell tracking so `vim`, `tmux`, `htop`, and Wine/Proton `conhost` render without corruption.
4. **Adopt O(1) circular-row scrolling with decoupled scrollback:**
   - Replace per-scroll `memcpy` row shifts in `src/kira_pty_vt100.c` with a circular `first_row` ring index backed by a separate scrollback ring so scrolling is O(1) and viewport resizes preserve history.

#### KiraOS `v0.1.0-alpha` Component Gap Matrix

| Header / Module | Current Strength | Identified Architectural Gap | Target Clean-Room Action |
|---|---|---|---|
| `include/kira_pty.h` | Clean `posix_openpt` + `setsid` + `TIOCSCTTY` + fd hygiene | Kills only `child_pid` (not `-pgid`); no `IUTF8` init; duplicate CSI stripper | Signal `-child_pid`, set `IUTF8`, drop inline stripper |
| `include/kira_pty_vt100.h` | Streaming UTF-8 decoder (`uint32_t`), 64x160 grid | 3-state parser leaks `OSC`/`DCS`; O(R*C) `memcpy` scroll; no `wcwidth` or `?1049h` | Upgrade to full VT500 FSM, ring scroll, wide-char flags |
| `include/kira_vt.h` | Has `OSC`/`CHARSET` states, `?25h`/`?25l`, Aurora ARGB | 8-bit `char` only (no UTF-8); smaller 40x100 cap; duplicates `kira_pty_vt100` | Deprecate and merge palette/cursor features into unified VT |
| `include/kira_term_ui.h` | Zero-heap editing, history ring, tab-complete, dirty flag | Line-oriented widget (`128`B input) not backed by VT cell grid | Bind viewport renderer to unified VT500 grid + scrollback |

## 4. Actionable Clean-Room Checklist for KiraOS `v0.1.0-alpha`

- [ ] **Consolidate VT Emulators:** Merge `kira_vt.h` and `kira_pty_vt100.h` into one canonical Paul Williams VT500 state machine (`GROUND`/`ESC`/`CSI`/`OSC`/`DCS`/`IGNORE`) and remove the ad-hoc escape stripper in `src/kira_pty.c`.
- [ ] **Terminal Security Hardening:** Enforce `OSC 52` clipboard read-deny + capped write policy, sanitize `OSC 0/2` titles, disable `CSI 21 t` / `ENQ` readback, and enforce `dev.tty.legacy_tiocsti=0` + seccomp `TIOCSTI` block.
- [ ] **PTY Process-Group & Termios Hygiene:** Signal `-pty->child_pid` on teardown in `kira_pty_close()`, set `IUTF8` on slave `termios` in `kira_pty_spawn()`, and propagate pixel dimensions in `kira_pty_resize()`.
- [ ] **Full-Screen TUI & Wine/Proton Readiness:** Add `?1049h/l` alternate screen, `DECSTBM` scroll regions, 256/TrueColor SGR, `?2004h/l` bracketed paste, and `wcwidth` wide-character/combining-mark cell flags.
- [ ] **O(1) Ring-Buffer Scrolling:** Replace per-scroll `memcpy` row shifts in `kira_pty_vt100.c` with a circular `first_row` ring index backed by a decoupled scrollback history buffer.
- [ ] **Regression Fuzz & Conformance Tests:** Add byte-at-a-time split-sequence tests (`OSC`/`DCS`/`CAN`/`SUB` mid-CSI), CJK wide-character overwrite tests, and `TIOCSTI`-blocked child sandbox tests to `make qa`.
