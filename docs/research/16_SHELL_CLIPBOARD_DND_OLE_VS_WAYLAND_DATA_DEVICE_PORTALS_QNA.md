# Subsystem 16: Shell Clipboard, Drag-and-Drop & Inter-App Data Transfer — NT/OLE2 vs. Wayland `wl_data_device` + XDG Portals
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural analysis of Windows NT 5.x/2000 kernel clipboard (`ntuser` `clipbrd`), OLE2 clipboard & drag-and-drop (`ole32` `IDataObject`/`IDropTarget`/`DoDragDrop`), and in-process shell extensions (`shell32` `defcm`/`dragdrop`/`idldrop`) from `nt5src-master.zip` / `win2k-master.zip`, cross-referenced against KiraOS `v0.1.0-alpha` (`include/kira_clip.h`, `include/kira_clipboard_mime.h`, `include/kira_dnd.h`, `include/kira_wayland_dnd_proto.h`, `include/kira_notify.h`).
- **Clean-Room Compliance:** Zero proprietary source code, comments, or struct layouts are reproduced; strictly high-level architectural mechanisms, invariants, and Linux-native engineering trade-offs.

## 1. Architectural Layering Map

- **NT `ntuser` Kernel Clipboard (`clipbrd`):** Per-Window-Station (`WINSTA`) global clipboard object managed inside `win32k` (`OpenClipboard`, `EmptyClipboard`, `SetClipboardData`, `GetClipboardData`), guarded only by coarse `WINSTA_ACCESSCLIPBOARD` rights, with linked-list viewer chains (`WM_DRAWCLIPBOARD`/`WM_CHANGECBCHAIN`), dual serial/sequence counters, and synchronous `WM_RENDERFORMAT`/`WM_RENDERALLFORMATS` delayed-rendering callbacks.
- **OLE2 + `shell32` Data Transfer (`ole32` + `shell32`):** Layered COM abstraction (`IDataObject`, `IDropSource`, `IDropTarget`) bridging clipboard (`OleSetClipboard`/`OleFlushClipboard` via a hidden private clipboard window) and modal drag-and-drop (`RegisterDragDrop` endpoint properties on HWNDs + `DoDragDrop` loop issuing cross-process COM/RPC calls via `PrivDragDrop`), extended by `shell32` loading third-party `IShellExtInit`/`IContextMenu`/drop-handler DLLs directly in-process inside `explorer.exe`.
- **Wayland `wl_data_device` + XDG Portals:** Compositor-mediated, focus-gated data transfer where selections require a valid input `serial`, payloads stream lazily over caller-supplied POSIX pipes (`wl_data_offer.receive` FD), DnD actions (`COPY`/`MOVE`/`ASK`) are negotiated declaratively without target-side RPC execution, and sandboxed file drops pass capability-scoped FDs via XDG Desktop Portals (`Documents` / `FileTransfer`).
- **KiraOS `v0.1.0-alpha` Native Data-Transfer Stack:**
  - `include/kira_clip.h` — Bounded 16-slot, 4 KiB legacy clipboard ring (`text/plain`, `text/uri-list`, `application/octet-stream`) with consecutive-copy deduplication and pin-safe eviction.
  - `include/kira_clipboard_mime.h` — Wayland multi-offer clipboard & MIME negotiator (up to 8 representations/offer, `CLIPBOARD` + `PRIMARY`, `x-kde-passwordManagerHint` / `application/x-kira-sensitive`, 30 s privacy TTL, dead-store-safe `kira_cmime_secure_zero`).
  - `include/kira_dnd.h` — Pure-C11 RFC 2483 `text/uri-list` & RFC 3986 percent-codec unconditionally blocking `%00` NUL injection, malformed `%XX`, and remote `file://<host>` paths.
  - `include/kira_wayland_dnd_proto.h` — Complete `wl_data_device`/`wl_data_source`/`wl_data_offer` v3 state machine (`IDLE -> DRAGGING -> DROPPED -> FINISHED/CANCELLED`), serial validation, action intersection, cross-window crossing, and bounded 64-event FIFO queue.
  - `include/kira_notify.h` — Bounded 64-item notification center (`CRITICAL > NORMAL > LOW`, TTL toasts, DND suppression) for surfacing clipboard-expiry and portal-grant notices.

## 2. Compact Architectural Comparison

| Dimension | NT `ntuser` Clipboard | OLE2 + `shell32` DnD | Wayland `wl_data_device` + Portals | KiraOS `v0.1.0-alpha` |
|---|---|---|---|---|
| **Access Control** | Coarse `WINSTA_ACCESSCLIPBOARD` (any desktop app reads/watches) | HWND `RegisterDragDrop` + COM/RPC to target apartment | Keyboard-focus gated + monotonic input `serial` | `kira_wayland_dnd_proto.h` `enter_serial` checks; clipboard focus-gating pending compositor wiring |
| **Transfer Transport** | Global `HGLOBAL`/GDI handles inside `win32k` session pool | `IDataObject::GetData` over COM marshaling / `CF_HDROP` | Lazy POSIX pipe FD (`wl_data_offer.receive`) + Portal FD | Eager 4 KiB inline buffers (`kira_clip.h`, `kira_clipboard_mime.h`); pipe FD streaming not yet wired |
| **Delayed Rendering** | Sync `WM_RENDERFORMAT` / `WM_RENDERALLFORMATS` on owner HWND | Hidden OLE clip window + `OleFlushClipboard` on exit | Async `wl_data_source.send(mime, fd)`; compositor cache optional | Eager ring copies survive owner exit; no lazy FD producer callback yet |
| **Fault Blast Radius** | Broken viewer chain drops `WM_DRAWCLIPBOARD`; hung owner stalls paste | In-proc `shell32` COM DLLs crash `explorer.exe` directly | Strict process isolation; compositor never loads third-party code | Pure-C11 zero-DLL state machines; zero in-process shell extensions |
| **Privacy & Hygiene** | No native secret TTL or MIME sanitization | Arbitrary `CLIPFORMAT` + unvalidated `CF_HDROP` paths | Password-manager MIME hints + Portal path confinement | 30 s sensitive TTL + `kira_cmime_secure_zero`; `%00`/remote-host rejection in `kira_dnd.h` |

## 3. Deep Architectural Self-Q&A

### Q1: Why do NT's global clipboard viewer chains create a background snooping risk, and how does Wayland's `wl_data_device` focus-gated serial model eliminate it?

**NT `ntuser` Window-Station Clipboard:**
- In Windows NT, clipboard state lives on the Window Station (`WINSTA`), tracking an open window, an owner window, a format table, dual change counters (a serial number incremented on ownership transitions and a sequence number exposed to polling apps), and the head of a singly linked clipboard viewer chain.
- Any process on the interactive desktop holding `WINSTA_ACCESSCLIPBOARD`—granted by default to normal user-session apps—can call `SetClipboardViewer` to splice itself into the viewer chain, receive every `WM_DRAWCLIPBOARD` broadcast, and call `OpenClipboard` + `GetClipboardData` silently from the background without ever holding keyboard focus.
- **Chain Fragility & DoS:** Each viewer is responsible for forwarding `WM_DRAWCLIPBOARD` and `WM_CHANGECBCHAIN` to the next HWND. A buggy or terminated viewer breaks notifications for all downstream listeners, and synchronous `SendMessage` delivery allows a hung viewer to stall clipboard updates session-wide. (Vista's `AddClipboardFormatListener` removed chain fragility, but left ambient background clipboard reading intact.)

**Wayland `wl_data_device` Focus-Gated Serials:**
- Wayland binds clipboard visibility strictly to **active keyboard focus** on a `wl_seat`. Only the surface currently holding keyboard focus receives `wl_data_device.selection` events and a live `wl_data_offer` (and similarly for `PRIMARY` middle-click selections via `zwp_primary_selection_v1`).
- Claiming the selection (`wl_data_device.set_selection`) requires a recent input `serial` issued by the compositor from a genuine user event (key press or pointer button), blocking background daemons from hijacking or poisoning the clipboard.
- Unfocused background clients cannot observe clipboard mutations or harvest copied secrets unless explicitly authorized via a privileged protocol extension (e.g., `ext-data-control` for a trusted clipboard manager).
- **KiraOS Cross-Reference:** `kira_wayland_dnd_proto.h` already enforces monotonic serial validation (`KIRA_WLDND_ERR_STALE_SERIAL`) on `kira_wldnd_accept_mime()`, and `kira_clipboard_mime.h` records `serial`, `source_pid`, and `KIRA_CMIME_SEL_CLIPBOARD`/`SEL_PRIMARY` per offer. The compositor adapter must enforce both keyboard-focus ownership and seat-serial freshness before invoking `kira_cmime_set_offer()` or `kira_cmime_negotiate_active()`.

### Q2: How does NT's synchronous `WM_RENDERFORMAT` delayed rendering compare to Wayland's lazy MIME pipe (`wl_data_offer.receive`), and how should dead-owner persistence work?

**NT Delayed Rendering (`WM_RENDERFORMAT` / `WM_RENDERALLFORMATS`):**
- To avoid eagerly serializing heavyweight formats (bitmaps, RTF, spreadsheets) on Ctrl+C, an NT app calls `SetClipboardData(fmt, NULL)`.
- When a consumer later calls `GetClipboardData(fmt)`, `win32k` sets an in-delayed-rendering guard (suppressing spurious serial increments and preserving the clipboard-changed flag across re-entrant calls) and synchronously dispatches `WM_RENDERFORMAT` to the owner HWND.
- When the owner exits (`DisownClipboard`), `win32k` sends `WM_RENDERALLFORMATS` so the owner can materialize every advertised format before window destruction; OLE2 mirrors this via a hidden private clipboard window (`ClipboardWndProc`) and `OleFlushClipboard()`.
- **Failure Modes:** Synchronous `SendMessage` inside `GetClipboardData` couples paste latency directly to a potentially hung source UI thread, and if the owner crashes (`TerminateProcess` / `SIGKILL`) before `WM_RENDERALLFORMATS` executes, all delayed formats vanish immediately.

**Wayland Lazy MIME Pipe & Persistence:**
- Wayland generalizes delayed rendering into an **asynchronous POSIX pipe**: the source advertises MIME types via `wl_data_source.offer`, and when a target requests `wl_data_offer.receive(mime, write_fd)`, the compositor forwards `wl_data_source.send(mime, write_fd)` to the source.
- Payload bytes stream out-of-band directly between client processes through the kernel pipe without copying megabytes through the compositor or stalling its event loop.
- **Dead-Owner Persistence Trade-Off:** Because core Wayland holds no compositor clipboard buffer, exiting the source app clears the selection unless a compositor-side cache or trusted persistence daemon snapshots non-sensitive offers on client disconnect.
- **KiraOS Cross-Reference:** Both `kira_clip.h` and `kira_clipboard_mime.h` currently store eager 4 KiB inline buffers (`KIRA_CLIP_MAX_DATA=4096`, `KIRA_CMIME_MAX_PAYLOAD_SIZE=4096`). This provides instant dead-owner persistence for small text/URI copies, but rejects large images or rich documents (`KIRA_CMIME_ERR_TOO_LARGE`). KiraOS should adopt a hybrid architecture: retain the 4 KiB eager ring for fast text/history persistence, and add an async pipe-FD / `memfd_create` streaming path for payloads > 4 KiB—never snapshotting `sensitive` offers when their owner exits.

### Q3: What is the crash and security blast radius of OLE2/COM in-process shell extensions versus out-of-process Wayland DnD + XDG Desktop Portals?

**OLE2 Drag-and-Drop & `shell32` In-Process Extensions:**
- In Windows NT/2000, a drop target registers an `IDropTarget` interface on its HWND via `RegisterDragDrop`, attaching a COM/RPC endpoint property to the window. During `DoDragDrop`, the source runs a modal input loop that resolves target HWNDs and invokes `DragEnter`, `DragOver`, `DragLeave`, and `Drop` over cross-process COM/RPC (`PrivDragDrop`), passing a marshaled `IDataObject`.
- Worse, `shell32` (`defcm`, `dragdrop`, `idldrop`) extends file drops and right-click context menus by calling `CoCreateInstance` on registry-listed third-party COM servers (`IShellExtInit`, `IContextMenu`, `IDropTarget`) **in-process** inside `explorer.exe`.
- **Blast Radius:** A single null-pointer dereference, heap corruption, or deadlock in a third-party archive, VCS, or cloud-sync shell extension crashes the entire desktop shell (`explorer.exe`) and executes with the full interactive user token—defeating per-app sandboxing.

**Wayland `wl_data_device` v3 + XDG Desktop Portals:**
- Under Wayland, the compositor mediates every pointer crossing (`enter`/`motion`/`leave`), drag icon + hotspot, and action negotiation (`COPY`/`MOVE`/`ASK`) via declarative protocol messages—zero third-party DLLs or COM proxies ever run inside the compositor or shell process.
- In v3, `wl_data_offer.finish` is strictly validated: if the negotiated action is still `NONE` or unresolved `ASK`, finishing fails cleanly rather than leaving the source ambiguous about whether to delete a `MOVE`d file.
- When dragging files across sandboxed apps (Landlock/OCI/Flatpak containers), raw `file://` paths are useless because the target lacks ambient host filesystem access. XDG Desktop Portals (`org.freedesktop.portal.FileTransfer` / `Documents`) intercept the drop, open the selected paths on the user's behalf, and pass capability-scoped file descriptors (`SCM_RIGHTS` / `O_PATH` or FUSE bind-mounts) covering **only** the dropped files.
- **KiraOS Cross-Reference:** `kira_wayland_dnd_proto.h` cleanly implements the full v3 state machine (`kira_wldnd_negotiate_action` intersecting `src_actions & dst_actions`, preferring `dst_preferred` else lowest bit `COPY > MOVE > ASK`, `ASK` resolution guard `KIRA_WLDND_ERR_UNRESOLVED_ACTION`, automatic target reset on `leave`, bounded 64-event FIFO with `dropped_events` accounting, and clean cancellation on invalid drops) with zero dynamic loading. Pairing `kira_dnd.h`'s local-path extraction with KiraOS's zero-D-Bus portal shim (`kira_dbus_bridge.h`) delivers capability-scoped file drops with zero shell-extension crash risk.

### Q4: How should KiraOS enforce MIME type sanitization and password-manager clipboard secret expiry?

**Untrusted MIME & `text/uri-list` Sanitization:**
- Clipboard and DnD payloads cross trust boundaries between browsers, chat clients, terminals, and file managers. Common exploits abuse `text/uri-list` with `%00` NUL-byte truncation, malformed `%XX` escapes, or remote UNC/SMB hosts (`file://attacker-host/share`) to trigger credential leaks or path confusion.
- `include/kira_dnd.h` already enforces strict clean-room hygiene: `kira_dnd_percent_decode()` and `kira_dnd_parse_uri_list()` unconditionally reject `%00` and raw embedded NULs (`KIRA_DND_ERR_NUL_INJECTION`), reject malformed `%XX` (`KIRA_DND_ERR_BAD_ENCODING`), support RFC 2483 `#` comments and CRLF/LF framing, and isolate remote hosts as `KIRA_DND_SCHEME_FILE_REMOTE` / `KIRA_DND_ERR_REMOTE_HOST`.

**Password-Manager Secret Expiry & Secure Scrubbing:**
- Desktop password managers tag copied credentials with `x-kde-passwordManagerHint` (and KiraOS adds `application/x-kira-sensitive`).
- `include/kira_clipboard_mime.h` implements defense-in-depth secret handling:
  1. Sensitive offers are blocked from entering the persistent history ring (`stats_sensitive_blocked`).
  2. Wildcard MIME negotiation (`*/*`, `text/*`) explicitly skips privacy-hint pseudo-MIMEs so generic paste handlers cannot accidentally request hint tokens as payload data.
  3. Active sensitive offers receive a 30 s default TTL (`KIRA_CMIME_DEFAULT_TTL_MS=30000`), enforced both proactively via `kira_cmime_tick()` and lazily on-read inside `kira_cmime_negotiate_active()` (`KIRA_CMIME_ERR_EXPIRED`) even if the tick timer lags.
  4. Clearing or expiring an offer invokes `kira_cmime_secure_zero()` to resist compiler dead-store elimination.
- Emitting an optional low-priority, DND-aware toast via `include/kira_notify.h` (`kira_notify_post`, TTL 5 s) when a sensitive entry auto-clears gives users immediate assurance without ever copying payload bytes into notification history.

### Q5: How should KiraOS design its Wine/Proton Win32↔Wayland clipboard and drag-and-drop bridge?

- **Semantic Mismatch:** Win32 applications under Wine/Proton expect global `CLIPFORMAT` identifiers (`CF_UNICODETEXT`, `CF_DIB`, `CF_HTML`, `CF_HDROP`), synchronous `GetClipboardData`, and post-exit clipboard survival, whereas Wayland uses focus-gated MIME offers and async pipes.
- **Format Mapping:** The Wine Wayland driver (`winewayland.drv`) bridges `CF_UNICODETEXT` <-> `text/plain;charset=utf-8`, `CF_DIB` <-> `image/bmp`/`image/png`, `CF_HTML` <-> `text/html`, and `CF_HDROP` <-> `text/uri-list`.
- **Three Mandatory KiraOS Bridge Invariants:**
  1. **One-Way Privacy Barrier:** Never mirror Wayland offers tagged `x-kde-passwordManagerHint` or `application/x-kira-sensitive` into a Wine/Proton prefix, preventing untrusted Windows binaries or game anti-cheat modules from harvesting Linux password-manager entries via `GetClipboardData`.
  2. **Confined `CF_HDROP` Translation:** Pass all `text/uri-list` <-> `CF_HDROP` conversions through `kira_dnd_parse_uri_list()` + Wine prefix `dosdevices` validation so remote `file://` URIs and `%00` injections are dropped before touching Win32 `DROPFILES` buffers.
  3. **Bounded Non-Blocking Pipe Timeouts:** Enforce strict `poll()` read/write deadlines (e.g., 2 s) on the bridge pipe so a stalled Win32 `WM_RENDERFORMAT` or `IDataObject::GetData` handler cannot wedge `kira-compositor` or native Wayland clients.

### Q6: What are the highest-leverage clean-room engineering takeaways for KiraOS `v0.1.0-alpha`?

1. **Consolidate `kira_clip.h` onto `kira_clipboard_mime.h`:** `kira_clip.h` (3 fixed enum MIMEs, no `PRIMARY` selection, no sensitive TTL, no `secure_zero`) overlaps `kira_clipboard_mime.h`'s richer multi-MIME engine. Wrap or retire `kira_clip.h` as a thin facade over `kira_clipboard_mime.h` so all clipboard traffic shares one hardened, privacy-aware implementation.
2. **Add Async Pipe-FD / `memfd` Streaming Above 4 KiB:** Keep the 4 KiB eager ring for fast text/URI persistence and history, and add an out-of-band `wl_data_offer.receive` pipe-FD / `memfd_create` path with bounded non-blocking timeouts so large images, HTML, and binary offers transfer without compositor heap bloat.
3. **Wire Seat Focus & Serial Gating into `kira_clipboard_mime.h`:** Mirror `kira_wayland_dnd_proto.h`'s `enter_serial` validation inside the compositor's clipboard adapter so `kira_cmime_set_offer()` and `kira_cmime_negotiate_active()` verify active keyboard focus and monotonic seat serials.
4. **Connect `kira_dnd.h` + `kira_wayland_dnd_proto.h` to Portal FD Passing:** When `kira_wldnd_drop()` completes with `text/uri-list` across sandboxed clients, translate verified local paths into capability-scoped FDs via KiraOS's zero-D-Bus portal shim (`kira_dbus_bridge.h`) and surface grant/expiry notices via `kira_notify.h`.

## 4. Actionable Clean-Room Invariants Checklist for KiraOS

- [ ] **Focus- & Serial-Gated Clipboard:** Deliver `wl_data_device.selection` only to the keyboard-focused surface and require a fresh monotonic seat `serial` on `set_selection`; reject ambient background reads.
- [ ] **Zero In-Process Shell Extensions:** Never load third-party DLLs/`.so` plugins inside `kira-compositor` or `kira-shell`; keep DnD strictly protocol-driven (`kira_wayland_dnd_proto.h`) and out-of-process.
- [ ] **Single Hardened Clipboard Engine:** Consolidate `kira_clip.h` onto `kira_clipboard_mime.h` so every copy/paste inherits multi-MIME negotiation, `PRIMARY`/`CLIPBOARD` separation, and `kira_cmime_secure_zero()`.
- [ ] **Hybrid Persistence + Async Pipe Streaming:** Retain the 4 KiB eager ring for instant text/history survival, and stream > 4 KiB MIME payloads asynchronously over non-blocking POSIX pipes/`memfd` with bounded timeouts.
- [ ] **Mandatory Secret Auto-Clear & Wine Barrier:** Recognize `x-kde-passwordManagerHint` and `application/x-kira-sensitive`, block them from history rings and Wine/Proton mirrors, enforce 30 s TTL on both tick and read, and wipe with `kira_cmime_secure_zero()`.
- [ ] **Strict URI/MIME Sanitization:** Parse all `text/uri-list` payloads through `kira_dnd_parse_uri_list()` to block `%00` NUL injection, malformed `%XX`, and remote `file://` hosts before opening or bridging to `CF_HDROP`.
- [ ] **Capability-Scoped Cross-Sandbox File Drops:** Translate validated local file drops between sandboxed apps into scoped FDs via XDG Portal semantics rather than granting ambient filesystem access.
- [ ] **Safe Notification Hygiene:** Use `kira_notify.h` only for status metadata (expiry/grant notices, respecting `dnd_enabled`), never echoing clipboard or secret payloads into notification history.
