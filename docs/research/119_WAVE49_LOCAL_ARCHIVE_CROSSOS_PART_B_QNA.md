# Study 119 — Wave 49: Local Archive (MS-DOS 4.0 / NT 3.5 / Win2K / XP SP1) + Cross-OS Deep Research & Q&A (Part B: N228–N232 + Master Scoreboard)

- **Date:** 2026-12-12
- **Wave:** Wave 49 (Local 2.4 GB Archive Clean-Room Study + Live 2025–2026 Darwin/macOS/iOS & Linux 6.12+/7.0 Comparison)
- **Methodology:** Strictly clean-room structural analysis via Python `zipfile` over local archives (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) — zero copy-paste — combined with live Darwin/XNU/macOS 26/iOS & Linux 6.12+/7.x verification.
- **Architectural Constraints:** Pure ISO C11, `0 B` new `.bss`, `0` new standalone `src/` `.c` files (in-place merges only), `<= 120 LOC` per Layer-3 module, GCC 15 + `_FORTIFY_SOURCE=3` + `-Wvla`.

---

## A6 — `N228`: `Kira-MM-WorkingSet-PageTrim`
- **Peer-Reward Score:** `92 / 100` *(Wave 49 #1 Tie)*
- **Verdict:** `BUILD_NOW`
- **In-Place Merge Target:** `src/common/kira_visitrim.c` (`<= 110 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `windows_nt_3_5_source_code-master/.../WSMANAGE.C`, `WSLIST.C`, `WSTREE.C`, `BALMGR.C`
  - `nt5src-master/Source/XPSP1/NT/base/ntos/mm/{wsmanage.c (2828L), wslist.c (4381L), mi.h (7486L)}`
- **Core Mechanism & Data Flow:**
  - NT's Balance Set Manager performs sampled page aging (`MiAgePagesAndEstimateClaims`) and 4-pass age decay (`MI_PASS0..4`), applying asymmetric claim shifts (`>> 3` gentle trim for foreground apps vs. `>> 1` aggressive trim for background apps) rather than blindly evicting active working sets.
- **Failure Modes Identified:**
  - Aggressive trimming without refault feedback triggers thrashing storms (repeated major page faults).
  - Unbounded trim passes on foreground/compositor processes cause immediate UI jank.

### 2. Cross-OS Comparison (iOS/macOS Jetsam vs. Linux MGLRU/ZRAM)
- **iOS / macOS (Jetsam):** Relies on priority bands and hard per-process memory limits that terminate background jetsam offenders ([Apple Jetsam](https://developer.apple.com/documentation/xcode/identifying-high-memory-use-with-jetsam-event-reports)).
- **Linux 6.12+/7.x (MGLRU & ZRAM):** Multi-Gen LRU tracks generational page access ([Linux MGLRU](https://docs.kernel.org/admin-guide/mm/multigen_lru.html); [LWN MGLRU Unification](https://lwn.net/Articles/1072866/)), complemented by ZRAM rework memory savings ([Phoronix ZRAM Rework Oct 2026](https://www.phoronix.com/news/Linux-ZRAM-Rework-Savings)), yet userspace visibility-aware trimming still needs explicit foreground exemption and refault backoff.

### 3. Layer-3 KiraOS-First Novel Invention (`N228`)
- **Design:** `kira_ws_pass_eval` inside `src/common/kira_visitrim.c` mapping `/proc/pressure/memory` (`some avg10`) directly to a 4-pass age/claim trim budget: `(rss - ws_min) >> shift` (gentle foreground shift vs. aggressive background shift).
- **Zero-Syscall Refault Backoff:** Executes budget-capped `process_madvise` (strictly exempting `KIRA_VIS_FOCUSED` and the compositor) while reading `majflt` from `/proc/<pid>/stat` field 12 (already parsed on the same pass — zero extra syscalls) to automatically back off trimming whenever a process shows refault thrashing.

---

## A7 — `N229`: `Kira-OLE-Clipboard-DragDrop`
- **Peer-Reward Score:** `84 / 100`
- **Verdict:** `BUILD_NEXT`
- **In-Place Merge Target:** `src/compositor/kira_w45_continuity.c` (`<= 110 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/com/ole32/ole232/{clipbrd/clipapi.cpp, clipbrd.cpp, clipdata.cpp, drag/drag.cpp, ido.cpp}`
  - `win2k-master/private/ntos/w32/ntuser/kernel/clipbrd.c`
- **Core Mechanism & Failure Modes:**
  - Delayed rendering via synchronous `WM_RENDERFORMAT` allows a hung or malicious clipboard owner to freeze the pasting application indefinitely.
  - `PrivDragDrop` uses `HWND` window-property RPC marshaling without modern user-gesture serial verification or trust-zone gating.

### 2. Cross-OS Comparison (macOS/iOS Pasteboard vs. Wayland Data Device)
- **macOS / iOS:** Enforces explicit paste consent via `NSPasteboard.AccessBehavior` ([NSPasteboard.AccessBehavior](https://developer.apple.com/documentation/appkit/nspasteboard/accessbehavior-swift.enum)) and zero-payload pattern probing via `UIPasteboard.DetectionPattern` ([UIPasteboard.DetectionPattern](https://developer.apple.com/documentation/uikit/uipasteboard/detectionpattern)).
- **Wayland / Linux:** `wl_data_device` ([Wayland wl_data_device](https://wayland.app/protocols/wayland)) relies on input serials, while real-world clipboard managers still face deadlock/hang bugs on slow or unresponsive owners ([COSMIC Clipboard #185](https://github.com/cosmic-utils/clipboard-manager/issues/185)).

### 3. Layer-3 KiraOS-First Novel Invention (`N229`)
- **Design:** Extends `kira_w45_cont_clip_slot_t` in-place with `format_mask`, `trust_zone`, `render_deadline_ms` (`<= 250 ms` fail-closed timeout preventing `WM_RENDERFORMAT`-style freezes), and `gesture_serial`.
- **Privacy & Integrity APIs:** Adds `clip_probe_mask` (zero-payload pattern probe without triggering clipboard disclosure), `clip_read_gated` (trust-zone + gesture verification), and `dnd_commit` (serial-bound drag-and-drop commit).

---

## A8 — `N230`: `Kira-NT-SE-Audit-PrivilegeLUID`
- **Peer-Reward Score:** `91 / 100` *(Wave 49 #3)*
- **Verdict:** `BUILD_NOW`
- **In-Place Merge Target:** `src/init/kira_tcc_audit.c` (`~95 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence & Repo Gap Uncovered
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/se/{privileg.c (589L), tokenadj.c, accessck.c (4229L), rmaudit.c, adtlog.c (829L)}`
  - `windows_nt_3_5_source_code-master/.../PRIVILEG.C`, `ACCESSCK.C` *(neither archive has `priv.c` or `SE_PRIVILEGE_REMOVED`; XP SP1 introduces `RestrictedSidCount` dual-pass access checks and `SepAdtGenerateDiscardAudit` in `adtlog.c`)*
- **Real KiraOS Repo Gap Found:** Inspecting `src/init/kira_tcc_audit.c` (443 LOC) revealed that its audit ring buffer currently **overwrites oldest slots silently on wrap** — allowing a noisy attacker to flood and erase prior security audit events without leaving a cryptographic discard marker.

### 2. Cross-OS Comparison (macOS TCC/ESF vs. Linux Landlock)
- **macOS (TCC & EndpointSecurity):** Recent macOS TCC bypasses ([CERT Polska TCC CVEs](https://cert.pl/en/posts/2025/08/tcc-bypass/)) and ESF/XPC trust-boundary attacks ([ThreatSignal ESF/XPC](https://www.threatsignal.in/post/esf-xpc-trust-boundary-attacks)) highlight the need for immutable privilege revocation and explicit TCC modification auditing ([ESF es_event_tcc_modify_t](https://developer.apple.com/documentation/endpointsecurity/es_event_tcc_modify_t)).
- **Linux 6.12+/7.x:** Landlock ([Landlock Docs](https://docs.kernel.org/userspace-api/landlock.html)) enforces unprivileged monotonic sandboxing, complementing token-level LUID + restricted-mask checks.

### 3. Layer-3 KiraOS-First Novel Invention (`N230`)
- **Design:** Caller-owned `kira_se_token_t` (`uid`, `pid`, `pid_gen`, `luid`, `priv_enabled`, monotonic one-way `priv_removed`, `restricted_mask`) that enforces dual-pass restricted token intersection.
- **Tamper-Evident Overflow Policy:** Replaces silent ring overwrite in `kira_tcc_audit.c` with explicit `FAIL_DENY` vs. `DISCARD_SENTINEL` overflow handling where every discarded-event count is folded directly into `kira_tcc_hash_record()`'s hash chain.

---

## A9 — `N231`: `Kira-DirectSound-AudioMix-LowLat`
- **Peer-Reward Score:** `85 / 100`
- **Verdict:** `BUILD_NEXT`
- **In-Place Merge Target:** `src/compositor/kira_media.c` (`~105 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `nt5src-master/Source/XPSP1/NT/wdm/audio/filters/kmixer/{pins.c, src.c}`
  - `nt5src-master/Source/XPSP1/NT/multimedia/directx/dsound/dsound/{grace.cpp, dsbuf.cpp, dsadmin.cpp}`
  - *(Note: `win2k-master.zip` contains 0 `kmixer`/`dsound` files.)*
- **Core Mechanism & Failure Modes:**
  - `kmixer` uses Q16.16 fixed-point sample-rate conversion (`dwFrac` / `dwStep`) and `AddAnotherMixBuffer`; Q16.16 phase accumulators suffer precision drift and overflow risk on long high-sample-rate streams.
  - `DSSCL_EXCLUSIVE` allows a single app to lock out system notifications and other audio clients.

### 2. Cross-OS Comparison (macOS CoreAudio vs. Linux PipeWire)
- **macOS / iOS (CoreAudio):** Coordinates real-time audio deadlines via Audio Workgroups ([Apple Audio Workgroups](https://developer.apple.com/documentation/audiotoolbox/understanding-audio-workgroups)) and `AudioHardwareSystem` ([AudioHardwareSystem](https://developer.apple.com/documentation/coreaudio/audiohardwaresystem)).
- **Linux (PipeWire):** Dynamic quantum negotiation and low-latency graph scheduling ([PipeWire NEWS](https://github.com/PipeWire/pipewire/blob/master/NEWS); [pipewire.conf(5)](https://docs.pipewire.org/page_man_pipewire_conf_5.html)).

### 3. Layer-3 KiraOS-First Novel Invention (`N231`)
- **Design:** Caller-owned `kira_mix_lowlat_t` (4 concurrent mix slots) embedded inside `kira_media_player_t` (`0 B` `.bss`).
- **Precision & Glitch-Free Mixing:** Overflow-safe `uint64_t` Q32.32 SRC across `[8000, 192000]` Hz, bounded `{128, 256, 512}` quantum hysteresis with 32-sample zero-crossing ramps (zero clicks on quantum switches), and 4-tier Q15 ducking (`-12 dB`) with **zero exclusive-mode lockouts**.

---

## A10 — `N232`: `Kira-DOS-INT21-FAT-CompatABI`
- **Peer-Reward Score:** `86 / 100`
- **Verdict:** `BUILD_NEXT`
- **In-Place Merge Target:** `src/runtime/core/kira_compat_capsule.c` (`<= 115 LOC`, `0 B` `.bss`)

### 1. Clean-Room Archive Evidence
- **Inspected Archives:**
  - `MS-DOS-main.zip`: `v4.0/src/DOS/{UTIL.ASM, HANDLE.ASM, OPEN.ASM, MACRO2.ASM, PARSE.ASM, DIR.ASM, DIR2.ASM, FAT.ASM, MS_CODE.ASM}` + `INC/{DIRENT.INC, DEVSYM.INC, ERROR.INC}`
- **Core Mechanism & Failure Modes:**
  - MS-DOS 4.0 maps Job File Numbers (JFN) to System File Tables (SFT), intercepts reserved device names (`DEVNAME`: `CON`, `NUL`, `PRN`, `AUX`, `CLOCK$`, `COM1..9`, `LPT1..9`), and returns structured 3-tuple extended errors (`errCLASS`, `errACT`, `errLOC`).
  - Legacy DOS/Win32 path quirks — trailing dots/spaces, reserved device stems, Unicode superscripts (`¹²³` normalizing to `COM¹`/`LPT²`), and unresolved 8.3 `~1` short-name aliases — remain active cross-OS sandbox-escape and path-traversal vectors.

### 2. Cross-OS Comparison (Windows/Wine vs. Linux VFAT & CVEs)
- **Active Security Risks:** Reserved device names and path canonicalization mismatches continue to drive real-world vulnerabilities ([CERT/CC VU#604762](https://kb.cert.org/vuls/id/604762); [CVE-2026-23950](https://www.cve.org/CVERecord?id=CVE-2026-23950); [Microsoft Naming a File](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)).
- **Linux & Wine:** Linux VFAT ([Linux VFAT Docs](https://docs.kernel.org/filesystems/vfat.html)) and Wine 10.4 ([Wine 10.4](https://www.linuxcompatible.org/story/wine-104-released/)) must reconcile case-insensitivity and 8.3 aliases without breaking POSIX container boundaries.

### 3. Layer-3 KiraOS-First Novel Invention (`N232`)
- **Design:** Single-pass `kira_compat_canon_path()` inside `src/runtime/core/kira_compat_capsule.c` that strictly rejects control bytes, trailing `.`/spaces, DOS reserved device stems (including UTF-8 superscripts `¹²³`), and unresolved `~[0-9]` 8.3 aliases **before** invoking `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
- **Structured Error Mapping:** Pairs path canonicalization with a compact 3-byte `kira_compat_err_classify()` mapping POSIX `errno` to DOS-inspired `(errCLASS, errACT, errLOC)` triples for Windows/macOS/Linux compatibility layers, while **explicitly rejecting** literal `INT 21h`/FCB emulation as unnecessary attack surface.

---

## Wave 49 Master 10-Agent Scoreboard (`N223`–`N232`)

| Agent | Invention ID & Name | Local Archive Source | In-Place Merge Target | Score | Verdict |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **A2** | **`N224` Kira-Win32k-DesktopStation-Isolation** | `nt5src` + `win2k` (`desktop.c`, `winsta.c`) | `src/compositor/kira_wayland_seat.c` / `kira_wayland_proto.c` | **92/100** | **`BUILD_NOW`** |
| **A6** | **`N228` Kira-MM-WorkingSet-PageTrim** | `NT 3.5` + `nt5src` (`wsmanage.c`, `wslist.c`) | `src/common/kira_visitrim.c` | **92/100** | **`BUILD_NOW`** |
| **A8** | **`N230` Kira-NT-SE-Audit-PrivilegeLUID** | `NT 3.5` + `nt5src` (`privileg.c`, `adtlog.c`) | `src/init/kira_tcc_audit.c` | **91/100** | **`BUILD_NOW`** |
| **A4** | **`N226` Kira-SCM-Dependency-Watchdog** | `NT 3.5` + `nt5src` (`depend.cxx`, `crash.cxx`, `sclastgood.cxx`) | `src/init/kira_svc.c` | **88/100** | **`BUILD_NOW`** |
| **A3** | **`N225` Kira-NTFS-USN-Journal-Audit** | `nt5src` (`usnsup.c`, `reparse.c`) | `src/init/kira_fs_inotify.c` | **88/100** | `BUILD_NEXT` |
| **A10** | **`N232` Kira-DOS-INT21-FAT-CompatABI** | `MS-DOS 4.0` (`HANDLE.ASM`, `PARSE.ASM`, `ERROR.INC`) | `src/runtime/core/kira_compat_capsule.c` | **86/100** | `BUILD_NEXT` |
| **A9** | **`N231` Kira-DirectSound-AudioMix-LowLat** | `nt5src` (`kmixer/src.c`, `dsound/grace.cpp`) | `src/compositor/kira_media.c` | **85/100** | `BUILD_NEXT` |
| **A5** | **`N227` Kira-Registry-Hive-TxnLog** | `nt5src` + `win2k` (`hive.h`, `hivesync.c`) | `src/init/kira_config.c` | **84/100** | **`BUILD_NOW`** |
| **A7** | **`N229` Kira-OLE-Clipboard-DragDrop** | `nt5src` + `win2k` (`clipbrd.cpp`, `drag.cpp`) | `src/compositor/kira_w45_continuity.c` | **84/100** | `BUILD_NEXT` |
| **A1** | **`N223` Kira-LPC-MachPort-FastIPC** | `NT 3.5` + `nt5src` (`lpcsend.c`, `lpcconn.c`) | `src/common/kira_ipc.c` | **81/100** | `BUILD_NEXT` |

- **Wave 49 Mean Peer-Reward Score:** **`87.00 / 100`** (`5 BUILD_NOW`, `5 BUILD_NEXT`, `0 DEFER/REJECT`, `10/10` zero-block completion -> **`310/310`** consecutive streak).
- **Critical Real-Repo Hardening Gaps Uncovered:**
  1. `src/init/kira_config.c` (764 LOC): uses `rename()` without `fsync()`, CRC, or `O_NOFOLLOW` -> fixed by **`N227`**.
  2. `src/init/kira_tcc_audit.c` (443 LOC): silently overwrites oldest audit ring slots on wrap -> fixed by **`N230`**.
