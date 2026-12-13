# Subsystem 10: Configuration & State Stores (MS-DOS `CONFIG.SYS` & NT Registry Hives) vs Immutable `/etc`, OverlayFS, TOML, WAL KV & Wine Prefix Isolation

> **Clean-Room Research Provenance & Scope**
> This architectural study was produced under strict clean-room rules by inspecting high-level directory trees and subsystem boundaries from archival MS-DOS (`v2.0/source/{SYSINIT,CONFIG}`, `v4.0/src/BIOS/SYSINIT{1,2}.ASM`, `v4.0-ozzie/bin/DISK1/{CONFIG.SYS,AUTOEXEC.BAT}`) and Windows 2000 / XP SP1 Configuration Manager trees (`base/ntos/config/{cm*,hive*,hwprofil.c,chkreg/}`) read directly in-memory via Python `zipfile` without extracting archives to disk. It cross-compares those paradigms with modern Linux immutable-root configuration and the live **KiraOS `v0.1.0-alpha`** codebase (`src/kira_toml.c`, `src/kira_kv.c`, `src/kira_fs_atomic.c`, `src/kira_overlay.c`, `src/kira_reg.c`). Zero proprietary source code, verbatim comments, or private struct definitions are reproduced.

---

## 1. High-Level Architectural Synthesis

Operating system configuration sits at the intersection of four competing requirements: **(1) early-boot availability before userland services start**, **(2) crash-consistent atomic updates across sudden power loss**, **(3) fine-grained access control and per-app isolation**, and **(4) human-auditable, diffable administration and factory reset**. Across four decades of OS evolution, MS-DOS, Windows NT, and modern immutable Linux represent three distinct answers to that trade-off.

### 1.1 Evolution: MS-DOS Flat Boot Files -> Windows NT Binary Hives -> Immutable Linux `/etc`

- **MS-DOS Flat Boot Scripts (`SYSINIT` + `CONFIG.SYS` + `AUTOEXEC.BAT`)**:
  - `SYSINIT` parses a single flat, line-oriented ASCII file (`CONFIG.SYS`) synchronously during real-mode boot to load device drivers (`DEVICE=`) and size fixed kernel tables (`FILES=`, `BUFFERS=`, `SHELL=`), followed by `COMMAND.COM` executing `AUTOEXEC.BAT` for user environment variables and TSRs.
  - Zero schema validation, zero concurrency control, zero access control, and zero crash atomicity: a single corrupted byte or conflicting installer edit can wedge boot with no rollback mechanism.
- **Windows NT Configuration Manager (`ntos/config/cm*` & `hive*`)**:
  - Replaces fragmented `.INI` files and `CONFIG.SYS` with a **kernel-mode hierarchical binary database** integrated into the Object Manager namespace (`\Registry`).
  - Splits logic into two layers: the **CM layer** (`cmapi.c`, `cmparse.c`, `cmnotify.c`, `cmse.c`, `cmsecache.c`, `cmboot.c`) handling key objects, change notifications, cached per-key security descriptors, and hardware/control-set selection; and the **Hive storage layer** (`hivebin.c`, `hivecell.c`, `hivemap.c`, `hivesync.c`, `hiveload.c`, `hivechek.c`) implementing an in-file block/cell allocator, dirty-page bitmaps, volatile vs. stable cell indexes, and dual-phase `.LOG` transaction flushes.
  - Solves early-boot typed queries, ACL enforcement, and atomic multi-value updates, but concentrates system-wide state into opaque binary hives where a single damaged hive header or broken ACL can render the OS unbootable—requiring dedicated offline repair tools (`chkreg/`).
- **Modern Linux Immutable Root + OverlayFS + KiraOS `v0.1.0-alpha`**:
  - Splits configuration by lifecycle and mutability: **read-only vendor defaults** (`/usr/lib/...`) on a dm-verity/immutable root, **admin overrides** in `/etc` (backed by OverlayFS upperdir + whiteouts), **ephemeral runtime state** in `/run` (`tmpfs`), **structured machine state** in crash-safe WAL KV stores, and **strictly per-prefix text registries** (`system.reg`/`user.reg`) for Win32/Proton workloads.

| Dimension | MS-DOS (`CONFIG.SYS` / `AUTOEXEC.BAT`) | Windows NT 5.x (`ntos/config` Hives) | Linux Immutable `/etc` + KiraOS `v0.1.0-alpha` |
|---|---|---|---|
| **Storage Format** | Flat ASCII directives + batch script | Binary hive files (`bins` -> variable `cells`) | Layered UTF-8 TOML (`kira_toml.c`), binary WAL (`kira_kv.c`), Wine `.reg` (`kira_reg.c`) |
| **Execution Domain** | Real-mode `SYSINIT` + `COMMAND.COM` | Ring-0 kernel Configuration Manager (`ntoskrnl`) | 100% userland parsers/daemons + kernel VFS/OverlayFS |
| **Crash Consistency** | None (in-place text edits) | Dirty-sector bitmap -> `.LOG` flush -> primary write (`hivesync.c`) | `kira_fs_write_atomic()` (`temp->fsync->rename->dirsync`) + CRC32 WAL (`kira_kv.c`) |
| **Volatile vs Persistent** | RAM env vars vs disk batch file | Dual cell storage maps (stable vs volatile cells) | `/run` (`tmpfs`) vs `/etc` (OverlayFS upper) vs `/usr/lib` (immutable lower) |
| **Access Control** | None (single-user real mode) | Per-key Security Descriptors + dedup cache (`cmse.c`, `cmsecache.c`) | POSIX UID/GID + Landlock path rules + mount namespaces (`kira_run.c`) |
| **Live Change Watch** | Reboot required | Kernel subtree watch (`cmnotify.c`) | `inotify` on parent dir (`IN_MOVED_TO`) + `SIGHUP` / `kira_evloop.c` |
| **Rollback & Diffability** | Manual `.BAK` copies; human-readable | `LastKnownGood` ControlSet; opaque binary diffs | Instant factory reset (clear OverlayFS upper), `git`/text diffs, A/B root |
| **App Isolation** | Global file pollution | Global `HKLM` + per-user `HKCU` (cross-app bleed) | Per-app XDG/sandbox paths + isolated Wine/Proton prefix `.reg` (`kira_reg.c`) |

---

## 2. Eight Deep Self-Q&A Pairs

### Q1: Why did Windows NT replace MS-DOS `CONFIG.SYS` and Win16 `.INI` files with a kernel-mode binary Registry, and which of those motivations still apply on Linux?

**Answer:**
MS-DOS's `CONFIG.SYS` and Windows 3.x's `.INI` files failed NT's multi-user, multiprocessor server goals for four concrete reasons: (1) kernel boot drivers needed structured, typed configuration before Win32 userland existed; (2) `.INI` files lacked locking, causing silent lost updates under concurrent writers; (3) flat files had no per-subtree ACLs to separate administrator machine policy from unprivileged user preferences; and (4) linear text rescans scaled poorly for thousands of device/service entries.

NT solved all four by putting a typed, ACL-protected B-tree/hash-indexed binary store directly in the kernel (`ntos/config/`). On Linux, however, **three of those four drivers no longer require a kernel-mode registry**:
1. Early boot uses kernel command-line parameters + `initramfs` + `devtmpfs`/`sysfs` without a binary hive parser in Ring 0.
2. Atomic file replacement (`rename(2)` + `fsync(2)`) and per-file `flock(2)` eliminate concurrent text-file corruption.
3. POSIX file ownership, directory permissions, and Landlock enforce subtree isolation at the VFS layer without embedding a custom ACL cache inside a configuration daemon.

- **KiraOS Reality Check**: Only the **typed, fast, crash-safe structured lookup** motivation carries over—and KiraOS already solves it cleanly in userland via `kira_toml.c` (strictly typed `STR`/`I64`/`BOOL` with line/col diagnostics) and `kira_kv.c` (O(1) hash-indexed WAL).

---

### Q2: How do NT's hive bin/cell allocator (`hivebin.c`/`hivecell.c`) and `.LOG` flush (`hivesync.c`) guarantee crash consistency, and what is their hidden blast radius?

**Answer:**
An NT hive is effectively a miniature filesystem-inside-a-file: it divides storage into 4 KB-aligned **bins**, subdivides bins into variable-sized **cells** (key nodes, value lists, subkey index lists, security descriptors), and translates 32-bit cell indexes through an in-memory two-level page map (`hivemap.c`). To survive power loss during multi-cell mutations (e.g., splitting a subkey index while allocating a new value cell), `hivesync.c` executes a strict multi-barrier sequence:
1. Increment the hive header's primary sequence number (`Seq1`) and write all dirty 512-byte sectors plus a dirty-vector bitmap into a companion `.LOG` file, then flush.
2. Write the dirty sectors into the primary hive file, then flush.
3. Update the secondary sequence number (`Seq2 = Seq1`) in the primary header and flush again. If `Seq1 != Seq2` on next mount (`hiveload.c`), NT replays the `.LOG` dirty sectors before parsing any cells.

The hidden cost is **single-file blast radius and kernel complexity**: every system service, driver, and user policy shares a few monolithic binary hives. A subtle bug in cell coalescing (`hivefree.c`), memory-mapped view management (`cmmapvw.c`), or an unlogged storage-controller lie corrupts internal cell pointers—turning one bad write into an unbootable `SYSTEM` hive that cannot be inspected with standard text tools.

- **KiraOS Reality Check**: Keeping configuration as small, independent, per-subsystem files on an ext4/F2FS journaled filesystem avoids building a second filesystem inside a binary file. A corrupt `/etc/kiraos/theme.toml` cannot break networking or prevent `kira-init` from booting.

---

### Q3: How do NT's volatile keys, `LastKnownGood` control sets, and per-key security descriptors map onto Linux `/run`, OverlayFS `/etc`, and POSIX/Landlock?

**Answer:**
NT's Configuration Manager introduced three genuinely strong ideas that modern Linux reproduces with far simpler, orthogonal OS primitives:

- **Volatile vs. Stable Hive Cells -> `/run` (`tmpfs`) vs. `/etc`**: NT tracks a volatile-storage bit in every cell index so hardware enumeration (`HARDWARE`) and live runtime state vanish cleanly on reboot without polluting disk hives. Linux achieves the exact same invariant automatically by mounting `/run` on `tmpfs` (RAM-backed, zero disk writes, wiped every boot).
- **`LastKnownGood` ControlSet (`cmboot.c`, `cmcontrl.c`) -> Immutable A/B Root + OverlayFS Reset**: NT clones `ControlSet001` into `LastKnownGood` only after a successful user logon, allowing recovery from broken driver configs. On KiraOS, separating immutable vendor defaults (`/usr/lib/kiraos/`) from writable local overrides (`/etc/kiraos/` on OverlayFS upperdir) plus A/B OS images makes rollback instantaneous and deterministic: discarding or snapshotting the OverlayFS upper layer restores a guaranteed-good baseline without cloning binary key trees.
- **Per-Key Security Descriptors (`cmse.c`, `cmsecache.c`) -> VFS Permissions + Landlock**: NT deduplicates reference-counted security descriptors across keys because a single hive holds both root-only and user-writable nodes. Splitting files across `/etc/kiraos/` (`root:root 0644/0600`), `/var/lib/kiraos/<svc>/` (per-service UID), and `~/.config/kiraos/` (user-owned) lets the Linux VFS and `kira_run.c` Landlock rules enforce least privilege with zero custom ACL deduplication code.

---

### Q4: Why is an immutable vendor tree + OverlayFS `/etc` (`kira_overlay.c`) + typed TOML (`kira_toml.c`) strictly better than both flat scripts and a global binary registry?

**Answer:**
Layering immutable vendor defaults underneath a writable OverlayFS `/etc` gives KiraOS **stateless factory defaults, clean OS upgrades, and zero-effort diffs**:
1. **Upgrades Never Clobber User Edits**: Vendor defaults live in the read-only lower layer; local overrides live in the writable upper layer, and deletions are recorded as explicit `.wh.<name>` / `.wh..wh..opq` whiteouts (already modeled cleanly in `src/kira_overlay.c` with traversal and whiteout-name spoofing guards).
2. **Strict Schema Hygiene Over MS-DOS/INI Ambiguity**: Unlike MS-DOS `CONFIG.SYS` or loose `.INI` files, `src/kira_toml.c` enforces typed values (`KIRA_TOML_TYPE_STR`, `I64`, `BOOL`), rejects duplicate keys/sections (`KIRA_TOML_ERR_DUPLICATE`), rejects `int64` overflow (`KIRA_TOML_ERR_OVERFLOW`), validates Unicode escapes, and reports exact `1-based` line/column diagnostics (`kira_toml_error_t`).
3. **Human & Git Auditability**: Administrators and QA gates can `diff` `/etc/kiraos/` against `/usr/lib/kiraos/` in milliseconds without binary export tools.

- **KiraOS Reality Check**: `kira_toml_parse_file()` currently reads an entire file into an unbounded `strbuf_t` loop with no upper size limit, and KiraOS does not yet have a two-layer config loader (`load_layered_toml("/usr/lib/kiraos/...", "/etc/kiraos/...")`) that merges immutable defaults with `/etc` overrides. Adding a hard file-size cap (e.g., 1 MiB) and a deterministic `lower -> upper` TOML merge helper closes both gaps cleanly.

---

### Q5: When should KiraOS use `kira_kv.c` (binary WAL) instead of TOML files, and how do `kira_kv.c` and `kira_fs_atomic.c` compare to NT's `.LOG` flush?

**Answer:**
TOML files excel for **low-frequency, human-edited configuration** (daemon settings, display profiles, network policy), whereas `src/kira_kv.c` excels for **high-frequency, machine-owned state** (launcher caches, shader-pipeline metadata, package/update state, session counters) where rewriting an entire text file on every mutation causes write amplification.

Comparing crash-recovery designs directly:
- **NT `hivesync.c`**: Mutates in-place binary cells protected by a separate `.LOG` dirty-sector replay file and dual header sequence counters (`Seq1`/`Seq2`). Complex pointer graphs mean any missed dirty-bit corrupts the hive.
- **KiraOS `kira_fs_atomic.c`**: Implements `kira_fs_write_atomic()` using the POSIX crash-consistency gold standard—create sibling temp file -> write full payload -> `fsync(fd)` -> atomic `rename(2)` -> `fsync(parent_dir)` (`kira_fs_sync_parent_dir`). Ideal for TOML and `.reg` files: readers see either the complete old file or the complete new file, never a half-written tear.
- **KiraOS `kira_kv.c`**: Uses an **append-only Write-Ahead Log** (`KIRAKVW1` header + `KVR1` records) with per-record **IEEE 802.3 CRC32** covering metadata and payload, `sync_on_write` (`fsync` per put/del), automatic corrupt/truncated-tail recovery on `kira_kv_open()`, and atomic copy-fsync-rename-dirsync compaction (`kira_kv_compact()`). Because records are strictly append-only, an interrupted write can only truncate the tail—never corrupt previously committed keys.

---

### Q6: How should KiraOS handle Windows Registry state for Wine/Proton apps (`kira_reg.c`), and what concrete crash-safety bug exists in `kira_reg.c` today?

**Answer:**
Windows games and Win32 apps expect `HKLM` and `HKCU` registry semantics, which Wine and Proton emulate via plain-text UTF-8/UTF-16 files (`system.reg`, `user.reg`, `userdef.reg`) inside each isolated **`WINEPREFIX`** directory. Isolating every game or Windows app into its own prefix eliminates Windows's single worst architectural flaw—**global registry rot**, where installers overwrite shared `HKLM` keys, DLL overrides, or COM registrations and break unrelated apps.

`src/kira_reg.c` already provides a clean, zero-dependency C11 parser, editor, and serializer for `"WINE REGISTRY Version 2"` (`#arch=win64`/`win32`, case-insensitive lookup with original-case preservation, `SZ`/`DWORD`, and lossless `hex:`/`str(N):` round-tripping). However, inspecting `src/kira_reg.c` reveals **one concrete crash-safety gap**:
- `kira_reg_write_file()` (`src/kira_reg.c:1229`) currently opens the destination path directly with `fopen(path, "wb")` + `fwrite()` + `fclose()`, with **no temp file, no `fsync()`, and no parent-directory `fsync()`**.
- If a handheld loses battery or a user hard-resets mid-write while applying a Proton DPI/Direct3D tweak, `fopen(..., "wb")` has already truncated `user.reg` to 0 bytes—permanently wiping that prefix's registry.
- **Fix**: Replace the `fopen`/`fwrite`/`fclose` body in `kira_reg_write_file()` with a single call to `kira_fs_write_atomic(path, buf, len, 0644, KIRA_FS_SYNC_NOFOLLOW)`.

---

### Q7: How does NT's reactive key-change notification (`cmnotify.c`) translate to Linux `inotify` + atomic `rename(2)` without race conditions?

**Answer:**
In NT, daemons subscribe to live configuration changes via `cmnotify.c` subtree watches tied to a key handle, avoiding polling. On Linux, watching a single config file inode with `inotify(7)` (`IN_MODIFY`) has a classic trap: because `kira_fs_write_atomic()` replaces the file via `rename(2)` onto a **new inode**, a watch placed on the old file inode silently stops firing after the first atomic update!

The clean Linux pattern is to watch the **parent directory** (`/etc/kiraos/`) inside `kira_evloop.c` for **`IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE`**, filter on the target filename, re-parse the new TOML into a fresh `kira_toml_table_t`, and swap the live config pointer only if `kira_toml_parse_file()` returns `KIRA_TOML_OK`—giving daemons NT-grade live reload with atomic rollback on syntax errors.

---

### Q8: What configuration over-engineering traps should KiraOS explicitly avoid as it grows from `v0.1.0-alpha` to `v0.2.0`?

**Answer:**
1. **Never Build a Kernel-Mode or System-Wide Binary Registry**: Putting a monolithic binary configuration database in Linux (whether in-kernel or as a mandatory single-file system daemon like a Linux `HKLM` hive) recreates NT's single-point-of-corruption blast radius, breaks `diff`/Git/OverlayFS workflows, and adds zero benefit over `/usr/lib` + `/etc` + `/run` + per-subsystem WALs.
2. **Never Mix Human Config with Machine State**: Keep human-edited `/etc/kiraos/*.toml` strictly separate from high-churn `kira_kv.c` WAL files in `/var/lib/kiraos/` and ephemeral `/run/kiraos/` state; mixing them causes noisy diffs and breaks clean OverlayFS factory resets.
3. **Never Allow Unbounded Config Reads or Silent Partial Loads**: Always cap config file sizes (`<= 1 MiB` for TOML, bounded cap for `.reg`) before heap allocation, and on parse failure fall back deterministically to the immutable `/usr/lib/kiraos/` default while logging the exact `line:col` diagnostic rather than booting half-configured.

---

## 3. Concrete Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

| Priority | Owner | Target KiraOS Files | Concrete Linux-Native Action |
|---|---|---|---|
| **P0** | **Team 3** | `src/kira_reg.c`, `src/kira_fs_atomic.c` | Wire `kira_reg_write_file()` directly through `kira_fs_write_atomic()` (`0644`, `KIRA_FS_SYNC_NOFOLLOW`) so Proton/Wine `system.reg` and `user.reg` edits are power-loss atomic and never truncate-on-crash. |
| **P0** | **Team 1** | `src/kira_toml.c`, `src/kira_reg.c` | Enforce a hard file-size cap (e.g., `1 MiB` for TOML, `16 MiB` for `.reg`) inside `kira_toml_parse_file()` and `kira_reg_parse_file()` to prevent OOM DoS from malformed or symlinked device files (`/dev/zero`). |
| **P1** | **Team 1** | `src/kira_toml.c`, `src/kira_overlay.c` | Add a deterministic layered config loader (`kira_toml_load_layered(lower_dir, upper_dir, rel_path)`) that loads immutable `/usr/lib/kiraos/*.toml` defaults first, overlays `/etc/kiraos/*.toml` overrides, and falls back to lower defaults with `line:col` diagnostics if an upper edit is invalid. |
| **P1** | **Team 1** | `src/kira_kv.c`, `src/kira_fs_atomic.c` | Ensure `kira_kv_open()` and `kira_kv_compact()` share `kira_fs_atomic.c`'s `O_NOFOLLOW` + parent-dir `fsync` discipline and enforce automatic compaction thresholds (e.g., `dead_records > live_records && wal_bytes > 1 MiB`) so machine-state WALs never grow unbounded. |
| **P2** | **Team 1 & 3** | `src/kira_init_main.c`, `src/kira_evloop.c` | Enforce the four-tier storage contract (`/usr/lib/kiraos/` defaults, `/etc/kiraos/` OverlayFS TOML, `/var/lib/kiraos/` WAL KV, `/run/kiraos/` `tmpfs`, plus per-app `WINEPREFIX` `.reg`) and watch `/etc/kiraos/` via parent-dir `inotify` (`IN_MOVED_TO`) for atomic live reload. |

### Architectural Non-Goals (Guardrails for `v0.1.0-alpha` -> `v0.2.0`)
- **No Kernel-Mode Binary Registry Hive**: Never introduce a Linux kernel module or monolithic binary hive replacing `/etc`; rely on VFS, OverlayFS, `tmpfs`, and small per-subsystem userland files.
- **No Global Cross-App Registry**: Never share a single `system.reg`/`user.reg` across unrelated Wine/Proton applications; every Windows workload owns an isolated prefix.
- **No Un-Synced In-Place Config Overwrites**: Ban raw `fopen(..., "wb")` for persistent config or registry writes across `src/`; route all whole-file config commits through `kira_fs_write_atomic()` and append-only state through `kira_kv.c`.
