# Research Wave 25 — 3-Layer Local Archive Breakthroughs Cycle 9 (Studies 70–71, `N69`–`N76`)

**Clean-Room & Verification Policy:** All 8 researchers analyzed high-level OS architectural concepts, failure modes, and invariants from local research archives (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip` via Python `zipfile`) alongside 2025–2026 Linux/systems literature, then proposed **Layer-3 KiraOS-First Novel Inventions** for `v0.1.0-alpha` (`6` pure-C11 binaries, `<=4.0 MiB` total, `kira-ai` = `libm`+`libc` only). Zero proprietary code, comments, identifiers, or struct definitions were copied. Two independent peer-reward critics (**Critic A:** Systems/Security/Live-Codebase Feasibility; **Critic B:** Novelty/Clean-Room/4–8 GiB Laptop Value) scored every proposal `0–100`.

## Wave 25 Dual-Critic Peer-Reward Scoreboard (`N69`–`N76`)

| Rank | ID | Novel Invention | Archive Roots | Critic A | Critic B | Avg | Final Verdict | Mandatory Trims / Live-Codebase Action |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **1** | **`N71`** | **`Kira-ObjPin`** (Zero-Daemon FD-Bound Object Pin) | `nt5src` `trksvcs` | **87** | **94** | **90.5** | **BUILD_NOW (2/2)** | Delete global `g_objpin_ring[48]`; cap Pass-2 hash-heal (`<=8` candidates, `<=64 KiB`) or defer Pass-2; handle `DT_UNKNOWN` via `O_NOFOLLOW`+`statx()`; make `AT_HANDLE_FID`/`FS_IOC_GETVERSION` optional. Integrate into `kira_fs_atomic.c` & `kira_undo_wal.c`. |
| **2** | **`N69`** | **`Kira-MountArk`** (Capability-Bound Mount Lease & RO-Tombstone Eject) | `nt5src`/`win2k` `mountmgr`/`partmgr` | **84** | **88** | **86.0** | **BUILD_NOW** | Drop Linux 6.15+ `open_tree_attr()` (use `open_tree`+`mount_setattr`); clone `tombstone_fd` per eject via `OPEN_TREE_CLONE`; append `lease_epoch` to `slot_name` to prevent cloned-USB collisions; halve `KIRA_MARK_MAX_SLOTS` `32 -> 16`. Extends `kira_quorum_probe.c`+`kira_ns.c`. |
| **3** | **`N72`** | **`Kira-WattBudget`** (Unified Battery/RAPL/Thermal SHM) | `nt5src` `compbatt`/`battc` | **69** | **93** | **81.0** | **BUILD_NEXT** | Do **not** allocate a 2nd SHM page—pack fields into existing `kira_thermal_shm_t.reserved[13]` (`52 B` free); add `kira_charge_apply_thresholds_ordered()` (`end`-before-`start` sysfs fix in `kira_charge.c`); quantize RAPL `>=100 mW` at `<=1 Hz` (PLATYPUS) & make RAPL optional. |
| **4** | **`N74`** | **`Kira-TriageHash`** (Zero-PII `BuildID+rel_pc` Crash Hash) | `nt5src` `faultrep` | **76** | **82** | **79.0** | **BUILD_NEXT / CHERRY-PICK** | Immediately cherry-pick 3-line `atomic_exchange_explicit` fix for real `g_in_crash_handler` race at `src/kira_crash.c:46,889`; upgrade `kira_crashpoint.c`'s `kira_kcp_hash_ips()` with `BuildID+rel_pc`; drop in-signal `.eh_frame` DWARF unwinding. |
| **5** | **`N76`** | **`Kira-PoolFence`** (Tag-Isolated Slab + `MADV_GUARD_INSTALL`) | `nt3.5` `ex/pool.c` | **61** | **85** | **73.0** | **DEFER** | Reuse existing `kira_kabi_guard_install()` (`src/kira_kabi612.c:508`); re-scope to intra-daemon tags (`<=8`, `32–64 KiB/tag`); define quarantine-full backpressure. |
| **6** | **`N70`** | **`Kira-ChronoFence`** (TPM2 NV Floor + `CLOCK_BOOTTIME` + NTS) | `nt5src` `w32time` + `MS-DOS` `PCLOCK.ASM` | **54** | **91** | **72.5** | **DEFER / CHERRY-PICK** | Immediately cherry-pick 10-LOC `CLOCK_MONOTONIC -> CLOCK_BOOTTIME` fix for real S0ix freeze bug at `src/kira_init.c:615`; defer NTS-KE/Roughtime (missing AES-SIV/TLS-exporter; `KIRA_TPM2_NV_ANTIRB_IDX` is 32-bit writelocked until reboot). |
| **7** | **`N73`** | **`Kira-ShareGate`** (Zero-Kernel-SMB `openat2` Share Gate) | `nt5src` `rdr2`/SMB | **52** | **86** | **69.0** | **DEFER** | `kira-pkg` is a transient CLI (cannot receive screen-lock/SSID events); fix `scratch_frame` vs `16 KiB` `KDRP` mismatch; reuse `kira_portal_open_beneath()`; add SAS/QR pairing + rate-limiting. |
| **8** | **`N75`** | **`Kira-ByteLock`** (Userspace Lock Arena + Negative Path Cache) | `MS-DOS v4.0` `SHARE`/`FASTOPEN` | **31** | **70** | **50.5** | **REJECT (2/2)** | Fatal flaws: `src/kira_wine.c` is a launcher config generator (not `wineserver`), local `global_gen` causes stale `ENOENT` poisoning, and Critic B flagged a clean-room yellow flag in raw draft (scrubbed). Salvage **only** a ~15-LOC clean-room `F_OFD_SETLK` helper in `kira_fs_atomic.c`. |

### Live-Codebase Bugs Caught by Wave 25 Critics (Immediate Cherry-Picks)
1. **Real S0ix Sleep-Freeze Bug (`src/kira_init.c:615`):** Daemon restart/backoff timers currently use `CLOCK_MONOTONIC` instead of `CLOCK_BOOTTIME` (`~10 LOC` fix).
2. **Real Signal-Handler Re-Entrancy Race (`src/kira_crash.c:46,889`):** `g_in_crash_handler` uses non-atomic `volatile sig_atomic_t` check-then-set instead of `atomic_exchange_explicit` (`3 LOC` fix).
3. **Battery Sysfs Threshold Ordering (`src/kira_charge.c`):** Setting `charge_control_start_threshold` before `charge_control_end_threshold` can `EINVAL` when lowering thresholds (`~15 LOC` `kira_charge_apply_thresholds_ordered()` fix).


---

# Study 70 — Top Wave 25 Breakthroughs (`N71` `Kira-ObjPin`, `N69` `Kira-MountArk`, `N72` `Kira-WattBudget`, `N74` `Kira-TriageHash`)

## 1. `N71` — `Kira-ObjPin` (Rank #1, Avg **90.5**, 2/2 `BUILD_NOW`)

# Wave 25 — N71 (`Kira-ObjPin`): Zero-Daemon Content-Addressed Inode+Generation+Hash Pinning
**Researcher 3 (`N71`) | Date: 2026-12-10 | Target: `kira_fs_atomic.c` / `kira_undo_wal.c` / `kira_txpkg.c`**

## Layer 1 — Clean-Room Local Archive Analysis (`nt5src` `trksvcs`)
Python `zipfile` inspection of `nt5src-master.zip` (`Source/XPSP1/NT/com/svcdlls/trksvcs/`, 152 files, 1,653.7 KiB total: `trkwks` 652.2 KiB, `common` 329.5 KiB, `trksvr` 266.5 KiB, `dltadmin` 161.0 KiB, `utest` 137.9 KiB, `itrkadmn` 58.7 KiB, `trkcom` 28.8 KiB) reveals how Windows Distributed Link Tracking (DLT) solves moved-file resolution—and why its architecture is unsuitable for a lean, zero-daemon OS:
- **NTFS Object IDs & Birth Volume IDs:** Every tracked file receives a 64-byte `FILE_OBJECTID_BUFFER` (16-byte current `ObjectId` + 16-byte `BirthVolumeId` + 16-byte `BirthObjectId` + 16-byte `DomainId`) managed via `FSCTL_CREATE_OR_GET_OBJECT_ID`, `FSCTL_GET_OBJECT_ID`, `FSCTL_SET_OBJECT_ID`, and `FSCTL_DELETE_OBJECT_ID` (`common/fileops.cxx`). Each NTFS volume stores a persistent volume GUID (`QueryVolumeId` / `SetVolIdOnVolume`) and maintains a system B-tree index at `\$Extend\$ObjId:$O:$INDEX_ALLOCATION`.
- **Cross-Volume Move Tracking:** On cross-volume moves, the kernel/IFS emits `LINK_TRACKING_INFORMATION` (`SourceVolumeId`, `SourceObjectId` with birth IDs, `TargetVolumeId`) over an always-on LPC connect port (`\Security\TRKWKS_PORT`, `trkwks/port.cxx` via `NtReplyWaitReceivePortEx`). `trkwks` appends `LogMoveNotification` records (`type`, `seq`, `objidCurrent`, `droidNew`, `mcidNew`, `droidBirth`, `DateWritten`) into a per-volume circular log file (`\System Volume Information\tracking.log`, `trkwks/logfile.cxx`) and synchronizes them via RPC to the domain controller's `trksvr` (`CIntraDomainTable` + `CVolumeTable` backed by Active Directory LDAP, `trksvr/trksvr.hxx`).
- **Tunneling & Index Watchers:** `CObjIdIndexChangeNotifier` (`trkwks/oidindex.cxx`) holds an open asynchronous `NtNotifyChangeDirectoryFile` (`FILE_NOTIFY_CHANGE_FILE_NAME`) handle on every mounted NTFS volume's `\$Extend\$ObjId:$O:$INDEX_ALLOCATION` to catch deletions and `FILE_ACTION_ID_NOT_TUNNELLED` events (re-applying Object IDs within `MaxTunnelDelay = 3s`).
- **Why Background Link-Tracking Daemons Bloat RAM/Disk:**
  1. *Persistent per-volume disk logs:* `wksconfig.cxx` pre-allocates `MinLogKB = 20 KiB` per volume, growing in `LogDeltaKB = 10 KiB` steps up to `MaxLogKB = 1000 KiB` (1 MiB/volume) with `LogOverwriteAge = 30 days` and `FSCTL_REQUEST_BATCH_OPLOCK` contention.
  2. *Always-resident daemon & handle churn:* `trkwks` runs permanently in `svchost`, holding LPC listener threads (`PortThreadKeepAliveTime = 30s`), per-volume `CVolume` objects, open `\$ObjId` index handles, PnP device-notification callbacks, volume-secret caches, and 30-day `Refresh` / `VolInitRetryDelay1 = 30 min` / `ObjIdIndexReopen = 60s` timers—even when zero links are broken.
  3. *Trust & security gap:* Object IDs identify a mutable container, not content integrity; they cannot detect silent content tampering or symlink-swap TOCTOU, and they require elevated NTFS metadata privileges (`FILE_OPEN_FOR_BACKUP_INTENT`).

## Layer 2 — 2025–2026 Live Internet Frontier
- **Linux `name_to_handle_at` / `open_by_handle_at` (`FILEID`):** Modern Linux (`man7.org` [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html), updated Sept 2026) splits identity from opening. `AT_HANDLE_FID` (Linux 6.5+) returns a non-connectable file identifier usable *without privileges* solely to compare object identity across paths/times, and `AT_HANDLE_MNT_ID_UNIQUE` (Linux 6.12+) returns a non-reusable 64-bit mount ID. However, `open_by_handle_at()` still strictly requires `CAP_DAC_READ_SEARCH` because opening by raw handle bypasses parent directory traversal permissions (a classic container-escape primitive).
- **Linux `statx()` & Inode Generation:** Current Linux [`statx(2)`](https://man7.org/linux/man-pages/man2/statx.2.html) provides `STATX_BTIME` (immutable birth timestamp), `STATX_MNT_ID_UNIQUE` (Linux 6.8+, defeats mount-ID reuse), `STATX_SUBVOL` (Linux 6.10+, Btrfs subvolume ID), and `STATX_WRITE_ATOMIC` (Linux 6.11+). Pairing `statx()` with `ioctl(fd, FS_IOC_GETVERSION)` exposes the filesystem's 32-bit inode generation counter (`i_generation`), closing the classic `(st_dev, st_ino)` inode-recycling race without root privileges.
- **macOS APFS Bookmarks & Firmlinks:** macOS splits boot storage into a cryptographically sealed read-only System volume (SSV) and a writable Data volume stitched by kernel-level bidirectional **firmlinks** (`/usr/share/firmlinks`, [Apple APFS Role](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web), [macOS FS 2026](https://infosecmonkey.com/breaking-down-the-macos-file-system-what-every-top-level-folder-actually-does/)). Persistent references use opaque `book` Bookmark blobs ([`CFURLBookmarkCreationOptions`](https://developer.apple.com/documentation/corefoundation/cfurlbookmarkcreationoptions)) backed by 64-bit APFS inode/link IDs (`ATTR_CMNEXT_LINKID`) resolved via `SYS_fsgetpath` ([StackOverflow 2025](https://stackoverflow.com/questions/79427583/what-is-the-difference-between-filereferenceurl-and-nsurlfileresourceidentifierk)). While rename-resilient on-volume, APFS bookmarks still lack cryptographic content binding and break across copy-replace atomic saves unless path-fallback heuristics guess.
- **2025–2026 Symlink & Rename TOCTOU in AI Coding Agents:**
  - *GhostApproval (Wiz, July 2026):* Affected six major AI coding agents (Cursor, Claude Code, Windsurf, Amazon Q, Antigravity, Augment) because approval UIs bound user consent to a *pathname* (`project_settings.json`), letting a repo-planted symlink redirect writes to `~/.ssh/authorized_keys` ([Promact 2026](https://promactinfo.com/blogs/ghostapproval-what-the-ai-coding-assistant-symlink-flaw-means-for-your-engineering-team/)).
  - *Zero-Trust Agent Cells (ZTAC, Oct 2026):* ["Names Are Not Objects"](https://arxiv.org/html/2610.14488v1) formalizes that path-based allowlists lose 56–66/74 agent attacks; approvals must bind once to the *resolved kernel object* and re-verify at use.
  - *Filelock TOCTOU CVEs:* `CVE-2025-68146` ([NVD Dec 2025](https://nvd.nist.gov/vuln/detail/CVE-2025-68146)) and `CVE-2026-22701` ([GHSA Jan 2026](https://github.com/advisories/GHSA-qmgc-5h2g-mvrw)) exploited check-then-open symlink windows, confirming `O_NOFOLLOW` + fd-bound verification is mandatory.

## Layer 3 — KiraOS-First Novel Invention: `N71` `Kira-ObjPin`
Neither Windows (`trksvcs` daemon + NTFS Object IDs), macOS (APFS bookmarks + `fsgetpath`), nor Linux (`open_by_handle_at` requiring `CAP_DAC_READ_SEARCH`) provides an **unprivileged, zero-daemon, content-addressed, fd-bound object pin** that simultaneously prevents AI-agent symlink/rename TOCTOU *and* deterministically heals renamed files. **`Kira-ObjPin`** achieves this in **<=240 LOC pure C11, <=6 KiB BSS, 0 B heap**, fitting directly into `src/kira_fs_atomic.c` and `src/kira_undo_wal.c`.

### 1. Fixed 96-Byte Wire & In-Memory Descriptor (`kira_objpin_t`)
```c
#define KIRA_PIN_HAS_GEN   (1U << 0)  /* FS_IOC_GETVERSION valid        */
#define KIRA_PIN_HAS_BTIME (1U << 1)  /* statx(STATX_BTIME) valid       */
#define KIRA_PIN_HAS_MNTID (1U << 2)  /* STATX_MNT_ID_UNIQUE valid      */
#define KIRA_PIN_HAS_FID   (1U << 3)  /* name_to_handle_at(AT_HANDLE_FID) */
#define KIRA_PIN_VERIFY_SHA (1U << 4) /* Require exact SHA-256 on open  */
#define KIRA_PIN_HEAL_HASH  (1U << 5) /* Allow copy-replace hash heal   */

typedef struct {
    uint64_t dev_u64;       /* makedev(stx_dev_major, stx_dev_minor)    */
    uint64_t mnt_id_u64;    /* stx_mnt_id (unique 64-bit on Linux 6.8+) */
    uint64_t ino_u64;       /* stx_ino                                  */
    uint64_t btime_ns;      /* stx_btime (0 if unsupported)             */
    uint64_t size_u64;      /* stx_size (fast pre-filter for hash heal) */
    uint32_t gen_u32;       /* FS_IOC_GETVERSION inode generation       */
    uint32_t flags;         /* KIRA_PIN_HAS_* capability bitmask        */
    uint64_t fid_hash64;    /* Truncated SHA-256 of AT_HANDLE_FID bytes */
    uint8_t  sha256[32];    /* Full content SHA-256 over open O_NOFOLLOW fd */
    uint64_t pinned_at_ns;  /* CLOCK_MONOTONIC capture timestamp        */
} kira_objpin_t;
_Static_assert(sizeof(kira_objpin_t) == 96, "kira_objpin_t must be 96B");
```

### 2. Core Primitives (~210 LOC C11, 0 B Heap, 4.5 KiB Static BSS)
1. **`kira_objpin_capture_fd(int fd, kira_objpin_t *out)`** *(in `kira_fs_atomic.c`)*: Accepts only an already-open `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` regular-file fd (`S_ISREG`). Calls `statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS | STATX_BTIME | STATX_MNT_ID_UNIQUE, &stx)`, `ioctl(fd, FS_IOC_GETVERSION, &gen)` (gracefully clears `KIRA_PIN_HAS_GEN` on `ENOTTY`/tmpfs), optional unprivileged `name_to_handle_at(fd, "", &fh, &mnt, AT_EMPTY_PATH | AT_HANDLE_FID)` (folded via `kira_sha256` into `fid_hash64`; `open_by_handle_at` is *never* called), and streams `pread` chunks (1 KiB stack buffer, capped at `KIRA_TX_MAX_PAYLOAD`) into `kira_sha256` (`kira_crypto.h`).
2. **`kira_objpin_verify_fd(int fd, const kira_objpin_t *pin, uint32_t policy)`**: Re-runs `statx` + `FS_IOC_GETVERSION` + `AT_HANDLE_FID` on `fd` and enforces: (a) `S_ISREG` & `dev_u64`/`ino_u64` match, (b) `gen_u32` match if `KIRA_PIN_HAS_GEN` (kills inode-reuse races), (c) `btime_ns`/`mnt_id_u64`/`fid_hash64` match when set (kills bind-mount/namespace swaps), and (d) constant-time `sha256` compare if `policy & KIRA_PIN_VERIFY_SHA`. Returns `0`, `-ELOOP`, `-ESTALE` (identity drift), or `-EILSEQ` (content drift).
3. **`kira_objpin_open_pinned(int dirfd, const char *rel_name, const kira_objpin_t *pin, int open_flags, uint32_t policy)`**: Rejects `/`, `..`, and symlinks, opens `openat(dirfd, rel_name, open_flags | O_NOFOLLOW | O_CLOEXEC)`, immediately calls `kira_objpin_verify_fd()`, and closes `fd` on any mismatch. Collapses check-and-use into one fd-bound gate.
4. **`kira_objpin_heal_in_dir(int dirfd, const kira_objpin_t *pin, uint32_t max_entries, char *out_name, size_t out_cap, int *out_fd)`**: **Zero-daemon deterministic rename healing.** Triggered lazily on `-ENOENT`/`-ESTALE`: iterates `dirfd` via raw `syscall(SYS_getdents64, ...)` into a 4 KiB stack buffer (zero `opendir()` heap allocation, bounded to `max_entries <= 256`). Pass 1 filters in O(1) by `d_ino == pin->ino_u64 && d_type != DT_LNK` without opening unrelated files, opens the matching candidate with `O_NOFOLLOW`, and verifies `gen_u32 + btime_ns + fid_hash64 + sha256`. Optional Pass 2 (`KIRA_PIN_HEAL_HASH`, for atomic copy-replace editors) filters by `stx_size == pin->size_u64` and verifies full `sha256`, rejecting ambiguity if >1 entry matches (`-EEXIST`).

### 3. Resource Budget & Integration with `kira-ai` UndoWAL & `kira-pkg`
- **Memory & LOC Budget:** Static BSS pin cache `kira_objpin_t g_objpin_ring[48]` = **4,608 B (4.5 KiB <= 6 KiB)**; `getdents64` + SHA-256 buffers live strictly on stack (5 KiB transient); **0 B heap**; ~145 LOC in `kira_fs_atomic.c` + ~65 LOC wiring in `kira_undo_wal.c` = **210 LOC (<=240 LOC)**.
- **`kira-ai` UndoWAL & M8 Diff-WAL (`kira_undo_wal.c`):** Replace raw `(st_dev, st_ino, content_sha256)` in `kira_undo_entry_t` and `base_sha256` in `kira_m8_diff_stage_t` with `kira_objpin_t`. Human approval in `kira_m8_apply_diff_with_wal()` binds cryptographically to the 96-byte `kira_objpin_t` (defeating GhostApproval symlink-swap and ZTAC rename-TOCTOU). On rollback, if the user renamed `dst_path` inside `parent_dirfd`, `kira_undo_rollback_file_move()` invokes `kira_objpin_heal_in_dir()` to deterministically locate the exact inode+gen+hash and `renameat2(..., RENAME_NOREPLACE)` it back.
- **`kira-pkg` (`kira_txpkg.c`):** Manifests store `kira_objpin_t` for mutable config/asset targets; package upgrade/repair heals user-renamed configs on demand without a background daemon, `tracking.log` disk bloat, or `CAP_DAC_READ_SEARCH`.
- **Verification Plan (`kira_objpin_selftest`):** (1) Capture pin -> `renameat` target -> `open_pinned` returns `-ENOENT` -> `heal_in_dir` recovers exact renamed file & verifies `gen+btime+sha256`; (2) Symlink-swap GhostApproval test -> `-ELOOP`; (3) Inode-reuse / content-tamper test -> `-ESTALE` / `-EILSEQ`; (4) Copy-replace with `KIRA_PIN_HEAL_HASH` heals unambiguously and returns `-EEXIST` on duplicate clones.

---

## 2. `N69` — `Kira-MountArk` (Rank #2, Avg **86.0**, `BUILD_NOW`)

# Wave 25 — N69 (`Kira-MountArk`): Deterministic Mount Lease & Surprise-Eject Quarantine

**Researcher:** N69 | **Date:** 2026-12-10 | **Target:** KiraOS v0.1.0-alpha (`kira-init` / `kira-run`, 4–8 GiB laptops)

---

## Layer 1: Clean-Room Local Archive Analysis (`mountmgr` & `partmgr`, NT5/Win2K)

Analysis of `nt5src-master.zip` (`drivers/filters/mountmgr/mountmgr.c`, `drivers/storage/partmgr/partmgr.c`) and `win2k-master.zip` (`private/ntos/mountmgr/mountmgr.c`) — strict clean-room architectural synthesis, zero proprietary code/structs:

1. **Dual-Database Volume GUID Arbitration & Split-Brain:**
   - The mount manager arbitrates persistent drive letters and `\??\Volume{GUID}` symbolic links by matching each arriving volume's opaque hardware `UniqueId` against a central registry master database (`MountedDevices`), while NTFS volumes also store a per-volume remote database (`$MountMgrRemoteDatabase`) tracking cross-volume reparse mount points.
   - Because volume arrival precedes filesystem mount, reconciliation between the per-volume remote database and the central master database is deferred until a later volume-mount notification triggers a background reconciliation pass. If a removable disk is yanked or re-plugged before reconciliation completes, replicated `UniqueId` entries drift out of sync, causing orphaned or misdirected volume links.
2. **Partition-to-Volume Handoff & Signature/GUID Collisions (`partmgr`):**
   - The partition manager sits as an upper filter above disk class drivers, mediating partition ownership handoffs (`take`/`give`) to volume managers and tracking MBR disk signatures and GPT partition GUIDs in comparison tables.
   - Cloned removable media (e.g., byte-identical USB images) collide on MBR signature or GPT GUID; arbitration relies on asynchronous PnP device-relations queries and deferred deduplication, leaving a race window where two physical devices contend for the same logical volume identity.
3. **Surprise-Removal & Reparse/Symlink Collision Failure Modes:**
   - On `SURPRISE_REMOVAL`, `partmgr` notifies dependent child partitions/volumes of imminent removal, but defers remove-lock draining and device detachment until final `REMOVE_DEVICE`.
   - Meanwhile, `mountmgr` only tears down global DOS/GUID symbolic links upon receiving a target-device `REMOVE_COMPLETE` notification—not on surprise removal or media I/O stall. This creates a **stale-link TOCTOU window**: processes keep traversing global symlinks or NTFS reparse-point mount folders targeting a dead or swapped device, enabling mount-point hijacking and reparse-target redirection across hot-plug cycles.

---

## Layer 2: 2025–2026 Live Internet Frontier

- **Linux FD-Based Mount API (2025–2026):** Modern kernels (6.5–6.19+) replace path-based `mount(2)` with `fsopen`/`fsconfig`/`fsmount` and `open_tree(OPEN_TREE_CLONE)` detached mount FDs. **`open_tree_attr()`** (merged Feb 2025) atomically clones a tree and applies `mount_attr` (`MOUNT_ATTR_NOSUID|NODEV|NOEXEC|RDONLY|IDMAP`) before the mount is ever visible to userspace. **`MOVE_MOUNT_BENEATH`** (6.5+, man-pages 6.20, 2026) atomically attaches a mount *underneath* an active top mount so the top mount can be unmounted without exposing the underlying directory. `statmount`/`listmount` and `listns` (Nov 2025) eliminate `/proc/mounts` parsing races.
- **`udisks2` Privilege Escalation CVEs (2025–2026):**
  - **CVE-2025-6019** (Jun 2025, Qualys): `udisks2`/`libblockdev` mounted/resized XFS filesystems without `nosuid`/`nodev` for `allow_active` users (chained with PAM CVE-2025-6018 for SSH-to-root LPE).
  - **CVE-2025-8067** (Sep 2025): missing lower-bound validation on a negative index parameter in `udisks2` enabled daemon crash or LPE.
  - **CVE-2026-7867** (Aug 2026, GHSA-j42g-v9jw-6ph3, CVSS 7.8): `Filesystem.Mount` accepted caller-controlled `as-user` without verifying D-Bus caller impersonation rights, bypassing PolicyKit on `fstab` `user`/`users`/`x-udisks-auth` removable entries to mount `rw` without `nosuid`/`noexec`.
- **macOS `DiskArbitration` (`diskarbitrationd` / `storagekitd` / `fskitd`, 2024–2025):** Multi-daemon root IPC (`diskutil` → `storagekitd` → `diskarbitrationd` → `fskitd` → `mount_lifs`) caused confused-deputy LPE/TCC bypasses (CVE-2024-27848, CVE-2024-44210) and symlink-redirected root mounts when `nofollow` was omitted; patched in macOS 15.1+ by enforcing `nofollow` and passing requestor UID to `fskitd`.
- **Android `vold` (2025–2026):** Netlink uevent → `PublicVolume` → Binder `IVold` → `fsck` → FUSE/scoped-storage bind mounts propagated into per-app `MS_SLAVE` mount namespaces. Effective for app isolation, but FUSE adds RAM/I/O overhead on 4–8 GiB laptops and eject relies on userspace `KillProcessesUsingPath` sweeps rather than atomic kernel mount-stack quarantine.

---

## Layer 3: KiraOS-First Novel Invention — `N69` `Kira-MountArk`

**Concept:** **Capability-Bound Deterministic Mount Lease + Surprise-Eject Quarantine** — a zero-heap, pure-C11 mount-lifecycle arbiter embedded directly into existing `kira-init` and `kira-run` (zero 7th binary, zero D-Bus/PolicyKit/FUSE daemon).

### Why Novel (Absent in Windows / macOS / Linux)
1. **Single-Authority Quorum-to-Lease Binding:** Eliminates `udisks2`/`diskarbitrationd` confused-deputy IPC and `mountmgr` registry-vs-disk split-brain. Every mount requires an HMAC-authenticated `kira_mount_cap_t` minted by `kira_quorum_probe.c` (polyglot-rejected, superblock-hashed, flags locked to `NOSUID|NODEV|NOEXEC` + `RDONLY` for untrusted removable media), bound to a monotonic `lease_epoch`, `mnt_ns_inode`, and caller `pidfd`—no caller-supplied `as-user` or option string can weaken flags.
2. **Symlink-Immune Detached-Tree Materialization:** Validates mountpoint paths via `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)` on a pinned `/run/kira/media` dirfd, constructs the mount detached via `fsopen`/`fsmount` + `open_tree_attr()` (fallback: `open_tree` + `mount_setattr`), and attaches with `move_mount(MOVE_MOUNT_F_EMPTY_PATH|MOVE_MOUNT_T_EMPTY_PATH)`.
3. **Zero-Gap Surprise-Eject Quarantine (`MOVE_MOUNT_BENEATH` Tombstone):** On uevent `remove`/`change`, `media_gen` bump, or I/O-stall watchdog expiry, `kira-init` never leaves an unmounted directory or stale symlink. It atomically slides a pre-pinned, zero-byte, read-only `tmpfs` tombstone *beneath* the live removable mount via `MOVE_MOUNT_BENEATH`, then calls `umount2(MNT_DETACH)` on the dead top mount. The path is instantaneously sealed against TOCTOU re-plug spoofing, symlink planting, or cloned-GUID hijacking while existing FDs drain cleanly, and the slot enters `QUARANTINED` cooldown until a new `media_gen` passes quorum verification.

### Exact C11 Data Structures (0 B Heap, Static BSS `<= 8 KiB`)
```c
#define KIRA_MARK_MAX_SLOTS   32U
#define KIRA_MARK_PATH_MAX    64U
#define KIRA_MARK_QUAR_NS     (3ULL * 1000000000ULL) /* 3 s re-plug cooldown */

typedef enum {
    KIRA_MARK_FREE        = 0,
    KIRA_MARK_LEASED      = 1,
    KIRA_MARK_QUARANTINED = 2,
    KIRA_MARK_REVOKED     = 3
} kira_mark_state_t;

/* 128 B/slot * 32 = 4096 B */
typedef struct {
    uint64_t dev_id;              /* makedev(major, minor) */
    uint64_t media_gen;           /* monotonic kernel/uevent media generation */
    uint64_t lease_epoch;         /* strictly monotonic lease counter */
    uint64_t mnt_ns_inode;        /* target mount namespace inode */
    uint64_t expires_mono_ns;     /* lease/quarantine deadline (CLOCK_MONOTONIC) */
    uint32_t locked_flags;        /* KIRA_PROBE_MNT_{NOSUID,NODEV,NOEXEC,RDONLY} */
    uint32_t fs_bit;              /* single verified kira_fs_bit_t (non-polyglot) */
    int32_t  mount_fd;            /* detached/attached O_PATH mount fd (-1 if none) */
    uint8_t  state;               /* kira_mark_state_t */
    uint8_t  removable;           /* 1 = removable media (hard-enforces quarantine) */
    uint8_t  pad[2];
    uint8_t  sb_hash[32];         /* SHA-256 superblock fingerprint from quorum probe */
    char     slot_name[40];       /* deterministic ASCII "<fs>-<8hex_sb>" (no user label!) */
} kira_mount_lease_t;

/* Total static BSS: 4096 + 32 = 4128 B (4.03 KiB <= 8 KiB budget) */
typedef struct {
    kira_mount_lease_t slots[KIRA_MARK_MAX_SLOTS];
    uint64_t           next_epoch;
    int32_t            tombstone_fd; /* pre-created RO 0-byte tmpfs detached mount fd */
    int32_t            media_root_fd;/* pinned O_PATH|O_DIRECTORY fd for /run/kira/media */
    uint32_t           active_count;
    uint32_t           quar_count;
    uint32_t           reserved[2];
} kira_mountark_table_t;
```

### Failure Modes & Hardened Mitigations
| Failure Mode | Legacy OS Failure | `Kira-MountArk` Defense |
|---|---|---|
| **Polyglot / dual-FS USB** | Ambiguous probe mounts unintended FS | `kira_qprobe_eval_snapshot()` rejects `popcount(match_mask) != 1` before lease mint |
| **Mount-point symlink TOCTOU** | Root mounts over `/etc` (macOS/udisks2) | `openat2(RESOLVE_NO_SYMLINKS\|RESOLVE_BENEATH)` + deterministic `slot_name` (untrusted volume labels ignored) |
| **Surprise yank & re-plug spoof** | Stale symlink / cloned-GUID hijack (`mountmgr`) | `MOVE_MOUNT_BENEATH` RO tombstone + `umount2(MNT_DETACH)` + 3 s `QUARANTINED` cooldown requiring higher `media_gen` |
| **Privilege / flag downgrade** | `as-user` / `libblockdev` drops `nosuid` | `locked_flags` HMAC-bound in `kira_mount_cap_t`; applied atomically via `open_tree_attr()` / `mount_setattr()` |
| **Slot exhaustion / DoS** | Unbounded heap growth in daemon | Fixed 32-slot static BSS table; deterministic eviction only of expired `REVOKED` slots, never `LEASED` |

### LOC, RAM Budget & KiraOS Integration Target
- **Code Budget (`<= 300 LOC`):** ~240 LOC pure C11 (`-Wall -Wextra -Werror`), **0 B heap**, **4.03 KiB BSS** (`<= 8 KiB`), zero new binaries.
- **`src/kira_quorum_probe.c` (`kira-init`, +135 LOC):** Add `kira_mark_table_init()`, `kira_mark_acquire_lease(const kira_mount_cap_t *, uint64_t mnt_ns_inode, uint64_t now_ns)` (re-verifies `kira_qprobe_verify_cap()` + checks `media_gen` monotonicity and quarantine expiry), and `kira_mark_quarantine_dev(uint64_t dev_id, uint64_t now_ns)` wired into `kira_uevent.c` `remove`/`change` events.
- **`src/kira_ns.c` (`kira-run`, +105 LOC):** Add `kira_ns_mountark_attach()` (extends existing `kira_ns_mount_idmap_beneath()` with `open_tree_attr()` fallback and `RESOLVE_NO_SYMLINKS` pinning) and `kira_ns_mountark_tombstone_swap()` (`move_mount(..., MOVE_MOUNT_BENEATH)` + `umount2(MNT_DETACH)`) plus offline selftest verifying polyglot rejection, symlink rejection, and tombstone state transitions.

---

## 3. `N72` — `Kira-WattBudget` (Rank #3, Avg **81.0**, `BUILD_NEXT`)

# Wave 25 — N72 (`Kira-WattBudget`): Predictive Thermal-Energy Envelope Broker

**Date:** 2026-12-10 | **Researcher:** 4 (`N72`) | **Target:** KiraOS v0.1.0-alpha (`kira_thermal_router.c`, `kira_charge.c`)

---

## Layer 1 — Clean-Room Archive Analysis (`nt5src-master.zip`: `compbatt` / `battc`)

*Strict clean-room architectural analysis of `Source/XPSP1/NT/base/busdrv/acpi/{compbatt,battc}` (zero code copied).*

1. **Composite Battery Aggregation (`compbatt.c`, `compbatt.h`):**
   - Virtualizes $N$ physical batteries behind one composite tag (`CompBattRecalculateTag`). Sums `DesignedCapacity`, `FullChargedCapacity`, remaining `Capacity`, and signed `Rate` across valid tagged children; takes `max(Voltage)`; merges `PowerState` via OR for charge/discharge bits, AND for `BATTERY_POWER_ON_LINE`, and resolves simultaneous charge+discharge by clearing `BATTERY_CHARGING`.
   - Uses a 4 s wall-clock cache (`CACHE_STATUS_TIMEOUT`, `CACHE_INFO_TIMEOUT`) to amortize per-battery IRP fan-out, paired with an asynchronous per-battery monitor IRP (`CompBattMonitorIrpCompleteWorker`) tracking tag loss/arrival and threshold crossings.
2. **ACPI `_BST`/`_BIF` Polling vs. Event Notification (`battc.c`, `bsrv.c`, `battcp.h`):**
   - `battc` coalesces all queued `BATTERY_WAIT_STATUS` IRPs into the tightest capacity window (`max(LowCapacity)`, `min(HighCapacity)`) and calls miniport `SetStatusNotify` (ACPI `_BTP` trip-point + `Notify(0x80)`).
   - If hardware notification fails/unsupported, `battc` falls back to rate-adaptive `WorkerTimer` polling clamped between `MAX_STATUS_POLL_RATE` (20 s) and `MIN_STATUS_POLL_RATE` (3 min), guarded by a 2 s `STATUS_VALID_TIME` cache and 1 s `INVALID_DATA_POLL_RATE` retries (capped at `INVALID_DATA_MAX_RETRY = 10`).
3. **Capacity/Rate Hysteresis & Alarm Partitioning (`CompBattSetStatusNotify`):**
   - Composite `lowCapacityDelta` and `highCapacityDelta` are split per battery proportionally by `batt.Rate / totalRate` (falling back to equal `delta / battCount` when rates are unknown or sign-mismatched). Clamps prevent underflow (`MIN_LOW_CAPACITY = 0`) and overflow (`MAX_HIGH_CAPACITY = 0x7fffffff`); multi-battery selection uses `BATTERY_MIN_SAFE_CAPACITY` (2%) and `BATTERY_MAX_CHARGE_CAPACITY` (90%).
4. **Battery-Drain Thrashing & Architectural Blind Spots:**
   - *Cache-invalidation storm:* Any single child completion in `CompBattMonitorIrpCompleteWorker` zeros `compBatt->Info.StatusTimeStamp = 0`, forcing synchronous $O(N)$ `_BST` refreshes under noisy SMBus/EC rate jitter.
   - *Signed-rate polarity desync:* Mixed-sign or zero rates across packs trigger equal-split fallback, shrinking per-battery windows and causing cancel-IRP / re-arm `SetStatusNotify` loops.
   - *Reactive-only silo:* Monitors static capacity trip-points only—no Wh/min drain slope ($dE/dt$), no SoC RAPL visibility, and no cross-subsystem coordination, forcing userspace daemons to poll independently.

---

## Layer 2 — 2025–2026 Live Internet Frontier

- **Linux `powercap`/RAPL & `amd-pstate` EPP (Linux 7.3–7.5):** Linux 7.4 (Oct 2026) added Intel Rugged Panther Lake to RAPL PowerCapping and TCC Cooling plus AMD Zen 6 `amd-pstate` max-frequency capacity and per-core-class (perf/compact/low-power) EPP tunings ([Phoronix](https://www.phoronix.com/news/Linux-7.4-Power-Management)); Nov 2026 patches added asymmetric core capacity reporting to the scheduler ([Igor's Lab](https://www.igorslab.de/en/amd-capacity-aware-scheduling-hybrid-ryzen-linux/)). A July 2026 LWN RFC on per-core EPP boost for gaming exposed the shared CPU/GPU APU trap: global `EPP=performance` starves GPU wattage, while pinning `min_perf` perturbs SMU boost and worsens frame-time tails ([LWN](https://lwn.net/Articles/1085871/)).
- **`UPower` / ACPI Charge Thresholds:** `60-upower-battery.hwdb` (`CHARGE_LIMIT=75,80`) and D-Bus `EnableChargeThreshold` (GNOME 48+) standardize battery limits, while a Dec 2026 UPower fix (`up-device-supply-battery.c`, #371/#363) established the kernel sysfs write-order invariant: when lowering thresholds below current `start`, `charge_control_end_threshold` must be written before `charge_control_start_threshold` to avoid `EINVAL` ([UPower cgit](https://cgit.freedesktop.org/upower/commit/?h=kate/wip/many-fix-threshold-set&id=0554e462b14576f0e65eec5f01a82028309038b1)).
- **macOS Low Power Mode (Sequoia 15.1–15.3 / Tahoe 26):** Expanded across M4/M5 laptops and desktops (2025–2026) to curb power draw and fan noise alongside Automatic and High Power Mode (96W USB-C recommended on 14" M4/M5 Pro), coupling display/scheduler/fan envelopes—but closed to third-party renderers and local AI runtimes ([Apple Support](https://support.apple.com/en-in/101613)).
- **Laptop NPU/CPU/GPU Co-Scheduling:** 50+ TOPS NPUs (Panther Lake NPU5, Ryzen AI AIE4, Snapdragon X3) run ~2 W sustained agents vs. 100 W+ burst GPUs. Linux 7.5 queued `amdxdna` DRM `fdinfo` busy-time + AIE4 power modes ([daily.dev](https://daily.dev/tags/npu)), while AMD PMF added `/dev/amdpmf_interface` IOCTLs for Smart PC Solution Builder telemetry ([Phoronix](https://www.phoronix.com/news/AMD-PMF-Linux-SystemDeck)). **Gap:** Linux isolates RAPL, `power_supply`/UPower, `amdxdna`, and `amd-pstate` behind disconnected sysfs/D-Bus silos with no shared watt-envelope broker.

---

## Layer 3 — KiraOS-First Novel Invention: `N72` `Kira-WattBudget`

**Novelty:** Unlike Windows `compbatt`, macOS Power Modes, or Linux `powercap`+`upowerd`+`power-profiles-daemon`, `Kira-WattBudget` is a **Predictive Thermal-Energy Envelope Broker** that fuses battery Wh/min drain slope ($dE/dt$), RAPL package wattage ($\Delta E_{\text{RAPL}}/\Delta t$), and thermal rise rate ($dT/dt$) into a **single 64-byte read-only seqlock SHM cache line** read lock-free by `kira-compositor`, `kira-run`, and `kira-ai` with **0 consumer syscalls and 0 polling storms**.

### 1. 64-Byte Read-Only SHM Contract (`include/kira_watt_budget.h`, extends `kira_thermal_router.h`)

```c
typedef enum {
    KIRA_WATT_UNLIMITED_AC = 0, /* AC + nominal thermal: full blur/120Hz, EPP=0, 8K ctx */
    KIRA_WATT_BURST        = 1, /* Batt >40% & TTC>=45m: full blur/90Hz, EPP=64, 8K ctx */
    KIRA_WATT_SUSTAINED    = 2, /* Batt/slope moderate:  half blur/60Hz, EPP=128, 4K ctx */
    KIRA_WATT_ECO          = 3, /* TTC<30m or SERIOUS:   blur off/60Hz,  EPP=192, 2K ctx */
    KIRA_WATT_SURVIVAL     = 4  /* TTC<10m or CRITICAL:  blur off/48Hz,  EPP=255, 1K ctx */
} kira_watt_tier_t;

typedef struct {
    uint32_t seq;               /* Odd/even acquire-release seqlock (mirrors kira_thermal_shm_t) */
    uint32_t epoch_ms;          /* Monotonic publisher timestamp (ms) */
    uint8_t  watt_tier;         /* kira_watt_tier_t (0..4) */
    uint8_t  flags;             /* b0:AC, b1:RAPL_VALID, b2:THERM_BOUND, b3:BATT_BOUND */
    uint8_t  comp_flags;        /* b0..1:blur(0=off,1=half,2=full), b2..3:hz(0=48,1=60,2=90,3=120) */
    uint8_t  epp_hint;          /* 0..255 amd-pstate / HWP EPP target for kira-run */
    uint16_t ai_tok_cap_x10;    /* kira-ai token cadence ceiling (tokens/s * 10; 0=uncapped) */
    uint16_t ai_ctx_cap;        /* kira-ai max KV-cache context (8192/4096/2048/1024) */
    uint32_t drain_mw;          /* EMA-smoothed system draw in mW (from kira_charge_reading_t) */
    uint32_t drain_mwh_per_min; /* Predictive discharge slope in mWh/min (integer fixed-point) */
    uint32_t rapl_pkg_mw;       /* Delta energy_uj / dt from /sys/class/powercap/intel-rapl:0 */
    uint32_t ttc_sec;           /* Min(energy time-to-empty, thermal time-to-88C) in seconds */
    uint32_t temp_mc;           /* Peak SoC/chassis temperature in mC */
    uint16_t soc_permille;      /* 0..1000 battery SoC (from kira_charge_compute_soc) */
    uint8_t  charge_stop_pct;   /* Active sysfs stop threshold (enforces end-before-start order) */
    uint8_t  sustain_state;     /* kira_thermal_sustain_state_t (0..3) */
    uint32_t reserved[6];       /* Zero-filled ABI headroom */
} kira_watt_shm_t;
_Static_assert(sizeof(kira_watt_shm_t) == 64U, "kira_watt_shm_t must be 64 bytes");
```

### 2. Predictive Slope Math & Anti-Thrash Hysteresis (Pure C11, 0 B Heap)

- **Single Publisher, Adaptive Cadence:** One broker (`kira_watt_broker_t`, static BSS) samples `kira_charge_update()` + `/sys/class/powercap/intel-rapl:0/energy_uj` (handling 32/64-bit `max_energy_range_uj` wraparound) at 1 Hz idle / 2 Hz active (4 Hz only during `SERIOUS`/`CRITICAL`). Consumers (`kira-compositor`, `kira-run`, `kira-ai`) `mmap(..., PROT_READ, MAP_SHARED)` the single 64B line—eliminating `compbatt`-style $O(N)$ IRP/sysfs storms.
- **Integer Drain-Slope & Predictive Time-to-Cliff (TTC):** Maintains an 8-slot ring (`(t_ms, energy_uwh, rapl_uj, temp_mc)`). Over window $\Delta t = t_n - t_0$:
  - `drain_mwh_per_min = ((E_0 - E_n) * 60) / dt_ms` (blended 3:1 with `kira_charge` EMA `smoothed_power_uw / 60000` when EC `_BST` quantizes coarse steps).
  - `ttc_batt_sec = (energy_now_uwh * 3600ULL) / max(P_eff_uw, 1ULL)` where `P_eff_uw = max(drain_mw, rapl_pkg_mw) * 1000ULL`.
  - `ttc_therm_sec = (temp_mc >= 88000) ? 0 : ((88000 - temp_mc) * dt_ms) / max((temp_n - temp_0) * 1000, 1)`.
  - `ttc_sec = min(ttc_batt_sec, ttc_therm_sec)`; sets `THERM_BOUND` or `BATT_BOUND` flag accordingly.
- **Asymmetric Hysteresis State Machine:** Downgrade (higher tier index) requires **2 consecutive samples** crossing threshold (fast thermal/burst protection); upgrade (lower tier index) requires **6 consecutive samples** with **5% SoC / 3 C / 15% wattage deadband**, preventing oscillation on transient GPU/LLM bursts.
- **Safe Sysfs Threshold Enforcement:** Extends `kira_charge.c` with `kira_charge_apply_thresholds_ordered()`—reading current `charge_control_start_threshold` first and writing `end` before `start` whenever `new_end <= cur_start` (closing the 2026 UPower/kernel `EINVAL` race).

### 3. Simultaneous 3-Consumer Coordination & Resource Budget

| Consumer | Read Trigger | Tier 0 (`AC`) | Tier 1 (`BURST`) | Tier 2 (`SUSTAINED`) | Tier 3 (`ECO`) | Tier 4 (`SURVIVAL`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `kira-compositor` | vblank (1 load) | Full blur / 120Hz | Full blur / 90Hz | Half blur / 60Hz | Blur off / 60Hz | Blur off / 48Hz |
| `kira-run` (gaming) | frame-pacer | `EPP=0` (uncapped) | `EPP=64` (per-task) | `EPP=128` (balanced) | `EPP=192` (eco) | `EPP=255` (power) |
| `kira-ai` (LLM/NPU) | per-token loop | Uncapped / 8192 | 45 tok/s / 8192 | 25 tok/s / 4096 (NPU) | 12 tok/s / 2048 | 5 tok/s / 1024 |

- **Strict Budget:** `src/kira_watt_budget.c` **~220 LOC** (`<=260 LOC` cap) + `include/kira_watt_budget.h` **~55 LOC**; **static BSS = 384 B** (`kira_watt_broker_t`: 8-slot ring 256 B + hysteresis/state 64 B + shadow SHM 64 B, `<=4 KiB` cap); **0 B heap** (`malloc`-free, `float`-free).
- **Verification Plan (`tests/test_watt_budget.c`):** (1) `_Static_assert(sizeof(kira_watt_shm_t) == 64)`; (2) RAPL counter wraparound (`max_energy_range_uj`) delta accuracy; (3) synthetic 15 W -> 45 W drain ramp triggers downgrade in 2 ticks and refuses upgrade until 6 ticks inside deadband (zero thrash); (4) seqlock torn-read rejection (`seq & 1` returns `-1`); (5) `kira_charge_apply_thresholds_ordered()` writes `end` before `start` when lowering `(95,100) -> (75,80)`.

---

## 4. `N74` — `Kira-TriageHash` (Rank #4, Avg **79.0**, `BUILD_NEXT` / CHERRY-PICK)

# Wave 25 Research Report — N74: `Kira-TriageHash` (Zero-Secret Differential Crash Fingerprint)

**Researcher:** R6 (`N74`) | **Date:** 2026-12-10 | **Target:** KiraOS v0.1.0-alpha (`kira_crash.c`, `kira_elf_unwind.c`, `kira_doctor.c`)

---

## Layer 1 — Local Archive Clean-Room Analysis (`faultrep` in `nt5src-master.zip`)

Clean-room architectural inspection of `Source/XPSP1/NT/admin/pchealth/client/faultrep/` (`faultrep.cpp`, `fruser.cpp`, `frutil.cpp`, `frutil.h`, `frhang.cpp`, `frkrnl.cpp`, `msodw.h`; 21 entries) exposes four structural failure modes inherent to legacy minidump-based error reporting:

1. **In-Process Crash Capture & Out-of-Process Handoff Coupling:** `ReportFault()` (`fruser.cpp`) executes inside the faulting process and dispatches either to `StartDWException()` (populating shared memory and launching `dwwin.exe -x -s`) or `StartManifestReport()` / `ReportFaultToQueue()` (`InternalGenerateMinidump()` -> `LoadLibraryExW("dbghelp.dll")` -> `MiniDumpWriteDump()`, or spawning `dumprep.exe -dm`). Executing dynamic DLL loading, registry reads, and `CreateProcessW()` from a compromised address space invites secondary faults and loader-lock deadlocks.
2. **Brittle Exception Filtering & Plaintext Bucketing:** Policy gating (`CPFFaultClientCfg::ShouldCollect()`, `AddERExcludedApplicationW()`, `fDwNoReporting`, `fDwHeadless`) relies on executable path/name checks and hardcoded recursion blocklists (`dwwin.exe`, `dumprep.exe`). `BuildManifestURLs()` (`frutil.cpp`) constructs plaintext Stage-1/Stage-2 Watson bucket URLs from `(AppName, AppVer[4], ModName, ModVer[4], pvOffset)` — leaking binary/environment names in cleartext and lacking cryptographic build identity.
3. **Systemic Minidump PII & Secret Leakage:** `InternalGenerateMinidump()` (`frutil.cpp`) requests `MiniDumpWithDataSegs | MiniDumpWithUnloadedModules` with `ThreadWriteStack | ThreadWriteContext` even for "triage" dumps, capturing raw stack frames (local buffers, keys, pointers) and initialized/uninitialized globals. `InternalGenFullAndTriageMinidumps()` additionally sets `fIncludeHeap = TRUE`, adding `MiniDumpWithPrivateReadWriteMemory | MiniDumpWithHandleData | MiniDumpWithProcessThreadData` and attaching `Heap=` dump files to disk manifests — exfiltrating full RW heap secrets (credentials, tokens, plaintext buffers) into persistent temp files.
4. **Re-Entrancy & Stack-Exhaustion Fragility:** Re-entrancy is guarded by a non-atomic plain global `BOOL g_fAlreadyReportingFault` (`faultrep.cpp` / `fruser.cpp`), creating a multi-threaded TOCTOU race and resetting unconditionally in `__except(EXCEPTION_EXECUTE_HANDLER)`. Worse, `fruser.cpp`, `frutil.cpp`, `frhang.cpp`, and `frkrnl.cpp` invoke `_alloca()` inside `__try/__except(EXCEPTION_STACK_OVERFLOW)` over two dozen times during path/manifest assembly — risking unrecoverable guard-page exhaustion when the original fault was already a stack overflow.

---

## Layer 2 — 2025–2026 Live Internet Frontier

1. **2025–2026 Linux Coredump Privilege & Secret-Leak CVEs:** On May 29, 2025, Qualys TRU disclosed [CVE-2025-4598 (`systemd-coredump`)](https://blog.qualys.com/vulnerabilities-threat-research/2025/05/29/qualys-tru-discovers-two-local-information-disclosure-vulnerabilities-in-apport-and-systemd-coredump-cve-2025-5054-and-cve-2025-4598) and [CVE-2025-5054 (`apport`)](https://blogs.oracle.com/linux/analysis-of-cve-2025-4598): a local attacker crashes a SUID binary and forces PID recycling before `systemd-coredump` inspects `/proc/<pid>/auxv` (compounded by missing `%d` dumpable flags in `core_pattern`), winning a [CWE-364 race](https://www.ox.security/ox-radar/cve/CVE-2025-4598/) to read privileged coredumps containing `/etc/shadow` hashes or root-daemon memory. Subsequent 2026 `systemd` CVEs ([CVE-2026-29111, CVE-2026-40225, CVE-2026-40226](https://nvd.nist.gov/vuln/search?resultType=records&cpeFilterMode=cpe&cpeName=cpe:2.3:a:systemd_project:systemd:251.6:*:*:*:*:*:*:*)) underscore the hazard of privileged userspace crash/service daemons.
2. **Kernel `PIDFD_GET_INFO` & Coredump Sockets (Linux 6.16–6.19+ / 7.0):** Linux 6.16 introduced [coredump Unix sockets (`@`/`@@` in `core_pattern`) plus `PIDFD_INFO_COREDUMP` / `PIDFD_INFO_COREDUMP_SIGNAL`](https://lwn.net/Articles/1024160/) via `PIDFD_GET_INFO` and `SO_PEERPIDFD`, allowing handlers to bind, drop privileges, and inspect an immutable `pidfd` without PID-reuse races ([ChangeLog-6.16](https://www.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.16)). Yet `pidfs` required ongoing 2026 fixes: `-EREMOTE` cross-PID-namespace gating ([ChangeLog-6.18.66](https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.66)) and reaped-task handling (`CVE-2026-99839`, Nov 2026, [ALAS](https://explore.alas.aws.amazon.com/)).
3. **Symbolless `.eh_frame` / SFrame + Build-ID Bucketing & Privacy-Preserving Telemetry:** 2025–2026 embedded/Linux crash pipelines shifted to on-device unwinding using `.eh_frame` ([libunwind 2025 AS-safe hardening](https://github.com/libunwind/libunwind/releases)) and **SFrame v2/v3** (`PT_GNU_SFRAME`, merged into Glibc 2.42 & Linux 6.17 deferred unwind, [Oracle Linux Blog](https://blogs.oracle.com/linux/beyond-eh-frame-frame-pointers-the-technical-underpinnings-of-sframe)), emitting only GNU Build-ID + ASLR-normalized relative PCs ([OSS Summit Denver June 2025](https://discourse.ubuntu.com/t/open-source-summit-from-the-linux-foundation-june-23-25-denver-colorado-usa/63534): 35x shrinkage from 2.6 MB to 75 KB). Simultaneously, [NIST Privacy Framework 2025](https://www.adaptivesecurity.com/blog/pii-removal-checklist) and 2026 [Differential Privacy telemetry](https://www.beehivestrategy.com/blog/articles/privacy-preserving-analytics-differential-privacy-explained-a-2026-update) mandate PII minimization at ingestion. **Gap:** Windows WER, macOS CrashReporter, and `systemd-coredump` still materialize memory dumps or raw registers/addresses on disk and lack a zero-coredump, zero-heap, cryptographically bucketed in-signal fingerprint.

---

## Layer 3 — KiraOS-First Novel Invention: `N74` `Kira-TriageHash`

### Architectural Design (Pure C11, `<= 220 LOC`, `<= 4 KiB` BSS, `0 B` Heap)
`Kira-TriageHash` extends `src/kira_crash.c` and `src/kira_elf_unwind.c` (reusing `kira_crypto.h`'s zero-heap `kira_sha256_*` and `kira_elf.h`'s `KIRA_ELF_PT_NOTE`) to compute a **Zero-Secret Differential Crash Fingerprint** directly on `g_crash_altstack` without ever reading heap/stack payload bytes or writing a coredump file:

1. **Install-Time Static Map Pre-Caching (Zero Runtime Syscalls/Allocs):** During `kira_crash_install_handlers()`, `kira_th_cache_maps()` walks the process's loaded ELF `PT_LOAD` (executable `PF_X`) and `PT_NOTE` (`NT_GNU_BUILD_ID`, `n_type == 3`, name `"GNU\0"`) headers once into a fixed static BSS table (`KIRA_TH_MAX_MAPS = 32`, `<= 2,560 B`). Each entry stores `{vaddr_lo, vaddr_hi, load_bias, build_id[20], build_id_len, eh_frame_ptr, eh_frame_len}`.
2. **Async-Signal-Safe, Atomic Re-Entrancy-Proof Capture:** Replace non-atomic `g_in_crash_handler` check in `kira_crash_signal_handler()` with `atomic_exchange_explicit(&g_in_crash_handler, 1, memory_order_acq_rel)` (eliminating `faultrep`'s `g_fAlreadyReportingFault` race). On fault:
   - Read **only** `(ucontext->RIP, sig, info->si_errno)`. Explicitly **exclude** `si_addr` (`fault_addr`), all general-purpose registers (`RAX`–`R15`), stack locals, heap pointers, PID/UID/hostname, and `environ`.
   - Binary-search `g_th_maps[]` for `rip` -> compute ASLR-invariant `rel_pc = rip - map->load_bias` and retrieve `map->build_id[0..build_id_len-1]`.
   - Optional shallow return-PC-only unwind (`depth <= 8`): step `kira_unwind_find_fde()` + `kira_unwind_eval_cfa()` (`kira_elf_unwind.c`) to read **only** the saved return-address word at `CFA + ra_offset`, verify it falls inside a `PF_X` `g_th_maps[]` range (rejecting forged/data pointers), immediately normalize to `rel_pc_i = ra_i - map_i->load_bias`, and discard the raw pointer.
3. **Dual-Granularity 256-Bit Differential Fingerprinting:** Using stack-allocated `kira_sha256_ctx_t` (`108 B`, 0 B heap):
   - **Leaf Bucket (`leaf_hash[32]`):** `SHA256("KIRA-TH1-LEAF\0" || len(build_id_0) || build_id_0 || le64(rel_pc_0) || le32(sig) || le32(err))`
   - **Differential Stack Bucket (`stack_hash[32]`):** `SHA256("KIRA-TH1-STK\0" || le32(sig) || le32(err) || u8(depth) || foreach i: (len(build_id_i) || build_id_i || le64(rel_pc_i)))`
4. **Zero-Coredump Atomic Spool & Offline `kira-doctor` Regression Clustering:** Emit a fixed 160-byte ASCII line (`KTH1 <leaf_hex64> <stack_hex64> sig=<d> err=<d> depth=<u8>\n`) via `write(2)` to a pre-opened `O_APPEND` spool FD (`0600`). `kira-doctor` clusters records offline in O(1) BSS buckets:
   - Same `leaf_hash` + same `stack_hash` -> **exact duplicate** (deduplicate count).
   - Same `leaf_hash` + different `stack_hash` -> **shared sink, distinct caller paths** (fan-in cluster).
   - Same `rel_pc_0` + different `build_id_0` (new release) -> **cross-build regression candidate**.

### Mathematical Zero-PII Guarantee
Let $S$ denote all process runtime secrets (heap, stack-local variables, register operands, `/etc/shadow`, tokens, env vars, filenames, ASLR base). Because `kira_th_compute()` is a pure deterministic function $H = \mathrm{SHA256}(\mathrm{BuildID}, \mathrm{rel\_pc}, \mathrm{sig}, \mathrm{errno})$ whose input domain contains **zero bytes from $S$** and whose ASLR base is subtracted out before hashing:
$$I(H;\, S \mid \mathrm{ELF\_Binary}, \mathrm{FaultSite}) = 0 \text{ bits (strictly)}$$
Unlike $(\epsilon,\delta)$-differential privacy or minidump redaction heuristics (which leak residuals when scanners miss a secret format), non-interference holds structurally: no secret byte can enter the hash state or touch disk, neutralizing `CVE-2025-4598`-class coredump exfiltration by eliminating coredumps entirely.

### Concrete Pure-C11 Interface & Resource Budget

```c
#define KIRA_TH_MAX_MAPS   32U
#define KIRA_TH_MAX_DEPTH   8U
#define KIRA_TH_BUILDID_MAX 20U

typedef struct {
    uintptr_t vaddr_lo, vaddr_hi, load_bias;
    uint8_t   build_id[KIRA_TH_BUILDID_MAX];
    uint8_t   build_id_len;
    uint8_t   _pad[3];
    const uint8_t *eh_frame;
    size_t    eh_frame_len;
} kira_th_map_t; /* 64 B * 32 = 2,048 B BSS */

typedef struct {
    uint8_t  leaf_hash[32];
    uint8_t  stack_hash[32];
    int32_t  sig, err;
    uint8_t  depth;
} kira_triage_hash_t; /* 76 B stack-only */

int kira_th_cache_maps(void); /* install-time PT_LOAD + NT_GNU_BUILD_ID scan */
int kira_th_compute_async_safe(int sig, int err, uintptr_t rip,
                               const uint64_t *caller_pcs, uint8_t depth,
                               kira_triage_hash_t *out);
```

| Resource / Constraint | Budget | Actual Design |
|---|---|---|
| Implementation LOC | `<= 220 LOC` | `~185 LOC` (`kira_crash.c` + `kira_elf_unwind.c` hook) |
| Static BSS Footprint | `<= 4,096 B` | `2,240 B` (`g_th_maps[32]` 2,048 B + spool/state 192 B) |
| Heap Allocations | `0 B` | `0 B` (stack `kira_sha256_ctx_t` 108 B + altstack only) |
| Disk Coredump Written | `0 B` | `0 B` (160 B zero-PII `KTH1` line only) |
| Verification Suite | Unit + SecGate | Determinism across ASLR bases, zero-byte secret taint test, atomic re-entrancy test, `kira-doctor` 3-way cluster test |
