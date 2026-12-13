# Subsystem 06: Filesystems, Unified Cache Manager & FAT/FSRTL vs Linux VFS, `ext4`/`btrfs`/`overlayfs` & Content-Addressed `kira-pkg`
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural synthesis across three storage eras—MS-DOS 4.0 FAT cluster chains & sector buffers, Windows NT 5.0/5.1 Unified Cache Manager (`Cc`) & Filesystem Runtime Library (`FsRtl`), and Linux VFS (`ext4`, `btrfs`, `overlayfs`, `dm-verity`)—cross-compared against KiraOS `v0.1.0-alpha` (`kira_pkg.c`, `kira_ext4_sb.c`, `kira_btrfs.c`, `kira_overlay.c`, `kira_dmverity.c`, `kira_fs_inotify.c`, and Wave 10 `PWA-W10-1`).
- **Clean-Room Compliance:** Zero proprietary source code, zero verbatim comments, and zero private struct layouts are reproduced. Only high-level OS invariants, trade-offs, failure modes, and Linux-native engineering actions are documented.

## 1. High-Level Architectural Synthesis

### 1.1 MS-DOS 4.0: Block-Oriented Sector Buffers & Linked FAT Cluster Chains
MS-DOS represents the minimalist single-address-space storage baseline where disks are addressed as flat 512-byte sectors backed by a fixed pool of kernel sector buffers rather than virtual memory pages:
- **Sector Buffer Pool (`BUF`):**
  - Buffers are indexed via a sector-number hash table and linked in an LRU chain.
  - DOS 4.0 added optional EMS page-frame spill and a small secondary look-ahead buffer to relieve conventional 640 KB memory pressure.
- **FAT Linked Cluster Chains (`FAT`):**
  - Allocation uses a 12-bit or 16-bit File Allocation Table mapping each cluster to its successor (or EOF).
  - Random seeks incur $O(N)$ pointer-chasing across the FAT chain.
  - DOS 4.0's `FastSeek` cluster cache mitigated seek latency, but became a classic source of lost-cluster corruption whenever close/delete paths failed to invalidate cached cluster pointers.
- **SFT Sharing & Unjournaled Durability (`OPEN` / `CLOSE`):**
  - Open files are tracked in the System File Table (SFT) with mandatory sharing modes (`compat`, `deny_none`, `deny_read`, `deny_write`, `deny_both`).
  - `DOS_COMMIT` flushes dirty sector buffers and updates directory metadata without releasing SFT sharing locks or decrementing refcounts, whereas `DOS_CLOSE` flushes, drops sharing state, and decrements the refcount.
  - Because FAT tables, directory entries, and file payloads share an unjournaled buffer pool with no write-ordering barrier, power loss mid-write leaves orphaned or cross-linked clusters requiring offline `CHKDSK`.

### 1.2 Windows NT 5.0/5.1: File-Stream Unified Cache Manager (`Cc`) & FSRTL
Windows NT departed from traditional Unix block buffer caches by caching **logical file streams** directly in kernel virtual address space, tightly coupled to the Memory Manager (`Mm`):
- **Unified Virtual Cache (VACBs):**
  - Instead of caching raw disk blocks separately from memory-mapped pages, `Cc` maps 256 KB sliding kernel views (**Virtual Address Control Blocks**) over a file's `Mm` section object, scaling to large files via multi-level hierarchical VACB arrays.
  - Cached `ReadFile`/`WriteFile` I/O and user-mode `MapViewOfFile` resolve to the **exact same physical page frames**, eliminating double buffering and guaranteeing byte-for-byte coherency.
- **Three Cache Interfaces:**
  1. *Copy interface:* Exception-guarded copies between user buffers and mapped VACB views.
  2. *Pinning interface:* Lets filesystem drivers map and pin on-disk metadata in place while tracking dirty regions for writeback.
  3. *MDL interface:* Zero-copy DMA scatter-gather lists for network and storage servers.
- **Lazy Writer, Throttling & WAL Coordination:**
  - Periodic Lazy Writer scans flush bounded dirty-page batches via worker threads, while write throttling defers writers when dirty pages approach memory limits.
  - `Cc` coordinates with transactional filesystems (NTFS) via Log Sequence Numbers (LSNs) so Write-Ahead Logging (WAL) invariants hold: log records are always flushed to disk before dirty metadata pages are written back.
- **NT 5.0 -> NT 5.1 (XP) Evolution:**
  - Added an application/boot **Prefetcher** that records launch-time page faults and replays sorted, batched metadata and section reads to collapse cold-start HDD seeks.
  - Added **FsFilter callbacks** to formalize deadlock-free lock ordering across filesystem filter stacks during section creation, `Cc` flushes, and Modified Page Writer activity.
- **FSRTL Shared Runtime:** Factors common filesystem machinery out of individual drivers:
  - **Fast I/O:** Bypasses IRP allocation when cached pages are resident and no conflicting locks or oplocks exist.
  - **Large MCB:** Compact `(VBN, LBN, count)` extent run lists replacing linear FAT cluster chains.
  - **Locks, Oplocks & Semantics:** Mandatory shared/exclusive byte-range lock trees, Level I/II/Batch opportunistic locks for client caching coherence, recursive directory change notification, **name tunneling** (preserving creation timestamps and 8.3 short names across safe-save delete/rename cycles), and case-insensitive Unicode/wildcard matching.

### 1.3 Linux VFS, `ext4`/`btrfs`/`overlayfs`, `dm-verity` & KiraOS `v0.1.0-alpha`
Modern Linux converged on the same core unification as NT: the **VFS Page Cache** (`struct address_space`, XArray/folios) backs both buffered `read`/`write` and `mmap`, with kernel writeback flusher threads and `dirty_background_ratio`/`dirty_ratio` backpressure. On top of VFS, KiraOS `v0.1.0-alpha` builds an **immutable, cryptographically verified storage stack** in pure C11 userland without kernel forks:
- **Superblock Integrity & A/B Rollback:**
  - `src/kira_ext4_sb.c` validates `ext4` superblocks using Castagnoli **CRC32C** checksums and block-size geometry checks.
  - `src/kira_btrfs.c` validates `btrfs` Copy-on-Write superblocks (CRC32C + power-of-two geometry) and implements the A/B rootfs `plan_upgrade` / `mark_boot_ok` / `auto_rollback` state machine.
- **Verified Immutability & Layering:**
  - `src/kira_dmverity.c` implements pure-C11 FIPS 180-4 SHA-256 Merkle tree block verification with constant-time digest comparison for read-only rootfs images.
  - `src/kira_overlay.c` models OverlayFS resolution with whiteout markers, opaque directories, `lstat` symlink awareness, and copy-up isolation between immutable lower layers and writable upper state.
- **Content-Addressed `kira-pkg` & Hardened Writes:**
  - `src/kira_pkg.c` manages Ed25519-signed, SHA-256-verified `.kira` v2 bundles with `flock(LOCK_EX)` store serialization (`.kira-store.lock`), `O_NOFOLLOW | O_CLOEXEC` (27 call sites) + `openat`/`unlinkat`/`lstat` traversal hardening, `atomic_symlink_swap` (`symlink` + `rename`) across `active`/`prev` slots, and `audit-store` / `audit_store_deep` verification.
  - `src/kira_fs_inotify.c` provides coalesced `inotify` watching with `IN_Q_OVERFLOW` detection.
  - Wave 10 (`PWA-W10-1`) hardened `scripts/kira-pwa-launch.sh` to reject symlinked output/target paths, enforce `--` option terminators, and write `.desktop`/`.kira-pwa.json` via `mktemp` + `chmod 0600` + atomic `mv -f --`.

### 1.4 Cross-Era Architectural Matrix
| Dimension | MS-DOS 4.0 (FAT) | Windows NT 5.0/5.1 (`Cc`+`FsRtl`) | Linux VFS + KiraOS `v0.1.0-alpha` |
| :--- | :--- | :--- | :--- |
| **Cache Architecture** | 512B sector hash/LRU pool | 256 KB file-stream VACBs unified with `Mm` | VFS Page Cache (folios) unified with `mmap` |
| **Block Mapping** | 12/16-bit linked FAT chain | Large MCB extent runs (VBN -> LBN) | `ext4` extent trees / `btrfs` CoW B-trees |
| **Crash Consistency** | None (offline `CHKDSK`) | WAL LSN coordination (`Cc` + NTFS log) | `ext4` journal / `btrfs` CoW + `fsync`+`rename` |
| **Integrity / Trust** | None | ACLs + optional EFS/volume encryption | `dm-verity` Merkle + Ed25519/SHA-256 `kira-pkg` |
| **Locking Model** | Mandatory SFT share modes | Mandatory byte-range locks + Oplocks | Advisory `flock`/`fcntl` + `F_SETLEASE` |
| **Change Watch** | None | Recursive `FsRtlNotifyFullChangeDirectory` | Non-recursive `inotify` (`kira_fs_inotify.c`) / `fanotify` |

## 2. Deep Self-Q&A: Architectural Trade-Offs & Edge Cases

### Q1: How do NT's Unified Cache Manager (`Cc`+`Mm`) and Linux's VFS Page Cache prevent double-buffering, and where can double-buffering still sneak back into KiraOS?
**Answer:** Both NT and Linux eliminate the classic Unix split (separate block buffer cache + VM page cache) by indexing cached physical frames by `(file/inode, logical offset)` rather than `(device, sector)`. In NT, `Cc` maps 256 KB VACB views onto the same `Mm` section backing `MapViewOfFile`; in Linux, `read`/`write` and `mmap` both hit the inode's `address_space` folios.

However, **double-buffering still creeps back** in three real-world scenarios:
- **Loopback-mounted images:** Mounting an `ext4`/squashfs image file over a buffered host filesystem caches pages once in the host file's page cache and again in the loop block device's page cache unless loop direct-I/O is enabled.
- **User-space mirror caches:** Browser/PWA caches, SQLite page caches, or `kira-pkg` slurping entire bundles into heap buffers before hashing duplicate kernel page-cache RAM.
- **Mixed cached vs. `O_DIRECT` I/O:** Mixing `FILE_FLAG_NO_BUFFERING` / `O_DIRECT` with buffered readers on the same file forces expensive cache flushes and invalidations to preserve coherency.
- **KiraOS mitigation:** Use direct-I/O loop mounts for immutable images and stream bundle hashing over fixed chunks to avoid silent 2x RAM inflation.

### Q2: How do WAL filesystems (`Cc` LSN / `ext4` journal / `btrfs` CoW) differ from userland `fsync` + atomic `rename`, and what crash-consistency gap exists in `kira_pkg.c` and `PWA-W10-1`?
**Answer:** Filesystem journaling (`ext4` `data=ordered`) and Copy-on-Write (`btrfs`) protect *filesystem structural invariants* (no torn B-trees or orphaned inodes), and NT `Cc` enforces WAL ordering by flushing log records up to a dirty page's LSN before writing metadata. Neither guarantees **application-level atomic file replacement** on sudden power loss unless userland executes the four-step POSIX durability barrier:
1. Write payload to a sibling temp file in the **same directory** (same mount).
2. Call `fsync(tmp_fd)` so data extents reach stable media before visibility.
3. Call `rename(tmp, final)` to atomically swap the directory entry.
4. Call `fsync(dir_fd)` so the updated directory entry itself is durable.

**Honest audit of KiraOS `v0.1.0-alpha`:**
- `src/kira_pkg.c` currently contains **zero `fsync()`/`fdatasync()` calls**.
- `write_file_atomic_or_unlink()` writes directly to the target path via `fopen("wb")` (vulnerable to torn/truncated files on crash), and `atomic_symlink_swap()` executes `symlink()` + `rename()` without calling `fsync()` on either newly unpacked slot files or the `active/`/`prev/` parent directory.
- `PWA-W10-1` (`scripts/kira-pwa-launch.sh`) correctly uses `mktemp` + `chmod 0600` + `mv -f --` to prevent partial reads by concurrent observers, but shell `mv` performs no `fsync()` on the temp file or parent directory—leaving a narrow power-loss window where an empty or stale `.desktop`/manifest survives after sudden power cut.

### Q3: Why did NT build Fast I/O, Large MCB extent maps, and the XP Prefetcher, and how do Linux `ext4` extents, `readahead`, and `io_uring` compare for KiraOS boot and AAA gaming?
**Answer:** MS-DOS FAT chains forced $O(N)$ pointer-chasing on fragmented files. NT solved this across three cooperating layers:
- **Large MCBs** compact contiguous clusters into `(VBN, LBN, sector_count)` runs for $O(\log R)$ lookup.
- **Fast I/O** bypasses IRP allocation and driver-stack dispatch whenever target pages are resident in `Cc` and no oplocks or byte-range locks conflict.
- **XP Prefetcher** traced cold-start page faults during boot and app launch, then replayed sorted, batched metadata and section reads to collapse random HDD seek latency.

On Linux, `ext4` extent trees and `btrfs` extent maps match Large MCB compactness, while VFS page-cache hits already avoid block-layer BIO allocation (mirroring Fast I/O).
- On modern NVMe SSDs in KiraOS, the bottleneck shifts from seek ordering to syscall overhead and shader/asset decompression.
- `posix_fadvise(POSIX_FADV_WILLNEED)` / `readahead(2)` on cold `.kira` bundles and `io_uring` batched async reads deliver XP-Prefetcher-class cold-start gains without a kernel fault tracer.

### Q4: How do symlink and TOCTOU races differ across NT's Object/Reparse model, `kira_pkg.c`'s C hardening, and `PWA-W10-1`'s shell `mktemp` + `mv` pattern?
**Answer:** Path-based operations suffer from Time-of-Check-to-Time-of-Use (TOCTOU) whenever an attacker swaps a path component for a symlink (or NT reparse point/junction) between validation and open. NT mitigates this inside the kernel by resolving paths into refcounted handles and providing `OBJ_OPENLINK` / `FILE_OPEN_REPARSE_POINT`, though Win32 apps still suffer junction attacks in shared directories.

Comparing KiraOS's two layers highlights an important security boundary:
- **C userland (`src/kira_pkg.c`):** Serializes store mutations via `flock(LOCK_EX)` on `.kira-store.lock`, opens files with `O_NOFOLLOW | O_CLOEXEC` (27 call sites), verifies `S_ISREG` via `fstat(fd)` *after* open, and anchors operations with `openat`/`unlinkat` on directory descriptors rather than re-walking string paths.
- **Shell hardening (`PWA-W10-1` in `scripts/kira-pwa-launch.sh`):** Rejects `[[ -L "$out_dir" ]]` / `[[ -L "$desktop_path" ]]` / `[[ -L "$manifest_path" ]]`, adds `--` option terminators, and writes via `mktemp` + `chmod 0600` + `mv -f --`.
- **Residual gap:** While solid for user-owned `~/.local/share` paths, POSIX shell cannot pin a `dirfd` across `mktemp` and `mv`, leaving a narrow TOCTOU window if `$out_dir` is ever writable by an untrusted process.

### Q5: How do Windows case-insensitivity and FSRTL name tunneling collide with case-sensitive Linux filesystems in Wine/Proton gaming prefixes?
**Answer:** Windows filesystems (FAT and NTFS) are **case-preserving, case-insensitive** (enforced via `FsRtl` upcase matching), and NT's **tunnel cache** preserves creation timestamps and 8.3 short names when an app performs safe-save `delete` + `create` or `rename` sequences within ~15 seconds. Standard Linux `ext4`/`btrfs` directories are strictly **case-sensitive** byte strings.

When Windows games or installers run inside Wine/Proton prefixes on KiraOS:
- Requesting `Textures\Hero.DDS` when disk holds `textures/hero.dds` forces Wine (`ntdll`/wineserver) into expensive linear `readdir()` scans—causing frame-time stutter in prefixes with thousands of assets.
- Writes with differing case can create duplicate `Save.dat` and `save.dat` siblings, corrupting game save state.
- **Linux-native fix:** Linux >= 5.2 supports **`ext4` per-directory casefolding** (`mkfs.ext4 -O casefold` + `chattr +F <empty_prefix_dir>`), delivering $O(1)$ case-insensitive dentry hashing *exclusively* inside Wine/Proton prefix subtrees while keeping the rest of KiraOS strictly case-sensitive and POSIX-safe.

### Q6: What are the trade-offs between mandatory DOS/NT locking + oplocks (`filelock.c`, `oplock.c`) versus Linux advisory `flock`/`fcntl` and `F_SETLEASE`?
**Answer:** MS-DOS SFT sharing modes and NT `FsRtl` byte-range locks are **mandatory**: the kernel enforces conflicts on every read/write/open path (and Fast I/O checks lock trees before bypassing IRPs). NT **oplocks** (Level I exclusive, Level II shared, Batch) let SMB clients and filters cache aggressively until a conflicting open triggers an asynchronous oplock break.

Linux's `flock(2)` (used by `kira_pkg.c`'s `.kira-store.lock`) and POSIX `fcntl(F_SETLK)` are **advisory**: cooperating processes honor them, while non-cooperating processes can still mutate files.
- Linux `fcntl(F_SETLEASE)` provides oplock-like break signals (`SIGIO`), whereas mandatory locking (`-o mand`) was removed from modern Linux kernels due to race and DoS hazards.
- For KiraOS, advisory `flock(LOCK_EX)` is the right primitive for `kira-pkg` store serialization *provided* every writer (CLI, daemon, GC, updater) acquires the same lock file and unprivileged processes are blocked from writing `/var/lib/kira/store` via permissions + Landlock/seccomp.

### Q7: Why does NT `FsRtlNotifyFullChangeDirectory` support recursive subtree watches natively, while Linux `inotify` (`kira_fs_inotify.c`) requires per-directory watches?
**Answer:** Because NT maintains canonical parent-child path state in filesystem control blocks (FCBs) within a single namespace, `FsRtlNotifyFullChangeDirectory` attaches one pending IRP to a root directory and matches any descendant mutation without per-subdirectory watch objects.

Linux VFS decouples **inodes** from **dentries** (allowing hard links across directories), so `inotify` binds watches to inodes and cannot cheaply walk upward to arbitrary watched ancestors:
- Recursive watching requires calling `inotify_add_watch()` on every subdirectory, risking `max_user_watches` exhaustion and race conditions on newly created directories.
- `src/kira_fs_inotify.c` properly mitigates event storms via **event coalescing** and explicit `IN_Q_OVERFLOW` detection.
- For whole-tree workspace indexing (KiraAI) or security tamper monitoring, Linux **`fanotify`** (`FAN_MARK_MOUNT` / `FAN_MARK_FILESYSTEM` with `FAN_REPORT_DFID_NAME`) provides the true Linux equivalent of recursive NT subtree watches.

### Q8: How does KiraOS's content-addressed immutable store (`kira_pkg.c` + `kira_dmverity.c` + `kira_overlay.c`) structurally eliminate whole classes of FAT/NTFS/mutable-Linux failure modes?
**Answer:** Traditional mutable filesystems (FAT, NTFS, and mutable `apt`/`dpkg` on `ext4`) overwrite live binaries in place, producing four chronic failure modes: half-upgraded dependency states, silent bit-rot or tampering, configuration drift, and irreversible broken updates. KiraOS `v0.1.0-alpha` shifts mutability *upward* to atomic pointer swaps over immutable, self-authenticating objects:
- **Rootfs layer:** `kira_dmverity.c` verifies every read-only block against a signed SHA-256 Merkle root; `kira_btrfs.c` orchestrates A/B rootfs slots with automatic rollback if `mark_boot_ok` never fires; `kira_overlay.c` isolates writable deltas in an upperdir with whiteout/opaque markers.
- **Package layer:** `kira_pkg.c` verifies Ed25519 signatures + SHA-256 payload digests before activating an immutable slot and atomically flipping `active/<app>` -> `slots/<app>/<hash>`, keeping `prev/<app>` for instant $O(1)$ rollback.
- **Offline auditing:** `audit-store` and `audit_store_deep` detect permission drift, stray symlinks, or tampered slot digests offline.
- **Remaining trade-offs:** Retained A/B slots introduce storage amplification (requiring deterministic GC under `flock`), and `fsync` durability barriers (Q2) are required so atomic symlink swaps are crash-proof, not merely race-proof.

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

### Team 1 (Core Kernel, Storage Integrity & Security)
1. **Close the `fsync` Durability Gap in `src/kira_pkg.c`:**
   - Replace `write_file_atomic_or_unlink()`'s direct `fopen("wb")` with sibling `openat(..., O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)` -> write -> `fsync(fd)` -> `renameat()`.
   - Add `fsync(dir_fd)` after `rename()` in `atomic_symlink_swap()` and `rollback_package()` so A/B slot flips survive sudden power loss.
2. **Extend `audit-store` & Initramfs Verification:**
   - Enhance `audit_store_deep` to flag orphaned `.tmp_*` artifacts from interrupted installs and enforce read-only (`0555`/`0444`) slot permissions.
   - Wire `kira_dmverity.c` Merkle root verification directly into the `kira_btrfs.c` A/B boot-ok initramfs handshake.
3. **Eliminate Loopback Double-Buffering:**
   - Mount immutable rootfs or bundle images with `losetup --direct-io=on` (or native squashfs/erofs on block partitions) so pages are not cached twice in the VFS page cache.

### Team 2 (Shell, Compositor & File Watchers)
4. **Harden `kira_fs_inotify.c` Overflow Recovery & Add `fanotify` Option:**
   - Treat `IN_Q_OVERFLOW` as a mandatory full-resync trigger in shell/launcher watchers.
   - Adopt `fanotify` (`FAN_REPORT_DFID_NAME`) for whole-tree workspace indexing instead of exhausting `max_user_watches`.
5. **Eliminate Residual Shell TOCTOU in `PWA-W10-1` (`scripts/kira-pwa-launch.sh`):**
   - Retain Wave 10's `mktemp` + `0600` + `mv -f --` hardening immediately, and migrate manifest/desktop installation into a small C helper using `openat` + `O_NOFOLLOW` + `fsync(tmp_fd)` + `renameat` + `fsync(dir_fd)` for full parity with `kira_pkg.c`.

### Team 3 (Universal Runtime, Wine/Proton & AAA Gaming)
6. **Enable Per-Directory `ext4` Casefolding for Wine/Proton Prefixes:**
   - Update `scripts/kira-wine-prefix.sh` to detect `ext4` `casefold` support (leveraging `kira_ext4_sb.c` feature-flag inspection) and apply `chattr +F` on newly created empty prefix directories, eliminating `readdir()` case-scan frame-time spikes without weakening POSIX case sensitivity system-wide.
7. **Cold-Start Asset Prefetching Without Kernel Hacks:**
   - Use `posix_fadvise(POSIX_FADV_WILLNEED)` / `readahead(2)` on shader caches and `.kira` runtime payloads at launch (plus `io_uring` in native asset loaders) to replicate XP Prefetcher cold-start gains cleanly in Linux userland.

### Team 4 (KiraAI, Adversarial QA & Release)
8. **Add Crash-Consistency & Symlink-Race Regression Tests to Security Gate:**
   - Add a fault-injection QA test confirming interrupted `kira-pkg` installs leave `active/` untouched with zero torn manifests.
   - Add a negative test verifying `kira_overlay.c` and `kira-pwa-launch.sh` reject symlinked upperdir/output targets without following them.

### Action-to-File Verification Matrix
| Action | Owner | Primary KiraOS Target | Verification Signal |
| :--- | :--- | :--- | :--- |
| Add `fsync(tmp_fd)` + `fsync(dir_fd)` | Team 1 | `src/kira_pkg.c` | Zero torn slots/manifests under crash simulation |
| Orphan `.tmp_*` & RO slot permission audit | Team 1 | `src/kira_pkg.c` (`audit_store_deep`) | Non-zero exit + JSON issue report on drift |
| Direct-I/O loop mount enforcement | Team 1 | Rootfs / bundle mount scripts | No 2x page-cache inflation under `free -m` |
| `IN_Q_OVERFLOW` resync + `fanotify` eval | Team 2 | `src/kira_fs_inotify.c` | Full rescan triggered cleanly on queue overflow |
| C helper for `openat` + `fsync` PWA writes | Team 2 | `scripts/kira-pwa-launch.sh` | Zero shell TOCTOU window on manifest install |
| `ext4` per-directory `casefold` (`chattr +F`) | Team 3 | `scripts/kira-wine-prefix.sh`, `src/kira_ext4_sb.c` | $O(1)$ case-insensitive lookups in Wine prefixes |
| Cold-start `posix_fadvise` / `readahead` | Team 3 | Runtime launcher / `.kira` loader | Lower cold-launch latency on NVMe & SATA |
| Symlink-race & crash-atomicity gate tests | Team 4 | `scripts/kira-security-gate.sh`, `src/kira_overlay.c` | Security Gate PASS on negative symlink/crash cases |
