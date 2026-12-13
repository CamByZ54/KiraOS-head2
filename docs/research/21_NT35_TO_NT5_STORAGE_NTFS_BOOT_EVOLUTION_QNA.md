# Study #21: Storage, Filesystem & Boot Evolution — MS-DOS FAT to NT 3.5/5.x vs. KiraOS Immutable UEFI/GPT/Btrfs/OTA
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural study across four historical archives inspected strictly via Python `zipfile` directory metadata (never extracted; zero proprietary source code or struct layouts reproduced): `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip`, mapped to KiraOS `v0.1.0-alpha` (`kira_gpt`, `kira_gpt_backup`, `kira_efi_gpt_boot`, `kira_dmverity`, `kira_fstab`, `kira_overlay`, `kira_btrfs`, `kira_ota`, `kira_ota_verity_bundle`, `kira_pkg`).

## 1. Archive Directory Architecture Map (Clean-Room Metadata Audit)

- **`MS-DOS-main.zip` (1,645 entries — 16-bit Real-Mode FAT Era):**
  - `v1.25/source`, `v2.0/source`, `v4.0/src/BOOT` (4), `v4.0/src/BIOS` (40), `v4.0/src/DOS` (87), and `v4.0/src/CMD/{FDISK,FORMAT,SYS,FILESYS}`.
  - Architecture: 512-byte Volume Boot Record loads `IO.SYS` (`BIOS`) and `MSDOS.SYS` (`DOS`) over BIOS `INT 13h`; flat FAT12/FAT16 cluster chains with zero journaling, zero ACLs, and static BIOS drive-letter geometry.
- **`windows_nt_3_5_source_code-master.zip` (63,218 entries — Protected-Mode NT & NTFS v1.x):**
  - Boot: `PRIVATE/NTOS/BOOT/{BOOTCODE,STARTUP,DETECT,BLDR,LIB,SETUP}` (265 entries across x86, Alpha, MIPS, PPC; per-FS boot sectors for FAT, NTFS, and HPFS).
  - Filesystems & Storage: `PRIVATE/NTOS/NTFS` (53 files), `PRIVATE/NTOS/LFS` (24 files — dedicated Log File Service WAL), `FASTFAT` (53), `CDFS` (38), `PINBALL` (52 — OS/2 HPFS + `UTILS/UHPFS`), `FSREC`, and `DD/{CLASS,NTFT,DISKDUMP,DISKPERF}`.
  - Upgrades: `PRIVATE/WINDOWS/SETUP/WINNT32` (in-place mutable OS upgrade over live `%SystemRoot%`).
- **`win2k-master.zip` (27,454 entries) & `nt5src-master.zip` (302,535 entries — NT 5.x Enterprise Storage Era):**
  - Boot: `base/boot/{bootcode,startup,detect,bldr,efi,oschoice,startrom,bootvid,bd}` — adds IA-64 `efi` (59 entries) and PXE `startrom` (63) while carrying full legacy BIOS/MBR `NTLDR` baggage.
  - Volume & Partition Stack: Drops HPFS (`PINBALL`); introduces `drivers/storage/partmgr` (10), `drivers/filters/mountmgr` (13 — persistent GUID volume database), `drivers/storage/classpnp`, `drivers/storage/newft`, and `drivers/storage/volsnap/vss` (872 entries — Volume Shadow Copy).
  - NTFS v3.x & Crypto: `base/fs/ntfs` expands from 53 to 65 core files (adding `reparsup`, `usnsup`, `objidsup`, `quota`/`quotasup`, `pnp`, `viewsup`, `rwcmpsup`, `lockorder`), paired with `base/fs/lfs` and `base/fs/efs` (LSA-coupled per-file encryption).
  - Upgrades: `base/ntsetup/winnt32/dll` remains mutable in-place; `base/win32/fusion/sxs` (WinSxS) is bolted on in XP/NT 5.1 to mitigate DLL Hell.

## 2. Storage, Filesystem & Boot Evolution Matrix

| Dimension | MS-DOS (`v1.25`–`v4.0`) | Windows NT 3.5 (`NT-782`) | Win2K / NT 5.x (`XPSP1`) | KiraOS `v0.1.0-alpha` |
|---|---|---|---|---|
| **Firmware & Partitioning** | 16-bit BIOS `INT 13h`, 512B MBR/VBR, CHS limits, `FDISK` | BIOS + `NTDETECT`, RISC ARC paths (`multi()`/`scsi()`), MBR | BIOS `NTLDR` + early IA-64 `base/boot/efi`, MBR + `partmgr` | Pure UEFI + GPT (`kira_gpt`, `kira_gpt_backup`, `kira_efi_gpt_boot`), CRC32 primary/backup headers |
| **Bootloader Chain** | VBR -> `IO.SYS` (`BIOS`) -> `MSDOS.SYS` (`DOS`) -> `COMMAND.COM` | VBR (`bootcode/{fat,ntfs,hpfs}`) -> `NTLDR` (`startup`+`bldr`) -> `ntoskrnl` | `NTLDR` / `efi` + `startrom` PXE + `oschoice` -> `ntoskrnl` | UEFI `EFI_LOAD_OPTION` -> verified kernel/initramfs -> `dm-verity` rootfs |
| **Primary Filesystem** | FAT12/16 (flat cluster chain, no journal, no ACLs) | NTFS v1.x (53 files) + `LFS` WAL, `FASTFAT`, `CDFS`, `PINBALL` (HPFS) | NTFS v3.x (65 files: Reparse, USN, ObjID, Quota, PnP) + `efs`; HPFS dropped | Read-only `dm-verity` rootfs + `OverlayFS` (`/etc`/`/var`) + CoW `Btrfs` (`/home`) |
| **Volume Identity & Snapshots** | Static BIOS drive letters (`A:`, `C:`) | Static drive letters + `NTFT` software RAID | `mountmgr` GUID volume database + `volsnap/vss` shadow copies | GPT Partition UUIDs + `kira_fstab` policy validation + Btrfs native CoW subvolumes |
| **Integrity & Encryption** | None (`CHKDSK` offline repair only) | `LFS` metadata redo/undo WAL, DACL security descriptors | `LFS` WAL + `base/fs/efs` per-file encryption (coupled to LSA) | Block-level Merkle tree (`kira_dmverity`), Btrfs CRC32C superblocks, LUKS2/AEAD user data |
| **OS Upgrade & Packaging** | `SYS.COM` / floppy overwrite of live files | `WINNT32` in-place mutable upgrade over live `%SystemRoot%` | `winnt32` + Service Packs + `fusion/sxs` (WinSxS) DLL-Hell band-aid | Atomic A/B OTA (`kira_ota` `KOTA` + `KIRAOTA3` bundle) + Ed25519 CAS `.kira` packages |

## 3. Deep Adversarial Self-Q&A

### Q1: How did boot architecture evolve from MS-DOS `IO.SYS` to NT 3.5 `NTLDR`/ARC paths to UEFI/GPT, and what fragility did each transition eliminate?
- **MS-DOS (`BOOT` -> `BIOS`/`IO.SYS` -> `DOS`/`MSDOS.SYS`):**
  - A 512-byte Volume Boot Record had to locate early sectors of `IO.SYS` via 16-bit real-mode `INT 13h` CHS addressing.
  - Any disk-geometry mismatch, 1024-cylinder boundary violation, or defragmentation shifting boot sectors broke booting silently, with zero filesystem awareness or cryptographic verification in firmware.
- **NT 3.5 (`BOOTCODE` -> `STARTUP`/`DETECT` -> `BLDR`):**
  - NT 3.5 decoupled OS loading from DOS by shipping per-filesystem boot sectors (`fat`, `ntfs`, `hpfs`) that transitioned x86 into 32-bit protected mode (`startup`), probed legacy hardware via real-mode callbacks (`detect`), and loaded `ntoskrnl` via `NTLDR` (`bldr`).
  - To unify x86, Alpha, MIPS, and PPC, NT adopted ARC firmware paths (`multi(0)disk(0)rdisk(0)partition(1)`). However, ARC indices broke whenever SCSI/IDE enumeration order changed, and MBR remained capped at 4 primary partitions and 2 TiB (32-bit LBA).
- **Win2K / NT 5.x (`base/boot/efi`) vs. KiraOS UEFI/GPT:**
  - NT 5.x grafted IA-64 EFI support onto `base/boot`, yet x86 desktops remained locked to BIOS/MBR/ARC shims for another decade.
  - KiraOS commits exclusively to UEFI + GPT (`kira_efi_gpt_boot.h`, `kira_gpt.h`, `kira_gpt_backup.h`): firmware natively parses FAT32 ESP, validates 64-bit LBA GPT headers and partition-array CRC32s (with automatic backup-LBA healing), and locates root slots by immutable Partition GUIDs rather than mutable controller probe order.
  - **Failure-Mode Advantage:** If LBA 1 is torn during partitioning, `kira_gpt_backup` recovers cleanly from the backup header at `LastLBA`—something 512B MBR never supported.

### Q2: How did NTFS journaling and MFT architecture evolve from NT 3.5 to Win2K/NT 5.x, and how does that compare to Linux ext4, Btrfs, and OverlayFS?
- **NT 3.5 (`NTFS` v1.x + `LFS`):**
  - NT 3.5's foundational design modeled every file, directory, bitmap, and volume structure as typed attributes inside the Master File Table (MFT), isolating redo/undo metadata write-ahead logging in a separate kernel library (`LFS`).
  - Unlike `FASTFAT` or OS/2 HPFS (`PINBALL`), NTFS guaranteed metadata consistency after power loss without multi-hour `CHKDSK` passes, and already supported B-tree directories and inline LZNT1 compression.
- **Win2K / NT 5.x (`NTFS` v3.x + `MountMgr` + `EFS` + `VSS`):**
  - Directory diffs between NT 3.5 (53 files) and NT 5.x (65 files) show NTFS absorbing enterprise storage responsibilities directly into the filesystem driver:
    - `reparsup.c`: Reparse points powering directory junctions, volume mount points, and HSM/DFS redirection.
    - `usnsup.c` & `objidsup.c`: USN change journal for incremental backup/indexing without full tree walks, plus persistent Object IDs for distributed link tracking.
    - `quota.c`/`quotasup.c`, `pnp.c`, `viewsup.c`/`rwcmpsup.c`: Per-user quotas, PnP surprise removal, and sparse/compressed views.
  - Outside NTFS, `mountmgr` finally decoupled persistent volume GUIDs from brittle drive letters, `base/fs/efs` added per-file encryption (tightly coupled to LSA), and `drivers/storage/volsnap/vss` added block-level CoW shadow copies.
- **Linux & KiraOS Composition:**
  - Rather than concentrating journaling, encryption, snapshots, and redirection into one monolithic kernel driver, Linux/KiraOS separates concerns across composable layers:
    - **`ext4` vs. `dm-verity` (`kira_dmverity.h`):** While `ext4` journaling (`jbd2`) mirrors `LFS` metadata crash recovery, OS root integrity needs cryptographic tamper detection—provided by `dm-verity` SHA-256 Merkle trees over read-only rootfs blocks.
    - **`OverlayFS` (`kira_overlay.h`):** Clean separation of immutable lower `/usr` from bounded mutable upper `/etc` and `/var`.
    - **`Btrfs` (`kira_btrfs.h`):** Native copy-on-write subvolumes, atomic snapshots, and CRC32C metadata/data checksums for `/home`—delivering VSS-class snapshots without a separate shadow-copy coordinator stack.

### Q3: Why did mutable in-place OS upgrades (`winnt32` + Service Packs) cause DLL Hell and state drift, and how do KiraOS A/B OTA + Ed25519 CAS packages eliminate them?
- **The Mutable-Root Trap (`WINNT32` -> `WinSxS`):**
  - From NT 3.5 (`PRIVATE/WINDOWS/SETUP/WINNT32`) through NT 5.x (`base/ntsetup/winnt32/dll`), OS upgrades and Service Packs mutated `%SystemRoot%` and live Registry hives in place across hundreds of non-atomic file overwrites.
  - Mid-upgrade power loss yielded unbootable kernel/HAL/driver mismatches; third-party installers clobbered shared `system32` DLLs, causing classic DLL Hell.
  - By XP (`nt5src`), Microsoft had to bolt on `base/win32/fusion/sxs` (WinSxS)—a complex XML-manifest side-by-side store—to simulate version isolation on top of an inherently mutable filesystem, bloating disk usage and update times.
- **KiraOS Immutable A/B + CAS Defense:**
  1. **Atomic A/B Slot Switching (`kira_ota.h`, `kira_ota_verity_bundle.h`):** Updates stream a complete signed image + `dm-verity` hash tree (`KIRAOTA3` bundle) into the inactive partition slot (A or B) while the live OS runs untouched. `KOTA` slot metadata flips priority with `tries=3`; if the new image fails boot or init health checks, UEFI/init automatically falls back to the previous known-good slot.
  2. **Ed25519 Content-Addressed Packages (`kira_pkg.c`):** Packages are verified with deterministic Ed25519 signatures and addressed by SHA-256 content digest, eliminating shared-library clobbering, partial upgrades, and configuration drift by construction.
  3. **Zero Registry/Root Coupling:** Because OS binaries live in a verified read-only image and user/app configs live in declarative TOML/OverlayFS upperdirs, factory reset is a single upperdir wipe without reinstalling the OS.

### Q4: What concrete clean-room engineering lessons apply directly to KiraOS's `kira_gpt`, `kira_fstab`, `kira_overlay`, `kira_btrfs`, and `kira_ota` modules?
- **`kira_gpt` & `kira_gpt_backup`:**
  - Follow NT 5.x `partmgr`/`mountmgr`'s GUID-identity lesson strictly—never key mounts off bus indices.
  - Always verify both primary (LBA 1) and backup (last LBA) GPT header + entry-array CRC32s, reject overlapping LBA ranges (`KIRA_GPT_ERR_OVERLAP`), and only auto-repair a corrupt header after proving its mirror's CRC32 and bounds are intact.
- **`kira_fstab`:**
  - Enforce declarative security policies at parse time (`KIRA_FSTAB_ERR_POLICY`): require `ro` on `dm-verity` root partitions, `nosuid,nodev` on `/home` and `/var`, and reject duplicate mount targets (`KIRA_FSTAB_ERR_DUPLICATE`) or volatile `/dev/sdX` paths in favor of `PARTUUID=`/`UUID=`.
- **`kira_overlay`:**
  - Keep `/usr` read-only in the lowerdir and bound mutable `/etc` diffs in the upperdir.
  - Strictly enforce path-traversal rejection (`KIRA_OVERLAY_ERR_TRAVERSAL`), explicit `.wh.` whiteout resolution, and atomic temp-file + `fsync` + `rename` writes so config mutations never tear on crash.
- **`kira_btrfs`:**
  - Validate superblock magic (`_BHRfS_M`), CRC32C checksums, and mirror offsets (`0x10000`, `0x4000000`, `0x4000000000`) prior to mount.
  - Isolate `/home` and container state in dedicated CoW subvolumes so user data snapshots stay orthogonal to OS A/B slot flips.
- **`kira_ota` & `kira_dmverity`:**
  - Require `KIRA_OTAB_FLAG_DMVERITY_REQUIRED` and `KIRA_OTAB_FLAG_AB_ATOMIC` on production bundles, bind the `dm-verity` root hash inside the signed `KIRAOTA3` header, decrement `tries` before pivot-root, and commit `successful` only after `kira-init` verifies core daemons and compositor readiness.

### Q5: What historical Windows storage and boot over-engineering must KiraOS deliberately avoid?
1. **Multi-Firmware & Legacy Filesystem Bloat:**
   - Carrying 16-bit BIOS/MBR/ARC shims alongside UEFI/GPT, or shipping obsolete filesystems (NT 3.5 `PINBALL`/HPFS or DOS `DBLSPACE` CVF hooks in `FASTFAT`), bloats early-boot TCB and QA matrices. KiraOS stays strictly UEFI/GPT with minimal ESP FAT32 + `dm-verity` + `OverlayFS` + `Btrfs`.
2. **Auth-Coupled In-Kernel Per-File Encryption (`EFS` + `LSA`):**
   - NT 5.x's EFS coupled kernel FS I/O to user-mode LSA certificate recovery, producing catastrophic data loss on password resets. KiraOS keeps encryption clean at the block/subvolume boundary (LUKS2/fscrypt + `kira_vault`/TPM2) rather than custom in-kernel file crypto filters.
3. **Unbounded Kernel Reparse & Minifilter Stacks:**
   - NTFS v3 reparse tags and stacked kernel FS filters introduced notorious lock-ordering deadlocks (`lockorder.h`) and ring-0 crash surface. KiraOS delegates extensible virtual views to unprivileged user-space FUSE/portals.
4. **Mutable-Root Side-by-Side Workarounds (`WinSxS`):**
   - Never bolt XML redirection and hardlink caches onto a mutable `/usr`. Immutable A/B OTA + Ed25519 CAS packages eliminate DLL Hell at its architectural root.

## 4. Architectural Verdict & KiraOS Mapping

| Historical Mechanism | Verdict | KiraOS `v0.1.0-alpha` Equivalent |
|---|---|---|
| `mountmgr` GUID volume database | **Adopt** | GPT `PARTUUID` + `kira_fstab` policy enforcement |
| `LFS` decoupled metadata WAL | **Evolve** | `kira_dmverity` Merkle rootfs + Btrfs CoW CRC32C |
| `volsnap/vss` live snapshots | **Simplify** | Native Btrfs CoW subvolumes + A/B `kira_ota` slots |
| BIOS/MBR/ARC + `NTLDR` + HPFS | **Reject** | Pure UEFI + GPT (`kira_efi_gpt_boot`, `kira_gpt_backup`) |
| `winnt32` mutable upgrade + `WinSxS` + `EFS` | **Reject** | Atomic `KIRAOTA3` A/B OTA + Ed25519 CAS `.kira` + LUKS2/AEAD |

## 5. Power-Loss & Recovery Invariants for KiraOS `v0.1.0-alpha`

- **GPT Header Tear (`kira_gpt_backup`):** If power drops while updating LBA 1, boot firmware or early init detects CRC32 mismatch on primary header, validates the backup header + partition array at `LastLBA`, and restores LBA 1 atomically before any mount proceeds.
- **Rootfs Block Corruption (`kira_dmverity`):** Any silent bit-flip or offline rootfs tampering fails SHA-256 Merkle verification at page-read time (`EIO`/reboot trigger), preventing compromised binaries from executing and triggering A/B fallback on next boot.
- **Interrupted OTA Flash (`kira_ota` + `kira_ota_verity_bundle`):** Because OTA payloads stream exclusively to the inactive slot and `KOTA` priority flips only after full SHA-256/Ed25519 verification, an unplugged cable mid-download leaves the active slot 100% untouched.
- **Boot-Loop Protection (`KOTA` `tries` Counter):** Each unconfirmed boot into the new slot decrements `tries` (`default=3` -> `0`); failing `kira-init` health checks automatically reverts to the previous slot without user intervention.
- **Mutable Config & User Data Isolation (`kira_overlay` + `kira_btrfs`):** `/etc` mutations use atomic temp-file + `fsync` + `rename` inside the OverlayFS upperdir, while `/home` resides on CRC32C-checksummed Btrfs CoW subvolumes so OS rollbacks never discard user files.
