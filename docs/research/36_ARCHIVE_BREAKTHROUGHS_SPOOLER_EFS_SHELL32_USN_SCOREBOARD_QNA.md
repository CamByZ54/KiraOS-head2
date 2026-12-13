# Study 36: 3-Layer Archive Audit — NT5 `spoolss`, `EFS`, `shell32`, `NTFS USN` & Full Wave 12 Peer-Reward Scoreboard (`N9`–`N16`) (`v0.1.0-alpha`)

**Wave:** Research Wave 12 (2.4 GB Local Archive Clean-Room ZIP-Only + 2025–2026 Frontier + 2-Critic Peer-Reward Scored `0–100`)  
**Date:** 2026-12-08 | **Clean-Room Policy:** All archive observations read in-memory via Python `zipfile`; zero proprietary code copied.

---

## 1. Archive Lessons & Critic-Caught Traps (`N13`, `N15`, `N14`, `N10`)

- **NT5 `spoolss`/`localspl` (`driver.c`, `splrpc.c`) -> `N13` `KiraPrintDoor` (**65.5** = 79/52, `DEFER`)**: `LocalAddPrinterDriverEx` called `RevertToPrinterSelf()` (14 sites) and `LoadLibraryExW()` into `SYSTEM` space — PrintNightmare root cause. Modern [CUPS 3.0](https://openprinting.github.io/cups/cups3.html) & [PWG IPP Everywhere](https://www.pwg.org/ipp/everywhere.html) drop vendor drivers. **Critic Trim:** Never write a custom C11 PDF rasterizer; defer to stateless `ipps://` PDF pass-through later.
- **NT5 `EFS` (`base/fs/efs/create.c`, `efssrv.cxx`) -> `N15` `KiraFscryptCapsule` (**56.0** = 74/38, `CUT_TRAP`)**: EFS leaked plaintext via swap/temp/filenames and orphaned files on key loss. While Linux 7.3 unified [`fscrypt` on `blk-crypto`](https://lwn.net/Articles/1079381/), `FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED` is unavailable on commodity x86_64 laptops, `fscrypt` v2 fails on Btrfs/XFS/overlayfs/live-ISO, and TPM PCR sealing risks lockout on BIOS updates. Rely on full-disk encryption + `kira-run` mount-ns isolation.
- **NT5 `shell32` (`deskfldr.cpp`, `dvthumbnail.cpp`) -> `N14` `KiraSpaceFS` (**47.5** = 34/61, `CUT_TRAP`)**: In-process COM thumbnailers crashed Explorer; [GNOME Glycin](https://github.com/GNOME/glycin) and [Apple QuickLook](https://developer.apple.com/documentation/quicklookui/qlpreviewprovider) isolate decoders out-of-process. **Critic Trim:** Kill `kira-thumbd` (violates 6-binary rule) and `PIDL`/VFS bloat; salvage only ephemeral `kira-run --worker` thumbnailing via `SCM_RIGHTS` + sealed `memfd`.
- **NTFS USN Journal (`base/fs/ntfs/usnsup.c`, `objidsup.c`) -> `N10` `KiraUSN` (**36.0** = 41/31, `CUT_TRAP`)**: NTFS USN gave O(1) indexing via 64-bit offsets + 128-bit Object IDs, but `FAN_MARK_FILESYSTEM` ([`fanotify_mark(2)`](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html)) drops events on `FAN_Q_OVERFLOW` (breaking hash chains), `kira-usnd` violates the 6-binary cap, and continuous fsynced hash-chaining burns laptop battery/NVMe TBW. Use debounced `inotify` + plain delta inside `kira-ai`.

---

## 2. Full Wave 12 2-Critic Peer-Reward Scoreboard (`N9`–`N16`, `0–100`)

| Rank | ID | KiraOS-First Invention | Critic 1 (Sec/Nov) | Critic 2 (C11/Perf) | Combined | Final Verdict & Exact Trim |
| :---: | :---: | :--- | :---: | :---: | :---: | :--- |
| **1** | **N16** | **`KiraMemBudget`** (`kira-init`/`kira_zram`/`kira_cgroupv2`) | 82 | 94 | **88.0** | **`BUILD_NOW`** — Binary `kira.budget`, `memory_recursiveprot` floors, MGLRU `min_ttl_ms=1000`, Zstd `zram0`, runtime-probed PSI writeback |
| **2** | **N11** | **`KiraNetCapsule`** (`kira-run`) | 89 | 86 | **87.5** | **`BUILD_NOW`** — Pre-`execve` cgroupv2 + Landlock TCP + single egress policy (`offline`/`lan-only`/`allowlist`); drop L7 MITM & redundant layers |
| **3** | **N12** | **`KiraVerifier`** (`libkiraverify.so`, `make qa`) | 77 | 83 | **80.0** | **`BUILD_NOW`** — CI/dev-only deterministic seeded `ENOMEM`/`ENOSPC`/`EINTR` fault injection; excluded from release rootfs |
| 4 | **N9** | **GPU Recovery Splash + Watchdog** (`kira-compositor`) | 86 | 64 | **75.0** | `BUILD_NEXT` — Drop continuous shadow mirroring; keep async dumb-buffer recovery splash + watchdog |
| 5 | **N13** | **`KiraPrintDoor`** (Stateless IPP-TLS) | 79 | 52 | **65.5** | `DEFER` — Zero custom PDF rasterizer; stateless `ipps://` pass-through later |
| 6 | **N15** | **`KiraFscryptCapsule`** | 74 | 38 | **56.0** | `CUT_TRAP` — x86_64 `HW_WRAPPED` & Btrfs/overlayfs/ISO breakage |
| 7 | **N14** | **`KiraSpaceFS` + `kira-thumbd`** | 34 | 61 | **47.5** | `CUT_TRAP` — Violates 6-binary cap; salvage only ephemeral `kira-run --worker` thumbnailer |
| 8 | **N10** | **`KiraUSN` + `kira-usnd`** | 41 | 31 | **36.0** | `CUT_TRAP` — Violates 6-binary cap, Btrfs lock-in, NVMe TBW burn, `FAN_Q_OVERFLOW` |
