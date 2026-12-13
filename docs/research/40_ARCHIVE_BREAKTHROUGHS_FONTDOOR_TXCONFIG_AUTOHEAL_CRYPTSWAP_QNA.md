# Study 40 — Wave 14 3-Layer Archive Breakthroughs: `KiraFontDoor` (`N21`), `KiraTxConfig` (`N19`), `KiraAutoHeal` (`N24`) & `KiraCryptSwap` (`N22`) (`v0.1.0-alpha`)

**Date:** 2026-12-09  
**Methodology:** Clean-room in-memory Python `zipfile` inspection of `/gold_research/extracted/` (`nt5src-master.zip`, `MS-DOS-main.zip` — zero extraction, zero code copying) + 2025–2026 live web frontier + 2-Critic Peer-Reward Scoring (`0–100`).

---

## 1. `N21` — `KiraFontDoor` (Composite **89.5** — Sys 84 / Sec 95 — `BUILD_NOW #1`)
- **Layer 1 (Archive — `nt5src-master.zip`):** `Source/XPSP1/NT/windows/core/ntgdi/fondrv/` (315 files: `tt/scaler/interp.c`, `fscaler.c`, `sfntaccs.c`, `tt/ttfd/fdfon.c`, `ttfdelta/gsubfmt.c`) compiled TrueType/OpenType bytecode parsing directly into Ring-0 (`win32k.sys`), turning any integer truncation or offset bounds bug into kernel RCE.
- **Layer 2 (2025–2026 Frontier):** Active C font exploits ([CVE-2025-27363 FreeType OOB](https://www.mobilehackinglab.com/blog/cve-2025-27363-freetype-oob-write), [CVE-2025-43400 Apple FontParser](https://www.sentinelone.com/vulnerability-database/cve-2025-43400/)) drove process isolation ([Windows UMFD](https://learn.microsoft.com/en-us/answers/questions/5892837/umfd-0-user), [Apple BlastDoor](https://support.apple.com/en-ie/guide/security/secd3c881cee/web)) and Rust Fontations ([Chrome Font Memory Safety](https://developer.chrome.com/blog/memory-safety-fonts), [HarfRust](https://github.com/harfbuzz/harfrust)).
- **Layer 3 (KiraOS-First Invention — `kira-run --worker` + `kira_font_ttf`, ~360 LOC):** Pool one warm BlastDoor worker (recycled every `N` fonts, avoiding per-font `fork/exec` stalls) receiving sealed `memfd` (`F_SEAL_SHRINK|GROW|WRITE|SEAL`) over `SCM_RIGHTS` ([`memfd_create(2)`](https://man7.org/linux/man-pages/man2/memfd_create.2.html)), strict seccomp-BPF, hinting-VM disabled, returning raw 8-bit alpha bitmaps + fixed metrics.
- **Mandatory Critic Guardrails:** Worker MUST verify `F_GET_SEALS` before `mmap` (`SIGBUS` guard); compositor caps glyph `w * h` dimensions and applies `KiraMemBudget` kill on runaway workers.

---

## 2. `N19` — `KiraTxConfig` (Composite **88.5** — Sys 95 / Sec 82 — `BUILD_NOW #2`)
- **Layer 1 (Archive — `nt5src-master.zip`):** `Source/XPSP1/NT/base/ntos/config/{hivesync.c, hiveload.c, hivesum.c}` (>6.5k LOC) and `base/fs/lfs/{restart.c, lfsdisk.h}` prevented hive tearing via two-phase `.LOG` dirty-sector replay and ping-pong restart areas at massive complexity and >=4 flush barriers per commit.
- **Layer 2 (2025–2026 Frontier):** [`open(2)` `O_TMPFILE`](https://man7.org/linux/man-pages/man2/open.2.html) + `fsync(fd)` + [`rename(2)` `RENAME_EXCHANGE`](https://man7.org/linux/man-pages/man2/rename.2.html) (with fallback for filesystems lacking `RENAME_EXCHANGE` per [ClickHouse #96835](https://github.com/ClickHouse/ClickHouse/issues/96835)) + `fsync(dirfd)` ([Storage Durability Boundaries](https://alikoker.com.tr/en/storage-durability-boundaries), [arXiv:2603.01384](https://arxiv.org/html/2603.01384v1), [SQLite WAL](https://www.sqlite.org/wal.html), [SQLite Atomic Commit](https://www.sqlite.org/atomiccommit.html)).
- **Layer 3 (KiraOS-First Invention — `kira_fs_atomic`/`kira_config`/`kira_kv`, ~210 LOC):** 64B authenticated header (`magic`, `epoch_u64`, `crc32c_hdr`, `blake3_256`), 2-barrier atomic commit swapping `.a`/`.b` epoch slots.
- **Mandatory Critic Guardrails:** Fallback from `O_TMPFILE` to `O_CREAT|O_EXCL` temp on overlayfs/FUSE and handle first-write `ENOENT` on `RENAME_EXCHANGE`; pin monotonic `epoch_u64` floor externally so corrupting the active file cannot silently downgrade security policies to `.prev`.

---

## 3. `N24` — `KiraAutoHeal` (Composite **86.5** — Sys 89 / Sec 84 — `BUILD_NOW #3`)
- **Layer 1 (Archive — `MS-DOS-main.zip` & `nt5src-master.zip`):** `MS-DOS-main/v4.0/src/CMD/CHKDSK/{CHKFAT.ASM, CHKPROC2.ASM, CHKPRMT.ASM}` and `Source/XPSP1/NT/base/fs/utils/{autochk/autochk.cxx, ufat/src/fatsachk.cxx, untfs/src/ntfschk.cxx}` repaired mutable corruption via slow interactive walks that dumped orphaned clusters into `FILE0000.CHK`/`FOUND.000`.
- **Layer 2 (2025–2026 Frontier):** [`dm-verity` `restart_on_corruption`](https://docs.kernel.org/admin-guide/device-mapper/verity.html), [bootc Sealed Images](https://bootc.dev/blog/2026-may-04-sealed-images-security-chain/), [composefs sealing](https://scrivano.org/posts/2026-06-05-sealing-with-composefs/), [Android A/B OTA](https://source.android.com/docs/core/ota/ab), [ChromeOS Verified Boot](https://safeguard.sh/resources/blog/chromeos-release-history-channels-verified-boot-and-auto-update-expiration), [SteamOS A/B Reset](https://help.steampowered.com/en/faqs/view/1B71-EDF2-EB6D-2BB3), avoiding [`systemd-fsck`](https://www.freedesktop.org/software/systemd/man/systemd-fsck@.service.html) emergency stalls.
- **Layer 3 (KiraOS-First Invention — `kira-init`/`kira_doctor`, ~340 LOC):** Sub-second EROFS/`dm-verity` root gate + GPT A/B boot-try counter rollback + declarative `/etc` + state-manifest overlay quarantine (`/var/quarantine/gen-<ts>`, `0700,noexec`) & clean rollback in `<150 ms`.
- **Mandatory Critic Guardrails:** Scope `overlay_gen.sha256` strictly to `/etc` + state manifest (never hash bulk `/var`), store A/B try counters in GPT flags (not EFI vars), and sign manifests against a TPM2/NV monotonic version floor to prevent downgrade loops.

---

## 4. `N22` — `KiraCryptSwap` (Composite **82.0** — Sys 76 / Sec 88 — `BUILD_NOW #4`, Trimmed)
- **Layer 1 (Archive — `nt5src-master.zip`):** `Source/XPSP1/NT/base/ntos/mm/{modwrite.c, shutdown.c}` and `base/ntos/po/{hiber.c, sys.c}` flushed plaintext RAM to `pagefile.sys` and `hiberfil.sys` with `MmZeroPageFile=0` by default.
- **Layer 2 (2025–2026 Frontier):** RAM-only `zram0` Zstd ([DevOpsNess](https://www.devopsness.com/blog/zram-vs-zswap-linux-memory-compression), [CVE-2026-89718](https://access.redhat.com/security/cve/cve-2026-89718) writeback race), per-boot ephemeral `dm-crypt` swap ([SystemsHardening Swap](https://www.systemshardening.com/articles/linux/linux-swap-encryption/), [TPM2 Sealing](https://www.systemshardening.com/articles/linux/luks-tpm2-sealing/)), 2026 suspend key-retention regression ([Sesame Disk](https://sesamedisk.com/linux-luks-suspend-regression-security/)), [`madvise(2)` `MADV_DONTDUMP`](https://man7.org/linux/man-pages/man2/madvise.2.html).
- **Layer 3 (KiraOS-First Invention — `kira_zram`/`kira_luks`, ~220 LOC):** RAM-only `zram0` Zstd (writeback permanently disabled), fail-closed unencrypted `/proc/swaps`, per-boot `getrandom()` 256-bit ephemeral spillover swap, and `MADV_DONTDUMP` across credential daemons.
- **Mandatory Critic Trims:** **CUT** `luksSuspend` (non-`mlockall` fault deadlocks suspend/resume) and disable S4 hibernation unless AEAD/`dm-integrity` authenticated (raw XTS allows offline evil-maid ciphertext tampering).
