# Study 41 — Wave 14 Archive Audit (`KiraFlightRec`, `KiraQuotaCap`, `KiraHIDTrust`, `KiraPrefetchCap`) & 2-Critic Scoreboard (`v0.1.0-alpha`)

**Date:** 2026-12-09  
**Methodology:** Clean-room Python `zipfile` inspection of `nt5src-master.zip` + 2025–2026 live web frontier + 2-Critic Peer-Reward Scoring (`0–100`: Systems/Simplicity + Adversarial Security/Novelty).

---

## 1. Wave 14 Complete 2-Critic Peer-Reward Scoreboard (`N17`–`N24`)

| Rank | ID | Invention | Target Module | Sys | Sec | **Composite** | Verdict | Est. LOC | Mandatory Guardrail / Trim |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **1** | **N21** | `KiraFontDoor` | `kira-run --worker`, `kira_font_ttf` | 84 | 95 | **89.5** | **BUILD_NOW** | ~360 | Pool 1 warm worker; verify `F_GET_SEALS` before `mmap`; cap glyph `w*h` |
| **2** | **N19** | `KiraTxConfig` | `kira_fs_atomic`, `kira_config`, `kira_kv` | 95 | 82 | **88.5** | **BUILD_NOW** | ~210 | `O_CREAT\|O_EXCL` fallback on overlayfs; external monotonic `epoch_u64` floor |
| **3** | **N24** | `KiraAutoHeal` | `kira-init`, `kira_doctor` | 89 | 84 | **86.5** | **BUILD_NOW** | ~340 | Hash `/etc` + state manifest only (not bulk `/var`); GPT A/B counters; signed manifest |
| **4** | **N22** | `KiraCryptSwap` | `kira_zram`, `kira_luks` | 76 | 88 | **82.0** | **BUILD_NOW (Trimmed)** | ~220 | Ship Zstd `zram0` + fail-closed `/proc/swaps` + ephemeral swap; **CUT** `luksSuspend` & unauth S4 |
| **5** | **N18** | `KiraFlightRec` | `kira_crash`, `kira_telemetry` | 92 | 70 | **81.0** | **BUILD_NOW (Trimmed)** | ~310 | Per-slot commit seq tags; allowlisted typed IDs only (no raw strings); wipe `pmsg0` post-read |
| **6** | **N23** | `KiraQuotaCap` | `kira-run`, `kira_fs` | 78 | 76 | **77.0** | **BUILD_NEXT** | ~280 | `tmpfs` `size=`/`nr_inodes=` + 5% `statvfs` guard + opportunistic `projid`; **CUT** loopback fallback |
| **7** | **N20** | `KiraHIDTrust` | `kira_uevent`, `kira_input` | 48 | 86 | **67.0** | **TRIM / BUILD_NEXT** | ~190 | Keep lockscreen `interface_authorized_default=0` + VID:PID allowlist; **CUT** `authorized_default=2` & `12 ms` gate |
| **8** | **N17** | `KiraPrefetchCap` | `kira-run` | 64 | 64 | **64.0** | **DEFER** | ~240 | Marginal NVMe gain over kernel readahead; drop `inode_idx` for `fs-verity` digest |

---

## 2. Detailed 3-Layer Summaries (`N18`, `N23`, `N20`, `N17`)

### `N18` — `KiraFlightRec` (**81.0**, `BUILD_NOW` Trimmed)
- **Archive (`nt5src-master.zip`):** `base/ntos/kd64/kddata.c` (`KdPrintCircularBuffer`), `base/ntos/wmi/{tracelog.c, tracep.h}`, `base/ntos/ke/bugcheck.c`, `base/ntos/io/iomgr/dumpctl.c` (`DUMP_TYPE_FULL` leaked raw physical RAM/credentials and took minutes).
- **2025–2026 Frontier:** [Linux BPF Ringbuf](https://docs.kernel.org/bpf/ringbuf.html), [Cloudflare Oct 2026 eBPF Flight Recorder](https://ebpf.io/blog/cloudflare-replatforming-4/), [Linux `pstore`/`ramoops`](https://docs.kernel.org/admin-guide/ramoops.html), [CVE-2026-139658](https://www.rapid7.com/db/vulnerabilities/cve-2026-139658/) header-size bounds, [Core-dump PII leakage](https://www.jusdb.com/blog/valkey-secrets-pii-logs-monitor-commandlog).
- **KiraOS Design & Guardrail:** Fixed 256 KiB lock-free ring (`kira_crash`/`kira_telemetry`) with per-slot commit sequence tags (prevents torn slots on writer crash) and **strictly allowlisted typed numeric/enum IDs** (no free-text strings that could split/encode secrets past a DFA); wipe `pmsg0` immediately after read.

### `N23` — `KiraQuotaCap` (**77.0**, `BUILD_NEXT`)
- **Archive (`nt5src-master.zip`):** `base/fs/ntfs/{quotasup.c, quota.c, fu/quota.c, fu/sparse.c}` enforced coarse per-SID `$Quota` limits with no per-directory or inode fence.
- **2025–2026 Frontier:** Linux ext4/XFS `FS_IOC_FSSETXATTR` (`FS_XFLAG_PROJINHERIT`, [file_attr.c](https://sbexr.rabexc.org/latest/sources/33/4f5f3d45bcfd2f.html), [CubePath Quota Guide](https://cubepath.com/docs/storage-management/disk-quotas-on-linux-quota)), Btrfs `squotas` avoiding classic `qgroup` backref stalls ([systemd #41903](https://github.com/systemd/systemd/issues/41903), [Oracle Linux squotas](https://blogs.oracle.com/linux/btrfs-qgroup-quota-vs-simple-quota), [`btrfs-qgroup(8)`](https://man7.org/linux/man-pages/man8/btrfs-qgroup.8.html)), [`tmpfs(5)`](https://man7.org/linux/man-pages/man5/tmpfs.5.html) `size=`/`nr_inodes=`/`noswap`.
- **KiraOS Design & Guardrail:** Ship mandatory `tmpfs` caps (gating `noswap` on Linux >=6.4) + 5% `statvfs` `/` reserve guard + opportunistic `projid` with `protected_hardlinks=1`; **CUT** loopback fallback.

### `N20` — `KiraHIDTrust` (**67.0**, `TRIM / BUILD_NEXT`)
- **Archive (`nt5src-master.zip`):** `drivers/wdm/usb/driver/hub.pnp/usbhub.c`, `drivers/wdm/usb/usbccgp/{parent.c, function.c}`, `drivers/wdm/input/hidusb/pnp.c`, `drivers/input/hidport/kbdhid/{pnp.c, read.c}` auto-bound composite USB HID keyboards unconditionally.
- **2025–2026 Frontier:** [Linux USB Authorization](https://docs.kernel.org/usb/authorization.html), [USBGuard](https://usbguard.github.io/), [Linux HID-BPF](https://docs.kernel.org/7.1/hid/hid-bpf.html), [Apple Accessory Security](https://support.apple.com/en-in/102282), [SafeUSB](https://www.researchgate.net/publication/400968989_SafeUSB_Implementation_of_Keystroke_Monitoring_System_to_Prevent_BadUSB_HID_Injection_Attack), [arXiv:2302.04541](https://arxiv.org/html/2302.04541v1).
- **Critic Trim:** Drop `authorized_default=2` (broken ACPI `_UPC` tables brick boot keyboards) and drop `<12 ms` velocity lockout (breaks 1kHz/NKRO/QMK keyboards while bypassed by `15 ms` BadUSB delays). Keep lockscreen `interface_authorized_default=0` + trusted VID:PID allowlist only.

### `N17` — `KiraPrefetchCap` (**64.0**, `DEFER`)
- **Archive (`nt5src-master.zip`):** `base/ntos/cache/prefetch.c`, `base/ntos/mm/pfsup.c`, `public/internal/base/inc/prefetch.h` persisted global `.pf` forensic logs ([Magnet Forensics](https://www.magnetforensics.com/blog/forensic-analysis-of-prefetch-files-in-windows/), [Sherlock Forensics](https://www.sherlockforensics.com/blog/0074-how-long-windows-prefetch-retain-application-execution-history.html)).
- **2025–2026 Frontier:** [LWN EROFS Page-Cache Sharing](https://lwn.net/Articles/1055541/), [Phoronix EROFS](https://www.phoronix.com/news/EROFS-Page-Cache-Sharing), [FAST '26 CoFS](https://www.usenix.org/system/files/fast26-wang-li.pdf), [LWN MGLRU Mar 2026](https://lwn.net/Articles/1060967/).
- **Critic Verdict:** Deferred — marginal gain on NVMe/EROFS over kernel readahead; if revisited later, pin strictly to `fs-verity` digest (never raw `inode_idx`).
