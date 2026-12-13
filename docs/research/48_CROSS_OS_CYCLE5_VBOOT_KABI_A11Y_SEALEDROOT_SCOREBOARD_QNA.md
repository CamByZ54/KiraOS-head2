# Study 48: Cross-OS Cycle 5 Audit (`Z5`, `Z1`, `Z8`, `Z2`) & Full 2-Critic Peer-Reward Scoreboard

- **Wave:** Cross-OS Live Internet Research — Cycle 5 (`Z1`–`Z8`)
- **Date:** 2026-12-09
- **Baseline:** KiraOS `v0.1.0-alpha` (6-binary pure C11 architecture; zero 7th daemon; stock Linux 6.12+ LTS target)
- **Purpose:** Document the remaining 4 Cross-OS Cycle 5 studies (`Z5`, `Z1`, `Z8`, `Z2`), publish the complete 2-Critic Peer-Reward Scoreboard, and lock the Wave 24 implementation priority queue combining Local Archive Wave 15 (`N25`–`N32`) and Cross-OS Cycle 5 (`Z1`–`Z8`).

---

## 1. Cross-OS Cycle 5 Master 2-Critic Peer-Reward Scoreboard (`Z1`–`Z8`)

| Rank | ID & Name | Target Binary | Critic A (Sec/Scope) | Critic B (Perf/Maint) | Avg Score | Verdict | Action Plan |
|---:|---|---|---:|---:|---:|---|---|
| **1** | **`Z3` `KiraWatchdogUX`** | `kira-compositor` | 90 | 92 | **91.0** | **`BUILD_NOW`** | Queue Wave 24 Team 2 (`SO_PEERPIDFD` sensor gating, 1.5s/5s hang UX, unoccludable top pill) |
| **2** | **`Z7` `KiraNetIso`** | `kira-run`/`kira-pkg` | 89 | 87 | **88.0** | **`BUILD_NOW`** | Queue Wave 24 Team 1/3 (`clone3(CLONE_INTO_CGROUP)` + atomic `nftables` set + port 53/853 drop) |
| **3** | **`Z4` `KiraAppFreeze`** | `kira-run` | 86 | 88 | **87.0** | **`BUILD_NOW`** | Queue Wave 24 Team 3 (`cgroup.freeze` + `POLLPRI` + `/proc/locks` check + `memory.reclaim` + build PGO) |
| **4** | **`Z6` `KiraSpatialGlass`** | `kira-compositor`/`kira-shell` | 82 | 87 | **84.5** | **`BUILD_NOW`** | Queue Wave 24 Team 2 (`scale_120` `GL_NEAREST` crisp text + Dual-Kawase shader WCAG `>=4.5:1`) |
| **5** | **`Z5` `vboot2` Subset + DLC** | `kira-init`/`kira-pkg` | 85 | 81 | **83.0** | **`BUILD_NEXT`** | Adopt A/B GPT try-counter + signed `erofs` DLC; **REJECT** Borealis/`crosvm`/Venus/`sommelier` |
| **6** | **`Z1` `kira_kabi612` Header** | All 6 binaries | 83 | 79 | **81.0** | **`BUILD_NEXT`** | Static C11 `mseal(2)` + runtime-probed `PIDFD_GET_INFO` + seccomp `CVE-2026-99802` block |
| **7** | **`Z8` `KiraA11yHub`** | `kira-compositor`/`kira-shell` | 78 | 76 | **77.0** | **`BUILD_NEXT`** | Push-based AccessKit/Newton `TreeUpdate` forest, password mask, 50ms generation-checked ACK |
| **8** | **`Z2` `KiraSealedRoot`** | `kira-init` | 75 | 71 | **73.0** | **`DEFER`** | Fold `composefs`+IPE root seal into `N29`/`Z5`; **cut** Mach-style cross-process QoS voucher |

---

## 2. `Z5` ChromeOS `vboot2` Subset & Signed DLC (Reject Borealis VM Gaming) — **83.0 / 100** (`Critic A: 85`, `Critic B: 81`) — **`BUILD_NEXT`**

- **Live Frontier:** ChromeOS `vboot2` ([Chromium Verified Boot](https://www.chromium.org/chromium-os/chromiumos-design-docs/verified-boot/)) proves the value of A/B GPT boot-try counters + `dm-verity` rootfs + signed read-only DLC extensions. Meanwhile, **Google & Valve terminated Steam for Chromebook (Borealis) on January 1, 2026** ([Shadow PC](https://shadow.tech/eu/blog/chromebooks-and-gaming-steam-is-ending-whats-next/)), `rutabaga_gfx` split from `crosvm`, `sommelier` fell into maintenance decline ([rutabaga_gfx #24](https://github.com/magma-gpu/rutabaga_gfx/issues/24)), and Mesa Venus still carries strict kernel caveats (`honor-guest-pat=on`, RADV PFNMAP on Linux 6.13–6.16+, [Mesa Venus Docs](https://docs.mesa3d.org/drivers/venus.html)).
- **KiraOS Decision:** Adopt A/B GPT try-bits and signed read-only `erofs` DLC mounts in `kira-init`/`kira-pkg` (zero 7th daemon). **Permanently reject** VM/Venus/`sommelier` gaming—keep AAA gaming strictly host-native (`kira-run` + `kira-compositor` + `linux-dmabuf-v1` + `GameMode EEVDF` + Landlock v6).

---

## 3. `Z1` `kira_kabi612` Static Kernel ABI Header — **81.0 / 100** (`Critic A: 83`, `Critic B: 79`) — **`BUILD_NEXT`**

- **Live Frontier:** Linux 6.12–6.16+ delivered `PIDFD_GET_INFO` + `PIDFD_INFO_EXIT` ([LWN 992991](https://lwn.net/Articles/992991/), [LWN 6.15](https://lwn.net/Articles/1022457/)), `mseal(2)` + `CONFIG_MSEAL_SYSTEM_MAPPINGS` ([Kernel mseal Docs](https://docs.kernel.org/userspace-api/mseal.html)), `IORING_REGISTER_SEND_MSG_RING` ([io_uring_register_sync_msg(3)](https://man7.org/linux/man-pages/man3/io_uring_register_sync_msg.3.html)), and `memfd_secret(2)` ([memfd_secret(2)](https://man7.org/linux/man-pages/man2/memfd_secret.2.html)). Crucially, **CVE-2026-99802** showed `io_uring_register(fd=-1)` bypassed per-task `IORING_REGISTER_RESTRICTIONS` ([GHSA-F2P7-QQF3-86W5](https://github.com/advisories/GHSA-F2P7-QQF3-86W5)).
- **Critic Guardrails:** Keep `SO_PEERCRED`+`SO_PEERPIDFD` and `eventfd` as primary Linux 6.12 LTS paths (runtime-probe `>= 6.13` ioctls cleanly via `-ENOSYS`), explicitly block `io_uring_register(fd=-1)` in untrusted sandbox seccomp filters, and never hold `memfd_secret` FDs open idle (blocks laptop hibernation).

---

## 4. `Z8` `KiraA11yHub` Semantic Accessibility Forest — **77.0 / 100** (`Critic A: 78`, `Critic B: 76`) — **`BUILD_NEXT`**

- **Live Frontier:** Push-based semantic deltas ([AccessKit Architecture](https://github.com/AccessKit/accesskit/blob/main/ARCHITECTURE.md), `accesskit-c` 0.23.2, GNOME [Newton](https://blogs.gnome.org/a11y/2023/10/27/a-new-accessibility-architecture-for-modern-free-desktops/)) replace chatty D-Bus AT-SPI2 daemons (`--no-a11y-bus`). Android 16 added multi-label `getLabeledByList`, tri-state checkboxes, and indeterminate progress ([Android 16 Features](https://developer.android.com/about/versions/16/features)), while macOS `AXUIElement` postmortems exposed silent-success `AXPress` lies inside browser web views ([Terminator April 2026](https://t8r.tech/t/macos-accessibility-ui-tree)).
- **KiraOS Design & Guardrails:** Embed a lazy-activated (`a11y_active` 1-bit toggle, zero overhead when off) push-delta semantic forest directly inside `kira-compositor` with `kira-shell` as built-in consumer—hard-masking `PASSWORD_INPUT` values, pruning `alpha == 0`/occluded nodes centrally, capping each tree at `<= 16,384` nodes / `<= 2 MiB`, and enforcing generation-checked `ActionRequest` with a 50 ms explicit ACK (`APPLIED`/`STALE_GEN`/`UNSUPPORTED`).

---

## 5. `Z2` `KiraSealedRoot` (macOS SSV / SIP / Mach Vouchers) — **73.0 / 100** (`Critic A: 75`, `Critic B: 71`) — **`DEFER` (Split & Trim)**

- **Live Frontier:** macOS Sequoia/Tahoe SSV verifies a whole-OS SHA-256 Merkle seal at read time ([Apple SSV Security](https://support.apple.com/en-in/guide/security/secd698747c9/web)), while 2025–2026 SIP CVEs (`CVE-2025-43320`, `CVE-2025-43290`, `CVE-2025-46310`, [macOS Tahoe 26 Security](https://support.apple.com/en-by/125110)) exposed entitled confused deputies. On Linux, `composefs` + `fs-verity` ([Giuseppe Scrivano 2026](https://scrivano.org/posts/2026-06-05-sealing-with-composefs/)) + Linux **IPE** LSM ([Kernel IPE Docs](https://docs.kernel.org/admin-guide/LSM/ipe.html)) match SSV+SIP cleanly.
- **Why Split/Deferred:** Fold `composefs`+`fs-verity` root sealing and IPE policy directly into `N29 KiraTxPkg` and `Z5`, and **cut** the Mach-style `kira_ipc_voucher_t` cross-process `sched_setattr` priority donation (`SO_PASSPIDFD_THREAD` requires Linux 7.4+ and adds `CAP_SYS_NICE` privilege-escalation surface).

---

## 6. Combined Wave 24 Candidate Queue (`N25`–`N32` + `Z1`–`Z8` Top `BUILD_NOW`)
1. **`Z3` `KiraWatchdogUX`** (`kira-compositor`) — **91.0** (`BUILD_NOW`)
2. **`Z7` `KiraNetIso`** (`kira-run` + `kira-pkg`) — **88.0** (`BUILD_NOW`)
3. **`Z4` `KiraAppFreeze`** (`kira-run`) — **87.0** (`BUILD_NOW`)
4. **`N28` `KiraJobRing`** (`kira-run`) — **86.5** (`BUILD_NOW`)
5. **`Z6` `KiraSpatialGlass`** (`kira-compositor` + `kira-shell`) — **84.5** (`BUILD_NOW`)
6. **`N29` `KiraTxPkg`** (`kira-pkg`, SHA-256 CAS + `fs-verity` + `RENAME_EXCHANGE`) — **80.5** (`BUILD_NOW`)
7. **`N32` `KiraRescue16K`** (`kira-init`, trimmed 3-key `[F]/[R]/[P]` + PCR-11) — **78.0** (`BUILD_NOW`)
