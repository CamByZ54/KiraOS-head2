# Study 66 — Wave 23 (Cycle 8) Archive Audit & Dual-Critic Peer-Reward Scoreboard (`N61`–`N68`)

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries, `341,898 LOC`, `3.8 MiB` total binaries, zero 7th daemon, 4–8 GiB RAM laptop)
**Audit Methodology:** 8 Clean-Room Researchers (`N61`–`N68`) + 2 Independent Adversarial Critics (**C1: Kernel, Security & Clean-Room Auditor**; **C2: Performance, RAM Budget & Anti-Bloat Auditor**) scoring `0–100` against the live KiraOS codebase.

---

## 1. Full 8-Proposal Dual-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Archive Subsystem (`nt5src` / `win2k`) | Novel Invention | C1 (Sec/Kern) | C2 (Perf/Bloat) | **Mean** | **Final Verdict** | Target Wave & Action |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **#1** | **N68** | `win2k/private/ntos/mm/` (109 files) | **`Kira-VisiTrim`** | 86 | 88 | **87.0** | **2/2 `BUILD_NOW`** | **Wave 29 (#1):** Split 2×4 KiB ledger (`compositor`/`ai` RW, `init` RO), `<=3` seqlock retries, `/proc/<pid>/stat` `starttime`, `<=240 LOC` / `16 KiB` RAM. |
| **#2** | **N63** | `nt5src/drivers/video/ms/` (1,221 files) | **`Kira-ScanoutArk`** | 88 | 84 | **86.0** | **2/2 `BUILD_NOW`** | **Wave 29 (#2):** `pidfd` IPC, kernel `nl_pid==0` DRM `0x0300xx` PCI allowlist, lock-state guard on Survival `/dev/fb0`, reuse `kira_sdf_gfx.c`, `<=320 LOC` / `4.5 KiB` RAM. |
| **#3** | **N61** | `nt5src/ds/security/cryptoapi/` (2,121 files) | **`Kira-TrustRibbon`** | 74 | 76 | **75.0** | **2/2 `BUILD_NEXT`** | **Wave 30:** Drop ML-DSA-65 (use `kira_ed25519.c` + PQ flag), depth `>=16` + RFC 6962 prefixes, `execveat` + TPM2 anti-rollback, Ribbon `<=64 KiB`. |
| **#4** | **N67** | `nt5src/multimedia/directx/` (7,501 files) | **`Kira-Chronosync`** | 76 | 67 | **71.5** | **`DEFER` / Salvage** | **Post-`N63`:** Cut 16 MiB PSO cache & PSO predictor; require `F_SEAL_SHRINK\|GROW`; salvage only `~130 LOC` `<0.8 ms` tearing hysteresis in `kira_wl_fifo_lock.c`. |
| **#5** | **N64** | `nt5src/base/ntos/io/iomgr/` (45 files) | **`Kira-LeaseRing`** | 68 | 62 | **65.0** | **2/2 `DEFER` / Fold** | Kill `klr.c` (`940 LOC`/`640 KiB`) & S0ix memfd; widen `epoch_gen` to `>=32-bit`; fold only `~140 LOC` quarantine state machine into `src/kira_iouring.c`. |
| **#6** | **N62** | `nt5src/drivers/wdm/audio/` (612 files) | **`KiraAudio-VSync-NOIRQ`** | 62 | 49 | **55.5** | **`REJECT`** | `mlockall()` in `931K` compositor = 4 GiB OOM footgun; VSync lock breaks on VRR; overlaps `kira_pipewire.c`/`kira_alsa.c`. (Optional 20-LOC `headroom_ns` only if needed.) |
| **#7** | **N65** | `nt5src/base/ntos/ke/` (301 files) | **`KiraVSyncLease`** | 58 | 44 | **51.0** | **`REJECT`** | Userspace SHM `eff_deadline_ns` has zero kernel enforcement on EEVDF; RW slot DoS (`deadline=0`); duplicates `kira_sched_edf.c` & `/dev/ntsync`. |
| **#8** | **N66** | `nt5src/drivers/ftapi/` (139 files) | **`Kira-IntraStripe`** | 64 | 38 | **51.0** | **`REJECT`** | NVMe FTL physics fallacy (`LBA+25%` != NAND die isolation); 25% write-amp; raw `dev_fd` privilege clash; false `BLAKE3` claim; keep `dm-verity` + `kira_reloccas.c`. |

---

## 2. Systemic Cross-Proposal Findings (Anti-Bloat & Reality Checks)
1. **5× SHM-Page Proliferation Caught:** `N62`, `N64`, `N65`, `N67`, and `N68` each proposed an independent 4 KiB `memfd` page across the same 6 binaries. **Rule:** Consolidate into `N68`'s split read-only/per-writer `kira_sys_ledger.shm` (`compositor` RW page + `ai` RW page).
2. **Codebase Reality Catches (`grep`-Verified):**
   - `N61` assumed ML-DSA-65 fit in `<=130 LOC`, whereas KiraOS only has `kira_ed25519.c` (pure-C11 ML-DSA-65 needs `~1,800+ LOC`).
   - `N66` claimed `"reuses KiraOS BLAKE3"`, whereas the repo has zero BLAKE3 references (it uses SHA-256 in `kira_crypto.c`).
   - `N64` proposed a brand-new `src/common/klr.c` duplicating existing `src/kira_iouring.c` (`15.5 KiB`, already using `SINGLE_ISSUER | DEFER_TASKRUN`).
3. **Clean-Room Verification:** Critic C1 independently sampled and verified `16/16` archive paths across `nt5src-master.zip` and `win2k-master.zip` via Python `zipfile` with **zero** proprietary code copy-paste and **zero** 7th-daemon proposals.

---

## 3. Detailed Audit of Deferred & Rejected Studies (`N64`, `N62`, `N65`, `N66`)

### 3.1 Study N64 — NT5 I/O Manager (`base/ntos/io/iomgr/`) $\to$ `Kira-LeaseRing` (`65.0`, `DEFER` / Fold)
- **Layer 1 Archive (`nt5src-master.zip`):** `iosubs.c`, `cancelapi.c`, `ddk/csq.w`, `complete.c`, `internal.c`, `ioverifier.c`, `pnpmgr/pnpirp.c`. Global `IoAcquireCancelSpinLock` serialization, 100 ms `IoCancelThreadIo` spin-wait, `STATUS_FAULT_COLLISION` completion retry, and `IRP_MJ_PNP`/`IRP_MJ_POWER` lock-order deadlocks.
- **Layer 2 Frontier:** Linux `io_uring` `DEFER_TASKRUN|SINGLE_ISSUER` ([man7 Sep 2026](https://man7.org/linux/man-pages/man2/io_uring_setup.2.html)), 2026 cancel/wakeup CVEs ([CVE-2026-99130](https://nvd.nist.gov/vuln/detail/CVE-2026-99130), [CVE-2026-99268](https://www.rapid7.com/db/vulnerabilities/cve-2026-99268/)), `ZCRX` ([Netdev 0x1A Jul 2026](https://netdevconf.info/0x1A/sessions/talk/io_uring-zcrx-progress-and-next-steps.html)), Rust async cancel DMA UAF ([RFD 400](https://github.com/sunshowers/cancelling-async-rust)), [arXiv:2609.22781](https://arxiv.org/abs/2609.22781).
- **Why Deferred:** 10-bit `epoch_gen` (1,024 gens) wraps under fast cancel churn causing stale-CQE DMA UAF; shared `drained_ack_bm` enables OS-wide suspend DoS; `940 LOC` / `640 KiB` duplicates `src/kira_iouring.c`. **Action:** Fold only a `~140 LOC`, `>=32-bit` epoch+quarantine state machine into `src/kira_iouring.c`.

### 3.2 Study N62 — NT5 WDM Audio (`drivers/wdm/audio/`) $\to$ `KiraAudio-VSync-NOIRQ` (`55.5`, `REJECT`)
- **Layer 1 Archive (`nt5src-master.zip`):** `sysaudio/gn.cpp`, `filters/kmixer/pins.c` (125 spinlock sites), `backpln/portcls/main/dma.cpp`, `service.cpp`, `ports/wavecyc/pin.cpp`, `ports/wavepci/pin.cpp`. `DISPATCH_LEVEL` DPC serialization stalls, `RevokeMappings` wrap anomalies, and kernel mixing tax.
- **Layer 2 Frontier:** PipeWire 1.4/1.5 ([NEWS](https://github.com/PipeWire/pipewire/blob/master/NEWS), [Props](https://docs.pipewire.org/page_man_pipewire-props_7.html)), Android AAudio MMAP NOIRQ ([Android Docs](https://source.android.com/docs/core/audio/aaudio)), Linux `PREEMPT_RT` ([Bootlin Dec 2026](https://bootlin.com/blog/linux-real-time-performance-enabling-preempt_rt-and-investigating-latency-spikes/)), [MorphSched arXiv:2611.08509](https://arxiv.org/html/2611.08509v1).
- **Why Rejected:** Hosting an `mlockall()` RT audio mixer inside `931K` `kira-compositor` risks OOM on 4 GiB laptops; VSync sub-harmonic quanta break on VRR panels (48–144 Hz); direct ALSA MMAP fd breaks `kira-run` sandboxing; overlaps `kira_pipewire.c` + `kira_alsa.c`.

### 3.3 Study N65 — NT5 Kernel Dispatcher (`base/ntos/ke/`) $\to$ `KiraVSyncLease` (`51.0`, `REJECT`)
- **Layer 1 Archive (`nt5src-master.zip`):** `thredsup.c`, `kernldat.c`, `waitsup.c`, `balmgr.c` (`READY_WITHOUT_RUNNING` 300-tick ~4 s starvation scan), `dpcobj.c`, `apcobj.c`, `wait.c` (`KiDispatcherLock` cache-line bouncing).
- **Layer 2 Frontier:** Linux EEVDF "flatten the pick" ([Kernel Docs](https://docs.kernel.org/scheduler/sched-eevdf.html), [Phoronix Jul 2026](https://www.phoronix.com/news/Linux-7.3-Flattens-The-Pick)), `sched_ext`/`scx_lavd` ([Igalia Nov 2026](https://blogs.igalia.com/changwoo/sched-ext-a-sketch-of-the-scx-lavd-scheduler-part-3/), [LWN Oct 2026](https://lwn.net/Articles/1097209/)), Linux 6.14 `/dev/ntsync` ([Phoronix](https://www.phoronix.com/news/Linux-6.14-NTSYNC-Driver-Ready)), Proxy Execution `FUTEX_LOCK_PING` ([LWN Nov 2026](https://lwn.net/Articles/1102988/)), macOS XNU Clutch/Edge ([XNU Docs](https://github.com/apple-oss-distributions/xnu/blob/main/doc/scheduler/sched_clutch_edge.md)).
- **Why Rejected:** Pure userspace SHM `eff_deadline_ns` cannot preempt Linux EEVDF without `CAP_SYS_NICE`/`FUTEX_LOCK_PI` (illusory priority donation); RW slot table allows `deadline=0` DoS and raw `owner_tid` breaks across PID namespaces; duplicates `kira_sched_edf.c`.

### 3.4 Study N66 — NT5 Fault-Tolerant Volumes (`drivers/ftapi/`) $\to$ `Kira-IntraStripe` (`51.0`, `REJECT`)
- **Layer 1 Archive (`nt5src-master.zip`):** `lib/ftapi.c`, `ftmirror/ftmirror.c`, `ftswp/ftswp.c` (`64 KiB` in-place RAID-5 write hole), `ftredist/ftredist.c`, `ftstate/ftstate.c`, `ftinit/ftinit.c` (full-volume resync, zero per-block checksums).
- **Layer 2 Frontier:** Bcachefs 1.37 erasure coding ([Phoronix Mar 2026](https://www.phoronix.com/news/Bcachefs-1.37-Released)), Btrfs `raid-stripe-tree` ([LWN Jun 2026](https://lwn.net/Articles/1078678/)), Linux `dm-integrity`/`dm-verity` RS-FEC ([Kernel Docs](https://docs.kernel.org/admin-guide/device-mapper/verity.html)), OpenZFS dRAID ([OpenZFS Docs](https://openzfs.github.io/openzfs-docs/Basic%20Concepts/Pool%20Structure/dRAID%20Howto.html)), Apple APFS SSV ([Apple Security](https://support.apple.com/en-in/guide/security/secd698747c9/web)), [arXiv:2504.17598](https://arxiv.org/html/2504.17598v1), [arXiv:2609.16003](https://arxiv.org/abs/2609.16003).
- **Why Rejected:** NVMe FTL remaps logical LBAs across arbitrary NAND channels/dies—`LBA+25%` provides zero physical die isolation while imposing a 25% write-amplification tax; raw `dev_fd` writes conflict with mounted filesystems and least-privilege boundaries; `hdr_crc32c` on untrusted USB peer-spill is forgeable.

---

## 4. Wave 29 Execution Order (Anti-Bloat Gate)
1. **Build `N68` (`Kira-VisiTrim`) first** (`<=240 LOC`, `16 KiB` RAM) — establishes the split 2×4 KiB `kira_sys_ledger.shm` and eliminates 4 GiB RAM OOM/GGUF thrashing.
2. **Build `N63` (`Kira-ScanoutArk`) second** (`<=320 LOC`, `4.5 KiB` RAM) — hardens `kira-compositor` + `kira-init` for zero-blackout GPU hang recovery.
3. **Queue `N61` (`Kira-TrustRibbon`, Ed25519-first, `<=64 KiB` Ribbon) for Wave 30**; defer trimmed `N67`/`N64`; reject `N62`/`N65`/`N66`.
