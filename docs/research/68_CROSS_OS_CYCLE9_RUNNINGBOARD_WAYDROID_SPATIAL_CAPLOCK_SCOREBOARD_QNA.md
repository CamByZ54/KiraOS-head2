# Study 68 — Wave 24 (Cross-OS Cycle 9) Audit & Dual-Critic Peer-Reward Scoreboard (`M1`–`M8`)

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries = `3.8 MiB`, `341,898 LOC`, **0** 7th daemon, 4–8 GiB RAM laptop)
**Methodology:** 8 Live-Internet Cross-OS Researchers (`M1`–`M8` covering Linux, Wayland/PipeWire, macOS, iOS, Android/Waydroid, ChromeOS, Aluminium OS Spatial & AI-First Shell) + 2 Independent Adversarial Critics (**C1: Security/Kernel/Clean-Room**; **C2: Performance/RAM/Anti-Bloat**) scoring `0–100` against the live codebase.

---

## 1. Full 8-Proposal Dual-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | OS Family & Focus | C1 (Sec) | C2 (Perf/Bloat) | **Mean** | **Final Verdict** | Anti-Bloat & Security Directive |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **#1** | **M2** | **Wayland + PipeWire:** `ext-image-copy-capture-v1`, `xdg-dialog-v1`, `wp-pointer-warp-v1` | 86 | 86 | **86.0** | **2/2 `BUILD_NOW`** | Replace `consent_token_crc32` w/ `SO_PEERPIDFD` 256-bit HMAC + `kira_wl_fifo_lock` revoke; **cut** Auracast BAP & UMP (`~390 LOC`, `<=10 KiB` BSS). |
| **#2** | **M8** | **Aluminium AI-Shell:** Clipboard Secret-Redaction, Action Chips, Diff-WAL Gate, `Cmd+K` | 80 | 83 | **81.5** | **`BUILD_NOW` (Hardened)** | Fix `kira-shell` -> `kira-compositor`; pin `parent_dirfd` + `O_NOFOLLOW` + `~/.ssh`/`/etc` deny; reuse `kira_intent_gate_sign()` & `kira_undo_wal.h`; strip ANSI/BiDi (`~520 LOC`, `<=32 KiB`). |
| **#3** | **M1** | **Linux 6.14–7.x:** Landlock v7–v9, `MOUNT_ATTR_IDMAP`, `PIDFD_GET_INFO` | 83 | 74 | **78.5** | **2/2 `BUILD_NEXT`** | Kill new `scopeseal.c` (60% dup `kira_landlock.h`/`kira_kabi612.c`); patch only delta (`~250 LOC`) w/ `dirfd`+`RESOLVE_BENEATH` & `PIDFD_GET_USER_NAMESPACE`. |
| **#4** | **M3** | **macOS XNU / Metal 4:** Linux `dmem`/fdinfo Coalitions, Picker Grants, VRAM Sets | 72 | 84 | **78.0** | **`BUILD_NEXT` / Salvage** | Cut duplicate grant ring, 32-bit `pkg_sig_hash32` & 2,048-FD array; fold `dmem`+`fdinfo` dedup+`kira_res_end()` (`~200–350 LOC`) into `kira_cgroupv2.c` & `Kira-VisiTrim`. |
| **#5** | **M4** | **iOS SpringBoard:** `RunningBoard` Leases + Zero-FS Media Helper | 88 | 61 | **74.5** | **`DEFER` / Salvage** | `Kira-ZeroFS-Helper` (`380 LOC`) is 75% dup of `kira_run.c:2143` BlastDoor—**cut** it; add `PROT_EXEC==0` BPF guard to BlastDoor; salvage `~140 LOC` jet-fuel bucket. |
| **#6** | **M5** | **Android 16/17:** Waydroid Freeform Router, Rust Binder 6.18+/7.4, APEX | 74 | 72 | **73.0** | **2/2 `BUILD_NEXT` (Trim)** | Cut dup `rust_binder_ready` (`kira_waydroid.h:385`), string CVE check & 64K APEX XML parser; keep `host_escape_mask` + `held_keys_bitmap[2]` + `BINDER_CTL_ADD` (`~270 LOC`). |
| **#7** | **M7** | **Aluminium Spatial UX:** EDID Layout Memory, Snap Tiling, Analytical Spring/VRR | 58 | 70 | **64.0** | **`DEFER` / Salvage** | 65% dup (`kira_edid.h`/`monitors.h`/`snapzone.h`/`anim.h`) + phantom `kira-shell` + raw `mmap` div-by-zero; salvage `~120–200 LOC` (`topo_id64` park + `expf` zero-wakeup) only. |
| **#8** | **M6** | **ChromeOS / UEFI:** Capsule-on-Disk, `pcrlock` TPM2, FUSE-less USB | 64 | 48 | **56.0** | **`REJECT`** | `1,180 LOC` kitchen-sink bloat; PID-1 `reboot(RB_AUTOBOOT)` bricks OEM/VM boots; PID-1 USB `vfat`/`exfat` mount widens ring-0 risk. Fold `tmpfs noswap` into `M1` only. |

---

## 2. Systemic Cross-Proposal Anti-Bloat Audit
- **77% Bloat Reduction Achieved:** Raw sum of all 8 proposals was `~5,550 LOC`. After Critic C1+C2 deduplication against the `341,898 LOC` Wave 28 baseline, the `BUILD_NOW` pair (`M2` + `M8`) is just **`~910 LOC`** (or **`~1,260 LOC`** including trimmed `M3` `dmem`), with **0** new daemons and **0** external dependencies.
- **Phantom 7th-Binary Drift Caught:** Both `M7` and `M8` assumed `kira-shell` is a separate crashable/IPC binary, whereas `Makefile` strictly builds 6 binaries (`kira-shell` UI lives inside `kira-compositor`). Corrected before implementation.
- **Zero-BPF & Clean-Room Compliance:** 8/8 reports passed verified 2025–2026 primary sources, 5-question Deep Self-Q&A, zero proprietary code copy-paste, and zero BPF LSM bloat.

---

## 3. Summary of Proposals `M4`, `M5`, `M7` & `M6`

### 3.1 `M4` — iOS `RunningBoard` Finite Leases & Zero-FS Helper (`74.5`, `DEFER` / Salvage)
- **Live Evidence:** `runningboardd` `RBSAssertion` finite leases & 15-min `budgeted-1` windows ([Eclectic Light Jul 2025](https://eclecticlight.co/2025/07/31/what-does-runningboard-do-4-assertions/), [iOS 26 `BGContinuedProcessingTask`](https://developer.apple.com/documentation/backgroundtasks/performing-long-running-tasks-on-ios-and-ipados)); **DarkSword** Mar 2026 exploit chain pivoting `WebContent` $\to$ `GPU` $\to$ `mediaplaybackd` VFS race ([Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain), [Sigreturn Labs Jul 2026](https://sigreturn.com/blog/ios-sandbox/)).
- **Verdict:** C1 praised the security model (88), while C2 caught that `Kira-ZeroFS-Helper` (`380 LOC`) duplicates existing BlastDoor in `src/kira_run.c:2143`. **Action:** Harden existing BlastDoor with C1's `mmap`/`mprotect` `(prot & PROT_EXEC)==0` BPF check; salvage only the `~140 LOC` 15-min jet-fuel CPU token bucket + `CLONE_INTO_CGROUP` + `pidfd` `starttime` check.

### 3.2 `M5` — Android 16/17 Desktop Windowing, Rust Binder 6.18+/7.4 & APEX (`73.0`, `BUILD_NEXT` Trimmed)
- **Live Evidence:** Linux 6.18 Rust Binder & Linux 7.4 C-Binder removal ([LWN](https://lwn.net/Articles/1041004/), [TECH VEDA Sep 2026](https://www.techveda.live/2026/09/22/android-binder-rust-only/)); Waydroid `binderfs` `BINDER_CTL_ADD` & `ENOSPC` issues ([Waydroid #2157](https://github.com/waydroid/waydroid/issues/2157), [#2422](https://github.com/waydroid/waydroid/issues/2422)); Rust-kernel `CVE-2025-68260` ([OpenCVE](https://app.opencve.io/cve/CVE-2025-68260)); Android 16/17 Desktop Windowing ([AOSP](https://source.android.com/docs/core/display/desktop-windowing)) & held-key drop race ([DroidDeck #2445](https://github.com/Droid-Deck/DroidDeck/issues/2445)); Mainline APEX ([AOSP APEX](https://source.android.com/docs/core/ota/apex)).
- **Verdict:** Cut duplicate `rust_binder_ready` (`kira_waydroid.h:385`) and host-side `apex-info-list.xml` parser; keep `~270 LOC` (`host_escape_mask` + `held_keys_bitmap[2]` in `kira_wayland_seat.c` + dynamic `BINDER_CTL_ADD`).

### 3.3 `M7` — Aluminium OS Multi-Monitor EDID Persistence & Analytical Spring (`64.0`, `DEFER` / Salvage)
- **Live Evidence:** DRM connector instability ([omarchy #18118](https://github.com/omacom/omarchy/issues/18118)), GNOME 50.5 / Plasma 6.8 multi-monitor ([Phoronix](https://www.phoronix.com/news/KDE-Plasma-6.8-Multi-Monitor)), Niri workspace parking & critically-damped springs ([Niri Docs](https://niri-wm.github.io/niri/Configuration%3A-Animations.html)), Mutter 50 VRR deadline timer ([Phoronix Feb 2026](https://www.phoronix.com/news/Mutter-50-VRR-Deadline)), [MDN `prefers-reduced-motion`](https://developer.mozilla.org/en-US/docs/Web/CSS/Reference/At-rules/@media/prefers-reduced-motion).
- **Verdict:** Reject standalone `760 LOC` (65% duplicate of `kira_edid.h`/`monitors.h`/`snapzone.h`/`anim.h`); salvage only `~120–200 LOC` (`topo_id64` hotplug parking with validated binary header + `O_NOFOLLOW` + `expf` closed-form zero-wakeup bitmask).

### 3.4 `M6` — ChromeOS/Linux UEFI Capsule-on-Disk, `pcrlock` & FUSE-less USB (`56.0`, `REJECT`)
- **Live Evidence:** `fwupd` 2.1.8 UEFI Capsule-on-Disk & Nov 2026 ESRT stall ([Safeguard.sh Oct 2026](https://safeguard.sh/resources/blog/firmware-updates-on-linux-with-fwupd-and-lvfs-how-uefi-capsule-updates-work), [NVIDIA Forums](https://forums.developer.nvidia.com/t/dgx-spark-usb-c-pd-firmware-stuck-at-0x00000001-in-esrt-smbios-reports-5-25-capsules-return-efi-success/387898)); `systemd-pcrlock` + FOSDEM 2025 key sharding + `systemd` 258 ([systemd 258](https://lists.freedesktop.org/archives/systemd-devel/2025-September/051670.html)); `cros-disks` FUSE bug ([Chromium #40052058](https://issues.chromium.org/40052058)).
- **Verdict:** Hard **REJECT** (`1,180 LOC` bloat, PID-1 `reboot(RB_AUTOBOOT)` OEM bricking hazard, PID-1 untrusted USB kernel-mount attack surface). Salvage only `tmpfs noswap` option into `M1`.
