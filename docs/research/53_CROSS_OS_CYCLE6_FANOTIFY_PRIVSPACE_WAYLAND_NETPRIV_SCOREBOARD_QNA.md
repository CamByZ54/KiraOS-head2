# 53 — Cross-OS Cycle 6 UX/Isolation/Networking Audit (`Q6`, `Q4`, `Q8`, `Q2`) & Full 8-Topic Scoreboard

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (strictly 6-binary pure C11 — zero 7th daemon)

---

## 1. `Q6` — Aluminium OS / Wayland Mixed-DPI, `wp_tearing_control_v1` & `xdg-toplevel-drag-v1` (**83.5/100 — `BUILD_NEXT`**)
- **2025–2026 Frontier:** [`tearing-control-v1`](https://wayland.app/protocols/tearing-control-v1) paired with Linux 6.16 DRM [`IN_FORMATS_ASYNC`](https://www.phoronix.com/news/Linux-6.16-IN_FORMATS_ASYNC) enables esports-grade adaptive tearing while avoiding AMDGPU/atomic flip storms ([Horizon #12130](https://github.com/horizon-rust/horizon/issues/12130)); [`fractional-scale-v1`](https://wayland.app/protocols/fractional-scale-v1) + [`xdg-toplevel-drag-v1`](https://wayland.app/protocols/xdg-toplevel-drag-v1) unlock crisp mixed-DPI multi-monitor transitions and browser/shell tab tear-off.
- **Clean-Room C11 Design (~700 LOC in `kira-compositor`):** Gate async flips on `IN_FORMATS_ASYNC` + fullscreen direct scanout with automatic backoff on `-EINVAL`; apply 60%-area/pointer hysteresis on mixed-DPI handoffs to stop scale oscillation; exclude dragged toplevels from DnD hit-testing.

## 2. `Q4` — Android 15/16 Private Space & `ProtectedConfirmation` Trusted UI (**81.0/100 — `BUILD_NEXT`**)
- **2025–2026 Frontier:** Android 15/16 [Private Space](https://developer.android.com/about/versions/15/behavior-changes-all) isolates locked apps, files, and notifications; [`ProtectedConfirmation`](https://developer.android.com/privacy-and-security/security-android-protected-confirmation) proves the user approved an exact prompt via a compositor/hardware-owned modal immune to overlay clickjacking.
- **Clean-Room C11 Design (~730 LOC in `kira-compositor` + `kira-vault`):** Add `KPRIV_LOCKED/UNLOCKED/HIDDEN` gating on `kira_notify_center_t` and Spotlight indexing, plus a compositor-owned top-layer consent sheet for high-impact `KiraMCP v2` / `kira-pkg` actions.

## 3. `Q8` — Privacy-Preserving Local Networking (`iwd` Per-SSID MAC + DoT + mDNS Privacy) (**79.0/100 — `BUILD_NEXT`**)
- **2025–2026 Frontier:** Intel's lightweight `iwd` ([`iwd.config(5)`](https://man.archlinux.org/man/iwd.config.5.en), [`iwd.network(5)`](https://manpages.ubuntu.com/manpages/noble/man5/iwd.network.5.html)) eliminates `NetworkManager` D-Bus bloat while providing deterministic per-SSID MAC randomization (`AddressRandomization=network`), `SendHostname=false` in DHCP, and per-network mDNS disablement (see [2026 MAC randomization analysis](https://infishark.com/blogs/learn/mac-randomization-what-it-does-and-doesnt-protect-against)).
- **Clean-Room C11 Design (`kira-init` + `kira_net_iso`):** Generate minimal `iwd` profiles enforcing `AddressRandomization=network`, `SendHostname=false`, and `MulticastDNS=false` on untrusted SSIDs, coupled with existing `Z7` `nftables` port 53/853 DNS-leak blocking.

## 4. `Q2` — macOS `EndpointSecurity` vs Linux `fanotify` `FAN_OPEN_EXEC_PERM` + `fs-verity` (**65.0/100 — `DEFER / CAUTION`**)
- **2025–2026 Frontier:** Apple's [`ES_EVENT_TYPE_AUTH_EXEC`](https://developer.apple.com/documentation/endpointsecurity/es_event_type_auth_exec) + notarization provides synchronous pre-exec gating (though bypassed in `CVE-2025-46291`, [SentinelOne](https://www.sentinelone.com/vulnerability-database/cve-2025-46291/)). On Linux, [`fanotify(7)`](https://man7.org/linux/man-pages/man7/fanotify.7.html) `FAN_OPEN_EXEC_PERM` suffered severe **Nov 2026 OverlayFS/stacked-FS deadlocks** ([`CVE-2026-99824`](https://mallory.ai/vulnerabilities/CVE-2026-99824), [`CVE-2026-99637`](https://mallory.ai/vulnerabilities/CVE-2026-99637)) and fail-open risks ([DFIR.ch Oct 2026](https://dfir.ch/posts/infoguard_labs_fanotify_rewritten/)).
- **Critic Verdict (`DEFER / CAUTION`):** Do **not** put blocking userland `fanotify` exec-auth in PID-1 `kira-init` where an OverlayFS deadlock freezes the entire OS; rely on kernel-native [`IPE` LSM](https://docs.kernel.org/admin-guide/LSM/ipe.html) + [`fs-verity`](https://docs.kernel.org/filesystems/fsverity.html) + `dm-verity` instead.

---

## Cross-OS Cycle 6 Full 8-Topic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Cross-OS Topic | Target Binary | Critic A (Sec/Kernel) | Critic B (Perf/ROI) | Avg /100 | Verdict | Key Engineering Takeaway |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **1** | `Q3` | **iOS `BGProcessingTask` + Intel CET / ARM MTE** | `kira-init`, `kira-ai`, `Makefile` | 94 | 91 | **92.5** | **`BUILD_NOW`** | ~365 LOC: AC/thermal/idle BG gate + `-fcf-protection=full` + `ARCH_SHSTK_LOCK` |
| **2** | `Q1` | **Linux `MADV_GUARD_INSTALL` + `io_uring` Fixed Buffers** | `kira-run`, `kira-ai` | 90 | 91 | **90.5** | **`BUILD_NOW`** | Whitelist `madvise` 102/103 in seccomp + 16–32 MB `RWF_DONTCACHE` GGUF ring |
| **3** | `Q5` | **ChromeOS TPM2 NV-Index Anti-Rollback** | `kira-init`, `kira-pkg` | 89 | 86 | **87.5** | **`BUILD_NOW`** | ~520 LOC: post-boot-verify `KIRA_RB_PACK` + `TPM2_NV_WriteLock` + honest non-TPM |
| **4** | `Q7` | **Android ADPF `PerformanceHintSession` -> Linux `uclamp`** | `kira-compositor`, `kira_gamemode` | 86 | 88 | **87.0** | **`BUILD_NOW`** | ~240 LOC: closed-loop frame-duration feedback driving `SCHED_FLAG_UTIL_CLAMP_MIN` |
| **5** | `Q6` | **Wayland Tearing + Mixed-DPI + Toplevel Drag** | `kira-compositor` | 82 | 85 | **83.5** | **`BUILD_NEXT`** | `IN_FORMATS_ASYNC` gate + 60% DPI hysteresis + tab tear-off |
| **6** | `Q4` | **Android Private Space + `ProtectedConfirmation`** | `kira-compositor`, `kira-vault` | 83 | 79 | **81.0** | **`BUILD_NEXT`** | Top-layer compositor consent modal + locked notification/Spotlight gate |
| **7** | `Q8` | **`iwd` Per-SSID MAC + DoT + mDNS Privacy** | `kira-init`, `kira_net_iso` | 80 | 78 | **79.0** | **`BUILD_NEXT`** | Drop `NetworkManager` bloat; `AddressRandomization=network` + `SendHostname=false` |
| **8** | `Q2` | **macOS `EndpointSecurity` vs Linux `fanotify` Auth** | `kira-init`, `kira-pkg` | 66 | 64 | **65.0** | **`DEFER`** | Avoid PID-1 `fanotify` OverlayFS deadlocks (`CVE-2026-99824`); use `IPE`+`fs-verity` |
