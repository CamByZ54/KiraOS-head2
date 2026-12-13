# Study 47: Cross-OS Cycle 5 Live Internet Research — Top 4 `BUILD_NOW` Patterns (`Z3` `KiraWatchdogUX`, `Z7` `KiraNetIso`, `Z4` `KiraAppFreeze`, `Z6` `KiraSpatialGlass`)

- **Wave:** Cross-OS Live Internet Research — Cycle 5 (`Z1`–`Z8`)
- **Date:** 2026-12-09
- **Baseline:** KiraOS `v0.1.0-alpha` (6-binary pure C11: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; zero 7th daemon; stock Linux 6.12+ LTS target)
- **Methodology:** 8 Live-Internet Cross-OS Researchers (`Z1`–`Z8`) + Independent Dual-Rubric Peer-Reward Audit (`Critic A`: Security, Kernel-Safety & Over-Engineering; `Critic B`: Performance, Ergonomics & Maintainability).

---

## 1. `Z3` `KiraWatchdogUX` (`kira-compositor`) — **91.0 / 100** (`Critic A: 90`, `Critic B: 92`) — **`BUILD_NOW` (#1 Overall)**

### Cross-OS Live Frontier (iOS 18/26 SpringBoard, SEP & Sensor Gating)
- **Wall-Clock Hang Watchdog (`0x8BADF00D`):** iOS 18/26 FrontBoard/RunningBoard enforces `~20 s` `scene-create` budgets and flags `> 100 ms` input lag / `> 250 ms` hangs while recording `WatchdogCPUStatistics` and `ThermalInfo` to distinguish lock deadlocks from active shader compilation, auto-disarming under a debugger ([Apple Common Crashes](https://developer.apple.com/documentation/xcode/identifying-the-cause-of-common-crashes), [Apple Addressing Watchdog Terminations](https://developer.apple.com/documentation/xcode/addressing-watchdog-terminations), [Apple Hang Analysis](https://developer.apple.com/tutorials/instruments/getting-started-with-hang-analysis)).
- **Hardware Indicator & `CVE-2026-65339` Lesson:** Apple moved camera/mic indicators to the Secure Exclave's **Secure Indicator Light (SIL)** ([Tom's Guide A18 SIL](https://www.tomsguide.com/phones/iphones/iphone-16s-a18-chip-has-a-useful-security-feature-that-debuted-on-apples-m4-chip)), yet **CVE-2026-65339** (patched in iOS 26.6.1 / 18.7.11) proved that trusting a caller-supplied audit token inside `audiomxd` lets a sandboxed app spoof identity and record audio without triggering the orange dot ([The Hacker News CVE-2026-65339](https://thehackernews.com/2026/11/researchers-detail-iphone-flaw-that-let.html)).

### Clean-Room C11 Design (`KiraWatchdogUX` inside `kira-compositor`, ~250 LOC)
- **Zero-Allocation 500 ms `timerfd` Tick:** Tracks `xdg_wm_base.ping`/`pong`; reads `/proc/<pid>/stat` (CPU% delta) and `TracerPid` *only* for surfaces stalled `>= 1.5 s`.
- **Desktop-Safe Escalation:** Dims hung windows at `1.5 s`, shows a non-modal Wait / Force Quit sheet at `5 s` (never silently `SIGKILL`ing unsaved desktop work; reserves 20 s auto-kill strictly for orphaned splash screens with zero first buffer commit).
- **Race-Free Sensor Gating:** Pins every Wayland client via `SO_PEERPIDFD` (Linux 6.5+, falling back to `SO_PEERCRED`), immediately revoking unapproved camera/mic FDs via `KiraPortalFD` on focus loss and rendering a high-contrast black-outlined green/orange pill on the topmost compositor overlay plane.

---

## 2. `Z7` `KiraNetIso` (`kira-run` + `kira-pkg`) — **88.0 / 100** (`Critic A: 89`, `Critic B: 87`) — **`BUILD_NOW` (#2 Overall)**

### Cross-OS Live Frontier (Linux `nftables` cgroupv2, macOS `NEFilterDataProvider`, Android Private DNS)
- **Linux `nftables` cgroupv2 Pitfalls:** Sockets stay bound to the cgroup active at `socket()` creation—post-launch cgroup moves leak packets ([Oracle Linux Blog](https://blogs.oracle.com/linux/cgroup-v2-meets-nftables), [libcgroup #432](https://github.com/libcgroup/libcgroup/issues/432)). Static path rules resolve to numeric cgroup inodes at load time and silently break when transient cgroups are recreated ([systemd #32998](https://github.com/systemd/systemd/issues/32998), [nft(8)](https://manpages.debian.org/testing/nftables/nft.8.en.html)).
- **TunnelVision (`CVE-2024-3661`) & macOS/Android Lessons:** Rogue DHCP Option 121 routes bypass routing-table VPNs ([Zscaler CVE-2024-3661](https://www.zscaler.com/blogs/security-research/cve-2024-3661-k-tunnelvision-exposes-vpn-bypass-vulnerability)); macOS `pf` rules have silently failed post-update ([Mullvad](https://mullvad.net/en/blog/macos-sometimes-leaks-traffic-after-system-updates)); Android apps with hardcoded TCP/UDP 53 or 853 sockets bypass Private DNS ([Google Security Blog DoH3](https://security.googleblog.com/2022/07/dns-over-http3-in-android.html)).

### Clean-Room C11 Design (`KiraNetIso` inside `kira-run` + `kira-pkg`)
- **Declarative `[net]` Manifest (`kira-pkg`):** Validated enum fields (`mode = none | direct | vpn-strict | vpn-lan`, `dns = system | encrypted-only`) stored as immutable app metadata.
- **Zero-Race `clone3(CLONE_INTO_CGROUP)` + Atomic Netlink Set:** Pre-creates the app's cgroupv2 leaf, reads its 64-bit inode via `statx(STATX_INO)`, atomically inserts it into `table inet kira_net` dynamic `type cgroupsv2` sets (`cg_vpn_strict`, `cg_dns_strict`) via `NETLINK_NETFILTER` (`NFT_MSG_NEWSETELEM`), and spawns the app with `CLONE_INTO_CGROUP` + RO `/etc/resolv.conf` pointing to `127.0.0.53`.
- **Kernel Fast-Path Kill-Switch:** Drops `oifname != @vpn_ifaces` for `cg_vpn_strict` and direct TCP/UDP `{ 53, 853 }` egress for `cg_dns_strict` in-kernel—zero userspace TUN daemon, immune to TunnelVision.
- **Critic Guardrail:** Do NOT grant unprivileged `kira-run` persistent `CAP_NET_ADMIN`; broker only the narrow set-element add/del request via `kira-init`/`kira-ctl`'s privileged `SO_PEERCRED` socket.

---

## 3. `Z4` `KiraAppFreeze` (`kira-run`) — **87.0 / 100** (`Critic A: 86`, `Critic B: 88`) — **`BUILD_NOW` (#3 Overall)**

### Cross-OS Live Frontier (Android 15/16 Cached Apps Freezer, APEX, ART PGO)
- **Async Freeze + Reclaim:** Android quiesces IPC, writes `1` to `cgroup.freeze`, confirms `frozen 1` in `cgroup.events`, verifies file locks, and writes current usage to `memory.reclaim` to push cold pages to ZRAM ([Cached apps freezer — AOSP](https://source.android.com/docs/core/perf/cached-apps-freezer), [Memory reclaim — Android Developers](https://developer.android.com/topic/performance/memory/guide/reclaim), [Linux cgroup v2 Docs](https://docs.kernel.org/admin-guide/cgroup-v2.html)).
- **Android 16 Freeze-Aware IPC Policies:** `FROZEN_CALLEE_POLICY_DROP` (ephemeral sensor/pointer ticks) and `FROZEN_CALLEE_POLICY_ENQUEUE_MOST_RECENT` (theme/volume state) prevent frozen-peer buffer stalls ([Binder Freezer — AOSP](https://source.android.com/docs/core/architecture/ipc/binder-freezer)).
- **Startup PGO Without Runtime Daemons:** Android's Baseline/Startup Profiles deliver ~30% faster execution ([Android Baseline Profiles](https://developer.android.com/topic/performance/baselineprofiles/difference-baseline-startup)); KiraOS captures this at **compile time** via GCC/Clang PGO on the 6 C11 binaries with zero `dex2oat` or `apexd` loopback bloat.

### Clean-Room C11 Design (`KiraAppFreeze` inside `kira-run`)
- **Dirfd-Anchored State Machine (`ACTIVE` → `QUIESCING` → `FROZEN` → `THAWING`):** Uses `openat()` on the app's cgroup `dirfd` and `poll(POLLPRI)` on `cgroup.events` (zero busy-wait, 250 ms settle timeout with auto-thaw on failure).
- **Lock-Hazard Rollback & Reclaim:** Checks `/proc/locks` for cgroup PIDs (thawing immediately if a shared DB/portal lock is held) before issuing bounded `memory.reclaim`.
- **Critic Guardrail:** Register signal-safe thaw cleanup in `kira-run` so supervisor crashes never strand frozen cgroups, and immediately thaw on focus, PipeWire audio lease, or `SIGTERM`.

---

## 4. `Z6` `KiraSpatialGlass` (`kira-compositor` + `kira-shell`) — **84.5 / 100** (`Critic A: 82`, `Critic B: 87`) — **`BUILD_NOW` (#4 Overall)**

### Cross-OS Live Frontier (Aluminium OS / Android 16–17 Desktop Windowing, Wayland Fractional Scale, Liquid Glass WCAG AA)
- **Mode-Fluid Spatial Windowing:** Aluminium OS / Android 16–17 run freeform, split-screen, and fullscreen simultaneously with customizable header insets and `WindowSizeClass` breakpoints (`<600dp`, `600–839dp`, `>=840dp`) ([Android 16 Desktop Windowing](https://android-developers.googleblog.com/2025/06/developer-preview-enhanced-android-desktop-experiences-connected-displays.html), [Android Core Desktop Windowing](https://source.android.com/docs/core/display/desktop-windowing)).
- **Zero-Blur Fractional HiDPI:** 1px rounding mismatches between client and compositor under [`wp-fractional-scale-v1`](https://wayland.app/protocols/fractional-scale-v1) + [`wp-viewporter`](https://wayland.app/protocols/viewporter) trigger bilinear resampling blur ([Chromium #336007385](https://issues.chromium.org/336007385), [Zed #25195](https://github.com/zed-industries/zed/issues/25195)); KDE's proposed [`xx-fractional-scale-v2`](https://www.phoronix.com/news/xx-fractional-scale-v2-MR-KWin) moves toward physical-pixel coordinates.
- **WCAG AA Adaptive Glass:** Early translucent glass builds fell to `1.5:1` contrast on bright wallpapers ([Liquid Glass WCAG Fix](https://sarvaya.in/blog/ios26-liquid-glass-wcag-contrast-ux-fix), [Liquid Glass Accessibility](https://liquidglassdesign.com/blog/liquid-glass-accessibility)).

### Clean-Room C11 Design (`KiraSpatialGlass` inside `kira-compositor` + `kira-shell`)
- **Shared Exact Rounding Law:** `kira_scale_px(logical, scale_120) = (logical * scale_120 + 60) / 120`; when buffer dimensions match physical output size, snap origin to integer pixels and switch sampler to `GL_NEAREST` for razor-sharp 1:1 text.
- **Dual-Kawase + Shader-Side WCAG AA Clamp:** 2–3 pass Dual-Kawase blur FBO pyramid restricted to Z2/Z3 floating chrome only (never body text); fragment shader samples the coarsest downsample mip (zero CPU `glReadPixels`) to clamp scrim opacity $\alpha$ so foreground contrast stays $\ge 4.5:1$, with a hard `KIRA_GLASS_OPAQUE` bypass that skips blur FBOs completely.
- **Critic Guardrail:** Cap dirty damage expansion strictly to `halo = (1 << blur_passes) * 2` physical pixels and bypass all blur passes during fullscreen direct-scanout gaming.
