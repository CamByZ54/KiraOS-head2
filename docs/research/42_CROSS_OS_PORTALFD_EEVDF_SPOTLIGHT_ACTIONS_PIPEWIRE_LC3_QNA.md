# Study 42 — Wave 15 Cross-OS Frontier: `KiraPortalFD` (`Y4`), Mainline EEVDF (`Y1`), `KiraSpotlightActions` (`Y8`) & PipeWire LC3 (`Y6`) (`v0.1.0-alpha`)

**Date:** 2026-12-09  
**Methodology:** Live 2025–2026 web research across Linux 6.12–6.19, macOS 26 Tahoe, iOS, Android 16 / Aluminium OS, PipeWire 1.4–1.6, and SteamOS 3.7+, peer-scored by 2 independent Critics (`0–100`).

---

## 1. `Y4` — `KiraPortalFD` (Composite **94.0** — Sys 94 / Sec/UX 94 — `BUILD_NOW #1`, Unanimous)
- **Live Frontier:** [Android 16 Scoped Storage](https://developer.android.com/training/data-storage/shared/media), [Android 16 Photo Picker](https://developer.android.com/about/versions/16/summary), and [Embedded Photo Picker](https://developer.android.com/training/data-storage/shared/photo-picker/embedded) eliminate broad storage grants; Linux [`FileChooser`](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.FileChooser.html), [`Screenshot` v3](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Screenshot.html), and [`xdg-document-portal`](https://flatpak.github.io/xdg-desktop-portal/docs/documents-and-fuse.html) rely on a heavy FUSE daemon.
- **KiraOS Design (`kira-run` + `app_files.js`, ~450 LOC):** Zero-FUSE `AF_UNIX` `SOCK_SEQPACKET` broker (`SO_PEERCRED`) opening single user-approved files via [`openat2(2)`](https://man7.org/linux/man-pages/man2/open.2.html) (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`, `O_CLOEXEC`) or `O_TMPFILE` for atomic save, sending the single FD via `SCM_RIGHTS` + `KiraPortalPicker` modal.
- **Mandatory Critic Guardrails:** Broker commits `O_TMPFILE` via `linkat(AT_EMPTY_PATH)` on close; enforce `O_RDONLY`/`F_SEAL_*` where applicable, **ban directory FDs**, render picker on trusted shell layer, and treat TTL strictly as a re-grant ceiling (kernel FDs outlive broker TTLs).

---

## 2. `Y1` — Mainline Linux EEVDF Slice & Weight Controller (Composite **91.5** — Sys 91 / Sec/UX 92 — `BUILD_NOW #2`, Unanimous)
- **Live Frontier:** Linux 6.12–6.19 EEVDF ([Bootlin Kernel Review](https://bootlin.com/pub/conferences/2025/cdl/kernel-review.pdf), [MINZKN EEVDF](https://www.minzkn.com/linuxkernel/pages/eevdf.html), [LWN OSPM 2026](https://lwn.net/Articles/1078696/), [LWN Short-Slice Latency](https://lwn.net/Articles/1106275/)) vs `sched_ext` (`scx_lavd` ~12.1k LOC: [Igalia Part 3](https://blogs.igalia.com/changwoo/sched-ext-a-sketch-of-the-scx-lavd-scheduler-part-3/), [LWN Kernel Recipes 2026](https://lwn.net/Articles/1097209/), [Phoronix](https://www.phoronix.com/news/Meta-SCX-LAVD-Steam-Deck-Server), [MocaccinoOS Benchmarks](https://www.mocaccino.org/blog/2026/11/08/new-sched-ext-support-optional-and-off-by-default/)). EEVDF ties on throughput without Rust/libbpf/BTF daemon bloat.
- **KiraOS Design (`kira_sched_edf`/`kira_gamemode`/`kira-init`, ~250 LOC):** Stay on mainline EEVDF — invoke `SYS_sched_setattr` (`SCHED_NORMAL`, `nice=-5`, `sched_runtime=2ms` EEVDF slice, fallback to `nice` on `<6.12`) + cgroup v2 `cpu.weight=400` (`game.slice`) vs `50` (`bg.slice`).
- **Mandatory Critic Guardrails:** Restrict `SCHED_DEADLINE` strictly to compositor/PipeWire (`<=10%` CPU cap, `SCHED_FLAG_RESET_ON_FORK`) and handle `CAP_SYS_NICE` / admission errors gracefully.

---

## 3. `Y8` — `KiraSpotlightActions` vs Windows Recall (Composite **87.0** — Sys 86 / Sec/UX 88 — `BUILD_NOW #3`, Unanimous)
- **Live Frontier:** [macOS 26 Tahoe Spotlight Actions](https://www.apple.com/newsroom/2025/06/macos-tahoe-26-makes-the-mac-more-capable-productive-and-intelligent-than-ever/) ([9to5Mac](https://9to5mac.com/2025/06/10/macos-26-spotlight-gets-actions-clipboard-manager-custom-shortcuts/)) and [Aluminium OS](https://www.androidauthority.com/aluminium-os-android-for-pcs-3619092/) / [Android AppFunctions](https://developer.android.com/ai/appfunctions) use typed app intents instead of screen-scraping — avoiding the [Windows Recall](https://proton.me/business/blog/disable-windows-recall) privacy backlash that forced [Signal](https://signal.org/blog/signal-doesnt-recall/) and [Brave](https://brave.com/privacy-updates/35-block-recall/) into DRM/private-tab workarounds.
- **KiraOS Design (`kira-shell` + `KiraMCP v2`, ~550 LOC):** Pure-C11 `kira_action_registry.h` mapping Quick Keys to typed `KiraMCP v2` tool schemas + `Super+Space` 4-mode overlay (`Apps`, `Files`, `Actions`, volatile RAM Clipboard) with **ZERO framebuffer capture or OCR**.
- **Mandatory Critic Guardrails:** `mlock` + `MADV_DONTDUMP` + `explicit_bzero` RAM clipboard (skip password-manager MIME + 60s TTL), dispatch MCP off the compositor render thread, namespace Quick Keys, and require explicit confirmation for destructive verbs.

---

## 4. `Y6` — PipeWire `LC3`/BAP Duplex & Split-Route Audio (Composite **83.5** — Sys 82 / Sec/UX 85 — `BUILD_NOW #4`)
- **Live Frontier:** [PipeWire 1.4–1.6 NEWS](https://github.com/PipeWire/pipewire/blob/master/NEWS), [BlueZ 5.79–5.86](https://github.com/bluez/bluez/releases), [Collabora LE Audio & Auracast](https://www.collabora.com/news-and-blog/blog/2025/11/24/implementing-bluetooth-le-audio-and-auracast-on-linux-systems/), [WirePlumber BT Policy](https://pipewire.pages.freedesktop.org/wireplumber/daemon/configuration/bluetooth.html), and [CoreAudio A2DP->HFP tap stall (#88)](https://github.com/scosman/Biscotti/issues/88).
- **KiraOS Design (`kira_pipewire`/`kira_avrcp`, ~450 LOC):** Auto-bind duplex `LC3` `bap_sink`+`bap_source` when LE Audio BAP is available; otherwise default to split-routing (`a2dp_sink` + internal/USB mic) with lock-free quantum policy (`min_q=64`, `max_q=1024`).
- **Mandatory Critic Guardrails:** **Skip raw HCI socket probes** (`CAP_NET_RAW`, races `bluetoothd`) — read BlueZ/PipeWire node capabilities instead; show a persistent compositor mic-source badge/toast whenever split-routing activates the laptop mic (prevents silent hot-mic leaks).
