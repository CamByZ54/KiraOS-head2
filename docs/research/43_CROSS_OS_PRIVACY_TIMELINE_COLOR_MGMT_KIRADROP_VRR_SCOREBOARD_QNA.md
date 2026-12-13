# Study 43 — Wave 15 Cross-OS Audit (`KiraPrivacyTimeline`, Color Management, `KiraDrop v2`, VRR) & 2-Critic Scoreboard (`v0.1.0-alpha`)

**Date:** 2026-12-09  
**Methodology:** Live 2025–2026 web research + 2-Critic Peer-Reward Scoring (`0–100`: Systems/Simplicity + Adversarial Security/Privacy/UX).

---

## 1. Wave 15 Complete 2-Critic Peer-Reward Scoreboard (`Y1`–`Y8`)

| Rank | ID | Proposal | Target Module | Sys | Sec/UX | **Composite** | Verdict | Est. LOC | Mandatory Guardrail / Trim |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **1** | **Y4** | `KiraPortalFD` | `kira-run`, `app_files.js` | 94 | 94 | **94.0** | **BUILD_NOW** | ~450 | Broker commits `O_TMPFILE` via `linkat`; ban dir FDs; TTL = re-grant only |
| **2** | **Y1** | Mainline EEVDF + `cpu.weight` | `kira_sched_edf`, `kira_gamemode`, `kira-init` | 91 | 92 | **91.5** | **BUILD_NOW** | ~250 | No BPF daemon; cap `SCHED_DEADLINE` (`<=10%`, `RESET_ON_FORK`) to compositor/PipeWire |
| **3** | **Y8** | `KiraSpotlightActions` | `kira-shell`, `KiraMCP v2` | 86 | 88 | **87.0** | **BUILD_NOW** | ~550 | `mlock`+`MADV_DONTDUMP`+60s RAM clipboard; skip pw-mgr MIME; off-render-thread MCP |
| **4** | **Y6** | PipeWire `LC3` + Split-Route | `kira_pipewire`, `kira_avrcp` | 82 | 85 | **83.5** | **BUILD_NOW** | ~450 | Read BlueZ/PipeWire caps (NO raw `CAP_NET_RAW` HCI); persistent mic-source badge |
| **5** | **Y2** | `KiraPrivacyTimeline` | `kira-ctl`, `app_settings.js` | 79 | 86 | **82.5** | **BUILD_NEXT** | ~350 | Scope session-only or encrypted persist (not `tmpfs` 7-day); `0600`+seqlock+`mlock` |
| **6** | **Y5** | Wayland `color-management-v1` | `kira_color`, `kira_hdr_tonemap`, `kira_iccp` | 76 | 74 | **75.0** | **BUILD_NEXT** | ~1,100 | 64 KB ICC cap; fallback cleanly to primaries on CLUT ICC; fuzz before merge |
| **7** | **Y3** | `KiraDrop v2` (mDNS+SPAKE2) | `kira_drop`, `kira_mdns`, `kira_tls` | 49 | 84 | **66.5** | **DEFER / REDESIGN** | ~950 | Fix `sendfile()` vs TLS 1.3+BLAKE3 contradiction (use buffered TCP/kTLS); 3-fail PIN rotate |
| **8** | **Y7** | `KiraVrrFreeze` (VRR+S0ix) | `kira_drm_atomic`, `kira_gamemode` | 58 | 69 | **63.5** | **DEFER / TRIM** | ~420 | **CUT** cross-process `vkDeviceWaitIdle` & blind `SIGSTOP`; keep VRR overlay piggyback w/ `250ms` security fallback |

---

## 2. Detailed Summaries & Verified Sources (`Y2`, `Y5`, `Y3`, `Y7`)

- **`Y2` `KiraPrivacyTimeline` (**82.5**, `BUILD_NEXT`):** Grounded in [Apple App Privacy Report](https://support.apple.com/en-in/102188), [Privacy Manifests](https://developer.apple.com/documentation/bundleresources/privacy-manifest-files), [`NSPrivacyAccessedAPITypes`](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes), [PipeWire Access Control](https://docs.pipewire.org/page_access.html), [XDG Camera Portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Camera.html), and [`auditd(8)`](https://man7.org/linux/man-pages/man8/auditd.8.html). *Critic Fix:* `$XDG_RUNTIME_DIR` is `tmpfs` (wiped on reboot), so either scope strictly to session-only or use encrypted disk persistence with `0600` brokered RO FD, `mlock`, `MADV_DONTDUMP`, seqlocks, and per-app rate-limiting.
- **`Y5` Wayland `color-management-v1` (**75.0**, `BUILD_NEXT`):** Grounded in [Wayland CM/HDR Merged (1.41)](https://www.phoronix.com/news/Wayland-CM-HDR-Merged), [Wayland-Protocols 1.47](https://www.phoronix.com/news/Wayland-Protocols-1.47), [Wayland Explorer `color-management-v1`](https://wayland.app/protocols/color-management-v1), [Apple `displayP3`](https://developer.apple.com/documentation/coregraphics/cgcolorspace/displayp3), and [`CAMetalLayer.edrMetadata`](https://developer.apple.com/documentation/quartzcore/cametallayer/edrmetadata). *Critic Fix:* Cap ICC at 64 KB, fuzz parser, and fallback to primaries rather than failing on CLUT OLED profiles.
- **`Y3` `KiraDrop v2` (**66.5**, `DEFER / REDESIGN`):** Grounded in [Apple AirDrop Security](https://support.apple.com/en-in/guide/security/sec2261183f4/web), [USENIX PrivateDrop](https://www.usenix.org/system/files/sec21-heinrich.pdf), [LocalSend Protocol](https://github.com/localsend/protocol), [LocalSend #162](https://github.com/localsend/localsend/issues/162), [IETF SETTLE](https://datatracker.ietf.org/doc/draft-sweet-settle-requirements/00/), and [RFC 9382 SPAKE2](https://www.rfc-editor.org/info/rfc9382/). *Critic Fix:* `sendfile()` cannot run userspace TLS 1.3 + BLAKE3 simultaneously; redesign around buffered TCP/kTLS + 3-fail PIN rotation + constant-time SPAKE2 vectors.
- **`Y7` `KiraVrrFreeze` (**63.5**, `DEFER / TRIM`):** Grounded in [SteamOS 3.7.8](https://store.steampowered.com/news/app/1675200/view/820329049655084700), [SteamOS 3.7.13](https://store.steampowered.com/news/app/1675200/view/529850584204838038), [gamescope #1513](https://github.com/ValveSoftware/gamescope/issues/1513), [MangoHud #2060](https://github.com/flightlessmango/MangoHud/issues/2060), [Linux 6.16 `amdgpu` sleep fix](https://nyanpasu64.gitlab.io/blog/amdgpu-sleep-wake-hang/), and [SteamOS #2503](https://github.com/valvesoftware/steamos/issues/2503?timeline_page=1). *Critic Fix:* External daemons cannot call `vkDeviceWaitIdle` on a game's `VkDevice`, and blind `SIGSTOP` deadlocks S0ix. Salvage only `KIRA_FLIP_PIGGYBACK_OVERLAY` with a `250 ms` fallback flip for urgent security overlays.
