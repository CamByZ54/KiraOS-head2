# Study 67 — Wave 24 (Cross-OS Cycle 9) Top Breakthroughs: Wayland Consent Capture (`M2`), Aluminium AI-Shell (`M8`), Linux `Kira-ScopeSeal` (`M1`) & macOS/Linux `dmem` Coalitions (`M3`)

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; **0** 7th daemon; 4–8 GiB RAM laptop)
**Audit Baseline:** 8 Live-Internet Cross-OS Researchers (`M1`–`M8`) + 2 Independent Adversarial Critics (**C1: Security/Kernel/Clean-Room**; **C2: Performance/RAM/Anti-Bloat**). All 8 reports verified with 2025–2026 primary sources and 5 adversarial Self-Q&As each.

---

## 1. Proposal `M2` — Wayland `ext-image-copy-capture-v1`, `xdg-dialog-v1` & `wp-pointer-warp-v1` (**86.0 / 100 — #1, 2/2 `BUILD_NOW`**)

### Live 2025–2026 Cross-OS Evidence
- **Consent-Gated Per-Toplevel Capture:** Standardized [`ext-image-capture-source-v1`](https://wayland.app/protocols/ext-image-capture-source-v1) & [`ext-image-copy-capture-v1`](https://wayland.app/protocols/ext-image-copy-capture-v1) merged into `wlroots`/Sway ([`wl-mirror` #61](https://github.com/Ferdi265/wl-mirror/issues/61)); GNOME/KDE refuse to expose raw capture globals without explicit user consent ([`lamco-dsi-tools` Nov 2026](https://lamco.ai/products/lamco-dsi-tools/)).
- **Modal Dialogs & Pointer Warp:** [`xdg-dialog-v1`](https://wayland.app/protocols/xdg-dialog-v1) (adopted in COSMIC/Mutter/KWin, [`cosmic-comp` #2446](https://github.com/pop-os/cosmic-comp/issues/2446)) scopes modality strictly to parent subtrees. [`wp-pointer-warp-v1`](https://wayland.app/protocols/pointer-warp-v1) (merged into Wine for `SetCursorPos` in May 2026, [Wine MR !10830](https://gitlab.winehq.org/wine/wine/-/merge_requests/10830); bounds fix analyzed in [`niri` #3988](https://github.com/niri-wm/niri/issues/3988)) + [Wayland 1.26](https://www.phoronix.com/news/Wayland-1.26-Released) `wl_pointer.warp` eliminate legacy locked-pointer hacks.
- **PipeWire 1.4–1.6 Context:** [PipeWire 1.4](https://www.phoronix.com/news/PipeWire-1.4-Released) / [1.4.2](https://9to5linux.com/pipewire-1-4-2-adds-extra-midi-checks-to-avoid-100-cpu-usage-on-older-kernels) / [1.6](https://www.phoronix.com/news/PipeWire-1.6) added MIDI 2.0 UMP and Auracast BAP ([Collabora Nov 2025](https://www.collabora.com/news-and-blog/blog/2025/11/24/implementing-bluetooth-le-audio-and-auracast-on-linux-systems/)).

### Hardened Clean-Room Design (Post-Critic C1 + C2 Directives)
- **Codebase Gap:** `kira_wayland_screencopy.h` currently only has legacy `zwlr_screencopy`, and `kira_wayland_seat.c` lacks `wp-pointer-warp-v1`.
- **Mandatory Security & Anti-Bloat Fixes:**
  1. **Cryptographic Consent (C1):** Replace forgeable `consent_token_crc32` with `SO_PEERPIDFD`-bound **256-bit HMAC-SHA256** + immediate revocation on `kira_wl_fifo_lock.h` (`KIRA_SLOCK_*`) session lock.
  2. **Clickjacking & Modal Isolation (Self-Q&A):** Reject `warp_pointer` outside client-owned surface (`wl_fixed_t >> 8` bounds), reject stale `enter_serial`, and hard-block (`-EACCES`) whenever any `system_trusted` modal `xdg_dialog_v1` is active.
  3. **Anti-Bloat Trim (C1 + C2):** **Cut** PipeWire Auracast BAP (`broadcast_code[16]` mixes Display & BT key trust boundaries) and MIDI 2.0 UMP (`~150 LOC`) from this wave.
- **Final Budget & KPIs:** `~390 LOC` pure C11 in `kira-compositor` + `kira-run`; `<=10 KiB` static BSS (`0` hot-path `malloc`); `<1.2 ms` 1080p60 DMA-BUF copy; `<2 us` pointer-warp validation; `100%` Wine `SetCursorPos` parity.

---

## 2. Proposal `M8` — Aluminium OS AI-First Shell: Clipboard Secret-Redaction, Action Chips & Inline Diff-WAL Gate (**81.5 / 100 — #2, `BUILD_NOW` w/ C1 Fixes**)

### Live 2025–2026 Cross-OS Evidence
- **AI-First Shell UX:** Google Aluminium OS ([Chromebook / Aluminium OS](https://en.wikipedia.org/wiki/Chromebook)), Windows 11 Click to Do + Phi Silica ([Microsoft Support](https://support.microsoft.com/en-us/windows/ai/ai-features/click-to-do-do-more-with-what-s-on-your-screen), [KB5067036](https://support.microsoft.com/en-gb/servicing/os/windows-11/2025/10/october-28-2025-kb5067036-os-builds-26200-7019-and-26100-7019-preview)), and macOS Tahoe 26 Spotlight Actions ([Apple Support](https://support.apple.com/en-in/122868)) demonstrate keyboard-first contextual chips—yet lack pre-execution unified diff previews and secret-redaction badges.
- **Sensitive Clipboard & OWASP Agentic HITL:** Wayland `ext-data-control` + `x-kde-passwordManagerHint` (`secret`) ([wl-clipboard-rs CHANGELOG](https://github.com/YaLTeR/wl-clipboard-rs/blob/master/CHANGELOG.md)) and [OWASP Top 10 for Agentic Applications (Nov 2026)](https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf) + [AXI](https://axi.md/) mandate HITL diff previews and signed intent tokens against LLM01/LLM02.

### Hardened Clean-Room Design (Post-Critic C1 + C2 Directives)
- **Zero-Cloud Privacy Pipeline (`kira-ai` + `kira-compositor`):**
  1. **Zero-LLM Secret Redaction (`<0.8 ms`):** Blocks `x-kde-passwordManagerHint` / `KIRA_SURF_SECURE_INPUT` before copying bytes; runs single-pass C11 DFA (`AKIA`, `ghp_`, `sk-`, `eyJ`, `Bearer `, `-----BEGIN`, Luhn PANs) + Shannon entropy (`>=20` ASCII chars, $H \ge 4.2$ via `libm` `log2()`) in an `mlock()`+`MADV_DONTDUMP` scratch wiped via `explicit_bzero()`.
  2. **Deterministic Action Chips (`<0.4 ms`):** Classifies redacted text into `<=4` chips; local SLM runs **only** on explicit click (zero passive polling).
  3. **Inline Diff-Before-Apply Paired with `kira_undo_wal`:** Hardened per **C1 + C2**: (a) remove phantom `kira-shell` binary drift—render UI inside `kira-compositor`; (b) pin `int parent_dirfd` + `O_NOFOLLOW` + `~/.ssh`/`/etc` deny-list in `kira_diff_preview_t`; (c) reuse existing `kira_intent_gate_sign()` (HMAC-SHA256 + 350 ms arming in `kira_ambient_drop.h`) instead of `SHA256(k||m)`; (d) strip ANSI/Unicode BiDi in `unified_diff` (cap `4 KiB`); (e) reuse `kira_undo_wal.h` & `kira_clipboard_mime.h`.
- **Final Budget & KPIs:** `~520 LOC` trimmed (`-220 LOC` via reuse); `<=32 KiB` static arena (`0` `malloc`); `0/100` secret leak rate; `100%` TOCTOU & prompt-injection block rate.

---

## 3. Proposal `M1` — Linux 6.14–7.x `Kira-ScopeSeal`: Landlock ABI v7–v9, `MOUNT_ATTR_IDMAP` & `PIDFD_GET_INFO` (**78.5 / 100 — #3, 2/2 `BUILD_NEXT`**)

### Live 2025–2026 Cross-OS Evidence
- Landlock ABI v6–v9 ([Kernel Landlock API](https://docs.kernel.org/userspace-api/landlock.html), [Linux 7.0 Docs](https://docs.kernel.org/7.0/userspace-api/landlock.html), [LSS Oct 2026](https://landlock.io/talks/2026-10-08_landlock-lss.pdf)); ID-mapped mounts `MOUNT_ATTR_IDMAP` incl. 6.15 detached overlayfs ([Kernel Idmappings](https://docs.kernel.org/filesystems/idmappings.html), [Linux 6.15](https://kernelnewbies.org/Linux_6.15)); `PIDFD_GET_INFO` (`PIDFD_INFO_EXIT`/`COREDUMP`, [LWN 1020478](https://lwn.net/Articles/1020478/)); `BPF_PROG_TYPE_LSM` rejected for `CAP_BPF`+BTF/JIT RAM bloat ([Kernel BPF LSM](https://docs.kernel.org/bpf/prog_lsm.html)).

### Hardened Delta Plan (Post-Critic C1 + C2)
- **No Parallel Files:** Existing `kira_landlock.h` already ships ABI v6 and `kira_kabi612.c:343` already has `KIRA_PIDFD_GET_INFO`. Patch strictly the net-new delta (`~250 LOC` total): `kira_landlock.c` (+80 LOC ABI v7–v9 `LOG_NEW_EXEC_ON` debug + `LANDLOCK_ADD_RULE_QUIET`), `kira_ns.c` (+120 LOC fail-closed `MOUNT_ATTR_IDMAP` using `dirfd`+`RESOLVE_BENEATH` & `PIDFD_GET_USER_NAMESPACE` — saving `40–300 ms` `chown -R`), and `kira_kabi612.c` (+50 LOC zero-alloc 64 B crash ring).

---

## 4. Proposal `M3` — macOS XNU Coalitions & Metal 4 `MTLResidencySet` $\to$ Linux `dmem`/fdinfo Coalition (`Kira-CoalitionRes`) (**78.0 / 100 — #4, `BUILD_NEXT` / Surgical Salvage**)

### Live 2025–2026 Cross-OS Evidence
- XNU `COALITION_TYPE_RESOURCE` ([xnu `sys_coalition.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/sys_coalition.c)); macOS 15/26 TCC prompt fatigue & `FB24757092` 255-FD `tccd` exhaustion ([Apple Forums](https://developer.apple.com/forums/tags/screencapturekit), [`SCContentSharingPicker`](https://developer.apple.com/documentation/screencapturekit/sccontentsharingpicker)); Metal 4 `MTLResidencySet` (`requestResidency`/`endResidency`, [Apple Docs](https://developer.apple.com/documentation/metal/mtlresidencyset)); Linux 6.14 `dmem` cgroup controller ([Phoronix](https://www.phoronix.com/news/DMEM-cgroup-vRAM-Control)) & DRM `fdinfo` ([Kernel Docs](https://docs.kernel.org/gpu/drm-usage-stats.html)).

### Hardened Salvage Plan (Post-Critic C1 + C2)
- **High 4–8 GiB iGPU RAM Value (`>=30%` background VRAM reclaim), Trimmed:** Drop duplicate 128-slot grant ring & insecure 32-bit `pkg_sig_hash32` (reuse `kira_portal_fd.h` + 256-bit Ed25519 digest); remove `dmabuf_fds[64] × 32` (2,048-FD risk). Fold `~200–350 LOC` of `dmem.current`/`dmem.max` + `drm-client-id`-deduplicated `fdinfo` + `kira_res_end()` (`MADV_DONTNEED`/GEM purgeable) into `kira_cgroupv2.c` & Wave 29 `N68` `Kira-VisiTrim`.
