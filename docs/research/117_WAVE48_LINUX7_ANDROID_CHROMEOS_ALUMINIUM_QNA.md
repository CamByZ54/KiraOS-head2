# Study 117: Wave 48 Cross-OS Live-Internet Deep Research (Part B — Linux 7.0, Android 16/17, ChromeOS & Aluminium OS)

- **Date:** 2026-12-12
- **Target:** KiraOS `v0.1.0-alpha` (Pure ISO C11, 6-binary ELF `<= 4.000 MiB`, `0 B` new `.bss`, `0` new standalone `src/` `.c` files, GCC 15 + `_FORTIFY_SOURCE=3` + `-Wvla`)
- **Scope:** 4 Cross-OS Subsystems (`N219`–`N222`) + **Wave 48 Master 10-Agent Peer-Reward Scoreboard** (`N213`–`N222`, Mean: **84.90 / 100**).

## Wave 48 Master 10-Agent Scoreboard (`N213`–`N222`)

| Rank | ID | Subsystem | Domain | Host Merge Target (In-Place) | Score | Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: | :---: |
| **1** | **N221** | `Kira-CrOS-DLC-DMVerity-AtomicOTA` | ChromeOS | `src/pkg/kira_dlc.c` | **94 / 100** | `BUILD_NOW` |
| **2** | **N222** | `Kira-Aluminium-MultiDevice-Handoff` | Aluminium / Apple | `src/compositor/kira_w45_continuity.c` | **88 / 100** | `BUILD_NEXT` |
| **3** | **N213** | `Kira-Launchd-XPC-Activation` | macOS / Linux | `src/init/kira_svc.c` | **87 / 100** | `BUILD_NOW` |
| **4** | **N214** | `Kira-CoreSpotlight-Metadata` | macOS / Linux | `src/init/kira_fs_inotify.c` + `src/ai/kira_rag_index.c` | **86 / 100** | `BUILD_NOW` |
| **5** | **N215** | `Kira-iOS-AppIntents-Shortcuts` | iOS / macOS | `src/compositor/kira_action_registry.c` | **86 / 100** | `BUILD_NOW` |
| **6** | **N218** | `Kira-Metal-VideoToolbox-HWDec` | macOS / Linux | `src/compositor/kira_media.c` | **84 / 100** | `BUILD_NEXT` |
| **7** | **N219** | `Kira-Linux7-Wayland-ExplicitSync-Color` | Linux 6.19–7.0 | `src/compositor/kira_color_pipe.c` | **84 / 100** | `BUILD_NEXT` |
| **8** | **N216** | `Kira-Mac-EndpointSecurity` | macOS / Linux | `src/init/kira_tcc_audit.c` | **81 / 100** | `BUILD_NEXT` |
| **9** | **N220** | `Kira-Android16-PrivacySandbox-WorkProfile` | Android 15–17 | `src/runtime/android/kira_android_selinux.c` | **81 / 100** | `BUILD_NEXT` |
| **10** | **N217** | `Kira-iOS-StoreKit-ReceiptVerify` | iOS / macOS | `src/pkg/kira_prov_gate.c` | **78 / 100** | `BUILD_NEXT` |

---

## 1. `N219 Kira-Linux7-Wayland-ExplicitSync-Color` (R7 — **84/100**, `BUILD_NEXT`)

### Live 2025–2026 Upstream Status
- **Wayland `color-management-v1`:** `wayland-protocols` 1.47 (Dec 2025) added 64-bit `ready2` IDs, loosened `maxCLL`/`maxFALL`, `absolute_no_adaptation`, and `wp_image_description_reference_v1` ([Wayland Protocols 1.47](https://www.phoronix.com/news/Wayland-Protocols-1.47), [Wayland Explorer](https://wayland.app/protocols/color-management-v1)).
- **Wayland `fifo-v1` & `linux-drm-syncobj-v1`:** `fifo-v1` gates commits on refresh latching (`set_barrier`/`wait_barrier`, [Fifo Protocol](https://wayland.app/protocols/fifo-v1)); `linux-drm-syncobj-v1` requires paired `acquire < release` on shared timelines ([DRM Syncobj Protocol](https://wayland.app/protocols/linux-drm-syncobj-v1)).
- **Linux 6.19–7.0 DRM Color Pipeline & PipeWire:** Per-plane `drm_colorop` chains with atomic `TEST_ONLY` ([Linux 6.19 GPU Drivers](https://www.phoronix.com/news/Linux-6.19-Graphics-Drivers), [Kernel Color Pipeline Docs](https://docs.kernel.org/gpu/rfc/color_pipeline.html)), paired with PipeWire `SPA_META_VideoDamage` + `SPA_DATA_SyncObj` ([PipeWire SPA Buffers](https://docs.pipewire.org/group__spa__buffer.html)).

### Adversarial Self-Q&A
1. **Q: How does an unsignaled acquire fence stall the compositor repaint loop?**
   **A:** Use non-blocking `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE` + `eventfd`; skip latching a stalled surface past the refresh deadline (keep prior buffer on scanout) with a 250 ms eviction watchdog.
2. **Q: Why does HDR10/PQ clip on SDR panels?**
   **A:** Always probe `drm_colorop` with atomic `TEST_ONLY`; fall back to a BT.2390 Hermite roll-off knee anchored at `203 cd/m²` when HW offload fails or `src_peak > dst_max_nits`.
3. **Q: How does `fifo-v1` deadlock occluded windows?**
   **A:** Immediately clear `fifo_barrier` and signal pending release points when a surface is occluded or misses 2 consecutive vblanks.

### Clean-Room In-Place Design (`src/compositor/kira_color_pipe.c`, `~110 LOC`, `0 B` `.bss`)
- Per-surface `kira_sync_gate_t`, `kira_color_pipe_eval_commit()`, `kira_color_pipe_select_drm_op()`, and `kira_color_pipe_emit_pw_damage()`.

---

## 2. `N220 Kira-Android16-PrivacySandbox-WorkProfile` (R8 — **81/100**, `BUILD_NEXT`)

### Live 2025–2026 Verification
- Android 15–17 `USER_TYPE_PROFILE_PRIVATE` pairs `requestQuietModeEnabled(true)` (`stopUser`) with `FLAG_EVICT_CREDENTIAL_ENCRYPTION_KEY`, hides private apps from launcher/recents/Sharesheet, blocks cross-profile intents/clipboard, and **Android 17** blocks cross-profile `127.0.0.1` loopback ([AOSP Private Space](https://source.android.com/docs/security/features/private-space), [Android 15 Behavior Changes](https://developer.android.com/about/versions/15/behavior-changes-all), [Cross-Profile Data Sharing](https://bayton.org/android/android-enterprise-faq/cross-profile-data-sharing/)).
- Waydroid containers default to overlapping LXC `uidmap` (`100000:65536`) and single `/dev/binderfs` nodes ([Waydroid #1661](https://github.com/waydroid/waydroid/issues/1661)).

### Adversarial Self-Q&A
1. **Q: How do shared Binder and `127.0.0.1` leak cross-profile IPC?**
   **A:** Enforce per-profile `binderfs` instances, separate `netns` (or `nftables` `skuid` range drop on `lo`), and SELinux MLS category (`s0:c100+slot`).
2. **Q: How do clipboard/notifications/recents leak secrets when locked?**
   **A:** On lock, synchronously purge profile-owned Wayland clipboard offers, drop queued notifications, blank/evict compositor surfaces, and trigger `cgroup.freeze=1` + `keyctl(KEYCTL_REVOKE)`.
3. **Q: How to prevent LXC UID namespace collisions?**
   **A:** Assign disjoint 200,000-UID host strides (`200000u * (slot + 1)`) and forbid shared host bind-mounts outside an explicit one-way import broker.

### Clean-Room In-Place Design (`src/runtime/android/kira_android_selinux.c`, `<= 120 LOC`, `0 B` `.bss`)
- `kira_android_profile_t`, `kira_android_profile_init()`, `kira_android_profile_ipc_allowed()` (`BINDER|INTENT|CLIPBOARD|LOOPBACK`), and `kira_android_profile_set_locked()` emitting explicit `evict_flags_out`.

---

## 3. `N221 Kira-CrOS-DLC-DMVerity-AtomicOTA` (R9 — **94/100**, `BUILD_NOW`, #1 Overall)

### Live 2025–2026 Verification
- ChromeOS `dlcservice` stores stateful `dlc_{a,b}/dlc.img` while pinning `imageloader.json` (`image-sha256-hash`, `table-sha256-hash`, `pre-allocated-size`) inside the verified rootfs ([DLC Developer Guide](https://chromium.googlesource.com/chromiumos/platform2/+/HEAD/dlcservice/docs/developer.md), [imageloader/manifest.md](https://chromium.googlesource.com/chromiumos/platform2/+/master/imageloader/manifest.md)).
- `update_engine` updates DLCs atomically into the inactive A/B slot with chroot `postinstall` verification and post-boot `chromeos-setgoodkernel` + TPM rollback counters ([Chrome OS Update Process](https://chromium.googlesource.com/aosp/platform/system/update_engine/+/HEAD/README.md)).

### Adversarial Self-Q&A
1. **Q: How to prevent rollback to an older legitimately signed vulnerable DLC?**
   **A:** Pin `table_sha256`, `root_hash`, and `min_epoch` inside the `dm-verity`-protected rootfs (`/etc/kira/dlc/<id>.meta`) ([Chromium Verified Boot](https://www.chromium.org/chromium-os/chromiumos-design-docs/verified-boot/)).
2. **Q: How to eliminate SquashFS mount TOCTOU?**
   **A:** Open with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, `fstat` (`S_ISREG`, `st_uid == 0`, size cap), attach read-only `LOOP_SET_FD`, bind kernel `dm-verity` with rootfs-pinned `root_hash`, and mount `/dev/mapper/kira-dlc-<id>` directly.
3. **Q: How to prevent A/B slot mismatch after interrupted OTA?**
   **A:** Key `slot_a.img`/`slot_b.img` strictly to `/proc/cmdline` `kira.slot=a|b`, stage updates exclusively to `!active_slot`, verify `postinstall` hash pre-flip, and mark healthy only post-boot.

### Clean-Room In-Place Design (`src/pkg/kira_dlc.c`, `<= 115 LOC`, `0 B` `.bss`)
- Stack-owned `kira_dlc_meta_t`, `kira_dlc_mount_verified()`, `kira_dlc_stage_inactive()`, and `kira_dlc_evict_lru()` reusing `src/init/kira_dmverity.c`.

---

## 4. `N222 Kira-Aluminium-MultiDevice-Handoff` (R10 — **88/100**, `BUILD_NEXT`, #2 Overall)

### Live 2025–2026 Verification
- Google shipped **Googlebook OS** (codename Aluminium OS) on Oct 4, 2026 as an Android-native desktop OS ([Wikipedia](https://en.wikipedia.org/wiki/Googlebook_OS), [Starry Hope](https://www.starryhope.com/chromebooks/chromeos-android-merger-aluminium-os/)); Android Cross-Device Services & Apple Continuity rely on cloud-account pairing, with Apple Universal Clipboard allowing paired-device reads without explicit paste ([Apple Platform Security](https://support.apple.com/en-in/guide/security/secf78dbe639/web)) and June 2026 research flagging pre-auth AWDL/Quick Share surfaces ([arXiv 2606.26967](https://arxiv.org/html/2606.26967v1)).
- **FIDO2 CTAP 2.3** (Feb 2026) and **PXP 1.0** (July 2026) enable local-first QR + proximity encrypted exchange without mandatory cloud relays ([Yubico CTAP 2.3](https://developers.yubico.com/CTAP/CTAP2.3.html), [Corbado PXP](https://www.corbado.com/blog/proximity-exchange-protocol-pxp)).

### Adversarial Self-Q&A
1. **Q: How to defeat rogue mDNS spoofing on public Wi-Fi?**
   **A:** Pair out-of-band via QR (`X25519` pubkey + 16-byte `pair_nonce`), advertise only a 15-min rotating opaque `eid = HKDF(psk, epoch_15m)`, and drop peers failing mutual AEAD handshake pre-parse.
2. **Q: How to prevent silent Universal Clipboard exfiltration?**
   **A:** Use **pull-on-explicit-paste** (broadcast only encrypted 32-byte digest offer, require compositor-verified `Ctrl+V` paste token, hard-deny `kira/secret`/`x-kde-passwordManagerHint`, auto-zero after 15 s).
3. **Q: How to prevent stale handoff token replay?**
   **A:** Ephemeral DH session keys, `ttl_s <= 30`, strictly monotonic `seq > rx_high_seq`, and an 8-slot caller-owned nonce ring buffer.

### Clean-Room In-Place Design (`src/compositor/kira_w45_continuity.c`, `~110 LOC`, `0 B` `.bss`)
- Caller-owned `kira_handoff_ctx_t`, `kira_handoff_init_qr()`, `kira_handoff_auth_peer()`, `kira_handoff_seal_offer()`, and `kira_handoff_accept_paste()`.
