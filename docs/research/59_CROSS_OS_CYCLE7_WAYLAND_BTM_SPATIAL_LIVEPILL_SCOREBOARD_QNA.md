# Study 59 — Cross-OS Live Internet Deep Research Cycle 7 (Wave 20): Audited Proposals (`K2`, `K7`, `K3`, `K4`) & Full Dual-Critic Scoreboard

- **Date:** 2026-12-09
- **Target:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; zero 7th daemon; 4–8 GiB RAM laptop target; Linux `6.12.105+` LTS baseline)
- **Critics:** `C1` (Systems Security, Clean-Room & Anti-Over-Engineering) and `C2` (4–8 GiB Laptop Performance, Real-World UX & Live 6-Binary Codebase Fit).

---

## 1. Cross-Proposal Collisions Caught & Resolved at Synthesis

1. **`KUDS` Wire-Frame ID `6U` Collision (`K4` vs `K8`):** Both `K4` (`KIRA_UDS_FRAME_LIVE_PILL = 6U`) and `K8` (`KIRA_UDS_FRAME_DROP_CAPSULE = 6U`) claimed frame `6U`. With `K4` **REJECTED**, frames `6U` (`DROP_CAPSULE`) and `7U` (`INTENT_APPROVAL`) are cleanly reserved for `K8` and centralized in `include/kira_ipc.h`.
2. **`kira_vault.c` On-Disk Format Collision (`K4` vs `K6`):** `K4` mutated v1 `kira_vault_entry_t` incompatibly with `K6`'s v2 8-slot VMK header. `K4`'s `credset_digest` AAD concept (~40 LOC) is folded as an optional flag into `K6` `kira_vault` v2.
3. **Power/Sleep Contradiction (`K4` vs `K7`):** `K4`'s 1 Hz topbar timer redraw wakes the iGPU out of RC6/GFXOFF and defeats eDP PSR2 sleep, directly sabotaging `K7`'s 0%-idle GPU sleep gate.
4. **Live `Makefile` Cross-Binary Linking Gaps Verified by `C2`:** `kira_elf.c` is not yet linked in `kira-pkg` (`K5`); `kira_crypto.c` is not linked in `kira-compositor`/`kira-ai` (`K8`); `kira_ed25519.c` is not linked in `kira-init` (`K3`/`K6`); `kira_vault.c` is only linked in `kira-pkg`, not `kira-ctl` (`K4`/`K6`).

---

## 2. Detailed Audits of Remaining 4 Proposals (`K2`, `K7`, `K3`, `K4`)

### `#5` — `K2`: `KiraCap-SecCtx` (Wayland `security-context-v1` + `ext-image-copy-capture-v1` + PipeWire ACL)
- **Scores:** `C1 = 66`, `C2 = 71` -> **Mean = `68.5` (`BUILD_NEXT` — Split & Heavily Trimmed)**
- **Verified Sources:** [PipeWire Security Context](https://docs.pipewire.org/group__pw__security__context.html), [PipeWire Access Control](https://docs.pipewire.org/page_access.html), [Linux DMA-BUF API](https://docs.kernel.org/driver-api/dma-buf.html).
- **What Works:** Replacing deprecated `wlr-screencopy-v1` in `src/kira_wayland_screencopy.c` with `ext-image-copy-capture-v1` + `wp_security_context_manager_v1` + fail-closed `kira_drma_privacy_commit()` and GPU-side privacy redaction rects.
- **Fatal Flaws & Mandatory Cuts (~900–1,700 LOC cut):**
  - **Bogus PipeWire Server Ownership Claim:** `kira-compositor` is a Wayland compositor, NOT the PipeWire daemon; it cannot enforce `PW_PERM_R/W/X/M/L` `check_access` for external clients without bloating into a media broker.
  - **Missing Wayland Client Stack in `kira-run`:** Register `(listen_fd, close_fd, app_id, instance_id)` over existing `kira_ipc.c` `SCM_RIGHTS` instead of adding a Wayland client encoder to `kira-run`.
  - **DMA-BUF & Socket Hygiene:** Validate untrusted client DMA-BUF `width/height/stride/offset/modifier` before GPU blit; enforce `0700` dir ownership + `unlink()`-on-bind to stop `uid=1000` socket impersonation.
  - **Cut** `ext_image_copy_capture_cursor_session_v1` and the self-contradictory `kira-ai` 2 Hz live visual assist (keep one-shot redacted capture only).

### `#6` — `K7`: `KiraSpatialStrip` (Hybrid Scrollable Lanes + Overview + Q16.16 Spring + Damage Culling)
- **Scores:** `C1 = 38` (`REJECT`), `C2 = 76` (`BUILD_NEXT` Phase 1 only) -> **Mean = `57.0` (`DEFER / SALVAGE_PHASE1_ONLY`)**
- **Verified Sources:** [DRM/KMS Kernel Docs](https://docs.kernel.org/gpu/drm-kms.html), [Android SpringAnimation](https://developer.android.com/develop/ui/views/animations/spring-animation), [COSMIC Desktop](https://en.wikipedia.org/wiki/COSMIC_desktop).
- **Why the Full Proposal Failed Review:**
  - **Blatant Duplication:** Proposed a new 240-LOC `kira_damage_ring` despite live `include/kira_damage.h` v1.2.0 (`src/kira_damage.c`), `src/kira_anim.c`, `src/kira_gesture.c`, and `src/kira_snapzone.c` already shipping in `kira-compositor`.
  - **Capacity & Scope Explosion:** Assumed `8 × 16 × 3 = 384` window slots (colliding with `KIRA_WM_MAX_WINDOWS = 32`); full scrollable-lane + 6-state Overview rewrite is `~1,400–1,800` LOC (3× underestimated).
  - **C11 UB & Privacy Leak:** `kira_q16_mul()` right-shifted negative signed `int64_t` (implementation-defined) and risked signed overflow UB; Overview mode exposed `KIRA_SCRCPY_PRIVACY_VAULT` windows during screen sharing.
- **What to Salvage Later (~150–320 LOC):** Only the `FB_DAMAGE_CLIPS` DRM blob emitter + 0%-idle GPU vblank sleep gate wired into existing `src/kira_damage.c`, plus a UB-free `kira_spring_q16` + `reduced-motion` instant snap in `src/kira_anim.c`.

### `#7` — `K3`: `KiraBTM` (Signed Background-Task Registry) + `KiraDataVault` (Per-App UID Isolation)
- **Scores:** `C1 = 58`, `C2 = 54` -> **Mean = `56.0` (`DEFER` — `KiraBTM` ONLY; Permanently REJECT `KiraDataVault`)**
- **Verified Sources:** [Apple Managing Background Processes (`SMAppService`)](https://developer.apple.com/documentation/appkit/managing-ongoing-background-processes-in-your-mac), [Endpoint Security `ES_EVENT_TYPE_AUTH_OPEN`](https://developer.apple.com/documentation/endpointsecurity/es_event_type_auth_open), [Practical `openat2` on Linux](https://dev.to/lyraalishaikh/the-path-you-checked-is-not-the-file-you-opened-practical-openat2-on-linux-5h59).
- **Why `KiraDataVault` (`60000+N` Per-App UIDs) Is Permanently Rejected:**
  - Requires `CAP_SETUID`/`CAP_SETGID` on `kira-run` (glaring local-root privilege-escalation surface).
  - Breaks desktop Linux (`XDG_RUNTIME_DIR=/run/user/1000`, Wayland/PipeWire sockets, `file://` DnD) and duplicates Mesa shader/font caches per app (hundreds of MiB RAM/disk blowup on 4 GiB laptops).
  - Its `2770 kira-dl` `~/Downloads` workaround lets every vaulted browser read/delete every other browser's downloads, and Layer 2/3 duplicated shipped `kira_portal_fd.h` + `kira_landlock.h`.
- **What to Keep Later (`KiraBTM`, ~340–420 LOC in `kira-init` + `kira-ctl`):** Fail-closed `PENDING_APPROVAL` signed background registry (`17 KiB` static BSS), `cgroup.kill` revocation, mandatory **ELF-only** `fexecve()` (reject `#!` scripts), stripped `LD_*` env, and `SO_PEERCRED` `uid == 0` enforcement on `REFRESH_HASH`.

### `#8` — `K4`: `KiraLivePill` + `KiraCredSetGuard` (iOS 18/26 Live Activities & Secure Enclave)
- **Scores:** `C1 = 44` (`DEFER`), `C2 = 34` (`REJECT`) -> **Mean = `39.0` (`REJECT`)**
- **Verified Sources:** [Apple ActivityKit](https://developer.apple.com/documentation/activitykit), [Apple Live Activities HIG](https://developer.apple.com/design/human-interface-guidelines/live-activities).
- **Why Rejected:**
  - Classic mobile Dynamic-Island gimmick in a 32 px laptop topbar duplicating existing `kira_notify.c`, `kira_a2ui.c`, `kira_hud.c`, and `kira_dock.c`.
  - 1 Hz compositor timer ticks defeat eDP PSR2 / iGPU RC6 sleep.
  - Collided with `K8` (`6U`) and `K6` (`kira_vault.c`), misstated `Makefile` linking, and introduced `/proc/<pid>/cgroup` PID-reuse TOCTOU.
- **Sole Salvage:** Fold the ~40-LOC `credset_digest` AAD binding flag into `K6` `kira_vault` v2 when biometric/FIDO2 enrollment lands.

---

## 3. Complete Wave 20 Dual-Critic Scoreboard (`K1`–`K8`)

| Rank | ID | Cross-OS Source & Proposal | C1 (Sec/Bloat) | C2 (Perf/Fit) | Mean | Verdict | Trimmed LOC | Primary Decision & Mandatory Trim |
| :---: | :---: | :--- | :---: | :---: | :---: | :--- | :---: | :--- |
| **1** | **K5** | **Android:** `KiraTrainGuard` + `KiraElf16kGate` | 86 | 86 | **86.0** | **`BUILD_NOW`** | `~380–420` | Reuse `kira_txpkg.c` (cut dup `trains/`); `SO_PEERCRED` PID check on `READY=1`; ELF overflow guard. |
| **2** | **K6** | **ChromeOS:** `.kdlc` v2 `dm-verity` + Thermal SHM + Vault v2 | 77 | 88 | **82.5** | **`BUILD_NOW`** *(split)* | `~510–950` | `.kdlc` v2 (**`-EIO`, NEVER `restart_on_corruption`!**) + 4-state thermal SHM NOW; defer raw TPM2 DA & `/dev/hidraw` CTAP2. |
| **3** | **K8** | **Aluminium OS:** `KiraAmbientDrop` + `KiraIntentGate` | 83 | 79 | **81.0** | **`BUILD_NOW`** *(w/ fix)* | `~680–820` | **Hard-reject untrusted `text/uri-list` drops**; rotate `K_comp_ai` on `kira-ai` respawn; reuse `kira_ifc.c`; frames `6U`/`7U`. |
| **4** | **K1** | **Linux 6.12+:** `io_uring` + Landlock LTS Hardening | 74 | 84 | **79.0** | **`BUILD_NOW`** *(trimmed)* | `~160–360` | Cut Linux 6.15–7.4 UAPI boilerplate; reconcile with `kira_kabi612.c`; `io_uring_disabled=1`, `seccomp(-ENOSYS)`, `close_range`. |
| **5** | **K2** | **Wayland/PW:** `KiraCap-SecCtx` Zero-Copy Capture | 66 | 71 | **68.5** | **`BUILD_NEXT`** | `~650–1,100` | Cut bogus PipeWire server ACL claim, cursor session & 2 Hz AI assist; use `kira_ipc` `SCM_RIGHTS` + DMA-BUF bounds check. |
| **6** | **K7** | **Aluminium OS:** `KiraSpatialStrip` + Spring + Damage | 38 | 76 | **57.0** | **`DEFER`** *(salvage Ph1)* | `~150–320` | Reject WM rewrite (dup `kira_damage.h`, UB in `q16_mul`, Overview privacy leak); salvage `FB_DAMAGE_CLIPS` + 0%-idle GPU sleep only. |
| **7** | **K3** | **macOS:** `KiraBTM` + `KiraDataVault` | 58 | 54 | **56.0** | **`DEFER`** *(BTM only)* | `~340–420` | **REJECT `KiraDataVault`** (`CAP_SETUID` privesc + desktop breakage); defer `KiraBTM` w/ ELF-only `fexecve` + stripped `LD_*`. |
| **8** | **K4** | **iOS:** `KiraLivePill` + `KiraCredSetGuard` | 44 | 34 | **39.0** | **`REJECT`** | `0` *(40 in K6)* | Reject mobile Dynamic-Island gimmick (1 Hz GPU wake, `6U`/vault collisions); fold 40-LOC `credset_digest` AAD into `K6` later. |
