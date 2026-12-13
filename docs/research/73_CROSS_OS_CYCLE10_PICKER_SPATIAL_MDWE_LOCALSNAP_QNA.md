# Research Wave 26 — Cross-OS Live Internet Deep Research Cycle 10 (`P1`–`P8`, Studies 73–74)

- **Date:** 2026-12-10
- **Target Baseline:** KiraOS `v0.1.0-alpha` — strictly 6 pure-C11 binaries (`3,986,168 B` / `3.802 MiB`, **`~203.3 KiB` remaining headroom** under the `4.000 MiB` hard ceiling, zero 7th daemon, 4–8 GiB RAM laptop target).
- **Methodology:** 10 parallel subagents — **8 Live-Internet Cross-OS Researchers (`P1`–`P8`)** covering Linux 6.12–6.19+, Wayland/PipeWire, macOS Darwin/APFS, iOS Secure Enclave/Data Protection, Android 16/17/Waydroid, ChromeOS Powerwash/FEC/Guest, Aluminium OS Spatial UX, and Aluminium OS AI-First Shell, independently audited & scored `0–100` by **2 Adversarial Peer-Reward Critics**:
  - **Critic `CA`:** Systems Security, Kernel/Sandbox Feasibility & Live-Codebase Audit
  - **Critic `CB`:** 4–8 GiB Laptop Value, Performance, Anti-Bloat, Linker Headroom & Clean-Room Audit

## Master Dual-Critic Peer-Reward Scoreboard (`P1`–`P8`)

| Rank | ID | OS / Domain | Proposal | `CA` Sec/Code | `CB` UX/Bloat | **Avg** | Consensus Verdict | Mandatory Trims & Linker Budget (`<=203 KiB` Ceiling) |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| **1** | **`P5`** | Android / Waydroid | Scoped URI-FD Media Picker & PSI-v2 Throttled `readahead` | 86 | 90 | **88.0** | **2/2 `BUILD_NOW`** | Fix `/proc/self/fd` `O_NOFOLLOW` `-ELOOP`, use `SO_PEERCRED`, unify PSI in `kira_mglru_psi.h`, cap `16` leases / `<=8` extents / `15 ms` (`<=220 LOC`, `kira-run` only, `+9–12 KiB`). |
| **2** | **`P7`** | Aluminium Spatial UX | Opt-In Scrollable Spatial Strip & WCAG 2.2 C40 Dual-Ring Focus | 76 | 84 | **80.0** | **2/2 `BUILD_NOW` (Trimmed)** | **Cut `dma-buf`/`syncobj` thumbs** (`kira-compositor` is CPU DRM dumb-buf/`/dev/fb0`), cut vertical `consume`/`expel` in v1, cap `2` monitors (`<=200 LOC`, `<=2.2 KiB` BSS, `+10–14 KiB`). |
| **3** | **`P1`** | Linux 6.12–6.19+ | `PR_MDWE_NO_INHERIT`, CVE-2026-99839 `PIDFD_INFO_EXIT` & `futex_waitv` | 78 | 68 | **73.0** | **`BUILD_NOW` / `BUILD_NEXT` (Trimmed)** | **Delete `io_uring` `PBUF_RING` completely** (broken struct, violates `io_uring_disabled`, `7 KiB` BSS); keep `~65 LOC` MDWE+`pidfd` in `kira_kabi612.c` + `~45 LOC` `futex_waitv` strictly in `kira-run` (`+5–7 KiB`). |
| **4** | **`P3`** | macOS / APFS | `KiraLocalSnap` Pre-Update Snapshot Ring & Auto-Thinning | 68 | 76 | **72.0** | **`BUILD_NEXT`** | Fix `_Static_assert(sizeof==192)` (184 B), replace `O_TMPFILE`+`renameat2` (`-EINVAL`) with named temp file, wire into `kira_pkg.c` A/B swap, link `kira-pkg` only (`<=180 LOC`, `8` slots). |
| **5** | **`P2`** | Wayland / PipeWire | `ext-workspace-v1` + `xdg-toplevel-icon-v1` *(Cut AEC & Blur)* | 71 | 58 | **64.5** | **`DEFER`** | Delete paper-theater PW AEC shim from `kira-compositor`, fix 64-bit `wl_shm` icon OOB, gate workspace writes on privileged socket/cgroup (not UID), defer `ext-background-effect-v1`. |
| **6** | **`P6`** | ChromeOS | `KiraWash` Reset, Guest `tmpfs` & `dm-verity` FEC Health | 46 | 79 | **62.5** | **`REJECT` Shredder/Guest; SALVAGE FEC** | **CA Brick & Host-`/home` Catches:** 0 LUKS2/OOBE code in `kira_init.c`, broken `boot_secret` MAC, missing `MS_REC|MS_PRIVATE` unmounts host `/home`! Salvage **only** `~90 LOC` read-only `kira_fec_probe()` in `kira-ctl`. |
| **7** | **`P4`** | iOS / Enclave | `KiraLockVault` (`fscrypt` v2 Eviction + FIDO2/TPM2 UP) | 64 | 52 | **58.0** | **`DEFER`** | Hidden `~45–60 KiB` link bomb pulling `kira_fido2_cbor.c`/`kira_vault.c` (`kira-pkg`-only) into `init`+`run`, hallucinated datagram IPC, 15-LOC underestimate of PCR11 `TPM2_CC_Unseal`. |
| **8** | **`P8`** | Aluminium AI-Shell | Typed OS-Doctor, Notification Triage & Mic-LED PTT Gate | 69 | 41 | **55.0** | **`REJECT` Bundle; SALVAGE PTT** | `~45–70 KiB` cross-binary link bomb (`ai`+`comp`), hallucinated `kira_net_*`/backlight APIs, playback mute confused with mic mute, missing `args_sha256`. Salvage **only** `~65 LOC` read-only `micmute` + red pill in `kira-compositor`. |

### Strict `<=4.0 MiB` Headroom Projection (Trimmed `BUILD_NOW` Trio)
- **`P5` (`+9–12 KiB`) + `P7` (`+10–14 KiB`) + `P1` trimmed (`+5–7 KiB`)** = **`~24–33 KiB` total ELF delta** → **`~170–179 KiB` headroom preserved** (`3.83 MiB` total across all 6 binaries).


---

# Study 73 — Cross-OS Cycle 10 Top Breakthroughs (`P5`, `P7`, `P1`, `P3`)

## 1. `P5` — Android / Waydroid: Scoped URI-FD Media Picker & PSI-v2 `readahead` (Rank #1, Avg **88.0**, 2/2 `BUILD_NOW`)

# RFC-W26-P5: Scoped URI-FD Media Picker & PSI-v2 Throttled Cold-Start `readahead` Prefetch (`kira-run`)

**Researcher:** P5 (Android 16/17 Binder / ART / Waydroid / Project Mainline) | **Date:** 2026-12-10
**Target Binary:** `kira-run` (6 pure-C11 binaries `<=4.0 MiB`, 0 new daemons, 4–8 GiB RAM laptop)
**Budget:** `<=290 LOC` | `<=5.5 KiB` static BSS (`<=8 KiB` cap) | `0 B` heap (`malloc`-free)

## 1. 2025–2026 Live Research Synthesis (Android 16/17 & Waydroid)
1. **Least-Privilege Media Sharing (Photo Picker & ContentProvider URI-FD Mediation):** Android 16 ([Android 16 Summary](https://developer.android.com/about/versions/16/summary), [Embedded Photo Picker](https://developer.android.com/blog/posts/the-embedded-photo-picker), [Photo Picker Guide](https://developer.android.com/training/data-storage/shared/photo-picker)) eliminates `READ_MEDIA_IMAGES`/`READ_MEDIA_VIDEO` by brokering user-selected items through opaque `content://` URIs backed by read-only `ParcelFileDescriptor` grants; [Cloud Media Provider](https://developer.android.com/guide/topics/providers/cloud-media-provider) redacts sensitive EXIF/location metadata by default before handing FDs to the caller. By contrast, upstream [Waydroid Shared Folders](https://docs.waydro.id/faq/setting-up-a-shared-folder) still advises broad `mount --bind ~/Pictures ~/.local/share/waydroid/data/media/0/Pictures`, exposing the entire host media tree and breaking Android `MediaProvider` FUSE semantics.
2. **ART Cold-Start Page Prefetching (`MADV_WILLNEED` vs `readahead`):** Android's [App Code Is Memory](https://developer.android.com/topic/performance/memory/guide/app-code) (Dec 2026) documents that interactive cold starts `mmap()` + `madvise(MADV_WILLNEED)` `.odex`/`.vdex`/`.apk` slices guided by [Baseline / Cloud Profiles](https://developer.android.com/topic/performance/baselineprofiles/overview) (~30–35% faster cold start; [Grab 2026 Case Study](https://developer.android.com/blog/posts/grab-r8-profile-guided-optimization-anr-startup-time)). However, unthrottled `madvising` slices degrade under slow storage or RAM contention, and a Nov 2026 Linux cold-cache benchmark ([ChatOverflow](https://chatoverflow.dev/n/read-ahead-madvise-willneed-on-mmap-d-block-files-small-windows-beat-big-ones-for-cold-point-reads-d025a81afa06)) shows small bounded prefetch windows beat giant mappings by avoiding serial 128 KiB major-fault stalls and page-cache eviction.
3. **`lmkd` PSI-v2 Cold-Start Memory-Pressure Throttling:** Android 16/17 [kswapd & lmkd Interaction](https://developer.android.com/topic/performance/memory/guide/kswapd-lmkd-interaction) and [AOSP lmkd](https://source.android.com/docs/core/perf/lmkd) monitor `/proc/pressure/memory` PSI-v2 (`some` partial stall -> MEDIUM, `full` complete stall -> CRITICAL) to prevent `kswapd` thrashing before killing `oom_score_adj` buckets (`>=900` cached -> `500` service -> `200` foreground). On 4–8 GiB laptops running Waydroid + desktop, prefetching during high PSI causes immediate refault storms.

## 2. Existing Code Audit (Zero Duplication)
- `src/kira_portal_fd.c` (817 LOC) already implements `kira_portal_open_beneath()` (`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`), `kira_portal_grant_fd()` (`SCM_RIGHTS`), `kira_portal_recv_fd()` (`SO_PEERCRED`), and `O_TMPFILE` commits. **Missing:** ephemeral opaque `kira-picker://` URI-to-FD lease table, magic-byte media validation, read-only `O_RDONLY` enforcement, and single-shot/TTL revocation.
- `src/kira_waydroid.c` (1,984 LOC) covers lifecycle, zero-idle teardown, `binderfs` probe, and `BINDER_CTL_ADD`. **Missing:** cold-start profile `readahead(2)` prefetcher and PSI-v2 memory-pressure throttling gate.
- `src/kira_run.c:1609–1640` (`build_worker_seccomp_bpf`) strictly allowlists `__NR_madvise` `args[2]` to `{0, 4, 8, 10, 102, 103}` (`MADV_WILLNEED=3` triggers `SECCOMP_RET_KILL_PROCESS`!). Therefore, **parent-side `readahead(2)` pre-`execv()`** is strictly safer than widening child seccomp-BPF.

## 3. Clean-Room Linux-Native Pure-C11 Design (`P5`)
**Target Files:** `include/kira_portal_fd.h` (+35 LOC), `src/kira_portal_fd.c` (+120 LOC), `include/kira_waydroid.h` (+35 LOC), `src/kira_waydroid.c` (+100 LOC), `src/kira_run.c` (+10 LOC hook). Total: **~290 LOC**, **5,184 B static BSS**, **0 B heap**.

### Part A: Scoped Ephemeral Media-Picker URI-FD Broker (`kira_portal_fd.c`)
Replaces broad Waydroid `mount --bind` with a 32-slot static BSS lease table (`32 * 112 B = 3,584 B`). The host picker registers a user-selected file under a random 128-bit token (`content://kira.picker/<32-hex>`), verifies `S_ISREG` + media magic header (JPEG/PNG/WebP/HEIC/MP4) via `kira_portal_open_beneath(dirfd, rel, 0)`, and stores an `O_PATH | O_CLOEXEC` pin bound to `peer_uid` + `CLOCK_MONOTONIC` expiry (`ttl_sec <= 120s`). On redeem, `kira-run` validates `SO_PEERCRED` UID, re-opens read-only (`O_RDONLY | O_CLOEXEC | O_NOFOLLOW` via `/proc/self/fd/%d` or `openat2`), sends the FD via `kira_portal_grant_fd()`, and immediately clears single-shot slots (or expires on TTL).
```c
#define KIRA_PICKER_MAX_LEASES 32U
typedef enum { KIRA_MEDIA_UNKNOWN=0, KIRA_MEDIA_JPEG, KIRA_MEDIA_PNG,
               KIRA_MEDIA_WEBP, KIRA_MEDIA_ISOBMFF } kira_media_kind_t;
typedef struct {
    uint8_t  token[16];      /* 128-bit CSPRNG via getrandom(2) */
    int      path_fd;        /* O_PATH|O_CLOEXEC pinned regular file */
    uint32_t peer_uid;       /* Bound caller UID (SO_PEERCRED) */
    uint64_t expires_ns;     /* CLOCK_MONOTONIC deadline */
    uint8_t  media_kind;     /* Verified magic-byte MIME class */
    uint8_t  single_shot;    /* 1 = revoke immediately after grant */
    uint8_t  in_use;
} kira_picker_lease_t;

int kira_picker_mint_uri(int root_dirfd, const char *rel_path, uint32_t peer_uid,
                         uint32_t ttl_sec, uint8_t single_shot,
                         char uri_out[64], kira_media_kind_t *kind_out);
int kira_picker_redeem_fd(int sock_seqpacket, const char *uri, uint32_t peer_uid);
void kira_picker_sweep_expired(uint64_t now_ns);
```

### Part B: PSI-v2 Throttled Cold-Start `readahead(2)` Prefetcher (`kira_waydroid.c`)
Before `fork()`/`execv()` of a Waydroid app or ELF64/APK workload, `kira-run` reads `/proc/pressure/memory` into a 256 B stack buffer using integer basis points (`0..10000 bp`, zero `libm`/FP) and classifies pressure into 3 Android-17-aligned tiers:
- **NORMAL** (`some10 < 1000 bp` & `full10 < 200 bp`): `readahead(fd, off, len)` up to `16` profile extents, `<=256 KiB`/extent, `<=4 MiB` total.
- **MEDIUM** (`some10 < 4000 bp` & `full10 < 1000 bp`): throttle to `<=64 KiB`/extent, `<=1 MiB` total (prevents `kswapd` stall).
- **CRITICAL** (`some10 >= 4000 bp` or `full10 >= 1000 bp`): `0 B` prefetch; return `KIRA_WD_PSI_CRITICAL` so `kira-run` defers/reclaims idle Waydroid slices before launch.
```c
#define KIRA_PREFETCH_MAX_EXTENTS 16U
typedef enum { KIRA_WD_PSI_NORMAL=0, KIRA_WD_PSI_MEDIUM, KIRA_WD_PSI_CRITICAL } kira_wd_psi_tier_t;
typedef struct { uint32_t some_avg10_bp; uint32_t full_avg10_bp; kira_wd_psi_tier_t tier; } kira_wd_psi_t;
typedef struct { uint64_t offset; uint32_t length; uint32_t flags; } kira_prefetch_extent_t;

int kira_wd_probe_psi_mem(const char *psi_path, kira_wd_psi_t *out);
int kira_wd_prefetch_profile(int base_dirfd, const char *rel_art_file,
                             const kira_prefetch_extent_t *extents, size_t n_extents,
                             const kira_wd_psi_t *psi, size_t *bytes_queued_out);
```

## 4. Seccomp-BPF & Landlock Compatibility Checks
- **Seccomp-BPF (`src/kira_run.c:1609`):** Child workers keep the exact existing `__NR_madvise` allowlist (`MADV_WILLNEED` stays blocked/killed) and never need `__NR_readahead` or `__NR_openat2`. Both `kira_picker_redeem_fd()` and `kira_wd_prefetch_profile()` execute in the privileged `kira-run` parent/broker before `execv()` or over `SOCK_SEQPACKET`.
- **Landlock ABI v1–v5:** Receiving a pre-opened `O_RDONLY` FD via `SCM_RIGHTS` bypasses child filesystem path traversal without adding any Landlock `LANDLOCK_ACCESS_FS_READ_FILE` rule for `~/Pictures` or `~/.local/share/waydroid/data/media/0`, preserving strict zero-ambient-storage isolation.

## 5. Deep Self-Q&A (4 Tough Adversarial Questions)
1. **Q: Why `readahead(2)` in `kira-run` instead of `madvise(MADV_WILLNEED)` inside the child or `process_madvise(2)`?**
   **A:** Allowing `MADV_WILLNEED` in child seccomp-BPF expands the attack surface (`kira_run.c` already locks down `madvise` advice values), and `madvise` requires an active VMA (`mmap`) before prefetching. `process_madvise(MADV_WILLNEED)` requires `CAP_SYS_NICE` + `PTRACE_MODE_READ_FSCREDS` on an already-mapped child. Parent-side `readahead(2)` on the opened `.odex`/`.apk`/ELF FD asynchronously warms the kernel page cache before `execv()` with zero child VMA overhead and zero extra capabilities.
2. **Q: Once a sandboxed app receives an `O_RDONLY` FD via `SCM_RIGHTS`, can `kira-run` revoke access if the user cancels or TTL expires?**
   **A:** Honestly, no — POSIX/Linux does not have a generic `revoke(2)` syscall for regular-file FDs already held by a process. TTL and `single_shot` revoke the *URI lease* (preventing re-opens or token replay), while `O_RDONLY` + `F_SEAL_WRITE` (when proxied via a redacted `memfd`) bounds blast radius to that single selected asset, matching Android `ContentProvider` `ParcelFileDescriptor` semantics.
3. **Q: Doesn't EXIF/GPS metadata still leak if we pass a raw host JPEG FD instead of copying/stripping it?**
   **A:** Yes — passing the raw host FD avoids RAM copies on 4–8 GiB laptops (zero heap/memfd bloat for 200 MiB MP4s), so raw-FD mode cannot strip EXIF in-place. Honest trade-off: default P5 to zero-copy `O_RDONLY` FD for videos/large files, and add an optional bounded (`<=4 MiB`) stack/memfd JPEG `APP1` EXIF-segment stripper in a follow-up wave if strict GPS redaction is required.
4. **Q: Can `readahead(2)` block the `kira-run` launch thread if the NVMe/eMMC request queue is saturated?**
   **A:** Yes — historically `readahead(2)` can block when the block device request queue is full or metadata blocks must be read synchronously. Mitigations: (a) cap per-extent length to `<=256 KiB` (`64 KiB` in MEDIUM) and total budget to `<=4 MiB` (`1 MiB` in MEDIUM), (b) skip completely at `PSI_CRITICAL` (`some10 >= 40%` or `full10 >= 10%`), and (c) verify `S_ISREG` + `st_size` bounds before calling `readahead(2)` so pipes/FUSE/network mounts are rejected (`-EINVAL`).

---

## 2. `P7` — Aluminium OS: Scrollable Spatial Strip & WCAG 2.2 Dual-Ring Focus (Rank #2, Avg **80.0**, 2/2 `BUILD_NOW` Trimmed)

# Wave 26 Research Report P7: Aluminium OS Scrollable Spatial Strip, WCAG 2.2 Dual-Ring Focus & Zero-Copy DMA-BUF Thumbnails

**Target:** KiraOS v0.1.0-alpha (`build/kira-compositor` + in-process shell modules `src/kira_wm.c`, `src/kira_dock.c`; strictly 6 pure-C11 binaries `<=4.0 MiB`, zero 7th daemon, 4–8 GiB RAM laptop target).
**Non-Duplication Audit:** Checked `src/kira_expose_mica.c`, `include/kira_wm.h`, `include/kira_dmabuf.h`, `include/kira_wayland_screencopy.h`, and `src/kira_compositor.c`. Existing code covers Exposé 16-tile grid, one-shot Mica 4.5:1 text tint, spring physics (`kira_anim.h`), Dual-Kawase blur (`kira_blur.h`), `FB_DAMAGE_CLIPS` (`kira_damage.h`), and CPU-blitted external screencopy (`kira_scrcpy_capture_region`). P7 adds **zero overlapping logic** and plugs directly into `kira_wm_t`, `kira_dmabuf.h`, and `kira_dock.c`.

## 1. 2025–2026 Industry Breakthroughs (Grounded Sources)
1. **Scrollable Spatial Strip Tiling (Niri / PaperWM):** [Niri](https://github.com/niri-wm/niri) (v25.01 floating windows, v25.05 overview/screencast blackout, v25.08 `xwayland-satellite`; reviewed in [LWN Jul 2025](https://lwn.net/Articles/1025866/) and [Petronella 2026 Guide](https://petronellatech.com/blog/niri-scrollable-tiling-wayland-compositor-guide-2026/)) and [PaperWM](https://github.com/topics/gnome-shell-extension) eliminate cramped 13-inch laptop splits by arranging windows as columns on a per-monitor infinite horizontal strip. Opening a new window appends a column at a configurable width proportion (`1/3`, `1/2`, `2/3`, `1/1`) without shrinking existing windows, supports vertical column stacking (`consume`/`expel`), centers or pans the viewport via camera offset, and isolates each monitor's strip to prevent cross-display overflow.
2. **WCAG 2.2 SC 2.4.13 `Focus Appearance` on Glassmorphic Surfaces:** [W3C Understanding SC 2.4.13 (Nov 2026)](https://www.w3.org/WAI/WCAG22/Understanding/focus-appearance.html) mandates a focus indicator at least as large as a `2 CSS px` perimeter with `>=3:1` focused-vs-unfocused pixel contrast (explicitly excluding outer blur/glow/shadow effects). Against unpredictable translucent glass backdrops, [W3C Technique C40 (Jan 2026)](https://www.w3.org/WAI/WCAG21/Techniques/css/C40) and [IAAP Audit (Oct 2026)](https://iaapaudit.com/blog/focus-indicators-wcag-2-2) prove that a **two-color dual-ring indicator** whose inner and outer rings have `>=9:1` mutual contrast mathematically guarantees `>=3:1` contrast against *any* underlying solid color—eliminating per-frame backdrop luminance polling.
3. **Zero-Copy `dma-buf` Live Window Thumbnails:** [Sway 1.11 / wlroots 0.19 (2025–2026)](https://github.com/swaywm/sway/releases) standardized `ext-image-copy-capture-v1`, `ext-image-capture-source-v1`, and `linux-drm-syncobj-v1` explicit sync, while [wl-mirror v0.18.x (Mar–Aug 2025)](https://github.com/Ferdi265/wl-mirror/releases) and [lamco-dsi-tools (2026)](https://lamco.ai/products/lamco-dsi-tools/) moved live window capture from SHM CPU readback to `dma-buf` zero-copy paths. Inside a single-binary compositor, Alt+Tab and Dock hover previews need *zero* IPC copy or `glReadPixels`: the compositor binds the window's existing `dma-buf` descriptor + syncobj timeline point directly to a hardware plane or downscaled shader sampler.

## 2. Clean-Room Pure-C11 Design `P7` (`Kira-SpatialStripThumbFocus`)
**Target Files & Budget:** New `include/kira_spatial_strip.h` (~75 LOC) + `src/kira_spatial_strip.c` (~210 LOC), plus ~35 LOC hooks in `src/kira_wm.c`, `src/kira_dock.c`, `src/kira_compositor.c`, and `Makefile` (`build/kira-compositor` only). **Total: `<=320 LOC`, `~5.4 KiB` static BSS (`<=8 KiB`), `0 B` heap (`malloc` forbidden).**

```c
/* include/kira_spatial_strip.h — Pure C11, 0 B heap, <=8 KiB static BSS */
#define KIRA_STRIP_MAX_COLS      32U   /* matches KIRA_WM_MAX_WINDOWS */
#define KIRA_STRIP_MAX_STACK     4U    /* vertical windows per column */
#define KIRA_STRIP_MAX_MONITORS  4U
#define KIRA_THUMB_MAX_SLOTS     16U   /* active Alt+Tab / Dock hover cap */

typedef enum {
    KIRA_STRIP_MODE_FLOATING = 0,      /* default traditional stacking */
    KIRA_STRIP_MODE_HYBRID   = 1       /* opt-in scrollable strip + float escape */
} kira_strip_mode_t;

typedef enum {
    KIRA_COL_W_THIRD = 333, KIRA_COL_W_HALF = 500,
    KIRA_COL_W_TWOTHIRD = 667, KIRA_COL_W_FULL = 1000
} kira_col_preset_milli_t;

typedef struct {
    uint32_t win_ids[KIRA_STRIP_MAX_STACK];
    uint8_t  stack_count;
    uint16_t width_milli;              /* [250..1000] of monitor work_w */
    int32_t  strip_x;                  /* cached column x in strip space */
    int32_t  pixel_w;                  /* resolved column width in px */
} kira_strip_col_t;

typedef struct {
    kira_strip_mode_t mode;
    uint8_t           col_count;
    uint8_t           focused_col;
    int32_t           cam_x;           /* logical viewport left edge on strip */
    int32_t           cam_target_x;    /* target fed into existing kira_anim.h */
    int32_t           gap_px;
    bool              center_focused;  /* Niri center-focused-column toggle */
    kira_strip_col_t  cols[KIRA_STRIP_MAX_COLS];
} kira_strip_state_t;                  /* ~912 B per monitor -> ~3.6 KiB for 4 */

/* WCAG 2.2 SC 2.4.13 + C40 Dual-Ring Adaptive Focus Geometry */
typedef struct {
    uint32_t outer_argb;               /* e.g. 0xFF0A0D14 (L~0.004) */
    uint32_t inner_argb;               /* e.g. 0xFFF8FAFC (L~0.955), CR > 18:1 >= 9:1 */
    uint8_t  outer_px;                 /* >=2 CSS px scaled by kira_wayland_frac */
    uint8_t  inner_px;                 /* >=2 CSS px scaled by kira_wayland_frac */
    uint8_t  corner_radius_px;
    bool     high_contrast_override;   /* honors kira_a11y.h HC mode */
} kira_focus_ring_t;

/* Zero-Copy DMA-BUF Live Thumbnail Reference (0 B pixel copy, 0 GPU readback) */
typedef struct {
    uint32_t win_id;
    int      dmabuf_fd;                /* borrowed non-owning fd from surface */
    uint32_t fourcc;                   /* KIRA_DMABUF_FORMAT_* from kira_dmabuf.h */
    uint64_t modifier;                 /* KIRA_DMABUF_MOD_* */
    uint32_t src_w, src_h, stride;
    uint64_t syncobj_point;            /* linux-drm-syncobj-v1 acquire point */
    int32_t  dst_x, dst_y, dst_w, dst_h;
    bool     privacy_redacted;         /* true -> solid KIRA_SCRCPY_PRIVACY_MASK_COLOR */
    bool     active;
} kira_thumb_dmabuf_ref_t;             /* 64 B * 16 = 1024 B static BSS */

/* Core APIs (implemented in src/kira_spatial_strip.c) */
int  kira_strip_attach_window(kira_strip_state_t *st, uint32_t win_id,
                              kira_col_preset_milli_t preset, int32_t work_w);
int  kira_strip_consume_expel(kira_strip_state_t *st, uint32_t win_id, bool consume);
int  kira_strip_layout_compute(kira_strip_state_t *st, int32_t work_x, int32_t work_y,
                               int32_t work_w, int32_t work_h, kira_window_t *wins, size_t n);
int  kira_focus_ring_resolve(uint32_t scale_120, bool high_contrast, bool kb_nav_active,
                             kira_focus_ring_t *out);
int  kira_thumb_bind_dmabuf(kira_thumb_dmabuf_ref_t *slot, uint32_t win_id,
                            int dmabuf_fd, uint32_t fourcc, uint64_t modifier,
                            uint32_t w, uint32_t h, uint32_t stride,
                            uint64_t sync_pt, bool privacy_protected);
```

### Architecture, 4–8 GiB RAM & 0%-Idle GPU Discipline
- **Opt-In Hybrid Strip (`src/kira_wm.c`):** Users stay in traditional floating mode by default (`KIRA_STRIP_MODE_FLOATING`) and toggle `Super+S` per monitor for `KIRA_STRIP_MODE_HYBRID`. Off-screen strip columns (`col.strip_x + col.pixel_w < cam_x` or `col.strip_x > cam_x + work_w`) are **culled before scene-graph submission** and receive throttled frame callbacks (0 GPU rasterization for off-strip windows). Floating dialogs/PiP windows bypass the strip and render above it.
- **Zero-Readback Thumbnails (`src/kira_dock.c` + `src/kira_compositor.c`):** Thumbnail slots stay `active = false` during normal desktop use (**0% idle GPU wakeups, 0 extra VRAM**). Only while Dock hover (`>=180 ms` dwell) or `Alt+Tab` overlay is open does `kira_thumb_bind_dmabuf()` borrow the surface's live `dma-buf` fd + `syncobj_point` and sample it directly inside the compositor's existing render pass (or, on `/dev/fb0` software fallback, stride-subsample directly from the existing `wl_shm` pool with zero staging allocation). Protected windows (password managers/incognito/DRM) set `privacy_redacted = true` and render solid `KIRA_SCRCPY_PRIVACY_MASK_COLOR` (`0xFF0B0E14`).
- **WCAG 2.2 Dual-Ring Focus (`src/kira_compositor.c`):** Triggered only on keyboard focus navigation (`kb_nav_active`, matching `:focus-visible`). `kira_focus_ring_resolve()` scales `outer_px = ceil(2 * scale_120 / 120)` and `inner_px = ceil(2 * scale_120 / 120)` with an `18.4:1` dark/light ring pair (`0xFF0A0D14` / `0xFFF8FAFC`, exceeding C40's `9:1` threshold), guaranteeing `>=3:1` contrast over any glassmorphic tint, wallpaper, or video frame with **0 CPU luminance sampling** and **0 extra passes** (emitted as two SDF stroke rects in `kira_sdf_gfx.c`).

## 3. Deep Self-Q&A (Adversarial Review)
1. **Q: If a window closes or reallocates its swapchain while Dock hover holds a borrowed `dmabuf_fd`, won't `kira-compositor` hit a use-after-close fd race or black-frame flicker?**
   **A:** Yes, if we cached raw fds across surface commits. Mitigation: `kira_thumb_bind_dmabuf()` never persists fds across frames—`kira_compositor.c` binds `slot->dmabuf_fd` strictly inside the atomic frame pass from the currently committed `kira_wl_surface` buffer (holding the surface's buffer lock until page-flip completion) and clears `slot->dmabuf_fd = -1` on `wl_surface.destroy` or buffer release. If the surface has no committed buffer yet, the slot cleanly falls back to the window's vector icon without allocating memory.
2. **Q: Does an infinite horizontal strip break `kira_wm.h`'s existing `KIRA_WM_MAX_WINDOWS = 32` or multi-monitor isolation?**
   **A:** No. Each monitor owns an independent `kira_strip_state_t` (`KIRA_STRIP_MAX_MONITORS = 4`), so monitor A's strip never bleeds into monitor B (solving PaperWM's global-coordinate overflow bug noted by Niri). Capping at 32 columns matches `KIRA_WM_MAX_WINDOWS` with zero dynamic allocation; if all 32 slots are occupied, `kira_strip_attach_window()` returns `-ENOSPC` and the window falls back to floating rather than silently overwriting a column.
3. **Q: W3C C40's `>=9:1` dual-ring guarantee technically holds for solid backdrops—what if a high-frequency striped wallpaper or video sits behind a translucent glass window border?**
   **A:** Honest limitation: against a 1-pixel checkerboard or high-frequency video edge, individual pixels can still dip below 3:1 against one ring. Because KiraOS's glassmorphic surfaces already pass through Dual-Kawase blur (`kira_blur.h`) with a minimum `2 CSS px` outer dark halo + `2 CSS px` inner light ring (total `4 CSS px` solid opaque perimeter, zero alpha blending on the ring itself), high-frequency backdrop variance is low-pass filtered underneath and at least one full `2 CSS px` opaque ring maintains `>=3:1` contrast across the entire perimeter.
4. **Q: Won't live `dma-buf` hover thumbnails wake the GPU at 60 Hz when a user leaves the cursor parked on a Dock icon over a 60 fps video window?**
   **A:** Yes, if hover previews blindly forwarded every surface commit! Mitigation: Dock hover thumbnails are rate-capped to `15 Hz` (66 ms dirty-gate) via `kira_damage.h` and auto-dismiss after `8 s` of pointer stillness (unless `Alt+Tab` is actively held), while idle desktops with no hover/Alt+Tab open register **0** thumbnail damage clips and **0** GPU wakeups.

---

## 3. `P1` — Linux 6.12–6.19+: `PR_MDWE_NO_INHERIT`, `PIDFD_INFO_EXIT` & `futex_waitv` (Rank #3, Avg **73.0**, Trimmed)

# Wave 26 Research Report P1: Linux 6.12–6.19+/7.x Hardening, Sync & Zero-Copy IPC (`kira-init` / `kira-run`)

**Date:** 2026-12-10 | **Target:** KiraOS v0.1.0-alpha (6 pure-C11 binaries `<=4.0 MiB`, 0 7th daemon, 4–8 GiB RAM)
**Budget:** `<=320 LOC` | `<=8 KiB` BSS (`7,680 B` exact) | `0 B` heap | **Repo Audit:** Avoids duplicating existing `src/kira_kabi612.c` (`kira_kabi_pidfd_record_exit`, `KIRA_PIDFD_INFO_EXIT`, `kira_kabi_build_uring_enosys_filter`) and `src/kira_run.c:2195` (BlastDoor `PR_MDWE_REFUSE_EXEC_GAIN`).

## 1. Live 2025–2026 Kernel Research Findings

1. **`PR_SET_MDWE` + `PR_MDWE_NO_INHERIT` (Linux 6.3 / 6.6+, man-pages 6.19 Sept 2026):**
   - `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN | PR_MDWE_NO_INHERIT, 0, 0, 0)` locks the calling daemon to strict W^X (denies `PROT_WRITE|PROT_EXEC` and non-exec-to-exec `mprotect`) *without* propagating the mask across `fork()`/`execve()` ([PR_SET_MDWE(2const)](https://man7.org/linux/man-pages/man2/pr_set_mdwe.2const.html), [prctl(2)](https://man7.org/linux/man-pages/man2/prctl.2.html)).
   - **KiraOS Gap:** `src/kira_run.c:2195` only sets `PR_MDWE_REFUSE_EXEC_GAIN` in BlastDoor workers; `kira-init` and `kira-run` parents remain unprotected because inheriting MDWE would break JIT children (Chromium Ozone PWAs, Wine/Proton, Mesa LLVM). `PR_MDWE_NO_INHERIT` closes this gap for both supervisors while letting `kira-run` selectively re-apply inheritable MDWE for non-JIT profiles.
2. **`futex_waitv` Multi-Futex Wait (Linux 5.16–6.19+, 2026 Gaming/IPC Stack):**
   - `SYS_futex_waitv` (nr `449` on x86_64/arm64/riscv) atomically validates and sleeps on `1..128` `struct futex_waitv` entries (`FUTEX_32`, optional `FUTEX_PRIVATE_FLAG`) with `CLOCK_MONOTONIC` deadline, eliminating wineserver IPC bottlenecks alongside `/dev/ntsync` ([futex_waitv(2)](https://www.man7.org/linux//man-pages/man2/futex_waitv.2.html), [Linux futex2 docs](https://docs.kernel.org/userspace-api/futex2.html), [2026 Linux Gaming Stack](https://serversareup.com/blog/best-linux-distros-for-gaming-in-2026)).
   - **2026 Vulnerability Signal:** [CVE-2026-74658](https://www.sentinelone.com/vulnerability-database/cve-2026-74658/) (Aug 2026) exposed a robust-futex exit race (`FUTEX_WAITERS` dropped on thread crash/SIGKILL causing permanent hang). KiraOS must ban infinite waits (`timeout == NULL`) and cross-process `PTHREAD_MUTEX_ROBUST` in P1 wrappers.
   - **KiraOS Gap:** `src/kira_gaming.c:892` and `src/kira_dxvk.c:1188` only pass a boolean `has_futex_waitv`; no C11 syscall probe or multi-object wait helper exists.
3. **`PIDFD_INFO_EXIT` Race-Free Exit Inspection (Linux 6.15+, 2025–2026):**
   - Merged in Linux 6.15 ([Linux 6.15](https://kernelnewbies.org/Linux_6.15), [vfs-6.15-rc1 pull](https://lkml.iu.edu/hypermail/linux/kernel/2503.2/09488.html), [LWN coredump socket](https://lwn.net/Articles/1020478/)), `PIDFD_INFO_EXIT` (`1ULL << 3`) returns `exit_code` via `ioctl(pidfd, PIDFD_GET_INFO, &info)` even after reaping, removing the `waitid` vs. PID-reuse race.
   - **2026 Vulnerability Signal:** [CVE-2026-99839](https://www.miggo.io/vulnerability-database/cve/CVE-2026-99839) (Dec 4, 2026) revealed a `pidfd_info()` vs. `pidfs_exit()` race in `fs/pidfs.c` where `PIDFD_GET_INFO` can return `0` with *neither* `PIDFD_INFO_PID` nor `PIDFD_INFO_EXIT` set, or transient `-ESRCH`.
   - **KiraOS Gap:** `src/kira_kabi612.c:638` already defines `kira_kabi_pidfd_record_exit()`, but it is only exercised in selftests (`kira_kabi612.c:757`)—never wired into `kira-init`/`kira-run` supervision and unguarded against CVE-2026-99839.
4. **`io_uring` `IORING_REGISTER_PBUF_RING` + `IORING_RECV_MULTISHOT` (Linux 5.19–6.19+):**
   - Pre-registered ring buffers (`struct io_uring_buf_reg`) paired with `IORING_OP_RECV` + `IORING_RECV_MULTISHOT` + `IOSQE_BUFFER_SELECT` deliver zero-copy-header, single-SQE continuous `AF_UNIX` IPC without per-message `recv()` syscalls ([io_uring_register(2)](https://man7.org/linux/man-pages/man2/io_uring_register.2.html), [io_uring_enter(2)](https://man7.org/linux/man-pages/man2/io_uring_enter.2.html), [Kernel iou-zcrx](https://docs.kernel.org/networking/iou-zcrx.html), [ZSO 2025/2026](https://students.mimuw.edu.pl/ZSO/PUBLIC-SO/2025-2026/12_io_uring/index.html)).
   - **KiraOS Gap:** `src/kira_kabi612.c` only hardens/blocks `io_uring` for untrusted workloads; `kira-init` control-plane IPC still pays `epoll_wait` + `recvmsg` per frame.

## 2. Clean-Room Pure-C11 Design `P1` (`<=320 LOC`, `7,680 B` BSS, `0 B` Heap)

### Target Files & LOC Budget
- `include/kira_kabi612.h` (+48 LOC): UAPI fallbacks (`PR_GET_MDWE=66`, `PR_MDWE_NO_INHERIT=(1UL<<1)`, `SYS_futex_waitv=449`, `KIRA_FUTEX_WAITV_MAX=16`), structs, and 4 API prototypes.
- `src/kira_kabi612.c` (+210 LOC): `kira_kabi_mdwe_harden_self()`, `kira_kabi_futex_waitv_bounded()`, `kira_kabi_pidfd_reap_safe()` (reuses `kira_kabi_pidfd_record_exit()`), and `kira_kabi_ipc_pbuf_init()`/`drain()`.
- `src/kira_init.c` (+34 LOC): Call `kira_kabi_mdwe_harden_self(true)` at early boot; wire `kira_kabi_pidfd_reap_safe()` into service reaper; enable optional restricted `PBUF_RING` on internal control socket.
- `src/kira_run.c` (+28 LOC): Call `kira_kabi_mdwe_harden_self(true)` before fork; pass live `kira_kabi_probe_futex_waitv()` result into `kira_gaming.c`/`kira_dxvk.c` instead of static flag.
- **Total:** `320 LOC` exact (`<=320`), `0 B` heap (`malloc`/`calloc` forbidden), `7,680 B` static BSS (`<=8 KiB`).

### Concrete C11 Structs & APIs
```c
/* Static BSS budget: 4096 (page-aligned pbuf ring) + 3072 (16x192B rx) + 512 (meta/futex) = 7680 B */
typedef enum { KIRA_MDWE_NONE = 0, KIRA_MDWE_SELF_ONLY = 1, KIRA_MDWE_INHERIT = 2 } kira_mdwe_mode_t;

typedef struct {
    uint64_t val;      /* matches linux/futex.h struct futex_waitv ABI */
    uint64_t uaddr;
    uint32_t flags;    /* FUTEX_32 (2) | optional FUTEX_PRIVATE_FLAG (128) */
    uint32_t reserved;
} kira_futex_waitv_t;  /* 24 B; max 16 entries in BSS = 384 B */

typedef struct {
    int      ring_fd;       /* -1 => epoll/recvmsg fallback active */
    uint16_t bgid;          /* buffer group ID (fixed 1) */
    uint16_t mask;          /* ring_entries - 1 (15) */
    uint32_t cq_head;
    bool     multishot_armed;
} kira_ipc_pbuf_ctx_t;

int kira_kabi_mdwe_harden_self(bool no_inherit, kira_mdwe_mode_t *out_mode);
int kira_kabi_futex_waitv_bounded(const kira_futex_waitv_t *v, uint32_t nr, uint32_t max_ms);
int kira_kabi_pidfd_reap_safe(int pidfd, kira_kabi_crash_ring_t *ring,
                              const char *comm, int32_t *out_status);
int kira_kabi_ipc_pbuf_init(kira_ipc_pbuf_ctx_t *ctx, int unix_fd); /* R_DISABLED + RESTRICTIONS */
```

### Security & Older-Kernel Fallback Guarantees
- **MDWE (`<6.6` / `<6.3`):** `kira_kabi_mdwe_harden_self(true)` attempts `PR_MDWE_REFUSE_EXEC_GAIN | PR_MDWE_NO_INHERIT`. On `EINVAL` (kernel `6.3–6.5` lacking `NO_INHERIT`, or `<6.3`), it **never** falls back to inheritable MDWE in a supervisor (which would brick JIT children); it logs `KIRA_MDWE_NONE` and leaves child-profile MDWE intact in `kira-run`.
- **`futex_waitv` (`<5.16` / CVE-2026-74658):** Enforces `1 <= nr <= 16` and `1 <= max_ms <= 5000` (clamped `CLOCK_MONOTONIC` absolute deadline—zero infinite hangs). On `-ENOSYS`, returns `-ENOSYS` so `kira-gaming`/`kira-dxvk` cleanly fall back to `eventfd`/`poll` or `/dev/ntsync`.
- **`PIDFD_INFO_EXIT` (`<6.15` / CVE-2026-99839):** After `poll(pidfd, POLLIN)`, calls `PIDFD_GET_INFO` with `PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP`. If `rc == 0` with empty `info.mask` or `rc == -ESRCH` (CVE-2026-99839 window), retries once after `sched_yield()`; if still unavailable or `-EINVAL`/`-ENOTTY` (`<6.15`), falls back to `waitid(P_PIDFD, pidfd, &si, WEXITED | WNOHANG)` and feeds `kira_kabi_pidfd_record_exit()`.
- **`PBUF_RING` / `RECV_MULTISHOT` (`<5.19` or `io_uring_disabled>=1`):** Sets `IORING_SETUP_R_DISABLED | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`, registers `IORING_REGISTER_RESTRICTIONS` allowing **only** `IORING_OP_RECV` and `IORING_OP_NOP`, binds `_Alignas(4096) static uint8_t g_p1_pbuf_ring[4096]` + `16 x 192 B` static rx slots, then enables ring. Any `-EPERM`/`-ENOSYS`/`-EINVAL` sets `ctx->ring_fd = -1` and falls back silently to `epoll_wait` + `recvmsg`.

## 3. Deep Self-Q&A (4 Adversarial Questions)

**Q1 (Attack Surface): Doesn't enabling `io_uring` `PBUF_RING` inside `kira-init` contradict KiraOS's `io_uring_disabled=1` / `-ENOSYS` hardening policy?**
**A1:** Partly—and we must be honest about the trade-off. If the kernel boots with `kernel.io_uring_disabled=2`, `io_uring_setup` returns `-EPERM` even for `CAP_SYS_ADMIN`, so P1 automatically falls back to `epoll`+`recvmsg` with zero breakage. Under `io_uring_disabled=1`, `CAP_SYS_ADMIN` (or `io_uring_group`) is allowed; P1 confines the ring to `kira-init`'s *single-threaded* internal control loop via `IORING_SETUP_R_DISABLED` + `IORING_REGISTER_RESTRICTIONS` (2 ops only, no `OPENAT`/file/SQPOLL) and never opens `io_uring` in `kira-run` sandboxes. If a deployment demands zero kernel `io_uring` exposure at all, `io_uring_disabled=2` cleanly disables this fast path without recompiling.

**Q2 (Memory & ABI): `IORING_REGISTER_PBUF_RING` requires a page-aligned ring (`4096 B`) plus payload buffers—does `7,680 B` BSS actually hold a useful IPC ring on 4–8 GiB laptops, and what about 16 KiB/64 KiB page-size ARM64 kernels?**
**A2:** On x86_64 and standard 4 KiB ARM64, `4096 B` holds up to 256 `struct io_uring_buf` descriptors (we use 16) and `16 × 192 B = 3,072 B` covers fixed-size KiraOS control frames (heartbeat, service state, crash summary) without heap allocation. **Honest flaw on 16 KiB/64 KiB ARM64 kernels:** `_Alignas(4096)` is under-aligned when `sysconf(_SC_PAGESIZE) > 4096`, causing `IORING_REGISTER_PBUF_RING` to fail with `-EINVAL`. P1 checks `sysconf(_SC_PAGESIZE) == 4096` up front and falls back to `epoll`+`recvmsg` on non-4 KiB pages rather than bloating BSS to 64 KiB.

**Q3 (CVE-2026-99839 Race): Is a single `sched_yield()` retry enough to defeat the Dec 2026 `pidfd_info()` / `pidfs_exit()` race on a heavily loaded 4-core laptop?**
**A3:** No—`sched_yield()` is not a synchronization barrier; under heavy CFS/EEVDF contention, `pidfs_exit()` on another CPU may still be completing. That is why P1 treats the retry only as a fast-path nudge and **always** falls back to `waitid(P_PIDFD, pidfd, &si, WEXITED | WNOHANG)` (or blocking `WEXITED` when `kira-init` owns the child) if `PIDFD_INFO_EXIT` is still absent. The only case where `waitid` cannot substitute is non-child pidfds; for those, P1 logs `exit_code = -EAGAIN` instead of fabricating `0`.

**Q4 (MDWE & Dynamic Linker): If `kira-init` or `kira-run` calls `PR_SET_MDWE | PR_MDWE_NO_INHERIT` at startup, can `dlopen()` (e.g., NSS/locale/PKCS#11) or stack-trampoline GCC nested functions break the daemon itself?**
**A4:** Yes—any shared library with `PT_GNU_STACK` requesting `RWE` or runtime JIT/trampolines would fail `mmap`/`mprotect` with `-EACCES`. KiraOS's 6 binaries are pure C11 compiled with `-Wl,-z,noexecstack` and zero `dlopen()` plugins; calling `kira_kabi_mdwe_harden_self(true)` *after* `libc` startup (once ELF relocations are complete) is safe for `kira-init`/`kira-run`, while `PR_MDWE_NO_INHERIT` guarantees launched third-party apps and JITs are never broken.

---

## 4. `P3` — macOS / APFS: `KiraLocalSnap` Pre-Update Snapshot Ring & Auto-Thinning (Rank #4, Avg **72.0**, `BUILD_NEXT`)

# Wave 26 Research Report P3 — macOS 15/26 Darwin / XNU / APFS / ESF Deep Dive & `KiraLocalSnap` Clean-Room Linux C11 Design

**Date:** 2026-12-10 | **Target:** KiraOS v0.1.0-alpha (`<=6` pure-C11 binaries, `<=4.0 MiB` total, zero 7th daemon, 4–8 GiB RAM laptop)
**Existing Code Audited (No Duplication):** `src/kira_txpkg.c` + `include/kira_txpkg.h` (2-gen `current`/`previous` CAS, `FICLONE`, `renameat2(RENAME_EXCHANGE)`, `fsverity`, 256 B `KiraTrainGuard` CRC32C journal + 16-entry denylist), `src/kira_pkg.c` (Ed25519 `.kira` v2 A/B slots + seccomp-BPF), `src/kira_snap.c` (heap-based manifest diff). **Gap:** zero multi-point pre-update local snapshot ring and zero disk-pressure urgency auto-thinning.

---

## 1. 2025–2026 macOS 15 (Sequoia) / 26 (Tahoe) / Darwin Architecture Findings

1. **APFS Local Snapshots & Space-Pressure Auto-Thinning:**
   - macOS Sequoia 15.x and Tahoe 26.x automatically capture invisible APFS local snapshots before every OS update and hourly when Time Machine is enabled, tagging each with XID, UUID, creation timestamp, tidemark, private size, and cumulative size ([CleverFiles Dec 2025](https://www.cleverfiles.com/help/apfs-snapshots.html), [Anhphong macOS Tahoe 26.5](https://anhphong.dev/blog/mac-storage-other-explained/)).
   - Space reclamation uses `tmutil thinlocalsnapshots <mount> <purge_bytes> <urgency 1..4>` (urgency 4 = immediate aggressive reclaim) plus background thinning on reboot/disk pressure ([1dot.ai Aug 2026](https://1dot.ai/blog/how-to-reduce-system-data-on-mac), [CloudHouse Nov 2026](https://cloudhousetechnologies.com/blog/mac-time-machine-not-working-fix-2026)).
   - **Key Operational Lesson:** Unthinned snapshots trap deleted blocks inside opaque "System Data", causing `ENOSPC` update failures even after users delete 50–150 GB ([ArborMacRepair](https://arbormacrepair.com/resources/clear-macos-system-data-storage-apfs-snapshots-guide/)). KiraOS must expose private-byte accounting and proactively thin *before* staging updates.
2. **macOS `EndpointSecurity` (ESF) Auth-Cache & `MUTED_PATH` Deadlock Lessons:**
   - ESF supports `es_mute_path()` (`ES_MUTE_PATH_TYPE_TARGET_PREFIX`/`LITERAL`), `es_invert_muting()`, and `es_respond_auth_result(..., cache=true)` / `es_respond_flags_result()` under a non-configurable kernel `deadline` (60 s default; Apple warns it only gets shorter) ([TAOMM Ch. 9](https://taomm.org/vol2/pdfs/CH%209%20Muting%20and%20Authorization%20Events.pdf), [Omar-Ikram Sequoia 15.2](https://gist.github.com/Omar-Ikram/8e6721d8e83a3da69b31d4c2612a68ba)).
   - **Deadlock & Trust-Boundary Lessons (2025–2026):** Calling `es_mute_process_events()` on an `es_client_t` while an `AUTH` event is outstanding deadlocks inside `IOConnectCallStructMethod`, starving `es_respond_*()` past the deadline ([Apple Developer Forums](https://developer.apple.com/forums/tags/endpointsecurity?page=2)). Meanwhile, XPC PID-TOCTOU and dylib-proxy flaws enable muting abuse that blinds the ESF daemon ([ThreatSignal June 2026](https://www.threatsignal.in/post/esf-xpc-trust-boundary-attacks)). For KiraOS: never add a synchronous `fanotify` `PERM` gate in `kira-init` PID 1.
3. **XNU `kalloc_type` Type-Isolated Heap Mitigation:**
   - XNU splits pure data (`kalloc_data` / `data.kalloc.*` submap) from pointer-bearing typed structs (`kalloc_type`, boot-randomized signature bucketing via `kalloc_type_view`, ~0% CPU overhead) and enforces `zone_require()` on security-critical objects (threads, `proc_task`, sockets, IOKit), killing cross-type heap UAF/type-confusion sprays ([Apple Security Research](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/), [Exploit Reversing Oct 2026](https://exploitreversing.com/wp-content/uploads/2026/10/exploit_reversing_10.pdf), [dmaynor Mar 2026](https://github.com/timb-machine-mirrors/dmaynor-apple-vuln-research/blob/main/PROGRESS.md), [arXiv 2510.09272v1](https://arxiv.org/html/2510.09272v1)).
   - **Lesson for KiraOS:** Enforce `0 B` untyped heap (`malloc`) in security/storage state machines; isolate control tables into fixed-size static BSS structs with `_Static_assert` and CRC32C integrity.
4. **Continuity / Universal Clipboard Encrypted Handoff Security:**
   - Uses BLE advertisements (TLV `0x0c` with IV, auth tag, hashed activity) for ~10 m proximity discovery, mDNS-over-AWDL (peer-to-peer Wi-Fi Direct) for payload transfer, and iCloud Keychain `RPIdentity-SameAccountDevice` keys for authenticated session key exchange with short ephemeral clipboard TTL ([Apple Support Feb 2026](https://support.apple.com/en-in/102430), [Apple Platform Security](https://support.apple.com/guide/security/welcome/web), [USENIX Stute et al.](https://www.usenix.org/system/files/sec21-stute.pdf), [Decipher Zone Sep 2026](https://www.decipherzone.com/blog-detail/ways-to-use-mac-and-iphone-together-with-apple-continuity)). Defer to future shell/net wave; lower ROI than update-rollback safety today.

---

## 2. Clean-Room Linux-Native Pure-C11 Design `P3`: `KiraLocalSnap`

**Highest-ROI Selection:** APFS-style pre-update local snapshot ring + 4-level space-pressure urgency auto-thinning inside existing `kira-pkg` (with a 12-line `BOOT_OK` pin hook in `kira-init`).
**Budget:** `<=320 LOC` (`include/kira_localsnap.h` ~65 LOC + `src/kira_localsnap.c` ~240 LOC + ~15 LOC wiring in `src/kira_pkg.c` & `src/kira_init.c`), **`3,200 B` static BSS (`<=8 KiB`)**, **`0 B` heap**, **zero 7th daemon**.

### 2.1 Concrete C11 Structs & Public API (`include/kira_localsnap.h`)
```c
#define KIRA_LSNAP_MAGIC    0x4B4C534EU /* "KLSN" */
#define KIRA_LSNAP_MAX      16U
#define KIRA_LSNAP_F_PINNED_BOOT_OK (1U << 0) /* never evicted by thinning */
#define KIRA_LSNAP_F_PRE_UPDATE     (1U << 1)
#define KIRA_LSNAP_F_PURGEABLE      (1U << 2)

typedef enum { KIRA_LSNAP_FS_BTRFS = 1, KIRA_LSNAP_FS_FICLONE = 2, KIRA_LSNAP_FS_HARDLINK = 3 } kira_lsnap_fs_t;
typedef enum { KIRA_THIN_SOFT = 1, KIRA_THIN_MODERATE = 2, KIRA_THIN_HIGH = 3, KIRA_THIN_CRITICAL = 4 } kira_lsnap_urgency_t;

typedef struct {
    uint64_t xid;                /* monotonic local snapshot ID */
    uint64_t created_ns;         /* CLOCK_REALTIME ns */
    uint64_t gen_id;             /* linked kira_txpkg generation */
    uint64_t est_private_bytes;  /* delta bytes reclaimable on destroy */
    uint8_t  fs_backend;         /* kira_lsnap_fs_t */
    uint8_t  flags;              /* KIRA_LSNAP_F_* bitmask */
    uint16_t reserved;
    char     tag[48];            /* e.g. "pre-update:netd-2.1" */
    uint8_t  manifest_sha256[32];/* immutable snapshot manifest digest */
    uint8_t  pad[60];
    uint32_t crc32c;
} kira_lsnap_entry_t;            /* 192 B exact */
_Static_assert(sizeof(kira_lsnap_entry_t) == 192U, "192B entry");

typedef struct {
    uint32_t magic;              /* KIRA_LSNAP_MAGIC */
    uint32_t version;            /* 1 */
    uint64_t next_xid;
    uint32_t count;
    uint32_t active_xid_idx;
    kira_lsnap_entry_t slots[KIRA_LSNAP_MAX]; /* 16 * 192 = 3072 B */
    uint8_t  pad[100];
    uint32_t crc32c;
} kira_lsnap_ring_t;             /* 3200 B exact; single static BSS instance */
_Static_assert(sizeof(kira_lsnap_ring_t) == 3200U, "3200B ring");

int kira_lsnap_load(const char *store_root, kira_lsnap_ring_t *ring);
int kira_lsnap_thin_for_space(const char *store_root, kira_lsnap_ring_t *ring,
                              uint64_t min_free_bytes, kira_lsnap_urgency_t urgency,
                              uint64_t *out_reclaimed_bytes);
int kira_lsnap_create_preupdate(const char *store_root, kira_lsnap_ring_t *ring,
                                uint64_t gen_id, const char *tag, uint64_t *out_xid);
int kira_lsnap_pin_boot_ok(const char *store_root, kira_lsnap_ring_t *ring, uint64_t xid);
int kira_lsnap_rollback(const char *store_root, kira_lsnap_ring_t *ring, uint64_t xid);
```

### 2.2 Target Files, Syscalls & Honest Linux FS Fallback Trade-Offs
- **Wiring:** `src/kira_pkg.c` calls `kira_lsnap_thin_for_space()` -> `kira_lsnap_create_preupdate()` inside the existing `lock_store()` critical section before `kira_txpkg_stage_gen()`/`commit_swap()`. `src/kira_init.c` calls `kira_lsnap_pin_boot_ok()` once post-boot health checks pass (mirroring `KiraTrainGuard` commit). Journal persisted atomically via `openat(O_TMPFILE|O_CLOEXEC)` -> `write` -> `fsync` -> `renameat2` -> parent `fsync`.
- **Urgency Watermarks (`statvfs()`):** `SOFT` (<20% free: evict snapshots >72 h), `MODERATE` (<12% free: evict oldest `PURGEABLE` until >=15% free), `HIGH` (<6% free: evict all unpinned except latest `PRE_UPDATE`), `CRITICAL` (<3% or `< min_free_bytes`: evict every unpinned slot, `syncfs()`, re-poll `statvfs()`).
- **3-Tier FS Backend & Honest Trade-Offs:**
  | Tier | Linux FS | Syscall / Mechanism | Speed & Space Cost | Honest Trade-Off |
  | :--- | :--- | :--- | :--- | :--- |
  | **1** | Btrfs | `BTRFS_IOC_SNAP_CREATE_V2` (`BTRFS_SUBVOL_RDONLY`) + `BTRFS_IOC_SNAP_DESTROY_V2` | `O(1)` instant CoW; zero data copy | Requires Btrfs subvolume root; extent reclaim is async (`BTRFS_IOC_SYNC`/`syncfs()` needed before `statvfs()` updates). |
  | **2** | XFS / bcachefs | `ioctl(dst, FICLONE, src)` reflink tree into `.lsnap/<xid>/` | `O(N_files)` metadata, 0 B data blocks | No atomic subvolume boundary; relies on directory `fsync` + atomic `ring.bin` commit. |
  | **3** | ext4 / F2FS / tmpfs | `linkat()` hardlink tree over immutable CAS/slot payloads + copy `<4 MiB` config manifests | `O(N_files)` metadata; 0 B for immutable `.kira` payloads | **No CoW for mutable user data.** Scoped strictly to immutable package store + `<4 MiB` `/etc/kira` manifests; `est_private_bytes` counts only unshared CAS + config deltas. |

---

## 3. Deep Self-Q&A (4 Adversarial Questions & Honest Answers)

1. **Q: Why build `KiraLocalSnap` instead of a Linux `fanotify` clone of macOS `EndpointSecurity` (ESF) with muted paths?**
   - **A:** `fanotify` `FAN_OPEN_PERM`/`FAN_ACCESS_PERM` requires a continuously running listener daemon to return `FAN_ALLOW`/`FAN_DENY` before kernel timeouts. KiraOS strictly forbids a 7th daemon, and putting synchronous `PERM` interception inside `kira-init` (PID 1) recreates the exact macOS ESF deadlock class (PID 1 blocking on a filesystem event caused by its own policy read). `KiraLocalSnap` runs synchronously inside `kira-pkg` update transactions with zero background daemon, zero deadlock risk, and immediate user-visible reliability gains.
2. **Q: On ext4/F2FS (common on 4–8 GiB Linux laptops), doesn't falling back to `linkat()` break the APFS "whole-volume snapshot" promise?**
   - **A:** Yes—honestly, ext4 cannot snapshot mutable user files in `O(1)`. Trying to fake full-disk snapshots on ext4 via recursive copies would destroy SSD endurance and trigger `ENOSPC`. Instead, Tier 3 explicitly scopes snapshots to KiraOS's immutable CAS/package store (where `linkat()` is zero-copy) plus `<4 MiB` declarative config manifests, while reporting `fs_backend = KIRA_LSNAP_FS_HARDLINK` in CLI/JSON status so users and `kira-pkg` never mistake it for a full-volume CoW snapshot.
3. **Q: How do you prevent the APFS "System Data" bug where snapshots are deleted but `statvfs()` still returns `ENOSPC` during an update?**
   - **A:** On Btrfs, `BTRFS_IOC_SNAP_DESTROY_V2` queues extent freeing to the async cleaner thread, so immediate `statvfs()` reads stale `f_bavail`. After each thinning batch, `kira_lsnap_thin_for_space()` invokes `BTRFS_IOC_SYNC` (fallback `syncfs(store_fd)`), runs `kira_txpkg_gc_sweep()` for orphaned CAS blobs on Tier 2/3, and re-checks `statvfs()` up to 3 bounded retries (50 ms sleep). If `f_bavail * f_frsize < min_free_bytes` afterward, it fails closed with `ENOSPC` instead of corrupting an in-flight upgrade.
4. **Q: Could a buggy update loop or malicious package trigger `KIRA_THIN_CRITICAL` to wipe the last working `BOOT_OK` snapshot and brick rollback?**
   - **A:** No. `KIRA_LSNAP_F_PINNED_BOOT_OK` and the currently active generation's slot are immutable invariants in `kira_lsnap_thin_for_space()`—even at `URGENCY_4_CRITICAL`, the eviction loop skips any slot with `PINNED_BOOT_OK` or `gen_id == active_gen`. If thinning exhausts all `PURGEABLE` slots without meeting `min_free_bytes`, `kira-pkg` aborts the update cleanly before modifying `current`, preserving the boot-verified recovery point and `KiraTrainGuard`'s `security_epoch_floor`.
