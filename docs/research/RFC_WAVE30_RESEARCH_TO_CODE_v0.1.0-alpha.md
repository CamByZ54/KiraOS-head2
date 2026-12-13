# RFC-W30: Research-to-Code Synthesis Blueprint (`v0.1.0-alpha`, Teams 1–4)

- **Date:** 2026-12-10
- **Version:** Strictly `v0.1.0-alpha` (zero fake version bump, zero 7th daemon, strictly 6 pure-C11 binaries `<= 4.000 MiB`, `ldd build/kira-ai` = `libm` + `libc` only, 4–8 GiB RAM laptop target).
- **Research Inputs Synthesized:**
  - **Wave 25 Local Archive Breakthroughs (Studies 70–71, `N69`–`N76`)**
  - **AI Intelligence Self-Reward Cycle 10 (Study 72, `J1`–`J14`)**
  - **Wave 26 Cross-OS Live Internet Cycle 10 (Studies 73–74, `P1`–`P8`)**
- **Live Baseline Audited:** Wave 29 (`RFC-W29-T1..T4` 100% SHIPPED — `3,986,168 B` / `3.802 MiB` across 6 binaries, `0` warnings, `405/405` QA, `185/185` SecGate Checks 1–81, `6/6` Bench `633 ms`, `1920x1080` Chromium Visual QA PASS).
- **Clean-Room Policy:** 100% clean-room pure-C11 implementation grounded in live codebase inspection; zero proprietary or GPL code/comments/structs copied.

## 0. Master Wave 30 Team Allocation & Anti-Bloat Summary

| Team | Primary Binaries | Wave 30 Scope (Top-Ranked `BUILD_NOW` + Live Bug Fixes) | Explicit Exclusions (Over-Engineering Blocked) | ELF Cap | SecGate |
| :---: | :--- | :--- | :--- | :---: | :---: |
| **Team 1** | `kira-init`, `kira-ctl`, `kira-pkg` | `N71` `Kira-ObjPin` (**90.5**), `N69` `Kira-MountArk` (**86.0**), `P1` `PR_MDWE_NO_INHERIT`+`PIDFD_INFO_EXIT` (**73.0**), `P6` `kira_fec_probe()` salvage, + **3 live cherry-pick bugs** (`kira_init.c:615` `CLOCK_BOOTTIME`, `kira_crash.c:46,889` `atomic_exchange_explicit`, `kira_charge.c` `end`-before-`start`) | No `io_uring` `PBUF_RING` in PID 1, no `KiraWash` LUKS2 shredder / `MS_SHARED` guest mount, no Linux 6.15+ `open_tree_attr`, no `N75` `Kira-ByteLock` | `<= +24 KiB` | **Check 82** |
| **Team 2** | `kira-compositor`, `kira-shell` | `P7` Opt-In Scrollable Spatial Strip + WCAG 2.2 C40 Dual-Ring Focus (**80.0**), `J13` `kira_md_stream` Zero-Flicker SSE Markdown + 4-state cross-chunk ANSI/OSC stripper + `https://` allowlist (**84.0**), `P8` 65-LOC read-only `platform::micmute` + red pill | No `dma-buf`/`syncobj` thumbs (compositor is CPU DRM dumb-buf/`/dev/fb0`), no `ext-background-effect-v1`, no fake PipeWire AEC shim, no `P8` OS-Doctor bundle | `<= +24 KiB` | **Check 83** |
| **Team 3** | `kira-run` | `P5` Android Scoped URI-FD Media Picker + PSI-v2 throttled `readahead` (**88.0**, #1 Cross-OS — fixing `/proc/self/fd` `O_NOFOLLOW` `-ELOOP`, `SO_PEERCRED`, unified `kira_mglru_psi.h`, `16` leases / `15 ms` cap), `P1` `~45 LOC` bounded `futex_waitv` in `src/kira_gaming.c` | No child seccomp widening (`MADV_WILLNEED` stays killed), no `P4` `KiraLockVault` link bomb | `<= +24 KiB` | **Check 84** |
| **Team 4** | `kira-ai` | `J4` Zero-Alloc `Top-nσ`+`DRY` Sampler (**92.0**, #1 AI — kills `-1.7 MiB/tok` `malloc`+`qsort` bug in `kira_sampler.c`), `J7` `KiraMCPOriginGuard` (**87.7**, `~14 KiB` BSS, `canonical[84]`, dup-key/non-ASCII guard, unifies `kira_ai.c:1176`), `J3` Micro-Tree Traversal Verification (**85.7**, internal residual fix), `J6` Zero-Heap Base+YaRN RoPE salvage (`-16..-64 MiB` heap in `kira_rope.c`) | No `XTC`/`Mirostat-v2`, no Jet-Long Bifocal, no `J9` Vamana, no `J14` keystroke prefill, no `J2` MoE `MADV_WILLNEED`, no `J11` `KiraTokiGraph` | `<= +24 KiB` | **Check 85** |

---

# Part 1 — Team 1: Core Kernel, Init, Security, Storage & CLI

## Team 1 (Core Kernel, Init, Security, Storage & CLI) — Wave 30 RFC (`RFC-W30-T1`)

### 1. Live-Codebase Strengths vs. Verified Architectural Gaps
**Already Strong (Zero Duplication):** `src/kira_fs_atomic.c` (1,235 LOC: `O_NOFOLLOW`, dir `fsync`, `renameat2(RENAME_EXCHANGE)`, CRC32C/SHA-256 `kira_tx_commit`), `src/kira_quorum_probe.c` (303 LOC: 6-FS simultaneous probe, polyglot rejection, HMAC-SHA256 `kira_mount_cap_t`), `src/kira_ns.c` (1,415 LOC: `open_tree`+`mount_setattr`+`move_mount` in `kira_ns_mount_idmap_beneath`), `src/kira_kabi612.c` (1,049 LOC: `mseal`, `MADV_GUARD_INSTALL`, `kira_kabi_pidfd_record_exit`, `io_uring` `-ENOSYS` BPF), and `src/kira_ctl_main.c` (`doctor` + `--selftest`).

**Verified Gaps & 3 Live Cherry-Pick Bugs:**
1. **S0ix Sleep-Freeze Bug (`src/kira_init.c:615,623`):** `kira_monotonic_sec()` and `kira_monotonic_ms()` call `clock_gettime(CLOCK_MONOTONIC, ...)`, freezing daemon backoff/restart timers across S0ix suspend; must switch to `CLOCK_BOOTTIME` (with `CLOCK_MONOTONIC` fallback on `EINVAL`).
2. **Crash Signal-Handler Re-Entrancy Race (`src/kira_crash.c:46,889-892`):** `g_in_crash_handler` uses non-atomic `volatile sig_atomic_t` check-then-set (`if (g_in_crash_handler) _exit(...); g_in_crash_handler = 1;`); must switch to `static _Atomic int g_in_crash_handler = 0;` + `atomic_exchange_explicit(&g_in_crash_handler, 1, memory_order_acq_rel)`.
3. **Battery Sysfs Threshold Ordering (`src/kira_charge.c:605-661`):** Validates/formats sysfs paths but lacks ordered writes; lowering thresholds when `new_end <= cur_start` triggers kernel `EINVAL` without writing `charge_control_end_threshold` before `charge_control_start_threshold`.
4. **No FD-Bound Object Pinning (`src/kira_fs_atomic.c`):** Path-based targets remain exposed to GhostApproval symlink-swap and rename-TOCTOU without inode+generation+SHA-256 pinning or zero-daemon rename healing.
5. **No Mount-Lease / Surprise-Eject Quarantine (`src/kira_quorum_probe.c`, `src/kira_ns.c`):** Quorum-verified removable mounts lack monotonic lease epochs and `MOVE_MOUNT_BENEATH` RO-tombstone sealing on surprise yank.
6. **Supervisor MDWE & `PIDFD_INFO_EXIT` Race (`src/kira_kabi612.c`, `kira_init.c`, `kira_run.c`):** Supervisors lack `PR_MDWE_NO_INHERIT` W^X; `kira_kabi_pidfd_record_exit()` is selftest-only and unguarded against CVE-2026-99839 (`PIDFD_GET_INFO` returning `0` with empty `mask` or `-ESRCH`).
7. **No Live `dm-verity` FEC Health Telemetry (`src/kira_ctl_main.c`):** `kira-ctl doctor` cannot detect Reed-Solomon bit-rot repairs (`"V <N>"`) or CVE-2026-46130 unaligned `fec_roots` on kernels `<6.18.42`.

---

### 2. Team 1 Wave 30 Scope, C11 Contracts, Budget & Explicit Exclusions
| Work Item | Files to Edit | LOC | Static BSS | Binaries Affected |
| :--- | :--- | :---: | :---: | :--- |
| **3 Live Cherry-Picks** | `src/kira_init.c`, `src/kira_crash.c`, `include/kira_charge.h`, `src/kira_charge.c` | +37 | 0 B | `kira-init`, `kira-ctl` |
| **`N71` `Kira-ObjPin` (Trimmed)** | `include/kira_fs_atomic.h`, `src/kira_fs_atomic.c` | +165 | 0 B | `kira-init`, `kira-pkg` |
| **`N69` `Kira-MountArk` (Trimmed)** | `include/kira_quorum_probe.h`, `src/kira_quorum_probe.c`, `include/kira_ns.h`, `src/kira_ns.c` | +215 | 2,080 B | `kira-init`, `kira-run`, `kira-ctl` |
| **`P1` MDWE + `PIDFD_INFO_EXIT`** | `include/kira_kabi612.h`, `src/kira_kabi612.c`, `src/kira_init.c`, `src/kira_run.c` | +95 | 0 B | `kira-init`, `kira-run`, `kira-pkg`, `kira-ctl` |
| **`P6` Salvage `kira_fec_probe`** | `src/kira_ctl_main.c` (direct DM ioctl; zero `kira_dmverity.c` link pull) | +90 | 4,096 B | `kira-ctl` only |
| **Total Team 1 Budget** | **0 new binaries, 0 B heap (`malloc`-free)** | **~602** | **6,176 B** | **+14–19 KiB ELF** (`>184 KiB` left of `203.3 KiB`) |

**Exact C11 Struct & API Contracts:**
```c
/* N71 Kira-ObjPin (include/kira_fs_atomic.h) — 96 B exact, 0 B BSS (no global ring) */
typedef struct {
    uint64_t dev_u64, mnt_id_u64, ino_u64, btime_ns, size_u64;
    uint32_t gen_u32, flags; /* KIRA_PIN_HAS_{GEN,BTIME,MNTID,FID}, VERIFY_SHA, HEAL_HASH */
    uint64_t fid_hash64; uint8_t sha256[32]; uint64_t pinned_at_ns;
} kira_objpin_t;
_Static_assert(sizeof(kira_objpin_t) == 96U, "kira_objpin_t == 96B");
int kira_objpin_capture_fd(int fd, kira_objpin_t *out); /* AT_HANDLE_FID & FS_IOC_GETVERSION optional */
int kira_objpin_verify_fd(int fd, const kira_objpin_t *pin, uint32_t policy);
int kira_objpin_open_pinned(int dirfd, const char *rel, const kira_objpin_t *pin, int oflags, uint32_t pol);
int kira_objpin_heal_in_dir(int dirfd, const kira_objpin_t *pin, uint32_t max_entries,
                            char *out_name, size_t out_cap, int *out_fd); /* DT_UNKNOWN->O_NOFOLLOW+statx; Pass-2 <=8 cands, <=64KiB */

/* N69 Kira-MountArk (include/kira_quorum_probe.h + include/kira_ns.h) — 16 slots = 2,080 B BSS */
#define KIRA_MARK_MAX_SLOTS 16U
typedef struct {
    uint64_t dev_id, media_gen, lease_epoch, mnt_ns_inode, expires_mono_ns;
    uint32_t locked_flags, fs_bit; int32_t mount_fd; uint8_t state, removable, pad[2];
    uint8_t sb_hash[32]; char slot_name[40]; /* "<fs>-<8hex_sb>-<epoch>" defeats cloned-USB collisions */
} kira_mount_lease_t; /* 128 B */
typedef struct {
    kira_mount_lease_t slots[KIRA_MARK_MAX_SLOTS];
    uint64_t next_epoch; int32_t tombstone_fd, media_root_fd; uint32_t active_count, quar_count;
} kira_mountark_table_t; /* 2,080 B */
int kira_mark_acquire_lease(kira_mountark_table_t *t, const kira_mount_cap_t *cap, uint64_t mnt_ns, uint64_t now_ns);
int kira_mark_quarantine_dev(kira_mountark_table_t *t, uint64_t dev_id, uint64_t now_ns);
int kira_ns_mountark_attach(int media_root_fd, const kira_mount_lease_t *lease, int src_tree_fd); /* open_tree+mount_setattr */
int kira_ns_mountark_tombstone_swap(int tombstone_tmpl_fd, int target_dirfd, const char *slot_name); /* OPEN_TREE_CLONE+MOVE_MOUNT_BENEATH+MNT_DETACH */

/* P1 Trimmed (include/kira_kabi612.h) + P6 Salvage (src/kira_ctl_main.c) + Charge Fix (include/kira_charge.h) */
typedef enum { KIRA_MDWE_NONE = 0, KIRA_MDWE_SELF_ONLY = 1, KIRA_MDWE_INHERIT = 2 } kira_mdwe_mode_t;
int kira_kabi_mdwe_harden_self(bool no_inherit, kira_mdwe_mode_t *out_mode);
int kira_kabi_pidfd_reap_safe(int pidfd, kira_kabi_crash_ring_t *ring, const char *comm, int32_t *out_status);
typedef enum { KIRA_FEC_HEALTH_UNAVAIL = 0, KIRA_FEC_HEALTH_CLEAN, KIRA_FEC_HEALTH_HEALED, KIRA_FEC_HEALTH_CORRUPT } kira_fec_health_t;
typedef struct { kira_fec_health_t health; char status_char; uint64_t corrected_blocks; uint32_t fec_roots; bool cve_2026_46130_safe; } kira_fec_report_t;
int kira_fec_probe(const char *dm_name, kira_fec_report_t *out); /* parses DM_TABLE_STATUS; offline parser testable without root */
int kira_charge_apply_thresholds_ordered(const char *bat_id, uint8_t cur_start, uint8_t new_start, uint8_t new_end, int (*write_fn)(const char *, uint8_t, void *), void *ctx);
```

**Explicitly EXCLUDED Over-Engineering:**
- **NO `io_uring` `IORING_REGISTER_PBUF_RING` / `IORING_RECV_MULTISHOT`:** Violates KiraOS `io_uring_disabled` policy, adds `7 KiB` BSS, and breaks on 16 KiB/64 KiB ARM64 pages.
- **NO `KiraWash` LUKS2 shredder or `kira_guest_enter()` `tmpfs` session:** Zero LUKS2/OOBE code exists in `kira_init.c`, `boot_secret` MAC is ungrounded, and missing `MS_REC|MS_PRIVATE` risks unmounting host `/home`.
- **NO Linux 6.15+ `open_tree_attr()`:** Use existing `open_tree(OPEN_TREE_CLONE)` + `mount_setattr()` (`kira_ns.c`).
- **NO `g_objpin_ring[48]` global BSS cache**, **NO unbounded Pass-2 directory scan**, and **NO `futex_waitv`** in Team 1 (belongs strictly in `kira-run` gaming if scheduled by Team 3).

---

### 3. Adversarial Self-Q&A & SecGate Check 82 Verification Criteria
1. **Q: Does cloning `tombstone_fd` per eject via `open_tree(OPEN_TREE_CLONE)` fail inside unprivileged CI/container tests where `CAP_SYS_ADMIN` is absent?**
   **A:** Yes—kernel `open_tree`/`move_mount` return `-EPERM` without `CAP_SYS_ADMIN`. `kira_ns_mountark_tombstone_swap()` separates pure state-machine/path validation (`RESOLVE_NO_SYMLINKS`, slot-name grammar, cloned-USB epoch uniqueness, `QUARANTINED` 3 s cooldown) from the kernel mount syscalls, cleanly returning `-EPERM` when unprivileged while CI exercises full table transitions and syscall error paths deterministically.
2. **Q: If `kira_kabi_mdwe_harden_self(true)` runs on a Linux 6.3–6.5 kernel lacking `PR_MDWE_NO_INHERIT`, why not fall back to `PR_MDWE_REFUSE_EXEC_GAIN`?**
   **A:** Inheritable MDWE in `kira-init`/`kira-run` would propagate across `fork()`/`execve()` and brick JIT children (Chromium Ozone PWAs, Wine/Proton, Mesa LLVM). On `EINVAL`, the helper must strictly report `KIRA_MDWE_NONE` and leave per-profile child MDWE in `kira-run` intact.

**Verification & SecGate Check 82 (`scripts/kira-security-gate.sh`):**
- **Check 82a (Static & Cherry-Pick Audit):** Verify `CLOCK_BOOTTIME` in `kira_init.c`, `atomic_exchange_explicit` on `g_in_crash_handler` in `kira_crash.c`, `kira_charge_apply_thresholds_ordered` (`end`-before-`start` unit test), `KIRA_MARK_MAX_SLOTS == 16`, zero `g_objpin_ring`/`open_tree_attr`/`PBUF_RING`/`kira_wash` symbols, and 6-binary total `<= 4,194,304 B`.
- **Check 82b (Live Selftests):** `kira-ctl --selftest` + dedicated unit tests pass: (1) `ObjPin` rename heal, symlink-swap `-ELOOP`, content tamper `-EILSEQ`, `DT_UNKNOWN` handling, Pass-2 `<=8`/`<=64 KiB` cap & `-EEXIST` ambiguity; (2) `MountArk` polyglot reject, cloned-USB epoch slot separation, 3 s quarantine cooldown; (3) `P1` MDWE non-inherit probe + CVE-2026-99839 empty-mask/`-ESRCH` `waitid` fallback; (4) `P6` `kira_fec_probe` parser (`"V 0"`→`CLEAN`, `"V 4"`→`HEALED`, `"C 1"`→`CORRUPT`, unaligned `fec_roots` on `<6.18.42`→`cve_2026_46130_safe=false`).

---

# Part 2 — Team 2: Compositor, Wayland & Aluminium Spatial UX

## Team 2 — Compositor, Wayland & Aluminium Spatial UX (`RFC-W30-T2`)

### 1. Live-Codebase Strength vs. Verified Architectural Gaps
- **Already Strong (`build/kira-compositor` = `932.4 KiB`, `build/kira-ai` = `516 KiB`):** `src/kira_compositor.c` (990 LOC) already delivers Silk-Aurora wallpaper, Dual-Kawase blur (`kira_blur.c`) with thermal opaque shedding + WCAG 4.5:1 text tint, `FB_DAMAGE_CLIPS` (`kira_damage.c`), 16-tile Exposé/Mica (`kira_expose_mica.c`), `KiraWatchdogUX` pidfd focus-gating (`include/kira_wm.h`: `KIRA_WM_MAX_WINDOWS=32`), and AA SDF primitives (`src/kira_sdf_gfx.c`, 1,027 LOC). `src/kira_sse.c` (916 LOC) and `src/kira_md.c` (1,813 LOC) already provide WHATWG SSE framing and bounded inline/block Markdown parsing.
- **Verified Gaps in Live Code:**
  1. **CPU Scanout Reality:** `src/kira_compositor.c:798-861` renders via CPU DRM dumb-buffer (`kira_drm_open`) or `/dev/fb0` mmap—there is no live GPU shader sampler for `dma-buf` thumbnails, and `ksdf_draw_rrect_border_aa()` (`src/kira_sdf_gfx.c:350`) draws only a fixed `1 px` stroke (cannot meet WCAG 2.2 SC 2.4.13 `>=2 CSS px` perimeter at HiDPI).
  2. **Unwired Streaming Chat Markdown:** `grep kira_md src/kira_chat_ui.c` returns **0 hits**. `kira_chat_append_delta()` (`src/kira_chat_ui.c:366`) copies raw delta bytes into `turn->content` without incremental Markdown parsing, ANSI/OSC stripping, or URL scheme filtering—forcing either unformatted raw syntax or $O(N^2)$ batch re-parse flicker.
  3. **No Hardware Mic-Mute / Non-Occludable PTT Indicator:** `kcomp_render_frame()` (`src/kira_compositor.c:294`) renders top-bar clock/status only; it neither probes `/sys/class/leds/platform::micmute/brightness` nor draws an un-occludable red mic-live pill.

### 2. Wave 30 Scope, File Map, C11 Contracts & Resource Budget
**Explicit Exclusions (Strict `<=4.0 MiB` / Honesty Guardrail):** No `dma-buf`/`syncobj` live thumbnails (CPU dumb-buf reality), no `ext-background-effect-v1` (keeps blur shell-internal on 4–8 GiB iGPUs), no fake PipeWire AEC policy shim (`P2`), no vertical column `consume`/`expel` in v1, and no `P8` OS-Doctor/Notification Triage cross-binary link bomb (`~45–70 KiB` avoided).

| Work Item | Target Binary & Exact Files | LOC | Static BSS | Heap | Est. ELF Delta |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`P7` Trimmed** (Scrollable Strip + WCAG 2.2 C40 Dual-Ring) | `kira-compositor`: new `include/kira_spatial_strip.h`, `src/kira_spatial_strip.c`; hooks in `src/kira_wm.c`, `src/kira_sdf_gfx.c`, `src/kira_compositor.c`, `Makefile` | `<=200` | `<=2.2 KiB` | `0 B` | `+10–14 KiB` |
| **`J13` Trimmed** (`kira_md_stream` SSE Diff + ANSI/OSC + `https://`) | `kira-ai`: `include/kira_md.h`, `src/kira_md.c` (stream engine + reuse `kira_utf8.c`), `src/kira_sse.c` (wire hook), `src/kira_chat_ui.c` (`begin`/`append`/`end` wiring) | `~390` | `0 B` | `<=64 KiB` tail | `+6 KiB` |
| **`P8` Salvage** (Read-Only `platform::micmute` + Red Pill) | `kira-compositor`: `src/kira_compositor.c` (+ helper in `include/kira_wm.h` or static module) | `<=65` | `128 B` | `0 B` | `+3 KiB` |
| **Team 2 Total** | `kira-compositor` (`+13–17 KiB`), `kira-ai` (`+6 KiB`); **0 new daemons** | **`<=655`** | **`<=2.33 KiB`** | **`<=64 KiB`** | **`+19–23 KiB`** |

#### Core C11 Struct & API Contracts
```c
/* P7 Trimmed (include/kira_spatial_strip.h) — 2 monitors max, 32 cols, 0 B heap, <=2.2 KiB BSS */
#define KIRA_STRIP_MAX_COLS     32U
#define KIRA_STRIP_MAX_MONITORS  2U
typedef enum { KIRA_STRIP_FLOATING = 0, KIRA_STRIP_HYBRID = 1 } kira_strip_mode_t;
typedef enum { KIRA_COL_THIRD = 333, KIRA_COL_HALF = 500, KIRA_COL_TWOTHIRD = 667, KIRA_COL_FULL = 1000 } kira_col_preset_t;
typedef struct { uint32_t win_id; uint16_t width_milli; int32_t strip_x, pixel_w; } kira_strip_col_t; /* 16 B */
typedef struct {
    kira_strip_mode_t mode; uint8_t col_count, focused_col; bool center_focused;
    int32_t cam_x, cam_target_x, gap_px; kira_strip_col_t cols[KIRA_STRIP_MAX_COLS];
} kira_strip_state_t; /* ~544 B * 2 monitors = 1,088 B BSS */
typedef struct { uint32_t outer_argb, inner_argb; uint8_t outer_px, inner_px, radius_px; bool high_contrast; } kira_focus_ring_t;
int  kira_strip_attach(kira_strip_state_t *st, uint32_t win_id, kira_col_preset_t preset, int32_t work_w);
int  kira_strip_layout(kira_strip_state_t *st, int32_t wx, int32_t wy, int32_t ww, int32_t wh, kira_window_t *wins, size_t n);
int  kira_focus_ring_resolve(uint32_t scale_120, bool high_contrast, bool kb_nav_active, kira_focus_ring_t *out);
void ksdf_draw_rrect_stroke_aa(u32 x, u32 y, u32 w, u32 h, u32 r, u32 thickness, u32 argb); /* src/kira_sdf_gfx.c */

/* J13 Trimmed (include/kira_md.h -> src/kira_md.c, wired to src/kira_sse.c & src/kira_chat_ui.c) */
typedef enum { KIRA_ANSI_NONE = 0, KIRA_ANSI_ESC, KIRA_ANSI_CSI, KIRA_ANSI_OSC } kira_ansi_state_t;
typedef struct {
    kira_md_doc_t frozen; char *tail; size_t tail_len, tail_cap; /* hard cap 64 KiB */
    kira_ansi_state_t ansi_state; uint8_t ansi_discard_n; /* <=64 B cap */
    uint8_t utf8_carry[4], utf8_carry_len; bool in_code_fence; char fence_lang[KIRA_MD_LANG_MAX];
    size_t max_cols, tail_height_floor; /* reset on kira_md_stream_rewrap() */
} kira_md_stream_t; /* 0 B static BSS */
int  kira_md_stream_init(kira_md_stream_t *s, size_t max_cols);
int  kira_md_stream_feed(kira_md_stream_t *s, const char *chunk, size_t len); /* strips ANSI/OSC, freezes on \n\n or fence close */
int  kira_md_stream_render(const kira_md_stream_t *s, kira_md_layout_t *out_tail); /* closes ``` / ** / * / ` / [l](https://...) */
int  kira_md_stream_rewrap(kira_md_stream_t *s, size_t new_cols);
int  kira_md_stream_finish(kira_md_stream_t *s);
void kira_md_stream_free(kira_md_stream_t *s);

/* P8 Salvage (src/kira_compositor.c) — 128 B BSS, read-only sysfs probe + non-occludable red pill */
typedef struct {
    bool hw_led_present, hw_muted, ptt_held, capture_armed;
    uint64_t hold_epoch_ns; /* monotonic; auto-disarm >15 s or secure_input */
} kira_ptt_mic_pill_t;
bool kira_ptt_probe_micmute_ro(kira_ptt_mic_pill_t *st); /* O_RDONLY|O_NOFOLLOW|O_NONBLOCK /sys/class/leds/platform::micmute/brightness */
void kira_ptt_update_and_draw_pill(kira_ptt_mic_pill_t *st, u32 W, bool physical_evdev_down, bool secure_input, uint64_t now_ns);
```

### 3. Adversarial Self-Q&A & Verification / SecGate Check 83 Criteria
1. **Q: How does `J13` prevent an OSC-52 clipboard hijack or `javascript:` link smuggled across SSE chunk boundaries (`"\x1b]"` + `"52;c;..."`, or `"[click](java"` + `"script:..."`)?**
   **A:** `kira_md_stream_feed()` runs `ansi_state` (`NONE`/`ESC`/`CSI`/`OSC`) byte-by-byte *before* appending to `tail` (with a `<=64 B` bounded discard cap that drops malformed/unterminated sequences without stalling), and `kira_md_stream_render()` only emits `KIRA_MD_STYLE_LINK` when the fully assembled URI matches case-insensitive `https://` or `http://` (rejecting `javascript:`, `file:`, `data:`, and partial links as plain text).
2. **Q: If a laptop lacks `/sys/class/leds/platform::micmute/brightness` or `kira-compositor` runs headless/fb0, does `P8` salvage silently fail or let client windows cover the mic indicator?**
   **A:** Neither. `kira_ptt_probe_micmute_ro()` opens sysfs read-only (`O_RDONLY|O_NOFOLLOW|O_NONBLOCK`); if `ENOENT`/`EACCES`, `hw_led_present=false` and `kira_ptt_update_and_draw_pill()` still draws the opaque red `"MIC LIVE"` pill in the final compositor pass *after* all client windows and cursor-adjacent chrome (non-occludable), auto-disarming on key-up, `secure_input`, or `>15 s` hold.

**Verification & SecGate Check 83 (`scripts/kira-security-gate.sh`):**
- **Check 83a (Static Symbol, Budget & Exclusion Audit):** Verify `kira_strip_attach`, `kira_focus_ring_resolve`, `ksdf_draw_rrect_stroke_aa`, `kira_md_stream_feed`, and `kira_ptt_probe_micmute_ro` exist; zero `dma-buf` thumb / `ext-background-effect` / fake PipeWire AEC symbols; `kira_chat_ui.c` calls `kira_md_stream_*`; all 6 binaries stay `<=4.0 MiB` (`gcc -std=c11 -O2 -Wall -Wextra -Werror`).
- **Check 83b (Live Selftest & Adversarial Fuzz):** Run `./build/kira-compositor --selftest` (verifying 2-monitor strip isolation, off-screen column culling, `18.4:1` dual-ring `>=2 px` scaling at `120`/`180` scale, and `P8` `>15 s` + `secure_input` auto-disarm) and `./build/kira-ai --selftest` (verifying split-chunk `"\x1b]"` + `"52;c;..."` OSC-52 stripping, `javascript:` link rejection, 4-construct synthetic closing, `<=64 KiB` tail cap, and `tail_height_floor` reset on resize).

---

# Part 3 — Team 3: Sandboxed Runtime, Android/Waydroid & AAA Gaming

## Team 3 (Sandboxed Runtime, Android/Waydroid & AAA Gaming) — Wave 30 RFC (`P5` + `P1` Gaming Slice)

### 1. Live-Code Audit: Existing Strengths vs. Verified Gaps
- **Already strong:** `src/kira_portal_fd.c` (817 LOC) implements `kira_portal_open_beneath()` (`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` + `O_CLOEXEC|O_NOFOLLOW` + `S_ISREG` guard returning an `O_RDONLY` FD when `write_mode==0`), `kira_portal_grant_fd()` (`SCM_RIGHTS`), `kira_portal_recv_fd()` (`SO_PEERCRED`), and `O_TMPFILE` commits. `src/kira_run.c:1609-1641` locks child `__NR_madvise` `args[2]` to `{0,4,8,10,102,103}` (`MADV_WILLNEED=3` -> `SECCOMP_RET_KILL_PROCESS`). `include/kira_mglru_psi.h` + `src/kira_mglru_psi.c:90-98` already define `kira_psi_level_t` (`NONE/ELEVATED/CRITICAL`) and `kira_psi_classify()`. `src/kira_waydroid.c` (1,984 LOC) covers lifecycle, zero-idle teardown, and `binderfs` (`BINDER_CTL_ADD`).
- **Verified gaps:**
  1. **No scoped media picker:** Waydroid still lacks an opaque single-item URI-FD lease broker, forcing broad bind-mounts; the raw `P5` draft also had a fatal Linux bug (`open("/proc/self/fd/%d", O_NOFOLLOW)` returns `-ELOOP` on procfs magic symlinks) and trusted a caller-supplied `peer_uid` instead of kernel `SO_PEERCRED`.
  2. **No cold-start `readahead` + duplicate PSI:** `kira_waydroid.c` has no parent-side `readahead(2)` prefetcher, while `kira_mglru_psi.c` is linked only into `kira-init`/`kira-ctl` (not `kira-run`), risking duplicate PSI enums unless unified in `include/kira_mglru_psi.h`.
  3. **Unprobed `futex_waitv`:** `src/kira_gaming.c:891-900` (`kira_gaming_select_sync_backend(has_dev_ntsync, has_futex_waitv)`) relies on a caller-supplied boolean with no live `SYS_futex_waitv` (449) probe or bounded multi-futex wait wrapper (leaving CVE-2026-74658 infinite-wait hazards unguarded).

### 2. Wave 30 Scope, File Targets, C11 Contracts & Budget (Strictly `kira-run`)
- **Target files (`<=265 LOC` total, `0 B` heap, `<=2.2 KiB` BSS, `+10.5–14.5 KiB` ELF in `build/kira-run` [737,680 B; 6-bin total 3.802 MiB / 203.3 KiB headroom]):**
  - `include/kira_mglru_psi.h` (+12 LOC): add `static inline kira_psi_level_t kira_psi_classify_bp(uint32_t some_bp, uint32_t full_bp)` matching `kira_psi_classify()` (`full_bp>=1000 || some_bp>=5000` -> `CRITICAL`; `some_bp>=1500 || full_bp>=200` -> `ELEVATED`; else `NONE`), zero `libm`/FP, no extra `.o` linked into `kira-run`.
  - `include/kira_portal_fd.h` (+22 LOC) & `src/kira_portal_fd.c` (+98 LOC): **P5 Part A** — 16-slot static BSS picker lease table (`16 * 64 B = 1,024 B`). `kira_picker_mint_uri()` calls `kira_portal_open_beneath(root_dirfd, rel_path, 0)` (keeps the verified `O_RDONLY|O_CLOEXEC` regular-file FD directly — **never** re-opens `/proc/self/fd` with `O_NOFOLLOW`), validates magic bytes (JPEG/PNG/WebP/ISOBMFF), generates 128-bit token via `getrandom(2)`, pins `peer_uid` + `CLOCK_MONOTONIC` TTL (`1..120 s`). `kira_picker_redeem_fd(int sock_seqpacket, const char *uri)` queries `getsockopt(SO_PEERCRED)` internally (`cred.pid > 0 && cred.uid == lease->peer_uid`), sweeps expired leases, grants the pinned `O_RDONLY` FD via `kira_portal_grant_fd()`, and closes+clears single-shot slots immediately.
  - `include/kira_waydroid.h` (+18 LOC) & `src/kira_waydroid.c` (+70 LOC): **P5 Part B** — parent-side PSI-v2 throttled `readahead(2)` prefetcher using `kira_psi_classify_bp()`. Caps: `<=8` extents, `15 ms` total `CLOCK_MONOTONIC` wall-clock cap (checked before each extent), `S_ISREG` + `st_size` bounds check; `NONE` -> `<=256 KiB`/ext (`<=2 MiB` total), `ELEVATED` -> `<=64 KiB`/ext (`<=512 KiB` total), `CRITICAL` -> `0 B` (skip).
  - `include/kira_gaming.h` (+15 LOC) & `src/kira_gaming.c` (+30 LOC): **P1 Gaming Slice** — `SYS_futex_waitv` (449) runtime probe (`kira_gaming_probe_futex_waitv()`, calling `syscall(449, NULL, 0, 0, NULL, 0)` and checking `errno != ENOSYS`) + `kira_gaming_futex_waitv_bounded()` enforcing `1 <= nr <= 16`, `1 <= max_ms <= 5000`, `CLOCK_MONOTONIC` absolute `struct timespec` (banning `timeout == NULL` and `PTHREAD_MUTEX_ROBUST`).
```c
#define KIRA_PICKER_MAX_LEASES    16U
#define KIRA_PREFETCH_MAX_EXTENTS 8U
#define KIRA_PREFETCH_MAX_MS      15U
#define KIRA_FUTEX_WAITV_MAX      16U
#define KIRA_FUTEX_WAITV_MAX_MS   5000U

typedef enum { KIRA_MEDIA_UNKNOWN=0, KIRA_MEDIA_JPEG, KIRA_MEDIA_PNG,
               KIRA_MEDIA_WEBP, KIRA_MEDIA_ISOBMFF } kira_media_kind_t;
typedef struct {
    uint8_t  token[16];     /* 128-bit CSPRNG token */
    uint64_t expires_ns;    /* CLOCK_MONOTONIC deadline */
    int      ro_fd;         /* O_RDONLY|O_CLOEXEC from kira_portal_open_beneath(..., 0) */
    uint32_t peer_uid;      /* Enforced via SO_PEERCRED on redeem */
    uint8_t  media_kind;
    uint8_t  single_shot;
    uint8_t  in_use;
    uint8_t  pad[21];       /* 64 B aligned; 16 slots = 1,024 B static BSS */
} kira_picker_lease_t;

typedef struct { uint64_t offset; uint32_t length; uint32_t flags; } kira_prefetch_extent_t;
typedef struct { uint64_t val; uint64_t uaddr; uint32_t flags; uint32_t reserved; } kira_futex_waitv_t;

int  kira_picker_mint_uri(int root_dirfd, const char *rel_path, uint32_t peer_uid,
                          uint32_t ttl_sec, uint8_t single_shot,
                          char uri_out[64], kira_media_kind_t *kind_out);
int  kira_picker_redeem_fd(int sock_seqpacket, const char *uri); /* SO_PEERCRED internal */
void kira_picker_sweep_expired(uint64_t now_ns);
int  kira_wd_probe_psi_mem(const char *psi_path, uint32_t *some_bp, uint32_t *full_bp,
                           kira_psi_level_t *out_level);
int  kira_wd_prefetch_profile(int base_dirfd, const char *rel_file,
                              const kira_prefetch_extent_t *ext, size_t n_ext,
                              kira_psi_level_t psi, size_t *bytes_queued_out);
int  kira_gaming_probe_futex_waitv(void); /* 1=supported, 0=-ENOSYS */
int  kira_gaming_futex_waitv_bounded(const kira_futex_waitv_t *v, uint32_t nr, uint32_t max_ms);
```
- **Explicit exclusions:** Zero child seccomp-BPF widening (`MADV_WILLNEED` stays `SECCOMP_RET_KILL_PROCESS` in `kira_run.c:1609`; `__NR_readahead`/`__NR_openat2` stay absent from worker allowlist); **no `KiraLockVault` (`P4`)** (avoids `+45–60 KiB` link bomb pulling `kira_fido2_cbor.c`/`kira_vault.c` into `kira-run`); no `io_uring` `PBUF_RING`; no 7th daemon; no `kira_mglru_psi.c` linked into `kira-run`.

### 3. Adversarial Self-Q&A & Verification / SecGate Check 84
- **Q1: Holding an open `O_RDONLY` FD in `kira_picker_lease_t` avoids the `/proc/self/fd` `O_NOFOLLOW` `-ELOOP` trap, but could a malicious client mutate the shared open file description (OFD) seek offset across repeated reads, or exhaust `RLIMIT_NOFILE`?**
  **A1:** With `KIRA_PICKER_MAX_LEASES=16`, at most 16 FDs are held concurrently (`<=1.5%` of default `1024` `RLIMIT_NOFILE`), and `single_shot=1` closes the broker's copy immediately after `SCM_RIGHTS` send. For multi-redeem (`single_shot=0`), concurrent readers share the OFD offset (`pread(2)` safe; `read(2)` shares cursor) — documented as an explicit trade-off, with `lseek(ro_fd, 0, SEEK_SET)` before grant and `single_shot=1` as default.
- **Q2: On kernels `<5.16` or seccomp-filtered containers where `SYS_futex_waitv` returns `-ENOSYS` or `-EPERM`, does `kira_gaming_probe_futex_waitv()` misclassify `fsync` availability?**
  **A2:** Passing `(NULL, 0, 0, NULL, 0)` returns `-EINVAL` on kernels with `futex_waitv` support (fast, zero-sleep probe) and `-ENOSYS`/`-EPERM` when absent or blocked; `kira_gaming_probe_futex_waitv()` returns `1` **only** on `errno == EINVAL`, otherwise `0` (clean fallback to `KIRA_SYNC_ESYNC` or `/dev/ntsync`).
- **Verification & SecGate Check 84:** Extend `kira-run --selftest` + SecGate **Check 84**: (1) mint/redeem roundtrip over `SOCK_SEQPACKET` verifies `O_RDONLY` (`F_GETFL & O_ACCMODE == O_RDONLY`), symlink/dir rejection, wrong-UID `SO_PEERCRED` denial (`-EACCES`), single-shot replay rejection (`-ENOENT`), and 17th-lease `-ENOSPC`; (2) PSI-v2 `readahead` skips (`0 B`) at `KIRA_MGLRU_PSI_CRITICAL`, enforces `<=8` extents and `<=15 ms` wall-clock cap, and rejects non-regular files (`-EINVAL`); (3) `kira_gaming_futex_waitv_bounded()` rejects `nr==0`, `nr>16`, `max_ms==0`, `max_ms>5000` (`-EINVAL`) and never blocks unbounded; (4) static audit confirms `kira_run.c:1609` `madvise` allowlist unchanged, `0` `malloc` calls, and 6-binary total `<= 4.0 MiB`.

---

# Part 4 — Team 4: `kira-ai` Intelligence, Security & Zero-Bloat

## Team 4 (`kira-ai` Intelligence, Security & Zero-Bloat) — Wave 30 RFC (`RFC-W30-T4`)

### 1. Live Baseline Strengths vs. Verified Bugs (`build/kira-ai`)
- **Verified Strengths:** Pure-C11 `build/kira-ai` (`516 KiB` ELF; `.text = 458,690 B`, `.data = 3,248 B`, `.bss = 186,520 B`; `ldd` strictly `libm.so.6` + `libc.so.6`). Strong primitives already live: `kira_manifest_pin_t` & evidence masks (`include/kira_skill_cfi.h:14-69`), `<=128 B` L1 `kira_sd_mtree_t` w/ `KIRA_SD_QUAR_ISOLATED` (`include/kira_spec_decode.h:470-484`), `kira_think_gate_t` + `kira_sampler_entropy_gate` (`include/kira_sampler.h:122-178`), and tainted routing (`src/kira_ai.c:2654-2680`).
- **Verified Live Bugs & Debt:**
  1. **`src/kira_sampler.c:148,321,370,390` (`1.7 MiB/tok` Heap Churn + `qsort`):** `KIRA_SAMPLER_STACK_CAP = 1024U`; on 32K–152K vocabs, `kira_sampler_sample()` runs `calloc(V,1)` + `malloc(4V)` + `malloc(8V)` + full-vocab `qsort()` every token.
  2. **`src/kira_rope.c:41-68` (`16–64 MiB` Heap Trig Tables):** `kira_rope_precompute()` `malloc`s `cos_table` + `sin_table` (`2 * max_seq_len * (head_dim/2) * 4 B`), wasting `16 MiB` at 32K and `64 MiB` at 128K ctx.
  3. **`src/kira_ai.c:1170-1176` Duplicate Pin & Unisolated MCP Routing:** Private `kira_mcp_manifest_pin_t` duplicates `include/kira_skill_cfi.h:45` (`kira_manifest_pin_t`), and `kira_mcp_route_plain_tainted()` (`src/kira_ai.c:2654`) lacks cross-server `<ns>::<tool>` binding, duplicate-key rejection, and schema closure.
  4. **`src/kira_spec_decode.c:1257-1285` Greedy-Only Micro-Tree:** `kira_sd_mtree_verify()` only accepts exact token-ID matches; no lossless stochastic tree verification.

### 2. Wave 30 Scope, Exact Files & C11 Contracts
| ID | Score | Exact Files | Scope & Mandatory Trims | Net LOC | RAM / BSS Delta |
|---|---:|---|---|---:|---|
| **`J4`** | 92.0 | `include/kira_sampler.h`, `src/kira_sampler.c` | Zero-alloc pre-softmax `Top-nσ` + bounded `DRY` + 256-entry stack min-heap + `rep_set[512]` capped `<=256` unique tokens (LF `<=0.5`), `tok < vocab_size`, shifted `double` variance + `isfinite(var)`; **cut XTC & Mirostat-v2** | `~220` | `0 B` BSS / **`-1.7 MiB/tok` heap** |
| **`J7`** | 87.7 | `include/kira_skill_cfi.h`, `src/kira_skill_cfi.c`, `src/kira_ai.c` | `KiraMCPOriginGuard`: `8 servers / 32 tools / 8 params`, `canonical[84]` (fixes 81B>80B), dup-key JSON reject in `tools/call`, strip non-ASCII in `KIRA_MCP_TRUST_UNTRUST` desc, wipe `$KSLOT_*` on `server_id` reuse, unify `kira_ai.c:1176` onto `kira_manifest_pin_t`, wire into `kira_mcp_route_plain_tainted()` | `~420` | `~14 KiB` BSS / `0 B` heap |
| **`J3`** | 85.7 | `include/kira_spec_decode.h`, `src/kira_spec_decode.c` | Lossless probabilistic micro-tree traversal (`kira_sd_mtree_verify_prob()`), `KIRA_SD_QUAR_ISOLATED` first-line check, `__builtin_mul_overflow` on `(count+1)*vocab_size` (`vocab_size <= 1<<20`), `Z > 1e-12f` fallback, **internal-node residual bonus fix** | `~255` | `0 B` BSS / `0 B` heap (`<=192 B` stack) |
| **`J6`** | 80.0 | `include/kira_rope.h`, `src/kira_rope.c` | Zero-heap Base + YaRN NTK-by-parts (`attn_mscale = 0.1f*logf(s)+1.0f`), `double` `fmod(..., 2*M_PI)` phase reduction, stack transient scratch; retire `cos_table`/`sin_table` heap allocs | `~140` | `~1 KiB` BSS / **`-16..-64 MiB` heap** |

```c
/* J4 (include/kira_sampler.h): zero-alloc Top-nσ + DRY (no XTC/Mirostat) */
typedef struct { float top_nsigma; float dry_multiplier; float dry_base; uint16_t dry_min_len; } kira_sampler_ext_t;
int32_t kira_sampler_sample_zeroalloc(const float *logits, size_t vocab_size, const uint32_t *recent,
                                      size_t recent_len, const kira_sampler_params_t *p,
                                      const kira_sampler_ext_t *ext, kira_sampler_rng_t *rng);

/* J7 (include/kira_skill_cfi.h): trimmed ~14 KiB BSS + unified manifest pin */
#define KIRA_MCP_MAX_SERVERS 8U
#define KIRA_MCP_MAX_TOOLS   32U
#define KIRA_MCP_MAX_PARAMS  8U
typedef enum { KIRA_MCP_TRUST_LOCAL = 0, KIRA_MCP_TRUST_PINNED = 1, KIRA_MCP_TRUST_UNTRUST = 2 } kira_mcp_trust_t;
typedef struct { char name[24]; uint8_t type_tag; uint8_t required; uint16_t flags; } kira_mcp_param_spec_t;
typedef struct {
    uint8_t server_id; kira_mcp_trust_t trust; char canonical[84]; char bare_name[64];
    char projected_desc[128]; uint8_t param_count; kira_mcp_param_spec_t params[KIRA_MCP_MAX_PARAMS];
} kira_mcp_tool_origin_t;
int kira_mcp_origin_register_server(uint8_t server_id, const char *ns_prefix, kira_mcp_trust_t trust,
                                    const kira_manifest_pin_t *pin); /* wipes $KSLOT_* bound to server_id */
int kira_mcp_origin_check_dispatch(uint8_t server_id, const char *canonical, const char *args_json,
                                   size_t args_len, uint64_t taint_mask, uint16_t origin_server_mask);

/* J3 (include/kira_spec_decode.h): lossless traversal + internal-node residual bonus */
int kira_sd_mtree_verify_prob(kira_sd_mtree_t *t, const float *target_probs_flat, size_t vocab_size,
                              const float *draft_probs, uint16_t caller_seq_id, uint64_t *rng_state,
                              uint32_t *out_accepted, int32_t *out_bonus_tok);

/* J6 (include/kira_rope.h): zero-heap Base + YaRN NTK-by-parts */
typedef struct { size_t head_dim; float theta_base; float scale; float beta_fast; float beta_slow; float attn_mscale; } kira_rope_yarn_t;
int kira_rope_yarn_init(kira_rope_yarn_t *y, size_t head_dim, float theta_base, float scale, float beta_fast, float beta_slow);
int kira_rope_yarn_apply(const kira_rope_yarn_t *y, float *vec, size_t pos);
```

- **LOC / BSS / ELF Budget:** Total net `+1,035 LOC` (`~16 KiB` `.text` → `build/kira-ai` `<= 536 KiB` ELF, `.bss <= 202 KiB`, `0 B` new heap, net `-1.7 MiB/tok` + `-16..64 MiB` heap eliminated). `ldd build/kira-ai` **strictly `libm.so.6` + `libc.so.6`**; zero 7th daemon, zero C++/Python/SQLite/FAISS.
- **Explicit Wave 30 Exclusions:**
  - **No `J9` Vamana:** `6.4 MiB` RAM linear `bin512` scan (`0.6–1.0 ms`, 100% recall) beats SSD `pread()` graph (`2–5 ms`, 90–94%), plus `MAX_HOPS*24 = 3,072 > visited[2048]` infinite-probe DoS.
  - **No `J14` Keystroke Prefill:** Materializing unsent/deleted passwords into KV RAM/APC on a 220 ms pause is a severe privacy leak + laptop P-core turbo thrashing.
  - **No `J2` MoE `MADV_WILLNEED`:** `src/kira_run.c:1617-1638` kills `MADV_WILLNEED` (`3`) via `SECCOMP_RET_KILL_PROCESS`, and `MAP_PRIVATE` `MADV_DONTNEED` does not evict Linux page cache.
  - **No Jet-Long Bifocal (`J6` cut):** 8×–20× FLOP undercount (`4.3 GFLOPs` + `16.8M cosf/sinf`/tok at 32K) and breaks `J5` Quest bboxes.

### 3. Adversarial Self-Q&A & Verification / SecGate Check 85
- **Q1 (`J3` Losslessness):** *If internal node $u$ is accepted after all its drafted children are rejected, why does sampling from `target_probs_flat[(u+1)*V]` break losslessness?* **A:** Because rejected children $c \in \text{children}(u)$ already consumed acceptance probability mass at $\text{tok}_c$. `kira_sd_mtree_verify_prob()` MUST subtract `rej_mask & children(u)`'s mass $p_u(\text{tok}_c)$ in $O(1)$ space and renormalize by $Z_u > 10^{-12}$ (falling back to exact root row if $Z_u \le 10^{-12}$).
- **Q2 (`J4` & `J7` DoS/Bypass):** *Can a 512-token unique history hang `rep_set[512]`, or can duplicate JSON keys / Cyrillic homoglyphs bypass `J7`?* **A:** Blocked deterministically: `J4` caps `rep_set` insertion to `<=256` unique tokens (`tok < vocab_size`, `UINT32_MAX` sentinel-free) so probe length is strictly bounded; `J7` rejects any duplicate key in `tools/call` before dispatch, strips/rejects non-ASCII bytes in `KIRA_MCP_TRUST_UNTRUST` descriptions, enforces `canonical[84]` with `snprintf` overflow rejection, and wipes `$KSLOT_*` handles on `server_id` reuse.
- **Verification & SecGate Check 85 Criteria:**
  1. **Zero-Alloc & Zero-Bloat Gate:** `ldd build/kira-ai` shows strictly `libm.so.6` + `libc.so.6`; `size build/kira-ai` `.bss <= 205 KiB`, ELF `<= 540 KiB`; `kira_sampler_sample_zeroalloc` at `vocab_size = 128000` and `kira_rope_yarn_apply` at `pos = 131072` execute with **0 `malloc`/`calloc` calls** (verified via allocator hook/counter).
  2. **SecGate Check 85 (`KiraMCPOriginGuard` + `J3`/`J4`):** Must pass negative tests for (a) 81-byte canonical boundary & truncation, (b) duplicate JSON key smuggling in `tools/call`, (c) non-ASCII homoglyph in untrusted tool description, (d) cross-server `origin_server_mask` taint & `server_id` slot-reuse `$KSLOT_*` wipe, (e) `J3` `KIRA_SD_QUAR_ISOLATED` cross-`seq_id` `-EACCES`, `(count+1)*V` overflow `-EINVAL`, and internal-node residual chi-squared equivalence, (f) `J4` 512-unique-token `rep_set` termination + `NaN`/`Inf` logit safety.
  3. **Regression:** `make` clean (`-Wall -Wextra -Werror`), all existing selftests (`kira_skill_cfi_selftest`, `kira_manifest_pin_selftest`, `kira_sd_mtree_selftest`, `kira_rope` norm/invariance, `kira_sampler`) pass `0` failures.

---

# Part 5 — Adversarial Binary Budget, Linker Guardrails & Verification Matrix

# RFC-W30 Audit & Verification Contract (Auditor A5)

**Scope:** Live ELF budget, linker anti-bloat guardrails, and Wave 30 verification matrix (`kiraos-os`, baseline audited 2026-12-10).

## 1. Live 6-Binary Size & Section Baseline

Measured via `stat -c '%s %n' build/kira-*` and `size build/kira-*`:

| Binary | File Size (B) | File Size (KiB) | `.text` (B) | `.data` (B) | `.bss` (B) |
|---|---:|---:|---:|---:|---:|
| `build/kira-compositor` | 954,784 | 932.4 | 818,277 | 12,840 | 65,536 |
| `build/kira-init` | 842,984 | 823.2 | 736,236 | 4,236 | 99,936 |
| `build/kira-run` | 737,680 | 720.4 | 646,657 | 5,264 | 112 |
| `build/kira-pkg` | 619,024 | 604.5 | 548,286 | 7,048 | 56 |
| `build/kira-ai` | 527,416 | 515.1 | 458,690 | 3,248 | 186,520 |
| `build/kira-ctl` | 304,280 | 297.1 | 262,949 | 2,232 | 99,904 |
| **Total (6 binaries)** | **3,986,168** | **3,892.7** | **3,471,095** | **34,868** | **452,064** |

- **Aggregate ELF size:** `3,986,168 B` (`3.802 MiB`, `95.04%` of `4.000 MiB` hard cap = `4,194,304 B`).
- **Hard-cap headroom (`4.000 MiB`):** `208,136 B` (`203.3 KiB`).
- **Soft-target headroom (`3.900 MiB` = `4,089,446 B`):** `103,278 B` (`100.9 KiB`).
- **`.bss` watch:** `452,064 B` (`441.5 KiB`) zero-init RAM (led by `kira-ai` `186,520 B`, `kira-init` `99,936 B`, `kira-ctl` `99,904 B`); does not inflate on-disk ELF, but new static buffers >`16 KiB` must stay bounded.

## 2. Linker Anti-Bloat Guardrails & Per-Team ELF Delta Caps

- **Current `Makefile` flags (lines 2–6):** `CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Iinclude` plus `-fcf-protection=full -Wl,-z,ibt,-z,shstk` on `x86_64` (and `-Wl,-z,now` on `kira-init`). It does **not** currently enable `-ffunction-sections -fdata-sections -Wl,--gc-sections`.
- **Empirical `--gc-sections` trial (isolated temp build, unstripped `.symtab` intact, CET `IBT, SHSTK` notes verified via `readelf -n`):**
  - `kira-init`: `842,984 -> 157,992 B` (`-684,992 B` / `-81.26%`)
  - `kira-compositor`: `954,784 -> 213,504 B` (`-741,280 B` / `-77.64%`)
  - `kira-run`: `737,680 -> 242,056 B` (`-495,624 B` / `-67.19%`)
  - `kira-pkg`: `619,024 -> 197,784 B` (`-421,240 B` / `-68.05%`)
  - `kira-ai`: `527,416 -> 243,152 B` (`-284,264 B` / `-53.90%`)
  - `kira-ctl`: `304,280 -> 227,848 B` (`-76,432 B` / `-25.12%`)
  - **Total safe savings:** `2,703,832 B` (`2.579 MiB`, `-67.83%`), reducing total ELF to `1,282,336 B` (`1.223 MiB`) and expanding hard-cap headroom to `2,911,968 B` (`2.777 MiB`).
- **Safety preconditions before enabling `--gc-sections`:**
  1. Never add `-s`/`strip` (preserve `.symtab`, DWARF/unwind, and `NT_GNU_PROPERTY_TYPE_0` `IBT, SHSTK` notes checked by SecGate Check 65).
  2. Annotate `KIRA_RESCUE_SECTION` in `src/kira_rescue16k.c` with `__attribute__((used, section(".kira_rescue")))` so SecGate's `objdump -h build/kira-init` `.kira_rescue` size check never sees a GC'd section.
  3. Confirm all `nm`/`strings` SecGate assertions and every `--selftest` target pass post-link.
- **Wave 30 Per-Team ELF Delta Caps (enforced even without `--gc-sections` to hold `<= 3.900 MiB` soft / `<= 4.000 MiB` hard):**
  - **Team 1 (`kira-init`, `kira-ctl`, `kira-pkg`):** `<= +24 KiB` (`+24,576 B`) combined
  - **Team 2 (`kira-compositor`):** `<= +24 KiB` (`+24,576 B`)
  - **Team 3 (`kira-run`):** `<= +24 KiB` (`+24,576 B`)
  - **Team 4 (`kira-ai`):** `<= +24 KiB` (`+24,576 B`)
  - **Aggregate cap:** `<= +96 KiB` (`+98,304 B`) -> worst-case `4,084,472 B` (`3.895 MiB` `<= 3.900 MiB`, preserving `109,832 B` / `107.3 KiB` under `4.000 MiB`). No duplicate `.c` files linked across binaries without justification.

## 3. Master Wave 30 Verification Matrix

| Gate | Command / Assertion | Pass Criterion |
|---|---|---|
| Build | `make clean && make all` | Exit `0`, `0` warnings (`-Wall -Wextra -Werror`), total ELF `<= 3.90 MiB` (`<= 4.00 MiB` hard) |
| QA Suite | `make qa` | `405+` PASS, `0` FAIL |
| SecGate | `bash scripts/kira-security-gate.sh` | **Checks 1–85** PASS, `0` FAIL (pattern: `Check Na` symbol `grep` + `Check Nb` live `--selftest` & linkage/syntax, matching Check 81): **Check 82** (T1), **Check 83** (T2), **Check 84** (T3), **Check 85** (T4) |
| Benchmarks | `make bench` | `6/6` PASS, no regression vs Wave 29 (`633 ms`) |
| Pure-C11 AI | `ldd build/kira-ai` | Only `linux-vdso.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` (zero `libllama`/`libstdc++`) |
| Visual QA | `1920x1080` Chromium headless render of `kira-shell` | Clean layout, `0` console/JS errors (`node --check`), zero clipped/overlapping HUD or dock elements |
