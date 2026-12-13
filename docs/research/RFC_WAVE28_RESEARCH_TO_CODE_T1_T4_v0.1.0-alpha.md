# RFC-W28: Clean-Room Research-to-Code Synthesis Blueprint (Teams 1–4)

**Target:** KiraOS `v0.1.0-alpha` (strictly 6 pure-C11 binaries: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; zero 7th daemon; 4–8 GiB RAM laptop target; strict clean-room — zero proprietary code copied).  
**Date:** 2026-12-09 | **Inputs Synthesized:** `QNA_INDEX.md` (**64 OS Subsystems**), Wave 21 Cross-OS Cycle 8 (Studies 60–61, `L1`–`L8`), Wave 22 Local Archive Cycle 7 (Studies 62–63, `N53`–`N60`), AI Intelligence Self-Reward Cycle 8 (Study 64, `H1`–`H14`).

---

## 1. Executive Synthesis Matrix (Already Ahead vs. Real Gaps vs. Rejected Over-Engineering)

| Team | Already Shipped / Ahead in `v0.1.0-alpha` | Verified `RFC-W28` Clean-Room Targets | Strictly Rejected / Cut (Anti-Bloat) |
| :--- | :--- | :--- | :--- |
| **Team 1** (`kira-init`, `kira-pkg`, `kira-ctl`) | **Check 74 PASS:** `N56` `Kira-QuorumProbe`, `N57` `Kira-LeaseSeal`, `L1` `Kira-MGLRU-PSI`, `N53` `Kira-RelocCAS`, `N54` `Kira-WORM-Ratchet` | **W28/W29 Polish:** Wire `L1` `EPOLLPRI` into `kira_evloop.c` + 0s-dwell `memfd_secret` into `kira_vault.c`; salvage `L3` `-Wl,-z,pack-relative-relocs` (`DT_RELR`) & `statvfs` check + `L4` `-mbranch-protection=standard` | `N55` DeadmanMux, `N58` SEAL ML-KEM, `N59` ZeroSpool (134 MiB OOM), `N60` SealedArena-SM, `L3` `KiraAssetStream`, `L4` PID-1 TPM2 Quote |
| **Team 2** (`kira-compositor`, `kira-shell`) | WCAG glass blur, `K6` thermal blur-shedding, `K7` `FB_DAMAGE_CLIPS` + 0%-idle GPU sleep, `N50` Kira-Akshara, `K8` AmbientDrop/IntentGate | **`RFC-W28-T2` (Check 75):** `L2` `Kira-WaylandFifoLock` (`wp_fifo_v1` 4-slot ring, fail-closed `ext-session-lock-v1` + `VT_LOCKSWITCH` + screencopy gate, PipeWire 3-state quantum `256/1024/2048`) + `L7` `Kira-ExposeMica` (pure-C11 Exposé grid math + one-shot Rec.709 Mica luma) + live `1920x1080` `kira-shell` UI | `wp_commit_timing_v1` mid-frame `timerfd` (deferred until real VRR DRM QA), 10 Hz GL/PBO `glReadPixels`, 7th shell IPC daemon |
| **Team 3** (`kira-run`, runtime scripts) | `Z4` `KiraAppFreeze`, `Q7` `ADPF->uclamp`, `N45` `Kira-HorizonDNS`, `N46` `Kira-ActMap`, `N49` `Kira-FHR`, `K1` `seccomp(-ENOSYS)` io_uring | **`RFC-W28-T3` (Check 76):** `L5` Waydroid `0 MiB` idle (`cgroup.kill=1` + `populated 0` wait before `umount2(..., 0)`, `sys.use_memfd=true`, `suspend_action=none`, `rust_binder` probe, ZIP-bomb-guarded ART `.dm` extractor via `kira_zip.c`), `L6` Lacros-free PWA + `fscrypt` v2 (`FS_IOC_ADD_ENCRYPTION_KEY` w/ FS probe), `L4` `PR_MTE_TCF_SYNC` | `.so` string scanning, Lacros double-Chromium, `crosvm` 350–600 MiB VM bloat, duplicate seccomp/QUIC wrappers |
| **Team 4** (`kira-ai`, `libm`+`libc` only) | `G7` `KiraSkillCFI`, `G6` `kira_kvguard`, `G14` `KIRA_FASTPATH_BI`, `G1` `IQ4_NL`, `G8` `KiraTripwire`, `F7` `kira_ifc`, `kira_fs_inotify` | **`RFC-W28-T4` (Check 77):** `H7` `KiraManifestPin` (`89.8`, `~170 LOC` in `kira_skill_cfi.c`), `H2` `kira_gguf_shard_win` (`88.8`, unblocks P0 64 MiB GGUF cap via 64–128 MiB sliding window + `madvise`/`pread`), `L8` Zero-Screenshot `inotify` Recall + 48 KiB `kira_undo_journal_t` (`87.0`), `H3` `kira_sd_mtree` (`86.5`, 112 B L1 micro-tree, `N<=4`) | `H4`, `H9` (dup `kira_vec.h`+SIGBUS), `H12` (704 KiB), `H14` (hidden ASR binary), always-on screenshot Recall |

---

## 2. Detailed Team 1–4 Clean-Room Audit & Implementation Blueprints


# RFC-W28/W29 Team 1 Synthesis Audit & Next-Wave Blueprint (Check 74 Baseline)
**Date:** 2026-12-09 | **Repo:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` | **Baseline:** `v0.1.0-alpha`, 6 pure-C11 binaries (zero 7th daemon), Check 74 PASS (`396/396` QA, `171/171` SecGate, `6/6` Bench `617 ms`, `3.8 MiB`)

## 1. Live Codebase Audit: Shipped (`RFC-W28-T1`) vs. Remaining Salvage vs. Rejected
| Item | Status in Live Repo | Audit Verdict & Exact Gap |
| :--- | :--- | :--- |
| **`N56` `Kira-QuorumProbe`** | `src/kira_quorum_probe.c` (299L), `include/kira_quorum_probe.h` (62L) | **Selftest-only.** Linked in `kira-init` + `kira-ctl` (`kira_qprobe_selftest()` at `kira_init.c:3457`, `kira_ctl_main.c:4814`). **Missing:** `kira-run --probe-fd` seccomp helper + `kira_uevent.c` block-`add` hook. |
| **`N57` `Kira-LeaseSeal`** | `src/kira_lease_seal.c` (314L), `include/kira_lease_seal.h` (56L) | **Selftest-only.** Drops Opt 121/252, validates Opt 114 `https://`, HMAC-SHA256 seals. **Missing:** `kira-run` zero-`CAP_NET_ADMIN` parser IPC (`SOCK_SEQPACKET`) + `kira_dhcp.c`/`kira_net_iso.c` live Netlink commit. |
| **`L1` `MGLRU/PSI/memfd_secret`** | `src/kira_mglru_psi.c` (274L), `include/kira_mglru_psi.h` (41L) | **Selftest-only + 2 Security Bugs.** `kira_mglru_apply_live()` never called at PID-1 boot. **BUG (`kira_mglru_psi.c:150-185`):** `memfd_secret` `MAP_SHARED` path omits `MADV_DONTFORK`; fallback `MAP_PRIVATE` omits `MADV_WIPEONFORK`. |
| **`N53` `Kira-RelocCAS`** | `src/kira_reloccas.c` (376L), `include/kira_reloccas.h` (37L) | **Selftest-only + Stack Risk.** Linked in `kira-pkg` (`kira_pkg.c:6075`). **Missing:** `kira_txpkg.c`/`kira_delta.c` apply wiring (`O_TMPFILE` + `renameat2`). **Risk (`kira_reloccas.c:139-140`):** `128 KiB` stack buffers (`base_work`+`target_work`). |
| **`N54` `Kira-WORMChain`** | `src/kira_worm_ratchet.c` (256L), `include/kira_worm_ratchet.h` (67L) | **Selftest-only.** 256-slot Lane A + 24×32 Lane B + 64-entry LRU + 64-rec Merkle ratchet + `kira_secure_zero()`. **Missing:** `kira_logq.c` integration, `SO_PEERPIDFD` tagging, async TPM2 PCR-15 extend. |
| **`L1` `EPOLLPRI` Reactor** | `src/kira_evloop.c` (654L), `include/kira_evloop.h` (97L) | **UNSHIPPED.** `KIRA_EV_READ`/`WRITE`/`ERR` only (`kira_evloop.h:22-24`); zero `EPOLLPRI` support. `kira_init.c:2086` still polls PSI. |
| **`L1` `kira_vault.c` Secret** | `src/kira_vault.c` (1,509L), `include/kira_vault.h` (156L) | **UNSHIPPED.** `enc_key`/`mac_key` sit in plain `kira_vault_t` RAM; `kira_mglru_psi.c` not linked into `kira-pkg`. |
| **`L3` `DT_RELR` + `statvfs`** | `Makefile` (60L), `src/kira_txpkg.c` (1,601L) | **UNSHIPPED.** Host `ld` (GCC 12.2) supports `-Wl,-z,pack-relative-relocs`, absent from `Makefile`; `kira_txpkg.c` has `FICLONE:808` but no `statvfs` free-vs-purgeable report. |
| **`L4` `PAC/BTI` + `MTE`** | `Makefile` (60L), `src/kira_run.c` | **UNSHIPPED.** `Makefile:4-6` handles `x86_64` CET only (no `aarch64` `-mbranch-protection=standard`); `kira_run.c` lacks `PR_MTE_TCF_SYNC`. |

**Rightly REJECTED Over-Engineering (Keep Permanently Out of Team 1):**
- **`N55` `Kira-DeadmanMux` (60.0):** x86 laptops lack USB-C UDC gadget; `DRM_IOCTL_SET_MASTER` fails (`EACCES`/`EBUSY`) on wedged compositor; bloats PID 1 with DRM/QR/Ed25519.
- **`N58` `Kira-SEAL` (53.0):** Userspace `kira_seal_xmit` bypassed by unmodified ELF/Proton `sendmsg()`; 1.5–2K LOC ML-KEM bloat; duplicates `kira_empop.c`/`kira_net_iso.c`/`kira_wireguard.c`.
- **`N59` `Kira-ZeroSpool` (68.0 DEFER):** 600 DPI RGBA page (`134.6 MiB`) OOMs `RLIMIT_AS=32 MiB`; overlaps `kira_print.c` (830L) & `N13`.
- **`N60` `Kira-SealedArena-SM` (55.5):** Duplicates `kira_mem_arena.c`/`kira_mseal.c`/`kira_capsule.c`; broken XOR `cap_token` in shared `memfd`; unsigned `NOTE.kira.bbits` privilege inversion.
- **`L3` `KiraAssetStream` & `MADV_POPULATE_READ`:** `execve()` discards VMAs; `io_uring` conflicts with `KIRA_URING_POLICY_ENOSYS`; Proton/DXVK ignores custom C APIs.
- **`L4` PID-1 TPM2 Attestation & Lockscreen Camera:** `TPM2_Certify`/`Quote` stalls PID 1 `80–250 ms` on SPI/CRB locks with zero verifier; zero laptop demand.

## 2. Adversarial Self-Q&A (Team 1 Synthesis Critique)
1. **Q: Did `RFC-W28-T1` actually close the Check 74 attack surface, or only add unit tests?**
   **A:** Only unit-tested library primitives (`1,519` `.c` LOC) shipped. `grep` confirms zero production call sites outside `--selftest` in `kira_init.c`, `kira_pkg.c`, and `kira_ctl_main.c`. W29 must wire live hooks without inflating binary size (`<= 3.9 MiB` budget) or adding a 7th daemon.
2. **Q: Why is `kira_secret_alloc()` in `src/kira_mglru_psi.c:150-185` a latent fork-leak bug?**
   **A:** `memfd_secret` requires `MAP_SHARED`, which survives `fork()` unless `madvise(p, len, MADV_DONTFORK)` is applied; the anonymous fallback omits `MADV_WIPEONFORK`. Wiring `kira_vault.c` before fixing both lines would leak decrypted keys into forked helpers.
3. **Q: Should `kira-pkg` link all of `kira_mglru_psi.c` just to get `kira_secret_alloc()`?**
   **A:** No—keep `kira_mglru_psi.c` linked into `kira-pkg` only if clean (`< 4 KiB` text, zero PID-1 deps; it only uses `kira_crypto.h` + POSIX syscalls), OR extract `kira_secret_alloc/burn` to `kira_crypto.c` so `kira-pkg` avoids dead MGLRU sysfs code. Linking `kira_mglru_psi.c` or moving 50 LOC to `kira_crypto.c` keeps zero new binaries.
4. **Q: Can `kira_rcas_encode_frame()` (`kira_reloccas.c:139`) crash constrained worker stacks?**
   **A:** Yes—two `65536`-byte VLAs/arrays (`128 KiB`) on stack risk `SIGSEGV` under tight `RLIMIT_STACK` or pthread stacks. Move them to caller-supplied `kira_rcas_scratch_t` or `static`/`calloc` bounded `<= 2 MiB`.
5. **Q: Does `-Wl,-z,pack-relative-relocs` break older glibc or `kira-init` `-Wl,-z,now`?**
   **A:** Host GNU `ld` (GCC 12.2 / glibc 2.36+) natively supports `DT_RELR` alongside `-Wl,-z,now` and `-fcf-protection=full`. Gate it with a Makefile probe (`$(shell $(CC) -Wl,-z,pack-relative-relocs ...)`) so cross-builds stay green.

## 3. Next-Wave `RFC-W28/W29 Team 1` Blueprint (Exact Files, APIs & Gates)
### Workstream A — `L1` Live Wiring & Security Fixes (`~185 LOC`)
- **`include/kira_evloop.h` & `src/kira_evloop.c`:** Add `#define KIRA_EV_PRI (1u << 3)` to `KIRA_EVLOOP_VALID_EVENTS`; map `KIRA_EV_PRI <-> EPOLLPRI` in `to_epoll_events()`/`from_epoll_events()`.
- **`src/kira_mglru_psi.c`:** Fix `kira_secret_alloc()` by adding `madvise(p, len, MADV_DONTFORK)` after `memfd_secret` `mmap()` and `madvise(p, len, MADV_WIPEONFORK)` in the `MAP_PRIVATE` fallback. Add `int kira_psi_open_trigger(const char *path, bool is_full, uint32_t stall_us, uint32_t win_us)` (opens `O_RDWR|O_NONBLOCK|O_CLOEXEC`, writes `kira_psi_format_trigger()`).
- **`src/kira_init.c`:** At PID-1 boot, call `kira_mglru_apply_live(&cfg, &applied)` and register `/proc/pressure/memory` (`some 70000 2000000`) with `kira_evloop_fd_add(loop, psi_fd, KIRA_EV_PRI, on_psi_pressure, ctx)`; rate-limit `kira_process_mrelease_pidfd()` to `<= 1` attempt per `2000 ms` after `pidfd_open()` cgroup/comm verification.
- **`src/kira_vault.c` & `include/kira_vault.h`:** Replace raw `enc_key[32]`/`mac_key[32]` fields during transient sign/decrypt with `kira_secret_buf_t` (`0s`-dwell: `kira_secret_alloc(64)` -> op -> `kira_secret_burn()`). Move `kira_secret_alloc`/`burn` to `kira_crypto.c` (or link `kira_mglru_psi.c` into `kira-pkg`).

### Workstream B — `L3` & `L4` Salvage (`~75 LOC` + `Makefile`)
- **`Makefile`:**
  - Probe and append `LDFLAGS += -Wl,-z,pack-relative-relocs` (`DT_RELR`) across all 6 binaries.
  - Add `ifeq ($(ARCH),aarch64)` -> `CFLAGS += -mbranch-protection=standard`.
- **`src/kira_txpkg.c` & `include/kira_txpkg.h`:** Add `typedef struct { uint64_t fs_free_bytes; uint64_t fs_avail_bytes; uint64_t cas_purgeable_bytes; uint64_t effective_avail_bytes; } kira_txpkg_space_t;` and `int kira_txpkg_query_space(const char *store_root, kira_txpkg_space_t *out)` using `statvfs()` + CAS GC-eligible object sum (honest free-vs-purgeable report before OTA/install).
- **`src/kira_run.c`:** In capsule child pre-`execve` hardening, invoke `prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC | (0xfffe << PR_MTE_TAG_SHIFT), 0, 0, 0)` guarded by `#ifdef __aarch64__` (ignoring `-EINVAL`/`-ENOSYS` on non-MTE silicon).

### Workstream C — Live Runtime Wiring of `N56`, `N57`, `N53`, `N54` (`~240 LOC`)
- **`N56` (`src/kira_run.c`, `src/kira_uevent.c`, `Makefile`):** Link `src/kira_quorum_probe.c` into `kira-run`; add `--probe-fd <fd>` seccomp-jailed mode calling `kira_qprobe_eval_snapshot()`; call from `kira_uevent.c` block-`add` with `kira_qprobe_mint_cap()` + pre-`mount(2)` `kira_qprobe_verify_cap()`.
- **`N57` (`src/kira_dhcp.c`, `src/kira_net_iso.c`):** Route untrusted DHCPv4 packets through `kira_ls_parse_and_seal()` in `kira-run` over `SOCK_SEQPACKET`, then `kira_ls_commit_quarantine()` (`rt_table=1000+ifindex`, `FRA_PRIORITY=600`) -> `kira_ls_promote_atomic()`.
- **`N53` (`src/kira_reloccas.c`, `src/kira_delta.c`, `src/kira_txpkg.c`):** Replace `128 KiB` stack arrays in `kira_rcas_encode_frame()` with `kira_rcas_scratch_t *`; wire `kira_rcas_apply_frame()` into `kira_txpkg.c` delta staging (`O_TMPFILE` -> `kira_txpkg_check_epoch_floor()` -> `renameat2(RENAME_EXCHANGE)`).
- **`N54` (`src/kira_logq.c`):** Embed `kira_wr_ctx_t` (`~1 MiB` fixed) into `kira_logq.c`; tag peers via `SO_PEERPIDFD` + `kira_wr_lru_get/put()`; emit async `kira_wr_checkpoint_t` to `kira_tpm2.c` PCR-15 queue.

### Verification Gates (Check 75 Acceptance Criteria)
1. **Build & ELF Hardening:** `make clean all` zero warnings (`-Werror`); `readelf -d build/* | grep RELR` confirms `DT_RELR` on all 6 binaries; `x86_64` CET (`IBT`/`SHSTK`) + `aarch64` `PAC/BTI` verified; total 6 binaries `<= 3.9 MiB`, strictly 6 binaries.
2. **Unit & Security Gates:** `kira_evloop` `EPOLLPRI` trigger test; `fork()` child test verifying `MADV_DONTFORK`/`MADV_WIPEONFORK` zero secret leakage in `kira_vault`; `kira_txpkg_query_space()` `statvfs` accuracy test; `kira-run --probe-fd` polyglot rejection + `kira_ls` Option 121/252 drop; `kira_reloccas` stack frame `< 4 KiB` (`-Wstack-usage=8192`).
3. **Full Suite:** `make test`, `make qa` (`>= 405/405` PASS, `0` FAIL), SecGate `100%` PASS, `make bench` `<= 650 ms`, `0%` idle CPU in `kira-init` with PSI `EPOLLPRI` armed.


# Team 2 Audit & Blueprint — `RFC-W28-T2` / `RFC-W29-T2` (Cycle 8 `L2` + `L7` Salvage)
**Date:** 2026-12-09 | **Scope:** `kira-compositor` (strictly 6 pure-C11 binaries, 0 7th daemon) | **Sources:** Studies 60 (`L2`) & 61 (`L7`), live `src/` & `shell/server/kira_bridge.mjs`

## 1. Where KiraOS `v0.1.0-alpha` Is Already Ahead (Verified in Live Code)
- **WCAG AA Glass Blur (zero GL/PBO):** `src/kira_compositor.c:266-285` (`kcomp_fill_glass_wcag`) + `src/kira_blur.c:636-651,740-850` (`kira_blur_solve_wcag_tint` integer Rec.709 `2126/7152/722`, `>=4.5:1` solver + `kira_blur_plan_kawase`).
- **Thermal Blur Shedding:** `src/kira_blur.c:899-907` (`kira_blur_effective_opaque` reads `kira_thermal_should_shed_blur`) wired in `src/kira_compositor.c:69,268,694-705` (80 °C shed -> 55 °C restore).
- **PipeWire Quantum Clamping:** `src/kira_pipewire.c:1269-1277` (`kira_pw_clamp_quantum`) + `include/kira_pipewire.h:347-348`.
- **Session-Lock Tracking:** `src/kira_wayland_layer.c:24,54-85,419,509,556,620` (`g_session_lock`) + `src/kira_wm.c:121,224-251` (`wm->session_locked`, pre-lock focus restore, drag cancel).
- **`FB_DAMAGE_CLIPS` + 0%-Idle GPU Sleep:** `include/kira_damage.h:165-191`, `src/kira_damage.c:807-860`, `src/kira_compositor.c:707-712` (`kira_damage_can_gpu_sleep(&dmg, 0U)`).

## 2. Live Architectural Gaps (`L2` + `L7` Salvage)
1. **Unlinked Scaffold Split-Brain (P0):** `src/kira_wl_fifo_lock.c` (343 LOC) and `src/kira_expose_mica.c` (371 LOC) exist on disk, **but are NOT in `Makefile:30` (`build/kira-compositor`) and NOT called anywhere in `src/`**. Meanwhile `shell/server/kira_bridge.mjs:4095-4310` serves `wp_fifo_v1`/`session_lock`/`pipewire_quantum`/`expose_mica` from JS helpers while `kira-compositor --selftest-t2` only runs W25–W27.
2. **`L2` `wp_fifo_v1` 4-Slot Ring:** `kira_fifo_ring_t` is not wired into `kira_compositor.c` scanout/damage-sleep; live loop (`kira_compositor.c:929`) still polls `usleep(16000)` instead of barrier/damage-gated idle sleep.
3. **`L2` Fail-Closed `ext-session-lock-v1` + `VT_LOCKSWITCH` + Screencopy Gate:**
   - **3 disconnected lock states:** `kira_slock_ctx_t` (`kira_wl_fifo_lock.h`), `g_session_lock` (`kira_wayland_layer.c:24`), `wm->session_locked` (`kira_wm.c:121`) can desync; `kira_wl_layer_set_session_lock` lacks PID auth and `KIRA_SLOCK_DEAD_FAILCLOSED`.
   - **Zero real `VT_LOCKSWITCH`:** `kira_wl_fifo_lock.c:113,124` only flips `bool vt_switch_locked`; `grep VT_LOCKSWITCH src/` is empty (`src/kira_vt.c` has no `ioctl(vt_fd, VT_LOCKSWITCH)` / `VT_UNLOCKSWITCH`).
   - **Ungated Screencopy:** `src/kira_wayland_screencopy.c` has zero lock check in `kira_scrcpy_manager_capture_output*()` / `kira_scrcpy_frame_copy()`, leaking framebuffers while locked or `DEAD_FAILCLOSED`.
4. **`L2` PipeWire 3-State Quantum (`256/1024/2048`):** `include/kira_pipewire.h:348` defines `KIRA_PW_MAX_QUANTUM 1024U`, silently clamping battery-idle `2048U` (23.4 IRQs/s @ 48 kHz) back to `1024U`! `kira_pipewire.c:1231` also hardcodes `256U` fallback without reading `kira_pw_qmode_t` from Game Mode (`g_cc_on[3]`) / AC state (`g_kcomp_thermal_shm.on_ac`).
5. **`L7` Salvage (Exposé + One-Shot Mica):** `kira_expose_pack_grid()` (<=16 tiles) and `kira_mica_sample_oneshot()` (64-px strided Rec.709) are unlinked from `kira_wm.c` and `kira_compositor.c` (`kcomp_draw_wallpaper` never caches a one-shot Mica tint).

## 3. Strictly Rejected Over-Engineering
- **`wp_commit_timing_v1` mid-frame `timerfd`:** Deferred to `RFC-W29-T2` pending real VRR DRM scanout QA (avoids periodic idle timer wakeups).
- **10 Hz OpenGL/PBO `glReadPixels`:** Rejected — `kira-compositor` is pure-C11 DRM/KMS + software SDF/Kawase (zero GL); one-shot wallpaper Rec.709 sampling + integer WCAG solver costs `<10 us`, `0%` idle CPU.
- **7th Shell IPC Daemon:** Rejected — strictly 6 C11 binaries; `kira_bridge.mjs` remains a stateless local UI bridge calling compiled binaries, never a resident OS daemon.

## 4. Adversarial Self-Q&A
- **Q1: Why reject `uid == euid` `SO_PEERCRED` for `ext-session-lock-v1`?**
  **A1:** Any same-UID app/compromised PWA could bind `ext-session-lock-v1`, lock/unlock arbitrarily, or spoof the lockscreen. Only a compositor-forked child PID or `kira-init`-attested PID (`kira_slock_authorize_client`) may lock/unlock; client death transitions to `KIRA_SLOCK_DEAD_FAILCLOSED` keeping `VT_LOCKSWITCH` asserted and screencopy denied until re-auth by `kira-init`.
- **Q2: What happens if `ioctl(vt_fd, VT_LOCKSWITCH)` returns `EPERM`/`ENOTTY` in headless/container QA?**
  **A2:** Split policy from syscall: `kira_vt_set_lockswitch(int vt_fd, bool lock)` issues real `VT_LOCKSWITCH`/`VT_UNLOCKSWITCH` on live `/dev/tty*` and returns `-errno` cleanly in headless mode while keeping `ctx->vt_switch_locked` + screencopy gate fail-closed.
- **Q3: Why does `KIRA_PW_MAX_QUANTUM = 1024U` silently break `L2` battery savings?**
  **A3:** `kira_pw_clamp_quantum(kira_pw_quantum_for_mode(KIRA_PW_MODE_BATTERY))` clamps `2048U -> 1024U`, doubling idle audio IRQs (`46.8/s` vs `23.4/s`). Must bump `KIRA_PW_MAX_QUANTUM` to `2048U`.
- **Q4: Doesn't `kira_bridge.mjs` already claim `RFC-W28-T2` is live?**
  **A4:** Yes — and that is a verification hazard. `kira_bridge.mjs:4121-4136` returns hardcoded JSON for `wp_fifo_v1`/`expose_mica` while `--selftest-t2` never executes `kira_wl_fifo_lock_selftest()` or `kira_expose_mica_selftest()`. `RFC-W28-T2` must link both `.c` files and fail `--selftest-t2` if any check fails.

## 5. Concrete Blueprint: `RFC-W28-T2` (Build Now) & `RFC-W29-T2` (Defer)

### `RFC-W28-T2` — Wire `L2` + `L7` Salvage into `kira-compositor` (Zero 7th Binary)
- **`Makefile` (`build/kira-compositor`):** Append `src/kira_wl_fifo_lock.c src/kira_expose_mica.c`.
- **`include/kira_vt.h` + `src/kira_vt.c`:** Add `int kira_vt_set_lockswitch(int vt_fd, bool lock);` wrapping `ioctl(vt_fd, lock ? VT_LOCKSWITCH : VT_UNLOCKSWITCH, 0)` (guarded `#ifdef VT_LOCKSWITCH`).
- **`include/kira_wayland_screencopy.h` + `src/kira_wayland_screencopy.c`:**
  - Add `KIRA_SCRCPY_ERR_LOCKED` to `kira_scrcpy_status_t` and `const kira_slock_ctx_t *slock;` (or `kira_scrcpy_manager_bind_slock(mgr, slock)`) on `kira_scrcpy_manager_t`.
  - Gate `kira_scrcpy_manager_capture_output*()` and `kira_scrcpy_frame_copy()` with `if (mgr->slock && !kira_slock_screencopy_allowed(mgr->slock)) return KIRA_SCRCPY_ERR_LOCKED;`.
- **`src/kira_wayland_layer.c` + `src/kira_wm.c`:** Synchronize `kira_wl_layer_set_session_lock()` and `kira_wm_set_locked()` from authoritative `kira_slock_ctx_t` transitions (`LOCKED`/`DEAD_FAILCLOSED` => locked; `UNLOCKED` => unlocked).
- **`include/kira_pipewire.h` + `src/kira_pipewire.c`:** Raise `#define KIRA_PW_MAX_QUANTUM 2048U`; add `uint32_t kira_pw_select_adaptive_quantum(bool game_mode, bool on_ac, bool audio_idle)` returning `kira_pw_clamp_quantum(256U | 1024U | 2048U)` and wire into `kira_pw_node_encode_pod()`.
- **`src/kira_compositor.c`:**
  - `#include "kira_wl_fifo_lock.h"` and `"kira_expose_mica.h"`.
  - Wire one-shot `kira_mica_sample_oneshot()` on wallpaper init/change (zero per-frame readback) and `kira_expose_pack_grid()` for overview layout.
  - Extend `--selftest-t2` with `RFC-W28-T2` block calling: `kira_wl_fifo_lock_selftest()`, `kira_expose_mica_selftest()`, screencopy-while-locked (`KIRA_SCRCPY_ERR_LOCKED`), `kira_pw_clamp_quantum(2048U) == 2048U`, and `kira_vt_set_lockswitch(-1, true) < 0` safe-error check.

### `RFC-W29-T2` — Deferred VRR & Live Scanout Hardening
- **`wp_commit_timing_v1` + VRR DRM scanout:** Implement presentation-time target scheduling only after real VRR DRM/KMS hardware QA confirms `0` spurious idle timer wakeups (`kira_damage_can_gpu_sleep == true` => disarm timer).
- **Event-driven compositor sleep:** Replace `kira_compositor.c:929` `usleep(16000)` with `epoll_wait` on evdev + DRM pageflip + IPC fds (`-1` timeout when `kira_damage_can_gpu_sleep && !kira_fifo_wait_barrier`).

## 6. Verification Gates (`RFC-W28-T2`)
1. **Build & Binary Cap:** `make build/kira-compositor` compiles clean (`-Wall -Wextra -Werror`, pure C11); total binaries strictly `6`.
2. **Unit/Selftest Gate:** `./build/kira-compositor --selftest-t2` prints `RFC-W28-T2 selftest PASS (fifo4=ok slock_failclosed=ok scrcpy_gate=ok pw_q3=ok expose_mica=ok)` and exits `0`.
3. **Security Gate:** Unauthorized PID lock/unlock rejected; lockscreen crash enters `KIRA_SLOCK_DEAD_FAILCLOSED` with `vt_switch_locked=true` and `kira_scrcpy_manager_capture_output() == KIRA_SCRCPY_ERR_LOCKED`.
4. **Perf/Anti-Bloat Gate:** `kira_pw_irq_rate_x10(48000, 2048) == 234` (8x IRQ drop vs 256); `0` heap allocs in `kira_wl_fifo_lock.c` & `kira_expose_mica.c`; `0` `glReadPixels`/`timerfd` symbols.


# RFC-W28-T3 — Team 3 Research-to-Code Synthesis Audit & Blueprint (L5 + L6 + L4 Salvage)
**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (strictly 6 C11 binaries, 0 7th daemon, 4–8 GiB laptop) | **Scope:** `L5` Waydroid `0 MiB` Idle, `L6` `fscrypt` v2 PWA, `L4` `PR_MTE_TCF_SYNC` Salvage

## 1. Live Codebase Strengths (Already Shipped — Do Not Duplicate)
- **`KiraAppFreeze` (`src/kira_cgroup.c:742–835`):** `read_cgroup_frozen_state()` + `kira_cgroup_kill(dirfd)` (`O_WRONLY|O_NOFOLLOW|O_CLOEXEC`) already shipped (RFC-W25-T3).
- **`ADPF -> uclamp` (`src/kira_gamemode.c:868–935`):** Closed-loop `SYS_sched_setattr` uclamp ramp (`0..768`) verified in `kira-run --compat-selftest` (`src/kira_run.c:6068`).
- **`Kira-HorizonDNS` (`src/kira_run.c:56,6119`):** DNS-rebinding guard + `net_iso` policy live for Android/PWA capsules.
- **`Kira-ActMap` (`src/kira_compat_capsule.c:395–745`):** Zero-XML Ed25519-signed sealed `memfd` (`MFD_ALLOW_SEALING`) with traversal/tamper/epoch checks (`src/kira_run.c:6086`).
- **`Kira-FHR` (`src/kira_fhr_ring.c:15–210`):** Lock-free `memfd` input/haptic ring with focus-neutral & 250 Hz haptics (`src/kira_run.c:6124`).
- **`seccomp(-ENOSYS)` `io_uring` (`src/kira_seccomp.c:1281`, `src/kira_run.c:6256`):** `KIRA_URING_POLICY_ENOSYS` active for `strict`/`pwa` (`scripts/kira-pwa-launch.sh:336`) vs `CVE_FILTER` for `gaming`.

## 2. Real Architectural Gaps (Verified in Live Code)
1. **`L5` Waydroid `0 MiB` Idle Teardown:** `src/kira_waydroid.c` only formats CLI strings (`waydroid session stop`) and validates static isolation (`:1615`). Neither `kira_cgroup.c` nor `kira_waydroid.c` polls `cgroup.events` for `populated 0` after `cgroup.kill = 1` before calling `umount2(target, 0)` (preventing `MNT_DETACH` FD-leak zombies and reclaiming 350–650 MiB Zygote/SystemServer RAM after 90s idle).
2. **`L5` `memfd` + `suspend_action` + `rust_binder`:** `scripts/kira-waydroid-bridge.sh` probes `/dev/binderfs` (`:174`) and `memfd` (`:188`), but never enforces `sys.use_memfd=true` or `persist.waydroid.suspend_action=none` (Wayland freeze #1940), nor probes `/dev/binderfs/features/` for Linux 6.18+ `rust_binder`. `include/kira_waydroid.h:38` has `persist.waydroid.suspend`, not `suspend_action`.
3. **`L5` ART `.dm` Baseline Profiles:** `src/kira_android_art.c` parses VDEX/OAT headers only. `src/kira_zip.c` (with `kira_zip_reader_open_bounded()`, `KIRA_ZIP_ERR_BOMB`, `kira_zip_path_is_safe()`) is linked only into `build/kira-pkg` (`Makefile:22`), **not** `build/kira-run` (`Makefile:18`). No bounded `.dm` (`primary.prof`) extractor exists.
4. **`L6` `fscrypt` v2 PWA Profile Lock:** `src/kira_pwa.c` & `scripts/kira-pwa-launch.sh` already enforce single-Chromium `--app=` + `--user-data-dir=` + `--ozone-platform-hint=auto`, but lack `FS_IOC_ADD_ENCRYPTION_KEY` / `FS_IOC_REMOVE_ENCRYPTION_KEY` ioctls, ext4/f2fs `ENOTTY`/`EOPNOTSUPP` fallback warnings, and `cgroup.kill` + key eviction on profile lock.
5. **`L4` Salvage (`PR_MTE_TCF_SYNC` + `PAC`/`BTI`):** `src/kira_run.c:2146–2152` sets `PR_SET_DUMPABLE=0` and `PR_SET_MDWE`, but lacks AArch64 `prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE|PR_MTE_TCF_SYNC, 0, 0, 0)`. `Makefile:5` hardcodes x86 `-fcf-protection=full` without arch-gated `-mbranch-protection=standard`.

## 3. Over-Engineering Strictly Rejected
- **`.so` String Scanning in APK/Waydroid:** Brittle, high false-positive rate, CPU waste; rejected in favor of bounded ART `.dm` extraction.
- **Lacros Double-Chromium & `crosvm` VMs:** Lacros doubles browser RAM; `crosvm` burns 350–600 MiB idle RAM—incompatible with 4–8 GiB laptops.
- **Duplicate `seccomp` / QUIC Wrappers:** `kira_seccomp.c` already enforces `KIRA_URING_POLICY_ENOSYS`; Chromium's native sandbox + QUIC stack needs zero wrapper layer.
- **7th Daemon:** Zero new daemon; all C11 logic compiles into `build/kira-run`.

## 4. Adversarial Self-Q&A
- **Q1: Why wait for `cgroup.events` `populated 0` before `umount2(target, 0)` instead of `umount2(..., MNT_DETACH)`?**
  **A:** `MNT_DETACH` hides the mount while zombie Binder/Zygote FDs keep 350–650 MiB pinned in RAM; `cgroup.kill=1` + bounded `populated 0` wait guarantees deterministic `0 MiB` idle reclamation and surfaces stuck `D`-state tasks (`-EBUSY`) honestly.
- **Q2: `kira_zip.c` only supports `KIRA_ZIP_METHOD_STORE` (0). Does that break `.dm` extraction?**
  **A:** No—Android `.dm` archives can store `primary.prof` uncompressed, and `kira_zip_reader_open_bounded()` already rejects unsupported methods (`KIRA_ZIP_ERR_UNSUPPORTED`), overlapping LFH bombs (`KIRA_ZIP_ERR_BOMB`), duplicates, and `../` traversal. Enforce tight limits (`max_entries=16`, `max_total_uncompressed=4 MiB`, `max_archive_bytes=4 MiB`) and fail-closed on non-STORE entries instead of pulling in zlib.
- **Q3: What happens to `fscrypt` v2 on non-ext4/f2fs roots (e.g., Btrfs/tmpfs/overlayfs in CI)?**
  **A:** Probe with `FS_IOC_GET_ENCRYPTION_POLICY_EX` / `FS_IOC_ADD_ENCRYPTION_KEY`; on `ENOTTY`/`EOPNOTSUPP`/`ENOSYS`, return `KIRA_PWA_ERR_FSCRYPT_UNSUPPORTED` (non-fatal fallback warning + JSON status field), never silently claim encryption is active.
- **Q4: Will `PR_MTE_TCF_SYNC` break x86_64 builds or non-MTE ARM64 kernels?**
  **A:** Guard with `#if defined(__aarch64__)` + fallback `#ifndef PR_SET_TAGGED_ADDR_CTRL` constants, and treat `EINVAL`/`ENOSYS`/`EOPNOTSUPP` identically to `PR_SET_MDWE` (`src/kira_run.c:2150`).

## 5. `RFC-W28-T3` Implementation Blueprint
| Target File | Exact C11 Structs / APIs / Changes | Est. LOC | Static RAM |
| :--- | :--- | :---: | :---: |
| `include/kira_cgroup.h` + `src/kira_cgroup.c` | `int kira_cgroup_wait_unpopulated(int dirfd, uint32_t timeout_ms);` (polls `cgroup.events` for `populated 0`, 10 ms backoff); `int kira_cgroup_kill_and_drain(int dirfd, uint32_t timeout_ms);` | +65 | `<1 KiB` |
| `include/kira_waydroid.h` + `src/kira_waydroid.c` | Add `KIRA_WAYDROID_PROP_SUSPEND_ACTION` (`persist.waydroid.suspend_action`), `KIRA_WAYDROID_PROP_USE_MEMFD` (`sys.use_memfd`). Struct `kira_waydroid_idle_policy_t { uint32_t grace_sec; bool require_populated_zero; bool probe_rust_binder; };` APIs: `kira_waydroid_teardown_idle(int cg_dirfd, const char *mount_path, uint32_t timeout_ms)` (`cgroup.kill` -> `populated 0` -> `umount2(mount_path, 0)`), `kira_waydroid_probe_binderfs_features(const char *root, bool *out_rust_binder)`. | +135 | `<1 KiB` |
| `include/kira_android_art.h` + `src/kira_android_art.c` | Struct `kira_art_dm_profile_t { uint32_t magic; uint32_t version; size_t prof_bytes; bool valid; };` API: `int kira_art_extract_dm_profile(const uint8_t *zip_buf, size_t zip_len, uint8_t *out_prof, size_t out_cap, kira_art_dm_profile_t *out_meta);` using `kira_zip_reader_open_bounded()` (`max_entries=16`, `4 MiB` cap, `primary.prof` magic `"pro\0"`). | +95 | `<2 KiB` |
| `include/kira_pwa.h` + `src/kira_pwa.c` | Struct `kira_pwa_fscrypt_state_t { uint8_t key_id[16]; bool supported; bool locked; int last_errno; };` APIs: `kira_pwa_fscrypt_probe(const char *dir, bool *out_supported)`, `kira_pwa_fscrypt_unlock(const char *dir, const uint8_t raw_key[64], kira_pwa_fscrypt_state_t *st)` (`FS_IOC_ADD_ENCRYPTION_KEY`), `kira_pwa_fscrypt_lock_and_evict(const char *dir, int cg_dirfd, kira_pwa_fscrypt_state_t *st)` (`kira_cgroup_kill_and_drain` -> `FS_IOC_REMOVE_ENCRYPTION_KEY`, `explicit_bzero` key). | +150 | `<1 KiB` |
| `src/kira_run.c` + `Makefile` | Add `src/kira_zip.c` to `build/kira-run` (`Makefile:18`); arch-gate `-fcf-protection=full` (x86_64) vs `-mbranch-protection=standard` (aarch64) (`Makefile:5`). Add `kira_run_enable_mte_sync(void)` (`PR_MTE_TCF_SYNC`, graceful `EINVAL`/`ENOSYS`) in `kira_worker_confine()` & `main()` + `--w28-t3-selftest` flag. | +60 | `0 B` |
| `scripts/kira-waydroid-bridge.sh` + `scripts/kira-pwa-launch.sh` | Enforce `sys.use_memfd=true` & `persist.waydroid.suspend_action=none` in `cmd_install`/`cmd_launch`; emit `rust_binder_ready` in `cmd_probe_json`; emit `fscrypt_v2_supported` in `preflight_json`. | +45 | `0 B` |
| **Total Budget** | **6 binaries preserved; 0 7th daemon; 0 external libs** | **~550 LOC** | **`<5 KiB`** |

## 6. Verification Gates (Check 75+)
1. **Build & Size:** `make clean && make` zero warnings (`-Wall -Wextra -Werror`), 6 binaries intact, `kira-run` delta `<24 KiB`.
2. **Unit & Selftest (`tests/test_waydroid.c`, `tests/test_android_art.c`, `tests/test_pwa.c`, `kira-run --w28-t3-selftest`):**
   - Mock `cgroup.events` (`populated 1` -> `0`) + `cgroup.kill` write verification + timeout `-ETIMEDOUT` path.
   - Synthetic `.dm` ZIP: valid `primary.prof` passes; `../` traversal, overlapping LFH bomb, `>4 MiB` entry, and `>16` entries all fail closed.
   - `fscrypt` v2 probe on `/tmp` (tmpfs) returns `supported=false` (`ENOTTY`/`EOPNOTSUPP`) cleanly without false-positive lock claims; `cgroup.kill` runs before `FS_IOC_REMOVE_ENCRYPTION_KEY`.
   - `kira_run_enable_mte_sync()` returns `0` or `-ENOSYS`/`-EINVAL` cleanly on x86_64 host.
3. **Suite Regression:** Full QA (`396+` checks), SecGate (`171+` checks), and 6/6 Bench remain 100% PASS.


# RFC-W28-T4: Team 4 KiraAI On-Device Intelligence, Zero-Screenshot Recall & Undo WAL Audit

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (`build/kira-ai` = `471 KiB`, `ldd` = `libm.so.6` + `libc.so.6` only, strictly 6 pure-C11 binaries, 0 libllama/libstdc++/SQLite/Python)

## 1. Verified `kira-ai` Live Strengths
- **Control-Flow & Taint Security:** `src/kira_skill_cfi.c` (124 LOC) enforces a pinned read-only `k_cfi_rules[]` table, fail-closed default, and `kira_skill_cfi_wipe_on_steer()`. `include/kira_ifc.h` ships 24B `kira_flow_label_t` (`KIRA_IFC_INTEG_UNTRUSTED_TOOL`), single-use CSPRNG declassification, and `kira_ifc_verify_intent_approval()`. `include/kira_tripwire.h` + `kira_rag_siphash24_bytes()` guard outputs; `include/kira_quarantine.h` enforces `KIRA_SEQ_QUAR = 1U`.
- **Memory, Quant & Inference Purity:** `include/kira_kvcache.h:294` (`kira_kvguard_t` 16B shadow bitset + guard-page teardown), `include/kira_fastpath_bi.h`, `include/kira_quant_iq4.h` (32-weight `IQ4_NL` LUT + NaN/Inf sanitize + Q8 dot), and `include/kira_vec.h` (512-bit binary Hamming + `pread()` int8 rescore). `src/kira_crypto.c` (`kira_sha256*`, `kira_hmac_sha256`) and `include/kira_output_guard.h` (`kira_outguard_check_json_depth`) are already linked into `kira-ai`.
- **Event & RAG Primitives:** `src/kira_rag_index.c:387` stamps every ingested doc `KIRA_RAG_TAINT_QUARANTINED (1ULL)` with UTF-8 boundary trimming (`kira_rag_utf8_trim_len`). `src/kira_fs_inotify.c` (413 LOC, 64 watches, coalescing) exists cleanly—**gap:** `Makefile:14,26` links it only into `kira-init`, not `kira-ai`, and `kira_inotify_add_watch()` lacks symlink/hardlink/FUSE guards.

## 2. Architectural Gaps & `RFC-W28-T4` Blueprint (4 `BUILD_NOW` Items)

### A. `H7` — `KiraManifestPin` (`89.8/100`, 3/3 `ACCEPT`)
- **Gap:** `kira_skill_cfi.c` gates static `tool_id` evidence/approval but never pins MCP `tools/list` schemas or `SO_PEERCRED`, leaving OWASP MCP03 tool-manifest rug-pulls open.
- **Files & Budget:** `include/kira_skill_cfi.h`, `src/kira_skill_cfi.c` (`~170 LOC`, `6.4 KiB` static BSS, `0` new `.c` file).
- **C11 Structs & APIs:**
  - `typedef struct { uint8_t digest[32]; uint32_t peer_uid; uint32_t schema_epoch; char sock_path[128]; uint8_t active; } kira_manifest_pin_t;` + `kira_manifest_pin_table_t` (32 slots).
  - `int kira_manifest_pin_register(kira_manifest_pin_table_t *t, const char *sock, uint32_t uid, const char *tools_json, size_t len, uint32_t *out_epoch);`
  - `int kira_manifest_pin_verify(const kira_manifest_pin_table_t *t, const char *sock, uint32_t uid, const char *tools_json, size_t len, uint32_t epoch);`
- **Gates:** Pre-parse via `kira_outguard_check_json_depth(tools_json, len, 8U)`; hash `SHA-256(sock || uid || canonical_tools_list)` via `kira_sha256_*`; tag tool descriptions `KIRA_IFC_INTEG_UNTRUSTED_TOOL`; UTF-8 codepoint-boundary trim at `512 B` (Devanagari-safe); **cut** substring-shadowing filter theater.

### B. `H2` — `kira_gguf_shard_win` (`88.8/100`, 3/3 `ACCEPT`)
- **Gap:** `include/kira_gguf.h:56` hard-caps `KIRA_GGUF_MAX_MMAP_BYTES = 64 MiB` (`src/kira_gguf.c:1644,1686`), blocking real 2B–7B bilingual GGUF models; `kira_gguf_open_mmap()` maps whole files without sharding or sliding layer eviction.
- **Files & Budget:** `include/kira_gguf.h`, `src/kira_gguf.c` (`~170 LOC`, `3.3 KiB` metadata, max `8` shards).
- **C11 Structs & APIs:**
  - `typedef struct { int fd; uint64_t file_size; uint8_t sha256[32]; bool has_digest; bool is_removable; } kira_gguf_shard_t;`
  - `typedef struct { kira_gguf_shard_t shards[8]; uint8_t shard_count; uint64_t win_bytes; void *va_base; uint64_t cur_off; uint64_t cur_len; bool use_pread; } kira_gguf_shard_win_t;`
  - `int kira_gguf_shard_open(kira_gguf_shard_win_t *w, const char *const *paths, uint8_t n, uint64_t win_bytes, const uint8_t (*digests)[32]);`
  - `int kira_gguf_shard_map_layer(kira_gguf_shard_win_t *w, uint8_t shard_idx, uint64_t page_off, uint64_t map_len, const uint8_t **out_ptr);`
  - `int kira_gguf_shard_pread_tensor(const kira_gguf_shard_win_t *w, uint8_t shard_idx, uint64_t off, void *dst, size_t len);`
- **Gates:** Enforce `64–128 MiB` `win_bytes`, `O_NOFOLLOW`, `page_off + map_len` overflow checks, optional per-shard SHA-256 check; use `madvise(MADV_DONTNEED)` on fixed VA spans for `<=4 GiB` models (zero per-token `munmap()` TLB shootdowns); restrict lazy `pread()` to `token_embd`/`output` & removable/unsealed FDs.

### C. `L8` — Zero-Screenshot Recall + Undoable OS Action WAL (`87.0/100`, `BUILD_NOW`)
- **Gap:** `kira-ai` lacks a rollback WAL for AI-executed OS actions, and `kira_fs_inotify.c` is unlinked from `kira-ai` and lacks recall safety filters.
- **Files & Budget:** New `include/kira_undo_wal.h`, `src/kira_undo_wal.c` (`~260 LOC`), recall hook in `src/kira_ai.c` (`~120 LOC`), add `src/kira_fs_inotify.c src/kira_undo_wal.c` to `build/kira-ai` in `Makefile:26` (`~380 LOC`, `48 KiB` WAL ring, `<400 KiB` total RAM, `0%` idle CPU).
- **C11 Structs & APIs:**
  - `typedef enum { KIRA_OP_FILE_MOVE = 1, KIRA_OP_CTL_SET = 2, KIRA_OP_PKG_TX = 3 } kira_undo_op_t;`
  - `typedef struct { uint64_t seq; kira_undo_op_t op; uint64_t dev; uint64_t ino; uint8_t sha256[32]; uint64_t txpkg_gen_id; char src[256]; char dst[256]; } kira_undo_entry_t;`
  - `typedef struct { int wal_fd; uint32_t head; uint32_t count; kira_undo_entry_t ring[64]; } kira_undo_journal_t;` (48 KiB bounded ring, `0600|O_NOFOLLOW`).
  - `int kira_undo_open(kira_undo_journal_t *j, const char *wal_path);` / `int kira_undo_record(kira_undo_journal_t *j, const kira_undo_entry_t *e);` / `int kira_undo_rollback_last(kira_undo_journal_t *j);`
- **Gates:** Before `renameat2(dst_dfd, dst_base, src_dfd, src_base, RENAME_NOREPLACE)`, pin parent dirfds (`O_DIRECTORY|O_NOFOLLOW`), reject world-writable parents (`S_IWOTH`), verify `(st_dev, st_ino)` + SHA-256 drift; `KIRA_OP_PKG_TX` delegates `txpkg_gen_id` to `kira-pkg` rollback. Recall is **default-OFF**, opt-in `<=8` user dirs (`<=64` watches), rejects `st_nlink > 1`, `st_dev != dir_dev`, FUSE (`0x65735546`), `*.env`, `~/.ssh`, and ingests text/metadata via `kira_rag_add_doc()` (`KIRA_RAG_TAINT_QUARANTINED`).

### D. `H3` — `kira_sd_mtree` (`86.5/100`, 3/3 `ACCEPT`)
- **Gap:** `src/kira_spec_decode.c` ships `D3` (`kira_sam_ctx_copy`), `E3` (`kira_tr_ctx`, `KIRA_TR_MAX_NODES=4`), `E4` (`kira_sd_ctrl`), and `F3` (`kira_sd_txgate`), but `kira_tr_draft()` only walks a linear `next_tokens[0]` chain and lacks L1 tree verification + `KIRA_SEQ_QUAR` exclusion.
- **Files & Budget:** `include/kira_spec_decode.h`, `src/kira_spec_decode.c` (`~160 LOC`, `112 B` L1-resident struct).
- **C11 Structs & APIs:**
  - `typedef struct { uint32_t token_id[8]; uint32_t score_x100[8]; uint8_t anc_mask[8]; uint8_t parent[8]; uint8_t depth[8]; uint32_t vocab_size; uint32_t active_nodes; uint64_t seq_tag; uint32_t seq_id; uint32_t flags; } kira_sd_mtree_t;` (`_Static_assert(sizeof(kira_sd_mtree_t) == 112U)`).
  - `int kira_sd_mtree_build(kira_sd_mtree_t *t, const kira_sam_ctx_t *sam, kira_tr_ctx_t *tr, const kira_sd_ctrl_t *ctrl, const kira_sd_txgate_t *tx, uint32_t seq_id, uint64_t seq_tag, uint32_t anchor, bool avx2_tile_ok);`
  - `size_t kira_sd_mtree_verify(const kira_sd_mtree_t *t, const uint32_t *target_toks, size_t n, uint32_t *out_accepted);`
- **Gates:** Cap `active_nodes <= 4` on scalar CPUs (`<=8` only if `avx2_tile_ok`); hard-deny `seq_id == KIRA_SEQ_QUAR` (`-EACCES`); bounds-check `token_id[i] < vocab_size`; respect `kira_sd_txgate_should_draft()`.

## 3. Strictly Rejected Over-Engineering
- **`H4` `kira_sd_eex` (`54.1`, 3/3 REJECT):** Early-exit self-speculation auto-parks `OFF` on vanilla 3B–8B GGUFs after burning 8 cold-start probes (`240 LOC / 64 KiB` dead code).
- **`H9` `kira_mrl_bq` (`64.4`, REJECT/DEDUP):** 100% duplicate of shipped `include/kira_vec.h` (`kira_vec_bin512_encode`/`hamming` + `kira_vec_rescore_int8_pread`), while reintroducing `mmap` `SIGBUS` and dropping `taint_mask`.
- **`H12` `KiraBiMem` (`62.2`, 2/3 REJECT):** Cross-session memory poisoning via untrusted `KBM_FLAG_FUNC` supersession, `704 KiB` static slab (`1.5×` `kira-ai` binary), and `24/20/52 B` fields that corrupt UTF-8 Devanagari.
- **`H14` `KIRA_PTT_VAD_V1` (`50.8`, 3/3 REJECT):** Smuggles `150–500 MiB` `whisper.cpp`/Moonshine ASR binary + ALSA/PipeWire deps (breaks `ldd = libc+libm` & 6-binary rule) and weakens `G14` fail-closed taint.
- **Always-On Screenshot Recall (REJECT):** High RAM/CPU/privacy risk; replaced by `L8` default-OFF event-driven metadata/text recall.

## 4. Adversarial Self-Q&A
1. **Q: Does `H7` duplicate `src/kira_cap_delegate.c`?** **A:** No. `kira_cap_delegate.c` signs/consumes per-call HMAC capability tokens; `H7` pins MCP server `tools/list` + `SO_PEERCRED` against rug-pull schema mutation before dispatch.
2. **Q: Why `madvise(MADV_DONTNEED)` over per-layer `munmap()` in `H2`?** **A:** Avoids per-token VMA lock contention and TLB shootdowns on `<=4 GiB` models while holding RSS to `64–128 MiB`; `pread()` safely covers unsealed/removable FDs without `SIGBUS`.
3. **Q: Can `L8` undo be subverted by symlink swaps or `/tmp` races?** **A:** No. Parent dirfds are pinned with `O_DIRECTORY|O_NOFOLLOW`, `S_IWOTH` parents are rejected, `(st_dev, st_ino)` + SHA-256 drift are verified, and `renameat2(RENAME_NOREPLACE)` blocks overwrite.
4. **Q: Does linking `kira_fs_inotify.c` into `kira-ai` break `libc+libm` purity?** **A:** No. It calls raw Linux `<sys/inotify.h>` syscalls via `libc` only (`0` external libraries).
5. **Q: Can `H3` leak quarantined prompt tokens into privileged decoding?** **A:** No. `kira_sd_mtree_build()` rejects `seq_id == KIRA_SEQ_QUAR`, enforces `D6` `seq_tag` binding, and relies on `kira_tr_switch_session()` volatile wipe.

## 5. Ship Budget & Verification Gates (Check 75)
- **Totals:** `~880 net LOC` (`H7` 170 + `H2` 170 + `H3` 160 + `L8` 380), `~58 KiB` static/WAL RAM (`<400 KiB` peak w/ recall), `0` new deps (`ldd build/kira-ai` = `libm` + `libc`), `6` binaries intact.
- **Selftest (`kira_ai_selftest_w28_t4` in `src/kira_ai.c`):** (1) `H7` manifest pin accept, schema mutation deny (`-EACCES`), JSON depth `>8` deny, Devanagari 512B UTF-8 trim; (2) `H2` 2-shard synthetic GGUF >64 MiB window map + `MADV_DONTNEED` + `page_off+map_len` overflow deny + digest mismatch deny + `pread` fallback; (3) `L8` `0600` WAL record + `renameat2(RENAME_NOREPLACE)` rollback + SHA-256 drift deny + `S_IWOTH` reject + default-OFF recall rejecting `.env`/`st_nlink>1` and stamping `KIRA_RAG_TAINT_QUARANTINED`; (4) `H3` `sizeof==112`, scalar `N<=4` cap, `KIRA_SEQ_QUAR` deny, `token_id>=vocab` deny, `F3` floor gate.
- **Build/SecGate:** `make clean && make` with `-Wall -Wextra -Werror -std=c11`, `./build/kira-ai --selftest`, `ldd build/kira-ai` purity check, full QA + SecGate green.

