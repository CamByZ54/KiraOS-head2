# RFC-W23: `KiraTxConfig`, `KiraAutoHeal`, `KiraPortalFD`, `KiraSpotlightActions` & AI Cycle 4 (`CaMeL` / `KiraOutputGuard`) (`v0.1.0-alpha`)

**Status:** Queued for Teams 1–4 (`~4,980 LOC` total across 4 teams, **0 new daemons**, strictly honest `v0.1.0-alpha`)  
**Date:** 2026-12-09  
**Synthesized From:** Wave 14 Archive Breakthroughs (`Studies 40–41`), Wave 15 Cross-OS Frontier (`Studies 42–43`), and Study 44 AI Intelligence Cycle 4 (`D1`–`D14`), plus remaining `RFC-W22-T1` live wiring (~110 LOC), cross-checked against the live post-Team-4-Wave-21 codebase (`0 warnings`, `363/363 QA`, `137/137 Security Gate` Checks 1–56, `6/6 bench 586 ms`).

---

## 1. Adversarial Codebase Cross-Check & Explicit Cuts

- **Where KiraOS Is Already Strong:** Pure C11 6-binary architecture (`kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`), 100% closure of `RFC-W11`..`RFC-W21` + `RFC-W22-T2`/`T3`/`T4`, Flagship Liquid Glass/Mica `kira-shell`, BlastDoor worker, `fs-verity`, `KiraVerifier`, `kira_think_gate`, `kira_arg_sanitize`, `kira_cap_delegate`, `.ksym` CSR, `kira_eval_ci`.
- **Explicit Over-Engineering & Risk Cuts (DO NOT BUILD):**
  - `luksSuspend` (suspend-path deadlock on non-`mlockall` faults) & unauthenticated XTS S4 hibernation (evil-maid tampering).
  - BPF `sched_ext` (`scx_lavd`) daemon (~12.1k LOC Rust/libbpf/BTF bloat vs ~160 LOC mainline EEVDF `sched_setattr`).
  - Raw `CAP_NET_RAW`/`AF_BLUETOOTH` HCI probing (races `bluetoothd`), Windows Recall-style OCR/screen-scraping, FUSE document portal, loopback disk-quota mounts.
  - `D4` EAGLE-3 (55.7), `D9` `libmtmd` sidecar (58.3), `D1` MoE offload (63.3), `D13` 3-model voice pipe (63.7), `D2` BitNet ternary (64.7).

---

## 2. `RFC-W23-T1` — Team 1 Core, Durability, Self-Heal & Mainline EEVDF (`~950 LOC`, Check 57)

| Item | Files & C11 Signatures | Est. LOC |
| :--- | :--- | :---: |
| **W22-T1 Live Wiring** | `src/kira_ctl_main.c` (`kira-ctl power-policy [--json]` via `cmd_power_policy()`), `src/kira_init.c` (extend `KiraMemBudget` JSON with `uint8_t psi_tier` from `/proc/pressure/memory`). | ~110 |
| **`N19` `KiraTxConfig` (88.5)** | `include/kira_fs_atomic.h`, `src/kira_fs_atomic.c`: 64B `kira_tx_hdr_t` (`magic`, `epoch_u64`, `crc32c_hdr`, `blake3_256`), `kira_tx_commit()` / `kira_tx_load()` with `O_CREAT\|O_EXCL` fallback on overlayfs/FUSE, `.a`/`.b` `RENAME_EXCHANGE` (`ENOENT` first-write fallback), and external monotonic `floor` rejecting downgrades. | ~180 |
| **`N24` `KiraAutoHeal` (86.5)** | `include/kira_doctor.h`, `src/kira_doctor.c`, `include/kira_efi_gpt_boot.h`, `src/kira_init.c`: `kira_heal_state_t`, `kira_doctor_quarantine_etc()` hashing `/etc` + state manifest only (never bulk `/var`), quarantining bad overlays to `/var/quarantine/gen-<ts>` (`0700,noexec`, `<150 ms`), GPT A/B try flags (not EFI vars). | ~210 |
| **`N18` `KiraFlightRec` (81.0)** | `include/kira_crash.h`, `src/kira_crash.c`: 32B × 8192 = 256 KiB `kira_frec_slot_t` (`_Atomic uint32_t seq`, allowlisted typed IDs only — zero raw strings), `kira_frec_emit()`, `kira_frec_drain_pmsg()` wiping `pmsg0` post-read. | ~170 |
| **`N22` `KiraCryptSwap` (82.0)** | `include/kira_zram.h`, `src/kira_zram.c`, `include/kira_luks.h`, `src/kira_luks.c`: `kira_zram_enforce_ram_only()` (Zstd `zram0`, writeback off), `kira_swap_audit_fail_closed()` rejecting plaintext `/proc/swaps`, `MADV_DONTDUMP`. | ~120 |
| **`Y1` Mainline EEVDF (91.5)** | `include/kira_sched_edf.h`, `src/kira_sched_edf.c`, `src/kira_init.c`: `kira_sched_apply_eevdf_slice()` (`SYS_sched_setattr` `SCHED_NORMAL`, `nice=-5`, `2 ms` slice, `<6.12` fallback) + `kira_cgroup_set_cpu_weight()` (`game.slice=400`, `bg.slice=50`). | ~160 |

- **Security Gate Check 57:** Assert symbols + `psi_tier`/`power-policy`, forbid `luksSuspend`/`scx_`, live `kira-init --boot-budget` outputs `psi_tier`, `kira-ctl power-policy --json` exits `0`, `kira_tx_load` rejects `< floor`, `kira_swap_audit_fail_closed` fails on plaintext swap.

---

## 3. `RFC-W23-T2` — Team 2 `KiraFontDoor`, `KiraSpotlightActions`, PipeWire `LC3` & Privacy Timeline (`~1,150 LOC`, Check 58)

| Item | Files & C11/JS Hooks | Est. LOC |
| :--- | :--- | :---: |
| **`N21` `KiraFontDoor` (89.5)** | `src/kira_run.c`, `include/kira_font_ttf.h`, `src/kira_font_ttf.c`: Warm pooled `KIRA_PROFILE_WORKER` (recycled every `N=32` fonts), `kira_worker_verify_sealed_memfd()` (`F_GET_SEALS` `WRITE\|SHRINK\|GROW\|SEAL`), `kira_ttf_render_door()` (hinting-VM off, glyph `w*h <= 65536` cap). | ~240 |
| **`Y8` `KiraSpotlightActions` (87.0)** | `include/kira_action_registry.h`, `include/kira_clip.h`, `src/kira_clip.c`, `shell/public/js/dock_topbar.js`: Namespaced Quick-Keys -> typed `KiraMCP v2` schemas, 4-mode Spotlight (`Apps`/`Files`/`Actions`/`Clipboard`, off-render-thread MCP, confirm destructive verbs, **zero OCR**), `mlock`+`MADV_DONTDUMP`+`explicit_bzero`+60s TTL RAM clipboard skipping `x-kde-passwordManagerHint`. | ~360 |
| **`Y6` PipeWire `LC3` + Split-Route (83.5)** | `include/kira_pipewire.h`, `src/kira_pipewire.c`, `include/kira_avrcp.h`, `shell/public/js/dock_topbar.js`: `codec_lc3_bap`, `min_q=64`/`max_q=1024`, BlueZ/PipeWire node-cap duplex BAP (no raw `CAP_NET_RAW` HCI), split-route `a2dp_sink` + host mic with persistent `.kira-privacy-dot.is-mic` + mic-source label. | ~280 |
| **`Y2` `KiraPrivacyTimeline` (82.5)** | `include/kira_ctl.h`, `src/kira_ctl.c`, `shell/public/js/app_settings.js`: 256 KB `mlock`+`MADV_DONTDUMP` seqlocked session ring (`0600` brokered RO FD, per-app rate limit) + `Privacy Timeline` tab in `KiraSettings`. | ~270 |

- **Security Gate Check 58 + `1920x1080` Chromium Visual QA:** Unsealed `memfd` & `w*h > 65536` rejected; zero `CAP_NET_RAW`/`AF_BLUETOOTH`/OCR hooks; Spotlight 4-mode & Settings Privacy Timeline render cleanly in Obsidian & Daylight with `0 console errors`.

---

## 4. `RFC-W23-T3` — Team 3 `KiraPortalFD`, `KiraQuotaCap` & GameMode EEVDF (`~780 LOC`, Check 59)

| Item | Files & C11/JS Signatures | Est. LOC |
| :--- | :--- | :---: |
| **`Y4` `KiraPortalFD` (94.0 #1)** | `include/kira_portal_fd.h`, `src/kira_portal_fd.c`, `src/kira_run.c`, `shell/public/js/app_files.js`: Zero-FUSE `AF_UNIX` `SOCK_SEQPACKET` broker (`SO_PEERCRED`, `--portal-fd`), `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS, O_CLOEXEC)` banning `S_ISDIR`/`O_DIRECTORY` FDs, `kira_portal_grant_fd()` via `SCM_RIGHTS` (TTL = re-grant ceiling), `kira_portal_commit_tmpfile()` via `linkat(AT_EMPTY_PATH)`, `KiraPortalPicker` modal on trusted shell layer. | ~450 |
| **`N23` `KiraQuotaCap` (77.0)** | `include/kira_fs.h`, `src/kira_fs.c`, `src/kira_run.c`: `kira_quota_cfg_t`, `kira_fs_enforce_quota()` enforcing `tmpfs` `size=`/`nr_inodes=` (`noswap` on Linux `>=6.4`), 5% `/` `statvfs` guard, opportunistic `FS_XFLAG_PROJINHERIT` (`protected_hardlinks=1`). **No loopback fallback.** | ~230 |
| **`Y1` GameMode EEVDF (91.5)** | `include/kira_gamemode.h`, `src/kira_gamemode.c`: Extend `kira_gm_plan_t` (`eevdf_slice_ns`, `cgroup_weight`) + `SYS_sched_setattr` 2ms slice in `kira_gm_apply_plan_self()` with `setpriority()` fallback. | ~100 |

- **Security Gate Check 59:** Assert `kira_portal_grant_fd`, `RESOLVE_BENEATH`, `AT_EMPTY_PATH`, `KiraPortalPicker`, `kira_fs_enforce_quota`, `SYS_sched_setattr`; forbid `fuse_main` & `LOOP_SET_FD`; runtime `--portal-selftest` rejects symlink/dir FD and commits `O_TMPFILE`.

---

## 5. `RFC-W23-T4` — Team 4 Study 44 AI Cycle 4 Top-7 `ACCEPT` (`~2,100 LOC`, Check 60)

- **Sub-Wave `T4-A` (Security & Reliability — ~1,100 LOC, linked into `build/kira-ai`):**
  - **`D8` `KiraOutputGuard` (95.0):** `include/kira_output_guard.h`, `src/kira_output_guard.c`, `src/kira_ai.c` — 4 KiB cap, iterative parser `depth<=8`, cursor pagination, `outputSchema`, redacted stderr enums, `TAINT_EXT` propagation.
  - **`D7` `KiraQuarantineSlot` (89.3):** `include/kira_quarantine.h`, `src/kira_quarantine.c`, `include/kira_arg_sanitize.h`/`src/kira_arg_sanitize.c` — dual KV slots (`SEQ_PRIV`/`SEQ_QUAR<=2048U`) on one mmap'd GGUF, `tools=NULL`, 64-entry `taint_mask` enforced inside `kira_arg_sanitize_sink_tainted()`, post-turn `explicit_bzero`.
  - **`D14` `kira_thermal_router` (86.7):** `include/kira_thermal_router.h`, `src/kira_thermal_router.c`, `src/kira_acpi.c`, `src/kira_mseal.c` — 64B RO (`0444`)+`mseal` seqlocked shm routing AC/`<70°C` vs battery/`>=75°C` at turn boundaries.
  - **`D12` Entropy Abstention (85.7):** `include/kira_sampler.h`, `src/kira_sampler.c` — `kira_sampler_entropy_gate()` top-20 Shannon entropy w/ `isfinite()`+`p>0.0f` `log2f` guard emitting `KIRA_ABSTAIN_LOW_CONF` on cmd/path spans.
- **Sub-Wave `T4-B` (Speed & RAG — ~1,000 LOC):**
  - **`D3` `kira_sam_ctx_copy` (83.7):** `include/kira_spec_decode.h`, `src/kira_spec_decode.c` — zero-weight 64K-node Suffix Automaton (~12 B/tok) alongside N-gram drafter.
  - **`D10` Lazy Delta RAG (83.7):** `include/kira_search.h`, `src/kira_search.c` — `main.kshard` + `delta.klog` keyed by `(st_dev, st_ino, mtime_ns, size)`, `O_NOFOLLOW`+`fstat`+`flock`, CRC32C per record.
  - **`D6` Radix Prefix Trie (83.0):** `include/kira_kvcache.h`, `src/kira_kvcache.c` — SipHash-128 + full token `memcmp` + `SEQ_PRIV`/`SEQ_QUAR` taint namespace.
- **Security Gate Check 60:** Verify all guardrail symbols & zero-warning build; `./build/kira-ai --selftest` passes 50 KB truncation, taint-sink block, `SEQ_QUAR`->`SEQ_PRIV` collision denial, NaN-logit guard, and corrupt-CRC delta rejection.
