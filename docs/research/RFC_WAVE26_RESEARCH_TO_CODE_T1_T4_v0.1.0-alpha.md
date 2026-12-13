# RFC-W26: Research-to-Code Engineering Blueprint for Teams 1–4 (`v0.1.0-alpha`)

**Date:** 2026-12-09 | **Version Invariant:** Strictly `v0.1.0-alpha` (zero fake version jumps)  
**Architecture Invariant:** Strictly 6 pure-C11 binaries (`kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl` — zero 7th daemon, `-std=c11 -O2 -Wall -Wextra -Werror`, `build/kira-ai` links `-lm` only, zero `libllama`, zero Python)  
**Synthesized From:** Studies `50`–`54` (`Wave 17` Archive `N33`–`N42`, `Wave 18` Cross-OS Cycle 6 `Q1`–`Q8`, `AI Intelligence Cycle 6` `F1`–`F14`) + remaining `RFC-W25-T1` (`N31` + `Z5`), cross-checked directly against live `src/`, `include/`, `Makefile`, `shell/`, and `scripts/kira-security-gate.sh` (Check 64 baseline: 374/374 QA, 153/153 Security Gate).

---

## 1. Cross-Codebase Ground-Truth Audit & Over-Engineering Cuts

### Already Shipped & Stronger in Live `v0.1.0-alpha` (DO NOT Duplicate)
- **Team 1:** All 4 Wave 25 P0/P1 fixes (`@cg_dns_strict` order, `KIRA_SECCOMP_AUDIT_ARCH` + `kira-pkg` io_uring filter, `.kira_rescue` `1,174 B`, `kira_txpkg.c` GC/error propagation), `KiraFlightRec` (`kira_crash.c`), `kira_ota_commit_if_stable()` (`300s` window), `/dev/tpmrm0` transport (`kira_tpm2.c`), and `kira_ipc_send_sealed_memfd()` (`kira_ipc.c`).
- **Team 2:** `kira_blur_solve_wcag_tint()` (`src/kira_blur.c`), `kira_wm.c` Watchdog UX (`Z3`), `kira_wayland_frac.c` (`Z6` `GL_NEAREST`), `kira_wayland_input_method.c` (`1,231` LOC `zwp_text_input_v3` + Hindi/Devanagari transliterator), and `shell/server/kira_bridge.mjs` `/api/ai/{stream,cancel}`.
- **Team 3:** `kira_seccomp_policy_add_rule_args()` (`src/kira_seccomp.c:305`), `struct kira_gm_sched_attr` + `SYS_sched_setattr` (`src/kira_gamemode.c:20,634`), `kira_ed25519_verify()`, `kira_portal_open_beneath()` (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`), and `kira_net_iso.c` TunnelVision + port 53/853 drops.
- **Team 4:** `kira_kvc_pin_safety_prefix()` (`src/kira_kvcache.c:1199`), `kira_gguf_open_mmap()` (`64 MiB` cap), `kira_sd_ctrl_update()` + `kira_tr_*` (`src/kira_spec_decode.c`), `E7` 64-state DFA mask (`src/kira_schema.c`), `E14` binary UDS (`KUDS` 16B LE + CRC32C + `SO_PEERCRED`), `kira_mcp_manifest_pin_verify()` (`src/kira_ai.c:1208`), and Okapi BM25 + hybrid RRF (`src/kira_rag_index.c:738-874`).

### Mandatory Over-Engineering Cuts & ABI Harmonization
- **Cut completely:** Multi-node Raft/Wi-Fi cluster quorum (`N41`), `libllama` reranker (`F10`), CPU weight-bound sparse-KV self-speculation (`F4`), PID-1 blocking `fanotify` exec-auth (`Q2` — `CVE-2026-99824` OverlayFS deadlock), custom FUSE passthrough daemons (`Q1`), SDB/IAT/`LD_PRELOAD` hooking (`N33`), duplicate `.kbm25` sidecar (`F9`), duplicate MCP pinning (`F8`), and `xdg-toplevel-drag-v1` (deferred to W27).
- **Harmonized `E14` UDS Frame Enum (`src/kira_ai.c` + `include/kira_a2ui.h`):** `REQ = 1U`, `RESP = 2U`, `ERR = 3U`, **`KIRA_UDS_FRAME_STEER = 4U`**, **`KIRA_UDS_FRAME_A2UI = 5U`** (eliminating T2/T4 enum collision).

---

## 2. Team 1 — `RFC-W26-T1` (Core Kernel, Security, Supervision & Storage — ~1,085 LOC)

| Track | Target Files | Exact C11 Structs & Public APIs | Est. LOC |
| :---: | :--- | :--- | :---: |
| **`Q3`** | `Makefile`, `include/kira_kabi612.h`, `src/kira_kabi612.c`, `src/kira_init.c` | Guarded `x86_64` `-fcf-protection=full` for all 6 binaries; `kira_kabi_lock_shstk(bool *out_locked)` (`ARCH_SHSTK_ENABLE`/`LOCK`, graceful no-op on `EINVAL`/`ENOSYS`); `kira_bg_gate_t` + `kira_bg_gate_eval()` (`on_ac && temp_mc < 65000 && load_x100 < 150`) + `kira_bg_apply_idle_prio(pid_t)` (`SCHED_IDLE` + `IOPRIO_CLASS_IDLE`). | ~155 |
| **`Q5`** | `include/kira_tpm2.h`, `src/kira_tpm2.c`, `src/kira_init.c`, `src/kira_ctl_main.c` | NV index `0x01400401`, `KIRA_RB_PACK(k,p)`, `kira_tpm2_nv_read_floor()`, `kira_tpm2_nv_promote_and_lock()` (`TPM2_CC_NV_Read/Write/WriteLock` with strict length checks). Wired **only** after `kira_ota_commit_if_stable() == 1` (never first boot). Explicit `"anti_rollback":"enforced"|"degraded (no-tpm)"` in `kira-ctl`. | ~240 |
| **`N39` + `N41`** | `include/kira_crashpoint.h`, `src/kira_crashpoint.c`, `src/kira_init.c`, `src/kira_ctl_main.c` | `kira_kcp_ring_t` (32-slot `KCP1` ring keyed by `pidfd` + hashed top-8 IP offsets, zero heap/register dumps; triggers atomic rollback at `>=3` crashes/60s, max-1 rollback/boot, seals failed epoch hash). Extend `kira_sup_service_t` with `lease_epoch`, `lease_deadline_ns`, `last_beat_ns`, `cgroup_dirfd` + `kira_eflsq_{looks_alive,is_alive_uds,fence_and_advance}()` (`cgroup.kill` before respawn). | ~370 |
| **`N31` + `Z5`** | `include/kira_ipc.h`, `src/kira_ipc.c`, `include/kira_dlc.h`, `src/kira_dlc.c`, `src/kira_pkg.c` | `kira_fastlpc_ring_t` (`F_SEAL_FUTURE_WRITE|SHRINK|GROW|SEAL` `memfd` + copy-before-validate + CRC32C). `kira_dlc_verify_erofs()` (Ed25519 + EROFS magic `0xE0F5E1E2` at offset `1024`) + `kira_dlc_mount_ro()` (`MS_RDONLY|MS_NOSUID|MS_NODEV`) + `kira-pkg --dlc-selftest`. | ~320 |

- **Verification (`Check 65`):** `readelf -n` on all 6 `x86_64` binaries shows `IBT` + `SHSTK`; `kira-init --selftest` (BG gate, `KCP1` max-1 rollback & sealed epoch, `EF-LSQ` fencing, TPM2 NV mock + honest `degraded (no-tpm)`); `kira-pkg --dlc-selftest`; `kira-ctl --selftest` (`KiraFastLPC` CRC32C).

---

## 3. Team 2 — `RFC-W26-T2` (Compositor, Theme Registry, SecureIME & A2UI — ~765 C11 + ~195 JS LOC)

| Track | Target Files | Exact C11 / JS Contracts | Est. LOC |
| :---: | :--- | :--- | :---: |
| **`N35`** | `include/kira_theme.h`, `src/kira_theme.c`, `src/kira_compositor.c`, `shell/server/kira_bridge.mjs`, `shell/public/js/main.js` | Flat POD `kira_mtr_page_t` (`magic="KMTR"`, `abi_ver=1`, `uint64_t epoch`, `_Static_assert(sizeof==4096)`), WCAG `>=4.5:1` verified via `kira_blur_solve_wcag_tint()`, published via existing `kira_ipc_send_sealed_memfd()`. Bridge `GET /api/theme/mtr` -> live CSS tokens in `main.js`. | ~220 C11 + ~65 JS |
| **`N42`** | `include/kira_wayland_input_method.h`, `src/kira_wayland_input_method.c`, `src/kira_compositor.c` | Replace `memset` with `explicit_bzero` in `kira_ime_clear_composition_local()`, `kira_ime_leave()`, `kira_ime_commit_preedit()`; scrub `last_commit_string` + `events[]`; hard-cut & scrub active preedit in `kira_ime_commit()` on transition to `PASSWORD`/`PIN`; wire `kira_ime_context_t` into `kcomp_process_evdev()`. | ~140 C11 |
| **`F13`** | `include/kira_a2ui.h`, `src/kira_a2ui.c`, `shell/server/kira_bridge.mjs`, `shell/public/js/app_terminal.js` | `KIRA_UDS_FRAME_A2UI = 5U`, `kira_a2ui_frame_t` (`CARD|DIFF_HUNK|ACTION_PILL|DECLASS_PILL`, 16B `getrandom` nonce, `ttl_ms`). Minted **only** by trusted C11 tool gates; `POST /api/ai/a2ui/action` single-use constant-time nonce consume; `textContent`-only DOM renderer (zero `innerHTML`). | ~240 C11 + ~130 JS |
| **`Q6`** | `include/kira_wayland_frac.h`, `src/kira_wayland_frac.c`, `include/kira_drm_atomic_ioctl.h`, `src/kira_drm_atomic_ioctl.c` | `kira_frac_select_output_scale_hysteresis()` (switch only on `>=60%` area or pointer-inside + `>50%`). Add `kira_drma_tearing_hint_t`, `in_formats_async_ok`, `fullscreen_direct_scanout` gate, and `async_einval_backoff` VSync latch on `-EINVAL`. | ~165 C11 |

- **Verification:** `kira-compositor --selftest-t2` (4096B `F_SEAL_WRITE` MTR + WCAG `>=4.5:1`, Hindi->`PASSWORD` `explicit_bzero` hard-cut, 55%/65% DPI hysteresis, `-EINVAL` VSync backoff) + live Chromium `1920x1080` Visual QA (`GET /api/theme/mtr`, XSS-safe `CARD`/`DIFF_HUNK`/`ACTION_PILL`, replay `403`, 0 console/page errors).

---

## 4. Team 3 — `RFC-W26-T3` (Runtime, Gaming `uclamp`, Compat Capsule & `iwd` Privacy — ~785 LOC)

| Track | Target Files | Exact C11 Structs & Public APIs | Est. LOC |
| :---: | :--- | :--- | :---: |
| **`Q1`** | `include/kira_kabi612.h`, `src/kira_kabi612.c`, `src/kira_run.c`, `Makefile` (link `kira_kabi612.c` into `kira-run`) | Add `bool has_madv_guard` to `kira_kabi_caps_t`; `kira_kabi_guard_{install,remove}()` (`MADV_GUARD_INSTALL=102`/`REMOVE=103` with `PROT_NONE` fallback). Arg-filter `__NR_madvise` `args[2]` in `apply_worker_seccomp()` to `{NORMAL,DONTNEED,FREE,DONTFORK,102,103}` (`KILL_PROCESS` on `MADV_HWPOISON`). | ~145 |
| **`Q7`** | `include/kira_gamemode.h`, `src/kira_gamemode.c` | `kira_gm_adpf_t`, `kira_gm_adpf_{init,report_frame}()` (`>85%` -> `+64` cap `768`, `<55%` -> `-32` floor `0`, thermal -> `min=0,max=512`), `kira_gm_apply_uclamp()` (`SYS_sched_setattr` `SCHED_FLAG_KEEP_ALL|UTIL_CLAMP_MIN|UTIL_CLAMP_MAX`, graceful `EPERM/ENOSYS`). | ~165 |
| **`N33`** | `include/kira_seccomp.h`, `src/kira_seccomp.c`, `include/kira_compat_capsule.h`, `src/kira_compat_capsule.c`, `src/kira_run.c`, `Makefile` | Add `KIRA_SECCOMP_ACT_USER_NOTIF` (`0x7fc00000U`). `kira_compat_capsule_t` (`ERRNO_STUB`, `ENV_LOCK`, `ADDFD_RO`, Ed25519 verified via `kira_ed25519_verify`). `kira_compat_handle_addfd()` re-checks `SECCOMP_IOCTL_NOTIF_ID_VALID` before/after `kira_portal_open_beneath()` + `O_CLOEXEC`. | ~340 |
| **`Q8`** | `include/kira_net_iso.h`, `src/kira_net_iso.c` | `kira_iwd_privacy_t` + `kira_net_iso_validate_iwd_privacy()` (rejects newline/INI injection, enforces `SendHostname=false` & `MulticastDNS=false` on untrusted SSIDs) + `kira_net_iso_render_iwd_{main,network}()` (`AddressRandomization=network`). | ~135 |

- **Verification:** Unit tests in `test_kabi612.c`, `test_gamemode.c`, `test_compat_capsule.c`, `test_net_iso.c` proving `madvise` 102/103 allow vs `HWPOISON` kill, ADPF ramp/decay/thermal clamp, Ed25519+`NOTIF_ID_VALID`+`RESOLVE_BENEATH`, and INI-injection rejection.

---

## 5. Team 4 — `RFC-W26-T4` (`kira-ai` KV Eviction, P-Core I/O, Tx SD, Steer, IFC & WRRF — ~1,140 LOC)

| Track | Target Files | Exact C11 Structs & Public APIs | Est. LOC |
| :---: | :--- | :--- | :---: |
| **`F5`** | `include/kira_kvcache.h`, `src/kira_kvcache.c` | `kira_kv_span_t` + `kira_kvc_span_register()` + `kira_kvc_evict_tool_span()` (immutable `[0,n_sys)`, `n_tok<=65536` guard, post-eviction RoPE shift via `kira_rope_apply_cached()`, optional `MADV_GUARD_INSTALL` arena guards). | ~180 |
| **`F2`** | `include/kira_ai_sched_io.h`, `src/kira_ai_sched_io.c`, `src/kira_gguf.c`, `Makefile` | `kira_ai_pin_pcores()` (sysfs P-core mask intersected with `sched_getaffinity()`); `kira_gguf_stream_read()` (`preadv2(..., RWF_DONTCACHE)` w/ `pread`+`POSIX_FADV_DONTNEED` fallback on `ENOSYS`/`EINVAL`). | ~220 |
| **`F3`** | `include/kira_spec_decode.h`, `src/kira_spec_decode.c`, `include/kira_schema.h` | `kira_grammar_dfa_snap_t {uint32_t state; bool trigger_active;}` + `kira_sd_txgate_{begin,should_draft,commit_or_rollback}()` (`>=1.00x` speedup floor + atomic `kira_kvc_seq_truncate()` & E7 DFA restore). | ~160 |
| **`F14`** | `src/kira_ai.c`, `include/kira_ssm_mamba.h`, `src/kira_ssm_mamba.c` | `KIRA_UDS_FRAME_STEER = 4U`, `kira_steer_req_t`, bumps `g_kira_ai_abort_epoch`, clamps `keep = max(p_keep, prompt_end_pos, pinned_prefix_tokens)`, calls `kira_kvc_seq_truncate()` + `kira_ssm_state_copy()`. | ~140 |
| **`F7`** | `include/kira_ifc.h`, `src/kira_ifc.c`, `src/kira_ai.c`, `Makefile` | `kira_flow_label_t {uint64_t conf, integ, declass_nonce;}` (`_Static_assert(sizeof==24)`); `kira_ifc_{join,check_sink,declassify}()` (blocks `(conf && integ)` on exfil sinks; single-use CSPRNG nonce unblock). | ~180 |
| **`F9`** | `include/kira_rag_index.h`, `src/kira_rag_index.c` | In-place patch (~90 LOC, zero `.kbm25` sidecar): sanitized `breadcrumb[128]`, keyed SipHash-2-4 term lookup, and query-adaptive interval WRRF (`w_lex`/`w_vec` in `[0.2f, 0.8f]`). | ~90 |
| **`F13`** | `src/kira_ai.c` | `KIRA_UDS_FRAME_A2UI = 5U`, `kira_a2ui_mint_frame()` (C11 gate token required; rejects LLM text-tag minting; CSPRNG `action_nonce` + `openat`/`O_NOFOLLOW` dry-run diff preview). | ~170 |

- **Verification:** `ldd build/kira-ai` links `-lm` + `libc` only; `kira-ai --selftest` exercises all 7 tracks (`F5`, `F2`, `F3`, `F14` system-prefix clamp, `F7` 24B exfil denial + CSPRNG declassify, `F9` WRRF/breadcrumb/SipHash, `F13` C11-only minting & symlink denial); `make test && make qa && make bench` 100% green.

---

## 6. Execution Order & Total Budget
- **Total Estimated Delta:** **~3,775 C11 + ~195 JS LOC** across all 4 teams, **0 new daemons** (strictly 6 binaries), **0 external libraries**.
- **Recommended Wave Sequence:** `RFC-W26-T1` (CET + `KiraCrashPoint` + TPM2 NV + `EF-LSQ` + `N31`/`Z5`) -> `RFC-W26-T4` (`F5`/`F2`/`F3`/`F14`/`F7`/`F9`/`F13` UDS backend) -> `RFC-W26-T2` (`Kira-MTR` + `KiraSecureIME` + `F13` shell UI + `Q6`) -> `RFC-W26-T3` (`Q1` + `Q7` `uclamp` + `N33` + `Q8`).
