# RFC-W27 — Unified Research-to-Code Synthesis Blueprint (Teams 1–4) for KiraOS `v0.1.0-alpha`

- **Date:** 2026-12-09
- **Version:** Strictly `v0.1.0-alpha` (zero fake version bump; strictly **6 pure-C11 binaries**: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; zero 7th daemon; `build/kira-ai` links `-lm` + `libc` only, zero `libllama`/`libstdc++`)
- **Verified Baseline:** Check 69 (`RFC-W27-T1` shipped) — `make clean && make all` **0 warnings**, **383/383 QA PASS**, **164/164 Security Gate PASS**, **6/6 Bench PASS (636 ms)**.
- **Source Studies Synthesized:** Wave 19 Local Archive Cycle 6 (`Studies 55–56`, `N43`–`N52`), AI Intelligence Cycle 7 (`Study 57`, `G1`–`G14`), Cross-OS Live Internet Cycle 7 (`Studies 58–59`, `K1`–`K8`).
- **Clean-Room Policy:** 100% original C11 design derived from public specifications and high-level architectural invariants — zero proprietary code copied.

---

## 1. Cross-Team Adversarial Audit: Real Live Gaps & Traps Caught Before Coding

| Team | Critical Live Codebase Gap / Trap Verified (`file:line`) | Mandatory Fix in `RFC-W27` |
| :---: | :--- | :--- |
| **T1** | `src/kira_ctl_main.c:4833-4876` (`cmd_train_status`) parses binary `train_state.bin` with ASCII `strstr("phase=")`; `kira_elf_check_16k_compat_fd` & `kira_dlc_v2_*` have 0 callers in `kira_pkg.c`/`kira_dlc_selftest()`. | Decode 256 B binary `kira_train_state_t` + CRC32C; wire `kira_elf_check_16k_compat_fd`, `kira_txpkg_train_*`, and `kira_dlc_v2_*` into live install/rollback/selftest paths. |
| **T2** | `src/kira_compositor.c:322,365,488` call `ksdf_blur_rect`/`ksdf_fill_rrect_glass` directly (bypassing `kcomp_fill_glass_wcag`); `kira_compositor.c:853-866` spins `usleep(16000)` unconditionally; `Makefile:30` omits `kira_thermal_router.c` & `kira_crypto.c` from `kira-compositor`. | Route all glass passes through `kcomp_fill_glass_wcag()` checking `kira_thermal_should_shed_blur()`; replace unconditional `usleep(16000)` with 0%-idle `poll()` sleep gate; link `kira_thermal_router.c` + `kira_crypto.c`. |
| **T3** | `src/kira_run.c:295-296,382-383,1710` block only `io_uring_setup` with **`EPERM`** (crashing glibc/libuv/tokio), leave `io_uring_enter`/`register` unfiltered in `STRICT`/`PWA`, leave `GAMING`/`NETWORK` open to CVE-2026-99802, and never call `kira_kabi_close_inherited_fds(3)`. | Remove `io_uring_setup` from `EPERM` tables; attach `kira_kabi_build_uring_enosys_filter()` (`STRICT`/`PWA`/`NETWORK`) and `kira_kabi_attach_uring_cve_filter()` (`GAMING`); call `kira_kabi_close_inherited_fds(3)` at `kira_run.c:2239` pre-Landlock. |
| **T4** | (1) `src/kira_kvcache.c:657,698` allocates `kv_arena` with `calloc()` (not page-aligned -> `MADV_GUARD_INSTALL` fails `EINVAL`); (2) `src/kira_ai.c:2955-2961` closes `c->passed_fd` *before* `kira_uds_frame_decode_hdr()` (would silently break `K8` frame `6U`); (3) `src/kira_rag_index.c:931` lowercases ASCII before SipHash. | Migrate `kv_arena` to page-aligned `mmap`/`munmap`; defer `passed_fd` close until after header decode so `6U` consumes sealed `memfd`; expose raw-byte `kira_rag_siphash24_bytes()` for `G8` `KiraTripwire`. |

### Permanently Rejected / Cut Over-Engineering (Zero LOC Allowed)
- **`K3` `KiraDataVault` (multi-UID `60000+N`):** `CAP_SETUID` privesc on `kira-run`, breaks `/run/user/1000` Wayland/PipeWire/`file://` DnD, explodes Mesa shader/font caches.
- **`K4` `KiraLivePill`:** 1 Hz topbar wakes iGPU/PSR2, duplicates `kira_notify`/`kira_a2ui`/`kira_hud` (salvage ONLY 40-LOC `credset_digest` AAD bit in `K6` Vault v2).
- **`K7` Full Scrollable-Lane WM Rewrite & Overview:** Duplicates shipped `kira_damage.h`/`kira_anim.h`, collides with `KIRA_WM_MAX_WINDOWS=32`, leaks vault windows in Overview (salvage ONLY `FB_DAMAGE_CLIPS` + 0%-idle GPU sleep + UB-free `kira_spring_q16`).
- **`G13` `KIRA_A2UI_PATCH_V2`**, **`G3` `kira_sd_tree`** (`14.6 MiB` L3 cliff), **`G4` `kira_sd_knapspec`** (`0.83×` CPU slowdown), **`restart_on_corruption`** on optional DLCs, **`IORING_REGISTER_ZCRX_IFQ`**, raw **`TPM_RH_LOCKOUT`** takeover, and any **7th daemon**.

---

## 2. Team-by-Team Clean-Room Engineering Blueprint (`~5,460` LOC Net Across 6 Existing Binaries)

### Team 1 — `RFC-W27-T1` Follow-Up & Wave 28 Core/Security (~945 LOC)
- **Track A — Wire Dead `RFC-W27-T1` Paths (~140 LOC):**
  - `src/kira_pkg.c`, `src/kira_txpkg.c`: Call `kira_elf_check_16k_compat_fd()` on install/verify + `--selftest`; call `kira_txpkg_train_{save,load,check_epoch_floor,denylist_add}` in `commit_swap`/`rollback`.
  - `src/kira_ctl_main.c:4825-4888`: Decode binary 256 B `kira_train_state_t` + CRC32C in `cmd_train_status()`.
  - `src/kira_dlc.c`, `src/kira_init.c`: Exercise `kira_dlc_v2_*` in `kira_dlc_selftest()`; wire `kira_trainguard_on_ready` into PID-1 `READY=1` `SO_PEERCRED` handler; write `kernel.io_uring_disabled=1` in `kira-init` boot sysctl path.
- **Track B — `K6` Phase 2: `kira_vault` v2 + `K4` `credset_digest` AAD + `kira-init` DLC Mount (~360 LOC):**
  - `include/kira_vault.h`, `src/kira_vault.c`, `src/kira_ctl_main.c`, `src/kira_init.c`, `Makefile`:
    - `KIRA_VAULT_VERSION_V2 = 2U`, `KIRA_VAULT_MAX_SLOTS = 8U`, `KIRA_VAULT_FLAG_CREDSET_AAD = (1U << 0)`.
    - `kira_vault_v2_slot_t` (`PASS=1`, `RECOVERY_CROCKFORD32=2`, `TPM2_RESERVED=3`), `kira_vault_auth_session_t` (300 s `mlock()` TTL, 40-LOC `credset_digest` AAD binding).
    - Link `src/kira_vault.c` into `build/kira-ctl` (`kira-ctl vault-status --json`); link `src/kira_dlc.c` + `src/kira_ed25519.c` + `src/kira_crypto.c` into `build/kira-init`.
- **Track C — `K8` Team 1 Bridge (~85 LOC):**
  - `include/kira_ipc.h`: Centralize `KIRA_UDS_FRAME_{REQ=1..A2UI=5, DROP_CAPSULE=6U, INTENT_APPROVAL=7U}` out of `src/kira_ai.c:1498-1510`.
  - `src/kira_init.c`: `kira_comp_ai_key_t` (`_Static_assert(sizeof == 40U)`) + `kira_init_rotate_comp_ai_key()` minting a fresh `getrandom(32)` + `session_epoch++` sealed `memfd` (`F_SEAL_SEAL|WRITE|SHRINK|GROW`) on every `kira-ai-daemon` spawn/respawn.
- **Track D — `K3` Trimmed `KiraBTM` (Wave 28, ~360 LOC):**
  - `include/kira_btm.h`, `src/kira_btm.c` (`KIRA_BTM_MAX_ENTRIES = 64U`, `~17 KiB` BSS): `PENDING_APPROVAL`/`APPROVED`/`REVOKED`, `cgroup.kill`, ELF-only `fexecve()` (reject `#!` scripts), stripped `LD_*`, `SO_PEERCRED uid == 0` on `REFRESH_HASH`.

### Team 2 — `RFC-W27-T2` Aluminium-OS Shell, Compositor & Bilingual UX (~1,680 LOC)
- **T2-A — `N50` `Kira-Akshara` (`libkiranls`, ~820 LOC):**
  - New: `include/kira_nls.h`, `src/kira_nls.c`, `src/kira_nls_tables.inc` (`~38 KiB .rodata`); Mod: `src/kira_wayland_input_method.c`, `src/kira_compositor.c`, `Makefile`.
  - Distinct C11 types `kira_sec_skel_t` (`KIRA_SEC_BIDI|TAG_WM|HOMOGLYPH|ILL_UTF8`) vs `kira_dual_key_t` (6-bit Devanagari/Latin `PAK` key); zero `iconv`, preserves ZWJ/ZWNJ in display strings, pairs directly with Team 4 `G14`.
- **T2-B — `K8` `KiraAmbientDrop` + `KiraIntentGate` (~540 LOC):**
  - New: `include/kira_ambient_drop.h`, `src/kira_ambient_drop.c`; Mod: `include/kira_ipc.h`, `src/kira_wayland_dnd_proto.c`, `src/kira_a2ui.c`, `src/kira_compositor.c`, `shell/server/kira_bridge.mjs`, `Makefile`.
  - `kira_drop_capsule_hdr_t` (`_Static_assert(sizeof == 232U)`), `kira_wldnd_validate_origin_mime()` (**hard-reject `text/uri-list` from `KIRA_PROV_UNTRUSTED_EXT`**), `kira_ambient_drop_ingest_fd()` (`<=256 KiB` / `500 ms` sealed `memfd`), `kira_intent_gate_sign()` (350 ms arming delay, 35% dim, BiDi/ANSI strip, HMAC-SHA256 via `K_comp_ai`, superseding `KIRA_A2UI_DECLASS_PILL`).
- **T2-C — `K6` Thermal Blur-Shedding (~95 LOC):**
  - Mod: `src/kira_blur.c`, `src/kira_compositor.c`, `shell/server/kira_bridge.mjs`, `Makefile` (link `src/kira_thermal_router.c` + `src/kira_crypto.c` into `build/kira-compositor`).
  - `kira_blur_effective_opaque()` routes `kira_compositor.c:322,365,488` through `kcomp_fill_glass_wcag()` dropping Kawase passes to `0` at `SERIOUS`/`CRITICAL`.
- **T2-D — `K7` Phase 1 Salvage (~225 LOC):**
  - Mod: `include/kira_damage.h`, `src/kira_damage.c`, `include/kira_drm_atomic_ioctl.h`, `src/kira_drm_atomic_ioctl.c`, `include/kira_anim.h`, `src/kira_anim.c`, `src/kira_compositor.c`.
  - `kira_damage_build_drm_clips()` + `prop_fb_damage_clips`; `kira_damage_can_gpu_sleep()` replacing unconditional `usleep(16000)` at `kira_compositor.c:865`; UB-free `kira_spring_q16_t` + `reduced_motion` instant-snap.
- **Scoped for `RFC-W28-T2`:** `K2` `KiraCap-SecCtx` (`ext-image-copy-capture-v1` + `wp_security_context_manager_v1` over `kira_ipc` `SCM_RIGHTS`, zero PipeWire server ACL bloat) & `N49` `Kira-FHR` compositor side.

### Team 3 — `RFC-W27-T3` Universal Runtime, Gaming & Capsule Networking (~1,180 LOC)
- **T3.1 — `K1` Live Wiring in `kira-run` (~110 LOC):**
  - Mod: `src/kira_run.c`, `src/kira_seccomp.c`, `scripts/kira-proton-launch.sh` (`--preflight-json` at L1184).
  - Reconcile `kira_kabi_build_uring_enosys_filter()` (`STRICT`/`PWA`/`NETWORK`) vs `kira_kabi_attach_uring_cve_filter()` (`GAMING`), remove `io_uring_setup` from `EPERM` tables, call `kira_kabi_close_inherited_fds(3)` at `kira_run.c:2239` before Landlock/seccomp.
- **T3.2 — `N45` `Kira-HorizonDNS` (~460 LOC):**
  - New: `include/kira_horizon_dns.h`, `src/kira_horizon_dns.c`; Mod: `include/kira_net_iso.h`, `src/kira_net_iso.c`, `src/kira_run.c`, `Makefile` (link `kira_net_iso.c`, `kira_dns.c`, `kira_horizon_dns.c` into `build/kira-run`).
  - `kira_horizon_table_t` (64 B header + 16 suffix routes, `horizon_epoch`), `kira_horizon_cache_t` (256-slot zero-heap slab), `kira_egress_lease_t`, bailiwick & RFC 1918 rebinding block, `net.raw_ip_allow` CIDR hatch, zero 7th daemon.
- **T3.3 — `N46` `Kira-ActMap` (~280 LOC):**
  - Mod: `include/kira_compat_capsule.h`, `src/kira_compat_capsule.c`, `src/kira_run.c`, `scripts/kira-waydroid-bridge.sh`.
  - Zero-XML `KIRA-ACTMAP-V1` (`LINUX_ELF`, `PROTON_PE`, `ANDROID_PWA`, `<=16` entries, Ed25519 sig) sealed into read-only `memfd` (`F_SEAL_WRITE|SHRINK`).
- **T3.4 — `N49` `Kira-FHR` + `K2` `SCM_RIGHTS` SecCtx Helper (~330 LOC):**
  - New: `include/kira_fhr_ring.h`, `src/kira_fhr_ring.c`; Mod: `include/kira_portal_fd.h`, `src/kira_portal_fd.c`, `src/kira_run.c`, `Makefile`.
  - 2-page `memfd` SPSC input/haptic ring (`_Atomic uint32_t focus_epoch, want_wake`), `KIRA_EV_FOCUS_NEUTRAL` all-release frame, 250 Hz haptic pacing, and `kira_portal_register_secctx()` (`SCM_RIGHTS` 2-FD seqpacket, zero Wayland client stack in `kira-run`).

### Team 4 — `RFC-W27-T4` KiraAI Cycle 7 & `K8` Agentic Security (~1,655 LOC)
- **`G7` `KiraSkillCFI` (~195 LOC, `<1 KiB`, `~30 ns`):** `include/kira_skill_cfi.h`, `src/kira_skill_cfi.c`, `src/kira_arg_sanitize.c`, `src/kira_ai.c` — `const` rule table pinned under `P7` SHA-256, `tool_id < 64`, `uint64_t evidence_mask` wiped on `F14b` steer clamp, add `env`/`xargs`/`awk` to `kira_arg_sanitize_is_privileged_tool()`.
- **`G11` `KiraVGate` (~280 LOC, `1.6 KiB`, `<100 ns`):** Folded into `E8` `kira_tx_receipt_gate_t` (`src/kira_ai.c:1823-1985`) — `args_sha256[32]`, sliding `<=15 s` TTL, `O_RDONLY` `probe_fn`, `stall_count` halt fed by `G7` denies.
- **`G6` `kira_kvguard` (~210 LOC):** `include/kira_kvcache.h`, `src/kira_kvcache.c` — migrate `kv_arena` to page-aligned `mmap`/`munmap`, 16 B shadow bitset + `uint32_t epoch`, teardown/QA-only `MADV_GUARD_INSTALL` with `explicit_bzero()` fallback on Linux `<6.13`.
- **`G14` `KIRA_FASTPATH_BI` (~280 LOC, `~8 KiB .rodata`, `<2 ms`):** `include/kira_fastpath_bi.h`, `src/kira_fastpath_bi.c`, `src/kira_ai.c` — strict C11 `uint8_t` constants (no C23 enums), `F7` `taint_mask == 0`, `(obj && explicit_pol)` + question-word bailout, `needs_confirm = 1` on mutating ops; pairs with `N50`.
- **`G1` `IQ4_NL` + `Q8_K` SIMD LUT (~300 LOC):** `include/kira_quant_iq4.h`, `src/kira_quant_iq4.c`, `Makefile` — 18 B `IQ4_NL` tile first, safe `memcpy` unaligned loads, NaN/Inf `fp16` scale sanitization, runtime CPUID+`XCR0`/`OSXSAVE` AVX2 dispatch, reuses `kira_q4k_fp16_to_fp32()`.
- **`G8` `KiraTripwire` (~230 LOC, `5.5 KiB`, `<1%` FPR):** `include/kira_tripwire.h`, `src/kira_tripwire.c`, `src/kira_rag_index.c`, `src/kira_ai.c` — expose raw-byte `kira_rag_siphash24_bytes()`, 8-byte-stride 4 KiB Bloom over 8 KiB head+tail cap, delay-independent `READ->EGRESS` chain (no `LOOP`).
- **`K8` `kira-ai` Side (~160 LOC):** `include/kira_ipc.h`, `include/kira_ifc.h`, `src/kira_ifc.c`, `src/kira_ai.c`, `Makefile` — link `src/kira_crypto.c` into `build/kira-ai` (keeping `ldd build/kira-ai` = `libm` + `libc` only!), defer `passed_fd` close at `kira_ai.c:2955` until after header decode for frame `6U`, wire `kira_ifc_verify_intent_approval()` HMAC-SHA256 verification.

---

## 3. Master Verification & Security Gate Plan (`Checks 70–73`)

- **Build Hygiene:** `make clean && make all` — **0 warnings** (`-std=c11 -O2 -Wall -Wextra -Werror`, `IBT+SHSTK` on all 6 binaries, zero 7th binary, `ldd build/kira-ai` has ZERO `libllama`/`libstdc++`).
- **Incremental Security Gate Checks:**
  - **Check 70 (Team 1 W27 Follow-Up / W28):** Binary `train-status --json`, `kira_elf_check_16k_compat_fd` caller in `kira_pkg.c`, `kira_vault_v2` + `credset_digest` AAD, `K_comp_ai` sealed `memfd` rotation, `KiraBTM` ELF-only `fexecve`.
  - **Check 71 (Team 2 `RFC-W27-T2`):** `kira-compositor --selftest-t2` (`akshara=ok`, `ambient_drop=ok`, `intent_gate=ok`, `thermal_shed=ok`, `k7_salvage=ok`) + `node --check shell/server/kira_bridge.mjs`.
  - **Check 72 (Team 3 `RFC-W27-T3`):** `kira-run --selftest` (`-ENOSYS` `io_uring` + FD close), `--horizon-selftest`, `--compat-selftest` (`.kact`), `--fhr-selftest`, plus negative check confirming zero `KiraDataVault`/`CAP_SETUID`.
  - **Check 73 (Team 4 `RFC-W27-T4`):** `kira-ai --selftest` (`G7`/`G11`/`G6`/`G14`/`G1`/`G8`/`K8`), zero C23 `enum :` syntax, zero `libllama`/`libstdc++`.
- **Full Regression Floor:** `timeout 220 make qa` (**0 FAIL, 0 SKIP**), `make bench` (**6/6 PASS**), and `1920x1080` Chromium CDP visual QA before tagging/archiving.
