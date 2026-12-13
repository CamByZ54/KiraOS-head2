# RFC-W22: End-to-End Wiring, Flagship Cross-OS UX, `KiraVerifier` & AI Intelligence Cycle 3 (`v0.1.0-alpha`)

**Status:** Queued for Teams 1–4 (`~3,660 LOC` total across 4 teams, **0 new daemons**, strictly honest `v0.1.0-alpha`)  
**Date:** 2026-12-09  
**Synthesized From:** Wave 12 Archive Breakthroughs (`Studies 35–36`), Wave 13 Cross-OS Design/Power/ISO (`Studies 37–38`), and AI Intelligence Cycle 3 3-Critic Scoreboard (`Study 39`), cross-checked against the live post-Team-1-Wave-20 codebase (`0 warnings`, `357/357 QA`, `131/131 Security Gate` Checks 1–52, `6/6 bench 590 ms`).

---

## 1. Adversarial Codebase Cross-Check Summary

- **Where KiraOS Is Already Strong:** Pure C11 6-binary architecture (`kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`), 100% closure of `RFC-W11`..`RFC-W21`, Wave 20 `N16`/`N11`/`X7` unit-tested helpers, Flagship Obsidian Liquid Glass `kira-shell`, and RFC-W21 `mseal`/`fs-verity`/BlastDoor/KV-abort-zeroize hardening.
- **Real Architectural Gaps Found by Live Audit:**
  1. **Team 1 Dead-Wiring Gap:** All 7 Wave 20 helpers (`kira_zram_compute_mem_budget`, `kira_cg2_classify_psi_avg10`, `kira_nft_format_capsule_egress`, `kira_ll_build_capsule_tcp_policy`, `kira_capsule_attenuate_resources`, `kira_acpi_epp_for_profile`, `kira_charge_validate_thresholds`) have **0 production call-sites** in `kira-ctl`, `kira-run`, and `kira-init`.
  2. **Team 2 UX & Compositor Gaps:** Unfocused `.kira-window` still pays full `backdrop-filter` blur; no `Meta+Z` Snap flyout; `app_gaming.js`/`app_hub.js` still show badge clutter instead of `2:3` portrait cover-art storefronts; no Daylight Light Liquid Glass theme (`0.53` lift); no `KiraDevanagari` `size-adjust: 106%` or `kira_ime_get_popup_anchor()`; no on-demand DRM recovery splash (`N9`).
  3. **Team 3 Verification & ISO Gaps:** Zero deterministic fault-injection harness (`N12` `KiraVerifier`) in `make qa`; `scripts/kira-build-iso.sh` lacks 32-bit Zstd EROFS / UKI / `composefs` toolchain probes and `egl-headless`/`llvmpipe` QEMU CI hooks (`X1`).
  4. **Team 4 AI Quality & Security Gaps:** No offline deterministic golden eval harness (`B12`), no adaptive thinking-token gate (`B11`), no post-JSON sink-typed sanitizer with IP-pinned `connect()` (`B8`), no monotonic HMAC capability ledger (`B7`), and no zero-LLM `.ksym` code graph (`B10`).
- **Explicit Over-Engineering Cuts (DO NOT BUILD):**
  - `B1` `IQ3_XXS`/`QTIP-3INST` (~1,200 LOC SIMD tax, hurts 3-bit tool calling), `B3` Layer-Skip self-speculation (fails on stock GGUFs, `>64` layer UB), `B4` Bitmask Tree-Attention (dead without proven drafter), `B6` `kira_zram_kv_pager` (latency spikes + breaks RFC-W21 abort-zeroize).
  - `X5` Stage Manager left rail (steals `>=180px`, duplicates dock), `corner-shape: squircle`, continuous DRM shadow mirroring, raw `kira_fan` PWM writes (EC lockup risk), custom eBPF socket-addr loader, and binary `kira.budget` compiler.

---

## 2. `RFC-W22-T1` — Team 1 Core, Power & NetCapsule End-to-End Wiring (`~310 LOC`)

| File | Exact Changes & C11 Signatures | Est. LOC |
| :--- | :--- | :---: |
| `Makefile` | Link `src/kira_charge.c` into `build/kira-ctl` and `src/kira_nftables.c` into `build/kira-run`. | ~4 |
| `src/kira_ctl_main.c` | Add `kira-ctl power-policy [--profile low-power\|balanced\|performance] [--ac 0\|1] [--charge-end 80] [--sysfs-root <dir>] [--json]` using `kira_ctl_power_plan_t` + `kira_ctl_build_power_plan()`, calling `kira_acpi_epp_for_profile()`, `kira_acpi_platform_profile_str()`, and `kira_charge_validate_thresholds()`. | ~130 |
| `src/kira_run.c` | Add `--net-profile offline\|lan-only\|allowlist` wired to `kira_ll_build_capsule_tcp_policy()` and `kira_nft_format_capsule_egress()` inside `build_profile_app_ruleset()` and `--dry-run --json`. | ~120 |
| `src/kira_init.c` | Delegate `kira_init_boot_budget()` directly to `kira_zram_compute_mem_budget()` and append live `psi_tier` from `/proc/pressure/memory` via `kira_cg2_classify_psi_avg10()`. | ~55 |

- **Verification (`Check 53`):**
  - `./build/kira-ctl power-policy --profile balanced --ac 0 --charge-end 80 --json | grep -q '"epp":"balance_power"'`
  - `./build/kira-run --dry-run --net-profile lan-only /bin/true --json | grep -q 'socket cgroupv2'`
  - `./build/kira-init --boot-budget | grep -q '"psi_tier"'`

---

## 3. `RFC-W22-T2` — Team 2 Cross-OS Liquid Glass/Mica UX, Storefront, Indic IME & DRM Recovery (`~880 LOC`)

| Target | Files & Concrete Hooks | Est. LOC |
| :--- | :--- | :---: |
| **`X3` Mica + `Meta+Z` Snap** | `shell/public/css/tokens.css`, `desktop.css` (`--kira-surf-mica-inactive`, strip `backdrop-filter` on `.kira-window:not(.focused)`), `shell/public/js/wm.js` (`Meta+Z` + 350ms `.tl-max` hover `.snap-layout-flyout` with 4–6 presets), `include/kira_snapzone.h` + `src/kira_snapzone.c` (`KIRA_SNAP_MIN_WIN_WIDTH = 330`, `kira_snapzone_preset_rects()`). | ~210 |
| **`X6` `2:3` Storefront** | `shell/public/js/app_gaming.js`, `app_hub.js`: 1 full-bleed Hero Stage (`35%` bottom scrim) + `aspect-ratio: 2/3` portrait capsule grid (`loading="lazy"`, single Ready dot); move runtime/shader pills into `.kira-hub-drawer`. | ~240 |
| **`X8` Indic + A11y** | `shell/public/css/tokens.css` (`@font-face KiraDevanagari` `U+0900-097F` `size-adjust: 106%`, `--kira-type-scale <= 1.5`, `prefers-contrast: more`), `include/kira_wayland_input_method.h` + `src/kira_wayland_input_method.c` (`kira_ime_get_popup_anchor()` `cursor_rect` export). | ~140 |
| **`X2` Daylight Glass** | `shell/public/css/tokens.css`, `shell/public/js/app_settings.js`: `:root[data-theme="daylight"]` (`color-scheme: light`, `0.53` white-lift), `THEMES` toggle, concentric `calc(var(--radius-window) - var(--space-2))`, `@media (color-gamut: p3)`. | ~130 |
| **`N9` DRM Recovery Splash** | `include/kira_drm.h`, `src/kira_drm.c`: `kira_drm_present_recovery_splash(disp, guilty_pid, reason)` using on-demand dumb-buffer scanout (zero continuous shadow mirror) + guilty-client quarantine. | ~160 |

- **Verification (`Check 54` + `1920x1080` Chromium Visual QA):**
  - Unfocused `.kira-window:not(.focused)` computed `backdropFilter === 'none'`; `Meta+Z` opens snap presets (`>=330px` floor); `app_gaming`/`app_hub` cards measure `2:3` with `<=1` badge; `data-theme="daylight"` contrast `>=4.5:1`; mixed Hindi/English line-height delta `<=1px`; `tests/test_snapzone.c`, `tests/test_wayland_input_method.c`, `tests/test_drm_atomic.c` pass with `-Werror`.

---

## 4. `RFC-W22-T3` — Team 3 `KiraVerifier` CI Fault Injection (`N12`) & EROFS/UKI/QEMU CI (`X1`) (`~620 LOC`)

| Target | Files & Concrete Hooks | Est. LOC |
| :--- | :--- | :---: |
| **`N12` `KiraVerifier`** | `include/kira_verifier.h`, `src/kira_verifier.c` (`kira_fault_kind_t` `ENOMEM`/`ENOSPC`/`EINTR`/`SHORT_READ`, `kira_verifier_cfg_t` seeded `(seed, callsite_hash, nth_call)` matcher); `src/kira_verifier_preload.c` (`build/libkiraverify.so` built ONLY in `qa-verifier`, NEVER linked into release `BINS` or rootfs); `src/kira_run.c` (`--verify` strictly under `#ifdef KIRA_ENABLE_VERIFIER`, built as `build/kira-run-verify` for `make qa` only); `tests/test_verifier.c` + `scripts/kira-qa-suite.sh`. | ~470 |
| **`X1` EROFS+UKI+QEMU CI** | `scripts/kira-build-iso.sh` (`TOOLCHAIN_PROBES` for `mkfs.erofs`, `ukify`, `mkcomposefs`; `--rootfs-fmt <erofs\|squashfs>` 32-bit Zstd EROFS; `--qemu-smoke <sec>`; honest `erofs_32bit_zstd`/`uki`/`composefs`/`qemu_smoke` JSON fields in `--dry-run-manifest` & `--check-toolchain --json`); `scripts/kira-qemu-boot.sh` (`--gl-ci` `virtio-gpu-gl` + `egl-headless`/`llvmpipe` fallback). | ~150 |

- **Verification (`Check 55`):**
  - Confirm `libkiraverify.so` and `--verify` symbols are **absent** from release `build/kira-run`; `make qa` passes seeded fault matrix; `bash scripts/kira-build-iso.sh --dry-run-manifest` and `bash scripts/kira-qemu-boot.sh --dry-run --gl-ci --assert-boot 30` exit `0` with honest missing-tool reporting in rootless sandboxes.

---

## 5. `RFC-W22-T4` — Team 4 AI Intelligence Cycle 3 Top-5 `ACCEPT` (`~1,850 LOC`, Zero 7th Daemon)

Wire existing `src/kira_crypto.c` (RFC 2104 HMAC-SHA256) + 3 clean C11 modules directly into `Makefile` `build/kira-ai`:

| Target | Files, Structs & Mandatory Critic Guardrails | Est. LOC |
| :--- | :--- | :---: |
| **`B11` `kira_think_gate` (88.7)** | `include/kira_sampler.h`, `src/kira_sampler.c`, `src/kira_ai.c`: `kira_think_gate_t` (`IDLE`/`COUNTING`/`SOFT_WARN`/`FORCE_CLOSE`, `tok_open_id`/`tok_close_id`/`tok_nl_id`), `kira_think_gate_apply()`. **Guardrail:** verified GGUF special-token IDs only (blocks spoofed `</think>` text) + newline logit-bias wrap-up (no raw text injection). | ~190 |
| **`B8` `kira_arg_sanitize` (87.7)** | `include/kira_arg_sanitize.h`, `src/kira_arg_sanitize.c`, `src/kira_ai.c`: `kira_pinned_endpoint_t` (`sockaddr_storage`, `sni_host[256]`), `kira_arg_sanitize_sink()`. **Guardrail:** IPv4-mapped IPv6 normalization, block `::1`/`fc00::/7`/`fe80::/10`/`100.64.0.0/10`/`0.0.0.0/8`/RFC1918/`169.254.0.0/16`, IP-pinned `connect()` + 30x redirect re-check; `SINK_EXEC` binary allowlist + clean `envp` + NUL reject. | ~410 |
| **`B7` `kira_cap_delegate` (79.0)** | `include/kira_cap_delegate.h`, `src/kira_cap_delegate.c` (links `kira_crypto.c`), `src/kira_ai.c`: `kira_cap_tok_t`, `kira_cap_ledger_t` (`_Atomic uint32_t rem[]`), `kira_cap_verify_consume()`. **Guardrail:** length-prefixed HMAC-SHA256, `depth<=8`, `CLOCK_MONOTONIC` expiry, atomic server-side `(session_epoch, token_id)` budget burn, server-owned `O_PATH` dirfd handles (`RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS\|RESOLVE_NO_MAGICLINKS`). | ~320 |
| **`B10` `.ksym` CSR Index (78.7)** | `include/kira_ksym.h`, `src/kira_ksym.c`, `include/kira_rag_index.h`: `kira_ksym_csr_t` (`row_ptr`, `col_idx`, `pr`), `kira_ksym_build_cache()`. **Guardrail:** strictly user-cache-only (`$XDG_CACHE_HOME/kiraos/ksym`, `0700`, never loads untrusted repo `.ksym`), 15-iter PageRank (`<1 ms`), atomic `rename()` swap. | ~480 |
| **`B12` `kira_eval_ci` (89.3)** | `tests/test_team4_wave22_eval_ci.c` + `tests/fixtures/eval_golden.jsonl` (20% holdout), wired into `scripts/kira-qa-suite.sh`. **Guardrail:** strictly offline (`unshare -n`), AST/state assertions, irrelevance refusal, fault-injected stubs, median-of-3 `<=15%` TTFT/TPS drift gate. | ~450 |

- **Verification (`Check 56` + `make qa`):**
  - Spoofed `</think>` ignored by `kira_think_gate`; `.ksym` rejects non-`$XDG_CACHE_HOME` paths; `SINK_URL` rejects `::ffff:127.0.0.1`, `fe80::1`, DNS-rebind/302 SSRF; replaying a `budget=1` valid-HMAC token fails atomically in `kira_cap_ledger_t`; offline `B12` golden eval passes `make qa` with 0 warnings.
