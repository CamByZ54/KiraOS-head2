# KiraOS v0.1.0-alpha — Clean-Room Research-to-Code Synthesis RFC

- **Status:** `CONDITIONAL GO` (Stage 0 Toolchain & P0 Security Fixes FIRST, then Teams 1–4 In-Place Implementation)
- **Date:** 2026-12-13
- **Baseline Commit:** `shubhamdwi110/KiraOS` (`main` @ `386e9cc`)
- **Synthesizes:** Studies `127` (KiraAI Self-Reward Cycle 19), `136`–`143` (Local 2.4 GB NT/Win2K/MS-DOS Forensics + Live-Internet macOS/iOS First-Class, Linux 6.12+/7.0, Android 15/16, ChromeOS & Aluminium OS)
- **Audit Method:** 10-Subagent Parallel Research-to-Code Adversarial Cross-Check (`S1`–`S10`) against live C11 sources (`448` `.c` files), `Makefile`, `shell/`, and `build/kira-*` ELFs (`2,408,312 B` / `2.297 MiB`, `.bss = 42,032 B`, SecGate `232/232 PASS`)

---

## 1. Executive Reality Check & Go/No-Go Verdict

Cross-checking the last 8 research studies (`136`–`143`) and AI Cycle 19 (`127`) against the live `v0.1.0-alpha` codebase exposes a sharp divide between **verified kernel-backed primitives** and **selftest-only paperware**:

1. **Real Binary Footprint is Healthy, `.bss` & Ghost-Linking Are Not:**
   - All 6 unstripped ELFs total **`2,408,312 B` (`2.297 MiB`)** — `1.703 MiB` below the `4.000 MiB` ceiling.
   - However, **`224 / 505` (`44.4%`)** linked module-target pairs are **ghost-linked** (`0` surviving symbols after `-Wl,--gc-sections`: `kira-pkg` `72.2%`, `kira-init` `55.1%`, `kira-compositor` `53.2%`).
   - Total `.bss` is **`42,032 B`**, of which **`32,768 B` (`78%`)** sits in `kira-compositor` (`g_ime_ctx` `22,185 B` + `_Alignas(4096)` `g_aishell_scratch` `7,404 B` incl. `3,308 B` hole) and **`3,656 B`** sits in `kira-init` (`g_seccomp_audit` + `g_depfence`).
2. **P0 Live-Wire & Security Gaps Must Land Before New Features:**
   - **KiraAI (`kira-ai`):** Live UDS `kira_mcp_route()` (`kira_ai.c:2781,3165,3323`) bypasses taint, pinning, capability delegation, and output-guard; `kira_mcp_route_plain_tainted()` runs `kira_mcp_route_plain()` **post-execution** (`:2711,2742`); `kira_gguf_parse()` never checks `abs_end <= buf_len`; `kira_barge_ux.c:282-289` turns all UTF-8 `>= 0x80` (including Hindi/Devanagari) into `'?'`; and moving state off `.bss` created `86.6 KiB` / `43.7 KiB` stack frames.
   - **Team 1 Security:** `kira_seclave_vault.c` keeps plaintext `key_mat[32]` in normal RAM (no `mlock`/`MADV_DONTDUMP`), `kira_tpm2.c` uses empty PWAP only, `kira_pki_trust_selftest()` uses FNV-1a-64 instead of real `kira_ed25519_verify()`, and `kira_tcc_audit.c` chains records with FNV-1a instead of `kira_sha256()`.
   - **Team 3 macOS/iOS:** `kira_dyld4_apply_chain_at()` lacks `__builtin_add_overflow` + `high8` carry guards; 3 overlapping chained-fixup decoders exist; zero live `LC_SEGMENT_64` `mmap`+`mprotect`+`mseal` or dual-mapped `memfd_create` W^X `MAP_JIT` slab exists; `kira_scene_fsm.c` freezes cgroups without a `250 ms` App Group lock barrier (`0xdead10cc` deadlock risk); and `src/init/kira_ios_ext_host.c` is an in-memory stub misplaced outside `src/runtime/apple/`.
   - **Team 2 Shell (`386e9cc`):** Calm Light/Dark desktop visually passes `1920x1080`, but `coral` in `app_settings.js:83` aliases to `'rose'`, `/api/glass/policy` POST sends mismatched keys (HTTP 400), theme/accent/wallpaper do not persist to `appearance.conf` or `kira-compositor`, live CSS `backdrop-filter` still runs on 3–4 surfaces simultaneously, and `#kira-live-telemetry-pill` + 6 legacy prefixed shell files remain in the DOM (masked only by CSS).
   - **Toolchain & SecGate:** Local VM runs GCC `12.2.0` and CI does not pin **GCC 15** yet; `Makefile` omits explicit `-fPIE -pie -Wl,-z,relro -Wl,-z,noexecstack`; `scripts/kira-qa-suite.sh` omits `-D_FORTIFY_SOURCE=3 -Wvla` on unit tests; and Apple SecGate checks are grep-only.

**Verdict:** **`CONDITIONAL GO`**. Execute **Stage 0 (Toolchain + P0 Security + BSS/Slop Baseline)** first, then execute **Teams 1–4** strictly via **in-place merges** (`0` net new standalone storage/coalition/AI `.c` files; net `.c` file count must **decrease** from `448` toward `<= 360`).

---

## 2. Adversarial Self-Q&A Summary (10-Architect Cross-Examination)

| Architect | Hard Question | Verified Codebase Truth & Binding RFC Decision |
| :--- | :--- | :--- |
| **S1** (`kira-init`) | Are coalition/sandbox/App Nap modules enforcing kernel policy in `--supervise`? | **No** — `kira_task_coalition.c` and `kira_proc_sandbox.c` have `0` kernel syscalls and `0` live callers. Extend `kira_task_coalition.c` in-place with `openat(cg_dirfd, ...)` (`cpu.weight`, `cpu.uclamp.min`, `io.weight`, `cpu.idle`, `cgroup.freeze`, `cgroup.kill`) + `POLLPRI` PSI in `kira_run_supervisor()`. Move `g_depfence` + `g_seccomp_audit` to locals (`-3,656 B` `.bss`). |
| **S2** (Security) | Does `kira_seclave_vault.c` achieve Apple Secure Enclave parity? | **No** — plaintext `key_mat[32]` sits in unlocked RAM and `kira_tpm2.c` uses unencrypted PWAP. Move vault to `mmap` + `mlock` + `MADV_DONTDUMP`, add TPM 2.0 salted HMAC + AES-128-CFB sessions, force honest `"none"` WebAuthn attestation on software fallback, wire real `kira_ed25519_verify()` into `kira_pki_trust.c`, and replace FNV-1a in `kira_tcc_audit.c` with `kira_sha256()`. |
| **S3** (`kira-pkg`) | Is `kira_txpkg.c`'s silent `linkat()` fallback on `FICLONE` failure safe on `ext4`/`tmpfs`? | **No** — `linkat()` aliases mutable files. Gate `linkat()` strictly on `0444` + `FS_IOC_MEASURE_VERITY` + same `st_dev` (else `copy_file_range()` -> bounded 64 KiB copy + atomic `renameat2`). Promote `kira_apfs_clone.c` & `kira_blk_cache.c` to `src/common/`, delete duplicate SHA-256, add `openat2` firmlinks, and add R5 Verify-Before-Decompress (`<= 64 KiB` cluster) in `kira_dlc.c`. |
| **S4** (`kira-compositor`) | What causes `32,768 B` `.bss` in `kira-compositor`, and how does VRR work on Haswell? | `g_ime_ctx` (`22,185 B`), `_Alignas(4096)` `g_aishell_scratch` (`7,404 B` incl. `3,308 B` hole), `g_spark_series` (`1,065 B`), and runtime `g_crc32_table` (`1,028 B`). Move state into `kc_compositor_t` + `mmap` + `.rodata` (**`-99.93%` `.bss` -> `<= 24 B` CRT**). Replace `usleep(16000)` with `kira_loop_t` (`io_uring`/`epoll` + `signalfd`) and adaptive 2-slot active / 3-slot ceiling `kc_swapchain_t` (disabling VRR on Haswell/static desktop). |
| **S5** (`shell/`) | Did `386e9cc` unify theme persistence, blur budget, and remove debug UI? | **Partially** — visual layout is clean, but `coral` aliases to `'rose'`, `/api/glass/policy` POST returns HTTP 400, CSS runs 3–4 concurrent `backdrop-filter` passes, and `#kira-live-telemetry-pill` is only hidden with CSS. Fix persistence via `appearance.conf` + `/api/appearance`, enforce 1-transient-overlay blur + Haswell/`<2048 MiB` auto-degrade, wire typed SpringBoard IPC (`textContent` only), and delete hidden debug DOM + 6 legacy shell files. |
| **S6** (macOS `kira-run`) | Is `dyld4` + `MAP_JIT` + SUD real execution or struct scaffolding? | **Scaffolding today** — 3 duplicate fixup decoders, `0` live `LC_SEGMENT_64` `mmap`/`mprotect`/`mseal`, `0` `PR_SET_SYSCALL_USER_DISPATCH` calls. Consolidate fixups into `kira_dyld4_fixups.c` with overflow + `high8` carry checks, add dual-mapped `memfd_create` W^X `MAP_JIT` slabs (never x86_64 `WRPKRU`), add live `SIGSYS` `kira_trap_snapshot_t` (64 B), and pin AOT cache by fd SHA-256 + `LC_UUID`. |
| **S7** (iOS/Android/VM) | What is real in iOS `.ipa` runtime, and should Venus 3D be enabled in `crosvm`? | `kira_ipa.c`, `kira_ios_sandbox.c`, and `kira_scene_fsm.c` have real kernel syscalls; `kira_ios_ext_host.c` and `kira_ios_uikit_bridge.c` are paperware. Add 250 ms App Group lock barrier + 64 KiB TLV scene codec + real `pidfd`/cgroup/sealed-`memfd` extension host. **Hard DEFER on Venus 3D** (CVE-2026-130506 / CVE-2026-6502): default micro-VMs to **2D `cross_domain` only**. |
| **S8** (`kira-ai`) | Did recent selftest commits fix Cycle 19 security & bloat? | **No** — live UDS traffic still bypasses taint/pinning/capgate, `kira_gguf_parse()` skips `abs_end <= buf_len`, and selftests inflated `.text` to `28.7%` (`86.7 KiB`). Split intent parsing from execution with mandatory pre-exec gate, close GGUF OOB/SIGBUS/OOM bugs, fix Hindi/UTF-8 in `kira_barge_ux.c`, enforce `-Wstack-usage=4096`, and consolidate `src/ai/` **`60 -> 38` `.c` files** (move selftests to `build/kira-ai-test`). |
| **S9** (Anti-Slop) | Can we purge legacy wave-jargon & ghost-linked files without breaking SecGate `232/232`? | Only via **lockstep PRs**: `scripts/kira-security-gate.sh` has `1,052` legacy-prefixed checks and `scripts/kira-qa-suite.sh` hardcodes legacy test filenames. Update `src/`+`include/`+`Makefile`, `tests/`+`kira-qa-suite.sh`, and `kira-security-gate.sh` atomically per daemon, delete orphan `src/common/kira_verifier.c`, and enable `audit-reachability --strict`. |
| **S10** (Release Gate) | Why enforce `<= 2.50 MiB` per-daemon caps & GCC 15 CI now when total is `2.297 MiB`? | Aggregate `4.000 MiB` hides per-daemon bloat (`kira-run` 548 KiB, `kira-ai` 463 KiB, `kira-ctl` 401 KiB) and multi-head additive creep. Pin dual **GCC 12 + GCC 15** CI matrix, enforce explicit `-fPIE -pie -Wl,-z,relro -Wl,-z,noexecstack`, unify `KIRA_TEST_CFLAGS`, and replace grep-only Apple checks with 6 live functional gates (`AP-01`–`AP-06`). |

---

## 3. Clean-Room Engineering Plan (Teams 1–4)

### Stage 0 — Toolchain, P0 Security & Baseline Hygiene (Blocking Prerequisite)
1. **Explicit `Makefile` & QA Hardening (`Makefile`, `scripts/kira-qa-suite.sh`, `.github/workflows/kiraos-ci.yml`):**
   - Set `CC ?= gcc`, split `LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--gc-sections`, keep `CFLAGS += -std=c11 -O2 -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wformat=2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero` (plus `-fcf-protection=full` / `-Wl,-z,ibt,-z,shstk` on `x86_64`).
   - Add dual **GCC 12 + GCC 15** CI matrix and unify `KIRA_TEST_CFLAGS` across all 477 C unit tests.
2. **Delete Dead Orphan:** Remove `src/common/kira_verifier.c` (`0` callers anywhere); relocate `src/common/kira_verifier_preload.c` to `tests/helpers/`.
3. **Eliminate Top `.bss` Hotspots:**
   - `kira-compositor`: move `g_ime_ctx`, `g_spark_series`, `g_term_lines`, etc. into `kc_compositor_t`; `mmap` `g_aishell_scratch`; make `k_crc32_table[256]` `static const` in `.rodata`; replace `g_stop` with `signalfd` (`32,768 B -> <= 24 B` CRT).
   - `kira-init`: move `g_depfence` (`824 B`) & `g_seccomp_audit` (`2,832 B`) into `kira_run_supervisor()` locals; remove `g_kira_tpm2_mock_nv` (`8 B`) from `kira_tpm2.c` (`3,816 B -> ~160 B`).
   - `kira-pkg` / `src/common/kira_fs_atomic.c`: remove `static _Atomic uint64_t g_kira_fs_tmp_seq` (`0 B` user `.bss`).

### Team 1 — Core Kernel, Security & APFS/EROFS Storage (`kira-init`, `kira-pkg`, `src/common/`)
- **In-Place Coalition & App Nap Actuation (`include/kira_task_coalition.h`, `src/init/kira_task_coalition.c`, `src/init/kira_cgroupv2.c`, `src/init/kira_init.c` — `0` new `.c` files):**
  - Add 16 B `kira_qos_profile_t` + 80 B `.rodata` `KIRA_TIER_PROFILES[5]` (`INTERACTIVE`, `USER_INITIATED`, `DEFAULT`, `UTILITY`, `APP_NAP`).
  - Implement `kira_coal_bind_cgroup_dirfd()`, `kira_coal_apply_qos_tier()` (writing `cpu.idle = 0` before `cpu.weight`, `cpu.uclamp.min`, `io.weight`, `cpu.idle = 1` guarded by `!is_ipc_broker`, bounded `<= 64` TID `timerslack_ns` sweep), `kira_coal_boost_lease()` (500 ms anti-inversion lease), `kira_coal_set_freeze()`, `kira_coal_kill_atomic()`, and `kira_cg2_psi_arm_trigger()` (`POLLPRI`) wired into `kira_run_supervisor()`'s `poll()` loop.
- **Secure Enclave Parity, TPM 2.0 & Real Crypto (`src/init/kira_seclave_vault.c`, `src/common/kira_tpm2.c`, `src/common/kira_pki_trust.c`, `src/init/kira_boot_handoff.c`, `src/init/kira_tcc_audit.c`):**
  - Allocate `kira_seclave_vault_t` via `mmap` + `mlock` + `MADV_DONTDUMP`, scrubbed with `kira_secure_zero()` on free.
  - Add 44 B `kira_key_acl_t`, `kira_key_handle_t`, `kira_attest_stmt_t`, TPM 2.0 salted HMAC + AES-128-CFB session helpers (`TPM2_StartAuthSession`, `PolicyPCR`, `PolicyAuthValue`, `PolicySigned`, `NV_Increment`), honest `"none"` attestation on `SW_KEYRING` fallback, and `kira_vault_shred_epoch()` checking APFS snapshot `epoch_id` refcounts + `FS_IOC_REMOVE_ENCRYPTION_KEY` `FILES_BUSY`.
  - Wire `kira_pki_default_crypto_ops()` to real `kira_ed25519_verify()` (`src/common/kira_ed25519.c`), bind `kira_boot_bind_tpm_nv_floor()` to `/dev/tpmrm0`, and replace FNV-1a chaining in `kira_tcc_audit.c` with `kira_sha256()`.
- **APFS Clones, Firmlinks & Verify-Before-Decompress (`src/common/kira_apfs_clone.c`, `src/common/kira_blk_cache.c`, `src/pkg/kira_txpkg.c`, `src/pkg/kira_dlc.c` — `0` new `.c` files):**
  - Promote `kira_apfs_clone.c` (deleting its duplicate 145-line SHA-256 in favor of `kira_crypto.c`) and `kira_blk_cache.c` into `src/common/` and link into `kira-pkg`.
  - Add `kira_apfs_clone_fd()` (`FICLONE` -> verity-gated `0444` `linkat` -> `copy_file_range` -> bounded 64 KiB copy, stripping `S_ISUID|S_ISGID`), `kira_firmlink_openat2()` (`RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV|NO_MAGICLINKS`), `kira_pkg_mount_sealed()` (`metacopy=on,verity=require`), and `kira_dlc_verify_and_decompress_block()` (Merkle leaf check before LZ4/Zstd decompression, `<= 64 KiB` cluster cap).

### Team 2 — Compositor CoreAnimation/VRR & Calm Aluminium Shell (`kira-compositor`, `shell/`)
- **Retained Layer Tree, Adaptive VRR Swapchain & Event Loop (`kira_layer_tree.c`, `kira_vrr_swapchain.c`, `kira_comp_loop.c`, `kira_compositor.c`, `kira_pipewire.c`):**
  - Wire flat 64-node `kc_layer_tree_t` reusing `kira_cd_region_t` (60% full-output fallback, 15% host RAM VRAM ceiling, 2,000 ms occluded buffer reclamation).
  - Add `kc_swapchain_t` (2-slot active / 3-slot ceiling: promote after 2 consecutive misses, demote after 30 hits; VRR enabled only on capable panels + dynamic fullscreen/media layers, locked fixed-Hz on Haswell).
  - Replace `usleep(16000)` with `kira_loop_t` (`io_uring` `SINGLE_ISSUER | DEFER_TASKRUN | R_DISABLED`, `PBUF_RING <= 256 KiB` with `MADV_NOHUGEPAGE`, transparent `epoll_wait` fallback) + `signalfd`.
  - Enforce `kira_pw_sched_policy_t` (`clock.min-quantum >= 128`, `link.async = true` on screencopy).
- **Calm Light/Dark Shell Parity & SpringBoard Continuity (`shell/`, `kira_theme.c`, `kira_blur.c`, `kira_springboard.c`):**
  - Unify 8 WCAG AA+ accents across `kira_theme.c` and `theme_engine.js`; fix `coral: 'rose'` alias bug in `app_settings.js:83`; persist `mode`/`accent`/`wallpaper`/`eco2g` to `$XDG_CONFIG_HOME/kiraos/appearance.conf` via `GET/POST /api/appearance`; fix `/api/glass/policy` POST schema (`{ opaqueMode, blurRadius, integerScale }`).
  - Enforce single-transient-overlay live blur + Tier-0 cached 1/4-res backdrop (`<= 518 KiB`) + automatic Tier-0 degrade on `< 2048 MiB` RAM, `llvmpipe`/`swrast`, or Intel Haswell Gen7.5.
  - Add keyboard calm tiling (`Alt+Shift+Arrow` / `Super+Arrow`) and breathable 2-window startup at `<1920x1080`.
  - Add 8h/4h Live Activity eviction + WidgetKit 40–70/24h (300 s spacing) budget in `kira_springboard.c`, expose `/api/springboard/activities`, and rewrite Dynamic Island with strictly `textContent` (zero `innerHTML`).
  - Delete `#kira-live-telemetry-pill`, `#island-sub`, CSS `display: none !important` band-aids, and rename the 6 legacy prefixed shell CSS/JS files.

### Team 3 — macOS First-Class Runtime, iOS `.ipa`, Android ART & Micro-VM (`kira-run`)
- **macOS `dyld4`, Dual-Mapped W^X `MAP_JIT` & Live SUD Trap Bridge (`kira_dyld4_fixups.c`, `kira_macho.c`, `kira_fault_bridge.c`, `kira_mach_bridge.c`, `kira_run.c` — `0` new `.c` files):**
  - Consolidate all 3 chained-fixup decoders into `kira_dyld4_fixups.c`; enforce `__builtin_add_overflow` + reject carry into bits `[63:56]` before `high8` ORing; add `kira_dyld4_apply_page_fixups()` and `kira_dyld4_seal_data_const()` (`mprotect(PROT_READ)` + `mseal(2)`).
  - Add `kira_wx_slab_t` (dual-mapped `memfd_create` `rx_view` / `rw_view` + `__builtin___clear_cache`, never x86_64 `WRPKRU`) and fd-pinned SHA-256 + `LC_UUID` `kira_aot_cache_key_t`.
  - Implement `kira_macho_map_image_fd()` (strict W^X, `cryptid == 0` fail-closed, streaming `kira_macho_slice_t` avoiding the ~116 KiB stack frame in `kira_run.c`).
  - Wire live `prctl(PR_SET_SYSCALL_USER_DISPATCH)` + async-signal-safe `SIGSYS`/`SIGSEGV` handler latching 64 B `kira_trap_snapshot_t` + starvation-free `kira_rwlock_t` in `kira_fault_bridge.c`.
  - Unify duplicate Mach port/SUD tables (`kira_mach_guard.c` -> `kira_mach_bridge.c` / `kira_fault_bridge.c`) and strip legacy prefixed XPC symbol names.
- **iOS `.ipa` Runtime, Android 15/16 ART/Waydroid & `crosvm` 2D Policy (`kira_scene_fsm.c`, `kira_ios_ext_host.c`, `kira_ipa.c`, `kira_android_art.c`, `kira_waydroid_art.c`, `kira_syncobj.c`, `kira_cros_mvm.c`):**
  - Add 250 ms pre-suspend App Group lock barrier (`active_locks == 0`) + 64 KiB binary TLV scene restoration (`kira_scene_tlv_hdr_t`, 20 B) in `kira_scene_fsm.c`.
  - Relocate `src/init/kira_ios_ext_host.c` -> `src/runtime/apple/kira_ios_ext_host.c` with real `pidfd`, cgroup v2 `memory.max` (`32–64 MiB`), and sealed-`memfd` `SCM_RIGHTS` IPC; add `kira_asset_lease_t` local manifest & thin-slice selector in `kira_ipa.c`.
  - Add 3-tier `dex2oat` planner + 30-day LRU `.odex`/`.art` eviction (`kira_android_art.c`), 56 B `KIRA_GRALLOC_MAGIC` DMA-BUF descriptor + Binder 64 KiB `memfd` spillover + disposable HWC proxy (`kira_waydroid_art.c`), and live `DRM_IOCTL_SYNCOBJ_*` timeline wait (`kira_syncobj.c`).
  - Enforce `KIRA_MVM_GPU_2D_CROSS_DOMAIN` as the mandatory micro-VM default + `vhost-user` endpoint contract + pre-`KVM_RUN` `kira_dmverity.c`/AVB rollback gate (`kira_cros_mvm.c`).

### Team 4 — KiraAI Pre-Exec TaintGate, GGUF Closure & TU Consolidation (`kira-ai`)
- **P0 Pre-Exec Security Gate (`src/ai/kira_ai.c`, `src/ai/kira_rag_index.c`, `src/ai/kira_barge_ux.c`):**
  - Split `kira_mcp_route_plain()` into `kira_mcp_classify_intent()` (read-only JSON-RPC parse) -> `kira_mcp_preexec_gate()` (`SO_PEERCRED`, default `KIRA_TAINT_QUARANTINED`, `kira_mcp_pin_verify()` + 64-slot replay bitmap, `kira_cap_gate` attenuation + single-use receipt, sink denial of `SECRET_VAULT -> NET_EGRESS | EXEC_SHELL`, strict read-only tainted allowlist) -> `kira_mcp_exec_tool()` -> `kira_output_guard()` across **both** binary and text UDS paths.
  - Propagate `taint_mask` + `acl_mask` in `kira_rag_hit_t` (`kira_rag_index.c`).
  - Fix `kira_barge_ux.c:282-289` to preserve valid multi-byte UTF-8 (Hindi/Devanagari/global scripts) while stripping only control/BiDi/Unicode-Tag codepoints.
- **GGUF Security Closure (`src/ai/kira_gguf.c`):**
  - Enforce `abs_end <= buf_len` + monotonic non-overlapping span validation in `kira_gguf_parse()`, require `(F_SEAL_SHRINK | F_SEAL_WRITE)` for `mmap()` (else bounded `pread()`), enforce `32 MiB` cumulative metadata `alloc_budget`, and confine `inspect <path>` via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
- **TU Consolidation (`60 -> 38` `.c` files, `-22` TUs) & Stack Hygiene:**
  - Delete 9 dead shelfware TUs (`kira_paged_kv_quant.c`, `kira_flash_attn.c`, `kira_moe_router.c`, `kira_lora.c`, `kira_ksym.c`, `kira_chat_ui.c`, `kira_prompt.c`, `kira_schema.c`, `kira_chunk.c`).
  - Merge 4 quantizers -> `kira_quant.c` (with AVX2/NEON + `pthread` row sharding); merge 4 KV caches -> `kira_kvcache.c`; merge 2 speculative decoders -> `kira_spec_decode.c`; merge tokenizers (`kira_bpe.c`+`kira_tok.c` -> `kira_tokenizer.c`) and transports (`kira_sse.c`+`kira_wsock.c` -> `kira_stream_transport.c`); merge cap gates -> `kira_cap_gate.c`; move all `*_selftest()` bridges out of production `build/kira-ai` into `tests/ai_selftest_runner.c` (`build/kira-ai-test`).
  - Heap-allocate daemon session state (`calloc()` in `kira_ai_run_daemon()`) and pass `-Wstack-usage=4096 -Werror` with `0 B` `.bss` growth (`<= 80 B`).

---

## 4. Phased Anti-Slop, Ghost-Link Purge & Explicit Kill List

### Phased Code Hygiene Plan (Zero Regression on SecGate `>= 232` & `make qa >= 500`)
1. **Phase 1 (Immediate):** Delete orphan `src/common/kira_verifier.c`; remove ghost-linked `.c` entries from daemon link lines in `Makefile` where no `nm` SecGate check depends on them (keeping unit-test-only libraries in test recipes until wired or retired).
2. **Phase 2 (Shell Purge):** Rename the 6 legacy prefixed files in `shell/public/` (`w42_*`/`w45_*` -> domain names), migrate `/api/system/w27-status` & `/api/compositor/w28-status` to `/api/system/status` & `/api/compositor/status`, and update matching SecGate assertions atomically.
3. **Phase 3 (Daemon C Renames — 4 Atomic PRs):** Rename the 23 legacy prefixed `.c` and 21 `.h` files to domain names, collapse the 19 synthetic `*_bridge.c`/`*_wiring.c` shims into 1 clean `<daemon>_dispatch.c` per daemon, and update `tests/`, `scripts/kira-qa-suite.sh`, and `scripts/kira-security-gate.sh` in lockstep.
4. **Phase 4 (Permanent CI Guards):** Turn on a zero-exception CI regex gate banning legacy wave/milestone tokens across `src/`, `include/`, `shell/`, `Makefile`, and `tests/`, plus `make audit-reachability AUDIT_FLAGS=--strict`.

### Explicit Kill List (Do NOT Build / Remove)
- **REJECT** new standalone `.c` files for coalitions (`kira_qos_engine_t`), storage clones, codec/container header parsers (`av1`/`hevc`/`aac`/`flac`/`mp4`/`opus`/`webp`/`jpeg`/`pdf` are already 0%-live ghosts), parallel KV caches/quantizers/RAG variants, or unwired RFC protocols in `src/pkg/`.
- **REJECT** Venus 3D / `virglrenderer` default-on passthrough in micro-VMs (hard DEFER until restartable `vhost-user` worker isolation lands).
- **REJECT** x86_64 `WRPKRU` as a `MAP_JIT` W^X mechanism, path/`mtime`-keyed AOT caching, FairPlay decryption, `IORING_SETUP_SQPOLL`, unconditional triple-buffering on Haswell/2–4 GB RAM, `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` fallback, and synchronous PipeWire screencopy.
- **REJECT** `fopen()` path-concatenated cgroup writes, unguarded `linkat()` for mutable clones, empty-PWAP-only TPM auth, FNV-1a mock security checks, and `innerHTML` on untrusted IPC strings.

---

## 5. Release Gate & Verification Matrix (`<= 2.500 MiB` Target / `<= 4.000 MiB` Hard Cap)

### A. Per-Daemon ELF Size & `.bss` Budgets
| Binary | Current Size (B) | RFC Cap (B / KiB) | Current `.bss` (B) | Post-Stage-0 Target `.bss` | RFC Hard `.bss` Cap | `DT_NEEDED` Allowlist |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `build/kira-init` | 408,488 | 440,320 (430 KiB) | 3,816 | `~160 B` | 6,144 B (6 KiB) | `libc.so.6` |
| `build/kira-run` | 548,080 | 604,160 (590 KiB) | 1,160 | `<= 1,160 B` | 4,096 B (4 KiB) | `libc.so.6` |
| `build/kira-pkg` | 262,800 | 296,960 (290 KiB) | 48 | `<= 48 B` | 1,024 B (1 KiB) | `libc.so.6` |
| `build/kira-ai` | 462,688 | 501,760 (490 KiB) | 80 | `<= 80 B` | 2,048 B (2 KiB) | `libc.so.6`, `libm.so.6` |
| `build/kira-compositor` | 325,008 | 358,400 (350 KiB) | 32,768 | `<= 24 B` (CRT) | 36,864 B (36 KiB)* | `libc.so.6`, `libm.so.6` |
| `build/kira-ctl` | 401,248 | 419,840 (410 KiB) | 4,160 | `<= 4,160 B` | 6,144 B (6 KiB) | `libc.so.6` |
| **TOTAL** | **2,408,312 (2.297 MiB)** | **2,621,440 (2.500 MiB)** | **42,032** | **`<= 5,632 B`** | **56,320 B (55 KiB)** | **6/6 PIE, Full RELRO, NX, Canary, Fortify-3, CET** |

*\*Tighten `kira-compositor` hard cap to `<= 2,048 B` immediately after Stage 0 `.bss` cleanup lands.*

### B. Blocking Compiler, Security & macOS/iOS Functional Gates
- **Toolchain (`G-CC-01..04`):** Dual **GCC 12 + GCC 15** CI matrix (`0` warnings under `-Werror`), verified `__USE_FORTIFY_LEVEL == 3` + `__*_chk@GLIBC_*` symbols in all 6 ELFs, unified `KIRA_TEST_CFLAGS` across all 477 C unit tests, and `-Wstack-usage=4096` on `kira-ai`.
- **Binary Hardening (`SG-ELF-01..02`, `SG-BUDGET-01`, `SG-DEAD-01`, `SG-STRIP-01`, `SG-BENCH-01`):** `readelf` + `nm -D` verify PIE, Full RELRO, NX stack, stack canary, CET (`IBT`/`SHSTK`), strict `DT_NEEDED`, per-daemon caps, `audit-reachability --strict`, staged `build/release/` strip parity (`<= 2.250 MiB`), and 5-run median benchmark + peak RSS gate.
- **macOS & iOS Hard Functional Gates (`AP-01..06`, replacing grep-only checks):**
  - `AP-01`: Live `./build/kira-run --inspect --json` on valid `MH_MAGIC_64`, universal `FAT_MAGIC`, and truncated/overflow `ncmds` fixtures (fail-closed, zero crash).
  - `AP-02`: Live `.ipa` harness on FairPlay `cryptid=1` (explicit deny), `Payload/../../etc/passwd` ZIP-slip (zero writes outside root), and valid unencrypted `.ipa`.
  - `AP-03`: Live `.app` bundle with external-symlink `Info.plist` & executable rejected at runtime (`O_NOFOLLOW`/`openat2`).
  - `AP-04`: Compiled functional test for Mach port mint/revoke (no replay), APFS clone boundary checks, and SIP `/System` & `/usr` write denial.
  - `AP-05`: Compiled functional test for Metal-to-Vulkan descriptor/barrier translation and UIKit/IOSurface handoff under `_FORTIFY_SOURCE=3`.
  - `AP-06`: Live `scripts/kira-apple-launch.sh` dry-run on valid `.app` (exit `0`, valid JSON) and hostile `../escape.app` (non-zero reject).
