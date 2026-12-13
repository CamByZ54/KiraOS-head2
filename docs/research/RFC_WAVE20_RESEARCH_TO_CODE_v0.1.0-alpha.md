# KiraOS Clean-Room Engineering RFC — Wave 20 (`RFC-W20`)
**Version Target:** `v0.1.0-alpha` (strictly honest versioning — zero fake bumps)  
**Synthesis Scope:** Strictly **delta-only** clean-room translation of **Research Wave 9 (Studies `25`–`27`: Cross-OS Live Internet Research)** and **Study `28` (10-Agent AI Intelligence 3-Critic Peer-Reward Scoreboard)** into concrete C11/JS engineering blueprints across Teams 1–4. Zero overlap with `RFC-W17`, `RFC-W18`, or `RFC-W19`.  
**Explicit Exclusions (Rejected by 3-Critic Panel):** `P12` idle sleep-time `core.md` compaction (persistent memory poisoning), `P6` cross-session Radix/Mamba prefix sharing (timing side-channel), `P5` asymmetric `Q4_0` V + SnapKV (safety-prompt eviction + C11 UB), `P14` portal screenshots without alpha VLM, and Late Chunking.

---

## 1. Executive Summary Matrix

| Proposal ID | Owner | Primary Modules (`src/` / `include/` / `shell/`) | High-Reward Pattern Landed | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **RFC-W20-T1-A** | Team 1 (Core/IO) | `kira_iouring.h`, `kira_iouring.c` | `SINGLE_ISSUER \| DEFER_TASKRUN` enforcement, `SQPOLL` rejection (`-EPERM`), one-way `IORING_REGISTER_RESTRICTIONS` opcode/flag allowlist | Cross-thread/opcode unit tests |
| **RFC-W20-T1-B** | Team 1 (Core/PSI) | `kira_cgroupv2.h`, `kira_cgroupv2.c` | Focus-driven cgroup v2 Jetsam bands (`FOCAL` `-200` $\to$ `SUSPENDED` `+800`), PSI-scaled `memory.high`, and focal-safe victim selection | Jetsam tier & victim ranking unit tests |
| **RFC-W20-T2-A** | Team 2 (Compositor) | `kira_blur.{h,c}`, `kira_anim.{h,c}`, `kira_wayland_dmabuf.h` | Occlusion-culled ~1s idle-flattened blur + solid secure fallback; VSync-decoupled `kira_anim_scene_t`; `wp_linux_drm_syncobj` 5-error validator + `kira_drma_sync_ext_t` bridge | Blur-cache, VSync & syncobj unit tests |
| **RFC-W20-T2-B** | Team 2 (Shell UX) | `shell/public/js/main.js`, `shell/public/js/dock_topbar.js` | Unified `kira-shell` Command Bar consuming live `/api/ai/tools` (`KiraMCP v2`) + explicit opt-in active-surface context chip (`context: null` by default) | `1920x1080` Chromium Visual QA |
| **RFC-W20-T3-A** | Team 3 (Sandbox/Android) | `kira_landlock.{h,c}`, `kira_waydroid.{h,c}` | Linux 6.12 Landlock ABI v5 `IOCTL_DEV` + v6 `SCOPE_SIGNAL`/`SCOPE_ABSTRACT_UNIX_SOCKET` fail-closed enforcement; scoped `binderfs` (`max<=8`) + split-privilege `O_NOFOLLOW`/`S_ISSOCK`/UID Wayland socket | ABI v4–v6 & Waydroid isolation tests |
| **RFC-W20-T3-B** | Team 3 (Gaming/Vulkan) | `kira_wine.{h,c}`, `kira_shader.{h,c}` | Linux 6.14+ `/dev/ntsync` `O_NOFOLLOW\|S_ISCHR` auto-negotiation (`WINENTSYNC=1` $\to$ `fsync`/`esync` fallback); `<= 2 GiB` cgroup-capped shader replay & worker timeout policy | Mock char-dev & `>2 GiB` cap tests |
| **RFC-W20-T4-A** | Team 4 (KiraAI Trust) | `kira_ai.c`, `kira_prompt.h`, `kira_gguf.h`, `kira_models.h` | **Study 28 `#1` (`P7` 91.3), `#3` (`P11` 83.7), `#4` (`P2` 77.3)**: Open-FD SHA-256 `KiraMCP v2` pinning + 64-bit monotonic taint; immutable `kira_budget_t`; fail-closed GGUF tensor histogram gate | Pin-drift, taint-deny, budget & GGUF gate tests |
| **RFC-W20-T4-B** | Team 4 (KiraAI Speed/RAG) | `kira_spec_decode.{h,c}`, `kira_vec.h`, `kira_rag_index.h` | **Study 28 `#2` (`P3` 89.7) & `#5` (`P9`/`P10` 76.7)**: Per-session 0-VRAM rolling N-gram drafter (`n=4..12`, auto-off `ema<0.35`); 512-d 1-bit `XOR+POPCNT` + bounded `pread()` `int8` rescore + RRF `k=10` & quarantined chunk headers | Zero-leak session reset, `pread()` no-`SIGBUS`, RRF `k=10` tests |

---

## 2. Detailed Clean-Room Blueprints (Teams 1–4)

### Team 1 — Kernel I/O Restrictions & Focus-Driven Jetsam (`Study 25`)

#### `RFC-W20-T1-A`: Restricted `SINGLE_ISSUER | DEFER_TASKRUN` `kira_iouring`
- **Target Files:** `include/kira_iouring.h` (`:27-32, 86-104`), `src/kira_iouring.c` (`:17-55, 212-329`)
- **Structs & APIs:**
  - Setup flags: `KIRA_IOURING_SETUP_SINGLE_ISSUER (1U<<0)`, `KIRA_IOURING_SETUP_DEFER_TASKRUN (1U<<1)`, `KIRA_IOURING_SETUP_SQPOLL (1U<<2)` (rejected with `-EPERM` by default).
  - `kira_iouring_restrictions_t` (`uint32_t allowed_ops_mask; uint8_t allowed_sqe_flags; bool sealed;`) embedded in `kira_iouring_t` with `uint64_t owner_tid`.
  - `kira_iouring_init_flags()` and one-way `kira_iouring_register_restrictions()` (second call returns `-EEXIST`); enforce `owner_tid` in `submit()` and opcode/flag allowlist in `exec_sqe()` (`-EACCES` CQE).

#### `RFC-W20-T1-B`: Focus-Driven Cgroup v2 Jetsam Bands
- **Target Files:** `include/kira_cgroupv2.h` (`:71-100, 126-128`), `src/kira_cgroupv2.c` (`:65-112, 488-564`)
- **Structs & APIs:**
  - `kira_cg2_focus_band_t` (`FOCAL=0`, `VISIBLE=1`, `BACKGROUND=2`, `SUSPENDED=3`) and `kira_cg2_jetsam_entry_t`.
  - `kira_cg2_jetsam_compute_tier()` mapping `FOCAL` (`-200`) $\to$ `SUSPENDED` (`+800`) and tightening `memory.high` under PSI pressure; `kira_cg2_jetsam_select_victim()` never selecting `FOCAL`, picking highest band then largest `rss_bytes`.

---

### Team 2 — Compositor Blur/VSync/Syncobj & Unified AI Command Bar (`Study 27`)

#### `RFC-W20-T2-A`: Occlusion-Culled Idle-Flattened Blur, VSync Scene Commits & Syncobj Bridge
- **Target Files:** `include/kira_blur.h`, `src/kira_blur.c`, `include/kira_anim.h`, `src/kira_anim.c`, `include/kira_wayland_dmabuf.h`
- **Structs & APIs:**
  - `kira_blur_cache_t` + `kira_blur_glass_cached()`: skips blur when fully occluded, renders solid `substitute_argb` when `is_secure == true`, and reuses flattened backdrop after `~1000 ms` idle without damage.
  - `kira_anim_scene_t` + `kira_anim_scene_commit()` / `kira_anim_scene_sample()` decoupling client commits from VSync presentation interpolation.
  - `kira_wldma_syncobj_state_t` + `kira_wldma_syncobj_validate_commit()` (enforcing all 5 `linux-drm-syncobj-v1` protocol errors) + `kira_wldma_syncobj_to_drma_ext()` bridging cleanly into `kira_drma_sync_ext_t`.

#### `RFC-W20-T2-B`: Unified `kira-shell` Command Bar & `KiraMCP v2` Opt-In Intent Router
- **Target Files:** `shell/public/js/main.js` (`:165-176, 400-449`), `shell/public/js/dock_topbar.js` (`:108-270, 2630-3050`)
- **JS APIs:**
  - `api.aiIntent({ q, tool, context })` in `main.js`; `registerMcpQuickActions(tools)` & `collectOptInSurfaceContext(wm, includeContext)` in `dock_topbar.js` exposing live `/api/ai/tools` inside Spotlight and passing active window metadata **only** when the opt-in chip is explicitly toggled (`context: null` by default, zero background scraping).

---

### Team 3 — Landlock v6, Split-Privilege Waydroid, `/dev/ntsync` & Bounded Shaders (`Studies 25–26`)

#### `RFC-W20-T3-A`: Landlock v5/v6 ABI Enforcement & Split-Privilege Waydroid `binderfs`
- **Target Files:** `include/kira_landlock.h`, `src/kira_landlock.c`, `include/kira_waydroid.h`, `src/kira_waydroid.c`
- **Structs & APIs:**
  - `kira_landlock`: Add `KIRA_LL_ABI_V6 (6U)`, `KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET`, `KIRA_LL_SCOPE_SIGNAL`, `kira_ll_abi_scope_mask()`, `kira_ll_ruleset_set_scope()`, and fail-closed `KIRA_LL_ERR_UNSUPPORTED_ABI` when `require_landlock` is set on ABI `< 5`/`< 6`.
  - `kira_waydroid`: Add `kira_waydroid_isolation_t` (`binderfs_max_nodes` `1..8`, `wl_socket_path`, `session_uid`, `split_privilege`) + `kira_waydroid_validate_isolation()` enforcing `O_NOFOLLOW` + `S_ISSOCK` + `st_uid == session_uid`.

#### `RFC-W20-T3-B`: `/dev/ntsync` Auto-Negotiation & `<= 2 GiB` Cgroup-Capped Shader Replay
- **Target Files:** `include/kira_wine.h`, `src/kira_wine.c`, `include/kira_shader.h`, `src/kira_shader.c`
- **Structs & APIs:**
  - `kira_wine`: Add `kira_wine_sync_mode_t` (`AUTO`, `NTSYNC`, `FSYNC`, `ESYNC`, `NONE`) and `kira_wine_probe_ntsync()` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC` + `S_ISCHR`), emitting `WINENTSYNC=1` with mutually exclusive fallback to `WINEFSYNC=1`/`WINEESYNC=1`.
  - `kira_shader`: Define `KIRA_SHADER_REPLAY_MAX_BYTES (2 GiB)` and `kira_shader_replay_policy_t` (`cgroup_memory_max`, `worker_timeout_ms`, `max_workers`, `prefer_gpl_dxvk`) + `kira_shader_replay_policy_validate()`, clamping on-disk `max_bytes`.

---

### Team 4 — 3-Critic Self-Rewarded `kira-ai` Top-5 Roadmap (`Study 28`)

#### `RFC-W20-T4-A`: Agentic Trust, Immutable Budget & GGUF Pre-Load Gate (`P7` + `P11` + `P2`)
- **Target Files:** `src/kira_ai.c`, `include/kira_prompt.h`, `include/kira_gguf.h`, `include/kira_models.h`
- **Structs & APIs:**
  - `kira_mcp_manifest_pin_t` + `kira_mcp_pin_manifest_fd(int fd, ...)` (open-FD SHA-256 via `kira_ct_memcmp`); `uint64_t taint_mask` (`KIRA_TAINT_PRIVILEGED=0`, `KIRA_TAINT_QUARANTINED=1ULL<<0`) on `kira_prompt_msg_t` with monotonic propagation blocking `kira_execute` when quarantined.
  - `kira_budget_t` (`max_steps`, `max_tools`, `max_critiques` default `0`/cap `2`, `deadline_ns`, `sealed`) immutable to model/tool payloads.
  - `KIRA_GGUF_GGML_TYPE_I2_S` + `kira_gguf_tensor_hist_t` + `kira_gguf_validate_histogram()` fail-closed before tensor allocation.

#### `RFC-W20-T4-B`: Zero-VRAM N-Gram Drafter & Safe Binary+`pread` `int8` Hybrid RAG (`P3` + `P9`/`P10`)
- **Target Files:** `include/kira_spec_decode.h`, `src/kira_spec_decode.c`, `include/kira_vec.h`, `include/kira_rag_index.h`
- **Structs & APIs:**
  - Fixed-size per-session `kira_spec_ngram_drafter_t` (`n=4..12`, static open-addressing table, zero VRAM) with `init/reset/ingest/propose` auto-bypassing (`k=0`) when `ema_accept_rate < 0.35f`.
  - `kira_vec_bin_store_t` (512-d `uint64_t bits[8]` `XOR`+`__builtin_popcountll`) + `kira_vec_rescore_int8_pread(int fd, ...)` using bounded `pread()` + per-record checksums (zero `mmap` `SIGBUS` risk); set `KIRA_RAG_RRF_K = 10.0f` and add sanitized `header[128]` + `KIRA_TAINT_QUARANTINED` on `kira_rag_doc_t`.

---

## 3. Global Acceptance Bar
- `make clean && make all` **0 warnings** (`-std=c11 -O2 -Wall -Wextra -Werror`), `make qa` **100% PASS (0 FAIL, 0 SKIP)**, Security Gate **0 FAIL**, UBSan/ASan clean, and `1920x1080` Chromium Visual QA 0 console errors.
