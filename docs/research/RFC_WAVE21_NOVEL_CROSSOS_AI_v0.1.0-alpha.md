# RFC-W21: Research-to-Code Blueprint — Wave 10 Novel Inventions, Wave 11 Cross-OS Top-5 & AI Cycle 2 (`v0.1.0-alpha`)

**Date:** 2026-12-08 | **Target Version:** Strictly `v0.1.0-alpha` (zero fake version bump, zero proprietary code copying, strict 6-binary architecture preserved)  
**Sources Synthesized:** Studies `29`–`30` (Wave 10 Novel Inventions), Studies `31`–`33` (Wave 11 Cross-OS Frontier), Study `34` (AI Intelligence Cycle 2 3-Critic Scoreboard) cross-checked against live `v0.1.0-alpha` C11 code.  
**Total Delta Budget:** ~1,705 LOC across Teams 1–4 (`0` new daemons, `0` external runtime dependencies).

---

## 1. Adversarial Self-Q&A (Codebase Reality Check)

1. **Where is KiraOS `v0.1.0-alpha` already ahead of research?**
   - **Team 1:** `kira_iouring.h` already enforces `SINGLE_ISSUER | DEFER_TASKRUN`, default `-EPERM` `SQPOLL` rejection, and one-way restrictions; `kira_cgroupv2.h` has PSI + focus-band jetsam; `kira_vault.h` & `kira_passkey_ecdsa.h` have zero-dep ChaCha20/HMAC-SHA256 & WebAuthn `COSE_Key` P-256 verification.
   - **Team 2:** `kira_drm_atomic.h` already models `KIRA_DRMA_PLANE_OVERLAY`, `min_zpos`/`max_zpos`, `KIRA_DRMA_ERR_DUPLICATE_ZPOS`, and `KIRA_DRMA_NONBLOCK`; `kira_blur.h` has zero-`-lm` fixed-point glass blur.
   - **Team 3:** `kira_landlock.h` already implements ABI v1–v6 (`FS_IOCTL_DEV` + v6 IPC scope); `kira_pkg.c` already ships Ed25519 `.kira` v2 bundles, `flock` locking, and `ioctl(FICLONE)` CAS staging.
   - **Team 4:** `src/kira_ai.c` already ships Study 28 Top-5 (`P7` open-FD SHA-256 manifest pinning + 64-bit taint, `P11` sealed `kira_budget_t`, `P2` GGUF gate, `P3` N-gram drafter, `P9`/`P10` 1-bit `XOR+POPCNT` + `pread()` `int8` RAG).
2. **What over-engineering traps are explicitly rejected in `RFC-W21`?**
   - No 7th daemon (`kira-blastdoor` folds into `kira-run --worker`; reject `C8` `kira-sysmodd` & `C9` custom C11 KVM VMM).
   - No build-time `6.18.67+` kernel lock-in (runtime `ENOSYS`/`EOPNOTSUPP` probes for `mseal`, `statmount`, `PR_SET_MDWE`, `fs-verity`).
   - No OAuth/PKCE/`url` elicitation inside `kira-ai`, no shared HMAC key inside `kira-ai` (`A11` uses compositor-held Ed25519), no always-on Silero VAD/`whisper.cpp`, no `overlayfs`, and no heavy GPU refraction/Xray shaders.

---

## 2. Team 1 — Core Kernel, IPC & Security (`~900 LOC`)

### `RFC-W21-T1-A`: Quota-Guarded Sealed-`memfd` IPC & `mseal(2)` Arena (`C7` 90.5 + `C1` 84.5)
- **Files:** `include/kira_ipc.h`, `src/kira_ipc.c` (delta); `include/kira_mseal.h`, `src/kira_mseal.c` (new); `tests/test_kira_ipc_mseal.c`.
- **Structs & APIs:**
  - `kira_ipc_peer_quota_t { uint32_t uid, pid; uint16_t max_fds, cur_fds; size_t max_bytes, cur_bytes; }`
  - `int kira_ipc_send_sealed_memfd(int sock_fd, const void *buf, size_t len, kira_ipc_peer_quota_t *q);` (`memfd_create` + `F_SEAL_WRITE|SHRINK|GROW|SEAL` + `SO_PEERCRED`)
  - `int kira_ipc_recv_sealed_memfd(int sock_fd, void **out_ro_map, size_t *out_len, kira_ipc_peer_quota_t *q);` (asserts all 4 seals before `PROT_READ` `mmap`)
  - `int kira_mseal_arena_lock(void *page_addr, size_t len);` (`mprotect(PROT_READ)` + runtime `SYS_mseal` probe w/ `-ENOSYS` fallback + `PR_SET_DUMPABLE=0`)
- **Verification:** Reject unsealed/writable `memfd` (`-EPERM`), enforce peer FD/byte quota (`-EDQUOT`), verify `mprotect(PROT_WRITE)` fails (`-EPERM`) on `6.10+` or reports clean `ENOSYS` fallback.

### `RFC-W21-T1-B`: Unified ISRCC Capsule & IB-HACT Ticket (`N2` 88.5 + `N6` 88.5)
- **Files:** `include/kira_capsule.h`, `src/kira_capsule.c` (new); `include/kira_iouring.h`, `src/kira_iouring.c` (delta: `kira_iouring_cancel_epoch`); `tests/test_kira_capsule.c`.
- **Structs & APIs:**
  - `kira_capsule_t { uint64_t intent_epoch; int cgroup_fd; int pidfd; kira_iouring_t *ring; bool revoked; }`
  - `kira_hact_ticket_t { uint8_t intent_hash[32]; uint8_t tool_sha256[32]; uint64_t boot_ram_nonce; uint32_t taint_mask; uint8_t sig_raw64[64]; }`
  - `int kira_capsule_revoke(kira_capsule_t *cap);` (atomic `intent_epoch++`, cancels pending SQEs `-ECANCELED`, writes `"1"` to `cgroup.kill`)
  - `int kira_hact_verify(const kira_hact_ticket_t *t, const kira_pkecdsa_cose_key_t *pk, uint64_t expected_nonce, uint32_t req_taint);`
- **Verification:** Single-call `kira_capsule_revoke()` drains SQEs as `-ECANCELED` & blocks post-revoke submits (`-ESHUTDOWN`); `kira_hact_verify()` rejects replayed nonces, mismatched `tool_sha256`, or tainted args.

---

## 3. Team 2 — Compositor, Privacy Plane & Shell UX (`~390 LOC`, orthogonal to `RFC-W19-T2`/`RFC-W20-T2-A`)

### `RFC-W21-T2-A`: Max-`zpos` DRM Privacy Dot + 0-Overlay Fallback (`C13` 85.0)
- **Files:** `include/kira_drm_atomic.h`, `src/kira_drm_atomic.c`, `src/kira_compositor.c`, `tests/test_kira_privacy_dot.c`.
- **Structs & APIs:** `kira_drma_privacy_src_t` (`NONE=0`, `SYS_AUDIO=1` Purple, `MIC=2` Orange, `CAMERA=3` Green); `kira_drma_privacy_dot_t` (`plane_id`, `max_zpos`, `active_mask`, `timeout_ms`, `fallback_top_layer`); `kira_drma_reserve_privacy_plane(ctx, crtc_id, &dot)`; `kira_drma_privacy_commit(ctx, &dot, src_mask, 50)`. Non-privacy planes claiming `dot.max_zpos` fail with `KIRA_DRMA_ERR_DUPLICATE_ZPOS`; on 0-overlay hardware or `>50 ms` stall, `kcomp_render_frame()` renders dot above all chrome before cursor.
- **Verification:** Unit tests prove Green > Orange > Purple precedence, client `zpos` hijack rejection, and 0-overlay / `>50 ms` fallback.

### `RFC-W21-T2-B`: 4x4 Mip WCAG Glass Luma Solver (`C11` 67.0) + Reversible Command Trie (`A14` Split)
- **Files:** `include/kira_blur.h`, `src/kira_blur.c`, `shell/public/js/dock_topbar.js`, `tests/test_kira_blur_luma.c`, `tests/test_shell_trie.mjs`.
- **Structs & APIs:**
  - C11: `kira_blur_luma_result_t { uint8_t bg_luma_u8; uint32_t adjusted_tint_argb; uint16_t contrast_x10; }` + `kira_blur_solve_wcag_tint(fb, region, base_tint_argb, fg_argb, &out)` (pure-integer 4x4 mip + sRGB LUT raising alpha until `contrast_x10 >= 45`).
  - JS: `KiraReversibleTrie` (`insert`, `match`) allowlisting strictly reversible UI/media verbs (`volume`, `mute`, `brightness`, `theme`, `tile`, `pause`); all other inputs pass as tainted queries to `kira-ai`.
- **Verification:** `#FFFFFF`/`#808080`/`#000000` backdrops hit `contrast_x10 >= 45` in `<0.2 ms`; Node test hits `<5 ms` p99 lookup & rejects mutating verbs (`run`, `rm`, `kill`).

---

## 4. Team 3 — Runtimes, BlastDoor Worker & Transactional Packaging (`~405 LOC`)

### `RFC-W21-T3-A`: `kira-run --worker` BlastDoor + Spawn-Time `pidfd`/`statmount` Audit (`C5` 85.0 + `C1` 84.5)
- **Files:** `src/kira_run.c` (reusing `include/kira_landlock.h`, `include/kira_seccomp.h`).
- **Structs & APIs:** `KIRA_PROFILE_WORKER`, `kira_worker_cfg_t { bool untrusted_exec; uint32_t backoff_ms; size_t max_memfd_bytes; }`, `kira_run_worker_exec(int seqpacket_fd, const kira_worker_cfg_t *cfg)`, `kira_audit_spawn_mntns(pid_t pid, int pidfd)`. Applies empty Landlock v6 (`KIRA_LL_ABI_V6_SCOPE_MASK`), `PR_SET_DUMPABLE=0`, `PR_SET_MDWE` (`ENOSYS`-safe), `SECCOMP_RET_KILL_PROCESS` allowlist, sealed `memfd`, and `10s..1200s` backoff for untrusted payloads.
- **Verification:** `--selftest` passes sealed `memfd` over `SOCK_SEQPACKET`, confirms `openat`/`socket`/`mmap(PROT_EXEC)` terminate via `SIGSYS`/`EPERM`, and validates `pidfd`/`statmount` audit (with `ENOSYS` fallback).

### `RFC-W21-T3-B`: `kira-pkg` `fs-verity` CAS Sealing + `renameat2(RENAME_EXCHANGE)` A/B Swap (`N5` 88.0 + `C3` 80.0)
- **Files:** `src/kira_pkg.c`, `include/kira_store.h`.
- **Structs & APIs:** Add `verity_digest` + `verity_enforced` to `kira_store_entry_t`; `cas_enable_fsverity(int fd, uint8_t out_digest[32], bool require_verity)` (`FS_IOC_ENABLE_VERITY`/`MEASURE_VERITY`, `EOPNOTSUPP` fallback unless `--require-verity`) and `atomic_exchange_slots(int dirfd, const char *active, const char *staged)` using `renameat2(..., RENAME_EXCHANGE)`.
- **Verification:** `--selftest` proves single-syscall `RENAME_EXCHANGE` install+rollback, `FICLONE`+`fs-verity` digest check (or clean `EOPNOTSUPP` on tmpfs), and tampered CAS blob rejection.

---

## 5. Team 4 — `kira-ai` Responsiveness & Non-Poisonable Memory (`~410 LOC`)

### `RFC-W21-T4-A`: Epoch-Gated 128-Token Chunked Prefill & Instant `EPOLLRDHUP` SSE Abort (`A13` 87.7)
- **Files:** `include/kira_sse.h`, `src/kira_sse.c`, `include/kira_kvcache.h`, `src/kira_kvcache.c`, `src/kira_ai.c`.
- **Structs & APIs:** `kira_sse_stream_gate_t { _Atomic uint64_t cancel_epoch; uint32_t chunk_tokens; uint32_t seq_id; }`, `kira_sse_format_json_token()` (RFC 8259 escapes `data:`), `kira_kvc_seq_abort_zeroize()` (`explicit_bzero`s unsealed tail blocks), and `POLLRDHUP`/`EPOLLRDHUP` client watch in `kira_ai_run_daemon()` checked every `128` prefill tokens.
- **Verification:** `--selftest` triggers `shutdown(SHUT_RDWR)` mid-prefill: assert abort `<5 ms`, next chunk stops on epoch mismatch, aborted KV tail reads all-zero, and control/quote bytes in SSE `data:` are JSON-escaped.

### `RFC-W21-T4-B`: `kira_md` Origin-Bound Dual-Store & Compositor Ed25519 Nonce (`A11` 86.0)
- **Files:** `include/kira_md.h`, `src/kira_md.c`, `src/kira_ai.c`.
- **Structs & APIs:** `kira_md_store_t` (`USER_FACTS_RO` vs `EPISODIC_TAINTED`), `kira_md_ack_t { uint8_t nonce[16]; uint64_t expires_ns; uint8_t fact_sha256[32]; uint8_t ed25519_sig[64]; }`, `kira_md_open_user_facts_ro()` (`O_RDONLY|O_NOFOLLOW|O_CLOEXEC`), `kira_md_sanitize_fact()` (strips ANSI ESC, C0/DEL, Unicode BiDi `U+202A–U+202E`/`U+2066–U+2069`), `kira_md_verify_ack()`.
- **Verification:** `--selftest` proves `user_facts.kmd` write fails (`EBADF`), `episodic/` sets `KIRA_TAINT_QUARANTINED`, expired (`>30s`) or tampered `kira_md_ack_t` fails verification, and ANSI/BiDi payloads are stripped.

*(Deferred cleanly to `RFC-W22`: `N8` `<180 KiB` UKI `kira-rescue` + `C10` `uint16_t` EFI reason codes, `A5` pre-RoPE `[0,n_sys)` KV ring, `A7` `mseal()` `kira_cfi_plan_t`, and `A4` `GaaD` 1-choice static schema skip.)*
