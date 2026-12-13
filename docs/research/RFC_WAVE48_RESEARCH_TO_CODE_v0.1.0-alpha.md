# RFC-W48: Wave 48–49 Research-to-Code Engineering Synthesis (`v0.1.0-alpha`)

- **Date:** 2026-12-12
- **Synthesis Verdict:** **`CONDITIONAL GO`** *(10-Subagent Adversarial Audit `S1`–`S10`, `320/320` consecutive zero-block streak)*
- **Baseline:** `ReetuBaj/KiraOS` `main` @ `0f516a6a` (`6` ELFs = `1,983,912 B` / `1.8920 MiB <= 4.000 MiB`; `.bss` = `258,144 B`; `439` `.c` files in `src/`; `SecGate 228/228`; `QA 477/477`; `Bench 6/6` in `653 ms`).
- **Research Inputs Synthesized:** Wave 48 Live-Internet Cross-OS (`Studies 116–117`, `N213`–`N222`, mean `84.90/100`) + Wave 49 Local 2.4 GB Archive + Cross-OS (`Studies 118–119`, `N223`–`N232`, mean `87.00/100`).
- **Hard Guardrails:** Pure ISO C11, `0` new standalone `src/**/*.c` files (strict in-place merges `<= 120 LOC` each), `0 B` new `.bss`, GCC 15 `-Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla`, zero gimmicks, and 6-binary ELF cap `<= 4.000 MiB` (Wave 48 target `<= 1.98 MiB`).

---

## 0. Stage 0 P0 Hotfix (Mandatory Before Any Wave 48 Feature PR)
Live CI audit (`S2`) of commit `0f516a6a` (`48983043612` CI & `48983043621` Bootable UEFI ISO) confirmed **5/6 binaries compiled with 0 warnings on GCC 15**, while `build/kira-run` failed on 2 lines under GCC 15 `-Werror=unterminated-string-initialization`:
- `src/runtime/apple/kira_mach_bridge.c:512`: `const char ack_msg[7] = "XPC_ACK";` -> change to `const char ack_msg[] = "XPC_ACK";` (passing explicit length `7`).
- `src/runtime/apple/kira_mach_bridge.c:518`: `const char req_msg[7] = "XPC_REQ";` -> change to `const char req_msg[] = "XPC_REQ";` (passing explicit length `7`).
- **Condition 0:** Land this 2-line hotfix first so both `CI` and `Bootable UEFI ISO` return to green before Wave 48 lanes merge.

---

## 1. Multi-Head Fleet Liveness & Zero-Conflict Lane Map (`S2`, `S10`)
Live check (`2026-12-12T14:09Z` / `19:39 IST`, Stale-Head threshold `> 6h`):
- **Head-1 (`@ReetuBaj`, Upstream Maintainer):** Active — owns `main`, Team 1 (`src/init/`, `src/ctl/`, `src/pkg/`, `src/common/`), Team 4 (`src/ai/`), Research/RFCs, and PR reviews.
- **Head-2 (`@CamByZ54`, Team 3 Universal Multi-OS Runtime):** **ACTIVE** (last update `52s` ago on PR #2 / `[Fleet HQ]` Issue #1; 0 stale alert). Must rebase PR #2 onto `main` + Stage 0 fix before Wave 48/49 runtime merges.
- **Head-3 (`@rajusaidewala`, Team 2 Shell UI & Compositor):** **ACTIVE** (last update `9m` ago on `[Fleet HQ]` Issue #1; 0 stale alert).

---

## 2. Strict Wave 48 `BUILD_NOW` Shortlist (9 In-Place Items, `0` New `.c` Files, `0 B` `.bss`)

| ID (Score) | In-Place Target File(s) (Current LOC) | Verified Repo Gap / Engineering Spec (`<= 120 LOC` each) | Owner Lane |
| :--- | :--- | :--- | :--- |
| **`N221` (94)** | `src/pkg/kira_dlc.c` (651) | Add rootfs-pinned anti-rollback `min_epoch` + `table_sha256`, `/proc/cmdline` `kira.slot=a\|b` inactive staging, pre-flip `postinstall` hash gate, and LRU eviction. | Head-1 (Team 1) |
| **`N224` (92)** | `src/compositor/kira_wayland_seat.c` (1938) + `kira_wayland_proto.c` (725) | Embed 3-tier `kira_winsta_ctx_t` (`DEFAULT`/`SECURE`/`NOIO`), per-desktop `clip_epoch[3]`, O(1) UIPI check, dead-`locker_pid` `pidfd` lease auto-reclaim + fail-closed blanking. | Head-3 (Team 2) |
| **`N228` (92)** | `src/common/kira_visitrim.c` (310) | Parse `/proc/<pid>/stat` field 12 (`majflt`) in existing pass (`0` extra syscalls); add `kira_ws_pass_eval()` mapping PSI `some avg10` to 4-pass `(rss - ws_min) >> shift` budget with `KIRA_VIS_FOCUSED` exemption & refault backoff. | Head-1 (Team 1) |
| **`N230` (91)** | `src/init/kira_tcc_audit.c` (443) | **Live P0 gap:** currently overwrites oldest audit ring slots silently on wrap. Add `kira_se_token_t` (monotonic `priv_removed` + `restricted_mask`) and `FAIL_DENY` / `DISCARD_SENTINEL` folded into `kira_tcc_hash_record()` (never block `revoke`). | Head-1 (Team 1) |
| **`N226` (88)** | `src/init/kira_svc.c` (595) | Add 3-color bitmask pre-flight DAG cycle check (`kira_svc_topo_validate`), sliding-window burst cap (`5/10s`) reusing existing `kira_svc_calc_backoff_ms`, `KIRA_PING` watchdog, and atomic LKG barrier. **Fuse with `N213` in one PR.** | Head-1 (Team 1) |
| **`N213` (87)** | `src/init/kira_svc.c` (595) + `src/common/kira_ipc.c` (1168) | Add `kira_ipc_listen_seqpacket()`, fd-3 `SOCK_SEQPACKET` socket activation (`$LISTEN_FDS`/`$LISTEN_PIDFDID`), `approved` gate, and `pidfd` re-arm on `STOPPING=1`. **Fuse with `N226`.** | Head-1 (Team 1) |
| **`N214` (86)** | `src/init/kira_fs_inotify.c` (414) + `src/ai/kira_rag_index.c` (1194) + `kira_w45_apple_ai_mcp.c` (511) | Add `lstat()`/`O_NOFOLLOW`, depth `<= 12`, watch cap `<= 2048`, `.git`/`node_modules` deny-list, `KIRA_W45_TAINT_UNTRUSTED_FS` tagging, and `kira_rag_evict_inode(ctx, dev, ino)` ABI. | Head-1 (Team 1+4) |
| **`N215` (86)** | `src/compositor/kira_action_registry.c` (198) + `src/ai/kira_w45_apple_ai_mcp.c` (511) | Wire live typed AppIntent dispatch (`TOOL_APPINTENT_DISCOVER`/`EXECUTE`) gated by `kira_w45_apple_mcp_authorize_call()`, `kira_mcp_pin_verify()`, `kira_w47_mcp_verify_call()` HMAC+nonce, and compositor consent nonce. | Head-3 (Team 2) + Head-1 (Team 4) |
| **`N227` (84)** | `src/init/kira_config.c` (764) | **Live P0 gap:** currently uses `rename()` with `0 fsync()`, `0 O_NOFOLLOW`, `0 CRC32`. Add dirfd-pinned `openat(..., O_CREAT\|O_EXCL\|O_NOFOLLOW\|O_CLOEXEC, 0600)`, dual-seq `[seq1\|len\|payload\|crc32c\|seq2]`, `fsync(tmp)`->`renameat`->`fsync(dirfd)`, and `.txn` recovery. | Head-1 (Team 1) |

### Team 4 `src/ai/` TU Consolidation Mandate (`60 -> 47` `.c` Files, `<= 50`) (`S6`)
Keep all `include/kira_*.h` headers unchanged and fold 13 small TUs into existing peers:
- Wiring (`-2`): `kira_w45_t4_bridge.c` + `kira_t4_w42_wiring.c` -> `kira_t4_ai_wiring.c`
- Safety guards (`-3`): `kira_quarantine.c` + `kira_tripwire.c` + `kira_loop_breaker.c` -> `kira_output_guard.c`
- KV/Spec/Quant (`-6`): `kira_radix_sink_kv.c` + `kira_turbo_kv.c` -> `kira_w45_mla_cache.c`; `kira_suffix_spec.c` + `kira_xgram_mask.c` -> `kira_spec_decode.c`; `kira_w42_bitpack158.c` + `kira_quant_iq4.c` -> `kira_quant_q4k.c`
- UX & RAG (`-2`): `kira_w42_stream_ux.c` -> `kira_barge_ux.c`; `kira_w42_graph_bm25.c` -> `kira_filtered_rag.c`

---

## 3. macOS & iOS First-Class Hard Execution Gates (`M7`–`M12`) (`S5`)
Audit finding: 15/16 files in `src/runtime/apple/` and `src/ai/kira_w45_apple_ai_mcp.c` are currently invoked only via `--selftest`, not live daemon/CLI hot paths. Wave 48 closes this gap by merging macOS/iOS semantics directly into live host daemons:
- **`M7` (`N213`):** Live `AF_UNIX SOCK_SEQPACKET` + `POLLIN` + `dup2(fd,3)` + `pidfd` re-arm in `kira_svc.c` (fail if selftest-only).
- **`M8` (`N214`):** Live `inotify` + `lstat`/`O_NOFOLLOW` + `IN_Q_OVERFLOW` recovery wired into `kira_rag_index.c`.
- **`M9` (`N215`):** Live `kira_w45_apple_mcp_authorize_call()` dispatch verified inside `src/ai/kira_ai.c` + `kira_action_registry.c`.
- **`M10` (`N218`, Wave 49):** Single-shot `VAAPI -> VK_VIDEO -> SW_FALLBACK` with 64-bit overflow-checked `dma-buf` plane bounds.
- **`M11` (`N224`):** Live 3-tier `clip_epoch[3]` + dead-`locker_pid` lease reclaim in `kira_wayland_seat.c`.
- **`M12` (`N230`):** Zero silent audit-ring overwrites (`FAIL_DENY` / `DISCARD_SENTINEL` folded into `kira_tcc_hash_record()`) in `kira_tcc_audit.c`.

---

## 4. Wave 48 Projected Binary Footprint & Zero-BSS Budget (`S7`)

| Binary | Current ELF (B) | Proj. Wave 48 Delta | Projected ELF (B) | Worst-Case +4 KiB Align | `.bss` Delta |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `kira-init` | `301,112` | `+16,896` (`+16.5 KiB`) | `318,008` | `322,104` | `0 B` |
| `kira-ctl` | `320,496` | `+5,120` (`+5.0 KiB`) | `325,616` | `329,712` | `0 B` |
| `kira-pkg` | `241,256` | `+3,584` (`+3.5 KiB`) | `244,840` | `248,936` | `0 B` |
| `kira-compositor` | `298,072` | `+8,704` (`+8.5 KiB`) | `306,776` | `310,872` | `0 B` |
| `kira-run` | `434,040` | `+0` | `434,040` | `434,040` | `0 B` |
| `kira-ai` | `388,936` | `+4,608` (`+4.5 KiB`) | `393,544` | `397,640` | `0 B` |
| **Total (6 ELFs)** | **`1,983,912` (`1.8920 MiB`)** | **`+38,912` (`+38.0 KiB`)** | **`2,022,824` (`1.9291 MiB`)** | **`2,043,304` (`1.9486 MiB`)** | **`0 B`** |

- Remains **`32.9 KiB` below `1.98 MiB`** (worst-case) and **`51.8%` below the `4.000 MiB` cap**, with `0` new `.c` files (`439 -> 426` after Team 4 consolidation).

---

## 5. Security Gate (`Checks 105a–107b`), Red-Team Vectors & OSS DevEx (`S8`, `S9`)
- **New Security Gate Checks:**
  - `Check 105a/105b` (Team 1): `nm` symbols for `N226`/`N227`/`N228`/`N230`/`N221`/`N213` + live `RFC-W48-T1` / `RFC-W48-DLC` PASS + `0` `src/**/w48_*.c` + `.bss` delta `== 0`.
  - `Check 106a/106b` (Team 2): `nm` symbols for `N224`/`N215` (and Wave 49 `N229`/`N231`) + live `RFC-W48-T2` PASS.
  - `Check 107a/107b` (Team 3+4): `nm` symbols for `N214`/`N215` (and Wave 49 `N232`/`N218`) + `kira-ai` `DT_NEEDED` (`libc`/`libm` only) + zero-gimmick regex.
- **6 Mandatory Adversarial Red-Team Vectors (`tests/test_wave48_*.c`):**
  1. `N227` symlink swap (`<tmp>.txn -> canary`) + torn primary (`seq1 != seq2`) -> `-ELOOP` + `.txn` self-heal.
  2. `N230` `RING_CAP + 64` audit flood -> explicit `DISCARD_SENTINEL` / `FAIL_DENY` (never silent overwrite; `revoke` never blocked).
  3. `N224` dead-PID Secure Input lease -> automatic lease reclaim + cross-tier clipboard isolation (`-EACCES`).
  4. `N232` `COM\xC2\xB9.txt` (`COM¹`), `LPT² .log`, `CON...`, `PROGRA~1\..\..\etc\passwd` -> fail-closed `-EILSEQ`/`-EACCES` before `openat2`.
  5. `N221` DLC `epoch < min_epoch`, bad `root_hash`, symlinked `.img` -> `-EPERM`/`-EBADMSG`/`-ELOOP`.
  6. `N215` `TAINT_UNTRUSTED_FS`/`LLM` parameter or missing HMAC/nonce on `TOOL_APPINTENT_EXECUTE` -> `-EACCES`.
- **OSS DevEx & Zero-Gimmick Cleanup (`S3`, `S9`):**
  - **P0 Zero-Gimmick Residual (`Head-3`):** Purge `artKind: 'cyberpunk'`, `artKind: 'vice'`, `VICE · LEONIDA`, `EldenRing.exe`, `Hades2.exe` from `shell/public/js/app_gaming.js` (L24, 46, 133, 153–191) and broaden Check 103b regex to `cyberpunk|gta|vice.*leonida|elden.?ring|hades2`.
  - **Makefile & Docs:** Add `qa: all`, `doctor`, and one-shot `verify: doctor all size security-gate qa bench`; sync `README.md` (`1.892 MiB`, `python3-pil`, `timeout 240 make qa`) and fix stale `CONTRIBUTING.md` paths.

---

## 6. Wave 49 `BUILD_NEXT` (11 Items) & Hard `REJECT / KILL LIST` (`S4`, `S10`)
- **Wave 49 `BUILD_NEXT` (11):** Head-2 (`src/runtime/`): `N232` (`kira_compat_capsule.c`, 86), `N218` (`kira_metal_vk.c`, 84), `N220` (`kira_waydroid.c`, 81), `N217` (`kira_ios_sandbox.c`/`kira_prov_gate.c`, 78). Head-3 (`src/compositor/`): `N222`+`N229` fused (`kira_w45_continuity.c`, 88+84), `N231` (`kira_media.c`, 85), `N219` (`kira_color_pipe.c`, 84). Head-1 (`src/init/`, `src/common/`): `N225` (`kira_fs_inotify.c`, 88), `N216` (`kira_tcc_audit.c`, 81), `N223` (`kira_ipc.c`, 81 — thin 8-slot `send-once` wrapper only; `kira_ipc.c` already ships sealed `memfd` + `SO_PEERCRED`).
- **Hard `REJECT / KILL LIST` (Never Ship):**
  1. Literal MS-DOS `INT 21h` / real-mode / 37-byte FCB emulation (`N232` is strictly path canonicalization + `openat2` + 3-byte error classifier).
  2. Mutable NT LPC shared section views (`ClientSectionBase` TOCTOU).
  3. `io_uring zcrx` / datacenter NIC rings (`N209`), third-party `.mdimporter` plugins (`N214`), `FAN_ONDIR` on overlayfs (`N216`), `DSSCL_EXCLUSIVE` audio lockouts (`N231`), writable user `LaunchAgents` drop-ins (`N213`).
  4. Any new standalone `src/**/*.c` file sprawl.
