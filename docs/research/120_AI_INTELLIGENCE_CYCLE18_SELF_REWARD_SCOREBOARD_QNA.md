# Study 120 — AI Intelligence Self-Reward Cycle 18: `kira-ai` Adversarial Scoreboard & Q&A (`N233`–`N239`)

- **Date:** 2026-12-12
- **Wave:** Wave 50 / AI Intelligence Cycle 18 (7 Researchers `R1`–`R7` + 3 Adversarial Critics `C1`–`C3`, `10/10` zero-block -> **`330/330`** consecutive streak)
- **Live Repo Baseline (`build/kira-ai` & `src/ai/`):**
  - ELF Size: `388,936 B` (`0.371 MiB` / `9.3%` of `4.000 MiB` 6-binary cap); `DT_NEEDED`: `libc.so.6`, `libm.so.6` only.
  - Module Count: **`60` `.c` files** (`50,114 LOC`), of which **`56 / 59` (`94.9%`) auxiliary modules are `--selftest`-only** (only `kira_gguf.c`, `kira_jsonrpc.c`, and `kira_skill_cfi.c` run on live `--query`/`--daemon` paths).
  - **Legacy `.bss` Bloat (`199,840 B` = `195.2 KiB` — FAILS `0 B` `.bss` gate):** `99.94%` (`199,712 B`) comes from 5 static buffers: `max_wire.10` (`65,552 B`, `kira_ai.c:4640`), `max_payload.11` (`65,536 B`, `kira_ai.c:4639`), `big_src.14` (`51,200 B`, `kira_ai.c:4475`), `g_mcp_origin` (`13,312 B`, `kira_skill_cfi.c:363`), and `cap_dst.13` (`4,112 B`, `kira_ai.c:4476`).

---

## 1. Master Adversarial Self-Reward Scoreboard (`N233`–`N239`)

| Rank | ID & Proposal | Researcher Self | C1 (HW/Footprint) | C3 (Anti-Dup) | Calibrated Final | Verdict | In-Place Target (`0` New `.c`, `0 B` `.bss`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **#1** | **`N239` Kira-AI-ZeroBSS-LiveWire-Refactor** | 95 | **96** | **91** *(live wire)* | **94 / 100** | **`P0 BUILD_NOW`** | `src/ai/kira_ai.c` + `src/ai/kira_skill_cfi.c` |
| **#2** | **`N236` Kira-MCP-CaMeL-CapFlow-Guard** | 91 | **88** | **91** | **90 / 100** | **`BUILD_NOW`** | `src/ai/kira_mcp_pin.c` + `src/ai/kira_output_guard.c` |
| **#3** | **`N238` Kira-OS-AI-TTFT-PSI-BargeIn** | 91 | **91** | **87** | **88 / 100** | **`BUILD_NOW`** | `src/ai/kira_barge_ux.c` (preserves `384 B` ABI) |
| **#4** | **`N237` Kira-HybridRAG-BQ1-SQ8-RRF** | 89 | 76 | 79 | **80 / 100** | `BUILD_NEXT` | `src/ai/kira_filtered_rag.c` + `src/ai/kira_rag_index.c` |
| **#5** | **`N233` Kira-GGUF-TMAC-LUT-Quant** | 89 | 84 | 64 *(-25 dup)* | **72 / 100** | `DEFER` *(salvage bounds)* | Salvage `validate_tensor_span()` into `src/ai/kira_gguf.c` |
| **#6** | **`N235` Kira-KV-KIVI4-SnapEvict-HybridSSM** | 89 | 74 | 58 *(-30 dup)* | **66 / 100** | **`REJECT / DEFER`** | Hard-ban 7th KV scheme until live decode wires existing KV |
| **#7** | **`N234` Kira-SpecDecode-LLGuidance-Bitmask** | 91 | 68 | 52 *(-35 dup)* | **62 / 100** | **`REJECT`** *(salvage FSM)* | Salvage loop fix in `kira_xgram_mask.c`; ban new drafters |

- **Cycle 18 Mean Calibrated Score:** **`78.86 / 100`** (`3 BUILD_NOW`, `1 BUILD_NEXT`, `3 DEFER/REJECT` — ruthless anti-duplication enforcement).

---

## 2. Four Active High-Severity `src/ai/` Security Bugs Uncovered by Critic C2 (Mandatory Pre-Merge Fixes)
1. **P0 Post-Execution Taint & Receipt Check (`src/ai/kira_ai.c:2711-2712, 2742-2743`):** `kira_mcp_route_plain_tainted()` and `kira_mcp_route_with_receipt()` invoke `kira_mcp_route_plain()` **before** verifying taint or receipts. Also `kira_mcp_taint_allows_tool()` (`L268-275`) is allow-by-default (blocks only `"kira_execute"`), allowing tainted metadata to call `kira_gguf_inspect` on arbitrary paths.
2. **P0 GGUF Tensor Byte-Size Overflow & Unsealed `mmap()` SIGBUS (`src/ai/kira_gguf.c:751-766, 879-891, 1551-1607`, `kira_ai.c:108, 222-256`):** `kira_gguf_parse_tensor()` validates element count (`elem_bytes=1U`) instead of typed block byte size, never calls `kira_gguf_zc_validate_spans_monotonic()` (`L2202`), and `kira_gguf_open_mmap()` maps unsealed files without `F_SEAL_SHRINK` or `pread()` fallback (concurrent `ftruncate()` triggers `SIGBUS`).
3. **P1 MCP Manifest Splicing & Argument-Swap Replay (`src/ai/kira_mcp_pin.c:108-124, 316-360`):** `hash_manifest()` concatenates fields with raw `0x1F` without length-prefixing; `kira_w47_mcp_compute_mac()` omits `server_id` and `args_json`; `kira_mcp_pin.c` is unwired from `kira_ai.c`.
4. **P1 Output Guard C1/BiDi Bypasses & Grammar FSM Infinite Loops (`src/ai/kira_output_guard.c:43-52, 155-211`, `src/ai/kira_xgram_mask.c:41-53, 75-84, 107-111`):** `sanitize_bidi_and_ansi()` misses 8-bit C1 `0x9B`/`0x9D`, `ESC P`/`_`/`^`, and UTF-8 Unicode Tags (`U+E0000–E007F`); `kira_xgram_mask.c` allows unbounded self-loops in `is_ws()`, `ST_OBJ_COLON`, and `ST_AFTER_VAL`.

---

## 3. Approved `BUILD_NOW` Engineering Specs (`0` New `.c` Files, `0 B` New `.bss`)

### #1 `N239`: `Kira-AI-ZeroBSS-LiveWire-Refactor` (`94 / 100`, `P0 BUILD_NOW`)
- **Targets:** `src/ai/kira_ai.c`, `src/ai/kira_skill_cfi.c` (`include/kira_skill_cfi.h`).
- **Mechanism:**
  1. Replace the 4 static selftest buffers (`kira_ai.c:4475-4476, 4639-4640`, `186,400 B`) with transient `mmap(MAP_PRIVATE|MAP_ANONYMOUS)` scratch (`munmap` on all exits).
  2. Move `static kira_mcp_origin_state_t g_mcp_origin` (`kira_skill_cfi.c:363`, `13,312 B`) into a caller-owned context struct (`kira_ai_daemon_ctx_t`). **Result:** `build/kira-ai` `.bss` drops **`199,840 B -> ~128 B` (`-99.94%`)**.
  3. **Fix C2 P0:** Move taint, receipt, `kira_mcp_pin_verify()`, and `kira_w45_apple_mcp_authorize_call()` strictly **before** `kira_mcp_route_plain()` in both `--daemon` and `--query`, and call `kira_gguf_zc_validate_spans_monotonic()` in `kira_gguf_parse()`.

### #2 `N236`: `Kira-MCP-CaMeL-CapFlow-Guard` (`90 / 100`, `BUILD_NOW`)
- **Targets:** `src/ai/kira_mcp_pin.c` (~75 LOC) + `src/ai/kira_output_guard.c` (~35 LOC), `0 B` `.bss`.
- **Mechanism:**
  - Strip 4-byte UTF-8 Unicode Tags (`F3 A0 80..81 80..BF`), C1 `0x9B`/`0x9D`, and `ESC P`/`_`/`^` in `kira_output_guard.c`; seal every tool return with `kira_og_capflow_t` (`taint_bits |= KIRA_TAINT_EXT`, `hop_depth++`, fail-closed `hop_depth > 4`).
  - Length-prefix manifest hashing (blocking `0x1F` splicing), monotonically strip `WRITE|EXEC|NET|ADMIN` on tainted flows, and compute RFC 2104 HMAC-SHA256 (`"KIRA-N236-CAPFLOW-V2"`) over `(nonce || eff_caps || taint_bits || hop_depth || server_id || tool_name || SHA256(args))`.

### #3 `N238`: `Kira-OS-AI-TTFT-PSI-BargeIn` (`88 / 100`, `BUILD_NOW`)
- **Target:** `src/ai/kira_barge_ux.c` (~110 LOC, carving unused `_pad0`/`_pad1` to preserve exact `384 B` `_Static_assert` ABI, `0 B` `.bss`).
- **Mechanism:**
  - `kira_barge_cancel_bump_epoch()`: atomically increments 48-bit `epoch` (+1) on cancel (`acq_rel` CAS), closing cross-turn ABA.
  - `kira_warm_psi_admit()`: uses microsecond Linux PSI `total` deltas (`delta_us * 1000 / win_us`) to toggle `SCHED_IDLE` / `PAUSE_RAG` and enforce `150 ms` TTFT SLO.
  - `kira_seqpkt_pack_token()`: packs a 16 B `SOCK_SEQPACKET` header (`epoch | seq | len | flags`) for zero-userspace-copy 2-`iovec` `sendmsg()` wired live into `kira_ai.c`/`kira_sse.c`.

---

## 4. Explicit `REJECT / KILL LIST` & Salvage Rules (Enforced by `C1`, `C2`, `C3`)
- **Hard REJECT:**
  1. New speculative drafters / EAGLE-3 / Medusa neural draft-head weights (`N234` drafter portion; `kira_spec_decode.c` is already 1,747 LOC with 0 live callers).
  2. Any 7th KV-cache compression/eviction file (`N235`; 6 KV TUs already sit unwired in `src/ai/`).
  3. DiskANN multi-GB disk graphs or pointer-heavy HNSW graphs for `<100K` local OS files (`N237` uses flat `mmap` BQ1 + cold SQ8 rescore only).
  4. Embedded Python/JS/Lua policy VMs or heavy regex/NFA backtracking engines.
  5. Any new `src/ai/kira_w50_*.c` file (strict `60 -> 47` TU consolidation mandate remains in force).
- **Mandatory Micro-Salvages (from Deferred/Rejected Proposals):**
  - From `N233`: `kira_q4k_validate_tensor_span()` overflow guard -> `src/ai/kira_gguf.c` (blocks CVE-2025-53630).
  - From `N234`: Bounded loop counters in `src/ai/kira_xgram_mask.c` (`is_ws`, `ST_OBJ_COLON`, `ST_AFTER_VAL`).
