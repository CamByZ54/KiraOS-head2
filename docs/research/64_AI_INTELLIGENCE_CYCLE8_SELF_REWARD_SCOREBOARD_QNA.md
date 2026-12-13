# Study 64 — AI Intelligence Self-Reward Cycle 8 & 3-Critic Scoreboard (`H1`–`H14`)

**Date:** 2026-12-09 | **Cycle:** AI Intelligence Self-Reward Cycle 8 (7 Live-Internet Researchers + 3 Independent Adversarial Critics)
**Target Binary:** `build/kira-ai` (`471 KiB`, pure C11, `ldd` = `libc` + `libm` only, zero Python/SQLite/ONNX/7th daemon, 4–8 GiB RAM laptops, Wave 27 Check 73 baseline)

---

## 1. 3-Critic Peer-Reward Scoreboard (`H1`–`H14`, Ranked `0–100`)

| Rank | ID | Proposal | Domain | C1 (Perf/RAM) | C2 (Sec) | C3 (C11/UX) | **Avg** | Consensus Verdict | Mandatory Critic Gate / Cut |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **1** | **`H7`** | **`KiraManifestPin`** | MCP Security | 93.5 | 86.0 | 90.0 | **89.8** | **3/3 `ACCEPT`** | Merge into `kira_skill_cfi.c` (`~170 LOC`); drop substring filter theater; pin full SHA-256 + `SO_PEERCRED` + `D8`/`F7` |
| **2** | **`H2`** | **`kira_gguf_shard_win`** | GGUF / Quant | 91.5 | 84.0 | 91.0 | **88.8** | **3/3 `ACCEPT`** | Unblocks 64 MiB GGUF cap (`~170 LOC`, max 8 shards); `madvise(MADV_DONTNEED)` for `<=4 GiB`, `pread` fallback + overflow/digest checks |
| **3** | **`H3`** | **`kira_sd_mtree`** | Spec Decode | 90.5 | 83.0 | 86.0 | **86.5** | **3/3 `ACCEPT`** | `~160 LOC`, `112 B` L1 tree inside `kira_spec_decode.c`; cap `N<=4` on scalar CPUs; enforce `D7` `KIRA_SEQ_QUAR` isolation + `F3` floor |
| **4** | **`H11`** | **`KiraPlanDAG`** | Planning / WAL | 88.3 | 75.0 | 83.0 | **82.1** | **`BUILD_NEXT`** | Cap at 16 nodes (`~240 LOC`); **replace unkeyed CRC32 WAL with HMAC-SHA256** (`0600|O_NOFOLLOW`); unify with `G11`/`E8` |
| **5** | **`H5`** | **`kira_iswa_kv`** | KV-Cache | 85.5 | 76.0 | 84.0 | **81.8** | **`BUILD_NEXT`** | `-77.5%` SWA KV RAM, but **hard-cap checkpoints `<=16 MiB` (2–4 slots)** (fixes 115 MiB spike!), SipHash-2-4 key, preserve `D7`/`F7` taint + wipe |
| **6** | **`H13`** | **`KIRA_HYDRATE_V1`** | On-Device UX | 79.5 | 68.0 | 89.0 | **78.8** | **`BUILD_NEXT`** | **Gate behind `G8`/`D8`** before UI emit; drop `nanosleep` & duplicate sysfs bat poll (reuse `D14` SHM); 32/64-bit `field_hash` + Devanagari `\u09xx` |
| **7** | **`H6`** | **`kira_kv_evict`** | KV-Cache | 86.5 | 74.0 | 72.0 | **77.5** | **`BUILD_NEXT`** | Exclude `KIRA_IFC_INTEG_UNTRUSTED_*` from `mean_k` (blocks KeyDiff policy eviction); size anchor to `head_dim=256` (Gemma 3) |
| **8** | **`H8`** | **`KiraDryCapGate`** | MCP Sandbox | 76.5 | 66.0 | 80.0 | **74.2** | **`BUILD_NEXT`** | **Delete duplicate `KiraCapToken`**; bind `KiraDryPlan` + `openat2(RESOLVE_BENEATH)` FD-pin + full-payload hash onto `kira_cap_delegate.c` (`~160 LOC`) |
| **9** | **`H1`** | **`kira_quant_tq2`** | GGUF / Quant | 87.0 | 72.0 | 54.0 | **71.0** | **`DEFER`** | Ship `TQ2_0` only if BitNet `relu2` + `sub_norm` wired + `n_blocks` bounds check; defer slow `TQ1_0` |
| **10** | **`H10`** | **`kira_ctx_bmw`** | Hybrid RAG | 70.0 | 77.0 | 61.0 | **69.3** | **`DEFER` / `SALVAGE`** | Duplicates `kira_rag_index.h` breadcrumbs + FNV-1a HashDoS; salvage BlockMax-WAND w/ SipHash-2-4 + sanitized headers only |
| **11** | **`H9`** | **`kira_mrl_bq`** | Hybrid RAG | 36.3 | 81.0 | 76.0 | **64.4** | **`REJECT` / `DEDUP`** | **100% duplicate of shipped `include/kira_vec.h`** (which already has 1-bit Hamming + `pread` int8 rescore) + reintroduces `mmap` SIGBUS & drops `taint_mask` |
| **12** | **`H12`** | **`KiraBiMem`** | Episodic Mem | 76.5 | 58.0 | 52.0 | **62.2** | **2/3 `REJECT`** | Persistent memory poisoning via `KBM_FLAG_FUNC`; `704 KiB` static slab bloat; `24/20/52 B` fields truncate UTF-8 Devanagari |
| **13** | **`H4`** | **`kira_sd_eex`** | Spec Decode | 59.3 | 54.0 | 49.0 | **54.1** | **3/3 `REJECT`** | Dead code on vanilla 3B–8B GGUFs (auto-parks `OFF` after burning 8 probes); 240 LOC / 64 KiB bloat |
| **14** | **`H14`** | **`KIRA_PTT_VAD_V1`** | Voice / UX | 56.3 | 52.0 | 44.0 | **50.8** | **3/3 `REJECT`** | Smuggles external `150–500 MiB` `whisper.cpp`/Moonshine ASR binary + ALSA/PipeWire dep creep + weakens `G14` fail-closed taint |

---

## 2. Unanimous Top-3 `ACCEPT` Winners (Total Ship Budget: `~500 net LOC`, `~9.8 KiB` Static RAM, `0` New Deps)

### #1 `H7` — `KiraManifestPin` (`89.8/100` — 3/3 `ACCEPT`)
- **2026 Frontier Sources:** [MCPTox (arXiv:2508.14925)](https://arxiv.org/abs/2508.14925), [CSA ShareLock MCP Threshold Poisoning (Jun 2026)](https://labs.cloudsecurityalliance.org/research/csa-research-note-sharelock-mcp-threshold-poisoning-20260626/), [Microsoft Security: State of MCP Security 2026](https://techcommunity.microsoft.com/blog/microsoft-security-blog/the-state-of-mcp-security-in-2026/4531327), [NeuralTrust MCP Tool Poisoning (Nov 2026)](https://neuraltrust.ai/blog/mcp-tool-poisoning).
- **Clean-Room Design & Critic Cuts:** Closes OWASP MCP03 tool-manifest rug-pulls and schema mutation attacks by pinning `SHA-256(socket_path || SO_PEERCRED_uid || canonical_tools_list)` + `schema_epoch` directly inside existing `src/kira_skill_cfi.c` (`~170 LOC`, `6.4 KiB` static BSS, `~35 ns` lookup, zero new `.c` file). Pre-parses `tools/list` through `D8` (`kira_outguard_check_json_depth <= 8`), tags all tool descriptions `KIRA_IFC_INTEG_UNTRUSTED_TOOL` (`F7`), enforces UTF-8 codepoint-boundary truncation at `512 B` for Hindi/Devanagari descriptions, and **cuts** the bypassed substring-shadowing filter.

### #2 `H2` — `kira_gguf_shard_win` (`88.8/100` — 3/3 `ACCEPT`)
- **2026 Frontier Sources:** [llama.cpp `ggml-cpu/repack.cpp`](https://github.com/ggml-org/llama.cpp/blob/master/ggml/src/ggml-cpu/repack.cpp), [llama.cpp Issue #10757](https://github.com/ggml-org/llama.cpp/issues/10757), [Issue #16479](https://github.com/ggml-org/llama.cpp/issues/16479), [PR #28297](https://github.com/ggml-org/llama.cpp/pull/28297).
- **Clean-Room Design & Critic Cuts:** Unblocks a verified P0 ceiling in `include/kira_gguf.h:56` (`KIRA_GGUF_MAX_MMAP_BYTES = 64 MiB`, which currently blocks real 2B–7B bilingual GGUF models) using a bounded `64–128 MiB` sliding layer window (`~170 LOC`, `3.3 KiB` metadata, max `8` shards, `O_NOFOLLOW`). Uses `madvise(MADV_DONTNEED)` on fixed VA spans for `<=4 GiB` models (avoiding per-token `munmap()` TLB shootdowns), restricts lazy `pread()` to `token_embd`/`output` tensors + removable media fallback, and adds `page_off + map_len` overflow + optional per-shard SHA-256 digest checks.

### #3 `H3` — `kira_sd_mtree` (`86.5/100` — 3/3 `ACCEPT`)
- **2026 Frontier Sources:** [SuffixDecoding (NeurIPS 2025 Spotlight, arXiv:2411.04975)](https://arxiv.org/abs/2411.04975), [llama.cpp `speculative.md`](https://github.com/ggml-org/llama.cpp/blob/master/docs/speculative.md), [NgramRL (arXiv:2610.32881)](https://arxiv.org/html/2610.32881).
- **Clean-Room Design & Critic Cuts:** Composes existing `D3` (`kira_sam_ctx_copy`), `E3` (`kira_tr_ctx`), `E4` (`kira_sd_ctrl`), and `F3` (`kira_sd_txgate`) into a `112 B` L1-resident micro-tree (`uint8_t anc_mask[8]`, `~160 LOC` inside `src/kira_spec_decode.c`) delivering `1.25–2.05×` draft-free CPU speedup without `G3`'s rejected `14.6 MiB` L3 cliff. Mandatory gates: cap active tree nodes to `N<=4` unless AVX2 tile GEMM beats `N=1` GEMV, block `KIRA_SEQ_QUAR` tokens from entering the shared tree (`D7`/`F7`), and bounds-check `token_id[i] < vocab`.

---

## 3. High-Value `BUILD_NEXT` (After Mandatory Security/RAM Fixes)
- **`H11` `KiraPlanDAG` (`82.1`):** Bounded 16-node DAG + WAL + loop breaker (`~240 LOC`, `3.2 KiB`) from [StructuredAgent (arXiv:2603.05294)](https://arxiv.org/html/2603.05294v3) & [LoopTrap (arXiv:2605.05846)](https://arxiv.org/html/2605.05846v1). **Blocking fix:** replace unkeyed CRC32 WAL with keyed HMAC-SHA256 (`0600|O_NOFOLLOW`), unify with `G11`/`E8`, and persist `G7`/`F7` state across resume.
- **`H5` `kira_iswa_kv` (`81.8`):** Hybrid SWA+Global KV layout ([Gemma 3 Technical Report](https://arxiv.org/html/2503.19786v1), [llama-kv-cache-iswa.cpp](https://github.com/ggml-org/llama.cpp/blob/master/src/llama-kv-cache-iswa.cpp)) cutting KV RAM `-77.5%`. **Blocking fix:** cap checkpoints to `<=16 MiB` (`2–4` slots, fixing hidden `115.2 MiB` spike), key prefix hash with SipHash-2-4, preserve `D7`/`F7` taint, and volatile-wipe evicted snapshots.
- **`H13` `KIRA_HYDRATE_V1` (`78.8`):** Streaming partial-JSON UI hydration ([Streaming Partial JSON Tool Calls](https://tanayshah.dev/blog/streaming-partial-json-tool-calls/)) cutting `kira-shell` card stall `1.2s -> <50 ms`. **Blocking fix:** gate behind `G8`/`D8` before UI emit, drop `nanosleep` & duplicate sysfs battery poll (reuse `D14` SHM), upgrade `field_hash` to 32/64-bit, decode Devanagari `\u09xx`.
- **`H6` `kira_kv_evict` (`77.5`)** & **`H8` `KiraDryCapGate` (`74.2`)**: `H6` must exclude `KIRA_IFC_INTEG_UNTRUSTED_*` from `mean_k` and support `head_dim=256`; `H8` must delete duplicate `KiraCapToken` and bind `KiraDryPlan` + `openat2` FD-pin + full-payload hash onto existing `src/kira_cap_delegate.c` (`~160 LOC`).

---

## 4. Ruthless Rejections & Duplicate Traps Caught (`H9`, `H12`, `H4`, `H14`)
- **`H9` (`64.4`, `REJECT/DEDUP`):** `include/kira_vec.h` **already ships** 512-dim 1-bit binary quantization + XOR/popcount + `pread()` int8 rescore; `H9` rewrote it while reintroducing `mmap` `SIGBUS` and dropping `taint_mask`.
- **`H12` (`62.2`, `2/3 REJECT`):** Persistent cross-session memory poisoning via untrusted `KBM_FLAG_FUNC` supersession, `704 KiB` static slab bloat (1.5× the entire `kira-ai` binary), and `24/20/52 B` fields that truncate UTF-8 Devanagari.
- **`H4` (`54.1`, `3/3 REJECT`):** Early-exit self-speculation auto-parks `OFF` on all vanilla 3B–8B GGUFs after wasting 8 cold-start probes.
- **`H14` (`50.8`, `3/3 REJECT`):** Smuggles an external `150–500 MiB` `whisper.cpp`/Moonshine v2 ASR binary + ALSA/PipeWire deps (violating `ldd = libc+libm` and zero-7th-daemon) and weakens `G14`'s fail-closed taint bailout.
