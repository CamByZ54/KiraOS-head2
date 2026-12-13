# Study 49: AI Intelligence Cycle 5 Deep Research & 3-Critic Peer-Reward Scoreboard (`E1`–`E14`)

- **Cycle:** AI Intelligence Self-Reward — Cycle 5 (`E1`–`E14`)
- **Date:** 2026-12-09
- **Baseline:** KiraOS `v0.1.0-alpha` (`kira-ai`, pure C11, zero 7th daemon, zero Python/SQLite/C++ runtime deps; already shipped: `P2/P3/P7/P9/P11`, `A4/A5/A7/A11/A13`, `B7/B8/B10/B11/B12`, `D3/D6/D7/D8/D10/D12/D14`)
- **Methodology:** 7 Live-Internet AI Researchers (`R1`–`R7`, proposing 14 fresh late-2025/2026 C11 designs `E1`–`E14`) + 3 Independent Adversarial Peer-Reward Critics (`Critic 1`: Security & Memory-Safety; `Critic 2`: CPU/iGPU Latency & Memory Bandwidth; `Critic 3`: Pure C11 Simplicity & `v0.1.0-alpha` ROI).

---

## 1. Master 3-Critic Peer-Reward Scoreboard (`E1`–`E14`)

| Rank | ID & Name | Domain | C1 (Sec) | C2 (Perf) | C3 (ROI) | Avg /100 | Verdict | Key Critic Consensus & Mandatory Guardrail |
|---:|---|---|---:|---:|---:|---:|---|---|
| **1** | **`E14` AG-UI Binary Tool-Card Stream** | AI UX (`kira-ai`→`shell`) | 82 | 92 | 88 | **87.3** | **`ACCEPT`** | `<5 ms` TTFE over existing UDS, close→`A13` cancel; use explicit LE wire encoding, `<=64 KiB` cap, `SO_PEERCRED` UID check, non-blocking writes, `UNTRUSTED_PREVIEW` tag until `E8` clears |
| **2** | **`E8` `KiraTxReceiptGate`** | Tool Safety (`KiraMCP v2`) | 91 | 76 | 89 | **85.3** | **`ACCEPT`** | MCP 2026-07-28 Elicitation + `getrandom(2)` UUIDv4 idempotency + 64-slot RAM undo ring; decouple idempotency dedup from ring eviction (fail-closed), block auth-like Form flows |
| **3** | **`E4` `kira_sd_ctrl` Adaptive Draft Len** | Speculative Decode | 89 | 91 | 74 | **84.7** | **`ACCEPT`** | Zero-VRAM `<1 µs` EWMA/entropy survival controller preventing `<1.0×` CPU verify regressions; enforce `isfinite()` NaN guard, `[0, MAX_DRAFT_LEN]` clamp, hysteresis |
| **4** | **`E3` `kira_tr_ctx` Token Recycling** | Speculative Decode | 76 | 82 | 91 | **83.0** | **`ACCEPT`** | 1.25 MB L3-resident adjacency table reusing rejected top-$k$ logits (0 draft weights); cap `max_nodes <= 4` on CPU, bind lifetime to `D6 seq_tag` + `explicit_bzero` on session switch |
| **5** | **`E5` `Q8_0`/`Q4_0` KV-Cache Quant** | KV Compression | 73 | 84 | 82 | **79.7** | **`ACCEPT`** | Halves long-context KV RAM/bandwidth (`Q8_0/Q8_0` default, `+0.002–0.05` PPL); **skip FWHT in `Q8_0` mode**, restrict FWHT to `Q4_0` with strict power-of-2 `head_dim` assert & unquantized system-prompt sink floor |
| **6** | **`E7` `KiraGrammarMaskCache`** | Constrained Tool JSON | 78 | 87 | 68 | **77.7** | **`ACCEPT`** | Pure-C11 flat-schema DFA + `TagDispatch` (~40–50 µs/tok vs 2–10 ms uncached); zero `libxgrammar` C++, trigger only on reserved special token IDs, SHA-256 cache key, cap RSS `<= 2–4 MiB` |
| **7** | **`E12` Plan-DAG WAL + Side-Constraints** | Planning & Compaction | 85 | 70 | 64 | **73.0** | **`BUILD_NEXT`** | **Cherry-pick ~50 LOC 16-slot verbatim Side-Constraint register NOW** (locked to user/system provenance, `<=512` tok); defer `fdatasync` WAL DAG (stalls laptop SSDs) |
| **8** | **`E1` SIMD `Q4_0`/`Q5_0` Weight Repack** | Quantization | 59 | 68 | 84 | **70.3** | **`BUILD_NEXT`** | Real 1.38×–2.65× CPU speedup, but breaks `mmap` sharing & doubles load RSS; gate strictly on `MemAvailable > 2.2×` model size + `checked_mul` + `mprotect(PROT_READ)` |
| **9** | **`E11` `kira_bitemp_fact` Fact Table** | Agent Memory | 92 | 64 | 45 | **67.0** | **`BUILD_NEXT`** | Strong anti-poisoning (`UNTRUSTED_STAGED` invisible to retrieval, Ed25519-signed); simplify to ~60 LOC append-only `valid_at` log verified at load time (not per-RAG-turn) |
| **10** | **`E13` 200 ms Keystroke KV Pre-Warm** | AI UX | 44 | 48 | 86 | **59.3** | **`REJECT`** | **Security + Battery Trap:** streams unsubmitted drafts/passwords into KV before consent & triggers 5–15 wasted 25–45W prefills per prompt; warm static system prefix once on focus only |
| **11** | **`E10` SQLite FTS5 BM25 + RRF** | Hybrid RAG | 56 | 85 | 29 | **56.7** | **`REJECT`** | **Bloat + Injection Trap:** pulls in `libsqlite3` (~250K LOC), exposes FTS5 `MATCH` query injection & POSIX regex ReDoS; if needed later, write ~150 LOC zero-dep in-memory BM25 |
| **12** | **`E2` Zero-Copy `MXFP4` Kernel** | Quantization | 84 | 52 | 34 | **56.7** | **`REJECT`** | **Premature Format:** only 5.5% RAM savings vs `Q4_0` (17B vs 18B/32), slower software FP4 ALU dequant on current CPUs, unaligned 17B UB hazard |
| **13** | **`E6` Hybrid SSM/KV Pool + `mmap` Slot** | KV/SSM Persistence | 52 | 73 | 42 | **55.7** | **`REJECT`** | **Auth + Complexity Trap:** `crc32c` is non-cryptographic (allows TOCTOU/latent-space injection on disk slots), 1,000+ LOC reality, burns SSD TBW |
| **14** | **`E9` FWHT Rotational RaBitQ Index** | Vector Search | 71 | 44 | 38 | **51.0** | **`REJECT`** | **Scale Overkill:** existing `P9` Int8 SIMD scans 100K × 768D vectors in 3–5 ms; RaBitQ adds calibration & power-of-2 padding complexity for <2 ms gain below 500K vectors |

---

## 2. Top 6 `ACCEPT` Blueprints (+ Cherry-Picked `E12` Side-Constraint Register)

### 2.1 `E14`: AG-UI-Subset Binary Progressive Tool-Card Streaming (**87.3 / 100**, #1)
- **Live Grounding:** [AG-UI 1.0](https://github.com/ag-ui-protocol/ag-ui) ([Zylos Research, May 2026](https://zylos.ai/research/2026-05-03-agent-frontend-streaming-protocols-ag-ui-convergence/)) + [MCP 2026-07-28 Streamable HTTP](https://www.reddit.com/r/mcp/comments/1y9b38o/mcp_20260728_streamable_http_removed_mcpsessionid/) formalizing stream-close as cancellation (matching `A13` `EPOLLRDHUP`).
- **Implementation (`~210 LOC` in `kira-ai` + `kira-shell`):** Fixed 8-byte little-endian binary frame header (`RUN_START`, `TOOL_START`, `TOOL_PROGRESS`, `TOOL_RESULT`, `TEXT_DELTA`, `RUN_END`) over the existing UDS socket. Gives `<5 ms` Time-To-First-Event (TTFE) with zero HTTP/SSE server bloat.
- **Mandatory Guardrails:** Explicit little-endian serialization (no packed struct casts), `memset(&hdr, 0, sizeof(hdr))`, hard `64 KiB` payload cap, `SO_PEERCRED` UID verification, `MSG_DONTWAIT` coalescing backpressure, and `UNTRUSTED_PREVIEW` UI badge until `E8` validates tool arguments.

### 2.2 `E8`: `KiraTxReceiptGate` — MCP Elicitation + Epoch-Bound Undo Receipts (**85.3 / 100**, #2)
- **Live Grounding:** [MCP 2026-07-28 Elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation) (Form mode forbids secrets; URL mode for auth), [Safe to Resume? (arXiv:2608.29381)](https://arxiv.org/html/2608.29381v1), and [Agent Recovery Gone Wrong (arXiv:2611.31554)](https://arxiv.org/html/2611.31554v1).
- **Implementation (`~240 LOC` in `kira-ai`):** Stages dry-run diffs for mutating OS calls, mints runtime-owned UUIDv4 idempotency keys via `getrandom(2)` (never LLM-supplied), binds receipts to monotonic FS/config `state_epoch`, and tracks local compensating undo ops in a fixed 64-slot RAM ring (`NON_COMPENSABLE` for external calls).
- **Mandatory Guardrails:** Decouple idempotency dedup tracking from the 64-slot undo ring (fail-closed if full to block 64-call ring-eviction replay), yield KV/compute slot while awaiting human elicitation, and block auth-like Form flows.

### 2.3 `E4`: `kira_sd_ctrl` — Joint-Survival & Entropy-Adaptive Draft-Length Controller (**84.7 / 100**, #3)
- **Live Grounding:** [DSpark (arXiv:2607.05147, Jul 2026)](https://arxiv.org/abs/2607.05147), [SVIP (arXiv:2411.18462, EMNLP 2025)](https://arxiv.org/abs/2411.18462), [DSDE (arXiv:2509.01083, Sep 2025)](https://arxiv.org/html/2509.01083v1), [llama.cpp #25096](https://github.com/ggml-org/llama.cpp/issues/25096).
- **Implementation (`~140 LOC` in `kira-ai`):** Training-free `<1 µs`/step controller wrapping `P3`, `D3`, `A4`, and `E3`; throttles `k_cur` down to `1–2` when target entropy spikes (preventing `<1.0×` CPU verify regressions) and expands to `k_max` during predictable JSON/code streaks.
- **Mandatory Guardrails:** `isfinite()` checks on every EWMA/entropy update (blocking `log(0)`/`0/0` NaN traps), hard `[0, MAX_DRAFT_LEN]` integer clamp, and startup verify-cost ratio calibration with hysteresis.

### 2.4 `E3`: `kira_tr_ctx` — Token Recycling Adjacency-Matrix Drafter (**83.0 / 100**, #4)
- **Live Grounding:** [Token Recycling (ACL 2025 Outstanding Paper)](https://aclanthology.org/2025.acl-long.338/) ([arXiv:2408.08696](https://arxiv.org/abs/2408.08696)) and [SpecDecode-Bench 2026](https://www.glukhov.org/llm-performance/optimization/speculative-decoding/).
- **Implementation (`~180 LOC` in `kira-ai`):** 32K direct-mapped open-addressed adjacency table (`~1.25 MB`, L3-resident, 0 draft model weights) recycling rejected top-$k$ candidate logits into `max_nodes <= 4` CPU drafts (1.25×–1.55× realistic CPU/iGPU gain where `P3`/`D3` miss).
- **Mandatory Guardrails:** Bind table lifetime strictly to `D6 seq_tag` with mandatory `explicit_bzero()` on session switch (zero cross-session PII oracle), include vocab-ID tag for `>32K` vocabs, clamp `0 <= token_id < n_vocab`, and gate via `E4`.

### 2.5 `E5`: Block-32 `Q8_0`/`Q4_0` KV-Cache Compression + Optional `Q4_0` FWHT (**79.7 / 100**, #5)
- **Live Grounding:** [llama.cpp FWHT Issue #21352 (May 2026)](https://github.com/ggml-org/llama.cpp/issues/21352), [Hack-Log Dec 2026](https://note.com/hacklog_stealth/n/nced9002d3751?hl=en), [OpenClawDC Aug 2026](https://openclawdc.com/blog/kv-cache-quantization-q8-vs-q4-vram/), [Cactus Engine Nov 2026](https://github.com/cactus-compute/engine/blob/main/blog/turboquant-h.md).
- **Implementation (`~260 LOC` in `kira-ai`):** Hooks into `A5`'s Pre-RoPE ring; defaults to symmetric `Q8_0/Q8_0` (~53% of FP16 RAM/bandwidth, `+0.002–0.05` PPL), with optional `K=Q8_0, V=Q4_0` under VRAM pressure.
- **Mandatory Guardrails:** Skip FWHT in `Q8_0/Q8_0` mode (unnecessary overhead); restrict FWHT strictly to `Q4_0` mode with hard power-of-2 `head_dim` assertion, keep system-prompt attention-sink tokens at `>= Q8_0` floor, and `explicit_bzero()` slabs on free.

### 2.6 `E7`: `KiraGrammarMaskCache` — Pure-C11 Flat-Schema DFA Bitmask Cache (**77.7 / 100**, #6)
- **Live Grounding:** [XGrammar-2 (ACM CAIS '26)](https://arxiv.org/pdf/2601.04426) and [Zylos Research (Apr 2026)](https://zylos.ai/research/2026-04-11-structured-output-constrained-decoding-production-agents-2026/).
- **Implementation (`~300 LOC` in `kira-ai`):** Zero `libxgrammar` C++; implements a minimal pure-C11 flat-object/enum/int/ASCII DFA activated only inside reserved special `<tool_call>` token IDs, caching compiled vocab bitmasks (~40–50 µs/tok vs 2–10 ms uncached).
- **Mandatory Guardrails:** Key cache by full SHA-256 + schema version, cap cache RSS dynamically at `<= 2–4 MiB` (152K vocab = ~19 KB/slot), bounds-check `(n_vocab + 63) / 64`, and never mask reasoning tokens outside tool spans.

### 2.7 Cherry-Picked from `E12`: Verbatim Pinned Side-Constraint Register (`~50 LOC`)
- **Live Grounding:** [Lost in Context Compaction (Aug 2026)](https://arxiv.org/pdf/2608.11242) (LLM compactors drop 83% of user side constraints; verbatim pinning raises retention >90%) and [Compaction-Friendly Benchmarks (Oct 2026)](https://arxiv.org/html/2610.31778v1).
- **Guardrail:** Lock writes strictly to user/system provenance (never tool outputs or sub-plans), cap at 16 slots / `<= 512` tokens total, and defer the synchronous `fdatasync` WAL Plan-DAG to `BUILD_NEXT`.

---

## 3. Honest Rejections (`E13`, `E10`, `E2`, `E6`, `E9`)
- **`E13` (59.3 — `REJECT`):** 200 ms keystroke pre-warming leaks unsubmitted drafts/passwords into KV memory before user consent and fires 5–15 wasted 25–45W prefills per prompt. Only warm static system prefixes once on shell focus.
- **`E10` (56.7 — `REJECT`):** Linking SQLite FTS5 violates zero-bloat pure C11 and introduces `MATCH` query injection + regex ReDoS. Write a ~150 LOC zero-dep in-memory BM25 scorer later if lexical fusion is needed.
- **`E2` (56.7 — `REJECT`):** `MXFP4` saves only 5.5% RAM over `Q4_0`, runs slower in software ALU dequantization on current CPUs, and risks unaligned 17B UB.
- **`E6` (55.7 — `REJECT`):** Unauthenticated `crc32c` on `mmap` disk slots allows TOCTOU/latent-space prompt injection, bloats to 1,000+ LOC, and burns laptop SSD TBW.
- **`E9` (51.0 — `REJECT`):** Rotational RaBitQ is overkill below 500K vectors—existing `P9` Int8 SIMD already scans 100K × 768D vectors in 3–5 ms.
