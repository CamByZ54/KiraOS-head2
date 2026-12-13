# 54 — AI Intelligence Self-Reward Cycle 6 & 3-Critic Peer-Reward Scoreboard (`F1`–`F14`)

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (`kira-ai` + `kira-shell`, strictly 6-binary pure C11, `-lm` only, zero Python, zero `libllama`, zero 7th daemon)  
**Panel:** 7 Live-Internet Researchers (`R1`–`R7`, late-2025/2026 sources) + 3 Independent Adversarial Critics (**C1** Security/Privacy/Bloat, **C2** CPU/RAM Performance & Latency, **C3** Real-World OS UX/ROI & Codebase Verification).

---

## Codebase Ground-Truth Verification (Caught by Critic 3)
1. `build/kira-ai` links `-lm` **only** (`Makefile:22` — zero external `libllama` dependency), invalidating `F10` and requiring `F14` to target `kira_kvcache.c` + `kira_ssm_mamba.c` directly.
2. `src/kira_ai.c:1208` already ships constant-time SHA-256 `kira_mcp_manifest_pin_verify()` (duplicating half of `F8`).
3. `src/kira_rag_index.c` already ships Okapi BM25 + hybrid RRF (`rrf_k`), so `F9` must be rescoped as a ~90 LOC in-place patch rather than a duplicate `.kbm25` sidecar.
4. `kira_quant_q4k.c` / `kira_gemm.c` currently have zero SIMD dispatch, validating `F1`'s non-duplication once `MAP_PRIVATE` CoW RAM doubling is avoided.

---

## 3-Critic Peer-Reward Scoreboard (`F1`–`F14`, `0–100`)

| Rank | ID | Proposal | C1 (Sec) | C2 (Perf) | C3 (ROI/UX) | Avg /100 | Verdict | Key Guardrail / Action |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **1** | `F5` | **Safety-Pinned Tool-Span Eviction + Pre-RoPE Repos (`kv_span.c`)** | 90 | 91 | 87 | **89.3** | **`ACCEPT`** | Cuts multi-tool KV RAM 40–55% (`<4 ms` compact); keeps `[0,n_sys)` immutable; guard `n_tok` >64K |
| **2** | `F2` | **P-Core Affinity & `RWF_DONTCACHE` GGUF Streamer (`kira_ai_sched_io.c`)** | 77 | 94 | 95 | **88.7** | **`ACCEPT`** | `1.8x–2.6x` hybrid CPU speedup + stops `kswapd` compositor eviction; intersect with `sched_getaffinity` |
| **3** | `F3` | **Confidence-Gated Speculative Rollback & Tx KV (`kira_sd_txgate`)** | 91 | 88 | 83 | **87.3** | **`ACCEPT`** | Enforces `>=1.00x` speedup floor + fixes `E7` BADC grammar-DFA rollback; add lexical confidence proxy |
| **4** | `F13` | **`KIRA_A2UI_V1` Native Card/Diff/Action-Pill Frames (`E14` UDS)** | 82 | 86 | 93 | **87.0** | **`ACCEPT`** | `<2 ms` native Wayland cards/pills; **MUST** mint `ACTION_PILL`/`DIFF_HUNK` only from trusted C11 gates (never LLM text tags) |
| **5** | `F14` | **`KIRA_STEER_V1` Prefix-Preserving Mid-Stream Interrupt (`E14` UDS)** | 84 | 92 | 80 | **85.3** | **`ACCEPT`** | `70–95%` lower redirect TTFT; **MUST** clamp `p_keep >= prompt_end_pos` (never wipe `[0,n_sys)`) & target `kira_kvcache.c` |
| **6** | `F7` | **`KiraFlowLattice` Cross-Step Taint Lattice (`kira_ifc.c`)** | 98 | 79 | 68 | **81.7** | **`ACCEPT`** | 24-byte zero-heap lattice stops multi-hop indirect prompt-injection exfil; pair with `F13` CSPRNG declassify pills |
| **7** | `F9` | **Query-Adaptive Interval WRRF + Breadcrumbs (in-place `kira_rag_index.c`)** | 91 | 88 | 63 | **80.7** | **`ACCEPT`** | Rescope to ~90 LOC in-place patch (no `.kbm25` sidecar); sanitize breadcrumbs & use keyed SipHash |
| **8** | `F6` | **AEAD Per-Session KV Spill/Restore (`kv_spill.c`)** | 80 | 81 | 77 | **79.3** | **`BUILD_NEXT`** | `50x–150x` cold resume; fresh `getrandom` nonce per save, NVMe default on <=8 GB RAM, link `kira_aead.c` |
| **9** | `F1` | **XCR0-Safe SIMD Dispatch & `Q4_K` 8x8 Repack (`kira_ai_simd.c`)** | 52 | 78 | 86 | **72.0** | **`BUILD_NEXT`** | Avoid load-time `MAP_PRIVATE` CoW RAM doubling on 8 GB laptops; start with XCR0 guard + AVX2/NEON dot |
| **10** | `F12` | **`kira_bitemp_mem` Bi-Temporal Fact Ledger** | 79 | 78 | 59 | **72.0** | **`BUILD_NEXT`** | Use monotonic epochs (not `CLOCK_REALTIME`); block `KIRA_INT_UNTRUSTED` from staging candidates |
| **11** | `F11` | **`kira_plan_wal` Checkpointed Plan-DAG & Bounded Saga** | 86 | 70 | 58 | **71.3** | **`BUILD_NEXT`** | Coalesce `fdatasync()` per commit; restrict `HAS_COMPENSATOR` to trivially invertible ops only |
| **12** | `F8` | **`KiraMcpPinPreview` Manifest Pinning & Dry-Run Diff** | 88 | 73 | 51 | **70.7** | **`BUILD_NEXT`** | Pinning already exists in `kira_ai.c:1208`; salvage ONLY TOCTOU-safe (`openat`/`O_NOFOLLOW`) dry-run diff into `F13` |
| **13** | `F10` | **Lazy `libllama` Q8_0 Cross-Encoder Reranker (`kira_rerank.h`)** | 64 | 42 | 46 | **50.7** | **`REJECT`** | Hallucinated `libllama` dep; 2nd GGUF model causes 60–190 MB RSS spikes, L3 thrash & cold-reload jitter |
| **14** | `F4` | **Recallable Sparse-KV Self-Speculation (`kira_sspec_kv`)** | 53 | 36 | 60 | **49.7** | **`REJECT`** | CPU 8B inference is 89–97% weight-bound (net slowdown) and breaks fused FlashAttention (`kira_flash_attn.c`) |

---

## Verified 2025–2026 Research References
- **Quantization / CPU I/O:** [`llama.cpp` `ggml-cpu.cpp`](https://github.com/ggml-org/llama.cpp/blob/master/ggml/src/ggml-cpu/ggml-cpu.cpp), [`llama.cpp` PR #28055](https://github.com/ggml-org/llama.cpp/pull/28055/files), [`RWF_DONTCACHE` discussion](https://discuss.python.org/t/exposing-rwf-dontcache-and-rwf-atomic-flags-in-the-os-module/105527)
- **Speculative Decoding & KV-Cache:** [arXiv:2502.10424](https://arxiv.org/abs/2502.10424), [arXiv:2603.01399](https://arxiv.org/abs/2603.01399), [arXiv:2608.28444](https://arxiv.org/abs/2608.28444), [arXiv:2610.28577](https://arxiv.org/abs/2610.28577), [arXiv:2508.09442](https://arxiv.org/html/2508.09442v3)
- **Agentic Security & Hybrid RAG:** [arXiv:2504.11703](https://arxiv.org/abs/2504.11703), [arXiv:2606.27027](https://arxiv.org/abs/2606.27027), [arXiv:2506.15655](https://arxiv.org/abs/2506.15655), [arXiv:2606.22778](https://arxiv.org/abs/2606.22778)
- **Planning, Memory & Agentic UI:** [arXiv:2503.11951](https://arxiv.org/abs/2503.11951), [arXiv:2601.05504](https://arxiv.org/abs/2601.05504), [A2UI v1.0 Spec](https://a2ui.org/specification/v1.0-a2ui/), [MCP Apps (Jan 2026)](https://blog.modelcontextprotocol.io/posts/2026-01-26-mcp-apps/), [AI Transport Redirect Steering](https://ably.com/blog/ai-transport-redirect-steering)
