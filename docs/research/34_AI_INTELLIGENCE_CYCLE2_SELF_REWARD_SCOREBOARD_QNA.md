# Study 34: AI Intelligence Cycle 2 — Live Frontier Research & 3-Critic Peer-Reward Scoreboard (`kira-ai` `v0.1.0-alpha`)

**Date:** 2026-12-08 | **Target:** KiraOS `v0.1.0-alpha` (`kira-ai`, `KiraMCP v2`, `kira_md`, `kira_sse`, `kira-shell`)  
**Architecture:** 10 Parallel Subagents — **7 Live-Internet AI Researchers** (14 proposals `A1`–`A14`, zero duplication with Study 28 `P1`–`P14`) + **3 Independent Critic/Rewarder Subagents** (Systems/Latency, Adversarial Security, Product UX/ROI) scoring `0–100`.

---

## 1. Consolidated 3-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Proposal & KiraOS Target Modules | Systems | Security | UX / ROI | **Composite** | Verdict & Mandatory Guardrails |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **1** | **A13** | Epoch-Gated 128-Token Chunked Prefill & Instant `EPOLLRDHUP` SSE Abort (`kira_sse`/`kira-ai`) | 96 | 74 | 93 | **87.7** | **ACCEPT (#1)** — Check `_Atomic uint64_t` `cancel_epoch` at quiescent chunk bounds, zeroize aborted KV slots, JSON-escape SSE `data:` |
| **2** | **A11** | `kira_md` Origin-Bound Dual-Store (`user_facts.kmd` `O_RDONLY`, compositor Ed25519 `user_ack_nonce`) | 86 | 92 | 80 | **86.0** | **ACCEPT (#2)** — Fixes Study 28 `P12` poisoning! Use compositor-held Ed25519 (no shared HMAC key in `kira-ai`), strip ANSI/BiDi controls |
| **3** | **A5** | Safety-Pinned KV Ring Buffer `[0, n_sys)` + Pre-RoPE Storage (`kira_kvcache`/`kira_flash_attn`) | 68 | 78 | 84 | **76.7** | **ACCEPT w/ Redesign (#3)** — Store **pre-RoPE** K in ring (apply RoPE on-the-fly: 0 wrap stall/requant drift), assert `n_sys + n_tail + MIN_RING <= n_ctx` |
| **4** | **A7** | `mseal()`-Locked `kira_cfi_plan_t` Plan-Freeze + `kira_val_handle_t` (`kira-ai`/`KiraMCP v2`) | 79 | 91 | 58 | **76.0** | **ACCEPT (Trimmed, #4)** — Lock dedicated page with `mseal()`, redact tool errors on handles; strip OAuth/PKCE/`url` elicitation out of `kira-ai` |
| **5** | **A4** | Grammar-as-a-Drafter (`GaaD`) 1-Choice Static Schema LM-Head Skip (`kira_schema`/`kira_sampler`) | 88 | 58 | 76 | **74.0** | **ACCEPT (Trimmed, #5)** — Skip LM-head *only* on compile-time static schema tokens; keep taint-atomic `K<=8` fixed-arena rollback |
| **6** | **A1** | `KIRA_GGUF_TYPE_MXFP4 = 39` + Per-Tensor Dispatch (`kira_gguf`/`kira_gemm`) | 94 | 68 | 54 | **72.0** | **BUILD_NEXT** — Add `MXFP4=39` + `0xFF` E8M0 NaN gate in `P2` now (`ckd_mul` bounds); defer SIMD matmul until MXFP4 models ship |
| **7** | **A10** | Incremental `inotify` Delta Indexer + Iterative `cAST`-Lite (`kira_chunk`/`kira_rag_index`) | 74 | 52 | 88 | **71.3** | **BUILD_NEXT** — Must use `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)`, BLAKE3/SHA-256 (not `XXH64`), >=2s debounce, `inference_idle` gate |
| **8** | **A8** | Deterministic Diff-Preview (`FICLONE`/`O_TMPFILE` + `renameat2()`, NO `overlayfs`) | 42 | 84 | 82 | **69.3** | **TRIM_REWRITE** — Cut `overlayfs`; stage on same FS via `FICLONE`/`O_TMPFILE` + `openat2` verify + `renameat2()` |
| **9** | **A2** | Tiered `mmap` MoE Expert Router (`madvise(MADV_WILLNEED)`) | 76 | 54 | 72 | **67.3** | **DEFER** — `SIGBUS`/TOCTOU risk without `fs-verity` + post-softmax NVMe stall |
| **10** | **A12** | Super-Step DAG + `fdatasync()` WAL Checkpointer | 51 | 79 | 61 | **63.7** | **DEFER / TRIM** — Cut WAL & `pthread` pool; extract ~50-LOC `READONLY` fan-out / `MUTATING` barrier onto `P11` |
| **11** | **A9** | Eager CSR-BM25S `mmap` + 128d MRL Shortlist | 77 | 66 | 41 | **61.3** | **REJECT / TRIM** — MRL duplicates `P9`/`P10`; keep CSR-BM25S only if telemetry shows exact-token recall gap |
| **12** | **A14** | `<5 ms` Command Trie + Resident Silero VAD + `whisper.cpp` | 66 | 42 | 74 | **60.7** | **SPLIT** — Cherry-pick `<5 ms` reversible-only Command Trie in `kira-shell`; reject always-on Silero VAD + `whisper.cpp` |
| **13** | **A3** | Flat-Arena Suffix Automaton + `nextn.*` MTP Heads | 72 | 64 | 38 | **58.0** | **REJECT** — Duplicates `P3` N-gram drafter; `nextn.*` MTP too niche |
| **14** | **A6** | Dual-Mode MLA Latent + KIVI-Lite Asymmetric INT4 KV | 58 | 70 | 34 | **54.0** | **REJECT** — Attention kernel fork + fragile INT4 SIMD + accuracy risk |

---

## 2. Verified Live-Internet Research Citations (2025–2026)

- **Chunked Prefill & SSE Abort**: [arXiv:2609.38386](https://arxiv.org/pdf/2609.38386), [llama.cpp #29498 (36.9s vs 0.07s abort bug)](https://github.com/ggml-org/llama.cpp/issues/29498), [llama.cpp #24496](https://github.com/ggml-org/llama.cpp/issues/24496).
- **Non-Poisonable Memory & Plan-Freeze**: [TMA-NM (arXiv:2606.24322v1)](https://arxiv.org/html/2606.24322v1), [CaMeL (arXiv:2503.18813v2)](https://arxiv.org/html/2503.18813v2), [Multi-CaMeL (arXiv:2610.05640v1)](https://arxiv.org/html/2610.05640v1), [MPBench (arXiv:2606.04329v1)](https://arxiv.org/html/2606.04329v1), [MCP OAuth 2.1 Draft](https://modelcontextprotocol.io/specification/draft/basic/authorization), [MCP Elicitation](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation).
- **Attention Sinks, MLA & KV**: [StreamingLLM](https://arxiv.org/abs/2309.17453), [StreamingVLM](https://www.alphaxiv.org/abs/2510.09608), [DeepSeek MLA GGUF](https://sotaaz.com/post/deepseek-v2-lite-mla-gguf-en), [TurboQuant](https://arxiv.org/html/2504.19874v1).
- **Grammar-Speculative & Quantization**: [Grammar-as-a-Drafter (arXiv:2611.28349v1)](https://arxiv.org/html/2611.28349v1), [SAM-Decoding (ACL 2025)](https://aclanthology.org/2025.acl-long.595/), [llama.cpp MXFP4 #26041](https://github.com/ggml-org/llama.cpp/discussions/26041), [Unsloth Dynamic v2.0](https://unsloth.ai/blog/dynamic-v2).
- **Hybrid RAG, DAG & Voice**: [BM25S](https://arxiv.org/abs/2407.03618), [Nomic MRL](https://docs.nomic.ai/atlas/embeddings-and-retrieval/text-embedding), [cAST](https://arxiv.org/abs/2506.15655), [Silero VAD ggml (whisper.cpp #3003)](https://github.com/ggml-org/whisper.cpp/issues/3003).

---

## 3. Adversarial Critic Self-Q&A

1. **Q: How did `A11` (`86.0`) solve Study 28's rejected `P12` memory-poisoning trap?**  
   **A:** Study 28 `P12` laundered untrusted `episodic/` text into `core.md` via idle LLM summarization. `A11` enforces OS-level VFS separation (`user_facts.kmd` opened `O_RDONLY` in `kira-ai`, writable only by a compositor-held Ed25519 helper after an explicit user confirmation prompt binding a single-use 30s nonce to `SHA-256(canonical_fact)` with ANSI/BiDi stripping).
2. **Q: What silent C11 bugs did the 3 Critics catch in `A5`, `A10`, and `A14`?**  
   **A:** (1) `A5` in-place quantized inverse-RoPE causes wrap stalls and cumulative requantization drift — store **pre-RoPE** K in the ring and apply RoPE on-the-fly. (2) `A10` `XXH64` is non-cryptographic (collision risk) and 50 ms `inotify` debounce thrashes MoE/LLM decode — require `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)`, BLAKE3/SHA-256, `>=2s` debounce, and `inference_idle` gating. (3) `A14` feeding unauthenticated ambient voice into a `<5 ms` Command Trie bypasses `A7` Plan-Freeze — restrict the fast-path trie strictly to benign reversible UI/media controls (`pause`, `volume`, `brightness`) and taint all other transcripts.
