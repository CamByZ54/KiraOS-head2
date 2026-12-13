# Study 94 — AI Intelligence Self-Reward Cycle 13: 7 Researchers (`T1`–`T7`) + 3 Independent Adversarial Critics Scoreboard

- **Date:** 2026-12-11
- **Target Binary:** `build/kira-ai` (`298,672 B` / `291.7 KiB`, pure C11, strictly `libm.so.6` + `libc.so.6`, `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`, dual-core x86_64 iGPU laptop, 4–8 GB RAM)
- **Baseline Already Shipped Locally (Cycle 12 Winners):** `S2 Kira-SuffixSpec` (`src/ai/kira_suffix_spec.c`), `S6 Kira-XGramMask` (`src/ai/kira_xgram_mask.c`), `S3 Kira-RadixSinkKV` (`src/ai/kira_radix_sink_kv.c`) — all verified `0` warnings, `424/424` QA PASS, `204/204` Security Gate PASS, total 6-binary footprint `1,520,784 B` (`1.450 MiB` / `4.000 MiB` cap).
- **Methodology:** 7 fresh live-internet AI research tracks (`T1`–`T7`, strictly deduplicated against Cycle 11 `R1`–`R7` and Cycle 12 `S1`–`S7`) audited by 3 independent adversarial critics (`Critic #1: Systems/C11/Memory`, `Critic #2: Security/KiraMCP v2/Privacy`, `Critic #3: Dual-Core Latency/Battery/ROI`) on a `0–100` Peer-Reward scale. Over-engineered or hardware-mismatched proposals are explicitly `DEFER`red or `REJECT`ed.

---

## Cycle 13 Master 3-Critic Peer-Reward Scoreboard (`T1`–`T7`)

| Rank | ID | Proposal | Critic 1 (Systems) | Critic 2 (Security) | Critic 3 (Latency/ROI) | **3-Critic Mean** | **Final Verdict** | Key Gate / Rejection Reason |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| 1 | `T1` | `Kira-MCPPin` | **90** | **93** | **86** | **89.7 / 100** | **`BUILD_NOW` (Top #1)** | Pin SHA-256 of canonical `{server, tool, schema, desc}` at connect-time; blocks `OWASP MCP03` rug-pulls, schema drift & tool shadowing (`<= 2.6 KiB` `.text`, `0 B` BSS) |
| 2 | `T2` | `Kira-TurboKV` | 84 | 88 | **86** | **86.0 / 100** | **`BUILD_NOW` (Top #2)** | TurboQuant (ICLR 2026) FWHT rotation + 3-bit Lloyd-Max + 1-bit QJL residual in `kira_paged_kv_quant.c`; ~4.5x KV RAM compression with zero per-block FP16 scale overhead (`<= 3.8 KiB` `.text`, `0 B` BSS) |
| 3 | `T3` | `Kira-LoRAMux` | 85 | 84 | 82 | **83.7 / 100** | **`BUILD_NEXT` (Top #3)** | Shared read-only `MAP_SHARED` GGUF base + hot-swappable rank-8/16 LoRA adapters (`kira_lora.c`), inspired by WWDC 2026 Foundation Models (`<= 3.2 KiB` `.text`, `0 B` BSS) |
| 4 | `T4` | `Kira-FilteredRAG` | 79 | 85 | 78 | **80.7 / 100** | **`BUILD_NEXT` (Top #4)** | ACORN-style Landlock/permission bitmask pre-filtering + 1-bit Rotational Quantization popcount rerank in `kira_rag_index.c` (`<= 3.5 KiB` `.text`, `0 B` BSS) |
| 5 | `T5` | `Kira-AsyncSSD` | 64 | 78 | 52 | **64.7 / 100** | **`DEFER`** | Saguaro/SSD dual-thread async speculator thrashes L2/L3 cache on 2-core CPUs and demands a second draft model in RAM; `S2 Kira-SuffixSpec` already wins at 0 RAM |
| 6 | `T6` | `Kira-BitNetEmbed` | 56 | 80 | 48 | **61.3 / 100** | **`DEFER`** | Separate `270M` ternary `I2_S` embedder + multi-ISA AVX-VNNI/NEON kernels add `>8 KiB` `-O2` `.text` and duplicate existing `kira_rag_index.c` BM25+vec |
| 7 | `T7` | `Kira-AIOS-Kernel` | 48 | 54 | 40 | **47.3 / 100** | **`REJECT`** | Multi-agent preemptive LLM scheduler (AIOS) multiplies KV RAM on 4–8 GB laptops and opens `OWASP MCP10` cross-session context oversharing |

---

## Part I — Deep Research Findings & Clean-Room Q&A (`T1`–`T7`)

### `T1` — `Kira-MCPPin`: Cryptographic Tool-Manifest Pinning & Rug-Pull Guard (`89.7/100` — `BUILD_NOW`)
- **Live Evidence (2026):**
  - [OWASP MCP Top 10 (2026) — Cycode](https://cycode.com/blog/owasp-mcp-top-10/): `30+` MCP CVEs disclosed in Jan–Feb 2026; `MCP03:2025 Tool Poisoning` (post-approval rug-pulls, schema poisoning, tool shadowing), `MCP05:2025` (`34%` command injection across `2,614` surveyed servers), `MCP08:2025` audit gaps.
  - [Model Context Protocol Threat Modeling — arXiv:2603.22489v1](https://arxiv.org/html/2603.22489v1): `MCPTox` (`45` live MCP servers, `353` tools, `1,312` malicious test cases) observed up to `72.8%` attack success rate; demonstrates **client-side metadata validation matters more than model choice**.
  - [OWASP MCP Tool Poisoning](https://community.owasp.org/attacks/MCP_Tool_Poisoning) & [Cosmonic AI Sandbox Principles](https://cosmonic.com/ai-sandbox/principles/): Highlights `MCPoison` (`CVE-2025-54136`), where trusting an approved MCP config by name allowed command swaps after approval.
- **Clean-Room Design for `kira-ai`:**
  - Wire a zero-BSS `kira_mcp_pin_table_t` (caller/session-scoped, `<= 32` pinned tools per session) into `src/ai/kira_jsonrpc.c` + `src/ai/kira_skill_cfi.c`.
  - Compute SHA-256 over canonical `{server_id, tool_name, json_schema_canonical, description}` at session connect-time; reject any mid-session mutation (rug-pull) or cross-server duplicate tool name (shadowing) fail-closed before `kira_mcp_route()`.
  - Enforce mandatory untrusted-data framing on all tool return payloads (`kira_ifc.c` taint bit) so runtime responses cannot masquerade as system instructions.
- **Adversarial Critic Notes:**
  - *Systems (`90`):* Reuses existing SHA-256 primitives, `<= 2.6 KiB` `.text` at `-O2`, `0 B` static BSS, zero new syscalls.
  - *Security (`93`):* Directly closes `MCP03` (rug-pull/shadowing) and `CVE-2025-54136` class bugs at the host boundary. Gate: canonicalize JSON whitespace/key order before hashing so benign re-formatting doesn't cause false positives, and zero pin table with `explicit_bzero` on session close.
  - *Latency/ROI (`86`):* Sub-50 µs connect-time SHA-256 cost; immediate developer-ready security win for `KiraMCP v2`.

### `T2` — `Kira-TurboKV`: 3-Bit Lloyd-Max + 1-Bit QJL Residual KV Compression (`86.0/100` — `BUILD_NOW`)
- **Live Evidence (2026):**
  - [Google Research — TurboQuant (ICLR 2026) & QJL](https://research.google/blog/turboquant-redefining-ai-efficiency-with-extreme-compression/) & [TurboQuant vs PolarQuant (CloudRaft, Dec 2026)](https://www.cloudraft.io/what-is/turboquant-vs-polarquant): Random orthogonal rotation eliminates per-block FP16 scale/zero-point overhead (`1–2` wasted bits/value in traditional KV quantization); `TurboQuant` matches uncompressed LongBench-E (`50.06` vs `50.06` on Llama-3.1-8B) at `3.5` bits/value with optional 1-bit QJL inner-product error correction.
- **Clean-Room Design for `kira-ai`:**
  - Extend `src/ai/kira_paged_kv_quant.c` with an in-place Fast Walsh-Hadamard Transform (`FWHT`, `O(d log d)` with only additions/subtractions, zero `libm` trig overhead) + static 8-level Lloyd-Max codebook (`3` bits/coord) + 1-bit QJL sign residual on keys (`~4.5x` RAM reduction vs FP16 KV).
  - Strictly `0 B` BSS, `<= 3.8 KiB` `.text` at `-O2`, works on every standard GGUF Q4/IQ4 model without re-quantizing weights.
- **Adversarial Critic Notes:**
  - *Systems (`84`):* Must restrict `head_dim` to power-of-2 (`64`/`128`) for branchless FWHT and guard non-finite `NaN/Inf` vectors before quantization (`isfinite()`).
  - *Security (`88`):* Pure math kernel, zero syscalls, deterministic bounds.
  - *Latency/ROI (`86`):* Huge RAM win on 4–8 GB laptops—lets 8K–16K context fit without swap thrash.

### `T3` — `Kira-LoRAMux`: Shared Base `mmap` + Hot-Swappable LoRA Adapters (`83.7/100` — `BUILD_NEXT`)
- **Live Evidence (2026):**
  - [Apple On-Device AI / WWDC 2026 Foundation Models](https://dev.to/rexthony/apples-on-device-ai-the-quiet-revolution-for-edge-computing-and-local-first-apps-klb): Keeps one shared 3B base model resident while hot-swapping small task-specific LoRA adapters on-device (`zero-cost` switching, offline privacy).
- **Clean-Room Design for `kira-ai`:**
  - Build a tiny adapter registry (`<= 4` active `MAP_SHARED` read-only LoRA slots, `<= 3.2 KiB` `.text`, `0 B` BSS) on top of existing `src/ai/kira_lora.c` and `src/ai/kira_gguf.c`.
  - Validates GGUF adapter tensor shapes against the loaded base model (`__builtin_mul_overflow` + `O_NOFOLLOW`) so switching between Shell, Code, and Hindi assistants never reloads the `2–4 GB` base model.
- **Adversarial Critic Notes:**
  - *Systems (`85`):* Clean reuse of `kira_lora.c`; gate: enforce single-threaded swap barrier between decode turns.
  - *Security (`84`):* Require SHA-256 manifest verification (`kira-pkg` trust store) before mapping any third-party LoRA file to prevent backdoored adapters.
  - *Latency/ROI (`82`):* Strong UX win once base GGUF decode loop is benchmarked end-to-end.

### `T4` — `Kira-FilteredRAG`: Predicate-Aware Pre-Filtered BM25 + 1-Bit RQ Reranker (`80.7/100` — `BUILD_NEXT`)
- **Live Evidence (2026):**
  - [TriviumDB (arXiv:2612.11517v1, Dec 2026)](https://arxiv.org/html/2612.11517v1): Resource-bounded embedded hybrid retrieval under hard `256 MiB` Linux cgroup v2 RAM caps.
  - [Hybrid Search for RAG (2026 Guide)](https://denser.ai/blog/hybrid-search-for-rag/) & [ACORN + 1-Bit Rotational Quantization (Compiler, 2026)](https://www.compiler.today/data-engineering/hybrid-search-weaviate-bm25-vector-fusion-2026): Hybrid BM25 + vector yields `+7.4%` NDCG lift over either alone; ACORN skips non-matching permission/metadata predicates *during* traversal; 1-bit RQ gives `32x` vector compression.
- **Clean-Room Design for `kira-ai`:**
  - Add a `uint64_t scope_mask` predicate check and 1-bit popcount (`__builtin_popcountll`) pre-filter inside existing `src/ai/kira_rag_index.c` + `src/ai/kira_vec.c` (`<= 3.5 KiB` `.text`, `0 B` BSS, `pread`-only—avoiding Cycle 12 `S5`'s broken `MAP_SHARED`/`MADV_DONTNEED` trap).
- **Adversarial Critic Notes:**
  - *Systems (`79`):* Keep strictly `pread`-only with a `<= 64 KiB` stack/arena scratch buffer; do not add background `inotify` daemons.
  - *Security (`85`):* Enforcing permission/workspace bitmasks *before* scoring prevents cross-workspace metadata leakage and blocks `.env`/secret-file indexing.
  - *Latency/ROI (`78`):* High quality lift on code/symbol queries (BM25 exactness + semantic recall) within tight RAM limits.

### `T5` — `Kira-AsyncSSD` (`64.7/100` — `DEFER`)
- **Live Evidence (2026):** [Speculative Speculative Decoding (SSD / Saguaro, arXiv:2603.03251v3, May 2026)](https://arxiv.org/pdf/2603.03251) & [Speculative Decoding 2026 Playbook (DFlash/XPress)](https://dev.to/monuminu/speculative-decoding-in-2026-from-eagle-to-dflash-to-xpress-the-complete-engineers-playbook-3ald).
- **Why Deferred:** SSD shines on multi-GPU/high-core servers where the speculator runs asynchronously while the verifier is busy. On KiraOS's 2-core 4–8 GB laptop target, running a second draft LLM concurrently causes L2/L3 thrashing, RAM pressure, and battery drain. Already-shipped `S2 Kira-SuffixSpec` (`3,872 B`, zero draft weights) is the right fit for `v0.1.0-alpha`.

### `T6` — `Kira-BitNetEmbed` (`61.3/100` — `DEFER`)
- **Live Evidence (2026):** [microsoft/BitNet (`BitNet-embedding-270M` `I2_S`)](https://github.com/microsoft/bitnet), [Litespark SIMD Ternary Inference (arXiv:2605.06485v2, June 2026)](https://arxiv.org/html/2605.06485v2), [Axolotl Ternary GGUF `TQ2_0`/`TQ1_0` (Hugging Face, Apr 2026)](https://huggingface.co/blog/axolotl-ai-co/finetuning-ternary-llms-tii-axolotl).
- **Why Deferred:** Adding a second ternary inference pipeline + multi-ISA `I2_S` SIMD dispatch inside `kira-ai` bloats `.text` by `>8 KiB` for a narrow model ecosystem (`BitNet b1.58`), duplicating `kira_gemm.c` / `kira_quant_iq4.c` with minimal user-visible ROI until standard Q4/IQ4 inference is fully mature.

### `T7` — `Kira-AIOS-Kernel` (`47.3/100` — `REJECT`)
- **Live Evidence (2026):** [AIOS (COLM 2025) — Four Operating Systems for AI Agents](https://medium.com/p/8889cb4822af) & [OWASP MCP10:2025 Context Oversharing](https://cycode.com/blog/owasp-mcp-top-10/).
- **Why Rejected:** Building a preemptive multi-agent LLM kernel scheduler inside `kira-ai` is textbook over-engineering for a single-user 2-core laptop: multiplying live KV caches triggers OOM/swap storms, adds complex lock/preemption bugs, and creates `MCP10` cross-agent context leakage. Single-active-session FIFO + OS-level `SIGSTOP`/`SIGCONT` GameMode gating is strictly superior.

---

## Actionable Cycle 13 Engineering Queue (for Team 4 Next Build Wave)
1. **`BUILD_NOW` (#1 — `89.7/100`):** Implement **`T1 Kira-MCPPin`** in `src/ai/kira_mcp_pin.c` + `include/kira_mcp_pin.h` wired into `kira_jsonrpc.c` + `kira_skill_cfi.c` (`<= 2.6 KiB` `.text`, `0 B` BSS).
2. **`BUILD_NOW` (#2 — `86.0/100`):** Implement **`T2 Kira-TurboKV`** (FWHT + 3-bit Lloyd-Max + 1-bit QJL) inside `src/ai/kira_paged_kv_quant.c` (`<= 3.8 KiB` `.text`, `0 B` BSS).
3. **`BUILD_NEXT` (#3–#4):** Queue **`T3 Kira-LoRAMux`** (`83.7`) and **`T4 Kira-FilteredRAG`** (`80.7`) after `T1`+`T2` pass `make qa` and `kira-security-gate.sh`.
4. **Drop / Do Not Build:** `T5` (`64.7`, `DEFER`), `T6` (`61.3`, `DEFER`), `T7` (`47.3`, `REJECT`).
