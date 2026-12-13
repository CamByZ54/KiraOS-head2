# Study 39 — AI Intelligence Cycle 3 Deep Research & 3-Critic Peer-Reward Scoreboard (`v0.1.0-alpha`)

**Date:** 2026-12-08  
**Methodology:** 10 parallel subagents — **7 Live-Internet AI Researchers** (`B1`–`B14`, zero overlap with Study `28` `P1`–`P14` or Study `34` `A1`–`A14`) + **3 Independent Adversarial Peer-Reward Critics** (Systems/Latency, Adversarial Security, Product UX/ROI) scoring every proposal `0–100`.  
**Clean-Room & Architecture Policy:** Pure C11, strict 6-binary architecture (`kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl` — zero 7th daemon), zero fabricated claims, all external facts grounded in verified live web sources.

---

## 1. 3-Critic Peer-Reward Scoreboard (`B1`–`B14`)

Composite Score = `(Sys + Sec + UX) / 3` (rounded to 1 decimal).

| Rank | ID | Target Module | Proposal Summary | Sys | Sec | UX | **Composite** | Verdict | Est. C11 LOC |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | **B12** | `make qa` | `kira_eval_ci` offline deterministic JSONL golden harness (AST/state, refusal, fault stubs, 20% holdout) | 80 | 93 | 95 | **89.3** | **ACCEPT** | ~450 |
| **2** | **B11** | `kira-ai` | `kira_think_gate` adaptive thinking-token sampler FSM (`IDLE`->`COUNTING`->`SOFT_WARN`->`FORCE_CLOSE`) | 91 | 84 | 91 | **88.7** | **ACCEPT** | ~190 |
| **3** | **B8** | `KiraMCP v2` | `kira_arg_sanitize` post-JSON sink-typed sanitizer (`EXEC`/`PATH`/`SQL`/`URL` w/ IP-pinned `connect()`) | 87 | 88 | 88 | **87.7** | **ACCEPT** | ~410 |
| **4** | **B7** | `kira-ai` / `KiraMCP v2` | `kira_cap_delegate` monotonic HMAC-chained capability tokens + atomic budget ledger + `openat2` handles | 88 | 91 | 58 | **79.0** | **ACCEPT** | ~320 |
| **5** | **B10** | `kira_rag_index` | `.ksym` zero-LLM pure-C11 Symbol/Call-Graph CSR index (15-iter PageRank, `<1 ms` query) | 86 | 82 | 68 | **78.7** | **ACCEPT** | ~480 |
| **6** | **B14** | `kira-ai` | Spotlight focus pre-warmer (`SO_PEERCRED` IPC + `posix_fadvise` + `PROT_READ`/`mseal` 256-tok KV) | 73 | 55 | 86 | **71.3** | **BUILD_NEXT** | ~260 |
| **7** | **B9** | `kira_search` | Entropy-gated GGUF reranker (`<=23M` MiniLM-L6 `<50 ms` first; drop 0.6B escalation on 8 GB hosts) | 68 | 72 | 72 | **70.7** | **BUILD_NEXT** | ~340 |
| **8** | **B2** | `kira_gguf` / `kira_models` | `fs-verity`-gated zero-copy `mmap` + bounded priority `mlock` (drop `O_DIRECT` & 32B-alignment reject) | 84 | 60 | 66 | **70.0** | **BUILD_NEXT** | ~280 |
| **9** | **B13** | `kira-shell` | Reversible Action/Diff Cards (same-`st_dev` `$XDG_DATA_HOME` undo staging; `EXTERNAL_GATE` dotfiles) | 62 | 52 | 90 | **68.0** | **BUILD_NEXT** | ~420 |
| **10** | **B5** | `kira_kvcache` | `kira_kvcache_iswa_pool` metadata-driven local SWA ring + paged global blocks (never hardcode Gemma-3) | 89 | 71 | 41 | **67.0** | **BUILD_NEXT** | ~380 |
| **11** | **B4** | `kira_flash_attn` | 1-pass Bitmask Tree-Attention (`T<=64`, in-place scatter-compact) — dead without proven drafter | 64 | 76 | 21 | **53.7** | **DEFER / CUT** | ~420 |
| **12** | **B3** | `kira_spec_decode` | Zero-VRAM adaptive Layer-Skip self-speculation — fails on non-early-exit GGUFs, `>64` layer UB | 46 | 74 | 28 | **49.3** | **REJECT** | ~650 |
| **13** | **B1** | `kira_quant_q4k` | L1-pinned `IQ3_XXS` + `QTIP-3INST` bitshift ALU — ~1,200 LOC SIMD tax, hurts 3-bit tool accuracy | 41 | 80 | 24 | **48.3** | **REJECT** | ~1,200 |
| **14** | **B6** | `kira_zram` | `kira_zram_kv_pager` SIMD byte-transpose + LZ4 — hot-path latency spikes & breaks abort zeroize | 56 | 49 | 36 | **47.0** | **REJECT** | ~550 |

---

## 2. Adversarial Peer-Review Q&A & Mandatory Guardrails Caught

1. **Why did `B11` (`kira_think_gate`, 88.7) and `B12` (`kira_eval_ci`, 89.3) outscore heavy inference kernels (`B1`, `B3`, `B4`, `B6`)?**  
   Desktop Spotlight latency is dominated by *wasted reasoning tokens* (e.g., 500–2,000 `<think>` tokens burned on "turn on dark mode"), not raw tok/s. `B11` (~190 LOC, 0 extra RAM) cuts multi-second stalls immediately when driven strictly by verified special-token IDs (preventing prompt-injected fake `</think>` spoofing) and newline-aligned logit-bias/grammar wrap-up (avoiding raw text injection that invalidates KV cache). `B12` (~450 LOC, offline `unshare -n`) turns AI quality, irrelevance refusal, and capability safety into hard CI gates with a 20% anti-overfitting holdout and median-of-3 relative drift (`>15%`) TTFT/TPS checks.

2. **What silent SSRF bypass did Critics #1 and #2 catch in `B8` (`kira_arg_sanitize` `SINK_URL`)?**  
   Pre-resolving DNS to block IPv4 RFC1918/loopback/`169.254.0.0/16` and then passing the hostname to an HTTP client allows **DNS rebinding (TOCTOU)**, **30x redirect SSRF**, and **IPv6/mapped bypasses** (`::1`, `fc00::/7`, `fe80::/10`, `100.64.0.0/10`, `0.0.0.0/8`, `::ffff:127.0.0.1`).  
   *Mandatory Guardrail:* Normalize IPv4-mapped IPv6, connect directly to the validated `sockaddr` IP (preserving `Host:`/TLS SNI), re-validate every redirect hop, and pair `SINK_EXEC` with a strict binary allowlist + clean `envp` + NUL rejection.

3. **How could an offline `B7` (`kira_cap_delegate`) token be abused despite valid HMAC?**  
   An offline token with `budget=1` can be replayed repeatedly unless `KiraMCP v2` tracks `(session_epoch, token_id)` in a server-side atomic budget ledger. Raw `root_dirfd` integers also cannot cross process boundaries safely.  
   *Mandatory Guardrail:* Length-prefixed HMAC-SHA256, max delegation chain depth `<=8`, `CLOCK_MONOTONIC` expiry, atomic server-side budget consumption, and opaque `root_handle_id` mapped to server-owned `O_PATH` dirfds (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`).

4. **Why were `B13` (`LOCAL_UNDO`) and `B14` (Spotlight pre-warmer) held at `BUILD_NEXT` despite high UX scores (90 / 86)?**  
   - **`B13` (`EXDEV` + TOCTOU trap):** `$XDG_RUNTIME_DIR` (`/run/user/$UID`) is RAM-backed `tmpfs`, so `renameat2()` from ext4/btrfs fails unconditionally with `EXDEV`; copying into `tmpfs` risks OOM and symlink-TOCTOU. Fix: stage undo on the **same `st_dev`** (`$XDG_DATA_HOME` `0700` dirfd) with byte quota + TTL GC, and force `EXTERNAL_GATE` + Ed25519 `user_ack_nonce` on dotfiles/executables (`~/.bashrc`, `~/.ssh/authorized_keys`, `.git/hooks/`).
   - **`B14` (Page-cache + IPC trap):** `madvise(MADV_DONTNEED)` on file-backed `mmap` does *not* evict clean kernel page-cache pages—must use `posix_fadvise(POSIX_FADV_DONTNEED)`. Also authenticate `KIRA_IPC_SPOTLIGHT_FOCUS` via `SO_PEERCRED` (`kira-compositor` only) with `>=250 ms` debounce, and hardware-lock (`mprotect(PROT_READ)` + `mseal`) the shared 256-tok system KV prefix.

5. **Why were `B1`, `B3`, `B4`, and `B6` rejected/cut?**  
   - **`B1` (48.3):** ~1,200 LOC cross-ISA SIMD tax for niche `QTIP-3INST` while 3-bit quantization degrades JSON/tool-call fidelity on 2B–9B models; `MXFP4` + `Q4_K` already cover KiraOS.
   - **`B3` (49.3) & `B4` (53.7):** Stock off-the-shelf GGUFs aren't early-exit trained, so Layer-Skip collapses acceptance and makes CPU decode *slower* (`uint64_t skip_mask` also UB-breaks on `>64` layers), leaving `B4` tree-attention as unexercised KV scatter-compact complexity.
   - **`B6` (47.0):** Evicting active KV pages to `kira_zram` causes intra-decode latency spikes and breaks RFC-W21's `explicit_bzero` abort-privacy guarantee unless wrapped in per-session AEAD cryptographic erasure.

---

## 3. Verified Live Web Sources (All 7 Phase-1 Researchers)

- **Quantization & GGUF Memory Mapping (`B1`, `B2`):**
  - [QTIP: Quantization with Trellises and Incoherence Processing](https://arxiv.org/abs/2406.11235)
  - [ik_llama.cpp Quantization Kernels](https://github.com/ikawrakow/ik_llama.cpp)
  - [GGUF Quantization Bit by Bit (dwarez)](https://dwarez.dev/blog/gguf-quantization-bit-by-bit)
  - [GGML Official GGUF Specification](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md)
  - [llama.cpp Discussion #27912 (`--load-mode`)](https://github.com/ggml-org/llama.cpp/discussions/27912)
- **Speculative Decoding & Tree Attention (`B3`, `B4`):**
  - [SWIFT: On-the-Fly Self-Speculative Decoding (OpenReview)](https://openreview.net/forum?id=EKJhH5D5wA)
  - [FlexEE: Adaptive Early-Exit Speculation](https://arxiv.org/html/2609.17008v1)
  - [LayerSkip: Enabling Early Exit Inference and Self-Speculative Decoding](https://arxiv.org/abs/2404.16710)
  - [DeFT: Decoding with Flash Tree-Attention](https://arxiv.org/html/2404.00242v3)
  - [TreeSpark Tree-Attention Kernel](https://arxiv.org/html/2610.20175v1)
  - [LumoTree Speculative Tree Verification](https://arxiv.org/html/2609.23900)
- **KV-Cache SWA & Compression (`B5`, `B6`):**
  - [Gemma 3 Technical Report (5:1 Local/Global SWA)](https://arxiv.org/html/2503.19786v1)
  - [llama.cpp PR #32240 (ISWA Cache Split)](https://github.com/ggml-org/llama.cpp/pull/32240)
  - [mzCache Lossless KV Compression](https://arxiv.org/html/2609.01338v1)
  - [SplitZip Exponent/Mantissa Byte-Transpose](https://arxiv.org/html/2605.01708v1)
  - [Bit-Plane LZ4/ZSTD Tensor Compression](https://www.alphaxiv.org/abs/2503.18869)
- **Agentic OS Capability & Sanitization (`B7`, `B8`):**
  - [AgentCap: Monotonic Capability Delegation for Agents](https://arxiv.org/html/2611.00729v1)
  - [CAPMAS: Capability-Based Multi-Agent Security](https://arxiv.org/html/2609.06500v1)
  - [OWASP AISVS C10-04: MCP Schema & Message Validation](https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C10-MCP-Security/C10-04-Schema-Message-Validation.md)
  - [OWASP LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
- **Hybrid RAG Reranking & Code Graph (`B9`, `B10`):**
  - [gbrain `llama-server` Reranker Integration](https://github.com/garrytan/gbrain/blob/master/docs/ai-providers/llama-server-reranker.md)
  - [ms-marco-MiniLM-L-6-v2 Cross-Encoder](https://huggingface.co/navteca/ms-marco-MiniLM-L-6-v2)
  - [Codebase-Memory: Zero-LLM Symbol & Call-Graph Indexing](https://arxiv.org/html/2603.27277v1)
  - [SylphxAI/repomap Repository PageRank](https://github.com/SylphxAI/repomap)
- **Reasoning-Budget Control & Offline Eval CI (`B11`, `B12`):**
  - [llama.cpp `reasoning-budget.cpp`](https://github.com/ggml-org/llama.cpp/blob/master/common/reasoning-budget.cpp)
  - [llama.cpp PR #25961 (Reasoning Budget Sampler)](https://github.com/ggml-org/llama.cpp/pull/25961)
  - [Mid-Think: Adaptive Thinking-Token Control](https://arxiv.org/pdf/2601.07036)
  - [Berkeley Function Calling Leaderboard (BFCL v4)](https://gorilla.cs.berkeley.edu/leaderboard.html)
  - [Epoch AI BFCL Independent Review](https://epoch.ai/benchmarks/berkeley-function-calling-leaderboard/review)
  - [Agent Tool-Call Failure Testing](https://www.kunalganglani.com/blog/agent-tool-call-failure-testing)
- **Low-Latency Desktop AI UX (`B13`, `B14`):**
  - [VS Code Chat Checkpoints & Reversible Edits](https://code.visualstudio.com/docs/agents/run/review-code-edits)
  - [Setproduct AI Agent UI Design Patterns](https://www.setproduct.com/blog/ai-agent-ui-design-patterns)
  - [llama.cpp Discussion #29347 (Warm-Start / Prefix Caching)](https://github.com/ggml-org/llama.cpp/discussions/29347)
  - [llama.cpp Discussion #20574 (KV Prefix Persistence)](https://github.com/ggml-org/llama.cpp/discussions/20574)
  - [arXiv:2609.04748 (Low-Latency On-Device Pre-Warming)](https://arxiv.org/html/2609.04748v1)

---

## 4. Implementation Queue for `RFC-W22` (Team 4 `kira-ai` + `make qa`)

- **Wave 22 Immediate (`ACCEPT`, ~1,850 LOC total, 0 new daemons):**
  1. `B12` `kira_eval_ci` offline deterministic golden harness (`tests/` + `make qa` target)
  2. `B11` `kira_think_gate` adaptive thinking-token sampler FSM (`src/kira_ai.c` / `kira_think_gate`)
  3. `B8` `kira_arg_sanitize` sink-typed sanitizer with IP-pinned `SINK_URL` (`KiraMCP v2`)
  4. `B7` `kira_cap_delegate` monotonic HMAC capability tokens + server-side budget ledger (`KiraMCP v2`)
  5. `B10` `.ksym` zero-LLM C11 Symbol/Call-Graph CSR index (`kira_rag_index`)
- **Wave 22+ (`BUILD_NEXT`, after guardrail redesigns):** `B14` (`posix_fadvise` + `SO_PEERCRED`), `B9` (`MiniLM-L6` tier-1 only), `B2` (`fs-verity` `mmap` + bounded `mlock`), `B13` (same-`st_dev` undo + dotfile `EXTERNAL_GATE`), `B5` (generic GGUF SWA metadata).
