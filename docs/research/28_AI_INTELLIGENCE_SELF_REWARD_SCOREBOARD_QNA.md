# Study 28: AI Intelligence Deep Research & 3-Critic Peer-Reward Scoreboard (`kira-ai` `v0.1.0-alpha`)

**Date:** 2026-12-08 | **Target:** KiraOS `v0.1.0-alpha` (`kira-ai`, `KiraMCP v2`, `kira-shell`)  
**Architecture:** 10 Parallel Subagents — **7 Live-Internet AI Researchers** (14 proposals `P1`–`P14`) + **3 Independent Critic/Rewarder Subagents** (Systems/Latency, Adversarial Security, Product ROI) scoring `0–100`.

---

## 1. Consolidated 3-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Proposal & KiraOS Target Modules | Systems | Security | Product ROI | **Composite** | Verdict & Mandatory Guardrails |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **1** | **P7** | SHA-256 Pinned `KiraMCP v2` + 64-bit Capability Taint + Privileged/Quarantined `kira_prompt` | 90 | 96 | 88 | **91.3** | **ACCEPT (3/3)** — Hash manifests via open FD (no TOCTOU), monotonic taint |
| **2** | **P3** | Rolling N-Gram Drafter (`n=4..12`, 0 MB VRAM) + Adaptive `k_max` (`kira_spec_decode`) | 95 | 80 | 94 | **89.7** | **ACCEPT (3/3)** — Strictly per-session fixed hash table, gate off if `ewma < 0.35` |
| **3** | **P11** | Bounded `kira_budget_t` Plan-and-Critique Gate (`max_steps`/`max_tools`/`critique<=2`) | 72 | 94 | 85 | **83.7** | **ACCEPT (3/3)** — Budget immutable to model/tool output; default `critique=0`, add wall-clock cap |
| **4** | **P2** | GGUF Tensor-Type Histogram & Ternary (`I2_S`) Metadata Gate (`kira_models`/`kira_gguf`) | 88 | 92 | 52 | **77.3** | **ACCEPT (2/3)** — Fail-closed header gate before allocation; ~50 LOC C11 |
| **5** | **P9** | Two-Tier 512-d 1-Bit Binary RAM Scan (`XOR`+`POPCNT`) + `int8` Rescore (`kira_vec`/`kira_rag_index`) | 94 | 58 | 78 | **76.7** | **ACCEPT w/ Fix** — Replace `mmap` with bounded `pread()` + checksums (zero `SIGBUS` risk) |
| **6** | **P1** | Load-Time Tile Repacking + `IQ4_XS`/`Q6_K` SIMD (`kira_gguf`/`kira_quant_q4k`/`kira_gemm`) | 86 | 65 | 68 | **73.0** | **DEFER (Post-Alpha)** — Fuzz GGUF header bounds & require `mmap`-safe RSS fallback first |
| **7** | **P8** | Cached Sub-Grammar Token-Mask Bitsets (`kira_schema`/`kira-ai`) | 76 | 48 | 91 | **71.7** | **ACCEPT w/ Cap** — Enforce strict finite state/RAM caps to prevent grammar DoS |
| **8** | **P10** | Deterministic Path/Heading Chunk Headers + RRF (`k=10`) (`kira_chunk`/`kira_search`) | 58 | 64 | 90 | **70.7** | **ACCEPT (Trimmed)** — Ship deterministic headers + RRF `k=10` (Quarantined taint); **DROP** Late Chunking |
| **9** | **P4** | Exact-Match Fast-Path + `d2t` Hot-Vocab Rejection Sampling (`kira_sampler`) | 84 | 72 | 45 | **67.0** | **DEFER** — Add `d2t` bounds + `NaN`/`Inf` guards before landing |
| **10** | **P13** | `<1ms` Pre-Flight Tiered Router + 2s Thermal/Battery Governor (`kira_models`/`kira_sse`) | 48 | 76 | 35 | **53.0** | **DEFER** — Keep 2s sysfs thermal governor; **REJECT** dual resident 1B+14B KV RAM waste |
| **11** | **P14** | One-Shot Opt-In `xdg-desktop-portal` Screenshot Context (`kira-shell`/`kira_wsock`) | 78 | 52 | 28 | **52.7** | **REJECT (Alpha)** — No local VLM pipeline in v0.1.0-alpha; pure D-Bus/privacy overhead |
| **12** | **P12** | Tiered `core.md` + `episodic/` + Idle Sleep-Time Compaction (`kira_md`/`kira-ai`) | 34 | 28 | 74 | **45.3** | **REJECT (Security Trap)** — Laundering untrusted `episodic/` into `core.md` causes persistent memory poisoning & idle VRAM thrash |
| **13** | **P6** | Hybrid LRU Radix Prefix Tree + Coarse-Stride Mamba-2 Snapshots (`kira_kvcache`/`kira_ssm_mamba`) | 38 | 35 | 58 | **43.7** | **REJECT (Security Trap)** — Cross-session prefix sharing leaks prompts via timing side-channels + premature SSM complexity |
| **14** | **P5** | Asymmetric Paged `Q8_0` K / `Q4_0` V + Fused FlashAttn + SnapKV Eviction | 42 | 42 | 38 | **40.7** | **REJECT (Alpha)** — High C11 OOB/NaN risk; SnapKV eviction can drop pinned system safety rules |

---

## 2. Verified Live-Internet Research Citations (2025–2026)

- **Quantization & GGUF**: [Kaitchup k-quants vs i-quants](https://kaitchup.substack.com/p/choosing-a-gguf-model-k-quants-i), [Bartowski imatrix analysis](https://huggingface.co/blog/bartowski/imatrix-dataset), [microsoft/BitNet](https://github.com/microsoft/bitnet), [Vulkanised 2025 Cooperative Matrix](https://www.vulkan.org/user/pages/09.events/vulkanised-2025/T47-Jeff-Bolz-NVIDIA.pdf).
- **Speculative Decoding**: [EAGLE-3 (arXiv:2503.01840)](https://arxiv.org/abs/2503.01840), [llama.cpp Speculative Docs](https://github.com/ggml-org/llama.cpp/blob/master/docs/speculative.md), [llama.cpp #25187 Hot-Vocab](https://github.com/ggml-org/llama.cpp/issues/25187).
- **KV-Cache & SSM**: [llama.cpp Discussion #23470 (`q8_0`/`q4_0`)](https://github.com/ggml-org/llama.cpp/discussions/23470), [SnapKV (arXiv:2404.14469)](https://arxiv.org/pdf/2404.14469), [FlashAttention-3 (arXiv:2407.08608)](https://arxiv.org/abs/2407.08608), [SGLang MambaRadixCache](https://pytorch.org/blog/hybrid-models-meet-sglang-more-than-full-attention/).
- **Agentic MCP Security & Constrained Decoding**: [MCP Authorization Spec (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), [NeuralTrust MCP Tool Poisoning](https://neuraltrust.ai/blog/mcp-tool-poisoning), [XGrammar-2 (arXiv:2601.04426)](https://arxiv.org/pdf/2601.04426), [CaMeL (arXiv:2503.18813)](https://arxiv.org/abs/2503.18813).
- **Hybrid RAG & Quantized Embeddings**: [arXiv:2604.01733 (Hybrid RRF `k=10`)](https://arxiv.org/html/2604.01733v1), [Hugging Face Binary+Int8 Quantization](https://huggingface.co/blog/embedding-quantization), [RaBitQ (arXiv:2405.12497)](https://arxiv.org/abs/2405.12497), [Anthropic Contextual Retrieval](https://www.anthropic.com/research/contextual-retrieval).
- **Planning, Budgets & Low-Latency UX**: [Verifier-Free Critique (arXiv:2608.05643)](https://arxiv.org/html/2608.05643), [Sleep-Time Compute (arXiv:2504.13171)](https://arxiv.org/abs/2504.13171), [EnerInfer Thermal Slack (arXiv:2606.23001)](https://arxiv.org/html/2606.23001v2), [ArchWiki XDG Desktop Portal](https://wiki.archlinux.org/title/XDG_Desktop_Portal).

---

## 3. Adversarial Self-Q&A (Critic Synthesis)

1. **Q: Why did `P7` (91.3) and `P3` (89.7) top the 3-critic scoreboard over flashy features like Mamba snapshots (`P6`) or idle sleep-time memory (`P12`)?**
   **A:** `P7` closes the #1 real-world agentic OS threat (MCP tool-manifest rug pulls & indirect prompt injection) with a `uint64_t` taint bitmask at near-zero CPU/RAM cost, while `P3` gives 1.5–2.5× faster code/RAG/shell decoding at **0 MB VRAM**. By contrast, `P12` creates persistent cross-session memory poisoning (laundering untrusted text into `core.md`) and `P6` introduces cross-session KV timing side-channels.
2. **Q: What security guardrail rescued `P9` (Binary+Int8 RAG) and `P8` (Grammar Bitsets)?**
   **A:** Critic 2 flagged that raw `mmap` on a truncated vector index raises unrecoverable `SIGBUS` (so `P9` MUST use bounded `pread()` + checksums) and that arbitrary schemas can cause DFA state blowup (so `P8` MUST enforce hard finite state/RAM caps).
3. **Q: What is the exact clean-room `kira-ai` `v0.1.0-alpha` implementation order?**
   **A:** (1) `P7` SHA-256 `KiraMCP v2` pinning + 64-bit taint; (2) `P3` per-session 0-VRAM N-gram drafter; (3) `P11` immutable `kira_budget_t` loop/wall-clock caps; (4) `P2` fail-closed GGUF tensor histogram gate; (5) `P9` 1-bit `XOR+POPCNT` + `pread()` `int8` rescore + `P10` sanitized path/heading headers & RRF `k=10`.
