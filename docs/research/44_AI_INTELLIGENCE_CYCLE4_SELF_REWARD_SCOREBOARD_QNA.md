# Study 44 — AI Intelligence Cycle 4 Deep Research & 3-Critic Peer-Reward Scoreboard (`v0.1.0-alpha`)

**Date:** 2026-12-09  
**Methodology:** 10 parallel subagents — **7 Live-Internet AI Researchers** (`D1`–`D14`, zero overlap with Study `28` `P1`–`P14`, Study `34` `A1`–`A14`, or Study `39` `B1`–`B14`) + **3 Independent Adversarial Peer-Reward Critics** (Systems/Latency, Security, Product UX/ROI) scoring `0–100`.  
**Clean-Room & Architecture Policy:** Pure C11, strict 6-binary architecture (zero 7th daemon), zero fabricated claims, all external facts grounded in verified 2025–2026 live web sources.

---

## 1. 3-Critic Peer-Reward Scoreboard (`D1`–`D14`)

Composite Score = `(Sys + Sec + UX) / 3` (rounded to 1 decimal).

| Rank | ID | Target Module | Proposal Summary | Sys | Sec | UX | **Composite** | Verdict | Est. C11 LOC |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | **D8** | `KiraMCP v2` | `KiraOutputGuard`: 4 KiB stdout/JSON cap, pagination, `outputSchema`, redacted stderr enums | 96 | 94 | 95 | **95.0** | **ACCEPT** | ~310 |
| **2** | **D7** | `kira-ai` / `KiraMCP v2` | `KiraQuarantineSlot`: CaMeL dual KV slots (`SEQ_PRIV`/`SEQ_QUAR`) + 64-entry taint table | 92 | 92 | 84 | **89.3** | **ACCEPT** | ~560 |
| **3** | **D14** | `kira-ai` / `kira_acpi` | `kira_thermal_router`: 64B RO `mseal` shm routing AC/`<70°C` vs battery/`>=75°C` at turn boundaries | 84 | 84 | 92 | **86.7** | **ACCEPT** | ~260 |
| **4** | **D12** | `kira_sampler` | Streaming top-20 Shannon entropy abstention gate (`KIRA_ABSTAIN_LOW_CONF` on cmd/path spans) | 93 | 88 | 76 | **85.7** | **ACCEPT** | ~190 |
| **5** | **D3** | `kira_spec_decode` | `kira_sam_ctx_copy`: zero-weight 64K-node Suffix Automaton (~12 B/tok) for CLI/paths/JSON | 95 | 74 | 82 | **83.7** | **ACCEPT** | ~340 |
| **5** | **D10** | `kira_search` | Zero-daemon lazy delta RAG sync (`main.kshard` + `delta.klog` keyed by `st_dev,st_ino,mtime,size`) | 89 | 76 | 86 | **83.7** | **ACCEPT** | ~460 |
| **7** | **D6** | `kira_kvcache` | Single-user Radix Prefix Trie (MUST use SipHash-128 + token `memcmp` + taint namespace) | 91 | 68 | 90 | **83.0** | **ACCEPT** | ~490 |
| **8** | **D11** | `kira_md` | AC/Idle (`>=300s`) sleep compactor (64 KB cap, drop `TAINT_EXT`, `fsync`+`O_NOFOLLOW` `rename`) | 87 | 66 | 70 | **74.3** | **BUILD_NEXT** | ~350 |
| **9** | **D5** | `kira_ssm_mamba` | 8-slot SSM boundary-ring partial checkpoints (`<=64 MB` cap, `explicit_bzero` on abort) | 82 | 79 | 44 | **68.3** | **DEFER** | ~410 |
| **10** | **D2** | `kira_quant_q4k` | Pure-C11 BitNet b1.58 `I2_S`/`TL1`/`TL2` ternary kernel — narrow 2026 model ecosystem | 86 | 86 | 22 | **64.7** | **DEFER / CUT** | ~520 |
| **11** | **D13** | `kira-ai` / `kira_pipewire` | PTT voice pipe (Silero VAD + Moonshine 296 MB + Kokoro) — 3 models bust 8 GB RAM unless lazy | 54 | 75 | 62 | **63.7** | **DEFER** | ~820 |
| **12** | **D1** | `kira_moe_router` | Per-layer hybrid MoE offloading — pinned slabs risk 8 GB OOM, worse latency than dense 3B/7B | 74 | 82 | 34 | **63.3** | **DEFER / REJECT** | ~650 |
| **13** | **D9** | `kira_rag_index` | Selective `libmtmd` visual sidecar — 400–800 MB spike + native decoder RCE outside BlastDoor | 58 | 62 | 55 | **58.3** | **DEFER / CUT** | ~540 |
| **14** | **D4** | `kira_spec_decode` | Optional linear EAGLE-3 adapter — per-model weights + ~1.10× CPU gain vs `D3` | 61 | 78 | 28 | **55.7** | **REJECT** | ~480 |

---

## 2. Adversarial Peer-Review Q&A & Mandatory Guardrails Caught

1. **Why did `D8` (`KiraOutputGuard`, 95.0) and `D7` (`KiraQuarantineSlot`, 89.3) top Cycle 4?**  
   Together they close the two biggest real-world agentic failure modes on local OSes: runaway 50 KB tool dumps overflowing context (`D8`, ~310 LOC, iterative parser `depth<=8`, propagate `TAINT_EXT`) and indirect prompt injection from untrusted tool/web outputs (`D7`, ~560 LOC, multiplexing `SEQ_PRIV`/`SEQ_QUAR` on one mmap'd GGUF with `tools=NULL`, `SEQ_QUAR <= 2K` tokens, `taint_mask` enforced inside `kira_arg_sanitize`, and immediate post-turn `explicit_bzero`).
2. **What silent security/correctness trap did Critics #1 and #2 catch in `D6` (Radix Prefix Trie)?**  
   Keying KV prefix hits on raw 64-bit hashes allows crafted `SEQ_QUAR` text to collide and hijack `SEQ_PRIV` KV prefixes.  
   *Mandatory Guardrail:* Use SipHash-128 + full token-ID `memcmp` on hits and strictly separate `SEQ_PRIV` vs `SEQ_QUAR` taint namespaces.
3. **What critical fixes are required before shipping `D10`, `D14`, and `D11`?**  
   - **`D10` (Delta RAG):** Key on `(st_dev, st_ino, mtime_ns, size)` (prevents cross-mount inode aliasing), open with `O_NOFOLLOW` + `fstat`, `flock`, and CRC32C per `delta.klog` record.
   - **`D14` (Thermal Router):** Map the 64B shm **read-only (`0444`) + `mseal`** with seqlock reads so untrusted peers cannot spoof `>=85°C` DoS or force 1.5B downgrades; switch models **only at turn boundaries**.
   - **`D11` (Sleep Compactor):** Drop all `TAINT_EXT` inputs and run strictly inside `SEQ_QUAR` so transient prompt injections cannot become permanent cross-reboot "sleeper" memories.
4. **Why were `D4`, `D9`, `D1`, `D13`, and `D2` cut/deferred?**  
   `D4` (55.7) requires fragile per-model EAGLE-3 weights for ~1.10× CPU gain already beaten by zero-weight `D3` (83.7); `D9` (58.3) and `D13` (63.7) spike 8 GB laptop RAM by 400–800 MB+ (`D9` also exposes native image decoders outside BlastDoor); `D1` (63.3) thrashes host RAM/PCIe vs dense 3B/7B models; `D2` (64.7) has a tiny 2026 ternary model ecosystem.

---

## 3. Verified 2025–2026 Live Web Sources (All 7 Phase-1 Researchers)

- **MoE Offloading & BitNet (`D1`, `D2`):** [Doctor-Shotgun MoE Offload Guide](https://huggingface.co/blog/Doctor-Shotgun/llamacpp-moe-offload-guide), [llama.cpp #13154](https://github.com/ggml-org/llama.cpp/discussions/13154), [llama.cpp #20757](https://github.com/ggml-org/llama.cpp/issues/20757), [BitNet b1.58 2B4T (arXiv:2504.12285)](https://arxiv.org/html/2504.12285v1), [bitnet.cpp (arXiv:2502.11880)](https://arxiv.org/html/2502.11880v1), [microsoft/bitnet](https://github.com/microsoft/bitnet), [BitNet #239](https://github.com/microsoft/BitNet/issues/239), [Contabo BitNet Benchmarks](https://contabo.com/blog/bitnet-cpu-llm-vps/).
- **Suffix-Automaton & EAGLE-3 (`D3`, `D4`):** [SAM-Decoding (ACL 2025)](https://aclanthology.org/2025.acl-long.595/), [SuffixDecoding (NeurIPS 2025)](https://suffix-decoding.github.io/), [CMU CSD SuffixDecoding](https://www.cs.cmu.edu/~csd-phd-blog/2025/suffix-decoding/), [vLLM v0.34.0 Suffix Decoding](https://vllm.ai/blog/2026-11-30-suffix-decoding-mrv2), [EAGLE-3 (arXiv:2503.01840)](https://arxiv.org/abs/2503.01840), [llama.cpp PR #26636](https://github.com/ggml-org/llama.cpp/pull/26636), [llama.cpp #32499](https://github.com/ggml-org/llama.cpp/discussions/32499).
- **Hybrid SSM Checkpointing & Radix Cache (`D5`, `D6`):** [Particula Tech SWA/Hybrid Checkpoints](https://particula.tech/blog/prompt-reprocessing-swa-hybrid-models-kv-cache), [llama.cpp #22746](https://github.com/ggml-org/llama.cpp/issues/22746), [llama.cpp #28425](https://github.com/ggml-org/llama.cpp/issues/28425), [LMSYS Unified Radix Cache](https://www.lmsys.org/blog/2026-08-11-unified-radix-cache/), [vLLM Automatic Prefix Caching](https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/), [StateTier (arXiv:2612.07603)](https://arxiv.org/html/2612.07603v1).
- **CaMeL/Fides Quarantine & Output Guard (`D7`, `D8`):** [CaMeL (arXiv:2503.18813)](https://arxiv.org/abs/2503.18813), [MIT CSAIL CaMeL PDF](https://css.csail.mit.edu/6.5660/2026/readings/camel.pdf), [Fides (arXiv:2505.23643)](https://arxiv.org/abs/2505.23643), [MCP 2025-11-25 Schema](https://modelcontextprotocol.io/specification/2025-11-25/schema), [Scalekit MCP Update](https://www.scalekit.com/blog/mcp-stateless-update), [Anthropic Writing Tools for Agents](https://www.anthropic.com/research/writing-tools-for-agents).
- **Multimodal `mtmd` & Delta RAG (`D9`, `D10`):** [FOSDEM 2026 `libmtmd`](https://archive.fosdem.org/2026/schedule/event/LRZJEH-llama-cpp-multimodal/), [llama.cpp #15453](https://github.com/ggml-org/llama.cpp/discussions/15453), [Visual RAG Toolkit (arXiv:2602.12510)](https://arxiv.org/html/2602.12510v1), [EdgeVDB (arXiv:2612.07423)](https://arxiv.org/pdf/2612.07423).
- **Sleep-Time Memory & Abstention (`D11`, `D12`):** [Sleep-Time Compute (arXiv:2504.13171)](https://arxiv.org/html/2504.13171v1), [Mem0 (arXiv:2504.19413)](https://arxiv.org/abs/2504.19413), [Epistemic Observability (arXiv:2603.20531)](https://arxiv.org/html/2603.20531v1), [HALT (arXiv:2602.02888)](https://arxiv.org/html/2602.02888v2).
- **Voice UX & Thermal Routing (`D13`, `D14`):** [Moonshine Streaming Medium](https://mixpeek.com/model/usefulsensors/moonshine-streaming-medium), [transcribe.cpp Moonshine GGUF](https://github.com/handy-computer/transcribe.cpp/blob/main/docs/models/moonshine-streaming-medium.md), [vad.cpp](https://github.com/mybigday/vad.cpp), [Kokoro-82M](https://github.com/google-ai-edge/litert-lm/blob/main/omni/docs/Kokoro-82M.README.md), [HybridInfer (arXiv:2609.30270)](https://arxiv.org/pdf/2609.30270), [Turing Pi llama.cpp Thermal](https://turingpi.com/run-llm-locally-arm-rk3588-ollama-llama-cpp/).
