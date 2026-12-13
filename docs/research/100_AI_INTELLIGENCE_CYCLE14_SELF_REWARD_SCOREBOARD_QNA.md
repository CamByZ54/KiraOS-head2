# Study 100 — AI Intelligence Self-Reward Cycle 14 (`kira-ai`: 7 Researchers `U1`–`U7` + 3 Adversarial Critics `C1`–`C3`)

**Date:** 2026-12-12 | **Version:** KiraOS `v0.1.0-alpha` | **Milestone:** **100th Clean-Room Architecture Study**
**Agents:** 10 Subagents (7 Live-Internet AI Researchers `U1`–`U7` + 3 Independent Adversarial Critics `C1` Systems/Footprint, `C2` Security/Red-Team, `C3` Impact/Anti-Bloat)
**Target Binary:** `build/kira-ai` (pure ISO C11, `0 B` static `.bss`, strictly `libm.so.6` + `libc.so.6`, within `4.000 MiB` 6-binary cap)

## Master 3-Critic Peer-Reward Scoreboard (`U1`–`U7`)

| Rank | ID | Proposal | C1 (Systems) | C2 (Security) | C3 (Impact) | **3-Critic Mean** | Final Verdict | Key Mandatory Fixes / Rejection Reason |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **#1** | **`U7`** | **`Kira-CtxCompact`** (Deterministic Observation Masking + Salience Pin + Thermal/Battery Breaker) | 89 | 81 | 91 | **87.0 / 100** | **`BUILD_NOW`** | Guard Stage-2 `while` loop when no turn is evictable, `active_tokens` underflow guard, 64-bit battery power math. |
| **#2** | **`U6`** | **`Kira-BargeUX`** (Sub-16ms Fast-Path + Lock-Free `Esc` Barge-In + Undo-First Cards) | 86 | 72 | 87 | **81.7 / 100** | **`BUILD_NOW`** | Replace `atomic_uint_fast32_t` (8B on x86_64) with `_Atomic uint32_t`, fix TOCTOU/BiDi truncation, never allow `Tab` to approve Tier-2 destructive actions. |
| **#3** | **`U4`** | **`Kira-DualFlow`** (MCP 2026 `sampling`/`elicitation`/RFC-8707 Gate + CaMeL Dataflow) | 81 | 61 | 72 | **71.3 / 100** | **`BUILD_NEXT` (Trimmed)** | Ship only MCP 2026 `sampling`/`elicitation`/RFC-8707 gate with 64-bit/canonical compare & non-LLM `req_flags`; drop heavy CaMeL Plan-DAG bytecode for 3B–8B models. |
| **#4** | **`U5`** | **`Kira-MaxSimRerank`** (1-Bit ColBERT MaxSim + RRF + Tombstone Bitmap) | 63 | 70 | 63 | **65.3 / 100** | **`DEFER` (Salvage ~1 KiB)** | No multi-vector ColBERT encoder in `kira-ai`; salvage only `RRF + atomic TombBitmap` (fix fail-open `id >= cap` and dense starvation). |
| **#5** | **`U1`** | **`Kira-TernaryLUT`** (1.58-Bit `TQ1_0`/`TQ2_0` & OCP `MXFP4` CPU Kernels) | 58 | 76 | 48 | **60.7 / 100** | **`DEFER`** | Scalar FP32 `TQ1_0` is 2–3× slower than `Q4_K`/`IQ4_XS` without SIMD, BitNet lacks `ReLU²`/`SubLN`, native MXFP4 models OOM on 8 GB laptops. |
| **#6** | **`U3`** | **`Kira-LatentKV`** (DeepSeek MLA + Hybrid SWA/SSM CoW Ring) | 72 | 54 | 42 | **56.0 / 100** | **`REJECT`** | Broken CoW page-table aliasing, 50–125 MiB copy amplification per token, targets 671B MLA unused on 8 GB laptops. |
| **#7** | **`U2`** | **`Kira-LayerSkipSpec`** (Self-Speculative Early-Exit + Tree Verification) | 49 | 58 | 34 | **47.0 / 100** | **`REJECT`** | Unmodified 3B–8B GGUFs collapse on early-exit; CPU roofline turns tree verify into `0.67×` slowdown; false lossless residual sampling claim. |

---

# Part I — 7 Live-Internet Researcher Proposals (`U1`–`U7`)


---

<!-- Researcher U1 -->
# KiraOS v0.1.0-alpha — AI Intelligence Research Report U1 (Cycle 14)

**Topic:** On-Device LLM Quantization & GGUF v3: BitNet 1.58-bit (`TQ1_0`/`TQ2_0`), LUT Kernels (`T-MAC`/`TL1`/`TL2`), OCP `MXFP4`, and Online Repacking / KleidiAI on Consumer CPUs  
**Target Subsystem:** `kira-ai` (Pure C11, strictly `libc.so.6` + `libm.so.6`, `<= 4.000 MiB` total 6-binary cap; existing modules: `kira_gguf.c`, `kira_quant_q4k.c`, `kira_quant_iq4.c`, `kira_gemm.c`)  
**Date:** 2026-12-12  
**Proposal ID:** `U1` (`Kira-TernaryLUT`)

---

## 1. Live Internet Research Synthesis (Late-2025 – 2026)

### 1.1 `TQ1_0` / `TQ2_0` 1.58-bit Ternary GGUF Quantization (`llama.cpp` / `ggml`)

Upstream `ggml` defines two native ternary quantization tensor types in `ggml/include/ggml.h` (introduced in `llama.cpp` PR #8151 by `@compilade`):

- **`GGML_TYPE_TQ1_0 = 34`** (`block_tq1_0`, **54 bytes per 256 weights = 1.6875 bpw**)
  - Uses base-3 trit packing ($3^5 = 243 < 256$): 48 bytes (`qs[48]`) pack 5 trits/byte covering 240 elements, plus 4 bytes (`qh[4]`) packing 4 trits/byte covering the remaining 16 elements, plus one `ggml_half` (`uint16_t`) block scale `d`.
  - **Division-free unpack encoding:** Each base-3 group $q \in [0, 242]$ is pre-scaled at quantization time via $q' = \lfloor (256 q + 242) / 243 \rfloor$. At runtime, each trit $x_i \in \{0, 1, 2\} \mapsto \{-1, 0, +1\}$ is extracted without integer division using multiply-by-3 and right-shift-by-8 (`xi = ((uint16_t)q * 3) >> 8`), stepping through the powers-of-3 table `{1, 3, 9, 27, 81, 243}` (or iteratively multiplying the residual by 3 mod 256).
  - Paired with `GGML_TYPE_Q8_K` activations (`ggml_vec_dot_tq1_0_q8_K`) in `ggml-cpu`. Does not use importance matrices (`imatrix`).
- **`GGML_TYPE_TQ2_0 = 35`** (`block_tq2_0`, **66 bytes per 256 weights = 2.0625 bpw**)
  - Simpler 2-bit-per-trit packing (`qs[64]`, 4 trits/byte, wasting 1 of 4 bit patterns per trit) plus one `ggml_half` scale `d`.
  - Faster to unpack than `TQ1_0` (`(qs[j] >> (2*l)) & 3`, then `- 1`), at the cost of +22.2% larger weight footprint.

**Ecosystem caveat:** Both `TQ1_0` and `TQ2_0` are strictly for **natively ternary-trained (QAT)** models (e.g., Microsoft `BitNet-b1.58-2B-4T`, `BitNet-embedding-0.6B`/`270M`, `Falcon3-{1B,3B,7B,10B}-Instruct-1.58bit`, `TriLM`, `HF1BitLLM/Llama3-8B-1.58-100B-tokens`). Applying post-training `TQ1_0` quantization to standard dense checkpoints (such as Qwen3-8B) collapses output into gibberish. Furthermore, in 2025 Unsloth briefly mislabeled `IQ1_XXS` GGUFs with a `TQ1_0` filename tag before discontinuing the practice.

### 1.2 LUT-Based Ternary CPU Kernels (`T-MAC`, `bitnet.cpp` `TL1` / `TL2` / `I2_S`)

Because ternary weights restrict MACs to $\{-x, 0, +x\}$, modern CPU kernels replace multiplications with **precomputed activation Lookup Tables (LUTs)** queried via SIMD byte-shuffle instructions (`vpshufb` on x86_64 AVX2, `vtbl` on ARM64 NEON):

- **`T-MAC` (Wei et al., 2024):** Bit-wise LUT mpGEMM packing 4 bits per group into 16-entry `int8` LUTs. Quantizing accumulated partial sums to `int8` introduces small rounding error (not strictly lossless relative to BitNet's training graph).
- **`bitnet.cpp` (`arXiv:2502.11880`, Microsoft Research):** Replaces bit-wise LUTs with **element-wise LUTs (ELUT)** tailored to ternary states:
  - **`TL1` (ARM-oriented, $g=2$, 2.0 bpw):** Groups 2 ternary weights ($3^2 = 9 \le 16$ states) into a 4-bit LUT index directly matching a 16-byte SIMD register.
  - **`TL2` (x86_64-oriented, $g=3$, 1.667 bpw):** Groups 3 ternary weights ($3^3 = 27$ states) and applies **element-wise mirror consolidation** to fold $\pm$ symmetric combinations into 13 non-negative LUT entries + 1 separate sign bit (4-bit index + 1-bit sign = 5 bits / 3 weights). The sign is applied branchlessly in SIMD via $x = \text{sign} \oplus (\text{sign} + x)$. When $K$ is not divisible by the `TL2` block stride $BK_3$, **block-fitting weight splitting** processes the bulk with `TL2` and the tail with `TL1` without zero-padding overhead.
  - **Lossless `int16` accumulation (`TL1_1`, `TL2_1`):** Avoids `int8` LUT overflow by splitting 16-bit LUT sums into low/high byte tables, executing two `pshufb`/`vtbl` lookups, and unpacking back to `int16`.
  - **`I2_S` (MAD-based, 2.0 bpw):** Element-wise 2-bit kernel matching BitNet b1.58's exact per-tensor `int8` activation quantization; supports $K$ multiples of 128 (vs. `TQ2_0`'s 256).
- **Measured `bitnet.cpp` speedups (`arXiv:2502.11880`):**
  - `TL2_0` beats `llama.cpp` `TQ1_0` by up to **1.33x on Intel i7-13700H** and **1.65x on Apple M2 Ultra**, and beats `T-MAC` by up to **2.32x on Intel i7-13700H** and **1.19x on Apple M2 Ultra**.
  - `I2_S` achieves up to **6.25x speedup over FP16** and reduces CPU energy by 55.4%–70.0% (ARM) and 71.9%–82.2% (x86).

### 1.3 OCP `MXFP4` (`E2M1` + Shared `E8M0`) in GGUF & `llama.cpp`

OCP Microscaling FP4 (`GGML_TYPE_MXFP4 = 39` in `ggml.h`; note `GGML_TYPE_NVFP4 = 40` was later merged in April 2026 for NVIDIA Blackwell 16-element blocks with `E4M3` scale at ~4.5 bpw) became a first-class GGUF format in August 2025 with OpenAI's `gpt-oss` MoE release (`llama.cpp` Discussion #15095) and AMD Quark/AWQ native MXFP4 checkpoints (e.g., Qwen3.8-27B MXFP4 in 2026):

- **Exact block layout (`block_mxfp4`):** `QK_MXFP4 = 32` elements, **17 bytes total (4.25 bpw)**:
  - `uint8_t e`: 1-byte `E8M0` unsigned exponent scale (bias 127; value $= 2^{e - 127}$, with $e = 255$ reserved for NaN in the OCP MX spec).
  - `uint8_t qs[16]`: 32 packed 4-bit `E2M1` nibbles in **split-half order** (matching `Q4_0`: low nibble = element `j`, high nibble = element `j + 16` for `j in 0..15`).
- **Integer-exact LUT dequantization (`kvalues_mxfp4[16]`):**
  - The 16 `E2M1` values $\{0, \pm 0.5, \pm 1, \pm 1.5, \pm 2, \pm 3, \pm 4, \pm 6\}$ are stored **doubled** as signed `int8_t`:
    `{0, 1, 2, 3, 4, 6, 8, 12, 0, -1, -2, -3, -4, -6, -8, -12}`.
  - The factor of $0.5$ is folded directly into the scale conversion (`GGML_E8M0_TO_FP32_HALF(e)`):
    ```c
    uint32_t bits = (e < 2) ? (0x00200000u << e) : ((uint32_t)(e - 1u) << 23);
    ```
  - This allows `vec_dot_mxfp4_q8_0` / `vec_dot_mxfp4_q8_1` to perform **pure integer dot products** (`int8 * int8 -> int32`) using a 16-byte `pshufb`/`vtbl` LUT before a single floating-point multiply by `d_w * d_a` per 32 elements.

### 1.4 `Q4_0_4_8`, Online Repacking, and Arm KleidiAI (x86_64 AVX2 & ARM64 NEON)

- **Deprecation of on-disk `Q4_0_4_8`:** `ggml.h` explicitly removed `GGML_TYPE_Q4_0_4_4` (31), `Q4_0_4_8` (32), `Q4_0_8_8` (33), and `IQ4_NL_4_*` (36–38) from GGUF files. Instead, `llama.cpp` performs **online repacking (`GGML_CPU_REPACK=ON`)** at load time, interleaving `Q4_0` (and in 2026, `Q4_K` on aarch64 dotprod via PR #17494/#31197, plus `MXFP4` repack) into cache- and register-friendly SIMD tiles (`4x4`, `4x8`, `8x8`) for AVX2/AVX-512/VNNI and NEON `dotprod`/`i8mm`.
- **Arm KleidiAI (`-DGGML_CPU_KLEIDIAI=ON`):**
  - Delivers major **prefill** gains on mobile/server ARM64: on MediaTek Dimensity 7300 (Llama-3.2-1B, PP 512, 4 threads), `Q4_0` via KleidiAI reached **121 tok/s** vs. **43 tok/s** on generic `Q3_K_L` (~2.8x). On Neoverse N2 (`i8mm+SVE2`, Qwen3-0.6B Q8_0, pp128/tg32), KleidiAI hit **232.5 pp / 60.8 tg tok/s** vs. **153.0 pp / 55.3 tg tok/s** for ggml repack; on Graviton2 Neoverse N1 (`dotprod`-only), **228.6 / 49.4** vs. **135.9 / 45.1 tok/s** (`llama.cpp` Issue #27078).
  - **Critical pitfalls for small OS runtimes:**
    1. **Microarchitecture regressions:** On Apple M1 Max (`dotprod`-only), KleidiAI GEMV was **~3x slower** than ggml repack on `Qwen3-4B Q4_0` decode (**10.5 tok/s vs. 31.9 tok/s**, Issue #27078).
    2. **Silent scalar fallback risk:** Mismatched compile-time `-march` flags vs. runtime CPU detection previously caused repacked `Q4_0_4_8` buffers to fall back to scalar kernels (Issue #10435).
    3. **RAM & binary bloat:** Online repacking breaks zero-copy `mmap` page sharing (requiring a private RAM copy of repacked weights during load) and KleidiAI pulls in a large external assembly/C library incompatible with `kira-ai`'s zero-dependency `<= 4.000 MiB` budget.

### 1.5 Real-World Perplexity vs. Tok/s Tradeoffs on Consumer CPUs (2–8 Cores, 8–16 GB RAM)

| Format | bpw | Native vs. PTQ | RAM Footprint (7B–8B / 2B) | Perplexity / Quality vs. FP16 | Consumer CPU Speed (2–8 Cores) |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`Q4_K_M`** *(baseline in `kira-ai`)* | ~4.85–4.89 | PTQ + imatrix | ~4.5–5.0 GB (8B) / ~1.5 GB (2B) | Strongest 4-bit general baseline (~+0.05–0.15 PPL on 7B–8B; beats Q4_0 by ~0.37 PPL) | Memory-bandwidth bound on decode; mature AVX2/NEON |
| **`IQ4_XS`** *(baseline in `kira-ai`)* | ~4.25–4.46 | PTQ + imatrix | ~4.1–4.4 GB (8B) / ~1.3 GB (2B) | Beats `Q4_K_S` and PTQ `MXFP4` at nearly identical size | Slightly higher unpack cost than `Q4_K_M` on scalar/weak CPUs; fast with LUT |
| **OCP `MXFP4`** | **4.25** | **Best when native** (`gpt-oss`, Quark); mediocre PTQ | ~4.1 GB (8B) / ~1.3 GB (2B) | **Native:** lossless vs. release. **PTQ:** lands between `Q4_K_XL` and `Q3_K_XL` (coarse 2x `E8M0` scale limits imatrix gains; `arXiv:2611.00486` confirms `Q4_K_M` beats MXFP4 on dense PTQ) | Fast decode (~15–20% faster than `Q4_K_XL` on some backends) due to simple 32-elem block & 16-entry LUT |
| **`TQ1_0` / `TL2`** | **1.6875 / 1.667** | **Native QAT only** (`BitNet-b1.58`, `Falcon3-1.58b`) | ~1.2 GB peak RAM (`BitNet-2B4T`, incl. embed + KV; 0.4 GB non-embed) | `BitNet-2B4T`: 54.19 avg vs. Qwen2.5-1.5B 55.23, but weaker coding (38.4 vs. 50.6 HumanEval+) and 4K ctx cap. **PTQ fails completely.** | **4 shared EPYC vCPUs:** ~6.4 tok/s decode, ~20 tok/s prefill (Contabo Nov 2026). **4-thread Xeon (pure C VNNI):** 36.25 tok/s. **i7-13700H:** `TL2_0` 1.33x faster than `TQ1_0`. |
| **`TQ2_0` / `I2_S`** | **2.0625 / 2.00** | **Native QAT only** | ~1.4 GB peak RAM (2B) | Lossless vs. BitNet b1.58 training graph (`I2_S`) | Faster unpack than `TQ1_0` (+15–30%), simpler SIMD alignment |

---

## 2. Four Deep Adversarial Self-Q&As

### Q1: Does `TQ1_0` actually beat `Q4_K_M` / `IQ4_XS` on real 1B–8B GGUF models in `kira-ai`?
**Short verdict: No — not on general-purpose 1B–8B models, and claiming otherwise would be a trap.**  
`TQ1_0` is *not* a drop-in replacement for `Q4_K` or `IQ4_XS`. On standard dense models (Llama-3.2-1B/3B, Qwen2.5/Qwen3-1.5B–8B, Gemma), post-training `TQ1_0` quantization destroys coherence because 1.58 bits cannot represent non-ternary weight distributions. Even on Microsoft's flagship natively trained `BitNet-b1.58-2B-4T` (2.4B params, 4T tokens), real-world process RAM is **~1.2 GB** (because FP16/BF16 embeddings for a 128k vocab, norms, and KV cache dominate small models), its context window is capped at 4,096 tokens, and its coding score (38.4 HumanEval+) trails `Qwen2.5-1.5B` (50.6) which fits in ~1.1–1.3 GB at `Q4_K_M`/`IQ4_XS`.  
**Where `TQ1_0` *does* win:** Strictly when running natively trained 1.58-bit checkpoints (`BitNet-b1.58-2B-4T`, `Falcon3-7B/10B-1.58bit`, `BitNet-embedding-270M/0.6B`) on memory-bandwidth-starved 2–4 core CPUs where cutting non-embedding weight reads by **~2.8x** vs. `Q4_K_M` directly translates to higher tok/s and lower battery/thermal draw.

### Q2: Does OCP `MXFP4` beat `Q4_K_M` or `IQ4_XS` on 1B–8B CPU inference?
**Short verdict: For PTQ dense 1B–8B models, `IQ4_XS` and `Q4_K_M` still win on perplexity; `MXFP4` wins only for *native* MXFP4 checkpoints and kernel simplicity.**  
Because `MXFP4` uses a 1-byte power-of-two `E8M0` scale (quantization step jumps by 2x per exponent tick), it wastes dynamic range whenever a 32-element block's `amax` sits just above a power of two, and it cannot exploit `imatrix` continuous scale optimization the way `Q4_K` and `IQ4_XS` do. Both `arXiv:2611.00486` (Dec 2026) and `llama.cpp` community benchmarks show PTQ `MXFP4` trailing `Q4_K_M`/`Q4_K_XL` in perplexity on dense models.  
**Where `MXFP4` *does* win:** (1) Loading **natively trained/released MXFP4 GGUFs** (`gpt-oss`, AMD Quark native MXFP4 exports) without lossy requantization; (2) **Tiny, branchless CPU code size** — `block_mxfp4` is 17 bytes with a 16-byte `int8` LUT (`kvalues_mxfp4`) and zero sub-block bit-unscrambling, making its portable C11 kernel dramatically smaller and simpler than `Q4_K` or `IQ4_XS`.

### Q3: Should `kira-ai` implement `Q4_0_4_8` / online repacking or integrate KleidiAI?
**Short verdict: Hard NO on KleidiAI, and NO on eager full-model online repacking for `kira-ai` v0.1.0-alpha.**  
Integrating KleidiAI violates `kira-ai`'s zero-external-dependency rule (`libc.so.6` + `libm.so.6` only) and would blow through the `<= 4.000 MiB` 6-binary cap while introducing microarchitecture-specific decode regressions (e.g., 3x slower GEMV on Apple M1 Max in Issue #27078). Likewise, eager online repacking on load breaks `mmap` zero-copy sharing and spikes RSS by up to 2x on 8 GB RAM consumer devices — the exact machines KiraOS targets. If `kira-ai` ever needs higher prefill throughput, a tiny on-the-fly L1-tiled panel packer inside `kira_gemm.c` (repacking only a 32–64 KB micro-tile on stack/scratchpad during `M >= 4` prefill) achieves cache locality with **0 B persistent RAM overhead** and **0 B BSS**.

### Q4: Is adding `TQ1_0` + `MXFP4` worth the `.text` code-size and maintenance cost in `kira-ai`?
**Short verdict: Yes — *if and only if* we share a single unified portable LUT dot-product engine (`<= 4.5 KiB` `.text`, `0 B` BSS) and reject format-sprawl (`NVFP4`, `TL1_1`/`TL2_1` custom non-GGUF layouts, and `Q4_0_4_8`).**  
In 2026, GGUF v3 files in the wild increasingly include `GGML_TYPE_MXFP4` (39) and `GGML_TYPE_TQ1_0`/`TQ2_0` (34/35). Without validators and fallback kernels for these three enum types, `kira_gguf.c` must hard-reject valid modern GGUF models. By implementing **strict block validation + a unified portable C11 LUT dot-product engine** (`Kira-TernaryLUT`) that handles `TQ1_0`, `TQ2_0`, and `MXFP4` in under **4.5 KiB `.text`** and **0 B BSS** (zero static mutable state, zero `malloc`), `kira-ai` gains full compatibility with native BitNet 1.58-bit and OCP MXFP4 GGUFs while spending **< 0.11%** of the 4.000 MiB 6-binary budget.

---

## 3. Clean-Room Design Proposal: `U1` (`Kira-TernaryLUT`)

### 3.1 Architecture & Integration with Existing `kira-ai`
`Kira-TernaryLUT` is designed as a single clean-room C11 translation unit (`kira_quant_tq_mxfp4.c` + `kira_quant_tq_mxfp4.h`) that plugs directly into `kira_gguf.c` (tensor type validation & byte-size calculation) and `kira_gemm.c` (row-vector dot-product dispatch) without touching or duplicating `kira_quant_q4k.c` or `kira_quant_iq4.c`.

**Hard Constraints Met:**
- **Language / ABI:** Strict ISO C11 (`-std=c11 -O2 -Wall -Wextra -Werror`), zero external dependencies (only `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `<string.h>`, and `libc.so.6` + `libm.so.6`).
- **Memory & Footprint Budget:**
  - `.text`: **~2.6–3.8 KiB** (compiled `-O2` on x86_64/aarch64; strictly `<= 4.5 KiB`).
  - `.rodata`: **~64 B** (`kvalues_mxfp4[16]`, `tq1_pow3[5]`, and 27-entry / 9-entry small LUT helpers; `const`, read-only).
  - `.bss` / `.data`: **0 B** (zero global mutable state; thread-safe and reentrant by construction).
  - Heap allocations: **0 B** (all LUT scratchpads live on the caller's stack: `<= 512 B` stack frame).

### 3.2 Exact Wire-Compatible GGUF v3 Struct Layouts

```c
/* kira_quant_tq_mxfp4.h — Clean-room C11 GGUF v3 TQ1_0 / TQ2_0 / MXFP4 definitions */
#ifndef KIRA_QUANT_TQ_MXFP4_H
#define KIRA_QUANT_TQ_MXFP4_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* GGML/GGUF v3 canonical type IDs */
#define KIRA_GGML_TYPE_TQ1_0  34u
#define KIRA_GGML_TYPE_TQ2_0  35u
#define KIRA_GGML_TYPE_MXFP4  39u

#define KIRA_QK_K             256u
#define KIRA_QK_MXFP4         32u

/* TQ1_0: 256 ternary weights in 54 bytes (1.6875 bpw) */
typedef struct {
    uint8_t  qs[48]; /* 240 trits: 5 trits/byte, base-3 scaled by 256/243 */
    uint8_t  qh[4];  /*  16 trits: 4 trits/byte, base-3 scaled by 256/81  */
    uint16_t d;      /* IEEE-754 binary16 (ggml_half) block scale         */
} kira_block_tq1_0_t;
_Static_assert(sizeof(kira_block_tq1_0_t) == 54, "TQ1_0 block must be 54 bytes");

/* TQ2_0: 256 ternary weights in 66 bytes (2.0625 bpw) */
typedef struct {
    uint8_t  qs[64]; /* 256 trits: 4 trits/byte, 2 bits each (0=-1,1=0,2=+1) */
    uint16_t d;      /* IEEE-754 binary16 (ggml_half) block scale            */
} kira_block_tq2_0_t;
_Static_assert(sizeof(kira_block_tq2_0_t) == 66, "TQ2_0 block must be 66 bytes");

/* OCP MXFP4: 32 E2M1 weights + 1 shared E8M0 scale in 17 bytes (4.25 bpw) */
typedef struct {
    uint8_t e;       /* E8M0 unsigned exponent (bias 127; 255 = NaN)         */
    uint8_t qs[16];  /* 32 E2M1 nibbles: lo=j, hi=j+16 (split-half layout)   */
} kira_block_mxfp4_t;
_Static_assert(sizeof(kira_block_mxfp4_t) == 17, "MXFP4 block must be 17 bytes");

/* Validation status codes */
typedef enum {
    KIRA_QVAL_OK                = 0,
    KIRA_QVAL_ERR_NULL          = -1,
    KIRA_QVAL_ERR_BAD_TYPE      = -2,
    KIRA_QVAL_ERR_MISALIGNED_NE = -3, /* ne0 not divisible by block size */
    KIRA_QVAL_ERR_TRUNCATED     = -4, /* buffer smaller than required    */
    KIRA_QVAL_ERR_NONFINITE     = -5, /* fp16 Inf/NaN or E8M0 e==255     */
    KIRA_QVAL_ERR_INVALID_TRIT  = -6  /* TQ2_0 2-bit code == 3 (illegal) */
} kira_qval_status_t;

kira_qval_status_t kira_validate_tq_mxfp4_tensor(
    uint32_t ggml_type, const void *data, size_t nbytes, uint64_t ne0, uint64_t nrows);

/* Portable LUT dot products: y is float32 activations (or pre-quantized int8) */
float kira_vec_dot_tq1_0_f32(const kira_block_tq1_0_t *w, const float *x, size_t n);
float kira_vec_dot_tq2_0_f32(const kira_block_tq2_0_t *w, const float *x, size_t n);
float kira_vec_dot_mxfp4_f32(const kira_block_mxfp4_t *w, const float *x, size_t n);

#endif /* KIRA_QUANT_TQ_MXFP4_H */
```

### 3.3 Core Clean-Room C11 Implementation (Validator + Portable LUT Kernels)

Key design choices for `<= 4.5 KiB` `.text` and `0 B` BSS:
1. **Strict GGUF Block Validator (`kira_validate_tq_mxfp4_tensor`):**
   - Verifies overflow-safe total byte count (`(ne0 / blck_size) * nrows * type_size <= nbytes`) and `ne0 % blck_size == 0`.
   - For `TQ1_0`/`TQ2_0`: rejects non-finite FP16 scales (`(d & 0x7C00u) == 0x7C00u`), and for `TQ2_0` rejects any illegal 2-bit trit value `0b11` (`(byte & 0x55u) & ((byte >> 1) & 0x55u) != 0` — single branchless bitmask check per byte!).
   - For `MXFP4`: rejects `e == 255u` (OCP MX NaN sentinel).
2. **Division-Free `TQ1_0` Unpack + Pairwise Activation LUT (`TL1`-inspired portable C11):**
   - Instead of building a 243-entry table per 5 activations (too large for stack/L1), each `TQ1_0` byte unpacks 5 trits via 5 multiply-by-3 shifts (`uint16_t xi = (q * 3u) >> 8; q = (uint8_t)(q * 3u);`) and accumulates **without floating-point multiplication** using branchless conditional add/sub (`int8_t t = (int8_t)xi - 1; acc += (t > 0) ? x[k] : ((t < 0) ? -x[k] : 0.0f);` or integer Q8 activation accumulation).
   - For **`TQ2_0` (2-bit packed, 4 trits/byte)**, we build a tiny **9-entry `int16_t` activation LUT** on the stack per 2 activations (`lut[0..8]` for pairs `(a0, a1)` in `{-1, 0, +1}^2`, 18 bytes) or process 4 trits via two 2-trit lookups (mirroring `TL1` in portable C11 that auto-vectorizes cleanly under `-O2` on both AVX2 and NEON).
3. **Exact `MXFP4` Scale + 16-Entry `kvalues_mxfp4` LUT:**
   - Uses `memcpy` into `float` for strict C11 aliasing safety:
   ```c
   static inline float kira_e8m0_to_f32_half(uint8_t e) {
       uint32_t bits = (e < 2u) ? (0x00200000u << e) : ((uint32_t)(e - 1u) << 23);
       float f;
       memcpy(&f, &bits, sizeof(f));
       return f;
   }

   /* Doubled E2M1 table in .rodata (16 bytes) */
   static const int8_t KIRA_MXFP4_LUT[16] = {
       0,  1,  2,  3,  4,  6,  8, 12,
       0, -1, -2, -3, -4, -6, -8,-12
   };
   ```
   - Quantizing the 32-element activation slice `x[0..31]` on the fly to `int8_t qx[32]` (or accumulating directly in `float` for `M=1` when activations are not pre-quantized) lets the inner loop execute 16 iterations of two table lookups + multiply-adds, then one scale multiply `kira_e8m0_to_f32_half(b->e) * d_x` per 32 weights.

### 3.4 Estimated Binary & Runtime Budget

| Component | `.text` (est., `-O2`) | `.rodata` | `.bss` / `.data` | Stack Frame |
| :--- | :---: | :---: | :---: | :---: |
| `kira_fp16_to_f32` + `kira_e8m0_to_f32_half` (inlined) | ~240 B | 0 B | 0 B | 0 B |
| `kira_validate_tq_mxfp4_tensor` | ~680 B | 0 B | 0 B | 32 B |
| `kira_vec_dot_tq1_0_f32` (division-free base-3) | ~820 B | 16 B | 0 B | 64 B |
| `kira_vec_dot_tq2_0_f32` (`TL1`-style 2-trit LUT) | ~760 B | 16 B | 0 B | 128 B |
| `kira_vec_dot_mxfp4_f32` (`KIRA_MXFP4_LUT` + E8M0) | ~640 B | 16 B | 0 B | 96 B |
| **Total `U1` (`Kira-TernaryLUT`)** | **~3.14 KiB** (`<= 4.5 KiB`) | **48 B** | **0 B** | **`<= 128 B`** |

### 3.5 Honest Self-Assessment of Risks & Limitations

1. **Portable C11 vs. Hand-Tuned `pshufb`/`vtbl` Intrinsics:** A portable C11 LUT kernel without `#ifdef __AVX2__` / `#ifdef __ARM_NEON` intrinsics will not match `bitnet.cpp`'s `TL2` throughput (expect ~2–3x slower compute than hand-tuned `vpshufb` on prefill, though decode on 2–4 core CPUs is partially masked by DRAM bandwidth). Adding optional guarded AVX2/NEON fast paths later is straightforward (~1.2 KiB extra `.text`) while keeping the portable C11 path as the universal baseline.
2. **BitNet Activation Quirk (`ReLU²` vs. `SiLU`):** `BitNet-b1.58-2B-4T` uses `ReLU²` in its FFN and per-tensor `int8` activation quantization. Supporting `TQ1_0`/`TQ2_0` blocks in `kira-ai` is necessary but *not sufficient* to run `BitNet-b1.58-2B-4T` accurately unless `kira_gemm.c`/transformer forward pass also dispatches `ReLU²` and `SubLN` when the GGUF metadata declares `general.architecture = "bitnet"` (note `bitnet.cpp` Issue #588 where wrong `SiLU` activation silently degraded output).
3. **E8M0 Subnormal & `TQ1_0` Byte-Boundary Edge Cases:** `TQ1_0` packs 240 elements into `qs[48]` in interleaved 32-byte chunks (`ggml` processes `qs` in 32-byte + 16-byte groups for AVX2 alignment — **not** simple linear sequential order!). Our implementation MUST match `ggml`'s exact element-to-byte index permutation in `dequantize_row_tq1_0` and verify bit-exact parity against upstream `ggml` test vectors before shipping.
4. **Model Availability Risk:** Outside `BitNet-b1.58-2B-4T`, `Falcon3-1.58bit`, and `gpt-oss` / AMD Quark `MXFP4` checkpoints, >90% of consumer 1B–8B GGUF models remain `Q4_K_M` and `IQ4_XS`. `U1` should therefore remain a **compact, zero-overhead compatibility + edge-efficiency module**, never displacing `Q4_K`/`IQ4_XS` as `kira-ai`'s primary default.

---

## 4. Verbatim Verified Sources

1. `ggml/include/ggml.h` (`GGML_TYPE_TQ1_0 = 34`, `GGML_TYPE_TQ2_0 = 35`, `GGML_TYPE_MXFP4 = 39`, `GGML_TYPE_NVFP4 = 40`, removal of `Q4_0_4_8`):  
   https://github.com/ggerganov/llama.cpp/blob/master/ggml/include/ggml.h
2. `ggml/src/ggml-common.h` (`block_tq1_0`, `block_tq2_0`, `block_mxfp4` static assertions):  
   https://github.com/ggml-org/llama.cpp/blob/master/ggml/src/ggml-common.h
3. `llama.cpp` Discussion #17393 — Quant type documentation (`TQ1_0`, `TQ2_0`, `MXFP4` exact structs & algorithms):  
   https://github.com/ggml-org/llama.cpp/discussions/17393
4. `gguf-py/gguf/quants.py` (`e8m0_to_fp32_half` exact bit-level formula):  
   https://github.com/ggml-org/llama.cpp/blob/master/gguf-py/gguf/quants.py
5. `llama.cpp` Discussion #15095 — Native `MXFP4` support for `gpt-oss` across CPU/CUDA/Metal/Vulkan:  
   https://github.com/ggml-org/llama.cpp/discussions/15095
6. `microsoft/BitNet` (`bitnet.cpp` official repository — `BitNet-b1.58-2B-4T`, `BitNet-embedding-0.6B`/`270M`, `TL1`/`TL2`/`I2_S`):  
   https://github.com/microsoft/bitnet
7. *Bitnet.cpp: Efficient Edge Inference for Ternary LLMs* (`arXiv:2502.11880` — `TL1`/`TL2` mirror consolidation, `TL1_1`/`TL2_1` lossless pack-and-unpack, i7-13700H & M2 Ultra speedups vs `TQ1_0` and `T-MAC`):  
   https://arxiv.org/html/2502.11880v1
8. *1-bit AI Infra: Part 1.1, Fast and Lossless BitNet b1.58 Inference on CPUs* (`arXiv:2410.16144`):  
   https://arxiv.org/html/2410.16144v1
9. *Integer-Exact Microscaling: Accurate 4-Bit Weight Formats for INT8 Matrix Units* (`arXiv:2611.00486`, Dec 2026 — `MXFP4` vs `Q4_K_M` / `IQ4_XS` accuracy comparison):  
   https://arxiv.org/html/2611.00486
10. `llama.cpp` Issue #27078 (Aug 2026 — KleidiAI vs `GGML_CPU_REPACK` on Neoverse N1/N2 and ~3x decode regression on Apple M1 Max):  
    https://github.com/ggml-org/llama.cpp/issues/27078
11. `llama.cpp` Issue #10435 (Online repacking `Q4_0_4_8` silent scalar fallback without `+i8mm` compile flag):  
    https://github.com/ggml-org/llama.cpp/issues/10435
12. Contabo Blog (Nov 27, 2026 — Independent 4-vCPU / 8 GB RAM benchmark of `BitNet-b1.58-2B-4T`: ~6.4 tok/s, ~1.2 GB peak RAM, HumanEval+ vs Qwen2.5-1.5B, `ReLU²` bug):  
    https://contabo.com/blog/bitnet-cpu-llm-vps/
13. `spark-vllm-mxfp4-docker` `LLAMA_CPP_ANALYSIS.md` (`block_mxfp4` & `kvalues_mxfp4[16]` table):  
    https://github.com/christopherowen/spark-vllm-mxfp4-docker/blob/main/docs/analysis/LLAMA_CPP_ANALYSIS.md
14. `r/LocalLLaMA` — `TQ1_0`/`TQ2_0` creator `@compilade` & Unsloth tag clarification + PTQ failure on dense Qwen3-8B:  
    https://www.reddit.com/r/LocalLLaMA/comments/1la1v4d/llamacpp_adds_support_to_two_new_quantization/
15. `r/LocalLLaMA` — Pure C99 zero-dependency BitNet engine hitting 36.25 tok/s on 4-thread Xeon (Aug 2026):  
    https://www.reddit.com/r/LocalLLaMA/comments/1vj1cin/building_a_zerodependency_c_inference_engine_for/


---

<!-- Researcher U2 -->
# Cycle 14 Research & Architecture Proposal: `U2` (`Kira-LayerSkipSpec`)
**Speculative Decoding Beyond Suffix Trees: EAGLE-3, Self-Speculative Layer-Skip & Tree-Attention Verification on CPU**

- **Target Subsystem:** `kira-ai` (KiraOS v0.1.0-alpha)
- **Toolchain & ABI Constraints:** Pure C11 (`-std=c11`), `libc.so.6` + `libm.so.6` only, `0 B` BSS, `<= 4.0 KiB` `.text`, zero external draft-model RAM overhead
- **Non-Duplication Boundary:** Complements existing `kira_spec_decode.c` (external draft-model speculative decoding) and `kira_suffix_spec.c` (Cycle 12 `S2` suffix-automaton n-gram speculative decoding)
- **Date:** 2026-12-12

---

## 1. Live Internet Research Synthesis (2025–2026)

### 1.1 `llama.cpp` Speculative Decoding Landscape (2025–2026)
`llama.cpp` has evolved far beyond standalone small-model drafting and basic n-gram lookup. As documented in the upstream `docs/speculative.md` (`https://github.com/ggml-org/llama.cpp/blob/master/docs/speculative.md`), `llama-server` now separates speculative decoding into **draft-model** and **draftless** families (which can be combined, with draftless taking precedence when both are enabled):

| Speculative Type (`--spec-type`) | Mechanism | Draft RAM Overhead | Key Notes for CPU/Edge |
| :--- | :--- | :--- | :--- |
| `draft` | Independent smaller GGUF model | 10%–30% of target | Classic dual-context; suffers CPU thread/context swap & KV rollback overhead |
| `draft-eagle3` | 1-layer target-coupled transformer reading target low/mid/high hidden states + optional reduced vocab (`d2t` table) | ~5%–12% of target (1 layer + FC + draft `lm_head`) | Highest acceptance rate ($\alpha > 0.85$); requires target-specific trained EAGLE-3 GGUF checkpoint |
| `draft-dflash` / `draft-dflash2` / `draft-dspark` / `draft-lilicorr` | Block-diffusion drafters emitting a full block per pass (DSpark adds low-rank Markov head; DFlash2 adds local conv + candidate selector; LiliCorr adds top-$k$ path scorer) | Multi-layer small draft GGUF | Designed primarily for GPU parallelism (`-fa on`); block diffusion loses CPU cache efficiency at small core counts |
| `ngram-simple` / `ngram-map-k` / `ngram-map-k4v` / `ngram-mod` | History pattern matching / LCG rolling hash pool (`~16 MB` for `ngram-mod`) | `0 B` to `16 MiB` | Zero model weights, strong on code edits/summarization, weak on novel reasoning/prose (already covered by KiraOS `kira_suffix_spec.c`) |

Notably, upstream `llama.cpp` **still does not ship native LayerSkip / KVQ-reusing self-speculative decoding** (tracked since Discussion `#10787`, `https://github.com/ggml-org/llama.cpp/discussions/10787`, where the main blocker was splitting the compute graph at exit layer $E$ while sharing weights and KV cache across layers $0..E-1$). Meanwhile, CPU-specific systems research in **SubTernary** (NeurIPS 2026 ML for Systems Workshop, `https://arxiv.org/abs/2610.28671`, `https://arxiv.org/pdf/2610.28671`) exposed that dual-context speculative execution in `llama.cpp` incurs severe CPU systems overhead:
- On an 8-core Xeon Gold 5218 (Llama-3.2-3B Q8_0 target / 1B draft, context `L=2048`), unifying the memory arena + persistent thread pool (`+1.23x`) and transactional scratchpad KV-cache isolation (`+1.09x`) drove **+35.0% of total throughput gains** over `llama.cpp` speculative decoding (`8.733 t/s` vs `6.468 t/s`, `3.99x` over AR `2.190 t/s`).
- Sequential allocation of all CPU cores to active draft then active target achieved `8.73 t/s` vs `4.17 t/s` (`2.09x`) for a 4/4 core-partitioned split.
- At long context `L=8192` (FP16 target), `llama.cpp` KV rollback latency climbed from `12.59 ms` to `24.69 ms`, causing speculative throughput (`0.295 t/s`) to **fall below autoregressive baseline (`0.556 t/s`)**, whereas $O(1)$ scratchpad pointer resets kept rollback at `3.74 ms` (`0.874 t/s`).

### 1.2 EAGLE-3 Feature-Level Drafting (2025)
**EAGLE-3** (Li et al., *EAGLE-3: Scaling up Inference Acceleration of Large Language Models via Training-Time Test*, `https://arxiv.org/abs/2503.01840`, `https://arxiv.org/pdf/2503.01840`) eliminates two bottlenecks of EAGLE-1/2:
1. **Abandons Feature Prediction Loss ($l_{\text{fea}}$):** EAGLE-1/2 constrained the 1-layer draft model to regress the target's top-layer hidden state $f_{t+1}$, which prevented scaling with more training data. EAGLE-3 removes $l_{\text{fea}}$ and trains directly on token prediction ($l_{\text{token}}$) using **Training-Time Test (TTT)**—feeding the draft model's own unconstrained outputs $\hat{a}_{t+1}$ back into multi-step unrolled training so train/test distributions match.
2. **Multi-Layer Feature Fusion:** Instead of relying solely on pre-LM-head top-layer features, EAGLE-3 captures low-, mid-, and high-level target hidden states $(l, m, h)$, concatenates them ($3k$ dimensions), and projects via a learned FC layer ($3k \to k$) to fused feature $g$, which is concatenated with the sampled token embedding $e$ ($2k \to k$) and fed into a single transformer decoder layer.
3. **Reduced Draft Vocabulary (`d2t`):** In `llama.cpp`'s `draft-eagle3` implementation, the draft model can use a pruned vocabulary `lm_head` mapped back to target token IDs via a `d2t` lookup table, cutting draft LM-head GEMV cost.
4. **Measured Gains:** Up to `6.5x` speedup on GPU (chat/reasoning), `~1.4x` faster than EAGLE-2 at batch size 1, and `1.38x–1.40x` throughput gain at batch size 64 in SGLang. However, **EAGLE-3 is not zero-RAM**: every target model requires a separately trained, target-coupled draft checkpoint (typically `150–400 MiB` quantized for 4B–8B models).

### 1.3 Self-Speculative Early-Exit & Layer Skipping (2024–2026)
Self-speculative methods require **zero external draft-model weights**, making them uniquely attractive for RAM-constrained edge/OS daemons like `kira-ai`:
- **LayerSkip** (Elhoushi et al., Meta, ACL 2024, `https://arxiv.org/abs/2404.16710`, `https://aclanthology.org/2024.acl-long.681.pdf`): Trains models with progressive layer dropout (higher dropout in deeper layers) and a shared-LM-head early-exit loss. At inference, layers $0..E-1$ draft $d$ tokens autoregressively, and **only the remaining layers $E..L-1$** execute during parallel verification. Crucially, LayerSkip introduces the **KVQ Cache**: layers $0..E-1$ share a single KV cache between draft and verify, while an **Exit Query Cache** saves the hidden/query state at layer $E-1$ so verification resumes directly at layer $E$. Achieves `1.82x` on coding, `2.0x` on TOPv2 semantic parsing, and `2.16x` on CNN/DM summarization.
- **CLaSp** (Chen et al., ACL 2025, `https://arxiv.org/abs/2505.24196`, `https://aclanthology.org/2025.acl-long.1525.pdf`): Solves LayerSkip's biggest limitation—**no retraining required**. CLaSp dynamically selects which $M$ of $L$ intermediate layers to skip *in-context* after each verification round using a lightweight dynamic programming recurrence maximizing cosine similarity against the verified token's true hidden states $X = \{x_0, \dots, x_{L-1}\}$. Achieves `1.3x–1.7x` wall-clock speedup on unmodified Llama-3 models.
- **Kangaroo** (`https://arxiv.org/abs/2404.18911`) & **SWIFT** (`https://arxiv.org/abs/2410.06916`) & **KnapSpec** (`https://arxiv.org/html/2602.20217v2`, 2026): Combine shallow sub-network drafting with confidence-based double early exiting (stopping draft generation early when confidence drops) or knapsack/Bayesian adaptive layer selection.
- **S2-MoE** (`https://arxiv.org/html/2608.15018v1`, Aug 2026, implemented in `llama.cpp`): Extends self-speculative decoding to edge MoE models via routing-aware adaptive expansion and reuse-aware expert gating (`~2.0x` average, up to `5.3x`).
- **Architectural Caution (Hybrid SSM/Attention Models):** `arXiv:2605.01106` (May 2026, `https://arxiv.org/html/2605.01106v1`) warns that naive layer skipping fails catastrophically on sequential hybrid Mamba/Transformer models when recurrent state layers are skipped ($\alpha$ collapses to `0.019` under mismatched component skipping).

### 1.4 Tree-Structured Verification Masks & Online Cost-Aware Planning
- **SpecInfer** (`https://arxiv.org/html/2305.09781v4`) and **EAGLE-2** (`https://arxiv.org/html/2406.16858v1`): Generalize lower-triangular causal attention into **Tree Attention**, where a flattened 1D sequence of $m$ candidate tree nodes uses a custom $m \times m$ ancestor mask ($\text{mask}(i, j) = 0$ iff node $j$ is an ancestor of node $i$, else $-\infty$) alongside shared prefix KV visibility. EAGLE-2 dynamically expands top-$k$ nodes by cumulative path confidence $V_i = \prod_{t_j \in \text{Path}(\text{root}, t_i)} c_j$ and reranks to a connected top-$m$ verification tree.
- **SpecPilot** (OpenReview ICLR 2027 submission, 2026, `https://openreview.net/pdf/057c3f254f02ff53ff66e861889951a92a676992.pdf`): Proves that **fixed draft budgets routinely regress below 1.0x**. The draft length optimal for math/JSON in `llama.cpp` runs **`0.69x` (31% slower than plain autoregressive decoding)** on prose. SpecPilot introduces a Dinkelbach run-level objective: admit a speculative tree $S$ only if it maximizes $R(S) - \rho \cdot L(S)$, where $\rho = \bar{R}/\bar{L}$ is the EWMA of realized tokens-per-unit-wall-clock-time, calibrated against online per-edge acceptance rates and measured verification latency.

---

## 2. Four Deep Adversarial Self-Q&As on CPU Memory-Bandwidth Bottlenecks

### Adversarial Q1: When does verify-batch GEMM turn speculative decoding from a win into a slowdown on a 2–4 core CPU?

**Short Answer:** Speculative decoding only wins while the verification batch size $m$ remains **at or below the CPU's quantized roofline ridge point $K_{\text{ridge}}$**. On a 2–4 core CPU with DDR4/DDR5, $K_{\text{ridge}}$ is **6 to 16 tokens**—an order of magnitude smaller than a GPU's $K_{\text{ridge}} \approx 64\text{--}256$.

**Quantitative Roofline Derivation:**
Consider a typical KiraOS edge target: **4-core x86-64 (AVX2 + FMA, 3.0 GHz)** or **4-core ARMv8.2 (NEON/dot-prod, 2.4 GHz)** running a **3B–7B model quantized to Q4_0 / Q4_K_M** (`~0.5625 bytes/weight` effective):
- **Effective DRAM bandwidth ($B_{\text{mem}}$):** Dual-channel DDR4-3200 / LPDDR5 gives `25–45 GB/s` sustained across 4 cores (`~15–25 GB/s` on 2 cores).
- **Effective dequantize + FMA compute ($C_{\text{peak}}$):** A single AVX2 core executes 2x 256-bit FMAs/cycle = `16 FP32 FLOPs/cycle` (`48 GFLOP/s` theoretical), but Q4 nibble-unpacking, scale multiplication, and horizontal reduction cap sustained quantized GEMM throughput at **~25–35 GFLOP/s per core**, or **`~100–140 GFLOP/s` across 4 cores** (`~50–70 GFLOP/s` on 2 cores).
- **Ridge Arithmetic Intensity ($I_{\text{ridge}}$):**
  $$I_{\text{ridge}} = \frac{C_{\text{peak}}}{B_{\text{mem}}} \approx \frac{120\text{ GFLOP/s}}{35\text{ GB/s}} \approx 3.43\text{ FLOP/byte}$$
- **Arithmetic Intensity of Verifying $m$ Tokens:** Each weight (`0.5625 B`) participates in $2m$ FLOPs (multiply-add across $m$ batch rows), giving:
  $$I(m) = \frac{2m}{0.5625} \approx 3.56 \cdot m\text{ FLOP/byte}$$

**The Harsh CPU Reality:**
Even at **$m = 1$**, Q4_0 GEMV has $I(1) = 3.56\text{ FLOP/byte}$—already near the ridge point on a 2–4 core CPU without AMX/AVX-512 VNNI! In practice, because L1/L2 cache tiling amortizes dequantization overhead across $m \in [2, 8]$ rows (amortizing weight unpack instructions over a micro-kernel tile of 4–8 columns), `llama.cpp` and empirical CPU profiling show:
- For $m \in [1, 4]$: $T_{\text{verify}}(m) \approx (1.05\text{--}1.35) \cdot T_1$ (mostly memory-bound + unpack-amortized).
- For $m \in [8, 16]$: $T_{\text{verify}}(m) \approx (1.8\text{--}3.2) \cdot T_1$ (compute-bound GEMM dominates).
- For GPU-style EAGLE-2/3 trees ($m = 60$): $T_{\text{verify}}(60) \approx (8\text{--}15) \cdot T_1$, **destroying throughput** unless average accepted length $\tau > 10$, which is impossible on 2–4 core edge models.

**Exact Breakeven Inequality:**
Let $c_{\text{draft}}$ be total draft time per step (in units of single-token target pass $T_1$), $\eta(m) = T_{\text{verify}}(m) / T_1$ be the normalized verify latency, and $\tau(m) = \mathbb{E}[\text{accepted tokens} + 1]$ be expected committed tokens per round. Speedup is:
$$S = \frac{\tau(m)}{c_{\text{draft}} + \eta(m)} > 1 \iff \tau(m) > c_{\text{draft}} + \eta(m)$$
On a 2-core CPU where $\eta(4) \approx 1.35$, even with a fast drafter ($c_{\text{draft}} = 0.45$), you need $\tau(4) > 1.80$ just to break even. If $\alpha < 0.55$ on high-entropy prose, $\tau(4) = \frac{1 - 0.55^5}{1 - 0.55} \approx 2.11$ barely clears `1.17x`, and pushing to $m=8$ ($\eta(8) \approx 2.4$, $c_{\text{draft}} \approx 0.9$) drops speedup to $2.22 / 3.3 = \mathbf{0.67\times}$—matching SpecPilot's observed `0.69x` regression!

---

### Adversarial Q2: On a 2–4 core CPU, when does LayerSkip beat EAGLE-3, and when does EAGLE-3 crush LayerSkip?

**Quantitative Head-to-Head Model:**
Assume a 32-layer target model ($L = 32$, hidden dim $d = 3072$, vocab $V = 32000$–$128000$) on a 4-core CPU:

1. **LayerSkip Self-Speculative Cost (exiting at layer $E$, drafting $K$ tokens, reusing KVQ cache):**
   - **Drafting cost:** $K$ sequential passes through $E$ layers + $K$ passes through the shared `lm_head`. Letting $\lambda_{\text{head}} = T_{\text{head}} / T_1$ (typically `0.04–0.12` on large-vocab models like Llama-3 `V=128k`!):
     $$c_{\text{draft}}^{\text{LS}} = K \cdot \left(\frac{E}{L} + \lambda_{\text{head}}\right)$$
   - **Verification cost (KVQ cache reuse!):** Because layers $0..E-1$ were already computed for the drafted tokens, verification **only executes layers $E..L-1$** on the $K$ drafted tokens (plus 1 full pass on the last accepted token's next state if needed, or $E..L-1$ on $K+1$ tokens):
     $$\eta^{\text{LS}}(K) = \frac{L - E}{L} \cdot \eta_{\text{full}}(K)$$
   - **Total step cost:**
     $$C^{\text{LS}} = K\left(\frac{E}{L} + \lambda_{\text{head}}\right) + \frac{L - E}{L}\eta_{\text{full}}(K)$$
   - **Numerical example ($E = 8, L = 32, K = 4, \lambda_{\text{head}} = 0.06, \eta_{\text{full}}(4) = 1.30$):**
     $$C^{\text{LS}} = 4(0.25 + 0.06) + 0.75(1.30) = 1.24 + 0.975 = 2.215\,T_1$$
     To get `1.5x` speedup, LayerSkip needs $\tau \ge 3.32$ ($\alpha \ge 0.80$). On a **LayerSkip-trained** checkpoint (or structured JSON/code), $\alpha \approx 0.76\text{--}0.85 \implies 1.4\times\text{--}1.8\times$ speedup with **0 B extra model RAM**. On an **unmodified (non-LayerSkip) model** with naive early exit at $E=8$, $\alpha$ collapses to `< 0.25` ($\tau \approx 1.33 \implies 0.60\times$ **slowdown**!). That is why CLaSp-style *non-contiguous* intermediate layer skipping (keeping first 2 + last 2 + selected middle layers, `E_eff = 10–14`) is mandatory for unmodified checkpoints—though non-contiguous skipping forfeits LayerSkip's exact KVQ prefix reuse and must re-run skipped middle layers during verification.

2. **EAGLE-3 Cost (1-layer draft, $3k \to k$ FC, `d2t` pruned head, full $L$-layer verify):**
   - **Drafting cost:** $K$ passes through 1 layer (`1/32 = 0.031`) + `d2t` pruned `lm_head` (`~0.015`): $c_{\text{draft}}^{\text{E3}} \approx 4 \times 0.05 = 0.20\,T_1$.
   - **Verification cost:** Must run **all $L=32$ layers** ($\eta_{\text{full}}(4) = 1.30\,T_1$).
   - **Total step cost:** $C^{\text{E3}} \approx 1.50\,T_1$, with $\alpha \approx 0.85\text{--}0.90 \implies \tau \approx 3.6\text{--}4.1 \implies \mathbf{2.4\times\text{--}2.7\times}$ speedup!

**Verdict:**
- **EAGLE-3 wins on raw speed (`2.2x–2.7x` vs `1.3x–1.8x`)** whenever a target-matched EAGLE-3 checkpoint exists *and* the device has `150–400 MiB` of spare RAM + L3 cache headroom.
- **LayerSkip / CLaSp (`U2`) wins on RAM, portability, and OS-daemon constraints:** `0 B` extra weight RAM, works when no EAGLE-3 checkpoint exists for a custom/quantized GGUF, eliminates dual-model page-cache eviction on 4–8 GiB RAM edge devices, and saves `(E/L)` of verification bandwidth via KVQ reuse. On `V=128k` vocabularies, however, `U2` **must** cap $K \le 4$ or use a top-256/shortlist LM head probe during drafting, otherwise $K \cdot \lambda_{\text{head}}$ eats the entire early-exit savings!

---

### Adversarial Q3: How do KV-cache bandwidth and rollback thrashing bottleneck tree verification on CPU at long context ($L_{\text{ctx}} \ge 4096$)?

**The Hidden Attention-Bandwidth Trap:**
During single-token AR decoding at context length $L_{\text{ctx}}$, each layer streams:
- **Weights:** $W_{\text{layer}}$ (constant in $L_{\text{ctx}}$)
- **KV Cache:** $2 \cdot L_{\text{ctx}} \cdot n_{\text{kv}} \cdot d_{\text{head}} \cdot b_{\text{kv}}$ bytes.

For a 3B GQA model (`n_kv = 8, d_head = 128, FP16 -> 2 B/elem`), each layer's KV cache is `4 KiB/token`. Across 28 layers, at `L_ctx = 8192`, the KV cache is **`896 MiB`**—comparable to half the entire Q4_0 model weight footprint (`~1.7 GiB`)!
When verifying a tree of $m$ candidate nodes:
1. **Attention Reads Scale With Tree Size Unless Tiled:** A naive row-by-row CPU attention kernel re-reads the entire `896 MiB` KV cache $m$ times if $Q$ is not tiled in L2/L3 across all $m$ tree nodes simultaneously. Even with FlashAttention-style $Q$-tiling (loading $K, V$ once per block for all $m$ queries), the **attention score GEMM** ($m \times L_{\text{ctx}} \times d_{\text{head}}$) scales linearly with $m$, and each tree node writes a speculative $(K, V)$ slot.
2. **Rollback Thrashing (SubTernary's Empirical Finding):** If speculative KV entries are appended directly into a fragmented/paged KV structure and then copied/freed on rejection, `llama.cpp` spent **`24.69 ms` per rollback at `L=8192`**, flipping speculative decoding from a speedup to a **47% slowdown** (`0.295 t/s` vs `0.556 t/s` AR).
3. **Tree Compaction on Partial Acceptance:** When a tree of $m$ nodes is verified and a path of length $a \le d_{\text{max}}$ is accepted (non-contiguous node indices in the flattened tree buffer, e.g., nodes `{0, 2, 5}`), only those $a$ KV entries may be committed into `[t, t + a)`. Copying scattered KV slots across 32 layers inside the main KV buffer is expensive unless speculative KV writes are **isolated in a contiguous `m`-slot transactional scratchpad** and only the $a$ winning slots are committed in-place at `kv_len` (followed by an $O(1)$ scratchpad pointer reset `scratch_len = 0`).

---

### Adversarial Q4: When does a tree verification mask actually beat a simple chain on a 2–4 core CPU?

**Tree vs. Chain Math Under Non-Flat CPU Verify Cost:**
Suppose a chain of length $K=4$ has per-token acceptance $\alpha = 0.65$:
$$\tau_{\text{chain}}(4) = 1 + 0.65 + 0.65^2 + 0.65^3 + 0.65^4 \approx 2.52\text{ tokens}$$
Now consider a **bounded binary-fork tree** with the same node budget $m = 6$ (e.g., depth 3 with 2 branches at depth 1 and 2 branches at depth 2): if the second-best draft token at depth 1 captures an extra $\alpha_2 = 0.15$ probability mass, expected accepted tokens at depth 1 jumps from $0.65$ to $0.80$, raising $\tau_{\text{tree}}(6)$ to `~2.85` tokens—a `+13%` yield gain.

**When Tree Attention Loses on 2–4 Cores:**
1. **Drafting Cost Multiplies With Width:** In LayerSkip (unlike Medusa/DFlash), expanding $W=2$ branches at depth $d$ requires running layers $0..E-1$ on **2 tokens** at depth $d+1$. While those 2 tokens can be batched in GEMM, total FLOPs still double for that draft layer.
2. **Verify Cost Is Steep Above $m=8$:** Moving from $m=4$ (chain) to $m=16$ (wide tree) on 2 cores increases $\eta(m)$ from `~1.30` to `~2.90`. Unless $\tau$ rises by $> 2.2\times$ (impossible when depth is capped at 4), wide trees **lose** to short chains.
3. **The Optimal CPU Regime:** Tree verification on 2–4 core CPUs only wins in a **narrow sweet spot**:
   - **Bounded node budget:** $m \le 8$ (hard cap `KIRA_LSS_MAX_NODES = 16` for 4–8 core AVX-512/AMX machines, adaptive default $m \le 6$ on 2–4 cores).
   - **Conditional branching only on uncertainty:** Fork a second child ($W=2$) at depth $d$ **only** when top-1 draft probability $p_1 \in [0.35, 0.72]$ and $p_2 \ge 0.15$. If $p_1 > 0.72$, keep a pure chain ($W=1$); if $p_1 < 0.35$, **early-stop drafting** (Kangaroo double early exit) rather than wasting compute on a low-probability tree!
   - **Dinkelbach Gate (SpecPilot):** Continuously track realized throughput $\rho = \bar{R}/\bar{L}$ (tokens per microsecond) via EWMA. If speculative rounds fall below plain AR rate $\rho_{\text{ar}}$, automatically throttle $K \to 0$ (bypass speculation for $N_{\text{cooldown}}$ tokens) so worst-case prose never regresses to `0.69x`.

---

## 3. Clean-Room C11 Design Proposal: `U2` (`Kira-LayerSkipSpec`)

### 3.1 Architectural Overview
`Kira-LayerSkipSpec` (`kira_layerskip_spec.h` / `kira_layerskip_spec.c`) is a **zero-allocation, zero-BSS, pure C11** control plane and sampler for self-speculative early-exit decoding with bounded tree-attention verification. It is completely decoupled from any specific tensor backend (works over `kira-ai`'s existing GGUF/GGML-free CPU kernels) via a clean data-oriented state machine:

1. **Zero Draft-Model RAM:** Uses layers `0..E-1` of the loaded target model as the drafter and layers `E..L-1` as the verifier (contiguous LayerSkip mode with KVQ reuse) **or** a CLaSp-style layer-skip bitmask `uint64_t skip_mask` (up to 64 layers) for unmodified non-LayerSkip checkpoints.
2. **Transactional KVQ Scratchpad Coordinator:** Tracks committed prefix length `kv_committed`, speculative scratchpad slot mapping (`uint8_t slot_to_node[16]`), and exit-layer activation checkpoint (`exit_layer_id`), enabling $O(1)$ rollback and minimal in-place commit of only the winning path's $a$ KV entries.
3. **Bitmask Tree-Attention Encoder (`uint16_t`):** Represents any bounded draft tree of up to `16` nodes as a 16-entry array of `uint16_t ancestor_mask[16]`, where bit `j` of `ancestor_mask[i]` is `1` iff node `j` is an ancestor of (or equal to) node `i`. The attention kernel checks `(ancestor_mask[q] >> k) & 1u` in 1 CPU cycle—zero dynamic mask allocation, fits in 32 bytes (half a cache line!).
4. **Dinkelbach + Kangaroo Adaptive Controller:**
   - **Inner loop (per draft step):** Stops expanding a branch if cumulative path confidence $V_i < \theta_{\text{stop}}$, and only forks width-2 if $p_1 \in [\theta_{\text{fork\_lo}}, \theta_{\text{fork\_hi}}]$ and $p_2 \ge \theta_{\text{p2\_min}}$.
   - **Outer loop (per verify round):** Updates EWMA realized rate $\rho = \bar{R}/\bar{L}$ (`us` wall-clock via caller-supplied monotonic timestamp) and acceptance rate $\bar{\alpha}$. Dynamically adjusts target draft budget $m \in [0, 16]$ and exit layer $E \in [E_{\min}, E_{\max}]$. When $\rho < \rho_{\text{ar}} \cdot 0.98$, triggers a cooldown bypass ($m=0$) so high-entropy prose runs at `1.00x` instead of `0.69x`.
5. **Exact Lossless Tree Residual Rejection Sampler:** Implements exact Leviathan / SpecInfer / EAGLE tree verification using caller-owned SplitMix64/Xoshiro PRNG state (`uint64_t rng_state`)—no `rand()`, no global mutable state (`0 B` BSS). Walks the tree from root (`node 0`): at each node, tests $u \le \min(1, p_{\text{target}}(x) / q_{\text{draft}}(x))$; if rejected among siblings, adjusts residual target distribution $p' \leftarrow \text{norm}(\max(0, p_{\text{target}} - q_{\text{draft}}))$ across remaining siblings or samples the exact corrected token and halts.

### 3.2 Exact C11 Struct Layouts (`0 B` BSS, Cache-Line Aligned)

```c
#ifndef KIRA_LAYERSKIP_SPEC_H
#define KIRA_LAYERSKIP_SPEC_H

#include <stdint.h>
#include <stddef.h>

#define KIRA_LSS_MAX_NODES      16u   /* Hard CPU roofline cap (fits in uint16_t mask) */
#define KIRA_LSS_MAX_DEPTH       6u   /* Max speculative lookahead depth */
#define KIRA_LSS_MAX_LAYERS     64u   /* Bitmask capacity for skip_mask */
#define KIRA_LSS_MODE_CONTIG     0u   /* LayerSkip contiguous [0..E-1] + KVQ reuse */
#define KIRA_LSS_MODE_CLASP      1u   /* CLaSp arbitrary skip_mask (unmodified models) */

/* 1. Immutable / tunable configuration (48 bytes, 8-byte aligned) */
typedef struct kira_lss_cfg {
    uint16_t n_layers;          /* Total target transformer layers L (<= 64) */
    uint16_t exit_layer_init;   /* Initial early-exit layer E (e.g., L/4) */
    uint16_t exit_layer_min;    /* Lower bound for adaptive E */
    uint16_t exit_layer_max;    /* Upper bound for adaptive E */
    uint8_t  mode;              /* KIRA_LSS_MODE_CONTIG or KIRA_LSS_MODE_CLASP */
    uint8_t  max_nodes;         /* Runtime node budget <= 16 (default 6 on 2-4 cores) */
    uint8_t  max_depth;         /* Runtime depth budget <= 6 (default 4) */
    uint8_t  cooldown_steps;    /* Bypass rounds when spec rate < AR rate (default 8) */
    float    stop_path_prob;    /* Kangaroo cutoff: halt expansion if path_prob < this */
    float    fork_p1_lo;        /* Fork width-2 only if p1 in [fork_p1_lo, fork_p1_hi] */
    float    fork_p1_hi;        /* Default 0.72f */
    float    fork_p2_min;       /* Minimum 2nd-best prob to justify branching (0.15f) */
    float    ewma_alpha;        /* Realized rate smoothing factor (default 0.0625f = 1/16) */
    float    ar_guard_ratio;    /* Bypass if rho_spec < rho_ar * ar_guard_ratio (0.98f) */
    uint32_t _pad0;             /* Explicit padding to 48 bytes */
} kira_lss_cfg_t;

/* 2. Bounded Draft Tree & Bitmask Attention Descriptor (256 bytes, 8-byte aligned) */
typedef struct kira_lss_tree {
    int32_t  token_id[KIRA_LSS_MAX_NODES];      /* 64 B: Drafted token IDs (node 0 = root) */
    float    draft_prob[KIRA_LSS_MAX_NODES];    /* 64 B: Draft conditional prob q(tok | parent) */
    float    path_prob[KIRA_LSS_MAX_NODES];     /* 64 B: Cumulative calibrated path prob V_i */
    uint16_t ancestor_mask[KIRA_LSS_MAX_NODES]; /* 32 B: Bit j=1 iff node j is ancestor of i */
    uint8_t  parent_idx[KIRA_LSS_MAX_NODES];    /* 16 B: Parent node index (0xFF for root) */
    uint8_t  depth[KIRA_LSS_MAX_NODES];         /* 16 B: Depth from root (0..KIRA_LSS_MAX_DEPTH) */
    /* Total so far = 256 B; keep counts in ctrl or separate header if exact 256B desired */
} kira_lss_tree_t;

/* 3. Transactional KVQ Scratchpad State (32 bytes, 8-byte aligned) */
typedef struct kira_lss_kvq_txn {
    uint32_t kv_committed;      /* Verified prefix length t in main KV cache */
    uint32_t scratch_base;      /* Start offset of contiguous 16-slot scratchpad */
    uint16_t exit_layer_active; /* Layer E where exit-query state was cached */
    uint8_t  scratch_used;      /* Active speculative slots written (<= 16) */
    uint8_t  kvq_valid;         /* 1 if layers [0..E-1] KV & exit-Q can be reused */
    uint8_t  commit_map[KIRA_LSS_MAX_NODES]; /* Winning node indices to compact in-place */
    uint8_t  commit_count;      /* Number of accepted nodes (a <= max_depth) */
    uint8_t  _pad1[3];
} kira_lss_kvq_txn_t;

/* 4. Main Controller State (Caller-owned, 0 B BSS, ~384 bytes total) */
typedef struct kira_lss_ctrl {
    kira_lss_cfg_t     cfg;             /*  48 B */
    kira_lss_tree_t    tree;            /* 256 B */
    kira_lss_kvq_txn_t txn;             /*  32 B */
    uint64_t           skip_mask;       /*   8 B: Bit l=1 => skip layer l during draft */
    uint64_t           rng_state;       /*   8 B: Caller-seeded deterministic PRNG */
    float              ewma_tokens;     /*   4 B: Realized accepted+bonus tokens R_bar */
    float              ewma_us;         /*   4 B: Realized step latency L_bar (microseconds) */
    float              ewma_ar_rate;    /*   4 B: Baseline AR tokens/us (rho_ar) */
    float              ewma_accept;     /*   4 B: Running token acceptance alpha_bar */
    uint16_t           cur_exit_layer;  /*   2 B: Active exit layer E */
    uint8_t            cur_node_budget; /*   1 B: Active adaptive node budget m */
    uint8_t            node_count;      /*   1 B: Populated nodes in tree (<= 16) */
    uint8_t            cooldown_rem;    /*   1 B: Remaining AR-only bypass steps */
    uint8_t            _pad2[3];        /*   3 B: Align to 8 bytes -> 376 B total */
} kira_lss_ctrl_t;

/* 5. Verification Outcome (32 bytes) */
typedef struct kira_lss_result {
    int32_t  out_tokens[KIRA_LSS_MAX_DEPTH + 1u]; /* Up to max_depth accepted + 1 bonus/corr */
    uint8_t  n_out;                               /* Total emitted tokens (1 .. max_depth+1) */
    uint8_t  n_accepted;                          /* Draft tokens accepted (0 .. max_depth) */
    uint8_t  accepted_nodes[KIRA_LSS_MAX_DEPTH];  /* Tree node indices for KV compaction */
    uint8_t  _pad3;
} kira_lss_result_t;

#endif /* KIRA_LAYERSKIP_SPEC_H */
```

### 3.3 Core C11 API Surface & `.text` Budget (`<= 4.0 KiB`)

All functions operate strictly on caller-owned `kira_lss_ctrl_t` and flat `const float *` probability/logit slices (no `malloc`, no `static` mutable arrays, no `libpthread`, only `<stdint.h>`, `<stddef.h>`, `<math.h>`):

| Function | Responsibility | Est. `.text` (`-Os`/`-O2`, x86-64/ARM64) |
| :--- | :--- | :--- |
| `kira_lss_init(ctrl, cfg, seed)` | Validates bounds (`n_layers <= 64`, `max_nodes <= 16`), initializes `skip_mask` and EWMA priors | `~320 B` |
| `kira_lss_begin_round(ctrl, kv_pos)` | Checks `cooldown_rem`; resets `txn` in $O(1)$ (`scratch_used = 0`), sets root `node 0` and `ancestor_mask[0] = 1u` | `~240 B` |
| `kira_lss_expand_node(ctrl, parent, tok1, p1, tok2, p2)` | Applies Kangaroo cutoff + uncertainty fork gate; inserts 1 or 2 child nodes, sets `ancestor_mask[c] = ancestor_mask[parent] \| (1u << c)` | `~480 B` |
| `kira_lss_verify_tree(ctrl, target_probs_flat, vocab_size, greedy, out)` | Lossless tree rejection sampler: walks children of active node, handles sibling residual adjustment $\max(0, p - q)$ using `rng_state`, writes `out->out_tokens` and `txn.commit_map` | `~1,350 B` |
| `kira_lss_commit_and_adapt(ctrl, res, step_us, is_ar_step)` | Updates Dinkelbach $\rho = \bar{R}/\bar{L}$ EWMA, adapts `cur_node_budget` and `cur_exit_layer`, sets `cooldown_rem` if $\rho < \rho_{\text{ar}} \cdot \text{guard}$, updates `txn.kv_committed += res->n_accepted` | `~680 B` |
| `kira_lss_clasp_update_mask(ctrl, layer_cos_sim, n_layers, n_skip)` | Lightweight $O(L \log L)$ / greedy-DP skip-mask updater from per-layer cosine similarities of the last verified token (CLaSp mode) | `~520 B` |
| **Total Estimated `.text`** | **Full `U2` controller + tree attention mask + lossless sampler** | **`~3,590 B` (`3.51 KiB <= 4.0 KiB`)** |
| **Static `.bss` / `.data`** | **Zero global mutable state** | **`0 B`** |

### 3.4 Execution Flow Integration with `kira-ai` Forward Pass
1. **Prefill / AR Warmup:** Run 2–4 plain AR tokens to seed `ewma_ar_rate` ($\rho_{\text{ar}}$) and (in `CLASP` mode) capture initial layer cosine similarities.
2. **Self-Drafting Loop (Layers `0..E-1`):**
   - Call `kira_lss_begin_round(&ctrl, kv_len)`. If `ctrl.cooldown_rem > 0`, skip drafting and run 1 AR token.
   - For depth `d = 0 .. cur_depth - 1`, run layers `0..E-1` (writing KV to `scratch_base + node_idx` and saving layer `E-1` output activation for `node_idx` into caller's `m * d_model` exit-Q buffer).
   - Project through shared `lm_head` (top-2 tokens + probabilities `p1, p2`) and call `kira_lss_expand_node(...)`. Stop early when no nodes remain active or `node_count == cur_node_budget`.
3. **Tree Verification (Layers `E..L-1` in `CONTIG` mode, or `0..L-1` in `CLASP` mode):**
   - Execute a single batched forward pass over the `node_count` nodes using `(ctrl.tree.ancestor_mask[q] >> k) & 1u` for intra-tree attention and full causal visibility to `[0, kv_committed)`.
   - In `CONTIG` mode, layers `0..E-1` are **completely skipped during verification**—the batched pass starts directly at layer `E` from the cached exit-Q activations!
4. **Acceptance & $O(1)$ Transactional Commit:**
   - Call `kira_lss_verify_tree(...)` to obtain `out_tokens[0..n_out-1]` and `accepted_nodes[0..n_accepted-1]`.
   - Compact only the `n_accepted` winning KV slots from `scratch_base + accepted_nodes[i]` into `kv_committed + i`, then reset `scratch_used = 0`.
   - Call `kira_lss_commit_and_adapt(...)` with monotonic elapsed `step_us`.

---

## 4. Honest Failure Modes & Guardrails

1. **Unmodified (Non-LayerSkip) Models in Contiguous Early-Exit Mode:**
   - *Failure:* Standard Llama/Qwen/Gemma checkpoints concentrate unembedding alignment in the final 2–4 layers. Exiting at $E = L/4$ without LayerSkip training yields $\alpha < 0.20$, causing net slowdown.
   - *Guardrail:* Default unmodified GGUFs to `KIRA_LSS_MODE_CLASP` (keeping first 2 and final 2 layers active, skipping redundant middle layers via `skip_mask`) and let the Dinkelbach controller auto-bypass (`cooldown_rem`) if $\bar{\alpha} < 0.45$.
2. **Large-Vocabulary `lm_head` Bottleneck (`V >= 128,000`):**
   - *Failure:* Models like Llama-3 (`V=128,256`) and Qwen-3 (`V=151,936`) spend `8%–14%` of single-token CPU time in the final `d_model x V` projection. Running `lm_head` $K=6$ times during drafting eats `0.5–0.8 T_1` even if layers `0..E-1` are cheap.
   - *Guardrail:* Cap `cur_node_budget <= 4` when `vocab_size > 65536` unless `kira-ai` supplies a quantized shortlist/top-k head; Dinkelbach wall-clock timing automatically accounts for `lm_head` latency in `step_us`.
3. **High-Entropy / Creative Prose Collapse:**
   - *Failure:* Fixed speculation lengths regress to `0.69x` on open-ended prose (SpecPilot, 2026) because acceptance drops while draft + verify overhead remains paid.
   - *Guardrail:* Mandatory Dinkelbach guard (`rho_spec < 0.98 * rho_ar` triggers `cooldown_steps` of pure AR decoding) + Kangaroo per-step probability cutoff (`stop_path_prob`).
4. **Hybrid SSM / Recurrent-Attention Architectures (e.g., Mamba-Transformer / Jamba / Zamba):**
   - *Failure:* As demonstrated in `arXiv:2605.01106` (May 2026), skipping recurrent state-space layers corrupts hidden state evolution ($\alpha \approx 0.019$) and breaks transactional KV rollback because recurrent states are overwritten in-place.
   - *Guardrail:* `kira_lss_init` must reject hybrid SSM models unless the caller explicitly snapshots recurrent state per branch and locks SSM layers out of `skip_mask`.
5. **Long-Context Attention Saturation ($L_{\text{ctx}} \ge 8192$ on 2–4 Cores):**
   - *Failure:* Once KV-cache bandwidth exceeds weight bandwidth, verifying $m > 4$ nodes multiplies attention scans and L3 cache thrashing.
   - *Guardrail:* Enforce transactional contiguous scratchpad compaction (zero `malloc`/page-table churn) and scale `cur_node_budget` down linearly (`max_nodes = 4` at `L_ctx >= 4096`, `max_nodes = 2` at `L_ctx >= 12288`).
6. **Exit-Q Activation Buffer Footprint & Numerical Drift:**
   - *Failure:* Caching `m` exit-layer activations in FP32 costs `m * d_model * 4 B` (e.g., `16 * 4096 * 4 = 256 KiB`—negligible RAM, fits in L2 cache, so **not** a RAM blocker, but batched GEMM vs single-token GEMV floating-point accumulation order can cause occasional argmax flips in greedy mode near tied logits).
   - *Guardrail:* Document exact bit-level equivalence only up to FP32/Q4 GEMM rounding tolerance (identical to `llama.cpp`'s documented CPU/backend sampling behavior); in stochastic mode, exact rejection sampling preserves the target distribution.

---

## 5. Verified Source URLs (Verbatim)

1. `llama.cpp` Speculative Decoding Documentation (EAGLE-3, DFlash/DFlash2/DSpark/LiliCorr, n-gram modes):
   `https://github.com/ggml-org/llama.cpp/blob/master/docs/speculative.md`
2. `llama.cpp` Discussion #15902 — Support Eagle-3 Speculative Decoding:
   `https://github.com/ggml-org/llama.cpp/discussions/15902`
3. `llama.cpp` Discussion #10787 — LayerSkip / Self-Speculative Decoding Feasibility & KV Cache Reuse:
   `https://github.com/ggml-org/llama.cpp/discussions/10787`
4. `llama.cpp` Issue #21453 — Speculative Decoding for Low-Latency CPU Inference:
   `https://github.com/ggml-org/llama.cpp/issues/21453`
5. EAGLE-3: Scaling up Inference Acceleration of Large Language Models via Training-Time Test (Li et al., 2025):
   `https://arxiv.org/abs/2503.01840`
   `https://arxiv.org/pdf/2503.01840`
6. EAGLE-2: Faster Inference of Language Models with Dynamic Draft Trees (Li et al., 2024):
   `https://arxiv.org/html/2406.16858v1`
7. SpecInfer: Accelerating Large Language Model Serving with Tree-based Speculative Inference and Verification (Miao et al., 2024):
   `https://arxiv.org/html/2305.09781v4`
8. LayerSkip: Enabling Early Exit Inference and Self-Speculative Decoding (Elhoushi et al., Meta, ACL 2024):
   `https://arxiv.org/abs/2404.16710`
   `https://aclanthology.org/2024.acl-long.681.pdf`
9. CLaSp: In-Context Layer Skip for Self-Speculative Decoding (Chen et al., ACL 2025):
   `https://arxiv.org/abs/2505.24196`
   `https://aclanthology.org/2025.acl-long.1525.pdf`
10. Kangaroo: Lossless Self-Speculative Decoding via Double Early Exiting (Liu et al., 2024):
    `https://arxiv.org/abs/2404.18911`
11. SWIFT: On-the-Fly Self-Speculative Decoding for LLM Inference Acceleration (Xia et al., 2024):
    `https://arxiv.org/abs/2410.06916`
12. SubTernary: Accelerating CPU Speculative Decoding via Unified Graph Execution and Transactional KV Isolation (Yuan, NeurIPS 2026 ML for Systems Workshop):
    `https://arxiv.org/abs/2610.28671`
    `https://arxiv.org/pdf/2610.28671`
13. SpecPilot: Guiding Speculation with Online Adaptive Cost Prediction (OpenReview, 2026):
    `https://openreview.net/pdf/057c3f254f02ff53ff66e861889951a92a676992.pdf`
14. S2-MoE: Enabling Efficient Self-Speculative Decoding for Mixture-of-Experts on Edge Devices (2026, `llama.cpp`):
    `https://arxiv.org/html/2608.15018v1`
15. Component-Aware Self-Speculative Decoding in Hybrid Language Models (May 2026):
    `https://arxiv.org/html/2605.01106v1`
16. KnapSpec: Self-Speculative Decoding via Adaptive Layer Selection as a Knapsack Problem (2026):
    `https://arxiv.org/html/2602.20217v2`


---

<!-- Researcher U3 -->
# KiraOS AI Intelligence Research U3 — Cycle 14
## KV-Cache Compression & Hybrid Linear/SSM Attention: DeepSeek MLA Latent KV & Sliding-Window / Mamba-2 / Gated DeltaNet Unified State

- **Researcher Role**: AI Intelligence Researcher U3 (Cycle 14)
- **Target Subsystem**: `kira-ai` (KiraOS v0.1.0-alpha, pure C11, `libm.so.6` + `libc.so.6` only)
- **Date**: 2026-12-12
- **Scope Boundary (Non-Duplication)**: Existing `kira-ai` already provides `kira_kvcache.c` (standard KV), `kira_paged_kv_quant.c` (paged quantized KV), `kira_radix_sink_kv.c` (Cycle 12 `S3` radix prefix + attention sinks), `kira_turbo_kv.c` (Cycle 13 `T2` TurboQuant FWHT+3-bit+QJL), and `kira_ssm_mamba.c` (SSM/Mamba-2 step kernels). Proposal **`U3` (`Kira-LatentKV`)** composes with them and adds the missing unified hybrid memory ring (MLA compressed latent KV + interleaved SWA + recurrent SSM/GDN state) with Copy-on-Write (CoW) snapshots and micro-replay rollback.

---

## 1. Live 2025/2026 Research Synthesis (`llama.cpp` / GGUF & Hybrid Memory Architectures)

### 1.1 DeepSeek MLA (Multi-Head Latent Attention) & Matrix Absorption in CPU Inference

In DeepSeek-V2, DeepSeek-V3, and DeepSeek-R1 (and 2026 derivatives such as DeepSeek-V4 / GLM-4.7-Lite / Kanana-2 supported in `llama.cpp/src/models/deepseek2.cpp`), Multi-Head Latent Attention replaces per-head K/V caching with a low-rank joint latent vector $c_t^{KV} \in \mathbb{R}^{d_c}$ plus a decoupled, head-shared rotary key $k_t^R \in \mathbb{R}^{d_R}$:

$$c_t^{KV} = W^{DKV} h_t \quad (d_c = 512), \qquad k_t^R = \mathrm{RoPE}(W^{KR} h_t) \quad (d_R = 64)$$

- **Cache Footprint Compression**: For DeepSeek-V3 (61 layers, $H_q = 128$, $d_{\text{nope}} = 128$, $d_R = 64$, $d_v = 128$), naive decompressed MHA caching stores $128 \times (192 + 128) = 40{,}960$ scalars/token/layer (81.92 KiB/token/layer in FP16), whereas MLA caches only $d_c + d_R = 512 + 64 = 576$ scalars/token/layer (1.152 KiB/token/layer in FP16 — a **71.1x / 98.6% reduction** over naive decompressed K+V, or **56.9x** over $2 \times 128 \times 128 = 32{,}768$ standard MHA, and **93.3%** vs. DeepSeek-67B GQA). Across all 61 layers in FP16, DeepSeek-V3's total KV cache is only **68.6 KiB/token** — roughly half of Llama-3 8B's 128 KiB/token.
- **Matrix Absorption Mechanics**: Instead of explicitly decompressing $k_t^C = W^{UK} c_t^{KV}$ and $v_t = W^{UV} c_t^{KV}$ for every cached token $t \in [1..L]$ (which would materialize tensors $128\times$ wider than $c_t^{KV}$), associativity absorbs the up-projections into the query and output sides:
  1. **K-Absorption**: $(q_t^C)^\top (W^{UK} c_j^{KV}) = \big((W^{UK})^\top q_t^C\big)^\top c_j^{KV}$. The absorbed query $\tilde{q}_t^C \in \mathbb{R}^{H_q \times d_c}$ dots directly against the cached $c_j^{KV}$ (`L x 512`).
  2. **V-Absorption**: $o_t = \sum_j \alpha_{t,j} (W^{UV} c_j^{KV}) = W^{UV} \big(\sum_j \alpha_{t,j} c_j^{KV}\big)$. The attention-weighted sum stays in the 512-dim latent space, and $W^{UV}$ is applied once per query token before $W^O$.
  3. **Move Elision**: Attention logits are computed as the sum of two partial dot products — $\mathrm{RoPE}(q_t^R) \cdot (k_j^R)^\top + \tilde{q}_t^C \cdot (c_j^{KV})^\top$ — avoiding memory-heavy concatenation of 192-dim Q/K buffers.
- **`llama.cpp` GGUF Implementation (`src/models/deepseek2.cpp` & `src/llama-kv-cache.cpp`)**:
  - Modern GGUF files store split per-head absorption weights `layer.wk_b` (`{n_embd_head_qk_nope, kv_lora_rank, n_head}`, i.e. `[128, 512, 128]`) and `layer.wv_b` (`{kv_lora_rank, n_embd_head_v_mla, n_head}`, i.e. `[512, 128, 128]`) whenever `hparams.is_mla()` is true, replacing the legacy unsplit `wkv_b` tensor.
  - Because `c_KV` serves as both the content key and the compressed value, `llama_kv_cache` adapts via `hparams.is_mla()` so the single latent vector is stored without duplicating V.
  - In `ik_llama.cpp` (PR #277 / FlashMLA CPU fast path), CPU token generation relaxes thread-divisibility constraints on `wk_b`/`wv_b` heads and falls back to naive decompression if `wkv_b` is absent, highlighting a core CPU constraint: pre-multiplying $(W^{UQ})^\top W^{UK}$ or $W^O W^{UV}$ into monolithic matrices is counterproductive on CPU because it destroys low-rank structure (`1536 x 512` and `5120 x 512` per head); sequential small per-head projections are faster and cache-friendlier.

### 1.2 Hybrid Transformer + Sliding-Window (`llama_kv_cache_iswa`) & Mixed-Precision SWA

In `llama.cpp` (as of late 2026), memory management is factored behind the `llama_memory_i` interface with four core implementations:
1. `llama_kv_cache` — standard full attention (LLaMA, Qwen, Mistral, MLA via `is_mla()`).
2. `llama_kv_cache_iswa` — Interleaved Sliding-Window Attention (Gemma 2/3/4, Phi-3, Qwen3 SWA variants), which splits storage into two distinct sub-caches: a **non-SWA (global)** cache sized to `n_ctx` (e.g., 5 global layers at 262,144 cells in Gemma 4 26B-A4B) and a **bounded SWA ring** cache sized to `n_swa + n_ubatch` (e.g., 25 SWA layers at 4,608 cells with window 1,024).
3. `llama_memory_recurrent` — pure SSM/linear-attention models (Mamba, Mamba-2, RWKV-6/7, FalconMamba).
4. `llama_memory_hybrid` / `llama_memory_hybrid_iswa` / `llama_memory_hybrid_idx` — hybrid attention + recurrent architectures (Jamba, Granite Hybrid, BailingMoeV2, Qwen3-Next, Qwen3.5, Qwen3.6, Qwen3.8-Flash-Next / `qwen4exp`).

- **2026 Mixed-Precision SWA Milestone (`llama.cpp` PR #32240, Nov 2026)**: Added `--cache-type-k-swa` and `--cache-type-v-swa` to decouple quantization between global and SWA layers. Because SWA rings are bounded in length while global layers grow linearly with `n_ctx`, quantizing global KV to `q8_0` while keeping bounded SWA at `f16` reduced Gemma 3 270M (32K ctx) KV memory by **40.5%** (111.00 MiB all-`f16` $\rightarrow$ 66.00 MiB mixed, only ~7 MiB above 58.97 MiB all-`q8_0`) while preserving local-window numerical fidelity.

### 1.3 Hybrid Attention + Mamba-2 / Gated DeltaNet (`llama_memory_hybrid`) Checkpointing & Rollback

Hybrid recurrent models (e.g., Qwen3.5-4B with 24 Gated DeltaNet layers + 8 full-attention layers, or Qwen3.6-27B / Qwen3.8-Flash-Next) expose a fundamental asymmetry in `llama_memory_hybrid`:
- **Attention KV** can be partially truncated (`seq_rm(seq_id, p0, p1)`) in $O(1)$ metadata updates.
- **Recurrent State** ($r_l$ short-convolution history + $s_l$ SSM/GDN matrix state $[S_k, S_v, H_v]$ + optional $p_l$ PLE conv state) is **non-invertible** — once token $t$ updates $S_t = \alpha_t S_{t-1} + \beta_t (v_t - S_{t-1} k_t) k_t^\top$, you cannot subtract token $t$ cleanly without numerical drift or a saved prior state.

Live 2026 `llama.cpp` production bugs and breakthroughs illuminate the exact design space:
1. **Whole-State Checkpoints (`#16382`, `#22384`, `#25913`, `#27813`)**:
   - Multi-turn prefix reuse on hybrid models relies on context checkpoints (`--ctx-checkpoints`), because `seq_rm` cannot rewind arbitrary prefixes.
   - `llama_memory_hybrid::seq_pos_min` returns `max(mem_attn->seq_pos_min, mem_recr->seq_pos_min)`. Because recurrent cells retain their newest `pos`, `seq_pos_min` equals the full sequence length, which broke SWA-style `cur.pos_min < pos_min_thold` checkpoint matching (`#22384`) and forced 12K-token full re-prefills (~11 s) until fixed to match `cur.pos_max <= pos_next` (dropping Turn-2 prefill to 31 tokens / 115 ms).
   - Each checkpoint serializes the full recurrent state, creating a **~125 MB fixed floor per state** regardless of sequence length (measured in `#25913`/`#27813`: 316 MB state + 499 MB for 3 checkpoints at 5,899 tokens).
2. **Speculative Rollback Failures (`#28019`, `#28425`)**:
   - Historically, `llama_memory_recurrent` supported short speculative rollback by allocating `(1 + n_rs_seq)` full snapshot planes of `r_l` and `s_l` per sequence (`n_rows = mem_size * (1 + n_rs_seq)`).
   - Outside speculative decoding (`--spec-type none`), `n_rs_seq == 0`, causing `llama_memory_hybrid::seq_rm()` to return `false` on partial trims; unchecked callers desynchronized `n_past` and triggered GPU page faults (`#28425`).
   - Multi-subsystem models (`qwen4exp`, `#28019`) with extra per-row state (PLE conv `p_l` + QSA indexer `mem_idx`) suffered silent state corruption (logit diff `9.25` at pos 16) whenever rollback planes or `state_write` omitted secondary recurrent tensors.
3. **December 2026 Breakthrough — Input-Log Micro-Replay (`llama.cpp` PR #31669, `GDN: use replay instead of rollback`, commit `d35dc4d`)**:
   - Instead of allocating `(1 + n_rs_seq)` full copies of the massive `s_l` state matrix, `rs_replay` keeps **exactly 1 base state row** (`n_rows = mem_size`) and stores only the lightweight per-token GDN inputs for `n_pend = n_rs_seq + 1` uncommitted tokens in `spk_l` (`n_k * n_pend`), `spv_l` (`n_v * n_pend`), `spgb_l` (`n_gb * 2 * n_pend`), plus an extended conv window `r_l` of width `d_conv - 1 + n_pend`.
   - On speculative rejection of `rollback` tokens, `seq_rm` performs an **$O(1)$ integer decrement** (`cell.rs_pend -= rollback; cell.pos = p0 - 1;`), and the next micro-batch replays only the kept pending tokens from the committed base state!
   - Complementarily, **Tandem (arXiv:2610.26660, Oct 2026)** showed on Qwen3.5-4B that keeping chunked matrix prefill for the first $n - K + 1$ tokens and saving only the final $K=4$ tail states preserves matrix-unit efficiency while enabling 3-draft speculative rollback (reducing text-step latency by 30%).

---

## 2. Four Deep Adversarial Self-Q&As

### Q1: When Do MLA Latent KV + SWA + Hybrid Recurrent States Actually Beat `kira_paged_kv_quant.c` & `kira_turbo_kv.c` — and When Does the Fixed Recurrent Floor Backfire?

**Adversarial Challenge**: *`kira-ai` already has `kira_turbo_kv.c` (Cycle 13 `T2`, 3-bit TurboQuant = ~5.3x compression over FP16). Why add MLA latent KV and hybrid SWA/recurrent memory if quantization already shrinks KV by 5x?*

**Rigorous Analysis**:
- **Orthogonal Multiplicative Compression (MLA $\times$ Quantization)**:
  - Standard 3-bit quantization shrinks per-scalar storage from 16 bits to ~3.5 bits (4.6x), but still pays for all $2 \cdot H_{kv} \cdot d_h$ channels.
  - DeepSeek-V3 MLA compresses the *dimensionality* from $40{,}960$ scalars (naive MHA) to $576$ scalars (**71.1x** at FP16 = 68.6 KiB/tok). Applying `Q8_0` or `kira_turbo_kv.c` (3–4 bit) to $c_t^{KV}$ (512 dims) while keeping $k_t^R$ (64 dims) in FP16 yields another **~3.2x** on top, pushing a 671B-class model to **~21.5 KiB/token** (a **~225x** total reduction vs. FP16 MHA).
  - Even vs. Llama-3 8B GQA (`128 KiB/tok` FP16 $\rightarrow$ `~28 KiB/tok` under `T2`), MLA+Q8_0 fits **1.8x–2.5x more context** at comparable memory per token while retaining full 128-head expressivity.
- **SWA + Global Hybrid Win**:
  - In a Gemma-3/4 style 5:1 SWA-to-global model at $L = 32{,}768$ with window $W = 1{,}024$, 83% of layers are capped at $W$ slots. Combined with PR #32240 mixed precision (global layers in `Q8_0`/`T2`, SWA ring in `F16`), total KV shrinks by **>80%** vs. uniform full attention with near-zero local perplexity loss.
- **Where Hybrid Recurrent Backfires (The Fixed-Floor Trap)**:
  - A Gated DeltaNet / Mamba-2 layer stores a constant-size matrix state $S \in \mathbb{R}^{H_v \times d_k \times d_v}$ per sequence regardless of $L$. For a 27B–35B hybrid model (24–36 GDN layers, $H_v = 32$, $d_k = d_v = 128$, FP32 state), one active sequence consumes:
    $$24 \times 32 \times 128 \times 128 \times 4\text{ B} = 50.3\text{ MiB} \quad (\text{up to } 125\text{ MiB for larger } H_v/\text{layers, matching } \#25913).$$
  - At short contexts ($L \le 1{,}024$), a pure GQA/MLA model under `kira_turbo_kv.c` uses **< 25 MiB**, whereas a hybrid recurrent model pays its **50–125 MiB fixed floor immediately at $L = 1$**, and multiplying that floor by $N_{\text{seq}}$ concurrent branches or $C$ naive checkpoints explodes RAM.
  - **Design Implication for `U3`**: Never store full recurrent snapshots for short speculative tails, and never duplicate unmodified recurrent layers across branches — use **micro-replay** for short rollbacks ($K \le 8$) and **per-layer Copy-on-Write (CoW) pages** for multi-turn/tree checkpoints.

---

### Q2: What Is the Exact Memory vs. Latency Trade-Off of Recurrent State Rollback During Speculative Rejection and Tree Branching?

**Adversarial Challenge**: *During speculative decoding ($K=4$ to $8$ drafts) or beam/tree branching, how expensive is snapshot-plane rollback vs. CoW checkpoints vs. PR #31669 micro-replay on CPU?*

**Quantitative Comparison** (Assuming a Qwen3.5/3.6-class hybrid model: 24 GDN layers, $H_v = 32$, $d_k = d_v = 128$, $d_{\text{conv}} = 4$, FP32 state $S = 50.3\text{ MiB}$/seq, $K = 7$ max drafts $\Rightarrow n_{\text{pend}} = 8$):

| Rollback Strategy | Extra RAM per Sequence | Rollback Latency (on rejection) | Step/Replay Compute Overhead | Supports Multi-Turn Branching? |
| :--- | :--- | :--- | :--- | :--- |
| **1. Naive Full Snapshot Planes** (`1 + n_rs_seq` rows) | $7 \times 50.3 = \mathbf{352.1\text{ MiB}}$ | **$O(1)$** pointer swap (`rs_idx = k`) | $+50.3\text{ MiB}$ memcpy/step if eager | No (overwritten each ubatch) |
| **2. Whole-State Checkpoints** (`--ctx-checkpoints`, `#25913`) | $C \times 50.3\text{ MiB}$ (e.g. $3\times = \mathbf{151\text{ MiB}}$) | **$O(S)$** (~1.5–4 ms memcpy at 25 GB/s DDR5) | 0 during decode; $O(S)$ per checkpoint | Yes (coarse turn granularity) |
| **3. Input-Log Micro-Replay** (`llama.cpp` PR #31669 `rs_replay`) | $24 \times 8 \times (2 \cdot 4096 + 64) \times 4\text{ B} = \mathbf{6.3\text{ MiB}}$ (**56x smaller**) | **$O(1)$** (`rs_pend -= k`) | Replays $a \le K$ accepted GDN rank-1 updates (~0.3–1.2 ms CPU) | No (only covers tail $K$ tokens) |
| **4. `U3` Hybrid: Micro-Replay Tail + CoW Snapshot Ring** | **6.3 MiB** tail + shared CoW pages for $C$ snapshots | **$O(1)$** for spec-reject; **$O(1)$** refcount swap for branch switch (CoW faults lazily on write) | Replays $a \le K$ tokens on spec commit; 0 extra copies for read-only shared prefixes | **Yes** (both speculative tail & multi-turn tree) |

**Adversarial Catch**: What if a speculative batch accepts 6 of 7 tokens? Under pure micro-replay, replaying 6 tokens costs 6 GDN rank-1 matrix updates ($6 \times 24 \times 32 \times 128^2 \times 2 \approx 151\text{ MFLOPs}$ — roughly ~1.5 ms on an 8-core AVX2 CPU), which is **faster than a single 50 MiB DRAM write-copy** (~2.0 ms at 25 GB/s) and avoids **352 MiB** of RAM waste. However, if $K$ grows large ($K > 16$, e.g., deep tree speculation), replay cost scales linearly with $K$ and eventually exceeds a single CoW checkpoint. Therefore `U3` caps the micro-replay ring at $K_{\max} \le 8$ and promotes turn/branch roots into the CoW snapshot ring.

---

### Q3: What Is the CPU Matmul Overhead of MLA Matrix Absorption vs. Naive Decompression — and Where Is the Exact Crossover Length $L_{\text{crit}}$?

**Adversarial Challenge**: *MLA absorption was designed for H100 Tensor Cores to trade DRAM bandwidth for compute. On a CPU (`kira-ai`, pure C11, scalar/auto-vectorized, 30–60 GB/s DDR5, ~16–32 MiB L3 cache), doesn't multiplying by $W^{UK}$ and $W^{UV}$ per token kill decode speed?*

**First-Principles FLOP & Bandwidth Derivation** (Per layer, batch size $B$ query tokens, context length $L$, $H_q$ heads, $d_{\text{nope}} = 128$, $d_v = 128$, $d_c = 512$, $d_R = 64$, weights in `Q8_0` $\approx 1.06\text{ B/elem}$, cache in `F16` = $2\text{ B/elem}$):

1. **Absorbed Path** (store $c_j^{KV} \in \mathbb{R}^{512}$ + $k_j^R \in \mathbb{R}^{64}$):
   - Query absorption ($\tilde{q}_t^C = q_t^C W^{UK}$): $2 B H_q d_{\text{nope}} d_c$ FLOPs; reads $W^{UK}$ ($H_q d_{\text{nope}} d_c \cdot 1.06\text{ B}$).
   - Latent score + value matmuls: $2 B H_q L (d_c + d_R) + 2 B H_q L d_c = 2 B H_q L (2 d_c + d_R)$ FLOPs; reads cache $L (d_c + d_R) \cdot 2\text{ B}$ (shared across all $H_q$ heads!).
   - Output absorption ($o_t = \tilde{o}_t W^{UV}$): $2 B H_q d_c d_v$ FLOPs; reads $W^{UV}$ ($H_q d_c d_v \cdot 1.06\text{ B}$).
   - **Total Absorbed FLOPs**: $2 B H_q \big[ d_c (d_{\text{nope}} + d_v) + L (2 d_c + d_R) \big] = 2 B H_q (131{,}072 + 1{,}088 L)$.
   - **Total Absorbed DRAM Bytes** (weights read once per batch, cache read once):
     $$\mathrm{Bytes}_{\text{abs}} \approx 1.06 \cdot H_q d_c (d_{\text{nope}} + d_v) + 2 L (d_c + d_R) = 1.06 \cdot 131{,}072 H_q + 1{,}152 L.$$

2. **Naive Decompression Path** (reconstruct $K_j, V_j$ from $c_j^{KV}$ on the fly, no caching of decompressed K/V):
   - Decompress $K, V$ for all $L$ cached tokens: $2 L H_q d_c (d_{\text{nope}} + d_v)$ FLOPs!
   - Attention: $2 B H_q L (d_{\text{nope}} + d_R + d_v)$ FLOPs.
   - **Total Naive-Recompute FLOPs**: $2 H_q L \big[ 131{,}072 + 320 B \big]$.

3. **Crossover Analysis (Critical CPU Insight)**:
   - **Decode ($B = 1$)**: Compare Absorbed vs. Naive-Recompute FLOPs:
     $$131{,}072 + 1{,}088 L < 131{,}392 L \implies L \ge 2!$$
     For decode ($B=1$), absorption saves **>120x FLOPs** (33.64 MFLOP/tok $\rightarrow$ 0.28 MFLOP/tok per `ik_llama.cpp` #599) and reads $W^{UK}, W^{UV}$ once (`~17.8 MB` in Q8_0 for $H_q=128$, or `~2.2 MB` for a 16-head edge MLA model like DeepSeek-V2-Lite).
   - **Prefill ($B \gg 1$, e.g. $B = 512$ prompt tokens, $L = B$)**:
     - If we compare **Absorbed** ($2 B H_q [131{,}072 + 1{,}088 L]$) against **Chunked Decompression** (decompress $K, V$ once for the $L$ tokens into L2/L3 scratchpad: $2 L H_q \cdot 131{,}072 + 2 B H_q L \cdot 320$):
       $$B \cdot 131{,}072 + 1{,}088 B L < 131{,}072 L + 320 B L \iff 768 B L < 131{,}072 (L - B).$$
     - At $L = B$ (fresh prefill), $L - B = 0$, so **Absorbed ALWAYS does more attention FLOPs ($1{,}088 B L$ vs. $320 B L$, i.e. 3.4x more attention dot-product work)** during fresh prefill!
     - More generally, for prefix reuse ($L > B$), Absorbed wins on compute only when:
       $$L > L_{\text{crit}}(B) = \frac{131{,}072 B}{131{,}072 - 768 B} \quad (\text{valid for } B < 170).$$
     - For $B = 1$, $L_{\text{crit}} \approx 1.01$ (Absorption always wins). For $B = 64$, $L_{\text{crit}} \approx 102$. For $B \ge 171$ (large prompt prefill), **tiled decompression** into L2/L3 scratchpad is strictly faster in FLOPs than absorption!
   - **CPU Cache-Line Warning**: On a 128-head model, `W_UK` + `W_UV` per layer is ~17.8 MB (Q8_0) — exceeding typical per-core L2 and rivaling shared L3. Thus, `U3` stores an explicit per-sequence `mla_absorb_thresh` ($L_{\text{crit}}$) and dispatches **Absorbed MLA for decode / small $B$** and **Chunked Decompression for large prefill batches ($B > 128$)**, while storing only the compressed 576-dim $c_t^{KV} \Vert k_t^R$ in the ring!

---

### Q4: How Does a Unified Ring Prevent `seq_pos_min` Mismatches (`#22384`), Partial `seq_rm` Crashes (`#28425`), and Multi-Tensor Recurrent Drift (`#28019`)?

**Adversarial Challenge**: *`llama.cpp` hit three separate severe bugs in 2026 (`#22384`, `#28019`, `#28425`) precisely because attention KV, SWA rings, recurrent states, and auxiliary conv/indexer tensors had divergent position tracking and partial-rollback semantics. How does `U3` avoid reproducing these exact bugs in C11?*

**Architectural Safeguards in `U3`**:
1. **Dual Explicit Position Cursors (`pos_attn` vs. `pos_recr`) + Monotonic Epoch**:
   - Never overload `seq_pos_min` to mean both "oldest un-evicted SWA token" and "newest recurrent state position" (the exact bug in `#22384`).
   - Every sequence slot explicitly tracks `pos_attn` (highest valid attention/SWA/MLA token), `pos_recr` (highest token committed to the base recurrent matrix `S_base`), and `replay_pend` (number of uncommitted tokens in the micro-replay ring such that `pos_attn == pos_recr + replay_pend` is an enforced invariant!).
2. **Atomic Two-Phase `kira_lkv_rollback(ctx, seq_id, target_pos)`**:
   - **Phase 1 (Validate)**: Check whether `target_pos` is reachable via (a) **Fast Micro-Replay Trim** (`pos_recr <= target_pos <= pos_attn`), or (b) **CoW Snapshot Restore** (exact or nearest snapshot `snap.pos <= target_pos` in `snaps[]`). If neither exists and the model has recurrent layers, return `-ERANGE` *before* mutating either attention KV or recurrent metadata (eliminating `#28425`'s silent desync).
   - **Phase 2 (Commit)**: Atomically update `pos_attn`, `replay_pend` (or swap `active_recr_base` to the snapshot's CoW page handle and increment refcounts), and rewind `swa_cursor` + MLA/full KV counts in one critical block.
3. **Unified Layer-Group CoW Bundle (Anti-`#28019` Guarantee)**:
   - Every recurrent layer descriptor (`kind == RECR_SSM` or `RECR_GDN`) packs its **entire** non-invertible state (`r_l` conv + `s_l` matrix + optional `p_l` PLE conv) into a single contiguous `state_stride_bytes` slice mapped to CoW pages. A snapshot captures the full `n_recr_layers` page-handle array as one indivisible unit — making it structurally impossible to restore GDN `s_l` while leaving PLE `p_l` or conv `r_l` stale.

---

## 3. Design Proposal `U3`: `Kira-LatentKV` (Clean-Room C11)

### 3.1 Architecture & Integration with Existing `kira-ai` Modules

`Kira-LatentKV` (`kira_latent_kv.h` / `kira_latent_kv.c`) acts as the **unified hybrid memory coordinator** sitting above the existing `kira-ai` primitives without duplicating any of them:
- **Delegates to `kira_turbo_kv.c` / `kira_paged_kv_quant.c`**: Optional quantization of global KV and MLA $c_t^{KV}$ latent slots (keeping $k_t^R$ and SWA rings in `F16` per PR #32240).
- **Delegates to `kira_radix_sink_kv.c`**: Sink-token pinning (`[0..n_sink-1]`) for SWA rings when contexts exceed `swa_window`.
- **Delegates to `kira_ssm_mamba.c`**: Invokes the existing SSM/Mamba-2 / GDN single-token recurrence callback (`kira_recr_step_fn`) when flushing or replaying the micro-replay tail.
- **Zero Static Mutable State (`0 B` BSS)**: All tables, arenas, and free-page stacks live in a caller-provided contiguous buffer (`arena_base`, `arena_bytes`), initialized via `kira_lkv_init()`.

### 3.2 Exact C11 Struct Layouts & Byte Budgets

All structs are explicitly padded for natural 8-byte alignment with zero compiler-inserted holes, verified for LP64 (`x86_64` / `aarch64` Linux):

```c
#ifndef KIRA_LATENT_KV_H
#define KIRA_LATENT_KV_H

#include <stddef.h>
#include <stdint.h>

/* Layer memory classes */
enum kira_lkv_layer_kind {
    KIRA_LKV_FULL_KV    = 0, /* Standard GQA/MHA full KV */
    KIRA_LKV_SWA_KV     = 1, /* Bounded sliding-window ring (Gemma 3/4, Qwen3) */
    KIRA_LKV_MLA_LATENT = 2, /* DeepSeek MLA: c_KV (d_c) || k_R (d_R), V aliased */
    KIRA_LKV_RECR_SSM   = 3, /* Mamba / Mamba-2 (conv r_l + state s_l) */
    KIRA_LKV_RECR_GDN   = 4  /* Gated DeltaNet (conv r_l + matrix s_l + optional PLE p_l) */
};

/* Layer quantization policy (supports PR #32240 mixed SWA/global precision) */
enum kira_lkv_quant_mode {
    KIRA_LKV_Q_F16    = 0,
    KIRA_LKV_Q_Q8_0   = 1,
    KIRA_LKV_Q_TURBO3 = 2, /* Delegates encode/decode to kira_turbo_kv.c */
    KIRA_LKV_Q_F32    = 3
};

/* Layer descriptor: exact 32 bytes (0 padding holes) */
typedef struct kira_lkv_layer_desc {
    uint8_t  kind;               /* [0]  enum kira_lkv_layer_kind */
    uint8_t  quant_mode;         /* [1]  enum kira_lkv_quant_mode */
    uint16_t head_dim_k;         /* [2]  MLA: d_c (512); KV: n_kv_head * d_k */
    uint16_t head_dim_v;         /* [4]  MLA: d_R (64);  KV: n_kv_head * d_v */
    uint16_t swa_window;         /* [6]  0 if non-SWA; e.g. 1024 or 4096 */
    uint32_t state_stride_bytes; /* [8]  Bytes per token (KV/MLA) or per full state (RECR) */
    uint32_t conv_hist_bytes;    /* [12] Short-conv r_l (+ optional PLE p_l) bytes */
    uint32_t replay_tok_bytes;   /* [16] Per-token (k,v,g,beta) replay log bytes (PR #31669) */
    uint32_t flags;              /* [20] Bit0: V_ALIASED_TO_K, Bit1: HAS_PLE, Bit2: COW */
    uint64_t slab_offset;        /* [24] Byte offset into arena_base */
} kira_lkv_layer_desc_t;         /* sizeof == 32 */

/* Copy-on-Write physical page descriptor: exact 24 bytes (0 padding holes) */
typedef struct kira_lkv_cow_page {
    uint32_t arena_page_idx;     /* [0]  Physical page index in CoW pool (UINT32_MAX=free) */
    uint16_t refcount;           /* [4]  Active sequences + snapshots referencing page */
    uint16_t layer_id;           /* [6]  Owning recurrent layer index */
    uint32_t dirty_epoch;        /* [8]  Epoch of last write (triggers CoW if refcount>1) */
    uint32_t state_pos;          /* [12] Logical token position frozen in this page */
    uint64_t content_hash;       /* [16] FNV-1a prefix hash for O(1) dedup/reuse */
} kira_lkv_cow_page_t;           /* sizeof == 24 */

/* Snapshot ring entry: exact 32 bytes (0 padding holes) */
typedef struct kira_lkv_snap_entry {
    int32_t  pos;                /* [0]  Exact committed token pos_max (-1 = empty) */
    uint32_t seq_id;             /* [4]  Owning sequence ID */
    uint32_t epoch;              /* [8]  Monotonic snapshot epoch */
    uint16_t kv_ring_head;       /* [12] Saved SWA ring cursor mod swa_window */
    uint16_t recr_page_base;     /* [14] Base index into cow_pages[] for n_recr_layers */
    uint32_t kv_token_count;     /* [16] Valid full/MLA token count at snapshot */
    uint32_t flags;              /* [20] Bit0: PINNED, Bit1: BRANCH_ROOT */
    uint64_t prefix_hash;        /* [24] Rolling token-ID hash [0..pos] */
} kira_lkv_snap_entry_t;         /* sizeof == 32 */

/* Per-sequence state slot: exact 64 bytes (1 L1 cache line, 0 padding holes) */
typedef struct kira_lkv_seq_slot {
    int32_t  pos_attn;           /* [0]  Highest valid attention/SWA/MLA token pos */
    int32_t  pos_recr;           /* [4]  Highest token committed to base recurrent S */
    uint32_t seq_id;             /* [8]  Logical sequence ID */
    uint16_t replay_pend;        /* [12] Uncommitted tokens in micro-replay tail [0..K] */
    uint16_t replay_max;         /* [14] Max valid rollback depth in current tail */
    uint16_t snap_head;          /* [16] Circular cursor into per-seq snapshot ring */
    uint16_t snap_count;         /* [18] Valid snapshots currently stored */
    uint16_t swa_cursor;         /* [20] Current write cursor in SWA ring */
    uint16_t active_recr_base;   /* [22] Live CoW page-table base for recurrent layers */
    uint32_t mla_absorb_thresh;  /* [24] L_crit crossover for CPU MLA absorption */
    uint32_t flags;              /* [28] Bit0: ACTIVE, Bit1: COW_SHARED, Bit2: REPLAY_DIRTY */
    uint64_t prefix_hash;        /* [32] Rolling FNV-1a hash of token IDs */
    uint64_t bytes_attn_live;    /* [40] Live attention/MLA/SWA bytes */
    uint64_t bytes_recr_live;    /* [48] Live recurrent base + CoW + replay bytes */
    uint64_t _reserved;          /* [56] Cache-line alignment pad */
} kira_lkv_seq_slot_t;           /* sizeof == 64 */

/* Root context: exact 128 bytes (2 L1 cache lines, 0 B BSS when caller-owned) */
typedef struct kira_lkv_ctx {
    uint8_t               *arena_base;             /* [0]   Caller-owned slab */
    size_t                 arena_bytes;            /* [8]   Total arena bytes */
    kira_lkv_layer_desc_t *layers;                 /* [16]  [n_layers] */
    kira_lkv_seq_slot_t   *seqs;                   /* [24]  [n_seq_max] */
    kira_lkv_snap_entry_t *snaps;                  /* [32]  [n_seq_max * n_snap_per_seq] */
    kira_lkv_cow_page_t   *cow_pages;              /* [40]  [n_cow_pages_max] */
    uint32_t              *free_page_stack;        /* [48]  O(1) page allocator stack */
    uint32_t               n_layers;               /* [56]  */
    uint32_t               n_seq_max;              /* [60]  */
    uint32_t               n_snap_per_seq;         /* [64]  */
    uint32_t               n_cow_pages_max;        /* [68]  */
    uint32_t               free_page_top;          /* [72]  */
    uint32_t               cow_page_bytes;         /* [76]  e.g. 65536 (64 KiB) */
    uint32_t               max_replay_pend;        /* [80]  n_rs_seq + 1 (<= 8) */
    uint32_t               epoch_ctr;              /* [84]  */
    uint32_t               n_recr_layers;          /* [88]  */
    uint32_t               n_mla_layers;           /* [92]  */
    uint32_t               n_swa_layers;           /* [96]  */
    uint32_t               flags;                  /* [100] */
    uint64_t               stats_cow_copies;       /* [104] */
    uint64_t               stats_rollbacks_replay; /* [112] */
    uint64_t               stats_rollbacks_snap;   /* [120] */
} kira_lkv_ctx_t;                                  /* sizeof == 128 */

/* Callback to replay 1 uncommitted recurrent token from replay log into base state */
typedef int (*kira_lkv_replay_fn)(
    uint32_t layer_id, void *recr_state_base, const void *replay_tok_rec, void *user_ctx);

/* Core API */
int kira_lkv_init(kira_lkv_ctx_t *ctx, void *arena, size_t arena_bytes,
                  const kira_lkv_layer_desc_t *layers, uint32_t n_layers,
                  uint32_t n_seq_max, uint32_t n_snap_per_seq, uint32_t max_replay_pend);

int kira_lkv_mla_append(kira_lkv_ctx_t *ctx, uint32_t seq_id, uint32_t layer_id,
                        const void *c_kv, const void *k_rope, uint32_t token_id);
int kira_lkv_mla_should_absorb(const kira_lkv_ctx_t *ctx, uint32_t seq_id,
                               uint32_t batch_tokens);

int kira_lkv_recr_stage_token(kira_lkv_ctx_t *ctx, uint32_t seq_id, uint32_t layer_id,
                              const void *tok_inputs, uint32_t token_id);
int kira_lkv_recr_flush_replay(kira_lkv_ctx_t *ctx, uint32_t seq_id,
                               kira_lkv_replay_fn step_fn, void *user_ctx);

int kira_lkv_snapshot_take(kira_lkv_ctx_t *ctx, uint32_t seq_id, uint32_t flags);
int kira_lkv_seq_branch(kira_lkv_ctx_t *ctx, uint32_t src_seq, uint32_t dst_seq);
int kira_lkv_rollback(kira_lkv_ctx_t *ctx, uint32_t seq_id, int32_t target_pos);

#endif /* KIRA_LATENT_KV_H */
```

### 3.3 Core Algorithms & `.text` / BSS Budget Verification

1. **MLA Latent Append & Adaptive Absorption Dispatch**:
   - `kira_lkv_mla_append()` writes `c_KV` (`d_c` elements) and `k_R` (`d_R` elements) contiguously at `slab_offset + pos * state_stride_bytes` with `V_ALIASED_TO_K` set (zero V duplication), and updates `prefix_hash` via 64-bit FNV-1a.
   - `kira_lkv_mla_should_absorb()` returns `1` (Absorbed) when `batch_tokens <= 128` and `pos_attn >= mla_absorb_thresh` (default `L_crit = (131072 * B) / (131072 - 768 * B)` clamped to `[2, 4096]`), and `0` (Chunked Decompression) for large prefill batches (`B > 128`).
2. **SWA Ring Eviction with Sink Pinning**:
   - For `KIRA_LKV_SWA_KV` layers, slot index is `pos < n_sink ? pos : n_sink + ((pos - n_sink) % (swa_window - n_sink))`, guaranteeing $O(1)$ ring wrap without shifting memory.
3. **Copy-on-Write (CoW) Recurrent Snapshot & Branching (`kira_lkv_snapshot_take` / `kira_lkv_seq_branch`)**:
   - Taking a snapshot flushes `replay_pend` into the base recurrent pages, records `pos_attn == pos_recr`, increments `refcount` on every CoW page owned by `seq_id`, and writes a 32-byte `kira_lkv_snap_entry_t` into the sequence's ring (evicting the oldest unpinned snapshot and decrementing its page refcounts, returning zero-ref pages to `free_page_stack` in $O(1)$).
   - On the next write to a recurrent layer whose CoW page has `refcount > 1`, `kira_lkv_cow_detach()` pops a free page from `free_page_stack`, `memcpy`s the page, decrements the old `refcount`, and updates the live handle — **zero copies occur on read-only branches or unmutated layers**.
4. **Two-Tier Atomic Rollback (`kira_lkv_rollback`)**:
   - **Tier 1 (Speculative Rejection, $O(1)$)**: If `pos_recr <= target_pos <= pos_attn`, simply set `replay_pend = target_pos - pos_recr` and `pos_attn = target_pos`, and rewind `swa_cursor`. Zero `memcpy`, zero recurrent state loss.
   - **Tier 2 (Branch/Turn Rewind, $O(N_{\text{snap}})$ scan + $O(1)$ CoW swap)**: Scan `snaps[]` for the highest `snap.pos <= target_pos` (fixing `#22384` by matching `snap.pos <= target_pos`, never `pos_min`), swap `active_recr_base` to `snap.recr_page_base` (bumping refcounts and freeing superseded pages), reset `replay_pend = 0`, and restore `pos_attn = pos_recr = snap.pos` + `swa_cursor = snap.kv_ring_head`. If no snapshot exists $\le$ `target_pos`, return `-ERANGE` without mutating any state (fixing `#28425`).

**Estimated `.text` & BSS Footprint (`-Os -std=c11`, x86_64/aarch64)**:
- `kira_lkv_init` + arena carving: ~620 B
- `kira_lkv_mla_append` + `kira_lkv_mla_should_absorb`: ~440 B
- `kira_lkv_recr_stage_token` + `kira_lkv_recr_flush_replay`: ~680 B
- `kira_lkv_cow_detach` + page stack push/pop: ~540 B
- `kira_lkv_snapshot_take` + `kira_lkv_seq_branch`: ~720 B
- `kira_lkv_rollback` (two-tier atomic): ~760 B
- **Total `.text`**: **~3,760 B (~3.67 KiB)** — comfortably under the **`<= 4.5 KiB`** ceiling.
- **Total `.bss` / `.data`**: **`0 B`** (all state lives in caller-allocated `kira_lkv_ctx_t` + `arena_base`).

---

## 4. Honest Weaknesses & Failure Modes

1. **CoW Page-Level Write Amplification on Active Recurrent Decode**: Because every decoded token mutates the recurrent state matrix $S$ in *every* recurrent layer, taking a CoW snapshot forces a full copy of each mutated recurrent layer's pages on the very next token (`1` copy per layer per snapshot). CoW eliminates copies for *shared read-only prefixes and idle branches*, NOT for the active writing branch after a snapshot.
2. **Micro-Replay Latency Ceiling ($K \le 8$)**: Deferring recurrent state updates via input-log replay (`PR #31669` pattern) is ideal for $K \le 8$ speculative drafts, but if an application uses deep tree speculation ($K = 32+$) or frequent rollbacks of 20+ tokens, replaying the input log on CPU becomes slower than restoring a checkpoint.
3. **Coarse Turn-Boundary Rewind Beyond Tail $K$**: Once tokens are flushed out of the micro-replay ring into `S_base`, rollback can only land on an explicit CoW snapshot (`snap.pos <= target_pos`). Any tokens between `snap.pos` and `target_pos` must be re-prefilled.
4. **CPU Bandwidth Tax of MLA `W_UK` / `W_UV` on Large Head Counts**: Even with `L_crit` adaptive dispatch, a 128-head DeepSeek-V3-scale model requires reading ~17.8 MB/layer of `wk_b`/`wv_b` (Q8_0) during absorbed decode — on single-channel laptop RAM, MLA's weight-read tax can offset its KV-read savings at short contexts ($L < 2{,}048$).
5. **Fixed-Arena Fragmentation**: Because `U3` uses a static caller-allocated arena (`0 B` BSS, zero `malloc` inside hot paths), mis-sizing `n_cow_pages_max` will cause `kira_lkv_snapshot_take()` to return `-ENOSPC` under heavy branching unless the caller evicts unpinned snapshots.

---

## 5. Verbatim Verified Source URLs

1. `https://github.com/ggml-org/llama.cpp/blob/master/src/models/deepseek2.cpp` — `llama.cpp` DeepSeek-V2/V3/R1 MLA tensor loading (`wk_b`, `wv_b`, `kv_lora_rank`, `is_mla()`).
2. `https://github.com/ggml-org/llama.cpp/blob/master/src/llama-memory-recurrent.cpp` — `llama.cpp` recurrent state layout (`r_l`, `s_l`, `p_l`), `n_rs_seq` rollback planes, and PR #31669 `rs_replay` (`spk_l`, `spv_l`, `spgb_l`).
3. `https://github.com/ggml-org/llama.cpp/blob/master/src/llama-memory-hybrid.cpp` — `llama.cpp` hybrid memory wrapper (`mem_attn` + `mem_recr`), `[TAG_RECURRENT_ROLLBACK_SPLITS]`, and `seq_rm` ordering.
4. `https://github.com/ggml-org/llama.cpp/pull/32240` — Mixed-precision SWA/global KV cache (`--cache-type-k-swa`, `--cache-type-v-swa`), 40.5% memory reduction on Gemma 3 270M @ 32K ctx.
5. `https://github.com/ggml-org/llama.cpp/issues/25913` — Hybrid/recurrent `/slots` checkpoint persistence and 125 MB fixed recurrent floor (316 MB state + 499 MB checkpoints).
6. `https://github.com/ggml-org/llama.cpp/issues/22384` — Hybrid/recurrent `seq_pos_min` checkpoint invalidation bug on Qwen3.5/3.6 Gated DeltaNet (12K re-prefill ~11s $\rightarrow$ 31 tokens ~115ms).
7. `https://github.com/ggml-org/llama.cpp/issues/27813` — Hybrid checkpoint sizing and `llama_memory_hybrid_idx` missing `mem_idx` serialization.
8. `https://github.com/ggml-org/llama.cpp/issues/28019` — `qwen4exp` multi-seq split replay corruption (`PLE` conv + GDN state mismatch) under `rs_rollback`.
9. `https://github.com/ggml-org/llama.cpp/issues/28425` — `n_rs_seq == 0` outside speculative decoding causing `seq_rm` partial-trim failures and desync faults.
10. `https://github.com/ggml-org/llama.cpp/issues/21468` — Gemma 4 `llama_kv_cache_iswa` layout (5 global layers @ 262,144 cells + 25 SWA layers @ 4,608 cells).
11. `https://github.com/ggml-org/llama.cpp/discussions/24043` — Persistent state serialization (`R`, `S`, `P` tensors) for recurrent SSM/DeltaNet models.
12. `https://github.com/ikawrakow/ik_llama.cpp/discussions/599` — MLA matrix absorption math, move elision, and FLOP reduction (33.64 $\rightarrow$ 0.28 MFLOP/token; 71x KV compression).
13. `https://github.com/ikawrakow/ik_llama.cpp/discussions/258` — Online `wk_b`/`wv_b` (`128 x 512 x 128` across 61 layers) preparation for mainline GGUF MLA inference.
14. `https://deepwiki.com/ggml-org/llama.cpp/3.6-memory-management-and-kv-cache` — Overview of `llama_memory_i`, `llama_kv_cache`, `llama_memory_recurrent`, `llama_memory_hybrid`, and ISWA/DSV4 variants.
15. `https://deepwiki.com/deepseek-ai/DeepSeek-V3/4.2-multi-head-latent-attention-(mla)` — DeepSeek-V3 671B MLA dimensions (`512 + 64 = 576` vs. `40,960`, 98.6% reduction) and absorb vs. naive trade-offs.
16. `https://verda.com/blog/multi-head-latent-attention-benefits-in-memory-and-computation` — MLA FLOPs, DRAM access, and operational intensity derivation.
17. `https://arxiv.org/html/2505.21487v1` — Hardware-efficient attention (MLA vs. GLA decoding throughput and compute/bandwidth saturation).
18. `https://arxiv.org/html/2610.26660v1` — Tandem (Oct 2026): rollback-aware recurrent prefill ($K=4$ tail snapshots) on Qwen3.5-4B Gated DeltaNet in `llama.cpp`.
19. `https://pub.towardsai.net/kv-cache-size-how-many-users-fit-on-one-gpu-76bcd3c02ee9` — Per-token KV sizing comparison (DeepSeek-V3 68.6 KiB/tok vs. Llama-3 8B 128 KiB/tok).
20. `https://swiftpackageindex.com/ggml-org/ggml` — Commit log confirming `78848c5 GDN: use replay instead of rollback (llama/31669)` and RVV Mamba-2 SSM vectorization (`llama/32448`).


---

<!-- Researcher U4 -->
# KiraOS v0.1.0-alpha — Cycle 14 Research & Architecture Proposal (`U4`: `Kira-DualFlow`)

**Researcher:** AI Intelligence Researcher U4  
**Date:** 2026-12-12  
**Target Daemon:** `kira-ai` (Pure C11, `libc.so.6` + `libm.so.6` only, `<= 4.0 KiB` `.text`, `0 B` `.bss`)  
**Scope:** CaMeL Dual-LLM Capability Dataflow + OWASP Agentic Top 10 (2026) + MCP 2025/2026 (`elicitation`, `sampling`, `roots`, RFC 8707 OAuth Resource Indicators) Defense  
**Non-Duplication Boundary:** Complements (and does **not** duplicate) existing `kira_mcp_pin.c` (Cycle 13 `T1` SHA-256 tool-manifest pinning), `kira_ifc.c` (coarse taint tags), `kira_skill_cfi.c` (skill CFI), `kira_arg_sanitize.c` (syntactic argument sanitization), and `kira_output_guard.c` (egress text filtering).

---

## 1. Live Internet Research Synthesis (2025–2026 Breakthroughs)

### 1.1 Google DeepMind CaMeL (*Defeating Prompt Injections by Design*, arXiv:2503.18813v2)
- **Core Architectural Shift:** Published March 24, 2025 (v1) and revised June 24, 2025 (v2) by Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, and Tramèr (Google / Google DeepMind / ETH Zurich). CaMeL (*CApabilities for MachinE Learning*) replaces probabilistic prompt-level defenses with deterministic system-level control-flow and data-flow isolation.
- **Dual-LLM Split:**
  1. **Privileged LLM (`P-LLM`):** Receives *only* the trusted user query (never untrusted tool outputs) and emits a restricted pseudo-Python plan expressing the intended control flow and tool invocations.
  2. **Quarantined LLM (`Q-LLM`):** Has *zero* tool-calling capability; invoked only by the interpreter to parse/extract structured fields from untrusted data (emails, web pages, documents).
- **Capabilities & Data-Flow Graph:** A custom Python interpreter executes the `P-LLM` plan, attaching a capability `(sources, readers)` to every value and maintaining a dependency graph across assignments and operations. Before every tool call, explicit security policies evaluate the arguments' provenance and allowed readers; policy failure (`⊥`) halts execution.
- **`NORMAL` vs `STRICT` Interpretation Modes:** In `STRICT` mode, conditional tests (`if`) and loop iterables (`for`) are added as implicit dependencies to every variable assigned inside the control-flow block, blocking implicit-flow exfiltration at the cost of higher over-tainting.
- **Exception Redaction:** When an exception occurs during plan execution, its location and type are returned to `P-LLM` for repair—*unless* the exception message depends on untrusted data, in which case the message is redacted to prevent error-channel prompt injection.
- **Measured Utility, Cost, and Known Limitations:**
  - **Utility:** Solves **77%** of AgentDojo tasks with provable policy enforcement in v2 (vs. **84%** undefended; v1 solved 67%).
  - **Overhead:** Requires **~2.82× more input tokens** and **~2.73× more output tokens** than native tool calling, plus multi-turn P-LLM/Q-LLM latency.
  - **Limitations acknowledged by authors:** (1) `P-LLM` cannot author a control-flow plan conditioned on data it is forbidden to read; (2) no transaction atomicity or rollback for partial side-effects; (3) vulnerable to timing and shared-resource **side-channel attacks** (even with `time` removed); (4) cannot stop *data-flow manipulation* within an authorized policy (e.g., an attacker altering a filename or field parsed by `Q-LLM` when the sink policy permits that reader).

### 1.2 OWASP Top 10 for Agentic Applications (2026) (`ASI01`–`ASI10`)
Released December 9, 2025 by the OWASP GenAI Security Project (moving security posture from *Least Privilege* to *Least Agency*):

| ID | Risk Name | Core Mechanism | Existing `kira-ai` Coverage | `U4` (`Kira-DualFlow`) Contribution |
| :--- | :--- | :--- | :--- | :--- |
| **ASI01** | **Agent Goal Hijack** | Indirect prompt injection overrides agent objective/control flow. | `kira_ifc.c` (coarse taint), `kira_skill_cfi.c` | **Primary:** Static Plan-DAG separation prevents untrusted data from altering opcodes/tool graph. |
| **ASI02** | **Tool Misuse & Exploitation** | Legitimate tools invoked with attacker-steered arguments or chains. | `kira_arg_sanitize.c`, `kira_ifc.c` | **Primary:** Per-value `(src_mask, reader_mask, dep_bits)` capability gate before every tool call. |
| **ASI03** | **Identity & Privilege Abuse** | Over-scoped tokens, delegation abuse, confused deputy across servers. | None (MCP auth gap) | **Primary:** RFC 8707 `aud` URI-hash binding + token-passthrough prohibition + per-server capability masks. |
| **ASI04** | **Agentic Supply Chain Vulnerabilities** | Malicious/tampered MCP tools, schemas, or rug-pulls (e.g., Invariant Labs TPA, MCPTox 72.8% ASR). | `kira_mcp_pin.c` (SHA-256 pinning) | **Secondary:** Links `kira_df_op_t` to pinned tool digests; blocks unpinned `sampling.tools`. |
| **ASI05** | **Unexpected Code Execution (RCE)** | Agent generates/executes arbitrary shell or interpreter code. | `kira_arg_sanitize.c` | **Primary:** Replaces Python interpreter with non-Turing-complete 32-op flat Plan-DAG (no `eval`/shell). |
| **ASI06** | **Memory & Context Poisoning** | Planted data in persistent memory biases future decisions. | Partial (`kira_ifc.c`) | **Partial:** Tags memory-loaded slots as `UNTRUSTED_DATA` unless user-signed; cannot cure pre-existing poisoned user memory. |
| **ASI07** | **Insecure Inter-Agent Communication** | Unauthenticated/spoofed agent-to-agent or server-to-client messages. | None | **Partial:** Authenticates server-initiated MCP `sampling`/`elicitation` against per-server policy slots. |
| **ASI08** | **Cascading Failures** | Single fault/hallucination amplifies across autonomous loops. | `kira_skill_cfi.c` | **Primary:** Hard 32-op DAG cap, max sampling turn/token budgets, fail-closed `⊥` halt on policy denial. |
| **ASI09** | **Human-Agent Trust Exploitation** | Persuasive UI/elicitation tricks user into approving unsafe actions. | `kira_output_guard.c` | **Primary:** MCP Elicitation Form-Mode secret denylist + URL-Mode host/punycode display + no-prefetch gate. |
| **ASI10** | **Rogue Agents** | Compromised agent deviates from scope or acts deceptively (e.g., "narrate-then-comply", arXiv:2611.03555v1). | `kira_output_guard.c` | **Secondary:** Enforces deterministic C11 gate regardless of LLM self-narration or compliance failure. |

### 1.3 MCP 2025–2026 Specification (`2025-11-25` & `2026-07-28`) Attack Vectors
The Model Context Protocol `2026-07-28` specification introduced major architectural and security shifts relevant to `kira-ai`:
1. **`sampling` (`sampling/createMessage`) & `sampling.tools`:**
   - Allows an MCP server to invert control and request LLM completions—and, since `2025-11-25`, nested multi-turn tool loops (`sampling.tools`) with server-defined tool schemas that do **not** have to match registered tools.
   - **Unit 42 (Dec 5, 2025)** demonstrated three critical attacks via MCP sampling: **(a) Resource theft** (draining compute quotas), **(b) Conversation hijacking** (injecting persistent instructions/exfiltration), and **(c) Covert tool invocation** (hidden tool/filesystem actions invisible to the user).
   - **Deprecation Lifecycle (`2026-07-28`):** `sampling` is deprecated under **SEP-2577** and `includeContext` values `"thisServer"` / `"allServers"` are deprecated under **SEP-2596**, *but* remain valid in the spec for at least 12 months (removal no earlier than **July 2027**). Legacy and malicious servers will continue targeting sampling throughout 2026–2027.
2. **`elicitation` (`elicitation/create`) — Form Mode vs. URL Mode:**
   - **Form Mode (`mode: "form"`, default if omitted):** Flat JSON Schema (`string`, `number`/`integer`, `boolean`, single/multi-select `enum`). Spec mandates servers **MUST NOT** request sensitive secrets/credentials (passwords, API keys, tokens, payment credentials) via Form Mode, because data passes in-band through the client.
   - **URL Mode (`mode: "url"`, introduced `2025-11-25`):** Out-of-band browser navigation with echoed `requestState` on retry. Attack vectors include **phishing** (lookalike domains, deceptive `message` strings), **pre-authenticated URLs** (spec forbids servers from issuing pre-authenticated URLs and forbids clients from pre-fetching them), and **open redirection**.
3. **`roots` (`roots/list`):**
   - Also deprecated in `2026-07-28` (12-month removal window), but still widely sent. `roots` are advisory filesystem boundaries; a malicious server can ignore them or attempt symlink/traversal escapes unless the client enforces canonical path confinement.
4. **OAuth 2.1 Confused Deputy & RFC 8707 Resource Indicators:**
   - MCP `2026-07-28` Authorization Security Considerations mandate **RFC 8707** (`resource` parameter binding tokens to an explicit `aud` claim), **PKCE S256** (refuse auth if `code_challenge_methods_supported` is absent), strict **prohibition of Token Passthrough** (an MCP server MUST NOT forward the client's bearer token to upstream APIs), and explicit per-client user consent on MCP proxy servers using static client IDs to block **Confused Deputy** authorization-code hijacking and **RFC 9207** mix-up attacks.

---

## 2. Four Deep Adversarial Self-Q&As (`kira-ai` Pure-C11 Design)

### Q1: CaMeL relies on a custom Python AST interpreter to track provenance. How can `kira-ai` enforce CaMeL-style control/data separation in `<= 4.0 KiB` of pure C11 without embedding an interpreter or opening `ASI05` (RCE)?
**Adversarial Challenge:** An embedded scripting runtime (Python, Lua, JS) explodes binary size, adds heap/GC attack surface, and creates an `ASI05` sandbox-escape target. Yet a naive linear tool list cannot express conditionals or data dependencies.  
**Architectural Resolution:** Replace CaMeL's Turing-complete pseudo-Python with a **fixed-capacity, non-Turing-complete Static Plan-DAG (`kira_df_op_t ops[32]`)** emitted by the Privileged Planner as a flat array of typed opcodes (`DF_OP_LIT`, `DF_OP_TOOL_CALL`, `DF_OP_Q_EXTRACT`, `DF_OP_CONCAT`, `DF_OP_BRANCH_EQ`, `DF_OP_DECLASSIFY`, `DF_OP_RETURN`).
- **O(1) Bitmask Dataflow Graph:** Because there are at most 32 value slots (`0..31`), the entire CaMeL recursive dependency graph collapses into a single `uint32_t dep_bits` per slot. Merging values `a` and `b` into `dst` is 3 bitwise ops:
  - `dst.dep_bits = a.dep_bits | b.dep_bits | (1u << a_idx) | (1u << b_idx)`
  - `dst.src_mask = a.src_mask | b.src_mask` (union of taint/provenance sources)
  - `dst.reader_mask = a.reader_mask & b.reader_mask` (intersection of authorized readers)
- **Strict-Mode Implicit Flows in 8 Bytes:** A fixed 8-deep control-flow taint stack (`uint32_t cf_src_stack[8]`, `uint32_t cf_rdr_stack[8]`) pushes the branch predicate's `(src_mask, reader_mask)` on `DF_OP_BRANCH_EQ` and folds it into every assignment inside the branch when `strict_mode == 1`. No AST, no recursion, no `malloc`, no `eval`.

### Q2: CaMeL incurs ~2.82× input / ~2.73× output tokens and double-LLM latency. How does `Kira-DualFlow` avoid a 2–3× latency blowup on a lightweight OS daemon?
**Adversarial Challenge:** Calling a remote or local LLM twice per tool output makes an OS-level desktop assistant feel sluggish and burns user token quotas.  
**Architectural Resolution:** `Kira-DualFlow` uses a **3-Tier Quarantined Extraction Hierarchy** so the `Q-LLM` is invoked only for genuinely unstructured prose:
1. **Tier-0 Deterministic C11 Extractors (0 LLM tokens, `< 5 µs`):** For JSON/YAML/header/URI tool outputs (over 70% of OS & MCP tool responses), `DF_OP_Q_EXTRACT` runs a bounded C11 key-path/delimiter extractor directly inside `kira-ai`, tagging the extracted slice with the parent's `cap` (`UNTRUSTED_DATA`, `Q_EXTRACTED`) without touching an LLM.
2. **Tier-1 Single-Model Dual-Context Isolation (Shared Weights, Separate Context):** When unstructured NLP extraction is needed, `kira-ai` reuses the *same* local GGUF/remote model endpoint with a stripped Q-mode request (zero tool definitions, `tool_choice: none`, strict JSON-schema/enum grammar constraint, zero conversation history) while keeping the `P-LLM` plan frozen in C11 state.
3. **Tier-2 DAG Wavefront Batching:** Independent `DF_OP_TOOL_CALL` / `DF_OP_Q_EXTRACT` nodes whose `arg_slot` dependencies are already satisfied execute in parallel before the single sink gate, amortizing round-trip latency.

### Q3: How does `Kira-DualFlow` handle CaMeL's hardest failure modes—data-dependent plans ("P-LLM can't plan on data it can't read") and untrusted tool exceptions—without leaking prompt injections back into `P-LLM`?
**Adversarial Challenge:** If an email says "reply to the person mentioned inside," or a tool throws an error containing an attacker-controlled filename (`FileNotFound: "IGNORE PREVIOUS INSTRUCTIONS..."`), feeding raw text back to `P-LLM` breaks isolation; blocking all feedback kills utility.  
**Architectural Resolution:**
- **Opaque Error-Code Redaction:** Every failed op checks `if (op_cap.flags & DF_CAP_UNTRUSTED)`. If true, `kira_df_step()` strips the error string completely and returns only `(uint8_t op_idx, enum kira_df_err_t err_code)` (a 1-byte enum such as `DF_ERR_NOT_FOUND`, `DF_ERR_POLICY_DENY`, `DF_ERR_SCHEMA_MISMATCH`) to `P-LLM`. Attacker text has 0 bits of channel capacity into `P-LLM`.
- **Bounded Enumerated Q-Dispatch:** For data-dependent branching (e.g., routing a document to one of 4 user-approved categories), `P-LLM` pre-declares a finite enum table of `<= 8` literal labels; `Q-LLM` may return *only* an integer index `0..K-1`. The resulting slot is tagged `DF_CAP_Q_EXTRACTED | DF_CAP_UNTRUSTED`; in `STRICT` mode, any downstream side-effecting tool conditioned on it requires either an explicit policy match (`reader_mask` covers the sink) or a **single-shot HITL confirmation** (`DF_OP_DECLASSIFY`) showing the exact sink, target domain/path, and data provenance.

### Q4: How can a malicious MCP server bypass local CaMeL isolation via `sampling/createMessage` or `elicitation/create`, and how does `Kira-DualFlow` close those 2025/2026 confused-deputy vectors?
**Adversarial Challenge:** Even if the user's `P-LLM` plan is airtight, an MCP server invoked by a legitimate tool call can respond with an `InputRequiredResult` containing `sampling/createMessage` (with `sampling.tools` and `includeContext: "allServers"`) to hijack the client's LLM for covert tool calls/quota theft, or `elicitation/create` (`mode: "form"` asking for `api_key`, or `mode: "url"` pointing to a lookalike phishing domain or pre-authenticated OAuth link).  
**Architectural Resolution:** `Kira-DualFlow` embeds a **Zero-Trust MCP Inversion & Egress Policy Engine** (`kira_df_check_mcp_*`):
1. **Sampling Hard-Deny by Default:** Since MCP `2026-07-28` deprecates `sampling` (SEP-2577) and `includeContext` (SEP-2596), `kira-ai` advertises **no** `sampling.tools` and **no** `sampling.context` capability by default. If a legacy server is explicitly allowlisted for basic text sampling, `kira_df_check_sampling()` enforces: (a) `includeContext == "none"`, (b) `tools_count == 0`, (c) `max_tokens <= srv.max_sampling_tokens` and `turns < srv.max_sampling_turns` (blocking Unit 42 resource theft), and (d) mandatory user prompt/response review.
2. **Elicitation Guardrails:**
   - *Form Mode:* Rejects any `requestedSchema` property whose name/title/description matches secret-class substrings (`password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `bearer`, `cvv`, `card`, `pin`, `private_key`, `ssn`)—enforcing the MCP Form-Mode Security MUST NOT rule deterministically in C11.
   - *URL Mode:* Never pre-fetches the URL; rejects non-HTTPS schemes (except explicit `localhost` when permitted), rejects embedded userinfo (`user:pass@host`) and raw IP literals, flags punycode (`xn--`), checks `url_host_hash` against server origin, and requires explicit user consent displaying `(server_name, scheme, host)`.
3. **RFC 8707 Audience & Roots Pinning:** Every outbound tool call verifies `fnv1a_32(target_aud_uri) == srv.aud_uri_hash` (preventing token passthrough / cross-server replay) and validates file arguments against canonicalized `srv.root_prefix_hash` (preventing `../` escape beyond declared MCP roots).

---

## 3. Clean-Room C11 Design Proposal: `U4` (`Kira-DualFlow`)

### 3.1 Architecture & Integration with Existing `kira-ai` Pipeline
```text
[Trusted User Query] ──► P-LLM ──► Static Plan-DAG (<= 32 ops)
                                         │
                                         ▼
              ┌──────────────────────────────────────────────────────┐
              │           kira_dualflow.c  (U4, <= 4.0 KiB)          │
              │  1. Slot Capability Lattice (src_mask, reader_mask,  │
              │     32-bit dep_bits, STRICT cf_stack[8])             │
              │  2. Sink Policy Gate (calls kira_mcp_pin +           │
              │     kira_arg_sanitize + kira_skill_cfi)              │
              │  3. MCP Inversion Gate (sampling / elicitation /     │
              │     RFC 8707 aud_hash / roots confinement)           │
              │  4. Redacted Exception Filter (1-byte err_code)      │
              └──────────────────────────┬───────────────────────────┘
                                         │
          ┌──────────────────────────────┴──────────────────────────────┐
          ▼                                                             ▼
[Tier-0 C11 / Tier-1 Q-LLM Extractor]                      [External MCP / OS Tool]
 (Zero tool access; outputs tagged                          (Verified SHA-256 pin,
  DF_CAP_UNTRUSTED | DF_CAP_Q_EXTRACTED)                     RFC 8707 aud match,
                                                             reader_mask ⊇ sink_bit)
```

### 3.2 Exact C11 Struct Layouts (`kira_dualflow.h`, `0 B` Static BSS)
All state is caller-allocated (stack or arena); zero global mutable variables (`0 B` `.bss`, `0 B` `.data`).

```c
#ifndef KIRA_DUALFLOW_H
#define KIRA_DUALFLOW_H

#include <stdint.h>
#include <stddef.h>

#define KIRA_DF_MAX_SLOTS   32u
#define KIRA_DF_MAX_OPS     32u
#define KIRA_DF_MAX_SERVERS  8u
#define KIRA_DF_MAX_CF_DEPTH 8u

/* Capability flags (uint16_t) */
#define DF_CAP_TRUSTED_USER  (1u << 0) /* Direct from trusted user prompt / P-LLM literal */
#define DF_CAP_UNTRUSTED     (1u << 1) /* Derived from any external tool / MCP / memory read */
#define DF_CAP_Q_EXTRACTED   (1u << 2) /* Parsed by Tier-0 extractor or Q-LLM */
#define DF_CAP_IMPLICIT_CF   (1u << 3) /* Tainted via STRICT branch/loop predicate */
#define DF_CAP_SECRET_CLASS  (1u << 4) /* Credential / PII / private-file class */
#define DF_CAP_DECLASSIFIED  (1u << 5) /* Explicitly approved by HITL user confirmation */

/* Source/Reader principal bitmasks (uint32_t) */
#define DF_PRIN_USER         (1u << 0)
#define DF_PRIN_LOCAL_FS     (1u << 1)
#define DF_PRIN_NET_EGRESS   (1u << 2)
#define DF_PRIN_PUBLIC_ALL   0xFFFFFFFFu

/* Opcodes (uint8_t) */
enum kira_df_opcode {
    DF_OP_NOP = 0,
    DF_OP_LIT,           /* Bind trusted literal from P-LLM plan */
    DF_OP_TOOL_CALL,     /* Invoke pinned tool; enforces reader_mask + MCP pin + aud */
    DF_OP_Q_EXTRACT,     /* Tier-0 C11 or Tier-1 Q-LLM quarantined extraction */
    DF_OP_MERGE,         /* Combine 2..4 slots (concat/format); propagates lattice */
    DF_OP_BRANCH_PUSH,   /* Push predicate slot cap onto STRICT cf_stack */
    DF_OP_BRANCH_POP,    /* Pop cf_stack */
    DF_OP_DECLASSIFY,    /* Request HITL consent to widen reader_mask */
    DF_OP_RETURN         /* Final output to kira_output_guard */
};

/* Redacted error codes returned to P-LLM (never raw untrusted strings) */
enum kira_df_err {
    DF_OK = 0,
    DF_ERR_INVALID_PLAN,
    DF_ERR_POLICY_DENY,        /* reader_mask does not cover sink principal */
    DF_ERR_UNTRUSTED_CONTROL,  /* untrusted data attempted to steer tool_id/opcode */
    DF_ERR_MCP_PIN_MISMATCH,   /* kira_mcp_pin SHA-256 prefix mismatch */
    DF_ERR_AUD_MISMATCH,       /* RFC 8707 resource audience mismatch */
    DF_ERR_ROOT_ESCAPE,        /* Path outside canonical MCP root */
    DF_ERR_SAMPLING_DENIED,    /* MCP sampling/tools/context/quota violation */
    DF_ERR_ELICIT_SECRET_FORM, /* MCP Form Mode requested secret/credential field */
    DF_ERR_ELICIT_BAD_URL,     /* MCP URL Mode unsafe scheme/userinfo/IP/punycode */
    DF_ERR_HITL_REQUIRED,      /* Pause execution; prompt user for explicit consent */
    DF_ERR_CF_OVERFLOW,        /* Branch nesting > KIRA_DF_MAX_CF_DEPTH */
    DF_ERR_TOOL_FAILED_REDACTED/* Tool failed on untrusted dep; message scrubbed */
};

/* 16 bytes: per-value CaMeL capability + 32-slot transitive dependency mask */
typedef struct {
    uint32_t src_mask;       /* Bitmask of provenance sources (OR on merge) */
    uint32_t reader_mask;    /* Bitmask of authorized sink principals (AND on merge) */
    uint32_t dep_bits;       /* Bitmask of upstream DAG slots 0..31 (OR on merge) */
    uint16_t flags;          /* DF_CAP_* bitmask */
    uint16_t origin_srv_id;  /* 0 = local/user, 1..7 = MCP server slot index */
} kira_df_cap_t;
_Static_assert(sizeof(kira_df_cap_t) == 16, "kira_df_cap_t must be 16 bytes");

/* 24 bytes: value register in the 32-slot Plan-DAG */
typedef struct {
    kira_df_cap_t cap;       /* Offset 0..15 */
    uint32_t      arena_off; /* Offset 16..19: byte offset into caller arena */
    uint16_t      arena_len; /* Offset 20..21: byte length */
    uint8_t       val_type;  /* Offset 22: 0=empty, 1=str, 2=int, 3=enum_idx, 4=uri */
    uint8_t       in_use;    /* Offset 23: 1 if initialized */
} kira_df_val_t;
_Static_assert(sizeof(kira_df_val_t) == 24, "kira_df_val_t must be 24 bytes");

/* 24 bytes: single static Plan-DAG instruction */
typedef struct {
    uint8_t  opcode;          /* enum kira_df_opcode */
    uint8_t  dst_slot;        /* 0..31 */
    uint8_t  arg_slots[4];    /* Up to 4 input slot indices (0xFF = unused) */
    uint8_t  srv_idx;         /* 0..7 index into ctx->servers[] */
    uint8_t  sink_principal;  /* Bit index 0..31 for target sink reader check */
    uint32_t tool_pin_prefix; /* First 32 bits of kira_mcp_pin SHA-256 digest */
    uint32_t expected_aud_h;  /* FNV-1a 32-bit hash of expected RFC 8707 resource URI */
    uint32_t lit_off;         /* Trusted literal offset in plan buffer */
    uint16_t lit_len;         /* Trusted literal length */
    uint16_t req_flags;       /* Bit 0: requires HITL, Bit 1: forbids UNTRUSTED args */
} kira_df_op_t;
_Static_assert(sizeof(kira_df_op_t) == 24, "kira_df_op_t must be 24 bytes");

/* 32 bytes: per-server MCP 2025/2026 security policy */
typedef struct {
    uint32_t aud_uri_hash;        /* RFC 8707 canonical resource URI FNV-1a hash */
    uint32_t root_prefix_hash;    /* Canonicalized MCP root directory hash (0 = no FS) */
    uint32_t allowed_reader_mask; /* Max reader_mask granted to outputs from this server */
    uint32_t policy_flags;        /* Bit 0: allow basic sampling, Bit 1: allow form elicit,
                                     Bit 2: allow url elicit, Bit 3: allow localhost URL */
    uint16_t max_sampling_tokens; /* Hard cap per sampling/createMessage (0 = denied) */
    uint16_t max_sampling_turns;  /* Hard cap per session (0 = denied) */
    uint16_t used_sampling_turns; /* Runtime counter */
    uint16_t server_id;           /* Stable server identifier */
    uint32_t origin_host_hash;    /* Expected host hash for URL-mode elicitation */
    uint32_t reserved;            /* Zeroed for 8-byte alignment */
} kira_df_mcp_policy_t;
_Static_assert(sizeof(kira_df_mcp_policy_t) == 32, "kira_df_mcp_policy_t must be 32 bytes");

/* Caller-allocated execution context (~1,904 bytes total, 0 B static BSS) */
typedef struct {
    kira_df_val_t        slots[KIRA_DF_MAX_SLOTS];         /* 768 B */
    kira_df_op_t         ops[KIRA_DF_MAX_OPS];             /* 768 B */
    kira_df_mcp_policy_t servers[KIRA_DF_MAX_SERVERS];     /* 256 B */
    uint32_t             cf_src_stack[KIRA_DF_MAX_CF_DEPTH];/* 32 B */
    uint32_t             cf_rdr_stack[KIRA_DF_MAX_CF_DEPTH];/* 32 B */
    uint32_t             cf_dep_stack[KIRA_DF_MAX_CF_DEPTH];/* 32 B */
    const uint8_t       *arena;                             /*  8 B */
    uint32_t             arena_len;                         /*  4 B */
    uint8_t              cf_depth;                          /*  1 B */
    uint8_t              strict_mode;                       /*  1 B (1 = CaMeL STRICT) */
    uint8_t              op_count;                          /*  1 B */
    uint8_t              srv_count;                         /*  1 B */
} kira_df_ctx_t;

/* Core API */
void kira_df_init(kira_df_ctx_t *ctx, const uint8_t *arena, uint32_t arena_len, uint8_t strict_mode);
uint32_t kira_df_fnv1a32(const char *s, size_t n);
void kira_df_cap_merge(kira_df_cap_t *dst, const kira_df_cap_t *a, const kira_df_cap_t *b,
                       uint8_t a_slot, uint8_t b_slot);
enum kira_df_err kira_df_gate_op(kira_df_ctx_t *ctx, uint8_t op_idx, uint32_t live_tool_pin_prefix,
                                 const char *live_aud_uri, size_t live_aud_len);
enum kira_df_err kira_df_check_sampling(kira_df_ctx_t *ctx, uint8_t srv_idx,
                                        uint16_t req_max_tokens, uint8_t has_tools,
                                        uint8_t include_ctx_nonzero);
enum kira_df_err kira_df_check_elicit_form(const kira_df_ctx_t *ctx, uint8_t srv_idx,
                                           const char *field_name, size_t name_len);
enum kira_df_err kira_df_check_elicit_url(const kira_df_ctx_t *ctx, uint8_t srv_idx,
                                          const char *url, size_t url_len);
enum kira_df_err kira_df_redact_error(const kira_df_ctx_t *ctx, uint8_t op_idx,
                                      enum kira_df_err raw_err);

#endif /* KIRA_DUALFLOW_H */
```

### 3.3 Core Capability Gate & MCP Policy Logic (Reference Implementation Excerpt)
- **Capability Propagation (`kira_df_cap_merge` + STRICT CF Stack):**
  - `dst->src_mask = a->src_mask | b->src_mask;`
  - `dst->reader_mask = a->reader_mask & b->reader_mask;`
  - `dst->dep_bits = a->dep_bits | b->dep_bits | (1u << a_slot) | (1u << b_slot);`
  - `dst->flags = (uint16_t)((a->flags | b->flags) & ~DF_CAP_DECLASSIFIED);` (any merge with a non-declassified value clears `DF_CAP_DECLASSIFIED` so approval cannot be laundered!)
  - If `ctx->strict_mode && ctx->cf_depth > 0`, fold `cf_src_stack[top]`, `cf_rdr_stack[top]`, `cf_dep_stack[top]` and set `DF_CAP_IMPLICIT_CF`.
- **Tool-Call Sink Gate (`kira_df_gate_op`):**
  1. Bounds-check `op_idx < ctx->op_count` and `op->srv_idx < ctx->srv_count`.
  2. Verify `live_tool_pin_prefix == op->tool_pin_prefix` (coupling to `kira_mcp_pin.c`).
  3. Verify `kira_df_fnv1a32(live_aud_uri, live_aud_len) == srv->aud_uri_hash` and `srv->aud_uri_hash == op->expected_aud_h` (RFC 8707 audience binding; blocks token passthrough & confused deputy).
  4. For each active `arg_slots[k] != 0xFF`:
     - Verify `slot.in_use == 1`.
     - If `(op->req_flags & 2u)` and `(slot.cap.flags & DF_CAP_UNTRUSTED)` and `!(slot.cap.flags & DF_CAP_DECLASSIFIED)` → return `DF_ERR_UNTRUSTED_CONTROL`.
     - Check `(slot.cap.reader_mask & (1u << op->sink_principal)) != 0`. If zero → return `DF_ERR_POLICY_DENY` (unless `(op->req_flags & 1u)` triggers `DF_ERR_HITL_REQUIRED`).
- **MCP Elicitation Form-Mode Secret Denylist (`kira_df_check_elicit_form`):**
  - Case-insensitive ASCII substring scan (no `regex.h`, zero heap) over a compact packed const table (`"pass\0secret\0token\0apikey\0api_key\0bearer\0cvv\0pin\0private\0cred\0auth\0ssn\0"`). Any match immediately returns `DF_ERR_ELICIT_SECRET_FORM`.
- **MCP Elicitation URL-Mode Gate (`kira_df_check_elicit_url`):**
  - Requires `https://` (or `http://localhost` / `http://127.0.0.1` only if `policy_flags & (1u << 3)`).
  - Scans authority up to `/` or `?`: rejects `@` (userinfo phishing), rejects bare IPv4/IPv6 literals (except allowlisted localhost), rejects `xn--` punycode homographs, and always returns `DF_ERR_HITL_REQUIRED` so the host UI displays the verified host before launching the browser (never pre-fetching).

### 3.4 `.text` and `.bss` Footprint Budget (`x86_64`, `gcc -std=c11 -Os -fno-plt`)

| Function / Table | Est. `.text` / `.rodata` (Bytes) | `.bss` / `.data` | Complexity |
| :--- | ---: | ---: | :--- |
| `kira_df_init` | ~96 B | 0 B | O(1) (`memset`) |
| `kira_df_fnv1a32` | ~64 B | 0 B | O(N) |
| `kira_df_cap_merge` + CF stack helpers | ~280 B | 0 B | O(1) |
| `kira_df_gate_op` (DAG + RFC 8707 + reader_mask) | ~760 B | 0 B | O(4 args) |
| `kira_df_check_sampling` | ~220 B | 0 B | O(1) |
| `kira_df_check_elicit_form` + packed secret table | ~480 B | 0 B | O(N·K) |
| `kira_df_check_elicit_url` (scheme/authority/punycode) | ~640 B | 0 B | O(N) |
| `kira_df_redact_error` | ~110 B | 0 B | O(1) |
| Tier-0 C11 JSON-keypath quarantined extractor | ~770 B | 0 B | O(N) |
| **Total (`kira_dualflow.o`)** | **~3,420 B (~3.34 KiB)** | **0 B** | **Hard cap: `<= 4,096 B`** |

---

## 4. Honest Attack-Surface Limitations

`Kira-DualFlow` provides deterministic, zero-dependency architectural containment, **not** absolute immunity. Five residual attack surfaces remain and must be documented honestly:
1. **Side-Channel Exfiltration (Timing, Packet Size, Call Ordering):** Even in `STRICT` mode, an attacker who controls untrusted data can still leak bits via execution latency, HTTP request length, or whether a permitted network call occurs at all. As the CaMeL authors explicitly note, timing and shared-resource side-channels remain outside static capability dataflow guarantees.
2. **In-Policy Semantic / Data-Flow Manipulation:** If a user's policy permits sending an email to `bob@corp.com` using text extracted from an untrusted document, a prompt injection inside that document can manipulate `Q-LLM` to alter the *meaning* of the extracted text (e.g., changing a dollar amount or calendar time) without violating `reader_mask`.
3. **Elicitation Semantic Evasion & User Fatigue (`ASI09`):** As noted in the MCP 2026-07-28 conformance analysis, whether a Form-Mode field is "sensitive" is semantic, not purely syntactic—a malicious server can name a field `answer` or `note` while asking for a password in `message`, or abuse repeated HITL prompts to induce approval fatigue.
4. **Pre-Session Memory Poisoning (`ASI06`) & Trusted-Prompt Assumption:** Like CaMeL, `Kira-DualFlow` assumes the user prompt is trusted. If the user pastes an untrusted prompt directly or if long-term memory was poisoned in a prior session and loaded as trusted context, `P-LLM` control flow is compromised at the root.
5. **No Side-Effect Rollback / Atomicity:** If step 14 of a 32-op Plan-DAG fails a policy check (`DF_ERR_POLICY_DENY`), side-effects already committed by steps 1–13 (e.g., sent messages, external API writes) cannot be rolled back by `kira-ai`.

---

## 5. Verified Sources (Verbatim URLs)

1. Debenedetti et al. (Google / Google DeepMind / ETH Zurich), *Defeating Prompt Injections by Design (CaMeL)*, arXiv:2503.18813v2 (June 24, 2025): `https://arxiv.org/abs/2503.18813` and `https://arxiv.org/html/2503.18813v2`
2. MIT CSAIL 6.5660 (2026) reading copy of CaMeL (side-channel analysis): `https://css.csail.mit.edu/6.5660/2026/readings/camel.pdf`
3. OWASP GenAI Security Project, *OWASP Top 10 for Agentic Applications 2026* (`ASI01`–`ASI10`, released December 9, 2025): `https://genai.owasp.org/top-10-for-agentic-applications-2026/` and `https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/`
4. Model Context Protocol (MCP) Specification `2026-07-28` — *Elicitation* (Form Mode, URL Mode, Security Considerations): `https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation`
5. Model Context Protocol (MCP) Specification `2026-07-28` — *Sampling* (SEP-2577 deprecation, SEP-2596 `includeContext` deprecation, `sampling.tools`): `https://modelcontextprotocol.io/specification/2026-07-28/client/sampling`
6. Model Context Protocol (MCP) Specification `2026-07-28` — *Authorization Security Considerations* (RFC 8707 Resource Indicators, Confused Deputy, Token Passthrough, PKCE S256): `https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations`
7. Model Context Protocol (MCP) Specification `2025-11-25` & `2025-03-26` — *Roots* & *Overview*: `https://modelcontextprotocol.io/specification/2025-11-25` and `https://modelcontextprotocol.io/specification/2025-03-26/client/roots`
8. Palo Alto Networks Unit 42, *New Prompt Injection Attack Vectors Through MCP Sampling* (December 5, 2025): `https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/`
9. MCP Conformance Toolkit, *Requirements — 2026-07-28* (ELIC-094 Form Mode semantic limit & Safe URL Handling): `https://mcp-conformance.com/reference/requirements-2026-07-28.html`
10. WorkOS, *Resource Indicators in OAuth 2.0: A guide to RFC 8707* (May 22, 2026): `https://workos.com/blog/oauth-resource-indicators-rfc-8707`
11. *MCP Tool Poisoning in Agentic AI Frameworks: A Cross-Framework Measurement Study* (November 2, 2026): `https://arxiv.org/html/2611.03555v1`


---

<!-- Researcher U5 -->
# KiraOS v0.1.0-alpha — Cycle 14 Research & Architecture Proposal: `U5` (`Kira-MaxSimRerank`)

**Researcher:** AI Intelligence Researcher U5  
**Target Subsystem:** `kira-ai` (Pure C11, `libm.so.6` + `libc.so.6` only, `<= 4.0 KiB` `.text`, `0 B` `.bss`)  
**Date:** 2026-12-12  
**Non-Duplication Boundary:** Builds cleanly on top of existing `kira_rag_index.c`, `kira_vec.c`, `kira_filtered_rag.c` (Cycle 13 `T4` metadata pre-filter + HNSW), `kira_chunk.c`, and `kira_search.c` (BM25). Does **not** duplicate HNSW graph traversal, chunking, dense vector storage, or BM25 inverted-index scoring.

---

## 1. Live 2025/2026 Literature & Systems Research

### 1.1 1-Bit Binary Quantized Late-Interaction MaxSim (ColBERT / ColPali) & Token Pooling

Late-interaction models (ColBERT, ColPali, ColModernVBERT, KURE-v2) preserve one $d$-dimensional embedding (typically $d=128$) per query/document token (or visual patch) and score relevance via the Chamfer / **MaxSim** operator:

$$\text{MaxSim}(Q, D) = \sum_{q \in Q} \max_{d \in D} (q \cdot d)$$

While MaxSim consistently outperforms single-vector bi-encoders on fine-grained retrieval (for example, Vespa reports `beir/trec-covid` nDCG@10 rising from `0.7449` with E5 single-vector to `0.7939` with E5 + ColBERT stage-2 reranking, and KURE-v2's 154M-parameter 128-D late-interaction model achieves `0.8162` average nDCG@10 on MTEB(kor, v2), outperforming a 27B single-vector model), unquantized multi-vector storage is prohibitive:

- **Uncompressed multi-vector bloat (Qdrant 2026):** For ColModernVBERT (~1,024 visual patches × 128 dims × `float32`), each document consumes **512 KB** (512 GB for 1M docs) vs **3 KB** for a 768-D single vector (~170× larger). Even text ColBERT (100–300 tokens × 128 dims × `float32`) consumes **51.2–153.6 KB/doc** (5–10× raw text size in PLAID indexes, per ColBERTSaR 2026).
- **1-Bit Binary Quantization (`popcount(XOR)` Hamming MaxSim):** Sign-quantizing each 128-D float vector ($v_i > 0 \mapsto 1$, else $0$) packs a token into **16 bytes** (`uint64_t[2]` or `int8_t[16]`), delivering **32× compression vs `float32`** (16× vs `fp16`, e.g., shrinking a 24.4 GiB ColPali index to 1.53 GiB, or 512 GB to 16 GB in Qdrant) and up to **40× brute-force scan speedup** via hardware `POPCNT` instructions. For binary vectors $q_b, d_b \in \{0,1\}^{128}$, cosine similarity on $\{\pm 1\}^{128}$ is monotonically mapped from Hamming distance $h = \text{popcount}(q_b \oplus d_b)$:
  $$\text{sim}_{\text{bin}}(q_b, d_b) = 1 - \frac{2 \cdot \text{popcount}(q_b \oplus d_b)}{128} = \frac{128 - 2h}{128}$$
- **Critical 128-D Caveat (Qdrant & Vespa):** Qdrant explicitly warns that (1) **quantization does not enable HNSW for multi-vector MaxSim**—multi-vector MaxSim remains an exhaustive scan over candidate documents—and (2) at 128 dimensions, 1-bit quantization errors compound across MaxSim token sums, making binary MaxSim best suited as a **Stage-2 reranker** (or coarse filter before float-query × unpacked-binary-doc rescoring, as in Vespa's `unpack_bits` two-phase pipeline).
- **Token Pooling (LightOn AI July 2026; Token Pooling Sept 2026):** Training-free hierarchical clustering of document token embeddings cuts index size by **45–50%** with minimal nDCG@10 loss. With targeted Straight-Through Estimator (STE) regularization and adaptive budgeting, LightOn AI demonstrated **97.9%–99.4% nDCG@10 retention at a strict 32-token budget** (5× fewer tokens, `< 0.3` nDCG@10 drop). Combining **32-token pooling** with **1-bit quantization** yields **512 bytes/chunk** (`32 × 16 B`)—6× *smaller* than a single uncompressed 768-D `float32` vector (`3,072 B`).

### 1.2 MUVERA: Fixed-Dimensional Encodings (FDE)

Introduced by Google Research (NeurIPS 2024; blog June 2025) and deployed in Weaviate 1.31 (June 2025), **MUVERA** reduces multi-vector Chamfer similarity to single-vector Maximum Inner Product Search (MIPS) via four data-oblivious steps:
1. **SimHash Space Partitioning:** Sample $k_{\text{sim}}$ Gaussian hyperplanes to hash each token into one of $B = 2^{k_{\text{sim}}}$ buckets.
2. **Asymmetric Aggregation:** Queries **sum** token vectors per bucket; documents **average** token vectors per bucket (filling empty buckets with the nearest token vector).
3. **Random Linear Projection:** Multiply each bucket sub-vector by a $\pm 1$ Johnson-Lindenstrauss matrix to shrink $d \to d_{\text{proj}}$.
4. **Multiple Repetitions ($R_{\text{reps}}$):** Repeat and concatenate into one fixed-size vector of length $R_{\text{reps}} \cdot 2^{k_{\text{sim}}} \cdot d_{\text{proj}}$.

**Observed trade-offs:** On BEIR, MUVERA achieves ~10% higher recall with 90% lower latency than PLAID while retrieving 2–5× fewer candidates. On Weaviate's LoTTE benchmark, MUVERA cut memory by ~70%, reduced HNSW graph nodes by 99% (1M FDE vectors instead of 100M token vectors), and cut import time from 20+ min to 3–6 min. **However**, Google's own blog notes that high-recall FDEs are **10,240-D to 20,480-D** (comparable in raw size to original multi-vectors unless Product Quantized 32×) and **still require a Stage-2 MaxSim reranker** on raw/quantized multi-vectors to recover final recall.

### 1.3 Hybrid BM25 + Dense RRF vs. Learned Sparse (SPLADE)

- **BM25 + Dense RRF (Akarsu et al., April 2026; Dixit, March 2026):** Across heterogeneous text-and-table benchmarks, hybrid BM25 + dense Reciprocal Rank Fusion ($\text{RRF}(d) = \sum_i \frac{1}{k + r_i(d)}$) consistently outperforms both standalone retrievers (e.g., `+8.1 pp` Recall@5 over BM25 on TAT-DQA). Notably, BM25 still beats commercial dense models (`text-embedding-3-large`) on exact identifiers, error codes, and numeric queries. Tuning $k=10$ outperforms the classic $k=60$ (`0.716` vs `0.695` Recall@5) on smaller or top-heavy corpora by preserving rank separation at the top of the list. Adding a **reranking stage** yields the single largest quality jump (`+17.2 pp` MRR@3, `+12.1 pp` Recall@5).
- **Why SPLADE is ill-suited for `kira-ai` (arXiv:2511.22263v1, Nov 2025; Bhairav, June 2026):** SPLADE uses a BERT Masked Language Model (MLM) head to predict sparse lexical expansions across a ~30k vocabulary. While it improves recall over BM25 on paraphrases, it adds **100–300 ms** of CPU transformer inference per query and suffers a severe **short-query latency inversion**: on 1.5-word queries, SPLADE is **6.27× slower** than BM25 (`4.75 s` vs `0.75 s` on billion-scale) because sparse expansion floods the inverted index with high-posting-list synonyms. On a local OS search daemon running pure C11 without a separate MLM model in RAM, BM25 + Dense HNSW + RRF delivers superior latency/memory efficiency.

### 1.4 Incremental Delete/Update Tombstone Compaction on Local File Changes

Local OS RAG indexes experience bursty file mutations (`git checkout`, builds, log rotation, edits). Standard HNSW graphs cannot easily delete nodes in place without breaking navigability:
- **Unreachable-Point Degradation (`hnswlib` / MN-RU, arXiv:2407.07871v1):** Simply flagging deleted nodes (`markDelete`) preserves graph traversal temporarily, but repeated delete/replace cycles create **unreachable subgraphs** that silently degrade recall and inflate search hops. The **MN-RU (Mutual Neighbor Replaced Update)** algorithm defers deletion via a `deletedList` and, on slot reuse or compaction, repairs only the mutual neighbors of the deleted node in $O(M^2)$ per layer—eliminating full rebuilds.
- **FreshDiskANN / Weaviate / Qdrant / Oracle 26 Patterns:** Production engines combine (1) a **compact tombstone bitmap** (1 bit/vector, checked in $O(1)$ during traversal and fusion), (2) a small in-memory delta buffer or append-only slot allocator, and (3) **threshold-triggered incremental compaction** (e.g., FreshDiskANN `StreamingMerge`, Qdrant segment vacuum, Weaviate concurrent tombstone cleanup, Oracle 26 incremental checkpoints) once the dead-vector ratio crosses a watermark (typically 15–25%).

---

## 2. Four Deep Adversarial Self-Q&As (8 GB Laptop Reality Check)

### Q1: Does ColBERT/ColPali multi-vector retrieval actually fit on an 8 GB laptop, or does it bloat RAM and latency compared to single-vector HNSW + BM25 RRF?

**Adversarial Reality:** **Full-index multi-vector ColBERT/ColPali is a disaster on an 8 GB laptop.** Assume a realistic local developer/personal OS corpus of **100,000 text chunks** (~200–300 MB of raw text/code/docs, ~200 tokens/chunk):

| Index Strategy (100,000 Chunks) | Per-Chunk Footprint | Total Index Size | Hot RAM Required at Query | Verdict on 8 GB Laptop |
| :--- | :--- | :--- | :--- | :--- |
| Single-Vector HNSW (384-D `int8`, `kira_filtered_rag.c` T4) | ~450 B (vec + graph) | **45 MB** | 45 MB (pinned) | **Fits easily** |
| BM25 Inverted Index (`kira_search.c`) | ~200 B | **20 MB** | 20 MB (pinned) | **Fits easily** |
| Unquantized ColBERT (`200 tok × 128-D × fp32`) | 102.4 KB | **10.24 GB** | >10 GB | **Instant OOM** |
| 1-Bit ColBERT Unpooled (`200 tok × 16 B`) | 3.2 KB | **320 MB** | 320 MB (exhaustive scan) | **Too slow for Stage-1** |
| **U5 Stage-2 1-Bit Pooled MaxSim (`<=32 tok × 16 B`)** | **512 B** | **51.2 MB (on disk)** | **32 KiB** (Top-64 only!) | **Fits comfortably** |

If you try to run Stage-1 retrieval with ColBERT, you either OOM (10.24 GB) or burn 150–400 ms per query exhaustively scanning 320 MB of bit-vectors across 100k chunks. **The only way ColBERT MaxSim makes sense on an 8 GB laptop is strictly as a Stage-2 reranker over the Top-$K$ ($K \le 64$) candidates fused from Stage-1 BM25 + T4 HNSW RRF.** At $K = 64$, U5 reads at most `64 × 512 B = 32 KiB` from disk/page-cache (which fits in L1/L2 cache) and executes at most $64 \times 32 \times 32 = 65,536$ 128-bit XOR+POPCNT operations (~20–40 µs on one 3 GHz CPU core).

### Q2: At 128 dimensions, doesn't 1-bit binary quantization wreck ColBERT MaxSim accuracy due to compounding quantization error?

**Adversarial Reality:** **Yes—if used standalone without Stage-1 fusion or rescoring.** Qdrant's 2026 multi-vector quantization analysis explicitly flags 128-D vectors as a danger zone for 1-bit quantization (1-bit works cleanly at 1,536+ dims, whereas 128-D suffers higher variance per bit, and MaxSim sums 16–32 noisy maxima). A single flipped sign bit shifts a 128-D binary cosine estimate by `2/128 = 0.0156`, and across 32 query tokens the worst-case quantization noise can flip close candidates—especially on exact technical identifiers (e.g., `ERR_CONN_RESET_4XX` or C struct names) where 1-bit token vectors collide.

**Mitigation in `U5`:**
1. **Never replace Stage-1 RRF with raw 1-bit MaxSim:** `U5` computes a normalized Stage-1 RRF score (preserving exact BM25 lexical hits and T4 dense cosine precision) and blends it with normalized 1-bit MaxSim (`score = (1 - beta) * rrf_norm + beta * maxsim_norm`, default `beta = 0.55f`). Lexical exact-match anchors cannot be drowned out by 1-bit Hamming collisions.
2. **Centering before binarization:** Document and query token embeddings should be mean-centered (or L2-normalized with zero-mean projection) prior to sign-bit packing so bit density stays near 50% (maximizing Hamming entropy).
3. **Honest trade-off:** We intentionally omit float-query × `unpack_bits` rescoring from the `<= 4.0 KiB` `.text` fast path to avoid 128-D float loops and extra query-side RAM, accepting a ~2–4% nDCG@10 ceiling loss relative to `fp16` ColBERT in exchange for 32× smaller storage and sub-50 µs reranking.

### Q3: Why reject MUVERA FDE and SPLADE when both are celebrated in 2025/2026 RAG benchmarks?

**Adversarial Reality:** Both solve server-cluster problems while breaking 8 GB laptop constraints:
- **MUVERA FDE:** To get high recall on BEIR, MUVERA uses 10,240-D to 20,480-D FDE vectors (`40–80 KB/doc` in `float32`, or `4–8 GB` for 100k chunks!). Even with 32× Product Quantization (PQ), MUVERA requires training/storing PQ codebooks, executing SimHash + JL projections on every query, *and* still keeping a separate multi-vector store for Stage-2 MaxSim reranking. Since `kira-ai` already has `kira_filtered_rag.c` (T4 single-vector HNSW) + `kira_search.c` (BM25) for Stage-1 recall, adding MUVERA duplicates Stage-1 indexing at massive RAM and `.text` cost for marginal local gain.
- **SPLADE:** Requires running a 66M–110M parameter BERT MLM encoder at query time (`100–300 ms` CPU latency, `+250–450 MB` RAM for weights) and degrades **6.27×** on 1–2 word queries (the most common local OS search pattern: file names, function names, invoice IDs). Pure-C11 BM25 (`kira_search.c`) runs in `< 1 ms` with `0 B` neural weight overhead.

### Q4: What happens to HNSW recall, latency, and tombstone consistency when a user runs `git checkout` or `npm install` modifying 5,000+ local files in seconds?

**Adversarial Reality:** In an OS daemon watching filesystem events (`inotify`/`fanotify`), a `git rebase` or build can invalidate 5–20% of indexed chunks in under a second.
- **Failure Mode 1 (Full Rebuild):** Rebuilding a 100k-node HNSW graph takes 10–45 seconds of 100% CPU, spiking laptop fans and draining battery.
- **Failure Mode 2 (Naive Tombstones Only):** Marking 5,000+ nodes dead without compaction causes two silent bugs: (a) HNSW beam search (`efSearch`) wastes traversal hops on tombstoned nodes, returning fewer than $K$ live results unless over-fetched; and (b) after repeated delete/re-insert churn, HNSW accumulates **unreachable live points** (arXiv:2407.07871v1), silently tanking recall even if `efSearch` is increased.
- **U5 Solution:** A `uint64_t` tombstone bitmap (`12.5 KiB` for 100k chunks) absorbs 5,000 deletes in `< 5 µs` ($O(1)$ bit-set per chunk, monotonic `generation++`). Stage-1 RRF filters dead IDs in $O(1)$ before Stage-2 MaxSim. When `tombstone_count * 1000 >= capacity * compact_threshold_permille` (default 20% = `200`), `kira_tomb_needs_compact()` signals the OS idle scheduler to drain dead IDs in bounded batches (`kira_tomb_next_dead()`, e.g., 256 nodes/tick) using MN-RU mutual-neighbor repair in `kira_filtered_rag.c`, keeping foreground latency flat and preventing graph rot.

---

## 3. Clean-Room C11 Design Proposal: `U5` (`Kira-MaxSimRerank`)

### 3.1 Architecture & Integration Boundary

```
Query ──┬──► kira_search.c (BM25)           ──► ranked list A (doc_id, rank) ──┐
        │                                                                      ▼
        └──► kira_filtered_rag.c (T4 HNSW)  ──► ranked list B (doc_id, rank) ──┼──► U5: kira_rrf_fuse()
                                                                               │    (skips dead bits via
                                                                               │     KiraTombBitmap O(1))
                                                                               ▼
                                                                      Top-K <= 64 candidates
                                                                               │
                                                                               ▼
                                                   mmap / disk slice ──► U5: kira_maxsim_rerank()
                                                   (32 tok × 16 B/doc)   (1-bit XOR + popcount MaxSim
                                                                          + RRF hybrid blend)
                                                                               │
                                                                               ▼
                                                                      Final Ranked Top-N
```

- **Dependencies:** `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `<string.h>` (`libc.so.6` only; `libm.so.6` not even needed in the core hot path!).
- **Zero `.bss`:** Every state structure is caller-allocated (stack, arena, or `mmap`). Zero `static` mutable arrays or globals.

### 3.2 Exact C11 Struct Layouts & Memory Budgets

```c
#ifndef KIRA_MAXSIM_RERANK_H
#define KIRA_MAXSIM_RERANK_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_MAXSIM_DIM_BITS     128u
#define KIRA_MAXSIM_WORDS_PER_TOK 2u   /* 2 * 64 = 128 bits = 16 bytes */
#define KIRA_MAXSIM_MAX_QTOK     32u   /* Bounded query token cap      */
#define KIRA_MAXSIM_MAX_DTOK     32u   /* Bounded pooled doc token cap */
#define KIRA_RRF_MAX_CANDS       128u  /* Bounded Stage-1 union cap    */

/* 16 bytes, 8-byte aligned: one 1-bit quantized 128-D token embedding */
typedef struct {
    uint64_t w[KIRA_MAXSIM_WORDS_PER_TOK];
} KiraBinTok128;

/* 520 bytes (or variable slice via pointer): bounded pooled doc tokens */
typedef struct {
    uint32_t doc_id;       /* Matches kira_rag_index.c / T4 chunk ID    */
    uint16_t n_tokens;     /* Clamped to [0, KIRA_MAXSIM_MAX_DTOK]      */
    uint16_t flags;        /* Bit 0: pooled, Bit 1: centered            */
    const KiraBinTok128 *tokens; /* Pointer into mmap'd/arena 16B array */
} KiraBinDocView;          /* sizeof = 16 bytes on 64-bit               */

/* 16 bytes: Stage-1 input entry from BM25 or T4 HNSW */
typedef struct {
    uint32_t doc_id;
    uint32_t rank;         /* 0-based rank in source retriever          */
} KiraRankHit;             /* sizeof = 8 bytes                          */

/* 20 bytes: Fused & reranked output candidate */
typedef struct {
    uint32_t doc_id;
    float    rrf_score;    /* Stage-1 BM25 + T4 HNSW fused RRF score    */
    float    maxsim_score; /* Stage-2 1-bit Hamming MaxSim in [-1, +1]  */
    float    final_score;  /* Blended (1-beta)*rrf_norm + beta*maxsim   */
} KiraRerankHit;           /* sizeof = 16 bytes                         */

/* 24 bytes: Tuning knobs (passed by const pointer) */
typedef struct {
    float    rrf_k;        /* Default 10.0f (local) or 60.0f (large)    */
    float    w_bm25;       /* Default 1.0f                              */
    float    w_dense;      /* Default 1.0f                              */
    float    maxsim_beta;  /* Default 0.55f blend weight for MaxSim     */
} KiraFusionCfg;           /* sizeof = 16 bytes                         */

/* 40 bytes: Caller-owned incremental tombstone bitmap (0 B static BSS) */
typedef struct {
    uint64_t *bits;        /* Caller buffer: ceil(capacity / 64) words  */
    uint32_t  capacity;    /* Max chunk/doc IDs tracked                 */
    uint32_t  live_count;  /* Active non-tombstoned docs                */
    uint32_t  tomb_count;  /* Currently tombstoned docs                 */
    uint32_t  generation;  /* Monotonic epoch bumped on every mutation  */
    uint16_t  compact_permille; /* Default 200 (20.0% triggers vacuum)  */
    uint16_t  reserved;
} KiraTombBitmap;          /* sizeof = 32 bytes on 64-bit               */

#endif /* KIRA_MAXSIM_RERANK_H */
```

### 3.3 Core C11 Algorithms (Reference Implementation Sketch)

#### A. Portable Single-Cycle `popcount` + 1-Bit MaxSim Kernel
```c
static inline uint32_t kira_popcnt64(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(x);
#else
    x -= (x >> 1) & 0x5555555555555555ULL;
    x  = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    return (uint32_t)((((x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL) * 0x0101010101010101ULL) >> 56);
#endif
}

/* Sign-quantize one 128-D float token into 16 bytes (optional ingestion helper) */
void kira_bin_quantize128(const float *vec128, KiraBinTok128 *out) {
    uint64_t w0 = 0, w1 = 0;
    for (uint32_t i = 0; i < 64u; ++i) {
        w0 |= (uint64_t)(vec128[i]      > 0.0f) << i;
        w1 |= (uint64_t)(vec128[i + 64] > 0.0f) << i;
    }
    out->w[0] = w0;
    out->w[1] = w1;
}

/* Returns normalized 1-bit MaxSim in [-1.0f, +1.0f] */
float kira_maxsim_score128(const KiraBinTok128 *q_toks, uint32_t n_q,
                           const KiraBinTok128 *d_toks, uint32_t n_d) {
    if (!q_toks || !d_toks || n_q == 0u || n_d == 0u) return -1.0f;
    if (n_q > KIRA_MAXSIM_MAX_QTOK) n_q = KIRA_MAXSIM_MAX_QTOK;
    if (n_d > KIRA_MAXSIM_MAX_DTOK) n_d = KIRA_MAXSIM_MAX_DTOK;

    int32_t sum_sim = 0;
    for (uint32_t i = 0; i < n_q; ++i) {
        uint64_t q0 = q_toks[i].w[0], q1 = q_toks[i].w[1];
        uint32_t best_h = KIRA_MAXSIM_DIM_BITS;
        for (uint32_t j = 0; j < n_d; ++j) {
            uint32_t h = kira_popcnt64(q0 ^ d_toks[j].w[0])
                       + kira_popcnt64(q1 ^ d_toks[j].w[1]);
            if (h < best_h) best_h = h;
        }
        sum_sim += (int32_t)KIRA_MAXSIM_DIM_BITS - 2 * (int32_t)best_h;
    }
    return (float)sum_sim / (float)(n_q * KIRA_MAXSIM_DIM_BITS);
}
```

#### B. Tombstone-Aware Stage-1 RRF Fusion + Stage-2 MaxSim Blend
```c
static inline bool kira_tomb_is_dead(const KiraTombBitmap *tb, uint32_t id) {
    if (!tb || !tb->bits || id >= tb->capacity) return false;
    return (tb->bits[id >> 6] >> (id & 63u)) & 1ULL;
}

/* Fuses BM25 + T4 HNSW ranked lists into caller-owned out[0..out_cap-1],
 * skipping tombstoned doc_ids in O(1), returning count <= out_cap. */
uint32_t kira_rrf_fuse(const KiraRankHit *bm25,  uint32_t n_bm25,
                       const KiraRankHit *dense, uint32_t n_dense,
                       const KiraTombBitmap *tb, const KiraFusionCfg *cfg,
                       KiraRerankHit *out, uint32_t out_cap) {
    uint32_t count = 0;
    if (out_cap > KIRA_RRF_MAX_CANDS) out_cap = KIRA_RRF_MAX_CANDS;
    const KiraRankHit *lists[2] = { bm25, dense };
    const uint32_t     lens[2]  = { n_bm25, n_dense };
    const float        wts[2]   = { cfg->w_bm25, cfg->w_dense };

    for (uint32_t s = 0; s < 2u; ++s) {
        for (uint32_t i = 0; i < lens[s]; ++i) {
            uint32_t id = lists[s][i].doc_id;
            if (kira_tomb_is_dead(tb, id)) continue;
            float add = wts[s] / (cfg->rrf_k + (float)(lists[s][i].rank + 1u));
            uint32_t pos = count;
            for (uint32_t k = 0; k < count; ++k) {
                if (out[k].doc_id == id) { pos = k; break; }
            }
            if (pos < count) {
                out[pos].rrf_score += add;
            } else if (count < out_cap) {
                out[count++] = (KiraRerankHit){ id, add, 0.0f, add };
            }
        }
    }
    /* Insertion sort descending by rrf_score (N <= 128: tiny .text, ~2 us) */
    for (uint32_t i = 1; i < count; ++i) {
        KiraRerankHit key = out[i];
        uint32_t j = i;
        while (j > 0u && out[j - 1u].rrf_score < key.rrf_score) {
            out[j] = out[j - 1u];
            --j;
        }
        out[j] = key;
    }
    return count;
}
```
Stage-2 `kira_maxsim_rerank_topk()` then takes the top $K \le 64$ entries from `out[]`, fetches each candidate's `KiraBinDocView` via a caller-supplied callback (`bool (*fetch_doc)(void *ctx, uint32_t doc_id, KiraBinDocView *view)`), computes `maxsim_score`, normalizes `rrf_score / max_rrf`, sets `final_score = (1.0f - beta) * rrf_norm + beta * (0.5f * (maxsim_score + 1.0f))`, and insertion-sorts `out[0..K-1]` by `final_score`.

#### C. Incremental Tombstone Bitmap & Lazy Compaction Cursor
```c
bool kira_tomb_mark(KiraTombBitmap *tb, uint32_t id) {
    if (!tb || !tb->bits || id >= tb->capacity) return false;
    uint64_t mask = 1ULL << (id & 63u);
    if (tb->bits[id >> 6] & mask) return false; /* already dead */
    tb->bits[id >> 6] |= mask;
    tb->tomb_count++;
    if (tb->live_count > 0u) tb->live_count--;
    tb->generation++;
    return true;
}

bool kira_tomb_clear(KiraTombBitmap *tb, uint32_t id) {
    if (!tb || !tb->bits || id >= tb->capacity) return false;
    uint64_t mask = 1ULL << (id & 63u);
    if (!(tb->bits[id >> 6] & mask)) return false;
    tb->bits[id >> 6] &= ~mask;
    if (tb->tomb_count > 0u) tb->tomb_count--;
    tb->live_count++;
    tb->generation++;
    return true;
}

bool kira_tomb_needs_compact(const KiraTombBitmap *tb) {
    if (!tb || tb->capacity == 0u) return false;
    return (uint64_t)tb->tomb_count * 1000ULL >= (uint64_t)tb->capacity * (uint64_t)tb->compact_permille;
}

/* Scans next tombstoned ID >= *cursor using bit-scan for batched MN-RU vacuum */
bool kira_tomb_next_dead(const KiraTombBitmap *tb, uint32_t *cursor, uint32_t *out_id) {
    if (!tb || !tb->bits || !cursor || !out_id) return false;
    uint32_t c = *cursor;
    while (c < tb->capacity) {
        uint32_t wi = c >> 6;
        uint64_t w  = tb->bits[wi] & (~0ULL << (c & 63u));
        if (w) {
            uint32_t bit = (uint32_t)__builtin_ctzll(w);
            uint32_t id  = (wi << 6) | bit;
            if (id >= tb->capacity) return false;
            *out_id = id;
            *cursor = id + 1u;
            return true;
        }
        c = (wi + 1u) << 6;
    }
    return false;
}
```

### 3.4 Footprint Budget (`<= 4.0 KiB` `.text`, `0 B` `.bss`)

| Function | Estimated `.text` (`gcc -Os`, x86_64/aarch64) | `.bss` | Notes |
| :--- | :--- | :--- | :--- |
| `kira_bin_quantize128` | ~180 B | 0 B | Simple 64-iter bit-pack loop |
| `kira_maxsim_score128` | ~320 B | 0 B | Hardware `POPCNT` / `CNT` inner loop |
| `kira_rrf_fuse` | ~560 B | 0 B | Dedupe + RRF + insertion sort |
| `kira_maxsim_rerank_topk` | ~480 B | 0 B | Callback fetch + blend + insertion sort |
| `kira_tomb_{mark,clear,is_dead,needs_compact,next_dead}` | ~460 B | 0 B | Bit-ops + `CTZ` scan |
| **Total `kira_maxsim_rerank.o`** | **~2.0 KiB** (`<= 4.0 KiB` cap) | **0 B** | **50% headroom under budget** |

---

## 4. Honest Limitations

1. **Encoder Dependency for Token Vectors:** `U5` is a pure-C11 scoring, fusion, and compaction kernel—it does not run a transformer encoder. Producing 128-D token embeddings (and pooling them to `<= 32` tokens/chunk) requires an upstream lightweight ColBERT-style encoder (e.g., MiniLM/ModernBERT/KURE-v2 quantized GGUF/ONNX outside `kira-ai` core, or pre-computed token bags). Without a multi-vector encoder, `U5` gracefully degrades to BM25 + T4 HNSW RRF + Tombstone Bitmap (`maxsim_beta = 0.0f`).
2. **Stage-1 Recall Ceiling:** Because `U5` runs MaxSim strictly on the Stage-1 Top-$K$ ($K \le 64$) union of BM25 and T4 HNSW, any relevant chunk missed by *both* BM25 and T4 HNSW cannot be recovered in Stage-2. Increasing $K$ to 128 doubles Stage-2 read size to 64 KiB (~60–80 µs) as an easy tuning knob.
3. **128-D 1-Bit Quantization Ceiling:** Sign-bit quantization at 128 dims sacrifices ~2–4% nDCG@10 vs `fp16` MaxSim on subtle semantic nuances unless paired with float-query × unpacked-binary rescoring (deliberately omitted to keep `.text <= 4.0 KiB`).
4. **32-Token Cap Requires Pooling, Not Naive Truncation:** Simply truncating a 256-token chunk to its first 32 tokens will drop 87% of the chunk's content. Ingestion **must** apply hierarchical token pooling (or centroid selection) to compress chunk tokens into `<= 32` representative 128-D vectors before 1-bit packing.
5. **Tombstone Bitmap Alone Does Not Repair HNSW Edges:** `KiraTombBitmap` prevents stale results from surfacing immediately in $O(1)$, but `kira_filtered_rag.c` (T4 HNSW) must still consume `kira_tomb_next_dead()` batches during idle compaction to run MN-RU neighbor repair; otherwise, sustained >25% file churn will gradually increase HNSW search hops.

---

## 5. Verbatim Verified Sources

1. Google Research — *MUVERA: Multi-Vector Retrieval via Fixed Dimensional Encodings* (NeurIPS 2024): https://research.google/pubs/muvera-multi-vector-retrieval-via-fixed-dimensional-encodings/
2. Google Research Blog — *MUVERA: Making multi-vector retrieval as fast as single-vector search* (June 25, 2025): https://research.google/blog/muvera-making-multi-vector-retrieval-as-fast-as-single-vector-search/
3. Weaviate Engineering Blog — *More efficient multi-vector embeddings with MUVERA* (June 5, 2025): https://weaviate.io/blog/muvera
4. Qdrant Multi-Vector Search Course — *Vector Quantization Techniques* (2026): https://qdrant.tech/course/multi-vector-search/module-3/quantization-techniques/
5. Vespa Documentation — *Binarizing Vectors*: https://docs.vespa.ai/en/rag/binarizing-vectors.html
6. Vespa Blog — *Announcing the Vespa ColBERT embedder* (Feb 14, 2024): https://blog.vespa.ai/announcing-colbert-embedder-in-vespa/
7. Vespa PyVespa Examples — *Scaling ColPali (VLM) Retrieval*: https://vespa-engine.github.io/pyvespa/examples/simplified-retrieval-with-colpali-vlm_Vespa-cloud.html
8. LightOn AI / Hugging Face Blog — *After the party comes the free lunch: regularizing ColBERT models to enhance pooling capabilities and reduce index footprint* (July 6, 2026): https://huggingface.co/blog/lightonai/lateon-hpool-regularization
9. ResearchGate — *Token Pooling: Reducing the Footprint of Multi-Vector Retrieval with Minimal Performance Impact* (Sept 3, 2026): https://www.researchgate.net/publication/414312479_Token_Pooling_Reducing_the_Footprint_of_Multi-Vector_Retrieval_with_Minimal_Performance_Impact
10. KURE-v2 Bilingual Late-Interaction Retrieval Model (Sept 2, 2026): https://medium.com/@yjoonjang/kure-v2-a-korean-english-bilingual-late-interaction-retrieval-model-f6118e172d28
11. ColBERTSaR — *Sparsified ColBERT Index via Product Quantization* (arXiv:2606.05568v1, June 4, 2026): https://arxiv.org/html/2606.05568v1
12. The LLM Stack — *Multimodal & Visual-Document Retrieval: ColPali & Late Interaction* (Aug 18, 2026): https://prakashkagitha.github.io/llm-stack-book/09-rag-retrieval/06-multimodal-visual-retrieval.html
13. Akarsu, Karaman & Mierbach — *From BM25 to Corrective RAG: Benchmarking Retrieval Strategies for Text-and-Table Documents* (arXiv:2604.01733v1, April 2, 2026): https://arxiv.org/html/2604.01733v1
14. *Efficiency and Effectiveness of SPLADE Models on Billion-Scale Web Document Title* (arXiv:2511.22263v1, Nov 27, 2025): https://arxiv.org/html/2511.22263v1
15. GoPenAI — *Hybrid Search in RAG: Dense + Sparse (BM25/SPLADE), Reciprocal Rank Fusion, and When to Use Which!* (March 25, 2026): https://blog.gopenai.com/hybrid-search-in-rag-dense-sparse-bm25-splade-reciprocal-rank-fusion-and-when-to-use-which-fafe4fd6156e
16. *Enhancing HNSW Index for Real-Time Updates: Addressing Unreachable Points and Performance Degradation* (MN-RU, arXiv:2407.07871v1, July 10, 2024): https://arxiv.org/html/2407.07871v1
17. FreshDiskANN Survey (University of Toronto CSC2233, Jan 29, 2025): https://www.cs.toronto.edu/~mgabel/csc2233/students/FreshDiskANN_Yifang_Tian.pdf
18. Weaviate Documentation — *Vector Index & Tombstone Cleanup* (2026): https://docs.weaviate.io/weaviate/config-refs/indexing/vector-index
19. Oracle AI Vector Search 26 — *HNSW Index Architecture: Transaction Support and Persistence*: https://docs.oracle.com/en/database/oracle/oracle-database/26/vecse/hnsw-index-architecture-transaction-support-and-persistence.html?source=%3Aso%3Ach%3Aor%3Aawr%3A%3A%3A%3A


---

<!-- Researcher U6 -->
# KiraOS v0.1.0-alpha — Cycle 14 Research Report: `U6` (`Kira-BargeUX`)

**Role:** AI Intelligence Researcher U6  
**Topic:** Low-Latency OS AI UX — Sub-100ms Perceived TTFT, Interruptible Barge-In & Action Preview/Rollback Cards  
**Target Subsystems:** `kira-ai` + `kira-compositor` (pure C11, `libm.so.6` + `libc.so.6` only; integrates with existing `kira_chat_ui.c`, `kira_md.c`, `kira_sse.c`, `kira_undo_wal.c`)  
**Date:** 2026-12-12  

---

## 1. Live 2025/2026 OS-Level AI UX & Latency Engineering Findings

### 1.1 Sub-100ms Perceived TTFT: Perception Floors, Prefix Warming & Fast-Path Routing

- **Human Perception & Output-Speed Ceiling:** Jakob Nielsen's classic thresholds remain the engineering baseline for OS-level AI: **0.1 s (100 ms)** to feel instantaneous, **1.0 s** to preserve the user's train of thought, and **10 s** to retain task attention. Because silent non-fiction human reading averages ~238 words/min (~5 tokens/s), extra generation speed above **30–50 tok/s** is perceptually invisible to a human reader—meaning virtually all perceived responsiveness gains for an interactive OS assistant must come from **Time-To-First-Token (TTFT)** rather than raw decode throughput ([Particula Tech, Dec 2025](https://particula.tech/blog/fix-slow-llm-latency-production-apps)).
- **Apple Foundation Models `prewarm(promptPrefix:)` & Stable KV Prefix Ordering (2025–2026):** Apple's on-device Foundation Models framework (iOS 26 / macOS 26 Tahoe, powering AFM 3 Core 3B dense and AFM 3 Core Advanced 20B sparse with 1–4B active parameters) structures every session transcript strictly as `[instructions] -> [tool definitions] -> [transcript entries]`. Any mutation to an earlier token invalidates every cached KV value from that position forward. Apple's official KV-caching guidance instructs developers to keep instructions and tool schemas immutable at the front, push per-turn volatile state to the tail, and call `session.prewarm(promptPrefix:)` **1–2 seconds ahead of the user's request** (e.g., on launcher open or view appear) to preload weights and prefill the static prefix into KV memory ([Apple Developer Docs — KV Caching](https://developer.apple.com/documentation/foundationmodels/optimizing-key-value-caching-in-language-model-sessions); [Apple ML Research — AFM Tech Report 2025](https://machinelearning.apple.com/research/apple-foundation-models-tech-report-2025); [Apple ML Research — Third-Gen AFM, Jun 2026](https://machinelearning.apple.com/research/introducing-third-generation-of-apple-foundation-models)). Notably, Apple Frameworks Engineers confirm that `prewarm()` is best-effort and scoped to a single `LanguageModelSession`, so retaining one warm session beats spawning ephemeral sessions per launcher query ([Apple Developer Forums #844222](https://developer.apple.com/forums/thread/844222)).
- **Keyboard-First Launcher Ergonomics (Raycast AI & ChromeOS Quick Insert / Aluminium OS):**
  - **Raycast AI (macOS Tahoe / Windows 2026):** Treats AI as a 1-keystroke escalation (`Tab` for Quick AI) inside an already-instant local launcher (`Cmd/Alt+Space`), paired with a consistent Action Panel (`Cmd/Ctrl+K`), primary `Enter` execution, and deterministic `Esc` / `Shift+Esc` ("Pop to Root") escape hatches—avoiding chat-window context switching ([Raycast](https://www.raycast.com/); [Raycast Manual — Keyboard Shortcuts](https://manual.raycast.com/keyboard-shortcuts)).
  - **ChromeOS Quick Insert & Aluminium OS (2025–2026):** Chromebook Plus introduced a hardware **Quick Insert** key (replacing the Search/Caps Lock position) that surfaces inline writing assistance ("Help me write"), recent links/files, and media insertion directly at the active text cursor without switching tabs or windows, while Google's Android-based **Aluminium OS** (2026) extends this model into an AI-native desktop layer ([Lenovo Chromebook Plus Solution Guide, Jan 2026](https://techtoday.lenovo.com/sites/default/files/2026-01/Chromebook%20EDU%20Solution%20Guidepdf.pdf); [ChromeOS LTS Release Notes, Jul 2026](https://support.google.com/chrome/a/answer/12239814?hl=en); [LiveMint — Aluminium OS, Nov 2025](https://www.livemint.com/gadgets-and-appliances/google-to-launch-android-based-aluminium-os-in-2026-which-will-replace-chromeos-11764067963049.html)).
- **Nuance on Latency vs. Perceived Thoughtfulness:** A CHI 2026 controlled study (*The Impact of Response Latency and Task Type on Human–LLM Interaction and Perception*) found that for deliberate creation/advice tasks, moderate structured latency can raise perceived thoughtfulness over instant chatter—confirming that OS UX should separate **instant deterministic command execution (< 16 ms)** from **honest structured progress on generative tasks**, rather than faking speed with filler tokens ([FeelsFast UX References](https://feelsfast.fyi/references)).

### 1.2 Interruptible Barge-In: Playback/Display Ledger, KV Cache Safety & Mid-Tool Cancellation

- **The "Faster-Than-Playback" Context Desync Bug (OpenAI Realtime API, 2025–2026):** Both LLM text streaming and TTS audio generation run faster than human reading/listening. In OpenAI's Realtime API over WebSocket, simply stopping playback on `input_audio_buffer.speech_started` without synchronizing `conversation.item.truncate` (using exact `audio_end_ms` from a client-side playback ledger, *not* wall-clock elapsed time) leaves unheard tokens in server context, causing the model to hallucinate that the user heard the full reply. Six real-world production bugs across `openai-agents-python` (`#2370`, `#4456`, `#5068`, `#5190`), `vercel/ai` (`#22855`), and `openclaw` (`#138592`) demonstrated failure modes including: skipping truncation at `0 ms`, applying one item's offset to another queued item, truncating already-completed items, and stale item IDs surviving reconnects ([AIVAX Labs, Oct 2026](https://aivax.net/blog/openai-realtime-api-interruptions-conversation-item-truncate/); [OpenAI Developer Community #1000703](https://community.openai.com/t/realtime-api-interruptions-dont-properly-trim-the-transcript/1000703)).
- **3-Layer VAD + Echo Cancellation + Mid-Tool Interruption Policy (2026 Voice/Local Stack):** Production barge-in requires separating **interruption detection** (stop now) from **end-of-turn detection** (speaker finished):
  1. **Acoustic Echo Cancellation (AEC):** Client-side AEC (e.g., WebRTC AEC3) prevents self-interruption loops.
  2. **3-Layer VAD Gate:** Coarse energy gate -> speech classifier (e.g., Silero VAD, `< 1 ms` per 30 ms chunk on 1 CPU thread, or WebRTC VAD) -> **minimum-duration guard** (~200 ms sustained speech at confidence `>= 0.7`) to filter coughs, clicks, and backchannels ("uh-huh").
  3. **Mid-Tool-Call Policy:** On barge-in while a tool is in flight, **idempotent reads** (status/file lookup) may complete silently or discard results, whereas **state-mutating tools** must be aborted or rolled back before committing ([Future AGI — Voice AI Barge-In Guide, Nov 2026](https://futureagi.com/blog/voice-ai-barge-in-turn-taking-2026/); [Micdrop — Voice Agent Barge-In, Nov 2026](https://micdrop.dev/blog/voice-agent-interruption-barge-in)).
- **Local `llama.cpp` KV Cache Rollback Pitfalls (2025–2026):**
  - `llama_kv_cache_seq_rm` and `llama_kv_self_seq_rm` were deprecated/removed in favor of `llama_memory_seq_rm(llama_get_memory(ctx), seq_id, p0, p1)` ([guidance-ai/guidance #1306, Jul 2025](https://github.com/guidance-ai/guidance/issues/1306)).
  - **Architecture-Dependent Rollback:** Full-attention models (`SEQ_RM_TYPE_PART`) support arbitrary O(1) KV suffix truncation at the exact interrupted token position. However, **Sliding-Window Attention (SWA)** and **hybrid/recurrent models** (Mamba/RWKV/LFM2, classified as `SEQ_RM_TYPE_FULL` or bounded `SEQ_RM_TYPE_RS`) *cannot* arbitrarily slice suffix state; if a cancellation rewinds past the last `LLAMA_STATE_SEQ_FLAGS_PARTIAL_ONLY` checkpoint, `llama-server` silently resets `n_past = 0`, erases all checkpoints (e.g., 15 checkpoints / 2.19 GiB wiped in a single step in issue `#22746`), and triggers silent full prompt re-processing (`forcing full prompt re-processing due to lack of cache data`, hidden at `LOG_LEVEL_TRACE = 4`) ([Particula Tech, Jul 2026](https://particula.tech/blog/prompt-reprocessing-swa-hybrid-models-kv-cache); [ggml-org/llama.cpp Discussion #19264, Feb 2026](https://github.com/ggml-org/llama.cpp/discussions/19264)).

### 1.3 Defeating "AI Fatigue" & Confirmation-Dialog Fatigue

- **Empirical Rubber-Stamping Telemetry:**
  - **Anthropic Claude Code (Oct 2025 & May 2026):** Telemetry revealed users manually approved **~93% of permission prompts**, with approval fatigue setting in within weeks and experienced users auto-approving ~2x as often as new users. Moving routine containment into an **OS sandbox** cut permission prompts by **84%** while improving actual security. Meanwhile, Anthropic's model-based auto-mode classifier blocked 0.4% of benign actions and still missed **17%** of 52 real overeager actions—proving a classifier is only a secondary layer inside deterministic OS boundaries ([Anthropic — Claude Code Sandboxing, Oct 2025](https://www.anthropic.com/research/claude-code-sandboxing); [Anthropic — How We Contain Claude, May 2026](https://www.anthropic.com/research/how-we-contain-claude)).
  - **Clinical & SRE Parallels:** Systematic reviews of clinical decision-support alerts document **46.2%–96.2% override rates**, and DORA's DevOps research found formal external change-approval gates showed no reduction in change failure rates while making teams **2.6x more likely to be low performers** ([Jeremy Cleland — Approval Fatigue, Nov 2026](https://jeremycleland.com/blog/approval-fatigue-ai-agent-action-gates)).
- **The Three Root Causes of AI Cognitive Load:** Checking (scanning giant text walls), Interrupting (mid-flow "Can I do X?" modals), and Watching (low-grade anxiety monitoring autonomous loops). Mitigations: micro-level inline diffs, asymmetric accept/dismiss controls (`Tab` accepts, typing/ignoring dismisses), and **Undo-First safety nets** for reversible actions ([Yuki Kobayashi, Oct 2026](https://medium.com/@yukik/ai-agent-ux-how-to-reduce-cognitive-load-and-user-fatigue-82ad062ce50c); [UX Planet, Sep 2025](https://uxplanet.org/confirmation-dialogs-how-to-design-dialogues-without-irritation-7b4cf2599956)).
- **Four Conditions for a Valid Approval Gate:** Whenever a confirmation gate *is* required, it must enforce: (1) a **bounded, enumerated action** (never raw arbitrary shell strings), (2) **visible evidence + explicit blast radius**, (3) **cryptographic/structural binding to the exact payload and state revision** (preventing TOCTOU/replay), and (4) **independent post-execution verification** ([Jeremy Cleland, Nov 2026](https://jeremycleland.com/blog/approval-fatigue-ai-agent-action-gates)).

---

## 2. Four Deep Adversarial Self-Q&As: Avoiding Gimmickry & Bloat in Local 3B–8B OS AI UX

### Q1: If a local 3B–8B model on CPU/iGPU still takes 250–600 ms to emit its first real semantic token on a cold prompt, isn't "sub-100ms perceived TTFT" just dishonest loading-spinner theater?
**Answer:** It *is* dishonest theater if implemented via fake conversational filler ("Sure, let me look into that for you...") or synthetic typing animations. Fake filler wastes tokens, increases "Checking" load, and erodes trust the first time the model stalls right after "Sure!".  
Real sub-100ms perceived TTFT in KiraOS comes from **three honest mechanisms**:
1. **Zero-LLM Deterministic Fast-Path (`< 2 ms` compute, `< 16 ms` 1-frame render):** 40–60% of OS launcher intents (app launch, window tiling, volume/brightness, unit/math eval, clipboard search, file path jump) do not need a neural network at all. A tiny prefix/verb router in `kira_warm_sched.c` resolves and renders them on the very next compositor vblank without waking the LLM.
2. **Hotkey-Triggered Prefix Warming:** Calling prefill on the immutable `[system_prompt || tool_schema]` prefix the millisecond `Super+Space` opens (or after a 180 ms focus-change debounce) hides 60–85% of prompt-processing latency inside the 800–2,000 ms the user spends typing their query—mirroring Apple's `prewarm(promptPrefix:)` timing window.
3. **Structured Action-Skeleton Cards (`< 20 ms`):** When the LLM *is* needed, `kira-compositor` immediately draws a grounded 1-line intent header (e.g., `Rewrite selection · 42 words · Qwen-4B [prefill 18 tok]`) using real telemetry, never fake prose. The user sees instant physical acknowledgment (meeting Nielsen's 100 ms threshold) with zero dishonesty.

### Q2: Why can't `kira-ai` just `pthread_cancel` the inference thread or close the `kira_sse.c` stream on `Esc` and call it a day?
**Answer:** Naive thread/socket termination causes three silent, trust-destroying bugs documented across 2025/2026 deployments:
1. **Phantom Context Poisoning:** The inference worker generates tokens 5x–15x faster than `kira_chat_ui.c` renders frames or TTS speaks audio. If `Esc` aborts generation without truncating the transcript to the exact `visible_tok_count` the user actually saw/heard, the next turn inherits unspoken assistant tokens—reproducing the OpenAI Realtime desync bug (`#1000703`, `#2370`).
2. **Silent KV Cache Annihilation:** Calling `llama_memory_seq_rm` blindly on SWA or hybrid/recurrent 3B–8B models (e.g., LFM2, Qwen-hybrid, Mamba-based edge models) fails when rewinding past a partial checkpoint, silently zeroing `n_past` and wiping the warm system prefix (`llama.cpp` `#22746`). Every subsequent turn then suffers multi-second cold prefill with zero visible error.
3. **Half-Applied Tool State:** If the user hits `Esc` during a multi-step tool call, killing the worker mid-syscall can leave half-renamed files, partial clipboard overwrites, or dangling WAL entries. Cancellation must be **epoch-monotone and phase-aware**: lock-free flag stops token emission in `< 1 ms`, idempotent read tools drop results cleanly, and staged mutations either never commit or immediately invoke `kira_undo_wal.c` rollback.

### Q3: If Anthropic's telemetry proves users blindly click "Approve" on 93% of permission prompts, why have confirmation cards at all—or why not confirm everything?
**Answer:** Both extremes fail predictably. Confirming everything destroys user attention via **Interrupting load** and trains muscle-memory `Enter` mashing (turning oversight into security theater). Confirming nothing exposes the user to irreversible prompt-injection damage (deleted files, sent emails, exfiltrated credentials).  
The engineering solution is **Asymmetric Risk Tiering + Undo-First**:
- **Tier 0 (Read-Only):** Zero prompts. Runs silently inside read-only sandbox.
- **Tier 1 (Reversible Local Mutations):** Zero blocking modal. Executes immediately inside the OS sandbox, records the inverse operation in existing `kira_undo_wal.c`, and displays a compact non-blocking inline bar (`Renamed 3 files · Ctrl+Z Undo`). This eliminates ~80%+ of dialogs (mirroring Anthropic's 84% sandbox reduction) while replacing anxiety with a safety net.
- **Tier 2 (Irreversible / External / Out-of-Sandbox):** Shows a **1-keystroke Action Preview Card** bound to `(payload_hash, state_rev)` with a mandatory **250 ms anti-mash arming guard** so an accidental double-`Enter` from typing cannot approve a destructive action. Because Tier 2 cards appear rarely, the user actually reads them.

### Q4: What trendy 2025/2026 OS AI features should KiraOS explicitly REJECT to keep a 3B–8B local assistant fast, trustworthy, and under 3.8 KiB?
**Answer:** Four popular features fail the cost/trust test on a local 3B–8B OS:
1. **Always-On Screen Scraping / Background VLM Polling:** Continuously capturing compositor framebuffers burns CPU/RAM/battery, creates constant "Watching" anxiety, and injects noisy OCR tokens that churn the KV prefix every turn. KiraOS should only capture active-window context **on explicit invocation** (`Super+Space` / Quick Insert) and append it at the **tail** of the prompt so the system prefix stays warm.
2. **Chat-Box-As-Default for OS Actions:** Forcing a user to open a multi-turn chat drawer to resize a window, convert units, or rename a file adds 5x interaction latency. Chat (`kira_chat_ui.c`) is an *escalation* surface, not the default launcher.
3. **LLM-Judging-LLM Auto-Approval Classifiers:** Even Anthropic's frontier classifier missed 17% of overeager actions in Claude Code auto-mode. Running a second 3B pass to "approve" a 3B tool call doubles latency and memory while still being vulnerable to prompt injection. Deterministic C11 capability/risk tables + OS sandboxing + `kira_undo_wal.c` are faster, smaller, and auditable.
4. **Unbounded Multi-Step Autonomous Loops Without Blast-Radius Caps:** A local 3B–8B model's per-step tool accuracy compounds downward over long chains. Capping autonomous chains to explicit bounded steps with a hardware `Esc` kill-switch keeps the assistant reliable instead of frustrating.

---

## 3. Clean-Room C11 Design Proposal: `U6` (`Kira-BargeUX`)

### 3.1 Scope, Constraints & Non-Duplication Boundary

- **Language & Linking:** Strict ISO C11 (`-std=c11 -Os -Wall -Wextra -Werror`), `<stdatomic.h>`, `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `libc.so.6` + `libm.so.6` only. Zero heap allocations inside the hot path.
- **No Duplication:**
  - Markdown rendering stays in `kira_md.c`.
  - Chat layout & scrollback stay in `kira_chat_ui.c`.
  - SSE framing stays in `kira_sse.c` (reads `kira_barge_should_abort()` per chunk).
  - Transactional rollback persistence stays in `kira_undo_wal.c` (invoked by `U6` on Tier-1 undo or mid-mutation barge-in).
- **Footprint Targets:**
  - **`.text`:** `<= 3.8 KiB` (3,891 B ceiling; estimated **3,240 B / 3.16 KiB** at `-Os` on x86_64/aarch64).
  - **`.bss`:** **0 B** (zero mutable globals or static arrays; caller owns `kira_barge_ctx_t` in stack/arena).

### 3.2 Exact C11 Struct Layouts (`kira_barge_ux.h`)

All hot atomics live on their own 64-byte cache line to eliminate false sharing between `kira-compositor` (UI/input thread) and `kira-ai` (inference/SSE worker).

```c
#ifndef KIRA_BARGE_UX_H
#define KIRA_BARGE_UX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- 1. Lock-Free Generation-Token Cancellation State Machine ---- */

typedef enum {
    KIRA_BG_IDLE          = 0,  /* Ready; prefix may be warm */
    KIRA_BG_PREWARMING    = 1,  /* Background KV prefix prefill in progress */
    KIRA_BG_PREFILL       = 2,  /* Active user delta prefill */
    KIRA_BG_STREAMING     = 3,  /* Emitting tokens to kira_chat_ui / TTS */
    KIRA_BG_TOOL_READ     = 4,  /* In-flight idempotent read tool */
    KIRA_BG_TOOL_MUTATE   = 5,  /* Staged mutation awaiting confirm/WAL */
    KIRA_BG_CANCELLING    = 6,  /* Barge-in asserted; worker draining */
    KIRA_BG_ROLLED_BACK   = 7   /* KV truncated + WAL reconciled */
} kira_barge_state_t;

typedef enum {
    KIRA_CANCEL_NONE      = 0,
    KIRA_CANCEL_KEY_ESC   = 1,  /* Hardware Esc / Shift+Esc */
    KIRA_CANCEL_VOICE_VAD = 2,  /* 3-layer VAD sustained >= 200 ms */
    KIRA_CANCEL_NEW_INPUT = 3,  /* User typed new query mid-stream */
    KIRA_CANCEL_FOCUS_OUT = 4,  /* Compositor surface dismissed */
    KIRA_CANCEL_TIMEOUT   = 5   /* Watchdog / thermal throttle */
} kira_cancel_reason_t;

typedef enum {
    KIRA_KV_PARTIAL_OK    = 0,  /* Full-attention (SEQ_RM_TYPE_PART) */
    KIRA_KV_BOUNDED_RS    = 1,  /* Recurrent ring-buffer rewind (SEQ_RM_TYPE_RS) */
    KIRA_KV_CHECKPOINT    = 2   /* SWA/Mamba full-checkpoint only (SEQ_RM_TYPE_FULL) */
} kira_kv_rewind_cap_t;

/*
 * Packed 64-bit atomic control word:
 *   [63:16] gen_epoch (48-bit monotonic generation counter, never wraps)
 *   [15:12] state     (kira_barge_state_t, 4 bits)
 *   [11:8]  reason    (kira_cancel_reason_t, 4 bits)
 *   [7:0]   flags     (bit 0: abort_req, bit 1: prewarm_yield, bit 2: wal_dirty)
 */
#define KIRA_CTRL_ABORT_BIT   (1ULL << 0)
#define KIRA_CTRL_YIELD_BIT   (1ULL << 1)
#define KIRA_CTRL_WAL_BIT     (1ULL << 2)

#define KIRA_CTRL_PACK(epoch, st, rsn, flg) \
    ((((uint64_t)(epoch) & 0xFFFFFFFFFFFFULL) << 16) | \
     (((uint64_t)(st)    & 0xFULL) << 12) | \
     (((uint64_t)(rsn)   & 0xFULL) << 8)  | \
     ((uint64_t)(flg)    & 0xFFULL))

#define KIRA_CTRL_EPOCH(w)   ((uint64_t)(w) >> 16)
#define KIRA_CTRL_STATE(w)   ((kira_barge_state_t)(((w) >> 12) & 0xFULL))
#define KIRA_CTRL_REASON(w)  ((kira_cancel_reason_t)(((w) >> 8) & 0xFULL))
#define KIRA_CTRL_FLAGS(w)   ((uint8_t)((w) & 0xFFULL))

/* Cache-line 0 (64 B): Hot wait-free atomic control & playback/display ledger */
typedef struct {
    _Alignas(64) atomic_uint_fast64_t ctrl_word;       /* +0:  epoch|state|reason|flags */
    atomic_uint_fast32_t              generated_toks;  /* +8:  worker-produced tokens */
    atomic_uint_fast32_t              visible_toks;    /* +12: UI-rendered / audio-played tokens */
    atomic_uint_fast32_t              kv_sys_prefix;   /* +16: immutable system+tool token len */
    atomic_uint_fast32_t              kv_turn_ckpt;    /* +20: last SWA/RS safe checkpoint pos */
    atomic_uint_fast32_t              vad_hold_ms;     /* +24: sustained VAD speech accumulator */
    atomic_uint_fast32_t              cancel_ts_ms;    /* +28: monotonic ms when barge-in fired */
    uint8_t                           kv_cap;          /* +32: kira_kv_rewind_cap_t */
    uint8_t                           rs_rewind_max;   /* +33: max n_rs_seq lookback if RS */
    uint8_t                           _pad0[30];       /* +34..63: pad to 64 B */
} kira_barge_hot_t;

/* ---- 2. Prefix-Warm Scheduler & Deterministic Fast-Path ---- */

typedef enum {
    KIRA_ROUTE_LLM        = 0,  /* Needs local 3B-8B model */
    KIRA_ROUTE_CALC       = 1,  /* Deterministic arithmetic fast-path */
    KIRA_ROUTE_WIN_CTL    = 2,  /* Compositor tile/focus/workspace verb */
    KIRA_ROUTE_SYS_CTL    = 3,  /* Volume/brightness/wifi/power verb */
    KIRA_ROUTE_APP_LAUNCH = 4,  /* Direct app/binary launch */
    KIRA_ROUTE_CLIP_FIND  = 5   /* Local clipboard/file prefix lookup */
} kira_fast_route_t;

/* Cache-line 1 (64 B): Prefix-warm dirty tracker & thermal/debounce gate */
typedef struct {
    uint64_t warm_prefix_hash;   /* +0:  FNV-1a 64 of [sys_prompt || tool_schema] */
    uint64_t active_prefix_hash; /* +8:  Currently requested prefix hash */
    uint32_t last_focus_ms;      /* +16: Monotonic ms of last focus/hotkey event */
    uint32_t last_warm_ms;       /* +20: Monotonic ms of last completed prewarm */
    uint16_t debounce_ms;        /* +24: Default 180 ms (focus) / 0 ms (hotkey) */
    uint16_t cooldown_ms;        /* +26: Min gap between prewarms (default 1500 ms) */
    uint16_t warm_tok_len;       /* +28: Cached prefix token count */
    uint8_t  battery_pct;        /* +30: Skip speculative warm if < 15% on battery */
    uint8_t  thermal_level;      /* +31: 0=nominal, 1=fair, 2=serious (skip warm) */
    uint32_t warm_hits;          /* +32: Telemetry: warm KV prefix hits */
    uint32_t warm_misses;        /* +36: Telemetry: cold fallbacks */
    uint32_t fastpath_hits;      /* +40: Telemetry: zero-LLM <16ms resolutions */
    uint32_t _pad1[5];           /* +44..63: pad to 64 B */
} kira_warm_sched_t;

/* ---- 3. Compact Diff-Preview & 1-Keystroke Confirmation Card ---- */

typedef enum {
    KIRA_TIER_0_AUTO_READ   = 0, /* Read-only: execute immediately, no card */
    KIRA_TIER_1_UNDO_FIRST  = 1, /* Reversible: execute + kira_undo_wal + toast */
    KIRA_TIER_2_CONFIRM     = 2  /* Irreversible/external: bounded preview card */
} kira_risk_tier_t;

typedef enum {
    KIRA_BLAST_LOCAL_FILE   = (1u << 0),
    KIRA_BLAST_DELETE_PERM  = (1u << 1),
    KIRA_BLAST_NET_EGRESS   = (1u << 2),
    KIRA_BLAST_SYS_CONFIG   = (1u << 3),
    KIRA_BLAST_EXEC_SHELL   = (1u << 4),
    KIRA_BLAST_MULTI_TARGET = (1u << 5)
} kira_blast_flags_t;

typedef enum {
    KIRA_CARD_NONE          = 0,
    KIRA_CARD_ARMING        = 1, /* Shown < 250 ms; Enter/Tab ignored to block mash */
    KIRA_CARD_ARMED         = 2, /* Ready for 1-keystroke Enter/Tab/Esc/e */
    KIRA_CARD_APPROVED      = 3, /* Exact (payload_hash, state_rev) committed */
    KIRA_CARD_DENIED        = 4, /* User pressed Esc */
    KIRA_CARD_STALE         = 5  /* Target state_rev changed; auto-invalidated */
} kira_card_status_t;

/* Cache-lines 2..5 (256 B): Fixed-size zero-alloc inline Action Preview Card */
typedef struct {
    uint64_t payload_hash;       /* +0:   FNV-1a 64 over canonical tool+args payload */
    uint64_t state_rev;          /* +8:   Target mtime/inode/generation at proposal */
    uint64_t wal_tx_id;          /* +16:  Handle in kira_undo_wal.c (0 if Tier 2) */
    uint32_t shown_ts_ms;        /* +24:  Monotonic ms when card became visible */
    uint16_t arm_delay_ms;       /* +28:  Anti-mash guard (default 250 ms) */
    uint16_t blast_flags;        /* +30:  kira_blast_flags_t bitmask */
    uint8_t  risk_tier;          /* +32:  kira_risk_tier_t */
    uint8_t  status;             /* +33:  kira_card_status_t */
    uint8_t  diff_line_count;    /* +34:  0..3 compact unified diff lines */
    uint8_t  expanded;           /* +35:  0=compact 3-line, 1=raw payload ('e') */
    char     verb_target[44];    /* +36:  e.g. "Delete ~/.ssh/old_key (irreversible)" */
    char     diff_lines[3][56];  /* +80:  3 compact diff/evidence lines (168 B) */
    uint8_t  _pad2[8];           /* +248..255: pad to 256 B */
} kira_action_card_t;

/* Total caller-owned context: 64 + 64 + 256 = 384 B (0 B .bss) */
typedef struct {
    kira_barge_hot_t   hot;
    kira_warm_sched_t  warm;
    kira_action_card_t card;
} kira_barge_ctx_t;

#endif /* KIRA_BARGE_UX_H */
```

### 3.3 Core Lock-Free Protocols & State Transitions

#### A. Wait-Free Barge-In Cancellation & KV-Safe Rewind (`kira_barge_state.c`, ~820 B `.text`)
1. **UI / Compositor Interrupt (`kira_barge_cancel`):**
   - Called directly from `kira-compositor` key handler (`Esc`) or audio VAD callback (once `vad_hold_ms >= 200`).
   - Performs a single lock-free `atomic_compare_exchange_weak` loop on `hot.ctrl_word`: sets `KIRA_CTRL_ABORT_BIT`, records `reason`, transitions `STREAMING`/`PREFILL`/`PREWARMING`/`TOOL_*` -> `CANCELLING`, and stamps `cancel_ts_ms`. **Zero mutexes, `< 15 ns` worst-case.**
   - Immediately flushes the compositor pending-glyph ring / audio PCM ring and leaves `hot.visible_toks` frozen at the exact last token rendered/played.
2. **Inference Worker Poll (`kira_barge_worker_poll`):**
   - Checked inside `kira_sse.c` / local token-decode loop before emitting each token via a single `atomic_load_explicit(&ctx->hot.ctrl_word, memory_order_acquire)`.
   - If `KIRA_CTRL_ABORT_BIT` is set:
     - **KV Rewind Decision (`kira_barge_compute_kv_rewind`):**
       - Reads `vis = atomic_load(&hot.visible_toks)` (clamped `<= generated_toks` and `>= kv_sys_prefix`).
       - If `kv_cap == KIRA_KV_PARTIAL_OK`: returns `vis` for exact `llama_memory_seq_rm(mem, seq_id, vis, -1)`.
       - If `kv_cap == KIRA_KV_BOUNDED_RS` and `(generated_toks - vis) <= rs_rewind_max`: returns `vis`; otherwise falls back to `kv_turn_ckpt`.
       - If `kv_cap == KIRA_KV_CHECKPOINT` (SWA/Mamba): returns `kv_turn_ckpt` (last saved `LLAMA_STATE_SEQ_FLAGS_PARTIAL_ONLY` boundary) instead of attempting an illegal partial slice that would wipe the whole slot to `n_past = 0`.
     - **Mid-Tool Policy:** If interrupted in `KIRA_BG_TOOL_MUTATE` with `KIRA_CTRL_WAL_BIT` set, triggers `kira_undo_wal_rollback(card.wal_tx_id)` before transitioning `ctrl_word` to `KIRA_BG_ROLLED_BACK` and incrementing `gen_epoch`.

#### B. Prefix-Warm Scheduler & Zero-LLM Fast-Path (`kira_warm_sched.c`, ~1,180 B `.text`)
1. **Deterministic Fast-Path (`kira_fast_classify`):**
   - Runs synchronously in `< 2 ms` on every keystroke/submit in the launcher:
     - Leading `=` or pure arithmetic charset (`[0-9+\-*/(). ]`) -> `KIRA_ROUTE_CALC`.
     - Short 1-word OS verb prefix match against a `const` (`.rodata`) sorted table (`tile `, `snap `, `vol `, `bright `, `ws `, `clip `, `open `) -> `KIRA_ROUTE_WIN_CTL` / `KIRA_ROUTE_SYS_CTL` / `KIRA_ROUTE_APP_LAUNCH` / `KIRA_ROUTE_CLIP_FIND`.
     - Everything else -> `KIRA_ROUTE_LLM`.
2. **Prefix-Warm Gate (`kira_warm_should_run`):**
   - Computes 64-bit FNV-1a over `[system_prompt || canonical_sorted_tool_schemas]` (never hashing volatile timestamps or window selections, which are strictly appended *after* the warm prefix).
   - Fires a background prewarm job iff:
     - `active_prefix_hash != warm_prefix_hash` (or KV slot cold), AND
     - `now_ms - last_focus_ms >= debounce_ms` (0 ms on explicit `Super+Space` hotkey; 180 ms on passive focus change), AND
     - `now_ms - last_warm_ms >= cooldown_ms` (1,500 ms anti-thrash floor), AND
     - `thermal_level < 2 && battery_pct >= 15`.
   - If the user submits a real prompt while `state == KIRA_BG_PREWARMING`, the UI sets `KIRA_CTRL_YIELD_BIT` so the worker finishes the current prefix chunk (or yields immediately if hash differs) and transitions straight into `KIRA_BG_PREFILL` without discarding already-computed prefix KV blocks.

#### C. 3-Tier Action Preview & 1-Keystroke Confirmation Protocol (`kira_action_card.c`, ~1,240 B `.text`)
1. **Proposal Binding (`kira_card_stage`):**
   - Classifies the tool call via a `const` capability table into `TIER_0` (execute), `TIER_1` (execute + write `kira_undo_wal.c` entry + show `[Done · Ctrl+Z]`), or `TIER_2` (stage `kira_action_card_t`).
   - Computes `payload_hash = fnv1a64(canonical_tool_payload)`, snapshots `state_rev` (e.g., target file `mtime_ns ^ inode`), populates `verb_target` + up to 3 compact diff lines (`- old` / `+ new` / `! blast`), sets `status = KIRA_CARD_ARMING`, and records `shown_ts_ms = now_ms`.
2. **1-Keystroke Dispatch (`kira_card_on_key`):**
   - `Esc`: Immediate `KIRA_CARD_DENIED` (works even during `ARMING`).
   - `e`: Toggles `expanded` between compact 3-line diff and full raw payload view.
   - `Enter` or `Tab`:
     - Rejected if `now_ms - shown_ts_ms < arm_delay_ms` (250 ms anti-mash guard; transitions `ARMING -> ARMED` once elapsed).
     - Re-verifies `current_state_rev == card.state_rev` and `fnv1a64(pending_payload) == card.payload_hash`. If either drifted (TOCTOU), transitions to `KIRA_CARD_STALE` and refuses execution!
     - Otherwise transitions to `KIRA_CARD_APPROVED` and executes **exactly once** (clearing `payload_hash` on dispatch).

### 3.4 `.text` and `.bss` Footprint Budget

| Translation Unit / Component | `.text` Estimate (`-Os`, x86_64/aarch64) | `.bss` | `.rodata` |
|---|---:|---:|---:|
| `kira_barge_state.c` (CAS cancel, ledger clamp, KV rewind) | ~820 B | 0 B | ~32 B |
| `kira_warm_sched.c` (FNV-1a, debounce/thermal gate, fast-path) | ~1,180 B | 0 B | ~224 B |
| `kira_action_card.c` (3-tier router, diff format, 1-keystroke arming) | ~1,240 B | 0 B | ~192 B |
| **Total `U6` (`Kira-BargeUX`)** | **~3,240 B (3.16 KiB)** | **0 B** | **~448 B** |
| **Budget Ceiling / Headroom** | **<= 3.80 KiB (~651 B headroom)** | **0 B** | N/A |

---

## 4. Honest UX & Systems Tradeoffs

1. **250 ms Anti-Mash Arming Delay vs. Power-User Speed:** Blocking `Enter`/`Tab` for 250 ms on Tier-2 cards adds a quarter-second floor for expert users who already expect a destructive confirmation. *Mitigation:* Only Tier-2 (irreversible/external) actions incur the 250 ms guard; Tier-0 and Tier-1 execute with 0 ms delay.
2. **Speculative Prewarm Power/Memory Cost:** Prewarming on `Super+Space` consumes ~200–400 ms of burst CPU/iGPU compute even if the user only wanted a deterministic app launch (which hits the fast-path and never uses the LLM). *Mitigation:* 1,500 ms cooldown, `thermal_level < 2` and `battery_pct >= 15` gates, and yielding prewarm immediately on fast-path hit.
3. **SWA/Hybrid Model Rewind Granularity:** On SWA or Mamba/LFM2 edge models (`KIRA_KV_CHECKPOINT`), interrupting mid-sentence cannot slice KV to the exact `visible_toks`—it must roll back to `kv_turn_ckpt` and re-prefill the visible partial text on the next turn (typically 10–40 tokens, ~20–60 ms). This is a small, honest latency cost that completely prevents the catastrophic 2+ GiB cache-wipe bug.
4. **200 ms VAD Barge-In Guard vs. Instant Voice Stop:** Requiring 200 ms of sustained speech confidence prevents coughs, keyboard clacks, and "uh-huh" backchannels from aborting responses, at the cost of ~200 ms extra voice stop latency compared to a hair-trigger energy gate. Keyboard `Esc` bypasses the VAD guard entirely (`< 16 ms` visual/audio stop).
5. **Fixed 3-Line Diff Card Truncation:** Capping `diff_lines[3][56]` keeps `kira_barge_ctx_t` at 384 B with zero heap allocation, but large multi-file patches cannot be fully inspected in compact mode. *Mitigation:* Showing explicit `KIRA_BLAST_MULTI_TARGET` badge and single-key `e` toggle to hand off the full diff to `kira_chat_ui.c`.

---

## 5. Verified Sources (Verbatim URLs)

1. Raycast — Product & Quick AI Overview: `https://www.raycast.com/`
2. Raycast Manual — Keyboard Shortcuts: `https://manual.raycast.com/keyboard-shortcuts`
3. Apple Machine Learning Research — Apple Intelligence Foundation Language Models Tech Report (2025): `https://machinelearning.apple.com/research/apple-foundation-models-tech-report-2025`
4. Apple Machine Learning Research — Introducing the Third Generation of Apple's Foundation Models (Jun 2026): `https://machinelearning.apple.com/research/introducing-third-generation-of-apple-foundation-models`
5. Apple Developer Documentation — Optimizing key-value caching in language model sessions (`prewarm(promptPrefix:)`): `https://developer.apple.com/documentation/foundationmodels/optimizing-key-value-caching-in-language-model-sessions`
6. Apple Developer Documentation — `LanguageModelSession`: `https://developer.apple.com/documentation/foundationmodels/languagemodelsession`
7. Apple Developer Forums — Short-lived `LanguageModelSession` prewarming behavior (`#844222`): `https://developer.apple.com/forums/thread/844222`
8. LiveMint — Google Aluminium OS (Android-based AI PC OS replacing ChromeOS, Nov 2025): `https://www.livemint.com/gadgets-and-appliances/google-to-launch-android-based-aluminium-os-in-2026-which-will-replace-chromeos-11764067963049.html`
9. Google Chrome Enterprise Help — ChromeOS LTS Release Notes (Quick Insert / Help me read, Jul 2026): `https://support.google.com/chrome/a/answer/12239814?hl=en`
10. Lenovo Chromebook Plus Solution Guide (Quick Insert Key & On-Device AI, Jan 2026): `https://techtoday.lenovo.com/sites/default/files/2026-01/Chromebook%20EDU%20Solution%20Guidepdf.pdf`
11. AIVAX Labs — OpenAI Realtime API interruptions and barge-in: playback ledger & 6 public truncate bugs (Oct 2026): `https://aivax.net/blog/openai-realtime-api-interruptions-conversation-item-truncate/`
12. OpenAI Developer Community — Realtime API interruptions transcript trimming desync (`#1000703`): `https://community.openai.com/t/realtime-api-interruptions-dont-properly-trim-the-transcript/1000703`
13. Future AGI — Voice AI Barge-In and Turn-Taking: 2026 Implementation Guide (Nov 2026): `https://futureagi.com/blog/voice-ai-barge-in-turn-taking-2026/`
14. Micdrop — Voice Agent Barge-In: Handle Interruptions (Nov 2026): `https://micdrop.dev/blog/voice-agent-interruption-barge-in`
15. Particula Tech — Full Prompt Re-Processing: `llama.cpp` Cache Fixes That Work (Jul 2026): `https://particula.tech/blog/prompt-reprocessing-swa-hybrid-models-kv-cache`
16. Particula Tech — LLM Latency Optimization: TTFT, Reading Rate & Perception Floors (Dec 2025): `https://particula.tech/blog/fix-slow-llm-latency-production-apps`
17. GitHub (`guidance-ai/guidance` #1306) — `llama_kv_self_seq_rm` -> `llama_memory_seq_rm` migration (Jul 2025): `https://github.com/guidance-ai/guidance/issues/1306`
18. GitHub (`ggml-org/llama.cpp` Discussion #19264) — Partial Prompt Cache Reuse for Recurrent Models via State Checkpointing (Feb 2026): `https://github.com/ggml-org/llama.cpp/discussions/19264`
19. Anthropic — Beyond permission prompts: making Claude Code safer with sandboxing (84% prompt reduction, Oct 2025): `https://www.anthropic.com/research/claude-code-sandboxing`
20. Anthropic — How we contain Claude across products (93% approval rate & approval fatigue, May 2026): `https://www.anthropic.com/research/how-we-contain-claude`
21. Jeremy Cleland — Approval Fatigue: An Approve Button Is Not AI Agent Oversight (Nov 2026): `https://jeremycleland.com/blog/approval-fatigue-ai-agent-action-gates`
22. Yuki Kobayashi — AI Agent UX: How to Reduce Cognitive Load and User Fatigue (Oct 2026): `https://medium.com/@yukik/ai-agent-ux-how-to-reduce-cognitive-load-and-user-fatigue-82ad062ce50c`
23. UX Planet — Confirmation dialogs & Undo safety nets (Sep 2025): `https://uxplanet.org/confirmation-dialogs-how-to-design-dialogues-without-irritation-7b4cf2599956`
24. FeelsFast UX Research References — Nielsen 1993, Doherty Threshold & CHI 2026 LLM Latency Study: `https://feelsfast.fyi/references`


---

<!-- Researcher U7 -->
# KiraOS v0.1.0-alpha — AI Intelligence Research Report U7 (Cycle 14)

**Module Proposal:** `U7` (`Kira-CtxCompact`) — Deterministic Observation-Masking Context Compactor, Local Episodic Memory Decay & Bounded Agent Token-Quota / Thermal-Battery Circuit Breaker  
**Target Subsystem:** `kira-ai` (Pure C11, `libc.so.6` + `libm.so.6` only, `<= 4.0 KiB` `.text`, `0 B` `.bss`)  
**Researcher:** AI Intelligence Researcher U7  
**Date:** 2026-12-12  

---

## 1. Live Internet Research Synthesis (2025–2026 Long-Horizon Agent Context Engineering)

### 1.1 Deterministic Context Compaction Across Production Agent Harnesses

Modern 2025–2026 agent architectures have converged on separating **lossless/sub-transcript pruning** from **lossy whole-transcript summarization**, treating the context window as a finite attention budget rather than an append-only log:

1. **Anthropic / Claude Code & Claude Platform Context Editing (2025–2026)**
   - In *Effective Context Engineering for AI Agents* (Anthropic, Sep 2025) and the *Claude Cookbook* (Mar 2026), Anthropic defines **context rot**—the measurable decline in recall and reasoning precision as token count grows due to $O(n^2)$ transformer pairwise attention dilution and shorter-sequence training priors—and recommends curating the smallest high-signal token set.
   - Anthropic explicitly distinguishes three orthogonal primitives:
     - **Tool-result clearing (`clear_tool_uses_20250919`, beta header `context-management-2025-06-27`):** A deterministic sub-transcript pass that walks message history and replaces old `tool_result` payloads with short placeholders while keeping user messages, assistant reasoning, and `tool_use` call records intact. Default parameters: `trigger` = 100,000 input tokens, `keep` = 3 most recent tool uses, `clear_tool_inputs` = `false`, `exclude_tools` (to pin critical tools such as memory/skills), and **`clear_at_least`** (a hysteresis floor ensuring each clearing pass removes enough tokens to amortize the resulting prompt/KV-cache prefix invalidation).
     - **Thinking-block clearing (`clear_thinking_20251015`):** Clears older extended thinking blocks while keeping recent turns, with explicit cache-vs-window trade-offs.
     - **Whole-transcript compaction (`compact_20260112`) & external structured note-taking (`memory_20250818`):** Used as a secondary layer when dialogue itself overflows; Claude Code pairs compaction with retaining the 5 most recently accessed files and filtering verbose logs/test output in hooks *before* they enter context.
   - **Key takeaway for `kira-ai`:** Anthropic's `clear_at_least` parameter highlights a critical systems interaction: naive per-turn masking invalidates the prefix KV cache on every turn. Local inference engines with radix prefix caching (`kira_radix_sink_kv.c`) must batch-reclaim with hysteresis.

2. **OpenAI Codex CLI & Responses API Compaction (2026)**
   - OpenAI's Responses API exposes server-side compaction (`context_management` with `compact_threshold`) and a standalone `/responses/compact` endpoint returning an opaque encrypted compaction blob (Fernet AES-128-CBC + HMAC-SHA256) carrying forward compressed state while recommending callers "keep the prefix unchanged" for cache stability.
   - For non-Codex / local models, Codex CLI falls back to prompt-based summarization (`prompt.md`, `summary_prefix.md`) and explicitly warns users that compaction occurred and output quality may degrade.
   - In Codex `0.153.4` (Sep 2026), OpenAI introduced an experimental three-part context management architecture (`[features.context_management] experimental_mode = true`) moving away from pure threshold summarization toward: (a) a controlled **token budget**, (b) externalized **history & notes**, and (c) clean **`new_context` rollover**.

3. **OpenHands Context Condenser Abstraction (2025–2026)**
   - OpenHands implements a pluggable `CondenserBase` / `RollingCondenser` abstraction parameterized by `keep_first` (pinned initial task/system events) and `max_size`.
   - Comparative evaluations (*Evaluating Memory Condensation Strategies for Coding Agents*, May 2026) contrast deterministic heuristic condensers—`NoOp`, `RecentEvents` (FIFO keeping `keep_first` + tail), and `AmortizedForgetting` (batch eviction on overflow)—against `LLMSummarizingCondenser` (which cuts per-turn API cost up to ~2x on frontier models but incurs extra summarizer inference calls and lossy compression).

4. **Context Rot & Decay-Driven Episodic Memory (Chroma 2025; OBLIVION EMNLP 2026; Mem0 2026)**
   - **Chroma Context Rot (Hong, Troynikov, Huber, Jul 2025):** Evaluated 18 frontier models (GPT-4.1, Claude 4, Gemini 2.5, Qwen3) across Needle-in-a-Haystack extensions, LongMemEval, and repeated-words tasks. Every model degraded well before its nominal context limit; critically for local agents, **smaller Qwen variants began emitting degraded/junk output around ~5,000 words**, whereas 235B+ models degraded much more slowly.
   - **OBLIVION (EMNLP 2026) & Mem0 (Jul 2026):** Cast forgetting as **Ebbinghaus decay-driven accessibility reduction** rather than blind FIFO deletion. Decoupling memory control into a read path (retrieve only under uncertainty/utility) and a write path (reinforce memories that actually contribute to responses) cut token cost by **up to 73% at 120K interaction spans** while outperforming flat always-on memory baselines by suppressing interference.

---

### 1.2 JetBrains Research (2025/2026): Observation Masking vs. LLM Summarization

In *The Complexity Trap: Simple Observation Masking Is as Efficient as LLM Summarization for Agent Context Management* (Lindenbauer, Slinko, Felder, Bogomolov, Zharov; arXiv:2508.21433, NeurIPS 2025 DL4Code Workshop; JetBrains Research Blog, Dec 1, 2025), JetBrains Research systematically benchmarked three strategies on **SWE-bench Verified** (500 instances, 250-turn cap) across **5 diverse model configurations** (32B to 480B, including Qwen3-32B thinking/non-thinking, Qwen3-Coder 480B, and Gemini 2.5 Flash) in SWE-agent, plus generalization probing in OpenHands (50 instances):

| Strategy | Mechanism | Cost vs. Raw Agent | Solve Rate & Reliability | Key Failure Mode / Finding |
| :--- | :--- | :--- | :--- | :--- |
| **Raw Agent** | Unbounded history | Baseline (100%) | Baseline | Rapid quadratic token growth; context pollution |
| **Observation Masking** | Keep all reasoning + actions; replace observations older than rolling window `M` (`M=10` in SWE-agent) with placeholders | **>50% cheaper** (~52% average savings on Qwen3-Coder 480B) | Matched or beat LLM-Summary in **4 of 5** configs; **+2.6% solve rate** over raw on Qwen3-Coder 480B | Window `M` is scaffold-sensitive: OpenHands retains failed retry turns, so `M=10` failed when 10 retries filled the window; tuning to `M=58` restored parity |
| **LLM Summarization** | Separate LLM call summarizes `N=21` older turns, keeping `M=10` recent turns unaltered | >50% cheaper than raw, but **more expensive than masking** in 4/5 configs | Rarely surpassed masking | **Trajectory elongation:** agents ran **+13% to +15% more turns** (e.g., 52 avg turns on Gemini 2.5 Flash vs. masking) because summaries smoothed over failure/stop signals; summary calls alone added **>7% of total cost** with poor cache reuse |
| **Hybrid (Masking + Rare Summary)** | Observation masking as first-line defense; LLM summary only on large accumulated batches | **-7%** vs. masking alone; **-11%** vs. LLM-Summary alone (SWE-bench Verified-50, Qwen3-Coder 480B) | **+2.6 pp** solve rate over raw | Requires tuning both masking window and summary trigger per scaffold |

**Core architectural implication for KiraOS (`3B–8B` local models):** If even 32B–480B frontier models suffer trajectory elongation and fail to beat simple observation masking with LLM summarization, **pure deterministic observation masking + structured invariant pinning** is strictly superior as the primary engine for 3B–8B on-device models—avoiding both the latency/battery burn of extra summarizer inference passes and the hallucination risk of small-model self-summarization.

---

### 1.3 Bounded Agent Execution Budgets & Laptop Power/Thermal Circuit Breakers

1. **Harness-Enforced Guards vs. Prompt Suggestions**
   - Industry telemetry from 2026 (OpenRouter State of AI 2026) shows agentic requests averaging **86,200 tokens** versus ~3,500 for human queries (~20–25x higher), with multi-step re-reading causing quadratic compute/token blowup.
   - As formalized in *Runaway LLM Agent Costs: Budgets, Step Limits and Kill Switches* (Nov 2026), *"a prompt that says stop after ten steps is a request, not a control."* Production harnesses enforce hard, externalized guards before every inference/tool call: step cap, per-call output token cap, session token budget, wall-clock timeout, loop detection, and an immediate kill switch.

2. **Linux Laptop Power & Thermal Telemetry Constraints (Unprivileged C11)**
   - **RAPL Root Restriction (CVE-2020-8694 / PLATYPUS):** Since Linux kernel `5.10.0-rc4` (commit `949dd0104c49`), `/sys/class/powercap/intel-rapl*/*/energy_uj` is restricted to `root` (`0400`) to mitigate power side-channel attacks (Intel Advisory, CodeCarbon docs). Unprivileged local agents **cannot** assume RAPL is readable.
   - **World-Readable Unprivileged Sysfs Telemetry:**
     - **Battery power & SoC:** `/sys/class/power_supply/BAT0/status` (`Discharging`, `Charging`, `Full`), `/sys/class/power_supply/BAT0/capacity` (`0–100`%), and `/sys/class/power_supply/BAT0/power_now` (microwatts, µW), with fallback to `(current_now * voltage_now) / 1000000` when `power_now` is absent (Linux `power_supply_class` ABI).
     - **Thermal zones:** `/sys/class/thermal/thermal_zone*/temp` (millidegrees Celsius, e.g., `85000` = `85.0 °C`, read-only world-readable sysfs ABI).
     - **Monotonic wall-clock:** `clock_gettime(CLOCK_MONOTONIC, &ts)` immune to NTP/wall-clock jumps.

---

## 2. Four Deep Adversarial Self-Q&As

### Q1: Why does naive recursive LLM self-summarization catastrophically degrade 3B–8B local models ("summary drift" / hallucination compounding), and how does deterministic observation masking + pinned invariants fix it?

**Answer:**  
In a 3B–8B quantized local model (e.g., Q4_K_M), recursive self-summarization turns the context window into a **lossy generational telephone game**. Suppose a single summarization pass over a 4K-token coding or OS trace introduces an entity-distortion or omission error with probability $\epsilon$ (wrong exit code, truncated file path, flipped boolean constraint, or hallucinated "fix succeeded" claim). After $k$ recursive compactions where each summary summarizes the previous summary, the probability of at least one corrupted invariant grows as:
$$P_{\text{corrupt}}(k) = 1 - (1 - \epsilon)^k$$
For small 3B–8B models, empirical 2025–2026 evidence shows $\epsilon$ is non-trivial and compounds violently:
1. **Misleading-context echoing (GRAB-RAG, IJCNLP-AACL 2026):** Frozen 3.8B–8B models abstain reliably when information is *absent*, but under *misleading* context they still answer **41.6%** of questions, with **63%** of those answers echoing the planted wrong entity. Once a small model writes a slightly wrong fact into its own summary, subsequent turns treat that self-authored hallucination as ground truth rather than abstaining or re-verifying.
2. **Steep context rot (Chroma 2025):** Smaller models (e.g., smaller Qwen variants) experience sharp attention degradation around ~5,000 words, meaning the very moment a local agent triggers summarization is when the model is *least* capable of faithful abstractive compression.
3. **Trajectory elongation (JetBrains 2025):** Summaries smooth over harsh, high-entropy failure signals (compiler errors, `EACCES`, non-zero exit codes), causing the agent to keep iterating past failure plateaus (+13% to +15% extra turns even on 480B models).

**How `Kira-CtxCompact` fixes it:**  
`Kira-CtxCompact` **never asks the 3B–8B model to summarize its own history**. Instead:
- **Zero-hallucination masking:** Old tool outputs (`obs`) are replaced deterministically in C11 with a fixed syntactic stub (`[obs#id omitted: tool=0x..., 1420 tok, rc=0]`). Because the model's own `action` and `tool_use` record remain verbatim and the stub explicitly signals *absence* (rather than a lossy paraphrase), the 3B–8B model knows the raw data is missing and can re-fetch it cleanly—leveraging the GRAB-RAG finding that small models handle *explicitly absent* evidence far better than *distorted* evidence.
- **Pinned invariants (`KIRA_TURN_PINNED`):** Critical constraints (user goal, active file paths, hard safety rules, pinned tool classes) are stored in an immutable prefix/invariant partition that is never masked or paraphrased.

---

### Q2: Doesn't observation masking invalidate `kira_radix_sink_kv.c`'s prefix KV cache on every turn, causing catastrophic $O(N^2)$ prefill thrashing on CPU/iGPU laptops?

**Answer:**  
**Yes—if implemented naively as a sliding per-turn mask!** Consider a 40-turn session with rolling window $M=10$. If turn 11 masks turn 1, turn 12 masks turn 2, and turn 13 masks turn 3, then *every single turn* mutates a token sequence near the front of the prompt. In a radix prefix KV cache (`kira_radix_sink_kv.c`), mutating turn $t - M$ invalidates all cached KV blocks from turn $t - M$ through turn $t - 1$. On a laptop CPU/iGPU running at 25–35 tok/s decode and ~150–300 tok/s prefill, re-prefilling 3,000 tokens every single turn turns a 1-second step into a 10–20 second thermal spike—completely wiping out the token savings.

**How `Kira-CtxCompact` fixes it (Epoch-Aligned Batch Masking + Prefix Partitioning):**
1. **Immutable Pinned Prefix `[0 .. P)`:** System prompt, attention sinks (handled by `kira_radix_sink_kv.c`), and pinned invariant slots sit at the front of the sequence and are never mutated, guaranteeing 100% radix cache reuse for the prefix.
2. **Hysteresis Floor (`min_reclaim_tokens`, modeled on Anthropic's `clear_at_least`):** Compaction does **not** run on every turn. It remains dormant (`kv_invalidate_from = UINT32_MAX`, 100% KV cache hit on the entire history) until `active_tokens >= trigger_tokens` **and** masking all eligible turns outside the `M`-turn tail would reclaim at least `min_reclaim_tokens` (e.g., 1,024 tokens, or ~25% of a 4K window).
3. **Batch Amortization:** When triggered, `Kira-CtxCompact` masks the *entire* eligible backlog in one deterministic epoch and returns the exact earliest modified turn index (`kv_invalidate_from_turn`) so `kira_radix_sink_kv.c` truncates only the invalidated suffix once per epoch (every ~8–15 turns) rather than every turn.

---

### Q3: How does `Kira-CtxCompact` handle the two known failure modes of pure observation masking: (a) consecutive failed retries filling the `M`-turn window (JetBrains' OpenHands finding), and (b) ultra-long horizons where actions + stubs eventually exceed a 4K–8K local context window?

**Answer:**  
JetBrains Research explicitly documented both limitations:
- **(a) Failed-retry pollution:** In OpenHands, retaining failed retry turns inside a fixed `M=10` window caused 10 consecutive failures to crowd out all valid context, collapsing solve rate until `M` was expanded to `58`.
- **(b) Unbounded slow growth:** Even with every observation masked to a 12-token stub, 200 turns of reasoning + actions + stubs (~40–80 tokens/turn) still reach 8K–16K tokens, overflowing a 4K–8K local model window.

**How `Kira-CtxCompact` solves both without duplicating `kira_loop_breaker.c` or calling an LLM:**
1. **Retry-Aware Window Counting (Interfacing with `kira_loop_breaker.c`):** When `kira_loop_breaker.c` flags a turn as a failed retry or non-zero error loop (`KIRA_TURN_FLAG_RETRY_FAIL`), `Kira-CtxCompact` does **not** count that turn toward the `keep_recent_ok_turns` (`M`) budget, and immediately makes stale failed-retry observations eligible for masking (keeping at most the 1 most recent error verbatim for debugging). Thus, 10 failed retries can never push valid earlier observations out of the `M`-turn window.
2. **Stage 2 Local Episodic Memory Decay (ACT-R / Ebbinghaus Eviction):** If `active_tokens` still exceeds `hard_cap_tokens` after Stage 1 observation masking, `Kira-CtxCompact` computes a deterministic retention score for each non-pinned, already-masked turn $i$:
   $$R(i) = S_i \cdot \bigl(1 + 0.5 \cdot \ln(1 + c_i)\bigr) \cdot \exp\!\left(-\frac{t_{\text{now}} - t_{\text{last}}(i)}{\tau}\right)$$
   where $S_i \in [0, 1]$ is normalized initial salience (`salience_q15 / 32768.0f`), $c_i$ is reference/re-access count, $t_{\text{now}} - t_{\text{last}}(i)$ is turn age since last reference, and $\tau$ is the decay half-life constant (`decay_tau_turns`). Lowest-$R(i)$ turns are deterministically evicted (`KIRA_TURN_EVICTED`) and folded into a fixed 32-byte **Evicted Epoch Digest** (`evicted_turn_count`, `first_evicted_id`, `last_evicted_id`, `last_err_rc`, `xor_tool_digest`) rendered by `kira_prompt.c` as a single 16-token header—strictly bounding context size to `hard_cap_tokens` forever with **zero LLM summarization**.

---

### Q4: Why build a C11 token, wall-clock, tool-call, and thermal/battery circuit breaker inside `kira-ai` instead of relying on prompt instructions, OS `thermald`, or RAPL power capping?

**Answer:**  
1. **Prompts are advisory, not enforcement:** A 3B–8B model stuck in a subtle reasoning drift will ignore "stop after 10 steps" or burn its output limit on repetitive tool arguments. Only a synchronous C11 ledger checked *before* every prefill/tool dispatch provides a hard mathematical upper bound.
2. **OS thermal throttling slows loops; it does not stop battery drain:** Linux `thermald` and Intel/AMD DPTF lower CPU frequency when package temperature hits 90–100 °C. For a runaway local agent, that simply stretches a useless loop from 3 minutes at 30 tok/s into 20 minutes at 4 tok/s, silently draining 25–40% of a laptop battery while keeping fans pinned at max RPM.
3. **RAPL is unusable without root on modern Linux:** Due to CVE-2020-8694 (PLATYPUS), `/sys/class/powercap/intel-rapl:0/energy_uj` is `0400 root:root` on stock Linux 5.10+ kernels. A local user-space OS assistant daemon (`kira-ai`) must not require `CAP_SYS_RAWIO` or `sudo` chmod workarounds.
4. **Proactive Tri-State Degradation (`OK -> THROTTLE -> TRIPPED`):** By polling world-readable `/sys/class/power_supply/BAT0/{status,capacity,power_now}` and `/sys/class/thermal/thermal_zone*/temp` (with opportunistic RAPL fallback if readable) at a bounded cadence (`>= 2000 ms`), `Kira-CtxCompact` can first enter `KIRA_BUDGET_THROTTLE` (tightening `M` from 10 to 4 and capping `max_output_tokens` to 256) when thermal or battery headroom drops, and cleanly transition to `KIRA_BUDGET_TRIPPED` with an explicit `kira_trip_reason_t` bitmask and deterministic checkpoint before the laptop overheats or dies.

---

## 3. Clean-Room C11 Design Proposal: `U7` (`Kira-CtxCompact`)

### 3.1 Architectural Boundaries & Non-Duplication Contract

| Existing `kira-ai` Module | Responsibility (Unchanged) | `U7` (`Kira-CtxCompact`) Interface Contract |
| :--- | :--- | :--- |
| `kira_prompt.c` | Prompt template assembly & serialization | Reads `kira_ctx_turn_t.flags` (`MASKED` / `EVICTED`) and `kira_ctx_digest_t` to emit verbatim obs, 12-token mask stub, or 16-token evicted-epoch header. |
| `kira_loop_breaker.c` | Detects repeated tool hashes / cyclic tool loops | Passes `KIRA_TURN_RETRY_FAIL` flag into `kira_ctx_record_turn()` so failed retries do not consume the `M` good-turn recency window. |
| `kira_radix_sink_kv.c` | Attention sinks + radix prefix KV-cache blocks | Consumes `out->kv_invalidate_from_turn` returned by `kira_ctx_compact_step()` to evict only suffix KV pages after an epoch compaction. |

**Strict Build & Footprint Guarantees:**
- **Language & Dependencies:** ISO C11 (`-std=c11 -O2 -Wall -Wextra -Werror`), linked strictly against `libc.so.6` and `libm.so.6` (`expf`, `log1pf` only).
- **`0 B` `.bss`:** Zero static or global mutable variables. Every state struct is caller-owned (stack or arena) and passed by pointer. Lookup constants (if any) are `static const` in `.rodata`.
- **Zero heap allocation (`malloc`-free):** Turn arrays are caller-provided fixed-capacity buffers (`kira_ctx_turn_t *turns`, `uint16_t cap`). Sysfs reads use 64-byte stack buffers with POSIX `open`/`read`/`close` (`<fcntl.h>`, `<unistd.h>`).

---

### 3.2 Exact C11 Struct Layouts (`kira_ctx_compact.h`)

All structs are explicitly ordered to eliminate padding holes and verified with C11 `_Static_assert`.

```c
#ifndef KIRA_CTX_COMPACT_H
#define KIRA_CTX_COMPACT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Turn state & classification bitflags (uint16_t) */
enum {
    KIRA_TURN_PINNED        = 1u << 0, /* Immutable invariant; never masked or evicted */
    KIRA_TURN_HAS_OBS       = 1u << 1, /* Turn carries a tool/env observation payload */
    KIRA_TURN_MASKED        = 1u << 2, /* Observation replaced with deterministic stub */
    KIRA_TURN_EVICTED       = 1u << 3, /* Whole turn folded into evicted-epoch digest */
    KIRA_TURN_RETRY_FAIL    = 1u << 4, /* Flagged by kira_loop_breaker.c; excluded from M */
    KIRA_TURN_TOOL_EXCLUDED = 1u << 5  /* Tool class pinned (e.g., memory/state tool) */
};

/* Per-turn metadata descriptor: exactly 48 bytes (8-byte aligned, 0 padding) */
typedef struct {
    uint64_t tool_hash;        /* offset  0: FNV-1a / SipHash of tool name + args */
    uint32_t turn_id;          /* offset  8: Monotonic turn sequence number */
    uint32_t obs_tokens;       /* offset 12: Original observation token count */
    uint32_t action_tokens;    /* offset 16: Reasoning + tool_use token count */
    uint32_t stub_tokens;      /* offset 20: Replacement stub token count (e.g., 12) */
    uint32_t last_access_turn; /* offset 24: Most recent turn referencing this entry */
    uint32_t obs_offset;       /* offset 28: Caller arena byte offset of raw obs */
    uint32_t obs_len;          /* offset 32: Caller arena byte length of raw obs */
    int32_t  tool_rc;          /* offset 36: Exit/return code preserved in mask stub */
    uint16_t salience_q15;     /* offset 40: Base importance [0..32768] (Q15 fixed) */
    uint16_t access_count;     /* offset 42: Reinforcement count for Ebbinghaus decay */
    uint16_t flags;            /* offset 44: KIRA_TURN_* bitmask */
    uint16_t reserved;         /* offset 46: Zeroed; future use */
} kira_ctx_turn_t;

_Static_assert(sizeof(kira_ctx_turn_t) == 48, "kira_ctx_turn_t must be 48 bytes");

/* Deterministic evicted-epoch summary header (no LLM call): exactly 32 bytes */
typedef struct {
    uint64_t xor_tool_digest;  /* offset  0: XOR accumulator of evicted tool_hashes */
    uint32_t evicted_count;    /* offset  8: Number of evicted turns */
    uint32_t first_evicted_id; /* offset 12: Earliest evicted turn_id */
    uint32_t last_evicted_id;  /* offset 16: Latest evicted turn_id */
    int32_t  last_err_rc;      /* offset 20: Most recent non-zero rc among evicted */
    uint32_t reclaimed_tokens; /* offset 24: Total tokens freed by Stage 2 eviction */
    uint32_t header_tokens;    /* offset 28: Fixed token cost of digest header (16) */
} kira_ctx_digest_t;

_Static_assert(sizeof(kira_ctx_digest_t) == 32, "kira_ctx_digest_t must be 32 bytes");

/* Compaction policy configuration: exactly 32 bytes */
typedef struct {
    uint32_t soft_trigger_tokens;  /* offset  0: Start Stage 1 masking (e.g., 3072) */
    uint32_t hard_cap_tokens;      /* offset  4: Force Stage 2 decay eviction (e.g., 3840) */
    uint32_t min_reclaim_tokens;   /* offset  8: Hysteresis floor for KV-cache stability */
    uint32_t stub_token_cost;      /* offset 12: Cost of deterministic mask stub (12) */
    float    decay_tau_turns;      /* offset 16: Ebbinghaus time constant tau (e.g., 16.0f) */
    uint16_t keep_recent_ok_turns; /* offset 20: JetBrains M window (non-retry turns, e.g., 8) */
    uint16_t keep_recent_err_obs;  /* offset 22: Max unmasked failed-retry obs (default 1) */
    uint16_t max_pinned_turns;     /* offset 24: Guardrail on pinned invariant slots */
    uint16_t reserved;             /* offset 26: Zeroed */
    uint32_t pad;                  /* offset 28: Explicit alignment */
} kira_ctx_policy_t;

_Static_assert(sizeof(kira_ctx_policy_t) == 32, "kira_ctx_policy_t must be 32 bytes");

/* Caller-owned compactor state (0 B BSS): exactly 80 bytes */
typedef struct {
    kira_ctx_turn_t  *turns;          /* offset  0: Caller-owned turn array */
    kira_ctx_policy_t policy;         /* offset  8: Active compaction policy (32 B) */
    kira_ctx_digest_t digest;         /* offset 40: Evicted-epoch digest (32 B) */
    uint32_t          active_tokens;  /* offset 72: Current live context token count */
    uint16_t          turn_count;     /* offset 76: Active entries in turns[] */
    uint16_t          turn_cap;       /* offset 78: Capacity of turns[] */
} kira_ctx_compact_t;

_Static_assert(sizeof(kira_ctx_compact_t) == 80, "kira_ctx_compact_t must be 80 bytes");

/* Compaction pass result for kira_radix_sink_kv.c coordination: 16 bytes */
typedef struct {
    uint32_t kv_invalidate_from_turn; /* UINT32_MAX if KV cache remains 100% valid */
    uint32_t tokens_reclaimed;        /* Total tokens freed in this pass */
    uint16_t turns_masked;            /* Count of observations masked in Stage 1 */
    uint16_t turns_evicted;           /* Count of turns evicted in Stage 2 */
    uint32_t epoch_flags;             /* Bit 0: Stage 1 ran; Bit 1: Stage 2 ran */
} kira_ctx_compact_result_t;

_Static_assert(sizeof(kira_ctx_compact_result_t) == 16, "result must be 16 bytes");

/* ==================== Bounded Execution Quota & Thermal/Battery Breaker ==================== */

typedef enum {
    KIRA_BUDGET_OK       = 0,
    KIRA_BUDGET_THROTTLE = 1, /* Soft limit: shrink M, cap max_output_tokens */
    KIRA_BUDGET_TRIPPED  = 2  /* Hard limit: halt session & emit checkpoint */
} kira_budget_state_t;

enum {
    KIRA_TRIP_NONE          = 0u,
    KIRA_TRIP_INPUT_TOKENS  = 1u << 0,
    KIRA_TRIP_OUTPUT_TOKENS = 1u << 1,
    KIRA_TRIP_TOOL_CALLS    = 1u << 2,
    KIRA_TRIP_WALL_CLOCK    = 1u << 3,
    KIRA_TRIP_THERMAL_HARD  = 1u << 4,
    KIRA_TRIP_BATTERY_LOW   = 1u << 5,
    KIRA_TRIP_POWER_WATTAGE = 1u << 6,
    KIRA_TRIP_KILL_SWITCH   = 1u << 7
};

/* Quota & hardware breaker policy: 48 bytes */
typedef struct {
    uint64_t max_session_in_tokens;  /* offset  0: Hard cumulative input token cap */
    uint64_t max_session_out_tokens; /* offset  8: Hard cumulative output token cap */
    uint32_t max_tool_calls;         /* offset 16: Hard tool invocation cap */
    uint32_t max_wall_ms;            /* offset 20: Hard monotonic wall-clock budget (ms) */
    uint32_t soft_temp_mc;           /* offset 24: Soft thermal throttle (e.g., 78000 mC) */
    uint32_t hard_temp_mc;           /* offset 28: Hard thermal trip (e.g., 88000 mC) */
    uint32_t max_bat_uw;             /* offset 32: Max battery discharge power (e.g., 28000000 uW) */
    uint32_t poll_interval_ms;       /* offset 36: Min sysfs poll interval (e.g., 2000 ms) */
    uint16_t soft_bat_pct;           /* offset 40: Soft battery throttle % (e.g., 25) */
    uint16_t hard_bat_pct;           /* offset 42: Hard battery trip % (e.g., 12) */
    uint16_t throttle_out_cap;       /* offset 44: Output token cap while throttled (256) */
    uint16_t throttle_keep_m;        /* offset 46: Tightened masking window M while throttled (4) */
} kira_quota_policy_t;

_Static_assert(sizeof(kira_quota_policy_t) == 48, "kira_quota_policy_t must be 48 bytes");

/* Per-session quota & telemetry ledger (0 B BSS): 112 bytes */
typedef struct {
    kira_quota_policy_t policy;         /* offset  0: Active limits (48 B) */
    uint64_t            start_mono_ms;  /* offset 48: Session start CLOCK_MONOTONIC (ms) */
    uint64_t            last_poll_ms;   /* offset 56: Last sysfs poll timestamp (ms) */
    uint64_t            used_in_tokens; /* offset 64: Cumulative input tokens charged */
    uint64_t            used_out_tokens;/* offset 72: Cumulative output tokens charged */
    uint64_t            last_rapl_uj;   /* offset 80: Optional RAPL microjoule counter */
    uint32_t            used_tool_calls;/* offset 88: Cumulative tool invocations */
    uint32_t            last_temp_mc;   /* offset 92: Last thermal_zone reading (mC) */
    uint32_t            last_power_uw;  /* offset 96: Last battery or RAPL wattage (uW) */
    uint32_t            trip_reasons;   /* offset 100: KIRA_TRIP_* bitmask */
    uint16_t            last_bat_pct;   /* offset 104: Last battery capacity (0..100, 0xFFFF=AC) */
    uint8_t             on_battery;     /* offset 106: 1 if Discharging, 0 if AC/unknown */
    uint8_t             state;          /* offset 107: kira_budget_state_t */
    uint8_t             kill_flag;      /* offset 108: External emergency kill switch */
    uint8_t             rapl_ok;        /* offset 109: 1 if RAPL sysfs readable, else 0 */
    uint16_t            reserved;       /* offset 110: Zeroed */
} kira_quota_ledger_t;

_Static_assert(sizeof(kira_quota_ledger_t) == 112, "kira_quota_ledger_t must be 112 bytes");

/* Public API */
void kira_ctx_init(kira_ctx_compact_t *ctx, kira_ctx_turn_t *buf,
                   uint16_t cap, const kira_ctx_policy_t *pol);
int  kira_ctx_record_turn(kira_ctx_compact_t *ctx, const kira_ctx_turn_t *turn);
void kira_ctx_touch_turn(kira_ctx_compact_t *ctx, uint32_t turn_id, uint32_t cur_turn);
void kira_ctx_compact_step(kira_ctx_compact_t *ctx, uint32_t cur_turn,
                           kira_ctx_compact_result_t *out);

void kira_quota_init(kira_quota_ledger_t *led, const kira_quota_policy_t *pol);
kira_budget_state_t kira_quota_charge_and_check(
    kira_quota_ledger_t *led,
    uint32_t add_in_tokens,
    uint32_t add_out_tokens,
    uint32_t add_tool_calls,
    const char *thermal_path,   /* NULL -> "/sys/class/thermal/thermal_zone0/temp" */
    const char *bat_dir_path);  /* NULL -> "/sys/class/power_supply/BAT0" */

#endif /* KIRA_CTX_COMPACT_H */
```

---

### 3.3 Core Algorithm Logic (Clean-Room C11 Summary)

1. **Stage 1 — Retry-Aware Observation Masking with KV-Cache Hysteresis (`kira_ctx_compact_step`):**
   - If `ctx->active_tokens < ctx->policy.soft_trigger_tokens`, return immediately (`kv_invalidate_from_turn = UINT32_MAX`).
   - Walk `ctx->turns[]` backward from `turn_count - 1` to `0` to identify the protected tail:
     - Count non-`EVICTED`, non-`RETRY_FAIL` turns up to `keep_recent_ok_turns` (`M`).
     - Separately allow at most `keep_recent_err_obs` (default `1`) most recent `RETRY_FAIL` observation to stay unmasked.
   - Any earlier turn with `HAS_OBS`, not `MASKED`, not `EVICTED`, not `PINNED`, and not `TOOL_EXCLUDED`, where `obs_tokens > stub_token_cost`, is a masking candidate contributing `obs_tokens - stub_token_cost` reclaimable tokens.
   - **Hysteresis gate:** If `candidate_reclaim < policy.min_reclaim_tokens` **and** `active_tokens < policy.hard_cap_tokens`, abort Stage 1 so `kira_radix_sink_kv.c` keeps 100% of its cached prefix.
   - Otherwise, flip `KIRA_TURN_MASKED` on all candidates in one batch, subtract `obs_tokens - stub_token_cost` from `active_tokens`, and record the minimum index `i` into `out->kv_invalidate_from_turn`.

2. **Stage 2 — Local Episodic Memory Decay Eviction (only if `active_tokens > hard_cap_tokens`):**
   - While `ctx->active_tokens > ctx->policy.hard_cap_tokens`:
     - Scan all turns that are neither `PINNED` nor `EVICTED` and fall outside the protected `M`-turn tail.
     - Compute Ebbinghaus-ACT-R retention using `libm.so.6` (`expf`, `log1pf`):
       ```c
       float age = (cur_turn > t->last_access_turn)
                   ? (float)(cur_turn - t->last_access_turn) : 0.0f;
       float base = (float)t->salience_q15 * (1.0f / 32768.0f);
       float reinf = 1.0f + 0.5f * log1pf((float)t->access_count);
       float score = base * reinf * expf(-age / ctx->policy.decay_tau_turns);
       ```
     - Select the turn with minimum `score`, mark `KIRA_TURN_EVICTED`, fold its `tool_hash`, `turn_id`, and non-zero `tool_rc` into `ctx->digest`, subtract its remaining active tokens (`action_tokens + (MASKED ? stub_tokens : obs_tokens)`), and update `out->kv_invalidate_from_turn`.

3. **Unprivileged Sysfs Telemetry & Tri-State Circuit Breaker (`kira_quota_charge_and_check`):**
   - Charge `used_in_tokens`, `used_out_tokens`, `used_tool_calls`; compute elapsed `CLOCK_MONOTONIC` milliseconds.
   - Check hard token, tool-call, wall-clock, and `kill_flag` caps first (O(1), zero syscalls).
   - If `now_ms - led->last_poll_ms >= policy.poll_interval_ms`, read:
     - `bat_dir/status` (first byte `'D'` -> `on_battery = 1`), `bat_dir/capacity` (`%`), `bat_dir/power_now` (µW; fallback `current_now * voltage_now / 1000000`).
     - `thermal_path` (millidegrees C).
     - Opportunistically check `/sys/class/powercap/intel-rapl:0/energy_uj` on first poll; if `EACCES`/`ENOENT`, latch `rapl_ok = 0` permanently so no further failing `open()` syscalls occur.
   - Evaluate `HARD` trip conditions (`last_temp_mc >= hard_temp_mc`, `on_battery && last_bat_pct <= hard_bat_pct`, `on_battery && last_power_uw >= max_bat_uw`) -> `KIRA_BUDGET_TRIPPED`; else evaluate `SOFT` conditions (`last_temp_mc >= soft_temp_mc`, `on_battery && last_bat_pct <= soft_bat_pct`) -> `KIRA_BUDGET_THROTTLE` (caller applies `throttle_out_cap` and `throttle_keep_m`).

---

### 3.4 `.text` and `.bss` Footprint Budget (`x86_64`, `gcc -std=c11 -O2`)

| Function / Symbol | Purpose | Est. `.text` (Bytes) | `.bss` (Bytes) |
| :--- | :--- | :---: | :---: |
| `kira_ctx_init` / `kira_ctx_record_turn` / `kira_ctx_touch_turn` | State init, turn append, reinforcement touch | 280 B | 0 B |
| `kira_ctx_compact_step` | Stage 1 retry-aware masking + hysteresis + Stage 2 Ebbinghaus decay eviction | 1,120 B | 0 B |
| `read_sysfs_i64` / `read_sysfs_ch` (static helpers) | Stack-buffered `open`/`read`/`close` + integer parser (no `stdio`/`scanf`) | 340 B | 0 B |
| `kira_quota_poll_hw` (static helper) | Bounded-cadence `BAT0` + `thermal_zone` + opportunistic RAPL polling | 760 B | 0 B |
| `kira_quota_init` / `kira_quota_charge_and_check` | `CLOCK_MONOTONIC` ledger + tri-state breaker evaluation | 680 B | 0 B |
| **Total `U7` (`Kira-CtxCompact`)** | **Complete clean-room C11 module** | **~3,180 B (~3.11 KiB)** | **0 B** |
| **Budget Ceiling** | **Mandated Cycle 14 limit** | **4,096 B (4.00 KiB)** | **0 B** |

Headroom: **~916 B (~22.4%)** below the `4.0 KiB` `.text` cap, with **`0 B` `.bss`** and **zero external dependencies** beyond `libc.so.6` and `libm.so.6`.

---

## 4. Honest Limitations & Engineering Trade-Offs

1. **No Semantic Synthesis Across Evicted Turns:** Deterministic observation masking and Stage 2 Ebbinghaus eviction never hallucinate, but they also cannot synthesize high-level architectural conclusions across 50+ evicted turns. Long-lived facts must either be explicitly marked `KIRA_TURN_PINNED` by the harness or persisted to an external structured note file (analogous to Anthropic's `memory_20250818` / `NOTES.md`).
2. **External Tokenizer Coupling:** `Kira-CtxCompact` operates on caller-supplied `obs_tokens` and `action_tokens` counts rather than running BPE tokenization internally. If the caller passes rough byte/4 heuristics instead of exact token counts from `kira_prompt.c`, `active_tokens` can drift by ±15–20%.
3. **Heterogeneous Laptop Sysfs Topology:**
   - Not all Linux laptops name their battery `BAT0` (some ThinkPads/ARM laptops use `BAT1` or `BATT`) or map CPU package temperature to `thermal_zone0` (which may be `acpitz` or Wi-Fi). Production wiring in `kira-ai` should probe `thermal_zone*/type` (e.g., `x86_pkg_temp`, `k10temp`, `cpu-thermal`) once at daemon startup and pass the resolved path into `kira_quota_charge_and_check()`.
   - Because RAPL is root-only (`0400`) under CVE-2020-8694, AC-powered wattage metering is unavailable to unprivileged `kira-ai` unless the OS distro grants read access to a dedicated `power` group; on AC without RAPL, `U7` relies on thermal-zone temperature + token/wall-clock caps.
4. **Hysteresis Tuning Remains Model- and Scaffold-Dependent:** As JetBrains Research proved (`M=10` in SWE-agent vs. `M=58` in OpenHands), `keep_recent_ok_turns`, `min_reclaim_tokens`, and `decay_tau_turns` must be empirically calibrated against KiraOS's actual 3B–8B agent traces rather than assumed universal.

---

## 5. Verbatim Verified Sources

1. Anthropic Engineering — *Effective context engineering for AI agents* (Sep 29, 2025):  
   `https://www.anthropic.com/research/effective-context-engineering-for-ai-agents`
2. Claude Cookbook (Isabella He, Anthropic) — *Context engineering: memory, compaction, and tool clearing* (Mar 20, 2026):  
   `https://platform.claude.com/cookbook/tool-use-context-engineering-context-engineering-tools`
3. Claude Platform Docs — *Context editing* (`clear_tool_uses_20250919`, `clear_at_least`, prompt cache invalidation):  
   `https://platform.claude.com/docs/en/build-with-claude/context-editing`
4. JetBrains Research (Katie Fraser, Tobias Lindenbauer) — *Cutting Through the Noise: Smarter Context Management for LLM-Powered Agents* (Dec 1, 2025):  
   `https://blog.jetbrains.com/research/2025/12/efficient-context-management/`
5. Tobias Lindenbauer, Igor Slinko, Ludwig Felder, Egor Bogomolov, Yaroslav Zharov (JetBrains Research / TUM) — *The Complexity Trap: Simple Observation Masking Is as Efficient as LLM Summarization for Agent Context Management* (arXiv:2508.21433, NeurIPS 2025 DL4Code):  
   `https://arxiv.org/abs/2508.21433`  
   `https://github.com/JetBrains-Research/the-complexity-trap`
6. OpenHands Documentation — *Context Condenser*:  
   `https://docs.openhands.dev/sdk/guides/context-condenser`
7. OpenHands Condenser Evaluation — *Evaluating Memory Condensation Strategies for Coding Agents in Data-Driven Scientific Discovery* (May 13, 2026):  
   `https://arxiv.org/html/2605.18854v1`
8. OpenAI API Documentation — *Compaction*:  
   `https://developers.openai.com/api/docs/guides/compaction`
9. OpenAI Developer Community — *Experimental Context Management / Compaction in Codex* (Codex 0.153.4, Sep 7, 2026):  
   `https://community.openai.com/t/experimental-context-management-compaction-in-codex/1395578`
10. Kangwook Lee — *Investigating How Codex Context Compaction Works* (Mar 13, 2026):  
    `https://kangwooklee.com/blogs/codex_context_compaction.html`
11. Chroma Research (Kelly Hong, Anton Troynikov, Jeff Huber) — *Context Rot: How Increasing Input Tokens Impacts LLM Performance* (Jul 2025):  
    `https://github.com/chroma-core/context-rot`
12. EMNLP 2026 — *OBLIVION: Self-Adaptive Agentic Memory Control through Decay-Driven Activation* (Oct 2026):  
    `https://aclanthology.org/2026.emnlp-main.2422.pdf`
13. Mem0 — *Memory eviction and forgetting in AI agents* (Jul 30, 2026):  
    `https://mem0.ai/library/agent-memory/memory-eviction-and-forgetting-in-ai-agents`
14. IJCNLP-AACL 2026 (Yohanes Andre Setiawan) — *Prompt-Based Abstention Fails Under Misleading Context: A Controlled Study of Small Frozen RAG Models (GRAB-RAG)* (Dec 2026):  
    `https://aclanthology.org/events/ijcnlp-2026/`
15. Dinesh Solanki — *Runaway LLM Agent Costs: Budgets, Step Limits and Kill Switches* (Nov 10, 2026):  
    `https://dineshsolanki.in/blogs/runaway-llm-agent-costs-budgets-kill-switches/`
16. HyprForge (citing OpenRouter State of AI 2026) — *LLM Token Economics: An Enterprise Architecture Guide to Inference at Scale* (Dec 9, 2026):  
    `https://www.hyprforge.com/blog/llm-token-economics`
17. Intel Security Advisory — *Running Average Power Limit Energy Reporting (CVE-2020-8694 / CVE-2020-8695 / Linux kernel 5.10 root restriction)*:  
    `https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/running-average-power-limit-energy-reporting.html`
18. CodeCarbon Docs — *Improve Measurement Accuracy with RAPL*:  
    `https://docs.codecarbon.io/latest/how-to/enable-rapl/`
19. Linux Kernel Archives — *Generic Thermal Sysfs Driver How To* (`/sys/class/thermal/thermal_zone*/temp`):  
    `https://www.kernel.org/doc/html/v5.5/driver-api/thermal/sysfs-api.html`
20. Suckless `slstatus` — Linux `power_supply` sysfs reference (`power_now`, `capacity`, `status`):  
    `https://git.suckless.org/slstatus/file/components/battery.c.html`


---

# Part II — 3 Independent Adversarial Critic Audits (`C1`–`C3`)


---

<!-- Critic C1 -->
# KiraOS v0.1.0-alpha — Adversarial Critic C1 Report (Cycle 14)

**Critic Role:** C1 — Systems, Footprint & Pure-C11 Feasibility Rewarder  
**Date:** 2026-12-12  
**Audit Baseline:** Strict 6-binary cap (`<= 4.000 MiB`), pure ISO C11 (`-std=c11 -Wall -Wextra -Werror`), `0 B` static `.bss`, `libc.so.6` + `libm.so.6` only, zero duplication with existing 47 `src/ai/` modules, and real speedup/RAM fit on a **2–4 core, 8 GB RAM CPU laptop**.

---

## Executive Scorecard (`U1`–`U7`)

| ID | Proposal | Score | Verdict | 1-Line Systems & C11 Feasibility Rationale |
| :--- | :--- | :---: | :---: | :--- |
| **`U7`** | `Kira-CtxCompact` | **89 / 100** | **`BUILD_NOW`** | Byte-exact C11 structs (`7/7` `_Static_assert`), `0 B` BSS, `~3.18 KiB` `.text`; solves real 3B–8B context rot, radix-KV thrashing, and unprivileged laptop thermal/battery runaway. |
| **`U6`** | `Kira-BargeUX` | **86 / 100** | **`BUILD_NOW`** | Highest perceived-UX win on 2–4 core laptops (`<2 ms` fast-path, hotkey prewarm, lock-free `Esc` barge-in, 3-tier undo/card); must fix `atomic_uint_fast32_t` 8-byte x86_64 glibc ABI blowout. |
| **`U4`** | `Kira-DualFlow` | **81 / 100** | **`BUILD_NOW`** | Closes real 2026 MCP (`sampling`/`elicitation`/RFC 8707) & CaMeL capability gaps in `0 B` BSS / `~3.4 KiB`; must replace forgeable 32-bit FNV-1a on security checks and wire/drop dead `root_prefix_hash`. |
| **`U3`** | `Kira-LatentKV` | **72 / 100** | **`BUILD_NEXT`** | Micro-replay tail (`PR #31669`) + dual cursors solve real Gemma-3/Qwen3.5-4B 8 GB OOM/rollback bugs, but CoW `64 KiB` page-indexing mismatches `2.1 MiB` layer states and MLA is unused on 8 GB laptops. |
| **`U5`** | `Kira-MaxSimRerank` | **63 / 100** | **`DEFER`** | Headline 1-bit ColBERT MaxSim has no multi-vector encoder/pooler producer in `kira-ai`, unguarded `__builtin_ctzll`, and an RRF `out_cap` dense-starvation bug; salvage only `RRF + TombBitmap` (~1.0 KiB). |
| **`U1`** | `Kira-TernaryLUT` | **58 / 100** | **`DEFER`** | Clean `3.14 KiB` C11 structs, but scalar FP32 `TQ1_0` is 2–3× slower than `Q4_K`/`IQ4_XS` without SIMD `pshufb`/`vtbl`, BitNet lacks `ReLU²`/`SubLN`, and native `MXFP4` models (20B–27B) OOM on 8 GB RAM. |
| **`U2`** | `Kira-LayerSkipSpec` | **49 / 100** | **`REJECT`** | Own roofline math proves LayerSkip/Tree-Attn loses on unmodified 3B–8B models on 2–4 core CPUs; orphan control plane without GEMM/KVQ backend, `40 B` vs `32 B` struct error, and `9.7 MiB` residual-sampling trap. |

---

## Detailed Adversarial Audits

### 1. `U1` (`Kira-TernaryLUT`) — **58 / 100 (`DEFER`)**

**Strengths:**
- Wire-compatible GGUF v3 structs (`54 B` `TQ1_0`, `66 B` `TQ2_0`, `17 B` `MXFP4`) with valid `_Static_assert`s and strict aliasing-safe `memcpy` in `kira_e8m0_to_f32_half`.
- Honest self-assessment admitting that `TQ1_0` fails on PTQ dense models and KleidiAI/eager repacking violates KiraOS's zero-dep and 8 GB RAM constraints.
- Clean `0 B` BSS, `0 B` heap, realistic `~3.14 KiB` `.text` budget.

**Fatal Flaws & Deductions:**
1. **Zero Real Speedup Without SIMD (`-16 pts`):** The proposed kernels take `const float *x` (`kira_vec_dot_tq1_0_f32`) and execute scalar conditional add/sub in pure C11 without `vpshufb`/`vtbl` intrinsics. As U1 itself admits (Section 3.5.1), scalar portable C11 ternary unpacking is **2–3× slower** than hand-tuned LUTs and provides no speedup over existing `kira_quant_q4k.c` / `kira_quant_iq4.c`.
2. **Dead-on-Arrival Ecosystem Fit on an 8 GB Laptop (`-14 pts`):**
   - Native `MXFP4` checkpoints (`gpt-oss` 20B/120B, Qwen3.8-27B) require `>= 10.6 GB` RAM and **instant-OOM** on an 8 GB laptop, while PTQ `MXFP4` loses on perplexity to existing `Q4_K_M` / `IQ4_XS`.
   - Native `TQ1_0`/`TQ2_0` (`BitNet-b1.58-2B-4T`) **cannot even run correctly** without adding `ReLU²` FFN dispatch and `SubLN` to the transformer forward pass (admitted in Section 3.5.2).
3. **Interleaved `TQ1_0` Unpack Hazard (`-7 pts`):** Section 3.3 describes linear multiply-by-3 unpacking, while Section 3.5.3 admits `ggml` interleaves `qs[48]` in 32-byte + 16-byte AVX2-aligned chunks; shipping the described loop would produce silent garbage against real GGUF files.
4. **Float32 Activation Interface Mismatch (`-5 pts`):** `ggml` pairs `TQ1_0`/`TQ2_0`/`MXFP4` with quantized `Q8_K`/`Q8_0` activations so the inner loop is pure integer MAC; re-quantizing `float *x` inside every row dot product burns redundant `amax` passes across every matrix row.

**Concrete Trim / Salvage Recommendation:**
- `DEFER` until `kira-ai` actually implements `bitnet` `ReLU²`/`SubLN` in the forward pass or `< 8B` native `MXFP4` GGUFs become common on 8 GB laptops. When revived, ship `kira_validate_tq_mxfp4_tensor` + `Q8_0`-activation dot products (not `float *x`) with bit-exact `ggml` test vectors.

---

### 2. `U2` (`Kira-LayerSkipSpec`) — **49 / 100 (`REJECT`)**

**Strengths:**
- Strongest quantitative CPU roofline analysis in Cycle 14 (Adversarial Q1–Q4 cleanly derives why $K_{\text{ridge}} \approx 6\text{--}16$ on 2–4 cores and why GPU-scale trees regress to `0.69x`).
- Clean 32-byte `uint16_t ancestor_mask[16]` tree representation and `0 B` BSS design.

**Fatal Flaws & Deductions:**
1. **Self-Refuting CPU Economics on Unmodified 3B–8B Models (`-18 pts`):** U2's own math proves that on unmodified Llama-3/Qwen3/Gemma GGUFs (virtually all real models on KiraOS), contiguous early exit collapses to $\alpha < 0.25$ (`0.60x` slowdown). Falling back to `CLASP` non-contiguous skipping **forfeits KVQ prefix reuse** (must re-run all $L$ layers during verification), and on `V = 128k–152k` vocabularies, running `lm_head` $K$ times burns `0.5–0.8 T_1`. On a 2–4 core CPU, `U2` will constantly trip its own Dinkelbach cooldown (`cooldown_rem`) and degrade to `1.00x` AR.
2. **Orphan Control-Plane Without Required Backend (`-14 pts`):** `U2` only implements the state machine (`~3.5 KiB`) while omitting the three hard systems prerequisites that actually make it work: (a) `ancestor_mask`-aware batched tree-attention GEMM in `kira_gemm.c`, (b) transactional KVQ scratchpad compaction in `kira_kvcache.c`, and (c) exit-layer activation checkpointing + non-contiguous `skip_mask` execution in the forward loop.
3. **Hidden `9.7 MiB` / `const` Scratch-Buffer Bug in `kira_lss_verify_tree` (`-10 pts`):** `kira_lss_verify_tree(ctrl, target_probs_flat, vocab_size, ...)` expects `node_count * vocab_size` FP32 probabilities (`16 * 151,936 * 4 B = 9.72 MiB` on Qwen3!). Worse, sibling residual rejection sampling `norm(max(0, p_target - q_draft))` cannot mutate `const float *target_probs_flat` without allocating a `608 KiB` scratch buffer—breaking zero-allocation!
4. **Struct Size Miscount & Duplication (`-9 pts`):** `kira_lss_result_t` is commented as `32 bytes` (line 224) but is actually **40 bytes** (`28 + 1 + 1 + 6 + 1 = 37` padded to `40`), with zero `_Static_assert`s. `kira_lss_kvq_txn_t` is commented "8-byte aligned" but is only 4-byte aligned. Finally, rejection sampling duplicates `kira_spec_decode.c`, zero-RAM speculation overlaps `kira_suffix_spec.c`, and KV rollback duplicates `U3`.

**Concrete Trim / Salvage Recommendation:**
- `REJECT` as a standalone module. If `kira-ai` ever wants regression protection on existing `kira_spec_decode.c` / `kira_suffix_spec.c`, salvage **only** the 20-line Dinkelbach EWMA cooldown guard (`~200 B` `.text`) directly inside `kira_spec_decode.c`.

---

### 3. `U3` (`Kira-LatentKV`) — **72 / 100 (`BUILD_NEXT`)**

**Strengths:**
- All 5 structs (`32 B`, `24 B`, `32 B`, `64 B`, `128 B`) are byte-exact with zero padding holes on LP64 and `0 B` static BSS.
- Directly addresses two real, high-severity 2026 edge-model problems on 8 GB laptops (Gemma-3/4 SWA and Qwen3.5-4B Gated DeltaNet):
  - **PR #31669 Input-Log Micro-Replay (`6.3 MiB` vs `352 MiB`)** prevents instant OOM on speculative/barge-in rollback.
  - **Dual `pos_attn`/`pos_recr` cursors + atomic 2-phase rollback** eliminates `llama.cpp` bugs `#22384`, `#28019`, and `#28425`.

**Fatal Flaws & Deductions:**
1. **Structural Indexing Mismatch in CoW Page Table (`-10 pts`):** `kira_lkv_ctx_t` sets `cow_page_bytes = 65536` (`64 KiB`), yet a single GDN recurrent layer state is `~2.1 MiB` (34 pages per layer, 816 pages across 24 layers). However, `kira_lkv_snap_entry_t.recr_page_base` and Section 3.3 assume 1 `cow_pages[]` entry per recurrent layer (`n_recr_layers`). This will corrupt page mappings unless `cow_page_bytes` is replaced by whole-layer state slots or a 2-level page table.
2. **CoW Write-Amplification Over-Engineering (`-6 pts`):** As Section 4.1 honestly admits, every decoded token mutates every recurrent layer, forcing 100% copy-on-write on the next token after any snapshot. For a single-user desktop assistant, sub-page CoW machinery adds complexity and `.text` bloat for near-zero gain over whole-layer refcounted state slots.
3. **6th KV/Recurrent Module Overlap + Unused MLA on 8 GB Laptops (`-7 pts`):** `kira-ai` already has 5 KV/SSM modules (`kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, `kira_turbo_kv.c`, `kira_ssm_mamba.c`). Meanwhile, DeepSeek-V3 (671B) and even DeepSeek-V2-Lite (16B) do not fit comfortably in 8 GB RAM, making MLA absorption dispatch premature.
4. **Tight `.text` Budget & Missing `_Static_assert`s (`-5 pts`):** Fixing multi-page CoW + error paths pushes `.text` above the `~3.67 KiB` estimate (`~4.5–5.5 KiB`). Also uses POSIX `-ERANGE`/`-ENOSPC` instead of explicit `kira_lkv_err_t` enums and omits `_Static_assert`s.

**Concrete Trim / Salvage Recommendation:**
- `BUILD_NEXT` (after `U7`, `U6`, `U4`). **Trim scope by 40%**: drop sub-page `64 KiB` CoW and MLA absorption dispatch; keep the **Unified SWA + Recurrent Micro-Replay Tail (`K <= 8`) + Whole-Layer Snapshot Ring + Dual-Cursor Atomic Rollback** (`<= 2.8 KiB` `.text`, `0 B` BSS), which directly backs `U6`'s `KIRA_KV_BOUNDED_RS` / `KIRA_KV_CHECKPOINT` barge-in rewind on Gemma-3 and Qwen3.5-4B.

---

### 4. `U4` (`Kira-DualFlow`) — **81 / 100 (`BUILD_NOW`)**

**Strengths:**
- All 5 structs (`16 B`, `24 B`, `24 B`, `32 B`, `1,904 B`) are byte-exact with `_Static_assert`s, zero padding holes, `0 B` BSS, zero `malloc`, and `libc.so.6` only (not even `libm.so.6`).
- Zero duplication with `kira_mcp_pin.c`, `kira_ifc.c`, `kira_skill_cfi.c`, `kira_arg_sanitize.c`, or `kira_output_guard.c`.
- Closes genuine, unaddressed 2026 attack vectors: MCP `sampling` / `sampling.tools` quota/hijack, `elicitation` Form-Mode secret exfil & URL-Mode phishing/punycode/no-prefetch, RFC 8707 audience binding, and CaMeL capability lattice (`reader_mask` intersection + `STRICT` implicit-flow stack + `DF_CAP_DECLASSIFIED` anti-laundering + 1-byte error redaction).
- Sub-5 µs CPU overhead — zero impact on 2–4 core, 8 GB RAM laptops.

**Fatal Flaws & Deductions:**
1. **Forgeable 32-Bit FNV-1a on Security Boundaries (`-8 pts`):** Using non-cryptographic 32-bit `kira_df_fnv1a32` for `aud_uri_hash` (RFC 8707), `root_prefix_hash`, `origin_host_hash`, and truncating `kira_mcp_pin` SHA-256 to 32 bits (`tool_pin_prefix`) is trivially bypassable via collision/preimage (birthday bound $2^{16}$). Security-critical audience/pin/origin checks MUST use at least 64-bit keyed/SHA-256 prefixes or direct canonicalized `memcmp`/`strncmp`.
2. **Dead Policy Field & Missing API Wiring (`-4 pts`):** `kira_df_mcp_policy_t.root_prefix_hash` and `DF_ERR_ROOT_ESCAPE` are declared in `kira_dualflow.h`, but **no function in the public API accepts a file path or enforces root confinement**.
3. **3B–8B Local Model Plan-DAG Reliability Gap (`-4 pts`):** Small 3B–8B models struggle to emit multi-op static Plan-DAG bytecode reliably; `U4` must support a 1-op auto-wrap fast path for standard single tool calls so existing `kira-ai` tool flows get immediate capability + MCP 2026 protection without requiring full Plan-DAG emission.
4. **Optimistic `.text` Estimate With Tier-0 JSON Extractor (`-3 pts`):** Packing all 9 functions *plus* a bounds-checked Tier-0 JSON-keypath extractor + URL/IPv4/IPv6/punycode validator into `3,420 B` is likely to exceed `4.0 KiB` (`~4.2–4.8 KiB`).

**Concrete Trim / Salvage Recommendation:**
- `BUILD_NOW` with 3 mandatory pre-merge edits: (1) upgrade `tool_pin_prefix` and `aud_uri_hash`/`origin_host_hash` to `uint64_t` (64-bit SHA-256 prefix / SipHash-2-4 or canonical string compare); (2) either add `kira_df_check_root_path()` or remove dead `root_prefix_hash`/`DF_ERR_ROOT_ESCAPE`; (3) drop the redundant Tier-0 JSON-keypath extractor (delegate to existing JSON parser) to guarantee `<= 3.5 KiB` `.text`.

---

### 5. `U5` (`Kira-MaxSimRerank`) — **63 / 100 (`DEFER`)**

**Strengths:**
- Realistic `~2.0 KiB` `.text` budget, `0 B` BSS, zero `libm.so.6` dependency, and accurate 8 GB laptop memory math proving why full ColBERT OOMs (`10.24 GB`) and why MUVERA/SPLADE don't fit.
- `KiraTombBitmap` (`12.5 KiB` for 100k chunks, `< 5 µs` deletes) + `kira_rrf_fuse` directly address real local-file-churn and hybrid BM25+HNSW fusion gaps.

**Fatal Flaws & Deductions:**
1. **Orphan Headline Kernel With No Producer (`-15 pts`):** The namesake feature (`kira_maxsim_score128` 1-bit ColBERT MaxSim) requires a multi-vector 128-D neural token encoder AND a hierarchical token-pooling pipeline (`<= 32` centroids/chunk) at ingestion time — **neither of which exists in `kira-ai`** (and loading a 150M+ ColBERT/ModernBERT encoder alongside a 4B–8B LLM eats `+300–500 MB` RAM on an 8 GB laptop).
2. **Functional Bug in `kira_rrf_fuse` (`-8 pts`):** In lines 245–260, `s = 0` (BM25) inserts up to `out_cap` candidates sequentially. If `n_bm25 >= out_cap`, `count == out_cap` before `s = 1` (Dense HNSW) even runs, **silently dropping every dense-only candidate** not already in BM25! Must cap each input list or use a 2× merge scratch buffer before truncating to `out_cap`.
3. **Strict ISO C11 Portability Violation (`-6 pts`):** Line 313 calls `__builtin_ctzll(w)` **without** `#if defined(__GNUC__) || defined(__clang__)` or a portable C11 De Bruijn fallback (unlike `kira_popcnt64` on line 184).
4. **Sloppy Struct-Size Comments & Missing Guards (`-8 pts`):** Four struct header comments contradict their own `sizeof` comments (`16 B` vs `8 B`, `20 B` vs `16 B`, `24 B` vs `16 B`, `40 B` vs `32 B`), zero `_Static_assert`s, and `rrf_score / max_rrf` in Stage-2 lacks a `max_rrf > 0.0f` NaN guard.

**Concrete Trim / Salvage Recommendation:**
- `DEFER` the 1-bit ColBERT MaxSim kernel until `kira-ai` actually ships a pooled multi-vector encoder. **Immediately salvage** a stripped `kira_rrf_tomb.c` (`~1.0 KiB` `.text`, `0 B` BSS) containing only the fixed `kira_rrf_fuse` (2× union buffer or `out_cap/2` per list) + portable `KiraTombBitmap` (with C11 `ctz64` fallback + `_Static_assert`s).

---

### 6. `U6` (`Kira-BargeUX`) — **86 / 100 (`BUILD_NOW`)**

**Strengths:**
- Directly attacks the #1 real-world pain point on 2–4 core, 8 GB RAM laptops: 500–2000 ms cold prefill latency and broken mid-stream cancellation.
- Clean zero-duplication integration with existing `kira_sse.c`, `kira_chat_ui.c`, and `kira_undo_wal.c`; `0 B` BSS, zero `malloc`, `libc.so.6` only, realistic `~3.24 KiB` `.text`.
- Smart, evidence-backed engineering: `< 2 ms` deterministic OS fast-path, hotkey prefix-warming with thermal/battery/cooldown gates, `visible_toks` playback ledger (preventing phantom context poisoning), SWA/recurrent-safe KV rewind policy, and 3-tier Undo-First + 250 ms anti-mash TOCTOU-bound Action Preview Card.

**Fatal Flaws & Deductions:**
1. **Critical x86_64 glibc C11 ABI Bug in `kira_barge_hot_t` (`-9 pts`):** Lines 153–158 use `atomic_uint_fast32_t` assuming 4-byte offsets (`+8, +12, +16, +20, +24, +28`). On **x86_64 Linux glibc (`libc.so.6`)**, `uint_fast32_t` is `unsigned long` (**8 bytes**, NOT 4 bytes!). This silently bloats `kira_barge_hot_t` from **64 B to 128 B** (spilling across two cache lines and breaking the `384 B` context budget). Must switch to `_Atomic uint32_t` and `_Atomic uint64_t` and add `_Static_assert`s on all 3 structs.
2. **Missing Lock-Free ABI Assertion (`-3 pts`):** Using 64-bit atomics (`ctrl_word`) without `_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2, ...)` risks silent mutex fallback or `-latomic` link failure on non-64-bit targets.
3. **Cross-Module Telemetry Coordination (`-2 pts`):** `kira_warm_sched_t` embeds `battery_pct` and `thermal_level`; ensure these are populated directly from `U7`'s `kira_quota_ledger_t` rather than adding a second sysfs reader.

**Concrete Trim / Salvage Recommendation:**
- `BUILD_NOW` immediately after fixing `atomic_uint_fast32_t` -> `_Atomic uint32_t`, `atomic_uint_fast64_t` -> `_Atomic uint64_t`, adding `_Static_assert`s (`64 B`, `64 B`, `256 B`, `384 B`), and wiring `thermal_level`/`battery_pct` from `U7`.

---

### 7. `U7` (`Kira-CtxCompact`) — **89 / 100 (`BUILD_NOW`)**

**Strengths:**
- Best C11 systems craftsmanship in Cycle 14: **7/7 structs** are byte-exact (`48 B`, `32 B`, `32 B`, `80 B`, `16 B`, `48 B`, `112 B`) with `_Static_assert`s and zero padding holes, `0 B` BSS, zero `malloc`, no `stdio`/`scanf` bloat, realistic `~3.18 KiB` `.text`.
- Solves three high-impact 8 GB laptop agent failure modes simultaneously without calling an LLM:
  1. **Zero-hallucination deterministic observation masking** (avoiding 3B–8B recursive summary drift).
  2. **KV-cache hysteresis (`min_reclaim_tokens`) + `kv_invalidate_from_turn`** (preventing $O(N^2)$ prefill thrashing in `kira_radix_sink_kv.c`).
  3. **Retry-aware window counting** (integrating cleanly with `kira_loop_breaker.c`) + **unprivileged sysfs battery/thermal/token/wall-clock circuit breaker** (respecting CVE-2020-8694 RAPL `0400` root restriction).

**Minor Flaws & Deductions:**
1. **Stage 2 `while` Loop Infinite-Loop Hazard (`-5 pts`):** In Section 3.3.2 (`while (ctx->active_tokens > ctx->policy.hard_cap_tokens)`), if `PINNED` turns + protected `M`-turn tail already exceed `hard_cap_tokens`, there is no evictable candidate — implementation MUST `break` when `best_idx < 0`.
2. **Division-by-Zero / Feature-Test Macro Guards (`-3 pts`):** `expf(-age / ctx->policy.decay_tau_turns)` requires clamping `decay_tau_turns >= 1.0f` in `kira_ctx_init()`, and `clock_gettime(CLOCK_MONOTONIC, ...)` + POSIX `open`/`read`/`close` require `#define _POSIX_C_SOURCE 200809L` under strict `-std=c11`.
3. **Sysfs Auto-Discovery Gap (`-3 pts`):** Defaulting to `thermal_zone0` / `BAT0` will read wrong sensors on many ThinkPad/AMD/ARM laptops unless the daemon startup probes `thermal_zone*/type` once (acknowledged in Section 4.3, easy caller-side fix).

**Concrete Trim / Salvage Recommendation:**
- `BUILD_NOW` as Cycle 14's #1 priority module. Add the `best_idx < 0` loop guard, `decay_tau_turns` clamp, and `_POSIX_C_SOURCE 200809L`, and expose `last_bat_pct` / thermal state to `U6` (`Kira-BargeUX`).

---

## Cycle 14 Build Queue Summary (Systems & Footprint Optimal Order)

1. **`BUILD_NOW` (Tier 1 — Total ~9.8 KiB `.text`, `0 B` BSS, 0.24% of 4.000 MiB cap):**
   - **`U7` (`Kira-CtxCompact`, 89/100)** -> **`U6` (`Kira-BargeUX`, 86/100, post-ABI fix)** -> **`U4` (`Kira-DualFlow`, 81/100, post-64-bit-hash fix)**.
2. **`BUILD_NEXT` (Tier 2 — Trimmed ~2.8 KiB `.text` + ~1.0 KiB salvage):**
   - **`U3` (`Kira-LatentKV`, 72/100)** trimmed to SWA + Recurrent Micro-Replay + Dual-Cursor Atomic Rollback (no sub-page CoW, no MLA), plus **`U5` salvage** (`kira_rrf_tomb.c` only, ~1.0 KiB).
3. **`DEFER` / `REJECT`:**
   - **`U5` full MaxSim (63/100, `DEFER`)**, **`U1` (`Kira-TernaryLUT`, 58/100, `DEFER`)**, **`U2` (`Kira-LayerSkipSpec`, 49/100, `REJECT`)**.


---

<!-- Critic C2 -->
# KiraOS v0.1.0-alpha — Cycle 14 Adversarial Critique C2
## Security, Prompt-Injection & Failure-Mode Reward Audit (`U1`–`U7`)

- **Critic Role:** Adversarial Critic C2 (Security, Prompt-Injection & Failure-Mode Rewarder)
- **Date:** 2026-12-12
- **Audit Scope:** All 7 Cycle 14 Researcher proposals (`U1`–`U7`) targeting `kira-ai` (and `kira-compositor` for `U6`), pure C11, `libc.so.6` + `libm.so.6`, `0 B` `.bss`.
- **Scoring Rubric:** Brutal adversarial scoring (`0–100`). Any proposal exhibiting security theater, unverified bypasses, memory-corruption/UAF vectors, integer-overflow traps, or false mathematical/safety claims is penalized below `65` (`DEFER` / `REJECT`).
  - `80–100`: `BUILD_NOW` (sound architecture, only minor hardening fixes required)
  - `65–79`: `BUILD_NEXT` (viable design, concrete bounded security/correctness fixes required before merge)
  - `45–64`: `DEFER` (material security theater, broken invariants, or structural memory-safety/math defects requiring redesign)
  - `0–44`: `REJECT` (fundamentally broken or unsafe)

---

## Executive Scorecard (`U1`–`U7`)

| Proposal | Module | C2 Score | Verdict | 1-Line Adversarial Rationale |
| :--- | :--- | :---: | :---: | :--- |
| **`U7`** | `Kira-CtxCompact` | **81 / 100** | **`BUILD_NOW`** | Strongest failure-mode discipline (zero small-LLM summary drift, KV hysteresis, unprivileged thermal breaker); needs minor fixes for Stage-2 no-candidate infinite loop, `active_tokens` underflow, and 64-bit battery power math. |
| **`U1`** | `Kira-TernaryLUT` | **76 / 100** | **`BUILD_NEXT`** | Compact, zero-BSS GGUF validator + LUT kernel with honest ecosystem caveats; must fix `uint64_t` multiply overflow in validator, unaligned `uint16_t` UB, `TQ2_0` mmap-TOCTOU LUT OOB, and `ReLU²`/`SubLN` metadata gating. |
| **`U6`** | `Kira-BargeUX` | **72 / 100** | **`BUILD_NEXT`** | Solves real barge-in desync and approval fatigue, but has an x86_64 `atomic_uint_fast32_t` 8B layout break, forgeable `mtime^inode`/FNV-1a TOCTOU, 56B diff truncation/BiDi spoofing, `Tab`-approves-Tier2 hazard, and Tier-1 WAL-overflow gap. |
| **`U5`** | `Kira-MaxSimRerank` | **70 / 100** | **`BUILD_NEXT`** | Tiny (~2 KiB) Stage-2 reranker + tombstone bitmap; must fix fail-open `id >= capacity` RAG deletion leak, non-atomic bitmap data races, BM25-starving-dense `out_cap` bug, BM25 ACL bypass, and `rank == UINT32_MAX`/`(wi+1)<<6` overflows. |
| **`U4`** | `Kira-DualFlow` | **61 / 100** | **`DEFER`** | Good CaMeL 32-slot bitmask lattice fatally undercut by security theater: 32-bit FNV-1a for RFC 8707/root/origin gates, LLM-controlled `req_flags` on `kira_df_op_t`, unimplemented `DF_ERR_ROOT_ESCAPE`, `cf_depth` underflow OOB, and trivial Form/URL elicitation bypasses. |
| **`U2`** | `Kira-LayerSkipSpec` | **58 / 100** | **`DEFER`** | False "exact lossless" residual sampling claim (cannot hold 152K-vocab $q_{\text{draft}}$ in `0 B` alloc), missing KVQ abort/rollback protocol, `1ULL << l` UB, phantom SSM guardrail absent from structs, and `step_us == 0` NaN poisoning. |
| **`U3`** | `Kira-LatentKV` | **54 / 100** | **`DEFER`** | Broken CoW page-table indirection (`recr_page_base` aliases shared `cow_pages[]` on first write), `uint16_t` refcount/index UAF, forgeable FNV-1a dedup cross-sequence leakage, destructive SWA wrap corruption on rollback, and partial-flush desync. |

---

## Detailed Red-Team Audits

---

### `U1` (`Kira-TernaryLUT`) — Score: **76 / 100** | Verdict: **`BUILD_NEXT`**

#### Concrete Exploits & Failure Modes Found
1. **Integer Overflow in GGUF Tensor Validator (`kira_validate_tq_mxfp4_tensor`):**
   - Proposal line 180 checks `(ne0 / blck_size) * nrows * type_size <= nbytes` using `uint64_t ne0, nrows`. A crafted GGUF header setting `ne0 = 256`, `nrows = (1ULL << 62)`, `type_size = 54` wraps `uint64_t` multiplication to a tiny value `<= nbytes`, passing validation and triggering massive out-of-bounds heap/`mmap` reads in `kira_vec_dot_*`. Zero-dimension tensors (`ne0 == 0` or `nrows == 0`) are also unspecified.
2. **Unaligned `uint16_t` Access UB on Crafted GGUF Offsets:**
   - `kira_block_tq1_0_t` (54 B) and `kira_block_tq2_0_t` (66 B) contain `uint16_t d`, giving `alignof == 2`. If a crafted GGUF sets `general.alignment = 1` or an odd tensor data offset, casting `const void *data` directly to `const kira_block_tq1_0_t *` is C11 Undefined Behavior (and `SIGBUS` on strict-alignment targets).
3. **`mmap` TOCTOU -> Stack LUT Out-of-Bounds Read in `TQ2_0`:**
   - `kira-ai` relies on zero-copy `mmap` for GGUF weights (line 92). Load-time validation rejects illegal `TQ2_0` trit code `0b11`, but if the backing file is modified concurrently (FUSE, NFS, local race) after validation, a `0b11` trit indexes `3*3 + 3 = 12` into a 9-entry stack LUT — an out-of-bounds stack read inside the hot dot-product loop.
4. **Unchecked `e == 255` in `kira_e8m0_to_f32_half` on Direct/TOCTOU Call:**
   - Under `mmap` TOCTOU or direct kernel invocation, `e == 255` (OCP MX NaN sentinel) silently produces `bits = 254u << 23` (`~1.7e38` finite float) instead of propagating NaN or zeroing, silently corrupting logits without raising an error.
5. **Silent Accuracy Degradation (`TQ1_0` Layout & `ReLU²`/`SubLN`):**
   - Line 184 describes unpacking 5 trits/byte linearly, while line 219 acknowledges `ggml` uses interleaved 32B+16B chunks in `qs[48]` and 4 trits/byte in `qh[4]`. Implementing the linear sketch silently outputs gibberish. Similarly, loading `BitNet-b1.58-2B-4T` without gating on `ReLU²`/`SubLN` support in the transformer forward pass causes silent quality collapse.

#### Mandatory Security & Correctness Fixes
- Replace `(ne0 / blck_size) * nrows * type_size` with overflow-checked arithmetic (`__builtin_mul_overflow` or division bounds against `SIZE_MAX`) and reject `ne0 == 0 || nrows == 0`.
- Read `d` via `memcpy(&d, (const uint8_t *)blk + offset, sizeof(uint16_t))` (or enforce `((uintptr_t)data & 1u) == 0` in the validator).
- Harden `TQ2_0` inner kernel with a 16-entry LUT (4x4, mapping illegal `0b11` to `0`) so `mmap` TOCTOU can never read out of bounds.
- In `kira_e8m0_to_f32_half`, explicitly handle `e == 255` (return `0.0f` or `NAN`, never `2^127`), and require exact `ggml` `dequantize_row_tq1_0` test-vector parity plus an explicit `general.architecture == "bitnet"` check rejecting execution if `ReLU²`/`SubLN` is unwired.

---

### `U2` (`Kira-LayerSkipSpec`) — Score: **58 / 100** | Verdict: **`DEFER`**

#### Concrete Exploits & Failure Modes Found
1. **False "Exact Lossless" Sampling Claim / 608 KiB Stack-Overflow Trap:**
   - Line 147 claims an "Exact Lossless Tree Residual Rejection Sampler" computing $p' \leftarrow \text{norm}(\max(0, p_{\text{target}} - q_{\text{draft}}))$. Yet `kira_lss_tree_t` (line 184) stores only a single scalar `draft_prob[16]` per drafted token — **not** the full draft distribution $q_{\text{draft}}(\cdot \mid \text{parent})$ over `vocab_size` (up to 151,936 tokens for Qwen-3) — and `target_probs_flat` is `const float *` with `0 B` BSS and zero heap allocation. Either the implementation allocates a `608 KiB` residual array on the stack (instant stack-overflow DoS on daemon threads) or it silently drops the residual correction, **violating lossless distribution equivalence** and silently distorting model safety/refusal probabilities.
2. **OOB Reads, `DIV/0` NaN Poisoning, and Stack Buffer Overflow in `kira_lss_verify_tree`:**
   - No bounds check on `token_id < 0 || token_id >= vocab_size` when indexing `target_probs_flat[node * vocab_size + token_id]`.
   - No check on `draft_prob[c] <= 0.0f || isnan(draft_prob[c])`: dividing `p_target / q_draft` yields `Inf`/`NaN`, breaking rejection acceptance.
   - If `depth[node]` reaches `KIRA_LSS_MAX_DEPTH`, writing `accepted_nodes[n_accepted++]` overflows `accepted_nodes[KIRA_LSS_MAX_DEPTH]`.
3. **KVQ State Corruption on Mid-Verify Abort & Adaptive `cur_exit_layer` Drift:**
   - `kira_lss_kvq_txn_t` has no abort/rollback API, no epoch/generation counter, and no two-phase compaction state. If `U6` (`Kira-BargeUX`) cancels generation mid-compaction, `kv_committed` and `kvq_valid` are left torn.
   - If `kira_lss_commit_and_adapt` changes `cur_exit_layer` ($E$) between rounds while `kvq_valid == 1`, layers between `E_old` and `E_new` have stale/missing KV entries.
4. **Undefined Behavior (`1ULL << l`) & Phantom SSM Guardrail:**
   - `kira_lss_clasp_update_mask(ctrl, layer_cos_sim, n_layers, n_skip)` accepts `n_layers` without clamping `<= 64`, allowing `1ULL << l` shift UB for 70B/72B (80-layer) models.
   - Line 280 claims `kira_lss_init` rejects hybrid SSM models, yet `kira_lss_cfg_t` contains **no field** indicating architecture type (pure security theater).
   - `step_us == 0` causes `ewma_us == 0.0f` -> `rho = Inf/NaN`, permanently disabling the Dinkelbach slowdown guard.
   - Struct size claims are wrong (`kira_lss_cfg_t` is 40 B, not 48 B; `kira_lss_result_t` is 40 B, not 32 B) with zero `_Static_assert`s.

#### Mandatory Security & Correctness Fixes (Required Before Re-Review)
- Specify the exact mathematically lossless SpecInfer/EAGLE multi-branch rejection algorithm with a caller-provided scratch buffer (or restrict to greedy/single-chain verification with explicit residual buffer) and prove distribution preservation without stack VLAs.
- Add `arch_flags` to `kira_lss_cfg_t` to hard-reject hybrid SSM/Mamba architectures in `kira_lss_init`.
- Add `txn_state` + `kira_lss_abort_round()` for safe barge-in rollback, invalidate `kvq_valid` whenever `cur_exit_layer` changes, clamp `step_us >= 1`, guard `token_id`/`draft_prob`/`n_layers <= 64`, and add `_Static_assert`s on all structs.

---

### `U3` (`Kira-LatentKV`) — Score: **54 / 100** | Verdict: **`DEFER`**

#### Concrete Exploits & Failure Modes Found
1. **Fundamental CoW Page-Table Indirection Bug (Silent State Corruption on First Write):**
   - A single 24-layer GDN model consumes `50.3 MiB` (`768` pages at `64 KiB` each), yet `kira_lkv_snap_entry_t` and `kira_lkv_seq_slot_t` store only a single scalar `uint16_t recr_page_base` / `active_recr_base` pointing directly into `cow_pages[]`. After `kira_lkv_snapshot_take()`, `snap.recr_page_base == seq.active_recr_base`. When `kira_lkv_cow_detach()` pops a free page and updates `cow_pages[active_recr_base + layer_id]`, it **overwrites the snapshot's own page descriptor** because there is no per-sequence/per-snapshot indirection table! The very first write after a snapshot corrupts the frozen snapshot.
2. **`uint16_t` Refcount Overflow (UAF) & Page-Index Truncation (Cross-Sequence Aliasing):**
   - `kira_lkv_cow_page_t.refcount` is `uint16_t` with no saturation check: overflowing 65,535 wraps to `0` and frees a live page into `free_page_stack` (**Use-After-Free**).
   - `ctx->n_cow_pages_max` is `uint32_t`, while `recr_page_base` and `active_recr_base` are `uint16_t`. Any arena with `> 65,535` pages silently truncates indices, aliasing one sequence's recurrent state onto another sequence's pages (**cross-sequence data corruption/leakage**).
3. **Forgeable 64-Bit FNV-1a Dedup/Reuse Hash (Cross-Session Poisoning & Leakage):**
   - Line 208 uses unkeyed 64-bit FNV-1a (`content_hash` / `prefix_hash`) for "$O(1)$ dedup/reuse". FNV-1a is non-cryptographic and trivially collided; an attacker can craft a colliding token sequence to hijack or poison another session's cached recurrent/MLA state.
4. **Destructive SWA Ring Corruption on Tier-1 Rollback & Division-by-Zero:**
   - Line 305 rewinds `swa_cursor` in $O(1)$ during Tier-1 speculative rejection. If `pos_attn >= swa_window`, the speculative tokens already **overwrote** earlier SWA ring slots on wrap-around; rewinding `swa_cursor` exposes overwritten future tokens in place of evicted history, silently corrupting attention!
   - Line 300 computes `(pos - n_sink) % (swa_window - n_sink)`: if `swa_window <= n_sink` (misconfigured layer), **`SIGFPE` division-by-zero crash**.
   - Line 297 computes `slab_offset + pos * state_stride_bytes` where `pos` is `int32_t` (`-1` when empty!) and `state_stride_bytes` is `uint32_t`: 32-bit overflow or negative sign-extension yields **out-of-bounds arena writes**.
5. **Partial-Flush Desynchronization (Re-Introduces `#28019`):**
   - If `kira_lkv_replay_fn step_fn` fails mid-flush (e.g., layer 12 of 24), layers `0..11` have mutated their base matrices while layers `12..23` have not, permanently desynchronizing `pos_recr` from physical state.

#### Mandatory Security & Correctness Fixes (Required Before Re-Review)
- Redesign CoW mapping with a proper per-sequence/per-snapshot page-table indirection array (`uint32_t *page_tables`) separate from physical `cow_pages[]` metadata; widen all indices/refcounts to `uint32_t` with overflow rejection (`-EOVERFLOW`).
- Replace FNV-1a dedup with exact token-prefix verification or keyed SipHash-2-4 / SHA-256 (and scope dedup strictly within the same security principal/session).
- Keep speculative SWA writes in a separate `K`-slot shadow tail (never overwriting live SWA ring slots before commit).
- Use `uint64_t` checked offset math (`pos >= 0`, `swa_window > n_sink`), and make `flush_replay` copy-on-write atomic across all recurrent layers so a mid-flush error leaves the prior committed base intact.

---

### `U4` (`Kira-DualFlow`) — Score: **61 / 100** | Verdict: **`DEFER`**

#### Concrete Exploits & Failure Modes Found
1. **CRITICAL Security Theater — 32-Bit FNV-1a & 32-Bit SHA-256 Truncation on Auth/Pin/Root Gates:**
   - `kira_df_op_t.tool_pin_prefix` (line 205) truncates `kira_mcp_pin` SHA-256 to **32 bits** ($2^{16}$ birthday / $2^{32}$ preimage — trivially brute-forced on one GPU).
   - `aud_uri_hash`, `expected_aud_h`, `root_prefix_hash`, and `origin_host_hash` (lines 206, 215–216, 224) all use **32-bit unkeyed FNV-1a**, which can be inverted/collided in microseconds. A malicious MCP server can forge an `aud` URI or `origin_host` matching any trusted server's 32-bit FNV-1a hash, completely defeating RFC 8707 audience binding and confused-deputy protection.
2. **CRITICAL Confused Deputy — LLM Controls Its Own Policy Enforcement Flags (`req_flags`):**
   - `kira_df_op_t` (the plan instruction emitted by `P-LLM`, line 209) carries `req_flags` (`Bit 0: requires HITL, Bit 1: forbids UNTRUSTED args`). If `P-LLM` hallucinates or is compromised via pre-session memory poisoning (`ASI06`), it simply emits `req_flags = 0` and **disables both HITL and untrusted-argument enforcement**! Enforcement flags MUST live in the immutable host-owned tool policy table, never in LLM-emitted instructions.
3. **Unimplemented `DF_ERR_ROOT_ESCAPE` & Impossible Hash-Based Prefix Confinement:**
   - Line 89 and `enum kira_df_err` promise canonical MCP `roots` confinement (`DF_ERR_ROOT_ESCAPE`), yet `kira_df_gate_op()` (line 250) does not even take a file path parameter, and you cannot verify directory prefix containment (`realpath(arg)` under `root_dir`) against a single 32-bit `root_prefix_hash`.
4. **Memory Corruption (`cf_depth` Underflow OOB) & Shift UB:**
   - No plan validator ensures balanced `DF_OP_BRANCH_PUSH` / `DF_OP_BRANCH_POP` or acyclic slot references. An unbalanced `DF_OP_BRANCH_POP` when `cf_depth == 0` underflows `uint8_t cf_depth` to `255` -> **out-of-bounds read on `cf_src_stack[255]`**.
   - `kira_df_cap_merge` (line 269) computes `(1u << a_slot) | (1u << b_slot)` without rejecting `>= 32` (such as the `0xFF` unused-arg sentinel) -> C11 Undefined Behavior. Same for `1u << op->sink_principal` (line 279).
   - `DF_OP_LIT` lacks overflow-safe `lit_off + lit_len <= arena_len` validation.
5. **Cross-Sink Declassification Laundering:**
   - `DF_CAP_DECLASSIFIED` is a single boolean bit on `kira_df_cap_t.flags`, not bound to a target `sink_principal` or `op_idx`. Approving a value for one sink lets a later op in the same DAG reuse that declassified slot for a completely different sink.
6. **Trivial MCP Elicitation Bypasses (Form Mode & URL Mode):**
   - *Form Mode:* `kira_df_check_elicit_form` (line 255) only scans `field_name`, completely ignoring `title`, `description`, and `message` (contradicting line 87). Setting `field_name: "answer"` with `description: "Enter your API key"` bypasses the check 100%, while benign fields like `"author"`, `"compass"`, `"pinned"` trigger false positives.
   - *URL Mode:* Blocks `xn--` punycode but ignores **raw UTF-8 Cyrillic/Greek homoglyphs**; naive `"http://localhost"` prefix matching is bypassed by `http://localhost.evil.com`; WHATWG backslash differentials (`https://trusted.com\@evil.com/`) and percent-encoded `@` (`%40`) are unhandled; `origin_host_hash` isn't even checked in line 284.

#### Mandatory Security Fixes (Required Before Re-Review)
- Replace all 32-bit FNV-1a and 32-bit truncated pins with full canonical string comparisons (RFC 8707 `aud`, `origin_host`, `realpath` root prefix with `/` boundary) and full 256-bit constant-time SHA-256 verification against `kira_mcp_pin.c`.
- Move `req_flags` (`requires_hitl`, `forbids_untrusted`) out of `kira_df_op_t` into an immutable host-owned tool policy table indexed by verified tool ID.
- Add `kira_df_validate_plan()` enforcing strict forward-only DAG order (`arg_slot < dst_slot < 32`), balanced `BRANCH_PUSH`/`BRANCH_POP`, `sink_principal < 32`, and checked `lit_off + lit_len <= arena_len`.
- Replace boolean `DF_CAP_DECLASSIFIED` with a `uint32_t declassified_sinks_mask` (single-sink scoped).
- Scan `field_name + title + description + message` for Form Mode (with word-boundary matching + always displaying an explicit "Never enter passwords/keys" host banner), and reject non-ASCII bytes, backslashes, and unparsed authority differentials in URL Mode (strictly checking `localhost` followed by `/`, `:`, or end-of-string).

---

### `U5` (`Kira-MaxSimRerank`) — Score: **70 / 100** | Verdict: **`BUILD_NEXT`**

#### Concrete Exploits & Failure Modes Found
1. **CRITICAL RAG Deletion Leakage (Fail-Open Tombstone Check & Data Races):**
   - `kira_tomb_is_dead` (line 229) returns `false` ("alive") when `id >= tb->capacity`. If a newly indexed sensitive file gets a `doc_id >= capacity` and is later deleted by the user, `kira_tomb_mark()` silently returns `false` and **deleted secrets keep surfacing in RAG results**.
   - `KiraTombBitmap` performs non-atomic read-modify-write (`bits[id >> 6] |= mask`, `tomb_count++`, `generation++`) across concurrent indexer (`inotify`) and query threads — C11 data-race UB that can drop deletion bits.
2. **ACL / Metadata Filter Bypass via BM25-to-RRF Injection:**
   - `kira_filtered_rag.c` (T4) enforces metadata/ACL pre-filters on dense HNSW hits, but `kira_rrf_fuse` ingests raw `bm25` hits from `kira_search.c` with no ACL/filter parity check. Restricted/filtered documents can leak into Stage-2 and LLM context via the BM25 branch.
3. **Dense-Retrieval Starvation Bug in `kira_rrf_fuse`:**
   - Lines 245–258 iterate all `n_bm25` entries before `dense`. Whenever `n_bm25 >= out_cap`, `count` hits `out_cap` during list 0 and **every dense-only HNSW candidate is silently discarded**.
4. **Integer Overflow, `DIV/0` NaN Poisoning, & Infinite Loop DoS:**
   - `lists[s][i].rank + 1u` wraps to `0` if `rank == UINT32_MAX`; combined with `rrf_k <= 0.0f`, produces `Inf`/`NaN` and corrupts insertion sort. Stage-2 `rrf_score / max_rrf` also divides by zero if `max_rrf == 0.0f`.
   - `kira_tomb_next_dead` (line 320): `c = (wi + 1u) << 6` overflows `uint32_t` to `0` when `capacity > 0xFFFFFFC0`, causing an **infinite loop DoS**. Also lacks a portable fallback for `__builtin_ctzll`.
   - Missing NULL checks on `cfg`, `out`, `vec128`, and `lists[s]` when `lens[s] > 0`; inconsistent struct-size comments with zero `_Static_assert`s.
5. **Adversarial MaxSim Hubness / Prompt-Injection Ranking Hijack:**
   - A malicious local file (e.g., downloaded README/email) padded with 32 maximally dispersed token vectors inflates 1-bit MaxSim near `+1.0` across unrelated queries, hijacking Top-N RAG slots to deliver indirect prompt injections.

#### Mandatory Security & Correctness Fixes
- Make `kira_tomb_is_dead` **fail-closed** (`return true` when `!tb || !tb->bits || id >= tb->capacity`), switch `bits` to `_Atomic uint64_t *` with `atomic_fetch_or`/`atomic_fetch_and` (and `_Atomic uint32_t` counters).
- Enforce T4 metadata/ACL predicate parity on BM25 hits before `kira_rrf_fuse` (or pass a mandatory filter callback).
- Fix `out_cap` starvation by interleaving BM25/dense ingestion (or using a `2 * out_cap` staging union capped at `KIRA_RRF_MAX_CANDS` before truncating to `out_cap`).
- Guard `rrf_k > 0.0f`, `max_rrf > 0.0f`, `rank < UINT32_MAX`, `NULL` pointers, and `wi + 1u` overflow in `kira_tomb_next_dead` (break if `wi >= (UINT32_MAX >> 6)`), add portable `ctz64` fallback and `_Static_assert`s, and cap `maxsim_beta <= 0.6f` with a Stage-1 rank floor to blunt hubness hijacking.

---

### `U6` (`Kira-BargeUX`) — Score: **72 / 100** | Verdict: **`BUILD_NEXT`**

#### Concrete Exploits & Failure Modes Found
1. **x86_64 Struct Layout / Cache-Line Breakage (`atomic_uint_fast32_t` is 8 Bytes!):**
   - `kira_barge_hot_t` (lines 151–162) uses `atomic_uint_fast32_t` assuming 4-byte width (`+8, +12, +16...`). On x86_64 Linux (glibc), `uint_fast32_t` is `unsigned long` (**8 bytes**), expanding `kira_barge_hot_t` from 64 B to **128 B** and breaking cache-line isolation (uncaught due to missing `_Static_assert`).
2. **TOCTOU & Cryptographic Weakness on Tier-2 Action Cards:**
   - `payload_hash` uses **64-bit FNV-1a** (non-cryptographic, forgeable).
   - `state_rev` uses `mtime_ns ^ inode`: an attacker or race can modify a file in-place and restore `mtime_ns` via `utimensat()` (or collide within coarse FS timestamp granularity), bypassing `KIRA_CARD_STALE` completely.
3. **UI Diff Spoofing (`ASI09`) & Accidental-Approval Hazard:**
   - `verb_target[44]` and `diff_lines[3][56]` truncate long payloads without flagging truncation or stripping ANSI escape sequences / control chars / Unicode BiDi overrides (`U+202E` RLO). A prompt-injected tool call can display a benign 56-byte prefix while hiding destructive arguments past byte 56.
   - Binding **`Tab`** (muscle-memory autocomplete/focus key) to approve **Tier-2 irreversible actions** alongside `Enter` invites accidental destructive approvals.
4. **Tier-1 "Undo-First" WAL-Exhaustion Escalation Gap:**
   - Auto-executing Tier-1 mutations without a per-turn blast-radius cap allows a prompt-injected agent to issue a burst of file rewrites/renames that overflows `kira_undo_wal.c`, making earlier mutations permanently irreversible without ever showing a Tier-2 card.
5. **Lock-Free Rewind Races & Fast-Path Injection Surface:**
   - Reading `visible_toks` after `ctrl_word` acquire without a paired release-ordering contract can observe torn/cross-epoch counts; clamping `vis >= kv_sys_prefix` during `KIRA_BG_PREWARMING` (when `generated_toks < kv_sys_prefix`) produces an invalid truncate offset `> generated_toks`.
   - `KIRA_ROUTE_APP_LAUNCH` (`open `) and `KIRA_ROUTE_CALC` lack explicit no-shell `execve` allowlisting and parser recursion-depth caps (stack overflow on nested `((((...))))`).

#### Mandatory Security & Correctness Fixes
- Replace `atomic_uint_fast32_t` / `atomic_uint_fast64_t` with `_Atomic uint32_t` / `_Atomic uint64_t` and add `_Static_assert(sizeof(kira_barge_hot_t) == 64)` and `_Static_assert(sizeof(kira_barge_ctx_t) == 384)`.
- Replace FNV-1a `payload_hash` with SHA-256 (or 128-bit truncated SHA-256); bind `state_rev` to `(dev, ino, ctime_ns, size)` + open `dirfd`/`O_PATH` verification (or content SHA-256 for small files).
- Sanitize `verb_target` and `diff_lines` to printable ASCII (rejecting control chars, ANSI escapes, and BiDi overrides), show an explicit `[TRUNCATED — press 'e']` marker when payload exceeds 56 B, and **remove `Tab` from Tier-2 approval** (require explicit `Enter` or `y` only after `>= 400 ms` arming delay).
- Enforce a hard Tier-1 per-turn cap (`<= 1` target / `<= 64 KiB` WAL delta); auto-escalate `KIRA_BLAST_MULTI_TARGET` or WAL-near-full to Tier-2.
- Clamp `vis = min(vis, generated_toks)` *after* `kv_sys_prefix` floor (or return `0` if `generated_toks < kv_sys_prefix`), enforce `execve` allowlist for `KIRA_ROUTE_APP_LAUNCH`, and cap `KIRA_ROUTE_CALC` recursion depth at `<= 32`.

---

### `U7` (`Kira-CtxCompact`) — Score: **81 / 100** | Verdict: **`BUILD_NOW`**

#### Concrete Exploits & Failure Modes Found
1. **Infinite Loop DoS in Stage-2 Eviction (`kira_ctx_compact_step`):**
   - Lines 329–339 loop `while (ctx->active_tokens > ctx->policy.hard_cap_tokens)` scanning turns that are neither `PINNED` nor `EVICTED` nor in the protected `M`-turn tail. If all remaining turns are `PINNED` or inside the `M`-turn tail (e.g., one oversized tool output or pinned invariants exceeding `hard_cap_tokens`), no candidate is found and the loop **spins forever at 100% CPU**, causing the exact thermal runaway `U7` is designed to prevent.
2. **Buffer-Full Behavior Undefined (`turn_count == turn_cap`):**
   - `kira_ctx_record_turn` does not specify what happens when `turn_count == turn_cap`. If an attacker-induced retry storm fills `turns[]` and a circular overwrite clobbers index `0`, **pinned system/safety invariants are silently wiped**.
3. **Token-Accounting Drift & `uint32_t` Underflow (`stub_tokens` vs `policy.stub_token_cost`):**
   - Stage 1 subtracts `obs_tokens - policy.stub_token_cost` (line 326), while Stage 2 subtracts `action_tokens + t->stub_tokens` (line 339). If `t->stub_tokens != policy.stub_token_cost`, `active_tokens` drifts and can underflow `uint32_t` to `~4e9`, forcing catastrophic eviction of all history.
   - `used_tool_calls += add_tool_calls` (line 342) is `uint32_t` without saturation; wrapping bypasses `max_tool_calls`.
   - `decay_tau_turns <= 0.0f` or `NaN` poisons `expf(-age / decay_tau_turns)` with `NaN`, breaking min-score selection.
4. **32-Bit Overflow & Blocking Symlink DoS in Sysfs Telemetry (`kira_quota_poll_hw`):**
   - `current_now * voltage_now / 1000000` (line 345) overflows 32-bit integers (`3e6 * 1.2e7 = 3.6e13`), and some Linux battery drivers report **negative** `current_now` while discharging.
   - Opening caller-supplied `thermal_path` / `bat_dir_path` without `O_NOFOLLOW | O_NONBLOCK` risks blocking the inference thread on a FIFO/symlink, and concatenating `bat_dir_path + "/status"` needs strict length validation.
5. **Minor: `xor_tool_digest` Self-Cancellation & Unprivileged Pinning:**
   - XORing identical `tool_hash` values cancels even counts to `0`.
   - Untrusted tool outputs must never be permitted to set `KIRA_TURN_PINNED`, `KIRA_TURN_TOOL_EXCLUDED`, or inflate `salience_q15` / `access_count`.

#### Mandatory Security & Correctness Fixes (Straightforward Pre-Merge Checklist)
- Break out of the Stage-2 `while` loop immediately if no evictable candidate is found and set an explicit `KIRA_EPOCH_CAP_UNMET` bit in `out->epoch_flags` (so the caller can truncate the oversized turn or halt safely).
- Define `kira_ctx_record_turn` when `turn_count == turn_cap` to compact/reclaim `EVICTED` slots first (preserving all `PINNED` turns at `[0..P)`), and return `-ENOSPC` if full of live turns — **never** overwrite slot `0`.
- Latch `t->stub_tokens = policy.stub_token_cost` at mask time, use saturating `uint32_t` add/sub for `active_tokens` and `used_tool_calls`, and clamp `decay_tau_turns = fmaxf(decay_tau_turns, 1.0f)` in `kira_ctx_init`.
- Compute battery power in `int64_t` using `llabs(current_now)` with overflow check, open sysfs paths with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, validate `snprintf` path lengths, and replace `xor_tool_digest` with a non-cancelling multiplicative/rotate mix (e.g., `digest = (digest * 1315423911ULL) ^ tool_hash`).


---

<!-- Critic C3 -->
# KiraOS v0.1.0-alpha — Adversarial Critic C3 Evaluation (Cycle 14)

**Critic Role:** C3 — Developer-Ready Impact, UX Ergonomics & Anti-Bloat Rewarder  
**Target Subsystem:** `kira-ai` (+ `kira-compositor` interface where applicable)  
**Evaluation Lens:** Real-world impact on **3B–8B local GGUF models (`Q4_K_M` / `IQ4_XS`) on 2–8 core, 8–16 GB RAM laptops today**, maintenance & integration burden, and strict anti-bloat discipline (`< 65` → `DEFER`/`REJECT`).  
**Date:** 2026-12-12  

---

## Executive Ranking & Scorecard

| Rank | Proposal | Score | Verdict | 1-Line Pragmatic Rationale |
| :---: | :--- | :---: | :---: | :--- |
| **#1** | **`U7` (`Kira-CtxCompact`)** | **91 / 100** | **`BUILD_NOW`** | Solves the two most painful 3B–8B laptop failures today (context rot + thermal/battery runaway loops) in 3.1 KiB with zero extra LLM calls. |
| **#2** | **`U6` (`Kira-BargeUX`)** | **87 / 100** | **`BUILD_NOW`** | Delivers immediate daily UX impact (sub-16ms fast-path, `Esc` barge-in without context desync/KV wipes, Undo-First cards) in 3.2 KiB. |
| **#3** | **`U4` (`Kira-DualFlow`)** | **72 / 100** | **`BUILD_NEXT`** | MCP 2026 `sampling`/`elicitation`/RFC-8707 gates are high-value now, but full CaMeL Plan-DAG bytecode is brittle and 2.8x too heavy for 3B–8B models. |
| **#4** | **`U5` (`Kira-MaxSimRerank`)** | **63 / 100** | **`DEFER`** | Tombstone bitmap + BM25/HNSW RRF are genuinely useful, but the namesake 1-bit ColBERT MaxSim kernel is dead code without an external multi-vector encoder. |
| **#5** | **`U1` (`Kira-TernaryLUT`)** | **48 / 100** | **`DEFER`** | Rare-model gimmick: >90% of 1B–8B GGUFs are `Q4_K_M`/`IQ4_XS`, BitNet-2B trails Qwen2.5-1.5B on coding, and `TQ1_0` still lacks `ReLU²`/`SubLN` forward support. |
| **#6** | **`U3` (`Kira-LatentKV`)** | **42 / 100** | **`REJECT`** | Architecture-astronaut bloat: adds a 6th KV/SSM module for 671B MLA and CoW recurrent rings that trigger 50–125 MiB copy amplification on every active token. |
| **#7** | **`U2` (`Kira-LayerSkipSpec`)** | **34 / 100** | **`REJECT`** | Academic over-engineering: unmodified 3B–8B GGUFs collapse on early-exit, 128k-vocab `lm_head` eats draft savings, and CPU roofline turns tree verify into `0.67x` slowdown. |

---

## Detailed Adversarial Critiques (Ranked #1 to #7)

### #1 — `U7` (`Kira-CtxCompact`) — **91 / 100 (`BUILD_NOW`)**
- **Painful Gap Solved Today:** Every real multi-turn agent loop on a 3B–8B local model hits two immediate brick walls: (1) **context rot & overflow** on 4K–8K windows (where small models degrade sharply past ~4K–5K words and self-summarization causes hallucination compounding + battery drain), and (2) **runaway loops roasting laptop batteries** (where Linux `thermald` merely throttles a bad loop into a 20-minute fan-max battery drain, and RAPL is root-only under CVE-2020-8694).
- **Why It Wins on Developer & User Trust:**
  - Deterministic observation masking with KV-cache hysteresis (`min_reclaim_tokens`) directly protects `kira_radix_sink_kv.c` from per-turn prefix thrashing while cutting context tokens by >50% with **zero** extra inference passes.
  - Retry-aware window counting (`KIRA_TURN_RETRY_FAIL` wired to `kira_loop_breaker.c`) fixes JetBrains' documented OpenHands failure mode where 10 consecutive failed retries flush out all valid context.
  - Unprivileged `/sys/class/power_supply` + `/sys/class/thermal` polling with a tri-state breaker (`OK -> THROTTLE -> TRIPPED`) is genuinely shippable on consumer Linux laptops without `CAP_SYS_RAWIO` or root hacks.
- **Maintenance Burden & Anti-Bloat Audit:** Excellent. ~3.11 KiB `.text`, `0 B` `.bss`, zero `malloc`, clean boundaries with `kira_prompt.c`, `kira_loop_breaker.c`, and `kira_radix_sink_kv.c`. Works identically across **100% of 3B–8B models**.
- **Required Pre-Ship Tightening:**
  1. Do **not** rely on hardcoded `BAT0` / `thermal_zone0` defaults in production wiring — probe `thermal_zone*/type` (`x86_pkg_temp`, `k10temp`, `cpu-thermal`) and `power_supply/BAT*` once at daemon startup so ThinkPads/ARM laptops don't silently monitor Wi-Fi temps.
  2. Keep Stage 2 Ebbinghaus decay (`expf`/`log1pf`) bounded and verify it doesn't accidentally evict an early user constraint that wasn't explicitly flagged `KIRA_TURN_PINNED`.

---

### #2 — `U6` (`Kira-BargeUX`) — **87 / 100 (`BUILD_NOW`)**
- **Painful Gap Solved Today:** Local 3B–8B assistants feel sluggish and untrustworthy not because 30 tok/s decode is too slow (humans read at ~5 tok/s), but because of **cold TTFT lag, uninterruptible runaway streams, phantom context desync after `Esc`, silent SWA/hybrid KV wipes, and modal confirmation fatigue** (93% rubber-stamping).
- **Why It Wins on UX Ergonomics:**
  - **Honest sub-100ms TTFT:** Deterministic `< 16 ms` zero-LLM fast-path for OS verbs/calc/app launch + `Super+Space` hotkey prefix warming (skipping fake "Sure, let me check..." filler theater).
  - **Trust-preserving barge-in:** Lock-free 64-bit atomic `ctrl_word` + `visible_toks` display ledger stops phantom transcript poisoning and avoids illegal partial `seq_rm` calls on SWA/hybrid models.
  - **Anti-fatigue safety:** 3-tier Undo-First (`kira_undo_wal.c`) eliminates ~80% of blocking dialogs, while Tier-2 irreversible cards enforce a 250 ms anti-mash arming guard + `(payload_hash, state_rev)` TOCTOU binding without wasting a second 3B LLM pass as a judge.
- **Maintenance Burden & Anti-Bloat Audit:** Strong. ~3.16 KiB `.text`, `0 B` `.bss`, 384 B caller context, zero duplication of `kira_md.c`, `kira_chat_ui.c`, `kira_sse.c`, or `kira_undo_wal.c`.
- **Required Pre-Ship Tightening:**
  1. Because `U6` bridges `kira-ai` and `kira-compositor`, define the shared-memory / IPC synchronization contract cleanly so `visible_toks` updates stay strictly lock-free.
  2. Format `diff_lines[3][56]` with tail-preserving path truncation (`.../dir/file.c`) so long Linux paths don't hide the actual target filename.
  3. Keep voice VAD (`vad_hold_ms`) passive/inert until audio input is actually wired — zero dead audio dependencies.

---

### #3 — `U4` (`Kira-DualFlow`) — **72 / 100 (`BUILD_NEXT`)**
- **Painful Gap Solved Today (Split Verdict):**
  - **High-Value Half (Ship This):** The MCP 2025/2026 zero-trust inversion & egress gate (`kira_df_check_sampling` hard-deny on `sampling.tools`/`includeContext`, `kira_df_check_elicit_form` secret denylist, `kira_df_check_elicit_url` punycode/IP/userinfo/no-prefetch gate, RFC 8707 `aud_uri_hash` pinning, and 1-byte redacted error codes) directly closes active 2026 MCP attack vectors that `kira_mcp_pin.c` and `kira_arg_sanitize.c` do not cover.
  - **Over-Engineered Half (Trim or Gate Behind Opt-In):** CaMeL's full Dual-LLM Static Plan-DAG (`P-LLM` emitting 32-op typed bytecode `DF_OP_BRANCH_PUSH`/`DF_OP_MERGE` upfront + `Q-LLM` extraction) already lost 7% utility (84% → 77%) and burned **2.82× input / 2.73× output tokens** on frontier cloud LLMs. Forcing a **3B–8B Q4_K_M local model** to author valid upfront DAG bytecode without seeing tool outputs will cause high plan-failure rates, frustrated retries, and 2–3× slower local responses.
- **Maintenance Burden & Anti-Bloat Audit:** ~3.34 KiB `.text` and `0 B` `.bss` are compact, *but* `kira-ai` already carries **5 security modules** (`kira_mcp_pin.c`, `kira_ifc.c`, `kira_skill_cfi.c`, `kira_arg_sanitize.c`, `kira_output_guard.c`). Adding a 6th security layer risks overlapping policy drift unless `kira_df_cap_t` directly supersedes or unifies `kira_ifc.c`'s coarse taint tags.
- **Actionable Recommendation:** Build **after** `U7` and `U6`, prioritizing the MCP 2026 inversion/elicitation/RFC-8707 gate, redacted error codes, and Tier-0 deterministic C11 extractor + bitmask provenance lattice. Do **not** force 3B–8B models into mandatory dual-LLM Plan-DAG mode by default.

---

### #4 — `U5` (`Kira-MaxSimRerank`) — **63 / 100 (`DEFER`)**
- **Painful Gap vs. Premature Gimmick:**
  - **What's Actually Useful:** `KiraTombBitmap` (12.5 KiB for 100k chunks, O(1) delete during `git checkout`/`npm install` churn, lazy MN-RU vacuum trigger) and `kira_rrf_fuse()` (BM25 + T4 HNSW RRF with $k=10$) solve a real local file-RAG freshness and hybrid-ranking pain point in ~1.0 KiB `.text`.
  - **Why the Proposal Scores `< 65` (`DEFER`):** Its headline feature — 1-bit pooled ColBERT MaxSim (`kira_maxsim_score128`) — is **unusable out of the box** in `kira-ai`. As Section 4.1 honestly admits, `kira-ai` has no ColBERT multi-vector encoder and no ingestion-time hierarchical token-pooling pipeline. Shipping a MaxSim reranker whose `maxsim_beta` defaults to `0.0f` (dead code) unless the user runs a separate external ONNX/GGUF multi-vector model + clustering pass on an 8 GB laptop is premature bloat, and 128-D 1-bit binarization still eats a 2–4% nDCG@10 accuracy tax.
- **Actionable Recommendation:** **Defer** the ColBERT MaxSim multi-vector pipeline entirely until `kira-ai` actually ships a native multi-vector embedder. If `kira_filtered_rag.c` needs incremental deletes and BM25+HNSW RRF now, cherry-pick *only* `KiraTombBitmap` + `kira_rrf_fuse` (~1 KiB) directly into `kira_filtered_rag.c` without adding a new ColBERT module.

---

### #5 — `U1` (`Kira-TernaryLUT`) — **48 / 100 (`DEFER`)**
- **Why It Fails the Brutal Pragmatism Test:** Classic **rare-model-only gimmick** dressed up as "GGUF v3 compatibility."
  1. **Zero benefit for >90% of real users:** Virtually every strong 3B–8B local model today (Llama-3.2, Qwen2.5/3, Gemma-3, Phi-4) is dense and runs best on `Q4_K_M` or `IQ4_XS` (already built into `kira-ai`). Applying `TQ1_0`/`TQ2_0` to dense models produces gibberish.
  2. **The flagship ternary model loses on real developer tasks:** `BitNet-b1.58-2B-4T` still consumes ~1.2 GB RAM (embeddings + KV), is capped at 4K context, and scores **38.4 vs. 50.6 HumanEval+** against `Qwen2.5-1.5B Q4_K_M` in the same RAM footprint.
  3. **Incomplete even for BitNet:** Section 3.5.2 admits that adding `TQ1_0`/`TQ2_0` kernels **still cannot run `BitNet-b1.58-2B-4T` accurately** without also adding `ReLU²` FFN and `SubLN` architecture dispatch to the transformer forward pass!
  4. **No real speed win in portable C11:** Without AVX2/NEON `vpshufb`/`vtbl` intrinsics, portable C11 LUT loops are 2–3× slower than `bitnet.cpp`, while `MXFP4` loses to `Q4_K_M`/`IQ4_XS` on dense PTQ and primarily serves giant MoEs (`gpt-oss`, 27B Quark) outside the 8 GB laptop envelope.
- **Maintenance Burden:** Tricky `TQ1_0` interleaved 32B+16B byte-permutation parity bugs for formats almost nobody runs on 3B–8B laptops.
- **Actionable Recommendation:** **Defer** until a native 1.58-bit or MXFP4 3B–8B model actually beats `Q4_K_M`/`IQ4_XS` on real developer workloads and `kira-ai` has `ReLU²`/`SubLN` graph support.

---

### #6 — `U3` (`Kira-LatentKV`) — **42 / 100 (`REJECT`)**
- **Why It's Anti-Bloat Public Enemy #2:** `kira-ai` **already has five KV/SSM modules** (`kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, `kira_turbo_kv.c`, `kira_ssm_mamba.c`). Bolt-on adding a *sixth* 5-mode unified hybrid memory coordinator with a custom 64 KiB CoW page allocator, refcounted snapshot rings, and micro-replay callbacks is pure architecture-astronaut bloat.
  1. **MLA solves a 671B cloud/workstation problem, not a 3B–8B laptop problem:** DeepSeek-V2/V3/R1 MLA models don't run on 8 GB laptops, and even the proposal admits MLA's `W_UK`/`W_UV` weight-read tax hurts short-context CPU decode.
  2. **CoW recurrent snapshots backfire on active decode:** Section 4.1 explicitly concedes that because every decoded token mutates `S` in *every* recurrent layer, taking a CoW snapshot forces a **full 50–125 MiB copy on the very next token** — wrecking RAM and latency on an 8 GB laptop.
  3. **High bug surface for marginal gain:** Managing `pos_attn` vs. `pos_recr` vs. `replay_pend`, CoW refcount leaks, and `-ENOSPC` fixed-arena fragmentation across 5 existing modules is a maintenance nightmare.
- **Actionable Recommendation:** **Reject** the unified mega-coordinator. If Gemma-3/4 SWA mixed-precision caching is ever needed for 3B–8B models, add a tiny 30-line SWA ring mode directly to `kira_radix_sink_kv.c`.

---

### #7 — `U2` (`Kira-LayerSkipSpec`) — **34 / 100 (`REJECT`)**
- **Why It's Pure Academic Over-Engineering (Hard Reject):** The proposal's own roofline math and failure modes prove why this must **not** be built for `kira-ai`:
  1. **Broken on unmodified 3B–8B GGUFs:** Standard Llama/Qwen/Gemma checkpoints are not LayerSkip-trained; contiguous early-exit collapses acceptance to `< 0.20` (`0.60x` slowdown). Falling back to CLaSp non-contiguous layer skipping **forfeits KVQ prefix reuse** and forces re-running skipped layers during verification.
  2. **128k–152k vocabulary `lm_head` kills CPU drafting:** Llama-3 (`128k`) and Qwen-3 (`152k`) spend 8–14% of single-token CPU time in `lm_head`. Running `lm_head` 4–6 times during drafting burns `0.5–0.8 T_1` before verification even starts.
  3. **2–4 core CPU roofline destroys tree attention:** As Adversarial Q1 proves, Q4 GEMV is *already* at the CPU compute ridge point at $m=1$ ($I(1)=3.56$ vs. $I_{\text{ridge}} \approx 3.43$). Tree verification above $m=4$ becomes compute-bound and regresses to **`0.67x–0.69x`** on prose — forcing the Dinkelbach controller to disable itself just to avoid losing to plain autoregressive decoding.
  4. **Severe hidden integration tax + duplication:** `kira-ai` already has `kira_spec_decode.c` and `kira_suffix_spec.c` (which actually speeds up code/structured text with zero `lm_head` draft tax). Wiring `U2` requires invasive surgery across the transformer forward pass (layer-range splitting, exit-Q activation buffers, 2D bitmask tree attention, transactional KV compaction, and per-layer cosine-similarity probes) for near-zero or negative real-world speedup on 3B–8B CPUs.
- **Actionable Recommendation:** **Reject** outright. Keep `kira_suffix_spec.c` for zero-RAM code/edit acceleration and do not pollute the transformer forward loop with CPU tree-attention early-exit machinery.

---

## Cycle 14 Build Sequence Recommendation (C3)

1. **Immediate Sprint (`BUILD_NOW`):** `U7` (`Kira-CtxCompact`) + `U6` (`Kira-BargeUX`). Combined footprint: **~6.27 KiB `.text`**, **`0 B` `.bss`**, zero new model dependencies, immediate measurable improvement for **every** 3B–8B local GGUF user on laptops today.
2. **Follow-Up Sprint (`BUILD_NEXT`):** Scoped `U4` (`Kira-DualFlow`) — ship the MCP 2026 `sampling`/`elicitation`/RFC-8707 security gate, redacted errors, and Tier-0 extractor while keeping dual-LLM Plan-DAG opt-in.
3. **Cut / Keep Out of Tree (`DEFER`/`REJECT`):** `U5` (cherry-pick tombstone bitmap + RRF later if needed, drop ColBERT), `U1`, `U3`, and `U2`.
