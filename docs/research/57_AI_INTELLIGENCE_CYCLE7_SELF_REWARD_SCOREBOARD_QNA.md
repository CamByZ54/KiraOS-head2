# Study 57 — AI Intelligence Self-Reward Cycle 7 & 3-Critic Scoreboard (`G1`–`G14`, `v0.1.0-alpha`)

**Date:** 2026-12-09 | **Cycle:** AI Intelligence Self-Reward Cycle 7 (7 Live-Internet Researchers `R1`–`R7` + 3 Independent Adversarial Critics `C1`–`C3`)
**Target:** KiraOS `v0.1.0-alpha` (`kira-ai`, strictly 6-binary pure C11, `-lm` + `libc` only, zero `libllama`/`libstdc++`, zero Python, zero 7th daemon, 4–8 GiB RAM laptop target, Check 68 baseline with `F5`/`F2`/`F3`/`F14`/`F7`/`F9`/`F13` already shipped).
**Critic Panel:** `C1` (Security, Zero-Bloat & TCB Auditor), `C2` (4–8 GiB Laptop CPU Perf, Memory & Latency Auditor), `C3` (Live KiraOS Codebase & 6-Binary Fit Auditor).

---

## 1. 3-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Proposal | Est. LOC / RAM | C1 (Sec) | C2 (Perf) | C3 (Fit) | **Mean** | Final Verdict |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | **`G7`** | **`KiraSkillCFI` Deterministic Tool-Graph CFI & Evidence Gate** | ~195 LOC / `<1 KiB` | 92 | 91 | 93 | **92.0** | **`ACCEPT` (#1)** |
| **2** | **`G11`** | **`KiraVGate` Deterministic Verify-Before-Retry & Stall Halt** | ~280 LOC* / `1.6 KiB` | 86 | 92 | 91 | **89.7** | **`ACCEPT` (#2)** |
| **3** | **`G6`** | **`kira_kvguard` `MADV_GUARD_INSTALL` + 16B Shadow KV Isolation** | ~210 LOC / `<0.1%` | 91 | 76 | 88 | **85.0** | **`ACCEPT` (#3)** |
| **4** | **`G14`** | **`KIRA_FASTPATH_BI` Zero-LLM Hindi/Hinglish/English Fast-Path** | ~280 LOC / `~8 KiB` | 78 | 93 | 83 | **84.7** | **`ACCEPT` (#4)** |
| **5** | **`G1`** | **SIMD 16-Entry LUT `IQ4_NL`/`IQ4_XS` + `Q8_K` CPU Kernels** | ~300 LOC / `0 B` extra | 86 | 80 | 84 | **83.3** | **`ACCEPT` (#5)** |
| **6** | **`G8`** | **`KiraTripwire` Context-Leak Bloom & Chain Monitor** | ~230 LOC / `5.5 KiB` | 76 | 79 | 87 | **80.7** | **`ACCEPT` (#6)** |
| 7 | `G10` | Redundancy-Gated RNG-Score Dedup *(cut 64 KB query cache)* | ~110 LOC* / `0 B` | 75 | 90 | 74 | **79.7** | `BUILD_NEXT` (Trimmed) |
| 8 | `G5` | Hybrid Layer Pool (`FULL`/`SWA`/`KV_ALIAS`/`SSM_Q8`, *cut `ef_resid`*) | ~180 LOC* / `-50–78% KV` | 72 | 82 | 76 | **76.7** | `BUILD_NEXT` (Trimmed) |
| 9 | `G13` | `KIRA_A2UI_PATCH_V2` Progressive Binary-UDS Delta Patching | ~330 LOC / `16 KiB` | 66 | 85 | 67 | **72.7** | **`REJECT`** *(2/3 Critics)* |
| 10 | `G12` | `kira_dag_ckpt` Provenance Checkpoint DAG + Fixed Compactor | ~280 LOC* / `5.8 KiB` | 61 | 77 | 79 | **72.3** | `BUILD_NEXT` (Linear Stack) |
| 11 | `G2` | `Q4_0` `4x8`/`8x8` Weight Repack + L2 `W4A8` GEMM | ~550 LOC / CoW-gated | 54 | 86 | 73 | **71.0** | `BUILD_NEXT` (AVX2 Lazy) |
| 12 | `G9` | `.klex` Block-Max MaxScore Varint Inverted Index | ~650 LOC / disk | 64 | 78 | 71 | **71.0** | `DEFER` *(>2K docs only)* |
| 13 | `G3` | `kira_sd_tree` Token-Tree Verifier + Suffix/TLAR Union | ~800 LOC / `18.6 MiB` | 63 | 64 | 62 | **63.0** | **`REJECT` (3/3)** |
| 14 | `G4` | `kira_sd_knapspec` Knapsack Layer-Skip Self-Speculation | ~345 LOC / `0.83x` CPU | 74 | 42 | 58 | **58.0** | **`REJECT` (2/3)** |

*\*LOC after mandatory 3-Critic trims (`~1,495` LOC total across all 6 `ACCEPT` modules; zero 7th daemon).*

---

## 2. Top-6 `ACCEPT` Self-Improvement Blueprints & Mandatory Adversarial Trims

1. **`G7` — `KiraSkillCFI` (`92.0`, #1, ~195 LOC in `kira-ai`):** Deterministic tool-graph Control-Flow Integrity and evidence-gated ordering (`~30 ns/call`, `<1 KiB` static table) closing 2026 tool-reordering and regime-migration bypasses missed by `B7`/`F7`/`E8`.
   - **Mandatory Trims:** Pin CFI rule tables under `P7`/`F8` SHA-256 manifest (`const` pointer, not copied per session), bounds-check `tool_id < 64`, share inline-exec wrapper list (`env`/`xargs`/`awk`) with `kira_arg_sanitize_is_privileged_tool()`, wipe `evidence_mask` on turn/`F14b` reset, and feed deny verdicts into `G11`'s stall counter.
2. **`G11` — `KiraVGate` (`89.7`, #2, ~280 LOC folded into `E8` in `kira-ai`):** Deterministic verify-before-retry & runaway-loop halt (`1.6 KiB` L1-resident ring, `<100 ns`, 0 extra LLM calls), stopping 30–90 s 8B CPU thermal loops and duplicate OS side effects.
   - **Mandatory Trims:** Fold directly into existing `E8` (`KiraTxReceiptGate` 64-slot ring) instead of allocating a 2nd ring; replace `FNV-1a + ts_10s` floor bucket (boundary race at 9.9s→10.1s) with `kira_ai_sha256` over `(session_id, tool_id, canon_args <= 4 KiB)` + sliding `<=15s` TTL using injected `now_sec` for deterministic `make qa`; enforce `O_RDONLY` `probe_fn`.
3. **`G6` — `kira_kvguard` (`85.0`, #3, ~210 LOC in `kira_kvcache.c`):** 16-byte per-block shadow bitset + Linux 6.13+ `MADV_GUARD_INSTALL` KV-slab isolation blocking *KVGuard* UAF/OOB bugs across `D6`/`F5` arenas with zero VMA splits.
   - **Mandatory Trims:** Keep 16 B shadow bitset always-on; restrict `MADV_GUARD_INSTALL` strictly to **session teardown & QA builds** (eliminating 15–40 µs cross-core IPI TLB shootdowns on hot slab frees!); widen `uint16_t epoch` to `uint32_t`; back KV slabs with page-aligned `mmap`; fall back cleanly to `explicit_bzero()` + shadow checks on Linux `<6.13` (`ENOSYS`/`EINVAL`).
4. **`G14` — `KIRA_FASTPATH_BI` (`84.7`, #4, ~280 LOC in `kira-ai`, pairs with Wave 19 `N50` `Kira-Akshara`):** Zero-LLM bilingual Hindi/Hinglish/English OS-command ingress filter (`~8 KiB .rodata`, `<40 µs` miss penalty), dropping common OS command TTFT from `450–900 ms` to `<2 ms` with zero CPU thermal wake.
   - **Mandatory Trims:** Fix C23 `enum : uint8_t` -> strict C11 `uint8_t`; enforce `F7` untainted interactive-only ingress gate; require strict `(obj != NONE && explicit_pol != NONE)` co-occurrence + question-word bailout (stopping `"kam"`/`"kaam"` and `"wifi band"` collisions); require `needs_confirm=1` on all mutating actions.
5. **`G1` — `IQ4_NL` / `IQ4_XS` + `Q8_K` SIMD LUT Kernels (`83.3`, #5, ~300 LOC in `kira_quant_iq4.c`):** Pure-C11 16-entry LUT non-linear 4-bit GGUF kernels cutting `Q4_0` perplexity loss `>70%` at `4.25 bpw` with zero C++ dependencies.
   - **Mandatory Trims:** Ship `IQ4_NL` first (18 B tile, avoids `IQ4_XS` 6-bit sub-scale prefill drop), shift LUT by `+128` using `Q8_K.bsums`, use safe unaligned loads (no packed-cast UB on untrusted `mmap`), sanitize NaN/Inf `fp16` scales, reuse `kira_q4k_fp16_to_fp32`, and gate `__attribute__((target("avx2")))` behind XCR0/OSXSAVE checks.
6. **`G8` — `KiraTripwire` (`80.7`, #6, ~230 LOC in `kira-ai` + `kira-run`):** Argument `ContextLeak` Bloom filter & behavioral exfil-chain monitor (`5.5 KiB` fixed struct) catching untainted secret leakage missed by `F7`.
   - **Mandatory Trims:** Use **8-byte stride** (cuts CPU 8× and keeps Bloom FPR `<1%` vs ~15% at 1-byte stride), cap scanned arg/output to 8 KiB head+tail, seed only high-entropy secrets/canaries (never full MCP schemas), make `READ->EGRESS` delay-independent (not `<500 ms`), drop `LOOP` (handled by `G11`), and reuse existing keyed SipHash-2-4.

---

## 3. Why `G3`, `G4` & `G13` Were Rejected (Brutal Adversarial Q&A)

- **`G4` `kira_sd_knapspec` (`58.0`, REJECT):** Classic **A100 parallel-verify fallacy**—on 4–8 GiB laptop CPUs, 4-token verification costs `1.4–2.2× c_full`, producing a **`0.83×` net slowdown** + ~20% extra battery burn, plus `kira-ai` lacks a live multi-layer Transformer loop or scratch-KV backfill.
- **`G3` `kira_sd_tree` (`63.0`, Unanimous 3/3 REJECT):** `B=24` allocates **`14.6 MiB` FP32 logits** blowing L3 cache every step (`20–40 ms` LM-head stall), leaks cross-turn secrets in its 4 MB persistent trie, contradicts fused FlashAttention (`kira_flash_attn.h` lacks `anc_mask`), and breaks `F3`/`E7` linear DFA rollback.
- **`G13` `KIRA_A2UI_PATCH_V2` (`72.7`, 2/3 Critics REJECT):** Uses C23 `enum : uint8_t` (fails `-std=c11 -Werror`), churns freshly shipped Cycle 6 `F13`, targets a nonexistent JS `kira-shell` renderer while `kira-compositor` is native C11, and drops `F13`'s 16-byte single-use nonce anti-replay guard on `UPDATE_COMP`.

## 4. Key Verified 2025–2026 Sources Cited Across `R1`–`R7`
- **Speculative Decoding:** SuffixDecoding ([arXiv:2411.04975](https://arxiv.org/abs/2411.04975)), TLAR ([arXiv:2610.07350](https://arxiv.org/abs/2610.07350)), Traversal Verification ([arXiv:2505.12398](https://arxiv.org/abs/2505.12398)), PLD+ ([arXiv:2412.01447](https://arxiv.org/html/2412.01447v1)), KnapSpec ([arXiv:2602.20217](https://arxiv.org/abs/2602.20217)), Hybrid SSD ([arXiv:2605.01106](https://arxiv.org/abs/2605.01106)).
- **KV Isolation & Agent Security:** KVGuard (`arXiv:2611.06138v1`), Linux 6.13+ `MADV_GUARD_INSTALL`, Tool-Graph CFI / Regime-Migration (`arXiv:2611.24185`), Argument ContextLeak (`arXiv:2608.27800`), Viral/Chained Exfil (`arXiv:2602.19555`).
