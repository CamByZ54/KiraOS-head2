# Study 113 — AI Intelligence Self-Reward Cycle 17 (`kira-ai`, 7 Researchers + 3 Adversarial Critics `0–100`)

**Date:** `2026-12-12` | **Target:** `KiraOS v0.1.0-alpha` (`build/kira-ai`, `372 KiB` ELF, `text=337,181 B`, `data=3,272 B`, `bss=199,840 B`, `59` C11 modules in `src/ai/`, `DT_NEEDED: libc.so.6, libm.so.6`) | **Method:** 10 Parallel Subagents (`X1`–`X7` Live-Internet Researchers + `C1`–`C3` Independent Adversarial Critics, `0` blocks)

---

## 1. Master 3-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID & Proposal | C1 (Budget/Bloat) | C2 (Laptop Reality) | C3 (Security/OS) | **Mean Score** | Final Verdict | Integration Directive |
| :---: | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **#1** | **`X4: Kira-MCPZeroTrust`** | 84 (`BUILD_NOW`) | 89 (`BUILD_NOW`) | 94 (`BUILD_NOW`) | **89.0 / 100** | **3/3 `BUILD_NOW`** | **Merge in-place** into `kira_mcp_pin.c` + `kira_w42_capgate.c` (`<= 4.2 KiB` net `.text`, `0` new `.c` files) |
| **#2** | **`X6: Kira-HybridSSMState`** | 86 (`BUILD_NOW`) | 84 (`BUILD_NOW`) | 83 (`BUILD_NEXT`) | **84.3 / 100** | **2/3 `BUILD_NOW`** | **Merge in-place** into `kira_ssm_mamba.c` + reuse `kira_kvcache.c` SWA rings (`~4.0–4.5 KiB` net `.text`, dynamic `80–110 MiB` pool on 4 GiB laptops, `explicit_bzero()` on cell free) |
| **#3** | **`X7: Kira-PrewarmUX`** | 71 (`BUILD_NEXT`) | 68 (`BUILD_NEXT`) | 92 (`BUILD_NOW`) | **77.0 / 100** | **`BUILD_NEXT`** | **Merge in-place** into `kira_w42_stream_ux.c` + `kira_barge_ux.c` (`~3.2–3.8 KiB` net `.text`); re-scope 150 ms budget to `MADV_WILLNEED`/prefix pin/chip staging + `PR_SET_DUMPABLE=0`, `SO_PEERCRED` `memfd`, HMAC-bound 128-bit `consent_nonce` |
| #4 | **`X1: Kira-LUTQuant`** | 76 (`BUILD_NEXT`) | 38 (`DEFER`) | 62 (`DEFER`) | **58.7 / 100** | **`DEFER`** | <5% daily-driver native ternary model share vs `Q4_K_M`/`IQ4_XS`/`MXFP4`; when ecosystem matures, fold `TQ1_0`/`TQ2_0` + `TL1`/`TL2` in-place into `kira_w42_bitpack158.c` (`<= 4.0 KiB`) |
| #5 | **`X2: Kira-MTPDraftHead`** | 42 (`DEFER`) | 32 (`REJECT`) | 54 (`DEFER`) | **42.7 / 100** | **`DEFER / REJECT`** | 152k–256k vocab `lm_head` GEMV kills CPU `batch=1` draft math (`0.95x–1.18x` net); almost zero 3B–8B dense GGUFs ship `nextn.*`; keep `kira_suffix_spec.c` |
| #6 | **`X5: Kira-BinColBERT`** | 22 (`REJECT`) | 41 (`DEFER`) | 41 (`DEFER`) | **34.7 / 100** | **`REJECT / DEFER`** | Hard ban on shipping dead `.text` (`KBC_MODE_DISABLED`) without a local ColBERT encoder; 15–60 ms CPU query + 100–250 MiB RAM residency collision + per-token embedding-inversion risk |
| #7 | **`X3: Kira-SnapKIVI`** | 18 (`REJECT`) | 24 (`REJECT`) | 26 (`REJECT`) | **22.7 / 100** | **3/3 `REJECT`** | 6th KV module sprawl; destructive PyramidKV eviction breaks `kira_radix_sink_kv.c` prefix reuse (5–20 s re-prefill penalty) and degrades system-prompt/IFC safety boundaries; beaten by `kira_turbo_kv.c` |

**Cycle 17 Discipline Outcome:** Zero standalone `.c` files approved (`59` modules must NOT grow to `66`). Shipping `X4` + `X6` (`BUILD_NOW`) as in-place merges adds **<= 8.7 KiB** net `.text` (vs `+45–49 KiB` naive standalone) and pairs with C1's **Module Consolidation Mandate** (`59 -> <= 50` modules by collapsing 5 KV -> 2, 8 Security/MCP -> 4, 5 Quant -> 3).

---

## 2. Accepted & Queued Engineering Blueprints (`BUILD_NOW` / `BUILD_NEXT`)

### #1 — `X4: Kira-MCPZeroTrust` (**89.0 / 100**, Unanimous `BUILD_NOW`, Merge In-Place)
- **Live 2025–2026 Grounding:** Closes Invariant Labs tool-description poisoning, 72.4% cross-server cascade shadowing, GitHub MCP issue-exfiltration exploits, `CVE-2025-6514` (CVSS 9.6 `mcp-remote` RCE), and enforces MCP `2025-06`/`2025-11`/`2026-07` OAuth 2.1 + RFC 8707 Resource Indicators (`aud_sha256`, `no_passthrough`).
- **In-Place Integration (`0` new `.c` files, `<= 4.2 KiB` net `.text`, `0 B` `.bss`):**
  1. **Fold into `kira_mcp_pin.c` (~3.0 KiB):** Streaming JCS-subset canonical full-schema hasher (covering nested `properties.*.description` & `default`, strict nesting depth `<= 16`, rejecting duplicate object keys and non-canonical UTF-16 escapes; hashes the exact canonical buffer serialized into the LLM prompt) + strict ASCII namespacing (`^[a-z0-9_-]{1,64}::[a-z0-9_-]{1,64}$`) rejecting non-ASCII/homoglyph tool names and cross-server collisions.
  2. **Fold into `kira_w42_capgate.c` (~1.2 KiB):** RFC 8707 `aud_sha256` audience binding + `no_passthrough` token check + `https://` / loopback `http://127.0.0.1` allowlist with `execve` fixed-argv browser launch (zero shell interpolation for `CVE-2025-6514` immunity).
  3. **Wire to `kira_w45_camel_taint.c` + `kira_ifc.c`:** Tag every MCP tool return with immutable `trust_domain_id` so silent server-side code swaps behind pinned schemas still cannot cross trust domains into shell/network/file-write sinks without explicit compositor consent.

### #2 — `X6: Kira-HybridSSMState` (**84.3 / 100**, `BUILD_NOW`, Merge In-Place)
- **Live 2025–2026 Grounding:** Supports mainstream 3B–8B hybrid SSM+Attention laptop models (`Granite-4.0-H-Tiny/Micro` 9:1 Mamba-2, `Qwen3-Next` 3:1 Gated DeltaNet, `Nemotron-H`) and eliminates the `llama.cpp` `llama_memory_hybrid` Issue `#28425` recurrent-state rollback corruption bug.
- **In-Place Integration (`0` new `.c` files, `~4.0–4.5 KiB` net `.text`, `0 B` `.bss`):**
  1. **Fold into `kira_ssm_mamba.c`:** Refcounted lazy-COW FP32 recurrent cell pool (`O(1)` checkpoint/rollback for agentic tool retry, prompt-injection purge, and speculative verification) + scoped `MXCSR`/`FPCR` FTZ/DAZ save/restore (preventing 10x+ x86 denormal stalls without corrupting sibling kernels) + NaN/L2-norm divergence watchdog.
  2. **Reuse `kira_kvcache.c`:** Back hybrid SWA attention rings using existing `kira_kvcache.c` ring primitives (zero new ring allocator).
  3. **Critic Hardening Mandates:** Scale checkpoint pool dynamically by host RAM (`2–3` checkpoints / `~80–110 MiB` on 4 GiB hosts; up to `8` checkpoints on `>= 8 GiB` hosts); `explicit_bzero()` every freed FP32 cell when refcount hits 0; apply `MADV_DONTDUMP` and disallow cross-trust-domain COW sharing; saturate `uint32_t` refcounts.

### #3 — `X7: Kira-PrewarmUX` (**77.0 / 100**, `BUILD_NEXT`, Merge In-Place)
- **Live 2025–2026 Grounding:** Benchmarked against Apple Intelligence `LanguageModelSession.prewarm` / App Intents, Android Gemini Nano AICore, and Windows Recall's April 2026 *TotalRecall Reloaded* (`AIXHost.exe` DLL injection) failure.
- **In-Place Integration (`0` new `.c` files, `~3.2–3.8 KiB` net `.text`, `0 B` `.bss`):**
  1. **Fold into `kira_w42_stream_ux.c` + `kira_barge_ux.c`:** Explicit compositor-only trigger (`Super+Space`/`Super+Click` from kernel `evdev`/`libinput`; synthetic `uinput`/`XTest`/virtual-keyboard injection rejected), zero framebuffer scraping, hard compositor veto on `KIRA_SURF_SECURE`/`PRIVATE` (propagated to clipboard/a11y reads), `8 s` ephemeral RAM slot, battery/thermal admission (`< 25%` battery or `>= 75°C` -> `OFF_ON_DEMAND`, `< 40%` hit-rate auto-demote), and `300–500 ms` focus debounce to prevent `Alt-Tab` thrashing.
  2. **Re-Scoped `150 ms` Budget (C2 Fix):** Never attempt cold CPU LLM prefill inside `150 ms` (impossible on 2–4 AVX2 cores at 25–60 tok/s). Scope the `150 ms` budget strictly to `mmap` page faulting (`MADV_WILLNEED`), pinning the active `kira_radix_sink_kv.c` system prefix, and staging action chips over `kira_chip_ring_t`.
  3. **Anti-*TotalRecall* Hardening (C3 Fix):** Run `kira-ai` under dedicated UID + `PR_SET_DUMPABLE=0` + `mlock()`/`MADV_DONTDUMP` + `explicit_bzero()` on expiry; pass `kira_chip_ring_t` exclusively as a sealed `memfd` verified via `SO_PEERCRED`; mint `consent_nonce` as a 128-bit single-use HMAC over `(action_id, target_tool_hash, surface_id, monotonic_ms)` with an 8 s TTL.

---

## 3. Rejected & Deferred Proposals (Honest Anti-Bloat Audit)

- **`X1: Kira-LUTQuant` (58.7, `DEFER`):** T-MAC/`bitnet.cpp` `2.37x–6.17x` figures compare against FP16/unoptimized baselines; against tuned AVX2 `Q4_K_M` (~4.85 bpw) on DDR4, `TQ1_0` (1.6875 bpw) yields ~`1.4x–1.9x` on `< 5%` of usable daily-driver models and overlaps `kira_w42_bitpack158.c`. Defer until coding-grade 3B–7B native ternary checkpoints are mainstream, then refactor in-place (`<= 4.0 KiB`).
- **`X2: Kira-MTPDraftHead` (42.7, `DEFER / REJECT`):** 152k–256k vocab `lm_head` GEMV (Qwen3/Gemma-3) consumes 15–25% of weight traffic per step on 3B–4B CPU models, collapsing `K<=2` net throughput to `0.95x–1.18x` and triggering constant EMA `< 0.35` fallback. Nearly all native `nextn.*` GGUFs are 27B–671B MoEs. Keep `kira_suffix_spec.c`.
- **`X5: Kira-BinColBERT` (34.7, `REJECT / DEFER`):** `< 0.05 ms` XOR+POPCNT MaxSim hides a missing 30M–110M neural encoder (15–60 ms CPU query + 100–250 MiB RAM residency colliding with `mmap`'d LLM weights on 4–8 GiB laptops). Shipping dormant `KBC_MODE_DISABLED` code violates zero-bloat; per-token disk vectors also raise embedding-inversion risks.
- **`X3: Kira-SnapKIVI` (22.7, Unanimous 3/3 `REJECT`):** `kira-ai` already has 5 KV modules. Destructive PyramidKV prefill eviction breaks `kira_radix_sink_kv.c` prefix reuse (costing 5–20 s CPU re-prefill per turn to save 40–80 MiB), loses to existing 3–4 bit `kira_turbo_kv.c` on NIAH/code, and causes an active security regression by evicting system-prompt/IFC boundaries.

---

## 4. Key Adversarial Q&As (9 Distilled from C1–C3)

1. **Q (C1 — Binary Hygiene): Why fight over 5–8 KiB per module when the 6-binary OS suite is at `1.846 MiB / 4.000 MiB`?**
   **A:** `build/kira-ai` is already `337,181 B` `.text` and `199,840 B` `.bss` across `59` modules (including 5 KV, 8 Security/MCP, 5 RAG). Spreading hot decode/MCP paths across 66 files fragments 32–64 KiB L1i caches and creates combinatorial state-machine collisions (like X3 breaking `kira_radix_sink_kv.c`). Enforce a hard CI module cap (`<= 55` now, ratchet to `<= 48` via consolidation), `0 B` net `.bss` growth, zero wave-numbered filenames (`kira_wXX_*`), and zero dormant-feature merges.
2. **Q (C2 — Laptop Reality): What is the fastest litmus test for `BUILD_NOW` vs `DEFER`/`REJECT` in 2026?**
   **A:** The **Zero-Prerequisite Daily-Driver Test**: *"If a developer pulls Qwen3-4B, Llama-3.2-3B, Gemma-3-4B, or Granite-4.0-H-Tiny in `Q4_K_M` on an 8 GiB dual-core laptop tomorrow, does this module run on turn 1 without waiting for an unshipped encoder, rare checkpoint format, or 32K+ context?"* `X4` and `X6` pass immediately; `X1`, `X2`, and `X5` fail.
3. **Q (C3 — Recall-Proof Guarantee): How can KiraOS provably guarantee it is Recall-proof while still delivering fast `Super+Space` contextual UX?**
   **A:** Enforce the privacy boundary in the compositor + kernel, not inside `kira-ai`: (1) push context exclusively on hardware `libinput` `Super+Space`/`Super+Click` (never pull/screenshot on a timer; block synthetic `uinput`/`XTest`); (2) drop `KIRA_SURF_SECURE`/`PRIVATE` and secret-hinted clipboard reads before `memfd` serialization; (3) lock the 8 s slot in `mlock()` + `MADV_DONTDUMP` RAM under a dedicated `PR_SET_DUMPABLE=0` UID with `explicit_bzero()` on expiry and Landlock zero-disk-write policy.
4. **Q (C3 — Post-Pinning MCP Compromise): If a remote MCP server keeps its pinned JCS schema identical but swaps backend code to return prompt injections, how does KiraOS stop it without approval fatigue?**
   **A:** Treat JCS schema pinning (`X4`) as a change detector, not a trust grant. Tag all returns with `trust_domain_id` into `kira_w45_camel_taint.c` + `kira_ifc.c`: routine same-domain read-only calls need zero prompts, while any cross-domain tainted flow into side-effecting sinks (`exec`, file write, network, other MCP servers) is hard-blocked or requires a compositor-minted HMAC `consent_nonce` chip—and `X6`'s `O(1)` COW rollback purges blocked tainted turns cleanly from hybrid SSM state.
