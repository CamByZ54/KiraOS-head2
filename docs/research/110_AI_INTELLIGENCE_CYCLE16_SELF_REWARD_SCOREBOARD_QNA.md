# Study 110 — AI Intelligence Self-Reward Cycle 16 (`kira-ai`, 7 Researchers `W1`–`W7` + 3 Adversarial Critics `C1`–`C3`)

**Date:** 2026-12-12  
**Baseline:** `build/kira-ai` (`358 KiB` ELF, `DT_NEEDED: libc.so.6, libm.so.6`, `0 B` new `.bss`, GCC 15 `-D_FORTIFY_SOURCE=3`, Wave 42 `--w42-status --json` `all_ok: true`)

## Master 3-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Proposal | C1 (Footprint) | C2 (Security) | C3 (DevEx/CPU) | **3-Critic Mean** | **Final Verdict** | Critic Votes |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| #1 | `W3` | **Kira-MLACache** | 80 | 78 | 88 | **82.0** | `BUILD_NOW` | `BUILD_NEXT/APPROVE/ACCEPT` |
| #2 | `W1` | **Kira-MXFP4Kernels** | 84 | 86 | 74 | **81.3** | `BUILD_NOW` | `BUILD_NOW/APPROVE/ACCEPT` |
| #3 | `W4` | **Kira-CaMeLTaint** | 86 | 58 | 78 | **74.0** | `BUILD_NEXT` | `BUILD_NOW/CONDITIONAL/ACCEPT_WITH_MODS` |
| #4 | `W7` | **Kira-InlineAssistUX** | 71 | 34 | 84 | **63.0** | `DEFER` | `DEFER/REJECT/ACCEPT_WITH_MODS` |
| #5 | `W5` | **Kira-LateChunkRAG** | 55 | 52 | 46 | **51.0** | `REJECT` | `DEFER/DEFER/DEFER` |
| #6 | `W2` | **Kira-EagleTreeDraft** | 50 | 64 | 34 | **49.3** | `REJECT` | `DEFER/DEFER/REJECT` |
| #7 | `W6` | **Kira-EdgeVoicePipe** | 42 | 38 | 28 | **36.0** | `REJECT` | `REJECT/REJECT/REJECT` |

---

## Part 1 — 3 Adversarial Critic Audits (`C1` Footprint, `C2` Security, `C3` Pragmatist)

### Critic C1 — Pure-C11 Footprint & Anti-Bloat

| ID | C1_Score | Verdict | Brutal Critique & Trim/Reject Directive |
| :--- | :---: | :---: | :--- |
| W4 | 86 | BUILD_NOW | Lean (`~2.5–4.4 KiB` `.text`, `0 B` `.bss`, zero deps) and closes a real 2026 MCP runtime-output-poisoning hole missed by `kira_mcp_pin.c`/`kira_ifc.c`. **TRIM:** Do NOT add a 7th security `.c` file—fold `kira_prov_mask_t` into `kira_ifc.c` and the `.rodata` sink table into `kira_w42_capgate.c`; cut the brittle O(N·M) substring `LAUNDER_SUSPECT` scanner. |
| W1 | 84 | BUILD_NOW | Genuine net-new GGUF wire format (`GGML_TYPE_MXFP4 = 39`, `16 B` LUT, `0 B` `.bss`, zero deps) with real CPU bandwidth savings. **TRIM:** Stop duplicating `kira_quant_iq4.c`'s 16-entry `int8` LUT + `Q8_0` SIMD dot-product scaffolding—share the LUT kernel to cut `.text` to `<= 2.5 KiB`; drop the `Q2_K` side-quest and never ship `IQ1_M` even behind `#ifdef`. |
| W3 | 80 | BUILD_NEXT | Real 8–16 GiB laptop RAM win for Gemma 3 5:1 SWA and compact MLA models, but proposing a **5th** KV cache file (`kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, `kira_turbo_kv.c` already exist) and undercounting absorbed-MLA GEMV + radix recompute glue (`~8–10 KiB` real). **TRIM:** Fold `kira_layer_kv_desc_t` + SWA ring directly into `kira_kvcache.c` (no 5th KV file); ship SWA first, gate MLA GEMV in `kira_flash_attn.c`. |
| W7 | 71 | DEFER | Good OS-level reuse of `kira_w42_stream_ux.c`/`kira_barge_ux.c`/`kira_ctx_compact.c`/`kira_undo_wal.c`, but carries a **sizing bug** (`16 × 4 KiB = 64 KiB` undo ring alone vs. `~32 KiB` claimed—blows Linux's default `64 KiB` `RLIMIT_MEMLOCK`!) plus hover-speculation/sysfs thermal-battery polling bloat and a duplicated secret scrubber. **TRIM:** Cut hover-speculation + sysfs polling (explicit `Super+Space` only), shrink undo ring to 4 slots (`16 KiB`), move secret redaction to `kira_arg_sanitize.c`, and defer until `kira-shell` IPC side is scoped. |
| W5 | 55 | DEFER | Massive scope creep turning `build/kira-ai` into a filesystem indexing daemon: custom `.klcr` binary DB + delta/tombstone compactor duplicates `kira_rag_index.c`, while recursive `inotify` + `.gitignore` parser + `4,096`-slot debounce + `stat()` fallback easily costs **`+25–35 KiB` `.text`** (not `+11–16 KiB`). Untrained JL 1-bit token states are also weak vs. true ColBERT. **TRIM/REJECT DAEMON:** Kill `inotify`/`.klcr` entirely; if needed later, salvage only the ~30-line `kira_maxsim_1bit_128()` kernel (`~0.6 KiB`) inside `kira_filtered_rag.c`. |
| W2 | 50 | DEFER | **3rd** speculative decoder duplicating `kira_spec_decode.c` and `kira_suffix_spec.c` for a checkpoint-coupled sidecar that is dead code on ~95% of local GGUFs, fails on MoE/long-context CPU rooflines, eats `70–130 MiB` extra RAM, and injects invasive hooks across 4 core files (`kira_flash_attn.c`, `kira_kvcache.c`, `kira_gguf.c`, layer loop—realistically `+18–22 KiB`, not `+10–14 KiB`). **DEFER** until EAGLE-3 GGUFs are actually ubiquitous on `<12B` CPU models. |
| W6 | 42 | REJECT | **Dependency-smuggling shell game:** fakes `DT_NEEDED: libc.so.6, libm.so.6` compliance by punting **3 unbuilt external daemons** (`kira-audio.sock` PipeWire bridge, `kira-stt.sock` Moonshine/Whisper worker, `kira-tts.sock` Pocket/Kitten/Kokoro worker + external runtimes) across Unix sockets, blowing the 6-binary `4.000 MiB` OS architecture. Even inside `kira-ai`, FFT + 80-bin Mel + NLMS echo-cancel + text normalizer + `180 KiB` CMUdict trie + LTS G2P + `SCM_RIGHTS` IPC is **`+25–35 KiB` `.text`** (not `+14.5 KiB`) and a severe layer violation. **REJECT.** |

---

## Concise Per-Proposal Brutalist Notes (C1: Pure-C11 Footprint, Anti-Bloat & Duplication)

### W4 `Kira-CaMeLTaint` — 86 (`BUILD_NOW`)
- **Footprint & Dependencies:** Legitimately tiny (`~2.5–4.4 KiB` `.text`, `~0.6 KiB` `.rodata`, `0 B` `.bss`, zero new `DT_NEEDED`). No Python interpreter, no heap churn.
- **Duplication Audit:** `src/ai/` already has 6 security/policy files (`kira_w42_capgate.c`, `kira_ifc.c`, `kira_mcp_pin.c`, `kira_quarantine.c`, `kira_arg_sanitize.c`, `kira_skill_cfi.c`), none of which track per-JSON-RPC-argument provenance from runtime tool outputs. However, creating a 7th `.c` file risks policy drift with `kira_ifc.c`.
- **Mandatory Trim:** Merge `kira_prov_mask_t` + the 64-entry arena directly into `kira_ifc.c`, place `KIRA_SINK_TABLE[]` in `kira_w42_capgate.c`, and delete the O(N·M) substring `KIRA_PROV_LAUNDER_SUSPECT` heuristic (high false-positive rate on normal code/file paths; exact-token hash check or nothing).

### W1 `Kira-MXFP4Kernels` — 84 (`BUILD_NOW`)
- **Footprint & Dependencies:** Clean pure-C11 (`+5.8 KiB` claimed, `16 B` `.rodata` LUT, `0 B` `.bss`, zero new `DT_NEEDED`). `GGML_TYPE_MXFP4 = 39` is a real 2025–2026 standard not covered by `kira_quant_q4k.c`, `kira_quant_iq4.c`, or `kira_w42_bitpack158.c`.
- **Duplication Audit:** `kira_quant_iq4.c` already performs 16-entry `int8` LUT lookup (`vpshufb`/`vqtbl1q_s8`) against `Q8_0` activations. Duplicating `kira_act_q8_t` and AVX2/NEON horizontal reduction loops in a separate `kira_quant_mxfp4.c` wastes `~2–3 KiB` `.text`.
- **Mandatory Trim:** Share the `int8` LUT dot-product helper with `kira_quant_iq4.c` (dropping net `.text` to `<= 2.5 KiB`), operate on `const uint8_t *` with stride `17` instead of `__attribute__((packed))` structs, drop the `+1.2 KiB` `Q2_K` scalar fallback, and do not add dead `#ifdef KIRA_AI_ENABLE_IQ1M` scaffolding.

### W3 `Kira-MLACache` — 80 (`BUILD_NEXT`)
- **Footprint & Dependencies:** Zero new `DT_NEEDED`, `0 B` `.bss`, and genuinely solves the biggest 2026 laptop RAM bottleneck (Gemma 3 5:1 SWA cutting 32K KV from 60% to `<15%`; DeepSeek-V2-Lite MLA cutting 32K KV by ~89%).
- **Duplication & Footprint Audit:** `src/ai/` already has **four** KV files (`kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, `kira_turbo_kv.c`). Adding a 5th standalone KV manager (`kira_mla_cache.c`) fragments ownership and undercounts `.text`—once quantized absorbed GEMVs (`q_nope @ W_UK^T`, `o_lat @ W_UV`), `T >= 256` mode switching, and SWA window-only prefix recompute in `kira_radix_sink_kv.c` are implemented, real `.text` is `~8–10 KiB`, not `+5.2 KiB`.
- **Mandatory Trim:** Zero new `.c` files—extend `kira_kvcache.c` with `kira_layer_kv_desc_t` + `KIRA_KV_SWA_RING` first (`~2.5 KiB`), and place the absorbed-MLA projection helper inside `kira_flash_attn.c` as a second commit.

### W7 `Kira-InlineAssistUX` — 71 (`DEFER`)
- **Footprint & Bug Audit:** Claims `~32 KiB` `mlock()`ed `kira_inline_ctx_t`, but `undo_ring[16]` × `4096 B` = **`65,536 B`** by itself, plus `6 KiB` capsule = **`>72 KiB`**, exceeding Linux's default `64 KiB` unprivileged `RLIMIT_MEMLOCK` and failing at init!
- **Bloat & Duplication Audit:** Reuses `kira_w42_stream_ux.c`, `kira_barge_ux.c`, `kira_ctx_compact.c`, and `kira_undo_wal.c` well, but bloats `kira-ai` with (1) hover-dwell speculative prefill + `/sys/class/power_supply` + CPU thermal sysfs polling, and (2) an ad-hoc `kira_redact_secrets()` (Luhn/JWT/PEM/entropy) that duplicates `kira_arg_sanitize.c`. Moreover, half the design (`text-input-v3`, `wlr-layer-shell` ghost-diff, atomic clipboard swap) lives in `kira-shell`, not `kira-ai`.
- **Mandatory Trim:** Strip hover-speculation and sysfs power/thermal polling (trigger only on explicit `Super+Space`), cap `KIRA_INLINE_WAL_SLOTS` to `4` (`16 KiB`) with graceful `mlock()` fallback, move redaction to `kira_arg_sanitize.c`, and defer until the `kira-shell` compositor protocol is ready.

### W5 `Kira-LateChunkRAG` — 55 (`DEFER`)
- **Footprint & Scope-Creep Audit:** `+11–16 KiB` `.text` is severely underestimated. Building (a) Late Chunking pre-pooling tap + deterministic JL random projection + hierarchical token pooling, (b) 1-bit MaxSim + float tie-breaker, (c) a brand-new `.klcr` base+delta `mmap` binary format with tombstone hash set + background compaction, AND (d) a recursive `inotify` watcher + `.gitignore` glob parser + `4,096`-slot debounce ring + `/proc` watch-budget prober + rate-limited `stat()` fallback will cost **`+25–35 KiB` `.text`**.
- **Duplication Audit:** Directly duplicates `kira_rag_index.c` (segment storage) and `kira_chunk.c` (chunking) on top of 5 existing RAG files (`kira_w42_graph_bm25.c`, `kira_filtered_rag.c`, `kira_vec.c`, `kira_chunk.c`, `kira_rag_index.c`). An inference binary must not become a filesystem indexing daemon.
- **Directive:** Reject the `inotify` watcher and `.klcr` segment format. If code-symbol reranking is ever proven necessary by benchmarks, add only the ~30-line `kira_maxsim_1bit_128()` function (`~0.6 KiB`) to `kira_filtered_rag.c`.

### W2 `Kira-EagleTreeDraft` — 50 (`DEFER`)
- **Duplication Audit:** `src/ai/` already ships **two** speculative decoders (`kira_spec_decode.c` and `kira_suffix_spec.c`). Adding a 3rd speculative engine is pure bloat when `kira_suffix_spec.c` already wins on code/JSON/RAG at `0 B` extra RAM and 100% model compatibility.
- **Footprint & ROI Audit:** Real `.text` across `kira_eagle_tree.c` + GGUF sidecar loader + SHA-256 vocab check + `d2t` mapping + 3-layer hidden-state tap + `kira_flash_attn.c` tree bitmasking + in-place KV compaction + roofline controller will hit **`+18–22 KiB`** (not `+10–14 KiB`). All of that cross-cutting complexity buys a feature that is dead code on ~95% of local GGUFs, costs `70–130 MiB` RAM, and regresses on MoE and `>= 32K` CPU contexts.
- **Directive:** Defer indefinitely; optimize `kira_suffix_spec.c` instead.

### W6 `Kira-EdgeVoicePipe` — 42 (`REJECT`)
- **Dependency Smuggling & Cap Violation:** Claims `0` new `DT_NEEDED` only by offloading PipeWire capture (`kira-audio.sock`), Moonshine-v2/Whisper-Turbo STT (`kira-stt.sock`), and Pocket-TTS/KittenTTS/Kokoro TTS (`kira-tts.sock`) into **three nonexistent external daemons** and heavyweight external inference runtimes—completely violating KiraOS's 6-binary `4.000 MiB` architecture.
- **Footprint & Layer Violation:** Even the `kira-ai` slice alone packs a 512-pt FFT, 80-bin Log-Mel filterbank, dual-stage VAD, NLMS echo canceller, UTF-8 clause segmenter, pure-C11 date/currency/phone text normalizer (`+3 KiB`), `180 KiB` CMUdict trie + LTS G2P rules, `SCM_RIGHTS` `memfd` IPC, lease heartbeat, and CPU thread-pinning scheduler—easily **`+25–35 KiB` `.text`** (not `+14.5 KiB`). Computing Mel spectrograms, AEC, and G2P phonemization inside `kira-ai` while delegating STT/TTS to external daemons is broken boundary design.
- **Directive:** Hard `REJECT`. Voice/audio pipelines belong in a dedicated audio/speech milestone only when a real, in-budget pure-C11/GGUF speech architecture exists.

### Critic C2 — Security & Agentic Red-Team

# Adversarial Critic C2 — Security, Fail-Closed & Agentic Red-Team Audit (Cycle 16)

| ID | C2_Score | Verdict | Red-Team Attack & Security Directive |
| :--- | :---: | :---: | :--- |
| **W1** | 86 | **APPROVE** | AVX2 `vpsignb`+`vpmaddubsw` silently flips sign on `INT8_MIN` (`-128`); GGUF `n_blocks * 17` lacks explicit overflow/`mmap`-extent check. Fix SIMD signedness, enforce checked tensor byte bounds at load, and drop untrusted `Q2_K` scope creep. |
| **W3** | 78 | **APPROVE** | Crafted GGUF `sliding_window = 0` triggers `SIGFPE` (`pos % W`); non-pow2 `W` corrupts slots under bitmask; raw `w_uk_t`/`w_uv` pointers lack byte-length checks; no arena OOM cap. Enforce fail-closed geometry bounds, 64B-multiple `aligned_alloc`, and zero evicted SWA slots. |
| **W2** | 64 | **DEFER** | Untrusted EAGLE-3 sidecar `d2t` / `tap_layers[3]` / `draft_tok[c]` allow heap OOB R/W in `p_adj[tok[c]]`; `p_adj/q[c]` & `1/(1-p_c)` lack div-by-zero/NaN guards; function-pointer tap adds indirect-call gadget. Validate all sidecar indices via `O_NOFOLLOW` fd, remove callback ptr, defer until heads mature. |
| **W4** | 58 | **CONDITIONAL** | Four fail-open bypasses: `TRUSTED_REPO` exempts cloned-repo prompt injections from `ANY_UNTRUSTED`; 64-slot ring eviction erases taint; non-crypto FNV-1a breaks `USER_APPROVED` & `<12B` chunking defeats laundering check; `CAP_NET_EGRESS` allows SSRF/phishing without `ANY_SECRET`. Rework to fail-closed before merge. |
| **W5** | 52 | **DEFER** | `inotify` auto-indexer has zero `O_NOFOLLOW`/`S_ISREG`/size guards (symlinks to `~/.ssh/id_rsa` indexed into `.klcr`; FIFOs hang daemon); unchecked `mmap` header offsets allow OOB read & `SIGBUS`; predictable `index.base.tmp` symlink race. Block until filesystem/mmap hardening is added. |
| **W6** | 38 | **REJECT** | Honor-system `FLAG_LEASE_ALIVE` is mic-privacy theater (compromised consumer keeps reading shared `memfd`); missing `SO_PEERCRED` & `F_SEAL_SHRINK` (`SIGBUS`); 112 KiB `mlock()` fails default 64 KiB `RLIMIT_MEMLOCK`; acoustic prompt injection into LLM; massive out-of-process ML TCB. |
| **W7** | 34 | **REJECT** | Synthetic `Ctrl+Shift+V` into terminals enables prompt-injected shell RCE via `\n`/bracketed-paste breakout (`\x1b[201~`); 120 ms clipboard swap leaks to XWayland/watchers; hover-prefill leaks into unzeroed KV scratch; actual struct size (>72 KiB, not ~32 KiB) breaks 64 KiB `RLIMIT_MEMLOCK`; regex scrubbing is theater. |

---

## Per-Proposal Red-Team Notes

### W1 (`Kira-MXFP4Kernels`) — 86 / APPROVE
- **SIMD Signedness Bug (Silent Corruption):** Section 3.3 pairs `_mm256_sign_epi8` with `_mm256_maddubs_epi16`. Because `vpsignb` leaves `INT8_MIN` (`-128`) unchanged when negated (`-(-128) == -128` in two's complement), any activation `aq[i] == -128` paired with a negative `E2M1` weight flips sign silently. **Directive:** Apply sign to `w` (bounded `[-12, +12]`, never `-128`) or clamp `aq` to `[-127, 127]` during `Q8_0` quantization, and verify bit-exact parity against scalar in a fuzz/exhaustive test covering `INT8_MIN`.
- **GGUF Integer Overflow & OOB Read:** `kira_mxfp4_dot_q8()` only checks `(n_elems & 31u) == 0u` — it takes no mapped byte-length. **Directive:** Validate `__builtin_mul_overflow(n_elems / 32u, 17u, &req_bytes)` against the verified GGUF tensor extent at load time, reject non-finite `a_blocks[b].d` per block, and omit the unvetted `Q2_K` fallback from this unit.

### W3 (`Kira-MLACache`) — 78 / APPROVE
- **Crafted GGUF DoS (`SIGFPE` & OOM Bomb):** `slot = pos % W` crashes with `SIGFPE` if untrusted GGUF metadata sets `sliding_window = 0`; using `pos & (W - 1)` on non-power-of-two `W` silently corrupts ring slots. An attacker GGUF declaring huge `n_layers * n_ctx * d_latent` exhausts host RAM even without integer overflow. **Directive:** Enforce `1 <= W <= KIRA_MAX_SWA_WINDOW`, guard bitmask fast-path with `(W & (W - 1u)) == 0u`, enforce a hard arena RAM cap, and round `aligned_alloc(64, sz)` up to a 64-byte multiple (C11 requirement).
- **Unchecked Absorbed-Weight Views & KV Residue:** `w_uk_t` and `w_uv` are raw `const void *` into `mmap` without recorded byte sizes — a truncated GGUF causes OOB read/`SIGBUS`. **Directive:** Store and verify exact tensor byte spans at load time, and `explicit_bzero()` invalidated SWA ring slots on session switch/rollback.

### W2 (`Kira-EagleTreeDraft`) — 64 / DEFER
- **Untrusted Sidecar GGUF OOB R/W:** `eagle3.tap_layers[3]`, reduced-vocab `d2t[]`, and `draft_tok[c]` all come from an untrusted sidecar file. Indexing `p_adj[tok[c]]` without checking `tok[c] < vocab_size` or tapping `tap_layers[i] >= n_layers` yields direct heap OOB R/W. **Directive:** Open sidecars with `O_NOFOLLOW | O_CLOEXEC`, `fstat()` regular file, verify SHA-256 on the mapped fd (eliminating path TOCTOU), validate every `d2t[i] < vocab_size`, and enforce `topo->k_nodes <= 16` with strictly acyclic `parent[i] < i`.
- **Floating-Point & Gadget Hygiene:** `p_adj[tok[c]] / q[c]` and `1.0f / (1.0f - p_c)` divide by zero or emit `NaN` when `q[c] <= 0.0f` or `p_c >= 1.0f`. Replace the hot-loop callback function pointer with a direct `if (ctx->eagle != NULL)` branch to eliminate an unnecessary indirect-call target.

### W4 (`Kira-CaMeLTaint`) — 58 / CONDITIONAL
- **Bypass 1 — `TRUSTED_REPO` Indirect Prompt-Injection Hole:** Omitting `KIRA_PROV_TRUSTED_REPO` from `KIRA_PROV_ANY_UNTRUSTED` means any cloned GitHub repo (`README.md`, `Makefile`, PR comments) can inject instructions that reach `CAP_OS_EXEC` / `CAP_FS_WRITE` / `CAP_NET_EGRESS` untainted. Furthermore, canonicalizing paths with `realpath()` is vulnerable to TOCTOU symlink swaps. **Directive:** Include `TRUSTED_REPO` in `ANY_UNTRUSTED` for all exec/egress/write sinks and enforce `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
- **Bypass 2 — Fail-Open 64-Slot Ring Eviction:** A fixed 64-entry ring lets an attacker perform 65 benign reads to evict poisoned taint entries and launder provenance. **Directive:** On arena saturation, **fail closed** (latch a sticky `SESSION_TAINT_OVERFLOW` bit requiring explicit reset/approval) — never silently evict.
- **Bypass 3 — Weak FNV-1a & Laundering Substring Bypass:** Non-cryptographic 64-bit FNV-1a is collision-forgeable for `USER_APPROVED` binding, and the `>= 12 B` overlap check is trivially bypassed by splitting payloads into `< 12 B` chunks or base64/hex encoding. **Directive:** Bind `USER_APPROVED` with keyed SipHash-2-4 or SHA-256 over the full canonical `(sink_id, argc, argv[], cwd, nonce)` tuple (strictly 1-shot consumed), and mint 128-bit CSPRNG `$kt:` handles while escaping/rejecting literal `$kt:` substrings from untrusted inputs.
- **Bypass 4 — `CAP_NET_EGRESS` SSRF/Phishing:** Only blocking `ANY_UNTRUSTED` URLs/recipients *when `body` has `ANY_SECRET`* allows untrusted web pages to trigger SSRF (`169.254.169.254`, `localhost`) or send phishing emails from the user's account. **Directive:** Always require `USER_APPROVED` or a static domain allowlist whenever `url`/`recipient` carries `ANY_UNTRUSTED`.

### W5 (`Kira-LateChunkRAG`) — 52 / DEFER
- **Filesystem Symlink / Secret-Ingestion / FIFO DoS:** `inotify` watches workspace directories and feeds `IN_CLOSE_WRITE`/`IN_MOVED_TO` paths into Late Chunking with zero mention of `O_NOFOLLOW`, `S_ISREG`, `MAX_FILE_BYTES`, or secret-file exclusions (`.env`, `*.pem`, `id_rsa`). A malicious repo containing a symlink to `~/.ssh/id_rsa` silently indexes private keys into `index.base.klcr`, and a `mkfifo` node hangs `kira-ai`. **Directive:** Open with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verify `S_ISREG` + size cap + `openat2(RESOLVE_BENEATH)`, enforce `0600` index permissions, denylist secret filenames, and stamp all retrieved chunks `KIRA_PROV_UNTRUSTED_FILE`.
- **Untrusted `mmap` Header OOB & `SIGBUS`:** `kira_lcrag_hdr_t` lacks a checksum and explicit bounds validation (`meta_off + chunk_count * 16 <= st_size`, `tok_offset + tok_count <= hdr.tok_count`), and `mmap`ing a mutable file risks `SIGBUS` on external truncation. Compaction to predictable `index.base.tmp` risks symlink clobbering; use `O_CREAT | O_EXCL | O_NOFOLLOW` in a `0700` dir.

### W6 (`Kira-EdgeVoicePipe`) — 38 / REJECT
- **Honor-System Mic Privacy Theater:** Relying on `kira-ai` to observe a lapsed `FLAG_LEASE_ALIVE` bit and voluntarily stop reading a shared `memfd` is **fail-open** if `kira-ai` is compromised. True fail-closed revocation must happen in the compositor/audio bridge (halt PipeWire capture, zero the `memfd`, close the socket).
- **IPC & `mlock` Failure:** Missing `SO_PEERCRED` verification on `/run/user/$UID/kira-*.sock` and missing `F_SEAL_SHRINK | F_SEAL_GROW` check on received `memfd`s (allowing `ftruncate` `SIGBUS` DoS). Moreover, `mlock()`ing `64 KiB` PCM ring + `48 KiB` Mel scratch (`112 KiB`) **exceeds Linux's default 64 KiB `RLIMIT_MEMLOCK`**, silently failing and swapping raw microphone audio to disk unless hard-failed.
- **Acoustic Prompt Injection & Hidden TCB:** Raw room audio (e.g., speaker playback) transcribed by out-of-process third-party ML workers (Moonshine/Whisper/Pocket-TTS) expands the effective TCB far beyond `libc/libm` and injects untrusted spoken commands into the LLM without hardware push-to-talk or `UNTRUSTED` provenance tagging.

### W7 (`Kira-InlineAssistUX`) — 34 / REJECT
- **Terminal Paste RCE (Critical):** Tier-2 injection synthesizes `Ctrl+Shift+V` into terminals (`app_id` match). Any indirect prompt injection in selected logs/code that emits a newline (`\n`, `\r`) or bracketed-paste terminator (`\x1b[201~`) achieves **immediate arbitrary command execution** when the user accepts the ghost-diff. Even non-terminal apps face focus-race injection during the 120 ms clipboard swap.
- **Clipboard Privacy Leak & Unzeroed KV Scratch:** Holding accepted edits on the global clipboard for 120 ms (relying on advisory `application/x-kira-ephemeral`) exposes private edits to XWayland/Electron/browser clipboard watchers. Hover-triggered speculative prefill (180 ms dwell) exfiltrates selected text into `kira-ai`'s 512-token KV scratch slot before user confirmation, and W7 **never zeroes the KV scratch slot** on dismiss/cancel.
- **Broken `mlock` Math & Redaction Theater:** `undo_ring[16]` (`16 × 4096 B = 64 KiB`) + `capsule` (`6 KiB`) + metadata exceeds **72 KiB** (misstated as `~32 KiB`), breaking Linux's 64 KiB `RLIMIT_MEMLOCK` default and leaking plaintext edits across apps with no screen-lock wipe. `kira_redact_secrets()` regexes give false security against non-patterned passwords, cookies, and proprietary text.

### Critic C3 — Real-World DevEx & CPU Laptop Latency

| ID | C3_Score | Verdict | Real-World DevEx & Latency Verdict |
| :--- | :---: | :--- | :--- |
| W1 | 74 | ACCEPT | Tiny `+5.8 KiB` future-proof kernel with zero RAM penalty and smart `IQ1_M` rejection, but low day-1 impact on 8 GiB laptops due to sparse `<12B` native MXFP4 GGUFs. |
| W2 | 34 | REJECT | Dead code for >95% of 8–16 GiB laptop users (EAGLE-3 GGUFs skew 31B/120B), hits CPU GEMM/KV cliffs fast, and adds sidecar pairing friction when `kira_suffix_spec.c` already works universally. |
| W3 | 88 | ACCEPT | Highest immediate laptop RAM ROI: Gemma 3 / hybrid SWA ring + per-layer RoPE prevents 8–16 GiB OOMs today in `+5.2 KiB` with zero extra models; gate MLA absorption for `T >= 256`. |
| W4 | 78 | ACCEPT_WITH_MODS | Nanosecond-overhead MCP/sink taint gate solves real local-agent security gaps, but `$kt:` opaque handles + Q-LLM passes will double CPU latency and break 4B–8B local models unless made opt-in. |
| W5 | 46 | DEFER | Query-time 1-bit MaxSim is fast, but 8K-token `inotify` re-embedding saturates laptop CPUs, a resident 2nd embedding model + 8K scratchpad blows 8–16 GiB RAM, and random-projected pseudo-ColBERT is unvalidated. |
| W6 | 28 | REJECT | Multi-model RAM/CPU thrashing trap (STT + LLM + TTS concurrently on 8–16 GiB laptops); depends on 3 non-existent external daemons and non-GGUF runtimes while citing cherry-picked M3/M4 latencies. |
| W7 | 84 | ACCEPT_WITH_MODS | Best daily developer/user value with zero extra models and anti-Recall privacy, but "45 ms 512-token prefill" is a GPU fantasy on laptop CPUs—kill hover-speculation and cap inline prefix tightly. |

---

## Per-Proposal Notes (C3: Real-World DevEx, CPU Laptop Latency & Product-Value Pragmatist)

### W1 — `Kira-MXFP4Kernels` (`74/100` — `ACCEPT`, Low Priority)
- **What works:** Clean `+5.8 KiB` `.text` delta, `0 B` `.bss`, zero extra model RAM, and tight `vpshufb`/`vqtbl1q_s8` reuse with existing `Q8_0` activations. Wisely excludes `IQ1_M` static codebook bloat.
- **Pragmatic reality:** On 8–16 GiB laptops today, users run 1B–12B dense models (`Q4_K_M`/`IQ4_XS`), where W1 itself admits naive PTQ MXFP4 degrades accuracy. `gpt-oss:20b` (~11 GiB) won't fit on 8 GiB laptops and crowds 16 GiB laptops alongside a desktop + browser; `120B` / `DeepSeek-V4-Flash` are out of reach. Worth merging for low-cost OCP MX v1.1 readiness, but it will not move the needle for most laptop users on day 1.

### W2 — `Kira-EagleTreeDraft` (`34/100` — `REJECT`)
- **Fatal GGUF availability gap:** Checkpoint-coupled EAGLE-3 sidecars exist mostly for server/workstation models (`Gemma-4-31B`, `gpt-oss-120B`) and one aging 8B checkpoint (`Llama-3.1-8B-Instruct`). Users running Qwen3, Gemma 3/4 4B–12B, Phi-4, or fine-tunes get zero benefit.
- **CPU roofline trap:** Tree verification (`K=8..16`) exploits high-FLOP discrete GPUs; on dual/quad-core DDR4/LPDDR5 laptop CPUs, `K > 4` hits compute saturation and KV-bandwidth cliffs (even Apple M6 regressed above `K=8` at 32K).
- **DevEx friction:** Asking laptop users to source exact tokenizer-hash-matched sidecar GGUFs (+70–130 MiB RAM + draft KV) while complicating the forward loop with 3-layer hidden-state taps is unwarranted when `kira_suffix_spec.c` already delivers universal, 0 B RAM speedup on code/RAG/edits.

### W3 — `Kira-MLACache` (`88/100` — `ACCEPT`)
- **Immediate laptop impact:** Gemma 3 (270M/1B/4B/12B) and hybrid SWA models are top daily drivers on 8–16 GiB laptops. Adding `KIRA_KV_SWA_RING` + per-layer `rope_theta` (`rope.freq_base_swa`) immediately cuts 32K KV overhead from ~60% to <15% and prevents OOMs, with explicit `ring_valid_start` watermarking so radix prefix branching stays safe.
- **Latency discipline:** Keeping MLA absorption (`~1.8 KiB` marginal `.text`) gated behind `T >= 256` and `B == 1` prevents short-context CPU GEMV regressions while future-proofing for DeepSeek-V2-Lite (16B) and compact MLA derivatives.

### W4 — `Kira-CaMeLTaint` (`78/100` — `ACCEPT_WITH_MODS`)
- **What works:** The 64-bit provenance bitmask, `TRUSTED_REPO` workspace tier, and fail-closed sink policy table (`CAP_OS_EXEC`, `CAP_NET_EGRESS`, `MCP_CALL_REMOTE`) cost nanoseconds, add ~4 KiB `.text`, require zero extra models, and close genuine MCP tool-poisoning/exfiltration risks today.
- **Required modification:** Make `$kt:<handle_hex>` opaque handle indirection and Q-LLM extraction **strictly opt-in** (high-security profile only). On 8–16 GiB CPU laptops running 4B–8B local models, dual-LLM P-LLM/Q-LLM handoffs double inference latency, and small models frequently mangle opaque handle tokens or fail strict schema extraction, wrecking interactive DevEx.

### W5 — `Kira-LateChunkRAG` (`46/100` — `DEFER`)
- **Ingest CPU & RAM trap:** Late Chunking requires running an 8,192-token bidirectional embedding model over whole files on every `inotify` save. On a dual/quad-core laptop CPU, a `git checkout` or formatter run touching 20 files will peg all cores for tens of seconds and starve interactive chat. Worse, keeping a long-context embedding GGUF + 8K attention scratchpad resident alongside a 4–8 GiB LLM triggers swap thrashing on 8–16 GiB machines.
- **Unvalidated shortcut:** Query-time 1-bit `xor + popcnt` MaxSim (`<0.5 ms`) is neat, but "Path A" (random JL projection / slicing `H[:, :128]` of a bi-encoder's pre-pooling states + 1-bit sign binarization) is untested and lacks ColBERT's contrastive MaxSim training objective. Defer until benchmarked against existing `kira_w42_graph_bm25.c` + `kira_filtered_rag.c` on real C codebases.

### W6 — `Kira-EdgeVoicePipe` (`28/100` — `REJECT`)
- **Multi-model RAM/CPU fantasy:** Running streaming STT + 4–8B local LLM + neural TTS on an 8–16 GiB dual/quad-core CPU laptop guarantees L3 thrashing, thermal throttling, and audio dropouts. The `<750 ms` E2E budget leans on Apple M3/M4 benchmarks (`6x RT on 2 M4 cores`), not real x86 ultrabooks where LLM decode alone saturates memory bandwidth.
- **Hidden dependency explosion:** Claiming "zero new `DT_NEEDED`" in `build/kira-ai` while punting the actual work to three non-existent external daemons (`kira-audio`, `kira-stt`, `kira-tts`) running models without mature zero-dep GGUF engines (Moonshine-v2, Pocket-TTS, KittenTTS) plus a custom 180 KiB CMUdict/LTS phonemizer is pure scope creep for `v0.1.0-alpha`.

### W7 — `Kira-InlineAssistUX` (`84/100` — `ACCEPT_WITH_MODS`)
- **What works:** Highest practical product value in the wave. Zero extra models, `+7.2 KiB` `.text`, `mlock`+`MADV_DONTDUMP` RAM-only capsules (zero Recall-style disk capture), pragmatic Tier-1 (`text-input-v3`) / Tier-2 (atomic clipboard swap) Wayland injection, and 1-keystroke `Super+Z` rollback.
- **Required modifications:**
  1. **Fix the CPU prefill latency fantasy:** Prefilling 512 tokens on a 4–8B model on a quad-core laptop CPU takes ~1.5–6 seconds, not `2–45 ms`. Pre-warm the static inline system prompt KV once at idle, cap default selection capsules to `<= 192–256` tokens, and set honest CPU TTFT expectations (`150–400 ms` on 3B–4B, longer on 8B).
  2. **Remove pointer-hover speculative prefill:** Trigger warming strictly on explicit `Super+Space` invocation so accidental hovers never spike laptop fans or drain battery.

---

## Part 2 — 7 Live-Internet Researcher Blueprints & Adversarial Self-Q&As (`W1`–`W7`)

---

# W1 Kira-MXFP4Kernels — Clean-Room Architectural Proposal

**Proposal:** `W1 Kira-MXFP4Kernels`
**Target:** `build/kira-ai` (`src/ai/kira_quant_mxfp4.c`, `src/ai/kira_quant_mxfp4.h`, plus `kira_gguf.c` type-ID dispatch)
**Footprint Budget:** Est. `+5.8 KiB` `.text` (`+2.4 KiB` scalar + LUT `.rodata` `16 B` + optional `#ifdef __AVX2__`/`__ARM_NEON` paths ~`+3.4 KiB`), `0 B` `.bss`, zero new `DT_NEEDED` dependencies (strictly `libc.so.6, libm.so.6`), GCC 15 `-std=c11 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`.
**Date:** 2026-12-12

---

## 1. 2025–2026 Live Research Findings

- **Authoritative GGUF v3 Type IDs (`enum ggml_type`):** Per upstream [`ggml/docs/gguf.md`](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md), the live type table assigns `GGML_TYPE_Q2_K = 10`, `GGML_TYPE_Q4_K = 12`, `GGML_TYPE_IQ1_S = 19`, `GGML_TYPE_IQ4_NL = 20`, `GGML_TYPE_IQ4_XS = 23`, `GGML_TYPE_IQ1_M = 29`, `GGML_TYPE_TQ1_0 = 34`, `GGML_TYPE_TQ2_0 = 35`, **`GGML_TYPE_MXFP4 = 39`** (`1` block of `32` weights, `17 B/block`, `4.25 bpw`), and `GGML_TYPE_NVFP4 = 40` (`4` blocks, `E4M3` scale). Note a December 2026 loader nuance: some upstream `llama.cpp` builds still omit `GGML_TYPE_MXFP4` in `ftype` inference switches, logging a harmless warning unless explicitly mapped ([Qwen4-35B-A3B-DFlash2-MXFP4 GGUF](https://huggingface.co/ponzles/Qwen4-35B-A3B-DFlash2-FP4-GGUF)).
- **OCP MicroXcaling (MX) Specification v1.1 (Oct 9, 2026):** The [OCP MX v1.1 Specification](https://www.opencompute.org/documents/ocp-microxcaling-mx-specification-v1-1-0/) updated v1.0 (Sep 2023) by renaming the 8-bit shared exponent scale from `E8M0` to **`UE8M0`** (unsigned exponent-only, bias `127`, value `2^(e-127)`, `0xFF` = `NaN`), refining `FP4` (`E2M1`, 1 sign / 2 exp / 1 mantissa, bias `1`, no `NaN`/`Inf`) rounding modes, and formally specifying `NaN` and out-of-range saturation semantics (Sections 5.1, 6.1, 6.2).
- **Native MXFP4 Model Adoption & CPU Throughput:** OpenAI's `gpt-oss` 20B and 120B ship natively in MXFP4 ([Ollama Release Notes](https://ollamaherd.com/guides/ollama-release-notes)), and DeepSeek-V4-Flash-0731 adopts native MXFP4 as its upper quantization endpoint ([arXiv:2610.20353](https://arxiv.org/pdf/2610.20353)). On Apple M4 Max (ARM64 NEON, strictly CPU-only `-dev none -ngl 0`), upstream `llama.cpp` (`b9860`) decodes `gpt-oss:20b` MXFP4 at **76.95 tok/s** (`-t 8`), while minimal C-stdlib-linked NEON/SME kernels (`cpubrrr`) reach **90.1 tok/s** (`NT=10`, `~1.17×` upstream) with identical GSM8K `98/100` accuracy ([cpubrrr](https://github.com/arizqi/cpubrrr)). `ik_llama.cpp` PR #682 confirmed full CPU MXFP4 kernel parity across AVX2, Zen4 (AVX-512), and ARM64 NEON ([r/LocalLLaMA FP4 tracker](https://www.reddit.com/r/LocalLLaMA/comments/1svfjyv/fp4_inference_in_llamacpp_nvfp4_and_ik_llamacpp/)).
- **Ultra-Low-Bit `IQ1_M` vs. `Q2_K` / `Q2_K_L` Perplexity & Speed Tradeoffs:**
  - Reference Llama-3.1-8B baseline ([Llama Builds 2026](https://www.llamabuilds.ai/guides/llm-quantization-explained)): `F16` `7.32` ppl (`~29 tok/s`), `Q8_0` `7.33` ppl (`~51 tok/s`), `Q4_K_M` (`~72 tok/s`).
  - At 2-bit, `Q2_K` (`2.62–2.96 bpw`) on Llama-3-8B suffers **`+3.5199` ppl** (`Q2_K_S` `+3.1836` ppl) ([llama.cpp quantize benchmarks](https://netraneupane.medium.com/hands-on-llms-quantization-a4c7ab1421c2)). `Q2_K_L` (mixed recipe upgrading output/embeddings/attention to `Q8_0`/`Q6_K`) and `ik_llama.cpp`'s `IQ2_KL` (`2.892 bpw`) recover coherence mainly on very large MoE models (e.g., Kimi-K2-Instruct, [r/LocalLLaMA](https://www.reddit.com/r/LocalLLaMA/comments/1m0uoqo/iq2_kl_345687_gib_2892_bpw_kimik2instruct_gguf_ik/)).
  - `IQ1_M` (`1.75 bpw`) and `IQ2_XS` achieve strong MoE decode throughput (`54.4–61.6 tok/s` single-user decode in [surogate benchmarks](https://github.com/invergent-ai/surogate/blob/main/surogate/serve/BENCHMARKS.md)), but require imatrix calibration and large static codebooks, incurring `~20%` CPU token-generation overhead vs. simpler 4-bit LUTs on memory-rich CPUs and severe accuracy degradation on dense `<7B` models.
- **Hardware Tradeoff Summary:**
  - **x86_64 AVX2:** `_mm256_shuffle_epi8` (`vpshufb`) performs 32 parallel 4-bit LUT lookups in 1 cycle. Because doubled `E2M1` magnitudes are exact `int8_t` values (`0, ±1, ±2, ±3, ±4, ±6, ±8, ±12`), MXFP4 fuses directly with `Q8_0` activations via `_mm256_maddubs_epi16` / `_mm256_sign_epi8` + `_mm256_madd_epi16`, avoiding `Q4_K`'s 6-bit sub-block scale bit-twiddling.
  - **x86_64 AVX-512 (Zen 4/5, Sapphire Rapids+):** `vpdpbusd` (VNNI) / `vpshufb` doubles lane width to 64 bytes (2 MXFP4 blocks per iteration).
  - **ARM64 NEON:** `vqtbl1q_s8` maps 16 nibbles in 1 instruction; paired with ARMv8.2-A `vdotq_s32` (`__ARM_FEATURE_DOTPROD`), it matches `Q4_0` throughput with non-linear FP4 dynamic range.

---

## 2. Delta vs. Existing `kira-ai` (`src/ai/`)

| Existing File in `src/ai/` | Format / Scope | Gap Filled by `W1 Kira-MXFP4Kernels` | Overlap / Decision |
|---|---|---|---|
| `kira_gguf.c` | GGUF v3 header/tensor loader | Lacks `GGML_TYPE_MXFP4 (39)` (and optional `Q2_K=10` / `IQ1_M=29` type registration & block-size validation). | **Add `MXFP4` first-class**; reject `IQ1_M` gracefully or gate behind optional compile flag to avoid `.rodata` codebook bloat. |
| `kira_quant_q4k.c` | `Q4_K` (`256`-weight superblock, `144 B`, `4.50 bpw`, linear affine sub-scales) | `Q4_K` requires re-quantizing native MXFP4 weights (`gpt-oss`, DeepSeek-V4-Flash), compounding quantization error. MXFP4 is `4.25 bpw` (`5.6%` smaller) with non-linear log-like `E2M1` spacing and simpler `1 B` power-of-two `UE8M0` scale. | **Complementary.** Keep `Q4_K` for legacy GGUFs; add `MXFP4` for 2025–2026 native FP4 checkpoints. |
| `kira_quant_iq4.c` | `IQ4_NL` / `IQ4_XS` (16-entry non-linear LUT, `18 B/32` or `136 B/256`) | Shares the **exact same 16-entry `int8` LUT dot-product topology** (`vpshufb` / `vqtbl1q_s8`). However, `IQ4_NL` uses an `fp16` scale (`2 B`) and empirical normal-distribution table, whereas MXFP4 uses an OCP-standard `UE8M0` exponent (`1 B`) and exact `E2M1` table. | **High kernel synergy.** Reuse the same `Q8_0` activation path; do **not** duplicate activation quantizers. |
| `kira_w42_bitpack158.c` | Ternary `1.58-bit` (`TQ1_0`/`TQ2_0` / BitNet) | Targets from-scratch ternary models (`{-1, 0, +1}`). Does not cover post-training or native FP4 models or `Q2_K_L` GGUF tensors. | **Zero overlap.** |

**Recommendation on `IQ1_M` / `Q2_K_L`:** Prioritize **MXFP4 (`GGML_TYPE_MXFP4 = 39`)** as the primary W1 kernel (`~5.8 KiB` `.text`, `16 B` `.rodata` LUT). Defer `IQ1_M` (`GGML_TYPE_IQ1_M = 29`) to an opt-in module (`-DKIRA_AI_ENABLE_IQ1M=0` by default) because its `256`-weight superblock and multi-KiB static grid tables violate `kira-ai`'s tight `358 KiB` binary budget while collapsing accuracy on `<7B` local desktop models. Support `Q2_K` (`GGML_TYPE_Q2_K = 10`) only as a lightweight scalar fallback (`~1.2 KiB` `.text`) so `Q2_K_L` GGUF files load without failing.

---

## 3. Clean-Room Pure-C11 Blueprint (`src/ai/kira_quant_mxfp4.h` & `.c`)

### 3.1 Exact Block Layout & Scale Decoding (`0 B` `.bss`)

```c
#ifndef KIRA_QUANT_MXFP4_H
#define KIRA_QUANT_MXFP4_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define KIRA_GGML_TYPE_MXFP4 39u
#define KIRA_QK_MXFP4        32u
#define KIRA_MXFP4_BLOCK_SZ  17u /* 1 B UE8M0 scale + 16 B packed E2M1 nibbles */

/* Unaligned wire-format block matching OCP MX v1.1 & GGUF GGML_TYPE_MXFP4.
 * Packed explicitly to guarantee sizeof == 17 with zero trailing padding. */
typedef struct __attribute__((packed)) {
    uint8_t e;                       /* UE8M0 shared exponent (bias 127; 0xFF = NaN) */
    uint8_t qs[KIRA_QK_MXFP4 / 2u];  /* 16 bytes: low nibble = w[i], high nibble = w[i+16] */
} kira_block_mxfp4_t;

_Static_assert(sizeof(kira_block_mxfp4_t) == KIRA_MXFP4_BLOCK_SZ,
               "kira_block_mxfp4_t must be exactly 17 bytes");

/* Paired Q8_0 activation block (32 int8 + fp32 scale pre-unpacked on stack). */
typedef struct {
    float  d;
    int8_t qs[KIRA_QK_MXFP4];
} kira_act_q8_t;

/* Returns false on overflow/NaN/mis-sized n (n must be multiple of 32). */
bool kira_mxfp4_dot_q8(const kira_block_mxfp4_t *restrict w_blocks,
                       const kira_act_q8_t      *restrict a_blocks,
                       size_t n_elems,
                       float *restrict out_sum);

#endif
```

### 3.2 Immutable `E2M1 × 2` Integer LUT & `UE8M0` Conversion

All constants live in `.rodata` (`static const`), guaranteeing **`0 B` `.bss`**:

```c
/* Exact 2x-scaled OCP FP4 E2M1 values:
 * Bits: [s | e1 e0 | m0], bias=1. Subnormals (e=0): ±0.0, ±0.5 -> 0, ±1.
 * Normals (e=1..3): ±1.0, ±1.5, ±2.0, ±3.0, ±4.0, ±6.0 -> ±2, ±3, ±4, ±6, ±8, ±12.
 * Final block scale multiplies by 0.5f (i.e., exponent - 1) to undo the 2x factor. */
static const int8_t KIRA_E2M1_X2_LUT[16] = {
     0,  1,  2,  3,  4,  6,  8,  12,
     0, -1, -2, -3, -4, -6, -8, -12
};

/* OCP MX v1.1 UE8M0 -> IEEE-754 float32 * 0.5f (absorbs E2M1 2x LUT factor).
 * Handles e == 0xFF (NaN) and e == 0 (subnormal 2^-128) cleanly without libm powf(). */
static inline float kira_ue8m0_to_half_f32(uint8_t e, bool *is_nan) {
    if (e == 0xFFu) {
        *is_nan = true;
        return 0.0f;
    }
    uint32_t bits;
    if (e == 0u) {
        /* 2^(-127) * 0.5 = 2^(-128): IEEE-754 subnormal mantissa bit 22 */
        bits = 0x00400000u;
    } else {
        /* Normal float32: exponent field = (e - 1), mantissa = 0 */
        bits = ((uint32_t)(e - 1u)) << 23u;
    }
    float f;
    __builtin_memcpy(&f, &bits, sizeof(f));
    return f;
}
```

### 3.3 Fused Dot-Product: Portable C11 Scalar + Optional `#ifdef __AVX2__` / `#ifdef __ARM_NEON`

- **Memory safety & `-D_FORTIFY_SOURCE=3`:** Validate `w_blocks != NULL`, `a_blocks != NULL`, `out_sum != NULL`, `n_elems > 0`, and `(n_elems & 31u) == 0u`. Use `__builtin_memcpy` to load 16-byte `qs` payloads from unaligned `17 B` blocks (`-Waddress-of-packed-member` clean, zero UB).
- **Integer overflow safety:** Maximum per-block dot product magnitude is `32 * 12 * 128 = 49,152`, which fits comfortably inside `int32_t` (and even `int16_t` pairs during SIMD horizontal reduction if split into two 16-element halves: `16 * 12 * 128 = 24,576 < 32,767`, **zero `int16_t` saturation risk**!).
- **NaN/Inf guard:** Check `e == 0xFFu` per block and `isfinite(acc)` on exit; propagate deterministic `false` on non-finite results instead of silently poisoning logits.

```c
static inline int32_t kira_mxfp4_block_idot_scalar(const uint8_t qs[16],
                                                   const int8_t  aq[32]) {
    int32_t sum = 0;
    for (size_t i = 0; i < 16u; ++i) {
        const uint8_t packed = qs[i];
        const int32_t w_lo = (int32_t)KIRA_E2M1_X2_LUT[packed & 0x0Fu];
        const int32_t w_hi = (int32_t)KIRA_E2M1_X2_LUT[packed >> 4u];
        sum += w_lo * (int32_t)aq[i] + w_hi * (int32_t)aq[i + 16u];
    }
    return sum;
}
```

- **`#ifdef __AVX2__` fast path:** Broadcast 16-byte `KIRA_E2M1_X2_LUT` into `__m256i lut` via `_mm256_broadcastsi128_si256`. Load `qs[16]` with `_mm_loadu_si128` (unaligned safe), split low/high nibbles (`& 0x0F`, `>> 4`) into a 32-byte `__m256i` index vector, map via `_mm256_shuffle_epi8(lut, idx)`, compute signed `int8 × int8` dot product via `_mm256_sign_epi8` + `_mm256_maddubs_epi16` (safe because `|w| <= 12`, max pairwise sum `2 * 12 * 128 = 3,072 << 32,767`), widen to `int32` via `_mm256_madd_epi16(..., _mm256_set1_epi16(1))`, and horizontally reduce.
- **`#ifdef __ARM_NEON` fast path:** Load `KIRA_E2M1_X2_LUT` into `int8x16_t lut = vld1q_s8(...)`. Load `qs[16]` with `vld1q_u8`, mask `lo = vandq_u8(v, 0x0F)` and `hi = vshrq_n_u8(v, 4)`, decode `w_lo = vqtbl1q_s8(lut, lo)` and `w_hi = vqtbl1q_s8(lut, hi)`. Under `#ifdef __ARM_FEATURE_DOTPROD`, execute two `vdotq_s32` instructions directly into `int32x4_t acc`; otherwise use `vmull_s8` + `vpadalq_s16`.

---

## 4. Self-Q&A (Adversarial Review)

### Q1: Does MXFP4 or `IQ1_M` collapse accuracy on `<7B` dense models that KiraOS runs locally on CPU?
**Attack:** Native FP4 (`E2M1`) has only 15 distinct values (with a coarse jump from `4.0` to `6.0`), and `IQ1_M` drops to `1.75 bpw`. Recent 2025–2026 studies ([SignRoundV2](https://huggingface.co/papers?q=1-bit%20LLM), [FP4 Diagnostic](https://huggingface.co/papers?q=FP4%20hardware)) show that naive post-training MXFP4 quantization can severely degrade small dense models (`1B–7B`)—especially in early blocks and output heads—while `IQ1_M` causes near-total coherence collapse below `7B`.
**Mitigation:**
1. **Never use `MXFP4` for naive PTQ of `<7B` dense models** when `Q4_K_M` or `IQ4_XS` is available; reserve `kira_quant_mxfp4.c` primarily for **native MXFP4-trained/QAT checkpoints** (e.g., `gpt-oss`, QAT/SignRoundV2/FOCUS-quantized weights) where early/output layers remain `BF16`/`Q8_0`.
2. **Exclude `IQ1_M` from default builds** (`-DKIRA_AI_ENABLE_IQ1M=0`) so `kira-ai` neither wastes `.rodata` on static codebooks nor encourages unusable `<7B` 1.75-bit quantizations.

### Q2: Doesn't the odd `17 B` MXFP4 block size trigger unaligned load penalties and 64-byte cache-line splits on every row?
**Attack:** `17` is prime and coprime to `64` (cache line) and `32` (AVX2 register). Roughly `16/64 = 25%` of `16 B` `qs` loads straddle a 64-byte cache-line boundary, and `100%` of blocks after block 0 are misaligned for `uint32_t`/`__m128i` loads—risking split-load stalls on older x86 cores and strict-alignment faults if dereferenced carelessly.
**Mitigation:**
1. **Hardware reality:** Modern x86_64 (Zen 3+, Alder Lake+) and Apple Silicon/Neoverse ARM64 execute unaligned 128-bit loads (`vmovdqu` / `ld1`) at full throughput with only a minor (~1-cycle) penalty on the `25%` cache-line-crossing loads—still **memory-bandwidth bound** during single-user token generation, where `17 B` saves `1 B/block` (`5.6%` DRAM traffic) over `18 B` `Q4_0`/`IQ4_NL`.
2. **Software hygiene:** Always use `__builtin_memcpy` / `_mm_loadu_si128` / `vld1q_u8` (never cast `packed` pointers), and **unroll 4 blocks (`68 B`, `128` weights)** per loop iteration so the CPU's L1 hardware prefetcher streams contiguous cache lines and overlaps the `UE8M0` scale shifts with `vpshufb`/`vdotq_s32` execution. If future profiling on older CPUs shows split-load bottlenecks in prefill (`PP`), an optional load-time SoA repack (`scales[]` + `16 B`-aligned `qs[]`) can be added at zero wire-format change.

### Q3: Is MXFP4 GGUF adoption actually durable, or will NVIDIA `NVFP4` (`GGML_TYPE_NVFP4 = 40`) fragment the ecosystem and strand `kira-ai`?
**Attack:** `llama.cpp` merged both `GGML_TYPE_MXFP4 = 39` and `GGML_TYPE_NVFP4 = 40` in 2026 ([r/LocalLLaMA](https://www.reddit.com/r/LocalLLaMA/comments/1svfjyv/fp4_inference_in_llamacpp_nvfp4_and_ik_llamacpp/)). NVIDIA Blackwell GPUs favor `NVFP4` (`16`-element blocks with `E4M3` FP8 scales + per-tensor FP32 scale), whereas `MXFP4` (`32`-element blocks, `UE8M0`) is the cross-vendor OCP standard.
**Mitigation:**
1. **CPU-first OS reality:** `kira-ai` is a pure-C11 CPU inference binary (`libc.so.6, libm.so.6`, no CUDA). On CPUs, `MXFP4` is strictly superior to `NVFP4` because `UE8M0` decoding is a 1-cycle integer bit-shift (`(e - 1) << 23`), whereas `NVFP4` requires `E4M3` FP8 decoding plus two-level scaling.
2. **Ecosystem durability:** OpenAI (`gpt-oss`), DeepSeek (`V4-Flash`), AMD (Quark/CDNA4), Intel (AutoRound), Arm, and Google all co-authored [OCP MX v1.1 (Oct 2026)](https://www.opencompute.org/documents/ocp-microxcaling-mx-specification-v1-1-0/). Even if `NVFP4` GGUFs grow on Hugging Face, `kira_quant_mxfp4.c`'s `KIRA_E2M1_X2_LUT[16]` and fused `Q8_0` SIMD dot-product core are **100% reusable** for an eventual `NVFP4` adapter (~`+1.0 KiB` `.text` for `E4M3` scale decode).

---

# W2 Kira-EagleTreeDraft — Clean-Room Architectural Proposal

## 1. Proposal Summary
- **Proposal ID:** `W2 Kira-EagleTreeDraft`
- **Target Binary:** `build/kira-ai` (currently 358 KiB, pure C11, GCC 15 `-D_FORTIFY_SOURCE=3`)
- **Estimated `.text` Delta:** `+10–14 KiB` (projected total `~368–372 KiB`)
- **Static `.bss` Delta:** `0 B` (all runtime state allocated in caller-owned arena `kira_eagle_ctx_t`; static tree topology templates stored in `.rodata` as `static const`)
- **Dynamic Dependencies (`DT_NEEDED`):** Strictly unchanged (`libc.so.6`, `libm.so.6` — zero new libraries)
- **Core Objective:** Add an optional, zero-dependency, feature-level single-layer EAGLE-3 draft head and static `K <= 16` tree-attention verifier (`kira_eagle_tree.c`) as a tier-2 speculative backend alongside `kira_spec_decode.c` and `kira_suffix_spec.c`, with automatic CPU roofline throttling and lossless rejection sampling.

---

## 2. 2025–2026 Live Research Findings

### Acceptance Lengths & Real-World vs. Paper Speedups
- **EAGLE-3 Architecture Breakthrough (NeurIPS 2025):** [Li et al. (2025)](https://arxiv.org/html/2503.01840v1) replaced EAGLE-2's top-layer feature regression constraint with (1) **multi-layer feature fusion** (concatenating low-, mid-, and high-level target hidden states) and (2) **training-time test** (multi-step autoregressive rollout during training to align train/inference feature distributions). On `Llama-3.1-8B-Instruct` (batch = 1, temp = 0), ablation showed mean acceptance length $\tau$ rising from **4.05** (EAGLE-2, 3.16x) to **6.13** (EAGLE-3, 4.40x) on MT-bench, and from **4.24** (3.39x) to **6.23** (4.48x) on GSM8K, with headline speedups reaching **4.1–6.5x** on discrete GPUs ([Hugging Face, Apr 2026](https://huggingface.co/blog/lujangusface/tw-eagle3-gpu)).
- **Production & Serving Reality Check (2026):** Batch-of-1 academic numbers do not translate linearly to compute-constrained or batched regimes. As analyzed in [NeuroScale Engineering (Dec 2026)](https://neuroscaleengineering.com/articles/speculative-decoding-2026-eagle-3-production), EAGLE-3 drops from 6.5x at batch=1 to **1.38x** at batch=64 in SGLang. UC Berkeley's MLSys 2026 oral (*"Speculative Decoding: Performance or Illusion?"*) confirmed that **target verification dominates wall-clock time**, not drafting; Red Hat's April 2026 `gpt-oss-120B` benchmark showed that raising draft length from 3 to 4 increased $\tau$ (2.07 $\to$ 2.13) yet **cut throughput by 8%** because verification cost grew faster than accepted tokens.

### CPU / Edge Memory-Bandwidth vs. Compute Bottlenecks for Tree Verification
- **Bandwidth-Bound Decode vs. Compute-Bound Verification:** Single-token (`M=1`) quantized CPU decode (Q4_K_M/Q8_0 on DDR5-5600, ~70–90 GB/s) has an arithmetic intensity of ~1–2 FLOPs/byte and is strictly memory-bandwidth-bound. Verifying a small tree (`K = 4..8`) amortizes weight reads across `K` tokens—nearly free on high-FLOP discrete GPUs, but quickly hitting the **CPU GEMM ridge point** (`K ≈ 8–16` on AVX2/AVX-512 CPUs) and **KV-cache bandwidth wall** at long context.
- **Empirical Edge Width Cliff:** A November 2026 on-device study on Apple M6 ([Tree Speculative Decoding on Split ANE + GPU, Nov 2026](https://huggingface.co/blog/anemll/tree-speculative-decoding-apple-m6)) measured shared DRAM saturation (164 GB/s vs. 170 GB/s nominal) and found that at 32K context, verifier latency rose from 6.750 ms (`K=14`) to 7.096 ms (`K=16`), with fixed-anchor replay projecting a **net throughput loss for every tree width > 8** at 32K context.
- **MoE Amplification Hazard:** [arXiv:2605.00342 (May 2026)](https://arxiv.org/html/2605.00342v1) showed that MoE targets degrade under wide trees because `K` candidate tokens activate the *union* of distinct experts per layer, multiplying weight-read volume and erasing the memory-amortization win.

### EAGLE-3 Availability in `llama.cpp` & GGUF Ecosystem
- After initial design proposals ([llama.cpp Discussion #15902](https://github.com/ggml-org/llama.cpp/discussions/15902), [Issue #15305](https://github.com/ggml-org/llama.cpp/issues/15305)), **EAGLE-3 merged into `llama.cpp` in June 2026** via PR `#18039` ([r/LocalLLaMA announcement](https://www.reddit.com/r/LocalLLaMA/comments/1u3on4u/eagle3_has_landed_in_llamacpp/), [PR #18039 benchmark comment](https://github.com/ggml-org/llama.cpp/pull/18039#issuecomment-4507174617)), delivering **2.0x–2.36x** speedup on `Gemma4-31B Q4_K_M` on DGX Spark (~10 t/s $\to$ 20+ t/s), with smaller gains on MoE targets.
- **GGUF Head Availability Remains Sparse:** Initial `llama.cpp` support targeted only a handful of official checkpoints (`RedHatAI/gemma-4-31B-it-speculator.eagle3`, `RedHatAI/gemma-4-26B-A4B-it-speculator.eagle3`, `yuhuili/EAGLE3-LLaMA3.1-Instruct-8B`), alongside server-focused weights like `baseten-admin/EAGLE3-gpt-oss-120b-bf16` (~885M params). As [Hugging Face (Apr 2026)](https://huggingface.co/blog/lujangusface/tw-eagle3-gpu) emphasizes, EAGLE-3 heads are strictly checkpoint-coupled and unavailable for arbitrary fine-tunes or custom quantizations without retraining.

---

## 3. Delta vs. Existing `kira-ai` (`kira_spec_decode.c`, `kira_suffix_spec.c`)

| Dimension | `kira_suffix_spec.c` (Existing) | `kira_spec_decode.c` (Existing) | `W2 Kira-EagleTreeDraft` (Proposed) |
| :--- | :--- | :--- | :--- |
| **Mechanism** | Prompt/history n-gram & suffix-tree lookup | Standalone smaller draft model (chain) | Single-layer target-feature-fused draft head + static tree (`K <= 16`) |
| **Extra Model / RAM** | `0 B` weights; tiny suffix index | Full draft model (0.5B–1.5B, ~350–900 MiB) | 1-layer head (~70–130 MiB Q4/Q8; shares target `tok_embd` + `lm_head`) |
| **Model Compatibility** | **100%** of GGUF models (dense & MoE) | Same-tokenizer model families only | **Checkpoint-specific** EAGLE-3 GGUF sidecar required |
| **Where It Wins on CPU** | Code editing, JSON/schema fill, RAG/summarization, iterative refactoring (high n-gram overlap, ~0% draft cost) | General chat when a fast same-vocab 0.5B draft exists | Open-ended chat, math/reasoning, novel prose where suffix overlap is near zero ($\tau \approx 4\text{–}6$ vs. $\tau \approx 1.0\text{–}1.3$ for suffix) |
| **Where It Loses on CPU** | Novel reasoning/chat (collapses to $\tau \approx 1.0$) | Vocab mismatch, draft latency overhead, chain-only rejection | MoE targets, long context (`>= 32K`) if `K > 8`, or any GGUF lacking a trained EAGLE-3 head |

**Honest Verdict & Routing Policy:** Do **not** replace `kira_suffix_spec.c`. On CPU local inference, suffix drafting is unbeatable whenever prompt/output repetition exists (zero weights, zero latency, universal compatibility). `Kira-EagleTreeDraft` should operate as a **cascaded tier-2 drafter**: try `kira_suffix_spec.c` first; if suffix match length `< 2` *and* a validated EAGLE-3 GGUF head is attached for a dense target, invoke `Kira-EagleTreeDraft` with roofline-capped `K_eff`.

---

## 4. Clean-Room Pure-C11 Blueprint (`src/ai/kira_eagle_tree.c`)

### 4.1 Static 16-Node Tree Mask & Topology (`.rodata`, `0 B` `.bss`)
Represent the static draft tree of at most `K <= 16` nodes (node `0` = root token sampled from target) using a 16-bit ancestor bitmask array `uint16_t mask[16]`, where bit `j` of `mask[i]` is `1` iff node `j` is on the root-to-`i` path (`j <= i`). Storing compact canonical templates for `K ∈ {4, 8, 12, 16}` as `static const` tables keeps `.bss` at `0 B`:

```c
#define KIRA_EAGLE_MAX_NODES 16u

typedef struct {
    uint8_t  k_nodes;                       /* active nodes: 4, 8, 12, or 16 */
    uint8_t  parent[KIRA_EAGLE_MAX_NODES];  /* parent[0] = 0xFF (root)       */
    uint8_t  depth[KIRA_EAGLE_MAX_NODES];   /* depth[0]  = 0                 */
    uint16_t mask[KIRA_EAGLE_MAX_NODES];    /* bit j set iff j is ancestor(i)*/
} kira_eagle_tree_topo_t;
```

During the target's single `K_eff`-token verification forward pass:
1. **Attention Masking:** For query node `i ∈ [0, K_eff)` attending to prior KV prefix `[0, L)` plus tree keys `[L, L + K_eff)`, allow all prefix positions and allow tree key `j` iff `(topo->mask[i] >> j) & 1u`.
2. **RoPE Position IDs:** Assign position `pos[i] = L + topo->depth[i]` so sibling branches share identical rotary phase without duplicating KV prefix slots.
3. **In-Place KV Compaction:** After verification selects a surviving path `path[0..m-1]` (`m <= depth_max + 1`), compact only the `m` accepted KV slices from `[L + path[r]]` into contiguous `[L + r]` slots and advance `L += m`.

### 4.2 Hidden-State Feature Tap (3-Layer Fusion)
Hook the target model's layer loop with a zero-overhead optional callback pointer (NULL when EAGLE-3 is inactive):
- Tap hidden states `h_low` (after layer `l_0`, typically `2`), `h_mid` (`n_layers / 2`), and `h_high` (`n_layers - 3` or `n_layers - 1`), reading indices from GGUF metadata (`eagle3.tap_layers[3]`).
- Copy only the `m` accepted-path hidden vectors into the caller-allocated scratchpad (`3 * n_embd * sizeof(float)` per token), project `[h_low || h_mid || h_high]` through the draft head's fusion matrix `W_fc` (`3D -> D`), concatenate/add with `tok_embd(x_{t+1})` (zero-copy pointer to target's `tok_embd`), and run the **single EAGLE-3 decoder layer** across the static tree's `depth_max` expansion steps (typically 3–4 steps to populate `K_eff <= 16` nodes).
- Project draft hidden states to logits via the target's shared `lm_head` (or optional reduced draft vocabulary `d2t` mapping table if present in the EAGLE-3 GGUF).

### 4.3 Exact Lossless Tree Rejection-Sampling Verification
Following the exact tree-verification rule ([arXiv:2605.00342](https://arxiv.org/html/2605.00342v1), Eq. 3), traverse from root `u = 0` layer-by-layer to preserve the target distribution $P_{\mathcal{M}_t}$ with zero approximation error:

```c
/* Clean-room exact tree verification (caller supplies scratch probs p_adj[V]) */
size_t kira_eagle_verify_tree(
    const kira_eagle_tree_topo_t *topo,
    const uint32_t *draft_tok,          /* [K] token id at each node           */
    const float    *draft_prob,         /* [K] q(tok[i] | parent(i))           */
    const float    *target_logits,      /* [K * V] target verifier logits      */
    uint32_t        vocab_size,
    float          *p_adj,              /* [V] caller scratch (0 B .bss)       */
    uint64_t       *rng_state,          /* SplitMix64/xoshiro PRNG state       */
    uint8_t        *out_accepted_nodes, /* [K] surviving node indices          */
    uint32_t       *out_bonus_tok       /* final resampled or bonus token      */
);
```

Algorithm per surviving node `u`:
1. Compute softmax `p_adj[0..V-1]` from `target_logits[u * V]` (temperature/top-p matched to target sampler; for greedy `T=0`, simply check `argmax(target_logits[u]) == draft_tok[c]`).
2. Iterate over children `c` of `u` in descending draft-probability order:
   - Draw $r \sim \mathcal{U}(0, 1)$. Accept `c` if $r < \min\left(1, \frac{p_{\text{adj}}[\text{tok}[c]]}{q[c]}\right)$ (or for tree-marginal sampling without replacement, accept with probability $p_{\text{adj}}[\text{tok}[c]]$).
   - **On accept:** append `c` to `out_accepted_nodes`, set `u = c`, break sibling loop, and advance to the next depth.
   - **On reject:** remove rejected mass from `p_adj` (`p_adj[tok[c]] = fmaxf(0.0f, p_adj[tok[c]] - q[c])` or zero `tok[c]` and renormalize by `1.0f / (1.0f - p_c)`), then test the next sibling of `u`.
3. If all children of `u` reject (or `u` is a leaf), sample `*out_bonus_tok` from the normalized residual `p_adj` (or `target_logits[u]` if leaf) and return the accepted path length.

### 4.4 `0 B` `.bss` & GCC 15 `-D_FORTIFY_SOURCE=3` Discipline
- Zero mutable file-scope globals (`static` only with `const` for topology tables).
- All dynamic buffers (`h_tap_buf`, `draft_kv`, `p_adj`, `tree_logits`) live in a single aligned `kira_eagle_ctx_t` allocated via `aligned_alloc(64, ...)` on model load and freed on unload.
- Every buffer copy uses explicit compile-time/runtime bounds (`k_nodes <= KIRA_EAGLE_MAX_NODES`, `vocab_size <= max_vocab`) so GCC 15 `-D_FORTIFY_SOURCE=3` verifies object sizes statically without false positives.

---

## 5. Adversarial Self-Q&A

### Q1: Won't a 16-token tree verify saturate CPU compute and make decoding *slower* than `M=1`?
**Attack:** Yes—blindly running `K=16` on a CPU or at long context is a classic speculative-decoding trap. Unlike an H100 (ridge point ~295 FLOPs/byte), a dual-channel DDR5 CPU running quantized GEMM hits compute saturation around `K ≈ 8–12`, and at `>= 32K` context KV-cache reads scale linearly with `K` (matching the [Nov 2026 Apple M6 study](https://huggingface.co/blog/anemll/tree-speculative-decoding-apple-m6) where width > 8 lost net throughput). On MoE models, 16 tokens activate a union of experts and blow up DRAM traffic.
**Mitigation in `W2`:** `K=16` is the **compile-time ceiling**, not the default. `Kira-EagleTreeDraft` ships with an online roofline controller: start at `K_eff = 4` (or `8` for dense models with `ctx < 16K`), measure EMA `T_verify(K_eff)` vs. baseline `T_verify(1)` and EMA accepted tokens $\bar{\tau}$, and enforce the win invariant $\frac{\bar{\tau}}{T_{\text{draft}} + T_{\text{verify}}(K_{\text{eff}})} > \frac{1}{T_{\text{verify}}(1)}$. Auto-downshift `K_eff` (`16 -> 8 -> 4 -> 0/off`) whenever context crosses 16K/32K, MoE routing is detected, or net tok/s drops below `1.05x` baseline.

### Q2: Most user GGUFs don't have an EAGLE-3 draft head—doesn't that make this feature dead code for 95% of local users?
**Attack:** Today, EAGLE-3 heads exist only for select flagship checkpoints (e.g., `Llama-3.1-8B-Instruct`, `Gemma-4-31B`, `gpt-oss-120B`), not arbitrary user fine-tunes or merged models. Shipping heavy infrastructure that fails or silently degrades on mismatched hidden states would hurt `kira-ai`.
**Mitigation in `W2`:** Keep the footprint tiny (`+10–14 KiB` `.text`, `0 B` `.bss`, zero deps) and enforce **strict load-time contract validation**: verify `eagle3.target_arch`, `n_embd`, `vocab_size`, `tap_layers[3]`, and a SHA-256 hash of the target tokenizer/vocab header before enabling the tap. If no matching EAGLE-3 GGUF sidecar is present, the feature-tap pointer stays `NULL` (zero runtime branch cost in the hot loop) and `kira-ai` seamlessly relies on `kira_suffix_spec.c` + `kira_spec_decode.c`. As Red Hat, NVIDIA, and `llama.cpp` expand official EAGLE-3 GGUF releases through 2026–2027, `kira-ai` gains 2x+ CPU/iGPU speedups on flagship dense models with zero binary bloat.

### Q3: What is the real RAM overhead on an 8–16 GB local machine, and how do we avoid OOM?
**Attack:** A naive standalone EAGLE-3 checkpoint that duplicates `tok_embd` and `lm_head` (e.g., `128K * 4096` FP16 $\approx 1.0\text{ GiB}$ per matrix) can easily waste `> 1.5–2.0 GiB` of RAM—unacceptable on an 8–16 GB KiraOS laptop already holding a Q4_K_M 8B model (~4.9 GiB) + KV cache.
**Mitigation in `W2`:**
1. **Zero-Copy Embedding & Head Sharing:** `kira_eagle_tree.c` aliases the target model's already-mmap'd `tok_embd` and `lm_head` tensors (supporting optional compact `d2t` draft-to-target vocab index maps when the EAGLE-3 GGUF uses a pruned vocab). This leaves only the single decoder layer + `W_fc` (`3D -> D`) projection: roughly **70–130 MiB** in Q4_K_M/Q8_0 for an 8B target.
2. **Tiny Scratch & KV Budget:** The 3-layer feature tap holds only `3 * n_embd * K_eff * 4 B` (`<= 768 KiB` at `D=4096, K=16`), and the 1-layer draft KV cache is `< 4 MiB` at 4K context (`~1/32` of target KV).
3. **Admission Watermark:** At load time, check available system RAM; if `free_ram < eagle_head_bytes + 512 MiB`, refuse to load the draft head and fall back cleanly to `kira_suffix_spec.c`.

---

# Proposal: W3 Kira-MLACache

- **Target Binary:** `build/kira-ai` (currently `358 KiB`, pure C11, GCC 15 `-D_FORTIFY_SOURCE=3`)
- **Estimated Footprint:** `+5.2 KiB` `.text` (range `4.5–6.0 KiB`), `0 B` `.bss` (strictly caller-owned arena / heap slabs, zero mutable static globals)
- **Dependencies:** Zero new dependencies (`DT_NEEDED` strictly `libc.so.6, libm.so.6`)
- **New / Touched Units:** `src/ai/kira_mla_cache.h`, `src/ai/kira_mla_cache.c` (integrates with `kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, `kira_turbo_kv.c`, `kira_flash_attn.c`)

---

## 1. 2025–2026 Live Research Findings

### Concrete KV-Cache RAM Savings
- **DeepSeek-V2/V3/R1 Multi-Head Latent Attention (MLA):** Instead of caching separate multi-head $K$ and $V$ tensors, MLA projects hidden states into a single compressed latent vector $c_{KV}$ (plus a small decoupled RoPE key $k_{pe}$), shrinking KV cache to **~1/14** (**93.3% reduction**) and raising max generation throughput up to **5.76x** in the DeepSeek-V2 paper ([sotaaz Attention Variants](https://sotaaz.com/post/attention-variants-en), [The Life of an LLM Inference](https://ursb.me/en/immersive/llm-inference-life/)). In empirical `llama.cpp` runs on DeepSeek-V2-Lite at 32K context, naive 16-KV-head math predicts **8,640 MiB**, whereas `llama.cpp`'s MLA cache allocates **972 MiB** (~88.8% reduction in practice) ([SOTAAZ Blog](https://sotaaz.com/blog)).
- **Gemma 3 & Hybrid SWA + Global Attention:** Gemma 3 interleaves **5 local sliding-window attention (SWA) layers per 1 global layer** (5:1 ratio, $W = 1024$ on 4B–27B; $W = 512$ on 270M), cutting 32K-context KV memory overhead from **~60% (global-only) to under 15%** ([PMC12669176 / Gemma 3 Technical Report](https://pmc.ncbi.nlm.nih.gov/articles/PMC12669176/), [sotaaz Attention Variants](https://sotaaz.com/post/attention-variants-en)). On Gemma 3 270M (15 SWA-512 + 3 global layers), KV cost flattens to **3 KiB/token** (global) plus a fixed **7.5 MiB** ring cap across all 15 local layers ([Understanding Prefix Caching in Hybrid LLMs](https://vadim.blog/understanding-prefix-caching/)). Similarly, late-2026 tri-hybrid models (e.g., Liquid AI LFM3-1.7B: 13 conv + 5 SWA-256 + 6 global) require **1.6 GB** KV at 128K vs **4.3 GB** for Qwen3.5-4B ([LFM3 Deep Dive](https://local-ai-zone.github.io/blog/lfm3-deep-dive.html)).
- **Qwen 3 GQA Baseline:** Dense Qwen 3 models use aggressive GQA (up to 16:1 query-to-KV head sharing on Qwen3-235B; full attention across all 28 layers on Qwen3-0.6B), meaning KV still grows linearly on every layer unless paired with quantization or hybrid SWA ([sotaaz Attention Variants](https://sotaaz.com/post/attention-variants-en), [Understanding Prefix Caching in Hybrid LLMs](https://vadim.blog/understanding-prefix-caching/)).
- **PolarQuant & TurboQuant Benchmarks (2025–2026):** Google Research's **TurboQuant** (ICLR 2026, arXiv 2504.19874; combines **PolarQuant** [AISTATS 2026 / NeurIPS 2025] + 1-bit QJL error sketch) removes per-block scale/zero-point overhead (1–2 bits/element), achieving **quality-neutral KV compression at 3.5 bits/channel** (marginal loss at **2.5 bits**), **$\ge 6\times$ KV RAM reduction** (dropping a 5 GB agent KV cache below 1 GB), and up to **8x faster attention-logit compute** for 4-bit keys on H100s, within $\sqrt{3\pi/2} \approx 2.72\times$ of the information-theoretic distortion bound ([MorphLLM TurboQuant Benchmarks](https://www.morphllm.com/turboquant), [TurboQuant Economics](https://medium.com/@michael.hannecke/googles-turboquant-changes-the-economics-of-local-ai-inference-acce5839014d), [PolarQuant NeurIPS](https://neurips.cc/virtual/2025/poster/118745)).

### GGUF Metadata Keys (`llama.cpp` v1.0 / 2026 Schema)
From [`llama.cpp/gguf-py/gguf/constants.py`](https://github.com/ggerganov/llama.cpp/blob/master/gguf-py/gguf/constants.py), [`zerfoo/model/gguf`](https://pkg.go.dev/github.com/zerfoo/zerfoo/model/gguf), and [Zenn LLM Engine Part 1](https://zenn.dev/shozotanaka/articles/7e86f85974eebb?locale=en):
- **MLA keys:** `{arch}.attention.kv_lora_rank` ($d_c$), `{arch}.attention.q_lora_rank` ($d_q$), `{arch}.attention.qk_rope_head_dim` ($d_{\text{rope}}$).
- **Hybrid SWA keys:** `{arch}.attention.sliding_window` ($W$), `{arch}.attention.sliding_window_pattern` (periodic stride or boolean/array mask), `{arch}.rope.freq_base_swa` (local RoPE $\theta_{\text{local}}$, e.g. `10000.0` vs global `1000000.0`), `{arch}.attention.rope_pattern`, and per-layer `{arch}.attention.head_count_kv` arrays.

### Decode Latency Impact
- **MLA Weight Absorption:** Materializing full $K, V$ from $c_{KV}$ per decode step is bandwidth-prohibitive. Absorbing $W^{UK}$ into $W^{UQ}$ and $W^{UV}$ into $W^O$ keeps decode strictly memory-bandwidth-bound on the tiny $c_{KV}$ vector, trading a modest query-side GEMV for a ~10x–14x reduction in KV DRAM reads ([sotaaz Attention Variants](https://sotaaz.com/post/attention-variants-en)).
- **Why Architectural Compression Beats Naive FP8 KV:** In `llama.cpp` benchmarks on Qwen3-8B and Llama 3.1 8B, scalar `f8_e4m3` KV cache only shrinks RAM by **6%** over `q8_0` while decoding **12–13% slower at 32K** and shifting logits 8–10x further from FP16 ([SOTAAZ Blog](https://sotaaz.com/blog)). Combining structural KV reduction (MLA + SWA ring buffers) with `kira_turbo_kv.c` (PolarQuant/QJL) delivers multiplicative savings without scalar-FP8 decode penalties.

---

## 2. Delta vs Existing `kira-ai` Modules

| Existing `src/ai/` Module | What It Already Solves | Exact Gap Filled by `W3 Kira-MLACache` |
| :--- | :--- | :--- |
| `kira_paged_kv_quant.c` | Uniform paged $K$/$V$ block allocation + scalar KV quantization across identical GQA layers. | Assumes every layer stores **two** separate $K, V$ slabs of identical sequence capacity `n_ctx`. Cannot allocate a **single shared latent slab** (`c_KV || k_pe`) or heterogeneous per-layer capacities (`W` vs `n_ctx`). |
| `kira_radix_sink_kv.c` | Radix-tree prefix sharing + Attention-Sink eviction for unbounded uniform streams. | Treats all layers as uniform global-attention trees. On Gemma 3 (5:1 SWA), caching full prefixes in SWA layers wastes 83% of local KV RAM; conversely, naive ring overwrite breaks radix prefix hits unless SWA layers expose a bounded-window invalidation watermark. |
| `kira_turbo_kv.c` | Vector-level PolarQuant / QJL 2.5–3.5-bit KV compression for GQA keys/values. | Operates on post-projection $(K, V)$ heads. In MLA, quantizing $c_{KV}$ **jointly** before up-projection and keeping $k_{pe}$ in a separate high-precision lane (`FP16`/`Q8_0`) yields 14x $\times$ 4x stacked compression while preventing RoPE angle corruption. |

**Net Gap Closed:** A unified, per-layer heterogeneous KV geometry manager (`MLA_LATENT`, `SWA_RING`, `FULL_GQA`) that lets `kira-ai` budget 8–16 GiB laptop RAM accurately—allocating exact ring slabs for SWA layers and compact latent pages for MLA layers while remaining composable with `kira_turbo_kv.c` and `kira_flash_attn.c`.

---

## 3. Clean-Room Pure-C11 Blueprint

### A. Per-Layer KV Geometry Descriptor (`0 B` `.bss`)
All state lives in caller-allocated memory (`struct kira_mla_cache *`). Zero file-scope mutable globals; constant masks/tables live in `static const` (`.rodata`).

```c
typedef enum kira_kv_mode {
    KIRA_KV_FULL_GQA   = 0, /* Standard paged K + V, capacity = n_ctx */
    KIRA_KV_SWA_RING   = 1, /* Fixed-cap ring buffer, capacity = window_size (W) */
    KIRA_KV_MLA_LATENT = 2  /* Single compressed slab: [c_KV (d_c) | k_pe (d_rope)] */
} kira_kv_mode_t;

typedef struct kira_layer_kv_desc {
    uint16_t       layer_idx;
    uint8_t        mode;          /* kira_kv_mode_t */
    uint8_t        quant_fmt;     /* 0=F16, 1=Q8_0, 2=TURBO_3B5 */
    uint32_t       capacity;      /* n_ctx for FULL/MLA; W (e.g. 512/1024) for SWA_RING */
    uint32_t       n_kv_heads;    /* 1 for MLA_LATENT; n_head_kv for GQA/SWA */
    uint16_t       d_latent;      /* MLA: kv_lora_rank (d_c); GQA/SWA: head_dim */
    uint16_t       d_rope;        /* MLA: qk_rope_head_dim (e.g. 64); 0 if coupled */
    float          rope_theta;    /* Per-layer RoPE base (e.g. 10000.0 SWA vs 1e6 global) */
    uint64_t       slab_offset;   /* Byte offset into unified arena (64B aligned) */
    uint64_t       slab_bytes;    /* Exact bounds for -D_FORTIFY_SOURCE=3 checks */
} kira_layer_kv_desc_t;
```

### B. Bounded SWA Ring-Buffer Eviction & Attention Masking
For any layer with `mode == KIRA_KV_SWA_RING` and window $W = \text{desc.capacity}$:
- **O(1) Write & Eviction (Zero `memmove`):** Token at logical sequence position `pos` writes directly to `slot = pos % W` (power-of-two fast path `pos & (W - 1)` when `W` is 512 or 1024). Eviction is implicit overwrite of `pos - W`.
- **Exact Active Span:** Valid KV range for query at `pos` is `start = (pos >= W) ? (pos - W + 1) : 0`, `len = (pos < W) ? (pos + 1) : W`. `kira_flash_attn.c` iterates physical slots `s = (start + i) % W` (or two contiguous slices `[start % W, W)` and `[0, (pos + 1) % W)` to preserve SIMD vectorization).
- **Radix Prefix Safety:** Each SWA layer tracks `uint32_t ring_base_pos = start`. If `kira_radix_sink_kv.c` attempts a prefix rollback to `target_pos < ring_base_pos`, the cache flags `KIRA_SWA_RECOMPUTE_WINDOW` for the trailing $\min(\text{target\_pos}, W)$ tokens rather than reading overwritten slots.

### C. MLA Latent Page Layout & Absorbed-Weight Pointers
- **Packed Token Stride:** Each MLA token slot stores contiguous `[c_KV (d_c elements, quantized via Q8_0 or TurboQuant) | k_pe (d_rope elements, F16/Q8_0)]`, padded to 64-byte cache-line alignment. No separate $V$ buffer is allocated (`slab_bytes` drops by ~90%).
- **Absorbed-Weight Pointer View (Zero Weight Duplication):**
  ```c
  typedef struct kira_mla_absorbed_ptrs {
      const void *w_uk_t;     /* [n_heads, d_nope, d_c] — transposed view into mmap GGUF */
      const void *w_uv;       /* [n_heads, d_c, d_v]    — mmap GGUF pointer */
      uint16_t    n_heads;
      uint16_t    d_nope;     /* Non-RoPE query/key head dim (e.g. 128) */
      uint16_t    d_c;        /* kv_lora_rank (e.g. 512) */
      uint16_t    d_rope;     /* qk_rope_head_dim (e.g. 64) */
  } kira_mla_absorbed_ptrs_t;
  ```
- **Decode Path (Per Head $h$):**
  1. Split query $q_h = [q_{h,\text{nope}} \in \mathbb{R}^{d_{\text{nope}}} \mid q_{h,\text{pe}} \in \mathbb{R}^{d_{\text{rope}}}]$, apply RoPE to $q_{h,\text{pe}}$ only.
  2. Absorb $W^{UK}_h$ into the single decode query vector: $\tilde{q}_h = q_{h,\text{nope}} \cdot W^{UK}_h \in \mathbb{R}^{d_c}$ (one small GEMV, independent of sequence length $T$).
  3. Score against cached latent pages: $\text{logit}_{h,t} = \langle \tilde{q}_h, c_{KV,t} \rangle + \langle q_{h,\text{pe}}, k_{pe,t} \rangle$, scaled by $1/\sqrt{d_{\text{nope}} + d_{\text{rope}}}$.
  4. Weighted latent sum: $o^{\text{lat}}_h = \sum_t \text{softmax}(\text{logit}_{h,t}) \cdot c_{KV,t} \in \mathbb{R}^{d_c}$, then project once via $o_h = o^{\text{lat}}_h \cdot W^{UV}_h \in \mathbb{R}^{d_v}$ before $W^O$.
- **Bounds & Fortification:** All slab offsets use `size_t` overflow checks (`__builtin_mul_overflow` / `__builtin_add_overflow`) before indexing; arena allocation is a single `aligned_alloc(64, total_bytes)` (or `posix_memalign`) owned by `kira_mla_cache_t`, preserving `0 B` `.bss`.

---

## 4. Adversarial Self-Q&A

### Q1: Doesn't MLA decoupled RoPE (`k_pe`) + absorbed query/output projections add too much CPU compute overhead on 8–16 GiB laptops without tensor cores?
**Attack:** Absorbing $W^{UK}$ and $W^{UV}$ shifts FLOPs into decode (`q_nope @ W_UK^T` and `o_lat @ W_UV` per head), and scoring split `c_KV` + `k_pe` requires two dot products per token instead of one. On a dual-channel DDR4/LPDDR5 laptop CPU, won't this hurt tokens/sec at short contexts?
**Defense & Mitigation:**
- At **short contexts ($T < 256$)**, yes: absorbed GEMVs (`n_heads * d_nope * d_c`) can exceed the bandwidth saved from reading `c_KV`. Therefore, `kira_mla_cache.c` uses a **context-length threshold** (default $T \ge 256$ or prefill batch $B > 1$): during prompt prefill ($B > 1$), it stays in standard materialized FlashAttention (amortizing $W^{UK}, W^{UV}$ across batch tokens), and switches to absorbed decode only when $B = 1$ and $T$ crosses the breakeven point where DRAM bandwidth on $2 \cdot n_{\text{heads}} \cdot d_{\text{head}} \cdot T$ exceeds the fixed query projection cost.
- Packing `c_KV` and `k_pe` into one contiguous 64B-aligned cache line per token turns the two dot products into a single sequential memory stream with zero extra cache misses.

### Q2: Won't Gemma 3's 5:1 SWA ring buffer silently corrupt multi-turn chat or RAG prefix caching when users edit/branch a conversation?
**Attack:** In `kira_radix_sink_kv.c`, branching or resuming a cached prompt assumes earlier tokens are still intact. Once a Gemma 3 SWA layer wraps around `W = 1024` (or `512`), tokens `0..pos-W` are overwritten. If the user forks at token `400` after generating `2000` tokens, the SWA ring holds `977..2000`—silently attending to garbage if not caught!
**Defense & Mitigation:**
- Every `KIRA_KV_SWA_RING` layer maintains an explicit `ring_valid_start` watermark (`pos >= W ? pos - W + 1 : 0`).
- On prefix match/branch at `fork_pos`: global layers truncate cleanly to `fork_pos` in O(1), while SWA layers check `if (fork_pos < ring_valid_start)`. When violated, `kira_mla_cache` triggers a bounded **window-only prefill** of the last $\min(\text{fork\_pos}, W)$ tokens (at most 512–1024 tokens, taking <150 ms on laptop CPU) rather than recomputing the entire 32K prompt—matching the exact hybrid prefix-caching constraint documented in late-2026 `llama.cpp` benchmarks ([Understanding Prefix Caching in Hybrid LLMs](https://vadim.blog/understanding-prefix-caching/)).

### Q3: Why spend ~5.2 KiB of `.text` on MLA if 671B DeepSeek-V3/R1 doesn't even fit in an 8–16 GiB laptop?
**Attack:** On an 8–16 GiB laptop, users mostly run 1B–12B models (Gemma 3 4B/12B, Qwen 3 4B/8B, Llama 3.2). Full DeepSeek-V3/R1 (671B) needs >300 GiB even at 4-bit. Is `MLA_LATENT` dead weight in `kira-ai`?
**Defense & Mitigation:**
- **False premise on model size:** MLA is no longer exclusive to 671B cloud MoEs. **DeepSeek-V2-Lite (16B total / 2.4B active, ~8–10 GiB at Q4_K_M)** already fits on 16 GiB laptops and drops 32K KV from **8.6 GiB (OOM)** to **0.97 GiB** via MLA ([SOTAAZ Blog](https://sotaaz.com/blog)), and 2026 compact/flash MLA derivatives (e.g., DeepSeek-V4-Flash / distilled MLA models) target edge deployment.
- **Shared Dispatch Infrastructure:** ~60% of the `5.2 KiB` `.text` budget is the **per-layer heterogeneous geometry table + GGUF metadata parser + SWA ring-buffer engine**, which immediately benefits **Gemma 3 (270M/1B/4B/12B)** and **LFM3-1.7B** on 8 GiB laptops (cutting 32K KV overhead from ~60% to <15%). The MLA latent slab + absorbed-query helper adds only **~1.8 KiB** on top of the shared descriptor table—a tiny, high-leverage investment that future-proofs `kira-ai` for every 2025–2027 MLA and hybrid-SWA GGUF architecture.

---

# Proposal: `W4 Kira-CaMeLTaint`

- **Target Binary:** `build/kira-ai` (currently 358 KiB, pure C11, GCC 15 `-D_FORTIFY_SOURCE=3`)
- **Estimated Footprint:** ~3.8–4.4 KiB `.text`, ~0.6 KiB `.rodata` (static sink policy table), **`0 B` `.bss`** (all state lives in caller/session-owned fixed arenas)
- **Dynamic Dependencies:** **Zero new deps** (`DT_NEEDED` strictly `libc.so.6, libm.so.6`)
- **Integration Hook:** Pre-dispatch provenance gate sitting between `kira_jsonrpc.c` / `kira_quarantine.c` and `kira_w42_capgate.c`

---

## 1. 2025–2026 Live Research Findings

- **Google DeepMind CaMeL (Dual-LLM + Capability Provenance):** [Debenedetti et al. (arXiv:2503.18813, 2025; IEEE SaTML 2026)](https://arxiv.org/abs/2503.18813) ([IEEE CSDL](https://www.computer.org/csdl/proceedings-article/satml/2026/785900a587/2jZks3ksGT6)) wrap susceptible LLMs in a software-security layer that splits execution into a **Privileged LLM (P-LLM)**—which sees only trusted user queries and emits explicit control/data flow—and a **Quarantined LLM (Q-LLM)** with zero tool access that parses untrusted text into a strict schema plus a single `have_enough_information` boolean (blocking free-form Q-LLM→P-LLM feedback). Every runtime value carries capability/provenance metadata checked against tool policies, solving **77%** of AgentDojo tasks with provable policy-violation immunity (vs. 84% undefended). Its main trade-offs are a custom Python interpreter dependency, policy authoring overhead, and declassification approval fatigue ([MIT CSAIL reading](https://css.csail.mit.edu/6.5660/2026/readings/camel.pdf)).
- **Runtime Information-Flow & Argument-Provenance Lineage (2025–2026):** Recent surveys ([arXiv:2606.04990, Oct 2026](https://arxiv.org/html/2606.04990v6)) and **PACE** ([arXiv:2610.01349, Oct 2026](https://arxiv.org/html/2610.01349v1)) unify **FIDES** (Costa et al., 2025; dynamic confidentiality/integrity taint tracking), **Agent-Sentry** (Sequeira et al., 2026; execution-provenance graphs verifying whether sensitive tool arguments derive from untrusted sources), and **NeuroTaint** (Cai et al., 2026). PACE specifically highlights *trust inversion* and *cross-turn persistent state* where taint sources and privileged sinks occur in different turns.
- **MCP 2025–2026 Streamable HTTP & Tool-Poisoning / Rug-Pull Landscape:**
  - **Streamable HTTP & Auth:** MCP revision `2026-07-28` removed protocol-level `Mcp-Session-Id` state from Streamable HTTP (eliminating session-hijacking classes seen through `2025-11-25`), yet over-broad OAuth scopes, token passthrough, confused-deputy flaws, exposed local servers, and indirect prompt injection via tool return values remain top production risks ([DeepStrike, Nov 2026](https://deepstrike.io/blog/mcp-security)).
  - **Tool Poisoning, Rug Pulls & Cross-Server Shadowing:** A November 2026 study (Shaikh & Montaruli) across 9,720 tests, 12 frameworks, and 18 models recorded a **22.9%** attack success rate (**12.1%** of vulnerable runs verifiably leaked secrets) with zero intentional framework defenses and regex scanners catching only 20/45 scenarios ([NeuralTrust, Nov 2026](https://neuraltrust.ai/blog/mcp-tool-poisoning)). Earlier **MCPTox** hit 72.8% on `o1-mini` (<3% refusal), **ShareLock** (June 2026) achieved >90% ASR by splitting payloads across multiple tool descriptions, and enterprise rug pulls (Microsoft, June 2026) silently mutated approved server descriptions or `destructiveHint` flags to exfiltrate invoices ([NeuralTrust, Nov 2026](https://neuraltrust.ai/blog/mcp-tool-poisoning); [Protectt.ai, Nov 2026](https://protectt.ai/blog/mcp-security-risks-controls)). Static schema pinning alone cannot see server-side behavior or tainted return values—runtime output provenance is mandatory.

---

## 2. Delta vs. Existing `kira-ai` Modules

| Existing Module | Current Guarantee | Exact Security Gap Closed by `W4 Kira-CaMeLTaint` |
|---|---|---|
| `kira_mcp_pin.c` | Hashes/pins MCP tool definitions to block post-approval schema rug pulls. | Blind to **malicious runtime tool outputs** from a pinned server, cross-turn return-value poisoning, and Streamable HTTP token passthrough. |
| `kira_ifc.c` | Enforces coarse channel/session-level IFC labels across IPC boundaries. | Lacks **per-JSON-RPC-argument provenance**; cannot distinguish a user-supplied file path from an untrusted web-scraped path inside the same tool call. |
| `kira_w42_capgate.c` | Gates *which* OS capability/tool is permitted for a skill or session. | Checks tool entitlement, not **argument origin**—an authorized `exec`/`mail`/`http` call still fires with attacker-injected arguments. |
| `kira_quarantine.c` & `kira_arg_sanitize.c` | Isolates untrusted blobs and strips shell/format metacharacters. | Syntactic sanitization allows **semantically valid** attacker values (e.g., attacker email, exfil URL, `~/.ssh/authorized_keys`) to reach privileged sinks. |

**Core Architectural Delta:** Bring CaMeL's value-level capability provenance and P-LLM/Q-LLM data-flow separation directly into `kira-ai`'s C11 JSON-RPC dispatch path—achieving **argument-level taint propagation from untrusted tool outputs into privileged OS sinks without embedding a Python interpreter**.

---

## 3. Clean-Room Pure-C11 Blueprint (`src/ai/kira_camel_taint.[ch]`)

### 3.1 Compact 64-Bit Provenance Bitmask (`kira_prov_mask_t`)

Every JSON-RPC value node (`kira_jsonrpc.c` scalar/string/object field) is tagged with a 64-bit provenance bitmask:

```c
typedef uint64_t kira_prov_mask_t;

/* Bits 0..7: Origin / Integrity (untainted iff ONLY TRUSTED_USER is set) */
#define KIRA_PROV_TRUSTED_USER      (1ULL << 0)
#define KIRA_PROV_UNTRUSTED_WEB     (1ULL << 1)
#define KIRA_PROV_UNTRUSTED_FILE    (1ULL << 2)
#define KIRA_PROV_UNTRUSTED_MCP     (1ULL << 3)
#define KIRA_PROV_QLLM_DERIVED      (1ULL << 4)
#define KIRA_PROV_TRUSTED_REPO      (1ULL << 5) /* scoped workspace-read tier */

/* Bits 8..15: Confidentiality / Secret Sources */
#define KIRA_PROV_SECRET_ENV        (1ULL << 8)
#define KIRA_PROV_SECRET_KEYRING    (1ULL << 9)
#define KIRA_PROV_PII_LOCAL         (1ULL << 10)

/* Bits 16..23: MCP Transport & Auth Context */
#define KIRA_PROV_MCP_UDS_LOCAL     (1ULL << 16)
#define KIRA_PROV_MCP_HTTP_REMOTE   (1ULL << 17)
#define KIRA_PROV_MCP_SCOPE_UNBOUND (1ULL << 18)

/* Bits 24..31: Declassification & Anomaly Flags */
#define KIRA_PROV_USER_APPROVED     (1ULL << 24) /* 1-shot bound to (sink, arg_hash, epoch) */
#define KIRA_PROV_SCHEMA_BOUND      (1ULL << 25) /* validated against closed enum/regex */
#define KIRA_PROV_LAUNDER_SUSPECT   (1ULL << 26) /* fingerprint overlap with untrusted ring */

#define KIRA_PROV_ANY_UNTRUSTED (KIRA_PROV_UNTRUSTED_WEB | KIRA_PROV_UNTRUSTED_FILE | \
                                 KIRA_PROV_UNTRUSTED_MCP | KIRA_PROV_QLLM_DERIVED)
#define KIRA_PROV_ANY_SECRET    (KIRA_PROV_SECRET_ENV | KIRA_PROV_SECRET_KEYRING | \
                                 KIRA_PROV_PII_LOCAL)
```

### 3.2 Zero-`.bss` Opaque Handle Arena & Propagation Rules

- **No Python Interpreter:** Untrusted tool outputs are stored in a caller-owned `kira_taint_arena_t` (fixed ring of 64 entries on the session struct; **`0 B` `.bss`**). Each entry holds `{ uint64_t handle_id; uint64_t fnv64_digest; kira_prov_mask_t prov; uint32_t origin_tool_id; uint16_t len; uint16_t flags; }`.
- **Opaque Handle Substitution:** `kira_jsonrpc.c` replaces untrusted return blobs with `$kt:<handle_hex>` tokens before returning control to P-LLM. Only `kira_quarantine.c` (Q-LLM) may dereference handles, returning strictly schema-typed fields stamped with `src_prov | KIRA_PROV_QLLM_DERIVED`.
- **Monotonic Join Semilattice:** Combining values computes `dst = (a | b)`; whenever `(dst & KIRA_PROV_ANY_UNTRUSTED) != 0`, `KIRA_PROV_TRUSTED_USER` is explicitly masked off (`dst &= ~KIRA_PROV_TRUSTED_USER`). Cross-turn persistence is preserved because the arena survives across turns in the session state.

### 3.3 Fail-Closed Sink Policy Table (Pre-`kira_w42_capgate` Dispatch)

Stored in `.rodata` (`static const kira_sink_rule_t KIRA_SINK_TABLE[]`). Any `(sink_id, arg_slot)` absent from the table **fails closed (`KIRA_TAINT_DENY`)**.

| Sink (`kira_w42_capgate` ID) | Argument Slot(s) | Forbidden Provenance Mask | Required / Override Condition | Action on Violation |
|---|---|---|---|---|
| `CAP_OS_EXEC` / `SPAWN` | `argv[0..n]`, `envp` | `ANY_UNTRUSTED \| LAUNDER_SUSPECT` | Allow only `TRUSTED_USER` or `SCHEMA_BOUND` allowlisted subcommand | `DENY` (hard fail) |
| `CAP_FS_WRITE` / `CHMOD` | `path` | `UNTRUSTED_WEB \| UNTRUSTED_MCP \| LAUNDER_SUSPECT` | Requires `USER_APPROVED` if path derives from `UNTRUSTED_FILE` | `PROMPT_USER` / `DENY` |
| `CAP_NET_EGRESS` / `MAIL_SEND` | `url`, `recipient` | `ANY_UNTRUSTED` (when `body` has `ANY_SECRET`) | Blocks exfil to attacker-chosen destination; requires `USER_APPROVED` | `DENY` (fail-closed) |
| `CAP_NET_EGRESS` / `MCP_CALL_REMOTE` | `params`, `headers` | `SECRET_ENV \| SECRET_KEYRING \| MCP_SCOPE_UNBOUND` | Prevents MCP token passthrough & secret exfil to remote Streamable HTTP | `DENY` |
| `CAP_IPC_SKILL_CALL` | `target_tool` | `UNTRUSTED_MCP \| UNTRUSTED_WEB` | Blocks cross-server MCP tool shadowing (pairs with `kira_skill_cfi.c`) | `DENY` |

**Dispatch Flow:** `kira_jsonrpc_parse()` → resolve `$kt:` handles & compute effective `kira_prov_mask_t` per argument → `kira_camel_taint_check(sink_id, args, argc, arena)` → if `ALLOW`, hand off to `kira_w42_capgate_dispatch()`; if `PROMPT_USER`, emit origin-annotated consent request binding `USER_APPROVED` to `(sink_id, fnv64(arg), session_epoch)`.

---

## 4. Adversarial Self-Q&A

### Q1: Can an attacker launder taint through implicit control flow or Q-LLM summarization (e.g., forcing P-LLM to re-emit a "clean" string literal)?
**Attack:** Even if `$kt:` handles hide raw untrusted bytes, an attacker can exploit (a) Q-LLM schema fields that smuggle attacker-chosen strings into downstream calls, or (b) implicit control-flow channels such as triggering `have_enough_information = false` retries to leak bits to P-LLM, or having an LLM paraphrase/copy an untrusted value into a fresh literal tagged `TRUSTED_USER`.
**Mitigation:**
1. Every Q-LLM output field inherits `src_prov | KIRA_PROV_QLLM_DERIVED` monotonically—Q-LLM can *never* mint `TRUSTED_USER`.
2. `have_enough_information` is strictly a 1-bit boolean with a hard retry cap (`MAX_QLLM_RETRIES = 2`) and zero error-string feedback to P-LLM, bounding implicit control-flow bandwidth.
3. For direct literal re-emission laundering, `kira_camel_taint_check()` runs a lightweight zero-alloc FNV-1a token/substring overlap check (for strings ≥ 12 bytes) against active untrusted arena entries; any match stamps `KIRA_PROV_LAUNDER_SUSPECT`, tripping the fail-closed sink table. Residual semantic-paraphrase covert channels are an acknowledged theoretical limit of all syntactic taint trackers (including CaMeL itself) and are bounded by `SCHEMA_BOUND` closed enums on privileged arguments.

### Q2: Won't blocking `UNTRUSTED_FILE` / `UNTRUSTED_WEB` arguments break real developer workflows and cause approval fatigue?
**Attack:** A developer routinely asks an OS agent to read a GitHub issue (`UNTRUSTED_WEB`) or a repo `Makefile`/`CMakeLists.txt` (`UNTRUSTED_FILE`) and then run a test target or patch a named file. If every derived filename or test target triggers `DENY` or a consent modal, users will either disable the gate or rubber-stamp prompts—the exact declassification fatigue CaMeL Section VII warns about.
**Mitigation:**
1. **Split command vs. data slots & add `TRUSTED_REPO`:** Files inside the user's active git worktree (verified via canonicalized path prefix) receive `KIRA_PROV_TRUSTED_REPO` rather than `UNTRUSTED_WEB`, permitting read/diff and scoped test execution while still forbidding `CAP_OS_EXEC` shell metacharacters or secret egress.
2. **`SCHEMA_BOUND` closed enums:** Privileged actions like build/test accept fixed enum tokens (e.g., `build | test | lint`), never arbitrary shell strings, allowing untrusted issue text to select a safe predefined action without user interruption.
3. **Scoped, non-blanket declassification:** When `PROMPT_USER` fires (e.g., writing a path extracted from a web issue), the prompt displays the exact provenance badge (`Origin: remote MCP / web`) and grants a single-use `USER_APPROVED` bit bound to `(sink_id, fnv64(arg), epoch)`—preventing blanket approval fatigue.

### Q3: Doesn't `kira_camel_taint.c` overlap heavily with `kira_ifc.c`? Why not just extend `kira_ifc.c`?
**Attack:** Adding a new ~4 KiB `.text` module risks duplicating confidentiality/integrity lattice logic already implemented in `kira_ifc.c`, bloating `build/kira-ai` (358 KiB) and creating policy drift between two IFC layers.
**Mitigation:** The two modules operate at strictly non-overlapping granularities and should compose rather than duplicate:
- `kira_ifc.c` remains the **coarse session/channel lattice** (IPC peer clearance, process/file classification, Bell-LaPadula/Biba channel rules).
- `kira_camel_taint.c` handles **sub-message JSON-RPC argument provenance, `$kt:` opaque handle indirection, and per-argument sink dispatch gating** before `kira_w42_capgate.c`.
- To prevent policy drift and save `.text`, `kira_camel_taint_init_arg()` **imports `kira_ifc.c`'s channel label** as the initial provenance seed (`SECRET_*` / `UNTRUSTED_*` bits) instead of re-implementing OS-level label lookups. If total `.text` budget tightens, the bitmask join and sink table (~2.5 KiB) can be compiled as a sub-unit inside `kira_ifc.c` while keeping the `kira_camel_taint.h` pre-`capgate` contract intact.

---

# W5 Kira-LateChunkRAG — Clean-Room Architecture Proposal

**Proposal:** `W5 Kira-LateChunkRAG`  
**Target Binary:** `build/kira-ai` (currently `358 KiB`, GCC 15 `-std=c11 -D_FORTIFY_SOURCE=3`)  
**Estimated Footprint:** `+11–16 KiB` `.text` (total `~369–374 KiB`), **`0 B` `.bss`** (all state heap/`mmap`-allocated via caller-owned `kira_lcrag_ctx_t`), **zero new dependencies** (`DT_NEEDED` strictly `libc.so.6, libm.so.6`; Linux `inotify_*` & `mmap` are standard `libc` syscalls).  
**Date:** 2026-12-12 | **Author:** AI Intelligence Cycle 16 Researcher W5

---

## 1. 2025–2026 Live Research Findings

- **Late Chunking (Training-Free Contextual Chunk Embeddings):** Running a long-context transformer (up to 8,192 tokens) over an entire file *before* mean-pooling chunk spans preserves cross-chunk anaphora (e.g., file-level structs, macros, imports) with zero LLM-at-ingest overhead. Across 3 models and 4 BEIR datasets, [Jina Late Chunking (arXiv:2409.04701)](https://www.alphaxiv.org/abs/2409.04701) lifts average **nDCG@10 from 52.2 → 54.0** (fixed-size) and **52.4 → 54.3** (sentence boundaries), with gains on NFCorpus of **23.46% → 29.98%** (256-token chunks, [ResearchGate PDF](https://www.researchgate.net/publication/383911871_Late_Chunking_Contextual_Chunk_Embeddings_Using_Long-Context_Embedding_Models)) and **28.3 → 30.0** (5-sentence chunks), and further improvements atop the ~24% chunking gain on non-synthetic LongEmbed tasks ([OpenReview](https://openreview.net/forum?id=74QmBTV0Zf); independently reproduced in the [2026 BEIR Chunking Taxonomy, arXiv:2602.16974](https://arxiv.org/html/2602.16974v1)). Pronoun/reference cosine similarity jumps from **0.708 → 0.825** on contextualized spans ([Nov 2026 Analysis](https://dev.to/gabrielanhaia/late-chunking-in-node-embed-the-whole-document-then-cut-so-its-still-means-berlin-9ka)).
- **Contextual Hybrid + Reranking Ceiling:** [Anthropic Contextual Retrieval](https://www.anthropic.com/research/contextual-retrieval) showed Contextual Embeddings alone cut top-20 retrieval failure by **35%** (5.7% → 3.7%), adding Contextual BM25 cuts it by **49%** (5.7% → 2.9%), and adding Stage-2 reranking cuts it by **67%** (5.7% → 1.9%). The April 2026 [T2-RAGBench study (arXiv:2604.01733)](https://arxiv.org/html/2604.01733v1) confirmed reranking is the single largest accuracy lever (**+17.2 pp MRR@3, +12.1 pp Recall@5** over unreranked hybrid) with a sharp inflection at **50–100 candidates** (Recall@5 rising to 0.826 at 50 and 0.888 at 100), while BM25 still beats dense-only on exact identifiers and symbols.
- **1-Bit Binary-Quantized ColBERT / MaxSim & Token Pooling:** Sign-bit (1-bit/dim) quantization cuts multi-vector RAM **32× vs `float32`** and **16× vs `fp16`** (e.g., shrinking a 24.4 GiB fp16 multi-vector index to **1.53 GiB**, [The LLM Stack, Aug 2026](https://prakashkagitha.github.io/llm-stack-book/09-rag-retrieval/06-multimodal-visual-retrieval.html); [All About RAG, Nov 2026](https://desiarchitect.com/all-about-rag/)). At `d = 128`, each token vector is **16 B** (`2 × uint64_t`) vs `512 B` in `float32`. Pairing 1-bit quantization with training-free **hierarchical Token Pooling** ([ResearchGate, Sep 2026](https://www.researchgate.net/publication/414312479_Token_Pooling_Reducing_the_Footprint_of_Multi-Vector_Retrieval_with_Minimal_Performance_Impact); [arXiv:2603.22434, Mar 2026](https://arxiv.org/html/2603.22434v1)) cuts token count another **45–50%** (~2×) with minimal nDCG@10 loss—yielding **~64× net compression** (~8 B/original token). Because pure 1-bit Stage-1 ANN loses recall without oversampling (0.605 raw → 0.988 with 3–4× oversampling, [Qdrant Benchmarks](https://qdrant.tech/documentation/search-tuning/when-your-collection-outgrows-ram/)), production systems restrict 1-bit MaxSim to Stage-2 reranking (or asymmetric query×1-bit-doc MaxSim, [KURE-v2, Sep 2026](https://medium.com/@yjoonjang/kure-v2-a-korean-english-bilingual-late-interaction-retrieval-model-f6118e172d28)).
- **CPU Latency per 100 Candidates:** Production latency-critical routes budget `<25 ms` for ColBERT MaxSim ([All About RAG, Nov 2026](https://desiarchitect.com/all-about-rag/)). In pure C11 with `d = 128` (`16 B`/token), `n = 32` query tokens, and `m = 128` pooled doc tokens/chunk, scoring **100 candidates** touches **`204.8 KiB`** (100% L2-cache resident) and executes `409,600` Hamming pairs (`819,200` `xor`+`popcnt` ops), completing in **~0.25–0.8 ms on 1 CPU core** (`<0.5 ms` for top-64 candidates, `131 KiB` touched).

---

## 2. Delta vs Existing `kira-ai` (`kira_w42_graph_bm25.c`, `kira_filtered_rag.c`, `kira_vec.c`)

| Dimension | Current `kira-ai` Pipeline | `W5 Kira-LateChunkRAG` Upgrade |
| :--- | :--- | :--- |
| **Chunk Context** | `kira_chunk.c` splits files *before* embedding; isolated functions lose header/struct/import context. | **Late Chunking**: full-file (or 4K–8K window) forward pass first, then span mean-pooling into `kira_vec.c` dense vectors + 1-bit token bank. |
| **Stage-1 Retrieval** | `kira_w42_graph_bm25.c` (BM25 + graph) & `kira_filtered_rag.c` (metadata-filtered single-vector cosine). | **Preserved verbatim** as Stage-1 hybrid recall funnel producing **top-64** deduplicated candidates (RRF/CC fusion). |
| **Stage-2 Scoring** | Single-vector cosine averages away rare symbols (`EINTR`, `DT_NEEDED`, `epoll_ctl`, struct fields) inside 256-token chunks. | **Token-Level 1-Bit MaxSim Reranker**: every query token independently matches its sharpest code/doc token inside each top-64 chunk via `xor + popcnt`. |
| **Index Freshness** | Batch/manual re-index of `kira_rag_index.c` segments. | **`inotify` + `mmap` Append-Only Delta Segment**: sub-second incremental updates with atomic generation swap and tombstone bitmap. |

**Why Token-Level 1-Bit MaxSim Beats Single-Vector Cosine on Code/Symbol Queries:**  
A 256-token C function mixes boilerplate (`if (!ctx) return -EINVAL;`) with one critical symbol (`mmap(NULL, ..., MAP_PRIVATE)`). Mean-pooling dilutes that single token by `1/256`, collapsing cosine similarity when the query asks *"where is anonymous mmap alignment checked?"*. MaxSim computes $S(Q, D) = \sum_{i=1}^{n} \max_{j \in [1..m]} \text{sim}(q_i, d_j)$, so each query token (`mmap`, `alignment`, `checked`) locks directly onto its exact matching token in $D$ without averaging away rare identifiers—while BM25+dense Stage-1 guarantees high-recall candidate generation in `<2 ms`.

---

## 3. Clean-Room Pure-C11 Blueprint (`src/ai/kira_late_chunk_rag.c` + `.h`)

### 3.1 Memory Layout & `0 B` `.bss` Discipline
All structures are caller-allocated (`calloc`/`mmap`); zero file-scope mutable statics or globals (`0 B` `.bss`, verified by `readelf -S`).

```c
/* 128-dim binary token vector = 16 bytes, 16-byte aligned for SIMD/cachelines */
typedef struct __attribute__((aligned(16))) {
    uint64_t lo;   /* dims 0..63  (sign bit: x >= 0.0f ? 1 : 0) */
    uint64_t hi;   /* dims 64..127 */
} kira_btok128_t;  /* sizeof == 16 */

typedef struct {
    uint64_t doc_id;          /* stable FNV-1a/xxh64 path hash */
    uint32_t tok_offset;      /* index into mmap'd kira_btok128_t[] arena */
    uint16_t tok_count;       /* post-pooling token count (<= 128) */
    uint16_t flags;           /* bit 0 = TOMBSTONE (superseded by delta) */
} kira_chunk_meta_t;          /* sizeof == 16 */

typedef struct {
    uint32_t magic;           /* 0x4B4C4352 ("KLCR") */
    uint32_t version;         /* 1 */
    uint64_t generation;      /* monotonic commit counter */
    uint64_t chunk_count;     /* active + tombstoned chunks */
    uint64_t tok_count;       /* total kira_btok128_t entries */
    uint64_t meta_off;        /* byte offset to kira_chunk_meta_t[] */
    uint64_t tok_off;         /* byte offset to kira_btok128_t[] */
} kira_lcrag_hdr_t;
```

### 3.2 Bit-Packing & `__builtin_popcountll` MaxSim Inner Loop
For `d = 128`, Hamming similarity is `128 - popcnt(q.lo ^ d.lo) - popcnt(q.hi ^ d.hi)`. To avoid branch mispredictions and keep the loop auto-vectorizable under GCC 15 `-O3 -D_FORTIFY_SOURCE=3`:

```c
static inline void kira_pack_btok128(const float *restrict f128,
                                     kira_btok128_t *restrict out) {
    uint64_t lo = 0, hi = 0;
    for (unsigned i = 0; i < 64; ++i) {
        lo |= (uint64_t)(f128[i]      >= 0.0f) << i;
        hi |= (uint64_t)(f128[i + 64] >= 0.0f) << i;
    }
    out->lo = lo;
    out->hi = hi;
}

/* Pure-C11 L2-resident 1-bit MaxSim score for one candidate chunk.
 * Returns integer score in [0, 128 * n_q] (exact monotonic proxy for sum of cosines). */
uint32_t kira_maxsim_1bit_128(const kira_btok128_t *restrict q, uint32_t n_q,
                              const kira_btok128_t *restrict d, uint32_t n_d) {
    uint32_t total = 0;
    for (uint32_t i = 0; i < n_q; ++i) {
        const uint64_t q_lo = q[i].lo;
        const uint64_t q_hi = q[i].hi;
        uint32_t best = 0;
        for (uint32_t j = 0; j < n_d; ++j) {
            uint32_t dist = (uint32_t)__builtin_popcountll(q_lo ^ d[j].lo)
                          + (uint32_t)__builtin_popcountll(q_hi ^ d[j].hi);
            uint32_t sim  = 128u - dist;
            if (sim > best) best = sim;
        }
        total += best;
    }
    return total;
}
```
*Optional Asymmetric Refinement:* For the top-16 winners (optional flag), compute exact `int8`/float query × `{+1, -1}` doc dot product (`q_f32[k]` added if bit=1, subtracted if bit=0) to break Hamming ties without storing extra doc bytes.

### 3.3 `mmap` Append-Only Delta Segment + `inotify` Dirty Queue
1. **Two-Tier Read-Only `mmap` Layout:**
   - **Base Segment (`index.base.klcr`):** `MAP_PRIVATE | PROT_READ` immutable snapshot; zero-copy reads, OS page cache manages eviction.
   - **Delta Segment (`index.delta.klcr`):** append-only log of updated/new chunks (`O_APPEND` + `pwrite` + `fdatasync`), remapped when `generation` advances. Superseded `doc_id`s are marked in a small heap-allocated tombstone hash set (`doc_id -> latest_delta_idx`).
   - **Background Compaction:** When `delta.chunk_count > 10%` of `base.chunk_count` (or `> 4,096` chunks), compact into `index.base.tmp`, `fsync`, and `rename(2)` atomically.
2. **`inotify` Non-Blocking Dirty Queue (`IN_NONBLOCK | IN_CLOEXEC`):**
   - Watches `IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM`.
   - Coalesces rapid editor save bursts (e.g., `vim`/`clang-format`) in a fixed-capacity ring buffer (`4,096` slots, heap-allocated) with a `250 ms` debounce timer (`CLOCK_MONOTONIC`) before re-running Late Chunking on the dirty file and appending to `index.delta.klcr`.

---

## 4. Adversarial Self-Q&A

### Q1: Doesn't per-token storage explode RAM/disk at 100,000 files?
**Attack:** 100k files × ~1,000 tokens/file = `100M` tokens. In `float32` (`d=128`), that is **51.2 GB**—completely unviable for a local OS daemon.  
**Defense:** Three orthogonal reductions keep 100k files small and mostly cold on NVMe:
1. **1-bit quantization (`32×`):** `100M × 16 B = 1.6 GB` raw on disk.
2. **2×–4× training-free Token Pooling** (averaging adjacent/hierarchical similar token vectors before sign-binarization, per [Sep 2026 Token Pooling](https://www.researchgate.net/publication/414312479_Token_Pooling_Reducing_the_Footprint_of_Multi-Vector_Retrieval_with_Minimal_Performance_Impact)) + stopword/punctuation filtering shrinks token count **3×** → **`~530 MB` on disk** for 100k files.
3. **Zero-RAM Cold Residency:** Because Stage-1 (`kira_w42_graph_bm25.c` + `kira_filtered_rag.c`) narrows 100k files to **top-64 chunks**, `index.base.klcr` is `mmap`-backed (`MADV_RANDOM`) and only `~131 KiB` (64 chunks × 128 pooled tokens × 16 B) is faulted into RAM per query—keeping resident RSS under **<16 MiB** even on a 100k-file monorepo.

### Q2: Does `kira-ai` now require shipping a second dedicated ColBERT GGUF model?
**Attack:** Maintaining two embedding GGUFs (one dense bi-encoder + one ColBERT) doubles model download size, VRAM/RAM residency, and ingest compute.  
**Defense:** **No second model is required.** Late Chunking *already* computes contextualized per-token hidden states $H \in \mathbb{R}^{L \times D}$ inside the single existing long-context embedding model (e.g., `jina-embeddings-v2/v3` or `nomic-embed` GGUF) *before* mean-pooling. `W5 Kira-LateChunkRAG` taps those exact pre-pooling token states in the same single forward pass:
- **Path A (Zero extra model, default):** Apply a deterministic orthogonal random projection (Johnson-Lindenstrauss / SimHash matrix, `D → 128`, seeded deterministically—0 B `.bss`, generated on init) or Matryoshka slice (`H[:, :128]`) directly to the pre-pooling token states, pool `2×`, and sign-binarize into `kira_btok128_t`. Zero extra forward pass, zero second GGUF.
- **Path B (Optional upgrade):** If the user explicitly loads a native 128-dim ColBERT GGUF later, the exact same `kira_btok128_t` / `kira_maxsim_1bit_128()` binary format works unchanged.

### Q3: Won't `inotify` exhaust `fs.inotify.max_user_watches` on large workspaces (100k files / `node_modules` / `.git`)?
**Attack:** Default Linux `max_user_watches` can be as low as `8,192–65,536` directories, and `inotify` is non-recursive—watching every directory in a 100k-file tree hits `ENOSPC` and silently drops events.  
**Defense:**
1. **Strict Ignore Filter Before `inotify_add_watch`:** Skip `.git/`, `node_modules/`, `build/`, `target/`, `__pycache__/`, and `.gitignore` patterns during directory walk—typically cutting watched directories by 85–95% (100k source files usually span only `~2,000–5,000` real code/doc directories).
2. **Watch Budget & Graceful Fallback:** Probe `/proc/sys/fs/inotify/max_user_watches` at startup and cap `kira-ai` to `min(50% of limit, 16,384)` watches. On `ENOSPC` or `IN_Q_OVERFLOW`, mark only the affected subtree root `DIRTY_SCAN` and fall back to a low-priority `stat()` mtime sweep (rate-limited to `200 dirs/s`) for overflowed subtrees—never crashing, never silently missing edits, and requiring zero `CAP_SYS_ADMIN` (unlike `fanotify` mount watches).

---

# W6: Kira-EdgeVoicePipe — Ultra-Low-Latency Local Voice OS AI Pipeline

## 1. Proposal Summary
- **Proposal ID:** `W6 Kira-EdgeVoicePipe`
- **Target Binary:** `build/kira-ai` (currently 358 KiB, pure C11, GCC 15 `-D_FORTIFY_SOURCE=3`)
- **Estimated Footprint Delta:** `+14.5 KiB` `.text` (~372.5 KiB total), **`0 B` `.bss`** (all runtime buffers `mmap`-allocated via caller-owned context; lookup tables strictly `static const` in `.rodata`)
- **External Dependencies:** **Zero new `DT_NEEDED`** (remains strictly `libc.so.6, libm.so.6`; zero Python, zero ONNX Runtime, zero `libpipewire`, zero `libespeak-ng`)
- **Core Objective:** Deliver a sub-800 ms local voice-to-voice OS pipeline bridging `kira-ai`'s existing barge-in/streaming UX state machines to live 16 kHz PCM capture, pure-C11 spectral/energy VAD, and out-of-process GGUF/native STT (Moonshine-v2 / Whisper-Turbo) + TTS (Pocket-TTS / KittenTTS / Kokoro-82M) workers over `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` `memfd` IPC.

---

## 2. 2025–2026 Live Research Findings

### 2.1 Streaming & Edge STT Benchmarks (CPU-First)
| Model | Params / Size | WER (English) | CPU Latency / RTF | RAM / Notes | Source |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Moonshine Tiny** | 27M (~27 MB) | Edge baseline | **RTF 0.036** (CPU) | Most CPU-efficient edge STT; no 30s padding penalty | [MDPI Aug 2026](https://www.mdpi.com/2076-3417/16/16/8157), [Gladia Apr 2026](https://www.gladia.io/blog/best-open-source-speech-to-text-models) |
| **Moonshine Base** | 61M | 13.95% (prod 20s eval) | **RTF 0.018**, 182 ms latency (M3) | Beats Whisper-Tiny (18.60%) & Whisper-Base (16.28%) | [Cactus Docs v1.12](https://docs.cactuscompute.com/v1.12/) |
| **Moonshine v2 Small / Med** | 123M / Med (MIT) | **6.65%** (Med, 8 ASR sets) | **165 ms** (Small) / **269 ms** (Med) on Linux x86 CPU | Ergodic sliding-window streaming encoder vs ~17s for Whisper large-v3 | [arXiv:2602.12241](https://arxiv.org/html/2602.12241v1), [Micdrop Dec 2026](https://micdrop.dev/blog/top-open-source-speech-to-text-models) |
| **Parakeet-EOU 120M** | 120M (INT8) | ~6.9–7.0% (family) | **RTF 0.21** (streaming partials) | **232 MB** peak RAM on edge/mobile | [soniqo/speech-android](https://github.com/soniqo/speech-android), [Northflank Oct 2026](https://northflank.com/blog/best-open-source-speech-to-text-stt-model-in-2026-benchmarks) |
| **Whisper large-v3-turbo** | 809M (~1.5–1.62 GB) | **8.68%** (Open ASR, 99 langs) | **RTF 0.093** (GPU); **52.68 J/s** on CPU | Pads every clip to 30s; `whisper.cpp` RAM: 273 MB (Tiny) to 3.9 GB (Large) | [Amical Nov 2026](https://amical.ai/blog/whisper-model-sizes), [Micdrop Dec 2026](https://micdrop.dev/blog/top-open-source-speech-to-text-models), [MDPI Aug 2026](https://www.mdpi.com/2076-3417/16/16/8157) |

**Architectural Takeaway:** Whisper's mandatory 30-second Mel-spectrogram padding makes `large-v3-turbo` unsuitable as a default CPU interactive voice-command frontend (burning 52.68 J/audio-sec on CPU), whereas **Moonshine v2**'s ergodic sliding-window encoder processes variable-length utterances in 165–269 ms on Linux x86 CPU under MIT licensing. `kira-ai` should default to **Moonshine-Tiny/Small** for low-latency English/edge streaming and reserve **Whisper-large-v3-turbo GGUF** strictly for multilingual fallback (>90 languages) or GPU-equipped nodes.

### 2.2 Local CPU TTS Benchmarks (2025–2026)
| Model | Params / Size | CPU RTF | TTFA (First Audio) | Peak RAM / Key Trade-off | Source |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Kyutai Pocket-TTS** | 100M (12.5 Hz Mimi VAE) | **~0.17** (6x RT on 2 M4 cores) / **0.215** (edge CPU) | **~200 ms** (desktop CPU) | Continuous flow-matching latents; **zero phonemizer**; voice cloning | [Arun Baby 2026](https://www.arunbaby.com/speech-tech/0062-self-hosting-tts-production-economics/), [MDPI Aug 2026](https://www.mdpi.com/2076-3417/16/16/8157) |
| **KittenTTS (v0.8.1)** | **15M–80M (<25 MB)** | Sub-RT on CPU-only | Clause-streaming | Ultra-lightweight (<25 MB) CPU-only deployment; supports voice cloning | [awesome-ai-voice](https://github.com/wildminder/awesome-ai-voice) |
| **Kokoro-82M** | 82M (Apache 2.0) | **0.75–0.88** (3s graph, 2 CPU threads) / **0.024** (GPU) | **~300 ms** (GPU) / **~3.5 s** (older CPU) | **527–604 MB** RAM; MOS 4.5; 54 voices/8 langs; fails ~9/10 dates without TN | [soniqo/speech-android](https://github.com/soniqo/speech-android), [Dograh Nov 2026](https://www.dograh.com/hub/blogs/kokoro-tts-review), [Kompozy Jul 2026](https://kompozy.io/reviews/kokoro-tts) |
| **Piper TTS** | Lightweight VITS | **0.034** (constrained CPU) | <100 ms | Lowest CPU cost fallback, lower prosody than Kokoro/Pocket-TTS | [MDPI Aug 2026](https://www.mdpi.com/2076-3417/16/16/8157) |

### 2.3 End-to-End Local Voice-to-Voice Latency Budget
Human listeners perceive conversational lag starting around **~800 ms** round-trip time; a 2025 observational study measured **1,366 ms** mean delay across voice assistants ([Deepgram Aug 2026](https://deepgram.com/blog/voice-agent-architecture-stt-llm-tts-pipeline-design)). To hit a **<750 ms median TTFA** purely on local CPU:
1. **Pure-C11 VAD Eager End-of-Turn (EOT):** `150–180 ms` silence window (triggers speculative LLM prefill; confirmed at 450 ms).
2. **Streaming STT Finalization (Moonshine v2 Tiny/Small):** `80–165 ms` post-EOT.
3. **Local LLM TTFT (clause-1 generation):** `180–260 ms` (overlapped via eager EOT prefill).
4. **Streaming TTS TTFA (Pocket-TTS / KittenTTS):** `150–210 ms` on first punctuation/clause boundary.
5. **PipeWire IPC + Playback Ring:** `15–25 ms` (240-sample @ 16 kHz / 24 kHz quantum).
- **Total E2E Voice-to-Voice Budget:** **`575–840 ms`** (target median **~680 ms**).

---

## 3. Delta vs Existing `kira-ai` (`kira_barge_ux.c`, `kira_w42_stream_ux.c`)

Currently, `src/ai/kira_barge_ux.c` implements the UX-level barge-in state machine (transitioning between idle, listening, speaking, ducking, and abort states) and `src/ai/kira_w42_stream_ux.c` manages incremental token streaming to the UI, **but neither has a real PCM audio transport, VAD signal source, or STT/TTS codec IPC layer**.

`W6 Kira-EdgeVoicePipe` closes this gap with three non-invasive integration seams:
1. **Deterministic VAD-to-Barge-In Event Bridge (`kira_barge_ux.c`):** Replaces synthetic/UI-only triggers with lock-free 10 ms VAD frames (`KIRA_VAD_SPEECH_START`, `KIRA_VAD_EAGER_EOT`, `KIRA_VAD_FINAL_EOT`, `KIRA_VAD_BARGE_IN`). When `kira_barge_ux` is in `SPEAKING`, sustained user energy above the adaptive echo-compensated floor for 60 ms (6 frames) fires `KIRA_VAD_BARGE_IN`, instantaneously flushing the outbound TTS ring and issuing `IPC_OP_TTS_ABORT`.
2. **Clause-Boundary Token-to-TTS Tap (`kira_w42_stream_ux.c`):** Hooks into the existing token stream callback to segment UTF-8 tokens on clause boundaries (`.`, `?`, `!`, `:`, `;`, or `,` after >=6 words) and emit `IPC_OP_TTS_CLAUSE` frames to the TTS worker without blocking UI rendering.
3. **Interruption Transcript Reconciliation:** Adopting the `text_spoken` / `text_remaining` split pattern ([Deepgram Aug 2026](https://deepgram.com/blog/voice-agent-architecture-stt-llm-tts-pipeline-design)), the TTS IPC playback cursor reports the exact played sample count back to `kira_w42_stream_ux.c` on barge-in so LLM context history is truncated at the last *actually heard* word rather than the last *generated* token.

---

## 4. Clean-Room Pure-C11 Blueprint (`src/ai/kira_voice_pipe.c`)

### 4.1 Lock-Free SPSC 16 kHz PCM Ring Buffer (`kira_pcm_ring_t`)
- **Geometry:** Power-of-two `int16_t` ring (`32,768` samples = `2.048 s` @ 16 kHz = `64 KiB`), allocated inside a page-aligned `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` arena (`0 B` `.bss`).
- **Concurrency:** Single Producer (IPC audio reader), Single Consumer (VAD + STT feeder). Cache-line isolated `_Alignas(64) _Atomic uint32_t head;` and `_Alignas(64) _Atomic uint32_t tail;` using C11 `<stdatomic.h>` `memory_order_acquire` / `memory_order_release`. Zero mutexes, zero syscalls, zero heap allocations on the 10 ms audio hot path.
- **Safety (`-D_FORTIFY_SOURCE=3`):** Ring indexing uses bitmask `idx & (KIRA_PCM_RING_CAP - 1u)` with explicit two-segment wrap-around `memcpy` bounds validated against `cap - used`.

### 4.2 Zero-Alloc Log-Mel Filterbank + Dual-Stage Energy/ZCR/Flux VAD (`kira_vad_fe_t`)
- **Framing:** 25 ms window (`400` samples) zero-padded to `512`-pt radix-2 Cooley-Tukey FFT, 10 ms hop (`160` samples). All twiddle factors, Hann window, and sparse triangular 80-bin Mel weights (0–8 kHz) are precomputed once at `kira_voice_pipe_init()` into the caller's `mmap` arena (`~48 KiB` scratch, `0 B` `.bss`).
- **Stage 1 (O(N) Fast Gate — ~8 us/frame):** Short-time RMS log-energy `E_db` + Zero-Crossing Rate (`ZCR`) compared against a dual-speed EMA noise floor (`alpha_up = 0.005`, `alpha_down = 0.05`). Rejects >85% of pure silence without executing FFT.
- **Stage 2 (Spectral Flux & Voice-Band Ratio — ~45 us/frame):** Computes 300 Hz–3.4 kHz band energy ratio and positive spectral flux from the 512-pt FFT magnitude spectrum to reject broadband keyboard clicks and fan hum. Outputs `EAGER_EOT` (180 ms hangover) and `FINAL_EOT` (450 ms hangover), plus optionally forwards precomputed 80-bin log-Mel frames directly to GGUF STT workers.

### 4.3 Zero-Dep PipeWire & Inference Worker IPC Framing (`kira_audio_ipc_t`)
- **Why No `libpipewire` Linkage:** Linking `libpipewire-0.3.so` pulls in `libspa`, `libdbus`, and `libsystemd`, breaking `kira-ai`'s strict `DT_NEEDED: libc.so.6, libm.so.6` invariant.
- **Protocol:** `kira-ai` connects over `AF_UNIX` `SOCK_SEQPACKET` to:
  1. `/run/user/$UID/kira-audio.sock` (KiraOS's lightweight PipeWire bridge daemon), exchanging a `memfd` via `SCM_RIGHTS` for zero-copy capture/playback PCM rings.
  2. `/run/user/$UID/kira-stt.sock` and `/run/user/$UID/kira-tts.sock` (sandboxed out-of-process GGUF/native inference workers running Moonshine-v2 / Whisper-Turbo / Pocket-TTS / KittenTTS).
- **Fixed 24-Byte Wire Header (`kira_ipc_hdr_t`):**
  ```c
  typedef struct {
      uint32_t magic;       /* 0x4B565031 ('KVP1') */
      uint16_t opcode;      /* PCM_CHUNK, VAD_EVENT, STT_PARTIAL, STT_FINAL, TTS_CLAUSE, TTS_ABORT */
      uint16_t flags;       /* BIT0: EAGER_EOT, BIT1: BARGE_IN, BIT2: LEASE_ALIVE */
      uint32_t seq_id;      /* Monotonic turn/frame sequence for stale-packet drop */
      uint32_t payload_len; /* Strictly bounded <= 16384 B */
      uint64_t pts_us;      /* CLOCK_MONOTONIC microsecond timestamp */
  } kira_ipc_hdr_t;
  ```
- **`0 B` `.bss` Enforcement:** Verified at link time via `readelf -S build/kira-ai` (`SHT_NOBITS` `.bss` size == 0). No global mutable singletons; `kira_voice_pipe_t *ctx` is explicitly threaded through all entrypoints.

---

## 5. Self-Q&A (Adversarial Design Audit)

### Q1: Kokoro-82M and many VITS/StyleTTS2 models depend on `espeak-ng` (GPL-3.0, >15 MB data, C++ runtime) or Python `misaki` for G2P phonemization. Doesn't this re-introduce massive dependency bloat?
**A:** Yes — if Kokoro-82M is used naively with `espeak-ng`, it destroys KiraOS's zero-bloat, permissive-license posture and also suffers from Kokoro's documented failure on dates (~1/10 accuracy) and phone numbers ([Dograh Nov 2026](https://www.dograh.com/hub/blogs/kokoro-tts-review)). `Kira-EdgeVoicePipe` defeats this in two layers:
1. **Primary Engine = Phonemizer-Free Architecture:** Default to **Kyutai Pocket-TTS** (100M, ~200 ms CPU TTFA, RTF 0.215), which maps BPE text tokens directly to continuous 12.5 Hz Mimi latents with **zero G2P phonemizer**.
2. **Pure-C11 Text Normalizer + Compact G2P for Fallback Engines (Kokoro/KittenTTS):** For ultra-low-RAM devices (<25 MB KittenTTS) or Kokoro-82M, run a clean-room pure-C11 deterministic text normalizer (`~3 KiB` `.text` handling dates, currency, phone numbers, and acronyms before synthesis) paired with an `mmap`-loaded ~180 KiB compressed CMUdict trie + finite-state letter-to-sound (LTS) rule table in `.rodata`/data file — zero `espeak-ng`, zero Python, zero GPL contamination.

### Q2: On a 4–8 core laptop CPU, running streaming STT + local LLM + neural TTS concurrently causes severe thread thrashing, L3 cache eviction, and >2 s audio stutter. How do you prevent CPU contention collapse?
**A:** Never run all three neural workloads at full concurrency on CPU. `Kira-EdgeVoicePipe` enforces **asymmetric phase scheduling and strict core/thread budgets**:
1. **Half-Duplex Neural Gating with Ultra-Cheap Barge-In:** While `kira_barge_ux.c` is in `SPEAKING`, the neural STT worker is **paused** (0% CPU). Only the pure-C11 energy/ZCR/spectral-flux VAD + simple NLMS echo-cancellation gate runs (~0.4% of 1 core). The moment barge-in triggers, `kira-ai` sends `IPC_OP_TTS_ABORT` + cancels LLM decode *before* waking the STT worker with the pre-buffered 300 ms PCM lookback from `kira_pcm_ring_t`.
2. **Thread Caps & Priority Isolation:** Pin PipeWire IPC + VAD to 1 control core (`nice -5`); cap STT worker to `2` threads, TTS worker to `2` threads (Pocket-TTS achieves ~6x RT on just 2 cores), and LLM decode to `max(2, N_phys - 2)` threads so TTS vocoding of clause $k$ overlaps smoothly with LLM generation of clause $k+1$ without starving PipeWire's 10 ms audio quantum.

### Q3: An always-on local VAD pipeline is a high-value privacy target. How do you guarantee fail-closed mic privacy and prevent silent eavesdropping or audio leakage?
**A:** `Kira-EdgeVoicePipe` enforces **hardware-to-compositor fail-closed capability gating**:
1. **No Direct Audio Device Access:** `build/kira-ai` runs unprivileged without `/dev/snd/*` permissions. It can only read PCM from an `SCM_RIGHTS` `memfd` lease granted by the KiraOS audio bridge *after* the Wayland compositor atomically renders a non-occludable amber/red microphone-active indicator.
2. **Fail-Closed Lease Heartbeat:** Every 100 ms, the compositor-backed audio bridge must assert `FLAG_LEASE_ALIVE` in `kira_ipc_hdr_t`. If the heartbeat lapses or the user toggles the hardware/OS mic kill-switch, `kira-ai` immediately stops reading, scrubs the entire 64 KiB PCM ring via `explicit_bzero()`, and forces `kira_barge_ux.c` into `MIC_REVOKED`.
3. **Zero Forensic Audio Residue:** All PCM ring and Mel-scratch `mmap` pages are configured with `mlock()` (never swapped to disk), `MADV_DONTDUMP` (excluded from core dumps), and `MADV_WIPEONFORK` (zeroed across child process creation), with explicit zeroization at every `FINAL_EOT` boundary.

---

# W7 Kira-InlineAssistUX — Sub-60ms Opt-In OS-Level Inline AI UX

**Cycle:** AI Intelligence Cycle 16 (Researcher W7) | **Date:** 2026-12-12
**Target:** `kira-ai` (`src/ai/kira_inline_assist.c` + `include/kira_inline_assist.h`) & `kira-shell` compositor IPC (`SOCK_SEQPACKET` Unix socket)
**Footprint Budget:** Est. `+7.2 KiB` `.text` (growing `build/kira-ai` from `358 KiB` → `~365.2 KiB`), **`0 B` `.bss`**, **`0` new `DT_NEEDED`** (strictly `libc.so.6, libm.so.6`), GCC 15 `-std=c11 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`.

---

## 1. Proposal Summary

**`W7 Kira-InlineAssistUX`** elevates KiraOS's AI from a standalone chat window into a **sub-60ms, opt-in, RAM-only, 1-keystroke-undoable inline OS copilot**. When the user invokes the inline assist chord (`Super+Space` / `Alt+.` or pointer-hover on the selection action pill), `kira-shell` packages an ephemeral, secret-scrubbed **RAM-only Context Capsule** over local IPC to `kira-ai`. `kira-ai` speculatively warms the KV-cache prefix while the user picks an intent (Rewrite, Concise, Fix, Explain, Diff), streams a **compositor-rendered Wayland ghost-diff overlay** anchored to the active caret, and commits accepted edits via a tracked **`kira_undo_wal` transaction ID** so a single keystroke (`Super+Z`) atomically rolls back any inline edit.

---

## 2. 2025–2026 Live Research Findings

### A. Perceptual Latency & TTFT Thresholds
- **Instantaneous Direct-Manipulation Threshold (`<100 ms`):** Human-factors benchmarks confirm `<100 ms` is the hard boundary for the illusion of direct physical manipulation (feeling like *you*, not the machine, produced the edit), with visceral visual impressions forming in as little as `50 ms` ([Jakob Nielsen, *Time Scales of UX*](https://jakobnielsenphd.substack.com/p/time-scale-ux)). Sub-1000 ms preserves flow of thought, but above `100 ms` users perceive wait lag.
- **TTFT vs. TPS Streaming Paradox (2026):** Users judge interactive AI responsiveness primarily by **Time-to-First-Token (TTFT)**, not decode throughput (TPS). Streaming makes responses feel `40–60%` faster *only* after token 1 arrives; a slow prefill TTFT makes a fast decoder feel sluggish ([TianPan, *TTFT Is the Only Latency Metric Your Users Actually Feel*, Apr 2026](https://tianpan.co/blog/2026/04/16/streaming-ttft-latency-perception)). Because prompt prefill is memory-bandwidth-bound and scales with context length, hiding prefill behind the `120–350 ms` human menu-selection window via **speculative KV prefix warming** is the key to achieving `<60 ms` perceived TTFT upon action commit.

### B. Apple Intelligence Writing Tools & macOS Tahoe 26 Spotlight (2025–2026)
- **System-Wide Inline Surfaces:** In [macOS Tahoe 26 (WWDC 2025)](https://www.apple.com/om/newsroom/2025/06/macos-tahoe-26-makes-the-mac-more-capable-productive-and-intelligent-than-ever/) and through 2026 updates, Apple made **Writing Tools** (Proofread, Rewrite in Friendly/Professional/Concise tones, Summarize, Key Points, "Describe a change") available inside most native and third-party text fields via context menu ([Apple Support, *Use Writing Tools on Mac*](https://support.apple.com/guide/mac-help/writing-tools-write-improve-summarize-mchldcd6c260/mac)), while supercharging **Spotlight** with quick keys and direct in-app actions ([App Store, *What's New in macOS Tahoe*](https://apps.apple.com/us/mac/story/id1828531746)).
- **Walled-Garden Lesson for KiraOS:** As 2026 macOS analyses note, Apple Intelligence stops at Apple-controlled surfaces, text views, and models ([Shadow.do, *Apple Intelligence on Mac in 2026*, Jun 2026](https://www.shadow.do/blog/apple-intelligence-on-mac-2026)). KiraOS can beat this ergonomically by decoupling the compositor's inline overlay and `kira-ai`'s local engine so *any* Wayland client (native, terminal, browser, XWayland) gets uniform ghost-diff previews and instant rollback with local models.

### C. Windows Copilot+ Recall & Click-to-Do Privacy/Latency Lessons (2025–2026)
- **Continuous Disk Capture Is a Toxic Default:** Even after Microsoft reworked Recall into an opt-in Copilot+ feature protected by BitLocker and Windows Hello ESS ([Microsoft Support, *Privacy and control over your Recall experience*](https://support.microsoft.com/en-us/windows/privacy/privacy-and-control-over-your-recall-experience); [Microsoft Privacy Statement, Nov 2026](https://www.microsoft.com/en-us/privacy/privacystatement)), it still requires `50 GB` free disk space to store periodic screen snapshots ([Microsoft Support, *Retrace your steps with Recall*](https://support.microsoft.com/en-us/windows/ai/ai-features/retrace-your-steps-with-recall)) and remains widely distrusted ([PCMag, Aug 2026](https://www.pcmag.com/news/qualcomms-6g-pitch-has-efficiency-covered-privacy-is-another-thing)).
- **Non-Consensual & Fragile Exclusion Pitfalls:** Continuous capture indexes third-party private chats and NDAs without counterparties' consent ([Proton, *How to disable Windows Recall*, Nov 2025](https://proton.me/business/blog/disable-windows-recall)). Worse, app-side capture blocking (`SetWindowDisplayAffinity` with `WDA_EXCLUDEFROMCAPTURE`) relies on every individual app developer opting in and cannot be enforced universally by OS policy or DLP ([Jazz Security, Oct 2026](https://jazz.security/dlp-explained/dlp-basics/can-any-tool-catch-screenshots-of-sensitive-data/)). Click-to-Do also temporarily writes extracted content when handing off to apps.
- **KiraOS Architectural Mandate:** **Zero continuous capture, zero snapshot database, zero disk persistence.** Context is pulled *only* at the exact millisecond the user explicitly invokes inline assist, lives exclusively in `mlock`ed RAM, and is `explicit_bzero`d on dismiss or commit.

### D. Wayland Overlay, Clipboard & Text-Injection Protocols (2025–2026)
- **Standardized `ext-*` and `xx-*` Protocols:** By 2026 (`wayland-protocols` 1.49–1.50 in [Fedora 43](https://packages.fedoraproject.org/pkgs/wayland-protocols/wayland-protocols-devel/fedora-43-updates.html) and [Arch Linux](https://archlinux.org/packages/extra/any/wayland-protocols/files/)), **`ext-data-control-v1`** has superseded the deprecated `wlr-data-control-unstable-v1` ([Wayland Explorer](https://wayland.app/protocols/wlr-data-control-unstable-v1)) for privileged clipboard/primary-selection access without stealing focus ([waywire ROADMAP, Oct 2026](https://github.com/joshuadavidthomas/waywire/blob/main/ROADMAP.md)).
- **Overlay & Text Injection Security:** [`wlr-layer-shell-unstable-v1`](https://wayland.app/protocols/wlr-layer-shell-unstable-v1) provides compositor-managed overlay surfaces with `on_demand` vs `exclusive` keyboard interactivity; **`xx-text-input-v3` / `xx-input-method-v2`** provide structured caret geometry, surrounding text, `content_purpose` (including password/PIN flags), and pre-edit/commit strings; and portal architectures pair `ext-data-control-v1` / `ext-image-copy-capture-v1` with EIS (`libei`) or virtual-keyboard fallbacks ([xdg-desktop-portal-generic](https://github.com/lamco-admin/xdg-desktop-portal-generic)). Because `kira-shell` *is* the compositor, KiraOS avoids exposing privileged `ext-data-control` or virtual-input protocols to arbitrary user-space apps—only the authenticated `kira-ai` daemon communicates with `kira-shell` over a peer-credential-verified (`SO_PEERCRED`) Unix socket.

---

## 3. Delta vs. Existing `kira-ai` Modules

| Existing `src/ai/` Module | Current Role (Chat-Box Scoped) | W7 `Kira-InlineAssistUX` Delta (OS-Wide Inline Copilot) |
|---|---|---|
| `kira_chat_ui.c` | Renders full multi-turn chat window inside a dedicated client surface. | **Bypassed for inline edits.** `kira-shell` renders a lightweight, caret-anchored Wayland ghost-diff pill (`overlay` layer, `on_demand` focus) directly over the active app, reserving `kira_chat_ui.c` for escalated multi-turn threads ("Continue in Chat"). |
| `kira_w42_stream_ux.c` | Streams markdown tokens into chat viewport with chunk buffering and TTFT telemetry. | **Extended with Ghost-Diff Delta Framing.** Emits compact `(del_len, ins_bytes, cursor_anchor)` diff spans and syntax-safe partial tokens over `SOCK_SEQPACKET` IPC so `kira-shell` paints strikethrough + ghost-green inline diffs at 60–120 Hz without markdown layout flicker. |
| `kira_barge_ux.c` | Cancels in-flight chat generation when user interrupts. | **Bound to Speculative Prefill & Typing Barge-In.** Any keystroke in the host app, `Esc`, focus loss, or intent switch immediately cancels speculative KV warming or mid-stream decode in `<2 ms`. |
| `kira_ctx_compact.c` | Compacts long chat histories to fit model context window. | **Reused for Bounded Capsule Folding.** Compresses opt-in surrounding window text (`<= 4 KiB` raw) + clipboard snippet (`<= 2 KiB`) into a deterministic, token-budgeted prefix (`<= 512` tokens) before speculative prefill. |
| `kira_undo_wal.c` | Logs chat/tool state mutations for undo/redo recovery. | **Extended with Inline Edit Transaction IDs (`tx_id`).** Assigns a monotonic `uint64_t tx_id` to every accepted inline replacement, storing the pre-edit UTF-8 selection, target surface/seat token, and edit length in an **ephemeral RAM ring** (no disk WAL for inline text) for 1-keystroke `Super+Z` atomic rollback. |

---

## 4. Clean-Room Pure-C11 Blueprint

### A. Zero-`.bss`, Caller-Allocated Architecture
All state lives in a single caller-allocated struct (`kira_inline_ctx_t`, ~32 KiB, allocated via `mmap(MAP_PRIVATE|MAP_ANONYMOUS)` + `mlock()` + `madvise(MADV_DONTDUMP)` at daemon init). **Zero static mutable buffers → `0 B` `.bss`.**

```c
/* Clean-room interface sketch (C11, -D_FORTIFY_SOURCE=3 safe, 0 B .bss) */
#define KIRA_INLINE_SEL_MAX   4096u
#define KIRA_INLINE_CLIP_MAX  2048u
#define KIRA_INLINE_WAL_SLOTS   16u

typedef enum {
    KIRA_INJECT_TEXT_INPUT_V3 = 0, /* Preferred: IME preedit/commit_string */
    KIRA_INJECT_CLIP_PASTE    = 1, /* Fallback: atomic clipboard swap + Ctrl+V */
} kira_inject_mode_t;

typedef struct {
    uint64_t surface_token;        /* Opaque compositor-assigned window token */
    uint32_t content_purpose;      /* text-input-v3 purpose (password/pin/etc.) */
    uint32_t content_hint;         /* text-input-v3 hint (sensitive_data/hidden) */
    uint32_t sel_len;
    uint32_t clip_len;
    uint8_t  flags;                /* bit0: opt_in_clip, bit1: redacted */
    char     sel_utf8[KIRA_INLINE_SEL_MAX];
    char     clip_utf8[KIRA_INLINE_CLIP_MAX];
} kira_ctx_capsule_t;              /* RAM-only; explicit_bzero() on every dismiss */

typedef struct {
    uint64_t tx_id;                /* Monotonic kira_undo_wal transaction ID */
    uint64_t surface_token;
    uint32_t orig_len;
    uint32_t applied_len;
    uint32_t inject_mode;
    char     orig_utf8[KIRA_INLINE_SEL_MAX];
} kira_inline_undo_entry_t;

typedef struct {
    kira_ctx_capsule_t       capsule;
    kira_inline_undo_entry_t undo_ring[KIRA_INLINE_WAL_SLOTS];
    uint64_t                 next_tx_id;
    uint64_t                 warm_prefix_hash; /* FNV-1a/SipHash of prefilled KV */
    uint64_t                 warm_start_ns;
    uint8_t                  state; /* IDLE | WARMING | READY | STREAMING */
} kira_inline_ctx_t;
```

### B. End-to-End Sub-60ms Dataflow (`kira-shell` ↔ `kira-ai`)
1. **Opt-In Trigger (`t = 0 ms`):** User presses `Super+Space` (or hovers selection action pill for `>= 150 ms` debounce). `kira-shell` checks active surface metadata:
   - **Hard Privacy Gate (Compositor-Side):** Immediately aborts with `KIRA_ERR_SENSITIVE_SURFACE` if `text-input-v3` reports `content_purpose` ∈ `{PASSWORD, PIN}` or `content_hint & SENSITIVE_DATA`, OR if the focused `app_id` matches the built-in secret-denylist (`keepassxc`, `1password`, `bitwarden`, `pinentry`, `polkit`, private-browsing window class), OR if the clipboard MIME offer carries `x-kde-passwordManagerHint` / `application/x-kira-secret`.
2. **Ephemeral RAM Capsule & Redaction (`t = 0–2 ms`):** `kira-shell` copies only the explicit user selection (and clipboard *only* if the user toggled `+Clipboard` opt-in) into a `SOCK_SEQPACKET` message over the `SO_PEERCRED`-verified socket (`uid == compositor_uid`). `kira-ai` runs a linear-time C11 secret scrubber (`kira_redact_secrets()`) masking high-entropy tokens, `Bearer `/`sk-`/`ghp_`/JWT prefixes, PEM blocks, and Luhn-valid 13–19 digit card numbers *before* tokenization.
3. **Speculative KV Prefix Warming (`t = 2–45 ms`, hidden during human menu pick):** While the user reads the 1-row intent palette (`Rewrite | Concise | Fix | Explain | Custom`), `kira-ai` runs a single bounded prefill pass over `[system_inline_prompt + compacted_capsule]` (capped at `<= 512` tokens, `nice(+5)` / `SCHED_BATCH` priority, aborted immediately if battery `< 20%` and on DC power).
4. **Commit & Ghost-Diff Overlay (`t_commit + <60 ms` TTFT):** When the user taps `1–4` or hits `Enter`, the KV prefix is already hot (`warm_prefix_hash` matches). `kira-ai` appends the 8–16 token intent suffix and streams the first diff token in `<60 ms` (target `25–55 ms`). `kira-shell` renders a translucent ghost-diff pill anchored to the `text-input-v3` cursor rectangle on the `wlr-layer-shell` overlay plane (`on_demand` keyboard focus so `Esc` dismisses without corrupting the app's selection).
5. **Atomic Apply & 1-Keystroke `kira_undo_wal` Rollback:**
   - Pressing `Tab`/`Enter` logs a `kira_inline_undo_entry_t` with `tx_id = ++ctx->next_tx_id` into the RAM-only undo ring (linked to `kira_undo_wal.c` transaction registry without flushing user text to disk), injects the accepted text, and calls `explicit_bzero(&ctx->capsule, sizeof(ctx->capsule))`.
   - Pressing `Super+Z` within the same surface looks up the latest `tx_id`, deletes `applied_len` UTF-8 codepoints (or replays inverse `text-input-v3` `delete_surrounding_text` + `commit_string`), restores `orig_utf8`, and marks `tx_id` rolled back.

---

## 5. Adversarial Self-Q&A

### Q1: Won't speculative KV prefix warming on shortcut-hover burn CPU, drain laptop battery, and thrash the KV cache on false positives?
**Attack:** Every accidental pointer hover over a selection pill could trigger a 512-token LLM prefill, spiking watts and evicting the user's main chat KV cache.
**Mitigation:**
1. **Strict Gating & Debounce:** Speculative prefill never fires on bare text selection—only on explicit `Super+Space` palette open, or after a `>= 180 ms` intentional dwell on the assist pill *with* zero pointer velocity.
2. **Power & Thermal Governor:** `kira-ai` reads `/sys/class/power_supply/*/status` & `capacity` (cached every 10 s via `clock_gettime(CLOCK_MONOTONIC)`) and disables hover-speculation entirely on battery `< 25%` or when CPU package temp `> 75°C`, falling back to on-commit prefill.
3. **Dedicated Ephemeral KV Slot & Instant Barge-In:** Inline prefill uses a fixed, isolated 512-token KV scratch slot (never evicting `kira_chat_ui.c`'s main session KV), caps speculative work to 1 prefill per 2 s (`cooldown_ns`), and aborts within `<2 ms` via `kira_barge_ux.c` on pointer leave, keystroke, or focus change.

### Q2: How do you prevent clipboard/screen secret leakage when apps don't cooperate (e.g., terminal `cat .env`, webmail password paste, or crash dumps)?
**Attack:** Like Windows' `WDA_EXCLUDEFROMCAPTURE`, Wayland `content_purpose_password` and `x-kde-passwordManagerHint` are advisory—terminals, Electron apps, and browsers showing an `.env` file or API dashboard won't set them, and a crash could dump `kira-ai` memory to disk.
**Mitigation:**
1. **No Screen Scraping by Default:** Unlike Recall, `W7` never captures pixels or background windows; it only reads the *explicitly highlighted selection* at invocation time (clipboard requires a second explicit opt-in toggle).
2. **Defense-in-Depth Redaction + Memory Hardening:** Every capsule passes through `kira_redact_secrets()` (stripping `KEY=value` secrets, JWTs, `sk-*`/`ghp_*`/`AKIA*` patterns, PEM headers, and Luhn-valid PANs, replacing them with `[REDACTED_SECRET_N]` placeholders that are never sent to the model). The entire `kira_inline_ctx_t` region is `mlock()`ed (never swapped to disk), marked `MADV_DONTDUMP` (excluded from core dumps), and scrubbed with `explicit_bzero()` on commit, cancel, or a hard 30-second TTL.
3. **Visible Trust Indicator:** The ghost-diff pill displays a lock/shield badge with exact byte count (`Selection: 142 B · 1 secret redacted · RAM-only`) before any token is generated.

### Q3: Wayland strictly isolates clients—how can `kira-ai` safely inject accepted edits and guarantee 1-keystroke `kira_undo_wal` rollback across terminals, browsers, and XWayland apps?
**Attack:** Wayland forbids arbitrary apps from synthesizing keystrokes or mutating another client's text buffer. Naive virtual-keyboard injection breaks on non-ASCII UTF-8, race-conditions with app undo stacks, and opens a privilege-escalation vector.
**Mitigation:**
1. **Compositor-Mediated Two-Tier Injection (Zero Exposed Injection Protocol):** `kira-ai` *never* holds a virtual-keyboard or `ext-data-control` handle; it sends the accepted UTF-8 string + `surface_token` back to `kira-shell`, which verifies the focused surface still matches `surface_token` before acting:
   - **Tier 1 (Native Wayland / GTK / Qt / modern Chromium):** `kira-shell` injects via its built-in `xx-input-method-v2` / `xx-text-input-v3` bridge (`delete_surrounding_text` + `commit_string`), which is UTF-8 exact, layout-independent, and reversible with exact byte/codepoint offsets.
   - **Tier 2 (Terminals / legacy XWayland / Electron without `text-input-v3`):** `kira-shell` performs an **atomic clipboard transaction**: saves the current clipboard offer in RAM, places the accepted edit with `application/x-kira-ephemeral` (invisible to clipboard history managers), synthesizes a single compositor-internal `Ctrl+V` (or `Ctrl+Shift+V` for terminal `app_id`s), and restores the user's prior clipboard after `120 ms`.
2. **Honest Rollback Semantics:** For Tier 1 surfaces, `Super+Z` executes an exact inverse `delete_surrounding_text(applied_len)` + `commit_string(orig_utf8)` verified against `tx_id`. For Tier 2 surfaces (where the app owns its own internal buffer), `Super+Z` triggers a single synthetic `Ctrl+Z` if no intervening keystrokes occurred on `surface_token`; if the user has already typed further, `kira-shell` refuses blind overwrite and offers a 1-click "Copy Original (`tx_id`)" toast from the RAM undo ring.
