# Study 103 — AI Intelligence Self-Reward Cycle 15 (`kira-ai`, 7 Researchers `V1`–`V7` + 3 Adversarial Critics `C1`–`C3`)

- **Date:** 2026-12-12
- **Target:** KiraOS `v0.1.0-alpha` `build/kira-ai` (`348,736 B` / `340.6 KiB`, `50` `.c` files, `45,785` LOC, strictly `libc.so.6` + `libm.so.6`, `0 B` new static `.bss`, `<= 4.000 MiB` 6-binary cap)
- **Panel:** 7 Independent Frontier Researchers (`V1`–`V7`) + 3 Independent Adversarial Critics (`C1` Systems/Perf, `C2` Security/Memory-Safety, `C3` ROI/Anti-Duplication)

## Master 3-Critic Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Proposal | C1 (Sys/Perf) | C2 (Sec/Safe) | C3 (ROI/Dup) | **Mean** | **Consensus** |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **#1** | **V4** | `Kira-CapGate` | 86 (`BUILD_NOW`) | 87 (`BUILD_NOW`) | 76 (`BUILD_NEXT`) | **83.0** | **`BUILD_NOW`** |
| **#2** | **V6** | `Kira-StreamUX` | 70 (`DEFER`) | 78 (`BUILD_NEXT`) | 91 (`BUILD_NOW`) | **79.7** | **`BUILD_NEXT`** |
| **#3** | **V5** | `Kira-GraphBM25` | 81 (`BUILD_NOW`) | 67 (`DEFER`) | 85 (`BUILD_NOW`) | **77.7** | **`BUILD_NEXT`** |
| **#4** | **V1** | `Kira-BitPack158` | 76 (`BUILD_NEXT`) | 82 (`BUILD_NOW`) | 72 (`BUILD_NEXT`) | **76.7** | **`BUILD_NEXT`** |
| **#5** | **V2** | `Kira-NgramDraft` | 66 (`DEFER`) | 76 (`BUILD_NEXT`) | 41 (`REJECT`) | **61.0** | **`DEFER`** |
| **#6** | **V3** | `Kira-SparseKV` | 56 (`REJECT`) | 69 (`DEFER`) | 54 (`DEFER`) | **59.7** | **`REJECT`** |
| **#7** | **V7** | `Kira-MoEStream` | 52 (`REJECT`) | 58 (`REJECT`) | 49 (`DEFER`) | **53.0** | **`REJECT`** |

---

## Adversarial Critic Reports (`C1`–`C3`)

---

# Adversarial Critic C1 Audit — Systems, Dual-Core Performance & Footprint

**Cycle:** KiraOS v0.1.0-alpha AI Intelligence Self-Reward Cycle 15 (Study 103)  
**Baseline Ground Truth:** `build/kira-ai` = `348,736 B` (`340.6 KiB`, 50 `.c` files, 45,785 LOC), strictly `libc.so.6` + `libm.so.6`, `0 B` new static `.bss`, `<= 8 KiB` `.text`+`.rodata` delta, dual-core 2–4 GiB RAM laptop target.

## Scorecard

| ID | Score | Verdict | Key Systems/Perf Critique |
| :--- | :---: | :---: | :--- |
| V4 | 86 | BUILD_NOW | Honest `~6.5 KiB` binary delta, `0 B` `.bss`, `176 B` RAM, and realistic `1.8–4.2 us` verification; needs deduplication against `kira_cap_delegate.c`/`kira_arg_sanitize.c`, single-use replay bitmap fix, and pre-forked T2/T3 zygote. |
| V5 | 81 | BUILD_NOW | Realistic `< 2 ms` single-core latency and `~4.2 MiB` RSS at 100k chunks with `0 B` `.bss`; however, `~6.4 KiB` delta omits indexer/entity-extractor/LSM compaction (would hit `12–16 KiB` unless trimmed) and needs strict `mmap` alignment/CSR bounds checks. |
| V1 | 76 | BUILD_NEXT | Real 2 GiB RAM win (`~500 MiB` 2B model) and mathematically sound overflow-free `int16_t` LUT (`32,512 <= 32,767`); docked for false GCC 15 auto-vectorization claim on dependent gathers, `TQ1_0` scalar compute cliff, `16 KiB` stack `vlut`, and 3-format scope bloat. |
| V6 | 70 | DEFER | Clean `0 B` `.bss` (`~1.5 KiB` RAM) and `SOCK_SEQPACKET` + WAL conflict-hash design; docked for fantasy dual-core TTFT math (`10–18 ms` decode only holds for `< 0.5B` models; 1.5B–3B blows the `25 ms/s` budget on one micro-prefill), unhandled mid-layer partial-KV preemption, and `kira_wsock.c`/`kira_sse.c` overlap. |
| V2 | 66 | DEFER | Solid Badc FSM rollback contract and `96 KiB` L2-resident table; heavily docked for fantasy dual-core `M=8` verify cost (`1.15–1.35x` is GPU/server math—dual-core `Q4_K` goes compute-bound by `M=3..4`, costing `3–5x`) and over-engineering over a 100-LOC `B=1` patch to existing `kira_suffix_spec.c`. |
| V3 | 56 | REJECT | Major budget table math errors (dropped `64 MiB` dense L0–L1 KV from Active RSS `58.7` vs `116+ MiB` and bandwidth `68.2` vs `171.3 MiB/tok`), `18.7–60 ms/tok` metadata scoring overhead on 2 cores, hidden `zram` compression + TLB shootdown thrashing, and poor ROI over `T2`+`S3` at laptop context lengths. |
| V7 | 52 | REJECT | Fatal Linux kernel bug (`madvise(MADV_DONTNEED)` on `MAP_SHARED` unmaps PTEs without evicting page cache—must use `posix_fadvise(POSIX_FADV_DONTNEED)`), impossible 2 GiB hit-rate math (`4.3` cached experts/layer `< top_k=6` cannot hit 75%), fantasy `18.3 GB/s` dual-core `IQ4_XS` speed, and `MADV_WILLNEED` `ra_pages` truncation/blocking. |

## Detailed Systems & Performance Findings

### V4 (`Kira-CapGate`) — 86 / `BUILD_NOW`
- **Footprint & Linking:** `0 B` static `.bss`, `176 B` per-session stack/arena RAM, `~2.0 KiB` `.rodata` + `~4.4 KiB` `.text` (`~6.4 KiB` total, verified realistic when reusing `kira_mcp_pin.c` SHA-256). Pure `libc.so.6` (`syscall(2)`, `prctl(2)`, `getrandom(2)`).
- **Latency Math:** Two SHA-256 compressions (`~1.1 us`) + constant-time tag compare + $O(n)$ ASCII scan = `1.8–4.2 us` is accurate on dual-core CPUs.
- **Systems Gaps Found:**
  1. `src/ai/` already contains `kira_cap_delegate.c` and `kira_arg_sanitize.c`; V4 must unify with them rather than shipping parallel sanitizers or token structs.
  2. `kira_cap_token_t.remaining_uses` conflicts with the 1-bit-per-nonce `replay_bitmap` in `kira_cap_ctx_t` (a multi-use token cannot be tracked by a single burned bit).
  3. Calling `fork()` inside `kira-ai` after `mmap`-ing a `500 MiB–1.5 GiB` GGUF model or spawning threads risks multi-millisecond page-table copy stalls and mutex deadlocks.

### V5 (`Kira-GraphBM25`) — 81 / `BUILD_NOW`
- **Footprint & Linking:** `0 B` static `.bss`, `~4.2 MiB` active page-cache RSS at 100k chunks, strictly `libc.so.6` + `libm.so.6`.
- **Latency Math:** 3.2 MiB sequential Hamming scan (`~0.6–1.8 ms` depending on `popcnt` vs SWAR), 6-term delta-varint BM25F (`~0.95 ms`), and bounded `<= 8,192`-edge 1-hop CSR (`~0.15–0.3 ms`) realistically total `< 2–3 ms` single-core.
- **Systems Gaps Found:**
  1. The `~6.4 KiB` binary budget only covers the query engine; Section 5's syntactic entity extractor + LSM delta ring + atomic compaction (`write tmp -> fsync -> rename`) would add `6–10 KiB`, blowing the `<= 8 KiB` cap.
  2. `kira_gbm25_hdr_t` uses `__attribute__((packed))` and raw pointer casts into `mmap` without explicit alignment/bounds/CSR-monotonicity validation.
  3. `__builtin_popcountll` on baseline x86-64 without `-mpopcnt` needs a pure-C11 SWAR fallback to guarantee zero helper overhead.

### V1 (`Kira-BitPack158`) — 76 / `BUILD_NEXT`
- **Footprint & Linking:** `0 B` static `.bss`, `libc.so.6` + `libm.so.6` only. Real `~500 MiB` 2B model footprint genuinely avoids `zram` thrashing on 2 GiB laptops.
- **Latency & Compiler Reality:**
  1. `lut[2 * b][byte & 0x0Fu]` is a dependent table gather; GCC 15 **cannot** auto-vectorize it into `vpshufb` on generic C11. Without explicit SIMD dispatch, scalar dual-core decode is `~5–8 tok/s`, not `12–22 tok/s`.
  2. `TQ1_0` base-3 unpacking adds heavy integer compute per weight on weak dual-core CPUs; V1 conflates `TQ1_0` RAM footprint with `TQ2_0` AVX2 speed.
  3. `int16_t vlut[128][16][4]` puts `16 KiB` on the stack under `-fstack-protector-strong`, and supporting 3 formats (`TQ1_0`, `TQ2_0`, `I2_S`) + `N=4` Vec-LUT + AVX2 crowds the `8 KiB` `.text` cap.

### V6 (`Kira-StreamUX`) — 70 / `DEFER`
- **Latency & Budget Contradiction:** V6 budgets `25 ms` CPU per `1,000 ms` for speculative keystroke prefill, assuming `8–16 ms` per 4-token prefill and `10–18 ms` per decode token. On a dual-core laptop running a 1.5B–3B `Q4_K` model (`1.0–1.8 GiB` weights @ `12–18 GB/s`), 1 decode step takes `60–150 ms` and a 4-token prefill takes `60–180 ms`—blowing the `25 ms/s` budget on the very first word boundary.
- **Correctness & Scope:** Preempting via `poll()` between transformer layers leaves layers `0..k` written into the scratch KV branch without rollback. Bundling a new binary `SOCK_SEQPACKET` transport (overlapping `kira_wsock.c`/`kira_sse.c`), speculative prefill, and a `kira_undo_wal.c` wrapper also omits `kira-shell` client binary cost.

### V2 (`Kira-NgramDraft`) — 66 / `DEFER`
- **Dual-Core Compute Cliff:** Claiming `M=8` tree verification costs `1.15–1.35x` single-token decode is GPU/high-core math. On a 2-core CPU running `Q4_K` GEMM, arithmetic intensity at `M=8` (`~28 FLOPs/byte`) far exceeds dual-core FP32 throughput (`~20–80 GFLOP/s`), pushing `M=8` to `3x–5x` single-token cost and wiping out net speedup.
- **Over-Engineering Penalty:** `src/ai/` already has `kira_spec_decode.c` and `kira_suffix_spec.c`. A 100-LOC linear `B=1` rolling n-gram cache + Badc FSM rollback fix inside `kira_suffix_spec.c` captures ~90% of the benefit without adding a 3rd speculative module or hacking an 8-byte tree attention mask into `kira_flash_attn.c`.

### V3 (`Kira-SparseKV`) — 56 / `REJECT`
- **Broken Budget Math:** At 32K context (`L=28`, `H_kv=4`, `D=128`, INT8), dense layers 0–1 alone consume `64.0 MiB` (`2 * 4 * 2048 * 4 KiB`), and sparse layers 2–27 (Top-128) consume `52.0 MiB` = **`116.0 MiB` Active KV RSS** (not `58.7 MiB`). Per-token read bandwidth must include dense L0–L1 (`64.0 MiB`) + sparse L2–L27 (`52.0 MiB`) + full metadata scan (`55.3 MiB`) = **`171.3 MiB/tok`** (not `68.2 MiB/tok`, a `2.5x` undercount).
- **Hidden CPU & `zram` Thrashing:** Metadata scoring burns `18.7 ms/tok` (AVX2) to `40–60 ms/tok` (portable) on 2 cores, while `MADV_PAGEOUT` triggers synchronous `zram` compression and cross-core TLB shootdowns. Over-engineered for 2–4 GiB laptops where 32K prefill is intractable and `T2`+`S3` already cover 2K–8K contexts.

### V7 (`Kira-MoEStream`) — 52 / `REJECT`
- **Fatal Linux Kernel Bug:** V7 maps the GGUF with `MAP_SHARED` and calls `madvise(MADV_DONTNEED)` to evict cold experts. On Linux, `madvise(MADV_DONTNEED)` on a file-backed `MAP_SHARED` mapping only zaps process PTEs and **does not evict clean pages from the kernel page cache** (requires `posix_fadvise(fd, off, len, POSIX_FADV_DONTNEED)`), leaving streamed experts resident until `zram`/OOM thrashing occurs.
- **Impossible 2 GiB Math:** On a 2 GiB laptop, `512 MiB` holds `116` experts (`4.3` experts/layer out of `64`), which is strictly less than `top_k = 6`; achieving the projected `75%` hit rate is mathematically impossible (realistic `35–55%`, causing `~356 MiB/tok` random NVMe reads). Furthermore, `0.24 ms` per `4.4 MiB` `IQ4_XS` expert assumes `18.3 GB/s` sustained dual-core dequant, and `MADV_WILLNEED` is clipped by `bdi->ra_pages` and blocks on extent/queue pressure.

---

## Mandatory Systems Fixes for Proposals Scored `>= 75`

### 1. Mandatory Fixes for `V4` (`Kira-CapGate`, Score: 86)
1. **Eliminate Duplication:** Merge `kira_arg_rule_t` validation and token structs directly into/replacing `src/ai/kira_arg_sanitize.c` and `src/ai/kira_cap_delegate.c` so `build/kira-ai` carries a single capability/sanitizer path within `<= 6.5 KiB` net delta.
2. **Fix Replay Bitmap vs. `remaining_uses`:** Remove multi-use tokens (`remaining_uses > 1`) and enforce strict single-use burn (`remaining_uses == 1`) with RFC 4303 sliding-window advancement on `replay_base` + `replay_bitmap`, rejecting any `nonce < replay_base`.
3. **Pre-Forked Confinement Zygote:** Spawn a minimal, single-threaded T2/T3 helper zygote at `kira-ai` startup *before* `mmap`-ing GGUF weights or creating worker threads, communicating via `socketpair(AF_UNIX, SOCK_SEQPACKET, 0)` so Landlock + seccomp-bpf confinement never triggers post-`mmap` `fork()` stalls or mutex deadlocks.
4. **Constant-Time MAC & ABI Probe:** Use a volatile-barrier constant-time 16-byte MAC comparison (`0` early-exit branches) and fail closed with an explicit audit flag if `LANDLOCK_CREATE_RULESET_VERSION` is unavailable (`< Linux 5.13`).

### 2. Mandatory Fixes for `V5` (`Kira-GraphBM25`, Score: 81)
1. **Enforce `<= 8 KiB` Scope Discipline:** Keep `src/ai/kira_graph_bm25.c` strictly to the `mmap` query engine + minimal batch segment builder; drop the LSM delta-ring/compaction engine and multi-pattern entity extractor (use simple ASCII identifier/path tokenization and offline/idle atomic rebuilds) so total binary delta stays `<= 7.5 KiB`.
2. **Harden `mmap` Header & CSR Validation:** Never cast packed header offsets directly; at `mmap` open, verify `map_len >= sizeof(hdr)`, 8-byte alignment for `off_binvecs`/`off_c2e_csr`/`off_e2c_csr`, checked multiplication bounds for every section, and monotonic `c2e_off[i] <= c2e_off[i+1] <= num_c2e_edges` (same for `e2c_off`) to guarantee zero OOB reads on malformed segments.
3. **Portable SWAR `popcnt64` & Bounded Stack:** Implement an inline C11 SWAR 64-bit popcount fallback when `!defined(__POPCNT__)` (no `libgcc` call overhead) and pass the entity/candidate scratchpad via a caller-owned `<= 8 KiB` buffer rather than placing `16 KiB` on the stack under `-fstack-protector-strong`.

### 3. Mandatory Fixes for `V1` (`Kira-BitPack158`, Score: 76)
1. **Remove `16 KiB` Stack Frame:** Move `vlut[128][16][4]` (`16 KiB`) out of stack allocation into a caller-supplied arena/scratch pointer (keeping stack usage `<= 4 KiB` under `-fstack-protector-strong`).
2. **Real Runtime SIMD Dispatch:** Replace compile-time-only `#if defined(__AVX2__)` with `__attribute__((target("avx2")))` + runtime `__builtin_cpu_supports("avx2")` dispatch for split-byte (`lut_lo`/`lut_hi`) `vpshufb`, and revise portable scalar latency projections downward to realistic `5–8 tok/s` on dual-core CPUs.
3. **Trim Scope to `TQ2_0` + `I2_S` First:** Defer `TQ1_0` base-3 unpacking (which is compute-bound on weak dual-core CPUs for only 18% size savings) to keep the initial module strictly `<= 5.5 KiB` `.text`+`.rodata` with zero dual-core decode cliffs.

---

# Adversarial Critic C2 Report — Security, Prompt-Injection & Memory-Safety Red-Team

**Cycle:** KiraOS v0.1.0-alpha AI Intelligence Self-Reward Cycle 15 (Study 103)  
**Critic Role:** C2 (Security, Prompt-Injection & Memory-Safety Red-Teamer)  
**Baseline:** `build/kira-ai` (`348,736 B` / `340.6 KiB`, 50 `.c` files, pure C11, `libc.so.6` + `libm.so.6` ONLY, `-D_FORTIFY_SOURCE=3 -fstack-protector-strong`, `0 B` static `.bss`, `0600+SO_PEERCRED`, 24 KiraMCP-v2 tools).

---

## 1. Score Table

| ID | Score | Verdict | Key Security/Safety Critique |
| :--- | :---: | :---: | :--- |
| **V4** | 87 | BUILD_NOW | Highest real threat-model impact (closes CaMeL argument-injection & kernel-confinement gap between `T1` and `U4`); requires P0 fixes for `fork()` `session_key` wipe (`MADV_WIPEONFORK`), single-use nonce enforcement, `openat2` fd-passing, and `AUDIT_ARCH` seccomp checks. |
| **V1** | 82 | BUILD_NOW | Strongest C11 memory-safety hygiene (checked mul, `memcpy` ABI, zeroed 16-entry LUT, `fp16` NaN check, `-127..127` overflow proof); requires P0 fixes for `amax == 0.0f` `NaN` UB, `I2_S` FP32 scale validation, and `mmap` TOCTOU/`SIGBUS` handling. |
| **V6** | 78 | BUILD_NEXT | Solid `SOCK_SEQPACKET` + `U6` epoch-sync transport, but blocked from `BUILD_NOW` by WAL undo TOCTOU/hardlink-overwrite flaws, unauthenticated same-UID `SUX_RISK_IRREVERSIBLE` confirmation spoofing (depends on V4), and non-zeroized aborted keystroke secrets. |
| **V2** | 76 | BUILD_NEXT | Good Badc FSM-rollback discipline and bounded `80 B` stack tree, but sharing `os_ring`/`table` across KiraMCP-v2 outputs leaks `U4` `TAINT_SENSITIVE` data via timing and $M>1$ greedy non-determinism; also has KV-boundary OOB, `epoch` wrap, and `n_nodes == 1` div-by-zero bugs. |
| **V3** | 69 | DEFER | Multiple C11 bugs (`head_dim > 128` fixed-array OOB on Gemma-class models, 32-bit `mmap`/`meta` mul overflow, `ceilf` -> `128` `int8_t` wrap, hardcoded 4 KiB/8 KiB page size breaking ARM64 16K/64K) plus prompt-injection safety regression (pinning only page 0 leaves long system prompts evictable). |
| **V5** | 67 | DEFER | High-risk custom `mmap` binary format with zero header/alignment/CSR-monotonicity validation (`uint32_t` `num_chunks+1` wrap, `e2c_off` underflow, 24-bit `KIRA_EDGE_ID` OOB, unbounded varint reads, infinite probe loop in 512-slot stack table) and trivial syntactic CSR graph-poisoning without `U4` chunk taint. |
| **V7** | 58 | REJECT | Broken Linux VM semantics (`madvise(MADV_DONTNEED)` on `MAP_SHARED` does not evict page cache), severe C11 overflows (`n_layers * n_experts` 32-bit wrap, unvalidated `file_off + byte_len` OOB, `floor_page - ceil_page` `size_t` underflow), `RLIMIT_MEMLOCK` crypto starvation, and adversarial-routing I/O DoS. |

---

## 2. Detailed Red-Team Findings per Proposal

### V4: `Kira-CapGate` (Score: `87` — `BUILD_NOW`)
- **Real Impact vs. Security Theater:** Genuine, high-leverage defense. `T1` (`kira_mcp_pin.c`) pins static manifests and `U4` (`kira_ifc.c`, `kira_quarantine.c`) tracks taint, but neither enforces deterministic per-argument allowlists or kernel-enforced syscall confinement on the 24 KiraMCP-v2 handlers. `Kira-CapGate` directly closes CVE-2025-6514-class argument injection and confused-deputy exfiltration at `< 5 µs` overhead.
- **Vulnerabilities Identified:**
  1. **P0 — `fork()` `session_key` Exposure:** `fork()` duplicates the parent's address space, copying `ctx->session_key[32]` into the T2/T3 tool child. A memory-disclosure bug inside a sandboxed handler leaks `session_key`, allowing arbitrary forgery of T3 `KIRA_RIGHT_USER_CONFIRM` tokens.
  2. **P0 — `remaining_uses > 1` Replay Paradox:** `remaining_uses` lives inside the MAC'd token while `replay_bitmap` is 1 bit per nonce. Allowing `remaining_uses > 1` either breaks after 1 use or permits unlimited replay of the original token. Additionally, `nonce < replay_base` rejection is unspecified.
  3. **P0 — `KIRA_ARG_REL_PATH` TOCTOU / Symlink Escape:** Validating a path string in `kira_cap_verify_call()` and passing the string to a handler that later calls `open()`/`stat()` is vulnerable to symlink swaps.
  4. **P0 — Seccomp-BPF Architecture Confusion & T0 Landlock Mismatch:** Hardcoding x86_64 syscall numbers without `AUDIT_ARCH_X86_64`/`AUDIT_ARCH_AARCH64` + `__X32_SYSCALL_BIT` checks allows 32-bit `int 0x80` / x32 bypasses on x86_64 and breaks ARM64. Also, T0's `/proc`+`/sys`-only Landlock ruleset contradicts `kira_gguf_inspect` and `kira_pkg_verify` needing user file reads.
  5. **P1 — Unbound Confirmation & Padding Leaks:** `KIRA_RIGHT_USER_CONFIRM` is a bare flag bit rather than bound to `(tool_id, sha256(canonical_args))`; `reserved[7]` must be explicitly zeroed before MACing `bytes[0..47]`; MAC comparison must use a volatile constant-time barrier (not `memcmp()`).

### V1: `Kira-BitPack158` (Score: `82` — `BUILD_NOW`)
- **Real Impact vs. Security Theater:** Strong defensive C11 kernel engineering—`__builtin_mul_overflow`, `memcpy` wire reads, 16-entry zero-padded nibble LUT (eliminating trit-3 OOB by construction), `fp16` `NaN`/`Inf` rejection, and proven `128 * 254 = 32,512 <= INT16_MAX` overflow bound.
- **Vulnerabilities Identified:**
  1. **P0 — `amax == 0.0f` Division-by-Zero UB:** In `Q8_SYM`, an all-zero activation slice sets `s_x = 0.0f`, producing `0.0f / 0.0f = NaN`. Casting `NaN` to `int8_t`/`int16_t` is C11 Undefined Behavior and poisons `lut` and `row_sum`.
  2. **P0 — Unvalidated `I2_S` External Scale & Tail Bounds:** Load-time validation checks `fp16 d_f16` for `TQ1_0`/`TQ2_0`, but omits `isfinite()` and exact payload-length validation for `I2_S`'s trailing FP32 per-tensor scale.
  3. **P1 — `mmap(MAP_PRIVATE)` TOCTOU & `SIGBUS`:** Concurrent file truncation triggers `SIGBUS` crash (DoS); concurrent file modification of clean page-cache pages can inject `0x7E00` (`NaN`) into `d_f16` *after* load-time validation.
  4. **P1 — `16 KiB` Stack Frame (`vlut[128][16][4]`):** Safe on 8 MiB main stacks, but hazardous on small worker stacks under `-fstack-protector-strong` / `-fstack-clash-protection`; caller-owned scratch should be used for `N_TILE > 1`.

### V6: `Kira-StreamUX` (Score: `78` — `BUILD_NEXT`)
- **Real Impact vs. Security Theater:** `AF_UNIX` `SOCK_SEQPACKET` + `0600` + `SO_PEERCRED` eliminates partial-frame parser bugs and shares `epoch_id` cleanly with `U6 Kira-BargeUX`. However, its OS-action undo and confirmation layers have exploitable gaps.
- **Vulnerabilities Identified:**
  1. **P0 — WAL Undo TOCTOU & Hardlink Backup Corruption:** (a) Checking `current_sha256 == sha256_after` on a path and then calling `renameat()` is a classic path-swap/symlink TOCTOU. (b) Hardlink backups for files `> 64 KiB` fail on non-owned files (`fs.protected_hardlinks=1`) and are **silently clobbered** whenever a tool edits the target in-place (`O_WRONLY | O_TRUNC`).
  2. **P0 — Same-UID IPC Spoofing on `SUX_RISK_IRREVERSIBLE`:** `SO_PEERCRED` UID equality allows any compromised same-UID process (browser, script, Electron app) to connect to `kira-streamux.sock` and forge `SUX_MSG_SUBMIT_TURN`, `SUX_MSG_UNDO_REQUEST`, or an unverified "signed confirmation token." Must delegate confirmation tokens to `V4 Kira-CapGate`.
  3. **P1 — Aborted Keystroke Secret Persistence:** If a user accidentally types a password in Spotlight and backspaces it, `O(1)` KV pointer rollback leaves the sensitive tokens/activations in `draft_tokens[]` and KV RAM without `explicit_bzero()`.
  4. **P1 — Framing & Pre-Budget BPE DoS:** Must verify `recvmsg()` exact length (`== sizeof(hdr) + payload_len`, `!MSG_TRUNC`), clamp `draft_tokens <= 256` on valid UTF-8 boundaries, and rate-limit `SUX_MSG_KEYSTROKE_DELTA` BPE work server-side (before `warm_budget_ns` checks).

### V2: `Kira-NgramDraft` (Score: `76` — `BUILD_NEXT`)
- **Real Impact vs. Security Theater:** Commendably addresses the Nov 2026 Badc logits-processor rollback bug and bounds CPU tree verification to `8` nodes. However, cross-tier history ingestion introduces a subtle `U4` isolation breach.
- **Vulnerabilities Identified:**
  1. **P0 — Cross-Tier `os_ring` Taint/Timing & Non-Determinism Leak:** Ingesting `TAINT_SENSITIVE` KiraMCP-v2 outputs (`kira_env`, `kira_audit`, `kira_procs`) into the session-persistent `os_ring` / `table[4096]` shared with untrusted prompts allows (a) a timing oracle probing secret substrings via acceptance speedup, and (b) greedy output perturbation via V2's own admitted $M > 1$ GEMM reduction non-determinism.
  2. **P0 — KV-Cache Context-Boundary OOB & Unvalidated Token IDs:** Writing `M <= 8` speculative tree nodes to `[pos .. pos + M - 1]` overflows `kira_kvcache.c` when `pos + M > kv_max_ctx`. Unchecked `next_tok >= vocab_size` causes OOB embedding reads.
  3. **P1 — `uint16_t epoch` Wraparound & EWMA Div-by-Zero:** `epoch` wrapping to `0` after 65,536 resets resurrects stale table entries; `n_nodes <= 1` divides by `0` in `ewma_alpha`, permanently poisoning the governor with `NaN`.

### V3: `Kira-SparseKV` (Score: `69` — `DEFER`)
- **Memory-Safety Bugs:**
  - `head_dim > KIRA_SKV_MAX_HEAD_DIM (128)` overflows `k_min_q[128]`/`k_max_q[128]` (breaks Gemma 2/3 `head_dim = 256` models).
  - `L * H_kv * max_pages * os_bytes_per_pg` computed in `uint32_t` silently wraps at 4 GiB before `mmap`, causing catastrophic OOB writes.
  - Outward `ceilf(max_k / k_scale)` can produce `128.0f`, overflowing `int8_t` (`127`) to `-128` and inverting the upper bound; `k_scale == 0.0f` causes `NaN` UB.
  - Hardcoded `4096`/`8192` `os_bytes_per_pg` fails `madvise()` alignment on ARM64 Linux 16 KiB / 64 KiB page kernels.
- **Prompt-Injection Safety Regression:** Pinning only page `0` (16 tokens in INT8, 32 in 4-bit) leaves pages `1..37` of a real 200–600 token KiraOS system/policy prompt unpinned. An attacker's long document with high-norm "sponge keys" can evict/skip system safety instructions out of Top-$K_l$.

### V5: `Kira-GraphBM25` (Score: `67` — `DEFER`)
- **Memory-Safety Bugs (Critical Unvalidated Binary Parser):**
  - Direct pointer casts from `base + hdr->off_*` to `uint64_t*`/`uint32_t*` without alignment checks cause C11 UB / ARM64 `SIGBUS`.
  - `uint32_t` overflow on `num_chunks + 1` / `num_entities + 1` and section-size additions; no check that `e2c_off[]`/`c2e_off[]` are monotonically non-decreasing (`e2c_off[e+1] - e2c_off[e]` underflows to `~4B`!).
  - Unvalidated 24-bit `KIRA_EDGE_ID(e)` (`0..16.7M`) indexes `e2c_off[]`, `chunk_lens[]`, and `tombstones[]` out of bounds; `tombstones` has no length field in `kira_gbm25_ctx_t`.
  - Unbounded delta-varint decoder can read past `map_len` or wrap `doc_id`; `df > num_chunks` causes `IDF` `NaN`.
  - 512-slot stack open-addressed hash table enters an **infinite linear-probe loop** if `> 512` distinct entities are scattered from 128 seed chunks × 12 entities.
- **Indirect Prompt Injection:** Deterministic syntactic entity extraction (`POSIX paths`, `CamelCase`, `CVE` IDs) + missing per-chunk `U4` taint bits allow any untrusted file stuffed with OS keywords (`kira_audit`, `/etc/...`) to hijack 1-hop CSR PPR and inject payloads into unrelated local queries.

### V7: `Kira-MoEStream` (Score: `58` — `REJECT`)
- **Broken Linux VM Semantics:** `madvise(MADV_DONTNEED)` on a `MAP_SHARED` read-only file mapping only unmaps PTEs and **does not evict clean pages from the Linux page cache** (unlike `posix_fadvise(POSIX_FADV_DONTNEED)`), invalidating its core anti-`zram` reclamation claim.
- **Memory-Safety Bugs:** `n_layers * n_experts` 32-bit overflow in `slots` allocation; missing `file_off <= mmap_len && byte_len <= mmap_len - file_off` bounds checks; `floor_page(off + len) - ceil_page(off)` underflows `size_t` to `~2^64` for experts `< 2` pages; `MAP_SHARED` file truncation causes `SIGBUS` crash.
- **Security & DoS:** Consuming `75%` of `RLIMIT_MEMLOCK` starves locked-memory crypto keys in the user session; adversarial high-entropy prompts force 100% cold-expert misses, saturating NVMe/eMMC I/O queues on dual-core laptops; `0.24 ms` vs `22 ms` hit/miss gap creates a high-SNR expert-routing timing side-channel.

---

## 3. Mandatory P0/P1 Security Preconditions (All Proposals Scored `>= 75`)

### V4 (`Kira-CapGate`, Score 87 — `BUILD_NOW`)
- **[P0-1] Fork Secret Isolation:** Allocate `session_key` in a page marked `madvise(..., MADV_WIPEONFORK)` AND call `explicit_bzero(ctx->session_key, sizeof(ctx->session_key))` immediately in every `fork()`ed child before invoking any tool handler.
- **[P0-2] Strict Single-Use Replay Window:** Eliminate multi-use tokens (`remaining_uses` fixed to `1`); strictly reject any token with `nonce < ctx->replay_base || nonce >= ctx->next_nonce` or already set in `replay_bitmap`.
- **[P0-3] FD-Pinned Path Resolution:** Enforce `openat2(dirfd, rel_path, &(struct open_how){.flags = O_NOFOLLOW | ..., .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS})` inside `Kira-CapGate` and pass the opened `fd` (never a raw path string) to handlers.
- **[P0-4] Architecture-Safe Seccomp-BPF & T0 Scope:** Verify `seccomp_data.arch == AUDIT_ARCH_X86_64` (rejecting `nr & __X32_SYSCALL_BIT`) or `AUDIT_ARCH_AARCH64` per target ISA; grant `kira_gguf_inspect`/`kira_pkg_verify` explicit read-only FD handoff rather than broadening T0 Landlock.
- **[P1-1] Argument-Bound Confirmation & Constant-Time MAC:** Bind `KIRA_RIGHT_USER_CONFIRM` MAC to `(tool_id, sha256(canonical_args))`; zero `reserved[7]` before MACing; add `_Static_assert(sizeof(kira_cap_token_t) == 64)`; use a volatile constant-time byte-comparison loop.

### V1 (`Kira-BitPack158`, Score 82 — `BUILD_NOW`)
- **[P0-1] Zero-Activation Guard:** In `Q8_SYM`, if `amax == 0.0f` (or `!isfinite(amax)`), zero the quantized slice `a[0..255]` and set `s_x = 0.0f` without dividing.
- **[P0-2] Complete `I2_S` Validation:** Validate exact `I2_S` tensor byte length (including trailing FP32 scale) with `__builtin_mul_overflow` and reject `!isfinite(scale)` before GEMV dispatch.
- **[P1-1] `mmap` TOCTOU / `SIGBUS` Hardening:** Verify `S_ISREG` + immutable size via `fstat()` before mapping, re-check `(d_f16 & 0x7C00u) != 0x7C00u` on decode hot path (1-cycle bitmask, eliminates post-load `NaN` injection), and document `SIGBUS` guard contract with `kira_gguf.c`.
- **[P1-2] Bounded Stack Usage:** Move `16 KiB` `vlut[128][16][4]` to caller-provided arena scratch for `N_TILE > 1` so all stack frames stay `< 4.5 KiB` under `-fstack-protector-strong`.

### V6 (`Kira-StreamUX`, Score 78 — `BUILD_NEXT`)
- **[P0-1] TOCTOU-Free WAL Pre-Image & Restore:** Remove hardlink backups (unsafe under in-place edits and `fs.protected_hardlinks`); pin parent `dirfd` + `O_NOFOLLOW`, copy pre-image into `0600` WAL storage, and verify `(dev, ino, sha256_after)` before atomic `renameat()` restore.
- **[P0-2] Authenticate Confirmations via `V4 Kira-CapGate`:** Reject bare client-claimed confirmations on `SUX_RISK_IRREVERSIBLE`; require a `V4` MAC'd capability token bound to `(epoch_id, tool_id, sha256(args))` plus session-init secret handshake (not UID-only `SO_PEERCRED`).
- **[P1-1] Zeroize Aborted Keystroke Buffers:** Call `explicit_bzero()` on discarded `draft_tokens[]` suffixes and zero/overwrite evicted scratch KV pages on backspace, clear, or `U6` barge-in.
- **[P1-2] Strict `SOCK_SEQPACKET` Validation & Server-Side Rate Limit:** Reject frames with `MSG_TRUNC`, `n < sizeof(kira_sux_hdr_t)`, or `n != sizeof(kira_sux_hdr_t) + hdr.payload_len`; clamp `draft_tokens <= 256` on valid UTF-8 codepoint boundaries; enforce server-side token-bucket rate limiting on `SUX_MSG_KEYSTROKE_DELTA` before BPE execution.

### V2 (`Kira-NgramDraft`, Score 76 — `BUILD_NEXT`)
- **[P0-1] `U4` Taint Partitioning:** Never ingest `TAINT_SENSITIVE` (T1: `kira_env`, `kira_audit`, `kira_procs`, `kira_fd`, `kira_net`) outputs into `os_ring` or `table`; isolate P-LLM vs. Q-LLM n-gram contexts and enforce `deterministic_mode = 1` on T2/T3 security-critical planning turns.
- **[P0-2] KV-Boundary & Vocab Bounds Checks:** Clamp `active_budget` to `min(active_budget, kv_max_ctx - pos)` before speculative KV writes; validate `tok < vocab_size` on every ingestion and tree expansion.
- **[P1-1] Epoch Wraparound & EWMA Guard:** On `++ctx->epoch == 0`, `memset(ctx->table, 0, sizeof(ctx->table))` and set `ctx->epoch = 1`; guard `if (tree->n_nodes > 1)` before updating `ewma_alpha`.

---

# Adversarial Critic C3 Audit — Developer Experience, Product ROI & Anti-Duplication Gatekeeper

**Cycle:** KiraOS v0.1.0-alpha AI Intelligence Self-Reward Cycle 15 (Study 103)  
**Baseline Ground Truth:** `build/kira-ai` = `348,736 B` (`340.6 KiB`, `50` `.c` files, `45,785` LOC, `24` KiraMCP-v2 tools, `libc.so.6` + `libm.so.6` ONLY, `0 B` new static `.bss`, `<= 8 KiB` delta per module).  
**Gatekeeper Mandate:** Ruthlessly prevent subsystem bloat across an already dense 50-file `src/ai/` tree. Recommend `BUILD_NOW` for at most 2–3 highest-ROI proposals; `BUILD_NEXT`, `DEFER`, or `REJECT` redundant or premature proposals.

---

## 1. Executive Score Table

| ID | Score | Verdict | Key ROI & Anti-Duplication Critique |
| :--- | :---: | :---: | :--- |
| **V6** | 91 | `BUILD_NOW` | Highest visible end-user ROI on `v0.1.0-alpha` (sub-50 ms perceived TTFT + instant `Ctrl+Z` OS action undo); glues existing `kira_bpe.c`, `S3`, `U6`, and `kira_undo_wal.c` rather than reinventing them. Keep `SOCK_SEQPACKET` strictly scoped to local `kira-shell` IPC so it does not duplicate `kira_jsonrpc.c`/`kira_sse.c`. |
| **V5** | 85 | `BUILD_NOW` | High universal, model-agnostic ROI (`< 2 ms` hybrid search over OS configs/logs/code at `~1.7–4.2 MiB` RSS) with genuinely new `mmap` BM25F + 256-bit Hamming + deterministic zero-LLM 1-hop entity CSR consuming `U5` tombstones. Must become `kira_rag_index.c`'s persistent backend rather than a 6th disconnected search module. |
| **V4** | 76 | `BUILD_NEXT` | High security ROI for Landlock LSM + seccomp-bpf kernel confinement and T0–T3 tiers across all 24 KiraMCP-v2 tools, **but fails anti-duplication**: ignores existing `kira_cap_delegate.c`, `kira_arg_sanitize.c`, and `kira_schema.c` (10 security files already exist in `src/ai/`). Hold until refactored to consolidate those modules rather than adding an 11th security file. |
| **V1** | 72 | `BUILD_NEXT` | Zero duplication (`kira_quant_q4k.c`/`kira_quant_iq4.c` only cover 4-bit) and clean `int16_t` overflow-free LUT engineering for 2 GiB laptops, but narrow immediate `v0.1.0-alpha` ROI: native 1.58-bit GGUF models are scarce and lag 4-bit Qwen/Gemma/Llama on tool-calling/IFEval, leaving mainstream users with `0%` gain today. |
| **V3** | 54 | `DEFER` | Premature 32K long-context optimization on 2–4 GiB dual-core laptops where `T2` (`kira_turbo_kv.c`) + `U7` (`kira_ctx_compact.c`) already bound interactive KV size. Piles a **5th** KV module onto `kira_kvcache.c`/`kira_paged_kv_quant.c`/`S3`/`T2` with a `58 MiB` 32K metadata floor and `~18.7 ms/tok` scoring overhead (`0.72 ms × 26` layers). |
| **V7** | 49 | `DEFER` | Premature `8.5–20 GiB` sparse MoE streaming on 2–4 GiB laptops. Degrades to unusable `0.5–2.0 tok/s` on budget eMMC/SATA storage, hits `RLIMIT_MEMLOCK` `EPERM` on default non-root Linux installs, and overlaps `kira_moe_router.c` + `kira_ai_sched_io.c` for a niche power-user workload. |
| **V2** | 41 | `REJECT` | Direct subsystem duplication: `src/ai/` already has `kira_spec_decode.c` AND Cycle 12 `S2` (`kira_suffix_spec.c`). Adding a **3rd** speculative decoder (`kira_ngram_draft.c`) plus fragile 8-byte bitmask hooks in `kira_flash_attn.c` hurts DX and maintainability; salvage only its Badc rollback fix and EWMA governor into `S2`. |

---

## 2. Anti-Duplication Matrix vs. Existing `src/ai/` Inventory (`50` Files)

| Subsystem | Already in `src/ai/` (Cycles 1–14) | Cycle 15 Proposal | Duplication Severity & Assessment |
| :--- | :--- | :--- | :--- |
| **Shell UX / IPC / Undo** | `kira_barge_ux.c` (`U6`), `kira_chat_ui.c`, `kira_sse.c`, `kira_wsock.c`, `kira_jsonrpc.c`, `kira_undo_wal.c` | **V6 `Kira-StreamUX`** | **Low (Glue Layer):** Bridges `kira_bpe.c`, `S3`, `U6`, and `kira_undo_wal.c` into `kira-shell`. Guard against turning `SOCK_SEQPACKET` into a 4th generic RPC transport. |
| **Local RAG / Search** | `kira_rag_index.c` (`U5`), `kira_filtered_rag.c` (`T4`), `kira_search.c`, `kira_vec.c`, `kira_chunk.c` | **V5 `Kira-GraphBM25`** | **Moderate (5 existing files):** Reuses `U5` tombstones and adds genuinely missing `mmap` BM25F + 1-bit Hamming + 1-hop CSR, but must replace/back `kira_rag_index.c` instead of coexisting independently. |
| **MCP Security / Policy** | `kira_cap_delegate.c`, `kira_arg_sanitize.c`, `kira_schema.c`, `kira_mcp_pin.c` (`T1`), `kira_ifc.c` + `kira_quarantine.c` (`U4`), `kira_output_guard.c`, `kira_skill_cfi.c`, `kira_tripwire.c`, `kira_loop_breaker.c` | **V4 `Kira-CapGate`** | **High (10 existing files):** Proposal only contrasts against `T1`/`U4` while silently duplicating capability attenuation (`kira_cap_delegate.c`), arg sanitization (`kira_arg_sanitize.c`), and schema validation (`kira_schema.c`). Only Landlock/seccomp-bpf + T0–T3 table is truly new. |
| **Weight Quantization** | `kira_gemm.c`, `kira_gguf.c`, `kira_quant_q4k.c`, `kira_quant_iq4.c` | **V1 `Kira-BitPack158`** | **None:** Sub-2-bit ternary weight kernels (`TQ1_0`/`TQ2_0`/`I2_S`) are genuinely absent and hook cleanly into `kira_gemm.c`'s quant switch. |
| **KV Cache Management** | `kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c` (`S3`), `kira_turbo_kv.c` (`T2`), `kira_ctx_compact.c` (`U7`) | **V3 `Kira-SparseKV`** | **High (5 existing files):** Introduces a 5th KV slab/allocator (`mmap kv_arena`) instead of extending `kira_paged_kv_quant.c` / `S3`. |
| **MoE / Storage I/O** | `kira_moe_router.c`, `kira_ai_sched_io.c` | **V7 `Kira-MoEStream`** | **Low-Moderate:** Storage-backed LRU expert paging is new, but belongs inside `kira_moe_router.c` + `kira_ai_sched_io.c` rather than a new standalone module. |
| **Speculative Decoding** | `kira_spec_decode.c`, `kira_suffix_spec.c` (`S2`) | **V2 `Kira-NgramDraft`** | **Critical (2 existing files):** Direct replacement/competitor to `S2 Kira-SuffixSpec`; shipping 3 speculative decoding files in `src/ai/` is unacceptable bloat. |

---

## 3. Product ROI & Developer Experience (DX) Critique

### `BUILD_NOW` (Maximum 2 Selected)

1. **`V6 Kira-StreamUX` (91 — `BUILD_NOW`):**
   - **Why now:** Every `v0.1.0-alpha` user immediately experiences two flagship OS-native wins regardless of model choice: perceived TTFT dropping from `140–320 ms` to `18–38 ms` via keystroke-debounced speculative prefix warming, and one-click `Ctrl+Z` rollback of AI OS actions backed by `kira_undo_wal.c` with SHA-256 conflict detection.
   - **DX Guardrail:** Implement as a strict protocol/orchestration bridge (`<= 5.8 KiB`) calling existing `kira_bpe.c`, `kira_radix_sink_kv.c`, `kira_barge_ux.c`, and `kira_undo_wal.c`. Do not duplicate WAL file logic or JSON-RPC framing.

2. **`V5 Kira-GraphBM25` (85 — `BUILD_NOW`):**
   - **Why now:** Delivers immediate, model-agnostic value for both end-users (fast local search over `/etc`, docs, logs, notes) and open-source contributors (sub-2 ms code/symbol retrieval via 3× field-weighted BM25F + deterministic zero-LLM syntactic entity CSR + 32 B/chunk Hamming vectors). Keeps RSS at `~1.7–4.2 MiB` for 10K–100K chunks—ideal for 2–4 GiB laptops.
   - **DX Guardrail:** Wire directly behind `kira_rag_index.c` (`U5`) and `kira_filtered_rag.c` (`T4`) as the single immutable `mmap` segment format, delegating optional top-32 reranking to `kira_vec.c` and retiring redundant flat lexical scans in `kira_search.c`.

---

## 4. Concrete Salvage & Merge Guidance for Non-`BUILD_NOW` Proposals

### `V4 Kira-CapGate` (76 — `BUILD_NEXT`, Consolidation Required)
- **Why not `BUILD_NOW`:** Shipping `kira_cap_gate.c` as written would leave `src/ai/` with **11** overlapping security files (`kira_cap_delegate.c`, `kira_arg_sanitize.c`, `kira_schema.c`, `kira_mcp_pin.c`, `kira_ifc.c`, `kira_quarantine.c`, etc.), creating a confusing maintenance surface where contributors do not know which sanitizer or capability checker is authoritative.
- **Concrete Merge Path (Next Cycle):**
  1. **Do NOT create `kira_cap_gate.c` as a parallel stack.** Fold the 128-bit HMAC-SHA256 single-use token + 64-slot replay bitmap + `T1` `manifest_prefix` binding directly into **`kira_cap_delegate.c`**.
  2. Wire the `U4` taint-to-sink check (`allow_tainted`) and ASCII/path rules into existing **`kira_arg_sanitize.c`** + **`kira_schema.c`**.
  3. Add only the genuinely missing OS primitive—the static 24-tool T0–T3 blast-radius policy table and forked-worker **Linux Landlock LSM + seccomp-bpf** confinement (`~2.8 KiB` net delta instead of `~6.5 KiB`)—with `_Static_assert(POLICY_COUNT == KIRA_MCP_TOOL_COUNT)`.

### `V1 Kira-BitPack158` (72 — `BUILD_NEXT`)
- **Why not `BUILD_NOW`:** Technically clean and zero-duplication, but `v0.1.0-alpha` users running standard Qwen/Gemma/Llama `Q4_K`/`IQ4` models get zero benefit until native 1.58-bit models achieve competitive tool-calling and instruction-following quality.
- **Concrete Salvage/Staging Path:**
  1. Keep V1's exact `TQ2_0` / `I2_S` 2-trit nibble LUT (`4 KiB` stack tile, `int16_t` overflow-free clamping to `[-127, +127]`) and `N <= 4` Vec-LUT prefill micro-tile ready for the next release once a high-accuracy 1.58-bit tool-calling GGUF ships.
  2. **Trim scope on implementation:** Drop `TQ1_0` base-3 unpacking initially (or gate behind a compile flag)—as V1 admits, `TQ1_0` costs `15–25%` extra CPU cycles on weak dual-core CPUs for only `18%` smaller weights, while `TQ2_0`/`I2_S` maps directly to nibble lookups in `~3.2 KiB` `.text`.

### `V3 Kira-SparseKV` (54 — `DEFER`)
- **Why `DEFER`:** Solves a 32K-context problem that rarely occurs on 2–4 GiB dual-core laptops already protected by `T2` (`kira_turbo_kv.c`) and `U7` (`kira_ctx_compact.c`), while adding a 5th KV module, a `58 MiB` metadata floor at 32K, and `~18.7 ms/token` CPU page-scoring overhead.
- **Concrete Salvage/Merge Path:**
  1. First unify `kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira_radix_sink_kv.c`, and `kira_turbo_kv.c` under a single 4 KiB-aligned paged KV arena.
  2. Salvage **only** V3's outward-rounded `int8_t` `k_min_q`/`k_max_q` page bounds and hysteresis-gated `madvise(MADV_PAGEOUT)` (gated on `kira_zram` presence) as an optional compile/runtime tier inside **`kira_paged_kv_quant.c`** once `>= 16K` local contexts become a real workload.

### `V7 Kira-MoEStream` (49 — `DEFER`)
- **Why `DEFER`:** Targeting `8.5–20 GiB` MoE models on 2–4 GiB laptops yields `0.5–2.0 tok/s` on eMMC/SATA and fails `mlock()` under default `RLIMIT_MEMLOCK`. Poor ROI relative to optimizing 1B–3B dense models for `v0.1.0-alpha`.
- **Concrete Salvage/Merge Path:**
  1. Do not create `kira_moe_stream.c`. Salvage the **2-hit admission filter**, **interior-page-clipped `madvise(MADV_DONTNEED)`** (preventing `zram` pollution), and **prefill-vs-decode mode switch** directly into **`kira_moe_router.c`** + **`kira_ai_sched_io.c`** when KiraOS targets 8+ GiB NVMe machines post-alpha.

### `V2 Kira-NgramDraft` (41 — `REJECT`)
- **Why `REJECT`:** Pure anti-duplication gatekeeper veto. Maintaining three speculative decoders (`kira_spec_decode.c`, `kira_suffix_spec.c`, and `kira_ngram_draft.c`) fragments `src/ai/` and adds fragile causal-bitmask coupling to `kira_flash_attn.c` for a linear-to-tree gain that risks P99 latency regressions on 2-core CPUs.
- **Concrete Salvage/Merge Path (High-Value Fixes Only):**
  1. **Immediately port the Badc processor-prefix contract** (snapshot/rollback of `kira_xgram_mask.c` FSM + `kira_sampler.c` cursor so unverified draft tokens never corrupt probabilities) into **`kira_spec_decode.c`** / **`kira_suffix_spec.c`**.
  2. **Port the Adaptive EWMA CPU Governor** (`ewma_alpha < 0.45 -> bypass` for 16 tokens) and `deterministic_mode` flag into **`kira_suffix_spec.c`** (`~40 LOC`, `0 B` `.bss`) to eliminate creative-prompt regressions.
  3. **Optional later swap:** If `kira_suffix_spec.c`'s pointer-based suffix tree shows L2 thrashing in `make bench`, replace its internal index *in-place* with V2's 64 KiB 4-probe open-addressed hash table—**never** as a third file.

---

## Frontier Researcher Proposals (`V1`–`V7`)

---

# Proposal V1: `Kira-BitPack158` — Pure-C11 1.58-Bit / 2-Bit LUT-Based Ternary GEMV & GGUF Unpacker

**Cycle:** KiraOS v0.1.0-alpha AI Intelligence Self-Reward Cycle 15 (Study 103)  
**Target Module:** `src/ai/kira_bitpack158.c` (integrates with `kira_gguf.c`, `kira_gemm.c`, `kira_quant_q4k.c`, `kira_quant_iq4.c`)  
**Baseline Ground Truth:** `build/kira-ai` = `348,736` bytes (`340.6 KiB`, `50` `.c` files, `45,785` LOC), `libc.so.6` + `libm.so.6` ONLY, `-D_FORTIFY_SOURCE=3 -fstack-protector-strong`, `0` GCC 15 warnings, `0 B` new static `.bss`, `<= 8 KiB` binary delta.

---

## 1. Problem Statement & Architectural Fit

`kira-ai` currently supports 4-bit block quantization (`kira_quant_q4k.c`, `kira_quant_iq4.c`) and KV-cache compression (`kira_turbo_kv.c`, `kira_paged_kv_quant.c`), but lacks native sub-2-bit ternary weight kernels. On KiraOS's target **dual-core 2–4 GiB RAM laptops**, a 2B–3B parameter `Q4_K_M` model requires `1.1–1.8 GiB` for weights alone—leaving minimal headroom for the kernel, compositor, and KV cache before triggering `zram` swap thrashing.

`Kira-BitPack158` introduces a pure-C11, zero-`.bss`, lookup-table (LUT) mixed-precision GEMV engine (`mpGEMV`) and hardened GGUF block unpacker supporting `TQ1_0` (`1.6875 bpw`), `TQ2_0` (`2.0625 bpw`), and `I2_S` (`2.0 bpw`). It eliminates floating-point weight multiplications during decode, cuts a 2B model's active weight footprint to `~420–560 MiB`, and fits cleanly within `<= 6.5 KiB` of binary delta.

---

## 2. 2025–2026 SOTA Evidence

1. **`bitnet.cpp` & BitNet b1.58 2B4T (2025–2026):** Microsoft's system paper introduces Ternary Lookup Table (`TL`) and Int2-with-Scale (`I2_S`) `mpGEMM` kernels delivering up to `6.25×` speedup over FP16 and `2.32×` over low-bit baselines ([arXiv:2502.11880](https://arxiv.org/pdf/2502.11880)). Native ternary models (`BitNet b1.58 2B4T`, trained on 4T tokens) run in `~0.4 GB` RAM at `29 ms` CPU latency and `0.028 J` per inference ([AlphaSignal](https://alphasignal.ai/repo/microsoft-s-bitnet-b1-58-runs-a-100b-ai-model-on-a-single-cpu)). January and July 2026 `microsoft/BitNet` releases added parallel tiled CPU kernels (`1.15×–2.1×` additional speedup) and 1-bit `I2_S` embedding models (`0.6B`/`270M`, `1.32×–2.28×` faster than F16) ([microsoft/BitNet](https://github.com/microsoft/bitnet)).
2. **T-MAC (EuroSys '25):** Replaces weight dequantization and multiply-accumulate with bit-wise table lookups and mirror consolidation, scaling linearly with bit-width for up to `4×` throughput and `70%` energy reduction vs `llama.cpp`—achieving `30 tok/s` single-core on M2-Ultra and `11 tok/s` on Raspberry Pi 5 for BitNet-b1.58-3B ([arXiv:2407.00088](https://arxiv.org/pdf/2407.00088)).
3. **Vec-LUT (MobiSys 2026):** Identifies that scalar LUT kernels underutilize memory bandwidth during multi-token prefill/batching. Constructs a unified token-first vector LUT (`1 -> N` lookup per weight index) with L1-resident tiling (KiB-level LUT, `<10%` cache-miss overhead) and `INT16 -> INT32` hierarchical accumulation, achieving up to `4.2×` (`I1`, `1.60 bpw`) and `2.6×` (`I2`, `2.00 bpw`) speedup over T-MAC/`bitnet.cpp`/`llama.cpp`, and outperforming a mobile NPU by `1.1×` on just 2 CPU cores ([arXiv:2512.06443](https://arxiv.org/html/2512.06443)).
4. **Canonical GGUF Ternary Formats (`TQ1_0` / `TQ2_0`) & Prefill Bottlenecks (2025–2026):** `llama.cpp` standardizes 256-weight super-blocks (`QK_K = 256`) for `TQ1_0` (`54 B` = `qs[48]` base-3 at 5 trits/byte + `qh[4]` at 4 trits/byte + `fp16 d`, `1.6875 bpw`) and `TQ2_0` (`66 B` = `qs[64]` at 4 trits/byte + `fp16 d`, `2.0625 bpw`) ([ggml-org/llama.cpp Discussion #17393](https://github.com/ggml-org/llama.cpp/discussions/17393), [PR #8151](https://app.semanticdiff.com/gh/ggerganov/llama.cpp/pull/8151/overview), [tritium-format](https://docs.rs/tritium-format)). However, `llama.cpp` Issue #27276 (Aug 2026) documents that scalar `TQ2_0` fallbacks spend `85.8%` of prefill time in naive dot products (`1.56×` slower than `Q4_K_M` on `pp512` despite faster `tg128` decode and half the size) ([llama.cpp #27276](https://github.com/ggml-org/llama.cpp/issues/27276)). Single-node CPU evaluations (Oct 2026) confirm `TQ2_0`, `I2_S`, `T-MAC`, and `Vec-LUT` decode at comparable memory-bandwidth-bound rates ([arXiv:2610.28620](https://arxiv.org/html/2610.28620)).

---

## 3. Pure-C11 Design: Data Structures & Algorithm

### 3.1 On-Disk GGUF Block Layouts (Byte-Compatible with `llama.cpp`)

All wire blocks are read via `memcpy()` (never unaligned cast) to guarantee strict-aliasing and alignment safety on both x86-64 and ARM64:

```c
#define KIRA_TQ_BLOCK_ELEMS 256u
#define KIRA_TQ1_0_BYTES    54u   /* qs[48] (240 trits) + qh[4] (16 trits) + fp16 d */
#define KIRA_TQ2_0_BYTES    66u   /* qs[64] (256 trits, 2b each) + fp16 d           */
#define KIRA_I2_S_BYTES     64u   /* 256 trits (2b each); external per-tensor scale */

typedef struct {
    uint8_t  qs[48];   /* 48 * 5 = 240 base-3 trits; valid byte range [0..242] */
    uint8_t  qh[4];    /*  4 * 4 =  16 base-3 trits; valid byte range [0..80]  */
    uint16_t d_f16;    /* IEEE-754 binary16 block scale                        */
} kira_block_tq1_0_t;

typedef struct {
    uint8_t  qs[64];   /* 4 trits/byte, {0,1,2} -> {-1,0,+1}; code 3 INVALID   */
    uint16_t d_f16;    /* IEEE-754 binary16 block scale                        */
} kira_block_tq2_0_t;

_Static_assert(sizeof(kira_block_tq1_0_t) == KIRA_TQ1_0_BYTES, "TQ1_0 ABI");
_Static_assert(sizeof(kira_block_tq2_0_t) == KIRA_TQ2_0_BYTES, "TQ2_0 ABI");
```

### 3.2 Zero-`.bss` L1-Resident Mirror-Consolidated LUT (`g = 2` Nibble Indexing)

Instead of a 256-entry byte LUT (`32 KiB`/block, thrashing L1d), `Kira-BitPack158` uses a **2-trit nibble LUT** (`16` entries of `int16_t` = `32 B` per activation pair, `128` pairs per 256-element block = **`4,096 B` stack tile** for `N = 1` decode):

1. **Symmetric Activation Quantization (`Q8_SYM`, Clamped `[-127, +127]`):**
   For a 256-float activation slice `x[0..255]`, compute `amax = max(|x_i|)`; set `s_x = amax / 127.0f` and `a[i] = clamp(round(x[i] / s_x), -127, +127)`.
   - **Overflow-Free Invariant:** For every pair `(a0, a1)`, `|±a0 ± a1| <= 254`. Across all `128` pairs in a 256-element block, `|sum| <= 128 * 254 = 32,512 <= INT16_MAX (32,767)`. Therefore, **inner-block accumulation in `int16_t` is mathematically guaranteed never to overflow**, matching Vec-LUT's `INT16 -> INT32` hierarchical pattern without per-iteration widening.

2. **Mirror-Consolidated LUT Construction (2 adds + 1 sub per pair):**
   For each pair `(a0, a1)`, compute `p = a0 + a1`, `m = a0 - a1`, and populate the 16-entry nibble table `lut[p_idx][0..15]` indexed directly by `w0 | (w1 << 2)` where `w ∈ {0:-1, 1:0, 2:+1}`:
   - `0x0 (-1,-1) = -p`, `0x1 (0,-1) = -a1`, `0x2 (+1,-1) = m`
   - `0x4 (-1, 0) = -a0`, `0x5 (0, 0) = 0`,   `0x6 (+1, 0) = +a0`
   - `0x8 (-1,+1) = -m`, `0x9 (0,+1) = +a1`, `0xA (+1,+1) = +p`
   - Unused code-3 slots (`0x3, 0x7, 0xB, 0xC..0xF`) are filled with `0` as a defense-in-depth fail-safe (after load-time validation).

3. **Zero-Branch `TQ2_0` / `I2_S` Decode GEMV (`N = 1`):**
   Build `int16_t lut[128][16]` (`4 KiB`, stack-allocated, `0 B` `.bss`) **once per 256-column tile**, then stream across `M` output rows (amortizing LUT construction over all `M` rows, e.g., `M = 2048..8192`):
   ```c
   int16_t acc = 0;
   for (size_t b = 0; b < 64; ++b) {
       uint8_t byte = blk.qs[b];
       acc += lut[2 * b    ][byte & 0x0Fu];
       acc += lut[2 * b + 1][byte >> 4];
   }
   row_sum[r] += (float)acc * (d_w * s_x);
   ```
   Under `#if defined(__AVX2__)` (optional compile-time fast path, `~1.3 KiB` `.text`), 16-entry `int8_t`/`int16_t` lookups map directly to `_mm256_shuffle_epi8` (`vpshufb`) with high/low byte split; on generic C11/ARM64 without intrinsics, the 4 KiB LUT stays 100% L1d-resident and auto-vectorizes cleanly.

4. **Division-Free `TQ1_0` Streaming Unpacker:**
   Using `llama.cpp`'s fixed-point base-3 reciprocal multiply (zero `/` or `%` instructions):
   For each byte `q` in `qs[0..47]`, extract 5 trits iteratively via `t = (uint16_t)q * 3u; trit = (uint8_t)(t >> 8); q = (uint8_t)t;` (with `llama.cpp`'s exact `+1` pre-rounding offset for exact `0..242` recovery), packing adjacent pairs directly into 4-bit nibble indices for the identical `lut[128][16]` inner loop.

5. **Vec-LUT `N <= 4` Prefill Micro-Tile:**
   To avoid `llama.cpp` #27276's prefill cliff, when `n_tokens > 1`, `kira_bitpack158_gemm()` processes `N_TILE = min(n_tokens, 4)` tokens together in a token-contiguous stack tile `int16_t vlut[128][16][4]` (`16 KiB`, fits inside 32 KiB L1d), performing one weight load per 4 token accumulations (`4×` weight bandwidth reduction).

---

## 4. Exact RAM, Binary & Latency Budget

| Resource | Budget / Constraint | `Kira-BitPack158` Estimate | Margin / Notes |
|---|---|---|---|
| **Static `.bss`** | `0 B` | **`0 B`** | All LUTs on stack (`4 KiB` decode, `16 KiB` prefill) or caller arena |
| **`.rodata`** | Included in `<= 8 KiB` | **`~192 B`** | Base-3 unpack constants + `fp16` exponent table (if not shared) |
| **`.text` (Portable C11)** | Included in `<= 8 KiB` | **`~4.4 KiB`** | `TQ1_0`/`TQ2_0`/`I2_S` validators, unpacker, LUT builder, `N=1`/`N=4` kernels |
| **`.text` (Optional AVX2)** | Included in `<= 8 KiB` | **`~1.3 KiB`** | Guarded `#if defined(__AVX2__)` `vpshufb` micro-kernel |
| **Total Binary Delta** | **`<= 8.0 KiB`** | **`~4.6–5.9 KiB`** | `kira-ai`: `340.6 KiB -> ~346.5 KiB` (`1.630 MiB / 4.000 MiB` total) |
| **2B Model RAM (`TQ1_0`)** | 2–4 GiB laptop | **`~450–510 MiB`** | `mmap(MAP_PRIVATE)` weights + `Q4_K` emb/head; `>1.2 GiB` free on 2 GiB laptop |
| **Decode Latency (`N=1`)** | Dual-core DDR4 (`~22 GB/s`) | **`12–22 tok/s`** | Memory-bandwidth bound (`~0.50 GiB/tok`); `~2×` faster than `Q4_K` (`~1.2 GiB/tok`) |
| **Prefill (`N=4` Vec-LUT)** | Dual-core 32 KiB L1d | **`45–80 tok/s`** | `~3.2×` over scalar `TQ2_0` via 4-token weight reuse |

---

## 5. Failure Modes & Security Risks

1. **Malformed GGUF Tensor Bounds & Integer Overflow:**
   - *Risk:* Crafted GGUF header sets `ne[0] = 2^62` or `ne[0] % 256 != 0`, overflowing `n_blocks * block_bytes` and causing OOB reads in `mmap`'d weight buffers.
   - *Mitigation:* Enforce `ne[0] > 0 && (ne[0] % 256u) == 0` and checked multiplication (`__builtin_mul_overflow`) against exact tensor payload length before dispatch; reject non-multiple-of-256 ternary tensors cleanly with `-EINVAL`.
2. **Invalid Trit Codes (`TQ2_0` code `3`, `TQ1_0` byte `>= 243` / `>= 81`):**
   - *Risk:* Corrupted or adversarial GGUF bytes could index outside a 9-entry LUT or corrupt base-3 carry propagation.
   - *Mitigation:* 16-entry nibble LUT eliminates OOB indexing by construction (`byte & 0x0F` is always `0..15`, unused slots zeroed). Load-time validator (`kira_bitpack158_validate_tensor()`) scans for `code == 3` (`(b & 0x03)==3`, etc.) and `qs[i] >= 243` / `qh[i] >= 81`, rejecting malformed files unless caller explicitly opts into sanitize-to-zero mode.
3. **IEEE-754 `fp16` Scale Poisoning (`NaN` / `±Inf` / Subnormals):**
   - *Risk:* A single `0x7E00` (`NaN`) or `0x7C00` (`Inf`) block scale propagates `NaN` across the entire hidden state and crashes or bypasses `kira_sampler.c` / `kira_xgram_mask.c`.
   - *Mitigation:* Fast bit-level check `(d_f16 & 0x7C00u) == 0x7C00u` during block validation rejects `NaN`/`Inf` scales before inference begins.
4. **Activation Quantization Overflow (`-128` Edge Case):**
   - *Risk:* Allowing `int8_t` `-128` yields `128 * 256 = 32,768 > INT16_MAX`, silently wrapping `int16_t` accumulators to `-32,768`.
   - *Mitigation:* Strictly clamp quantized activations to `[-127, +127]` (`max_sum = 32,512 < 32,767`).
5. **Stack Exhaustion (`-fstack-protector-strong`):**
   - *Risk:* Variable-length stack arrays (VLAs) for large `n_tokens` could overflow thread stacks.
   - *Mitigation:* Zero VLAs; fixed compile-time cap `N_TILE <= 4` (`16 KiB` max stack frame), with optional caller-supplied scratch buffer for larger batch sizes.

---

## 6. Technical Self-Q&As

**Q1: Why choose a 2-trit nibble LUT (`16` entries, `4 KiB`/block) over `bitnet.cpp`'s 3-trit `TL2` (`27` entries) or a 4-trit byte LUT (`256` entries)?**  
**A:** A 4-trit byte LUT requires `32 KiB` per 256-element block, immediately overflowing a 32 KiB L1d cache and costing `~16×` more LUT build cycles. Conversely, 3-trit `TL2` requires offline weight repacking into non-standard layouts incompatible with stock GGUF `TQ2_0` files. A 2-trit nibble LUT maps **directly** to `TQ2_0`'s native 2-bit-per-weight byte layout (`byte & 0x0F`, `byte >> 4`) with zero repacking, fits `N=1` (`4 KiB`) and `N=4` Vec-LUT (`16 KiB`) comfortably inside L1d, and guarantees overflow-free `int16_t` accumulation across an entire 256-weight block.

**Q2: How does `Kira-BitPack158` handle non-ternary tensors (token embeddings, `lm_head`, norms) in real BitNet / TriLM GGUF files?**  
**A:** As documented in `llama.cpp` PR #8151, token embeddings and output heads in ternary GGUF models remain in `Q4_K`, `Q6_K`, or `F16` to preserve perplexity. `Kira-BitPack158` registers only `GGML_TYPE_TQ1_0` (34), `GGML_TYPE_TQ2_0` (35), and `I2_S` dispatch hooks inside `kira_gemm.c`'s existing quant-type switch, delegating embeddings and output heads seamlessly to existing `kira_quant_q4k.c` / `kira_quant_iq4.c` paths with zero duplication.

---

## 7. Honest Self-Assessment & Trade-offs (Critic Red-Team View)

A rigorous Critic could reasonably **defer or challenge** `Kira-BitPack158` on four grounds:
1. **Ecosystem Model Scarcity:** Native 1.58-bit models (e.g., `BitNet b1.58 2B4T`, `TriLM`, `BitNet-embedding-0.6B`) are still a small fraction of Hugging Face GGUF releases, and `BitNet b1.58 2B4T` exhibits weaker instruction-following (`IFEval`) and multi-turn chat (`MT-bench`) than top 4-bit Qwen/Gemma/Llama models ([AlphaSignal](https://alphasignal.ai/repo/microsoft-s-bitnet-b1-58-runs-a-100b-ai-model-on-a-single-cpu)). Post-training quantizing standard FP16 models to `TQ1_0`/`TQ2_0` causes severe perplexity degradation unless trained ternary-native.
2. **`TQ1_0` Unpack Compute Overhead on Weak CPUs:** Without AVX2, base-3 fixed-point unpacking in `TQ1_0` adds `~15–25%` CPU cycles over `TQ2_0` for only `18%` smaller weight files (`54 B` vs `66 B`). On compute-constrained dual-core Celerons, `TQ2_0` may outperform `TQ1_0` despite higher memory traffic.
3. **No Native `IQ1_S` / `IQ2_XXS` Importance-Matrix Codebooks:** True `llama.cpp` `IQ1_S`/`IQ2_XXS` (for non-ternary models) require large static lookup grids (`iq2xxs_grid` = `2–8 KiB` `.rodata` alone), which would blow our `<= 8 KiB` binary budget. `Kira-BitPack158` intentionally scopes to **ternary** (`TQ1_0`/`TQ2_0`/`I2_S`) rather than arbitrary 1–2-bit `imatrix` vector quantization.
4. **No Full `bitnet.cpp` Offline Repacking:** Skipping offline weight repacking keeps cold-start latency sub-second and avoids doubling RAM during model load on 2 GiB laptops, at the cost of `~15–25%` lower peak throughput compared to architecture-specific repacked `bitnet.cpp` kernels.

---

# Proposal V2: `Kira-NgramDraft` — Zero-Draft-Model Rolling N-Gram & Compact Token-Tree Speculative Decoding for `kira-ai`

**Cycle:** 15 (Study 103) | **Target Binary:** `build/kira-ai` (`340.6 KiB` current; `<= 8 KiB` delta budget; `0 B` static `.bss`)
**Linking Constraint:** Pure C11 (`libc.so.6` + `libm.so.6` ONLY; `-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, `0` GCC 15 warnings)
**Target Hardware:** Dual-core x86-64 / ARM64 laptops with 2–4 GiB RAM (CPU-only Q4_K / IQ4 quantized inference)

---

## 1. 2025–2026 SOTA Evidence

Recent production and academic evaluations confirm that **draft-model-free speculative decoding** is the only viable path on memory-starved CPU laptops, while exposing critical verification and correctness pitfalls that naive implementations miss:

1. **Native CPU N-Gram Speculation in `llama.cpp` (2026):** `llama.cpp` ships first-class zero-draft-model n-gram modes (`--spec-ngram-simple-size-n`, `--spec-ngram-mod-n-match`) specifically for CPU-only inference where loading a 0.5B–1B draft model wastes scarce RAM and bandwidth ([llama.cpp Server README](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md?plain=1)). Conversely, Multi-Token Prediction (MTP, merged via PR #22673 in May 2026) suffered net throughput regressions at every configuration on compute-bound Apple Metal backends ([llama.cpp Issue #23752](https://github.com/ggml-org/llama.cpp/issues/23752)), proving that unguarded verification compute destroys decode speed.
2. **Verification Dominance & Workload Variance (MLSys 2026):** The first systematic production study across n-gram, EAGLE/EAGLE-3, draft-model, and MTP decoding established that **target-model verification dominates wall-clock latency**, acceptance length varies sharply across output positions and prompt classes, and substantial gaps exist between theoretical and observed speedups ([MLSys 2026: Speculative Decoding — Performance or Illusion?](https://proceedings.mlsys.org/paper_files/paper/2026/file/554e056fe2b6d9fd27ffcd3367ae1267-Paper-Conference.pdf)).
3. **Model-Free CPU Drafting vs. EAGLE-3 / Medusa (2025–2026):** EAGLE-3 achieves $\alpha \approx 0.6\text{--}0.8$ on general chat by training a draft head over multiple target hidden layers, and Medusa attaches $N$ parallel prediction heads, but both require extra trained weights and GPU-bound forward passes ([Stanford CS224N Winter 2026 Lecture 13](https://web.stanford.edu/class/cs224n/slides_w26/cs224n-2026-lecture13-reasoning-part2.pdf); [EAGLE-3 Production Guide](https://aiengineeringfromscratch.com/learn/infrastructure-and-production/eagle3-speculative-decoding)). Model-free lookup requires zero training, zero extra weights, drafts in $\sim 20\ \mu\text{s}$/token on CPU, and excels on repetitive coding, RAG, and JSON/tool-call loops.
4. **Tool-Call Acceptance vs. Break-Even Threshold (Nov 2026):** Across 29,854 timed `llama-server` requests, structured code, JSON, and tool calls hit **83%–92% acceptance** (up to $1.7\times$ speedup), while acceptance below **$\sim 0.45$** failed to break even even on decode-heavy workloads ([Towards Data Science, Nov 2026](https://towardsdatascience.com/speculative-decoding-makes-tool-calls-faster-agents-need-a-cache/)).
5. **Processor-Prefix Contract & Rollback Bug (Nov 2026):** The **Badc** study demonstrated that prompt-lookup speculative decoding silently corrupts the target distribution (up to a **60.26 percentage-point** first-token probability divergence) whenever logits processors read unverified draft tokens or mutate state without rollback on rejection ([arXiv:2611.04042v1](https://arxiv.org/html/2611.04042v1)).
6. **Batch-Size Non-Determinism (Oct 2026):** Scoring multiple draft tokens in a single verify batch (`M > 1`) triggers different GEMM reduction orders than single-token decode (`M = 1`), flipping 2 of 8 greedy answers in `llama.cpp` b11721 `ngram-simple` ([Hugging Face Blog, Oct 2026](https://huggingface.co/blog/wwoosshh/temperature-0-different-answers)).

---

## 2. Explicit Differentiation from Cycle 12 `S2 Kira-SuffixSpec`

`src/ai/kira_suffix_spec.c` (`S2`) already exists in `kira-ai`. **`V2 Kira-NgramDraft`** (`src/ai/kira_ngram_draft.c`) is a distinct, next-generation mechanism that replaces pointer-heavy single-chain suffix matching with four concrete architectural advances:

| Dimension | Cycle 12 `S2 Kira-SuffixSpec` | Cycle 15 `V2 Kira-NgramDraft` |
| :--- | :--- | :--- |
| **Index Structure** | Suffix-tree / node-linked structure over current prompt | Flat, cache-resident **open-addressed rolling N-gram hash table** (`O(1)` probe, zero pointers, epoch-stamped lazy reset) |
| **Corpus Scope** | Current prompt + current generation only | **Dual-tier**: ephemeral Prompt+Output Ring + session-persistent **OS-History Ring** (pre-warmed from KiraMCP-v2 tool outputs: `kira_status`, `kira_procs`, `kira_audit`, JSON-RPC keys) |
| **Draft Topology** | Single linear chain (one branch mismatch aborts entire draft) | **Compact Token Tree** ($T \le 8$ nodes, branching factor $B \le 2$, depth $\le 4$) verified in one pass via an **8-byte bitmask causal mask** |
| **Correctness & CPU Safety** | Static draft length; no formal logits-processor rollback contract | **Adaptive EWMA CPU Governor** (auto-shrinks $T \to 0$ when $\hat{\alpha} < 0.45$) + **Badc-compliant FSM snapshot/rollback** for `kira_xgram_mask.c` & `kira_sampler.c` |

---

## 3. Pure-C11 Design: Data Structures & Algorithm

### 3.1 Zero-`.bss` Data Structures (`src/ai/kira_ngram_draft.c`)

All state lives in a caller-owned or arena-allocated `kira_ngram_ctx_t` (zero file-scope mutable globals $\implies$ **`0 B` static `.bss`**).

```c
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_NG_SLOTS      4096u  /* Power-of-2; 4096 * 16 B = 64 KiB (L2-resident) */
#define KIRA_NG_MASK       (KIRA_NG_SLOTS - 1u)
#define KIRA_NG_RING_CAP   4096u  /* 16 KiB per token ring */
#define KIRA_NG_TREE_MAX   8u     /* Root + up to 7 draft tokens (CPU-optimal ceiling) */
#define KIRA_NG_MAX_DEPTH  4u     /* Max speculative depth */
#define KIRA_NG_MAX_BRANCH 2u     /* Top-2 continuations per prefix */

typedef struct {
    uint64_t hash_key;   /* SplitMix64(order, tok[t-n..t-1]) */
    uint32_t next_tok;   /* Observed continuation token ID */
    uint16_t score;      /* Frequency + recency boost (saturating) */
    uint16_t epoch;      /* O(1) lazy clear without memset() */
} kira_ng_slot_t;        /* 16 B */

typedef struct {
    uint32_t tok[KIRA_NG_TREE_MAX];    /* node 0 = last verified token; 1..n-1 = drafts */
    int8_t   parent[KIRA_NG_TREE_MAX]; /* -1 for root, else [0..n-2] */
    uint8_t  depth[KIRA_NG_TREE_MAX];  /* 0..4 */
    uint8_t  mask[KIRA_NG_TREE_MAX];   /* Bit j=1 iff node j is ancestor of node i (or i==j) */
    uint16_t prio[KIRA_NG_TREE_MAX];   /* Draft priority for pruning */
    uint8_t  n_nodes;                  /* Active nodes (1 = bypass, 2..8 = speculative) */
    uint8_t  max_depth;
    uint8_t  _pad[6];
} kira_tok_tree_t;                     /* 80 B (stack-allocated) */

typedef struct {
    kira_ng_slot_t table[KIRA_NG_SLOTS];        /* 65,536 B */
    uint32_t       prompt_ring[KIRA_NG_RING_CAP]; /* 16,384 B: current turn prompt+output */
    uint32_t       os_ring[KIRA_NG_RING_CAP];     /* 16,384 B: KiraMCP-v2 tool/OS history */
    uint32_t       prompt_head, os_head;          /* 8 B */
    uint32_t       steps_total, probe_countdown;  /* 8 B */
    uint16_t       epoch;                         /* 2 B */
    uint8_t        active_budget;                 /* Dynamic tree cap: 0, 2, 4, or 8 */
    uint8_t        deterministic_mode;            /* 1 = force single-row verify fallback */
    float          ewma_alpha;                    /* Acceptance EWMA (init 0.60f, beta=0.15f) */
    uint32_t       _pad;                          /* 4 B */
} kira_ngram_ctx_t;                               /* 98,336 B (~96.03 KiB) */
```

### 3.2 Core Algorithm (4 Stages)

1. **Dual-Tier Rolling Ingestion (`kira_ng_ingest`):**
   - For each ingested token `t` (from prompt prefill, generated output, or KiraMCP-v2 tool JSON/text outputs), compute rolling 64-bit hashes for orders $n \in \{4, 3, 2\}$ via a 4-instruction SplitMix64 mixer: `h = (h * 0x9E3779B97F4A7C15ULL) ^ tok; h ^= h >> 30;`.
   - Insert `(h, next_tok)` into `table` using linear probing bounded to **4 probes** (guaranteeing $O(1)$ worst-case latency and zero cache-line thrashing). On collision beyond 4 probes, evict the lowest `score` slot. OS-history tokens receive a $1\times$ base weight; active prompt/output tokens receive a $2\times$ recency weight.
2. **Compact Token-Tree Construction (`kira_ng_build_tree`):**
   - If `active_budget == 0`: decrement `probe_countdown`; when it hits 0 (every 16 tokens), issue a cheap 2-token linear probe (`n_nodes = 3`) to detect entry into structured JSON/code. Otherwise return `n_nodes = 1` (zero-overhead bypass).
   - Start at root `node 0` (last verified token). Breadth-first expand up to `active_budget` nodes ($T \le 8$, depth $\le 4$): probe order $n=4$, falling back to $n=3$ then $n=2$, collecting up to `KIRA_NG_MAX_BRANCH = 2` distinct highest-`score` continuations per frontier node.
   - For each child `c` with parent `p`, compute its causal attention bitmask in one instruction: `tree->mask[c] = (uint8_t)(tree->mask[p] | (1u << c))`.
3. **Single-Pass Tree Verification & Badc-Compliant Rollback (`kira_ng_verify_tree`):**
   - Pass `tree->tok[0..n_nodes-1]` and `tree->mask[0..n_nodes-1]` into `kira_flash_attn.c` + `kira_gemm.c` as a single micro-batch of $M = n_{\text{nodes}} \le 8$ tokens. Because $M \le 8$ on CPU Q4_K GEMM amortizes weight loads from DRAM across 8 activations simultaneously, the verification pass costs $\sim 1.15\text{--}1.35\times$ a single-token decode pass while checking up to 7 draft tokens.
   - **Badc Processor-Prefix Contract:** Before walking the tree, snapshot the `kira_xgram_mask.c` grammar FSM state and `kira_sampler.c` repetition-penalty cursor. Walk strictly from `node 0` downward along verified tokens only: apply the logits processor to `logits[cur]`, sample `y`, and if `y` matches a child `c` of `cur`, commit `c` and advance the FSM state; otherwise emit `y` as the bonus token, **restore** any speculative KV entries for unaccepted branches (simply truncating/rewinding `kira_kvcache.c` positions by shifting the winning path compactly to contiguous slots `[pos .. pos + accepted]`), and stop. Unverified siblings never mutate grammar or sampler state.
4. **Adaptive EWMA Governor:**
   - Update `ewma_alpha = 0.85f * ewma_alpha + 0.15f * ((float)accepted / (float)(tree->n_nodes - 1))`.
   - Map `ewma_alpha` to `active_budget`: $\ge 0.70 \implies 8$ nodes; $[0.55, 0.70) \implies 4$ nodes; $[0.45, 0.55) \implies 2$ nodes (linear probe); $< 0.45 \implies 0$ (bypass for 16 tokens).

---

## 4. Exact Resource & Latency Budget

| Resource | Exact Budget | Verification / Rationale |
| :--- | :--- | :--- |
| **Static `.bss` / `.data`** | **`0 B`** | Zero mutable globals; `kira_ngram_ctx_t` allocated in `kira_ai`'s session arena. |
| **Heap / Arena RAM** | **`96.03 KiB`** (`98,336 B`) | `64 KiB` hash table + `32 KiB` dual rings + `32 B` metadata; fits inside 256 KiB–512 KiB per-core L2 cache. |
| **Stack Frame** | **`<= 160 B`** | `80 B` `kira_tok_tree_t` + local hash/loop scalars (`-fstack-protector-strong` safe). |
| **Binary Size Delta** | **`~5.4 KiB`** (`<= 8 KiB` cap) | ~310 LOC pure C11 (`-O2`), taking `build/kira-ai` from `340.6 KiB` to `~346.0 KiB` (0.23% of `2.376 MiB` headroom). |
| **Drafting Latency** | **`< 12 µs` / step** | $\le 7$ frontier expansions $\times$ 3 n-gram orders $\times$ 4 max probes = $\le 84$ L2-resident table lookups. |
| **Net Decode Speedup** | **`1.45×–2.10×`** (tool/code/RAG); **`0.98×–1.00×`** (creative) | At $\alpha = 0.80$ on KiraMCP-v2 JSON/OS outputs, avg 3.2 accepted tokens / verify pass at $1.30\times$ verify cost $\implies 3.2 / 1.30 \approx 2.46\times$ decode-only ($\sim 1.7\times$ E2E). On creative text, EWMA bypass caps regression at $\le 2\%$. |

---

## 5. Failure Modes & Mitigations

1. **Acceptance Rate Collapse on Creative / High-Entropy Prompts:** Open-ended prose, brainstorming, or novel reasoning rarely repeats exact 2–4-grams ($\alpha < 0.20$). Without gating, verifying 8-token trees wastes 25–35% CPU compute per step. **Mitigation:** The EWMA governor detects $\hat{\alpha} < 0.45$ within ~4 steps and drops `active_budget` to `0`, reducing overhead to a single 2-token probe every 16 tokens ($< 2\%$ worst-case slowdown).
2. **Tree Verification Compute Overhead on 2-Core CPUs:** Unlike GPUs with massive parallel ALUs, dual-core CPUs transition from memory-bandwidth-bound to compute-bound quickly (typically around micro-batch $M = 8\text{--}12$ for Q4_K GEMM). Large Medusa/EAGLE trees ($T = 32\text{--}64$) cause severe P99 inter-token latency (ITL) spikes on 2 cores. **Mitigation:** Hard-cap `KIRA_NG_TREE_MAX = 8` (`uint8_t` bitmask) and dynamically shrink to `4` or `2` when acceptance drops, keeping `kira_gemm.c` strictly inside the memory-bound regime where weight reads dominate.
3. **Logits-Processor State Desync (Badc Bug):** Running `kira_xgram_mask.c` over all tree nodes eagerly corrupts JSON grammar transitions if a sibling branch is rejected. **Mitigation:** Strictly sequential prefix-only evaluation along the accepted path with pre-verify FSM snapshot.
4. **Greedy Non-Determinism Across Batch Sizes:** As shown in Oct 2026 `llama.cpp` testing, $M > 1$ GEMM reduction order can occasionally flip near-tie greedy tokens. **Mitigation:** Expose `deterministic_mode = 1` for audit/reproducible `kira_audit` runs, bypassing multi-token batching when bit-exact reproducibility is mandated.

---

## 6. Technical Self-Q&As

**Q1: Why use a 4-probe open-addressed N-gram table instead of extending Cycle 12's `S2 Kira-SuffixSpec` suffix tree to support branching?**
A suffix tree requires dynamic node splits, edge-label slices, and parent/suffix-link pointers—consuming 40–64 B per token (160–256 KiB+ for 4K tokens) with unpredictable pointer-chasing cache misses and complex eviction when blending a rolling OS-history ring with ephemeral prompts. A fixed 64 KiB open-addressed table with 4-probe bounded linear probing guarantees L2 cache residency, `O(1)` epoch-based reset between turns (zero `free()` / `memset()`), and trivial multi-tier scoring across both the prompt and KiraMCP-v2 OS tool history in under 310 LOC.

**Q2: How does compacting the winning tree path in `kira_kvcache.c` avoid fragmentation without extra KV memory?**
During tree verification, the $M \le 8$ tree nodes are temporarily written into the next $M$ contiguous KV slots `[pos .. pos + M - 1]` using the 8-byte `tree->mask[]` inside `kira_flash_attn.c`. Once verification selects the winning path of length $L \le 5$ (node indices $i_0 < i_1 < \dots < i_{L-1}$), `kira-ai` copies only the non-contiguous accepted K/V rows downward in-place into `[pos .. pos + L - 1]` (at most 4 tiny row copies, `< 15 µs` total) and resets the KV write cursor to `pos + L`. Zero extra KV buffers or page tables are required.

---

## 7. Honest Self-Assessment of Trade-Offs

- **Strengths:** Zero extra model weights, `0 B` `.bss`, `96 KiB` L2-resident footprint, `~5.4 KiB` binary delta, and strong $1.45\times\text{--}2.10\times$ decode speedups on `kira-ai`'s highest-frequency workloads (KiraMCP-v2 JSON tool calls, system diagnostics, log/config editing, and RAG summaries) while avoiding the 2026 Badc logits-processor bug.
- **Weaknesses & Limits:** Because it is strictly lexical (exact token-ID n-grams), it provides **no speedup on creative writing, translation, or zero-shot novel reasoning**, where trained hidden-state drafters like EAGLE-3 still win ($\alpha \approx 0.6\text{--}0.8$). Furthermore, tree verification requires a small (~25 LOC) hook in `kira_flash_attn.c` to accept an optional 8-byte causal bitmask; if `kira_flash_attn.c` is not wired, `Kira-NgramDraft` degrades to linear-chain drafting ($B = 1$), losing $\sim 15\text{--}25\%$ of its branch-recovery gain on multi-key JSON schemas.

---

# Proposal V3: `Kira-SparseKV` — Page-Granularity Query-Aware Sparse KV-Cache Selector & Cold-Page `madvise` Evictor

**Cycle:** 15 (Study 103) | **Target Binary:** `build/kira-ai` (`348,736 B` / `340.6 KiB`; `2.376 MiB` total headroom)  
**Target Module:** `src/ai/kira_sparse_kv.c` | **Linking:** `libc.so.6` + `libm.so.6` ONLY (`0 B` static `.bss`, target `<= 8 KiB` binary delta)  
**Hardware Envelope:** Dual-core x86_64/ARM64 laptop, 2–4 GiB RAM, Linux 5.4+ with `zram` (`kira_zram`)

---

## 1. Differentiation from Prior KiraOS AI Cycles

| Prior Module | Cycle | Mechanism | Gap Closed by **V3 (`Kira-SparseKV`)** |
| :--- | :---: | :--- | :--- |
| **`S3` `Kira-RadixSinkKV`** (`kira_radix_sink_kv.c`) | 12 | Prefix-sharing radix tree + static attention sinks + rolling sliding window | **Query-agnostic permanent eviction:** drops middle-context tokens irreversibly even if a later query needs a buried fact. V3 keeps full context addressable via `zram` and selects pages **per query**. |
| **`T2` `Kira-TurboKV`** (`kira_turbo_kv.c`) | 13 | Intra-token lossy quantization (TurboQuant FWHT + 3-bit + QJL) | **Uniform dense scan:** shrinks bytes/token but still reads 100% of KV pages on every decode step. V3 is **orthogonal**: it skips ~85–94% of KV pages at decode time and composes cleanly atop `T2` or INT8 KV slabs. |
| **`U7` `Kira-CtxCompact`** (`kira_ctx_compact.c`) | 14 | Transcript-level lossless context compaction | Operates above the inference engine on message history; V3 operates at the **per-layer, per-head attention-page and OS VM layer**. |

---

## 2. Latest 2025–2026 SOTA Evidence

1. **Query-Aware Page Sparsity (`Quest`, ICML 2024; surveyed in ACL 2026 Findings):** Decode-stage KV memory loads consume >53% of decode latency at 32K context. Tracking per-page `min(K)` and `max(K)` vectors and scoring each page against the current query via element-wise upper bounds (`sum_i max(q_i * k_min_i, q_i * k_max_i)`) selects Top-$K$ critical pages without permanent eviction, delivering up to **7.03x self-attention latency reduction** and **2.23x end-to-end speedup** while showing that the first 2 layers have `<10%` sparsity whereas deeper layers exceed `>90%` sparsity ([Quest — arXiv:2406.10774](https://arxiv.org/html/2406.10774v1), [ACL 2026 KV-Cache Survey](https://aclanthology.org/2026.findings-acl.1916.pdf)).
2. **Offloaded Sparse KV Retrieval (`ShadowKV`, ICML 2025; KV Offloading 2026):** Rather than discarding cold KV pairs permanently (as in `H2O`, `SnapKV`, or `PyramidKV`), offloading cold value/key pages to slower memory tiers and dynamically fetching only query-selected pages preserves long-context recall while shrinking active high-speed memory footprint ([KV Cache Offloading — arXiv:2604.08426](https://arxiv.org/html/2604.08426v5), [Modular LLM Inference Handbook](https://handbook.modular.com/inference-optimization/kv-cache-offloading/)).
3. **Adaptive Per-Layer/Entropy Budgets (`AdaK`, Frontiers in AI, Aug 2026; `DynamicKV` 2025; `PyramidKV`):** Static eviction (`H2O`, `SnapKV`, `StreamingLLM`, `PyramidKV`) trades 10–80% memory savings for **2–12% accuracy degradation** under aggressive fixed budgets. Dynamically sizing the per-step budget $k_t \in [K_{\min}, K_{\max}]$ using attention-score entropy achieves up to **17.9% further KV reduction** over fixed-$k=2048$ baselines on Qwen3-4B/8B and Mistral-7B without needle-in-a-haystack degradation up to 32K tokens ([AdaK — Frontiers in AI 2026](https://www.frontiersin.org/journals/artificial-intelligence/articles/10.3389/frai.2026.1892739/full)).
4. **OS-Assisted Page Offloading (`madvise(MADV_PAGEOUT)` + `zram`):** On 2–4 GiB laptops without discrete VRAM, CPU RAM *is* the scarce tier and Linux `zram` (already monitored by `kira-ai`'s `kira_zram` tool) acts as the compressed secondary tier. Aligning each logical KV page 1:1 with a `4096 B` Linux VM page lets `kira-ai` use POSIX/Linux `madvise(MADV_PAGEOUT)` to reclaim cold KV pages without custom disk I/O engines or external dependencies.

---

## 3. Pure-C11 Architecture & Data Structures

All state lives in a caller-owned heap context (`0 B` static `.bss`). KV data is allocated via `mmap(NULL, bytes, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)` so every logical page starts on an exact `4096 B` OS page boundary.

### 3.1 1:1 Logical-to-OS Page Alignment
For a typical 2–4 GiB laptop GQA model (`D = 128`, `H_kv = 4`, `L = 28`):
- **INT8 KV mode:** `16 tokens * 128 dims * 2 (K+V) * 1 B = 4,096 B` → **1 logical page = 1 OS 4 KiB page**.
- **T2 4-bit KV mode:** `32 tokens * 128 dims * 2 * 0.5 B = 4,096 B` → **1 logical page = 1 OS 4 KiB page**.
- **FP16 KV mode:** `16 tokens * 128 dims * 2 * 2 B = 8,192 B` → **1 logical page = 2 contiguous OS 4 KiB pages**.

### 3.2 Core Structs (`src/ai/kira_sparse_kv.c`)
```c
#include <stdint.h>
#include <stddef.h>
#include <sys/mman.h>

#define KIRA_SKV_MAX_HEAD_DIM 128u
#define KIRA_SKV_FLAG_PINNED   (1u << 0) /* Sink page 0 or rolling local window */
#define KIRA_SKV_FLAG_PAGEDOUT (1u << 1) /* Reclaimed via MADV_PAGEOUT          */

/* 272 B hot metadata descriptor per logical KV page (always RAM-resident) */
typedef struct {
    int8_t   k_min_q[KIRA_SKV_MAX_HEAD_DIM]; /* Per-channel min(K) quantized to int8 */
    int8_t   k_max_q[KIRA_SKV_MAX_HEAD_DIM]; /* Per-channel max(K) quantized to int8 */
    float    k_scale;                        /* Dequant scale for k_min_q / k_max_q  */
    uint32_t last_hit_step;                  /* Last decode step selected in Top-K   */
    uint16_t heat_ema;                       /* Q0.16 exponential moving hit rate    */
    uint8_t  tokens_used;                    /* 1..tokens_per_page                   */
    uint8_t  flags;                          /* KIRA_SKV_FLAG_*                      */
} kira_skv_page_meta_t;

typedef struct {
    uint32_t page_idx;
    float    upper_bound;
} kira_skv_cand_t;

typedef struct {
    uint8_t              *kv_arena;        /* 4 KiB-aligned mmap slab               */
    size_t                arena_bytes;     /* Total mmap size                       */
    kira_skv_page_meta_t *meta;            /* Flat [L * H_kv * max_pages] array     */
    kira_skv_cand_t      *scratch_cands;   /* Heap scratch [max_pages], 0 B .bss    */
    uint32_t              n_layers;
    uint32_t              n_kv_heads;
    uint32_t              head_dim;
    uint32_t              tokens_per_page; /* 16 (INT8/FP16) or 32 (T2 4-bit)       */
    uint32_t              os_bytes_per_pg; /* 4096 or 8192                          */
    uint32_t              max_pages;
    uint32_t              num_pages;
    uint32_t              step;            /* Monotonic decode step counter         */
    uint32_t              rss_budget_pgs;  /* Soft resident KV page cap across L*H  */
    uint32_t              resident_pgs;    /* Tracked resident page count           */
    uint16_t              cool_steps;      /* Hysteresis cooldown (default: 32)     */
    uint16_t              cold_heat_thresh;/* EMA threshold (default: 0x0800 ~3%)   */
} kira_sparse_kv_t;
```

### 3.3 Four-Stage Algorithm
1. **Incremental Bounding (`kira_skv_seal_page`):** When a page fills (`tokens_used == tokens_per_page`), compute per-channel `min_k[i]` and `max_k[i]`, set `k_scale = max(|min|, |max|) / 127.0f`, and quantize conservatively (`floor` for `k_min_q`, `ceil` for `k_max_q`) so the integer bound never *underestimates* the true dot product. Pin page `0` (attention sinks) and the latest `4` pages (64-token local window).
2. **Query-Aware Upper-Bound Scoring (`kira_skv_select_pages`):**
   - For layers `0` and `1`, return all pages (dense; per Quest's `<10%` sparsity rule).
   - For layers `l >= 2`, compute for every unpinned page $p$:
     $$\hat{s}(p) = \text{k\_scale}_p \sum_{i=0}^{D-1} \max\!\big(q_i \cdot k_{\min,q}[i],\; q_i \cdot k_{\max,q}[i]\big)$$
   - **Adaptive Budget ($K_l$):** Start from a pyramidal baseline $K_{\text{base}}(l)$ (larger in lower-middle layers, smaller in deep layers) and check score spread $\Delta = \hat{s}_{\max} - \hat{s}_{\text{median}}$; if the query is flat/high-entropy (multi-fact recall), expand $K_l$ up to $K_{\max}$ (e.g., `192` pages); if peaked, clamp to $K_{\min}$ (e.g., `64` pages).
   - Extract Top-$K_l$ page indices via an in-place min-heap of size $K_l$ in `scratch_cands` ($O(P \log K_l)$, zero allocations). Update `last_hit_step = step` and `heat_ema = (heat_ema * 15 + 0xFFFF) >> 4` for selected pages (and decay unselected pages).
3. **Prefetching Promoted Cold Pages:** For any selected page with `KIRA_SKV_FLAG_PAGEDOUT`, clear the flag, increment `resident_pgs`, and issue `madvise(addr, os_bytes_per_pg, MADV_WILLNEED)` before the attention kernel runs so `zram` decompression overlaps with remaining head scoring.
4. **Hysteresis-Gated Cold Eviction (`kira_skv_reclaim_cold`):** Triggered only when `resident_pgs > rss_budget_pgs` (checked every 8 decode steps). Scan unpinned resident pages; a page is evicted only if `(step - last_hit_step) >= cool_steps` **and** `heat_ema < cold_heat_thresh`. Coalesce contiguous cold pages into a single `madvise(run_base, run_len, MADV_PAGEOUT)` syscall and mark `KIRA_SKV_FLAG_PAGEDOUT`.

---

## 4. Exact RAM, Binary & Latency Budget

Baseline reference: 32K context (`N = 32,768`, `L = 28`, `H_kv = 4`, `D = 128`, INT8 KV, `16` tokens/page → `2,048` pages/head):

| Metric | Full Dense INT8 KV | `Kira-SparseKV` (Top-128 pages/head) | Delta / Savings |
| :--- | :---: | :---: | :--- |
| **KV Arena Virtual Size** | `939.5 MiB` | `939.5 MiB` (cold pages in `zram`) | Full 32K addressable |
| **Active KV Resident RSS** | `939.5 MiB` | `58.7 MiB` (dense L0–L1 + sparse L2–L27) | **-93.7% KV RSS** |
| **Hot Metadata (`meta` + `scratch`)** | `0 B` | `58.0 MiB` (`L2..L27`, `272 B`/pg) | Bounded, never paged out |
| **Total RAM Footprint** | `939.5 MiB` | **`116.7 MiB`** (fits in 2 GiB laptop) | **8.05x RSS reduction** |
| **Static `.bss` Delta** | `0 B` | **`0 B`** (100% heap/mmap) | Meets `0 B` invariant |
| **Binary Size Delta (`build/kira-ai`)** | `340.6 KiB` | **`~346.4 KiB` (`+5.8 KiB`)** | Under `<= 8 KiB` target |
| **Decode KV Read Bandwidth** | `939.5 MiB/tok` | `~68.2 MiB/tok` (incl. L0–L1 dense + meta) | **13.8x less memory traffic** |
| **Page Scoring Overhead (CPU)** | `0 ms` | `~0.72 ms/layer` (2-core x86_64 AVX2) | Amortized by 13.8x fewer KV reads |
| **Cold Page Fault (`zram`)** | N/A | `~15–40 µs` / 4 KiB page | Masked by `MADV_WILLNEED` |

---

## 5. Failure Modes & Mitigations

1. **Needle-in-a-Haystack Recall Loss:**
   - *Cause:* Quantization rounding in `k_min_q`/`k_max_q`, or a single outlier token buried inside a 16-token page whose score is diluted, or overly aggressive fixed-$K$ pruning in layers `0..1`.
   - *Mitigation:* (a) Keep layers `0..1` **100% dense**; (b) use **conservative outward rounding** (`floor` for min, `ceil` for max) so $\hat{s}(p)$ is a mathematical upper bound—false negatives on true top tokens are impossible unless `K_l` itself is smaller than the number of competing high-upper-bound pages; (c) entropy-adaptive $K_l$ expansion up to $K_{\max}$ prevents starving flat-distribution multi-needle queries.
2. **Page-Fault Thrashing (`MADV_PAGEOUT` Oscillation):**
   - *Cause:* Evicting a page on step $t$ only for the next query at step $t+1$ to re-select it, triggering repeated `zram` compress/decompress cycles and kernel TLB shootdowns.
   - *Mitigation:* (a) **Dual hysteresis gate** (`cool_steps = 32` AND `heat_ema < 3%`) ensures only genuinely dormant pages are paged out; (b) **soft/hard watermark gap** (trigger reclaim at 100% `rss_budget_pgs`, stop at 85%) prevents per-step oscillation; (c) **syscall coalescing** batches contiguous cold runs into one `madvise()` call; (d) if `zram` is absent (checked via `/proc/swaps` or `kira_zram` status), fall back gracefully to pure compute-skipping sparsity without calling `MADV_PAGEOUT` (avoiding slow SSD/HDD swap thrashing).

---

## 6. Technical Self-Q&A

**Q1: Why `int8_t` per-channel `k_min`/`k_max` bounds instead of FP16 bounds or low-rank SVD keys (like ShadowKV)?**  
**A:** On dual-core CPUs without tensor cores, SVD/low-rank projections add `O(D * r)` matrix-multiply code, numerical instability in pure C11, and extra binary weight. Quantized `int8_t` min/max bounds halve metadata RAM (`256 B` vs `512 B`/page), vectorize cleanly into 16-wide SSE/AVX2 integer/float ops with zero external BLAS, and guarantee a strict mathematical upper bound via outward rounding.

**Q2: What happens if `Kira-SparseKV` is stacked on top of Cycle 13 `T2` (`Kira-TurboKV`) where keys are Walsh-Hadamard rotated?**  
**A:** Because FWHT is an orthogonal transform ($R^\top R = I$), inner products are preserved: $(Rq)^\top (Rk) = q^\top k$. Thus `Kira-SparseKV` simply computes `k_min_q`/`k_max_q` in the **rotated** domain and scores with the rotated query $Rq$—zero inverse transform needed, and `32` tokens of 4-bit KV pack into exactly one `4096 B` OS page.

---

## 7. Honest Self-Assessment of Trade-Offs

- **Metadata RAM Floor:** At 32K context, `272 B`/page metadata costs `~58 MiB` even when 93% of KV pages are paged out. At 128K context, metadata alone would reach `~232 MiB`, requiring hierarchical 2-level super-pages (e.g., 64-token coarse bounds) in a future revision.
- **No Swap / No `zram` Degradation:** On systems configured with zero swap and no `zram`, `madvise(MADV_PAGEOUT)` is a no-op for anonymous memory; V3 still delivers the **~13.8x decode bandwidth reduction** (compute/cache speedup), but loses the RSS reduction benefit.
- **GQA Group Sharing:** Scoring per KV head (`H_kv = 4`) and taking the union of Top-$K$ pages across the grouped query heads (`H_q / H_kv`) slightly inflates the effective page budget compared to MHA, trading ~15–20% extra resident pages for simpler, lock-free KV head ownership.

---

# Proposal V4: `Kira-CapGate` — Deterministic Capability-Token & Argument-Schema Policy Gate for KiraMCP v2

**Cycle / Study:** KiraOS v0.1.0-alpha AI Intelligence Self-Reward Cycle 15 (Study 103)  
**Target Module:** `src/ai/kira_cap_gate.c` (linked into `build/kira-ai`, currently `348,736` B / `340.6 KiB`)  
**Constraints:** Pure C11 (`-D_FORTIFY_SOURCE=3 -fstack-protector-strong`), `libc.so.6` + `libm.so.6` ONLY, `0 B` static `.bss`, `<= 8 KiB` binary delta, dual-core / 2–4 GiB RAM laptop target.

---

## 1. Architectural Positioning (Complementing `T1` and `U4`)

`Kira-CapGate` closes the execution-boundary gap between KiraOS's two prior AI security defenses without duplicating either:

1. **Cycle 13 `T1 Kira-MCPPin` (`kira_mcp_pin.c`):** Cryptographically pins static KiraMCP v2 tool manifests via SHA-256 to defeat OWASP MCP03 tool poisoning and rug-pull drift.
2. **Cycle 14 `U4 Kira-DualFlow` (`kira_ifc.c`, `kira_quarantine.c`):** Separates Privileged LLM (P-LLM) planning from Quarantined LLM (Q-LLM) data extraction and tracks per-value information-flow taint.
3. **Cycle 15 `V4 Kira-CapGate` (`kira_cap_gate.c`):** Sits synchronously between `kira_jsonrpc.c` and the 24 KiraMCP v2 tool handlers. Even when a tool manifest is unpoisoned (`T1`) and control flow is isolated (`U4`), untrusted data can still corrupt *argument values* (paths, flags, targets) passed to an authorized tool. `Kira-CapGate` enforces **unforgeable, single-use, monotonically attenuated capability tokens**, **deterministic argument-schema & taint-provenance checks**, and **blast-radius tier confinement via Linux Landlock LSM + seccomp-bpf**.

---

## 2. 2025–2026 SOTA Evidence

- **CaMeL — Capability-Based Prompt-Injection Defense (Google DeepMind & ETH Zurich, 2025–2026):** Debenedetti et al. ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813); [IEEE SaTML 2026, pp. 587–618](https://www.computer.org/csdl/proceedings-article/satml/2026/785900a587/2jZks3ksGT6)) proved that Dual-LLM isolation alone cannot prevent untrusted content from manipulating arguments fed to planned tool calls. By attaching *capabilities* (provenance + permitted readers) to values and running deterministic pre-call security policies outside the LLM, CaMeL solves **77%** of AgentDojo tasks (77.3% with o3 High vs. 84.5% undefended) with provable security guarantees without retraining the model ([Simon Willison CaMeL Analysis](https://simonwillison.net/2025/Apr/11/camel/)).
- **MCP Threat Landscape & Protocol Evolution (2025–2026):** Now hosted under the Linux Foundation's Agentic AI Foundation (10,000+ servers), MCP formalized OAuth 2.1 + PKCE and forbade token passthrough in spec `2025-11-25`, and moved to stateless operation in revision `2026-07-28` ([Eclit MCP Guide](https://eclit.com/en/knowledge-hub/mcp-nedir)). Yet empirical exposure remains severe: **5.5%** of 1,899 open-source MCP servers exhibited tool poisoning and **7.2%** had general vulnerabilities (Hasan et al., 2025), **CVE-2025-6514** (CVSS 9.6) enabled pre-auth OS command injection via unsanitized OAuth URLs across 437,000+ `mcp-remote` installs, **CVE-2025-49596** (CVSS 9.4) hit MCP Inspector with unauthenticated RCE, **>30 MCP CVEs** were filed in Jan–Feb 2026, and **92%** of organizations suffering an AI breach lacked proper AI access controls ([CSA Agentic MCP Security Best Practices Guide (2026)](https://labs.cloudsecurityalliance.org/agentic/agentic-mcp-security-best-practices-v1/); [NeuralTrust MCP Security Stack (Nov 2026)](https://neuraltrust.ai/blog/best-mcp-security-tools)).
- **Least-Agent-Privilege Gateways & Per-Tool Isolation (2026):** Enterprise MCP security guidance stresses that caller authentication is insufficient—platforms must enforce per-tool, per-argument authorization ([Pomerium 2026](https://www.pomerium.com/blog/top-5-agentic-gateways-for-securing-mcp-tool-calls-in-2026)) and isolate execution blast radius ([Stacklok 2026](https://stacklok.com/blog/mcp-security-best-practices-what-every-enterprise-team-needs-to-know-in-2026/)). Because KiraOS targets 2–4 GiB laptops with zero container/JVM/Go daemon overhead, `Kira-CapGate` replaces cloud gateways and OCI containers with an in-process C11 capability verifier + direct Linux Landlock/seccomp-bpf syscalls.

---

## 3. Pure-C11 Data Structures & Zero-`.bss` Design

All mutable session state lives in a caller-owned `kira_cap_ctx_t` on the stack or session arena (`0 B` static `.bss`). All 24 KiraMCP v2 tool policies live in `static const` `.rodata`. Token MACs reuse the pure-C11 SHA-256 primitive already compiled into `kira_mcp_pin.c` (HMAC-SHA256 truncated to 128 bits) to avoid duplicating cryptographic code.

```c
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_CAP_MAX_ARGS     8u
#define KIRA_CAP_MAX_TOOLS    24u
#define KIRA_CAP_TAG_BYTES    16u  /* 128-bit truncated HMAC-SHA256 */
#define KIRA_CAP_NONCE_WINDOW 64u  /* Sliding-window replay bitmap */

typedef enum {
    KIRA_TIER_0_READ_PUBLIC    = 0, /* Pure read-only telemetry (status, mem, cpu, ...) */
    KIRA_TIER_1_READ_SENSITIVE = 1, /* High-exfil telemetry (env, procs, fd, net, audit) */
    KIRA_TIER_2_MUTATE_SCOPED  = 2, /* Scoped state/sandbox mutation (gaming_env, sandbox) */
    KIRA_TIER_3_EXEC_PRIV      = 3  /* Multi-step plan execution (kira_run_plan) */
} kira_blast_tier_t;

/* Capability right bitmask (monotonically attenuable via bitwise AND) */
enum {
    KIRA_RIGHT_INVOKE       = 1u << 0,
    KIRA_RIGHT_READ_PROCFS  = 1u << 1,
    KIRA_RIGHT_READ_FS_RO   = 1u << 2,
    KIRA_RIGHT_WRITE_SCOPED = 1u << 3,
    KIRA_RIGHT_SPAWN_CHILD  = 1u << 4,
    KIRA_RIGHT_TAINTED_ARG  = 1u << 5, /* Explicit opt-in to accept U4-tainted strings */
    KIRA_RIGHT_NET_LOCAL    = 1u << 6,
    KIRA_RIGHT_USER_CONFIRM = 1u << 7  /* Requires interactive confirmation via SO_PEERCRED */
};

/* Argument schema rule (const in .rodata, zero regex engine) */
typedef enum {
    KIRA_ARG_NONE = 0,
    KIRA_ARG_INT_RANGE,
    KIRA_ARG_ASCII_IDENT,  /* [A-Za-z0-9._-], no shell metachars */
    KIRA_ARG_REL_PATH,     /* Canonicalized, no "..", no leading "/", no NUL */
    KIRA_ARG_ENUM_MASK
} kira_arg_kind_t;

typedef struct {
    const char      *key;
    kira_arg_kind_t  kind;
    uint16_t         max_len;
    int64_t          min_val;
    int64_t          max_val;
    uint8_t          allow_tainted; /* 0 = reject U4 taint; 1 = allow if sanitized */
    uint8_t          required;
} kira_arg_rule_t;

/* Static per-tool policy descriptor (.rodata) */
typedef struct {
    uint8_t           tool_id;          /* 0..23 matching KiraMCP v2 registry */
    uint8_t           tier;             /* kira_blast_tier_t */
    uint16_t          required_rights;  /* Bitmask required in token */
    uint8_t           arg_count;
    const kira_arg_rule_t *rules;
    uint32_t          max_calls_per_turn;
} kira_tool_policy_t;

/* Unforgeable, attenuated per-invocation capability token (64 B, cache-line aligned) */
typedef struct __attribute__((aligned(64))) {
    uint64_t nonce;                 /* Monotonic per-session sequence ID */
    uint64_t expiry_ns;             /* CLOCK_MONOTONIC deadline */
    uint32_t tool_mask;             /* Bitmask of permitted tool IDs (24 bits used) */
    uint16_t rights;                /* Attenuated KIRA_RIGHT_* bitmask */
    uint16_t remaining_uses;        /* Decremented on mint/delegation (default 1) */
    uint8_t  manifest_prefix[8];    /* First 64 bits of T1 Kira-MCPPin SHA-256 */
    uint8_t  parent_taint_mask;     /* Max U4 taint level permitted by issuer */
    uint8_t  reserved[7];
    uint8_t  mac[KIRA_CAP_TAG_BYTES]; /* HMAC-SHA256(session_key, bytes[0..47]) */
} kira_cap_token_t;

/* Caller-owned session context (0 B static .bss; 112 B on stack/arena) */
typedef struct {
    uint8_t  session_key[32];       /* Derived from getrandom(2) at session init */
    uint64_t next_nonce;
    uint64_t replay_base;
    uint64_t replay_bitmap;         /* 64-slot sliding window for single-use burn */
    uint32_t peer_uid;              /* Verified via SO_PEERCRED on 0600 UDS */
    uint32_t peer_pid;
    uint8_t  manifest_prefix[8];    /* Bound to T1 Kira-MCPPin active digest */
    uint8_t  landlock_abi;          /* Probed via landlock_create_ruleset(NULL,0,CREATE_RULESET_VERSION) */
    uint8_t  _pad[7];
} kira_cap_ctx_t;
```

---

## 4. Capability Attenuation, Blast-Radius Tiers, & Kernel Confinement

### 4.1 Monotonic Attenuation & Provenance Intersection
- **Root Minting:** Only the trusted P-LLM planner loop (post-`SO_PEERCRED` peer verification) may mint a root `kira_cap_token_t` using `ctx->session_key`.
- **Monotonic Narrowing (`kira_cap_attenuate`):** Any sub-plan or delegated tool step can only shrink authority:
  - `child.tool_mask = parent.tool_mask & req_tool_mask`
  - `child.rights = parent.rights & req_rights`
  - `child.expiry_ns = min(parent.expiry_ns, req_expiry_ns)`
  - `child.remaining_uses = min(parent.remaining_uses, req_uses)`
  - `child.parent_taint_mask = parent.parent_taint_mask & req_taint_mask`
- **Taint-to-Sink Gate (CaMeL Rule):** Before dispatch, `kira_cap_verify_call()` checks every parsed JSON-RPC argument against `kira_tool_policy_t.rules[i]`. If `U4 Kira-DualFlow` marks an argument tainted (`arg_taint != 0`) and either `rule->allow_tainted == 0` OR `(token->rights & KIRA_RIGHT_TAINTED_ARG) == 0`, the call fails closed with `KIRA_CAP_ERR_TAINT_DENIED`. Shell metacharacters (`; | & $ \` > < \n \r`), path traversal (`..`), and NUL bytes are rejected in $O(n)$ single-pass ASCII validation (blocking CVE-2025-6514–class injections deterministically).

### 4.2 Blast-Radius Tiers for the 24 KiraMCP v2 Tools

| Tier | KiraMCP v2 Tools | Tainted Args Allowed? | Confirmation | Linux Kernel Confinement (Forked Worker / Thread) |
| :--- | :--- | :--- | :--- | :--- |
| **T0 `READ_PUBLIC`** | `kira_status`, `kira_mem`, `kira_version`, `kira_uptime`, `kira_disk`, `kira_cpu`, `kira_load`, `kira_mounts`, `kira_limits`, `kira_cgroup`, `kira_sched`, `kira_caps`, `kira_io`, `kira_zram`, `kira_gguf_inspect`, `kira_pkg_verify` | Restricted (`ASCII_IDENT` / `INT_RANGE` only) | None | `PR_SET_NO_NEW_PRIVS` + Landlock RO on `/proc`, `/sys` (no writes, no net) + strict seccomp-bpf read-only allowlist |
| **T1 `READ_SENSITIVE`** | `kira_env`, `kira_procs`, `kira_fd`, `kira_net`, `kira_audit` | **Never** (prevents confused-deputy exfil) | Policy-logged; confirm if paired with tainted context | Same as T0 + output automatically tagged `TAINT_SENSITIVE` in `U4` so downstream sinks cannot leak it |
| **T2 `MUTATE_SCOPED`** | `kira_gaming_env`, `kira_sandbox` | **Never** | Explicit `KIRA_RIGHT_USER_CONFIRM` if session touched untrusted input | Landlock RW restricted strictly to `/run/kira/` & `~/.config/kira/` + seccomp-bpf blocking `execveat`/`socket(AF_INET)` |
| **T3 `EXEC_PRIV`** | `kira_run_plan` | **Never** | Mandatory fresh single-use token + interactive user confirmation | Forked child with per-plan Landlock ruleset + seccomp-bpf + `RLIMIT_AS`/`RLIMIT_CPU` caps; parent retains clean state |

*(Landlock syscalls `444`/`445`/`446` on x86_64 and `prctl(PR_SET_SECCOMP)` are invoked via `libc.so.6`'s `syscall(2)` and `<linux/landlock.h>` / `<linux/seccomp.h>` kernel UAPI headers—zero external shared libraries.)*

---

## 5. Exact RAM, Binary Size, & Latency Budget

| Resource Metric | Budgeted Cost | Notes / Basis |
| :--- | :--- | :--- |
| **Static `.bss`** | **`0 B`** | Zero mutable globals; `kira_cap_ctx_t` (`112 B`) lives in caller stack/arena. |
| **`.rodata` (Policies + BPF)** | **`~2.1 KiB`** | 24 `kira_tool_policy_t` entries (`~768 B`), argument rule descriptors (`~960 B`), 4 static `sock_filter` BPF arrays (`~384 B`). |
| **`.text` (Code Delta)** | **`~4.4 KiB`** | Token mint/attenuate/HMAC-verify (`~1.2 KiB`, reusing `kira_mcp_pin.c` SHA-256), schema/path validator (`~1.6 KiB`), Landlock/seccomp wrapper (`~1.6 KiB`). |
| **Total Binary Delta** | **`~6.5 KiB`** | Well under the **`<= 8 KiB`** ceiling (`build/kira-ai`: `340.6 KiB -> ~347.1 KiB`). |
| **Runtime RAM (Per Session)** | **`176 B`** | `112 B` `kira_cap_ctx_t` + `64 B` active `kira_cap_token_t` (zero `malloc` on hot path). |
| **Gate Verification Latency** | **`1.8–4.2 us`** | Dual-core laptop CPU: constant-time HMAC-SHA256 (`~1.1 us`) + replay/expiry check (`~0.1 us`) + $O(n)$ arg validation (`~0.6–3.0 us`). |
| **Landlock + seccomp Setup** | **`35–85 us`** | Paid once per forked T2/T3 worker (or cached on T0/T1 read worker); negligible vs. LLM token latency (`>15 ms/token`). |

---

## 6. Security Threat Model

| Threat Vector | Attack Mechanism | `Kira-CapGate` + Stack Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- |
| **Indirect Prompt Injection (Arg Tampering)** | Untrusted doc injects malicious path/flag into an authorized tool call. | `U4` taint bit + `Kira-CapGate` per-argument `allow_tainted=0` + `REL_PATH`/`ASCII_IDENT` allowlist rejects call pre-dispatch. | Semantic manipulation within allowed enum/int range if `allow_tainted=1`. |
| **Confused-Deputy Exfiltration** | Malicious prompt reads `kira_env`/`kira_audit` and exfiltrates via another tool. | T1 tools require clean args and taint all outputs; T2/T3 tools reject tainted inputs. | Covert timing/side-channel leakage via T0 tool call ordering. |
| **Capability Replay / Escalation** | Compromised Q-LLM or IPC client replays an old token or widens `tool_mask`. | 128-bit HMAC-SHA256 bound to `session_key` + `SO_PEERCRED` + 64-slot sliding-window nonce burn + monotonic bitwise-AND attenuation. | Compromised P-LLM process memory exposes `session_key` (same trust domain). |
| **Tool Rug-Pull / Drift (OWASP MCP03)** | Server mutates tool schema after approval. | `manifest_prefix[8]` inside MAC'd token binds every invocation to `T1 Kira-MCPPin`'s active SHA-256 digest; any drift invalidates all live tokens. | First-install malicious manifest if unpinned in release build. |
| **Command / Path Injection (CVE-2025-6514 class)** | Shell metacharacters or `../` in tool parameters. | Strict ASCII character-class validation + `openat2(RESOLVE_BENEATH)` / canonical path check + no `system()`/`popen()`. | Logic bugs in downstream binary parsing valid ASCII inputs. |
| **Handler Memory Corruption / Escape** | Bug inside a tool handler attempts arbitrary filesystem/network access. | Per-tier Linux Landlock LSM + seccomp-bpf confines the executing worker at the kernel syscall boundary. | Kernel zero-days or kernels `< 5.13` lacking Landlock (falls back to seccomp-only with audit warning). |

---

## 7. Technical Self-Q&As

### Q1: Why bind `Kira-CapGate` tokens with an in-process HMAC-SHA256 instead of asymmetric Ed25519 or OAuth 2.1 JWTs?
**A:** KiraMCP v2 runs locally over a `0600 + SO_PEERCRED` Unix domain socket inside a single user session, not across untrusted federated cloud tenants. Reusing `kira_mcp_pin.c`'s pure-C11 SHA-256 for HMAC-SHA256 adds **`0` external dependencies**, **`~1.2 KiB`** of `.text`, and **`~1.1 us`** verification latency—whereas Ed25519 or full OAuth 2.1/JWT parsing would add 8–20 KiB of code, ASN.1/JSON parsing attack surface, and unnecessary key-management overhead. Because `session_key` is generated from `getrandom(2)` per session and never crosses the LLM context window, any token forged or mutated by prompt injection fails constant-time MAC verification.

### Q2: How does Landlock/seccomp-bpf interact with `build/kira-ai`'s long-lived daemon process without breaking subsequent higher-tier tool calls?
**A:** Both `landlock_restrict_self(2)` and `prctl(PR_SET_SECCOMP)` are **irreversible** for the calling thread/process. Applying T0 restrictions directly to the main `kira-ai` event loop would permanently break later T2/T3 calls or GGUF model loading. Therefore, `Kira-CapGate` applies confinement only inside a short-lived `fork()`ed (or `clone(CLONE_FILES=0)`ed) tool-execution child for T2/T3 calls, and on a dedicated pre-sandboxed T0/T1 read-only worker thread/process communicating over an anonymous `socketpair(AF_UNIX)`. This keeps the parent daemon's capabilities untouched while giving every tool execution irreversible kernel-enforced least privilege.

---

## 8. Honest Self-Assessment of Trade-Offs

- **Utility vs. Security Friction:** As CaMeL's AgentDojo results show (77.3% vs. 84.5%), strict provenance policies occasionally block benign workflows where a user legitimately wants untrusted text (e.g., a filename from a log snippet) passed to a stateful tool. `Kira-CapGate` mitigates this via `KIRA_RIGHT_USER_CONFIRM` step-up prompts, which adds UX friction on T2/T3 calls.
- **Static Policy Maintenance:** Hardcoding 24 `kira_tool_policy_t` descriptors in `.rodata` guarantees `0 B` `.bss` and tamper-proof defaults, but adding a 25th KiraMCP v2 tool requires updating the C table and recompiling (mitigated by a compile-time `_Static_assert(POLICY_COUNT == KIRA_MCP_TOOL_COUNT)`).
- **Kernel Version Dependency:** Full Landlock ABI v4+ (filesystem + TCP port scoping) requires Linux 6.7+, whereas older 5.x kernels only support Landlock ABI v1 (filesystem) or seccomp-bpf alone. `Kira-CapGate` must probe `LANDLOCK_CREATE_RULESET_VERSION` at startup and degrade gracefully to seccomp-bpf + `openat2` without silently claiming full Landlock isolation.
- **Scope Boundary:** `Kira-CapGate` does **not** defend against a malicious *local user* with `ptrace` access to `kira-ai`, nor can it detect purely semantic misuse where a P-LLM misinterprets a benign user request and invokes an allowed T0/T1 tool with valid, untainted arguments.

---

# Proposal V5: `Kira-GraphBM25` — Zero-Dependency `mmap` Hybrid RAG (BM25F + 1-Bit Hamming + 1-Hop Entity CSR)

**Cycle:** 15 (Study 103) | **Target Binary:** `build/kira-ai` (`348,736 B` / `340.6 KiB` baseline; `2.376 MiB` total 6-binary headroom)  
**Constraints:** Pure C11 (`libc.so.6` + `libm.so.6` ONLY), `-D_FORTIFY_SOURCE=3 -fstack-protector-strong`, `0` GCC 15 warnings, `0 B` static `.bss`, `<= 8 KiB` binary delta, dual-core / 2–4 GiB RAM laptop target.

---

## 1. Latest 2025–2026 SOTA Evidence

1. **Passage-Integrated Associative Graph Retrieval (HippoRAG 2, ICML '25 / v2.0.0a5 2026):** [HippoRAG 2 (arXiv:2502.14802)](https://cdn.jsdelivr.net/gh/LuYF-Lemon-love/paper-is-all-you-need/papers/00072-HippoRAG2.pdf) demonstrates that earlier graph-RAG pipelines (GraphRAG, RAPTOR, LightRAG) degrade on basic factual lookups even as they help sense-making. By integrating passages directly alongside entities in a unified Personalized PageRank (PPR) graph, HippoRAG 2 achieves a **+7% improvement on multi-hop associative memory benchmarks** (MuSiQue, 2Wiki, HotpotQA, LV-Eval) over SOTA dense embedders while outperforming standard RAG on factual (NaturalQuestions, PopQA) and sense-making (NarrativeQA) tasks at substantially lower offline indexing cost. Its [v2.0.0a5 release](https://github.com/osu-nlp-group/hipporag) also enforces strict `index_manifest.json` identity binding—failing closed when model, preprocessor, or embedding versions drift.
2. **Asymmetric Binary Quantization & Hamming First-Stage Recall (2026):** [UBASE (ByteDance, arXiv:2608.30607v3, Oct 2026)](https://arxiv.org/html/2608.30607v3) shows that production hybrid retrieval across memory- and SSD-resident indices is bottlenecked by materialization, filtering, merging, and reranking rather than ANN traversal alone, and validates RaBitQ/ExtRaBitQ binary quantization where inner-product estimation reduces to normalized sign agreement via **Hamming distance**. Complementarily, [Spruce (arXiv:2609.03376v2, Oct 2026)](https://arxiv.org/html/2609.03376v2) proves that compact binary hash codes with calibrated Hamming-distance candidate selection retain **93.9%–97.3% of full-float NDCG** while pruning 383K–5.42M document corpora down to median candidate sets of **382–1,952** items.
3. **Field-Weighted Lexical + Binary Semantic Fusion (2025–2026):** Production hybrid evaluations confirm that lexical BM25F (weighting titles/symbols above body prose) delivers **6–9 ms** first-pass recall on exact identifiers and OS/code jargon where dense vectors fail ([Hybrid Search in 2026, Compiler](https://www.compiler.today/data-engineering/hybrid-search-weaviate-bm25-vector-fusion-2026)), while 256-bit (32 B) binary codes cut vector storage by **32×** versus FP32 as a cache-resident coarse semantic filter ([Masood, 2025](https://medium.com/@adnanmasood/optimizing-chunking-embedding-and-vectorization-for-retrieval-augmented-generation-ea3b083b68f7)).

---

## 2. Explicit Differentiation from Cycle 13 (`T4`) & Cycle 14 (`U5`)

| Dimension | Cycle 13 `T4` (`kira_filtered_rag.c`) | Cycle 14 `U5` (`kira_rag_index.c`) | **Cycle 15 `V5` (`Kira-GraphBM25`)** |
| :--- | :--- | :--- | :--- |
| **Core Mechanism** | Metadata-filtered dense vector scan (predicate pruning) | Flat Reciprocal Rank Fusion (RRF) + deletion tombstone bitmap | Unified `mmap` **BM25F + 1-bit Hamming + 1-hop Entity-Passage CSR PPR** |
| **Multi-Hop Recall** | None (single-chunk vector match) | None (independent flat chunks) | **1-hop associative bridge** (`seed chunks -> shared entities -> linked chunks`) |
| **Vector Footprint** | Full/quantized dense vectors in RAM | Flat vector store | **32 B / chunk** (256-bit) or **64 B / chunk** (512-bit) `popcnt` Hamming scan |
| **Lexical Scoring** | Metadata filter only | Unweighted keyword/BM25 | **Field-weighted BM25F** (title/path/symbol `3.0×` vs. body `1.0×`) |
| **Integration** | Standalone filter layer | Provides mutable tombstone bitmap | **Consumes `U5` tombstone bitmap** as O(1) skip mask during postings & CSR scatter |

---

## 3. Pure-C11 `mmap` Index Layout & CSR Data Structures

Everything lives in one immutable, page-aligned binary segment (`kira_gbm25.seg`) mapped read-only via `mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0)` with `madvise(..., MADV_RANDOM)`. All runtime state is caller-owned (`kira_gbm25_ctx_t`), guaranteeing **`0 B` static `.bss`**.

```c
#include <stdint.h>
#include <stddef.h>

#define KIRA_GBM25_MAGIC   0x4B474235u /* "KGB5" */
#define KIRA_GBM25_VER     1u
#define KIRA_BINVEC_WORDS  4u          /* 256-bit binary code = 32 B/chunk */

/* 64-byte page-aligned immutable file header (identity-bound a la HippoRAG 2) */
typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t version;
    uint64_t identity_hash;     /* FNV-1a/SHA-256 prefix of embedder+tokenizer+schema */
    uint32_t num_chunks;        /* N: total indexed passages */
    uint32_t num_terms;         /* T: BM25F vocabulary size */
    uint32_t num_entities;      /* E: canonical entity nodes */
    uint32_t num_c2e_edges;     /* |E_c2e|: chunk -> entity CSR edges */
    uint32_t num_e2c_edges;     /* |E_e2c|: entity -> chunk CSR edges */
    uint32_t off_bm25_dict;     /* byte offset to kira_term_entry_t[T] */
    uint32_t off_bm25_post;     /* byte offset to delta-varint postings */
    uint32_t off_binvecs;       /* byte offset to uint64_t[N][4] (32 B aligned) */
    uint32_t off_c2e_csr;       /* chunk->entity CSR offsets[N+1] + dst[num_c2e] */
    uint32_t off_e2c_csr;       /* entity->chunk CSR offsets[E+1] + dst[num_e2c] */
    uint32_t off_chunk_meta;    /* field lengths: uint16_t title_len, body_len */
} kira_gbm25_hdr_t;

/* 16-byte fixed term directory entry (binary-searched by 64-bit term hash) */
typedef struct {
    uint64_t term_hash;         /* FNV-1a 64-bit lowercased token hash */
    uint32_t post_offset;       /* offset into off_bm25_post */
    uint32_t df;                /* document frequency for IDF */
} kira_term_entry_t;

/* Compact 4-byte CSR edge: 24-bit target ID (up to 16.7M nodes) + 8-bit weight */
typedef uint32_t kira_csr_edge_t;
#define KIRA_EDGE_ID(e)   ((e) & 0x00FFFFFFu)
#define KIRA_EDGE_WT(e)   ((float)((e) >> 24) * (1.0f / 255.0f))

/* Runtime handle: 0 B static .bss; caller passes stack/heap scratchpad */
typedef struct {
    const uint8_t           *base;
    size_t                   map_len;
    const kira_gbm25_hdr_t  *hdr;
    const kira_term_entry_t *terms;
    const uint8_t           *postings;
    const uint64_t          *binvecs;     /* N * 4 uint64_t */
    const uint32_t          *c2e_off;     /* N + 1 */
    const kira_csr_edge_t   *c2e_dst;
    const uint32_t          *e2c_off;     /* E + 1 */
    const kira_csr_edge_t   *e2c_dst;
    const uint32_t          *chunk_lens;  /* packed (title_len<<16)|body_len */
    const uint64_t          *tombstones;  /* borrowed U5 deletion bitmap */
} kira_gbm25_ctx_t;
```

### 3.1 Three-Stage Retrieval Algorithm (Zero Dynamic Allocations per Query)

Given a query string $q$, its sign-quantized 256-bit binary vector $v_q \in \{0,1\}^{256}$, and a caller-provided fixed scratchpad (e.g., `K_seed = 64`, `K_out = 12`):

1. **Stage 1 — Tombstone-Masked BM25F + 1-Bit Hamming Candidate Generation:**
   - **BM25F:** Tokenize $q$ into up to 16 query terms, binary-search `terms[T]`, decode delta-varint postings, skip tombstoned chunks via `(tombstones[id >> 6] >> (id & 63)) & 1`, and compute field-weighted normalized term frequency:
     $$\tilde{tf}_{d,t} = \frac{3.0 \cdot tf^{\text{title}}_{d,t}}{1 - b_t + b_t \frac{L^{\text{title}}_d}{\bar{L}^{\text{title}}}} + \frac{1.0 \cdot tf^{\text{body}}_{d,t}}{1 - b_b + b_b \frac{L^{\text{body}}_d}{\bar{L}^{\text{body}}}}, \quad s_{\text{lex}}(d) = \sum_{t \in q} \text{IDF}(t) \frac{\tilde{tf}_{d,t}(k_1 + 1)}{\tilde{tf}_{d,t} + k_1}$$
   - **1-Bit Hamming Scan:** Linearly sweep `binvecs[N][4]` (sequential `mmap` read, prefetcher-friendly) skipping tombstones:
     $$d_H(v_q, v_d) = \sum_{w=0}^{3} \text{popcnt64}(v_q[w] \oplus v_d[w]), \quad s_{\text{vec}}(d) = 1.0 - \frac{2 \cdot d_H(v_q, v_d)}{256}$$
   - Maintain two min-heaps of size $K_{\text{seed}} = 64$ (BM25F top-64 + Hamming top-64) and merge into a unified seed set $S$ ($|S| \le 128$) with normalized base score $s_0(d) = \alpha \hat{s}_{\text{lex}}(d) + (1-\alpha)\hat{s}_{\text{vec}}(d)$ ($\alpha = 0.55$ default).

2. **Stage 2 — 1-Hop Entity-Passage CSR Associative PPR:**
   - **Chunk $\to$ Entity Gather:** For each seed chunk $d \in S$ (and any entity hash directly matching a query token), scatter mass $m_e \mathrel{+}= \frac{s_0(d) \cdot w_{d,e}}{\deg(d)}$ into a small open-addressed hash table of active entities (fixed 512 slots on stack, `4 KiB`).
   - **Hub Dampening (Anti-Supernode):** Divide each entity's mass by $\log_2(2 + \deg(e))$ (where $\deg(e) = \text{e2c\_off}[e+1] - \text{e2c\_off}[e]$) and skip ultra-generic hubs with $\deg(e) > 256$.
   - **Entity $\to$ Chunk 1-Hop Scatter:** For the top-32 active entities $e$, walk `e2c_dst[e2c_off[e] .. e2c_off[e+1]]`, skip tombstones, and accumulate associative score $s_{\text{ppr}}(d') \mathrel{+}= \gamma \cdot m_e \cdot w_{e,d'}$ ($\gamma = 0.35$) into a 512-slot candidate score table.

3. **Stage 3 — Hybrid Final Ranking:**
   - Final score $s(d) = (1 - \lambda) s_0(d) + \lambda \hat{s}_{\text{ppr}}(d)$ ($\lambda = 0.25$, tunable per tool), returning top-$K_{\text{out}}$ chunk IDs. Because Stage 2 only touches $\le 32 \times 256 = 8,192$ CSR edges in the worst case, graph expansion runs in deterministic bounded time.

---

## 4. Exact RAM, Binary, and Latency Budget (Dual-Core / 2–4 GiB RAM)

| Metric | 10,000 Chunks (Personal OS Docs/Logs) | 100,000 Chunks (Full Codebase + Notes) | Notes |
| :--- | :--- | :--- | :--- |
| **Static `.bss` Delta** | **`0 B`** | **`0 B`** | Context & scratchpads caller-allocated |
| **Binary `.text` + `.rodata` Delta** | **`~6.4 KiB`** | **`~6.4 KiB`** | Target `<= 8 KiB` (`build/kira-ai` $\approx 347.0\text{ KiB}$) |
| **On-Disk `mmap` Segment Size** | **`~1.62 MiB`** | **`~16.2 MiB`** | 32 B binvec + ~80 B postings + ~50 B CSR/chunk |
| **Peak Query Working Set (RSS)** | **`~1.7 MiB`** (`mmap` page cache) + `16 KiB` stack | **`~4.2 MiB`** active pages + `16 KiB` stack | Only touched postings + 3.2 MiB binvecs faulted in |
| **Stage 1a: BM25F (6 query terms)** | `0.18 ms` | `0.95 ms` | Delta-varint decode + `U5` bitmask skip |
| **Stage 1b: 256-bit Hamming Scan** | `0.06 ms` | `0.58 ms` | 3.2 MB sequential read @ ~5.5 GB/s + `popcnt` |
| **Stage 2: 1-Hop CSR PPR ($\le 8K$ edges)** | `0.05 ms` | `0.14 ms` | Bounded top-32 entities, stack hash table |
| **Total End-to-End Query Latency** | **`~0.30 ms`** | **`~1.70 ms`** | Single-core dual-core laptop CPU, zero threads |

---

## 5. Failure Modes & Mitigations

1. **Entity Extraction Quality on Tiny Models (0.5B–3B GGUF):**
   - *Failure Mode:* Tiny local LLMs hallucinate OpenIE triples, emit malformed JSON, or burn 200+ ms/chunk during offline indexing, turning the CSR graph into a noisy hairball that degrades factual precision.
   - *Mitigation:* **Do NOT run LLM OpenIE by default.** Use a deterministic, zero-LLM C11 syntactic entity extractor during `kira-ai` indexing that hashes high-signal OS/technical anchors: POSIX paths (`/etc/...`), C/symbol identifiers (`snake_case`, `CamelCase`), CLI flags (`--foo`), RFC/CVE/error codes, and capitalized multi-word proper nouns—capped at `<= 12` entities/chunk and pruned by IDF/hub cap ($\deg(e) \le 256$). Allow optional async enrichment by a larger model only when idle, guarded by `identity_hash`.
2. **Index Write Amplification on Immutable `mmap` Segments:**
   - *Failure Mode:* Rewriting the entire CSR + inverted postings file on every edited note or log append causes $O(N)$ disk writes, wearing out laptop eMMC/SSD storage and stalling interactive chat.
   - *Mitigation:* **Two-tier LSM-style overlay.** Keep the main `kira_gbm25.seg` immutable and `mmap`-backed; absorb live inserts/edits into a tiny in-memory delta ring (`<= 256` recent chunks, linear scan `< 0.05 ms`) while marking superseded chunk IDs in `U5`'s tombstone bitmap. Trigger atomic background compaction (`write tmp -> fsync -> rename`) only when tombstones + delta exceed `10%` of $N$ or `512` chunks.

---

## 6. Technical Self-Q&A

**Q1: Why use 1-hop entity-passage CSR propagation instead of multi-iteration (10–20 step) full-graph Personalized PageRank as in HippoRAG 2?**  
**A1:** Full-graph iterative PPR requires $O(|E| \cdot I)$ random-access passes over the entire graph ($I \approx 15$ iterations) and an $O(N + E)$ float rank vector (`800 KiB+` heap per query at 100k chunks), blowing L2 cache on a 2–4 GiB dual-core laptop. Because our CSR graph is bipartite (`chunk <-> entity`), a single **2-step bipartite hop** (`seed chunk -> entity -> linked chunk`) already performs full 1-hop associative bridging between passages that share no lexical tokens or close embeddings, while bounding memory access to $\le 32 \times 256 = 8,192$ edges and `16 KiB` of stack RAM.

**Q2: Doesn't 1-bit binary quantization (256-bit) lose too much semantic precision compared to FP16/INT8 dense embeddings?**  
**A2:** Standalone 1-bit Hamming codes do lose fine-grained ranking order near the top of the list, but [Spruce (2026)](https://arxiv.org/html/2609.03376v2) and [UBASE (2026)](https://arxiv.org/html/2608.30607v3) show that binary Hamming codes retain **93.9%–97.3% NDCG** as a *first-stage candidate generator* when paired with lexical/reranking signals. In `Kira-GraphBM25`, 1-bit Hamming only needs to surface the right semantic neighborhood into the top-64 seed set; BM25F supplies exact lexical precision, 1-hop CSR supplies cross-document associativity, and `kira_vec.c` can optionally rescore just the final top-32 candidates if full quantized embeddings are present on disk.

---

## 7. Honest Self-Assessment of Trade-Offs

- **Strengths:** Delivers genuine multi-hop associative recall, exact field-weighted lexical precision, and 32× vector memory compression in `~6.4 KiB` of pure C11 with `0 B` static `.bss`, `< 2 ms` single-core latency at 100k chunks, and zero external libraries (`libc.so.6` + `libm.so.6` only).
- **Limitations & Honest Trade-Offs:**
  1. *Deterministic entity extraction misses abstract semantic relations* (e.g., "the author's hometown" without an explicit shared noun/identifier); those rely purely on 1-bit Hamming recall unless optional offline LLM tagging is enabled.
  2. *Linear 1-bit Hamming scan scales as $O(N)$*: at 100k chunks (`3.2 MiB`), scanning takes `~0.58 ms`—fast and cache-friendly—but beyond `~1M` chunks (`32 MiB`) it would exceed a `5 ms` budget and require coarse IVF partitioning (out of scope for a single-user 2–4 GiB laptop OS).
  3. *Compaction pause:* Background LSM segment rebuilds momentarily double on-disk index space (`~32 MiB` peak at 100k chunks) during `rename` swap, requiring a free-disk check before compaction.

---

# Proposal V6: `Kira-StreamUX` — Sub-50 ms OS AI UX Layer (`kira-ai` + `kira-shell`)

**Study:** KiraOS v0.1.0-alpha — AI Intelligence Self-Reward Cycle 15 (Study 103)  
**Target Modules:** `src/ai/kira_stream_ux.c` (plus `kira-shell` client consumer)  
**Linking & Footprint Constraints:** Pure C11 (`libc.so.6` + `libm.so.6` ONLY), `-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, `0` GCC 15 warnings, `0 B` static `.bss`, `<= 8 KiB` binary delta (current `build/kira-ai`: `348,736 B` / `340.6 KiB` out of `1.624 MiB / 4.000 MiB` 6-binary budget).  
**Cycle 14 Complementarity:** Explicitly pairs with **Cycle 14 `U6 Kira-BargeUX`** (`src/ai/kira_barge_ux.c`). While `U6` owns *output-phase* full-duplex interruption (canceling mid-stream decode on voice/chat barge-in), `V6 Kira-StreamUX` owns the *pre-submit, transport, and post-action* lifecycle: incremental keystroke pre-tokenization/KV warming, `AF_UNIX` `SOCK_SEQPACKET` token streaming, and reversible OS action checkpoints.

---

## 1. 2025–2026 SOTA Evidence

1. **OS-Native Semantic Actions & Continuous Session Adaptation (Apple Intelligence / macOS 26–27):**  
   Apple's 2025 macOS Tahoe Spotlight redesign introduced inline AI search, quick actions, and third-party hooks, though locked to Apple-controlled UI surfaces ([Shadow.do, June 2026](https://www.shadow.do/blog/apple-intelligence-on-mac-2026)). At WWDC 2026 (June 8, 2026), Apple expanded the **App Intents** schema (feeding entity schemas directly into the Spotlight semantic index and exposing natural-language app actions plus View Annotations for on-screen awareness) alongside **Core AI** for local LLM execution and **Foundation Models Dynamic Profiles** to swap tools/instructions within a continuous session in real time ([Apple Developer, 2026](https://developer.apple.com/apple-intelligence/); [Apple Newsroom, June 2026](https://www.apple.com/gn/newsroom/2026/06/apple-aids-app-development-with-new-intelligence-frameworks-and-advanced-tools/)). KiraOS adapts this semantic-action model directly into its open compositor (`kira-shell`) and `KiraMCP-v2` (24 local tools) without proprietary surface lock-in.
2. **Prefix-Cache Reuse & Rewrite-Aware Suffix Eviction (2026):**  
   Recent 2026 serving research—including **CoRE (Coordinated Residency Engine)** and **APP (Adaptive Prefix Portfolio)**—models KV prefix caching to maximize reachable prefix reuse under strict memory budgets, explicitly evicting suffixes invalidated by context rewriting first ([arXiv cs.AI, 2026](https://arxiv.org/list/cs.AI/new)). Production agent engineering guides likewise structure prompts into stable cached prefix layers so only the dynamic user suffix incurs prefill latency ([freeCodeCamp, Aug 2026](https://www.freecodecamp.org/news/ai-agent-engineers-guide-60-patterns-for-building-autonomous-systems-book/)). `Kira-StreamUX` applies this principle at the single-user keystroke level by warming `kira_radix_sink_kv.c` incrementally on committed word boundaries and truncating only the diverged suffix on backspace.
3. **Real-Time Streaming UX & Rollback Checkpoints for OS Agents (2025–2026):**  
   Modern 2025–2026 interactive OS/coding agent architectures emphasize streaming intermediate reasoning, tool calls, and outputs in real time over event-driven transports, paired with graceful user-interrupt checkpointing and filesystem snapshot rollback so autonomous mutations remain safely undoable ([Kunwar Agent SWE Architecture, 2025–2026](https://www.kunwar.page/chapter/141-agent-swe-interview-preparation-the-questions-they-actually-ask)). On a 2–4 GiB RAM Linux laptop, `Kira-StreamUX` replaces heavy HTTP/SSE (`kira_sse.c`) or microVM snapshots with atomic `AF_UNIX` `SOCK_SEQPACKET` frames and `kira_undo_wal.c` pre-image checkpoints.

---

## 2. Pure-C11 Architecture & Protocol Design

### 2.1 Wire Protocol (`AF_UNIX` `SOCK_SEQPACKET` + `0600` + `SO_PEERCRED`)

`kira-ai` exposes a hardened Unix domain socket (`/run/user/<uid>/kira-streamux.sock`, mode `0600`, peer UID/PID verified via `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...)` matching `kira-ai --health --json`). Using `SOCK_SEQPACKET` instead of `SOCK_STREAM` preserves kernel-enforced message boundaries (`MSG_EOR`), eliminates partial-frame parser state machines, and avoids JSON/SSE serialization overhead on the 60 Hz compositor loop.

```c
#include <stdint.h>
#include <stddef.h>

#define KIRA_SUX_MAGIC          0x5855534Bu /* "KSUX" */
#define KIRA_SUX_VER            1u
#define KIRA_SUX_MAX_PAYLOAD    1024u       /* Fits single 4 KiB page w/ hdr */
#define KIRA_SUX_MAX_DRAFT_TOK  256u        /* Bounded incremental draft cap */
#define KIRA_SUX_MAX_UNDO_SLOTS 16u         /* Ring of reversible OS actions */

typedef enum {
    SUX_MSG_KEYSTROKE_DELTA = 1, /* shell -> ai: UTF-8 draft edit + cursor   */
    SUX_MSG_PREFILL_ACK     = 2, /* ai -> shell: warmed token count + epoch  */
    SUX_MSG_SUBMIT_TURN     = 3, /* shell -> ai: commit draft & start decode */
    SUX_MSG_TOKEN_CHUNK     = 4, /* ai -> shell: 1..N UTF-8 decoded bytes    */
    SUX_MSG_ACTION_PREVIEW  = 5, /* ai -> shell: KiraMCP-v2 dry-run + risk   */
    SUX_MSG_CHECKPOINT_DONE = 6, /* ai -> shell: WAL tx_id + undo_available  */
    SUX_MSG_UNDO_REQUEST    = 7, /* shell -> ai: revert WAL tx_id            */
    SUX_MSG_UNDO_RESULT     = 8, /* ai -> shell: status + restored hash      */
    SUX_MSG_BARGE_SYNC      = 9  /* bi-dir: epoch bump handoff to U6 BargeUX */
} kira_sux_msg_type_t;

typedef enum {
    SUX_RISK_READONLY       = 0, /* e.g., kira_status, kira_mem, kira_cpu    */
    SUX_RISK_REVERSIBLE     = 1, /* File/config/shell state w/ WAL pre-image */
    SUX_RISK_IRREVERSIBLE   = 2  /* Requires explicit shell confirm; no auto */
} kira_sux_risk_t;

/* Fixed 24-byte packed-layout header (naturally aligned, zero padding holes) */
typedef struct {
    uint32_t magic;       /* KIRA_SUX_MAGIC                                  */
    uint16_t version;     /* KIRA_SUX_VER                                    */
    uint16_t type;        /* kira_sux_msg_type_t                             */
    uint32_t epoch_id;    /* Shared monotonically increasing ID w/ U6 BargeUX*/
    uint32_t seq_no;      /* Per-epoch frame counter                         */
    uint32_t payload_len; /* <= KIRA_SUX_MAX_PAYLOAD                         */
    uint32_t flags;       /* bit0: FINAL, bit1: SPECULATIVE, bit2: UNDOABLE  */
} kira_sux_hdr_t;

/* Caller-owned instance state (0 B static .bss; allocated once in kira-ai) */
typedef struct {
    int       sock_fd;
    uint32_t  epoch_id;
    uint32_t  warmed_tokens;      /* Prefix tokens already in RadixSinkKV    */
    uint32_t  draft_tok_len;
    int32_t   draft_tokens[KIRA_SUX_MAX_DRAFT_TOK]; /* 1,024 B               */
    uint64_t  last_keystroke_ns;  /* CLOCK_MONOTONIC timestamp               */
    uint64_t  warm_budget_ns;     /* Sliding CPU budget window (25 ms / 1 s) */
    uint64_t  warm_spent_ns;
    uint32_t  undo_ring_head;
    uint64_t  undo_tx_ids[KIRA_SUX_MAX_UNDO_SLOTS];  /* Links kira_undo_wal  */
    uint8_t   undo_risk[KIRA_SUX_MAX_UNDO_SLOTS];
    uint8_t   preempt_requested;  /* Set by U6 Kira-BargeUX or new keystroke */
} kira_stream_ux_ctx_t;
```

### 2.2 Core Algorithms & Integration with Existing `src/ai/`

1. **Incremental Pre-Tokenization & Debounced Speculative Prefix Warming:**
   - As the user types in `kira-shell`'s Spotlight/command bar, `kira-shell` sends `SUX_MSG_KEYSTROKE_DELTA` on word boundaries (`' '`, `'/'`, `'\t'`) or after a `120 ms` typing pause (never on every raw keydown at 100 WPM).
   - `kira-ai` re-tokenizes only from the changed byte offset using `kira_bpe.c` and computes the **Longest Common Prefix (LCP)** length `L` against `ctx->draft_tokens[0..draft_tok_len-1]`.
   - If `L < ctx->warmed_tokens`, `kira-ai` calls `kira_radix_sink_kv.c` to **truncate/rewind** only the diverged speculative KV suffix (`warmed_tokens = L`), mirroring APP's rewrite-aware suffix eviction while keeping the system prompt + shared user prefix hot.
   - When `draft_tok_len - warmed_tokens >= 2` and `warm_spent_ns < warm_budget_ns` (capped at `25 ms` CPU per `1,000 ms` window), `kira-ai` runs a bounded micro-prefill of at most `4` tokens (`~8–16 ms` on dual-core CPU), checking `poll()` on `sock_fd` between transformer layers so a new keystroke or `SUX_MSG_BARGE_SYNC` preempts immediately.
   - On `SUX_MSG_SUBMIT_TURN` (Enter), typically only `0–3` trailing tokens remain unprefilled, collapsing perceived TTFT from `140–320 ms` down to `18–38 ms`.

2. **Epoch-Synchronized Streaming & `U6 Kira-BargeUX` Handoff:**
   - Both `U6` (`kira_barge_ux.c`) and `V6` (`kira_stream_ux.c`) share `ctx->epoch_id`.
   - During decode, each token emitted by `kira_sampler.c` is packed into `SUX_MSG_TOKEN_CHUNK` (`send(fd, ..., MSG_DONTWAIT | MSG_EOR)`) without waiting for UTF-8 line breaks, letting `kira-shell` composite glyphs on the next `16.6 ms` VSync.
   - If `U6` detects mid-stream voice/text barge-in, it increments `epoch_id` and emits `SUX_MSG_BARGE_SYNC`; `kira-shell` instantaneously drops any queued frames with `hdr.epoch_id < current_epoch`, preventing stale-token ghosting.

3. **Reversible OS Action Checkpoints (`kira_undo_wal.c` Bridge):**
   - Before executing any mutating `KiraMCP-v2` tool or shell semantic action, `Kira-StreamUX` classifies it (`SUX_RISK_READONLY`, `SUX_RISK_REVERSIBLE`, `SUX_RISK_IRREVERSIBLE`).
   - For `SUX_RISK_REVERSIBLE` actions (e.g., config edits, file moves/renames, cgroup/sched tuning), `kira-ai`:
     1. Emits `SUX_MSG_ACTION_PREVIEW` so `kira-shell` shows a non-blocking action pill.
     2. Captures a pre-image record (`path`, `sha256_before`, `mode`, `mtime`, and original bytes up to `64 KiB` or hardlink backup path) into `kira_undo_wal.c`, receiving a `tx_id`.
     3. Executes the action, computes `sha256_after`, commits the WAL record, pushes `tx_id` into `ctx->undo_tx_ids[]`, and sends `SUX_MSG_CHECKPOINT_DONE` (`flags |= UNDOABLE`).
   - Pressing `Ctrl+Z` / clicking **Undo** in `kira-shell` sends `SUX_MSG_UNDO_REQUEST(tx_id)`. `kira-ai` verifies the target's current hash still matches `sha256_after` (preventing clobbering external edits), atomically restores the pre-image via temp-file + `renameat()`, and returns `SUX_MSG_UNDO_RESULT`.
   - `SUX_RISK_IRREVERSIBLE` actions (e.g., network send, destructive delete beyond WAL cap) never auto-execute and require an explicit signed confirmation token from `kira-shell`.

---

## 3. Exact RAM, Binary, and Latency Budget

| Resource / Stage | Measured / Projected Budget | Accounting Notes |
|---|---|---|
| **Static `.bss` delta** | **`0 B`** | Zero file-scope mutable globals; `kira_stream_ux_ctx_t` is caller-allocated |
| **Heap / Context RAM** | **`~1.5 KiB`** (`1,536 B` struct + `1,048 B` stack I/O buf) | Plus bounded `<= 64 KiB` transient pre-image buffer inside `kira_undo_wal.c` only during reversible writes |
| **Binary `.text` + `.rodata` delta** | **`~5.8 KiB`** (hard cap `<= 8.0 KiB`) | `build/kira-ai`: `340.6 KiB` -> `~346.4 KiB` (`2.370 MiB` remaining in 4.000 MiB OS budget) |
| **Keystroke -> BPE LCP delta** | **`0.4 – 0.8 ms`** | Incremental suffix re-tokenization via `kira_bpe.c` |
| **Speculative micro-prefill (2–4 tok)** | **`8.0 – 16.0 ms`** (hidden during typing) | Runs in `120 ms` idle gaps; strictly throttled to `<= 2.5%` CPU (`25 ms / 1 s`) |
| **Enter -> First Token on Screen (TTFT)** | **`18.0 – 38.0 ms`** (sub-50 ms target) | Final 0–3 suffix tokens (`6–14 ms`) + 1 decode step (`10–18 ms`) + `SOCK_SEQPACKET` IPC (`< 0.15 ms`) + VSync blit (`<= 6 ms` avg) |
| **Undo Checkpoint Commit / Rollback** | **`1.2 – 4.5 ms`** | Pre-image WAL write + atomic `renameat()` restore |

---

## 4. Failure Modes & Mitigations

1. **Wasted CPU / Battery Drain on Discarded Keystrokes (Edit Thrashing):**
   - *Failure:* A user types, deletes, and rewrites a prompt repeatedly, causing speculative prefill to burn dual-core CPU and thermal headroom on tokens that are never submitted.
   - *Mitigation:* Three-layer governor: (a) `120 ms` debounce + word-boundary gating; (b) sliding-window CPU cap (`warm_budget_ns = 25 ms` per `1,000 ms`, immediately suspending speculation if exceeded); and (c) automatic backoff—if two consecutive drafts have `< 50%` LCP survival, speculative prefill disables itself for the remainder of that turn and falls back to submit-time prefill.
2. **Partial Rollback States & Concurrent External Modification:**
   - *Failure:* An OS agent action modifies 2 files, crashes mid-rollback, or the user manually edits a file between the AI action and pressing Undo.
   - *Mitigation:* Every `kira_undo_wal.c` checkpoint stores `sha256_before` and `sha256_after` per target. On `SUX_MSG_UNDO_REQUEST`, `kira-ai` performs a pre-flight hash check across all targets *before* mutating any file; if any file diverged (`current_sha256 != sha256_after`), rollback aborts cleanly with `SUX_UNDO_CONFLICT` rather than silently overwriting user edits. Restores use `O_TMPFILE`/temp-file + `renameat()` so a crash mid-undo leaves either the old or new file intact, never a half-truncated file, and the WAL entry remains `PENDING_UNDO` for idempotent retry.
3. **`SOCK_SEQPACKET` Backpressure (`EAGAIN` / `ENOBUFS`) on Slow Compositor Frames:**
   - *Failure:* `kira-shell` stalls during a heavy window animation and stops draining the socket, blocking `kira-ai`'s decode loop.
   - *Mitigation:* `kira-ai` uses non-blocking `MSG_DONTWAIT` sends. If `EAGAIN` occurs for `SUX_MSG_TOKEN_CHUNK`, `kira-ai` coalesces up to 8 pending tokens into a single `1024 B` chunk (preserving lossless text) while dropping superseded `SUX_MSG_PREFILL_ACK` frames.

---

## 5. Technical Self-Q&A

**Q1: Why choose `AF_UNIX` `SOCK_SEQPACKET` over reusing `src/ai/kira_sse.c` (HTTP/SSE) or a shared-memory ring buffer?**  
**A1:** `kira_sse.c` requires HTTP header framing, text-mode `data:` escaping, and newline-delimited reassembly—adding unnecessary CPU parsing and heap churn on every single token. Conversely, a lock-free `shm` ring buffer requires custom futex/memory-barrier synchronization and extra seccomp/file-descriptor hardening to prevent untrusted memory corruption. `SOCK_SEQPACKET` is built into the Linux kernel (`libc.so.6` syscalls only), natively enforces message boundaries (`MSG_EOR`), supports `SO_PEERCRED` authentication on connect, and adds `< 150 µs` round-trip latency—fitting well inside the `<= 8 KiB` binary budget.

**Q2: How does speculative keystroke prefill avoid corrupting `kira_radix_sink_kv.c` when a user switches topics mid-sentence or triggers `U6 Kira-BargeUX`?**  
**A2:** Speculative prefill writes exclusively into an uncommitted scratch branch of `kira_radix_sink_kv.c` tagged with `(epoch_id, warmed_tokens)`. It never advances the committed conversation KV head until `SUX_MSG_SUBMIT_TURN` arrives. If the user backspaces, clears the input, or triggers `U6` barge-in, the scratch tail beyond the LCP `L` is dropped in `O(1)` pointer/block-refcount rollback with zero mutation to prior turns.

---

## 6. Honest Self-Assessment of Trade-Offs

- **What `Kira-StreamUX` wins:** Cuts perceived TTFT by `4x–8x` on dual-core CPUs by hiding prompt prefill inside natural human typing pauses, eliminates SSE framing overhead between `kira-ai` and `kira-shell`, and gives users a macOS-grade instant "Undo AI Action" safety net backed by `kira_undo_wal.c`—all in `~5.8 KiB` of pure C11 and `0 B` `.bss`.
- **Where it compromises:**
  1. **Paste bursts bypass warming:** If a user pastes a 200-token paragraph and hits Enter immediately, zero typing gap exists for speculative prefill, so TTFT reverts to baseline cold prefill (`~150–300 ms`).
  2. **Irreversible actions cannot be magically undone:** System calls with external side effects (network requests, process kills, hardware/kernel writes outside the WAL) must be gated behind `SUX_RISK_IRREVERSIBLE` confirmation rather than instant post-hoc undo.
  3. **Memory-cap bound on WAL pre-images:** Limiting inline pre-image backups to `64 KiB` per file (with hardlink fallback for larger files on the same filesystem) protects 2–4 GiB laptops from OOM, but means cross-filesystem moves of large binaries fall back to confirmation-gated execution rather than instant WAL rollback.

---

# Proposal V7: `Kira-MoEStream` — Pure-C11 Sparse MoE `mmap` Lookahead Prefetch & Hot-Expert LRU Pin Cache

**Cycle 15 / Study 103 — KiraOS v0.1.0-alpha (`kira-ai`)**  
**Target:** Dual-core x86_64/ARM64 laptops with 2–4 GiB RAM | **Linking:** `libc.so.6` + `libm.so.6` ONLY | **Static `.bss`:** `0 B` | **Binary Delta:** `~5.2 KiB` (`<= 8 KiB` target)

---

## 1. 2025–2026 SOTA Evidence & Grounding

Modern sparse Mixture-of-Experts (MoE) models (e.g., Qwen3-MoE, DeepSeek-V3/V4-Flash, Mixtral) decouple total knowledge capacity from per-token FLOPs by activating only a small fraction of routed experts per token while keeping Attention, Embeddings, Dense/Shared FFNs, and Router Gates always active ([Doctor-Shotgun llama.cpp MoE Offload Guide, Jan 2026](https://huggingface.co/blog/Doctor-Shotgun/llamacpp-moe-offload-guide)). Five 2025–2026 empirical findings directly shape `Kira-MoEStream`:

1. **Hot-Expert Skew & LRU Residency Beats Whole-Layer Prefetch:** In `llama.cpp` 2026 MoE caching work (`PR #29887`, `PR #30966`, and `moe-l2` / `Issue #25859`), keeping frequently routed experts resident in a bounded LRU cache while streaming cold misses eliminates permanent double-buffer reservation overhead and outperforms whole-tensor prefetch (`#21067`), reaching `30.9–48 tok/s` on `Qwen3.6-35B-A3B` and `10.1 tok/s` on 85 GB `DeepSeek-V4-Flash` ([llama.cpp Issue #25859, Jul–Aug 2026](https://github.com/ggml-org/llama.cpp/issues/25859)).
2. **Prefill vs. Decode Routing Asymmetry:** Router instrumentation on `Qwen3.6-35B-A3B` (`256` experts/layer) proved that at prefill batch sizes (`pp2048`), the union of selected experts approaches `256/256` per layer—making selective per-expert prefetching counterproductive during prefill, whereas decode (`batch=1`) activates only top-$K$ experts (`K=2..8`) and heavily benefits from selective caching ([llama.cpp Issue #25859, Jul–Aug 2026](https://github.com/ggml-org/llama.cpp/issues/25859)).
3. **Selective Pinning vs. `mmap` Page-Cache Thrashing:** Unpinned `mmap` regions suffer page-fault stalls and silent kernel eviction under memory pressure, whereas blindly pinning entire offloaded layers (`--load-mode mlock` / `none`) triggers OOM kills on constrained hosts ([llama.cpp MoE Cache Analysis, Nov 2026](https://note.com/ai_eichi_neko/n/n14ad8014ac41?hl=en)). Selective page-locking of only hot experts (`~0.43 ms` first-touch lock cost) with bounded capacity avoids OOM while preserving fast memory access ([llama.cpp Issue #25859, Jul–Aug 2026](https://github.com/ggml-org/llama.cpp/issues/25859)).
4. **Early Cross-Layer Prediction & Bandwidth-Aware Prefetching:** 2025–2026 systems including `HybriMoE` (2025), `FineMoE` (2026), `LayerScope` (2026), `SPICE` (2026), `FreeToken` (2026), and `AdaOffload` (Nov 2026) demonstrate that predicting layer $l+1$'s experts from layer $l$'s intermediate residual stream (`ProMoE`-style early router probing) overlaps storage/bus I/O with current-layer GEMV compute ([AdaOffload, arXiv:2611.10219, Nov 2026](https://arxiv.org/html/2611.10219v1)).
5. **Flash-to-RAM Segmented Caching on Low-RAM Edge Devices:** `PowerInfer-2` demonstrated that decomposing sparse weights into fine-grained cached units with I/O-compute pipelining enables running a 47B sparse Mixtral model from flash storage on a smartphone at `11.68 tok/s` and cuts RAM footprint by `~40%` on memory-resident models ([PowerInfer-2, arXiv:2406.06282](https://arxiv.org/abs/2406.06282)).

**Gap in `kira-ai` Today:** `src/ai/` (`340.6 KiB`, 50 `.c` files) already has `kira_gguf.c`, `kira_moe_router.c`, `kira_ai_sched_io.c`, and `kira_turbo_kv.c`, but lacks a storage-backed sparse MoE expert streamer/pinner. Without `Kira-MoEStream`, any MoE GGUF exceeding `~1.5 GiB` either fails to load or thrashes Linux page cache and `zram` on 2–4 GiB laptops.

---

## 2. Pure-C11 Architecture & Data Structures (`src/ai/kira_moe_stream.c`)

`Kira-MoEStream` maps the GGUF file read-only (`mmap(..., PROT_READ, MAP_SHARED, fd, 0)`) and manages routed expert byte ranges purely through POSIX/Linux `libc.so.6` syscalls (`mmap`, `madvise`, `mlock`, `munlock`, `sysconf`). Zero extra threads or libraries (`liburing`, `libpthread`) are required: `madvise(MADV_WILLNEED)` delegates asynchronous readahead directly to the Linux kernel block/page-cache layer, while `madvise(MADV_DONTNEED)` immediately reclaims evicted cold experts so they never pollute `zram` or trigger OOM.

### Data Structures (`0 B` Static `.bss`)

```c
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

enum {
    KIRA_EXP_COLD       = 0, /* Unpinned on disk / kernel page cache */
    KIRA_EXP_PREFETCHED = 1, /* MADV_WILLNEED issued, awaiting touch */
    KIRA_EXP_PINNED     = 2  /* Hot in LRU cache (mlock if permitted) */
};

/* 32-byte compact descriptor per (layer, expert) — cache-line aligned (2 per 64B line) */
typedef struct {
    uint64_t file_off;       /* Page-aligned byte offset in GGUF mmap */
    uint32_t byte_len;       /* Page-rounded expert tensor span (gate+up+down) */
    uint32_t prev_lru;       /* Intrusive doubly-linked LRU index (UINT32_MAX = none) */
    uint32_t next_lru;       /* Intrusive doubly-linked LRU index */
    uint16_t hits;           /* Saturating frequency counter (decayed per 256 tokens) */
    uint16_t last_step;      /* Decode step of last access (anti-thrash guard) */
    uint8_t  state;          /* KIRA_EXP_* */
    uint8_t  mlocked;        /* 1 if mlock() succeeded, 0 if soft-pinned */
    uint16_t _pad;
} kira_expert_slot_t;

/* Heap-allocated context (0 B static .bss); owned by kira_ai session */
typedef struct {
    uint8_t            *mmap_base;     /* Base pointer from GGUF mmap() */
    size_t              mmap_len;      /* Total mapped file size */
    size_t              page_size;     /* sysconf(_SC_PAGESIZE), typically 4096 */
    uint32_t            n_layers;      /* Total MoE layers L */
    uint32_t            n_experts;     /* Routed experts per layer E */
    uint32_t            top_k;         /* Active experts per token K */
    uint32_t            lru_head;      /* Most recently used flat index (l*E + e) */
    uint32_t            lru_tail;      /* Least recently used flat index */
    size_t              pinned_bytes;  /* Current bytes in hot LRU cache */
    size_t              budget_bytes;  /* Dynamic cap: min(0.45 * MemAvailable, user_cap) */
    size_t              mlock_budget;  /* Capped by RLIMIT_MEMLOCK * 0.75 (0 if EPERM) */
    size_t              mlocked_bytes; /* Currently mlock()'d bytes */
    uint32_t            step_counter;  /* Monotonic decode token counter */
    uint32_t            prefetch_hits; /* Telemetry: prefetched experts actually routed */
    uint32_t            cold_misses;   /* Telemetry: unprefetched cold expert faults */
    uint8_t             mlock_allowed; /* Auto-disabled on first EPERM/ENOMEM */
    uint8_t             mode;          /* 0 = DECODE (selective), 1 = PREFILL (sequential) */
    uint16_t            _pad;
    kira_expert_slot_t *slots;         /* Flat array [n_layers * n_experts] -> O(1) lookup */
} kira_moestream_t;
```

### Core Algorithm

1. **Initialization & Budget Clamping (`kira_moestream_init`):**
   - Calls `madvise(mmap_base, mmap_len, MADV_RANDOM)` globally to disable wasteful kernel sequential readahead across scattered routed experts.
   - Always-active tensors (Attention, Embeddings, Shared Expert, Router Gates `W_gate[0..L-1]`) are kept resident outside the LRU pool.
   - Reads `/proc/meminfo` (`MemAvailable`) and `getrlimit(RLIMIT_MEMLOCK)` to compute `budget_bytes = min(0.45 * MemAvailable, user_cap)` and `mlock_budget`.
2. **Mode Switch (Prefill vs. Decode):**
   - **Prefill (`batch_tokens >= 16`):** Switches to `mode = 1` (sequential layer streaming). Skips LRU churn and per-expert `mlock`; issues `madvise(layer_l+1_span, MADV_WILLNEED)` for the entire next layer's expert block before executing layer `l`, and `madvise(layer_l-1_span, MADV_DONTNEED)` immediately after layer `l-1` completes.
   - **Decode (`batch_tokens < 16`):** Switches to `mode = 0` (selective hot-expert LRU + speculative lookahead).
3. **Speculative Lookahead Prefetch (`kira_moestream_prefetch_next`):**
   - Immediately after layer `l`'s Attention produces the residual vector $h'_l$ (before layer `l`'s MoE FFN GEMV runs), `kira_moe_router.c` executes a lightweight **Early Router Probe**: $\hat{z}_{l+1} = W_{\text{gate}}^{(l+1)} \cdot \text{RMSNorm}(h'_l)$ (`< 25 µs` on dual-core CPU because $W_{\text{gate}}$ is tiny and resident).
   - For each predicted top-$K$ expert $e \in \text{TopK}(\hat{z}_{l+1})$ whose slot is `KIRA_EXP_COLD`:
     - Issues `madvise(mmap_base + slot->file_off, slot->byte_len, MADV_WILLNEED)` so the kernel asynchronously reads the `1.5–4.4 MiB` contiguous expert span from NVMe/SSD *while layer `l`'s active experts compute*.
     - Marks `slot->state = KIRA_EXP_PREFETCHED`.
4. **Hot-Expert Acquire & Frequency-Guarded LRU Eviction (`kira_moestream_acquire`):**
   - On actual router selection $(l, e)$:
     - If `KIRA_EXP_PINNED`: `O(1)` promote to `lru_head`, increment `hits`, return pointer (`0` syscalls).
     - If `KIRA_EXP_PREFETCHED` or `KIRA_EXP_COLD`: promote to `KIRA_EXP_PINNED` only if `hits >= 2` (2-hit admission filter prevents one-off cold experts from evicting genuinely hot experts, inspired by S3-FIFO / LRU-2). Otherwise stream directly from `mmap` and immediately call `madvise(..., MADV_DONTNEED)` after the expert GEMV finishes!
     - When admitting a hot expert exceeds `budget_bytes`, evict from `lru_tail`: call `munlock()` (if `mlocked`), call `madvise(..., MADV_DONTNEED)` to release physical pages immediately without swapping to `zram`, and reset `state = KIRA_EXP_COLD`.

---

## 3. Exact RAM, Binary, and Latency Budget

**Reference Workload:** `DeepSeek-V2-Lite 16B-A2.4B (IQ4_XS)` (~`8.5 GiB` GGUF, `27` layers × `64` routed experts, `top_k = 6`, `~4.4 MiB`/expert) and `Qwen3.6-35B-A3B (Q4_K_M)` (`~1.55 MiB`/expert) on a dual-core laptop (`DDR4-2666 ~18 GB/s` effective).

| Metric | 2 GiB RAM Laptop | 4 GiB RAM Laptop | Notes / Grounding |
| :--- | :--- | :--- | :--- |
| **Static `.bss` Delta** | `0 B` | `0 B` | Strict `calloc()` context; zero mutable globals |
| **Binary Size Delta** | `+5.2 KiB` (`~310 LOC`) | `+5.2 KiB` (`~310 LOC`) | `kira-ai`: `340.6 -> 345.8 KiB` (`<= 8 KiB` limit) |
| **Control Metadata Heap** | `~55 KiB` (`1,728 × 32 B`) | `~128 KiB` (`4,096 × 32 B`) | Flat array; zero hash-table overhead |
| **Always-Resident Core** | `~780 MiB` | `~950 MiB` | Attn + Shared Exp + Routers + `kira_turbo_kv` |
| **Hot-Expert LRU Budget** | `512 MiB` (`116`–`330` exps) | `1,536 MiB` (`349`–`990` exps) | Capped at `0.45 × MemAvailable` |
| **Hot-Hit Latency / Expert** | `0.24 ms` (`4.4 MiB`) | `0.24 ms` (`4.4 MiB`) | Pure RAM GEMV (`0` syscalls) |
| **Prefetched Cold Hit (NVMe)** | `0.4–0.8 ms` net stall | `0.4–0.8 ms` net stall | `2.2 ms` I/O overlapped with layer $l$ compute |
| **Unprefetched Miss (NVMe / SATA / eMMC)** | `2.2 ms` / `8.8 ms` / `22 ms` | `2.2 ms` / `8.8 ms` / `22 ms` | `4.4 MiB` @ `2.0 GB/s`, `500 MB/s`, `200 MB/s` |
| **Projected Decode Speed (75% hit + 75% prefetch)** | `~4.2–6.8 tok/s` (NVMe) | `~7.5–11.5 tok/s` (NVMe) | `~1.1–2.0 tok/s` on SATA; `~0.5–0.9 tok/s` on eMMC |

---

## 4. Failure Modes & Mitigations

1. **eMMC / Slow SATA I/O Bottleneck:** On eMMC 5.1 (`150–250 MB/s`), a single `4.4 MiB` cold expert miss stalls decode for `18–29 ms`, dwarfing the `~1.5 ms` layer compute window so 1-layer lookahead cannot hide I/O latency.
   - *Mitigation:* Adaptive lookahead depth (`d = 2` layers when EWMA miss latency `> 5 ms`), combined with a 2-hit admission filter to maximize hot-expert residency and prevent eviction churn.
2. **Cold-Expert Tail Latency Spikes (Topic Shifts):** When the user switches topics (e.g., code to prose), router distribution shifts abruptly, dropping hot-cache hit rate from `~80%` to `< 30%` for `10–20` tokens.
   - *Mitigation:* Decay `hits >>= 1` every `256` tokens so stale hot experts yield quickly to the new domain; surface `cold_misses` via `kira_status` / `kira_io` telemetry.
3. **`RLIMIT_MEMLOCK` Exhaustion (`EPERM` / `ENOMEM`):** Standard non-root Linux users often have a `64 KiB`–`8 MiB` `RLIMIT_MEMLOCK` ceiling.
   - *Mitigation:* `Kira-MoEStream` treats `mlock()` as an opportunistic acceleration, never a hard requirement. On first `EPERM`/`ENOMEM`, it sets `mlock_allowed = 0` and falls back seamlessly to soft-pinned page-cache residency (`MADV_WILLNEED` + avoiding `MADV_DONTNEED` for hot slots).
4. **Linux `zram` Double-Compression Thrashing:** On 2 GiB KiraOS laptops using `zram`, dirty or un-reclaimed read-only `mmap` pages can force anonymous heap (KV cache) into `zram` swap.
   - *Mitigation:* Explicit `madvise(MADV_DONTNEED)` on every evicted or 1-hit cold expert guarantees the kernel drops clean file-backed pages immediately instead of swapping out `kira_turbo_kv` anonymous memory.
5. **GGUF Unaligned Expert Offsets:** If a GGUF file packs an expert tensor across non-page-aligned boundaries, calling `MADV_DONTNEED` on the rounded page range could evict the tail/head of an adjacent pinned expert.
   - *Mitigation:* `MADV_DONTNEED` is strictly clipped to the *interior* whole pages `[ceil_page(off), floor_page(off + len))` so boundary-shared pages with neighboring experts are never evicted.

---

## 5. Technical Self-Q&As

**Q1: Why use `madvise(MADV_WILLNEED)` instead of `io_uring` or a dedicated `pread()` worker thread?**  
**A:** `io_uring` requires either `liburing` (violating `libc.so.6` + `libm.so.6` ONLY) or raw syscall boilerplate plus ring-buffer memory pinning (`>= 64 KiB` locked RAM), and a `pread()` worker requires `pthread` synchronization plus bounce-buffer copies (doubling RAM bandwidth usage on 2 GiB dual-core systems). `madvise(MADV_WILLNEED)` on a `MAP_SHARED` GGUF mapping is zero-copy, zero-thread, `~200 B` of machine code, and uses the kernel's native block readahead queue. The trade-off is that `MADV_WILLNEED` is advisory and can block briefly if the kernel's readahead window is congested—acceptable on NVMe/SSD when clipped to `<= 4` experts per layer.

**Q2: How accurate is the Early Router Probe ($\hat{z}_{l+1} = W_{\text{gate}}^{(l+1)} \cdot \text{RMSNorm}(h'_l)$) without running layer $l$'s FFN first?**  
**A:** Because transformer residual streams evolve smoothly across adjacent layers ($\|h_{l+1} - h'_l\| \ll \|h'_l\|$), `ProMoE` and `FineMoE` (2024–2026) showed that probing layer $l+1$'s router using layer $l$'s pre-FFN residual achieves `~70–85%` top-$K$ overlap—high enough to overlap most cold-expert NVMe reads. Critically, `Kira-MoEStream` *never* alters numerical output: the early probe only issues advisory `MADV_WILLNEED` hints, while exact routing in `kira_moe_router.c` still runs on the true post-FFN $h_{l+1}$ state (100% token-identical output).

---

## 6. Honest Self-Assessment of Trade-Offs

- **Strengths:** Fits strictly within `<= 8 KiB` binary delta (`~5.2 KiB`), `0 B` static `.bss`, and `libc.so.6 + libm.so.6` ONLY; unlocks `8–20 GiB` sparse MoE models on 2–4 GiB laptops with zero numerical degradation and `zram`-safe memory reclamation.
- **Limitations:** Cannot defy physics on eMMC/HDD storage—if `cold_miss_rate × expert_bytes` exceeds sustained random-read bandwidth, decode degrades to `< 1 tok/s`. Additionally, `MADV_WILLNEED` lacks completion callbacks (unlike `io_uring`), so `kira-ai` cannot dynamically skip slow cold experts or substitute approximate surrogates (`SPICE`-style) without adding complexity outside the `8 KiB` budget. Best paired with NVMe SSDs and fine-grained MoE models (`1.5–4.5 MiB`/expert) where 2-hit LRU keeps hot experts resident.
