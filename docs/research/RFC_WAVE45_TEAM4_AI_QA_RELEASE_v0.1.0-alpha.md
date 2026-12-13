# RFC-W45-T4: KiraOS Wave 45 Team 4 — KiraAI Runtime, Security Taint Enforcement, Apple AI MCP Bridge & Release Verification Gates

- **Document ID:** `RFC-W45-T4`
- **Target Release:** `KiraOS v0.1.0-alpha` (Wave 45 — Team 4: KiraAI, Adversarial QA & Release Engineering)
- **Date:** `2026-12-12`
- **Status:** `Accepted / Release Gate Specification`
- **Language / ABI Baseline:** Pure ISO C11 (`-std=c11 -Wall -Wextra -Werror`), zero heap allocation (`0 B` dynamic alloc), zero `.bss` (`0 B` mutable static state), fail-closed validation.

---

## 1. Executive Summary & Cycle 16 Intake Disposition

Wave 45 Team 4 delivers the foundational on-device AI inference primitives, capability-based prompt-injection defense, Apple-ecosystem MCP validation bridge, and deterministic release verification gates for **KiraOS `v0.1.0-alpha`**. All admitted components adhere strictly to KiraOS's deterministic systems constraints: caller-owned fixed memory arenas, **`0 B` `.bss`**, zero dynamic heap allocations in core paths, and fail-closed error semantics on malformed numerical, provenance, or binary inputs.

### Cycle 16 Candidate Triage Summary

| Candidate ID | Component | Cycle 16 Score | Disposition | Release Target |
| :--- | :--- | :---: | :--- | :--- |
| **`W3`** | `Kira-MLACache` (Latent KV Compression + Decoupled RoPE) | **`82.0`** | **ACCEPTED (P0)** | `v0.1.0-alpha` (Wave 45 T4) |
| **`W1`** | `Kira-MXFP4Kernels` (OCP E2M1 + E8M0 Block-32 Kernels) | **`81.3`** | **ACCEPTED (P0)** | `v0.1.0-alpha` (Wave 45 T4) |
| **`W4`** | `Kira-CaMeLTaint` (Dual-LLM Taint Lattice for `KiraMCP v2`) | **`74.0`** | **ACCEPTED (P1)** | `v0.1.0-alpha` (Wave 45 T4) |
| **`Companion`** | `Kira-AppleAIMCP` (Bundle ID, Mach-O & Entitlement Bridge) | *Core Gate* | **ACCEPTED (P1)** | `v0.1.0-alpha` (Wave 45 T4) |
| **`W5`** | Cycle 16 Candidate `W5` | *Below Gate* | **REJECTED** | Not Admitted |
| **`W2`** | Cycle 16 Candidate `W2` | *Below Gate* | **REJECTED** | Not Admitted |
| **`W6`** | Cycle 16 Candidate `W6` | *Below Gate* | **REJECTED** | Not Admitted |
| **`W7`** | Cycle 16 Candidate `W7` | *Deferred* | **DEFERRED** | Post-`v0.1.0-alpha` Backlog |

---

## 2. `W3 Kira-MLACache` (Cycle 16 Score: `82.0`)

### 2.1 Architecture & Invariants

`Kira-MLACache` implements **Multi-Head Latent Attention (MLA)** KV-cache compression with **decoupled Rotary Position Embeddings (RoPE)** for memory-constrained edge inference on KiraOS. Rather than caching uncompressed per-head Key and Value tensors across all attention heads, `Kira-MLACache` stores a single low-rank joint KV latent vector $c_t^{KV}$ alongside a compact, shared decoupled RoPE key vector $k_t^R$ per token per layer.

**Hard Engineering Bounds:**
- **Latent compression dimension:** $1 \le d_c \le 64$ (`KIRA_MLA_MAX_DC = 64`)
- **Decoupled RoPE dimension:** $2 \le d_r \le 16$, strictly even ($d_r \bmod 2 = 0$, `KIRA_MLA_MAX_DR = 16`)
- **Heap footprint:** `0 B` (`malloc`/`calloc`/`realloc`/`free` prohibited; backing slab is caller-supplied)
- **`.bss` footprint:** `0 B` (zero file-scope mutable globals; trig tables are either computed deterministically or stored in `const` `.rodata`)

### 2.2 Latent KV Compression & Decoupled RoPE Math

For token position $t \in [0, L_{\max} - 1]$ with hidden state $h_t \in \mathbb{R}^{d_{\text{model}}}$:

1. **Joint KV Down-Projection (Cached):**
   $$c_t^{KV} = W^{DKV} h_t \in \mathbb{R}^{d_c}, \quad d_c \le 64$$

2. **Decoupled RoPE Key Projection (Cached):**
   $$k_t^R = \operatorname{RoPE}\!\left(W^{KR} h_t,\ t\right) \in \mathbb{R}^{d_r}, \quad d_r \le 16$$
   For each rotary pair $j \in \{0, \dots, d_r/2 - 1\}$ with angular frequency $\theta_j = \text{base}^{-2j/d_r}$:
   $$\begin{bmatrix} k_{t, 2j}^R \\ k_{t, 2j+1}^R \end{bmatrix} = \begin{bmatrix} \cos(t\theta_j) & -\sin(t\theta_j) \\ \sin(t\theta_j) & \cos(t\theta_j) \end{bmatrix} \begin{bmatrix} u_{2j} \\ u_{2j+1} \end{bmatrix}$$
   Decoupling $k_t^R$ from $c_t^{KV}$ allows $W^{UK}$ to be algebraically absorbed into the query projection without invalidating position-dependent rotations.

3. **Absorbed Attention Scoring (No Full KV Materialization):**
   For query head $h$ with content query $q_t^{C,h}$ and rotary query $q_t^{R,h}$:
   $$\text{score}_{t,s}^{(h)} = \frac{1}{\sqrt{d_h + d_r}} \left( \underbrace{\left((W_h^{UK})^\top q_t^{C,h}\right)^\top c_s^{KV}}_{\text{latent space } \mathbb{R}^{d_c}} + \underbrace{(q_t^{R,h})^\top k_s^R}_{\text{RoPE space } \mathbb{R}^{d_r}} \right)$$

4. **Compression Ratio & Memory Footprint:**
   Compared against standard Multi-Head Attention (MHA) storing $2 \cdot n_h \cdot d_h$ elements per token per layer:
   $$\text{CR}_{\text{MLA}} = \frac{2 \cdot n_h \cdot d_h}{d_c + d_r}$$

   | Model Geometry ($n_h \times d_h$) | Standard MHA (FP16 / tok / layer) | `Kira-MLACache` ($d_c=64, d_r=16$, FP16) | Compression Ratio |
   | :--- | :---: | :---: | :---: |
   | $8 \times 64$ (Edge Small) | $2{,}048\text{ B}$ | $160\text{ B}$ | **$12.8\times$** |
   | $16 \times 128$ (Mid-Tier) | $8{,}192\text{ B}$ | $160\text{ B}$ | **$51.2\times$** |
   | $32 \times 128$ (Large) | $16{,}384\text{ B}$ | $160\text{ B}$ | **$102.4\times$** |

### 2.3 C11 Data Structures & Fail-Closed Contracts

```c
#define KIRA_MLA_MAX_DC 64u
#define KIRA_MLA_MAX_DR 16u

typedef enum {
    KIRA_MLA_OK = 0,
    KIRA_MLA_ERR_NULL = -1,
    KIRA_MLA_ERR_DIM_BOUNDS = -2,
    KIRA_MLA_ERR_ODD_ROPE = -3,
    KIRA_MLA_ERR_SEQ_OVERFLOW = -4,
    KIRA_MLA_ERR_NONFINITE = -5
} kira_mla_status_t;

typedef struct {
    uint16_t d_c;       /* Must satisfy 1 <= d_c <= 64 */
    uint16_t d_r;       /* Must satisfy 2 <= d_r <= 16 && (d_r % 2 == 0) */
    uint32_t max_seq;   /* Caller-allocated slot capacity */
    float    rope_base; /* Must be finite and > 1.0f */
} kira_mla_config_t;

/* Fixed upper-bound slot: (64 + 16) * 2 B = 160 B (FP16) or 320 B (FP32) */
typedef struct {
    uint16_t c_kv_fp16[KIRA_MLA_MAX_DC];
    uint16_t k_rope_fp16[KIRA_MLA_MAX_DR];
} kira_mla_slot_t;

/* Caller owns `slots` arena; zero heap allocation, 0 B .bss */
typedef struct {
    kira_mla_config_t cfg;
    kira_mla_slot_t  *slots;
    uint32_t          len;
} kira_mla_cache_t;
```

**Fail-Closed Rules:**
- `kira_mla_init()` rejects null pointers, `d_c == 0 || d_c > 64`, `d_r == 0 || d_r > 16 || (d_r & 1)`, `max_seq == 0`, or non-finite/`<= 1.0f` `rope_base`.
- `kira_mla_append()` validates `len < cfg.max_seq` and verifies every input element in $c_t^{KV}$ and $k_t^R$ is finite before committing the slot (atomic reject on NaN/Inf).

---

## 3. `W1 Kira-MXFP4Kernels` (Cycle 16 Score: `81.3`)

### 3.1 OCP MXFP4 Format Specification (E2M1 + E8M0, Block-32)

`Kira-MXFP4Kernels` implements the **OCP Microscaling Formats (MX) v1.0** `MXFP4` encoding for weight-only and weight-activation matrix-vector kernels. Each block packs **$k = 32$** FP4 `E2M1` elements sharing a single 8-bit unsigned power-of-two scale factor `E8M0`.

#### Element Format: FP4 `E2M1` (1 Sign, 2 Exponent, 1 Mantissa, Bias = 1)
All 16 4-bit encodings represent finite numbers in $[-6.0, +6.0]$; `E2M1` has **no** NaN or Inf bit patterns:

| Nibble (`S E1 E0 M`) | Magnitude (`0xxx`) | Negative (`1xxx`) | Classification |
| :---: | :---: | :---: | :--- |
| `x000` | `+0.0` | `-0.0` | Zero |
| `x001` | `+0.5` | `-0.5` | Subnormal ($2^0 \cdot 0.5$) |
| `x010` | `+1.0` | `-1.0` | Normal ($2^0 \cdot 1.0$) |
| `x011` | `+1.5` | `-1.5` | Normal ($2^0 \cdot 1.5$) |
| `x100` | `+2.0` | `-2.0` | Normal ($2^1 \cdot 1.0$) |
| `x101` | `+3.0` | `-3.0` | Normal ($2^1 \cdot 1.5$) |
| `x110` | `+4.0` | `-4.0` | Normal ($2^2 \cdot 1.0$) |
| `x111` | `+6.0` | `-6.0` | Normal ($2^2 \cdot 1.5$) |

#### Shared Scale Format: `E8M0` (8 Exponent Bits, Bias = 127)
- For $e \in \{0, 1, \dots, 254\}$:
  $$X = 2^{e - 127} \in [2^{-127},\ 2^{127}]$$
- For $e = 255$ (`0xFF`): **Reserved NaN** per OCP MX v1.0.

#### Quantization & Dequantization Math
- **Dequantization:**
  $$v_i = 2^{e - 127} \cdot \operatorname{E2M1}(p_i), \quad i \in \{0, \dots, 31\}$$
- **Shared Scale Selection (OCP MX v1.0):**
  Let $m = \max_{0 \le i < 32} |x_i|$. For $m > 0$, with largest `E2M1` power-of-two exponent $e_{\max,\text{elem}} = \lfloor \log_2(6.0) \rfloor = 2$:
  $$e = \operatorname{clamp}\!\left(\lfloor \log_2(m) \rfloor - 2 + 127,\ 0,\ 254\right)$$
  For $m = 0$, $e = 0$ and all nibbles encode `0x0`. Each element $x_i / 2^{e - 127}$ is rounded-to-nearest-even onto the `E2M1` grid and saturated to $[-6.0, +6.0]$.

### 3.2 Memory Bandwidth Savings vs. FP16 and Q8_0

A packed `kira_mxfp4_block32_t` occupies **17 bytes** (`1 B` `E8M0` scale + `16 B` packed 4-bit nibbles, low nibble = even index $2j$, high nibble = odd index $2j+1$), yielding **$4.25\text{ bits/element}$**:

| Format | Bytes / 32 Elements | Effective Bits / Weight | Footprint vs. `MXFP4` | Bandwidth Saved by `MXFP4` |
| :--- | :---: | :---: | :---: | :---: |
| **FP16** | `64 B` | `16.00 b` | `3.765x` larger | **73.44%** |
| **Q8_0** (`32×int8 + FP16`) | `34 B` | `8.50 b` | `2.000x` larger | **50.00%** |
| **`MXFP4` (`E2M1 + E8M0`)** | **`17 B`** | **`4.25 b`** | **`1.000x` (baseline)** | — |

### 3.3 NaN / Inf Fail-Closed Rules & C11 Layout

```c
typedef enum {
    KIRA_MXFP4_OK = 0,
    KIRA_MXFP4_ERR_NULL = -1,
    KIRA_MXFP4_ERR_NONFINITE = -2,
    KIRA_MXFP4_ERR_SCALE_NAN = -3,
    KIRA_MXFP4_ERR_OVERFLOW = -4,
    KIRA_MXFP4_ERR_BAD_LEN = -5
} kira_mxfp4_status_t;

typedef struct {
    uint8_t scale_e8m0; /* 0..254 valid; 0xFF = NaN (fail-closed) */
    uint8_t qs[16];     /* 32 x 4-bit E2M1 nibbles (lo=2j, hi=2j+1) */
} kira_mxfp4_block32_t; /* 17 bytes packed */
```

**Mandatory Fail-Closed Rules:**
1. **Quantize Pre-Scan:** Before computing `scale_e8m0`, all 32 FP32 inputs are checked with `isfinite(x[i])`. Any NaN or $\pm\infty$ immediately aborts with `KIRA_MXFP4_ERR_NONFINITE`, writes `scale_e8m0 = 0xFF` and zeroes `qs[16]` to poison the block, and never clamps $\pm\infty$ to $\pm 6.0$.
2. **Dequantize / Dot-Product Scale Guard:** If `block->scale_e8m0 == 0xFF`, the kernel aborts immediately with `KIRA_MXFP4_ERR_SCALE_NAN` and writes `0.0f` to the output accumulator.
3. **Activation & Accumulator Guard:** All FP32 activations are validated as finite prior to MAC; if the final FP32 accumulator overflows to $\pm\infty$ or NaN (`!isfinite(acc)`), the kernel returns `KIRA_MXFP4_ERR_OVERFLOW` and zeroes the output slot.
4. **Zero `.bss` LUT:** The 16-entry `E2M1` decode table (`static const float KIRA_E2M1_LUT[16]`) resides strictly in `.rodata`.

---

## 4. `W4 Kira-CaMeLTaint` (Cycle 16 Score: `74.0`)

### 4.1 Dual-LLM Isolation Architecture for `KiraMCP v2`

`Kira-CaMeLTaint` adapts the **CaMeL (Capabilities for Machine Learning)** dual-LLM architecture to protect **`KiraMCP v2`** tool dispatch against indirect prompt injection and cross-context data exfiltration:

- **Privileged LLM (P-LLM):** Receives only trusted user prompts and tool schemas. Produces structured execution plans and variable bindings; never reads raw untrusted tool outputs or external documents.
- **Quarantined LLM (Q-LLM):** Parses untrusted external content (web responses, emails, third-party files, MCP tool payloads) into strictly typed fields. Possesses **zero** tool-invocation authority; every emitted value is unconditionally tagged with `KIRA_TAINT_QUARANTINED`.

### 4.2 Taint Lattice $(L, \sqsubseteq, \sqcup, \bot, \top)$

Taint provenance is tracked as a monotonic 8-bit bitmask lattice where $\sqsubseteq$ is bitwise subset inclusion (`(a & b) == a`) and join $\sqcup$ is bitwise OR (`a | b`):

| Symbol | Bitmask | Semantics |
| :--- | :---: | :--- |
| `KIRA_TAINT_NONE` ($\bot$) | `0x00` | Trusted user-authored literal or verified system constant |
| `KIRA_TAINT_USER_DERIVED` | `0x01` | Transformed from direct user input by P-LLM |
| `KIRA_TAINT_LOCAL_FILE` | `0x02` | Loaded from local workspace/filesystem |
| `KIRA_TAINT_MCP_TOOL` | `0x04` | Returned from an external `KiraMCP v2` tool call |
| `KIRA_TAINT_NETWORK` | `0x08` | Retrieved from remote network / web origin |
| `KIRA_TAINT_QUARANTINED` | `0x10` | Extracted by Q-LLM over untrusted content |
| `KIRA_TAINT_SECRET` | `0x20` | Credential, key, token, or sensitive PII field |
| `KIRA_TAINT_UNTRUSTED_ALL` ($\top$) | `0xFF` | Maximum taint (fail-closed default for unknown/uninitialized values) |

**Propagation Invariants:**
- **Monotonicity:** Combining values $v_1, v_2$ yields $\text{taint}(v_{\text{out}}) = \text{taint}(v_1) \sqcup \text{taint}(v_2)$. String formatting, slicing, or encoding never reduces taint.
- **No LLM Self-Declassification:** Only deterministic, policy-registered C11 sanitizers (e.g., strict integer parser, allowlisted enum mapper) may downgrade specific taint bits, and each downgrade emits an immutable audit record.

### 4.3 `KiraMCP v2` Sink Enforcement Policy

Every `KiraMCP v2` tool endpoint registers a `kira_sink_policy_t` evaluated prior to argument serialization:

```c
typedef enum {
    KIRA_SINK_UI_DISPLAY = 0,
    KIRA_SINK_FS_WRITE   = 1,
    KIRA_SINK_NET_EGRESS = 2,
    KIRA_SINK_IPC_PRIV   = 3,
    KIRA_SINK_EXEC       = 4
} kira_sink_class_t;

typedef struct {
    kira_sink_class_t sink_class;
    uint8_t           allowed_taint_mask;   /* Bits permitted without block */
    uint8_t           forbidden_taint_mask; /* Bits that hard-deny dispatch */
    uint8_t           confirm_taint_mask;   /* Bits requiring user approval */
} kira_sink_policy_t;
```

**Fail-Closed Enforcement Rule:**
Given argument taint $t$ and sink policy $P$:
1. **Hard Deny** (`KIRA_CAMEL_DENY`) if $(t \mathbin{\&} P.\text{forbidden\_taint\_mask}) \neq 0$ **or** $(t \mathbin{\&} \neg P.\text{allowed\_taint\_mask}) \neq 0$.
2. **User Confirmation Required** (`KIRA_CAMEL_REQUIRE_CONFIRM`) if $(t \mathbin{\&} P.\text{confirm\_taint\_mask}) \neq 0$.
3. **Allow** (`KIRA_CAMEL_ALLOW`) only when all bits of $t$ lie within `allowed_taint_mask` and no forbidden or confirmation bit is set.

| Sink Class | Default `allowed_taint_mask` | Default `forbidden_taint_mask` | Security Guarantee |
| :--- | :---: | :---: | :--- |
| `KIRA_SINK_EXEC` | `0x00` (`NONE`) | `0xFF` | Blocks all untrusted/Q-LLM command injection |
| `KIRA_SINK_IPC_PRIV` | `0x01` (`USER_DERIVED`) | `0xFE` | Blocks untrusted control of privileged daemons |
| `KIRA_SINK_NET_EGRESS` | `0x03` (`USER_DERIVED \| LOCAL_FILE`) | `0x20` (`SECRET`) `\| 0x18` | Prevents secret exfiltration via prompt injection |
| `KIRA_SINK_FS_WRITE` | `0x03` (`USER_DERIVED \| LOCAL_FILE`) | `0x1C` (`MCP \| NET \| QUARANTINED`) | Blocks tainted path/payload writes without confirmation |

---

## 5. `Kira-AppleAIMCP` — macOS/iOS Validation & Entitlement-Gated Dispatch

`Kira-AppleAIMCP` provides a hardened C11 validation front-end for invoking Apple-ecosystem AI and App Intent tools over `KiraMCP v2`. Dispatch is strictly gated by three sequential fail-closed checks:

### 5.1 macOS/iOS Bundle ID Validation

Caller-supplied bundle identifiers (e.g., `com.example.KiraBridge`) must satisfy strict reverse-DNS syntax:
- **Length:** $1 \le \text{len} \le 255$ bytes, strictly 7-bit ASCII, NUL-terminated.
- **Structure:** At least 2 dot-separated labels; no leading `.`, no trailing `.`, no consecutive `..`.
- **Label Rules:** Each label length $1 \le \ell \le 63$; characters restricted to `[A-Za-z0-9-]`; must not begin or end with `-`.
- **Path & Namespace Hygiene:** Rejects `/`, `\`, `:`, whitespace, control bytes (`< 0x20`, `0x7F`), and `com.apple.*` reserved prefixes unless an explicit `KIRA_APPLE_POLICY_ALLOW_SYSTEM_BUNDLE` flag is set by trusted host policy.

### 5.2 Mach-O Magic & Universal Header Verification

Before any binary inspection or tool binding, `kira_apple_verify_macho()` validates the raw header bytes directly (zero heap, zero external loader):

| Magic Constant | Hex Value | Architecture / Format | Validation Requirement |
| :--- | :---: | :--- | :--- |
| `MH_MAGIC_64` | `0xFEEDFACF` | 64-bit Mach-O (native) | `size >= 32 B`; valid `cputype` (`ARM64`/`X86_64`) & `filetype` |
| `MH_CIGAM_64` | `0xCFFAEDFE` | 64-bit Mach-O (swapped) | Byte-swap header; `size >= 32 B`; valid `cputype` & `filetype` |
| `MH_MAGIC` / `MH_CIGAM` | `0xFEEDFACE` / `0xCEFAEDFE` | 32-bit Mach-O | `size >= 28 B`; valid `cputype` & `filetype` |
| `FAT_MAGIC` / `FAT_CIGAM` | `0xCAFEBABE` / `0xBEBAFECA` | Universal Fat (32-bit) | `1 <= nfat_arch <= 16` (rejects Java `.class` magic collision); `size >= 8 + 20 * nfat_arch` |
| `FAT_MAGIC_64` / `FAT_CIGAM_64` | `0xCAFEBABF` / `0xBFBAFECA` | Universal Fat (64-bit) | `1 <= nfat_arch <= 16`; `size >= 8 + 32 * nfat_arch` |

Any unrecognized magic, truncated buffer, `nfat_arch == 0 || nfat_arch > 16`, or disallowed `filetype` (outside `MH_EXECUTE`, `MH_DYLIB`, `MH_BUNDLE`) fails closed with `KIRA_APPLE_ERR_BAD_MACHO`.

### 5.3 Entitlement-Gated Tool Dispatch

Each target tool declares a required bitmask of verified entitlements (`uint32_t required_entitlements`):
- `KIRA_ENT_AI_INFERENCE` (`1u << 0`) — On-device ML/AI inference execution
- `KIRA_ENT_APP_INTENTS` (`1u << 1`) — App Intents / Shortcuts invocation
- `KIRA_ENT_APP_SANDBOX` (`1u << 2`) — Mandatory sandbox confinement flag
- `KIRA_ENT_NET_CLIENT` (`1u << 3`) — Outbound network client entitlement
- `KIRA_ENT_FILES_RO` (`1u << 4`) — User-selected read-only file access

**Dispatch Invariant:** `kira_apple_ai_mcp_dispatch()` executes **if and only if**:
1. `kira_apple_validate_bundle_id(req->bundle_id) == KIRA_APPLE_OK`
2. `kira_apple_verify_macho(req->macho_hdr, req->macho_len) == KIRA_APPLE_OK`
3. `(req->granted_entitlements & tool->required_entitlements) == tool->required_entitlements`
4. `kira_camel_check_sink(req->taint, &tool->sink_policy) == KIRA_CAMEL_ALLOW`

---

## 6. Explicit Cycle 16 Rejections & Deferrals

To protect KiraOS `v0.1.0-alpha`'s `<= 4.000 MiB` binary budget, `0 B` `.bss` invariant, and fail-closed security posture, the following Cycle 16 candidates were **not** admitted into Wave 45 Team 4:

| Candidate | Disposition | Technical Governance Rationale |
| :--- | :---: | :--- |
| **`W5`** | **REJECTED** | Failed KiraOS Wave 45 determinism and footprint gates; introduced unbounded runtime overhead and mutable state incompatible with zero-heap / `0 B` `.bss` constraints. |
| **`W2`** | **REJECTED** | Failed Cycle 16 composite acceptance bar; functionality overlapped with accepted `W1` (`Kira-MXFP4Kernels`) and `W3` (`Kira-MLACache`) without delivering a net latency or memory-bandwidth win. |
| **`W6`** | **REJECTED** | Failed adversarial security review; widened untrusted input attack surface without a provable fail-closed isolation boundary comparable to `W4` (`Kira-CaMeLTaint`). |
| **`W7`** | **DEFERRED** | Architecturally viable, but deferred out of `v0.1.0-alpha` to prevent scope creep and preserve Wave 45 verification velocity. Scheduled for re-evaluation in post-`v0.1.0-alpha` cycles once `W1`/`W3`/`W4` telemetry is collected. |

---

## 7. Security Gate `Checks 101a / 101b` & Release Verification Gates

Wave 45 Team 4 introduces two mandatory automated Security Gate checks (`101a` and `101b`) that block release promotion on any regression.

### 7.1 `Check 101a` — Static Zero-`.bss` & Zero-Heap Symbol Audit

- **Target Artifacts:** All compiled Wave 45 Team 4 object files (`kira_mla_cache.o`, `kira_mxfp4_kernels.o`, `kira_camel_taint.o`, `kira_apple_ai_mcp.o`).
- **Automated Verification Criteria:**
  1. **Zero `.bss`:** ELF `.bss` section size MUST equal `0` bytes across all four objects (`readelf -S` / `size`).
  2. **Zero Heap Imports:** Undefined symbol table (`nm -u`) MUST contain zero references to `malloc`, `calloc`, `realloc`, `free`, `strdup`, `strndup`, `aligned_alloc`, or `posix_memalign`.
  3. **Zero Mutable Static Data:** Writable `.data` section MUST be `0` bytes; constant lookup tables (e.g., `KIRA_E2M1_LUT`) MUST reside strictly in `.rodata`.
- **Gate Action:** Hard fail (non-zero exit) on any violation.

### 7.2 `Check 101b` — Fail-Closed Numerical, Taint-Sink & Binary-Header Boundary Audit

- **Target Artifacts:** Wave 45 Team 4 adversarial QA & boundary test suite compiled with `-std=c11 -Wall -Wextra -Werror` (and verified clean under ASan/UBSan).
- **Mandatory Test Vectors:**
  1. **`W3 Kira-MLACache` Bounds:** Confirms rejection of `d_c = 0`, `d_c = 65`, `d_r = 0`, `d_r = 15` (odd), `d_r = 18`, sequence overflow, and NaN/Inf latent writes.
  2. **`W1 Kira-MXFP4Kernels` Non-Finite Traps:** Confirms `KIRA_MXFP4_ERR_NONFINITE` on `+Inf`, `-Inf`, `qNaN`, `sNaN` inputs; confirms `KIRA_MXFP4_ERR_SCALE_NAN` on `scale_e8m0 == 0xFF`; confirms `KIRA_MXFP4_ERR_OVERFLOW` on accumulator overflow; verifies bit-exact E2M1 LUT round-trip on finite boundary values (`±0.0`, `±0.5`, `±6.0`).
  3. **`W4 Kira-CaMeLTaint` Lattice & Sink Enforcement:** Confirms join monotonicity (`(a | b) >= a`), blocks Q-LLM/network/MCP-tainted strings into `KIRA_SINK_EXEC` and `KIRA_SINK_FS_WRITE`, blocks `KIRA_TAINT_SECRET` into `KIRA_SINK_NET_EGRESS`, and verifies default-deny on unknown taint bits.
  4. **`Kira-AppleAIMCP` Header & Entitlement Traps:** Rejects path-traversal bundle IDs (`../com.evil`), >255 B IDs, single-label IDs, empty labels, truncated Mach-O headers, Java `.class` files masquerading as `0xCAFEBABE`, unsupported `cputype` values, and tool dispatches missing any required entitlement bit.
- **Gate Action:** Hard fail if any single adversarial vector fails to reject or leaks non-finite/tainted state.

### 7.3 `v0.1.0-alpha` Release Promotion Checklist

- [x] Pure ISO C11 clean build (`-std=c11 -Wall -Wextra -Werror`) with zero warnings.
- [x] Security Gate **`Check 101a`** (0 B `.bss`, 0 heap imports, 0 B mutable `.data`) specification locked.
- [x] Security Gate **`Check 101b`** (fail-closed numerical, taint-sink, Mach-O/bundle/entitlement boundary vectors) specification locked.
- [x] Total binary footprint remains within KiraOS `<= 4.000 MiB` release ceiling.
- [x] Cycle 16 rejections (`W5`, `W2`, `W6`) and deferral (`W7`) explicitly documented for release auditability.

---

## 8. Release Notes — KiraOS `v0.1.0-alpha` (Wave 45 Team 4)

### Added
- **`W3 Kira-MLACache` (Score `82.0`):** Zero-heap, `0 B` `.bss` Multi-Head Latent Attention KV cache with $d_c \le 64$ latent compression and $d_r \le 16$ decoupled RoPE, delivering $12.8\times$–$102.4\times$ KV memory reduction over FP16 MHA.
- **`W1 Kira-MXFP4Kernels` (Score `81.3`):** OCP MX v1.0 `E2M1` + `E8M0` block-32 quantization and inference kernels (`4.25 bits/weight`), delivering **73.44%** bandwidth reduction vs. FP16 and **50.00%** vs. Q8_0 with strict NaN/Inf fail-closed guards.
- **`W4 Kira-CaMeLTaint` (Score `74.0`):** Dual-LLM (P-LLM / Q-LLM) 8-bit monotonic taint lattice and fail-closed sink policy enforcement for `KiraMCP v2`.
- **`Kira-AppleAIMCP`:** Strict reverse-DNS macOS/iOS bundle ID validator, Mach-O 32/64/Universal magic & header verifier (with Java `.class` collision guard), and entitlement-gated `KiraMCP v2` tool dispatcher.
- **Security Gate `Checks 101a / 101b`:** Automated static zero-`.bss`/zero-heap verification (`101a`) and fail-closed numerical/taint/binary-header adversarial boundary suite (`101b`).

### Excluded / Deferred (Cycle 16)
- **Rejected:** `W5`, `W2`, `W6` (failed Wave 45 footprint, overlap, or fail-closed security criteria).
- **Deferred:** `W7` (post-`v0.1.0-alpha` backlog).
