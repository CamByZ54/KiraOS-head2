# KiraOS Opt-In `kira-compute` Architecture Specification
**Status:** Design & Contract Specification (v1.0, December 2026)  
**Target Module:** `include/kira_compute.h`, `src/compute/kira_compute.c` (Optional Userland Daemon)  
**Policy:** Strictly Opt-In, Zero Hidden Mining, Zero Thermodynamic Myths

---

## 1. Purpose & Honest Scientific Disclosure

`kira-compute` is an **optional, strictly opt-in** KiraOS compute-contribution daemon that allows users to earn cryptocurrency payouts (including Dogecoin via unMineable-compatible Stratum pools or USDC/SOL/DOGE via decentralized compute networks) from idle hardware **without** damaging laptops or wasting electricity on hidden background cryptojacking.

### Hard Scientific Truths Built Into This Design
1. **No "Zero-Power" Proof-of-Work Shortcut Exists:** Cryptographic PoW hashes (SHA-256, Scrypt, RandomX, KawPow) are preimage-resistant random oracles, and Landauer's principle guarantees computation consumes real energy. `kira-compute` **never** claims to solve PoW blockchains for zero watts.
2. **Useful Work First, PoW Second:** Because home CPU/GPU PoW mining often earns less than electricity cost, `kira-compute` defaults to **Tier 1: Proof-of-Useful-Work (PoUW) & Low-Power DePIN** (AI inference, rendering, or idle storage/bandwidth sharing), with **Tier 2: unMineable Stratum v1 (`DOGE:<Address>.<Worker>`)** available only when explicitly selected by the user under strict AC/thermal guardrails.

---

## 2. Two-Tier Compute Model

### Tier 1 (Recommended Default): Useful-Work & Low-Power DePIN
- **Idle AI Inference / Rendering Jobs:** Integrates with KiraOS's local quantized inference runtime (`kira-ai`) and Vulkan compute queue to execute verifiable AI inference or 3D render tiles instead of discarding hash work.
- **Storage & Bandwidth Relay (2–5 W):** Optional idle disk-space or relay-node participation that avoids 100% CPU/GPU thermal load.
- **Payout Bridge:** Earnings settle to the user's configured payout address (e.g., DOGE/USDC via user-selected payout provider).

### Tier 2 (Optional): unMineable-Compatible Stratum v1 Pool Client
- **Protocol:** Minimal pure-C11 Stratum v1 JSON-RPC over TLS (`mining.subscribe`, `mining.authorize`, `mining.notify`, `mining.submit`).
- **Worker Credential Format:** `COIN:WALLET_ADDRESS.WORKER_NAME` (e.g., `DOGE:D8x...xyz.KiraDesktop`), stored strictly locally with user-owned wallet address (KiraOS never takes a hidden dev fee or swaps wallet addresses).
- **Algorithms:** CPU-only RandomX or GPU Vulkan compute plugins loaded in a **strict W^X / `NO_NEW_PRIVS` / `RLIMIT_AS` sandbox** (`kira_exec_sandbox.c`).

---

## 3. Mandatory Anti-Cryptojacking & Hardware Guardrails

`kira-compute` is **disabled by default** (`enabled = false`) and refuses to start unless **all 6 invariants** pass continuously (checked every 1,000 ms):

1. **Explicit User Consent Token:** Requires explicit interactive opt-in (`kira-ctl compute enable --accept-power-notice --wallet DOGE:...`). Never auto-enabled by install, update, or third-party apps.
2. **AC Power Only (`kira_charge` / `kira_power_tree`):** Immediately pauses within `< 200 ms` if the device switches to battery power.
3. **Hard Thermal Ceiling (`kira_thermal_router`):** Pauses whenever CPU/GPU die temperature exceeds `max_temp_c` (default **`65°C`**, hard cap **`75°C`**).
4. **Undervolted Efficiency Sweet-Spot:** Caps worker threads to `<= 50%` of logical cores (or user-configured efficiency cap) and sets `SCHED_IDLE` / lowest CPU priority so desktop UI latency stays `< 1 ms`.
5. **User-Idle Gate:** Runs only when user input idle time exceeds `idle_threshold_sec` (default `300 s`) unless the user explicitly enables `Active-Efficient` mode.
6. **Instant Hardware Kill-Switch & Live HUD:** Visible menu-bar indicator showing live watts, temperature (`°C`), hashrate/jobs, and 1-click instant stop.

---

## 4. Clean-Room C11 Contract (`include/kira_compute.h`)

```c
#ifndef KIRA_COMPUTE_H
#define KIRA_COMPUTE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define KIRA_COMPUTE_WALLET_MAX   128U
#define KIRA_COMPUTE_POOL_MAX     128U
#define KIRA_COMPUTE_MAX_TEMP_CAP 75U

typedef enum {
    KIRA_COMPUTE_MODE_DISABLED = 0,
    KIRA_COMPUTE_MODE_POUW_AI  = 1, /* Useful AI/render compute */
    KIRA_COMPUTE_MODE_DEPIN    = 2, /* Low-power storage/relay */
    KIRA_COMPUTE_MODE_STRATUM  = 3  /* Opt-in unMineable Stratum v1 */
} kira_compute_mode_t;

typedef enum {
    KIRA_COMPUTE_RUN_STOPPED = 0,
    KIRA_COMPUTE_RUN_ACTIVE  = 1,
    KIRA_COMPUTE_PAUSED_BATTERY = 2,
    KIRA_COMPUTE_PAUSED_THERMAL = 3,
    KIRA_COMPUTE_PAUSED_USER_ACTIVE = 4
} kira_compute_state_t;

typedef struct {
    kira_compute_mode_t mode;
    bool     explicit_user_consent;
    bool     ac_only;                /* Must be true on laptops */
    uint8_t  max_temp_c;             /* Default 65, hard max 75 */
    uint8_t  max_cpu_pct;            /* Default 50% efficiency sweet-spot */
    uint32_t idle_threshold_sec;     /* Default 300s */
    char     pool_host[KIRA_COMPUTE_POOL_MAX];
    uint16_t pool_port;
    bool     require_tls;            /* Default true */
    char     wallet_worker[KIRA_COMPUTE_WALLET_MAX]; /* e.g. DOGE:Addr.Worker */
} kira_compute_policy_t;

typedef struct {
    bool     on_ac_power;
    uint8_t  cpu_temp_c;
    uint8_t  gpu_temp_c;
    uint32_t user_idle_sec;
    uint32_t power_draw_mw;
} kira_compute_telemetry_t;

int kira_compute_validate_policy(const kira_compute_policy_t *policy);
kira_compute_state_t kira_compute_evaluate_gate(
    const kira_compute_policy_t *policy,
    const kira_compute_telemetry_t *tel);

#endif /* KIRA_COMPUTE_H */
```

---

## 5. Verification Plan (When Implemented)
- **Zero Static `.bss`:** Caller-owned structs only (`0 B` `.bss`).
- **Sandbox Confinement:** All pool networking and compute workers execute inside `kira_exec_sandbox` (`PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, W^X enforced).
- **Contract Tests (`tests/compute/test_compute_gate.c`):** Prove consent=false blocks start, battery triggers immediate `PAUSED_BATTERY`, `temp > max_temp_c` triggers `PAUSED_THERMAL`, malformed wallet/non-TLS pool rejected, and Stratum JSON-RPC fuzzer passes under `_FORTIFY_SOURCE=3` + ASan/UBSan.
