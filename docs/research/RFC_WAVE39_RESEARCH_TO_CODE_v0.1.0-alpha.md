# RFC-W39: KiraOS `v0.1.0-alpha` Wave 39 Research-to-Code Synthesis

- **Status:** `CONDITIONAL GO` (10-Agent Synthesis & Adversarial Gate)
- **Date:** 2026-12-12
- **Target Branch / Baseline:** `main` (`81ff9e06`, CI 100% GREEN — Run `48816930900` & UEFI ISO Run `48816931046`, `702.3 MiB`)
- **Codebase Baseline:** 371 `.c` files across 6 pure-C11 binaries (`1,520,992 B` / `1.451 MiB` of `4.000 MiB` cap; `0` warnings under GCC 15 `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`; `build/kira-ai` strictly `libm.so.6` + `libc.so.6`)
- **Synthesized Inputs:** Studies 95–100 (Wave 37 Deep Archive Study 97, Wave 38 Cross-OS Studies 98–99, Milestone Study 100 AI Cycle 14 Self-Reward) cross-checked against live C11 source, `Makefile`, and `scripts/kira-security-gate.sh`.

---

## Executive Summary & Gate Verdict (`CONDITIONAL GO`)

Wave 39 is approved as **`CONDITIONAL GO`** contingent on clearing **4 P0 blockers** before merging any new feature code:

1. **BLOCKER-1 (P0) — `scripts/kira-security-gate.sh` `exit 127`:** Line 6 (`unset BASH_ENV ENV`) drops `node` from `PATH`, 8 checks invoke bare `node --check`, `find`/`readelf`/`stat` are unguarded under `set -euo pipefail`, and Check 38b invokes `scripts/kira-wine-prefix.sh` directly instead of `bash`. Must be patched first so the security gate runs clean in CI and local shells.
2. **BLOCKER-2 (P0) — Ghost-Link Slop & Oversized Stack Struct:** Wiring 10+ Wave 36/37 `.c` modules only increased binary size by `+208 B` because `-Wl,--gc-sections` dead-strips **17+ ghost-linked modules** that are never `#include`d or invoked from daemon entrypoints. Separately, `kira_frag_index_t` allocates `~150.0 KiB` on the stack and must be shrunk to `<= 24 KiB`; duplicate SHA-256 in `kira_lora_mux.c`, duplicate `kira_scx_guard.c` vs `kira_scx_watch.c`, duplicate `#include "kira_gguf.h"` (`kira_ai.c:48`), and stale `v1.3.0`/`276 C11 Mods` banners must be cleaned.
3. **BLOCKER-3 (P0) — macOS/iOS Hard Execution Gates (Stop Parser Theater):** `src/runtime/apple/` is currently ~85% clean-room binary/header parsers and ~15% live execution. Every Wave 39 Apple module (`N143`, `N144`, `N146`) must pass live execution tests (`mmap` + chained-fixups relocation, headless Vulkan `lavapipe` ICB dispatch, `FS_IOC_MEASURE_VERITY`, and `UIScene` `cgroup.freeze` enforcement), not unit-only struct parsing.
4. **BLOCKER-4 (P0) — External OSS Developer Credibility:** Remove leaked-archive references and internal scoreboard theater from `docs/research/QNA_INDEX.md`, replace `README.md` hype with an honest `LIVE` / `WRAPPER` / `PARSER` subsystem maturity matrix, fix stale `CONTRIBUTING.md` paths/jargon, and modernize `Makefile` to incremental `.o` compilation + `make audit-reachability` / `make demo`.

---

## Reconciled Wave 39 Master Scope Cap (Teams 1–4)

| Team | Binary Target | Wave 39 `BUILD_NOW` Modules | Canonical Paths & Key Guardrails | Est. `.text` Delta |
|---|---|---|---|---|
| **Team 1** | `kira-init`, `kira-pkg` | P0 `scripts/kira-security-gate.sh` fix, `N145 Kira-ProvGate`, `N150 Kira-MiniBoot` (`N140 Kira-CancelQ` next) | `src/pkg/kira_prov_gate.c`, `src/init/kira_miniboot.c`; `0 B` static `.bss`, `-fstack-protector-strong` | `~4.3 KiB` |
| **Team 2** | `kira-compositor` | `N137 Kira-ClipDamage`, `N138 Kira-FocusVault`, `N148 Kira-ColorPipe`, `N151 Kira-GlassBudget` (`N139` deferred to `src/common/` W39.5) | `src/compositor/kira_clip_damage.c`, `kira_focus_vault.c`, `kira_color_pipe.c`, `kira_glass_budget.c` | `~11.9 KiB` |
| **Team 3** | `kira-run`, `kira-compositor` | `N149 Kira-ART16Gate` (#1 at `89/100`), `N143 Kira-TrieBind`, `N144 Kira-MeshICB`, `N146 Kira-SceneFSM` (`N142`/`N147` `BUILD_NEXT` with live SUD/Landlock `fork()` tests) | `include/kira_art16_gate.h`, `src/runtime/android/kira_art16_gate.c`, `src/runtime/apple/kira_{trie_bind,mesh_icb,scene_fsm}.c`; Hard Execution Gates mandatory | `~11.2 KiB` |
| **Team 4** | `kira-ai` | `U7 Kira-CtxCompact` (`87.0`), `U6 Kira-BargeUX` (`81.7`); (`U4` MCP gate `BUILD_NEXT`; `U5`/`U1` `DEFER`; `U3`/`U2` `REJECT`) | `src/ai/kira_ctx_compact.c`, `src/ai/kira_barge_ux.c`; strictly `libm.so.6` + `libc.so.6`, all Critic C1/C2 fixes baked in (`_Atomic uint32_t`, `KIRA_EPOCH_CAP_UNMET`, 64-bit battery math, SHA-256 TOCTOU/BiDi sanitization, hard veto on `Tab` approving Tier-2 destructive actions) | `~7.0 KiB` |

---

## True Binary Footprint Budget (Un-Ghosting Included)

| Budget Component | Delta | Running Total |
|---|---|---|
| Current verified 6-binary total (`make size`) | — | `1,520,992 B` (`1.451 MiB`) |
| Un-ghosting 17+ Wave 36/37 dead-stripped modules | `+67,584 B` (`~66.0 KiB`) | `1,588,576 B` (`1.515 MiB`) |
| Wave 39 `BUILD_NOW` modules (Teams 1–4, `<= 40 KiB` cap) | `+35,226 B` (`~34.4 KiB`) | `1,623,802 B` (`1.549 MiB`) |
| Slop & duplicate cleanup (SHA-256, `kira_scx_guard`, dead helpers) | `-9,216 B` (`~9.0 KiB`) | `1,614,586 B` (`1.540 MiB`) |
| **Projected Wave 39 Final (vs `1.600 MiB` CI ceiling / `4.000 MiB` hard cap)** | **Net `+93.6 KiB`** | **`~1.545 MiB / 4.000 MiB` (`2.455 MiB` headroom)** |

---

## 6 Mandatory Wave 39 Exit Criteria

1. `bash scripts/kira-security-gate.sh` exits `0` cleanly in both interactive and non-interactive (`env -i PATH=/usr/bin:/bin`) shells.
2. `make clean && make -j$(nproc)` compiles with `0` warnings under GCC 15 (`-std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wall -Wextra -Werror`) and `0 B` new static `.bss`.
3. `make audit-reachability` confirms `0` ghost-linked `.c` modules in `Makefile`, `kira_frag_index_t <= 24 KiB`, and `make size <= 1.600 MiB` (`<= 4.000 MiB` hard cap).
4. `readelf -d build/kira-ai` lists strictly `libm.so.6` and `libc.so.6` (zero extra `DT_NEEDED` libraries).
5. `make test` (`6/6`), `make bench` (`6/6`), and all Wave 39 live execution tests (including macOS/iOS Hard Execution Gates and `N149` 16 KiB ELF/APK fixture tests) pass `100%`.
6. `README.md`, `CONTRIBUTING.md`, and `docs/research/QNA_INDEX.md` pass the External OSS DevEx checklist (honest maturity matrix, zero leaked-archive naming, zero stale `v1.3.0` banners).

---

## Detailed 10-Agent Synthesis Dossiers


---

## Section S1: Team 1 — Core Kernel, Boot & Security Synthesis (`N145`, `N150`, `N140`)

# KiraOS v0.1.0-alpha — Wave 39 Synthesis RFC (Subagent S1: Team 1 Core/Kernel/Security)

- **Date:** 2026-12-12
- **Author:** Subagent S1 (Team 1: Core/Kernel/Security — `kira-init` & `kira-pkg`)
- **Inputs Audited:**
  - `Makefile` (6-binary pure-C11 build, `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero`, x86_64 `-fcf-protection=full -Wl,-z,ibt,-z,shstk`)
  - `docs/research/97_WAVE37_DEEP_ARCHIVE_WIN32K_DX_QUARTZ_QNA.md` (`N140 Kira-CancelQ`, `N141 Kira-Arena16`)
  - `docs/research/98_WAVE38_MACOS_IOS_FIRSTCLASS_DEEP_QNA.md` (`N142 Kira-MachGuard`, `N145 Kira-ProvGate`, `N146 Kira-SceneFSM`, `N147 Kira-LockdownProfile`)
  - `docs/research/99_WAVE38_LINUX7_ANDROID_CHROMEOS_ALUMINIUM_QNA.md` (`N150 Kira-MiniBoot`)
  - Existing headers verified for zero-duplication: `include/kira_ed25519.h`, `include/kira_tpm2.h`, `include/kira_dmverity.h`, `include/kira_rundown.h`

---

## 1. Executive Selection Matrix & ID Reconciliation

### 1.1 Study 98 ID Reconciliation Note
Audit of `docs/research/98_WAVE38_MACOS_IOS_FIRSTCLASS_DEEP_QNA.md` reveals a numbering distinction from the mission brief:
- **`N142` (`Kira-MachGuard`, 85/100 `BUILD_NEXT`)** targets `kira-run` (`src/runtime/apple/kira_mach_bridge.c`) — **Team 3**, not Team 1 (`kira-init`/`kira-pkg`).
- **`N146` (`Kira-SceneFSM`, 86/100 `BUILD_NOW`)** targets `kira-run` + `kira-compositor` — **Team 2/3**, not Team 1.
- **`N145` (`Kira-ProvGate`, 87/100 `BUILD_NOW`)** is the primary macOS APFS SSV / SIP / Provenance security module targeting **`kira-pkg` & `kira-init`** (Team 1).
- **`N147` (`Kira-LockdownProfile`, 84/100 `BUILD_NEXT`)** targets **`kira-pkg`** (+ `kira-run` container helper) — Team 1 security policy & 4-tier Data Protection engine.

### 1.2 Selected Wave 39 Team 1 Modules (4 Modules: 2 in `src/pkg/`, 2 in `src/init/`)

| Priority | ID & Invention | Domain | Target Binary | Header / Source Paths | Score | Est. `.text` | `.bss` | Verdict |
| :---: | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **#1** | **`N145 Kira-ProvGate`** | macOS SSV / Provenance -> Linux `fs-verity` + Ed25519 Exec Gate | `kira-pkg`, `kira-init` | `include/kira_provgate.h`<br>`src/pkg/kira_provgate.c` | **87/100** | `~1.9 KiB` | `0 B` | **BUILD_NOW** |
| **#2** | **`N150 Kira-MiniBoot`** | ChromeOS `vboot2` / `MiniOS` + `dm-verity` `EIO` + Fence Watchdog | `kira-init` | `include/kira_miniboot.h`<br>`src/init/kira_miniboot.c` | **87/100** | `~2.4 KiB` | `0 B` | **BUILD_NOW** |
| **#3** | **`N140 Kira-CancelQ`** | NT `IO_CSQ` + `IO_REMOVE_LOCK` + `io_uring` ABA-Safe Cancel Queue | `kira-init` | `include/kira_cancelq.h`<br>`src/init/kira_cancelq.c` | **88/100** | `~2.8 KiB` | `0 B` | **BUILD_NOW** |
| **#4** | **`N147 Kira-LockdownProfile`** | iOS 4-Tier Data Protection + `PR_SET_MDWE` + Landlock ABI 6+ + TPM2 | `kira-pkg` | `include/kira_lockdown_profile.h`<br>`src/pkg/kira_lockdown_profile.c` | **84/100** | `~2.6 KiB` | `0 B` | **BUILD_NOW** |

### 1.3 Explicit Deferrals & Cross-Team Handoffs (Zero Duplication)
- **`N141 Kira-Arena16` (84/100 `BUILD_NEXT`) -> DEFER:** `Makefile` already links `src/init/kira_mem_arena.c` and `src/common/kira_rescue16k.c` into `build/kira-init`. Adding a second arena allocator without auditing/replacing `kira_mem_arena.c` risks subsystem duplication; defer to a future UKI rescue-shell consolidation pass.
- **`N142 Kira-MachGuard` (85/100) & `N146 Kira-SceneFSM` (86/100) -> HANDOFF TO TEAM 3 (`kira-run`) / TEAM 2 (`kira-compositor`):** Both operate on Mach-O / `.ipa` guest execution in `src/runtime/apple/`.

---

## 2. Zero-Duplication Audit Against Current `Makefile`

| New Module | Existing Related Team 1 Files | Reuse / Non-Overlap Boundary |
| :--- | :--- | :--- |
| **`N145 Kira-ProvGate`** | `src/common/kira_ed25519.c`, `src/pkg/kira_xattr.c` | **Reuses `kira_ed25519_verify()` directly** (exact signature match; `0 B` duplicate crypto). `kira_xattr.c` handles generic xattr I/O; `N145` adds the 112-byte signed `security.kira.prov` record format, `FS_IOC_MEASURE_VERITY` binding, and 5-state fail-closed exec lattice. Note: `build/kira-init` will also link `src/common/kira_ed25519.c` (or accept `kira_ed25519_verify` callback when wired into `kira-pkg` first). |
| **`N150 Kira-MiniBoot`** | `src/init/kira_dmverity.c`, `src/common/kira_tpm2.c`, `src/common/kira_ota.c` | `kira_dmverity.c` builds/verifies Merkle trees and 512 B superblocks; `kira_tpm2.c` ALREADY provides `kira_tpm2_build_nv_read`, `kira_tpm2_build_nv_write`, `kira_tpm2_build_nv_writelock`, `kira_tpm2_nv_read_floor`, and `kira_tpm2_nv_promote_and_lock`. **`N150` MUST NOT duplicate TPM2 NV read/write framing** — it only adds the 31-byte `TPM2_CC_NV_Increment` (`0x00000134`) builder, the 64 B dual-mirror CRC32C Boot Control Record (BCR) + `EIO` strike escalation + dual-MiniOS (`0x10`/`0x20`) slot selector, and the 16-slot `cross_domain` DMA-BUF fence timeout watchdog. |
| **`N140 Kira-CancelQ`** | `src/init/kira_iouring.c`, `src/common/kira_rundown.c` (`N136`) | `kira_rundown.c` (`N136`) provides a single pointer-sized lock-free reader rundown counter; `kira_iouring.c` drives ring submission. `N140` adds the 64-slot generation-stamped `(gen<<8)|slot` async request table with atomic `PENDING`/`COMPLETING`/`CANCELING` CAS mutual exclusion and `remove_pending` teardown drain for hot-unplug / `IORING_OP_ASYNC_CANCEL` ABA immunity. |
| **`N147 Kira-LockdownProfile`** | `src/pkg/kira_vault.c`, `src/pkg/kira_keyseal.c`, `src/init/kira_seccomp_audit.c` | `kira_vault.c` / `kira_keyseal.c` handle vault storage and key sealing; `N147` adds the unified 384 B caller-owned iOS-parity 4-tier Data Protection (`Class A/B/C/D` `fscrypt` v2 `FILES_BUSY` fault detection), `PR_SET_MDWE` JIT-kill, Landlock ABI 1–12 graceful mask degradation, and TPM2 PCR + biometric-epoch verifier. |

---

## 3. Clean-Room C11 Module Specifications

### Module 1: `N145 Kira-ProvGate` — Signed Provenance Xattr & `fs-verity` Fail-Closed Exec Gate

- **Target Paths:** `include/kira_provgate.h`, `src/pkg/kira_provgate.c`
- **Makefile Wiring:**
  - Add `src/pkg/kira_provgate.c` to `build/kira-pkg` (already links `src/common/kira_ed25519.c`).
  - Add `src/pkg/kira_provgate.c src/common/kira_ed25519.c` to `build/kira-init`.
- **Footprint:** `.text` `~1.9 KiB` (`<= 4.0 KiB`), `.rodata` `~32 B`, **`.bss` `0 B`**, heap `0 B`, stack frame `<= 384 B`.

#### Public Header API (`include/kira_provgate.h`)
```c
#ifndef KIRA_PROVGATE_H
#define KIRA_PROVGATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_PROV_XATTR_NAME     "security.kira.prov"
#define KIRA_PROV_MAGIC          0x5652504Bu /* "KPRV" little-endian */
#define KIRA_PROV_VERSION        1u
#define KIRA_PROV_RECORD_SIZE    112u        /* 16 B hdr + 32 B sha256 + 64 B sig */
#define KIRA_PROV_TRANSCRIPT_LEN 54u         /* 10 B dom + 1+1+2+4+4 + 32 B sha256 */
#define KIRA_PROV_SHA256_LEN     32u
#define KIRA_PROV_PK_LEN         32u
#define KIRA_PROV_SIG_LEN        64u

typedef enum {
    KIRA_PROV_REVOKED      = 0u,
    KIRA_PROV_QUARANTINED  = 1u,
    KIRA_PROV_DEV_LOCAL    = 2u,
    KIRA_PROV_PKG_VERIFIED = 3u,
    KIRA_PROV_SEALED_SYS   = 4u
} kira_prov_state_t;

typedef enum {
    KIRA_PROV_FLAG_NONE        = 0x0000u,
    KIRA_PROV_FLAG_INTERPRETER = 0x0001u, /* Requires AT_EXECVE_CHECK */
    KIRA_PROV_FLAG_SANDBOX_REQ = 0x0002u  /* Must run under kira-sandbox */
} kira_prov_flags_t;

typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  state;
    uint16_t flags;
    uint32_t policy_epoch;
    uint32_t origin_id;
    uint8_t  fsverity_sha256[KIRA_PROV_SHA256_LEN];
    uint8_t  ed25519_sig[KIRA_PROV_SIG_LEN];
} kira_prov_record_t;

_Static_assert(sizeof(kira_prov_record_t) == KIRA_PROV_RECORD_SIZE,
               "kira_prov_record_t must be exactly 112 bytes");

/* Matches kira_ed25519_verify() in include/kira_ed25519.h verbatim (1=valid, 0=invalid). */
typedef int (*kira_prov_verify_fn)(const uint8_t pk[32],
                                   const uint8_t *msg,
                                   size_t msg_len,
                                   const uint8_t sig[64]);

typedef struct {
    uint32_t            min_policy_epoch;
    uint8_t             allow_dev_local;
    uint8_t             require_sandbox_for_dev;
    uint8_t             _pad[2];
    uint8_t             sys_root_pk[KIRA_PROV_PK_LEN];
    uint8_t             pkg_root_pk[KIRA_PROV_PK_LEN];
    uint8_t             dev_local_pk[KIRA_PROV_PK_LEN];
    kira_prov_verify_fn verify_ed25519;
} kira_prov_policy_t;

typedef struct {
    int32_t  err_code;   /* 0 = ALLOW, negative errno = DENY */
    uint32_t origin_id;
    uint16_t flags;
    uint8_t  state;
    uint8_t  _pad;
} kira_prov_verdict_t;

/* Serialize a 112-byte little-endian provenance record (pure C11, 0 B BSS). */
int kira_provgate_encode_record(const kira_prov_record_t *rec,
                                uint8_t out_raw[KIRA_PROV_RECORD_SIZE]);

/* Build the 54-byte canonical domain-separated transcript ("KiraProvV1" || ...). */
int kira_provgate_build_transcript(const kira_prov_record_t *rec,
                                   const uint8_t measured_sha256[KIRA_PROV_SHA256_LEN],
                                   uint8_t out_msg[KIRA_PROV_TRANSCRIPT_LEN]);

/* Pure offline/unit-testable gate: evaluates raw 112 B xattr + kernel-measured digest. */
kira_prov_verdict_t kira_provgate_eval_raw(const uint8_t raw[KIRA_PROV_RECORD_SIZE],
                                           size_t raw_len,
                                           const uint8_t measured_sha256[KIRA_PROV_SHA256_LEN],
                                           const kira_prov_policy_t *pol);

/* Live Linux fd gate (fstat + FS_IOC_MEASURE_VERITY + fgetxattr -> eval_raw). */
kira_prov_verdict_t kira_provgate_check_fd(int fd, const kira_prov_policy_t *pol);

int kira_provgate_selftest(void);

#ifdef __cplusplus
}
#endif
#endif /* KIRA_PROVGATE_H */
```

#### GCC 15 + `-D_FORTIFY_SOURCE=3` Safety Notes
1. **Transcript Reconciliation:** Study 98 prose cited 58 B while the C code built 54 B (`10 + 1 + 1 + 2 + 4 + 4 + 32 = 54 B`); `KIRA_PROV_TRANSCRIPT_LEN` is locked to **`54u`** and shared between `encode`/`sign`/`verify`.
2. **Exact Callback Signature (CET IBT):** `kira_prov_verify_fn` matches `kira_ed25519_verify()` verbatim so callers pass `kira_ed25519_verify` directly without casts (`-fcf-protection=full` safe).
3. **`-std=c11` Feature Macros:** Place `#define _GNU_SOURCE` at line 1 of `src/pkg/kira_provgate.c` before `<sys/xattr.h>`, `<sys/ioctl.h>`, `<sys/stat.h>`. Guard `<linux/fsverity.h>` with `#if defined(__linux__)` and local `#ifndef FS_IOC_MEASURE_VERITY` fallback so older kernel headers never fail `-Werror`.
4. **`-D_FORTIFY_SOURCE=3` & `0 B` `.bss`:** Validate `raw_len == KIRA_PROV_RECORD_SIZE` before any indexed read; use explicit little-endian byte loads/stores (zero strict-aliasing casts); zero mutable file-scope variables; `const` domain tag `"KiraProvV1"` lives in `.rodata`.

#### Unit Test Vectors (`tests/test_wave39_provgate.c`)
1. **Valid `PKG_VERIFIED`:** Sign 54 B transcript with real `kira_ed25519_sign()`, encode 112 B record -> `kira_provgate_eval_raw()` returns `err_code == 0`, `state == KIRA_PROV_PKG_VERIFIED`.
2. **Quarantine / Revoked Fail-Closed:** Valid signature with `state == KIRA_PROV_QUARANTINED` -> `-EPERM`; `state == KIRA_PROV_REVOKED` -> `-EKEYREVOKED`.
3. **Epoch Rollback:** Valid signature with `policy_epoch = 4 < min_policy_epoch = 5` -> `-EKEYREVOKED`.
4. **Cross-File Xattr Replay:** Flip 1 bit in `measured_sha256` -> constant-time `ct_eq32` rejects with `-EKEYREJECTED`.
5. **Xattr Tamper (Privilege Escalation):** Flip `raw[5]` from `DEV_LOCAL` to `SEALED_SYS` -> Ed25519 verify fails with `-EKEYREJECTED`.
6. **DEV_LOCAL Policy & Sandbox Flag:** `allow_dev_local = 0` -> `-EPERM`; `allow_dev_local = 1, require_sandbox_for_dev = 1` -> `err_code == 0` with `KIRA_PROV_FLAG_SANDBOX_REQ` set.
7. **Truncated / Bad Magic / Live tmpfs fd:** `raw_len = 111` -> `-EACCES`; bad magic -> `-EBADMSG`; `check_fd` on `memfd`/tmpfs -> fail-closed `-EACCES`.

---

### Module 2: `N150 Kira-MiniBoot` — `dm-verity` `EIO` A/B + Dual-MiniOS Slot FSM & Fence Watchdog

- **Target Paths:** `include/kira_miniboot.h`, `src/init/kira_miniboot.c`
- **Makefile Wiring:** Add `src/init/kira_miniboot.c` to `build/kira-init` (already links `src/common/kira_tpm2.c`).
- **Footprint:** `.text` `~2.4 KiB` (`<= 4.0 KiB`, trimmed ~560 B by reusing `kira_tpm2.h`), `.rodata` `~96 B`, **`.bss` `0 B`**, heap `0 B`.

#### Public Header API (`include/kira_miniboot.h`)
```c
#ifndef KIRA_MINIBOOT_H
#define KIRA_MINIBOOT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_BCR_MAGIC                  0x4B4D4231u /* "KMB1" */
#define KIRA_KEY_DOMAIN_RUNTIME         0x10u       /* Mirrors VB2_KEYBLOCK_FLAG_MINIOS_0 */
#define KIRA_KEY_DOMAIN_MINIOS          0x20u       /* Mirrors VB2_KEYBLOCK_FLAG_MINIOS_1 */
#define KIRA_MAX_EIO_STRIKES            2u
#define KIRA_TPM2_CC_NV_INCREMENT       0x00000134u
#define KIRA_TPM2_NV_INCREMENT_CMD_SIZE 31u         /* Exact TCG PWAP big-endian frame */

#define KIRA_FENCE_WD_SLOTS             16u
#define KIRA_FENCE_SOFT_NS              16000000ULL  /* 16 ms (60 Hz frame budget) */
#define KIRA_FENCE_HARD_NS              100000000ULL /* 100 ms hard stall threshold */
#define KIRA_FENCE_QUARANTINE_HITS      3u

typedef enum {
    KIRA_REC_NONE         = 0x00u,
    KIRA_REC_MANUAL       = 0x02u,
    KIRA_REC_INVALID_OS   = 0x43u, /* dm-verity EIO / signature failure */
    KIRA_REC_NO_KERNEL    = 0x5Bu,
    KIRA_REC_TPM_ROLLBACK = 0x5Du
} kira_rec_reason_t;

typedef enum {
    KIRA_TARGET_SLOT_A   = 0u,
    KIRA_TARGET_SLOT_B   = 1u,
    KIRA_TARGET_MINIOS_A = 2u, /* GPT Part 9 (start of disk) */
    KIRA_TARGET_MINIOS_B = 3u, /* GPT Part 10 (end of disk) */
    KIRA_TARGET_HALT     = 4u
} kira_boot_target_t;

typedef struct {
    uint8_t  prio;        /* 0 = disabled, 1..15 = priority */
    uint8_t  tries_left;  /* decremented pre-boot if !successful */
    uint8_t  successful;  /* 1 after verified boot + health check */
    uint8_t  eio_strikes; /* incremented on dm-verity EIO */
    uint32_t sec_version; /* monotonic security epoch */
} kira_slot_meta_t;

_Static_assert(sizeof(kira_slot_meta_t) == 8, "kira_slot_meta_t must be 8 bytes");

typedef struct {
    uint32_t         magic;
    uint32_t         generation;
    uint8_t          active_idx;      /* 0 = A, 1 = B */
    uint8_t          recovery_req;    /* kira_rec_reason_t */
    uint8_t          promote_pending; /* 1 = TPM2_NV_Increment on next boot */
    uint8_t          minios_prio;     /* 0 = MINIOS-A first, 1 = MINIOS-B first */
    kira_slot_meta_t slots[2];
    uint8_t          reserved[32];
    uint32_t         crc32c;          /* CRC-32C (Castagnoli) over bytes [0..59] */
} kira_bcr_t;

_Static_assert(sizeof(kira_bcr_t) == 64, "kira_bcr_t must be 64 bytes");

typedef struct {
    uint32_t key_domain;
    uint32_t sec_version;
    uint8_t  sig_valid;
    uint8_t  _pad[3];
} kira_image_probe_t;

typedef struct {
    uint64_t fence_id;
    uint64_t submit_ns;
    int32_t  sync_fd;
    uint8_t  active;
    uint8_t  soft_tripped;
    uint16_t _pad;
} kira_fence_entry_t;

_Static_assert(sizeof(kira_fence_entry_t) == 24, "kira_fence_entry_t must be 24 bytes");

typedef struct {
    uint32_t           vm_ctx_id;
    uint32_t           hard_timeouts;
    uint8_t            quarantined;
    uint8_t            _pad[7]; /* Explicit alignment to 16 B header */
    kira_fence_entry_t entries[KIRA_FENCE_WD_SLOTS];
} kira_fence_wd_t;

_Static_assert(sizeof(kira_fence_wd_t) == 400, "kira_fence_wd_t must be 400 bytes");

typedef enum {
    KIRA_FENCE_OK           = 0,
    KIRA_FENCE_SKIP_COMMIT  = 1, /* Soft timeout: retain last host front-buffer */
    KIRA_FENCE_FORCE_SIGNAL = 2, /* Hard timeout: synthesize -ETIMEDOUT */
    KIRA_FENCE_QUARANTINE   = 3  /* >= 3 hard timeouts: revoke cross_domain ring */
} kira_fence_action_t;

/* CRC-32C (Castagnoli) sealing & dual-mirror BCR arbitration (0 B BSS). */
uint32_t kira_mb_bcr_crc32c(const kira_bcr_t *bcr);
void     kira_mb_bcr_seal(kira_bcr_t *bcr);
int      kira_mb_bcr_verify(const kira_bcr_t *bcr);
int      kira_mb_bcr_pick_mirror(const kira_bcr_t *mirror0,
                                 const kira_bcr_t *mirror1,
                                 kira_bcr_t *out_active);

/* dm-verity EIO strike recording & verified A/B -> Dual-MiniOS selection. */
void               kira_mb_record_verity_eio(kira_bcr_t *bcr);
void               kira_mb_stage_epoch_promotion(kira_bcr_t *bcr, uint64_t tpm_rollback_ver);
kira_boot_target_t kira_mb_select_target(kira_bcr_t *bcr,
                                         uint64_t tpm_rollback_ver,
                                         const kira_image_probe_t runtime_probes[2],
                                         const kira_image_probe_t minios_probes[2],
                                         uint8_t physical_presence);

/* Exact 31-byte TCG TPM2_CC_NV_Increment command builder (complements kira_tpm2.h). */
int kira_mb_build_tpm2_nv_increment(uint32_t auth_handle,
                                    uint32_t nv_index,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    size_t *out_len);

/* cross_domain DMA-BUF fence timeout watchdog (O(16) bounded, 0 B BSS). */
void                kira_mb_fence_wd_init(kira_fence_wd_t *wd, uint32_t vm_ctx_id);
int                 kira_mb_fence_wd_arm(kira_fence_wd_t *wd,
                                         uint64_t fence_id,
                                         int32_t sync_fd,
                                         uint64_t now_ns);
int                 kira_mb_fence_wd_complete(kira_fence_wd_t *wd, uint64_t fence_id);
kira_fence_action_t kira_mb_fence_wd_tick(kira_fence_wd_t *wd,
                                          uint64_t now_ns,
                                          uint64_t *out_evicted_fence_id);

int kira_miniboot_selftest(void);

#ifdef __cplusplus
}
#endif
#endif /* KIRA_MINIBOOT_H */
```

#### GCC 15 + `-D_FORTIFY_SOURCE=3` Safety Notes
1. **Explicit Padding:** `kira_fence_wd_t` uses `_pad[7]` (replacing Study 99's `pad[3]`) so the 16 B header has zero implicit compiler padding before `entries[16]`.
2. **Exact 31-Byte TCG Frame:** Fixes Study 99's placeholder 27 B sketch to the full 31-byte PWAP frame: `10 B hdr (0x8002, 31, 0x00000134) + 4 B authHandle + 4 B nvIndex + 4 B authSize(9) + 4 B TPM_RS_PW(0x40000009) + 2 B nonce(0) + 1 B attrs(0) + 2 B hmac(0)`. Checks `out_cap >= 31u` before any write (`-D_FORTIFY_SOURCE=3` safe).
3. **Bitwise CRC-32C (0 B `.rodata` bloat):** Implement Castagnoli `0x82F63B78u` with a 16-entry half-byte nibble table (`64 B` `const` `.rodata`) rather than a 1 KiB table, keeping `.rodata <= 96 B` and `.bss == 0 B`.
4. **Wrap-Safe Monotonic Clocks:** `age = (now_ns >= e->submit_ns) ? (now_ns - e->submit_ns) : 0ULL;` prevents unsigned underflow.

#### Unit Test Vectors (`tests/test_wave39_miniboot.c`)
1. **Dual-Mirror BCR Arbitration:** Mirror 0 (`gen=5`, valid CRC) vs Mirror 1 (`gen=6`, 1-bit flipped CRC) -> picks Mirror 0 cleanly.
2. **2-Strike `dm-verity` `EIO` Failover:** Slot A (`prio=15`, `successful=1`), Slot B (`prio=10`, `successful=1`). Strike 1 keeps Slot A; Strike 2 zeroes `slots[0].prio = 0`, `select_target` boots `KIRA_TARGET_SLOT_B` (zero reboot loop).
3. **Anti-Rollback Gate:** Slot A `sec_version=2 < tpm_rollback_ver=3` rejected even with `sig_valid=1` and `prio=15`.
4. **Keyblock Domain Separation:** Runtime image carrying `KIRA_KEY_DOMAIN_MINIOS (0x20)` rejected in runtime selection; MiniOS image carrying `KIRA_KEY_DOMAIN_RUNTIME (0x10)` rejected in recovery selection.
5. **Dual-MiniOS Fallback:** Both runtime slots demoted, `MINIOS-A` corrupt (`sig_valid=0`), `MINIOS-B` valid -> selects `KIRA_TARGET_MINIOS_B`; both corrupt -> `KIRA_TARGET_HALT`.
6. **31-Byte `TPM2_NV_Increment` Wire Vector:** Verify exact bytes `[0..30]` (`80 02 00 00 00 1F 00 00 01 34 ... 00 00 00 09 40 00 00 09 00 00 00 00 00`) and reject `out_cap = 30`.
7. **Fence Watchdog Escalation:** Arm fence at `t=0`; tick at `t=16ms` -> `SKIP_COMMIT`; tick at `t=100ms` -> `FORCE_SIGNAL`; repeat 3 hard timeouts -> `QUARANTINE` (`wd->quarantined == 1`).

---

### Module 3: `N140 Kira-CancelQ` — Generation-Stamped Async I/O Cancellation & Remove-Lock Queue

- **Target Paths:** `include/kira_cancelq.h`, `src/init/kira_cancelq.c`
- **Makefile Wiring:** Add `src/init/kira_cancelq.c` to `build/kira-init`.
- **Footprint:** `.text` `~2.8 KiB` (`<= 3.2 KiB`), `.rodata` `~32 B`, **`.bss` `0 B`**, heap `0 B`.

#### Public Header API (`include/kira_cancelq.h`)
```c
#ifndef KIRA_CANCELQ_H
#define KIRA_CANCELQ_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CANCELQ_SLOTS      64u
#define KIRA_CANCELQ_SLOT_MASK  0x3Fu
#define KIRA_CANCELQ_GEN_MASK   0x00FFFFFFULL
#define KIRA_CANCELQ_GEN_SHIFT  40u
#define KIRA_CANCELQ_SLOT_SHIFT 32u

typedef enum {
    KIRA_REQ_FREE       = 0u,
    KIRA_REQ_PENDING    = 1u,
    KIRA_REQ_COMPLETING = 2u,
    KIRA_REQ_CANCELING  = 3u
} kira_req_state_t;

typedef enum {
    KIRA_CQ_OK           =  0,
    KIRA_CQ_ERR_INVALID  = -1,
    KIRA_CQ_ERR_FULL     = -2,
    KIRA_CQ_ERR_REMOVING = -3, /* IO_REMOVE_LOCK teardown active */
    KIRA_CQ_ERR_STALE    = -4, /* 24-bit generation mismatch (ABA rejected) */
    KIRA_CQ_ERR_RACE     = -5, /* Lost CAS to concurrent cancel/complete */
    KIRA_CQ_ERR_BUSY     = -6  /* inflight_cnt > 0 during drain poll */
} kira_cancelq_err_t;

/* Opaque io_uring user_data token: [31:8]=24-bit non-zero gen | [7:0]=slot index */
typedef uint64_t kira_cancel_token_t;

typedef struct {
    _Atomic uint64_t state_gen; /* [63:40]=24b gen | [39:32]=8b slot | [31:0]=state */
    uint64_t         deadline_ns;
    int32_t          fd;
    int32_t          result;
} kira_cancel_slot_t;

_Static_assert(sizeof(kira_cancel_slot_t) == 24, "kira_cancel_slot_t must be 24 bytes");

typedef struct {
    kira_cancel_slot_t slots[KIRA_CANCELQ_SLOTS];
    _Atomic uint32_t   inflight_cnt;   /* IO_REMOVE_LOCK active request count */
    _Atomic uint32_t   remove_pending; /* 1 = fail-closed on new submits, drain to 0 */
} kira_cancelq_t;

_Static_assert(sizeof(kira_cancelq_t) == 1544, "kira_cancelq_t must be 1544 bytes");

/* Initialize caller-owned queue (0 B BSS). */
void kira_cancelq_init(kira_cancelq_t *q);

/* Reserve a slot, increment inflight_cnt, and emit ABA-safe io_uring user_data token. */
kira_cancelq_err_t kira_cancelq_submit(kira_cancelq_t *q,
                                       int32_t fd,
                                       uint64_t deadline_ns,
                                       kira_cancel_token_t *out_token);

/* Claim exclusive completion ownership (PENDING -> COMPLETING -> FREE) on CQE arrival. */
kira_cancelq_err_t kira_cancelq_complete(kira_cancelq_t *q,
                                         kira_cancel_token_t token,
                                         int32_t cqe_result);

/* Claim exclusive cancellation ownership (PENDING -> CANCELING -> FREE). */
kira_cancelq_err_t kira_cancelq_cancel(kira_cancelq_t *q,
                                       kira_cancel_token_t token,
                                       int32_t *out_fd);

/* Sweep expired deadlines; populates out_tokens[0..max_tokens-1] with claimed cancels. */
size_t kira_cancelq_sweep_expired(kira_cancelq_t *q,
                                  uint64_t now_ns,
                                  kira_cancel_token_t *out_tokens,
                                  size_t max_tokens);

/* Initiate IO_REMOVE_LOCK teardown: blocks new submits and cancels all PENDING slots. */
size_t kira_cancelq_begin_remove(kira_cancelq_t *q,
                                 kira_cancel_token_t *out_canceled,
                                 size_t max_canceled);

/* Poll whether inflight_cnt has drained to 0 after begin_remove(). */
kira_cancelq_err_t kira_cancelq_poll_drained(const kira_cancelq_t *q);

uint32_t kira_cancelq_inflight(const kira_cancelq_t *q);
int      kira_cancelq_selftest(void);

#ifdef __cplusplus
}
#endif
#endif /* KIRA_CANCELQ_H */
```

#### GCC 15 + `-D_FORTIFY_SOURCE=3` Safety Notes
1. **Strict C11 Atomics (`<stdatomic.h>`):** Use `atomic_compare_exchange_strong_explicit(..., memory_order_acq_rel, memory_order_acquire)` on `state_gen`; never use legacy `__sync_*` builtins.
2. **Non-Zero 24-Bit Generation Wrap:** Advance `next_gen = (gen + 1u) & 0x00FFFFFFu; if (next_gen == 0u) next_gen = 1u;` so `token == 0` is always invalid.
3. **Remove-Lock Ordering:** In `kira_cancelq_submit()`, increment `inflight_cnt` *before* checking `remove_pending` with `memory_order_seq_cst` (and roll back if `remove_pending == 1`), matching NT `IoAcquireRemoveLockEx` so `begin_remove()` cannot miss a racing submit.
4. **Bounds Checks:** Mask/validate `slot = (uint32_t)(token & 0xFFu); if (slot >= KIRA_CANCELQ_SLOTS) return KIRA_CQ_ERR_INVALID;` before indexing `q->slots[slot]` (`-D_FORTIFY_SOURCE=3` clean).

#### Unit Test Vectors (`tests/test_wave39_cancelq.c`)
1. **Submit & Complete Lifecycle:** Submit 64 slots -> 65th returns `KIRA_CQ_ERR_FULL`; complete slot 0 -> `inflight_cnt == 63`.
2. **24-Bit Generation ABA Rejection:** Submit slot `s` (token `T1`), complete `T1`, re-submit into same slot `s` (token `T2 != T1`), then feed stale `T1` to `complete()` and `cancel()` -> both return `KIRA_CQ_ERR_STALE` without disturbing `T2`.
3. **Cancel-vs-Complete Mutual Exclusion:** Submit `T`, call `cancel(T)` -> `OK`, immediately call `complete(T)` -> `KIRA_CQ_ERR_STALE` (or `RACE`), `inflight_cnt` decremented **exactly once** (zero underflow).
4. **Deadline Sweep:** Submit 3 requests with `deadline_ns = 100, 200, 300`; sweep at `now_ns = 250` -> cancels exactly 2, leaves `300` pending.
5. **Remove-Lock Teardown Drain:** Submit 4 requests, call `begin_remove()` -> cancels all 4, subsequent `submit()` fails closed with `KIRA_CQ_ERR_REMOVING`, `poll_drained()` returns `KIRA_CQ_OK` (`inflight_cnt == 0`).

---

### Module 4: `N147 Kira-LockdownProfile` — 4-Tier Data Protection + `PR_SET_MDWE` + Landlock ABI 6+ + TPM2-PCR

- **Target Paths:** `include/kira_lockdown_profile.h`, `src/pkg/kira_lockdown_profile.c`
- **Makefile Wiring:** Add `src/pkg/kira_lockdown_profile.c` to `build/kira-pkg`.
- **Footprint:** `.text` `~2.6 KiB` (`<= 4.0 KiB`), `.rodata` `~320 B` (`const` seccomp-BPF program + tier table), **`.bss` `0 B`**, heap `0 B`.

#### Public Header API (`include/kira_lockdown_profile.h`)
```c
#ifndef KIRA_LOCKDOWN_PROFILE_H
#define KIRA_LOCKDOWN_PROFILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KLP_MAGIC 0x4B4C5031u /* "KLP1" */

/* ISO C11 enums (no C23 enum : uint8_t extension) */
typedef enum {
    KDP_CLASS_A_COMPLETE         = 0x01u, /* Evict on lock (+10s grace), assert !FILES_BUSY */
    KDP_CLASS_B_UNLESS_OPEN      = 0x02u, /* Evict on lock; locked writes via X25519 drop */
    KDP_CLASS_C_AFTER_FIRST_AUTH = 0x03u, /* Persist after BFU until reboot */
    KDP_CLASS_D_NONE             = 0x04u  /* Device-UID only (disallowed in strict tier) */
} kira_dp_class_t;

typedef enum {
    KLP_TIER_STANDARD          = 0x00u,
    KLP_TIER_LOCKDOWN          = 0x01u,
    KLP_TIER_BLASTDOOR_KNOWN   = 0x02u,
    KLP_TIER_BLASTDOOR_UNKNOWN = 0x03u
} kira_lockdown_tier_t;

#define KLP_FLAG_MDWE_REFUSE_EXEC_GAIN (1u << 0)
#define KLP_FLAG_MDWE_NO_INHERIT       (1u << 1)
#define KLP_FLAG_LANDLOCK_ABI6_SCOPE   (1u << 2)
#define KLP_FLAG_LANDLOCK_TSYNC        (1u << 3)
#define KLP_FLAG_SECCOMP_KILL_PROC     (1u << 4)
#define KLP_FLAG_REQUIRE_HW_WRAPPED    (1u << 5)
#define KLP_FLAG_BIO_CURRENT_SET       (1u << 6)
#define KLP_FLAG_SCRUB_ON_LOCK         (1u << 7)

#define KLP_SLOT_LOCKED                0u
#define KLP_SLOT_UNLOCKED              1u
#define KLP_SLOT_FILES_BUSY_FAULT      2u

#define KLP_LAYER_NO_NEW_PRIVS         (1u << 0)
#define KLP_LAYER_MDWE                 (1u << 1)
#define KLP_LAYER_LANDLOCK             (1u << 2)
#define KLP_LAYER_SECCOMP              (1u << 3)

typedef struct __attribute__((aligned(64))) {
    uint32_t pcr_mask;          /* Bitmask of TPM2 PCRs 0..23 */
    uint32_t nv_bio_index;      /* TPM2 NV Index holding biometric epoch hash */
    uint64_t bio_epoch;         /* Monotonic enrollment epoch */
    uint32_t tpm_srk_handle;    /* Persistent SRK handle (e.g., 0x81000001) */
    uint16_t hash_alg;          /* 0x000Bu = TPM2_ALG_SHA256 */
    uint8_t  pcr_lock_index;    /* PCR extended on lock/wipe (default 15) */
    uint8_t  flags;             /* bit0=PolicyAuthValue, bit1=PolicyNV */
    uint8_t  policy_digest[32]; /* Expected SHA-256 TPM2 policy digest */
    uint8_t  _pad[8];
} kira_tpm_pcr_policy_t;

_Static_assert(sizeof(kira_tpm_pcr_policy_t) == 64, "kira_tpm_pcr_policy_t must be 64 B");

typedef struct __attribute__((aligned(64))) {
    uint8_t  fscrypt_key_id[16];
    uint8_t  x25519_pub[32];
    int32_t  dir_fd;            /* O_PATH fd to class directory, or -1 */
    uint16_t lock_grace_sec;    /* Class A grace window (default 10s) */
    uint8_t  dp_class;          /* kira_dp_class_t */
    uint8_t  state;             /* KLP_SLOT_* */
    uint8_t  _pad[8];
} kira_dp_class_slot_t;

_Static_assert(sizeof(kira_dp_class_slot_t) == 64, "kira_dp_class_slot_t must be 64 B");

typedef struct __attribute__((aligned(64))) {
    uint32_t              magic;
    uint16_t              abi_version;        /* Detected Landlock ABI (0..12) */
    uint8_t               tier;               /* kira_lockdown_tier_t */
    uint8_t               applied_mask;       /* KLP_LAYER_* verified active */
    uint32_t              policy_flags;       /* KLP_FLAG_* */
    int32_t               cgroup_freeze_fd;   /* Open fd to cgroup.freeze, or -1 */
    uint64_t              landlock_fs_mask;
    uint64_t              landlock_net_mask;
    uint64_t              landlock_scoped;    /* ABI >= 6 */
    uint8_t               _hdr_pad[24];       /* Explicit pad to 64 B (zero implicit pad) */
    kira_tpm_pcr_policy_t tpm_policy;         /* 64 B */
    kira_dp_class_slot_t  slots[4];           /* 256 B (Classes A, B, C, D) */
} kira_lockdown_profile_t;

_Static_assert(sizeof(kira_lockdown_profile_t) == 384, "kira_lockdown_profile_t must be 384 B");

/* Pure deterministic init with injected Landlock ABI version (unit-testable). */
int kira_lp_init_with_abi(kira_lockdown_profile_t *prof,
                          kira_lockdown_tier_t tier,
                          uint32_t flags,
                          int detected_landlock_abi);

/* Live Linux init: probes LANDLOCK_CREATE_RULESET_VERSION via syscall(). */
int kira_lp_init(kira_lockdown_profile_t *prof,
                 kira_lockdown_tier_t tier,
                 uint32_t flags);

/* Constant-time TPM2 PCR + biometric-epoch policy check (0=OK, -EKEYREVOKED/-EINVAL). */
int kira_lp_verify_tpm_policy(const kira_lockdown_profile_t *prof,
                              uint64_t current_bio_epoch);

/* Pure lock/unlock state transition evaluator (handles FILES_BUSY fault logic offline). */
int kira_lp_apply_lock_result(kira_lockdown_profile_t *prof,
                              int locked,
                              uint32_t class_a_removal_flags,
                              uint64_t current_bio_epoch);

/* Live Linux enforcement: PR_SET_DUMPABLE/NO_NEW_PRIVS -> PR_SET_MDWE -> Landlock -> seccomp. */
int kira_lp_enforce_process(kira_lockdown_profile_t *prof, int container_root_fd);

/* Live Linux lock transition: cgroup.freeze + FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS. */
int kira_lp_transition_lock(kira_lockdown_profile_t *prof,
                            int locked,
                            uint64_t current_bio_epoch);

int kira_lockdown_profile_selftest(void);

#ifdef __cplusplus
}
#endif
#endif /* KIRA_LOCKDOWN_PROFILE_H */
```

#### GCC 15 + `-D_FORTIFY_SOURCE=3` Safety Notes
1. **Fixes Three Study 98 C11 Bugs:**
   - Replaced C23 `typedef enum : uint8_t` with ISO C11 `typedef enum` (fixes `-std=c11 -Werror` failure).
   - Replaced `uint32_t dir_fd` / `uint32_t cgroup_freeze_fd` with `int32_t` (eliminates `-Wsign-compare` on `-1`).
   - Expanded `_hdr_pad[16]` -> `_hdr_pad[24]` so the 64 B header has zero implicit padding before `aligned(64)` `tpm_policy`.
2. **Kernel Header Portability:** Define `#ifndef PR_SET_MDWE` (`65`), `#ifndef PR_MDWE_REFUSE_EXEC_GAIN` (`1UL << 0`), `#ifndef FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS`, and `#ifndef FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY` (`0x00000001u`) locally in `.c` so builds succeed on any Linux >= 6.1 header tree.
3. **Safe Key Scrubbing:** Use `kira_ed25519_memzero()` (volatile byte wipe) rather than relying on glibc `explicit_bzero` visibility under `-std=c11`.
4. **Immutable BPF in `.rodata`:** Declare `static const struct sock_filter klp_bpf_insns[]` in `.rodata` (`0 B` `.bss`).

#### Unit Test Vectors (`tests/test_wave39_lockdown.c`)
1. **Landlock ABI Degradation Matrix:** `abi=5` strips `LANDLOCK_SCOPE_*` and `TSYNC`; `abi=6` enables `ABSTRACT_UNIX_SOCKET | SIGNAL` and strips `TSYNC`; `abi=8` enables `TSYNC`.
2. **Tier Defaults:** `KLP_TIER_LOCKDOWN` forces `KLP_FLAG_MDWE_REFUSE_EXEC_GAIN` and clears `KLP_FLAG_MDWE_NO_INHERIT`; `KLP_TIER_BLASTDOOR_UNKNOWN` enforces zero network allowlist and `KDP_CLASS_D_NONE` rejection.
3. **TPM2 Biometric-Epoch Invalidation:** `policy_digest` non-zero, `hash_alg == 0x000Bu`, `current_bio_epoch == bio_epoch` -> `0`; bump `current_bio_epoch = bio_epoch + 1` -> `-EKEYREVOKED`; all-zero `policy_digest` -> `-EINVAL`.
4. **Class A `FILES_BUSY` Fault vs Class C Persistence:** `kira_lp_apply_lock_result(prof, 1, FILES_BUSY, epoch)` sets `slots[0].state = KLP_SLOT_FILES_BUSY_FAULT`, keeps `slots[2]` (Class C) `KLP_SLOT_UNLOCKED`, and returns `-EBUSY`. Clean lock (`flags = 0`) locks Classes A & B and returns `0`.
5. **Unlock Gating:** `kira_lp_apply_lock_result(prof, 0, 0, stale_epoch)` rejects unlock with `-EKEYREVOKED` and keeps Classes A & B locked.

---

## 4. Combined Team 1 Wave 39 Footprint & Verification Summary

- **Total New `.text` Delta:** `1.9 + 2.4 + 2.8 + 2.6 = ~9.7 KiB` (`+0.64%` of `1.451 MiB` -> `~1.460 MiB / 4.000 MiB` cap).
- **Total New `.bss`:** **`0 B`** across all 4 modules.
- **External Dependencies Added:** **`0`** (pure C11 + Linux kernel UAPI syscalls; `build/kira-ai` untouched).
- **Build & QA Gate for Coordinator Integration:**
  1. `make clean && make -j$(nproc)` -> `0` warnings under GCC 15 + `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`.
  2. `make size` -> verify `0 B` `.bss` delta and `<= 4.000 MiB` total.
  3. Wire `kira_provgate_selftest()`, `kira_miniboot_selftest()`, `kira_cancelq_selftest()`, and `kira_lockdown_profile_selftest()` into `kira-init --selftest` / `kira-pkg --selftest` plus 4 standalone unit test binaries under `tests/`.


---

## Section S2: Team 2 — Compositor, Color & Glass Budget Synthesis (`N137`, `N138`, `N148`, `N151`)

# KiraOS v0.1.0-alpha — Wave 39 RFC Synthesis (Subagent S2: Team 2 Compositor / macOS Quartz / Display-P3 / Liquid-Glass / Aluminium OS UI)

- **Date:** 2026-12-12
- **Subagent:** S2 (Team 2 — Compositor, macOS Quartz / Display-P3 / Liquid-Glass & Aluminium OS Parity)
- **Target Binary:** `build/kira-compositor` (strict 6-binary pure-C11 architecture, `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`, `0 B` static `.bss`, zero 7th daemon)
- **Grounded Sources:** `Makefile` (line 30), `docs/research/97_WAVE37_DEEP_ARCHIVE_WIN32K_DX_QUARTZ_QNA.md` (`N137`–`N139`), `docs/research/99_WAVE38_LINUX7_ANDROID_CHROMEOS_ALUMINIUM_QNA.md` (`N148`, `N151`), and existing `src/compositor/` + `include/` modules.

---

## 1. Executive Selection & ID Reconciliation

### Selected Wave 39 Team 2 Core Modules (4 `BUILD_NOW` Modules, 100% `build/kira-compositor` Owned)

| Priority | Study ID | Module Name | Source Study | Score | Exact Header & Source Path | `.text` Est. (Cap) | `.bss` | Primary Parity Goal |
| :---: | :---: | :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| **#1** | **`N137`** | **`Kira-ClipDamage`** | Study 97 | **92/100** | `include/kira_clip_damage.h`<br>`src/compositor/kira_clip_damage.c` | `~3.4 KiB`<br>(`<= 3.8 KiB`) | `0 B` | macOS Quartz dirty-rect + DRM `FB_DAMAGE_CLIPS` + Liquid-Glass blur-radius scissor culler |
| **#2** | **`N138`** | **`Kira-FocusVault`** | Study 97 | **91/100** | `include/kira_focus_vault.h`<br>`src/compositor/kira_focus_vault.c` | `~3.9 KiB`<br>(`<= 4.2 KiB`) | `0 B` | macOS WindowServer TCC/`EnableSecureEventInput` + Wayland `xdg-activation-v1` anti-focus-steal & raw-HID revoker |
| **#3** | **`N148`**\* | **`Kira-ColorPipe`** | Study 99 | **87/100** | `include/kira_colorpipe.h`<br>`src/compositor/kira_colorpipe.c` | `~2.1 KiB`<br>(`<= 4.0 KiB`) | `0 B` | Display-P3 / H.273 `wp-color-representation-v1` + PipeWire 1.6 zero-copy DMA-BUF + `ext-workspace-v1` VRAM throttling |
| **#4** | **`N151`** | **`Kira-GlassBudget`** | Study 99 | **87/100** | `include/kira_glass_budget.h`<br>`src/compositor/kira_glass_budget.c` | `~2.45 KiB`<br>(`<= 3.8 KiB`) | `0 B` | macOS Tahoe 26 Liquid-Glass frame-time LOD + closed-loop WCAG 2.2 `>= 4.5:1` scrim + Aluminium OS 6-ecosystem unforgeable badges |
| **TOTAL** | **4 Mods** | **Wave 39 Team 2** | **97 + 99** | **89.3 mean** | **4 `.h` + 4 `.c` (strictly disjoint)** | **`~11.85 KiB`**<br>(`<= 15.8 KiB`) | **`0 B`** | **Full Quartz / Display-P3 / Liquid-Glass / Aluminium OS Compositor Parity** |

> **\*ID Reconciliation Note (`N148` vs `N149`):** In `docs/research/99_WAVE38_LINUX7_ANDROID_CHROMEOS_ALUMINIUM_QNA.md` (Master Scoreboard lines 10 & 14), **`N148`** is **`Kira-ColorPipe`** (`kira-compositor`, `kira-init`, `87/100`), whereas **`N149`** is **`Kira-ART16Gate`** (Android 15–17 16 KiB ELF/RELRO + `.dm` + `gbm_gralloc` for `kira-run`, `89/100`, Team 3). Team 2 wires **`N148 Kira-ColorPipe`** and leaves **`N149 Kira-ART16Gate`** strictly to Team 3 (`build/kira-run`) to maintain zero cross-team overlap.

### Disposition of `N139 Kira-SwapFence` (`89/100`, Study 97)
- **Status:** **Deferred to Wave 39.5 / Wave 40 Shared Common (`src/common/kira_swap_fence.c`)**.
- **Rationale:** Study 97 targets `N139` to *both* `build/kira-compositor` and `build/kira-run` (Vulkan `VK_KHR_present_wait2` + `drm_syncobj` Option-D pacing + `N63 Kira-ScanoutArk` `LOST_DRAIN` handoff). Deferring `N139` from Team 2's isolated Wave 39 compositor batch prevents `Makefile` line 18 / line 30 merge collisions with Team 3 and keeps Wave 39 Team 2 100% focused on `src/compositor/`.
- **Ready-to-Wire Footprint (when pulled in):** `include/kira_swap_fence.h` + `src/common/kira_swap_fence.c`, `~4.1 KiB` `.text` (`<= 4.4 KiB`), `0 B` `.bss`, `sizeof(kira_swap_pacer_t) == 288 B` (`8` fixed `32 B` slots + `32 B` pacer header).

---

## 2. Zero-Overlap Boundary Matrix (Existing `src/compositor/` & Other Teams)

| New Wave 39 Module | Neighboring Existing Module(s) | Exact Non-Overlap Boundary & Integration Contract |
| :--- | :--- | :--- |
| **`N137` `kira_clip_damage.c`** | `src/compositor/kira_damage.c`<br>`src/compositor/kira_drm_atomic_ioctl.c`<br>`src/compositor/kira_sdf_gfx.c` | `kira_damage.c` is a general `(x,y,w,h)` 256-slot sweep-line tracker with `float` thresholds. `N137` is a zero-float, zero-BSS hot-path 3-tier (`EMPTY`/`TRIVIAL`/`RECT`/`BANDS`) half-open `[x1,x2) x [y1,y2)` coalescer (`<= 16` rects, 75% integer collapse, `clip_gen` uniqueness counter) that outputs `drm_mode_rect` directly for `FB_DAMAGE_CLIPS` and expands `HAS_GLASS_BLUR` rects by `+r` px for `ksdf_fill_rrect_glass`. |
| **`N138` `kira_focus_vault.c`** | `src/compositor/kira_wayland_seat.c`<br>`src/compositor/kira_scene_veil.c` | `kira_wayland_seat.c` handles Wayland pointer/keyboard event ring queuing and `double` surface-rect clamping. `N138` is a 1-cache-line (`64 B`) capability-gated broker *upstream* of `wl_seat`: PID-bound focus (`SO_PEERCRED`/`pidfd`), zero cross-process queue merging, single-use 64-bit CSPRNG `xdg-activation-v1` leases (`<= 250 ms`), 1000 Hz `24.8` delta coalescing, and atomic raw-HID revocation on unfocus / `secure_input` / `ext-session-lock-v1`. |
| **`N148` `kira_colorpipe.c`** | `src/compositor/kira_hdr_tonemap.c`<br>`src/compositor/kira_color.c`<br>`src/compositor/kira_syncobj.c` | `kira_hdr_tonemap.c` runs float PQ/HLG/ACES pixel shader math; `kira_syncobj.c` owns per-surface DRM timeline FDs. `N148` is a pure integer pre-commit protocol validator for Wayland `wp-color-representation-v1` (H.273 matrix/range/chroma vs RGB/YCbCr format), PipeWire 1.6 `SPA_META_FEATURE_SYNC_TIMELINE_RELEASE` + `dev_t` zero-copy path selector, and `ext-workspace-v1` atomic VRAM budget gate. Landlock probing is scoped strictly to `kira-compositor` pre-thread startup (no `kira-init` edit). |
| **`N151` `kira_glass_budget.c`** | `include/kira_glass_guard.h` (`Q7`)<br>`src/compositor/kira_expose_mica.c`<br>`src/compositor/kira_blur.c` | `Q7` (`kira_glass_guard.h`) does reactive 3×3 pixel sampling on post-blur ARGB buffers; `kira_expose_mica.c` handles Exposé grid layout and one-shot wallpaper Mica tinting. `N151` adds: (1) EWMA frame-time-governed 4-tier Dual-Kawase/Refraction LOD with asymmetric hysteresis (`2` breach / `1` hard-miss down, `45` clean frames up); (2) analytical Q16 worst-pixel WCAG 2.2 AA/AAA + dark-mode polarity-boosted scrim opacity solver; and (3) unforgeable 6-ecosystem (`LNX`/`WIN`/`MAC`/`IOS`/`AND`/`PWA`) geometric badge synthesis. |

---

## 3. Exact `Makefile` Wiring & Footprint Budget

### 3.1 `Makefile` Delta (Line 30 — `build/kira-compositor` ONLY)
Append these 4 strictly disjoint translation units to `build/kira-compositor` (line 30 of `Makefile`):
```make
src/compositor/kira_clip_damage.c \
src/compositor/kira_focus_vault.c \
src/compositor/kira_colorpipe.c \
src/compositor/kira_glass_budget.c
```
*(No changes to `build/kira-init`, `build/kira-run`, `build/kira-pkg`, `build/kira-ai`, or `build/kira-ctl`.)*

### 3.2 Binary Size & Section Impact (`make size` Projection)
| Metric | Current Verified Baseline | Wave 39 Team 2 Delta (4 Modules) | Projected Post-Wave 39 | Cap / Headroom |
| :--- | :---: | :---: | :---: | :---: |
| **Total 6-Binary Size** | `1,520,992 B` (`1.451 MiB`) | `+12,134 B` (`~11.85 KiB` `.text` + `~112 B` `.rodata`) | `~1,533,126 B` (`1.462 MiB`) | `4.000 MiB` (`2.538 MiB` free) |
| **Static `.bss` Added** | — | **`0 B`** | **`0 B` delta** | Strict `0 B` `.bss` policy |
| **Heap (`malloc`) Hot-Path** | — | **`0 B`** | **`0 B`** | Zero dynamic allocation |
| **Compiler Flags** | `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror` | Zero warnings, zero `libm` calls added | `0` warnings | Strict C11 compliance |

---

## 4. Pure-C11 `0 B` `.bss` Struct Contracts & Compile-Time Layout Proofs

All structs below are **100% caller-owned** (stack or arena-backed), free of implicit padding traps, and verified with `_Static_assert`.

### 4.1 `N137` — `include/kira_clip_damage.h` (`288 B` ctx, `0 B` `.bss`, `<= 3.8 KiB` `.text`)

```c
#ifndef KIRA_CLIP_DAMAGE_H
#define KIRA_CLIP_DAMAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_DAMAGE_MAX_RECTS   16U
#define KIRA_CLIP_FLAG_GLASS    (1U << 0) /* Surface carries blurred Liquid-Glass backdrop */
#define KIRA_CLIP_FLAG_OCCLUDED (1U << 1) /* Completely covered by opaque surface above */

typedef enum {
    KIRA_CLIP_EMPTY   = 0,
    KIRA_CLIP_TRIVIAL = 1, /* Full surface dirty; bypass scissor state */
    KIRA_CLIP_RECT    = 2, /* Single hardware scissor / blur bbox */
    KIRA_CLIP_BANDS   = 3  /* 2..16 disjoint/coalesced half-open rects */
} kira_clip_tier_t;

typedef struct {
    int32_t x1, y1, x2, y2; /* Half-open [x1,x2) x [y1,y2), binary-compatible with drm_mode_rect */
} kira_rect32_t;
_Static_assert(sizeof(kira_rect32_t) == 16U, "kira_rect32_t must be 16 B");

typedef struct {
    uint64_t      clip_gen;                     /* Monotonic uniqueness counter (GDI iUnique lesson) */
    kira_rect32_t bounds;                       /* Cached union bounding box */
    kira_rect32_t rects[KIRA_DAMAGE_MAX_RECTS]; /* Coalesced damage rects */
    uint32_t      area_px;                      /* Saturating sum of rect areas for 75% collapse */
    uint16_t      rect_count;                   /* 0..16 */
    uint8_t       tier;                         /* kira_clip_tier_t */
    uint8_t       flags;                        /* KIRA_CLIP_FLAG_* */
} kira_damage_clip_t;
_Static_assert(sizeof(kira_damage_clip_t) == 288U, "kira_damage_clip_t must be 288 B");

void kira_clip_reset(kira_damage_clip_t *clip, uint8_t flags);
int  kira_clip_add_rect(kira_damage_clip_t *clip, kira_rect32_t r, kira_rect32_t surface_bounds);
void kira_clip_expand_glass_blur(kira_damage_clip_t *clip, int32_t blur_radius_px, kira_rect32_t fb_bounds);
size_t kira_clip_export_drm_rects(const kira_damage_clip_t *clip, kira_rect32_t *out, size_t max_out);

#endif /* KIRA_CLIP_DAMAGE_H */
```

### 4.2 `N138` — `include/kira_focus_vault.h` (`64 B` ctx = 1 cache line, `0 B` `.bss`, `<= 4.2 KiB` `.text`)

> **Layout Fix vs Study 97 Draft:** Study 97 declared `_pad[2]` before `kira_focus_lease_t pending_lease` (which has 8-byte alignment), leaving 4 bytes of implicit compiler padding at offsets 36..39. Making `_pad[6]` explicit eliminates hidden padding and guarantees exact `64 B` layout across `-Wpadded` and all ABIs.

```c
#ifndef KIRA_FOCUS_VAULT_H
#define KIRA_FOCUS_VAULT_H

#include <stdbool.h>
#include <stdint.h>

#define KIRA_WAKE_KEY        (1U << 0)
#define KIRA_WAKE_PTR_MOTION (1U << 1)
#define KIRA_WAKE_PTR_BTN    (1U << 2)
#define KIRA_WAKE_RAW_HID    (1U << 3)
#define KIRA_WAKE_FRAME      (1U << 4)

#define KIRA_FOCUS_LEASE_MAX_TTL_NS 250000000ULL /* 250 ms hard monotonic cap */

typedef struct {
    uint64_t lease_token;       /* 64-bit CSPRNG token for xdg-activation-v1 handoff */
    uint64_t expires_ns;        /* CLOCK_MONOTONIC deadline (max +250 ms) */
    uint32_t issuer_pid;        /* PID holding active focus when minted */
    uint32_t target_surface_id; /* Scoped target surface (0 = any surface of issuer) */
} kira_focus_lease_t;
_Static_assert(sizeof(kira_focus_lease_t) == 24U, "kira_focus_lease_t must be 24 B");

typedef struct {
    uint64_t           focus_epoch;     /* Monotonic epoch bumped on focus change / lock / secure */
    uint32_t           focused_pid;     /* Current keyboard & raw-HID owner PID */
    uint32_t           focused_surface; /* Active wl_surface ID */
    uint32_t           wake_bits;       /* Coalesced KIRA_WAKE_* pending flags */
    int32_t            accum_dx_q8;     /* Coalesced 24.8 fixed-point pointer delta X */
    int32_t            accum_dy_q8;     /* Coalesced 24.8 fixed-point pointer delta Y */
    uint32_t           raw_hid_mask;    /* Allowed HID usage pages (zeroed on unfocus/lock/secure) */
    uint8_t            session_locked;  /* 1 = ext-session-lock-v1 active -> zero client input */
    uint8_t            secure_input;    /* 1 = password entry -> block all raw/IME taps */
    uint8_t            _pad[6];         /* Explicit 8-byte alignment before pending_lease */
    kira_focus_lease_t pending_lease;   /* Single bounded single-use activation lease */
} kira_input_broker_t;
_Static_assert(sizeof(kira_input_broker_t) == 64U, "kira_input_broker_t must fit 1 cache line (64 B)");

void kira_fv_init(kira_input_broker_t *b);
int  kira_fv_mint_lease(kira_input_broker_t *b, uint32_t caller_pid, uint32_t target_surface_id,
                        uint64_t csprng_token, uint64_t now_ns, uint64_t ttl_ns);
int  kira_fv_redeem_lease(kira_input_broker_t *b, uint32_t claimant_pid, uint32_t surface_id,
                          uint64_t token, uint64_t now_ns);
void kira_fv_set_session_lock(kira_input_broker_t *b, bool locked);
void kira_fv_set_secure_input(kira_input_broker_t *b, bool enabled);
int  kira_fv_grant_raw_hid(kira_input_broker_t *b, uint32_t pid, uint32_t usage_mask);
bool kira_fv_can_deliver_raw_hid(const kira_input_broker_t *b, uint32_t pid, uint32_t usage_bit);
void kira_fv_coalesce_ptr_delta(kira_input_broker_t *b, int32_t dx_q8, int32_t dy_q8);
uint32_t kira_fv_drain_wake_bits(kira_input_broker_t *b, int32_t *out_dx_q8, int32_t *out_dy_q8);

#endif /* KIRA_FOCUS_VAULT_H */
```

### 4.3 `N148` — `include/kira_colorpipe.h` (`64 B` ctx = 1 cache line, `0 B` `.bss`, `<= 4.0 KiB` `.text`)

> **Layout Fix vs Study 99 Draft:** Explicit `_pad[6]` in `kira_pw_buf_desc_t` (`32 B`) and `_reserved[5]` in `kira_colorpipe_ctx_t` (`64 B`) guarantee 1-cache-line alignment and zero hidden padding.

```c
#ifndef KIRA_COLORPIPE_H
#define KIRA_COLORPIPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    KIRA_ALPHA_PREMULT_ELECTRICAL = 0,
    KIRA_ALPHA_PREMULT_OPTICAL    = 1,
    KIRA_ALPHA_STRAIGHT           = 2,
    KIRA_ALPHA_MAX                = 3
} kira_alpha_mode_t;

typedef enum {
    KIRA_COEFF_INVALID   = 0,
    KIRA_COEFF_IDENTITY  = 1, /* H.273 CP 0  (RGB / Display-P3 RGB) */
    KIRA_COEFF_BT709     = 2, /* H.273 CP 1  (YCbCr) */
    KIRA_COEFF_FCC       = 3, /* H.273 CP 4  (YCbCr) */
    KIRA_COEFF_BT601     = 4, /* H.273 CP 5/6(YCbCr) */
    KIRA_COEFF_SMPTE240  = 5, /* H.273 CP 7  (YCbCr) */
    KIRA_COEFF_BT2020    = 6, /* H.273 CP 9  (YCbCr) */
    KIRA_COEFF_BT2020_CL = 7, /* H.273 CP 10 (YCbCr) */
    KIRA_COEFF_ICTCP     = 8, /* H.273 CP 14 (YCbCr) */
    KIRA_COEFF_MAX       = 9
} kira_color_coeff_t;

typedef enum {
    KIRA_RANGE_INVALID = 0,
    KIRA_RANGE_FULL    = 1,
    KIRA_RANGE_LIMITED = 2
} kira_color_range_t;

typedef enum {
    KIRA_CHROMA_NONE   = 0,
    KIRA_CHROMA_TYPE_0 = 1, /* H.273 0: COSITED_EVEN X, MIDPOINT Y */
    KIRA_CHROMA_TYPE_1 = 2, /* H.273 1: MIDPOINT X, MIDPOINT Y */
    KIRA_CHROMA_TYPE_2 = 3, /* H.273 2: COSITED_EVEN X, COSITED_EVEN Y */
    KIRA_CHROMA_TYPE_3 = 4, /* H.273 3: MIDPOINT X, COSITED_EVEN Y */
    KIRA_CHROMA_TYPE_4 = 5,
    KIRA_CHROMA_TYPE_5 = 6
} kira_chroma_loc_t;

typedef enum {
    KIRA_PIXFAM_RGB       = 0,
    KIRA_PIXFAM_YCBCR_444 = 1,
    KIRA_PIXFAM_YCBCR_422 = 2,
    KIRA_PIXFAM_YCBCR_420 = 3
} kira_pix_family_t;

typedef enum {
    KIRA_PATH_SHM_FALLBACK   = 0,
    KIRA_PATH_GL_DMA_IMPORT  = 1,
    KIRA_PATH_DIRECT_SCANOUT = 2
} kira_zc_path_t;

#define KIRA_WS_STATE_ACTIVE (1U << 0)
#define KIRA_WS_STATE_URGENT (1U << 1)
#define KIRA_WS_STATE_HIDDEN (1U << 2)

typedef enum {
    KIRA_BUDGET_SUSPENDED = 0,
    KIRA_BUDGET_THROTTLED = 1,
    KIRA_BUDGET_FULL      = 2
} kira_pool_budget_t;

#define KIRA_LL_CAP_FS_V1_V5          (1U << 0)
#define KIRA_LL_CAP_TCP_V4            (1U << 1)
#define KIRA_LL_CAP_SCOPE_ABSTRACT_V6 (1U << 2)
#define KIRA_LL_CAP_SCOPE_SIGNAL_V6   (1U << 3)
#define KIRA_LL_CAP_AUDIT_LOG_V7      (1U << 4)
#define KIRA_LL_CAP_TSYNC_V8          (1U << 5)

typedef enum {
    KIRA_CP_OK                  =  0,
    KIRA_CP_ERR_INVAL           = -1,
    KIRA_CP_ERR_UNSUPP_ALPHA    = -2,
    KIRA_CP_ERR_UNSUPP_COEFF    = -3,
    KIRA_CP_ERR_PIXFMT_MISMATCH = -4,
    KIRA_CP_ERR_INERT           = -5,
    KIRA_CP_ERR_CHROMA_INVALID  = -6,
    KIRA_CP_ERR_MT_UNSAFE_LL    = -7
} kira_cp_err_t;

typedef struct {
    uint64_t producer_dev_id;
    uint64_t consumer_dev_id;
    uint32_t pw_meta_features;    /* Bit 0: SPA_META_FEATURE_SYNC_TIMELINE_RELEASE */
    uint32_t pw_timeline_flags;   /* Bit 0: SPA_META_SYNC_TIMELINE_UNSCHEDULED_RELEASE */
    uint8_t  pix_family;          /* kira_pix_family_t */
    uint8_t  has_dmabuf_modifier; /* 1 if DRM/v4l2 modifier negotiated */
    uint8_t  _pad[6];
} kira_pw_buf_desc_t;
_Static_assert(sizeof(kira_pw_buf_desc_t) == 32U, "kira_pw_buf_desc_t must be 32 B");

typedef struct {
    uint8_t  alpha_mask;
    uint8_t  coeff_full_mask[2];
    uint8_t  coeff_lim_mask[2];
    uint8_t  color_caps_ready;
    uint8_t  surface_inert;
    uint8_t  _pad0;

    uint8_t  pend_alpha, pend_coeff, pend_range, pend_chroma;
    uint8_t  comm_alpha, comm_coeff, comm_range, comm_chroma;

    uint16_t ws_pend_active, ws_pend_urgent, ws_pend_hidden;
    uint16_t ws_comm_active, ws_comm_urgent, ws_comm_hidden;
    uint16_t ws_bound_mask, _pad1;

    int16_t  landlock_abi;
    uint16_t landlock_caps;
    uint32_t landlock_scoped_mask;
    uint32_t landlock_restrict_fl;
    uint32_t _reserved[5];
} kira_colorpipe_ctx_t;
_Static_assert(sizeof(kira_colorpipe_ctx_t) == 64U, "kira_colorpipe_ctx_t must fit 1 cache line (64 B)");

#endif /* KIRA_COLORPIPE_H */
```

### 4.4 `N151` — `include/kira_glass_budget.h` (`16 B` ctx, `0 B` `.bss`, `<= 3.8 KiB` `.text`)

> **IEC 61966-2-1 LUT Fix vs Study 99 Draft:** Study 99's blueprint noted that its inline `iec17` table needed exact monotonic knot regeneration before production compilation. Cross-verified against `include/kira_glass_guard.h` (`k_srgb_lin10k[256]`), the exact strictly monotonic 17-knot Q16 `.rodata` LUT for `c = 0, 16, 32, ..., 240, 255` is:
> ```c
> static const uint16_t k_iec17_q16[17] = {
>         0U,   341U,   944U,  1940U,
>      3362U,  5256U,  7668U, 10617U,
>     14149U, 18278U, 23036U, 28455U,
>     34544U, 41340U, 48850U, 57107U, 65535U
> };
> ```
> Every entry is strictly monotonic (`k_iec17_q16[i] < k_iec17_q16[i+1]`), `< 0.35%` max relative error, `34 B` `.rodata`, `0 B` `.bss`, zero `libm`.

```c
#ifndef KIRA_GLASS_BUDGET_H
#define KIRA_GLASS_BUDGET_H

#include <stdint.h>

typedef enum {
    KIRA_GLASS_LOD_0_SOLID   = 0, /* 0 blur passes: opaque/tinted scrim only */
    KIRA_GLASS_LOD_1_KAWASE1 = 1, /* 1-pass 1/4-res Dual Kawase */
    KIRA_GLASS_LOD_2_KAWASE2 = 2, /* 2-pass 1/2+1/4 Dual Kawase (default) */
    KIRA_GLASS_LOD_3_REFRACT = 3  /* 3-pass + specular Liquid-Glass edge refraction */
} kira_glass_lod_t;

typedef enum {
    KIRA_ECO_LNX = 0, /* Native Linux ELF / Flatpak */
    KIRA_ECO_WIN = 1, /* Windows .exe (Wine/Proton) */
    KIRA_ECO_MAC = 2, /* macOS .app */
    KIRA_ECO_IOS = 3, /* iOS .ipa */
    KIRA_ECO_AND = 4, /* Android .apk (Waydroid/ART) */
    KIRA_ECO_PWA = 5  /* Progressive Web App / TWA */
} kira_ecosystem_t;

#define KIRA_GB_FLAG_REDUCE_TRANSPARENCY (1U << 0)
#define KIRA_GB_FLAG_INCREASE_CONTRAST   (1U << 1)
#define KIRA_GB_FLAG_REDUCE_MOTION       (1U << 2)
#define KIRA_GB_FLAG_ON_BATTERY          (1U << 3)
#define KIRA_GB_FLAG_LOW_POWER_MODE      (1U << 4)
#define KIRA_GB_FLAG_AAA_STRICT          (1U << 5)

typedef struct {
    uint32_t target_frame_us; /* 16667 (60Hz) or 8333 (120Hz) */
    uint32_t ema_frame_us;    /* EWMA frame time: (3*ema + last + 2) >> 2 */
    uint16_t stable_frames;   /* Clean headroom counter (45 frames -> +1 LOD) */
    uint8_t  breach_streak;   /* Consecutive >=85% frames (2 -> -1 LOD) */
    uint8_t  current_lod;     /* kira_glass_lod_t */
    uint8_t  max_allowed_lod; /* Hardware/policy ceiling */
    uint8_t  flags;           /* KIRA_GB_FLAG_* */
    uint16_t _pad;
} kira_glass_budget_ctx_t;
_Static_assert(sizeof(kira_glass_budget_ctx_t) == 16U, "kira_glass_budget_ctx_t must be 16 B");

typedef struct {
    uint8_t lod;
    uint8_t kawase_passes;
    uint8_t downsample_shift;
    uint8_t enable_refraction;
    uint8_t clamped_alpha;      /* Guaranteed WCAG >= 4.5:1 (AA) / >= 7.0:1 (AAA) */
    uint8_t achieved_ratio_x10; /* e.g., 46 = 4.6:1 */
    uint8_t border_alpha;
    uint8_t reserved;
} kira_glass_surface_plan_t;
_Static_assert(sizeof(kira_glass_surface_plan_t) == 8U, "kira_glass_surface_plan_t must be 8 B");

typedef struct {
    uint8_t  visible;      /* 0=hidden (LNX at rest), 1=7px silhouette pip, 2=full pill */
    uint8_t  shape_id;     /* 0..5 distinct geometric silhouette (WCAG 1.4.1) */
    uint8_t  pill_alpha;   /* [0..255] */
    uint8_t  is_sandboxed; /* 0=LNX, 1=WIN/MAC/IOS/AND/PWA */
    uint32_t fg_rgb;       /* 0x00RRGGBB */
    uint32_t bg_rgb;       /* 0x00RRGGBB */
    char     tag[4];       /* "LNX","WIN","MAC","IOS","AND","PWA" */
} kira_eco_badge_spec_t;
_Static_assert(sizeof(kira_eco_badge_spec_t) == 16U, "kira_eco_badge_spec_t must be 16 B");

#endif /* KIRA_GLASS_BUDGET_H */
```

---

## 5. `src/compositor/kira_compositor.c` Live Integration Hooks

1. **Startup (pre-thread):** Call `kira_cp_probe_landlock()` + `kira_cp_validate_landlock_apply(&cp, 1)` before spawning any background worker thread; initialize caller-owned stack/session instances of `kira_damage_clip_t`, `kira_input_broker_t`, `kira_colorpipe_ctx_t`, and `kira_glass_budget_ctx_t` (`0 B` static `.bss`).
2. **Input Loop (`evdev` / `wl_seat`):** Route relative mouse deltas through `kira_fv_coalesce_ptr_delta()` and gate raw-HID / focus handoff via `kira_fv_can_deliver_raw_hid()` and `kira_fv_redeem_lease()`.
3. **Pre-Commit (`wl_surface.commit`):** Validate H.273 color representation and PipeWire 1.6 explicit-sync release safety via `kira_cp_commit_and_negotiate()`; collect dirty rects via `kira_clip_add_rect()` and expand `KIRA_CLIP_FLAG_GLASS` surfaces via `kira_clip_expand_glass_blur()`.
4. **Render & DRM Atomic Present:** Feed measured frame time into `kira_gb_tick_frame()`, query `kira_gb_plan_surface()` for `ksdf_fill_rrect_glass` pass count + WCAG scrim alpha, render compositor-owned badges via `kira_gb_resolve_badge()`, and export `kira_clip_export_drm_rects()` into `FB_DAMAGE_CLIPS`.

---

## 6. Deterministic Compositor QA Test Vectors (`tests/test_wave39_compositor.c`)

All vectors are 100% deterministic (zero wall-clock flakiness, injected monotonic `now_ns` and ABI query callbacks), compile under `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`, and verify `0 B` `.bss` via `nm`/`size` in `make qa`.

### 6.1 `N137 Kira-ClipDamage` Test Vectors (`6` Vectors)
1. **Empty & Trivial Fast-Path:** `kira_clip_reset(&c, 0)` -> `tier == KIRA_CLIP_EMPTY`, `rect_count == 0`, `clip_gen == 1`. Adding full surface `[0,0,1920,1080)` -> `tier == KIRA_CLIP_TRIVIAL`, `rect_count == 1`.
2. **Single Dirty Rect (`DC_RECT`):** Add `[100,200,140,220)` -> `tier == KIRA_CLIP_RECT`, `bounds == {100,200,140,220}`, `area_px == 800`.
3. **16-Rect Hard Overflow Collapse (DoS Guard):** Submit 17 disjoint `10x10` checkerboard rects across `1920x1080` -> on 17th insert, collapses deterministically in O(1) to `tier == KIRA_CLIP_RECT`, `rect_count == 1`, `bounds == exact union bbox`.
4. **75% Area Collapse Heuristic:** Submit 2 rects covering `80%` of their union bbox -> collapses to `KIRA_CLIP_RECT` (`rect_count == 1`).
5. **Liquid-Glass Blur Radius Expansion & Clamp:** `flags = KIRA_CLIP_FLAG_GLASS`, rect `[4,4,104,104)`, `blur_radius_px = 12`, `fb_bounds = [0,0,1920,1080)` -> clamped to `[0,0,116,116)` with zero negative underflow.
6. **DRM `FB_DAMAGE_CLIPS` Export:** `kira_clip_export_drm_rects(&c, out, 16)` returns exact `rect_count` with `x1 < x2 && y1 < y2` invariant on every rect.

### 6.2 `N138 Kira-FocusVault` Test Vectors (`6` Vectors)
1. **Focus-Steal Rejection (Unfocused Issuer):** `focused_pid = 1001`; PID `2002` calls `kira_fv_mint_lease()` -> returns `-EPERM`, `pending_lease.lease_token == 0`.
2. **Valid Single-Use Lease & Replay Block:** PID `1001` mints token `0xCAFEBABE12345678ULL` at `t = 1000 ms` with `ttl = 500 ms` (clamped to `250 ms` -> `expires_ns = 1250 ms`). PID `2002` redeems at `t = 1100 ms` -> succeeds (`focused_pid == 2002`, `focus_epoch++`); immediate replay of same token at `t = 1101 ms` -> returns `-ENOENT`.
3. **Monotonic TTL Expiry:** Mint at `t = 1000 ms`, redeem at `t = 1251 ms` -> returns `-ETIMEDOUT`, focus unchanged.
4. **Session Lock (`ext-session-lock-v1`) Fail-Closed Revocation:** Grant `raw_hid_mask = 0x03` to focused PID `1001`, then call `kira_fv_set_session_lock(&b, true)` -> `raw_hid_mask == 0`, `focus_epoch` incremented, `kira_fv_can_deliver_raw_hid(&b, 1001, 0x01) == false`.
5. **Secure Input (`EnableSecureEventInput`) Isolation:** `kira_fv_set_secure_input(&b, true)` -> zeroes `raw_hid_mask` and blocks raw-HID taps while preserving keyboard delivery solely to `focused_pid`.
6. **1000 Hz Pointer Delta Coalescing (Saturation-Safe):** 1,000 calls of `kira_fv_coalesce_ptr_delta(&b, 256, -128)` -> `wake_bits & KIRA_WAKE_PTR_MOTION`, single `kira_fv_drain_wake_bits()` returns `dx_q8 == 256000`, `dy_q8 == -128000`, and resets accumulators to `0`.

### 6.3 `N148 Kira-ColorPipe` Test Vectors (`6` Vectors)
1. **Wayland `pixel_format=3` Disconnect Prevention:** Stage `KIRA_COEFF_BT709` + `KIRA_RANGE_LIMITED`, commit with `KIRA_PIXFAM_RGB` -> returns `KIRA_CP_ERR_PIXFMT_MISMATCH` without mutating committed state.
2. **4:2:0 Chroma Location Guard:** Stage `KIRA_CHROMA_TYPE_0`, commit with `KIRA_PIXFAM_YCBCR_444` -> returns `KIRA_CP_ERR_PIXFMT_MISMATCH`.
3. **Zero-Copy Direct Scanout (PipeWire 1.6 Verified):** `YCBCR_420` + `BT2020` + `LIMITED` + `CHROMA_TYPE_0` + `producer_dev_id == consumer_dev_id == 0xE280` + `has_dmabuf_modifier = 1` + `SYNC_RELEASE` set & `UNSCHEDULED_RELEASE` cleared -> `KIRA_PATH_DIRECT_SCANOUT`.
4. **Legacy PipeWire Consumer Deadlock Prevention:** Same as #3 but `UNSCHEDULED_RELEASE` still set -> degrades safely to `KIRA_PATH_GL_DMA_IMPORT`.
5. **Atomic `ext-workspace-v1` Hidden VRAM Throttle:** Stage `KIRA_WS_STATE_HIDDEN` on bound slot `0` (before `done` -> still `KIRA_BUDGET_FULL`); call `kira_cp_ws_commit_done()` -> `kira_cp_ws_budget() == KIRA_BUDGET_SUSPENDED` and commit forces `KIRA_PATH_SHM_FALLBACK`.
6. **Landlock ABI v6 vs v8 Pre-Thread Safety:** Mock `abi_query_fn() -> 6` with `want_audit_log = true` -> strips `LOG_NEW_EXEC_ON`, keeps `SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL`, and `kira_cp_validate_landlock_apply(&ctx, 2)` returns `KIRA_CP_ERR_MT_UNSAFE_LL`; mock `abi = 8` with `want_tsync = true` -> `live_thread_count = 4` returns `KIRA_CP_OK`.

### 6.4 `N151 Kira-GlassBudget` Test Vectors (`7` Vectors)
1. **IEC 61966-2-1 LUT Monotonicity & Endpoints:** Assert `kira_gb_rgb_luminance_q16(0x000000) == 0`, `kira_gb_rgb_luminance_q16(0xFFFFFF) == 65535`, and strict monotonicity across all `0..255` grayscale steps.
2. **Asymmetric Hysteresis (Anti-Strobing):** Init `target_frame_us = 16667`, `max_hw_lod = 3` (`LOD_3`). Feed 1 hard miss (`18000 us > 105%`) -> drops immediately to `LOD_2`. Feed 44 clean frames (`8000 us < 62%`) -> stays `LOD_2`. On 45th clean frame -> steps up to `LOD_3`.
3. **Battery & Layer-Stack Cap:** Set `KIRA_GB_FLAG_ON_BATTERY` or pass `active_glass_layers = 4` -> caps `current_lod <= KIRA_GLASS_LOD_1_KAWASE1`.
4. **Accessibility Hard Override:** Set `KIRA_GB_FLAG_REDUCE_TRANSPARENCY` -> forces `LOD_0_SOLID`, `clamped_alpha >= 248`, `enable_refraction == 0`.
5. **Closed-Loop WCAG 2.2 AA Over Blinding White (`#FFFFFF`) Backdrop:** Light text `0xFFFFFF` on dark scrim `0x10141A` with `base_alpha = 90`, `bg_lum_max_q16 = 65535` (white webpage) -> `kira_gb_plan_surface()` boosts `clamped_alpha` so `achieved_ratio_x10 >= 46` (guarantees `>= 4.5:1`, defeating iOS 26 Liquid Glass `1.5:1` regression).
6. **WCAG 2.2 AAA Strict Mode:** Set `KIRA_GB_FLAG_AAA_STRICT` -> `achieved_ratio_x10 >= 70`.
7. **Unforgeable 6-Ecosystem Progressive Disclosure:**
   - `KIRA_ECO_LNX` at rest (`focused=0, collision=0`) -> `visible == 0`, `is_sandboxed == 0`, `tag == "LNX"`.
   - `KIRA_ECO_WIN` at rest -> `visible == 1` (micro-pip), `shape_id == 1`, `is_sandboxed == 1`, `tag == "WIN"`.
   - `KIRA_ECO_AND` on hover or name collision -> `visible == 2` (full pill), `shape_id == 4`, `tag == "AND"`, internal pill contrast `>= 7.0:1`.


---

## Section S3: Team 3 — macOS/iOS First-Class Runtime Synthesis (`N142`–`N147`)

# KiraOS v0.1.0-alpha — Wave 39 Research-to-Code Synthesis RFC (Subagent S3: Team 3 macOS & iOS First-Class Runtime)

**Date:** 2026-12-12  
**Author:** Subagent S3 (Team 3 — macOS & iOS First-Class Runtime Synthesis)  
**Target Branch / Build:** `KiraOS v0.1.0-alpha` (`-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero`, `0` warnings, `<= 4.000 MiB` 6-binary cap; current baseline `1.451 MiB`)  
**Source Specification:** `docs/research/98_WAVE38_MACOS_IOS_FIRSTCLASS_DEEP_QNA.md`  
**ID Reconciliation Note:** In Study 98's canonical scoreboard, the four `BUILD_NOW` macOS/iOS inventions are **`N143 Kira-TrieBind` (87/100)**, **`N144 Kira-MeshICB` (87/100)**, **`N145 Kira-ProvGate` (87/100)**, and **`N146 Kira-SceneFSM` (86/100)** (`N142 Kira-MachGuard` and `N147 Kira-LockdownProfile` are `BUILD_NEXT`). All four `BUILD_NOW` modules are specified below for Wave 39 under `src/runtime/apple/`.

---

## 1. Anti-Duplication Audit Against Existing `src/runtime/apple/` Modules

Inspected existing implementations to guarantee **0% symbol, struct, or responsibility duplication**:

| Existing File | Verified Scope (Lines 1–160 Audited) | Wave 39 New Module | Strictly Non-Overlapping Responsibility |
| :--- | :--- | :--- | :--- |
| `src/runtime/apple/kira_dyld_cache.c` | `dyld_v1` shared cache header magic (`x86_64`/`x86_64h`/`arm64`/`arm64e`), mapping table overlap/W^X checks (`kira_dyld_parse_header`), and linear image-path lookup (`kira_dyld_find_image`). | **`src/runtime/apple/kira_trie_bind.c`** (`include/kira_trie_bind.h`) | Iterative, bounds-checked `LC_DYLD_EXPORTS_TRIE` ULEB128 lookup & non-recursive validator (closes `OE1105704294054`), lock-free per-slot seqlock ObjC selector dispatch cache, and `method_t::small` (`0x80000000` / `0x40000000`) PC-relative decoder. |
| `src/runtime/apple/kira_metal_vk.c` + `kira_argbuf_vk.c` | `MTLB` shader library header + `"NAME"`/`"TYPE"`/`"HASH"`/`"ENDT"` function-list parser (`kira_metal_mtlb_parse`) and ArgumentBuffer descriptor alignment/layout (`kira_argbuf_vk.c`). | **`src/runtime/apple/kira_mesh_icb.c`** (`include/kira_mesh_icb.h`) | Metal 3/4 `MTLIndirectCommandBuffer` (ICB) + `drawMeshThreadgroups`/`drawMeshThreads` command validator, Vulkan `VK_EXT_device_generated_commands` VUID-11090..11145 token verifier, preprocess VRAM quota tiler, and deterministic fallback planner. |
| `src/runtime/apple/kira_ipa.c` | ZIP EOCD + Central Directory scanner (`kira_ipa_scan_buffer`), path-traversal guard (`kira_ipa_is_safe_entry`), and `Payload/<App>.app/` entry classifier. | **`src/runtime/apple/kira_prov_gate.c`** (`include/kira_prov_gate.h`) | Fail-closed `security.kira.prov` 112 B signed provenance xattr + `FS_IOC_MEASURE_VERITY` + RFC 8032 Ed25519 execution gate (reuses `include/kira_ed25519.h` `kira_ed25519_verify()`, zero crypto duplication). |
| `src/runtime/apple/kira_ios_uikit_bridge.c` | `CAMetalLayer` dmabuf/stride/FourCC surface validation (`kira_cametal_validate_surface`) and `UITouch` Q16.16 -> Wayland fixed24.8 translation (`kira_uikit_translate_touch`). | **`src/runtime/apple/kira_scene_fsm.c`** (`include/kira_scene_fsm.h`) | ARM64 `16 KiB` (`0x4000`) Mach-O segment & `LC_CODE_SIGNATURE` (`CS_SuperBlob` / `CSSLOT_DER_ENTITLEMENTS` slot 7) verifier, iterative ASN.1 DER entitlement capability intersection, 6-state `UIScene`/`FBSScene` lifecycle FSM, and iOS 26 `BGContinuedProcessingTask` + `0xDEAD10CC` freeze guard. |

---

## 2. Footprint & Section Budget Summary (Wave 39 Apple Runtime)

All four modules are **100% clean-room C11**, **zero heap allocation (`malloc`/`calloc` forbidden)**, **strictly `0 B` `.bss`** (no mutable file-scope or function-static globals), and compile cleanly under `Makefile`'s `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -ffunction-sections -fdata-sections`.

| Module (`src/runtime/apple/` + `include/`) | Study 98 ID | `.bss` | `.rodata` Est. | `.text` Budget (`-O2` / `-Os`) | Wired Binaries |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `kira_trie_bind.c` / `kira_trie_bind.h` | `N143` | **`0 B`** | `<= 64 B` | `~2.82 KiB` (cap `<= 4.5 KiB`) | `kira-run`, `kira-ctl` |
| `kira_mesh_icb.c` / `kira_mesh_icb.h` | `N144` | **`0 B`** | `<= 64 B` | `~2.40 KiB` (cap `<= 4.5 KiB`) | `kira-run`, `kira-ctl` |
| `kira_prov_gate.c` / `kira_prov_gate.h` | `N145` | **`0 B`** | `<= 48 B` | `~1.95 KiB` (cap `<= 4.0 KiB`) | `kira-run`, `kira-pkg`, `kira-ctl` |
| `kira_scene_fsm.c` / `kira_scene_fsm.h` | `N146` | **`0 B`** | `<= 256 B` | `~3.48 KiB` (cap `<= 4.5 KiB`) | `kira-run`, `kira-compositor`, `kira-ctl` |
| **Total Wave 39 Apple Runtime Delta** | **4 modules** | **`0 B`** | **`<= 432 B`** | **`~10.65 KiB` (cap `<= 17.5 KiB`)** | `+0.010 MiB` (`1.461 MiB / 4.000 MiB`) |

---

## 3. Module Specifications (Clean-Room C11 Structs, Hardening Fixes & APIs)

### 3.1 `src/runtime/apple/kira_trie_bind.c` (`N143 Kira-TrieBind`)

**Purpose:** Bounded iterative `LC_DYLD_EXPORTS_TRIE` parser/validator, lock-free seqlock ObjC selector dispatch cache, and `method_t::small` PC-relative resolver.  
**Wave 39 Refinement over Study 98:** Replace Study 98's push-all-children validator stack (`work_off[64]`, which could false-reject valid wide tries with `> 64` siblings at one node) with a **16-byte sibling-cursor frame** (`ktb_walk_frame_t`, 64 frames = `1024 B` stack), supporting up to `255` children per node at depth `<= 64` while preserving the `KTB_MAX_STEPS = 4096` global DAG-DoS cap and closing Apple `OE1105704294054` (8-byte cyclic trie) and `ExportsTrie::hasEntry()` inner-loop OOB reads.

#### Exact C11 Structs (`include/kira_trie_bind.h` — `0 B` `.bss`)
```c
#define KTB_EXPORT_KIND_MASK         0x03U
#define KTB_EXPORT_KIND_REGULAR      0x00U
#define KTB_EXPORT_KIND_THREAD_LOCAL 0x01U
#define KTB_EXPORT_KIND_ABSOLUTE     0x02U
#define KTB_EXPORT_WEAK_DEF          0x04U
#define KTB_EXPORT_REEXPORT          0x08U
#define KTB_EXPORT_STUB_AND_RESOLVER 0x10U
#define KTB_EXPORT_FUNC_VARIANT      0x20U

#define KTB_MAX_DEPTH                64U
#define KTB_MAX_STEPS                4096U
#define KTB_MAX_SYM_LEN              1024U
#define KTB_MAX_PROBE                16U
#define KTB_SMALL_METH_FLAG          0x80000000U
#define KTB_DIRECT_SEL_FLAG          0x40000000U

typedef enum {
    KTB_OK                =  0,
    KTB_ERR_NOT_FOUND     = -1,
    KTB_ERR_INVALID_ARG   = -2,
    KTB_ERR_TRUNCATED     = -3,
    KTB_ERR_ULEB_OVERFLOW = -4,
    KTB_ERR_CYCLE         = -5,
    KTB_ERR_EMPTY_EDGE    = -6,
    KTB_ERR_DEPTH_LIMIT   = -7,
    KTB_ERR_STEP_LIMIT    = -8,
    KTB_ERR_BAD_FLAGS     = -9,
    KTB_ERR_BOUNDS        = -10
} ktb_status_t;

typedef struct {
    uint64_t    flags;
    uint64_t    value;          /* image offset / abs addr / dylib ordinal */
    uint64_t    extra;          /* resolver offset or function-variant index */
    const char *reexport_name;  /* points into trie buffer or original symbol */
} ktb_export_t;                 /* 32 B on LP64 */

typedef struct {
    _Atomic uint32_t seq;       /* even = stable, odd = writer active */
    uint32_t         epoch;     /* O(1) cache flush generation */
    uint64_t         cls_addr;  /* canonical masked Class pointer */
    uint64_t         sel_addr;  /* uniqued SEL pointer */
    uintptr_t        imp;       /* resolved IMP pointer */
} ktb_sel_slot_t;               /* 32 B on LP64 */

typedef struct {
    ktb_sel_slot_t  *slots;     /* caller-owned power-of-two array */
    uint32_t         mask;      /* capacity - 1 */
    _Atomic uint32_t epoch;     /* monotonic invalidation epoch */
} ktb_sel_cache_t;              /* 16 B on LP64 */

typedef struct {
    int32_t name_off;
    int32_t types_off;
    int32_t imp_off;
} ktb_small_method_t;           /* 12 B */

_Static_assert(sizeof(ktb_sel_slot_t)     == 32, "ktb_sel_slot_t must be 32 B");
_Static_assert(sizeof(ktb_small_method_t) == 12, "ktb_small_method_t must be 12 B");
```

#### Public Functions & Selftest
- `ktb_status_t ktb_read_uleb128(const uint8_t **pp, const uint8_t *end, uint64_t *out);`
- `ktb_status_t ktb_trie_lookup(const uint8_t *trie, size_t trie_len, const char *symbol, ktb_export_t *out);`
- `ktb_status_t ktb_trie_validate(const uint8_t *trie, size_t trie_len, uint32_t *out_symbol_count);`
- `void ktb_sel_cache_init(ktb_sel_cache_t *c, ktb_sel_slot_t *buf, uint32_t cap_pow2);`
- `void ktb_sel_cache_invalidate(ktb_sel_cache_t *c);`
- `uintptr_t ktb_sel_cache_lookup(const ktb_sel_cache_t *c, uint64_t cls_addr, uint64_t sel_addr);`
- `bool ktb_sel_cache_insert(ktb_sel_cache_t *c, uint64_t cls_addr, uint64_t sel_addr, uintptr_t imp);`
- `ktb_status_t ktb_resolve_small_method(const uint8_t *img_start, const uint8_t *img_end, const ktb_small_method_t *m, uint32_t list_flags, const char **out_sel_name, uintptr_t *out_imp);`
- `int kira_trie_bind_selftest(void);` (verifies valid lookup, `REEXPORT`/`STUB_AND_RESOLVER`/`FUNC_VARIANT`, rejects 8-byte `OE1105704294054` cycle, unterminated edge OOB, >10-byte ULEB128 overflow, seqlock insert/lookup/invalidate, and `method_t::small` direct vs. indirect selector resolution).

---

### 3.2 `src/runtime/apple/kira_mesh_icb.c` (`N144 Kira-MeshICB`)

**Purpose:** Metal 3/4 `MTLIndirectCommandBuffer` + Mesh Shader command validator, Vulkan `VK_EXT_device_generated_commands` VUID-11090..11145 layout checker, preprocess VRAM quota tiler, and deterministic fallback planner (`VK_DGC` -> tiled `VK_DGC` -> `VK_MESH_INDIRECT_CNT` -> `VK_COMPUTE_FALLBACK` -> `VK_HOST_REPLAY`).  
**Wave 39 Hardening Fix over Study 98:** Guard `mesh_inv = mesh_tg[0] * mesh_tg[1] * mesh_tg[2]` with `mul_u64_checked()` (Study 98 used raw `uint64_t` multiplication which could wrap on `3 x 0xFFFFFFFF` inputs) and validate `caps->max_exec_set_pipelines > 0` before checking `exec_set_index`.

#### Exact C11 Structs (`include/kira_mesh_icb.h` — `0 B` `.bss`)
```c
#define KIRA_CAP_HAS_DGC            (1u << 0)
#define KIRA_CAP_HAS_MESH_SHADER    (1u << 1)
#define KIRA_CAP_HAS_DGC_MESH_TOKEN (1u << 2)
#define KIRA_CAP_HAS_INDIRECT_COUNT (1u << 3)

typedef enum {
    KIRA_ICB_CMD_NOP               = 0u,
    KIRA_ICB_CMD_DRAW_MESH_TG      = 1u,
    KIRA_ICB_CMD_DRAW_MESH_THREADS = 2u,
    KIRA_ICB_CMD_DRAW_INDEXED      = 3u,
    KIRA_ICB_CMD_DRAW_PRIMITIVES   = 4u
} kira_icb_cmd_kind_t;

typedef enum {
    KIRA_DISPATCH_REJECT               = 0u,
    KIRA_DISPATCH_VK_DGC               = 1u,
    KIRA_DISPATCH_VK_MESH_INDIRECT_CNT = 2u,
    KIRA_DISPATCH_VK_COMPUTE_FALLBACK  = 3u,
    KIRA_DISPATCH_VK_HOST_REPLAY       = 4u
} kira_dispatch_mode_t;

typedef struct {
    uint32_t max_task_wg_count[3];
    uint32_t max_task_wg_total;
    uint32_t max_task_payload_bytes;  /* 16384 on RADV/ANV */
    uint32_t max_mesh_out_verts;      /* 256 on RADV/ANV */
    uint32_t max_mesh_out_prims;      /* 256 on RADV/ANV */
    uint32_t max_mesh_invocations;    /* 256 on RADV/ANV */
    uint32_t max_dgc_sequences;
    uint32_t max_dgc_tokens;
    uint32_t max_dgc_stride;
    uint32_t max_exec_set_pipelines;
    uint32_t max_preprocess_bytes;    /* KiraOS VRAM DoS cap (e.g. 32 MiB) */
    uint32_t max_total_wg_per_submit; /* KiraOS GPU hang/TDR budget */
    uint16_t flags;
    uint16_t _pad;
    uint32_t _reserved;
} kira_meshicb_caps_t;                /* 64 B */

typedef struct {
    uint32_t grid[3];
    uint32_t obj_tg[3];
    uint32_t mesh_tg[3];
    uint32_t exec_set_index;
    uint16_t payload_bytes;
    uint16_t mesh_out_verts;
    uint16_t mesh_out_prims;
    uint8_t  cmd_kind;
    uint8_t  layout_compat_id;
} kira_meshicb_cmd_t;                 /* 48 B */

typedef struct {
    uint32_t token_type; /* 0=EXEC_SET, 1=PUSH_CONST, 2=SEQ_IDX, 3=VB, 4=IB, 5=MESH_ACT, 6=DRAW_ACT */
    uint32_t offset;
    uint32_t size_bytes;
    uint32_t binding_unit;
} kira_dgc_token_desc_t;              /* 16 B */

typedef struct {
    uint32_t dispatch_mode;
    uint32_t status_flags;
    uint32_t valid_cmd_count;
    uint32_t rejected_cmd_index;
    uint32_t tile_seq_count;
    uint32_t tile_count;
    uint64_t total_workgroups;
    uint64_t est_preprocess_bytes;
    uint32_t dominant_cmd_kind;
    uint32_t bucket_count;
    uint32_t needs_thread_guard_pc;
    uint32_t _reserved;
} kira_meshicb_plan_t;                /* 64 B */

_Static_assert(sizeof(kira_meshicb_caps_t)   == 64, "kira_meshicb_caps_t must be 64 B");
_Static_assert(sizeof(kira_meshicb_cmd_t)    == 48, "kira_meshicb_cmd_t must be 48 B");
_Static_assert(sizeof(kira_dgc_token_desc_t) == 16, "kira_dgc_token_desc_t must be 16 B");
_Static_assert(sizeof(kira_meshicb_plan_t)   == 64, "kira_meshicb_plan_t must be 64 B");
```

#### Public Functions & Selftest
- `uint32_t kira_meshicb_validate_tokens(const kira_meshicb_caps_t *caps, const kira_dgc_token_desc_t *tokens, uint32_t token_count, uint32_t indirect_stride, uint32_t is_mesh_layout);`
- `uint32_t kira_meshicb_plan_dispatch(const kira_meshicb_caps_t *caps, const kira_meshicb_cmd_t *cmds, uint32_t cmd_count, uint32_t queried_preprocess_bytes, kira_meshicb_plan_t *out_plan);`
- `int kira_mesh_icb_selftest(void);` (verifies VUID-11139/11100/11096/11103 rejections, overflow-safe `drawMeshThreads` ceiling division + push-constant guard flag, preprocess quota tiling vs. `INDIRECT_CNT` downgrade, compute fallback when `payload_bytes > 16384`, and TDR workgroup rejection).

---

### 3.3 `src/runtime/apple/kira_prov_gate.c` (`N145 Kira-ProvGate`)

**Purpose:** Fail-closed, `fanotify`-free provenance & quarantine extended-attribute state machine binding `security.kira.prov` (112 B) to `FS_IOC_MEASURE_VERITY` SHA-256 and RFC 8032 Ed25519 signatures.  
**Wave 39 Reconciliation over Study 98:**
1. Reconcile Study 98's `58` vs. `54` transcript byte comment: `KIRA_PROV_TRANSCRIPT_LEN = 54u` exact (`"KiraProvV1"(10) || version(1) || state(1) || flags(2) || policy_epoch(4) || origin_id(4) || fsverity_sha256(32)`), matching the exact **112-byte** xattr (`16 B` header + `32 B` `fsverity_sha256` + `64 B` `ed25519_sig`).
2. Wire default verification directly to existing `kira_ed25519_verify()` (`include/kira_ed25519.h`) when `pol->verify_ed25519 == NULL` (saving ~4 KiB of duplicate crypto `.text`), while keeping the function-pointer override for test isolation.
3. Expose `kira_provgate_verify_record()` (pure memory verifier taking `raw[112]`, `measured_sha256[32]`, and `pol`) alongside `kira_provgate_check_fd()` so `--selftest` and `kira-ctl apple-audit` can verify signed records on `tmpfs` (where `FS_IOC_MEASURE_VERITY` returns `ENOTTY`) while `kira_provgate_check_fd()` remains strictly fail-closed on real execution.

#### Exact C11 Structs (`include/kira_prov_gate.h` — `0 B` `.bss`)
```c
#define KIRA_PROV_XATTR_NAME     "security.kira.prov"
#define KIRA_PROV_MAGIC          0x5652504Bu /* "KPRV" LE */
#define KIRA_PROV_VERSION        1u
#define KIRA_PROV_RECORD_SIZE    112u        /* 16 B hdr + 32 B sha256 + 64 B sig */
#define KIRA_PROV_TRANSCRIPT_LEN 54u
#define KIRA_PROV_SHA256_LEN     32u
#define KIRA_PROV_ED25519_PK_LEN 32u
#define KIRA_PROV_ED25519_SIG_LEN 64u

typedef enum {
    KIRA_PROV_REVOKED      = 0u,
    KIRA_PROV_QUARANTINED  = 1u,
    KIRA_PROV_DEV_LOCAL    = 2u,
    KIRA_PROV_PKG_VERIFIED = 3u,
    KIRA_PROV_SEALED_SYS   = 4u
} kira_prov_state_t;

typedef enum {
    KIRA_PROV_FLAG_NONE        = 0x0000u,
    KIRA_PROV_FLAG_INTERPRETER = 0x0001u,
    KIRA_PROV_FLAG_SANDBOX_REQ = 0x0002u
} kira_prov_flags_t;

typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  state;
    uint16_t flags;
    uint32_t policy_epoch;
    uint32_t origin_id;
    uint8_t  fsverity_sha256[KIRA_PROV_SHA256_LEN];
    uint8_t  ed25519_sig[KIRA_PROV_ED25519_SIG_LEN];
} kira_prov_record_t; /* 112 B */

typedef bool (*kira_prov_verify_fn)(const uint8_t sig[KIRA_PROV_ED25519_SIG_LEN],
                                    const uint8_t *msg, size_t msg_len,
                                    const uint8_t pk[KIRA_PROV_ED25519_PK_LEN]);

typedef struct {
    uint32_t            min_policy_epoch;
    bool                allow_dev_local;
    bool                require_sandbox_for_dev;
    uint8_t             sys_root_pk[KIRA_PROV_ED25519_PK_LEN];
    uint8_t             pkg_root_pk[KIRA_PROV_ED25519_PK_LEN];
    uint8_t             dev_local_pk[KIRA_PROV_ED25519_PK_LEN];
    kira_prov_verify_fn verify_ed25519; /* NULL => uses kira_ed25519_verify() */
} kira_prov_policy_t;

typedef struct {
    int32_t  err_code;  /* 0 = ALLOW, negative errno = DENY */
    uint8_t  state;
    uint8_t  _pad;
    uint16_t flags;
    uint32_t origin_id;
} kira_prov_verdict_t;  /* 12 B */

_Static_assert(sizeof(kira_prov_record_t)  == 112, "kira_prov_record_t must be 112 B");
_Static_assert(sizeof(kira_prov_verdict_t) == 12,  "kira_prov_verdict_t must be 12 B");
```

#### Public Functions & Selftest
- `int kira_provgate_build_transcript(const kira_prov_record_t *rec, const uint8_t fv_sha256[32], uint8_t out_msg[KIRA_PROV_TRANSCRIPT_LEN]);`
- `kira_prov_verdict_t kira_provgate_verify_record(const uint8_t raw[KIRA_PROV_RECORD_SIZE], const uint8_t measured_sha256[KIRA_PROV_SHA256_LEN], const kira_prov_policy_t *pol);`
- `kira_prov_verdict_t kira_provgate_check_fd(int fd, const kira_prov_policy_t *pol);`
- `int kira_prov_gate_selftest(void);` (uses `kira_ed25519_derive_public` + `kira_ed25519_sign` on a stack seed to test `SEALED_SYS` ALLOW, `PKG_VERIFIED` ALLOW, `DEV_LOCAL` sandbox-flag injection, `QUARANTINED` `-EPERM`, `REVOKED` `-EKEYREVOKED`, epoch rollback `-EKEYREVOKED`, 1-bit digest tamper `-EKEYREJECTED`, and `check_fd(-1)` fail-closed `-EINVAL`).

---

### 3.4 `src/runtime/apple/kira_scene_fsm.c` (`N146 Kira-SceneFSM`)

**Purpose:** Unified iOS `16 KiB` (`0x4000`) ARM64 Mach-O segment & `LC_CODE_SIGNATURE` (`CS_SuperBlob` / `CSSLOT_DER_ENTITLEMENTS` slot 7) verifier, iterative ASN.1 DER entitlement capability intersection (`binary_caps & profile_caps & host_policy`), 6-state `UIScene`/`FBSScene` lifecycle FSM with snapshot fence, `0xDEAD10CC` file-lock freeze guard, and iOS 26 `BGContinuedProcessingTask` `.gpu`/progress-stall watchdog.

#### Exact C11 Structs (`include/kira_scene_fsm.h` — `0 B` `.bss`)
```c
#define KIRA_IOS_PAGE_SIZE          16384u
#define KIRA_IOS_PAGE_MASK          0x3FFFu
#define KIRA_MAX_SCENES             8u
#define KIRA_MAX_BG_ASSERTIONS      8u
#define KIRA_DER_MAX_DEPTH          6u

#define KIRA_TERM_NONE              0x00000000u
#define KIRA_TERM_WATCHDOG          0x8BADF00Du
#define KIRA_TERM_FILE_LOCK         0xDEAD10CCu
#define KIRA_TERM_BG_TIMEOUT        0x2182BAD2u
#define KIRA_TERM_RESOURCE_EXCESS   0xD00D2BADu

typedef uint64_t kira_ios_cap_mask_t;
#define KIRA_CAP_MULTI_SCENE        (1ULL << 0)
#define KIRA_CAP_EXT_DISPLAY        (1ULL << 1)
#define KIRA_CAP_BG_AUDIO           (1ULL << 2)
#define KIRA_CAP_BG_FETCH           (1ULL << 3)
#define KIRA_CAP_BG_PROCESSING      (1ULL << 4)
#define KIRA_CAP_BG_GPU             (1ULL << 5)
#define KIRA_CAP_APP_GROUP          (1ULL << 6)
#define KIRA_CAP_KEYCHAIN_GROUP     (1ULL << 7)
#define KIRA_CAP_PUSH_NOTIF         (1ULL << 8)
#define KIRA_CAP_DEBUG_ATTACH       (1ULL << 9)
#define KIRA_CAP_JIT_UNSIGNED       (1ULL << 10)
#define KIRA_APPSTORE_DEFAULT_MASK  0x00000000000001FFULL

typedef struct {
    uint64_t image_vm_base;
    uint64_t image_vm_span;
    uint32_t cs_file_off;
    uint32_t cs_file_size;
    uint32_t ent_blob_off;
    uint32_t ent_blob_size;
    uint32_t ent_magic;            /* 0xFADE7172 (DER) or 0xFADE7171 (XML) */
    uint32_t exec_seg_flags;
    uint16_t seg_count;
    uint8_t  cd_page_shift;        /* 14 => 16 KiB */
    uint8_t  has_pagezero;
    uint8_t  has_data_const_ro;
    uint8_t  has_der_entitlements;
    uint8_t  status_code;
    uint8_t  _pad[17];
} kira_macho_verify_t;             /* 64 B */

typedef struct {
    kira_ios_cap_mask_t binary_caps;
    kira_ios_cap_mask_t profile_caps;
    kira_ios_cap_mask_t effective_caps;
    uint32_t            profile_expiry;
    uint16_t            parsed_keys;
    uint8_t             source_flags; /* bit0=DER, bit1=XML, bit2=Profile */
    uint8_t             _pad;
} kira_ent_caps_t;                    /* 32 B */

typedef struct {
    uint64_t deadline_ms;
    uint64_t last_progress_ms;
    uint32_t completed_units;
    uint32_t total_units;
    uint16_t assertion_id;
    uint8_t  kind;
    uint8_t  expiring;
    uint8_t  fail_if_busy;
    uint8_t  _pad[3];
} kira_bg_assertion_t;                /* 32 B */

typedef struct {
    uint64_t state_enter_ms;
    uint32_t scene_id;
    uint32_t fence_id;
    uint16_t width_px;
    uint16_t height_px;
    uint8_t  state;
    uint8_t  role;
    uint8_t  orientation;
    uint8_t  snapshot_valid;
    uint8_t  _pad[8];
} kira_scene_slot_t;                  /* 32 B */

typedef struct {
    kira_macho_verify_t macho;                              /* 64 B  */
    kira_ent_caps_t     caps;                               /* 32 B  */
    kira_scene_slot_t   scenes[KIRA_MAX_SCENES];            /* 256 B */
    kira_bg_assertion_t assertions[KIRA_MAX_BG_ASSERTIONS]; /* 256 B */
    uint32_t            next_fence_id;
    uint32_t            pending_term_code;
    uint32_t            sdk_version;
    uint16_t            active_scene_mask;
    uint16_t            active_assert_mask;
    uint8_t             cgroup_frozen;
    uint8_t             legacy_app_delegate_mode;
    uint8_t             held_shared_locks;
    uint8_t             _pad[13];
} kira_scene_fsm_t;                                         /* 640 B */

_Static_assert(sizeof(kira_macho_verify_t) == 64,  "kira_macho_verify_t must be 64 B");
_Static_assert(sizeof(kira_ent_caps_t)     == 32,  "kira_ent_caps_t must be 32 B");
_Static_assert(sizeof(kira_bg_assertion_t) == 32,  "kira_bg_assertion_t must be 32 B");
_Static_assert(sizeof(kira_scene_slot_t)   == 32,  "kira_scene_slot_t must be 32 B");
_Static_assert(sizeof(kira_scene_fsm_t)    == 640, "kira_scene_fsm_t must be 640 B");
```

#### Public Functions & Selftest
- `int kira_macho_verify_16k(const uint8_t *buf, size_t len, kira_macho_verify_t *out);`
- `int kira_ent_map_der(const uint8_t *der, size_t der_len, const uint8_t *prof_der, size_t prof_len, kira_ios_cap_mask_t host_policy, kira_ent_caps_t *out);`
- `int kira_scene_fsm_step(kira_scene_fsm_t *fsm, uint8_t slot, kira_scene_event_t evt, uint64_t now_ms, uint32_t *out_actions_mask);`
- `int kira_bg_assert_begin(kira_scene_fsm_t *fsm, kira_assert_kind_t kind, uint32_t total_units, bool fail_if_busy, uint64_t now_ms, uint16_t *out_id);`
- `int kira_bg_assert_progress(kira_scene_fsm_t *fsm, uint16_t id, uint32_t completed_units, uint64_t now_ms);`
- `int kira_bg_assert_end(kira_scene_fsm_t *fsm, uint16_t id);`
- `int kira_scene_fsm_selftest(void);` (verifies `0x4000` alignment acceptance & `0x1000` misalignment rejection, DER slot-7 precedence over XML slot-5, App Store default mask clearing `DEBUG_ATTACH`/`JIT_UNSIGNED`, `FG_ACTIVE -> FG_INACTIVE -> BG_SNAPSHOT_PENDING -> BG_RUNNING -> SUSPENDED`, `0xDEAD10CC` lock-held freeze rejection, and `BGContinuedProcessingTask` `.gpu` entitlement + stall timeout `0x2182BAD2`).

---

## 4. Wiring Plan: `Makefile`, `kira-run`, and `kira-ctl apple-audit`

### 4.1 `Makefile` Target Additions
- **`build/kira-run`**: Append `src/runtime/apple/kira_trie_bind.c src/runtime/apple/kira_mesh_icb.c src/runtime/apple/kira_prov_gate.c src/runtime/apple/kira_scene_fsm.c` (reuses already-linked `src/common/kira_ed25519.c`).
- **`build/kira-ctl`**: Append `src/runtime/apple/kira_trie_bind.c src/runtime/apple/kira_mesh_icb.c src/runtime/apple/kira_prov_gate.c src/runtime/apple/kira_scene_fsm.c` (reuses already-linked `src/common/kira_ed25519.c`).
- **`build/kira-pkg`**: Append `src/runtime/apple/kira_prov_gate.c` (for `kira-pkg` provenance admission & verification; `src/common/kira_ed25519.c` already linked).
- **`build/kira-compositor`**: Append `src/runtime/apple/kira_scene_fsm.c` (for `FBSScene` snapshot fence & `UIScene` lifecycle transitions).

### 4.2 `src/runtime/core/kira_run.c` Wiring
1. **Headers** (immediately after line 70 `#include "kira_dyld_cache.h"`):
   - `#include "kira_trie_bind.h"`
   - `#include "kira_mesh_icb.h"`
   - `#include "kira_prov_gate.h"`
   - `#include "kira_scene_fsm.h"`
2. **Execution Pipeline Hooks:**
   - **Mach-O / `.app` load path:** Call `kira_provgate_check_fd()` before `fexecve()`/`mmap()` when provenance policy is active; validate `LC_DYLD_EXPORTS_TRIE` via `ktb_trie_validate()` before symbol lookup via `ktb_trie_lookup()`; route Metal 3/4 ICB descriptors through `kira_meshicb_validate_tokens()` + `kira_meshicb_plan_dispatch()`.
   - **iOS `.ipa` load path:** After `kira_ipa_scan_buffer()` locates the ARM64 Mach-O slice, invoke `kira_macho_verify_16k()` + `kira_ent_map_der()` and initialize caller-owned `kira_scene_fsm_t` before handing off surface commits to `kira_ios_uikit_bridge.c`.
3. **`--selftest` Block** (right after line 7371 `rt34_rc` check):
   ```c
   int w39_tb_rc = kira_trie_bind_selftest();
   int w39_icb_rc = kira_mesh_icb_selftest();
   int w39_pg_rc = kira_prov_gate_selftest();
   int w39_sf_rc = kira_scene_fsm_selftest();
   int w39_apple_rc = (w39_tb_rc == 0 && w39_icb_rc == 0 &&
                       w39_pg_rc == 0 && w39_sf_rc == 0) ? 0 : -1;
   printf("[kira-run] RFC-W39-T3 Apple Runtime selftest (trie_bind=%d mesh_icb=%d prov_gate=%d scene_fsm=%d): %s (rc=%d)\n",
          w39_tb_rc, w39_icb_rc, w39_pg_rc, w39_sf_rc,
          w39_apple_rc == 0 ? "PASS" : "FAIL", w39_apple_rc);
   if (w39_apple_rc != 0) return 1;
   ```

### 4.3 `src/ctl/kira_ctl_main.c` (`kira-ctl apple-audit <path> [--json]`) Wiring
Extend `kira_apple_audit_t` (lines 4508–4513) and `kira_apple_audit_file()` (lines 4515–4625) in-place without breaking any existing JSON keys (`ok`, `path`, `kind`, `size_bytes`, `error`):
1. **Extended `kira_apple_audit_t` fields** (all zero-initialized, `0 B` `.bss`):
   - `bool macho_16k_checked; bool macho_16k_ok; uint8_t cd_page_shift; bool has_der_entitlements;` (populated via `kira_macho_verify_16k()` on `macho64` files `<= 4 MiB` bounded read).
   - `bool exports_trie_checked; int exports_trie_rc; uint32_t exports_sym_count;` (populated via `ktb_trie_validate()` if `LC_DYLD_EXPORTS_TRIE` `0x80000033` is present in `macho64`).
   - `int32_t prov_err; uint8_t prov_state;` (populated via `kira_provgate_check_fd(fd, &audit_pol)` on the already-open `O_RDONLY | O_NOFOLLOW` `fd` — reporting `"unverified"` / `"quarantined"` / `"pkg_verified"` / `"sealed_sys"`).
   - `bool mesh_icb_caps_ready;` (for `metallib`, runs a fast default RADV/ANV `kira_meshicb_validate_tokens()` sanity probe).
2. **`cmd_apple_audit()` JSON & Text Output:**
   - Append optional structured fields when checked: `"macho_16k_ok":true,"der_entitlements":true,"exports_trie_ok":true,"exports_symbols":42,"prov_state":"unverified"`.
   - Preserve 100% backward compatibility with existing `RFC-W33-T1 APPLE-AUDIT` selftest assertions (lines 5150–5195) and add a `RFC-W39-T3` selftest block verifying `kira_trie_bind_selftest()`, `kira_mesh_icb_selftest()`, `kira_prov_gate_selftest()`, and `kira_scene_fsm_selftest()`.

---

## 5. Verification Gates for Wave 39 Implementation

1. `make clean && make -j$(nproc)` -> **`0` warnings** under `-Wall -Wextra -Werror`.
2. `size build/kira-run build/kira-ctl` & `nm --size-sort` on all 4 `.o` files -> verify **`0 B` `.bss`** and each module `.text <= 4.5 KiB` (`kira_prov_gate.o <= 4.0 KiB`), total 6-binary size `<= 4.000 MiB`.
3. `./build/kira-run --selftest` and `./build/kira-ctl --selftest` -> **PASS** including all 4 new `RFC-W39-T3` selftests and `apple-audit --json`.
4. Dedicated adversarial unit tests (`tests/test_wave39_apple.c`): 8-byte `OE1105704294054` cyclic trie, truncated edge OOB, `0xFFFFFFFF` mesh grid overflow, 1-bit `fs-verity` digest flip, dual-slot XML-vs-DER entitlement spoofing, and `0xDEAD10CC` lock-held freeze refusal.


---

## Section S4: Team 3 — Android 16 KiB Page-Size Gate Synthesis (`N149 Kira-ART16Gate`)

> **Path Reconciliation Note:** Canonical Wave 39 placement is `include/kira_art16_gate.h` and `src/runtime/android/kira_art16_gate.c` (wired into `kira-run`).

# KiraOS v0.1.0-alpha — RFC Wave 39 Subagent S4 Design Specification
## Team 3: Android 16 KiB Page Gate & Cross-OS Runtime Synthesis (`N148 Kira-ART16Gate`)

- **Date**: 2026-12-12
- **Subagent**: S4 (Team 3 — Android 16KB & Cross-OS Runtime Synthesis)
- **Target Feature**: `#1` Ranked `N148 Kira-ART16Gate` (Wave 38 Score: 89/100)
- **Target Files**:
  - `src/runtime/android/kira_art16_gate.h`
  - `src/runtime/android/kira_art16_gate.c`
  - `tests/test_kira_art16_gate.c`
  - `Makefile` (`kira-run` + `src/runtime/android/` wiring)

> **Path-Resolution Note (Strict Read-Only Subagent Guardrail)**: Under the `view_file`/`write_to_file`-only rule (no `execute_bash`), the relative paths `docs/research/99_WAVE38_LINUX7_ANDROID_CHROMEOS_ALUMINIUM_QNA.md` and `Makefile` were not present under `/working_dir/c_41452765045dca3f`, `/home/spark/kiraos`, `/working_dir/kiraos`, or `/tmp/kiraos`. This specification provides the complete, drop-in clean-room C11 module, header, unit test suite, and Makefile integration patch; the parent orchestrator should verify exact `Makefile` variable names (e.g., `KIRA_RUN_SRCS` / `CFLAGS`) against the active repo root before applying.

---

## 1. Architectural Overview & Rationale (`N148 Kira-ART16Gate`)

Modern Linux 6.x/7.x kernels on ARM64 (`CONFIG_ARM64_16K_PAGES`) and Android 15/16+ (API 35/36+) require native shared libraries (`.so`) and uncompressed APK entries (`extractNativeLibs="false"`) to be **16 KiB (`16384`-byte) aligned** so Bionic's dynamic linker can `mmap()` ELF `PT_LOAD` segments directly from the APK file descriptor without `SIGBUS` or `dlopen()` failure.

`Kira-ART16Gate` is a zero-dependency, clean-room C11 pre-launch verifier wired into `kira-run` (`src/runtime/android/`). Before spawning an Android container/ART runtime instance, `kira-run` invokes `kira_art16_gate` to validate:
1. **ELF64 `PT_LOAD` alignment**: Every `PT_LOAD` segment has `p_align >= 16384`, power-of-two `p_align`, valid bounds, and 16 KiB page congruence `(p_offset & 0x3FFF) == (p_vaddr & 0x3FFF)`.
2. **APK ZIP uncompressed `.so` entry alignment**: Every uncompressed (`method == 0`, `STORED`) `lib/<abi>/*.so` entry in the APK starts at a 16 KiB boundary (`data_offset % 16384 == 0`), computed authoritatively from the **Local File Header** (`local_hdr_offset + 30 + lfh_fname_len + lfh_extra_len`, because `zipalign` pads the LFH extra field independently of the Central Directory extra field).
3. **End-to-end chained verification**: For every 64-bit ABI (`lib/arm64-v8a/`, `lib/x86_64/`, `lib/riscv64/`) stored `.so`, the verifier immediately validates its ELF64 program headers at `data_offset` without copying or extracting the binary.

### Non-Functional Budgets
| Metric | Target / Budget | Design Guarantee |
| :--- | :--- | :--- |
| `.bss` size | **0 B** | Zero file-scope mutable variables, zero static caches, zero global state. |
| `.data` size | **0 B** | No initialized writable globals. |
| `.text` delta | **~1.9–2.5 KiB** (`-O2`, x86_64 GCC 15) / **~1.5–1.9 KiB** (`-Os`) | Unified reader (`buf` or `fd` via `pread`) avoids duplicating ZIP/ELF parsing logic. |
| `.rodata` delta | **~0.2–0.4 KiB** | Compact status-name lookup table (optional/const). |
| Heap allocations | **0 B** | Pure stack-bounded buffers (`<= 4.5 KiB` peak stack frame in `fd` mode; `< 512 B` in `buf` mode). |
| Compiler / Hardening | GCC 15 `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -Wconversion -Wshadow -Wstrict-prototypes -fstack-protector-strong` | Overflow-safe subtraction bounds checks, unaligned-safe `memcpy` LE decoders, zero unsafe libc string APIs. |

---

## 2. Public Header: `src/runtime/android/kira_art16_gate.h`

```c
#ifndef KIRA_ART16_GATE_H
#define KIRA_ART16_GATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define KIRA_ART16_NODISCARD __attribute__((warn_unused_result))
#else
#define KIRA_ART16_NODISCARD
#endif

enum {
    KIRA_ART16_PAGE_SIZE       = 16384U,
    KIRA_ART16_PAGE_MASK       = 16383U,
    KIRA_ART16_MAX_PHNUM       = 1024U,
    KIRA_ART16_MAX_ZIP_ENTRIES = 65535U,
    KIRA_ART16_MAX_ENTRY_NAME  = 256U
};

/* Verification policy bitflags */
enum {
    KIRA_ART16_FLAG_DEFAULT              = 0U,
    KIRA_ART16_FLAG_STRICT_UNCOMPRESSED  = 1U << 0, /* Reject compressed lib/<abi>/*.so */
    KIRA_ART16_FLAG_ALLOW_EXEC           = 1U << 1, /* Allow ET_EXEC in addition to ET_DYN */
    KIRA_ART16_FLAG_CHECK_ALL_STORED_SO  = 1U << 2  /* Check ELF64 on all stored .so regardless of ABI dir */
};

typedef enum kira_art16_status {
    KIRA_ART16_OK = 0,
    KIRA_ART16_ERR_INVALID_ARG,
    KIRA_ART16_ERR_IO,
    KIRA_ART16_ERR_ELF_TRUNCATED,
    KIRA_ART16_ERR_ELF_BAD_MAGIC,
    KIRA_ART16_ERR_ELF_NOT_64LE,
    KIRA_ART16_ERR_ELF_BAD_TYPE,
    KIRA_ART16_ERR_ELF_BAD_PHDR,
    KIRA_ART16_ERR_ELF_NO_PT_LOAD,
    KIRA_ART16_ERR_ELF_ALIGN_NOT_POW2,
    KIRA_ART16_ERR_ELF_ALIGN_LT_16K,
    KIRA_ART16_ERR_ELF_CONGRUENCE,
    KIRA_ART16_ERR_ZIP_NO_EOCD,
    KIRA_ART16_ERR_ZIP_BAD_CD,
    KIRA_ART16_ERR_ZIP_BAD_LFH,
    KIRA_ART16_ERR_ZIP64_UNSUPPORTED,
    KIRA_ART16_ERR_ZIP_UNALIGNED_16K,
    KIRA_ART16_ERR_ZIP_COMPRESSED_SO
} kira_art16_status_t;

typedef struct kira_art16_elf_report {
    uint16_t e_machine;
    uint16_t pt_load_count;
    uint16_t failing_phdr_idx;
    uint16_t reserved;
    uint64_t min_p_align;
    uint64_t failing_p_align;
    uint64_t failing_p_offset;
    uint64_t failing_p_vaddr;
} kira_art16_elf_report_t;

typedef struct kira_art16_apk_report {
    uint32_t total_entries;
    uint32_t stored_so_count;
    uint32_t compressed_so_count;
    uint32_t elf64_checked_count;
    uint64_t failing_data_offset;
    kira_art16_elf_report_t failing_elf;
    char     failing_entry[KIRA_ART16_MAX_ENTRY_NAME];
} kira_art16_apk_report_t;

/* Verify an in-memory ELF64 binary for 16 KiB PT_LOAD alignment & congruence. */
KIRA_ART16_NODISCARD
kira_art16_status_t kira_art16_verify_elf64_buf(
    const uint8_t *buf,
    size_t len,
    uint32_t flags,
    kira_art16_elf_report_t *out_report);

/* Verify an in-memory APK (ZIP) buffer for 16 KiB stored .so alignment + ELF64 PT_LOAD. */
KIRA_ART16_NODISCARD
kira_art16_status_t kira_art16_verify_apk_buf(
    const uint8_t *buf,
    size_t len,
    uint32_t flags,
    kira_art16_apk_report_t *out_report);

/* Constant-memory POSIX pread() verifier for large on-disk APKs in kira-run. */
KIRA_ART16_NODISCARD
kira_art16_status_t kira_art16_verify_apk_fd(
    int fd,
    uint64_t file_size,
    uint32_t flags,
    kira_art16_apk_report_t *out_report);

/* Human-readable static status string (stored in .rodata, 0 B .bss). */
const char *kira_art16_status_str(kira_art16_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ART16_GATE_H */
```

---

## 3. Implementation: `src/runtime/android/kira_art16_gate.c`

```c
#define _POSIX_C_SOURCE 200809L

#include "kira_art16_gate.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

/* ELF64 constants (clean-room, zero <elf.h> portability drift) */
enum {
    ELF_HDR_SIZE     = 64U,
    ELF_PHDR_SIZE    = 56U,
    ELF_CLASS64      = 2U,
    ELF_DATA2LSB     = 1U,
    ELF_EV_CURRENT   = 1U,
    ELF_ET_EXEC      = 2U,
    ELF_ET_DYN       = 3U,
    ELF_PT_LOAD      = 1U
};

/* ZIP constants */
enum {
    ZIP_EOCD_MIN_SIZE = 22U,
    ZIP_EOCD_MAX_SCAN = 22U + 65535U,
    ZIP_CDH_SIZE      = 46U,
    ZIP_LFH_SIZE      = 30U,
    ZIP_METHOD_STORED = 0U,
    ZIP_SIG_EOCD      = 0x06054b50U,
    ZIP_SIG_CDH       = 0x02014b50U,
    ZIP_SIG_LFH       = 0x04034b50U,
    ZIP_READ_CHUNK    = 4096U
};

/* Unified zero-allocation reader (memory buffer OR POSIX fd via pread) */
typedef struct art16_reader {
    const uint8_t *buf;
    int            fd;
    uint64_t       size;
} art16_reader_t;

/* Unaligned-safe, strict-aliasing-clean little-endian decoders */
static inline uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static inline uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8U)
         | ((uint32_t)p[2] << 16U)
         | ((uint32_t)p[3] << 24U);
}

static inline uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4U) << 32U);
}

static inline bool range_valid(uint64_t offset, uint64_t len, uint64_t total) {
    return (offset <= total) && (len <= (total - offset));
}

static inline bool is_pow2_u64(uint64_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static kira_art16_status_t reader_read_exact(
    const art16_reader_t *r,
    uint64_t offset,
    uint8_t *dst,
    size_t len)
{
    if (!range_valid(offset, (uint64_t)len, r->size)) {
        return KIRA_ART16_ERR_IO;
    }
    if (len == 0U) {
        return KIRA_ART16_OK;
    }
    if (r->buf != NULL) {
        memcpy(dst, r->buf + (size_t)offset, len);
        return KIRA_ART16_OK;
    }
    size_t done = 0U;
    while (done < len) {
        ssize_t n = pread(r->fd, dst + done, len - done, (off_t)(offset + (uint64_t)done));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_ART16_ERR_IO;
        }
        if (n == 0) {
            return KIRA_ART16_ERR_IO;
        }
        done += (size_t)n;
    }
    return KIRA_ART16_OK;
}

static kira_art16_status_t verify_elf64_reader(
    const art16_reader_t *r,
    uint64_t base_off,
    uint64_t elf_len,
    uint32_t flags,
    kira_art16_elf_report_t *out)
{
    uint8_t ehdr[ELF_HDR_SIZE];
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!range_valid(base_off, elf_len, r->size)) {
        return KIRA_ART16_ERR_ELF_TRUNCATED;
    }
    if (elf_len < ELF_HDR_SIZE) {
        return KIRA_ART16_ERR_ELF_TRUNCATED;
    }
    if (reader_read_exact(r, base_off, ehdr, ELF_HDR_SIZE) != KIRA_ART16_OK) {
        return KIRA_ART16_ERR_IO;
    }

    if (ehdr[0] != 0x7fU || ehdr[1] != (uint8_t)'E' ||
        ehdr[2] != (uint8_t)'L' || ehdr[3] != (uint8_t)'F') {
        return KIRA_ART16_ERR_ELF_BAD_MAGIC;
    }
    if (ehdr[4] != ELF_CLASS64 || ehdr[5] != ELF_DATA2LSB || ehdr[6] != ELF_EV_CURRENT) {
        return KIRA_ART16_ERR_ELF_NOT_64LE;
    }

    uint16_t e_type      = rd_u16_le(ehdr + 16U);
    uint16_t e_machine   = rd_u16_le(ehdr + 18U);
    uint64_t e_phoff     = rd_u64_le(ehdr + 32U);
    uint16_t e_phentsize = rd_u16_le(ehdr + 54U);
    uint16_t e_phnum     = rd_u16_le(ehdr + 56U);

    if (out != NULL) {
        out->e_machine = e_machine;
    }
    if (e_type != ELF_ET_DYN &&
        !((flags & KIRA_ART16_FLAG_ALLOW_EXEC) != 0U && e_type == ELF_ET_EXEC)) {
        return KIRA_ART16_ERR_ELF_BAD_TYPE;
    }
    if (e_phentsize != ELF_PHDR_SIZE || e_phnum == 0U || e_phnum > KIRA_ART16_MAX_PHNUM) {
        return KIRA_ART16_ERR_ELF_BAD_PHDR;
    }

    uint64_t ph_table_bytes = (uint64_t)e_phnum * (uint64_t)ELF_PHDR_SIZE;
    if (!range_valid(e_phoff, ph_table_bytes, elf_len)) {
        return KIRA_ART16_ERR_ELF_BAD_PHDR;
    }

    uint16_t pt_load_count = 0U;
    uint64_t min_align = UINT64_MAX;

    for (uint16_t i = 0U; i < e_phnum; ++i) {
        uint8_t phdr[ELF_PHDR_SIZE];
        uint64_t ph_off = base_off + e_phoff + ((uint64_t)i * (uint64_t)ELF_PHDR_SIZE);
        if (reader_read_exact(r, ph_off, phdr, ELF_PHDR_SIZE) != KIRA_ART16_OK) {
            return KIRA_ART16_ERR_IO;
        }

        uint32_t p_type   = rd_u32_le(phdr + 0U);
        if (p_type != ELF_PT_LOAD) {
            continue;
        }

        uint64_t p_offset = rd_u64_le(phdr + 8U);
        uint64_t p_vaddr  = rd_u64_le(phdr + 16U);
        uint64_t p_filesz = rd_u64_le(phdr + 32U);
        uint64_t p_memsz  = rd_u64_le(phdr + 40U);
        uint64_t p_align  = rd_u64_le(phdr + 48U);

        ++pt_load_count;
        if (p_align < min_align) {
            min_align = p_align;
        }

        if (p_filesz > p_memsz || !range_valid(p_offset, p_filesz, elf_len)) {
            if (out != NULL) {
                out->pt_load_count    = pt_load_count;
                out->failing_phdr_idx = i;
                out->min_p_align      = min_align;
                out->failing_p_align  = p_align;
                out->failing_p_offset = p_offset;
                out->failing_p_vaddr  = p_vaddr;
            }
            return KIRA_ART16_ERR_ELF_BAD_PHDR;
        }

        if (!is_pow2_u64(p_align)) {
            if (out != NULL) {
                out->pt_load_count    = pt_load_count;
                out->failing_phdr_idx = i;
                out->min_p_align      = min_align;
                out->failing_p_align  = p_align;
                out->failing_p_offset = p_offset;
                out->failing_p_vaddr  = p_vaddr;
            }
            return KIRA_ART16_ERR_ELF_ALIGN_NOT_POW2;
        }

        if (p_align < (uint64_t)KIRA_ART16_PAGE_SIZE) {
            if (out != NULL) {
                out->pt_load_count    = pt_load_count;
                out->failing_phdr_idx = i;
                out->min_p_align      = min_align;
                out->failing_p_align  = p_align;
                out->failing_p_offset = p_offset;
                out->failing_p_vaddr  = p_vaddr;
            }
            return KIRA_ART16_ERR_ELF_ALIGN_LT_16K;
        }

        if ((p_offset & (uint64_t)KIRA_ART16_PAGE_MASK) !=
            (p_vaddr  & (uint64_t)KIRA_ART16_PAGE_MASK)) {
            if (out != NULL) {
                out->pt_load_count    = pt_load_count;
                out->failing_phdr_idx = i;
                out->min_p_align      = min_align;
                out->failing_p_align  = p_align;
                out->failing_p_offset = p_offset;
                out->failing_p_vaddr  = p_vaddr;
            }
            return KIRA_ART16_ERR_ELF_CONGRUENCE;
        }
    }

    if (pt_load_count == 0U) {
        return KIRA_ART16_ERR_ELF_NO_PT_LOAD;
    }
    if (out != NULL) {
        out->pt_load_count = pt_load_count;
        out->min_p_align   = min_align;
    }
    return KIRA_ART16_OK;
}

static bool has_prefix(const char *s, size_t len, const char *prefix, size_t plen) {
    return (len >= plen) && (memcmp(s, prefix, plen) == 0);
}

static bool has_suffix(const char *s, size_t len, const char *suffix, size_t slen) {
    return (len >= slen) && (memcmp(s + (len - slen), suffix, slen) == 0);
}

static bool is_native_lib_path(const char *name, size_t len) {
    return has_prefix(name, len, "lib/", 4U) && has_suffix(name, len, ".so", 3U);
}

static bool is_64bit_abi_path(const char *name, size_t len) {
    return has_prefix(name, len, "lib/arm64-v8a/", 14U)
        || has_prefix(name, len, "lib/x86_64/", 11U)
        || has_prefix(name, len, "lib/riscv64/", 12U);
}

static void record_failing_name(kira_art16_apk_report_t *out, const char *name, size_t len) {
    if (out == NULL) {
        return;
    }
    size_t copy_len = (len < (KIRA_ART16_MAX_ENTRY_NAME - 1U))
                    ? len
                    : (KIRA_ART16_MAX_ENTRY_NAME - 1U);
    if (copy_len > 0U) {
        memcpy(out->failing_entry, name, copy_len);
    }
    out->failing_entry[copy_len] = '\0';
}

/* Locate ZIP End of Central Directory (EOCD) with constant stack memory */
static kira_art16_status_t find_zip_eocd(
    const art16_reader_t *r,
    uint16_t *out_entries,
    uint32_t *out_cd_size,
    uint32_t *out_cd_offset)
{
    if (r->size < ZIP_EOCD_MIN_SIZE) {
        return KIRA_ART16_ERR_ZIP_NO_EOCD;
    }

    uint64_t max_scan = (r->size < ZIP_EOCD_MAX_SCAN) ? r->size : ZIP_EOCD_MAX_SCAN;
    uint64_t scan_start = r->size - max_scan;
    uint8_t window[ZIP_READ_CHUNK + ZIP_EOCD_MIN_SIZE];

    /* Walk backwards in <= 4 KiB overlapping chunks so EOCD cannot straddle missed boundaries */
    uint64_t chunk_end = r->size;
    while (chunk_end > scan_start) {
        uint64_t chunk_start = (chunk_end > (scan_start + ZIP_READ_CHUNK))
                             ? (chunk_end - ZIP_READ_CHUNK)
                             : scan_start;
        uint64_t read_end = chunk_end + (ZIP_EOCD_MIN_SIZE - 1U);
        if (read_end > r->size) {
            read_end = r->size;
        }
        size_t read_len = (size_t)(read_end - chunk_start);
        if (reader_read_exact(r, chunk_start, window, read_len) != KIRA_ART16_OK) {
            return KIRA_ART16_ERR_IO;
        }

        if (read_len >= ZIP_EOCD_MIN_SIZE) {
            size_t pos = read_len - ZIP_EOCD_MIN_SIZE;
            for (;;) {
                if (rd_u32_le(window + pos) == ZIP_SIG_EOCD) {
                    uint16_t comment_len = rd_u16_le(window + pos + 20U);
                    uint64_t eocd_abs = chunk_start + (uint64_t)pos;
                    if (eocd_abs + ZIP_EOCD_MIN_SIZE + (uint64_t)comment_len == r->size) {
                        uint16_t entries   = rd_u16_le(window + pos + 10U);
                        uint32_t cd_size   = rd_u32_le(window + pos + 12U);
                        uint32_t cd_offset = rd_u32_le(window + pos + 16U);
                        if (entries == 0xFFFFU || cd_size == 0xFFFFFFFFU || cd_offset == 0xFFFFFFFFU) {
                            return KIRA_ART16_ERR_ZIP64_UNSUPPORTED;
                        }
                        *out_entries   = entries;
                        *out_cd_size   = cd_size;
                        *out_cd_offset = cd_offset;
                        return KIRA_ART16_OK;
                    }
                }
                if (pos == 0U) {
                    break;
                }
                --pos;
            }
        }
        chunk_end = chunk_start;
    }
    return KIRA_ART16_ERR_ZIP_NO_EOCD;
}

static kira_art16_status_t verify_apk_reader(
    const art16_reader_t *r,
    uint32_t flags,
    kira_art16_apk_report_t *out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }

    uint16_t cd_entries = 0U;
    uint32_t cd_size    = 0U;
    uint32_t cd_offset  = 0U;
    kira_art16_status_t st = find_zip_eocd(r, &cd_entries, &cd_size, &cd_offset);
    if (st != KIRA_ART16_OK) {
        return st;
    }

    if (!range_valid((uint64_t)cd_offset, (uint64_t)cd_size, r->size)) {
        return KIRA_ART16_ERR_ZIP_BAD_CD;
    }

    uint64_t cursor = (uint64_t)cd_offset;
    uint64_t cd_end = (uint64_t)cd_offset + (uint64_t)cd_size;

    for (uint32_t i = 0U; i < (uint32_t)cd_entries; ++i) {
        if (!range_valid(cursor, ZIP_CDH_SIZE, cd_end)) {
            return KIRA_ART16_ERR_ZIP_BAD_CD;
        }

        uint8_t cdh[ZIP_CDH_SIZE];
        if (reader_read_exact(r, cursor, cdh, ZIP_CDH_SIZE) != KIRA_ART16_OK) {
            return KIRA_ART16_ERR_IO;
        }
        if (rd_u32_le(cdh + 0U) != ZIP_SIG_CDH) {
            return KIRA_ART16_ERR_ZIP_BAD_CD;
        }

        uint16_t method       = rd_u16_le(cdh + 10U);
        uint32_t comp_size    = rd_u32_le(cdh + 20U);
        uint32_t uncomp_size  = rd_u32_le(cdh + 24U);
        uint16_t fname_len    = rd_u16_le(cdh + 28U);
        uint16_t extra_len    = rd_u16_le(cdh + 30U);
        uint16_t comment_len  = rd_u16_le(cdh + 32U);
        uint32_t lfh_offset   = rd_u32_le(cdh + 42U);

        uint64_t var_len = (uint64_t)fname_len + (uint64_t)extra_len + (uint64_t)comment_len;
        if (!range_valid(cursor + ZIP_CDH_SIZE, var_len, cd_end)) {
            return KIRA_ART16_ERR_ZIP_BAD_CD;
        }

        if (out != NULL) {
            out->total_entries = i + 1U;
        }

        /* Only inspect filenames that can fit in our bounded stack buffer and match lib/...so */
        if (fname_len > 0U && fname_len < KIRA_ART16_MAX_ENTRY_NAME) {
            char name_buf[KIRA_ART16_MAX_ENTRY_NAME];
            if (reader_read_exact(r, cursor + ZIP_CDH_SIZE, (uint8_t *)name_buf, fname_len) != KIRA_ART16_OK) {
                return KIRA_ART16_ERR_IO;
            }
            name_buf[fname_len] = '\0';

            if (is_native_lib_path(name_buf, fname_len)) {
                if (method != ZIP_METHOD_STORED) {
                    if (out != NULL) {
                        ++out->compressed_so_count;
                    }
                    if ((flags & KIRA_ART16_FLAG_STRICT_UNCOMPRESSED) != 0U) {
                        record_failing_name(out, name_buf, fname_len);
                        return KIRA_ART16_ERR_ZIP_COMPRESSED_SO;
                    }
                } else {
                    if (comp_size == 0xFFFFFFFFU || uncomp_size == 0xFFFFFFFFU || lfh_offset == 0xFFFFFFFFU) {
                        record_failing_name(out, name_buf, fname_len);
                        return KIRA_ART16_ERR_ZIP64_UNSUPPORTED;
                    }
                    if (out != NULL) {
                        ++out->stored_so_count;
                    }

                    /* Authoritative payload offset MUST come from Local File Header (zipalign pads LFH extra) */
                    uint8_t lfh[ZIP_LFH_SIZE];
                    if (!range_valid((uint64_t)lfh_offset, ZIP_LFH_SIZE, r->size)) {
                        record_failing_name(out, name_buf, fname_len);
                        return KIRA_ART16_ERR_ZIP_BAD_LFH;
                    }
                    if (reader_read_exact(r, (uint64_t)lfh_offset, lfh, ZIP_LFH_SIZE) != KIRA_ART16_OK) {
                        return KIRA_ART16_ERR_IO;
                    }
                    if (rd_u32_le(lfh + 0U) != ZIP_SIG_LFH) {
                        record_failing_name(out, name_buf, fname_len);
                        return KIRA_ART16_ERR_ZIP_BAD_LFH;
                    }

                    uint16_t lfh_fname_len = rd_u16_le(lfh + 26U);
                    uint16_t lfh_extra_len = rd_u16_le(lfh + 28U);
                    uint64_t hdr_total = (uint64_t)ZIP_LFH_SIZE + (uint64_t)lfh_fname_len + (uint64_t)lfh_extra_len;
                    if (!range_valid((uint64_t)lfh_offset, hdr_total, r->size)) {
                        record_failing_name(out, name_buf, fname_len);
                        return KIRA_ART16_ERR_ZIP_BAD_LFH;
                    }

                    uint64_t data_offset = (uint64_t)lfh_offset + hdr_total;
                    if (!range_valid(data_offset, (uint64_t)uncomp_size, r->size)) {
                        record_failing_name(out, name_buf, fname_len);
                        return KIRA_ART16_ERR_ZIP_BAD_LFH;
                    }

                    /* 16 KiB APK entry alignment gate */
                    if ((data_offset & (uint64_t)KIRA_ART16_PAGE_MASK) != 0U) {
                        if (out != NULL) {
                            out->failing_data_offset = data_offset;
                            record_failing_name(out, name_buf, fname_len);
                        }
                        return KIRA_ART16_ERR_ZIP_UNALIGNED_16K;
                    }

                    /* Chained ELF64 PT_LOAD 16 KiB gate for 64-bit ABIs */
                    if (is_64bit_abi_path(name_buf, fname_len) ||
                        (flags & KIRA_ART16_FLAG_CHECK_ALL_STORED_SO) != 0U) {
                        kira_art16_elf_report_t elf_rep;
                        kira_art16_status_t est = verify_elf64_reader(
                            r, data_offset, (uint64_t)uncomp_size, flags, &elf_rep);
                        if (out != NULL) {
                            ++out->elf64_checked_count;
                        }
                        if (est != KIRA_ART16_OK) {
                            if (out != NULL) {
                                out->failing_data_offset = data_offset;
                                out->failing_elf         = elf_rep;
                                record_failing_name(out, name_buf, fname_len);
                            }
                            return est;
                        }
                    }
                }
            }
        }

        cursor += (uint64_t)ZIP_CDH_SIZE + var_len;
    }

    return KIRA_ART16_OK;
}

kira_art16_status_t kira_art16_verify_elf64_buf(
    const uint8_t *buf,
    size_t len,
    uint32_t flags,
    kira_art16_elf_report_t *out_report)
{
    if (buf == NULL) {
        return KIRA_ART16_ERR_INVALID_ARG;
    }
    art16_reader_t r = { .buf = buf, .fd = -1, .size = (uint64_t)len };
    return verify_elf64_reader(&r, 0U, (uint64_t)len, flags, out_report);
}

kira_art16_status_t kira_art16_verify_apk_buf(
    const uint8_t *buf,
    size_t len,
    uint32_t flags,
    kira_art16_apk_report_t *out_report)
{
    if (buf == NULL) {
        return KIRA_ART16_ERR_INVALID_ARG;
    }
    art16_reader_t r = { .buf = buf, .fd = -1, .size = (uint64_t)len };
    return verify_apk_reader(&r, flags, out_report);
}

kira_art16_status_t kira_art16_verify_apk_fd(
    int fd,
    uint64_t file_size,
    uint32_t flags,
    kira_art16_apk_report_t *out_report)
{
    if (fd < 0) {
        return KIRA_ART16_ERR_INVALID_ARG;
    }
    art16_reader_t r = { .buf = NULL, .fd = fd, .size = file_size };
    return verify_apk_reader(&r, flags, out_report);
}

const char *kira_art16_status_str(kira_art16_status_t status) {
    switch (status) {
        case KIRA_ART16_OK:                     return "OK";
        case KIRA_ART16_ERR_INVALID_ARG:        return "INVALID_ARG";
        case KIRA_ART16_ERR_IO:                 return "IO_ERROR";
        case KIRA_ART16_ERR_ELF_TRUNCATED:      return "ELF_TRUNCATED";
        case KIRA_ART16_ERR_ELF_BAD_MAGIC:      return "ELF_BAD_MAGIC";
        case KIRA_ART16_ERR_ELF_NOT_64LE:       return "ELF_NOT_64LE";
        case KIRA_ART16_ERR_ELF_BAD_TYPE:       return "ELF_BAD_TYPE";
        case KIRA_ART16_ERR_ELF_BAD_PHDR:       return "ELF_BAD_PHDR";
        case KIRA_ART16_ERR_ELF_NO_PT_LOAD:     return "ELF_NO_PT_LOAD";
        case KIRA_ART16_ERR_ELF_ALIGN_NOT_POW2: return "ELF_ALIGN_NOT_POW2";
        case KIRA_ART16_ERR_ELF_ALIGN_LT_16K:   return "ELF_ALIGN_LT_16K";
        case KIRA_ART16_ERR_ELF_CONGRUENCE:     return "ELF_CONGRUENCE";
        case KIRA_ART16_ERR_ZIP_NO_EOCD:        return "ZIP_NO_EOCD";
        case KIRA_ART16_ERR_ZIP_BAD_CD:         return "ZIP_BAD_CD";
        case KIRA_ART16_ERR_ZIP_BAD_LFH:        return "ZIP_BAD_LFH";
        case KIRA_ART16_ERR_ZIP64_UNSUPPORTED:  return "ZIP64_UNSUPPORTED";
        case KIRA_ART16_ERR_ZIP_UNALIGNED_16K:  return "ZIP_UNALIGNED_16K";
        case KIRA_ART16_ERR_ZIP_COMPRESSED_SO:  return "ZIP_COMPRESSED_SO";
        default:                                return "UNKNOWN";
    }
}
```

---

## 4. GCC 15 + `-D_FORTIFY_SOURCE=3` & Section-Size Audit

### Bounds & Hardening Analysis
- **Zero `_FORTIFY_SOURCE=3` violations**: Every `memcpy` destination (`ehdr[64]`, `phdr[56]`, `cdh[46]`, `lfh[30]`, `window[4118]`, `name_buf[256]`, `out->failing_entry[256]`) has a compile-time constant size, and every length argument is strictly proven `<= sizeof(dst)` before calling `reader_read_exact()` or `memcpy()`.
- **Integer overflow immunity**: All range checks route through `range_valid(offset, len, total)` using subtraction `(offset <= total) && (len <= (total - offset))`, preventing wraparound on hostile 64-bit `e_phoff`, `p_offset`, `p_filesz`, `cd_offset`, or `lfh_offset` values.
- **Multiplication overflow immunity**: `e_phnum` is capped at `KIRA_ART16_MAX_PHNUM (1024)` before computing `(uint64_t)e_phnum * 56U`.
- **Zero `.bss` / `.data` verification**: No file-scope variables exist in `kira_art16_gate.c`. Expected `size build/kira_art16_gate.o` output on x86_64 GCC 15 `-O2 -D_FORTIFY_SOURCE=3`:
  - `text`: ~2,150 B (~2.1 KiB)
  - `data`: **0 B**
  - `bss`: **0 B**
  - `rodata`: ~320 B (status strings)
  - Impact on KiraOS total binary budget (`1.451 MiB / 4.000 MiB`): **+0.0024 MiB (+0.06%)**.

---

## 5. `Makefile` & `kira-run` Integration Plan

### `Makefile` Delta (for `src/runtime/android/` and `kira-run`)
```makefile
# Android 16 KiB Page Gate (Wave 39 — N148 Kira-ART16Gate)
ANDROID_RUNTIME_SRCS += src/runtime/android/kira_art16_gate.c
KIRA_RUN_SRCS        += src/runtime/android/kira_art16_gate.c

ART16_CFLAGS := -std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
                -Wall -Wextra -Werror -Wconversion -Wshadow -Wstrict-prototypes

build/test_kira_art16_gate: tests/test_kira_art16_gate.c src/runtime/android/kira_art16_gate.c src/runtime/android/kira_art16_gate.h
	@mkdir -p build
	$(CC) $(ART16_CFLAGS) -Isrc/runtime/android -fsanitize=address,undefined \
		tests/test_kira_art16_gate.c src/runtime/android/kira_art16_gate.c -o $@

.PHONY: test-art16-gate check-art16-bss
test-art16-gate: build/test_kira_art16_gate
	./build/test_kira_art16_gate

check-art16-bss:
	@mkdir -p build
	$(CC) $(ART16_CFLAGS) -Isrc/runtime/android -c src/runtime/android/kira_art16_gate.c -o build/kira_art16_gate.o
	size build/kira_art16_gate.o
	@bss=$$(size -B build/kira_art16_gate.o | awk 'NR==2{print $$3}'); \
	test "$$bss" -eq 0 || (echo "FAIL: .bss is $$bss B (must be 0 B)" && exit 1)
```

### `kira-run` Pre-Launch Hook (`src/runtime/android/`)
Before handing an `.apk` path to the Android runtime / ART loader:
1. Open the APK `O_RDONLY | O_CLOEXEC`, `fstat()` for `st_size`.
2. Call `kira_art16_verify_apk_fd(fd, (uint64_t)st.st_size, KIRA_ART16_FLAG_DEFAULT, &rep)`.
3. On failure:
   - Log exact `kira_art16_status_str(st)`, `rep.failing_entry`, `rep.failing_data_offset`, and `rep.failing_elf.failing_p_align`.
   - Under `KIRA_ART16_POLICY_ENFORCE` (default on 16 KiB kernels): abort launch cleanly with actionable remediation (`zipalign -P 16` / NDK r28+ `-Wl,-z,max-page-size=16384`).
   - Under `KIRA_ART16_POLICY_COMPAT_FALLBACK`: route APK to 4 KiB compatibility shim / page-emulation sandbox.

---

## 6. Unit Test Suite: `tests/test_kira_art16_gate.c`

Self-contained C11 test harness (zero external APK/ELF fixtures, runs under `-D_FORTIFY_SOURCE=3 -fsanitize=address,undefined`):

| # | Test Case | Expected Status & Assertion |
| :-: | :--- | :--- |
| 1 | `test_elf64_valid_16k_aarch64` | `KIRA_ART16_OK`, `pt_load_count == 2`, `min_p_align == 16384` |
| 2 | `test_elf64_valid_64k_x86_64` | `KIRA_ART16_OK`, `min_p_align == 65536` |
| 3 | `test_elf64_reject_4k_legacy` | `KIRA_ART16_ERR_ELF_ALIGN_LT_16K`, `failing_phdr_idx == 1`, `failing_p_align == 4096` |
| 4 | `test_elf64_reject_non_pow2_align` | `KIRA_ART16_ERR_ELF_ALIGN_NOT_POW2` (`p_align = 24576`) |
| 5 | `test_elf64_reject_congruence_mismatch` | `KIRA_ART16_ERR_ELF_CONGRUENCE` (`p_offset=0x0, p_vaddr=0x1000, p_align=16384`) |
| 6 | `test_elf64_reject_no_pt_load` | `KIRA_ART16_ERR_ELF_NO_PT_LOAD` |
| 7 | `test_elf64_reject_malformed_and_overflow` | `BAD_MAGIC`, `NOT_64LE`, `BAD_TYPE`, `BAD_PHDR` (`e_phoff = UINT64_MAX - 16`) |
| 8 | `test_apk_valid_16k_aligned_stored_so` | `KIRA_ART16_OK`, `stored_so_count == 1`, `elf64_checked_count == 1` (LFH extra pads payload to `0x4000`) |
| 9 | `test_apk_reject_4k_unaligned_stored_so` | `KIRA_ART16_ERR_ZIP_UNALIGNED_16K`, `failing_data_offset == 0x1000`, `failing_entry == "lib/arm64-v8a/libfoo.so"` |
| 10 | `test_apk_aligned_zip_but_4k_elf_inside` | `KIRA_ART16_ERR_ELF_ALIGN_LT_16K`, `failing_elf.failing_p_align == 4096` |
| 11 | `test_apk_compressed_so_default_vs_strict` | `KIRA_ART16_OK` (`FLAG_DEFAULT`) vs `KIRA_ART16_ERR_ZIP_COMPRESSED_SO` (`FLAG_STRICT_UNCOMPRESSED`) |
| 12 | `test_apk_lfh_extra_differs_from_cd_extra` | Confirms `data_offset` uses LFH extra length (not CD extra length) |
| 13 | `test_apk_fd_parity_and_null_guards` | `kira_art16_verify_apk_fd()` on temp file matches `buf` mode identically; `NULL`/negative `fd` return `INVALID_ARG` |

```c
/* Minimal synthetic builder excerpt for tests/test_kira_art16_gate.c */
#define _POSIX_C_SOURCE 200809L
#include "kira_art16_gate.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8U); }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, (uint16_t)v); wr16(p + 2U, (uint16_t)(v >> 16U)); }
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4U, (uint32_t)(v >> 32U)); }

static size_t build_test_elf64(uint8_t *out, size_t cap, uint64_t p_align, uint64_t p_offset, uint64_t p_vaddr) {
    assert(cap >= 256U);
    memset(out, 0, 256U);
    out[0] = 0x7fU; out[1] = 'E'; out[2] = 'L'; out[3] = 'F';
    out[4] = 2U; out[5] = 1U; out[6] = 1U;
    wr16(out + 16U, 3U);     /* ET_DYN */
    wr16(out + 18U, 183U);   /* EM_AARCH64 */
    wr64(out + 32U, 64U);    /* e_phoff */
    wr16(out + 54U, 56U);    /* e_phentsize */
    wr16(out + 56U, 1U);     /* e_phnum */

    uint8_t *ph = out + 64U;
    wr32(ph + 0U, 1U);       /* PT_LOAD */
    wr64(ph + 8U, p_offset);
    wr64(ph + 16U, p_vaddr);
    wr64(ph + 32U, 64U);     /* p_filesz */
    wr64(ph + 40U, 64U);     /* p_memsz */
    wr64(ph + 48U, p_align);
    return 256U;
}

static size_t build_single_entry_apk(
    uint8_t *out, size_t cap, const char *entry_name, uint16_t method,
    size_t target_data_offset, const uint8_t *payload, size_t payload_len)
{
    size_t nlen = strlen(entry_name);
    assert(target_data_offset >= 30U + nlen);
    size_t lfh_extra = target_data_offset - (30U + nlen);
    size_t cd_off = target_data_offset + payload_len;
    size_t cd_size = 46U + nlen;
    size_t total = cd_off + cd_size + 22U;
    assert(total <= cap);

    memset(out, 0, total);
    /* Local File Header */
    wr32(out + 0U, 0x04034b50U);
    wr16(out + 8U, method);
    wr32(out + 18U, (uint32_t)payload_len);
    wr32(out + 22U, (uint32_t)payload_len);
    wr16(out + 26U, (uint16_t)nlen);
    wr16(out + 28U, (uint16_t)lfh_extra);
    memcpy(out + 30U, entry_name, nlen);
    memcpy(out + target_data_offset, payload, payload_len);

    /* Central Directory Header (extra_len=0 intentionally differs from lfh_extra) */
    uint8_t *cd = out + cd_off;
    wr32(cd + 0U, 0x02014b50U);
    wr16(cd + 10U, method);
    wr32(cd + 20U, (uint32_t)payload_len);
    wr32(cd + 24U, (uint32_t)payload_len);
    wr16(cd + 28U, (uint16_t)nlen);
    wr16(cd + 30U, 0U);
    wr32(cd + 42U, 0U); /* lfh_offset = 0 */
    memcpy(cd + 46U, entry_name, nlen);

    /* EOCD */
    uint8_t *eocd = out + cd_off + cd_size;
    wr32(eocd + 0U, 0x06054b50U);
    wr16(eocd + 8U, 1U);
    wr16(eocd + 10U, 1U);
    wr32(eocd + 12U, (uint32_t)cd_size);
    wr32(eocd + 16U, (uint32_t)cd_off);
    return total;
}

int main(void) {
    uint8_t elf[256];
    kira_art16_elf_report_t erep;

    /* 1. Valid 16 KiB ELF64 */
    size_t elen = build_test_elf64(elf, sizeof(elf), 16384U, 0U, 0U);
    assert(kira_art16_verify_elf64_buf(elf, elen, KIRA_ART16_FLAG_DEFAULT, &erep) == KIRA_ART16_OK);
    assert(erep.pt_load_count == 1U && erep.min_p_align == 16384U);

    /* 2. Reject 4 KiB legacy ELF64 */
    elen = build_test_elf64(elf, sizeof(elf), 4096U, 0U, 0U);
    assert(kira_art16_verify_elf64_buf(elf, elen, KIRA_ART16_FLAG_DEFAULT, &erep) == KIRA_ART16_ERR_ELF_ALIGN_LT_16K);
    assert(erep.failing_p_align == 4096U);

    /* 3. Reject non-power-of-two p_align */
    elen = build_test_elf64(elf, sizeof(elf), 24576U, 0U, 0U);
    assert(kira_art16_verify_elf64_buf(elf, elen, KIRA_ART16_FLAG_DEFAULT, &erep) == KIRA_ART16_ERR_ELF_ALIGN_NOT_POW2);

    /* 4. Reject congruence mismatch */
    elen = build_test_elf64(elf, sizeof(elf), 16384U, 0U, 4096U);
    assert(kira_art16_verify_elf64_buf(elf, elen, KIRA_ART16_FLAG_DEFAULT, &erep) == KIRA_ART16_ERR_ELF_CONGRUENCE);

    /* 5. Valid 16 KiB APK + ELF64 (with LFH extra != CD extra) */
    static uint8_t apk_buf[32768]; /* test-only buffer */
    kira_art16_apk_report_t arep;
    elen = build_test_elf64(elf, sizeof(elf), 16384U, 0U, 0U);
    size_t apk_len = build_single_entry_apk(apk_buf, sizeof(apk_buf), "lib/arm64-v8a/libgame.so", 0U, 16384U, elf, elen);
    assert(kira_art16_verify_apk_buf(apk_buf, apk_len, KIRA_ART16_FLAG_DEFAULT, &arep) == KIRA_ART16_OK);
    assert(arep.stored_so_count == 1U && arep.elf64_checked_count == 1U);

    /* 6. Reject 4 KiB unaligned APK entry */
    apk_len = build_single_entry_apk(apk_buf, sizeof(apk_buf), "lib/arm64-v8a/libgame.so", 0U, 4096U, elf, elen);
    assert(kira_art16_verify_apk_buf(apk_buf, apk_len, KIRA_ART16_FLAG_DEFAULT, &arep) == KIRA_ART16_ERR_ZIP_UNALIGNED_16K);
    assert(arep.failing_data_offset == 4096U);

    /* 7. Aligned APK entry with 4 KiB ELF64 inside */
    elen = build_test_elf64(elf, sizeof(elf), 4096U, 0U, 0U);
    apk_len = build_single_entry_apk(apk_buf, sizeof(apk_buf), "lib/arm64-v8a/liblegacy.so", 0U, 16384U, elf, elen);
    assert(kira_art16_verify_apk_buf(apk_buf, apk_len, KIRA_ART16_FLAG_DEFAULT, &arep) == KIRA_ART16_ERR_ELF_ALIGN_LT_16K);
    assert(arep.failing_elf.failing_p_align == 4096U);

    /* 8. Compressed .so default vs strict */
    apk_len = build_single_entry_apk(apk_buf, sizeof(apk_buf), "lib/arm64-v8a/libcomp.so", 8U, 4096U, elf, elen);
    assert(kira_art16_verify_apk_buf(apk_buf, apk_len, KIRA_ART16_FLAG_DEFAULT, &arep) == KIRA_ART16_OK);
    assert(kira_art16_verify_apk_buf(apk_buf, apk_len, KIRA_ART16_FLAG_STRICT_UNCOMPRESSED, &arep) == KIRA_ART16_ERR_ZIP_COMPRESSED_SO);

    /* 9. NULL / invalid arg guards */
    assert(kira_art16_verify_elf64_buf(NULL, 0U, 0U, NULL) == KIRA_ART16_ERR_INVALID_ARG);
    assert(kira_art16_verify_apk_buf(NULL, 0U, 0U, NULL) == KIRA_ART16_ERR_INVALID_ARG);
    assert(kira_art16_verify_apk_fd(-1, 0U, 0U, NULL) == KIRA_ART16_ERR_INVALID_ARG);

    puts("test_kira_art16_gate: ALL PASS");
    return 0;
}
```


---

## Section S5: Team 4 — `kira-ai` Cycle 14 Winners Synthesis (`U7 Kira-CtxCompact`, `U6 Kira-BargeUX`)

# KiraOS v0.1.0-alpha — Wave 39 Research-to-Code Synthesis RFC (Subagent S5: Team 4 `kira-ai`)

**Date:** 2026-12-12
**Subagent:** S5 — Team 4 `kira-ai` Cycle 14 Winners Synthesis
**Source Baseline:** `docs/research/100_AI_INTELLIGENCE_CYCLE14_SELF_REWARD_SCOREBOARD_QNA.md` (Milestone Study 100) + `Makefile` (`build/kira-ai`, line 26–28)
**Scope:** Exact hardened Wave 39 ISO C11 specifications for the top 2 `BUILD_NOW` winners:
1. **`#1` `U7` `Kira-CtxCompact`** (**87.0 / 100**; C1=89, C2=81, C3=91) → `include/kira_ctx_compact.h`, `src/ai/kira_ctx_compact.c`
2. **`#2` `U6` `Kira-BargeUX`** (**81.7 / 100**; C1=86, C2=72, C3=87) → `include/kira_barge_ux.h`, `src/ai/kira_barge_ux.c`

---

## 1. Critic C1 / C2 / C3 Mandatory Hardening Traceability Matrix

Every defect identified by Adversarial Critics C1, C2, and C3 in Study 100 is baked directly into the Wave 39 C11 contracts below:

| Module | Critic | Defect / Exploit | Hardened Wave 39 Fix |
| :--- | :---: | :--- | :--- |
| **`U7`** | C1, C2 | Stage-2 `while (active_tokens > hard_cap)` infinite-loop DoS when all turns are `PINNED` or in protected `M`-tail | Break immediately when `best_idx < 0` and set `KIRA_EPOCH_CAP_UNMET` (`1u << 2`) in `out->epoch_flags`. |
| **`U7`** | C2 | `active_tokens` `uint32_t` underflow (`t->stub_tokens` vs `policy.stub_token_cost`) & `used_tool_calls` wrap | Latch `t->stub_tokens = ctx->policy.stub_token_cost` at mask time; use `sat_add_u32`/`sat_sub_u32` (and `sat_add_u64` for session token totals). |
| **`U7`** | C1, C2 | `decay_tau_turns <= 0.0f` or `NaN` poisons `expf(-age / tau)` | Clamp `if (!isfinite(tau) || tau < 1.0f) tau = 1.0f;` in `kira_ctx_init()` and guard in `kira_ctx_compact_step()`. |
| **`U7`** | C2 | `turn_count == turn_cap` undefined / risk of clobbering slot `0` (`PINNED` invariants) | Compact/reclaim `KIRA_TURN_EVICTED` slots first (preserving all `PINNED` turns in order), then return `-ENOSPC` if full of live turns; **never** overwrite slot `0`. |
| **`U7`** | C2 | 32-bit overflow & negative `current_now` in battery power math (`current_now * voltage_now / 1000000`) | Signed 64-bit read + UB-safe magnitude (`u64_abs_i64`) + overflow-safe `uint64_t` scaling (`(ua / 1000ULL) * (uv / 1000ULL) + ((ua % 1000ULL) * (uv / 1000ULL)) / 1000ULL`), clamped to `UINT32_MAX`. |
| **`U7`** | C1, C2 | Strict `-std=c11` POSIX macros & sysfs FIFO/symlink blocking DoS | `#define _POSIX_C_SOURCE 200809L`; open sysfs with `O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC`; strict `snprintf` truncation check; permanent `rapl_ok = 0` latch on `EACCES`/`ENOENT`. |
| **`U7`** | C2 | `xor_tool_digest` self-cancellation on even duplicates & untrusted pinning | Replace XOR with non-cancelling rotate-multiply mix (`rotl64(d, 13) ^ (h * 0x9E3779B97F4A7C15ULL)`); enforce `max_pinned_turns` cap in `kira_ctx_record_turn()`. |
| **`U7`** | C1, C3 | Cross-module sysfs duplication & non-`BAT0`/`thermal_zone0` topology | Export `kira_quota_export_barge_hints()` for `U6`; accept startup-probed `thermal_path` / `bat_dir_path` (no hardcoded assumption required). |
| **`U6`** | C1, C2 | `atomic_uint_fast32_t` is **8 B** on x86_64 glibc (bloats `kira_barge_hot_t` from 64 B → 128 B) | Replace with `_Atomic uint32_t` and `_Atomic uint64_t`; add `_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2)` + `_Static_assert(ATOMIC_INT_LOCK_FREE == 2)` + exact `sizeof` assertions (`64`, `64`, `256`, `384`). |
| **`U6`** | C2 | Forgeable 64-bit FNV-1a `payload_hash` and `utimensat`-bypassable `mtime ^ inode` `state_rev` | Reuse in-tree FIPS 180-4 `kira_sha256()` + `kira_ct_memcmp()` (`include/kira_crypto.h`, already linked in `build/kira-ai`): 128-bit truncated SHA-256 for `payload_sha256_128[16]` and `state_rev_sha256_128[16]` over `(st_dev, st_ino, ctime_ns, st_size, optional_content_sha256[32])`. |
| **`U6`** | C2, C3 | Silent 56 B truncation + ANSI/control/Unicode BiDi (`U+202E` RLO) diff spoofing | Printable-ASCII sanitizer (`kira_barge_sanitize_field`) stripping ANSI CSI/OSC, C0/C1 controls, and BiDi overrides/isolates (`U+202A..202E`, `U+2066..2069`, `U+200E..200F`, `U+061C`, `U+200B..200D`, `U+FEFF`), tail-preserving path truncation, explicit ` [TRUNC:'e']` suffix, and `truncated_mask` / `sanitized_dropped` telemetry. |
| **`U6`** | C2 | `Tab` key approving Tier-2 destructive actions + 250 ms short arming window | **Hard-remove `Tab`** from Tier-2 approval (`KIRA_KEY_TAB` returns `KIRA_CARD_ACT_IGNORED`); require explicit `Enter` or `y` only after `>= 400 ms` arming delay; zero `payload_sha256_128` via `kira_secure_zero()` after single-use approval. |
| **`U6`** | C2 | Tier-1 "Undo-First" burst overflowing `kira_undo_wal.c` (`KIRA_UNDO_MAX_ENTRIES = 64`) | Enforce hard Tier-1 per-turn cap (`tier1_ops_turn < 1`, `wal_delta_bytes <= 65536u`, `wal_free_entries >= 4`, no `KIRA_BLAST_MULTI_TARGET`); auto-escalate to `KIRA_TIER_2_CONFIRM` on breach. |
| **`U6`** | C2 | Lock-free `visible_toks` race & `PREWARMING` clamp bug (`vis >= kv_sys_prefix > generated_toks`) | Paired `memory_order_release` store of `visible_toks` before `acq_rel` CAS on `ctrl_word`; return `0` if `gen < sys_prefix`, else clamp `vis >= sys_prefix` **then** `vis <= gen`. |
| **`U6`** | C2 | Fast-path `open ` shell injection & `=` calculator recursion stack overflow | Strict `const` `.rodata` `execve` allowlist (`[a-z0-9._-]`, no `/`, no `..`, no shell metacharacters) for `KIRA_ROUTE_APP_LAUNCH`; hard `KIRA_CALC_MAX_DEPTH = 32` recursion cap for `KIRA_ROUTE_CALC`. |

---

## 2. Hardened Wave 39 C11 Spec: `U7` (`Kira-CtxCompact`)

### 2.1 Header Contract (`include/kira_ctx_compact.h`)

```c
#ifndef KIRA_CTX_COMPACT_H
#define KIRA_CTX_COMPACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Turn state & classification bitflags (uint16_t) */
enum {
    KIRA_TURN_PINNED        = 1u << 0, /* Immutable invariant; never masked or evicted */
    KIRA_TURN_HAS_OBS       = 1u << 1, /* Turn carries a tool/env observation payload */
    KIRA_TURN_MASKED        = 1u << 2, /* Observation replaced with deterministic stub */
    KIRA_TURN_EVICTED       = 1u << 3, /* Whole turn folded into evicted-epoch digest */
    KIRA_TURN_RETRY_FAIL    = 1u << 4, /* Flagged by kira_loop_breaker.c; excluded from M */
    KIRA_TURN_TOOL_EXCLUDED = 1u << 5  /* Host-pinned tool class (never set by untrusted obs) */
};

/* Compaction epoch flags (kira_ctx_compact_result_t.epoch_flags) */
enum {
    KIRA_EPOCH_STAGE1_RAN = 1u << 0, /* Stage-1 observation masking executed */
    KIRA_EPOCH_STAGE2_RAN = 1u << 1, /* Stage-2 Ebbinghaus decay eviction executed */
    KIRA_EPOCH_CAP_UNMET  = 1u << 2  /* C1/C2 fix: active_tokens > hard_cap with 0 evictable turns */
};

/* Per-turn metadata descriptor: exactly 48 bytes (8-byte aligned, 0 padding) */
typedef struct {
    uint64_t tool_hash;        /* +0:  Hash of tool name + canonical args */
    uint32_t turn_id;          /* +8:  Monotonic turn sequence number */
    uint32_t obs_tokens;       /* +12: Original observation token count */
    uint32_t action_tokens;    /* +16: Reasoning + tool_use token count */
    uint32_t stub_tokens;      /* +20: Latched stub token cost at mask time */
    uint32_t last_access_turn; /* +24: Most recent turn referencing this entry */
    uint32_t obs_offset;       /* +28: Caller arena byte offset of raw obs */
    uint32_t obs_len;          /* +32: Caller arena byte length of raw obs */
    int32_t  tool_rc;          /* +36: Exit/return code preserved in mask stub */
    uint16_t salience_q15;     /* +40: Base importance [0..32768] (Q15 fixed) */
    uint16_t access_count;     /* +42: Reinforcement count for Ebbinghaus decay */
    uint16_t flags;            /* +44: KIRA_TURN_* bitmask */
    uint16_t reserved;         /* +46: Zeroed */
} kira_ctx_turn_t;

_Static_assert(sizeof(kira_ctx_turn_t) == 48, "kira_ctx_turn_t must be 48 bytes");

/* Deterministic evicted-epoch summary header (no LLM call): exactly 32 bytes */
typedef struct {
    uint64_t tool_digest;      /* +0:  Non-cancelling rotate-multiply digest of evicted tool_hashes */
    uint32_t evicted_count;    /* +8:  Number of evicted turns */
    uint32_t first_evicted_id; /* +12: Earliest evicted turn_id */
    uint32_t last_evicted_id;  /* +16: Latest evicted turn_id */
    int32_t  last_err_rc;      /* +20: Most recent non-zero rc among evicted */
    uint32_t reclaimed_tokens; /* +24: Total tokens freed by Stage-2 eviction */
    uint32_t header_tokens;    /* +28: Fixed token cost of digest header (default 16) */
} kira_ctx_digest_t;

_Static_assert(sizeof(kira_ctx_digest_t) == 32, "kira_ctx_digest_t must be 32 bytes");

/* Compaction policy configuration: exactly 32 bytes */
typedef struct {
    uint32_t soft_trigger_tokens;  /* +0:  Start Stage-1 masking (e.g., 3072) */
    uint32_t hard_cap_tokens;      /* +4:  Force Stage-2 decay eviction (e.g., 3840) */
    uint32_t min_reclaim_tokens;   /* +8:  Hysteresis floor for KV-cache stability */
    uint32_t stub_token_cost;      /* +12: Cost of deterministic mask stub (default 12) */
    float    decay_tau_turns;      /* +16: Ebbinghaus time constant tau (clamped >= 1.0f) */
    uint16_t keep_recent_ok_turns; /* +20: JetBrains M window (non-retry turns, e.g., 8) */
    uint16_t keep_recent_err_obs;  /* +22: Max unmasked failed-retry obs (default 1) */
    uint16_t max_pinned_turns;     /* +24: Hard guardrail on pinned invariant slots */
    uint16_t reserved;             /* +26: Zeroed */
    uint32_t pad;                  /* +28: Explicit alignment */
} kira_ctx_policy_t;

_Static_assert(sizeof(kira_ctx_policy_t) == 32, "kira_ctx_policy_t must be 32 bytes");

/* Caller-owned compactor state (0 B .bss): exactly 80 bytes */
typedef struct {
    kira_ctx_turn_t  *turns;          /* +0:  Caller-owned turn array */
    kira_ctx_policy_t policy;         /* +8:  Active compaction policy (32 B) */
    kira_ctx_digest_t digest;         /* +40: Evicted-epoch digest (32 B) */
    uint32_t          active_tokens;  /* +72: Current live context token count (saturating) */
    uint16_t          turn_count;     /* +76: Active entries in turns[] */
    uint16_t          turn_cap;       /* +78: Capacity of turns[] */
} kira_ctx_compact_t;

_Static_assert(sizeof(kira_ctx_compact_t) == 80, "kira_ctx_compact_t must be 80 bytes");

/* Compaction pass result for kira_radix_sink_kv.c coordination: 16 bytes */
typedef struct {
    uint32_t kv_invalidate_from_turn; /* UINT32_MAX if KV cache remains 100% valid */
    uint32_t tokens_reclaimed;        /* Total tokens freed in this pass */
    uint16_t turns_masked;            /* Count of observations masked in Stage 1 */
    uint16_t turns_evicted;           /* Count of turns evicted in Stage 2 */
    uint32_t epoch_flags;             /* KIRA_EPOCH_* bitmask */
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
    uint64_t max_session_in_tokens;  /* +0:  Hard cumulative input token cap */
    uint64_t max_session_out_tokens; /* +8:  Hard cumulative output token cap */
    uint32_t max_tool_calls;         /* +16: Hard tool invocation cap */
    uint32_t max_wall_ms;            /* +20: Hard monotonic wall-clock budget (ms) */
    uint32_t soft_temp_mc;           /* +24: Soft thermal throttle (e.g., 78000 mC) */
    uint32_t hard_temp_mc;           /* +28: Hard thermal trip (e.g., 88000 mC) */
    uint32_t max_bat_uw;             /* +32: Max battery discharge power (e.g., 28000000 uW) */
    uint32_t poll_interval_ms;       /* +36: Min sysfs poll interval (e.g., 2000 ms) */
    uint16_t soft_bat_pct;           /* +40: Soft battery throttle % (e.g., 25) */
    uint16_t hard_bat_pct;           /* +42: Hard battery trip % (e.g., 12) */
    uint16_t throttle_out_cap;       /* +44: Output token cap while throttled (256) */
    uint16_t throttle_keep_m;        /* +46: Tightened masking window M while throttled (4) */
} kira_quota_policy_t;

_Static_assert(sizeof(kira_quota_policy_t) == 48, "kira_quota_policy_t must be 48 bytes");

/* Per-session quota & telemetry ledger (0 B .bss): 112 bytes */
typedef struct {
    kira_quota_policy_t policy;         /* +0:   Active limits (48 B) */
    uint64_t            start_mono_ms;  /* +48:  Session start CLOCK_MONOTONIC (ms) */
    uint64_t            last_poll_ms;   /* +56:  Last sysfs poll timestamp (ms) */
    uint64_t            used_in_tokens; /* +64:  Cumulative input tokens charged (saturating) */
    uint64_t            used_out_tokens;/* +72:  Cumulative output tokens charged (saturating) */
    uint64_t            last_rapl_uj;   /* +80:  Optional RAPL microjoule counter */
    uint32_t            used_tool_calls;/* +88:  Cumulative tool invocations (saturating) */
    uint32_t            last_temp_mc;   /* +92:  Last thermal_zone reading (mC) */
    uint32_t            last_power_uw;  /* +96:  Last battery or RAPL wattage (uW) */
    uint32_t            trip_reasons;   /* +100: KIRA_TRIP_* bitmask */
    uint16_t            last_bat_pct;   /* +104: Last battery capacity (0..100, 0xFFFF=AC) */
    uint8_t             on_battery;     /* +106: 1 if Discharging, 0 if AC/unknown */
    uint8_t             state;          /* +107: kira_budget_state_t */
    uint8_t             kill_flag;      /* +108: External emergency kill switch */
    uint8_t             rapl_ok;        /* +109: 1 if RAPL sysfs readable, else 0 */
    uint16_t            reserved;       /* +110: Zeroed */
} kira_quota_ledger_t;

_Static_assert(sizeof(kira_quota_ledger_t) == 112, "kira_quota_ledger_t must be 112 bytes");

/* Public API */
void kira_ctx_init(kira_ctx_compact_t *ctx, kira_ctx_turn_t *buf,
                   uint16_t cap, const kira_ctx_policy_t *pol);

/* Appends turn; reclaims EVICTED slots if full; returns 0 or -EINVAL / -ENOSPC. */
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

/* C1/C3 cross-module bridge: export battery_pct & thermal_level (0/1/2) to U6 Kira-BargeUX */
void kira_quota_export_barge_hints(const kira_quota_ledger_t *led,
                                   uint8_t *out_battery_pct,
                                   uint8_t *out_thermal_level);

/* Built-in selftest returning 0 on pass, negative errno on failure */
int  kira_ctx_compact_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CTX_COMPACT_H */
```

### 2.2 Hardened Implementation Contract (`src/ai/kira_ctx_compact.c`)

1. **Feature-Test Macro & Includes:**
   - First line of `src/ai/kira_ctx_compact.c`: `#define _POSIX_C_SOURCE 200809L` (required under `-std=c11` for `clock_gettime(CLOCK_MONOTONIC, ...)`, `O_NOFOLLOW`, `O_CLOEXEC`).
   - Headers: `"kira_ctx_compact.h"`, `<errno.h>`, `<fcntl.h>`, `<math.h>`, `<stdio.h>`, `<string.h>`, `<time.h>`, `<unistd.h>`.
   - Zero static/global mutable variables (`0 B` `.bss`). Only `static const` path defaults in `.rodata`.

2. **Saturating Arithmetic & Digest Helpers (Inlined):**
   ```c
   static inline uint32_t sat_add_u32(uint32_t a, uint32_t b) {
       return (b > UINT32_MAX - a) ? UINT32_MAX : (a + b);
   }
   static inline uint32_t sat_sub_u32(uint32_t a, uint32_t b) {
       return (b >= a) ? 0u : (a - b);
   }
   static inline uint64_t sat_add_u64(uint64_t a, uint64_t b) {
       return (b > UINT64_MAX - a) ? UINT64_MAX : (a + b);
   }
   static inline uint64_t mix_tool_digest(uint64_t acc, uint64_t tool_hash) {
       uint64_t rot = (acc << 13) | (acc >> 51);
       return rot ^ (tool_hash * 0x9E3779B97F4A7C15ULL) ^ 0x517CC1B727220A95ULL;
   }
   static inline uint64_t u64_abs_i64(int64_t v) {
       return (v < 0) ? ((uint64_t)(-(v + 1)) + 1ULL) : (uint64_t)v;
   }
   ```

3. **`kira_ctx_init()`:**
   - Zeroes `*ctx`, binds `ctx->turns = buf`, `ctx->turn_cap = cap`, copies `*pol`.
   - Clamps `decay_tau_turns`: `if (!isfinite(ctx->policy.decay_tau_turns) || ctx->policy.decay_tau_turns < 1.0f) ctx->policy.decay_tau_turns = 1.0f;`.
   - Sets default `ctx->digest.header_tokens = 16u` (charged once when first turn is evicted).

4. **`kira_ctx_record_turn()` (Buffer-Full & Pinning Guard):**
   - Rejects `NULL` `ctx`/`turn`/`ctx->turns` or `turn_cap == 0` with `-EINVAL`.
   - If `ctx->turn_count == ctx->turn_cap`, compacts out `KIRA_TURN_EVICTED` entries in-place via a single linear compaction pass (`dst` preserving relative order of all `PINNED` and live non-`EVICTED` turns — **never** overwriting slot `0` or any `PINNED` entry). If `ctx->turn_count == ctx->turn_cap` still holds after reclaiming evicted slots, returns `-ENOSPC`.
   - Enforces `max_pinned_turns`: if `turn->flags & KIRA_TURN_PINNED`, counts existing pinned entries; if `pinned_count >= ctx->policy.max_pinned_turns`, strips `KIRA_TURN_PINNED` (or rejects with `-ENOSPC` if caller requested mandatory pin — strip and clamp `salience_q15 <= 32768u` so untrusted callers cannot exhaust the pin table).
   - Copies entry into `ctx->turns[ctx->turn_count++]`, latches `t->stub_tokens = ctx->policy.stub_token_cost`, and updates `ctx->active_tokens = sat_add_u32(ctx->active_tokens, turn_live_tokens(t))`.

5. **`kira_ctx_compact_step()` (Stage-1 Hysteresis + Stage-2 Guarded Decay):**
   - Initializes `*out` with `kv_invalidate_from_turn = UINT32_MAX`, all other fields `0`.
   - **Protected Tail Identification (O(N), 0 heap):** Walks backward from `turn_count - 1` down to `0` counting:
     - `ok_kept` (non-`EVICTED`, non-`RETRY_FAIL`) up to `keep_recent_ok_turns`.
     - `err_kept` (non-`EVICTED`, `RETRY_FAIL` with `HAS_OBS` and not `MASKED`) up to `keep_recent_err_obs`.
     - Records the exact protection cutoff index `tail_ok_start` and the single most-recent protected error index(es) without allocating an array (or uses a 64-byte stack bitset for `turn_cap <= 512`, or inline backward scan check).
   - **Stage 1 (Observation Masking):**
     - Runs if `ctx->active_tokens >= ctx->policy.soft_trigger_tokens`.
     - Pass 1 computes total `candidate_reclaim` across unprotected, non-`PINNED`, non-`TOOL_EXCLUDED`, non-`MASKED`, non-`EVICTED`, `HAS_OBS` turns with `obs_tokens > policy.stub_token_cost`.
     - **Hysteresis gate:** If `candidate_reclaim < ctx->policy.min_reclaim_tokens && ctx->active_tokens < ctx->policy.hard_cap_tokens`, skips Stage 1 (preserving 100% of `kira_radix_sink_kv.c` prefix cache).
     - Pass 2 sets `KIRA_TURN_MASKED`, latches `t->stub_tokens = ctx->policy.stub_token_cost`, subtracts `delta = t->obs_tokens - t->stub_tokens` via `sat_sub_u32(&ctx->active_tokens, delta)`, increments `out->turns_masked` and `out->tokens_reclaimed`, tracks minimum modified index `kv_invalidate_from_turn`, and sets `KIRA_EPOCH_STAGE1_RAN`.
   - **Stage 2 (Ebbinghaus-ACT-R Decay Eviction — Infinite-Loop Proof):**
     - `while (ctx->active_tokens > ctx->policy.hard_cap_tokens)`:
       - Scans `i = 0 .. turn_count - 1` for turns that are NOT `PINNED`, NOT `EVICTED`, and NOT in the protected `M`-turn tail.
       - Computes `score = ((float)t->salience_q15 * (1.0f / 32768.0f)) * (1.0f + 0.5f * log1pf((float)t->access_count)) * expf(-age / tau)` (`tau >= 1.0f`, guaranteed finite).
       - Tracks `int32_t best_idx = -1` with minimum `score` (ties broken by lowest `turn_id`).
       - **Mandatory C1/C2 Guard:**
         ```c
         if (best_idx < 0) {
             out->epoch_flags |= KIRA_EPOCH_CAP_UNMET;
             break;
         }
         ```
       - Marks `t->flags |= KIRA_TURN_EVICTED`.
       - Computes `freed = sat_add_u32(t->action_tokens, (t->flags & KIRA_TURN_HAS_OBS) ? ((t->flags & KIRA_TURN_MASKED) ? t->stub_tokens : t->obs_tokens) : 0u)`.
       - If `ctx->digest.evicted_count == 0`: sets `first_evicted_id = t->turn_id` and charges `ctx->digest.header_tokens` once via `sat_add_u32`.
       - Updates `ctx->digest.tool_digest = mix_tool_digest(ctx->digest.tool_digest, t->tool_hash)`, `evicted_count++`, `last_evicted_id = t->turn_id`, `if (t->tool_rc != 0) last_err_rc = t->tool_rc`, `reclaimed_tokens = sat_add_u32(reclaimed_tokens, freed)`.
       - Updates `ctx->active_tokens = sat_sub_u32(ctx->active_tokens, freed)` (underflow-proof!).
       - Updates `out->kv_invalidate_from_turn`, `out->turns_evicted++`, `out->tokens_reclaimed`, `out->epoch_flags |= KIRA_EPOCH_STAGE2_RAN`.

6. **Unprivileged Sysfs Telemetry & 64-Bit Battery Power Math (`kira_quota_charge_and_check`):**
   - `read_sysfs_i64(const char *path, int64_t *out)`: opens with `open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`, reads `<= 63` bytes into a stack buffer, closes fd, parses optional leading `'-'` + decimal digits strictly with `int64_t` overflow check (zero `stdio`/`scanf`).
   - `bat_dir_path` subpath formatting checks `int n = snprintf(pbuf, sizeof(pbuf), "%s/%s", base, leaf); if (n < 0 || (size_t)n >= sizeof(pbuf)) return false;`.
   - **64-bit battery power calculation (C2 fix):**
     ```c
     int64_t p_now = 0;
     if (read_sysfs_i64(power_path, &p_now)) {
         uint64_t uw = u64_abs_i64(p_now);
         led->last_power_uw = (uw > UINT32_MAX) ? UINT32_MAX : (uint32_t)uw;
     } else {
         int64_t c_now = 0, v_now = 0;
         if (read_sysfs_i64(cur_path, &c_now) && read_sysfs_i64(volt_path, &v_now)) {
             uint64_t ua = u64_abs_i64(c_now);
             uint64_t uv = u64_abs_i64(v_now);
             /* Overflow-safe (ua * uv) / 1,000,000 in uint64_t */
             uint64_t hi_ua = ua / 1000ULL, lo_ua = ua % 1000ULL;
             uint64_t hi_uv = uv / 1000ULL, lo_uv = uv % 1000ULL;
             uint64_t uw = (hi_ua > 0 && hi_uv > UINT64_MAX / hi_ua)
                 ? UINT64_MAX
                 : (hi_ua * hi_uv) + ((lo_ua * hi_uv + hi_ua * lo_uv) / 1000ULL)
                                   + ((lo_ua * lo_uv) / 1000000ULL);
             led->last_power_uw = (uw > UINT32_MAX) ? UINT32_MAX : (uint32_t)uw;
         }
     }
     ```
   - Charges `used_in_tokens`, `used_out_tokens` via `sat_add_u64` and `used_tool_calls` via `sat_add_u32`.
   - Evaluates hard trip bitmask (`KIRA_TRIP_*`) → `KIRA_BUDGET_TRIPPED`, else soft thermal/battery thresholds → `KIRA_BUDGET_THROTTLE`, else `KIRA_BUDGET_OK`.
   - `kira_quota_export_barge_hints()`: maps `led->last_bat_pct` (clamped `0..100`, or `100` on AC) to `*out_battery_pct`, and maps `last_temp_mc` (`>= hard_temp_mc` → `2`, `>= soft_temp_mc` → `1`, else `0`) to `*out_thermal_level`.

---

## 3. Hardened Wave 39 C11 Spec: `U6` (`Kira-BargeUX`)

### 3.1 Header Contract (`include/kira_barge_ux.h`)

```c
#ifndef KIRA_BARGE_UX_H
#define KIRA_BARGE_UX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Mandatory C1/C2 lock-free ABI guarantees (zero -latomic or mutex fallback) */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2,   "32-bit atomics must be always lock-free");
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2, "64-bit atomics must be always lock-free");

/* ---- 1. Lock-Free Generation-Token Cancellation State Machine ---- */

typedef enum {
    KIRA_BG_IDLE        = 0, /* Ready; prefix may be warm */
    KIRA_BG_PREWARMING  = 1, /* Background KV prefix prefill in progress */
    KIRA_BG_PREFILL     = 2, /* Active user delta prefill */
    KIRA_BG_STREAMING   = 3, /* Emitting tokens to kira_chat_ui / TTS */
    KIRA_BG_TOOL_READ   = 4, /* In-flight idempotent read tool */
    KIRA_BG_TOOL_MUTATE = 5, /* Staged mutation awaiting confirm/WAL */
    KIRA_BG_CANCELLING  = 6, /* Barge-in asserted; worker draining */
    KIRA_BG_ROLLED_BACK = 7  /* KV truncated + WAL reconciled */
} kira_barge_state_t;

typedef enum {
    KIRA_CANCEL_NONE      = 0,
    KIRA_CANCEL_KEY_ESC   = 1, /* Hardware Esc / Shift+Esc */
    KIRA_CANCEL_VOICE_VAD = 2, /* 3-layer VAD sustained >= 200 ms */
    KIRA_CANCEL_NEW_INPUT = 3, /* User typed new query mid-stream */
    KIRA_CANCEL_FOCUS_OUT = 4, /* Compositor surface dismissed */
    KIRA_CANCEL_TIMEOUT   = 5  /* Watchdog / thermal throttle */
} kira_cancel_reason_t;

typedef enum {
    KIRA_KV_PARTIAL_OK = 0, /* Full-attention (SEQ_RM_TYPE_PART) */
    KIRA_KV_BOUNDED_RS = 1, /* Recurrent ring-buffer rewind (SEQ_RM_TYPE_RS) */
    KIRA_KV_CHECKPOINT = 2  /* SWA/Mamba full-checkpoint only (SEQ_RM_TYPE_FULL) */
} kira_kv_rewind_cap_t;

#define KIRA_CTRL_ABORT_BIT (1ULL << 0)
#define KIRA_CTRL_YIELD_BIT (1ULL << 1)
#define KIRA_CTRL_WAL_BIT   (1ULL << 2)

#define KIRA_CTRL_PACK(epoch, st, rsn, flg) \
    ((((uint64_t)(epoch) & 0xFFFFFFFFFFFFULL) << 16) | \
     (((uint64_t)(st)    & 0xFULL) << 12) | \
     (((uint64_t)(rsn)   & 0xFULL) << 8)  | \
     ((uint64_t)(flg)    & 0xFFULL))

#define KIRA_CTRL_EPOCH(w)  ((uint64_t)(w) >> 16)
#define KIRA_CTRL_STATE(w)  ((kira_barge_state_t)(((w) >> 12) & 0xFULL))
#define KIRA_CTRL_REASON(w) ((kira_cancel_reason_t)(((w) >> 8) & 0xFULL))
#define KIRA_CTRL_FLAGS(w)  ((uint8_t)((w) & 0xFFULL))

/* Cache-line 0 (64 B EXACT): C1/C2 fix uses _Atomic uint32_t / _Atomic uint64_t */
typedef struct {
    _Alignas(64) _Atomic uint64_t ctrl_word;      /* +0:  epoch|state|reason|flags */
    _Atomic uint32_t              generated_toks; /* +8:  worker-produced tokens */
    _Atomic uint32_t              visible_toks;   /* +12: UI-rendered / audio-played tokens */
    _Atomic uint32_t              kv_sys_prefix;  /* +16: immutable system+tool token len */
    _Atomic uint32_t              kv_turn_ckpt;   /* +20: last SWA/RS safe checkpoint pos */
    _Atomic uint32_t              vad_hold_ms;    /* +24: sustained VAD speech accumulator */
    _Atomic uint32_t              cancel_ts_ms;   /* +28: monotonic ms when barge-in fired */
    uint8_t                       kv_cap;         /* +32: kira_kv_rewind_cap_t */
    uint8_t                       rs_rewind_max;  /* +33: max n_rs_seq lookback if RS */
    uint8_t                       _pad0[30];      /* +34..63: pad to 64 B */
} kira_barge_hot_t;

_Static_assert(sizeof(kira_barge_hot_t) == 64, "kira_barge_hot_t must be exactly 64 bytes");

/* ---- 2. Prefix-Warm Scheduler & Deterministic Fast-Path ---- */

typedef enum {
    KIRA_ROUTE_LLM        = 0, /* Needs local 3B-8B model */
    KIRA_ROUTE_CALC       = 1, /* Deterministic arithmetic fast-path (depth <= 32) */
    KIRA_ROUTE_WIN_CTL    = 2, /* Compositor tile/focus/workspace verb */
    KIRA_ROUTE_SYS_CTL    = 3, /* Volume/brightness/wifi/power verb */
    KIRA_ROUTE_APP_LAUNCH = 4, /* Allowlisted direct execve app launch (no shell) */
    KIRA_ROUTE_CLIP_FIND  = 5  /* Local clipboard/file prefix lookup */
} kira_fast_route_t;

#define KIRA_CALC_MAX_DEPTH 32u

/* Cache-line 1 (64 B EXACT): Prefix-warm dirty tracker & U7-synced thermal/battery gate */
typedef struct {
    uint64_t warm_prefix_hash;   /* +0:  64-bit SHA-256 prefix of [sys_prompt || tool_schema] */
    uint64_t active_prefix_hash; /* +8:  Currently requested prefix hash */
    uint32_t last_focus_ms;      /* +16: Monotonic ms of last focus/hotkey event */
    uint32_t last_warm_ms;       /* +20: Monotonic ms of last completed prewarm */
    uint16_t debounce_ms;        /* +24: Default 180 ms (focus) / 0 ms (hotkey) */
    uint16_t cooldown_ms;        /* +26: Min gap between prewarms (default 1500 ms) */
    uint16_t warm_tok_len;       /* +28: Cached prefix token count */
    uint8_t  battery_pct;        /* +30: Synced from U7 kira_quota_ledger_t (<15% skips warm) */
    uint8_t  thermal_level;      /* +31: Synced from U7 (0=nominal, 1=fair, 2=serious->skip) */
    uint32_t warm_hits;          /* +32: Telemetry: warm KV prefix hits */
    uint32_t warm_misses;        /* +36: Telemetry: cold fallbacks */
    uint32_t fastpath_hits;      /* +40: Telemetry: zero-LLM <16ms resolutions */
    uint32_t _pad1[5];           /* +44..63: pad to 64 B */
} kira_warm_sched_t;

_Static_assert(sizeof(kira_warm_sched_t) == 64, "kira_warm_sched_t must be exactly 64 bytes");

/* ---- 3. Hardened 3-Tier Action Preview & Confirmation Card ---- */

typedef enum {
    KIRA_TIER_0_AUTO_READ  = 0, /* Read-only: execute immediately, no card */
    KIRA_TIER_1_UNDO_FIRST = 1, /* Reversible: execute + kira_undo_wal (bounded) + toast */
    KIRA_TIER_2_CONFIRM    = 2  /* Irreversible/external: SHA-256 + TOCTOU preview card */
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
    KIRA_CARD_NONE     = 0,
    KIRA_CARD_ARMING   = 1, /* Shown < 400 ms; Enter/y ignored to block accidental mash */
    KIRA_CARD_ARMED    = 2, /* Ready for Enter/y (NEVER Tab), Esc, or 'e' */
    KIRA_CARD_APPROVED = 3, /* Exact (payload_sha256_128, state_rev_sha256_128) committed */
    KIRA_CARD_DENIED   = 4, /* User pressed Esc */
    KIRA_CARD_STALE    = 5  /* Target state_rev or payload drifted; refused execution */
} kira_card_status_t;

typedef enum {
    KIRA_KEY_NONE  = 0,
    KIRA_KEY_ESC   = 1,
    KIRA_KEY_ENTER = 2,
    KIRA_KEY_Y     = 3,
    KIRA_KEY_TAB   = 4, /* Explicitly NEVER approves Tier-2 */
    KIRA_KEY_E     = 5  /* Toggles expanded full payload view */
} kira_card_key_t;

typedef enum {
    KIRA_CARD_ACT_IGNORED   = 0,
    KIRA_CARD_ACT_EXPANDED  = 1,
    KIRA_CARD_ACT_APPROVED  = 2,
    KIRA_CARD_ACT_DENIED    = 3,
    KIRA_CARD_ACT_STALE     = 4
} kira_card_action_t;

#define KIRA_TIER2_MIN_ARM_MS      400u
#define KIRA_TIER1_MAX_OPS_TURN    1u
#define KIRA_TIER1_MAX_WAL_BYTES   65536u
#define KIRA_TIER1_MIN_WAL_FREE    4u

/* Canonical target state snapshot for unforgeable TOCTOU binding */
typedef struct {
    uint64_t st_dev;
    uint64_t st_ino;
    int64_t  ctime_sec;
    int64_t  ctime_nsec;
    uint64_t st_size;
    uint8_t  has_content_sha256;
    uint8_t  content_sha256[32];
} kira_state_rev_input_t;

/* Cache-lines 2..5 (256 B EXACT): Zero-alloc SHA-256 TOCTOU-bound Action Preview Card */
typedef struct {
    uint8_t  payload_sha256_128[16];   /* +0:   128-bit truncated SHA-256 of canonical payload */
    uint8_t  state_rev_sha256_128[16]; /* +16:  128-bit truncated SHA-256 of state_rev_input */
    uint64_t wal_tx_id;                /* +32:  Handle in kira_undo_wal.c (0 if Tier 2) */
    uint32_t shown_ts_ms;              /* +40:  Monotonic ms when card became visible */
    uint32_t tier1_wal_bytes_turn;     /* +44:  Cumulative Tier-1 WAL delta in current turn */
    uint16_t arm_delay_ms;             /* +48:  Anti-mash guard (clamped >= 400 ms) */
    uint16_t blast_flags;              /* +50:  kira_blast_flags_t bitmask */
    uint8_t  risk_tier;                /* +52:  kira_risk_tier_t */
    uint8_t  status;                   /* +53:  kira_card_status_t */
    uint8_t  diff_line_count;          /* +54:  0..3 compact sanitized diff lines */
    uint8_t  expanded;                 /* +55:  0=compact, 1=full raw payload ('e') */
    uint8_t  truncated_mask;           /* +56:  bit0=verb_target, bits1..3=diff_lines[0..2] */
    uint8_t  sanitized_dropped;        /* +57:  Count of stripped ANSI/control/BiDi seqs */
    uint8_t  tier1_ops_turn;           /* +58:  Tier-1 mutation count in current turn (<=1) */
    uint8_t  _pad2;                    /* +59:  Zeroed */
    char     verb_target[40];          /* +60:  Printable-ASCII sanitized verb+target */
    char     diff_lines[3][52];        /* +100: 3 sanitized diff/evidence lines (156 B) */
} kira_action_card_t;

_Static_assert(sizeof(kira_action_card_t) == 256, "kira_action_card_t must be exactly 256 bytes");

/* Total caller-owned context: 64 + 64 + 256 = 384 B (0 B .bss) */
typedef struct {
    kira_barge_hot_t   hot;
    kira_warm_sched_t  warm;
    kira_action_card_t card;
} kira_barge_ctx_t;

_Static_assert(sizeof(kira_barge_ctx_t) == 384, "kira_barge_ctx_t must be exactly 384 bytes");

/* Public API */
void kira_barge_init(kira_barge_ctx_t *ctx, kira_kv_rewind_cap_t kv_cap, uint8_t rs_rewind_max);

/* Lock-free UI/VAD barge-in cancel (writes visible_toks release before ctrl_word acq_rel CAS) */
bool kira_barge_cancel(kira_barge_ctx_t *ctx, kira_cancel_reason_t reason,
                       uint32_t frozen_visible_toks, uint32_t now_ms);

/* Inference worker poll + safe KV rewind offset calculation */
bool     kira_barge_should_abort(const kira_barge_ctx_t *ctx);
uint32_t kira_barge_compute_kv_rewind(const kira_barge_ctx_t *ctx);

/* Deterministic <2ms fast-path classifier (allowlisted execve + depth<=32 calc) */
kira_fast_route_t kira_fast_classify(const char *input, size_t len);
bool              kira_fast_eval_calc(const char *expr, size_t len, double *out_val);

/* Prefix-warm gate (battery_pct & thermal_level synced from U7) */
uint64_t kira_warm_hash_prefix(const uint8_t *sys_prompt, size_t sys_len,
                               const uint8_t *tool_schema, size_t schema_len);
bool     kira_warm_should_run(const kira_warm_sched_t *w, uint32_t now_ms);

/* 3-Tier classifier with Tier-1 WAL overflow auto-escalation to Tier-2 */
kira_risk_tier_t kira_card_classify_tier(const kira_action_card_t *card,
                                         kira_risk_tier_t base_tier,
                                         uint16_t blast_flags,
                                         uint32_t wal_delta_bytes,
                                         uint32_t wal_free_entries);

/* Stage Tier-2 card with SHA-256 payload/state binding + ANSI/BiDi sanitization */
int kira_card_stage(kira_action_card_t *card,
                    uint16_t blast_flags,
                    const uint8_t *canonical_payload, size_t payload_len,
                    const kira_state_rev_input_t *state_rev,
                    const char *verb_target,
                    const char *const *diff_lines, uint8_t diff_count,
                    uint32_t now_ms, uint16_t arm_delay_ms);

/* 1-keystroke dispatch: NEVER approves on Tab; enforces >=400ms arming + CT SHA-256 TOCTOU */
kira_card_action_t kira_card_on_key(kira_action_card_t *card,
                                    kira_card_key_t key,
                                    uint32_t now_ms,
                                    const uint8_t *pending_payload, size_t payload_len,
                                    const kira_state_rev_input_t *current_state_rev);

/* Reset per-turn Tier-1 counters at start of each user turn */
void kira_card_begin_turn(kira_action_card_t *card);

/* Built-in selftest returning 0 on pass, negative errno on failure */
int  kira_barge_ux_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BARGE_UX_H */
```

### 3.2 Hardened Implementation Contract (`src/ai/kira_barge_ux.c`)

1. **Dependencies & Zero-BSS Discipline:**
   - Includes `"kira_barge_ux.h"`, `"kira_crypto.h"` (FIPS 180-4 SHA-256 + `kira_ct_memcmp` + `kira_secure_zero`), `"kira_undo_wal.h"` (`KIRA_UNDO_MAX_ENTRIES`), `<errno.h>`, `<math.h>`, `<string.h>`.
   - Zero static/global mutable variables (`0 B` `.bss`). Allowlist tables (`KIRA_FAST_VERBS[]`, `KIRA_EXEC_ALLOWLIST[]`) are `static const` in `.rodata`.

2. **Lock-Free Barge-In & Rewind Ordering (C2 Fix):**
   - `kira_barge_cancel()`:
     - Stores `frozen_visible_toks` via `atomic_store_explicit(&ctx->hot.visible_toks, frozen_visible_toks, memory_order_release)`.
     - Loops `atomic_compare_exchange_weak_explicit(&ctx->hot.ctrl_word, &cur, next, memory_order_acq_rel, memory_order_acquire)` to set `KIRA_CTRL_ABORT_BIT`, `reason`, and `KIRA_BG_CANCELLING` whenever state is in `{PREWARMING, PREFILL, STREAMING, TOOL_READ, TOOL_MUTATE}`.
     - Stamps `cancel_ts_ms` with `memory_order_release`.
   - `kira_barge_compute_kv_rewind()`:
     - Loads `ctrl_word` (`acquire`), then `gen = generated_toks`, `vis = visible_toks`, `sys = kv_sys_prefix`, `ckpt = kv_turn_ckpt` (`acquire`).
     - **Exact C2 clamp order:**
       ```c
       if (gen < sys) {
           return 0u; /* Cancelled during PREWARMING before sys prefix completed */
       }
       if (vis < sys) {
           vis = sys;
       }
       if (vis > gen) {
           vis = gen; /* Strictly <= generated_toks AFTER sys floor */
       }
       if (ctx->hot.kv_cap == KIRA_KV_PARTIAL_OK) {
           return vis;
       }
       if (ctx->hot.kv_cap == KIRA_KV_BOUNDED_RS &&
           (gen - vis) <= (uint32_t)ctx->hot.rs_rewind_max) {
           return vis;
       }
       return (ckpt <= gen) ? ckpt : 0u;
       ```

3. **Cryptographic Payload & State-Rev Binding (C2 Fix):**
   - `hash_state_rev_128(const kira_state_rev_input_t *in, uint8_t out[16])`: serializes `st_dev`, `st_ino`, `ctime_sec`, `ctime_nsec`, `st_size`, `has_content_sha256`, and (if present) `content_sha256[32]` in explicit little-endian byte order into `kira_sha256_ctx_t`, finalizes 32-byte digest, copies first 16 bytes (`128` bits).
   - `kira_card_stage()` computes `kira_sha256(canonical_payload, payload_len, dig)` → `payload_sha256_128[16]` and `hash_state_rev_128(state_rev, card->state_rev_sha256_128)`. Clamps `card->arm_delay_ms = (arm_delay_ms < KIRA_TIER2_MIN_ARM_MS) ? KIRA_TIER2_MIN_ARM_MS : arm_delay_ms`.
   - `kira_card_on_key()`:
     - `KIRA_KEY_ESC` → `card->status = KIRA_CARD_DENIED; kira_secure_zero(card->payload_sha256_128, 16); return KIRA_CARD_ACT_DENIED;` (works even in `ARMING`).
     - `KIRA_KEY_E` → toggles `card->expanded ^= 1u; return KIRA_CARD_ACT_EXPANDED;`.
     - `KIRA_KEY_TAB` → **ALWAYS returns `KIRA_CARD_ACT_IGNORED`** (never approves Tier-2!).
     - `KIRA_KEY_ENTER` or `KIRA_KEY_Y`:
       - Checks elapsed `(uint32_t)(now_ms - card->shown_ts_ms) >= (uint32_t)card->arm_delay_ms` (unsigned wrap-safe; rejects while `< 400 ms`).
       - Transitions `ARMING → ARMED`, recomputes `cur_payload_128` and `cur_rev_128`.
       - Constant-time verification via `kira_ct_memcmp(cur_payload_128, card->payload_sha256_128, 16) == 0` AND `kira_ct_memcmp(cur_rev_128, card->state_rev_sha256_128, 16) == 0`.
       - On mismatch → `card->status = KIRA_CARD_STALE; kira_secure_zero(card->payload_sha256_128, 16); return KIRA_CARD_ACT_STALE;`.
       - On match → `card->status = KIRA_CARD_APPROVED; kira_secure_zero(card->payload_sha256_128, 16); return KIRA_CARD_ACT_APPROVED;` (strictly single-use).

4. **ANSI / Control / BiDi Sanitizer & Explicit Truncation Marker (C2/C3 Fix):**
   - `sanitize_field()` scans UTF-8 input byte-by-byte:
     - Skips ANSI CSI (`0x1B '['` up to final byte `0x40..0x7E`) and OSC (`0x1B ']'` up to `0x07` or `0x1B '\\'`), incrementing `*dropped`.
     - Skips UTF-8 BiDi overrides/isolates (`E2 80 8B..8F`, `E2 80 AA..AE`, `E2 81 A6..A9`, `D8 9C`, `EF BB BF`) and C1 controls (`C2 80..9F`), incrementing `*dropped`.
     - Skips ASCII control chars (`< 0x20`, `0x7F`), incrementing `*dropped`.
     - Replaces any remaining non-ASCII byte (`>= 0x80`) with `'?'` (strict printable-ASCII card invariant).
     - If sanitized output exceeds `dst_cap - 1`, sets `*truncated = true` and overwrites the tail with `" [TRUNC:'e']"` (12 bytes) while keeping the final path component visible for path-like strings (`.../file.c`).

5. **Tier-1 WAL Overflow Guard (C2 Fix):**
   - `kira_card_classify_tier()` returns `KIRA_TIER_2_CONFIRM` immediately if `base_tier == KIRA_TIER_2_CONFIRM` OR any of:
     - `(blast_flags & (KIRA_BLAST_DELETE_PERM | KIRA_BLAST_NET_EGRESS | KIRA_BLAST_SYS_CONFIG | KIRA_BLAST_EXEC_SHELL | KIRA_BLAST_MULTI_TARGET)) != 0`
     - `card->tier1_ops_turn >= KIRA_TIER1_MAX_OPS_TURN` (`1`)
     - `wal_delta_bytes > KIRA_TIER1_MAX_WAL_BYTES` (`65536`) or `(card->tier1_wal_bytes_turn + wal_delta_bytes) > KIRA_TIER1_MAX_WAL_BYTES`
     - `wal_free_entries < KIRA_TIER1_MIN_WAL_FREE` (`4`, leaving safety margin in `KIRA_UNDO_MAX_ENTRIES = 64`).

6. **Fast-Path Allowlist & Bounded Calculator (C2 Fix):**
   - `KIRA_ROUTE_APP_LAUNCH` (`open <name>`): accepts ONLY names matching `static const char *const KIRA_EXEC_ALLOWLIST[]` (e.g., `"files"`, `"term"`, `"settings"`, `"browser"`, `"editor"`, `"calc"`) with strict `[a-z0-9._-]` validation (no `/`, `..`, spaces, `;`, `|`, `&`, `$`, backticks). Unlisted targets fall back to `KIRA_ROUTE_LLM`.
   - `KIRA_ROUTE_CALC`: recursive-descent parser for `+ - * / ( )` with `depth` counter hard-capped at `KIRA_CALC_MAX_DEPTH = 32` (returns `false` on `depth > 32`, division by zero, or non-finite result).

---

## 4. `Makefile` Wiring, Linkage Verification & Binary Footprint Delta

### 4.1 Exact `Makefile` Change (`build/kira-ai`, Line 26)
Append `src/ai/kira_ctx_compact.c src/ai/kira_barge_ux.c` to the `build/kira-ai` prerequisite list (preserving `-Wl,-z,now -Wl,--gc-sections $^ -lm -o $@` untouched):

```makefile
build/kira-ai: ... src/ai/kira_lora_mux.c src/ai/kira_filtered_rag.c src/common/kira_rundown.c src/ai/kira_ctx_compact.c src/ai/kira_barge_ux.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wl,-z,now -Wl,--gc-sections $^ -lm -o $@
```
*(Wire `kira_ctx_compact_selftest()` and `kira_barge_ux_selftest()` into `src/ai/kira_ai.c` under `--selftest` so `make test` exercises both modules automatically.)*

### 4.2 Strict Shared-Library Linkage Audit (`readelf -d build/kira-ai`)
- **`libm.so.6`:** Used strictly by `U7` (`expf`, `log1pf`, `isfinite`) and `U6` (`isfinite` in `kira_fast_eval_calc`). Already linked via `-lm`.
- **`libc.so.6`:** Used for POSIX `open`/`read`/`close`/`clock_gettime`/`snprintf`/`memcpy`/`memset`.
- **Zero extra DSOs:** `_Atomic uint32_t` and `_Atomic uint64_t` compile to native x86_64 (`lock cmpxchg`, `mov`) and aarch64 (`ldaxr`/`stlxr`) instructions — **no `-latomic`, no `-lpthread`, no external libraries**. `DT_NEEDED` remains strictly **`libm.so.6` + `libc.so.6`**.

### 4.3 Section & 6-Binary Cap Footprint Audit (`-std=c11 -O2 -ffunction-sections -fdata-sections`)

| Module | Est. `.text` | `.rodata` | `.bss` | `.data` | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `src/ai/kira_ctx_compact.o` (`U7`) | **~3.45 KiB** (3,530 B) | ~128 B | **0 B** | **0 B** | Includes Stage-2 guard, saturating math, 64-bit battery power, non-cancelling digest, U6 hint export. |
| `src/ai/kira_barge_ux.o` (`U6`) | **~3.55 KiB** (3,635 B) | ~480 B | **0 B** | **0 B** | Reuses `kira_crypto.c` SHA-256 (`0 B` dup); includes BiDi/ANSI sanitizer, bounded calc, allowlist. |
| **Combined Wave 39 `kira-ai` Delta** | **~7.00 KiB** (~7.16 KB) | **~608 B** | **0 B** | **0 B** | **+0.17% of 4.000 MiB cap** |
| **Projected 6-Binary Total (`make size`)** | **~1,528,750 B (`1.458 MiB`)** | — | **0 B Δ** | — | Baseline `1,520,992 B` (`1.451 MiB`) → **`2.542 MiB` headroom** under `4.000 MiB` cap. |

---

## 5. Mandatory Unit Test Vectors (`--selftest` & Standalone C11 Suite)

### 5.1 `U7` (`kira_ctx_compact_selftest`) — 10 Required Vectors
1. **ABI Layout:** `_Static_assert` on all 7 structs (`48, 32, 32, 80, 16, 48, 112 B`).
2. **KV-Cache Hysteresis Hold:** `active_tokens >= soft_trigger` but `candidate_reclaim < min_reclaim_tokens` and `< hard_cap` → `turns_masked == 0`, `kv_invalidate_from_turn == UINT32_MAX`.
3. **Retry-Aware Window Preservation:** Append 8 OK turns + 10 `KIRA_TURN_RETRY_FAIL` turns → only 1 most recent retry obs stays unmasked; earlier OK turns are NOT pushed out of `M = 8`.
4. **C1/C2 Stage-2 Infinite-Loop Guard:** Fill `turns[]` exclusively with `KIRA_TURN_PINNED` turns whose sum exceeds `hard_cap_tokens` → `kira_ctx_compact_step()` terminates in 1 scan with `turns_evicted == 0` and `(epoch_flags & KIRA_EPOCH_CAP_UNMET) != 0`.
5. **C2 `active_tokens` Underflow Guard:** Mutate policy `stub_token_cost` between mask and evict (or pass `obs_tokens < stub_token_cost`) → `active_tokens` stays `>= 0` (never wraps to `> 4e9`).
6. **C1/C2 `decay_tau_turns` NaN/Zero Guard:** Pass `decay_tau_turns = 0.0f` and `NAN` to `kira_ctx_init()` → clamped to `1.0f`; Stage-2 evicts lowest-salience oldest turn deterministically.
7. **C2 Buffer-Full Pinned-Slot Preservation:** Fill `turn_cap = 8` with 2 `PINNED` turns at `[0..1]`, 4 `EVICTED` turns, 2 live turns → `kira_ctx_record_turn()` compacts evicted slots, preserves `[0..1]` untouched, succeeds (`0`); filling all 8 with live turns returns `-ENOSPC` without overwriting slot `0`.
8. **C2 Non-Cancelling Tool Digest:** Evict 2 turns with identical `tool_hash = 0xDEADBEEFCAFEBABEULL` → `digest.tool_digest != 0`.
9. **C2 64-Bit Battery Power Math:** Synthetic sysfs fixture with `current_now = -3500000` (µA, negative discharging!) and `voltage_now = 12400000` (µV) → `last_power_uw == 43400000` (43.4 W, no 32-bit wrap) → triggers `KIRA_TRIP_POWER_WATTAGE` and `KIRA_BUDGET_TRIPPED`.
10. **C1/C3 Telemetry Bridge:** `kira_quota_export_barge_hints()` exports `battery_pct = 12`, `thermal_level = 2` directly into `U6` `kira_warm_sched_t`.

### 5.2 `U6` (`kira_barge_ux_selftest`) — 10 Required Vectors
1. **C1/C2 x86_64 ABI & Lock-Free Checks:** `_Static_assert` on `hot == 64`, `warm == 64`, `card == 256`, `ctx == 384`, `ATOMIC_INT_LOCK_FREE == 2`, `ATOMIC_LLONG_LOCK_FREE == 2`.
2. **C2 `PREWARMING` Rewind Clamp:** `kv_sys_prefix = 128`, `generated_toks = 40`, `visible_toks = 0` → `kira_barge_compute_kv_rewind()` returns **`0`** (never `128 > 40`).
3. **SWA/Hybrid Checkpoint Rewind:** `kv_cap = KIRA_KV_CHECKPOINT`, `kv_turn_ckpt = 256`, `generated_toks = 320`, `visible_toks = 290` → returns **`256`** (never illegal partial slice `290`).
4. **C2 `Tab` Never Approves Tier-2:** Stage Tier-2 card at `t = 1000 ms`, advance to `t = 2000 ms` (`>= 400 ms` armed), send `KIRA_KEY_TAB` → returns `KIRA_CARD_ACT_IGNORED`, `status` stays `KIRA_CARD_ARMING`/`ARMED` (never `APPROVED`).
5. **C2 Anti-Mash `>= 400 ms` Guard:** Stage with requested `arm_delay_ms = 100` (clamped to `400`), send `KIRA_KEY_ENTER` at `t + 399 ms` → `KIRA_CARD_ACT_IGNORED`; at `t + 400 ms` → `KIRA_CARD_ACT_APPROVED` and `payload_sha256_128` zeroed (second `Enter` fails).
6. **C2 SHA-256 TOCTOU Drift Detection:** Modify `ctime_nsec` by `+1` (even with unchanged `mtime`/`st_ino`) or flip 1 bit in `pending_payload` before `KIRA_KEY_ENTER` → `KIRA_CARD_ACT_STALE`, `card.status == KIRA_CARD_STALE`.
7. **C2/C3 ANSI + BiDi + Truncation Sanitization:** Stage diff line containing `"\x1b[31mrm -rf /\x1b[0m \xE2\x80\xAEtxt.gnp"` and a 90-byte payload → output is strictly printable ASCII (`0x20..0x7E`), `sanitized_dropped >= 3`, `truncated_mask != 0`, and ends with `" [TRUNC:'e']"`.
8. **C2 Tier-1 WAL Overflow Auto-Escalation:** First Tier-1 op (`delta = 4096 B`, `wal_free = 60`) → `KIRA_TIER_1_UNDO_FIRST`; second op in same turn (`tier1_ops_turn == 1`) OR `delta = 70000 B` OR `wal_free = 3` OR `KIRA_BLAST_MULTI_TARGET` → auto-escalated to `KIRA_TIER_2_CONFIRM`.
9. **C2 Fast-Path Allowlist & Calc Depth Guard:** `"open files"` → `KIRA_ROUTE_APP_LAUNCH`; `"open /bin/sh;rm -rf /"` → `KIRA_ROUTE_LLM`; `"=((((...35 parens...1))))"` → `kira_fast_eval_calc()` returns `false` (depth cap `32`); `"=(12+8)*3/4"` → `true`, `15.0`.
10. **Prefix-Warm Gate with `U7` Hints:** `thermal_level == 2` or `battery_pct == 14` → `kira_warm_should_run()` returns `false`; nominal thermal (`0`), `battery_pct == 80`, cooldown & debounce satisfied → returns `true`.


---

## Section S6: Adversarial Audit — Slop, Ghost-Linked Dead Code & True Binary Footprint

# KiraOS v0.1.0-alpha — RFC Wave 39 Subagent S6 Audit
## Slop, Dead-Code, Struct-Bloat & Binary-Footprint Audit

- **Auditor:** Subagent S6 (Slop, Dead-Code & Binary-Footprint Auditor)
- **Date:** 2026-12-12
- **Scope:** `Makefile`, `src/ctl/kira_ctl_main.c`, binary entrypoints (`kira_init.c`, `kira_run.c`, `kira_pkg.c`, `kira_ai.c`, `kira_compositor.c`), Wave 36/37 headers, `docs/research/RFC_WAVE36_RESEARCH_TO_CODE_v0.1.0-alpha.md`, and `docs/research/QNA_INDEX.md`.
- **Verdict:** **CONDITIONAL GO (BLOCK NEW MODULES UNTIL GHOST-LINKING & 150 KiB STACK STRUCT ARE FIXED)**

---

## 1. Executive Smoking Gun: The `+208 B` Ghost-Link Paradox

Comparing the verified 6-binary footprint from `RFC_WAVE36_RESEARCH_TO_CODE_v0.1.0-alpha.md` (line 9) against the current post-Wave-37 build:

| Metric | Wave 36 Baseline | Current (Post-Wave 37) | Delta |
| :--- | ---: | ---: | ---: |
| **6-Binary Total (Bytes)** | `1,520,784 B` | `1,520,992 B` | **`+208 B`** |
| **6-Binary Total (MiB)** | `1.450 MiB` | `1.451 MiB` | `+0.0002 MiB` |
| **New C11 Modules Added to `Makefile`** | — | **10+ modules** (`N123`–`N136`, `T1`–`T4`) | — |

**Root Cause:** `Makefile` (lines 2, 16, 20, 24, 28, 32, 36) compiles and links every binary with `-ffunction-sections -fdata-sections -Wl,--gc-sections`. Adding `.c` files to `Makefile` prerequisites without calling them from the binary's `main()` or `--selftest` causes `ld --gc-sections` to **silently dead-strip 100% of their `.text` and `.rodata`**. Standalone unit tests pass, `make` emits 0 warnings, and `make size` barely moves (`+208 B` of ELF alignment/string-table noise) — giving a false illusion of "wired into production binaries."

---

## 2. Ruthless Dead-Code & Unwired `.c` File Audit

Cross-checking every binary's `Makefile` source list against `#include` directives in its entrypoint reveals **17 recently added Wave 36/37 modules** that are linked in `Makefile` yet completely unreferenced by their daemon entrypoint (plus broad legacy link-list bloat across all 6 targets):

### 2.1 Confirmed Unwired ("Ghost-Linked") Wave 36/37 Modules

| Target Binary | `Makefile` Line | Linked `.c` Count | Entrypoint `#include` Count | Confirmed Unwired Wave 36/37 `.c` Files (Stripped by `--gc-sections`) |
| :--- | :---: | :---: | :---: | :--- |
| `build/kira-init` | L14 | 90 | 18 | `src/init/kira_fast_lpc.c` (`N129`), `src/init/kira_power_tree.c` (`N131`), `src/common/kira_rundown.c` (`N136`) |
| `build/kira-run` | L18 | 81 | 35 | `src/runtime/apple/kira_mach_bridge.c` (`N123`), `src/runtime/apple/kira_argbuf_vk.c` (`N124`), `src/runtime/android/kira_gpu_ioctl.c` (`N127`), `src/runtime/core/kira_fast_acl.c` (`N134`), `src/runtime/core/kira_obj_table.c` (`N133`), `src/runtime/core/kira_proto_vm.c` (`N132`), `src/common/kira_rundown.c` (`N136`) |
| `build/kira-pkg` | L22 | 51 | 9 | `src/pkg/kira_keyseal.c` (`N128`), `src/pkg/kira_hive_wal.c` (`N135`) |
| `build/kira-ai` | L26 | 56 | 33 | `src/ai/kira_mcp_pin.c` (`T1`, also absent from `src/ai/kira_jsonrpc.c`), `src/ai/kira_turbo_kv.c` (`T2`), `src/ai/kira_lora_mux.c` (`T3`), `src/ai/kira_filtered_rag.c` (`T4`), `src/common/kira_rundown.c` (`N136`) |
| `build/kira-compositor` | L30 | 108 | 33 | `src/compositor/kira_syncobj.c` (`N126`), `src/compositor/kira_scene_veil.c` (`N125`), `src/compositor/kira_spatial_strip.c` |
| `build/kira-ctl` | L34 | 26 | 18 | `src/ctl/kira_scx_guard.c` (`N127` — `kira_ctl_main.c:89` only includes `kira_scx_watch.h`) |

> **Note on Legacy Link-List Bloat:** Across the 6 binaries, `Makefile` compiles **412 `.c` translation units** (including shared `src/common/*`), while the 6 main entrypoints only directly `#include` ~146 headers. Even accounting for transitive calls between helper modules, a large fraction of older `.c` files in `kira-init` (90 files) and `kira-compositor` (108 files) are compiled on every `make clean && make` only to be discarded by `--gc-sections`.

### 2.2 Confirmed Code Duplication & Architecture Drift

1. **Duplicate FIPS 180-4 SHA-256 in `kira_lora_mux.h/.c`:**
   - `include/kira_lora_mux.h:117-119` declares a standalone `kira_lora_mux_sha256()` ("Self-contained FIPS 180-4 SHA-256 helpers") even though `build/kira-ai` (`Makefile:26`) already links `src/common/kira_crypto.c` (`kira_sha256()`).
2. **Overlapping `sched_ext` Watchers (`kira_scx_watch.c` vs `kira_scx_guard.c`):**
   - `include/kira_scx_watch.h` (29 lines) already reads `<sys_root>/kernel/sched_ext/state` and formats JSON for `kira-ctl sched-status`.
   - `include/kira_scx_guard.h` (`N127`) duplicates sysfs state parsing (`kira_scx_parse_sysfs_state`, `kira_scx_guard_read_sysfs`) and JSON formatting (`kira_scx_guard_format_fallback`) in a separate `.c` file instead of extending `kira_scx_watch.c`.
3. **RFC-W36 Spec Drift (Separate Files Instead of Extensions):**
   - `RFC_WAVE36` line 29 specified extending `src/runtime/apple/kira_metal_vk.c` for `N124 Kira-ArgBufVK`; instead a separate `src/runtime/apple/kira_argbuf_vk.c` was added.
   - `RFC_WAVE36` line 31 specified extending `src/ai/kira_paged_kv_quant.c` for `T2 Kira-TurboKV`; instead a separate `src/ai/kira_turbo_kv.c` was added.
   - `build/kira-ai` also carries parallel pairs: `kira_rag_index.c` + `kira_filtered_rag.c`, `kira_lora.c` + `kira_lora_mux.c`, `kira_spec_decode.c` + `kira_suffix_spec.c`.
4. **Duplicate `#include` in `src/ai/kira_ai.c`:**
   - `#include "kira_gguf.h"` appears twice: line 37 and line 48.
5. **Monolithic Entrypoint Bloat & Boilerplate:**
   - `src/runtime/core/kira_run.c`: **7,411 LOC** (`292,922 B`)
   - `src/pkg/kira_pkg.c`: **6,792 LOC** (`259,641 B`)
   - `src/ctl/kira_ctl_main.c`: **6,151 LOC** (`238,571 B`) — repeats identical `for (int i = arg_idx + 1; i < argc; i++)` `--json` parsing loops across `kabi-audit`, `train-status`, `diag-view`, `policy-status` (lines 5975–6022), where `(void)json_mode;` is even silently discarded in all 4 subcommands!
   - `src/ctl/kira_ctl_main.c:99-100`: Conflicting default init socket macros (`KIRA_CTL_DEFAULT_INIT_SOCK "/run/kira-init.sock"` vs `KIRA_CTL_DEFAULT_BOOT_PLAN_SOCK "/run/kira/init.sock"`).
   - `src/ai/kira_ai.c`: **6,043 LOC** (`243,461 B`)
   - `src/init/kira_init.c`: **4,091 LOC** (`165,569 B`)

---

## 3. Oversized Structs & Stack-Frame Audit

| Struct | Header | Exact / Computed Size | Severity | Issue & Fix |
| :--- | :--- | ---: | :---: | :--- |
| `kira_frag_index_t` | `include/kira_filtered_rag.h:59-78` | **`~153,620 B` (`150.0 KiB`)** | **P0** | `128 docs * (~1,200 B/doc)` (`64 terms * 16 B` + `128 B path` + metadata). Stack-allocating this triggers 37+ `-fstack-clash-protection` probe pages and blows L1d cache (32–48 KiB). Shrink `KIRA_FRAG_MAX_DOCS` to `64`, `KIRA_FRAG_MAX_DOC_TERMS` to `32`, pack `kira_frag_term_t` (`uint32_t hash32; uint16_t tf;`, 8 B -> `256 B/doc`), or require caller-supplied external buffer/arena -> cuts struct from **`150 KiB` to `<= 24 KiB` (`-84%`)**. |
| `kira_hive_t` | `include/kira_hive_wal.h:125-135` | **`~16,472 B` (`16.1 KiB`)** | **P2** | Embeds both `entries[64]` (`8,192 B`) and full shadow copy `tx_entries[64]` (`8,192 B`). Acceptable if kept off deep call stacks, or reduce shadow buffer to a bounded dirty-delta ring (`16` slots = `2 KiB`) -> cuts to `~10.3 KiB`. |
| `kira_obj_table_t` | `include/kira_obj_table.h:74-102` | `~5,140 B` (`5.0 KiB`) | **P3** | Compact, but `kira_obj_info_t` (L85–93) duplicates 7 fields of `kira_obj_entry_t` (L74–83) instead of embedding `kira_obj_info_t info; bool active;`. |
| `kira_proto_vm_t` | `include/kira_proto_vm.h:83-123` | `~4,144 B` (`4.0 KiB`) | OK | Clean 64 B/VAD x 64 regions. |
| `kira_mcp_pin_table_t` | `include/kira_mcp_pin.h:33-45` | `~4,140 B` (`4.0 KiB`) | OK | Clean 129 B/entry (padded 132 B) x 32 tools. |
| `kira_turbo_kv_vec_t` | `include/kira_turbo_kv.h:23-29` | `76 B` | OK | Tight packed 3-bit + 1-bit QJL representation. |

---

## 4. Redundant Wave Comments, Version Drift & Doc Clutter

1. **Stale Version Header in `src/ai/kira_jsonrpc.c:2`:**
   - Reads `KiraOS v1.3.0 JSON-RPC 2.0 & KiraMCP v2 Wire Codec` — violates the strict `v0.1.0-alpha` honest-versioning policy.
2. **Hardcoded Stale Module-Count Banner in `src/compositor/kira_compositor.c:95`:**
   - Hardcodes `"echo 'HEALTHY | 276 C11 Mods | 0 Errs'"` inside `kcomp_capture_term_once()`.
3. **Internal Cycle/Score Metadata Leaked into Production C Headers:**
   - `include/kira_filtered_rag.h:13` (`AI Cycle 13 #4, 80.7/100`), `include/kira_lora_mux.h:9` (`AI Cycle 13 #3, 83.7/100`), `include/kira_turbo_kv.h:13` (`AI Cycle 13 #2, 86.0/100`), `include/kira_mcp_pin.h:13` (`AI Cycle 13 #1, 89.7/100`) embed internal research scoring tags in public C headers. Strip cycle/score tags; keep concise technical docstrings only.
4. **`docs/research/QNA_INDEX.md` Clutter & Staleness:**
   - Line 5 header still reads `## Completed Subsystem Studies (82 OS Subsystems Complete)` despite 100 completed studies.
   - Lines 77–101 list **22+ historical wave-numbered RFC files** (`RFC_WAVE11` through `RFC_WAVE32`, missing `W33`–`W36`), directly contradicting `RFC_WAVE36` Q5 (*"zero wave-numbered clutter docs"*). Archive closed RFCs (`RFC_WAVE11`–`RFC_WAVE36`) into `docs/research/archive/` and keep only the single active Wave 39 RFC in `docs/research/`.

---

## 5. Exact Wave 39 Binary-Size Budget Calculation

- **Hard 6-Binary Cap:** `4.000 MiB` = **`4,194,304 B`**
- **Current Verified 6-Binary Total:** **`1,520,992 B`** (`1.4505 MiB` -> **`1.451 MiB`**, **`36.26%`** of cap)
- **Current Hard Headroom:** `4,194,304 - 1,520,992` = **`2,673,312 B`** (**`2.549 MiB`**)

### Wave 39 Budget Breakdown (Accounting for True Un-Ghosting Cost)

| Budget Component | Target Binaries | Estimated `.text`/`.rodata` Delta | Static `.bss` |
| :--- | :--- | ---: | :---: |
| **A. Wire 17 Ghost-Linked Wave 36/37 Modules** (`N123`–`N136`, `T1`–`T4`) | All 6 binaries | `+65.5 KiB` to `+68.0 KiB` (`+67,072` to `+69,632 B`) | `0 B` |
| **B1. `U7 Kira-CtxCompact` (87.0, `BUILD_NOW`)** | `kira-ai` | `<= +4.5 KiB` (`+4,608 B`) | `0 B` |
| **B2. `U6 Kira-BargeUX` (81.7, `BUILD_NOW`)** | `kira-ai`, `kira-compositor` | `<= +3.5 KiB` (`+3,584 B`) | `0 B` |
| **B3. `U4 Kira-DualFlow` trimmed MCP 2026 gate (71.3, `BUILD_NEXT`)** | `kira-ai` | `<= +3.0 KiB` (`+3,072 B`) | `0 B` |
| **B4. `U5` Salvage (RRF + atomic `TombBitmap` in `kira_filtered_rag.c`)** | `kira-ai` | `<= +1.0 KiB` (`+1,024 B`) | `0 B` |
| **B5. Wave 38/39 Cross-OS P0 Subset (`N137`–`N151` top picks)** | `kira-init`, `kira-run`, `kira-pkg`, `kira-compositor` | `<= +28.0 KiB` (`+28,672 B`) | `0 B` |
| **C. Wave 39 Slop-Removal Reclaim** (SHA-256 dedup, `scx_guard` merge, CLI arg helper) | `kira-ai`, `kira-ctl`, `kira-run` | `-7.3 KiB` to `-11.3 KiB` (`-7,475` to `-11,571 B`) | `0 B` |
| **Projected Net Wave 39 Delta** | **All 6 binaries** | **`+94.2 KiB` to `+100.7 KiB` (`+96,461` to `+103,117 B`)** | **`0 B`** |
| **Projected Wave 39 6-Binary Total (Target w/ Cleanup)** | **All 6 binaries** | **`~1,620,013 B` (`1.545 MiB` / `38.6%` of cap)** | **`0 B`** |
| **Projected Wave 39 6-Binary Total (Worst-Case Pre-Cleanup)** | **All 6 binaries** | **`1,631,584 B` (`1.556 MiB` / `38.9%` of cap)** | **`0 B`** |
| **Remaining Headroom Post-Wave 39** | **All 6 binaries** | **`2,562,720 B` to `2,574,291 B` (`2.444`–`2.455 MiB`)** | — |

- **Recommended Wave 39 Hard CI Gate:** `<= 1.600 MiB` (`1,677,722 B`, `<= 40.0%` of the `4.000 MiB` cap), with a mandatory **"Non-Zero Symbol Gate"** verifying every `.c` listed in `Makefile` contributes at least one live symbol (or is explicitly removed from `Makefile`).

---

## 6. Concrete Wave 39 Slop-Removal Action Plan (Ordered by Priority)

1. **[P0 — Wire or Delete the 17 Ghost-Linked Modules]:** Wire `kira_fast_lpc`, `kira_power_tree`, `kira_rundown`, `kira_mach_bridge`, `kira_argbuf_vk`, `kira_gpu_ioctl`, `kira_fast_acl`, `kira_obj_table`, `kira_proto_vm`, `kira_keyseal`, `kira_hive_wal`, `kira_mcp_pin` (into `kira_jsonrpc.c`), `kira_turbo_kv`, `kira_lora_mux`, `kira_filtered_rag`, `kira_syncobj`, `kira_scene_veil`, and `kira_scx_guard` into live command paths + `--selftest`, OR remove any deferred module from `Makefile`. Add a `make` / QA check using `nm` or `-Wl,--print-gc-sections` to ban silent ghost-linking.
2. **[P0 — Shrink `kira_frag_index_t` from `150 KiB` to `<= 24 KiB`]:** In `include/kira_filtered_rag.h`, cap `KIRA_FRAG_MAX_DOCS` to `64`, `KIRA_FRAG_MAX_DOC_TERMS` to `32`, and pack `kira_frag_term_t` to 8 bytes (`uint32_t hash32; uint16_t tf; uint16_t pad;`), eliminating 37-page stack-clash probes.
3. **[P1 — Deduplicate Crypto & `sched_ext` Watchers]:**
   - Delete `kira_lora_mux_sha256()` from `src/ai/kira_lora_mux.c` / `include/kira_lora_mux.h` and call `kira_sha256()` from `src/common/kira_crypto.c` (`-1.2 KiB`).
   - Merge `src/ctl/kira_scx_guard.c` into `src/ctl/kira_scx_watch.c` (single `/sys/kernel/sched_ext/state` reader + hysteresis watchdog wired into `kira-ctl sched-status`) and delete the redundant `.c`/`.h` (`-1.3 KiB`).
4. **[P1 — Clean `kira_ctl_main.c` & `kira_ai.c` Boilerplate]:**
   - Deduplicate `kira_ctl_main.c:5975-6022` with a shared `parse_json_only_args()` helper and honor `json_mode` instead of `(void)json_mode;` (`-4` to `-8 KiB`).
   - Unify `KIRA_CTL_DEFAULT_INIT_SOCK` and `KIRA_CTL_DEFAULT_BOOT_PLAN_SOCK` (`kira_ctl_main.c:99-100`) to a single canonical `/run/kira/init.sock` path.
   - Remove the duplicate `#include "kira_gguf.h"` at `src/ai/kira_ai.c:48`.
5. **[P2 — Purge Version Drift, Stale Banners & Wave-Numbered Doc Clutter]:**
   - Fix `src/ai/kira_jsonrpc.c:2` (`v1.3.0` -> `v0.1.0-alpha`).
   - Replace hardcoded `276 C11 Mods` string in `src/compositor/kira_compositor.c:95` with dynamic/clean status text.
   - Strip internal `AI Cycle 13 #N, XX.X/100` scoreboard tags from public headers (`kira_filtered_rag.h`, `kira_lora_mux.h`, `kira_turbo_kv.h`, `kira_mcp_pin.h`).
   - Update `docs/research/QNA_INDEX.md:5` (`82` -> `100 OS Subsystems Complete`) and move closed `RFC_WAVE11`–`RFC_WAVE36` docs into `docs/research/archive/`.
6. **[P2 — Enforce Rejections & Zero-Extension-Drift in Wave 39]:**
   - Keep `U3 Kira-LatentKV` (`56.0`) and `U2 Kira-LayerSkipSpec` (`47.0`) permanently out of the tree.
   - Extend existing files in place (`U5` salvage into `kira_filtered_rag.c`, `N124` into `kira_metal_vk.c`, `T2` into `kira_paged_kv_quant.c`) instead of spawning parallel shadow modules.


---

## Section S7: External OSS Developer Experience (DevEx) & Maintainer Credibility Audit

# KiraOS v0.1.0-alpha — Wave 39 External OSS Developer Appeal & DevEx Audit (Subagent S7)

**Date:** 2026-12-12  
**Auditor Role:** S7 — External Open-Source Developer Appeal & DevEx Auditor  
**Perspective:** First-time skeptical C11 / Linux / macOS / Apple Silicon systems developer visiting `https://github.com/ReetuBaj/KiraOS`  
**Files Audited:** `README.md` (L1–L91), `Makefile` (L1–L73), `docs/research/QNA_INDEX.md` (L1–L60, L263–L292), `CONTRIBUTING.md` (L1–L95)

---

## Executive Verdict

KiraOS has a genuinely appealing core hook for systems developers: **six small, zero-warning strict ISO C11 binaries (`-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Werror`), minimal link dependencies (`libc`/`libm`), and a real CI + bootable UEFI ISO pipeline**.

However, as the repo stands today, a serious external C11, Linux, or macOS/Apple Silicon developer will likely **bounce within 90 seconds** due to five unmistakable friction points and "AI-slop tells":
1. A monolithic, Linux/GCC-only `Makefile` that breaks on macOS/Apple Silicon on command #1 and hides a massive `--gc-sections` dead-code smell (e.g., 108 `.c` files linked into a 229 KiB compositor).
2. A 71 KiB `docs/research/QNA_INDEX.md` packed with self-graded LLM "10-Agent Self-Reward Scoreboards" **and** explicit references to leaked proprietary Windows source archives (`windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) — an immediate legal/IP red flag for corporate and OSS contributors.
3. A credibility gap between ambitious claims ("replaces heavy desktop/systemd stacks", "universal multi-OS runtime", glossy 1080p desktop screenshot) and euphemistic reality ("launch planning", "descriptor", HTML/JS Node shell vs. C11 Wayland compositor).
4. Stale/broken contributor docs (`CONTRIBUTING.md` points to nonexistent `src/kira_*.c` paths and `kiraos-os/`, `README.md` hardcodes wave IDs `w28`/`w31`/`w33` and brittle check counts like `204/204` while `kira-security-gate.sh` currently fails).
5. Zero instant, runnable first-impression demo (`make demo` / `make demo-macos` absent; `make test` runs bare `./build/kira-compositor` without `--selftest` or `timeout`).

---

## Top 5 Friction Points & "AI-Slop Tells"

### 1. The 108-File `--gc-sections` Illusion & Broken macOS / Apple Silicon DevEx (`Makefile`)
- **Immediate macOS / Apple Silicon failure:** `Makefile` hardcodes `CC := gcc` (L1) and GNU/Linux-only flags (`-D_FORTIFY_SOURCE=3`, `-fstack-clash-protection`, `-Wl,-z,now`, `-Wl,--gc-sections`). The `README.md` Quickstart uses `make -j$(nproc)` (L22), and `make size` uses GNU `size -B` and `stat -c '%8s  %n'` (L62–L63). On macOS/Apple Silicon (Apple Clang, `ld64`, BSD `stat`, no `nproc`), **every single Quickstart command fails immediately**.
- **No incremental builds or header tracking:** Lines 14, 18, 22, 26, 30, and 34 compile 26 to 108 `.c` files in single-line `$(CC) ... $^ -o $@` invocations with zero `.o` object files and zero `-MMD -MP` header dependency tracking. Touching a single header or `.c` file forces a full recompile of the entire binary.
- **The `--gc-sections` dead-code smell:** `build/kira-compositor` links **108 `.c` files** (AV1, HEVC, MP4, PDF, SVG, JPEG, Opus, FLAC, AAC, PipeWire, ALSA, Bluetooth HCI, FSR upscale, HDR tonemap, DRM atomic, 10 Wayland protocols) yet outputs **~229 KiB** (`README.md` L40, `Makefile` L30–L32). `build/kira-pkg` links **51 `.c` files** (TLS 1.3, QUIC, HTTP/3 QPACK, SSH wire, WireGuard Noise, BGP RPKI, FIDO2 CBOR, Passkey ECDSA, ACME JWS, DoH, BBR) into **~205 KiB** (`Makefile` L22–L24). Any seasoned C systems programmer immediately concludes that `-ffunction-sections -fdata-sections -Wl,--gc-sections` is silently discarding vast amounts of unreached or toy-stub code — the classic signature of an AI-generated "kitchen-sink OS."
- **Unsafe `make test` target:** `Makefile` L38–L44 runs `--selftest` on 5 binaries, but invokes `./build/kira-compositor` with **no `--selftest` flag and no `timeout`**, making an external developer worry it will grab a VT/DRM device or hang.

### 2. Legal/IP Red Flag & Self-Grading LLM Theater in `docs/research/QNA_INDEX.md`
- **IP / Clean-Room Liability (L3):** Line 3 explicitly states that studies analyze `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip` locally. Even with a "Clean-Room Policy" disclaimer, serious OSS contributors (especially anyone employed at a tech company with strict IP hygiene) **will refuse to contribute** to a repo whose public documentation cites leaked proprietary OS source trees without an independent legal clean-room wall.
- **Unmistakable AI-Slop Tells (L263–L291):**
  - **Self-graded agent scoreboards:** *"Milestone Study 100 — AI Intelligence Self-Reward Cycle 14 (7 Researchers U1–U7 + 3 Adversarial Critics C1–C3)"*, *"Wave 38 10-Agent Live-Internet Cross-OS ... 10-Agent Mean 86.6/100"*, *"Peer-Reward Scoreboard"*, *"KiraOS-First inventions"*, and 151 invented internal codenames (`N1`–`N151`, `U1`–`U7`, `T1`–`T7`, `S1`–`S7`).
  - **Broken doc hygiene:** Line 5 claims `(82 OS Subsystems Complete)` while the table runs to Study `100` (skipping Study `96` between L287 and L288), and the Markdown table schema silently changes at L279 (shifting from 4 columns `| # | Subsystem | Study Document | Focus |` to `| # | [link] | Summary | Date |`).
  - To an external systems maintainer, 100 AI-generated research memos with self-awarded 87/100 scores inside a `v0.1.0-alpha` repo signals **documentation inflation over working software**.

### 3. Capability-vs-Reality Credibility Gap & Unclear Renderer Provenance (`README.md`)
- **Overclaiming vs. euphemisms:** `README.md` opens with *"universal multi-OS runtime environment"* (L8) and *"replaces heavy desktop/systemd stacks"* (L32), then lists `kira-run` as *"Universal app dispatcher (ELF64, PE/Proton/DXVK, APK/Waydroid, Mach-O/IPA)"* (L37) and `src/pkg/` as *"TLS/QUIC/SSH/X.509/FIDO2"* (L56). Down in the support matrix (L73–L83), macOS, iOS, Android, and Windows are quietly qualified as *"launch planning"*, *"inspection"*, or *"descriptor & FairPlay fail-closed guard"*. Experienced OSS devs read *"launch planning"* as **"does not actually run the binary."**
- **Screenshot provenance ambiguity:** `README.md` L10 displays a polished `1920x1080` desktop screenshot (`kiraos_v0.1.0-alpha_shell_w28_final_1920x1080.png`) right above the table describing `build/kira-compositor` (~229 KiB C11 DRM/KMS Wayland glass shell), while L63 mentions `shell/ # HTML/JS desktop shell & local Node bridge` in passing. Not explicitly stating whether the hero screenshot comes from the C11 Wayland compositor or a Chromium/HTML prototype triggers immediate distrust.

### 4. Stale Paths, Hardcoded Wave Artifacts & Internal Jargon (`README.md` & `CONTRIBUTING.md`)
- **Broken paths in `CONTRIBUTING.md`:** Good First Issues (L79–L84) direct new contributors to `src/kira_drm.c`, `src/kira_drm_atomic.c`, `src/kira_wayland_*.c`, `src/kira_locale.c`, and `src/kira_utf8.c` — **none of which exist** after the subsystem refactor into `src/compositor/` and `src/common/`. Line 36 also instructs running `make` from `kiraos-os/`, whereas `git clone` creates `KiraOS/`.
- **Brittle hardcoded metrics & wave jargon:** `README.md` embeds internal wave identifiers (`w28_final`, `--w31-check`, `test_w33_*`, `Check 91a/91b`) and exact counts (`~1.43 MiB`, `418 checks`, `204/204`) that drift every wave and actively mislead contributors (e.g., telling PR authors at L89 to pass `bash scripts/kira-security-gate.sh (204/204)` while that script currently exits `127`).
- **Unexplained internal workflow jargon:** `CONTRIBUTING.md` (L3, L7, L9) requires contributors to follow *"our gstack engineering discipline"* and an *"Office Hours Design Check"* without defining `gstack`, which reads like leaked internal agent-prompt terminology rather than welcoming OSS governance.

### 5. Zero Instant Runnable Demo & No Clear Path for macOS / Non-Linux Contributors
- **Flat first impression:** After `make -j$(nproc)` and `make test`, a developer only sees 6 silent/terse `--selftest` runs. There is no `make demo` showcasing a real Sandboxed ELF64 execution via `kira-run`, a real `kira-ctl` hardware/security audit, a `kira-pkg` Ed25519 sign/verify roundtrip, or a `kira-compositor --render-ppm` output.
- **No `make qemu` / `make iso` / `make demo-macos` in `Makefile`:** `make help` (L65–L72) exposes only 6 targets (`all`, `test`, `qa`, `bench`, `clean`, `size`). A macOS/Apple Silicon developer cannot even compile portable C11 parsers locally or run a 1-command containerized/QEMU demo, locking out a huge segment of potential OSS contributors.

---

## 5 Concrete, High-Leverage Wave 39 Fixes

### Fix 1: Honest 3-Tier Capability Matrix & Zero-Hype `README.md` Rewrite
- **Action:** Replace marketing language (*"replaces heavy desktop/systemd stacks"*, *"universal multi-OS runtime"*) with a crisp, honest tagline: *"Experimental, security-hardened Linux userland in strict ISO C11 (6 binaries, <1.5 MiB) with clean-room multi-OS binary inspection and launcher tooling."*
- **Capability Matrix:** Use explicit, non-euphemistic status badges in `README.md`:
  - **`LIVE`** — Real execution verified in CI (e.g., Linux ELF64 under Landlock + seccomp-BPF, `kira-init` PID-1 supervision in QEMU ISO, `kira-pkg` Ed25519/SHA-256 atomic store).
  - **`WRAPPER / HOST-GATED`** — Delegates execution to external host runtimes when installed (Proton/Wine64 + DXVK/VKD3D-Proton, Waydroid, Chromium PWA).
  - **`PARSER / DRY-RUN ONLY`** — Clean-room format inspection and launch-plan generation only; does **not** execute binaries yet (macOS Mach-O/`.app`/`.dmg`, iOS `.ipa`, `.metallib` descriptor).
- **Screenshot Transparency:** Add a 1-line caption under the hero image stating exactly how it was rendered (e.g., `shell/` HTML/CSS desktop prototype over `kira_bridge.mjs`), and optionally link a real `kira-compositor --render-ppm` frame so both layers are crystal clear.
- **Kill Stale Numbers & Wave IDs:** Remove `~1.43 MiB`, `418 checks`, `204/204`, `w28`, `w31`, `w33`, and `Check 91a/91b` from `README.md`; rely on live CI badges and `make size` / `make test`.

### Fix 2: Incremental, Cross-Platform `Makefile` with `make demo`, `make demo-macos`, and Safe `make test`
- **Incremental `.o` + Auto-Deps:** Refactor `Makefile` to compile `build/obj/<bin>/%.o` with `-MMD -MP` so single-file edits rebuild in <0.5s instead of recompiling 100 `.c` files.
- **OS/Compiler Detection:** Detect `UNAME_S := $(shell uname -s)` and `CC`:
  - Keep strict Linux hardening flags (`-D_FORTIFY_SOURCE=3`, `-fstack-clash-protection`, `-Wl,-z,now`, `-Wl,--gc-sections`) under `ifeq ($(UNAME_S),Linux)`.
  - Use portable `nproc` fallback (`NPROC := $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)`) and portable `size`/`stat` handling.
- **Deterministic `make test`:** Add `--selftest` (and `timeout 15`) to `./build/kira-compositor --selftest` so `make test` never hangs or touches a live display server.
- **Reproducible Demos (`make help`):**
  - `make demo` (Linux): Runs a 15-second, colorized walkthrough demonstrating real working paths (`kira-ctl status`, `kira-run` executing a sandboxed ELF64 binary, `kira-pkg` Ed25519 verify, `kira-compositor --render-ppm /tmp/kira_demo.ppm`).
  - `make demo-macos` (macOS / Apple Silicon): Compiles and runs a portable C11 host target (`kira-portable-selftest` using `clang -std=c11 -O2 -Wall -Wextra -Werror` covering pure-C11 modules: Mach-O/plist/ELF/PE/GGUF/Ed25519 parsers, zero Linux UAPI syscalls), **and** if `docker` or `lima` is available, offers `make demo-docker` to run the full Linux `make test` in one command.

### Fix 3: IP/Clean-Room Cleanup & De-Slopping `docs/research/`
- **Immediate IP Hygiene:** Remove all references to proprietary Windows source archives (`windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) from `docs/research/QNA_INDEX.md` and public repo files. Move internal agent research transcripts/scoreboards out of the public OSS tree (or into an explicitly separated internal archive) and keep only clean, concise **Architecture Decision Records (`docs/adr/`)** grounded exclusively in public specifications (Linux UAPI, Wayland XML, Vulkan spec, Apple open-source XNU/Mach-O headers, IETF RFCs).
- **Eliminate Agent-Loop Jargon:** Strip "Self-Reward Cycle 14", "10-Agent Mean 86.6/100", "Peer-Reward Scoreboard", "KiraOS-First inventions", and `N1`–`N151` codenames from public documentation. Fix the `82` vs `100` count mismatch, missing Study `96`, and broken table columns in `QNA_INDEX.md`.

### Fix 4: `--gc-sections` Reachability Audit & Binary Honesty
- **Action:** Add a lightweight `make audit-reachability` target (using `nm`/`objdump` or compiling with/without `--gc-sections` and comparing `.text` contribution per `.o` file) that flags any `.c` file contributing `0 B` of reachable code to its target binary.
- **Cleanup:** For every `.c` file currently dead-stripped by `--gc-sections` (especially inside `kira-compositor`'s 108 files and `kira-pkg`'s 51 files), either wire it into a real CLI subcommand/runtime path or move it to `experimental/` out of the production `Makefile` link line. A tight, 100%-live 25-file binary earns 10x more respect from C11 maintainers than a 108-file binary hiding behind `--gc-sections`.

### Fix 5: Repair `CONTRIBUTING.md`, Fix `kira-security-gate.sh`, and Add `SECURITY.md`
- **Fix Stale Docs:** Update all file paths in `CONTRIBUTING.md` (`src/kira_drm.c` -> `src/compositor/kira_drm.c`, `src/kira_utf8.c` -> `src/common/kira_utf8.c`, `kiraos-os/` -> `KiraOS/`). Replace unexplained internal jargon (*"gstack engineering discipline"*, *"Office Hours Design Check"*) with standard, welcoming OSS PR guidelines ("Open an issue first for new subsystems; include `make test` and `make qa` output").
- **Unbreak the Security Gate:** Fix `scripts/kira-security-gate.sh` (`exit 127`) so every command advertised in `README.md` passes out of the box on a fresh clone.
- **Add `SECURITY.md`:** Document supported versions, vulnerability reporting, and the real sandbox boundary (Landlock + seccomp-BPF + `rlimit` + Ed25519 package verification), signaling mature systems engineering discipline.

---

## Wave 39 Priority Order (Highest Leverage First)

| Priority | Fix | Effort | Impact on External OSS Trust |
| :---: | :--- | :---: | :--- |
| **P0** | **Fix 3** (Remove proprietary archive mentions & AI-scoreboard bloat from public docs) | Low | Eliminates instant IP/legal & AI-slop rejection |
| **P0** | **Fix 1** (Honest 3-tier capability matrix, screenshot provenance, zero wave jargon in `README.md`) | Low | Restores immediate technical credibility |
| **P1** | **Fix 2** (Incremental `.o` `Makefile`, `make demo`, `make demo-macos`, safe `make test`) | Medium | Unblocks Linux + macOS/Apple Silicon first-run DevEx |
| **P1** | **Fix 5** (Fix `CONTRIBUTING.md` paths/jargon, fix `kira-security-gate.sh`, add `SECURITY.md`) | Low | Removes first-PR friction |
| **P2** | **Fix 4** (`make audit-reachability` & prune/wire `--gc-sections` dead modules) | Medium | Proves real C11 substance under the hood |


---

## Section S8: Security Gate `exit 127` Root-Cause & GCC 15 Hardening Remediation

# KiraOS v0.1.0-alpha — RFC Wave 39 Audit Report (Subagent S8)
**Role:** Security Gate, GCC 15 & `_FORTIFY_SOURCE=3` CI Auditor  
**Date:** 2026-12-12  
**Workspace Audited:** `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`  
**Files Audited (Read-Only):**
- `scripts/kira-security-gate.sh` (4,166 lines, Checks 1–91b)
- `.github/workflows/kiraos-ci.yml` (61 lines; note: `.github/workflows/ci.yml` does **not** exist)
- `Makefile` (73 lines)
- `scripts/kira-qa-suite.sh` (170 lines)
- `/home/spark/.bashrc` & `/home/spark/toolchain/setup_env.sh`
- Reference C11 modules: `src/common/kira_rundown.c`, `src/ai/kira_lora_mux.c`

---

## 1. Root-Cause Analysis: Why `scripts/kira-security-gate.sh` Returned `exit 127` in Wave 37

`scripts/kira-security-gate.sh` runs under `set -euo pipefail` (line 3) and `unset BASH_ENV ENV` (line 6). Because of `set -e`, **any unguarded missing binary or PATH miss aborts the script immediately with `exit 127` (`command not found`)** instead of reaching the summary (`[[ "$FAIL" -eq 0 ]]`, which exits `1`). Audit of all 4,166 lines identified **four concrete `exit 127` defect classes**:

### 1.1 Primary Defect — Unnormalized `PATH` & Broken Non-Interactive `node` Resolution
- On the dev VM (`/home/spark`), `node` is installed exclusively under `/home/spark/toolchain/tools/node/bin/node` and added to `PATH` only when interactive `~/.bashrc` sources `~/toolchain/setup_env.sh` (lines 3–5).
- `scripts/kira-security-gate.sh` executes `unset BASH_ENV ENV` (line 6) and **never normalizes `PATH`** or resolves a single `KIRA_NODE_BIN`.
- Consequently, `node` is invoked inconsistently across 11 checks:
  - **8 checks call bare `node`** and fail in non-interactive subshells (`make qa`, cron, CI, or clean `env`): Check 22c (line 1148), Check 49b (lines 2866–2867), Check 54b (line 2965), Check 58b (lines 3073–3075), Check 60b (line 3138), Check 62b (lines 3194–3197), Check 66b (lines 3331–3334), Check 75b (lines 3617–3621).
  - **3 checks use an ad-hoc non-portable fallback**: Check 71b (line 3486), Check 79b (line 3718), and Check 83b (line 3833) hardcode `/home/spark/toolchain/tools/node/bin/node`, which breaks on any non-`spark` host/CI runner if `node` is absent from `PATH`.

### 1.2 Unguarded External Commands Under `set -euo pipefail` + Missing Startup Preflight
There is **no upfront tool or binary preflight** at the top of `scripts/kira-security-gate.sh`. Under `set -euo pipefail`:
- **Unguarded abort sites (`exit 127` immediately if tool is missing from `PATH`):**
  - Line 85 (Check 1): `echo "--- Check 1: Hardcoded /working_dir/ path scan ($(find src -name '*.c')) ---"` — unguarded `find`, plus unquoted `$(find src -name '*.c')` on line 87 risks word-splitting and `ARG_MAX` bloat as Wave 34–39 adds more `.c` files.
  - Lines 1888–1889 (Check 31c): `sha256sum` and `awk`.
  - Line 3694 (Check 78b): `ls` and `wc`.
  - Lines 3805, 3836, 3878, 3914, 3960, 4023, 4062, 4109, 4147: `stat`.
- **Unchecked `binutils` dependencies:**
  - `kira_elf_needed()` (lines 56–74) explicitly returns **`127`** when `./build/<bin>` is missing (line 60) or when both `readelf` and `ldd` are missing (line 73).
  - Check 55b (line 2989) calls `strings`, Check 64b (line 3256) calls `objdump`, Checks 78a/86a (lines 3687, 3930) call `nm`, and Check 90a (line 4081) calls `readelf -d` **without** the `command -v readelf` guard that Check 65b (line 3280) uses.
  - Checks 68b (lines 3402, 3408), 69b (lines 3446–3448), 71b (line 3484), 72b (lines 3530–3533), and 73b (lines 3574–3575) explicitly set `*_rc=127` when `./build/kira-*` binaries are absent or not executable.

### 1.3 Direct Script Execution Without `bash` (Check 38b, Line 2338) & Caller CWD Trap
- **Line 2338 (Check 38b):** Invokes `timeout 15 scripts/kira-wine-prefix.sh --check-wine --json` directly (requiring `+x` bit and `#!/usr/bin/env bash` in `PATH`), whereas Checks 14c, 15d, and 29c invoke it via `bash "$WINE_PREFIX_SCRIPT"`. If `timeout` cannot execute the target script (missing `+x` or missing `env` in `PATH`), `timeout` itself returns `126`/`127`.
- **Caller invocation:** Invoking `scripts/kira-security-gate.sh` from outside repo root (or without `bash`) returns `exit 127` (`No such file or directory`).

### 1.4 CI / Makefile / QA Harness Hardening Drift
- **Workflow path:** `.github/workflows/ci.yml` does not exist; the active workflow is `.github/workflows/kiraos-ci.yml`.
- **`.github/workflows/kiraos-ci.yml` line 22:** Installs only `gcc make cpio python3-pil` — it does **not** explicitly install `binutils` (`readelf`, `objdump`, `nm`, `strings`) or `nodejs`, relying on runner image defaults.
- **`Makefile` line 2 & line 5:**
  - **Missing `-fstack-protector-strong`** in `CFLAGS` (currently has `-fstack-clash-protection -ftrivial-auto-var-init=zero`, relying on distro GCC defaults for SSP).
  - **Linker flags mixed into `CFLAGS`** (`-Wl,-z,ibt,-z,shstk` on line 5) instead of a clean `LDFLAGS` variable.
  - **Missing explicit `-Wl,-z,relro` and `-Wl,-z,noexecstack`** alongside `-Wl,-z,now`.
- **`scripts/kira-qa-suite.sh` lines 113–153:** Compiles all unit/integration tests with `gcc -std=c11 -O2 -Wall -Wextra -Werror` — **omitting** `-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, `-fstack-clash-protection`, and `-ftrivial-auto-var-init=zero`. Test builds therefore do not catch `_FORTIFY_SOURCE=3` compile/runtime failures.

---

## 2. Exact Fix Specification

### 2.1 `scripts/kira-security-gate.sh` — Exact Patch Plan

1. **Insert deterministic `PATH` bootstrap, unified `KIRA_NODE_BIN` resolver, and startup preflight right after line 9 (`cd "$ROOT_DIR"`):**
```bash
# Ensure standard system paths + optional local toolchain Node bin are on PATH
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
for _kira_node_dir in \
    "${NODE_HOME:-}/bin" \
    "${HOME:-}/toolchain/tools/node/bin" \
    "/usr/local/bin" \
    "/usr/bin"
do
    if [[ -n "$_kira_node_dir" && -x "$_kira_node_dir/node" ]]; then
        case ":$PATH:" in
            *":$_kira_node_dir:"*) ;;
            *) export PATH="$_kira_node_dir:$PATH" ;;
        esac
        break
    fi
done
unset _kira_node_dir

KIRA_NODE_BIN="$(command -v node 2>/dev/null || true)"

# Upfront dependency preflight (fail with clear diagnostic instead of raw exit 127)
REQUIRED_TOOLS=(
    bash awk sed grep find mktemp mkdir rm chmod stat
    sha256sum timeout python3 readelf objdump nm strings
)
MISSING_TOOLS=()
for _t in "${REQUIRED_TOOLS[@]}"; do
    if ! command -v "$_t" >/dev/null 2>&1; then
        MISSING_TOOLS+=("$_t")
    fi
done
if [[ -z "$KIRA_NODE_BIN" ]]; then
    MISSING_TOOLS+=("node")
fi
if [[ "${#MISSING_TOOLS[@]}" -gt 0 ]]; then
    printf '[ERROR] kira-security-gate.sh missing required host tools: %s\n' "${MISSING_TOOLS[*]}" >&2
    printf '[ERROR] PATH=%s\n' "$PATH" >&2
    exit 127
fi
unset _t

# Verify all 6 KiraOS ELF64 binaries exist before running live checks
REQUIRED_KIRA_BINS=(
    ./build/kira-init ./build/kira-run ./build/kira-pkg
    ./build/kira-ai ./build/kira-compositor ./build/kira-ctl
)
for _b in "${REQUIRED_KIRA_BINS[@]}"; do
    if [[ ! -x "$_b" ]]; then
        printf '[ERROR] Missing or non-executable binary: %s (run `make -j$(nproc)` first)\n' "$_b" >&2
        exit 1
    fi
done
unset _b
```

2. **Normalize all `node --check` invocations (Checks 22c, 49b, 54b, 58b, 60b, 62b, 66b, 71b, 75b, 79b, 83b):**
   - Replace every bare `node --check` and every hardcoded `/home/spark/toolchain/tools/node/bin/node` (lines 1148/1152, 2866–2867, 2965, 3073–3075, 3138, 3194–3197, 3331–3334, 3486–3491, 3617–3621, 3718–3722, 3833–3846) with `"$KIRA_NODE_BIN" --check`.

3. **Fix Check 1 (lines 85–91) — eliminate unquoted `$(find src -name '*.c')`:**
```bash
echo "--- Check 1: Hardcoded /working_dir/ path scan (src/**/*.c) ---"
rc=0
matches="$(grep -rnF --include='*.c' '/working_dir/' src 2>&1)" || rc=$?
```
   - Update `pass`/`fail` messages on lines 89 and 91 to say `src/**/*.c` instead of expanding `$(find src -name '*.c')`.

4. **Fix Check 38b (lines 2334–2338) — invoke via `bash` consistently:**
   - Change `[[ ! -x "scripts/kira-wine-prefix.sh" ]]` / `timeout 15 scripts/kira-wine-prefix.sh --check-wine --json` to `[[ ! -f "scripts/kira-wine-prefix.sh" ]]` / `BASH_ENV="" timeout 15 bash scripts/kira-wine-prefix.sh --check-wine --json`.

5. **Guard `readelf` in Check 90a (line 4081) & add Wave 34–39 gate slot (Check 92):**
   - Check 90a already benefits from upfront `readelf` preflight; additionally assert `readelf -l` shows `GNU_STACK ... RW` (non-executable stack) and `GNU_RELRO` on all 6 binaries.
   - Reserve **Check 92** for Wave 34–39 C11 modules (symbols, `--selftest`, `build/kira-ai` strictly `libm.so.6` + `libc.so.6`, `<= 4.000 MiB` 6-binary ELF cap, and `-fstack-protector-strong` canary presence `__stack_chk_fail`).

---

### 2.2 `Makefile` — Hardening & `LDFLAGS` Separation Patch
Replace lines 1–6 and link recipes (`-Wl,-z,now -Wl,--gc-sections`) with:
```makefile
CC := gcc
CFLAGS := -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror \
          -Iinclude -ffunction-sections -fdata-sections \
          -fstack-protector-strong -fstack-clash-protection \
          -ftrivial-auto-var-init=zero
LDFLAGS := -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,--gc-sections

ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
CFLAGS  += -fcf-protection=full
LDFLAGS += -Wl,-z,ibt,-z,shstk
endif
```
Then link each binary with `$(CC) $(CFLAGS) $^ $(LDFLAGS) [-lm] -o $@`.

---

### 2.3 `scripts/kira-qa-suite.sh` — Parity With Production Hardening Flags
Define a shared flag string at the top of `scripts/kira-qa-suite.sh` (right after line 10) and use it across lines 113–153:
```bash
KIRA_QA_CFLAGS="-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero"
```
This guarantees every unit and integration test is compiled and executed under the exact same `_FORTIFY_SOURCE=3` and `-fstack-protector-strong` checks as the 6 release binaries.

---

### 2.4 `.github/workflows/kiraos-ci.yml` — Explicit Toolchain Pinning
Update lines 19–28:
```yaml
      - name: Install toolchain (gcc, binutils, make, cpio, nodejs & pillow)
        run: |
          sudo apt-get update
          sudo apt-get install -y gcc binutils make cpio nodejs python3-pil
          gcc --version
          node --version
          readelf --version | head -n 1
```

---

## 3. Strict GCC 15 + `-Wall -Wextra -Werror -D_FORTIFY_SOURCE=3` + `-fstack-protector-strong` Compliance Checklist (Wave 39 C11 Modules)

Every Wave 39 `.h` and `.c` module MUST pass all 5 sections below with **0 warnings** under GCC 15 (and GCC 13/14) before merge.

### A. GCC 15 Strict C11 / C23 Transition Hygiene
- [ ] **No C23 keywords as identifiers:** Never name variables, struct fields, or parameters `bool`, `true`, `false`, `nullptr`, `constexpr`, `typeof`, `typeof_unqual`, `alignas`, `alignof`, `static_assert`, `thread_local`. (GCC 15 defaults to `-std=gnu23` when `-std=c11` is omitted in ad-hoc compilations; staying keyword-clean guarantees portability.)
- [ ] **No C23 typed enums:** Never use `enum foo : uint8_t { ... }` (explicitly forbidden by Check 73a). Use plain C11 `typedef enum { ... } foo_t;` with fixed-width `uint8_t`/`uint32_t` storage fields in wire structs.
- [ ] **Strict prototypes (`-Wstrict-prototypes`):** Always declare zero-argument functions as `int fn(void)`, never `int fn()` (which changes meaning in C23 and triggers GCC 15 diagnostics).
- [ ] **NUL-terminated string initializers (`-Wunterminated-string-initialization`, new in GCC 15):** Never initialize `char tag[4] = "KIRA";` — either widen to `char tag[5] = "KIRA";` or use an explicit byte array `const uint8_t tag[4] = {'K','I','R','A'};` (or `[[gnu::nonstring]]` only if strictly non-string).
- [ ] **`calloc` argument order (`-Wcalloc-transposed-args`, GCC 14/15):** Always `calloc(nmemb, sizeof(T))`, never `calloc(sizeof(T), nmemb)` (and prefer zero-heap stack/caller-owned structs in KiraOS modules).
- [ ] **Enum/int & sign hygiene (`-Wenum-int-mismatch`, `-Wsign-compare`):** Declaration and definition signatures must match enum types identically; never compare signed `int`/`ssize_t` with `size_t` without bounds checks first.
- [ ] **Explicit switch fallthrough (`-Wimplicit-fallthrough`):** Every intentional fallthrough must end with `/* fallthrough */`; every `switch` over enums must handle all values or include `default:`.
- [ ] **Checked return values (`-Wunused-result`):** Always check or explicitly handle `read()`, `write()`, `pread()`, `ftruncate()`, `getcwd()`, `system()` (avoid `system()`/`popen()` completely).
- [ ] **Feature test macro placement:** If POSIX/Linux extensions (`clock_gettime`, `syscall`, `O_NOFOLLOW`, `strnlen`) are used, place `#ifndef _GNU_SOURCE` / `#define _GNU_SOURCE` / `#endif` at **line 1** of the `.c` file before any `#include` (as in `src/common/kira_rundown.c`). Never define `_GNU_SOURCE` inside public `include/*.h` headers.

### B. `_FORTIFY_SOURCE=3` (`__builtin_dynamic_object_size`) Compliance
`_FORTIFY_SOURCE=3` evaluates **runtime dynamic object sizes** (not just compile-time constants) and aborts immediately on any out-of-bounds libc call or pointer provenance mismatch:
- [ ] **Optimization level:** Always compile with `-O2` (never `-O0`) so `_FORTIFY_SOURCE=3` is active and not downgraded with `#warning`.
- [ ] **Banned unsafe libc calls:** Zero calls to `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`, `strncpy` (ambiguous NUL-termination; triggers `-Wstringop-truncation`).
- [ ] **`snprintf` truncation checks:** Always pass `sizeof(dst)` (or exact remaining capacity) and check `if (n < 0 || (size_t)n >= cap)` to prevent `-Wformat-truncation` and silent truncation.
- [ ] **Zero-length `memcpy`/`memmove`/`memset` guards:** Under C11 §7.24.1p2 + GCC 15 `-Wnonnull` + `_FORTIFY_SOURCE=3`, passing `NULL` with `len == 0` is UB and triggers diagnostics/UBSan. Guard every copy with `if (len > 0u) { memcpy(dst, src, len); }` after verifying `dst != NULL && src != NULL`.
- [ ] **Exact buffer sizing & no fake `[1]` flexible arrays:** Never declare `uint8_t data[1]` and index past `0` (`_FORTIFY_SOURCE=3` traps this!). Use true C11 flexible array members (`uint8_t data[];`) or fixed-capacity arrays with explicit `len <= sizeof(buf)` checks.
- [ ] **Pointer arithmetic provenance:** Never compute `memcpy(dst + off, ...)` without first verifying `off <= dst_cap && len <= dst_cap - off` (overflow-safe subtraction).
- [ ] **`open()` / `openat()` 3-argument rule:** Whenever `O_CREAT` or `O_TMPFILE` is in `flags`, always pass an explicit `mode_t` (e.g., `0600` for secrets/state, `0644` for public read-only files); `_FORTIFY_SOURCE=3` rejects 2-arg `open(..., O_CREAT)` at compile time.
- [ ] **Integer overflow before allocation/indexing:** Use checked arithmetic (`if (a != 0u && b > SIZE_MAX / a)`) before computing byte sizes or offsets (matching `mux_mul_u64` in `src/ai/kira_lora_mux.c`).

### C. `-fstack-protector-strong` & `-fstack-clash-protection` Stack & Memory Hygiene
- [ ] **Bounded stack frames (`<= 4 KiB` per function):** Avoid large stack arrays (`char buf[65536]`); keep stack locals compact so stack-clash probes are minimal and `-Wframe-larger-than=4096` stays clean.
- [ ] **Zero VLAs & zero `alloca()`:** Never declare variable-length arrays (`uint8_t tmp[n]`) or call `alloca()`; use fixed bounded scratch buffers with explicit `if (n > KIRA_MAX_...) return ERR;`.
- [ ] **Zero static mutable BSS:** Follow KiraOS zero-BSS discipline (`0 B` writable global state; state lives in caller-owned structs). `static const` lookup tables (e.g., SHA-256 `k[64]`) are fine in `.rodata`.
- [ ] **Explicit struct initialization:** Zero-initialize caller-returned structs explicitly (`memset(out, 0, sizeof(*out))`) rather than relying solely on `-ftrivial-auto-var-init=zero` (which only covers local automatic variables, not caller-provided buffers).
- [ ] **Volatile secret wiping:** Wipe sensitive key/token/PII stack buffers before return using a `volatile uint8_t *` loop (e.g., `mux_volatile_zero`) or `explicit_bzero` so GCC 15 dead-store elimination cannot strip the wipe.
- [ ] **Floating-point NaN/Inf guards (AI/scoring modules):** Validate all input floats with `isfinite()` (as in `mux_vec_finite` in `src/ai/kira_lora_mux.c`) and avoid division by zero or UB float-to-int casts.

### D. KiraOS 6-Binary Architectural, Linkage & Security-Gate Invariants
- [ ] **Strictly 6 binaries:** `build/kira-init`, `build/kira-run`, `build/kira-pkg`, `build/kira-ai`, `build/kira-compositor`, `build/kira-ctl` — total ELF size `<= 4,194,304 B` (`4.000 MiB`; currently `1.451 MiB` leaving `2.549 MiB` headroom).
- [ ] **`build/kira-ai` pure-C11 linkage:** `readelf -d build/kira-ai` MUST list strictly `libm.so.6` and `libc.so.6` (zero `libstdc++`, `libllama`, `libcurl`, `libsqlite`, `libpython`, `libssl`).
- [ ] **ELF hardening properties on all 6 binaries:**
  - Full RELRO (`GNU_RELRO` + `BIND_NOW` via `-Wl,-z,relro -Wl,-z,now`)
  - Non-executable stack (`GNU_STACK` `RW`, via `-Wl,-z,noexecstack`)
  - `x86_64` CET (`GNU_PROPERTY_X86_FEATURE_1_IBT` + `SHSTK` via `-fcf-protection=full -Wl,-z,ibt,-z,shstk`)
  - Stack canary symbol (`__stack_chk_fail` linked where protected functions exist, via `-fstack-protector-strong`)
- [ ] **Zero `/working_dir/` strings** anywhere in `src/**/*.c` (Check 1).
- [ ] **No cross-binary symbol bleed:** Keep `kira-init` free of `kira_seccomp_apply` / `kira_power_` (Check 86a) and `kira-run` free of `kira_mglru_psi.c` (Check 84a).

### E. Verification Matrix for Wave 39 Implementation Phase
After applying the fixes and wiring Wave 39 C11 modules, the main engineering agent should verify:
1. `make clean && make -j$(nproc)` -> `0` warnings under `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero`.
2. `make size` -> `<= 4.000 MiB` (`4,194,304 B`).
3. `readelf -d build/kira-ai | grep NEEDED` -> strictly `libm.so.6` and `libc.so.6`.
4. `for b in build/kira-*; do readelf -d "$b" | grep -q BIND_NOW && readelf -n "$b" | grep -q "IBT, SHSTK"; done`.
5. `env -i PATH=/usr/bin:/bin HOME="$HOME" bash scripts/kira-security-gate.sh` -> proves `exit 0` even under a stripped non-interactive `PATH` (eliminating Wave 37 `exit 127` regression).
6. `make test && make qa && make bench` -> 100% PASS with `_FORTIFY_SOURCE=3` + `-fstack-protector-strong` active across all unit suites.


---

## Section S9: Adversarial Critic — macOS/iOS Real Parity vs. Parser Theater

# RFC Wave 39 — Subagent S9: Adversarial macOS & iOS First-Class Parity Audit (`v0.1.0-alpha`)

**Role:** Subagent S9 — Adversarial macOS & iOS First-Class Parity Critic  
**Date:** 2026-12-12  
**Audited Primary Sources:**
- `docs/research/RFC_WAVE33_MACOS_IOS_FIRSTCLASS_v0.1.0-alpha.md` (Lines 1–50)
- `docs/research/98_WAVE38_MACOS_IOS_FIRSTCLASS_DEEP_QNA.md` (Scoreboard + `N142`–`N147` specs)
- `src/runtime/apple/kira_darwin_abi.c` (Lines 1–456, full file)
- `src/runtime/apple/kira_ios_sandbox.c` (Lines 1–298, full file)
- Cross-verified against live tree: `src/runtime/apple/kira_metal_vk.c`, `src/runtime/apple/kira_argbuf_vk.c`, `src/runtime/apple/kira_mac_bundle.c`, `src/runtime/apple/kira_ipa.c`, `src/runtime/apple/kira_mach_bridge.c`, `src/runtime/apple/kira_ios_uikit_bridge.c`

---

## 1. Executive Verdict: Honest Parity Reality Check

**Bottom Line:** KiraOS `v0.1.0-alpha` currently has a **high-discipline, zero-BSS, overflow-checked C11 parser and policy-algebra layer** for macOS and iOS—but **zero live Darwin binary execution, zero kernel-enforced iOS sandboxing, zero live Metal-to-Vulkan GPU submission, and zero real Mach IPC transport**.

If an external systems engineer audited `src/runtime/apple/` today against RFC Wave 33's "First-Class Runtime" framing, they would score the **parsing/hygiene layer at ~85/100** and the **actual execution/enforcement layer at ~15/100**. Every module compiles cleanly under `-Wall -Wextra -Werror` with `0 B` `.bss`, which is genuinely admirable engineering discipline—but **none of the core Apple runtime modules yet cross the kernel or GPU execution boundary** (except `kira_mac_bundle.c`'s `openat`/`O_NOFOLLOW`/`fgetxattr` bundle walk).

**Critical Wave 39 Warning:** Study 98 (`N142`–`N147`, total `~15.89 KiB` `.text` / `0 B` `.bss`) defines strong Layer-3 specifications, **but if Wave 39 implements `N142`–`N147` as pure in-memory struct validators tested only with synthetic byte arrays, KiraOS will merely upgrade from Wave 33 parsers to Wave 39 parsers.** Wave 39 must bind every `N142`–`N147` module to a real Linux kernel syscall, live Mesa/lavapipe Vulkan submission, or live `fork()`ed child execution gate.

---

## 2. Brutal Reality Matrix: Genuinely Working Today vs. Stubbed / Metadata-Only

| Subsystem & Source File | What Is **Genuinely Working** Today (Verified in Code) | What Is **Stubbed / Metadata-Only / Missing** | Honest Maturity |
| :--- | :--- | :--- | :---: |
| **Darwin ABI & SUD**<br>`kira_darwin_abi.c` (456 L) | 36-entry `.rodata` BSD/Mach syscall LUT (`lines 9–49`); overflow-checked `LC_RPATH` validator rejecting `..`/control chars (`lines 199–272`); `LC_DYLD_CHAINED_FIXUPS` header/count bounds validator (`lines 274–373`); in-memory SUD range math (`lines 133–197`). | **Zero `prctl(PR_SET_SYSCALL_USER_DISPATCH)` syscall**, zero `SIGSYS` handler, zero `seccomp-bpf` containment. **No syscall execution or struct shims** (`stat64`/`wait4`/`connect`/`fstat`/`mmap`/`kqueue` are just LUT flags). **No Mach-O `mmap` loader, no chained-fixup page walker, no `LC_DYLD_EXPORTS_TRIE`, no `mach_msg2_trap`** (only legacy `mach_msg_trap` #31). | **Parser / LUT Only**<br>(15%) |
| **Mach IPC Bridge**<br>`kira_mach_bridge.c` (191 L) | In-memory bootstrap service name table (`check_in` / `look_up`, `lines 50–102`); fail-closed `task_for_pid` rejecting cross-UID/non-self (`lines 104–120`). | Monotonic `next_port_name++` (`line 65`) with **zero generation counters, zero 64-bit SipHash guards, zero `EXC_GUARD`, zero `mach_msg2` CFI bit validation, and zero actual message transport** (no `eventfd`/Unix socket/`memfd` ring; `task_for_pid` returns hardcoded `0x10u`). | **Toy Table**<br>(10%) |
| **macOS `.app` / Gatekeeper**<br>`kira_mac_bundle.c` (340 L) | **Real kernel FD confinement**: `open(..., O_RDONLY\|O_DIRECTORY\|O_NOFOLLOW\|O_CLOEXEC)` + `openat()` (`lines 132–150`); real `fgetxattr()` for `com.apple.quarantine` (`lines 67–75`); fail-closed `kira_gk_evaluate()` (`lines 103–116`). | Relies on unauthenticated `user.com.apple.quarantine` xattr (trivially stripped by unprivileged `setfattr -x`) and a boolean `has_code_signature` flag—**zero Ed25519 signature verification, zero `fs-verity` (`FS_IOC_MEASURE_VERITY`) measurement, zero `LC_CODE_SIGNATURE` CDHash check**. | **FD Walk + Unauth Gate**<br>(45%) |
| **Metal-on-Vulkan**<br>`kira_metal_vk.c` (540 L)<br>`kira_argbuf_vk.c` (758 L) | Real `.metallib` TLV demuxer (`NAME`/`TYPE`/`HASH`/`MDSZ`/`OFFT`/`ENDT`, `lines 41–194`); Set 0–3 descriptor layout mapper with duplicate rejection (`lines 196–269`); Sync2 barrier bitmask translator (`lines 314–335`); software-renderer detector (`lines 363–374`); overflow-checked GPU vendor descriptor profiles (`kira_argbuf_vk.c`). | **Zero AIR->SPIR-V bitcode transcoder**, **zero Vulkan API calls** (`vkCreateShaderModule`, `vkCreateGraphicsPipelines`, `vkCmdDrawMeshTasksEXT`, `vkCmdExecuteGeneratedCommandsEXT`), **zero Metal 3/4 Mesh Shader or `MTLIndirectCommandBuffer` (ICB) dispatch or fallback**, **zero live lavapipe/RADV submission**. | **Metadata + Profiles Only**<br>(25%) |
| **iOS `.ipa` & UIKit Bridge**<br>`kira_ipa.c` (656 L)<br>`kira_ios_uikit_bridge.c` (248 L) | Overflow-checked ZIP EOCD/CDFH scanner + strict path-traversal filter (`kira_ipa_is_safe_entry`, `lines 49–84`); `CAMetalLayer` `dma-buf` FourCC/stride bounds check (`lines 35–61`); `UITouch` Q16.16 -> Wayland `wl_fixed_t` (24.8) converter (`lines 63–103`). | **Zero ARM64 16 KiB (`0x4000`) segment alignment enforcement**, **zero ASN.1 DER entitlement (`0xFADE7172`) or `embedded.mobileprovision` parsing**, **zero `UIScene` lifecycle FSM or `cgroup.freeze`**, **zero live `zwp_linux_dmabuf_v1` compositor attachment** (selftest passes fake `dmabuf_fd = 3` at `line 111`). | **Parser + Math Helper**<br>(25%) |
| **iOS Sandbox & Entitlements**<br>`kira_ios_sandbox.c` (298 L) | Clean deny-dominant bitmask intersection algebra (`kira_ios_sandbox_intersect`, `lines 173–243`); fail-closed on `com.apple.security.app-sandbox=false` and unknown keys (`lines 47–50, 154`). | **ZERO Linux kernel syscalls!** Never calls `landlock_create_ruleset()`, `landlock_add_rule()`, `landlock_restrict_self()`, `unshare()`, `seccomp()`, `prctl(PR_SET_MDWE)`, or `fscrypt` ioctls. Only flips bits in a RAM struct for **7 hardcoded string keys**. | **Pure RAM Calculator**<br>(15%) |

---

## 3. Ruthless Adversarial Q&A (8 Tough Questions)

### Q1: `kira_darwin_abi.c` claims SUD + 36-entry Darwin syscall support. Can it actually intercept and execute a single Darwin `syscall` instruction today?
**No.** Inspecting `src/runtime/apple/kira_darwin_abi.c:133–197`, `kira_sud_region_init()` only writes `excl_start`, `excl_len`, and `*selector = KIRA_SUD_FILTER_ALLOW` into a userspace struct, and `kira_sud_should_trap()` only evaluates `rip >= excl_start && rip < excl_start + excl_len` in C. There is **no `prctl(PR_SET_SYSCALL_USER_DISPATCH, ...)` call**, **no `sigaction(SIGSYS, ...)` handler**, and **no `ucontext_t` register dispatch**. Worse, `k_darwin_syscall_lut` (`lines 9–49`) still maps legacy `mach_msg_trap` (`0x01000000 | 31`) instead of macOS 15/26's mandatory `mach_msg2_trap`, and none of the `KIRA_DARWIN_SC_STRUCT_SHIM` / `KIRA_DARWIN_SC_FLAGS_SHIM` / `KIRA_DARWIN_SC_EMULATED` entries (`open`, `mmap`, `ioctl`, `fcntl`, `socket`, `connect`, `fstat`, `stat64`, `wait4`, `kqueue`, `kevent`) have actual translation functions.

### Q2: If a compromised Mach-O binary runs under SUD in `kira-run`, doesn't `kira_darwin_abi.c` leave the host Linux kernel completely exposed?
**Yes—100% exposed.** Linux kernel documentation explicitly warns that `PR_SET_SYSCALL_USER_DISPATCH` is **not a security boundary**: guest code in the same address space can simply write `0` (`SYSCALL_DISPATCH_FILTER_ALLOW`) to the SUD `selector` byte or jump into `kira-run`'s excluded libc region to invoke raw Linux `openat`/`ptrace`/`execve`. Without an **irreversible `seccomp-bpf` filter** checking `seccomp_data.instruction_pointer` (IP-bound trampoline allowlist) installed *before* entering guest `LC_MAIN`, SUD is purely a dispatch trick, never containment.

### Q3: `kira_ios_sandbox.c` sets `landlock_abi_version = KIRA_IOS_LANDLOCK_ABI_V6` and `userns_isolation = KIRA_IOS_USERNS_UNSHARE_NET`. Does it actually confine a child process?
**No—zero enforcement.** `src/runtime/apple/kira_ios_sandbox.c` only `#include`s `<string.h>` (`line 3`)—not `<linux/landlock.h>`, `<sys/prctl.h>`, `<linux/seccomp.h>`, or `<sched.h>`. Calling `kira_ios_sandbox_intersect()` produces a well-formed `kira_ios_sandbox_policy_t` bitmask in RAM, and then nothing applies it to the kernel. Under RFC Wave 33's Hard-Veto Gate #3 ("Vaporware / Dead Wiring"), a sandbox policy struct that never calls `landlock_restrict_self()` or `seccomp()` cannot be credited as an active iOS sandbox.

### Q4: How close is `kira_metal_vk.c` + `kira_argbuf_vk.c` to running a real Metal 3/4 Mesh Shader or `MTLIndirectCommandBuffer` (ICB) on Linux Vulkan?
**Not even at the shader-compilation or draw-submission stage yet.** `kira_metal_vk.c` parses `.metallib` TLV headers (`lines 41–194`), maps Set 0–3 bindings (`lines 196–269`), and converts barrier bitmasks (`lines 314–335`). It has:
1. No AIR (LLVM bitcode) -> SPIR-V transcoder (not even a minimal compute/mesh subset).
2. No `VK_EXT_mesh_shader` or `VK_EXT_device_generated_commands` (DGC) command-plan validator, VRAM preprocess quota tiler, or `drawMeshThreads` -> `ceil_div` threadgroup converter with thread-guard push constants.
3. No compute-shader fallback path for GPUs lacking `VK_EXT_mesh_shader` or exceeding RADV/ANV `maxTaskPayloadSize`/`maxMeshOutputVertices` caps (or Mesa `lavapipe` in headless CI).
4. Zero actual `libvulkan` / `vkCmdDispatch` / `vkCmdDrawMeshTasksEXT` submission.

### Q5: Does `kira_mac_bundle.c`'s Gatekeeper check actually prevent tampered or spoofed macOS `.app` execution?
**No.** `kira_mac_bundle.c` genuinely gets FD confinement right (`O_NOFOLLOW` + `openat()`), which defeats symlink-swap attacks during bundle inspection. However, its Gatekeeper policy (`kira_gk_evaluate`, `lines 103–116`) trusts `fgetxattr(fd, "user.com.apple.quarantine", ...)`—which any unprivileged process can delete—and takes a caller-supplied `has_code_signature` boolean without cryptographically verifying an Ed25519 signature or binding the executable inode to an immutable kernel `fs-verity` (`FS_IOC_MEASURE_VERITY`) Merkle root.

### Q6: What structural flaws exist *inside* Study 98's `N142`–`N147` blueprints before we write a single line of Wave 39 C11?
Auditing Study 98 (`98_WAVE38_MACOS_IOS_FIRSTCLASS_DEEP_QNA.md`) directly reveals **4 concrete engineering traps** Wave 39 must fix up front:
1. **`N143` (`Kira-TrieBind`) Worklist Overflow Bug (Study 98 line 986):** `ktb_trie_validate`'s 64-entry BFS/DFS worklist pushes all children of a node at once, which will **false-reject legitimate wide `LC_DYLD_EXPORTS_TRIE` nodes** (e.g., libc/Foundation root nodes with >64 prefix edges). Fix: use a compact sibling-iterator stack frame `{node_off, child_idx, child_count}` (max depth 64, arbitrary breadth).
2. **`N145` (`Kira-ProvGate`) CI / `tmpfs` Incompatibility (Study 98 lines 1941–1944):** `ioctl(fd, FS_IOC_MEASURE_VERITY, &fv)` returns `-ENOTTY`/`-EOPNOTSUPP` on `tmpfs`, `overlayfs` (standard Docker/GitHub Actions runners!), and ext4 without `verity` enabled. Production execution *must* stay fail-closed (`-EACCES`), while unit tests need an explicit mock/injected `measure_verity_fn` callback in `kira_prov_policy_t` (just like `verify_ed25519`) so CI tests real digest-mismatch and signature-tamper paths without faking kernel behavior.
3. **`N142` (`Kira-MachGuard`) In-Process Tamper Boundary (Study 98 lines 169–172):** `kmg_arena_t` (36 KiB) lives in-process. Unless wrapped in `pkey_mprotect()` (on PKU CPUs) or hosted behind the out-of-process KiraOS IPC broker, an attacker with arbitrary write in guest Mach-O code can overwrite `guard_tag` directly. Wave 39 must document this exact threat boundary honestly and gate cross-task rights through the broker.
4. **`N147` (`Kira-LockdownProfile`) Hardware Root-of-Trust Gap (Study 98 lines 2673–2674):** Commodity x86_64 PCs lack Apple's Secure Enclave isolated biometric bus and synchronous EMTE/SPTM. Wave 39 must never market `Kira-LockdownProfile` as "100% SEP/MIE parity"—frame it honestly as **Linux's maximum hardware-backed ceiling** (`PR_SET_MDWE` + Landlock ABI 6–12 + `seccomp-bpf` `KILL_PROCESS` + `fscrypt` v2 + TPM2 `PolicyPCR`/`PolicyNV`).

### Q7: Can `kira-run` legally execute macOS/iOS apps without Apple's proprietary `dyld_shared_cache` or private frameworks?
**Only for clean-room / self-contained Mach-O binaries and apps targeting KiraOS's clean-room shim set (`KiraShimSet`).** Real commercial App Store `.ipa` binaries are FairPlay-encrypted (`LC_ENCRYPTION_INFO_64.cryptid != 0`, which KiraOS must continue to fail-closed reject) and depend on hundreds of private UIKit/CoreFoundation/SwiftUI symbols. Wave 39 must remain **100% honest**: the concrete target is executing **unencrypted, clean-room compiled Mach-O x86_64/ARM64 binaries and synthetic `.app`/`.ipa` test bundles** via `KiraShimSet` + SUD + `Kira-TrieBind` + `Kira-MeshICB` + `Kira-LockdownProfile`, not claiming arbitrary App Store iOS apps run out of the box.

### Q8: Will adding `N142`–`N147` blow KiraOS's `4.000 MiB` 6-binary budget or break `kira-ai`'s `libc`+`libm` constraint?
**No—massive headroom remains.** Current verified 6-binary total is **`1.451 MiB` (`1,520,992 B`)** out of `4.000 MiB` (`2.549 MiB` headroom). All six `N142`–`N147` modules combined sum to **`~15.89 KiB` `.text` and `0 B` `.bss`** (`< 0.65%` of remaining headroom), and **none of them touch `build/kira-ai`** (they wire strictly into `kira-run`, `kira-pkg`, `kira-init`, and `kira-compositor`).

---

## 4. Concrete Wave 39 Execution Roadmap (`N142`–`N147`): Parser -> Real Execution

To stop Wave 39 from shipping more dead-wired structs, every milestone below pairs a Study 98 module with a **mandatory Hard Execution Gate (HEG)** that must pass live in `make test` / `make qa`.

| Priority | ID & Module | Target Binary & Budget (`.text` / `.bss`) | Concrete Wave 39 Implementation Scope (Closing Today's Gaps) | Mandatory Hard Execution Gate (HEG) |
| :---: | :--- | :--- | :--- | :--- |
| **P0 (Wave 39A)** | **`N143` `Kira-TrieBind`**<br>`src/runtime/apple/kira_triebind.c` | `kira-run`<br>`~2.82 KiB` / `0 B` | 1. Iterative, cycle-proof `LC_DYLD_EXPORTS_TRIE` parser using a **sibling-iterator stack** (fixing the 64-entry breadth bug).<br>2. `method_t::small` (`0x80000000` + `0x40000000` direct selector) decoder + seqlock `objc_msgSend` cache (`0` UAF without XNU `task_restartable_ranges`).<br>3. **Real Mach-O Segment Mapper + Chained-Fixups Walker**: `mmap` `__PAGEZERO` (`PROT_NONE`), map `LC_SEGMENT_64` into constrained VA window (`< 0x7fffffe00000`), apply `DYLD_CHAINED_PTR_64` rebases/binds against `KiraShimSet`. | Load a real minimal clean-room Mach-O x86_64 test image (with chained fixups + exports trie), resolve a `KiraShimSet` symbol, and execute a real function call returning an expected sentinel + reject the 8-byte cyclic trie PoC (`OE1105704294054`) in `< 1 ms`. |
| **P0 (Wave 39A)** | **`N144` `Kira-MeshICB`**<br>`src/runtime/apple/kira_mesh_icb.c` | `kira-run`, `kira-compositor`<br>`~2.40 KiB` / `0 B` | 1. Wire on top of `kira_metal_vk.c` + Wave 37 `N124` (`kira_argbuf_vk.c`).<br>2. Validate Metal 3/4 `drawMeshThreadgroups` / `drawMeshThreads` (`ceil_div` + thread-guard push constants) and `MTLIndirectCommandBuffer` plans.<br>3. Route into 3 deterministic backends: **Homogeneous Vulkan DGC** (`VK_EXT_device_generated_commands` + VRAM preprocess tiling), **Heterogeneous Host Secondary-CB Replay**, or **Compute-Shader Fallback** when `VK_EXT_mesh_shader` is absent or caps are exceeded.<br>4. Add minimal compute-passthrough SPIR-V emitter hook for headless `lavapipe` verification. | Execute a real `kira_meshicb_plan()` decision matrix across RADV/ANV/lavapipe profiles (triggering all 3 routes + arithmetic-overflow rejection) **and** validate SPIR-V header/word-stream emission (plus live `lavapipe` Vulkan compute dispatch when ICD is present). |
| **P0 (Wave 39A)** | **`N145` `Kira-ProvGate`**<br>`src/runtime/apple/kira_provgate.c` | `kira-pkg`, `kira-init`<br>`~1.95 KiB` / `0 B` | 1. Replace `kira_mac_bundle.c`'s spoofable `com.apple.quarantine` check with the 112-byte signed provenance xattr (`KIRA_PROV_MAGIC`).<br>2. Single-FD TOCTOU-free gate: `fstat(S_ISREG)` -> `ioctl(fd, FS_IOC_MEASURE_VERITY)` -> `fgetxattr()` -> constant-time 32B digest match -> RFC 8032 Ed25519 verify (reusing `kira-pkg`'s existing Ed25519 verifier).<br>3. Inject `measure_verity_fn` in `kira_prov_policy_t` for `tmpfs`/CI testing while keeping production strictly fail-closed on `ENODATA`/`ENOTTY`. | Prove fail-closed rejection (`-EACCES` / `-EKEYREJECTED`) on: (a) missing xattr, (b) 1-byte tampered digest, (c) forged Ed25519 sig, (d) non-regular FD (pipe/dir), (e) revoked `state`—all via `kira-pkg` / `kira-ctl apple-audit`. |
| **P1 (Wave 39A)** | **`N146` `Kira-SceneFSM`**<br>`src/runtime/apple/kira_scene_fsm.c` | `kira-run`, `kira-compositor`<br>`~3.48 KiB` / `0 B` | 1. Upgrade `kira_ipa.c` with ARM64 16 KiB (`0x4000`) `LC_SEGMENT_64` + `CS_CodeDirectory` alignment verification.<br>2. Implement bounded ASN.1 DER entitlement parser (`CSSLOT_DER_ENTITLEMENTS`, `0xFADE7172`) intersected with `embedded.mobileprovision` + host policy.<br>3. Wire 640 B `kira_scene_fsm_t` (`UIScene`/`FBSScene` FG/BG/Snapshot/Suspend + iOS 26 `BGContinuedProcessingTask` stall watchdog + `0xDEAD10CC` shared-lock termination) into `kira-compositor` surface events. | Drive a full `CONNECT -> ACTIVATE -> RESIGN -> ENTER_BG -> SNAPSHOT_COMMITTED -> FREEZE` transition in `kira-compositor`, verify `0xDEAD10CC` fault when `held_shared_locks != 0` at freeze, and reject malformed DER + non-16 KiB ARM64 segments. |
| **P1 (Wave 39B)** | **`N142` `Kira-MachGuard`**<br>`src/runtime/apple/kira_mach_bridge.c` | `kira-run`<br>`~2.60 KiB` / `0 B` | 1. Replace toy linear table in `kira_mach_bridge.c` with 1024-slot FIFO-ring `kmg_arena_t` (36 KiB, page-aligned, `0 B` `.bss`, 16-bit generation + 64-bit SipHash guard).<br>2. Enforce `mach_msg2` CFI XOR (`MACH64_SEND_KOBJECT_CALL` vs `MACH64_SEND_MQ_CALL`), `IPC_KOBJECT_DESC_MAX = 3`, voucher stripping, single-SO reply port, and 3-tier `EXC_GUARD` policy (`V0`/`V1`/`V2`).<br>3. **Real Kernel SUD + Seccomp Wiring in `kira_darwin_abi.c`:** Call `prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_INCLUSIVE_ON, ...)` + `SIGSYS` handler + IP-bound `seccomp-bpf` filter in a `fork()`ed child. | In a `fork()`ed child test: execute an actual inline foreign-ABI syscall (`0x2000000 \| 20` `getpid`), catch `SIGSYS` via real Linux SUD, translate and return host PID; verify `seccomp-bpf` kills raw host syscall escape; pass 100% of `EXC_GUARD` UAF/CFI vectors. |
| **P1 (Wave 39B)** | **`N147` `Kira-LockdownProfile`**<br>`src/runtime/apple/kira_ios_sandbox.c` | `kira-pkg`, `kira-run`<br>`~2.64 KiB` / `0 B` | 1. Wire `kira_ios_sandbox.c` to **real Linux kernel syscalls**: `prctl(PR_SET_DUMPABLE, 0)`, `prctl(PR_SET_NO_NEW_PRIVS, 1)`, `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` (fail-closed in Lockdown/BlastDoor), Landlock ABI 6+ (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET \| SIGNAL` + `LANDLOCK_RULE_PATH_BENEATH`), and `.rodata` `seccomp-bpf` `SECCOMP_RET_KILL_PROCESS` kill-switch.<br>2. Implement 4-tier Data Protection (`fscrypt` v2 Class A/B/C/D + `FILES_BUSY` fault on lock) + TPM2 `PolicyPCR`/`PolicyNV` monotonic biometric-epoch verifier. | In a `fork()`ed child confined by `kira_lp_enforce_process()` (Lockdown tier): prove (a) `mmap(PROT_READ\|PROT_WRITE\|PROT_EXEC)` fails with `-EACCES` (real `PR_SET_MDWE`), (b) `open("/etc/passwd")` fails with `-EACCES` (real Landlock), and (c) `ptrace(PTRACE_TRACEME)` kills child with `SIGSYS` (real `seccomp`). |

---

## 5. Wave 39 Hard-Veto Acceptance Gates (Critic Sign-Off Criteria)

No Wave 39 macOS/iOS PR may be marked `PASS` unless all 5 gates hold with verbatim test output:
1. **Zero Dead-Wired Policy Structs:** Every security/ABI module (`N142`, `N145`, `N147`) must execute at least one real `fork()`ed-child kernel enforcement test (SUD `SIGSYS`, `PR_SET_MDWE` `EACCES`, Landlock `EACCES`, `seccomp` `SIGSYS`), not just in-memory bitmask assertions.
2. **Zero Static `.bss` & Binary Discipline:** `0 B` `.bss` across all 6 new modules; total 6-binary size remains well below `4.000 MiB` (projected `~1.467 MiB`); `0` warnings under GCC 15 `-std=c11 -O2 -Wall -Wextra -Werror`; `readelf -d build/kira-ai` remains strictly `libm.so.6` + `libc.so.6`.
3. **Zero Unresolved Study 98 Spec Bugs:** `N143` uses a sibling-iterator stack (no 64-sibling false rejection); `N145` supports injectable `measure_verity_fn` for CI while remaining fail-closed in production.
4. **Honest Scope Claims:** Zero claims of FairPlay decryption, proprietary `dyld_shared_cache` bundling, arbitrary App Store `.ipa` execution, or hardware SEP/EMTE parity on commodity x86_64 PCs.
5. **Adversarial Fuzz Vector Coverage:** Every parser (`N143` cyclic trie, `N144` u64 workgroup overflow, `N145` tampered xattr/sig, `N146` malformed DER/non-16K segment, `N142` stale-gen Mach port UAF) passes deterministic negative fuzz vectors inside `make test`.


---

## Section S10: Master RFC Gatekeeper — Final `CONDITIONAL GO` Verdict & Exit Criteria

# RFC-Wave39 — S10 Master Adversarial Red-Team & GO/NO-GO Gate Review (`v0.1.0-alpha`)

- **Date:** 2026-12-12
- **Reviewer:** Subagent S10 (Master Adversarial RFC Red-Team & GO/NO-GO Gatekeeper)
- **Target Release:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries, zero 7th daemon)
- **Gate Verdict:** **`CONDITIONAL GO`** (4 explicit hard blockers must close before Wave 39 sign-off and GitHub batch sync)
- **Primary Evidence Audited:**
  - `docs/research/RFC_WAVE36_RESEARCH_TO_CODE_v0.1.0-alpha.md` (baseline gates & 6-binary telemetry)
  - `docs/research/QNA_INDEX.md` (100 total clean-room studies; Wave 36–38 & Milestone Study 100 ledger)
  - `docs/research/97_WAVE37_DEEP_ARCHIVE_WIN32K_DX_QUARTZ_QNA.md` (`N137`–`N141`)
  - `docs/research/98_WAVE38_MACOS_IOS_FIRSTCLASS_DEEP_QNA.md` (`N142`–`N147`)
  - `docs/research/99_WAVE38_LINUX7_ANDROID_CHROMEOS_ALUMINIUM_QNA.md` (`N148`–`N151`, 10-agent mean `86.6/100`)
  - `docs/research/100_AI_INTELLIGENCE_CYCLE14_SELF_REWARD_SCOREBOARD_QNA.md` (Master 3-Critic Scoreboard `U1`–`U7`)
  - `scripts/kira-security-gate.sh` (static inspection of `set -euo pipefail`, `kira_elf_needed` exit `127` paths, and `Check 91` tail)

---

## 1. Baseline Reality Check (Pre-Wave 39)

| Metric | Live GitHub `main` (`81ff9e06`) | Local Verified Queue (Wave 34–38 + Studies 92–100) | Wave 39 Ceiling / Gate |
| :--- | :--- | :--- | :--- |
| **6-Binary Total Size** | `1,520,784 B` (`1.450 MiB`) | `1,520,992 B` (`1.451 MiB`) | **`<= 1.600 MiB`** (`<= 1,677,721 B`) / `4.000 MiB` cap |
| **Compiler Hardening** | GCC 15 `-D_FORTIFY_SOURCE=3`, `0` warnings | GCC 15 `-D_FORTIFY_SOURCE=3`, `0` warnings | **`0` GCC 15 warnings**, 6/6 Full RELRO (`BIND_NOW`) |
| **`kira-ai` Linkage** | `libm.so.6` + `libc.so.6` | `libm.so.6` + `libc.so.6` | **Strictly `libm.so.6` + `libc.so.6`** |
| **Test & Bench Suites** | `make test` `6/6`, `make bench` `6/6` (`623 ms`) | `make test` `6/6`, `make bench` `6/6` (`655 ms`), `10/10` W37 unit suites PASS | **100% PASS** (`make test`, `make bench`, `make qa`, all unit suites) |
| **Security Gate** | `kira-security-gate.sh` `204/204` PASS | **BROKEN (`exit 127`)** — pending diagnosis/fix | **Fixed & 100% GREEN (`0` FAIL)** + W34–W39 checks |
| **GitHub CI & UEFI ISO** | CI `48816930900` + ISO `48816931046` (`702.3 MiB`) GREEN | Unsynced locally (queued for single batch sync) | **GitHub CI + Bootable UEFI ISO 100% GREEN** |

---

## 2. Wave 39 Master Scope Guardrails (Strict Highest-ROI `BUILD_NOW` Cap)

Wave 39 is strictly capped to the **13 highest-ROI `BUILD_NOW` modules** from Studies 97–100 (`81.7–92.0 / 100`) plus the **P0 `kira-security-gate.sh` repair**. Every module enforces pure ISO C11, `0 B` static `.bss`, zero heap allocations on hot paths, and strict subsystem placement (`src/{init,runtime/{core,apple,win32,android,gpu},pkg,ai,compositor,ctl,common}/`).

### 2.1 Approved Wave 39 `BUILD_NOW` Queue (Teams 1–4)

| Team | ID & Module | Study | Target Binary | Est. `.text` / `.bss` | Score | Mandatory Adversarial Conditions |
| :--- | :--- | :---: | :--- | :---: | :---: | :--- |
| **Team 1** | **P0 Gate Fix:** `scripts/kira-security-gate.sh` | Ops | CI / Scripts | `0 B` ELF | **P0** | Diagnose & eliminate `exit 127` under `set -euo pipefail`; add W34–W39 static/live checks. |
| **Team 1** | `N145` `Kira-ProvGate` (112B signed provenance xattr + `fs-verity`/Ed25519 exec gate) | 98 | `kira-pkg`, `kira-init` | `~1.95 KiB` / `0 B` | **87** | Fail-closed on missing/tampered xattr or `fs-verity` digest mismatch. |
| **Team 1** | `N150` `Kira-MiniBoot` (`dm-verity` `EIO` A/B + MiniOS + `cross_domain` fence watchdog) | 99 | `kira-init`, `kira-run` | `<= 4.0 KiB` / `0 B` | **87** | Bounded watchdog state; zero blocking I/O in PID-1 loop. |
| **Team 2** | `N137` `Kira-ClipDamage` (3-tier scanline/rect coalescer & glass-blur scissor culler) | 97 | `kira-compositor` | `<= 3.8 KiB` / `0 B` | **92** | Hard cap `<= 16` rects + `75%` union-collapse to `KIRA_CLIP_RECT` (`O(16)` worst-case). |
| **Team 2** | `N138` `Kira-FocusVault` (capability-gated input queue, anti-focus-steal lease & raw-HID revoker) | 97 | `kira-compositor` | `<= 4.2 KiB` / `0 B` | **91** | Strict focus-revocation on session lock; zero cross-client keystroke leakage. |
| **Team 2** | `N151` `Kira-GlassBudget` (frame-time glass LOD + WCAG `>=4.5:1` scrim + 6-OS badge) | 99 | `kira-compositor` | `<= 4.0 KiB` / `0 B` | **87** | Auto-flatten blur on dual-core iGPU frame overrun; preserve `>= 4.5:1` contrast floor. |
| **Team 2** | `N148` `Kira-ColorPipe` (H.273 `wp-color-representation` + `ext-workspace` + Landlock v6/7 probe) | 99 | `kira-compositor`, `kira-init` | `<= 4.0 KiB` / `0 B` | **87** | Best-effort Landlock ABI probing down to Linux 6.12 LTS (`EINVAL`-safe). |
| **Team 3** | `N149` `Kira-ART16Gate` (16 KiB ELF/RELRO + `.dm` + `gbm_gralloc` DMA-BUF) | 99 | `kira-run` | `<= 4.0 KiB` / `0 B` | **89** | Strict 16 KiB segment alignment validator; fail-closed on malformed ELF/`.dm`. |
| **Team 3** | `N139` `Kira-SwapFence` (bounded command-batch ring & explicit-sync present pacer) | 97 | `kira-compositor`, `kira-run` | `<= 4.4 KiB` / `0 B` | **89** | Deadlock-free fence timeout; integrates with `N126 Kira-SyncObj` without duplication. |
| **Team 3** | `N143` `Kira-TrieBind` (cycle-safe `LC_DYLD_EXPORTS_TRIE` + seqlock selector cache) | 98 | `kira-run` | `~2.82 KiB` / `0 B` | **87** | Hard trie depth/step cap against cyclic Mach-O DoS; zero heap in seqlock reader. |
| **Team 3** | `N144` `Kira-MeshICB` (Metal Mesh/ICB -> Vulkan DGC/Mesh validator & fallback) | 98 | `kira-run`, `kira-compositor` | `~2.40 KiB` / `0 B` | **87** | Bounds-check indirect command counts; deterministic fallback on non-mesh iGPUs. |
| **Team 3** | `N146` `Kira-SceneFSM` (iOS 16 KiB segment + DER entitlement + `UIScene` FSM) | 98 | `kira-run`, `kira-compositor` | `~3.48 KiB` / `0 B` | **86** | Strict DER length/nesting bounds; fail-closed on untrusted entitlements. |
| **Team 4** | `U7` `Kira-CtxCompact` (deterministic observation masking + salience pin + thermal/battery breaker) | 100 | `kira-ai` | `<= 3.8 KiB` / `0 B` | **87.0** | **MANDATORY:** Guard Stage-2 `while` loop when no turn is evictable; `active_tokens` underflow guard; 64-bit battery power math. |
| **Team 4** | `U6` `Kira-BargeUX` (sub-16ms fast-path + lock-free `Esc` barge-in + undo-first cards) | 100 | `kira-ai` | `<= 3.6 KiB` / `0 B` | **81.7** | **MANDATORY:** Replace `atomic_uint_fast32_t` (8B on x86_64) with `_Atomic uint32_t`; fix TOCTOU/BiDi truncation; **NEVER** allow `Tab` to approve Tier-2 destructive actions. |

- **Projected Wave 39 Footprint:** `+46.5 KiB` `.text` (`+0.045 MiB`), `0 B` `.bss` -> **`~1.496 MiB`** total across all 6 binaries (`~106 KiB` safety buffer under the `1.600 MiB` Wave 39 ceiling, and `~2.50 MiB` under the `4.000 MiB` release cap).

### 2.2 Explicit Anti-Bloat Rejections & Deferrals (HARD VETO Out of Wave 39)

| ID & Proposal | Study | Score | Gate Decision | Red-Team Rejection / Deferral Rationale |
| :--- | :---: | :---: | :---: | :--- |
| **`U2` `Kira-LayerSkipSpec`** | 100 | **47.0** | **`REJECT`** | Unmodified 3B–8B GGUFs collapse on early-exit; CPU memory-bandwidth roofline turns tree verification into a `0.67×` slowdown; lossless residual sampling claim is false. |
| **`U3` `Kira-LatentKV`** | 100 | **56.0** | **`REJECT`** | Broken CoW page-table aliasing and `50–125 MiB` copy amplification per token; targets 671B DeepSeek MLA models that cannot run on 8 GB consumer laptops. |
| **`U1` `Kira-TernaryLUT`** | 100 | **60.7** | **`DEFER`** | Scalar FP32 `TQ1_0` is `2–3×` slower than shipped `Q4_K`/`IQ4_XS` without multi-ISA SIMD bloat; BitNet lacks `ReLU²`/`SubLN`; native `MXFP4` models OOM on 8 GB laptops. |
| **Full `U5` `Kira-MaxSimRerank`** | 100 | **65.3** | **`DEFER`** | `kira-ai` has no multi-vector ColBERT encoder; reject full ColBERT reranker (at most salvage `~1 KiB` RRF + atomic `TombBitmap` with fail-closed `id >= cap` and dense-starvation fix in Wave 40). |
| **Full `U4` `Kira-DualFlow` (CaMeL DAG)** | 100 | **71.3** | **`REJECT` (DAG) / `BUILD_NEXT` (Gate)** | Heavy CaMeL Plan-DAG bytecode is unsuitable for 3B–8B local models; defer even the trimmed MCP 2026 `sampling`/`elicitation`/RFC-8707 gate (with 64-bit/canonical compare & non-LLM `req_flags`) to Wave 40 to keep Wave 39 strictly `BUILD_NOW`. |
| **`N140` `Kira-CancelQ`, `N141` `Kira-Arena16`, `N142` `Kira-MachGuard`, `N147` `Kira-LockdownProfile`** | 97–98 | **84–88** | **`DEFER` (Wave 40)** | All four are `BUILD_NEXT` items; holding them for Wave 40 prevents scope sprawl, protects the `<= 1.600 MiB` Wave 39 ceiling, and keeps Team 1–3 review surface tight. |

---

## 3. Exact Wave 39 Exit Criteria (All 6 Must Pass)

1. **6-Binary Size Ceiling:** `make size` total across `build/{kira-init,kira-run,kira-pkg,kira-ai,kira-compositor,kira-ctl}` is strictly **`<= 1.600 MiB`** (`<= 1,677,721 B`) within the `4.000 MiB` (`4,194,304 B`) release cap; **zero 7th daemon**; `0 B` new static `.bss`.
2. **Compiler & Binary Hardening:** `make clean && make -j$(nproc)` compiles with **`0` GCC 15 warnings** under `-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`; all 6 binaries pass Full RELRO (`BIND_NOW`) + `--gc-sections` verification.
3. **`kira-ai` Linkage Purity:** `readelf -d build/kira-ai` reports **strictly `libm.so.6` and `libc.so.6`** as `DT_NEEDED` entries (zero `libcurl`, `libsqlite`, `libpython`, `libssl`, `libstdc++`, or external ML libraries).
4. **Full Test & Benchmark Green:** `make test` (`6/6` PASS), `make bench` (`6/6` PASS), `make qa` (`0` FAIL, `0` SKIP), and **100% PASS** across all Wave 37 + Wave 39 unit test suites, including dedicated adversarial unit tests verifying all mandatory `U7` and `U6` security/correctness fixes.
5. **Security Gate Repaired & Green:** `scripts/kira-security-gate.sh` `exit 127` root cause diagnosed and fixed, executing end-to-end with **`0` FAIL** (`100%` PASS) including new Wave 34–39 static and live runtime checks.
6. **GitHub CI & Bootable UEFI ISO Green:** After the single user-approved batch sync to `ReetuBaj/KiraOS` `main`, both **`KiraOS v0.1.0-alpha CI`** and **`KiraOS Build, Visual QA & Bootable UEFI ISO`** complete **`success` (100% GREEN)**.

---

## 4. Formal Gate Verdict & Explicit Blockers

### Verdict: **`CONDITIONAL GO`**

Wave 39 is cleared to begin implementation across Teams 1–4 **strictly within the capped 13-module `BUILD_NOW` boundary**, subject to closing **4 explicit hard blockers** before Wave 39 sign-off or release tagging:

1. **BLOCKER-1 (P0 — Broken Security Gate):** `scripts/kira-security-gate.sh` currently terminates with `exit 127` under `set -euo pipefail`. **Gate rule:** Fix and prove 100% GREEN (`0` FAIL) before merging Wave 39 changes.
2. **BLOCKER-2 (P0 — Mandatory `U7` & `U6` Adversarial Fixes):** Study 100 Critics `C1`–`C3` identified concrete DoS, ABI, and security bugs in both `kira-ai` `BUILD_NOW` proposals. **Gate rule:** `U7` MUST ship with the Stage-2 non-evictable loop guard, `active_tokens` underflow guard, and 64-bit battery power math; `U6` MUST ship with `_Atomic uint32_t` (not `atomic_uint_fast32_t`), TOCTOU/BiDi truncation fixes, and a hard veto preventing `Tab` from approving Tier-2 destructive actions—each backed by failing-before/passing-after unit tests.
3. **BLOCKER-3 (P1 — Unsynced Local Backlog vs GitHub CI/ISO):** Wave 34–38 local commits (10 wired C11 modules + Studies 92–100) are not yet synced to `ReetuBaj/KiraOS` `main` (`81ff9e06`). **Gate rule:** Wave 39 cannot close until the single user-approved batch sync lands on `main` and both GitHub CI and Bootable UEFI ISO workflows turn 100% GREEN.
4. **BLOCKER-4 (P1 — Anti-Bloat & Repo Hygiene Enforcement):** Any attempt to sneak in `U2`, `U3`, `U1`, full `U5` ColBERT, full `U4` CaMeL DAG, `N140`–`N142`/`N147`, a 7th binary, extra `kira-ai` shared libraries, or root AI clutter files (`AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`.agents/`) triggers an automatic **`NO-GO`** rollback.
