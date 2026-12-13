# RFC-W45-T1-CORE-SEC: KiraOS Wave 45 Team 1 Core & Security Architecture & Implementation Contract

- **Release Target:** KiraOS `v0.1.0-alpha`
- **Wave / Team / Author:** Wave 45 — Team 1 (Core Kernel & Security), Subagent `T1-10`
- **Status:** Architecture & Implementation Contract (Normative)
- **Date:** 2026-12-12
- **Research Grounding:** Wave 43–44 Studies (`N186`, `N188`, `N189`, `N191`, macOS TCC Architecture, Darwin Mach Vouchers)

---

## 1. Executive Summary & Clean-Room C11 Module Architecture

Wave 45 Team 1 delivers six clean-room C11 core security modules wired end-to-end into **`kira-init`** (PID 1 early-boot supervisor, sandbox initializer, and policy authority) and **`kira-ctl`** (operator control plane and machine-readable JSON telemetry CLI). Every module is implemented from first principles in strict ISO C11 (`-std=c11`) with zero external runtime dependencies beyond the Linux 7.0 UAPI and libc, enforcing deterministic fail-closed semantics across the entire boot and runtime lifecycle.

### 1.1 Module Summary & Research Grounding

| Module | Research Basis | Primary Responsibility | `kira-init` Hook | `kira-ctl` Telemetry Key |
| :--- | :--- | :--- | :--- | :--- |
| `kira_ios_ext_host` | `N186` (iOS/iPadOS ExtensionKit Host) | Out-of-process extension sandboxing, entitlement verification, bounded IPC brokering, and cgroup v2 resource ceilings. | Pre-session extension host policy registration & watchdog supervision. | `ios_ext_host` |
| `kira_seclave_vault` | `N188` (Secure Enclave / Hardware Vault) | Hardware-rooted key sealing/unsealing abstraction (TPM 2.0 / TEE / Secure Element), non-exportable key handles, and volatile session key zeroization. | Early-boot vault seal check & root key handle binding. | `seclave_vault` |
| `kira_firmware_recovery` | `N189` (Verified Firmware & RecoveryOS) | Immutable A/B slot verification, signed recovery manifest validation, monotonic anti-rollback ratchet, and automatic boot-failure fallback. | Stage-1 boot slot commit & anti-rollback ratchet enforcement. | `firmware_recovery` |
| `kira_tcc_audit` | macOS TCC (Transparency, Consent, Control) | Per-principal, per-service privacy capability broker with append-only audit ring and atomic `rev_gen` mid-stream revocation. | Policy store initialization & active-stream revocation gate. | `tcc_audit` |
| `kira_mach_voucher` | Darwin Mach Vouchers | Capability-carrying IPC voucher tokens with immutable attribute chains and strictly monotonic privilege attenuation. | IPC voucher authority minting & cross-process delegation validation. | `mach_voucher` |
| `kira_linux7_landlock` | `N191` & Linux 7.0 Hardening | Landlock LSM ABI v6 filesystem/network/IPC confinement paired with `mseal(2)` W^X memory sealing and `NO_NEW_PRIVS`. | Pre-exec / post-init self-confinement and memory sealing lock. | `linux7_landlock` |

### 1.2 Detailed Module Specifications

1. **`kira_ios_ext_host` (`N186`)**
   - Models an isolated out-of-process host for third-party and system extensions (widgets, file providers, codecs, input methods) without inheriting ambient host privileges.
   - Validates static entitlement bitmasks against signed extension manifests before spawning or attaching a worker context.
   - Enforces strict per-extension memory, CPU, and FD limits and terminates unresponsive or policy-violating hosts via fail-closed watchdog teardown.
2. **`kira_seclave_vault` (`N188`)**
   - Provides a uniform C11 interface for sealing/unsealing device-bound secrets without exposing raw root key material to userspace memory.
   - Binds sealed blobs to PCR/boot-measurement digests and enforces constant-time tag verification.
   - Guarantees all stack-resident transient keys, IVs, and derived subkeys are scrubbed via compiler-barrier-protected volatile zeroization before function return.
3. **`kira_firmware_recovery` (`N189`)**
   - Implements deterministic A/B firmware and OS image state transitions (`SLOT_A`, `SLOT_B`, `RECOVERY`) with cryptographic manifest verification prior to slot activation.
   - Enforces a strictly monotonic anti-rollback epoch counter (`stored_epoch`); any image carrying `image_epoch < stored_epoch` is unconditionally rejected.
   - Supports clean recovery entry when boot health counters expire, preserving user data isolation while disallowing unsigned fallback images.
4. **`kira_tcc_audit` (macOS TCC)**
   - Brokers explicit user-consented capabilities (`CAMERA`, `MICROPHONE`, `SCREEN_CAPTURE`, `FULL_DISK`, `ACCESSIBILITY`, `INPUT_MONITORING`, `LOCATION`) on a default-deny basis.
   - Records every grant, denial, and revocation into a fixed-size, statically bounded ring buffer with monotonic sequence IDs.
   - Exposes an atomic revocation generation counter (`rev_gen`) so active consumers detect revocation on the very next frame, buffer, or IPC boundary and terminate immediately.
5. **`kira_mach_voucher` (Darwin Mach Vouchers)**
   - Encapsulates transferable, unforgeable capability tokens carrying principal identity, priority/QoS class, and capability bitmask across IPC hops.
   - Enforces monotonic attenuation on every derivation (`derived_rights = parent_rights & mask`), preventing confused-deputy privilege escalation across multi-daemon chains.
   - Caps derivation chain depth and validates epoch/expiry on every IPC handoff.
6. **`kira_linux7_landlock` (`N191` & Linux 7.0)**
   - Configures Linux 7.0 Landlock ABI v6 rulesets covering filesystem access rights, TCP bind/connect port scoping, and abstract UNIX socket / signal IPC isolation.
   - Applies `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` prior to `landlock_restrict_self(2)`.
   - Seals executable text segments, `.rodata`, RELRO relocation tables, and static security policy structures via `mseal(2)` so runtime `mprotect`/`mremap`/`munmap` calls cannot bypass W^X.

### 1.3 End-to-End Integration Topology (`kira-init` & `kira-ctl`)

```text
Boot / PID 1 (kira-init)
  ├── 1. kira_firmware_recovery  -> Verify active slot + monotonic rollback ratchet
  ├── 2. kira_seclave_vault      -> Bind hardware vault handle + verify sealed policy
  ├── 3. kira_linux7_landlock    -> Apply NO_NEW_PRIVS + Landlock ABI v6 + mseal(2) W^X
  ├── 4. kira_mach_voucher       -> Initialize root voucher authority (monotonic chains)
  ├── 5. kira_tcc_audit          -> Load default-deny TCC table + rev_gen = 1
  └── 6. kira_ios_ext_host       -> Arm sandboxed extension host registry & watchdog
           │
           ▼  (Read-only status & selftest IPC / local contract)
Operator CLI (kira-ctl)
  ├── kira-init --w45-selftest   -> Deterministic self-test across all 6 modules + invariants
  └── kira-ctl --w45-status --json -> Structured JSON telemetry & security gate snapshot
```

---

## 2. Cross-OS Parity Matrix (Linux 7.0 + Windows + Android + macOS/iOS First-Class)

KiraOS treats **macOS/iOS security semantics as a first-class design target** while delivering native enforcement on **Linux 7.0** and clean-room behavioral parity for **Windows** and **Android** workloads running under KiraOS compatibility layers.

| Security Domain / Module | KiraOS Native (Linux 7.0) | macOS / iOS (First-Class Target) | Windows (Win32 / NT Parity) | Android (AOSP / Binder Parity) |
| :--- | :--- | :--- | :--- | :--- |
| **Extension Isolation (`kira_ios_ext_host`)** | Namespaces + cgroup v2 + seccomp-bpf + Landlock ABI v6 worker host | ExtensionKit / App Extensions (`NSExtension`) + XPC Seatbelt sandbox | AppContainer + Job Objects + Restricted Tokens | Isolated Services (`android:isolatedProcess="true"`) + SELinux domain |
| **Hardware Key Vault (`kira_seclave_vault`)** | TPM 2.0 / OP-TEE / kernel keyring abstraction + volatile zeroization | Secure Enclave Processor (SEP) + Keychain Data Protection | TPM 2.0 + Windows CNG Key Storage Provider (KSP) / VBS | StrongBox / KeyMint HAL (TEE) + Android Keystore |
| **Verified Boot & Recovery (`kira_firmware_recovery`)** | A/B immutable slots + signed manifest + monotonic anti-rollback ratchet | Secure Boot + APFS Sealed System Volume (SSV) + RecoveryOS / DFU | UEFI Secure Boot + Measured Boot + WinRE + HVCI | AVB 2.0 (Android Verified Boot) + `dm-verity` + A/B `update_engine` + rollback index |
| **Privacy Consent & Revocation (`kira_tcc_audit`)** | Default-deny capability broker + audit ring + atomic `rev_gen` mid-stream cutoff | TCC (`tccd`) + Privacy prompts + immediate entitlement/session revocation | Windows Capability Access Manager (`CapabilityAccessManager`) | Runtime Permissions + AppOps (`AppOpsManager`) + Privacy Indicators |
| **Capability IPC Tokens (`kira_mach_voucher`)** | Monotonically attenuated C11 voucher structs over SCM_RIGHTS / IPC | Darwin Mach Vouchers (`mach_voucher_t`) + Mach port right attenuation | Impersonation Tokens / Restricted Security Descriptors | Binder Caller UID/PID + AttributionSource chains |
| **Syscall & Memory Lockdown (`kira_linux7_landlock`)** | Landlock ABI v6 (FS + Net + IPC) + `mseal(2)` W^X + `NO_NEW_PRIVS` | Sandbox (`sandbox_init` / Seatbelt) + Hardened Runtime + `MAP_JIT` W^X | ACG (Arbitrary Code Guard) + CIG + Mitigations Policy | Seccomp-BPF + SELinux `neverallow` W^X + `memfd` sealing |

### 2.1 Parity & Degradation Rules
- **Clean-Room Equivalence:** All macOS/iOS, Windows, and Android semantics are reproduced from public specifications and architectural invariants—zero proprietary code, headers, or private symbols are used.
- **Fail-Closed Hardware Fallback:** If TPM 2.0 / TEE hardware is unavailable (e.g., headless CI or virtualized test VM), `kira_seclave_vault` reports degraded hardware attestation explicitly in `kira-ctl --w45-status --json` and refuses production sealing requests rather than silently falling back to cleartext storage.
- **Kernel Feature Floor:** On kernels lacking Landlock ABI v6 or `mseal(2)`, `kira_linux7_landlock` fails closed during strict enforcement mode and surfaces the exact missing syscall capability in `--w45-selftest` and `--w45-status --json`.

---

## 3. Fail-Closed Security Invariants

All six Team 1 modules are governed by eight non-negotiable, mechanically verifiable fail-closed invariants. Violation of any invariant is a hard build, self-test, or Security Gate failure.

### 3.1 `0 B` `.bss` Policy
- **Rule:** Every compiled object file belonging to the six Wave 45 Team 1 modules MUST have an exact `.bss` section size of **`0 B`**.
- **Rationale:** Eliminates hidden global mutable state, cross-call state contamination, and uninitialized static buffer reuse.
- **Mechanism:** All mutable state is held in explicit, caller-owned C11 context structs (`kira_w45_ctx_t`) initialized via deterministic `*_init()` functions; constant lookup tables and policy descriptors reside strictly in `.rodata` (`const`).

### 3.2 Zero Heap Allocations
- **Rule:** Zero dynamic memory allocation calls (`malloc`, `calloc`, `realloc`, `free`, `aligned_alloc`, `strdup`, `asprintf`, `alloca` with unbounded size) are permitted anywhere inside the six core security modules.
- **Rationale:** Eliminates heap overflow, use-after-free (UAF), double-free, allocator metadata corruption, and OOM-induced partial-state failures inside PID 1 and security brokers.
- **Mechanism:** All tables (extension registry, vault key slots, TCC grant table, audit ring, voucher attribute chain, Landlock rule descriptors) use fixed compile-time capacities verified with C11 `_Static_assert`.

### 3.3 Compile-Time & Link-Time Hardening (`-D_FORTIFY_SOURCE=3`)
- **Mandatory Compiler Flags:**
  - `-std=c11 -O2 -D_FORTIFY_SOURCE=3`
  - `-Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -Wstrict-prototypes`
  - `-fstack-protector-strong -fstack-clash-protection -fPIE`
  - Architecture-specific CFI where supported (`-fcf-protection=full` on x86_64; `-mbranch-protection=standard` on AArch64)
- **Mandatory Linker Flags:**
  - `-pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack`
- **Effect:** Dynamic object-size bounds checking via `_FORTIFY_SOURCE=3`, Full RELRO (read-only GOT), non-executable stack, and PIE ASLR across every binary.

### 3.4 Volatile Key Zeroization
- **Rule:** Every stack-allocated or caller-owned buffer containing cryptographic keys, sealing secrets, nonces, MAC tags, or voucher HMAC material MUST be scrubbed before scope exit—including all error-return paths.
- **Mechanism:** A dedicated helper (`kira_secure_zero(void *ptr, size_t len)`) writes zeroes through a `volatile uint8_t *` pointer followed by an explicit compiler memory barrier (`__asm__ __volatile__("" : : "r"(ptr) : "memory")` or `atomic_signal_fence(memory_order_seq_cst)`), guaranteeing dead-store elimination (DSE) cannot elide the wipe under `-O2`/`-O3`.

### 3.5 Anti-Rollback Monotonic Ratchet
- **Rule:** `kira_firmware_recovery` enforces the strict invariant:
  $$\text{candidate\_epoch} \ge \text{committed\_epoch}$$
- **Enforcement:**
  - Any firmware or OS bundle with `candidate_epoch < committed_epoch` is rejected immediately with `KIRA_ERR_ROLLBACK_DENIED`.
  - Epoch advancement is monotonic and irreversible once a newly booted slot passes its health check and commits; failed boots roll back only within the same or newer signed security epoch or drop into verified Recovery mode.

### 3.6 Monotonic Mach Voucher Attenuation
- **Rule:** When deriving a child voucher $V_{\text{child}}$ from parent voucher $V_{\text{parent}}$ with requested mask $M$:
  $$\text{rights}(V_{\text{child}}) = \text{rights}(V_{\text{parent}}) \land M$$
  $$\text{Invariant: } (\text{rights}(V_{\text{child}}) \land \neg \text{rights}(V_{\text{parent}})) = 0$$
- **Enforcement:**
  - Any request attempting to add a capability bit not present in $V_{\text{parent}}$, bypass chain depth limits, or derive from a revoked/expired voucher fails closed with `KIRA_ERR_VOUCHER_ESCALATION`.
  - Attenuation is strictly one-way; no API exists to amplify an existing voucher.

### 3.7 Landlock ABI v6 + `mseal` W^X Enforcement
- **Rule:** `kira_linux7_landlock` enforces defense-in-depth confinement at both the syscall-resource layer and virtual-memory layer:
  1. Sets `PR_SET_NO_NEW_PRIVS` so setuid/file-capability escalation is permanently blocked.
  2. Creates and applies a Landlock ABI v6 ruleset restricting filesystem paths, network bind/connect ports, and scoped IPC (abstract UNIX sockets and cross-domain signals).
  3. Invokes `mseal(2)` on executable `.text`, `.rodata`, RELRO segments, and read-only policy mappings so any subsequent `mprotect(..., PROT_WRITE | PROT_EXEC)`, `munmap`, or `mremap` tampering fails with `-EPERM`.
- **W^X Guarantee:** No memory region may simultaneously hold `PROT_WRITE` and `PROT_EXEC`, and sealed code/policy pages cannot be remapped writable.

### 3.8 TCC Instant Mid-Stream Revocation (`rev_gen`)
- **Rule:** `kira_tcc_audit` maintains a monotonically increasing 64-bit atomic revocation generation counter (`_Atomic uint64_t rev_gen`, initialized to `1`).
- **Mechanism:**
  - When a client is granted access to a sensitive stream (e.g., camera, microphone, screen capture), the active session handle captures `session.bound_rev_gen = atomic_load_explicit(&tcc->rev_gen, memory_order_acquire)`.
  - On every frame, audio buffer, or IPC read/write boundary, the host calls `kira_tcc_check_stream(&tcc, &session)`.
  - Any revocation event atomically increments `rev_gen` (`atomic_fetch_add_explicit(..., 1, memory_order_acq_rel)`) and clears the grant bit.
  - Because `session.bound_rev_gen != current_rev_gen`, every active stream fails closed instantaneously (`KIRA_ERR_TCC_REVOKED`) with zero polling delay and zero trailing frame leakage.

---

## 4. Live CLI & Verification Contract

### 4.1 `kira-init --w45-selftest`
Executes an offline/live deterministic verification pass across all six Wave 45 Team 1 modules and their fail-closed invariants without mutating persistent system state.

- **Invocation:** `kira-init --w45-selftest`
- **Exit Code Contract:**
  - `0`: All 6 modules initialized, all positive and adversarial negative self-checks passed, and all fail-closed invariants verified.
  - Non-zero (`1..63` bitmask or `1`): One or more module checks failed; stdout/stderr emits the exact failing module ID and error code, and `kira-init` refuses to certify readiness.
- **Required Check Coverage:**
  1. `ios_ext_host`: entitlement validation pass + unauthorized entitlement rejection + resource ceiling enforcement.
  2. `seclave_vault`: key seal/unseal round-trip + tamper detection + `kira_secure_zero` post-call zeroization check.
  3. `firmware_recovery`: valid A/B slot verification + monotonic ratchet advance + downgrade (`epoch - 1`) rejection.
  4. `tcc_audit`: default-deny check + explicit grant + audit ring append + `rev_gen` increment causing immediate mid-stream cutoff.
  5. `mach_voucher`: root voucher mint + monotonic attenuation pass + privilege escalation rejection + chain depth cap enforcement.
  6. `linux7_landlock`: Landlock ABI v6 capability probe/ruleset build + `NO_NEW_PRIVS` + `mseal(2)` W^X enforcement probe.

### 4.2 `kira-ctl --w45-status --json`
Outputs a single, valid, deterministic JSON document summarizing live Wave 45 Team 1 security posture for operators, CI gates, and automated monitors.

- **Invocation:** `kira-ctl --w45-status --json`
- **Exit Code Contract:** `0` on valid telemetry emission (`overall_status: "PASS"` or `"DEGRADED"`), non-zero on IPC/initialization failure.
- **Normative JSON Schema Contract:**

```json
{
  "schema_version": "w45.t1.v1",
  "release": "v0.1.0-alpha",
  "overall_status": "PASS",
  "invariants": {
    "zero_bss": true,
    "zero_heap": true,
    "fortify_source_level": 3,
    "volatile_key_zeroization": true,
    "anti_rollback_ratchet": true,
    "voucher_monotonic_attenuation": true,
    "landlock_abi": 6,
    "mseal_wx_enforced": true,
    "tcc_rev_gen": 1
  },
  "modules": {
    "kira_ios_ext_host": { "status": "ACTIVE", "registered_hosts": 0, "fail_closed": true },
    "kira_seclave_vault": { "status": "ACTIVE", "hw_backed": true, "sealed_slots": 0 },
    "kira_firmware_recovery": { "status": "ACTIVE", "active_slot": "A", "rollback_epoch": 1 },
    "kira_tcc_audit": { "status": "ACTIVE", "rev_gen": 1, "audit_events": 0 },
    "kira_mach_voucher": { "status": "ACTIVE", "max_chain_depth": 8, "strict_attenuation": true },
    "kira_linux7_landlock": { "status": "ACTIVE", "abi_version": 6, "mseal_locked": true }
  }
}
```

### 4.3 Test Suite Contract (`tests/test_wave45_t1_core_security.c`)
`tests/test_wave45_t1_core_security.c` serves as the authoritative C11 unit and adversarial regression suite compiled with the exact same hardened flags (`-std=c11 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`).

| Test Group | Positive Verification | Adversarial / Fail-Closed Verification |
| :--- | :--- | :--- |
| `T1_IOS_EXT_HOST` | Valid manifest & entitlement registration; clean worker lifecycle teardown. | Rejects missing entitlement, unknown capability bit, and over-limit extension registration. |
| `T2_SECLAVE_VAULT` | Deterministic seal/unseal round-trip; valid handle lookup. | Rejects corrupted tag/nonce; asserts key buffer bytes are all `0x00` after `kira_secure_zero`. |
| `T3_FW_RECOVERY` | Valid signed slot activation; monotonic epoch increment `N -> N+1`. | Rejects rollback `N+1 -> N` (`KIRA_ERR_ROLLBACK_DENIED`); rejects unsigned/bad-digest slot. |
| `T4_TCC_AUDIT` | Explicit grant succeeds; audit ring records grant + revoke entries. | Default-deny without grant; incrementing `rev_gen` immediately terminates an already-open stream handle (`KIRA_ERR_TCC_REVOKED`). |
| `T5_MACH_VOUCHER` | Root mint and valid subset attenuation (`parent & mask`). | Rejects bit widening (`KIRA_ERR_VOUCHER_ESCALATION`), expired voucher use, and max-depth overflow. |
| `T6_LINUX7_LANDLOCK` | Ruleset construction for ABI v6 FS/Net/IPC scopes; W^X policy validation. | Rejects `PROT_WRITE | PROT_EXEC` policy requests and verifies `mseal` lock state invariance. |

### 4.4 Security Gate (`PASS`) & `<= 4.000 MiB` 6-Binary ELF Budget
Before any Wave 45 Team 1 change is promoted or shipped, the automated Security Gate MUST return **`PASS`** across all checks below:

1. **Zero `.bss` Check:** `size` / `readelf -S` confirms `.bss == 0` bytes for every Wave 45 Team 1 module object (`.o`).
2. **Zero Heap Symbol Check:** `nm -u` confirms zero undefined references to `malloc`, `calloc`, `realloc`, or `free` in the six module objects.
3. **Binary Hardening Check:** `readelf -l` / `readelf -d` / `checksec` confirms `PIE`, `Full RELRO` (`GNU_RELRO` + `BIND_NOW`), `NX` (`GNU_STACK` `RW` without `E`), stack canary (`__stack_chk_fail`), and `_FORTIFY_SOURCE=3` fortified symbols (`__*chk`).
4. **Live CLI & Unit Test Verification:**
   - `tests/test_wave45_t1_core_security.c` compiles with zero warnings and exits `0` with 100% test pass rate.
   - `kira-init --w45-selftest` exits `0`.
   - `kira-ctl --w45-status --json` exits `0` and validates against the `w45.t1.v1` schema with `"overall_status": "PASS"`.
5. **6-Binary ELF Budget (`<= 4.000 MiB`):**
   - The combined on-disk ELF footprint of the 6 core KiraOS system binaries (including `kira-init`, `kira-ctl`, and the four companion core daemons/binaries in the core image) MUST remain strictly **`<= 4.000 MiB` (`4,194,304` bytes)**.
   - Any build exceeding `4.000 MiB` fails the release gate automatically and requires size regression remediation (symbol stripping, dead-code elimination via `-ffunction-sections -fdata-sections -Wl,--gc-sections`, or table compaction) prior to merge.
