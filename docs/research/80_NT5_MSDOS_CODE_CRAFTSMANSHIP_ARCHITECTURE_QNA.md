# Study 80 — Windows NT 5 (`302,535` Files) & MS-DOS (`v1.25` -> `v4.0`) Source-Code Craftsmanship, Maintainability & Clean-Room Architecture (`N85`–`N92`)

**Clean-Room Policy:** All 8 deep-dive sections below analyze high-level architectural patterns, build/ABI discipline, and source-maintenance craftsmanship directly from local research archives (`nt5src-master.zip` and `MS-DOS-main.zip`) without copying any proprietary code, comments, or struct definitions into open-source KiraOS `v0.1.0-alpha`.


## N85

# Clean-Room Archive Research (N85): NT 5 Build Tree, `public/` vs `published/` Contract Separation & `dirs`/`sources`/`tools/` Discipline

- **Archive Inspected:** `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip`
- **Verified Scale:** 302,535 total ZIP entries; 277,863 files under `nt5src-master/Source/XPSP1/NT/`.
- **Build-Graph Footprint:** 3,650 `dirs` manifests, 13,139 `sources` manifests, 13,392 leaf `makefile` stubs, 3,841 `makefil0`/`makefile.inc` rule extensions; 5,000 generated/staged contract files in `public/` vs. 374 authoritative contract-source files in `published/`.
- **Clean-Room Compliance:** Zero proprietary source code reproduced; findings document architectural invariants, build-graph topology, header-boundary discipline, and maintainability lessons only.

## 1. Exact Verified File Paths & Craftsmanship / Maintainability Practices

### 1.1 Root Topology & Lifecycle Hygiene
- **`nt5src-master/Source/XPSP1/NT/dirs` (22 lines)** & **`published/dirs` (9 lines):**
  - Root `dirs` orders 18 top-level depots (`Published`, `QFE`, `Base`, `Windows`, `Admin`, `DS`, `Shell`, `InetCore`, `COM`, `Drivers`, `Net`, `SdkTools`, `MultiMedia`, `InetSrv`, `PrintScan`, `EndUser`, `loc`, `MergedComponents`), placing `Published` first so every cross-depot contract header is materialized before downstream compilation begins.
  - Directory manifests contain pure traversal topology—zero compiler flags or shell commands—enforcing a strict dichotomy between container nodes (`dirs`) and buildable leaf nodes (`sources` + stub `makefile`).
- **`nt5src-master/Source/XPSP1/NT/makefil0` (87 lines):**
  - Centralizes reproducible build-metadata stamping (`set_builddate`, `set_buildnum` via `updtnum.pl` / `genbldno.pl`), symbol-store compression (`symbols`, `symbols.pri`), binary-tree ACL enforcement (`razacl`), clean-tree hygiene (`scorch_source` purging untracked writable files via `scorch.pl`), and controlled public-contract rollback (`revert_public`, `DelPub`).

### 1.2 Declarative Leaf Manifests & Centralized Build Engine
- **`nt5src-master/Source/XPSP1/NT/base/ntos/ke/up/makefile` (6 lines):**
  - Every leaf `makefile` is an immutable one-directive indirection into the central engine (`makefile.def`), accompanied by an explicit warning forbidding local edits; this eliminates build-recipe drift across 13,392 targets.
- **`nt5src-master/Source/XPSP1/NT/base/ntos/ke/sources.inc` (46 lines)**, **`base/ntos/ke/up/sources` (12 lines)**, **`base/ntos/mm/sources.inc` (76 lines)**, & **`base/ntos/ntoskrnl.inc` (12 lines):**
  - Shared `sources.inc` manifests declare `MAJORCOMP`/`MINORCOMP`, `TARGETNAME`, `TARGETTYPE`, minimal scoped `INCLUDES`, precompiled header inputs, and strict warning floors (`/W4 /WX` in `mm/sources.inc`).
  - Thin variant leaf `sources` files (`up/`, `mp/`, `pae/`, `paemp/`) compose `ntoskrnl.inc` + `..\sources.inc` and declare only variant-specific overrides or contract exports (`PASS0_PUBLISH`).
- **`nt5src-master/Source/XPSP1/NT/tools/makefile.def` (4,532 lines)** & **`tools/makefile.plt` (516 lines):**
  - Implements a deterministic **3-Pass Build Model**: Pass 0 (`PASS0_PUBLISH`) generates and publishes headers/IDL outputs; Pass 1 (`PASS1_PUBLISH`) compiles objects and publishes `.lib` archives; Pass 2 (`BINARY_PUBLISH`) links executables/DLLs and performs binary placement.
  - Dynamically constructs `NTINCLUDES` by `TARGETTYPE` and `DRIVERTYPE` (e.g., WDM drivers only receive `WDM_INC_PATH`, preventing accidental coupling to full DDK/IFS internals) and provides `NO_PRIVATE_INC` to block internal header leakage.

### 1.3 `published/` vs `public/` Contract Separation & Anti-Drift Auditing
- **`nt5src-master/Source/XPSP1/NT/published/sdk/inc/sources` (316 lines)** & **`published/ddk/inc/sources` (38 lines):**
  - `published/` holds author-edited contract inputs (`sdk`, `ddk`, `oak`, `genxwin`, `genxddk`). Leaf `NOTARGET` manifests use explicit `PASS0_PUBLISH` mappings (including multi-destination fan-out for shared IOCTL headers published to both SDK and DDK trees) to populate `public/`.
- **`nt5src-master/Source/XPSP1/NT/published/genxwin/sources`** & **`published/genxwin/makefile.inc`:**
  - Enforces a phase barrier (`SYNCHRONIZE_DRAIN=1`) so base SDK/DDK/OAK headers complete before header generation runs.
  - Uses single-source `.w` templates processed by a header splitter (`hsplit`) and wide/ANSI macro generator (`wcshdr`) to emit paired public (`*.h` → `SDK_INC_PATH`) and private (`*p.h` → `WINDOWS_INC_PATH`) headers from one authoritative definition.
- **`nt5src-master/Source/XPSP1/NT/tools/edit_public.cmd` (101 lines):**
  - Consumes `publish.log` to check out only formally published outputs in source control and scans `public/` for any writable file not registered in the publish changelist, failing with an explicit error if a developer drops or edits a header directly in `public/`.

| Contract Tier (`public/` subdir) | File Count | Audience & Access Discipline |
| :--- | ---: | :--- |
| `public/sdk` | 3,224 | External user-mode API/ABI surface (`SDK_INC_PATH`, `SDK_LIB_PATH`). |
| `public/internal/<16 depots>` | 1,379 | Cross-depot private contracts (`base`, `ds`, `windows`, `shell`, `net`, etc.), opt-in per depot. |
| `public/ddk` / `halkit` / `oak` / `processorkit` / `ifskit` | 396 | Kernel/driver/HAL/OEM/filesystem kit surfaces, gated by `TARGETTYPE`/`DRIVERTYPE`. |

## 2. Why This Kept a 302,535-File OS Tree Buildable & Clean Across 20+ Teams

1. **Zero Relative-Path Cross-Depot Coupling:** Subsystems cannot reach across depot boundaries with `#include "../../../other/priv.h"`. Every cross-team dependency must cross an explicit `PASS0_PUBLISH` contract into `public/sdk`, `public/ddk`, or `public/internal/<depot>`, making every ABI edge reviewable and diff-visible.
2. **Race-Free Parallelism at Scale:** Decoupling Pass 0 (headers), Pass 1 (compile + static/import libs), and Pass 2 (link) breaks circular build dependencies across 20+ depots, while `SYNCHRONIZE_DRAIN=1` restricts serialization strictly to explicit phase boundaries.
3. **Single-Point Toolchain & Security-Flag Governance:** Updating compiler hardening, warning levels, or architecture flags across 13,139 targets requires modifying only `tools/makefile.def` / `tools/makefile.plt`—zero per-component Makefile sprawl.
4. **Elimination of Public/Private Struct Drift:** Generating paired public (`*.h`) and private (`*p.h`) headers from one `.w` source guarantees ABI layout parity between external consumers and internal subsystems.
5. **Read-Only, Log-Audited Contract Drop Zone:** Treating `public/` as a generated artifact verified by `edit_public.cmd` prevents ad-hoc hotfixes in published headers from silently diverging from `published/` sources.

## 3. Concrete Clean-Room Takeaway (N85) for KiraOS `v0.1.0-alpha`

KiraOS currently stores **338 `src/*.c`** and **328 `include/*.h`** files in two flat directories; root `Makefile` lists 50–100 `.c` files inline per binary (`kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`), compiles every target with a single global `-Iinclude`, and recompiles shared modules (`kira_crypto.c`, `kira_kabi612.c`, `kira_net_iso.c`, `kira_visitrim.c`, `kira_ipc.c`) redundantly across multiple binaries. Adopting NT 5's `N85` discipline clean-room yields five high-leverage improvements:

1. **Tiered Header Contract Boundaries (`include/public/` vs `include/internal/<daemon>/`):**
   - Separate frozen cross-daemon ABI headers (`include/public/abi/`: IPC wire structs, `kabi612`, `crypto`/`ed25519`, `net_iso`, `portal_fd`) from per-daemon private headers (`include/internal/{init,run,pkg,ai,compositor,ctl}/`).
   - Replace global `-Iinclude` with per-daemon `-Ibuild/pub/include -Iinclude/internal/<self>` so any cross-daemon private header leak fails immediately at compile time (`NO_PRIVATE_INC` invariant).
2. **Declarative Subsystem Manifests (`mk/<daemon>.mk`) + Centralized `mk/rules.mk`:**
   - Move inline `.c` lists out of root `Makefile` into thin declarative manifests (`SUBSYS_NAME`, `SUBSYS_SRCS`, `SUBSYS_PUB_HDRS`, `SUBSYS_LIBS`, `SUBSYS_EXTRA_CFLAGS`) consumed by one shared `mk/rules.mk` owning `-std=c11 -O2 -Wall -Wextra -Werror`, `-fcf-protection=full`, and `-Wl,-z,now`.
3. **3-Pass Build Pipeline (`pass0-pub` → `pass1-lib` → `pass2-bin`):**
   - **Pass 0:** Stage declared public headers into `build/pub/include/` (read-only `chmod 0444`) and verify zero `#include` references to `include/internal/`.
   - **Pass 1:** Build shared modules once into static contract libraries (`build/lib/libkira_crypto.a`, `libkira_ipc.a`, `libkira_kabi.a`, `libkira_net.a`), eliminating 5× redundant recompilation of `kira_crypto.c` and guaranteeing identical ABI codegen.
   - **Pass 2:** Link all 6 daemons concurrently against staged `.a` libraries for faster `make -j` incremental QA/bench cycles.
4. **Automated ABI Publication Gate (`scripts/check_abi_publish.sh`):**
   - Mirror `edit_public.cmd` in CI/SecGate: assert every file in `include/public/` is registered in a `PUB_HEADERS` manifest, passes standalone C11 self-containment (`gcc -fsyntax-only -std=c11 -Werror`), and introduces no unapproved ABI struct-size drift.
5. **Deterministic Clean-Tree Target (`make scorch`):**
   - Add a `make scorch` target (modeled on `makefil0`'s `scorch_source`) to detect and purge untracked writable build artifacts outside `build/`, keeping binary-size budgets and release packaging strictly reproducible.

### 3.1 Clean-Room Mapping Summary (NT 5 Invariant → KiraOS `v0.1.0-alpha` Target)

| NT 5 Architectural Invariant | KiraOS `v0.1.0-alpha` Clean-Room Adoption (`N85`) | Verification / Gate |
| :--- | :--- | :--- |
| Root `dirs` topological ordering (`Published` first) | `Makefile` phony DAG: `pass0-pub` → `pass1-lib` → `pass2-bin` | `make -j` clean build |
| Immutable 6-line leaf `makefile` → `tools/makefile.def` | Thin `mk/<daemon>.mk` manifests + single `mk/rules.mk` engine | Zero duplicated `CFLAGS` |
| `sources.inc` + variant leaf `sources` composition | Shared `mk/common.mk` + per-arch/profile overlays (`pgo`, `asan`) | Diff-clean manifest audit |
| `published/` → `PASS0_PUBLISH` → read-only `public/` | `include/public/abi/` staged `0444` into `build/pub/include/` | `scripts/check_abi_publish.sh` |
| `NTINCLUDES` per `TARGETTYPE` + `NO_PRIVATE_INC` | Per-daemon `-Ibuild/pub/include -Iinclude/internal/<self>` | Compile-time isolation |
| `hsplit` single-source public/private header split | Optional `/* @public */` / `/* @private */` generator or paired ABI headers | `gcc -fsyntax-only -Werror` |
| `PASS1_PUBLISH` static/import library staging | `build/lib/libkira_{crypto,ipc,kabi,net}.a` built once per pass | Eliminates 5× recompile |
| `tools/edit_public.cmd` + `publish.log` audit | CI check failing on unregistered headers in `include/public/` | SecGate / QA check |
| `makefil0` `scorch_source` clean-tree reset | `make scorch` purging untracked writable files outside `build/` | Reproducible release check |

### 3.2 Recommended Rollout Order (Zero-Regression Migration)
1. **Phase 1 (Non-Breaking):** Introduce `mk/rules.mk`, `mk/*.mk`, and `pass1-lib` static archives (`libkira_crypto.a`, `libkira_ipc.a`, `libkira_kabi.a`, `libkira_net.a`) while keeping existing `-Iinclude` intact; confirm 410/410 QA and binary-size parity.
2. **Phase 2 (Contract Extraction):** Move cross-daemon headers (`kira_ipc.h`, `kira_crypto.h`, `kira_ed25519.h`, `kira_kabi612.h`, `kira_net_iso.h`, `kira_portal_fd.h`) into `include/public/abi/` and add `pass0-pub` staging + `scripts/check_abi_publish.sh`.
3. **Phase 3 (Hard Isolation):** Partition remaining private headers into `include/internal/<daemon>/`, drop global `-Iinclude`, and enforce per-daemon include paths plus `make scorch` in CI.


## N86

# Clean-Room Archive Research (N86): NT 5 Kernel Boot Staging & Core Runtime Discipline

- **Archive**: `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip`
- **Target**: `base/ntos/init/` (Phase 0/1 boot staging, `#pragma alloc_text(INIT, ...)`, `INITDATA` discard) and `base/ntos/rtl/` (counted `UNICODE_STRING`, `NTSTATUS` propagation, `PAGED_CODE()`, checked-build `ASSERT`).
- **Clean-Room Policy**: Strict architectural and engineering-discipline analysis only; zero proprietary code copied.

## 1. Verified Archive Paths & Craftsmanship Practices

Six real source files were verified via Python `zipfile` to extract structural, docblock, defensive-check, and memory-section conventions:

| Verified Archive Path | Lines | Section Directives (`alloc_text` / `data_seg`) | Defensive & Contract Markers |
| --- | ---: | --- | --- |
| `nt5src-master/Source/XPSP1/NT/base/ntos/init/init.c` | 3,117 | 7 `INIT` routines; `INITDATA`, `PAGEDATA` | 38 `NT_SUCCESS`, 51 `KeBugCheck*`, 11 `#if DBG`, 5 docblocks |
| `nt5src-master/Source/XPSP1/NT/base/ntos/init/bootvid.c` | 1,140 | 3 `INIT` routines; `INITDATA` | 4 `ASSERT*`, 2 `NT_SUCCESS`, 26 docblocks |
| `nt5src-master/Source/XPSP1/NT/base/ntos/rtl/string.c` | 843 | 3 `NONPAGE` + 7 `PAGE` routines | 7 `RTL_PAGED_CODE`, 25 `MaximumLength` refs, 12 docblocks |
| `nt5src-master/Source/XPSP1/NT/base/ntos/rtl/nls.c` | 3,147 | 32 `PAGE` routines | 27 `RTL_PAGED_CODE`, 37 `NTSTATUS`, 20 `NT_SUCCESS`, 4 `ASSERT`, 31 docblocks |
| `nt5src-master/Source/XPSP1/NT/base/ntos/rtl/assert.c` | 131 | Always-resident runtime trap | 2 `#if DBG \|\| RTL_ASSERT_ALWAYS_ENABLED` gates |
| `nt5src-master/Source/XPSP1/NT/base/ntos/rtl/error.c` | 253 | 6 `PAGE` routines | 6 `NTSTATUS` refs, 2 `#if DBG` unmapped-status traps |

### Observed Engineering & Maintainability Conventions
- **Uniform 3-Part Docblocks & Direction Macros**: Public routines (`12/12` in `string.c`, `31` in `nls.c`, `26` in `bootvid.c`) follow a rigid header (`Routine Description`, `Arguments`, `Return Value`) paired with explicit `IN`, `OUT`, and `OPTIONAL` parameter annotations (`27 IN`, `6 OUT`, `6 OPTIONAL` in `string.c`; `35 IN`, `3 OUT`, `2 OPTIONAL` in `init.c`). This makes pointer directionality, mutability, and nullability self-documenting at every call site.
- **Explicit Residency & Section Partitioning**: Functions are deliberately partitioned into `INIT` (discardable one-shot boot code), `PAGE` (pageable passive-level code), and `NONPAGE` (always-resident primitives such as `RtlInitString`, `RtlInitAnsiString`, and `RtlInitUnicodeString` callable at raised IRQL). Boot-only globals in `init.c` and `bootvid.c` are bracketed inside `#pragma data_seg("INITDATA")` / `#pragma data_seg()` pairs.
- **Fail-Fast Phase Diagnostics**: `init.c` avoids silent fallback during critical bring-up; 51 `KeBugCheck`/`KeBugCheckEx` sites encode the exact phase (`PHASE1_INITIALIZATION_FAILED`, `PROCESS1_INITIALIZATION_FAILED`, `INTERNAL_POWER_ERROR`) and numeric checkpoint step, turning boot regressions into immediate, deterministic root-cause signals.
- **Checked-Build Assertion Discipline**: `assert.c` isolates diagnostic printing, interactive break/ignore prompts, and context-dump hints inside `#if DBG || RTL_ASSERT_ALWAYS_ENABLED`. Release builds incur zero assertion overhead while checked builds enforce invariants continuously.
- **Centralized Boundary Error Translation**: `error.c` maps internal `NTSTATUS` codes to user-facing Win32 errors (`RtlNtStatusToDosError`), updates thread-local last status/error slots, and emits `#if DBG` diagnostics when an unmapped status falls back to `ERROR_MR_MID_NOT_FOUND`—preventing silent error-code drift across subsystems.

## 2. How Staging, `INIT` Discard & `Rtl*` Primitives Prevented Entire C Bug Classes

### A. Monotonic Phase 0 -> Phase 1 -> Phase 2 Boot DAG (`init.c`)
- **Phase 0 (`InitializationPhase = 0`)**: Runs non-preemptively with constrained memory/interrupts, initializing minimal substrates in strict dependency order: `HalInitSystem(0)`, `ExInitSystem`, `MmInitSystem(0)`, `ObInitSystem`, `SeInitSystem`, `PsInitSystem(0)`, and `PpInitSystem`.
- **Phase 1 (`InitializationPhase = 1`)**: Executes inside a dedicated system thread (`Phase1Initialization`) where blocking I/O, scheduling, and paged allocations are legal: `HalInitSystem(1)`, `PoInitSystem(0)`, `ObInitSystem`, `ExInitSystem`, `KeInitSystem`, `KdInitSystem`, `SeInitSystem`, `MmInitSystem(1)`, `PpInitSystem`, `LpcInitSystem`, `IoInitSystem`, `PoInitSystem(1)`, and `PsInitSystem(1)` (launching user-mode bootstrap).
- **Phase 2 (`InitializationPhase += 1`) & Memory Reclamation**: `MmInitSystem(2, LoaderBlock)` enables executive paging and reclaims discardable `INIT`/`INITDATA` sections, `MmFreeLoaderBlock(LoaderBlock)` releases boot descriptors, and the init thread transitions permanently into `MmZeroPageThread()`.
- **Bug Classes Eliminated**:
  1. *Circular init deadlocks & early page-fault panics*: Strict phase boundaries guarantee no subsystem invokes scheduling, IPC, or I/O before its prerequisites exist.
  2. *Permanent boot-code RAM bloat & stale-init calls*: Discarding `INIT`/`INITDATA` frees boot footprint permanently and turns accidental post-boot calls into immediate faults rather than silent state corruption.

### B. Counted Strings, `NTSTATUS` & `PAGED_CODE()` (`string.c`, `nls.c`, `error.c`)
- **Counted Buffers (`Length`, `MaximumLength`, `Buffer`)**: `string.c` (`25` `MaximumLength` references) and `nls.c` validate capacity before every copy, append, or transcode, returning explicit typed errors (`STATUS_BUFFER_TOO_SMALL`, `STATUS_BUFFER_OVERFLOW`, `STATUS_NAME_TOO_LONG`, `STATUS_NO_MEMORY`, `STATUS_UNMAPPABLE_CHARACTER`).
- **Alignment & Even-Byte Invariants**: `nls.c` asserts even byte lengths (`ASSERT((n1 & 1) == 0)`) and 2-byte pointer alignment for UTF-16 buffers in checked builds, catching corrupted lengths and unaligned accesses before they propagate.
- **IRQL Residency Contracts (`RTL_PAGED_CODE()`)**: Placed at the top of `PAGE`-section routines (`7` in `string.c`, `27` in `nls.c`), verifying passive execution level in checked builds even when a page happens to remain resident in RAM during testing.
- **Bug Classes Eliminated**:
  1. *Buffer overflows & `NUL`-termination bugs*: Length-bounded slices remove unbounded `strcpy`/`strcat`/`strlen` scans and off-by-one truncation.
  2. *Ignored or conflated errors*: Uniform `NTSTATUS` + `NT_SUCCESS()` eliminates mixed `0`/`-1`/`NULL`/`errno` conventions across module boundaries.
  3. *Latent high-IRQL page faults*: Runtime residency assertions surface lock-context violations deterministically under QA stress.

## 3. Clean-Room Architectural Takeaway (`N86`) for KiraOS v0.1.0-alpha

Adopt four concrete, zero-bloat C11 conventions across `kira-init` and the core KiraOS C11 runtime (`libkira`) without borrowing any NT code:

| NT 5 Discipline | KiraOS v0.1.0-alpha Clean-Room Adoption (`kira-init` & Core C11 Runtime) | Verification Gate |
| --- | --- | --- |
| Monotonic `InitializationPhase` (`0 -> 1 -> 2`) | Define `enum kira_boot_phase { KIRA_PHASE_0_EARLY, KIRA_PHASE_1_SERVICES, KIRA_PHASE_2_STEADY }` in `kira-init` with numbered fatal-panic stage IDs per DAG edge (mounts -> SecGate/IPC -> compositor/audio -> session). | Unit + QEMU boot smoke test asserting monotonic phase transitions |
| `#pragma alloc_text(INIT)` + `INITDATA` discard | Tag one-shot boot parsers and early DAG setup in `kira-init` with `KIRA_INIT_TEXT` (`section(".text.kira_init"), cold`) and `KIRA_INIT_DATA`; reclaim boot arenas via `madvise(..., MADV_DONTNEED)` / `munmap` upon entering Phase 2 to protect KiraOS's tight initramfs/RAM budget. | RSS/memory-headroom check post-Phase 1 in benchmark suite |
| Counted `UNICODE_STRING` + `NTSTATUS` | Standardize core C11 daemons on a 16-byte counted UTF-8 slice `kira_str_t { uint32_t len, cap; char *ptr; }`, `KIRA_IN`/`KIRA_OUT`/`KIRA_OPT` signature macros, and `[[nodiscard]] enum kira_status` (`KIRA_OK`, `KIRA_ERR_BUF_TOO_SMALL`, `KIRA_ERR_NOMEM`, `KIRA_ERR_INVAL`) with a single boundary errno translator. | Static lint banning `strcpy`/`strcat`/`sprintf`; SecGate fuzzing on boundary lengths |
| `RTL_PAGED_CODE()` + checked-build `ASSERT` | Add `KIRA_ASSERT(expr)` and `KIRA_ASSERT_CONTEXT(mask)` (forbidding blocking I/O or `malloc` inside signal handlers, RT audio callbacks, or spinlock-held paths), active under `KIRA_DEBUG=1` QA/SecGate builds and compiled out in release builds. | Checked-build QA & SecGate matrix runs with `KIRA_DEBUG=1` enabled |

### Implementation Priority for `kira-init` & Core Runtime
1. **Immediate (`kira-init`)**: Formalize the 3-phase enum, stage-coded panic macro, and dedicated boot arena reclamation before steady-state supervision.
2. **Core C11 Runtime (`libkira`)**: Introduce `kira_str_t` + `kira_status_t` + 3-part docblock contract (`Description / Arguments / Return`) for all new and refactored daemon helpers.
3. **QA & SecGate**: Run checked-build context assertions (`KIRA_ASSERT_CONTEXT`) in CI so lock/signal-context bugs fail fast before release images are packed.


## N87

# Clean-Room Archive Research (N87): NT 5 LPC & COM Transport-vs-Dispatch Separation

**Target Archive**: `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip`  
**Scope**: `base/ntos/lpc/` (port lifecycle, inline framing vs. section views, disconnect teardown) and `com/` (`ole32/com/dcomrem/` channel/dispatch separation)  
**Clean-Room Compliance**: Strict architectural analysis only; zero proprietary code copied or derived.

---

## 1. Verified Archive Paths & Craftsmanship / Maintainability Practices

Six archive files were verified directly via Python `zipfile`:
1. `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/lpcp.h` (339 lines) — private LPC mutex wrapper, zone allocators, compile-time tracing macros, and thread/port binding helpers.
2. `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/lpcconn.c` (1,263 lines) — connection handshake (`NtConnectPort` / `NtSecureConnectPort`), server token verification, and bidirectional section-view mapping.
3. `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/lpcsend.c` (2,078 lines) — datagram (`NtRequestPort`) and synchronous request/reply/callback (`NtRequestWaitReplyPort`) framing, bounds checks, and data-info validation.
4. `nt5src-master/Source/XPSP1/NT/base/ntos/lpc/lpcclose.c` (413 lines) — handle-close callback (`LpcpClosePort`), final object deletion (`LpcpDeletePort`), and exiting-thread rundown (`LpcExitThread`).
5. `nt5src-master/Source/XPSP1/NT/com/ole32/com/dcomrem/channelb.hxx` (528 lines) — `IRpcChannelBuffer` / `IInternalChannelBuffer` buffer-channel interface and state-indexed reference-count contracts.
6. `nt5src-master/Source/XPSP1/NT/com/ole32/com/dcomrem/chancont.cxx` (946 lines) — apartment switching, modal-loop waits, and strict lock-absence assertions across transport/dispatch boundaries.

### Concrete Craftsmanship & Maintainability Practices Observed
- **Owner-Tracked Mutex Wrappers**: `lpcp.h` wraps the global fast mutex with an explicit owning-thread field and asserts non-self-ownership on acquire and exact self-ownership on release, catching recursive self-deadlocks immediately in checked builds.
- **Caller-Declared Lock Contracts**: Zone-free helpers that may drop and reacquire the global LPC mutex require explicit caller flags (`OWNED` / `RELEASE_ON_RETURN`), eliminating silent lock-state drift across multi-branch error paths.
- **Boundary Lock-Absence Assertions**: `chancont.cxx` enforces lock-not-held assertions at entry and exit of every apartment switch, modal wait, and transmit helper (covering both global COM and event-cache locks) so blocking IPC never runs under dispatch locks.
- **State-Indexed Reference-Count Contracts**: `channelb.hxx` documents exact reference-count formulas per lifecycle phase (disconnected, pending call, connected proxy) and distinguishes non-counted weak back-pointers from counted peer pointers.
- **Defense-in-Depth User-Buffer Probing**: `lpcsend.c` probes user buffers and verifies header-size monotonicity, per-port `MaxMessageLength`, and pointer-arithmetic wrap-around on variable-length scatter/gather descriptor arrays before touching kernel zone buffers.
- **Pageable Code & Zero-Cost Tracing**: Kernel LPC entry points declare pageable sections (`#pragma alloc_text(PAGE, ...)`) and compile trace macros down to no-ops in release builds while preserving runtime-toggleable tracing in debug builds.

---

## 2. Key IPC Invariants

### Short Inline Messages vs. Zero-Copy Section Views
- **Fixed-Cap Inline Hot Path**: Short control and RPC frames travel inline in fixed-size, cache-aligned kernel zone slots sized to the negotiated port maximum, avoiding page-table churn and heap fragmentation on high-frequency small calls.
- **Connection-Time Zero-Copy Section Views**: During `NtSecureConnectPort` (`lpcconn.c`), a client can attach a shared section (`ClientView`) and request a reciprocal server view (`ServerView`). The kernel maps the section into the client's address space and pins `MappingProcess` with an explicit object reference so bulk payloads bypass kernel copies; subsequent frames carry only compact offsets/lengths or `DataInfo` descriptors.
- **Framing & Overflow Guards**: Every send path validates `DataLength + header <= TotalLength`, `TotalLength <= Port->MaxMessageLength`, and non-wrapping descriptor-table bounds before allocating or copying.

### Port Lifecycle, Reference Counting & Teardown Ordering
- **Handle-Close vs. Object-Delete Separation**: `LpcpClosePort` reacts when the final handle closes, whereas `LpcpDeletePort` runs only when the final kernel reference drops—preventing use-after-free while in-flight replies or threads still reference the port.
- **Deterministic Teardown Sequence (`lpcclose.c`)**:
  1. Unlink any waiting client thread under the global LPC lock, release the lock, then dereference the thread object (never run final destructors while holding the global IPC mutex).
  2. For a closing client communication port, emit a synthetic `LPC_PORT_CLOSED` datagram to the peer *before* severing the connection so servers observe clean disconnect semantics.
  3. Sever peer linkage and drain/destroy the port's receive queue.
  4. Unmap both `ClientSectionBase` and `ServerSectionBase` views in `Port->MappingProcess`, then drop the extra `MappingProcess` reference acquired at map time.
  5. Drain chained data-info messages in a lock-recheck loop (tolerant of lock drops inside zone-free), then dereference `ConnectionPort` and `ServerProcess` *outside* the global lock.
- **Abrupt Thread-Exit Rundown**: `LpcExitThread` sweeps any pending reply attached to a terminating thread under the global lock, dereferences any replied-to peer thread, and returns the message to the zone so dying threads cannot leak slots or wedge peers.

### Transport-vs-Dispatch Separation (`com/`)
- **Buffer-Channel Isolation**: `channelb.hxx` decouples wire transport (`GetBuffer` / `SendReceive` / `FreeBuffer` over RPC/LPC) from object/method dispatch (`IRpcStubBuffer`, context invocation, and apartment marshaling).
- **Zero-Lock-Across-Blocking Discipline**: `chancont.cxx` add-refs the call object prior to dispatch, drops all registry/cache locks before entering modal waits or transport I/O, and re-asserts lock absence on return—preventing reentrancy deadlocks during synchronous or canceled calls.

---

## 3. Clean-Room Architectural Takeaway (`N87`) for KiraOS `v0.1.0-alpha` (`AF_UNIX` / `memfd` IPC)

| NT 5 Architectural Principle | Verified Source | KiraOS `v0.1.0-alpha` Clean-Room Application (`AF_UNIX` / `memfd`) |
| :--- | :--- | :--- |
| Inline zone slots vs. mapped section views | `lpcconn.c`, `lpcsend.c` | Cap `AF_UNIX` (`SOCK_SEQPACKET`) inline frames (e.g., `<= 4 KiB` slab pool); exchange sealed `memfd` descriptors once at connect via `SCM_RIGHTS` for zero-copy bulk windows. |
| Owner-tracked mutex + explicit lock flags | `lpcp.h` | Wrap daemon IPC mutexes in a debug owner-TID struct; require explicit lock-ownership flags on teardown helpers that drop/reacquire locks. |
| 5-stage disconnect + thread rundown | `lpcclose.c` | On `EPOLLHUP`, emit `KIRA_IPC_PEER_CLOSED`, drain pending replies, `munmap`/`close` `memfd` views, deref sessions outside the registry lock, and sweep exiting worker threads. |
| Transport/dispatch split + lock-free waits | `channelb.hxx`, `chancont.cxx` | Keep `AF_UNIX`/`memfd` buffer transport (`get_buf`/`send_recv`/`free_buf`) agnostic of service/compositor dispatch; refcount requests and assert no dispatch locks held before `poll`/`recvmsg`/`sendmsg`. |

### Concrete Implementation Rules for KiraOS Daemons
1. **Strict Envelope Validation**: Reject any `SOCK_SEQPACKET` frame where `hdr_len + payload_len > total_len`, `total_len > session_max_msg`, or scatter/gather `memfd` offset/length wraps `UINT64_MAX` or exceeds the sealed `memfd` size.
2. **Pre-Mapped Bulk Windows**: Map client/server `memfd` rings once during session handshake and track the owning peer refcount until `munmap` completes during final session delete—never `mmap`/`munmap` per RPC call.
3. **Destructor-Outside-Lock Rule**: Never invoke `munmap`, `close`, or final peer-object free callbacks while holding the daemon's port/session registry mutex; unlink under lock, release lock, then reclaim.
4. **Deadlock-Free Reentrancy**: Place `KIRA_ASSERT_LOCK_NOT_HELD(g_dispatch_lock)` at every transport wait boundary so compositor, shell, and service daemons remain immune to lock-inversion deadlocks under nested calls or abrupt client crashes.


## N88

# Clean-Room Archive Research — N88: NT 5 Terminal Services (`termsrv/`)

- **Archive:** `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip`
- **Target:** `nt5src-master/Source/XPSP1/NT/termsrv/` (multi-session isolation, per-session namespaces, virtual-channel muxing, protocol-stack layering)
- **Compliance:** Strict clean-room architectural study; zero proprietary code copied.

## 1. Verified Archive Paths & Craftsmanship / Maintainability Practices

| Verified Archive Path | Lines | Subsystem Role |
| :--- | ---: | :--- |
| `nt5src-master/Source/XPSP1/NT/termsrv/winsta/server/winsta.c` | 9,979 | Session (WinStation) control plane: lifecycle queues, console/remote parity, SMSS/CSRSS spawn & teardown. |
| `nt5src-master/Source/XPSP1/NT/termsrv/winsta/server/wsxmgr.c` | 530 | Protocol-extension registry (`WSEXTENSION`): dynamic `GetProcAddress` vtable dispatch decoupling protocol policy from session core. |
| `nt5src-master/Source/XPSP1/NT/termsrv/drivers/termdd/stack.c` | 3,306 | Kernel stack manager: dynamic push/pop of modular stack drivers (transport, protocol, display/input) and atomic reconnect migration. |
| `nt5src-master/Source/XPSP1/NT/termsrv/drivers/termdd/channel.c` | 2,379 | Unified kernel channel multiplexer (`Channel_Keyboard`..`Channel_Virtual`): IRP queues, refcounting, virtual-channel name-to-class binding. |
| `nt5src-master/Source/XPSP1/NT/termsrv/drivers/termdd/virtual.c` | 182 | Thin virtual-channel IOCTL shim: fail-closed unbound guard and typed `SD_IOCTL` forwarding down the active stack. |
| `nt5src-master/Source/XPSP1/NT/termsrv/tsappcmp/objrules.c` | 361 | Table-driven per-session vs. `Global\` kernel object namespace compatibility rules (exact + wildcard matching per object class). |

### Anti-Spaghetti Retrofit Patterns
- **Console-as-Session Symmetry (`winsta.c`):** Physical console (`L"Console"`, `LogonId == 0`) boots through the exact same `WinStationCreateWorker` -> `IcaOpen` -> `SmStartCsr` pipeline as remote sessions. Only a minimal set of hardware-bound gates (console audio event, Personal TS fast-user-switching) inspect `LogonId == 0`, eliminating `if (is_remote)` sprawl across desktop subsystems.
- **Vtable Extension Boundary (`wsxmgr.c`):** Protocol-specific hooks (client data, licensing, virtual-channel security, broken-connection teardown, stack IOCTLs, autoreconnect) sit behind one `WSEXTENSION` function-pointer table loaded once per DLL and cached under `WsxListLock`. Adding RDP, ICA, or future wire protocols requires zero `switch (protocol)` edits in `winsta.c`.
- **Dynamic Composable Driver Stacks (`stack.c`):** Transport (`TD`), framing/encryption/compression (`PD`), and display/input (`WD`) drivers are pushed/popped onto an `ICA_STACK` via `_IcaPushStack` / `_IcaPopStack` and invoked uniformly via `IcaCallNextDriver`. Every upper desktop subsystem writes to one kernel channel interface regardless of whether the lower stack is local console, TCP/RDP, or shadow.
- **Strict Lock Hierarchy & Refcounted Blocking (`stack.c`):** Cross-session stack migration acquires locks in a fixed total order (`KeEnterCriticalRegion` -> `ExAcquireResourceExclusiveLite(IcaReconnectResource)` -> `pOldConnect` -> `pNewConnect` -> `pStack`), preventing AB-BA deadlocks when two connections are held simultaneously. Stack and driver-link objects (`pSdLink`) are reference-counted and drop locks before blocking (`IcaSleep`, `IcaFlowControlWait`).
- **Declarative Namespace Compatibility Tables (`objrules.c`):** Legacy apps requiring cross-session kernel synchronization are governed by a static `RuleInitTab[]` across 4 object classes (Semaphores, Mutexes, Sections, Events) with cached per-app/per-DLL exact and wildcard rules (`Global\` prefixing), keeping compatibility logic completely out of kernel object-manager hot paths.

## 2. Multi-Session Isolation Invariants & Virtual-Channel Muxing

### Session vs. Transport Decoupling
- **Persistent Session (`PICA_CONNECTION`):** Owns the session's channel table (`Channel_Keyboard`, `Channel_Mouse`, `Channel_Video`, `Channel_Beep`, `Channel_Command`, `Channel_Virtual`) and virtual-channel binding list (`VcBindHead`). Survives transport disconnects intact.
- **Attachable Transport (`PICA_STACK`):** Classified into four explicit roles (`Stack_Console`, `Stack_Primary`, `Stack_Shadow`, `Stack_Passthru`). Non-primary/non-console stacks start with `fIoDisabled` until explicitly enabled, preventing shadow/passthru attachments from corrupting primary I/O.
- **Async Subsystem Lifecycle (`winsta.c`):** Session creation/reset/disconnect are dispatched via work queues (`QueueWinStationCreate`, `QueueWinStationReset`, `QueueWinStationDisconnect`) delegating Win32 subsystem instantiation/teardown to SMSS (`SmStartCsr` / `SmStopCsr`) so a wedged session never stalls the global listener.

### Atomic Reconnect & Virtual-Channel Rebinding (`stack.c`, `channel.c`, `virtual.c`)
1. **Atomic Stack Migration (`_ReconnectStack`):** Only permitted on `Stack_Primary`. Under `IcaReconnectResource`, the kernel disables passthru if active, unbinds virtual channels on `pOldConnect`, detaches `pOldConnect->VcBindHead`, unlinks `pStack` from `pOldConnect->StackHead`, releases `pOldConnect`, splices `VcBindHead` onto `pNewConnect`, rebinds all virtual channels (`IcaRebindVirtualChannels`), and links `pStack` into `pNewConnect->StackHead`. Desktop apps retain open channel handles seamlessly across disconnects/reconnects.
2. **Late Name-to-Slot Virtual-Channel Binding (`channel.c`):** User-mode daemons open `Channel_Virtual` handles by ASCII name independent of transport state. On stack attach, `channel.c` queries `SD_VCBIND[VIRTUAL_MAXIMUM]` from the protocol driver, registers each `(VirtualName -> VirtualClass, Flags)` tuple in `VcBindHead` (`_IcaRegisterVcBind`), and binds matching open channels (`_IcaBindChannel`).
3. **Fail-Closed Unbound Guard (`virtual.c`):** Every virtual-channel IOCTL (except `IOCTL_ICA_VIRTUAL_BOUND` and cancel/flush) checks `pChannel->VirtualClass != UNBOUND_CHANNEL` and immediately returns `STATUS_INVALID_DEVICE_REQUEST` if unbound, preventing stale or cross-session packet injection during disconnect/rebind windows.
4. **Per-Session Object Isolation (`objrules.c`):** Named kernel objects default to the caller's per-session directory; only allowlisted rules promote an object to `Global\`, enforcing strict session isolation by default.

## 3. Clean-Room Architectural Takeaway (`N88`) for KiraOS `v0.1.0-alpha`

For KiraOS multi-seat and remote Wayland sessions (`kira-sessiond`, `kira-compositor`, `kira-inputd`, `kira-portald`):

| NT 5 `termsrv/` Invariant | KiraOS `v0.1.0-alpha` Clean-Room Design (`N88`) |
| :--- | :--- |
| Console-as-Session symmetry (`LogonId == 0`) | Treat local DRM/KMS Seat 0 and remote Wayland/RDP seats as identical `kira_session_t` instances behind a `kira_display_stack_ops_t` vtable; zero `if (is_remote)` branches in the compositor scene graph or Shell UI. |
| Decoupled `ICA_CONNECTION` vs. `ICA_STACK` | Separate persistent session state (`kira_session_t`: Wayland surface tree, client fds, per-session IPC namespace) from attachable I/O stacks (`STACK_CONSOLE`, `STACK_PRIMARY`, `STACK_SHADOW`). |
| Ordered-lock `_ReconnectStack` migration | Guard live seat/remote handoff with one global `session_migrate_mutex` acquired before per-session locks; rebind transport without restarting Wayland clients or invalidating DMA-BUF/GPU surfaces. |
| Late-bound `Channel_Virtual` + fail-closed guard | Implement `kira_vchan_mux` for clipboard, audio, USB/printer, and file-portal redirection with named capability-gated channels, fail-closed `VCHAN_UNBOUND` during disconnect, and automatic rebind on reconnect. |
| Per-session namespace + `objrules.c` allowlist | Isolate each session under `/run/kira/session-<id>/` (Wayland socket, PipeWire, portal bus, shm) by default; allow cross-session shared objects only via a declarative, capability-audited global allowlist table. |

### Concrete Verification Gates for KiraOS `N88`
- **No-Branch Compositor Audit:** Verify `kira-compositor` core scene/input paths dispatch exclusively through `kira_display_stack_ops_t` and `kira_vchan_mux` with zero transport-type conditionals.
- **Disconnect/Reconnect Fuzz Gate:** Detach and reattach `STACK_PRIMARY` under active clipboard/audio/input traffic; assert zero leaked fds, zero `VCHAN_UNBOUND` writes accepted, and zero AB-BA lock-order inversions.
- **Namespace Isolation Gate:** Confirm Session A cannot open Session B's Wayland socket, PipeWire node, or shm segments, and can access global system services only when explicitly listed in the allowlist table.


## N89

# Clean-Room Archive Research (N89): NT 5 Self-Hosted Diagnostics & Verification Tooling

- **Research ID**: `N89` (Wave 29 / KiraOS `v0.1.0-alpha` Clean-Room Architecture Series)
- **Archive Source**: `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip`
- **Archive Scope**: 302,535 total entries; `Source/XPSP1/NT/sdktools/` (6,925 entries across 240 subdirs) & `Source/XPSP1/NT/developer/` (6 files)
- **Compliance**: Strict clean-room architectural analysis — zero proprietary code reproduced.

---

## 1. Exact Verified Archive Paths & Engineering Craftsmanship

NT 5 treats diagnostic, fault-injection, debugger-extension, and release-integrity tooling as **first-class build targets inside the OS repository itself**, compiled against the exact same internal headers and `sources`/`makefile` build graph as the kernel and user-mode subsystems.

### A. Inspected Primary Files (Verified in Archive)

| Tool / Area | Verified Path (`nt5src-master/Source/XPSP1/NT/...`) | Lines | Core Engineering Craftsmanship |
| :--- | :--- | ---: | :--- |
| **Pool Tag Monitor** | `sdktools/perfmtr/poolmon.c` | 1,125 | Live kernel pool-tag telemetry via `NtQuerySystemInformation` (`SystemPoolTagInformation`, `SystemBasicInformation`, `SystemPerformanceInformation`); tracks Paged/NonPaged `Alloc`, `Free`, `Diff`, and `Bytes` deltas in real time. |
| **Global Flags CLI/UI** | `sdktools/gflags/gflags.cxx` | 2,281 | Tri-scope diagnostic switchboard: persistent registry (`-r`), live kernel runtime (`-k` via `NtSetSystemInformation(SystemFlagsInformation)`), and per-image IFEO (`-i`) plus integrated Page Heap (`../pageheap/pageheap.cxx`). |
| **Driver Verifier CLI** | `sdktools/verifier/cmdline.cpp` | 858 | Scriptable fault-injection & runtime-rule controller (`/driver`, `/adddriver`, `/removedriver`, `/log`) configuring kernel verifier policies without recompiling target drivers. |
| **Release Gate Checker** | `sdktools/checkrel/checkrel.c` | 1,604 | Pre-ship binary & release-tree verifier using `<imagehlp.h>` and `chkfile.chk` manifests to validate PE checksums and file integrity in 64 KiB buffered passes. |
| **Crash Triage Ext** | `sdktools/debuggers/exts/kextdll/bugcheck.cpp` | 2,191 | Implements `!analyzebugcheck`, correlating bugcheck codes (including `DRIVER_VERIFIER_DETECTED_VIOLATION` and `DRIVER_VERIFIER_IOMANAGER_VIOLATION`) directly against symbols and faulting frames. |
| **Debugger Flag Ext** | `sdktools/debuggers/exts/extsdll/gflagext.c` | 223 | Implements `!gflag` by including `<ntexapi.dbg>` — the **exact same header** included by `gflags.cxx` — guaranteeing zero bitmask drift between kernel, CLI, and debugger. |
| **Lock-Order Analyzer** | `base/tools/kdexts2/deadlock.c` | 1,295 | Implements `!deadlock`, walking Driver Verifier's runtime lock-hierarchy graph in kernel memory to surface cycle chains on live or post-mortem targets. |
| **Dev Harness Macros** | `developer/anvil.mak`, `developer/ntcue.pub` | 52 / 243 | Co-located developer build harness (`anvil.mak`/`anvil.inc`) and standardized command aliases (`ntcue.pub`, `ntremote.pub`) keeping daily build and remote-debug workflows uniform. |

### B. Co-Located `sdktools/` Taxonomy & Distributed `kdexts` Ownership
- **Core Diagnostic Families in `sdktools/`**:
  - **Debuggers & Post-Mortem**: `sdktools/debuggers/` (1,258 files: `exts/`, `ntsd64/`, `windbg/`, `minidump/`, `symsrv/`, `drwatson/`, `savedump/`).
  - **Runtime Telemetry**: `sdktools/perfmtr/` (`poolmon.c`, `pmon.c`, `memmon.c`, `lookmon.c`, `top.c`), `sdktools/trace/` (222), `sdktools/pdh/` (229), `sdktools/apimon/` (80), `sdktools/tlist/` (15), `sdktools/pstat/` (13).
  - **Verification & Negative Testing**: `sdktools/verifier/` (81), `sdktools/appverif/` (48), `sdktools/buggy/` (38 — intentional fault-triggering test driver/harness), `sdktools/checksym/` (43), `sdktools/checkrel/` (6).
- **Distributed Subsystem `kdexts` (282 files across 15+ subsystem trees)**:
  - Rather than centralizing kernel introspection in a separate tools team, NT 5 places `kdexts` beside each subsystem (`base/tools/kdexts2` [94 files], `base/fs/hsm/kdexts`, `base/ntos/wmi/kdexts`, `drivers/wdm/usb`, `net/tcpip/driver`, `net/rras/ndis`, `windows/core/ntgdi`, `windows/core/ntuser`, `inetsrv/iis/iisrearc`).
  - When a kernel structure or lock field changes, its sibling debugger extension builds in the same pass and breaks loudly at compile time instead of silently rotting.

---

## 2. How Self-Hosted Diagnostics Accelerated Root-Cause Debugging

1. **Zero-Drift Single-Header Contracts**:
   - Sharing `<ntexapi.dbg>` across the kernel, `sdktools/gflags/gflags.cxx`, and `sdktools/debuggers/exts/extsdll/gflagext.c` ensures that flag bit positions (`FLG_HEAP_PAGE_ALLOCS`, `FLG_USER_STACK_TRACE_DB`, `FLG_VALID_BITS`) never diverge between live toggles and post-mortem decoders.
2. **Closed-Loop Observe → Toggle → Fault-Inject → Triage Pipeline**:
   - **Observe (`poolmon.c`)**: Engineers identify monotonic `Diff`/`Bytes` growth on a 4-byte pool tag via `SystemPoolTagInformation` without attaching a debugger or halting the machine.
   - **Toggle (`gflags.cxx`)**: Without rebuilding, engineers flip Page Heap (`FLG_HEAP_PAGE_ALLOCS`) or user stack trace DB (`FLG_USER_STACK_TRACE_DB`) live (`-k`) or per-binary (`-i`), turning silent memory corruption into an immediate deterministic fault at the exact offending write.
   - **Fault-Inject (`verifier/cmdline.cpp`)**: Driver Verifier enforces IRQL rules, special pool guards, low-resource injection, and lock-order tracking on targeted modules, converting rare race conditions into deterministic violations.
   - **Automate Triage (`bugcheck.cpp`, `deadlock.c`)**: `!analyzebugcheck` and `!deadlock` encode institutional debugging heuristics in versioned C/C++ right beside the OS, collapsing hours of manual pool/stack inspection into a reproducible root-cause verdict.
3. **Versioned Pre-Ship Quality Gates (`checkrel.c`, `buggy/`, `checksym/`)**:
   - Treating negative test harnesses (`buggy`), symbol consistency checks (`checksym`), and release-tree checksum manifests (`checkrel` + `chkfile.chk`) as first-class OS source code guarantees that diagnostic coverage scales linearly with OS complexity.

---

## 3. Clean-Room Architectural Takeaway (`N89`) for KiraOS `v0.1.0-alpha`

Adopt NT 5's **in-tree, shared-schema, closed-loop diagnostic model** directly inside KiraOS `src/kira_doctor.c` (`kira-ctl doctor`) and `scripts/kira-qa-suite.sh`.

### A. `kira-ctl doctor` (`src/kira_doctor.c`) — Observe, Toggle & Triage
1. **Single-Header Diagnostic Registry (`include/kira_diag_defs.h`)**:
   - Define all 4-character subsystem allocation tags (`KIPC`, `KCMP`, `KSEC`, `KPKG`, `KDOC`), runtime diagnostic bitflags (`KIRA_DIAG_STRICT_IPC`, `KIRA_DIAG_ALLOC_GUARD`, `KIRA_DIAG_LOCK_ORDER`, `KIRA_DIAG_FAULT_INJECT`), and health-check IDs via one X-macro header included by daemons, `kira_doctor.c`, and crash parsers — zero schema drift by construction.
2. **Live Resource & Allocation Tag Snapshot (`kira-ctl doctor --tags`)**:
   - Clean-room counterpart to `poolmon`: expose per-tag `allocs`, `frees`, `diff`, `bytes`, and `peak_bytes` over a read-only telemetry endpoint (`/run/kira/diag.shm` or `kira-ipc` query) so `kira-ctl doctor` flags monotonic leak deltas in real time.
3. **Tri-Scope Runtime Diagnostic Switchboard (`kira-ctl doctor --flags`)**:
   - Clean-room counterpart to `gflags`: support (a) live runtime toggle via IPC/signal, (b) persistent `/etc/kira/diag.conf`, and (c) per-daemon scoped overrides (`--target <daemon>`) to activate guard-page allocators, strict IPC schema validation, or fault injection without recompiling.
4. **Deterministic Crash-Triage Engine (`kira-ctl doctor --triage <crash.json>`)**:
   - Clean-room counterpart to `!analyzebugcheck`: ingest structured crash bundles (faulting module, active `KIRA_DIAG_*` mask, lock-order trail, IPC ring watermark) and output a single classified root-cause bucket + actionable remediation step.

### B. `scripts/kira-qa-suite.sh` — In-Tree Release & Verification Gates
1. **Sibling Subsystem Diagnostic Probes (Distributed `kdexts` Pattern)**:
   - Require every core KiraOS subsystem (`ipc`, `sec`, `compositor`, `pkg`, `doctor`) to register a co-located diagnostic self-probe compiled against its internal headers and exercised by `kira-qa-suite.sh`, so ABI/struct drift breaks CI immediately.
2. **Pre-Ship Binary & Symbol Manifest Gate (`checkrel` Pattern)**:
   - Add a `kira-qa-suite.sh` verification stage that validates all `build/` binaries against a generated SHA-256 + ELF symbol/section manifest (`build/kira-release.chk`), blocking stale artifacts or stripped diagnostic symbols before release packaging.
3. **Bounded Fault-Injection & Leak-Delta Gate (`verifier` + `poolmon` Pattern)**:
   - Run a dedicated QA pass with `KIRA_DIAG_FAULT_INJECT` and `KIRA_DIAG_ALLOC_GUARD` enabled on critical daemons, asserting zero unhandled crashes and zero residual `allocs - frees` tag deltas after clean shutdown.


## N90

# Clean-Room Archive Research (N90): MS-DOS Code Evolution (v1.25 -> v2.0 -> v4.0)

- **Archive**: `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/MS-DOS-main.zip` (1,645 entries)
- **Scope**: `v1.25/source/` -> `v2.0/source/` -> `v4.0/src/DOS/` + `v4.0/src/INC/` + `v4.0/src/H/`
- **Methodology**: Strict clean-room structural inspection via Python `zipfile` (zero proprietary code copy-paste; architectural and source-maintenance analysis only).

## 1. Exact Verified Archive Paths & Source-Maintenance Evolution

### 1.1 Per-File Structural Inventory (13 Inspected Primary Files)

| Era | Verified Archive Path | Bytes | Lines | Key Verified Structural Metrics |
| :--- | :--- | ---: | ---: | :--- |
| v1.25 | `MS-DOS-main/v1.25/source/MSDOS.ASM` | 110,223 | 4,031 | Monolithic kernel; `0` macros, `0` `Procedure`, `0` `Uses:`; 25 `Inputs:` / 21 `Outputs:` |
| v1.25 | `MS-DOS-main/v1.25/source/STDDOS.ASM` | 627 | 23 | Thin build-switch wrapper with 1 `INCLUDE` (`MSDOS.ASM`) |
| v2.0 | `MS-DOS-main/v2.0/source/DOSMAC.ASM` | 6,656 | 312 | 23 structural macros (`Procedure`, `BREAK`, `invoke`, `transfer`, `entry`, `return`, `condret`, `I_NEED`) |
| v2.0 | `MS-DOS-main/v2.0/source/DOSSYM.ASM` | 42,112 | 904 | Centralized kernel symbol/struct monolith; includes `DOSMAC.ASM` |
| v2.0 | `MS-DOS-main/v2.0/source/ALLOC.ASM` | 11,648 | 371 | Modular allocator: 4 `Procedure` blocks, 3 includes (`DOSSEG`, `DOSSYM`, `DEVSYM`), 4/4 `Inputs`/`Outputs` |
| v2.0 | `MS-DOS-main/v2.0/source/DOSLINK` | 137 | 4 | Link manifest assembling ~20 object modules (`msdos`, `alloc`, `disk`, `fat`, `dir`, `xenix`, `xenix2`) |
| v4.0 | `MS-DOS-main/v4.0/src/INC/DOSMAC.INC` | 10,761 | 630 | 37 macros adding `EndProc`, `SaveReg`/`RestoreReg`, `EnterCrit`/`LeaveCrit`, `DOSAssume`, `Assert`, `errnz` |
| v4.0 | `MS-DOS-main/v4.0/src/INC/DOSSYM.INC` | 4,365 | 157 | Umbrella header fanning out to 22 single-domain `.INC` files (`arena`, `bpb`, `buffer`, `dpb`, `error`, `sf`, `syscall`) |
| v4.0 | `MS-DOS-main/v4.0/src/INC/CMACROS.INC` | 11,948 | 932 | 110 C-interop assembly macros (`parmB/W/D`, `localB`, `SAVE`, `mpush`/`mpop`, `smashes`) |
| v4.0 | `MS-DOS-main/v4.0/src/DOS/ALLOC.ASM` | 10,323 | 392 | Evolved allocator: 4 `Procedure`/`EndProc`, 4 `Input`/`Output`, 4 `Error Return`, 4 `Assembler Usage` |
| v4.0 | `MS-DOS-main/v4.0/src/DOS/FCBIO.ASM` | 31,202 | 1,185 | 9 `Procedure`/`EndProc`, 14 `Input`, 14 `Output`, 14 `Uses`, 10 `SaveReg`, 4 `Assert` |
| v4.0 | `MS-DOS-main/v4.0/src/DOS/BUF.ASM` | 25,039 | 982 | 18 `Procedure`/`EndProc`, 14 `Input`, 12 `Output`, 2 `SaveReg`, 3 `Assert` |
| v4.0 | `MS-DOS-main/v4.0/src/H/DOSCALLS.H` | 12,149 | 552 | C ABI header exposing 18 `struct` definitions and 133 `extern` prototypes |

### 1.2 Cross-Version Corpus Metrics

| Tree | Files | Total Lines | `Procedure` / `EndProc` | `BREAK` | `SaveReg` | `Assert` | `Inputs` / `Outputs` / `Uses` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `v1.25/source` (`.ASM`) | 7 | 13,587 | 0 / 0 | 0 | 0 | 0 | 26 / 22 / 0 |
| `v2.0/source` (`.ASM`) | 100 | 51,793 | 107 / 0 | 119 | 0 | 0 | 129 / 85 / 26 |
| `v4.0/src/DOS` (`.ASM`) | 83 | 34,039 | 293 / 288 | 254 | 135 | 93 | 310 / 254 / 76 |
| `v4.0/src/INC` (`.INC`) | 56 | 17,402 | 1 / 1 | 51 | 5 | 3 | 1 / 1 / 0 |

### 1.3 Four Pillars of MS-DOS Maintainability Across a Decade
1. **Register-Contract Comment Headers (`INPUT` / `OUTPUT` / `USES`)**:
   - In `v1.25/source/MSDOS.ASM`, callers had to read raw 8086 instructions to learn which registers were clobbered.
   - By `v4.0/src/DOS/`, routine headers evolved into a uniform, machine-scannable contract (`Function`, `Input`, `Output`, `Uses`/`Registers modified`, `Error Return`, `Assembler Usage`). `FCBIO.ASM` exemplifies full symmetry (14 `Input`, 14 `Output`, 14 `Uses`), turning untyped assembly into reviewable interfaces.
2. **Macro Libraries as Zero-Cost Structural Guardrails**:
   - `v2.0/source/DOSMAC.ASM` introduced `Procedure`, `invoke`, `transfer`, `entry`, `return`, `condret`, and `BREAK` to impose procedural structure without call-frame bloat.
   - `v4.0/src/INC/DOSMAC.INC` matured this into compile-time safety: paired `Procedure`/`EndProc` (293/288 in `v4.0/src/DOS/`), balanced `SaveReg`/`RestoreReg` (135 uses), critical-section guards (`EnterCrit`/`LeaveCrit`), segment-register checks (`DOSAssume`), debug-only `Assert` (93 uses), and compile-time size/offset checks (`errnz`).
3. **Header Decomposition & Clean C/ASM Coexistence**:
   - `v2.0/source/DOSSYM.ASM` (42 KiB, 904 lines) was refactored into `v4.0/src/INC/DOSSYM.INC` (157 lines) acting as an umbrella over 22 focused `.INC` domain headers (`arena.INC`, `buffer.INC`, `curdir.INC`, `dpb.INC`, `error.INC`, `exe.INC`, `filemode.INC`, `syscall.INC`, etc.).
   - Parallel C headers in `v4.0/src/H/` (`DOSCALLS.H`, `ERROR.H`, `SYSVAR.H`, `DPB.H`, `TYPES.H`) plus `CMACROS.INC` allowed C utilities to interoperate with the 8086 kernel without duplicating magic offsets.
4. **Disciplined Translation-Unit Granularity**:
   - Monolithic `MSDOS.ASM` (4,031 lines) was decomposed into ~20 linked modules in `v2.0` (`DOSLINK`) and 83 focused `.ASM` modules in `v4.0/src/DOS/`.
   - Core subsystems stayed bounded as features grew: `ALLOC.ASM` moved only from 371 to 392 lines (v2.0 -> v4.0), while heavier domains split cleanly (`DISK.ASM`/`DISK2.ASM`/`DISK3.ASM`, `FCBIO.ASM`/`FCBIO2.ASM`, `DIR.ASM`/`DIR2.ASM`).

## 2. Why MS-DOS's Extreme Byte-Budget Discipline Still Matters Today

1. **Instruction-Cache & Cold-Boot Determinism**: On 8086 hardware, 64 KiB segment limits made every wasted byte an immediate functional failure. On modern x86_64/ARM64 micro-OS and embedded targets, identical byte discipline directly improves L1i/L2 cache residency, minimizes TLB pressure, and keeps daemon cold-start latencies sub-millisecond.
2. **Explicit Mutation Contracts Prevent Silent ABI Drift**: High-level languages obscure register clobbering, implicit heap allocations, and hidden lock acquisitions. MS-DOS's `INPUT`/`OUTPUT`/`USES` + `errnz` pattern demonstrates that explicit interface contracts and compile-time layout assertions eliminate entire classes of ABI bugs at zero runtime cost.
3. **Assemble-Time Abstractions Over Runtime Frameworks**: `DOSMAC.INC` delivered structured control flow, critical-section pairing, and debug assertions strictly at assemble-time—proving readability never requires runtime bloat.
4. **Small Translation Units Shrink the Audit Surface**: Keeping every source file within ~300–1,000 lines with single-domain headers allows a single engineer (or adversarial QA pass) to audit an entire subsystem end-to-end without losing state.

## 3. Concrete Clean-Room Takeaway (`N90`) for KiraOS `v0.1.0-alpha` (`<= 4.000 MiB` 6-Binary Discipline)

KiraOS `v0.1.0-alpha` enforces a hard **`<= 4.000 MiB` 6-binary ceiling** (~3.912 MiB current footprint, ~91.9 KiB headroom). Applying MS-DOS's `N90` craftsmanship to KiraOS's C11 daemons yields four actionable rules:

1. **Standardize C11 Contract Docblocks (`@in` / `@out` / `@mutates` / `@allocs`)**:
   - Mirror `INPUT`/`OUTPUT`/`USES` on every exported IPC dispatcher, parser, and capability-checked handler in `kiraos-os`: explicitly declare mutated state, required capabilities, and whether dynamic allocation is forbidden (`@allocs: none`).
2. **Enforce Umbrella-to-Leaf Header Partitioning (`include/kira/*.h`)**:
   - Mirror `DOSSYM.INC` -> 22 leaf `.INC` files by keeping IPC wire structs, error codes, capability masks, and ring-buffer layouts in single-domain leaf headers so each of the 6 binaries compiles only its required ABI surface.
3. **Adopt Zero-Cost Compile-Time & Debug-Only Guardrails (`errnz` / `Assert` / `SaveReg` Equivalents)**:
   - Pair every binary protocol struct and table entry with C11 `_Static_assert(sizeof(...) == ...)` and offset checks; gate runtime invariants behind `KIRA_ASSERT(...)` macros that compile to zero bytes in `-Os`/`-Oz` release builds with `-ffunction-sections -fdata-sections -Wl,--gc-sections`.
4. **Maintain Translation-Unit Size Ceilings for LTO & Security Audits**:
   - Split growing daemon subsystems into focused ~400–800 line C11 modules (analogous to `ALLOC.ASM` / `BUF.ASM` / `DISK{1,2,3}.ASM`) so linker garbage collection, LTO inlining, and Wave 31+ adversarial audits preserve the `<= 4.000 MiB` 6-binary headroom.

### 3.1 Clean-Room Mapping Matrix (MS-DOS -> KiraOS `v0.1.0-alpha`)

| MS-DOS Pattern (`v2.0` -> `v4.0`) | Zero-Cost KiraOS C11 Equivalent | Budget / QA Impact |
| :--- | :--- | :--- |
| `INPUT` / `OUTPUT` / `USES` docblocks (`FCBIO.ASM`) | `@in` / `@out` / `@mutates` / `@allocs` function headers | Zero bytes; accelerates SecGate & capability review |
| `DOSSYM.INC` -> 22 leaf `.INC` + `H/DOSCALLS.H` | Narrow leaf headers (`include/kira/*.h`) per daemon | Prevents unused symbol/table pull-in across 6 binaries |
| `errnz` + `Assert` + `DOSAssume` (`DOSMAC.INC`) | `_Static_assert` + debug-only `KIRA_ASSERT` | Catches wire-ABI drift at compile time; `0 B` in release |
| `Procedure`/`EndProc` + `SaveReg`/`RestoreReg` | Scoped `static inline` helpers + `__attribute__((cleanup))` | Prevents FD/lock leaks without runtime framework overhead |
| `DOSLINK` + 83 focused `.ASM` modules | ~400–800 L C11 units + `-ffunction-sections` + `--gc-sections` | Preserves `<= 4.000 MiB` ceiling (~91.9 KiB headroom) |


## N91

# N91 Clean-Room Archive Research: MS-DOS v4.0 EMM386 (`MEMM/`) & Modular Device Drivers (`DEV/`)

**Archive:** `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/MS-DOS-main.zip`  
**Target:** MS-DOS v4.0 `MEMM/` (386 Protected-Mode / V86 Memory Manager) & `DEV/` (character/block device driver architecture)  
**Policy:** Strict clean-room structural analysis — zero proprietary code copied.

## 1. Verified Archive Paths & Craftsmanship / Maintainability Practices

Six primary source modules were inspected directly from the archive via Python `zipfile`:

| Verified Archive Path | Size | Lines | Role in Architecture |
| --- | ---: | ---: | --- |
| `MS-DOS-main/v4.0/src/MEMM/MEMM/MEMM386.ASM` | 16,753 B | 561 | Dual-mode `.EXE` utility + character device driver (`EMMXXXX0`) |
| `MS-DOS-main/v4.0/src/MEMM/MEMM/VMTRAP.ASM` | 24,125 B | 791 | Ring-0 V86 exception/IRQ trap entry, stack-depth check, reflection |
| `MS-DOS-main/v4.0/src/MEMM/MEMM/IOTRAP.ASM` | 4,888 B | 165 | Ring-0 I/O bitmap trap dispatcher (`O(1)` port table + fallback) |
| `MS-DOS-main/v4.0/src/MEMM/MEMM/DRIVER.STR` | 2,733 B | 129 | Shared binary ABI structures for device headers & request overlays |
| `MS-DOS-main/v4.0/src/DEV/DRIVER/DRIVER.ASM` | 31,275 B | 1,296 | External block driver delegating runtime I/O via `INT 2Fh` mpx #8 |
| `MS-DOS-main/v4.0/src/DEV/DISPLAY/DISPLAY.ASM` | 11,657 B | 388 | Filter/decorator character driver (`CON`) chaining device headers |

**Observed Craftsmanship & Maintainability Practices:**
1. **Strict Resident vs. Discardable Memory Separation:** `MEMM386.ASM`, `DRIVER.ASM`, and `DISPLAY.ASM` pack the device header, request-pointer latch, and hot dispatch stubs into a compact resident segment (`R_CODE` / `START`). One-time `INIT` argument parsing, BPB setup, and hardware probing sit past the resident boundary so the kernel reclaims init RAM via the returned break address.
2. **Flat, Self-Describing Binary Request Envelopes (`DRIVER.STR`):** Every driver shares an 18-byte `DEVICE_HEADER` (intrusive `next` link, attribute flags, `Strategy` offset, `Interrupt` offset, 8-byte name/unit count) and a 13-byte `REQUEST_HEADER` prefix (`length`, `unit`, `command`, `status`, reserved) overlaid by fixed-offset command payloads (`INIT`, `MEDIA`, `BPB`, `IO`), eliminating per-request heap allocation.
3. **Compile-Time Bounded Jump Tables & Single Epilogue:** Both `MEMM386.ASM` and `DISPLAY.ASM` compute table bounds at assembly time (`($ - table) / 2`), reject out-of-range opcodes before indirect `CALL`, and funnel every handler through one completion epilogue that stamps `DONE`/error bits and restores caller registers.
4. **Dual-Mode Binary Packaging (`MEMM386.ASM`):** `MEMM.EXE` acts as both a `CONFIG.SYS` device driver and a CLI control utility (`ON`/`OFF`/`AUTO`) by pairing a standard device header in `R_CODE` with an `_TEXT` `.EXE` entry that verifies the resident signature through `INT 67h` and calls an exported control vector.
5. **Thin Delegation Over Duplication:** `DRIVER.ASM` shrinks its resident footprint by remapping logical unit numbers and forwarding non-`INIT` requests to resident `IBMBIO` routines via `INT 2Fh` (`AX=0802h`), while `DISPLAY.ASM` chains the existing `CON` driver rather than duplicating console I/O.
6. **Auditable Contract Headers & Protection Brackets:** `VMTRAP.ASM` and `IOTRAP.ASM` document privilege ring, register clobbers, stack-frame offsets, and carry-flag contracts (`CF=0` emulated vs. `CF=1` unhandled), bracketing GDT descriptor updates with explicit high-RAM unlock/lock macros (`HwTabUnlock`/`HwTabLock`).

## 2. Strategy-vs-Interrupt Driver Split & V86 Trap/Emulate Architecture

### Two-Phase Strategy / Interrupt Driver Model
- **Phase 1 — Strategy (Enqueue / Bind):** Called with `ES:BX` pointing to the caller's request packet. In all three drivers (`MEMM386.ASM`, `DRIVER.ASM`, `DISPLAY.ASM`), `Strategy` is 3–4 instructions: it latches the far pointer into driver-local memory and returns immediately. Decoupling submission from execution enables queued dispatch and filter interposition without altering caller packet layouts.
- **Phase 2 — Interrupt (Validate / Execute / Stamp):** Called next with no register arguments. It reloads the latched pointer, checks `command < MAX_CMD`, dispatches via the word jump table, and stamps the final status word (`DONE` + optional error code) into the request header before returning.
- **Intrusive Filter/Decorator Chaining (`DISPLAY.ASM`):** On first call, `DISPLAY.ASM` walks the kernel's intrusive linked list of `DEVICE_HEADER` structs until it finds the next driver matching `"CON     "`, caches its `Strategy` and `Interrupt` far pointers, intercepts only code-page/IOCTL opcodes (`0Ch`, `13h`), and forwards all other commands (or unconsumed ones signaled via `CF=0`) through `PASS_CONTROL` (`call next.Strategy` -> `call next.Interrupt`).

### 386 V86 Trap & Emulate Hypervisor (`VMTRAP.ASM` + `IOTRAP.ASM`)
- **Stack-Depth Disambiguation Without PIC Remapping:** Master 8259 IRQs (vectors `08h`–`0Fh`) overlap 386 CPU exceptions (`#DF`..`#PF`). To avoid breaking real-mode guests that assume standard IRQ vectors, `VMTRAP.ASM` leaves the PIC unremapped and checks Ring-0 `SP` on entry: a hardware IRQ from V86 pushes a 36-byte V86 frame (`VMT_STACK`), whereas an exception with an error code pushes an extra dword (`VMTERR_STACK`). Vector `0Dh` (`vm_trap0D`) routes `VMT_STACK` to `hw_int`, `VMTERR_STACK` to `VmFault` (instruction/I/O emulator), and any unexpected stack depth fail-closed to `ErrHndlr`.
- **Two-Mode Interrupt Reflection (`hw_int` vs. `emul_reflect`):** Reflecting an interrupt into V86 builds a 6-byte real-mode `FLAGS:CS:IP` frame on the guest stack via a scratch GDT selector (`VM1_GSEL`), rewrites the Ring-0 `IRETD` frame's `CS:EIP` from the real-mode IVT alias (`RM_IDT_GSEL`), and exits via 32-bit `IRETD`. `hw_int` clears guest `IF`/`TF` (hardware IRQ semantics), whereas `emul_reflect` preserves guest flags for emulated software `INT`s.
- **Tiered `O(1)` Port-Trap Dispatch (`IOTRAP.ASM`):** When the 386 TSS I/O permission bitmap triggers `#GP` on a trapped port, `VmFault` calls `IO_Trap` in Ring 0 with `(port, direction, value)`:
  1. **Fast path (`port < 0x100`):** Direct `O(1)` table lookup (`IOTrap_Tab[port]`) for core system-board ports (DMA, PIC, keyboard/A20).
  2. **Extension path (`port >= 0x100`):** Probes OEM handler (`IOT_OEM`); if unhandled, masks `port & 0x3FF` to catch 10-bit ISA aliases back into the `< 0x100` table.
  3. **Fail-closed default:** Unknown ports invoke `IOT_BadT`, unwinding cleanly with `CF=1` (not emulated) so privileged ports never silently pass through.

## 3. Clean-Room Architectural Takeaway (`N91`) for KiraOS `v0.1.0-alpha`

KiraOS `v0.1.0-alpha` runs under tight resident footprint budgets (~91.9 KiB headroom) and deterministic C11 security gates. Mapping these patterns into clean-room C11 yields a minimal, auditable driver and sandbox dispatch substrate:

| Legacy Pattern (`MEMM/` + `DEV/`) | Clean-Room KiraOS `v0.1.0-alpha` C11 Design (`N91`) |
| --- | --- |
| `DEVICE_HEADER` + `REQUEST_HEADER` | Fixed-size `kira_io_req_t` (common header + tagged union payload); zero per-request `malloc` |
| `Strategy` (bind) + `Interrupt` (run) | Two-phase `drv->submit(drv, req)` (`O(1)` enqueue) + `drv->kick(drv)` (bounded table + single epilogue) |
| `DISPLAY.ASM` intrusive chaining | Intrusive `kira_drv_t *next` filter stack returning `KIRA_CONSUMED` or `KIRA_PASSTHROUGH` |
| Resident `R_CODE` vs. discardable `INIT` | Separate `.init.text` / one-shot probe phase reclaimed after registration to protect RAM headroom |
| `VMTRAP` `SP` check + `hw_int`/`emul_reflect` | Single sandbox trap gate validating frame invariants; splits async signal injection from sync emulation |
| `IOTRAP` `<0x100` table + `IOT_OEM` + `IOT_BadT` | Tiered `O(1)` compile-time-sized dispatch table -> ABI/plugin hook -> mandatory **fail-closed** default |

**Clean-Room C11 Dispatch Contract Sketch (Original Design for KiraOS):**
```c
typedef enum { KIRA_DISP_CONSUMED = 0, KIRA_DISP_PASSTHROUGH = 1, KIRA_DISP_DENIED = -1 } kira_disp_t;
typedef struct kira_io_req { uint16_t len; uint8_t unit, op; uint16_t status; uint8_t payload[58]; } kira_io_req_t;
typedef struct kira_drv {
    struct kira_drv *next;
    uint16_t flags, op_count;
    int (*submit)(struct kira_drv *d, kira_io_req_t *req);        /* O(1) non-blocking bind */
    kira_disp_t (*kick)(struct kira_drv *d);                      /* bounded table + single epilogue */
} kira_drv_t;
```

**Immediate Implementation Guardrails for KiraOS:**
- Enforce `_Static_assert` table-size checks on every driver opcode table and sandbox trap table so out-of-range indices cannot bypass bounds validation.
- Keep `submit()` strictly non-blocking and side-effect-free beyond binding/enqueueing, concentrating privilege checks, audit logging, and status-bit stamping in `kick()`'s single epilogue.
- Require every sandbox trap handler (Universal ABI / Linux / Windows / Android shims) to return an explicit `KIRA_TRAP_EMULATED` / `KIRA_TRAP_DENIED` / `KIRA_TRAP_FAULT` code so unimplemented syscalls or virtual registers always fail closed and emit structured audit telemetry.
- Bracket any mutable descriptor or page-table metadata updates in sandbox emulators with explicit write-enable/write-protect helpers (mirroring `HwTabUnlock`/`HwTabLock`) to minimize the Ring-0/hypervisor mutation window.


## N92

# Clean-Room Archive Research (N92): MS-DOS v4.0 Message Catalogs, SELECT TUI & Ozzie Session Manager

- **Archive**: `MS-DOS-main.zip` (1,645 entries; clean-room structural analysis — zero proprietary code reuse)
- **Scope**: `v4.0/src/MESSAGES/` (3 entries), `v4.0/src/SELECT/` (81 entries), `v4.0-ozzie/` (64 entries)
- **KiraOS Target**: `v0.1.0-alpha` (`include/kira_nls.h`, `src/kira_nls.c`, `src/kira_ctl_main.c`, `src/kira_ctl.c`)

## 1. Exact Verified Archive Paths & Craftsmanship / Maintainability Practices

### 1.1 Build-Time Externalized Message Catalogs (`v4.0/src/MESSAGES/`)
- `MS-DOS-main/v4.0/src/MESSAGES/MAKEFILE`
  - Parameterizes locale at build time (`country=usa-ms`) to emit `$(country).idx` from `$(country).msg`.
  - Isolates linguistic updates from C/assembly compilation units so translation passes never risk logic regressions.
- `MS-DOS-main/v4.0/src/MESSAGES/USA-MS.MSG` (1,186 lines)
  - Partitions system-wide diagnostics into named subsystem classes (`COMMON`, `EXTEND`, `PARSE`, `COMMAND`, `ATTRIB`, `CHKDSK`, `FORMAT`, `SYS`, etc.) with numeric IDs and explicit offset/count headers.
  - Uses positional substitution slots (`%1`, `%2`) and explicit line-control tokens (`CR,LF`) so word order can shift across target languages without altering caller formatting code.
- `MS-DOS-main/v4.0/src/SELECT/SELECT.SKL` (43 lines)
  - Implements a **skeleton binding contract** (`:util`, `:class`, `:use`, `:def`): utilities import shared error strings (`:use 1 COMMON1`, `:use 20 EXTEND8`) while defining only utility-private strings locally (`:def 4..19`).
  - Compiles `select.skl` + `$(COUNTRY).msg` into `select.ctl`, preventing copy-paste drift of shared errors across binaries.

### 1.2 Data-Driven TUI Installer Modularity (`v4.0/src/SELECT/`)
- `MS-DOS-main/v4.0/src/SELECT/MAKEFILE` (249 lines) decomposes the installer into four independent deliverables:
  1. `SELECT.EXE`: Multi-stage wizard controllers (`SELECT0.ASM`–`SELECT9.ASM`), UI services (`CASERVIC.ASM`, `INPUT.ASM`), C disk/status helpers (`GET_STAT.C`, `INT13.C`), and a modular `SERVICES.LIB` (`selquit`, `selchild`, `services`, `get_help`, `selserv`).
  2. `SELECT.COM`: Minimal bootstrap stub (`SSTUB.ASM` + `SELECT.CTL`) handling pre-load media/parameter errors without loading the full TUI.
  3. `SELECT.DAT`: Compressed binary panel/scroll/color asset compiled from `USA.INF`, `PANELS.ASM`, `COLORS.ASM`, and `SCROLL.ASM`.
  4. `SELECT.HLP`: Standalone compiled context-help database generated from `USA.TXT` via `asc2hlp`.
- `MS-DOS-main/v4.0/src/SELECT/USA.INF` (2,381 lines)
  - Separates all panel copy and scrollable lists from wizard control flow and embeds machine-checked translator rules: `<R1>` quote-delimited automatic wrap widths, `<R2>` immutable `[` `]` input-field anchors, and `<R3>` 80-column centering rulers.
- `MS-DOS-main/v4.0/src/SELECT/PAN-LIST.INC` (191 lines), `USA.TXT` (1,185 lines), & `GET_HELP.ASM` (233 lines)
  - Replace hardcoded screen strings with symbolic panel IDs (`PAN_WELCOME`..`PAN_SHELL`) and `.HELPID.` help topics (max 57 topics, 53-char topic length) indexed via `(help_id, row, col)` lookup tables.

### 1.3 Multitasking Session Manager & Runtime Modularity (`v4.0-ozzie/`)
- `MS-DOS-main/v4.0-ozzie/Multitasking DOS BETA - Session Manager.pdf` (3 pp), `bin/DISK1/SM.DOC` (199 lines), & `bin/DISK1/SM.INI`
  - Multiplexes up to 6 concurrent sessions in user space (`SM.EXE`), preserving per-session virtual screen state across hotkey switches.
  - Uses declarative startup (`define <key> <prog> [args] <workdir>`, `start <key>`), an explicit 3-state lifecycle (`New`, `Active`, `Dead`), and deterministic supervision verbs (`RUN`, `RESTART`, `KILL`, `HELP`, `EXIT`).
  - Centralizes system-wide hard-error (`Int24`) interception inside `SM.EXE`, guaranteeing a uniform fault screen (error class, program name, PID) regardless of foreground session; `HE_DAEM.EXE` provides the same handler standalone when `SM.EXE` is not active.
- `MS-DOS-main/v4.0-ozzie/bin/DISK1/COMMANDS.DOC` (199 lines) & `Multitasking DOS BETA - Dynamic Linking.pdf` (20 pp, scanned alongside `System Calls.pdf`, `Memory Management.pdf`, `Device Drivers.pdf`, `286 Compatability.pdf`, `Overview.pdf`)
  - Keeps process-tree control (`DETACH.EXE` returning Command Subgroup IDs / CSIDs, `KILL.EXE` with signal + tree disposition), per-binary compatibility flags (`BBSET.EXE` header behavior bits), and PID-attributed memory inspection (`ARENA.EXE`) cleanly separated from kernel primitives.

## 2. Clean-Room Comparison with KiraOS Bilingual UX & `kira-ctl`

| Dimension | MS-DOS v4.0 / Ozzie Architecture | KiraOS v0.1.0-alpha Current State | Architectural Gap |
|---|---|---|---|
| **Localization Scope** | Externalized build-time `$(COUNTRY).msg` + `.skl` class reuse (`COMMON`/`EXTEND`/`PARSE`) compiled to `.idx`/`.ctl`. | `src/kira_nls.c` (608 LoC) & `include/kira_nls.h` implement `Kira-Akshara` (RFC-W27-T2, N50): zero-heap RFC 3629 UTF-8 validation, BiDi/Tag/homoglyph stripping, and Devanagari/Latin PAK normalization. | `kira_nls` secures and normalizes *inputs/search keys*, but has no read-only bilingual (`en`/`hi`) message catalog for *user-facing outputs*. |
| **CLI Diagnostics** | Numeric message IDs + positional `%1`/`%2` slots decoupled from utility logic. | `src/kira_ctl_main.c` (5,939 LoC, 471 `printf`/`fprintf(stderr)` sites) & `src/kira_ctl.c` (1,212 LoC) embed English usage/error prose inline in C handlers while keeping `--json` machine-stable. | Localizing `kira-ctl` into Hindi (`hi-IN`) currently requires editing C logic; no shared error-string deduplication across daemons. |
| **TUI & Help Assets** | `USA.INF` + `USA.TXT` compile into `SELECT.DAT`/`SELECT.HLP` with explicit width/field invariants (`<R1>`–`<R3>`). | Subcommand help and status layouts are inline C strings without compiled bilingual help tables or Devanagari column-width budgets. | Devanagari conjuncts/matras vary in terminal display width; layout budgets must be checked at build time. |
| **Session & Fault UX** | `SM.EXE` enforces declarative sessions (`New`/`Active`/`Dead`), isolated screens, and centralized PID-attributed fault banners; `BBSET` stores compat bits. | `kira-init --supervise` + `kira-ctl` (`services`, `service-restart`, `crash-list`, `run-plan`, `ota-status`) already separate supervision and JSON telemetry. | Crash/W^X/OTA fault banners and installer/rescue TUI prompts lack a single catalog-backed localized notification surface. |

## 3. Concrete Clean-Room Architectural Takeaway (`N92`) for KiraOS `v0.1.0-alpha`

1. **Zero-Heap Build-Time Message Catalog (`kira_msgcat`)**:
   - Externalize user-facing strings into versioned UTF-8 catalog sources (`locales/en_US.msg`, `locales/hi_IN.msg`) grouped by subsystem class (`KIRA_CAT_COMMON`, `KIRA_CAT_EXTEND`, `KIRA_CAT_CTL`, `KIRA_CAT_INIT`, `KIRA_CAT_TUI`), inspired by MS-DOS's `COMMON`/`EXTEND` reuse model.
   - Compile catalogs at build time into immutable C11 `.rodata` tables (zero heap allocations, zero runtime file-parse attack surface) using per-binary `.skl`-style manifests so `kira-ctl`, `kira-init`, and rescue TUIs link only the classes they reference.
2. **Positional Grammar Reordering + `Kira-Akshara` Build-Time Gate**:
   - Support bounded positional tokens (`%1`..`%4`) so Hindi SOV phrasing (`"%2 में %1 विफल"`) and English SVO phrasing (`"%1 failed in %2"`) share one format call without `printf` format-string vulnerabilities.
   - Validate every catalog entry in CI through `kira_nls_dual_key()` to guarantee RFC 3629 UTF-8 conformance, zero BiDi/Tag spoofing sequences, and strict terminal-cell width budgets (the Unicode/Devanagari successor to `USA.INF` `<R1>`–`<R3>`).
3. **Canonical `--json` + Localized Human Output in `kira-ctl`**:
   - Keep `--json` keys, enum tokens, and `serve-http` payloads strictly ASCII/English for deterministic automation, while routing human-readable CLI diagnostics, usage topics, and `doctor`/`security-audit` summaries through `kira_msg_get(lang, class_id, msg_id)` with `KIRA_LANG=hi|en` and automatic `en_US` fallback.
4. **Declarative Session & Unified Fault-Banner Contract**:
   - Mirror Ozzie's `SM.EXE`/`BBSET` separation in KiraOS rescue/installer TUIs and session supervision: represent session states (`NEW`/`ACTIVE`/`DEAD` + cgroup/CSID handle) and runtime compatibility profiles declaratively, and route system-wide fault alerts (daemon crash, W^X violation, OTA rollback) through one catalog-indexed banner naming service, PID, and localized remediation ID.
