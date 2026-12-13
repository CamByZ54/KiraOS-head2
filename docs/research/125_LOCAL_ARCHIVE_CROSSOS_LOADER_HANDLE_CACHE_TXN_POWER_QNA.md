# Study 125: 2.4 GB Local Archive + Live Cross-OS 10-Agent Research — Part A (Dynamic Loader, Object Handles, Page Cache, Bundle Transactions & Power Arbitration)

- **Date:** 2026-12-13
- **Target:** KiraOS `v0.1.0-alpha` (1-Year Flagship + Lifelong Cross-OS Evolution)
- **Local Archives Inspected (Clean-Room Python `zipfile`):** `nt5src-master.zip`, `win2k-master.zip`, `windows_nt_3_5_source_code-master.zip`
- **Live Cross-OS Benchmarks:** macOS/iOS (Darwin/XNU/dyld4/Mach/UBC/SSV/IOPMrootDomain), Linux 6.12+/7.0 (`ld.so`/RCU `fdtable`/MGLRU/OSTree/`s2idle`), Android 16 (Bionic namespaces/Binder/F2FS/APEX/Doze)

## Executive Scoreboard (Part A: R1–R5)

| Agent | Subsystem Studied | Layer-3 KiraOS Invention | In-Place Merge Target | Score | Verdict |
| --- | --- | --- | --- | --- | --- |
| **R1** | NT PE/DLL Loader, SxS & SafeDLL (`ntdll/ldr*`) | `Kira-DynLoad-Isolation` | `src/runtime/core/kira_elf_ldso.c`, `src/runtime/win32/kira_pe.c` | **86 / 100** | `BUILD_NOW` |
| **R2** | NT Object Manager & Handle Table (`ntos/ob/*`) | `Kira-ObjHandle-Broker` | `src/runtime/core/kira_obj_table.c` | **88 / 100** | `BUILD_NOW` |
| **R3** | NT Cache Manager VACB & Lazy Writer (`ntos/cc/*`) | `Kira-PageCache-Advisor` | `src/common/kira_mglru_psi.c` | **87 / 100** | `BUILD_NEXT` |
| **R4** | WinSxS Fusion Manifests & Rollback (`base/win32/fusion/*`) | `Kira-BundleTxn-Manifest` | `src/pkg/kira_txpkg.c`, `src/pkg/kira_store.c` | **89 / 100** | `BUILD_NOW` |
| **R5** | NT Power Manager & Hibernate FSM (`ntos/po/*`) | `Kira-PowerState-Arbiter` | `src/init/kira_power_tree.c` | **86 / 100** | `BUILD_NEXT` |

**Part A Mean Score:** **87.20 / 100** (`0 B` `.bss` across all 5 designs).



<!-- BEGIN R1 -->
# Cross-OS Dynamic Loader Isolation & Clean-Room Architecture Study (`Kira-DynLoad-Isolation`)

**Subagent**: R1 (Local-Archive + Live Cross-OS Research)  
**Target OS**: KiraOS `v0.1.0-alpha`  
**Clean-Room Compliance**: Strict architectural extraction only; zero proprietary source code copied. All claims grounded in local archive inspection via Python `zipfile`, live cross-OS primary documentation/sources, and direct inspection of the KiraOS C11 codebase.

---

## 1. Windows NT PE/DLL Loader Architecture (Local Archive Audit)

### 1.1 Exact Archive Paths & Evolution (`win2k-master.zip` → `nt5src-master.zip`)
| Archive | Zip Member Path | Line Count | Role |
| :--- | :--- | :---: | :--- |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntdll/ldrp.h` | 702 | Internal loader prototypes, `LdrpLoaderLock` externs, `LDRP_*` module flags, TLS & activation context helpers |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntdll/ldrinit.c` | 4,340 | Process/thread bootstrap (`LdrpInitialize`, `LdrpInitializeProcess`, `LdrpInitializeThread`), `KnownDlls` handle init, static TLS (`LdrpInitializeTls`, `LdrpAllocateTls`, `LdrpFreeTls`), shutdown (`LdrShutdownProcess`) |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntdll/ldrapi.c` | 2,863 | Public loader entrypoints (`LdrLoadDll`, `LdrpLoadDll`, `LdrUnloadDll`, `LdrGetDllHandleEx`, `LdrGetProcedureAddress`), cookie-guarded `LdrLockLoaderLock` / `LdrUnlockLoaderLock` |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntdll/ldrsnap.c` | 5,328 | Import graph walking (`LdrpWalkImportDescriptor`, `LdrpLoadImportModule`), IAT/forwarder snapping (`LdrpSnapIAT`, `LdrpSnapThunk`), image mapping & resolution (`LdrpMapDll`, `LdrpCheckForKnownDll`, `LdrpResolveDllName`, `LdrpResolveDllNameForAppPrivateRedirection`), `DllMain` runner (`LdrpRunInitializeRoutines`) |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntdll/sxsactctx.c` | 363 | Side-by-Side (SxS) activation context binary header validation (`RtlpValidateActivationContextData`) |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/win32/client/support.c` | — | Win32 DLL search path builder (`BaseComputeProcessDllPath`, `SafeDllSearchMode` registry query under `Control\Session Manager`) |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/public/sdk/inc/pebteb.h` | — | PEB/TEB layout for `TlsBitmapBits[2]` (`TLS_MINIMUM_AVAILABLE` = 64) and `TlsExpansionBitmapBits[32]` (`TLS_EXPANSION_SLOTS` = 1,024) |
| `win2k-master.zip` | `win2k-master/private/ntos/dll/ldrapi.c`, `ldrinit.c`, `ldrsnap.c` | 966 / 1,771 / 3,232 | Pre-SxS NT 5.0 baseline: lacks `LdrLockLoaderLock` cookies, lacks SxS `ActCtx` redirection, uses direct `LdrpLoaderLock` critical-section entry |

### 1.2 Architectural Data Flow: Load, Redirect, Map, Snap, Initialize
1. **Activation Context & Redirection (`LdrLoadDll` → `LdrpCheckForLoadedDll` → `LdrpMapDll`)**:
   - In NT 5.1 (XP SP1), before touching the filesystem, the loader queries the active thread's SxS activation context via `RtlFindActivationContextSectionString(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, ...)`. If matched, `LDRP_LOAD_DLL_FLAG_DLL_IS_REDIRECTED` is set and the manifest-pinned assembly path overrides both `KnownDlls` and standard search paths.
   - `LdrpCheckForKnownDll` checks the kernel `\KnownDlls` object directory (`LdrpKnownDllObjectDirectory`) unless the path is explicit or SxS-redirected, returning a pre-opened kernel section backed by `%SystemRoot%\System32`.
   - `LdrpResolveDllName` checks `.local` application-private redirection (`LdrpResolveDllNameForAppPrivateRedirection`) before walking the semicolon-delimited `DllPath` built by `BaseComputeProcessDllPath`.
2. **SafeDLL Search Ordering (`BaseComputeProcessDllPath` in `support.c`)**:
   - Reads `HKLM\System\CurrentControlSet\Control\Session Manager\SafeDllSearchMode` once (cached via `InterlockedCompareExchange` into `BasepDllCurrentDirPlacement`) to select between legacy search order (Application dir → **CWD** → System32 → 16-bit System → Windows → `PATH`) and hardened SafeDLL order (Application dir → System32 → 16-bit System → Windows → **CWD** → `PATH`).
3. **Import Walk & IAT Snapping (`LdrpWalkImportDescriptor` → `LdrpSnapIAT` → `LdrpSnapThunk`)**:
   - Walks both bound ("new format") and unbound ("old format") import descriptors, recursively loading dependencies via `LdrpLoadImportModule`, temporarily flipping IAT page protections (`LdrpSetProtection`) to writable during thunk resolution, resolving ordinal/name exports and forwarder chains (`ForwarderChain`), and restoring read-only protection.
   - Inserts each module into three PEB doubly-linked lists: `InLoadOrderModuleList`, `InMemoryOrderModuleList`, and (post-import-walk, bottom-up) `InInitializationOrderModuleList`.
4. **Initialization (`LdrpRunInitializeRoutines`)**:
   - Snapshots pending `LDR_DATA_TABLE_ENTRY` nodes whose `LDRP_ENTRY_PROCESSED` bit is clear, marks `LDRP_ENTRY_PROCESSED`, activates each module's SxS activation context (`LDRP_ACTIVATE_ACTIVATION_CONTEXT`), invokes `LdrpCallInitRoutine` (`DllMain(DLL_PROCESS_ATTACH)`), deactivates the context, and sets `LDRP_PROCESS_ATTACH_CALLED`.

### 1.3 Lock Invariants (`LdrpLoaderLock`) & Canonical Failure Modes
- **Single-Process Recursive Critical Section**: `LdrpLoaderLock` (`Peb->LoaderLock`) serializes all module list mutations, `LdrpMapDll`, `LdrpWalkImportDescriptor`, `LdrpSnapIAT`, `LdrpUnloadDll`, and **`LdrpRunInitializeRoutines` (`DllMain`)**. NT 5.1 introduced `LdrLockLoaderLock` / `LdrUnlockLoaderLock` with atomic acquisition cookies (`MAKE_LOADER_LOCK_COOKIE`) and `LdrpInLdrInit` / `LdrpShutdownInProgress` bypass flags to detect mismatched unlocks and avoid self-deadlock during bootstrap.
- **Failure Mode 1 — DLL Hijacking / Search-Order Planting**:
  - When `SafeDllSearchMode` is disabled (or when a non-`KnownDlls` DLL is missing from the app directory), an attacker-controlled CWD or writable directory earlier in `PATH` intercepts `LdrpResolveDllName`. Even with SafeDLL enabled, phantom DLLs (absent from System32) fall through to CWD, and `.local` redirection or unprotected SxS manifests can redirect loads if the app directory is writable.
- **Failure Mode 2 — Cyclic Initialization & LoaderLock Deadlocks**:
  - Because `DllMain` executes **while holding `LdrpLoaderLock`**, any `DllMain` that spawns a worker thread and waits for it (where the worker calls `LdrpInitializeThread` → `LdrpLoaderLock`), acquires a user lock held by another thread calling `LoadLibrary`/`GetProcAddress`, or triggers COM/RPC initialization causes an unrecoverable **AB-BA deadlock**.
  - On circular DLL dependencies (`A ↔ B`), `LdrpWalkImportDescriptor` marks modules in-progress and snaps IATs before `DllMain` runs; `A`'s `DllMain` can therefore invoke an exported function in `B` whose `DllMain` has **not yet executed** (uninitialized globals/CRT state).
- **Failure Mode 3 — Static & Dynamic TLS Exhaustion**:
  - Dynamic TLS (`TlsAlloc`) is bounded by `TLS_MINIMUM_AVAILABLE` (64 slots in `TEB->TlsSlots` tracked by `PEB->TlsBitmapBits[2]`) plus `TLS_EXPANSION_SLOTS` (1,024 slots in `TEB->TlsExpansionSlots` tracked by `PEB->TlsExpansionBitmapBits[32]`), for a hard ceiling of **1,088 dynamic slots** per process.
  - Implicit/static TLS (`LdrpInitializeTls` / `LdrpAllocateTls` in `ldrinit.c`) scans `InLoadOrderModuleList` at process init, pins every TLS-bearing DLL permanently (`Entry->LoadCount = 0xffff`), increments `LdrpNumberOfTlsEntries`, and allocates a per-thread `TlsVector` on the process heap. Dynamically loading a DLL with static `__declspec(thread)` TLS after process init failed entirely on NT 5.0/5.1 (not wired into existing threads' `TlsVector`), and high module counts exhaust `TlsVector` / expansion slots with `STATUS_NO_MEMORY`.

---

## 2. Live Cross-OS Loader Comparison

| Dimension | Windows NT (`ntdll.dll` XP/Win2k) | macOS / iOS (`dyld4`) | Linux (`glibc ld.so` / `musl`) | Android (`bionic` Linker) |
| :--- | :--- | :--- | :--- | :--- |
| **Relocation / Fixup Model** | Per-page writable IAT snap (`LdrpSnapIAT`) + base relocations at load time | `LC_DYLD_CHAINED_FIXUPS` + `PrebuiltLoaderSet` + **page-in linking** (kernel/dyld applies fixups lazily on page fault, with ARM64e PAC pointer signing and `VM_PROT_TPRO` write-protection) | Eager (`BIND_NOW` / Full RELRO) or lazy PLT/GOT binding; `DT_RELR` packed relative relocations | `DT_RELR` + Full RELRO; GNU/SysV hash tables |
| **Search Path & Hijack Defense** | `KnownDlls` + SxS `ActCtx` + `SafeDllSearchMode` (CWD demoted after System32, still vulnerable to phantom DLLs) | `@rpath` / `@loader_path` / `@executable_path`; **Hardened Runtime** (`CS_RUNTIME`) strips `DYLD_*` env vars and enforces **Library Validation** (Team ID / Apple platform signature match). Still vulnerable if `disable-library-validation` entitlement is set with a dead/writable `@rpath` (e.g., unprivileged `/Volumes/` DMG mount) | `DT_RUNPATH` (non-transitive, after `LD_LIBRARY_PATH`) replaces deprecated transitive `DT_RPATH`; `AT_SECURE` strips `LD_LIBRARY_PATH`, `LD_PRELOAD`, `LD_AUDIT`, and restricts `$ORIGIN` | **Isolated Linker Namespaces** generated at boot by `/system/bin/linkerconfig` into `/linkerconfig/ld.config.txt`: per-namespace `isolated = true`, `search.paths`, `permitted.paths`, and explicit allowlisted cross-namespace `links` (`shared_libs` for LL-NDK / VNDK-SP / APEX) |
| **Audit / Policy Hooks** | `LdrpCodeAuthzCheckDllAllowed` (Safer/AppLocker), ETW/Shim hooks | AMFI / Kernel code-signing + `dyld4` closure validation | `rtld-audit(7)` (`LD_AUDIT`): `la_version`, `la_objsearch` (can rewrite or reject via `NULL`), `la_activity` | Namespace graph boundary enforcement inside bionic (`android_namespace_t`); rejects cross-boundary loads with `CANNOT LINK EXECUTABLE` |
| **Init Lock & Deadlock Posture** | `DllMain` runs **under `LdrpLoaderLock`** → notorious AB-BA deadlocks | `dyld4::RecursiveAutoLock` for graph mutations; static initializers run bottom-up without holding the global dlopen lock across arbitrary user callbacks where avoided, though re-entrant `dlopen` is serialized | `dl_load_lock` protects link-map updates; glibc runs `DT_INIT_ARRAY` constructors in dependency order (cycle-broken heuristically), still susceptible to constructor-vs-`dlopen` lock inversion | Bionic serializes `dlopen` with `g_dl_mutex` and rejects/isolates unauthorized namespace edges before constructors run |
| **TLS Exhaustion Behavior** | Hard cap 64 + 1,024 dynamic slots; NT5 static TLS pinned (`0xffff`) & broken for `LoadLibrary` | Per-image TLV descriptors (`__thread_vars`) dynamically allocated per thread via `tlv_get_addr` | Static TLS surplus (`DTV` / `PT_TLS`) can exhaust on `dlopen` of `initial-exec` DSOs (`cannot allocate memory in static TLS block`) | Bionic dynamic TLS generation counter + per-thread DTV; bounded static TLS reserve |

---

## 3. KiraOS Current-State Inspection (`kira_elf_ldso.c` & `kira_pe.c`)

Direct inspection of `/working_dir/c_a9eac48f2cc02d52/kiraos-os/` confirms both modules are clean, pure C11, self-contained, and have **`0 B` static `.bss`** (zero mutable global/static state; all structures are caller-owned):

1. **`src/runtime/core/kira_elf_ldso.c` (886 lines) & `include/kira_elf_ldso.h` (275 lines)**:
   - **Strengths**:
     - `kira_ldso_audit_runpath()` flags deprecated `DT_RPATH`, empty colon segments (`""`, `::`), relative paths, and `$ORIGIN` under `AT_SECURE`.
     - `kira_ldso_build_search_paths()` enforces `DT_RUNPATH` → `LD_LIBRARY_PATH` (stripped when `is_secure == true`) → `/lib64:/usr/lib64`, with overflow-checked `$ORIGIN` expansion.
     - `kira_ldso_graph_*()` implements 3-color DFS cycle detection (`kira_ldso_graph_detect_cycle`), BFS global symbol interposition (`kira_ldso_resolve_symbol`, `kira_ldso_resolve_symbol_next`), and strict topological `DT_INIT_ARRAY` / `DT_FINI_ARRAY` ordering (`kira_ldso_graph_compute_init_order` returns `KIRA_LDSO_ERR_CYCLE` on cycles).
   - **Critical Gaps Exposed by Cross-OS Audit**:
     - **No Linker Namespace / Trust-Domain Isolation**: `kira_ldso_graph_t` is a single flat global scope (`dsos[64]`). Any plugin or Win32/Android compatibility DSO can interpose symbols of core system libraries or load libraries from outside its permitted path prefix.
     - **No Direct-Path / Symlink / `permitted.paths` Policy Gate**: In `kira_ldso_resolve_soname()`, if `soname` contains `'/'`, it expands `$ORIGIN` and probes directly **without** checking `is_secure`, path canonicalization (`..` traversal), or trust-domain path allowlists.
     - **No Pre-Init Lock-Order / Re-entrancy Guard or TLS Budget Accounting**: The graph tracks `DT_INIT_ARRAY` order, but does not model two-phase lock-free constructor execution (snap under lock → release lock → run init) or per-process static/dynamic TLS slot budgets.
2. **`src/runtime/win32/kira_pe.c` (779 lines) & `include/kira_pe.h` (237 lines)**:
   - **Strengths**:
     - Overflow-safe bounds checking (`range_ok`, 32-bit RVA wrap checks, `O_NOFOLLOW | O_CLOEXEC` file open, `KIRA_PE_MAX_FILE_SIZE` 64 MiB cap).
     - Parses PE32/PE32+, sections, Import & Delay-Import directories, classifies Proton/DXVK/VKD3D routing (`kira_pe_classify`), and reports `NX`, `DYNAMIC_BASE`, `HIGH_ENTROPY`, `GUARD_CF`, `NO_SEH`, and `W^X` sections (`kira_pe_get_security`).
   - **Critical Gaps Exposed by Cross-OS Audit**:
     - **No PE DLL Search-Order / Hijack Policy Evaluator**: `kira_pe.c` records imported DLL names (`imports[64]`), but has no `KnownDlls` / SxS-manifest / SafeDLL search-path resolver or phantom-DLL hijack detector.
     - **No `IMAGE_DIRECTORY_ENTRY_TLS` (Directory 9) Inspection**: `KIRA_PE_DIR_TLS` is defined in `kira_pe.h` (line 78), yet `kira_pe_parse()` never inspects whether a PE declares static TLS callbacks or estimates TLS slot consumption.
     - **No Unified Trust/Signature Policy**: Unlike macOS Library Validation (`CS_RUNTIME`), `kira_pe_get_security()` checks `KIRA_PE_DIR_SECURITY` nowhere and does not enforce same-trust-domain DLL loading.

---

## 4. Adversarial 3-Question Self-Q&A

**Q1 (Adversary — Security): If KiraOS adopts Android-style linker namespaces + macOS Library Validation, won't legacy Linux ELF apps using `LD_PRELOAD` or Win32 games dropping `d3d11.dll` (DXVK/ReShade) into the game directory break?**  
**A1**: Yes—if enforced blindly as a single global toggle. The fix is **explicit per-namespace isolation profiles** rather than an all-or-nothing switch:
- `KIRA_NS_SYSTEM` (core daemons, compositor, KiraAI): `isolated = true`, strict `permitted_paths` (`/lib64`, `/usr/lib64`), `DT_RPATH` rejected, `$ORIGIN` rejected under `AT_SECURE`, trust-domain tag required (macOS Library Validation equivalent), zero CWD search.
- `KIRA_NS_APP_COMPAT` (Win32/Proton games, user plugins): `isolated = true` with an explicit **app-private override allowlist** (e.g., game directory for `d3d11.dll`/`dxgi.dll` only—never `ntdll.dll`/`kernel32.dll`, mirroring NT `KnownDlls` pinning) and cross-namespace links strictly limited to an explicit ABI export list (like Android LL-NDK).

**Q2 (Adversary — Concurrency): Windows NT's `LdrpLoaderLock` deadlocks because `DllMain` runs under the lock. If KiraOS releases the loader lock before running `DT_INIT_ARRAY` / `DllMain`, won't another thread observe a half-initialized DSO and crash?**  
**A2**: Only if publication and initialization share one state bit. Instead, use a **3-state per-DSO lifecycle (`MAPPED` → `INITIALIZING` → `READY`) with per-DSO init condition/epoch tracking**:
- **Phase 1 (Under Graph Lock — short, deterministic, no user code)**: Resolve paths against namespace policy, detect cycles (reject hard cycles or record explicit break-edge), verify TLS slot budget, map/snap relocations, mark nodes `INITIALIZING`, and snapshot the topological init queue into a caller-provided stack array.
- **Phase 2 (Lock Released — user constructors run)**: Execute each DSO's init routine outside the global graph lock while recording the initializing thread ID. If a second thread needs the same DSO, it waits only on that DSO's readiness (or detects same-thread re-entrancy immediately without AB-BA lock inversion). If a constructor spawns a worker thread that calls `dlopen`/`LoadLibrary` on an unrelated DSO, it proceeds with zero deadlock.

**Q3 (Adversary — Memory & Footprint): Adding namespaces, SafeDLL/KnownDlls pinning, TLS budgets, and PE security audit could bloat runtime memory or introduce global static tables (`.bss`). How do we guarantee `0 B` `.bss` and stay merge-friendly?**  
**A3**: Follow KiraOS's existing caller-owned struct discipline in `kira_elf_ldso.h` and `kira_pe.h`: every namespace table (`kira_ldso_ns_table_t`), audit policy (`kira_dynload_policy_t`), and TLS budget ledger (`kira_tls_budget_t`) is stack- or caller-allocated with fixed compile-time bounds (e.g., `KIRA_LDSO_MAX_NAMESPACES = 8`, `KIRA_LDSO_MAX_LINK_LIBS = 16`). Immutable `KnownDlls` / system-pinned names live exclusively in `static const` (`.rodata`), guaranteeing **`0 B` `.bss`** and zero `malloc()` calls in the core resolution path.

---

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-DynLoad-Isolation`

### 5.1 Design Goal & In-Place Merge Targets
Unify the best guarantees of all four operating systems into KiraOS's existing C11 loaders—eliminating NT `LoaderLock` deadlocks and CWD hijacking, macOS dead-`@rpath` bypasses, Linux flat-namespace symbol hijacking, and NT/glibc static TLS exhaustion—via **in-place extensions** to:
- `include/kira_elf_ldso.h` & `src/runtime/core/kira_elf_ldso.c` (namespace isolation, canonical path containment, two-phase init plan, TLS budget ledger)
- `include/kira_pe.h` & `src/runtime/win32/kira_pe.c` (SafeDLL/KnownDlls resolution audit, `KIRA_PE_DIR_TLS` & `KIRA_PE_DIR_SECURITY` inspection, trust-domain gating)

**Memory Invariant**: **`0 B` `.bss`** (all mutable state caller-allocated; pinned tables in `static const` `.rodata`; zero dynamic allocation in `kira_elf_ldso.c`).

### 5.2 Four Core Clean-Room Mechanisms
1. **Bounded Linker Namespaces (`kira_ldso_ns_t` inside `kira_ldso_graph_t`)**:
   - Each DSO belongs to a `uint8_t ns_id` (`0..7`). Each namespace defines `bool isolated`, `uint32_t trust_domain_id`, up to 4 `permitted_prefixes` (canonical absolute prefixes; any `..` segment or non-canonical relative path is rejected even for direct `'/'` `soname` loads), and a bitmask of linked target namespaces with explicit allowlisted SONAMEs (Android Bionic model).
   - `kira_ldso_resolve_symbol()` and `kira_ldso_resolve_symbol_next()` restrict BFS traversal to the caller's namespace plus explicitly linked allowlisted SONAMEs—stopping cross-namespace symbol interposition at the root.
2. **Unified SafeDLL + Hardened `@rpath` / `DT_RUNPATH` Gate (`kira_pe_audit_dll_load` & hardened `kira_ldso_resolve_soname`)**:
   - **For PE (`kira_pe.c`)**: Adds `kira_pe_is_known_system_dll(name)` (`.rodata` table of core Win32/NT system DLLs: `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `user32.dll`, `gdi32.dll`, `advapi32.dll`, `msvcrt.dll`, `ucrtbase.dll`, `rpcrt4.dll`, `sechost.dll`) and `kira_pe_audit_dll_resolution()` enforcing: (a) `KnownDlls` cannot be shadowed by CWD or app directory unless explicitly permitted by a Proton/Wine override profile (e.g., DXVK/VKD3D graphics DLLs), (b) CWD is **never** searched before system directories (and disabled entirely in hardened mode), and (c) `KIRA_PE_DIR_TLS` + `KIRA_PE_DIR_SECURITY` presence are surfaced in `kira_pe_security_t`.
   - **For ELF (`kira_elf_ldso.c`)**: Hardens direct-path `soname` handling to reject `..` traversal, relative paths under `is_secure`, and paths outside `permitted_prefixes`; adds `trust_domain_id` matching (macOS Library Validation equivalent) so hardened namespaces reject foreign-signed DSOs even if a dead search path becomes writable.
3. **Lock-Free Two-Phase Init Planner (`kira_ldso_plan_init_batch`)**:
   - Separates **Graph Mutation & Snap** (serialized under short lock, zero user callbacks) from **Constructor Dispatch** (runs unlocked in topological postorder).
   - Tracks per-DSO `kira_ldso_init_state_t` (`UNINIT`, `IN_PROGRESS`, `READY`, `FAILED`) and detects re-entrant self-init or cross-thread wait cycles deterministically without holding the global loader lock during `DT_INIT_ARRAY` or `DllMain`.
4. **Deterministic Static/Dynamic TLS Budget Accounting (`kira_ldso_tls_budget_t`)**:
   - Tracks `static_slots_used` / `static_bytes_used` (default cap 64 slots / 16 KiB static TLS surplus) and `dynamic_slots_used` (cap 1,024) per process before mapping/snapping a DSO, returning `KIRA_LDSO_ERR_TLS_EXHAUSTED` cleanly *before* mutating the link map or pinning modules—preventing mid-load partial state and NT5/glibc static TLS exhaustion crashes.

---

## 6. Honest Peer-Reward Score & Verdict

- **Peer-Reward Score**: **86 / 100**
  - *Strengths*: Directly closes real, verified gaps in `kira_elf_ldso.c` (flat global symbol scope, unvalidated direct-path `soname`, missing TLS budget & two-phase init state) and `kira_pe.c` (unparsed `KIRA_PE_DIR_TLS` / `KIRA_PE_DIR_SECURITY`, no `KnownDlls`/SafeDLL hijack audit); grounded in primary NT5/Win2k archive evidence + live `dyld4`/`ld.so`/Bionic designs; maintains strict `0 B` `.bss` and clean in-place C11 modularity.
  - *Deductions (-14)*: KiraOS currently routes Win32 execution through Proton/Wine (`kira_pe_route_t`) rather than executing native PE IAT snapping directly in-kernel, so the PE `KnownDlls`/SafeDLL audit initially acts as a pre-launch security policy gate & Wine override validator rather than an in-process NT `LdrpSnapIAT` replacement; full runtime enforcement of `trust_domain_id` also depends on integrating KiraOS's code-signing verifier at `mmap` time.
- **Verdict**: **`BUILD_NOW`** — The ELF namespace isolation, canonical path containment, two-phase init state machine, TLS budget ledger, and PE `KnownDlls`/TLS/security audit merge cleanly in-place into `kira_elf_ldso.c` and `kira_pe.c` with `0 B` `.bss`, zero breaking API changes, and immediate security hardening for both native ELF daemons and Win32/Proton launches.
<!-- END R1 -->


<!-- BEGIN R2 -->
# Cross-OS Object Manager, Handle Table & Waitable Timer Study — Clean-Room Design for `Kira-ObjHandle-Broker`

## 1. Local Archive Forensic Analysis (Clean-Room Architectural Extraction)

All mechanisms below were extracted directly from the local archives in `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/` via Python `zipfile` inspection without copying proprietary source code.

### 1.1 Exact Zip Paths Inspected

**Windows NT 5.1 (XP SP1) — `nt5src-master.zip`**
- `nt5src-master/Source/XPSP1/NT/base/ntos/ex/handle.c` (3,515 lines; 90,821 B) — Multi-level executive handle table, lock-free lookup, entry lock-bit protocol, strict-FIFO free-handle queue.
- `nt5src-master/Source/XPSP1/NT/base/ntos/ob/obhandle.c` (3,380 lines; 88,442 B) — Object handle creation, duplication, access-mask indexing, per-process handle-count database, and quota charging.
- `nt5src-master/Source/XPSP1/NT/base/ntos/ob/obref.c` (2,735 lines; 69,198 B) — Pointer reference counting, safe interlocked increment, deferred deletion queue, and name-removal check.
- `nt5src-master/Source/XPSP1/NT/base/ntos/ob/obdir.c` (2,730 lines; 80,261 B) — 37-bucket hashed object directory, LUID-scoped device maps, shadow directory fallback, and path parsing.
- `nt5src-master/Source/XPSP1/NT/base/ntos/ex/timer.c` (1,316 lines; 35,426 B) — Executive waitable timer (`ETIMER`), DPC-to-APC expiration pipeline, wake-timer registration, and thread-exit rundown.
- `nt5src-master/Source/XPSP1/NT/base/ntos/inc/ex.h` & `nt5src-master/Source/XPSP1/NT/base/ntos/inc/ob.h` — Handle increment (`HANDLE_VALUE_INC = 4`) and directory bucket count (`NUMBER_HASH_BUCKETS = 37`).

**Windows NT 3.5 — `windows_nt_3_5_source_code-master.zip`**
- `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/EX/HANDLE.C` (1,168 lines; 35,744 B) — Early single-contiguous-array handle table protected by a coarse `ERESOURCE` lock with linear realloc-and-copy growth (`ExpDefaultHandleTableGrowth = 8` or `16`).
- `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/OB/OBHANDLE.C` (1,651 lines; 50,278 B) — Early handle-count vs. pointer-count lifecycle and duplication.
- `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/OB/OBREF.C` (893 lines; 27,321 B) — Pointer-count reference/dereference and deferred remove queue.
- `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/OB/OBDIR.C` (1,087 lines; 33,817 B) — Early flat global object directory without LUID device-map shadowing.
- `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/EX/TIMER.C` (1,115 lines; 32,030 B) — Early waitable timer and thread rundown.

### 1.2 Handle-Table Multi-Level Indexing (NT 3.5 -> NT 5.1 Evolution)

- **NT 3.5 Baseline**: Used a single flat contiguous array (`TableEntries`) indexed by bit-shifting the handle index (`TableIndex << (LogSizeTableEntry + LOG_SIZE_POINTER)`), guarded by a per-table `ERESOURCE` reader/writer lock. Growing the table required holding the exclusive lock, allocating a larger contiguous buffer, copying all entries, and freeing the old array—creating severe lock contention and contiguous-pool fragmentation under high handle counts.
- **NT 5.1 Multi-Level Radix Tree**: Replaced the flat array with a dynamically promoted 1-, 2-, or 3-level radix tree anchored by a single atomic `TableCode` pointer whose low 2 bits encode the tree depth (`LEVEL_CODE_MASK`):
  - **Level 0 (1-level)**: `TableCode & ~3` points directly to a single low-level page holding `LOWLEVEL_COUNT = TABLE_PAGE_SIZE / sizeof(HANDLE_TABLE_ENTRY)` entries (512 entries on 32-bit x86 with 4 KiB pages and 8-byte entries). Lookup is `TableLevel1[Index]`.
  - **Level 1 (2-level)**: `TableCode & ~3` points to a mid-level directory of `MIDLEVEL_COUNT = PAGE_SIZE / sizeof(PHANDLE_TABLE_ENTRY)` pointers (1,024 pointers on 32-bit -> up to 524,288 handles). Lookup splits `Index` into `i = Index / LOWLEVEL_COUNT`, `j = Index % LOWLEVEL_COUNT`, yielding `TableLevel2[i][j]`.
  - **Level 2 (3-level)**: `TableCode & ~3` points to a high-level directory (`HIGHLEVEL_COUNT = 32` slots) of mid-level tables (up to ~16.7 million handles). Lookup splits `Index` by `MIDLEVEL_THRESHOLD = MIDLEVEL_COUNT * LOWLEVEL_COUNT` into `(i, j, k)` for `TableLevel3[i][j][k]`.
- **Lock-Free Lookup & Entry-Level Locking**: `ExpLookupHandleTableEntry` reads `HandleTable->TableCode` with a volatile load and strips the 2-bit tag bits (`HANDLE_VALUE_INC = 4`, so user handle values step by 4 and low 2 bits are ignored during lookup). Instead of locking the whole table during dereference, NT 5.1 steals bit 0 (`EXHANDLE_TABLE_ENTRY_LOCK_BIT = 1`) of the entry's object pointer word as a per-entry spin/pushlock gate (`ExpLockHandleTableEntry` / `ExUnlockHandleTableEntry`), combined with `HandleTableLock[]` pushlocks for table growth and free-list maintenance.
- **Strict-FIFO Reuse Quarantine**: NT 5.1 maintains `FirstFree` and `LastFree` singly linked free chains. When `StrictFIFO` is enabled (`ExSetHandleTableStrictFIFO`), freed slots are pushed onto `LastFree` rather than `FirstFree` and only migrated to `FirstFree` in batches (`ExpMoveFreeHandles`), delaying handle-number reuse to reduce accidental stale-handle aliasing (though NT handles still lack an embedded cryptographic or monotonic generation counter in the user-visible handle integer).

### 1.3 Pointer-Count vs. Handle-Count Separation

A defining invariant of NT's Object Manager (`obhandle.c` and `obref.c`) is the strict separation of **two independent reference counts** in every `OBJECT_HEADER`:
1. **`HandleCount` (User-Visible Handle Lifetime)**: Counts open entries in process handle tables (plus optional per-process tracking via `OBJECT_HANDLE_COUNT_DATABASE` when `MaintainHandleCount` is enabled). When `HandleCount` drops to `0` (`ObpDecrementHandleCount`), the object's type-specific `CloseProcedure` fires immediately, `ExclusiveProcess` ownership is cleared, and `ObpDeleteNameCheck` detaches any non-permanent (`!OBJ_PERMANENT`) name from its parent `OBJECT_DIRECTORY`—making the object unreachable by name or handle even if kernel code still holds raw pointers.
2. **`PointerCount` (Memory Reclamation Lifetime)**: Counts every active reference to the object body, including **one pointer reference per open handle** plus every in-flight kernel reference (`ObReferenceObjectByHandle`, `ObReferenceObjectByPointer`, `ObfReferenceObject`). Memory is reclaimed **only** when `PointerCount` reaches `0` (with an explicit invariant `ASSERT(ObjectHeader->HandleCount == 0)` inside `ObfDereferenceObject`).
3. **Safe Re-Acquisition & Deferred Deletion**:
   - `ObReferenceObjectSafe` uses a compare-and-swap loop (`ObpSafeInterlockedIncrement`) that refuses to increment `PointerCount` if it has already reached `0`, preventing resurrection during concurrent teardown.
   - `ObDereferenceObjectDeferDelete` / `ObpDeferObjectDeletion` pushes zero-ref objects onto a lock-free `ObpRemoveObjectList` worker queue whenever the caller is at elevated IRQL or holds locks that forbid inline `DeleteProcedure` execution.

### 1.4 Namespace Directory & Waitable Timer Mechanisms

- **Hashed Directory & Shadowing (`obdir.c`)**: Each `OBJECT_DIRECTORY` contains `NUMBER_HASH_BUCKETS = 37` singly linked hash chains. Lookup hashes UTF-16 characters (uppercasing when `OBJ_CASE_INSENSITIVE` is set) under a shared directory lock (`ObpLockDirectoryShared`). In NT 5.1, per-logon-session `DeviceMap` namespaces (`ObpLUIDDeviceMapsEnabled`) isolate drive letters and per-user symlinks, falling back to `GlobalDosDevicesDirectory` via `ObpGetShadowDirectory` when an entry is absent locally.
- **Waitable Timers (`ex/timer.c`)**: `ETIMER` wraps a kernel dispatcher `KTIMER` plus a `KAPC` (`TimerApc`), `ActiveTimerListEntry`, `WakeTimerListEntry`, and `Period`. On expiration, the DPC (`ExpTimerDpcRoutine`) signals the dispatcher object (waking `WaitForSingleObject`/`WaitForMultipleObjects` callers) and, if an APC routine was registered, queues `TimerApc` (`KeInsertQueueApc`) to the owning thread. On thread exit, `ExTimerRundown` walks the thread's active timer list, cancels pending timers, removes queued APCs, and drops the timer's pointer reference to prevent dangling APC delivery into a dead thread.

### 1.5 Extracted NT Failure Modes

| Failure Mode | Root Mechanism in NT | Architectural Impact |
|---|---|---|
| **Handle Leaks & Quota Exhaustion** | Unclosed handles pin both `HandleCount > 0` and `PointerCount >= HandleCount`; `OBJ_PROTECT_CLOSE` prevents accidental closure by buggy code but can trap handles if ownership is lost. | Non-paged/paged pool exhaustion, zombie objects kept alive indefinitely, and per-process handle-table growth to Level 2. |
| **Handle-Reuse Aliasing (UAF)** | NT handle values are raw table indices (`Index * 4`) with no embedded generation counter. Even with `StrictFIFO`, once a freed index wraps around, a stale handle silently targets a completely different object. | Cross-object confusion, unintended closure (`CloseHandle` on wrong object), or privilege confusion in multithreaded code. |
| **Namespace Squatting** | Shared global directories (`\BaseNamedObjects`, `\GLOBAL??`) allow an unprivileged process to pre-create a well-known name before a privileged service starts (or hijack a local `DeviceMap` shadow entry before global fallback). | Privilege escalation, IPC redirection, or DoS against privileged services that omit `OBJ_EXCLUSIVE` / proper DACL checks. |
| **Namespace Lookup TOCTOU** | Checking existence and then opening/creating in two separate syscalls—or traversing mutable `SymbolicLink` entries without atomic `OBJ_OPENIF` / reparse validation—allows an attacker to swap the target between check and use. | Arbitrary file/device redirection, symlink races, and cross-session boundary escapes. |
| **Teardown / Callback Races** | Destroying a timer or object while a DPC/APC or worker thread still references it causes kernel UAF if `PointerCount` isn't held across the callback and drained during `ExTimerRundown`. | Use-after-free in timer callbacks or dead-thread APC delivery. |

---

## 2. Live Cross-OS Comparison

| Dimension | Windows NT 5.1 (`ntos/ob` + `ex/handle.c`) | Darwin / XNU Mach (`ipc_space` / `ipc_port`) | Linux (`fdtable` + `pidfd`/`timerfd`) | Android Binder (`binder_proc` / `binder_ref` / `binder_node`) |
|---|---|---|---|---|
| **Handle Token Structure** | 32/64-bit `HANDLE` (`Index * 4`, low 2 bits ignored; no generation counter). | 32-bit `mach_port_name_t`: `index = name >> 8`, 8-bit generation `(name & 0xff) << 24` to catch stale names. | Small non-negative `int` FD (lowest-available POSIX allocation; no generation counter). | 32-bit integer `desc` handle in per-process red-black tree (`refs_by_desc` + `refs_by_node`). |
| **Table Indexing & Concurrency** | 1/2/3-level radix tree (`TableCode` low 2 bits); lock-free lookup + per-entry lock bit (`EXHANDLE_TABLE_ENTRY_LOCK_BIT`). | Flat `is_table` array of `struct ipc_entry` per task (`ipc_space`), grown via `kalloc`; space lock + port lock. | `files_struct` -> RCU-protected `struct fdtable` (`rcu_dereference` lock-free lookup; copy-on-grow freed via `call_rcu`). | Red-black trees per `binder_proc` guarded by `binder_proc_lock` + per-node locks. |
| **Refcount Architecture** | Strict split: `HandleCount` (user handles & name visibility) vs. `PointerCount` (kernel memory lifetime, `ObReferenceObjectSafe`). | Dual layer: per-entry `UREFS` (user-space send-right refcount, capped at `MACH_PORT_UREFS_MAX`) + kernel `ipc_port` refs (`ip_srights`, `ip_mscount`). | `struct file` `f_count` (shared open file description) + RCU grace period / `atomic_inc_not_zero` (`fget_rcu`). | 4-way split on `binder_node`: `internal_strong_refs`, `local_strong_refs`, `local_weak_refs`, `tmp_refs` + per-client `binder_ref` (`data.strong`, `data.weak`). |
| **Capability / Rights Model** | Per-handle `GrantedAccess` bitmask (indexed via `GrantedAccessIndex`); `NtDuplicateObject` supports attenuation or `DUPLICATE_SAME_ACCESS`. | Explicit typed rights: unique `RECEIVE`, copyable `SEND`, single-use `SEND_ONCE`, `PORT_SET`, and `DEAD_NAME`. | Open-file flags (`O_RDONLY`/`O_WRONLY`) + `FD_CLOEXEC`; `pidfd_getfd` duplicates cross-process FDs. | Handle implies remote call capability; strong vs. weak ref controls remote `BBinder` liveness (`BR_ACQUIRE`/`BR_RELEASE`). |
| **Waitable Objects & Timers** | Unified dispatcher header (`KTIMER` inside `ETIMER`) waited via `NtWaitForMultipleObjects`; `ExTimerRundown` cleans up on thread exit. | Ports act as message queues / `kqueue` EVFILT_MACHPORT filters; timers via Mach/kqueue. | `anon_inode` FDs (`timerfd_create`, `pidfd_open`, `eventfd`) unified under `epoll`/`poll`; timer disarms when last FD closes. | No native waitable timer; death notifications (`binder_ref_death`) + `binder_deferred_release` on client exit. |
| **Stale / Death Semantics** | Handle closed -> slot reused (FIFO mitigates but cannot prevent wrap aliasing). | Destroyed receive right turns all remote send rights into `DEAD_NAME` tombstones with optional notification. | Closed FD number is immediately reusable by next `open()` (classic POSIX FD-reuse UAF bug class). | Dead target node triggers `BR_DEAD_BINDER` notification; `binder_deferred_release` sweeps all `binder_ref`s on proc exit. |

---

## 3. KiraOS Current Implementation Audit (`src/runtime/core/kira_obj_table.c`)

Direct inspection of `/working_dir/c_a9eac48f2cc02d52/kiraos-os/src/runtime/core/kira_obj_table.c` (369 lines) and `/working_dir/c_a9eac48f2cc02d52/kiraos-os/include/kira_obj_table.h` (174 lines):

### Strengths Already Present
- **Pure ISO C11, `0 B` `.bss`, zero heap allocations**: All state lives in caller-owned `kira_obj_table_t`.
- **64-bit Generation-Tagged Handles**: `pack_handle()` packs `[gen_id:32 | type:16 | (slot_idx+1):16]` (`gen_id` skips `0` so `KIRA_HANDLE_INVALID == 0` can never alias), eliminating NT's and Linux's handle-reuse UAF class in O(1) time.
- **Strict Rights Attenuation**: Both `kira_obj_duplicate()` and `kira_obj_attenuate()` enforce `(desired & ~granted_mask) == 0` and increment `denied_escalations` on any escalation attempt.
- **Refcount Overflow/Underflow Guards**: `KIRA_OBJ_REFCOUNT_MAX = 65535u` prevents Darwin-style `UREFS` wraparound.

### Concrete Architectural Deficits Identified
1. **No Pointer-Count vs. Handle-Count Separation**: `kira_obj_entry_t` stores only a single `refcount`.
   - *Bug A (Delayed Close)*: If an in-flight broker operation holds `kira_obj_retain()` (`refcount == 2`) and the owner calls `kira_obj_close()`, `refcount` drops to `1` and the handle **remains active and usable by userland** instead of immediately closing the handle slot while keeping the underlying object pinned until the in-flight operation finishes.
   - *Bug B (Revocation UAF)*: `kira_obj_revoke_object()` unconditionally calls `deactivate_slot()` on every matching slot even if an in-flight kernel/broker consumer currently holds a retain (`refcount > 1`).
2. **O(N) Linear-Scan Allocation & No FIFO Quarantine**: `kira_obj_alloc()` scans `0..127` linearly and immediately recycles slot `0` on the next allocation. A 2-index intrusive FIFO freelist (`free_head`, `free_tail`) makes allocation O(1) and maximizes generation-gap spacing.
3. **Missing Per-Handle Lifecycle Flags**: No `PROTECT_CLOSE` (NT), `CLOEXEC`/`NO_INHERIT` (Linux), `DEAD_NAME` tombstone (Mach/Binder), or `DUPLICATE_CLOSE_SOURCE` atomic move semantics.
4. **No Owner-Exit Rundown**: No `kira_obj_rundown_owner(tbl, owner_uid)` sweep to cleanly close all handles and disarm waitable timers owned by an exiting process/thread (analogous to NT `ExTimerRundown` + Binder `binder_deferred_release`).
5. **No Scoped Namespace or Waitable-Timer Binding**: No namespace directory table with owner-scoped isolation, atomic `CREATE_EXCLUSIVE` / `OPEN_IF` squatting defense, or waitable-timer deadline/period/armed state integrated with handle teardown.
6. **Code-Quality Hygiene**: `include/kira_obj_table.h` lines 13–18 still contain internal numeric prefixes (`N133`, `N123`, `N120`) that must be scrubbed when upgrading in place.

---

## 4. Adversarial 3-Question Self-Q&A

### Q1: Why not adopt NT's 3-level paged radix tree directly inside `kira_obj_table.c`?
**Answer**: NT's 3-level radix tree requires dynamic paged-pool allocations (`ExAllocatePoolWithTag`) to support 16M handles per process. KiraOS's core runtime handle table enforces a strict **`0 B` `.bss`, zero-heap-allocation, caller-owned struct** invariant for deterministic embedded/bare-metal and sandboxed sub-runtime execution. Instead of heap-allocated radix pages, `Kira-ObjHandle-Broker` keeps O(1) direct indexing on a fixed caller-owned backing table while adding an **O(1) intrusive strict-FIFO freelist** (`free_head`/`free_tail` stored in `uint16_t` next indices inside inactive slots) and optional two-level fixed-chunk indirection only when a caller opts into a larger slab—preserving `0 B` `.bss` and zero heap usage.

### Q2: How do we separate `HandleCount` from `PointerCount` without introducing a separate heap-allocated `OBJECT_HEADER`?
**Answer**: Embed a compact, fixed-capacity **Object Control Block (OCB)** array (`kira_obj_ocb_t objects[KIRA_OBJ_MAX_OBJECTS]`) directly inside the caller-owned `kira_obj_table_t` (or a sibling `kira_obj_broker_t` composed over `kira_obj_table_t`). Each handle slot stores an `ocb_idx` (replacing raw untrusted `object_id` scans).
- Every active handle slot contributes `+1` to `ocb->handle_count` and `+1` to `ocb->pointer_count`.
- An in-flight broker operation acquires an internal pin via `kira_obj_pin()` (`ocb->pointer_count++` only, guarded by `ocb->pointer_count > 0` safe-increment semantics like NT's `ObReferenceObjectSafe`).
- `kira_obj_close()` **immediately** invalidates the handle slot (bumping `gen_id`, pushing to FIFO tail) and decrements `ocb->handle_count` and `ocb->pointer_count`. When `ocb->handle_count == 0`, the object's namespace binding is unlinked (unless `PERMANENT`), any bound waitable timer is disarmed, and remote handles transition to `DEAD_NAME` tombstones—while the OCB memory stays valid until `ocb->pointer_count` reaches `0` via `kira_obj_unpin()`. This eliminates both Bug A (delayed close) and Bug B (revocation UAF) with zero heap allocations.

### Q3: How does `Kira-ObjHandle-Broker` stop namespace squatting and TOCTOU races across NT, Linux, Mach, and Binder workloads?
**Answer**: Three hard invariants enforced atomically inside a single broker call:
1. **Per-Owner Namespace Partitioning (No Shared Global Writable Root)**: Every named binding is keyed by `(namespace_id, normalized_name_hash)` where `namespace_id` binds to the session/owner domain (analogous to NT's LUID `DeviceMap`), with read-only fallback to a system namespace only when explicitly flagged—never allowing an unprivileged caller to shadow or squat a privileged service name.
2. **Atomic Create-or-Open Disposition**: `kira_obj_bind_name()` accepts explicit disposition flags (`CREATE_EXCLUSIVE`, `OPEN_EXISTING`, `OPEN_OR_CREATE`) and verifies owner/rights in a single atomic step—eliminating check-then-create TOCTOU windows.
3. **Immutable-Target Generation Binding**: Each directory entry stores `(ocb_idx, ocb_gen)` rather than a mutable path string or symlink pointer, so unlinking and recreating a name increments `ocb_gen` and prevents symlink-swap redirection against in-flight opens.

---

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-ObjHandle-Broker`

### 5.1 In-Place Merge Target & Constraints
- **Merge Target**: In-place upgrade of `/working_dir/c_a9eac48f2cc02d52/kiraos-os/include/kira_obj_table.h` and `/working_dir/c_a9eac48f2cc02d52/kiraos-os/src/runtime/core/kira_obj_table.c` (plus unit tests in `tests/runtime/test_obj_table.c`).
- **Hard Invariants**: Pure ISO C11, **`0 B` `.bss`** (zero mutable static/global state), **zero heap allocations**, O(1) handle lookup/alloc/free, deterministic worst-case latency, and clean contributor-grade naming/comments (scrubbing all legacy wave/number prefixes from `kira_obj_table.h`).

### 5.2 Core Data Model (Clean-Room C11 Architecture)

```c
/* Handle attribute flags (per-slot) */
#define KIRA_OBJ_ATTR_PROTECT_CLOSE  (1u << 0)  /* Rejects user close until cleared */
#define KIRA_OBJ_ATTR_CLOEXEC        (1u << 1)  /* Auto-close on exec/spawn boundary */
#define KIRA_OBJ_ATTR_DEAD_NAME      (1u << 2)  /* Target OCB closed; tombstone only */

/* Namespace bind disposition flags */
#define KIRA_OBJ_BIND_CREATE_EXCL    (1u << 0)  /* Fail if name exists (anti-squat) */
#define KIRA_OBJ_BIND_OPEN_EXISTING  (1u << 1)  /* Open only; never create */
#define KIRA_OBJ_BIND_PERMANENT      (1u << 2)  /* Retain name when handle_count == 0 */

/* Object Control Block: separates user handle lifetime from kernel pointer lifetime */
typedef struct {
    uint64_t        object_id;
    int64_t         native_id;
    uint32_t        owner_uid;
    uint32_t        ocb_gen;        /* Monotonic OCB generation (anti-resurrection) */
    uint32_t        handle_count;   /* Active user handles referencing this OCB */
    uint32_t        pointer_count;  /* handle_count + active in-flight broker pins */
    uint32_t        weak_count;     /* Remote dead-name watchers (Mach/Binder) */
    uint64_t        timer_deadline_ns; /* 0 if unarmed / non-timer */
    uint64_t        timer_period_ns;   /* 0 for one-shot waitable timer */
    uint32_t        timer_expirations; /* Signals accumulated (timerfd/ETIMER parity) */
    kira_obj_type_t type;
    uint8_t         flags;          /* Permanent, signaled, armed, dying */
    bool            in_use;
} kira_obj_ocb_t;
```

### 5.3 Five Unified Broker Capabilities
1. **O(1) Strict-FIFO Handle Slot Ring**: Inactive slots form an intrusive FIFO queue (`free_head`, `free_tail`, `next_free` uint16 index). `kira_obj_alloc()` pops `free_head` in O(1); `deactivate_slot()` bumps `gen_id` and pushes to `free_tail` in O(1), maximizing reuse distance alongside the 32-bit generation guard.
2. **True HandleCount / PointerCount Split**:
   - `kira_obj_pin(tbl, handle, &pin_token)` atomically verifies the handle, checks `ocb->pointer_count > 0` (safe increment), and increments `pointer_count` without touching `handle_count`.
   - `kira_obj_close(tbl, handle)` enforces `!KIRA_OBJ_ATTR_PROTECT_CLOSE`, immediately deactivates the handle slot, decrements `handle_count` and `pointer_count`, and triggers `on_zero_handles` (unlink non-permanent name, disarm waitable timer, mark remaining remote watchers `KIRA_OBJ_ATTR_DEAD_NAME`) while preserving the OCB until `kira_obj_unpin()` drops `pointer_count` to `0`.
   - `kira_obj_duplicate()` supports `KIRA_OBJ_DUP_CLOSE_SOURCE` (atomic move with attenuation, matching NT's `DUPLICATE_CLOSE_SOURCE`).
3. **Scoped Anti-Squatting Namespace Directory**: Fixed 37-bucket (or 64-slot open-addressed FNV-1a) directory inside the broker keyed by `(namespace_uid, name_hash)` with atomic `CREATE_EXCL` / `OPEN_EXISTING` resolution and `(ocb_idx, ocb_gen)` binding—zero symlink TOCTOU and zero cross-user squatting.
4. **Unified Waitable Timer Engine**: Native `KIRA_OBJ_TIMER` support (`kira_obj_timer_arm`, `kira_obj_timer_cancel`, `kira_obj_timer_tick`) providing NT `ETIMER` periodic/one-shot signaling and Linux `timerfd` expiration-count semantics, automatically disarmed when `handle_count == 0` or on owner rundown.
5. **Deterministic Owner Rundown (`kira_obj_rundown_owner`)**: Single-pass sweep on process/thread exit that closes all handles belonging to `owner_uid`, disarms owned timers, converts peer references to `DEAD_NAME` tombstones, and leaves only externally pinned OCBs alive until their in-flight pins release.

---

## 6. Peer-Reward Evaluation & Verdict

- **Honest Peer-Reward Score**: **88 / 100**
  - *Strengths (+)*: Directly solves two real lifetime bugs in the existing `kira_obj_table.c` (delayed close under retain, revocation-vs-pin UAF), eliminates O(N) allocation scans, adds unified NT/Mach/Linux/Binder death & timer rundown semantics, and stays strictly `0 B` `.bss` / zero-heap / ISO C11 as an in-place merge.
  - *Deductions (-12)*: Fixed-size caller-owned tables still require callers needing >128–512 concurrent handles to compose multiple broker slabs or bump `KIRA_OBJ_MAX_SLOTS` at compile time, and lock-free multi-threaded SMP access (C11 `<stdatomic.h>` entry lock bits / RCU-style epoch reclamation) is deferred to the kernel-mode SMP phase rather than single-threaded runtime tests.
- **Verdict**: **`BUILD_NOW`**
  - `kira_obj_table.c` is already wired into `kira_t3_run_wiring.c` and tested by `tests/runtime/test_obj_table.c`. Merging `Kira-ObjHandle-Broker` in place immediately hardens cross-OS handle brokering (NT, Mach, Binder, Linux) with minimal blast radius and zero memory-model regression.
<!-- END R2 -->


<!-- BEGIN R3 -->
# Cross-OS Page Cache & Writeback Architecture Study: NT Cache Manager vs. macOS UBC/APFS, Linux 6.12+ Folio/MGLRU, and Android F2FS

**Role:** Local-Archive + Live Cross-OS Research Subagent R3 (KiraOS v0.1.0-alpha)  
**Clean-Room Compliance:** All local NT archive findings were derived by direct Python `zipfile` structural inspection of primary source archives. Zero proprietary code is reproduced; all descriptions capture architectural mechanisms, state transitions, invariants, and failure modes only.

---

## 1. Local Archive Analysis: Windows NT Cache Manager (NT 3.5 vs. NT 5 / XP SP1)

### 1.1 Exact Archive & Zip Paths Inspected
Archive directory: `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/`

| Archive | Exact Zip Member Path | Size | Primary Mechanisms Inspected |
| :--- | :--- | ---: | :--- |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/inc/cache.h` | 15 KB | `VACB_MAPPING_GRANULARITY` (256 KiB), `VACB_OFFSET_SHIFT` (18) |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/cache/cc.h` | 58,113 B | Multilevel VACB shift/depth, lazy-writer delays, `MAX_READ_AHEAD` (8 MiB), `DEFERRED_WRITE` |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/cache/vacbsup.c` | 92,176 B | 256 KiB VACB mapping, 7-bit radix tree, `CcVacbFreeList`/`CcVacbLru`, `CcWaitOnActiveCount` |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/cache/lazyrite.c` | 26,733 B | `CcLazyWriteScan`, predictive dirty-page budget, `CcQueueThrottle`, collision delay |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/cache/cachesub.c` | 204,213 B | `CcScheduleReadAhead`, `CcPerformReadAhead`, `CcFlushCache`, `ExAcquireSharedStarveExclusive` |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/cache/copysup.c` | 70,436 B | `CcCanIWrite`, `CcDeferWrite`, `CcPostDeferredWrites`, `CcDeferredWrites` queue |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/cache/fssup.c` | 112,394 B | `CcDirtyPageThreshold` & `CcDirtyPageTarget` sizing, `CcPurgeCacheSection` |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/fs/ntfs/fsctrl.c` | 593,752 B | `FSCTL_LOCK_VOLUME`, `FSCTL_SET_COMPRESSION`, `FSCTL_SET_SPARSE` flush/purge coherency |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/fs/fastfat/fsctrl.c` | 176,760 B | `FSCTL_LOCK_VOLUME`, `CcUninitializeCacheMap` sync-uninit deadlock avoidance |
| `nt5src-master.zip` | `nt5src-master/Source/XPSP1/NT/base/ntos/io/iomgr/fsctrl.c` | 3,081 B | I/O Manager `NtFsControlFile` dispatch entry |
| `windows_nt_3_5_source_code-master.zip` | `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/CACHE/CC.H` | 38,847 B | Early `LAZY_WRITER_MAX_AGE_TARGET` (4), `MAX_READ_AHEAD` (`MM_MAXIMUM_DISK_IO_SIZE`) |
| `windows_nt_3_5_source_code-master.zip` | `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/CACHE/VACBSUP.C` | 29,593 B | Flat `SharedCacheMap->Vacbs[]` array, `PREALLOCATED_VACBS`, single-level LRU |
| `windows_nt_3_5_source_code-master.zip` | `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/CACHE/LAZYRITE.C` | 19,691 B | 4-pass lazy-writer scan loop and foreground dirty-rate estimator |
| `windows_nt_3_5_source_code-master.zip` | `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/CACHE/CACHESUB.C` | 152,823 B | Early 2-history read-ahead and `CcFlushCache` lock ordering |
| `windows_nt_3_5_source_code-master.zip` | `windows_nt_3_5_source_code-master/windows_nt_3_5_source_code/NT-782/PRIVATE/NTOS/NTFS/FSCTRL.C` | 128,391 B | Early NTFS volume/stream cache purge paths |

### 1.2 256 KiB VACB View Mapping Architecture
Unlike Unix block-buffer caches, Windows NT implements a **virtual, file-stream-oriented cache** unified with the Memory Manager (`Mm`).
- **Fixed 256 KiB Views:** Each Virtual Address Control Block (`VACB`) represents a 256 KiB (`0x40000`, `1 << 18`) file-offset-aligned window mapped into kernel System Cache virtual address space via `MmMapViewInSystemCache`. Because cached I/O and `mmap` (`CreateFileMapping`) share the same underlying section object (`SectionObjectPointer`), physical pages remain coherent between buffered `ReadFile`/`WriteFile` and memory-mapped views.
- **Evolution from NT 3.5 Flat Array to NT 5 Multilevel Radix Tree:**
  - In **NT 3.5 (`VACBSUP.C`)**, `SharedCacheMap->Vacbs` was a flat array of `PVACB` pointers (with inline `PREALLOCATED_VACBS` for small files). Multi-gigabyte files required large contiguous non-paged pool allocations.
  - In **NT 5 (`vacbsup.c`, `cc.h`)**, once a file exceeds the first-level span (`VACB_SIZE_OF_FIRST_LEVEL = 1 << (18 + 7) = 32 MiB`), NT switches to a **7-bit-per-level radix tree** (`VACB_LEVEL_SHIFT = 7`, 128 pointers per level block). Each level block carries a trailing `VACB_LEVEL_REFERENCE` counter (tracking active/mapped children) and interleaves Buffer Control Block (BCB) list heads at 512 KiB granularity (`SIZE_PER_BCB_LIST = 2 * VACB_MAPPING_GRANULARITY`).
- **LRU Recycling & Active Reference Counting:** Free VACB descriptors sit on `CcVacbFreeList`; mapped-but-idle VACBs (`ActiveCount == 0`) sit on `CcVacbLru`. On a cache view miss (`CcGetVacbMiss`), the Cache Manager pops a free slot or steals the oldest zero-active VACB from `CcVacbLru`, unmapping its previous 256 KiB view (`CcUnmapVacb`). Active readers/writers increment both `Vacb->Overlay.ActiveCount` and `SharedCacheMap->VacbActiveCount`; teardown or purge operations block on `SharedCacheMap->WaitOnActiveCount` via `CcWaitOnActiveCount` until all active views drain.

### 1.3 Lazy-Writer Dirty-Page Throttling & Predictive Write Budget
- **Threshold Sizing (`fssup.c`):** At boot, `CcDirtyPageThreshold` is scaled to physical memory (1/8 RAM on small-memory machines, 1/4 on medium, 3/8 on large, bounded by `MmSystemCacheWs.MaximumWorkingSetSize`). `CcDirtyPageTarget` is fixed at **75% (3/4)** of `CcDirtyPageThreshold`.
- **Periodic Scan Cadence (`lazyrite.c`):** A kernel DPC (`CcScanDpc`) fires every **1 second** (`LAZY_WRITER_IDLE_DELAY = 10,000,000` 100ns ticks) to queue `CcLazyWriteScan` on a worker thread. If a file lock collides during write-behind, the rescan backs off to **100 ms** (`LAZY_WRITER_COLLISION_DELAY = 1,000,000`).
- **Predictive Budget Formula (`CcLazyWriteScan`):**
  1. Baseline drain: `PagesToWrite = CcTotalDirtyPages / LAZY_WRITER_MAX_AGE_TARGET` (8 passes in NT 5 $\approx$ 8 s drain; 4 passes in NT 3.5 $\approx$ 4 s drain).
  2. Foreground dirty-rate estimate: `ForegroundRate = max(0, (CcTotalDirtyPages + CcPagesWrittenLastTime) - CcDirtyPagesLastScan)`.
  3. Next-interval projection: `EstimatedDirtyNextInterval = CcTotalDirtyPages - PagesToWrite + ForegroundRate`.
  4. Overshoot correction: If `EstimatedDirtyNextInterval > CcDirtyPageTarget`, the full overshoot (`EstimatedDirtyNextInterval - CcDirtyPageTarget`) is added to `PagesToWrite`.
- **Foreground Write Gate (`copysup.c`):** Before dirtying cache pages, filesystems call `CcCanIWrite`. It denies immediate writes when `CcTotalDirtyPages + PagesToWrite >= CcDirtyPageThreshold`, when `MmAvailablePages` drops below critical headroom, or when `CcDeferredWrites` is already non-empty (unless `Retrying` is set). Callers then enqueue a `DEFERRED_WRITE` via `CcDeferWrite` (tail-inserted for normal writers, head-inserted for retrying writers). `CcPostDeferredWrites` drains queued writers whenever `CcLazyWriteScan` or `CcFlushCache` frees dirty budget.

### 1.4 Read-Ahead Heuristics (`cachesub.c`)
Each open file handle owns a `PRIVATE_CACHE_MAP` maintaining a 2-slot access history (`FileOffset1`/`BeyondLastByte1`, `FileOffset2`/`BeyondLastByte2`) and two pipelined async read-ahead slots (`ReadAheadOffset[0..1]`, `ReadAheadLength[0..1]`):
1. **Explicit Sequential (`FO_SEQUENTIAL_ONLY`):** Unconditionally pipelines two aligned chunks ahead (`ReadAheadOffset[0]` and `[1]`).
2. **Detected Sequential:** If the current read starts within `NOISE_BITS` of `BeyondLastByte2` and the prior read started within `NOISE_BITS` of `BeyondLastByte1`, `CcScheduleReadAhead` schedules an async read-ahead chunk (`ReadAheadGranularity`, default 64 KiB, scaling up to `MAX_READ_AHEAD` = **8 MiB** in NT 5 vs. `MM_MAXIMUM_DISK_IO_SIZE` [64 KiB] in NT 3.5).
3. **Constant-Stride Prediction:** If `(NewOffset - FileOffset2) == (FileOffset2 - FileOffset1)` (supporting both forward and backward fixed-stride scans), NT predicts the next offset as `(2 * NewOffset) - FileOffset2`, rounded down to `PAGE_SIZE`.
4. **Random Suppression:** `FO_RANDOM_ACCESS` disables scheduling entirely. Actual fault-in runs asynchronously via `CcPerformReadAhead`.

### 1.5 Observed Failure Modes in NT Cache Manager
1. **Global Write-Throttle Starvation & Head-of-Line (HoL) Blocking:** In `copysup.c`, `CcCanIWrite` checks `IsListEmpty(&CcDeferredWrites)` globally so small writes cannot starve large requests. While fair on a single spindle, on multi-device or mixed-latency workloads a single slow volume (or `LimitModifiedPages`-throttled network/paging write) holds `CcDeferredWrites` non-empty and stalls unrelated fast-NVMe or interactive writers. Additionally, `lazyrite.c` sets `CcQueueThrottle = TRUE` during `EventSet` barriers, collapsing the entire lazy-writer worker pool to a single thread.
2. **Cache-Coherency & Lock-Inversion Deadlocks:**
   - **FCB vs. Cache/MM Lock Ordering:** Normal I/O acquires filesystem locks (`MainResource` / `PagingIoResource`) before calling into `Cc`/`Mm`, whereas lazy write-behind and modified-page writing start inside `Cc`/`Mm` and call back into the filesystem (`AcquireForLazyWrite`, `AcquireForCcFlush`). `cachesub.c` must use `ExAcquireSharedStarveExclusive` and `&CcNoDelay` to avoid deadlocking against foreground writers.
   - **`fsctrl.c` Purge & Sync-Uninit Deadlocks:** In `fastfat/fsctrl.c` and `ntfs/fsctrl.c` (`FSCTL_LOCK_VOLUME`, `FSCTL_SET_COMPRESSION`, `FSCTL_SET_SPARSE`), calling synchronous `CcUninitializeCacheMap` while holding volume/FCB locks deadlocks against lazy-writer threads blocked on those same FCB locks. Furthermore, `CcPurgeCacheSection` fails coherency whenever any user-mapped section or pinned VACB (`ActiveCount > 0`) remains active, requiring the filesystem to close off the paging I/O path first.

---

## 2. Live Cross-OS Architecture Comparison

| Dimension | Windows NT 5 Cache Manager | macOS / iOS XNU UBC + APFS | Linux 6.12+ Folio Page Cache + MGLRU | Android F2FS Writeback |
| :--- | :--- | :--- | :--- | :--- |
| **Cache Unit & Indexing** | 256 KiB fixed kernel VA views (`VACB`) in 7-bit radix tree | Unified Buffer Cache (UBC) sharing Mach VM pages + compressor; cluster I/O (`vfs_cluster.c`) | Variable-order `struct folio` (4 KiB–2 MiB) in XArray; `write_begin`/`write_end` folio-native since 6.12 | 4 KiB/folio page cache split across data, node, and meta address spaces |
| **Bypass / Streaming Hint** | `FILE_FLAG_NO_BUFFERING`, `FO_SEQUENTIAL_ONLY`, `FO_RANDOM_ACCESS` | Per-fd `fcntl(F_NOCACHE)` (`VNOCACHE_DATA`); `F_RDADVISE` | `O_DIRECT`, `posix_fadvise(SEQUENTIAL/RANDOM/DONTNEED)`, `madvise` | `O_DIRECT`, `fadvise`, Android `lmkd` + MGLRU |
| **Dirty Throttling** | Global `CcDirtyPageThreshold` (1/8–3/8 RAM) + predictive 8-pass lazy writer + `CcDeferredWrites` | Mach VM memory pressure + `cluster_write` throttling + `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` | Per-BDI + cgroup-v2 `balance_dirty_pages()` (`dirty_background_ratio` 10%, `dirty_ratio` 20%, 30 s expire) | `f2fs_write_meta_pages` batching + `f2fs_balance_fs` + foreground/background GC (`gc_urgent` 0/1/2) |
| **Eviction Policy** | `CcVacbLru` (VA views) + MM working-set trimmer | Greedy UBC + Mach active/inactive/speculative + VM compressor | Multi-Gen LRU (`MIN..MAX_NR_GENS`, atomic-flag FD tiers, PID refault controller, Bloom-filter PT walks, `min_ttl_ms`) | Linux MGLRU + Android `lmkd` PSI triggers |
| **Primary Failure Modes** | Global `CcDeferredWrites` HoL starvation; `CcQueueThrottle` single-threading; FCB/Cc lock-inversion deadlocks | Cold `mmap` UBC lock contention (0.69 GB/s vs. 6.66 GB/s `F_NOCACHE` pread); APFS `cluster_write_copy` head-zero-fill fallback causing sparse over-allocation even under `F_NOCACHE` | Large-RAM `%` dirty-ratio cliffs (tens of GiB dirty -> D-state stalls); removal of `aops->writepage` causing MGLRU dirty-folio OOM on laggy flushers (cgroup v1 fix, 2026); large-folio refcount wrap hazard | Coarse-grained `f2fs_write_checkpoint()` stalling mutating syscalls up to ~293 ms; GC/writeback amplification under low free space |

---

## 3. KiraOS Current Implementation Audit (`src/common/kira_mglru_psi.c`)

Inspected `/working_dir/c_a9eac48f2cc02d52/kiraos-os/src/common/kira_mglru_psi.c` (286 lines) and `include/kira_mglru_psi.h` (53 lines).
- **Footprint & Hygiene:** Zero file-scope mutable globals (`0 B` `.bss`). Clean unprivileged fallback (`is_unprivileged_sysfs_err`) when sysfs is read-only or absent.
- **Current Capabilities:**
  - MGLRU sysfs activation (`0x0007` mask, `min_ttl_ms = 1000` ms) via `kira_mglru_apply_live`.
  - PSI trigger formatting (`some 150000 1000000`, `full 70000 1000000`) and threshold classification (`kira_psi_classify`, `kira_psi_classify_bp`).
  - Fast OOM teardown (`kira_process_mrelease_pidfd`) and secret memory isolation (`kira_secret_alloc`/`kira_secret_burn` via `memfd_secret` with `MADV_DONTDUMP`/`MADV_WIPEONFORK`/`mlock` fallback).
  - Self-test (`kira_mglru_psi_selftest`) wired into `kira_init.c` and `kira_ctl_main.c`; `kira_waydroid.c` consumes `kira_psi_classify_bp`.
- **Architectural Blind Spot:** KiraOS currently tunes **eviction** (MGLRU) and monitors **memory stall pressure** (PSI), but has **zero page-cache writeback pacing, dirty-byte capping, streaming read-ahead/bypass advice, or dirty-folio anti-OOM coupling**. On a 16–64 GiB desktop/laptop running AI model loads, game asset streaming, or Waydroid containers, default Linux `dirty_ratio = 20%` allows 3.2–12.8 GiB of dirty pages to pile up before abruptly stalling interactive threads in D-state—or triggering premature MGLRU `min_ttl_ms` OOM kills when the flusher falls behind.

---

## 4. Adversarial 3-Question Self-Q&A

**Q1: Why not implement a custom 256 KiB VACB-style page cache or dirty-write queue inside KiraOS userspace daemons?**  
*Answer:* A userspace block/view cache duplicates the Linux 6.12+ folio page cache, doubles RAM consumption, and breaks coherence with `mmap` consumers (compositor shaders, AI weight maps, Waydroid). The right abstraction on Linux is a **stateless (`0 B` `.bss`) kernel-knob & per-fd advisor** that steers Linux's folio cache, `balance_dirty_pages`, and MGLRU using proven NT predictive math and APFS `F_NOCACHE` discipline.

**Q2: Won't tight byte-capped `vm.dirty_bytes` hurt sequential NVMe throughput, or cause `min_ttl_ms` OOM kills during heavy writes?**  
*Answer:* Static low caps hurt throughput, and static high `min_ttl_ms` (1000 ms) combined with dirty-folio backlog causes premature OOM kills (the exact Linux 6.12+ MGLRU regression seen after `aops->writepage` removal). The fix is **bandwidth-coupled dynamic sizing**: set `dirty_background_bytes` to ~250 ms of measured/configured device write bandwidth and `dirty_bytes` to ~750 ms (clamped to `[16 MiB, 12.5% RAM]`), and automatically relax `min_ttl_ms` (`1000 ms -> 250 ms`) plus shorten `dirty_writeback_centisecs` (`500 -> 100`) whenever `(Dirty + Writeback) / MemAvailable >= 15%` under `ELEVATED`/`CRITICAL` PSI.

**Q3: How do we eliminate NT-style global `CcDeferredWrites` head-of-line starvation and `fsctrl.c` lock-inversion deadlocks?**  
*Answer:* Never serialize unrelated writers behind a single global deferral list. Instead, issue **per-stream non-blocking sliding-window flushes** (`sync_file_range(fd, off, len, SYNC_FILE_RANGE_WRITE)`) and **per-fd cache hints** (`POSIX_FADV_DONTNEED` behind sequential cursors, `O_DIRECT` recommendation for cold >16 MiB archives). Enforce a strict lock-order invariant: callers must drop any internal daemon/inode mutexes before invoking blocking flush/reclaim helpers.

---

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-PageCache-Advisor`

### 5.1 In-Place Merge Target & Constraints
- **Merge Target:** `src/common/kira_mglru_psi.c` and `include/kira_mglru_psi.h` (unit tests extended in `tests/common/test_mglru_psi.c`).
- **Memory & Style Contract:** `0 B` `.bss` (zero static mutable state; all tracking lives in caller-owned stack/struct values), C11 strict (`-Wall -Wextra -Werror`), graceful unprivileged sysfs/procfs degradation, zero wave-number jargon.

### 5.2 Clean-Room Data Structures & API (In-Place Addition to `kira_mglru_psi.h`)
1. **`kira_pcache_profile_t`:** Workload class enum (`KIRA_PCACHE_INTERACTIVE`, `KIRA_PCACHE_STREAMING_READ`, `KIRA_PCACHE_BULK_WRITE`, `KIRA_PCACHE_RANDOM_MMAP`).
2. **`kira_pcache_dirty_plan_t`:** Output of `kira_pcache_compute_dirty_plan(uint64_t mem_avail_bytes, uint32_t storage_bw_mib_s, uint64_t dirty_bytes, uint64_t prev_dirty_bytes, uint64_t prev_written_bytes, kira_psi_level_t psi)`:
   - Computes bandwidth-bounded `dirty_bg_bytes` (`bw * 0.25 s`) and `dirty_hard_bytes` (`bw * 0.75 s`), clamped to `[16 MiB, mem_avail / 8]`.
   - Applies an **NT-inspired predictive 8-pass overshoot estimator**: projects next-second dirty volume from observed foreground dirtying rate and outputs `recommended_flush_bytes` (for async `sync_file_range` pacing before Linux enters D-state `balance_dirty_pages`).
   - Outputs `recommended_min_ttl_ms` and `writeback_centisecs`: drops `min_ttl_ms` to `250 ms` and tightens writeback cadence to `100 cs` (1 s) when dirty+writeback exceeds 15% of `mem_avail_bytes` under `ELEVATED`/`CRITICAL` PSI, preventing MGLRU dirty-folio OOM storms.
3. **`kira_pcache_stream_t` (40 B caller-owned struct):** Tracks 2-slot `(offset, end)` history (`off[2]`, `end[2]`, `ra_window_bytes`, `last_flushed_end`) for `kira_pcache_advise_read(int fd, kira_pcache_stream_t *st, uint64_t off, uint32_t len)`:
   - **Sequential hit** (2 consecutive contiguous reads within 4 KiB noise tolerance): issues `POSIX_FADV_SEQUENTIAL`, doubles `ra_window_bytes` from 64 KiB up to 8 MiB, and calls `POSIX_FADV_DONTNEED` on the trailing window behind the cursor to avoid UBC/page-cache bloat.
   - **Constant-stride hit** (`off - off[1] == off[1] - off[0]`): issues targeted `POSIX_FADV_WILLNEED` at `2 * off - off[1]` (page-aligned).
   - **Random / large cold read:** issues `POSIX_FADV_RANDOM` and returns `KIRA_PCACHE_HINT_DIRECT_IO` when stream size exceeds 16 MiB without reuse (matching APFS `F_NOCACHE` discipline).
4. **`kira_pcache_apply_sysctls(const kira_pcache_dirty_plan_t *plan, bool *out_applied)`:** Writes `/proc/sys/vm/dirty_background_bytes`, `/proc/sys/vm/dirty_bytes`, and `/proc/sys/vm/dirty_writeback_centisecs` via the existing `write_sysfs_str` helper with identical unprivileged `-EACCES`/`-EROFS`/`-ENOENT` graceful no-op semantics.

---

## 6. Honest Peer-Reward Score & Verdict

- **Peer-Reward Score:** **87 / 100**
  - *Strengths (+):* Grounded in exact NT 3.5/NT 5 Cache Manager mechanics (`vacbsup.c`, `lazyrite.c`, `cachesub.c`, `copysup.c`, `fssup.c`, `fsctrl.c`) and 2025–2026 Linux 6.12+ MGLRU / APFS / F2FS realities; solves two concrete real-world failure modes (large-RAM D-state writeback cliffs and MGLRU dirty-folio OOM) with `0 B` `.bss` and clean in-place merge into `src/common/kira_mglru_psi.c`.
  - *Deductions (-13):* Sysctl writeback knobs (`/proc/sys/vm/dirty_*`) remain host-wide rather than per-cgroup, and unprivileged container runs can only apply per-fd `posix_fadvise`/`sync_file_range` hints (not global `vm.dirty_*_bytes`); real NVMe vs. slow-USB bandwidth auto-probing is deferred to caller configuration to avoid I/O overhead in `common/`.
- **Verdict:** **`BUILD_NEXT`** — High-value, low-risk in-place upgrade to `kira_mglru_psi.c` ready to implement immediately after current P0 kernel/compositor priorities without disturbing the green v0.1.0-alpha baseline.
<!-- END R3 -->


<!-- BEGIN R4 -->
# KiraOS Research Study R4: WinSxS / Fusion & Cross-OS Transactional Bundle Manifests -> `Kira-BundleTxn-Manifest`

- **Target System:** KiraOS v0.1.0-alpha (`src/pkg/kira_txpkg.c`, `src/pkg/kira_store.c`)
- **Archive Inspected (Clean-Room):** `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip`
- **Clean-Room Compliance:** Architectural mechanisms, data flows, and failure modes extracted directly from primary archive inspection; zero proprietary source code copied.

---

## 1. Local Archive Clean-Room Analysis: Windows Side-by-Side (WinSxS / Fusion)

Direct `zipfile` inspection of `nt5src-master.zip` (`302,535` total entries; `1,252` under `base/win32/fusion/`, `2,446` under `admin/darwin/`) identified the core WinSxS assembly identity, cryptographic verification, transactional install, protection, and uninstall subsystems under `nt5src-master/Source/XPSP1/NT/base/win32/fusion/`.

### 1.1 Exact Archive Paths & Architectural Mechanisms

| Exact Zip Path (`nt5src-master/Source/XPSP1/NT/...`) | Lines | Architectural Role & Data Flow |
| :--- | ---: | :--- |
| `base/win32/fusion/id/sxsid.cpp` | 447 | Canonicalizes assembly identity tuples (`name`, `version`, `processorArchitecture`, `language`, `publicKeyToken`) and caches a lazy-evaluated identity hash (`HashDirty` flag) for store path lookup and equality checks. |
| `base/win32/fusion/sxs/hashfile.cpp` | 769 | Install-time and WFP-scan file hashing. Maps algorithm strings (`SHA1`, `SHA`, `MD5`, `MD4`, `MD2`, `MAC`, `HMAC`), computes PE Authenticode-style digests via `ImageGetDigestStream` with fallback to raw file hashing, and compares digests in `SxspVerifyFileHash`. |
| `base/win32/fusion/sxs/strongname.cpp` | 786 | Derives 8-byte (64-bit) `publicKeyToken` strong names as the low-order 8 bytes of `SHA1(SubjectPublicKeyInfo)`. Maps `.cat` catalog files via `CertCreateCTLContext` and compares catalog signer strong names against manifest `publicKeyToken`. |
| `base/win32/fusion/sxs/csecuritymetadata.h` / `.cpp` | 283 / 974 | Persists per-assembly security metadata (`PublicKeyToken`, `ManifestSHA1Hash`, `ShortManifestName`, `ShortCatalogName`, per-file hash table `CMetaDataFileElement`) and recovery codebase lists in the Windows Registry. |
| `base/win32/fusion/sxs/sxsasmitem.cpp` | 322 | Implements `CAssemblyCacheItem` staging: creates a temporary directory under WinSxS, registers a `RunOnce` delete cookie for crash cleanup, validates against `".."` traversal in stream names, and invokes `SxsInstallW` on `Commit()`. |
| `base/win32/fusion/sxs/sxsinstall.cpp` / `.h` | 2,426 / 220 | Orchestrates multi-stage assembly installation (`BeginAssemblyInstall` -> `InstallFile`/`InstallAssembly` -> `EndAssemblyInstall` with `COMMIT` or `ABORT`), registry recovery metadata updates, and reference-scheme registration (`OS`, `SIAW`, `U`, `S`, `F`). |
| `base/win32/fusion/sxs/fileoper.cpp` | 228 | Performs staged-file placement using `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` with fallback to `MOVEFILE_DELAY_UNTIL_REBOOT` when target files are locked. |
| `base/win32/fusion/sxs/sxsuninstall.cpp` | 724 | Reference-counted uninstall (`SxsUninstallW`). Deletes caller's registry reference, checks remaining reference count and `OS` (`OSINSTALL`) pin, then deletes registry keys before unlinking manifest/catalog/payload directories to avoid triggering Windows File Protection (SFP). |
| `base/win32/fusion/sxs/sxsprotect.cpp` | 1,662 | Windows File Protection (WFP/SFC) integration for WinSxS: watches store directories, verifies catalog presence alongside `.manifest`, and re-installs assemblies from recovery codebases on tampering. |

### 1.2 Manifest Identity & Hash Validation Data Flow

1. **Identity Canonicalization (`id/sxsid.cpp`):** An assembly's store location is derived from its attribute tuple (`type`, `name`, `publicKeyToken`, `version`, `processorArchitecture`, `language`). Identity comparison relies on a cached non-cryptographic pseudo-key hash (`SxspEnsureAssemblyIdentityHashIsUpToDate`).
2. **Strong Name & Catalog Verification (`sxs/strongname.cpp`):** The signer's public key is wrapped and hashed with `CALG_SHA1`, then **truncated to the final 8 bytes (64 bits)** to form `publicKeyToken`. Catalogs (`.cat`) are memory-mapped and parsed as CTL contexts (`CertCreateCTLContext`) to extract the signer certificate and compare its 64-bit strong name against the manifest's `publicKeyToken`.
3. **File Hash Validation (`sxs/hashfile.cpp`):** During install, `SxspCheckHashDuringInstall` converts the manifest's hex hash string to bytes and calls `SxspVerifyFileHash` -> `SxspCreateFileHash`. Under `HASHFLAG_AUTODETECT`, it attempts PE-aware hashing (`ImageGetDigestStream` excluding authenticode/checksum regions) and falls back to straight byte-stream hashing (`SxspSimpleHashRoutine`) if `ImageGetDigestStream` returns `ERROR_INVALID_PARAMETER`.

### 1.3 Concrete Failure Modes Identified in WinSxS

1. **Manifest Spoofing & Verification Bypasses:**
   - **Fail-open on omitted hash (`hashfile.cpp` L141–L180):** When `bHasHashData` is `FALSE` (manifest omits a file hash), `SxspCheckHashDuringInstall` explicitly sets `rHashValid = HashValidate_Matches`, approving unhashed payloads.
   - **Algorithm downgrade / hardcoded SHA-1 (`hashfile.cpp` L224):** `SxspCreateFileHash` accepts a `PreferredAlgorithm` parameter but initializes the hash context unconditionally with `CALG_SHA1`, ignoring stronger algorithms and exposing manifests to SHA-1 collision attacks.
   - **64-bit truncated strong-name identity (`strongname.cpp` L157–L210):** Truncating `SHA1(pubkey)` to 8 bytes reduces publisher identity collision resistance to $2^{32}$ birthday work.
   - **Test-root signer mismatch bypass (`strongname.cpp` L399–L475, L750–L782):** If any hardcoded test-root SHA-1 thumbprint exists in `LocalMachine\Root`, `DoesStrongNameMatchSigner` overrides a catalog-signer mismatch and returns `TRUE`.
   - **TOCTOU & timing side-channel (`hashfile.cpp` L393–L433):** `SxspVerifyFileHash` retries up to 10 times with 1–3s sleeps on `ERROR_SHARING_VIOLATION` against a mutable path and compares digests with non-constant-time `memcmp`.
2. **Partial-Upgrade Corruption (Split-Brain Registry vs. Filesystem):**
   - **No crash-safe commit journal (`sxsinstall.cpp` L1112–L1215):** In `EndAssemblyInstall(COMMIT)`, WinSxS clears existing registry recovery metadata *before* firing `SxspFireActCtxGenEnding`, then iterates over `m_ItemsInstalled` updating registry recovery info, install references, and install logs sequentially. Rollback (`RestorePreviouslyExistingRegistryData`) only runs on synchronous in-process failure; a crash or power loss mid-loop leaves Registry metadata, `WinSxS\Manifests`, and `WinSxS\<assembly>` permanently out of sync.
   - **Deferred reboot replacement (`fileoper.cpp` L56–L73):** Locked files fall back to `MOVEFILE_DELAY_UNTIL_REBOOT`, creating a mixed-version window across live processes until reboot.
3. **Unbounded Store Bloat:**
   - **Opaque registry reference leaks (`sxsinstall.cpp` L2141–L2145, `sxsuninstall.cpp` L536–L704):** Reference tracking is split across 5 registry schemes (`OS`, `SIAW`, `U`, `S`, `F`). Any crashed uninstaller or legacy `SIAW` caller leaks a reference permanently; `OSINSTALL` pins assemblies forever. Because WinSxS lacks reachability-based garbage collection and stores full per-version file copies (prior to later delta-compression patches), superseded assemblies accumulate indefinitely.

---

## 2. Live Cross-OS Comparison (2026 State of the Art)

| Dimension | Windows WinSxS (NT5/Fusion) | macOS SSV + `.pkg` | iOS Staged App Bundles | Android A/B + APEX | Linux OSTree + `composefs` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Integrity Root / Seal** | XML manifest + `.cat` CTL + SHA-1 + 64-bit `publicKeyToken` (fail-open if hash absent) | APFS Merkle-tree SHA-256 **Seal** signed by Apple (verified in kernel read path & boot); `.pkg` XAR signed + Apple Notarization ticket | Mach-O code signature + `_CodeSignature/CodeResources` plist seal + Provisioning Profile + Entitlements | `libavb` + `dm-verity` Merkle tree over `apex_payload.img` (4 KB aligned) + `apex_pubkey` + `apex_manifest.pb` verified inside mounted image | Content-addressed SHA-256 object store + `fs-verity` + sealed `composefs` image digest pinned on kernel cmdline |
| **Staging & Atomic Commit** | Temp dir + `MoveFileExW` + non-atomic Registry updates; `RunOnce` cleanup | APFS snapshot of new System volume; Cryptex grafts for Rapid Security Responses; `.pkg` runs pre/post scripts onto Data volume | `installd` stages into isolated staging dir -> verifies signature/entitlements -> atomic container swap + LaunchServices sync | Inactive A/B slot written in background; APEX staged in `/data/apex` and bind-mounted at `/apex/<name>@<ver>` on next boot | Hardlink checkout or `composefs` image built from CAS; atomic bootloader entry swap for next boot |
| **Rollback Mechanism** | Synchronous-only in-memory rollback; WFP re-installs from codebase | Boot previous APFS snapshot if seal fails or update aborts; unsealed system refuses boot | No client-side App Store version rollback; failed live swap must preserve previous bundle until launch succeeds | `update_verifier` checks `care_map.txt` via `dm-verity` pre-zygote; boot failure auto-reverts slot/APEX | `ostree admin rollback` / bootloader fallback switches to previous deployment tree atomically |
| **Store Bloat / GC** | Registry refcount leaks + permanent `OS` pins -> severe bloat | APFS copy-on-write snapshots share blocks; old snapshots pruned post-commit | Single active bundle per App ID; old staging dirs cleaned by `installd` | Dual-slot overhead (mitigated by Virtual A/B snapshots) + compressed APEX (`original_apex` deflate-9) | Content-addressed deduplication + reachability GC (`ostree prune`) over deployed commits |
| **Key Failure Mode to Avoid** | Fail-open hashes, 64-bit key tokens, split-brain Registry/FS commits | `.pkg` scripts mutating Data volume outside SSV seal | Deleting previous bundle before post-swap launch health check | Unverified `/data` tampering (mitigated only by `dm-verity` on every APEX I/O) | Mutable hardlink checkout dirs (`mount -o remount,rw /usr`) without `composefs` sealing |

---

## 3. KiraOS Local Codebase Audit (`kira_txpkg.c` & `kira_store.c`)

Inspected `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`:
- `include/kira_txpkg.h` (61 LOC) & `src/pkg/kira_txpkg.c` (1,602 LOC) — compiled cleanly with GCC: `text=15,761 B`, `data=0 B`, `bss=0 B`.
- `include/kira_store.h` (228 LOC) & `src/pkg/kira_store.c` (978 LOC) — compiled cleanly with GCC: `text=21,276 B`, `data=0 B`, `bss=0 B`.

### 3.1 Existing Strengths
1. **Zero `.bss` / `.data` discipline:** Both modules compile with `0 B` `.bss` and `0 B` `.data`—all state is caller-owned.
2. **Strong POSIX/Linux atomic primitives (`kira_txpkg.c`):** Pure-C11 FIPS 180-4 SHA-256, `O_NOFOLLOW` + pinned `dirfd` path-traversal defense, `0444` CAS blobs, `FICLONE` -> `linkat` -> copy materialization, 3-barrier `fsync` + `renameat2(RENAME_EXCHANGE)` atomic swap (`staging/gen-<id>` <-> `current` -> `previous`), instant rollback, `fs-verity` probing, and a 256-byte CRC32C-protected `kira_train_state_t` with `security_epoch_floor` and 16-entry `denylist`.
3. **Constant-time catalog digest verification (`kira_store.c`):** `kira_store_verify_digest()` validates 64-char hex and performs constant-time XOR comparison.

### 3.2 Five Concrete Architectural Gaps Exposed by WinSxS & Cross-OS Research
1. **No Sealed Bundle Manifest or Completeness Gate:** `kira_txpkg_stage_gen()` stages individual `(rel_name, sha256_hex)` files with no manifest declaring the complete file set, byte sizes, file modes, publisher key fingerprint, or security epoch. `kira_txpkg_commit_swap()` blindly swaps whatever sits inside `staging/gen-<id>`—allowing partial staging, stray injected files, or mismatched versions to go live.
2. **Split-Brain Crash Window in `commit_swap()`:** `kira_txpkg_commit_swap()` (L1013–L1043) executes `renameat2(staging/gen-<id>, current)`, then a second `renameat2` to rotate `previous`, and only *last* writes plain ASCII `.kira_state` (`"%lu %lu\n"`, no CRC32C, disconnected from `kira_train_state_t`). A crash between Barrier 2 and `tx_save_state` leaves `current`, `previous`, `staging/gen-<id>`, and `.kira_state` inconsistent with no crash-recovery replay in `kira_txpkg_init()`.
3. **CAS Deduplication Size-Only Short-Circuit (`kira_txpkg_cas_put` L732–L741):** If a CAS filename matching `hex` already exists with `st.st_size == len`, `cas_put()` returns `0` without verifying the on-disk bytes or `fs-verity` digest—a silently bit-rotted or tampered same-size CAS object is never detected or repaired.
4. **O(Total Bytes) GC I/O & Orphaned Staging Bloat (`kira_txpkg_gc_sweep` L1142–L1155):** `tx_mark_tree_fd()` re-reads and SHA-256-hashes every file in `current/`, `previous/`, and `staging/` on every GC pass. Worse, abandoned `staging/gen-*` trees from interrupted installs are unconditionally marked reachable, causing WinSxS-like store bloat.
5. **Catalog-to-Transaction Disconnect (`kira_store.c`):** `kira_store_entry_t` holds only a single `sha256_hex` and optional `verity_digest` (no manifest root, no publisher key pin, no security epoch), and `kira_store_apply_update()` flips `status = INSTALLED` in memory without verifying a committed `kira_txpkg` generation. *(Minor hygiene note: `include/kira_txpkg.h` L53 / `src/pkg/kira_txpkg.c` L1406 contain a legacy `K5a` tag in a comment that should be scrubbed when merging.)*

---

## 4. Adversarial 3-Question Self-Q&A

**Q1: Why not adopt WinSxS XML manifests + `.cat` catalogs or Android APEX ext4 loopback images directly in KiraOS?**
- **A:** XML manifests invite parser-differential and fail-open bugs (as seen in `hashfile.cpp` L141–L180), and WinSxS's Registry-backed refcounting creates permanent store bloat and split-brain crashes. Conversely, APEX ext4 loopback images require root/device-mapper setup per package and duplicate filesystem overhead for small user-space apps. KiraOS already has a zero-`.bss` CAS + `renameat2(RENAME_EXCHANGE)` + `fs-verity` foundation; adding a compact, fixed-layout binary **sealed bundle manifest** gives APEX/SSV-grade tamper resistance and OSTree-grade deduplication without XML parsers, loopback mounts, or root daemons.

**Q2: What happens if power is lost mid-`commit_swap()` between swapping `current`, rotating `previous`, and updating state?**
- **A:** Today, `.kira_state` is written *after* both swaps, so `kira_txpkg_init()` cannot distinguish a clean state from a half-rotated swap. With a **Write-Ahead Intent Journal** folded into the existing 256-byte CRC32C `kira_train_state_t` (`PHASE_STAGING` -> `PHASE_SWAPPING` -> `PHASE_PENDING_HEALTH` -> `PHASE_COMMITTED`), `kira_txpkg_init()` checks the journal on mount: if `PHASE_SWAPPING` is found, it deterministically inspects the sealed `.kira_manifest` inside `current/` and `previous/` (each carrying its own `gen_id` and `manifest_root_sha256`), completes the rotation or reverts cleanly, and purges unreferenced `staging/gen-*` directories.

**Q3: Could a compromised staging directory smuggle an extra unmanifested file or a swapped CAS blob past `commit_swap()`?**
- **A:** Not if `commit_swap()` enforces a **Closed-World Manifest Seal Gate** before Barrier 2: (1) parse and verify the binary manifest's CRC32C, magic, canonical sorted entry order, non-zero `entry_count`, `security_epoch >= security_epoch_floor`, `!denylist_contains(gen_id)`, and publisher 256-bit key fingerprint / Ed25519 signature over `manifest_root_sha256`; (2) walk `staging/gen-<id>` and require an exact 1-to-1 bijection between files on disk and manifest entries (rejecting missing files, extra unmanifested files, symlinks, and mismatched byte sizes/hashes/modes); (3) store the sealed manifest itself as `.kira_manifest` (mode `0444`) inside the generation root so runtime/GC/recovery can verify it without re-hashing every byte unless deep-scrub is requested.

---

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-BundleTxn-Manifest`

### 5.1 Design Charter & Merge Target
- **In-Place Merge Target:** Extend `include/kira_txpkg.h` and `src/pkg/kira_txpkg.c` directly (plus a 2-field optional manifest-root/epoch binding in `include/kira_store.h` / `src/pkg/kira_store.c`).
- **Memory & Hygiene Constraints:** Strictly **`0 B` `.bss`**, **`0 B` `.data`**, pure C11, zero external libraries, zero wave-number jargon.

### 5.2 Binary Sealed Manifest Format (Fixed-Layout, Little-Endian, Canonical)

```c
#define KIRA_BTM_MAGIC       0x4D54424BU /* "KBTM" */
#define KIRA_BTM_VERSION     1U
#define KIRA_BTM_MAX_FILES   256U        /* Caller-allocated or bounded stack/heap */
#define KIRA_BTM_REL_MAX     192U

typedef struct {
    char     rel_path[KIRA_BTM_REL_MAX]; /* Canonical relative path, strictly sorted ASCII */
    uint8_t  sha256[32];                 /* Mandatory raw 256-bit digest (fail-closed) */
    uint64_t byte_size;                  /* Exact expected file size */
    uint32_t mode_bits;                  /* Allowed POSIX mode mask (e.g. 0444 / 0555) */
    uint32_t flags;                      /* Bit 0: REQUIRE_FSVERITY, Bit 1: EXECUTABLE */
} kira_btm_entry_t;                      /* 240 bytes, zero padding ambiguity */

typedef struct {
    uint32_t magic;                      /* KIRA_BTM_MAGIC */
    uint32_t version;                    /* KIRA_BTM_VERSION */
    uint64_t gen_id;                     /* Monotonic generation ID */
    uint64_t security_epoch;             /* Anti-rollback floor check */
    char     bundle_id[64];              /* Reverse-DNS ID matching kira_store_entry_t.id */
    uint8_t  publisher_key_fp[32];       /* Full SHA-256 of Ed25519 pubkey (NOT 64-bit!) */
    uint8_t  manifest_root[32];          /* Domain-separated SHA-256 over header+entries */
    uint8_t  signature[64];              /* Ed25519 signature over manifest_root */
    uint32_t entry_count;                /* 1..KIRA_BTM_MAX_FILES (0 rejected) */
    uint32_t header_crc32c;              /* Castagnoli CRC32C over header fields */
} kira_btm_header_t;                     /* 224 bytes */
```

### 5.3 Core Mechanisms & In-Place API Additions

1. **Canonical Domain-Separated Manifest Root (`kira_txpkg_manifest_compute_root`):**
   - Computes `SHA-256("KIRA-BTM-v1\0" || gen_id || security_epoch || bundle_id || publisher_key_fp || entry_count || entries[0..N-1])`.
   - Enforces **strictly ascending lexicographical order** of `rel_path` (rejects duplicates, `".."`, leading `'/'`, and empty digests—eliminating WinSxS fail-open and path-aliasing bugs).
2. **Closed-World Staged Verification (`kira_txpkg_commit_manifest_swap`):**
   - Validates `header_crc32c`, `security_epoch >= train.security_epoch_floor`, `!denylist_contains(gen_id)`, publisher key pin (full 256-bit constant-time compare) + Ed25519 signature callback/hook (`kira_crypto` / `kira_trust_chain`).
   - Walks `staging/gen-<id>` with pinned `dirfd`s (`O_NOFOLLOW`), verifying **exact file count bijection**, size, mode, and CAS/content SHA-256 (or `FS_IOC_MEASURE_VERITY` when `REQUIRE_FSVERITY` is set).
   - Writes `.kira_manifest` (`0444`) into `staging/gen-<id>`, `fsync`s tree, writes `KIRA_TRAIN_SWAPPING` to the 256 B CRC32C journal, performs `renameat2(RENAME_EXCHANGE)` for `current` and `previous`, and advances journal to `KIRA_TRAIN_PENDING_HEALTH` (requiring health confirmation to reach `KIRA_TRAIN_COMMITTED`, else auto-rollback + `denylist_add(gen_id)`).
3. **Crash-Safe Recovery (`kira_txpkg_recover` inside `kira_txpkg_init`):**
   - Reads the 256 B CRC32C journal; reconciles `current/.kira_manifest` and `previous/.kira_manifest` against journal state; removes abandoned `staging/gen-*` directories older than the active transaction—eliminating both split-brain states and staging bloat.
4. **Manifest-Guided O(Entries) GC + CAS Scrub (`kira_txpkg_gc_sweep` enhancement):**
   - Marks reachable CAS digests directly from `current/.kira_manifest` and `previous/.kira_manifest` (skipping abandoned `staging/` directories unless explicitly pinned by an active transaction token), turning GC from $O(\text{total bytes})$ disk reads into $O(\text{manifest entries})$.
   - Fixes `kira_txpkg_cas_put()` to verify either `fs-verity` enablement or a content hash match when an existing CAS file has matching `st_size`, closing the silent bit-rot short-circuit.
5. **Catalog Binding (`kira_store.h` / `kira_store.c`):**
   - Adds `manifest_root_hex[65]` and `security_epoch` to `kira_store_entry_t` plus `kira_store_bind_committed_gen()` so `UPDATE_READY -> INSTALLED` only transitions after a verified `kira_txpkg` commit.

---

## 6. Honest Peer-Reward Score & Verdict

### Score Breakdown: **89 / 100**

| Criterion | Score | Honest Rationale |
| :--- | :---: | :--- |
| Clean-room primary evidence (WinSxS + KiraOS) | 24 / 25 | Verified exact zip paths, line-level mechanisms, and 5 real gaps in `kira_txpkg.c` / `kira_store.c`, including measured `0 B` `.bss` via GCC `size`. |
| Cross-OS grounding (SSV, iOS, APEX, OSTree) | 22 / 25 | Grounded in Apple SSV/Notarization/CodeResources, Android APEX `dm-verity`/`update_verifier`, and OSTree `composefs`/`fs-verity`; iOS `installd` internal swap details rely partly on public docs/logs rather than Apple private source. |
| Architectural value of `Kira-BundleTxn-Manifest` | 23 / 25 | Directly closes real security and crash-consistency holes (fail-closed manifest, 256-bit key pin, WAL-bridged `renameat2` recovery, O(entries) GC) with `0 B` `.bss` and clean in-place merge. |
| Implementation readiness & scope discipline | 20 / 25 | Self-contained in `kira_txpkg.{h,c}` + thin `kira_store.{h,c}` binding; Ed25519 verification should hook into existing `kira_trust_chain.c` / `kira_curve.c` rather than duplicating crypto. |

### Verdict: **`BUILD_NOW`**
`kira_txpkg.c` already has 80% of the hard POSIX plumbing (`cas/`, `FICLONE`, `renameat2(RENAME_EXCHANGE)`, `fs-verity` probe, 256 B CRC32C train journal, `0 B` `.bss`), but currently lacks a sealed manifest gate, crash-safe swap recovery, CAS corruption verification, and orphan-staging GC. Merging `Kira-BundleTxn-Manifest` in-place into `kira_txpkg.{h,c}` closes all five gaps in ~350–450 LOC with zero `.bss` growth and immediately upgrades KiraOS's package transaction layer to SSV/APEX/OSTree-class integrity.
<!-- END R4 -->


<!-- BEGIN R5 -->
# KiraOS Cross-OS Power Management & Fast-Resume Research Study (R5)

**Target Subsystem:** `src/init/kira_power_tree.c` & `include/kira_power_tree.h`  
**Research Scope:** Clean-room architectural analysis of Windows NT Power Manager (`nt5src-master.zip` / `win2k-master.zip`), live comparison with macOS/iOS `IOPMrootDomain`, Linux `s2idle`/`suspend-then-hibernate`, and Android Doze/Wakelocks, plus design of `Kira-PowerState-Arbiter`.

---

## 1. Local Archive Inspection: Windows NT Power Manager & Hibernation State Machine

### 1.1 Exact Archive Paths Verified
All primary NT Power Manager kernel sources were inspected directly via Python `zipfile` in `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/`:

- **`nt5src-master.zip`:**
  - `nt5src-master/Source/XPSP1/NT/base/ntos/po/sys.c` (994 lines) — System sleep/shutdown SMP barrier state machine (`PopInvokeSystemStateHandler`, `PopIssueNextState`, `PopHandleNextState`, `PopSleepSystem`, `PopShutdownSystem`).
  - `nt5src-master/Source/XPSP1/NT/base/ntos/po/hiber.c` (4,894 lines) — Hibernation file creation, physical page range classification, Xpress compression pipeline, image header checksumming, and signature commit/clear (`PopCreateHiberFile`, `PopGatherMemoryForHibernate`, `PopPreserveRange`, `PopCloneRange`, `PopDiscardRange`, `PopWriteHiberImage`, `PopClearHiberFileSignature`).
  - `nt5src-master/Source/XPSP1/NT/base/ntos/po/poshtdwn.c` (429 lines) — Graceful shutdown queue and thread-drain orchestration (`PopGracefulShutdown`, `PoRequestShutdownWait`, `PoRequestShutdownEvent`, `PoQueueShutdownWorkItem`).
  - `nt5src-master/Source/XPSP1/NT/base/ntos/po/idle.c` (319 lines) — Per-device idle detection and lazy power extension allocation (`PoRegisterDeviceForIdleDetection`, `PopScanIdleList`, `PopGetDope`).
  - Supporting verified references: `nt5src-master/Source/XPSP1/NT/base/ntos/po/sysdev.c` (1,902 lines — S-IRP/D-IRP propagation & device tree ordering), `nt5src-master/Source/XPSP1/NT/base/ntos/po/pop.h` (2,092 lines — timeouts and internal state structs), and `nt5src-master/Source/XPSP1/NT/base/ntos/inc/po.h` (`PO_ORDER_*` bitmasks).
- **`win2k-master.zip`:**
  - Verified that `win2k-master.zip` does **not** contain `ntos/po/`. Its power-related files are limited to PnP/Power glue (`win2k-master/private/ntos/io/pnppower.c`), Win32k/user-mode hooks (`win2k-master/private/ntos/w32/ntuser/kernel/power.c`), and the Control Panel applet (`win2k-master/private/windows/shell/cpls/powercfg/*.c`).

### 1.2 S-State / D-State IRP Propagation & Power-Policy Owner Ordering
1. **Two-Phase System Power Broadcast (`sysdev.c`):**
   - When transitioning from `S0` to `S1–S4`, `PopSetDevicesSystemState` first issues `IRP_MN_QUERY_POWER` (unless forced/critical) and then `IRP_MN_SET_POWER` for the target system state (`PowerSystemSleeping1..3` or `PowerSystemHibernate`).
   - Each device's **Power Policy Owner (PPO)** translates the incoming System Power IRP (`S-IRP`) into an appropriate Device Power IRP (`D-IRP`, `D0–D3`) via `PoRequestPowerIrp`, completes the `D-IRP` down its own device stack, and only then calls `PoStartNextPowerIrp` and completes the `S-IRP`.
2. **8-Tier Global Ordering + Strict Tree Ordering (`inc/po.h`, `sysdev.c`):**
   - Devices are bucketed into `OrderLevel[0..7]` using a 3-bit priority mask: `PO_ORDER_PAGABLE (0x4)`, `PO_ORDER_ROOT_ENUM (0x2)`, and `PO_ORDER_NOT_VIDEO (0x1)`.
   - On **sleep**, the Power Manager drains higher levels first (pagable devices before non-pagable storage/paging-path devices, so the paging file remains alive until all pagable drivers finish). Within and across levels, `PopSleepDeviceList` enforces **child-before-parent** ordering via an `ActiveChild` counter: a parent moves from `WaitSleep` to `ReadySleep` only when `ActiveChild` reaches zero.
   - On **wake**, `PopWakeDeviceList` reverses the traversal (non-pagable/storage/bus parents first, pagable/leaf children last) via `ReadyS0` and `WaitS0` lists so parents are in `D0` before children resume.
3. **SMP Lockstep Barrier State Machine (`sys.c`):**
   - `PopInvokeSystemStateHandler` pins the initiator to CPU 0 at `DISPATCH_LEVEL`, corrals all other CPUs via DPCs into `PopInvokeStateHandlerTargetProcessor`, and steps every processor in lockstep through 10 barrier phases (`POP_SH_COLLECTING_PROCESSORS` -> `SAVE_CONTEXT` -> `GET_STACKS` -> `DISABLE_INTERRUPTS` -> `INVOKE_NOTIFY_HANDLER` -> `INVOKE_HANDLER` -> `RESTORE_INTERRUPTS` -> `RESTORE_CONTEXT` -> `COMPLETE`).
4. **Hibernation & Fast-Resume Pipeline (`hiber.c`):**
   - `PopGatherMemoryForHibernate` reserves contiguous spare pages and partitions physical RAM into three range classes: **Preserve** (normal pages written directly), **Clone** (active stacks/structures copied into safe buffers via `PopCloneStack`/`PopCloneRange` so live writes during flush cannot tear the image), and **Discard** (free/zeroed/hiber-scratch pages omitted from disk).
   - Pages are compressed in chunks via Xpress (`PopAddPagesToCompressedPageSet`); if a chunk compresses to `>= 7/8` of raw size, it falls back to storing uncompressed pages to avoid negative-ratio bloat.
   - **Atomic Commit & Resume Guard:** `PopWriteHiberImage` writes the header signature `PO_IMAGE_SIGNATURE` and `PoSimpleCheck` checksum **only after** all memory ranges and table links flush cleanly. On resume or abort, `PopClearHiberFileSignature` zeroes the signature on disk to prevent re-booting a stale image.
5. **Device Idle Detection (`idle.c`) & Graceful Shutdown (`poshtdwn.c`):**
   - `idle.c` lazily allocates a `DEVICE_OBJECT_POWER_EXTENSION` (`PopGetDope`) and scans the global idle list (`PopScanIdleList`) once per tick, comparing each device's `IdleCount` against either `ConservationIdleTime` (battery) or `PerformanceIdleTime` (AC) before issuing `PoRequestPowerIrp` to drop the device to `D3`.
   - `poshtdwn.c` closes registration (`PopShutdownListAvailable = FALSE`), signals `PopShutdownEvent`, drains `PopShutdownQueue` work items, blocks unconditionally on every thread in `PopShutdownThreadList`, and runs two-pass `IoShutdownSystem(0)` / `IoShutdownSystem(1)` before `PopShutdownSystem`.

### 1.3 Verified NT Failure Modes
1. **Hung Driver Blocking Sleep or Shutdown:** If a driver completes an `S-IRP` without calling `PoStartNextPowerIrp` (`POPF_SYSTEM_ACTIVE` remains set), `PopWaitForSystemPowerIrp` triggers `KeBugCheckEx(DRIVER_POWER_STATE_FAILURE, 0x500, DEVICE_SYSTEM_STATE_HUNG, ...)` after `POP_ACTION_TIMEOUT` (30s; 5s on cancel). On wake, `PopWakeSystemTimeout` only executes `DbgBreakPoint()`—leaving retail systems wedged without recovery. In `poshtdwn.c`, an unresponsive thread registered via `PoRequestShutdownWait` hangs `KeWaitForSingleObject` indefinitely.
2. **Wake-Storm Battery Drain:** NT's S-state model lacks a kernel-enforced wake-rate budget or maintenance-window coalescer. Any misbehaving wake-armed NIC, USB controller, or timer can repeatedly bounce the system out of sleep without rate-limiting or automatic escalation to hibernate.
3. **Resume Corruption:** If the hibernation file signature is not cleared before filesystems mount read-write, or if a driver mutates non-cloned DMA/RAM ranges during `PopWriteHiberImage`, the `WakeCheck` verification fails (`INTERNAL_POWER_ERROR`) or silently corrupts user/filesystem state on resume.

---

## 2. Live Cross-OS Comparison

| Dimension | Windows NT (`ntos/po`) | macOS / iOS (`IOPMrootDomain`) | Linux (`s2idle` / `suspend-then-hibernate`) | Android (Doze & Wakelocks) |
| :--- | :--- | :--- | :--- | :--- |
| **Power Graph & Ordering** | 8-tier `OrderLevel` + `ActiveChild` child-before-parent sleep / parent-before-child wake | IORegistry power-plane DAG rooted at `IOPMrootDomain`; reverse walk on sleep, forward walk on wake | 4-phase `dpm_prepare` -> `suspend` -> `suspend_late` -> `suspend_noirq` (symmetric resume) | Linux kernel `dpm` + userspace `PowerManagerService` aggregating Binder wakelocks into one kernel `wakeup_source` |
| **Veto / Keep-Awake Model** | `IRP_MN_QUERY_POWER` veto + `PopSystemRequiredSet` attributes | Cooperative driver `kIOReturnNotReady` + userspace assertions (`NoIdleSleepAssertion`, `PreventUserIdleDisplaySleep`) | `/sys/power/wakeup_count` race-free suspend gate + PM QoS latency constraints | Partial/full wakelocks; **ignored** for non-allowlisted apps once Deep Doze activates |
| **Background Wake & Anti-Storm** | None in NT5 (modern Windows added Modern Standby DRIPS watchdog) | **DarkWake / Power Nap:** wakes SoC with display off for bounded maintenance, though TCPKeepAlive loops on battery can still cause overnight drain | `s2idle` software freeze + deepest `cpuidle`/PSCI `CPU_SUSPEND`; `systemd` `suspend-then-hibernate` sets RTC alarm (`HibernateDelaySec` / `SuspendEstimationSec`) | **Light Doze** (screen-off) -> **Deep Doze** (stationary + unplugged) with exponentially backing-off maintenance windows |
| **Primary Failure Modes** | Hung IRP -> `0x9F` BSOD; unbounded shutdown wait; stale hiber signature | Clamshell DarkWake battery drain from rogue assertions/TCP keep-alives; multi-parent wake ordering ambiguity | Firmware RTC alarm failing to fire in `s2idle` (e.g., AMD Zen 3+ laptops); driver suspend/resume freezes | Wakelock leaks in allowlisted apps; OEM-specific aggressive task killing |

---

## 3. Current KiraOS Inspection (`src/init/kira_power_tree.c`)

Inspected `/working_dir/c_a9eac48f2cc02d52/kiraos-os/src/init/kira_power_tree.c` (119 lines), `include/kira_power_tree.h` (63 lines), and `tests/init/test_power_tree.c` (13 lines):

- **Strengths:** Pure ISO C11, `0 B` `.bss`, zero heap allocations, clean 28-byte caller-owned `kira_power_tree_t`, 5-state FSM (`ACTIVE`, `QUIESCE`, `FROZEN`, `S0IX_SLEEP`, `THERMAL_THROTTLE`), 3-bit `veto_mask` (`GAMEMODE`, `TXPKG`, `MEDIA`), and 5°C thermal hysteresis (`throttle_millic - 5000`).
- **Charter Hygiene Finding:** `include/kira_power_tree.h:13` contains a legacy wave-number comment (`N131 Kira-PowerTree`) that should be scrubbed during the in-place merge.
- **Architectural Gaps Exposed by Cross-OS Study:**
  1. **No Power-Domain Hierarchy:** Flat global state with no child-before-parent sleep or parent-before-child wake ordering (`storage/bus` vs `compositor/leaf`).
  2. **No Hung-Driver Watchdog or Quarantine:** No per-domain deadline tracking during `QUIESCE`/`FROZEN`, leaving no defense against a wedged subsystem.
  3. **No Wake-Storm Throttle or Maintenance Coalescing:** `kira_power_tree_wake()` unconditionally transitions to `ACTIVE` with no wakeup-epoch race guard, no DarkWake/Doze budget, and no S0ix-to-Hibernate escalation.
  4. **Sticky Unbounded Vetoes:** A crashed app holding `KIRA_PWR_VETO_MEDIA` or `KIRA_PWR_VETO_TXPKG` blocks sleep forever because vetoes have no lease TTL.
  5. **No Fast-Resume Seal:** No atomic hibernation/fast-resume header state (generation nonce + digest + single-use invalidation).

---

## 4. Adversarial 3-Question Self-Q&A

**Q1: How do we stop a hung driver from blocking sleep without triggering an NT-style `0x9F` kernel panic or risking NVMe/filesystem corruption?**  
*Answer:* Split power domains into two explicit fault classes: **Critical Non-Pagable** (storage, root bus, memory controller) and **Isolatable** (compositor, audio, USB leaves, network). Every sleep/wake phase enforces a bounded monotonic deadline (`deadline_ms`). If an **Isolatable** domain misses its deadline, the arbiter marks it `QUARANTINED`, aborts the sleep transition cleanly back to `ACTIVE`, and logs the offending domain ID—zero panic. If a **Critical** domain misses its deadline, the arbiter halts sleep entry and forces a read-only filesystem sync barrier rather than powering down rails under dirty I/O.

**Q2: Why not copy macOS DarkWake or Linux `s2idle` verbatim, and how do we prevent overnight wake-storm battery drain on `s2idle`-only laptops?**  
*Answer:* Both fail on real laptops when wake sources are unchecked: macOS DarkWake leaks battery under frequent TCPKeepAlive wakes, and Linux `suspend-then-hibernate` can miss RTC alarms on certain `s2idle` firmwares. KiraOS combines **Android Doze's exponential maintenance-window backoff** with a **sliding-window wake-storm budget**: if dark/background wakes exceed `max_wakes_per_window` (e.g., 4 wakes in 300s) or battery drops below `hibernate_floor_pct`, the arbiter revokes non-critical wake permissions and escalates directly from `S0IX_SLEEP` to `HIBERNATE_SEALED`—without relying solely on a single fragile RTC alarm.

**Q3: How can a `0 B` `.bss`, zero-heap C11 power arbiter support fast-resume/hibernation safely without risking resume corruption?**  
*Answer:* Keep the fast-resume state machine's **control plane** strictly in the caller-owned `kira_power_tree_t` struct: a compact `kira_hiber_seal_t` holding `magic`, `boot_generation`, `image_digest_crc32c`, `page_range_count`, and `seal_state` (`EMPTY`, `WRITING`, `SEALED`, `CONSUMED`). Commit transitions to `SEALED` only after the storage layer confirms all cloned/preserved ranges flushed; on resume, the arbiter **must** transition `SEALED -> CONSUMED` (persisting the cleared signature) before any writable domain wakes, making stale-image replay mathematically impossible.

---

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-PowerState-Arbiter`

### 5.1 Merge Target & Constraints
- **In-Place Merge Target:** `include/kira_power_tree.h`, `src/init/kira_power_tree.c`, `tests/init/test_power_tree.c` (100% backward-compatible with existing `kira_power_tree_*` calls; scrub legacy `N131` comment).
- **Hard Constraints:** Pure ISO C11, **`0 B` `.bss`**, zero dynamic memory (`malloc`/`calloc`), fixed-capacity inline arrays inside `kira_power_tree_t`, zero wave-number jargon.

### 5.2 Core Data Structures (Caller-Owned, `0 B` `.bss`)
- **Extended States (`kira_pwr_state_t`):** `ACTIVE`, `QUIESCE`, `FROZEN`, `S0IX_SLEEP`, `DARK_WAKE`, `HIBERNATE_SEALED`, `THERMAL_THROTTLE`.
- **Fixed Power-Domain Table (`KIRA_PWR_MAX_DOMAINS = 16`):**
  - `tier`: `KIRA_DOM_LEAF (3)`, `KIRA_DOM_COMPOSITOR (2)`, `KIRA_DOM_BUS (1)`, `KIRA_DOM_STORAGE_CRIT (0)` (sleep drains `3 -> 0`; wake restores `0 -> 3`).
  - `parent_idx` (`int8_t`, `-1` for root), `active_children` (`uint8_t`), `power_level` (`D0..D3`), `phase_deadline_ms` (`uint32_t`), `flags` (`CRITICAL`, `WAKE_ARMED`, `QUARANTINED`).
- **Lease-Backed Vetoes:** Fixed `uint32_t veto_ttl_sec[8]` array paired with `veto_mask`; `kira_power_tree_tick_idle()` decrements active leases so crashed user processes automatically expire instead of wedging sleep forever (`0` = manual/infinite for backward compatibility).
- **Wake-Epoch & Storm Guard:**
  - `uint32_t wakeup_epoch` incremented on every wake event; `kira_power_tree_begin_sleep(pt, expected_epoch)` fails with `KIRA_PWR_ERR_WAKE_RACE` if an event arrived mid-quiesce (Linux `wakeup_count` invariant).
  - `wake_window_sec`, `wake_count_in_window`, `wake_storm_limit`, `doze_backoff_sec` (exponentially doubles maintenance interval on battery; triggers `HIBERNATE_SEALED` escalation on storm or low battery).
- **Atomic Fast-Resume Seal (`kira_hiber_seal_t`):**
  - `uint32_t boot_generation`, `uint32_t header_crc32c`, `uint32_t preserved_pages`, `uint8_t seal_state` (`EMPTY`, `ARMED`, `SEALED`, `CONSUMED`). Enforces single-use consumption before `ACTIVE` thaw.

### 5.3 Clean-Room State Flow
1. **Sleep Entry:** Verify `veto_mask == 0` (after expiring stale leases) and `wakeup_epoch == expected_epoch` -> `ACTIVE -> QUIESCE` -> bottom-up domain quiesce (`tier 3 -> 0`, `active_children == 0`) with per-domain `phase_deadline_ms` watchdog -> `FROZEN` -> `S0IX_SLEEP` (or `HIBERNATE_SEALED` if battery/storm policy triggers).
2. **DarkWake / Maintenance:** Background wake enters `DARK_WAKE` (display stays off, compositor stays `D3`), increments `wake_count_in_window`, runs bounded maintenance budget, and returns to `S0IX_SLEEP` (or escalates to `HIBERNATE_SEALED` if storm limit exceeded).
3. **Full Wake / Fast-Resume:** If resuming from `HIBERNATE_SEALED`, verify `header_crc32c` + `boot_generation` and atomically mark `CONSUMED` before waking `tier 0 -> 3` (`STORAGE_CRIT` -> `BUS` -> `COMPOSITOR` -> `LEAF`) -> `ACTIVE`.

---

## 6. Peer-Reward Score & Verdict

- **Honest Peer-Reward Score:** **86 / 100**
  - *Strengths (+86):* Grounded directly in verified NT `ntos/po` source mechanics (`sys.c`, `hiber.c`, `poshtdwn.c`, `idle.c`, `sysdev.c`) and real macOS/Linux/Android field failure modes; solves 4 concrete laptop failure classes (hung drivers, sticky vetoes, overnight wake-storms, stale resume corruption) via a tiny, `0 B` `.bss`, backward-compatible in-place merge into `src/init/kira_power_tree.c`.
  - *Deductions (-14):* Full silicon validation of ACPI S0ix/PSCI firmware quirks and real NVMe block-flush hibernation I/O depends on lower-level HAL/storage drivers that are not yet coupled to hardware in v0.1.0-alpha.
- **Verdict:** **`BUILD_NEXT`** — High-leverage, low-risk in-place upgrade to `src/init/kira_power_tree.c` ready to implement in the next init/power engineering pass once current core HAL/compositor priorities land.
<!-- END R5 -->
