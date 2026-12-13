# Subsystem 11: PE/DLL Loader, Relocations & SEH/VEH vs ELF64, `ld.so`, DWARF Unwind & Proton
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural synthesis of MS-DOS `.COM`/`MZ` loading (`MS-DOS-main.zip`: `v2.0/source/EXEC.ASM`, `v4.0/src/DOS/EXEC.ASM`, `v4.0/src/CMD/EXE2BIN/`) and Windows NT 5.0/5.1 PE32/PE32+ `ntdll` loading, Side-by-Side (SxS) manifests, and SEH/VEH exception dispatch (`win2k-master.zip`: `private/ntos/dll/ldr*.c`, `private/ntos/rtl/*/exdsptch.c`; `nt5src-master.zip`: `base/ntdll/ldr*.c`, `base/win32/fusion/sxs/`, `base/ntos/rtl/{i386,amd64,ia64}/exdsptch.c`, `stkwalk.c`) contrasted against Linux ELF64 (`binfmt_elf`, `ld.so`, `DT_RUNPATH`, Full RELRO, DWARF `.eh_frame`), Wine/Proton's PE/UNIX boundary, and KiraOS `v0.1.0-alpha` (`kira_elf_loader.c`, `kira_elf_ldso.c`, `kira_elf_unwind.c`, `kira_pe.c`, `kira_wine.c`).
- **Clean-Room Compliance:** Inspected archive directory trees on-demand in-memory via Python `zipfile` (zero extraction to disk). Zero proprietary source code, zero verbatim comments, and zero private struct definitions are reproduced. Only high-level OS invariants, failure modes, and clean-room Linux/KiraOS engineering actions are documented.

## 1. High-Level Architectural Synthesis

### 1.1 MS-DOS `.COM`/`MZ` -> Windows NT 5.0/5.1 PE/DLL Loader, SxS & SEH/VEH
- **MS-DOS Flat & Segmented Loading (`EXEC.ASM`, `EXE2BIN`):**
  - `.COM` executables carried zero metadata or relocation records: DOS allocated available conventional memory, built a 256-byte Program Segment Prefix (PSP) at offset `0x0000`, copied the flat binary at `0x0100`, and transferred control inside a single 64 KB real-mode segment.
  - `MZ` `.EXE` binaries introduced a structured header with a segment-relocation table so `EXEC.ASM` could patch 16-bit paragraph fixups across distinct code, data, and stack segments. There was still no virtual memory, no dynamic shared-library graph, and no privilege boundary between loader and application.
- **NT PE32/PE32+ User-Mode Loader (`ntdll/ldrapi.c`, `ldrinit.c`, `ldrsnap.c`, `ldrutil.c`):**
  - The NT kernel maps only the primary executable image section (`MEM_IMAGE`) and `ntdll.dll`; the user-mode loader inside `ntdll` recursively maps imported DLLs, applies `.reloc` base relocations whenever a preferred `ImageBase` collides (or ASLR randomizes it), snaps Import Address Table (IAT) thunks and delay-load stubs, runs `.tls` callbacks, and executes each module's `DllMain` under a process-wide **Loader Lock**.
  - Unlike POSIX's flat global symbol namespace, PE imports bind explicitly to a `(DLL name, function name or ordinal)` pair—preventing accidental cross-library symbol collisions while making global interposition harder without explicit IAT patching or `WINEDLLOVERRIDES`.
- **DLL Search Order & Side-by-Side (`base/win32/fusion/sxs/`):**
  - Classic Windows searched the application directory, current working directory (CWD), `System32`, and `PATH`—driving both "DLL Hell" (global overwrites in `System32`) and CWD DLL-planting hijacks (partially narrowed later by `SafeDllSearchMode` and `KnownDLLs`).
  - NT 5.1 introduced Side-by-Side (SxS) XML manifests, Activation Contexts, and the `WinSxS` assembly cache (`actctxgen.cpp`, `asmmetadata.cpp`) to isolate per-app DLL versions, adding substantial XML parsing and manifest-resolution complexity to every process launch.
- **Structured & Vectored Exception Handling (`rtl/{i386,amd64}/exdsptch.c`, `stkwalk.c`):**
  - 32-bit x86 SEH threaded exception registration records directly onto the runtime stack via `FS:[0]`, incurring per-scope prologue/epilogue cost and exposing handler function pointers to stack buffer overflows (later mitigated by SafeSEH and SEHOP).
  - 64-bit x64 PE32+ replaced stack chains with **table-based zero-cost unwinding** using read-only `.pdata` function ranges and `.xdata` unwind codes, paired with process-wide **Vectored Exception Handlers (VEH)** invoked before frame-based SEH.

### 1.2 Linux ELF64, `ld.so`, DWARF `.eh_frame`, Proton & KiraOS `v0.1.0-alpha`
- **Kernel/Userspace Split (`fs/binfmt_elf.c` + `PT_INTERP` `ld.so`):**
  - The Linux kernel validates ELF64 `PT_LOAD` segments, enforces `PT_GNU_STACK` non-executable stacks, maps the executable and its `PT_INTERP` dynamic linker (`ld-linux-x86-64.so.2` or musl `ld.so`), and builds the 16-byte-aligned System V ABI initial stack (`argc`, `argv`, `envp`, `auxv` carrying `AT_PHDR`, `AT_ENTRY`, `AT_BASE`, `AT_RANDOM`, and `AT_SECURE`).
  - `ld.so` resolves `DT_NEEDED` DAGs via `DT_RUNPATH` (`$ORIGIN`), `LD_LIBRARY_PATH` (stripped when `AT_SECURE=1`), `/etc/ld.so.cache`, and default system paths (`/lib64:/usr/lib64`); binds GOT/PLT entries; applies `PT_GNU_RELRO` + `DF_BIND_NOW` (Full RELRO) read-only protection; initializes `PT_TLS`; and runs `DT_INIT_ARRAY` constructors in strict bottom-up dependency order.
- **Proton's PE/UNIX Split & KiraOS `v0.1.0-alpha` Modules:**
  - Modern Wine/Proton compiles Win32/NT system DLLs (`ntdll.dll`, `kernel32.dll`, `d3d11.dll`) as **genuine PE32/PE32+ images** loaded by Wine's userspace PE loader, crossing into Linux `.so` UNIX libraries (`ntdll.so`) only through a narrow syscall-like thunk interface.
  - KiraOS `v0.1.0-alpha` provides five pure-C11, zero-dependency modules for inspection, validation, unwinding, and Wine/Proton routing:
    - `src/kira_elf_loader.c`: Plans 4096-byte page-aligned `PT_LOAD` mappings, rejects misaligned offsets/overlaps, flags `W^X` (`has_wx_segment`), and builds 16-byte-aligned x86_64 `argc`/`argv`/`envp`/`auxv` stacks (auto-allocating 16-byte `AT_RANDOM`).
    - `src/kira_elf_ldso.c`: Expands `$ORIGIN`/`${ORIGIN}` in `DT_RUNPATH`, honors `AT_SECURE` (`is_secure` omits `LD_LIBRARY_PATH`), detects circular `DT_NEEDED` graphs via 3-color DFS, computes topological `DT_INIT_ARRAY`/`DT_FINI_ARRAY` order, and models BFS strong-over-weak symbol interposition (`RTLD_NEXT`).
    - `src/kira_elf_unwind.c`: Parses x86_64 `.eh_frame` CIE/FDE tables (with bounds-checked, overflow-safe ULEB128/SLEB128 decoders) and evaluates DWARF CFA bytecode for post-mortem stack diagnostics.
    - `src/kira_pe.c`: Parses DOS `MZ` + PE32/PE32+ headers, sections, `DllCharacteristics` (`HIGH_ENTROPY`, `DYNAMIC_BASE`, `NX_COMPAT`, `NO_SEH`, `GUARD_CF`), and Import/Delay-Import tables to classify apps into Proton/VKD3D/DXVK/Vulkan/Wine routes.
    - `src/kira_wine.c` (live-wired in `src/kira_ctl_main.c`): Provisions Wine/Proton prefixes, validates prefix health, parses/formats `WINEDLLOVERRIDES` (`n`, `b`, `n,b`, `b,n`, `d`), and builds DXVK/VKD3D/`esync`/`fsync` launch environments.

### 1.3 Cross-Architecture Matrix
| Dimension | MS-DOS `.COM` / `MZ` | NT 5.0/5.1 PE (`ntdll/ldr*`) | Linux ELF64 + `ld.so` + Proton | KiraOS `v0.1.0-alpha` Reality |
| :--- | :--- | :--- | :--- | :--- |
| **Format & Relocation** | Flat `.COM` or 16-bit `MZ` fixups | PE32/PE32+ preferred base + `.reloc` | PIC/PIE ELF64 `PT_LOAD` + `R_X86_64_*` | `kira_elf_loader.c` (planner) + Linux `binfmt_elf` |
| **Search & Hijack Defense** | `PATH` only (no DLLs) | App/CWD/System32 + XML SxS (`fusion/sxs`) | `DT_RUNPATH` (`$ORIGIN`), `AT_SECURE` strips `LD_*` | `kira_elf_ldso.c` (`AT_SECURE` resolver) + `ld.so` |
| **Symbol Namespace** | None | Two-level `(DLL, symbol/ordinal)` IAT | Flat BFS global scope + strong/weak interposition | `kira_elf_ldso.c` BFS + `RTLD_NEXT` resolver |
| **Loader Concurrency** | Single-threaded | Process-wide **Loader Lock** around `DllMain` | Fine-grained `dlopen` lock + topological `INIT_ARRAY` | `kira_elf_ldso.c` 3-color DFS cycle & init/fini DAG |
| **TLS & Thread Hooks** | None | `.tls` callbacks + `DLL_THREAD_ATTACH` storm | `PT_TLS` / `TLSDESC` (zero thread-attach callbacks) | `kira_elf_loader.c` (`PT_TLS`) + system `ld.so` |
| **Import / GOT Hardening** | None | Writable IAT / delay-load (needs CFG/ASLR) | Full RELRO (`PT_GNU_RELRO` + `BIND_NOW`) | `kira_elf_loader.c` (`has_wx_segment`) + `kira_pe.c` |
| **Delay-Load / Lazy Bind** | None | Writable delay-import thunks (`DIR_DELAY_IMPORT`) | Lazy `.got.plt` (disabled under `DF_BIND_NOW`) | `kira_pe.c` parses delay-imports; ELF enforces `BIND_NOW` |
| **Exception & Unwinding** | Real-mode INT vectors | x86 stack SEH (`FS:[0]`) -> x64 `.pdata`/VEH | DWARF `.eh_frame` CIE/FDE zero-cost unwind | `kira_elf_unwind.c` (CIE/FDE + CFA evaluator) |
| **Windows PE Execution** | Native real-mode | Native Win32/NT kernel section + `ntdll` | Wine/Proton userspace PE loader + `ntdll.so` | `kira_pe.c` classifier + `kira_wine.c` (`kira-ctl`) |

## 2. Eight Deep Self-Q&A Architectural Studies

### Q1: How did executable loading evolve from MS-DOS `EXEC.ASM` to NT's `ntdll` `Ldr*` loader, and why does Linux split ELF64 loading across `binfmt_elf` and `ld.so`?
- **From Patch-in-Place to Virtual Mapping:**
  - MS-DOS `EXEC.ASM` had to relocate 16-bit segment fixups directly into physical RAM because 8086 real mode lacked virtual addressing and page tables.
  - Windows NT moved to demand-paged image sections (`MEM_IMAGE`), letting the kernel map clean copy-on-write pages while delegating recursive PE dependency walking, `.reloc` rebasing, and IAT snapping to user-mode `ntdll` (`ldrapi.c`, `ldrsnap.c`).
- **Why Linux's `PT_INTERP` Split Wins:**
  - Linux `fs/binfmt_elf.c` keeps the Ring-0 trusted computing base minimal: it maps only `PT_LOAD` segments and the ELF interpreter (`ld.so`), passing `AT_PHDR`, `AT_ENTRY`, `AT_BASE`, `AT_RANDOM` (seeding stack canaries and pointer guards), and `AT_SECURE` on the 16-byte-aligned initial stack (modeled in `kira_elf_loader.c`).
  - Any parser bug in dynamic symbol resolution remains contained in Ring 3, and multiple C runtimes (glibc, musl, static PIE) coexist cleanly without kernel involvement.

### Q2: Why is NT's Loader Lock a notorious deadlock trap, and how does ELF64 `ld.so` mitigate—yet not completely erase—init-order hazards?
- **The `DllMain` Deadlock Surface:**
  - NT holds a single process-wide critical section (the Loader Lock) while calling `DllMain` for `DLL_PROCESS_ATTACH`, `DLL_THREAD_ATTACH`, `DLL_THREAD_DETACH`, and `DLL_PROCESS_DETACH` (as well as static `.tls` callbacks).
  - If a DLL spawns a thread and waits on it inside `DllMain`, invokes `LoadLibrary`, or acquires an application lock held by another thread blocked on `DllMain`, the process deadlocks immediately; moreover, every thread creation incurs a `DLL_THREAD_ATTACH` fan-out across every loaded DLL unless opted out.
- **ELF64 `DT_INIT_ARRAY` Discipline:**
  - ELF64 decouples thread creation from dynamic-linker callbacks (`PT_TLS` allocates thread-local storage cleanly without user code callbacks) and executes `DT_INIT_ARRAY` strictly bottom-up (dependencies before dependents, exact reverse for `DT_FINI_ARRAY`, verified in `kira_ldso_graph_compute_init_order()` and `kira_ldso_graph_compute_fini_order()`).
  - Circular `DT_NEEDED` graphs (flagged by `kira_ldso_graph_detect_cycle()`) and calling `dlopen()` inside `__attribute__((constructor))` can still create ordering bugs or lock contention on `ld.so`'s internal lock, so KiraOS daemon constructors must remain small, acyclic, and lock-free.

### Q3: How did Windows DLL hijacking and "DLL Hell" drive NT 5.1's Side-by-Side (`fusion/sxs`), and why is ELF64 `DT_RUNPATH` + `$ORIGIN` + `AT_SECURE` cleaner?
- **Windows Search-Order Pitfalls & SxS Overhead:**
  - Searching CWD and sharing mutable global DLLs in `System32` caused both accidental version breakages ("DLL Hell") and trivial DLL planting (dropping a malicious `version.dll` or `dxgi.dll` next to an opened file).
  - NT 5.1's `base/win32/fusion/sxs/` mitigated version conflicts via XML manifests, Activation Contexts, and `WinSxS`, but at the cost of a heavyweight global assembly store and complex manifest-probing state during every load.
- **Linux's Composable Alternative:**
  - ELF64 encodes explicit ABI-versioned `SONAME`s (`libvulkan.so.1`) and binary-relative `DT_RUNPATH` (`$ORIGIN/../lib`), never searching CWD by default; unlike deprecated `DT_RPATH`, `DT_RUNPATH` is strictly non-transitive across indirect dependencies.
  - When `AT_SECURE=1` (setuid/file-capability binaries), `ld.so`—and `kira_ldso_build_search_paths(..., is_secure=true)`—unconditionally drops `LD_LIBRARY_PATH` and `LD_PRELOAD`, blocking environment-based library hijacking without an XML manifest subsystem.

### Q4: Why is NT's IAT and delay-load mechanism harder to lock down than ELF64 Full RELRO (`PT_GNU_RELRO` + `BIND_NOW`), and what binary flags matter?
- **Writable Dispatch Tables as Exploit Targets:**
  - Both NT's IAT (particularly delay-loaded imports resolved lazily on first call via helper thunks) and ELF's lazy-bound `.got.plt` keep resolved function pointers in writable memory, turning a single arbitrary-write bug into direct control-flow hijack.
  - Delay-load thunks on Windows also remain writable across the process lifetime unless explicitly opted into protected delay-load (`IMAGE_GUARD_PROTECT_DELAYLOAD_IAT`), leaving a persistent attack surface.
- **Full RELRO vs PE Hardening Flags:**
  - ELF64 binaries linked with `-Wl,-z,relro,-z,now` resolve all symbols before `main()` and `mprotect()` the entire `PT_GNU_RELRO` region (`.got`, `.dynamic`, `.init_array`) read-only (`PROT_READ`), eliminating GOT overwrite attacks with negligible startup cost.
  - PE binaries rely on high-entropy ASLR (`DYNAMIC_BASE` + `HIGH_ENTROPY`), DEP (`NX_COMPAT`), Control Flow Guard (`GUARD_CF`), and read-only IAT hardening—all inspected by `kira_pe.c` (`dll_characteristics`) alongside `kira_elf_loader.c`'s `has_wx_segment` `W^X` check.

### Q5: How do x86 frame-based SEH (`FS:[0]`), x64 table-based SEH/VEH, and ELF64 DWARF `.eh_frame` compare for performance and security?
- **Convergence on Zero-Cost Read-Only Tables:**
  - 32-bit x86 SEH pushed exception records onto the stack at every `__try` block (`FS:[0]`), paying hot-path overhead and exposing handler pointers to stack smashing.
  - Both x64 Windows (`.pdata`/`.xdata` tables in `nt5src`'s `rtl/amd64/exdsptch.c` + `stkwalk.c`) and ELF64 System V ABI (`.eh_frame` CIE/FDE tables) converged on **out-of-band, read-only unwind tables**: zero runtime cost when no exception is thrown and no writable handler chain on the stack.
- **VEH vs Signal-Safe Crash Diagnostics:**
  - Windows VEH invokes process-wide callbacks before frame-based SEH—useful for crash reporters and JITs, but frequently abused by malware/hooks to intercept hardware breakpoints or alter execution context.
  - On Linux, optimized binaries routinely omit frame pointers (`-fomit-frame-pointer`). `kira_elf_unwind.c` parses `.eh_frame` CIE/FDE records and evaluates DWARF CFA instructions (`DW_CFA_def_cfa`, `DW_CFA_offset`, `DW_CFA_remember_state`) with strict bounds and 64-bit LEB128 shift-overflow guards, recovering call stacks safely from a `sigaltstack` crash handler without blind stack walking.

### Q6: How do PE's two-level `(DLL, symbol)` imports contrast with ELF64's flat global symbol namespace and `LD_PRELOAD` interposition?
- **Namespace Isolation vs Composable Interposition:**
  - PE binds every import to a specific exporting DLL, preventing accidental name clashes when two unrelated libraries export the same symbol, but requiring explicit IAT hooking or Wine's `WINEDLLOVERRIDES` to intercept calls.
  - ELF64 searches loaded DSOs in breadth-first load order (`kira_ldso_resolve_symbol()`), preferring strong over weak definitions and allowing `LD_PRELOAD` / `RTLD_NEXT` (`kira_ldso_resolve_symbol_next()`) for instrumentation, Vulkan/Mesa layers, and memory allocators.
- **Preventing Symbol Pollution on Linux:**
  - Because ELF64's flat namespace can silently shadow internal helpers across shared libraries, KiraOS shared components should default to `-fvisibility=hidden`, export only explicit `kira_*` public symbols, and avoid `LD_PRELOAD` injection into sandboxed or Proton game processes.

### Q7: How does Wine/Proton's PE/UNIX boundary preserve Windows loader & SEH semantics for AAA games without putting a PE loader in the Linux kernel?
- **Why Legacy ELF-Wrapped DLLs Broke Anti-Cheat & DRM:**
  - Older Wine builds compiled `ntdll.dll` and `kernel32.dll` as native ELF `.so` files. Modern AAA games, DRM, and anti-cheat inspect in-memory PE headers, IAT thunks, `.pdata` unwind tables, and `TEB`/`PEB` module lists—aborting whenever those Windows structures are absent.
- **The Modern PE/UNIX Split:**
  - Wine 7+/Proton builds core Windows DLLs as genuine PE32/PE32+ images loaded by Wine's userspace `ntdll` loader (preserving `DllMain`, IAT layout, `WINEDLLOVERRIDES` `n,b`/`b,n`, and x64 SEH/VEH dispatch via Linux `SIGSEGV` user-mode trampolines), while isolating Linux syscalls inside companion `*.so` UNIX modules (`ntdll.so`).
  - In KiraOS, `kira_pe.c` inspects the target `.exe` (routing D3D12 -> `PROTON_VKD3D`, D3D8–11 -> `PROTON_DXVK`, Vulkan -> passthrough, Win32 -> Wine) and `kira_wine.c` configures the prefix and `WINEDLLOVERRIDES` policy, letting Proton own the PE/UNIX boundary intact.

### Q8: What is the exact clean-room role of KiraOS's five loader modules, and what over-engineering must `v0.1.0-alpha` strictly avoid?
- **Inspect, Validate, Diagnose, Route—Never Replace:**
  - `kira_elf_loader.c` and `kira_elf_ldso.c` belong in **static/preflight security verifiers and tooling** (auditing `W^X`, `PT_GNU_RELRO`, `DT_RUNPATH` hygiene, `AT_SECURE` isolation, and `DT_NEEDED` DAG cycles for `kira-pkg` and Security Gate).
  - `kira_elf_unwind.c` belongs in **self-contained crash diagnostics** for `kira-init`/`kira-ctl`.
  - `kira_pe.c` and `kira_wine.c` belong in the **PE preflight classifier and Proton/Wine launcher config layer**.
- **Over-Engineering to Strictly Avoid:**
  - **Never replace glibc/musl `ld.so`** with a bespoke production dynamic linker: maintaining TLS (`TLSDESC`/`GD`), IFUNC resolvers, GNU symbol versioning, and thread-safe `dlopen` is a multi-decade ABI liability.
  - **Never build a bespoke Linux kernel PE loader (`binfmt_pe`)** or reimplement Wine's `ntdll` PE loader / `WinSxS` XML stack: Ring-0 PE parsing expands kernel attack surface with zero advantage over Wine/Proton's userspace PE/UNIX split.

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

### Honest `v0.1.0-alpha` Status
| KiraOS Module | Clean-Room Role | `v0.1.0-alpha` Wiring Status | Target Live Integration |
| :--- | :--- | :--- | :--- |
| `src/kira_wine.c` | Prefix lifecycle, `WINEDLLOVERRIDES`, Proton env | **Live-wired** in `src/kira_ctl_main.c` + `tests/test_wine.c` | Pair with `kira_pe.c` auto-overrides |
| `src/kira_pe.c` | PE32/PE32+ header, import & security flag classifier | Standalone + `tests/test_pe.c` (not yet live-wired) | `kira-run` / `kira-ctl` Proton preflight |
| `src/kira_elf_loader.c` | `PT_LOAD` `W^X` validator & `auxv` stack planner | Standalone + `tests/test_elf_loader.c` (not yet wired) | `kira-pkg` & Security Gate ELF audit |
| `src/kira_elf_ldso.c` | `DT_RUNPATH`/`AT_SECURE` & `DT_NEEDED` DAG auditor | Standalone + `tests/test_elf_ldso.c` (not yet wired) | `kira-pkg` & Security Gate DSO audit |
| `src/kira_elf_unwind.c` | `.eh_frame` CIE/FDE & DWARF CFA crash unwinder | Standalone + `tests/test_elf_unwind.c` (not yet wired) | `kira-init` `sigaltstack` crash telemetry |

### Concrete Linux-Native Next Steps
1. **Team 3 — Live-Wire `kira_pe.c` into `kira-run` / `kira-ctl` Pre-Launch Routing:**
   - Run `kira_pe_parse_file()` + `kira_pe_classify()` before spawning Wine/Proton so `kira-run` automatically selects `PROTON_VKD3D` vs `PROTON_DXVK` vs `WINE_GUI`/`WINE_CLI`.
   - Emit matching `kira_wine_dll_rule_t` overrides (`d3d12=n,b`, `d3d11=n,b`, `dxgi=n,b`) and log preflight warnings whenever a PE lacks `NX_COMPAT`, `DYNAMIC_BASE`, or `GUARD_CF`.
2. **Team 1 & Team 4 — Wire `kira_elf_loader.c` + `kira_elf_ldso.c` into Security Gate & `kira-pkg` Audits:**
   - Add an automated ELF hardening gate verifying every first-party KiraOS binary has `has_wx_segment == false`, `PT_GNU_RELRO` + `BIND_NOW` (Full RELRO), and non-executable `PT_GNU_STACK`.
   - Reject packages containing CWD/relative `DT_RUNPATH` entries, missing `SONAME`s, or circular `DT_NEEDED` dependency cycles detected by `kira_ldso_graph_detect_cycle()`.
3. **Team 1 — Wire `kira_elf_unwind.c` into `kira-init` Crash Diagnostics:**
   - On unexpected daemon `SIGSEGV`/`SIGABRT`, feed the crashing binary's `.eh_frame` into `kira_unwind_parse_eh_frame()` + `kira_unwind_resolve_pc()` from a dedicated `sigaltstack` handler to record bounded, signal-safe stack summaries in KiraOS crash telemetry.
   - Pair with `.eh_frame` retention on all KiraOS daemons so crash traces remain deterministic without shipping debug symbols on rootfs.

### Explicit Anti-Patterns & Over-Engineering Guardrails
- **Do NOT replace `ld.so`:** System glibc/musl `ld.so` + Linux `binfmt_elf` remain the sole native ELF execution path.
- **Do NOT add a kernel PE loader or duplicate Wine `ntdll`:** Delegate all PE execution, `DllMain`, SxS, and SEH/VEH emulation to upstream Wine/Proton's PE/UNIX boundary.
- **Do NOT inject `LD_PRELOAD` across privilege or game boundaries:** Keep `AT_SECURE` clean and use explicit Vulkan layers or `WINEDLLOVERRIDES` instead.
- **Do NOT add CWD to `DT_RUNPATH` or permit `RPATH`:** Enforce `$ORIGIN`-scoped `DT_RUNPATH` only when bundled shared libraries are genuinely required.
