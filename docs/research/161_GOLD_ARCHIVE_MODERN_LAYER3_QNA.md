# Study 161: Gold Archive & 2026 Cross-OS Layer-3 Runtime Q&A

**Date:** 2026-12-30  
**Scope:** Team 3 & Team 7 (`src/runtime/*`) — 10 parallel disjoint lanes inspecting `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip` in memory via Python `zipfile` (no extraction to disk), benchmarked against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB MADV_HUGEPAGE`, AVX2 `INT8xINT8`, `0-float` INT8 LSM guard `[0..126]` / `127` fail-closed), and `truss` (4-clause formal contracts + replayable proofs).  
**Invariants:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), `0 >= 64 KiB` stack frames (`-Wstack-usage=65536`), `2 MiB MADV_HUGEPAGE` arenas (`include/kira_hugepage.h`, preserving 3-field `kira_huge_buf_t` ABI), **no artificial `4 MiB` cap**, `0-float` INT8 guards, and replayable proof hashes.  
**10-Lane Mean Score:** **82.60/100** (`826 / 10`).

---

## Executive Matrix

| Lane | Gold Archive Subsystem | Target Runtime File | Score | Primary Defect Eliminated | Key Layer-3 Upgrade |
| ---: | :--- | :--- | ---: | :--- | :--- |
| 1 | MS-DOS 4.0 Loader (`EXEC.ASM`, `PDB.INC`, `FCB.ASM`, `FAT.ASM`) | `src/runtime/win32/kira_pe.c` | **82** | Static reloc buffer, unchecked `ADD [BX],SI`, `REP MOVSB`, ignored checksum | `kira_pe_apply_reloc_stream()` — 16 KiB chunked heap stream, `uint64_t` offsets, SHA-256 proof |
| 2 | MS-DOS 4.0 Path & Env (`TENV.ASM`, `PATH1.ASM`, `TENV2.ASM`, `DOS/PATH.ASM`) | `src/runtime/win32/kira_steam_compat.c` | **86** | 32 KiB `CMP BX, 8000H` env cap, fixed `OpenBuf,128`, raw `0x05`→`0xE5` | `kira_env_slab_t` + `kira_dos_resolve_path()` — dynamic arena, proof hash |
| 3 | NT 3.5 Object Manager (`HANDLE.C`, `OBHANDLE.C`, `OBREF.C`, `OBSDATA.C`, `CAPTURE.C`, `ACCESSCK.C`) | `src/runtime/core/kira_obj_table.c` | **84** | Flat `TableEntries`, global `ObpLock`/`HandleTableListLock` contention | `kira_hent_t` atomic gen-tagged entry + `kira_obj_ref_checked()` with `kira_ob_proof_t` |
| 4 | NT 3.5 Memory Manager (`VADTREE.C`, `ADDRSUP.C`, `MI.H`, `CREASECT.C`) | `src/runtime/core/kira_elf_loader.c` | **84** | Splay-tree contention and fixed `X64K` granularity | `KiraVadNode` AVL tree (`16 KiB` / `2 MiB` align) + `kira_elf_vad_map_segment()` |
| 5 | Win2K Registry Hive (`hivedata.h`, `hivecell.c`, `hivechek.c`) | `src/runtime/win32/kira_reg.c` | **84** | 32-bit `HCELL_INDEX`, `ASSERT`-only bounds, `p = (ULONG)p + Bin->Size` wrap, `INT32_MIN` UB | `kira_reg_cell_resolve()` — 64-bit arena, unsigned `0u - (uint32_t)raw` magnitude |
| 6 | Win2K LPC / CSRSS (`lpcconn.c`, `csrinit.c`, `lpcsend.c`, `lpcp.h`, `lpccompl.c`) | `src/runtime/android/kira_binderbox.c` | **84** | Global `LpcpLock`, ad-hoc client SID capture | `kira_port_contract_t` + `kira_binderbox_secure_connect()` with `kira_proof_log_t` |
| 7 | NT5 Shim Engine (`shimdb.h`, `sdbp.h`, `read.c`, `dbaccess.c`, `index.c`, `sdbapi.c`, `shimeng.c`) | `src/runtime/win32/kira_shimdb.c` | **84** | `dwOffset + dwSize` 32-bit wrap, recursive `SdbpPatternMatch`, SEH-masked faults | `kira_shimdb_match()` — iterative $O(n \cdot m)$ matcher, 64-bit offsets, `kira_match_proof_t` |
| 8 | NT5 Direct3D / Sync (`devlock.hxx`, `d3d.cxx`, `ddraw.cxx`, `ddheapl.cxx`, `ddheap.cxx`) | `src/runtime/gpu/kira_vk_sync2.c` | **78** | `DDERR_WASSTILLDRAWING` spin-poll, 32-bit `VMEML` `DWORD`/`FLATPTR` | `KiraSync2Node` + `kira_vk_sync2_wait()` — deadline-bounded wait + proof hash |
| 9 | NT5 Scheduler / Job (`balmgr.c`, `dpcsup.c`, `thredobj.c`, `psinit.c`, `psjob.c`) | `src/runtime/win32/kira_gamemode.c` | **74** | Global ready-queue lock, 16-thread scan, unbounded boost | `kira_gm_admit_boost()` — job-class ledger + `KiraGmProof` admission gate |
| 10 | Cross-Archive Checksum & Reloc (`RTL/CHECKSUM.C`, `LDRRELOC.C`, `ldrreloc.c`) | `src/runtime/gpu/kira_vulkan_pipeline.c` | **86** | `if (HeaderSum == 0) return TRUE;` bypass, unchecked `TotalCountBytes`/`SizeOfBlock` subtraction | `kira_vk_verify_reloc_stream()` — SHA-256 + `0-float` INT8 LSM gate + `kira_reloc_proof_t` |

---

## Lane 1 — MS-DOS Loader → `src/runtime/win32/kira_pe.c` (`82/100`)

**Archive Evidence**
- `MS-DOS-main/v4.0/src/DOS/EXEC.ASM` (931 lines): MZ magic `4D5A` (`L104`, `L296–L306`), `.COM` fallback (`L308–L309`), 16-byte paragraph sizing (`L315–L319`), static relocation buffer (`L119`, `L500–L529`) with unchecked `ADD [BX],SI`, unchecked FCB/command-tail `REP MOVSB` (`L685–L727`), and ignored header checksum (`L113`).
- `MS-DOS-main/v4.0/src/INC/PDB.INC` (51 lines): `FilPerProc EQU 20` (`L8`), `PDB_JFN_Table` (`L22`), `PDB_environ` (`L27`), `PDB_Next_PDB` (`L34`).
- `MS-DOS-main/v4.0/src/DOS/FCB.ASM` (504 lines): `MakeFcb` (`L53`).
- `MS-DOS-main/v4.0/src/DOS/FAT.ASM` (695 lines): `IsEof` (`L77–L95`), `UNPACK` (`L108–L145`) raising `INT 24h` on malformed cluster chains.

**2026 Cross-OS Gap**  
Modern loaders (Windows 11 `ntdll` PE32+ mapper with CFG/XFG, macOS/iOS `dyld4` chained fixups, Linux `fs/binfmt_elf.c` + `mseal`) forbid executing unverified relocations, reject implicit `.COM`-style fallbacks, and isolate relocation parsing from live writable code pages.

**Proposed ISO C11 Contract & Signature**
```c
int kira_pe_apply_reloc_stream(FILE *fp, uint8_t *img, size_t img_sz,
                               uint64_t rloc_off, uint32_t rloc_cnt,
                               uint64_t delta, uint8_t proof_out[32]);
```
- **Preconditions:** `fp != NULL`, `img != NULL`, `img_sz > 0`, `rloc_off` and `rloc_cnt * reloc_entry_sz` checked in `uint64_t` with zero overflow.
- **Mechanism:** Chunked `16 KiB` heap buffer (zero large stack frames), `2 MiB` `MADV_HUGEPAGE` backing arena, `0-float` INT8 relocation-density guard (`[0..126]` pass, `127` fail-closed), streaming SHA-256 into `proof_out`.
- **Postconditions:** Returns `0` only if every relocation lands strictly inside `[0, img_sz)` and passes the INT8 density guard; otherwise leaves no partial unverified commit and returns a negative `errno`-style error.

---

## Lane 2 — MS-DOS Path & Environment → `src/runtime/win32/kira_steam_compat.c` (`86/100`)

**Archive Evidence**
- `MS-DOS-main/v4.0/src/CMD/COMMAND/TENV.ASM` (633 lines): `FIND_NAME_IN_environment:304`, `COMSPEC` lookup (`L144–148`), hard `32 KiB` cap (`L553: CMP BX, 8000H`, `L542: SUB BX,2`).
- `MS-DOS-main/v4.0/src/CMD/COMMAND/PATH1.ASM` (507 lines): drive synthesis (`L164–174`), `Path_Crunch:417`.
- `MS-DOS-main/v4.0/src/CMD/COMMAND/TENV2.ASM` (663 lines): `$CHDIR:98`, `PATHCRUNCH:523`.
- `MS-DOS-main/v4.0/src/DOS/PATH.ASM` (363 lines): `$CURRENT_DIR:64`, fixed `OpenBuf,128` (`L46`), leading `0x05`→`0xE5` rewrite (`L104–117`).

**2026 Cross-OS Gap**  
Linux `openat2(RESOLVE_BENEATH)`, Windows 11 normalized `NT` object paths, and Android scoped storage eliminate fixed `128`-byte/`32 KiB` buffers and treat uncanonicalized drive/separator tricks as escape vectors.

**Proposed ISO C11 Contract & Signature**
```c
typedef struct { uint8_t *buf; size_t len, cap; } kira_env_slab_t;

int kira_dos_resolve_path(const kira_env_slab_t *env, const char *in,
                          char **out, size_t *out_len, uint64_t *proof_hash);
```
- **Invariant:** No artificial `32 KiB` or `4 MiB` ceiling; slab grows via checked `kira_huge_buf_t`-compatible allocation. Rejects embedded NULs, traversal escapes, and raw `0x05`/`0xE5` smuggling while emitting a 64-bit `proof_hash` binding the canonicalized output to the environment snapshot.

---

## Lane 3 — NT 3.5 Object Manager → `src/runtime/core/kira_obj_table.c` (`84/100`)

**Archive Evidence**
- `NT-782/PRIVATE/NTOS/EX/HANDLE.C` (1,168 lines): flat `TableEntries`, global `HandleTableListLock` (`L70`, `L623`, `L710`).
- `OB/OBHANDLE.C` (1,651 lines): global `ObpLock` (`L49–114`).
- `OB/OBREF.C` (893 lines): `ExLockHandleTableShared` / `SeComputeDeniedAccesses` (`L397–415`).
- `OB/OBSDATA.C` (814 lines): 256-bucket security-descriptor deduplication cache (`L111`, `L321–358`).
- `SE/CAPTURE.C` (2,297 lines): `SeValidSecurityDescriptor` (`L1991–2032`).
- `SE/ACCESSCK.C` (1,795 lines): `SepAccessCheck` (`L241–361`).

**2026 Cross-OS Gap**  
Modern object tables use generation-tagged lock-free lookups, immutable captured security descriptors, and per-handle access masks instead of serialized global locks.

**Proposed ISO C11 Contract & Signature**
```c
typedef struct {
    _Atomic uint64_t ptr_gen;
    uint32_t rights;
    uint32_t type_id;
    uint8_t  lsm_i8;
} kira_hent_t;

typedef struct {
    uint64_t handle;
    uint64_t gen;
    uint32_t type_id;
    uint32_t granted;
    uint64_t digest;
} kira_ob_proof_t;

int kira_obj_ref_checked(kira_otab_t *t, uint64_t h, uint32_t type,
                         uint32_t req, const int8_t *ctx_i8,
                         void **out, kira_ob_proof_t *pf);
```
- **Invariant:** Atomic generation check prevents ABA handle reuse; `lsm_i8` evaluates fail-closed at `127`; `type_id` and `req ⊆ rights` are checked before returning `*out`.

---

## Lane 4 — NT 3.5 Memory Manager → `src/runtime/core/kira_elf_loader.c` (`84/100`)

**Archive Evidence**
- `NT-782/PRIVATE/NTOS/MM/VADTREE.C` (449 lines): `MiInsertVad` (`L31`), `X64K` granularity (`L192–199`), `MiInsertNode` (`L201`).
- `MM/ADDRSUP.C` (1,443 lines): splay tree (`L72–84`, `L469`), `MiCheckForConflictingNode` (`L1075`), `MiFindEmptyAddressRangeInTree` (`L1136`).
- `MM/MI.H` (3,036 lines): `CONTROL_AREA` (`L1057`), `SECTION` (`L1190`), `MMVAD` (`L1232`), `MMVAD_SHORT` (`L1248`).
- `MM/CREASECT.C` (3,267 lines): `NtCreateSection` (`L118`), `MmCreateSection` (`L285`), `SEC_COMMIT|SEC_RESERVE|SEC_IMAGE` (`L429–445`).

**2026 Cross-OS Gap**  
Splay trees mutate on lookup (hurting read-mostly concurrency), and hard-coded `64 KiB` granularity conflicts with Android/Apple `16 KiB` pages and Linux/Windows `2 MiB` large/huge pages.

**Proposed ISO C11 Contract & Signature**
```c
typedef struct KiraVadNode {
    uint64_t start;
    uint64_t end;
    uint32_t prot;
    uint32_t height;
    struct KiraVadNode *left;
    struct KiraVadNode *right;
} KiraVadNode;

int kira_elf_vad_map_segment(KiraElfCtx *ctx, uint64_t vaddr, uint64_t seg_sz,
                             uint32_t prot, uint64_t align);
```
- **Invariant:** Strict AVL balance ($O(\log n)$ lookups with zero mutation during search), `align` constrained to `16 KiB` or `2 MiB`, W^X rejection for simultaneous write + execute, and explicit overlap check before commit.

---

## Lane 5 — Win2K Registry Hive → `src/runtime/win32/kira_reg.c` (`84/100`)

**Archive Evidence**
- `win2k-master/private/ntos/inc/hivedata.h` (567 lines): 32-bit `HCELL_INDEX` (`L81–95`: `TYPE 0x80000000`, `TABLE 0x7fe00000`, `BLOCK 0x001ff000`, `OFFSET 0x00000fff`).
- `config/hivecell.c` (1,659 lines): `HvpGetCellPaged` (`L150–222`) relying on `ASSERT`-only bounds checks (`L211`, `L213`).
- `config/hivechek.c` (392 lines): `HvCheckHive` 32-bit wrap at `p = (ULONG)p + Bin->Size` (`L127`, `L153`); `HvCheckBin` signed `p->Size * -1` undefined behavior on `INT32_MIN` (`L285–297`).

**2026 Cross-OS Gap**  
Release builds must enforce runtime bounds checks on every cell dereference, eliminate signed negation UB, and support 64-bit offsets on large arenas without artificial 32-bit wrap ceilings.

**Proposed ISO C11 Contract & Signature**
```c
int kira_reg_cell_resolve(const kira_hive_t *h, uint64_t idx,
                          const uint8_t **out, uint64_t *proof_hash);
```
- **Invariant:** Replaces `p->Size * -1` with `uint32_t mag = 0u - (uint32_t)raw;`, verifies `idx + mag <= h->arena_len` in 64-bit arithmetic, checks bin containment in production builds (never `assert()`-only), and returns a 64-bit `proof_hash`.

---

## Lane 6 — Win2K LPC / CSRSS → `src/runtime/android/kira_binderbox.c` (`84/100`)

**Archive Evidence**
- `win2k-master/private/ntos/lpc/lpcconn.c` (786 lines): `SeCaptureSid` (`L253`), `!RtlEqualSid` (`L346`), `SeCreateClientSecurity` (`L407`).
- `dll/csrinit.c` (339 lines): `CsrClientConnectToServer` (`L64`), `NtSecureConnectPort` (`L295`).
- `lpc/lpcsend.c` (1,180 lines, `L62–80`), `lpc/lpcp.h` (188 lines, global `LpcpLock` at `L40`/`L59`), `lpc/lpccompl.c` (699 lines, `L191`).

**2026 Cross-OS Gap**  
Modern IPC (Android Binder with `SO_PEERSEC`/SID verification, Windows 11 ALPC, XNU Mach ports) binds peer identity immutably at connect time and enforces bounded message views without a single global IPC lock.

**Proposed ISO C11 Contract & Signature**
```c
int kira_binderbox_secure_connect(kira_port_t *port,
                                  const kira_sid_t *expected_sid,
                                  const kira_port_contract_t *c,
                                  kira_proof_log_t *proof);
```
- **Invariant:** Constant-time peer SID equality check at handshake, contract-enforced payload and handle bounds, fail-closed rejection on mismatch, and append-only event record into `kira_proof_log_t`.

---

## Lane 7 — NT5 Shim Engine → `src/runtime/win32/kira_shimdb.c` (`84/100`)

**Archive Evidence**
- `nt5src-master/Source/XPSP1/NT/public/internal/windows/inc/shimdb.h` (2,463 lines): `TAG_TYPE_NULL`..`BINARY` (`L108–120`), `TAG_EXE`/`TAG_MATCHING_FILE`/`TAG_LAYER` (`L2295–2299`).
- `sdbp.h` (2,027 lines): `MAX_INDEXES 10` (`L72`), 32-bit `DWORD dwSize` (`L116`).
- `read.c` (773 lines): `SdbGetTagDataSize` (`L169–222`).
- `dbaccess.c` (937 lines): `SdbpReadMappedData` (`L403`) with 32-bit `dwOffset + dwSize` wrap risk.
- `index.c` (1,462 lines): recursive `SdbpPatternMatch` (`L609–680`) vulnerable to stack exhaustion / exponential backtracking.
- `sdbapi.c` (2,341 lines): `ShimExceptionHandler` (`L92–127`). `shimeng.c` (4,938 lines): `SeiHookImports` (`L1095`).

**2026 Cross-OS Gap**  
Untrusted compatibility databases must never trigger recursive stack growth or mask memory corruption behind broad exception handlers; matching must be iterative and bounded in time and memory.

**Proposed ISO C11 Contract & Signature**
```c
int kira_shimdb_match(const uint8_t *arena, size_t len, uint64_t key,
                      const char *pat, kira_tag_t *out,
                      kira_match_proof_t *proof);
```
- **Invariant:** Iterative $O(n \cdot m)$ wildcard matcher (zero recursion, constant stack usage), 64-bit checked slice arithmetic replacing `dwOffset + dwSize`, and explicit failure return with `kira_match_proof_t` instead of SEH swallowing.

---

## Lane 8 — NT5 Direct3D / Sync → `src/runtime/gpu/kira_vk_sync2.c` (`78/100`)

**Archive Evidence**
- `windows/core/dxkernel/dxg/devlock.hxx` (273 lines): `EDD_SHAREDEVLOCK` (`L70–71`).
- `d3d.cxx` (1,253 lines): `D3dLockSurfaces` (`L89`, `L95`).
- `ddraw.cxx` (13,646 lines): `DDERR_WASSTILLDRAWING` spin-poll loop (`L5147–5152`).
- `ddheapl.cxx` (575 lines) & `ddheap.cxx` (1,344 lines): `VMEML` 32-bit `DWORD`/`FLATPTR` (`L65–74`, `L95`).

**2026 Cross-OS Gap**  
Vulkan `VK_KHR_synchronization2` timeline semaphores and Direct3D 12 fences replace busy spin-polling with explicit monotonic deadlines, 64-bit timeline values, and deterministic abandonment detection.

**Proposed ISO C11 Contract & Signature**
```c
int kira_vk_sync2_wait(KiraSync2Node *n, uint32_t count,
                       uint64_t deadline_ns, uint64_t *proof_hash);
```
- **Invariant:** Zero unbounded spin loops; validates `count > 0`, non-null `n`, monotonic `deadline_ns`, and emits a deterministic `proof_hash` over resolved wait nodes and final states.

---

## Lane 9 — NT5 Scheduler / Job → `src/runtime/win32/kira_gamemode.c` (`74/100`)

**Archive Evidence**
- `base/ntos/ke/balmgr.c` (975 lines, `L92–96`, `L885–947`): `KiScanReadyQueues` (global lock, 16-thread scan, 2× quantum boost).
- `ke/dpcsup.c` (535 lines, `L106–121`): `KiQuantumEnd`.
- `ke/thredobj.c` (2,517 lines, `L750–803`): `KeBoostPriorityThread`.
- `ps/psinit.c` (1,067 lines, `L914–947`): `PspJobSchedulingClasses[10]`.
- `ps/psjob.c` (3,439 lines, `L1601–1635`, `L2850–2902`): `JOB_OBJECT_LIMIT_SCHEDULING_CLASS` / `JOB_OBJECT_LIMIT_JOB_MEMORY`.

**2026 Cross-OS Gap**  
Modern schedulers (Linux `cgroup v2` + `sched_ext`, Windows 11 EcoQoS / Job Objects, macOS QoS classes) enforce per-job budgets without holding a global ready-queue lock or granting unthrottled priority boosts that starve peers.

**Proposed ISO C11 Contract & Signature**
```c
int kira_gm_admit_boost(KiraGmJob *job, const KiraGmThread *t,
                        uint64_t now_ns, KiraGmProof *out);
```
- **Invariant:** Enforces integer job-class quota and cooldown windows using `uint64_t now_ns`, denies starvation-inducing boosts deterministically, and records the admission decision in `KiraGmProof`.

---

## Lane 10 — Cross-Archive Checksum & Relocation → `src/runtime/gpu/kira_vulkan_pipeline.c` (`86/100`)

**Archive Evidence**
- NT 3.5 `RTL/CHECKSUM.C` (163 lines, `L81–91`): 16-bit `ChkSum()`.
- Win2K (`111 lines`, `L88–96`) & NT5 (`342 lines`, `L240–252`): `if (HeaderSum == 0) return TRUE;` silent checksum bypass; NT5 `RtlComputeCrc32()` (`L276–342`, polynomial `0xedb88320L`).
- Relocations: NT 3.5 `LDRRELOC.C` (217 lines, `L77–114`), Win2K `ldrreloc.c` (701 lines), NT5 `ldrreloc.c` (801 lines, `L216–265`) with unchecked `TotalCountBytes -= SizeOfBlock; SizeOfBlock -= sizeof(IMAGE_BASE_RELOCATION);`.

**2026 Cross-OS Gap**  
Zero-valued header checksums must never bypass integrity verification. Modern pipelines require cryptographic digests (SHA-256), strict underflow-safe block framing, and fail-closed anomaly scoring before accepting binary blobs.

**Proposed ISO C11 Contract & Signature**
```c
int kira_vk_verify_reloc_stream(const uint8_t *img, size_t img_len,
                                const uint8_t *reloc, size_t reloc_len,
                                const uint8_t expected_sha256[32],
                                int8_t lsm_threshold_i8,
                                kira_reloc_proof_t *out_proof);
```
- **Invariant:** Eliminates `HeaderSum == 0` bypass, checks `SizeOfBlock >= sizeof(header)` and `SizeOfBlock <= remaining` before every subtraction, validates full SHA-256 against `expected_sha256`, enforces `lsm_threshold_i8` in `[0..126]` (`127` fail-closed), and outputs `kira_reloc_proof_t`.

---

## Implementation Priority & Verification Checklist

1. **Immediate (High Impact, Low Risk):** Lane 10 (`kira_vk_verify_reloc_stream`), Lane 5 (`kira_reg_cell_resolve` unsigned magnitude + release bounds), and Lane 1 (`kira_pe_apply_reloc_stream`).
2. **Next:** Lane 2 (`kira_env_slab_t` / `kira_dos_resolve_path`), Lane 7 (iterative `kira_shimdb_match`), Lane 3 (`kira_obj_ref_checked`), Lane 4 (`KiraVadNode` AVL), and Lane 6 (`kira_binderbox_secure_connect`).
3. **Follow-on:** Lane 8 (`kira_vk_sync2_wait`) and Lane 9 (`kira_gm_admit_boost`).
4. **Gates Required Before Merging Any Implementation:** `make clean && make -j$(nproc) && make test`, `-Wstack-usage=65536` (`0 >= 64 KiB` frames), `-std=c11 -D_FORTIFY_SOURCE=3 -Wvla -Werror`, and replayable selftest vectors for every new proof struct.
