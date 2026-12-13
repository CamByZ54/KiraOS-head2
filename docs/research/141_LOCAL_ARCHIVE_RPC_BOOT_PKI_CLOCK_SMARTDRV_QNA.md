# Study 141 — Local 2.4 GB Archive + 30-Year Cross-OS Clean-Room Deep Research & Q&A (Part B: RPC/NDR Marshaling, Bootloader/ACPI Handoff, PKI/PQC Trust Store, Kernel Clock/Timer Wheel & SMARTDRV Block Cache)

- **Date:** 2026-12-13
- **Scope:** Local Archive Forensics (`nt5src-master`, `win2k-master`, `MS-DOS-main`) + 30-Year Cross-OS Architecture Comparison (Windows 11, macOS/iOS Darwin/XNU, Android 15–17, Linux 6.12–7.0) -> Clean-Room C11 Designs for KiraOS (`v0.1.0-alpha`, 1-Year Flagship + Lifelong Evolution)
- **Clean-Room Policy:** Zero proprietary source code copied. All C11 data structures, lock protocols, and invariants below are original clean-room designs conforming to KiraOS standards (`0 B` new static `.bss`, caller-owned structs, GCC 15 + `_FORTIFY_SOURCE=3`).
- **Part B Score (R6–R10):** Mean **88.20 / 100**
- **Combined 10-Agent Score (Studies 140 + 141, R1–R10):** Mean **88.00 / 100**

## Master 10-Agent Peer-Reward Scoreboard (Studies 140–141)

| Agent | Study | Domain | KiraOS Target Module | Score |
| :--- | :---: | :--- | :--- | :---: |
| **R2** | 140 | PnP Device Tree & Resource Arbiter | `src/init/kira_dev_tree.c` | **89/100** |
| **R6** | 141 | RPC/NDR Bytecode Marshaling & Zero-Copy IPC | `src/runtime/core/kira_ipc_codec.c` | **89/100** |
| **R7** | 141 | Bootloader, ACPI Discovery & Verified UEFI Handoff | `src/boot/kira_boot_handoff.c` | **89/100** |
| **R1** | 140 | Process/Thread Creation & Job Object Isolation | `src/init/kira_proc_sandbox.c` | **88/100** |
| **R5** | 140 | NLS Unicode Tables, UTF-8/16 & Cross-OS Filenames | `src/common/kira_utf_nls.c` | **88/100** |
| **R8** | 141 | PKI Certificate Store & Hybrid PQC Trust Verifier | `src/common/kira_pki_trust.c` | **88/100** |
| **R9** | 141 | Kernel Clock, Timer Wheel & Tickless Coalescing | `src/common/kira_clock_sched.c` | **88/100** |
| **R3** | 140 | Kernel Event Tracing & Lock-Free Flight Recorder | `src/common/kira_trace_ring.c` | **87/100** |
| **R4** | 140 | TrueType Font Driver, Glyph Cache & GPU Atlas | `src/compositor/kira_font_atlas.c` | **87/100** |
| **R10** | 141 | MS-DOS `SMARTDRV`/`RAMDRIVE` & Crash-Safe Block Cache | `src/init/kira_blk_cache.c` | **87/100** |
| **Mean** | **140–141** | **All 10 Parallel Agents (Local 2.4 GB Archive + 30-Year Cross-OS)** | **10 Core Subsystems (`0 B` static `.bss`)** | **88.00/100** |

## R6 — RPC / NDR Marshaling & Zero-Copy IPC (`89/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **Five-Table NDR Bytecode Interpreter (`com/rpc/ndr20/`, 90 files, 2.28 MB):** MIDL emits compact format-string bytecode (`fmtstr.h`, 3,353 LOC) dispatched across five parallel tables (`Marshall`, `Unmarshall`, `Size`, `MemSize`, `Free`). `NDR_POINTER_QUEUE` (`pointerq.cxx`) linearizes nested pointers iteratively to avoid stack exhaustion.
- **Async RPC & Transport Isolation (`async.cxx`, `com/rpc/runtime/mtrt/`, 133 files, 3.86 MB):** 4-phase async state machine (`PREP -> SET -> CALL -> ERROR`) guarded by poisoned teardown signatures, a 16-byte `AsyncGuard` canary, and `InterlockedCompareExchange` on `AsyncHandle->Lock`. Transports split cleanly into local LPC (`lpcclnt/svr.cxx`), OSF TCP/Pipes (`osfclnt/svr.cxx`), and datagrams (`dgclnt/svr.cxx`).
- **Historic Failure Modes:** 32-bit fragment-coalescing integer overflow in `OSF_*::GetCoalescedBuffer` (root cause of `CVE-2022-26809`, CVSS 9.8); opt-in `/robust` correlation (`attack.cxx`) leaving legacy stubs unvalidated; SEH unwind partial-unmarshal UAFs.

### 2. 30-Year Cross-OS Evolution
| Platform | Transport & Copy Model | Wire Format & Schema | Security & Failure Modes |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | LPC / OSF TCP / Named Pipes | NDR20 / NDR64 bytecode | 32-bit coalescing overflow; opt-in `/robust` |
| **Windows 11** | ALPC port sections + RPC/WinRT | NDR64 + WinRT metadata | Endpoint ACLs, channel binding; tightened alignment |
| **macOS / iOS** | Mach messages + OOL VM CoW | XPC typed dicts + MIG | Audit tokens + entitlements + `EXC_GUARD` port guards |
| **Android** | `/dev/binder` single-copy `mmap()` | AIDL `Parcel` stream | Kernel UID/PID + SELinux; 1 MB shared pool limit |
| **Linux** | D-Bus (4 copies) / Varlink / Cap'n Proto | Signatures / JSON / zero-copy arenas | `SO_PEERCRED`/`pidfd`; Cap'n Proto traversal-word limits |

### 3. Clean-Room C11 Layer-3 Design (`src/runtime/core/kira_ipc_codec.c`, `0 B` static `.bss`)
- **64-Byte Cacheline Wire Header (`kira_ipc_header_t`):** Carries `KIPC` magic, `interface_hash`, `method_id`, `payload_bytes`, `cap_count`, kernel-stamped unforgeable `(peer_uid, peer_pid, peer_entitlement)`, and `schema_digest`.
- **Fixed 8-Byte Schema Bytecode (`kira_ipc_schema_op_t`):** Lives in `const` `.rodata` (`<= 256` ops); unconditional `kira_ipc_validate()` runs before zero-copy reads using a caller-owned 16-deep iterative stack (`kira_ipc_cursor_t`) and an 8 MiB `traversed_words` amplification budget.
- **Seal-on-Send & Generation-Tagged Async:** Bulk payloads (`> 4 KiB`) transfer via write-sealed shared memory; `kira_ipc_async_call_t` packs `(generation << 32) | state` into one `_Atomic uint64_t` CAS word. Zero heap allocation, zero SEH, `0 B` static `.bss`.

### 4. Engineering Q&A
1. **Q: Why fixed 8-byte `.rodata` schema opcodes instead of NDR20 variable-length format strings?**
   **A:** Fixed 8-byte ops give O(1) indexed jumps, zero unaligned bytecode stride math, bounded op counts (`<= 256`), and compile-time schema verification.
2. **Q: How do we stop TOCTOU mutation on zero-copy shared-memory payloads?**
   **A:** Transport enforces seal-on-send (`PROT_READ` / `F_SEAL_WRITE` before receiver mapping) for bulk payloads and single-copy into receiver-private rings for `<= 4 KiB` inline frames.
3. **Q: Why enforce `0 B` static `.bss` when NDR20/mtrt use global dispatch tables and `BCACHE`?**
   **A:** Immutable dispatch/schema tables live in `.rodata` (not `.bss`), while caller-owned cursors and async structs eliminate global lock contention, reentrancy hazards, and cross-tenant leaks.

### 5. Self-Audit & Deductions (`89/100`)
- `-4`: No live `kiraos-os` GCC 15 + `_FORTIFY_SOURCE=3` compile or fuzz run yet.
- `-3`: Raw `FC_*` opcode enum definitions sit outside `com/rpc/ndr20/` and were not tabulated individually.
- `-2`: Personality shim translation latency (D-Bus/Varlink/NDR64) estimated rather than benchmarked.
- `-2`: Discriminated union opcode (`KIRA_OP_TAGGED_UNION`) deferred to implementation.

## R7 — Bootloader, ACPI Discovery & Verified UEFI Handoff (`89/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **Handoff & Disk Identity (`arc.h`, `arcdisk.c`):** `LOADER_PARAMETER_BLOCK` passes linked lists of loaded images, memory descriptors, boot drivers, and `ArcDiskInformation` (MBR checksums + GPT 128-entry probe) so `ntoskrnl` avoids real-mode BIOS calls.
- **ACPI & Self-Bootstrapping Bump Heap (`blacpi.c`, `i386/acpidtct.c`, `blmemory.c` 1,777 LOC):** Scans EBDA (`0x040E`) then BIOS ROM (`0xE0000`) for RSDP (validating only 20-byte ACPI 1.0 checksum). `BlAllocateHeap` reserves `sizeof(MEMORY_ALLOCATION_DESCRIPTOR)` at the tail of each heap slab so `BlGenerateNewHeap` never recursively allocates on OOM.
- **32->64 Long-Mode Thunk (`amd64/amd64.c`, `amd64x86.c` 65.9 KiB):** Builds 4-level PML4 tables, pre-maps HAL VA space, and deep-copies every 32-bit linked list into `LOADER_PARAMETER_BLOCK_64` before enabling `PAE` + `MSR_EFER.LME` + paging.
- **Failure Modes:** Zero cryptographic verification/TPM measurement; 66 KiB pointer-widening thunk fragility; unchecked `strcpy`/`strcat` on ARC paths; silent descriptor truncation (`BlpTruncateDescriptors`).

### 2. 30-Year Cross-OS Evolution
| Platform | Root of Trust | Anti-Rollback & Policy | Kernel / Handoff Contract |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | None (unverified BIOS/MBR) | None | Mutable `LOADER_PARAMETER_BLOCK` + 32->64 thunk |
| **Windows 11** | UEFI Secure Boot (2023 CA) + TPM 2.0 SRTM/DRTM | `db`/`dbx` + BitLocker PCR 7 | `bootmgfw.efi` -> `winload.efi` -> VBS/HVCI |
| **Apple Silicon** | Immutable `SecureROM` + SEP | SEP-signed `LocalPolicy` + anti-replay nonce | `iBoot2` verifies kernel collection + APFS SSV root |
| **Android (AVB 2.0)** | Hardware RoT / OEM `key0` | Signed `VBMeta` + RPMB rollback counters | `dm-verity` root hashes via verified cmdline |
| **Linux 6.12–7.0** | UEFI Secure Boot + TPM 2.0 (`PCR 7/4/11`) | `systemd-pcrlock` signed PCR prediction | Single signed PE UKI + Limine 64-bit HHDM protocol |

### 3. Clean-Room C11 Layer-3 Design (`src/boot/kira_boot_handoff.c`, `0 B` static `.bss`)
- **Pointer-Free Position-Independent Handoff (`kira_boot_handoff_t`):** Flat fixed-width `uint64_t` struct (`KIRABOOT` magic, `abi_version`, `struct_size`, `hhdm_offset`, `paging_levels` in `{4, 5}`, `boot_slot` A/B, `kira_acpi_handoff_t`, `kira_verified_boot_state_t`, sorted coalesced `mem_regions[256]`, bounded `cmdline[512]`, trailing `handoff_crc64`).
- **Fail-Closed Verification:** Validates both 20-byte ACPI v1 and full extended ACPI v2+ RSDP checksums; enforces `rollback_index >= tpm_nv_floor` (`KIRA_BOOT_ERR_ROLLBACK_BLOCKED`); rejects overlapping conflicting memory regions and `phys_base + byte_length` overflow; seals `handoff_crc64` right before jumping to kernel entry.

### 4. Engineering Q&A
1. **Q: Why forbid all pointers inside `kira_boot_handoff_t`?**
   **A:** Makes the handoff block 100% position-independent across the UEFI identity-map -> kernel higher-half transition with zero pointer fixups or 32->64 thunking.
2. **Q: What if a UEFI server memory map has >256 raw descriptors?**
   **A:** Normalizing UEFI types into 8 classes and coalescing adjacent identical-kind regions collapses typical 300–500 entry maps to ~20–45 entries; genuine overflow fails closed (`KIRA_BOOT_ERR_MEMMAP_OVERFLOW`) rather than silently truncating.
3. **Q: Why seal `handoff_crc64` if the kernel image is already Ed25519-signed?**
   **A:** Ed25519 covers static on-disk images, whereas memory maps, RSDP, HHDM, and PCR masks are synthesized dynamically at boot; `handoff_crc64` catches ABI skew or DMA trampling across `ExitBootServices()`.

### 5. Self-Audit & Deductions (`89/100`)
- `-4`: No live GCC 15 compile or QEMU/OVMF + swtpm test run in this read-only pass.
- `-3`: SMP AP park/wakeup table and framebuffer EDID metadata deferred to sibling struct / ABI v2.
- `-2`: `peldr.c`/`blload.c` PE relocation not deeply traced.
- `-2`: Raw TCG2 event-log physical passthrough deferred to attestation module.

## R8 — PKI Certificate Store & Hybrid PQC Trust Verifier (`88/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **Global-State Win32 PKI (`cryptoapi/pki/certstor/`):** `certstr.cpp` (3,268 LOC), `certhlpr.cpp` (5,284 LOC, 197 `goto`), `crypttls.cpp` (1,034 LOC, 59 `CRITICAL_SECTION` refs), `ctlfunc.cpp` (354 LOC). Total 320 `goto` statements across 9,940 LOC.
- **Critical Architectural Pitfalls Found:**
  1. `crypttls.cpp` multiplexes one Win32 TLS slot across global process/thread linked lists and calls `LoadLibrary`/`ossterm()` inside `DllMain` while holding the Windows loader lock (deadlock/crash vector).
  2. `ctlfunc.cpp` dispatches to runtime OID DLLs inside `__try` and mutates `CtlStores` in place during read-only verification.
  3. `certstr.cpp` (`Asn1ToWideChar`) speculatively parses 8-bit strings as UTF-8 and silently falls back to ANSI on failure (DN-spoofing/parser differential).
  4. `certhlpr.cpp` linearly scans CRL serials with no OCSP stapling or CT/SCT enforcement.

### 2. 30-Year Cross-OS Evolution (to Dec 2026)
| Platform | Trust Store & Isolation | Entropy & Crypto Runtime | Post-Quantum (PQC) Status |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | In-process `crypt32` + runtime OID DLLs | Legacy CAPI + `msoss`/`msasn1` | Classical RSA/SHA-1 only |
| **Windows 11 (24H2–26H1)** | CNG (`bcrypt.sys`) + SymCrypt + VBS/TPM KSP | Shared user/kernel SymCrypt | GA ML-KEM/ML-DSA (Nov 2025), AD CS ML-DSA (May 2026), Schannel hybrid TLS 1.3 (Jul 2026) |
| **macOS / iOS 26** | `Security.framework` -> out-of-process `trustd` + strict CT | `corecrypto` + SEP Secure Enclave | GA `X25519MLKEM768` TLS 1.3 + `CryptoKit` ML-KEM/ML-DSA/X-Wing |
| **Android 17** | Conscrypt (BoringSSL) + StrongBox KeyMint HAL | Isolated SE/iSE + BoringSSL | GA ML-DSA-65/87 in Keystore/AVB/KeyMint/APK + `X25519MLKEM768` |
| **Linux 6.12–7.0 + OpenSSL 3.5+** | `ca-certificates` + kernel `keyrings` | `getrandom()` vDSO (15x faster) + `crypto_sig` | OpenSSL 3.5 default `X25519MLKEM768`; Linux 6.19/7.0 verify-only ML-DSA module signing |

### 3. Clean-Room C11 Layer-3 Design (`src/common/kira_pki_trust.c`, `0 B` static `.bss`)
- **Zero-Copy Views & Caller Scratchpad (`kira_pki_cert_view_t`, `kira_pki_scratch_t`):** Parses up to 8-deep X.509v3 chains in strict canonical DER (depth `<= 16`, zero indefinite-length BER, zero UTF-8->ANSI fallback) using caller-supplied `arena_buf` (reset per link so ML-DSA-87/SLH-DSA-128s NTT scratch stays O(1) in chain depth and stack frames stay `< 4 KiB`).
- **Closed `.rodata` Dispatch & Fail-Closed Hybrids (`kira_pki_alg_ops_t`):** Compile-time `const` table supports `ED25519`, `ECDSA_P256`, `ML_DSA_65/87`, `SLH_DSA_SHA2_128S`, and composite hybrids (`HYBRID_ED25519_ML65`, `HYBRID_P256_ML65` — both must pass or return `KIRA_PKI_ERR_HYBRID_PARTIAL_FAIL`). Immutable `const kira_pki_trust_store_t` eliminates verification-time store mutation and loader-lock races.

### 4. Engineering Q&A
1. **Q: Why reject runtime OID DLL registration when PQC algorithms are still evolving?**
   **A:** Runtime OID DLLs turn untrusted cert fields into code-loading triggers; updating the signed, isolated `trustd` package with a new `const` table entry gives full crypto agility with zero plugin attack surface.
2. **Q: How does `kira_pki_trust.c` avoid stack overflow on 8-deep ML-DSA-87 chains?**
   **A:** `kira_pki_cert_view_t` holds zero-copy slices (`< 2 KiB` total for 8 certs) and reuses `scratch->arena_buf` sequentially per link (`arena_used = 0` after each link), keeping memory O(1) in depth.
3. **Q: Why enforce `require_pqc_or_hybrid` today if public web CAs are still transitioning?**
   **A:** Internal KiraOS trust domains (OS images, kernel modules, updates, IPC services) can enforce hybrid/PQC signatures on Day 1 while public web TLS enforces `X25519MLKEM768` key exchange immediately.

### 5. Self-Audit & Deductions (`88/100`)
- `-4`: No live GCC 15 compile or `objdump -h` `.bss == 0` check in this read-only pass.
- `-3`: XP's separate `chain/` directory (`chain.cpp`) not inspected.
- `-3`: Merkle Tree Certificate (MTC) inclusion-proof union variant not yet modeled.
- `-2`: CRLite cascade-filter binary header left to follow-up spec.

## R9 — Kernel Clock, Timer Wheel & Tickless Coalescing (`88/100`)

### 1. Local Archive Forensic Analysis (`win2k-master` & `nt5src-master`)
- **Hashed Wheel & Reciprocal Indexing (`timersup.c`, `dpcsup.c`, `clockint.asm`, `timindex.c`):** Single-level circular wheel (`TIMER_TABLE_SIZE = 128` in Win2K, doubled to `256` in NT5) indexed via division-free 64-bit fixed-point reciprocal multiply (`MultiplyHigh(DueTime, KiTimeIncrementReciprocal) >> Shift`).
- **Lockless 3-Word Time Publication & DPC Batching:** `KeUpdateSystemTime` writes `High2 -> Low -> High1` in `KUSER_SHARED_DATA` and tracks fractional ticks via `KiTickOffset`. At `CLOCK_LEVEL` it only peeks the bucket head and queues `KiTimerExpireDpc`; `KiTimerExpiration` batches up to `16` DPCs on the stack before dropping the dispatcher lock and copying `Dpc`/`Period` before `KiWaitTest` to avoid stack-allocated `KTIMER` UAF.
- **Failure Modes:** Global dispatcher lock contention; tick quantization (15.625 ms default) forcing system-wide 1 kHz power drain; `while (!KiInsertTreeTimer)` spin on periodic overrun; x86 TSO-only `High2/Low/High1` tearing on ARM64/RISC-V.

### 2. 30-Year Cross-OS Evolution
| Platform | Timebase & Userspace Read | Hardware Event / Tick Model | Coalescing & Power |
| :--- | :--- | :--- | :--- |
| **Win2K / NT 5.1 (Archive)** | `KUSER_SHARED_DATA` `High2/Low/High1` | Periodic tick + 128/256-bucket wheel | None (global timer resolution raises all ticks) |
| **Windows 11 + Hyper-V** | Invariant TSC + `HV_REFERENCE_TSC_PAGE` | Dynamic tick + scoped `GlobalTimerResolutionRequests` | `TimerCoalescing` windows |
| **macOS / iOS (XNU)** | `mach_absolute_time` + `mach_continuous_time` | ARM64 architected timer FIQ (bypasses AIC) | Explicit `leeway` + urgency slop (`DISPATCH_TIMER_STRICT` opt-out) |
| **Android** | `CLOCK_MONOTONIC`/`BOOTTIME`/`*_ALARM` | `timerfd` (`hrtimer`) + RTC `alarmtimer` | `AlarmManager` batching + `wakeup_source` attribution |
| **Linux 6.12–7.1** | `vDSO` `clock_gettime` (`[vvar]`) | One-shot `hrtimer` + `TSC-deadline` + `NO_HZ_FULL` | Linux 7.1 deferred clockevent reprogramming + neighbor-linked RB-tree |

### 3. Clean-Room C11 Layer-3 Design (`src/common/kira_clock_sched.c`, `0 B` static `.bss`)
- **64-Byte Seqlock Time Page (`kira_time_shared_page_t`):** Explicit C11 acquire/release seqlock + 128-bit `((__uint128_t)delta * mult) >> shift` math + dual `MONOTONIC`/`CONTINUOUS` (`sleep_offset_ns`) clocks, safe across x86-64/ARM64/RISC-V and VM guests.
- **Per-CPU Min-Heap (`kira_timer_cpu_queue_t`):** Caller-owned contiguous pointer heap ordered by `latest_ns = earliest_ns + leeway_ns` (O(1) next-wake peek, zero periodic ticks when idle). Coalesces eligible `earliest_ns <= now_ns` timers in batches of `<= 16`, defers hardware `MSR_IA32_TSC_DEADLINE` writes until `kira_clock_commit_hw()` at IRQ/scheduler exit, computes periodic catch-up in O(1) division (zero retry spin), and snapshots `(callback, ctx, period_ns)` before unlocking.

### 4. Engineering Q&A
1. **Q: Why a per-CPU binary min-heap keyed by `latest_ns` instead of an NT-style 256-slot hashed wheel?**
   **A:** Hashed wheels require coarse periodic ticks and fight tickless idle; a contiguous per-CPU min-heap supports nanosecond deadlines, gives O(1) next-wake lookup, and needs ~10 cache-local comparisons at 1,000 timers.
2. **Q: Doesn't keying by `latest_ns` miss coalescing background timers with early `earliest_ns` and distant `latest_ns`?**
   **A:** Pair the primary `latest_ns` heap with a small per-CPU deferred background lane checked whenever any strict/normal wake fires, draining eligible background timers for free during an already-paid CPU wake.
3. **Q: How does `kira_clock_sched.c` stay clean under GCC 15 + `_FORTIFY_SOURCE=3`?**
   **A:** Bounds-checks `cpu < cpu_count` and `count < capacity` on every entry, uses compile-time constant `KIRA_TIMER_BATCH_MAX` (16) stack arrays (zero VLAs), and relies on C11 `<stdatomic.h>` fences rather than raw inline-asm clobbers.

### 5. Self-Audit & Deductions (`88/100`)
- `-4`: Secondary `earliest_ns` background lane noted in Q2 rather than fully encoded as a second struct field.
- `-4`: No live GCC 15 compile or hardware P99 jitter benchmark in this read-only pass.
- `-2`: Cross-CPU remote `kira_timer_cancel()` lock-handoff state machine specified at invariant level only.
- `-2`: NTP/PTP PI frequency-slewing controller left to housekeeping daemon.

## R10 — MS-DOS `SMARTDRV` / `RAMDRIVE` & Crash-Safe Block Cache (`87/100`)

### 1. Local Archive Forensic Analysis (`MS-DOS-main`)
- **BIOS `INT 13h` Interposition & Metadata Separation (`SMARTDRV/{FLUSH13.C,FL13.ASM,ABOVE.ASM,EMM.ASM}`, `RAMDRIVE.ASM`):** Chains `INT 13h` for hard drives, bypasses full-track non-resident streaming transfers (`/c:off`), and keeps dense 14-byte `CACHE_CONTROL` track descriptors (intrusive 16-bit LRU + packed CHS registers) in near conventional RAM while storing track payloads in EMS/XMS.
- **Why MS-DOS 4.0 Abandoned Write-Behind:** Timer-driven `INT 1Ch` lazy writeback flushed in MRU->LRU order with zero dependency ordering; `FLUSH_CACHE` silently marked dirty tracks `TRACK_FREE` on disk write error (silent data loss!); and the Ctrl-Alt-Del flush hook warned (`NOTE WARNING DANGER!!!!!`) of TSR races. Shipping `SMARTDRV` reverted to write-through.
- **Compact Discipline:** `RAMDRIVE.ASM` uses init-time code overlay (copying only the active `EXT`/`EMS`/`RESMEM` backend over the resident template with assembly-time offset assertions).

### 2. 30-Year Cross-OS Evolution
| Platform | Caching & I/O Architecture | Durability & Atomicity | Low-RAM / Flagship Scaling |
| :--- | :--- | :--- | :--- |
| **MS-DOS 4.0 `SMARTDRV` (Archive)** | `INT 13h` track cache + full-track bypass | Write-through default (write-behind unsafe) | 128 KiB–4 MiB EMS/XMS; init code overlay |
| **Windows 11** | DirectStorage lock-free DMA bypass + Storage Spaces SSD write-back tier | Dirty-region tracking + ReFS checksums | Streams directly to GPU/title buffers without DRAM bloat |
| **macOS / iOS** | XNU Unified Buffer Cache (16 KiB pages) | CoW APFS + `F_BARRIERFSYNC` (order) vs `F_FULLFSYNC` (flush) | Greedy reclaimable UBC + in-RAM compression |
| **Android** | F2FS log-structured + ZRAM per-process writeback | `F2FS_IOC_START/COMMIT_ATOMIC_WRITE` CoW batch | Compressed ZRAM + 600 s cooldown + 1.5 GiB free guard |
| **Linux 6.12–7.0** | Large folios (`bs > ps`) + `io_uring` + `RWF_DONTCACHE` dropbehind | `RWF_ATOMIC` untorn NVMe `AWUPF` writes (6.13+) | Folio sizing + dropbehind protects hot working sets |

### 3. Clean-Room C11 Layer-3 Design (`src/init/kira_blk_cache.c`, `0 B` static `.bss`)
- **Caller-Owned Sharded Instance (`kira_blk_cache_t`):** Separates compact 48-byte `kira_blk_desc_t` descriptors (with `dirty_epoch`, `crc32c`, `pin_count`, intrusive 32-bit SLRU links) and power-of-two `kira_blk_hash_slot_t` open-addressed hash table from the caller's aligned `frame_slab`.
- **Crash-Safe Durability Contract:** Auto-downgrades to `WRITE_THROUGH` if `ops.has_verified_flush == false`. Separates `KIRA_SYNC_BARRIER` (epoch ordering) from `KIRA_SYNC_FULL` (hardware `FLUSH`/`FUA`). Never silently drops dirty blocks on I/O error: sets `KIRA_BLK_IO_ERR`, retries, and enters `read_only_quarantine` (`-EIO`) on unrecoverable failure.
- **Scan Resistance & Untorn Writes:** Two-queue SLRU (`probation` -> `hot`) + `DROPBEHIND`/`BYPASS` streaming flags; `KIRA_BLK_ATOMIC_REQ` enforces NVMe `AWUPF` alignment and power-of-two length; `__builtin_mul_overflow` guards all frame-slab offsets under `_FORTIFY_SOURCE=3`.

### 4. Engineering Q&A
1. **Q: Why caller-owned SLRU + open-addressed hashing instead of MS-DOS linear scan or Linux XArray?**
   **A:** Linear scan collapses at 16K–4M blocks, while XArray requires dynamic slab allocation per radix node; a caller-owned power-of-two open-addressed table gives O(1) lookup with `0 B` static `.bss` and zero hidden allocations.
2. **Q: How does separating `KIRA_SYNC_BARRIER` from `KIRA_SYNC_FULL` avoid `F_FULLFSYNC` latency cliffs?**
   **A:** Ordering epochs (`BARRIER`) preserves filesystem invariants at high throughput while reserving costly full media flushes (`FULL`) strictly for transaction commits and checkpoints.
3. **Q: How do we prevent pin-exhaustion deadlocks on low-RAM PCs during writeback?**
   **A:** Cap pinned slots at `slot_count / 2` (`-EBUSY` above cap) and trigger synchronous oldest-epoch drain at `dirty_high_wm = (slot_count * 3) / 4`, always keeping >= 1/8 clean/reclaimable headroom.

### 5. Self-Audit & Deductions (`87/100`)
- `-4`: No compiled prototype or power-cut fault-injection test run in this read-only pass.
- `-3`: Relies on per-CPU/per-device sharding; shared-volume cross-core LBA locking deferred to upper router.
- `-3`: Fixed `block_bytes` per instance (mixed 4 KiB/64 KiB folios require dual instances or buddy slab).
- `-3`: Low-RAM LZ4 clean-victim ring scoped to Q2 rather than initial struct layout.
