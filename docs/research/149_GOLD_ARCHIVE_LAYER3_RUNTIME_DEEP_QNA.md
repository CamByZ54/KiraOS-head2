# Study 149 — Gold Archive (`MS-DOS`, `NT 3.5`, `Win2K`, `NT5/XP`) & 2026 Cross-OS Layer-3 Runtime Architecture Q&A

**Date:** 2026-12-18  
**Scope:** Team 3 & Team 7 (`src/runtime/*`, `include/*`) — 10 parallel read-only researchers inspecting `/working_dir/gold_research/extracted/` (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) in-memory via Python `zipfile` (zero extraction to disk).  
**Modern Baselines:** Windows 11 (2026), Linux 6.12+/7.0, macOS/iOS Darwin/XNU, Android 15–17, `llm.asm` (2 MiB `MADV_HUGEPAGE`, AVX2 `INT8xINT8`, 0-float INT8 LSM guard), and `truss` (`requires`/`ensures`/`terminates`/`effects` formal contracts + replayable proofs).  
**Engineering Rules:** Pure ISO C11, `0 >= 64 KiB` stack frames, 2 MiB `MADV_HUGEPAGE` arenas (no `4 MiB` cap), `0 B` static `.bss` in new runtime descriptors, zero wave/ticket jargon.

## Executive Summary & Scoreboard

| Lane | Domain | Primary Gold Archive Sources | Target KiraOS Files | Proposed Layer-3 ISO C11 Upgrade | Honest Score |
| :--- | :--- | :--- | :--- | :--- | :---: |
| S1 | Process/Thread Scheduling & Wait Queues | `MS-DOS` `DISPATCH.ASM`/`DISP.ASM`/`PROC.ASM`; `NT 3.5`/`Win2K`/`NT5` `ke/waitsup.c`, `ke/thredsup.c`, `ke/balmgr.c`, `ke/amd64/queuelock.c` | `src/runtime/core/kira_run.c`, `src/runtime/win32/kira_gamemode.c` | `Kira-SchedDispatch-L3` (coalition dispatcher, NT starvation boost/decay, `sched_ext` watchdog fallback, ADPF `uclamp`, FNV-1a replay ring) | **84/100** |
| S2 | Object Manager, Handles & Namespace | `NT 3.5`/`Win2K`/`NT5` `ex/handle.c`, `ob/obhandle.c`, `ob/obdir.c`, `ob/obref.c` | `src/runtime/core/kira_obj_table.c`, `src/runtime/core/kira_ns.c` | `Kira-L3 CapNS` (tagged lock-free free list, 2 MiB defer ring, `kira_l3_obj_revoke_object`, `kira_l3_ns_delete`, `openat2`/`pidfd` CapVault bridge) | **84/100** |
| S3 | Virtual Memory, Sections & PE Loader | `NT 3.5`/`Win2K`/`NT5` `mm/creasect.c`, `mm/mapview.c`, `ldrsnap.c`, `ldrreloc.c` | `src/runtime/win32/kira_pe.c`, `src/runtime/exec/kira_exec_pe64.c` | Unified Section-View Relocator (`kira_pe_apply_relocations`), Discardable Releaser (`PROT_NONE` + `MADV_DONTNEED`), O(log N) `kira_pe_verify_cfg_target` | **86/100** |
| S4 | Registry Hive, Recovery & Shim Index | `NT 3.5`/`Win2K`/`NT5` `config/hivecell.c`, `config/hivesync.c`, `config/hiveload.c`, `config/cmindex.c`, `config/cmparse.c` | `src/runtime/win32/kira_reg.c`, `src/runtime/win32/kira_shimdb.c` | Crash-Safe HugePage Hive Compaction (`kira_hive_v2_journal_recover`, `kira_hive_v2_compact`, `kira_nt_hive_validate_index`) & 64 B `kira_truss_proof_t` | **88/100** |
| S5 | I/O Manager, Cancellation & Sync2 | `NT 3.5`/`Win2K`/`NT5` `io/iomgr/iosubs.c`, `io/iomgr/cancelapi.c`, `io/iomgr/complete.c`, `ke/semphobj.c` | `src/runtime/io/kira_uring_netpipe.c`, `src/runtime/gpu/kira_vk_sync2.c` | `kira_l3_ioport_t` (2 MiB `MADV_HUGEPAGE` completion ring, ABA-safe CSQ cancel/complete, timeline semaphore bridge) | **88/100** |
| S6 | Security Reference Monitor & ACL | `NT 3.5`/`Win2K`/`NT5` `se/accessck.c`, `se/privileg.c`, `se/tokendup.c`, `se/seassign.c` | `src/runtime/core/kira_landlock.c`, `src/runtime/core/kira_fast_acl.c` | `kira_l3_srm_arena` (dual-pass `RestrictedSids`, `DENY_ONLY` groups, impersonation floor, privilege masks, `mseal()` policy, chained 64 B proof ring) | **86/100** |
| S7 | DOS/NT Paths, Reparse & Portal FD | `MS-DOS` `DOS/PATH.ASM`/`DIR.ASM`; `NT 3.5`/`Win2K`/`NT5` `io/iomgr/parse.c`, `fsrtl/name.c` | `src/runtime/core/kira_portal_fd.c`, `src/runtime/win32/kira_steam_compat.c` | `kira_l3_path_vault` (`RESOLVE_NO_XDEV` + `st_dev` invariance, DOS/NT lexical hazard rejection, CRC32C-chained 64 B USN event ring) | **89/100** |
| S8 | LPC/ALPC IPC & Cross-ABI Trap Dispatch | `NT 3.5`/`Win2K`/`NT5` `lpc/lpcqueue.c`, `lpc/lpcsend.c`, `lpc/lpcpriv.c`, `ke/*/trap.asm` | `src/runtime/abi/kira_abins.c`, `src/runtime/abi/kira_fault_bridge.c` | `Kira-PortBridge` (512 B NT64 msg cap + uncapped 2 MiB section, SipHash-2-4 guard cookie, `(client_tid, message_id)` impersonation lock, 48 B proof) | **89/100** |
| S9 | Graphics Memory, Surfaces & Pipeline Cache | `NT 3.5`/`Win2K`/`NT5` `ntgdi/gre/hmgrapi.cxx`, `surfobj.cxx`, `CACHELRU.HXX`, `ddheap.c`, `videoagp.h` | `src/runtime/gpu/kira_vk_mem.c`, `src/runtime/gpu/kira_vulkan_pipeline.c`, `src/runtime/win32/kira_dxvk.c` | `kira_vkmem_res_table_t` (generation-tagged GPU residency handles, `PINNED`/`UNPINNED`/`RETIRED`, monotonic timeline retirement, INT8 pressure eviction) | **93/100** |
| S10 | Binary Emulation, WoW/NTVDM & MicroVM | `MS-DOS` `VDMINIT.ASM`; `NT 3.5`/`Win2K`/`NT5` `NT_BOP.C`, `bop.h`, `vint.h`, `intthunk.c`, `wow64/wow64.c` | `src/runtime/vm/kira_cros_mvm.c`, `src/runtime/android/kira_waydroid.c`, `src/runtime/apple/kira_darwin_abi.c` | `kira_darwin_l3_arena_t` (2 MiB `MADV_HUGEPAGE` Darwin/SUD translation arena, 0-float INT8 trap anomaly guard, 48 B `KDP1` proof ledger) | **86/100** |

**10-Lane Combined Mean:** **87.30 / 100**

---

## Key Architectural Findings by Lane

### S1 — Scheduling, Wait Queues & Coalition Dispatch (84/100)
- **Gold Archive:** MS-DOS (`DISPATCH.ASM`/`DISP.ASM`) relies on non-preemptive `INDOS` + `EnterCrit`/`LeaveCrit` guards. NT 3.5 added 32-level `KiReadySummary` queues with dynamic priority boost/decay (`KiUnwaitThread`). Win2K introduced `KeBoostCurrentThread` starvation relief (`Priority = 14`, `2 * ThreadQuantum`, `ROUND_TRIP_DECREMENT_COUNT`). NT5/XP replaced global spinlock contention with queued spinlocks (`KxAcquireQueuedSpinLock`), deferred `ThreadList` batching, foreground separation boosts, and SMT-aware ready selection (`FavoredSMTSet`, `balmgr.c` `READY_WITHOUT_RUNNING = 4 * 75`).
- **2026 Comparison:** Windows 11 EcoQoS/Thread Director, Linux 6.12+/7.0 EEVDF + `sched_ext`, Darwin/XNU Mach task coalitions, Android 15–17 ADPF `uclamp`.
- **KiraOS Gap & Upgrade:** `kira_gamemode.c` caps `KIRA_GM_MAX_CLIENTS = 16` with linear scans, lacks an INT8 anomaly/starvation guard on `kira_gm_apply_plan_batch_l3`, and reallocates its 2 MiB arena per call. `Kira-SchedDispatch-L3` keeps a persistent 2 MiB `MADV_HUGEPAGE` coalition arena (`kira_l3_disp_init`, `kira_l3_score_anomaly_i8`, `kira_l3_disp_step_and_apply`, `kira_l3_disp_verify_proof`) with `kira_scx_guard.h` EEVDF fallback and FNV-1a replay integrity.
- **Deductions (-16):** Userspace `sched_setattr`/cgroup calls per PID (`-8`), FNV-1a instead of kernel attestation (`-5`), 64-core bitmask ceiling (`-3`).

### S2 — Object Manager, Handle Tables & Namespace (84/100)
- **Gold Archive:** NT 3.5 flat arrays evolved into Win2K multi-level paged tables and NT5 3-level radix trees (`ex/handle.c`, lock-free `FirstFree`). NT5 `ob/obref.c` introduced `ObReferenceObjectSafe` (`ObpSafeInterlockedIncrement` refusing `0 -> 1` resurrection) and lock-free `ObpDeferObjectDeletion`. `ob/obdir.c` uses 37-bucket hashing, shadow `DeviceMap` directories, and `OBJ_MAX_REPARSE_ATTEMPTS`.
- **2026 Comparison:** Windows 11 `ObReferenceObjectByHandle`, Linux 6.12+/7.0 `pidfd` + `open_tree`/`MOUNT_ATTR_IDMAP` + `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`, Darwin `ipc_space` port rights/vouchers, Android 15–17 Binder / `rust_binder` (`CVE-2025-68260`).
- **KiraOS Gap & Upgrade:** `kira_obj_table.c`'s `kira_l3_obj_mgr_t` has non-atomic `free_head`/`defer_q`/`num_slabs`, a 32 KiB namespace buffer (`MAX_PROBE = 8`), and no Layer-3 `revoke_object` or `ns_delete`. `Kira-L3 CapNS` upgrades to `_Atomic uint64_t free_head_tagged`, a 2 MiB `defer_q` ring, a 2 MiB epoch-pinned namespace with `kira_l3_ns_delete` and `kira_l3_obj_revoke_object`, and `kira_l3_ns_bind_confined_fd` bridging `openat2`/`pidfd` into `CapVault`.
- **Deductions (-16):** 2-round FNV-style MAC vs. SipHash-2-4 (`-6`), no multi-thread QSBR before `gen_id` reuse (`-5`), `openat2` `EPERM` fallback under strict seccomp (`-5`).

### S3 — Virtual Memory, Section Objects & PE Loader (86/100)
- **Gold Archive:** `mm/creasect.c` enforces `SEC_IMAGE` validation and `SectionAlignment >= FileAlignment`; `mm/mapview.c` enforces 64 KiB alignment and `MiCheckForConflictingVadExistence`; `ldrsnap.c` brackets IAT writes with temporary `PAGE_READWRITE`; `ldrreloc.c` evolved from NT 3.5 `HIGHLOW` to Win2K/NT5 `DIR64` + `LdrRelocateImageWithBias`.
- **2026 Comparison:** Windows 11 CFG/XFG/CET + 2 MiB large pages, Linux `MADV_HUGEPAGE` + `mseal(2)`, Darwin `dyld4` chained fixups, Android 16 KiB pages.
- **KiraOS Gap & Upgrade:** `kira_exec_pe64.c` uses a duplicate `apply_base_relocations` lacking `HIGHLOW` and 8-byte alignment/overflow checks while `kira_pe.c`'s hardened `pe_apply_basereloc_fixups` sits unused; `.reloc` sections marked `DISCARDABLE` stay mapped `PROT_READ`; parsed `GuardCFFunctionTable` is never checked. Promote `kira_pe_apply_relocations`, add `kira_pe_release_discardable` (`PROT_NONE` + `MADV_DONTNEED`), and add O(log N) `kira_pe_verify_cfg_target`.
- **Deductions (-14):** No runtime `GuardXFG` type-hash enforcement (`-8`), no shared cross-process `CONTROL_AREA` section backing (`-6`).

### S4 — Registry Hive, Sequence Recovery & ShimDB (88/100)
- **Gold Archive:** `hivedata.h` defines 4 KiB `"regf"` base blocks (XOR-32 checksum) and `"hbin"` chunks; `hivecell.c` uses negative sizes for allocated cells and coalesces free neighbors; `hivesync.c`/`hiveload.c` implement two-phase `Sequence1`/`Sequence2` commits with `"DIRT"` bitmap `.LOG` recovery; `cmindex.c` evolved from `'il'` leaves to Win2K `'fl'` fast leaves and NT5 `'hl'` hash leaves.
- **2026 Comparison:** Windows 11 VBS-backed hives & signed `.sdb`, Linux `dm-verity` + `composefs`/EROFS, Darwin `cfprefsd` atomic-swap binary plists, Android APEX + SELinux `property_service`.
- **KiraOS Gap & Upgrade:** `kira_hive_v2_put` is append-only with no compaction or `.LOG` recovery; `reg_validate_nt_hive` does not validate `'ir'`/`'fl'`/`'hl'` index leaves; `kira_shimdb.c` lacks a replayable receipt binding hive epoch to shim plan. Add `kira_hive_v2_journal_recover`, `kira_hive_v2_compact`, `kira_nt_hive_validate_index`, and 64 B `kira_truss_proof_t` via `kira_shimdb_lookup_with_proof` / `kira_truss_proof_verify`.
- **Deductions (-12):** No hardware VBS enclave (`-6`) or kernel `dm-verity` enforcement (`-6`) against same-privilege memory tampering.

### S5 — I/O Manager, Cancellation & Sync2 (88/100)
- **Gold Archive:** NT5 `iosubs.c` guards `IoCancelIrp` with cancel spinlock + atomic `CancelRoutine` exchange and checks `CurrentLocation <= StackCount + 1` in `IopfCompleteRequest`; XP's `cancelapi.c` (IoCsq) eliminated global cancel spinlock contention via driver-owned locks; `complete.c` posts mini-packets from lookaside lists onto `PKQUEUE`; `semphobj.c` enforces `NewState <= Limit` under dispatcher lock.
- **2026 Comparison:** Windows 11 `IoRing` + IOCP, Linux 6.12+/7.0 `io_uring` (`SINGLE_ISSUER | DEFER_TASKRUN`, zero-copy Rx, 7.0 BPF SQE filtering) + `/dev/ntsync`, Darwin `kqueue`/GCD, Android seccomp-blocked `io_uring`.
- **KiraOS Gap & Upgrade:** `kira_l3_csq_arena_t` requires per-token polling with no completion queue drain ring and no direct bridge to `kira_vksync_sem_pool_t`. Add `kira_l3_ioport_t` (uncapped 2 MiB+ `MADV_HUGEPAGE` 32 B CQE ring, `kira_l3_ioport_complete_and_post`, `kira_l3_ioport_drain_batch`, `kira_l3_ioport_pressure_i8`, `kira_l3_ioport_destroy`).
- **Deductions (-12):** Single-producer tail assumption (`-2`), `kira_vk_sync2.c` waiter ring still uses a 1-bit spinlock (`-5`), `kira_uring_netpipe.c` uses FNV-1a instead of SHA-256 proofs (`-5`).

### S6 — Security Reference Monitor, ACL & Landlock (86/100)
- **Gold Archive:** NT5 `se/accessck.c` enforces deny-first `ACCESS_DENIED_ACE_TYPE`, `SE_GROUP_USE_FOR_DENY_ONLY` (matching deny ACEs only), and dual-pass `RestrictedSids` intersection; `se/privileg.c` rejects `ImpersonationLevel < SecurityImpersonation` and requires `SE_PRIVILEGE_ENABLED`.
- **2026 Comparison:** Windows 11 AppContainer/LPAC, Linux Landlock ABI v6–v8 + `mseal()`, Darwin `VM_FLAGS_PERMANENT` + TCC/SIP, Android SELinux + StrongBox KeyMint.
- **KiraOS Gap & Upgrade:** `kira_fast_acl.c` lacks impersonation level floor, deny-only groups, dual-pass `RestrictedSids`, and enabled-privilege gating; `kira_landlock.c` and `kira_fast_acl.c` are not unified under one sealed proof engine. Add `kira_l3_srm_arena` (`kira_l3_srm_arena_init`, `kira_l3_srm_seal_policy` with `mseal()`, `kira_l3_srm_evaluate`, `kira_l3_srm_verify_proof_chain`) using 64 B hash-chained proof records in a 2 MiB `MADV_HUGEPAGE` arena.
- **Deductions (-14):** `mseal()` needs separate VMA alignment for policy vs. mutable ring (`-5`), `lstat`/`O_NOFOLLOW` TOCTOU without `openat2` (`-5`), brokered IPC boundary needed for kernel enforcement (`-4`).

### S7 — MS-DOS/NT Path Canonicalization & Portal FD (89/100)
- **Gold Archive:** MS-DOS `PATH.ASM`/`DIR.ASM` enforces 67-byte CDS bounds, wildcard rejection on `MKDIR`/`CHDIR`/`RMDIR`, and DBCS-safe 8.3 matching. NT `io/iomgr/parse.c` tracks `IO_REPARSE_TAG_MOUNT_POINT` (`TraversedMountPoint`, clears `RelatedFileObject`), while `fsrtl/name.c` explicitly leaves component legality to callers.
- **2026 Comparison:** Windows 11 `OBJ_DONT_REPARSE` (`CVE-2025-60710` KEV), Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`, Darwin `O_NOFOLLOW_ANY` + `F_GETPATH`, Android Scoped Storage.
- **KiraOS Gap & Upgrade:** Both `kira_portal_fd.c` and `kira_steam_compat.c` omit `RESOLVE_NO_XDEV` / `st_dev` invariance on fallback; `kira_steam_compat.c` does not block `:`, trailing `.`/` `, or DOS device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1..9`, `LPT1..9`); `kira_l3_fs_journal_t.node_arena` is unused. Add shared `kira_l3_path_vault` (`kira_l3_vault_init`, `kira_l3_validate_rel_path`, `kira_l3_open_confined`, `kira_l3_score_path_risk_i8`, `kira_l3_vault_replay_verify`) with 64 B CRC32C-chained USN proof events.
- **Deductions (-11):** Non-Linux `F_GETPATH` fallback cannot prevent concurrent directory rename TOCTOU (`-5`), process-local proof ring unless persisted (`-3`), compromised child can bypass broker (`-3`).

### S8 — LPC/ALPC IPC & Cross-ABI Trap Dispatch (89/100)
- **Gold Archive:** `ntlpcapi.h` caps messages at 256 B (32-bit) / 512 B (64-bit); `lpcqueue.c` evolved from bounded pools to paged lookaside lists; `lpcsend.c` strips `LPC_KERNELMODE_MESSAGE` and rejects oversized messages (`STATUS_PORT_MESSAGE_TOO_LONG`); `lpcpriv.c` verifies `SERVER_COMMUNICATION_PORT`, `ConnectedPort != NULL`, and exact `LpcReplyMessageId == CapturedMessageId` before impersonation.
- **2026 Comparison:** Windows 11 ALPC/VTL (`CVE-2026-20817`, `CVE-2026-69834`), Linux `seccomp_unotify` + `pidfd_getfd`, Darwin `mach_msg2` + `EXC_GUARD`, Android C/Rust Binder (`~1 MiB` mmap cap).
- **KiraOS Gap & Upgrade:** `kira_abins.c` and `kira_fault_bridge.c` lack a unified guarded IPC & section-backed bulk-transfer ring. Add `Kira-PortBridge` (`kira_pb_port_bind_huge_section`, `kira_pb_send_and_verify_impersonation`, `kira_pb_score_port_guard_i8`) combining NT's 512 B message cap + uncapped 2 MiB section view, SipHash-2-4 `guard_cookie`, `(active_reply_client_tid, active_reply_msg_id)` impersonation lock, and 48 B chained proof records.
- **Deductions (-11):** Userspace policy verifier vs. ring-0 trap/VTL boundary (`-6`), FNV-1a/SipHash-2-4 instead of SHA-256/TPM attestation (`-5`).

### S9 — Graphics Memory, Surfaces & Pipeline Cache (93/100)
- **Gold Archive:** NT `hmgrapi.cxx` uses generation-matched handles (`FullUnique`) and `pHmgLookAsideList`; `surfobj.cxx` promotes bitmaps `> 256 KiB` to mapped kernel sections; `CACHELRU.HXX` pins `bInUse` entries; `ddheap.c` uses `O(N)` `linVidMemFree` scans; `videoagp.h` separates physical/virtual aperture reservation from commit.
- **2026 Comparison:** Windows 11 D3D12/WDDM 3.2 explicit residency, Linux `drm_syncobj` timeline + `dma_buf` explicit sync, Darwin Metal 4 `MTLResidencySet` + `MTL4ArgumentTable`, Android `AHardwareBuffer`.
- **KiraOS Gap & Upgrade:** `kira_vk_mem.c` lacks generation-tagged handles, residency pinning, and deferred timeline-fence retirement — calling `kira_vkmem_free()` can coalesce an in-flight buffer. Add `kira_vkmem_res_table_t` (`kira_vkmem_res_table_init`, `kira_vkmem_res_bind`, `kira_vkmem_res_submit`, `kira_vkmem_res_retire_defer`, `kira_vkmem_res_advance_timeline`) in 2 MiB `MADV_HUGEPAGE` arenas with INT8 `pressure_q7 >= 64` LRU eviction.
- **Deductions (-7):** In-memory `uint64_t` timeline rather than cross-process `drm_syncobj` FD export (`-4`), caller-supplied `retired_seq` vs. hardware fence polling (`-3`).

### S10 — Binary Emulation, WoW/NTVDM & MicroVM (86/100)
- **Gold Archive:** MS-DOS `VDMINIT.ASM` initializes V86 GDT/IDT/CR3/IOPB; NT 3.5 `NT_BOP.C` traps `0xC4 0xC4` invalid opcodes to host dispatch; Win2K `bop.h`/`vint.h`/`intthunk.c` add `FBOP` fast paths, virtual interrupt flags, and aligned thunk marshaling; NT5 `wow64.c`/`cpumain.c` thunk `PEB64->PEB32` and restore `WOW64_TLS_STACKPTR64` on faults.
- **2026 Comparison:** Windows 11 WSL2/VBS/ARM64EC, Linux 6.12+/7.0 KVM `guest_memfd` (noting `CVE-2026-99312`), Darwin Rosetta 2 + Containerization microVMs, Android pKVM/AVF/Microdroid 16 KiB protected VMs.
- **KiraOS Gap & Upgrade:** `kira_cros_mvm.c` and `kira_waydroid.c` already have 2 MiB `MADV_HUGEPAGE` arenas, 0-float INT8 guards, and chained proofs, whereas `kira_darwin_abi.c` lacks all three. Add `kira_darwin_l3_arena_t` (`kira_darwin_l3_arena_init`, `kira_darwin_l3_arena_free`, `kira_darwin_trap_anomaly_i8`, `kira_darwin_l3_proof_emit`, `kira_darwin_l3_proof_verify`) with 48 B `KDP1` FNV-1a chained proof records.
- **Deductions (-14):** 36-entry linear Darwin syscall LUT (`-7`), policy/validation primitives not yet wired to live `PR_SET_SYSCALL_USER_DISPATCH` `SIGSYS` trampolines (`-7`).

---

## Priority Implementation Order (Next Engineering Pass)
1. **S9 (`kira_vkmem_res_table_t`)** — **93/100**: Prevents GPU use-after-free on `kira_vkmem_free()` with minimal API surface.
2. **S7 (`kira_l3_path_vault`)** — **89/100**: Closes `RESOLVE_NO_XDEV` / `st_dev` bind-mount escape and DOS/NT lexical hazards across both `kira_portal_fd.c` and `kira_steam_compat.c`.
3. **S8 (`Kira-PortBridge`)** — **89/100**: Unifies `kira_abins.c` + `kira_fault_bridge.c` with impersonation locking and uncapped 2 MiB section views.
4. **S5 (`kira_l3_ioport_t`) & S4 (`kira_hive_v2_compact` / `kira_truss_proof_t`)** — **88/100**: Adds completion-queue draining + hive compaction/recovery.
5. **S3 (PE reloc/discard/CFG), S6 (`kira_l3_srm_arena`), S10 (`kira_darwin_l3_arena_t`)** — **86/100**, followed by **S1 (`Kira-SchedDispatch-L3`) & S2 (`Kira-L3 CapNS`)** — **84/100**.
