# Study 159: Gold Archive & 2026 Cross-OS Layer-3 Runtime Q&A (`v0.1.0-alpha`)

**Date:** 2026-12-28  
**Branch / Baseline HEAD:** `lane/head-2/runtime-btree-vault-hive-pty` @ `4662bd9`  
**Scope:** 10 disjoint Layer-3 runtime modules across Team 3 & Team 7 (`src/runtime/*`)  
**Methodology:** Clean-room architectural inspection of local Gold Archive zip sources (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) read in memory via Python `zipfile` without disk extraction, contrasted against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB MADV_HUGEPAGE`, AVX2 `INT8xINT8`, `0-float` INT8 LSM guard), and `truss` (4-clause contracts + replayable proofs).  
**Hard Constraints:** Pure ISO C11 (`-std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536`), `0 >= 64 KiB` stack frames, `2 MiB MADV_HUGEPAGE` (`include/kira_hugepage.h`), `0-float` INT8 guards (`[0..126]` / `127` fail-closed), **no artificial `4 MiB` cap**, formal 4-clause contracts (`requires` / `ensures` / `terminates` / `effects`), zero proprietary code or comments copied.

## 10-Lane Honest Scorecard

| # | Lane & Module | Lines | Sec | Perf/RSS | Port | Proof | Mean | Key Layer-3 Upgrade |
| :-: | :--- | ---: | :-: | :-: | :-: | :-: | :-: | :--- |
| 01 | **MVM Arena** (`src/runtime/vm/kira_cros_mvm.c`) | 2,366 | 88 | 84 | 93 | 82 | **86.75** | Out-of-band `kira_mvm_rdt_t` (`1,584 B`) + clock-hand aging |
| 02 | **Object Table** (`src/runtime/core/kira_obj_table.c`) | 1,521 | 88 | 90 | 94 | 85 | **89.25** | Seqlock-consistent `64 B` slot, keyed NS hash, UID quota |
| 03 | **IPC Binder** (`src/runtime/android/kira_binder.c`) | 985 | 88 | 92 | 96 | 84 | **90.00** | Dual-view identity-pinned zero-copy `kira_binder_view_channel_t` |
| 04 | **Fast ACL** (`src/runtime/core/kira_fast_acl.c`) | 2,306 | 88 | 90 | 94 | 82 | **88.50** | Unified MIC + `PRIVILEGE_SET` (ANY/ALL) + INT8 guard |
| 05 | **Uring Netpipe** (`src/runtime/io/kira_uring_netpipe.c`) | 3,760 | 88 | 90 | 93 | 79 | **87.50** | Generation-tagged `2 MiB` MDL pin & probe table |
| 06 | **ELF Loader** (`src/runtime/core/kira_elf_loader.c`) | 3,104 | 90 | 88 | 94 | 84 | **89.00** | Contiguous `PT_TLS` slab + `PT_GNU_RELRO` seal gate |
| 07 | **Registry Hive** (`src/runtime/win32/kira_reg.c`) | 9,049 | 88 | 86 | 95 | 84 | **88.25** | Tx-consistent segregated free-list + pre-reserved dirty bitmap |
| 08 | **Cgroup / Job Scheduler** (`src/runtime/core/kira_cgroup.c`) | 1,339 | 88 | 92 | 94 | 86 | **90.00** | Lock-free atomic quota ledger + INT8 pressure guard |
| 09 | **GPU Sync2** (`src/runtime/gpu/kira_vk_sync2.c`) | 8,133 | 88 | 82 | 91 | 86 | **86.75** | Canonical multi-surface device-lock & generation coordinator |
| 10 | **ABI Namespace** (`src/runtime/abi/kira_abins.c`) | 2,016 | 92 | 90 | 95 | 88 | **91.25** | Exported subsystem dispatch & capture-buffer boundary gate |
| | **10-Lane Mean** | **34,579** | **88.60** | **88.40** | **93.90** | **84.00** | **88.72** | Overall mean `88.725` (`88.72 / 100`) |

---

## Comparative Summary: Historical Archive vs 2026 OS vs KiraOS Layer-3

| Lane | Gold Archive Mechanism | 2026 OS Equivalent | Current Gap in KiraOS | KiraOS Layer-3 Design Target |
| :--- | :--- | :--- | :--- | :--- |
| MVM Arena | DOS `ARENA.INC` in-band header; NT5 `MMVAD` + `MiTrimWorkingSet` | Windows 11 VAD tree, Linux MGLRU/mTHP, Darwin VM regions | No out-of-band descriptor table inside `2 MiB` `kira_huge_buf_t`; opaque `ws_bin_bytes[4]` | `kira_mvm_rdt_t` (`64` x `24 B` extents) with owner-checked coalesce & `MADV_DONTNEED` |
| Object Table | NT 3.5/2K `OB` 37-bucket hash, global `ObpLock`, `OBJ_PROTECT_CLOSE` | Linux `fdtable`/RCU, Darwin Mach ports, Win11 object handles | Hardcoded `cap_secret`, MAC torn-read race, no per-UID quota, unkeyed NS hash | Atomic seqlock `seq`, `quota_idx`, `ns_refs` inside `64 B` slot + `KIRA_L3_QUOTA_BUCKETS=256` |
| IPC Binder | Win2K/NT5 LPC `LpcpMessagesLookaside`, `NtSecureConnectPort` | Android 15–17 Binderfs, Win11 ALPC, Linux `io_uring`/SCM_RIGHTS | Full `memcpy` up to `16 MiB`, unpinned SM add, missing `(msg_id, callback_id, gen)` | `KIRA_BINDER_VIEW_MAX_SLOTS=64` x `64 B` RO-sealed view descriptors + UID pin |
| Fast ACL | NT 3.5/NT5 `ACCESSCK.C` dual-pass `RestrictedSids`, `PRIVILEG.C` | Win11 MIC/Token/AppContainer, Linux Landlock/LSM, Darwin TCC | `kira_l3_srm_check_mic()` dead outside selftest; `ALL`-only privileges | Unified `kira_l3_srm_evaluate_policy` with MIC, `ANY`/`ALL` + `used_privs`, INT8 dot guard |
| Uring Netpipe | NT5 `MmProbeAndLockPages`/`MmUnlockPages`, CSQ cancel-safe queues | Linux 6.12+/7.0 `io_uring` registered buffers, Win11 I/O rings | Caller-supplied `bool zero_copy` bypasses `pipe_quota_bytes` accounting | `65,536` x `32 B` (`2 MiB`) generation-tagged MDL pin table, W^X RW-only |
| ELF Loader | Win2K/NT5 `ldrsnap.c` IAT toggle, `LoadCount=0xffff` TLS pin | Linux `ld-linux`/`mseal`/RELRO, macOS `dyld4`, Win11 CFG/XFG | `PT_TLS` unparsed; `PT_GNU_RELRO` validated but never sealed to `PROT_READ` | Static `PT_TLS` slab materializer (`64 B`) + `PT_GNU_RELRO` seal (`40 B`, `PROT_NONE` rollback) |
| Registry Hive | NT 3.5/NT5 `HIVECELL.C` `Vicinity`, `HIVESYNC.C` dirty bitmap | Win11 layered hives/RWF_ATOMIC, SQLite WAL, Linux `btrfs` CoW | `kira_nt_freelist_t` selftest-only; bump-only alloc leaks interior freed cells | Embedded free-list with rebuild on rollback, `reg_nt_tx_ensure_dirty_bm`, vicinity alloc |
| Cgroup / Job | Win2K spinlock `psquota.c` → NT5 CAS `psquota.c` & `psjob.c` | Linux `cgroups v2` PSI/`memory.high`, Win11 Job Objects, Darwin Coalitions | No lock-free atomic quota ledger; non-tx create; ignores PSI; `4 MiB` PID array | Lock-free `kira_quota_ledger_t` + `0-float` INT8 pressure/starvation guard (`2 MiB` slabs) |
| GPU Sync2 | NT5 `gre/devlock.hxx` `MULTIDEVLOCKOBJ`, `PDEVOBJ::vSync`, `iUniq` | Vulkan `VK_KHR_synchronization2` timeline semaphores, DRM syncobj | No canonical multi-surface device-lock & generation-stamped coordinator | `kira_vksync_surf_coord_t` (`<= 96 B`) with `(device_id, surface_id)` heapsort & LIFO release |
| ABI Namespace | NT5 `csr/server/apireqst.c` capture buffer, DOS `VECTOR.INC`/`EXEC.ASM` | Win11 CSRSS/ALPC, Linux seccomp-BPF/SUD, Darwin `amfi`/`dyld4` | Unchecked `*Buffer >= CaptureBuffer` analogue; `static`-only proof APIs; unkeyed FNV-1a | Exported `kira_abins_subsys_dispatch_gate` + `kira_abins_validate_cap_span` + `client_seq` |

---

## Detailed Lane Q&A & Layer-3 Specifications

### 01. MVM Arena (`src/runtime/vm/kira_cros_mvm.c`) — `86.75 / 100`
- **Q: What did DOS and NT5 teach about arena metadata integrity and working-set trimming?**  
  DOS `MS-DOS-main/v4.0/src/INC/ARENA.INC:10-26` placed 16-byte `4Dh`/`5Ah` headers in-band, and `DOS/ALLOC.ASM:57-389` omitted owner checks in `$DEALLOC` with deferred coalescing. NT5 moved descriptors out-of-band in `nt5src-master/Source/XPSP1/NT/base/ntos/mm/mi.h:1987-2014,2939-2998` (`MMWSLE`, `MMWSL`, `MMVAD`), added `VadFreeHint` and quota rollback in `vadtree.c:44-120,362-380,584-725`, and aged working sets with `MI_MAXIMUM_AGING_SHIFT=7` in `wsmanage.c:1-59,90-93,119,795-814,1495-1512` (`MiTrimWorkingSet`).
- **Observed Gap:** No out-of-band region descriptor table for sub-allocations inside a `2 MiB` `kira_huge_buf_t`; no owner-checked split/free/coalesce; `ws_bin_bytes[4]` opaque; `kira_l3_proof_rec_t` disconnected from arena transitions.
- **Layer-3 Upgrade:** Out-of-band **Hugepage Region Descriptor Table** `kira_mvm_rdt_t` (`1,584 B`, `KIRA_MVM_RDT_MAX_EXT=64`, `kira_mvm_rdt_ext_t` `24 B`) exposing `kira_mvm_rdt_init`, `kira_mvm_rdt_alloc_2m`, `kira_mvm_rdt_free_coalesce` (exact owner match + pin guard + `MADV_DONTNEED`), and `kira_mvm_rdt_age_and_bins` (clock-hand aging feeding `balloon->ws_bin_bytes[0..3]` with optional AVX2 INT8 guard).
- **4-Clause Contract & Proofs:** `requires` valid RDT pointer and initialized `2 MiB` extent backing; `ensures` disjoint owner-tagged extents with immediate adjacent coalescing and conserved total bytes; `terminates` bounded by `KIRA_MVM_RDT_MAX_EXT`; `effects` updates RDT slots, `ws_bin_bytes`, and `MADV_DONTNEED` on free. **6 replayable proof cases** (alloc/split, owner-mismatch reject, pinned-free reject, bidirectional coalesce, clock-hand aging bins, conservation check).

### 02. Object Table (`src/runtime/core/kira_obj_table.c`) — `89.25 / 100`
- **Q: How did NT 3.5 and Win2K evolve handle lifecycle, quotas, and namespace lookup?**  
  NT 3.5 used `NUMBER_HASH_BUCKETS 37` with a mutable `LookupBucket` (`OB/OB.H:198-202`), global `ObpLock` without `0->1` CAS (`OBP.H:37,106-117`), `ObpChargeQuotaForObject` (`OBHANDLE.C:49-114,662-701,928,1087,1479`), and directory/ref paths in `OBDIR.C:165-315` and `OBREF.C:361-425,646-732`. Win2K tightened close protection via `OBJ_PROTECT_CLOSE` (`win2k-master/private/ntos/inc/ob.h:206-220`, `ob/obp.h:79,111-113,192,218,303,314`) and refined handle/dir/ref paths (`obhandle.c:61-154,619,1825-1900,2240-2283`, `obdir.c:790-865,898-910,1000-1010`, `obref.c:453-504,683-798`).
- **Observed Gaps:** Hardcoded `cap_secret` (`:821-822`); concurrent `attenuate()`/`lookup()` MAC torn-read race risking false `retry_lockout`; plain `uint8_t s->active`; no per-UID/type handle quotas; unkeyed XOR namespace hash with no `kira_l3_ns_remove()`; missing L3 bulk revoke.
- **Layer-3 Upgrade:** **Seqlock-Consistent Capability Hardening, Keyed Namespace & Lock-Free Quota Guard** preserving `kira_l3_obj_slot_t == 64 B` (adding atomic `seq`, `quota_idx`, `ns_refs`), plus `kira_l3_quota_entry_t` (`KIRA_L3_QUOTA_BUCKETS=256`), `kira_l3_obj_mgr_init_ex` (rejects zero secret), `kira_l3_quota_set_uid`, `l3_ns_keyed_hash`, `kira_l3_ns_remove`, `kira_l3_obj_revoke_object`, and `kira_l3_obj_batch_guard_i8`.
- **4-Clause Contract & Proofs:** `requires` non-zero secret and valid quota bucket index; `ensures` even-to-even seqlock consistency across `attenuate`/`lookup`, keyed hash collision isolation, and fail-closed `127` guard; `terminates` bounded retry loop; `effects` mutates slot atomics, namespace refs, and UID quota counters. **6 replayable proof cases**.

### 03. IPC Binder (`src/runtime/android/kira_binder.c`) — `90.00 / 100`
- **Q: What security and zero-copy lessons bridge Win2K/NT5 LPC to modern Android Binder?**  
  Win2K `win2k-master/private/ntos/lpc/lpcconn.c:35-70,202-237` lacked `RequiredServerSid`, while `lpcp.h:34-38,64-91,130-132`, `lpcqueue.c:108,155-259,315-415`, and `lpccompl.c:391-469` defined fixed queues and completion paths. NT5 added `NtSecureConnectPort`/`RequiredServerSid` (`nt5src-master/Source/XPSP1/NT/base/ntos/lpc/lpcconn.c:46-97,196-199,326-339,601-619`), `LPC_PORT_MASK_BIT` (`lpcp.h:42-52,84-106,224-251`), `LpcpMessagesLookaside` (`lpcqueue.c:39-41,341-420,520-736`), and `PORT_MAXIMUM_MESSAGE_LENGTH` 256/512 B (`public/sdk/inc/ntlpcapi.h:128-160`).
- **Observed Gaps:** Full-payload `memcpy` in `kira_binder_txn_encode` (up to `16 MiB`); no sender/owner UID pinning in `kira_binder_sm_add` (`:763-796`); no `(msg_id, callback_id, generation)` correlation; unbounded `strlen` before cap check (`:333`); `const`-cast in `kira_binder_parcel_init_ro` (`:69`).
- **Layer-3 Upgrade:** **Dual-View Identity-Pinned Zero-Copy Binder Channel** `kira_binder_view_channel_t` (`KIRA_BINDER_VIEW_MAX_SLOTS=64`, `kira_binder_view_desc_t` `64 B`) with `kira_binder_view_channel_init`, `kira_binder_view_publish`, `kira_binder_view_acquire_ro` (read-only sealed slot + `0-float` INT8 guard), `kira_binder_view_release`, and `kira_binder_sm_add_pinned`.
- **4-Clause Contract & Proofs:** `requires` pinned sender/receiver UID and non-overlapping descriptor span; `ensures` zero-copy RO-sealed acquire with `(msg_id, callback_id, generation)` match and bounded string scans; `terminates` bounded by `KIRA_BINDER_VIEW_MAX_SLOTS`; `effects` updates slot state/epoch atomics. **5 replayable proof cases**.

### 04. Fast ACL (`src/runtime/core/kira_fast_acl.c`) — `88.50 / 100`
- **Q: How did NT5 close privilege and restricted-SID gaps relative to NT 3.5?**  
  NT 3.5 `SE/ACCESSCK.C:606-650,1338-1360` and `PRIVILEG.C:91-145,204-228` handled single-pass checks. NT5 `nt5src-master/Source/XPSP1/NT/base/ntos/se/accessck.c:866-985,1081-1118,1217-1246,1380-1412,1507-1524,2042-2075,2431-2475` introduced dual-pass `RestrictedSids` evaluation, and `privileg.c:93-150,204-230` added `PRIVILEGE_SET_ALL_NECESSARY` and `SE_PRIVILEGE_USED_FOR_ACCESS`.
- **Observed Gaps:** `kira_l3_srm_check_mic()` (`:852-879`) is dead code outside selftest (`kira_l3_srm_evaluate()` never calls it); privilege check only implements `ALL` (no `ANY` or `used_privs`); no SIMD/feature-vector INT8 guard; 16-bit `token_epoch` wraparound sweep.
- **Layer-3 Upgrade:** **Unified MIC + `PRIVILEGE_SET` (`ANY`/`ALL` + `used_privs`) + `0-float` INT8xINT8 Guard** via `kira_l3_srm_evaluate_policy`, `kira_l3_policy_ctx_t` (`<= 40 B`), `kira_l3_srm_policy_verdict_t` (`<= 64 B`), `kira_l3_srm_guard_dot_i8`, and `kira_l3_srm_check_privileges`.
- **4-Clause Contract & Proofs:** `requires` valid policy context, DACL, and privilege set; `ensures` MIC checked before DACL, exact `used_privs` bitmask, and fail-closed `127` INT8 risk score; `terminates` bounded by ACE/privilege counts; `effects` pure verdict output with epoch-safe tracking. **5 replayable proof cases (`P1–P5`)**.

### 05. Uring Netpipe (`src/runtime/io/kira_uring_netpipe.c`) — `87.50 / 100`
- **Q: Why must zero-copy completion paths enforce explicit MDL pinning and W^X?**  
  NT5 `nt5src-master/Source/XPSP1/NT/base/ntos/io/iomgr/cancelapi.c:50-210,360-429`, `ddk/csq.w:40-58,93-97`, `complete.c:56,425,493-650,680,806`, and `iosubs.c:2305-2395,3356-3400` paired cancel-safe queues with explicit page pinning (`mm/iosup.c:232-305,1894,2438,2991`, `MmProbeAndLockPages`/`MmUnlockPages`), evolving from Win2K's `io/complete.c:34,226,263-315` and `mm/iosup.c:171,280,970`.
- **Observed Gap:** No `MmProbeAndLockPages`/`MmUnlockPages` equivalent; `kira_l3_ioport_v2_complete_and_post` (`:2701-2768`) trusts caller-supplied `bool zero_copy` to bypass `pipe_quota_bytes` accounting.
- **Layer-3 Upgrade:** **Generation-Tagged Zero-Copy MDL Pin & Probe Table** `kira_l3_mdl_table_t` (`65,536 * 32 B = 2 MiB` slots, `kira_l3_mdl_slot_t == 32 B`) with `kira_l3_mdl_table_init`, `kira_l3_mdl_probe_and_pin` (W^X read/write only, no `EXEC`), `kira_l3_mdl_unlock` (exactly-once CAS), `kira_l3_mdl_pressure_guard_i8`, `kira_l3_ioport_v2_complete_and_post_mdl`, and `kira_l3_mdl_table_destroy`.
- **4-Clause Contract & Proofs:** `requires` non-zero `2 MiB`-backed MDL table and non-executable buffer flags; `ensures` quota bypass permitted only with a valid pinned `(slot, generation)` token and exactly-once unlock; `terminates` O(1) CAS transitions; `effects` mutates slot pin state and quota counters. **6 replayable proof cases**.

### 06. ELF Loader (`src/runtime/core/kira_elf_loader.c`) — `89.00 / 100`
- **Q: How do NT5 loader invariants map to static `PT_TLS` and `PT_GNU_RELRO` sealing?**  
  NT5 `nt5src-master/Source/XPSP1/NT/base/ntdll/ldrsnap.c:653-696` toggled IAT protection RW in a fail-open manner while `ldrinit.c:240,471-662,1553-1662,2755-2901` pinned static TLS modules with `LoadCount=0xffff` and incurred `1+N` heap allocations per thread (compared to Win2K `private/ntos/dll/ldrp.h:239-245`, `ldrsnap.c:167,203,464-488,1725-1801,2103,2752-2861`, `ldrinit.c:1256-1354`).
- **Observed Gaps:** `KIRA_ELR_PT_TLS` (`kira_elf_loader.h:67`) is never parsed, aligned, or materialized; `KIRA_ELR_PT_GNU_RELRO` is validated in `elr_validate_exec_readiness` (`:1573-1613`) but never sealed to `PROT_READ` in `kira_elr_protect_arena` (`:2445-2543`).
- **Layer-3 Upgrade:** **Static `PT_TLS` Contiguous Slab Planner & Materializer + `PT_GNU_RELRO` Page-Aligned Seal Gate** (`kira_elr_tls_plan_t` `64 B`, `kira_elr_relro_seal_t` `40 B`, `kira_elr_plan_tls`, `kira_elr_materialize_tls`, `kira_elr_plan_relro_seal`, `kira_elr_seal_relro` with fail-closed `PROT_NONE` rollback).
- **4-Clause Contract & Proofs:** `requires` power-of-two TLS alignment and page-aligned RELRO span; `ensures` single contiguous TLS slab with zero overflow and strict `PROT_READ` seal (or `PROT_NONE` on failure); `terminates` bounded by program header count; `effects` writes TLS image and updates arena page protections. **6 replayable proof cases**.

### 07. Registry Hive (`src/runtime/win32/kira_reg.c`) — `88.25 / 100`
- **Q: How did NT 3.5 and NT5 prevent interior hive fragmentation and partial dirty-bitmap flushes?**  
  NT 3.5 `CONFIG/HIVE.H:188-234,359-379`, `HIVECELL.C:434-558,658-896`, `HIVESYNC.C:263-389,491-633,645-750,976-1140`, and `HIVELOAD.C:69-247,522-685` established cell-bin allocation and dirty-vector sync. NT5 `nt5src-master/Source/XPSP1/NT/base/ntos/config/hive.h:391-413`, `hivecell.c:1189-1390,1786-1890` added `Vicinity`-aware placement, alongside hardened sync/load paths (`hivesync.c:318-613,669-745,1673-1905,2750-2811`, `hiveload.c:1590-1680`).
- **Observed Gaps:** `kira_nt_freelist_t` (`:4240-4484`) is disconnected (selftest-only); `reg_nt_arena_alloc_cell` (`:6803-6859`) is bump-only so interior freed cells leak; `reg_nt_arena_tx_commit_verified` rolls back without rebuilding free-list; `dirty_bm_buf` is not grown if `extend_hbin` runs mid-tx; single-bin overlap check only.
- **Layer-3 Upgrade:** **Transaction-Consistent Segregated Free-List Integration + Pre-Reserved Dirty Bitmap + Conservation Proof** embedding `kira_nt_freelist_t` in `kira_nt_hive_arena_t`, adding `reg_nt_arena_freelist_rebuild`, `reg_nt_tx_ensure_dirty_bm`, and `reg_nt_freelist_alloc_vicinity`, wired into `alloc_cell` / `free_cell` / `tx_commit_verified`.
- **4-Clause Contract & Proofs:** `requires` valid hive arena and transaction state; `ensures` live + free cell bytes equal total bin payload across commit and rollback, and dirty bitmap covers all extended bins; `terminates` bounded by bin/cell count; `effects` mutates arena cells, free-list bins, and dirty bitmap. **5 replayable proof cases**.

### 08. Cgroup / Job Scheduler (`src/runtime/core/kira_cgroup.c`) — `90.00 / 100`
- **Q: How did NT5 move process quota accounting off Win2K's global spinlock?**  
  Win2K `win2k-master/private/ntos/ps/psquota.c:67-163,213-241,289-346,395-457,478-515` serialized quota updates under a spinlock; NT5 `nt5src-master/Source/XPSP1/NT/base/ntos/ps/psquota.c:178-204,487-560,643-725` switched to lock-free CAS, paired with Job Object limits (`psjob.c:145-174,485-539,2326-2405,2441-2550,2910-2965`, `psp.h:737-740`, `psinit.c:930-960`) and balance/starvation control (`ke/balmgr.c:841-975`, `ke/thredsup.c:48-1408`).
- **Observed Gaps:** No in-process lock-free atomic quota ledger; non-transactional `kira_cgroup_create_group` (`:815-865`); ignores `memory.high`/PSI; TOCTOU + up to `4 MiB` heap PID array in `kira_cgroup_has_proc_locks` (`:1059-1192`).
- **Layer-3 Upgrade:** **Lock-Free Atomic Quota Ledger + Zero-Float INT8 Pressure/Starvation Guard** (`kira_quota_entry_t`, `kira_quota_ledger_t`, `kira_guard_weights_t`, `kira_guard_sample_t`, `kira_quota_ledger_init`, `kira_quota_charge`, `kira_quota_return`, `kira_cgroup_eval_guard`, `kira_quota_slab_alloc`/`free` using `2 MiB`-aligned slabs with no `4 MiB` cap).
- **4-Clause Contract & Proofs:** `requires` initialized ledger and valid `[0..126]` guard weights; `ensures` atomic charge/return conservation with no unsigned underflow and deterministic fail-closed `127` pressure verdict; `terminates` bounded CAS retry loop; `effects` updates atomic ledger counters. **6 replayable proof cases**.

### 09. GPU Sync2 (`src/runtime/gpu/kira_vk_sync2.c`) — `86.75 / 100`
- **Q: What deadlock and aliasing hazards appear in NT5 GDI multi-device locking?**  
  Win2K lacked `ntgdi/gre/` C++ source (documenting locking rules in `sync.doc`/`syncchng.doc`, `visrgn.c:201,440,469`). NT5 `nt5src-master/Source/XPSP1/NT/windows/core/ntgdi/gre/devlock.hxx:27-49,128-223,235-336` exposed unordered `MULTIDEVLOCKOBJ::vLock` AB-BA deadlock risk, while `hmgrapi.cxx:1147-1167` aliased 16-bit `cExclusiveLock`/`BaseFlags`, alongside `mutex.hxx`, `pdevobj.hxx/.cxx`, `surfgdi.cxx`, `surfddi.cxx`, and `surfobj.hxx`.
- **Observed Gap:** No multi-surface / multi-display canonical device-lock and generation-stamped surface sync coordinator replacing `MULTIDEVLOCKOBJ` + `PDEVOBJ::vSync` + `iUniq`.
- **Layer-3 Upgrade:** **Canonical Multi-Surface Device-Lock & Generation-Stamped Sync Coordinator** (`kira_vksync_surf_coord_t <= 96 B`, `kira_vksync_surf_slot_t == 64 B`, `kira_vksync_surf_proof_t <= 64 B`) with `init`, `destroy`, `register`, `batch_acquire` (canonical `(device_id, surface_id)` heapsort, `inline[8]` + HugePage heap), `batch_release` (LIFO + monotonic timeline signal), `poison`, and `guard_score_i8`.
- **4-Clause Contract & Proofs:** `requires` unique registered `(device_id, surface_id)` tuples; `ensures` strictly ordered acquisition preventing AB-BA cycles, LIFO release with monotonic timeline advance, and generation-stamped poisoning; `terminates` O(n log n) heapsort; `effects` updates lock states and timeline values. **6 replayable proof cases**.

### 10. ABI Namespace (`src/runtime/abi/kira_abins.c`) — `91.25 / 100`
- **Q: Which boundary checks were missed in legacy DOS vectors and NT5 CSRSS message validation?**  
  DOS `MS-DOS-main/v4.0/src/INC/VECTOR.INC:6-8,19-33,56-69` and `DOS/DISP.ASM:218-238,558-574` exposed unauthenticated `OEM_HANDLER` hooks, while `DOS/EXEC.ASM:104-116,187-208,235-249,745-755,788-806` ignored MZ checksums. NT5 `nt5src-master/Source/XPSP1/NT/base/subsys/csr/server/apiinit.c:33-180` granted `SeWorldSid`/`SeRestrictedSid` `PORT_ALL_ACCESS`, `srvloadr.c:122-235` used unpinned `LdrLoadDll`, and `apireqst.c:989-990` omitted the `*Buffer >= CaptureBuffer` underflow check in `CsrValidateMessageBuffer`.
- **Observed Gaps:** No unified API-number + capture-buffer span validator; proof/thunk APIs are `static` only; unkeyed FNV-1a vs keyed SipHash-2-4 split; no `client_seq`/`expected_seq` binding; `LD_LIBRARY_PATH`/`DYLD_LIBRARY_PATH` unchecked on strict paths.
- **Layer-3 Upgrade:** **Exported Subsystem Dispatch & Capture-Buffer Boundary Gate** (`kira_abins_api_window_t` `24 B`, `kira_abins_cap_buf_t` `88 B`, `kira_abins_subsys_req_t` `56 B`, `kira_abins_subsys_proof_t` `64 B`) exporting `kira_abins_validate_cap_span`, `kira_abins_subsys_dispatch_gate`, `kira_abins_subsys_proof_verify`, `kira_abins_cap_bind_huge`, and `kira_abins_subsys_selftest`.
- **4-Clause Contract & Proofs:** `requires` initialized API window, capture buffer, and sequence binding; `ensures` `*Buffer >= CaptureBuffer`, subtraction-form end-of-span checks, exact `client_seq == expected_seq` binding, and verifiable proof digest; `terminates` O(1) gate evaluation; `effects` advances expected sequence on accepted dispatch only. **10 replayable proof cases**.

---

## Implementation Sequencing & Verification Notes

1. **Immediate Fail-Closed Wins:** `kira_abins_validate_cap_span` (Lane 10), `kira_l3_srm_evaluate_policy` wiring dead `kira_l3_srm_check_mic()` (Lane 04), `kira_l3_mdl_probe_and_pin` eliminating caller-trusted `zero_copy` (Lane 05), and `kira_elr_seal_relro` closing unsealed `PT_GNU_RELRO` (Lane 06).
2. **High-Leverage Concurrency & Allocator Upgrades:** `kira_l3_obj_slot_t` seqlock + UID quota (Lane 02), `kira_quota_ledger_t` lock-free CAS replacing non-tx create and `4 MiB` PID array (Lane 08), `kira_nt_freelist_t` integration in `kira_reg.c` (Lane 07), and `kira_mvm_rdt_t` out-of-band extent table (Lane 01).
3. **Zero-Copy & Multi-Device Sync:** `kira_binder_view_channel_t` (Lane 03) and `kira_vksync_surf_coord_t` canonical multi-surface device-lock (Lane 09).
4. **Shared Invariants:** Keep `0 >= 64 KiB` stack frames (`-Wstack-usage=65536`), `2 MiB MADV_HUGEPAGE` via `include/kira_hugepage.h`, `0-float` INT8 guards (`127` fail-closed), no artificial `4 MiB` cap, and `truss` 4-clause contracts verified by replayable proof selftests.
