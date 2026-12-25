# Study 156: Gold Archive & 2026 Cross-OS Layer-3 Runtime Q&A

**Date:** 2026-12-25  
**Scope:** Team 3 & Team 7 (`src/runtime/*`) — 10 parallel disjoint read-only architects inspecting `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip` in-memory via Python `zipfile` (zero extraction to disk), compared against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB` `MADV_HUGEPAGE`, AVX2 `INT8xINT8`, `0-float` INT8 LSM guard), and `truss` (formal 4-clause contracts + replayable proofs).  
**Constraints:** Pure ISO C11, `0` stack frames `>= 64 KiB`, **no `4 MiB` cap**, `0-float` guards, zero wave/ticket jargon.  
**10-Lane Baseline Mean:** **84.50 / 100** (`84 + 86 + 82 + 86 + 84 + 86 + 74 + 91 + 86 + 86 = 845`).

---

## Summary Matrix

| Lane | Target Module | Gold Archive Primary Source | Proposed Layer-3 C11 Upgrade | Score |
| :--- | :--- | :--- | :--- | ---: |
| 1 | `src/runtime/win32/kira_pe.c` | `nt5src-master/Source/XPSP1/NT/base/ntdll/ldrsnap.c` (`LdrpNameToOrdinal`, `LdrpSnapThunk`), `win2k-master/private/ntos/dll/ldrsnap.c` (L1931–1962), `ldrreloc.c` | `kira_pe_resolve_export()` — overflow-safe ENT binary search + unsorted fallback + bounded `DLL.Symbol`/`DLL.#ord` forwarder parsing | **84 / 100** |
| 2 | `src/runtime/win32/kira_reg.c` | `nt5src-master/.../config/hivechek.c` (`HvCheckBin` L219–420), `hivesync.c` (`HvpWriteLog`), `hivesum.c`; NT 3.5 `HIVE.H` | `reg_nt_arena_tx_commit_verified()` — `O(dirty_hbins)` Dragos conservation sweep + real AVX2 INT8 score + 64 B `KRTG` CRC32C receipt | **86 / 100** |
| 3 | `src/runtime/win32/kira_shimdb.c` | `nt5src-master/.../public/internal/windows/inc/shimdb.h`, `appcompat/sdbapi/sdbp.h`, `index.c`, `read.c`, `attributes.c` (`win2k-master` has no AppCompat source) | `sdb_resolve_tagid_quirks()` — cycle-safe `TAG_LAYER_TAGID`/`TAG_SHIM_TAGID` resolution (`<= 8` hops) + `TAG_PE_CHECKSUM`/`TAG_LINK_DATE`/`TAG_UPTO_LINK_DATE` | **82 / 100** |
| 4 | `src/runtime/abi/kira_abins.c` | `MS-DOS-main/v4.0/src/DOS/EXEC.ASM`, `PATH.ASM`, `DEV.ASM`; NT 3.5 `CURDIR.C` (`RtlIsDosDeviceName_Ustr` L522–719, `\\?\` bypass L1609–1647) | `abins_segment_is_portable_safe()` — blocks DOS reserved devices (`CON`/`PRN`/`AUX`/`NUL`/`COM1-9`/`LPT1-9`/UTF-8 `¹²³`), ADS `:`, `<>:"\|?*`, trailing `.`/` ` | **86 / 100** |
| 5 | `src/runtime/win32/kira_dxvk.c` | `nt5src-master/.../ntgdi/gre/devlock.hxx`, `cache.cxx`, `d3d/dx7/fe/dp2hal.cpp`, `d3d8/fe/devstate.cpp`, `ddraw/main/ddsurf.c` | `kira_dxvk_surf_table_t` — unbounded 2 MiB HugePage surface state table (replaces 256-slot cap & stack copy) + `cpu_lock_count` + subresource ranges | **84 / 100** |
| 6 | `src/runtime/gpu/kira_vk_mem.c` | `nt5src-master/.../ntos/mm/mi.h` (`X64K`, `MMVAD`), `vadtree.c`, `allocvm.c`, `allocpag.c`; `win2k-master/.../mm/allocpag.c` | `kira_vkmem_extpool_seal()` — immutable `KIRA_VKMEM_PROT_SEALED` (`mseal`-style) + runtime `page_shift` (16 KiB Android ready) + guard-boundary coalesce block | **86 / 100** |
| 7 | `src/runtime/gpu/kira_vk_sync2.c` | NT 3.5 `MUTNTOBJ.C`, `WAIT.C`; `nt5src-master/.../ke/mutntobj.c`, `semphobj.c`, `wait.c`, `ob/obwait.c` | `kira_vksync_mwait_ledger_t` — `<= 64 B` handle + 2 MiB HugePage O(1) owner hash + canonical `sem_id` lock order + remove `4096` unlink cap | **74 / 100** |
| 8 | `src/runtime/win32/kira_gamemode.c` | `win2k-master/.../ke/thredsup.c`, `thredobj.c`, `waitsup.c` (L107–143, L204–223), `ps/psjob.c`; `nt5src-master/.../ps/psjob.c` (L1601–1630) | `kira_gm_wait_boost_step_l3()` — `<= 64 B` `WAIT_QUANTUM_DECREMENT` debt + `ROUND_TRIP_DECREMENT_COUNT` anti-starvation + privilege gate | **91 / 100** |
| 9 | `src/runtime/gpu/kira_vulkan_pipeline.c` | `nt5src-master/.../d3d8/shval/vshdrval.cpp`, `pshdrval.cpp`, `fw/fcache.cpp`, `rtl/checksum.c`; `win2k-master/.../rtl/checksum.c` | `kira_vkpipe_slab_serialize_v3()` / `_deserialize_v3()` — caller-keyed persistent HMAC-SHA256 (`"KIRA-VKPIPE-TAG-V3"`) + `driver_epoch` + 64-bit `blob_size` | **86 / 100** |
| 10 | `src/runtime/core/kira_fast_acl.c` | `nt5src-master/.../ntos/se/accessck.c` (L1065–1105, L1895–2075, L3039–3582), `privileg.c`, `tokenp.h`; NT 3.5 `ACCESSCK.C` | `kira_l3_srm_check_mic()` — pre-DACL Mandatory Integrity Control (`NO_WRITE_UP`/`NO_READ_UP`/`NO_EXECUTE_UP`) + `_Static_assert` stack guards | **86 / 100** |

---

## Detailed Q&A Designs & Formal Contracts

### Q1 — PE Export & Forwarder Resolution (`src/runtime/win32/kira_pe.c`, **84/100**)
- **Gold Archive Lesson:** `nt5src` `ldrsnap.c:4071` computes `Middle = (Low + High) >> 1` (signed overflow risk) with unbounded `strcmp`. `win2k` `ldrsnap.c:1943` parses forwarders via unchecked `strchr(ImportString, '.') - ImportString` with `USHORT` truncation and unbounded recursion.
- **2026 Cross-OS:** Windows 11 24H2/25H2 enforces CFG/XFG/CET + isolated delayload IAT; Darwin `dyld4` uses compact chained fixups; Linux 6.12+ uses `mseal(2)`; Android 15–17 enforces 16 KiB `p_align`.
- **Gap in `kira_pe.c`:** `validate_export_directory` validates bounds only; zero symbol/ordinal/forwarder resolver exists.
- **Contract (`kira_pe_resolve_export`):**
  - `requires`: `buf != NULL && info != NULL && out != NULL && (by_ordinal || (name != NULL && name[0] != '\0'))`.
  - `ensures`: zero-initializes `*out`; resolves biased ordinal or ENT name (`lo + ((hi - lo) >> 1)` binary search with bounded unsorted linear fallback) into validated `target_rva` or bounded `DLL.Symbol`/`DLL.#ord` forwarder (`KIRA_PE_FWD_MAX_LEN = 128`).
  - `terminates`: `O(log num_names)` sorted / `O(num_names)` fallback.
  - `effects`: mutates `*out` only; zero heap, zero syscalls, zero recursion.

### Q2 — NT Registry Dirty-Bin Conservation Commit Gate (`src/runtime/win32/kira_reg.c`, **86/100**)
- **Gold Archive Lesson:** `nt5src` `hivechek.c:411` proves the Dragos conservation invariant `(freespace + allocated + sizeof(HBIN)) == Bin->Size`; `hivesync.c:2629–2675` enforces dual-sequence `Sequence1`/`Sequence2` with `DIRT` 512 B sector logging; `hivesum.c:31–64` uses a weak 127-DWORD XOR checksum.
- **2026 Cross-OS:** Windows 11 adds differencing hives (`\Registry\WC`); Linux 6.13+ adds `RWF_ATOMIC`; Android 15–17 isolates immutable APEXes from mutable settings.
- **Gap in `kira_reg.c`:** `reg_nt_arena_tx_commit_or_rollback` (L6365–6442) uses a hardcoded stub `guard_score` (`0`/`4`/`127`) instead of calling `reg_nt_hive_score_i8(feat)` and skips dirty-`hbin` conservation checks and receipt emission.
- **Contract (`reg_nt_arena_tx_commit_verified`):**
  - `requires`: `arena != NULL && tx != NULL && tx->active && arena->buf.ptr != NULL && tx->dirt_magic == KIRA_NT_DIRT_SIG`.
  - `ensures`: runs `O(dirty_hbins)` `HvCheckBin` conservation sweep + CPUID-guarded AVX2 `0-float` `reg_nt_hive_score_i8(feat)` (`< 64`), commits `seq1 = seq2 = base_seq1 + 2` and seals a 64 B `KRTG` Castagnoli CRC32C receipt; on any failure rolls back via `O(dirty)` backward undo replay.
  - `terminates`: `O(dirty_sectors + sum(dirty_hbin_sizes))`.
  - `effects`: mutates arena buffer/metadata, releases `*tx`, writes optional `*out_receipt`.

### Q3 — NT5 AppCompat SDB Library Indirection & PE Matching (`src/runtime/win32/kira_shimdb.c`, **82/100**)
- **Gold Archive Lesson:** `nt5src` `shimdb.h` defines `TAG_SHIM_TAGID` (`0x4004`), `TAG_LAYER_TAGID` (`0x401A`), `TAG_PE_CHECKSUM` (`0x400B`), `TAG_LINK_DATE` (`0x401D`), and `TAG_UPTO_LINK_DATE` (`0x401E`). `win2k-master.zip` contains no AppCompat/SDB source (only `shimgvw`).
- **2026 Cross-OS:** Windows 11 still pushes out-of-band `.sdb` hotfixes; Valve Proton/SteamOS 3.8 composes per-title quirk layers without mutating game images; Android 16 decouples per-package `ChangeId` flags from `targetSdkVersion`.
- **Gap in `kira_shimdb.c`:** `sdb_eval_exe_record_ex` only reads inline `TAG_NAME` inside `TAG_SHIM_REF`/`TAG_LAYER` and ignores `TAG_PE_CHECKSUM`/`TAG_LINK_DATE`/`TAG_UPTO_LINK_DATE`.
- **Contract (`sdb_resolve_tagid_quirks`):**
  - `requires`: `raw != NULL && db_off < db_end && strtab_off <= strtab_end && out_quirks != NULL && out_hops != NULL && key64 != 0`.
  - `ensures`: iteratively resolves up to `KIRA_SDB_MAX_TAGID_HOPS` (`8`) references gated by `sdb_lsm_policy_gate_i8()`, rejecting cycles via stack-flat `sdb_tagid_visited_t` (`<= 144 B`) and wrong tag types fail-closed.
  - `terminates`: `KIRA_SDB_MAX_TAGID_HOPS * KIRA_SDB_MAX_TAG_NODES`.
  - `effects`: mutates `*out_quirks` and `*out_hops` only; zero heap, zero float.

### Q4 — Portable DOS/Win32 Reserved Device & ADS Segment Guard (`src/runtime/abi/kira_abins.c`, **86/100**)
- **Gold Archive Lesson:** `MS-DOS` `DEV.ASM` routes character devices through the same `SFT` open path as regular files; NT 3.5 `CURDIR.C:522–719` checks `CON`/`PRN`/`AUX`/`NUL`/`COM1-9`/`LPT1-9` before first `.`, while `\\?\` (L1609–1647) bypasses normalization.
- **2026 Cross-OS:** Windows 11 reserves `COM¹/²/³`/`LPT¹/²/³` and forbids `<>:"|?*`; APFS case/Unicode folding caused CVE-2026-23950 class alias traps; Linux `openat2` enforces `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS`.
- **Gap in `kira_abins.c`:** `abins_path_is_confined()` and `abins_lib_name_is_valid()` do not reject DOS reserved basenames, UTF-8 superscript digits, NTFS ADS `:`, or trailing `.`/` `.
- **Contract (`abins_segment_is_portable_safe`):**
  - `requires`: `seg != NULL` with `seg_len` readable bytes (no `/` or `\` inside).
  - `ensures`: returns `true` iff segment is non-empty, not `.`/`..`, does not end in `.` or `' '`, omits `<>:"|?*`, and its dot-delimited stem is not a reserved DOS/Win32 device name (including UTF-8 `¹`/`²`/`³`).
  - `terminates`: at most `seg_len` iterations.
  - `effects`: none (pure).

### Q5 — HugePage Lock-Aware Subresource Surface Table (`src/runtime/win32/kira_dxvk.c`, **84/100**)
- **Gold Archive Lesson:** `nt5src` `dp2hal.cpp:73–99` checks `dwUsageCount` (`DDERR_SURFACEBUSY`) and `DDRAWISURF_INVALID` (`DDERR_SURFACELOST`); `devstate.cpp:98–114` filters redundant writes via `rsVec`. `win2k-master.zip` lacks `ntgdi/gre/` and `dxg/`.
- **2026 Cross-OS:** D3D12 Enhanced Barriers decouple Sync/Access/Layout with subresource ranges; Metal 4 uses explicit `MTL4ArgumentTable` + residency sets; Linux DRM uses explicit `syncobj`.
- **Gap in `kira_dxvk.c`:** Fixed `KIRA_DXVK_SURF_TRACKER_CAP = 256` permanently fails closed when full, and `flush_batch` copies the entire 6,176 B tracker onto the stack.
- **Contract (`kira_dxvk_surf_table_commit_delta`):**
  - `requires`: `tbl != NULL` backed by `KIRA_HUGE_TIER_2M`, power-of-two `capacity >= 65536`, valid `surface_id`/`masks`, `undo_log != NULL` when rollback enabled.
  - `ensures`: rejects `cpu_lock_count > 0` or `lost` surfaces fail-closed; validates `(surface_id, mip_begin, mip_count)` continuity; grows via 2 MiB HugePage doubling (no 4 MiB cap); restores logged deltas on error in `O(mutated_count)`.
  - `terminates`: bounded by `capacity` linear-probe steps + `O(mutated_count)` rollback.
  - `effects`: mutates `*tbl->arena` and counters; zero `>= 64 KiB` stack frames.

### Q6 — Immutable Extent Sealing & Runtime Page-Shift VPNs (`src/runtime/gpu/kira_vk_mem.c`, **86/100**)
- **Gold Archive Lesson:** `nt5src` `mi.h` defines `X64K`, `MM_LARGE_PAGES`, `MMVAD_SHORT` (`StartingVpn`/`EndingVpn`); `vadtree.c` tracks `VadFreeHint` and 64 KiB occupancy bits.
- **2026 Cross-OS:** Linux 6.12+ adds `mseal(2)` and mTHP; Darwin XNU uses `kalloc_type` + MTE/MIE; Android 15–17 mandates 16 KiB pages (`sysconf(_SC_PAGESIZE)`).
- **Gap in `kira_vk_mem.c`:** No immutable `mseal`-equivalent extent flag (`KIRA_VKMEM_PROT_SEALED`), hardcoded `KIRA_VKMEM_VPN_SHIFT = 12u` (4 KiB), and `extpool_free()` blindly resets `prot_mask` and coalesces across `GUARD`/`NOACCESS`.
- **Contract (`kira_vkmem_extpool_seal`):**
  - `requires`: `ep != NULL && ep->initialized`, `vaddr` aligned to `KIRA_HUGEPAGE_SIZE`.
  - `ensures`: sets `KIRA_VKMEM_PROT_SEALED` permanently until destroy, causes future `extpool_free(vaddr)` to fail closed without mutating state, records `op = 3` (`SEAL`) in `proof_ring` / `proof_chain_hash`, and blocks coalescing across `SEALED`/`GUARD`/`NOACCESS`.
  - `terminates`: `O(log N)` iterative AVL lookup using runtime `ep->page_shift` (`12..21`).
  - `effects`: mutates target node `prot_mask` and appends one `proof_ring` entry.

### Q7 — Unbounded Multi-Wait Ledger & Owner-Abandonment Bridge (`src/runtime/gpu/kira_vk_sync2.c`, **74/100**)
- **Gold Archive Lesson:** NT 3.5 `MUTNTOBJ.C:251–287` makes `Abandoned` a first-class wake status (`STATUS_ABANDONED`); `nt5src` `wait.c:710–715` atomically satisfies circular wait blocks while suffering from hard `MAXIMUM_WAIT_OBJECTS` limits.
- **2026 Cross-OS:** D3D12 Fence Barriers (Tier-1/2), Metal `MTLSharedEvent`, Linux `futex_waitv` (1..128 wait addresses) + `drm_syncobj`, Android `sync_file` error propagation.
- **Gap in `kira_vk_sync2.c`:** Hard `4096` loop caps in `vksync_wg_try_finish()` (L1534) can leak dangling sibling pointers; `kira_vksync_sem_wait_all()` conflates poisoned with unsignaled; `owner_ledger` is disconnected from live arming and scans linearly.
- **Contract (`kira_vksync_mwait_poll_all` / `kira_vksync_mwait_owner_abandon`):**
  - `requires`: `pool != NULL && ledger != NULL && (count == 0 || reqs != NULL) && out_fault_idx != NULL`.
  - `ensures`: `<= 64 B` handle backed by unbounded 2 MiB HugePage slabs + `O(1)` power-of-2 owner hash; acquires multi-wait locks in canonical ascending `sem_id` order; never conflates `ERR_POISONED` with `ERR_UNSATISFIED_WAIT`; removes the `4096` unlink cap.
  - `terminates`: `O(count)` poll; exact armed-waiter count on abandon.
  - `effects`: updates `*out_fault_idx`, ledger slots, `guard_i8` (`[0, 127]`), and waiter notifications.

### Q8 — Wait-Completion Boost & Anti-Starvation Debt Tracker (`src/runtime/win32/kira_gamemode.c`, **91/100**)
- **Gold Archive Lesson:** `win2k` `waitsup.c:107–143` applies variable-band wait boosts (`< LOW_REALTIME_PRIORITY`), charges `WAIT_QUANTUM_DECREMENT`, and at `204–223` arms `ROUND_TRIP_DECREMENT_COUNT` anti-starvation snaps to priority `14` (`2x` quantum). `nt5src` `psjob.c:1601–1630` gates `SchedulingClass > PSP_DEFAULT_SCHEDULING_CLASSES` on `SeIncreaseBasePriorityPrivilege`.
- **2026 Cross-OS:** Windows 11 7-tier QoS + EcoQoS; macOS/iOS QoS classes; Linux 6.12+/7.0 EEVDF + `sched_ext` + cgroup v2 `uclamp`; Android 15–17 ADPF.
- **Gap in `kira_gamemode.c`:** No `WAIT_QUANTUM_DECREMENT` debt tracker, `ROUND_TRIP_DECREMENT_COUNT` reset, `DisableBoost` inheritance, or `SchedulingClass` privilege gate.
- **Contract (`kira_gm_wait_boost_step_l3`):**
  - `requires`: `st != NULL`, `st->seq < UINT64_MAX`, `base_prio` in `[1, 15]`, `scheduling_class <= 9`, `quantum_reset > 0`.
  - `ensures`: rejects `scheduling_class > 5 && !has_boost_priv` fail-closed; clamps boosts when `thermal_i8 >= 64`; applies NT wait boost + quantum charge + anti-starvation round-trip reset in `<= 64 B` state with `0-float` `lsm_guard_i8` and chained FNV-1a64 `proof_digest`.
  - `terminates`: `O(1)`.
  - `effects`: mutates `*st` only on `KIRA_GM_OK`.

### Q9 — V3 Persistent Keyed & Driver-Epoch Pipeline Cache (`src/runtime/gpu/kira_vulkan_pipeline.c`, **86/100**)
- **Gold Archive Lesson:** `nt5src` `vshdrval.cpp`/`pshdrval.cpp` gate bytecode by version/caps; `fcache.cpp` keys caches by `FDEVICEHEADER` (`VendorId`/`DeviceId`/`SubSysId`/`Revision`) with no cryptographic MAC; `checksum.c` uses non-cryptographic CRC-32/16-bit fold.
- **2026 Cross-OS:** D3D12 `ID3D12PipelineLibrary`, Metal `MTLBinaryArchive`, Valve `Fossilize` (`.foz`), Android 15–17 Vulkan/ANGLE cache pre-warming.
- **Gap in `kira_vulkan_pipeline.c`:** All four V2 serialize/deserialize calls pass `NULL, 0u` for `caller_key` (falling back to ephemeral per-process `getrandom(2)` root key, breaking cross-restart persistence); `reserved` epoch slot is unused; 32-bit `blob_size` caps single records at `UINT32_MAX`.
- **Contract (`kira_vkpipe_slab_deserialize_v3`):**
  - `requires`: valid `store`, `kctx->key != NULL && kctx->key_len >= 32u`, `in_buf != NULL`.
  - `ensures`: validates 32 B Khronos header, `format_ver == 3u`, `driver_epoch == kctx->driver_epoch`, constant-time HMAC-SHA256 (`"KIRA-VKPIPE-TAG-V3"`), 80 B record headers with 64-bit `blob_size`, per-blob SHA-256, and atomic staging swap (no 4 MiB cap; stack `< 1 KiB`).
  - `terminates`: `O(in_len)` with bounded hash probing.
  - `effects`: replaces `*store` atomically on `KIRA_VKPIPE_OK`; wipes key/HMAC stack temporaries.

### Q10 — Pre-DACL Mandatory Integrity Control Gate (`src/runtime/core/kira_fast_acl.c`, **86/100**)
- **Gold Archive Lesson:** `nt5src` `accessck.c` (`SepNormalAccessCheck` L1065–1105, `SepAccessCheck` L1895–2075) uses order-dependent DACL loops and dual-pass `RestrictedSids` checks with `SecurityImpersonation` floor, pre-dating Mandatory Integrity Control.
- **2026 Cross-OS:** Windows 11 AppContainer + MIC (`NO_WRITE_UP`/`NO_READ_UP`/`NO_EXECUTE_UP`); macOS/iOS TCC & App Sandbox; Linux 6.12+ Landlock v6–v12; Android 15–17 SELinux MLS dominance + KeyMint.
- **Gap in `kira_fast_acl.c`:** Strong deny-first DACL & dual-pass `restricted_sids[]`, but no pre-DACL integrity-level gate and no compile-time `_Static_assert` stack-frame guards.
- **Contract (`kira_l3_srm_check_mic`):**
  - `requires`: `desired_caps != 0U && (desired_caps & ~KIRA_ACL_CAP_ALL) == 0U`.
  - `ensures`: rejects out-of-range integrity levels with `DENY_INVALID`; allows if `subj_il >= obj_il`; otherwise denies with `DENY_INTEGRITY` iff `desired_caps` intersects forbidden `NO_WRITE_UP`/`NO_READ_UP`/`NO_EXECUTE_UP` classes (`eval_flags |= KIRA_L3_SRM_FLAG_MIC_CHECKED`, 64 B proof ABI preserved).
  - `terminates`: `O(1)` branch-bounded bitmask evaluation.
  - `effects`: none (pure, zero heap, zero float).
