# Study 158 — Gold Archive & 2026 Modern Architecture Layer-3 Runtime Q&A

- **Date:** 2026-12-27
- **Baseline Commit:** `a788944` (`lane/head-2/runtime-btree-vault-hive-pty`)
- **Scope:** 10 parallel disjoint lanes targeting Team 3 & Team 7 (`src/runtime/win32/` & `src/runtime/gpu/`)
- **Method:** 100% local-first read-only in-memory `zipfile` inspection of `MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, and `nt5src-master.zip` (zero extraction to disk), compared against 2026 Windows 11, macOS/iOS Darwin/XNU, Linux 6.12+/7.0, Android 15–17, `llm.asm` (`2 MiB` HugePage, AVX2 INT8xINT8, `0-float` INT8 LSM guard), and `truss` (4-clause formal contracts + replayable proofs).
- **Invariants:** Pure ISO C11, `0` stack frames `>= 64 KiB`, no artificial `4 MiB` cap, `0-float` hot paths, zero wave/ticket jargon.

## Executive Summary & Scorecard

- **10-Lane Mean Score:** **86.45 / 100** (highest: `kira_vk_mem.c` **91.0**; lowest: `kira_pe.c` **82.0**).

| Lane | Target File | Gold Archive Anchors | Proposed Layer-3 Upgrade | Gold | 2026 | Sec | HP/0F | Overall |
| :---: | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| 1 | `kira_pe.c` | NT 3.5/2k/XP `ldrsnap.c`, `ldrinit.c`, `ldrreloc.c`, `delayhlp.cpp` | `kira_pe_resolve_forwarder_chain` + `kira_pe_verify_delay_bound_chain` | 82 | 68 | 88 | 90 | **82.0** |
| 2 | `kira_reg.c` | NT 3.5/2k/XP `hivesync.c`, `hiveload.c`, `hivedata.h` | Cluster-aligned torn-primary `.LOG` recovery & HugePage growth staging | 90 | 74 | 88 | 95 | **87.0** |
| 3 | `kira_dxvk.c` | NT 3.5 `SUBBATCH.H`/`BATCHINF.H`; NT5 `d3d.c`, `ddraw.c`, `dp2hal.cpp`, `ddflip.c` | `KPRP` timeline present-pacing & flip-gate ring (`kira_dxvk_present_pacer_t`) | 82 | 68 | 90 | 92 | **83.0** |
| 4 | `kira_shimdb.c` | NT5 `shimdb.h`, `dbaccess.c`, `read.c`, `index.c`, `findtag.c`, `hash.c` | `sdb_verify_index_probe_monotonic` + live INT8 risk propagation | 96 | 72 | 84 | 100 | **88.0** |
| 5 | `kira_steam_compat.c` | MS-DOS v2/v4 `EXEC.ASM`/`DIR.ASM`; NT `obdir.c`, `obref.c`, `token.c`, `environ.c` | `kira_prefix_devmap_gate_l3` (full `dosdevices/` audit + chained proof) | 92 | 84 | 88 | 94 | **89.5** |
| 6 | `kira_gamemode.c` | NT 3.5/2k/XP `thredsup.c`, `dpcsup.c`, `balmgr.c`, `po/thermal.c`, `po/throttle.c` | `kira_gm_thermal_hyst_step_l3` (sample-rate-gated PD hysteresis + slew limit) | 88 | 82 | 90 | 94 | **88.5** |
| 7 | `kira_vulkan_pipeline.c` | NT 3.5/2k/XP `cache.h`, `cc.h`, `vacbsup.c`, `fssup.c`, `logsup.c`, `modwrite.c` | `kira_vkpipe_shard_table_t` (power-of-2 shards + 2-slot epoch rollback + atomic V3 FD flush) | 92 | 62 | 88 | 94 | **84.0** |
| 8 | `kira_vk_sync2.c` | NT 3.5/2k/XP `mutntobj.c`, `wait.c`, `eventobj.c` | `kira_vksync_wgraph_arena_t` (HugePage wait-block graph + runtime deadlock & abandonment) | 92 | 78 | 88 | 94 | **88.0** |
| 9 | `kira_vk_mem.c` | NT 3.5/2k/XP `MI.H`, `vadtree.c`, `allocvm.c`, `pagfault.c`, `mapview.c`, `protect.c` | `kira_vkmem_ext_handle_fault` (interior-address CoW & mixed `node_page_shift` bridge) | 94 | 84 | 91 | 96 | **91.0** |
| 10 | `kira_shader_spirv.c` | NT 3.5 `BITMAP.C`; Win2k/XP `mm/verifier.c`, `vfdeadlock.c`, `vfbugcheck.c` | `kira_spv_cfg_proof_gate` (merge adjacency, LIFO nesting, `OpSwitch` dup-literal proof, witness) | 88 | 68 | 86 | 92 | **83.5** |

---

## Lane-by-Lane Research & Designs

### Lane 1 — PE32+ Loader, Import Delay-Load & Forwarder Binding (`kira_pe.c`, **82.0/100**)
- **Gold Archive:** NT 3.5 `LDRSNAP.C` (`LdrpWalkImportDescriptor`, `LdrpSnapIAT`, `LdrpSnapThunk`) walks `ForwarderChain` intrusively and resolves forwarded exports by checking `[ExportDirectory, ExportDirectory + ExportSize)`. Win2k `ldrsnap.c` adds `IMAGE_BOUND_FORWARDER_REF` timestamp validation (`StaleBinding = TRUE`). NT5 XPSP1 `ldrsnap.c` adds SxS/`.local` redirection without a hard forwarder-hop cycle depth cap; `delayhlp.cpp` (`__delayLoadHelper`) resolves delay-load INT/IAT indices.
- **2026 & Internal Gap:** `kira_pe_resolve_export` resolves only a single hop (`is_forwarded = 1U`); `kira_pe_plan_delay_imports` does not bind thunk entries against resolved forwarder chains or check `dwTimeStamp` staleness; `parse_import_directory` retains a `128U` descriptor walk cap.
- **Upgrade:** Implement non-recursive, zero-heap `kira_pe_resolve_forwarder_chain` (`KIRA_PE_FWD_MAX_HOPS = 16U`, stack visited tuple set `<= 384 B`, cycle detection returning `KIRA_PE_ERR_OPT_HEADER`, chained FNV-1a64 `chain_digest`) and `kira_pe_verify_delay_bound_chain` checking `dwTimeStamp` staleness and `kira_pe_verify_cfg_target` before `W^X` + `mseal(2)`.

### Lane 2 — NT Registry Hive Transaction Log & Dual-Map Recovery (`kira_reg.c`, **87.0/100**)
- **Gold Archive:** NT 3.5/Win2k/XPSP1 `hivesync.c` & `hiveload.c` implement the two-phase `Sequence1`/`Sequence2` barrier (`HvpGetHiveHeader` triggers `RecoverData` specifically when `Sequence1 != Sequence2`). NT5 drops `HFILE_TYPE_ALTERNATE`, renumbers `HFILE_TYPE_LOG = 1`, rounds log headers to `ClusterSize = 512 * Cluster`, and grows `BaseBlock->Length` on commit. (`hvlog.c` and `cmhives.c` do not exist as standalone files in those three trees.)
- **2026 & Internal Gap:** `kira_nt_hive_recover_impl` currently rejects `seq1 != seq2` on the primary hive (the exact crash state `.LOG` recovery exists to heal), hardcodes `bitmap_off = 0x204` (`512 B` cluster), and rejects `log_bins_size > bins_size`.
- **Upgrade:** Trigger recovery on `seq1 != seq2` *only* when a verified `.LOG` (`log_seq1 == log_seq2 >= seq2`, valid XOR checksum) is supplied (fail closed when `log_buf == NULL`). Parse `Cluster` (`1..8`) dynamically for `DIRT` / data offsets, and stage grown hives (`log_bins_size >= bins_size`) into `kira_huge_alloc_tier` (`2 MiB`/`64 KiB`, zero `4 MiB` cap) with `memset` scrub on error.

### Lane 3 — DXVK Command-Ring & Present Pacing (`kira_dxvk.c`, **83.0/100**)
- **Gold Archive:** NT 3.5 `SUBBATCH.H`/`BATCHINF.H` coalesce GL commands in a TEB shared-memory section with offset-only dispatch. NT5 `dp2hal.cpp` batches `16 KiB` DP2 commands and busy-waits on `DDERR_WASSTILLDRAWING`; `laguna/disp/cl5465/ddflip.c` polls VBlank and `liFlipDuration`. (`win2k-master.zip` has no kernel `ntgdi/gre` C sources.)
- **2026 & Internal Gap:** `kira_dxvk.c` has `KDC1` command chaining, `KIPC`/`KIPR` atomic SPSC rings, and swapchain config checks, but lacks a runtime present-pacing ring linking submitted fences to display scanout retirement (`VK_KHR_present_wait` / DRM syncobj timeline model).
- **Upgrade:** Add `KPRP` (`kira_dxvk_present_pacer_t`, `64 B` slot struct, `2 MiB` HugePage ring, no `4 MiB` cap) with monotonic `present_id` and `submit_fence`, bounded `max_in_flight` (`1..16`) backpressure (no spin-wait), `kira_dxvk_dot_i8x32()` 0-float INT8 frame-drift scoring, and fence-gated `kira_huge_dontneed()` reclaim.

### Lane 4 — Win32 ShimDB / AppCompat SDB Tag-Tree Indexing & Security (`kira_shimdb.c`, **88.0/100**)
- **Gold Archive:** `nt5src-master.zip` (`747` AppCompat/SDB files: `shimdb.h`, `dbaccess.c`, `read.c`, `index.c`, `findtag.c`, `hash.c`) defines the type-nibble wire format (`0x1000..0x9000`), `TAG_INDEX_BITS` binary search with `SHIMDB_INDEX_UNIQUE_KEY` bounds, and string-table hash caching. (`win2k` and `NT 3.5` contain no real ShimDB files.)
- **2026 & Internal Gap:** `sdb_lookup_via_index_bits_key` assumes `TAG_INDEX_BITS` is sorted ascending (an unsorted table can silently miss a deny-listed `TAG_EXE`), passes hardcoded `anomaly_i8 = 0, risk_i8 = 0` into `sdb_lsm_policy_gate_i8`, and does not enforce `KIRA_SDB_INDEX_FLAG_UNIQUE_KEY`.
- **Upgrade:** Add `sdb_verify_index_probe_monotonic` checking pivot monotonicity (`rec[mid-1] <= rec[mid] <= rec[mid+1]`) and `UNIQUE_KEY` uniqueness on every probe (fail-closed `-1`), propagate live `sdb_native_anomaly_score_i8` scores, and record `SDB_PROOF_INDEX_MONO_OK` in `kira_shim_truss_proof_t`.

### Lane 5 — DOS/NT Prefix Isolation, Environment Sanitization & Path Resolution (`kira_steam_compat.c`, **89.5/100**)
- **Gold Archive:** MS-DOS v4.0 `EXEC.ASM` caps environment scans at `07FFFh` (`32 KiB`) with `BadEnv` rejection; `DIR.ASM` performs flat 11-byte FCB matching with DBCS `05h`/`0E5h` aliasing and zero containment. Win2k/NT5 `obdir.c` adds per-LUID `DEVICE_MAP` + `GlobalDosDevicesDirectory` shadow fallback; `rtl/environ.c` (`RtlSetEnvironmentVariable`) preserves leading `=` (`=C:`) while rejecting internal `=`.
- **2026 & Internal Gap:** `dosdevices/` checks currently inspect only `z:`/`Z:` (missing `c:`–`y:` escapes); `kira_nt_resolve_beneath` emits no `path_risk_i8`; `k_always_denied` omits `LD_PROFILE`, `LD_ORIGIN_PATH`, `LD_SHOW_AUXV`, `GLIBC_TUNABLES`, `PYTHONSTARTUP`, `PYTHONPATH`, and `VK_LAYER_PATH`.
- **Upgrade:** Add `kira_prefix_devmap_gate_l3` enumerating all `dosdevices/` entries via `openat2`/`fdopendir` + `readlinkat()` (no shadow fallback, HugePage growth past `64` entries), pairing `path_risk_i8` and `env_risk_i8` into a unified `combined_risk_i8` (`[0..126]` allow, `127` fail-closed) and FNV-1a `chained_proof`.

### Lane 6 — GameMode EEVDF/uclamp Scheduling & Thermal Hysteresis (`kira_gamemode.c`, **88.5/100**)
- **Gold Archive:** NT 3.5/2k/XP `thredsup.c` and `dpcsup.c` (`KiFindReadyThread`, `KiQuantumEnd`) add `IdealProcessor` locality and dynamic priority decay; `balmgr.c` (`KiScanReadyQueues`) prevents starvation; NT5 `po/thermal.c` (`PopThermalUpdateThrottle`) gates passive throttling by `SampleRate`, and `po/throttle.c` applies discrete dwell hysteresis.
- **2026 & Internal Gap:** Thermal control is split between binary `92°C/87°C` dwell latching (`kira_gm_qos_step_l3`), single-step ADPF `uclamp_max` drop to `512`, and stateless `kira_gm_thermal_headroom_i8` (no `dT/dt` derivative or `SampleRate` gate).
- **Upgrade:** Add `kira_gm_thermal_hyst_step_l3` (`<= 64 B` cache-line state, 0-float INT8) with `100 ms` sample-rate gating (bypassed on immediate trip `>= 92°C` or invalid sensor), `dT/dt` derivative dampening, slew-limited `uclamp` transitions (`64` units/sample, floor `384`), strict monotonic `now_ms` fail-closed check, and chained FNV-1a64 `proof_digest`.

### Lane 7 — Vulkan Pipeline Cache Sharding & Epoch Rollback (`kira_vulkan_pipeline.c`, **84.0/100**)
- **Gold Archive:** NT 3.5/2k/XP Cache Manager (`cache.h`, `cc.h`, `vacbsup.c`, `fssup.c`, `logsup.c`, `mm/modwrite.c`) uses `256 KiB` VACBs in a 7-level radix tree (`VACB_LEVEL_SHIFT = 7`), log-LSN flush ordering, `CcUnmapAndPurge`, and dedicated `MiMappedPageWriter` separation.
- **2026 & Internal Gap:** `kira_vulkan_pipeline.c` uses a single monolithic `kira_vkpipe_slab_store_t` (one corrupt slab poisons the store), has no V3 FD persistence wrappers (`save_fd_v3`/`load_fd_v3`), immediately destroys `old_store` on swap (no retained rollback slot), and lacks atomic `fdatasync` + `rename` persistence.
- **Upgrade:** Add `kira_vkpipe_shard_table_t` (power-of-2 HugePage-backed shards routed by `key_sha256 & shard_mask`, `2` epoch slots per shard with acquire/release swap and retained rollback slot, distinct `KIRA_VKPIPE_ERR_EPOCH_MISMATCH`), plus V3 atomic temp-write + `fdatasync` + `rename` + dir `fsync` persistence.

### Lane 8 — Vulkan Sync2 Timeline Semaphore Wait-Graph & Deadlock Detection (`kira_vk_sync2.c`, **88.0/100**)
- **Gold Archive:** NT 3.5/2k/XP `mutntobj.c`, `wait.c`, and `eventobj.c` model intrusive `KWAIT_BLOCK` rings for `WaitAny`/`WaitAll`, alertable APC wakeups, and mutant abandonment (`KeReleaseMutant` sets `Abandoned = TRUE` and calls `KiWaitTest`).
- **2026 & Internal Gap:** Cycle detection (`kahn_topo_sort`) runs only on the compile-time render-graph pass DAG. There is no dynamic runtime Wait-For cycle detector across `WaitAny`/`WaitAll` blocks and no owner-abandonment path distinct from global `poison_status`.
- **Upgrade:** Add `kira_vksync_wgraph_arena_t` (`<= 64 B` handle, chained `2 MiB` HugePage slabs of `64 B` `kira_vksync_wblock_t` records, no `4 MiB` cap) with iterative `O(V + E)` Wait-For DFS cycle rejection (`KIRA_VKSYNC_ERR_CYCLE_DEADLOCK`), scoped `kira_vksync_wgraph_abandon_owner`, and 0-float INT8 contention scoring (`[0..126]`, `127` fail-closed).

### Lane 9 — Vulkan Memory Allocator Multi-Granularity VAD & CoW Page-Fault Bridging (`kira_vk_mem.c`, **91.0/100**)
- **Gold Archive:** NT 3.5/2k/XP `MI.H`, `vadtree.c`, `allocvm.c`, `pagfault.c`, `mapview.c`, and `protect.c` define `MMVAD` flags (`CopyOnWrite`, `LargePages`, `NoChange`, `SecNoChange`), `64 KiB` reserve granularity, splay-tree `VadHint` O(1) lookup, `MiCheckForConflictingVad`, and `MiCopyOnWrite` demand-zero split.
- **2026 & Internal Gap:** `kira_vkmem_ext_break_cow` requires `node->start_vaddr == vaddr` (rejecting interior faulting addresses inside multi-page extents) and lacks unified `R`/`W`/`X` fault dispatch enforcing `GUARD`/`NOACCESS`/`SEALED` and strict `W^X` across mixed per-VAD page shifts.
- **Upgrade:** Add `kira_vkmem_ext_handle_fault` with per-node `node_page_shift` (`4K`/`16K`/`64K`/`2M`) and `fault_flags` (`DEMAND_ZERO`/`WRITE_WATCH_DIRTY`), interior-address AVL/`vad_hint` resolution, fail-closed `GUARD`/`NOACCESS`/`SEALED`/`W^X` checks, and `pressure_q7`-gated CoW break.

### Lane 10 — SPIR-V Shader Verification & Structured CFG Proofs (`kira_shader_spirv.c`, **83.5/100**)
- **Gold Archive:** NT 3.5 `BITMAP.C` uses strict range-asserted bitmasks; Win2k/XP `mm/verifier.c` performs fail-closed pool hash/size/IRQL checks; `vfdeadlock.c` & `vfbugcheck.c` provide table-driven resource state-machine verification. (`vfpool` and `vftriage` do not exist in those three archives.)
- **2026 & Internal Gap:** `kira_spv_validate_upload_i8` skips `OP_LOOP_MERGE`/`OP_SELECTION_MERGE` in its `switch` and omits `OpFunctionParameter` 64-bit selector tracking; neither parser enforces merge-before-terminator adjacency, LIFO construct nesting, `OpSwitch` duplicate-literal rejection, or failing `(word_offset, opcode, rule_id)` witness tuples.
- **Upgrade:** Add `kira_spv_cfg_proof_gate` using a `16 B`/frame HugePage-backed construct stack (`kira_spv_cfg_frame_t`, no `4 MiB` cap), strict merge adjacency & LIFO nesting, `OpFunctionParameter` width propagation, HugePage hash-set duplicate-literal rejection in `OpSwitch`, and a `12 B` failure witness mixed into the canonical SHA-256 verdict trailer.

## Next-Sprint Implementation Order
1. **Fail-Closed Correctness First:** Lane 4 (`TAG_INDEX_BITS` monotonicity + live INT8 risk), Lane 10 (`OP_LOOP_MERGE`/`OP_SELECTION_MERGE` + `OpFunctionParameter` + duplicate literals), Lane 2 (`seq1 != seq2` torn-primary `.LOG` recovery + `Cluster` alignment).
2. **Real-OS Execution & Isolation:** Lane 5 (`kira_prefix_devmap_gate_l3`), Lane 1 (multi-hop forwarder-chain resolver), Lane 9 (`kira_vkmem_ext_handle_fault`).
3. **Resilience, Pacing & Thermal:** Lane 7 (sharded V3 cache + 2-slot rollback + atomic FD flush), Lane 8 (runtime Wait-For deadlock graph), Lane 3 (`KPRP` present pacer), Lane 6 (`kira_gm_thermal_hyst_step_l3`).
