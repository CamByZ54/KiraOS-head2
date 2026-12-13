# Subsystem 05: Virtual Memory Manager (VADs, Working Sets, Page Faults, CoW & Sections) vs. Linux VMA / `mmap` / `zram`
**Clean-Room Architectural Research & Deep Self-Q&A Study for KiraOS `v0.1.0-alpha`**

- **Date:** 2026-12-08
- **Scope:** Clean-room architectural synthesis of the Windows NT Virtual Memory Manager (`ntos/mm` across NT 5.0 and NT 5.1 design invariants: VAD trees, Reserve-vs-Commit accounting, Per-Process Working Sets & PFN state lists, Page Fault dispatch, Section Objects, Prototype PTEs, and Copy-on-Write), cross-compared against Linux Maple-Tree VMAs, MGLRU, overcommit/OOM-killer, `mmap`/`madvise`, `zram`, and KiraOS `v0.1.0-alpha` userland subsystems (`kira_proc_maps.c`, `kira_mem_arena.c`, `kira_zram.c`, `kira_gguf.c`, `kira_kvcache.c`, `kira_paged_kv_quant.c`, `kira-ai` `kira_mem`/`kira_limits`, and Wine/Proton `VirtualAlloc`).
- **Clean-Room Compliance Statement:** Zero proprietary source code, zero verbatim comments, and zero private struct layouts are reproduced. All insights are distilled strictly into high-level OS architecture concepts, invariants, trade-offs, failure modes, and Linux-native engineering actions.

## 1. High-Level Architectural Synthesis

### 1.1 Address Space Metadata: NT VAD Trees vs. Linux Maple-Tree VMAs
Both NT and Linux decouple *virtual address space reservation* from *hardware page-table population* so sparse 64-bit address spaces do not waste gigabytes on empty page-table hierarchies.

- **NT VAD Trees:** Each process maintains a tree of **Virtual Address Descriptors (VADs)** recording contiguous virtual ranges, protection bits, commit charge, secured/immutable flags (`NoChange`), and optional backing Section references.
  - NT 5.0 organized VADs as a self-adjusting **splay tree** with a last-lookup hint pointer: lookups exhibit strong temporal locality, but splay rotations mutate tree links on reads, serializing concurrent page faults under the process address-space lock.
  - NT 5.1+ introduced balanced/AVL-style tree mechanics to bound worst-case lookup depth and cut lock contention across multi-threaded allocations and faults.
- **Linux Maple-Tree VMAs:** Linux historically tracked `vm_area_struct` (VMA) intervals in a red-black tree plus a sorted doubly-linked list protected by a coarse per-process `mmap_lock`.
  - Since Linux 6.1+, VMAs live in a cache-friendly, RCU-compatible **Maple Tree** paired with **per-VMA locks**, allowing concurrent page faults across disjoint regions of the same address space without contending on `mmap_lock`.

### 1.2 Memory Reclaim: Per-Process Working Sets & PFN Lists vs. Global MGLRU & `zram`
- **NT Local Replacement & PFN State Lists:** NT enforces a *local replacement policy* by giving every process (plus the system cache and paged pool) a bounded **Working Set** with configurable soft/hard minimum and maximum sizes.
  - The **Working Set Manager** periodically ages resident working-set entries, estimates reclaimable *claims*, and trims older pages from individual processes before global free memory collapses.
  - Trimmed pages transition through global **PFN Database** lists rather than vanishing immediately:
    - **Standby List:** Clean pages removed from a working set that remain intact in RAM and can be reclaimed via a zero-I/O *soft transition fault* (acting as a secondary system-wide cache).
    - **Modified List:** Dirty pages queued for asynchronous clustered flushes by the **Modified Page Writer** to pagefiles or mapped backing files (with a separate **Modified-No-Write** list for pages excluded from automatic flushing).
    - **Free & Zeroed Lists:** Reclaimed frames scrubbed in the background by a low-priority zero-page thread so demand-zero faults receive pre-zeroed frames without inline scrubbing stalls.
- **Linux Global/Cgroup Reclaim & `zram`:** Linux uses global (or cgroup v2-scoped) page reclaim rather than mandatory per-process working-set caps.
  - Modern kernels replace classic two-list Active/Inactive LRU with **Multi-Gen LRU (MGLRU)**, which ages pages across multiple generations by scanning page-table access bits to resist streaming-I/O thrashing.
  - Rather than flushing anonymous pages to disk pagefiles, Linux desktop/mobile systems pair MGLRU with **`zram`**—an in-RAM compressed block swap device.
  - In KiraOS `v0.1.0-alpha`, `src/kira_zram.c` parses `/proc/swaps` and `/sys/block/zram<N>/mm_stat` to monitor `orig_data_size`, `compr_data_size`, `mem_used_total`, `same_pages`, incompressible `huge_pages`, compression/efficiency ratios, and 3-tier memory pressure (`OK`, `MODERATE` at 70% RAM / 50% swap, `CRITICAL` at 90% RAM / 80% swap).

### 1.3 Commit Accounting: NT Reserve-vs-Commit vs. Linux Overcommit & OOM-Killer
- **NT Strict Two-Stage Commit:**
  - `MEM_RESERVE` claims a virtual range in the VAD tree at zero backing-store cost.
  - `MEM_COMMIT` charges the global **Commit Limit** (`RAM + pagefiles`) *up front*, before physical frames are faulted. Exhausting the commit limit fails the allocation synchronously with a deterministic error instead of killing a running process later.
  - Auxiliary hints extend this lifecycle: `MEM_RESET` allows committed pages to be discarded without paging out, `PAGE_GUARD` triggers one-shot stack expansion traps, and `MEM_WRITE_WATCH` tracks dirty pages in userland for generational garbage collectors.
- **Linux Optimistic Overcommit:**
  - Under default heuristic overcommit (`vm.overcommit_memory=0`), `mmap`/`malloc` succeed without reserving RAM or swap up front, relying on sparse touch patterns.
  - When touched pages exceed physical RAM + swap, the kernel invokes the **OOM-killer** (guided by `oom_score_adj`), abruptly terminating a victim process unless cgroup v2 `memory.high` throttling or userland PSI daemons intervene first.

### 1.4 Page Faults, Section Objects & CoW vs. Unified Page Cache & `mmap`/`madvise`
- **NT Section Objects, Prototype PTEs & Fault Taxonomy:**
  - File-backed and pagefile-backed shared memory are unified under **Section Objects** backed by a Control Area and shared **Prototype PTEs**. Multiple processes map views referencing the same Prototype PTEs, so trimming or paging a shared frame updates state once without reverse-mapping every sharer.
  - Page-fault dispatch classifies faults cleanly into **demand-zero**, **soft transition** (recovering from Standby/Modified), **prototype PTE**, **mapped-file** (with fault clustering / read-ahead), **pagefile**, **guard-page**, and **Copy-on-Write** (`PAGE_WRITECOPY` / `PAGE_EXECUTE_WRITECOPY`, which allocates a private physical frame on write and decrements the prototype share count).
  - POSIX-style `fork()` is not native to the primary Win32 path and requires constructing explicit clone descriptors to emulate private-page CoW.
  - NT 5.1 added hardware **NX/DEP** execution-prevention controls alongside per-VAD protection bits, while still permitting explicit `RWX` transitions when requested.
- **Linux Unified Page Cache, `mmap` & `madvise`:**
  - Linux maps files directly from the unified VFS Page Cache via `mmap(MAP_SHARED | MAP_PRIVATE)`. `MAP_PRIVATE` provides kernel-native CoW on write faults (and makes `fork()` cheap by marking parent/child writable PTEs read-only).
  - Applications guide paging behavior via `madvise()` (`MADV_DONTNEED`, `MADV_FREE` [analogous to `MEM_RESET`], `MADV_WILLNEED`, `MADV_RANDOM`, `MADV_SEQUENTIAL`, `MADV_HUGEPAGE`, `MADV_DONTFORK`), while kernel reverse-mapping (`rmap` / `anon_vma`) unmaps shared frames during reclaim.

### 1.5 Architectural Comparison & Failure-Mode Matrix

| Dimension | Windows NT (`ntos/mm`, NT 5.0/5.1) | Linux Kernel (6.x) + KiraOS `v0.1.0-alpha` | Dominant Failure Mode |
| :--- | :--- | :--- | :--- |
| **VA Range Tracking** | Per-process VAD Tree (Splay -> Balanced/AVL) | Maple Tree + per-VMA locks | NT 5.0 splay read-lock contention; Linux `vm.max_map_count` exhaustion under Wine VMA splitting. |
| **Reclaim Scope** | Per-process Working Sets + Standby/Modified lists | Global/cgroup MGLRU + `zram` (`kira_zram.c`) | NT premature local trimming under tight caps; Linux UI stutter without cgroup `memory.low` floors. |
| **Commit Accounting** | Strict `MEM_RESERVE` / `MEM_COMMIT` charge | Optimistic overcommit + OOM-killer / PSI | NT early allocation failure on sparse heaps; Linux sudden asynchronous OOM kills. |
| **Shared Memory & CoW** | Section Objects + Prototype PTEs + `WRITECOPY` | VFS Page Cache + `mmap(MAP_PRIVATE)` + `rmap` | NT expensive POSIX `fork()` clone trees; Linux `fork()` CoW fault storms on huge-RSS parents. |
| **Protection & W^X** | Per-VAD protection + NX/DEP (allows `RWX`) | Per-VMA protection + `kira_proc_maps.c` audit | Permissive `RWX` widens exploit surface; rigid `W^X` breaks legacy JITs and Wine/DXVK thunks. |

## 2. Deep Self-Q&A: Architectural Trade-Offs & KiraOS Edge Cases

### Q1: How does Wine/Proton's mapping of `VirtualAlloc(MEM_RESERVE | MEM_COMMIT)` interact with Linux overcommit, `RLIMIT_AS`, and `vm.max_map_count` in AAA games?

**Architectural Analysis:**
Windows AAA engines routinely call `VirtualAlloc(MEM_RESERVE)` for multi-gigabyte contiguous arenas (asset heaps, shader pools, 64-bit pointer-compression regions) and `MEM_COMMIT` small 64 KB–2 MB slices on demand. Wine/Proton translates `MEM_RESERVE` to `mmap(PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE)` and `MEM_COMMIT` to `mprotect(PROT_READ | PROT_WRITE)`.

**KiraOS Edge Cases & Mitigations:**
- **`RLIMIT_AS` False-Positive Crashes:** Linux charges `PROT_NONE` reservations against `RLIMIT_AS` (surfaced by `kira-ai`'s `kira_limits` tool). A tight `RLIMIT_AS` breaks games that reserve 32–64 GB of virtual address space while consuming only 6 GB of physical RSS.
- **VMA Splitting (`vm.max_map_count`):** Repeated fine-grained `mprotect()` calls split one `PROT_NONE` VMA into tens of thousands of alternating `PROT_NONE` and `rw-p` VMAs. Linux's legacy default `vm.max_map_count=65530` causes `ENOMEM` crashes in modern titles; SteamOS and Fedora raise it to `1048576`–`2147483642`.
- **Commit-Limit Illusion:** Because `mprotect()` does not charge a strict NT Commit Limit, a game expecting `VirtualAlloc(MEM_COMMIT)` to return `NULL` under RAM exhaustion (so it can evict textures) instead succeeds—and is later terminated abruptly by the OOM-killer unless cgroup v2 `memory.high` and PSI feedback are wired in.

### Q2: Per-process Working Set trimming (NT) vs. Linux global MGLRU reclaim—which better protects KiraOS desktop smoothness during local LLM inference or shader builds?

**Architectural Analysis:**
NT's per-process Working Set caps isolate noisy neighbors by design: when a background compiler or LLM hits its working-set soft ceiling, the Working Set Manager trims *that process's* older pages first, keeping the compositor and foreground shell resident.

**KiraOS Edge Cases & Mitigations:**
- Under default Linux global reclaim (even with MGLRU), a high-throughput memory consumer allocating anonymous pages or streaming a 16 GB GGUF weight file can evict the KiraOS compositor's framebuffers and UI assets, causing 100 ms+ frame and input stalls.
- **Clean-room lesson:** KiraOS should not try to replicate NT's kernel working-set lists; instead, it must enforce NT's isolation invariant via **cgroup v2 slices**—assigning `memory.min` / `memory.low` protection floors and `oom_score_adj=-500` to `kira-ui.slice` (compositor + shell), while confining `kira-ai` inference and Proton/shader-compile workers to slices throttled by `memory.high`.

### Q3: How do NT's Prototype PTE CoW semantics differ from Linux `MAP_PRIVATE` CoW, and how can KiraOS prevent CoW page-fault storms in `fork()` and `kira_kvcache.c`?

**Architectural Analysis:**
In NT, shared file/image CoW is mediated via Prototype PTEs, while `fork()` is an uncommon subsystem path requiring clone descriptors. In Linux, `fork()` marks every writable anonymous PTE in the parent read-only for CoW. If a multi-GB parent (such as an LLM host or compositor) calls `fork()` to launch a tiny helper, every subsequent write in the parent triggers a minor page fault, PTE lock acquisition, TLB shootdown, and 4 KB page copy—producing a **CoW fault storm**.

**KiraOS Edge Cases & Mitigations:**
- **Daemon Spawn Discipline:** Core KiraOS daemons must use `posix_spawn()` / `vfork()` (or a tiny pre-forked helper) instead of `fork()` from high-RSS processes, and mark large non-inherited arenas with `madvise(MADV_DONTFORK)`.
- **Userland CoW in `src/kira_kvcache.c`:** KiraOS's PagedAttention KV-cache implements explicit block-level CoW (`cow_copies`) on hash-indexed shared prefix blocks whenever a sequence diverges mid-block. Operating on fixed `block_size_tokens` slots inside a pre-allocated `kv_arena` eliminates OS page-fault traps and TLB shootdowns entirely—provided `kv_arena` uses 2 MB Transparent Huge Pages (`MADV_HUGEPAGE`) and is never forked.

### Q4: `src/kira_proc_maps.c` enforces strict `W^X` (`wx_clean`) auditing—how does that collide with JITs, Wine/Proton, and DXVK/VKD3D shaders, and what is the clean-room fix?

**Architectural Analysis:**
`src/kira_proc_maps.c` parses `/proc/<pid>/maps`, flags any region carrying both `KIRA_PMAPS_PERM_WRITE` and `KIRA_PMAPS_PERM_EXEC` as `is_wx_violation`, and produces a binary `wx_clean` verdict alongside `(deleted)` mapping detection. That invariant is ideal for KiraOS's C11 system daemons (`kira-init`, `kira-ctl`, `kira-ai`, `kira-ipc`), which should stay 100% `wx_clean` and lock the invariant in-kernel via `prctl(PR_SET_MDWE)` (Linux 6.3+).

**KiraOS Edge Cases & Mitigations:**
- **The Compatibility Collision:** V8/WebKit JITs (PWAs), Wine/Proton thunk emitters, and Vulkan/DXVK pipeline compilers legitimately generate native code at runtime.
- **Two-Tier Security Policy:** Rather than weakening `kira_proc_maps.c` globally, classify processes into two tiers:
  1. **Strict Tier (`PR_SET_MDWE` + `wx_clean == true`):** All core KiraOS daemons and non-JIT services; any `rwxp` VMA is a P1 security failure.
  2. **JIT/Compat Tier (Dual-Mapping or W->X Flip):** Require bundled JITs and Wine/Proton runtimes to use **dual-mapped `memfd_create` views** (one `rw-s` writer view, one `r-xs` execution view) or explicit `mprotect(RW -> RX)` transitions, while extending `kira_proc_maps.c` to treat `(deleted) + rwxp` (`r->is_deleted && r->is_wx_violation`) as a critical alert even in JIT-tier processes.

### Q5: Why does `mmap`-ing a multi-GB GGUF model (`kira_gguf.c`) cause page-cache thrashing under RAM pressure, and how should KiraOS combine `madvise`, `kira_paged_kv_quant.c`, and `kira_zram.c`?

**Architectural Analysis:**
`src/kira_gguf.c` (`kira_gguf_parse`) parses GGUF headers and tensor tables zero-copy over a caller-provided buffer—which in local LLM runners is typically a read-only `mmap()` of a 4–16 GB weight file. During autoregressive decoding, each generated token streams sequentially through *every* transformer layer. If weights + KV-cache + OS exceed RAM, LRU/MGLRU evicts Layer 0 while reading Layer 31—so the next token misses on Layer 0, collapsing throughput from ~30 tok/s to disk-I/O speeds (<1 tok/s) while starving the desktop.

**KiraOS Edge Cases & Mitigations:**
- **Shrink KV-Cache First:** Automatically switch `kira_kvcache.c` to `src/kira_paged_kv_quant.c` (FP8 E4M3FN or symmetric per-head INT8) when `kira_zram.c` reports `KIRA_MEM_PRESSURE_MODERATE` (70% RAM), cutting KV RAM by 2x–4x before weight pages get evicted.
- **Targeted `madvise` (Not Blanket `mlockall`):** Apply `MADV_SEQUENTIAL` during initial load and `MADV_WILLNEED` on hot embedding/output layers; avoid naive `mlockall()` (which starves the compositor) and cap any pinned weights strictly below `MemAvailable - 1.5 GB`.
- **Pre-Load Admission Control:** Compare `kira_models.c`'s `kira_mem_estimate_t` against `MemAvailable` and cgroup `memory.high` before loading a GGUF file, down-quantizing or rejecting models that cannot stay resident.

### Q6: When does `zram` help vs. hurt under heavy LLM or gaming memory pressure, and what blind spot do `kira_zram.c`'s `huge_pages` reveal?

**Architectural Analysis:**
`zram` excels for desktop shells, browsers, PWA tabs, and idle C/Python daemons where anonymous heap pages compress at 2.5:1–4:1 with microsecond latency and zero NVMe wear.

**KiraOS Edge Cases & Mitigations:**
- **Where `zram` Hurts:** Quantized LLM weights (`Q4_K_M`/`Q8_0`), FP8/INT8 KV-cache blocks (`kira_paged_kv_quant.c`), and compressed GPU texture staging buffers in AAA games have near-maximum entropy. Feeding them into `zram` wastes CPU cycles attempting compression, stores them uncompressed as **`huge_pages`** (already parsed by `kira_zram.c` from `mm_stat`), and burns RAM plus allocator metadata for negative net gain.
- **Compression-Collapse Guard:** Add a warning state in `kira_zram.c` whenever `huge_pages` exceeds 25% of stored pages or `mem_efficiency_ratio < 1.3`, enable `/sys/block/zram0/writeback` for incompressible/idle pages, and set `memory.swap.max=0` on active LLM weight/KV and GPU-staging cgroup slices so incompressible tensors bypass `zram`.

### Q7: Why does `src/kira_mem_arena.c` use userland bump arenas and salted slabs instead of kernel `mmap`/VMA allocations, and where does NT's VAD tree vs. Linux's Maple Tree still bottleneck allocator design?

**Architectural Analysis:**
Every kernel `mmap`/`munmap` crosses the syscall boundary, mutates the process VMA tree (VAD in NT, Maple Tree in Linux), and on `munmap` triggers cross-core **TLB shootdown IPIs** across every CPU executing a thread of that process.

**KiraOS Edge Cases & Mitigations:**
- `src/kira_mem_arena.c` eliminates this overhead on hot daemon paths: it carves 16-byte-aligned slots inside pre-allocated contiguous buffers, embeds 64-bit salted alloc/free magic tags and trailing guard canaries, and poisons freed slots with `0xDD`—achieving O(1) allocation, zero external fragmentation, and deterministic UAF/OOB detection with zero VMA churn.
- **Lazy Physical Reclaim Without VMA Teardown:** Even with Linux's Maple Tree and per-VMA locks, unmapping arenas during transient bursts still forces TLB shootdowns and page-table teardowns. Instead of `munmap`-ing idle arenas, KiraOS arenas should keep their virtual reservation and call `madvise(MADV_DONTNEED)` or `MADV_FREE` (the direct Linux counterpart to NT's `MEM_RESET`) to return physical pages lazily while leaving the VMA intact.

### Q8: What telemetry blind spots exist today in `kira-ai`'s `kira_mem` and `kira_limits` MCP tools compared to NT's commit-charge / working-set counters and Linux's PSI + cgroup v2 controls?

**Architectural Analysis:**
Inspecting `src/kira_ai.c` exposes two concrete observability gaps when diagnosing real-world memory pressure:

**KiraOS Edge Cases & Mitigations:**
- **`kira_mem` Reports Only Coarse Global RAM:** It reads `sysinfo()` and `/proc/meminfo` (`MemAvailable`), outputting `RAM used/total (avail, free)`, load average, and process count. It omits Linux's equivalent of NT's Commit Charge (`Committed_AS` vs. `CommitLimit` in `/proc/meminfo`), `zram` efficiency (`kira_zram.c`), major page-fault rates (`pgmajfault` in `/proc/vmstat`), and **PSI memory stalls** (`/proc/pressure/memory` `some`/`full` avg10). A host can show 20% `MemAvailable` while thrashing heavily on file-backed pages—completely invisible to `kira_mem`.
- **`kira_limits` Reports Only Legacy POSIX `rlimit`s:** It outputs `RLIMIT_NOFILE`, `RLIMIT_CORE`, `RLIMIT_NPROC`, and `RLIMIT_AS`. Because `RLIMIT_AS` penalizes sparse `PROT_NONE` reservations (Q1), real Linux memory governance lives in cgroup v2 (`memory.current`, `memory.high`, `memory.max`, `memory.swap.current`, `memory.events`) and `vm.max_map_count`. Surfacing these closes the gap with NT's commit and working-set diagnostics.

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

### Team 1 — Core Kernel / Security (`kira-init`, `kira_proc_maps.c`, `kira_zram.c`, `kira_mem_arena.c`)
1. **Enforce `PR_SET_MDWE` + Tiered `W^X` Auditing:** Enable `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)` at startup in all non-JIT KiraOS daemons, keep `kira_proc_maps.c` (`wx_clean`) as a CI security gate, and add a tiered classifier flagging `(deleted) + rwxp` mappings as critical across all tiers.
2. **Add `MADV_FREE` / `MADV_DONTNEED` Arena Reclaim & `MADV_DONTFORK`:** Extend `kira_mem_arena.c` with a `kira_arena_reclaim_pages()` hook for page-aligned idle regions (mirroring NT `MEM_RESET` without VMA teardown) and mark large daemon arenas `MADV_DONTFORK` to prevent CoW fault storms.
3. **Wire `kira_zram.c` Compression-Collapse & PSI Signals:** Surface `huge_pages` ratio (`>25%` warning) and `/proc/pressure/memory` (`some`/`full` avg10) inside `kira_zram.c` so `kira-init` triggers proactive pressure callbacks before the OOM-killer activates.

### Team 2 — Shell & Compositor (`kira-shell`, Wayland/Aluminium-OS Compositor)
4. **Cgroup v2 Working-Set Floor (`kira-ui.slice`):** Configure `kira-init` to isolate the compositor and desktop shell in `kira-ui.slice` with `memory.min` / `memory.low` protection floors and `oom_score_adj=-500`, replicating NT's working-set UI smoothness without kernel patches.
5. **Zero-`fork()` Spawn Hygiene:** Audit compositor and shell launchers so child processes spawn strictly via `posix_spawn()` (or a minimal helper daemon) rather than `fork()` from a GPU/framebuffer-heavy process.

### Team 3 — Native ABI / AAA Gaming / Wine-Proton / Android / PWA
6. **Gaming Sysctl & `RLIMIT_AS` Runtime Profile:** Ship a KiraOS gaming profile configuring `vm.max_map_count=1048576` (for `VirtualAlloc` VMA splitting), keeping `RLIMIT_AS=infinity` for Wine/Proton prefixes, and setting `memory.swap.max=0` (or `zram` writeback) on game/GPU-staging slices to avoid compressing high-entropy VRAM spill buffers.
7. **Dual-Mapped JIT Compliance:** Configure bundled PWA/WebView and Wine/Proton runtimes to prefer dual-mapped `memfd` (`RW` + `RX`) or explicit `mprotect(RW -> RX)` transitions over persistent `rwxp` mappings.

### Team 4 — KiraAI / Adversarial QA / Release (`kira_ai.c`, `kira_gguf.c`, `kira_kvcache.c`, `kira_paged_kv_quant.c`)
8. **Upgrade `kira_mem` & `kira_limits` MCP v2 Telemetry:** Enrich `kira_mem` with `Committed_AS / CommitLimit`, PSI `some`/`full` memory stalls, `pgmajfault`, and `kira_zram` compression ratio + `huge_pages`; enrich `kira_limits` with `vm.max_map_count` and active cgroup v2 `memory.high` / `memory.max` counters.
9. **Memory-Pressure-Aware LLM Orchestration:** Bind `kira_zram.c` pressure tiers to `kira_kvcache.c` and `kira_paged_kv_quant.c`—auto-switching KV blocks to FP8 E4M3FN / INT8 at `MODERATE` pressure, evicting idle LRU prefix blocks, applying `MADV_SEQUENTIAL`/`MADV_WILLNEED` selectively on `mmap`-backed GGUF weights, and enforcing pre-load admission checks via `kira_models.c` so KiraAI never thrashes the page cache.
