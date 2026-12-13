# Study 126: 2.4 GB Local Archive + Live Cross-OS 10-Agent Research — Part B (Crypto/TLS Sealing, Zero-Copy Media Graph, Cross-ABI Marshaling, Network Policy & Filesystem Repair)

- **Date:** 2026-12-13
- **Target:** KiraOS `v0.1.0-alpha` (1-Year Flagship + Lifelong Cross-OS Evolution)
- **Local Archives Inspected (Clean-Room Python `zipfile`):** `nt5src-master.zip`, `win2k-master.zip`, `MS-DOS-main.zip`
- **Live Cross-OS Benchmarks:** macOS/iOS (Keychain/Network.framework/CoreMedia/XPC/NEFilter/`fsck_apfs`), Linux 6.12+/7.0 (Keyrings/PipeWire/D-Bus/`nftables`/`e2fsck`), Android 16 (Keystore/MediaCodec/Binder/VpnService/`fsck.f2fs`)

## Executive Scoreboard (Part B: R6–R10)

| Agent | Subsystem Studied | Layer-3 KiraOS Invention | In-Place Merge Target | Score | Verdict |
| --- | --- | --- | --- | --- | --- |
| **R6** | DPAPI / CryptoAPI & Schannel Cache (`dpapisvc`, `schannel`) | `Kira-SecretSeal-TLS` | `src/pkg/kira_tls13_ks.c`, `src/pkg/kira_keyseal.c` | **87 / 100** | `BUILD_NEXT` |
| **R7** | Kernel Streaming & DirectShow Graph (`ksfilter`, `dshow`) | `Kira-MediaGraph-ZeroCopy` | `src/compositor/kira_pipewire.c`, `src/compositor/kira_media.c` | **84 / 100** | `BUILD_NEXT` |
| **R8** | COM/DCOM Apartments & OBJREF (`ole32/com/dcomrem`) | `Kira-CrossABI-Marshal` | `src/common/kira_ipc.c` | **84 / 100** | `BUILD_NEXT` |
| **R9** | Windows IPsec Filter & Winsock2 LSP (`ipsec`, `ws2_32`) | `Kira-NetPolicy-Filter` | `src/runtime/core/kira_fw.c`, `src/init/kira_nftables.c` | **88 / 100** | `BUILD_NOW` |
| **R10** | MS-DOS v4.0 CHKDSK/FORMAT & NT `ufat`/`untfs` | `Kira-FS-RepairCheck` | `src/common/kira_fs_atomic.c`, `src/init/kira_doctor.c` | **84 / 100** | `BUILD_NEXT` |

**Part B Mean Score:** **85.40 / 100** | **10-Agent Combined Mean:** **86.30 / 100** (`0 B` `.bss` across all 10 designs).



<!-- BEGIN R6 -->
# R6: Windows DPAPI / Schannel Session Cache vs. Apple Keychain / Network.framework TLS 1.3, Linux Keyrings & Android Keystore

## 1. Local Archive Primary Source Findings (`nt5src-master.zip`)
Clean-room inspection of `nt5src-master.zip`:
- `Source/XPSP1/NT/ds/security/cryptoapi/secstor/dpapisvc/crypt32p.cpp` (1,410 lines): `SPCryptProtect()` / `SPCryptUnprotect()` derive per-blob keys from a 64-byte user `MasterKey` protected by password/SID hashes. Uses `ZeroMemory` (10 occurrences) with **zero** `SecureZeroMemory` calls, exposing plaintext key material to compiler dead-store elimination.
- `Source/XPSP1/NT/ds/security/cryptoapi/secstor/dpapisvc/capiprim.cpp` (703 lines): `FMyPrimitiveCryptHMAC()` / `GetSaltForExportControl()` rely on legacy `CALG_3DES` + `CALG_SHA` (SHA-1) and historical export-control salt truncation.
- `Source/XPSP1/NT/ds/security/protocols/schannel/spbase/cache.c` (1,807 lines): Global TLS/SSL session cache (`SPInitSessionCache`, `CacheExpireElements`, `CacheCleanupHandler`) synchronized via `CriticalSection` with `Lifespan`-based expiry, but only a single `ZeroMemory` call across 1,807 lines—leaving evicted master secrets resident in freed heap slabs and lacking single-use resumption anti-replay.
- `Source/XPSP1/NT/ds/security/protocols/schannel/spbase/tls1key.c` (549 lines): Legacy TLS 1.0 MD5/SHA-1 split PRF (`MyPrimitiveMD5` + `MyPrimitiveSHA`).

## 2. Live Cross-OS Architecture Comparison
- **macOS 26 / iOS 26**: Keychain Data Protection separates hardware UID keys and passcode-wrapped class keys (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, non-migratory) in the Secure Enclave; `Network.framework` enforces TLS 1.2+ (blocking TLS 1.0/1.1 even with ATS exceptions) and enables TLS 1.3 with hybrid post-quantum `X25519MLKEM768` by default.
- **Linux 6.12+/7.0**: Kernel Keyrings (`keyctl`) separate encrypted userspace keyblobs from kernel-only plaintext (`Trusted Keys` sealed to TPM 2.0 SRK + PCR policy digest, `migratable=0`).
- **Android 16**: `AndroidKeyStore` delegates cryptographic operations over Binder to `keystore2` -> `KeyMint` HAL -> TEE/StrongBox so raw key bytes never enter application memory.

## 3. KiraOS Gap Audit (`src/pkg/kira_keyseal.c`, `src/pkg/kira_tls13_ks.c`)
- `src/pkg/kira_keyseal.c` (1,068 LOC, `0 B` `.bss`) and `src/pkg/kira_tls13_ks.c` (516 LOC, `0 B` `.bss`) already enforce constant-time comparison, compiler-barrier volatile `memzero`, and RFC 8446 HKDF-SHA256 key schedules.
- **Gap**: `kira_tls13_ks.c` has no sealed resumption-ticket / PSK cache with single-use anti-replay, monotonic expiry, or `kira_keyseal` protection-class binding (equivalent to Apple `AfterFirstUnlockThisDeviceOnly` / Linux TPM PCR binding).

## 4. Adversarial Self-Q&A
1. **Q: Why not reuse a static TLS 1.3 session ticket across multiple 0-RTT resumptions?**
   **A:** Ticket reuse enables cross-connection tracking and 0-RTT replay attacks; every cached PSK entry must be marked `consumed` atomically on first resumption and zeroized immediately.
2. **Q: How do we prevent evicted session keys from lingering in userspace memory like NT Schannel `cache.c`?**
   **A:** Store all cache slots in caller-provided fixed-size structs (`0 B` `.bss`, zero heap) and scrub every evicted/expired slot through `kira_tls13_memzero()` with a compiler memory barrier before slot reuse.
3. **Q: How do we unify Windows DPAPI, Apple Keychain classes, and Linux TPM keyrings without bloating `kira-pkg`?**
   **A:** Define a 3-tier protection class enum (`DEVICE_SEALED`, `AFTER_FIRST_UNLOCK`, `EPHEMERAL_SESSION`) enforced directly inside `kira_keyseal.c` and referenced by `kira_tls13_ks.c` via a 16-slot caller-owned ticket ring.

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-SecretSeal-TLS`
- **Merge Target**: In-place extension of `src/pkg/kira_tls13_ks.c` + `src/pkg/kira_keyseal.c` (`0 B` `.bss`, zero heap, zero wave-number jargon).
- **Design**: Fixed 16-slot caller-owned `kira_tls13_ticket_cache_t` with SHA-256 origin-bound lookup keys, monotonic `expires_ns` + `max_uses=1` anti-replay bit, sealed at rest via `kira_keyseal` protection classes, and guaranteed barrier-enforced zeroization on eviction/lock.

## 6. Peer-Reward Score & Verdict
- **Score**: **87 / 100** | **Verdict**: **`BUILD_NEXT`** (high cross-OS security leverage for `kira-pkg` OTA/TLS and Darwin/Win32 credential bridges; does not block current alpha boot).
<!-- END R6 -->


<!-- BEGIN R7 -->
# KiraOS Cross-OS Media Pipeline Research Study (R7)

**Scope:** Clean-room architectural analysis of Windows Kernel Streaming (`ks`) / DirectShow (`dshow`), live cross-OS comparison against Apple CoreMedia/AVFoundation/VideoToolbox, Linux PipeWire/V4L2/VA-API, and Android MediaCodec, audit of KiraOS `kira_media.c` and `kira_pipewire.c`, adversarial self-Q&A, and Layer-3 design of **`Kira-MediaGraph-ZeroCopy`**.  
**Clean-Room Compliance:** All archive findings were extracted directly via Python `zipfile` inspection of architectural mechanisms, data flows, lock hierarchies, and failure modes. Zero proprietary source code is reproduced.

---

## 1. Archive Inspection: Windows Kernel Streaming (`ks`) & DirectShow (`dshow`)

### 1.1 Exact Archive Paths Inspected
Archive directory: `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/`
- **`win2k-master.zip`**: 27,454 total entries; **0** files under `drivers/ksfilter/` or `multimedia/dshow/`.
- **`nt5src-master.zip`**: 302,535 total entries; **343** files under `drivers/ksfilter/` (40 C/C++/H core files under `drivers/ksfilter/ks/`) and **5,601** files under `multimedia/dshow/`.

Exact primary files inspected inside `nt5src-master.zip`:
1. `nt5src-master/Source/XPSP1/NT/drivers/ksfilter/ks/alloc.c` (1,563 lines) — Default kernel allocator, pool allocation, and `KSALLOCATOR_FRAMING_EX` validation.
2. `nt5src-master/Source/XPSP1/NT/drivers/ksfilter/ks/clock.c` (2,827 lines) — Kernel default clock, correlated presentation/physical time queries, and interval/position event marks.
3. `nt5src-master/Source/XPSP1/NT/drivers/ksfilter/ks/connect.c` (1,760 lines) — Pin connection validation and format/data-range intersection.
4. `nt5src-master/Source/XPSP1/NT/drivers/ksfilter/ks/shpin.cpp` (7,611 lines) — AVStream `CKsPin` object, per-pin mutex, bypass rights, and framing/state dispatch.
5. `nt5src-master/Source/XPSP1/NT/drivers/ksfilter/ks/shpipe.cpp` (2,241 lines) — AVStream `CKsPipeSection` circuit configuration, master-pin ownership, and state-change distribution.
6. `nt5src-master/Source/XPSP1/NT/drivers/ksfilter/ks/shqueue.cpp` (7,180 lines) — AVStream `CKsQueue` stream pointers, leading/trailing edge locking, IRP framing, and cancellation/flush paths.
7. `nt5src-master/Source/XPSP1/NT/multimedia/dshow/filters/core/filgraph/filgraph/filgraph.cpp` (6,433 lines) — `CFilterGraph` filter registration, `ConnectDirect`, `UpstreamOrder`, `SetDefaultSyncSource`, and `Stop`/`Pause`/`Run` state orchestration.
8. `nt5src-master/Source/XPSP1/NT/multimedia/dshow/filters/core/control/fgctl.cpp` (4,043 lines) — `CFGControl` async state control (`CueThenRun`, `CueThenStop`), `EC_COMPLETE`/`EC_STARVATION` handling, starvation recue (`WorkerRecue`), and documented lock-ordering hazards.
9. `nt5src-master/Source/XPSP1/NT/multimedia/dshow/filters.ks/ksproxy/ksalloc.cpp` (plus `ksproxy.cpp`, `ksinpin.cpp`, `ksoutpin.cpp`) — User-mode DirectShow `IMemAllocator` / `IPin` bridge (`CKsAllocator`) to kernel-mode KS allocators and pins.

### 1.2 Pin Negotiation & Circuit Configuration
- **DirectShow (`filgraph.cpp`)**: `CFilterGraph::ConnectDirect` connects an output pin to an input pin using an explicit or enumerated media type, rejecting circular topologies via `UpstreamOrder()` (`VFW_E_CIRCULAR_GRAPH`). Intelligent connect inserts intermediate transform filters if direct negotiation fails. Dynamic reconnections are largely deferred until `State_Stopped` via a deferred-connection list (`AttemptDeferredConnections()` on `Stopped -> Paused`).
- **AVStream / Kernel Streaming (`connect.c`, `shpin.cpp`, `shpipe.cpp`)**: Pins expose data-range descriptors intersected during connection. Connected pins across filters form a kernel **pipe section** (`CKsPipeSection`). `CKsPipeSection::ConfigureCompleteCircuit()` walks the transport topology (sink pin, requestor, splitter branches) using an explicit activation stack to determine whether a circuit is complete (`IsCircuitComplete`), bind process pins, and designate a single **master pin** (`m_MasterPin`) and **requestor** that owns state distribution and frame circulation.
- **User/Kernel Bridge (`ksproxy/ksalloc.cpp`)**: `CKsAllocator` subclasses DirectShow's `CMemAllocator` and toggles between user-mode and kernel-mode (`KsAllocatorMode_Kernel`) handles so kernel-to-kernel pins can bypass user-mode copies when framing requirements intersect.

### 1.3 Allocator Framing & Buffer Circulation
- **Framing Negotiation (`alloc.c`, `shpipe.cpp`)**: Pins advertise `KSALLOCATOR_FRAMING` / `KSALLOCATOR_FRAMING_EX` (buffer count, frame size, alignment mask, pool type, physical/memory range, and flags such as `KSALLOCATOR_FLAG_PARTIAL_READ_SUPPORT` and `OutputCompression` ratios). `KsValidateAllocatorFramingEx()` verifies buffer size, partial-read flags, and compression ratio invariants before committing a framing contract.
- **Pool Allocation (`alloc.c`)**: `DefAllocatorAlloc()` allocates from paged or non-paged kernel pools (callable at `DISPATCH_LEVEL` when non-paged) with over-allocation padding to satisfy arbitrary alignment masks, guarded by separate `EventLock` and `WaiterLock` spinlocks.
- **Stream Pointers & Zero-Copy Circulation (`shqueue.cpp`)**: `CKsQueue` wraps incoming/outgoing IRPs in frame headers (`KSPIRP_FRAMING`) and exposes leading-edge, trailing-edge, and cloned **stream pointers** (`LockStreamPointer` / `UnlockStreamPointer` / `CloneStreamPointer`). Locking a stream pointer pins the underlying frame and attaches a cancel routine so DMA hardware can scatter-gather directly without copying—falling back to `FrameToFrameCopy` only when framing or bypass rights fail to intersect.

### 1.4 Clock Synchronization
- **DirectShow (`filgraph.cpp`)**: `CFilterGraph::SetDefaultSyncSource()` enforces a strict priority heuristic (only modifiable when not `State_Running`):
  1. First connected `IAMPushSource` filter exposing an `IReferenceClock` (live hardware source).
  2. If no live push source exists, first connected filter implementing `IReferenceClock` (typically the audio hardware renderer, so video slaves to the audio DAC).
  3. Fallback to an unconnected clock provider or the system clock.
  - On `Pause()` from `Stopped`, `mFG_tPausedAt` and `mFG_tBase` anchor stream time 0. On `Run(0)`, `mFG_tBase` advances by `(tNow - mFG_tPausedAt)` plus hard-coded warm-up slacks (100 ms from `Stopped`, plus another 100 ms even from `Paused`) so downstream renderers can arm before the first presentation timestamp.
- **Kernel Streaming (`clock.c`)**: Kernel clocks separate **Presentation Time** (stream timeline, pauses/stops with `KSSTATE`) from **Physical Time** (monotonic hardware/system counter) via `KSPROPERTY_CLOCK_CORRELATEDTIME` and `KSPROPERTY_CLOCK_CORRELATEDPHYSICALTIME`. `QueryExternalTimeSynchronized()` uses an atomic `ExternalTimeReferenceCount` plus a `FreeEvent` gate so lock-free fast-path readers can sample correlated `(PresentationTime, PhysicalTime)` pairs without racing against `KsFreeDefaultClock()`. Timers fire via `KSEVENT_CLOCK_POSITION_MARK` and `KSEVENT_CLOCK_INTERVAL_MARK`.

### 1.5 Documented Failure Modes
1. **A/V Drift**:
   - In DirectShow, live push sources without a hardware clock fall back to the system clock, causing unbounded drift against the audio DAC unless the audio renderer implements rate-matching/resampling. Hard-coded 100 ms `Run()` warm-up offsets add fixed latency and break tight live-capture lip-sync.
   - `filgraph.cpp` explicitly notes (L2787–L2790) that selecting the *first* `IReferenceClock` filter rather than ranking all clocks by priority causes suboptimal master-clock selection in multi-clock graphs.
2. **Buffer Starvation & Pipeline Stalls**:
   - In `fgctl.cpp` (`EC_STARVATION`, `WorkerRecue()` L2789–L2816), buffer underrun triggers a full-graph asynchronous `Pause()` followed by `DeferCued(AWM_RECUE, State_Running)` to re-buffer—freezing all streams (audio + video) simultaneously.
   - In `shqueue.cpp`, un-released cloned stream pointers or un-completed IRPs stall the `CKsQueue` circuit; cancellation requires an asynchronous passive-level flush worker (`PassiveFlush`) to avoid `DISPATCH_LEVEL` deadlocks.
3. **Graph-State Deadlocks (Lock-Order Inversions)**:
   - `fgctl.cpp` documents three classic lock-inversion traps:
     - **Resource Manager vs. Graph Lock (L1439–L1449)**: `GetState()` must bypass `GetFilterGraphCritSec()` when called with sentinel `0x80000000` by the Resource Manager to avoid AB–BA deadlock.
     - **Filter Lock vs. Graph Lock (L2007–L2011)**: Calling `IsRenderer()` (which calls `IEnumPins::Next()`, acquiring a filter's internal lock) during `EC_COMPLETE` handling while holding the graph lock deadlocks against streaming threads holding the filter lock and waiting on the graph/allocator.
     - **Graph Lock vs. Event Store Lock (L2172–L2178)**: `GetFilterGraphCritSec()` must strictly precede `LockEventStore()`, or concurrent `EC_COMPLETE` delivery deadlocks.
   - In `shpipe.cpp` (`SetDeviceState`, L1717–L1765), non-master pins have their state transitions silently ignored, and if a circuit is incomplete (`!m_ConfigurationSet`) or a downstream filter stalls during `DistributeDeviceStateChange()`, emergency teardown requires a null-pin catastrophic shutdown (`m_EmergencyShutdown = TRUE`).

---

## 2. Live Cross-OS Comparison

| Dimension | Windows KS / DirectShow (Archive) | Apple CoreMedia / AVFoundation / VideoToolbox | Linux PipeWire / V4L2 / VA-API | Android MediaCodec / Surface / AudioTrack |
| :--- | :--- | :--- | :--- | :--- |
| **Graph & Negotiation Model** | `CFilterGraph` + `IPin::Connect` + `CKsPipeSection` circuit config; topology edits mostly require `State_Stopped` | Pull/push sample pipelines built on `CMSampleBuffer` + immutable `CMFormatDescription` + `CMBufferQueue` triggers | Dynamic DAG of nodes/ports/links; SPA-POD (`SpaChoice`) capability & format negotiation before buffer allocation; `Capabilities`/`PeerCapabilities` handshake | Component-centric async FSM (`Configured -> Executing/Running -> EOS`) wired via `MediaFormat` + `Surface` producer/consumer endpoints |
| **Zero-Copy Buffer Primitive** | `IMemAllocator` / `CKsAllocator` + `KSALLOCATOR_FRAMING_EX` + `CKsQueue` pinned IRP stream pointers | `CVPixelBuffer` backed by kernel-shared `IOSurface` (GPU/VPU/display shared without CPU copy) & `CMBlockBuffer` for compressed bitstreams | `spa_buffer` carrying `DMA-BUF` FDs + DRM format modifiers + explicit sync objects; V4L2 `DMABUF` + VA-API `DRM_PRIME_2` (`vaExportSurfaceHandle`) | `AHardwareBuffer` / `GraphicBuffer` allocated in gralloc, circulated through `Surface` / `BufferQueue` with explicit sync fences |
| **Clock & A/V Sync** | `IReferenceClock` (1st connected filter or system clock) + KS `CorrelatedTime` / `PhysicalTime`; 100 ms `Run()` warm-up slack | `CMClock` (monotonic `mach_absolute_time` or `CMAudioClock`) + `CMTimebase` (controllable rate/anchor) + rational `CMTime` (`value/timescale`); `GetRelativeRateAndAnchorTime` | Driver-node `spa_io_clock` (monotonic clock + DLL drift compensation translating DAC/PHC hardware clock to monotonic `nsec`, `rate`, `position`, `quantum`) | `MediaSync` / `AudioTrack` hardware timestamp anchoring; presentation timestamp (`releaseOutputBuffer(index, renderTimestampNs)`) aligned to display VSync |
| **Scheduling & Deadlock Prevention** | Multi-lock (`GraphCritSec`, Filter lock, EventStore lock, Stream lock); synchronous `Pause()`/`Stop()` traversal prone to AB–BA deadlocks | Lock-free / dispatch-queue `CMBufferQueue` with readiness callbacks; decoupled `CMTimebase` avoids graph-wide pause locks | Lock-free RT activation records (`required`/`pending` atomic counters + `eventfd` / PI-mutex wakeups); driver node triggers cycle & marks `xrun` on late nodes | Fully asynchronous callback mode (`onInputBufferAvailable` / `onOutputBufferAvailable`); bounded `BufferQueue` slot count prevents unbounded blocking |
| **Primary Failure Modes** | AB–BA lock deadlocks, `EC_STARVATION` full-graph pause/recue stalls, first-clock-wins drift | `CVPixelBufferPool` exhaustion if downstream holds `CMSampleBuffer` refs too long; mismatched `CMTimebase` rate transitions | Single-BO vs multi-BO NV12/modifier mismatch causing silent fallback to CPU copy (`vaapi-copy`); missed quantum causing audio `xrun` | Decoder DPB / `BufferQueue` starvation if consumer fails to release `Image`/`Surface` buffers; non-monotonic PTS jumps |

---

## 3. Audit of Existing KiraOS Media & PipeWire Subsystems

Inspected files in `/working_dir/c_a9eac48f2cc02d52/kiraos-os/`:
- `src/compositor/kira_media.c` (628 lines) & `include/kira_media.h` (185 lines)
- `src/compositor/kira_pipewire.c` (1,278 lines) & `include/kira_pipewire.h` (376 lines)
- Neighboring zero-copy primitives confirmed in `src/compositor/`: `kira_dmabuf.c` (12,060 B), `kira_syncobj.c` (6,422 B), `kira_wayland_dmabuf.c` (25,096 B), `kira_wayland_screencopy.c` (23,409 B).

### 3.1 Current Strengths
1. **Strict `0 B` `.bss` Discipline**: Neither `kira_media.c` nor `kira_pipewire.c` declares any mutable file-scope globals or static buffers. All state lives in caller-owned `kira_media_player_t` and `kira_pw_graph_t` structs (`k_genres[]` in `kira_media.c` is `static const` in `.rodata`).
2. **Clean Pure-C11 Foundations**:
   - `kira_media.c` provides an overflow-safe playback FSM (`STOPPED` / `PLAYING` / `PAUSED`), clamped absolute/relative seeking (handling `INT64_MIN`), 64-track playlist management, repeat policies, and an ID3v1/1.1 parser.
   - `kira_pipewire.c` provides an endian-safe, 8-byte aligned SPA-POD binary builder/parser/object-iterator, a 64-node / 128-link audio DAG with DFS cycle prevention (`kira_pw_graph_would_create_cycle`), deterministic Kahn topological sort (`kira_pw_graph_topo_sort`), hot-plug Bluetooth/USB-C sink/source failover with virtual null-sink fallback, and quantum clamping (`[64, 1024]`).

### 3.2 Critical Architectural Gaps
1. **Audio-Only Graph**: `kira_pw_node_type_t` only defines `AUDIO_SINK`, `AUDIO_SOURCE`, `STREAM_OUTPUT`, and `STREAM_INPUT`. There is no video source/decoder/compositor-sink node representation, no port-level framing negotiation, and no pixel format / DRM modifier / plane layout negotiation.
2. **No Buffer Allocator or Zero-Copy Transport**: Links (`kira_pw_link_t`) only record `{id, src_node, dst_node, active}`. There is no buffer pool, no DMA-BUF FD / `kira_dmabuf` handle binding, and no `kira_syncobj` explicit timeline fence attachment.
3. **No Correlated Clock / Drift Compensation**: `kira_media_advance(player, delta_ms)` blindly trusts caller-supplied integer milliseconds. `kira_pw_graph_t` has no driver-node clock, no rational `num/denom` timebase, and no DLL drift estimator between audio DAC, video VSync, and monotonic host time.
4. **No RT-Safe Activation or Starvation Accounting**: There is no generational/epoch state machine separating control-plane topology edits from real-time cycle execution, and no `xrun` / buffer-starvation counter or drop/hold policy.
5. **Hygiene Note**: `kira_pipewire.c:1245` and `kira_pipewire.h:344` still contain a legacy wave-tag comment (`RFC-W23-T2 Y6`), which should be removed during the in-place merge to satisfy KiraOS's zero wave-jargon charter.

---

## 4. Adversarial 3-Question Self-Q&A

### Q1: Why not port DirectShow's `CFilterGraph` lock + reverse-order synchronous `Pause()`/`Stop()` or AVStream's `CKsPipeSection` master-pin model?
**Answer:** DirectShow's synchronous graph-lock traversal is the root cause of all three lock-inversion deadlocks documented in `fgctl.cpp` (L1439, L2007, L2172): when the control thread holds the graph lock and synchronously calls into filters while a streaming thread holds a filter/allocator lock and signals `EC_COMPLETE` or queries state, AB–BA deadlock is structurally unavoidable. Similarly, AVStream's single-master-pin circuit requires tearing down or emergency-stopping the entire pipe on partial disconnect. **Resolution:** Adopt PipeWire's split control-plane / RT-plane model: topology edits and format negotiation mutate a staging plan under a single control lock, compile a flat topological schedule + atomic `required`/`pending` activation table, and publish it via a single atomic epoch swap—so the RT media cycle never takes a control lock and never deadlocks.

### Q2: How do we prevent A/V drift and buffer starvation across mismatched hardware clocks (audio DAC, display VSync, camera/video decoder) without heap allocation or floating-point drift?
**Answer:** Integer-millisecond clocks (like current `kira_media.c`) accumulate rounding error on 44.1 kHz audio and 23.976/59.94 fps video, while DirectShow's "first clock wins" heuristic drifts on live sources. **Resolution:** Use a CoreMedia-inspired rational 64-bit timestamp (`int64_t value; uint32_t timescale;`) paired with a PipeWire/KS-inspired **Correlated Driver Clock** (`host_monotonic_ns`, `hw_sample_pos`, fixed-point Q32.32 `rate_corr` updated by a 2nd-order Delay-Locked Loop). For starvation, never pause the entire graph (`EC_STARVATION` recue); instead enforce a bounded per-link ring of pre-negotiated zero-copy slots (`KIRA_MG_MAX_SLOTS = 8`) with explicit per-port underrun policy (`HOLD_LAST_FRAME` for video, `SILENCE_RAMP` for audio) and monotonic `xrun_count` telemetry.

### Q3: Should `Kira-MediaGraph-ZeroCopy` be a brand-new daemon/module, or merged in-place into `kira_pipewire.c` and `kira_media.c` with `0 B` `.bss`?
**Answer:** **Merge in-place.** KiraOS already has `kira_pipewire.c` (SPA-POD + DAG + topo sort + hot-plug), `kira_media.c` (playback FSM), `kira_dmabuf.c` (DMA-BUF descriptors), and `kira_syncobj.c` (explicit timeline fences). Creating a parallel media graph would duplicate DAG/cycle/topo logic and fragment audio vs. video routing. Merging `Kira-MediaGraph-ZeroCopy` directly into `src/compositor/kira_pipewire.c` + `include/kira_pipewire.h` (and binding `kira_media_player_t` to the rational correlated timebase in `src/compositor/kira_media.c`) keeps `0 B` `.bss`, zero dynamic allocations in the RT path, and unifies audio, video decode, camera, and Wayland screencopy into one graph.

---

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-MediaGraph-ZeroCopy`

### 5.1 In-Place Merge Target & Constraints
- **Primary Merge Target:** `src/compositor/kira_pipewire.c` + `include/kira_pipewire.h` (extending `kira_pw_graph_t` and SPA-POD codec; stripping the legacy wave-tag comment at lines 1245 / 344).
- **Secondary Binding:** `src/compositor/kira_media.c` + `include/kira_media.h` (optional `kira_media_sync_clock()` binding to the rational correlated timebase).
- **Zero-Copy Dependencies (Existing In-Tree):** `kira_dmabuf.h` (buffer FD + plane strides/offsets + DRM modifier) and `kira_syncobj.h` (explicit acquire/release timeline sync points).
- **Memory & Style Contract:** **`0 B` `.bss`** (all state caller-allocated inside `kira_pw_graph_t` / `kira_mg_pool_t`), pure C11, zero heap allocation on the RT path, zero wave-number jargon.

### 5.2 Core Clean-Room Data Structures (Blueprint)
1. **Unified Node & Port Framing Contract (`kira_mg_framing_t`)**:
   - Extends `kira_pw_node_type_t` with `KIRA_PW_NODE_VIDEO_SOURCE`, `KIRA_PW_NODE_VIDEO_DECODER`, `KIRA_PW_NODE_VIDEO_ENCODER`, and `KIRA_PW_NODE_COMPOSITOR_SINK`.
   - Each link negotiates a single immutable `kira_mg_framing_t` via SPA-POD intersection before activation:
     - `mem_type`: `KIRA_MG_MEM_DMABUF` (preferred) | `KIRA_MG_MEM_SHM` (explicit fallback; never silent).
     - `fourcc` + `drm_modifier` (e.g., `NV12` / `XRGB8888` + linear/tiled modifier) + `plane_count` (`1..4`) + `align_bytes` (power-of-two) + `min_slots` / `max_slots` (`<= 8`).
     - `explicit_sync`: `bool` (both endpoints support `kira_syncobj` acquire/release timeline values).
2. **Zero-Copy Buffer Slot & Explicit Fence Ring (`kira_mg_slot_t`, `kira_mg_ring_t`)**:
   - Fixed-size 8-slot lock-free SPSC ring per active link (stored inline in caller-owned `kira_mg_pool_t`, `0 B` `.bss`).
   - Each `kira_mg_slot_t` carries: `dmabuf_handle`, `plane_offset[4]`, `plane_stride[4]`, `acquire_timeline_val`, `release_timeline_val`, `pts` (rational `int64_t num / uint32_t denom`), `flags` (`KEYFRAME`, `DISCONT`, `EOS`), and `refcount` (for 1:N fan-out without copying, eliminating `CKsQueue::FrameToFrameCopy` when downstream consumers are read-only).
   - **Starvation Guard**: If a consumer's ring is empty at cycle deadline, it increments `xrun_count` and applies its port policy (`HOLD_LAST_FRAME` or `SILENCE_RAMP`) without stalling the graph or triggering a DirectShow-style global pause/recue.
3. **Correlated Rational Clock & DLL Drift Compensator (`kira_mg_clock_t`)**:
   - Single highest-priority **driver node** (ranked deterministically: Hardware Audio DAC > Live Capture PHC > Display VSync > Monotonic Host Clock) updates `kira_mg_clock_t` at each cycle start:
     - `host_ns` (monotonic system time), `media_num` / `media_denom` (exact rational timebase), `quantum_frames`, and `rate_q32` (Q32.32 fixed-point DLL rate ratio, clamped to `±500 ppm` to prevent audible pitch jumps or VSync oscillation).
   - Followers compute exact presentation deadlines via integer multiply-shift (`(delta_ns * rate_q32) >> 32`), achieving zero cumulative drift across 44.1 kHz / 48 kHz audio and 23.976 / 60 / 120 Hz video.
4. **Deadlock-Free Two-Phase State & Activation FSM**:
   - **Control Plane**: Mutations (`add_node`, `add_link`, `negotiate_framing`, `set_state`) run under one control mutex, validate acyclicity (`kira_pw_graph_would_create_cycle`), compute topological order (`kira_pw_graph_topo_sort`), build a flat `kira_mg_schedule_t` with per-node `required_deps`, and atomically publish `schedule_epoch++`.
   - **RT Execution Plane**: Driver ticks read the current `schedule_epoch`, reset `pending_deps = required_deps`, and dispatch ready nodes (decrementing downstream `pending_deps` atomically). Nodes never acquire the control mutex; teardown drains in-flight slots via a single epoch barrier (`epoch_ack == schedule_epoch`) before freeing DMA-BUF handles.

### 5.3 Failure-Mode Mitigation Matrix
| Legacy Failure Mode | Root Cause in Windows KS/DirectShow | `Kira-MediaGraph-ZeroCopy` Prevention |
| :--- | :--- | :--- |
| **Graph-State Deadlock** | AB–BA lock inversion between `GraphCritSec`, Filter lock, and EventStore lock during synchronous `Pause`/`Stop` | Lock-free RT activation with atomic `schedule_epoch` swap; RT thread never touches control lock |
| **Buffer Starvation Freeze** | `EC_STARVATION` triggers `WorkerRecue()` global `Pause()` + async re-cue | Bounded 8-slot lock-free ring + per-port `HOLD_LAST_FRAME`/`SILENCE_RAMP` + `xrun_count` |
| **A/V Drift** | First-clock-wins heuristic + 100 ms `Run()` slack + integer ms truncation | Deterministic driver-clock ranking + rational `num/denom` timebase + Q32.32 fixed-point DLL |
| **Hidden CPU Copies** | Unmatched `KSALLOCATOR_FRAMING_EX` falls back to `FrameToFrameCopy` or user-mode `IMemAllocator` | Explicit SPA-POD `DMA-BUF` + DRM modifier + `kira_syncobj` fence negotiation; copy fallback requires explicit flag |

---

## 6. Peer-Reward Score & Engineering Verdict

- **Honest Peer-Reward Score:** **84 / 100**
  - *Strengths (+):* Directly grounded in 9 primary `nt5src-master.zip` source files, current cross-OS zero-copy architectures, and KiraOS's actual `kira_pipewire.c` / `kira_media.c` / `kira_dmabuf.c` / `kira_syncobj.c` code; resolves real deadlock, drift, and copy-fallback traps with `0 B` `.bss` and clean in-place mergeability.
  - *Limitations (−16):* Hardware video decode/camera drivers (VA-API/V4L2 equivalents) and live compositor-to-media frame presentation loops are not yet wired in KiraOS v0.1.0-alpha, so real-world DMA-BUF modifier negotiation and DLL tuning can only be unit/fuzz-tested in software until a hardware codec or screencopy producer exercises it end-to-end.
- **Verdict:** **`BUILD_NEXT`**
  - *Rationale:* Do not block immediate v0.1.0-alpha kernel/shell stabilization (`BUILD_NOW` is unnecessary while no live hardware video decoder is attached), but schedule this in-place merge into `src/compositor/kira_pipewire.c` and `src/compositor/kira_media.c` as the very next compositor multimedia milestone so Wayland screencopy, camera capture, and hardware video playback inherit zero-copy framing, explicit sync, and deadlock-free scheduling from day one.
<!-- END R7 -->


<!-- BEGIN R8 -->
# KiraOS Cross-OS IPC & Object Marshaling Study (R8)

**Target:** KiraOS `v0.1.0-alpha`  
**Archives Inspected:** `/working_dir/c_a9eac48f2cc02d52/gold_research/extracted/nt5src-master.zip` (94 `dcomrem` files), `win2k-master.zip` (0 `dcomrem` files; verified only shell `dcomp.*` and `oleauto` stubs present)  
**KiraOS Sources Inspected:** `src/init/kira_dbus_bridge.c` (1,104 LOC), `include/kira_dbus_bridge.h` (181 LOC), `src/runtime/apple/kira_mach_bridge.c` (915 LOC), `include/kira_mach_bridge.h` (136 LOC), `include/kira_ipc.h` (75 LOC), `include/kira_binder.h` (177 LOC)  
**Clean-Room Compliance:** Architectural mechanisms, data flows, state transitions, and failure modes extracted directly via Python `zipfile` inspection. Zero proprietary source code copied.

---

## 1. Windows NT5 COM/DCOM Clean-Room Architectural Analysis

All primary references below were verified in `nt5src-master.zip` under `nt5src-master/Source/XPSP1/NT/com/ole32/com/dcomrem/`.

### 1.1 Exact Archive Inventory (Primary Inspected Paths)

| Subsystem | Exact Zip Paths (`nt5src-master/Source/XPSP1/NT/com/ole32/com/dcomrem/...`) | Architectural Role |
|---|---|---|
| Apartment Lifecycle | `aprtmnt.hxx`, `aprtmnt.cxx` | `CComApartment` state, pre-registered OID pool (`GetPreRegMOID`, `FreePreRegMOID`), `OXIDEntry` binding, `CanRundownOIDs` |
| STA Call Control & Modal Loop | `callctrl.hxx`, `callctrl.cxx` | `CAptCallCtrl`, `CCliModalLoop`, `OleModalLoopBlockFn`, `BlockFn`, `MsgWaitForMultipleObjectsEx`, `PeekRPCAndDDEMessage`, `IMessageFilter` reentrancy classification |
| STA Thread Switching | `chancont.hxx`, `chancont.cxx` | `GetToSTA`, `SwitchSTA`, `TransmitCall`, hidden-window `PostMessage` dispatch (`WM_OLE_ORPC_POST`, `WM_OLE_ORPC_SEND`, `WM_OLE_ORPC_DONE`, `WM_OLE_ORPC_RELRIFREF`) |
| OXID Resolver Client | `resolver.hxx`, `resolver.cxx` | `CRpcResolver` RPC client to local RPCSS (`ServerRegisterOXID`, `ServerAllocOIDs`, `ServerFreeOXIDAndOIDs`, `ClientResolveOXID`, `BulkUpdateOIDs`, `giPingPeriod`) |
| Identity & Endpoint Tables | `ipidtbl.hxx`, `ipidtbl.cxx`, `stdid.hxx`, `stdid.cxx` | `CMIDTable`/`MIDEntry`, `COXIDTable`/`OXIDEntry` (`OXIDF_STASERVER`, `OXIDF_MTASERVER`, `OXIDF_NTASERVER`, `OXIDF_MACHINE_LOCAL`), `CIPIDTable`/`IPIDEntry`, `CStdIdentity` |
| Distributed Refcounting & Ping Sets | `refcache.hxx`, `refcache.cxx`, `remoteu.hxx`, `remoteu.cxx` | `CRefCache`/`IRCEntry` (`cStrongRefs`, `cWeakRefs`, `cPrivateRefs`, `cStrongUsage`, `cWeakUsage`), `CROIDTable`/`SOIDRegistration` (`ROIDF_REGISTER`, `ROIDF_PING`, `ROIDF_DEREGISTER`), `CRemoteUnknown` (`RemQueryInterface`, `RemAddRefWorker`, `RemReleaseWorker`, `RundownOid`) |
| OBJREF Marshaling | `coapi.cxx`, `marshal.hxx`, `marshal.cxx` | `CoUnmarshalInterface`, `GetCustomUnmarshaler`, `ReadObjRef`, `CStdMarshal` (`MarshalObjRef`, `FillSTD`, `MarshalIPID`, `UnmarshalObjRef`, `UnmarshalIPID`) |

### 1.2 Apartment Threading (STA / MTA / NA) & Reentrancy Data Flow

1. **Apartment Binding (`aprtmnt.cxx`, `ipidtbl.hxx`):** Every COM apartment registers an `OXIDEntry` tagged with its concurrency model (`OXIDF_STASERVER`, `OXIDF_MTASERVER`, or `OXIDF_NTASERVER`). An STA binds to a single OS thread and a hidden Win32 message window (`OleMainThreadWndClass`); an MTA dispatches directly onto an RPC worker thread pool; the Neutral Apartment (NA) executes on the caller's thread with lightweight context switching (`ENTER_NA_IF_NECESSARY` in `marshal.cxx`).
2. **Cross-Apartment STA Dispatch (`chancont.cxx`):** Outbound calls targeting a local STA enter `GetToSTA` / `SwitchSTA` -> `TransmitCall`, which posts `WM_OLE_ORPC_POST` or `WM_OLE_ORPC_SEND` to the target STA's hidden HWND and blocks on a completion event (`WaitForSingleObject`) or enters a modal loop if the caller is also an STA. Completion replies post `WM_OLE_ORPC_DONE` back to the caller HWND.
3. **STA Modal Loop & Causality Reentrancy (`callctrl.cxx`):** While an STA thread waits on an outbound call, `CCliModalLoop::SendReceive` -> `OleModalLoopBlockFn` -> `CCliModalLoop::BlockFn` blocks in `MsgWaitForMultipleObjectsEx` and selectively pumps `WM_OLE_ORPC_*`, DDE, and certain window messages (`WM_ACTIVATE`, etc.) via `PeekRPCAndDDEMessage` / `FindMessage`. Incoming calls are classified by `CAptCallCtrl::GetCallTypeForInCall` using the Logical Thread ID (`LID`, COM's causality ID):
   - `CALLTYPE_TOPLEVEL`: No outbound call pending.
   - `CALLTYPE_NESTED`: Incoming call carries the **same `LID`** as an in-flight outbound call (e.g., A -> B -> A callback). Permitted to reenter the STA to avoid immediate deadlock.
   - `CALLTYPE_TOPLEVEL_CALLPENDING`: Incoming call carries a **different `LID`** while an outbound call is pending. Delegated to `IMessageFilter::HandleInComingCall`, which returns `SERVERCALL_ISHANDLED`, `SERVERCALL_REJECTED`, or `SERVERCALL_RETRYLATER` (causing the caller's `HandleRejectedCall` to invoke `IMessageFilter::RetryRejectedCall` and spin/retry on a timer).

### 1.3 OXID Resolver & Distributed Reference Counting (Ping Sets)

1. **Identity Hierarchy (`ipidtbl.hxx`, `resolver.cxx`):**
   - **MID (Machine ID):** Hash of a host's `DUALSTRINGARRAY` resolver bindings in `CMIDTable`.
   - **OXID (64-bit Object Exporter ID):** Identifies an apartment; registered via `CRpcResolver::ServerRegisterOXID` and resolved by clients via `ClientResolveOXID` to obtain binding strings, security service (`pusAuthnSvc`), and the apartment's `IRemUnknown` IPID.
   - **OID (64-bit Object ID) / MOID (128-bit Machine + OID):** Identifies a COM object instance, allocated in batches (`ServerAllocOIDs`) into `CComApartment`'s pre-registered OID pool (`_cPreRegOidsAvail`) to amortize RPCSS calls.
   - **IPID (128-bit Interface Pointer ID):** Identifies a specific interface stub on an OID within an OXID.
2. **Delta Ping Sets (`refcache.cxx`, `resolver.cxx`):** Rather than pinging every object individually, `CROIDTable` tracks client-held remote OIDs as `SOIDRegistration` entries transitioning through `ROIDF_REGISTER`, `ROIDF_PING`, and `ROIDF_DEREGISTER`. A background worker periodically flushes deltas via `ClientBulkUpdateOIDWithPingServer` -> `CRpcResolver::BulkUpdateOIDs` to local RPCSS, which aggregates machine-wide ping sets (`SimplePing` / `ComplexPing` on `IOXIDResolver`) every `giPingPeriod` (120 s nominal).
3. **Reference Caching & Rundown (`refcache.cxx`, `remoteu.cxx`):** `CRefCache` (`IRCEntry`) caches remote `cStrongRefs`, `cWeakRefs`, and `cPrivateRefs` locally so intra-process proxy `AddRef`/`Release` avoid network round-trips, issuing batched `IRemUnknown::RemAddRef` / `RemRelease` only on cache exhaustion or teardown. If a client crashes and misses 3 consecutive ping intervals (~6 minutes), RPCSS invokes `CRemoteUnknown::RundownOid` (gated by `IsCallerLocalSystem()`), which checks `CComApartment::CanRundownOIDs` and disconnects/releases orphaned stubs (`ORS_OK_TO_RUNDOWN`).

### 1.4 OBJREF Wire Format & Unmarshaling Flow

1. **Wire Envelope (`coapi.cxx`, `marshal.cxx`):** Every marshaled interface starts with `OBJREF_SIGNATURE` (`0x574F454D`, `"MEOW"`), `flags`, and `iid`:
   - `OBJREF_STANDARD` (`0x1`): Carries `STDOBJREF` (`flags`, `cPublicRefs`, `oxid`, `oid`, `ipid`) + `DUALSTRINGARRAY` (string bindings + security bindings). Unmarshaled via `CStdMarshal::UnmarshalObjRef` -> `UnmarshalIPID`.
   - `OBJREF_HANDLER` (`0x2`): `STDOBJREF` + in-process handler `CLSID` (`_clsidHandler`) + `DUALSTRINGARRAY`.
   - `OBJREF_CUSTOM` (`0x4`): Arbitrary `CLSID` + `cbExtension` + `size` + opaque custom stream bytes.
   - `OBJREF_EXTENDED` (`0x8`): `STDOBJREF` + `DATAELEMENT` extension array.

### 1.5 Verified COM/DCOM Failure Modes

1. **STA Message-Pump Deadlocks & Reentrancy Corruption:**
   - If an STA thread blocks on a non-pumping primitive (`WaitForSingleObject`, `EnterCriticalSection`) instead of `CoWaitForMultipleHandles`, `WM_OLE_ORPC_POST` messages stall in the thread queue and every cross-apartment call deadlocks permanently.
   - Calling synchronously out of an input-synchronous `SendMessage` handler fails with `RPC_E_CANTCALLOUT_ININPUTSYNCCALL` (`callctrl.cxx` L352/L512) specifically to break Win32 send-queue deadlocks.
   - Conversely, `CCliModalLoop` pumping `CALLTYPE_NESTED` callbacks and window messages mid-call violates non-reentrant object invariants, causing subtle state corruption and use-after-free in UI/ActiveX components.
2. **Distributed Reference Counting Leaks & Premature Rundown:**
   - `STDOBJREF.cPublicRefs` transfers server reference counts *inside the serialized byte stream*. If a marshaled `OBJREF` is dropped without calling `CoUnmarshalInterface` or `CoReleaseMarshalData`, those server refs leak until the 6-minute rundown timeout (or indefinitely for `MSHLFLAGS_TABLESTRONG` / `SORF_NOPING` objects).
   - Under transient network congestion or stalled RPCSS ping workers, `RundownOid` can prematurely disconnect live clients (`RPC_E_DISCONNECTED`), while failed `RemRelease` calls on unreachable peers pin server memory until rundown fires.
3. **OBJREF Deserialization Gadgets & OXID SSRF/Coercion:**
   - In `coapi.cxx` (`CoUnmarshalInterface` L900–913 -> `GetCustomUnmarshaler` L844–852), an untrusted `OBJREF_CUSTOM` stream triggers `CoCreateInstance(ORCST(objref).clsid, NULL, dwFlags, IID_IMarshal, &pIM)` followed immediately by `pIM->UnmarshalInterface(pStm, objref.iid, ppv)` **before** validating the requested interface or caller trust. Unless the process explicitly sets `EOAC_NO_CUSTOM_MARSHAL` (`CLSCTX_NO_CUSTOM_MARSHAL`), any registered `IMarshal` CLSID becomes an instant deserialization/code-execution gadget.
   - `OBJREF_HANDLER` similarly loads an attacker-chosen in-process handler DLL (`_clsidHandler`).
   - `DUALSTRINGARRAY` inside `OBJREF_STANDARD` directs `ClientResolveOXID` to connect to attacker-controlled RPC endpoints, enabling Potato-class NTLMv2/Kerberos authentication coercion and SSRF.

---

## 2. Live Cross-OS IPC Marshaling Comparison

| Dimension | Windows COM/DCOM (`nt5src`) | macOS/iOS `NSXPCConnection` / XPC | Android Binder / AIDL | Linux D-Bus (`dbus-daemon` / `dbus-broker` + `GVariant`) |
|---|---|---|---|---|
| **Transport & Copy Path** | LRPC / RPC over TCP/named pipes + `PostMessage` for local STA | Mach messages + `launchd` Mach service ports (O(1) kernel port rights + OOL VM descriptors) | `/dev/binder` kernel char driver with `mmap()` single-copy (1 MiB shared transaction buffer) | Brokered `AF_UNIX` stream socket + `SCM_RIGHTS` FD passing (multi-copy through broker) |
| **Threading & Reentrancy** | STA (single thread + modal `MsgWaitForMultipleObjectsEx` loop), MTA (pool), NA; `LID`-based nested reentrancy | Async-by-default on `libdispatch` queues; `synchronousRemoteObjectProxyWithErrorHandler` blocks caller thread and deadlocks on serial queues / A→B→A cycles | Remote calls run on bounded `BinderThread` pool; **local calls execute synchronously on caller's thread**; pool exhaustion stalls process | Wire protocol is serial/async; client bindings (GLib/Qt) running synchronous calls on a single main loop deadlock on mutual callbacks |
| **Identity Verification** | RPC auth service (`pusAuthnSvc`) / NTLM / Kerberos; vulnerable to OXID `DUALSTRINGARRAY` coercion | Kernel `audit_token_t` per message/connection; services checking `processIdentifier` / `xpc_connection_get_pid` suffer `POSIX_SPAWN_SETEXEC` PID-reuse TOCTOU (CVE-2019-8565, CVE-2020-14977) | Kernel-injected `Binder.getCallingUid()` / `getCallingPid()` on every transaction | Kernel `SO_PEERCRED` (`EXTERNAL` SASL auth); `dbus-broker` vs `dbus-daemon` diverge on policy/match-rule edge cases |
| **Object Lifecycle & Death Cleanup** | Distributed refcount (`CRefCache`) + 120 s delta ping sets (`BulkUpdateOIDs`) + ~6 min `RundownOid` | Kernel Mach port right refcounting + immediate dead-name notifications (no network pings; misconfigured `launchd` agents can still hang pending replies) | Kernel strong/weak refs + `linkToDeath()` (`BinderDeathRecipient`); empirical studies (Oakland '22 StrawFuzzer) measured ~385–450 s cleanup lag under app shutdown/uninstall churn | No native object refcounting; object paths (`/org/...`) are stateless strings requiring ad-hoc `NameOwnerChanged` watches |
| **Deserialization Security** | `OBJREF_CUSTOM` / `OBJREF_HANDLER` instantiate arbitrary `CLSID`s (`CoCreateInstance`) before interface checks | `NSSecureCoding` enforces class allowlists (`decodeObjectOfClass:forKey:`), blocking class substitution, though semantic/logic gadgets inside allowed classes remain | Typed `Parcel` stream; length-prefix / read-write mismatch bugs cause OOM (`TransactionTooLargeException`) or privilege escalation (e.g., `Bundle` mismatch class) | `GVariant` / wire marshaler; historical non-normal data DoS and byteswap heap-buffer-overflows (GLib/D-Bus CVEs); `dbus-broker` monitor FD-quota disconnects |

---

## 3. KiraOS Current Implementation Audit

### 3.1 `src/init/kira_dbus_bridge.c` & `include/kira_dbus_bridge.h`
- **Strengths:** Pure ISO C11, `0 B` `.bss`, zero heap allocations. Implements strict D-Bus wire header parsing/building (`kira_dbusb_parse_header`, `kira_dbusb_build_header`) with mandatory zero-padding checks (`kira_dbusb_check_zero_pad`), anti-header-smuggling duplicate-field rejection (`present_mask`), strict object-path syntax validation, bounded signature recursion (`KIRA_DBUSB_MAX_SIG_DEPTH = 32`), hard caps (`KIRA_DBUSB_MAX_BODY_BYTES = 65536`, `KIRA_DBUSB_MAX_UNIX_FDS = 16`), authoritative `SO_PEERCRED` sender stamping (`kira_dbusb_stamp_peer_sender`), and zero-daemon portal routing (`kira_dbusb_translate_to_kirabus` for `FileChooser`, `Notifications`, `Screenshot`, `OpenURI`).
- **Gaps:** Header-only codec (no body/variant marshaler); no remote object reference or peer-death lifecycle tracking; no synchronous deadlock/reentrancy guard; legacy wave-tag comment (`RFC-W19-T3-A`) remains in header/source comments.

### 3.2 `src/runtime/apple/kira_mach_bridge.c` & `include/kira_mach_bridge.h`
- **Strengths:** Pure ISO C11, `0 B` `.bss`, zero heap allocations, bounded stack `< 4096 B`. Implements a 32-slot Mach port table (`kira_mach_table_t`) with `RECEIVE`/`SEND`/`SEND_ONCE` rights, `send_refs` overflow/underflow checks, fail-closed `kira_mach_task_for_pid()`, POSIX signal-to-Mach exception translation, and authenticated XPC `AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS` transport (max 4 FDs, max 64 KiB) with Linux 6.9+ `pidfs` (`fstatfs` `PIDFS_MAGIC 0x50494446`) + `/proc/self/fdinfo` PID binding + `/proc/<pid>/stat` `starttime` anti-PID-reuse verification and strict capability bitmask gating.
- **Gaps:**
  1. `send_refs` is incremented in `kira_mach_bootstrap_look_up` but there is no `deallocate` / `pidfd`-driven dead-name rundown path to reclaim leaked ports when a client exits.
  2. `kira_w47_xpc_send_recv_seqpacket` unconditionally closes all received `SCM_RIGHTS` FDs on reply (`close_received_fds`) instead of handing validated capability descriptors to the caller, and performs blocking send+recv without causality cycle detection.
  3. Public symbols carry legacy wave-number prefixes (`kira_w47_*`, `KIRA_W47_*`), which should be migrated to clean names during the next refactor.

---

## 4. Adversarial 3-Question Self-Q&A

### Q1: Why not build a standalone COM `OBJREF` + OXID Resolver daemon for Win32/Wine apps and keep D-Bus, Mach XPC, and Binder bridges separate?
**Answer:** Maintaining four independent object-marshaling and reference-counting engines quadruples parser attack surface and forces $O(N^2)$ translation shims whenever a Win32, macOS, Android, or Linux app invokes a native KiraOS portal or compositor service. Worse, replicating Windows' OXID Resolver and `OBJREF_CUSTOM` semantics introduces COM's two worst historical vulnerability classes—arbitrary `CLSID` instantiation gadgets and `DUALSTRINGARRAY` authentication coercion—into a capability-sandboxed OS that does not need network DCOM at all. Unifying local object references under a single closed-world marshaler inside `kira_ipc` gives every ABI bridge one hardened refcount, rundown, and validation path.

### Q2: Can a `0 B` `.bss`, zero-heap, fixed-table marshaler actually eliminate both COM's 6-minute ping-set rundown lag and Android Binder's ~400 s `linkToDeath` churn without a custom kernel driver?
**Answer:** Yes—because KiraOS runs on Linux 6.9+ with `pidfs`. Every remote holder's lease in the caller-owned fixed table binds a `pidfs`-verified `pidfd` (already proven in `kira_mach_bridge.c`). Registering those `pidfd`s on the service's existing `epoll` loop yields an immediate, kernel-authoritative `EPOLLIN` readiness event the instant a peer process terminates—zero periodic ping timers, zero network traffic, zero PID-reuse races, and sub-millisecond slot reclamation. For deadlocks, carrying a 64-bit `causality_id` and `hop_depth` (`<= 8`) in every frame lets a service reject synchronous A→B→A cycles immediately with `-EDEADLK` instead of spawning a reentrant modal message pump.

### Q3: How does `Kira-CrossABI-Marshal` stop `OBJREF_CUSTOM`, `Parcel` mismatch, and `GVariant` byteswap deserialization gadgets across untrusted multi-OS apps?
**Answer:** By enforcing a **closed-world, non-instantiating wire contract**:
1. **Zero dynamic class/CLSID loading:** Wire frames can never name a shared library, `CLSID`, or Objective-C class to instantiate; `OBJREF_CUSTOM` and `OBJREF_HANDLER` equivalents are rejected fail-closed before dispatch.
2. **Single-pass flat TLV validation:** Every payload is validated in one linear scan (no recursion beyond depth 8, strict 8-byte alignment with mandatory zero-padding, exact byte-length match against `SOCK_SEQPACKET` datagram length, `<= 64 KiB`, `<= 4` `SCM_RIGHTS` FDs) before any handler runs.
3. **Unforgeable capability tokens:** Marshaled object references are `(slot, gen, nonce, schema_id, rights_mask)` tuples scoped to the peer's verified `pidfd`/UID; a client cannot guess, forge, or cross-UID-replay another process's object handle.

---

## 5. Layer-3 KiraOS-First Clean-Room Invention: `Kira-CrossABI-Marshal`

### 5.1 In-Place Merge Target & Hard Constraints
- **Merge Target:** Extend `include/kira_ipc.h` and `src/common/kira_ipc.c` in place (building directly on `kira_ipc_sendonce_table_t` and `kira_ipc_peer_quota_t`), with thin adapter calls from `src/init/kira_dbus_bridge.c`, `src/runtime/apple/kira_mach_bridge.c`, and `src/runtime/android/kira_binder.c`.
- **Constraints:** ISO C11, **`0 B` static `.bss`** (all state lives in caller-allocated structs), **zero heap allocations**, bounded stack `< 4096 B` per function, zero external dependencies, **zero wave-number jargon** in filenames, symbols, or comments.

### 5.2 Core Data Structures & Wire Envelope

```c
/* Clean-room unified cross-ABI object reference (48 bytes, 8-byte aligned) */
#define KIRA_MARSHAL_MAGIC          0x524F4D4Bu /* "KMOR" */
#define KIRA_MARSHAL_MAX_OBJECTS    64u
#define KIRA_MARSHAL_MAX_HOPS       8u
#define KIRA_MARSHAL_MAX_FIELDS     32u
#define KIRA_MARSHAL_MAX_PAYLOAD    65536u
#define KIRA_MARSHAL_MAX_FDS        4u

typedef enum {
    KIRA_ABI_NATIVE         = 0,
    KIRA_ABI_LINUX_DBUS     = 1,
    KIRA_ABI_DARWIN_XPC     = 2,
    KIRA_ABI_ANDROID_BINDER = 3,
    KIRA_ABI_WIN32_COM      = 4
} kira_marshal_abi_t;

typedef enum {
    KIRA_MARSHAL_OK                  =  0,
    KIRA_MARSHAL_ERR_INVAL           = -1,
    KIRA_MARSHAL_ERR_TRUNCATED       = -2,
    KIRA_MARSHAL_ERR_BAD_PADDING     = -3,
    KIRA_MARSHAL_ERR_FORBIDDEN_CLASS = -4, /* rejects dynamic CLSID/class gadgets */
    KIRA_MARSHAL_ERR_DEADLOCK        = -5, /* synchronous causality cycle detected */
    KIRA_MARSHAL_ERR_HOP_LIMIT       = -6,
    KIRA_MARSHAL_ERR_NO_RIGHT        = -7,
    KIRA_MARSHAL_ERR_FULL            = -8,
    KIRA_MARSHAL_ERR_STALE_HANDLE    = -9
} kira_marshal_status_t;

/* 48-byte wire descriptor replacing STDOBJREF + Mach port + Binder handle + D-Bus path */
typedef struct {
    uint32_t magic;        /* KIRA_MARSHAL_MAGIC */
    uint16_t abi_tag;      /* kira_marshal_abi_t */
    uint16_t flags;        /* bit0=ONEWAY, bit1=WEAK_LEASE, bit2=NO_REENTRY */
    uint32_t slot;         /* 0..KIRA_MARSHAL_MAX_OBJECTS-1 */
    uint32_t gen;          /* monotonic generation counter (anti-ABA) */
    uint64_t nonce;        /* CSPRNG capability nonce */
    uint64_t causality_id; /* 64-bit call-chain ID for deadlock detection */
    uint32_t schema_id;    /* closed-world compile-time interface hash */
    uint32_t rights_mask;  /* SEND | CALL | DUP | GRANT_FD */
    uint16_t hop_depth;    /* incremented per synchronous hop, cap <= 8 */
    uint16_t reserved_pad; /* must be 0 */
    uint32_t reserved_u32; /* must be 0 */
} kira_marshal_objref_t;

/* Caller-owned object table (0 B .bss, zero heap) */
typedef struct {
    uint32_t gen;
    uint64_t nonce;
    uint32_t schema_id;
    uint32_t owner_uid;
    int32_t  owner_pid;
    int      owner_pidfd;      /* pidfs-verified fd for instant EPOLLIN rundown */
    uint32_t strong_refs;
    uint32_t rights_mask;
    uint64_t active_causality; /* non-zero while non-reentrant sync call is active */
    uint8_t  active;
} kira_marshal_slot_t;

typedef struct {
    kira_marshal_slot_t slots[KIRA_MARSHAL_MAX_OBJECTS];
    uint32_t            next_gen;
    uint32_t            active_count;
} kira_marshal_table_t;
```

### 5.3 Four-Stage Clean-Room Architecture

1. **Unified ABI Ingestion (`kira_marshal_encode_ref` / `kira_marshal_decode_ref`):**
   - **D-Bus (`kira_dbus_bridge.c`):** Maps validated `(path, interface_name)` to a `schema_id` and `kira_marshal_objref_t`; keeps `SO_PEERCRED` stamping and zero-pad validation.
   - **Darwin XPC (`kira_mach_bridge.c`):** Maps `kira_mach_port_t` + `pidfs` peer verification into `kira_marshal_slot_t`, exposing `SCM_RIGHTS` FD slots safely up to `KIRA_MARSHAL_MAX_FDS = 4`.
   - **Android Binder (`kira_binder.c`):** Maps `kira_binder_txn_t` (`target_handle`, interface descriptor, `KIRA_BINDER_TF_ONE_WAY`) into `kira_marshal_objref_t` with `KIRA_ABI_ANDROID_BINDER`.
   - **Win32 COM (future Win32 runtime adapter):** Translates local `STDOBJREF` `(oid, ipid)` to a `kira_marshal_objref_t` while unconditionally rejecting `OBJREF_CUSTOM`, `OBJREF_HANDLER`, and remote network `DUALSTRINGARRAY` endpoints with `KIRA_MARSHAL_ERR_FORBIDDEN_CLASS`.
2. **Zero-Ping `pidfd` Lease & O(1) Rundown (`kira_marshal_reap_pidfd`):**
   - Each exported object slot stores the holder's `pidfs`-verified `pidfd` (reusing `fstatfs(PIDFS_MAGIC)` + `/proc/self/fdinfo` verification).
   - When `epoll_wait` reports `EPOLLIN` on a peer's `pidfd`, `kira_marshal_reap_pidfd(tbl, pidfd)` sweeps the 64-slot table in $O(64)$ (~100 ns), decrements `strong_refs`, increments `gen` to invalidate stale handles, and closes the slot immediately—zero background ping threads, zero 6-minute rundown windows.
3. **Causality Deadlock Guard (`kira_marshal_enter_call` / `kira_marshal_leave_call`):**
   - Every synchronous call increments `hop_depth` (failing with `KIRA_MARSHAL_ERR_HOP_LIMIT` if `> 8`) and checks `slot->active_causality == frame->causality_id`.
   - If a synchronous cycle hits a non-reentrant slot (`NO_REENTRY`), the dispatcher returns `KIRA_MARSHAL_ERR_DEADLOCK` immediately without blocking or pumping nested UI messages. Async replies use the existing `kira_ipc_sendonce_table_t` 8-slot send-once reply capability.
4. **Closed-World Flat TLV Payload Validator (`kira_marshal_validate_body`):**
   - Single linear scan verifying 8-byte alignment, zeroed padding bytes, bounded field count (`<= 32`), valid UTF-8/no-embedded-NUL strings, and `fd_idx < received_nfds` before invoking any service callback.

---

## 6. Honest Peer-Reward Score & Verdict

- **Peer-Reward Score:** **84 / 100**
  - *Strengths (+):* Directly solves real cross-OS IPC failure modes verified in Windows NT5 `dcomrem`, macOS XPC, Android Binder, and Linux D-Bus; merges cleanly into `src/common/kira_ipc.c` with `0 B` `.bss`, zero heap, and sub-millisecond `pidfd` rundown; eliminates `OBJREF_CUSTOM` / `Parcel` gadget surfaces by construction.
  - *Honest Deductions (-16):* Not an immediate alpha-boot blocker (current per-ABI bridges already pass 490/490 QA and 232/232 SecGate); Win32 out-of-proc COM/Wine integration is not yet active in the tree, so full 4-ABI exercise of the COM adapter waits on Win32 runtime expansion; requires retiring legacy `kira_w47_*` symbol names in `kira_mach_bridge.h` to keep the cross-bridge API clean.
- **Verdict:** **`BUILD_NEXT`** — Schedule as the immediate next IPC consolidation pass in `src/common/kira_ipc.c` + `include/kira_ipc.h` (paired with renaming `kira_w47_*` in `kira_mach_bridge.h` and wiring `pidfd` rundown into `kira_mach_table_t` and `kira_dbus_bridge.c`).
<!-- END R8 -->


<!-- BEGIN R9 -->
# KiraOS Cross-OS Network Policy & Packet Filter Architecture Study (R9)

**Target:** KiraOS v0.1.0-alpha (`src/init/kira_nftables.c`, `src/runtime/core/kira_fw.c`)
**Clean-Room Compliance:** All legacy archive findings are architectural abstractions (control flows, data structures, locking, and failure modes) extracted via direct Python `zipfile` inspection. Zero proprietary source code is reproduced.

---

## 1. Windows Archive Analysis (IPsec Driver & Winsock2 LSP)

### 1.1 Exact Archive Paths Inspected
- **Windows IPsec Kernel Driver (`nt5src-master.zip`):**
  - `nt5src-master/Source/XPSP1/NT/net/tcpip/driver/ipsec/sys/driver.c` (3,210 lines) — `DriverEntry`, IOCTL dispatch, `IPSecRegisterProtocols`, `IPSecSetOperationMode`.
  - `nt5src-master/Source/XPSP1/NT/net/tcpip/driver/ipsec/sys/ipsec.c` (3,389 lines) — `IPSecHandlePacket`, `IPSecRecvPacket`, `IPSecSendPacket`, `IPSecChkReplayWindow`, `IPSecReinjectPacket`.
  - `nt5src-master/Source/XPSP1/NT/net/tcpip/driver/ipsec/sys/filter.c` (879 lines) — `IPSecInsertFilter`, `IPSecRemoveFilter`, `IPSecResolveFilterList`, cache invalidation.
  - `nt5src-master/Source/XPSP1/NT/net/tcpip/driver/ipsec/sys/saapi.c` (4,217 lines) — `IPSecLookupSABySPI`, `IPSecLookupSAByAddr`, `IPSecLookupTunnelSA`, `IPSecLookupMaskedSA`, `IPSecExpireSA`, `IPSecResetCacheTable`.
  - `nt5src-master/Source/XPSP1/NT/net/tcpip/driver/ipsec/sys/globals.h` & `macros.h` — operation mode macros (`IS_DRIVER_BLOCK`, `IS_DRIVER_BYPASS`, `IS_DRIVER_SECURE`, `IPSEC_DRIVER_IS_EMPTY`), `REPLAY_WINDOW_SIZE` (64), `IPSEC_EXPIRE_REPLAY_MASK` (`0x80000000`).
  - `nt5src-master/Source/XPSP1/NT/net/tcpip/driver/ipsec/sys/ah.c` (989 lines) & `esp.c` (732 lines) — AH/ESP encapsulation and replay sequence enforcement.
  - *(Note: `win2k-master.zip` contains 0 files under `driver/ipsec`.)*
- **Winsock2 Layered Service Provider (`nt5src-master.zip` & `win2k-master.zip`):**
  - `nt5src-master/Source/XPSP1/NT/net/sockets/winsock2/ws2_32/src/dcatalog.cpp` (2,358 lines) — protocol catalog registry loader (`Catalog_Entries`, `Catalog_Entries64`, `Num_Catalog_Entries`), attribute matching, provider chain lookup.
  - `nt5src-master/Source/XPSP1/NT/net/sockets/winsock2/ws2_32/src/dcatitem.cpp` (560 lines) — registry serialization/deserialization of individual `WSAPROTOCOL_INFO` entries.
  - `nt5src-master/Source/XPSP1/NT/net/sockets/winsock2/ws2_32/src/dprovide.cpp` (441 lines) — `LoadLibrary` + `GetProcAddress("WSPStartup")` provider activation under catalog lock.
  - `win2k-master/private/net/sockets/winsock2/dll/winsock2/spinstal.cpp` (650 lines) — `WSCInstallProvider`, `WSCDeinstallProvider`, `WSCWriteProviderOrder`.

### 1.2 Architectural Mechanisms & Data Flows

#### A. IPsec Driver Hook Chaining & Filter/SA Lookup
1. **Protocol Registration (`driver.c:3151–3209`):** The IPsec driver binds into `tcpip.sys` by registering protocol handlers for ESP (`PROTOCOL_ESP`) and AH (`PROTOCOL_AH`) via internal TCPIP registration macros, plus toggling `TCPIP_SET_IPSEC_STATUS(TRUE)` once the first policy is inserted (`filter.c:250`).
2. **Packet Entry & Mode Gate (`ipsec.c:107–158`):** `IPSecHandlePacket` checks global operation state first:
   - If `IS_DRIVER_BLOCK()` or `IPSEC_DRIVER_IS_INACTIVE()` (unloading or TCPIP unbound), drops immediately (`eDROP`).
   - If `IS_DRIVER_BYPASS()`, `IPSEC_DRIVER_IS_EMPTY()` (`NumPolicies == 0`), or broadcast without mandatory broadcast processing, forwards cleartext (`eFORWARD`).
   - Otherwise increments an active thread counter and dispatches to `IPSecRecvPacket` or `IPSecSendPacket`.
3. **4-List Filter Taxonomy & Linear Lookup (`globals.h:61–78`, `filter.c:206–258`, `saapi.c:1105–1185`):**
   - Filters are partitioned into four doubly-linked lists: inbound/outbound transport (masked) and inbound/outbound tunnel, sorted by specificity `Index`.
   - `IPSecLookupSAByAddr` holds `SADBLock` (an MRSW read-write lock) and linearly traverses tunnel filters then masked filters, applying 64-bit packed address/mask and protocol/port/mask comparisons.
   - Inbound encrypted packets resolve SAs via `IPSecLookupSABySPI` (`saapi.c:1007–1055`), hashing `(DestAddr, SPI)` under a separate `SPIListLock`.
   - A small filter/SA lookup cache accelerates repeated hits, but any filter insertion or removal triggers a full `IPSecResetCacheTable()` flush (`filter.c:256, 287`).

#### B. Winsock2 LSP Catalog & Provider Chaining
1. **Registry-Backed Protocol Catalog (`dcatalog.cpp:39–46, 1739–1839`):** Every process initializing `ws2_32.dll` loads the ordered protocol catalog from the Windows Registry (`Catalog_Entries` / `Catalog_Entries64`).
2. **Layered Chain Resolution (`dcatalog.cpp:1748–1787`):** During socket creation, the catalog walker skips standalone dummy layered entries (`ProtocolChain.ChainLen == LAYERED_PROTOCOL`, i.e., `0`) and selects the first matching base provider (`ChainLen == 1`) or protocol chain (`ChainLen > 1`) whose `ChainEntries[]` array lists each LSP's `dwCatalogEntryId` down to the base transport provider (`mswsock.dll`).
3. **In-Process DLL Injection (`dprovide.cpp:275–364`):** `DPROVIDER::Initialize` calls `LoadLibrary()` on the third-party LSP DLL and invokes `WSPStartup()` inside **every networking process** while holding the catalog critical section (wrapped in SEH `__try`/`__except`).

### 1.3 Verified Failure Modes
1. **Fail-Open Bypass (`ipsec.c:117–124`):** When `NumPolicies == 0` (`IPSEC_DRIVER_IS_EMPTY()`), such as during early boot before the user-mode Policy Agent finishes plumbing filters, or after a policy service crash/flush, `IPSecHandlePacket` silently returns `eFORWARD`, leaking traffic in cleartext. Hardcoded exemptions (e.g., UDP port 500 IKE bypass via `fDoBypassCheck` and broadcast exemptions) further widen the bypass surface.
2. **SA Anti-Replay 32-Bit Shift Defect & Rollover Stall (`ipsec.c:2151–2225`, `globals.h:88`, `macros.h:161–198`):**
   - `REPLAY_WINDOW_SIZE` is defined as `64` and `sa_ReplayBitmap` is a 64-bit `ULONGLONG`, yet the out-of-order check and mark operations (`ipsec.c:2210, 2222`) shift a 32-bit `long` literal (`1l << diff`). On 32-bit Windows (and LLP64 x64 where `long` is 32-bit), `diff` in `32..63` causes undefined shift behavior / modulo-32 aliasing, corrupting the upper half of the 64-packet replay window (false duplicate drops or missed replays).
   - Sequence rollover triggers soft renegotiation at bit 31 (`0x80000000`) and hard SA expiration at `MAX_ULONG`; if IKE rekeying lags under high throughput, active flows stall.
3. **Global Cache Flush & Lock Contention (`filter.c:256`, `saapi.c:1030, 1139`):** Dynamic policy updates acquire write locks on `SADBLock` and flush the entire lookup cache (`IPSecResetCacheTable`), causing latency spikes on concurrent traffic.
4. **LSP Catalog Corruption & System-Wide Networking Blackout (`spinstal.cpp:360–434`, `dprovide.cpp:275–358`):**
   - `WSCDeinstallProvider` deletes entries matching a provider GUID and rewrites the registry catalog, but does **not** atomically repair or validate downstream `ChainEntries[]` arrays owned by other layered providers.
   - If an LSP DLL is deleted on disk, fails `LoadLibrary`, or throws inside `WSPStartup`, `DPROVIDER::Initialize` returns `WSAEPROVIDERFAILEDINIT` / `WSASYSCALLFAILURE`. Because LSPs run in-process across all apps (including system services), a single broken LSP bricks networking machine-wide—the primary reason Microsoft deprecated LSPs in Windows 8+ in favor of kernel-mode Windows Filtering Platform (WFP).

---

## 2. Live Cross-OS Comparison (2026 State of the Art)

| Dimension | Windows Legacy (IPsec + LSP) | macOS / iOS (`NetworkExtension` + `pf`) | Linux (`nftables` + cgroup eBPF + Landlock) | Android (`VpnService`) |
| :--- | :--- | :--- | :--- | :--- |
| **Enforcement Layer** | Kernel `tcpip.sys` hook (IPsec) + in-process userspace DLL (LSP) | Userspace System/App Extension (`NEFilterDataProvider`, `NEFilterPacketProvider`) + BSD kernel `pf` | Kernel Netfilter VM (`nftables`), `cgroup_skb`/`cgroup_sock_addr` eBPF, stackable LSM (Landlock ABI v4+ TCP, v10+ UDP) | Userspace VPN process reading/writing `/dev/tun` (`tun0`) via `ParcelFileDescriptor` |
| **Process / App Identity** | None in IPsec driver; implicit in LSP (runs inside app process) | Native per-flow audit token / app bundle attribution; iOS splits Data vs Control providers for privacy | Native `socket cgroupv2`, cgroup eBPF per-container/app attachment, Landlock per-thread/child inheritance | Per-app allow/disallow lists (`addAllowedApplication` / `addDisallowedApplication`) routed by UID/netd |
| **Chaining & Isolation** | Fragile registry `ChainEntries`; single broken LSP bricks all apps | OS-chained content filters (read-only/block-only; cannot corrupt payload); kexts deprecated in favor of sandboxed userspace extensions | Atomic `NFNL_MSG_BATCH` transactions; verifier-checked eBPF; stackable unprivileged Landlock rulesets | Single active VPN slot at a time; no native third-party filter chaining |
| **Failure Mode / Bypass Risk** | Fail-open on empty policy; 32-bit replay shift bug; LSP catalog corruption | Userspace IPC latency; content filters cannot modify payloads; requires privileged entitlements | Full kernel-space fail-closed support; Landlock ABI v4 covers TCP bind/connect (UDP added later in v10) | High TUN userspace copy overhead; QUIC/HTTP3 & cert pinning complicate DPI; requires always-on lockdown mode to prevent leaks |

---

## 3. KiraOS Current Implementation Audit

### 3.1 `src/init/kira_nftables.c` (1,872 lines) & `include/kira_nftables.h` (371 lines)
- **Strengths:** Pure ISO C11, **`0 B` `.bss`** (zero static globals), compiled fast-fail bytecode VM (`kira_nft_insn_t`, max 16 instructions/rule), 5 Netfilter hooks with priority sorting, atomic `NETLINK_NETFILTER` batch serializer (`kira_nft_serialize_nl_batch`), and validated `socket cgroupv2` capsule egress formatter (`kira_nft_format_capsule_egress`).
- **Gaps & Risks:**
  1. **Fail-Open on Empty Ruleset:** `nft_eval_table_internal` (`kira_nftables.c:1265`) and `kira_nft_eval_engine` (`kira_nftables.c:1331`) initialize `final_verdict = KIRA_NFT_VERDICT_ACCEPT`. If no tables or no chains are loaded on a hook (e.g., early boot or failed reload), every packet is silently accepted—mirroring Windows `IPSEC_DRIVER_IS_EMPTY()`.
  2. **No Identity or Anti-Replay Primitives:** `kira_nft_packet_t` carries only L3/L4 fields + `ct_state`; it has no `app_hash`, `cgroup_id`, `uid`, or sequence/replay state.
  3. **No Generation-Epoch Flow Cache:** Every packet re-scans chains and rules linearly; rule mutations shift arrays via `memmove` with no epoch counter.
  4. **Stale Wave Jargon:** Comments in `kira_nftables.h` and `kira_nftables.c` still contain `RFC-W13` and `Wave 12 N11` labels that should be cleaned up during future merges.

### 3.2 `src/runtime/core/kira_fw.c` (847 lines) & `include/kira_fw.h` (289 lines)
- **Strengths:** Pure ISO C11, **`0 B` `.bss`** (zero static globals), default-deny (`KIRA_FW_ACTION_DENY`), FNV-1a `app_id` hashing, ordered per-app rules (`KIRA_FW_MAX_APPS=32`, `KIRA_FW_MAX_RULES_PER_APP=32`), and a 64-entry audit log ring buffer.
- **Gaps & Risks:**
  1. **Inverted Global Precedence (`kira_fw.c:705–715`):** Per-app rules are evaluated *before* global `"*"` rules. A permissive per-app `ALLOW` rule bypasses a system-wide global `DENY` rule (e.g., blocking a C2 subnet or RFC1918 egress).
  2. **Uncompiled Linear Evaluation & Missing L3/L4 Context:** Evaluates rules via struct fields without bytecode compilation, lacks `ct_state`, ICMP, `saddr` vs `daddr` distinction, and has no bridge to `kira_nftables.c` Netlink/cgroupv2 or Landlock enforcement.
  3. **No Boot-Lock / Emergency-Block Lifecycle State:** Relies solely on `default_action`, lacking an explicit uninitialized/boot-locked fail-closed gate.

---

## 4. Adversarial 3-Question Self-Q&A

1. **Q1 (Fail-Open Attack): What happens if the KiraOS policy daemon crashes or restarts mid-boot before loading app rules—can a compromised app exfiltrate data during that window?**
   - *A1:* In the current `kira_nftables.c`, yes—an empty engine returns `KIRA_NFT_VERDICT_ACCEPT`. In `Kira-NetPolicy-Filter`, the engine boots in `KIRA_NPF_STATE_BOOT_LOCKED`, where **every** non-loopback packet is deterministically dropped (`DROP`) until an explicit atomic `commit(epoch >= 1)` transitions the state to `KIRA_NPF_STATE_ENFORCING`. Policy reload failures leave the previous epoch active or drop into `KIRA_NPF_STATE_EMERGENCY_BLOCK`—never fail-open.

2. **Q2 (Precedence & Isolation Attack): Why not inject a shared filtering library into every app (Winsock LSP style) to get richer L7 app context?**
   - *A2:* In-process LSP injection violates process isolation: a compromised app can unhook or bypass the library in its own address space, and a buggy filter DLL crashes or bricks every process on the OS. Instead, `Kira-NetPolicy-Filter` keeps all evaluation out-of-process / kernel-enforced (via `cgroupv2` + `nftables` Netlink batch + Landlock TCP port rules) and enforces a strict **3-tier precedence**: (1) Mandatory Global Deny/Audit -> (2) Per-App / Cgroup Rules -> (3) Default-Deny Fallback. No app rule can override a mandatory global block.

3. **Q3 (Replay & Cache-Thrash DoS): How do we prevent both the Windows XP 64-bit replay shift bug and full-cache flush stalls under high-rate policy churn?**
   - *A3:* First, anti-replay tracking for authenticated/tunneled flows uses an explicit `uint64_t` bitmap with `UINT64_C(1) << diff` strictly guarded by `diff < 64u`, paired with a soft-rekey flag at `0x80000000u` and hard fail-closed drop at `UINT32_MAX` (eliminating wraparound reuse). Second, the fixed-size direct-mapped flow-verdict cache stores a `uint64_t policy_epoch` tag per slot: mutating any rule increments `eng->policy_epoch` in O(1) without zeroing the cache, lazily invalidating stale entries on lookup.

---

## 5. Layer-3 Clean-Room Design: `Kira-NetPolicy-Filter`

### 5.1 In-Place Merge Target & Memory Discipline
- **Merge Target:** Extend `include/kira_fw.h` and `src/runtime/core/kira_fw.c` in place, and add a thin compilation bridge to `src/init/kira_nftables.c` (`include/kira_nftables.h`) for Netlink batch and cgroupv2 export.
- **`.bss` Budget:** **`0 B` `.bss`** — zero file-scope static mutable state. All policy tables, flow cache entries, replay windows, and audit rings reside inside caller-owned `kira_fw_engine_t`.
- **Naming Discipline:** Clean engineering identifiers (`kira_fw_state_t`, `kira_fw_replay_win_t`, `kira_fw_flow_cache_t`, `kira_fw_export_nft_batch`, `kira_fw_export_landlock_ports`); zero wave-number jargon.

### 5.2 Core Data Structures & Flow
1. **Lifecycle State Machine (`kira_fw_state_t`):**
   - `KIRA_FW_STATE_BOOT_LOCKED` (initial after `init()`): drops all non-loopback traffic; records `boot_locked_drops`.
   - `KIRA_FW_STATE_ENFORCING`: active after `kira_fw_commit_policy(eng)` verifies rule integrity and increments `policy_epoch`.
   - `KIRA_FW_STATE_EMERGENCY_BLOCK`: explicit kill-switch dropping all traffic immediately.
2. **Mandatory Global Override Tier:**
   - Split global rules into `mandatory_global_rules` (evaluated **first**; `DENY` terminates immediately so no app can bypass RFC1918/C2 blocks) and `fallback_global_rules` (evaluated after per-app rules, before default-deny).
3. **O(1) Epoch-Tagged Flow Cache (`KIRA_FW_FLOW_CACHE_SLOTS = 64`):**
   - Keyed by FNV-1a hash of `(app_hash, direction, proto, remote_ip, remote_port, local_port)`.
   - Cache hit is valid iff `slot.epoch == eng->policy_epoch && slot.valid`. Rule edits simply increment `eng->policy_epoch++` (O(1) invalidation, zero `memset` stall).
4. **64-Packet Anti-Replay Window (`kira_fw_replay_win_t`):**
   - `uint64_t bitmap; uint32_t last_seq; uint32_t rekey_threshold; bool exhausted;`
   - Exact 64-bit mask `UINT64_C(1) << diff` for `diff < 64u`; sets `rekey_needed` at `seq >= 0x80000000u` and hard-drops (`KIRA_FW_REPLAY_EXHAUSTED`) at `seq == UINT32_MAX`.
5. **Dual-Backend Policy Export:**
   - **Kernel Netfilter Bridge:** Translates active `kira_fw_engine_t` rules into `kira_nft_engine_t` tables/chains + `kira_nft_capsule_egress_t` cgroupv2 rules and emits an atomic `NETLINK_NETFILTER` batch via `kira_nft_serialize_nl_batch`.
   - **Landlock Port Set Bridge:** Extracts per-app allowed TCP connect/bind ports into a deterministic sorted `uint16_t[]` list for `landlock_add_rule(LANDLOCK_RULE_NET_PORT)` defense-in-depth.

---

## 6. Peer-Reward Score & Verdict

- **Honest Peer-Reward Score:** **88 / 100**
  - *Strengths (+):* Directly grounded in primary-source Windows IPsec (`ipsec.c`, `filter.c`, `saapi.c`, `driver.c`, `macros.h`) and Winsock2 LSP (`dcatalog.cpp`, `dprovide.cpp`, `spinstal.cpp`) code; uncovered two concrete, directly transferable security defects in KiraOS's live codebase (empty-ruleset fail-open in `kira_nftables.c` and inverted global-rule precedence in `kira_fw.c`) plus the exact 32-bit shift replay bug to avoid; `0 B` `.bss` in-place merge design.
  - *Deductions (-12):* Full kernel-space eBPF `cgroup_skb` bytecode emission and IPv6 CIDR/flow support are deferred to a follow-up iteration to keep the initial C11 merge focused and testable without kernel-header dependencies.
- **Verdict:** **`BUILD_NOW`** — Fixing the empty-ruleset fail-open in `kira_nftables.c` and the inverted global-deny precedence in `kira_fw.c`, together with the epoch-tagged flow cache and fail-closed `BOOT_LOCKED` state, closes real security gaps immediately with zero `.bss` cost.
<!-- END R9 -->


<!-- BEGIN R10 -->
# KiraOS Storage Integrity & Filesystem Repair Research Study (Subagent R10)

**Target:** KiraOS v0.1.0-alpha  
**Date:** 2026-12-13  
**Clean-Room Compliance:** All legacy archive findings were extracted by direct architectural inspection of source files via Python `zipfile`; zero proprietary source code was copied.

---

## 1. Local Archive Inspection: MS-DOS v4.0 (`MS-DOS-main.zip`)

### 1.1 Inspected Zip Paths
- `MS-DOS-main/v4.0/src/CMD/CHKDSK/CHKDSK1.ASM` (main orchestration, FAT read loop, FAT ID byte check, `DIRPROC` -> `CHKMAP` -> `CHKCROSS` -> `REPORT` -> `AMDONE`)
- `MS-DOS-main/v4.0/src/CMD/CHKDSK/CHKFAT.ASM` (`MARKMAP`, `CHKMAP`, `FINDCHAIN`, `CHAINREC`, `NEXTORPH`, `AMDONE`/`WRTLOOP`)
- `MS-DOS-main/v4.0/src/CMD/CHKDSK/CHKPROC.ASM` (`DIRPROC`, `MarkFAT`, `CROSSLOOK`, `Bad_Cluster`, `Check_Chain_Sizes`, `Bad_Chain_Size`)
- `MS-DOS-main/v4.0/src/CMD/CHKDSK/CHKPROC2.ASM` (`RECOVER`, `CHKCROSS` second pass)
- `MS-DOS-main/v4.0/src/CMD/CHKDSK/CHKDISK.ASM` (`ReadFt` multi-FAT fallback read)
- `MS-DOS-main/v4.0/src/CMD/CHKDSK/CHKEQU.INC` (map bit constants)
- `MS-DOS-main/v4.0/src/CMD/FORMAT/MSFOR.ASM` (`CheckSignature`, `WriteBootSector`, EBPB & `SET MEDIA_ID` ioctl)
- `MS-DOS-main/v4.0/src/CMD/FORMAT/FORPROC.ASM` (allocation unit reporting)

### 1.2 Architectural Mechanisms & Data Flows
1. **In-Memory Shadow Map (`FATMAP`)**: `CHKDSK1.ASM` reads the first readable FAT copy via `ReadFt` (`CHKDISK.ASM`) into `fattbl_seg`, validates only that the first media descriptor byte is `>= 0xF8` or `== 0xF0`, and allocates a 1-byte-per-cluster `FATMAP` array (`init_fatmap`). Bitflags in `FATMAP` encode cluster state: `0x01` (seen/allocated), `0x04` (bad cluster `0xFFF7`), `0x08` (orphan), `0x10` (cross-linked), `0x80` (chain head).
2. **Cluster-Chain Traversal & Cross-Link/Cycle Handling (`MarkFAT` / `MarkMap`)**: During recursive directory traversal (`DIRPROC`), `MarkFAT` (`CHKPROC.ASM`) chases each file's FAT chain, calling `MarkMap` (`CHKFAT.ASM`) per cluster. If `FATMAP[cluster] != 0`, `MarkMap` sets bit `0x10`, increments `crosscnt`, and aborts the chain immediately. If any cross-link was recorded, `CHKCROSS` (`CHKPROC2.ASM`) performs a full second directory pass to print both conflicting filenames.
3. **Orphan Recovery (`CHKMAP` -> `FINDCHAIN` -> `CHAINREC`)**: After directory traversal, `CHKMAP` scans clusters `2..DSIZE` where `FATMAP[c] == 0` but `FAT[c] != 0`. Non-bad clusters are tagged `0x08` (orphan). `FINDCHAIN` walks each unseen orphan chain, marking head (`0x81`) and seen (`0x01`), demoting a previously marked head if another orphan chain leads into it (`CHKCHHEAD`), and truncating via `INSERTEOF` (`0xFFF`/`0xFFFF`) if a cluster is out of range, points to itself (`cmp SI, DI`), points to a non-orphan, or hits an already-seen orphan cluster. `CHAINREC` writes `FILExxxx.CHK` entries into the root directory (or frees all `0x08` clusters if the user declines).
4. **Dirty-Bit Semantics & Writeback**: MS-DOS v4.0 FAT volumes have **no persistent on-disk dirty bit**. `DIRTYFAT` (`CHKFAT.ASM`) is purely an in-RAM flag set whenever `PACK` mutates the in-memory FAT. At exit, `AMDONE` overwrites *every* FAT copy (`dpb_FAT_count`) from the single in-memory FAT buffer if `DIRTYFAT != 0 && DOFIX != 0` (`/F`).
5. **Boot Sector / Superblock Formatting (`MSFOR.ASM`)**: `FORMAT` checks `Boot_Signature == 0xAA55` before querying an existing volume label, then writes the EBPB via `INT 26h` and issues `INT 21h AX=440Dh CX=0843h` (`SET MEDIA_ID`).

### 1.3 Documented Failure Modes
- **Cycle vs. Cross-Link Conflation**: `MarkMap` cannot distinguish an intra-file cycle from a two-file cross-link because both hit a non-zero `FATMAP` byte. `CHKDSK` never resolves cross-links automatically; it only reports them and skips file-size verification (`NOSIZE`).
- **Destructive Auto-Fix on Corrupt Superblock/BPB**: If the FAT ID byte is invalid (`BADIDBYT`), `CHKDSK` relies on a bare Y/N prompt; proceeding with `/F` can overwrite both FAT copies with garbage derived from a corrupt BPB, destroying the backup FAT without comparing FAT1 vs. FAT2 first.
- **16-Bit Orphan Counter Overflow**: `CHAINREC` (`CHKFAT.ASM` L779–781) explicitly warns that more than 65,535 orphan chains overflow its 16-bit counter and fail.
- **No Unmount / Exclusive Lock Safety**: `CHKDSK` has no kernel-enforced volume lock or transaction log; interrupted writes during `WRTLOOP` leave FAT1 and FAT2 divergent.

---

## 2. Local Archive Inspection: Windows NT 5.x `ufat` / `chkdsk` / `untfs` (`nt5src-master.zip`)

### 2.1 Inspected Zip Paths
- `nt5src-master/Source/XPSP1/NT/base/fs/utils/ufat/src/fat.cxx` (`FAT::ScrubChain`, `FAT::QueryLengthOfChain`, `FAT::IsValidChain`)
- `nt5src-master/Source/XPSP1/NT/base/fs/utils/ufat/src/fatsachk.cxx` (`FAT_SA::VerifyAndFix`, `FAT_SA::WalkDirectoryTree`, `FAT_SA::ValidateDirent`, `FAT_SA::CopyClusters`, `FAT_SA::RecoverOrphans`)
- `nt5src-master/Source/XPSP1/NT/base/fs/utils/ufat/src/rfatsa.cxx` (`REAL_FAT_SA::VerifyBootSector`, `REAL_FAT_SA::QueryVolumeFlags`, `REAL_FAT_SA::SetVolumeFlags`, `REAL_FAT_SA::Read`, `REAL_FAT_SA::Write`)
- `nt5src-master/Source/XPSP1/NT/base/fs/utils/chkdsk/chkdsk.cxx` (`CHKDSK_SKIP_CYCLE_SCAN` `/C`, filesystem utility DLL dispatch)
- `nt5src-master/Source/XPSP1/NT/base/fs/utils/untfs/src/ntfschk.cxx` (`NTFS_SA::VerifyAndFix`, `VOLUME_DIRTY`, `RecoverOrphans`, MFT/Index/LogFile verification)

### 2.2 Architectural Mechanisms & Data Flows
1. **Dual-Location Dirty-Bit Semantics (`rfatsa.cxx`, `fatsachk.cxx`)**:
   - `REAL_FAT_SA::QueryVolumeFlags()` inspects both the BPB `CurrentHead` byte (`FAT_BPB_RESERVED_DIRTY` / `0x01`, `FAT_BPB_RESERVED_TEST_SURFACE` / `0x02`) **and** `FAT[1]` clean-shutdown/hard-error bits (`CLUS1CLNSHUTDWNFAT16`/`FAT32`, `CLUS1NOHRDERRFAT16`/`FAT32`).
   - In boot-time `autochk` (`CHKDSK_CHECK_IF_DIRTY` / `OnlyIfDirty`), `VerifyAndFix` reads only the header; if neither dirty bit is set, it exits cleanly without loading the full super area. If `FAT_BPB_RESERVED_TEST_SURFACE` is set, it automatically escalates to full surface recovery (`RecoverFree = RecoverAlloc = TRUE`).
2. **Explicit Cycle vs. Cross-Link Discrimination (`FAT::ScrubChain`, `fat.cxx`)**:
   - Uses a global `BITVECTOR` (`FatBitMap`) of all claimed clusters. When `FatBitMap->IsBitSet(next)` triggers:
     1. Checks `clus == next` (self-loop) -> terminates with `SetEndOfChain(clus)`.
     2. Walks forward from `StartingCluster` until `clus`; if `next` is encountered in the *current* chain, it is a multi-hop intra-file cycle -> terminates with `SetEndOfChain(clus)`.
     3. Otherwise, it is a true inter-file cross-link -> returns `CrossLinkDetected = TRUE` and `CrossLinkPreviousCluster = clus`, allowing `ValidateDirent` / `WalkDirectoryTree` to duplicate the shared cluster tail via `CopyClusters` so both files preserve independent copies.
3. **Orphan Recovery (`FAT_SA::RecoverOrphans`, `fatsachk.cxx`)**:
   - Allocates `orphan_track[cluster_count]` plus a scratch `tmp_bitvector`, runs `ScrubChain` on each unclaimed allocated cluster, merges chains when a tail reaches a prior orphan head (`orphan_track[next] == 1`), truncates orphan-to-live cross-links (`SetEndOfChain`), and caps recovery at `maximum_orphans = 10000` (`FILE0000.CHK`–`FILE9999.CHK`) to avoid directory explosion and filename wrap.
4. **NTFS Multi-Stage Check (`untfs/src/ntfschk.cxx`, `chkdsk.cxx`)**:
   - Verifies `$MFT`, `$AttrDef`, `$Boot`, `$UpCase`, `$BadClus`, `$LogFile`, index B-trees, and security descriptors; gates on `VOLUME_DIRTY` and supports `/C` (`CHKDSK_SKIP_CYCLE_SCAN`) to skip folder-cycle scanning on large volumes for boot-time latency.

### 2.3 Documented Failure Modes
- **Infinite Cluster Loop on Unscrubbed Chains (`fat.cxx` L607–695)**: `FAT::QueryLengthOfChain` explicitly assumes the chain is acyclic and has no visited-set or step bound; calling it before `ScrubChain` hangs infinitely on any cycle.
- **Weak Superblock Validation (`rfatsa.cxx` `VerifyBootSector` L4885–4926)**: Intentionally omits the `0x55AA` boot-sector signature check (`#if 0`) for legacy `FORMAT` compatibility, accepting any sector 0 starting with `0xE9` or `0xEB xx 0x90`. A corrupt or non-FAT partition whose first byte happens to be `0xE9` can pass initial validation and trigger destructive repair attempts.
- **O(N²) Worst-Case Cycle Disambiguation**: Walking from `StartingCluster` to `clus` inside `ScrubChain` on every collision is $O(L)$ per collision, and `RecoverOrphans` allocates `1 byte * cluster_count` on the heap (which can OOM on huge FAT32 volumes).

---

## 3. Live Cross-OS Comparison (macOS/iOS, Linux, Android)

| Dimension | MS-DOS v4.0 `CHKDSK` | Windows NT `ufat`/`untfs` | macOS/iOS `fsck_apfs` | Linux `e2fsck` & `btrfs` | Android `fsck.f2fs` |
|---|---|---|---|---|---|
| **Dirty-Bit / Clean State** | None on disk (`DIRTYFAT` RAM-only) | Dual: BPB `CurrentHead` + `FAT[1]` bits (`VOLUME_DIRTY` on NTFS) | CoW transaction ID (`xid`) in circular Checkpoint Descriptor Area (no single dirty bit) | `EXT2_VALID_FS` / `EXT2_ERROR_FS` in superblock; `btrfs` uses CoW generation | `CP_UMOUNT_FLAG` vs. `CP_FSCK_FLAG` / `SBI_NEED_FSCK` in dual Checkpoint Packs |
| **Superblock / Metadata Integrity** | Media byte `0xF8`/`0xF0` only; no checksum | Jump opcode `0xE9`/`0xEB..90` (`0x55AA` skipped); NTFS `$Boot` backup | `NXSB` container superblock + Fletcher-64 metadata checksums (metadata only, not user data) | Redundant backup superblocks + `metadata_csum` (CRC32C); `btrfs` checksums data + metadata | Dual superblocks + CRC32-checksummed dual Checkpoint Packs + shadow NAT/SIT bitmaps |
| **Cycle & Cross-Link Detection** | 1-byte `FATMAP`; conflates cycles & cross-links | `BITVECTOR` + chain re-walk separates cycles from cross-links; `CopyClusters` heals | B-tree/Object Map (`omap`) structural validation; CoW prevents in-place cross-links | `e2fsck` Pass 1 (duplicate blocks) + Pass 3 (directory connectivity/cycles) | NAT/SIT bitmap & inode link-count verification against checkpoint state |
| **Orphan Handling** | `FILExxxx.CHK` in root (64K overflow bug) | `FILE0000..9999.CHK` (`FOUND.xxx`), 10K cap | Space Manager (`Spaceman`) & Reaper reclaim unreferenced extents | `e2fsck` Pass 4 reconnects to `/lost+found`; orphan inode list in superblock | Checkpoint orphan-inode block list (`CP_ORPHAN_PRESENT_FLAG`) |
| **Primary Failure Modes** | Destructive `/F` on corrupt BPB; overwrites all FATs blindly | `QueryLengthOfChain` infinite loop; weak `VerifyBootSector`; OOM on huge FAT32 | Aborts without repair if `NXSB` or `omap` root is corrupt; repeated runs wear failing NAND | `e2fsck -p` exits 4 on broken orphan list (boot loop); `btrfs check --repair` can worsen CoW corruption | Forced auto-fix (`-f`/`-p`) on corrupt CP/NAT can truncate valid inodes or loop (`rerun fsck.f2fs`) |

**Key Cross-OS Takeaways:**
- **Read-Only Default (`btrfs check`)**: Never mutate on-disk structures by default; always separate read-only verification from explicit repair.
- **Checkpoint / Generation Rollback (`APFS`, `F2FS`)**: Atomic shadow copies + monotonic epochs eliminate half-written metadata states without requiring destructive in-place reconstruction.
- **Fail-Closed Superblock / Mount Gate**: If the backing filesystem is remounted read-only (`errors=remount-ro`) or its superblock/header checksum fails, abort automated mutation and escalate rather than guessing.

---

## 4. KiraOS Existing Code Inspection

### 4.1 `src/common/kira_fs_atomic.c` & `include/kira_fs_atomic.h`
- **Strengths**:
  - Crash-consistent atomic primitives: `kira_fs_write_atomic()` (sibling `.tmp.<pid>.<seq>` + `fchmod` + `fsync(fd)` + `rename`/`linkat` + `fsync(dirfd)`), `kira_fs_symlink_swap_atomic()`, `kira_fs_clone_or_copy_atomic()` (`FICLONE` -> hardlink -> buffered copy), `kira_fs_atomic_exchange()` (`renameat2(..., RENAME_EXCHANGE)`).
  - Transactional state commits: `kira_tx_commit()` / `kira_tx_load()` with 64-byte `kira_tx_hdr_t` (`KTX1` magic, CRC32C header, SHA-256 payload, monotonic `epoch_u64 >= min_floor`, 2-barrier fsync, trailing-byte rejection).
  - Inode/content pinning: `kira_objpin_*` (96-byte `kira_objpin_t`, `O_NOFOLLOW | O_CLOEXEC`, `statx` + `FS_IOC_GETVERSION` + `name_to_handle_at` + SHA-256, `0 B` `.bss`, `0 B` heap, bounded `getdents64` directory healing).
- **Gaps**:
  - No mechanism to audit or sweep stale `.tmp.<pid>.<seq>` crash orphans left behind if power fails between `open(O_CREAT)` and `rename()`.
  - No batch directory integrity verifier to check `KTX1` files, unintended hardlink cross-links (`st_nlink > 1`), or directory/symlink cycles.

### 4.2 `src/init/kira_doctor.c` & `include/kira_doctor.h`
- **Strengths**:
  - Clean structured health checks (`kira_doctor_check_t`, `kira_doctor_report_t`), `dry_run`-gated `kira_doctor_self_repair()`, RFC 8259 JSON & text formatters, and `/etc` -> `/var/quarantine/gen-<ts>-e<epoch>` quarantine scope planner (`kira_doctor_validate_heal_scope`, `kira_doctor_plan_quarantine_etc`).
- **Critical Gap**:
  - `kira_doctor_check_filesystem()` **only** checks free space via `statvfs()`. It does not inspect `ST_RDONLY` / kernel error remounts, does not validate `KTX1` transactional files, does not detect `.tmp.*` crash orphans, and does not detect directory loops or hardlink cross-links.

---

## 5. Adversarial 3-Question Self-Q&A

1. **Q: Linux already ships `e2fsck`, `fsck.f2fs`, and `btrfs scrub`. Why build `Kira-FS-RepairCheck` in KiraOS userspace instead of shelling out to `fsck`?**  
   **A:** Block-level `fsck` tools require unmounted partitions (or offline recovery) and know nothing about KiraOS's userspace transactional invariants: `KTX1` header CRC32C/SHA-256/epoch floors, stale `.tmp.<pid>.<seq>` atomic-write orphans, or unintended hardlink cross-links on exclusive state files. Conversely, `Kira-FS-RepairCheck` does **not** attempt to replace block-level `fsck`—it operates above the VFS to detect kernel `ro` error remounts (escalating to offline `fsck` without touching disk) while verifying and safely quarantining KiraOS-owned state directories online.

2. **Q: With `0 B` `.bss` and `0 B` heap, won't a fixed stack-allocated `(dev, ino)` visited table overflow on large directories and miss cycles or cross-links?**  
   **A:** Yes, if unbounded. That is why `Kira-FS-RepairCheck` enforces a strict, explicit **bounded-work contract** (matching `kira_objpin_heal_in_dir`): `max_depth = 16`, `max_entries = 4096` (caller-configurable), and a 512-slot open-addressed `(dev, ino)` hash table (`8 KiB` on caller-owned struct/stack). If the visited table saturates (`> 384` unique dirs/inodes), the checker sets `KIRA_FS_CHK_TRUNCATED` and switches to `KIRA_DOC_DEGRADED` ("scan budget reached; no mutation performed") rather than silently skipping cycle checks or looping infinitely like NT's `QueryLengthOfChain`.

3. **Q: Could sweeping `.tmp.<pid>.<seq>` orphans race with a live process executing `kira_fs_write_atomic()` or `kira_tx_commit()`, causing data loss?**  
   **A:** Yes, if unguarded. `Kira-FS-RepairCheck` prevents this via three independent guards: (a) parse `<pid>` from `.tmp.<pid>.<seq>` and verify the process is not alive (`kill(pid, 0) == -1 && errno == ESRCH`) **and** `mtime` is older than a conservative grace window (e.g., 60 seconds, handling PID reuse); (b) verify `O_NOFOLLOW` + `S_ISREG` + `st_nlink == 1`; (c) default to `dry_run = true` (report-only) and unlink only verified-dead orphans during explicit `kira_doctor_self_repair(..., dry_run = false)`, followed by `fsync(dirfd)`.

---

## 6. Layer-3 KiraOS-First Clean-Room Invention: `Kira-FS-RepairCheck`

### 6.1 Merge Targets & Constraints
- **In-place merge targets (no new standalone binary or bloat):**
  1. `include/kira_fs_atomic.h` & `src/common/kira_fs_atomic.c`: Core bounded storage-integrity scanner and two-phase quarantine/orphan repair primitives.
  2. `include/kira_doctor.h` & `src/init/kira_doctor.c`: `kira_doctor_check_fs_integrity()` storage check + `dry_run`-gated dispatch in `kira_doctor_self_repair()`.
- **Resource & Charter Guarantees:**
  - **`0 B` `.bss`**, **`0 B` heap** (all state in caller-owned structs).
  - **Zero wave-number jargon** in filenames, symbols, structs, comments, or logs.
  - **Strict `O_NOFOLLOW | O_CLOEXEC`** on every descriptor; zero `..` traversal.

### 6.2 Four-Stage Architecture
1. **Stage 0 — Mount & Superblock Fail-Closed Guard**:
   - Calls `statvfs(root_path)` and checks `f_flag & ST_RDONLY`. If a writable KiraOS state mount (`/etc`, `/var/lib/kira`) has flipped read-only (classic ext4/f2fs `errors=remount-ro` dirty-superblock signal), immediately returns `KIRA_FS_STAT_RO_MOUNT` -> `KIRA_DOC_CRITICAL`, `repairable = false`, blocking any repair writes.
2. **Stage 1 — Bounded Cycle & Cross-Link Walk**:
   - Iterative DFS (no unbounded recursion) using `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and `getdents64`, capped at `KIRA_FS_REPAIR_MAX_DEPTH = 16` and caller `max_entries`.
   - Tracks visited `(dev, ino)` pairs in a caller-owned 512-slot open-addressed table (`kira_fs_visited_t`). Detects bind-mount directory cycles immediately without infinite loops, and flags `st_nlink > 1` cross-links on `KTX1` transactional files.
3. **Stage 2 — Transactional (`KTX1`) & Crash-Orphan Verification**:
   - For files matching a caller-specified `KTX1` extension/prefix, runs read-only `kira_tx_load()` verification (magic, exact length, CRC32C, SHA-256, `epoch_u64 >= min_floor`). Records corrupt/stale files in a bounded `kira_fs_finding_t` list (max 32 findings).
   - For `.tmp.<pid>.<seq>` files, checks dead-PID + age grace window (`>= 60 s`) before classifying as a safe-to-reap crash orphan (`KIRA_FS_FIND_DEAD_ORPHAN`).
4. **Stage 3 — Two-Phase Dry-Run & Quarantine-First Repair**:
   - `kira_fs_repair_scan()` is strictly **read-only**.
   - `kira_fs_repair_apply(plan, quarantine_root, dry_run)`:
     - Never runs if Stage 0 flagged `RO_MOUNT` or Stage 1 hit `TRUNCATED`.
     - **Dead `.tmp.*` orphans**: re-verifies `lstat`/`ESRCH`/age and unlinks via `unlinkat(dirfd, name, 0)` + `fsync(dirfd)`.
     - **Corrupt `KTX1` files**: never blindly deletes; atomically moves to `<quarantine_root>/fs-<ts>-e<epoch>/<basename>` (reusing `kira_doctor_plan_quarantine_etc` path hygiene) so forensic recovery remains possible.

### 6.3 Clean-Room C11 API Sketch (Header Additions)
```c
#define KIRA_FS_REPAIR_MAX_FINDINGS 32U
#define KIRA_FS_REPAIR_MAX_DEPTH    16U
#define KIRA_FS_REPAIR_VISITED_CAP  512U

typedef enum {
    KIRA_FS_FIND_NONE = 0,
    KIRA_FS_FIND_RO_MOUNT,
    KIRA_FS_FIND_DIR_CYCLE,
    KIRA_FS_FIND_CROSSLINK,
    KIRA_FS_FIND_TX_CORRUPT,
    KIRA_FS_FIND_TX_STALE_EPOCH,
    KIRA_FS_FIND_DEAD_ORPHAN
} kira_fs_finding_kind_t;

typedef struct {
    kira_fs_finding_kind_t kind;
    uint64_t               ino_u64;
    uint32_t               nlink_u32;
    char                   rel_path[256];
} kira_fs_finding_t;

typedef struct {
    uint32_t          flags;         /* KIRA_FS_SCAN_TRUNCATED, KIRA_FS_SCAN_RO_MOUNT */
    uint32_t          entries_scanned;
    uint32_t          finding_count;
    kira_fs_finding_t findings[KIRA_FS_REPAIR_MAX_FINDINGS];
} kira_fs_repair_plan_t;

int kira_fs_repair_scan(const char *root_dir, uint64_t min_epoch,
                        uint32_t max_entries, kira_fs_repair_plan_t *out_plan);
int kira_fs_repair_apply(const char *root_dir, const char *quarantine_root,
                         const kira_fs_repair_plan_t *plan, bool dry_run,
                         uint32_t *out_repaired);
```

---

## 7. Honest Peer-Reward Evaluation & Verdict

- **Peer-Reward Score:** **84 / 100**
  - **Strengths (+):** Directly closes a real blind spot in `kira_doctor.c` (free-space-only checks), reuses existing `kira_tx_load`/`O_NOFOLLOW`/`getdents64`/quarantine infrastructure in-place, guarantees `0 B` `.bss` and `0 B` heap, and avoids every major historical `fsck` hazard (infinite cluster loops, destructive auto-fix on corrupt superblocks, and blind deletion of corrupt state).
  - **Deductions (-16):** Does not replace kernel/block-level `e2fsck`/`fsck.f2fs` for raw inode/extent corruption (by design), and the fixed 512-slot visited table trades complete coverage on massive (>4K-entry) directories for bounded zero-heap predictability.
- **Verdict:** **`BUILD_NEXT`** — High-leverage, low-risk (~300 LOC C11) hardening addition to merge into `kira_fs_atomic.c` and `kira_doctor.c` in the next storage/init reliability pass, right after active core boot/shell priorities.
<!-- END R10 -->
