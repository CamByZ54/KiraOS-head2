# Subsystem 14: Audio Stack & Low-Latency Media Routing — NT `KS`/`KMixer`/`PortCls` vs Linux `ALSA`/`PipeWire` & KiraOS

> **Clean-Room Research Provenance & Scope**
> Produced under strict clean-room rules by inspecting high-level directory layouts and subsystem boundaries in archival MS-DOS 4.0
> (`v4.0/src/MAPPER/BEEP.ASM`) and Windows XP SP1 (`drivers/ksfilter/ks/`, `drivers/wdm/audio/backpln/portcls/`,
> `drivers/wdm/audio/filters/kmixer/`, `drivers/wdm/audio/sysaudio/`, `drivers/wdm/audio/legacy/wdmaud.*`, `drivers/wdm/audio/drm/`,
> `multimedia/directx/dsound/`, `multimedia/media/winmm/`) read on-demand via Python `zipfile` without extracting archives.
> Cross-referenced read-only against KiraOS `v0.1.0-alpha` (`include/kira_audio.h`, `kira_alsa.h`, `kira_pipewire.h`, `kira_mixer.h`,
> `kira_abuf.h`, `kira_avrcp.h`). Zero proprietary code, comments, or struct definitions are reproduced.

## 1. Architectural Layering Comparison

| Audio Layer | MS-DOS 4.0 | Windows NT 5.x (WDM / KS) | Modern Linux (`ALSA` + `PipeWire`) | KiraOS `v0.1.0-alpha` Actual State |
|---|---|---|---|---|
| **Hardware / DMA** | Direct PIT/PPI port I/O (`BEEP.ASM`), single-app lock | `PortCls` (`wavecyc`, `wavepci`, `topology`) + miniport | `ALSA` kernel PCM + zero-copy `mmap` DMA ring | `kira_alsa.h`: `/proc/asound/cards` + power-of-2 hw negotiator (no `ioctl`/`mmap` yet) |
| **Graph & Mixing** | None (single speaker / exclusive Sound Blaster IRQ) | Kernel `SysAudio` graph + `KMixer` (`mix.c`, `fpconv.c`, `filt3d.c`) | User-space `PipeWire` DAG + `SPA` over `memfd` rings | `kira_pipewire.h` (SPA-POD + 64-node DAG) & `kira_mixer.h` (16-ch f32 + soft-clip) |
| **Legacy & Game API** | Direct hardware / BIOS ticks | `WinMM` -> `wdmaud.drv`/`.sys`; `DirectSound` -> `KS`/`KMixer` | `pipewire-pulse`/`-alsa`/`-jack`; Proton `WASAPI` -> PW | `kira_audio.h` probes PW/PA/ALSA sockets + S16 mix; not yet daemon-wired |
| **Ring Buffer & RT** | Polling / busy-wait timer loops | IRP streaming + `KMixer` DPCs (`DISPATCH_LEVEL`) | Lock-free SPSC rings + `RTKit`/`SCHED_FIFO` + `eventfd` | `kira_abuf.h`: power-of-2 S16 ring + xrun stats (plain `uint64_t`; no atomics/RT) |
| **BT & Hot-Switch** | N/A | PnP removal invalidates open `KS` pin handles | `BlueZ` A2DP/AVRCP + `WirePlumber` seamless reroute | `kira_pipewire.h` hotplug sink reroute + `kira_avrcp.h` 16-player & 0..127 vol sync |

## 2. KiraOS `v0.1.0-alpha` Audio Module Audit (Read-Only)

| Module (`include/` + `src/`) | Implemented Scope | Verified Gaps for Live Audio |
|---|---|---|
| `kira_audio.h` / `.c` (438 LOC) | Backend probe (`/proc/asound/cards`, `/dev/snd`, PW/PA sockets), master volume/mute, S16 2-src mix | No live daemon socket client; S16-only mixer helper |
| `kira_alsa.h` / `.c` (414 LOC) | Card parser, `hw:`/`plughw:` formatter, power-of-2 `period_frames` (`[32, 16384]`) & `periods` (`[2, 8]`) | Pure metadata/negotiator; zero `SNDRV_PCM_IOCTL_*` or `mmap` DMA calls |
| `kira_pipewire.h` / `.c` (1141 LOC) | 8-byte aligned SPA-POD codec, 64-node/128-link DAG, DFS cycle check, topo sort, hotplug sink reroute | In-memory planner only; not wired to `pipewire-0` Unix socket or `memfd` |
| `kira_mixer.h` / `.c` (620 LOC) | 16-ch stereo float32 mix, constant-power/linear pan, soft-clip limiter (`0.85f`), peak/RMS dBFS, linear SRC | Linear SRC only (aliasing >12 kHz for AAA); no SIMD/polyphase filter |
| `kira_abuf.h` / `.c` (402 LOC) | Power-of-2 S16 ring, wrap-around `memcpy`, `zero_pad_underrun`, xrun & watermark telemetry | Plain `uint64_t` cursors (no `<stdatomic.h>` acquire/release or cache-line pad) |
| `kira_avrcp.h` / `.c` (983 LOC) | 16-player focus/MRU registry, AVRCP 1.6 AV/C ops (`0x44`–`0x4C`), 0..127 <-> 0..100% vol sync | Standalone controller; not yet bridged to BlueZ D-Bus or `kira_mixer_t` |

## 3. Six Deep Self-Q&A Analyses

### Q1: Why did Windows NT 5.x move audio mixing into the kernel (`KMixer`/`PortCls`/`KS`), and why do modern Linux and KiraOS keep mixing in user-space (`PipeWire` over `ALSA` mmap/DMA)?

**Answer:**
MS-DOS had no shared audio stack: `BEEP.ASM` programmed the PC speaker timer directly, and games claimed Sound Blaster DMA/IRQ
lines exclusively, making concurrent audio impossible. Windows NT 5.x solved multi-client sharing via **Kernel Streaming (`ks`)**:
- **`PortCls` (`backpln/portcls/ports/`)**: Factored hardware drivers into reusable class port drivers (`wavecyc` for cyclic DMA,
  `wavepci` for scatter-gather PCI, `topology` for hardware mixer controls, `midi`/`dmus`) paired with thin vendor miniports.
- **`SysAudio` & `WDMAud` (`sysaudio/`, `legacy/wdmaud.*`)**: Built a virtual kernel filter graph and bridged legacy `WinMM`
  (`waveOut`/`mixer`) calls through `wdmaud.drv` -> `wdmaud.sys` into `KS` IRPs.
- **`KMixer` (`filters/kmixer/`)**: Performed multi-stream mixing, sample-rate conversion, 3D HRTF (`filt3d.c`, `iir3d.c`), and
  MMX/float conversion (`mmx.c`, `fpconv.c`) inside Ring 0.

NT placed `KMixer` in kernel space because 1990s x86 CPUs had high user/kernel context-switch costs, no deterministic user-mode RT
scheduling, and a need to feed cyclic DMA rings directly from kernel DPCs. That design carried three steep penalties:
1. **Fault & Security Blast Radius**: Complex DSP, third-party global effects (`filters/gfx`), and DRM (`wdm/audio/drm`) executed
   in Ring 0, turning buffer or float bugs into kernel BugChecks.
2. **Coarse DPC Latency**: `KMixer` batched work on fixed kernel timer/DPC ticks (~10–30 ms default), where unrelated storage or
   network DPCs could starve audio globally.
3. **Rigid Policy**: Changing mixing algorithms or routing policy required kernel driver updates.

Modern Linux (and Windows Vista+'s shift to user-space WASAPI/AudioDG) inverted this cleanly: the **kernel (`ALSA`)** owns only DMA
ring allocation, hardware clocks, and `mmap`-able PCM pages, while **user-space (`PipeWire`)** owns the routing DAG, format
conversion, resampling, and mixing over shared `memfd` buffers and `eventfd` wakeups. A crashing DSP filter or Bluetooth codec
restarts cleanly without panicking the kernel. KiraOS mirrors this split across `kira_alsa.h` and `kira_pipewire.h`/`kira_mixer.h`.

### Q2: How do lock-free ring buffers, quantum/period scheduling, XRUN recovery, and real-time priority (`RTKit`/`SCHED_FIFO`) outperform NT `KMixer` DPC latency?

**Answer:**
In NT 5.x, `WinMM` and `DirectSound` clients submitted IRPs to `KMixer`, which mixed on kernel DPCs (`DISPATCH_LEVEL`). DPCs
preempted user threads, but they were non-preemptible by other DPCs and could not isolate a low-latency game stream from a 30 ms
notification stream without reconfiguring the hardware pin.

`PipeWire` replaces IRP chains with **clock-driven quantum scheduling** and **lock-free SPSC rings**:
- **Single-Wakeup Graph Execution**: The ALSA hardware driver node drives the graph clock. Every quantum (at 48 kHz: 64 frames =
  1.33 ms for competitive gaming/pro-audio, 256 frames = 5.33 ms for desktop, 1024 frames = 21.33 ms for battery saving), PipeWire
  walks the topologically sorted DAG (`kira_pw_graph_topo_sort()`), wakes each client once via `eventfd` into a `SCHED_FIFO` thread
  (granted safely via `RTKit` + `RLIMIT_RTTIME` watchdog), and commits directly to the `ALSA` `mmap` ring.
- **Lock-Free SPSC & Deterministic XRUN Handling**: Audio RT threads must never call `malloc()`, acquire blocking mutexes, or
  perform file I/O. Lock-free SPSC ring buffers use power-of-two bitmasking and acquire/release atomic cursors (`read_pos`/`write_pos`).
- **Graceful Glitch Recovery**: On underrun, the consumer zero-pads the shortfall immediately (`zero_pad_underrun`) and increments
  xrun telemetry rather than blocking; on ALSA `EPIPE`, the driver resets (`snd_pcm_prepare`) and optionally steps up the dynamic
  quantum to stop cascading glitches.

**KiraOS Audit**: `kira_alsa_negotiate_hw()` enforces power-of-two `period_frames` and `periods`, and `kira_abuf_t` tracks
`underrun_events`, `overrun_events`, and high/low watermarks. However, `src/kira_abuf.c` currently uses plain non-atomic `uint64_t`
cursors with zero `<stdatomic.h>` fences, and none of the audio modules request `SCHED_FIFO` or `RTKit` elevation yet.

### Q3: How should per-app volume, sample-rate conversion (SRC), and exclusive-mode passthrough work for AAA gaming (Proton/Wine `WASAPI`/`DirectSound` -> `PipeWire`)?

**Answer:**
In NT 5.x, `DirectSound` (`multimedia/directx/dsound/dsound/`) split into emulated paths (routed through `KMixer` with software
SRC/mixing) and hardware-accelerated paths (direct `KS` pins to hardware voices). `WinMM`/`KMixer` lacked per-app volume—adjusting
mixer lines mutated global hardware gain—and `KMixer`'s fixed pin rate forced unnecessary resampling whenever a 44.1 kHz game met a
48 kHz DAC.

For AAA gaming under Proton/Wine on KiraOS, Wine maps `DirectSound` and `WASAPI` (shared and exclusive) onto `PipeWire`
(`winepulse`/`pipewire-pulse` or native `PipeWire`):
1. **Per-App Float32 Gain & Headroom**: Each `STREAM_OUTPUT` node holds independent linear/cubic gain and mute state
   (`kira_pw_node_t.volume`, `kira_mixer_channel_t.gain/pan/solo`) mixed in 32-bit float (`kira_mixer_mix_f32`). A C1-continuous
   soft-clip limiter (`KIRA_MIXER_LIMITER_SOFT_KNEE`, threshold `0.85f`) prevents harsh clipping when game audio, voice chat, and
   system alerts sum above `0 dBFS`.
2. **Dynamic Rate Switching vs Quality SRC**: When a single game or pro-audio stream runs at 44.1 kHz or 96 kHz, the graph should
   switch the ALSA sink's native clock (`allowed-rates`) to avoid SRC entirely. When mixed streams disagree (44.1 kHz music + 48 kHz
   game), windowed-sinc or polyphase SRC is required—`kira_mixer_resample_linear()` suffices for UI chimes and tests, but linear
   interpolation introduces audible aliasing above ~12 kHz for AAA audio.
3. **Exclusive-Mode Passthrough**: Games requesting `WASAPI` exclusive mode or HDMI compressed bitstream (AC3/DTS/Atmos) should
   bypass software mixing and limiting via a direct `hw:card,dev` link (`kira_alsa_format_device_name(..., plughw=false)`) with
   `node.exclusive = true`, releasing the lock cleanly on focus loss or process exit.

### Q4: How do Bluetooth A2DP/AVRCP and default-sink hot-switching work without crashing active game streams?

**Answer:**
Under NT 5.x `KS`/`DirectSound`, unplugging a USB DAC or switching default outputs invalidated open `KS` pin handles
(`STATUS_DEVICE_REMOVED`), frequently freezing or silencing DirectSound games that lacked device-loss re-enumeration.

Modern `PipeWire` + `BlueZ` decouples **application streams** from **physical sinks** in the routing graph:
- **Graph-Level Seamless Reroute**: Game streams attach to logical `STREAM_OUTPUT` nodes with `follow_default = true`, never
  directly to an ALSA `hw:` fd. On Bluetooth or USB-C connect (`kira_pw_graph_hotplug_sink_connect()`) or disconnect
  (`kira_pw_graph_hotplug_sink_disconnect()`), the router atomically rewires links to the highest-priority active sink, checks
  acyclicity (`kira_pw_graph_would_create_cycle()`), and recomputes topological order (`kira_pw_graph_topo_sort()`).
- **Virtual Null-Sink Safety Net**: If zero physical sinks remain, streams reroute to a clock-paced silent virtual sink
  (`KIRA_PW_TRANSPORT_VIRTUAL`) so the game's audio callback keeps draining without stalling frame pacing.
- **Decoupled A2DP Latency & AVRCP Control Plane**: Bluetooth A2DP (SBC/AAC/LDAC) adds 80–200 ms of radio/codec delay; the sink
  reports accurate latency (`KIRA_PW_SPA_PROP_latency`) for A/V lip-sync. Meanwhile, `kira_avrcp.h` isolates control-plane media
  sessions (up to 16 players, auto-focus on play, MRU fallback, AV/C pass-through ops `0x44`–`0x4C`) and bidirectional Absolute
  Volume sync (`0..127` AVRCP <-> `0..100%` system volume) off the RT PCM path so BlueZ/D-Bus jitter never causes xruns.

### Q5: How do multi-device clock domains and drift compensation compare between NT `KS` Master Clocks and `PipeWire` adaptive resampling?

**Answer:**
Every physical DAC/ADC (motherboard HDA, USB-C DAC, HDMI audio, Bluetooth headset) has its own quartz oscillator that drifts by
20–100 ppm relative to every other clock. NT 5.x exposed a `KS` Master Clock (`ks/clock.c`, `kmixer/clock.c`, `dsclock.cpp`),
forcing slave streams or capture-to-playback loops to suffer periodic sample slips or audible clicks when two unsynchronized
endpoints interacted.

`PipeWire` solves multi-clock drift cleanly in user-space via **DLL-tracked adaptive resampling**:
- **Single Driver Clock per Island**: One hardware sink acts as the **driver node** for each connected graph island, exporting
  monotonic hardware frame position and `CLOCK_MONOTONIC` timestamps.
- **Continuous Fractional Rate Matching**: Follower nodes (e.g., USB microphone capturing into a game while playing to Bluetooth
  A2DP) run a delay-locked loop (DLL) measuring buffer fill drift (`kira_abuf_fill_permille()` / `kira_abuf_buffered_us()`) and
  apply tiny fractional rate adjustments (`1.0 +/- 0.0002`) in the resampler—eliminating periodic xruns without audible pitch shift.

### Q6: What are the concrete clean-room engineering takeaways and wiring gaps for KiraOS `v0.1.0-alpha`?

**Answer:**
Auditing all six KiraOS audio modules confirms clean pure-C11 building blocks, **but zero live daemon wiring**: none of the six
modules are linked into `kira-init`, `kira-wm`, or a dedicated `kira-audio` daemon yet, and none perform real `ioctl`/`mmap` ALSA
I/O or PipeWire Unix-socket transport. Closing the gap requires five targeted steps:
1. **True Lock-Free SPSC in `kira_abuf.c`**: Convert `write_pos` and `read_pos` to `_Atomic uint64_t` with acquire/release memory
   order and 64-byte cache-line padding between producer and consumer cursors (matching `kira_ring_mpsc.c`).
2. **Dedicated `kira-audio` RT Daemon**: Wire `kira_pipewire_t`, `kira_mixer_t`, `kira_abuf_t`, and `kira_avrcp_controller_t` into
   a user-space daemon whose render loop runs under `SCHED_FIFO` (priority 70, `RLIMIT_RTTIME` = 200 ms) while `kira-ctl` IPC,
   AVRCP, and hotplug run on a normal-priority `epoll` loop.
3. **Real ALSA `mmap` Backend + Virtual Null Sink**: Extend `kira_alsa.c` with `SNDRV_PCM_IOCTL_*` / `mmap` driven by
   `kira_alsa_negotiate_hw()`, plus a timer-paced `KIRA_PW_TRANSPORT_VIRTUAL` dummy sink so active Proton/Wine games never stall.
4. **Adaptive Quantum & Polyphase SRC**: Add dynamic quantum stepping (`64`–`1024` frames on consecutive `underrun_events`) and a
   4-tap Hermite or windowed-sinc resampler alongside `kira_mixer_resample_linear()` for AAA mixed-rate and clock-drift matching.
5. **Single Volume Authority**: Bind `kira_avrcp_set_volume_percent()` / `kira_avrcp_set_volume_avrcp()` events directly to the
   active sink's `kira_pw_node_t.volume` and `kira_mixer_set_master_gain()` so BT buttons, UI, and mixer gain stay strictly in sync.

## 4. Clean-Room Invariants Checklist for KiraOS `v0.1.0-alpha`

- [ ] **Zero Ring-0 Mixing**: Keep mixing, SRC, soft-clip limiting, and Bluetooth codecs strictly in user-space; kernel touches only ALSA DMA rings and `mmap` pages.
- [ ] **Hard RT Callback Hygiene**: Audio render thread uses `SCHED_FIFO` + `RLIMIT_RTTIME`, lock-free `_Atomic` SPSC rings (`kira_abuf_t`), zero `malloc()`, zero blocking locks, and zero syscalls except `eventfd`/DMA commit.
- [ ] **Power-of-Two DMA & Ring Alignment**: Enforce power-of-two `period_frames`, `periods`, and `capacity_frames` across `kira_alsa.h` and `kira_abuf.h` for branchless bitmask wrap-around.
- [ ] **Float32 Internal Bus + Soft-Clip Limiter**: Mix all streams in float32 with per-app gain/mute (`kira_mixer_mix_f32`) and C1 soft-clip limiting before S16/S24/S32 quantization; bypass mixer cleanly in exclusive passthrough mode.
- [ ] **Crash-Proof Hot-Switch & Null Sink**: Route `follow_default` streams atomically on sink connect/disconnect (`kira_pw_graph_hotplug_sink_*`), verify DAG acyclicity, and fall back to a virtual null sink when zero physical outputs exist.
- [ ] **Clock-Drift & Latency Reporting**: Report accurate endpoint delay (`KIRA_PW_SPA_PROP_latency`) for A2DP/HDMI lip-sync and track fill-level drift (`kira_abuf_fill_permille()`) for adaptive resampling.
- [ ] **Decoupled Control Plane**: Isolate AVRCP 1.6 transport commands, 0..127 absolute volume sync (`kira_avrcp.h`), and SPA-POD metadata parsing on the non-RT control loop.
