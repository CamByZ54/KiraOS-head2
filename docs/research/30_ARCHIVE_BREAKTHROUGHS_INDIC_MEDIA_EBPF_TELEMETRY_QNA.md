# Study 30: 3-Layer Archive Breakthroughs — Bilingual Indic GPU Text, Zero-Copy Media & eBPF Telemetry (`Uniscribe`, `WDM ksfilter`, `WMI/WBEM`)

**Date:** 2026-12-08 | **Target:** KiraOS `v0.1.0-alpha` | **Mode:** 2.4 GB Archive Clean-Room Deep-Dive (`zipfile`) + 2026 Internet Frontier + 2-Critic Peer-Reward Scoring (`0–100`)

---

## 1. Peer-Rewarded Scoreboard (Graphics, Media & Observability Inventions)

| Rank | Invention | Archive Mechanism Studied (Exact Paths) | 2026 Frontier | Systems | Security/PC | **Composite** | Verdict & Critic Trims |
| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **1** | **`N3` KiraAksharaGPU** (Bilingual Indic+English Zero-Copy GPU Text) | `nt5src` `public/sdk/inc/usp10.h`, `windows/core/cslpk/lpk/lpk_usp.cxx` | [Slug Patent Public Domain (Mar 2026)](https://daily.dev/posts/a-decade-of-slug-nefs0ncyl), [HarfBuzz 14–15 `libharfbuzz-gpu`](https://www.phoronix.com/news/HarfBuzz-14.0-Released), [HarfRust](https://github.com/harfbuzz/harfrust/releases) | 86 | 72 | **79.0** | **BUILD_NEXT** — Keep shaping in HarfBuzz; ship bounds-checked MSDF atlas first, then Slug Bézier SSBOs for Devanagari conjuncts/matras |
| **2** | **`N7` Zero-Copy eBPF-to-KiraMCP Telemetry Fabric** | `nt5src` `admin/wmi/wbem/winmgmt/ess3/binding.cpp`, `esscomp/stdcons/scrcons/` | [`BPF_MAP_TYPE_RINGBUF`](https://docs.kernel.org/bpf/ringbuf.html), [BTF](https://docs.kernel.org/bpf/btf.html), [OpenTelemetry OBI](https://opentelemetry.io/blog/2026/obi-goals/), [Isovalent 2026](https://isovalent.com/blog/post/networking-and-ebpf-predictions-for-2026/) | 76 | 80 | **78.0** | **BUILD_NEXT** — Enforce per-capsule allowlists and scrub `argv`/`env` to prevent cross-tenant secret leaks; zero persistent exec consumers |
| **3** | **`N4` `kira_tensor_graph`** (Unified DMA-BUF Media, Compositor & AI Graph) | `nt5src` `drivers/ksfilter/ks/{connect,alloc,irp}.c`, `shpipe.cpp`, `ksproxy/ksalloc.cpp` | [PipeWire 1.6 Explicit Sync](https://docs.pipewire.org/devel/video-src-sync_8c-example.html), [Vulkan Video (Nov 2026)](https://www.khronos.org/blog/vulkan-video-acceleration-comes-to-browsers) | 79 | 61 | **70.0** | **DEFER_TRIM** — GPU tiled modifiers (CCS/AFBC) break raw NHWC aliasing & stalled `T_INFER` can deadlock `T_PRESENT`; add timeout-isolated blit fallback |

---

## 2. Deep Clean-Room Architectural Lessons

1. **First-Class Hindi/Devanagari + English Typography (`N3` `KiraAksharaGPU`)**: NT Uniscribe (`usp10.h`, `lpk_usp.cxx`) bound complex Indic shaping to stateful GDI `HDC`/`SCRIPT_CACHE` locks and threw `USP_E_SCRIPT_NOT_IN_FONT` fallback stalls. With Eric Lengyel's Slug Bézier patent entering the public domain in March 2026 and HarfBuzz 15 enabling 24-bit beyond-64k glyph IDs, KiraOS can pair a unified 24-bit Latin+Devanagari namespace with a lock-free `shm_akshara_cache` and MSDF+Slug GPU rendering — delivering razor-sharp *matras*, *halant* corners, and continuous *shirorekha* at 120 Hz.
2. **Zero-Persistence Self-Describing Telemetry (`N7` `eBPF -> KiraMCP`)**: NT WMI's persistent filter-to-consumer bindings (`scrcons`, `cmdlineconsumer`) turned OS telemetry into malware's favorite fileless backdoor. Reflecting signed eBPF BTF structs over read-only `mmap` `BPF_MAP_TYPE_RINGBUF` straight into ephemeral, strictly read-only `KiraMCP v2` JSON Schemas gives `kira-shell` and `kira-ai` sub-millisecond hardware awareness with zero root polling and zero WMI-style persistence surface.
3. **Fault-Isolated User-Space Media Graphs (`N4` Lessons)**: WDM Ring-0 `ksfilter` proved why third-party media graphs must NEVER live in Ring 0 (`DISPATCH_LEVEL` IRP cancellation & MDL races caused BSODs). User-space PipeWire 1.6 + `SPA_META_SyncTimeline` + Vulkan Video delivers zero-copy fault isolation; AI vision fan-out must isolate `T_INFER` timeouts so inference can never stall `T_PRESENT` display scanout.
