# 51 — 3-Layer Archive Breakthroughs Cycle 5 Audit (`N42`, `N36`, `N40`, `N34`, `N38`) & 10-Invention Peer-Reward Scoreboard

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (strictly 6-binary pure C11 — zero 7th daemon) | **Clean-Room Policy:** Zero proprietary code copied from `nt5src-master.zip` or `MS-DOS-main.zip`.

---

## 1. `N42` `KiraSecureIME` — Compositor-Gated Ephemeral Indic/Bilingual IME (**84.5/100 — `BUILD_NOW` #4**)
- **Layer 1 (Archive — `nt5src` `windows/feime/`):** `IMM32` loaded third-party IME DLLs directly into target processes (`HIMC` per-window input context), creating an in-process keylogging/RCE surface, focus-switch composition corruption, and password-field leakage.
- **Layer 2 (2025–2026 Frontier):** Wayland `text-input-v3` + `input-method-v2`, Apple [`InputMethodKit`](https://developer.apple.com/documentation/inputmethodkit), Android [`InputMethodService`](https://developer.android.com/develop/ui/views/touch-and-input/creating-input-method) + [`EditorInfo`](https://developer.android.com/reference/android/view/inputmethod/EditorInfo) + ICU [`Transliterator`](https://developer.android.com/reference/android/icu/text/Transliterator).
- **Layer 3 (KiraOS-First Novel Invention):** **`KiraSecureIME`** (`~480 LOC` trimmed in `kira-compositor` + `kira-ai`). Compositor-enforced Secure-Input gate hard-cuts all IME keystroke routing whenever a focused surface declares `CONTENT_PURPOSE_PASSWORD` (zero opt-in bypass), paired with an ephemeral zero-log RAM ring for Hindi/Devanagari + English phonetic transliteration (`explicit_bzero` on commit or focus loss).

## 2. `N36` `CapShard-LSM` — Capability-Partitioned Hybrid Inverted + 1-Bit Vector LSM (**76.5/100 — `BUILD_NEXT`**)
- **Layer 1 (Archive — `nt5src` `inetsrv/query/`):** Indexing Service used a 3-tier word-list -> shadow-index -> master-index LSM merge with out-of-proc `IFilter` workers, but suffered I/O storms, catalog corruption, and cross-ACL metadata leaks.
- **Layer 2 (2025–2026 Frontier):** WWDC26 Spotlight ([Apple WWDC26](https://developer.apple.com/wwdc26/guides/ios/)), Linux `fanotify` `FAN_PRE_ACCESS` ([LWN 1075829](https://lwn.net/Articles/1075829/)), Tantivy BM25+RRF ([CameoDB](https://cameodb.com/blog/search-everything-full-text-indexing-with-tantivy.html)), `EdgeVDB` (`0.994 recall@10`, `0.48–0.72 ms`, [arXiv:2612.07423](https://arxiv.org/html/2612.07423v1)).
- **Layer 3 & Verdict (`BUILD_NEXT`):** Partitioning L0/L1/L2 shards by Landlock/capability domain inside `kira-ai` with ephemeral BlastDoor parsers prevents cross-app RAG leaks; fold into existing `P9`/`D10` Delta RAG rather than creating a second index format.

## 3. `N40` `Kira-VSyncGate` (`69.0/100 — DEFER`), `N34` `KiraVoiceGuard` (`66.0/100 — DEFER`) & `N38` `Kira-ABI Gate` (`56.0/100 — CUT_TRAP`)
- **`N40` `Kira-VSyncGate` (`multimedia/dshow`):** DirectShow's `IMemAllocator` + `IReferenceClock` suffered in-process codec RCE and graph deadlocks. Modern [PipeWire DMA-BUF](https://eh5.pages.freedesktop.org/pipewire/page_dma_buf.html) + [Android Codec2](https://developer.android.com/media/platform/in-process-codecs) + [Apple CoreMedia](https://developer.apple.com/documentation/coremedia) already solve zero-copy media graphs. **Verdict (`DEFER`):** Do not reinvent PipeWire SPA in `kira-compositor`; keep only the `CLOCK_MONOTONIC_RAW` vblank drift contract.
- **`N34` `KiraVoiceGuard` (`enduser/speech`):** SAPI 5 shared recognizers leaked mic audio across apps and relied on brittle CFG grammars. Modern [Apple `SpeechAnalyzer`](https://developer.apple.com/documentation/speech/speechanalyzer) and [Moonshine v2](https://arxiv.org/pdf/2602.12241) (Feb 2026) prove streaming low-latency on-device ASR. **Verdict (`DEFER`):** At `~1,130 LOC` + model weights, defer until KiraOS ships an optional ASR pack; reuse existing `C13` hardware privacy dot first.
- **`N38` `Kira-ABI Gate` (`base/mvdm` + `MS-DOS v4.0-ozzie`):** NTVDM/WOW32 BOP traps created chronic kernel privilege escalation. Modern [Linux SUD](https://man7.org/linux/man-pages/man2/PR_SET_SYSCALL_USER_DISPATCH.2const.html), [Wine 11.0](https://gitlab.winehq.org/wine/wine/-/releases/wine-11.0) WoW64+NTSYNC, and [FEX-Emu](https://github.com/FEX-Emu/FEX) already handle cross-ABI dispatch. **Verdict (`CUT_TRAP`):** Wrapping Win32 hot-path syscalls in a custom `SIGSYS` SUD dispatcher adds `1–2 µs/call` latency that degrades AAA frame pacing and duplicates Wine 11.0; salvage only `mseal` trampoline hardening.

---

## Wave 17 Full 10-Invention Peer-Reward Scoreboard (`0–100`)

| Rank | ID | Novel Invention | Target Binary | Critic A (Sec/Kernel) | Critic B (Perf/ROI) | Avg /100 | Verdict | Sharpest Guardrail / Trim |
| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **1** | `N39` | **`KiraCrashPoint`** | `kira-init`, `kira-ctl` | 91 | 90 | **90.5** | **`BUILD_NOW`** | Max-1 auto-rollback per boot epoch; zero register/stack dumps |
| **2** | `N35` | **`Kira-MTR`** | `kira-compositor`, `kira-shell` | 88 | 89 | **88.5** | **`BUILD_NOW`** | Fixed 4 KiB `F_SEAL_WRITE` `memfd`, WCAG `>=4.5:1` pre-check |
| **3** | `N41` | **`EF-LSQ`** | `kira-init`, `kira-ctl` | 86 | 85 | **85.5** | **`BUILD_NOW`** | Trim multi-node Raft; keep local 6-daemon epoch fencing (~450 LOC) |
| **4** | `N42` | **`KiraSecureIME`** | `kira-compositor`, `kira-ai` | 87 | 82 | **84.5** | **`BUILD_NOW`** | Hard-cut IME on password surfaces; `explicit_bzero` preedit buffer |
| **5** | `N33` | **`KiraCompatCapsule`** | `kira-run`, `kira-pkg` | 81 | 79 | **80.0** | **`BUILD_NEXT`** | Enforce `NOTIF_ID_VALID` + Landlock `dirfd` confinement |
| **6** | `N36` | **`CapShard-LSM`** | `kira-ai`, `kira-ctl` | 78 | 75 | **76.5** | **`BUILD_NEXT`** | Fold capability sharding into existing `P9`/`D10` Delta RAG |
| **7** | `N37` | **`Kira-MOC`** | `kira-pkg`, `kira-run` | 74 | 71 | **72.5** | **`DEFER`** | Overlaps `N29` `KiraTxPkg`; defer until remote sync ships |
| **8** | `N40` | **`Kira-VSyncGate`** | `kira-compositor`, `kira-run` | 70 | 68 | **69.0** | **`DEFER`** | Reuse PipeWire DMA-BUF; keep monotonic vblank drift check only |
| **9** | `N34` | **`KiraVoiceGuard`** | `kira-ai`, `kira-compositor` | 67 | 65 | **66.0** | **`DEFER`** | High LOC + ASR weights; reuse `C13` privacy dot first |
| **10** | `N38` | **`Kira-ABI Gate`** | `kira-run` | 58 | 54 | **56.0** | **`CUT_TRAP`** | `1–2 µs` `SIGSYS` hurts gaming & duplicates Wine 11.0 WoW64 |
