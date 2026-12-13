# 52 — Cross-OS Cycle 6 Core/Perf/Security Winners (`Q3`, `Q1`, `Q5`, `Q7`)

**Date:** 2026-12-09 | **Target:** KiraOS `v0.1.0-alpha` (strictly 6-binary pure C11: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl` — zero 7th daemon)

---

## 1. `Q3` — iOS 18/26 `BGProcessingTask` Opportunistic Gate + Hardware Memory Safety (CET/MTE) (**92.5/100 — `BUILD_NOW` #1**)
- **2025–2026 Frontier:** iOS 26 pairs discretionary [`BGProcessingTask`](https://developer.apple.com/documentation/backgroundtasks/bgprocessingtask) (charging + idle + thermal gates) with [`BGContinuedProcessingTask`](https://developer.apple.com/documentation/backgroundtasks/bgcontinuedprocessingtask) and always-on synchronous Enhanced MTE; Linux x86_64 supports userspace Intel CET Shadow Stack (`user_shstk`, `ARCH_SHSTK_ENABLE`/`ARCH_SHSTK_LOCK`), reinforced by the [OpenSSF C/C++ Compiler Hardening Guide](https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html).
- **Clean-Room C11 Design (~365 LOC across `kira-init`, `kira-ai`, `Makefile`):**
  - `kira-init` polls sysfs AC power + thermal headroom + CPU load and gates heavy `kira-ai` background RAG compaction/vacuum under `SCHED_IDLE` + `IOPRIO_CLASS_IDLE` with checkpointable chunks.
  - All 6 binaries compile with `-fcf-protection=full` (x86_64) + runtime `ARCH_SHSTK_LOCK` (graceful no-op on non-CET hosts) and a `readelf` CI check in `kira-security-gate.sh`.

## 2. `Q1` — Linux 6.13–6.18+ `MADV_GUARD_INSTALL` & `io_uring` Registered Fixed Buffers (**90.5/100 — `BUILD_NOW` #2**)
- **2025–2026 Frontier:** Linux 6.13/6.15 introduced lightweight PTE guard pages via `MADV_GUARD_INSTALL` (102) / `MADV_GUARD_REMOVE` (103) without VMA splitting ([LWN 998990](https://lwn.net/Articles/998990/)); glibc 2.42+ uses it for thread stack guards! Linux 6.14–6.16 added partial `IORING_REGISTER_CLONE_BUFFERS`, `RWF_DONTCACHE`, and FUSE-over-`io_uring` ([KernelNewbies 6.14](https://kernelnewbies.org/Linux_6.14), [KernelNewbies 6.15](https://kernelnewbies.org/Linux_6.15)).
- **Clean-Room C11 Design (`kira-run`, `kira-ai`):**
  - **Immediate Seccomp Fix:** Explicitly allow `madvise(..., MADV_GUARD_INSTALL | MADV_GUARD_REMOVE)` in `kira-run` seccomp-BPF profiles so glibc 2.42+ threads never crash with `EPERM`.
  - Use `MADV_GUARD_INSTALL` around `kira-ai` KV-cache/arena boundaries (zero `max_map_count` pressure) and a bounded 16–32 MB `IORING_REGISTER_BUFFERS2` + `RWF_DONTCACHE` ring for multi-GB GGUF streaming without desktop page-cache thrash.
  - **Trap Avoided:** Do not build a custom FUSE passthrough daemon or pin entire multi-GB models in `RLIMIT_MEMLOCK`.

## 3. `Q5` — ChromeOS TPM2 NV-Index Monotonic Anti-Rollback Counters (**87.5/100 — `BUILD_NOW` #3**)
- **2025–2026 Frontier:** ChromeOS [`vboot_reference`](https://chromium.googlesource.com/chromiumos/platform/vboot_reference/+/main/firmware/2lib/include/2struct.h) stores packed 32-bit monotonic floors (`secdata_firmware`/`secdata_kernel`) in TPM2 NV storage and issues `TPM2_NV_WriteLock` per boot session; Nov–Dec 2026 commits hardened TPM response unmarshaling against buffer overflows, and `CVE-2025-6177` proved recovery shells must never bypass rollback policy.
- **Clean-Room C11 Design (~520 LOC in `kira-init` + `kira-pkg`):**
  - Single NV index `0x01400401` storing packed `KIRA_RB_PACK(kernel_ver, pkg_ver)` over `/dev/tpmrm0` ([Linux Stable ABI](https://docs.kernel.org/admin-guide/abi-stable.html)), promoted **only** after a new A/B slot passes boot health checks (never on first boot, preventing bricking and NV wear-out), then locked via `TPM2_NV_WriteLock`.
  - Non-TPM hosts explicitly report `anti_rollback: degraded (no-tpm)` rather than silently spoofing pass.

## 4. `Q7` — Android ADPF `PerformanceHintSession` Mapped to Linux `uclamp` (**87.0/100 — `BUILD_NOW` #4**)
- **2025–2026 Frontier:** Android's [ADPF `PerformanceHintSession`](https://developer.android.com/games/optimize/adpf) ([OS Core Docs](https://source.android.com/docs/core/perf/performance-hint-api), [NDK `a-performance-hint`](https://developer.android.com/ndk/reference/group/a-performance-hint)) reports per-frame `reportActualWorkDuration()` vs target VSync duration so the scheduler scales CPU clocks proactively instead of reactively; Linux exposes the exact underlying knob via [`sched_setattr(2)`](https://man7.org/linux/man-pages/man2/sched_getattr.2.html) [`SCHED_FLAG_UTIL_CLAMP_MIN/MAX`](https://docs.kernel.org/scheduler/sched-util-clamp.html) (`uclamp`).
- **Clean-Room C11 Design (~240 LOC in `kira-compositor` + `kira_gamemode`):**
  - Measure frame render duration vs VSync deadline (`16.67 ms` / `8.33 ms` / `6.94 ms`). When actual duration exceeds `85%` of target, nudge `sched_util_min` upward in bounded steps (e.g. `+64`, capped at `768/1024`); decay smoothly when `<55%`.
  - Eliminates first-frame scene stutters in compositing and AAA games without pegging CPU frequency to 100% and draining battery.
