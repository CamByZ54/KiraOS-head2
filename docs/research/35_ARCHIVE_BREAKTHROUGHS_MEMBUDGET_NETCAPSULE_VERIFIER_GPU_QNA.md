# Study 35: 3-Layer Archive Breakthroughs — NT5 `dxg`, `tcpip`/`ipsec`, `Verifier` & MS-DOS `SMARTDRV` (`N9`, `N11`, `N12`, `N16`) (`v0.1.0-alpha`)

**Wave:** Research Wave 12 (2.4 GB Local Archive Clean-Room ZIP-Only + 2025–2026 Frontier + 2-Critic Peer-Reward Scored `0–100`)  
**Date:** 2026-12-08 | **Clean-Room Policy:** All archive observations read in-memory via Python `zipfile`; zero proprietary code copied.

---

## 1. Archive Mechanisms & 2025–2026 Frontier

### A. MS-DOS `SYSINIT`/`ALLOC`/`SMARTDRV` -> `N16` `KiraMemBudget` (**88.0** = 82/94, `BUILD_NOW` #1)
- **Archive (`MS-DOS-main.zip`)**: `v2.0/source/{SYSINIT.txt,ALLOC.ASM,BUF.ASM}` and `v4.0/src/DEV/SMARTDRV/SMARTDRV.ASM` booted in one linear pass with explicitly bounded pools (`BUFFERS=`, `FILES=`, 256 KiB default bounded track cache, 1 KiB fixed overhead) and zero background daemons.
- **2026 Frontier**: [Linux MGLRU](https://docs.kernel.org/admin-guide/mm/multigen_lru.html) (`min_ttl_ms=1000`), [Linux zram](https://docs.kernel.org/admin-guide/blockdev/zram.html) (Linux 6.16 batched `page_indexes` Zstd writeback + `writeback_limit`), [EROFS](https://docs.kernel.org/filesystems/erofs.html) (`inode_share`), [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) (`memory_recursiveprot` + PSI), and [eLinux Boot Time](https://elinux.org/Boot_Time_Presentations).
- **Critic-Trimmed `N16` (`kira-init` + `kira_zram` + `kira_cgroupv2`)**: Binary `kira.budget` boot manifest (`<1.5s` PID1-to-compositor-first-frame), `memory_recursiveprot` floors (`memory.min` for compositor/audio, `memory.high` throttling over aggressive OOM kills), MGLRU `min_ttl_ms=1000`, Zstd `zram0`, and runtime-probed PSI writeback.

### B. NT5 `tcpip`/`ipsec` Kernel Hooks -> `N11` `KiraNetCapsule` (**87.5** = 89/86, `BUILD_NOW` #2)
- **Archive (`nt5src-master.zip`)**: `net/tcpip/driver/{tcp/secfltr.c,ipv4/ntirp.c,ipsec/sys/filter.c}` exposed raw Ring-0 `FilterPtr`/`FirewallQ`/`IPSecHandlerPtr` callbacks at `DISPATCH_LEVEL`, blind to process identity and prone to BSODs and VPN/firewall collisions.
- **2026 Frontier**: [`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/), [`nftables` `socket cgroupv2`](https://www.netfilter.org/projects/nftables/manpage.html), and [Landlock TCP ABI v4+](https://docs.kernel.org/userspace-api/landlock.html).
- **Critic-Trimmed `N11` (`kira-run`)**: Pre-`execve` cgroupv2 binding (`/sys/fs/cgroup/kira.slice/cap-<id>`) + Landlock TCP + single verifier-checked `cgroupv2` egress policy (3 coarse profiles: `offline`, `lan-only`, `allowlist`; zero custom L7 TLS MITM proxy, zero redundant 3-layer drift).

### C. NT Kernel `Verifier` (`specpool.c`, `vfdeadlock.c`) -> `N12` `KiraVerifier` (**80.0** = 77/83, `BUILD_NOW` #3)
- **Archive (`nt5src-master.zip`)**: `base/ntos/mm/{verifier.c,specpool.c}` and `base/ntos/verifier/{vfdeadlock.c,vfddi.c}` used IAT thunking, `NO_ACCESS` Special Pool guard pages, and `ViInjectResourceFailure` to catch unchecked `NULL` and OOB bugs before shipping.
- **2026 Frontier**: [Linux Fault Injection](https://docs.kernel.org/fault-injection/fault-injection.html), [`bpf_override_return`](https://docs.ebpf.io/linux/helper-function/bpf_override_return/), [`strace --fault`](https://man7.org/linux/man-pages/man1/strace.1.html), and C99 [`LD_PRELOAD` chaos injection](https://macstab.com/blog/libchaos-c99-ldpreload-fault-injection/).
- **Critic-Trimmed `N12` (`make qa` CI/dev-only)**: Seeded deterministic `(seed, callsite_hash, nth_call)` `libkiraverify.so` (`ENOMEM`/`ENOSPC`/`EINTR`/short-write fault matrix) strictly excluded from release initramfs and stripped from release `kira-run` builds via `#ifdef`.

### D. NT5 `dxg` (`ddraw.cxx`, `devlock.hxx`) -> `N9` GPU Recovery (**75.0** = 86/64, `BUILD_NEXT`)
- **Archive (`nt5src-master.zip`)**: `windows/core/dxkernel/dxg/{dxg.cxx,devlock.hxx,ddhmgr.cxx,ddraw.cxx}` ran unbounded Ring-0 `DDERR_WASSTILLDRAWING` spin-loops while holding global `EDD_DEVLOCK`, freezing GDI/DirectDraw until BSOD.
- **2026 Frontier**: [`drm_sched`](https://docs.kernel.org/gpu/drm-mm.html), [`drm_dev_wedged_event()`](https://docs.kernel.org/gpu/drm-internals.html), [KMS Recovery Mechanism](https://www.phoronix.com/news/KMS-Recovery-Mechanism), and [Mutter GPU Reset Recovery (Aug 2026)](https://blogs.gnome.org/anonymoux47/2026/08/28/gpu-reset-recovery-in-mutter-gsoc-wrap-up/).
- **Critic-Trimmed `N9` (`kira-compositor`)**: Drop continuous full-res shadow mirroring (wastes bandwidth/battery); keep an async on-demand DRM dumb-buffer recovery splash + guilty-client quarantine + `kira-init` watchdog recovery.
