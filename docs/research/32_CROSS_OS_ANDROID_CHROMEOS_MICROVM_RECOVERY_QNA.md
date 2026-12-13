# Study 32: Cross-OS Live Internet Frontier — Android 15/16 AVF/APEX/Binder RPC & ChromeOS `crosvm`/Lacros/Recovery (`v0.1.0-alpha`)

**Wave:** Research Wave 11 (10-Agent Cross-OS Live Internet Deep Research, 8 Researchers + 2 Peer-Reward Critics)  
**Date:** December 8, 2026 | **Clean-Room Policy:** Upstream AOSP/Chromium/Mesa/LWN documentation & clean-room C11 architecture only.

---

## 1. Live Web-Grounded Frontier Summary

### A. Android 15/16 AVF (pKVM Microdroid), Project Mainline APEX & Binder RPC / `memfd`
- **pKVM & Microdroid:** On ARM64, [AVF Architecture](https://source.android.com/docs/core/virtualization/architecture) deprivileges the host kernel to EL1 with identity-mapped stage-2 page tables, SMMU mediation, DICE attestation in `pvmfw`, and March 2026 GIC/ITS MMIO shadowing ([LWN ITS Hardening](https://lwn.net/Articles/1062285/)). [Microdroid](https://source.android.com/docs/core/virtualization/microdroid) runs stripped Linux over `crosvm` + `vhost-vsock` Binder RPC + `AuthFS`.
- **Project Mainline APEX:** 4 KB-aligned ZIP wrapping `ext4` + `dm-verity` + dual signing (`vbmeta` + APK v3); flattened APEX deprecated in Android 15 ([APEX File Format](https://source.android.com/docs/core/ota/apex)).
- **Android 16 QPR3 Desktop Windowing:** Connected DisplayPort monitors GA (March 2026) with continuous dual-display cursor/window crossing, hybrid freeform + tiling, multi-desktop persistence, and `386x352 dp` minimum windows ([Android Developers Blog, Mar 2026](https://android-developers.googleblog.com/2026/03/android-devices-extend-seamlessly-to.html)).
- **`ashmem` -> `memfd` & Binder Limits:** Android 16+ migrates `ASharedMemory_create()` to Linux `memfd` (`policycap memfd_class;`) ([SELinux Compatibility](https://source.android.com/docs/security/features/selinux/compatibility)). LWN's April 2026 [IPC Medley](https://lwn.net/Articles/1065490/) confirms `memfd` + `F_SEAL_FUTURE_WRITE` replaces `ashmem` cleanly while kernel Binder remains unsuitable for non-Android Linux due to inline FD injection and missing per-peer resource quotas.

### B. ChromeOS `crosvm`, Virtio-GPU Venus, Borealis Shutdown & Lacros Sunset
- **`crosvm` Privilege Split & `virtio-pmem` DAX:** `crosvm` isolates each device into its own forked `ProxyDevice` with split VM Control Sockets (separating MSI/IRQ allocation from guest memory registration) ([Book of crosvm](https://crosvm.dev/book/architecture/overview.html)). For read-only host trees, `--pmem-ext2` over `virtio-pmem` DAX eliminates `virtio-fs` double page-caching ([crosvm pmem_ext2](https://crosvm.dev/book/devices/pmem/pmem_ext2.html)). Mesa 26.0 added Venus Mesh Shaders ([Phoronix](https://www.phoronix.com/news/Venus-Vulkan-Mesh-Shader)), though Venus requires Linux 6.13+ (`PFNMAP`) / 6.16+ (`honor-guest-pat=on`) ([Mesa Venus Docs](https://docs.mesa3d.org/drivers/venus.html)).
- **Borealis Shutdown (Jan 1, 2026) & Lacros Sunset (M128):** Google shut down Steam/Borealis on Chromebooks on Jan 1, 2026 ([OSFY](https://www.opensourceforu.com/2025/08/steam-support-on-chromebooks-to-shut-down-in-january-2026-confirms-google/)) and killed Lacros (`ash-chrome` + `lacros-chrome` over sprawling versioned Mojo `crosapi`) ([Chromium `crosapi_ash.h`](https://chromium.googlesource.com/chromium/src/+/911b59d4ee217205890578a910e17241cb62b3eb/chrome/browser/ash/crosapi/crosapi_ash.h), [9to5Google](https://9to5google.com/2024/07/12/chromeos-lacros-ending/)). **Core lesson:** Never split tightly coupled desktop shell/browser state across version-skewed mega-RPCs or maintain a second rolling Linux distro inside a VM.
- **ChromeOS EC Software Sync & `MiniOS` Recovery:** `vboot2` writes explicit numeric recovery reason codes (`0x22`–`0x28`, [`2recovery_reasons.h`](https://chromium.googlesource.com/chromiumos/platform/vboot_reference/+/master/firmware/2lib/include/2recovery_reasons.h)) and keeps both AP and EC pinned in `RO` during recovery (`MiniOS` uses framebuffer `frecon-lite` + `epoll` `KeyReader`, [Chromium MiniOS](https://chromium.googlesource.com/chromiumos/platform2/+/HEAD/minios)).

---

## 2. Deep Self-Q&A (Clean-Room KiraOS Engineering Takeaways)

1. **Q: Why is `C7` (`libkiraipc.a`, `AF_UNIX` + sealed `memfd` + `SO_PEERCRED` quotas) the #1 highest-scored proposal of Wave 11 (`90.5`)?**  
   **A:** Zero new daemons, ~850 LOC of pure C11 once `AF_VSOCK` is trimmed, and it solves the exact foundational IPC gap shared by `C5` (`kira-blastdoor`), `C13` (privacy dot broker), and `kira-init`/`kira-ctl`: per-peer FD/memory quotas against IPC DoS + zero-copy immutable bulk payloads via `memfd_create` + `F_SEAL_WRITE|SHRINK|GROW|SEAL` + `SCM_RIGHTS`.
2. **Q: Why did both Critics overwhelmingly reject `C8` (`kira-sysmodd`) and `C9` (`kira-vmm-gfx`)?**  
   **A:** `C8` (`25.0`) duplicates `N5` (Ed25519 EROFS+`fs-verity` App Capsules), breaks the 6-binary budget with a 7th daemon, and introduces notorious live-FD/dangling-`mmap` races during "rebootless quiesced swaps" on a fast-booting OS. `C9` (`15.5`) attempts a 20k–30k LOC pure-C11 KVM VMM + Venus `dma-buf` rewrite in manual-memory C11—a massive VM-escape and BIOS/Mesa maintenance trap when `N2`+`C5` already handle desktop sandboxing (and upstream `crosvm` can simply be wrapped later if micro-VMs are ever needed).
3. **Q: What should `C10` (`kira-sync-handoff`) keep vs. trim for `N8` (`kira-rescue`)?**  
   **A:** Keep the high-UX `uint16_t` EFI/pstore recovery reason codes feeding directly into `N8`'s `<180 KiB` `kira-rescue` screen and lightweight advisory UEFI ESRT logging in `kira-init`. Drop Chromebook-only `cros_ec` plumbing and be cautious with hard TPM PCR latches that risk bricking legitimate BIOS updates.

---

## 3. Peer-Rewarded Proposals (`C7`–`C10`)

| ID | Proposal | Critic 1 / Critic 2 | Combined | Verdict & Exact Trim |
| :---: | :--- | :---: | :---: | :--- |
| **C7** | `kira-ipc-shm` (`libkiraipc.a`) | 90 / 91 | **90.5** | `BUILD_NOW` (#1) — Trim `AF_VSOCK`; ship ~850-LOC `AF_UNIX` + sealed `memfd` + `SO_PEERCRED` quotas |
| **C10** | `kira-sync-handoff` (`kira-init` -> `N8`) | 82 / 66 | **74.0** | `BUILD_NEXT` — Ship `uint16_t` EFI/pstore reason codes + advisory ESRT; drop `cros_ec` |
| **C8** | `kira-sysmod` (`kira-sysmodd` APEX clone) | 22 / 28 | **25.0** | `REJECT` — Duplicates `N5`; use A/B rootfs + `N5` on reboot |
| **C9** | `kira-vmm-gfx` (Custom C11 KVM VMM) | 12 / 19 | **15.5** | `REJECT` — 30k+ LOC `crosvm` rewrite & VM-escape trap |
