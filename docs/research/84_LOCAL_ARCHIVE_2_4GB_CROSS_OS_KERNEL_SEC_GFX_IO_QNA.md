# Study 84 — 2.4 GB Local OS Archive Clean-Room Synthesis: Kernel/VM, Security, Graphics & Async I/O (20 Q&As)

> **Date:** 2026-12-11 | **Policy:** STRICT CLEAN-ROOM STUDY — zero proprietary source code, headers, or comments copied. All findings are high-level architectural principles extracted read-only via Python `zipfile` from the 2.4 GB local archive corpus (`nt5src-master.zip` 302,535 entries; `win2k-master.zip` 27,454 entries; `windows_nt_3_5_source_code-master.zip` 63,218 entries; `MS-DOS-main.zip` 1,645 entries) and mapped directly onto KiraOS `v0.1.0-alpha` Wave 33.

---

## 1. Subsystems Inspected & Clean-Room Architecture Map

| Domain | Verified Archive Subsystems Inspected (Read-Only) | Cross-OS Counterpart | KiraOS `v0.1.0-alpha` Target Modules |
| :--- | :--- | :--- | :--- |
| **Kernel VM & Cross-OS Loader** | `nt5src` & `win2k`: `mm/{mi.h,vadtree.c,addrsup.c,creasect.c,sectsup.c,mapview.c,wrtfault.c,mmfault.c,pagfault.c,sysload.c}`, `rtl/ldrreloc.c`, `ntdll/{ldrapi.c,ldrsnap.c,ldrinit.c}` | macOS `dyld4`, iOS 16 KiB ARM64 Mach-O, Linux ELF64 | `src/kira_macho.c`, `src/kira_pe.c`, `src/kira_elf_loader.c`, `src/kira_mseal.c`, `src/kira_reloccas.c` |
| **Security & Sandbox Policy** | `NT 3.5`, `win2k`, `nt5src`: `se/{tokenp.h,accessck.c,token.c,tokendup.c,tokenadj.c,privileg.c,seclient.c}`, `ps/psjob.c`, `wdmsec/se/sesddl.c` | macOS/iOS Darwin App Sandbox + Entitlements + `audit_token_t` | `src/kira_run.c`, `src/kira_lease_seal.c`, `src/kira_landlock.c`, `src/kira_mseal.c` |
| **Windowing, Text & Frame Pacing** | `nt5src` & `win2k`: `ntuser/kernel/{winsta.c,desktop.c,visrgn.c,sprite.c,update.c,spb.c,swp.c}`, `ntgdi/gre/{sprite.cxx,rgnobj.cxx,aatext.cxx,fntcache.cxx}`, `dxg/{ddraw.cxx,ddheap.cxx}`, `shell32/fileicon.cpp` | macOS Quartz/WindowServer + CoreText + iOS CoreAnimation (`CADisplayLink`) | `src/kira_compositor.c`, `src/kira_sdf_gfx.c`, `src/kira_drm_atomic.c` |
| **Async I/O, Storage & Boot** | `nt5src`: `io/iomgr/{complete.c,cancelapi.c,iosubs.c}`, `fs/ntfs/{fspdisp.c,logsup.c,fsctrl.c}`, `fastfat/fsctrl.c`, `volsnap/volsnap.cxx`, `boot/{efi/entry.c,bldr/bootstat.c,lib/blcache.c}`; `win2k`: `mountmgr.c`; `MS-DOS`: `MSBOOT.ASM`, `DISPATCH.ASM`, `CRIT.ASM` | macOS APFS/HFS+ `.dmg` + immutable UEFI SquashFS/ext4/FAT32 | `src/kira_txpkg.c`, `scripts/kira-build-iso.sh`, `kira-run` storage bridges |

---

## 2. Twenty Verified Clean-Room Q&A Pairs

### Section A: Kernel VM, VAD Trees & Unified Cross-OS Loader
1. **Q1: How should KiraOS adapt NT5's `CONTROL_AREA`/`SUBSECTION` model across Mach-O, PE, and ELF binaries?**
   **A:** Normalize every executable format during preflight into a single immutable Kira Image Descriptor of verified, page-aligned subsections before calling `mmap`, backing immutable code slices with sealed `memfd` objects (`kira_worker_verify_sealed_memfd`) to share physical page-cache frames across sandboxes.
2. **Q2: Why did Win2K/XP splay-tree VADs (`addrsup.c`, `vadtree.c`) contend under concurrent faults, and what should KiraOS use?**
   **A:** Splay trees mutate on every lookup (`MiReorderTree`), serializing read-only probes. KiraOS's loader planner should use sorted non-overlapping interval tables for $O(\log n)$ lock-free lookups and replicate NT's `NoChange` VAD flag via `src/kira_mseal.c` (`kira_mseal_arena_lock`) post-relocation.
3. **Q3: How does NT5's `MM_EXECUTE_WRITECOPY` inform ASLR, Mach-O `MH_PIE`, and iOS 16 KiB ARM64 page alignment?**
   **A:** Relocating non-PIC binaries triggers CoW storms that break page sharing. KiraOS prefers PIE/ASLR (`MH_PIE`, `DYNAMIC_BASE`, `ET_DYN`), aligns iOS/macOS ARM64 subsections to `max(host_page_size, 16384)` to prevent permission bleed across 4 KiB host boundaries, and uses `src/kira_reloccas.c` for delta-deduplicated fixups.
4. **Q4: What is the clean-room equivalent of NT5's `LdrpSnapIAT` protection window and `LdrpLoaderLock`?**
   **A:** Elevate only GOT/RELRO/`__DATA_CONST`/IAT pages to writable during binding, immediately call `mprotect(PROT_READ)` + `mseal()`, and release the loader serialization mutex *before* invoking module constructors (`.init_array`, `__mod_init_func`, Wine `DllMain`) to eliminate NT's classic `LoaderLock` deadlocks.
5. **Q5: How do NT5's demand-zero and mapped-file fault paths (`pagfault.c`, `creasect.c`) map to secure `.bss` handling in `kira-run`?**
   **A:** Zero-fill partial trailing bytes on the final file-backed page, map full `memsz > filesz` tails with `MAP_PRIVATE | MAP_ANONYMOUS`, place `PROT_NONE` / `__PAGEZERO` guard gaps between segments, and issue `madvise(MADV_WILLNEED)` on hot code/import pages for low cold-start latency.

### Section B: Security Reference Monitor, Restricted Tokens & Darwin/Linux Sandbox Unification
6. **Q6: Why does NT SRM evaluate Restricted Tokens in two separate passes (`SepAccessCheck` / `SepSidInTokenEx`)?**
   **A:** Broad group SIDs (e.g., `Everyone`) can bypass single-pass allow-lists. Dual-pass evaluation requires satisfying the DACL against *both* normal SIDs and `RestrictedSids`, while converting stripped groups to `SE_GROUP_USE_FOR_DENY_ONLY`. KiraOS Wave 33 mirrors this by intersecting base runtime Landlock/Seccomp profiles with an immutable per-app deny-dominant restriction mask.
7. **Q7: What flaw in NT 5's Job Objects (`psjob.c`) must KiraOS avoid?**
   **A:** NT 5 permits at most one Job Object per process (`Process->Job != NULL`), breaking nested sub-sandboxing and encouraging `BREAKAWAY_OK`. KiraOS uses nestable `cgroups v2` subtrees + `CLONE_NEWUSER`/`CLONE_NEWPID` + `cgroup.kill` on supervisor `pidfd` close, preserving `KILL_ON_JOB_CLOSE` with composable nesting.
8. **Q8: How do NT's `SECURITY_IMPERSONATION_LEVEL` and Darwin's `audit_token_t` prevent confused-deputy attacks in KiraOS?**
   **A:** Binding `AF_UNIX`/`KiraMCP` broker requests to `SCM_PIDFD` plus a launch-sealed capability tier (`Anonymous`, `Identify`, `Act-As`, `Delegate`) eliminates PID-reuse races and blocks low-trust `Identify` callers from executing privileged actions via daemons.
9. **Q9: Why bridge `kira-run` with `kira-lease-seal` when Landlock already supports TCP rules?**
   **A:** Static Landlock port rules cannot react to captive-portal hijacking, DHCP Option 121 route injection, or VPN drops. Binding app network entitlements to `kira_lease_seal_t`'s HMAC-SHA256 tag and `nonce_monotonic` ensures sandboxed apps fail closed whenever the link reverts to `KLS_QUARANTINE`.
10. **Q10: How do NT kernel SDDL (`sesddl.c`), Darwin signed Entitlements, and `kira_mseal` fit together?**
    **A:** Compile declarative cross-OS capability manifests into a compact binary policy descriptor at launch and lock its runtime pages with `kira_mseal` before `PR_SET_NO_NEW_PRIVS` + Seccomp lockdown, preventing in-process policy tampering.

### Section C: Win32k/DXG vs. Quartz/CoreAnimation Compositor Lessons
11. **Q11: Why combine top-down opaque occlusion culling (`visrgn.c` / `CGSRegion`) with dirty-rect clipping in `kira-compositor`?**
    **A:** Full-screen wallpaper gradients and multi-pass Kawase glass blur behind opaque panels dominate frame time. Adding `ksdf_clip_rect_t` to `ksdf_surface_t` and wiring `kira_damage_tracker_t` into `kcomp_render_frame()` restricts redraws strictly to damaged, unoccluded regions (expanded by `blur_r` for glass).
12. **Q12: How should KiraOS handle pointer motion and `MIC LIVE` indicators without re-running full-frame blur?**
    **A:** Following Win32k `spb.c`/`sprite.cxx` and Quartz/CoreAnimation hardware overlays, bind the cursor and `MIC LIVE` pill to DRM `CURSOR`/`OVERLAY` planes on atomic KMS, or swap a small static save-under patch in `/dev/fb0` mode so pointer motion is O(cursor area).
13. **Q13: How do Win32k `fntcache.cxx`/`aatext.cxx` and CoreText improve `kira_sdf_gfx.c` text performance and crispness?**
    **A:** Pre-bake all 95 ASCII 1× glyph coverage masks once in `ksdf_init()` into a static `~13.3 KiB` BSS atlas (zero heap), store per-glyph `A`/`B`/`C` side-bearings, and pass coverage through a 256-entry integer gamma LUT keyed to `kira_gg_eval()` ink polarity.
14. **Q14: What causes tearing/jitter in `kira-compositor`'s live loop, and how do DXG flip chains + `CADisplayLink` fix it?**
    **A:** Direct `render_buf = hw_fb` writes tear mid-scanout and `usleep(16000)` drifts against VBlank while waking idle CPUs. Rendering to an offscreen backbuffer, multiplexing evdev + DRM flip events in `poll()`, and sleeping at 0 Hz via `kira_damage_can_gpu_sleep()` eliminates tearing and cuts input latency.
15. **Q15: How do NT's WindowStation/Desktop boundary and `shell32` icon cache map to KiraOS Wayland?**
    **A:** Cache static wallpaper and vector icons across frames (flushing only on theme/DPI/mode changes) and place `ext-session-lock-v1`, sensitive IME, and `MIC LIVE` in a top secure layer masked out of `kira_wayland_screencopy` capture paths.

### Section D: Async I/O, Transactional Storage, Boot Reliability & Cross-OS Mounts
16. **Q16: How should KiraOS's storage bridges avoid thread starvation and cancellation races across `.dmg`, ext4, squashfs, and FAT32?**
    **A:** Use layered async I/O packets over an `io_uring` completion-port pool capped at `active_workers <= physical_cores` with lock-abstracted cancel-safe queues (NT `complete.c` + `cancelapi.c`) so `.dmg` decompression or removable FAT32 I/O drains cleanly on unmount.
17. **Q17: How can `kira-txpkg` guarantee crash-consistent updates without freezing desktop I/O indefinitely?**
    **A:** Use a 4-phase quiesce-and-COW lifecycle (prepare -> timed flush-and-hold -> atomic commit -> release) with a free-block exclusion bitmap and LSN-ordered write-ahead journal (NT `volsnap.cxx` + `ntfs/logsup.c`), auto-aborting if a writer exceeds the quiesce timeout.
18. **Q18: What boot-reliability mechanism should KiraOS's immutable UEFI ISO / A/B layout add for automatic recovery?**
    **A:** A compact checksummed `KIRA_BSD` record on the FAT32 ESP (`bootstat.c` principle) tracking `{active_slot, last_boot_attempt, last_boot_succeeded}`; if userspace fails before committing healthy, the UEFI stage auto-rolls back to the prior verified `kira-txpkg` generation while using a merged range block cache (`blcache.c`) for fast SquashFS/ISO9660 reads.
19. **Q19: How should KiraOS keep stable volume identities for macOS `.dmg` (APFS/HFS+) and removable FAT32/ext4 volumes?**
    **A:** Maintain a volume-identity indirection registry (Win2K `mountmgr.c` + `fastfat/fsctrl.c`) binding persistent IDs (APFS container UUID, UDIF `.dmg` hash, GPT PARTUUID, dm-verity root hash) to transient `/dev/loopN` devices with explicit verification on detach/swap.
20. **Q20: What minimal-kernel locking and early-boot rules from MS-DOS still apply to KiraOS UEFI & VFS?**
    **A:** Enforce strict arithmetic overflow/geometry validation on GPT/FAT32 BPB headers before early boot allocation (`MSBOOT.ASM`), and partition VFS locks into non-overlapping domains (`fs_cache`, `block_dev`, `pkg_tx`, `net_vfs`) with NTFS-style top-level context offload (`fspdisp.c`) so blocking `.dmg` decompression never stalls UI threads.
