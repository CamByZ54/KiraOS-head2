# KiraOS `v0.1.0-alpha` — Local-Archive & Cross-OS Deep Research (Part B: Surface Scaling, Per-App Network Filtering, Accessibility Tree, DriverKit & Memory Arena Sandbox)

**Date:** 2026-12-12  
**Sources:** Clean-room architectural analysis of local 2.4 GB archives (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`, `win2k-master.zip`, `nt5src-master.zip`) compared against 2025–2026 macOS/iOS (Darwin/Quartz/DriverKit/Mach) and Linux 6.12+/7.0. Zero verbatim code copied.

---

## Study 122.1 — Adaptive HiDPI & Legacy GPU Surface Composer (`Kira-SurfaceScaler`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `win2k-master.zip`)
- **NT5 GDI Rasterizer & Scaling:** `windows/core/ntgdi/gre/stretch.cxx` implements `EngStretchBlt` with per-bpp software scanline writers (`vStrWrite01`–`vStrWrite32`) and fixed-point DDA stepping (`dda.cxx` -> `DDA_CLIPLINE::bInit`). `alphablt.cxx` dispatches `NtGdiAlphaBlend` -> `EngAlphaBlend` with SIMD probing (`bIsMMXProcessor`).
- **Clipping & Surface Geometry:** `clipobj.cxx` enumerates dirty/clip rectangles via `CLIPOBJ_cEnumStart`/`CLIPOBJ_bEnum` (`XCLIPOBJ::vFindScan`, `vFindSegment`); `surfobj.hxx` stores signed 32-bit stride (`lDelta`) and buffer size (`cjBits`); `multimedia/directx/ddraw/dmemmgr.h` defines `HEAPALIGNMENT` for VRAM pitch alignment; Win2K `media/avi/drawdib/stretchc.c` fast-paths integer 1:2 scaling (`Stretch_1_2_8Bits`/`16Bits`).

### Cross-OS Comparison (2025–2026)
- **macOS CoreGraphics / Quartz:** Exposes discrete `backingScaleFactor` (`1.0` or `2.0`), rendering non-integer "Looks Like" modes into an oversized 2x backing store and downscaling—sharp, but expensive in VRAM/fill-rate.
- **Wayland (`wp-fractional-scale-v1`) & Mesa `crocus`:** Native clients use `1/120` rational scales with `wp_viewport`, while legacy XWayland/Win32-via-Wine apps either blur at 1x or waste 2.56x pixels at 1.25x overscaling. Mesa `crocus` (Intel Haswell Gen7.5) uses relocation-based batchbuffers and easily saturates memory bandwidth under full-screen multi-pass compositor blur.

### Adversarial Self-Q&As
1. **Q: Why do legacy Win32 and XWayland apps stay blurry under fractional DPI?**  
   **A:** They emit 96-DPI 1x buffers; bilinear upscaling smears 1px font stems, while 2x supersampling overloads Haswell fill-rate. **Fix:** Hybrid per-surface policy—sharp-bilinear/integer-nearest for 1x legacy apps, native `1/120` scaling for aware apps, and edge-aware Lanczos-2 scoped strictly to dirty rects.
2. **Q: How do compositor blur shaders stall Intel HD Haswell (`crocus`)?**  
   **A:** Multi-pass dual-Kawase blur + 2x downscale thrashes shared LLC and causes `> 16.6 ms` frame drops. **Fix:** Rolling frame-time governor (`<= 4 ms` GPU pass) that automatically degrades live blur to cached quarter-res static backdrops or clean translucent surfaces on `crocus` / Fast Graphics mode.
3. **Q: Where do dirty-rect stride/blit integer overflows hide in GDI-style composers?**  
   **A:** Signed 32-bit `lDelta` (`y * lDelta + x * bpp`) wraps on huge or negative bottom-up strides, causing OOB heap writes during span blits. **Fix:** Mandatory `size_t` checked-overflow arithmetic, `stride >= width * bpp` invariants, and clamped `[0, surface_dim]` dirty-rect intersection.

### Layer-3 Novel Invention: `Kira-SurfaceScaler` (Modular C11)
- `src/compositor/{scaler_policy.c, dirty_clip.c, gpu_budget.c, blit_sw_simd.c}`: Rational `scale_120` per-surface DPI classifier, overflow-proof `size_t` dirty-region span clipper, telemetry-driven `crocus`/`iris`/software frame-budget governor, and C11 + SSE4.2/AVX2 fallback rasterizer.
- **Peer-Reward Score: `88 / 100` — Verdict: `BUILD_NOW`** (Directly improves Intel Haswell `crocus` & Win32/XWayland HiDPI crispness).
- **Citations:** [Apple backingScaleFactor](https://developer.apple.com/documentation/appkit/nswindow/backingscalefactor) · [Wayland Fractional Scaling Analysis 2025](https://shuhaowu.com/blog/2025/01-fractional-scaling.html) · [Mesa Crocus Overview](https://airlied.blogspot.com/2021/04/crocus-gallium-for-gen4-7-generation.html)

---

## Study 122.2 — Per-App Capability Packet & Socket Filter (`Kira-NetGuard`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `win2k-master.zip`)
- **L2–L4 NT Hooks Without Process Identity:** `net/ndis/sys/efilter.c` (`EthFilterDprIndicateReceive`, `XFilterAdjust`) filters strictly on L2 MAC masks; `net/rras/ip/fltrdrvr/{driver.c, match.c}` (`IOCTL_IP_SET_FILTER_POINTER`, `MatchFilterp`) and `net/tcpip/driver/ipv4/iprcv.c` (`ProcessFirewallQ`) evaluate L3/L4 5-tuples; `net/tcpip/driver/tcp/{secfltr.c, tcb.c}` (`AddProtocolSecurityFilter`, `FindTCB`) hash connections by 4-tuple only—forcing legacy NT firewalls to bolt on out-of-band LSP/TDI hooks (`win2k` `winsock2/dll/include/dsocket.h`).

### Cross-OS Comparison (2025–2026)
- **macOS `NEFilterDataProvider` + `pf`:** Binds Mach `sourceAppAuditToken` to `NEFilterFlow`, but system exclusion lists can bypass userspace filters and `NEFilterDataProvider` cannot synchronously return `EPERM` on `bind()`/`connect()`.
- **Linux 6.12+/7.0 cgroup-bpf + `nftables` + Landlock:** `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` enforces synchronous `-EPERM` at `connect4/6`/`bind4/6` per cgroup v2 inode, though pre-migration sockets retain old cgroups and cgroup-bpf alone does not decode DoH/QUIC.

### Adversarial Self-Q&As
1. **Q: How do DoH and QUIC (UDP/443) bypass per-app domain firewalls?**  
   **A:** Hardcoded DoH resolvers and QUIC with ECH blind port-53 and SNI hooks. **Fix:** Default-deny direct UDP/443 and known DoH IP sets per capability profile; route DNS through a local KiraOS stub resolver feeding short-TTL verified IP-to-domain leases into a BPF LPM-trie.
2. **Q: How do PID-reuse race conditions defeat userspace per-app firewalls?**  
   **A:** Short-lived processes exit and recycle PIDs before `/proc/<pid>/exe` inspection completes. **Fix:** Never key rules on PID; bind an immutable 64-bit monotonic `kira_app_cap_id` + binary SHA-256 into the cgroup v2 inode/socket at launch (Mach `audit_token_t` semantics).
3. **Q: How can untrusted Win32 or Android apps pivot via loopback/LAN?**  
   **A:** Probing `127.0.0.1` (local AI/ADB/dev ports) or RFC1918/link-local LAN (`10/8`, `192.168/16`, `169.254/16`, `fe80::/10`). **Fix:** Enforce a 3-zone capability mask (`WAN`, `LAN`, `LOOPBACK_EXPLICIT`) in `connect4/6`/`sendmsg4/6`/`bind4/6`, denying loopback/LAN by default for Wine/Android sandboxes.

### Layer-3 Novel Invention: `Kira-NetGuard` (Modular C11 + eBPF)
- `daemons/kira-netguard/{src/ng_cap_token.c, src/ng_bpf_loader.c, bpf/ng_sock_gate.bpf.c, src/ng_dns_proxy.c, src/ng_policy_store.c, src/ng_audit_ring.c}`: Immutable capability tokens, synchronous `-EPERM` cgroup-bpf socket gates, local DNS stub with LPM-trie leases, 3-zone LAN/loopback lock-down, and lock-free ringbuf telemetry to Settings UI.
- **Peer-Reward Score: `88 / 100` — Verdict: `BUILD_NOW`**
- **Citations:** [Apple NEFilterDataProvider](https://developer.apple.com/documentation/networkextension/nefilterdataprovider) · [eBPF CGROUP_SOCK_ADDR](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/) · [GitHub eBPF connect4 DNS Rewrite 2026](https://github.blog/engineering/infrastructure/how-github-uses-ebpf-to-improve-deployment-safety/) · [Linux Landlock ABI v6](https://github.com/multikernel/sandlock)

---

## Study 122.3 — Unified Cross-OS Accessibility & Semantic UI Tree (`Kira-AccessTree`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `win2k-master.zip`)
- **Synchronous Pull & COM Marshaling:** `windows/oleacc/oleacc/api.cpp` (`AccessibleObjectFromWindow`, `AccessibleObjectFromEvent`) dispatches synchronous `WM_GETOBJECT` via `SendMessageTimeout` (`SMTO_ABORTIFHUNG`) and marshals `IAccessible` via `LresultFromObject`/`CoMarshalInterface`.
- **Password Masking & Split Text Tree:** `oleacc/edit.cpp` checks `STATE_SYSTEM_PROTECTED` inside `get_accValue`, while `windows/advcore/ctf/uim/{tim.cpp, ic.cpp, dim.cpp}` (`CThreadInputMgr`, `CInputContext`) maintains a separate text tree decoupled from `oleacc`.

### Cross-OS Comparison (2025–2026)
- **macOS `AXUIElement`:** Synchronous Mach pull RPC gated by coarse binary `kTCCServiceAccessibility`.
- **Android `AccessibilityNodeInfo`:** Immutable system snapshots with `isPassword` and Android 14–16 `accessibilityDataSensitive` protection.
- **Linux AT-SPI2 vs AccessKit / Newton:** AT-SPI2 uses chatty unauthenticated D-Bus pull; GNOME Newton + AccessKit (GTK 4.18) moves toward compositor-mediated Wayland push.

### Adversarial Self-Q&As
1. **Q: How do we prevent malware from scraping passwords via accessibility APIs?**  
   **A:** Enforce per-surface capabilities (`A11Y_READ` vs `A11Y_ACT`), auto-taint credential inputs (`KIRA_NODE_SECRET`), and redact secret values *before* writing into shared snapshots unless the reader holds a verified screen-reader system role.
2. **Q: What happens when a frozen Wine/native app stops pumping messages during a tree walk?**  
   **A:** Ban synchronous pull IPC. Apps push incremental tree deltas into compositor-owned double-buffered `memfd` rings; readers always traverse the last immutable snapshot in O(1) with a `STALE` flag and zero blocking.
3. **Q: How do malicious window titles or zero-font elements perform prompt injection against `kira-ai`?**  
   **A:** The compositor clips nodes against actual rendered surface bounds (dropping zero-size/occluded text), tags all app-supplied text `UNTRUSTED_DATA` with surface PID/origin metadata, and gates mutating agent actions behind explicit user confirmation.

### Layer-3 Novel Invention: `Kira-AccessTree` (Modular C11)
- `src/a11y/{a11y_schema.h, a11y_ring.c, a11y_policy.c, a11y_bridge_msaa.c, a11y_bridge_accesskit.c, a11y_bridge_android.c, a11y_agent_gate.c}`: 64-byte POD `KiraA11yNode`, seqlock double-buffered `memfd` push snapshots, compositor occlusion clipping & secret redaction, and provenance-tagged `kira-ai` automation gate.
- **Peer-Reward Score: `87 / 100` — Verdict: `BUILD_NEXT`**
- **Citations:** [Apple AXUIElement](https://developer.apple.com/documentation/applicationservices/axuielement) · [Android Accessibility Security](https://developer.android.com/blog/posts/enhancing-android-security-stop-malware-from-snooping-on-your-app-data) · [GNOME Newton Blog](https://blogs.gnome.org/tbernard/2025/04/)

---

## Study 122.4 — Userspace-First Signed Driver & Firmware Package Manager (`Kira-DriverKit`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `win2k-master.zip`)
- **INF Parsing & HWID Ranking:** `base/pnp/setupapi/infload.c` (`LoadInfFile`, `LoadPrecompiledInf`), `infcache.c` (`InfCacheSearchEnum`), and `devdrv.c` (`SetupDiBuildDriverInfoList`, `RANK_HWID_INF_HWID_BASE`..`RANK_NO_MATCH` in `devinst.h`) deterministically rank hardware/compatible IDs; `cfgmgr32/devnode.c` manages live devnode enable/disable.
- **Catalog Signing & Manual Rollback:** `setupapi/{fileq4.c, fileutil.c}` (`pSetupVerifyQueuedCatalogs`, `CryptCATAdmin*`, `WinVerifyTrust`) verified `.cat` hashes but allowed UI bypasses; `backup.c` + `newdev/init.c` (`RollbackDriver`) only supported manual rollback without automatic boot-health recovery.

### Cross-OS Comparison (2025–2026)
- **macOS `DriverKit` (`dext`):** Moves USB/HID/Audio/NIC drivers to sandboxed userspace processes with strict entitlements.
- **Linux `udev` / `kmod` / `fwupd`:** Appended X.509/ML-DSA kernel module signatures (`CONFIG_MODULE_SIG_FORCE`) + LVFS UEFI Capsule-on-Disk (`fwupd`), but `/lib/firmware` blobs lack native kernel signature verification.
- **Windows 11 WDAC + HVCI:** Kernel `.sys` blast radius and BYOVD blocklist bypasses (e.g., CVE-2025-59033).

### Adversarial Self-Q&As
1. **Q: How do BYOVD attacks defeat signed kernel drivers, and how does `Kira-DriverKit` neutralize them?**  
   **A:** Attackers load legitimately signed vulnerable `.sys` drivers. `Kira-DriverKit` runs USB/HID/Audio/NIC/Storage drivers in unprivileged `seccomp-bpf` userspace sandboxes with least-privilege device FDs plus an Ed25519 + BYOVD hash/signer revocation gate.
2. **Q: How do bad driver or firmware updates cause unrecoverable bootloops?**  
   **A:** In-place overwrites break next boot. `Kira-DriverKit` stages `.kdrv` packages into immutable A/B generations with a 45 s boot-health watchdog that automatically rolls back if display/input/storage fail to reach `READY`.
3. **Q: Do strict signatures brick older PCs needing unsigned legacy Wi-Fi/GPU firmware blobs?**  
   **A:** No—wrap legacy blobs in a KiraOS-signed Reproducible Firmware Bundle with `WHENCE`-verified SHA-256 hashes, and restrict local overrides to explicit per-device-ID TOFU pins logged in audit state.

### Layer-3 Novel Invention: `Kira-DriverKit` (Modular C11)
- `src/driverkit/{manifest_parser.c, sig_verifier.c, dext_supervisor.c, fw_capsule_mgr.c, txn_rollback.c}`: Deterministic HWID/CID ranking, Ed25519 + BYOVD CRL verifier, sandboxed userspace driver supervisor, LVFS/hash-pinned firmware manager, and automatic 45 s A/B boot-health rollback.
- **Peer-Reward Score: `86 / 100` — Verdict: `BUILD_NEXT`**
- **Citations:** [Apple DriverKit & SystemExtensions](https://developer.apple.com/system-extensions/) · [CVE-2025-59033 WDAC Analysis](https://www.sentinelone.com/vulnerability-database/cve-2025-59033/) · [Linux Module Signing](https://www.kernel.org/doc/html/v4.10/admin-guide/module-signing.html) · [fwupd & LVFS Capsules](https://safeguard.sh/resources/blog/firmware-updates-on-linux-with-fwupd-and-lvfs-how-uefi-capsule-updates-work)

---

## Study 122.5 — Deterministic Memory Arena & Legacy Syscall Interposition (`Kira-MemArena-Sandbox`)

### Clean-Room Archive Analysis (`MS-DOS-main.zip`, `windows_nt_3_5_source_code-master.zip`)
- **MS-DOS v4.0 MCB & TSR Chaining:** `v4.0/src/INC/ARENA.INC` defines 16-byte in-band headers (`0x4D`/`0x5A` signatures, `arena_owner`, `arena_size`); `v4.0/src/DOS/ALLOC.ASM` walks/coalesces chains (`arena_next`, `check_signature`, `Coalesce`, `$ALLOC`/`$SETBLOCK`/`$DEALLOC`); `GETSET.ASM` exposes raw IVT hooking (`INT 21h` 35h/25h), while `MEMM/MEMM386.ASM` implements V86/EMS dispatch.
- **NT 3.5 Virtual Memory & Traps:** `PRIVATE/NTOS/MM/ALLOCVM.C` replaces in-band headers with out-of-band VAD trees (`NtAllocateVirtualMemory`, `MiInsertVad`, `MEM_TOP_DOWN`); `RTL/HEAP.C` adds `RtlpCoalesceFreeBlocks`/`RtlpValidateHeapSegment`; `KE/I386/TRAP.ASM` and `VDM/I386/{VDMINTS.C, VDMFAULT.C}` trap V86 faults/BOPs in ring 0.

### Cross-OS Comparison (2025–2026)
- **macOS Mach VM & Rosetta 2:** `mach_vm_allocate`/`mach_vm_map` with `VM_MAKE_TAG(...)` region accounting; Rosetta 2 runs AOT/JIT translation with kernel-verified per-page code-directory hashes.
- **Linux `mmap` / `userfaultfd` / SUD:** `PR_SET_SYSCALL_USER_DISPATCH` (SUD) intercepts legacy Win32/DOS syscalls via memory-range exclusion and a zero-syscall userspace selector byte (`SIGSYS`); `userfaultfd` restricts unprivileged pagers to `UFFD_USER_MODE_ONLY`; `MAP_32BIT` caps at 2 GiB (halving 4 GiB LAA apps).

### Adversarial Self-Q&As
1. **Q: How does a legacy app weaponize in-band MCB/heap headers (`0x4D`/`0x5A`)?**  
   **A:** A 1-byte overflow corrupts the adjacent header/free-list pointer, turning `Coalesce` into an arbitrary-write primitive. **Fix:** Store all arena descriptors, bitmaps, and virtual IVT chains strictly out-of-band in an `mprotect(PROT_NONE)`-bracketed supervisor slab.
2. **Q: Can a malicious guest deadlock or starve a `userfaultfd` pager?**  
   **A:** Yes via kernel-mode faults holding `mmap_lock` or multi-thread fault floods. **Fix:** Enforce `UFFD_USER_MODE_ONLY`, run a non-blocking supervisor with per-arena fault quotas/timeouts, and fail-closed with `UFFDIO_WAKE` + guest `SIGSEGV`.
3. **Q: Why does `< 4 GiB` address-space exhaustion break legacy Win32/DOS apps on 64-bit hosts?**  
   **A:** `MAP_32BIT` stops at 2 GiB and host libc/ld.so fragment the low 4 GiB aperture. **Fix:** Pre-reserve `[0x00010000, 0xFFFF0000)` at early bootstrap with `PROT_NONE | MAP_NORESERVE`, keep all runtime/SUD trampolines above `0x100000000`, and carve guest mappings via `MAP_FIXED_NOREPLACE`.

### Layer-3 Novel Invention: `Kira-MemArena-Sandbox` (Modular C11)
- `src/runtime/arena/{kira_arena_vad.c, kira_sud_gate.c, kira_uffd_pager.c, kira_arena_audit.c}`: Out-of-band VAD interval tree over pre-reserved 4 GiB aperture with Mach-inspired region tags, high-memory `PR_SET_SYSCALL_USER_DISPATCH` trampoline for legacy `int 0x21`/`int 0x2E`/`syscall` traps, bounded `UFFD_USER_MODE_ONLY` pager, and zero-alloc crash telemetry.
- **Peer-Reward Score: `88 / 100` — Verdict: `BUILD_NOW`**
- **Citations:** [Apple Rosetta 2 Security](https://support.apple.com/en-in/guide/security/secebb113be1/web) · [Linux Syscall User Dispatch](https://docs.kernel.org/admin-guide/syscall-user-dispatch.html) · [Linux userfaultfd Docs](https://docs.kernel.org/admin-guide/mm/userfaultfd.html) · [mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html)

---

## Master 10-Agent Peer-Reward Scoreboard (Studies 121–122)

**10-Agent Mean Score:** **`86.50 / 100`** (`4` `BUILD_NOW`, `6` `BUILD_NEXT`, `0` `DEFER`, `0` `REJECT`)

| Rank | Agent | Layer-3 Invention | Primary Local Archive + Cross-OS Focus | Score | Verdict |
| :---: | :---: | :--- | :--- | :---: | :---: |
| **#1** | A4 | **`Kira-UnwindBridge`** | NT `exdsptch.c` `.pdata` vs Mach exception ports & Linux SFrame / `.eh_frame` | **88 / 100** | **`BUILD_NOW`** |
| **#1** | A6 | **`Kira-SurfaceScaler`** | NT `ntgdi/gre` + `ddraw` vs Quartz HiDPI & Wayland `wp-fractional-scale-v1` + Mesa `crocus` | **88 / 100** | **`BUILD_NOW`** |
| **#1** | A7 | **`Kira-NetGuard`** | NT `ndis`/`tcpip`/`ipfltdrv` vs macOS `NEFilterDataProvider` & Linux cgroup-bpf | **88 / 100** | **`BUILD_NOW`** |
| **#1** | A10 | **`Kira-MemArena-Sandbox`** | MS-DOS `ALLOC.ASM` + NT 3.5 `ALLOCVM.C` vs Mach VM & Linux SUD/`userfaultfd` | **88 / 100** | **`BUILD_NOW`** |
| **#5** | A2 | **`Kira-AsyncIO-Port`** | NT `ke/queueobj.c` + `complete.c` vs `libdispatch`/`kqueue` & Linux 7.0 `io_uring` | **87 / 100** | **`BUILD_NEXT`** |
| **#5** | A8 | **`Kira-AccessTree`** | NT `oleacc` + `ctf` vs macOS `AXUIElement`, Android A11y & Linux AccessKit/Newton | **87 / 100** | **`BUILD_NEXT`** |
| **#7** | A9 | **`Kira-DriverKit`** | NT `setupapi`/`cfgmgr32` vs macOS `DriverKit` (`dext`) & Linux `kmod`/`fwupd` | **86 / 100** | **`BUILD_NEXT`** |
| **#8** | A3 | **`Kira-CredBroker`** | NT `lsa`/`kerberos`/`sspi` vs macOS `Security.framework` & Linux `keyctl`/FIDO2 | **85 / 100** | **`BUILD_NEXT`** |
| **#9** | A1 | **`Kira-TrapVMM`** | NT `vdm`/`mvdm/softpc` vs macOS `Virtualization.framework` & Linux KVM/`crosvm`/Xen | **84 / 100** | **`BUILD_NEXT`** |
| **#9** | A5 | **`Kira-SnapVault`** | NT `volsnap`/`vss` vs macOS APFS local snapshots & Linux `dm-snapshot`/Btrfs | **84 / 100** | **`BUILD_NEXT`** |
