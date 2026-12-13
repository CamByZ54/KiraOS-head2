# KiraOS `v0.1.0-alpha` — Local-Archive & Cross-OS Deep Research (Part A: Virtualization, Async I/O, Credential Isolation, Exception Unwinding & CoW Snapshots)

**Date:** 2026-12-12  
**Sources:** Clean-room architectural analysis of local 2.4 GB archives (`nt5src-master.zip`, `win2k-master.zip`, `windows_nt_3_5_source_code-master.zip`) compared against 2025–2026 macOS/iOS (Darwin/XNU/Mach) and Linux 6.12+/7.0. Zero verbatim code copied.  
**Hardware Baseline:** Everyday 64-bit PCs (including Intel Pentium G3240 Haswell 2C/2T, no VT-d/IOMMU, 8 GB RAM, Intel HD Graphics) scaling up to modern multi-core Vulkan 1.2/1.3 & VT-d workstations.

---

## Study 121.1 — Hardware-Trap Virtualization & Multi-OS Hypervisor (`Kira-TrapVMM`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `windows_nt_3_5_source_code-master.zip`)
- **Kernel Monitor Switch:** `ntos/vdm/i386/strtexec.c` (`VdmpStartExecution`, `VdmSwapContexts`, `VdmEndExecution`) and `vdmentry.c` (`NtVdmControl`, `VdmCheckPMCliTimeStamp`) implement a kernel-mode trap-and-reflect loop between 32-bit host and V86/16-bit guest contexts using per-thread `VDM_TIB` state (`vdmtib.c`).
- **Trap & Fault Reflection:** `ntos/vdm/i386/vdmfault.c` (`VdmDispatchPageFault`), `vdmnpx.c` (`VdmDispatchIRQ13`), `vdmop0f.asm`, and `vdmoprnd.asm` decode sensitive opcodes (`CLI`/`STI`/`PUSHF`/`POPF`/`IN`/`OUT`) in-kernel before reflecting unhandled faults to user space. NT 3.5 `MVDM/SOFTPC/BASE/BIOS/CNTLBOP.C` uses invalid-opcode BOP escapes for fast host hypercalls, while `mvdm/wow32/` (`wkman.c`, `wdos.c`, `wmsg16.c`) thunks Win16 APIs directly.
- **Virtual PIC & Deferred Timer Coalescing:** `ntos/vdm/i386/vdmints.c` (`VdmDispatchInterrupts`, `VdmpDelayInterrupt`, `VdmpDelayIntDpcRoutine`, `Ke386VdmInsertQueueApc`, `VdmpEnterIcaLock`) coordinates with user-space virtual 8259A PIC and PIT in NT 3.5 `MVDM/SOFTPC/BASE/SYSTEM/ICA.C` (`ica_hw_interrupt`, `ica_eoi`, `ica_enable_iret_hook`), `TIMER.C`, and `HOST/SRC/NT_EOI.C` to batch IRQ delivery via DPC/APC and prevent exit storms.

### Cross-OS Comparison (2025–2026)
| Stack | Model | Multi-OS Guests | GPU Path | G3240 (2C/2T, 8 GB, No VT-d) Fit |
| :--- | :--- | :--- | :--- | :--- |
| **macOS `Virtualization.framework`** | Hosted + VirtIO / `libkrun` | Linux/macOS native; x86_64 deprecated | Metal/2D VirtIO | VirtIO-first minimal device model is the key lesson |
| **Linux KVM + `crosvm` / QEMU** | Ring-0 kernel VMM | Windows, Linux, Android (ARCVM) | `virtio-gpu` (`virgl` GL 4.3, `venus` Vulkan) | **Best fit:** VT-x + EPT works; microVMs fit `< 512 MB` |
| **Xen (Dom0/DomU)** | Type-1 Bare-Metal | Linux, Windows, BSD (PVH/HVM) | VFIO needs VT-d | **Poor fit:** Dom0 RAM overhead + no VT-d blocks passthrough |

### Adversarial Self-Q&As
1. **Q: Won't VM-exit storms on a 2C/2T Pentium G3240 destroy interactive desktop latency?**  
   **A:** Yes without strict exit coalescing. Unbatched MMIO/PIO, APIC EOI, or spinlock exits stall the host compositor. Mitigation: mandatory KVM in-kernel `irqchip` + `ioeventfd`/`irqfd`, paravirtualized `virtio` rings (zero legacy PIO), single-vCPU default for background guests, and adaptive `halt_poll_ns` throttling.
2. **Q: Can `Kira-TrapVMM` use VFIO passthrough, Intel GVT-g, or `virtio-gpu` Venus on Intel HD Haswell?**  
   **A:** No to all three on G3240: it lacks VT-d (blocking VFIO), GVT-g dropped Haswell (Broadwell–Kaby Lake only), and Haswell's `hasvk` lacks complete Vulkan whereas Venus targets Gen9+ ANV/RADV/NVIDIA. Mitigation: auto-route Haswell to `virtio-gpu` 2D + `virgl` OpenGL 4.3 (`crocus`), reserving Venus for Gen9+/dGPU hosts.
3. **Q: Should KiraOS build a Xen-style Type-1 bare-metal hypervisor instead of a Linux-host KVM micro-VMM?**  
   **A:** No for `v0.1.0-alpha`. A standalone Type-1 hypervisor forces maintaining custom ACPI, scheduler, and Dom0 driver domains, doubling RAM tax on 8 GB PCs and breaking consumer Wi-Fi/GPU hardware. Linux KVM already provides ring-0 virtualization while reusing upstream drivers and Wayland/DRM.

### Layer-3 Novel Invention: `Kira-TrapVMM` (Modular C11)
- `src/vmm/kvm_core.c`: Minimal `/dev/kvm` lifecycle, EPT memory slots, in-kernel LAPIC/IOAPIC, and G3240-aware vCPU quota pinning.
- `src/vmm/trap_coalesce.c`: Shared-memory `KIRA_TRAP_PAGE` (clean-room analog to `VDM_TIB`) batching `ioeventfd` doorbells, deferred virtual timer ticks, and PV hypercalls.
- `src/vmm/virtio_bus.c`: Strictly paravirtualized `virtio` devices (`blk`, `net`, `fs`, `vsock`, `snd`) with zero legacy 8259/IDE/VGA emulation.
- `src/vmm/gpu_bridge.c`: Capability-probed display router (`virtio-gpu` 2D/`virgl` on Haswell `crocus`; Venus/cross-domain Wayland on Gen9+/RADV via DMA-BUF).
- **Peer-Reward Score: `84 / 100` — Verdict: `BUILD_NEXT`**
- **Citations:** [Intel Pentium G3240 Specs](https://www.intel.com/content/www/us/en/products/sku/80796/intel-pentium-processor-g3240-3m-cache-3-10-ghz/specifications.html) · [QEMU VirtIO-GPU](https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html) · [Mesa Venus](https://docs.mesa3d.org/drivers/venus.html) · [Chromium crosvm](https://chromium.googlesource.com/crosvm/crosvm/) · [Mesa HASVK Split](https://www.phoronix.com/news/Intel-ANV-HASVK-Split-Merged) · [Xen vs KVM 2026](https://storware.eu/blog/xen-vs-kvm-comparison-of-hypervisors/)

---

## Study 121.2 — Async Completion Ports & Unified Cross-OS I/O (`Kira-AsyncIO-Port`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `win2k-master.zip`)
- **Kernel Queue & Concurrency Throttling:** `ntos/ke/queueobj.c` (`KeInitializeQueue`, `KeInsertQueue`, `KeRemoveQueue`, `KeRundownQueue`) defaults `MaximumCount` to `KeNumberProcessors` and maintains `CurrentCount` active workers.
- **LIFO Wakeup & Blocker Handoff:** Sleeping workers append to `Header.WaitListHead`, while `KiInsertQueue` and `KiActivateWaiterQueue` pop waiters from `Blink` (strict LIFO) to preserve L1/L2 cache warmth; blocking on another dispatcher object decrements `CurrentCount` and releases one replacement waiter.
- **Overlapped IRP Completion:** `ntos/io/iomgr/complete.c` (`NtCreateIoCompletion`, `NtSetIoCompletion`, `NtRemoveIoCompletion`, `IOP_MINI_COMPLETION_PACKET`) and `internal.c` (`IopCompleteRequest`) / `iosubs.c` (`IoCancelIrp`) route completed overlapped IRPs directly to `FileObject->CompletionContext->Port`.

### Cross-OS Comparison (2025–2026)
- **macOS `libdispatch` / `kqueue`:** `kqueue(2)` leaves `EVFILT_AIO` unsupported; `libdispatch` multiplexes I/O on a per-process `kqueue` backed by `pthread_workqueue` throttled by logical CPUs, QoS classes, and memory pressure.
- **Linux 6.12+/7.0 `io_uring`:** `IORING_SETUP_COOP_TASKRUN` eliminates forced IPIs and `IORING_SETUP_DEFER_TASKRUN` defers completion processing to `io_uring_enter`; Linux 7.0 (Feb 2026) added stacked cBPF SQE filtering to close `seccomp` blind spots.

### Adversarial Self-Q&As
1. **Q: How do completion ports trigger thundering-herd thread explosion on dual-core CPUs?**  
   **A:** Readiness loops without `EV_ONESHOT` wake all workers at once; transient mutex waits can also trigger replacement wakeups that all become runnable simultaneously. **Fix:** Enforce `active_cap = min(max_concurrency, nr_cpus)` with a 2-phase hysteresis timer before spawning replacement workers.
2. **Q: Why do ChromeOS, Android, and Docker disable `io_uring` despite its speed?**  
   **A:** Shared-memory SQEs bypass traditional syscall-level `seccomp` filters and have a large CVE history. **Fix:** Default-deny capability bitmap per port validating every SQE opcode and fd right before kernel submission, with clean `epoll` fallback when `kernel.io_uring_disabled > 0`.
3. **Q: How does cancellation-race use-after-free occur in overlapped buffers?**  
   **A:** Freeing a user buffer immediately when `cancel()` returns while DMA or an async worker is still finishing writes. **Fix:** Bind every in-flight operation to an epoch-tagged `kira_io_token_t` (generation + atomic refcount) and reclaim buffers strictly after the terminal `KIRA_IO_CANCELED`/`KIRA_IO_DONE` CQE is reaped.

### Layer-3 Novel Invention: `Kira-AsyncIO-Port` (Modular C11)
- `include/kira/asyncio_port.h`: Unified 64B SQE / 32B CQE ABI and capability bitmask (`READ | WRITE | NET | TIMER`).
- `src/asyncio/port_queue.c`: Lock-free ring + LIFO waiter stack with dual-core concurrency hysteresis.
- `src/asyncio/port_security.c` & `port_lifetime.c`: Default-deny opcode/fd gatekeeper + generation-stamped buffer leases preventing cancel-race UAF.
- `src/asyncio/backend_linux.c` & `backend_win32_shim.c`: `io_uring` (`DEFER_TASKRUN`/`COOP_TASKRUN`) with `epoll` fallback plus Win32 IOCP translation.
- **Peer-Reward Score: `87 / 100` — Verdict: `BUILD_NEXT`**
- **Citations:** [io_uring_setup(2)](https://man7.org/linux/man-pages/man2/io_uring_setup.2.html) · [Linux 7.0 io_uring BPF Filter](https://www.phoronix.com/news/Linux-7.0-IO-uring-BPF-Filter) · [io_uring Hardening 2026](https://www.systemshardening.com/articles/linux/io-uring-hardening/) · [libdispatch Internals](https://www.macinternals.app/en/blog/libdispatch-internals)

---

## Study 121.3 — Process-Isolated Credential & Passkey Broker (`Kira-CredBroker`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `win2k-master.zip`)
- **Logon & Package Dispatch:** `ds/security/base/lsa/server/cfiles/aulogon.c` dispatches `LsapAuApiDispatchLogonUser` over LPC (`server/klpc.cxx`: `CreateLpcPort`, `LpcServerThread`) into authentication packages (`protocols/kerberos/client2/logonapi.cxx`: `LsaApLogonUserEx2`, `KerbSspiLogonUser`).
- **Centralized Exposure:** `server/logons.cxx` (`LsapCreateLsaLogonSession`), `client2/tktcache.cxx` (`KerbCacheTicket`), and `server/credmgr.cxx` (`LsaProtectMemory`, `CredpWriteCredential`) co-locate all active user credentials in one privileged `lsass.exe` address space, creating a single high-value scraping target.

### Cross-OS Comparison (2025–2026)
- **macOS/iOS:** `securityd` + Secure Enclave non-exportable P-256 keys, `LocalAuthentication` (`LAContext`) consent, `CryptoTokenKit`, and code-signed `keychain-access-groups`.
- **Linux:** Kernel `struct key` (`keyctl`) with `memzero_explicit()`, `systemd-homed` + FIDO2/LUKS2, and `systemd-creds` per-namespace isolation.

### Adversarial Self-Q&As
1. **Q: How does `Kira-CredBroker` prevent LSASS-style memory scraping?**  
   **A:** Split an unprivileged Policy Front-End from per-session Vault Workers hardened with `PR_SET_DUMPABLE=0`, `seccomp-bpf`, `mlock()`, and `memfd_secret()`/`keyctl`. Raw keys never enter caller memory; only signed assertions cross IPC.
2. **Q: How do we block pass-the-ticket and token replay across sandboxes?**  
   **A:** Bind every handle and assertion to kernel-attested caller identity (`SO_PEERCRED`, `SO_PEERPIDFD`, cgroup/app ID) plus a short-lived channel-binding nonce.
3. **Q: How do we keep offline key-unlock usable on older PCs without TPM 2.0?**  
   **A:** 3-tier hardware-adaptive KEK ladder: Tier 1 TPM 2.0 PCR-sealed + PIN; Tier 2 USB FIDO2 `hmac-secret`; Tier 3 (Haswell/non-TPM) Argon2id passphrase cached in non-swappable `keyctl` session keyring scrubbed on suspend/idle lock.

### Layer-3 Novel Invention: `Kira-CredBroker` (Modular C11)
- `src/cred/{broker_ipc.c, vault_worker.c, kek_ladder.c, passkey_ctap.c, compat_sspi.c, consent_gate.c}`: Unix `SEQPACKET` broker with `SO_PEERCRED`/`pidfd` attestation, isolated non-dumpable vault workers, CTAP2/FIDO2 passkey signing, Wine/Proton SSPI proxy, and compositor-trusted user-presence consent.
- **Peer-Reward Score: `85 / 100` — Verdict: `BUILD_NEXT`**
- **Citations:** [Apple Platform Security](https://help.apple.com/pdf/security/en_US/apple-platform-security-guide.pdf) · [Apple Secure Enclave Keys](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave) · [Apple CryptoTokenKit](https://developer.apple.com/documentation/cryptotokenkit) · [Linux Kernel Keyring Isolation](https://vpnrice.com/news/linux-kernel-keyring-cryptographic-key-isolation-vpn)

---

## Study 121.4 — Cross-ABI Exception & Unwind Dispatcher (`Kira-UnwindBridge`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `windows_nt_3_5_source_code-master.zip`)
- **i386 Stack-Chained SEH:** `ntos/rtl/i386/exdsptch.c` walks writable stack `EXCEPTION_REGISTRATION_RECORD` lists in `RtlDispatchException`/`RtlUnwind` with `RtlpGetStackLimits` and 4-byte alignment checks (`& 0x3`), plus `RtlCallVectoredExceptionHandlers` in NT5.
- **AMD64/RISC Table-Driven Unwind:** `ntos/rtl/amd64/exdsptch.c` (2,388 LOC) and NT 3.5 `RTL/ALPHA/EXDSPTCH.C` eliminate stack-resident pointers: `KiDispatchException` -> `RtlDispatchException` looks up read-only PE `.pdata` `RUNTIME_FUNCTION` entries via `RtlLookupFunctionEntry` (plus `RtlAddFunctionTable` for JIT) and replays `UNWIND_INFO` opcodes (`UWOP_PUSH_NONVOL`, `UWOP_ALLOC_LARGE`, `UWOP_SAVE_XMM128`, `UWOP_PUSH_MACHFRAME`) in `RtlVirtualUnwind`/`RtlUnwindEx` with `EXCEPTION_COLLIDED_UNWIND` handling.

### Cross-OS Comparison (2025–2026)
- **macOS/iOS (XNU):** Mach IPC `task_set_exception_ports` (thread -> task -> host) + `__TEXT,__unwind_info` 4-byte compact descriptors in 2-level 4 KiB pages with `__eh_frame` fallback.
- **Linux (ELF):** `rt_sigaction` (`SA_SIGINFO`, `SA_ONSTACK`) + DWARF `.eh_frame` + **SFrame** (`PT_GNU_SFRAME`, glibc 2.42, Linux 6.17 deferred unwind) and Linux 2026 `unwind_user`.

### Adversarial Self-Q&As
1. **Q: How do i386 SEH chain overwrites bypass dispatch, and does `.pdata` fully neutralize them?**  
   **A:** On i386, buffer overflows overwrite stack-resident `EXCEPTION_REGISTRATION_RECORD` `Next`/`Handler` pointers while still passing stack-bounds checks. AMD64 `.pdata` fixes stack overwrites, but writable dynamic JIT tables (`RtlAddFunctionTable`) remain hijackable unless sealed in read-only pages.
2. **Q: Why do Linux crash unwinders deadlock during `SIGSEGV` / `SIGBUS` handling?**  
   **A:** Calling `dl_iterate_phdr` or `libunwind` inside a signal handler acquires `_dl_load_lock` or allocator locks; faulting while holding those locks causes permanent self-deadlock.
3. **Q: Where does cross-ABI stack-frame translation break between PE `.pdata`, Mach-O `__unwind_info`, and ELF `.eh_frame`?**  
   **A:** Win64 32-byte shadow space & non-volatile `RDI`/`RSI`/`XMM6–15` vs SysV 128-byte red zone; asynchronous fault sites in Mach-O compact unwind; and `rt_sigreturn` signal trampolines requiring explicit frame matchers.

### Layer-3 Novel Invention: `Kira-UnwindBridge` (Modular C11)
- `src/unwind/bridge_registry.c`: RCU/seqlock double-buffered, read-only-sealed `[pc_start, pc_end)` interval table populated at load time (zero `dl_iterate_phdr` or heap allocation in fault context).
- `src/unwind/bridge_ir.h`: Canonical 32-byte `kira_frame_rule_t` normalizing PE `.pdata`, Mach-O `__unwind_info`, ELF `.sframe`, and bounded `.eh_frame` (capped at 16,384 ops) tagged by ABI (`SYSV`, `WIN64`, `DARWIN`, `SIGNAL`).
- `src/unwind/bridge_dispatch.c` & `bridge_validate.c`: Dedicated `SA_ONSTACK` trampoline translating `ucontext_t` <-> Win64 `CONTEXT`, guarding `EXCEPTION_COLLIDED_UNWIND`, and validating every stack read and handler target against sealed executable bitmaps.
- **Peer-Reward Score: `88 / 100` — Verdict: `BUILD_NOW`** (Tier-1 foundation for multi-ABI runtime & local-first crash diagnostics).
- **Citations:** [XNU Mach Exception Ports 2026](https://shindan.io/en/blog/darksword-remotecall-analysis-of-the-thread-manipulation-primitive) · [LLVM Compact Unwind](https://llvm.org/docs/CodeGenerator.html) · [LWN `unwind_user` Aug 2026](https://lwn.net/Articles/1090319/) · [Oracle SFrame in glibc 2.42 & Linux 6.17](https://blogs.oracle.com/linux/beyond-eh-frame-frame-pointers-the-technical-underpinnings-of-sframe)

---

## Study 121.5 — Crash-Safe Copy-on-Write Volume Snapshots (`Kira-SnapVault`)

### Clean-Room Archive Analysis (`nt5src-master.zip`, `win2k-master.zip`)
- **Block CoW & Diff-Area:** `drivers/storage/volsnap/driver/{volsnap.h, volsnap.cxx}` intercepts writes in `VolSnapWrite` at 16 KiB granularity (`BLOCK_SIZE = 0x4000`) and copies original blocks into `VSP_DIFF_AREA_FILE` (`VspAllocateDiffAreaSpace`, `VspGrowDiffArea`).
- **Flush-and-Hold Quiesce & Teardown:** `IOCTL_VOLSNAP_FLUSH_AND_HOLD_WRITES` (`VspFlushAndHoldWrites`) arms a `KeSetTimer` watchdog and checks `VspCheckForMemoryPressure` (256 KiB probe) before `VspEndCommitDpc` / `IOCTL_VOLSNAP_RELEASE_WRITES` thaws I/O; `VspDeleteOldestSnapshot` / `VspAutoCleanup` reclaim space under pressure. (`win2k-master.zip` predates `volsnap.sys`.)

### Cross-OS Comparison (2025–2026)
- **macOS APFS:** O(1) extent-tree CoW (`fs_snapshot_create`/`fs_snapshot_revert`) with atomic transaction checkpoints and hourly/pre-update local snapshots.
- **Linux `dm-snapshot` / Btrfs:** `dm-snapshot` permanently invalidates (`valid=0`) on diff-area overflow; `FIFREEZE` (`freeze_super`) can deadlock under swap/page-fault writeback; Btrfs subvolumes provide atomic CoW without fixed diff-area invalidation.

### Adversarial Self-Q&As
1. **Q: What happens when a 40 GB game patch or VM write storm fills the CoW diff-area?**  
   **A:** `dm-snapshot` permanently invalidates snapshots. **Fix:** Bounded diff-pool budget (default 10% free space) with 75% warning/thinning of non-pinned snapshots and 90% clean refusal of new snapshots while preserving pinned boot-recovery snapshots.
2. **Q: How do we stop elevated ransomware from wiping snapshots like `vssadmin delete shadows`?**  
   **A:** Kernel-enforced monotonic-clock WORM retention leases (24h hourly, 7d pre-update) sealed by TPM/boot-keyed tokens; early deletion requires physical-presence confirmation (secure compositor SAK prompt).
3. **Q: How do we prevent write-quiesce deadlocks on an 8 GB laptop under swap pressure?**  
   **A:** Pre-allocate `mlockall` quiesce slabs, exempt swap from freeze barriers, and enforce a hard 250 ms kernel abort watchdog that cancels quiesce and retries on idle.

### Layer-3 Novel Invention: `Kira-SnapVault` (Modular C11)
- `src/snap/{snap_epoch.c, snap_cow_map.c, snap_quota.c, snap_worm.c, snap_ctl.c}`: 250 ms swap-exempt quiesce epoch, 16 KiB extent-coalescing CRC32C CoW B-tree with dual-superblock commit, 75%/90% watermark governor, monotonic WORM retention leases, and atomic update/boot-rollback IPC.
- **Peer-Reward Score: `84 / 100` — Verdict: `BUILD_NEXT`**
- **Citations:** [Microsoft VSS Docs](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service) · [Apple Time Machine Local Snapshots](https://support.apple.com/en-in/102154) · [Linux dm-snapshot Docs](https://docs.kernel.org/admin-guide/device-mapper/snapshot.html) · [Btrfs Subvolumes](https://btrfs.readthedocs.io/en/latest/Subvolumes.html)
