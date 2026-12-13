# Subsystem 08: Bootloader, HAL, ACPI & Hardware Abstraction — Clean-Room Architectural Research & Deep Self-Q&A

**Target System:** KiraOS `v0.1.0-alpha` (Minimal Hardened Linux Kernel + 100% Custom C11 Userland)
**Clean-Room Methodology:** Directory layouts and high-level OS architectural concepts were inspected on-demand via Python `zipfile` over `MS-DOS-main.zip`, `win2k-master.zip`, and `nt5src-master.zip` (zero archive extraction to disk; zero proprietary code, verbatim comments, or private struct definitions copied). Every architectural contrast is cross-checked directly against KiraOS `v0.1.0-alpha`'s 11 live boot, hardware, security, OTA, and QEMU files.

---

## 1. High-Level Architectural Synthesis

Operating system bootstrap and hardware abstraction evolved across three distinct architectural eras, each resolving critical reliability, security, and hardware-portability failure modes of the previous era.

### 1.1 Era 1 — 16-Bit Real-Mode BIOS Chainloading (MS-DOS `v4.0`)
- **Archive Topology (`MS-DOS-main.zip`):**
  - `v4.0/src/BOOT/MSBOOT.ASM` (512-byte partition boot record) chainloads `IO.SYS` (`v4.0/src/BIOS/{MSLOAD,MSBIO1,MSBIO2,MSINIT,SYSINIT1,SYSINIT2,SYSCONF}.ASM`).
  - Hardware-facing BIOS wrappers (`MSDISK`, `MSHARD`, `MSCON`, `MSCLOCK`, `MSAUX`, `MSLPT`) wrap ROM BIOS interrupts (`INT 13h` disk, `INT 10h` video, `INT 16h` keyboard).
  - `SYSINIT` parses `CONFIG.SYS`, links static character/block drivers, loads `MSDOS.SYS` (`v4.0/src/DOS/`), and execs `COMMAND.COM`.
- **Invariants & Failure Modes:**
  - Single 16-bit real-mode address space with zero privilege rings, zero memory protection, and zero cryptographic verification.
  - Any corrupted boot sector, bad `CONFIG.SYS` driver, or misbehaving TSR halts the machine with no automatic rollback or isolation.

### 1.2 Era 2 — Multi-Stage Protected-Mode Loader, Separable HAL DLL & ACPI PnP (NT5)
- **Archive Topology (`nt5src-master.zip`, `win2k-master.zip`):**
  - **Bootstrap (`base/boot/`):** `bootcode` (MBR/PBR) -> `startup` (16-bit real-to-protected transition) -> `bldr` (`NTLDR`/`osloader`), `detect` (`NTDETECT` x86 hardware probe), `efi` (early IA-64 EFI loader), `bootvid`, `oschoice`, and `setup`.
  - **Separable HAL (`base/hals/`):** Distinct platform builds (`halx86`, `halacpi`, `halmps`, `halsp`, `halia64`, `pciirqmp`, `processor`) compiled as swappable `hal.dll` binaries isolating `ntoskrnl` from PIC/APIC/MPS/ACPI interrupt controllers, timers, DMA, and PCI IRQ routing.
  - **ACPI, PnP & Power (`base/busdrv/acpi/`, `base/busdrv/pci/`, `base/ntos/io/pnpmgr/`, `base/ntos/po/`, `win2k-master/private/ntos/{io,config/boot,rtl/boot}`):** ACPI AML interpretation and embedded-controller/battery drivers (`acpi/driver`, `ec`, `battc`, `cmbatt`, `smbus`, `wmiacpi`) sit inside the kernel Plug-and-Play (`pnpmgr`) and Power Manager (`po`) IRP dispatch tree, coordinating S0–S5 system and D0–D3 device transitions.
- **Invariants & Failure Modes:**
  - Decoupling `hal.dll` from `ntoskrnl` allowed one kernel binary across incompatible 1990s x86 chipsets, but created static install-time HAL lock-in (motherboard/APIC swaps causing unbootable mismatches) and cross-DLL hot-path overhead for IRQL/spinlock/MMIO primitives.
  - "Last Known Good" only rolled back the `SYSTEM` registry ControlSet; corrupted boot binaries or drivers still produced unrecoverable boot loops.

### 1.3 Era 3 — UEFI Secure Boot, UKI/Initramfs, Unified Linux Kernel & Measured A/B Root (Modern Linux & KiraOS)
- **Firmware & Chain of Trust:** 64-bit UEFI replaces 16-bit BIOS with a PE/COFF runtime enforcing Secure Boot (`PK`/`KEK`/`db`/`dbx`) and measuring every stage into TPM 2.0 PCRs.
- **Unified Kernel vs Separable HAL:** One `vmlinuz` embeds platform backends (ACPICA, DeviceTree, LAPIC/x2APIC, PCIe ECAM, IOMMU) and resolves hardware differences at boot via runtime code patching (`alternatives`/`static_call`) and the unified device model (`sysfs`/`devtmpfs`/`uevent`).
- **Immutable Verified Root & Atomic Updates:** Early userspace (`initramfs`) activates `dm-verity` over an A/B immutable rootfs, verifies slot health, and runs `switch_root` into native PID 1 (`kira-init`).

### 1.4 Cross-Era Architectural Comparison

| Axis | MS-DOS (`v4.0`) | NT5 (`NTLDR` / HAL / ACPI) | Modern Linux UEFI / KiraBoot Target |
| :--- | :--- | :--- | :--- |
| **Firmware & Loader** | 16-bit BIOS MBR -> `MSBOOT` | BIOS PBR -> `NTLDR` + `NTDETECT` (IA-64 `efi`) | 64-bit UEFI + Secure Boot PE/UKI + `systemd-boot`/GRUB2 |
| **Hardware Layer** | `IO.SYS` ROM BIOS wrappers | Separable `hal.dll` (`halx86`/`halacpi`/`halmps`) | Unified kernel (`arch/` + ACPICA + DT + `alternatives`) |
| **Rootfs Transition** | Static FAT -> `SYSINIT` | `NTLDR` loads `SYSTEM` hive + boot drivers -> `smss` | `initramfs` (`rootfs`) -> `dm-verity` -> `switch_root` -> PID 1 |
| **Integrity Model** | None | Post-XP driver signing; no early PCR root binding | Secure Boot + TPM 2.0 PCRs + `dm-verity` Merkle root |
| **Rollback Model** | Manual overwrite | Last Known Good (`SYSTEM` ControlSet only) | Symmetric A/B slots + pre-boot try-count decrement |

### 1.5 KiraOS `v0.1.0-alpha` Live Boot & Hardware Inventory (Honest Status Audit)

| KiraOS File | LOC | Implemented in `v0.1.0-alpha` | Verified Gaps / Unwired Kernel Bridges |
| :--- | :---: | :--- | :--- |
| `src/kira_init.c` | 2,016 | Native C11 PID 1 + `--supervise`; mounts `/proc`, `/sys`, `/dev` (`devtmpfs`), `/dev/pts`, `/dev/shm`, `/tmp`, `/run`; supervises `kira-ai` + `kira-compositor` with EINTR-safe reaping & capped backoff | Does not yet mount `efivarfs` (`/sys/firmware/efi/efivars`) or `cgroup2`; no `switch_root` or `reboot()` path |
| `src/kira_efi_gpt_boot.c` | 765 | Pure C11 UEFI Spec 3.1.3 wire codec (`EFI_LOAD_OPTION`, `BootOrder`, mixed-endian GPT GUIDs, UTF-8 <-> UTF-16LE) | Pure memory codec — no `/sys/firmware/efi/efivars` file I/O yet |
| `src/kira_initramfs.c` | 981 | Manifest auditor, symlink/module resolver, `/proc/cmdline` parser (`root=`, `slot=`, `verity`), deterministic `switch_root` mount-plan builder/validator | Planner/auditor only — does not execute `mount()`, `chroot()`, or `execv()` |
| `src/kira_acpi.c` | 914 | Lid debounce (250 ms), inhibitor locks (`<=16`), docked external-display override, critical battery (5%), reads `/proc/acpi/button/lid` & writes `/sys/power/state` | Does not read/write `/sys/power/mem_sleep` (`s2idle` vs `deep`) or subscribe to `evdev` `SW_LID` |
| `src/kira_tpm2.c` | 797 | TPM 2.0 big-endian command/response codec (`Startup`, `GetRandom`, `PCR_Read`, `PCR_Extend`), software SHA-256 PCR bank, event-log replay verifier | Pure userspace codec/simulator — no `/dev/tpmrm0` transport or live TCG binary event-log parser |
| `src/kira_secboot_pe.c` | 522 | PE/COFF Authenticode SHA-256 digest (skipping CheckSum, Security DataDir, cert table) + `db`/`dbx` hash allow/deny policy (`dbx` wins) | No PKCS#7 / X.509 RSA/ECDSA signature-chain verification yet |
| `src/kira_dmverity.c` | 654 | `dm-verity` v1 superblock build/parse/validate, salted SHA-256 block hashing, Merkle tree builder & block verifier | Pure userspace verifier — no kernel `DM_TABLE_LOAD` ioctl or `/dev/mapper` activation yet |
| `src/kira_ota.c` | 835 | Symmetric `SLOT_A`/`SLOT_B` state machine, `tries_remaining`, `successful_boot`, `rollback_count`, SHA-256 slot check, CRC32 + `rename()` persistence | Missing `fsync()` + parent-dir `fsync()` durability; not yet bridged to UEFI `BootNext` or BLS |
| `scripts/kira-build-iso.sh` | 701 | Reproducible (`SOURCE_DATE_EPOCH`) ISO builder staging 6 C11 binaries, emitting `grub.cfg` + `systemd-boot` entry, building ISO via `grub-mkrescue` | Does not yet package signed UKIs (`ukify`/`sbsign`) or `veritysetup` hash trees |
| `scripts/kira-initramfs-stage.sh` | 851 | ELF64-verified staging & pure-Python deterministic `newc` CPIO+gzip packer booting directly to `/system/bin/kira-init` | Single-stage ramfs boot — no Stage-1 -> `dm-verity` block-root `switch_root` handoff yet |
| `scripts/kira-qemu-boot.sh` | 444 | QEMU `q35` + OVMF auto-detect, KVM/TCG auto-select, `-cdrom` ISO & `-kernel`/`-initrd` modes, `--headless` serial, `--check-host --json`, `--dry-run` | Missing per-run `OVMF_VARS` temp clone, `swtpm` TPM 2.0 attachment, `-no-reboot`, and serial assertion |

---

## 2. Deep Self-Q&A Study (8 Architectural Pairs)

### Q1: Why did NT architect a separable binary HAL (`hal.dll`), and why does Linux (and KiraOS) reject a separable HAL in favor of a unified kernel?
**A:** During the 1990s, x86 and RISC systems diverged sharply across interrupt controllers (8259A PIC, Intel MPS APIC, ACPI APIC), non-standard SMP chipsets, and non-PC buses. NT's separable HAL (`base/hals/{halx86,halacpi,halmps,halsp}`) let one `ntoskrnl` binary pair with a board-specific `hal.dll` behind an exported ABI for IRQL masking, spinlocks, timers, PCI config access, and DMA.
- **NT Trade-Offs & Failure Modes:**
  - *Install-Time Lock-In:* Moving a disk between PIC and APIC or UP and SMP hardware broke boot because `hal.dll` was bound statically at install time.
  - *Cross-Module Overhead:* Hot-path primitives (IRQL raise/lower, spinlocks, port/MMIO reads) crossed DLL boundaries unless aggressively patched.
- **Linux's Unified Alternative:**
  - One `vmlinuz` compiles all standard `x86_64` backends (ACPICA, LAPIC/x2APIC, HPET/TSC, PCIe ECAM, IOMMU), probes ACPI MADT/FADT/MCFG or DeviceTree at `start_kernel()`, and eliminates indirect-call overhead via **runtime binary patching (`alternatives` and `static_call`)**.
- **KiraOS Takeaway:**
  - KiraOS `v0.1.0-alpha` writes **zero custom kernel HAL**, inheriting mainline Linux silicon coverage while keeping KiraOS's own attack surface inside lean C11 userspace daemons.

### Q2: How do UEFI Secure Boot PE/COFF Authenticode, `db`/`dbx` policy, and TPM 2.0 PCR measurement compose into a tamper-evident boot chain?
**A:** Secure Boot (preventive enforcement) and Measured Boot (cryptographic attestation) address orthogonal threats:
- **Secure Boot (PE/COFF Authenticode):**
  - Firmware parses the PE32+ headers of the bootloader or Unified Kernel Image (UKI), hashes the binary while excluding the PE `CheckSum`, `IMAGE_DIRECTORY_ENTRY_SECURITY`, and trailing attribute certificate table, then evaluates the digest and PKCS#7/X.509 signature chain against UEFI NVRAM (`PK` -> `KEK` -> `db` allowlist and `dbx` revocation list).
  - *Critical Invariant:* `dbx` strictly overrides `db`—a revoked digest or signer certificate is rejected even if present in `db`.
- **Measured Boot (TPM 2.0 PCRs):**
  - Independently of signature checks, firmware and boot stages extend TPM 2.0 PCRs (`PCR_new = SHA256(PCR_old || digest)`): PCR 0–3 (firmware/config), PCR 4 (boot manager/UKI PE hash), PCR 7 (Secure Boot policy & signer), and PCR 8–9/11 (kernel cmdline, initramfs, UKI sections), logging events to `/sys/kernel/security/tpm0/binary_bios_measurements`.
- **KiraOS `v0.1.0-alpha` Status:**
  - `src/kira_secboot_pe.c` implements exact Authenticode SHA-256 hashing (`kira_sbpe_authenticode_sha256`) and `dbx`-precedence policy (`kira_sbpe_eval_policy`), and `src/kira_tpm2.c` implements TPM 2.0 wire framing and event-log replay (`kira_tpm2_replay_eventlog`).
  - *Remaining Gaps:* PKCS#7/X.509 signature verification, live `/dev/tpmrm0` I/O, and `ukify`/`sbsign` UKI signing.

### Q3: Why does Linux early boot require `switch_root` instead of `pivot_root` when transitioning from `initramfs` to the real root filesystem?
**A:** Attempting `pivot_root(new_root, put_old)` inside an `initramfs` is a classic early-boot failure mode:
- **The VFS `rootfs` Invariant:**
  - Linux unpacks `initramfs` into **`rootfs`**, an internal `ramfs`/`tmpfs` instance pinned at the top of the mount namespace with no parent mount. Because `rootfs` cannot be unmounted or pivoted, `pivot_root()` fails deterministically with `EINVAL`.
- **Correct `switch_root` Sequence:**
  1. Verify `getpid() == 1` and confirm `/` is `RAMFS_MAGIC` or `TMPFS_MAGIC` (guarding against recursive deletion of a real rootfs).
  2. Relocate `/proc`, `/sys`, `/dev`, and `/run` into `/newroot/*` via `mount(..., MS_MOVE, NULL)`.
  3. Recursively unlink files on `rootfs` (skipping mountpoints) to reclaim initramfs RAM.
  4. Execute `chdir("/newroot")` -> `mount(".", "/", NULL, MS_MOVE, NULL)` -> `chroot(".")` -> `chdir("/")` -> `execv("/system/bin/kira-init", argv)`.
- **KiraOS `v0.1.0-alpha` Status:**
  - `src/kira_initramfs.c` validates manifests and builds a deterministic `kira_initrd_switch_root_plan_t`, while `scripts/kira-initramfs-stage.sh` currently boots directly into `/system/bin/kira-init` on `root=/dev/ram0` with no live Stage-1 `switch_root` executor yet.

### Q4: How do A/B OTA updates guarantee atomic fallback on a failed boot without bricking the device?
**A:** NT's "Last Known Good" only reverted the `SYSTEM` registry ControlSet; a broken kernel, HAL, or boot driver still caused unrecoverable boot loops. Immutable Linux systems (Android A/B, ChromeOS, `systemd-boot` BLS) use **symmetric A/B slots plus pre-boot try-count decrement**:
- **Three-Phase Rollback Protocol:**
  1. *Stage & Verify:* Write the update to the inactive slot, verify its SHA-256 / `dm-verity` root digest, set `tries_remaining = 3` and `successful_boot = 0`, and arm UEFI `BootNext` or BLS try-count filenames (`kira-slot-b+3-0.conf`).
  2. *Pre-Boot Decrement:* The bootloader decrements `tries_remaining` *before* jumping to the new kernel. If the kernel panics, `dm-verity` rejects a corrupted block, or `kira-init` fails before compositor readiness, a watchdog reset triggers the next try; at `tries_remaining == 0`, the bootloader falls back automatically to the previously `successful_boot == 1` slot.
  3. *Health-Gated Commit:* Only after PID 1 verifies `kira-compositor` and `kira-ai` health does userspace mark `successful_boot = 1` and promote `BootOrder`.
- **KiraOS `v0.1.0-alpha` Status:**
  - `src/kira_ota.c` implements the full state machine and CRC32 persistence, and `src/kira_efi_gpt_boot.c` encodes `EFI_LOAD_OPTION`/`BootOrder`.
  - *Remaining Gaps:* `kira_ota_save()` calls `rename()` without `fsync()` on the temp file and parent directory (power-loss zero-byte risk), and `kira_ota.c` is not yet bridged to `efivarfs` or BLS filenames.

### Q5: How do ACPI S0ix (`s2idle`) and S3 (`deep`) sleep states differ on modern laptops and handhelds, and what pitfalls exist in `src/kira_acpi.c`?
**A:** NT5's `base/busdrv/acpi` + `base/ntos/po` targeted legacy **ACPI S3 (Suspend-to-RAM)**, where firmware cuts CPU power and resumes via the FACS waking vector. Modern x86 laptops (Intel Modern Standby, AMD S0ix) and gaming handhelds (Steam Deck, ROG Ally) increasingly **remove S3 from ACPI tables** and use **S0ix (`s2idle`)**, keeping CPUs in deep package C-states (`PC10`) while drivers quiesce PCIe, NVMe, USB, and GPU rails.
- **Key Failure Modes:**
  - *Silent S0ix/S3 Mismatch:* Writing `"mem"` to `/sys/power/state` does not force S3 — Linux follows `/sys/power/mem_sleep` (`[s2idle] deep` vs `s2idle [deep]`).
  - *Hot-Backpack Drain:* A single unmasked wakeup IRQ or driver refusing D3cold blocks deep S0ix residency.
  - *Deprecated `/proc/acpi`:* Many modern laptops and handhelds omit `/proc/acpi/button/lid`, reporting lid/power switches strictly via Linux `evdev` (`EV_SW` / `SW_LID` on `/dev/input/event*`).
- **KiraOS `v0.1.0-alpha` Status:**
  - `src/kira_acpi.c` cleanly handles lid debouncing (250 ms), inhibitor locks (`<=16`), docked external-display override, and critical battery thresholds (5%), but ignores `/sys/power/mem_sleep` and polls `/proc/acpi/button/lid` instead of watching `evdev` `SW_LID`.

### Q6: How does NT's `NTDETECT` + ACPI Bus Driver + PnP IRP tree compare to Linux's Kernel Device Model (`sysfs` / `devtmpfs` / `uevent`)?
**A:** NT5 splits discovery across boot-time `NTDETECT` and kernel-mode `pnpmgr` (`base/ntos/io/pnpmgr`) + `acpi.sys` (`base/busdrv/acpi/driver`) + `pci.sys` (`base/busdrv/pci`), constructing Physical/Functional/Filter Device Objects (PDO/FDO/FiDO) driven by `IRP_MJ_PNP` state transitions (`START_DEVICE`, `QUERY_CAPABILITIES`, `SURPRISE_REMOVAL`).
- **Linux Device Model Advantage:**
  - Linux unifies PCI, ACPI, USB, DRM/KMS, and Input into one kernel object hierarchy (`struct device`, `struct bus_type`, `struct device_driver`), exposes topology under `/sys/bus/*` and `/sys/devices/*`, auto-populates `/dev` via `devtmpfs`, and broadcasts hotplug state over `AF_NETLINK` (`NETLINK_KOBJECT_UEVENT`).
- **KiraOS Impact:**
  - Because `kira-init` replaces `systemd` and mounts `sysfs` + `devtmpfs` directly, KiraOS needs no monolithic `udevd` — a compact C11 `NETLINK_KOBJECT_UEVENT` listener for `MODALIAS` module loading and GPU/input seat permissions suffices.

### Q7: How does `dm-verity` block-level rootfs integrity compare to NT boot-time driver/image signing, and why must the Merkle root hash be bound to the signed UKI?
**A:** Per-file signature verification at `open()`/`execve()` time suffers from TOCTOU races, skips config/asset files, and penalizes cold reads. Linux **`dm-verity`** verifies **4 KiB blocks on demand** against a SHA-256 Merkle hash tree anchored at a single 32-byte `root_digest`: any single-bit tamper in binaries, libraries, or `/etc` configs fails the block read (`EIO`) before userspace consumes corrupted bytes.
- **Trust-Anchor Invariant:**
  - `dm-verity` is defeated if `roothash=<hex>` lives in an unsigned `grub.cfg` on the writable FAT32 ESP, since an attacker can replace both rootfs and `roothash=`.
  - The `root_digest` must be embedded in a **Secure-Boot-signed UKI** (`.cmdline` section signed inside the PE32+ binary) or verified against a signed manifest whose public key is compiled into the signed initramfs.
- **KiraOS `v0.1.0-alpha` Status:**
  - `src/kira_dmverity.c` implements full `dm-verity` v1 superblock and Merkle verification in userspace, but `scripts/kira-build-iso.sh` does not yet run `veritysetup`, and `kira_initramfs.c` does not yet call kernel `DM_TABLE_LOAD` ioctls to activate `/dev/mapper/kira-root`.

### Q8: How do we achieve deterministic, CI-grade QEMU/OVMF + `swtpm` boot testing that catches bootloader, TPM, and rollback regressions before bare metal?
**A:** Bare-metal boot bugs are slow to bisect and impossible to gate in CI. Deterministic virtualized boot verification requires four invariants:
1. **Pinned Machine & Ephemeral NVRAM:** Pin `-machine q35`, read-only `OVMF_CODE.fd`, and a fresh temporary copy of `OVMF_VARS.fd` per run so UEFI `BootOrder`/`BootNext`/`db` writes never leak between runs.
2. **Isolated Virtual TPM 2.0 (`swtpm`):** Spawn an ephemeral `swtpm socket --tpm2` per run and attach `-chardev socket` + `-device tpm-tis` so PCR 0–7 measurements and event-log replay match physical TPM 2.0 hardware.
3. **Structured Serial Contract & Fail-Fast:** Boot with `console=ttyS0,115200 panic=-1`, `-nographic -no-reboot`, and a hard timeout; assert ordered readiness tokens (`[kira-init] early mounts ok`, `[kira-init] supervisor ready`) and fail non-zero on panic or hang.
4. **Automated Rollback Fault Injection:** Flip 1 byte in `SLOT_B`, boot once to confirm `dm-verity` failure / retry decrement, reboot, and assert `SLOT_A` comes up healthy.
- **KiraOS `v0.1.0-alpha` Status:**
  - `scripts/kira-qemu-boot.sh` already provides `q35`, OVMF auto-detection, KVM/TCG auto-selection, ISO and direct `-kernel`/`-initrd` boot, `--headless` serial, `--check-host --json`, and `--dry-run`, but lacks ephemeral `OVMF_VARS` cloning, `swtpm` attachment, `-no-reboot`, and serial-marker assertion.

---

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha` (Teams 1 & 3)

Every step below stays strictly Linux-native (zero custom kernel HAL) and directly closes the verified gaps between `v0.1.0-alpha`'s tested userspace libraries and end-to-end bare-metal/QEMU boot:

### Team 1 — Core Kernel Interface, Security & Boot Integrity
1. **Crash-Safe OTA Persistence (`src/kira_ota.c`):** Route `kira_ota_save()` through atomic write + `fsync(fd)` + `rename()` + parent-dir `fsync(dir_fd)` (reusing Wave 12's `kira_fs_atomic` helper) so power loss during slot promotion never zeroes the OTA state file.
2. **Mount `efivarfs` & Wire UEFI/BLS Slot Control (`src/kira_init.c`, `src/kira_efi_gpt_boot.c`, `src/kira_ota.c`):** Mount `efivarfs` at `/sys/firmware/efi/efivars` (RO by default, RW scoped to OTA commit) and `cgroup2` at `/sys/fs/cgroup` in `kira_init_early_mounts()`; add a thin Linux `efivarfs` I/O adapter (handling the 4-byte EFI attribute prefix) to `kira_efi_gpt_boot.c` and bridge `kira_ota_stage_update()` / `kira_ota_mark_boot_successful()` to `BootNext`/`BootOrder` (with BLS `+tries-done.conf` fallback).
3. **Live Stage-1 `switch_root` + `dm-verity` Executor (`src/kira_initramfs.c`, `src/kira_dmverity.c`):** Add a `--exec-stage1` entrypoint that parses `/proc/cmdline`, activates `/dev/mapper/kira-root` via kernel `DM_DEV_CREATE` + `DM_TABLE_LOAD` ioctls (or `veritysetup`), validates `kira_initrd_switch_root_plan_t`, moves pseudo-mounts, purges `rootfs`, and `execv()`s `/system/bin/kira-init`.
4. **Live `/dev/tpmrm0` & TCG Event-Log Reader (`src/kira_tpm2.c`):** Add a ~80-line `/dev/tpmrm0` `write()`/`read()` transport beneath `kira_tpm2_build_*`/`kira_tpm2_parse_*` plus a binary parser for `/sys/kernel/security/tpm0/binary_bios_measurements` feeding `kira_tpm2_replay_eventlog()`.
5. **Modern S0ix/S3 & Handheld Lid Support (`src/kira_acpi.c`):** Read/write `/sys/power/mem_sleep` (`s2idle` vs `deep`) alongside `/sys/power/state`, and subscribe to Linux `evdev` (`EV_SW`/`SW_LID` on `/dev/input/event*`) as primary lid/power-button input with `/proc/acpi/button/lid` as legacy fallback.

### Team 3 — ISO/UKI Packaging, Initramfs & Deterministic QEMU Verification
6. **Signed UKI + `dm-verity` Build Path (`scripts/kira-build-iso.sh`):** Add an optional `--uki` mode generating a `veritysetup` hash tree for the immutable rootfs, pinning `roothash=` inside a UKI (`ukify` or `objcopy`), signing the PE32+ image with `sbsign` (dev/CI keys), and self-verifying the output via `kira_secboot_pe.c`.
7. **Deterministic QEMU + `swtpm` CI Harness (`scripts/kira-qemu-boot.sh`):** Add `--with-tpm` (per-run `swtpm socket --tpm2` + `-device tpm-tis`), ephemeral per-run `OVMF_VARS.fd` cloning, `-no-reboot`, and `--assert-boot <timeout_sec>` checking `ttyS0` for `[kira-init]` readiness sentinels.
8. **Automated A/B Rollback Fault-Injection Gate:** Add a headless QEMU QA test that stages `SLOT_B`, flips 1 byte in `SLOT_B`'s root image, confirms `dm-verity` failure / retry decrement, and verifies automatic fallback to `SLOT_A`.

### Prioritized Execution Checklist (Zero Custom Kernel HAL)

| Priority | Action Item | Owner | Target Files | Verification Gate |
| :---: | :--- | :---: | :--- | :--- |
| **P0** | Atomic `fsync` + parent-dir `fsync` on OTA state save | Team 1 | `src/kira_ota.c` | Crash/power-loss unit test + `kira-qa-suite` |
| **P0** | Ephemeral `OVMF_VARS`, `-no-reboot`, `swtpm` & serial assert | Team 3 | `scripts/kira-qemu-boot.sh` | Headless QEMU CI boot gate (`KIRA_BOOT_OK`) |
| **P1** | Mount `efivarfs`/`cgroup2` + UEFI `BootNext`/BLS bridge | Team 1 | `src/kira_init.c`, `src/kira_efi_gpt_boot.c`, `src/kira_ota.c` | QEMU OVMF NVRAM round-trip test |
| **P1** | Live Stage-1 `switch_root` + `dm-verity` mount activation | Team 1 | `src/kira_initramfs.c`, `src/kira_dmverity.c` | 1-byte tamper `EIO` + fallback test |
| **P1** | Signed UKI (`ukify`/`sbsign`) + `veritysetup` ISO pipeline | Team 3 | `scripts/kira-build-iso.sh` | `kira_secboot_pe.c` self-check + OVMF Secure Boot |
| **P2** | `/dev/tpmrm0` transport + live TCG binary event-log parser | Team 1 | `src/kira_tpm2.c` | `swtpm` PCR 0–7 replay parity test |
| **P2** | `/sys/power/mem_sleep` (`s2idle`/`deep`) + `evdev` `SW_LID` | Team 1 | `src/kira_acpi.c` | Mock sysfs/evdev laptop & handheld sleep test |
