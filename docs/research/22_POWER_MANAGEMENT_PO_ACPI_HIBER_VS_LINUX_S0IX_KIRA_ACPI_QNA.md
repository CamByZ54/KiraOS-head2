# Subsystem #22: Power Management, Sleep States (S0/S3/S4), Hibernation & Thermal/Frequency Scaling — Deep Self-Q&A

**Target:** KiraOS `v0.1.0-alpha` (Linux 6.12 + C11 `kira_acpi` / `kira_gamemode`)  
**Research Scope:** Clean-room architectural comparison across MS-DOS 4.0, Windows NT 3.5, Windows 2000, Windows NT 5.x (XP), and Linux 6.12 / KiraOS.  
**Clean-Room Policy:** Zero proprietary source code, comments, function bodies, or struct definitions copied; only architectural invariants, state machines, failure modes, and trade-offs.

## 1. Architectural Evolution Overview

| Era / OS | Power & Sleep Model | Device Ordering & Wake | Hibernation (S4) | CPU Idle / Thermal / P-State |
| :--- | :--- | :--- | :--- | :--- |
| **MS-DOS 4.0** (`MS-DOS-main`) | None in OS core; optional OEM BIOS / APM (`INT 15h`) TSRs | None (real-mode polling, no device tree) | Unsupported | Busy-wait or ad-hoc `HLT`; no thermal awareness |
| **Windows NT 3.5** (`nt_3_5`) | Server-centric binary model (running vs. ordered shutdown) | Filesystem/storage flush (`IoShutdownSystem`, `MmShutdownSystem`) to firmware reset | Unsupported | HAL `HalProcessorIdle` (`STI; HLT`) loop; no C/P-state policy |
| **Win2K / NT 5.x** (`win2k`, `nt5src`) | Full ACPI Power Manager (`ntos/po`), `S0`–`S5` & `D0`–`D3` states | PnP devnode tree `Po*` IRPs + `IRP_MN_WAIT_WAKE` GPE routing | `hiberfil.sys` compressed RAM snapshot via dump-stack I/O | Per-CPU C-state promotion (`pidle`), vendor P-state drivers, ACPI `_TMP`/`_PSV`/`_CRT` |
| **Linux 6.12 & KiraOS `v0.1.0-alpha`** | Unified PM core (`s2idle`/S0ix, S3 `deep`, S4 `disk`) + `kira_acpi` policy | Multi-phase PM callbacks + non-tree `device_link` DAGs + async suspend | Encrypted swap + TPM2/lockdown gating (optional) | `schedutil` + `amd-pstate`/`intel_pstate` EPP + `kira_gamemode` topology plans |

Key evolutionary shift: MS-DOS delegated power to opaque firmware; NT 3.5 treated power as a server shutdown lifecycle; Win2K/NT 5.x moved ACPI orchestration into the kernel (`ntos/po` + `acpi.sys` + `halacpi`); Linux 6.12 + KiraOS separates deterministic kernel PM mechanics (`device_link`, `s2idle`, EPP) from minimal, auditable userspace policy (`kira_acpi`, `kira_gamemode`).

## 2. Deep Architectural Self-Q&A

### Q1: How does NT 5.x's `Po*` IRP power tree compare to Linux 6.12's multi-phase `suspend_noirq` and `device_link` DAG?
- **NT 5.x Tree Serialization (`ntos/po/sysdev.c`, `acpi/driver/nt/devpower.c`)**:
  - System power transitions (`S0`–`S5`) walk the PnP devnode tree bottom-up on sleep and top-down on wake.
  - Function drivers translate system `S`-IRPs into device `D`-IRPs (`PoRequestPowerIrp`) using ACPI `_SxD` mappings, and must explicitly call `PoStartNextPowerIrp` to advance the per-device power queue.
  - **Failure mode:** Cross-tree hardware dependencies (e.g., an I2C touchscreen relying on a separate GPIO/clock controller) cannot be represented in a strict parent-child tree, causing brittle load-order hacks or stalled IRP chains (`DRIVER_POWER_STATE_FAILURE` bugchecks).
- **Linux 6.12 Multi-Phase PM & `device_link` DAG**:
  - Splits transitions into explicit phases (`prepare` -> `suspend` -> `suspend_late` -> `suspend_noirq`, reversed on resume) with parallel async execution across independent subtrees.
  - `device_link` models arbitrary **supplier -> consumer** edges outside the bus hierarchy (clocks, regulators, IOMMUs, DMA engines), guaranteeing suppliers suspend strictly after and resume strictly before all consumers.
- **KiraOS Invariant**: Never build a userspace device-power dependency tree; let Linux PM core own `D`-state sequencing and `device_link` ordering, while `kira_acpi` owns only high-level policy and `/sys/power/state` dispatch.

### Q2: S3 (`deep`) vs. S0ix (`s2idle`) — what are the real latency, power-drain, and wake-source security trade-offs?
- **S3 (Suspend-to-RAM / `deep`)**:
  - Cuts power to CPU and most peripherals while keeping DRAM in self-refresh; firmware (SMM/BIOS) re-initializes hardware on resume.
  - Predictable sub-1W idle drain, but 1–3s resume latency, firmware-bug fragility, and increasingly omitted on modern x86 laptops (FADT `LOW_POWER_S0_IDLE_CAPABLE`).
- **S0ix (`s2idle` / Modern Standby)**:
  - Entirely OS-orchestrated low-power idle: tasks freeze, devices enter `D3cold`, and CPUs enter deep package C-states (`PC10`/`C10`) with sub-500ms resume and zero BIOS/SMM resume path.
  - **Failure mode:** Any misbehaving PCIe/USB device or unmasked IRQ silently blocks `PC10` entry, causing "hot-backpack" battery drain and thermal runaway.
- **Wake-Source Security**:
  - NT 5.x arms ACPI GPEs via `IRP_MN_WAIT_WAKE` (`acpi/driver/nt/wake.c`); Linux exposes per-device `/sys/bus/*/devices/*/power/wakeup`.
  - Unconstrained USB/HID/PCIe wake allows physical or wireless wakeups in transit; failing to lock the compositor *before* sleep leaks a brief pre-lock frame on resume.
- **KiraOS Grounding (`src/kira_acpi.c`)**:
  - Already parses `/sys/power/mem_sleep` (`s2idle`/`shallow`/`deep`) and `/sys/power/suspend_stats/{success,fail}` with `O_NOFOLLOW` + `fstat(S_ISREG)`, enforces `lock_before_sleep = true`, and debounces lid chatter (`250 ms`).
  - **Gap:** `kira_acpi_policy_default()` sets `prefer_mem_over_freeze = true` without checking if `mem_sleep` is `[s2idle]`-only, and does not read/write `/sys/power/wakeup_count` to prevent lost-wakeup races.

### Q3: Why is legacy `hiberfil.sys` hibernation a severe security liability, and how should S4 interact with dm-verity and TPM2?
- **NT 5.x Hibernation (`ntos/po/hiber.c`)**:
  - Pre-allocates contiguous `hiberfil.sys`, gathers live physical pages (`PoSetHiberRange`), compresses them into checksummed page sets, and writes them via a minimal crash-dump storage path for `ntldr` to restore directly into RAM.
  - Because Win2K/XP wrote `hiberfil.sys` unencrypted, offline attackers could extract plaintext RAM secrets or tamper with saved kernel pages to gain persistent Ring-0 execution on resume.
- **Linux 6.12 + Verified Boot (`dm-verity` / TPM2 / `lockdown`)**:
  - An unencrypted swap hibernation image completely bypasses `dm-verity` rootfs immutability and Secure Boot: modifying saved kernel memory on disk injects arbitrary Ring-0 code on resume.
  - Consequently, Linux `lockdown=confidentiality` disables unsigned S4 hibernation outright.
- **KiraOS Invariant (`src/kira_acpi.c`)**:
  - Critical-battery escalation (`<= 5%`, `KIRA_ACPI_REASON_CRITICAL_BATTERY_OVERRIDE`) currently upgrades `SUSPEND` to `HIBERNATE` whenever `/sys/power/state` advertises `disk`.
  - Before writing `disk`, KiraOS must verify that the active resume device is `dm-crypt` encrypted (or fall back cleanly to `POWEROFF` after filesystem sync when `lockdown` or unencrypted swap forbids safe S4).

### Q4: How do NT 5.x idle/inhibitor policies compare to KiraOS `kira_acpi`'s deterministic event & inhibitor FSM?
- **NT 5.x (`ntos/po/sidle.c`, `paction.c`, `attrib.c`)**:
  - Tracked system/display idle via `PoSetSystemState` execution-state flags and a kernel policy worker (`PopPolicyWorkerAction`) that could promote sleep actions into critical shutdown (`PopCriticalShutdown`).
  - **Failure mode:** Leaked user-mode execution-state requests or hung notification broadcast recipients (`PBT_APMQUERYSUSPEND`) silently prevented laptops from ever sleeping.
- **KiraOS `kira_acpi` (`include/kira_acpi.h`, `src/kira_acpi.c`)**:
  - Implements a pure, zero-heap C11 state machine with explicit priority ordering: `docked + external_display` override -> `critical_battery_pct` upgrade -> `inhibit_lid_switch` / named inhibitor table (bounded at `KIRA_ACPI_INHIBITOR_MAX = 16`) -> capability fallback (`HIBERNATE -> SUSPEND -> LOCK/IGNORE`).
  - **Hardening gap:** `read_small_file()` (used for lid state and `/sys/power/state`) still uses `fopen()`, whereas `kira_acpi_read_s0ix_telemetry()` and `kira_acpi_write_power_state()` already enforce `O_NOFOLLOW` + `fstat(S_ISREG)`. Unifying all sysfs/procfs reads onto `read_small_file_nofollow()` closes the symlink/TOCTOU gap.

### Q5: How do NT 5.x CPU frequency/thermal governors compare to Linux `schedutil` + EPP and KiraOS `kira_gamemode`?
- **NT 5.x (`ntos/po/pidle.c`, `hals/processor/`, `acpi/driver/nt/thermal.c`)**:
  - Used OS timer polling to promote/demote C-states and vendor-specific processor drivers for P-state stepping, while ACPI thermal zones polled `_TMP` for active fans (`_ACx`), passive throttling (`_PSV`), or emergency `_CRT` shutdown.
  - Millisecond-scale software polling lagged bursty interactive workloads and wasted power during micro-idles.
- **Linux 6.12 (`schedutil` + `amd-pstate`/`intel_pstate` EPP)**:
  - Ties frequency hints directly to scheduler PELT utilization and delegates microsecond voltage/frequency scaling to silicon via hardware P-states (EPP), paired with kernel thermal zones and `thermald`/DPTF.
- **KiraOS Grounding (`include/kira_gamemode.h`)**:
  - `kira_gm_compute_plan()` synthesizes deterministic profiles from `is_hybrid` (`p_core_mask`), `ccd0_mask` (3D V-Cache), `on_battery`, and `thermal_throttled`—selecting `performance` vs. `schedutil`, pinning game threads to P-cores/CCD0, setting `IOPRIO_CLASS_RT`/nice, and controlling GPU DPM (`HIGH`/`AUTO`) plus compositor unredirect/VRR.
  - **Trade-off:** Forcing `performance` on battery destroys runtime for negligible FPS gain, while ignoring `thermal_throttled` causes frequency-sawtooth frame-time spikes; gating `performance` + `GPU_HIGH` strictly to AC power with thermal headroom avoids both.

### Q6: What are the concrete clean-room takeaways for KiraOS `v0.1.0-alpha` (and what must we NOT over-engineer)?
**High-Value Bounded C11 Next Steps:**
1. **Atomic Wakeup-Count Guard (`kira_acpi.c`)**: Read `/sys/power/wakeup_count` before suspend and write it back prior to `/sys/power/state` to eliminate lost-wakeup races.
2. **Safe S4 Precondition Gate (`kira_acpi.c`)**: Gate `KIRA_ACPI_SLEEP_DISK` (including critical-battery override) on verified `dm-crypt` swap + non-blocking kernel lockdown; otherwise degrade to clean `POWEROFF`.
3. **Unified `O_NOFOLLOW` Sysfs/Procfs Reads (`kira_acpi.c`)**: Migrate `read_small_file()` to `read_small_file_nofollow()` so lid and power-state reads match `s0ix` telemetry hardening.
4. **S0ix Failure & Thermal Telemetry Bridge (`kira_acpi.c` + `kira_gamemode.c`)**: Surface `/sys/power/suspend_stats/last_failed_dev` and thermal-throttle sysfs state so `kira_gamemode` can step down from `performance`/`GPU_HIGH` to `schedutil`/`GPU_AUTO` mid-session.

**What NOT to Over-Engineer:**
- **No Custom AML Interpreter or Userspace ACPI Bus Driver**: Never reimplement `acpi.sys`/ACPICA or `Po*` IRP trees; Linux ACPICA + PM core already handle `_SxD`, GPEs, and `device_link` DAGs.
- **No Custom Hibernation Image Format**: Never build a `hiberfil.sys` equivalent; use standard Linux `swsusp` over `dm-crypt` or disable S4 under strict `dm-verity` + `lockdown`.
- **No Custom CPU Frequency Polling Daemon**: Never write a userspace P-state polling loop; emit EPP/governor hints via `kira_gamemode` and let `schedutil` + hardware P-states (`amd-pstate`/`intel_pstate`) run the microsecond control loop.
