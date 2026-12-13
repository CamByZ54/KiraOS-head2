# KiraOS v0.1.0-alpha — Live UEFI ISO Boot A-to-Z Audit & Fixes (2026-12-12)

## 1. Live Boot Test Target
- **Artifact Tested:** `KiraOS-x86_64-uefi-iso` (`736,606,922 B` / `713 MiB`) from GitHub Actions Run `48933174384` (`main@b73eeda5`).
- **Emulator Stack:** `QEMU 7.2.22` (`qemu-system-x86_64 -machine q35 -m 2048 -smp 2`) + `OVMF_CODE.fd` / `OVMF_VARS.fd` (UEFI) + serial console + framebuffer `screendump` PNG inspection.

## 2. Three Real Boot/Runtime Bugs Discovered & Fixed
1. **P0 FATAL — PID-1 Kernel Panic (`GLIBC_2.38 not found`):**
   - **Root Cause:** `.github/workflows/build-iso.yml` compiled `build/kira-*` on Ubuntu 24.04 (`glibc 2.39`), while `scripts/kira-build-iso.sh` bootstrapped a Debian 12 Bookworm (`glibc 2.36`) rootfs. On real boot, `/system/bin/kira-init` failed dynamic linking at `t=12.43s`, triggering `Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000100`.
   - **Fix:**
     - Updated `.github/workflows/build-iso.yml` to compile ISO userland inside `debian:bookworm` (`glibc 2.36` ABI-matched) before invoking `sudo KIRA_SKIP_HOST_BUILD=1 bash scripts/kira-build-iso.sh`.
     - Added **Step 3b Chroot ABI Gate** in `scripts/kira-build-iso.sh` that executes all 6 `/system/bin/kira-*` binaries inside `chroot "${ROOTFS}"` *before* `mksquashfs`.
     - Added automated **Live UEFI Boot QA** in `.github/workflows/build-iso.yml` (`qemu-system-x86_64` + `OVMF` + KVM when available) that fails CI on any `Kernel panic` or `GLIBC_` error and uploads live serial logs + PNG screenshots (`kiraos-uefi-live-boot-qa`).
2. **P1 — UEFI GRUB `gfxterm` Black Screen & Framebuffer Pitch Corruption:**
   - **Root Cause:** `render_grub_cfg()` enabled `terminal_output gfxterm` without `loadfont /boot/grub/fonts/unicode.pf2` or `set gfxmode=1024x768x32,auto` + `set gfxpayload=keep`, causing a black GRUB menu and misaligned `efifb` text stride.
   - **Fix:** Updated `render_grub_cfg()` in `scripts/kira-build-iso.sh` to load `unicode.pf2` with graceful `console` fallback, set `gfxmode=1024x768x32,auto` + `gfxpayload=keep`, and attach `console=tty0 console=ttyS0,115200n8` on both entries.
3. **P1 — `kira-compositor` PID-1 Headless Crash-Loop (`restart 1/10..10/10`):**
   - **Root Cause:** When booted as PID 1 without `/dev/fb0` or `/dev/dri/card0`, `kira-compositor` ran headless selftest and exited `0` immediately, causing `kira-init` to respawn it repeatedly in exponential backoff (`1s, 2s, 4s, 8s, 16s, 30s`).
   - **Fix:** Added a surgical PID-1 standby guard in `src/compositor/kira_compositor.c` (`if (getppid() == 1 && argc <= 1)`) so CLI/selftest invocations exit `0` immediately as before, while PID-1 headless boots stay cleanly alive awaiting `SIGTERM`.

## 3. Verified Live PID-1 Boot Proof (Post-Fix)
- All 6 Bookworm-ABI binaries (`max GLIBC_2.34`) passed live inside the real ISO rootfs:
  - `kira-init --selftest`: **PASS**
  - `kira-ctl w45-status --json`: **PASS** (`all_ok: true`)
  - `kira-ai --w42-selftest`: **PASS**
  - `kira-run --w42-selftest`: **PASS**
  - `kira-pkg --help`: **PASS**
- Real PID-1 execution (`exec /system/bin/kira-init`):
  - `kira-init` started cleanly as `live PID-1`, launched `kira-ai-daemon` (`/run/kira-ipc.sock`) and `kira-compositor` (`PID-1 headless standby active`) with **0 restarts, 0 panics**.
- Local build & security verification: `make clean && make all` (`0` warnings, 6-bin `1,899,336 B` = `1.811 MiB <= 4.000 MiB`), `scripts/kira-security-gate.sh` **`PASS=218 FAIL=0`**.
