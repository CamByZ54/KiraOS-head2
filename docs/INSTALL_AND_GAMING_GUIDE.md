# KiraOS `v0.1.0-alpha` — PC Installation, VM Test-Drive & Gaming Guide

KiraOS `v0.1.0-alpha` ships as a reproducible `x86_64` UEFI live-boot squashfs image (`KiraOS-v0.1.0-alpha-x86_64-uefi.iso`) with a minimal hardened Linux kernel and 100% custom C11 userland—no GNOME, KDE, or Ubuntu desktop skin. It boots directly into `/system/bin/kira-init` -> `kira-compositor`. The default ISO build profile is `gaming-desktop` (a slimmer `minimal` profile is also defined in `scripts/kira-build-iso.sh`).

> **Alpha Notice:** Treat `v0.1.0-alpha` as a live test-drive image. Always try it in a virtual machine first before booting on your main PC.

## 1. Download the Latest UEFI ISO

1. Open the GitHub repository: `https://github.com/ReetuBaj/KiraOS`
2. Go to the **Actions** tab and select the **Bootable UEFI ISO** workflow.
3. Click the latest green (succeeded) workflow run on `main`.
4. Under **Artifacts**, download the ISO archive and extract `KiraOS-v0.1.0-alpha-x86_64-uefi.iso` (you need to be signed into GitHub to download Actions artifacts).
5. Optional: if a `.sha256` checksum is attached, verify it on Windows PowerShell with:
   ```powershell
   Get-FileHash .\KiraOS-v0.1.0-alpha-x86_64-uefi.iso -Algorithm SHA256
   ```

## 2. Safest First Test on a Windows PC (Virtual Machine)

Testing in a VM carries **zero risk to your Windows installation or files**. Allocate at least **4 GB RAM** (8 GB recommended), **2–4 vCPUs**, **UEFI/EFI firmware**, and **3D acceleration**.

### Option A: Oracle VirtualBox
1. Click **New**, name it `KiraOS Alpha`, set Type to **Linux** and Version to **Debian (64-bit)**.
2. Set **Memory** to `4096 MB` (or higher) and **Processors** to `2`–`4`. You can skip or create a small virtual disk since the ISO runs live.
3. Open **Settings -> System -> Motherboard** and check **Enable EFI (special OSes only)**.
4. Open **Settings -> Display -> Screen**: set Video Memory to `128 MB`, Graphics Controller to **VMSVGA**, and check **Enable 3D Acceleration**.
5. Open **Settings -> Storage**, click the empty optical drive, and choose `KiraOS-v0.1.0-alpha-x86_64-uefi.iso`.
6. Click **Start** to boot into KiraOS.

### Option B: VMware Workstation Player
1. Click **Create a New Virtual Machine** -> **Installer disc image file (iso)** -> select `KiraOS-v0.1.0-alpha-x86_64-uefi.iso`.
2. Choose **Linux** -> **Debian 12.x 64-bit** and finish the wizard (4+ GB RAM, 2+ cores).
3. Before powering on, open **Edit virtual machine settings**:
   - **Display**: check **Accelerate 3D graphics**.
   - **Options -> Advanced**: set Firmware type to **UEFI**.
4. Power on the VM to boot the live environment.

### Option C: QEMU (Windows or Linux)
Ensure you have OVMF UEFI firmware installed (e.g., `OVMF_CODE.fd` on Linux or `edk2-x86_64-code.fd` bundled with QEMU for Windows):

```bash
qemu-system-x86_64 \
  -m 4096 -smp 4 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd \
  -cdrom KiraOS-v0.1.0-alpha-x86_64-uefi.iso \
  -device virtio-vga-gl -display sdl,gl=on \
  -boot d
```
*(Add `-accel kvm` on Linux or `-accel whpx` on Windows with Hyper-V enabled for near-native CPU speed.)*

## 3. Boot on Real PC Hardware (Live USB)

KiraOS boots as a live `squashfs` session from USB and does not automatically modify your internal Windows drive. Use an **8 GB or larger** USB flash drive (all data on the USB will be erased).

### Option A: Rufus (Windows)
1. Plug in your USB drive and open **Rufus**.
2. Click **SELECT** and pick `KiraOS-v0.1.0-alpha-x86_64-uefi.iso`.
3. Set **Partition scheme** to **GPT** and **Target system** to **UEFI (non CSM)**.
4. Click **START** (if prompted between ISO and DD mode, ISO mode works for standard UEFI boot; use DD mode if your firmware fails to detect the boot entry).

### Option B: Ventoy (Multi-Boot USB)
1. Install **Ventoy** onto your USB drive with **GPT** and **UEFI** enabled in Ventoy's options.
2. Copy `KiraOS-v0.1.0-alpha-x86_64-uefi.iso` directly onto the Ventoy data partition.

### Booting & Secure Boot Note
1. Reboot your PC and open the UEFI Boot Menu (commonly `F12`, `F8`, `F2`, `F11`, or `Esc` depending on motherboard/laptop vendor).
2. **Secure Boot:** `KiraOS-v0.1.0-alpha-x86_64-uefi.iso` is an unsigned alpha build. **Disable Secure Boot** in UEFI/BIOS settings before booting the USB. *(Note: If Windows uses BitLocker, keep your BitLocker recovery key handy, and re-enable Secure Boot later if required by Windows games or enterprise policies.)*
3. Select the **UEFI** USB entry to boot into KiraOS.

## 4. Honest Alpha Status: Gaming & Multi-OS Apps

KiraOS `v0.1.0-alpha` is an early engineering milestone. Here is an honest breakdown of what works today versus what still requires extra setup or has hard platform limits.

### What Works Out-of-the-Box (`gaming-desktop` Profile)
- **Custom KiraOS Core & Daemons:** `/system/bin/kira-init`, `kira-run`, `kira-compositor`, `kira-ai`, and `kira-ctl` launch natively with no GNOME/KDE bloat.
- **KiraOS Desktop Shell:** `kira-shell` UI backed by pre-staged `nodejs`, `chromium`, and `pipewire` (`pipewire-alsa`, `alsa-utils`) audio.
- **Base Graphics & Compatibility Staging:** Open-source Mesa/Vulkan libraries (`mesa-vulkan-drivers`, `libvulkan1`, `vulkan-tools`, `firmware-amd-graphics`, `intel-media-va-driver`), Wi-Fi/Bluetooth (`wpasupplicant`, `bluez`), and `wine64` are included in the `gaming-desktop` profile, with best-effort optional staging for `gamemode`, `gamescope`, `dxvk`, and `vkd3d`.

### What Requires Additional Setup for AAA Windows & Android Gaming
- **Not a Turn-Key SteamOS Replacement Yet:** The live ISO does not ship a full pre-configured game store or proprietary GPU driver bundle.
- **GPU Drivers:** AMD and Intel GPUs work best with the included Mesa/Vulkan stack (newer cards may still need a newer kernel/Mesa). **NVIDIA GPUs** require installing the proprietary Linux NVIDIA driver on a persistent/host Linux install for full Vulkan/DX12 performance.
- **AAA Windows Games:** Running modern DirectX 11/12 titles requires a persistent environment with **Steam**, **Proton** (or standalone Wine paired with **DXVK** and **VKD3D-Proton**), and adequate disk space for shader caches. Games using Windows kernel-level anti-cheat (e.g., Vanguard, Ricochet, Faceit) will not run on Linux.
- **Android Apps & Games:** Running Android APKs requires installing and initializing **Waydroid** (plus Linux kernel Binder support and an Android/LineageOS system image) on top of a Wayland session.

### macOS & iOS Compatibility Boundaries
- **FairPlay DRM & Apple Ecosystem:** Neither `kira-run` nor open-source compatibility layers can bypass Apple **FairPlay DRM**, App Store entitlements, or proprietary Apple Silicon/Metal frameworks.
- **Darling Scope:** Open-source **Darling** is limited to select macOS CLI utilities and simple non-DRM `x86_64` Mach-O binaries—it does not run commercial macOS GUI apps, iOS apps, or Metal-based AAA games.

## 5. Quick Troubleshooting

- **VM hangs at a black screen or "No bootable medium":** Verify **UEFI/EFI** is enabled in VM settings; legacy BIOS boot is not supported.
- **Sluggish desktop UI in a VM:** Confirm **3D acceleration** is enabled, video memory is at least `128 MB`, and RAM is `4 GB+`.
- **Real PC skips the USB or shows a security violation:** Disable **Secure Boot** in UEFI firmware and re-flash using **GPT + UEFI** in Rufus or Ventoy.
