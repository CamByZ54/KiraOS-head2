# KiraOS Unified Game Runtime Architecture (`v0.1.0-alpha`)

KiraOS provides a single, plug-and-play **Unified Game Runtime** so users can launch PC, Linux, Android, and classic or modern console games directly from the desktop without manually installing and configuring separate emulators.

## Adaptive Hardware Tiers

KiraOS automatically detects the host CPU, RAM, and GPU capabilities at startup and enables only the runtimes that can run cleanly on that hardware:

### Tier 1 — Everyday & Legacy Hardware (Default)
Designed to run smoothly on older 64-bit PCs such as dual-core **Intel Pentium G3240 / 2013 Celeron**, **8 GB RAM**, **integrated Intel HD Graphics (~113 MB VRAM)**, and **HDD/SSD**:

- **Native Linux & `.kira` Games:** Direct native execution with minimal OS overhead (~150–300 MB idle RAM target).
- **Windows 32-bit & 64-bit Games (`.exe` / `.msi`):** Integrated Wine + `wined3d` / OpenGL / DX9–11 translation layer with `multilib`/`WoW64` support.
- **Android Games (`.apk` / `.xapk`):** Lightweight container runtime without heavy full-VM overhead.
- **Classic & Retro Console Runtimes:** Plug-and-play open-source `libretro` cores (NES, SNES, GBA, N64, Nintendo DS, PS1, PSP, Dreamcast, Arcade) with automatic controller mapping and 60 FPS performance on integrated graphics.

### Tier 2 — Modern Multi-Core & Dedicated GPU Hardware (Auto-Unlocked)
Automatically activates when the host provides Vulkan 1.2/1.3, 4+ CPU cores, and/or Intel VT-x/AMD-V + IOMMU:

- **Modern Windows DX12 / Vulkan Games:** DXVK, VKD3D-Proton, and optional KiraVM (KVM/QEMU/VFIO) passthrough for kernel anti-cheat titles.
- **Modern Console Translation Plugins (BYOG):** Modular open-source runtime plugins (such as Switch / PS2 / PS3 / WiiU translation layers) offering 1-click desktop launching, shader caching, and unified controller profiles.

## Strict Legal & Open-Source Policy (BYOG)

To protect users and keep KiraOS 100% legally compliant:

- **Bring Your Own Games (BYOG):** KiraOS never bundles, hosts, or distributes copyrighted ROMs, commercial game files, proprietary console firmware, or proprietary decryption keys (such as `prod.keys`).
- **User-Supplied Media & Homebrew:** Users supply their own legally dumped games, firmware, or open-source homebrew locally on their own machine.
