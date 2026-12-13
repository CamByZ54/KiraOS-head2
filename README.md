# KiraOS

KiraOS is an independent, lightweight desktop operating system written in ISO C11 with a fast, modular desktop shell. It is designed to run smoothly on everyday and older hardware (such as dual-core CPUs, 8 GB RAM, integrated Intel HD Graphics, HDDs and SSDs) while unlocking hardware-accelerated virtualization on modern multi-core machines.

## Core Design Principles

- **One Unified Adaptive OS:**
  - **Standard Mode (Default — Legacy & Everyday Hardware):** Boots fast with low idle memory usage (~150–300 MB target) on 64-bit x86_64 PCs (including Intel Pentium G3240 / Celeron-class dual-core CPUs with integrated graphics and HDD/SSD) with 32-bit application compatibility. Runs Linux native apps, lightweight Windows compatibility (Wine/OpenGL/DX9–11), Android apps, and web apps without heavy OS bloat.
  - **KiraVM Module (Auto-Enabled on Modern Hardware):** On CPUs with Intel VT-x/AMD-V + IOMMU/VFIO and sufficient RAM/GPU, KiraOS exposes an optional built-in KVM/QEMU virtual machine manager to boot full Windows, Linux, or Android disks directly.
- **Unified Game Runtime (Legal BYOG):** Plug-and-play support for Linux, Windows (`.exe`/`.msi`), Android (`.apk`), and classic retro consoles (via open-source `libretro` cores) on everyday/Intel HD PCs, plus optional modern console translation plugins (Switch/PS2/PS3/WiiU) on Vulkan-capable hardware — zero bundled keys or copyrighted ROMs. See `docs/GAME_RUNTIME_ARCHITECTURE.md`.
- **Fast, Clean, Multi-Theme UI:** Light mode, Dark mode, Auto (day/night), and customizable color accents. Built to stay responsive at 60+ FPS even on integrated graphics—no heavy background blur lag or clutter.
- **Privacy-First Diagnostics:** Zero silent background tracking or user profiling. Crash dumps and performance diagnostics remain 100% local by default; anonymized crash reports are sent only when the user explicitly opts in after reviewing them.
- **Contributor-Grade Engineering:** Clean, single-responsibility modules with no artificial binary-size gimmicks, no hardcoded demo apps, and no internal ticket/wave jargon in source files.

## Project Structure

- `src/init/` — System init daemon and service supervisor (`kira-init`)
- `src/ctl/` — System administration CLI (`kira-ctl`)
- `src/pkg/` — Package manager (`kira-pkg`)
- `src/runtime/` — Cross-platform application runtime & sandbox (`kira-run`)
- `src/compositor/` — Framebuffer & Wayland compositor (`kira-compositor`)
- `src/ai/` — Local assistant engine (`kira-ai`)
- `shell/` — Desktop shell UI (Menu Bar, Dock, Window Manager, Files, Terminal, System Monitor, Settings, App Hub)
- `tests/` — Automated unit, integration, and QA test suites
- `scripts/` — Build, security check, and UEFI ISO packaging scripts

## Quick Start (Build & Test)

Requires GCC (C11), GNU Make, and Node.js (for shell bridge & checks):

```bash
# Build all C11 system daemons
make all

# Run the automated test suite
make qa

# Run security verification checks
bash scripts/kira-security-gate.sh
```

## Contributing

See `AGENTS.md` for architecture boundaries, coding standards, and pull request requirements. Keep commits focused, write clear code comments explaining *why* (not internal tracking IDs), and ensure `make all` and `make qa` pass with zero compiler warnings (`-Wall -Wextra -Werror`).
