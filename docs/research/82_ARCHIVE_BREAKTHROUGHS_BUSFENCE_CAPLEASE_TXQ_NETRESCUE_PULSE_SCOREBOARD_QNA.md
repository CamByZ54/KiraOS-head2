# Study 82 — Research Wave 30 Audit & Dual-Critic Peer-Reward Scoreboard (`N93`–`N102`)

**Date:** 2026-12-10 | **Scope:** 10 parallel clean-room archive + 2025–2026 live-web studies (`N93`–`N102`) scored by independent Critic A (Systems/Security/ELF-Headroom/Feasibility) and Critic B (Layer-3 Novelty/Multi-OS Breakthrough/User-Value) on `0–100`.

---

## 1. Complete Wave 30 Peer-Reward Scoreboard (`N93`–`N102`)

| Rank | ID | Novel Invention | Local Archive Root (`zipfile`) | Target Binary | Critic A | Critic B | Composite | Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **1** | **`N94`** | **`CST-UAD`** (Capability-Sealed Thunking & Universal App Dispatcher) | `nt5src` `base/mvdm` (`7,581` files) + `wow64`/`appcompat` | `kira-run` | 91 | 96 | **93.5** | **`BUILD_NOW`** |
| **2** | **`N102`** | **`Kira-ABIContract`** (Build-Sealed & Exec-Verified ELF ABI/Footprint Governor) | `nt5src` `base/crts` (`2,201` files) + `MS-DOS v4.0` | `Makefile` + `kira-init` + SecGate | 95 | 89 | **92.0** | **`BUILD_NOW`** |
| **3** | **`N98`** | **`Kira-Shot`** (Zero-UserNS Zygote Fork-Shot Universal Bundle Inspector) | `nt5src` `shell/ext` (`3,334` files) | `kira-run --worker` + `kira-compositor` | 89 | 93 | **91.0** | **`BUILD_NOW`** |
| **4** | **`N93`** | **`KiraOn`** (Extent-Pinned `dm-linear`+`dm-verity` Zero-USB Dual-Boot Engine) | `nt5src` `base/ntsetup` (`7,263` files) + `MS-DOS` setup | Host stager + `initramfs` + `kira-ctl` | 86 | 95 | **90.5** | **`BUILD_NOW`** |
| **5** | **`N100`** | **`CAP-ICD / MNSV`** (Capability-Pinned Multi-API GPU ICD & Merkle Shader Vault) | `nt5src` `multimedia/opengl` (`1,928` files) | `kira-run` (`kira_vk.c` + `kira_shader.c`) | 86 | 91 | **88.5** | **`BUILD_NEXT`** |
| **6** | **`N96`** | **`Kira-BusFence`** (Atomic Epoch-Coupled 3-Plane Bus/IOMMU/Wake Fencing) | `nt5src` `base/busdrv` (`929` files) + `nt3.5` HAL | `kira-init` (`kira_pnparb.c` / `kira_uevent.c`) | 85 | 84 | **84.5** | **`BUILD_NEXT`** |
| **7** | **`N95`** | **`Kira-CapLease`** (Fail-Closed Captive-Portal Quarantine + Egress Leases) | `nt5src` `inetcore/winhttp` (`1,131`) + `net/rras` (`3,243`) | `kira-run` + `kira-pkg` | 82 | 85 | **83.5** | **`BUILD_NEXT`** |
| **8** | **`N97`** | **`KiraTXQ`** (Zero-Daemon Ratcheted `RWF_ATOMIC` Transactional Intent Bus) | `nt5src` `inetsrv/msmq` (`3,729` files) | `kira_fs_atomic.c` (salvage) | 80 | 83 | **81.5** | **`SALVAGE`** |
| **9** | **`N99`** | **`Kira-NetRescue`** (2-of-3 Ed25519 Peer-Swarming Merkle LAN/HTTPS Recovery) | `nt5src` `base/remoteboot` (`1,161` files) | `kira-pkg` / `kira-rescue` | 78 | 82 | **80.0** | **`DEFER`** |
| **10** | **`N101`** | **`KIRA-PULSE`** (VSync-Locked Curvature-Bounded Stylus/Touch Predictor) | `nt5src` `drivers/tpg` (`1,720` files) | `kira-compositor` (`kira_touch.c`) | 73 | 81 | **77.0** | **`DEFER`** |

---

## 2. Summaries & Critic Decisions for `N96`, `N95`, `N97`, `N99`, `N101`

### `N96` — `Kira-BusFence` (`84.5`, `BUILD_NEXT`)
- **Archive & Frontier:** Analyzed `nt5src` `base/busdrv/` (`929` files) + `nt3.5` HAL bus handlers alongside Linux 6.12–6.18 IOMMUFD ([docs.kernel.org/userspace-api/iommufd.html](https://docs.kernel.org/userspace-api/iommufd.html)) and Thunderbolt/USB4 DMA hardening ([docs.kernel.org/admin-guide/thunderbolt.html](https://docs.kernel.org/admin-guide/thunderbolt.html)).
- **Layer-3 Mechanism:** Couples hotplug/surprise-removal `bus_epoch` tombstones, 3-way IOMMU DMA lease verification, and S0ix `power/wakeup=disabled` fencing via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` inside `kira-init`, cleanly extending `N80` (`Kira-PnPArb`) and `C14` (`kira_uevent.c`).

### `N95` — `Kira-CapLease` (`83.5`, `BUILD_NEXT`)
- **Archive & Frontier:** Analyzed `nt5src` `inetcore/winhttp/` (`1,131` files) + `net/rras/` (`3,243` files: WPAD MITM & split-tunnel leaks) alongside RFC 8910/8908 captive portals ([developer.android.com/about/versions/11/features/captive-portal](https://developer.android.com/about/versions/11/features/captive-portal)), Apple App Proxy ([developer.apple.com/documentation/networkextension/app-proxy-provider](https://developer.apple.com/documentation/networkextension/app-proxy-provider)), and HTTP/3 MASQUE ([datatracker.ietf.org/doc/draft-ietf-httpbis-connect-tcp/](https://datatracker.ietf.org/doc/draft-ietf-httpbis-connect-tcp/)).
- **Layer-3 Mechanism:** Binds host link-epoch transitions (`KLS_CAPTIVE` vs verified WAN/VPN) to per-capsule kernel egress leases and ephemeral zero-persistence captive-portal capsules while permanently dropping DHCP Option 121/252. **Critic Trim:** Defer full MASQUE proxy; land epoch-sealed captive-portal quarantine first.

### `N97` — `KiraTXQ` (`81.5`, `SALVAGE`)
- **Archive & Frontier:** Analyzed `nt5src` `inetsrv/msmq/` (`3,729` files: transactional journaling & poison-message storms) alongside Linux `RWF_ATOMIC` and durable AI agent execution patterns ([arxiv.org/html/2512.04859v3](https://arxiv.org/html/2512.04859v3)).
- **Layer-3 Mechanism & Critic Trim:** Clean 36 KiB dual-superblock ping-pong file with `STATX_WRITE_ATOMIC` / `RWF_ATOMIC` + forward-ratchet MAC + 64-bit poison-quarantine bitmask. Because KiraOS already ships `kira_txpkg.c` and `kira_undo_wal.c`, **salvage** the `RWF_ATOMIC` atomic-write probe + poison-quarantine bitmask into `kira_fs_atomic.c` instead of introducing a third transactional log format.

### `N99` — `Kira-NetRescue` (`80.0`, `DEFER`)
- **Archive & Frontier:** Analyzed `nt5src` `base/remoteboot/` (`1,161` files: PXE/BINL/TFTP/OSChooser unauthenticated MITM) alongside ChromeOS MiniOS ([chromium.googlesource.com/chromiumos/platform2/+/HEAD/minios](https://chromium.googlesource.com/chromiumos/platform2/+/HEAD/minios)) and UEFI HTTP Boot ([en.opensuse.org/UEFI_HTTPBoot_Server_Setup](https://en.opensuse.org/UEFI_HTTPBoot_Server_Setup)).
- **Layer-3 Mechanism & Critic Decision:** 2-of-3 compiled-in Ed25519 threshold manifest + 64 KiB Merkle inclusion proofs over LAN mDNS peer-swarming (TLS 1.3) with seamless HTTPS fallback. **Defer** to Wave 33+ after bare-metal ISO/QEMU boot verification is live and `N102` (`--gc-sections`) frees binary headroom in `kira-pkg`.

### `N101` — `KIRA-PULSE` (`77.0`, `DEFER`)
- **Archive & Frontier:** Analyzed `nt5src` `drivers/tpg/` (`1,720` files: Tablet PC pen/gesture coalescing & palm leakage) alongside Wayland `tablet-v2`, `libinput` palm detection, and Android Jetpack Ink motion prediction.
- **Layer-3 Mechanism & Critic Decision:** Pure Q16.16 fixed-point curvature-damped $\alpha$-$\beta$-$\gamma$ predictor + compositor-owned ephemeral wet-ink damage strip. **Defer** until `N102` reclaims headroom inside `kira-compositor` (`972,336 B`, currently the heaviest binary).

---

## 3. Recommended Wave 32 Execution Order
1. **`N102` (`Kira-ABIContract` + `--gc-sections` + Full RELRO `-Wl,-z,now` across all 6 binaries)** — Land first to close the 5/6 lazy-GOT security gap and reclaim ELF headroom under `4.000 MiB`.
2. **`N94` (`CST-UAD` Universal Multi-Format App Dispatcher) + `N98` (`Kira-Shot` Universal Bundle Inspector) + `N100` (`CAP-ICD/MNSV`)** — Unify all 5 OS ecosystems (14 formats) in `kira-run` + `KiraFiles` with zero-TOCTOU capability sealing and isolated GPU shader vaults.
3. **`N93` (`KiraOn` Zero-USB Extent-Pinned Dual-Boot Engine)** — Deliver the host stager + `kira-initramfs-stage.sh` `kiraon.lease` verifier for safe Windows/Linux dual-boot without partition shrinking or NTFS write-mounting.
