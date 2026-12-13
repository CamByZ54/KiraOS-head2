# Study 63 — Wave 22 Local Archive Audit & Dual-Critic Scoreboard (`Kira-ZeroSpool`, `Kira-DeadmanMux`, `Kira-SealedArena-SM`, `Kira-SEAL`)

**Date:** 2026-12-09 | **Wave:** 22 (3-Layer Local Archive Breakthroughs Cycle 7 — 8 Parallel Researchers + 2 Independent Adversarial Critics)
**Target Architecture:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries, zero 7th daemon, Wave 27 Check 73 baseline: `3.7 MiB` total binaries, `277,095` LOC)

---

## 1. Wave 22 Dual-Critic Peer-Reward Scoreboard (`N53`–`N60`, Ranked `0–100`)

| Rank | ID | Proposal | Archive Source | Target Binaries | C1 (Sec/Nov) | C2 (Perf/Bloat) | **Avg** | Final Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **1** | **N56** | **`Kira-QuorumProbe`** | `nt5src` `base/fsrec` | `kira-init`, `kira-run` | 92 | 94 | **93.0** | **`BUILD_NOW`** (`<= 420 LOC`, `0 B` idle RAM; reuse `kira_crypto.c`, 5 FS + `ISO+UDF` allowlist) |
| **2** | **N57** | **`Kira-LeaseSeal`** | `nt5src` `net/dhcp` | `kira-init`, `kira-run` | 84 | 92 | **88.0** | **`BUILD_NOW`** (`<= 380 LOC`, extend `kira_dhcp.c`; drop `Ed25519` IPC, keep HTTPS in `kira-run`) |
| **3** | **N53** | **`Kira-RelocCAS`** | `nt5src` `base/mspatch` | `kira-pkg` | 81 | 78 | **79.5** | **`BUILD_NEXT`** (`<= 480 LOC`, fold into `kira_delta.c`; use `kira_lz4.c` + 60-LOC `E8`/`E9` BCJ) |
| **4** | **N54** | **`Kira-WORMChain`** | `nt5src` `base/eventlog` | `kira-init`, `kira-ctl` | 57 | 82 | **69.5** | **`BUILD_NEXT` / `DEFER`** (Cherry-pick `1 MiB` ring + `explicit_bzero` ratchet + LRU into `kira_logq.c`) |
| **5** | **N59** | **`Kira-ZeroSpool`** | `nt5src` `printscan/print` | `kira-compositor`, `kira-run` | 63 | 73 | **68.0** | **`DEFER`** (Overlaps Wave 12 `N13` & `kira_print.c`; fix 600 DPI `134.6 MiB` RGBA OOM bug first) |
| **6** | **N55** | **`Kira-DeadmanMux`** | `nt5src` `base/headless` | `kira-init`, `kira-compositor` | 51 | 69 | **60.0** | **`REJECT`** (x86 laptops lack USB-C UDC gadget; `DRM_IOCTL_SET_MASTER` fails on wedged compositor; PID-1 bloat) |
| **7** | **N60** | **`Kira-SealedArena-SM`** | `MS-DOS` `v4.0`/`v4.0-ozzie` | `kira-init`, `kira-run` | 46 | 65 | **55.5** | **`REJECT`** (Duplicates `kira_mem_arena.c`/`kira_mseal.c`/`kira_capsule.c`; broken XOR token + unsigned ELF notes) |
| **8** | **N58** | **`Kira-SEAL`** | `nt5src` `net/ipsec` | `kira-init`, `kira-run` | 52 | 54 | **53.0** | **`REJECT`** (Incoherent userspace `kira_seal_xmit` for ELF/Proton; 2K-LOC custom ML-KEM bloat; overlaps `N51`/`Z7`) |

**Clean-Room Audit (`C1`):** **8/8 PASS** (zero NT5/MS-DOS source copy-paste).

---

## 2. `#5` Proposal `N59` — `Kira-ZeroSpool` (`printscan/print`) — **68.0/100 (`DEFER`)**
- **Layer 1 Archive (`nt5src-master/Source/XPSP1/NT/printscan/print/`, 37,662 files):** `spoolsv.exe` (`spoolss/server/splmain.c`, `kmspool.c`) runs as `SYSTEM` on network-reachable `\\pipe\\spoolss` (`ncacn_np`), dynamically loading third-party providers/monitors (`localspl/init.c`) and remote UNC printer driver DLLs via `InternalAddPrinterDriverEx` -> `IsKMPD()` -> `LoadLibraryExW(..., LOAD_WITH_ALTERED_SEARCH_PATH)` (`localspl/driver.c`, PrintNightmare root cause), plus replaying untrusted EMF records inside `SYSTEM` (`prtprocs/winprint/emf.c`).
- **Layer 2 Frontier (2025–2026):** [OpenPrinting `libcups 3.0.0`](https://github.com/OpenPrinting/libcups) & [CUPS 3.0 PAPPL](https://github.com/OpenPrinting/cups/wiki/CUPS-3.0) removing PPDs, [Microsoft Third-Party Print Driver End-of-Servicing Plan (Jan/Jul 2026)](https://learn.microsoft.com/en-us/windows-hardware/drivers/print/end-of-servicing-plan-for-third-party-printer-drivers-on-windows) + [Windows Protected Print Mode](https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode-for-enterprises), and [CUPS 2024 `cups-browsed` RCE chain (`CVE-2024-47176`)](https://www.redhat.com/en/blog/red-hat-response-openprinting-cups-vulnerabilities).
- **Layer 3 & Critic Deferral Rationale:** `Kira-ZeroSpool` (pull-only Print Sheet discovery, SPKI-pinned IPPS, compositor PWG-Raster encoding, ephemeral `kira-run` streamer) has a clean security model, but:
  1. Re-researches NT5 `spoolss` already deferred in Wave 12 Study 36 (`N13`, `65.5`) and overlaps `src/kira_print.c` (830 LOC).
  2. **Fatal RAM Math Bug (`C1`):** A single 600 DPI 8.5×11" RGBA page is **`134.6 MiB`**, immediately blowing past both `max_bytes = 64 MiB` and `RLIMIT_AS = 32 MiB` on page 1.
  3. **Binary Bloat (`C2`):** `kira-compositor` is already the heaviest binary (`905 KiB`), and `kira-run` does not link `kira_tls.c`/`kira_x509.c`/`kira_http.c` (~3.5K LOC). **Verdict:** `DEFER` post-v0.1.0-alpha and redesign around band-by-band streaming.

---

## 3. `#6` Proposal `N55` — `Kira-DeadmanMux` (`base/headless`) — **60.0/100 (`REJECT`)**
- **Layer 1 Archive (`nt5src-master/Source/XPSP1/NT/base/headless/` + `drivers/sac/driver/` + `base/ntos/ex/hdlsterm.c`):** `sacdrv` pre-allocates 1 MiB non-paged slab and polls UART (`HeadlessCmdGetLine`) completely bypassing `win32k.sys`. Verified NT5 vulnerabilities: zero auth on UART or TCP port 3876 (`tcsrv/server/main.c`), **768-byte heap/struct overflow** in `tcsrv/server/bridge.c:30-32` (`ReadFile` 1024 B into 256 B `Buffer`), single-bit `ProcessingCmd` starvation, and unescaped ANSI/XML injection.
- **Layer 2 Frontier (2025–2026):** [Linux `drm_panic` i915/Xe support (LWN)](https://lwn.net/Articles/1024320/), [Fedora 42 `EnableDrmPanic`](https://fedoraproject.org/wiki/Changes/EnableDrmPanic), [`systemd-bsod.service`](https://www.freedesktop.org/software/systemd/man/260/systemd-bsod.service.html), [Apple Silicon DFU Revive/Restore](https://support.apple.com/en-in/108900), and [arXiv:2609.04043](https://arxiv.org/html/2609.04043v3).
- **Layer 3 & Critic Rejection Rationale:**
  1. **Hardware Impossibility (`C1`):** Consumer x86 laptops lack USB-C UDC gadget controllers needed to enumerate as a CDC-ACM/HID device to a phone.
  2. **Kernel DRM Flaw (`C1`):** `DRM_IOCTL_SET_MASTER` fails with `EACCES`/`EBUSY` while a living wedged compositor still holds DRM master.
  3. **PID-1 TCB Bloat (`C1` + `C2`):** Drags DRM scanout, ~600-LOC Reed-Solomon QR encoding, `kira_aead.c`, and `kira_ed25519.c` into PID 1 (`797 KiB`), while implicitly requiring an unbuilt phone companion app. Keep recovery split between shipped `Z3` (`KiraWatchdogUX`) and `N32` (`kira_rescue16k.c`).

---

## 4. `#7` Proposal `N60` — `Kira-SealedArena-SM` (`MS-DOS v4.0` / `v4.0-ozzie`) — **55.5/100 (`REJECT`)**
- **Layer 1 Archive (`MS-DOS-main.zip`: `v4.0/src/` & `v4.0-ozzie/`):** Inspected 16-byte MCB arena (`INC/ARENA.INC`, `DOS/ALLOC.ASM`), LIM EMS 4.0 `OSKey` gate (`MEMM/EMM/EMM40.C`), non-reentrant `INDOS` 3-stack dispatch (`DOS/DISP.ASM`), `IFS`/`FASTOPEN`/`SHARE`, and 1984 Ozzie multitasking binaries (`SM.EXE`, `BBSET.EXE`, `ARENA.EXE`, `DETACH.EXE`). Verified failure modes: 640 KB TSR fragmentation, `INDOS` stack clobbering, LIFO hook-chain corruption, and orphaned EMS/MFT locks.
- **Layer 2 Frontier (2025–2026):** [Unikernels vs. Containers (arXiv:2509.07891)](https://arxiv.org/html/2509.07891), [Joule Profiler (arXiv:2609.37531)](https://arxiv.org/html/2609.37531v1), [WASI 0.3 Native Async](https://blog.codercops.com/blog/wasi-03-native-async-webassembly-server-2026), [SynapticOS Dual-Ended Arena (arXiv:2607.12606)](https://arxiv.org/html/2607.12606v1), and [Zero-TCB RTOS (arXiv:2603.08400)](https://arxiv.org/html/2603.08400v1).
- **Layer 3 & Critic Rejection Rationale:**
  1. **Heavy Duplication (`C1` + `C2`):** Duplicates Wave 10 Study 29 (`MS-DOS v4.0-ozzie`) and shipped `kira_mem_arena.c` (540L), `kira_mseal.c` (160L), and `kira_capsule.c` (245L).
  2. **Broken Security & ABI Mismatch (`C1` + `C2`):** `XOR`-obfuscating `cap_token` inside a shared `memfd` ledger exposes cross-slot tokens; trusting unsigned ELF `NOTE.kira.bbits` inverts privilege; unmodified Linux/Wine/Android binaries use `malloc`/`mmap`, never `kira_sa_bump()`.

---

## 5. `#8` Proposal `N58` — `Kira-SEAL` (`net/ipsec`) — **53.0/100 (`REJECT`)**
- **Layer 1 Archive (`nt5src-master/Source/XPSP1/NT/net/ipsec/` + `net/tcpip/driver/ipsec/sys/`):** Inspected SPD polling (`loopmgr.c`, `paupdate.c`), additive filter weighting (`txspecific.c`), larval SA queues (`acquire.c`, `saapi.c`), and `ALLOW_SOFT` / `IPSEC_BYPASS_TRAFFIC` exemptions (`paqm-pol.c`, `driver.c`, `macros.h`). Verified NT5 bugs: non-atomic delete-then-add cleartext leak on policy reload, additive mask-weight shadowing (`/32->/0 == /16->/16`), 3-lock larval SA DoS, and port 88/500 default-exempt bypasses.
- **Layer 2 Frontier (2025–2026):** [Cilium XFRM](https://docs.cilium.io/en/latest/reference-guides/xfrm/), [Cloudflare Post-Quantum ML-KEM IPsec](https://blog.cloudflare.com/post-quantum-ipsec/), [IETF `draft-wang-ipsecme-kem-auth-ikev2-03`](https://datatracker.ietf.org/doc/draft-wang-ipsecme-kem-auth-ikev2/03/), [Rosenpass PQ WireGuard](https://rosenpass.eu/docs/rosenpass-tool/), [Apple NetworkExtension](https://developer.apple.com/documentation/networkextension), and [Android VpnService Lockdown](https://developer.android.com/develop/connectivity/vpn).
- **Layer 3 & Critic Rejection Rationale:**
  1. **Architecturally Incoherent Dataplane (`C1` + `C2`):** Claiming `~8 ns` inline `kira_seal_xmit()` inside `kira-run` with zero packet copy is impossible for unmodified ELF/Proton/Waydroid apps, which invoke kernel `sendmsg()` directly and bypass `kira-run`.
  2. **High-Risk Crypto Bloat & Overlap:** Writing constant-time FIPS 203 ML-KEM-768 + SHAKE in pure C11 adds `1,500–2,000+ LOC` of high-risk lattice crypto while duplicating shipped `kira_empop.c` (`N51`), `kira_net_iso.c` (`Z7`), `kira_horizon_dns.c` (`N45`), and `kira_wireguard.c`.

---

## 6. Wave 22 Action Cutline for Next Engineering RFC (`RFC-W28`)
- **`BUILD_NOW` (2):** **`N56` `Kira-QuorumProbe` (`93.0`)** and **`N57` `Kira-LeaseSeal` (`88.0`)** — both fit cleanly into `kira-init` + `kira-run` (`~800` combined LOC, `0 B` idle RAM, zero 7th daemon) and eliminate active 2024–2026 zero-click USB (`CVE-2026-13595`, `CVE-2025-6019`) and DHCP TunnelVision/WPAD (`CVE-2024-3661`) attack classes.
- **`BUILD_NEXT` (1 + 1 Cherry-Pick):** **`N53` `Kira-RelocCAS` (`79.5`)** folded into `kira_delta.c` using `kira_lz4.c` + 60-LOC `E8`/`E9` BCJ filter; plus cherry-picked `explicit_bzero` epoch ratchet & `1 MiB` per-UID bucket ring from **`N54` (`69.5`)** into `kira_logq.c`.
- **`DEFER` / `REJECT` (4):** `N59` (`DEFER`), `N55` (`REJECT`), `N60` (`REJECT`), `N58` (`REJECT`).
