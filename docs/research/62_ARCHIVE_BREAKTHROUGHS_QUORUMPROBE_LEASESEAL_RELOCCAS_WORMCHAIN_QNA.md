# Study 62 — Wave 22 Local Archive Breakthroughs Cycle 7 (Top 4: `Kira-QuorumProbe`, `Kira-LeaseSeal`, `Kira-RelocCAS`, `Kira-WORMChain`)

**Date:** 2026-12-09 | **Wave:** 22 (3-Layer Local Archive Breakthroughs Cycle 7 — 8 Parallel Researchers + 2 Independent Adversarial Critics)
**Target Architecture:** KiraOS `v0.1.0-alpha` (6 pure-C11 binaries: `kira-init`, `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, `kira-ctl`; **zero 7th daemon**; 4–8 GiB RAM laptops)
**Clean-Room Audit (`C1`):** **8/8 PASS** — Zero NT5/MS-DOS source code, comments, or proprietary structs copied. All archive paths verified directly via Python `zipfile`.

---

## 1. `#1` Proposal `N56` — `Kira-QuorumProbe` (`base/fsrec`) — **93.0/100 (`BUILD_NOW`)**
**Scores:** Critic C1 `92` (Impact `23`, Security `24`, Perf `23`, Anti-Bloat/Novelty `22`) | Critic C2 `94` (Impact `23`, Security `25`, Perf `23`, Anti-Bloat `23`)

### Layer 1 — NT5 Clean-Room Archive Deep Dive (`nt5src-master.zip`)
- **Verified Paths:** `nt5src-master/Source/XPSP1/NT/base/fsrec/{fs_rec.h, fs_rec.c, ntfs_rec.c, fat_rec.c, udfs_rec.c, cdfs_rec.c}`.
- **Mechanisms:** `fs_rec` registers 6 Ring-0 placeholder device objects (`\FileSystem\{Cdfs,UdfsCdRom,UdfsDisk,FatDisk,FatCdRom,Ntfs}Recognizer`, linked via circular `CoRecognizer` pointers) to avoid loading heavy FS drivers until mount. On `IRP_MN_MOUNT_VOLUME`, `FsRecReadBlock` reads media into `NonPagedPool` (`SL_OVERRIDE_VERIFY_VOLUME`) and returns `STATUS_FS_DRIVER_REQUIRED`, triggering `IRP_MN_LOAD_FILE_SYSTEM` -> `ZwLoadDriver` serialized behind a single global `FsRecLoadSync` event.
- **Verified Failure Modes:**
  1. **Polyglot & LIFO Order Hijack:** LIFO registration resolves ties arbitrarily; `fat_rec.c` never verifies `0x55AA` or `BytesPerSector == deviceBytesPerSector`.
  2. **Ring-0 Parser Bugs & Unbounded I/O:** `udfs_rec.c` loops `while (!Resolved)` with no descriptor cap (unbounded Ring-0 I/O DoS); `ntfs_rec.c` multiplies signed 64-bit `MftStartLcn * SectorsPerCluster` without overflow checks; `fat_rec.c` fails open on floppy read errors; `cdfs_rec.c` loads `Cdfs` unconditionally with zero media reads.
  3. **Global Lock Contention:** Single `FsRecLoadSync` serializes all unrelated FS driver loads.

### Layer 2 — 2025–2026 Internet Frontier
- **Linux Zero-Click USB & Mount CVEs:** [CVE-2026-13595 (`libblkid` UAF as root via `udev`/`udisks`)](https://www.sentinelone.com/vulnerability-database/cve-2026-13595/) ([GHSA-qpmf-9p9c-455w](https://github.com/advisories/GHSA-qpmf-9p9c-455w)), [CVE-2025-6019 (`udisks2`/`libblockdev` missing `nosuid`/`nodev` LPE)](https://ubuntu.com/blog/udisks-libblockdev-lpe-vulnerability-fixes-available), [CVE-2026-98232 ("usb2shell" SCSI probing stack OOB)](https://www.elith.ai/en/knowledge/linux-usb-vulnerability-usb2shell), [CVE-2025-71067 (`ntfs3` zero block-size fault)](https://mallory.ai/vulnerabilities/CVE-2025-71067), and [CVE-2025-71123 (`ext4` `s_mount_opts` OOB read)](https://access.redhat.com/security/cve/cve-2025-71123).
- **Userspace Probing & Memory-Safe FS:** Apple [FSKit (`FSUnaryFileSystemOperations.probeResource`)](https://developer.apple.com/documentation/fskit/fsunaryfilesystemoperations/proberesource(resource:replyhandler:)) moves probing into XPC app extensions (heavy Mach/XPC runtime); Linux EROFS and [Rust-for-Linux FS parsers (FOSDEM 2025)](https://archive.fosdem.org/2025/events/attachments/fosdem-2025-6507-rust-for-linux/slides/237976/2025-02-0_iwSaMYM.pdf) harden parsing, yet neither OS atomically quarantines polyglot superblocks or cryptographically pins probe verdicts to mount flags.

### Layer 3 — KiraOS-First Novel Invention: `Kira-QuorumProbe` (`kira-init` + `kira-run`)
- **Data Flow:**
  1. On `NETLINK_KOBJECT_UEVENT` block `add` (`kira_uevent.c`), `kira-init` opens the block device `O_RDONLY|O_NONBLOCK|O_CLOEXEC`, pre-validates geometry (`0 < sector_sz <= 4096`) before `fork()`, reads **<= 64 KiB** across 6 fixed windows (`0`, `1K`, `32K`, `64K`, `N/2`, `N-1`) into a sealed `memfd` (`F_SEAL_WRITE|SHRINK|GROW|SEAL`), and hashes `sb_hash = SHA-256(snapshot || media_gen)` via existing `kira_crypto.c`.
  2. Ephemeral `kira-run --probe-fd` (`PR_SET_NO_NEW_PRIVS`, strict `seccomp-bpf`, zero block FDs, static `<= 128 KiB` zero-heap arena) runs **all** built-in C11 recognizers simultaneously over the sealed `memfd` with hard loop/overflow bounds, emitting `match_mask` + `csum_ok_mask` + sanitized ASCII label.
  3. **Quorum Gate (`kira-init`):** `popcount == 0` -> reject; `popcount > 1` -> **`KIRA_PROBE_POLYGLOT_CONFLICT`** quarantine (with explicit `ISO9660+UDF -> UDF` Bridge allowlist); `popcount == 1` -> mints `HMAC-SHA256`-authenticated `kira_mount_cap_t` locking `MS_NOSUID|MS_NODEV|MS_NOEXEC` (plus `MS_RDONLY` if checksum unverified) and re-verifies LBA 0 `sb_hash` right before `mount(2)`.
- **Mandatory Critic Anti-Bloat Cuts (`C1` + `C2`):**
  - Target **`<= 420 LOC`, `0 B` idle RAM**; expect `2–4 ms` fork/exec latency on USB plug-in.
  - Drop `BLAKE2s`; reuse existing `src/kira_crypto.c` (`SHA-256` + `HMAC-SHA256`).
  - Cap v1 recognizers to the 5 laptop-critical formats (`ext4`, `FAT32/exFAT`, `NTFS`, `ISO9660`, `EROFS`) + explicit `ISO+UDF` bridge allowlist when `UDF` is added; qualify that LBA-0 re-read closes userspace TOCTOU (not malicious BadUSB hardware block-swaps inside kernel `mount(2)`).

---

## 2. `#2` Proposal `N57` — `Kira-LeaseSeal` (`net/dhcp`) — **88.0/100 (`BUILD_NOW`)**
**Scores:** Critic C1 `84` (Impact `22`, Security `21`, Perf `23`, Anti-Bloat/Novelty `18`) | Critic C2 `92` (Impact `23`, Security `24`, Perf `23`, Anti-Bloat `22`)

### Layer 1 — NT5 Clean-Room Archive Deep Dive (`nt5src-master.zip`)
- **Verified Paths:** `nt5src-master/Source/XPSP1/NT/net/dhcp/client/{dhcp/protocol.c, dhcp/dhcpmsg.c, dhcp/options.c, dhcp/autonet.c, dhcp/mediasns.c, dhcp/optreg.c, nt/dhcpreg.c, inc/dhcpdef.h}` and `inc/dhcp.h`.
- **Mechanisms:** `dhcpcsvc.dll` runs DORA + T1/T2 renewals serialized under global critical sections (`DhcpGlobalRenewListCritSect`), unconditionally requests Microsoft Option 249 (`OPTION_CLASSLESS_ROUTES`) and caches Option 252 (`OPTION_MSFT_IE_PROXY` WPAD), uses a non-cryptographic LCG (`GrandHashing`) for `169.254.0.0/16` APIPA fallback, and persists option caches in the Registry.
- **Verified Failure Modes:**
  1. **TunnelVision Ancestor & WPAD MITM:** Unauthenticated Option 249/121 routes install directly into the global routing table (overriding VPN defaults), and Option 252 hijacks system HTTP proxy config.
  2. **Parser Memory Hazards (`protocol.c`):** Checks `MessageSize == 0` instead of `< 4` before magic-cookie `memcmp`; off-by-one boundary check + overlapping `memcpy` on `OPTION_MSFT_CONTINUED` (Option 250); unchecked integer addition in `ConcatOption()`.

### Layer 2 — 2025–2026 Internet Frontier
- **CVE-2024-3661 (TunnelVision) Hardening:** [NetworkManager TunnelVision Protection](https://networkmanager.dev/blog/protect-your-vpn-from-tunnelvision-attacks/), [Red Hat CVE-2024-3661](https://access.redhat.com/security/cve/cve-2024-3661) (RHSA-2025:16411), and [systemd-networkd DHCPv4 hardening](https://oneuptime.com/blog/post/2026-03-20-dhcp-client-options-systemd-networkd/view) isolate VPN routes via policy routing tables; Android's `DhcpClient` drops Option 121 by design ([Palo Alto CVE-2024-3661](https://security.paloaltonetworks.com/CVE-2024-3661)).
- **Modern Bringup Standards:** [RFC 8910 Captive Portal API (Option 114)](https://datatracker.ietf.org/doc/rfc8910/history/), [RFC 8925 IPv6-Only Preferred (Option 108)](https://www.rfc-editor.org/info/rfc8925/) ([AOSP NetworkStack Commit](https://android.googlesource.com/platform/packages/modules/NetworkStack/+/088ff6336f64196721c3227c42d9588c56af8269%5E2..088ff6336f64196721c3227c42d9588c56af8269/)), and [Apple Private Wi-Fi Address](https://support.apple.com/en-in/102509).

### Layer 3 — KiraOS-First Novel Invention: `Kira-LeaseSeal` (`kira-init` + `kira-run`)
- **Data Flow:**
  1. **Zero-`CAP_NET_ADMIN` Wire Parser (`kira-run`):** Parses untrusted DHCP packets with strict bounds checks (`len >= 244`, zero in-place mutation), minimal PRL `{1, 3, 6, 108, 114}`, unconditionally rejects Option 252 WPAD, honors Option 108 (`V6ONLY_WAIT`), and emits a fixed 248-byte `kira_lease_seal_t` over a kernel-authenticated `socketpair(AF_UNIX, SOCK_SEQPACKET)`.
  2. **Quarantined Shadow-Table Commit (`kira-init`):** Installs the lease into a per-interface Quarantine table (`rt_table = 1000 + ifindex`, `FRA_PRIORITY = 600` — strictly below WireGuard/VPN tables `100–199`), dropping any `/1` split-default (`0.0.0.0/1`, `128.0.0.0/1`) or VPN-overlapping Option 121 routes.
  3. **Atomic Promotion (`< 2 ms`):** Only `SO_MARK`-tagged gateway ARP probes and an isolated `kira-run` captive-portal capsule (fed validated Option 114 `https://` URI) can use the quarantined interface until `kira-init` flips a single Netlink rule (`QUARANTINE -> ACTIVE`).
- **Mandatory Critic Anti-Bloat Cuts (`C1` + `C2`):**
  - Target **`<= 380 LOC`, `< 1 MiB` transient RSS**, extending `src/kira_dhcp.c` (902L) and `src/kira_net_iso.c` (844L) in-place.
  - **Strip `Ed25519` IPC signing** (security theater when parser holds `sk` and drags 853L `kira_ed25519.c` into PID 1); use `HMAC-SHA256` + `SO_PEERCRED`/`SOCK_SEQPACKET` and reuse shipped `Q8` MAC rotation in `kira_net_iso.c`.
  - PID 1 must **never** parse Option 114 HTTPS/JSON directly; delegate strictly to the isolated `kira-run` captive-portal capsule.

---

## 3. `#3` Proposal `N53` — `Kira-RelocCAS` (`base/mspatch`) — **79.5/100 (`BUILD_NEXT`)**
**Scores:** Critic C1 `81` (Impact `20`, Security `21`, Perf `22`, Anti-Bloat/Novelty `18`) | Critic C2 `78` (Impact `21`, Security `21`, Perf `20`, Anti-Bloat `16`)

### Layer 1 — NT5 Clean-Room Archive Deep Dive (`nt5src-master.zip`)
- **Verified Paths:** `nt5src-master/Source/XPSP1/NT/base/mspatch/{api/patchprv.h, api/patchapi.c, api/pestuff.c, api/redblack.c, api/patchlzx.c, api/md5.c, lzx/decoder/decxlat.c}`.
- **Mechanisms:** Implements `PA19` multi-base binary deltas via 3 stages: (1) `NormalizeCoffImage` rebases/unbinds PE images and zeroes checksums/timestamps; (2) `GenerateRiftTable`/`TransformCoffImage` maps old->new RVAs using external PDB symbols (`imagehlp.dll` + RB-trees) and rewrites x86 `E8`/`E9`/`0F 8x` branches; (3) dictionary-seeded LZX delta encoding over 32 KiB blocks (`128 KiB`–`32 MiB` windows).
- **Verified Failure Modes:** OOB header reads relying on Win32 SEH `__try/__except`; `~290 MiB` compression RAM + whole-file `mmap` at apply time; zero cryptographic authentication (CRC-32/MD5 only) and non-atomic file writes.

### Layer 2 — 2025–2026 Internet Frontier
- [CNCF `composefs` + `bootc` Unified Storage](https://bootc.dev/bootc/bootc-experimental-unified-storage.7.html) (`zstd:chunked` + `fs-verity`), [`systemd-sysupdate` delta gap (#28227)](https://github.com/systemd/systemd/issues/28227), [Android Virtual A/B Compression (VABC)](https://source.android.com/docs/core/ota/virtual_ab), [Apple Cryptex / BSI `RawImagePatch`](https://support.apple.com/en-by/guide/security/sec87fc038c2/web) ([Calif BSI Teardown 2026](https://calif.io/research/apple-silent-fixes)), and [2026 AIT Compression Challenge (arXiv:2606.17712)](https://arxiv.org/html/2606.17712v1) confirming ISA-blind chunkers lose 60–80% dedup on shifted ELF displacements.

### Layer 3 — KiraOS-First Novel Invention: `Kira-RelocCAS` (`kira-pkg`)
- **Design:** Upgrades `src/kira_delta.c` (556L, currently CRC32-only) + `src/kira_txpkg.c` (1,601L) into a streaming 64 KiB frame delta engine seeded from pinned CAS base objects, de-canonicalizing frames in-place into an incremental 4 KiB-leaf SHA-256 `fs-verity` Merkle tree -> `O_TMPFILE` -> Ed25519 + `kira_txpkg_check_epoch_floor()` -> `renameat2(RENAME_EXCHANGE)` with `KIRA_RCAS_MAX_EXPANSION = 64` delta-bomb cap.
- **Mandatory Critic Anti-Bloat Cuts (`C1` + `C2`):**
  - Target **`<= 480 LOC`, `<= 2 MiB` apply RSS**.
  - **Drop `zstd` raw blocks** (`kira_zstd_hdr.c` is header-only; KiraOS has no zstd codec) -> use existing `src/kira_lz4.c` (382L) with a 256 KiB window.
  - **Drop `ModRM(00,101)` x86-64 disassembly and AArch64 in v1** -> ship a strictly bijective, ~60-LOC x86-64 `E8`/`E9` BCJ-style frame filter anchored on ELF `.eh_frame` FDEs to keep `kira-pkg` TCB tiny.

---

## 4. `#4` Proposal `N54` — `Kira-WORMChain` (`base/eventlog`) — **69.5/100 (`BUILD_NEXT` / `DEFER` — Cherry-Pick Only)**
**Scores:** Critic C1 `57` (`DEFER`: Impact `15`, Security `16`, Perf `12`, Anti-Bloat/Novelty `14`) | Critic C2 `82` (`BUILD_NEXT`: Impact `20`, Security `23`, Perf `19`, Anti-Bloat `20`)

### Layer 1 — NT5 Clean-Room Archive Deep Dive (`nt5src-master.zip`)
- **Verified Paths:** `nt5src-master/Source/XPSP1/NT/base/eventlog/{elf.idl, server/elflpc.c, server/elfsec.c, server/file.c, server/operate.c}` + `base/ntos/se/adtlog.c` + `ds/security/base/lsa/server/cfiles/adtlog.c`.
- **Verified Failure Modes:** `\ErrorLogPort` created with `SecurityDescriptor = NULL` (`Accept = TRUE` unconditionally -> local LPC spoofing/flood); `ElfpVerifyThatCallerIsLSASS` suffers PID-reuse TOCTOU via `GetModuleFileNameExW`; split-write wrap bug (`BUGBUG` in `operate.c`) + empty-reset fallback in `RevalidateLogHeader` silently wipes logs; zero cryptographic integrity; binary `CrashOnAuditFail` forces silent loss vs. BugCheck DoS.

### Layer 2 — 2025–2026 Internet Frontier
- [KIT Formal Audit of systemd-journald FSS](https://publikationen.bibliothek.kit.edu/1000178591/156737681) (truncation/epoch-gap flaws + 15-min tamper window), [Nitro eBPF Aggregate-MAC Logging (CCS '25, arXiv:2509.03821)](https://arxiv.org/abs/2509.03821), [TPM-Attest Position-Bound Merkle Logs (arXiv:2609.20909)](https://arxiv.org/abs/2609.20909), [Adaptive Merkle Edge Pipelines (arXiv:2605.00065)](https://arxiv.org/html/2605.00065v1), and [Apple Unified Logging (`os_log`)](https://developer.apple.com/documentation/os/logging).

### Layer 3 — `Kira-WORMChain` & Critic-Mandated Redesign (`kira-init` + `kira-ctl`)
- **Why Split Verdict (`C1` 57 vs `C2` 82):** Both critics caught three hard bugs in the raw draft: (1) synchronous `/proc/<pid>/exe` hashing per record inside PID 1 takes `50–500 µs` (destroying the `< 350 ns` claim and stalling PID 1); (2) `mseal()` on live circular ring pages breaks wrap/reuse; (3) auto-freezing desktop cgroups at 90% Lane-A saturation turns NT5's BSOD DoS into a local desktop freeze-DoS, and `4 MiB` pinned in PID 1 is too heavy for 4 GiB laptops.
- **Approved Cherry-Pick Scope (`<= 400 LOC`, `1.0 MiB` fixed RAM):** Fold directly into `src/kira_logq.c` (791L): `256 KiB` Lane A + `768 KiB` Lane B (24 per-UID buckets), `SO_PEERPIDFD` peer tagging with a 64-entry `(pid, starttime)` LRU cache, 64-record SHA-256 Merkle ratchet + `explicit_bzero(K_prev)` + async TPM2 PCR-15 extend, and **drop** `mseal()`-on-ring and auto-freeze DoS.
