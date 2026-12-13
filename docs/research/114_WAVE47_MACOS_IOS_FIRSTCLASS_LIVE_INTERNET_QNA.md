# Study 114 — Wave 47 Live-Internet Cross-OS Research Part A: macOS & iOS First-Class (`N203`–`N208`)

**Date:** `2026-12-12` | **Target:** `KiraOS v0.1.0-alpha` (`6` pure-C11 binaries `<= 4.000 MiB`, `0 B` static `.bss`, zero heap, **in-place merge mandate — 0 standalone `.c` bloat**) | **macOS/iOS 6-Agent Mean:** **`86.00 / 100`** (`5 BUILD_NOW`, `1 BUILD_NEXT`)

---

## 1. Part A Summary Scoreboard (`N203`–`N208`)

| ID & Subsystem | Target | Merge Strategy | `.text` Est. | Score | Verdict | Core Clean-Room Breakthrough |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **`N208 Kira-NetworkExtension-VPN`** | `kira-run` | In-place merge | `~7.5 KiB` | **88/100** | **`BUILD_NOW`** | Daemonless `userns`+`netns` WireGuard TUN FD (`SCM_RIGHTS`) + IPv6-first `nftables` `policy drop` kill-switch + `socket cgroupv2` split-tunnel |
| **`N203 Kira-MachIPC-XPC`** | `kira-run` | In-place merge | `~4.2 KiB` | **87/100** | **`BUILD_NOW`** | 1-hop `SOCK_SEQPACKET` + `SO_PEERPIDFD`/`SCM_PIDFD` + Linux 6.9+ `statx(pidfd).stx_ino` `audit_token_t` parity (no LKM, no XNU) |
| **`N204 Kira-Metal4-ShaderCache`** | `kira-run` | In-place merge | `~3.2 KiB` | **86/100** | **`BUILD_NOW`** | Unified `MTL4Archive` + 32-slot `MTLResidencySet` <-> Vulkan 1.4 `GPL`/`ESO` cache with strict UUID/ABI/SHA-256 fail-closed validation & `llvmpipe` skip |
| **`N207 Kira-Keychain-Passkey`** | `kira-ctl` | In-place merge | `14–18 KiB` | **86/100** | **`BUILD_NOW`** | `SecItem` protection classes -> Linux `trusted` TPM2 / `0x3f000000` possessor-only keyring + constant-time WebAuthn/CTAP2 RP-ID verifier (`MADV_DONTDUMP`) |
| **`N206 Kira-iOS-BackgroundTask`** | `kira-init` | In-place merge | `~3.8 KiB` | **85/100** | **`BUILD_NOW`** | iOS 26 `BGContinuedProcessingTask` + 4-tier thermal ladder -> leaf `kira-bg.slice` `cgroups v2` (`cpu.max`, `memory.high`, race-free `FREEZE_PENDING` fixing `systemd#45286`) |
| **`N205 Kira-CoreText-HarfBuzz`** | `kira-compositor` | In-place merge | `~7.5 KiB` | **84/100** | **`BUILD_NEXT`** | CoreText cascade/`opsz` -> fixed-slot LRU + HarfBuzz 15.x `hb-gpu` Slug / `seccomp` shaper worker for crisp Hindi/Devanagari & fractional HiDPI (`0` new `DT_NEEDED`) |

---

## 2. Detailed Clean-Room Blueprints & Adversarial Q&As

### `N208 Kira-NetworkExtension-VPN` (**88/100**, `BUILD_NOW`, `kira-run` In-Place)
- **Live 2025–2026 Findings:** Apple `NEPacketTunnelProvider` / `NEFilterDataProvider` sit atop XNU NECP ([Comparative Analysis of Network Firewalls, 2026](https://dspace.op.edu.ua/jspui/bitstream/123456789/16663/1/3_Zadereyko_Hura_Blazhko_%20Pavlenko.pdf)), but 2025–2026 reports document iOS Connectivity Assist leaking enforced WireGuard routes/DNS and macOS 26.2 (`FB21649104`) multi-GB `Network.framework` leaks ([Apple Developer Forums](https://developer.apple.com/forums/tags/networkextension)). Linux `nftables` `socket cgroupv2` proved IPv6 drop rules must strictly precede bypass rules ([TransparentTorProxy, Nov 2026](https://github.com/onyks-os/TransparentTorProxy/releases)), and `unshare(CLONE_NEWUSER | CLONE_NEWNET)` + `/dev/net/tun` `SCM_RIGHTS` FD handoff eliminates host `CAP_NET_ADMIN` daemons ([AgentJail ADR-0079, Nov 2026](https://github.com/LuD1161/agentjail/blob/main/docs/adr/0079-agent-netns-veth-vs-userns-tunfd.md)).
- **Blueprint:** Stack-only `kira_vpn_policy` (`FULL_TUNNEL` / `SPLIT_INCLUDE` / `SPLIT_EXCLUDE`), `kira_vpn_emit_nft()` emitting `policy drop` with IPv6 & DNS (53/853) guards strictly before `socket cgroupv2` accept lines, and `kira_vpn_spawn_unpriv_tun_and_send()`.
- **Adversarial Q&As (4):**
  1. *Reconnect leak?* Kernel `policy drop` at hook priority `-10` drops packets atomically when `wg-kira0` flaps; zero userspace fail-open callbacks.
  2. *DNS leak?* Off-tunnel `53/853` drop precedes `cgroupv2` bypasses + private per-`netns` `/etc/resolv.conf` + optional UDP/443 DoH block.
  3. *`CAP_NET_ADMIN` containment?* Scoped solely inside child `CLONE_NEWUSER | CLONE_NEWNET`; dropped before `execve()`.
  4. *IPv6 bypass?* `meta nfproto ipv6 drop` (or `oifname != "wg-kira0" drop`) emitted before all split-tunnel accepts + `disable_ipv6=1` in isolated `netns`.

### `N203 Kira-MachIPC-XPC` (**87/100**, `BUILD_NOW`, `kira-run` In-Place)
- **Live 2025–2026 Findings:** macOS XPC requires `audit_token_t` verification before `xpc_connection_resume` and per-message identity against CVE-2023-32405 sender confusion ([ThreatSignal ESF/XPC](https://www.threatsignal.in/post/esf-xpc-trust-boundary-attacks), [Apple LWCR Docs](https://developer.apple.com/documentation/xpc/xpc_connection_set_peer_code_signing_requirement(_:_:))). Modern Darling retired `/dev/mach` LKM for `darlingserver` over `AF_UNIX` + `SCM_RIGHTS` ([darlingserver](https://github.com/darlinghq/darlingserver)). Linux 6.5+ `SO_PEERPIDFD`/`SCM_PIDFD` ([LWN](https://lwn.net/Articles/926312/)) + Linux 6.9+ `statx(pidfd).stx_ino` ([corsix.org](https://www.corsix.org/content/what-is-a-pidfd)) give monotonic, race-free `audit_token_t` parity.
- **Blueprint:** `kira_audit_token_t` (`pidfd_ino`, `uid`, `gid`, `cap_mask`, `code_hash64`), 64-slot `kira_ipc_ctx_t` (`0 B` `.bss`), bootstrap-only broker handing out direct 1-hop `SOCK_SEQPACKET` + `eventfd` pairs, per-message `SCM_PIDFD` verification, and auto-revoking `KIRA_RIGHT_SEND_ONCE`.
- **Adversarial Q&As (4):**
  1. *PID-reuse race?* Never authorize on integer `pid`; key on monotonic `statx(pidfd).stx_ino` + `poll(pidfd, POLLIN, 0) == 0` + per-message `SCM_PIDFD`.
  2. *Mach-port right-leak DoS?* Compile-time caps (`64` ports, `4` FDs/msg), `UINT16_MAX` `urefs` guard, `MSG_CMSG_CLOEXEC`, immediate FD cleanup on `MSG_CTRUNC`.
  3. *LKM vs broker hop?* Zero LKM, zero XNU sources; broker used only at bootstrap, steady-state is 1-hop kernel socket transfer.
  4. *Footprint?* `~3.8–4.6 KiB` `.text`, `0 B` `.bss`, in-place in `kira-run`; guest shims own `bplist`/MIG serialization.

### `N204 Kira-Metal4-ShaderCache` (**86/100**, `BUILD_NOW`, `kira-run` In-Place)
- **Live 2025–2026 Findings:** Apple Metal 4 (`MTL4Archive`, macOS 26/iOS 26, [Apple Docs](https://developer.apple.com/documentation/metal/mtl4archive)) + 32-slot `MTLResidencySet` ([Apple Docs](https://developer.apple.com/documentation/metal/simplifying-gpu-resource-management-with-residency-sets)) map cleanly onto Vulkan 1.4 `VK_EXT_graphics_pipeline_library` ([Vulkan Docs](https://docs.vulkan.org/features/latest/features/proposals/VK_EXT_graphics_pipeline_library.html)) and RADV default `VK_EXT_shader_object` ([Phoronix](https://www.phoronix.com/news/RADV-Default-ESO-Support)). 2026 Fossilize bugs exposed 22–58 GiB replay OOMs ([Fossilize #312](https://github.com/ValveSoftware/Fossilize/issues/312)) and key-mismatch replay loops ([Steam #13647](https://github.com/ValveSoftware/steam-for-linux/issues/13647)).
- **Blueprint:** 128-byte `kira_sc_header_t` (`vendor_id`, `device_id`, `driver_version`, `pipeline_uuid[16]`, `isa_feature_mask[8]`, `header_crc64`, `payload_hash[32]`), 32-slot `kira_residency_table_t`, constant-time fail-closed `kira_sc_validate_header()`.
- **Adversarial Q&As (4):**
  1. *Dual-core iGPU stutter/OOM?* Cap compile workers to `1` on `<= 4` cores, set `oom_score_adj=+800`, use `GPL` fast-link stubs.
  2. *Cache poisoning?* `0700` dir, `O_NOFOLLOW | O_CLOEXEC`, `<= 64 MiB` / `<= 4096` entries, CRC64+SHA-256 verify; mismatch = unlink + clean miss.
  3. *Driver ABI upgrade?* Single-bit drift in UUID/version/feature-mask triggers atomic `tmp -> fsync -> rename()` keyed by new UUID.
  4. *`llvmpipe`/`lavapipe`?* `is_software_rasterizer` short-circuits to `KIRA_SC_BACKEND_SW_SKIP` (zero disk cache, zero Fossilize replay).

### `N207 Kira-Keychain-Passkey` (**86/100**, `BUILD_NOW`, `kira-ctl` In-Place)
- **Live 2025–2026 Findings:** Apple Keychain splits metadata and Secure Enclave per-row AES-256-GCM keys gated by signed `keychain-access-groups` and `kSecAttrAccessible*` ([Apple Security](https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web)); iOS 26 added FIDO CXP & CTAP 2.2 ([Corbado](https://www.corbado.com/blog/ios-26-passkeys)). Linux `trusted` TPM2 keys + `encrypted` keys ([Kernel Docs](https://docs.kernel.org/security/keys/trusted-encrypted.html)) with possessor-only `0x3f000000` permissions + `libfido2` 1.17.0 ([Yubico/libfido2](https://github.com/yubico/libfido2)) eliminate `gnome-keyring`/D-Bus sprawl.
- **Blueprint:** `kira_kc_acl_t` (up to 8 pinned `(uid, gid, exe_sha256[32])` peers), `kira_kc_seal_item()` (`SYS_add_key` + `KEYCTL_SETPERM 0x3f000000`), constant-time `kira_passkey_verify_rpid()` (exact or dot-bounded suffix + `UP`/`UV` flags), and `memfd_secret`/`MADV_DONTDUMP` + `explicit_bzero()`.
- **Adversarial Q&As (4):**
  1. *Same-UID group spoofing?* Verify `SO_PEERCRED` + `/proc/<pid>/exe` SHA-256 + per-app `userns` + `0x3f000000` possessor-only keyring bits.
  2. *Passkey phishing?* Strict HTTPS/dot-bounded suffix check + constant-time `SHA-256(rp_id)` match + mandatory `UP`/`UV` flags.
  3. *Non-TPM2 laptops?* Fail closed on `*ThisDeviceOnly`; standard classes fall back to Argon2id-wrapped session `encrypted` keys with explicit `KIRA_TRUST_SOFTWARE_FALLBACK` bit.
  4. *Memory dumps?* `memfd_secret`/`MADV_DONTDUMP` + `mlock()` + `PR_SET_DUMPABLE=0` + `explicit_bzero()`.

### `N206 Kira-iOS-BackgroundTask` (**85/100**, `BUILD_NOW`, `kira-init` In-Place)
- **Live 2025–2026 Findings:** iOS 26 added `BGContinuedProcessingTask` with progress heartbeats and capability-gated background GPU revocation ([Apple Docs](https://developer.apple.com/documentation/backgroundtasks/performing-long-running-tasks-on-ios-and-ipados), [appdelegate.co](https://appdelegate.co/blog/os-revokes-gpu-ios26)) plus 4-tier `ProcessInfo.ThermalState` ([Apple Docs](https://developer.apple.com/documentation/foundation/processinfo/thermalstate-swift.enum)). Linux `cgroups v2` (`cpu.max`, `memory.high`, `cgroup.freeze`, `PSI`) enforces this natively ([Kernel Docs](https://docs.kernel.org/admin-guide/cgroup-v2.html)), but Dec 2026 `systemd#45286` ([GitHub](https://github.com/systemd/systemd/issues/45286)) proved an explicit `FREEZE_PENDING` state is mandatory to avoid false-thaw races.
- **Blueprint:** 32-slot stack-owned `kira_bgtask_mgr_t` (`0 B` `.bss`), 4-tier thermal/AC/battery `cpu.max` ladder (`50%/25%` -> `30%/15%` -> `10%/5%` -> `0` freeze), default-frozen leaf `kira-bg.slice`, `3 s` `KIRA_FZ_EXPIRING` grace -> `FREEZE_PENDING` -> `2 s` `cgroup.kill` fail-closed escalation.
- **Adversarial Q&As (4):**
  1. *Audio/download starvation?* `kira-bg.slice` runs at `cpu.weight=10`/`io.weight=10` vs `1000` for foreground/audio; user downloads use `CONTINUED` leases.
  2. *Frozen file-lock deadlock?* Leaf app cgroups only (never system daemons), `3 s` `SIGTERM` grace, `cgroup.kill=1` on foreground lock-wait contention.
  3. *Battery unplug race?* `NETLINK_KOBJECT_UEVENT` (`power_supply`) re-evaluates `AC_ONLY` leases within `100 ms` with `30 s` / `5°C` hysteresis.
  4. *PID-1 risk?* Strict `O_NONBLOCK` pinned `dirfd`s, bounded `O(32)` loop, zero heap, safe degrade to `NOMINAL` on sysfs error.

### `N205 Kira-CoreText-HarfBuzz` (**84/100**, `BUILD_NEXT`, `kira-compositor` In-Place)
- **Live 2025–2026 Findings:** CoreText uses language-ordered cascades ([Apple Docs](https://developer.apple.com/documentation/coretext/ctfontcopydefaultcascadelistforlanguages(_:_:))) and variable `opsz`. HarfBuzz 14–15.2 (2026) now ships `libharfbuzz-raster` and **`libharfbuzz-gpu`** (Eric Lengyel's Slug quadratic Bézier fragment shader, zero bitmap atlas, [hb-gpu Manual](https://harfbuzz.github.io/harfbuzz-hb-gpu.html), [Phoronix](https://www.phoronix.com/news/HarfBuzz-14.2-Released)). Active 2025–2026 font CVEs (`CVE-2025-27363` FreeType KEV, `CVE-2025-43400` CoreText, `CVE-2026-84524` FontParser) forbid untrusted font parsing inside the compositor TCB.
- **Blueprint:** 8-slot `KiraFontSlot` cascade + 1024-slot `KiraGlyphEntry` LRU (`0 B` `.bss`, `0` new `DT_NEEDED`), Devanagari (`U+0900..097F`) run splitter routing via `dlopen` or `seccomp`-jailed IPC shaper worker, system-only immutable fonts in compositor TCB.
- **Adversarial Q&As (4):**
  1. *0-click font CVEs?* Compositor loads only hash-verified `/usr/share/fonts/kira/` sealed `memfd`s; app/user fonts run client-side or in `seccomp` IPC worker.
  2. *Devanagari conjunct clipping?* Shape whole syllable clusters, allocate atlas by `ink_w`/`ink_h` + `2 px` skirt, use `~1.35x` em union line-box height.
  3. *Fractional HiDPI blur?* `hb-gpu` Slug renders analytically at any scale; CPU fallback uses 4-phase (`1/4 px`) horizontal subpixel buckets.
  4. *Binary bloat?* `~7.5 KiB` `.text`, `0 B` `.bss`, `0` new `DT_NEEDED`, zero Pango/GTK/Cairo.
