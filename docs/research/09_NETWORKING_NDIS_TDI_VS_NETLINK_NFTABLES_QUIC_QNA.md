# Subsystem 09: Networking Stack (NDIS / TDI / Winsock / AFD) vs Linux `sk_buff` / Netlink / `nftables` / WireGuard / QUIC / HTTP3

> **Clean-Room Research Provenance & Scope**
> This architectural study was produced under strict clean-room rules by inspecting high-level directory layouts, layer boundaries, and design invariants from archival Windows 2000 and Windows XP SP1 networking trees (`net/ndis/sys/`, `net/ndis/samples/{im,muxim}`, `net/tdi/sys/`, `net/tcpip/driver/{ipv4,tcp,ipsec}`, `net/sockets/winsock2/{ws2_32,ws2help,wsp/afdsys}`, and `net/rras/ip/{fltrdrvr,nat}`) read directly in-memory via Python `zipfile` without extracting archives to disk. It cross-compares those paradigms with modern Linux networking and the live **KiraOS `v0.1.0-alpha`** codebase (`src/kira_netlink.c`, `src/kira_nftables.c`, `src/kira_wireguard.c`, `src/kira_wireguard_noise.c`, `src/kira_quic_hdr.c`, `src/kira_http3_qpack.c`, `src/kira_dns_doh.c`, `src/kira_bbr_cc.c`, `src/kira_mptcp_sched.c`, `src/kira_ctl_main.c`, `src/kira_run.c`). Zero proprietary source code, verbatim comments, or private struct definitions are reproduced.

---

## 1. High-Level Architectural Synthesis

Network stacks balance three competing pressures: **(1) packet-rate efficiency across NIC interrupts, DMA rings, and packet descriptors**, **(2) safe extensibility for firewalls, NAT, VPNs, and QoS without kernel panics or ABI breakage**, and **(3) strong application isolation across sockets, local control bridges, and multi-homed transports**. Windows NT 5.x (2000/XP) and modern Linux/KiraOS represent two sharply different decompositions of this problem.

### 1.1 Windows NT 5.x Networking — NDIS Chains, TDI/AFD, and Winsock2 LSPs

The NT 5.x network stack is a four-tier vertical pipeline designed around binary driver layering and user-mode provider chaining:

- **NDIS (Network Driver Interface Specification — `net/ndis/sys/`)**:
  - Decouples NIC hardware drivers (**Miniports**) from transport stacks (**Protocols** such as `tcpip.sys` and `tcpip6.sys`) via an intermediate library managing packet/buffer pools, OIDs, DMA, and PnP bindings.
  - Third-party VPNs, bridges, and firewalls insert **Intermediate (IM) / MUX drivers** (`net/ndis/samples/{im,muxim}`) that expose a virtual miniport upward and a protocol edge downward. Because packet send/receive paths run at elevated interrupt-dispatch priority (`DISPATCH_LEVEL`), every IM driver must clone or repackage scatter-gather packet descriptors without blocking, multiplying spinlock contention and non-paged pool fragmentation.
  - Connection-oriented NDIS (`ndis_co`) separates call managers from miniports for ATM/WAN signaling, while `net/qos/psched` hooks NDIS as a packet scheduler.
- **TDI (Transport Driver Interface — `net/tdi/sys/`, `net/tcpip/driver/{ipv4,tcp,ipsec}`)**:
  - Standardizes the kernel-mode boundary between transport protocols (`tcpip.sys`, IPsec, IPv6) and kernel clients via IRP-based transport address objects, connection endpoints, and asynchronous event callbacks.
  - Legacy personal firewalls attached **TDI filter drivers** directly above `\Device\Tcp` and `\Device\Udp` to intercept `TDI_CONNECT`, `TDI_SEND`, and `TDI_RECEIVE` IRPs—an unversioned, race-prone hook surface later deprecated in favor of Windows Filtering Platform (WFP).
- **AFD (Ancillary Function Driver — `net/sockets/winsock2/wsp/afdsys/`)**:
  - Bridges the IRP-centric TDI world to BSD-style socket semantics. `afd.sys` manages per-socket send/receive buffering (`buffer.c`), `poll`/`select` event notification (`eventsel.c`, `poll.c`), fast-path I/O bypasses (`fastio.c`), zero-copy packet transmission (`tpackets.c`), and overlapped I/O completion into IOCP.
- **Winsock2 & Layered Service Providers (`ws2_32`, `ws2help`, `wsp/`)**:
  - In userland, `ws2_32.dll` dispatches socket calls through a registry-backed catalog of **Transport Service Providers** (defaulting to `msafd` over `afd.sys`) and optional **Layered Service Providers (LSPs)**.
  - LSPs enabled per-process proxies, traffic inspection, and parental controls, but because every LSP DLL injected into every networked process, a single buggy or half-uninstalled LSP routinely broke system-wide TCP/IP connectivity.

### 1.2 Linux `sk_buff`/NAPI/XDP, Netlink, `nftables`, WireGuard, QUIC & KiraOS `v0.1.0-alpha`

Linux replaces arbitrary binary driver/DLL chains with a unified packet descriptor (`struct sk_buff`), interrupt-mitigated **NAPI** polling (`net_rx_action`), pre-`sk_buff` **XDP** hooks inside the NIC driver, structured **Netlink** control planes (`NETLINK_ROUTE`, `NETLINK_NETFILTER`, `NETLINK_GENERIC`), a register-based **`nftables`** VM, in-kernel **WireGuard**, and userspace **QUIC/HTTP3** over UDP. Comparing NT 5.x, modern Linux, and **KiraOS `v0.1.0-alpha`** honestly separates what is live today from pure C11 userland scaffolding:

| Architectural Layer | Windows NT 5.x (`nt5src` / `win2k`) | Modern Linux Kernel Stack | KiraOS `v0.1.0-alpha` Actual State |
|---|---|---|---|
| **NIC & Packet Buffer** | NDIS Miniport + IM/MUX filter chains | Driver ring -> XDP -> NAPI -> `sk_buff` | Relies on Linux kernel NIC/NAPI/`sk_buff` directly |
| **Control Plane** | Registry bindings + `netcfg` + IOCTLs (`iphlpapi`) | `AF_NETLINK` (`NETLINK_ROUTE`, `GENERIC`, `NETFILTER`) | **Live** `AF_NETLINK`/`NETLINK_ROUTE` link probe in `kira_netlink.c` (`kira_nl_probe_host_links`) |
| **Packet Filtering / NAT** | NDIS IM + TDI filters + `rras/ip/{fltrdrvr,nat}` | Netfilter hooks -> `nftables` VM + eBPF `tc`/cgroup | **Userland engine only**: `kira_nftables.c` (4 tables, 8 chains, 64 rules, CIDR/ct-state) — no `NETLINK_NETFILTER` commit yet |
| **VPN / Tunneling** | NDIS WAN/L2TP/PPTP (`rras/ndis`) + `tcpip/driver/ipsec` | In-kernel WireGuard (`Noise_IKpsk2`) via `NETLINK_GENERIC` | **Userland models only**: `kira_wireguard.c` (64 peers, CT pubkey, 64-pkt replay, 120s/180s timers) + `kira_wireguard_noise.c` (BLAKE2s/HKDF) |
| **Transport & Congestion** | `tcpip.sys` (Reno/NewReno) + `afd.sys` buffering | Kernel TCP (`cubic`/`bbr` + `fq`), `IPPROTO_MPTCP`, UDP GSO/GRO | **Userland codecs/models only**: `kira_quic_hdr.c`, `kira_http3_qpack.c`, `kira_dns_doh.c`, `kira_bbr_cc.c`, `kira_mptcp_sched.c` |
| **Socket & App Confinement** | Winsock2 `ws2_32` + `msafd` + LSP DLLs (no per-app port sandbox) | BSD sockets + `epoll`/`io_uring` + Landlock ABI v4 + `netns`/cgroupv2 | **Live** Landlock v4 TCP rules (`80,443,53`) in `kira_run.c` (`--profile network`) + **live** loopback HTTP bridge in `kira_ctl_main.c` |

---

## 2. Eight Deep Self-Q&A Pairs

### Q1: How do NDIS intermediate filter chains compare to Linux `nftables` and eBPF (`XDP`/`tc`/cgroup), and why did NT's model fail operationally?

**Answer:**
In NT 5.x, inserting a firewall, VPN, or packet scheduler required an NDIS Intermediate (IM) driver (`net/ndis/samples/im`) sitting in-line between the NIC miniport and `tcpip.sys`, cloning packet metadata and managing per-binding PnP power/pause transitions at `DISPATCH_LEVEL`. Each stacked IM driver compounded non-paged pool fragmentation, lock-ordering hazards, and kernel BSOD blast radius. Worse, because NDIS IM operates below IP reassembly and socket attribution, correlating a raw Ethernet frame back to a user process forced security vendors to stack a *second* TDI filter above `tcpip.sys`, creating fragile cross-layer state synchronization.

Linux avoids both traps by separating **where** packets are intercepted from **how** policy executes:
1. **XDP** runs verifier-checked eBPF bytecode directly on the NIC RX ring *before* `sk_buff` allocation for line-rate DDoS drops and fast-path forwarding.
2. **`nftables`** executes a bounded, register-based bytecode VM inside Netfilter hooks (`prerouting`, `input`, `forward`, `output`, `postrouting`) with native sets, connection tracking (`ct state`), and `socket cgroupv2` owner matching—committed atomically in one transaction over `NETLINK_NETFILTER`.
3. **eBPF `BPF_PROG_TYPE_CGROUP_SKB` / `sock_addr`** enforces per-cgroup egress policy with full process/socket context and zero out-of-tree kernel modules.

- **KiraOS Reality Check**: `src/kira_nftables.c` already models `nftables` tables, chains, CIDR/port/conntrack rules, and packet/byte counters cleanly in ISO C11, but it is currently a pure in-memory evaluator/serializer with zero `NETLINK_NETFILTER` syscalls. Bridging its serialized rule AST to Linux's kernel `nf_tables` netlink batch protocol gives KiraOS atomic, crash-proof firewalling without writing a single line of kernel code.

---

### Q2: Why were Winsock2 Layered Service Providers (LSPs) and TDI filters a notorious reliability and security liability, and how does Linux's socket + Netlink split prevent that failure mode?

**Answer:**
Winsock2's `ws2_32.dll` catalog allowed third-party software to splice user-mode LSP DLLs ahead of `msafd`, while kernel-mode antivirus/firewalls spliced TDI filters ahead of `tcpip.sys`. Both designs shared two structural flaws:
1. **Unisolated Fault Domains**: A crashed or deadlocked LSP hung every browser, updater, and system service; an unclean uninstaller left dangling registry catalog entries that severed all TCP/IP connectivity until manually reset (`netsh winsock reset`).
2. **Semantic Impedance & Bypassability**: TDI filters saw fragmented IRPs without full Winsock metadata and suffered subtle IRP cancellation races, while user-mode LSPs could be bypassed entirely by applications invoking `afd.sys` or `NtDeviceIoControlFile` directly.

Linux's BSD socket layer exposes a single, non-extensible kernel syscall surface (`socket`, `connect`, `bind`, `sendmsg`, `recvmsg`), while configuration, link discovery, and policy updates move out-of-band to **Netlink** (`AF_NETLINK`). No third-party DLL is ever injected into application address spaces to filter sockets.
- **KiraOS Reality Check**: `src/kira_netlink.c` already adheres to this control-plane discipline—enforcing compile-time ABI assertions (`nlmsghdr` 16B, `ifinfomsg` 16B, `ifaddrmsg` 8B, `rtattr` 4B) and probing live host links via `NETLINK_ROUTE` + `poll()`.

---

### Q3: How does Winsock2 Overlapped I/O (`WSASend`/`WSARecv`/IOCP) map to Linux `epoll` and `io_uring` under Wine/Proton?

**Answer:**
Winsock2 inherits NT's completion-based Proactor model through `afd.sys`: an application posts `WSARecv()` or `WSASend()` with an `OVERLAPPED` buffer (or zero-copy `TransmitPackets` via `afdsys/tpackets.c`), returns immediately with `WSA_IO_PENDING`, and receives a completion packet on an IOCP once `afd.sys` finishes transferring bytes. Linux `epoll`, by contrast, is a **readiness Reactor**: it signals that a socket FD is readable or writable, forcing Wine's `wineserver` + `ntdll`/`ws2_32` to track pending overlapped buffers in userland, wake on `epoll`, issue non-blocking `recvmsg`/`sendmsg`, and synthesize the NT IOCP completion—adding context switches and `wineserver` IPC serialization on chatty multiplayer games.

Linux **`io_uring`** (`IORING_OP_RECV`, `IORING_OP_SEND`, `IORING_OP_ACCEPT`, multishot `IORING_RECV_MULTISHOT`, and provided buffer rings) closes this architectural gap natively because it is a true kernel Proactor, while `MSG_ZEROCOPY` and `sendfile()` cover NT's `TransmitPackets` zero-copy path.
- **KiraOS Reality Check**: Rather than building a userspace TCP/IP stack for Win32 games, Team 3 should keep Wine/Proton on native Linux kernel sockets and focus on kernel socket tuning (`SO_RCVBUF`/`SO_SNDBUF`, `TCP_NODELAY`, `SO_BUSY_POLL` for competitive multiplayer) alongside `ntsync` so overlapped Winsock calls avoid `wineserver` contention.

---

### Q4: How strong is the loopback HTTP telemetry bridge in `src/kira_ctl_main.c` against CSRF, DNS rebinding, and Slowloris attacks?

**Answer:**
Loopback HTTP bridges (`127.0.0.1`) are high-value local privilege-escalation targets because any untrusted browser tab can issue cross-origin `POST` requests or DNS-rebind an attacker domain to `127.0.0.1`. Inspecting `src/kira_ctl_main.c` reveals strong L7 hardening for `v0.1.0-alpha`, alongside one clear L4/concurrency weakness:

- **What `kira_ctl_main.c` already defends well**:
  - **Strict Loopback Binding & DNS-Rebinding Defense**: Binds strictly to `127.0.0.1:<port>` (`SOCK_CLOEXEC`) and validates `Host` against exact loopback host + expected port (`http_validate_host_header`), rejecting rebinding domains (`evil.com -> 127.0.0.1`).
  - **CSRF & Request-Smuggling Guards**: `http_validate_post_headers()` rejects duplicate or non-loopback `Origin` (`403`), `Sec-Fetch-Site: cross-site` (`403`), non-loopback `Referer` (`403`), any `Transfer-Encoding` header (`400`), malformed/duplicate `Content-Length`, embedded NUL bytes (`400`), oversized headers (`> 4096 B` -> `431`), and oversized bodies (`> 1024 B` -> `413`).
- **Honest Gap — Slowloris & Head-of-Line Stalling**:
  - `cmd_serve_http()` runs a **single-threaded blocking `accept4()` loop** (`listen(srv_fd, 16)`) with per-socket `SO_RCVTIMEO = 2s` / `SO_SNDTIMEO = 2s`. Because `SO_RCVTIMEO` resets on *every* `recv()` chunk, a local malicious client sending 1 byte every 1.5 seconds can stall the entire telemetry bridge for minutes (up to 4096 bytes) without ever tripping `SO_RCVTIMEO`.
  - **Fix**: Enforce a **total wall-clock request deadline** (`CLOCK_MONOTONIC`, e.g., 2s total from `accept4()`) inside `handle_http_client()`, migrate `cmd_serve_http()` onto `kira_evloop.c` (`epoll` non-blocking sockets with a bounded concurrent client cap), and require a per-boot bearer token (or Unix domain socket `SO_PEERCRED` peer-UID check) on all mutating `POST` routes.

---

### Q5: What does Landlock ABI v4 TCP sandboxing in `src/kira_run.c` enforce today, and where must `CLONE_NEWNET` / cgroupv2 `nftables` take over?

**Answer:**
In `src/kira_run.c`, `kira_landlock_enforce()` queries `LANDLOCK_CREATE_RULESET_VERSION` at runtime and, when `abi >= 4` and `--profile network` is selected, attaches `LANDLOCK_RULE_NET_PORT` rules permitting TCP `connect` only to ports **80, 443, and 53**, while keeping `--profile strict` and `--profile gaming` at ABI v3. This is a clean, unprivileged, zero-root foundation—but Landlock ABI v4 has three hard kernel-level limits that must be stated honestly:

1. **TCP-Only Coverage**: Landlock v4 (`LANDLOCK_ACCESS_NET_BIND_TCP` / `CONNECT_TCP`) does **not** restrict **UDP** (leaving QUIC/443, DNS/53, and arbitrary UDP exfiltration untouched by Landlock alone), nor ICMP or raw sockets.
2. **Port-Only, Not Destination-IP**: Allowing TCP port 443 permits connecting to *any* IP on port 443—including RFC 1918 LAN devices, cloud metadata endpoints, or local `127.0.0.1` services if bound on an allowed port.
3. **No Air-Gap Guarantee on ABI < 4**: `kira_landlock_enforce()` gracefully returns `0` when the host kernel returns `ENOSYS`/`EOPNOTSUPP`, and `--profile strict` does not yet isolate the child inside an empty network namespace (`CLONE_NEWNET`).

True per-app egress sandboxing on Linux requires **three complementary layers**:
- Unprivileged `CLONE_NEWUSER | CLONE_NEWNET` (with no external veth) for `--profile strict` air-gapping.
- Landlock v4 TCP rules for fast unprivileged port confinement.
- **Per-app cgroupv2 scopes + kernel `nftables` (`socket cgroupv2`)** or `BPF_PROG_TYPE_CGROUP_SKB` to enforce destination-IP deny-lists, loopback isolation, and UDP/QUIC egress rules.

---

### Q6: Why should WireGuard (`Noise_IKpsk2`) and DNS-over-HTTPS (DoH) be kernel-vs-userland split, and how do KiraOS's current modules align?

**Answer:**
Legacy NT IPsec (`net/tcpip/driver/ipsec` + `net/ipsec/spd`) suffered from massive IKEv1/IKEv2 negotiation complexity, stateful SA sprawl, and brittle kernel/userland policy sync. WireGuard replaced that with a minimal **Cryptokey Routing** table, silent-drop DoS resistance against unauthenticated packets, seamless endpoint roaming, and a 1-RTT **`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`** handshake inside the Linux kernel (`wireguard.ko`), achieving near-line-rate throughput because encrypted packets never cross the kernel/user boundary.

DNS-over-HTTPS (RFC 8484), by contrast, belongs in a **sandboxed userland local stub resolver** (`kira-dnsd`) because HTTP/2+3 framing, TLS certificate validation, and DNS compression parsing are complex attack surfaces that should never run in Ring 0.

- **KiraOS Reality Check**:
  - `src/kira_wireguard.c` (constant-time `wg_key_equal_ct`, 64-peer/16-CIDR table, 64-packet sliding replay window, 120s rekey / 180s reject timers) and `src/kira_wireguard_noise.c` (BLAKE2s, HKDF, `kira_wgn_memzero`) are clean reference models.
  - `src/kira_dns_doh.c` cleanly encodes RFC 8484 wire messages with pointer-loop defense (`KIRA_DOH_MAX_PTR_JUMPS = 16`) and a 32-entry TTL cache.
  - However, none of the three yet open live network sockets: Team 1 should configure Linux's **in-kernel `wireguard.ko`** via `NETLINK_GENERIC` (`wg` family) rather than running packet crypto in userspace, while pairing `kira_dns_doh.c` with a sandboxed TLS/HTTP stub bound to `127.0.0.53:53` and `nftables` rules preventing silent plaintext UDP/53 downgrade.

---

### Q7: Why do QUIC and HTTP/3 live in userland over UDP while TCP remains in the kernel, and what is the right role for `kira_quic_hdr.c` and `kira_http3_qpack.c`?

**Answer:**
TCP ossified in middleboxes and OS kernels over four decades: adding new TCP options or eliminating head-of-line blocking across multiplexed streams required synchronized kernel upgrades on both endpoints. **QUIC (RFC 9000)** solves this by encrypting transport headers and stream frames inside **TLS 1.3 over UDP**, enabling rapid userland iteration, independent per-stream loss recovery, and **Connection ID (CID) migration** across Wi-Fi/cellular handoffs without dropping active sessions.

Linux accelerates userland QUIC without moving QUIC into the kernel via **UDP GSO (`UDP_SEGMENT`)**, **UDP GRO (`UDP_GRO`)**, `recvmmsg`/`sendmmsg`, and **`io_uring`** batching—cutting per-packet syscall overhead by an order of magnitude.
- **KiraOS Reality Check**: `src/kira_quic_hdr.c` (varint, long/short headers, CIDs, frame-type validation) and `src/kira_http3_qpack.c` (complete 99-entry RFC 9204 static table and prefix-integer codec) are compact, deterministic **wire codecs**. KiraOS should **not** hand-roll a full production TLS 1.3 + QUIC transport stack from scratch; instead, use these codecs for lightweight OS telemetry/inspection and delegate production HTTP/3 transport to audited libraries (`ngtcp2`/`nghttp3` or `quiche`) over kernel UDP GSO/GRO.

---

### Q8: What are the real-world trade-offs of BBR (`kira_bbr_cc.c`) and MPTCP (`kira_mptcp_sched.c`) on handheld vs desktop KiraOS devices?

**Answer:**
Congestion control and multipath scheduling behave very differently across KiraOS's two target form factors:

| Dimension | Handheld / Mobile (Wi-Fi + 5G/LTE, Battery) | Desktop / Gaming Rig (Wired GbE/2.5GbE, AC Power) |
|---|---|---|
| **BBR (`kira_bbr_cc.c`)** | Excels over lossy wireless links where CUBIC misinterprets RF packet loss as congestion; `PROBE_BW` pacing keeps bufferbloat low. **Trade-off**: BBRv1's `1.25x` probe and `2.0x` cwnd gain can over-share against CUBIC flows and wake cellular radios during `PROBE_RTT` (BBRv3 improves fairness/ECN). | Strong for high-BDP WAN downloads and cloud streaming when Linux's **`fq` pacing qdisc** is active. On ultra-low-latency LAN/gaming flows, BBR's periodic `PROBE_RTT` (200 ms cwnd drop to 4 MSS) can introduce brief frame-pacing jitter if applied blindly. |
| **MPTCP (`kira_mptcp_sched.c`)** | High value for seamless Wi-Fi <-> cellular handoff; `KIRA_MPTCP_PREFER_UNMETERED` protects metered cellular data while `REDUNDANT` hurts radio battery life. 3-timeout failover (`50 ms` init SRTT) prevents dead-Wi-Fi blackholes. | Limited benefit on single-NIC desktops; `MINRTT` across asymmetric NICs (e.g., 2.5GbE + Wi-Fi) can cause out-of-order receive-buffer bloat unless RTT ratios are bounded, and `MP_JOIN` can be stripped by strict NATs. |

- **KiraOS Reality Check**: Both `src/kira_bbr_cc.c` and `src/kira_mptcp_sched.c` are currently pure C11 algorithmic models. On real Linux hardware, KiraOS should configure the kernel's native **`tcp_bbr`** + **`sch_fq`** (`net.ipv4.tcp_congestion_control=bbr`, `net.core.default_qdisc=fq`) and kernel **MPTCPv1** (`IPPROTO_MPTCP` + `net.mptcp.enabled=1`, managed via `NETLINK_GENERIC` `mptcp_pm` with metered-interface flags) rather than re-implementing TCP in userland.

---

## 3. Actionable Clean-Room Takeaways for KiraOS `v0.1.0-alpha`

Without building a userspace TCP/IP stack or writing brittle out-of-tree kernel filter drivers, Teams 1 and 3 can close the real `v0.1.0-alpha` networking gaps using native Linux kernel mechanisms:

| Priority | Owner | Target KiraOS Files | Concrete Linux-Native Action (Zero Userspace TCP/IP Stack) |
|---|---|---|---|
| **P0** | **Team 1** | `src/kira_ctl_main.c`, `src/kira_evloop.c` | Enforce a `CLOCK_MONOTONIC` 2s total request deadline inside `handle_http_client()` to defeat Slowloris; migrate `cmd_serve_http()` onto `kira_evloop.c` (`epoll`, max 16 clients) and require a per-boot bearer token or Unix socket `SO_PEERCRED` check on mutating `POST` routes. |
| **P0** | **Team 1** | `src/kira_run.c` | Isolate `--profile strict` children inside `unshare(CLONE_NEWUSER \| CLONE_NEWNET)` (empty netns, `lo` down) so air-gapping never depends on Landlock v4 availability; pair `--profile network` with per-app cgroupv2 scopes so kernel `nftables` (`socket cgroupv2`) blocks RFC 1918/loopback IPs and unauthorized UDP/QUIC egress. |
| **P1** | **Team 1** | `src/kira_netlink.c`, `src/kira_nftables.c`, `src/kira_wireguard.c` | Extend `kira_netlink.c` beyond `NETLINK_ROUTE` to **`NETLINK_NETFILTER`** (atomic `nf_tables` batch commits from `kira_nftables.c`) and **`NETLINK_GENERIC`** (configuring in-kernel `wireguard.ko` peers/AllowedIPs from `kira_wireguard.c` while keeping data-plane crypto in the kernel). |
| **P1** | **Team 1** | `src/kira_dns_doh.c` | Wrap `kira_dns_doh.c`'s wire codec and 32-entry cache in a sandboxed `kira-dnsd` local stub on `127.0.0.53:53` backed by an audited TLS/HTTP2-3 client, paired with `nftables` egress rules blocking stray plaintext port 53 traffic. |
| **P2** | **Team 3** | `src/kira_bbr_cc.c`, `src/kira_mptcp_sched.c`, `src/kira_wine.c` | Drive form-factor kernel profiles via `sysctl` + `mptcp_pm` netlink (`sch_fq` + `tcp_bbr` + `PREFER_UNMETERED` on handheld; `TCP_NODELAY` + `SO_BUSY_POLL` for desktop gaming), keeping Wine/Proton Winsock2 translation on native kernel sockets + `io_uring`/`ntsync`. |

### Architectural Non-Goals (Guardrails for `v0.1.0-alpha` -> `v0.2.0`)
- **No Userspace TCP/IP Stack**: Never promote `kira_bbr_cc.c` or `kira_mptcp_sched.c` into a custom userland TCP stack; Linux's kernel TCP/MPTCP + `sch_fq` already provide hardware offloads, TSO/GSO, and security-audited state machines.
- **No Out-of-Tree Packet-Filter Kernel Modules**: Never replicate NDIS IM or TDI filter drivers; all packet policy belongs in kernel `nftables` and verifier-checked eBPF.
- **No In-Process Socket-Hook DLLs**: Never inject Winsock2-LSP-style shared libraries (`LD_PRELOAD`) into apps for firewalling or DNS enforcement; enforce policy at the kernel boundary (`netns`, Landlock v4, cgroupv2 `nftables`).
- **No Custom Production TLS/Crypto Data Plane**: Keep `kira_wireguard_noise.c`, `kira_quic_hdr.c`, and `kira_http3_qpack.c` strictly as deterministic unit-testable codecs/control models while delegating live encryption to `wireguard.ko` and audited TLS 1.3 libraries.
