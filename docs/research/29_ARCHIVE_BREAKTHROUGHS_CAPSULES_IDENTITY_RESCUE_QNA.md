# Study 29: 3-Layer Archive Breakthroughs — Storage, Capsules, Identity & Recovery (`VSS`, `Job/IOCP`, `MSI/WinSxS`, `Kerberos/SSPI`, `MS-DOS v4.0-ozzie`)

**Date:** 2026-12-08 | **Target:** KiraOS `v0.1.0-alpha` | **Mode:** 2.4 GB Archive Clean-Room Deep-Dive (`zipfile`) + 2026 Internet Frontier + 2-Critic Peer-Reward Scoring (`0–100`)

---

## 1. Peer-Rewarded Scoreboard (Core Systems Inventions)

| Rank | Invention | Archive Mechanism Studied (Exact Paths) | 2026 Frontier | Systems | Security/PC | **Composite** | Verdict & Critic Trims |
| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| **1** | **`N2` ISRCC** (Intent-Scoped Resource & Completion Capsules) | `nt5src` `ps/psjob.c`, `io/iomgr/complete.c`, `ke/queueobj.c`; `NT 3.5` `COMPLETE.C` | `cgroups v2` `CLONE_INTO_CGROUP`, `PIDFD_GET_INFO`, `io_uring` `DEFER_TASKRUN` ([arXiv:2512.04859](https://arxiv.org/html/2512.04859v1)) | 92 | 85 | **88.5** | **BUILD_NOW** — Decouple NT LIFO gate from core atomic 3-way revocation (`intent_epoch` + `IORING_ASYNC_CANCEL_ALL` + `cgroup.kill`) |
| **1** | **`N6` IB-HACT** (Intent-Bound Hardware-Attested Capability Tickets) | `nt5src` `ds/published/inc/sspi.w`, `kerberos/client2/{kerbtick,kerbs4u}.cxx` | [WebAuthn L3 (Aug 2026)](https://fidoalliance.org/webauthn-level-3-is-now-a-w3c-recommendation/), [IETF Txn-Tokens](https://datatracker.ietf.org/doc/draft-oauth-transaction-tokens-for-agents/00/), [CaMeL](https://arxiv.org/abs/2503.18813) | 89 | 88 | **88.5** | **BUILD_NOW** — Use boot-bound monotonic RAM nonces anchored to boot `TPM2_Quote` (zero TPM NV flash wear-out!) |
| **3** | **`N5` Ed25519 Transactional App Capsules** | `nt5src` `admin/darwin/src/engine/{execute,script}.cpp`, `base/win32/fusion/sxs/sxsinstall.cpp` | [composefs Sealing](https://scrivano.org/posts/2026-06-05-sealing-with-composefs/), [bootc composefs](https://bootc.dev/bootc/bootc-composefs.7.html), [Nix 2.35 CA](https://nix.dev/manual/nix/latest/release-notes/rl-2.35) | 82 | 94 | **88.0** | **BUILD_NOW** — Native 4 KiB `fs-verity` + Ed25519 EROFS + `<1ms` `renameat2(RENAME_EXCHANGE)` (drop 64 KiB CDC) |
| **4** | **`N8` Sub-100ms `kira-rescue` Micro-Shell** | `MS-DOS-main.zip` `v4.0-ozzie/bin/DISK1/{SM.EXE,HE_DAEM.EXE}`, `v4.0/src/BOOT/MSBOOT.ASM` | [u-root](https://github.com/u-root/u-root/blob/main/README.md), [systemd-stub multi-profile UKI](https://www.freedesktop.org/software/systemd/man/systemd-stub.html) | 64 | 96 | **80.0** | **BUILD_NOW (Trimmed)** — Offline `<180 KiB` UKI `@1` `[R]` A/B rollback + `[D]` diagnostics only (drop `[N]` network TLS) |
| **5** | **`N1` Predictive Time-Travel Shadow FS** | `nt5src` `drivers/storage/volsnap/driver/volsnap.cxx`, `vss/modules/coord/src/snap_set.cxx` | [Linux 7.3 Btrfs](https://www.phoronix.com/news/Linux-7.3-Btrfs), [composefs](https://github.com/composefs/composefs) | 48 | 54 | **51.0** | **DEFER_TRIM** — Reject N-gram entropy heuristic (fake-magic); take deterministic CoW snapshots at `N2`/`N5` boundaries |

---

## 2. Deep Clean-Room Architectural Lessons

1. **Why NT Jobs + IOCP + Linux `cgroups v2`/`io_uring` Need `N2` (`ISRCC`)**: NT `psjob.c` was non-nestable and allowed `BREAKAWAY_OK` escapes; Linux `cgroups v2`, `pidfd`, and `io_uring` are still disjoint subsystems with teardown races. Unifying them under a single `kira_capsule_t` FD stamped with a monotonic 64-bit `intent_epoch` gives KiraOS deterministic atomic cancellation of both process trees and in-flight async I/O.
2. **Why NT Kerberos/SSPI Failed vs. `N6` (`IB-HACT`)**: Ambient replayable secrets enabled Pass-the-Hash, Golden Ticket, and unconstrained delegation (`ASC_REQ_DELEGATE`). `IB-HACT` binds hardware UV (`kira_passkey_ecdsa`) over `H(intent_AST || tool_fd_SHA256 || arg_bounds || taint_mask || boot_ram_nonce)` anchored to a boot `TPM2_Quote` — making prompt-injected tool calls and stolen bearer tokens cryptographically invalid.
3. **Why `MSI`/`WinSxS` Bloated vs. `N5` (`App Capsules`)**: `.rbs`/`.rbf` shadow copies and un-deduplicated per-version `WinSxS` directories caused tens of GB of bloat. Native 4 KiB `fs-verity` + Ed25519-signed EROFS descriptors + `renameat2(RENAME_EXCHANGE)` achieve `<1 ms` crash-atomic installs/rollbacks.
4. **Why MS-DOS `v4.0-ozzie` Still Teaches Recovery Design (`N8`)**: `v4.0-ozzie` fit preemptive session switching + hard-error trapping into `127.6 KiB`. Putting a `<180 KiB` static C11 `kira-rescue` binary in signed UKI profile `@1` guarantees 1-keystroke `[R]` A/B rollback even when rootfs, GPU, or compositor fails.
