# Study 116: Wave 48 Cross-OS Live-Internet Deep Research (Part A — macOS & iOS First-Class Priority)

- **Date:** 2026-12-12
- **Target:** KiraOS `v0.1.0-alpha` (Pure ISO C11, 6-binary ELF `<= 4.000 MiB`, `0 B` new `.bss`, `0` new standalone `src/` `.c` files, GCC 15 + `_FORTIFY_SOURCE=3` + `-Wvla`, 4 GB dual-core laptop target)
- **Scope:** 6 First-Class macOS & iOS Subsystems (`N213`–`N218`), zero overlap with Studies 1–115, strictly designed as in-place merges into existing KiraOS host modules.

## Part A Scoreboard (`N213`–`N218`, Mean: **83.67 / 100**)

| ID | Subsystem | Host Merge Target (In-Place) | Score | Verdict |
| :---: | :--- | :--- | :---: | :---: |
| **N213** | `Kira-Launchd-XPC-Activation` | `src/init/kira_svc.c` | **87 / 100** | `BUILD_NOW` |
| **N214** | `Kira-CoreSpotlight-Metadata` | `src/init/kira_fs_inotify.c` + `src/ai/kira_rag_index.c` | **86 / 100** | `BUILD_NOW` |
| **N215** | `Kira-iOS-AppIntents-Shortcuts` | `src/compositor/kira_action_registry.c` | **86 / 100** | `BUILD_NOW` |
| **N218** | `Kira-Metal-VideoToolbox-HWDec` | `src/compositor/kira_media.c` | **84 / 100** | `BUILD_NEXT` |
| **N216** | `Kira-Mac-EndpointSecurity` | `src/init/kira_tcc_audit.c` | **81 / 100** | `BUILD_NEXT` |
| **N217** | `Kira-iOS-StoreKit-ReceiptVerify` | `src/pkg/kira_prov_gate.c` | **78 / 100** | `BUILD_NEXT` |

---

## 1. `N213 Kira-Launchd-XPC-Activation` (R1 — **87/100**, `BUILD_NOW`)

### Live 2025–2026 Verification
- **macOS `launchd` / `SMAppService`:** Helpers register via [SMAppService.register()](https://developer.apple.com/documentation/servicemanagement/smappservice/register()) and remain gated in [`requiresApproval`](https://developer.apple.com/documentation/servicemanagement/smappservice/status-swift.enum/requiresapproval) until user consent in System Settings. On-demand jobs check in via `launch_activate_socket(3)` and opt into idle/memory-pressure reclamation with `EnableTransactions` (`xpc_transaction_begin`/`end`) and `EnablePressuredExit` ([launchd.plist(5)](https://keith.github.io/xcode-man-pages/launchd.plist.5.html), [xpc_transaction_begin(3)](https://leancrew.com/all-this/man/man3/xpc_transaction_begin.html)).
- **Linux `systemd` Socket Activation & `pidfd`:** PID-1 holds listening sockets and hands off consecutive FDs (`3..3+N-1`) via `$LISTEN_FDS`, `$LISTEN_PID`, `$LISTEN_FDNAMES`, and `$LISTEN_PIDFDID` (systemd 259+), setting `FD_CLOEXEC` and unsetting env vars on check-in ([sd_listen_fds(3)](https://man7.org/linux/man-pages/man3/sd_listen_fds.3.html), [systemd.service(5)](https://www.freedesktop.org/software/systemd/man/systemd.service.html), [FD Store](https://systemd.io/FILE_DESCRIPTOR_STORE/)).
- **Real Security Pitfalls:** LaunchAgent drop-ins (`~/Library/LaunchAgents`) remain a primary persistence vector (MITRE T1543.001, [Safeguard Oct 2026](https://safeguard.sh/resources/blog/mitre-attack-t1543-001-launch-agent), [North Pole Security](https://northpole.security/blog/2025-advent-calendar)). On Linux, daemons calling `shutdown(2)` or `unlink(2)` on manager-owned sockets break re-activation ([Practical systemd.socket](https://dev.to/lyraalishaikh/stop-booting-daemons-just-to-listen-practical-systemdsocket-activation-on-linux-2bcc)).

### Adversarial Self-Q&A
1. **Q: How does LaunchAgent/unit-drop persistence (T1543.001) bypass on-demand activation?**
   **A:** Writable user drop-in dirs let unprivileged code plant `RunAtLoad`/`KeepAlive` jobs. **Invariant:** `kira-init` ignores writable drop-ins; activatable services must live in a `root:root 0644` pinned manifest with an explicit `approved` bit (`requiresApproval` parity) and absolute `execve()` path.
2. **Q: How can PID reuse or a compromised child hijack/sabotage an inherited listening socket?**
   **A:** Checking only `$LISTEN_PID` is vulnerable to PID reuse/env inheritance, and `unlink(2)` breaks manager-owned `AF_UNIX` paths. **Invariant:** Export `$LISTEN_PIDFDID` alongside `$LISTEN_PID`, clear `FD_CLOEXEC` solely on fd `3` before `execve()`, require `unsetenv()`, and keep `/run/kira/xpc` `0755 root:root`.
3. **Q: How do we prevent idle-exit vs. incoming-connection request drops?**
   **A:** `kira-init` retains ownership of `listen_fd` (`Accept=no`), removes it from `poll()` while `ACTIVE`, and re-arms it on `STOPPING=1` (`SCM_CREDENTIALS` verified) or `pidfd` exit so in-flight clients stay queued in the kernel `listen()` backlog.

### Clean-Room In-Place Design (`src/init/kira_svc.c`, `~105 LOC`, `0 B` `.bss`)
- Extend caller-owned `kira_svc_t` with `int listen_fd; int pidfd; uint64_t pidfd_id; uint8_t act_state; uint8_t approved;`.
- Add `kira_svc_bind_xpc()` (`AF_UNIX` `SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC` under `/run/kira/xpc/<name>.sock`), `kira_svc_poll_xpc()` (lazy `fork`/`dup2(listen_fd, 3)`/`execve` only on `POLLIN` + `approved == 1`), and `kira_svc_rearm_xpc()` (`pidfd_open` + `waitid(P_PIDFD)`).

---

## 2. `N214 Kira-CoreSpotlight-Metadata` (R2 — **86/100**, `BUILD_NOW`)

### Live 2025–2026 Verification
- **Sploitlight TCC Bypass (CVE-2025-31199):** Unsigned `.mdimporter` bundles ran inside `mdworker` with privileged TCC read access to harvest Downloads, Pictures, and Apple Intelligence caches ([Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)).
- **`mdworker` Heap Bleed (CVE-2026-43774):** Crafted PostScript crossing a 4000-byte line boundary leaked adjacent heap fragments into `kMDItemCreator` until macOS 15.7.8 / 14.8.8 ([Iru](https://www.iru.com/blog/how-a-single-postscript-file-leaks-your-macs-memory), [Apple Support](https://support.apple.com/en-us/128072)).
- **Low-RAM Pressure & Linux `inotify` vs `fanotify`:** `mds_stores` swap storms on constrained devices ([CloudHouse](https://cloudhousetechnologies.com/blog/fix-mac-memory-pressure-high-red-yellow-2026)) contrast with Linux `fanotify` (`CAP_SYS_ADMIN` for `FAN_MARK_FILESYSTEM`, [fanotify_mark(2)](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html)) vs unprivileged `inotify` (`IN_Q_OVERFLOW` bounded watches).

### Adversarial Self-Q&A
1. **Q: How can a symlink tree or `node_modules` wedge `kira_fs_inotify.c`?**
   **A:** Recursive `inotify_add_watch` following symlinks loops infinitely and exhausts `max_user_watches`. **Mitigation:** Strictly `lstat()` + `O_NOFOLLOW`, reject `S_ISLNK`, cap depth `<= 12` and watches `<= 2048`, track `(st_dev, st_ino)` in caller-owned ring, skip `.git`/`node_modules`/`target`/`build`.
2. **Q: How to prevent OOM storms on 4 GB laptops during bulk file drops?**
   **A:** Zero worker forks; cooperative drain capped at 32 events/tick, max 4 KiB stack read per file, and mandatory `/proc/meminfo` `MemAvailable < 512 MiB` pause gate.
3. **Q: How to block Sploitlight-class secret leaks and deleted-file ghosts?**
   **A:** Deny-by-default path filter (`.ssh`, `.gnupg`, `.aws`, `.env`, `*.pem`, `*.key`, `.noindex`), immediate BM25/RAG tombstone eviction on `IN_DELETE`/`IN_MOVED_FROM`, zero third-party importer plugins, and `memset` zeroing of stack scratch buffers between files.

### Clean-Room In-Place Design (`src/init/kira_fs_inotify.c` + `src/ai/kira_rag_index.c`, `~112 LOC`, `0 B` `.bss`)
- `.rodata` UTType-lite extension + 8-byte magic table (`KIRA_UT_TEXT`..`KIRA_UT_BIN`), `kira_fs_path_denied()`, `kira_fs_mem_ok()`, and `kira_rag_evict_inode(ctx, dev, ino)`.

---

## 3. `N215 Kira-iOS-AppIntents-Shortcuts` (R3 — **86/100**, `BUILD_NOW`)

### Live 2025–2026 Verification
- Apple [`AppIntents`](https://developer.apple.com/documentation/appintents) / [`Apple Intelligence and Siri AI`](https://developer.apple.com/documentation/appintents/apple-intelligence-and-siri-ai) binds compile-time action/entity schemas (`@AppIntent(schema:)`) without launching full apps.
- In iOS/macOS 26, [`openAppWhenRun`](https://developer.apple.com/documentation/appintents/appintent/openappwhenrun) is deprecated in favor of [`supportedModes`](https://developer.apple.com/documentation/appintents/appintent/supportedmodes) (`.background`, `.foreground(.immediate/.dynamic/.deferred)`), paired with [`authenticationPolicy`](https://developer.apple.com/documentation/appintents/appintent/authenticationpolicy) and [`requestConfirmation(conditions:actionName:dialog:)`](https://developer.apple.com/documentation/AppIntents/AppIntent/requestConfirmation(conditions:actionName:dialog:)).

### Adversarial Self-Q&A
1. **Q: Can prompt injection hijack `kira-ai` KiraMCP v2 into triggering destructive intents?**
   **A:** Yes if the agent supplies consent flags. **Mitigation:** `kira-compositor` marks all `kira-ai` calls `KIRA_ORIGIN_AGENT` and independently enforces a compositor modal + single-use monotonic nonce for any `KIRA_GATE_DESTRUCTIVE` / `KIRA_GATE_AUTH` action.
2. **Q: Can a rogue app spoof privileged schema domains (e.g., `system.files.delete`)?**
   **A:** Bind every registered action to verified `pid`/`UID`/AppID + `uint32_t schema_hash`, rejecting non-system UID claims on `system.*`.
3. **Q: How to prevent silent `.background` execution abuse?**
   **A:** Enforce explicit `mode_flags` (`KIRA_MODE_BG` vs `FG_IMM`/`FG_DEFERRED`), rate-limit agent background invocations, and render a non-spoofable compositor status pill.

### Clean-Room In-Place Design (`src/compositor/kira_action_registry.c`, `<= 120 LOC`, `0 B` `.bss`)
- Add `mode_flags`, `gate_flags`, `entity_type_id`, and `owner_uid` to existing action entries plus `kira_action_register_typed()`, `kira_action_check_gate()`, and `kira_action_query_by_entity()`.

---

## 4. `N216 Kira-Mac-EndpointSecurity` (R4 — **81/100**, `BUILD_NEXT`)

### Live 2025–2026 Verification
- macOS `EndpointSecurity` (`ES_EVENT_TYPE_AUTH_EXEC`/`AUTH_OPEN`) enforces non-configurable Mach `deadline` watchdogs and sequence-drop tracking ([deadline](https://developer.apple.com/documentation/endpointsecurity/es_message_t/deadline), [seq_num](https://developer.apple.com/documentation/endpointsecurity/es_message_t/seq_num)).
- Linux `fanotify` (`FAN_OPEN_EXEC_PERM`, [fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html)) misses interpreter scripts, had `FAN_PRE_ACCESS` page-fault hooks reverted ([LWN June 2026](https://lwn.net/Articles/1075829/)), fails open on listener crash, and hit overlayfs `getdents()` permission deadlocks ([CVE-2026-139783](https://www.ox.security/ox-radar/cve/CVE-2026-139783/)).

### Adversarial Self-Q&A
1. **Q: How does watching `/` cause self-deadlock on exec/open?**
   **A:** Short-circuit `meta->pid == self_pid` -> `FAN_ALLOW`, pre-open policy before `fanotify_mark()`, never `exec()` or reopen paths inside the loop, and disable `FAN_ONDIR` on overlayfs.
2. **Q: How to stop TOCTOU between auth check and exec?**
   **A:** Validate strictly on `event->fd` via `fstat()` (`st_dev`/`st_ino`) and `pread()`; rely on Landlock (`kira_landlock.c`) as the kernel-enforced fail-closed floor for interpreter scripts.
3. **Q: How to handle deadline-bypass / listener-kill fail-open attacks?**
   **A:** Enforce per-event `CLOCK_MONOTONIC` budget (`15 ms`), emit `ES_DEADLINE_BREACH` audit logs, and keep Landlock active beneath `fanotify`.

### Clean-Room In-Place Design (`src/init/kira_tcc_audit.c`, `<= 120 LOC`, `0 B` `.bss`)
- `.rodata` `k_es_mute_prefixes[]` (`/proc/`, `/sys/`, `/dev/`, `/run/kira/`), stack-owned `kira_es_ctx_t`, `kira_es_init()`, and `kira_es_step()`.

---

## 5. `N217 Kira-iOS-StoreKit-ReceiptVerify` (R5 — **78/100**, `BUILD_NEXT`)

### Live 2025–2026 Verification
- StoreKit 2 uses `ES256` JWS with a 3-cert `x5c` chain verified against bundled Apple Root CAs + leaf/intermediate OIDs (`1.2.840.113635.100.6.11.1` / `.6.2.1`, [RefundHalt](https://refundhalt.com/blog/verify-app-store-server-notifications), [SignedDataVerifier](https://apple.github.io/app-store-server-library-node/classes/SignedDataVerifier.html)). Even online OCSP checks suffered stale-`GOOD` replay in `apple/app-store-server-library-python` ([GHSA-8f6j-263m-g72x](https://github.com/apple/app-store-server-library-python/security/advisories/GHSA-8f6j-263m-g72x)).
- macOS notarization tickets use magic `0x68633873` (`"s8ch"`), v1 header, signer DER chain, and signed `cdhash` array stapled at `Contents/CodeResources` ([Mothers Ruin](https://www.mothersruin.com/software/Archaeology/reverse/tickets.html), [Apple TN3126](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes)).

### Adversarial Self-Q&A
1. **Q: How do `alg:none` and `x5c` spoofing bypass offline verifiers?**
   **A:** Require pinned `alg`, `len(x5c) == 3`, reject `jku`/`jwk`/`x5u`/`crit`, pin root SPKIs in `.rodata`, and verify exact certificate-role OIDs.
2. **Q: How do clock-skew replay attacks defeat offline receipts?**
   **A:** Enforce monotonic `KIRA_MIN_EPOCH` in `.rodata`, reject `signedDate` outside `[KIRA_MIN_EPOCH, now + 300s]`, and verify OCSP `nextUpdate` when online.
3. **Q: How do bundle-ID and CDHash mismatches pass?**
   **A:** Constant-time bind `(pkg_id/bundleId, env == PROD, binary_cdhash)` before granting trust.

### Clean-Room In-Place Design (`src/pkg/kira_prov_gate.c`, `~105 LOC`, `0 B` `.bss`)
- `kira_prov_parse_jws_hdr()`, `kira_prov_verify_stapled_ticket()` (`"s8ch"` v1 + `cdhash` match via `kira_trust_chain.c`), and `kira_prov_check_claims_and_epoch()`.

---

## 6. `N218 Kira-Metal-VideoToolbox-HWDec` (R6 — **84/100**, `BUILD_NEXT`)

### Live 2025–2026 Verification
- Apple [`VideoToolbox`](https://developer.apple.com/documentation/videotoolbox) probes via `VTIsHardwareDecodeSupported` and decodes into `IOSurface`-backed `CVPixelBuffer` mapped zero-copy into `MTLTexture` ([CVMetalTextureCacheCreateTextureFromImage](https://developer.apple.com/documentation/corevideo/cvmetaltexturecachecreatetexturefromimage(_:_:_:_:_:_:_:_:_:))).
- Linux Vulkan Video (`VK_KHR_video_decode_queue`) landed in browsers in late 2026 ([Khronos Vulkan Video](https://www.khronos.org/blog/vulkan-video-acceleration-comes-to-browsers)), but requires explicit NV12/P010 multi-plane DRM modifier negotiation ([GStreamer DMA-BUF](https://gstreamer.freedesktop.org/documentation/additional/design/dmabuf.html)) and clean VA-API/SW fallback on older 4 GB laptop iGPUs ([mpv Vulkan Video FAQ](https://github.com/mpv-player/mpv/discussions/13909)).

### Adversarial Self-Q&A
1. **Q: How can malformed AV1/HEVC bitstreams crash the compositor?**
   **A:** `VK_ERROR_DEVICE_LOST` invalidates GPU state ([Arm VK_EXT_device_fault](https://developer.arm.com/community/arm-community-blogs/b/mobile-graphics-and-gaming-blog/posts/diagnosing-vk-error-device-lost-on-mali-gpus-with-vk-ext-device-fault)). **Mitigation:** Per-session fault counter; after 2 timeouts or `DEVICE_LOST`, latch sticky SW decode + black fallback frame.
2. **Q: Where do `dma-buf` stride/offset overflows break zero-copy import?**
   **A:** 32-bit `offset + stride * plane_h` wraps silently ([Wayland linux-dmabuf-v1](https://wayland.app/protocols/linux-dmabuf-v1)). **Mitigation:** 64-bit overflow-checked math verifying `end <= lseek(fd, 0, SEEK_END)` across Y and UV planes.
3. **Q: What happens in headless CI / `virtio-gpu` VMs?**
   **A:** Probe once at init (`NONE -> VAAPI -> VULKAN_VIDEO`); bind deterministic SW linear-plane fallback with zero retries when no render node/modifier intersection exists.

### Clean-Room In-Place Design (`src/compositor/kira_media.c`, `~110 LOC`, `0 B` `.bss`)
- Caller-owned `struct kira_hwdec_ctx`, `kira_hwdec_probe()`, `kira_hwdec_validate_dmabuf()`, and `kira_hwdec_on_fault()`.
