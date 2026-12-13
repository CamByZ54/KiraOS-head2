# RFC-W13: Clean-Room Graphics, Boot/TPM2/ACPI & Networking Blueprint (`v0.1.0-alpha`)

- **Status:** Proposed for Team 1–3 Wave 13 (`v0.1.0-alpha`, zero version jump)
- **Source Studies Audited:** Research Wave 3 (`07_WIN32_GDI_GRAPHICS_VS_WAYLAND_PROTON_QNA.md`, `08_BOOTLOADER_HAL_ACPI_VS_UEFI_INITRAMFS_QNA.md`, `09_NETWORKING_NDIS_TDI_VS_NETLINK_NFTABLES_QUIC_QNA.md`)
- **Live Codebase Audited:** `src/kira_compositor.c`, `src/kira_drm.c`, `src/kira_drm_atomic.c`, `src/kira_wayland_dmabuf.c`, `src/kira_wayland_frac.c`, `src/kira_vk_sync2.c`, `src/kira_dxvk.c`, `src/kira_efi_gpt_boot.c`, `src/kira_initramfs.c`, `src/kira_secboot_pe.c`, `src/kira_tpm2.c`, `src/kira_acpi.c`, `scripts/kira-build-iso.sh`, `scripts/kira-initramfs-stage.sh`, `src/kira_netlink.c`, `src/kira_nftables.c`, `src/kira_wireguard.c`, `src/kira_dns_doh.c`, `src/kira_quic_hdr.c`, `src/kira_ctl_main.c`, `src/kira_run.c`
- **Clean-Room Guarantee:** 100% Linux-native C11/Bash engineering. Zero proprietary code, no Ring-0 windowing (`win32k`), no custom kernel HAL, and no userspace TCP/IP stack.

---

## 1. Executive Summary & High-Severity Live Bugs Caught

Cross-checking Research Wave 3 (`07`–`09`) against the live `v0.1.0-alpha` tree confirmed that KiraOS already has strong pure-C11 protocol codecs (`kira_drm_atomic`, `kira_wayland_dmabuf`, `kira_wayland_frac`, `kira_vk_sync2`, `kira_efi_gpt_boot`, `kira_secboot_pe`, `kira_tpm2`, `kira_netlink`, `kira_nftables`, `kira_wireguard`, `kira_dns_doh`, `kira_quic_hdr`) plus live Wave 11/12 Slowloris `408` and 4-profile Landlock/Seccomp hardening — while uncovering **8 concrete live bugs & architectural gaps**:

1. **Initramfs `/init` & `/newroot` Self-Contradiction (`scripts/kira-initramfs-stage.sh:22–31, 385–390, 530–562, 901` vs `src/kira_initramfs.c:440–463`):** `stage_initramfs()` creates `/init` as an absolute symlink (`-> /system/bin/kira-init`) and `verify_initramfs_archive()` requires `S_ISLNK`, whereas `verify_stage_dir()` and `kira_initrd_audit()` reject symlinks and require `S_ISREG` `0755` + `/newroot`. Also, both `cpio+gzip` and Python packers are non-deterministic (live mtimes, unsorted paths, no `gzip -9n`).
2. **Incomplete ISO `SHA256SUMS` (`scripts/kira-build-iso.sh:363–380`):** Hashes only `system/bin/*` and `etc/os-release`, omitting `system/shell/*`, `boot/grub/grub.cfg`, and `boot/loader/entries/kiraos.conf`.
3. **DoH CRLF Injection & WireGuard/Netlink Validation Bugs (`src/kira_dns_doh.c:171–227, 377–413`, `src/kira_wireguard.c:53–109`, `src/kira_netlink.c:488`, `src/kira_quic_hdr.c:565–570`):** `kira_doh_build_get_path()`/`encode_name()` do not reject CRLF/whitespace/control octets; `kira_wg_add_peer()` accepts all-zero 32-byte pubkeys and `port == 0` endpoints; `kira_nl_probe_host_links()` omits `SOCK_CLOEXEC`; `kira_quic_frame_allowed_in_pkt()` allows application `CONNECTION_CLOSE` (`0x1D`) in non-1-RTT packets.
4. **Silent Landlock ABI < 4 Downgrade & Gaming Metadata Drift (`src/kira_run.c:392–393, 1250–1252`):** Under `--require-landlock`, ABI v1–v3 (`abi < 4`) silently leaves `handled_access_net = 0` for `network`/`pwa` profiles; `sec_profile_network_cap()` claims gaming network is `"disabled"` while outbound `socket()`/`connect()` remain allowed.
5. **Single-Buffered Legacy Compositor (`src/kira_compositor.c:622–632`, `src/kira_drm.c:176–222`):** Uses single linear dumb buffer + `usleep(16000)` CPU repaint; `kira_drm_atomic.c` lacks kernel ioctls, `uint64_t modifier`, `IN_FENCE_FD`/`OUT_FENCE_PTR`, `VRR_ENABLED`, and `PAGE_FLIP_ASYNC`.
6. **Memory-Only DXVK Cache & Missing Modern Keys (`src/kira_dxvk.c:250–327, 495–534`):** No file-backed `.dxvk-cache` pre-flight quarantine; `dxvk.conf` parser omits `dxvk.enableGraphicsPipelineLibrary`, `dxgi.tearFree`, and `dxgi.enableHDR`.
7. **Software-Only TPM2 & Legacy-Only ACPI (`src/kira_tpm2.c`, `src/kira_acpi.c:328–483`):** No `/dev/tpmrm0` transport or `TCG_PCR_EVENT`/`TCG_PCR_EVENT2` binary event-log parser; no `/sys/power/mem_sleep` (`s2idle`/`deep`) or `suspend_stats` telemetry; `kira_acpi_refresh()` fails on lidless hosts missing `/proc/acpi/button/lid`.
8. **HTTP Control-Bridge Concurrency & Local Caller Auth (`src/kira_ctl_main.c:2302–2421, 2708–2731`):** Single-threaded blocking `accept4()` loop (HoL stalls up to 2s) and no per-boot `X-Kira-Token` for local non-browser `POST` mutations.

---

## 2. Over-Engineering Guardrails (`07`–`09`)

- **Graphics (`07`):** Never put windowing, GDI, or Direct3D in Ring 0 (`win32k` clone); never clone X11 or route fullscreen Proton frames through Chromium (`kira-shell`); never reimplement a Vulkan ICD.
- **Boot/HAL (`08`):** Never write a custom kernel HAL (`hal.dll`), BIOS real-mode bootloader, or bespoke ASN.1/X.509/PKCS#7 crypto parser inside `kira_secboot_pe.c` (delegate PKCS#7/X.509 to audited TLS libs or UEFI firmware Secure Boot).
- **Networking (`09`):** Never build a userspace TCP/IP stack, out-of-tree NDIS-style packet filter module, `LD_PRELOAD` Winsock-LSP socket hook, or custom production TLS/VPN data plane (delegate to kernel `nftables` + `wireguard.ko`).

---

## 3. Team-by-Team RFC-W13 Engineering Proposals

### Team 1 — Network Validation, Kernel Bridges (`tpmrm0`, ACPI S0ix, Netlink `nf_tables`) & Auth Bridge

#### T1-W13-A: Immediate Security/Validation Fixes (`kira_netlink.c`, `kira_wireguard.c`, `kira_dns_doh.c`, `kira_quic_hdr.c`)
- Add `SOCK_CLOEXEC` to `kira_nl_probe_host_links()` (`src/kira_netlink.c:488`).
- Reject all-zero 32-byte pubkeys and `(endpoint_ipv4 != 0 && endpoint_port == 0)` in `kira_wg_add_peer()`/`kira_wg_set_endpoint()`.
- Reject CRLF/whitespace/control octets (`<= 0x20 || >= 0x7F`) in `kira_doh_build_get_path()` and `kira_doh_encode_name()`.
- Reject application `CONNECTION_CLOSE` (`0x1D`) in non-1-RTT packets in `kira_quic_hdr.c`.
- **Verification:** New unit tests in `test_wireguard.c`, `test_dns_doh.c`, `test_quic_hdr.c`, `test_netlink.c` pass under `-Wall -Wextra -Werror`.

#### T1-W13-B: Live `/dev/tpmrm0` + TCG Event-Log Parser & ACPI S0ix/`mem_sleep` Telemetry
- **Target files:** `include/kira_tpm2.h`, `src/kira_tpm2.c`, `include/kira_acpi.h`, `src/kira_acpi.c`, `tests/test_tpm2.c`, `tests/test_acpi.c`
- **C11 APIs:**
  ```c
  /* include/kira_tpm2.h */
  typedef struct { int fd; uint32_t timeout_ms; } kira_tpm2_dev_t;
  int  kira_tpm2_dev_open(kira_tpm2_dev_t *dev, const char *path); /* default "/dev/tpmrm0" */
  int  kira_tpm2_dev_transceive(kira_tpm2_dev_t *dev, const uint8_t *cmd, size_t cmd_len,
                                uint8_t *resp, size_t resp_cap, size_t *resp_len);
  void kira_tpm2_dev_close(kira_tpm2_dev_t *dev);
  int  kira_tpm2_parse_tcg_eventlog(const uint8_t *blob, size_t blob_len,
                                    kira_tpm2_event_t *out_events, size_t max_events, size_t *out_count);

  /* include/kira_acpi.h */
  typedef enum { KIRA_ACPI_MEM_SLEEP_UNKNOWN = 0, KIRA_ACPI_MEM_SLEEP_S2IDLE = 1,
                 KIRA_ACPI_MEM_SLEEP_SHALLOW = 2, KIRA_ACPI_MEM_SLEEP_DEEP = 3 } kira_acpi_mem_sleep_t;
  typedef struct {
      uint32_t supported_mask;
      kira_acpi_mem_sleep_t active;
      uint64_t suspend_success_count;
      uint64_t suspend_fail_count;
  } kira_acpi_s0ix_telemetry_t;
  int kira_acpi_parse_mem_sleep_str(const char *text, uint32_t *out_mask, kira_acpi_mem_sleep_t *out_active);
  int kira_acpi_read_s0ix_telemetry(const char *sys_power_dir, kira_acpi_s0ix_telemetry_t *out_tel);
  ```
- **Scope:** Also fix `kira_acpi_refresh()` to degrade lid to `KIRA_ACPI_LID_UNKNOWN` on lidless systems instead of failing `/sys/power/state` discovery.
- **Verification:** Synthetic `TCG_PCR_EVENT`/`TCG_PCR_EVENT2` fixture -> `kira_tpm2_replay_eventlog()` PASS + 1-byte tamper detection; mocked sysfs `mem_sleep` + lidless host test PASS.

#### T1-W13-C: `NETLINK_NETFILTER` Batch Serializer & `kira-ctl` Per-Boot Token + `kira_evloop`
- **Target files:** `include/kira_netlink.h`, `src/kira_netlink.c`, `include/kira_nftables.h`, `src/kira_nftables.c`, `src/kira_ctl_main.c`
- **C11 APIs:** `kira_nft_serialize_nl_batch()`, `kira_nl_nft_commit()`, `kira_nl_genl_resolve_family()`, and `kira_http_verify_token_ct()` (`--auth-token-file` -> `X-Kira-Token` constant-time check on mutating `POST` routes + 16-slot `kira_evloop` non-blocking HTTP loop).
- **Verification:** `POST /api/service/reset-restarts` without valid `X-Kira-Token` returns `401 Unauthorized`; stalled 1.5s client does not delay concurrent `GET /api/health` (`< 50 ms`).

---

### Team 3 — Deterministic Initramfs/ISO, DXVK Pre-Flight Quarantine & Landlock v4 / `CLONE_NEWNET` Honesty

#### T3-W13-A: Unify `/init` + `/newroot` Contract & Reproducible `SOURCE_DATE_EPOCH` Packing
- **Target files:** `scripts/kira-initramfs-stage.sh`, `scripts/kira-build-iso.sh`, `src/kira_initramfs.c`
- **Scope:**
  - Add `"newroot"` to `INITRAMFS_DIRS` (`kira-initramfs-stage.sh:22–31`), `/run` + `roothash=` parsing + default `"/system/bin/kira-init"` in `src/kira_initramfs.c`.
  - Unify `/init` as regular `0755` executable across `stage_initramfs()`, `verify_stage_dir()`, `verify_initramfs_archive()`, and `kira_initrd_audit()`.
  - Pin `SOURCE_DATE_EPOCH` + `LC_ALL=C sort -z` + `uid=0/gid=0` + `gzip -9n` (and `mtime=0` in Python packer).
  - Expand `etc/kira/SHA256SUMS` in `scripts/kira-build-iso.sh` to cover `boot/grub/grub.cfg`, `boot/loader/entries/kiraos.conf`, and `system/shell/*`.
- **Verification:** Back-to-back `--stage --pack` runs produce identical `sha256sum`; `--stage` -> `--verify-stage --json` -> `--verify` passes end-to-end with `"ok":true,"issues":[]`.

#### T3-W13-B: DXVK Cache Quarantine, `drm_syncobj` Validation & Landlock ABI v4 Strictness
- **Target files:** `include/kira_dxvk.h`, `src/kira_dxvk.c`, `include/kira_vk_sync2.h`, `src/kira_vk_sync2.c`, `src/kira_run.c`
- **C11 APIs:**
  ```c
  kira_dxvk_status_t kira_dxvk_cache_preflight_file(const char *cache_path, bool verify_hashes,
                                                    bool quarantine_on_error, kira_dxvk_preflight_t *out);
  kira_vksync_status_t kira_vksync_drm_point_validate(const kira_vksync_sem_pool_t *pool,
                                                      const kira_vksync_drm_point_t *pt);
  ```
- **Scope:** Add `dxvk.enableGraphicsPipelineLibrary`, `dxgi.tearFree`, `dxgi.enableHDR` to `kira_dxvk.c`; fail closed in `kira_landlock_enforce_ex()` when `require_landlock && rs->handled_net != 0ULL && abi < 4`; reconcile `KIRA_PROFILE_GAMING` network description (`src/kira_run.c:392–393`) with its actual seccomp rules (outbound allowed, inbound `bind`/`listen`/`accept` denied).
- **Verification:** `test_dxvk.c` quarantines 1-byte bit-flipped `.dxvk-cache` to `.corrupt.<ts>`; `test_vk_sync2.c` rejects non-monotonic timeline points; `kira-run --profile network --require-landlock` rejects `abi < 4`.

---

### Team 2 — Atomic KMS Ioctl Backend & Explicit-Sync Plane Bridge

- **Target files:** `include/kira_drm_atomic.h`, `src/kira_drm_atomic.c`, new `include/kira_drm_atomic_ioctl.h` & `src/kira_drm_atomic_ioctl.c`, `src/kira_compositor.c`
- **C11 APIs:** `kira_drma_sync_ext_t` (`in_fence_fd`, `out_fence_fd_ptr`, `vrr_enabled`, `fb_modifier`), `KIRA_DRMA_PAGE_FLIP_ASYNC`, `kira_drma_ioctl_open()`, `kira_drma_ioctl_import_dmabuf()`, `kira_drma_ioctl_commit()`, `kira_drma_ioctl_wait_flip()`.
- **Verification:** `tests/test_drm_atomic_ioctl.c` validates `TEST_ONLY` rollback, `ASYNC`/`VRR`/fence serialization, and `kira_frac_uv_t` -> `16.16` plane rect mapping; `kira-compositor` cleanly falls back to `kira_drm.c` / `/dev/fb0` on non-atomic drivers.
