# RFC: KiraOS Runtime Formal Contracts & Cross-OS Blueprints (2026-12-24)

## Scope & Methodology
Ten parallel read-only architect passes cross-referenced `docs/research/QNA_INDEX.md`, `llm.asm` principles (2 MiB `MADV_HUGEPAGE`, runtime-dispatched AVX2 `INT8xINT8`, 0-float INT8 LSM/syscall anomaly guards), and `truss` principles (`requires`/`ensures`/`terminates`/`effects` contracts plus replayable fuzz/proof chains) against live ISO C11 code across all eight `src/runtime/` subdirectories (`abi/`, `io/`, `vm/`, `gpu/`, `win32/`, `apple/`, `android/`, `core/`).

No artificial `4 MiB` binary or arena caps were found in any scanned directory. All scanned lanes reported **0** stack frames `>= 64 KiB` (`-Wstack-usage=65536` or bounded static inspection).

## Cross-Runtime Readiness Matrix

| Lane | Scope | Contract Gaps | 2 MiB HugePage Gaps | 0-Float / INT8 Gaps | AVX2 Status | Max Stack Frame |
| --- | --- | --- | --- | --- | --- | ---: |
| ABI | `abi/*.c` (2 files) | Comment-only; no fuzz harness | Ready (6 MiB tested) | Clean | 0 hits | `20,768 B` |
| IO | `io/kira_uring_netpipe.c` | Comment-only; compile-time `zcrx` probe | Ready (`2M` + `64K` mTHP) | Clean | 0 hits | `< 8,192 B` |
| VM | `vm/kira_cros_mvm.c` | `proof_{emit,verify}` static-only; legacy prefix | Ready (6 MiB tested) | Clean | 0 hits | `1,712 B` |
| GPU Shaders | `gpu/kira_shader*.c`, `kira_vulkan_pipeline*.c` | Comment-only; limited fuzz | `kira_shader.c` missing | `kira_shader_cache_hit_rate()` returns `double` | 0 hits | `< 16,384 B` |
| GPU Vulkan | `gpu/kira_vk_{mem,sync2,desc}.c` | `desc` lacks proof/selftest | Ready in 3/3 | `desc` missing INT8 guard | 0 hits | `9,120 B` |
| Win32 | `win32/*.c` (8 files) | 3 static PE/hive parsers | `gaming`/`shimdb`/`vdf`; raw `mmap` in `pe`/`reg` | Only `gamemode` calls INT8 LSM guard | 4/8 files live | `< 8,192 B` est. |
| Apple Loader | `apple/` (7 loader files) | 442/442 commented; no fuzz | `mac_bundle` untiered; `trie_bind` missing | `trie_bind`/`mac_bundle` missing; `plist` codec fp | 0/7 files | `< 65,536 B` |
| Apple Metal/iOS | `apple/` (9 Metal/iOS files) | 510/510 commented; proof only in 2/9 | `argbuf_vk`/`mesh_icb`/`scene_fsm` missing | `argbuf_vk`/`mesh_icb`/`scene_fsm`; `uikit` `double` | 0/9 files | `16,816 B` |
| Android | `android/*.c` (16 files) | Helper gaps in IPC/APK/AXML/AAB/DEX/ADB | 7 helper files missing | `kira_binder.c` parcel ABI fp | 0/16 files | `23,344 B` |
| Core | `core/*.c` (36 files) | 2 wiring files; 4 explicit `truss` | 4 unused header includes | `gamepad`/`hud`/`prof` fp code | 0/36 files | `< 8,192 B` est. |

## Priority 1 — Security & Fail-Closed Parser Contracts
1. **Android Keystore seed fail-closed (`src/runtime/android/kira_android_keystore.c`)**: Remove the `CLOCK_MONOTONIC`/`getpid()`/pointer entropy fallback in `aks_provision_seed()` so `getrandom(2)` failure fails closed immediately.
2. **Close uncontracted static parser gaps**: Add `requires`/`ensures`/`terminates`/`effects` blocks to `parse_import_directory` and `parse_delay_import_directory` (`kira_pe.c`), `kira_nt_hive_recover_and_verify` (`kira_reg.c`), the two core wiring files (`kira_t3_run_wiring.c`, `kira_t3_w42_wiring.c`), and Android parser/IPC helpers (`kira_android_binder_rpc.c`, `kira_apk_manifest.c`, `kira_binder.c`, `kira_adb.c`, `kira_apk.c`, `kira_gpu_ioctl.c`, `kira_android_aab.c`, `kira_dex.c`).
3. **Replace raw `mmap()` with guarded HugePage arenas**: Migrate remaining raw `mmap()` sites in `kira_pe.c` and `kira_reg.c` onto `kira_huge_alloc` paired with `mseal`/W^X sealing and dual-sequence `RWF_ATOMIC` WAL recovery.

## Priority 2 — Real OS Upgrades (Beyond Linux-Skin)
1. **Hypervisor & transport wiring**:
   - Wire real `/dev/kvm` ioctl execution and `virtio-gpu` Venus/CrossDomain DMA-BUF fencing (bridged to `kira_vk_sync2`) in `kira_cros_mvm.c`.
   - Replace compile-time `#ifdef IORING_REGISTER_ZCRX_IFQ` probing in `kira_uring_netpipe.c` with a live runtime `io_uring_register` feature probe driving descriptor-backed `ioport`/`csq` completions.
   - Bind Android/Waydroid transport to `/sys/fs/selinux`, `SO_PEERSEC`, `BINDER_WRITE_READ`/`SCM_RIGHTS`, and `clone3` + `execve` + `cgroup.freeze`/`cgroup.kill`.
2. **Mandatory loader & sandbox enforcement**:
   - Promote `kira_abins_validate_open_policy` from selftest-only to a mandatory dynamic-load hook (`O_NOFOLLOW`, `st_mode & 0022 == 0`, constant-time SHA-256 pin check, namespace allow-mask).
   - Unify `PR_SET_MDWE`, `TSYNC` seccomp, and `openat2`/`RESOLVE_BENEATH` across `kira_fast_acl.c`, `kira_seccomp.c`, `kira_run.c`, and `kira_portal_fd.c`.
3. **GPU & Apple parity**:
   - Couple `kira_vk_desc.c` bindless slot epochs with `kira_vk_sync2.c` timeline retirement to eliminate cross-queue UAF.
   - Move `kira_argbuf_vk.c`, `kira_mesh_icb.c`, `kira_shader.c`, `kira_mac_bundle.c`, and `kira_trie_bind.c` onto `KIRA_HUGE_TIER_2M` arenas with 0-float INT8 pressure/anomaly guards.
   - Add integer Q16.16/Q7 replacements for `double` math in `kira_ios_uikit_bridge.c` and `kira_shader_cache_hit_rate()`.

## Priority 3 — Vectorized INT8 Fast Paths & Replayable Fuzz/Proof Infrastructure
1. **Runtime-dispatched AVX2 `INT8xINT8` (with scalar C11 fallback)**: Extend the existing Win32 AVX2 pattern (`kira_dxvk.c`, `kira_pe.c`, `kira_reg.c`, `kira_shimdb.c`) to batch anomaly scoring, hash-bucket probing, CRC32C/SHA-256 verification, and barrier-cost sweeps across `abi/`, `io/`, `vm/`, `gpu/`, `apple/`, `android/`, and `core/`.
2. **Cryptographic proof chains**: Upgrade cross-trust-boundary FNV-1a proof chains (`kira_uring_netpipe.c`, `kira_darwin_abi.c`, `kira_cros_mvm.c`) to keyed/collision-resistant digests (SipHash/SHA-256/BLAKE3), export `kira_mvm_l3_proof_{emit,verify}`, and extend proof-chain emission to `kira_vk_desc.c`, `kira_ios_sandbox.c`, `kira_mach_bridge.c`, `kira_mach_guard.c`, `kira_trie_bind.c`, and `kira_mac_bundle.c`.
3. **Unbounded (`>4 MiB`) replayable fuzz corpora**: Add deterministic seed-replayable harnesses targeting:
   - Binary loaders: `kira_elf_{loader,ldso,dyn,reloc,sym}.c`, `kira_ebpf_elf.c`, `kira_pe.c`, `kira_macho.c`, `kira_dyld4_fixups.c`.
   - Archive/manifest parsers: `kira_ipa.c`, `kira_apk.c`, `kira_apk_manifest.c`, `kira_android_aab.c`, `kira_dex.c`, `kira_oci_image.c`, `kira_flatpak.c`, `kira_vdf.c`, `kira_plist.c`.
   - Shader/IPC/ring/net parsers: `kira_shader_spirv.c`, `kira_vulkan_pipeline.c`, `kira_vk_desc.c`, `kira_uring_netpipe.c`, `kira_abins.c`, `kira_fault_bridge.c`, `kira_dhcp.c`, `kira_vpn.c`, `kira_horizon_dns.c`.
