# KiraOS v0.1.0-alpha — Engineering RFC Wave 32: Universal Multi-Format Apps, Disposable Hybrid Sandbox & Zero-USB Dual-Boot (`RFC-W32`)

- **Target Release:** `v0.1.0-alpha` (strict — zero version bumps, zero 7th daemon)
- **Status:** `READY_FOR_EXECUTION` (Synthesized from Research Wave 30 Studies `81` & `82`, `N93`–`N102`)
- **Source Studies:**
  - **Study 81:** `docs/research/81_ARCHIVE_BREAKTHROUGHS_KIRAON_MULTIABI_BUNDLEINSPECT_GPUICD_QNA.md` (`N94`, `N102`, `N98`, `N93`, `N100`)
  - **Study 82:** `docs/research/82_ARCHIVE_BREAKTHROUGHS_BUSFENCE_CAPLEASE_TXQ_NETRESCUE_PULSE_SCOREBOARD_QNA.md` (Dual-Critic Peer-Reward Scoreboard & Execution Order)
- **Live Post-Wave 31 Baseline (`Checks 1–89`):**
  - **6 pure-C11 binaries:** `4,124,872 B` (`3.934 MiB`) / `4,194,304 B` (`4.000 MiB`) → **`69,432 B` (`67.8 KiB`) headroom**
    - `build/kira-compositor`: `972,336 B` (`949.5 KiB`) — `BIND_NOW` = `0` (Partial RELRO)
    - `build/kira-init`: `879,208 B` (`858.6 KiB`) — `BIND_NOW` = `2` (Full RELRO)
    - `build/kira-run`: `755,976 B` (`738.3 KiB`) — `BIND_NOW` = `0` (Partial RELRO)
    - `build/kira-pkg`: `632,400 B` (`617.6 KiB`) — `BIND_NOW` = `0` (Partial RELRO)
    - `build/kira-ai`: `562,808 B` (`549.6 KiB`) — `BIND_NOW` = `0` (Partial RELRO); `readelf -d` `NEEDED` = `libm.so.6` + `libc.so.6` only
    - `build/kira-ctl`: `322,144 B` (`314.6 KiB`) — `BIND_NOW` = `0` (Partial RELRO)
  - **QA & Security Gate:** `make qa` `413/413 PASS` | `scripts/kira-security-gate.sh` `200/200 PASS` (`Checks 1–89`)
- **Wave 32 Net Footprint Budget (`Checks 90a–90b`):**
  - Phase 1 (`N102` `-ffunction-sections -fdata-sections -Wl,--gc-sections`) reclaims dead-code ELF headroom across all 6 binaries before Phase 2 (`N94` + `N98` + `N100`) adds `~14–22 KiB` net `.text`/`.rodata` inside `build/kira-run` + `build/kira-init` + `build/kira-ctl`.
  - **Hard Ceiling:** Total 6-binary fleet MUST remain **`<= 4,194,304 B` (`4.000 MiB`)**, zero 7th daemon, `ldd build/kira-ai` strictly `libm.so.6` + `libc.so.6` only, strict clean-room C11 (`-std=c11 -O2 -Wall -Wextra -Werror`).

---

## 1. Executive Synthesis & Wave 30 Scoreboard Triage

Wave 32 turns KiraOS `v0.1.0-alpha` into a **Day-1 Universal Multi-Format App OS** backed by **Disposable Hybrid Isolation** (Qubes-grade MicroVM isolation for untrusted foreign installers + fast Disposable Capsules for verified/GPU workloads) and a **Zero-USB, Zero-Repartition Dual-Boot Engine** (`KiraOn`), while first closing the live `5/6` lazy-GOT security gap and reclaiming binary headroom via `N102`.

| Order | ID | Subsystem | Study 82 Score | Verdict | Target Binary / Surface | Est. Static BSS | Est. Net ELF Delta |
| :---: | :---: | :--- | :---: | :--- | :--- | :---: | :---: |
| **1** | **`N102`** | **`Kira-ABIContract`** (128 B ELF Note + Full RELRO 6/6 + `--gc-sections` + Stack/Var Hardening) | **92.0** | `BUILD_NOW` | `Makefile`, all 6 binaries, `kira-init`, SecGate | `0 B` | **Net negative** (reclaims dead code) |
| **2a** | **`N94`** | **`CST-UAD`** (14-Format FD-Pinned Universal App Dispatcher + Hybrid 2-Tier Disposable Isolation) | **93.5** | `BUILD_NOW` | `build/kira-run` (`src/kira_uad.c` + `src/kira_run.c`) | `<= 4,096 B` | `+7–10 KiB` |
| **2b** | **`N98`** | **`Kira-Shot`** (Zero-UserNS Disposable Bundle Inspector `<= 4 MiB` + Polyglot/Traversal Traps) | **91.0** | `BUILD_NOW` | `build/kira-run` (`inspect-bundle`), `shell/server/kira_bridge.mjs` | `<= 2,048 B` | `+4–6 KiB` |
| **2c** | **`N100`** | **`CAP-ICD / MNSV`** (No-Silent-`llvmpipe` GPU ICD Policy + 256-bit Domain-Separated Merkle Shader Vault) | **88.5** | `BUILD_NEXT` (promoted) | `build/kira-run` (`src/kira_vk.c`, `src/kira_shader.c`) | `<= 1,024 B` | `+3–5 KiB` |
| **3** | **`N93`** | **`KiraOn`** (Zero-USB Extent-Pinned `dm-linear` + `dm-verity` Dual-Boot Engine) | **90.5** | `BUILD_NOW` | `scripts/kiraon-install.sh`, `scripts/kira-initramfs-stage.sh`, `kira-ctl` | `0 B` | `+0.8–1.5 KiB` (`kira-ctl` status only) |

### Explicit Wave 32 Deferrals (From Study 82)
To preserve the `4.000 MiB` cap and avoid scope drift, the remaining Wave 30 proposals stay out of Wave 32:
- `N96` `Kira-BusFence` (`84.5`, `BUILD_NEXT`) and `N95` `Kira-CapLease` (`83.5`, `BUILD_NEXT`) → deferred to Wave 33.
- `N97` `KiraTXQ` (`81.5`, `SALVAGE`) → defer `RWF_ATOMIC` + poison-quarantine bitmask salvage into `kira_fs_atomic.c` to Wave 33.
- `N99` `Kira-NetRescue` (`80.0`, `DEFER`) and `N101` `KIRA-PULSE` (`77.0`, `DEFER`) → deferred to Wave 33+ after bare-metal ISO/QEMU verification and `N102` headroom measurements.

---

## 2. Detailed Wave 32 Subsystem Architecture

### 2.1 `N102` — `Kira-ABIContract` (Build-Sealed & Exec-Verified ELF ABI/Footprint Governor)

#### Problem
Live `readelf -d` auditing of the post-Wave 31 binaries confirmed two structural risks:
1. **5/6 Lazy-GOT Exposure:** Only `build/kira-init` links with `-Wl,-z,now` (`BIND_NOW_entries=2`); `kira-run`, `kira-pkg`, `kira-ai`, `kira-compositor`, and `kira-ctl` all have `BIND_NOW_entries=0`, leaving GOT entries lazily writable at runtime.
2. **Missing Compiler Hardening & Shrinking Headroom:** `0/6` binaries currently compile with `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero`, or `-ffunction-sections -fdata-sections -Wl,--gc-sections`, while total fleet size sits at `4,124,872 B` (`67.8 KiB` headroom).

#### Architecture
1. **Fleet-Wide Hardening & Dead-Code Reclamation (`Makefile`):**
   - Add to global `CFLAGS` (for all 6 binaries):
     ```make
     CFLAGS += -ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero
     LDFLAGS_KIRA := -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now
     ```
   - Retain x86_64 Intel CET (`-fcf-protection=full -Wl,-z,ibt,-z,shstk`) and `-std=c11 -O2 -Wall -Wextra -Werror`.
   - Keep `build/kira-ai` dynamic linkage strictly to `-lm` (`libm.so.6` + `libc.so.6` only).
2. **Fixed 128-Byte Read-Only ELF Note (`.note.kira.abicontract`):**
   - Embedded in every one of the 6 binaries via `include/kira_abi_contract.h` using `__attribute__((section(".note.kira.abicontract"), used, aligned(4)))` (read-only `SHF_ALLOC`, zero runtime `.bss`).
   - Standard ELF note header (`namesz = 8` for `"KIRAOS\0\0"`, `descsz = 108`, `type = NT_KIRA_ABICONT = 0x4B495241`) + fixed payload = **exactly 128 bytes total** (`_Static_assert(sizeof(kira_abi_contract_note_t) == 128, "ABIContract must be 128 B")`):

   ```c
   #define NT_KIRA_ABICONT            0x4B495241U /* "KIRA" */
   #define KIRA_ABICONT_MAGIC         0x4B414249U /* "KABI" */
   #define KIRA_ABICONT_VERSION       1U

   /* hardening_bitmask bits */
   #define KIRA_HARDEN_FULL_RELRO     (1U << 0)   /* -Wl,-z,relro -Wl,-z,now */
   #define KIRA_HARDEN_STACK_CLASH    (1U << 1)   /* -fstack-clash-protection */
   #define KIRA_HARDEN_ZERO_AUTOVAR   (1U << 2)   /* -ftrivial-auto-var-init=zero */
   #define KIRA_HARDEN_GC_SECTIONS    (1U << 3)   /* -Wl,--gc-sections */
   #define KIRA_HARDEN_CET_IBT_SHSTK  (1U << 4)   /* x86_64 -fcf-protection=full */
   #define KIRA_HARDEN_NO_EXEC_STACK  (1U << 5)   /* PT_GNU_STACK RW (no X) */

   typedef struct __attribute__((packed, aligned(4))) {
       uint32_t namesz;           /* 8 ("KIRAOS\0\0") */
       uint32_t descsz;           /* 108 */
       uint32_t type;             /* 0x4B495241 */
       char     name[8];          /* "KIRAOS\0\0" */
       /* 108-byte descriptor */
       uint32_t magic;            /* KIRA_ABICONT_MAGIC */
       uint16_t version;          /* 1 */
       uint16_t binary_id;        /* 1=init, 2=run, 3=pkg, 4=ai, 5=compositor, 6=ctl */
       uint32_t hardening_mask;   /* Required KIRA_HARDEN_* bits */
       uint32_t max_text_bytes;   /* Per-binary .text ceiling */
       uint32_t max_bss_bytes;    /* Per-binary .bss ceiling */
       uint32_t max_und_dynsyms;  /* Max undefined dynamic symbols */
       uint32_t reserved0;        /* Must be 0 */
       uint8_t  abi_hash[32];     /* SHA-256 over canonical contract fields */
       uint8_t  pad[48];          /* Zero-filled to exact 128 B total */
   } kira_abi_contract_note_t;
   ```

3. **Coupled Dual-Gate Verification:**
   - **Gate 1 (Build/CI — `Check 90a`):** `scripts/kira-security-gate.sh` inspects all 6 binaries with `readelf -n`, `readelf -d`, `readelf -l`, and `size` to verify `.note.kira.abicontract` presence (exact 128 B), `BIND_NOW` on `6/6` binaries, non-executable `PT_GNU_STACK`, `build/kira-ai` `NEEDED` = `libm.so.6` + `libc.so.6`, and total fleet size `<= 4,194,304 B`.
   - **Gate 2 (Runtime — `kira-init` `execve()` guard):** `kira_abi_contract_verify_fd(int fd, uint16_t expected_binary_id)` validates the ELF note from an already-opened `O_RDONLY | O_CLOEXEC` file descriptor before `kira-init` spawns child daemons, rejecting tampered or unhardened service binaries fail-closed.

---

### 2.2 `N94` — `CST-UAD` (Capability-Sealed Thunking, 14-Format Universal App Dispatcher & Hybrid 2-Tier Disposable Sandbox)

#### Problem
Legacy multi-OS compatibility layers (Windows NTVDM/WOW64, unmanaged `binfmt_misc`, ambient Wine/Waydroid wrappers) suffer from two systemic flaws:
1. **TOCTOU Swap Between Inspection and Launch:** Inspecting a file by path and later passing the same path to a runtime allows an attacker to swap the file between check and execution.
2. **Ambient Privilege Inheritance & Script Execution:** Foreign package formats (`.deb` `postinst`, `.rpm` `%post`, `.pkg` `postinstall`, `.msi` custom actions) routinely execute arbitrary maintainer/installer scripts with ambient host privileges.

#### Architecture
1. **FD-Pinned Single-Pass 14-Format Classifier (`include/kira_uad.h`, `src/kira_uad.c`):**
   - `kira-run` opens the target artifact **once** via `open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)`.
   - Locks identity with `fstat(fd, &st)` (requiring `S_ISREG(st.st_mode)` and rejecting FIFOs/sockets/devices) and computes an incremental SHA-256 digest over bounded header, central-directory, and trailer windows while classifying across **5 OS ecosystems and 14 concrete dispatch formats**:

   | # | Format Enum | Ecosystem | Magic / Structural Signature | Runtime Adapter | Default Isolation Tier |
   | :-: | :--- | :--- | :--- | :--- | :--- |
   | 1 | `KIRA_FMT_LINUX_ELF_KIRA` | Linux | `\x7fELF` (ELF64) or signed `.kira` envelope | Native `fexecve` / `kira-run` | `KIRA_TIER_CAPSULE_DISPOSABLE` |
   | 2 | `KIRA_FMT_LINUX_APPIMAGE` | Linux | ELF64 + `AI\x02` at offset `8` (Type-2 SquashFS) | Unpacked/RO SquashFS capsule | `KIRA_TIER_CAPSULE_DISPOSABLE` |
   | 3 | `KIRA_FMT_LINUX_DEB` | Linux | `!<arch>\n` + `debian-binary` member | Declarative extract (no `postinst`) | `KIRA_TIER_MICROVM_DISPOSABLE` |
   | 4 | `KIRA_FMT_LINUX_RPM` | Linux | `\xed\xab\xee\xdb` (RPM lead + header) | Declarative extract (no `%post`) | `KIRA_TIER_MICROVM_DISPOSABLE` |
   | 5 | `KIRA_FMT_WIN_EXE_PE` | Windows | `MZ` + valid `PE\0\0` (PE32/PE32+) | Wine / Proton + DXVK/VKD3D | `KIRA_TIER_CAPSULE_DISPOSABLE` (verified) / `MICROVM` (untrusted) |
   | 6 | `KIRA_FMT_WIN_MSI` | Windows | OLE2 Compound `\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1` | Sandboxed MSI unpack (no custom actions on host) | `KIRA_TIER_MICROVM_DISPOSABLE` |
   | 7 | `KIRA_FMT_WIN_MSIX` | Windows | ZIP (`PK\x03\x04`) + `AppxManifest.xml` | Declarative MSIX container | `KIRA_TIER_CAPSULE_DISPOSABLE` |
   | 8 | `KIRA_FMT_ANDROID_APK` | Android | ZIP + `AndroidManifest.xml` + `classes*.dex` | Waydroid / Kira ART sandbox | `KIRA_TIER_CAPSULE_DISPOSABLE` |
   | 9 | `KIRA_FMT_ANDROID_AAB` | Android | ZIP + `BundleConfig.pb` + `base/manifest/` | Split-APK builder → Waydroid | `KIRA_TIER_CAPSULE_DISPOSABLE` |
   | 10 | `KIRA_FMT_ANDROID_XAPK` | Android | ZIP + `manifest.json` + embedded `.apk`/`.obb` | Split bundle verifier → Waydroid | `KIRA_TIER_CAPSULE_DISPOSABLE` |
   | 11 | `KIRA_FMT_MACOS_DMG` | macOS | UDIF `koly` 512 B trailer at `EOF-512` | Read-only UDIF unpacker → Darling | `KIRA_TIER_MICROVM_DISPOSABLE` |
   | 12 | `KIRA_FMT_MACOS_PKG` | macOS | `xar!` (`0x78617221`) + `Distribution`/`Payload` | Declarative extract (no `postinstall`) | `KIRA_TIER_MICROVM_DISPOSABLE` |
   | 13 | `KIRA_FMT_MACOS_APP_MACHO` | macOS | Mach-O `0xFEEDFACF`/`0xCFFAEDFE` or Fat `0xCAFEBABE` | Darling + `metal2vulkan` | `KIRA_TIER_CAPSULE_DISPOSABLE` (verified) / `MICROVM` (untrusted) |
   | 14 | `KIRA_FMT_IOS_IPA` | iOS | ZIP + `Payload/*.app/Info.plist` + ARM Mach-O slice | Clean-room `touchHLE` / ARM64 shim | `KIRA_TIER_MICROVM_DISPOSABLE` |

2. **Unified `KiraExecEnvelope v1` & Monotonic Capability Attenuation:**
   - Before `fork()`, `kira-run` constructs an immutable `kira_exec_envelope_t` binding `(pinned_fd, inode, dev, size, sha256, format_id, ecosystem_id, isolation_tier, effective_caps)`.
   - Effective capabilities are monotonically attenuated via intersection only:
     $$\text{Cap}_{\text{eff}} = \text{Cap}_{\text{profile}} \cap \text{Cap}_{\text{format\_ceiling}} \cap \text{Cap}_{\text{manifest}} \cap \text{Cap}_{\text{user\_grant}}$$
   - **Hard Installer-Script Ban:** Foreign maintainer/installer hooks (`.deb` `preinst`/`postinst`, `.rpm` `%pre`/`%post`, `.pkg` `preinstall`/`postinstall`, `.msi` `CustomAction` tables) are **never** executed on the host; packages are unpacked declaratively or isolated inside `KIRA_TIER_MICROVM_DISPOSABLE` with zero host credentials.

3. **Hybrid 2-Tier Disposable Isolation (`kira_isolation_tier_t`):**
   - **`KIRA_TIER_CAPSULE_DISPOSABLE` (Tier 1 — Fast Disposable Capsule):**
     - Ephemeral `tmpfs`/`overlayfs` upperdir wiped on process exit (zero persistent host `$HOME` mutation unless explicitly granted via `kira_portal_fd`).
     - Kernel enforcement stack: Landlock ABI v4–v6 (`kira_landlock.c`), Seccomp-BPF + `KiraCompatCapsule` (`kira_seccomp.c`, `kira_compat_capsule.c`), `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `PR_SET_MDWE` (when JIT-free), per-capsule network policy (`kira_net_iso.c`), and `CAP-ICD / MNSV` GPU isolation.
     - Target latency: `< 10 ms` launch overhead; direct Wayland DMA-BUF scanout for verified Linux, Android, PWA, and GPU-accelerated Windows/macOS workloads.
   - **`KIRA_TIER_MICROVM_DISPOSABLE` (Tier 2 — Hardware-Isolated Disposable MicroVM):**
     - Ephemeral KVM guest (`/dev/kvm`) with a separate Linux guest kernel, read-only `dm-verity` rootfs, volatile copy-on-write scratch disk (shredded/unlinked on VM exit), and tightly mediated `vsock` / `virtio-fs` / `virtio-gpu` portals (no direct host syscall surface).
     - Default for untrusted foreign installers (`.deb`, `.rpm`, `.msi`, `.dmg`, `.pkg`), `.ipa` bundles, and unsigned third-party executables or explicit `--tier=microvm` invocations.
     - **Fail-Closed KVM Policy:** If `KIRA_TIER_MICROVM_DISPOSABLE` is required and `/dev/kvm` is unavailable or inaccessible, `kira-run` MUST fail closed with a structured `KIRA_UAD_ERR_KVM_UNAVAILABLE` error — never silently downgrading an untrusted workload to Tier 1.

---

### 2.3 `N98` — `Kira-Shot` (Zero-UserNS Disposable Bundle Inspector)

#### Problem
Parsing untrusted app bundles (`.exe`, `.msi`, `.apk`, `.aab`, `.xapk`, `.dmg`, `.pkg`, `.ipa`, `.AppImage`, `.deb`, `.rpm`, `.pdf`) inside `kira-compositor` or `kira_bridge.mjs` exposes the desktop shell to parser RCE and DoS. Conversely, `bwrap`/`glycin`-style inspectors fail inside nested containers where `user.max_user_namespaces=0` and pay `15–60 ms` cold `execve` latency.

#### Architecture
1. **Zero-UserNS Bounded Snapshot (`include/kira_shot.h`, `src/kira_shot.c`):**
   - **Zero `CLONE_NEWUSER`, zero `bwrap`, zero ambient filesystem access.**
   - Copies only bounded header/central-directory/trailer slices (**strict `<= 4 MiB` (`4,194,304 B`) total cap**) from the pinned source FD into a sealed read-only `memfd` (`MFD_CLOEXEC | MFD_ALLOW_SEALING`, sealed with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) plus a `256 KiB` output `memfd` for structured JSON metadata.
   - When running under the persistent `kira-run --worker --inspect-zygote` mode (`SOCK_SEQPACKET` + `SCM_RIGHTS`), the pre-linked zygote is already locked with `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `PR_SET_MDWE`, empty Landlock ruleset, and zero Linux capabilities; each request executes in a `~0.35 ms` disposable `fork()` child that ratchets an irreversible **11-syscall compute-only `SECCOMP_RET_KILL_PROCESS`** filter (`read`, `write`, `pread64`, `pwrite64`, `lseek`, `fstat`, `mmap`, `munmap`, `mprotect` [no `PROT_EXEC`], `brk`, `exit_group`) and exits immediately after writing the result (`2–6 ms p99`).
2. **Mandatory Polyglot & Traversal Traps:**
   - **Path Traversal Trap:** Rejects any archive member (ZIP/TAR/AR/CPIO/XAR) containing `..` path components, leading `/`, Windows drive prefixes (`C:\`), backslashes `\`, control characters, or embedded NUL bytes (`KIRA_SHOT_FLAG_TRAVERSAL_TRAP`).
   - **Symlink & Zip-Bomb Trap:** Rejects symlink archive entries escaping the bundle root, central-directory entry counts `> 8,192`, uncompressed-to-compressed ratios `> 100:1`, or declared uncompressed sizes `> 512 MiB` (`KIRA_SHOT_FLAG_ZIPBOMB_TRAP`).
   - **Polyglot Trap:** Detects and flags/rejects dual-magic polyglot payloads (e.g., `MZ` PE header concatenated with a trailing `PK\x03\x04` ZIP/APK central directory where the declared format conflicts with the outer executable magic, or `ELF64` + trailing ZIP without valid `AI\x02` AppImage signature) (`KIRA_SHOT_FLAG_POLYGLOT_TRAP`).
3. **CLI & Shell Bridge Wiring:**
   - **CLI:** `kira-run inspect-bundle <file> [--json]` (also reachable via existing `--inspect` dispatch) emits canonical JSON containing `{ok, format, ecosystem, sha256, bytes_inspected, max_snapshot_bytes, recommended_tier, traps[], capabilities[], signature_status, permissions[]}`.
   - **Shell Bridge (`shell/server/kira_bridge.mjs`):** Add `GET /api/inspect-bundle` (invoking `runBinary(KIRA_RUN, ['inspect-bundle', realTarget, '--json'])` with existing `REAL_REPO_ROOT` path confinement and `sanitizeInspectText()` redaction) so `KiraFiles` renders live verified bundle cards without touching untrusted bytes in Node.js or the compositor.

---

### 2.4 `N100` — `CAP-ICD / MNSV` (Multi-API GPU ICD Broker & Domain-Separated Merkle Shader Vault)

#### Problem
Existing `include/kira_vk.h` (`kira_vk_vendor_t` / `kira_vk_gpu_class_t`) scores ICD manifests, and `include/kira_shader.h` (`kira_shader_api_t`) currently covers only 4 origins (`VULKAN`, `DXVK_D3D9`, `DXVK_D3D11`, `VKD3D_D3D12`) with a 64-bit `pipeline_hash` key. Without strict ICD pinning and domain-separated 256-bit vault keys, a missing hardware driver can silently degrade into CPU `llvmpipe` (destroying frame pacing) and cross-ecosystem apps (Android/macOS/OpenGL-on-Vulkan) can collide or poison shared shader caches.

#### Architecture
1. **CAP-ICD Policy Broker (`include/kira_vk.h`, `src/kira_vk.c`):**
   - Extends Vulkan ICD selection with a **Capability-Pinned ICD Policy** (`kira_vk_icd_policy_t`):
     - Verifies the selected ICD shared library against a SHA-256 allowlist, opens it `O_RDONLY | O_CLOEXEC`, and synthesizes a `F_SEAL_*`-locked `memfd` JSON ICD manifest + 4 KiB read-only (`PROT_READ` + `mseal`) Dispatch Policy Page.
     - Enforces **`KIRA_VK_POLICY_NO_SILENT_LLVMPIPE`** by default: if only `KIRA_VK_VENDOR_MESA_LVPIPE` (`KIRA_VK_GPU_CLASS_SOFTWARE`) is discovered, selection **fails closed** (`KIRA_VK_ERR_SW_FALLBACK_DENIED`) unless the caller explicitly sets `KIRA_VK_POLICY_ALLOW_SW_EXPLICIT` (e.g., for headless CI tests or explicit `--allow-sw-gpu`).
     - Pins the API origin tag (`VK_NATIVE`, `DXVK_D9`, `DXVK_D11`, `VKD3D_D12`, `ANDROID_VK`, `METAL_VK`, `ZINK_GL`) into the sealed policy page.
2. **MNSV — Domain-Separated 256-Bit Merkle Shader Vault (`include/kira_shader.h`, `src/kira_shader.c`):**
   - Extends `kira_shader_api_t` with the 3 Wave 32 cross-ecosystem origins:
     - `KIRA_SHADER_API_ANDROID_VK = 4` (Waydroid / Android Vulkan)
     - `KIRA_SHADER_API_METAL_VK   = 5` (macOS/iOS `metal2vulkan` / KosmicKrisp)
     - `KIRA_SHADER_API_ZINK_GL    = 6` (OpenGL-over-Vulkan via Mesa Zink)
   - Computes a **domain-separated 256-bit SHA-256 vault key** (`kira_mnsv_key_t`, 32 bytes) using `kira_crypto.c`:
     $$\text{MNSV\_Key} = \text{SHA256}\Big(\texttt{"KIRA-MNSV-V1\textbackslash 0"} \;\|\; \text{capsule\_id} \;\|\; \text{api\_origin} \;\|\; \text{vendor\_id} \;\|\; \text{driver\_ver} \;\|\; \text{driver\_build\_uuid} \;\|\; \text{spirv\_hash} \;\|\; \text{pipeline\_state\_hash}\Big)$$
   - **Two-Tier Vault Isolation:**
     - **Tier 0 (Read-Only Pre-Warmed):** Ed25519-signed Fossilize/pipeline caches mounted `MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`, verified before mmap.
     - **Tier 1 (Per-Capsule Writable):** Isolated per-capsule writable directory keyed by `capsule_id` + `api_origin`; zero cross-capsule read/write visibility, preventing shader cache poisoning across Linux, Windows, Android, and macOS/iOS apps.

---

### 2.5 `N93` — `KiraOn` (Zero-USB, Zero-Repartition, Extent-Pinned `dm-linear` + `dm-verity` Dual-Boot Engine)

#### Problem
Conventional Linux dual-boot installers require flashing a USB stick and shrinking Windows NTFS/BitLocker partitions, risking data loss or triggering BitLocker recovery keys (PCR 4/7 drift). Legacy loop-file dual-booters (Wubi) mounted host NTFS read-write from Linux, causing silent filesystem corruption under Windows Fast Startup.

#### Architecture
1. **Host-Side Stager (`scripts/kiraon-install.sh`):**
   - Zero USB stick, zero partition-table resize, and **zero NTFS read-write mount from Linux**.
   - Pre-allocates contiguous image files on the host volume:
     - `kiraon_slot_a.kimg`: read-only SquashFS/ext4 rootfs + appended `dm-verity` Merkle hash tree.
     - `kiraon_data.kimg`: encrypted/isolated user data container.
   - Queries physical disk extents (`FIEMAP` ioctl on Linux hosts; `FSCTL_GET_RETRIEVAL_POINTERS` helper specification for Windows hosts), enforcing a strict maximum of **`<= 64` extents** per image (aborting with fragmentation guidance if exceeded).
   - Writes an **Ed25519-signed `kiraon.lease`** JSON/binary manifest onto the UEFI ESP containing:
     `{version, disk_guid, image_role, extent_count, extents[{lba_start, lba_len}], verity_root_hash[32], sector0_sentinel[32], tail_sentinel[32], ed25519_sig[64]}`.
   - Supports `--dry-run`, `--verify-lease <lease>`, and `--plan-json` for deterministic offline/CI testing without touching host block devices.
2. **Initramfs Boot-Time Verifier (`scripts/kira-initramfs-stage.sh`) & Telemetry (`kira-ctl`):**
   - Stages a lightweight read-only `kiraon-verify` hook in the initramfs boot sequence.
   - At boot, **before** creating any device-mapper target:
     1. Verifies the Ed25519 signature of `kiraon.lease` against the compiled-in KiraOS public key.
     2. Reads raw sector 0 and tail sectors of each pinned `(DiskGUID, LBA_start, LBA_len)` extent directly from the block device (never mounting host NTFS/ext4).
     3. Verifies `sector0_sentinel` and `tail_sentinel` match the signed lease (immediately detecting if Windows defragmenter, VSS, or BitLocker re-encryption moved or altered any extent).
     4. Only on 100% match assembles read-only `dm-linear` → `dm-verity` for `kiraon_slot_a.kimg`.
   - **Fail-Closed Abort:** On any signature failure, extent count `> 64`, BitLocker ciphertext mismatch, or sentinel mismatch, initramfs aborts **strictly read-only (0 bytes written to host storage)** and reboots cleanly into the unmodified host OS.
   - **Zero 7th Daemon:** Status reporting is exposed statelessly via `kira-ctl kiraon-status --json` (reading `/run/kira/kiraon-state.json` if booted via KiraOn, or reporting `{"mode":"standard"}`).

---

## 3. Exact Wave 32 File Map & Anti-Bloat Red Lines

### 3.1 New Files
| File Path | Subsystem | Owner Binary / Surface | Purpose |
| :--- | :---: | :--- | :--- |
| `include/kira_abi_contract.h` | `N102` | All 6 binaries + `kira-init` | 128 B `.note.kira.abicontract` macro/struct (`NT_KIRA_ABICONT`) + FD verifier API |
| `src/kira_abi_contract.c` | `N102` | `build/kira-init` | Pure-C11 ELF note parser & `execve()` ABIContract verifier |
| `include/kira_uad.h` | `N94` | `build/kira-run` | 14-format enum, `KiraExecEnvelope v1`, capability intersection, `KIRA_TIER_CAPSULE_DISPOSABLE` / `KIRA_TIER_MICROVM_DISPOSABLE` |
| `src/kira_uad.c` | `N94` | `build/kira-run` | Single-pass FD-pinned classifier, installer-script ban, 2-tier disposable launcher |
| `include/kira_shot.h` | `N98` | `build/kira-run` | Zero-UserNS `<= 4 MiB` snapshot inspector, polyglot/traversal/zip-bomb trap flags |
| `src/kira_shot.c` | `N98` | `build/kira-run` | Sealed `memfd` bounded reader, 11-syscall seccomp fork-shot worker, JSON emitter |
| `scripts/kiraon-install.sh` | `N93` | Host stager (Bash) | Extent-pinned `FIEMAP` (`<= 64` extents) + Ed25519 `kiraon.lease` generator (`--dry-run`, `--verify-lease`) |
| `tests/test_w32.c` | All | `scripts/kira-qa-suite.sh` | Comprehensive unit & adversarial suite for `N102`, `N94`, `N98`, `N100`, `N93` |

### 3.2 Modified Files
| File Path | Subsystem | Exact Change |
| :--- | :---: | :--- |
| `Makefile` | `N102`, `N94`, `N98` | Add `-ffunction-sections -fdata-sections -fstack-clash-protection -ftrivial-auto-var-init=zero` and `-Wl,--gc-sections -Wl,-z,relro -Wl,-z,now` across **6/6** binaries; wire `src/kira_abi_contract.c` into `kira-init`, and `src/kira_uad.c` + `src/kira_shot.c` into `kira-run` |
| `src/kira_init.c` | `N102` | Embed `KIRA_DEFINE_ABI_CONTRACT(1, ...)` and call `kira_abi_contract_verify_fd()` on managed daemon exec |
| `src/kira_run.c` | `N102`, `N94`, `N98` | Embed `KIRA_DEFINE_ABI_CONTRACT(2, ...)`; add `inspect-bundle <file> [--json]` and `--w32-selftest` CLI subcommands; wire `CST-UAD` 14-format + 2-tier dispatch |
| `src/kira_pkg.c` | `N102` | Embed `KIRA_DEFINE_ABI_CONTRACT(3, ...)` |
| `src/kira_ai.c` | `N102` | Embed `KIRA_DEFINE_ABI_CONTRACT(4, ...)` (strictly preserving `libm.so.6` + `libc.so.6` only) |
| `src/kira_compositor.c` | `N102` | Embed `KIRA_DEFINE_ABI_CONTRACT(5, ...)` |
| `src/kira_ctl_main.c` | `N102`, `N93` | Embed `KIRA_DEFINE_ABI_CONTRACT(6, ...)`; add stateless `kiraon-status --json` command |
| `include/kira_vk.h`, `src/kira_vk.c` | `N100` | Add `KIRA_VK_POLICY_NO_SILENT_LLVMPIPE`, `KIRA_VK_POLICY_ALLOW_SW_EXPLICIT`, `KIRA_VK_ERR_SW_FALLBACK_DENIED`, and sealed `memfd` ICD policy helper |
| `include/kira_shader.h`, `src/kira_shader.c` | `N100` | Add `KIRA_SHADER_API_ANDROID_VK`, `KIRA_SHADER_API_METAL_VK`, `KIRA_SHADER_API_ZINK_GL`, and `kira_mnsv_derive_key()` 256-bit domain-separated SHA-256 vault key |
| `shell/server/kira_bridge.mjs` | `N98` | Add `GET /api/inspect-bundle` invoking `kira-run inspect-bundle <path> --json` with path confinement & host-path redaction |
| `scripts/kira-initramfs-stage.sh` | `N93` | Stage read-only `kiraon.lease` Ed25519 + sentinel verifier hook + `--w32-check` self-check |
| `scripts/kira-qa-suite.sh` | All | Register `tests/test_w32.c` in QA build/run loop |
| `scripts/kira-security-gate.sh` | All | Add **Check 90a** (static/ELF/RELRO/ABIContract/linkage) and **Check 90b** (live runtime + `test_w32.c` + `<= 4.000 MiB` cap) |

### 3.3 Anti-Bloat Red Lines (Hard Bans)
1. **Zero 7th daemon:** No new binary in `BINS` in `Makefile`.
2. **Strict `kira-ai` linkage:** `readelf -d build/kira-ai | grep NEEDED` MUST remain strictly `libm.so.6` and `libc.so.6`.
3. **No cross-binary bloat:** Do NOT link `src/kira_uad.c` or `src/kira_shot.c` into `kira-compositor`, `kira-init`, or `kira-ai`.
4. **No unbounded static buffers:** Combined new `.bss` across all Wave 32 modules MUST remain `<= 8 KiB`.

---

## 4. Security Invariants

1. **INV-W32-01 (Full RELRO & Hardening Universality):** All `6/6` KiraOS binaries MUST contain `BIND_NOW` (`-Wl,-z,now`), non-executable `PT_GNU_STACK`, and a valid 128-byte `.note.kira.abicontract` note (`NT_KIRA_ABICONT = 0x4B495241`) whose `abi_hash` matches its canonical fields.
2. **INV-W32-02 (Fleet ELF Ceiling & Pure C11):** Total size of all 6 binaries MUST remain `<= 4,194,304 B` (`4.000 MiB`), and `build/kira-ai` MUST link only `libm.so.6` + `libc.so.6`.
3. **INV-W32-03 (Zero-TOCTOU FD Pinning):** `CST-UAD` (`N94`) and `Kira-Shot` (`N98`) MUST open target artifacts once with `O_RDONLY | O_CLOEXEC | O_NOFOLLOW`, verify `S_ISREG`, and never re-open by path string between classification/inspection and execution.
4. **INV-W32-04 (Monotonic Capability Attenuation & Host Script Ban):** Effective capsule capabilities MUST strictly satisfy $\text{Cap}_{\text{eff}} \subseteq \text{Cap}_{\text{format\_ceiling}} \cap \text{Cap}_{\text{profile}}$, and foreign package scripts (`.deb` `postinst`, `.rpm` `%post`, `.pkg` `postinstall`, `.msi` custom actions) MUST NEVER execute on the host.
5. **INV-W32-05 (Fail-Closed MicroVM Tier):** When `KIRA_TIER_MICROVM_DISPOSABLE` is selected for an untrusted workload and `/dev/kvm` is absent, `kira-run` MUST fail closed (`KIRA_UAD_ERR_KVM_UNAVAILABLE`) and never silently downgrade to `KIRA_TIER_CAPSULE_DISPOSABLE`.
6. **INV-W32-06 (Zero-UserNS Bounded Inspection & Trap Enforcement):** `Kira-Shot` MUST NOT call `unshare(CLONE_NEWUSER)` or spawn `bwrap`, MUST bound all reads to `<= 4 MiB` (`4,194,304 B`) into sealed `memfd` buffers, and MUST detect and reject path traversal (`../`, leading `/`, NUL bytes), zip bombs, and dual-magic polyglots.
7. **INV-W32-07 (No Silent `llvmpipe` Fallback):** `CAP-ICD` (`N100`) MUST reject software-only `KIRA_VK_VENDOR_MESA_LVPIPE` fallback by default (`KIRA_VK_ERR_SW_FALLBACK_DENIED`) unless `KIRA_VK_POLICY_ALLOW_SW_EXPLICIT` is explicitly set.
8. **INV-W32-08 (Domain-Separated Shader Isolation):** Every `MNSV` 256-bit key MUST bind `capsule_id`, `api_origin` (including `ANDROID_VK`, `METAL_VK`, `ZINK_GL`), `vendor_id`, `driver_ver`, `driver_build_uuid`, `spirv_hash`, and `pipeline_state_hash` under `"KIRA-MNSV-V1\0"`; changing any single field MUST yield a distinct 256-bit digest.
9. **INV-W32-09 (Zero-Write Host Safety in `KiraOn`):** `KiraOn` (`N93`) MUST NEVER mount host NTFS read-write, MUST enforce `<= 64` physical extents, and MUST abort strictly read-only (`0 B` written to host disk) on any Ed25519 lease or sector0/tail sentinel mismatch.

---

## 5. Verification Matrix (`Check 90a`, `Check 90b`, `tests/test_w32.c`)

Wave 32 is **NOT** complete until every gate below passes with **0 FAIL, 0 SKIP**:

| Verification Gate | Command / Harness | Exact Assertions Checked |
| :--- | :--- | :--- |
| **Build & Fleet Cap** | `make clean && make all` | Zero warnings (`-Wall -Wextra -Werror`); strictly 6 binaries; total ELF `<= 4,194,304 B` (`4.000 MiB`) |
| **Unit & Adversarial Suite (`tests/test_w32.c`)** | `make qa` (`scripts/kira-qa-suite.sh`) | 1. **`N102`:** `sizeof(kira_abi_contract_note_t) == 128`; valid note passes `kira_abi_contract_verify_fd()`; tampered `abi_hash` / missing `FULL_RELRO` bit fails closed.<br>2. **`N94`:** All 14 format magic classifiers across 5 ecosystems (`.kira`/ELF64, `.AppImage`, `.deb`, `.rpm`, `.exe`, `.msi`, `.msix`, `.apk`, `.aab`, `.xapk`, `.dmg`, `.pkg`, `.app`/Mach-O, `.ipa`); symlink (`O_NOFOLLOW`) rejection; monotonic capability intersection; foreign installer-script host ban; `KIRA_TIER_CAPSULE_DISPOSABLE` vs `KIRA_TIER_MICROVM_DISPOSABLE` routing & fail-closed KVM missing error.<br>3. **`N98`:** `<= 4 MiB` snapshot bound; ZIP `../evil` & NUL-byte traversal trap; zip-bomb ratio trap; `MZ`+`PK` polyglot trap; zero `CLONE_NEWUSER`/`bwrap` invocations.<br>4. **`N100`:** `llvmpipe`-only ICD list fails closed with `KIRA_VK_ERR_SW_FALLBACK_DENIED` by default and succeeds only with `KIRA_VK_POLICY_ALLOW_SW_EXPLICIT`; `MNSV` 256-bit keys differ across `ANDROID_VK`, `METAL_VK`, `ZINK_GL`, and distinct `capsule_id` values.<br>5. **`N93`:** `kiraon.lease` extent cap (`<= 64` accepted, `65` rejected) and sentinel mismatch fail-closed verification. |
| **Security Gate `Check 90a` (Static & ELF)** | `scripts/kira-security-gate.sh` | 1. `6/6` binaries have `BIND_NOW` (`readelf -d`) and non-exec `PT_GNU_STACK`.<br>2. `6/6` binaries contain `.note.kira.abicontract` (`NT_KIRA_ABICONT = 0x4B495241`, 128 B).<br>3. `Makefile` contains `-Wl,--gc-sections`, `-Wl,-z,now`, `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero`.<br>4. `readelf -d build/kira-ai` `NEEDED` = `libm.so.6` + `libc.so.6` only.<br>5. `shell/server/kira_bridge.mjs` wires `/api/inspect-bundle` to `kira-run inspect-bundle`; `scripts/kiraon-install.sh` exists, is executable, passes `bash -n`, and bans `ntfs` RW mount; `tests/test_w32.c` exists and is registered in `scripts/kira-qa-suite.sh`. |
| **Security Gate `Check 90b` (Live Runtime)** | `scripts/kira-security-gate.sh` | 1. `./build/kira-run --w32-selftest` exits `0`.<br>2. `./build/kira-run inspect-bundle <fixture> --json` returns valid JSON for clean fixtures and flags polyglot/traversal fixtures.<br>3. `./build/kira-init --selftest` verifies ABIContract on live binaries.<br>4. `./build/kira-ctl kiraon-status --json` returns valid JSON.<br>5. `bash scripts/kiraon-install.sh --dry-run` exits `0` with zero writes.<br>6. Live 6-binary ELF total `<= 4,194,304 B` (`4.000 MiB`). |

---

## 6. Honest Platform Caveats & Hardware Boundaries

KiraOS `v0.1.0-alpha` enforces strict engineering honesty — no simulated success or hidden fallbacks:

1. **iOS (`.ipa`) Legal & API Boundaries:**
   - Users MUST provide their own legally obtained, unencrypted/decrypted `.ipa` files. KiraOS does **not** bypass Apple FairPlay DRM, does **not** connect to Apple's proprietary App Store, and bundles **zero** Apple proprietary frameworks (UIKit/Foundation/Metal).
   - Runtime execution depends on clean-room/open-source compatibility shims (e.g., `touchHLE` for legacy 32-bit titles or user-installed ARM64 emulation/translation layers), so API coverage is partial and app-dependent; `Kira-Shot` inspection and `CST-UAD` classification/isolation still work universally on every valid `.ipa`.
2. **macOS (`.dmg` / `.pkg` / `.app`) Boundaries:**
   - Users must supply their own macOS bundles. Proprietary Apple GUI frameworks (AppKit, SwiftUI, private Metal APIs) are not bundled; execution relies on Darling and `metal2vulkan`/KosmicKrisp translation where supported, and GUI coverage remains partial compared to native Linux or Proton/DXVK Windows apps.
3. **KVM MicroVM Hardware Prerequisite (`/dev/kvm`):**
   - `KIRA_TIER_MICROVM_DISPOSABLE` requires hardware virtualization (Intel VT-x / AMD-V) with `/dev/kvm` exposed to the host OS.
   - Inside cloud/CI containers or non-nested VMs without `/dev/kvm`, KiraOS executes all policy, envelope, and failure-path tests deterministically, while live MicroVM launches fail closed (`KIRA_UAD_ERR_KVM_UNAVAILABLE`) rather than silently downgrading untrusted binaries to Tier 1.
4. **GPU Hardware Prerequisite (`CAP-ICD / MNSV`):**
   - Hardware Vulkan acceleration requires a real host GPU driver ICD (`radv`, `anv`, `nvidia`, etc.). On headless/virtualized machines that expose only Mesa `llvmpipe`, `CAP-ICD` intentionally blocks silent software fallback unless the operator explicitly opts in (`KIRA_VK_POLICY_ALLOW_SW_EXPLICIT` / `--allow-sw-gpu`).
5. **`KiraOn` Dual-Boot Host Prerequisites:**
   - Requires a UEFI/GPT system with an accessible ESP and sufficient contiguous free space (`<= 64` extents) for `kiraon_slot_a.kimg` and `kiraon_data.kimg`.
   - On Windows dual-boot hosts, if Windows defragmentation, Volume Shadow Copy, or BitLocker re-encryption relocates physical LBAs after staging, `KiraOn`'s boot-time sentinel verifier intentionally aborts read-only and returns to Windows until the user re-pins the lease via `kiraon-install.sh`.
