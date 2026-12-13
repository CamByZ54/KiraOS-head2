# Wave 42 Team 3 — QA, Security Gate (`95a`/`95b`) & Bootable UEFI ISO Verification Spec

**Target Insertion Points:**
- `scripts/kira-security-gate.sh`: immediately after Check `94b` (line `4265`, before `# Summary` at line `4267`).
- `scripts/kira-qa-suite.sh`: add the `test_w42_t3_abi_apple` and `test_w42_t3_io_android_vm` `elif` branches inside the `for t in ...` test loop (after `test_w33_uikit_and_e2e` at line `161`, before `else`), plus live `--w42-status` / `--w42-selftest` `run_check` lines after `done` (line `165`, before the summary banner).

**Wave 42 Team 3 Module Inventory (6 C11 Modules + 6 Headers, `0 B` new `.bss`, `-D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror`):**
1. `src/runtime/apple/kira_w42_dyld_fixup.c` / `include/kira_w42_dyld_fixup.h` — Mach-O chained fixups, `O_NOFOLLOW` bundle open, FairPlay fail-closed (`KIRA_W42_FAIRPLAY_ERR_ENCRYPTED`)
2. `src/runtime/apple/kira_w42_metal_mesh.c` / `include/kira_w42_metal_mesh.h` — Metal 3 Mesh/ICB & Argument Buffer -> Vulkan 1.3 lowering
3. `src/runtime/win32/kira_w42_nt_abi.c` / `include/kira_w42_nt_abi.h` — Windows PE32+ / NTSYNC / VKD3D-Proton ABI & `O_NOFOLLOW` prefix confinement
4. `src/runtime/core/kira_w42_io_uring_rt.c` / `include/kira_w42_io_uring_rt.h` — Runtime async I/O ring & `O_NOFOLLOW` portal FD confinement (Linux ELF64 + PWA)
5. `src/runtime/android/kira_w42_android16k.c` / `include/kira_w42_android16k.h` — Android 15/16 `16384`-byte (16 KiB) ELF `PT_LOAD` page-alignment gate & Waydroid Binder bridge
6. `src/runtime/core/kira_w42_microvm_rt.c` / `include/kira_w42_microvm_rt.h` — MicroVM / Landlock / seccomp-BPF `W^X` runtime & unified Wave 42 Team 3 status/selftest bridge

*(Note: All module paths, header paths, and exported symbol names below are grouped into top-level Bash arrays so any sibling-spec rename during integration updates a single array without altering gate logic.)*

---

## 1. `scripts/kira-security-gate.sh` — Check `95a` (Static Guardrails & Live `nm` Linkage)

Matches the exact `pass`/`fail` helper conventions, `ROOT_DIR` anchoring, and `nm` verification style of Checks `93a/93b` and `94a/94b`:

```bash
# ------------------------------------------------------------------------------
# Check 95a/95b: Wave 42 Team 3 Universal Multi-OS Runtime, Static Guardrails,
#                Live --w42-status / --w42-selftest & 4.000 MiB ELF Cap
# ------------------------------------------------------------------------------
echo ""
echo "--- Check 95: Wave 42 Team 3 static guardrails, nm linkage, live status/selftest & 4.000 MiB cap ---"

W42_T3_SRCS=(
    "src/runtime/apple/kira_w42_dyld_fixup.c"
    "src/runtime/apple/kira_w42_metal_mesh.c"
    "src/runtime/win32/kira_w42_nt_abi.c"
    "src/runtime/core/kira_w42_io_uring_rt.c"
    "src/runtime/android/kira_w42_android16k.c"
    "src/runtime/core/kira_w42_microvm_rt.c"
)
W42_T3_HDRS=(
    "include/kira_w42_dyld_fixup.h"
    "include/kira_w42_metal_mesh.h"
    "include/kira_w42_nt_abi.h"
    "include/kira_w42_io_uring_rt.h"
    "include/kira_w42_android16k.h"
    "include/kira_w42_microvm_rt.h"
)
W42_T3_SYMS=(
    "kira_w42_dyld_fixup_selftest"
    "kira_w42_metal_mesh_selftest"
    "kira_w42_nt_abi_selftest"
    "kira_w42_io_uring_rt_selftest"
    "kira_w42_android16k_selftest"
    "kira_w42_microvm_rt_selftest"
)

w42_t3_missing=""
for _f in "${W42_T3_SRCS[@]}" "${W42_T3_HDRS[@]}"; do
    [[ -f "$ROOT_DIR/$_f" ]] || w42_t3_missing+="${_f} "
done

w42_t3_nofollow_ok=0
w42_t3_16k_ok=0
w42_t3_fairplay_ok=0
w42_t3_hardcoded_hits=0
if [[ -z "$w42_t3_missing" ]]; then
    if grep -q "O_NOFOLLOW" \
        "$ROOT_DIR/src/runtime/apple/kira_w42_dyld_fixup.c" \
        "$ROOT_DIR/src/runtime/win32/kira_w42_nt_abi.c" \
        "$ROOT_DIR/src/runtime/core/kira_w42_io_uring_rt.c"; then
        w42_t3_nofollow_ok=1
    fi
    if grep -qE '(^|[^0-9])16384([^0-9]|$)|0x4000' \
        "$ROOT_DIR/include/kira_w42_android16k.h" \
        "$ROOT_DIR/src/runtime/android/kira_w42_android16k.c"; then
        w42_t3_16k_ok=1
    fi
    if grep -qE 'FAIRPLAY.*ENCRYPTED|fairplay.*fail|KIRA_W42_FAIRPLAY_ERR_ENCRYPTED|KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED' \
        "$ROOT_DIR/include/kira_w42_dyld_fixup.h" \
        "$ROOT_DIR/src/runtime/apple/kira_w42_dyld_fixup.c"; then
        w42_t3_fairplay_ok=1
    fi
    _w42_wd_pat="/working""_dir/"
    w42_t3_hardcoded_hits=$(grep -R -F "$_w42_wd_pat" \
        "${W42_T3_SRCS[@]/#/$ROOT_DIR/}" \
        "${W42_T3_HDRS[@]/#/$ROOT_DIR/}" 2>/dev/null | wc -l | tr -d '[:space:]')
fi

w42_t3_run_bin="$ROOT_DIR/build/kira-run"
w42_t3_syms_found=0
w42_t3_missing_syms=""
if [[ -x "$w42_t3_run_bin" ]]; then
    w42_t3_nm_out="$(nm -n "$w42_t3_run_bin" 2>/dev/null || true)"
    for _sym in "${W42_T3_SYMS[@]}"; do
        if printf '%s\n' "$w42_t3_nm_out" | grep -Eq "[[:space:]][TtWw][[:space:]]+${_sym}$"; then
            w42_t3_syms_found=$((w42_t3_syms_found + 1))
        else
            w42_t3_missing_syms+="${_sym} "
        fi
    done
else
    w42_t3_missing_syms="missing-binary"
fi

if [[ -z "$w42_t3_missing" \
    && "$w42_t3_nofollow_ok" -eq 1 \
    && "$w42_t3_16k_ok" -eq 1 \
    && "$w42_t3_fairplay_ok" -eq 1 \
    && "$w42_t3_hardcoded_hits" -eq 0 \
    && "$w42_t3_syms_found" -eq 6 \
    && -z "$w42_t3_missing_syms" ]]; then
    pass "Check 95a: Wave 42 Team 3 6/6 C11 modules+headers verified (O_NOFOLLOW, 16384B Android 16K, FairPlay fail-closed, 0 hardcoded paths, ${w42_t3_syms_found}/6 nm syms live in kira-run)"
else
    fail "Check 95a: Wave 42 Team 3 static/nm check failed (missing='${w42_t3_missing}' nofollow=${w42_t3_nofollow_ok} a16k=${w42_t3_16k_ok} fairplay=${w42_t3_fairplay_ok} hardcoded=${w42_t3_hardcoded_hits} syms=${w42_t3_syms_found}/6 missing_syms='${w42_t3_missing_syms}')"
fi
```

---

## 2. `scripts/kira-security-gate.sh` — Check `95b` (Live JSON Status, Selftest & 4.000 MiB Cap)

Runs `./build/kira-run --w42-status --json` and `./build/kira-run --w42-selftest`, then checks the combined 6-binary ELF footprint against the hard `4194304` B (`4.000 MiB`) cap using `kira_file_size`:

```bash
w42_t3_status_rc=0
w42_t3_status_json="$("$ROOT_DIR/build/kira-run" --w42-status --json 2>/dev/null)" || w42_t3_status_rc=$?
w42_t3_selftest_rc=0
w42_t3_selftest_out="$("$ROOT_DIR/build/kira-run" --w42-selftest 2>&1)" || w42_t3_selftest_rc=$?

w42_t3_total_bytes=0
for _b in \
    "$ROOT_DIR/build/kira-init" \
    "$ROOT_DIR/build/kira-run" \
    "$ROOT_DIR/build/kira-pkg" \
    "$ROOT_DIR/build/kira-ai" \
    "$ROOT_DIR/build/kira-compositor" \
    "$ROOT_DIR/build/kira-ctl"
do
    _sz="$(kira_file_size "$_b")"
    w42_t3_total_bytes=$((w42_t3_total_bytes + _sz))
done

if [[ "$w42_t3_status_rc" -eq 0 ]] \
    && printf '%s' "$w42_t3_status_json" | grep -qE '"wave"[[:space:]]*:[[:space:]]*42' \
    && printf '%s' "$w42_t3_status_json" | grep -qE '"team"[[:space:]]*:[[:space:]]*3' \
    && printf '%s' "$w42_t3_status_json" | grep -qE '"all_ok"[[:space:]]*:[[:space:]]*true' \
    && [[ "$w42_t3_selftest_rc" -eq 0 ]] \
    && [[ "$w42_t3_total_bytes" -gt 0 && "$w42_t3_total_bytes" -le 4194304 ]]; then
    pass "Check 95b: Live kira-run --w42-status --json (wave=42, team=3, all_ok=true), --w42-selftest PASS & 6-binary ELF ${w42_t3_total_bytes} B <= 4.000 MiB"
else
    fail "Check 95b: Wave 42 Team 3 live status/selftest or 4.000 MiB cap failed (status_rc=${w42_t3_status_rc} selftest_rc=${w42_t3_selftest_rc} bytes=${w42_t3_total_bytes} json='${w42_t3_status_json}' out='${w42_t3_selftest_out}')"
fi
```

---

## 3. `scripts/kira-qa-suite.sh` — Unit Test & Live QA Integration Lines

### 3a. Unit Test `elif` Branches (inside `for t in ...` loop, after `test_w33_uikit_and_e2e` at line `161`)

```bash
    elif [[ "$base" == "test_w42_t3_abi_apple" ]]; then
        run_check "unit:tests/${base}.c" bash -c "cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/apple/kira_w42_dyld_fixup.c' '$ROOT_DIR/src/runtime/apple/kira_w42_metal_mesh.c' '$ROOT_DIR/src/runtime/win32/kira_w42_nt_abi.c' '$ROOT_DIR/src/runtime/apple/kira_plist.c' '$ROOT_DIR/src/runtime/apple/kira_ipa.c' '$t' -lm -o '$bin' && '$bin'"
    elif [[ "$base" == "test_w42_t3_io_android_vm" ]]; then
        run_check "unit:tests/${base}.c" bash -c "cd '$ROOT_DIR' && gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror -I'$ROOT_DIR/include' '$ROOT_DIR/src/runtime/core/kira_w42_io_uring_rt.c' '$ROOT_DIR/src/runtime/android/kira_w42_android16k.c' '$ROOT_DIR/src/runtime/core/kira_w42_microvm_rt.c' '$ROOT_DIR/src/runtime/android/kira_art16_gate.c' '$ROOT_DIR/src/common/kira_crypto.c' '$t' -lm -o '$bin' && '$bin'"
```

### 3b. Live `kira-run` Wave 42 Team 3 QA Smoke Checks (after `done` at line `165`, before the QA Summary banner)

```bash
run_check "w42-t3: kira-run --w42-status --json" bash -c '
    set -euo pipefail
    out="$("$1/build/kira-run" --w42-status --json)"
    printf "%s\n" "$out" | grep -qE "\"wave\"[[:space:]]*:[[:space:]]*42"
    printf "%s\n" "$out" | grep -qE "\"team\"[[:space:]]*:[[:space:]]*3"
    printf "%s\n" "$out" | grep -qE "\"all_ok\"[[:space:]]*:[[:space:]]*true"
' _ "$ROOT_DIR"

run_check "w42-t3: kira-run --w42-selftest" "$ROOT_DIR/build/kira-run" --w42-selftest
```

---

## 4. Bootable UEFI ISO Verification Spec

Verification runs in two tiers so headless/non-root CI sandboxes and full KVM/OVMF Linux hosts both enforce deterministic, honest gates without mocking missing host kernels or hypervisors.

### Tier A — Non-Root Offline Staging & Manifest Verification (Always Required in CI / Sandbox)

| Step | Command | Pass Criterion |
|---|---|---|
| 1. Build & Size Gate | `make -j$(nproc) && make size` | All 6 binaries built with `0` GCC 15 warnings (`-D_FORTIFY_SOURCE=3 -Werror`); 6-binary ELF total `<= 4,194,304 B` (`4.000 MiB`). |
| 2. Toolchain & Manifest Probe | `bash scripts/kira-build-iso.sh --check-toolchain --json` & `--dry-run-manifest` | Exit `0`; JSON reports `6/6` compiled `build/kira-*` binaries and honest host tool availability (`xorriso`, `mksquashfs`, `mkfs.erofs`, `grub-mkrescue`, `qemu-system-x86_64`). |
| 3. ISO Policy Integrity | `bash scripts/kira-build-iso.sh --w31-check` | Exit `0`; verifies `v0.1.0-alpha` version honesty, `<= 4,194,304 B` 6-binary cap, `/etc/kira/pwa-lockdown.conf` `0644` staging rule, and GRUB/systemd-boot UEFI+BIOS layout. |
| 4. Offline Rootfs Stage & Verify | `bash scripts/kira-build-iso.sh --stage-rootfs "$STAGE_DIR"` followed by `--verify-rootfs "$STAGE_DIR"` and `--verify-tree "$STAGE_DIR"` | Exit `0`; all 6 ELF64 binaries carry `7f454c4602` magic (including W42-T3-linked `/system/bin/kira-run`), `etc/os-release`, `boot/grub/grub.cfg`, `boot/loader/entries/kiraos.conf`, and `sha256sum -c --strict etc/kira/SHA256SUMS` pass with zero symlinks. |
| 5. QEMU Host/Command Preflight | `bash scripts/kira-qemu-boot.sh --check-host --json` & `--dry-run-json --with-tpm --gl-ci --assert-boot 30` | Exit `0`; validates OVMF/KVM/swtpm probe JSON and deterministic QEMU command-line generation (`-no-reboot`, `OVMF_CODE`, ephemeral `OVMF_VARS`, `virtio-gpu-gl` / `llvmpipe` fallback). |

### Tier B — Reproducible Bare-Metal / QEMU UEFI ISO Boot (Linux Host with `mmdebstrap`, `mksquashfs`/`mkfs.erofs`, `grub-mkrescue`, `xorriso`, `qemu-system-x86_64`, `OVMF`, `swtpm`)

1. **Deterministic ISO Build:**
   `SOURCE_DATE_EPOCH=1767225600 bash scripts/kira-build-iso.sh --profile gaming-desktop --rootfs-fmt squashfs --qemu-smoke 30`
   - Produces `build/KiraOS-v0.1.0-alpha-x86_64-uefi.iso` with `/system/bin/kira-init` as PID 1 and W42-T3-linked `/system/bin/kira-run` in the immutable rootfs.
   - Optional EROFS variant: `--rootfs-fmt erofs` (32-bit Zstd EROFS; 48-bit block addressing disabled).
2. **UEFI + TPM 2.0 Boot Gate:**
   `bash scripts/kira-qemu-boot.sh --iso build/KiraOS-v0.1.0-alpha-x86_64-uefi.iso --with-tpm --gl-ci --assert-boot 30`
   - Boots via OVMF UEFI firmware with ephemeral `OVMF_VARS.fd` and `swtpm` TPM 2.0 socket, asserts `kira-init` bring-up within `30s` under `-no-reboot`, and verifies `kira-run --w42-selftest` inside the booted guest.

---

## 5. Wave 42 Team 3 Multi-OS Parity Matrix

| Ecosystem | W42-T3 Module(s) | Key Capabilities | Security / Isolation Invariants | Verification Hooks |
|---|---|---|---|---|
| **macOS / iOS** (`.app`, `.dmg`, `.ipa`, Mach-O) | `kira_w42_dyld_fixup`, `kira_w42_metal_mesh` | Mach-O chained fixups / dyld4 rebasing; Metal 3 Mesh/ICB & Argument Buffer -> Vulkan 1.3 lowering | `O_NOFOLLOW` bundle traversal; **FairPlay fail-closed** (`KIRA_W42_FAIRPLAY_ERR_ENCRYPTED`); zero unverified exec | `Check 95a/95b`, `test_w42_t3_abi_apple.c`, `--w42-selftest` |
| **Windows** (`PE32+`, `.exe`, DX11/DX12) | `kira_w42_nt_abi` | PE32+ / NTSYNC sync-primitive & DX12 -> VKD3D-Proton / DXVK launch ABI bridge | `O_NOFOLLOW` Wine/Proton prefix confinement; seccomp-BPF + `NO_NEW_PRIVS`; strict `RLIMIT` caps | `Check 95a/95b`, `test_w42_t3_abi_apple.c`, `--w42-selftest` |
| **Android** (`.apk`, `.aab`, DEX/ART) | `kira_w42_android16k` | Android 15/16 **16 KiB (`16384` B)** ELF `PT_LOAD` page-alignment verifier; ART/Waydroid Binder bridge | Rejects misaligned native `.so` segments (`< 16384` B); namespace + Binder IPC boundary | `Check 95a/95b`, `test_w42_t3_io_android_vm.c`, `--w42-selftest` |
| **Linux** (Native ELF64, `.kira`) | `kira_w42_io_uring_rt`, `kira_w42_microvm_rt` | Async I/O ring portal dispatch; lightweight KVM/microVM & native sandbox orchestration | `O_NOFOLLOW` portal FDs; Landlock v6 + seccomp-BPF + strict `W^X` (`PR_SET_MDWE`); `0` hardcoded paths | `Check 95a/95b`, `test_w42_t3_io_android_vm.c`, UEFI ISO rootfs verify |
| **Web / PWA** (`https://`, `.pwa`) | `kira_w42_io_uring_rt`, `kira_w42_microvm_rt` | Isolated Chromium Ozone `--app` launch & portal-brokered file/I/O descriptors | Lockdown policy (`/etc/kira/pwa-lockdown.conf` `0644`, `--jitless`, zero-Wasm); per-app profile sandbox | `Check 95a/95b`, `test_w42_t3_io_android_vm.c`, `kira-build-iso.sh --w31-check` |
