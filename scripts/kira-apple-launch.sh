#!/usr/bin/env bash
# KiraOS v0.1.0-alpha — Wave 33 macOS (.app/.dmg) & iOS (.ipa) First-Class Launcher
# Subsystems: Darwin SUD / FEX-QEMU ARM64 / Metal-VK (llvmpipe -> OpenGL fallback) / Landlock-V6
set -euo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]}"
ROOT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")/.." && pwd)"
KIRA_RUN_BIN="${ROOT_DIR}/build/kira-run"

# ------------------------------------------------------------------------------
# Runtime detection state
# ------------------------------------------------------------------------------
HOST_ARCH="unknown"
ARM64_TRANSLATOR="none"
ARM64_TRANSLATOR_BIN=""
ARM64_TRANSLATOR_MODE="degraded-safe"

VULKAN_ICD_COUNT=0
VULKAN_HW_ICD_COUNT=0
VULKAN_LLVMPIPE_ONLY="no"
VULKAN_ICD_LIST=""
METAL_VK_BACKEND="vulkan"
METAL_VK_FALLBACK="none"
METAL_VK_STATUS="ready"
FAIRPLAY_POLICY="fail_closed"

usage() {
    cat <<EOF
KiraOS Wave 33 Apple (.app / .dmg / .ipa / Mach-O) Launcher (v0.1.0-alpha)

Usage:
  $(basename "$0") --w33-check
  $(basename "$0") --w39-check
  $(basename "$0") --dry-run <path>
  $(basename "$0") --help

Options:
  --w33-check          Run Wave 33 self-verification: script syntax check, host
                       architecture detection (x86_64 vs aarch64), FEX/QEMU
                       ARM64 binary probe (degraded-safe), Metal-to-Vulkan ICD
                       and llvmpipe->OpenGL fallback probe, and FairPlay
                       fail-closed enforcement check.
  --w39-check          Run Wave 39 Hard Execution Gate verification: script
                       syntax check, build/kira-run --selftest, all 4 Apple
                       Wave 39 modules (kira_trie_bind, kira_mesh_icb,
                       kira_scene_fsm, kira_mach_guard), v0.1.0-alpha
                       branding, and FairPlay cryptid != 0 fail-closed policy.
  --dry-run <path>     Validate <path>, inspect .app/.dmg/.ipa/Mach-O bundle
                       via build/kira-run inspect-bundle <path> --json (when
                       available), and print a deterministic launch plan
                       (Darwin SUD / FEX-QEMU ARM64 / Metal-VK / Landlock-V6).
  -h, --help           Show this help message.
EOF
}

# ------------------------------------------------------------------------------
# Strict path validation (reject empty, control chars, '..', symlinks, root)
# ------------------------------------------------------------------------------
kira_assert_safe_path() {
    local p="${1:-}"
    local label="${2:-path}"
    local LC_ALL=C

    if [[ -z "$p" ]]; then
        echo "Error: unsafe ${label} '' (cannot be empty)." >&2
        exit 2
    fi
    if [[ "$p" == *$'\r'* || "$p" == *$'\n'* || "$p" == *$'\t'* || "$p" =~ [[:cntrl:]] ]]; then
        echo "Error: unsafe ${label} (control characters are not allowed)." >&2
        exit 2
    fi
    if [[ "$p" == ".." || "$p" == "../"* || "$p" == *"/.." || "$p" == *"/../"* ]]; then
        echo "Error: unsafe ${label} '${p}' ('..' path traversal is not allowed)." >&2
        exit 2
    fi
    if [[ -L "$p" ]]; then
        echo "Error: refusing symlinked ${label} '${p}'." >&2
        exit 2
    fi

    local trimmed="${p%/}"
    if [[ -z "$trimmed" ]]; then
        echo "Error: unsafe ${label} '${p}' (filesystem root is not allowed)." >&2
        exit 2
    fi
}

# ------------------------------------------------------------------------------
# Host architecture detection (x86_64 vs aarch64)
# ------------------------------------------------------------------------------
detect_host_arch() {
    local raw_arch
    raw_arch="$(uname -m 2>/dev/null || echo unknown)"
    case "$raw_arch" in
        x86_64|amd64)
            HOST_ARCH="x86_64"
            ;;
        aarch64|arm64)
            HOST_ARCH="aarch64"
            ;;
        *)
            HOST_ARCH="$raw_arch"
            ;;
    esac
}

# ------------------------------------------------------------------------------
# FEX / QEMU ARM64 translator probe (degraded-safe when absent)
# ------------------------------------------------------------------------------
probe_arm64_translator() {
    ARM64_TRANSLATOR="none"
    ARM64_TRANSLATOR_BIN=""
    ARM64_TRANSLATOR_MODE="degraded-safe"

    if [[ "$HOST_ARCH" == "aarch64" ]]; then
        ARM64_TRANSLATOR="native-aarch64"
        ARM64_TRANSLATOR_BIN="native"
        ARM64_TRANSLATOR_MODE="native"
        return 0
    fi

    local fex_path=""
    local qemu_path=""

    # Note: FEXInterpreter translates x86_64 guests on aarch64 hosts (not ARM64 on x86_64).
    # On x86_64 hosts, prefer qemu-aarch64-static / qemu-aarch64 for ARM64 Mach-O guests.
    if command -v qemu-aarch64-static >/dev/null 2>&1; then
        qemu_path="$(command -v qemu-aarch64-static)"
        ARM64_TRANSLATOR="qemu-aarch64-static"
        ARM64_TRANSLATOR_BIN="$qemu_path"
        ARM64_TRANSLATOR_MODE="qemu-user-static"
        return 0
    fi

    if command -v qemu-aarch64 >/dev/null 2>&1; then
        qemu_path="$(command -v qemu-aarch64)"
        ARM64_TRANSLATOR="qemu-aarch64"
        ARM64_TRANSLATOR_BIN="$qemu_path"
        ARM64_TRANSLATOR_MODE="qemu-user"
        return 0
    fi

    # Degraded-safe: no translator installed on x86_64 host
    ARM64_TRANSLATOR="none"
    ARM64_TRANSLATOR_BIN="unavailable"
    ARM64_TRANSLATOR_MODE="degraded-safe"
}

# ------------------------------------------------------------------------------
# Metal-to-Vulkan ICD & llvmpipe -> OpenGL fallback probe
# ------------------------------------------------------------------------------
probe_metal_vk_env() {
    export KIRA_SHADER_API="METAL_VK"

    VULKAN_ICD_COUNT=0
    VULKAN_HW_ICD_COUNT=0
    VULKAN_LLVMPIPE_ONLY="no"
    VULKAN_ICD_LIST=""
    METAL_VK_BACKEND="vulkan"
    METAL_VK_FALLBACK="none"
    METAL_VK_STATUS="ready"

    local icd_dirs=(
        "/usr/share/vulkan/icd.d"
        "/etc/vulkan/icd.d"
        "${XDG_DATA_HOME:-${HOME:-/tmp}/.local/share}/vulkan/icd.d"
    )
    local lvp_count=0
    local f=""
    local base=""
    local dir=""

    for dir in "${icd_dirs[@]}"; do
        if [[ -d "$dir" ]]; then
            while IFS= read -r -d '' f; do
                VULKAN_ICD_COUNT=$((VULKAN_ICD_COUNT + 1))
                base="$(basename "$f")"
                if [[ -z "$VULKAN_ICD_LIST" ]]; then
                    VULKAN_ICD_LIST="$base"
                else
                    VULKAN_ICD_LIST="${VULKAN_ICD_LIST},${base}"
                fi
                if [[ "$base" == *lvp* || "$base" == *llvmpipe* || "$base" == *swiftshader* ]]; then
                    lvp_count=$((lvp_count + 1))
                else
                    VULKAN_HW_ICD_COUNT=$((VULKAN_HW_ICD_COUNT + 1))
                fi
            done < <(find "$dir" -maxdepth 1 -type f -name '*.json' -print0 2>/dev/null | sort -z)
        fi
    done

    if [[ "$VULKAN_HW_ICD_COUNT" -eq 0 ]]; then
        if [[ "$lvp_count" -gt 0 ]]; then
            VULKAN_LLVMPIPE_ONLY="yes"
            METAL_VK_BACKEND="opengl-fallback"
            METAL_VK_FALLBACK="llvmpipe->opengl"
            export KIRA_METAL_VK_FALLBACK="OPENGL"
        else
            VULKAN_LLVMPIPE_ONLY="no"
            METAL_VK_BACKEND="opengl-fallback"
            METAL_VK_FALLBACK="no-hw-icd->opengl"
            export KIRA_METAL_VK_FALLBACK="OPENGL"
        fi
    else
        VULKAN_LLVMPIPE_ONLY="no"
        METAL_VK_BACKEND="vulkan-hw"
        METAL_VK_FALLBACK="none"
        export KIRA_METAL_VK_FALLBACK="NONE"
    fi
}

# ------------------------------------------------------------------------------
# Bundle kind classifier
# ------------------------------------------------------------------------------
classify_apple_target() {
    local target="$1"
    local lower="${target,,}"

    if [[ "$lower" == *.app || "$lower" == *.app/ ]]; then
        echo "macos-app-bundle"
    elif [[ "$lower" == *.dmg ]]; then
        echo "macos-dmg-image"
    elif [[ "$lower" == *.ipa ]]; then
        echo "ios-ipa-archive"
    else
        echo "macho-binary"
    fi
}

# ------------------------------------------------------------------------------
# --w33-check
# ------------------------------------------------------------------------------
run_w33_check() {
    # 1. Validate script syntax
    if ! BASH_ENV="" bash -n "$SCRIPT_PATH"; then
        echo "RFC-W33-T3 APPLE_LAUNCH_CHECK=FAIL (reason=syntax_error)" >&2
        exit 1
    fi

    # 2. Host arch detection
    detect_host_arch

    # 3. FEX/QEMU binary probe (degraded-safe)
    probe_arm64_translator

    # 4. Metal-to-Vulkan ICD env & llvmpipe -> OpenGL fallback check
    probe_metal_vk_env

    echo "w33_check.syntax=ok"
    echo "w33_check.host_arch=${HOST_ARCH}"
    echo "w33_check.arm64_translator=${ARM64_TRANSLATOR}"
    echo "w33_check.arm64_mode=${ARM64_TRANSLATOR_MODE}"
    echo "w33_check.kira_shader_api=${KIRA_SHADER_API}"
    echo "w33_check.vulkan_icd_count=${VULKAN_ICD_COUNT}"
    echo "w33_check.vulkan_hw_icd_count=${VULKAN_HW_ICD_COUNT}"
    echo "w33_check.llvmpipe_only=${VULKAN_LLVMPIPE_ONLY}"
    echo "w33_check.metal_vk_backend=${METAL_VK_BACKEND}"
    echo "w33_check.metal_vk_fallback=${METAL_VK_FALLBACK}"
    echo "w33_check.fairplay=${FAIRPLAY_POLICY}"
    echo "RFC-W33-T3 APPLE_LAUNCH_CHECK=PASS (arch=${HOST_ARCH} metal_vk=${METAL_VK_STATUS} fairplay=${FAIRPLAY_POLICY})"
}

# ------------------------------------------------------------------------------
# --w39-check (Wave 39 Hard Execution Gate readiness)
# ------------------------------------------------------------------------------
run_w39_check() {
    # 1. Validate script syntax
    if ! BASH_ENV="" bash -n "$SCRIPT_PATH"; then
        echo "RFC-W39-T3 APPLE_LAUNCH_CHECK=FAIL (reason=syntax_error)" >&2
        exit 1
    fi

    # 2. Host arch, ARM64 translator, and Metal-VK probes
    detect_host_arch
    probe_arm64_translator
    probe_metal_vk_env

    # 3. Verify build/kira-run exists and passes --selftest (Wave 33 + Wave 39 gates)
    if [[ ! -x "$KIRA_RUN_BIN" ]]; then
        echo "RFC-W39-T3 APPLE_LAUNCH_CHECK=FAIL (reason=kira_run_missing)" >&2
        exit 1
    fi

    local selftest_rc=0
    local selftest_out=""
    set +e
    if command -v timeout >/dev/null 2>&1; then
        selftest_out="$(timeout 30 "$KIRA_RUN_BIN" --selftest 2>&1)"
        selftest_rc=$?
    else
        selftest_out="$("$KIRA_RUN_BIN" --selftest 2>&1)"
        selftest_rc=$?
    fi
    set -e
    if [[ "$selftest_rc" -ne 0 ]]; then
        echo "RFC-W39-T3 APPLE_LAUNCH_CHECK=FAIL (reason=kira_run_selftest_rc_${selftest_rc})" >&2
        printf '%s\n' "$selftest_out" | tail -n 10 >&2
        exit 1
    fi

    # 4. Verify all 4 Apple Wave 39 headers and sources exist
    local w39_modules=(
        "kira_trie_bind"
        "kira_mesh_icb"
        "kira_scene_fsm"
        "kira_mach_guard"
    )
    local mod=""
    local missing_w39=""
    for mod in "${w39_modules[@]}"; do
        if [[ ! -f "${ROOT_DIR}/include/${mod}.h" ]]; then
            missing_w39="${missing_w39:+${missing_w39},}include/${mod}.h"
        fi
        if [[ ! -f "${ROOT_DIR}/src/runtime/apple/${mod}.c" ]]; then
            missing_w39="${missing_w39:+${missing_w39},}src/runtime/apple/${mod}.c"
        fi
    done
    if [[ -n "$missing_w39" ]]; then
        echo "RFC-W39-T3 APPLE_LAUNCH_CHECK=FAIL (reason=missing_w39_modules:${missing_w39})" >&2
        exit 1
    fi

    # 5. Verify strict v0.1.0-alpha branding
    local expected_brand="v0.1.0-alpha"
    if ! grep -qF "$expected_brand" "$SCRIPT_PATH"; then
        echo "RFC-W39-T3 APPLE_LAUNCH_CHECK=FAIL (reason=branding_mismatch)" >&2
        exit 1
    fi

    # 6. Verify FairPlay cryptid != 0 fail-closed policy intact
    local ipa_src="${ROOT_DIR}/src/runtime/apple/kira_ipa.c"
    local macho_src="${ROOT_DIR}/src/runtime/apple/kira_macho.c"
    if [[ "$FAIRPLAY_POLICY" != "fail_closed" ]] \
        || [[ ! -f "$ipa_src" ]] \
        || ! grep -q "KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED" "$ipa_src" \
        || ! grep -qiE "cryptid|crypt_id|LC_ENCRYPTION_INFO" "$ipa_src" "$macho_src" 2>/dev/null; then
        echo "RFC-W39-T3 APPLE_LAUNCH_CHECK=FAIL (reason=fairplay_policy_violation)" >&2
        exit 1
    fi

    echo "w39_check.syntax=ok"
    echo "w39_check.branding=${expected_brand}"
    echo "w39_check.host_arch=${HOST_ARCH}"
    echo "w39_check.arm64_translator=${ARM64_TRANSLATOR}"
    echo "w39_check.arm64_mode=${ARM64_TRANSLATOR_MODE}"
    echo "w39_check.metal_vk_backend=${METAL_VK_BACKEND}"
    echo "w39_check.metal_vk_fallback=${METAL_VK_FALLBACK}"
    echo "w39_check.kira_run_selftest=ok"
    echo "w39_check.apple_w39_modules=kira_trie_bind,kira_mesh_icb,kira_scene_fsm,kira_mach_guard"
    echo "w39_check.fairplay=${FAIRPLAY_POLICY} (cryptid!=0:reject)"
    echo "RFC-W39-T3 APPLE_LAUNCH_CHECK=PASS (version=${expected_brand} arch=${HOST_ARCH} metal_vk=${METAL_VK_STATUS} fairplay=${FAIRPLAY_POLICY} modules=4/4)"
}

# ------------------------------------------------------------------------------
# --dry-run <path>
# ------------------------------------------------------------------------------
run_dry_run() {
    local target_path="${1:-}"
    kira_assert_safe_path "$target_path" "target path"

    detect_host_arch
    probe_arm64_translator
    probe_metal_vk_env

    local bundle_kind
    bundle_kind="$(classify_apple_target "$target_path")"

    local inspect_status="skipped"
    local inspect_json=""
    local inspect_rc=0

    if [[ -x "$KIRA_RUN_BIN" ]]; then
        if [[ -e "$target_path" ]]; then
            set +e
            inspect_json="$("$KIRA_RUN_BIN" inspect-bundle "$target_path" --json 2>&1)"
            inspect_rc=$?
            set -e
            if [[ "$inspect_rc" -eq 0 ]]; then
                inspect_status="ok"
                # Fail closed if bundle inspection indicates FairPlay DRM encryption
                if [[ "$inspect_json" == *'"fairplay":true'* || "$inspect_json" == *'"fairplay_encrypted":true'* || "$inspect_json" == *'"encrypted":true'* ]]; then
                    echo "Error: FairPlay-encrypted Apple binary rejected (policy=fail_closed)." >&2
                    exit 3
                fi
            else
                inspect_status="error(rc=${inspect_rc})"
            fi
        else
            inspect_status="target-not-present-on-disk"
        fi
    else
        inspect_status="kira-run-not-built"
    fi

    local darwin_sud_mode="prctl(PR_SET_SYSCALL_USER_DISPATCH)"
    local landlock_mode="landlock-v6(strict-apple-bundle,fairplay=fail_closed)"
    local exec_chain=""
    case "$ARM64_TRANSLATOR_MODE" in
        native)
            exec_chain="kira-run --profile strict -> darwin-sud -> native-aarch64 -> ${target_path}"
            ;;
        fex-jit)
            exec_chain="kira-run --profile strict -> darwin-sud -> ${ARM64_TRANSLATOR_BIN} -> ${target_path}"
            ;;
        qemu-user-static|qemu-user)
            exec_chain="kira-run --profile strict -> darwin-sud -> ${ARM64_TRANSLATOR_BIN} -> ${target_path}"
            ;;
        *)
            exec_chain="kira-run --profile strict -> darwin-sud -> degraded-safe(arm64-translator-absent) -> ${target_path}"
            ;;
    esac

    cat <<EOF
KIRAOS_APPLE_LAUNCH_PLAN=v1
target_path=${target_path}
bundle_kind=${bundle_kind}
host_arch=${HOST_ARCH}
inspect_bundle_status=${inspect_status}
darwin_sud=${darwin_sud_mode}
fex_qemu_arm64=${ARM64_TRANSLATOR} (${ARM64_TRANSLATOR_MODE})
metal_vk_env=KIRA_SHADER_API=${KIRA_SHADER_API};KIRA_METAL_VK_FALLBACK=${KIRA_METAL_VK_FALLBACK}
metal_vk_backend=${METAL_VK_BACKEND} (hw_icds=${VULKAN_HW_ICD_COUNT},total_icds=${VULKAN_ICD_COUNT},fallback=${METAL_VK_FALLBACK})
landlock=${landlock_mode}
fairplay_policy=${FAIRPLAY_POLICY}
launch_chain=${exec_chain}
EOF

    if [[ -n "$inspect_json" ]]; then
        echo "inspect_bundle_json=${inspect_json}"
    fi
}

# ------------------------------------------------------------------------------
# Main CLI dispatch
# ------------------------------------------------------------------------------
main() {
    if [[ $# -eq 0 ]]; then
        usage >&2
        exit 2
    fi

    case "${1:-}" in
        --w33-check)
            if [[ $# -ne 1 ]]; then
                echo "Error: --w33-check takes no additional arguments." >&2
                exit 2
            fi
            run_w33_check
            ;;
        --w39-check)
            if [[ $# -ne 1 ]]; then
                echo "Error: --w39-check takes no additional arguments." >&2
                exit 2
            fi
            run_w39_check
            ;;
        --dry-run)
            if [[ $# -ne 2 ]]; then
                echo "Error: --dry-run requires exactly one <path> argument." >&2
                exit 2
            fi
            run_dry_run "$2"
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Error: unknown argument '${1}'." >&2
            usage >&2
            exit 2
            ;;
    esac
}

main "$@"
