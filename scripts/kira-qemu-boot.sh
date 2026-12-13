#!/usr/bin/env bash
# kira-qemu-boot.sh — QEMU/KVM + OVMF UEFI + swtpm Boot Runner for KiraOS v0.1.0-alpha
# Supports UEFI ISO boot (-cdrom) and direct kernel/initramfs boot (-kernel/-initrd),
# KVM/TCG auto-detection, OVMF UEFI firmware auto-detection with ephemeral per-run OVMF_VARS.fd,
# --with-tpm (swtpm TPM 2.0 emulator), --assert-boot <timeout_sec> (-no-reboot CI boot gate),
# --headless serial console, --gl-ci headless CI graphics (virtio-gpu-gl + egl-headless with
# llvmpipe fallback), --check-host [--json] host readiness probing, and zero-dependency
# --dry-run / --dry-run-json command and host inspection.
set -euo pipefail

KIRA_VERSION="v0.1.0-alpha"
KIRA_ARCH="x86_64"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

DEFAULT_ISO="${ROOT_DIR}/build/KiraOS-${KIRA_VERSION}-${KIRA_ARCH}-uefi.iso"
DEFAULT_MEMORY_MB="4096"
DEFAULT_SMP="4"
DEFAULT_APPEND="root=/dev/ram0 rw init=/system/bin/kira-init"

DRY_RUN=0
DRY_RUN_JSON=0
HEADLESS=0
GL_CI=0
CHECK_HOST=0
JSON_OUTPUT=0
WITH_TPM=0
ASSERT_BOOT_TIMEOUT=""
BOOT_MODE="iso"
ISO_PATH=""
KERNEL_PATH=""
INITRAMFS_PATH=""
OVMF_OVERRIDE=""
MEMORY_MB="${DEFAULT_MEMORY_MB}"
SMP_CORES="${DEFAULT_SMP}"
EXTRA_APPEND=""

RUN_TMPDIR=""
SWTPM_PID=""
OVMF_VARS_SRC=""
OVMF_VARS_COPY=""
TPM_STATE_DIR=""
TPM_SOCK=""
SWTPM_CMD=()
GL_CI_RENDERER=""
GL_CI_DRI_STATUS=""
GL_CI_SOFTWARE_FALLBACK=0

cleanup() {
  if [[ -n "${SWTPM_PID:-}" ]] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
    kill "${SWTPM_PID}" 2>/dev/null || true
    wait "${SWTPM_PID}" 2>/dev/null || true
  fi
  if [[ -n "${RUN_TMPDIR:-}" && -d "${RUN_TMPDIR}" && ! -L "${RUN_TMPDIR}" ]]; then
    rm -rf -- "${RUN_TMPDIR}"
  fi
}
trap cleanup EXIT INT TERM

usage() {
  cat <<EOF
Usage: $(basename -- "$0") [OPTIONS]

QEMU/KVM + OVMF UEFI boot runner for KiraOS ${KIRA_VERSION} (${KIRA_ARCH}).

Modes:
  --iso <path>                   Boot UEFI ISO image (default: ${DEFAULT_ISO})
  --kernel <vmlinuz>             Boot Linux kernel directly (requires --initramfs)
  --initramfs <cpio.gz>          Boot initramfs archive directly (requires --kernel)
  --check-host                   Probe host QEMU, KVM (/dev/kvm), OVMF, swtpm, and xorriso readiness

Options:
  --json                         Emit machine-readable JSON output (use with --check-host)
  --dry-run                      Print full qemu-system-x86_64 (and swtpm) command and exit 0
                                 (succeeds even when qemu-system-x86_64 or swtpm is not installed)
  --dry-run-json                 Probe QEMU, /dev/kvm, OVMF paths, and accel mode; print compact JSON and exit 0
  --headless                     Attach serial console (-display none -serial mon:stdio)
  --gl-ci                        Headless CI GL graphics (-device virtio-gpu-gl -display egl-headless;
                                 falls back to llvmpipe software renderer hint when /dev/dri/renderD128 is absent)
  --with-tpm                     Attach swtpm TPM 2.0 emulator (chardev socket + tpm-tis device)
  --assert-boot <timeout_sec>    Deterministic CI boot gate: positive integer timeout (1..86400s)
                                 and appends -no-reboot to QEMU arguments
  --memory <MB>                  Guest RAM in MiB, 256..65536 (default: ${DEFAULT_MEMORY_MB})
  --smp <count>                  Guest vCPU count, 1..64 (default: ${DEFAULT_SMP})
  --ovmf <path>                  Explicit path to OVMF UEFI firmware image (no commas)
  --append <args>                Extra kernel command-line parameters (kernel mode)
  -h, --help                     Show this help message and exit

Examples:
  $(basename -- "$0") --check-host
  $(basename -- "$0") --check-host --json
  $(basename -- "$0") --dry-run
  $(basename -- "$0") --dry-run-json
  $(basename -- "$0") --dry-run --headless
  $(basename -- "$0") --dry-run --with-tpm --assert-boot 30
  $(basename -- "$0") --dry-run --gl-ci --assert-boot 30
  $(basename -- "$0") --iso build/KiraOS-${KIRA_VERSION}-${KIRA_ARCH}-uefi.iso
  $(basename -- "$0") --kernel /boot/vmlinuz --initramfs build/kiraos-initramfs.cpio.gz --headless
EOF
}

print_qemu_install_instructions() {
  cat >&2 <<'EOF'
[kira-qemu-boot] ERROR: 'qemu-system-x86_64' was not found in PATH.

Install QEMU and OVMF UEFI firmware for your platform:
  Debian / Ubuntu:  sudo apt-get update && sudo apt-get install -y qemu-system-x86 ovmf
  Fedora / RHEL:    sudo dnf install -y qemu-system-x86 edk2-ovmf
  Arch Linux:       sudo pacman -S --needed qemu-full edk2-ovmf
  openSUSE:         sudo zypper install -y qemu-x86 qemu-ovmf-x86_64
  macOS (Homebrew): brew install qemu

Tip: Run with '--dry-run' to inspect the generated QEMU command without launching.
EOF
}

print_ovmf_install_instructions() {
  cat >&2 <<'EOF'
[kira-qemu-boot] ERROR: OVMF UEFI firmware image was not found on this host.

Install OVMF firmware or pass '--ovmf <path/to/OVMF_CODE.fd>':
  Debian / Ubuntu:  sudo apt-get install -y ovmf
  Fedora / RHEL:    sudo dnf install -y edk2-ovmf
  Arch Linux:       sudo pacman -S --needed edk2-ovmf
EOF
}

print_swtpm_install_instructions() {
  cat >&2 <<'EOF'
[kira-qemu-boot] ERROR: 'swtpm' was not found in PATH (required by --with-tpm).

Install swtpm (TPM 2.0 emulator) for your platform:
  Debian / Ubuntu:  sudo apt-get update && sudo apt-get install -y swtpm swtpm-tools
  Fedora / RHEL:    sudo dnf install -y swtpm swtpm-tools
  Arch Linux:       sudo pacman -S --needed swtpm
  openSUSE:         sudo zypper install -y swtpm

Tip: Run with '--dry-run --with-tpm' to inspect the planned swtpm and QEMU commands without launching.
EOF
}

detect_ovmf_firmware() {
  if [[ -n "${OVMF_OVERRIDE}" ]]; then
    printf '%s\n' "${OVMF_OVERRIDE}"
    return 0
  fi

  local candidates=(
    "/usr/share/OVMF/OVMF_CODE_4M.fd"
    "/usr/share/OVMF/OVMF_CODE.fd"
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd"
    "/usr/share/edk2/x64/OVMF_CODE.fd"
    "/usr/share/edk2-ovmf/x64/OVMF_CODE.fd"
    "/usr/share/qemu/OVMF.fd"
    "/usr/share/ovmf/OVMF.fd"
    "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
    "/usr/local/share/qemu/edk2-x86_64-code.fd"
  )

  local path
  for path in "${candidates[@]}"; do
    if [[ -r "${path}" ]]; then
      printf '%s\n' "${path}"
      return 0
    fi
  done

  # Fallback glob over standard OVMF_CODE*.fd directories
  local glob_path
  for glob_path in /usr/share/OVMF/OVMF_CODE*.fd /usr/share/edk2/x64/OVMF_CODE*.fd /usr/share/edk2-ovmf/x64/OVMF_CODE*.fd; do
    if [[ -r "${glob_path}" ]]; then
      printf '%s\n' "${glob_path}"
      return 0
    fi
  done

  return 1
}

detect_ovmf_vars() {
  local code_path="${1:-}"
  if [[ -n "${code_path}" ]]; then
    local code_dir
    code_dir="$(dirname -- "${code_path}")"
    local sibling_candidates=(
      "${code_path/OVMF_CODE/OVMF_VARS}"
      "${code_dir}/OVMF_VARS_4M.fd"
      "${code_dir}/OVMF_VARS.4m.fd"
      "${code_dir}/OVMF_VARS.fd"
    )
    local sib
    for sib in "${sibling_candidates[@]}"; do
      if [[ "${sib}" != "${code_path}" && -r "${sib}" ]]; then
        printf '%s\n' "${sib}"
        return 0
      fi
    done
  fi

  local candidates=(
    "/usr/share/OVMF/OVMF_VARS_4M.fd"
    "/usr/share/OVMF/OVMF_VARS.fd"
    "/usr/share/edk2/x64/OVMF_VARS.4m.fd"
    "/usr/share/edk2/x64/OVMF_VARS.fd"
    "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd"
    "/usr/share/qemu/OVMF_VARS.fd"
    "/usr/share/ovmf/OVMF_VARS.fd"
    "/opt/homebrew/share/qemu/edk2-i386-vars.fd"
    "/usr/local/share/qemu/edk2-i386-vars.fd"
  )

  local path
  for path in "${candidates[@]}"; do
    if [[ -r "${path}" ]]; then
      printf '%s\n' "${path}"
      return 0
    fi
  done

  local glob_path
  for glob_path in /usr/share/OVMF/OVMF_VARS*.fd /usr/share/edk2/x64/OVMF_VARS*.fd /usr/share/edk2-ovmf/x64/OVMF_VARS*.fd; do
    if [[ -r "${glob_path}" ]]; then
      printf '%s\n' "${glob_path}"
      return 0
    fi
  done

  return 1
}

run_check_host() {
  local qemu_present="false"
  local qemu_available="false"
  local qemu_path="missing"
  if command -v qemu-system-x86_64 >/dev/null 2>&1; then
    qemu_present="true"
    qemu_available="true"
    qemu_path="$(command -v qemu-system-x86_64)"
  fi

  local kvm_present="false"
  local kvm_readable="false"
  local kvm_detail="absent"
  if [[ -e /dev/kvm && -r /dev/kvm ]]; then
    kvm_present="true"
    if [[ -w /dev/kvm ]]; then
      kvm_readable="true"
      kvm_detail="/dev/kvm (rw)"
    else
      kvm_detail="/dev/kvm (r-only)"
    fi
  elif [[ -e /dev/kvm ]]; then
    kvm_detail="/dev/kvm (not readable)"
  fi

  local ovmf_present="false"
  local ovmf_found="false"
  local ovmf_path="not found"
  local detected_ovmf=""
  if [[ -n "${OVMF_OVERRIDE}" ]]; then
    if [[ -r "${OVMF_OVERRIDE}" ]]; then
      ovmf_present="true"
      ovmf_found="true"
      ovmf_path="${OVMF_OVERRIDE}"
    else
      ovmf_path="${OVMF_OVERRIDE} (unreadable)"
    fi
  elif [[ -r /usr/share/OVMF/OVMF_CODE.fd ]]; then
    ovmf_present="true"
    ovmf_found="true"
    ovmf_path="/usr/share/OVMF/OVMF_CODE.fd"
  elif [[ -r /usr/share/ovmf/OVMF.fd ]]; then
    ovmf_present="true"
    ovmf_found="true"
    ovmf_path="/usr/share/ovmf/OVMF.fd"
  elif detected_ovmf="$(detect_ovmf_firmware)"; then
    ovmf_present="true"
    ovmf_found="true"
    ovmf_path="${detected_ovmf}"
  fi

  local swtpm_present="false"
  local swtpm_path="missing"
  if command -v swtpm >/dev/null 2>&1; then
    swtpm_present="true"
    swtpm_path="$(command -v swtpm)"
  fi

  local xorriso_present="false"
  local xorriso_path="missing"
  if command -v xorriso >/dev/null 2>&1; then
    xorriso_present="true"
    xorriso_path="$(command -v xorriso)"
  fi

  local can_boot_vm="false"
  if [[ "${qemu_available}" == "true" && "${ovmf_found}" == "true" ]]; then
    can_boot_vm="true"
  fi

  local semver="${KIRA_VERSION#v}"
  if [[ "${JSON_OUTPUT}" -eq 1 ]]; then
    printf '{"version":"%s","qemu_present":%s,"qemu_available":%s,"kvm_present":%s,"kvm_readable":%s,"ovmf_present":%s,"ovmf_found":%s,"swtpm_present":%s,"xorriso_present":%s,"can_boot_vm":%s}\n' \
      "${semver}" "${qemu_present}" "${qemu_available}" "${kvm_present}" "${kvm_readable}" "${ovmf_present}" "${ovmf_found}" "${swtpm_present}" "${xorriso_present}" "${can_boot_vm}"
  else
    echo "[kira-qemu-boot] KiraOS ${KIRA_VERSION} (${KIRA_ARCH}) — HOST CHECK"
    echo "[kira-qemu-boot] QEMU        : ${qemu_available} (${qemu_path})"
    echo "[kira-qemu-boot] KVM         : ${kvm_readable} (${kvm_detail})"
    echo "[kira-qemu-boot] OVMF        : ${ovmf_found} (${ovmf_path})"
    echo "[kira-qemu-boot] swtpm       : ${swtpm_present} (${swtpm_path})"
    echo "[kira-qemu-boot] xorriso     : ${xorriso_present} (${xorriso_path})"
    echo "[kira-qemu-boot] can_boot_vm : ${can_boot_vm}"
  fi
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

json_str_or_null() {
  if [[ -n "$1" ]]; then
    printf '"%s"' "$(json_escape "$1")"
  else
    printf 'null'
  fi
}

run_dry_run_json() {
  local qemu_available="false"
  local qemu_path=""
  if command -v qemu-system-x86_64 >/dev/null 2>&1; then
    qemu_available="true"
    qemu_path="$(command -v qemu-system-x86_64)"
  fi

  local kvm_exists="false"
  local kvm_readable="false"
  local kvm_writable="false"
  local kvm_accessible="false"
  local accel="tcg"
  if [[ -e /dev/kvm ]]; then
    kvm_exists="true"
  fi
  if [[ -r /dev/kvm ]]; then
    kvm_readable="true"
  fi
  if [[ -w /dev/kvm ]]; then
    kvm_writable="true"
  fi
  if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    kvm_accessible="true"
    accel="kvm"
  fi

  local ovmf_p1="/usr/share/OVMF/OVMF_CODE.fd"
  local ovmf_p2="/usr/share/OVMF/OVMF_CODE_4M.fd"
  local ovmf_p3="/usr/share/qemu/OVMF.fd"
  local ovmf_p1_ok="false"
  local ovmf_p2_ok="false"
  local ovmf_p3_ok="false"
  local ovmf_found="false"
  local ovmf_path=""

  if [[ -r "${ovmf_p1}" ]]; then
    ovmf_p1_ok="true"
  fi
  if [[ -r "${ovmf_p2}" ]]; then
    ovmf_p2_ok="true"
  fi
  if [[ -r "${ovmf_p3}" ]]; then
    ovmf_p3_ok="true"
  fi

  if [[ -n "${OVMF_OVERRIDE}" ]]; then
    if [[ ! -L "${OVMF_OVERRIDE}" && -r "${OVMF_OVERRIDE}" ]]; then
      ovmf_found="true"
      ovmf_path="${OVMF_OVERRIDE}"
    fi
  elif [[ "${ovmf_p1_ok}" == "true" ]]; then
    ovmf_found="true"
    ovmf_path="${ovmf_p1}"
  elif [[ "${ovmf_p2_ok}" == "true" ]]; then
    ovmf_found="true"
    ovmf_path="${ovmf_p2}"
  elif [[ "${ovmf_p3_ok}" == "true" ]]; then
    ovmf_found="true"
    ovmf_path="${ovmf_p3}"
  fi

  local can_boot_vm="false"
  if [[ "${qemu_available}" == "true" && "${ovmf_found}" == "true" ]]; then
    can_boot_vm="true"
  fi

  printf '{"version":"%s","arch":"%s","dry_run":true,"qemu_binary":"qemu-system-x86_64","qemu_available":%s,"qemu_path":%s,"kvm_path":"/dev/kvm","kvm_exists":%s,"kvm_readable":%s,"kvm_writable":%s,"kvm_accessible":%s,"accel":"%s","ovmf_found":%s,"ovmf_path":%s,"ovmf_probes":{"%s":%s,"%s":%s,"%s":%s},"can_boot_vm":%s}\n'     "$(json_escape "${KIRA_VERSION}")"     "$(json_escape "${KIRA_ARCH}")"     "${qemu_available}"     "$(json_str_or_null "${qemu_path}")"     "${kvm_exists}"     "${kvm_readable}"     "${kvm_writable}"     "${kvm_accessible}"     "${accel}"     "${ovmf_found}"     "$(json_str_or_null "${ovmf_path}")"     "${ovmf_p1}" "${ovmf_p1_ok}"     "${ovmf_p2}" "${ovmf_p2_ok}"     "${ovmf_p3}" "${ovmf_p3_ok}"     "${can_boot_vm}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-host)
      CHECK_HOST=1
      shift
      ;;
    --json)
      JSON_OUTPUT=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --dry-run-json)
      DRY_RUN_JSON=1
      shift
      ;;
    --headless)
      HEADLESS=1
      shift
      ;;
    --gl-ci)
      GL_CI=1
      shift
      ;;
    --with-tpm)
      WITH_TPM=1
      shift
      ;;
    --assert-boot)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --assert-boot requires a positive integer timeout in seconds." >&2
        exit 2
      fi
      ASSERT_BOOT_TIMEOUT="$2"
      shift 2
      ;;
    --iso)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --iso requires a path argument." >&2
        exit 2
      fi
      ISO_PATH="$2"
      BOOT_MODE="iso"
      shift 2
      ;;
    --kernel)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --kernel requires a path argument." >&2
        exit 2
      fi
      KERNEL_PATH="$2"
      BOOT_MODE="kernel"
      shift 2
      ;;
    --initramfs)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --initramfs requires a path argument." >&2
        exit 2
      fi
      INITRAMFS_PATH="$2"
      BOOT_MODE="kernel"
      shift 2
      ;;
    --memory)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --memory requires a numeric MiB value." >&2
        exit 2
      fi
      MEMORY_MB="$2"
      shift 2
      ;;
    --smp)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --smp requires a numeric vCPU count." >&2
        exit 2
      fi
      SMP_CORES="$2"
      shift 2
      ;;
    --ovmf)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --ovmf requires a firmware path." >&2
        exit 2
      fi
      OVMF_OVERRIDE="$2"
      shift 2
      ;;
    --append)
      if [[ $# -lt 2 ]]; then
        echo "[kira-qemu-boot] ERROR: --append requires a kernel command-line string." >&2
        exit 2
      fi
      EXTRA_APPEND="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[kira-qemu-boot] ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "${JSON_OUTPUT}" -eq 1 && "${CHECK_HOST}" -eq 0 ]]; then
  echo "[kira-qemu-boot] ERROR: --json requires --check-host." >&2
  exit 2
fi

if [[ "${CHECK_HOST}" -eq 1 ]]; then
  run_check_host
  exit 0
fi

if [[ "${DRY_RUN_JSON}" -eq 1 ]]; then
  run_dry_run_json
  exit 0
fi

# Validate numeric resource limits [QEMU-W4-1]
if [[ ! "${MEMORY_MB}" =~ ^0*([0-9]+)$ ]] || [[ "${#BASH_REMATCH[1]}" -gt 5 ]] || (( 10#${BASH_REMATCH[1]} < 256 || 10#${BASH_REMATCH[1]} > 65536 )); then
  echo "[kira-qemu-boot] ERROR: --memory must be an integer between 256 and 65536 MiB (got: '${MEMORY_MB}')." >&2
  exit 2
fi
MEMORY_MB="$((10#${BASH_REMATCH[1]}))"

if [[ ! "${SMP_CORES}" =~ ^0*([0-9]+)$ ]] || [[ "${#BASH_REMATCH[1]}" -gt 2 ]] || (( 10#${BASH_REMATCH[1]} < 1 || 10#${BASH_REMATCH[1]} > 64 )); then
  echo "[kira-qemu-boot] ERROR: --smp must be an integer between 1 and 64 (got: '${SMP_CORES}')." >&2
  exit 2
fi
SMP_CORES="$((10#${BASH_REMATCH[1]}))"

# Validate --assert-boot timeout [T3-W14-B]
if [[ -n "${ASSERT_BOOT_TIMEOUT}" ]]; then
  if [[ ! "${ASSERT_BOOT_TIMEOUT}" =~ ^0*([0-9]+)$ ]] || [[ "${#BASH_REMATCH[1]}" -gt 5 ]] || (( 10#${BASH_REMATCH[1]} < 1 || 10#${BASH_REMATCH[1]} > 86400 )); then
    echo "[kira-qemu-boot] ERROR: --assert-boot must be a positive integer between 1 and 86400 seconds (got: '${ASSERT_BOOT_TIMEOUT}')." >&2
    exit 2
  fi
  ASSERT_BOOT_TIMEOUT="$((10#${BASH_REMATCH[1]}))"
fi

# Validate display mode combinations [RFC-W22-T3 X1]
if [[ "${HEADLESS}" -eq 1 && "${GL_CI}" -eq 1 ]]; then
  echo "[kira-qemu-boot] ERROR: --gl-ci cannot be combined with --headless." >&2
  exit 2
fi

# Validate boot mode combinations
if [[ -n "${ISO_PATH}" && ( -n "${KERNEL_PATH}" || -n "${INITRAMFS_PATH}" ) ]]; then
  echo "[kira-qemu-boot] ERROR: --iso cannot be combined with --kernel/--initramfs." >&2
  exit 2
fi

if [[ "${BOOT_MODE}" == "kernel" ]]; then
  if [[ -z "${KERNEL_PATH}" || -z "${INITRAMFS_PATH}" ]]; then
    echo "[kira-qemu-boot] ERROR: Direct boot requires both --kernel <vmlinuz> and --initramfs <cpio.gz>." >&2
    exit 2
  fi
  if [[ -L "${KERNEL_PATH}" ]]; then
    echo "[kira-qemu-boot] ERROR: refusing to boot symlinked kernel image: '${KERNEL_PATH}'." >&2
    exit 2
  fi
  if [[ -L "${INITRAMFS_PATH}" ]]; then
    echo "[kira-qemu-boot] ERROR: refusing to boot symlinked initramfs image: '${INITRAMFS_PATH}'." >&2
    exit 2
  fi
else
  if [[ -z "${ISO_PATH}" ]]; then
    ISO_PATH="${DEFAULT_ISO}"
  fi
  if [[ -L "${ISO_PATH}" ]]; then
    echo "[kira-qemu-boot] ERROR: refusing to mount/boot symlinked ISO image: '${ISO_PATH}'." >&2
    exit 2
  fi
fi

if [[ -n "${OVMF_OVERRIDE}" && -L "${OVMF_OVERRIDE}" ]]; then
  echo "[kira-qemu-boot] ERROR: refusing to use symlinked OVMF firmware image: '${OVMF_OVERRIDE}'." >&2
  exit 2
fi

# Auto-detect OVMF UEFI firmware
OVMF_FOUND=1
if ! OVMF_PATH="$(detect_ovmf_firmware)"; then
  OVMF_FOUND=0
  OVMF_PATH="/usr/share/OVMF/OVMF_CODE.fd"
fi

# Reject commas in OVMF_PATH to prevent QEMU -drive option injection [QEMU-W4-1]
if [[ "${OVMF_PATH}" == *,* ]]; then
  echo "[kira-qemu-boot] ERROR: --ovmf path must not contain commas ',' (got: '${OVMF_PATH}'); commas are rejected to prevent QEMU -drive option injection." >&2
  exit 2
fi

# Auto-detect OVMF_VARS template and stage ephemeral per-run copy path [T3-W14-B]
OVMF_VARS_FOUND=1
if ! OVMF_VARS_SRC="$(detect_ovmf_vars "${OVMF_PATH}")"; then
  OVMF_VARS_FOUND=0
  OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS.fd"
fi

BASE_TMPDIR="${TMPDIR:-/tmp}"
if [[ "${BASE_TMPDIR}" == *,* || ! -d "${BASE_TMPDIR}" || ! -w "${BASE_TMPDIR}" ]]; then
  BASE_TMPDIR="/tmp"
fi
RUN_TMPDIR="$(mktemp -d "${BASE_TMPDIR%/}/kira-qemu-boot.XXXXXX")"
if [[ -L "${RUN_TMPDIR}" || ! -d "${RUN_TMPDIR}" ]]; then
  echo "[kira-qemu-boot] ERROR: refusing to use unsafe temporary directory: '${RUN_TMPDIR}'." >&2
  exit 1
fi
OVMF_VARS_COPY="${RUN_TMPDIR}/OVMF_VARS.fd"

if [[ "${OVMF_VARS_COPY}" == *,* ]]; then
  echo "[kira-qemu-boot] ERROR: Ephemeral OVMF_VARS path must not contain commas ',' (got: '${OVMF_VARS_COPY}')." >&2
  exit 2
fi

if [[ "${WITH_TPM}" -eq 1 ]]; then
  TPM_STATE_DIR="${RUN_TMPDIR}/swtpm-state"
  TPM_SOCK="${RUN_TMPDIR}/swtpm-sock"
  mkdir -p -- "${TPM_STATE_DIR}"
  SWTPM_CMD=(
    swtpm socket
    --tpm2
    --tpmstate "dir=${TPM_STATE_DIR}"
    --ctrl "type=unixio,path=${TPM_SOCK}"
    --log level=20
  )
fi

# Auto-detect KVM acceleration vs TCG software emulation [QEMU-W4-2]
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_MODE="kvm"
  ACCEL_ARGS=(-enable-kvm -cpu host)
  KVM_STATUS="accessible (rw)"
elif [[ -e /dev/kvm ]]; then
  ACCEL_MODE="tcg"
  ACCEL_ARGS=(-accel tcg -cpu qemu64)
  KVM_STATUS="present but not rw -> TCG fallback"
else
  ACCEL_MODE="tcg"
  ACCEL_ARGS=(-accel tcg -cpu qemu64)
  KVM_STATUS="absent -> TCG fallback"
fi

# Probe DRI render node for --gl-ci headless GL graphics [RFC-W22-T3 X1]
if [[ "${GL_CI}" -eq 1 ]]; then
  if [[ -r /dev/dri/renderD128 && -w /dev/dri/renderD128 ]]; then
    GL_CI_RENDERER="drm (/dev/dri/renderD128)"
    GL_CI_DRI_STATUS="accessible (rw) -> hardware EGL"
    GL_CI_SOFTWARE_FALLBACK=0
  elif [[ -e /dev/dri/renderD128 ]]; then
    GL_CI_RENDERER="llvmpipe"
    GL_CI_DRI_STATUS="present but not rw -> llvmpipe software renderer fallback"
    GL_CI_SOFTWARE_FALLBACK=1
  else
    GL_CI_RENDERER="llvmpipe"
    GL_CI_DRI_STATUS="absent -> llvmpipe software renderer fallback"
    GL_CI_SOFTWARE_FALLBACK=1
  fi
fi

# Build full qemu-system-x86_64 command
QEMU_CMD=(
  qemu-system-x86_64
  -name "KiraOS-${KIRA_VERSION}"
  -machine q35
  "${ACCEL_ARGS[@]}"
  -m "${MEMORY_MB}"
  -smp "${SMP_CORES}"
  -drive "if=pflash,format=raw,readonly=on,file=${OVMF_PATH}"
  -drive "if=pflash,format=raw,file=${OVMF_VARS_COPY}"
)

if [[ "${GL_CI}" -eq 1 ]]; then
  QEMU_CMD+=(
    -device virtio-gpu-gl
    -display egl-headless
    -nic user,model=virtio-net-pci
  )
else
  if [[ "${HEADLESS}" -eq 1 ]]; then
    QEMU_CMD+=(
      -device virtio-gpu-pci
      -nic user,model=virtio-net-pci
      -display none
      -serial mon:stdio
    )
  else
    QEMU_CMD+=(
      -device virtio-gpu-gl
      -nic user,model=virtio-net-pci
      -display default,gl=on
    )
  fi
fi

if [[ "${WITH_TPM}" -eq 1 ]]; then
  QEMU_CMD+=(
    -chardev "socket,id=chrtpm,path=${TPM_SOCK}"
    -tpmdev "emulator,id=tpm0,chardev=chrtpm"
    -device "tpm-tis,tpmdev=tpm0"
  )
fi

if [[ -n "${ASSERT_BOOT_TIMEOUT}" ]]; then
  QEMU_CMD+=(-no-reboot)
fi

if [[ "${BOOT_MODE}" == "iso" ]]; then
  QEMU_CMD+=(-boot d -cdrom "${ISO_PATH}")
else
  KERNEL_CMDLINE="${DEFAULT_APPEND}"
  if [[ "${HEADLESS}" -eq 1 ]]; then
    KERNEL_CMDLINE="${KERNEL_CMDLINE} console=ttyS0,115200n8"
  fi
  if [[ -n "${EXTRA_APPEND}" ]]; then
    KERNEL_CMDLINE="${KERNEL_CMDLINE} ${EXTRA_APPEND}"
  fi
  QEMU_CMD+=(-kernel "${KERNEL_PATH}" -initrd "${INITRAMFS_PATH}" -append "${KERNEL_CMDLINE}")
fi

format_cmd() {
  local out=""
  local arg
  for arg in "$@"; do
    if [[ "${arg}" =~ ^[A-Za-z0-9_./:=,@+-]+$ ]]; then
      out+="${arg} "
    else
      out+="$(printf '%q ' "${arg}")"
    fi
  done
  printf '%s\n' "${out% }"
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
  QEMU_STATUS="missing"
  if command -v qemu-system-x86_64 >/dev/null 2>&1; then
    QEMU_STATUS="$(command -v qemu-system-x86_64)"
  fi
  OVMF_STATUS="detected"
  if [[ "${OVMF_FOUND}" -eq 0 ]]; then
    OVMF_STATUS="not found on host (using default path)"
  fi
  OVMF_VARS_STATUS="ephemeral copy from detected template"
  if [[ "${OVMF_VARS_FOUND}" -eq 0 ]]; then
    OVMF_VARS_STATUS="ephemeral copy (host template not found, using default path)"
  fi

  echo "[kira-qemu-boot] KiraOS ${KIRA_VERSION} (${KIRA_ARCH}) — DRY RUN"
  echo "[kira-qemu-boot] ROOT_DIR : ${ROOT_DIR}"
  MODE_DESC=" (virtio-gpu-gl graphical)"
  if [[ "${HEADLESS}" -eq 1 ]]; then
    MODE_DESC=" (headless serial console)"
  elif [[ "${GL_CI}" -eq 1 ]]; then
    MODE_DESC=" (headless CI virtio-gpu-gl + egl-headless)"
  fi
  echo "[kira-qemu-boot] Mode     : ${BOOT_MODE}${MODE_DESC}"
  echo "[kira-qemu-boot] Accel    : ${ACCEL_MODE} (/dev/kvm ${KVM_STATUS})"
  echo "[kira-qemu-boot] OVMF     : ${OVMF_PATH} (${OVMF_STATUS})"
  echo "[kira-qemu-boot] OVMF_VARS: ${OVMF_VARS_SRC} -> ${OVMF_VARS_COPY} (${OVMF_VARS_STATUS})"
  echo "[kira-qemu-boot] QEMU     : ${QEMU_STATUS}"
  if [[ "${WITH_TPM}" -eq 1 ]]; then
    SWTPM_STATUS="missing"
    if command -v swtpm >/dev/null 2>&1; then
      SWTPM_STATUS="$(command -v swtpm)"
    fi
    echo "[kira-qemu-boot] TPM 2.0  : enabled (swtpm=${SWTPM_STATUS}, sock=${TPM_SOCK})"
    echo "[kira-qemu-boot] swtpm Cmd:"
    format_cmd "${SWTPM_CMD[@]}"
  fi
  if [[ "${GL_CI}" -eq 1 ]]; then
    echo "[kira-qemu-boot] GL CI    : egl-headless (renderer=${GL_CI_RENDERER}, /dev/dri/renderD128 ${GL_CI_DRI_STATUS})"
    if [[ "${GL_CI_SOFTWARE_FALLBACK}" -eq 1 ]]; then
      echo "[kira-qemu-boot] GL Hint  : LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe (llvmpipe software renderer fallback)"
    fi
  fi
  if [[ -n "${ASSERT_BOOT_TIMEOUT}" ]]; then
    echo "[kira-qemu-boot] CI Gate  : --assert-boot ${ASSERT_BOOT_TIMEOUT}s (-no-reboot)"
  fi
  echo "[kira-qemu-boot] Command  :"
  format_cmd "${QEMU_CMD[@]}"
  exit 0
fi

# Live boot preflight checks
if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  print_qemu_install_instructions
  exit 1
fi

if [[ ! -r "${OVMF_PATH}" ]]; then
  print_ovmf_install_instructions
  exit 1
fi

if [[ ! -r "${OVMF_VARS_SRC}" ]]; then
  echo "[kira-qemu-boot] ERROR: OVMF_VARS template not found or unreadable: ${OVMF_VARS_SRC}" >&2
  print_ovmf_install_instructions
  exit 1
fi

if [[ "${WITH_TPM}" -eq 1 ]] && ! command -v swtpm >/dev/null 2>&1; then
  print_swtpm_install_instructions
  exit 1
fi

if [[ "${BOOT_MODE}" == "iso" ]]; then
  if [[ ! -r "${ISO_PATH}" ]]; then
    echo "[kira-qemu-boot] ERROR: UEFI ISO not found or unreadable: ${ISO_PATH}" >&2
    echo "[kira-qemu-boot] Build it first with: ${ROOT_DIR}/scripts/kira-build-iso.sh" >&2
    exit 1
  fi
else
  if [[ ! -r "${KERNEL_PATH}" ]]; then
    echo "[kira-qemu-boot] ERROR: Kernel image not found or unreadable: ${KERNEL_PATH}" >&2
    exit 1
  fi
  if [[ ! -r "${INITRAMFS_PATH}" ]]; then
    echo "[kira-qemu-boot] ERROR: Initramfs archive not found or unreadable: ${INITRAMFS_PATH}" >&2
    exit 1
  fi
fi

# Create ephemeral per-run OVMF_VARS.fd copy so host UEFI NVRAM is never mutated in place
if [[ -L "${OVMF_VARS_COPY}" ]]; then
  echo "[kira-qemu-boot] ERROR: refusing to write ephemeral OVMF_VARS to symlink: '${OVMF_VARS_COPY}'." >&2
  exit 1
fi
cp -- "${OVMF_VARS_SRC}" "${OVMF_VARS_COPY}"
chmod 600 -- "${OVMF_VARS_COPY}"

# Start swtpm TPM 2.0 emulator if requested
if [[ "${WITH_TPM}" -eq 1 ]]; then
  if [[ -L "${TPM_STATE_DIR}" || -L "${TPM_SOCK}" ]]; then
    echo "[kira-qemu-boot] ERROR: refusing to use symlinked TPM state/socket path." >&2
    exit 1
  fi
  echo "[kira-qemu-boot] Starting swtpm TPM 2.0 emulator..."
  format_cmd "${SWTPM_CMD[@]}"
  "${SWTPM_CMD[@]}" &
  SWTPM_PID=$!

  swtpm_ready=0
  for (( _i = 0; _i < 50; _i++ )); do
    if [[ -S "${TPM_SOCK}" ]]; then
      swtpm_ready=1
      break
    fi
    if ! kill -0 "${SWTPM_PID}" 2>/dev/null; then
      echo "[kira-qemu-boot] ERROR: swtpm exited unexpectedly before creating socket ${TPM_SOCK}." >&2
      exit 1
    fi
    sleep 0.1
  done
  if [[ "${swtpm_ready}" -ne 1 ]]; then
    echo "[kira-qemu-boot] ERROR: Timed out waiting for swtpm socket: ${TPM_SOCK}" >&2
    exit 1
  fi
fi

if [[ "${GL_CI}" -eq 1 && "${GL_CI_SOFTWARE_FALLBACK}" -eq 1 ]]; then
  export LIBGL_ALWAYS_SOFTWARE=1
  export GALLIUM_DRIVER=llvmpipe
  echo "[kira-qemu-boot] GL CI    : /dev/dri/renderD128 ${GL_CI_DRI_STATUS}; applying LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe"
fi

echo "[kira-qemu-boot] Launching KiraOS ${KIRA_VERSION} (${BOOT_MODE}, accel=${ACCEL_MODE})..."
format_cmd "${QEMU_CMD[@]}"

if [[ -n "${ASSERT_BOOT_TIMEOUT}" ]]; then
  if command -v timeout >/dev/null 2>&1; then
    set +e
    timeout --signal=TERM --kill-after=5 "${ASSERT_BOOT_TIMEOUT}" "${QEMU_CMD[@]}"
    rc=$?
    set -e
    if [[ "${rc}" -eq 124 ]]; then
      echo "[kira-qemu-boot] ERROR: Boot gate timed out after ${ASSERT_BOOT_TIMEOUT}s (--assert-boot)." >&2
    fi
    exit "${rc}"
  else
    set +e
    "${QEMU_CMD[@]}" &
    qemu_pid=$!
    (
      sleep "${ASSERT_BOOT_TIMEOUT}"
      kill -TERM "${qemu_pid}" 2>/dev/null || true
    ) &
    watchdog_pid=$!
    wait "${qemu_pid}"
    rc=$?
    kill "${watchdog_pid}" 2>/dev/null || true
    wait "${watchdog_pid}" 2>/dev/null || true
    set -e
    exit "${rc}"
  fi
else
  set +e
  "${QEMU_CMD[@]}"
  rc=$?
  set -e
  exit "${rc}"
fi
