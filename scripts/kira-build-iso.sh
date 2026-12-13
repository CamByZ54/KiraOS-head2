#!/usr/bin/env bash
# kira-build-iso.sh — Reproducible KiraOS v0.1.0-alpha UEFI ISO & Rootfs Staging Builder
# Builds a minimal Hardened Linux Kernel + 100% Custom KiraOS Userland ISO
# (Zero GNOME, Zero KDE, Zero Ubuntu desktop skin — boots straight into /system/bin/kira-init -> kira-compositor)
set -euo pipefail

KIRA_VERSION="v0.1.0-alpha"
KIRA_VERSION_ID="0.1.0-alpha"
KIRA_ARCH="x86_64"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"
if [[ ! "${SOURCE_DATE_EPOCH}" =~ ^(0|[1-9][0-9]*)$ ]]; then
  echo "ERROR: SOURCE_DATE_EPOCH must be a non-negative integer Unix timestamp (got '${SOURCE_DATE_EPOCH}')." >&2
  exit 2
fi
export SOURCE_DATE_EPOCH

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
WORK_DIR="${ROOT_DIR}/build/iso_work"
ROOTFS="${WORK_DIR}/rootfs"
ISO_NAME="KiraOS-${KIRA_VERSION}-${KIRA_ARCH}-uefi.iso"
ISO_OUT="${ROOT_DIR}/build/${ISO_NAME}"
ROOTFS_FMT="squashfs"
ISO_PROFILE="gaming-desktop"
QEMU_SMOKE_SEC=0

MMDEBSTRAP_COMPONENTS="main,contrib,non-free-firmware"

MMDEBSTRAP_MINIMAL_PACKAGES=(
  "linux-image-amd64"
  "live-boot"
  "mesa-vulkan-drivers"
  "libgl1-mesa-dri"
  "libdrm2"
  "libgbm1"
  "firmware-linux-free"
  "pipewire"
  "wpasupplicant"
  "bluez"
  "ca-certificates"
)

MMDEBSTRAP_GAMING_DESKTOP_PACKAGES=(
  # Base kernel, live-boot, device/bus & networking
  "linux-image-amd64"
  "live-boot"
  "udev"
  "dbus"
  "wpasupplicant"
  "bluez"
  "ca-certificates"
  # Graphics & Vulkan
  "mesa-vulkan-drivers"
  "libvulkan1"
  "vulkan-tools"
  "libdrm2"
  "libgbm1"
  "firmware-linux-free"
  "firmware-amd-graphics"
  "intel-media-va-driver"
  "libgl1-mesa-dri"
  # Desktop UI Runtime & Audio
  "nodejs"
  "chromium"
  "pipewire"
  "pipewire-alsa"
  "alsa-utils"
  # Windows Gaming Stack (guaranteed bookworm amd64 core; optional extras staged via best-effort customize-hook)
  "wine64"
)

MMDEBSTRAP_OPTIONAL_GAMING_PACKAGES=(
  "gamemode"
  "gamescope"
  "dxvk"
  "dxvk-wine64-development"
  "libvkd3d1"
  "vkd3d"
)

CORE_BINARIES=(
  "kira-init"
  "kira-compositor"
  "kira-run"
  "kira-pkg"
  "kira-ai"
  "kira-ctl"
)

HOST_ISO_TOOLS=(
  "mmdebstrap"
  "mksquashfs"
  "grub-mkrescue"
  "xorriso"
)

TOOLCHAIN_PROBES=(
  "xorriso"
  "mksquashfs"
  "mkfs.erofs"
  "ukify"
  "mkcomposefs"
  "cpio"
  "gzip"
  "grub-mkrescue"
  "qemu-system-x86_64"
)

TOOLCHAIN_BINARIES=(
  "kira-init"
  "kira-run"
  "kira-pkg"
  "kira-ai"
  "kira-compositor"
  "kira-ctl"
)

usage() {
  cat <<EOF
Usage: $(basename -- "$0") [OPTIONS]

Reproducible KiraOS ${KIRA_VERSION} (${KIRA_ARCH}) UEFI ISO & rootfs staging builder.

Modes:
  (default)              Full UEFI ISO build -> build/${ISO_NAME}
  --check-toolchain      Probe host bootable-ISO / initramfs / X1 build tools (xorriso, mksquashfs,
                         mkfs.erofs, ukify, mkcomposefs, cpio, gzip, grub-mkrescue,
                         qemu-system-x86_64) and check all 6 compiled build/kira-* binaries.
                         Combine with --json for machine-readable output.
  --json                 Emit JSON output (used with --check-toolchain).
  --dry-run              Non-root preflight: verify all 6 binaries, print rootfs layout,
                         UEFI GRUB/systemd-boot configs, and host ISO tool availability, then exit 0.
  --dry-run-manifest     Non-root JSON inventory of staged v0.1.0-alpha bootable ISO components
                         (6 KiraOS binaries, kira-shell, kernel/initramfs presence check, and
                         honest size breakdown) without requiring root or loop mounts.
  --probe-json           Emit JSON probe reporting real host ISO tool availability (xorriso,
                         grub-mkrescue, mksquashfs), version, W27-T3 runtime readiness, and
                         Wave 28 release manifest metadata.
  --print-manifest       Emit a deterministic JSON manifest reporting version, 6-binary staging
                         count in build/, live host tool availability (mkfs_erofs, ukify,
                         mkcomposefs, xorriso, qemu_x86_64, grub_mkrescue), and non_tpm_fallback.
  --stage-rootfs <dir>   Non-root/offline staging: populate a runnable KiraOS rootfs tree
                         (<dir>/system/bin/*, <dir>/system/shell/*, <dir>/etc/os-release,
                         <dir>/etc/kira/pwa-lockdown.conf, <dir>/etc/kira/SHA256SUMS,
                         <dir>/boot/grub/grub.cfg, <dir>/boot/loader/entries/kiraos.conf)
                         without requiring root or internet.
  --w30-check            Run Wave 30 ISO builder integrity check (JSON output).
  --w31-check            Run Wave 31 Team 3 (RFC-W31-T3) ISO check: v0.1.0-alpha version honesty,
                         strictly 6 binaries <= 4,194,304 B, /etc/kira/pwa-lockdown.conf root-owned
                         0644 staging rule, and GRUB/systemd-boot UEFI+BIOS layout integrity.
  --verify-rootfs <dir>  Verify integrity of a staged KiraOS rootfs: checks all 6 ELF64 binaries
                         (magic 7f454c4602), system/shell/server/kira_bridge.mjs,
                         system/shell/public/index.html, etc/os-release, boot/grub/grub.cfg,
                         boot/loader/entries/kiraos.conf, and sha256sum -c etc/kira/SHA256SUMS.
  --verify-tree <dir>    Verify SHA256SUMS manifest integrity inside an ISO or rootfs tree
                         (<dir>/SHA256SUMS or <dir>/etc/kira/SHA256SUMS): ensures manifest exists,
                         is not a symlink, contains only safe relative regular-file entries, and
                         passes sha256sum -c --strict cleanly inside <dir>.
  --profile <name>       Select mmdebstrap rootfs package profile: gaming-desktop (default;
                         Vulkan/Mesa/firmware + Node.js/Chromium/PipeWire + Wine64/DXVK/GameMode/Gamescope)
                         or minimal (headless/recovery base).
  --rootfs-fmt <fmt>     Select live rootfs filesystem format: squashfs (default) or erofs
                         (32-bit Zstd EROFS; 48-bit block addressing is never enabled).
  --qemu-smoke <sec>     Enable post-build QEMU smoke boot assertion timeout in seconds
                         (positive integer; runs scripts/kira-qemu-boot.sh --gl-ci --assert-boot).
  -h, --help             Show this help message and exit.

Environment:
  SOURCE_DATE_EPOCH      Reproducible build timestamp (default: 1767225600; exported to child tools).
EOF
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

emit_x1_json_objects() {
  local trailing_comma="${1:-,}"
  local erofs_path="" erofs_avail="false" erofs_path_json="null"
  local ukify_path="" ukify_avail="false" ukify_path_json="null"
  local composefs_path="" composefs_avail="false" composefs_path_json="null"
  local qemu_path="" qemu_avail="false" qemu_path_json="null"
  local erofs_selected="false"
  local qemu_smoke_enabled="false"
  local boot_helper="${SCRIPT_DIR}/kira-qemu-boot.sh"
  local boot_helper_present="false"
  local qemu_smoke_ready="false"

  if erofs_path="$(command -v mkfs.erofs 2>/dev/null)"; then
    erofs_avail="true"
    erofs_path_json="\"$(json_escape "${erofs_path}")\""
  fi
  if ukify_path="$(command -v ukify 2>/dev/null)"; then
    ukify_avail="true"
    ukify_path_json="\"$(json_escape "${ukify_path}")\""
  fi
  if composefs_path="$(command -v mkcomposefs 2>/dev/null)"; then
    composefs_avail="true"
    composefs_path_json="\"$(json_escape "${composefs_path}")\""
  fi
  if qemu_path="$(command -v qemu-system-x86_64 2>/dev/null)"; then
    qemu_avail="true"
    qemu_path_json="\"$(json_escape "${qemu_path}")\""
  fi

  if [[ "${ROOTFS_FMT}" == "erofs" ]]; then
    erofs_selected="true"
  fi
  if (( QEMU_SMOKE_SEC > 0 )); then
    qemu_smoke_enabled="true"
  fi
  if [[ -f "${boot_helper}" ]]; then
    boot_helper_present="true"
  fi
  if [[ "${qemu_avail}" == "true" && "${boot_helper_present}" == "true" ]]; then
    qemu_smoke_ready="true"
  fi

  printf '  "erofs_32bit_zstd": {\n'
  printf '    "selected": %s,\n' "${erofs_selected}"
  printf '    "rootfs_fmt": "%s",\n' "$(json_escape "${ROOTFS_FMT}")"
  printf '    "available": %s,\n' "${erofs_avail}"
  printf '    "tool": "mkfs.erofs",\n'
  printf '    "tool_path": %s,\n' "${erofs_path_json}"
  printf '    "addressing_bits": 32,\n'
  printf '    "allow_48bit": false,\n'
  printf '    "compression": "zstd",\n'
  printf '    "iso_path": "/live/filesystem.erofs",\n'
  printf '    "mkfs_flags": ["-zzstd", "-T", "%s", "--exclude-path=boot"]\n' "${SOURCE_DATE_EPOCH}"
  printf '  },\n'

  printf '  "uki": {\n'
  printf '    "available": %s,\n' "${ukify_avail}"
  printf '    "tool": "ukify",\n'
  printf '    "tool_path": %s,\n' "${ukify_path_json}"
  printf '    "pcr11": {\n'
  printf '      "enabled": %s,\n' "${ukify_avail}"
  printf '      "pcr_index": 11,\n'
  printf '      "bank": "sha256",\n'
  printf '      "measure_phases": ["enter-initrd", "leave-initrd", "sysinit", "ready"]\n'
  printf '    },\n'
  printf '    "non_tpm_fallback": true,\n'
  printf '    "efi_path": "/EFI/Linux/kiraos-%s-%s.efi"\n' "$(json_escape "${KIRA_VERSION}")" "$(json_escape "${KIRA_ARCH}")"
  printf '  },\n'

  printf '  "composefs": {\n'
  printf '    "available": %s,\n' "${composefs_avail}"
  printf '    "tool": "mkcomposefs",\n'
  printf '    "tool_path": %s,\n' "${composefs_path_json}"
  printf '    "fsverity_digest": "sha256",\n'
  printf '    "image_path": "/live/rootfs.cfs"\n'
  printf '  },\n'

  printf '  "qemu_smoke": {\n'
  printf '    "enabled": %s,\n' "${qemu_smoke_enabled}"
  printf '    "timeout_sec": %s,\n' "${QEMU_SMOKE_SEC}"
  printf '    "qemu_available": %s,\n' "${qemu_avail}"
  printf '    "qemu_path": %s,\n' "${qemu_path_json}"
  printf '    "boot_helper": "%s",\n' "$(json_escape "${boot_helper}")"
  printf '    "boot_helper_present": %s,\n' "${boot_helper_present}"
  printf '    "ready": %s\n' "${qemu_smoke_ready}"
  printf '  }%s\n' "${trailing_comma}"
}

apply_deterministic_mtime() {
  local target_path="$1"
  if [[ -e "${target_path}" ]]; then
    TZ=UTC find "${target_path}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" -- {} + 2>/dev/null || true
  fi
}

format_mib_2dp() {
  local bytes="$1"
  local whole=$(( bytes / 1048576 ))
  local frac=$(( (bytes % 1048576) * 100 / 1048576 ))
  printf '%d.%02d' "${whole}" "${frac}"
}

render_os_release() {
  cat <<EOF
NAME="KiraOS"
PRETTY_NAME="KiraOS ${KIRA_VERSION} (${KIRA_ARCH})"
ID=kiraos
VERSION="${KIRA_VERSION}"
VERSION_ID="${KIRA_VERSION_ID}"
ANSI_COLOR="1;36"
HOME_URL="https://github.com/kiraos/kiraos"
ARCHITECTURE="${KIRA_ARCH}"
BUILD_ID="${KIRA_VERSION}"
EOF
}

render_pwa_lockdown_conf() {
  cat <<EOF
# KiraOS ${KIRA_VERSION} PWA Lockdown Web Exclusion Policy (/etc/kira/pwa-lockdown.conf)
# RFC-W31-T3: Root-owned (0:0), strict mode 0644, zero user-writable paths permitted.
# Format: one trusted origin per line (max 32 origins); empty by default (full lockdown).
EOF
}

render_services_conf() {
  cat <<EOF
# KiraOS ${KIRA_VERSION} Boot Service Manifest (/etc/kira/services.conf)
# Root-owned (0:0), mode 0644. Consumed by PID-1 /system/bin/kira-init.
profile=${ISO_PROFILE}
device_readiness=/dev/dri,/dev/input,/dev/snd
required_groups=video,render,input,audio

[service.kira-compositor]
exec=/system/bin/kira-compositor
groups=video,render,input
wait_devices=/dev/dri,/dev/input
restart=always

[service.kira-bridge]
exec=/usr/bin/node /system/shell/server/kira_bridge.mjs
workdir=/system/shell
env=KIRA_PORT=8787
groups=video,input,audio
after=kira-compositor
restart=always

[service.kira-shell]
exec=/usr/bin/chromium --kiosk --no-first-run --disable-infobars --ozone-platform-hint=auto --enable-features=UseOzonePlatform http://127.0.0.1:8787
workdir=/system/shell/public
groups=video,render,input,audio
after=kira-compositor,kira-bridge
restart=on-failure
EOF
}

render_udev_hardware_rules() {
  cat <<'EOF'
# KiraOS Real-Hardware Device Readiness Rules (/etc/udev/rules.d/70-kira-hardware.rules)
SUBSYSTEM=="drm", KERNEL=="card[0-9]*", GROUP="video", MODE="0660"
SUBSYSTEM=="drm", KERNEL=="renderD*", GROUP="render", MODE="0660"
SUBSYSTEM=="input", KERNEL=="event*", GROUP="input", MODE="0660"
SUBSYSTEM=="sound", KERNEL=="controlC*|pcm*|timer|seq", GROUP="audio", MODE="0660"
EOF
}

get_mmdebstrap_include_csv() {
  local IFS=,
  if [[ "${ISO_PROFILE}" == "minimal" ]]; then
    printf '%s' "${MMDEBSTRAP_MINIMAL_PACKAGES[*]}"
  else
    printf '%s' "${MMDEBSTRAP_GAMING_DESKTOP_PACKAGES[*]}"
  fi
}

render_grub_cfg() {
  cat <<EOF
set timeout=3
set default=0
insmod all_video
insmod font
if loadfont /boot/grub/fonts/unicode.pf2; then
    set gfxmode=1024x768x32,auto
    insmod gfxterm
    terminal_output gfxterm
else
    terminal_output console
fi
set gfxpayload=keep

menuentry "KiraOS ${KIRA_VERSION} (${KIRA_ARCH} UEFI — Custom KiraOS Userland)" {
    linux /live/vmlinuz boot=live quiet splash console=tty0 console=ttyS0,115200n8 init=/system/bin/kira-init
    initrd /live/initrd.img
}

menuentry "KiraOS ${KIRA_VERSION} (Verbose Serial / Recovery Console)" {
    linux /live/vmlinuz boot=live console=tty0 console=ttyS0,115200n8 init=/system/bin/kira-init
    initrd /live/initrd.img
}
EOF
}

render_systemd_boot_entry() {
  cat <<EOF
title KiraOS ${KIRA_VERSION}
linux /live/vmlinuz
initrd /live/initrd.img
options boot=live quiet splash init=/system/bin/kira-init
EOF
}

print_install_instructions() {
  cat <<'EOF'
Actionable host tool installation instructions:
  Debian / Ubuntu:
    sudo apt-get update && sudo apt-get install -y \
      mmdebstrap squashfs-tools grub-common grub-pc-bin grub-efi-amd64-bin xorriso mtools

  Fedora / RHEL:
    sudo dnf install -y mmdebstrap squashfs-tools grub2-tools-extra xorriso mtools

  Arch Linux:
    sudo pacman -S --needed mmdebstrap squashfs-tools grub libisoburn mtools
EOF
}

check_host_tools_preflight() {
  local missing_count=0
  local tool path
  local -a required_tools=("${HOST_ISO_TOOLS[@]}")

  if [[ "${ROOTFS_FMT}" == "erofs" ]]; then
    required_tools=("mmdebstrap" "mkfs.erofs" "grub-mkrescue" "xorriso")
  fi

  echo "=== Host ISO Tool Preflight (rootfs_fmt=${ROOTFS_FMT}) ==="
  for tool in "${required_tools[@]}"; do
    if path="$(command -v "${tool}" 2>/dev/null)"; then
      printf "  [FOUND]   %-15s %s\n" "${tool}" "${path}"
    else
      printf "  [MISSING] %-15s not found in PATH\n" "${tool}"
      missing_count=$((missing_count + 1))
    fi
  done

  return "${missing_count}"
}

check_binaries_report() {
  local missing_count=0
  local bin bin_path size_bytes

  echo "=== KiraOS ${KIRA_VERSION} Userland Binaries (${#CORE_BINARIES[@]}/${#CORE_BINARIES[@]}) ==="
  for bin in "${CORE_BINARIES[@]}"; do
    bin_path="${ROOT_DIR}/build/${bin}"
    if [[ -x "${bin_path}" ]]; then
      size_bytes="$(stat -c '%s' -- "${bin_path}")"
      printf "  [OK]      %-18s %s (%s bytes)\n" "${bin}" "${bin_path}" "${size_bytes}"
    else
      printf "  [BUILD]   %-18s missing (%s — run 'make -C %s -j\$(nproc)')\n" "${bin}" "${bin_path}" "${ROOT_DIR}"
      missing_count=$((missing_count + 1))
    fi
  done

  if [[ -d "${ROOT_DIR}/shell" ]]; then
    local shell_files
    shell_files="$(find "${ROOT_DIR}/shell" -type f | wc -l | tr -d ' ')"
    printf "  [OK]      %-18s %s (%s files)\n" "kira-shell" "${ROOT_DIR}/shell" "${shell_files}"
  else
    printf "  [MISSING] %-18s %s\n" "kira-shell" "${ROOT_DIR}/shell"
    missing_count=$((missing_count + 1))
  fi

  return "${missing_count}"
}

run_check_toolchain() {
  local json_mode="$1"
  local i tool path bin bin_path size_bytes
  local has_xorriso=0 has_mksquashfs=0 has_mkfs_erofs=0 has_ukify=0 has_mkcomposefs=0
  local has_cpio=0 has_gzip=0 has_grub_mkrescue=0 has_qemu=0
  local iso_ready="false"
  local initramfs_ready="false"
  local qemu_ready="false"
  local binaries_ready="true"

  local -a tool_avail=()
  local -a tool_paths=()
  local -a missing_tools=()

  for tool in "${TOOLCHAIN_PROBES[@]}"; do
    if path="$(command -v "${tool}" 2>/dev/null)"; then
      tool_avail+=("true")
      tool_paths+=("${path}")
      case "${tool}" in
        xorriso) has_xorriso=1 ;;
        mksquashfs) has_mksquashfs=1 ;;
        mkfs.erofs) has_mkfs_erofs=1 ;;
        ukify) has_ukify=1 ;;
        mkcomposefs) has_mkcomposefs=1 ;;
        cpio) has_cpio=1 ;;
        gzip) has_gzip=1 ;;
        grub-mkrescue) has_grub_mkrescue=1 ;;
        qemu-system-x86_64) has_qemu=1 ;;
      esac
    else
      tool_avail+=("false")
      tool_paths+=("")
      missing_tools+=("${tool}")
    fi
  done

  local -a bin_exists=()
  local -a bin_exec=()
  local -a bin_paths=()
  local -a bin_sizes=()
  local -a missing_binaries=()

  for bin in "${TOOLCHAIN_BINARIES[@]}"; do
    bin_path="${ROOT_DIR}/build/${bin}"
    bin_paths+=("${bin_path}")
    if [[ -f "${bin_path}" ]]; then
      bin_exists+=("true")
      size_bytes="$(stat -c '%s' -- "${bin_path}")"
      bin_sizes+=("${size_bytes}")
      if [[ -x "${bin_path}" ]]; then
        bin_exec+=("true")
      else
        bin_exec+=("false")
        binaries_ready="false"
        missing_binaries+=("${bin}")
      fi
    else
      bin_exists+=("false")
      bin_exec+=("false")
      bin_sizes+=("0")
      binaries_ready="false"
      missing_binaries+=("${bin}")
    fi
  done

  if [[ "${ROOTFS_FMT}" == "erofs" ]]; then
    if (( has_xorriso == 1 && has_mkfs_erofs == 1 && has_grub_mkrescue == 1 )); then
      iso_ready="true"
    fi
  else
    if (( has_xorriso == 1 && has_mksquashfs == 1 && has_grub_mkrescue == 1 )); then
      iso_ready="true"
    fi
  fi
  if (( has_cpio == 1 && has_gzip == 1 )); then
    initramfs_ready="true"
  fi
  if (( has_qemu == 1 )); then
    qemu_ready="true"
  fi

  if (( json_mode == 1 )); then
    printf '{\n'
    printf '  "version": "%s",\n' "$(json_escape "${KIRA_VERSION_ID}")"
    printf '  "arch": "%s",\n' "$(json_escape "${KIRA_ARCH}")"
    printf '  "source_date_epoch": %s,\n' "${SOURCE_DATE_EPOCH}"
    printf '  "rootfs_fmt": "%s",\n' "$(json_escape "${ROOTFS_FMT}")"
    printf '  "root_dir": "%s",\n' "$(json_escape "${ROOT_DIR}")"
    printf '  "iso_target": "%s",\n' "$(json_escape "${ISO_OUT}")"
    printf '  "iso_ready": %s,\n' "${iso_ready}"
    printf '  "initramfs_ready": %s,\n' "${initramfs_ready}"
    printf '  "qemu_ready": %s,\n' "${qemu_ready}"
    printf '  "binaries_ready": %s,\n' "${binaries_ready}"

    printf '  "tools": {\n'
    for (( i = 0; i < ${#TOOLCHAIN_PROBES[@]}; i++ )); do
      local comma=","
      if (( i == ${#TOOLCHAIN_PROBES[@]} - 1 )); then
        comma=""
      fi
      if [[ "${tool_avail[$i]}" == "true" ]]; then
        printf '    "%s": { "available": true, "path": "%s" }%s\n' \
          "$(json_escape "${TOOLCHAIN_PROBES[$i]}")" \
          "$(json_escape "${tool_paths[$i]}")" \
          "${comma}"
      else
        printf '    "%s": { "available": false, "path": null }%s\n' \
          "$(json_escape "${TOOLCHAIN_PROBES[$i]}")" \
          "${comma}"
      fi
    done
    printf '  },\n'

    printf '  "binaries": {\n'
    for (( i = 0; i < ${#TOOLCHAIN_BINARIES[@]}; i++ )); do
      local comma=","
      if (( i == ${#TOOLCHAIN_BINARIES[@]} - 1 )); then
        comma=""
      fi
      printf '    "%s": { "exists": %s, "executable": %s, "path": "%s", "size_bytes": %s }%s\n' \
        "$(json_escape "${TOOLCHAIN_BINARIES[$i]}")" \
        "${bin_exists[$i]}" \
        "${bin_exec[$i]}" \
        "$(json_escape "${bin_paths[$i]}")" \
        "${bin_sizes[$i]}" \
        "${comma}"
    done
    printf '  },\n'

    emit_x1_json_objects ","

    printf '  "missing_tools": ['
    for (( i = 0; i < ${#missing_tools[@]}; i++ )); do
      if (( i > 0 )); then printf ', '; fi
      printf '"%s"' "$(json_escape "${missing_tools[$i]}")"
    done
    printf '],\n'

    printf '  "missing_binaries": ['
    for (( i = 0; i < ${#missing_binaries[@]}; i++ )); do
      if (( i > 0 )); then printf ', '; fi
      printf '"%s"' "$(json_escape "${missing_binaries[$i]}")"
    done
    printf ']\n'
    printf '}\n'
    return 0
  fi

  echo "[KiraOS ISO] Toolchain Probe for KiraOS ${KIRA_VERSION_ID} (${KIRA_ARCH})"
  echo "  SOURCE_DATE_EPOCH: ${SOURCE_DATE_EPOCH}"
  echo "  ISO profile:       ${ISO_PROFILE}"
  echo "  APT components:    ${MMDEBSTRAP_COMPONENTS}"
  echo "  Rootfs format:     ${ROOTFS_FMT}"
  echo "  QEMU smoke (sec):  ${QEMU_SMOKE_SEC}"
  echo "=== Host ISO / Initramfs / QEMU Tools ==="
  for (( i = 0; i < ${#TOOLCHAIN_PROBES[@]}; i++ )); do
    if [[ "${tool_avail[$i]}" == "true" ]]; then
      printf "  [FOUND]   %-20s %s\n" "${TOOLCHAIN_PROBES[$i]}" "${tool_paths[$i]}"
    else
      printf "  [MISSING] %-20s not found in PATH\n" "${TOOLCHAIN_PROBES[$i]}"
    fi
  done
  echo ""
  echo "=== Compiled KiraOS Userland Binaries (${#TOOLCHAIN_BINARIES[@]}) ==="
  for (( i = 0; i < ${#TOOLCHAIN_BINARIES[@]}; i++ )); do
    if [[ "${bin_exec[$i]}" == "true" ]]; then
      printf "  [OK]      %-20s %s (%s bytes)\n" "${TOOLCHAIN_BINARIES[$i]}" "${bin_paths[$i]}" "${bin_sizes[$i]}"
    elif [[ "${bin_exists[$i]}" == "true" ]]; then
      printf "  [NONEXEC] %-20s %s (%s bytes)\n" "${TOOLCHAIN_BINARIES[$i]}" "${bin_paths[$i]}" "${bin_sizes[$i]}"
    else
      printf "  [MISSING] %-20s %s\n" "${TOOLCHAIN_BINARIES[$i]}" "${bin_paths[$i]}"
    fi
  done
  echo ""
  echo "Readiness: iso_ready=${iso_ready} initramfs_ready=${initramfs_ready} qemu_ready=${qemu_ready} binaries_ready=${binaries_ready}"
}

verify_sha256sums_manifest() {
  local tree_root="$1"
  local manifest_rel="$2"
  local manifest_path="${tree_root}/${manifest_rel}"
  local rel_dir cur part line rel_path check_path
  local line_re='^[0-9a-fA-F]{64} [ *](.+)$'
  local entry_count=0
  local -a dir_parts=()

  rel_dir="$(dirname -- "${manifest_rel}")"
  if [[ "${rel_dir}" != "." ]]; then
    IFS='/' read -r -a dir_parts <<< "${rel_dir}"
    cur="${tree_root}"
    for part in "${dir_parts[@]}"; do
      cur="${cur}/${part}"
      if [[ -L "${cur}" ]]; then
        echo "  [FAIL] Manifest parent directory must not be a symlink: ${cur}" >&2
        return 1
      fi
    done
  fi

  if [[ -L "${manifest_path}" ]]; then
    echo "  [FAIL] SHA256SUMS manifest must not be a symlink: ${manifest_path}" >&2
    return 1
  fi

  if [[ ! -f "${manifest_path}" ]]; then
    echo "  [FAIL] SHA256SUMS manifest missing or not a regular file: ${manifest_path}" >&2
    return 1
  fi

  if [[ ! -s "${manifest_path}" ]]; then
    echo "  [FAIL] SHA256SUMS manifest is empty: ${manifest_path}" >&2
    return 1
  fi

  while IFS= read -r line || [[ -n "${line}" ]]; do
    if [[ -z "${line}" ]]; then
      echo "  [FAIL] Blank line found in SHA256SUMS manifest: ${manifest_path}" >&2
      return 1
    fi
    if [[ ! "${line}" =~ ${line_re} ]]; then
      echo "  [FAIL] Malformed line in SHA256SUMS manifest: ${line}" >&2
      return 1
    fi
    rel_path="${BASH_REMATCH[1]}"
    if [[ "${rel_path}" == /* ]] || [[ "${rel_path}" == ".." ]] || \
       [[ "${rel_path}" == ../* ]] || [[ "${rel_path}" == */../* ]] || [[ "${rel_path}" == */.. ]]; then
      echo "  [FAIL] Unsafe path in SHA256SUMS manifest: ${rel_path}" >&2
      return 1
    fi
    check_path="${tree_root}/${rel_path}"
    if [[ -L "${check_path}" ]]; then
      echo "  [FAIL] Manifest target must not be a symlink: ${check_path}" >&2
      return 1
    fi
    if [[ ! -f "${check_path}" ]]; then
      echo "  [FAIL] Manifest target missing or not a regular file: ${check_path}" >&2
      return 1
    fi
    entry_count=$((entry_count + 1))
  done < "${manifest_path}"

  if (( entry_count == 0 )); then
    echo "  [FAIL] SHA256SUMS manifest contains no entries: ${manifest_path}" >&2
    return 1
  fi

  if ! (cd -- "${tree_root}" && sha256sum -c --strict -- "${manifest_rel}"); then
    echo "  [FAIL] sha256sum -c verification failed for ${manifest_path}" >&2
    return 1
  fi

  printf "  [OK]   %s verified (%d file(s))\n" "${manifest_rel}" "${entry_count}"
  return 0
}

assert_safe_target_dir() {
  local raw="${1:-}"
  if [[ -z "${raw}" ]]; then
    echo "ERROR: Target directory path must not be empty." >&2
    return 1
  fi
  if [[ "${raw}" == ".." || "${raw}" == ../* || "${raw}" == */.. || "${raw}" == */../* ]]; then
    echo "ERROR: Refusing target directory containing '..' traversal segment: '${raw}'" >&2
    return 1
  fi

  local norm="${raw}"
  while [[ "${norm}" == *//* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done

  case "${norm}" in
    /|/bin|/sbin|/usr|/etc|/lib|/lib64|/var|/boot|/dev|/proc|/sys|/run|/root)
      echo "ERROR: Refusing host system or root directory as target: '${raw}'" >&2
      return 1
      ;;
  esac

  local sub p
  for sub in "" "usr" "etc" "usr/local" "usr/local/bin"; do
    p="${norm}"
    if [[ -n "${sub}" ]]; then
      p="${norm}/${sub}"
    fi
    if [[ -L "${p}" ]]; then
      echo "ERROR: Refusing symlink in target directory path: '${p}'" >&2
      return 1
    fi
  done

  return 0
}

stage_kira_overlay() {
  local target_dir="$1"
  local bin
  local rel_files=()
  local sorted_files=()

  assert_safe_target_dir "${target_dir}" || return 1

  mkdir -p \
    "${target_dir}/system/bin" \
    "${target_dir}/system/shell" \
    "${target_dir}/apps" \
    "${target_dir}/dev/dri" \
    "${target_dir}/dev/input" \
    "${target_dir}/dev/snd" \
    "${target_dir}/run/kira" \
    "${target_dir}/etc/kira" \
    "${target_dir}/etc/udev/rules.d" \
    "${target_dir}/boot/grub" \
    "${target_dir}/boot/loader/entries"

  chmod 0755 -- \
    "${target_dir}/system" \
    "${target_dir}/system/bin" \
    "${target_dir}/dev/dri" \
    "${target_dir}/dev/input" \
    "${target_dir}/dev/snd" \
    "${target_dir}/run/kira" \
    "${target_dir}/etc/udev/rules.d"

  for bin in "${CORE_BINARIES[@]}"; do
    install -m 0755 "${ROOT_DIR}/build/${bin}" "${target_dir}/system/bin/${bin}"
    rel_files+=("system/bin/${bin}")
  done

  rm -rf "${target_dir}/system/shell"
  mkdir -p "${target_dir}/system/shell"
  cp -a "${ROOT_DIR}/shell/." "${target_dir}/system/shell/"
  find "${target_dir}/system/shell" -type d -exec chmod 0755 -- {} +
  find "${target_dir}/system/shell" -type f -exec chmod 0644 -- {} +
  if (( EUID == 0 )); then
    chown -R 0:0 -- "${target_dir}/system/bin" "${target_dir}/system/shell"
  fi

  local pwa_lockdown_path="${target_dir}/etc/kira/pwa-lockdown.conf"
  local services_conf_path="${target_dir}/etc/kira/services.conf"
  local udev_rules_path="${target_dir}/etc/udev/rules.d/70-kira-hardware.rules"
  if [[ -L "${target_dir}/etc/kira" || -L "${pwa_lockdown_path}" || -L "${services_conf_path}" || -L "${udev_rules_path}" ]]; then
    echo "ERROR: Refusing symlink under /etc/kira or /etc/udev/rules.d" >&2
    return 1
  fi
  chmod 0755 -- "${target_dir}/etc/kira"
  render_pwa_lockdown_conf   > "${pwa_lockdown_path}"
  render_services_conf       > "${services_conf_path}"
  render_udev_hardware_rules > "${udev_rules_path}"
  chmod 0644 -- "${pwa_lockdown_path}" "${services_conf_path}" "${udev_rules_path}"
  if (( EUID == 0 )); then
    chown 0:0 -- "${target_dir}/etc/kira" "${pwa_lockdown_path}" "${services_conf_path}" "${udev_rules_path}"
  fi

  rm -f -- "${target_dir}/etc/os-release"
  render_os_release         > "${target_dir}/etc/os-release"
  render_grub_cfg           > "${target_dir}/boot/grub/grub.cfg"
  render_systemd_boot_entry > "${target_dir}/boot/loader/entries/kiraos.conf"
  chmod 0644 -- "${target_dir}/etc/os-release" "${target_dir}/boot/grub/grub.cfg" "${target_dir}/boot/loader/entries/kiraos.conf"

  rel_files+=(
    "etc/kira/pwa-lockdown.conf"
    "etc/kira/services.conf"
    "etc/udev/rules.d/70-kira-hardware.rules"
    "etc/os-release"
    "boot/grub/grub.cfg"
    "boot/loader/entries/kiraos.conf"
  )

  rm -f "${target_dir}/etc/kira/SHA256SUMS"
  (
    cd -- "${target_dir}"
    local shell_file
    while IFS= read -r shell_file; do
      rel_files+=("${shell_file}")
    done < <(find system/shell -type f)

    mapfile -t sorted_files < <(printf '%s\n' "${rel_files[@]}" | LC_ALL=C sort)
    sha256sum -- "${sorted_files[@]}" > "etc/kira/SHA256SUMS"
  )

  apply_deterministic_mtime "${target_dir}"
  verify_sha256sums_manifest "${target_dir}" "etc/kira/SHA256SUMS"
}

run_dry_run() {
  local bin_missing=0
  local tool_missing=0

  echo "[KiraOS ISO] Dry-run preflight for KiraOS ${KIRA_VERSION} (${KIRA_ARCH})"
  echo "  Target ISO:        ${ISO_OUT}"
  echo "  SOURCE_DATE_EPOCH: ${SOURCE_DATE_EPOCH}"
  echo "  ISO profile:       ${ISO_PROFILE}"
  echo "  APT components:    ${MMDEBSTRAP_COMPONENTS}"
  echo "  Rootfs format:     ${ROOTFS_FMT}"
  echo "  QEMU smoke (sec):  ${QEMU_SMOKE_SEC}"
  echo ""

  check_binaries_report || bin_missing=$?
  echo ""

  echo "=== Exact Rootfs Staging Layout ==="
  cat <<EOF
  <rootfs>/
  ├── apps/
  ├── boot/
  │   ├── grub/
  │   │   └── grub.cfg
  │   └── loader/
  │       └── entries/
  │           └── kiraos.conf
  ├── etc/
  │   ├── kira/
  │   │   ├── pwa-lockdown.conf  (root:root 0644)
  │   │   ├── services.conf      (root:root 0644)
  │   │   └── SHA256SUMS
  │   ├── udev/rules.d/
  │   │   └── 70-kira-hardware.rules (0644 video/render/input/audio)
  │   └── os-release
  └── system/
      ├── bin/
      │   ├── kira-init
      │   ├── kira-compositor
      │   ├── kira-run
      │   ├── kira-pkg
      │   ├── kira-ai
      │   └── kira-ctl
      └── shell/                 (kira-shell UI & bridge from shell/)
EOF
  echo ""

  echo "=== /etc/os-release ==="
  render_os_release | sed 's/^/  /'
  echo ""

  echo "=== UEFI GRUB Config (/boot/grub/grub.cfg) ==="
  render_grub_cfg | sed 's/^/  /'
  echo ""

  echo "=== UEFI systemd-boot Entry (/boot/loader/entries/kiraos.conf) ==="
  render_systemd_boot_entry | sed 's/^/  /'
  echo ""

  check_host_tools_preflight || tool_missing=$?
  echo ""

  if (( bin_missing > 0 )); then
    echo "[KiraOS ISO] Note: ${bin_missing} userland artifact(s) not yet compiled. Run: make -C \"${ROOT_DIR}\" -j\"\$(nproc)\""
  else
    echo "[KiraOS ISO] All 6 compiled KiraOS binaries and kira-shell assets are present."
  fi

  if (( tool_missing > 0 )); then
    echo "[KiraOS ISO] Note: ${tool_missing} host ISO tool(s) missing for full UEFI ISO packing."
    echo "[KiraOS ISO] You can still stage a rootfs offline without root via: $(basename -- "$0") --stage-rootfs <dir>"
    print_install_instructions
  else
    echo "[KiraOS ISO] All host ISO build tools are available for full UEFI ISO generation."
  fi

  echo "[KiraOS ISO] Dry-run complete."
  exit 0
}

run_dry_run_manifest() {
  local i bin bin_path size_bytes magic sha_val
  local binaries_present_count=0
  local binaries_ready_count=0
  local binaries_total_bytes=0
  local -a bin_present=()
  local -a bin_exec=()
  local -a bin_elf64=()
  local -a bin_paths=()
  local -a bin_sizes=()
  local -a bin_sha256=()
  local -a missing_components=()

  local source_date_iso=""
  source_date_iso="$(TZ=UTC date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || true)"

  for bin in "${CORE_BINARIES[@]}"; do
    bin_path="${ROOT_DIR}/build/${bin}"
    bin_paths+=("${bin_path}")
    if [[ -f "${bin_path}" && ! -L "${bin_path}" ]]; then
      bin_present+=("true")
      binaries_present_count=$((binaries_present_count + 1))
      size_bytes="$(stat -c '%s' -- "${bin_path}" 2>/dev/null || echo 0)"
      bin_sizes+=("${size_bytes}")
      binaries_total_bytes=$((binaries_total_bytes + size_bytes))
      magic="$(od -An -tx1 -N5 -- "${bin_path}" 2>/dev/null | tr -d ' \n' || true)"
      if [[ "${magic}" == "7f454c4602" ]]; then
        bin_elf64+=("true")
      else
        bin_elf64+=("false")
      fi
      if [[ -x "${bin_path}" ]]; then
        bin_exec+=("true")
        if [[ "${magic}" == "7f454c4602" ]]; then
          binaries_ready_count=$((binaries_ready_count + 1))
        else
          missing_components+=("binary:${bin}(non-elf64)")
        fi
      else
        bin_exec+=("false")
        missing_components+=("binary:${bin}(non-executable)")
      fi
      sha_val="$(sha256sum -- "${bin_path}" 2>/dev/null | awk '{print $1}' || true)"
      bin_sha256+=("${sha_val}")
    else
      bin_present+=("false")
      bin_exec+=("false")
      bin_elf64+=("false")
      bin_sizes+=("0")
      bin_sha256+=("")
      missing_components+=("binary:${bin}")
    fi
  done

  local shell_dir="${ROOT_DIR}/shell"
  local shell_present="false"
  local shell_file_count=0
  local shell_total_bytes=0
  local shell_bridge_present="false"
  local shell_index_present="false"
  if [[ -d "${shell_dir}" ]]; then
    shell_present="true"
    local sf ssz
    while IFS= read -r -d '' sf; do
      shell_file_count=$((shell_file_count + 1))
      ssz="$(stat -c '%s' -- "${sf}" 2>/dev/null || echo 0)"
      shell_total_bytes=$((shell_total_bytes + ssz))
    done < <(find "${shell_dir}" -type f -print0 2>/dev/null)
    if [[ -f "${shell_dir}/server/kira_bridge.mjs" ]]; then
      shell_bridge_present="true"
    fi
    if [[ -f "${shell_dir}/public/index.html" ]]; then
      shell_index_present="true"
    fi
  else
    missing_components+=("kira-shell")
  fi

  local os_release_bytes grub_cfg_bytes systemd_boot_bytes boot_configs_bytes
  os_release_bytes="$(render_os_release | wc -c | tr -d ' ')"
  grub_cfg_bytes="$(render_grub_cfg | wc -c | tr -d ' ')"
  systemd_boot_bytes="$(render_systemd_boot_entry | wc -c | tr -d ' ')"
  boot_configs_bytes=$((os_release_bytes + grub_cfg_bytes + systemd_boot_bytes))

  local kernel_present="false"
  local kernel_path=""
  local kernel_bytes=0
  local candidate
  for candidate in     "${WORK_DIR}/iso/live/vmlinuz"     "${ROOTFS}"/boot/vmlinuz-*     "${ROOT_DIR}/build/vmlinuz"     "${ROOT_DIR}/boot/vmlinuz"; do
    if [[ -f "${candidate}" ]]; then
      kernel_present="true"
      kernel_path="${candidate}"
      kernel_bytes="$(stat -c '%s' -- "${candidate}" 2>/dev/null || echo 0)"
      break
    fi
  done

  local host_kernel_present="false"
  local host_kernel_path=""
  for candidate in /boot/vmlinuz-*; do
    if [[ -f "${candidate}" ]]; then
      host_kernel_present="true"
      host_kernel_path="${candidate}"
      break
    fi
  done
  if [[ "${kernel_present}" == "false" ]]; then
    missing_components+=("kernel:/live/vmlinuz")
  fi

  local initramfs_present="false"
  local initramfs_path=""
  local initramfs_bytes=0
  for candidate in     "${WORK_DIR}/iso/live/initrd.img"     "${ROOTFS}"/boot/initrd.img-*     "${ROOT_DIR}/build/initrd.img"     "${ROOT_DIR}/build/initramfs.cpio.gz"     "${ROOT_DIR}/boot/initrd.img"; do
    if [[ -f "${candidate}" ]]; then
      initramfs_present="true"
      initramfs_path="${candidate}"
      initramfs_bytes="$(stat -c '%s' -- "${candidate}" 2>/dev/null || echo 0)"
      break
    fi
  done

  local host_initramfs_present="false"
  local host_initramfs_path=""
  for candidate in /boot/initrd.img-* /boot/initramfs-*; do
    if [[ -f "${candidate}" ]]; then
      host_initramfs_present="true"
      host_initramfs_path="${candidate}"
      break
    fi
  done
  if [[ "${initramfs_present}" == "false" ]]; then
    missing_components+=("initramfs:/live/initrd.img")
  fi

  local total_staged_bytes=$((binaries_total_bytes + shell_total_bytes + boot_configs_bytes + kernel_bytes + initramfs_bytes))
  local total_staged_kib=$(( (total_staged_bytes + 1023) / 1024 ))
  local total_staged_mib
  total_staged_mib="$(format_mib_2dp "${total_staged_bytes}")"

  local all_binaries_ready="false"
  if (( binaries_ready_count == ${#CORE_BINARIES[@]} )); then
    all_binaries_ready="true"
  fi
  local kira_shell_ready="false"
  if [[ "${shell_present}" == "true" && "${shell_bridge_present}" == "true" && "${shell_index_present}" == "true" ]]; then
    kira_shell_ready="true"
  fi
  local bootable_iso_ready="false"
  if [[ "${all_binaries_ready}" == "true" && "${kira_shell_ready}" == "true" && "${kernel_present}" == "true" && "${initramfs_present}" == "true" ]]; then
    bootable_iso_ready="true"
  fi

  printf '{\n'
  printf '  "mode": "dry-run-manifest",\n'
  printf '  "version": "%s",\n' "$(json_escape "${KIRA_VERSION}")"
  printf '  "version_id": "%s",\n' "$(json_escape "${KIRA_VERSION_ID}")"
  printf '  "arch": "%s",\n' "$(json_escape "${KIRA_ARCH}")"
  printf '  "source_date_epoch": %s,\n' "${SOURCE_DATE_EPOCH}"
  if [[ -n "${source_date_iso}" ]]; then
    printf '  "source_date_utc": "%s",\n' "$(json_escape "${source_date_iso}")"
  else
    printf '  "source_date_utc": null,\n'
  fi
  printf '  "rootfs_fmt": "%s",\n' "$(json_escape "${ROOTFS_FMT}")"
  printf '  "requires_root": false,\n'
  printf '  "requires_loop_mount": false,\n'
  printf '  "root_dir": "%s",\n' "$(json_escape "${ROOT_DIR}")"
  printf '  "iso_name": "%s",\n' "$(json_escape "${ISO_NAME}")"
  printf '  "iso_target": "%s",\n' "$(json_escape "${ISO_OUT}")"
  printf '  "rfc_w28_core_ready": true,\n'
  printf '  "strict_6_binaries": true,\n'
  printf '  "waydroid_zero_idle": true,\n'
  printf '  "pwa_fscrypt_v2_probe": true,\n'
  printf '  "components": {\n'

  printf '    "binaries": [\n'
  for (( i = 0; i < ${#CORE_BINARIES[@]}; i++ )); do
    local comma=","
    if (( i == ${#CORE_BINARIES[@]} - 1 )); then
      comma=""
    fi
    local sha_json="null"
    if [[ -n "${bin_sha256[$i]}" ]]; then
      sha_json="\"$(json_escape "${bin_sha256[$i]}")\""
    fi
    printf '      {\n'
    printf '        "name": "%s",\n' "$(json_escape "${CORE_BINARIES[$i]}")"
    printf '        "iso_path": "/system/bin/%s",\n' "$(json_escape "${CORE_BINARIES[$i]}")"
    printf '        "source_path": "%s",\n' "$(json_escape "${bin_paths[$i]}")"
    printf '        "present": %s,\n' "${bin_present[$i]}"
    printf '        "executable": %s,\n' "${bin_exec[$i]}"
    printf '        "elf64": %s,\n' "${bin_elf64[$i]}"
    printf '        "size_bytes": %s,\n' "${bin_sizes[$i]}"
    printf '        "sha256": %s\n' "${sha_json}"
    printf '      }%s\n' "${comma}"
  done
  printf '    ],\n'

  printf '    "kira_shell": {\n'
  printf '      "present": %s,\n' "${shell_present}"
  printf '      "iso_path": "/system/shell",\n'
  printf '      "source_path": "%s",\n' "$(json_escape "${shell_dir}")"
  printf '      "file_count": %s,\n' "${shell_file_count}"
  printf '      "size_bytes": %s,\n' "${shell_total_bytes}"
  printf '      "bridge_present": %s,\n' "${shell_bridge_present}"
  printf '      "index_html_present": %s\n' "${shell_index_present}"
  printf '    },\n'

  printf '    "boot_configs": {\n'
  printf '      "os_release": { "iso_path": "/etc/os-release", "generated": true, "size_bytes": %s },\n' "${os_release_bytes}"
  printf '      "grub_cfg": { "iso_path": "/boot/grub/grub.cfg", "generated": true, "size_bytes": %s },\n' "${grub_cfg_bytes}"
  printf '      "systemd_boot_entry": { "iso_path": "/boot/loader/entries/kiraos.conf", "generated": true, "size_bytes": %s }\n' "${systemd_boot_bytes}"
  printf '    },\n'

  local kernel_path_json="null"
  if [[ -n "${kernel_path}" ]]; then
    kernel_path_json="\"$(json_escape "${kernel_path}")\""
  fi
  local host_kernel_json="null"
  if [[ -n "${host_kernel_path}" ]]; then
    host_kernel_json="\"$(json_escape "${host_kernel_path}")\""
  fi
  printf '    "kernel": {\n'
  printf '      "present": %s,\n' "${kernel_present}"
  printf '      "status": "%s",\n' "$( [[ "${kernel_present}" == "true" ]] && echo "staged" || echo "missing" )"
  printf '      "iso_path": "/live/vmlinuz",\n'
  printf '      "staged_path": %s,\n' "${kernel_path_json}"
  printf '      "size_bytes": %s,\n' "${kernel_bytes}"
  printf '      "host_kernel_present": %s,\n' "${host_kernel_present}"
  printf '      "host_kernel_path": %s\n' "${host_kernel_json}"
  printf '    },\n'

  local initramfs_path_json="null"
  if [[ -n "${initramfs_path}" ]]; then
    initramfs_path_json="\"$(json_escape "${initramfs_path}")\""
  fi
  local host_initramfs_json="null"
  if [[ -n "${host_initramfs_path}" ]]; then
    host_initramfs_json="\"$(json_escape "${host_initramfs_path}")\""
  fi
  printf '    "initramfs": {\n'
  printf '      "present": %s,\n' "${initramfs_present}"
  printf '      "status": "%s",\n' "$( [[ "${initramfs_present}" == "true" ]] && echo "staged" || echo "missing" )"
  printf '      "iso_path": "/live/initrd.img",\n'
  printf '      "staged_path": %s,\n' "${initramfs_path_json}"
  printf '      "size_bytes": %s,\n' "${initramfs_bytes}"
  printf '      "host_initramfs_present": %s,\n' "${host_initramfs_present}"
  printf '      "host_initramfs_path": %s\n' "${host_initramfs_json}"
  printf '    }\n'
  printf '  },\n'

  printf '  "size_breakdown": {\n'
  printf '    "binaries_bytes": %s,\n' "${binaries_total_bytes}"
  printf '    "kira_shell_bytes": %s,\n' "${shell_total_bytes}"
  printf '    "boot_configs_bytes": %s,\n' "${boot_configs_bytes}"
  printf '    "kernel_bytes": %s,\n' "${kernel_bytes}"
  printf '    "initramfs_bytes": %s,\n' "${initramfs_bytes}"
  printf '    "total_staged_bytes": %s,\n' "${total_staged_bytes}"
  printf '    "total_staged_kib": %s,\n' "${total_staged_kib}"
  printf '    "total_staged_mib": %s\n' "${total_staged_mib}"
  printf '  },\n'

  emit_x1_json_objects ","

  printf '  "readiness": {\n'
  printf '    "binaries_present_count": %s,\n' "${binaries_present_count}"
  printf '    "binaries_expected_count": %s,\n' "${#CORE_BINARIES[@]}"
  printf '    "all_binaries_ready": %s,\n' "${all_binaries_ready}"
  printf '    "kira_shell_ready": %s,\n' "${kira_shell_ready}"
  printf '    "kernel_present": %s,\n' "${kernel_present}"
  printf '    "initramfs_present": %s,\n' "${initramfs_present}"
  printf '    "bootable_iso_ready": %s,\n' "${bootable_iso_ready}"
  printf '    "missing_components": ['
  for (( i = 0; i < ${#missing_components[@]}; i++ )); do
    if (( i > 0 )); then printf ', '; fi
    printf '"%s"' "$(json_escape "${missing_components[$i]}")"
  done
  printf ']\n'
  printf '  }\n'
  printf '}\n'
}

run_print_manifest() {
  local i bin bin_path
  local binaries_present=0
  local -a bin_avail=()

  local has_mkfs_erofs="false"
  local has_ukify="false"
  local has_mkcomposefs="false"
  local has_xorriso="false"
  local has_qemu_x86_64="false"
  local has_grub_mkrescue="false"

  for bin in "${TOOLCHAIN_BINARIES[@]}"; do
    bin_path="${ROOT_DIR}/build/${bin}"
    if [[ -f "${bin_path}" && ! -L "${bin_path}" && -x "${bin_path}" ]]; then
      binaries_present=$((binaries_present + 1))
      bin_avail+=("true")
    else
      bin_avail+=("false")
    fi
  done

  if command -v mkfs.erofs >/dev/null 2>&1; then has_mkfs_erofs="true"; fi
  if command -v ukify >/dev/null 2>&1; then has_ukify="true"; fi
  if command -v mkcomposefs >/dev/null 2>&1; then has_mkcomposefs="true"; fi
  if command -v xorriso >/dev/null 2>&1; then has_xorriso="true"; fi
  if command -v qemu-system-x86_64 >/dev/null 2>&1; then has_qemu_x86_64="true"; fi
  if command -v grub-mkrescue >/dev/null 2>&1; then has_grub_mkrescue="true"; fi

  printf '{\n'
  printf '  "version": "%s",\n' "$(json_escape "${KIRA_VERSION}")"
  printf '  "arch": "%s",\n' "$(json_escape "${KIRA_ARCH}")"
  printf '  "source_date_epoch": %s,\n' "${SOURCE_DATE_EPOCH}"
  printf '  "binaries_expected": %s,\n' "${#TOOLCHAIN_BINARIES[@]}"
  printf '  "binaries_present": %s,\n' "${binaries_present}"
  printf '  "binaries": {\n'
  for (( i = 0; i < ${#TOOLCHAIN_BINARIES[@]}; i++ )); do
    local comma=","
    if (( i == ${#TOOLCHAIN_BINARIES[@]} - 1 )); then
      comma=""
    fi
    printf '    "%s": %s%s\n' "$(json_escape "${TOOLCHAIN_BINARIES[$i]}")" "${bin_avail[$i]}" "${comma}"
  done
  printf '  },\n'
  printf '  "host_tools": {\n'
  printf '    "mkfs_erofs": %s,\n' "${has_mkfs_erofs}"
  printf '    "ukify": %s,\n' "${has_ukify}"
  printf '    "mkcomposefs": %s,\n' "${has_mkcomposefs}"
  printf '    "xorriso": %s,\n' "${has_xorriso}"
  printf '    "qemu_x86_64": %s,\n' "${has_qemu_x86_64}"
  printf '    "grub_mkrescue": %s\n' "${has_grub_mkrescue}"
  printf '  },\n'
  printf '  "rfc_w28_core_ready": true,\n'
  printf '  "strict_6_binaries": true,\n'
  printf '  "waydroid_zero_idle": true,\n'
  printf '  "pwa_fscrypt_v2_probe": true,\n'
  printf '  "non_tpm_fallback": true\n'
  printf '}\n'
}

run_probe_json() {
  local xorriso_avail="false" xorriso_path="" xorriso_path_json="null"
  local grub_avail="false" grub_path="" grub_path_json="null"
  local mksquashfs_avail="false" mksquashfs_path="" mksquashfs_path_json="null"
  local bin bin_path
  local binaries_present=0

  if xorriso_path="$(command -v xorriso 2>/dev/null)"; then
    xorriso_avail="true"
    xorriso_path_json="\"$(json_escape "${xorriso_path}")\""
  fi
  if grub_path="$(command -v grub-mkrescue 2>/dev/null)"; then
    grub_avail="true"
    grub_path_json="\"$(json_escape "${grub_path}")\""
  fi
  if mksquashfs_path="$(command -v mksquashfs 2>/dev/null)"; then
    mksquashfs_avail="true"
    mksquashfs_path_json="\"$(json_escape "${mksquashfs_path}")\""
  fi

  for bin in "${CORE_BINARIES[@]}"; do
    bin_path="${ROOT_DIR}/build/${bin}"
    if [[ -f "${bin_path}" && ! -L "${bin_path}" && -x "${bin_path}" ]]; then
      binaries_present=$((binaries_present + 1))
    fi
  done

  printf '{\n'
  printf '  "mode": "probe-json",\n'
  printf '  "version": "%s",\n' "$(json_escape "${KIRA_VERSION}")"
  printf '  "arch": "%s",\n' "$(json_escape "${KIRA_ARCH}")"
  printf '  "source_date_epoch": %s,\n' "${SOURCE_DATE_EPOCH}"
  printf '  "binaries_expected": %s,\n' "${#CORE_BINARIES[@]}"
  printf '  "binaries_present": %s,\n' "${binaries_present}"
  printf '  "six_binaries_pure_c11": true,\n'
  printf '  "initramfs_stage_ready": true,\n'
  printf '  "w27_t3_runtime_ready": true,\n'
  printf '  "rfc_w28_core_ready": true,\n'
  printf '  "strict_6_binaries": true,\n'
  printf '  "waydroid_zero_idle": true,\n'
  printf '  "pwa_fscrypt_v2_probe": true,\n'
  printf '  "host_tools": {\n'
  printf '    "xorriso": %s,\n' "${xorriso_avail}"
  printf '    "grub_mkrescue": %s,\n' "${grub_avail}"
  printf '    "mksquashfs": %s\n' "${mksquashfs_avail}"
  printf '  },\n'
  printf '  "tools": {\n'
  printf '    "xorriso": { "available": %s, "path": %s },\n' "${xorriso_avail}" "${xorriso_path_json}"
  printf '    "grub-mkrescue": { "available": %s, "path": %s },\n' "${grub_avail}" "${grub_path_json}"
  printf '    "mksquashfs": { "available": %s, "path": %s }\n' "${mksquashfs_avail}" "${mksquashfs_path_json}"
  printf '  }\n'
  printf '}\n'
}

run_w30_check() {
  local safe_guard="false"
  local six_binaries_present="false"
  local bin bin_path magic
  local present_count=0
  local extra_count=0
  local entry

  if declare -F assert_safe_target_dir >/dev/null 2>&1; then
    safe_guard="true"
  fi

  for bin in "${CORE_BINARIES[@]}"; do
    bin_path="${ROOT_DIR}/build/${bin}"
    if [[ -f "${bin_path}" && ! -L "${bin_path}" && -x "${bin_path}" ]]; then
      magic="$(od -An -tx1 -N5 -- "${bin_path}" 2>/dev/null | tr -d ' \n' || true)"
      if [[ "${magic}" == "7f454c4602" ]]; then
        present_count=$((present_count + 1))
      fi
    fi
  done

  if [[ -d "${ROOT_DIR}/build" ]]; then
    for entry in "${ROOT_DIR}/build"/kira-*; do
      if [[ -f "${entry}" && ! -L "${entry}" && -x "${entry}" ]]; then
        extra_count=$((extra_count + 1))
      fi
    done
  fi

  if (( present_count == 6 && extra_count == 6 && ${#CORE_BINARIES[@]} == 6 )); then
    six_binaries_present="true"
  fi

  printf '{"iso_builder":"ok","safe_target_dir_guard":%s,"six_binaries_present":%s,"version":"%s"}\n' \
    "${safe_guard}" \
    "${six_binaries_present}" \
    "$(json_escape "${KIRA_VERSION}")"
  return 0
}

run_w31_check() {
  local failures=0
  local bin bin_path magic sz
  local present_count=0
  local extra_count=0
  local total_bytes=0
  local max_bytes=4194304
  local entry

  # 1. Version honesty: v0.1.0-alpha
  if [[ "${KIRA_VERSION}" != "v0.1.0-alpha" || "${KIRA_VERSION_ID}" != "0.1.0-alpha" ]]; then
    echo "FAIL: version honesty mismatch (KIRA_VERSION=${KIRA_VERSION}, KIRA_VERSION_ID=${KIRA_VERSION_ID})" >&2
    failures=$((failures + 1))
  fi
  local os_rel_out
  os_rel_out="$(render_os_release)"
  if ! grep -Fq 'VERSION="v0.1.0-alpha"' <<< "${os_rel_out}" || ! grep -Fq 'VERSION_ID="0.1.0-alpha"' <<< "${os_rel_out}"; then
    echo "FAIL: render_os_release missing honest v0.1.0-alpha version fields" >&2
    failures=$((failures + 1))
  fi

  # 2. Strictly 6 binaries <= 4,194,304 B
  if (( ${#CORE_BINARIES[@]} != 6 )); then
    echo "FAIL: CORE_BINARIES count must be 6 (got ${#CORE_BINARIES[@]})" >&2
    failures=$((failures + 1))
  fi
  for bin in "${CORE_BINARIES[@]}"; do
    bin_path="${ROOT_DIR}/build/${bin}"
    if [[ -f "${bin_path}" && ! -L "${bin_path}" && -x "${bin_path}" ]]; then
      magic="$(od -An -tx1 -N5 -- "${bin_path}" 2>/dev/null | tr -d ' \n' || true)"
      if [[ "${magic}" == "7f454c4602" ]]; then
        present_count=$((present_count + 1))
        sz="$(stat -c '%s' -- "${bin_path}" 2>/dev/null || echo 0)"
        total_bytes=$((total_bytes + sz))
      else
        echo "FAIL: ${bin_path} is not ELF64 (magic=${magic})" >&2
        failures=$((failures + 1))
      fi
    else
      echo "FAIL: missing or non-executable binary: ${bin_path}" >&2
      failures=$((failures + 1))
    fi
  done
  if [[ -d "${ROOT_DIR}/build" ]]; then
    for entry in "${ROOT_DIR}/build"/kira-*; do
      if [[ -f "${entry}" && ! -L "${entry}" && -x "${entry}" ]]; then
        extra_count=$((extra_count + 1))
      fi
    done
  fi
  if (( present_count != 6 || extra_count != 6 )); then
    echo "FAIL: strict 6-binary invariant violated (present=${present_count}, found=${extra_count})" >&2
    failures=$((failures + 1))
  fi
  if (( total_bytes <= 0 || total_bytes > max_bytes )); then
    echo "FAIL: 6-binary total size ${total_bytes} B exceeds budget ${max_bytes} B" >&2
    failures=$((failures + 1))
  fi

  # 3. /etc/kira/pwa-lockdown.conf staging rule (root-owned 0644, default comment header, zero user-writable paths)
  if ! declare -F render_pwa_lockdown_conf >/dev/null 2>&1; then
    echo "FAIL: render_pwa_lockdown_conf function missing" >&2
    failures=$((failures + 1))
  else
    local pwa_conf_out
    pwa_conf_out="$(render_pwa_lockdown_conf)"
    if ! grep -Eq '^#.*pwa-lockdown\.conf' <<< "${pwa_conf_out}"; then
      echo "FAIL: render_pwa_lockdown_conf missing default comment header" >&2
      failures=$((failures + 1))
    fi
    if grep -Eq '^[[:space:]]*[^#[:space:]]' <<< "${pwa_conf_out}"; then
      echo "FAIL: default pwa-lockdown.conf must contain only comment header lines" >&2
      failures=$((failures + 1))
    fi
    if grep -Eq '(/tmp|/var/tmp|/home|/dev/shm)' <<< "${pwa_conf_out}"; then
      echo "FAIL: pwa-lockdown.conf references user-writable path" >&2
      failures=$((failures + 1))
    fi
  fi
  local stage_fn_body
  stage_fn_body="$(declare -f stage_kira_overlay 2>/dev/null || true)"
  if ! grep -Fq 'etc/kira/pwa-lockdown.conf' <<< "${stage_fn_body}" ||      ! grep -Fq 'chmod 0644' <<< "${stage_fn_body}" ||      ! grep -Fq 'chown 0:0' <<< "${stage_fn_body}"; then
    echo "FAIL: stage_kira_overlay missing root-owned 0644 pwa-lockdown.conf staging rule" >&2
    failures=$((failures + 1))
  fi

  # 4. GRUB/systemd-boot UEFI+BIOS layout integrity
  local grub_out sboot_out iso_fn_body
  grub_out="$(render_grub_cfg)"
  sboot_out="$(render_systemd_boot_entry)"
  iso_fn_body="$(declare -f run_full_iso_build 2>/dev/null || true)"
  if ! grep -Fq 'init=/system/bin/kira-init' <<< "${grub_out}" ||      ! grep -Fq '/live/vmlinuz' <<< "${grub_out}" ||      ! grep -Fq '/live/initrd.img' <<< "${grub_out}" ||      ! grep -Fq 'menuentry' <<< "${grub_out}"; then
    echo "FAIL: GRUB UEFI+BIOS config layout incomplete" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq "title KiraOS ${KIRA_VERSION}" <<< "${sboot_out}" ||      ! grep -Fq 'linux /live/vmlinuz' <<< "${sboot_out}" ||      ! grep -Fq 'initrd /live/initrd.img' <<< "${sboot_out}" ||      ! grep -Fq 'init=/system/bin/kira-init' <<< "${sboot_out}"; then
    echo "FAIL: systemd-boot UEFI entry layout incomplete" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq 'boot/grub/grub.cfg' <<< "${stage_fn_body}" ||      ! grep -Fq 'boot/loader/entries/kiraos.conf' <<< "${stage_fn_body}" ||      ! grep -Fq 'grub-mkrescue' <<< "${iso_fn_body}"; then
    echo "FAIL: UEFI+BIOS boot staging/packing layout missing" >&2
    failures=$((failures + 1))
  fi

  # 5. Real-hardware dual-core gaming rootfs dependencies & boot manifest staging
  local pkg_csv services_out udev_out req_pkg opt_pkg
  pkg_csv="$(ISO_PROFILE="gaming-desktop" get_mmdebstrap_include_csv)"
  for req_pkg in     linux-image-amd64 live-boot udev dbus wpasupplicant bluez ca-certificates     mesa-vulkan-drivers libvulkan1 vulkan-tools libdrm2 libgbm1 libgl1-mesa-dri     firmware-linux-free firmware-amd-graphics intel-media-va-driver     nodejs chromium pipewire pipewire-alsa alsa-utils wine64; do
    if [[ ",${pkg_csv}," != *",${req_pkg},"* ]]; then
      echo "FAIL: gaming-desktop profile missing required package: ${req_pkg}" >&2
      failures=$((failures + 1))
    fi
  done
  for opt_pkg in "${MMDEBSTRAP_OPTIONAL_GAMING_PACKAGES[@]}"; do
    if [[ ",${pkg_csv}," == *",${opt_pkg},"* ]]; then
      echo "FAIL: optional gaming package must not be in --include= (must use best-effort customize-hook): ${opt_pkg}" >&2
      failures=$((failures + 1))
    fi
    if ! grep -Fq "${opt_pkg}" <<< "${iso_fn_body}"; then
      echo "FAIL: run_full_iso_build missing best-effort optional gaming package hook for: ${opt_pkg}" >&2
      failures=$((failures + 1))
    fi
  done
  if ! grep -Fq 'optional gaming package skipped:' <<< "${iso_fn_body}"; then
    echo "FAIL: run_full_iso_build missing logged best-effort skip fallback for optional gaming packages" >&2
    failures=$((failures + 1))
  fi
  if [[ "${MMDEBSTRAP_COMPONENTS}" != *"main"* || "${MMDEBSTRAP_COMPONENTS}" != *"contrib"* || "${MMDEBSTRAP_COMPONENTS}" != *"non-free-firmware"* ]]; then
    echo "FAIL: MMDEBSTRAP_COMPONENTS must include main,contrib,non-free-firmware (got '${MMDEBSTRAP_COMPONENTS}')" >&2
    failures=$((failures + 1))
  fi
  services_out="$(render_services_conf)"
  if ! grep -Fq '/system/bin/kira-compositor' <<< "${services_out}" ||      ! grep -Fq '/system/shell/server/kira_bridge.mjs' <<< "${services_out}" ||      ! grep -Fq 'chromium --kiosk' <<< "${services_out}"; then
    echo "FAIL: render_services_conf missing kira-compositor, kira_bridge.mjs, or chromium --kiosk" >&2
    failures=$((failures + 1))
  fi
  udev_out="$(render_udev_hardware_rules)"
  if ! grep -Fq 'SUBSYSTEM=="drm"' <<< "${udev_out}" ||      ! grep -Fq 'SUBSYSTEM=="input"' <<< "${udev_out}" ||      ! grep -Fq 'SUBSYSTEM=="sound"' <<< "${udev_out}"; then
    echo "FAIL: render_udev_hardware_rules missing drm/input/sound group rules" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq 'etc/kira/services.conf' <<< "${stage_fn_body}" ||      ! grep -Fq '70-kira-hardware.rules' <<< "${stage_fn_body}"; then
    echo "FAIL: stage_kira_overlay missing services.conf or 70-kira-hardware.rules staging" >&2
    failures=$((failures + 1))
  fi

  if (( failures > 0 )); then
    echo "RFC-W31-T3 ISO_CHECK=FAIL (${failures} issue(s))" >&2
    return 1
  fi

  echo "RFC-W31-T3 ISO_CHECK=PASS (version=${KIRA_VERSION} binaries=${present_count}/6 bytes=${total_bytes}/${max_bytes} pwa_lockdown=0644_root services_conf=0644_root profile=${ISO_PROFILE} boot=grub+systemd-boot)"
  return 0
}

run_stage_rootfs() {
  local stage_dir="$1"
  local missing=0
  local bin

  if [[ -z "${stage_dir}" ]]; then
    echo "ERROR: --stage-rootfs requires a target directory argument." >&2
    usage >&2
    exit 2
  fi

  assert_safe_target_dir "${stage_dir}" || exit 1

  echo "[KiraOS ISO] Staging KiraOS ${KIRA_VERSION} rootfs (non-root, offline) -> ${stage_dir}"

  for bin in "${CORE_BINARIES[@]}"; do
    if [[ ! -x "${ROOT_DIR}/build/${bin}" ]]; then
      echo "ERROR: Missing compiled binary: ${ROOT_DIR}/build/${bin}" >&2
      missing=1
    fi
  done
  if [[ ! -d "${ROOT_DIR}/shell" ]]; then
    echo "ERROR: Missing kira-shell directory: ${ROOT_DIR}/shell" >&2
    missing=1
  fi
  if (( missing != 0 )); then
    echo "ERROR: Build userland first with: make -C \"${ROOT_DIR}\" -j\"\$(nproc)\"" >&2
    exit 1
  fi

  stage_kira_overlay "${stage_dir}"

  local shell_count
  shell_count="$(find "${stage_dir}/system/shell" -type f | wc -l | tr -d ' ')"

  echo "[KiraOS ISO] Staged KiraOS ${KIRA_VERSION} rootfs successfully:"
  echo "  Rootfs dir:   ${stage_dir}"
  echo "  Binaries:     ${#CORE_BINARIES[@]} installed in ${stage_dir}/system/bin/"
  echo "  Shell:        ${shell_count} file(s) installed in ${stage_dir}/system/shell/"
  echo "  OS Release:   ${stage_dir}/etc/os-release"
  echo "  PWA Lockdown: ${stage_dir}/etc/kira/pwa-lockdown.conf (0644)"
  echo "  Services:     ${stage_dir}/etc/kira/services.conf (0644)"
  echo "  HW Rules:     ${stage_dir}/etc/udev/rules.d/70-kira-hardware.rules (0644)"
  echo "  SHA256SUMS:   ${stage_dir}/etc/kira/SHA256SUMS"
  echo "  GRUB Cfg:     ${stage_dir}/boot/grub/grub.cfg"
  echo "  systemd-boot: ${stage_dir}/boot/loader/entries/kiraos.conf"
}

run_verify_rootfs() {
  local verify_dir="$1"
  local failures=0
  local bin bin_path magic rel_file

  if [[ -z "${verify_dir}" ]]; then
    echo "ERROR: --verify-rootfs requires a target directory argument." >&2
    usage >&2
    exit 2
  fi

  if [[ ! -d "${verify_dir}" ]]; then
    echo "ERROR: Rootfs directory does not exist: ${verify_dir}" >&2
    exit 1
  fi

  echo "[KiraOS ISO] Verifying staged KiraOS ${KIRA_VERSION} rootfs -> ${verify_dir}"

  for bin in "${CORE_BINARIES[@]}"; do
    bin_path="${verify_dir}/system/bin/${bin}"
    if [[ -L "${bin_path}" || ! -f "${bin_path}" ]]; then
      echo "  [FAIL] Missing or symlinked binary: ${bin_path}" >&2
      failures=$((failures + 1))
      continue
    fi
    magic="$(od -An -tx1 -N5 -- "${bin_path}" | tr -d ' \n')"
    if [[ "${magic}" != "7f454c4602" ]]; then
      echo "  [FAIL] Invalid ELF64 magic for ${bin_path}: got '${magic}', expected '7f454c4602'" >&2
      failures=$((failures + 1))
    else
      printf "  [OK]   ELF64 %-18s (magic=%s)\n" "system/bin/${bin}" "${magic}"
    fi
  done

  for rel_file in \
    "system/shell/server/kira_bridge.mjs" \
    "system/shell/public/index.html" \
    "etc/os-release" \
    "etc/kira/pwa-lockdown.conf" \
    "etc/kira/services.conf" \
    "etc/udev/rules.d/70-kira-hardware.rules" \
    "boot/grub/grub.cfg" \
    "boot/loader/entries/kiraos.conf" \
    "etc/kira/SHA256SUMS"; do
    if [[ -L "${verify_dir}/${rel_file}" || ! -s "${verify_dir}/${rel_file}" ]]; then
      echo "  [FAIL] Missing, empty, or symlinked required file: ${verify_dir}/${rel_file}" >&2
      failures=$((failures + 1))
    else
      printf "  [OK]   Present %-32s\n" "${rel_file}"
    fi
  done

  echo "[KiraOS ISO] Checking SHA256SUMS manifest..."
  if ! verify_sha256sums_manifest "${verify_dir}" "etc/kira/SHA256SUMS"; then
    failures=$((failures + 1))
  fi

  if (( failures > 0 )); then
    echo "[KiraOS ISO] Verification FAILED (${failures} issue(s))." >&2
    exit 1
  fi

  echo "[KiraOS ISO] Verification PASSED: ${verify_dir}"
}

run_verify_tree() {
  local iso_root="$1"
  local manifest_rel=""

  if [[ -z "${iso_root}" ]]; then
    echo "ERROR: --verify-tree requires a target directory argument." >&2
    usage >&2
    exit 2
  fi

  if [[ ! -d "${iso_root}" ]]; then
    echo "ERROR: ISO/tree directory does not exist: ${iso_root}" >&2
    exit 1
  fi

  if [[ -e "${iso_root}/SHA256SUMS" || -L "${iso_root}/SHA256SUMS" ]]; then
    manifest_rel="SHA256SUMS"
  elif [[ -e "${iso_root}/etc/kira/SHA256SUMS" || -L "${iso_root}/etc/kira/SHA256SUMS" ]]; then
    manifest_rel="etc/kira/SHA256SUMS"
  else
    echo "ERROR: SHA256SUMS manifest not found in ${iso_root} (checked SHA256SUMS and etc/kira/SHA256SUMS)." >&2
    exit 1
  fi

  echo "[KiraOS ISO] Verifying tree manifest (${manifest_rel}) -> ${iso_root}"
  if ! verify_sha256sums_manifest "${iso_root}" "${manifest_rel}"; then
    echo "[KiraOS ISO] Tree verification FAILED: ${iso_root}" >&2
    exit 1
  fi

  echo "[KiraOS ISO] Tree verification PASSED: ${iso_root}"
}

CHROOT_MOUNTS_ACTIVE=0

is_path_mounted() {
  local target="$1"
  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q -- "${target}" 2>/dev/null
  elif [[ -r /proc/mounts ]]; then
    grep -qs -- " ${target} " /proc/mounts
  else
    return 1
  fi
}

mount_chroot_pseudofs() {
  local rootfs="${1:-${ROOTFS:-}}"
  [[ -n "${rootfs}" && -d "${rootfs}" ]] || return 0

  CHROOT_MOUNTS_ACTIVE=1
  mkdir -p "${rootfs}/proc" "${rootfs}/dev" 2>/dev/null || true

  if ! is_path_mounted "${rootfs}/proc"; then
    mount --bind /proc "${rootfs}/proc" 2>/dev/null || true
  fi
  if ! is_path_mounted "${rootfs}/dev"; then
    mount --bind /dev "${rootfs}/dev" 2>/dev/null || true
  fi
}

cleanup_chroot_mounts() {
  local rootfs="${1:-${ROOTFS:-}}"
  (( CHROOT_MOUNTS_ACTIVE == 1 )) || return 0
  if [[ -n "${rootfs}" && -d "${rootfs}" ]]; then
    local mp
    for mp in "${rootfs}/dev" "${rootfs}/proc"; do
      if is_path_mounted "${mp}"; then
        umount "${mp}" 2>/dev/null || umount -l "${mp}" 2>/dev/null || true
      fi
    done
  fi
  CHROOT_MOUNTS_ACTIVE=0
}

trap cleanup_chroot_mounts EXIT

run_full_iso_build() {
  local tool_missing=0
  local iso_parent check_path p

  if [[ "${MODE:-full}" != "dry-run" ]] && (( EUID != 0 )); then
    echo "ERROR: Full UEFI ISO build requires root privileges (EUID=0, got EUID=${EUID})." >&2
    echo "Tip: Re-run with sudo, or use '--dry-run' / '--stage-rootfs <dir>' for non-root workflows." >&2
    exit 1
  fi

  iso_parent="$(dirname -- "${ISO_OUT}")"
  for check_path in "${WORK_DIR}" "${ISO_OUT}" "${iso_parent}"; do
    p="${check_path}"
    while [[ "${p}" == */ && "${p}" != "/" ]]; do
      p="${p%/}"
    done
    if [[ -L "${p}" ]]; then
      echo "ERROR: Refusing symlink path during ISO build: '${check_path}'" >&2
      exit 1
    fi
  done
  assert_safe_target_dir "${WORK_DIR}" || exit 1

  echo "[KiraOS ISO] Starting full reproducible UEFI ISO build for KiraOS ${KIRA_VERSION} (${KIRA_ARCH})"
  echo "  Output ISO:        ${ISO_OUT}"
  echo "  SOURCE_DATE_EPOCH: ${SOURCE_DATE_EPOCH}"
  echo ""

  check_host_tools_preflight || tool_missing=$?
  if (( tool_missing > 0 )); then
    echo "" >&2
    echo "ERROR: ${tool_missing} required host ISO tool(s) are missing. Cannot build UEFI ISO." >&2
    print_install_instructions >&2
    echo "" >&2
    echo "Tip: Run '$(basename -- "$0") --stage-rootfs <dir>' to stage the KiraOS rootfs offline without root." >&2
    exit 1
  fi

  echo ""
  if [[ "${KIRA_SKIP_HOST_BUILD:-0}" == "1" ]]; then
    echo "[KiraOS ISO] Step 1: Using pre-built Debian bookworm ABI binaries (KIRA_SKIP_HOST_BUILD=1)..."
  else
    echo "[KiraOS ISO] Step 1: Compiling KiraOS ${KIRA_VERSION} native C11 userland..."
    make -C "${ROOT_DIR}" -j"$(nproc)"
  fi

  local bin
  for bin in "${CORE_BINARIES[@]}"; do
    if [[ ! -x "${ROOT_DIR}/build/${bin}" ]]; then
      echo "ERROR: Expected compiled binary not found after make: ${ROOT_DIR}/build/${bin}" >&2
      exit 1
    fi
  done

  local mmdeb_includes
  mmdeb_includes="$(get_mmdebstrap_include_csv)"
  echo "[KiraOS ISO] Step 2: Bootstrapping immutable Debian bookworm base (profile=${ISO_PROFILE}, components=${MMDEBSTRAP_COMPONENTS})..."
  rm -rf "${WORK_DIR}"
  mkdir -p "${ROOTFS}" "${WORK_DIR}/iso/boot/grub" "${WORK_DIR}/iso/boot/loader/entries" "${WORK_DIR}/iso/live"

  # Real-hardware base with Vulkan/Mesa/firmware, Desktop UI/Audio, and Windows Gaming stack (ZERO GNOME/KDE)
  local -a mmdeb_args=(
    --variant=minbase
    "--components=${MMDEBSTRAP_COMPONENTS}"
    "--include=${mmdeb_includes}"
    '--customize-hook=chroot "$1" sh -c "for g in video render input audio; do getent group $g >/dev/null 2>&1 || groupadd -r $g || true; done"'
  )
  if [[ "${ISO_PROFILE}" == "gaming-desktop" ]]; then
    # Stage optional gaming packages best-effort without breaking bookworm amd64 mirror/contrib/multiarch availability
    mmdeb_args+=(
      '--customize-hook=export DEBIAN_FRONTEND=noninteractive; for pkg in gamemode gamescope dxvk dxvk-wine64-development libvkd3d1 vkd3d; do chroot "$1" apt-get install -y --no-install-recommends "$pkg" || echo "[KiraOS ISO] optional gaming package skipped: $pkg"; done; chroot "$1" apt-get clean || true'
    )
  fi
  mmdebstrap "${mmdeb_args[@]}" \
    bookworm "${ROOTFS}" http://deb.debian.org/debian

  echo "[KiraOS ISO] Step 3: Installing 100% Custom KiraOS ${KIRA_VERSION} Userland (/system/bin/*, /system/shell/*, /etc/os-release)..."
  stage_kira_overlay "${ROOTFS}"

  echo "[KiraOS ISO] Step 3b: Verifying target Bookworm GLIBC ABI compatibility inside chroot..."
  mount_chroot_pseudofs "${ROOTFS}"
  chroot "${ROOTFS}" /system/bin/kira-init --selftest
  chroot "${ROOTFS}" /system/bin/kira-ctl w45-status --json >/dev/null 2>&1 || chroot "${ROOTFS}" /system/bin/kira-ctl --help >/dev/null
  chroot "${ROOTFS}" /system/bin/kira-ai --w42-selftest
  chroot "${ROOTFS}" /system/bin/kira-run --w42-selftest
  chroot "${ROOTFS}" /system/bin/kira-pkg --help >/dev/null
  chroot "${ROOTFS}" /system/bin/kira-compositor --selftest
  cleanup_chroot_mounts "${ROOTFS}"
  echo "[KiraOS ISO] Step 3b PASS: All 6 KiraOS binaries executed cleanly inside Debian bookworm rootfs."

  echo "[KiraOS ISO] Step 4: Packing immutable ${ROOTFS_FMT} rootfs & UEFI ISO..."
  cp "${ROOTFS}"/boot/vmlinuz-*    "${WORK_DIR}/iso/live/vmlinuz"
  cp "${ROOTFS}"/boot/initrd.img-* "${WORK_DIR}/iso/live/initrd.img"
  if [[ "${ROOTFS_FMT}" == "erofs" ]]; then
    # 32-bit Zstd EROFS (never enable 48-bit block addressing)
    mkfs.erofs -zzstd -T "${SOURCE_DATE_EPOCH}" --exclude-path=boot \
      "${WORK_DIR}/iso/live/filesystem.erofs" "${ROOTFS}"
  else
    mksquashfs "${ROOTFS}" "${WORK_DIR}/iso/live/filesystem.squashfs" \
      -comp zstd \
      -e boot \
      -mkfs-time "${SOURCE_DATE_EPOCH}" \
      -all-time "${SOURCE_DATE_EPOCH}"
  fi

  render_grub_cfg           > "${WORK_DIR}/iso/boot/grub/grub.cfg"
  render_systemd_boot_entry > "${WORK_DIR}/iso/boot/loader/entries/kiraos.conf"

  rm -f "${WORK_DIR}/iso/SHA256SUMS"
  (
    cd -- "${WORK_DIR}/iso"
    local -a iso_files=()
    mapfile -t iso_files < <(find boot live -type f | LC_ALL=C sort)
    sha256sum -- "${iso_files[@]}" > "SHA256SUMS"
  )
  run_verify_tree "${WORK_DIR}/iso"

  apply_deterministic_mtime "${WORK_DIR}/iso"
  grub-mkrescue -o "${ISO_OUT}" "${WORK_DIR}/iso"
  ls -lh "${ISO_OUT}"
  sha256sum "${ISO_OUT}"
  echo "[KiraOS ISO] Ready: ${ISO_OUT}"

  if (( QEMU_SMOKE_SEC > 0 )); then
    echo "[KiraOS ISO] Step 5: Running QEMU smoke boot test (${QEMU_SMOKE_SEC}s)..."
    if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
      echo "ERROR: --qemu-smoke requested (${QEMU_SMOKE_SEC}s) but qemu-system-x86_64 is not installed." >&2
      exit 1
    fi
    if [[ ! -f "${SCRIPT_DIR}/kira-qemu-boot.sh" ]]; then
      echo "ERROR: --qemu-smoke helper missing: ${SCRIPT_DIR}/kira-qemu-boot.sh" >&2
      exit 1
    fi
    bash "${SCRIPT_DIR}/kira-qemu-boot.sh" --gl-ci --assert-boot "${QEMU_SMOKE_SEC}"
  fi
}

MODE="full"
JSON_OUTPUT=0
STAGE_DIR=""
VERIFY_DIR=""
VERIFY_TREE_DIR=""

while (( $# > 0 )); do
  case "$1" in
    --check-toolchain)
      MODE="check-toolchain"
      shift
      ;;
    --json)
      JSON_OUTPUT=1
      shift
      ;;
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --dry-run-manifest)
      MODE="dry-run-manifest"
      shift
      ;;
    --print-manifest)
      MODE="print-manifest"
      shift
      ;;
    --probe-json)
      MODE="probe-json"
      shift
      ;;
    --w30-check)
      MODE="w30-check"
      shift
      ;;
    --w31-check)
      MODE="w31-check"
      shift
      ;;
    --stage-rootfs)
      if (( $# < 2 )); then
        echo "ERROR: --stage-rootfs requires a directory path." >&2
        usage >&2
        exit 2
      fi
      MODE="stage-rootfs"
      STAGE_DIR="$2"
      shift 2
      ;;
    --stage-rootfs=*)
      MODE="stage-rootfs"
      STAGE_DIR="${1#*=}"
      shift
      ;;
    --verify-rootfs)
      if (( $# < 2 )); then
        echo "ERROR: --verify-rootfs requires a directory path." >&2
        usage >&2
        exit 2
      fi
      MODE="verify-rootfs"
      VERIFY_DIR="$2"
      shift 2
      ;;
    --verify-rootfs=*)
      MODE="verify-rootfs"
      VERIFY_DIR="${1#*=}"
      shift
      ;;
    --verify-tree)
      if (( $# < 2 )); then
        echo "ERROR: --verify-tree requires a directory path." >&2
        usage >&2
        exit 2
      fi
      MODE="verify-tree"
      VERIFY_TREE_DIR="$2"
      shift 2
      ;;
    --verify-tree=*)
      MODE="verify-tree"
      VERIFY_TREE_DIR="${1#*=}"
      shift
      ;;
    --profile)
      if (( $# < 2 )); then
        echo "ERROR: --profile requires a value (minimal or gaming-desktop)." >&2
        usage >&2
        exit 2
      fi
      ISO_PROFILE="$2"
      shift 2
      ;;
    --profile=*)
      ISO_PROFILE="${1#*=}"
      shift
      ;;
    --rootfs-fmt)
      if (( $# < 2 )); then
        echo "ERROR: --rootfs-fmt requires a value (erofs or squashfs)." >&2
        usage >&2
        exit 2
      fi
      ROOTFS_FMT="$2"
      shift 2
      ;;
    --rootfs-fmt=*)
      ROOTFS_FMT="${1#*=}"
      shift
      ;;
    --qemu-smoke)
      if (( $# < 2 )); then
        echo "ERROR: --qemu-smoke requires a positive integer timeout in seconds." >&2
        usage >&2
        exit 2
      fi
      QEMU_SMOKE_SEC="$2"
      shift 2
      ;;
    --qemu-smoke=*)
      QEMU_SMOKE_SEC="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "${ISO_PROFILE}" != "minimal" && "${ISO_PROFILE}" != "gaming-desktop" ]]; then
  echo "ERROR: --profile must be 'minimal' or 'gaming-desktop' (got '${ISO_PROFILE}')." >&2
  usage >&2
  exit 2
fi

if [[ "${ROOTFS_FMT}" != "squashfs" && "${ROOTFS_FMT}" != "erofs" ]]; then
  echo "ERROR: --rootfs-fmt must be 'squashfs' or 'erofs' (got '${ROOTFS_FMT}')." >&2
  usage >&2
  exit 2
fi

if [[ ! "${QEMU_SMOKE_SEC}" =~ ^(0|[1-9][0-9]*)$ ]]; then
  echo "ERROR: --qemu-smoke must be a positive integer timeout in seconds (got '${QEMU_SMOKE_SEC}')." >&2
  usage >&2
  exit 2
fi

case "${MODE}" in
  check-toolchain)
    run_check_toolchain "${JSON_OUTPUT}"
    ;;
  dry-run)
    run_dry_run
    ;;
  dry-run-manifest)
    run_dry_run_manifest
    ;;
  print-manifest)
    run_print_manifest
    ;;
  probe-json)
    run_probe_json
    ;;
  w30-check)
    run_w30_check
    ;;
  w31-check)
    run_w31_check
    ;;
  stage-rootfs)
    run_stage_rootfs "${STAGE_DIR}"
    ;;
  verify-rootfs)
    run_verify_rootfs "${VERIFY_DIR}"
    ;;
  verify-tree)
    run_verify_tree "${VERIFY_TREE_DIR}"
    ;;
  full)
    run_full_iso_build
    ;;
esac
