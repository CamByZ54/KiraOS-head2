#!/usr/bin/env bash
# kira-install.sh — KiraOS v0.1.0-alpha Safe Dry-Run UEFI Installer & GPT A/B Partition Planner
#
# Safety defaults:
#   - Runs in --dry-run mode by default (read-only inspection, partition plan & payload manifest preview).
#   - NEVER touches, partitions, or formats any host disk without explicit --confirm-wipe
#     (plus root privileges, a verified non-root block device, and interactive confirmation).

set -euo pipefail

VERSION="0.1.0-alpha"
KIRA_VERSION="v${VERSION}"
if [[ "${KIRA_VERSION}" != "v0.1.0-alpha" ]]; then
    printf '  [FAIL] Version consistency check failed: expected v0.1.0-alpha, got %s\n' "${KIRA_VERSION}" >&2
    exit 2
fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

DRY_RUN=1
CONFIRM_WIPE=0
INTERACTIVE=0
TARGET_DISK=""
EFI_MB=512
ROOT_GB=8
MIN_DATA_GB=4
SIMULATED_DISK_GB=64

USERLAND_BINARIES=(
    "kira-init"
    "kira-compositor"
    "kira-run"
    "kira-pkg"
    "kira-ai"
    "kira-ctl"
)
SHELL_SRC_REL="shell/"
TARGET_BIN_DIR="/system/bin"
TARGET_SHELL_DIR="/system/share/kiraos/shell/"

usage() {
    cat << 'EOF'
KiraOS v0.1.0-alpha UEFI Installer Helper (Safe Dry-Run by Default)

Usage:
  kira-install.sh [OPTIONS]

Options:
  --dry-run             Validate UEFI, inspect disks, verify userland/shell payload
                        manifest, and print GPT A/B plan without modifying any disk
                        (DEFAULT).
  --disk <device>       Target block device (e.g. /dev/nvme0n1 or /dev/sda).
  --efi-mb <MiB>        EFI System Partition size in MiB (default: 512, min: 256).
  --root-gb <GiB>       Size per immutable A/B RootFS slot in GiB (default: 8, min: 4).
  --interactive         Prompt to select a target disk from detected block devices.
  --confirm-wipe        Explicitly authorize destructive partitioning/formatting on
                        --disk (requires root, a real non-root block device, and
                        disables --dry-run).
  --version             Print installer version and exit.
  -h, --help            Show this help message and exit.

Payload Manifest (KiraOS v0.1.0-alpha):
  Binaries -> /system/bin/: kira-init, kira-compositor, kira-run, kira-pkg, kira-ai, kira-ctl
  Shell    -> /system/share/kiraos/shell/: shell/

Examples:
  bash scripts/kira-install.sh --dry-run
  bash scripts/kira-install.sh --dry-run --disk /dev/nvme0n1
  sudo bash scripts/kira-install.sh --disk /dev/sdb --confirm-wipe
EOF
}

log_info()  { printf '[KiraOS Install] %s\n' "$*"; }
log_ok()    { printf '  [PASS] %s\n' "$*"; }
log_warn()  { printf '  [WARN] %s\n' "$*"; }
log_err()   { printf '  [FAIL] %s\n' "$*" >&2; }

is_uint() {
    [[ "${1:-}" =~ ^(0|[1-9][0-9]*)$ ]]
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --confirm-wipe)
            CONFIRM_WIPE=1
            DRY_RUN=0
            shift
            ;;
        --interactive)
            INTERACTIVE=1
            shift
            ;;
        --disk)
            if [[ $# -lt 2 ]] || [[ -z "$2" ]]; then
                log_err "--disk requires a device path argument."
                exit 2
            fi
            TARGET_DISK="$2"
            shift 2
            ;;
        --disk=*)
            TARGET_DISK="${1#*=}"
            if [[ -z "${TARGET_DISK}" ]]; then
                log_err "--disk requires a non-empty device path argument."
                exit 2
            fi
            shift
            ;;
        --efi-mb)
            if [[ $# -lt 2 ]] || ! is_uint "$2"; then
                log_err "--efi-mb requires a positive integer."
                exit 2
            fi
            EFI_MB="$2"
            shift 2
            ;;
        --efi-mb=*)
            if ! is_uint "${1#*=}"; then
                log_err "--efi-mb requires a positive integer."
                exit 2
            fi
            EFI_MB="${1#*=}"
            shift
            ;;
        --root-gb)
            if [[ $# -lt 2 ]] || ! is_uint "$2"; then
                log_err "--root-gb requires a positive integer."
                exit 2
            fi
            ROOT_GB="$2"
            shift 2
            ;;
        --root-gb=*)
            if ! is_uint "${1#*=}"; then
                log_err "--root-gb requires a positive integer."
                exit 2
            fi
            ROOT_GB="${1#*=}"
            shift
            ;;
        --version)
            printf 'kira-install.sh %s\n' "${KIRA_VERSION}"
            exit 0
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            log_err "Unknown option: $1"
            usage >&2
            exit 2
            ;;
    esac
done

if (( EFI_MB < 256 )); then
    log_err "--efi-mb must be at least 256 MiB (got ${EFI_MB})."
    exit 2
fi
if (( ROOT_GB < 4 )); then
    log_err "--root-gb must be at least 4 GiB (got ${ROOT_GB})."
    exit 2
fi

# ---------------------------------------------------------------------------
# Step 1: Validate UEFI Environment & Host Tooling
# ---------------------------------------------------------------------------
UEFI_READY=0
validate_uefi() {
    log_info "Step 1/5: Validating UEFI firmware & host environment (KiraOS v${VERSION})..."

    local arch
    arch="$(uname -m 2>/dev/null || echo unknown)"
    if [[ "$arch" == "x86_64" ]]; then
        log_ok "CPU architecture: x86_64"
    else
        log_warn "CPU architecture is '$arch' (KiraOS v${VERSION} targets x86_64 UEFI)"
    fi

    if [[ -d /sys/firmware/efi ]]; then
        UEFI_READY=1
        local fw_bits="64"
        if [[ -r /sys/firmware/efi/fw_platform_size ]]; then
            fw_bits="$(cat /sys/firmware/efi/fw_platform_size 2>/dev/null || echo 64)"
        fi
        log_ok "UEFI firmware detected (/sys/firmware/efi, ${fw_bits}-bit)"
        if [[ -d /sys/firmware/efi/efivars ]]; then
            log_ok "UEFI efivarfs available (/sys/firmware/efi/efivars)"
        else
            log_warn "efivarfs not mounted at /sys/firmware/efi/efivars"
        fi
    else
        UEFI_READY=0
        if (( DRY_RUN == 1 )); then
            log_warn "UEFI firmware sysfs (/sys/firmware/efi) not present (expected in container/VM dry-run)"
        else
            log_err "UEFI firmware (/sys/firmware/efi) not detected; refusing live UEFI install."
            exit 1
        fi
    fi

    local tool
    for tool in lsblk sgdisk mkfs.fat mkfs.ext4 efibootmgr; do
        if command -v -- "$tool" >/dev/null 2>&1; then
            log_ok "Tool present: $tool ($(command -v -- "$tool"))"
        else
            log_warn "Tool missing: $tool (required for live --confirm-wipe installation)"
        fi
    done
}

# ---------------------------------------------------------------------------
# Step 2: Inspect Available Block Devices & Target Disk Layout
# ---------------------------------------------------------------------------
DISK_SIZE_MB=0
DISK_IS_SIMULATED=0
ROOT_SOURCE_DEV=""
ROOT_BASE_DISK=""
RESOLVED_TARGET_DISK=""
MNT_ROOT=""

canonicalize_path() {
    local input_path="$1"
    if command -v readlink >/dev/null 2>&1; then
        readlink -f -- "$input_path" 2>/dev/null || printf '%s' "$input_path"
    else
        printf '%s' "$input_path"
    fi
}

detect_root_disk() {
    local root_src=""
    local pk=""
    if command -v findmnt >/dev/null 2>&1; then
        root_src="$(findmnt -n -o SOURCE / 2>/dev/null | head -n1 || true)"
    fi
    if [[ -z "$root_src" && -r /proc/mounts ]]; then
        root_src="$(awk '$2 == "/" { print $1; exit }' /proc/mounts 2>/dev/null || true)"
    fi
    if [[ -n "$root_src" && "$root_src" == /dev/* ]]; then
        ROOT_SOURCE_DEV="$(canonicalize_path "$root_src")"
        if [[ -b "$ROOT_SOURCE_DEV" ]] && command -v lsblk >/dev/null 2>&1; then
            pk="$(lsblk -no PKNAME -- "$ROOT_SOURCE_DEV" 2>/dev/null | head -n1 || true)"
            if [[ -n "$pk" ]]; then
                ROOT_BASE_DISK="$(canonicalize_path "/dev/${pk}")"
            else
                ROOT_BASE_DISK="$ROOT_SOURCE_DEV"
            fi
        elif [[ -b "$ROOT_SOURCE_DEV" ]]; then
            ROOT_BASE_DISK="$ROOT_SOURCE_DEV"
        fi
    fi
}

target_has_root_mount() {
    local dev_path="$1"
    local mp=""
    if [[ -b "$dev_path" ]] && command -v lsblk >/dev/null 2>&1; then
        while IFS= read -r mp; do
            if [[ "$mp" == "/" ]]; then
                return 0
            fi
        done < <(lsblk -nr -o MOUNTPOINT -- "$dev_path" 2>/dev/null || true)
    fi
    return 1
}

target_has_any_mount() {
    local dev_path="$1"
    local mp=""
    if [[ -b "$dev_path" ]] && command -v lsblk >/dev/null 2>&1; then
        while IFS= read -r mp; do
            if [[ -n "$mp" ]]; then
                return 0
            fi
        done < <(lsblk -nr -o MOUNTPOINT -- "$dev_path" 2>/dev/null || true)
    fi
    return 1
}

validate_target_block_device() {
    local raw_target="$1"
    local strict_live="$2"

    if [[ -z "$raw_target" ]]; then
        log_err "Target device path must not be empty."
        exit 2
    fi
    if [[ "$raw_target" == "/" ]] || [[ "$raw_target" == /*/ && "${raw_target%/}" == "" ]]; then
        log_err "Refusing invalid target '/': never overwrite root filesystem '/'."
        exit 1
    fi
    if [[ "$raw_target" != /dev/* ]] || [[ "$raw_target" == *..* ]]; then
        log_err "Refusing unsafe target '${raw_target}': target must be a /dev/ block device path."
        exit 2
    fi
    if [[ -d "$raw_target" ]]; then
        log_err "Refusing target '${raw_target}': path is a directory, not a block device."
        exit 1
    fi

    if [[ -e "$raw_target" || -L "$raw_target" ]]; then
        RESOLVED_TARGET_DISK="$(canonicalize_path "$raw_target")"
    else
        RESOLVED_TARGET_DISK="$raw_target"
    fi

    if [[ "$RESOLVED_TARGET_DISK" == "/" ]] || [[ "$RESOLVED_TARGET_DISK" != /dev/* ]]; then
        log_err "Refusing resolved target '${RESOLVED_TARGET_DISK}': must resolve to a /dev/ block device."
        exit 1
    fi

    local is_root_dev=0
    if [[ -n "$ROOT_BASE_DISK" && "$RESOLVED_TARGET_DISK" == "$ROOT_BASE_DISK" ]]; then
        is_root_dev=1
    elif [[ -n "$ROOT_SOURCE_DEV" && "$RESOLVED_TARGET_DISK" == "$ROOT_SOURCE_DEV" ]]; then
        is_root_dev=1
    elif target_has_root_mount "$RESOLVED_TARGET_DISK"; then
        is_root_dev=1
    fi

    if (( is_root_dev == 1 )); then
        if (( strict_live == 1 )); then
            log_err "Refusing to wipe active host root '/' device: ${raw_target} (resolved: ${RESOLVED_TARGET_DISK})"
            exit 1
        else
            log_warn "Target ${raw_target} resolves to active host root '/' device (${RESOLVED_TARGET_DISK}); --confirm-wipe will refuse it."
        fi
    fi

    if (( strict_live == 1 )); then
        if [[ ! -b "$RESOLVED_TARGET_DISK" ]]; then
            log_err "Target ${raw_target} (resolved: ${RESOLVED_TARGET_DISK}) is not a valid block device."
            exit 1
        fi
        if command -v lsblk >/dev/null 2>&1; then
            local dev_type=""
            dev_type="$(lsblk -dn -o TYPE -- "$RESOLVED_TARGET_DISK" 2>/dev/null | head -n1 || true)"
            if [[ -n "$dev_type" && "$dev_type" != "disk" ]]; then
                log_err "Refusing target ${RESOLVED_TARGET_DISK}: expected whole disk (TYPE=disk), got TYPE='${dev_type}'."
                exit 1
            fi
        elif [[ -z "$ROOT_BASE_DISK" ]]; then
            log_err "Cannot verify root '/' isolation (both lsblk and root disk detection unavailable); refusing live wipe."
            exit 1
        fi
        if target_has_any_mount "$RESOLVED_TARGET_DISK"; then
            log_err "Refusing to wipe ${RESOLVED_TARGET_DISK}: one or more partitions are currently mounted. Unmount first."
            exit 1
        fi
    fi
}

inspect_disks() {
    log_info "Step 2/5: Inspecting host block devices & target disk layout..."
    detect_root_disk
    if [[ -n "$ROOT_BASE_DISK" ]]; then
        log_ok "Active host root disk detected (protected): $ROOT_BASE_DISK"
    fi

    if command -v lsblk >/dev/null 2>&1; then
        local lsblk_out
        lsblk_out="$(lsblk -dn -o NAME,SIZE,TYPE,MODEL,TRAN 2>/dev/null | awk '$3=="disk"' || true)"
        if [[ -n "$lsblk_out" ]]; then
            printf '  Detected block disks:\n'
            while IFS= read -r line; do
                printf '    /dev/%s\n' "$line"
            done <<< "$lsblk_out"
        else
            log_warn "No physical whole-disk block devices reported by lsblk."
        fi
    else
        log_warn "lsblk not available; checking /sys/block..."
        local bdev
        for bdev in /sys/block/*; do
            [[ -e "$bdev" ]] || continue
            local bname
            bname="$(basename -- "$bdev")"
            case "$bname" in
                loop*|ram*|dm-*|sr*) continue ;;
            esac
            printf '    /dev/%s\n' "$bname"
        done
    fi

    if (( INTERACTIVE == 1 )) && [[ -z "$TARGET_DISK" ]]; then
        if [[ -t 0 ]]; then
            read -r -p "  Enter target disk path (e.g. /dev/nvme0n1, blank for dry-run preview): " TARGET_DISK
        else
            log_warn "Non-interactive stdin; skipping interactive disk prompt."
        fi
    fi

    if [[ -z "$TARGET_DISK" ]]; then
        if (( DRY_RUN == 1 )); then
            TARGET_DISK="/dev/nvme0n1"
            DISK_SIZE_MB=$(( SIMULATED_DISK_GB * 1024 ))
            DISK_IS_SIMULATED=1
            log_warn "No --disk specified in --dry-run mode; using simulated ${SIMULATED_DISK_GB} GiB target (${TARGET_DISK})."
            return
        else
            log_err "--confirm-wipe requires an explicit --disk <device>."
            exit 2
        fi
    fi

    validate_target_block_device "$TARGET_DISK" "$(( DRY_RUN == 0 ? 1 : 0 ))"

    if [[ -b "$RESOLVED_TARGET_DISK" ]]; then
        local bytes=""
        if command -v blockdev >/dev/null 2>&1; then
            bytes="$(blockdev --getsize64 -- "$RESOLVED_TARGET_DISK" 2>/dev/null || true)"
        fi
        if [[ -z "$bytes" ]] && command -v lsblk >/dev/null 2>&1; then
            bytes="$(lsblk -bdno SIZE -- "$RESOLVED_TARGET_DISK" 2>/dev/null | head -n1 || true)"
        fi
        if [[ -n "$bytes" ]] && is_uint "$bytes" && (( bytes > 0 )); then
            DISK_SIZE_MB=$(( bytes / 1048576 ))
            log_ok "Target disk verified: ${TARGET_DISK} -> ${RESOLVED_TARGET_DISK} (${DISK_SIZE_MB} MiB)"
        else
            DISK_SIZE_MB=$(( SIMULATED_DISK_GB * 1024 ))
            DISK_IS_SIMULATED=1
            log_warn "Could not read exact byte size of ${TARGET_DISK}; assuming ${SIMULATED_DISK_GB} GiB for plan."
        fi

        if command -v lsblk >/dev/null 2>&1; then
            printf '  Current partition layout for %s:\n' "$RESOLVED_TARGET_DISK"
            lsblk -o NAME,SIZE,FSTYPE,PARTLABEL,MOUNTPOINT -- "$RESOLVED_TARGET_DISK" 2>/dev/null | sed 's/^/    /' || true
        fi
    else
        if (( DRY_RUN == 1 )); then
            DISK_SIZE_MB=$(( SIMULATED_DISK_GB * 1024 ))
            DISK_IS_SIMULATED=1
            log_warn "Target ${TARGET_DISK} is not a live block device; simulating ${SIMULATED_DISK_GB} GiB layout for --dry-run."
        else
            log_err "Target ${TARGET_DISK} is not a valid block device."
            exit 1
        fi
    fi
}

# ---------------------------------------------------------------------------
# Step 3: Verify & Print KiraOS v0.1.0-alpha Install Payload Manifest
# ---------------------------------------------------------------------------
MANIFEST_MISSING=0

verify_install_manifest() {
    log_info "Step 3/5: Verifying KiraOS v${VERSION} install payload manifest (6 userland binaries + shell/)..."
    MANIFEST_MISSING=0

    printf '\n'
    printf '=====================================================================================\n'
    printf ' KiraOS v%s — Install / Dry-Run Payload Manifest\n' "$VERSION"
    printf '=====================================================================================\n'
    printf ' %-24s | %-30s | %-10s | %s\n' "SOURCE" "TARGET ROOTFS PATH" "STATUS" "DETAIL"
    printf ' -------------------------+--------------------------------+------------+------------------\n'

    local bin src_path target_path size_bytes status_label detail
    for bin in "${USERLAND_BINARIES[@]}"; do
        src_path="${ROOT_DIR}/build/${bin}"
        target_path="${TARGET_BIN_DIR}/${bin}"
        if [[ -x "$src_path" ]]; then
            size_bytes="$(stat -c '%s' -- "$src_path" 2>/dev/null || echo 0)"
            status_label="READY"
            detail="${size_bytes} bytes"
        else
            status_label="MISSING"
            detail="run 'make' first"
            MANIFEST_MISSING=1
        fi
        printf ' %-24s | %-30s | %-10s | %s\n' "build/${bin}" "$target_path" "$status_label" "$detail"
    done

    local shell_src="${ROOT_DIR}/${SHELL_SRC_REL}"
    if [[ -d "$shell_src" ]]; then
        local shell_files
        shell_files="$(find "$shell_src" -type f 2>/dev/null | wc -l | tr -d ' ')"
        printf ' %-24s | %-30s | %-10s | %s\n' "$SHELL_SRC_REL" "$TARGET_SHELL_DIR" "READY" "${shell_files} files"
    else
        printf ' %-24s | %-30s | %-10s | %s\n' "$SHELL_SRC_REL" "$TARGET_SHELL_DIR" "MISSING" "directory not found"
        MANIFEST_MISSING=1
    fi

    printf '=====================================================================================\n'
    printf '\n'

    if (( MANIFEST_MISSING == 0 )); then
        log_ok "All 6 compiled userland binaries (${USERLAND_BINARIES[*]}) and ${SHELL_SRC_REL} verified."
    else
        if (( DRY_RUN == 1 )); then
            log_warn "One or more payload assets are missing (build with 'make' before live installation)."
        else
            log_err "Payload manifest incomplete; refusing live installation."
            exit 1
        fi
    fi
}

# ---------------------------------------------------------------------------
# Step 4: Compute & Print Exact GPT A/B Partition Plan
# ---------------------------------------------------------------------------
part_path() {
    local disk="$1"
    local num="$2"
    if [[ "$disk" =~ [0-9]$ ]]; then
        printf '%sp%s' "$disk" "$num"
    else
        printf '%s%s' "$disk" "$num"
    fi
}

print_partition_plan() {
    log_info "Step 4/5: Computing GPT A/B partition plan..."

    local root_mb=$(( ROOT_GB * 1024 ))
    local min_data_mb=$(( MIN_DATA_GB * 1024 ))
    local overhead_mb=2 # 1 MiB start alignment + 1 MiB backup GPT header
    local required_mb=$(( overhead_mb + EFI_MB + root_mb + root_mb + min_data_mb ))

    if (( DISK_SIZE_MB < required_mb )); then
        log_err "Target disk (${DISK_SIZE_MB} MiB) is smaller than minimum required A/B layout (${required_mb} MiB)."
        exit 1
    fi

    local p1_start=1
    local p1_end=$(( p1_start + EFI_MB ))
    local p2_start=$p1_end
    local p2_end=$(( p2_start + root_mb ))
    local p3_start=$p2_end
    local p3_end=$(( p3_start + root_mb ))
    local p4_start=$p3_end
    local p4_end=$(( DISK_SIZE_MB - 1 ))
    local data_mb=$(( p4_end - p4_start ))

    local p1 p2 p3 p4
    p1="$(part_path "$TARGET_DISK" 1)"
    p2="$(part_path "$TARGET_DISK" 2)"
    p3="$(part_path "$TARGET_DISK" 3)"
    p4="$(part_path "$TARGET_DISK" 4)"

    local sim_tag=""
    if (( DISK_IS_SIMULATED == 1 )); then
        sim_tag=" [SIMULATED]"
    fi

    printf '\n'
    printf '=====================================================================================\n'
    printf ' KiraOS v%s — GPT A/B Partition Plan (%s, %d MiB%s)\n' "$VERSION" "$TARGET_DISK" "$DISK_SIZE_MB" "$sim_tag"
    printf '=====================================================================================\n'
    printf ' %-16s | %-11s | %-6s | %-8s | %-18s | %s\n' \
        "PARTITION" "LABEL" "GPT" "FS" "RANGE (MiB)" "SIZE / ROLE"
    printf ' -----------------+-------------+--------+----------+--------------------+-------------------------\n'
    printf ' %-16s | %-11s | %-6s | %-8s | %7d - %-8d | %d MiB (UEFI /boot/efi)\n' \
        "$p1" "KIRA_EFI" "EF00" "FAT32" "$p1_start" "$p1_end" "$EFI_MB"
    printf ' %-16s | %-11s | %-6s | %-8s | %7d - %-8d | %d MiB (Immutable Root A)\n' \
        "$p2" "KIRA_ROOT_A" "8304" "ext4-ro" "$p2_start" "$p2_end" "$root_mb"
    printf ' %-16s | %-11s | %-6s | %-8s | %7d - %-8d | %d MiB (Immutable Root B)\n' \
        "$p3" "KIRA_ROOT_B" "8304" "ext4-ro" "$p3_start" "$p3_end" "$root_mb"
    printf ' %-16s | %-11s | %-6s | %-8s | %7d - %-8d | %d MiB (Persistent Data)\n' \
        "$p4" "KIRA_DATA" "8300" "ext4" "$p4_start" "$p4_end" "$data_mb"
    printf '=====================================================================================\n'
    printf '\n'

    printf 'Planned destructive & payload commands (NOT executed in --dry-run):\n'
    printf '  sgdisk --zap-all %s\n' "$TARGET_DISK"
    printf '  sgdisk -n 1:%dM:%dM -t 1:EF00 -c 1:KIRA_EFI %s\n' "$p1_start" "$p1_end" "$TARGET_DISK"
    printf '  sgdisk -n 2:%dM:%dM -t 2:8304 -c 2:KIRA_ROOT_A %s\n' "$p2_start" "$p2_end" "$TARGET_DISK"
    printf '  sgdisk -n 3:%dM:%dM -t 3:8304 -c 3:KIRA_ROOT_B %s\n' "$p3_start" "$p3_end" "$TARGET_DISK"
    printf '  sgdisk -n 4:%dM:0   -t 4:8300 -c 4:KIRA_DATA %s\n' "$p4_start" "$TARGET_DISK"
    printf '  mkfs.fat -F 32 -n KIRA_EFI %s\n' "$p1"
    printf '  mkfs.ext4 -F -L KIRA_ROOT_A %s\n' "$p2"
    printf '  mkfs.ext4 -F -L KIRA_ROOT_B %s\n' "$p3"
    printf '  mkfs.ext4 -F -L KIRA_DATA %s\n' "$p4"
    printf '  mount %s /mnt/kira-root-a\n' "$p2"
    printf '  install -d /mnt/kira-root-a%s /mnt/kira-root-a%s\n' "$TARGET_BIN_DIR" "$TARGET_SHELL_DIR"
    local bin
    for bin in "${USERLAND_BINARIES[@]}"; do
        printf '  install -m 0755 build/%s /mnt/kira-root-a%s/%s\n' "$bin" "$TARGET_BIN_DIR" "$bin"
    done
    printf '  cp -a %s. /mnt/kira-root-a%s\n' "$SHELL_SRC_REL" "$TARGET_SHELL_DIR"
    printf '  umount /mnt/kira-root-a\n'
    printf '\n'
}

# ---------------------------------------------------------------------------
# Step 5: Execute Only When Explicitly Authorized via --confirm-wipe
# ---------------------------------------------------------------------------
apply_install() {
    if (( DRY_RUN == 1 )) || (( CONFIRM_WIPE == 0 )); then
        log_info "Step 5/5: Dry-run complete (KiraOS v${VERSION}). Zero disk writes performed."
        log_info "To perform a real UEFI installation, re-run as root with: --disk <device> --confirm-wipe"
        return 0
    fi

    log_info "Step 5/5: Live --confirm-wipe requested — verifying safety interlocks..."

    if (( EUID != 0 )); then
        log_err "Live installation requires root privileges (sudo)."
        exit 1
    fi
    if (( UEFI_READY == 0 )); then
        log_err "UEFI firmware is not active; aborting live install."
        exit 1
    fi
    if (( MANIFEST_MISSING != 0 )); then
        log_err "Install payload manifest is incomplete; aborting live install."
        exit 1
    fi
    validate_target_block_device "$TARGET_DISK" 1
    TARGET_DISK="$RESOLVED_TARGET_DISK"

    local req_tool
    for req_tool in sgdisk mkfs.fat mkfs.ext4 partprobe mount umount install cp; do
        if ! command -v "$req_tool" >/dev/null 2>&1; then
            log_err "Required tool '$req_tool' is missing; cannot execute live install."
            exit 1
        fi
    done

    if [[ ! -t 0 ]]; then
        log_err "Interactive TTY confirmation is required for --confirm-wipe."
        exit 1
    fi

    local confirm_token=""
    read -r -p "DANGER: This will permanently erase ${TARGET_DISK}. Type 'WIPE ${TARGET_DISK}' to proceed: " confirm_token
    if [[ "$confirm_token" != "WIPE ${TARGET_DISK}" ]]; then
        log_err "Confirmation mismatch. Aborting with zero disk changes."
        exit 1
    fi

    local root_mb=$(( ROOT_GB * 1024 ))
    local p1_end=$(( 1 + EFI_MB ))
    local p2_end=$(( p1_end + root_mb ))
    local p3_end=$(( p2_end + root_mb ))
    local p1 p2 p3 p4
    p1="$(part_path "$TARGET_DISK" 1)"
    p2="$(part_path "$TARGET_DISK" 2)"
    p3="$(part_path "$TARGET_DISK" 3)"
    p4="$(part_path "$TARGET_DISK" 4)"

    sgdisk --zap-all -- "$TARGET_DISK"
    sgdisk -n "1:1M:${p1_end}M" -t 1:EF00 -c 1:KIRA_EFI -- "$TARGET_DISK"
    sgdisk -n "2:${p1_end}M:${p2_end}M" -t 2:8304 -c 2:KIRA_ROOT_A -- "$TARGET_DISK"
    sgdisk -n "3:${p2_end}M:${p3_end}M" -t 3:8304 -c 3:KIRA_ROOT_B -- "$TARGET_DISK"
    sgdisk -n "4:${p3_end}M:0" -t 4:8300 -c 4:KIRA_DATA -- "$TARGET_DISK"
    partprobe -- "$TARGET_DISK"

    mkfs.fat -F 32 -n KIRA_EFI -- "$p1"
    mkfs.ext4 -F -L KIRA_ROOT_A -- "$p2"
    mkfs.ext4 -F -L KIRA_ROOT_B -- "$p3"
    mkfs.ext4 -F -L KIRA_DATA -- "$p4"

    MNT_ROOT="$(mktemp -d /tmp/kira-root-a.XXXXXX)"
    cleanup_mount() {
        if [[ -n "${MNT_ROOT:-}" ]]; then
            mountpoint -q -- "${MNT_ROOT}" 2>/dev/null && umount -- "${MNT_ROOT}" || true
            rmdir -- "${MNT_ROOT}" 2>/dev/null || true
            MNT_ROOT=""
        fi
    }
    trap cleanup_mount EXIT

    mount -- "$p2" "${MNT_ROOT}"
    install -d -- "${MNT_ROOT}${TARGET_BIN_DIR}" "${MNT_ROOT}${TARGET_SHELL_DIR}"
    local bin
    for bin in "${USERLAND_BINARIES[@]}"; do
        install -m 0755 -- "${ROOT_DIR}/build/${bin}" "${MNT_ROOT}${TARGET_BIN_DIR}/${bin}"
    done
    cp -a -- "${ROOT_DIR}/${SHELL_SRC_REL}." "${MNT_ROOT}${TARGET_SHELL_DIR}"
    sync
    cleanup_mount
    trap - EXIT

    log_ok "GPT A/B partitions formatted and KiraOS v${VERSION} payload (6 userland binaries + shell/) installed to ${p2}."
}

validate_uefi
inspect_disks
verify_install_manifest
print_partition_plan
apply_install
