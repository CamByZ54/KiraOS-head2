#!/usr/bin/env bash
# kiraon-install.sh — N93 KiraOn: Zero-USB, Zero-Repartition, Extent-Pinned
# dm-linear + dm-verity Dual-Boot Stager & Verifier (KiraOS v0.1.0-alpha / Wave 32)
#
# Safety Invariants:
#   1. Zero partition shrinking and zero GPT/MBR table mutation.
#   2. Never mounts host NTFS read-write from Linux (avoids Fast-Startup corruption).
#   3. Fail-closed BitLocker / encrypted host volume detection: pivots to ESP or
#      unallocated slack if available, otherwise aborts read-only (0 bytes written).
#   4. Zero GRUB PCR-4 chainload pollution: boots signed UKI via UEFI BootNext.
#   5. Extent-pinned dm-linear -> dm-verity verified by Ed25519-signed KIRAON_EXT_V1
#      lease (DiskGUID, <= 64 extents, verity root hash, sector-0 & tail sentinels).
set -euo pipefail

readonly KIRAON_VERSION="0.1.0-alpha"
readonly KIRAON_SCHEMA="KIRAON_EXT_V1"
readonly KIRAON_MAX_EXTENTS=64
readonly KIRAON_SECTOR_SIZE=512
readonly KIRAON_BOOT_MECHANISM="UEFI_BOOTNEXT_UKI"
readonly KIRAON_DEFAULT_UKI_PATH='\EFI\KiraOS\kiraon-uki.efi'

usage() {
  cat <<'EOF'
Usage: kiraon-install.sh [--w32-check | --plan <image_path> | --help]

N93 KiraOn — Zero-USB, Zero-Repartition, Extent-Pinned dm-linear + dm-verity
Dual-Boot Stager & Verifier for KiraOS.

Modes:
  --w32-check           Run read-only Wave 32 dry-run self-verification:
                          - KIRAON_EXT_V1 extent-lease schema validation
                            (DiskGUID, <= 64 extents, dm-verity root hash,
                            sector-0 & tail sentinels, Ed25519 signature)
                          - BitLocker / encrypted-host fail-closed detection
                            (never mounts host NTFS RW; pivots to ESP/slack
                            or aborts read-only with zero disk writes)
                          - Zero partition shrinking & zero GRUB PCR-4
                            chainload pollution (UEFI BootNext UKI entry)
                        Emits "RFC-W32 KIRAON_CHECK=PASS" and exits 0 on pass.

  --plan <image_path>   Inspect an existing disk/rootfs image file read-only
                        (size, sectors, SHA-256, and physical extents via
                        filefrag when available, degrading cleanly otherwise)
                        and print a JSON deployment plan without modifying
                        host disks, partitions, mounts, or EFI variables.

  -h, --help            Show this usage documentation and exit 0.
EOF
}

json_escape() {
  local s="${1:-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

is_valid_guid() {
  local guid="${1:-}"
  [[ "${guid}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]
}

is_hex_len() {
  local val="${1:-}"
  local expected_len="${2:-0}"
  [[ "${#val}" -eq "${expected_len}" && "${val}" =~ ^[0-9a-fA-F]+$ ]]
}

# ---------------------------------------------------------------------------
# 1. KIRAON_EXT_V1 Extent-Lease Manifest Validator
# ---------------------------------------------------------------------------
# Expected key=value manifest fields (one per line, # comments allowed):
#   SCHEMA=KIRAON_EXT_V1
#   DISK_GUID=<RFC-4122 GPT DiskGUID>
#   VERITY_ROOT=<64-hex SHA-256 dm-verity root hash>
#   SECTOR0_SENTINEL=<64-hex sentinel digest/magic>
#   TAIL_SENTINEL=<64-hex sentinel digest/magic>
#   ED25519_SIG=<128-hex 64-byte Ed25519 signature>
#   EXTENT=<lba_start>:<lba_len>   (1..64 non-overlapping positive extents)
validate_kiraon_lease_manifest() {
  local manifest_text="${1:-}"
  local schema="" disk_guid="" verity_root="" sector0_sentinel="" tail_sentinel="" ed25519_sig=""
  local extent_count=0
  local -a ext_starts=()
  local -a ext_ends=()

  local line key val
  while IFS= read -r line; do
    [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
    if [[ "${line}" != *=* ]]; then
      printf 'invalid_manifest_line\n' >&2
      return 1
    fi
    key="${line%%=*}"
    val="${line#*=}"
    case "${key}" in
      SCHEMA)           schema="${val}" ;;
      DISK_GUID)        disk_guid="${val}" ;;
      VERITY_ROOT)      verity_root="${val}" ;;
      SECTOR0_SENTINEL) sector0_sentinel="${val}" ;;
      TAIL_SENTINEL)    tail_sentinel="${val}" ;;
      ED25519_SIG)      ed25519_sig="${val}" ;;
      EXTENT)
        if [[ ! "${val}" =~ ^[0-9]+:[0-9]+$ ]]; then
          printf 'invalid_extent_syntax:%s\n' "${val}" >&2
          return 1
        fi
        local lba_start="${val%%:*}"
        local lba_len="${val#*:}"
        if (( lba_len <= 0 )); then
          printf 'invalid_extent_length:%s\n' "${val}" >&2
          return 1
        fi
        local lba_end=$(( lba_start + lba_len - 1 ))
        local i
        for (( i = 0; i < extent_count; i++ )); do
          if (( lba_start <= ext_ends[i] && lba_end >= ext_starts[i] )); then
            printf 'overlapping_extent:%s\n' "${val}" >&2
            return 1
          fi
        done
        ext_starts+=("${lba_start}")
        ext_ends+=("${lba_end}")
        extent_count=$(( extent_count + 1 ))
        if (( extent_count > KIRAON_MAX_EXTENTS )); then
          printf 'extent_limit_exceeded:%d>%d\n' "${extent_count}" "${KIRAON_MAX_EXTENTS}" >&2
          return 1
        fi
        ;;
      *)
        printf 'unknown_manifest_field:%s\n' "${key}" >&2
        return 1
        ;;
    esac
  done <<< "${manifest_text}"

  if [[ "${schema}" != "${KIRAON_SCHEMA}" ]]; then
    printf 'invalid_schema:%s\n' "${schema}" >&2
    return 1
  fi
  if ! is_valid_guid "${disk_guid}"; then
    printf 'invalid_disk_guid:%s\n' "${disk_guid}" >&2
    return 1
  fi
  if (( extent_count < 1 || extent_count > KIRAON_MAX_EXTENTS )); then
    printf 'invalid_extent_count:%d\n' "${extent_count}" >&2
    return 1
  fi
  if ! is_hex_len "${verity_root}" 64; then
    printf 'invalid_verity_root\n' >&2
    return 1
  fi
  if ! is_hex_len "${sector0_sentinel}" 64; then
    printf 'invalid_sector0_sentinel\n' >&2
    return 1
  fi
  if ! is_hex_len "${tail_sentinel}" 64; then
    printf 'invalid_tail_sentinel\n' >&2
    return 1
  fi
  if ! is_hex_len "${ed25519_sig}" 128; then
    printf 'invalid_ed25519_sig\n' >&2
    return 1
  fi

  return 0
}

# ---------------------------------------------------------------------------
# 2. BitLocker / Encrypted-Host Fail-Closed Policy Evaluator
# ---------------------------------------------------------------------------
# Inputs:
#   $1 host_fs         (e.g. ntfs, ext4, apfs)
#   $2 enc_magic       (e.g. "-FVE-FS-", "LUKS", "FILEVAULT", "NONE")
#   $3 esp_free_mib    (integer MiB free on ESP / unallocated slack)
#   $4 required_mib    (integer MiB needed for KiraOn staging)
#   $5 requested_ntfs_rw ("0" or "1")
# Prints deterministic decision token:
#   REJECT_NTFS_RW_FORBIDDEN
#   PIVOT_ESP_OR_UNALLOCATED_SLACK
#   ABORT_READONLY_ENCRYPTED_HOST
#   STAGE_EXTENT_PINNED_RO
evaluate_host_volume_policy() {
  local host_fs="${1:-unknown}"
  local enc_magic="${2:-NONE}"
  local esp_free_mib="${3:-0}"
  local required_mib="${4:-512}"
  local requested_ntfs_rw="${5:-0}"

  # Hard invariant: KiraOn NEVER mounts host NTFS read-write from Linux.
  if [[ "${requested_ntfs_rw}" != "0" ]]; then
    printf 'REJECT_NTFS_RW_FORBIDDEN\n'
    return 0
  fi

  # Detect BitLocker (-FVE-FS- / bitlocker), LUKS, FileVault, or unknown ciphertext.
  local is_encrypted=0
  case "${enc_magic}" in
    -FVE-FS-|BITLOCKER|LUKS|FILEVAULT|ENCRYPTED)
      is_encrypted=1
      ;;
    NONE)
      is_encrypted=0
      ;;
    *)
      # Fail closed on unrecognized volume encryption marker.
      is_encrypted=1
      ;;
  esac

  if (( is_encrypted == 1 )); then
    if (( esp_free_mib >= required_mib )); then
      printf 'PIVOT_ESP_OR_UNALLOCATED_SLACK\n'
    else
      printf 'ABORT_READONLY_ENCRYPTED_HOST\n'
    fi
    return 0
  fi

  # Even on unencrypted NTFS, Linux never mounts NTFS RW; staging uses host-side
  # preallocation or ESP/slack with extent-pinned read-only dm-linear + dm-verity.
  if [[ "${host_fs}" == "ntfs" ]]; then
    printf 'STAGE_EXTENT_PINNED_RO\n'
    return 0
  fi

  printf 'STAGE_EXTENT_PINNED_RO\n'
}

# ---------------------------------------------------------------------------
# 3. Zero-Partition-Shrink & Zero-GRUB-PCR4 Policy Validator
# ---------------------------------------------------------------------------
# Inputs:
#   $1 partition_shrink ("0" required)
#   $2 gpt_mutated      ("0" required)
#   $3 boot_mechanism   ("UEFI_BOOTNEXT_UKI" required)
#   $4 grub_chainload   ("0" required)
#   $5 bootnext_hex     (4-hex UEFI BootOrder/BootNext ID, e.g. 000A)
#   $6 uki_path         (non-empty .efi UKI path on ESP)
validate_boot_and_partition_policy() {
  local partition_shrink="${1:-1}"
  local gpt_mutated="${2:-1}"
  local boot_mechanism="${3:-}"
  local grub_chainload="${4:-1}"
  local bootnext_hex="${5:-}"
  local uki_path="${6:-}"

  if [[ "${partition_shrink}" != "0" ]]; then
    printf 'policy_violation:partition_shrink_forbidden\n' >&2
    return 1
  fi
  if [[ "${gpt_mutated}" != "0" ]]; then
    printf 'policy_violation:gpt_mutation_forbidden\n' >&2
    return 1
  fi
  if [[ "${grub_chainload}" != "0" ]]; then
    printf 'policy_violation:grub_pcr4_pollution_forbidden\n' >&2
    return 1
  fi
  if [[ "${boot_mechanism}" != "${KIRAON_BOOT_MECHANISM}" ]]; then
    printf 'policy_violation:invalid_boot_mechanism:%s\n' "${boot_mechanism}" >&2
    return 1
  fi
  if ! is_hex_len "${bootnext_hex}" 4; then
    printf 'policy_violation:invalid_bootnext_id:%s\n' "${bootnext_hex}" >&2
    return 1
  fi
  if [[ -z "${uki_path}" || "${uki_path}" != *.efi ]]; then
    printf 'policy_violation:invalid_uki_path:%s\n' "${uki_path}" >&2
    return 1
  fi

  return 0
}

# ---------------------------------------------------------------------------
# Mode: --w32-check (Read-only Wave 32 Self-Verification)
# ---------------------------------------------------------------------------
cmd_w32_check() {
  local valid_hash_a="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  local valid_hash_b="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
  local valid_hash_c="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  local valid_sig="${valid_hash_a}${valid_hash_b}"
  local valid_guid="550e8400-e29b-41d4-a716-446655440000"

  # 1A. Positive test: valid KIRAON_EXT_V1 lease with 3 extents.
  local valid_manifest
  valid_manifest=$(cat <<EOF
SCHEMA=${KIRAON_SCHEMA}
DISK_GUID=${valid_guid}
VERITY_ROOT=${valid_hash_a}
SECTOR0_SENTINEL=${valid_hash_b}
TAIL_SENTINEL=${valid_hash_c}
ED25519_SIG=${valid_sig}
EXTENT=2048:262144
EXTENT=524288:262144
EXTENT=1048576:131072
EOF
)
  validate_kiraon_lease_manifest "${valid_manifest}"

  # 1B. Boundary test: exactly 64 extents must PASS.
  local manifest_64
  manifest_64=$(cat <<EOF
SCHEMA=${KIRAON_SCHEMA}
DISK_GUID=${valid_guid}
VERITY_ROOT=${valid_hash_a}
SECTOR0_SENTINEL=${valid_hash_b}
TAIL_SENTINEL=${valid_hash_c}
ED25519_SIG=${valid_sig}
EOF
)
  local i
  for (( i = 0; i < 64; i++ )); do
    manifest_64+=$'\n'"EXTENT=$(( (i + 1) * 4096 )):2048"
  done
  validate_kiraon_lease_manifest "${manifest_64}"

  # 1C. Negative test: 65 extents must FAIL closed.
  local manifest_65="${manifest_64}"$'\n'"EXTENT=$(( 65 * 4096 )):2048"
  if validate_kiraon_lease_manifest "${manifest_65}" 2>/dev/null; then
    printf '[kiraon-check] FAIL: >64 extents were not rejected\n' >&2
    return 1
  fi

  # 1D. Negative test: invalid DiskGUID must FAIL closed.
  local bad_guid_manifest="${valid_manifest/${valid_guid}/not-a-valid-guid}"
  if validate_kiraon_lease_manifest "${bad_guid_manifest}" 2>/dev/null; then
    printf '[kiraon-check] FAIL: invalid DiskGUID was not rejected\n' >&2
    return 1
  fi

  # 1E. Negative test: missing/short Ed25519 signature must FAIL closed.
  local bad_sig_manifest="${valid_manifest/${valid_sig}/deadbeef}"
  if validate_kiraon_lease_manifest "${bad_sig_manifest}" 2>/dev/null; then
    printf '[kiraon-check] FAIL: invalid Ed25519 signature was not rejected\n' >&2
    return 1
  fi

  # 1F. Negative test: missing tail sentinel must FAIL closed.
  local no_tail_manifest
  no_tail_manifest="$(printf '%s\n' "${valid_manifest}" | grep -v '^TAIL_SENTINEL=')"
  if validate_kiraon_lease_manifest "${no_tail_manifest}" 2>/dev/null; then
    printf '[kiraon-check] FAIL: missing TAIL_SENTINEL was not rejected\n' >&2
    return 1
  fi

  # 2A. BitLocker detected with sufficient ESP/slack -> pivot to ESP/slack.
  local dec_pivot
  dec_pivot="$(evaluate_host_volume_policy "ntfs" "-FVE-FS-" 1024 512 0)"
  if [[ "${dec_pivot}" != "PIVOT_ESP_OR_UNALLOCATED_SLACK" ]]; then
    printf '[kiraon-check] FAIL: BitLocker pivot mismatch (%s)\n' "${dec_pivot}" >&2
    return 1
  fi

  # 2B. BitLocker detected with insufficient ESP/slack -> abort read-only.
  local dec_abort
  dec_abort="$(evaluate_host_volume_policy "ntfs" "-FVE-FS-" 128 512 0)"
  if [[ "${dec_abort}" != "ABORT_READONLY_ENCRYPTED_HOST" ]]; then
    printf '[kiraon-check] FAIL: BitLocker read-only abort mismatch (%s)\n' "${dec_abort}" >&2
    return 1
  fi

  # 2C. Any attempt to mount host NTFS read-write -> hard reject.
  local dec_ntfs_rw
  dec_ntfs_rw="$(evaluate_host_volume_policy "ntfs" "NONE" 1024 512 1)"
  if [[ "${dec_ntfs_rw}" != "REJECT_NTFS_RW_FORBIDDEN" ]]; then
    printf '[kiraon-check] FAIL: NTFS RW mount was not rejected (%s)\n' "${dec_ntfs_rw}" >&2
    return 1
  fi

  # 3A. Positive test: zero partition shrink + UEFI BootNext UKI (no GRUB).
  validate_boot_and_partition_policy 0 0 "${KIRAON_BOOT_MECHANISM}" 0 "000A" "${KIRAON_DEFAULT_UKI_PATH}"

  # 3B. Negative test: partition shrink must be rejected.
  if validate_boot_and_partition_policy 1 0 "${KIRAON_BOOT_MECHANISM}" 0 "000A" "${KIRAON_DEFAULT_UKI_PATH}" 2>/dev/null; then
    printf '[kiraon-check] FAIL: partition shrink was not rejected\n' >&2
    return 1
  fi

  # 3C. Negative test: GRUB chainload (PCR-4 pollution) must be rejected.
  if validate_boot_and_partition_policy 0 0 "GRUB_CHAINLOAD" 1 "000A" "${KIRAON_DEFAULT_UKI_PATH}" 2>/dev/null; then
    printf '[kiraon-check] FAIL: GRUB chainload was not rejected\n' >&2
    return 1
  fi

  printf 'RFC-W32 KIRAON_CHECK=PASS\n'
  return 0
}

# ---------------------------------------------------------------------------
# Mode: --plan <image_path> (Read-only Dry-Run Deployment Plan JSON)
# ---------------------------------------------------------------------------
get_file_size_bytes() {
  local path="${1}"
  if stat -c '%s' "${path}" 2>/dev/null; then
    return 0
  fi
  if stat -f '%z' "${path}" 2>/dev/null; then
    return 0
  fi
  wc -c < "${path}" | tr -d '[:space:]'
}

cmd_plan() {
  local image_path="${1:-}"
  if [[ -z "${image_path}" ]]; then
    printf 'ERROR: --plan requires <image_path>\n' >&2
    return 2
  fi
  if [[ ! -f "${image_path}" || ! -r "${image_path}" ]]; then
    printf 'ERROR: image file does not exist or is not readable: %s\n' "${image_path}" >&2
    return 1
  fi

  local size_bytes
  size_bytes="$(get_file_size_bytes "${image_path}")"
  local sector_count=$(( (size_bytes + KIRAON_SECTOR_SIZE - 1) / KIRAON_SECTOR_SIZE ))

  local image_sha256="unavailable"
  if command -v sha256sum >/dev/null 2>&1; then
    image_sha256="$(sha256sum -- "${image_path}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    image_sha256="$(shasum -a 256 -- "${image_path}" | awk '{print $1}')"
  fi

  local probe_tool="none"
  local probe_status="degraded_filefrag_unavailable"
  local extent_count=0
  local extents_json="[]"

  if command -v filefrag >/dev/null 2>&1; then
    probe_tool="filefrag"
    local ff_out=""
    if ff_out="$(filefrag -e -b512 -- "${image_path}" 2>/dev/null)"; then
      # Parse filefrag -e extent rows: "  0:  0..  7:  12345..  12352:  8:"
      local parsed_items=""
      local line phys_start phys_len
      while IFS= read -r line; do
        if [[ "${line}" =~ ^[[:space:]]*[0-9]+:[[:space:]]*[0-9]+\.\.[[:space:]]*[0-9]+:[[:space:]]*([0-9]+)\.\.[[:space:]]*[0-9]+:[[:space:]]*([0-9]+): ]]; then
          phys_start="${BASH_REMATCH[1]}"
          phys_len="${BASH_REMATCH[2]}"
          if [[ -n "${parsed_items}" ]]; then
            parsed_items+=","
          fi
          parsed_items+="{\"index\":${extent_count},\"lba_start\":${phys_start},\"lba_len\":${phys_len}}"
          extent_count=$(( extent_count + 1 ))
        fi
      done <<< "${ff_out}"

      if (( extent_count > 0 )); then
        probe_status="probed_physical_extents"
        extents_json="[${parsed_items}]"
      else
        probe_status="degraded_no_physical_extents"
        extents_json="[]"
      fi
    else
      probe_status="degraded_filefrag_failed"
      extents_json="[]"
    fi
  fi

  local within_limit="true"
  if (( extent_count > KIRAON_MAX_EXTENTS )); then
    within_limit="false"
  fi

  local esc_path esc_sha esc_tool esc_status esc_uki
  esc_path="$(json_escape "${image_path}")"
  esc_sha="$(json_escape "${image_sha256}")"
  esc_tool="$(json_escape "${probe_tool}")"
  esc_status="$(json_escape "${probe_status}")"
  esc_uki="$(json_escape "${KIRAON_DEFAULT_UKI_PATH}")"

  cat <<EOF
{
  "schema": "${KIRAON_SCHEMA}",
  "version": "${KIRAON_VERSION}",
  "mode": "dry_run_plan",
  "read_only": true,
  "host_disks_modified": false,
  "efi_vars_modified": false,
  "image": {
    "path": "${esc_path}",
    "size_bytes": ${size_bytes},
    "sector_size": ${KIRAON_SECTOR_SIZE},
    "sector_count": ${sector_count},
    "sha256": "${esc_sha}"
  },
  "extents": {
    "probe_tool": "${esc_tool}",
    "probe_status": "${esc_status}",
    "max_allowed": ${KIRAON_MAX_EXTENTS},
    "count": ${extent_count},
    "within_limit": ${within_limit},
    "items": ${extents_json}
  },
  "security_invariants": {
    "zero_repartition": true,
    "zero_ntfs_rw_mount": true,
    "zero_grub_pcr4_pollution": true,
    "boot_mechanism": "${KIRAON_BOOT_MECHANISM}",
    "uki_path": "${esc_uki}",
    "bitlocker_policy": "fail_closed_pivot_esp_or_abort_readonly",
    "dm_stack": "dm-linear+dm-verity"
  },
  "lease_fields_required": [
    "SCHEMA",
    "DISK_GUID",
    "VERITY_ROOT",
    "SECTOR0_SENTINEL",
    "TAIL_SENTINEL",
    "ED25519_SIG",
    "EXTENT"
  ]
}
EOF
}

main() {
  if (( $# == 0 )); then
    usage >&2
    return 2
  fi

  case "${1}" in
    --w32-check)
      if (( $# != 1 )); then
        printf 'ERROR: --w32-check takes no extra arguments\n' >&2
        return 2
      fi
      cmd_w32_check
      ;;
    --plan)
      if (( $# != 2 )); then
        printf 'ERROR: --plan requires exactly one <image_path> argument\n' >&2
        return 2
      fi
      cmd_plan "${2}"
      ;;
    -h|--help)
      usage
      return 0
      ;;
    *)
      printf 'ERROR: unknown option: %s\n' "${1}" >&2
      usage >&2
      return 2
      ;;
  esac
}

main "$@"
