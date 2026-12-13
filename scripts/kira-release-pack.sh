#!/usr/bin/env bash
set -euo pipefail

# KiraOS v0.1.0-alpha deterministic release archive packager

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

DEFAULT_OUTPUT="/working_dir/c_a9eac48f2cc02d52/artifacts/file_generation/ttl=63d/output/kiraos-os-v0.1.0-alpha-x86_64.tar.gz"
OUTPUT_PATH="${1:-$DEFAULT_OUTPUT}"

# Strict < 7 MB Drive upload safety limit (7 * 1024 * 1024 bytes)
MAX_SIZE_BYTES=7340032
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"

CORE_BINARIES=(
  "build/kira-init"
  "build/kira-run"
  "build/kira-pkg"
  "build/kira-ai"
  "build/kira-compositor"
  "build/kira-ctl"
)

INCLUDE_PATHS=(
  "Makefile"
  "README.md"
  "CONTRIBUTING.md"
  ".github"
  "src"
  "include"
  "tests"
  "scripts"
  "docs"
  "shell"
  "${CORE_BINARIES[@]}"
)

# Validate all required files, directories, and compiled core binaries exist
missing=0
for rel_path in "${INCLUDE_PATHS[@]}"; do
  if [[ ! -e "${ROOT_DIR}/${rel_path}" ]]; then
    echo "ERROR: Missing required release asset: ${ROOT_DIR}/${rel_path}" >&2
    missing=1
  fi
done
if (( missing != 0 )); then
  echo "ERROR: Release packaging aborted due to missing files/binaries." >&2
  exit 1
fi

# Preflight ELF64 magic-byte (\x7fELF\x02) & header-size check on all 6 core binaries
invalid_elf=0
for bin_rel in "${CORE_BINARIES[@]}"; do
  bin_abs="${ROOT_DIR}/${bin_rel}"
  if [[ ! -f "${bin_abs}" ]]; then
    echo "ERROR: Core binary is not a regular file: ${bin_abs}" >&2
    invalid_elf=1
    continue
  fi
  bin_size="$(stat -c '%s' -- "${bin_abs}")"
  magic_hex="$(od -An -tx1 -N5 -- "${bin_abs}" | tr -d ' \n')"
  if (( bin_size < 64 )) || [[ "${magic_hex}" != "7f454c4602" ]]; then
    echo "ERROR: Invalid or truncated ELF64 binary: ${bin_rel} (size=${bin_size} bytes, magic=0x${magic_hex:-empty}, expected=0x7f454c4602)" >&2
    invalid_elf=1
  fi
done
if (( invalid_elf != 0 )); then
  echo "ERROR: Release packaging aborted due to invalid/corrupted ELF64 core binaries." >&2
  exit 1
fi

# Preflight Node.js syntax check on shell/server/kira_bridge.mjs and shell/public/js/*.js (when node is available)
if command -v node >/dev/null 2>&1; then
  invalid_js=0
  shell_js_files=("${ROOT_DIR}/shell/server/kira_bridge.mjs")
  shopt -s nullglob
  public_js_files=("${ROOT_DIR}/shell/public/js/"*.js)
  shopt -u nullglob
  if (( ${#public_js_files[@]} == 0 )); then
    echo "ERROR: No JavaScript files found matching ${ROOT_DIR}/shell/public/js/*.js" >&2
    invalid_js=1
  else
    shell_js_files+=("${public_js_files[@]}")
  fi
  for js_abs in "${shell_js_files[@]}"; do
    if [[ ! -f "${js_abs}" ]]; then
      echo "ERROR: Missing shell JavaScript file: ${js_abs}" >&2
      invalid_js=1
      continue
    fi
    if ! node --check "${js_abs}"; then
      echo "ERROR: Node.js syntax check failed: ${js_abs#${ROOT_DIR}/}" >&2
      invalid_js=1
    fi
  done
  if (( invalid_js != 0 )); then
    echo "ERROR: Release packaging aborted due to invalid shell JavaScript syntax." >&2
    exit 1
  fi
else
  echo "WARN: 'node' not found in PATH; skipping node --check preflight for shell/ JS files." >&2
fi

OUTPUT_DIR="$(dirname -- "${OUTPUT_PATH}")"
mkdir -p -- "${OUTPUT_DIR}"

TMP_ARCHIVE="$(mktemp "${OUTPUT_DIR}/.kira-release-pack.XXXXXX.tar.gz")"
cleanup() {
  rm -f -- "${TMP_ARCHIVE}"
}
trap cleanup EXIT

# Build deterministic tar.gz archive (sorted names, fixed mtime/owner/group, gzip -n)
LC_ALL=C tar \
  -C "${ROOT_DIR}" \
  --format=gnu \
  --sort=name \
  --mtime="@${SOURCE_DATE_EPOCH}" \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  --exclude='build/test_*' \
  --exclude='*.o' \
  --exclude='*.sock' \
  --exclude='*.png' \
  --exclude='*.ppm' \
  --exclude='__pycache__' \
  --exclude='*/__pycache__' \
  --exclude='*/__pycache__/*' \
  -cf - \
  "${INCLUDE_PATHS[@]}" \
  | gzip -n -9 > "${TMP_ARCHIVE}"

ENTRY_COUNT="$(tar -tzf "${TMP_ARCHIVE}" | wc -l | tr -d ' ')"
SIZE_BYTES="$(stat -c '%s' -- "${TMP_ARCHIVE}")"
SIZE_MB="$(awk -v b="${SIZE_BYTES}" 'BEGIN { printf "%.2f", b / 1048576 }')"
SHA256_HASH="$(sha256sum -- "${TMP_ARCHIVE}" | awk '{print $1}')"

if (( SIZE_BYTES >= MAX_SIZE_BYTES )); then
  MAX_MB="$(awk -v b="${MAX_SIZE_BYTES}" 'BEGIN { printf "%.2f", b / 1048576 }')"
  echo "ERROR: Release archive size (${SIZE_BYTES} bytes / ${SIZE_MB} MB) must be strictly less than ${MAX_SIZE_BYTES} bytes (${MAX_MB} MB)." >&2
  exit 1
fi

mv -f -- "${TMP_ARCHIVE}" "${OUTPUT_PATH}"
trap - EXIT

echo "KiraOS v0.1.0-alpha release archive created:"
echo "  Path:    ${OUTPUT_PATH}"
echo "  Entries: ${ENTRY_COUNT}"
echo "  Size:    ${SIZE_BYTES} bytes (${SIZE_MB} MB)"
echo "  SHA256:  ${SHA256_HASH}"
