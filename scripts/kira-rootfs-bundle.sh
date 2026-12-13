#!/usr/bin/env bash
# kira-rootfs-bundle.sh — One-Command Offline Boot-Bundle Orchestrator
# Target: KiraOS v0.1.0-alpha
set -euo pipefail
umask 022

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
readonly KIRA_VERSION="v0.1.0-alpha"
BUNDLE_TMPDIR=""

cleanup() {
  if [[ -n "${BUNDLE_TMPDIR:-}" && "${BUNDLE_TMPDIR}" != "/" && -d "${BUNDLE_TMPDIR}" && ! -L "${BUNDLE_TMPDIR}" ]]; then
    rm -rf -- "${BUNDLE_TMPDIR}"
  fi
}
trap cleanup EXIT INT TERM

usage() {
  cat <<EOF
Usage: $(basename -- "$0") [out_dir]
       $(basename -- "$0") --verify-bundle <bundle.tar.gz> [--json]

One-command offline boot-bundle orchestrator for KiraOS ${KIRA_VERSION}.
Stages and verifies the KiraOS rootfs, stages and packs the initramfs CPIO
archive, computes its SHA-256 digest, and writes <out_dir>/manifest.json.

Arguments:
  out_dir                      Output directory (default: ${ROOT_DIR}/build/boot_bundle)

Options:
  --verify-bundle <tar.gz>     Inspect a packed offline KiraOS bundle in-memory
                               (zero disk extraction), checking safe paths and
                               required manifest/initramfs/binary entries.
  --json                       Emit machine-readable JSON output for --verify-bundle.
  -h, --help                   Show this help message and exit.
EOF
}

json_escape() {
  local s="${1:-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "${s}"
}

normalize_reproducible_perms() {
  local target_dir="${1:-}"
  if [[ -z "${target_dir}" || "${target_dir}" == "/" || -L "${target_dir}" || ! -d "${target_dir}" ]]; then
    echo "ERROR: refusing to normalize permissions on unsafe directory: '${target_dir}'" >&2
    exit 1
  fi
  find -P "${target_dir}" -type d -exec chmod 0755 -- {} +
  find -P "${target_dir}" -type f -perm /111 -exec chmod 0755 -- {} +
  find -P "${target_dir}" -type f ! -perm /111 -exec chmod 0644 -- {} +
}

verify_bundle() {
  local bundle_path="${1:-}"
  local json_mode="${2:-0}"

  if [[ -z "${bundle_path}" || "${bundle_path}" == "/" ]]; then
    echo "ERROR: refusing empty or root bundle path: '${bundle_path}'" >&2
    return 1
  fi

  if [[ -L "${bundle_path}" ]]; then
    local ver="${KIRA_VERSION#v}"
    if [[ "${json_mode}" -eq 1 ]]; then
      local esc_ver=""
      local esc_path=""
      esc_ver="$(json_escape "${ver}")"
      esc_path="$(json_escape "${bundle_path}")"
      printf '{"version": "%s", "bundle": "%s", "entries": 0, "valid": false, "issues": ["bundle path must not be a symlink: %s"]}\n' \
        "${esc_ver}" "${esc_path}" "${esc_path}"
    else
      echo "[KiraOS Bundle] Verify: ${bundle_path}"
      echo "  Version: ${ver}"
      echo "  Entries: 0"
      echo "  Status:  INVALID"
      echo "  Issues (1):"
      echo "    - bundle path must not be a symlink: ${bundle_path}"
    fi
    return 1
  fi

  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required for --verify-bundle in-memory inspection" >&2
    return 1
  fi

  BUNDLE_PATH="${bundle_path}" \
  KIRA_VER="${KIRA_VERSION#v}" \
  JSON_MODE="${json_mode}" \
  python3 - << 'PY'
import hashlib
import json
import os
import sys
import tarfile

MAX_MEMBERS = 10000
MAX_MANIFEST_BYTES = 1024 * 1024
REQUIRED_FILES = [
    "manifest.json",
    "initramfs.cpio.gz",
    "rootfs/etc/os-release",
    "rootfs/etc/kira/SHA256SUMS",
    "rootfs/system/bin/kira-init",
    "rootfs/system/bin/kira-compositor",
    "rootfs/system/bin/kira-run",
    "rootfs/system/bin/kira-pkg",
    "rootfs/system/bin/kira-ai",
    "rootfs/system/bin/kira-ctl",
]
REQUIRED_MANIFEST_KEYS = (
    "version",
    "initramfs_bytes",
    "initramfs_sha256",
    "rootfs_verified",
)

bundle_path = os.environ["BUNDLE_PATH"]
version = os.environ["KIRA_VER"]
json_mode = os.environ["JSON_MODE"] == "1"

entries = 0
issues = []
file_sizes = {}
file_members = {}
seen_paths = set()
all_norm_paths = []


def normalize_rel_path(name):
    norm = name.replace("\\", "/")
    while "//" in norm:
        norm = norm.replace("//", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    while "/./" in norm:
        norm = norm.replace("/./", "/")
    if norm == ".":
        return ""
    return norm.rstrip("/")


if os.path.islink(bundle_path):
    issues.append(f"bundle path must not be a symlink: {bundle_path}")
elif not os.path.exists(bundle_path):
    issues.append(f"bundle file not found: {bundle_path}")
elif not os.path.isfile(bundle_path):
    issues.append(f"bundle path is not a regular file: {bundle_path}")
else:
    try:
        with tarfile.open(bundle_path, "r:gz") as tf:
            for member in tf:
                entries += 1
                if entries > MAX_MEMBERS:
                    issues.append(f"member count exceeds maximum limit ({MAX_MEMBERS})")
                    break

                raw_name = member.name
                unsafe = False
                if raw_name.startswith("/"):
                    issues.append(f"unsafe absolute path: {raw_name}")
                    unsafe = True
                parts = raw_name.replace("\\", "/").split("/")
                if ".." in parts:
                    issues.append(f"unsafe path traversal: {raw_name}")
                    unsafe = True

                if member.isdev() or member.isfifo():
                    issues.append(f"unsafe special device/fifo member: {raw_name}")
                    unsafe = True
                elif member.islnk():
                    issues.append(f"unsafe hardlink member: {raw_name} -> {member.linkname}")
                    unsafe = True
                elif member.issym():
                    link_target = member.linkname or ""
                    link_parts = link_target.replace("\\", "/").split("/")
                    if ".." in link_parts or (link_target.startswith("/") and link_target != "/system/bin/kira-init"):
                        issues.append(f"unsafe symlink target: {raw_name} -> {link_target}")
                        unsafe = True

                if unsafe:
                    continue

                norm = normalize_rel_path(raw_name)
                if norm:
                    if norm in seen_paths:
                        issues.append(f"duplicate member path: {norm}")
                        continue
                    seen_paths.add(norm)
                    all_norm_paths.append(norm)
                    if member.isfile():
                        file_sizes[norm] = member.size
                        file_members[norm] = member

            if entries == 0:
                issues.append("bundle archive is empty")

            if entries <= MAX_MEMBERS and entries > 0:
                prefix = ""
                if "manifest.json" not in file_sizes:
                    top_dirs = {p.split("/", 1)[0] for p in all_norm_paths if "/" in p}
                    if len(top_dirs) == 1:
                        candidate = next(iter(top_dirs))
                        if f"{candidate}/manifest.json" in file_sizes:
                            prefix = f"{candidate}/"

                def lookup_path(rel):
                    return f"{prefix}{rel}" if prefix else rel

                for req in REQUIRED_FILES:
                    target = lookup_path(req)
                    if target not in file_sizes:
                        issues.append(f"missing required entry: {req}")
                    elif file_sizes[target] <= 0:
                        issues.append(f"required entry is empty: {req}")

                manifest_initramfs_bytes = None
                manifest_initramfs_sha256 = None

                manifest_target = lookup_path("manifest.json")
                m_obj = file_members.get(manifest_target)
                if m_obj is not None and file_sizes.get(manifest_target, 0) > 0:
                    if m_obj.size > MAX_MANIFEST_BYTES:
                        issues.append(
                            f"manifest.json exceeds size cap ({MAX_MANIFEST_BYTES} bytes)"
                        )
                    else:
                        fh = tf.extractfile(m_obj)
                        if fh is None:
                            issues.append("unable to read manifest.json in-memory")
                        else:
                            try:
                                raw_manifest = fh.read(MAX_MANIFEST_BYTES + 1)
                                parsed = json.loads(raw_manifest.decode("utf-8"))
                                if not isinstance(parsed, dict):
                                    issues.append("manifest.json root must be a JSON object")
                                else:
                                    missing_keys = [
                                        k for k in REQUIRED_MANIFEST_KEYS if k not in parsed
                                    ]
                                    if missing_keys:
                                        issues.append(
                                            f"manifest.json missing required keys: {', '.join(missing_keys)}"
                                        )

                                    if "version" in parsed:
                                        m_ver = parsed["version"]
                                        if not isinstance(m_ver, str) or not m_ver.strip():
                                            issues.append(
                                                "manifest.json field 'version' must be a non-empty string"
                                            )

                                    if "initramfs_bytes" in parsed:
                                        m_bytes = parsed["initramfs_bytes"]
                                        if (
                                            isinstance(m_bytes, bool)
                                            or not isinstance(m_bytes, int)
                                            or m_bytes <= 0
                                        ):
                                            issues.append(
                                                "manifest.json field 'initramfs_bytes' must be a positive integer"
                                            )
                                        else:
                                            manifest_initramfs_bytes = m_bytes

                                    if "initramfs_sha256" in parsed:
                                        m_sha = parsed["initramfs_sha256"]
                                        if (
                                            not isinstance(m_sha, str)
                                            or len(m_sha) != 64
                                            or any(
                                                c not in "0123456789abcdefABCDEF"
                                                for c in m_sha
                                            )
                                        ):
                                            issues.append(
                                                "manifest.json field 'initramfs_sha256' must be a 64-character hex SHA-256 string"
                                            )
                                        else:
                                            manifest_initramfs_sha256 = m_sha.lower()

                                    if "rootfs_verified" in parsed:
                                        m_verified = parsed["rootfs_verified"]
                                        if not isinstance(m_verified, bool):
                                            issues.append(
                                                "manifest.json field 'rootfs_verified' must be a boolean"
                                            )
                                        elif not m_verified:
                                            issues.append(
                                                "manifest.json field 'rootfs_verified' must be true"
                                            )
                            except Exception as exc:
                                issues.append(f"invalid manifest.json: {exc}")

                initramfs_target = lookup_path("initramfs.cpio.gz")
                initramfs_obj = file_members.get(initramfs_target)
                if (
                    initramfs_obj is not None
                    and file_sizes.get(initramfs_target, 0) > 0
                    and (
                        manifest_initramfs_bytes is not None
                        or manifest_initramfs_sha256 is not None
                    )
                ):
                    ifh = tf.extractfile(initramfs_obj)
                    if ifh is None:
                        issues.append("unable to read initramfs.cpio.gz in-memory")
                    else:
                        hasher = hashlib.sha256()
                        actual_bytes = 0
                        while True:
                            chunk = ifh.read(65536)
                            if not chunk:
                                break
                            actual_bytes += len(chunk)
                            hasher.update(chunk)
                        actual_sha256 = hasher.hexdigest().lower()

                        if (
                            manifest_initramfs_bytes is not None
                            and actual_bytes != manifest_initramfs_bytes
                        ):
                            issues.append(
                                f"initramfs_bytes mismatch: manifest={manifest_initramfs_bytes}, actual={actual_bytes}"
                            )
                        if (
                            manifest_initramfs_sha256 is not None
                            and actual_sha256 != manifest_initramfs_sha256
                        ):
                            issues.append(
                                f"initramfs_sha256 mismatch: manifest={manifest_initramfs_sha256}, actual={actual_sha256}"
                            )
    except (tarfile.TarError, OSError, EOFError) as exc:
        issues.append(f"failed to read tar.gz bundle: {exc}")

valid = len(issues) == 0
result = {
    "version": version,
    "bundle": bundle_path,
    "entries": entries,
    "valid": valid,
    "issues": issues,
}

if json_mode:
    print(json.dumps(result))
else:
    status = "VALID" if valid else "INVALID"
    print(f"[KiraOS Bundle] Verify: {bundle_path}")
    print(f"  Version: {version}")
    print(f"  Entries: {entries}")
    print(f"  Status:  {status}")
    if issues:
        print(f"  Issues ({len(issues)}):")
        for item in issues:
            print(f"    - {item}")

sys.exit(0 if valid else 1)
PY
}

VERIFY_BUNDLE=""
JSON_OUTPUT=0
POSITIONAL_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --verify-bundle)
      if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
        echo "ERROR: --verify-bundle requires a <bundle.tar.gz> path argument" >&2
        usage >&2
        exit 1
      fi
      VERIFY_BUNDLE="$2"
      shift 2
      ;;
    --verify-bundle=*)
      VERIFY_BUNDLE="${1#--verify-bundle=}"
      if [[ -z "${VERIFY_BUNDLE}" ]]; then
        echo "ERROR: --verify-bundle requires a non-empty <bundle.tar.gz> path" >&2
        usage >&2
        exit 1
      fi
      shift
      ;;
    --json)
      JSON_OUTPUT=1
      shift
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        POSITIONAL_ARGS+=("$1")
        shift
      done
      ;;
    -*)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      POSITIONAL_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ -n "${VERIFY_BUNDLE}" ]]; then
  if [[ ${#POSITIONAL_ARGS[@]} -gt 0 ]]; then
    echo "ERROR: unexpected positional arguments with --verify-bundle: ${POSITIONAL_ARGS[*]}" >&2
    usage >&2
    exit 1
  fi
  verify_bundle "${VERIFY_BUNDLE}" "${JSON_OUTPUT}"
  exit $?
fi

if [[ "${JSON_OUTPUT}" -eq 1 ]]; then
  echo "ERROR: --json is only supported with --verify-bundle <bundle.tar.gz>" >&2
  usage >&2
  exit 1
fi

if [[ ${#POSITIONAL_ARGS[@]} -gt 1 ]]; then
  echo "ERROR: expected at most one argument (<out_dir>), got ${#POSITIONAL_ARGS[@]}" >&2
  usage >&2
  exit 1
fi

if [[ ${#POSITIONAL_ARGS[@]} -eq 1 ]]; then
  RAW_OUT_DIR="${POSITIONAL_ARGS[0]}"
else
  RAW_OUT_DIR="${ROOT_DIR}/build/boot_bundle"
fi

if [[ -z "${RAW_OUT_DIR}" || -z "${RAW_OUT_DIR//[[:space:]]/}" ]]; then
  echo "ERROR: refusing to use empty output directory: '${RAW_OUT_DIR}'" >&2
  exit 1
fi

OUT_DIR="${RAW_OUT_DIR}"
while [[ "${OUT_DIR}" == */ && "${OUT_DIR}" != "/" ]]; do
  OUT_DIR="${OUT_DIR%/}"
done
if [[ -z "${OUT_DIR}" || "${OUT_DIR}" == "/" || "${OUT_DIR}" == "/." || "${OUT_DIR}" == ".." || "${OUT_DIR}" == "../"* || "${OUT_DIR}" == *"/.." || "${OUT_DIR}" == *"/../"* ]]; then
  echo "ERROR: refusing unsafe output directory: '${RAW_OUT_DIR}'" >&2
  exit 1
fi
if [[ -L "${OUT_DIR}" ]]; then
  echo "ERROR: refusing to use symlink output directory: '${OUT_DIR}'" >&2
  exit 1
fi

mkdir -p -- "${OUT_DIR}"
if [[ -L "${OUT_DIR}" ]]; then
  echo "ERROR: refusing to use symlink output directory: '${OUT_DIR}'" >&2
  exit 1
fi
chmod 0755 -- "${OUT_DIR}"
OUT_DIR="$(cd -- "${OUT_DIR}" && pwd)"

if [[ -z "${OUT_DIR}" || "${OUT_DIR}" == "/" ]]; then
  echo "ERROR: refusing resolved empty or root output directory: '${RAW_OUT_DIR}'" >&2
  exit 1
fi

ROOTFS_DIR="${OUT_DIR}/rootfs"
INITRAMFS_DIR="${OUT_DIR}/initramfs"
INITRAMFS_ARCHIVE="${OUT_DIR}/initramfs.cpio.gz"
MANIFEST_PATH="${OUT_DIR}/manifest.json"

for target_path in "${ROOTFS_DIR}" "${INITRAMFS_DIR}" "${INITRAMFS_ARCHIVE}" "${MANIFEST_PATH}"; do
  if [[ -L "${target_path}" ]]; then
    echo "ERROR: refusing to use symlink output/staging path: '${target_path}'" >&2
    exit 1
  fi
done

echo "[KiraOS Bundle] Building offline boot bundle (${KIRA_VERSION}) in ${OUT_DIR}..."

bash "${ROOT_DIR}/scripts/kira-build-iso.sh" --stage-rootfs "${ROOTFS_DIR}"
normalize_reproducible_perms "${ROOTFS_DIR}"
bash "${ROOT_DIR}/scripts/kira-build-iso.sh" --verify-rootfs "${ROOTFS_DIR}"
bash "${ROOT_DIR}/scripts/kira-initramfs-stage.sh" --stage "${INITRAMFS_DIR}" --pack
normalize_reproducible_perms "${INITRAMFS_DIR}"

if [[ -L "${INITRAMFS_ARCHIVE}" ]]; then
  echo "ERROR: refusing to read symlinked initramfs archive: '${INITRAMFS_ARCHIVE}'" >&2
  exit 1
fi
if [[ ! -s "${INITRAMFS_ARCHIVE}" ]]; then
  echo "ERROR: expected packed initramfs archive missing or empty: ${INITRAMFS_ARCHIVE}" >&2
  exit 1
fi
chmod 0644 -- "${INITRAMFS_ARCHIVE}"

INITRAMFS_BYTES="$(wc -c < "${INITRAMFS_ARCHIVE}" | tr -d ' ')"

if command -v sha256sum >/dev/null 2>&1; then
  INITRAMFS_SHA256="$(sha256sum -- "${INITRAMFS_ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  INITRAMFS_SHA256="$(shasum -a 256 -- "${INITRAMFS_ARCHIVE}" | awk '{print $1}')"
elif command -v python3 >/dev/null 2>&1; then
  INITRAMFS_SHA256="$(ARCHIVE_PATH="${INITRAMFS_ARCHIVE}" python3 - << 'PY'
import hashlib, os
h = hashlib.sha256()
with open(os.environ["ARCHIVE_PATH"], "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
print(h.hexdigest())
PY
)"
else
  echo "ERROR: neither sha256sum, shasum, nor python3 available to compute SHA-256" >&2
  exit 1
fi

if [[ -L "${MANIFEST_PATH}" ]]; then
  echo "ERROR: refusing to overwrite symlink manifest target: '${MANIFEST_PATH}'" >&2
  exit 1
fi

BUNDLE_TMPDIR="$(mktemp -d "${OUT_DIR}/.kira-bundle-tmp.XXXXXX")"
TMP_MANIFEST="${BUNDLE_TMPDIR}/manifest.json"

if command -v python3 >/dev/null 2>&1; then
  env \
    KIRA_VERSION="${KIRA_VERSION}" \
    INITRAMFS_ARCHIVE="${INITRAMFS_ARCHIVE}" \
  INITRAMFS_BYTES="${INITRAMFS_BYTES}" \
  INITRAMFS_SHA256="${INITRAMFS_SHA256}" \
  MANIFEST_PATH="${TMP_MANIFEST}" \
  python3 - << 'PY'
import json, os

manifest = {
    "version": os.environ["KIRA_VERSION"],
    "initramfs_path": os.environ["INITRAMFS_ARCHIVE"],
    "initramfs_bytes": int(os.environ["INITRAMFS_BYTES"]),
    "initramfs_sha256": os.environ["INITRAMFS_SHA256"],
    "rootfs_verified": True,
}
with open(os.environ["MANIFEST_PATH"], "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")
PY
else
  ESC_KIRA_VERSION="$(json_escape "${KIRA_VERSION}")"
  ESC_INITRAMFS_ARCHIVE="$(json_escape "${INITRAMFS_ARCHIVE}")"
  ESC_INITRAMFS_SHA256="$(json_escape "${INITRAMFS_SHA256}")"
  cat > "${TMP_MANIFEST}" <<EOF
{
  "version": "${ESC_KIRA_VERSION}",
  "initramfs_path": "${ESC_INITRAMFS_ARCHIVE}",
  "initramfs_bytes": ${INITRAMFS_BYTES},
  "initramfs_sha256": "${ESC_INITRAMFS_SHA256}",
  "rootfs_verified": true
}
EOF
fi

chmod 0644 -- "${TMP_MANIFEST}"

if [[ -L "${MANIFEST_PATH}" ]]; then
  echo "ERROR: refusing to overwrite symlink manifest target: '${MANIFEST_PATH}'" >&2
  exit 1
fi
mv -f -- "${TMP_MANIFEST}" "${MANIFEST_PATH}"
chmod 0644 -- "${MANIFEST_PATH}"
rm -rf -- "${BUNDLE_TMPDIR}"
BUNDLE_TMPDIR=""

echo "[KiraOS Bundle] Wrote manifest: ${MANIFEST_PATH}"
echo "[KiraOS Bundle] initramfs: ${INITRAMFS_ARCHIVE} (${INITRAMFS_BYTES} bytes, sha256=${INITRAMFS_SHA256})"
