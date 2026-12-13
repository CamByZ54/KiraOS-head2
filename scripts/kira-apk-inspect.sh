#!/usr/bin/env bash
set -euo pipefail

# KiraOS v0.1.0-alpha — Zero-dependency Android APK inspector
readonly KIRA_VERSION="0.1.0-alpha"

usage() {
  cat >&2 <<'EOF'
Usage: kira-apk-inspect.sh <file.apk> [--json]
       kira-apk-inspect.sh --preflight <apk_path> [--json]
       kira-apk-inspect.sh --check-tools [--json]

Inspects an Android APK archive using Python 3 stdlib (zipfile + json),
or delegates preflight Zip-Slip & Central Directory verification to native C11 kira-run.

Options:
  --preflight <apk_path>  Run native C11 Zip-Slip & Central Directory APK verification via ./build/kira-run --preflight-apk
  --check-tools           Detect host Android APK inspection tools (python3, unzip, aapt2, apksigner)
  --json                  Output inspection, preflight, or tool-check results as JSON
  -h,--help               Show this help message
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

validate_apk_path() {
  local apk="${1:-}"
  local json_mode="${2:-0}"

  if [[ -z "${apk}" ]]; then
    if [[ "${json_mode}" -eq 1 ]]; then
      printf '{"ok":false,"error":"empty_path"}\n'
    else
      echo "error: APK path must not be empty" >&2
    fi
    exit 1
  fi

  if [[ "${apk}" == ".." || "${apk}" == "../"* || "${apk}" == *"/.." || "${apk}" == *"/../"* || "${apk}" == *"\\.."* || "${apk}" == *"..\\"* ]]; then
    if [[ "${json_mode}" -eq 1 ]]; then
      printf '{"ok":false,"error":"path_traversal_rejected"}\n'
    else
      echo "error: refusing path traversal in APK path: ${apk}" >&2
    fi
    exit 1
  fi

  if [[ -L "${apk}" ]]; then
    if [[ "${json_mode}" -eq 1 ]]; then
      printf '{"ok":false,"error":"symlink_rejected"}\n'
    else
      echo "error: refusing symlinked APK path: ${apk}" >&2
    fi
    exit 1
  fi

  if [[ ! -e "${apk}" ]]; then
    if [[ "${json_mode}" -eq 1 ]]; then
      printf '{"ok":false,"error":"file_not_found"}\n'
    else
      echo "error: file not found: ${apk}" >&2
    fi
    exit 1
  fi

  if [[ ! -f "${apk}" ]]; then
    if [[ "${json_mode}" -eq 1 ]]; then
      printf '{"ok":false,"error":"not_regular_file"}\n'
    else
      echo "error: not a regular file: ${apk}" >&2
    fi
    exit 1
  fi

  if [[ ! -r "${apk}" ]]; then
    if [[ "${json_mode}" -eq 1 ]]; then
      printf '{"ok":false,"error":"not_readable"}\n'
    else
      echo "error: file is not readable: ${apk}" >&2
    fi
    exit 1
  fi

  local magic=""
  if command -v od >/dev/null 2>&1; then
    magic="$(LC_ALL=C od -An -tx1 -N4 -- "${apk}" 2>/dev/null | tr -d ' \n\r\t' || true)"
  elif command -v python3 >/dev/null 2>&1; then
    magic="$(python3 -c 'import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    sys.stdout.write(os.read(fd, 4).hex())
finally:
    os.close(fd)' "${apk}" 2>/dev/null || true)"
  fi

  if [[ "${magic}" != "504b0304" ]]; then
    if [[ "${json_mode}" -eq 1 ]]; then
      printf '{"ok":false,"error":"invalid_zip_magic"}\n'
    else
      echo "error: invalid APK ZIP magic (expected PK\\x03\\x04): ${apk}" >&2
    fi
    exit 1
  fi
}

check_tools() {
  local json_mode="${1:-0}"
  local tools=("python3" "unzip" "aapt2" "apksigner")
  local -A tool_avail=()
  local -A tool_path=()
  local t=""
  local p=""
  local all_available=1

  for t in "${tools[@]}"; do
    p="$(command -v "${t}" 2>/dev/null || true)"
    if [[ -n "${p}" ]]; then
      tool_avail["${t}"]=1
      tool_path["${t}"]="${p}"
    else
      tool_avail["${t}"]=0
      tool_path["${t}"]=""
      all_available=0
    fi
  done

  local core_ready="${tool_avail[python3]}"

  if [[ "${json_mode}" -eq 1 ]]; then
    local first=1
    local avail_json=""
    local path_json=""
    local core_json="false"
    local full_json="false"
    if [[ "${core_ready}" -eq 1 ]]; then
      core_json="true"
    fi
    if [[ "${all_available}" -eq 1 ]]; then
      full_json="true"
    fi
    printf '{"version":"%s","mode":"check-tools","tools":{' "$(json_escape "${KIRA_VERSION}")"
    for t in "${tools[@]}"; do
      if [[ "${first}" -eq 0 ]]; then
        printf ','
      fi
      first=0
      if [[ "${tool_avail[${t}]}" -eq 1 ]]; then
        avail_json="true"
        path_json="\"$(json_escape "${tool_path[${t}]}")\""
      else
        avail_json="false"
        path_json="null"
      fi
      printf '"%s":{"available":%s,"path":%s}' "${t}" "${avail_json}" "${path_json}"
    done
    printf '},"core_ready":%s,"full_android_sdk_ready":%s}\n' "${core_json}" "${full_json}"
  else
    printf 'KiraOS APK Inspector v%s — Tool Check\n' "${KIRA_VERSION}"
    for t in "${tools[@]}"; do
      if [[ "${tool_avail[${t}]}" -eq 1 ]]; then
        printf '%-10s available (%s)\n' "${t}:" "${tool_path[${t}]}"
      else
        printf '%-10s missing\n' "${t}:"
      fi
    done
    if [[ "${core_ready}" -eq 1 ]]; then
      printf 'Core inspection ready: yes\n'
    else
      printf 'Core inspection ready: no (python3 required)\n'
    fi
  fi
}

run_preflight() {
  local apk_path="${1:-}"
  local json_mode="${2:-0}"
  local script_dir=""
  local kira_run_bin=""

  validate_apk_path "${apk_path}" "${json_mode}"

  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -x "./build/kira-run" ]]; then
    kira_run_bin="./build/kira-run"
  elif [[ -x "${script_dir}/../build/kira-run" ]]; then
    kira_run_bin="${script_dir}/../build/kira-run"
  else
    echo "error: native kira-run binary not found or not executable: ./build/kira-run" >&2
    exit 127
  fi

  if [[ "${json_mode}" -eq 1 ]]; then
    exec "${kira_run_bin}" --preflight-apk "${apk_path}" --json
  else
    exec "${kira_run_bin}" --preflight-apk "${apk_path}"
  fi
}

APK_FILE=""
JSON_MODE=0
CHECK_TOOLS=0
PREFLIGHT_MODE=0
PREFLIGHT_APK=""

while (($# > 0)); do
  case "$1" in
    --check-tools)
      CHECK_TOOLS=1
      shift
      ;;
    --preflight)
      if (($# < 2)) || [[ -z "${2:-}" ]]; then
        echo "error: --preflight requires an <apk_path> argument" >&2
        usage
        exit 2
      fi
      if [[ "${PREFLIGHT_MODE}" -eq 1 ]]; then
        echo "error: --preflight specified more than once" >&2
        usage
        exit 2
      fi
      PREFLIGHT_MODE=1
      PREFLIGHT_APK="$2"
      shift 2
      ;;
    --preflight=*)
      if [[ "${PREFLIGHT_MODE}" -eq 1 ]]; then
        echo "error: --preflight specified more than once" >&2
        usage
        exit 2
      fi
      PREFLIGHT_APK="${1#--preflight=}"
      if [[ -z "${PREFLIGHT_APK}" ]]; then
        echo "error: --preflight requires an <apk_path> argument" >&2
        usage
        exit 2
      fi
      PREFLIGHT_MODE=1
      shift
      ;;
    --json)
      JSON_MODE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      if [[ -n "${APK_FILE}" ]]; then
        echo "error: unexpected extra argument: $1" >&2
        usage
        exit 2
      fi
      APK_FILE="$1"
      shift
      ;;
  esac
done

if (($# > 0)); then
  if [[ -n "${APK_FILE}" ]]; then
    echo "error: unexpected extra argument: $1" >&2
    usage
    exit 2
  fi
  APK_FILE="$1"
  shift
  if (($# > 0)); then
    echo "error: unexpected extra argument: $1" >&2
    usage
    exit 2
  fi
fi

if [[ "${PREFLIGHT_MODE}" -eq 1 && "${CHECK_TOOLS}" -eq 1 ]]; then
  echo "error: --preflight cannot be combined with --check-tools" >&2
  usage
  exit 2
fi

if [[ "${PREFLIGHT_MODE}" -eq 1 ]]; then
  if [[ -n "${APK_FILE}" ]]; then
    echo "error: unexpected extra argument with --preflight: ${APK_FILE}" >&2
    usage
    exit 2
  fi
  run_preflight "${PREFLIGHT_APK}" "${JSON_MODE}"
fi

if [[ "${CHECK_TOOLS}" -eq 1 ]]; then
  if [[ -n "${APK_FILE}" ]]; then
    echo "error: --check-tools does not accept a file argument: ${APK_FILE}" >&2
    usage
    exit 2
  fi
  check_tools "${JSON_MODE}"
  exit 0
fi

if [[ -z "${APK_FILE}" ]]; then
  echo "error: missing <file.apk> argument" >&2
  usage
  exit 2
fi

validate_apk_path "${APK_FILE}" "${JSON_MODE}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required" >&2
  exit 127
fi

python3 - "${APK_FILE}" "${JSON_MODE}" "${KIRA_VERSION}" <<'PY'
import errno
import json
import os
import stat
import sys
import zipfile

MAX_ENTRIES = 100000
SIGNATURE_CHECK = "structural_v1_sf"
ZIP_LOCAL_HEADER_MAGIC = b"PK\x03\x04"


def format_size(num_bytes: int) -> str:
    units = ("B", "KiB", "MiB", "GiB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def has_path_traversal(path_str: str) -> bool:
    if not path_str:
        return True
    parts = path_str.replace("\\", "/").split("/")
    return ".." in parts


def main() -> int:
    apk_path = sys.argv[1]
    json_mode = sys.argv[2] == "1"
    version = sys.argv[3]

    if has_path_traversal(apk_path):
        if json_mode:
            print(json.dumps({"ok": False, "error": "path_traversal_rejected"}))
        else:
            print(f"error: refusing path traversal in APK path: {apk_path}", file=sys.stderr)
        return 1

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(apk_path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            if json_mode:
                print(json.dumps({"ok": False, "error": "symlink_rejected"}))
            else:
                print(f"error: refusing symlinked APK path: {apk_path}", file=sys.stderr)
            return 1
        print(f"error: failed to open APK '{apk_path}': {exc}", file=sys.stderr)
        return 1

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            if json_mode:
                print(json.dumps({"ok": False, "error": "not_regular_file"}))
            else:
                print(f"error: not a regular file: {apk_path}", file=sys.stderr)
            return 1
        fp = os.fdopen(fd, "rb")
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        print(f"error: failed to inspect APK '{apk_path}': {exc}", file=sys.stderr)
        return 1

    try:
        with fp:
            magic = fp.read(4)
            if magic != ZIP_LOCAL_HEADER_MAGIC:
                if json_mode:
                    print(json.dumps({"ok": False, "error": "invalid_zip_magic"}))
                else:
                    print(
                        f"error: invalid APK ZIP magic (expected PK\\x03\\x04): {apk_path}",
                        file=sys.stderr,
                    )
                return 1
            fp.seek(0)

            if not zipfile.is_zipfile(fp):
                if json_mode:
                    print(json.dumps({"ok": False, "error": "invalid_zip_archive"}))
                else:
                    print(f"error: not a valid ZIP/APK archive: {apk_path}", file=sys.stderr)
                return 1
            fp.seek(0)

            has_manifest = False
            dex_count = 0
            abis = set()
            signed = False
            entries = 0
            uncompressed_size = 0

            with zipfile.ZipFile(fp, "r") as zf:
                infolist = zf.infolist()
                if len(infolist) > MAX_ENTRIES:
                    print(
                        f"error: APK '{apk_path}' exceeds maximum allowed ZIP entries ({len(infolist)} > {MAX_ENTRIES})",
                        file=sys.stderr,
                    )
                    return 1

                for info in infolist:
                    entries += 1
                    uncompressed_size += info.file_size
                    name = info.filename

                    if name.startswith("/") or name.startswith("\\") or has_path_traversal(name):
                        if json_mode:
                            print(json.dumps({"ok": False, "error": "zip_path_traversal_rejected"}))
                        else:
                            print(
                                f"error: unsafe ZIP member path traversal in APK '{apk_path}': {name}",
                                file=sys.stderr,
                            )
                        return 1

                    if info.is_dir():
                        continue

                    if name == "AndroidManifest.xml":
                        has_manifest = True
                    elif "/" not in name and name.startswith("classes") and name.endswith(".dex"):
                        dex_count += 1
                    elif name.startswith("lib/") and name.endswith(".so"):
                        parts = name.split("/")
                        if len(parts) == 3 and parts[1]:
                            abis.add(parts[1])
                    elif name.startswith("META-INF/") and name.endswith(".SF"):
                        parts = name.split("/")
                        if len(parts) == 2 and parts[1]:
                            signed = True
    except (zipfile.BadZipFile, OSError) as exc:
        print(f"error: failed to inspect APK '{apk_path}': {exc}", file=sys.stderr)
        return 1

    result = {
        "version": version,
        "file": apk_path,
        "has_manifest": has_manifest,
        "dex_count": dex_count,
        "abis": sorted(abis),
        "signed": signed,
        "signature_check": SIGNATURE_CHECK,
        "entries": entries,
        "uncompressed_size": uncompressed_size,
    }

    if json_mode:
        print(json.dumps(result))
    else:
        abi_display = ", ".join(result["abis"]) if result["abis"] else "none"
        print(f"KiraOS APK Inspector v{version}")
        print(f"File:              {result['file']}")
        print(f"AndroidManifest:   {'yes' if has_manifest else 'no'}")
        print(f"DEX files:         {dex_count}")
        print(f"Native ABIs:       {abi_display}")
        print(f"Signed (META-INF): {'yes' if signed else 'no'}")
        print(f"Signature check:   {SIGNATURE_CHECK} (structural META-INF/*.SF presence only)")
        print(f"Entries:           {entries}")
        print(f"Uncompressed size: {uncompressed_size} bytes ({format_size(uncompressed_size)})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
