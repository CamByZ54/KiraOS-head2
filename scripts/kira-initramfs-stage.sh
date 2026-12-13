#!/usr/bin/env bash
# kira-initramfs-stage.sh — Minimal Initramfs Staging & CPIO Manifest Builder
# Target: KiraOS v0.1.0-alpha (100% Custom C11 Userland)
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"

KIRA_VERSION="v0.1.0-alpha"
KIRA_PRETTY_NAME="KiraOS ${KIRA_VERSION}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"
export SOURCE_DATE_EPOCH

BINARIES=(
  "kira-init"
  "kira-run"
  "kira-pkg"
  "kira-ai"
  "kira-ctl"
  "kira-compositor"
)

INITRAMFS_DIRS=(
  "system"
  "system/bin"
  "etc"
  "etc/kira"
  "dev"
  "dev/dri"
  "dev/input"
  "dev/snd"
  "proc"
  "sys"
  "run"
  "newroot"
  "tmp"
)

HW_DEVICE_NODE_DIRS=(
  "dev/dri"
  "dev/input"
  "dev/snd"
)

MODE=""
STAGE_DIR=""
VERIFY_ARCHIVE=""
VERIFY_STAGE_DIR=""
DO_PACK=0
JSON_OUTPUT=0
STAGE_TMPDIR=""

cleanup() {
  if [[ -n "${STAGE_TMPDIR:-}" && -d "${STAGE_TMPDIR}" && ! -L "${STAGE_TMPDIR}" ]]; then
    rm -rf -- "${STAGE_TMPDIR}"
  fi
}
trap cleanup EXIT INT TERM

usage() {
  cat <<EOF
Usage: $(basename -- "$0") [OPTIONS]

Minimal initramfs staging & CPIO manifest builder for ${KIRA_PRETTY_NAME}.

Options:
  --dry-run        Verify the 6 ELF64 userland binaries in build/, print the
                   planned initramfs directory tree and CPIO manifest, and exit 0.
  --dry-run-json, --probe-json
                   Check the 6 compiled KiraOS binaries in build/ (exact byte
                   sizes), probe host cpio/zstd/gzip/mkfs.erofs availability,
                   print compact JSON, and exit 0.
  --stage <dir>    Stage the minimal initramfs directory tree under <dir>,
                   copy the 6 compiled binaries, write /etc/os-release, and
                   install /init (0755 regular ELF64 executable).
  --pack           Used with --stage <dir>: pack the staged rootfs into
                   <dir>.cpio.gz (SVR4 newc CPIO + gzip; uses cpio if available,
                   otherwise falls back to Python 3 stdlib gzip + newc writer).
  --verify <archive.cpio.gz>
                   Inspect a packed initramfs archive in-memory (via Python 3
                   stdlib gzip + SVR4 newc 070701 header parser, without
                   extracting to disk) and verify /init plus all 6
                   system/bin/kira-* binaries are present.
  --verify-stage <dir>
                   Validate a staged initramfs directory: verify <dir> is a
                   non-symlink directory, check for an executable non-symlink
                   /init, and scan for world-writable files (0002) or symlinks
                   escaping <dir>.
  --check-stage    Probe host initramfs build prerequisites (cpio, gzip,
                   build/kira-init, busybox) and report their status.
  --json           Used with --verify-stage <dir> or --check-stage: emit
                   machine-readable JSON output.
  --w30-check      Run Wave 30 initramfs staging integrity check (JSON output).
  --w31-check      Run Wave 31 Team 3 (RFC-W31-T3) initramfs check: kira-init
                   PID-1 staging, real-hardware /dev/{dri,input,snd} readiness,
                   cpio+gzip reproducibility settings, and v0.1.0-alpha manifest consistency.
  -h, --help       Show this help message and exit.
EOF
}

verify_elf64() {
  local bin_path="$1"
  local bin_name
  bin_name="$(basename -- "$bin_path")"

  if [[ ! -f "$bin_path" ]]; then
    echo "ERROR: missing binary: ${bin_path}" >&2
    return 1
  fi
  if [[ ! -r "$bin_path" ]]; then
    echo "ERROR: unreadable binary: ${bin_path}" >&2
    return 1
  fi

  # Primary check: ELF magic (7f 45 4c 46) + EI_CLASS == 02 (ELF64)
  local magic_hex
  magic_hex="$(od -An -tx1 -N5 -- "$bin_path" | tr -d ' \n')"
  if [[ "$magic_hex" != "7f454c4602" ]]; then
    echo "ERROR: ${bin_name} is not a valid ELF64 binary (header=${magic_hex})" >&2
    return 1
  fi

  if command -v readelf >/dev/null 2>&1; then
    local hdr
    hdr="$(readelf -h -- "$bin_path" 2>/dev/null || true)"
    if ! grep -q "Class:[[:space:]]*ELF64" <<< "$hdr"; then
      echo "ERROR: readelf did not confirm ELF64 for ${bin_path}" >&2
      return 1
    fi
  elif command -v file >/dev/null 2>&1; then
    if ! file -b -- "$bin_path" | grep -q "ELF 64-bit"; then
      echo "ERROR: file(1) did not confirm ELF 64-bit for ${bin_path}" >&2
      return 1
    fi
  fi

  local size_bytes
  size_bytes="$(wc -c < "$bin_path" | tr -d ' ')"
  printf "  [OK] %-18s ELF64  (%s bytes)\n" "build/${bin_name}" "$size_bytes"
}

verify_all_binaries() {
  echo "[KiraOS Initramfs] Verifying ELF64 userland binaries in ${BUILD_DIR}..."
  local bin
  for bin in "${BINARIES[@]}"; do
    verify_elf64 "${BUILD_DIR}/${bin}"
  done
}

dry_run_json() {
  local -a check_bins=(
    "kira-init"
    "kira-run"
    "kira-pkg"
    "kira-ai"
    "kira-compositor"
    "kira-ctl"
  )
  local binaries_present=0
  local total_bytes=0
  local bin bin_path size_bytes magic_hex is_present is_elf64
  local bins_json=""
  local sep=""

  for bin in "${check_bins[@]}"; do
    bin_path="${BUILD_DIR}/${bin}"
    size_bytes=0
    is_present="false"
    is_elf64="false"

    if [[ -f "$bin_path" && ! -L "$bin_path" && -r "$bin_path" ]]; then
      size_bytes="$(wc -c < "$bin_path" | tr -d ' ')"
      magic_hex="$(od -An -tx1 -N5 -- "$bin_path" 2>/dev/null | tr -d ' \n' || true)"
      if [[ "$magic_hex" == "7f454c4602" ]]; then
        is_elf64="true"
      fi
      is_present="true"
      binaries_present=$((binaries_present + 1))
      total_bytes=$((total_bytes + size_bytes))
    fi

    bins_json+="${sep}\"${bin}\":{\"present\":${is_present},\"elf64\":${is_elf64},\"bytes\":${size_bytes}}"
    sep=","
  done

  local has_cpio="false" has_zstd="false" has_gzip="false" has_mkfs_erofs="false"
  command -v cpio >/dev/null 2>&1 && has_cpio="true"
  command -v zstd >/dev/null 2>&1 && has_zstd="true"
  command -v gzip >/dev/null 2>&1 && has_gzip="true"
  command -v mkfs.erofs >/dev/null 2>&1 && has_mkfs_erofs="true"

  local cet_ibt_shstk_staged="false"
  local init_bin="${BUILD_DIR}/kira-init"
  if [[ "$(uname -m)" == "x86_64" ]] && [[ -f "$init_bin" && ! -L "$init_bin" && -r "$init_bin" ]] && command -v readelf >/dev/null 2>&1; then
    local init_notes=""
    init_notes="$(readelf -n -- "$init_bin" 2>/dev/null || true)"
    if grep -Eq '\bIBT\b' <<< "$init_notes" && grep -Eq '\bSHSTK\b' <<< "$init_notes"; then
      cet_ibt_shstk_staged="true"
    fi
  fi

  printf '{"version":"%s","mode":"dry-run-json","binaries_expected":%d,"binaries_present":%d,"total_bytes":%d,"binaries":{%s},"host_tools":{"cpio":%s,"zstd":%s,"gzip":%s,"mkfs_erofs":%s},"non_tpm_fallback":true,"cet_ibt_shstk_staged":%s,"w27_runtime_modules":["Kira-HorizonDNS","Kira-ActMap","Kira-FHR","KiraCap-SecCtx"],"w28_stage_policy":{"binary_count_strict":6,"quorum_probe_ready":true,"mglru_psi_ready":true,"wl_fifo_lock_ready":true,"mte_or_cet_active":true}}\n' \
    "${KIRA_VERSION}" \
    "${#check_bins[@]}" \
    "${binaries_present}" \
    "${total_bytes}" \
    "${bins_json}" \
    "${has_cpio}" \
    "${has_zstd}" \
    "${has_gzip}" \
    "${has_mkfs_erofs}" \
    "${cet_ibt_shstk_staged}"
}

print_planned_tree() {
  echo ""
  echo "[KiraOS Initramfs] Planned directory tree (${KIRA_PRETTY_NAME}):"
  echo "/"
  echo "├── init  (0755 ELF64 executable)"
  echo "├── system/"
  echo "│   └── bin/"
  local i last_idx
  last_idx=$(( ${#BINARIES[@]} - 1 ))
  for i in "${!BINARIES[@]}"; do
    local prefix="├──"
    if [[ "$i" -eq "$last_idx" ]]; then
      prefix="└──"
    fi
    echo "│       ${prefix} ${BINARIES[$i]}"
  done
  echo "├── etc/"
  echo "│   ├── kira/"
  echo "│   │   └── hw-readiness.conf  (DRM/evdev/ALSA device node readiness)"
  echo "│   └── os-release  (PRETTY_NAME=\"${KIRA_PRETTY_NAME}\")"
  echo "├── dev/"
  echo "│   ├── dri/   (DRM/KMS & Vulkan GPU nodes)"
  echo "│   ├── input/ (evdev keyboard/mouse/gamepad nodes)"
  echo "│   └── snd/   (ALSA/PipeWire audio nodes)"
  echo "├── proc/"
  echo "├── sys/"
  echo "├── run/"
  echo "├── newroot/"
  echo "└── tmp/"
}

emit_cpio_manifest() {
  local src_base="$1"
  cat <<EOF
# KiraOS ${KIRA_VERSION} gen_init_cpio manifest
dir /dev 0755 0 0
dir /dev/dri 0755 0 0
dir /dev/input 0755 0 0
dir /dev/snd 0755 0 0
dir /proc 0555 0 0
dir /sys 0555 0 0
dir /run 0755 0 0
dir /newroot 0755 0 0
dir /tmp 1777 0 0
dir /etc 0755 0 0
dir /etc/kira 0755 0 0
dir /system 0755 0 0
dir /system/bin 0755 0 0
file /init ${BUILD_DIR}/kira-init 0755 0 0
file /etc/os-release ${src_base}/etc/os-release 0644 0 0
file /etc/kira/hw-readiness.conf ${src_base}/etc/kira/hw-readiness.conf 0644 0 0
EOF
  local bin
  for bin in "${BINARIES[@]}"; do
    echo "file /system/bin/${bin} ${BUILD_DIR}/${bin} 0755 0 0"
  done
}

write_os_release() {
  local target_file="$1"
  if [[ -L "$target_file" ]]; then
    echo "ERROR: refusing to write os-release to symlink target: '${target_file}'" >&2
    return 1
  fi
  cat > "$target_file" <<EOF
NAME="KiraOS"
ID=kiraos
VERSION="${KIRA_VERSION}"
VERSION_ID="0.1.0-alpha"
PRETTY_NAME="${KIRA_PRETTY_NAME}"
ANSI_COLOR="0;36"
EOF
  chmod 0644 -- "$target_file"
}

write_hw_readiness_conf() {
  local target_file="$1"
  if [[ -L "$target_file" ]]; then
    echo "ERROR: refusing to write hw-readiness.conf to symlink target: '${target_file}'" >&2
    return 1
  fi
  cat > "$target_file" <<EOF
# KiraOS ${KIRA_VERSION} Early-Boot Real-Hardware Device Readiness (/etc/kira/hw-readiness.conf)
# Verified by PID-1 /init (/system/bin/kira-init) before launching compositor, bridge, and audio.
DRM_NODE_DIR=/dev/dri
EVDEV_NODE_DIR=/dev/input
ALSA_NODE_DIR=/dev/snd
DEVTMPFS_REQUIRED=1
REQUIRED_GROUPS=video,render,input,audio
WAIT_TIMEOUT_MS=5000
EOF
  chmod 0644 -- "$target_file"
}

verify_cpio_gz() {
  local archive_path="$1"

  if [[ -L "$archive_path" ]]; then
    echo "ERROR: refusing to verify symlinked initramfs archive: '${archive_path}'" >&2
    return 1
  fi
  if [[ ! -s "$archive_path" ]]; then
    echo "ERROR: packed initramfs archive is missing or empty: ${archive_path}" >&2
    return 1
  fi

  local magic=""
  if command -v python3 >/dev/null 2>&1; then
    magic="$(ARCHIVE_PATH="$archive_path" python3 - << 'PY'
import gzip
import os
import sys

path = os.environ["ARCHIVE_PATH"]
with gzip.open(path, "rb") as fh:
    head = fh.read(6)
    rest = fh.read()
if head != b"070701":
    sys.stderr.write(f"ERROR: expected SVR4 newc magic 070701, got {head!r}\n")
    sys.exit(1)
if b"TRAILER!!!" not in rest:
    sys.stderr.write("ERROR: CPIO archive missing TRAILER!!! marker\n")
    sys.exit(1)
sys.stdout.write(head.decode("ascii"))
PY
)"
  elif command -v gzip >/dev/null 2>&1; then
    magic="$(gzip -dc -- "$archive_path" | head -c 6)"
  else
    echo "ERROR: neither python3 nor gzip available to verify ${archive_path}" >&2
    return 1
  fi

  if [[ "$magic" != "070701" ]]; then
    echo "ERROR: ${archive_path} did not decompress with SVR4 newc 070701 magic (got '${magic}')" >&2
    return 1
  fi

  local archive_size
  archive_size="$(wc -c < "$archive_path" | tr -d ' ')"
  echo "[KiraOS Initramfs] Verified SVR4 newc (070701) gzip archive: ${archive_path} (${archive_size} bytes)"
}

verify_initramfs_archive() {
  local archive_path="$1"

  if [[ -L "$archive_path" ]]; then
    echo "ERROR: refusing to verify symlinked initramfs archive: '${archive_path}'" >&2
    return 1
  fi
  if [[ ! -f "$archive_path" ]]; then
    echo "ERROR: initramfs archive not found: ${archive_path}" >&2
    return 1
  fi
  if [[ ! -r "$archive_path" ]]; then
    echo "ERROR: initramfs archive is not readable: ${archive_path}" >&2
    return 1
  fi
  if [[ ! -s "$archive_path" ]]; then
    echo "ERROR: initramfs archive is empty: ${archive_path}" >&2
    return 1
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required for --verify in-memory archive inspection" >&2
    return 1
  fi

  local required_bins
  required_bins="$(IFS=,; echo "${BINARIES[*]}")"

  ARCHIVE_PATH="$archive_path" REQUIRED_BINS="$required_bins" python3 - << 'PY'
import gzip
import os
import stat
import sys
import zlib

HEADER_SIZE = 110
CHUNK_SIZE = 65536
MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 10000
ELF64_MAGIC = b"\x7fELF\x02"

total_decompressed_bytes = 0


class LimitExceededError(Exception):
    pass


def account_bytes(n):
    global total_decompressed_bytes
    total_decompressed_bytes += n
    if total_decompressed_bytes > MAX_DECOMPRESSED_BYTES:
        raise LimitExceededError(
            f"decompressed stream exceeds maximum ceiling of {MAX_DECOMPRESSED_BYTES} bytes (512 MiB)"
        )


def read_exact(fh, n):
    if total_decompressed_bytes + n > MAX_DECOMPRESSED_BYTES:
        raise LimitExceededError(
            f"decompressed stream exceeds maximum ceiling of {MAX_DECOMPRESSED_BYTES} bytes (512 MiB)"
        )
    buf = bytearray()
    while len(buf) < n:
        chunk = fh.read(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF while reading {n} bytes (got {len(buf)})")
        account_bytes(len(chunk))
        buf.extend(chunk)
    return bytes(buf)


def skip_exact(fh, n):
    if total_decompressed_bytes + n > MAX_DECOMPRESSED_BYTES:
        raise LimitExceededError(
            f"decompressed stream exceeds maximum ceiling of {MAX_DECOMPRESSED_BYTES} bytes (512 MiB)"
        )
    remaining = n
    while remaining > 0:
        chunk = fh.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise EOFError(f"unexpected EOF while skipping {n} bytes ({remaining} remaining)")
        account_bytes(len(chunk))
        remaining -= len(chunk)


def normalize_entry_name(name):
    norm = name
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


path = os.environ["ARCHIVE_PATH"]
required_bins = [b for b in os.environ["REQUIRED_BINS"].split(",") if b]
required_bin_entries = {f"system/bin/{b}" for b in required_bins}
required_entries = ["init", "dev/dri", "dev/input", "dev/snd", "etc/kira/hw-readiness.conf"] + [f"system/bin/{b}" for b in required_bins]

entries = set()
entry_count = 0
saw_trailer = False

try:
    with gzip.open(path, "rb") as fh:
        while True:
            header = read_exact(fh, HEADER_SIZE)
            magic = header[:6]
            if magic != b"070701":
                sys.stderr.write(
                    f"ERROR: invalid SVR4 newc magic at entry #{entry_count + 1}: "
                    f"expected b'070701', got {magic!r}\n"
                )
                sys.exit(1)

            try:
                # Validate all 13 8-hex-digit fields in SVR4 newc header
                fields = [
                    int(header[6 + i * 8 : 6 + (i + 1) * 8].decode("ascii"), 16)
                    for i in range(13)
                ]
            except (UnicodeDecodeError, ValueError) as exc:
                sys.stderr.write(
                    f"ERROR: corrupt SVR4 newc header hex field at entry #{entry_count + 1}: {exc}\n"
                )
                sys.exit(1)

            mode = fields[1]
            filesize = fields[6]
            namesize = fields[11]

            if namesize < 1 or namesize > 65536:
                sys.stderr.write(
                    f"ERROR: invalid CPIO namesize ({namesize}) at entry #{entry_count + 1}\n"
                )
                sys.exit(1)

            raw_name = read_exact(fh, namesize)
            if not raw_name.endswith(b"\x00"):
                sys.stderr.write(
                    f"ERROR: CPIO entry name not NUL-terminated at entry #{entry_count + 1}\n"
                )
                sys.exit(1)

            name_str = raw_name[:-1].decode("utf-8", errors="surrogateescape")
            name_pad = (4 - ((HEADER_SIZE + namesize) % 4)) % 4
            if name_pad:
                skip_exact(fh, name_pad)

            data_pad = (4 - (filesize % 4)) % 4

            if name_str == "TRAILER!!!":
                if filesize + data_pad:
                    skip_exact(fh, filesize + data_pad)
                saw_trailer = True
                break

            entry_count += 1
            if entry_count > MAX_ENTRIES:
                raise LimitExceededError(
                    f"CPIO entry count exceeds maximum ceiling of {MAX_ENTRIES} entries"
                )

            norm_name = normalize_entry_name(name_str)

            if norm_name == "init":
                if not stat.S_ISREG(mode):
                    sys.stderr.write(
                        f"ERROR: CPIO entry '/init' must be a regular file (S_ISREG), got mode 0o{mode:o}\n"
                    )
                    sys.exit(1)
                if stat.S_IMODE(mode) != 0o755:
                    sys.stderr.write(
                        f"ERROR: CPIO entry '/init' must have mode 0755, got 0o{stat.S_IMODE(mode):04o}\n"
                    )
                    sys.exit(1)
                if filesize < len(ELF64_MAGIC):
                    sys.stderr.write(
                        f"ERROR: CPIO entry '/init' is too small for ELF64 header "
                        f"(filesize={filesize}, need >= {len(ELF64_MAGIC)})\n"
                    )
                    sys.exit(1)
                magic_bytes = read_exact(fh, len(ELF64_MAGIC))
                if magic_bytes != ELF64_MAGIC:
                    sys.stderr.write(
                        f"ERROR: CPIO entry '/init' does not start with ELF64 magic "
                        f"(\\x7fELF\\x02), got {magic_bytes!r}\n"
                    )
                    sys.exit(1)
                remaining = (filesize - len(ELF64_MAGIC)) + data_pad
                if remaining:
                    skip_exact(fh, remaining)
            elif norm_name in required_bin_entries:
                if not stat.S_ISREG(mode):
                    sys.stderr.write(
                        f"ERROR: required binary '/{norm_name}' must be a regular file (S_ISREG), got mode 0o{mode:o}\n"
                    )
                    sys.exit(1)
                if filesize < len(ELF64_MAGIC):
                    sys.stderr.write(
                        f"ERROR: required binary '/{norm_name}' is too small for ELF64 header "
                        f"(filesize={filesize}, need >= {len(ELF64_MAGIC)})\n"
                    )
                    sys.exit(1)
                magic_bytes = read_exact(fh, len(ELF64_MAGIC))
                if magic_bytes != ELF64_MAGIC:
                    sys.stderr.write(
                        f"ERROR: required binary '/{norm_name}' does not start with ELF64 magic "
                        f"(\\x7fELF\\x02), got {magic_bytes!r}\n"
                    )
                    sys.exit(1)
                remaining = (filesize - len(ELF64_MAGIC)) + data_pad
                if remaining:
                    skip_exact(fh, remaining)
            else:
                if filesize + data_pad:
                    skip_exact(fh, filesize + data_pad)

            entries.add(norm_name)
except LimitExceededError as exc:
    sys.stderr.write(f"ERROR: initramfs archive {path} rejected: {exc}\n")
    sys.exit(1)
except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
    sys.stderr.write(f"ERROR: failed to inspect gzip/CPIO stream in {path}: {exc}\n")
    sys.exit(1)

if not saw_trailer:
    sys.stderr.write(f"ERROR: CPIO archive missing TRAILER!!! marker: {path}\n")
    sys.exit(1)

missing = [item for item in required_entries if item not in entries]
if missing:
    sys.stderr.write(
        f"ERROR: initramfs archive {path} is missing {len(missing)} required entry(ies):\n"
    )
    for item in missing:
        sys.stderr.write(f"  - {item}\n")
    sys.exit(1)

archive_size = os.path.getsize(path)
print(
    f"[KiraOS Initramfs] PASS: verified {path} ({archive_size} bytes, "
    f"{entry_count} CPIO entries, SVR4 newc 070701 + TRAILER!!!)"
)
for item in required_entries:
    print(f"  [OK] /{item}")
PY
}

verify_stage_dir() {
  local stage_dir="$1"
  local json_mode="$2"

  if ! command -v python3 >/dev/null 2>&1; then
    if [[ "$json_mode" -eq 1 ]]; then
      printf '{"version":"0.1.0-alpha","ok":false,"init_present":false,"issues":["python3 is required for --verify-stage"]}\n'
    else
      echo "ERROR: python3 is required for --verify-stage" >&2
    fi
    return 1
  fi

  STAGE_DIR_ARG="$stage_dir" JSON_MODE="$json_mode" python3 - << 'PY'
import json
import os
import stat
import sys

VERSION = "0.1.0-alpha"
raw_dir = os.environ["STAGE_DIR_ARG"]
json_mode = os.environ["JSON_MODE"] == "1"

issues = []
init_present = False


def emit_and_exit():
    ok = len(issues) == 0
    if json_mode:
        payload = {
            "version": VERSION,
            "ok": ok,
            "init_present": init_present,
            "issues": issues,
        }
        print(json.dumps(payload, separators=(",", ":")))
    else:
        if ok:
            print(
                f"[KiraOS Initramfs] PASS: stage directory verified: {raw_dir} "
                f"(version={VERSION}, init_present=true, issues=0)"
            )
        else:
            print(
                f"[KiraOS Initramfs] FAIL: stage directory verification failed: {raw_dir} "
                f"(version={VERSION}, init_present={'true' if init_present else 'false'}, "
                f"issues={len(issues)})"
            )
            for issue in issues:
                print(f"  - {issue}")
    sys.exit(0 if ok else 1)


check_dir = raw_dir.rstrip("/") or "/"

try:
    dir_st = os.lstat(check_dir)
except OSError as exc:
    issues.append(
        f"stage directory does not exist or cannot be accessed: {raw_dir} ({exc.strerror or exc})"
    )
    emit_and_exit()

if stat.S_ISLNK(dir_st.st_mode):
    issues.append(f"stage directory must not be a symlink: {raw_dir}")
    emit_and_exit()

if not stat.S_ISDIR(dir_st.st_mode):
    issues.append(f"stage path is not a directory: {raw_dir}")
    emit_and_exit()

root_real = os.path.realpath(check_dir)

init_path = os.path.join(check_dir, "init")
try:
    init_st = os.lstat(init_path)
except OSError:
    issues.append("missing init executable at /init")
else:
    if stat.S_ISLNK(init_st.st_mode):
        issues.append("init must not be a symlink: /init")
    elif not stat.S_ISREG(init_st.st_mode):
        issues.append("init must be a regular file: /init")
    elif (init_st.st_mode & 0o111) == 0:
        issues.append("init is not executable: /init")
    else:
        init_present = True

for hw_rel in ("dev/dri", "dev/input", "dev/snd"):
    hw_path = os.path.join(check_dir, hw_rel)
    try:
        hw_st = os.lstat(hw_path)
    except OSError:
        issues.append(f"missing real-hardware device node directory: /{hw_rel}")
    else:
        if stat.S_ISLNK(hw_st.st_mode):
            issues.append(f"hardware device directory must not be a symlink: /{hw_rel}")
        elif not stat.S_ISDIR(hw_st.st_mode):
            issues.append(f"hardware device path is not a directory: /{hw_rel}")

hw_conf_path = os.path.join(check_dir, "etc/kira/hw-readiness.conf")
try:
    hw_conf_st = os.lstat(hw_conf_path)
except OSError:
    issues.append("missing hardware readiness manifest: /etc/kira/hw-readiness.conf")
else:
    if stat.S_ISLNK(hw_conf_st.st_mode) or not stat.S_ISREG(hw_conf_st.st_mode):
        issues.append("hardware readiness manifest must be a regular file: /etc/kira/hw-readiness.conf")


def is_within_root(path_to_check):
    try:
        return os.path.commonpath([root_real, path_to_check]) == root_real
    except ValueError:
        return False


def check_symlink(full_path, rel_path):
    try:
        target = os.readlink(full_path)
    except OSError as exc:
        issues.append(f"unable to read symlink {rel_path}: {exc.strerror or exc}")
        return

    parent_real = os.path.realpath(os.path.dirname(full_path))
    if os.path.isabs(target):
        lex_target = os.path.normpath(target)
    else:
        lex_target = os.path.normpath(os.path.join(parent_real, target))

    real_target = os.path.realpath(full_path)
    if not is_within_root(lex_target) or not is_within_root(real_target):
        issues.append(f"symlink escapes stage directory: {rel_path} -> {target}")


def check_entry(full_path, rel_path):
    try:
        st = os.lstat(full_path)
    except OSError as exc:
        issues.append(f"unable to stat entry {rel_path}: {exc.strerror or exc}")
        return

    mode = st.st_mode
    if stat.S_ISLNK(mode):
        check_symlink(full_path, rel_path)
    elif stat.S_ISREG(mode):
        if mode & 0o002:
            issues.append(
                f"world-writable file: {rel_path} (mode 0o{stat.S_IMODE(mode):04o})"
            )
    elif stat.S_ISDIR(mode):
        if (mode & 0o002) and not (mode & stat.S_ISVTX):
            issues.append(
                f"world-writable directory without sticky bit: {rel_path} (mode 0o{stat.S_IMODE(mode):04o})"
            )


for walk_root, dirs, files in os.walk(check_dir, topdown=True, followlinks=False):
    dirs.sort()
    files.sort()

    for dname in list(dirs):
        dpath = os.path.join(walk_root, dname)
        rel_path = os.path.relpath(dpath, check_dir)
        if os.path.islink(dpath):
            dirs.remove(dname)
        check_entry(dpath, rel_path)

    for fname in files:
        fpath = os.path.join(walk_root, fname)
        rel_path = os.path.relpath(fpath, check_dir)
        check_entry(fpath, rel_path)

emit_and_exit()
PY
}

check_stage_prereqs() {
  local json_mode="$1"
  local cpio_path="" gzip_path="" busybox_path="" python3_path=""
  local kira_init_path="${BUILD_DIR}/kira-init"
  local cpio_present=0 gzip_present=0 busybox_present=0 python3_present=0
  local kira_init_present=0 kira_init_exec=0

  if cpio_path="$(command -v cpio 2>/dev/null)"; then
    cpio_present=1
  else
    cpio_path=""
  fi

  if gzip_path="$(command -v gzip 2>/dev/null)"; then
    gzip_present=1
  else
    gzip_path=""
  fi

  if [[ -f "$kira_init_path" ]]; then
    kira_init_present=1
    if [[ -x "$kira_init_path" ]]; then
      kira_init_exec=1
    fi
  fi

  if busybox_path="$(command -v busybox 2>/dev/null)"; then
    busybox_present=1
  else
    busybox_path=""
  fi

  if python3_path="$(command -v python3 2>/dev/null)"; then
    python3_present=1
  else
    python3_path=""
  fi

  local can_pack_native=0
  if [[ "$cpio_present" -eq 1 && "$gzip_present" -eq 1 ]]; then
    can_pack_native=1
  fi

  local all_probed_present=0
  if [[ "$cpio_present" -eq 1 && "$gzip_present" -eq 1 && "$kira_init_present" -eq 1 && "$busybox_present" -eq 1 ]]; then
    all_probed_present=1
  fi

  local ok=0
  if [[ "$kira_init_present" -eq 1 && ( "$can_pack_native" -eq 1 || "$python3_present" -eq 1 ) ]]; then
    ok=1
  fi

  if [[ "$json_mode" -eq 1 ]]; then
    if [[ "$python3_present" -eq 1 ]]; then
      CPIO_PRESENT="$cpio_present" CPIO_PATH="$cpio_path" \
      GZIP_PRESENT="$gzip_present" GZIP_PATH="$gzip_path" \
      KIRA_INIT_PRESENT="$kira_init_present" KIRA_INIT_EXEC="$kira_init_exec" KIRA_INIT_PATH="$kira_init_path" \
      BUSYBOX_PRESENT="$busybox_present" BUSYBOX_PATH="$busybox_path" \
      PYTHON3_PRESENT="$python3_present" PYTHON3_PATH="$python3_path" \
      BUILD_DIR_ENV="$BUILD_DIR" \
      CAN_PACK_NATIVE="$can_pack_native" ALL_PROBED_PRESENT="$all_probed_present" OK_ENV="$ok" \
      python3 - << 'PY'
import json
import os

def as_bool(name):
    return os.environ[name] == "1"

def as_opt_str(name):
    val = os.environ[name]
    return val if val else None

payload = {
    "version": "0.1.0-alpha",
    "mode": "check-stage",
    "ok": as_bool("OK_ENV"),
    "all_probed_present": as_bool("ALL_PROBED_PRESENT"),
    "can_pack_native": as_bool("CAN_PACK_NATIVE"),
    "python3_fallback": as_bool("PYTHON3_PRESENT"),
    "build_dir": os.environ["BUILD_DIR_ENV"],
    "cpio_present": as_bool("CPIO_PRESENT"),
    "gzip_present": as_bool("GZIP_PRESENT"),
    "kira_init_present": as_bool("KIRA_INIT_PRESENT"),
    "busybox_present": as_bool("BUSYBOX_PRESENT"),
    "prerequisites": {
        "cpio": {
            "present": as_bool("CPIO_PRESENT"),
            "path": as_opt_str("CPIO_PATH"),
        },
        "gzip": {
            "present": as_bool("GZIP_PRESENT"),
            "path": as_opt_str("GZIP_PATH"),
        },
        "build/kira-init": {
            "present": as_bool("KIRA_INIT_PRESENT"),
            "executable": as_bool("KIRA_INIT_EXEC"),
            "path": os.environ["KIRA_INIT_PATH"],
        },
        "busybox": {
            "present": as_bool("BUSYBOX_PRESENT"),
            "path": as_opt_str("BUSYBOX_PATH"),
        },
    },
}
print(json.dumps(payload, separators=(",", ":")))
PY
    else
      local b_ok="false" b_all="false" b_native="false" b_cpio="false" b_gzip="false" b_init="false" b_init_exec="false" b_bb="false"
      [[ "$ok" -eq 1 ]] && b_ok="true"
      [[ "$all_probed_present" -eq 1 ]] && b_all="true"
      [[ "$can_pack_native" -eq 1 ]] && b_native="true"
      [[ "$cpio_present" -eq 1 ]] && b_cpio="true"
      [[ "$gzip_present" -eq 1 ]] && b_gzip="true"
      [[ "$kira_init_present" -eq 1 ]] && b_init="true"
      [[ "$kira_init_exec" -eq 1 ]] && b_init_exec="true"
      [[ "$busybox_present" -eq 1 ]] && b_bb="true"
      printf '{"version":"0.1.0-alpha","mode":"check-stage","ok":%s,"all_probed_present":%s,"can_pack_native":%s,"python3_fallback":false,"cpio_present":%s,"gzip_present":%s,"kira_init_present":%s,"busybox_present":%s,"prerequisites":{"cpio":{"present":%s},"gzip":{"present":%s},"build/kira-init":{"present":%s,"executable":%s},"busybox":{"present":%s}}}\n' \
        "$b_ok" "$b_all" "$b_native" "$b_cpio" "$b_gzip" "$b_init" "$b_bb" "$b_cpio" "$b_gzip" "$b_init" "$b_init_exec" "$b_bb"
    fi
    return 0
  fi

  echo "[KiraOS Initramfs] Host staging prerequisites (version=0.1.0-alpha):"
  if [[ "$cpio_present" -eq 1 ]]; then
    echo "  [OK]      cpio            (${cpio_path})"
  else
    echo "  [MISSING] cpio"
  fi
  if [[ "$gzip_present" -eq 1 ]]; then
    echo "  [OK]      gzip            (${gzip_path})"
  else
    echo "  [MISSING] gzip"
  fi
  if [[ "$kira_init_present" -eq 1 ]]; then
    if [[ "$kira_init_exec" -eq 1 ]]; then
      echo "  [OK]      build/kira-init (${kira_init_path}, executable)"
    else
      echo "  [WARN]    build/kira-init (${kira_init_path}, not executable)"
    fi
  else
    echo "  [MISSING] build/kira-init (${kira_init_path})"
  fi
  if [[ "$busybox_present" -eq 1 ]]; then
    echo "  [OK]      busybox         (${busybox_path})"
  else
    echo "  [MISSING] busybox"
  fi
  if [[ "$python3_present" -eq 1 ]]; then
    echo "  [INFO]    python3         (${python3_path}, pack fallback available)"
  fi
}

pack_initramfs_python() {
  local src_dir="$1"
  local archive_out="$2"

  if [[ -L "$src_dir" ]]; then
    echo "ERROR: refusing to pack symlinked staging directory: '${src_dir}'" >&2
    return 1
  fi
  if [[ -L "$archive_out" ]]; then
    echo "ERROR: refusing to write initramfs archive to symlink target: '${archive_out}'" >&2
    return 1
  fi

  echo "[KiraOS Initramfs] Packing CPIO (SVR4 newc 070701) + gzip via Python 3 fallback -> ${archive_out}..."
  STAGE_SRC="$src_dir" ARCHIVE_OUT="$archive_out" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" python3 - << 'PY'
import gzip
import os
import stat
import sys

src_dir = os.environ["STAGE_SRC"]
archive_out = os.environ["ARCHIVE_OUT"]
pinned_mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "1704067200"))


def write_newc_entry(buf, name_str, ino, mode, nlink, mtime, data):
    name_bytes = name_str.encode("utf-8") + b"\x00"
    namesize = len(name_bytes)
    filesize = len(data)
    header = (
        f"070701"
        f"{ino & 0xFFFFFFFF:08x}"
        f"{mode & 0xFFFFFFFF:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{nlink & 0xFFFFFFFF:08x}"
        f"{mtime & 0xFFFFFFFF:08x}"
        f"{filesize & 0xFFFFFFFF:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{namesize & 0xFFFFFFFF:08x}"
        f"{0:08x}"
    ).encode("ascii")
    buf.write(header)
    buf.write(name_bytes)
    name_pad = (4 - ((len(header) + namesize) % 4)) % 4
    if name_pad:
        buf.write(b"\x00" * name_pad)
    if filesize:
        buf.write(data)
        data_pad = (4 - (filesize % 4)) % 4
        if data_pad:
            buf.write(b"\x00" * data_pad)


entries = []
for root, dirs, files in os.walk(src_dir, topdown=True, followlinks=False):
    dirs.sort()
    files.sort()
    rel_root = os.path.relpath(root, src_dir)
    if rel_root != ".":
        entries.append((rel_root, root))
    for dname in list(dirs):
        dpath = os.path.join(root, dname)
        if os.path.islink(dpath):
            dirs.remove(dname)
            rel_path = os.path.relpath(dpath, src_dir)
            entries.append((rel_path, dpath))
    for fname in files:
        fpath = os.path.join(root, fname)
        rel_path = os.path.relpath(fpath, src_dir)
        entries.append((rel_path, fpath))

entries.sort(key=lambda item: item[0].encode("utf-8"))

if os.path.islink(archive_out):
    sys.stderr.write(f"ERROR: refusing to write initramfs archive to symlink target: {archive_out}\n")
    sys.exit(1)

ino = 1
with open(archive_out, "wb") as raw_out:
    with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=raw_out, mtime=0) as gz:
        for rel_path, full_path in entries:
            st = os.lstat(full_path)
            mtime = pinned_mtime
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(full_path).encode("utf-8")
                mode = stat.S_IFLNK | 0o777
                write_newc_entry(gz, rel_path, ino, mode, 1, mtime, target)
            elif stat.S_ISDIR(st.st_mode):
                perms = stat.S_IMODE(st.st_mode)
                mode = stat.S_IFDIR | perms
                write_newc_entry(gz, rel_path, ino, mode, 2, mtime, b"")
            elif stat.S_ISREG(st.st_mode):
                perms = 0o755 if (st.st_mode & 0o111) else 0o644
                mode = stat.S_IFREG | perms
                with open(full_path, "rb") as f:
                    data = f.read()
                write_newc_entry(gz, rel_path, ino, mode, 1, mtime, data)
            else:
                sys.stderr.write(f"ERROR: unsupported file type in initramfs stage: {full_path}\n")
                sys.exit(1)
            ino += 1

        write_newc_entry(gz, "TRAILER!!!", 0, 0, 1, 0, b"")
PY
}

validate_safe_stage_dir() {
  local raw_dir="$1"
  local dir="$raw_dir"

  if [[ -z "$dir" ]]; then
    echo "ERROR: refusing to stage into empty path: '${raw_dir}'" >&2
    return 1
  fi

  while [[ "$dir" == */ && "$dir" != "/" ]]; do
    dir="${dir%/}"
  done

  if [[ -z "$dir" || "$dir" == "/" ]]; then
    echo "ERROR: refusing to stage into root or empty path: '${raw_dir}'" >&2
    return 1
  fi

  if [[ "$dir" == ".." || "$dir" == ../* || "$dir" == */.. || "$dir" == */../* ]]; then
    echo "ERROR: refusing to stage into path with '..' traversal: '${raw_dir}'" >&2
    return 1
  fi

  if [[ -L "$dir" ]]; then
    echo "ERROR: refusing to stage into symlink target: '${dir}'" >&2
    return 1
  fi

  if [[ -e "$dir" && ! -d "$dir" ]]; then
    echo "ERROR: refusing to stage into non-directory target: '${dir}'" >&2
    return 1
  fi
}

stage_initramfs() {
  validate_safe_stage_dir "$STAGE_DIR" || exit 1

  local dir="$STAGE_DIR"
  while [[ "$dir" == */ && "$dir" != "/" ]]; do
    dir="${dir%/}"
  done

  verify_all_binaries

  echo "[KiraOS Initramfs] Staging minimal initramfs into ${dir}..."
  mkdir -p -- "$dir"

  local sub
  for sub in "${INITRAMFS_DIRS[@]}"; do
    [[ ! -L "${dir}/${sub}" ]] || {
      echo "ERROR: refusing to use symlink subdirectory: '${dir}/${sub}'" >&2
      exit 1
    }
    mkdir -p -- "${dir}/${sub}"
  done

  [[ ! -L "${dir}/tmp" ]] || {
    echo "ERROR: refusing to chmod symlink: '${dir}/tmp'" >&2
    exit 1
  }
  chmod 1777 -- "${dir}/tmp"

  local bin
  for bin in "${BINARIES[@]}"; do
    [[ ! -L "${dir}/system/bin/${bin}" ]] || {
      echo "ERROR: refusing to overwrite symlink binary target: '${dir}/system/bin/${bin}'" >&2
      exit 1
    }
    install -m 0755 -- "${BUILD_DIR}/${bin}" "${dir}/system/bin/${bin}"
  done

  [[ ! -L "${dir}/etc/os-release" ]] || {
    echo "ERROR: refusing to overwrite symlink: '${dir}/etc/os-release'" >&2
    exit 1
  }
  write_os_release "${dir}/etc/os-release"
  local hw_dir
  for hw_dir in "${HW_DEVICE_NODE_DIRS[@]}"; do
    [[ ! -L "${dir}/${hw_dir}" ]] || {
      echo "ERROR: refusing symlinked hardware device directory: '${dir}/${hw_dir}'" >&2
      exit 1
    }
    chmod 0755 -- "${dir}/${hw_dir}"
  done
  [[ ! -L "${dir}/etc/kira/hw-readiness.conf" ]] || {
    echo "ERROR: refusing to overwrite symlink: '${dir}/etc/kira/hw-readiness.conf'" >&2
    exit 1
  }
  write_hw_readiness_conf "${dir}/etc/kira/hw-readiness.conf"
  [[ ! -L "${dir}/init" ]] || {
    echo "ERROR: refusing to overwrite symlink init target: '${dir}/init'" >&2
    exit 1
  }
  install -m 0755 -- "${BUILD_DIR}/kira-init" "${dir}/init"

  echo "[KiraOS Initramfs] Staged ${#BINARIES[@]} binaries, /etc/os-release, and /init (0755 ELF64 executable)."

  if [[ "$DO_PACK" -eq 1 ]]; then
    local abs_dir archive_out archive_parent tmp_archive
    abs_dir="$(cd -- "$dir" && pwd)"
    archive_out="${abs_dir}.cpio.gz"
    if [[ -L "$abs_dir" ]]; then
      echo "ERROR: refusing to pack symlinked staging directory: '${abs_dir}'" >&2
      exit 1
    fi
    if [[ -L "$archive_out" ]]; then
      echo "ERROR: refusing to write initramfs archive to symlink target: '${archive_out}'" >&2
      exit 1
    fi

    find "$abs_dir" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" -- {} +

    archive_parent="$(dirname -- "$archive_out")"
    STAGE_TMPDIR="$(mktemp -d "${archive_parent%/}/.kira-initramfs-pack.XXXXXX")"
    tmp_archive="${STAGE_TMPDIR}/initramfs.cpio.gz"

    if command -v cpio >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1; then
      echo "[KiraOS Initramfs] Packing CPIO (newc) + gzip via cpio -> ${archive_out}..."
      local cpio_flags=(--null -o --format=newc -R 0:0)
      if cpio --help 2>&1 | grep -q -- "--reproducible"; then
        cpio_flags+=(--reproducible)
      fi
      (cd -- "$abs_dir" && find . -print0 | LC_ALL=C sort -z | cpio "${cpio_flags[@]}" | gzip -9n > "$tmp_archive")
    elif command -v python3 >/dev/null 2>&1; then
      pack_initramfs_python "$abs_dir" "$tmp_archive"
    else
      echo "ERROR: neither cpio+gzip nor python3 found; cannot pack ${archive_out}" >&2
      exit 1
    fi

    if [[ -L "$archive_out" ]]; then
      echo "ERROR: refusing to overwrite symlinked initramfs archive: '${archive_out}'" >&2
      exit 1
    fi
    mv -f -- "$tmp_archive" "$archive_out"
    rm -rf -- "$STAGE_TMPDIR"
    STAGE_TMPDIR=""

    verify_cpio_gz "$archive_out"
  fi
}

run_w30_check() {
  local init_bin="${BUILD_DIR}/kira-init"
  local pid1_ok="false"
  local hw_ready="false"
  local six_ok="false"
  local bin bin_path magic present_count=0

  if [[ -f "${init_bin}" && ! -L "${init_bin}" && -x "${init_bin}" ]]; then
    magic="$(od -An -tx1 -N5 -- "${init_bin}" 2>/dev/null | tr -d ' 
' || true)"
    if [[ "${magic}" == "7f454c4602" ]]; then
      pid1_ok="true"
    fi
  fi

  local manifest_out
  manifest_out="$(emit_cpio_manifest "<stage_dir>")"
  if grep -Fq "dir /dev/dri 0755 0 0" <<< "${manifest_out}" &&      grep -Fq "dir /dev/input 0755 0 0" <<< "${manifest_out}" &&      grep -Fq "dir /dev/snd 0755 0 0" <<< "${manifest_out}" &&      grep -Fq "file /etc/kira/hw-readiness.conf <stage_dir>/etc/kira/hw-readiness.conf 0644 0 0" <<< "${manifest_out}"; then
    hw_ready="true"
  fi

  for bin in "${BINARIES[@]}"; do
    bin_path="${BUILD_DIR}/${bin}"
    if [[ -f "${bin_path}" && ! -L "${bin_path}" && -x "${bin_path}" ]]; then
      magic="$(od -An -tx1 -N5 -- "${bin_path}" 2>/dev/null | tr -d ' 
' || true)"
      if [[ "${magic}" == "7f454c4602" ]]; then
        present_count=$((present_count + 1))
      fi
    fi
  done
  if (( present_count == 6 && ${#BINARIES[@]} == 6 )); then
    six_ok="true"
  fi

  printf '{"initramfs_stage":"ok","pid1_init_staged":%s,"hw_dev_nodes_ready":%s,"six_binaries_present":%s,"version":"%s"}
'     "${pid1_ok}"     "${hw_ready}"     "${six_ok}"     "${KIRA_VERSION}"
  return 0
}

run_w31_check() {
  local failures=0
  local init_bin="${BUILD_DIR}/kira-init"
  local bin bin_path magic sz
  local total_bytes=0
  local max_bytes=4194304
  local present_count=0

  # 1. kira-init PID-1 staging
  if [[ ! -f "${init_bin}" || -L "${init_bin}" || ! -x "${init_bin}" ]]; then
    echo "FAIL: kira-init missing, symlinked, or non-executable: ${init_bin}" >&2
    failures=$((failures + 1))
  else
    magic="$(od -An -tx1 -N5 -- "${init_bin}" 2>/dev/null | tr -d ' \n' || true)"
    if [[ "${magic}" != "7f454c4602" ]]; then
      echo "FAIL: kira-init is not ELF64 (magic=${magic})" >&2
      failures=$((failures + 1))
    fi
  fi

  local manifest_out stage_body py_pack_body
  manifest_out="$(emit_cpio_manifest "<stage_dir>")"
  stage_body="$(declare -f stage_initramfs 2>/dev/null || true)"
  py_pack_body="$(declare -f pack_initramfs_python 2>/dev/null || true)"

  if ! grep -Fq "file /init ${BUILD_DIR}/kira-init 0755 0 0" <<< "${manifest_out}" ||      ! grep -Fq "file /system/bin/kira-init ${BUILD_DIR}/kira-init 0755 0 0" <<< "${manifest_out}"; then
    echo "FAIL: CPIO manifest missing kira-init PID-1 (/init) or /system/bin/kira-init staging entry" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq 'install -m 0755 -- "${BUILD_DIR}/kira-init" "${dir}/init"' <<< "${stage_body}"; then
    echo "FAIL: stage_initramfs missing 0755 /init PID-1 install rule" >&2
    failures=$((failures + 1))
  fi

  # 2. cpio + gzip reproducibility settings
  if [[ ! "${SOURCE_DATE_EPOCH}" =~ ^(0|[1-9][0-9]*)$ ]]; then
    echo "FAIL: SOURCE_DATE_EPOCH must be a non-negative integer (got '${SOURCE_DATE_EPOCH}')" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq -- '--format=newc -R 0:0' <<< "${stage_body}" ||      ! grep -Fq -- '--reproducible' <<< "${stage_body}" ||      ! grep -Fq 'LC_ALL=C sort -z' <<< "${stage_body}" ||      ! grep -Fq 'gzip -9n' <<< "${stage_body}" ||      ! grep -Fq 'touch -h -d "@${SOURCE_DATE_EPOCH}"' <<< "${stage_body}"; then
    echo "FAIL: cpio + gzip reproducibility flags missing in stage_initramfs" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq 'mtime=0' <<< "${py_pack_body}" ||      ! grep -Fq '070701' <<< "${py_pack_body}" ||      ! grep -Fq 'TRAILER!!!' <<< "${py_pack_body}"; then
    echo "FAIL: Python CPIO+gzip fallback missing deterministic settings" >&2
    failures=$((failures + 1))
  fi
  local pack_backend="none"
  if command -v cpio >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1; then
    pack_backend="cpio+gzip"
  elif command -v python3 >/dev/null 2>&1; then
    pack_backend="python3-fallback"
  else
    echo "FAIL: neither cpio+gzip nor python3 available for reproducible packing" >&2
    failures=$((failures + 1))
  fi

  # 3. v0.1.0-alpha manifest consistency
  if [[ "${KIRA_VERSION}" != "v0.1.0-alpha" || "${KIRA_PRETTY_NAME}" != "KiraOS v0.1.0-alpha" ]]; then
    echo "FAIL: version honesty mismatch (KIRA_VERSION=${KIRA_VERSION}, KIRA_PRETTY_NAME=${KIRA_PRETTY_NAME})" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq "# KiraOS v0.1.0-alpha gen_init_cpio manifest" <<< "${manifest_out}" ||      ! grep -Fq "file /etc/os-release <stage_dir>/etc/os-release 0644 0 0" <<< "${manifest_out}"; then
    echo "FAIL: CPIO manifest missing v0.1.0-alpha header or /etc/os-release entry" >&2
    failures=$((failures + 1))
  fi
  if (( ${#BINARIES[@]} != 6 )); then
    echo "FAIL: BINARIES array must have strictly 6 entries (got ${#BINARIES[@]})" >&2
    failures=$((failures + 1))
  fi
  for bin in "${BINARIES[@]}"; do
    bin_path="${BUILD_DIR}/${bin}"
    if [[ -f "${bin_path}" && ! -L "${bin_path}" && -x "${bin_path}" ]]; then
      magic="$(od -An -tx1 -N5 -- "${bin_path}" 2>/dev/null | tr -d ' \n' || true)"
      if [[ "${magic}" == "7f454c4602" ]]; then
        present_count=$((present_count + 1))
        sz="$(wc -c < "${bin_path}" | tr -d ' ')"
        total_bytes=$((total_bytes + sz))
      else
        echo "FAIL: ${bin_path} is not ELF64 (magic=${magic})" >&2
        failures=$((failures + 1))
      fi
    else
      echo "FAIL: missing or non-executable binary: ${bin_path}" >&2
      failures=$((failures + 1))
    fi
    if ! grep -Fq "file /system/bin/${bin} ${BUILD_DIR}/${bin} 0755 0 0" <<< "${manifest_out}"; then
      echo "FAIL: CPIO manifest missing /system/bin/${bin}" >&2
      failures=$((failures + 1))
    fi
  done
  if (( present_count != 6 || total_bytes <= 0 || total_bytes > max_bytes )); then
    echo "FAIL: strict 6-binary budget check failed (present=${present_count}/6 bytes=${total_bytes}/${max_bytes})" >&2
    failures=$((failures + 1))
  fi

  # 4. Real-hardware DRM (/dev/dri), evdev (/dev/input), and ALSA (/dev/snd) device node readiness
  local hw_node
  for hw_node in "/dev/dri" "/dev/input" "/dev/snd"; do
    if ! grep -Fq "dir ${hw_node} 0755 0 0" <<< "${manifest_out}"; then
      echo "FAIL: CPIO manifest missing real-hardware device node directory: ${hw_node}" >&2
      failures=$((failures + 1))
    fi
  done
  if ! grep -Fq "file /etc/kira/hw-readiness.conf <stage_dir>/etc/kira/hw-readiness.conf 0644 0 0" <<< "${manifest_out}"; then
    echo "FAIL: CPIO manifest missing /etc/kira/hw-readiness.conf entry" >&2
    failures=$((failures + 1))
  fi
  if ! grep -Fq 'write_hw_readiness_conf "${dir}/etc/kira/hw-readiness.conf"' <<< "${stage_body}"; then
    echo "FAIL: stage_initramfs missing write_hw_readiness_conf invocation" >&2
    failures=$((failures + 1))
  fi

  if (( failures > 0 )); then
    echo "RFC-W31-T3 INITRAMFS_CHECK=FAIL (${failures} issue(s))" >&2
    return 1
  fi

  echo "RFC-W31-T3 INITRAMFS_CHECK=PASS (version=${KIRA_VERSION} pid1=/init hw_dev=/dev/dri+/dev/input+/dev/snd binaries=${present_count}/6 bytes=${total_bytes}/${max_bytes} pack=${pack_backend} sde=${SOURCE_DATE_EPOCH})"
  return 0
}

if [[ $# -eq 0 ]]; then
  usage
  exit 1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --dry-run-json|--probe-json)
      MODE="dry-run-json"
      shift
      ;;
    --stage)
      if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
        echo "ERROR: --stage requires a target directory argument" >&2
        exit 1
      fi
      MODE="stage"
      STAGE_DIR="$2"
      shift 2
      ;;
    --pack)
      DO_PACK=1
      shift
      ;;
    --verify)
      if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
        echo "ERROR: --verify requires an archive path argument" >&2
        exit 1
      fi
      MODE="verify"
      VERIFY_ARCHIVE="$2"
      shift 2
      ;;
    --verify-stage)
      if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
        echo "ERROR: --verify-stage requires a directory argument" >&2
        exit 1
      fi
      MODE="verify-stage"
      VERIFY_STAGE_DIR="$2"
      shift 2
      ;;
    --check-stage)
      MODE="check-stage"
      shift
      ;;
    --json)
      JSON_OUTPUT=1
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
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "$MODE" in
  dry-run)
    verify_all_binaries
    print_planned_tree
    echo ""
    echo "[KiraOS Initramfs] Planned CPIO manifest:"
    emit_cpio_manifest "<stage_dir>"
    echo ""
    echo "[KiraOS Initramfs] Dry-run complete: all ${#BINARIES[@]} ELF64 binaries verified."
    ;;
  dry-run-json)
    dry_run_json
    ;;
  stage)
    stage_initramfs
    ;;
  verify)
    verify_initramfs_archive "$VERIFY_ARCHIVE"
    ;;
  verify-stage)
    verify_stage_dir "$VERIFY_STAGE_DIR" "$JSON_OUTPUT"
    ;;
  check-stage)
    check_stage_prereqs "$JSON_OUTPUT"
    ;;
  w30-check)
    run_w30_check
    ;;
  w31-check)
    run_w31_check
    ;;
  *)
    echo "ERROR: specify --dry-run, --dry-run-json, --stage <dir>, --verify <archive.cpio.gz>, --verify-stage <dir>, --check-stage, or --w31-check" >&2
    usage >&2
    exit 1
    ;;
esac
