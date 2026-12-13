#!/usr/bin/env bash
set -euo pipefail
umask 022

readonly KIRAOS_VERSION="0.1.0-alpha"
readonly MAX_CACHE_BYTES=2147483648 # 2 GiB maximum shader cache cap

if [[ -n "${XDG_CACHE_HOME:-}" ]]; then
  CACHE_ROOT="${XDG_CACHE_HOME}/kiraos/shaders"
elif [[ -n "${HOME:-}" ]]; then
  CACHE_ROOT="${HOME}/.cache/kiraos/shaders"
else
  CACHE_ROOT=""
fi

usage() {
  cat <<'EOF'
KiraOS Shader Cache Manager (v0.1.0-alpha)
Manages per-game VKD3D-Proton, DXVK, and Mesa shader caches (2 GiB cap).

Usage:
  kira-shader-cache.sh init <game_slug>
  kira-shader-cache.sh stats [--json]
  kira-shader-cache.sh --status [--json]
  kira-shader-cache.sh clean <game_slug>
EOF
}

validate_cache_root() {
  while [[ "${CACHE_ROOT}" == */ && "${CACHE_ROOT}" != "/" ]]; do
    CACHE_ROOT="${CACHE_ROOT%/}"
  done

  if [[ -z "${CACHE_ROOT}" || "${CACHE_ROOT}" != /* || "${CACHE_ROOT}" == "/" || "${CACHE_ROOT}" =~ (^|/)\.\.(/|$) ]]; then
    echo "Error: invalid CACHE_ROOT '${CACHE_ROOT}'. Must be an absolute path containing no '..' segments." >&2
    exit 2
  fi
  local cache_parent="${CACHE_ROOT%/*}"
  if [[ -L "${CACHE_ROOT}" || ( -n "${cache_parent}" && -L "${cache_parent}" ) ]]; then
    echo "Error: refusing to use symlinked CACHE_ROOT '${CACHE_ROOT}'." >&2
    exit 2
  fi
  if [[ -e "${CACHE_ROOT}" && ! -d "${CACHE_ROOT}" ]]; then
    echo "Error: CACHE_ROOT '${CACHE_ROOT}' exists and is not a directory." >&2
    exit 2
  fi
}

json_escape() {
  local s="${1:-}"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json, sys; sys.stdout.write(json.dumps(sys.argv[1])[1:-1])' "${s}"
    return
  fi
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\b'/\\b}"
  s="${s//$'\f'/\\f}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  s="$(printf '%s' "${s}" | LC_ALL=C tr -d '\000-\037')"
  printf '%s' "${s}"
}

validate_slug() {
  local slug="${1:-}"
  if [[ -z "${slug}" || "${slug}" == -* || "${slug}" == "." || "${slug}" == ".." || "${slug}" == *".."* || "${slug}" == *"/"* || "${slug}" == *"\\"* || ! "${slug}" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "Error: invalid game_slug '${slug}'. Must match ^[a-zA-Z0-9._-]+$, cannot start with '-', and cannot be empty or contain '..', '/', or '\\'." >&2
    exit 2
  fi
}

compute_cache_bytes() {
  local bytes="0"
  if [[ -d "${CACHE_ROOT}" && ! -L "${CACHE_ROOT}" ]]; then
    if bytes="$(du -sb -- "${CACHE_ROOT}" 2>/dev/null | awk '{print $1}')" && [[ "${bytes}" =~ ^[0-9]+$ ]]; then
      :
    else
      bytes="$(find -P "${CACHE_ROOT}" -type f -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}' || echo "0")"
    fi
  fi
  if [[ ! "${bytes}" =~ ^[0-9]+$ ]]; then
    bytes="0"
  fi
  printf '%s' "${bytes}"
}

enforce_cache_cap() {
  local current_bytes="0"
  current_bytes="$(compute_cache_bytes)"
  if (( current_bytes >= MAX_CACHE_BYTES )); then
    echo "Error: shader cache cap exceeded (${current_bytes} >= ${MAX_CACHE_BYTES} bytes / 2 GiB) at '${CACHE_ROOT}'. Clean unused caches before initializing." >&2
    exit 1
  fi
}

cmd_init() {
  if [[ $# -ne 1 ]]; then
    echo "Error: init requires exactly one <game_slug> argument." >&2
    exit 2
  fi

  validate_cache_root
  enforce_cache_cap

  local slug="$1"
  validate_slug "${slug}"

  local game_dir="${CACHE_ROOT}/${slug}"
  if [[ -L "${game_dir}" || -L "${game_dir}/metadata.json" ]]; then
    echo "Error: refusing to initialize symlinked path under '${game_dir}'." >&2
    exit 2
  fi
  if [[ -e "${game_dir}" && ! -d "${game_dir}" ]]; then
    echo "Error: refusing to initialize non-directory path '${game_dir}'." >&2
    exit 2
  fi

  local sub=""
  for sub in dxvk vkd3d mesa; do
    if [[ -L "${game_dir}/${sub}" ]]; then
      echo "Error: refusing to initialize symlinked backend directory '${game_dir}/${sub}'." >&2
      exit 2
    fi
    if [[ -e "${game_dir}/${sub}" && ! -d "${game_dir}/${sub}" ]]; then
      echo "Error: refusing to initialize non-directory backend path '${game_dir}/${sub}'." >&2
      exit 2
    fi
  done

  mkdir -p -- "${game_dir}/dxvk" "${game_dir}/vkd3d" "${game_dir}/mesa"

  if [[ -L "${game_dir}" || -L "${game_dir}/metadata.json" ]]; then
    echo "Error: refusing to write metadata to symlinked path under '${game_dir}'." >&2
    exit 2
  fi
  for sub in dxvk vkd3d mesa; do
    if [[ -L "${game_dir}/${sub}" ]]; then
      echo "Error: refusing to use symlinked backend directory '${game_dir}/${sub}'." >&2
      exit 2
    fi
  done

  local created_at=""
  created_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  local esc_game_dir=""
  esc_game_dir="$(json_escape "${game_dir}")"

  cat > "${game_dir}/metadata.json" <<EOF
{
  "version": "${KIRAOS_VERSION}",
  "game_slug": "${slug}",
  "created_at": "${created_at}",
  "cache_dir": "${esc_game_dir}",
  "max_cache_bytes": ${MAX_CACHE_BYTES},
  "backends": {
    "dxvk": "${esc_game_dir}/dxvk",
    "vkd3d": "${esc_game_dir}/vkd3d",
    "mesa": "${esc_game_dir}/mesa"
  }
}
EOF
  chmod 0644 -- "${game_dir}/metadata.json"

  local post_bytes="0"
  post_bytes="$(compute_cache_bytes)"
  if (( post_bytes > MAX_CACHE_BYTES )); then
    rm -f -- "${game_dir}/metadata.json"
    echo "Error: shader cache cap exceeded after init (${post_bytes} > ${MAX_CACHE_BYTES} bytes / 2 GiB) at '${CACHE_ROOT}'." >&2
    exit 1
  fi

  printf 'Initialized KiraOS shader cache for %s at %s\n' "${slug}" "${game_dir}"
}

cmd_stats() {
  local json_mode=0
  if [[ $# -eq 1 && "$1" == "--json" ]]; then
    json_mode=1
  elif [[ $# -ne 0 ]]; then
    echo "Error: unknown arguments to stats: $*" >&2
    exit 2
  fi

  validate_cache_root

  local games=0
  local total_bytes=0
  local cap_exceeded="false"

  if [[ -d "${CACHE_ROOT}" ]]; then
    local entry=""
    shopt -s nullglob
    for entry in "${CACHE_ROOT}"/*; do
      if [[ -d "${entry}" && ! -L "${entry}" ]]; then
        games=$((games + 1))
      fi
    done
    shopt -u nullglob

    total_bytes="$(compute_cache_bytes)"
    if (( total_bytes > MAX_CACHE_BYTES )); then
      cap_exceeded="true"
    fi
  fi

  if [[ "${json_mode}" -eq 1 ]]; then
    local esc_root=""
    esc_root="$(json_escape "${CACHE_ROOT}")"
    printf '{"version":"%s","cache_root":"%s","games":%d,"total_bytes":%d,"max_bytes":%d,"cap_exceeded":%s}\n' \
      "${KIRAOS_VERSION}" "${esc_root}" "${games}" "${total_bytes}" "${MAX_CACHE_BYTES}" "${cap_exceeded}"
  else
    printf 'KiraOS Shader Cache v%s\n' "${KIRAOS_VERSION}"
    printf 'Cache Root:  %s\n' "${CACHE_ROOT}"
    printf 'Games:       %d\n' "${games}"
    printf 'Total Bytes: %d\n' "${total_bytes}"
    printf 'Max Bytes:   %d (2 GiB)\n' "${MAX_CACHE_BYTES}"
    if [[ "${cap_exceeded}" == "true" ]]; then
      printf 'Cap Status:  EXCEEDED\n'
    fi
  fi
}

cmd_status() {
  local json_mode=0
  if [[ $# -eq 1 && "$1" == "--json" ]]; then
    json_mode=1
  elif [[ $# -ne 0 ]]; then
    echo "Error: unknown arguments to --status: $*" >&2
    exit 2
  fi

  validate_cache_root

  local cache_root_exists="false"
  local cache_dir_count=0
  local total_bytes=0
  local cap_exceeded="false"

  if [[ -d "${CACHE_ROOT}" ]]; then
    cache_root_exists="true"
    local entry=""
    shopt -s nullglob
    for entry in "${CACHE_ROOT}"/*; do
      if [[ -d "${entry}" && ! -L "${entry}" ]]; then
        cache_dir_count=$((cache_dir_count + 1))
      fi
    done
    shopt -u nullglob

    total_bytes="$(compute_cache_bytes)"
    if (( total_bytes > MAX_CACHE_BYTES )); then
      cap_exceeded="true"
    fi
  fi

  if [[ "${json_mode}" -eq 1 ]]; then
    local esc_root=""
    esc_root="$(json_escape "${CACHE_ROOT}")"
    printf '{"version":"%s","cache_root":"%s","cache_root_exists":%s,"cache_dir_count":%d,"total_bytes":%d,"max_bytes":%d,"cap_exceeded":%s}\n' \
      "${KIRAOS_VERSION}" "${esc_root}" "${cache_root_exists}" "${cache_dir_count}" "${total_bytes}" "${MAX_CACHE_BYTES}" "${cap_exceeded}"
  else
    printf 'KiraOS Shader Cache Status (v%s)\n' "${KIRAOS_VERSION}"
    printf 'Cache Root:        %s\n' "${CACHE_ROOT}"
    printf 'Cache Root Exists: %s\n' "${cache_root_exists}"
    printf 'Cache Directories: %d\n' "${cache_dir_count}"
    printf 'Total Bytes:       %d\n' "${total_bytes}"
    printf 'Max Bytes:         %d (2 GiB)\n' "${MAX_CACHE_BYTES}"
    if [[ "${cap_exceeded}" == "true" ]]; then
      printf 'Cap Status:        EXCEEDED\n'
    fi
  fi
}

cmd_clean() {
  if [[ $# -ne 1 ]]; then
    echo "Error: clean requires exactly one <game_slug> argument." >&2
    exit 2
  fi

  validate_cache_root

  local slug="$1"
  validate_slug "${slug}"

  local game_dir="${CACHE_ROOT}/${slug}"
  if [[ -z "${CACHE_ROOT}" || "${game_dir}" == "/" || "${game_dir}" == "${CACHE_ROOT}" ]]; then
    echo "Error: refusing unsafe removal target '${game_dir}'." >&2
    exit 2
  fi

  if [[ -L "${game_dir}" || -L "${game_dir}/metadata.json" ]]; then
    echo "Error: refusing to clean symlinked shader cache target '${game_dir}'." >&2
    exit 2
  fi

  local sub=""
  for sub in dxvk vkd3d mesa; do
    if [[ -L "${game_dir}/${sub}" ]]; then
      echo "Error: refusing to clean symlinked backend directory '${game_dir}/${sub}'." >&2
      exit 2
    fi
  done

  if [[ -d "${game_dir}" ]]; then
    rm -rf -- "${game_dir}"
    printf 'Cleaned shader cache for %s (%s)\n' "${slug}" "${game_dir}"
  else
    printf 'No shader cache found for %s (%s)\n' "${slug}" "${game_dir}"
  fi
}

main() {
  if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
  fi

  local subcmd="$1"
  shift

  case "${subcmd}" in
    init)
      cmd_init "$@"
      ;;
    stats)
      cmd_stats "$@"
      ;;
    --status)
      cmd_status "$@"
      ;;
    clean)
      cmd_clean "$@"
      ;;
    -h|--help|help)
      usage
      ;;
    *)
      echo "Error: unknown subcommand '${subcmd}'." >&2
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"
