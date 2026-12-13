#!/usr/bin/env bash
set -euo pipefail

readonly KIRAOS_VERSION="0.1.0-alpha"
PREFIX_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/kiraos/prefixes"

usage() {
  cat <<'EOF'
KiraOS Wine/Proton Prefix Manager (v0.1.0-alpha)
Zero-dependency per-game Wine/Proton prefix manager.

Usage:
  kira-wine-prefix.sh init <game_slug> [--isolate-z]
  kira-wine-prefix.sh isolate-z <game_slug>
  kira-wine-prefix.sh status <game_slug> [--json]
  kira-wine-prefix.sh verify <game_slug> [--json]
  kira-wine-prefix.sh list [--json]
  kira-wine-prefix.sh clean <game_slug>
  kira-wine-prefix.sh --check-wine [--json]
EOF
}

validate_prefix_root() {
  if [[ -z "$PREFIX_ROOT" || "$PREFIX_ROOT" != /* || "$PREFIX_ROOT" == "/" || "$PREFIX_ROOT" =~ ^/+$ || "$PREFIX_ROOT" =~ (^|/)\.\.(/|$) || "$PREFIX_ROOT" =~ [[:cntrl:]] ]]; then
    echo "Error: invalid PREFIX_ROOT '${PREFIX_ROOT}'. Must be an absolute path containing no '..' segments or control characters." >&2
    exit 2
  fi

  local walk="$PREFIX_ROOT"
  while [[ -n "$walk" && "$walk" != "/" ]]; do
    while [[ "$walk" == */ && "$walk" != "/" ]]; do
      walk="${walk%/}"
    done
    if [[ -z "$walk" || "$walk" == "/" ]]; then
      break
    fi
    if [[ -L "$walk" ]]; then
      echo "Error: refusing to use symlinked path component '${walk}' in PREFIX_ROOT '${PREFIX_ROOT}'." >&2
      exit 2
    fi
    walk="${walk%/*}"
  done
}

validate_slug() {
  local slug="${1:-}"
  if [[ -z "$slug" || "$slug" == "." || "$slug" == ".." || "$slug" == *".."* || "$slug" == *"/"* || ! "$slug" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]]; then
    echo "Error: invalid game_slug '${slug}'. Must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ and cannot contain '..' or '/'." >&2
    exit 2
  fi
}

isolate_prefix_z_drive() {
  local target_dir="$1"
  local pfx_dir="$2"
  local dos_dir z_entry

  for dos_dir in "${target_dir}/dosdevices" "${pfx_dir}/dosdevices"; do
    if [[ -L "$dos_dir" ]]; then
      echo "Error: refusing to operate on symlinked dosdevices directory '${dos_dir}'." >&2
      exit 2
    fi
    if [[ -d "$dos_dir" ]]; then
      for z_entry in "${dos_dir}/z:" "${dos_dir}/Z:"; do
        if [[ -L "$z_entry" || -f "$z_entry" ]]; then
          rm -f -- "$z_entry"
        elif [[ -e "$z_entry" ]]; then
          echo "Error: refusing to remove non-symlink/non-file entry '${z_entry}'." >&2
          exit 2
        fi
      done
    fi
  done
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\b'/\\b}"
  s="${s//$'\f'/\\f}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  s="$(printf '%s' "$s" | LC_ALL=C tr -d '\000-\037')"
  printf '%s' "$s"
}

validate_json_file() {
  local file="$1"
  local rc=0
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$file" <<'PY' >/dev/null 2>&1 || rc=$?
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict):
    sys.exit(1)
PY
    return "$rc"
  elif command -v jq >/dev/null 2>&1; then
    jq -e 'type == "object"' -- "$file" >/dev/null 2>&1 || rc=$?
    return "$rc"
  elif command -v node >/dev/null 2>&1; then
    node -e 'const fs=require("fs"); const d=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); if (!d || typeof d !== "object" || Array.isArray(d)) process.exit(1);' -- "$file" >/dev/null 2>&1 || rc=$?
    return "$rc"
  else
    echo "Error: cannot validate JSON file '${file}': none of python3, jq, or node is installed." >&2
    return 2
  fi
}

verify_prefix_json_slug() {
  local file="$1"
  local expected_slug="$2"
  local rc=0
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$file" "$expected_slug" <<'PY' 2>/dev/null || rc=$?
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict):
    sys.exit(1)
val = data.get("game_slug")
if not isinstance(val, str) or not val:
    sys.exit(3)
if val != sys.argv[2]:
    sys.stdout.write(val)
    sys.exit(4)
PY
    return "$rc"
  elif command -v jq >/dev/null 2>&1; then
    local status_line=""
    if ! status_line="$(jq -er --arg expected "$expected_slug" '
      if type != "object" then
        "__INVALID__"
      elif (.game_slug | type) != "string" or (.game_slug | length) == 0 then
        "__MISSING__"
      elif .game_slug != $expected then
        "__MISMATCH__:" + .game_slug
      else
        "__OK__"
      end
    ' -- "$file" 2>/dev/null)"; then
      return 1
    fi
    case "$status_line" in
      __OK__)
        return 0
        ;;
      __MISSING__)
        return 3
        ;;
      __MISMATCH__:*)
        printf '%s' "${status_line#__MISMATCH__:}"
        return 4
        ;;
      *)
        return 1
        ;;
    esac
  elif command -v node >/dev/null 2>&1; then
    node -e '
      const fs = require("fs");
      const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      if (!d || typeof d !== "object" || Array.isArray(d)) process.exit(1);
      if (typeof d.game_slug !== "string" || d.game_slug.length === 0) process.exit(3);
      if (d.game_slug !== process.argv[2]) {
        process.stdout.write(d.game_slug);
        process.exit(4);
      }
    ' -- "$file" "$expected_slug" 2>/dev/null || rc=$?
    return "$rc"
  else
    echo "Error: cannot verify game_slug in '${file}': none of python3, jq, or node is installed." >&2
    return 2
  fi
}

dir_size_bytes() {
  local dir="$1"
  local bytes=""
  if [[ ! -d "$dir" || -L "$dir" ]]; then
    printf '0'
    return
  fi
  if bytes="$(du -sb -- "$dir" 2>/dev/null | awk '{print $1}')" && [[ "$bytes" =~ ^[0-9]+$ ]]; then
    printf '%s' "$bytes"
    return
  fi
  bytes="$(find "$dir" -type f -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}')"
  if [[ "$bytes" =~ ^[0-9]+$ ]]; then
    printf '%s' "$bytes"
  else
    printf '0'
  fi
}

cmd_init() {
  local slug=""
  local isolate_z=1

  if [[ "${KIRA_WINE_ISOLATE_Z:-1}" == "0" ]]; then
    isolate_z=0
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --isolate-z)
        isolate_z=1
        ;;
      -*)
        echo "Error: unknown option '$1' for init." >&2
        exit 2
        ;;
      *)
        if [[ -n "$slug" ]]; then
          echo "Error: init accepts only one <game_slug> argument." >&2
          exit 2
        fi
        slug="$1"
        ;;
    esac
    shift
  done

  if [[ -z "$slug" ]]; then
    echo "Error: init requires a <game_slug> argument." >&2
    exit 2
  fi

  validate_prefix_root
  validate_slug "$slug"

  local target_dir="${PREFIX_ROOT}/${slug}"
  local pfx_dir="${target_dir}/pfx"
  local drive_c_dir="${pfx_dir}/drive_c"
  local dxvk_conf="${target_dir}/dxvk.conf"
  local prefix_json="${target_dir}/prefix.json"

  local check_path
  for check_path in "$target_dir" "$pfx_dir" "$drive_c_dir" "$dxvk_conf" "$prefix_json"; do
    if [[ -L "$check_path" ]]; then
      echo "Error: refusing to operate on symlinked path '${check_path}'." >&2
      exit 2
    fi
  done

  mkdir -p -- "$drive_c_dir"

  for check_path in "$target_dir" "$pfx_dir" "$drive_c_dir" "$dxvk_conf" "$prefix_json"; do
    if [[ -L "$check_path" ]]; then
      echo "Error: refusing to write to symlinked path '${check_path}'." >&2
      exit 2
    fi
  done

  chmod 0700 -- "$target_dir"
  chmod 0700 -- "$pfx_dir"

  local isolate_z_bool="false"
  if [[ "$isolate_z" -eq 1 ]]; then
    isolate_prefix_z_drive "$target_dir" "$pfx_dir"
    isolate_z_bool="true"
  fi

  if [[ ! -f "$dxvk_conf" ]]; then
    local dxvk_tmp
    dxvk_tmp="$(mktemp "${target_dir}/.tmp.XXXXXX")"
    if ! {
      chmod 0600 -- "$dxvk_tmp" &&
      cat > "$dxvk_tmp" <<EOF
# KiraOS v${KIRAOS_VERSION} per-game DXVK configuration
# Game: ${slug}
dxgi.syncInterval = 0
dxvk.enableAsync = True
EOF
    }; then
      rm -f -- "$dxvk_tmp"
      exit 1
    fi
    if ! mv -f -- "$dxvk_tmp" "$dxvk_conf"; then
      rm -f -- "$dxvk_tmp"
      exit 1
    fi
  fi

  local created_at
  created_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  local esc_slug esc_target esc_pfx esc_drive_c esc_dxvk
  esc_slug="$(json_escape "$slug")"
  esc_target="$(json_escape "$target_dir")"
  esc_pfx="$(json_escape "$pfx_dir")"
  esc_drive_c="$(json_escape "$drive_c_dir")"
  esc_dxvk="$(json_escape "$dxvk_conf")"

  local prefix_tmp
  prefix_tmp="$(mktemp "${target_dir}/.tmp.XXXXXX")"
  if ! {
    chmod 0600 -- "$prefix_tmp" &&
    cat > "$prefix_tmp" <<EOF
{
  "version": "${KIRAOS_VERSION}",
  "game_slug": "${esc_slug}",
  "created_at": "${created_at}",
  "prefix_dir": "${esc_target}",
  "wineprefix": "${esc_pfx}",
  "drive_c": "${esc_drive_c}",
  "dxvk_conf": "${esc_dxvk}",
  "isolate_z": ${isolate_z_bool}
}
EOF
  }; then
    rm -f -- "$prefix_tmp"
    exit 1
  fi
  if ! mv -f -- "$prefix_tmp" "$prefix_json"; then
    rm -f -- "$prefix_tmp"
    exit 1
  fi

  printf 'Initialized KiraOS Wine/Proton prefix for %s at %s\n' "$slug" "$target_dir"
}

cmd_isolate_z() {
  if [[ $# -ne 1 ]]; then
    echo "Error: isolate-z requires exactly one <game_slug> argument." >&2
    exit 2
  fi

  validate_prefix_root

  local slug="$1"
  validate_slug "$slug"

  local target_dir="${PREFIX_ROOT}/${slug}"
  local pfx_dir="${target_dir}/pfx"

  if [[ -L "$target_dir" ]]; then
    echo "Error: refusing to operate on symlinked prefix directory '${target_dir}'." >&2
    exit 2
  fi
  if [[ ! -d "$target_dir" ]]; then
    echo "Error: prefix directory '${target_dir}' does not exist." >&2
    exit 1
  fi
  if [[ -L "$pfx_dir" ]]; then
    echo "Error: refusing to operate on symlinked pfx directory '${pfx_dir}'." >&2
    exit 2
  fi

  chmod 0700 -- "$target_dir"
  if [[ -d "$pfx_dir" ]]; then
    chmod 0700 -- "$pfx_dir"
  fi
  isolate_prefix_z_drive "$target_dir" "$pfx_dir"

  printf 'Isolated z: drive and enforced 0700 permissions for %s at %s\n' "$slug" "$target_dir"
}

cmd_status() {
  local slug=""
  local json_mode=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json)
        json_mode=1
        ;;
      -*)
        echo "Error: unknown option '$1' for status." >&2
        exit 2
        ;;
      *)
        if [[ -n "$slug" ]]; then
          echo "Error: status accepts only one <game_slug> argument." >&2
          exit 2
        fi
        slug="$1"
        ;;
    esac
    shift
  done

  if [[ -z "$slug" ]]; then
    echo "Error: status requires a <game_slug> argument." >&2
    exit 2
  fi

  validate_prefix_root
  validate_slug "$slug"

  local target_dir="${PREFIX_ROOT}/${slug}"
  if [[ -L "$target_dir" ]]; then
    echo "Error: refusing to inspect symlinked prefix directory '${target_dir}'." >&2
    exit 2
  fi

  local exists_bool="false"
  local drive_c_bool="false"
  local dxvk_bool="false"
  local metadata_bool="false"
  local size_bytes=0

  if [[ -d "$target_dir" ]]; then
    exists_bool="true"
    if [[ ! -L "${target_dir}/pfx" && -d "${target_dir}/pfx/drive_c" && ! -L "${target_dir}/pfx/drive_c" ]]; then
      drive_c_bool="true"
    fi
    if [[ -f "${target_dir}/dxvk.conf" && ! -L "${target_dir}/dxvk.conf" ]]; then
      dxvk_bool="true"
    fi
    if [[ -f "${target_dir}/prefix.json" && ! -L "${target_dir}/prefix.json" ]]; then
      metadata_bool="true"
    fi
    size_bytes="$(dir_size_bytes "$target_dir")"
  fi

  if [[ "$json_mode" -eq 1 ]]; then
    local esc_slug esc_target
    esc_slug="$(json_escape "$slug")"
    esc_target="$(json_escape "$target_dir")"
    printf '{"version":"%s","game_slug":"%s","path":"%s","exists":%s,"drive_c":%s,"dxvk_conf":%s,"prefix_json":%s,"size_bytes":%d}\n' \
      "$KIRAOS_VERSION" "$esc_slug" "$esc_target" "$exists_bool" "$drive_c_bool" "$dxvk_bool" "$metadata_bool" "$size_bytes"
  else
    printf 'KiraOS Wine/Proton Prefix Status (v%s)\n' "$KIRAOS_VERSION"
    printf 'Game Slug:   %s\n' "$slug"
    printf 'Path:        %s\n' "$target_dir"
    printf 'Exists:      %s\n' "$exists_bool"
    printf 'drive_c:     %s\n' "$drive_c_bool"
    printf 'dxvk.conf:   %s\n' "$dxvk_bool"
    printf 'Size Bytes:  %d\n' "$size_bytes"
  fi
}

cmd_verify() {
  local slug=""
  local json_mode=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json)
        json_mode=1
        ;;
      -*)
        echo "Error: unknown option '$1' for verify." >&2
        exit 2
        ;;
      *)
        if [[ -n "$slug" ]]; then
          echo "Error: verify accepts only one <game_slug> argument." >&2
          exit 2
        fi
        slug="$1"
        ;;
    esac
    shift
  done

  if [[ -z "$slug" ]]; then
    echo "Error: verify requires a <game_slug> argument." >&2
    exit 2
  fi

  validate_prefix_root
  validate_slug "$slug"

  local game_dir="${PREFIX_ROOT}/${slug}"
  local prefix_json="${game_dir}/prefix.json"
  local dxvk_conf="${game_dir}/dxvk.conf"
  local -a issues=()

  if [[ -L "$game_dir" ]]; then
    issues+=("prefix directory is a symlink")
  elif [[ ! -e "$game_dir" ]]; then
    issues+=("prefix directory does not exist")
  elif [[ ! -d "$game_dir" ]]; then
    issues+=("prefix path is not a directory")
  else
    local dir_mode=""
    if dir_mode="$(stat -c '%a' -- "$game_dir" 2>/dev/null)"; then
      :
    elif dir_mode="$(stat -f '%Lp' -- "$game_dir" 2>/dev/null)"; then
      :
    else
      dir_mode=""
    fi

    if [[ -z "$dir_mode" ]]; then
      issues+=("unable to determine prefix directory permissions")
    elif [[ "$dir_mode" != "700" && "$dir_mode" != "0700" ]]; then
      issues+=("prefix directory mode is ${dir_mode}, expected 0700")
    fi

    if [[ -L "$prefix_json" ]]; then
      issues+=("prefix.json is a symlink")
    elif [[ ! -e "$prefix_json" ]]; then
      issues+=("prefix.json is missing")
    elif [[ ! -f "$prefix_json" ]]; then
      issues+=("prefix.json is not a regular file")
    elif [[ ! -s "$prefix_json" ]]; then
      issues+=("prefix.json is empty")
    else
      local json_rc=0
      validate_json_file "$prefix_json" || json_rc=$?
      if [[ "$json_rc" -eq 2 ]]; then
        issues+=("unable to validate prefix.json: no JSON parser (python3, jq, or node) available")
      elif [[ "$json_rc" -ne 0 ]]; then
        issues+=("prefix.json is not valid JSON")
      else
        local actual_slug=""
        local slug_rc=0
        actual_slug="$(verify_prefix_json_slug "$prefix_json" "$slug")" || slug_rc=$?
        if [[ "$slug_rc" -eq 3 ]]; then
          issues+=("prefix.json is missing required game_slug field")
        elif [[ "$slug_rc" -eq 4 ]]; then
          issues+=("prefix.json game_slug '${actual_slug}' does not match requested slug '${slug}'")
        elif [[ "$slug_rc" -eq 2 ]]; then
          issues+=("unable to verify prefix.json game_slug: no JSON parser (python3, jq, or node) available")
        elif [[ "$slug_rc" -ne 0 ]]; then
          issues+=("unable to verify prefix.json game_slug field")
        fi
      fi
    fi

    if [[ -L "$dxvk_conf" ]]; then
      issues+=("dxvk.conf is a symlink")
    elif [[ ! -e "$dxvk_conf" ]]; then
      issues+=("dxvk.conf is missing")
    elif [[ ! -f "$dxvk_conf" ]]; then
      issues+=("dxvk.conf is not a regular file")
    elif [[ ! -s "$dxvk_conf" ]]; then
      issues+=("dxvk.conf is empty")
    fi

    local pfx_dir="${game_dir}/pfx"
    local drive_c="${pfx_dir}/drive_c"
    if [[ -L "$pfx_dir" ]]; then
      issues+=("pfx is a symlink")
    elif [[ ! -d "$pfx_dir" ]]; then
      issues+=("pfx directory is missing")
    fi
    if [[ -L "$drive_c" ]]; then
      issues+=("pfx/drive_c is a symlink")
    elif [[ ! -d "$drive_c" ]]; then
      issues+=("pfx/drive_c directory is missing")
    fi

    local dos_dir z_entry dos_label
    for dos_dir in "${game_dir}/dosdevices" "${pfx_dir}/dosdevices"; do
      if [[ "$dos_dir" == "${game_dir}/dosdevices" ]]; then
        dos_label="dosdevices"
      else
        dos_label="pfx/dosdevices"
      fi
      if [[ -L "$dos_dir" ]]; then
        issues+=("${dos_label} is a symlink")
      elif [[ -d "$dos_dir" ]]; then
        for z_entry in "z:" "Z:"; do
          if [[ -L "${dos_dir}/${z_entry}" || -e "${dos_dir}/${z_entry}" ]]; then
            issues+=("${dos_label}/${z_entry} exposes host root filesystem")
          fi
        done
      fi
    done

    if [[ -d "$pfx_dir" && ! -L "$pfx_dir" ]]; then
      local reg_name reg_file reg_header
      for reg_name in system.reg user.reg userdef.reg; do
        reg_file="${pfx_dir}/${reg_name}"
        if [[ -e "$reg_file" || -L "$reg_file" ]]; then
          if [[ -L "$reg_file" ]]; then
            issues+=("pfx/${reg_name} is a symlink")
          elif [[ ! -f "$reg_file" ]]; then
            issues+=("pfx/${reg_name} is not a regular file")
          elif [[ -s "$reg_file" ]]; then
            if [[ ! -r "$reg_file" ]]; then
              issues+=("pfx/${reg_name} is not readable")
            else
              reg_header=""
              IFS= read -r reg_header < "$reg_file" || true
              reg_header="${reg_header%$'\r'}"
              if [[ "$reg_header" != "WINE REGISTRY Version"* ]]; then
                issues+=("pfx/${reg_name} has invalid Wine registry header")
              fi
            fi
          fi
        fi
      done
    fi

    for cfg_file in "$prefix_json" "$dxvk_conf"; do
      if [[ -f "$cfg_file" && ! -L "$cfg_file" ]]; then
        local fmode=""
        fmode="$(stat -c '%a' -- "$cfg_file" 2>/dev/null || true)"
        if [[ -n "$fmode" && "$fmode" != "600" && "$fmode" != "0600" ]]; then
          issues+=("$(basename "$cfg_file") mode is ${fmode}, expected 0600")
        fi
      fi
    done
  fi

  local healthy_bool="true"
  local exit_code=0
  local issue_count="${#issues[@]}"
  if [[ "$issue_count" -gt 0 ]]; then
    healthy_bool="false"
    exit_code=1
  fi

  if [[ "$json_mode" -eq 1 ]]; then
    local esc_slug esc_issue
    esc_slug="$(json_escape "$slug")"
    printf '{"version":"%s","slug":"%s","healthy":%s,"issues":[' \
      "$KIRAOS_VERSION" "$esc_slug" "$healthy_bool"
    local i
    for ((i = 0; i < issue_count; i++)); do
      if [[ "$i" -gt 0 ]]; then
        printf ','
      fi
      esc_issue="$(json_escape "${issues[$i]}")"
      printf '"%s"' "$esc_issue"
    done
    printf ']}\n'
  else
    printf 'KiraOS Wine/Proton Prefix Verification (v%s)\n' "$KIRAOS_VERSION"
    printf 'Game Slug:   %s\n' "$slug"
    printf 'Path:        %s\n' "$game_dir"
    printf 'Healthy:     %s\n' "$healthy_bool"
    if [[ "$issue_count" -gt 0 ]]; then
      printf 'Issues (%d):\n' "$issue_count"
      local i
      for ((i = 0; i < issue_count; i++)); do
        printf '  - %s\n' "${issues[$i]}"
      done
    fi
  fi

  exit "$exit_code"
}

cmd_list() {
  local json_mode=0
  if [[ $# -eq 1 && "$1" == "--json" ]]; then
    json_mode=1
  elif [[ $# -ne 0 ]]; then
    echo "Error: unknown arguments to list: $*" >&2
    exit 2
  fi

  validate_prefix_root

  local count=0
  local total_bytes=0
  local -a slugs=()
  local -a paths=()
  local -a drive_c_flags=()
  local -a dxvk_flags=()
  local -a sizes=()

  if [[ -d "$PREFIX_ROOT" ]]; then
    local entry base sz drive_c_ready dxvk_present
    shopt -s nullglob
    for entry in "$PREFIX_ROOT"/*; do
      if [[ -d "$entry" && ! -L "$entry" ]]; then
        base="$(basename -- "$entry")"
        if [[ "$base" == "." || "$base" == ".." || "$base" == *".."* || ! "$base" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]]; then
          continue
        fi
        sz="$(dir_size_bytes "$entry")"
        if [[ -d "${entry}/pfx/drive_c" && ! -L "${entry}/pfx" && ! -L "${entry}/pfx/drive_c" ]]; then
          drive_c_ready="true"
        else
          drive_c_ready="false"
        fi
        if [[ -f "${entry}/dxvk.conf" && ! -L "${entry}/dxvk.conf" ]]; then
          dxvk_present="true"
        else
          dxvk_present="false"
        fi
        slugs+=("$base")
        paths+=("$entry")
        drive_c_flags+=("$drive_c_ready")
        dxvk_flags+=("$dxvk_present")
        sizes+=("$sz")
        count=$((count + 1))
        total_bytes=$((total_bytes + sz))
      fi
    done
    shopt -u nullglob
  fi

  if [[ "$json_mode" -eq 1 ]]; then
    local esc_root esc_slug esc_path
    esc_root="$(json_escape "$PREFIX_ROOT")"
    printf '{"version":"%s","root":"%s","count":%d,"total_bytes":%d,"prefixes":[' \
      "$KIRAOS_VERSION" "$esc_root" "$count" "$total_bytes"
    local i
    for ((i = 0; i < count; i++)); do
      if [[ "$i" -gt 0 ]]; then
        printf ','
      fi
      esc_slug="$(json_escape "${slugs[$i]}")"
      esc_path="$(json_escape "${paths[$i]}")"
      printf '{"slug":"%s","game_slug":"%s","path":"%s","drive_c_ready":%s,"dxvk_conf":%s,"size_bytes":%d}' \
        "$esc_slug" "$esc_slug" "$esc_path" "${drive_c_flags[$i]}" "${dxvk_flags[$i]}" "${sizes[$i]}"
    done
    printf ']}\n'
  else
    printf 'KiraOS Wine/Proton Prefixes (v%s)\n' "$KIRAOS_VERSION"
    printf 'Root:        %s\n' "$PREFIX_ROOT"
    printf 'Count:       %d\n' "$count"
    printf 'Total Bytes: %d\n' "$total_bytes"
    if [[ "$count" -gt 0 ]]; then
      local i
      for ((i = 0; i < count; i++)); do
        printf '  - %s (drive_c_ready=%s, dxvk.conf=%s, %d bytes)\n' \
          "${slugs[$i]}" "${drive_c_flags[$i]}" "${dxvk_flags[$i]}" "${sizes[$i]}"
      done
    fi
  fi
}

cmd_clean() {
  if [[ $# -ne 1 ]]; then
    echo "Error: clean requires exactly one <game_slug> argument." >&2
    exit 2
  fi

  validate_prefix_root

  local slug="$1"
  validate_slug "$slug"

  local target_dir="${PREFIX_ROOT}/${slug}"
  if [[ -L "$target_dir" ]]; then
    echo "Error: refusing to remove symlinked prefix directory '${target_dir}'." >&2
    exit 2
  fi

  if [[ ! -e "$target_dir" ]]; then
    printf 'No KiraOS Wine/Proton prefix found for %s at %s\n' "$slug" "$target_dir"
    return 0
  fi

  if [[ ! -d "$target_dir" ]]; then
    echo "Error: target '${target_dir}' is not a directory." >&2
    exit 2
  fi

  rm -rf -- "$target_dir"
  printf 'Cleaned KiraOS Wine/Proton prefix for %s at %s\n' "$slug" "$target_dir"
}

cmd_check_wine() {
  local json_mode=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json)
        json_mode=1
        ;;
      *)
        echo "Error: unknown option '$1' for --check-wine." >&2
        exit 2
        ;;
    esac
    shift
  done

  local wine_path="" wine64_path="" wineserver_path="" winetricks_path=""
  local wine_found="false" wine64_found="false" wineserver_found="false" winetricks_found="false"
  local wine_ver="" wine64_ver="" winetricks_ver=""
  local wine_available="false"

  if wine_path="$(command -v wine 2>/dev/null)" && [[ -n "$wine_path" ]]; then
    wine_found="true"
    wine_ver="$("$wine_path" --version 2>/dev/null | head -n 1 || true)"
  fi
  if wine64_path="$(command -v wine64 2>/dev/null)" && [[ -n "$wine64_path" ]]; then
    wine64_found="true"
    wine64_ver="$("$wine64_path" --version 2>/dev/null | head -n 1 || true)"
  fi
  if wineserver_path="$(command -v wineserver 2>/dev/null)" && [[ -n "$wineserver_path" ]]; then
    wineserver_found="true"
  fi
  if winetricks_path="$(command -v winetricks 2>/dev/null)" && [[ -n "$winetricks_path" ]]; then
    winetricks_found="true"
    winetricks_ver="$("$winetricks_path" --version 2>/dev/null | head -n 1 || true)"
  fi

  if [[ "$wine_found" == "true" || "$wine64_found" == "true" ]]; then
    wine_available="true"
  fi

  local ulimit_hn=""
  ulimit_hn="$(ulimit -Hn 2>/dev/null || printf 'unknown')"
  local esync_min_fd=524288
  local esync_ok="false"
  local ulimit_hn_json=""

  if [[ "$ulimit_hn" == "unlimited" ]]; then
    esync_ok="true"
    ulimit_hn_json='"unlimited"'
  elif [[ "$ulimit_hn" =~ ^[0-9]+$ ]]; then
    local ulimit_hn_num=$((10#$ulimit_hn))
    if (( ulimit_hn_num >= esync_min_fd )); then
      esync_ok="true"
    fi
    ulimit_hn_json="${ulimit_hn_num}"
  else
    ulimit_hn_json="\"$(json_escape "$ulimit_hn")\""
  fi

  if [[ "$json_mode" -eq 1 ]]; then
    local wine_path_json="null" wine_ver_json="null"
    local wine64_path_json="null" wine64_ver_json="null"
    local wineserver_path_json="null"
    local winetricks_path_json="null" winetricks_ver_json="null"

    [[ -n "$wine_path" ]] && wine_path_json="\"$(json_escape "$wine_path")\""
    [[ -n "$wine_ver" ]] && wine_ver_json="\"$(json_escape "$wine_ver")\""
    [[ -n "$wine64_path" ]] && wine64_path_json="\"$(json_escape "$wine64_path")\""
    [[ -n "$wine64_ver" ]] && wine64_ver_json="\"$(json_escape "$wine64_ver")\""
    [[ -n "$wineserver_path" ]] && wineserver_path_json="\"$(json_escape "$wineserver_path")\""
    [[ -n "$winetricks_path" ]] && winetricks_path_json="\"$(json_escape "$winetricks_path")\""
    [[ -n "$winetricks_ver" ]] && winetricks_ver_json="\"$(json_escape "$winetricks_ver")\""

    printf '{"version":"%s","wine_available":%s,"wine":{"found":%s,"path":%s,"version":%s},"wine64":{"found":%s,"path":%s,"version":%s},"wineserver":{"found":%s,"path":%s},"winetricks":{"found":%s,"path":%s,"version":%s},"ulimit_hn":%s,"esync_min_fd":%d,"esync_ok":%s}
'       "$KIRAOS_VERSION"       "$wine_available"       "$wine_found" "$wine_path_json" "$wine_ver_json"       "$wine64_found" "$wine64_path_json" "$wine64_ver_json"       "$wineserver_found" "$wineserver_path_json"       "$winetricks_found" "$winetricks_path_json" "$winetricks_ver_json"       "$ulimit_hn_json" "$esync_min_fd" "$esync_ok"
  else
    printf 'KiraOS Wine Runtime Check (v%s)
' "$KIRAOS_VERSION"
    if [[ "$wine_found" == "true" ]]; then
      printf 'wine:        %s%s
' "$wine_path" "${wine_ver:+ ($wine_ver)}"
    else
      printf 'wine:        missing
'
    fi
    if [[ "$wine64_found" == "true" ]]; then
      printf 'wine64:      %s%s
' "$wine64_path" "${wine64_ver:+ ($wine64_ver)}"
    else
      printf 'wine64:      missing
'
    fi
    if [[ "$wineserver_found" == "true" ]]; then
      printf 'wineserver:  %s
' "$wineserver_path"
    else
      printf 'wineserver:  missing
'
    fi
    if [[ "$winetricks_found" == "true" ]]; then
      printf 'winetricks:  %s%s
' "$winetricks_path" "${winetricks_ver:+ ($winetricks_ver)}"
    else
      printf 'winetricks:  missing
'
    fi
    printf 'ulimit -Hn:  %s
' "$ulimit_hn"
    printf 'esync_ok:    %s (min %d)
' "$esync_ok" "$esync_min_fd"
  fi
}

main() {
  if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
  fi

  local subcmd="$1"
  shift

  case "$subcmd" in
    init)
      cmd_init "$@"
      ;;
    isolate-z)
      cmd_isolate_z "$@"
      ;;
    status)
      cmd_status "$@"
      ;;
    verify)
      cmd_verify "$@"
      ;;
    list)
      cmd_list "$@"
      ;;
    clean)
      cmd_clean "$@"
      ;;
    --check-wine)
      cmd_check_wine "$@"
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
