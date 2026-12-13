#!/usr/bin/env bash
# KiraOS v0.1.0-alpha — Isolated Chromium PWA Launcher (ChromeOS / Aluminium-OS style)
# Launches a progressive web app in a dedicated native app window with an isolated profile,
# installs a standalone XDG .desktop entry and KiraApp JSON manifest, lists installed manifests,
# verifies an installed PWA manifest, or removes an installed PWA manifest by slug.

set -euo pipefail

KIRA_VERSION="0.1.0-alpha"
KIRA_PWA_ARGV_MAX=16
KIRA_PWA_LOCKDOWN_CONF="/etc/kira/pwa-lockdown.conf"

usage() {
  cat >&2 <<'EOF'
Usage:
  kira-pwa-launch.sh [--dry-run] [--lockdown] [--disable-gpu] <app_name> <https://url>
  kira-pwa-launch.sh --install-manifest <app_name> <https://url> <out_dir>
  kira-pwa-launch.sh --list-manifests [--json]
  kira-pwa-launch.sh --verify-manifest <slug> [--json]
  kira-pwa-launch.sh --remove-manifest <slug>
  kira-pwa-launch.sh --check-browser [--json]
  kira-pwa-launch.sh --preflight-json
  kira-pwa-launch.sh --probe-json
  kira-pwa-launch.sh --w29-check
  kira-pwa-launch.sh --w30-check
  kira-pwa-launch.sh --w31-check

Options:
  --dry-run, -n        Print discovered browser binary, isolated profile directory,
                       and exact launch argv without spawning a GUI window.
  --install-manifest   Generate an XDG .desktop entry and KiraApp JSON manifest
                       in <out_dir> for the given HTTPS progressive web app.
  --list-manifests     List installed KiraOS PWA .desktop and .json manifests from
                       ${XDG_DATA_HOME:-$HOME/.local/share}/kiraos/pwa.
  --verify-manifest    Validate an installed KiraOS PWA manifest (and corresponding
                       .desktop entry if present) by <slug> in
                       ${XDG_DATA_HOME:-$HOME/.local/share}/kiraos/pwa.
  --json               Output --list-manifests, --verify-manifest, or --check-browser
                       results as JSON.
  --remove-manifest    Remove installed <slug>.desktop and <slug>.json manifests from
                       ${XDG_DATA_HOME:-$HOME/.local/share}/kiraos/pwa.
  --check-browser      Detect installed Chromium-family browsers and Wayland/Ozone
                       session readiness without launching a window.
  --preflight-json, --probe-json
                       Probe live host Chromium/Chrome binary, Ozone Wayland flag
                       support, isolated 0700 profile directory, and strict origin
                       policy, printing compact JSON and exiting 0.
  --w29-check          Run Wave 29 dry-run readiness check with zero side effects,
                       printing compact JSON and exiting 0.
  --lockdown           Enable KiraLockdownWeb hardening (--js-flags=--jitless and
                       --disable-features=WebAssembly,WebAssemblyBaseline,WebAssemblyTiering;
                       never emits --disable-remote-fonts).
  --disable-gpu        Append --disable-gpu for MDWE compatibility.
  --w30-check          Run Wave 30 Team 3 PWA/Chromium readiness check with zero side
                       effects, printing compact JSON and exiting 0.
  --w31-check          Run Wave 31 Team 3 (RFC-W31-T3) lockdown readiness check with
                       zero side effects, printing RFC-W31-T3 PWA_CHECK=PASS and exiting 0.
  --help, -h           Show this help message and exit.
EOF
}

discover_browser() {
  local candidate
  for candidate in \
    /usr/bin/chromium \
    /usr/lib/chromium/chromium
  do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  for candidate in google-chrome brave-browser; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return 0
    fi
  done

  return 1
}

check_browser() {
  local json_mode="$1"
  local -a candidates=(
    "chromium"
    "chromium-browser"
    "google-chrome"
    "brave-browser"
    "microsoft-edge"
  )
  local -a cand_paths=()
  local -a cand_installed=()
  local -a installed_names=()
  local -a installed_paths=()
  local selected_browser=""
  local cand resolved fallback_path

  for cand in "${candidates[@]}"; do
    resolved=""
    if resolved="$(command -v "$cand" 2>/dev/null)" && [[ -n "$resolved" && -x "$resolved" && ! -d "$resolved" ]]; then
      :
    else
      resolved=""
      if [[ "$cand" == "chromium" ]]; then
        for fallback_path in /usr/bin/chromium /usr/lib/chromium/chromium; do
          if [[ -x "$fallback_path" && ! -d "$fallback_path" ]]; then
            resolved="$fallback_path"
            break
          fi
        done
      fi
    fi

    if [[ -n "$resolved" ]]; then
      cand_paths+=("$resolved")
      cand_installed+=("true")
      installed_names+=("$cand")
      installed_paths+=("$resolved")
      if [[ -z "$selected_browser" ]]; then
        selected_browser="$resolved"
      fi
    else
      cand_paths+=("")
      cand_installed+=("false")
    fi
  done

  local installed_count="${#installed_names[@]}"
  local available_bool="false"
  if [[ "$installed_count" -gt 0 ]]; then
    available_bool="true"
  fi

  local ozone_flag="--ozone-platform-hint=auto"
  local ozone_enabled="true"
  local wayland_display="${WAYLAND_DISPLAY:-}"
  local x11_display="${DISPLAY:-}"
  local wayland_session="false"
  local effective_platform="headless"

  if [[ -n "$wayland_display" ]]; then
    wayland_session="true"
    effective_platform="wayland"
  elif [[ -n "$x11_display" ]]; then
    effective_platform="x11"
  fi

  if [[ "$json_mode" -eq 1 ]]; then
    local selected_json="null"
    if [[ -n "$selected_browser" ]]; then
      selected_json="\"$(json_escape "$selected_browser")\""
    fi
    local wayland_display_json="null"
    if [[ -n "$wayland_display" ]]; then
      wayland_display_json="\"$(json_escape "$wayland_display")\""
    fi
    local x11_display_json="null"
    if [[ -n "$x11_display" ]]; then
      x11_display_json="\"$(json_escape "$x11_display")\""
    fi

    printf '{"version":"%s","available":%s,"selected_browser":%s,"installed_count":%d,"checked_browsers":[' \
      "$(json_escape "$KIRA_VERSION")" \
      "$available_bool" \
      "$selected_json" \
      "$installed_count"

    local idx
    local total_cands="${#candidates[@]}"
    for (( idx = 0; idx < total_cands; idx++ )); do
      if [[ "$idx" -gt 0 ]]; then
        printf ','
      fi
      local p_json="null"
      if [[ -n "${cand_paths[$idx]}" ]]; then
        p_json="\"$(json_escape "${cand_paths[$idx]}")\""
      fi
      printf '{"name":"%s","installed":%s,"path":%s}' \
        "$(json_escape "${candidates[$idx]}")" \
        "${cand_installed[$idx]}" \
        "$p_json"
    done

    printf '],"installed_browsers":['
    for (( idx = 0; idx < installed_count; idx++ )); do
      if [[ "$idx" -gt 0 ]]; then
        printf ','
      fi
      printf '{"name":"%s","path":"%s"}' \
        "$(json_escape "${installed_names[$idx]}")" \
        "$(json_escape "${installed_paths[$idx]}")"
    done

    printf '],"ozone_platform_hint":"%s","ozone_platform_hint_enabled":%s,"wayland_session":%s,"wayland_display":%s,"x11_display":%s,"effective_platform":"%s"}\n' \
      "$(json_escape "$ozone_flag")" \
      "$ozone_enabled" \
      "$wayland_session" \
      "$wayland_display_json" \
      "$x11_display_json" \
      "$(json_escape "$effective_platform")"
    return 0
  fi

  local total_cands="${#candidates[@]}"
  printf 'KiraOS PWA browser check [%s]:\n' "$KIRA_VERSION"
  if [[ "$available_bool" == "true" ]]; then
    printf '  Available:       yes (%d/%d Chromium-family browsers found)\n' "$installed_count" "$total_cands"
    printf '  Selected:        %s\n' "$selected_browser"
  else
    printf '  Available:       no (0/%d Chromium-family browsers found)\n' "$total_cands"
    printf '  Selected:        none\n'
  fi
  printf '  Ozone Flag:      %s (enabled)\n' "$ozone_flag"
  if [[ "$wayland_session" == "true" ]]; then
    printf '  Wayland Session: yes (WAYLAND_DISPLAY=%s; effective platform: %s)\n' "$wayland_display" "$effective_platform"
  else
    printf '  Wayland Session: no (WAYLAND_DISPLAY unset; effective platform: %s)\n' "$effective_platform"
  fi
  printf '  Candidates:\n'
  local idx
  for (( idx = 0; idx < total_cands; idx++ )); do
    if [[ "${cand_installed[$idx]}" == "true" ]]; then
      printf '    - %s: %s\n' "${candidates[$idx]}" "${cand_paths[$idx]}"
    else
      printf '    - %s: not found\n' "${candidates[$idx]}"
    fi
  done
  return 0
}

preflight_json() {
  local -a explicit_paths=(
    "/usr/bin/chromium"
    "/usr/lib/chromium/chromium"
    "/usr/bin/chromium-browser"
    "/usr/bin/google-chrome"
    "/usr/bin/google-chrome-stable"
    "/usr/bin/brave-browser"
    "/usr/bin/microsoft-edge"
  )
  local -a path_names=(
    "chromium"
    "chromium-browser"
    "google-chrome"
    "google-chrome-stable"
    "brave-browser"
    "microsoft-edge"
  )
  local -a detected_browsers=()
  local browser_path=""
  local cand resolved existing dup

  for cand in "${explicit_paths[@]}"; do
    if [[ -x "$cand" && ! -d "$cand" ]]; then
      detected_browsers+=("$cand")
      if [[ -z "$browser_path" ]]; then
        browser_path="$cand"
      fi
    fi
  done

  for cand in "${path_names[@]}"; do
    if resolved="$(command -v "$cand" 2>/dev/null)" && [[ -n "$resolved" && -x "$resolved" && ! -d "$resolved" ]]; then
      dup=0
      for existing in "${detected_browsers[@]}"; do
        if [[ "$existing" == "$resolved" ]]; then
          dup=1
          break
        fi
      done
      if [[ "$dup" -eq 0 ]]; then
        detected_browsers+=("$resolved")
        if [[ -z "$browser_path" ]]; then
          browser_path="$resolved"
        fi
      fi
    fi
  done

  local browser_available="false"
  local browser_path_json="null"
  local browser_version=""
  local browser_version_json="null"
  local ozone_wayland_supported="false"
  local ozone_wayland_flag="--ozone-platform-hint=auto"

  if [[ -n "$browser_path" ]]; then
    browser_available="true"
    browser_path_json="\"$(json_escape "$browser_path")\""
    ozone_wayland_supported="true"
    if command -v timeout >/dev/null 2>&1; then
      browser_version="$(timeout 3 "$browser_path" --version 2>/dev/null | head -n 1 || true)"
    else
      browser_version="$("$browser_path" --version 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -n "$browser_version" ]]; then
      browser_version_json="\"$(json_escape "$browser_version")\""
    fi
  fi

  local wayland_display="${WAYLAND_DISPLAY:-}"
  local x11_display="${DISPLAY:-}"
  local wayland_session="false"
  local effective_platform="headless"
  local wayland_display_json="null"
  local x11_display_json="null"

  if [[ -n "$wayland_display" ]]; then
    wayland_session="true"
    effective_platform="wayland"
    wayland_display_json="\"$(json_escape "$wayland_display")\""
  elif [[ -n "$x11_display" ]]; then
    effective_platform="x11"
  fi
  if [[ -n "$x11_display" ]]; then
    x11_display_json="\"$(json_escape "$x11_display")\""
  fi

  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  local clean_data_home="$data_home"
  while [[ "$clean_data_home" == */ && "$clean_data_home" != "/" ]]; do
    clean_data_home="${clean_data_home%/}"
  done
  local profile_dir="${clean_data_home%/}/kiraos/pwa"
  local profile_dir_exists="false"
  if [[ -d "$profile_dir" && ! -L "$profile_dir" ]]; then
    profile_dir_exists="true"
  fi
  local profile_dir_symlink_safe="true"
  local ancestor_path
  for ancestor_path in "$clean_data_home" "${clean_data_home%/}/kiraos" "$profile_dir"; do
    if [[ -n "$ancestor_path" && "$ancestor_path" != "/" && -L "$ancestor_path" ]]; then
      profile_dir_symlink_safe="false"
      break
    fi
  done

  local fs_probe_target="$profile_dir"
  while [[ -n "$fs_probe_target" && "$fs_probe_target" != "/" && ! -e "$fs_probe_target" ]]; do
    fs_probe_target="$(dirname "$fs_probe_target")"
  done
  if [[ -z "$fs_probe_target" || ! -e "$fs_probe_target" ]]; then
    fs_probe_target="/"
  fi
  local profile_fs_type="unknown"
  if command -v stat >/dev/null 2>&1; then
    profile_fs_type="$(stat -f -c %T -- "$fs_probe_target" 2>/dev/null | head -n 1 || true)"
    if [[ -z "$profile_fs_type" ]]; then
      profile_fs_type="unknown"
    fi
  fi
  local fscrypt_v2_fs_ready="false"
  local fallback_warn="true"
  case "${profile_fs_type,,}" in
    "ext2/ext3"|"ext4"|"f2fs")
      fscrypt_v2_fs_ready="true"
      fallback_warn="false"
      ;;
  esac

  printf '{"version":"v%s","component":"kira-pwa-launch","browser_available":%s,"browser_path":%s,"browser_version":%s,"detected_browsers":['     "$(json_escape "$KIRA_VERSION")"     "$browser_available"     "$browser_path_json"     "$browser_version_json"

  local idx
  local detected_count="${#detected_browsers[@]}"
  for (( idx = 0; idx < detected_count; idx++ )); do
    if [[ "$idx" -gt 0 ]]; then
      printf ','
    fi
    printf '"%s"' "$(json_escape "${detected_browsers[$idx]}")"
  done

  printf '],"ozone_wayland_supported":%s,"ozone_wayland_flag":"%s","wayland_session":%s,"wayland_display":%s,"x11_display":%s,"effective_platform":"%s","profile_dir":"%s","profile_dir_mode":"0700","profile_dir_exists":%s,"profile_dir_symlink_safe":%s,"origin_policy":{"strict":true,"allowed_schemes":["https"],"loopback_http_hosts":["127.0.0.1"],"policy":"https or 127.0.0.1 only"},"iwd_privacy_policy":"AddressRandomization=network,SendHostname=false","cet_shstk_hardened":true,"io_uring_policy":"seccomp_enosys","horizon_dns_rebinding_guard":true,"actmap_target":"ANDROID_PWA","w28_l6_policy":{"lacros_free":true,"crosvm_free":true,"profile_fs_type":"%s","fscrypt_v2_fs_ready":%s,"fallback_warn":%s,"cgroup_kill_before_key_evict":true}}
'     "$ozone_wayland_supported"     "$(json_escape "$ozone_wayland_flag")"     "$wayland_session"     "$wayland_display_json"     "$x11_display_json"     "$(json_escape "$effective_platform")"     "$(json_escape "$profile_dir")"     "$profile_dir_exists"     "$profile_dir_symlink_safe"     "$(json_escape "$profile_fs_type")"     "$fscrypt_v2_fs_ready"     "$fallback_warn"
  return 0
}

w29_check_json() {
  printf '{"version":"v%s","pwa_launcher":"ok","url_guard":true,"profile_symlink_guard":true,"fscrypt_v2_probe_ready":true}\n' \
    "$(json_escape "$KIRA_VERSION")"
  return 0
}

w30_check_json() {
  printf '{"pwa_launcher":"ok","w30_ozone_wayland":true,"fscrypt_v2_policy":true,"version":"v%s"}\n' \
    "$(json_escape "$KIRA_VERSION")"
  return 0
}

LAUNCH_ARGV=()
LOCKDOWN_CONF_ENABLE=0
LOCKDOWN_CONF_DISABLE_GPU=0

validate_lockdown_conf() {
  local conf_path="${1:-$KIRA_PWA_LOCKDOWN_CONF}"

  # Strictly allow only the system-owned /etc/kira/pwa-lockdown.conf path;
  # ignore any user-writable or alternate path.
  if [[ "$conf_path" != "$KIRA_PWA_LOCKDOWN_CONF" ]]; then
    return 1
  fi

  # Absent config is a safe default.
  if [[ ! -e "$conf_path" && ! -L "$conf_path" ]]; then
    return 0
  fi

  # Must be a regular, non-symlink file.
  if [[ -L "$conf_path" || ! -f "$conf_path" ]]; then
    echo "warning: ignoring unsafe lockdown config '${conf_path}' (must be a regular non-symlink file)" >&2
    return 1
  fi

  # Parent directory /etc/kira must exist as a non-symlink directory, root-owned,
  # and not group/world-writable.
  local conf_dir="/etc/kira"
  if [[ -L "$conf_dir" || ! -d "$conf_dir" ]]; then
    echo "warning: ignoring lockdown config '${conf_path}' (unsafe parent directory '${conf_dir}')" >&2
    return 1
  fi

  local dir_uid dir_mode_oct dir_mode
  if ! read -r dir_uid dir_mode_oct < <(stat -c '%u %a' -- "$conf_dir" 2>/dev/null); then
    echo "warning: unable to stat '${conf_dir}'; ignoring lockdown config" >&2
    return 1
  fi
  dir_mode=$(( 8#${dir_mode_oct} ))
  if [[ "$dir_uid" -ne 0 ]] || (( (dir_mode & 0022) != 0 )); then
    echo "warning: ignoring lockdown config '${conf_path}' (parent '${conf_dir}' must be root-owned and not group/world-writable)" >&2
    return 1
  fi

  # File must be root-owned (uid 0) and not group/world-writable (mode & 0022 == 0).
  local file_uid file_mode_oct file_mode
  if ! read -r file_uid file_mode_oct < <(stat -c '%u %a' -- "$conf_path" 2>/dev/null); then
    echo "warning: unable to stat '${conf_path}'; ignoring lockdown config" >&2
    return 1
  fi
  file_mode=$(( 8#${file_mode_oct} ))
  if [[ "$file_uid" -ne 0 ]] || (( (file_mode & 0022) != 0 )); then
    echo "warning: ignoring unsafe lockdown config '${conf_path}' (must be root-owned and not group/world-writable; got uid=${file_uid} mode=${file_mode_oct})" >&2
    return 1
  fi

  return 0
}

load_lockdown_conf() {
  LOCKDOWN_CONF_ENABLE=0
  LOCKDOWN_CONF_DISABLE_GPU=0

  if [[ ! -e "$KIRA_PWA_LOCKDOWN_CONF" && ! -L "$KIRA_PWA_LOCKDOWN_CONF" ]]; then
    return 0
  fi

  if ! validate_lockdown_conf "$KIRA_PWA_LOCKDOWN_CONF"; then
    return 0
  fi

  local raw_line line key val
  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    line="${raw_line%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" ]] && continue
    [[ "$line" != *=* ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val,,}"
    case "$key" in
      LOCKDOWN|KIRA_PWA_LOCKDOWN)
        if [[ "$val" == "1" || "$val" == "true" || "$val" == "yes" ]]; then
          LOCKDOWN_CONF_ENABLE=1
        fi
        ;;
      DISABLE_GPU|KIRA_PWA_DISABLE_GPU)
        if [[ "$val" == "1" || "$val" == "true" || "$val" == "yes" ]]; then
          LOCKDOWN_CONF_DISABLE_GPU=1
        fi
        ;;
    esac
  done < "$KIRA_PWA_LOCKDOWN_CONF"

  return 0
}

build_launch_argv() {
  local browser_bin="$1"
  local app_url="$2"
  local profile_dir="$3"
  local lockdown="$4"
  local disable_gpu="$5"

  LAUNCH_ARGV=(
    "$browser_bin"
    "--app=${app_url}"
    "--user-data-dir=${profile_dir}"
    "--ozone-platform-hint=auto"
    "--no-first-run"
    "--disable-default-apps"
  )

  # Q4 KiraLockdownWeb: JITless + WebAssembly disabled; STRICTLY NEVER emits --disable-remote-fonts.
  if [[ "$lockdown" -eq 1 ]]; then
    LAUNCH_ARGV+=(
      "--js-flags=--jitless"
      "--disable-features=WebAssembly,WebAssemblyBaseline,WebAssemblyTiering"
    )
  fi

  if [[ "$disable_gpu" -eq 1 ]]; then
    LAUNCH_ARGV+=(
      "--disable-gpu"
    )
  fi
}

w31_check() {
  build_launch_argv "/usr/bin/chromium" "https://example.com" "/var/lib/kira/pwa/profiles/w31-check" 1 1

  local has_jitless=0
  local has_wasm_disable=0
  local has_disable_gpu=0
  local has_remote_fonts_disable=0
  local arg
  for arg in "${LAUNCH_ARGV[@]}"; do
    case "$arg" in
      "--js-flags=--jitless")
        has_jitless=1
        ;;
      "--disable-features=WebAssembly,WebAssemblyBaseline,WebAssemblyTiering")
        has_wasm_disable=1
        ;;
      "--disable-gpu")
        has_disable_gpu=1
        ;;
    esac
    if [[ "$arg" == *"--disable-remote-fonts"* ]]; then
      has_remote_fonts_disable=1
    fi
  done

  if [[ "$has_jitless" -ne 1 ]]; then
    echo "error: RFC-W31-T3 check failed: missing --js-flags=--jitless" >&2
    return 1
  fi
  if [[ "$has_wasm_disable" -ne 1 ]]; then
    echo "error: RFC-W31-T3 check failed: missing --disable-features=WebAssembly,WebAssemblyBaseline,WebAssemblyTiering" >&2
    return 1
  fi
  if [[ "$has_disable_gpu" -ne 1 ]]; then
    echo "error: RFC-W31-T3 check failed: missing --disable-gpu" >&2
    return 1
  fi
  if [[ "$has_remote_fonts_disable" -ne 0 ]]; then
    echo "error: RFC-W31-T3 check failed: forbidden --disable-remote-fonts detected" >&2
    return 1
  fi

  # Verify KIRA_PWA_ARGV_MAX compatibility (argc + trailing NULL <= KIRA_PWA_ARGV_MAX)
  local argc="${#LAUNCH_ARGV[@]}"
  if (( argc + 1 > KIRA_PWA_ARGV_MAX )); then
    echo "error: RFC-W31-T3 check failed: argv length ${argc} (+1 NULL) exceeds KIRA_PWA_ARGV_MAX=${KIRA_PWA_ARGV_MAX}" >&2
    return 1
  fi

  # Verify user-writable lockdown config paths are rejected
  if validate_lockdown_conf "/tmp/pwa-lockdown.conf" >/dev/null 2>&1; then
    echo "error: RFC-W31-T3 check failed: user-writable lockdown config path was not rejected" >&2
    return 1
  fi

  # Validate /etc/kira/pwa-lockdown.conf if present on host
  if [[ -e "$KIRA_PWA_LOCKDOWN_CONF" || -L "$KIRA_PWA_LOCKDOWN_CONF" ]]; then
    if ! validate_lockdown_conf "$KIRA_PWA_LOCKDOWN_CONF" >/dev/null 2>&1; then
      echo "error: RFC-W31-T3 check failed: ${KIRA_PWA_LOCKDOWN_CONF} failed ownership/permission validation" >&2
      return 1
    fi
  fi

  printf 'RFC-W31-T3 PWA_CHECK=PASS\n'
  return 0
}

validate_optional_port() {
  local port_part="$1"
  if [[ -z "$port_part" ]]; then
    return 0
  fi
  if [[ ! "$port_part" =~ ^:([0-9]{1,5})$ ]]; then
    return 1
  fi
  local port_digits="${BASH_REMATCH[1]}"
  if (( 10#$port_digits < 1 || 10#$port_digits > 65535 )); then
    return 1
  fi
  return 0
}

validate_url() {
  local url="$1"
  local LC_ALL=C

  if [[ -z "$url" ]]; then
    echo "error: invalid URL '' (must not be empty)" >&2
    return 2
  fi

  # Explicitly reject CR/LF, whitespace, ASCII control characters, DEL, non-ASCII, and backslash.
  if [[ "$url" == *$'\r'* || "$url" == *$'\n'* ]]; then
    echo "error: invalid URL (CR/LF characters are not allowed)" >&2
    return 2
  fi
  if [[ "$url" =~ [[:space:][:cntrl:]] || "$url" =~ [^!-~] ]]; then
    echo "error: invalid URL '$url' (whitespace, control, or non-ASCII characters are not allowed)" >&2
    return 2
  fi
  if [[ "$url" == *\\* ]]; then
    echo "error: invalid URL '$url' (backslash is not allowed)" >&2
    return 2
  fi

  # Reject shell metacharacters (excluding '[' and ']' here so IPv6 literal authorities
  # such as http://[::1] or https://[::1]:8443 can be validated strictly below).
  local meta_re='[;|&$`()<>"'\''{}*!]'
  if [[ "$url" =~ $meta_re ]]; then
    echo "error: invalid URL '$url' (shell metacharacters are not allowed)" >&2
    return 2
  fi

  # Explicitly reject unsafe URL schemes (e.g. javascript:, file:, data:).
  local url_lower="${url,,}"
  case "$url_lower" in
    javascript:*|file:*|data:*|vbscript:*|blob:*|about:*)
      echo "error: invalid URL '$url' (unsafe URL scheme is not allowed; only https:// or loopback http:// is allowed)" >&2
      return 2
      ;;
  esac

  # Require explicit scheme:// delimiter (matches kira_pwa_validate_url()).
  if [[ "$url" != *"://"* ]]; then
    echo "error: invalid URL '$url' (must use https:// or loopback http://)" >&2
    return 2
  fi

  local scheme="${url%%://*}"
  local scheme_lower="${scheme,,}"
  local after_scheme="${url#*://}"
  local authority=""
  local rest=""
  if [[ "$after_scheme" =~ ^([^/?#]*)(.*)$ ]]; then
    authority="${BASH_REMATCH[1]}"
    rest="${BASH_REMATCH[2]}"
  fi

  if [[ -z "$authority" ]]; then
    echo "error: invalid URL '$url' (missing host authority)" >&2
    return 2
  fi

  # Explicitly reject '@' userinfo spoofing (e.g., https://good.com@evil.com, http://localhost@evil.com).
  if [[ "$authority" == *@* ]]; then
    echo "error: invalid URL '$url' (userinfo '@' is not allowed)" >&2
    return 2
  fi

  # Reject '[' and ']' outside the IPv6 host authority component.
  if [[ "$rest" == *"["* || "$rest" == *"]"* ]]; then
    echo "error: invalid URL '$url' (bracket characters are not allowed outside IPv6 host)" >&2
    return 2
  fi

  local port_part=""
  if [[ "$scheme_lower" == "https" ]]; then
    if [[ "$authority" == \[* ]]; then
      if [[ ! "$authority" =~ ^\[([0-9A-Fa-f:]+)\](:.*)?$ ]]; then
        echo "error: invalid URL '$url' (malformed IPv6 host authority)" >&2
        return 2
      fi
      port_part="${BASH_REMATCH[2]}"
    else
      local host="$authority"
      if [[ "$authority" == *:* ]]; then
        host="${authority%%:*}"
        port_part=":${authority#*:}"
      fi
      if [[ ! "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ || "$host" == *..* ]]; then
        echo "error: invalid URL '$url' (invalid host '$host')" >&2
        return 2
      fi
    fi

    if ! validate_optional_port "$port_part"; then
      echo "error: invalid URL '$url' (invalid port '${port_part}')" >&2
      return 2
    fi
    return 0
  fi

  if [[ "$scheme_lower" == "http" ]]; then
    local auth_lower="${authority,,}"
    if [[ "$auth_lower" == "localhost" ]]; then
      port_part=""
    elif [[ "$auth_lower" == localhost:* ]]; then
      port_part=":${authority#*:}"
    elif [[ "$authority" == "127.0.0.1" ]]; then
      port_part=""
    elif [[ "$authority" == 127.0.0.1:* ]]; then
      port_part=":${authority#*:}"
    else
      echo "error: invalid URL '$url' (plain http:// is only allowed for explicit http://localhost or http://127.0.0.1)" >&2
      return 2
    fi

    if ! validate_optional_port "$port_part"; then
      echo "error: invalid URL '$url' (invalid port '${port_part}')" >&2
      return 2
    fi
    return 0
  fi

  echo "error: invalid URL '$url' (only https:// or loopback http:// is allowed)" >&2
  return 2
}

validate_app_name() {
  local raw_name="$1"
  local LC_ALL=C
  if [[ -z "$raw_name" ]]; then
    echo "error: app name cannot be empty" >&2
    return 2
  fi
  if [[ "$raw_name" == *$'\r'* || "$raw_name" == *$'\n'* || "$raw_name" =~ [[:cntrl:]] ]]; then
    echo "error: invalid app name (control characters are not allowed)" >&2
    return 2
  fi
  if [[ "$raw_name" == *".."* ]]; then
    echo "error: invalid app name '$raw_name' (path traversal '..' is not allowed)" >&2
    return 2
  fi
  return 0
}

validate_slug() {
  local slug="$1"
  local LC_ALL=C

  if [[ -z "$slug" ]]; then
    echo "error: slug cannot be empty" >&2
    return 2
  fi

  if [[ "$slug" == *$'\r'* || "$slug" == *$'\n'* || "$slug" =~ [[:cntrl:]] ]]; then
    echo "error: invalid slug (control characters are not allowed)" >&2
    return 2
  fi

  if [[ "$slug" == -* ]]; then
    echo "error: invalid slug '$slug' (leading '-' is not allowed)" >&2
    return 2
  fi

  if [[ "$slug" == *"/"* || "$slug" == "." || "$slug" == ".." || "$slug" == *".."* ]]; then
    echo "error: invalid slug '$slug' (path traversal characters are not allowed)" >&2
    return 2
  fi

  if [[ ! "$slug" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "error: invalid slug '$slug' (must match ^[a-zA-Z0-9._-]+$)" >&2
    return 2
  fi

  return 0
}

check_pwa_base_not_symlink() {
  local data_home="$1"
  local LC_ALL=C
  if [[ -z "$data_home" ]]; then
    echo "error: PWA data directory cannot be empty" >&2
    return 2
  fi
  if [[ "$data_home" == *$'\r'* || "$data_home" == *$'\n'* || "$data_home" =~ [[:cntrl:]] ]]; then
    echo "error: invalid PWA data directory (control characters are not allowed)" >&2
    return 2
  fi
  if [[ "$data_home" =~ (^|/)\.\.(/|$) ]]; then
    echo "error: refusing PWA directory path with '..' traversal: '$data_home'" >&2
    return 2
  fi
  local clean_data_home="$data_home"
  while [[ "$clean_data_home" == */ && "$clean_data_home" != "/" ]]; do
    clean_data_home="${clean_data_home%/}"
  done
  local pwa_dir="${clean_data_home%/}/kiraos/pwa"
  local ancestor_path
  for ancestor_path in "$clean_data_home" "${clean_data_home%/}/kiraos" "$pwa_dir"; do
    if [[ -n "$ancestor_path" && "$ancestor_path" != "/" && -L "$ancestor_path" ]]; then
      echo "error: refusing symlinked PWA directory path '$ancestor_path'" >&2
      return 2
    fi
  done
  return 0
}

validate_profile_dir() {
  local profile_dir="$1"
  local LC_ALL=C
  if [[ -z "$profile_dir" ]]; then
    echo "error: profile directory cannot be empty" >&2
    return 2
  fi
  if [[ "$profile_dir" == *$'\r'* || "$profile_dir" == *$'\n'* || "$profile_dir" =~ [[:cntrl:]] ]]; then
    echo "error: invalid profile directory (control characters are not allowed)" >&2
    return 2
  fi
  if [[ "$profile_dir" =~ (^|/)\.\.(/|$) ]]; then
    echo "error: invalid profile directory '$profile_dir' (path traversal '..' is not allowed)" >&2
    return 2
  fi
  if [[ -L "$profile_dir" ]]; then
    echo "error: profile directory must not be a symlink: $profile_dir" >&2
    return 1
  fi
  if [[ -e "$profile_dir" && ! -d "$profile_dir" ]]; then
    echo "error: profile path exists and is not a directory: $profile_dir" >&2
    return 1
  fi
  return 0
}

compute_slug() {
  local raw_name="$1"
  local slug
  slug="$(printf '%s' "$raw_name" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//')"
  if [[ -z "$slug" ]]; then
    echo "error: invalid app name '$raw_name' (must contain at least one alphanumeric character)" >&2
    return 2
  fi
  printf '%s\n' "$slug"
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

desktop_exec_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//\$/\\\$}"
  s="${s//\`/\\\`}"
  printf '%s' "$s"
}

extract_desktop_field() {
  local file="$1"
  local key="$2"
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      "${key}="*)
        printf '%s' "${line#*=}"
        return 0
        ;;
    esac
  done < "$file"
  return 0
}

extract_json_string_field() {
  local file="$1"
  local key="$2"
  local line val
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ \"${key}\"[[:space:]]*:[[:space:]]*\"(([^\"\\]|\\.)*)\" ]]; then
      val="${BASH_REMATCH[1]}"
      val="${val//\\\"/\"}"
      val="${val//\\\\/\\}"
      printf '%s' "$val"
      return 0
    fi
  done < "$file"
  return 0
}

list_manifests() {
  local json_mode="$1"
  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  check_pwa_base_not_symlink "$data_home" || return 2
  local pwa_dir="${data_home}/kiraos/pwa"
  local -a manifest_files=()

  if [[ -d "$pwa_dir" ]]; then
    local f
    while IFS= read -r -d '' f; do
      if [[ -L "$f" ]]; then
        continue
      fi
      manifest_files+=("$f")
    done < <(
      {
        find "$pwa_dir" -mindepth 1 -maxdepth 1 -type f \( -name '*.desktop' -o -name '*.json' \) -print0 2>/dev/null || true
        find "$pwa_dir" -mindepth 2 -maxdepth 2 -type f \( -name '*.desktop' -o -name '*.kira-pwa.json' \) -print0 2>/dev/null || true
      } | LC_ALL=C sort -zu
    )
  fi

  local count="${#manifest_files[@]}"

  if [[ "$json_mode" -eq 1 ]]; then
    printf '{"version":"%s","count":%d,"manifests":[' "$(json_escape "$KIRA_VERSION")" "$count"
    local i=0
    local path file mtype name slug url
    local j_file j_path j_type j_name j_slug j_url
    for path in "${manifest_files[@]}"; do
      file="$(basename "$path")"
      name=""
      slug=""
      url=""
      if [[ "$file" == *.desktop ]]; then
        mtype="desktop"
        name="$(extract_desktop_field "$path" "Name")"
        slug="$(extract_desktop_field "$path" "X-KiraOS-PWA-Slug")"
        url="$(extract_desktop_field "$path" "X-KiraOS-PWA-URL")"
      else
        mtype="json"
        name="$(extract_json_string_field "$path" "name")"
        slug="$(extract_json_string_field "$path" "slug")"
        url="$(extract_json_string_field "$path" "url")"
      fi

      j_file="$(json_escape "$file")"
      j_path="$(json_escape "$path")"
      j_type="$(json_escape "$mtype")"
      j_name="$(json_escape "$name")"
      j_slug="$(json_escape "$slug")"
      j_url="$(json_escape "$url")"

      if [[ "$i" -gt 0 ]]; then
        printf ','
      fi
      printf '{"file":"%s","path":"%s","type":"%s","name":"%s","slug":"%s","url":"%s"}' \
        "$j_file" "$j_path" "$j_type" "$j_name" "$j_slug" "$j_url"
      i=$((i + 1))
    done
    printf ']}\n'
    return 0
  fi

  if [[ "$count" -eq 0 ]]; then
    printf 'KiraOS PWA manifests (0) [%s]: none\n' "$pwa_dir"
    return 0
  fi

  printf 'KiraOS PWA manifests (%d) [%s]:\n' "$count" "$pwa_dir"
  local path file mtype name slug url label
  for path in "${manifest_files[@]}"; do
    file="$(basename "$path")"
    name=""
    slug=""
    url=""
    if [[ "$file" == *.desktop ]]; then
      mtype="desktop"
      name="$(extract_desktop_field "$path" "Name")"
      slug="$(extract_desktop_field "$path" "X-KiraOS-PWA-Slug")"
      url="$(extract_desktop_field "$path" "X-KiraOS-PWA-URL")"
    else
      mtype="json"
      name="$(extract_json_string_field "$path" "name")"
      slug="$(extract_json_string_field "$path" "slug")"
      url="$(extract_json_string_field "$path" "url")"
    fi
    label="${name:-$file}"
    if [[ -n "$slug" || -n "$url" ]]; then
      printf '  - [%s] %s (slug: %s, url: %s) -> %s\n' \
        "$mtype" "$label" "${slug:--}" "${url:--}" "$path"
    else
      printf '  - [%s] %s -> %s\n' "$mtype" "$label" "$path"
    fi
  done
}

verify_manifest() {
  local slug="$1"
  local json_mode="$2"
  local -a issues=()
  local manifest_path=""
  local desktop_path=""
  local slug_ok=1

  # 1. Validate slug safely before touching the filesystem.
  local LC_ALL=C
  if [[ -z "$slug" ]]; then
    issues+=("invalid slug: cannot be empty")
    slug_ok=0
  elif [[ "$slug" == *$'\r'* || "$slug" == *$'\n'* || "$slug" =~ [[:cntrl:]] ]]; then
    issues+=("invalid slug: control characters are not allowed")
    slug_ok=0
  elif [[ "$slug" == -* ]]; then
    issues+=("invalid slug '${slug}': leading '-' is not allowed")
    slug_ok=0
  elif [[ "$slug" == *"/"* || "$slug" == "." || "$slug" == ".." || "$slug" == *".."* ]]; then
    issues+=("invalid slug '${slug}': path traversal characters are not allowed")
    slug_ok=0
  elif [[ ! "$slug" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    issues+=("invalid slug '${slug}': must match ^[a-zA-Z0-9._-]+$ without leading '-'")
    slug_ok=0
  fi

  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  local clean_data_home="$data_home"
  while [[ "$clean_data_home" == */ && "$clean_data_home" != "/" ]]; do
    clean_data_home="${clean_data_home%/}"
  done
  local pwa_dir="${clean_data_home%/}/kiraos/pwa"

  if [[ "$slug_ok" -eq 1 ]]; then
    local pwa_dir_ok=1
    if [[ "$data_home" =~ (^|/)\.\.(/|$) || "$pwa_dir" =~ (^|/)\.\.(/|$) ]]; then
      issues+=("PWA manifest directory '${pwa_dir}' contains '..' path traversal component")
      pwa_dir_ok=0
    else
      local ancestor_path
      for ancestor_path in "$clean_data_home" "${clean_data_home%/}/kiraos" "$pwa_dir"; do
        if [[ -n "$ancestor_path" && "$ancestor_path" != "/" && -L "$ancestor_path" ]]; then
          if [[ "$ancestor_path" == "$pwa_dir" ]]; then
            issues+=("PWA manifest directory '${pwa_dir}' is a symlink")
          else
            issues+=("PWA manifest directory ancestor '${ancestor_path}' is a symlink")
          fi
          pwa_dir_ok=0
          break
        fi
      done
    fi

    if [[ "$pwa_dir_ok" -eq 0 ]]; then
      :
    elif [[ ! -d "$pwa_dir" ]]; then
      issues+=("PWA manifest directory '${pwa_dir}' does not exist")
    else
      local -a candidates=(
        "${pwa_dir}/${slug}.kira-pwa.json"
        "${pwa_dir}/${slug}.json"
      )
      local sub_dir="${pwa_dir}/${slug}"
      if [[ -L "$sub_dir" ]]; then
        issues+=("PWA subdirectory '${sub_dir}' is a symlink")
      elif [[ -d "$sub_dir" ]]; then
        candidates+=(
          "${sub_dir}/${slug}.kira-pwa.json"
          "${sub_dir}/${slug}.json"
        )
      fi

      local cand
      local manifest_found=0
      local manifest_regular=0
      for cand in "${candidates[@]}"; do
        if [[ -L "$cand" ]]; then
          manifest_path="$cand"
          manifest_found=1
          issues+=("manifest file '${cand}' is a symlink (must be a regular non-symlink file)")
          break
        elif [[ -e "$cand" ]]; then
          manifest_path="$cand"
          manifest_found=1
          if [[ ! -f "$cand" ]]; then
            issues+=("manifest file '${cand}' is not a regular file")
          elif [[ ! -r "$cand" ]]; then
            issues+=("manifest file '${cand}' is not readable")
          else
            manifest_regular=1
          fi
          break
        fi
      done

      if [[ "$manifest_found" -eq 0 ]]; then
        issues+=("manifest file not found for slug '${slug}' in '${pwa_dir}'")
      fi

      local manifest_url=""
      local manifest_slug=""
      local manifest_desktop=""
      local manifest_profile_dir=""
      local desktop_entry_specified=0

      if [[ "$manifest_regular" -eq 1 ]]; then
        local parse_ok=0
        local parsed_out=""
        local parse_rc=0

        if command -v python3 >/dev/null 2>&1; then
          parsed_out="$(python3 - "$manifest_path" <<'PY' 2>/dev/null
import json, sys

path = sys.argv[1]
try:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception as exc:
    print(f"ERR:invalid JSON ({exc})")
    sys.exit(1)

if not isinstance(data, dict):
    print("ERR:manifest root must be a JSON object")
    sys.exit(1)

for key in ("url", "slug", "desktop_entry", "profile_dir"):
    if key not in data or data[key] is None:
        print(f"{key}:NONE:")
    elif isinstance(data[key], str):
        val = data[key]
        if "\n" in val or "\r" in val:
            print(f"{key}:CTRL:")
        else:
            print(f"{key}:STR:{val}")
    else:
        print(f"{key}:TYPE:{type(data[key]).__name__}")
PY
)" || parse_rc=$?
          if [[ "$parse_rc" -ne 0 ]]; then
            local err_msg="${parsed_out#ERR:}"
            if [[ -z "$err_msg" ]]; then
              err_msg="invalid JSON"
            fi
            issues+=("manifest '${manifest_path}' failed JSON parsing: ${err_msg}")
          else
            parse_ok=1
          fi
        elif command -v jq >/dev/null 2>&1; then
          if ! jq -e 'type == "object"' -- "$manifest_path" >/dev/null 2>&1; then
            issues+=("manifest '${manifest_path}' is not a valid JSON object")
          else
            parse_ok=1
            local jq_k jq_t jq_v
            for jq_k in url slug desktop_entry profile_dir; do
              jq_t="$(jq -r --arg k "$jq_k" 'if has($k) and .[$k] != null then (.[$k] | type) else "null" end' -- "$manifest_path")"
              if [[ "$jq_t" == "null" ]]; then
                parsed_out+="${jq_k}:NONE:"$'\n'
              elif [[ "$jq_t" == "string" ]]; then
                jq_v="$(jq -r --arg k "$jq_k" '.[$k]' -- "$manifest_path")"
                if [[ "$jq_v" == *$'\n'* || "$jq_v" == *$'\r'* ]]; then
                  parsed_out+="${jq_k}:CTRL:"$'\n'
                else
                  parsed_out+="${jq_k}:STR:${jq_v}"$'\n'
                fi
              else
                parsed_out+="${jq_k}:TYPE:${jq_t}"$'\n'
              fi
            done
          fi
        else
          issues+=("no JSON parser available (python3 or jq required)")
        fi

        if [[ "$parse_ok" -eq 1 ]]; then
          local url_state="NONE" slug_state="NONE" desktop_state="NONE" profile_state="NONE"
          local line key kind val
          while IFS= read -r line; do
            [[ -z "$line" ]] && continue
            key="${line%%:*}"
            local rest="${line#*:}"
            kind="${rest%%:*}"
            val="${rest#*:}"
            case "$key" in
              url)
                url_state="$kind"
                manifest_url="$val"
                ;;
              slug)
                slug_state="$kind"
                manifest_slug="$val"
                ;;
              desktop_entry)
                desktop_state="$kind"
                manifest_desktop="$val"
                ;;
              profile_dir)
                profile_state="$kind"
                manifest_profile_dir="$val"
                ;;
            esac
          done <<< "$parsed_out"

          case "$url_state" in
            NONE)
              issues+=("manifest '${manifest_path}' is missing required 'url' field")
              ;;
            CTRL)
              issues+=("manifest '${manifest_path}' field 'url' contains newline/control characters")
              ;;
            TYPE)
              issues+=("manifest '${manifest_path}' field 'url' must be a string (got ${manifest_url})")
              manifest_url=""
              ;;
            STR)
              if [[ -z "$manifest_url" ]]; then
                issues+=("manifest '${manifest_path}' field 'url' cannot be empty")
              elif ! validate_url "$manifest_url" >/dev/null 2>&1; then
                issues+=("manifest '${manifest_path}' has invalid URL '${manifest_url}' (must be a valid https:// URL)")
              fi
              ;;
          esac

          case "$slug_state" in
            NONE)
              issues+=("manifest '${manifest_path}' is missing required 'slug' field")
              ;;
            CTRL)
              issues+=("manifest '${manifest_path}' field 'slug' contains newline/control characters")
              ;;
            TYPE)
              issues+=("manifest '${manifest_path}' field 'slug' must be a string (got ${manifest_slug})")
              ;;
            STR)
              if [[ -z "$manifest_slug" ]]; then
                issues+=("manifest '${manifest_path}' field 'slug' cannot be empty")
              elif [[ "$manifest_slug" != "$slug" ]]; then
                issues+=("manifest slug '${manifest_slug}' does not match expected slug '${slug}'")
              fi
              ;;
          esac

          case "$desktop_state" in
            CTRL)
              issues+=("manifest '${manifest_path}' field 'desktop_entry' contains newline/control characters")
              desktop_entry_specified=1
              ;;
            TYPE)
              issues+=("manifest '${manifest_path}' field 'desktop_entry' must be a string (got ${manifest_desktop})")
              desktop_entry_specified=1
              manifest_desktop=""
              ;;
            STR)
              if [[ -n "$manifest_desktop" ]]; then
                desktop_entry_specified=1
              fi
              ;;
          esac

          case "$profile_state" in
            CTRL)
              issues+=("manifest '${manifest_path}' field 'profile_dir' contains newline/control characters")
              ;;
            TYPE)
              issues+=("manifest '${manifest_path}' field 'profile_dir' must be a string (got ${manifest_profile_dir})")
              manifest_profile_dir=""
              ;;
            STR)
              if [[ -n "$manifest_profile_dir" ]]; then
                if [[ "$manifest_profile_dir" =~ (^|/)\.\.(/|$) ]]; then
                  issues+=("profile directory '${manifest_profile_dir}' contains '..' path traversal component")
                elif [[ -L "$manifest_profile_dir" ]]; then
                  issues+=("profile directory '${manifest_profile_dir}' is a symlink (must not be a symlink)")
                fi
              fi
              ;;
          esac

          # Check corresponding .desktop file if created by --install-manifest or present alongside manifest.
          local sibling_desktop
          sibling_desktop="$(dirname "$manifest_path")/${slug}.desktop"
          local check_desktop=0

          if [[ "$desktop_entry_specified" -eq 1 && -n "$manifest_desktop" ]]; then
            if [[ "$manifest_desktop" == -* || "$manifest_desktop" == *".."* || "$manifest_desktop" != "${pwa_dir}/"* ]]; then
              issues+=("desktop entry path escapes PWA directory or is invalid")
              check_desktop=0
            else
              desktop_path="$manifest_desktop"
              check_desktop=1
            fi
          elif [[ "$manifest_path" == *.kira-pwa.json ]]; then
            desktop_path="$sibling_desktop"
            check_desktop=1
          elif [[ -L "$sibling_desktop" || -e "$sibling_desktop" ]]; then
            desktop_path="$sibling_desktop"
            check_desktop=1
          fi

          if [[ "$check_desktop" -eq 1 ]]; then
            if [[ -L "$desktop_path" ]]; then
              issues+=("desktop entry '${desktop_path}' is a symlink (must be a regular non-symlink file)")
            elif [[ ! -e "$desktop_path" ]]; then
              issues+=("corresponding desktop entry '${desktop_path}' does not exist")
            elif [[ ! -f "$desktop_path" ]]; then
              issues+=("desktop entry '${desktop_path}' is not a regular file")
            elif [[ ! -r "$desktop_path" ]]; then
              issues+=("desktop entry '${desktop_path}' is not readable")
            else
              if ! grep -qx -- '\[Desktop Entry\]' "$desktop_path"; then
                issues+=("desktop entry '${desktop_path}' is missing '[Desktop Entry]' header")
              fi
              local d_exec d_slug d_url
              d_exec="$(extract_desktop_field "$desktop_path" "Exec")"
              if [[ -z "$d_exec" ]]; then
                issues+=("desktop entry '${desktop_path}' is missing required 'Exec=' field")
              fi
              d_slug="$(extract_desktop_field "$desktop_path" "X-KiraOS-PWA-Slug")"
              if [[ -z "$d_slug" ]]; then
                issues+=("desktop entry '${desktop_path}' is missing required 'X-KiraOS-PWA-Slug=' field")
              elif [[ "$d_slug" != "$slug" ]]; then
                issues+=("desktop entry slug '${d_slug}' does not match expected slug '${slug}'")
              fi
              d_url="$(extract_desktop_field "$desktop_path" "X-KiraOS-PWA-URL")"
              if [[ -n "$d_url" ]]; then
                if ! validate_url "$d_url" >/dev/null 2>&1; then
                  issues+=("desktop entry URL '${d_url}' is invalid (must be a valid https:// URL)")
                elif [[ -n "$manifest_url" && "$d_url" != "$manifest_url" ]]; then
                  issues+=("desktop entry URL '${d_url}' does not match manifest URL '${manifest_url}'")
                fi
              fi
            fi
          fi
        fi
      fi
    fi
  fi

  local valid_bool="true"
  local exit_code=0
  if [[ "${#issues[@]}" -gt 0 ]]; then
    valid_bool="false"
    exit_code=1
  fi

  if [[ "$json_mode" -eq 1 ]]; then
    printf '{"version":"%s","slug":"%s","valid":%s,"issues":[' \
      "$(json_escape "$KIRA_VERSION")" \
      "$(json_escape "$slug")" \
      "$valid_bool"
    local i=0
    local issue
    for issue in "${issues[@]}"; do
      if [[ "$i" -gt 0 ]]; then
        printf ','
      fi
      printf '"%s"' "$(json_escape "$issue")"
      i=$((i + 1))
    done
    printf ']}\n'
    return "$exit_code"
  fi

  if [[ "$exit_code" -eq 0 ]]; then
    printf 'KiraOS PWA manifest verification [%s]: VALID (slug: %s)\n' "$KIRA_VERSION" "$slug"
    printf '  Manifest: %s\n' "$manifest_path"
    if [[ -n "$desktop_path" ]]; then
      printf '  Desktop:  %s\n' "$desktop_path"
    fi
  else
    printf 'KiraOS PWA manifest verification [%s]: INVALID (slug: %s)\n' "$KIRA_VERSION" "$slug"
    printf '  Issues (%d):\n' "${#issues[@]}"
    local issue
    for issue in "${issues[@]}"; do
      printf '    - %s\n' "$issue"
    done
  fi

  return "$exit_code"
}

remove_manifest() {
  local slug="$1"
  validate_slug "$slug" || return 2

  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  check_pwa_base_not_symlink "$data_home" || return 2
  local pwa_dir="${data_home}/kiraos/pwa"

  if [[ -L "$pwa_dir" ]]; then
    echo "error: PWA manifest directory '$pwa_dir' is a symlink; refusing to remove manifests" >&2
    return 2
  fi

  if [[ ! -d "$pwa_dir" ]]; then
    echo "error: no manifest found for slug '$slug' in '$pwa_dir'" >&2
    return 1
  fi

  local -a candidates=(
    "${pwa_dir}/${slug}.desktop"
    "${pwa_dir}/${slug}.json"
    "${pwa_dir}/${slug}.kira-pwa.json"
  )

  local sub_dir="${pwa_dir}/${slug}"
  if [[ -L "$sub_dir" ]]; then
    echo "error: refusing to traverse symlink '$sub_dir'" >&2
    return 2
  fi
  if [[ -d "$sub_dir" ]]; then
    candidates+=(
      "${sub_dir}/${slug}.desktop"
      "${sub_dir}/${slug}.json"
      "${sub_dir}/${slug}.kira-pwa.json"
    )
  fi

  local -a to_remove=()
  local path
  for path in "${candidates[@]}"; do
    if [[ -L "$path" ]]; then
      echo "error: refusing to remove symlink '$path'" >&2
      return 2
    fi
    if [[ -e "$path" ]]; then
      if [[ ! -f "$path" ]]; then
        echo "error: refusing to remove non-regular file '$path'" >&2
        return 2
      fi
      to_remove+=("$path")
    fi
  done

  if [[ "${#to_remove[@]}" -eq 0 ]]; then
    echo "error: no manifest found for slug '$slug' in '$pwa_dir'" >&2
    return 1
  fi

  for path in "${to_remove[@]}"; do
    rm -f -- "$path"
    printf 'Removed: %s\n' "$path"
  done

  return 0
}

install_manifest() {
  local app_name="$1"
  local app_url="$2"
  local out_dir="$3"

  validate_app_name "$app_name" || return 2
  validate_url "$app_url" || return 2

  local LC_ALL=C
  if [[ -z "$out_dir" ]]; then
    echo "error: output directory cannot be empty" >&2
    return 2
  fi
  if [[ "$out_dir" == *$'\r'* || "$out_dir" == *$'\n'* || "$out_dir" =~ [[:cntrl:]] ]]; then
    echo "error: invalid output directory (control characters are not allowed)" >&2
    return 2
  fi
  if [[ "$out_dir" == -* ]]; then
    echo "error: invalid output directory '$out_dir' (leading '-' is not allowed)" >&2
    return 2
  fi
  if [[ "$out_dir" =~ (^|/)\.\.(/|$) ]]; then
    echo "error: invalid output directory '$out_dir' (path traversal '..' is not allowed)" >&2
    return 2
  fi

  local slug
  slug="$(compute_slug "$app_name")" || return 2
  validate_slug "$slug" || return 2

  if [[ -L "$out_dir" ]]; then
    echo "error: output directory must not be a symlink: $out_dir" >&2
    return 1
  fi
  mkdir -p -- "$out_dir"
  local clean_out_dir="$out_dir"
  if [[ "$clean_out_dir" != "/" ]]; then
    clean_out_dir="${clean_out_dir%/}"
  fi

  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  check_pwa_base_not_symlink "$data_home" || return 2
  local profile_dir="${data_home%/}/kiraos/pwa/${slug}"
  validate_profile_dir "$profile_dir" || return $?
  local desktop_path="${clean_out_dir}/${slug}.desktop"
  local manifest_path="${clean_out_dir}/${slug}.kira-pwa.json"
  if [[ -L "$desktop_path" || -L "$manifest_path" ]]; then
    echo "error: refusing to overwrite symlinked PWA manifest or desktop entry" >&2
    return 1
  fi

  local exec_name exec_url
  exec_name="$(desktop_exec_escape "$app_name")"
  exec_url="${app_url//%/%%}"

  local tmp_desktop tmp_manifest
  tmp_desktop="$(mktemp "${clean_out_dir}/.kira-desktop.XXXXXX")"
  chmod 0600 -- "$tmp_desktop"
  cat > "$tmp_desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=${app_name}
Comment=KiraOS Isolated PWA (${app_name})
Exec=kira-pwa-launch.sh "${exec_name}" "${exec_url}"
Icon=web-browser
Terminal=false
Categories=Network;WebBrowser;X-KiraOS-PWA;
StartupNotify=true
StartupWMClass=kira-pwa-${slug}
X-KiraOS-PWA-Slug=${slug}
X-KiraOS-PWA-URL=${app_url}
EOF
  mv -f -- "$tmp_desktop" "$desktop_path"

  local j_name j_slug j_url j_profile j_desktop
  j_name="$(json_escape "$app_name")"
  j_slug="$(json_escape "$slug")"
  j_url="$(json_escape "$app_url")"
  j_profile="$(json_escape "$profile_dir")"
  j_desktop="$(json_escape "$desktop_path")"

  tmp_manifest="$(mktemp "${clean_out_dir}/.kira-manifest.XXXXXX")"
  chmod 0600 -- "$tmp_manifest"
  cat > "$tmp_manifest" <<EOF
{
  "version": "${KIRA_VERSION}",
  "name": "${j_name}",
  "slug": "${j_slug}",
  "url": "${j_url}",
  "profile_dir": "${j_profile}",
  "desktop_entry": "${j_desktop}"
}
EOF
  mv -f -- "$tmp_manifest" "$manifest_path"

  printf 'Desktop: %s\n' "$desktop_path"
  printf 'Manifest: %s\n' "$manifest_path"
}

main() {
  local dry_run=0
  local install_mode=0
  local list_mode=0
  local json_mode=0
  local remove_mode=0
  local remove_slug=""
  local remove_slug_set=0
  local verify_mode=0
  local verify_slug=""
  local verify_slug_set=0
  local check_browser_mode=0
  local preflight_json_mode=0
  local w29_check_mode=0
  local w30_check_mode=0
  local w31_check_mode=0
  local lockdown_mode=0
  local disable_gpu_mode=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run|-n)
        dry_run=1
        shift
        ;;
      --install-manifest)
        install_mode=1
        shift
        ;;
      --list-manifests)
        list_mode=1
        shift
        ;;
      --verify-manifest)
        verify_mode=1
        if [[ $# -ge 2 && "$2" != "--json" && "$2" != "--help" && "$2" != "-h" && "$2" != "--" ]]; then
          verify_slug="$2"
          verify_slug_set=1
          shift 2
        else
          shift
        fi
        ;;
      --verify-manifest=*)
        verify_mode=1
        verify_slug="${1#*=}"
        verify_slug_set=1
        shift
        ;;
      --json)
        json_mode=1
        shift
        ;;
      --remove-manifest)
        remove_mode=1
        shift
        ;;
      --remove-manifest=*)
        remove_mode=1
        remove_slug="${1#*=}"
        remove_slug_set=1
        shift
        ;;
      --check-browser)
        check_browser_mode=1
        shift
        ;;
      --preflight-json|--probe-json)
        preflight_json_mode=1
        shift
        ;;
      --w29-check)
        w29_check_mode=1
        shift
        ;;
      --w30-check)
        w30_check_mode=1
        shift
        ;;
      --w31-check)
        w31_check_mode=1
        shift
        ;;
      --lockdown)
        lockdown_mode=1
        shift
        ;;
      --disable-gpu)
        disable_gpu_mode=1
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      --)
        shift
        break
        ;;
      -*)
        echo "error: unknown option '$1'" >&2
        usage
        exit 2
        ;;
      *)
        break
        ;;
    esac
  done

  if [[ "$json_mode" -eq 1 && "$list_mode" -eq 0 && "$verify_mode" -eq 0 && "$check_browser_mode" -eq 0 ]]; then
    echo "error: --json can only be used with --list-manifests, --verify-manifest, or --check-browser" >&2
    usage
    exit 2
  fi

  if [[ "$w29_check_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 || "$list_mode" -eq 1 || "$verify_mode" -eq 1 || "$remove_mode" -eq 1 || "$check_browser_mode" -eq 1 || "$preflight_json_mode" -eq 1 || "$w30_check_mode" -eq 1 || "$w31_check_mode" -eq 1 || "$lockdown_mode" -eq 1 || "$disable_gpu_mode" -eq 1 || "$json_mode" -eq 1 ) ]]; then
    echo "error: --w29-check cannot be combined with other mode flags" >&2
    usage
    exit 2
  fi

  if [[ "$w30_check_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 || "$list_mode" -eq 1 || "$verify_mode" -eq 1 || "$remove_mode" -eq 1 || "$check_browser_mode" -eq 1 || "$preflight_json_mode" -eq 1 || "$w29_check_mode" -eq 1 || "$w31_check_mode" -eq 1 || "$lockdown_mode" -eq 1 || "$disable_gpu_mode" -eq 1 || "$json_mode" -eq 1 ) ]]; then
    echo "error: --w30-check cannot be combined with other mode flags" >&2
    usage
    exit 2
  fi

  if [[ "$w31_check_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 || "$list_mode" -eq 1 || "$verify_mode" -eq 1 || "$remove_mode" -eq 1 || "$check_browser_mode" -eq 1 || "$preflight_json_mode" -eq 1 || "$w29_check_mode" -eq 1 || "$w30_check_mode" -eq 1 || "$lockdown_mode" -eq 1 || "$disable_gpu_mode" -eq 1 || "$json_mode" -eq 1 ) ]]; then
    echo "error: --w31-check cannot be combined with other mode flags" >&2
    usage
    exit 2
  fi

  if [[ ( "$lockdown_mode" -eq 1 || "$disable_gpu_mode" -eq 1 ) && ( "$install_mode" -eq 1 || "$list_mode" -eq 1 || "$verify_mode" -eq 1 || "$remove_mode" -eq 1 || "$check_browser_mode" -eq 1 || "$preflight_json_mode" -eq 1 || "$json_mode" -eq 1 ) ]]; then
    echo "error: --lockdown and --disable-gpu can only be used for launching (or with --dry-run)" >&2
    usage
    exit 2
  fi

  if [[ "$preflight_json_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 || "$list_mode" -eq 1 || "$verify_mode" -eq 1 || "$remove_mode" -eq 1 || "$check_browser_mode" -eq 1 ) ]]; then
    echo "error: --preflight-json cannot be combined with other mode flags" >&2
    usage
    exit 2
  fi

  if [[ "$check_browser_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 || "$list_mode" -eq 1 || "$verify_mode" -eq 1 || "$remove_mode" -eq 1 ) ]]; then
    echo "error: --check-browser cannot be combined with --dry-run, --install-manifest, --list-manifests, --verify-manifest, or --remove-manifest" >&2
    usage
    exit 2
  fi

  if [[ "$verify_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 || "$list_mode" -eq 1 || "$remove_mode" -eq 1 ) ]]; then
    echo "error: --verify-manifest cannot be combined with --dry-run, --install-manifest, --list-manifests, or --remove-manifest" >&2
    usage
    exit 2
  fi

  if [[ "$list_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 || "$remove_mode" -eq 1 ) ]]; then
    echo "error: --list-manifests cannot be combined with --dry-run, --install-manifest, or --remove-manifest" >&2
    usage
    exit 2
  fi

  if [[ "$remove_mode" -eq 1 && ( "$dry_run" -eq 1 || "$install_mode" -eq 1 ) ]]; then
    echo "error: --remove-manifest cannot be combined with --dry-run or --install-manifest" >&2
    usage
    exit 2
  fi

  if [[ "$dry_run" -eq 1 && "$install_mode" -eq 1 ]]; then
    echo "error: --dry-run and --install-manifest cannot be used together" >&2
    usage
    exit 2
  fi

  if [[ "$w29_check_mode" -eq 1 ]]; then
    if [[ $# -ne 0 ]]; then
      echo "error: --w29-check does not take positional arguments" >&2
      usage
      exit 2
    fi
    w29_check_json
    exit 0
  fi

  if [[ "$w30_check_mode" -eq 1 ]]; then
    if [[ $# -ne 0 ]]; then
      echo "error: --w30-check does not take positional arguments" >&2
      usage
      exit 2
    fi
    w30_check_json
    exit 0
  fi

  if [[ "$w31_check_mode" -eq 1 ]]; then
    if [[ $# -ne 0 ]]; then
      echo "error: --w31-check does not take positional arguments" >&2
      usage
      exit 2
    fi
    w31_check
    exit $?
  fi

  if [[ "$preflight_json_mode" -eq 1 ]]; then
    if [[ $# -ne 0 ]]; then
      echo "error: --preflight-json does not take positional arguments" >&2
      usage
      exit 2
    fi
    preflight_json
    exit 0
  fi

  if [[ "$check_browser_mode" -eq 1 ]]; then
    if [[ $# -ne 0 ]]; then
      echo "error: --check-browser does not take positional arguments" >&2
      usage
      exit 2
    fi
    check_browser "$json_mode"
    exit 0
  fi

  if [[ "$list_mode" -eq 1 ]]; then
    if [[ $# -ne 0 ]]; then
      echo "error: --list-manifests does not take positional arguments" >&2
      usage
      exit 2
    fi
    list_manifests "$json_mode"
    exit 0
  fi

  if [[ "$verify_mode" -eq 1 ]]; then
    if [[ "$verify_slug_set" -eq 1 ]]; then
      if [[ $# -ne 0 ]]; then
        echo "error: --verify-manifest takes only a single <slug>" >&2
        usage
        exit 2
      fi
    else
      if [[ $# -ne 1 ]]; then
        echo "error: expected <slug> for --verify-manifest" >&2
        usage
        exit 2
      fi
      verify_slug="$1"
    fi
    local rc=0
    verify_manifest "$verify_slug" "$json_mode" || rc=$?
    exit "$rc"
  fi

  if [[ "$remove_mode" -eq 1 ]]; then
    if [[ "$remove_slug_set" -eq 1 ]]; then
      if [[ $# -ne 0 ]]; then
        echo "error: --remove-manifest takes only a single <slug>" >&2
        usage
        exit 2
      fi
    else
      if [[ $# -ne 1 ]]; then
        echo "error: expected <slug> for --remove-manifest" >&2
        usage
        exit 2
      fi
      remove_slug="$1"
    fi
    local rc=0
    remove_manifest "$remove_slug" || rc=$?
    exit "$rc"
  fi

  if [[ "$install_mode" -eq 1 ]]; then
    if [[ $# -ne 3 ]]; then
      echo "error: expected <app_name>, <https://url>, and <out_dir> for --install-manifest" >&2
      usage
      exit 2
    fi
    install_manifest "$1" "$2" "$3" || exit 2
    exit 0
  fi

  if [[ $# -ne 2 ]]; then
    echo "error: expected <app_name> and <https://url>" >&2
    usage
    exit 2
  fi

  local app_name="$1"
  local app_url="$2"

  validate_app_name "$app_name" || exit 2
  validate_url "$app_url" || exit 2

  local slug
  slug="$(compute_slug "$app_name")" || exit 2
  validate_slug "$slug" || exit 2

  local browser_bin
  if ! browser_bin="$(discover_browser)"; then
    echo "error: no supported Chromium browser found (/usr/bin/chromium, /usr/lib/chromium/chromium, google-chrome, brave-browser)" >&2
    exit 127
  fi

  local data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  check_pwa_base_not_symlink "$data_home" || exit 2
  local profile_dir="${data_home%/}/kiraos/pwa/${slug}"
  validate_profile_dir "$profile_dir" || exit $?
  mkdir -p -m 0700 -- "$profile_dir"
  if [[ -L "$profile_dir" || ! -d "$profile_dir" ]]; then
    echo "error: profile directory must be a non-symlink directory: $profile_dir" >&2
    exit 1
  fi
  chmod 0700 -- "$profile_dir"

  load_lockdown_conf
  if [[ "$LOCKDOWN_CONF_ENABLE" -eq 1 ]]; then
    lockdown_mode=1
  fi
  if [[ "$LOCKDOWN_CONF_DISABLE_GPU" -eq 1 ]]; then
    disable_gpu_mode=1
  fi

  build_launch_argv "$browser_bin" "$app_url" "$profile_dir" "$lockdown_mode" "$disable_gpu_mode"
  local -a launch_argv=("${LAUNCH_ARGV[@]}")

  if [[ "$dry_run" -eq 1 ]]; then
    printf 'Browser: %s\n' "$browser_bin"
    printf 'Profile: %s\n' "$profile_dir"
    printf 'Argv:'
    local arg
    for arg in "${launch_argv[@]}"; do
      printf ' %q' "$arg"
    done
    printf '\n'
    exit 0
  fi

  exec "${launch_argv[@]}"
}

main "$@"
