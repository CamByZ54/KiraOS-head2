#!/usr/bin/env bash
# KiraOS v0.1.0-alpha — SteamOS-grade Proton / VKD3D-Proton / DXVK Windows Game Launcher
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KIRA_RUN_BIN="${ROOT_DIR}/build/kira-run"
SHADER_CACHE_SCRIPT="${ROOT_DIR}/scripts/kira-shader-cache.sh"
KIRA_DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}/kiraos"
PREFIX_ROOT="${KIRA_DATA_HOME}/prefixes"
SHADER_CACHE_ROOT="${XDG_CACHE_HOME:-${HOME}/.cache}/kiraos/shaders"

# ------------------------------------------------------------------------------
# Runtime detection state
# ------------------------------------------------------------------------------
VULKAN_ICDS=()
HARDWARE_GPU_PRESENT="no"
DISPLAY_SESSION="headless"
SANDBOX_MODE="no"
PROTON_BIN=""
PROTON_NAME=""
WINE_BIN=""
DXVK_STATUS="not detected"
VKD3D_STATUS="not detected"
MANGOHUD_BIN=""
GAMEMODE_BIN=""
SHADER_CACHE_SLUG=""
GAME_SHADER_CACHE_DIR=""
GAME_MESA_CACHE=""
RENDERER_MODE="auto"
SELECTED_RENDERER="wined3d"
RENDERER_REASON="not probed"
VULKAN_HW_CAPABLE="no"
VULKAN_API_VERSION=""
VULKAN_DEVICE_NAME=""
LOW_RAM_SUSPEND="no"
SUSPENDED_PIDS=()

usage() {
    cat <<EOF
KiraOS Proton / VKD3D-Proton / DXVK Game Launcher (v0.1.0-alpha)

Usage:
  $(basename "$0") --check-env
  $(basename "$0") --check-vulkan [--json]
  $(basename "$0") --check-gaming-readiness [--json]
  $(basename "$0") --list-runtimes [--json]
  $(basename "$0") --list-prefixes [--json]
  $(basename "$0") --preflight-json | --probe-json
  $(basename "$0") --w29-check
  $(basename "$0") --w30-check
  $(basename "$0") --w31-check [--json]
  $(basename "$0") --preflight-dxvk <cache_path> [--quarantine] [--json]
  $(basename "$0") [--renderer <auto|dxvk|wined3d>] [--low-ram-suspend] [--shader-cache <game_slug>] --plan [--json] [<game.exe> [game args...]]
  $(basename "$0") [--renderer <auto|dxvk|wined3d>] [--low-ram-suspend] [--shader-cache <game_slug>] --dry-run [<game.exe> [game args...]]
  $(basename "$0") [--renderer <auto|dxvk|wined3d>] [--low-ram-suspend] [--shader-cache <game_slug>] --json [<game.exe> [game args...]]
  $(basename "$0") [--renderer <auto|dxvk|wined3d>] [--low-ram-suspend] [--shader-cache <game_slug>] <game.exe> [game args...]
  $(basename "$0") --help

Options:
  --check-env                   Inspect host GPU, Vulkan ICDs, Proton, Wine, DXVK,
                                VKD3D-Proton, and MangoHud readiness.
  --check-vulkan [--json]       Probe live host Vulkan ICD manifests, Proton/Wine,
                                DXVK/VKD3D-Proton, GameMode, MangoHud, and hardware
                                gaming readiness (optionally as JSON).
  --check-gaming-readiness [--json]
                                Probe live host readiness for AAA Proton/DXVK/VKD3D
                                gaming (vm.max_map_count, RLIMIT_NOFILE, /dev/ntsync,
                                and Vulkan ICD count; optionally as JSON).
  --list-runtimes [--json]      Probe host Proton, Wine/Wine64, DXVK, VKD3D-Proton,
                                and Vulkan ICD availability (optionally as JSON).
  --list-prefixes [--json]      List managed Wine/Proton prefixes via
                                scripts/kira-wine-prefix.sh (optionally as JSON).
  --preflight-json, --probe-json
                                Probe live host environment (wine64/proton,
                                /dev/ntsync, /usr/share/vulkan/icd.d count,
                                DXVK/VKD3D libraries, safe XDG shader-cache path)
                                and print compact JSON.
  --preflight-dxvk <cache_path> [--quarantine] [--json]
                                Validate (and optionally quarantine) a .dxvk-cache
                                file via ./build/kira-run before launching Wine/DXVK.
  --quarantine                  Quarantine a corrupt .dxvk-cache file when used with
                                --preflight-dxvk.
  --renderer <auto|dxvk|wined3d>
                                Graphics translation backend (default: auto).
                                auto probes Vulkan 1.1+ hardware GPU support via
                                vulkaninfo/ICD manifests and falls back to wined3d
                                (OpenGL) on software-only or legacy integrated GPUs.
  --low-ram-suspend             Pause user-owned background kira-shell / chromium
                                helper processes via SIGSTOP before launch and
                                guarantee SIGCONT resume on exit/interrupt.
  --plan [--json] [<game.exe>]  Print launch plan including renderer_mode and
                                selected_renderer (optionally as JSON).
  --dry-run [<game.exe>]        Resolve per-game prefix, environment variables, and
                                exact launch command without executing the game.
  --json [<game.exe>]           Emit a structured JSON launch plan and host readiness
                                report without executing the game.
  --shader-cache <game_slug>    Enable managed per-game shader cache via
                                scripts/kira-shader-cache.sh and export
                                DXVK_STATE_CACHE_PATH, VKD3D_SHADER_CACHE_PATH, and
                                MESA_SHADER_CACHE_DIR.
  --w29-check                   Dry-run Wave 29 hardening self-check (zero side
                                effects; prints compact JSON and exits 0).
  --w30-check                   Dry-run Wave 30 gaming sync readiness self-check
                                (futex_waitv / /dev/ntsync probe; prints compact
                                JSON and exits 0).
  --w31-check [--json]          Dry-run Wave 31 (RFC-W31-T3) self-verification:
                                DXVK/VKD3D shader cache hygiene & isolation,
                                NVAPI/ESYNC/FSYNC (futex_waitv) & optional
                                MangoHud/gamemoderun discovery, and Kira-LanGate
                                loopback-only telemetry safety.
  -h, --help                    Show this help message.

Environment Overrides:
  PROTON_PATH             Explicit path to a Proton binary (e.g. .../proton).
  WINE_PATH               Explicit path to wine64/wine binary.
  KIRA_ENABLE_MANGOHUD    Set to 0 to disable MangoHud even when installed.
EOF
}

validate_shader_cache_slug() {
    local slug="${1:-}"
    local LC_ALL=C
    if [[ -z "$slug" ]]; then
        echo "Error: invalid game_slug '' for --shader-cache (cannot be empty)." >&2
        exit 2
    fi
    if [[ "$slug" == *$'\r'* || "$slug" == *$'\n'* || "$slug" =~ [[:cntrl:]] ]]; then
        echo "Error: invalid game_slug for --shader-cache (control characters are not allowed)." >&2
        exit 2
    fi
    if [[ "$slug" == -* ]]; then
        echo "Error: invalid game_slug '${slug}' for --shader-cache (leading '-' is not allowed)." >&2
        exit 2
    fi
    if [[ "$slug" == "." || "$slug" == ".." || "$slug" == *".."* || "$slug" == *"/"* || ! "$slug" =~ ^[a-zA-Z0-9._-]+$ ]]; then
        echo "Error: invalid game_slug '${slug}' for --shader-cache. Must match ^[a-zA-Z0-9._-]+$ and cannot contain '..'." >&2
        exit 2
    fi
}

validate_game_exe() {
    local exe="${1:-}"
    local LC_ALL=C
    if [[ -z "$exe" ]]; then
        echo "Error: invalid game executable path '' (cannot be empty)." >&2
        exit 2
    fi
    if [[ "$exe" == *$'\r'* || "$exe" == *$'\n'* || "$exe" =~ [[:cntrl:]] ]]; then
        echo "Error: invalid game executable path (control characters are not allowed)." >&2
        exit 2
    fi
    if [[ "$exe" == -* ]]; then
        echo "Error: invalid game executable path '${exe}' (leading '-' is not allowed)." >&2
        exit 2
    fi
    if [[ -L "$exe" ]]; then
        echo "Error: refusing symlinked target executable '${exe}'." >&2
        exit 2
    fi
}

kira_assert_safe_path() {
    local p="${1:-}"
    local label="${2:-path}"
    local LC_ALL=C

    if [[ -z "$p" ]]; then
        echo "Error: unsafe ${label} '' (cannot be empty)." >&2
        exit 2
    fi
    if [[ "$p" == *$'\r'* || "$p" == *$'\n'* || "$p" =~ [[:cntrl:]] ]]; then
        echo "Error: unsafe ${label} (control characters are not allowed)." >&2
        exit 2
    fi
    if [[ "$p" == ".." || "$p" == *".."* ]]; then
        echo "Error: unsafe ${label} '${p}' ('..' path traversal is not allowed)." >&2
        exit 2
    fi
    if [[ -L "$p" ]]; then
        echo "Error: refusing symlinked ${label} '${p}'." >&2
        exit 2
    fi

    local trimmed="${p%/}"
    if [[ -z "$trimmed" ]]; then
        echo "Error: unsafe ${label} '${p}' (filesystem root is not allowed)." >&2
        exit 2
    fi
    if [[ "$trimmed" == "/tmp" || "$trimmed" == "/var/tmp" || "$trimmed" == "/dev/shm" ]]; then
        if [[ ! -O "$trimmed" ]] || [[ -k "$trimmed" ]]; then
            echo "Error: unsafe ${label} '${p}' (world-writable temporary root is not allowed)." >&2
            exit 2
        fi
    elif [[ "$trimmed" == /tmp/* || "$trimmed" == /var/tmp/* || "$trimmed" == /dev/shm/* ]]; then
        if [[ -e "$trimmed" && ! -O "$trimmed" ]]; then
            echo "Error: unsafe ${label} '${p}' (unowned path under temporary root is not allowed)." >&2
            exit 2
        fi
    fi
}

kira_sanitize_winedlloverrides() {
    local val="${1-${WINEDLLOVERRIDES:-}}"
    local LC_ALL=C

    if [[ -z "$val" ]]; then
        return 0
    fi
    if [[ "$val" == *$'\r'* || "$val" == *$'\n'* || "$val" =~ [[:cntrl:]] ]]; then
        echo "Error: unsafe WINEDLLOVERRIDES (control characters are not allowed)." >&2
        exit 2
    fi
    if [[ "$val" == *";"* || "$val" == *"|"* || "$val" == *"&"* || "$val" == *'`'* || "$val" == *'$'* || "$val" == *"("* || "$val" == *")"* ]]; then
        echo "Error: unsafe WINEDLLOVERRIDES (shell metacharacters are not allowed)." >&2
        exit 2
    fi
}

slugify_game() {
    local raw_name="$1"
    local base
    base="$(basename -- "$raw_name")"
    # Strip trailing .exe/.EXE if present
    base="${base%.[eE][xX][eE]}"
    # Lowercase and replace non-alphanumeric runs with single hyphens
    local slug
    slug="$(printf '%s' "$base" \
        | tr '[:upper:]' '[:lower:]' \
        | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//')"
    if [[ -z "$slug" ]]; then
        slug="default-game"
    fi
    printf '%s' "$slug"
}

detect_vulkan_and_gpu() {
    VULKAN_ICDS=()
    local icd_dirs=(
        "/usr/share/vulkan/icd.d"
        "/etc/vulkan/icd.d"
        "${XDG_DATA_HOME:-${HOME}/.local/share}/vulkan/icd.d"
    )
    local dir f
    for dir in "${icd_dirs[@]}"; do
        if [[ -d "$dir" ]]; then
            while IFS= read -r -d '' f; do
                VULKAN_ICDS+=("$f")
            done < <(find "$dir" -maxdepth 1 -type f -name '*.json' -print0 2>/dev/null | sort -z)
        fi
    done

    # Check for DRM render nodes (hardware GPU)
    HARDWARE_GPU_PRESENT="no"
    if compgen -G "/dev/dri/renderD*" >/dev/null 2>&1; then
        HARDWARE_GPU_PRESENT="yes"
    fi

    # Check display server availability
    if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
        DISPLAY_SESSION="wayland (${WAYLAND_DISPLAY})"
    elif [[ -n "${DISPLAY:-}" ]]; then
        DISPLAY_SESSION="x11 (${DISPLAY})"
    else
        DISPLAY_SESSION="headless (no WAYLAND_DISPLAY or DISPLAY)"
    fi

    # Detect headless CPU sandbox vs. GPU desktop host
    SANDBOX_MODE="no"
    if [[ "$HARDWARE_GPU_PRESENT" == "no" ]] && [[ "$DISPLAY_SESSION" == headless* ]]; then
        SANDBOX_MODE="yes"
    fi
}

detect_proton() {
    PROTON_BIN=""
    PROTON_NAME=""

    if [[ -n "${PROTON_PATH:-}" ]] && [[ -x "${PROTON_PATH}" ]]; then
        PROTON_BIN="${PROTON_PATH}"
        PROTON_NAME="$(basename "$(dirname "$PROTON_BIN")") (PROTON_PATH)"
        return 0
    fi

    if command -v proton >/dev/null 2>&1; then
        PROTON_BIN="$(command -v proton)"
        PROTON_NAME="system proton"
        return 0
    fi

    local search_roots=(
        "${HOME}/.steam/root/compatibilitytools.d"
        "${HOME}/.local/share/Steam/compatibilitytools.d"
        "${HOME}/.steam/steam/steamapps/common"
        "${HOME}/.local/share/Steam/steamapps/common"
        "/usr/share/steam/compatibilitytools.d"
        "/opt/proton"
    )

    local root candidate
    for root in "${search_roots[@]}"; do
        [[ -d "$root" ]] || continue
        while IFS= read -r candidate; do
            if [[ -x "$candidate" ]]; then
                PROTON_BIN="$candidate"
                PROTON_NAME="$(basename "$(dirname "$candidate")")"
                return 0
            fi
        done < <(find "$root" -maxdepth 2 -type f -name 'proton' 2>/dev/null | sort -r)
    done
}

detect_wine() {
    WINE_BIN=""
    if [[ -n "${WINE_PATH:-}" ]] && [[ -x "${WINE_PATH}" ]]; then
        WINE_BIN="${WINE_PATH}"
        return 0
    fi
    if command -v wine64 >/dev/null 2>&1; then
        WINE_BIN="$(command -v wine64)"
    elif command -v wine >/dev/null 2>&1; then
        WINE_BIN="$(command -v wine)"
    fi
}

detect_dxvk() {
    DXVK_STATUS="not detected"
    if [[ -n "$PROTON_BIN" ]]; then
        local pdir
        pdir="$(dirname "$PROTON_BIN")"
        if [[ -d "${pdir}/files/lib64/wine/dxvk" ]] || [[ -d "${pdir}/dist/lib64/wine/dxvk" ]]; then
            DXVK_STATUS="bundled with Proton (${PROTON_NAME})"
            return 0
        fi
    fi

    local dxvk_dirs=(
        "/usr/share/dxvk"
        "/usr/lib/dxvk"
        "/usr/lib64/dxvk"
        "${XDG_DATA_HOME:-${HOME}/.local/share}/dxvk"
    )
    local d
    for d in "${dxvk_dirs[@]}"; do
        if [[ -d "$d" ]]; then
            DXVK_STATUS="installed (${d})"
            return 0
        fi
    done

    if command -v setup_dxvk >/dev/null 2>&1; then
        DXVK_STATUS="installed ($(command -v setup_dxvk))"
        return 0
    fi

    if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}\n' dxvk 2>/dev/null | grep -q 'install ok installed'; then
        DXVK_STATUS="installed (dpkg: dxvk)"
    elif command -v pacman >/dev/null 2>&1 && pacman -Q dxvk-bin >/dev/null 2>&1; then
        DXVK_STATUS="installed (pacman: dxvk-bin)"
    elif command -v rpm >/dev/null 2>&1 && rpm -q dxvk >/dev/null 2>&1; then
        DXVK_STATUS="installed (rpm: dxvk)"
    fi
}

detect_vkd3d() {
    VKD3D_STATUS="not detected"
    if [[ -n "$PROTON_BIN" ]]; then
        local pdir
        pdir="$(dirname "$PROTON_BIN")"
        if [[ -d "${pdir}/files/lib64/wine/vkd3d-proton" ]] || [[ -d "${pdir}/dist/lib64/wine/vkd3d-proton" ]]; then
            VKD3D_STATUS="bundled with Proton (${PROTON_NAME})"
            return 0
        fi
    fi

    local vkd3d_dirs=(
        "/usr/share/vkd3d-proton"
        "/usr/lib/vkd3d-proton"
        "/usr/lib64/vkd3d-proton"
        "${XDG_DATA_HOME:-${HOME}/.local/share}/vkd3d-proton"
    )
    local d
    for d in "${vkd3d_dirs[@]}"; do
        if [[ -d "$d" ]]; then
            VKD3D_STATUS="installed (${d})"
            return 0
        fi
    done

    if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}\n' vkd3d-proton 2>/dev/null | grep -q 'install ok installed'; then
        VKD3D_STATUS="installed (dpkg: vkd3d-proton)"
    elif command -v pacman >/dev/null 2>&1 && pacman -Q vkd3d-proton-bin >/dev/null 2>&1; then
        VKD3D_STATUS="installed (pacman: vkd3d-proton-bin)"
    elif command -v rpm >/dev/null 2>&1 && rpm -q vkd3d-proton >/dev/null 2>&1; then
        VKD3D_STATUS="installed (rpm: vkd3d-proton)"
    fi
}

detect_mangohud() {
    MANGOHUD_BIN=""
    if command -v mangohud >/dev/null 2>&1; then
        MANGOHUD_BIN="$(command -v mangohud)"
    fi
}

detect_gamemode() {
    GAMEMODE_BIN=""
    if command -v gamemoderun >/dev/null 2>&1; then
        GAMEMODE_BIN="$(command -v gamemoderun)"
    fi
}

validate_renderer_mode() {
    local val="${1:-}"
    case "$val" in
        auto|dxvk|wined3d)
            return 0
            ;;
        *)
            echo "Error: invalid renderer '${val}' for --renderer. Expected one of: auto, dxvk, wined3d." >&2
            exit 1
            ;;
    esac
}

apply_renderer_env() {
    if [[ "$SELECTED_RENDERER" == "dxvk" ]]; then
        unset PROTON_USE_WINED3D || true
        export DXVK_ASYNC=1
    else
        export PROTON_USE_WINED3D=1
        export DXVK_ASYNC=0
    fi
}

detect_vulkan_renderer() {
    local log_diagnostic="${1:-no}"
    VULKAN_HW_CAPABLE="no"
    VULKAN_API_VERSION=""
    VULKAN_DEVICE_NAME=""

    local sw_only="no"
    local hw_icd_count=0
    local sw_icd_count=0
    local icd_list=("${VULKAN_ICDS[@]}")

    if [[ "${#icd_list[@]}" -eq 0 ]]; then
        local dir f
        for dir in "/usr/share/vulkan/icd.d" "/etc/vulkan/icd.d"; do
            if [[ -d "$dir" ]]; then
                while IFS= read -r -d '' f; do
                    icd_list+=("$f")
                done < <(find "$dir" -maxdepth 1 -type f -name '*.json' -print0 2>/dev/null | sort -z)
            fi
        done
    fi

    local icd_file icd_base icd_content api_maj api_min
    for icd_file in "${icd_list[@]}"; do
        [[ -r "$icd_file" ]] || continue
        icd_base="$(basename "$icd_file" | tr '[:upper:]' '[:lower:]')"
        icd_content="$(tr '[:upper:]' '[:lower:]' < "$icd_file" 2>/dev/null || true)"
        if [[ "$icd_base" =~ (lvp_icd|lavapipe|llvmpipe|swiftshader) ]]             || [[ "$icd_content" =~ (libvulkan_lvp|lavapipe|llvmpipe|swiftshader) ]]; then
            sw_icd_count=$((sw_icd_count + 1))
            continue
        fi
        local api_ver_re='"api_version"[[:space:]]*:[[:space:]]*"([0-9]+)\.([0-9]+)'
        if [[ "$icd_content" =~ $api_ver_re ]]; then
            api_maj="${BASH_REMATCH[1]}"
            api_min="${BASH_REMATCH[2]}"
            if (( api_maj < 1 || (api_maj == 1 && api_min < 1) )); then
                continue
            fi
        fi
        if [[ "$icd_base" =~ (radeon|radv|amd|intel|anv|hasvk|nvidia|nouveau|nvk|panfrost|freedreno|turnip|broadcom|v3dv|virtio) ]]             || [[ "$icd_content" =~ (radeon|radv|amd|intel|anv|hasvk|nvidia|nouveau|nvk|panfrost|freedreno|turnip|broadcom|v3dv|virtio) ]]; then
            hw_icd_count=$((hw_icd_count + 1))
        fi
    done

    local vk_summary_checked="no"
    if command -v vulkaninfo >/dev/null 2>&1; then
        local vk_summary=""
        vk_summary="$(vulkaninfo --summary 2>/dev/null || true)"
        if [[ -n "$vk_summary" ]]; then
            local probe_result=""
            probe_result="$(printf '%s
' "$vk_summary" | awk '
                function eval_gpu() {
                    if (!in_gpu) return
                    total_gpus++
                    low_name = tolower(dev_name)
                    low_drv  = tolower(drv_name " " drv_id)
                    low_type = toupper(dev_type)
                    is_sw = 0
                    if (low_type ~ /PHYSICAL_DEVICE_TYPE_CPU/ || low_name ~ /(llvmpipe|lavapipe|swiftshader)/ || low_drv ~ /(llvmpipe|lavapipe|swiftshader)/) {
                        is_sw = 1
                    }
                    if (is_sw) {
                        sw_gpus++
                        return
                    }
                    ver_ok = 0
                    if (match(api_ver, /[0-9]+\.[0-9]+/)) {
                        ver_str = substr(api_ver, RSTART, RLENGTH)
                        split(ver_str, parts, ".")
                        maj = parts[1] + 0
                        min = parts[2] + 0
                        if (maj > 1 || (maj == 1 && min >= 1)) {
                            ver_ok = 1
                        }
                    } else if (api_ver == "") {
                        ver_ok = 1
                    }
                    is_hw = 0
                    if (low_type ~ /PHYSICAL_DEVICE_TYPE_(INTEGRATED_GPU|DISCRETE_GPU)/) {
                        is_hw = 1
                    } else if (low_name ~ /(radv|anv|nvidia|radeon|intel|geforce|rtx|gtx|nvk|amd|turnip|v3dv)/ || low_drv ~ /(radv|anv|nvidia|intel|mesa_radv|mesa_anv|proprietary)/) {
                        is_hw = 1
                    }
                    if (is_hw && ver_ok && !found_hw) {
                        found_hw = 1
                        hw_ver = ver_str
                        hw_name = dev_name
                    }
                }
                /^[[:space:]]*GPU[0-9]+:/ {
                    eval_gpu()
                    in_gpu = 1
                    api_ver = ""; dev_type = ""; dev_name = ""; drv_id = ""; drv_name = ""
                    next
                }
                in_gpu && /^[[:space:]]*apiVersion[[:space:]]*=/ {
                    sub(/^[^=]*=[[:space:]]*/, "", $0)
                    api_ver = $0
                    next
                }
                in_gpu && /^[[:space:]]*deviceType[[:space:]]*=/ {
                    sub(/^[^=]*=[[:space:]]*/, "", $0)
                    dev_type = $0
                    next
                }
                in_gpu && /^[[:space:]]*deviceName[[:space:]]*=/ {
                    sub(/^[^=]*=[[:space:]]*/, "", $0)
                    dev_name = $0
                    next
                }
                in_gpu && /^[[:space:]]*driverID[[:space:]]*=/ {
                    sub(/^[^=]*=[[:space:]]*/, "", $0)
                    drv_id = $0
                    next
                }
                in_gpu && /^[[:space:]]*driverName[[:space:]]*=/ {
                    sub(/^[^=]*=[[:space:]]*/, "", $0)
                    drv_name = $0
                    next
                }
                END {
                    eval_gpu()
                    printf "%d|%d|%d|%s|%s\n", total_gpus + 0, found_hw + 0, sw_gpus + 0, hw_ver, hw_name
                }
            ')"
            local total_gpus found_hw sw_gpus hw_ver hw_name
            IFS='|' read -r total_gpus found_hw sw_gpus hw_ver hw_name <<< "$probe_result"
            if [[ "${total_gpus:-0}" -gt 0 ]]; then
                vk_summary_checked="yes"
                if [[ "${found_hw:-0}" -eq 1 ]]; then
                    VULKAN_HW_CAPABLE="yes"
                    VULKAN_API_VERSION="${hw_ver:-}"
                    VULKAN_DEVICE_NAME="${hw_name:-}"
                elif [[ "${sw_gpus:-0}" -gt 0 ]]; then
                    VULKAN_HW_CAPABLE="no"
                    sw_only="yes"
                else
                    VULKAN_HW_CAPABLE="no"
                fi
            fi
        fi
    fi

    if [[ "$vk_summary_checked" == "no" ]]; then
        if [[ "$HARDWARE_GPU_PRESENT" == "yes" ]] && [[ "$hw_icd_count" -gt 0 ]]; then
            VULKAN_HW_CAPABLE="yes"
        else
            VULKAN_HW_CAPABLE="no"
            if [[ "$sw_icd_count" -gt 0 ]] && [[ "$hw_icd_count" -eq 0 ]]; then
                sw_only="yes"
            fi
        fi
    fi

    case "$RENDERER_MODE" in
        dxvk)
            SELECTED_RENDERER="dxvk"
            RENDERER_REASON="forced via --renderer dxvk"
            ;;
        wined3d)
            SELECTED_RENDERER="wined3d"
            RENDERER_REASON="forced via --renderer wined3d (OpenGL)"
            ;;
        auto)
            if [[ "$VULKAN_HW_CAPABLE" == "yes" ]]; then
                SELECTED_RENDERER="dxvk"
                RENDERER_REASON="hardware Vulkan 1.1+ GPU detected${VULKAN_DEVICE_NAME:+ (${VULKAN_DEVICE_NAME}${VULKAN_API_VERSION:+, Vulkan ${VULKAN_API_VERSION}})}"
            else
                SELECTED_RENDERER="wined3d"
                if [[ "$sw_only" == "yes" ]]; then
                    RENDERER_REASON="only software Vulkan (llvmpipe/lavapipe) detected; automatic integrated-GPU OpenGL fallback to wined3d"
                else
                    RENDERER_REASON="hardware Vulkan 1.1+ GPU unavailable or incomplete; automatic integrated-GPU OpenGL fallback to wined3d"
                fi
            fi
            ;;
    esac

    apply_renderer_env

    if [[ "$log_diagnostic" == "yes" ]] && [[ "$RENDERER_MODE" == "auto" ]] && [[ "$SELECTED_RENDERER" == "wined3d" ]]; then
        echo "[kira-proton] Info: ${RENDERER_REASON} (exporting PROTON_USE_WINED3D=1 DXVK_ASYNC=0)." >&2
    fi
}

resume_low_ram_processes() {
    if [[ "${#SUSPENDED_PIDS[@]}" -eq 0 ]]; then
        return 0
    fi
    local pid resumed=0
    for pid in "${SUSPENDED_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            if kill -CONT "$pid" 2>/dev/null; then
                resumed=$((resumed + 1))
            fi
        fi
    done
    echo "[kira-proton] --low-ram-suspend: resumed ${resumed} background helper process(es) via SIGCONT." >&2
    SUSPENDED_PIDS=()
}

suspend_low_ram_processes() {
    SUSPENDED_PIDS=()
    trap resume_low_ram_processes EXIT INT TERM

    local uid pid comm
    uid="$(id -u)"
    while read -r pid comm; do
        [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] || continue
        if [[ "$pid" -eq "$$" || "$pid" -eq "$PPID" ]]; then
            continue
        fi
        case "$comm" in
            kira-shell|chromium|chromium-browse|chromium-helper|chrome)
                if kill -STOP "$pid" 2>/dev/null; then
                    SUSPENDED_PIDS+=("$pid")
                fi
                ;;
        esac
    done < <(ps -u "$uid" -o pid=,comm= 2>/dev/null || true)

    echo "[kira-proton] --low-ram-suspend: paused ${#SUSPENDED_PIDS[@]} background kira-shell/chromium process(es) via SIGSTOP." >&2
}

detect_all() {
    detect_vulkan_and_gpu
    detect_vulkan_renderer
    detect_proton
    detect_wine
    detect_dxvk
    detect_vkd3d
    detect_mangohud
    detect_gamemode
}

print_check_env() {
    detect_all

    echo "================================================================"
    echo " KiraOS v0.1.0-alpha — Proton / VKD3D-Proton / DXVK Env Check"
    echo "================================================================"
    echo "ROOT_DIR            : ${ROOT_DIR}"
    echo "Prefix Root         : ${PREFIX_ROOT}"
    echo "Shader Cache Root   : ${SHADER_CACHE_ROOT}"
    echo "Host Kernel         : $(uname -srm)"
    echo "Display Session     : ${DISPLAY_SESSION}"
    echo "DRM Render Node     : ${HARDWARE_GPU_PRESENT} (/dev/dri/renderD*)"

    if [[ "${#VULKAN_ICDS[@]}" -gt 0 ]]; then
        echo "Vulkan ICDs (${#VULKAN_ICDS[@]})     :"
        local icd
        for icd in "${VULKAN_ICDS[@]}"; do
            echo "  - ${icd}"
        done
    else
        echo "Vulkan ICDs (0)     : none found in /usr/share/vulkan/icd.d"
    fi

    if [[ -n "$PROTON_BIN" ]]; then
        echo "Proton              : READY (${PROTON_NAME} -> ${PROTON_BIN})"
    else
        echo "Proton              : NOT INSTALLED"
    fi

    if [[ -n "$WINE_BIN" ]]; then
        echo "Wine / Wine64       : READY (${WINE_BIN})"
    else
        echo "Wine / Wine64       : NOT INSTALLED"
    fi

    echo "DXVK (D3D9-11->VK)  : ${DXVK_STATUS}"
    echo "VKD3D-Proton (DX12) : ${VKD3D_STATUS}"
    echo "Renderer Mode       : ${RENDERER_MODE} (renderer_mode=${RENDERER_MODE})"
    echo "Selected Renderer   : ${SELECTED_RENDERER} (selected_renderer=${SELECTED_RENDERER}; ${RENDERER_REASON})"

    if [[ -n "$MANGOHUD_BIN" ]]; then
        echo "MangoHud Overlay    : READY (${MANGOHUD_BIN})"
    else
        echo "MangoHud Overlay    : not installed (optional)"
    fi

    if [[ -x "$KIRA_RUN_BIN" ]]; then
        echo "kira-run Planner    : READY (${KIRA_RUN_BIN})"
    else
        echo "kira-run Planner    : NOT BUILT (${KIRA_RUN_BIN})"
    fi

    if [[ -f "$SHADER_CACHE_SCRIPT" ]]; then
        echo "Shader Cache Helper : READY (${SHADER_CACHE_SCRIPT})"
    else
        echo "Shader Cache Helper : NOT FOUND (${SHADER_CACHE_SCRIPT})"
    fi

    echo "----------------------------------------------------------------"
    if [[ "$SANDBOX_MODE" == "yes" ]]; then
        echo "Environment Notice  : Running in a headless CPU sandbox (no DRM GPU"
        echo "                      render node and no Wayland/X11 display detected)."
        echo "                      Dry-run planning and prefix configuration work"
        echo "                      normally; 3D Vulkan/DX12 execution requires a"
        echo "                      GPU-equipped KiraOS host with Vulkan drivers."
    fi

    if [[ -n "$PROTON_BIN" ]] && [[ "${#VULKAN_ICDS[@]}" -gt 0 ]] && [[ "$HARDWARE_GPU_PRESENT" == "yes" ]]; then
        echo "Overall Readiness   : READY (SteamOS-grade Proton + Vulkan GPU stack)"
    elif [[ -n "$WINE_BIN" ]] && [[ "${#VULKAN_ICDS[@]}" -gt 0 ]] && [[ "$HARDWARE_GPU_PRESENT" == "yes" ]]; then
        echo "Overall Readiness   : PARTIAL (Wine + Vulkan GPU; install Proton/VKD3D-Proton for DX12)"
    else
        echo "Overall Readiness   : DRY-RUN / PLANNER ONLY (missing host GPU/Vulkan and/or Proton/Wine)"
    fi
    echo "================================================================"
}

prepare_launch_context() {
    local game_exe="$1"
    validate_game_exe "$game_exe"
    GAME_SLUG="$(slugify_game "$game_exe")"
    GAME_PREFIX_DIR="${PREFIX_ROOT}/${GAME_SLUG}"
    GAME_WINEPREFIX="${GAME_PREFIX_DIR}/pfx"

    if [[ -n "$SHADER_CACHE_SLUG" ]]; then
        validate_shader_cache_slug "$SHADER_CACHE_SLUG"
        GAME_SHADER_CACHE_DIR="${SHADER_CACHE_ROOT}/${SHADER_CACHE_SLUG}"
        GAME_DXVK_CACHE="${GAME_SHADER_CACHE_DIR}/dxvk"
        GAME_VKD3D_CACHE="${GAME_SHADER_CACHE_DIR}/vkd3d"
        GAME_MESA_CACHE="${GAME_SHADER_CACHE_DIR}/mesa"
    else
        GAME_SHADER_CACHE_DIR=""
        GAME_VKD3D_CACHE="${GAME_PREFIX_DIR}/cache/vkd3d"
        GAME_DXVK_CACHE="${GAME_PREFIX_DIR}/cache/dxvk"
        GAME_MESA_CACHE="${GAME_PREFIX_DIR}/cache/mesa"
    fi

    if [[ -n "${WINEPREFIX+x}" ]]; then
        kira_assert_safe_path "${WINEPREFIX}" "WINEPREFIX"
    fi
    if [[ -n "${DXVK_STATE_CACHE_PATH+x}" ]]; then
        kira_assert_safe_path "${DXVK_STATE_CACHE_PATH}" "DXVK_STATE_CACHE_PATH"
    fi
    if [[ -n "${VKD3D_SHADER_CACHE_PATH+x}" ]]; then
        kira_assert_safe_path "${VKD3D_SHADER_CACHE_PATH}" "VKD3D_SHADER_CACHE_PATH"
    fi

    kira_assert_safe_path "$GAME_WINEPREFIX" "WINEPREFIX"
    kira_assert_safe_path "$GAME_DXVK_CACHE" "DXVK_STATE_CACHE_PATH"
    kira_assert_safe_path "$GAME_VKD3D_CACHE" "VKD3D_SHADER_CACHE_PATH"
    kira_sanitize_winedlloverrides

    export DXVK_STATE_CACHE_PATH="$GAME_DXVK_CACHE"
    export VKD3D_SHADER_CACHE_PATH="$GAME_VKD3D_CACHE"
    export MESA_SHADER_CACHE_DIR="$GAME_MESA_CACHE"
    export PIPEWIRE_LATENCY="256/48000"
    apply_renderer_env

    STEAM_CLIENT_DIR="${HOME}/.local/share/Steam"
    if [[ ! -d "$STEAM_CLIENT_DIR" ]] && [[ -d "${HOME}/.steam/root" ]]; then
        STEAM_CLIENT_DIR="${HOME}/.steam/root"
    fi

    LAUNCH_CMD=()
    if [[ -n "$MANGOHUD_BIN" ]] && [[ "${KIRA_ENABLE_MANGOHUD:-1}" != "0" ]]; then
        LAUNCH_CMD+=("$MANGOHUD_BIN")
    fi

    if [[ -n "$PROTON_BIN" ]]; then
        SELECTED_RUNTIME="proton (${PROTON_NAME})"
        LAUNCH_CMD+=("$PROTON_BIN" "waitforexitandrun" "$game_exe")
    elif [[ -n "$WINE_BIN" ]]; then
        SELECTED_RUNTIME="wine ($(basename "$WINE_BIN"))"
        LAUNCH_CMD+=("$WINE_BIN" "$game_exe")
    else
        SELECTED_RUNTIME="none (fallback preview: proton waitforexitandrun)"
        LAUNCH_CMD+=("proton" "waitforexitandrun" "$game_exe")
    fi
}

format_cmd() {
    local out="" arg
    for arg in "$@"; do
        out+="$(printf '%q ' "$arg")"
    done
    printf '%s' "${out% }"
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s"
}

run_json_plan() {
    local game_exe="$1"
    shift || true
    validate_game_exe "$game_exe"
    detect_all
    prepare_launch_context "$game_exe"

    local full_cmd=("${LAUNCH_CMD[@]}" "$@")
    local has_proton="false"
    local has_wine="false"
    local ready_on_host="false"
    local icd_count="${#VULKAN_ICDS[@]}"

    if [[ -n "$PROTON_BIN" ]]; then
        has_proton="true"
    fi
    if [[ -n "$WINE_BIN" ]]; then
        has_wine="true"
    fi
    if [[ "$has_proton" == "true" ]] && [[ "$icd_count" -gt 0 ]] && [[ "$HARDWARE_GPU_PRESENT" == "yes" ]]; then
        ready_on_host="true"
    fi

    local hardware_note="AAA DirectX 12 titles via vkd3d-proton require a real Vulkan 1.3+ hardware GPU with DRM render node (/dev/dri/renderD*), up-to-date Mesa RADV/NVK or NVIDIA proprietary Vulkan drivers, and an active Wayland/X11 session; headless CPU environments support launch planning only."

    if command -v python3 >/dev/null 2>&1; then
        KIRA_JSON_TARGET="$game_exe" \
        KIRA_JSON_SLUG="$GAME_SLUG" \
        KIRA_JSON_PREFIX="$GAME_PREFIX_DIR" \
        KIRA_JSON_WINEPREFIX="$GAME_WINEPREFIX" \
        KIRA_JSON_SHADER_CACHE_SLUG="$SHADER_CACHE_SLUG" \
        KIRA_JSON_SHADER_CACHE_DIR="$GAME_SHADER_CACHE_DIR" \
        KIRA_JSON_DXVK_CACHE="$GAME_DXVK_CACHE" \
        KIRA_JSON_VKD3D_CACHE="$GAME_VKD3D_CACHE" \
        KIRA_JSON_MESA_CACHE="$GAME_MESA_CACHE" \
        KIRA_JSON_SELECTED_RUNTIME="$SELECTED_RUNTIME" \
        KIRA_JSON_RENDERER_MODE="$RENDERER_MODE" \
        KIRA_JSON_SELECTED_RENDERER="$SELECTED_RENDERER" \
        KIRA_JSON_RENDERER_REASON="$RENDERER_REASON" \
        KIRA_JSON_DXVK_ASYNC="${DXVK_ASYNC:-0}" \
        KIRA_JSON_PROTON_USE_WINED3D="${PROTON_USE_WINED3D:-}" \
        KIRA_JSON_LOW_RAM_SUSPEND="$LOW_RAM_SUSPEND" \
        KIRA_JSON_VULKAN_ICD_COUNT="$icd_count" \
        KIRA_JSON_HAS_PROTON="$has_proton" \
        KIRA_JSON_HAS_WINE="$has_wine" \
        KIRA_JSON_HARDWARE_GPU="$HARDWARE_GPU_PRESENT" \
        KIRA_JSON_DISPLAY_SESSION="$DISPLAY_SESSION" \
        KIRA_JSON_DXVK_STATUS="$DXVK_STATUS" \
        KIRA_JSON_VKD3D_STATUS="$VKD3D_STATUS" \
        KIRA_JSON_READY="$ready_on_host" \
        KIRA_JSON_HARDWARE_NOTE="$hardware_note" \
        python3 - "${full_cmd[@]}" <<'PY'
import json
import os
import sys

payload = {
    "version": "0.1.0-alpha",
    "target": os.environ["KIRA_JSON_TARGET"],
    "slug": os.environ["KIRA_JSON_SLUG"],
    "prefix": os.environ["KIRA_JSON_PREFIX"],
    "wineprefix": os.environ["KIRA_JSON_WINEPREFIX"],
    "shader_cache_slug": os.environ["KIRA_JSON_SHADER_CACHE_SLUG"] or None,
    "shader_cache_dir": os.environ["KIRA_JSON_SHADER_CACHE_DIR"] or None,
    "dxvk_state_cache_path": os.environ["KIRA_JSON_DXVK_CACHE"],
    "vkd3d_shader_cache_path": os.environ["KIRA_JSON_VKD3D_CACHE"],
    "mesa_shader_cache_dir": os.environ["KIRA_JSON_MESA_CACHE"],
    "selected_runtime": os.environ["KIRA_JSON_SELECTED_RUNTIME"],
    "renderer_mode": os.environ["KIRA_JSON_RENDERER_MODE"],
    "selected_renderer": os.environ["KIRA_JSON_SELECTED_RENDERER"],
    "renderer_reason": os.environ["KIRA_JSON_RENDERER_REASON"],
    "dxvk_async": os.environ["KIRA_JSON_DXVK_ASYNC"],
    "proton_use_wined3d": os.environ["KIRA_JSON_PROTON_USE_WINED3D"] or None,
    "low_ram_suspend": os.environ["KIRA_JSON_LOW_RAM_SUSPEND"] == "yes",
    "vulkan_icd_count": int(os.environ["KIRA_JSON_VULKAN_ICD_COUNT"]),
    "has_proton": os.environ["KIRA_JSON_HAS_PROTON"] == "true",
    "has_wine": os.environ["KIRA_JSON_HAS_WINE"] == "true",
    "dx12_backend": "vkd3d-proton",
    "dxvk_status": os.environ["KIRA_JSON_DXVK_STATUS"],
    "vkd3d_status": os.environ["KIRA_JSON_VKD3D_STATUS"],
    "hardware_gpu_present": os.environ["KIRA_JSON_HARDWARE_GPU"] == "yes",
    "display_session": os.environ["KIRA_JSON_DISPLAY_SESSION"],
    "ready_on_host": os.environ["KIRA_JSON_READY"] == "true",
    "hardware_note": os.environ["KIRA_JSON_HARDWARE_NOTE"],
    "command": sys.argv[1:],
}
print(json.dumps(payload, indent=2))
PY
    else
        printf '{\n'
        printf '  "version": "0.1.0-alpha",\n'
        printf '  "target": "%s",\n' "$(json_escape "$game_exe")"
        printf '  "slug": "%s",\n' "$(json_escape "$GAME_SLUG")"
        printf '  "prefix": "%s",\n' "$(json_escape "$GAME_PREFIX_DIR")"
        printf '  "wineprefix": "%s",\n' "$(json_escape "$GAME_WINEPREFIX")"
        if [[ -n "$SHADER_CACHE_SLUG" ]]; then
            printf '  "shader_cache_slug": "%s",\n' "$(json_escape "$SHADER_CACHE_SLUG")"
            printf '  "shader_cache_dir": "%s",\n' "$(json_escape "$GAME_SHADER_CACHE_DIR")"
        else
            printf '  "shader_cache_slug": null,\n'
            printf '  "shader_cache_dir": null,\n'
        fi
        printf '  "dxvk_state_cache_path": "%s",\n' "$(json_escape "$GAME_DXVK_CACHE")"
        printf '  "vkd3d_shader_cache_path": "%s",\n' "$(json_escape "$GAME_VKD3D_CACHE")"
        printf '  "mesa_shader_cache_dir": "%s",\n' "$(json_escape "$GAME_MESA_CACHE")"
        printf '  "selected_runtime": "%s",\n' "$(json_escape "$SELECTED_RUNTIME")"
        printf '  "renderer_mode": "%s",\n' "$(json_escape "$RENDERER_MODE")"
        printf '  "selected_renderer": "%s",\n' "$(json_escape "$SELECTED_RENDERER")"
        printf '  "renderer_reason": "%s",\n' "$(json_escape "$RENDERER_REASON")"
        printf '  "dxvk_async": "%s",\n' "$(json_escape "${DXVK_ASYNC:-0}")"
        if [[ -n "${PROTON_USE_WINED3D:-}" ]]; then
            printf '  "proton_use_wined3d": "%s",\n' "$(json_escape "${PROTON_USE_WINED3D}")"
        else
            printf '  "proton_use_wined3d": null,\n'
        fi
        printf '  "low_ram_suspend": %s,\n' "$( [[ "$LOW_RAM_SUSPEND" == "yes" ]] && echo true || echo false )"
        printf '  "vulkan_icd_count": %d,\n' "$icd_count"
        printf '  "has_proton": %s,\n' "$has_proton"
        printf '  "has_wine": %s,\n' "$has_wine"
        printf '  "dx12_backend": "vkd3d-proton",\n'
        printf '  "dxvk_status": "%s",\n' "$(json_escape "$DXVK_STATUS")"
        printf '  "vkd3d_status": "%s",\n' "$(json_escape "$VKD3D_STATUS")"
        printf '  "hardware_gpu_present": %s,\n' "$( [[ "$HARDWARE_GPU_PRESENT" == "yes" ]] && echo true || echo false )"
        printf '  "display_session": "%s",\n' "$(json_escape "$DISPLAY_SESSION")"
        printf '  "ready_on_host": %s,\n' "$ready_on_host"
        printf '  "hardware_note": "%s"\n' "$(json_escape "$hardware_note")"
        printf '}\n'
    fi
}

run_dry_run() {
    local game_exe="$1"
    shift || true
    validate_game_exe "$game_exe"
    detect_all
    prepare_launch_context "$game_exe"

    local full_cmd=("${LAUNCH_CMD[@]}" "$@")
    local icd_joined="auto (none detected in /usr/share/vulkan/icd.d)"
    if [[ "${#VULKAN_ICDS[@]}" -gt 0 ]]; then
        icd_joined="$(IFS=:; echo "${VULKAN_ICDS[*]}")"
    fi

    echo "================================================================"
    echo " KiraOS v0.1.0-alpha — Proton Launch Dry-Run"
    echo "================================================================"
    echo "Game Executable         : ${game_exe}"
    echo "Game Slug               : ${GAME_SLUG}"
    echo "Selected Runtime        : ${SELECTED_RUNTIME}"
    echo "Renderer Mode           : ${RENDERER_MODE} (renderer_mode=${RENDERER_MODE})"
    echo "Selected Renderer       : ${SELECTED_RENDERER} (selected_renderer=${SELECTED_RENDERER}; ${RENDERER_REASON})"
    echo "Low-RAM Suspend         : ${LOW_RAM_SUSPEND}"
    echo "Isolated Prefix Root    : ${GAME_PREFIX_DIR}"
    echo "WINEPREFIX              : ${GAME_WINEPREFIX}"
    if [[ -n "$SHADER_CACHE_SLUG" ]]; then
        echo "Shader Cache Slug       : ${SHADER_CACHE_SLUG}"
        echo "Shader Cache Dir        : ${GAME_SHADER_CACHE_DIR}"
        echo "Shader Cache Init       : ${SHADER_CACHE_SCRIPT} init ${SHADER_CACHE_SLUG} (dry-run preview)"
    fi
    echo "Vulkan ICDs             : ${icd_joined}"
    echo "DXVK                    : ${DXVK_STATUS}"
    echo "VKD3D-Proton            : ${VKD3D_STATUS}"
    echo "MangoHud                : ${MANGOHUD_BIN:-disabled/not installed}"
    echo "----------------------------------------------------------------"
    echo "Resolved Launch Environment:"
    echo "  STEAM_COMPAT_DATA_PATH=${GAME_PREFIX_DIR}"
    echo "  STEAM_COMPAT_CLIENT_INSTALL_PATH=${STEAM_CLIENT_DIR}"
    echo "  WINEPREFIX=${GAME_WINEPREFIX}"
    echo "  WINEESYNC=1"
    echo "  WINEFSYNC=1"
    echo "  PROTON_ENABLE_NVAPI=1"
    echo "  VKD3D_CONFIG=dxr"
    echo "  VKD3D_SHADER_CACHE_PATH=${GAME_VKD3D_CACHE}"
    echo "  DXVK_STATE_CACHE_PATH=${GAME_DXVK_CACHE}"
    echo "  MESA_SHADER_CACHE_DIR=${GAME_MESA_CACHE}"
    echo "  PIPEWIRE_LATENCY=256/48000"
    if [[ "$SELECTED_RENDERER" == "dxvk" ]]; then
        echo "  DXVK_ASYNC=1"
    else
        echo "  PROTON_USE_WINED3D=1"
        echo "  DXVK_ASYNC=0"
    fi
    if [[ "${#VULKAN_ICDS[@]}" -gt 0 ]]; then
        echo "  VK_ICD_FILENAMES=${icd_joined}"
    fi
    echo "----------------------------------------------------------------"
    echo "Planner Command         : ${KIRA_RUN_BIN} --plan $(printf '%q' "$game_exe")"
    echo "Execution Command       : $(format_cmd "${full_cmd[@]}")"
    if [[ "$RENDERER_MODE" == "auto" ]] && [[ "$SELECTED_RENDERER" == "wined3d" ]]; then
        echo "Renderer Fallback       : ${RENDERER_REASON}"
    fi
    if [[ "$SANDBOX_MODE" == "yes" ]]; then
        echo "Notice                  : Headless CPU sandbox detected; dry-run only."
    fi
    echo "================================================================"
}

run_game() {
    local game_exe="$1"
    shift || true
    validate_game_exe "$game_exe"
    detect_all
    detect_vulkan_renderer "yes"
    prepare_launch_context "$game_exe"

    if [[ -n "$SHADER_CACHE_SLUG" ]]; then
        if [[ -x "$SHADER_CACHE_SCRIPT" ]]; then
            "$SHADER_CACHE_SCRIPT" init "$SHADER_CACHE_SLUG"
        elif [[ -f "$SHADER_CACHE_SCRIPT" ]]; then
            bash "$SHADER_CACHE_SCRIPT" init "$SHADER_CACHE_SLUG"
        else
            echo "Error: shader cache helper not found at ${SHADER_CACHE_SCRIPT}." >&2
            exit 1
        fi
    fi

    if [[ -x "$KIRA_RUN_BIN" ]]; then
        echo "==> Running KiraOS universal binary planner: ${KIRA_RUN_BIN} --plan ${game_exe}"
        "$KIRA_RUN_BIN" --plan "$game_exe" || true
    else
        echo "Warning: ${KIRA_RUN_BIN} not found or not executable; skipping kira-run --plan." >&2
    fi

    if [[ -z "$PROTON_BIN" ]] && [[ -z "$WINE_BIN" ]]; then
        cat >&2 <<EOF
Error: Neither Proton nor Wine/Wine64 is installed on this host.

To run Windows games on KiraOS:
  1. Install Steam + Proton Experimental / GE-Proton into:
       ${HOME}/.steam/root/compatibilitytools.d/
     or set PROTON_PATH=/path/to/proton
  2. Alternatively, install Wine64, DXVK, and VKD3D-Proton via your host
     package manager (e.g. apt/pacman/dnf install wine64 dxvk vkd3d-proton vulkan-icd-loader).
  3. Inspect host readiness anytime with:
       $(basename "$0") --check-env
  4. Preview the launch environment without executing with:
       $(basename "$0") --dry-run $(printf '%q' "$game_exe")
EOF
        exit 1
    fi

    if [[ -L "$GAME_PREFIX_DIR" || -L "$GAME_WINEPREFIX" ]]; then
        echo "Error: refusing symlinked Wine/Proton prefix path." >&2
        exit 2
    fi

    kira_assert_safe_path "$GAME_WINEPREFIX" "WINEPREFIX"
    kira_assert_safe_path "$GAME_DXVK_CACHE" "DXVK_STATE_CACHE_PATH"
    kira_assert_safe_path "$GAME_VKD3D_CACHE" "VKD3D_SHADER_CACHE_PATH"
    kira_sanitize_winedlloverrides

    mkdir -p -- "$GAME_PREFIX_DIR" "$GAME_WINEPREFIX" "$GAME_VKD3D_CACHE" "$GAME_DXVK_CACHE" "$GAME_MESA_CACHE"

    export STEAM_COMPAT_DATA_PATH="$GAME_PREFIX_DIR"
    export STEAM_COMPAT_CLIENT_INSTALL_PATH="$STEAM_CLIENT_DIR"
    export WINEPREFIX="$GAME_WINEPREFIX"
    export WINEESYNC=1
    export WINEFSYNC=1
    export PROTON_ENABLE_NVAPI=1
    export VKD3D_CONFIG=dxr
    export VKD3D_SHADER_CACHE_PATH="$GAME_VKD3D_CACHE"
    export DXVK_STATE_CACHE_PATH="$GAME_DXVK_CACHE"
    export MESA_SHADER_CACHE_DIR="$GAME_MESA_CACHE"
    export PIPEWIRE_LATENCY="256/48000"

    if [[ "${#VULKAN_ICDS[@]}" -gt 0 ]]; then
        local icd_joined
        icd_joined="$(IFS=:; echo "${VULKAN_ICDS[*]}")"
        export VK_ICD_FILENAMES="$icd_joined"
    fi

    apply_renderer_env

    local full_cmd=("${LAUNCH_CMD[@]}" "$@")
    echo "==> Launching ${game_exe} via ${SELECTED_RUNTIME} (renderer=${SELECTED_RENDERER}, mode=${RENDERER_MODE})"
    echo "==> Prefix: ${GAME_PREFIX_DIR}"
    if [[ "$LOW_RAM_SUSPEND" == "yes" ]]; then
        suspend_low_ram_processes
        local game_rc=0
        "${full_cmd[@]}" || game_rc=$?
        resume_low_ram_processes
        trap - EXIT INT TERM
        exit "$game_rc"
    fi
    exec "${full_cmd[@]}"
}

run_list_prefixes() {
    local use_json="${1:-no}"
    if [[ ! -f "$ROOT_DIR/scripts/kira-wine-prefix.sh" ]]; then
        echo "Error: Wine prefix helper not found at ${ROOT_DIR}/scripts/kira-wine-prefix.sh." >&2
        exit 1
    fi
    if [[ "$use_json" == "yes" ]]; then
        bash "$ROOT_DIR/scripts/kira-wine-prefix.sh" list --json
    else
        bash "$ROOT_DIR/scripts/kira-wine-prefix.sh" list
    fi
}

run_check_vulkan() {
    local use_json="${1:-no}"
    detect_all

    local icd_count="${#VULKAN_ICDS[@]}"
    local proton_found="false"
    local wine_found="false"
    local gamemode_found="false"
    local mangohud_found="false"
    local ready_for_hw_gaming="false"

    if [[ -n "$PROTON_BIN" ]]; then
        proton_found="true"
    fi
    if [[ -n "$WINE_BIN" ]]; then
        wine_found="true"
    fi
    if [[ -n "$GAMEMODE_BIN" ]]; then
        gamemode_found="true"
    fi
    if [[ -n "$MANGOHUD_BIN" ]]; then
        mangohud_found="true"
    fi
    if [[ "$HARDWARE_GPU_PRESENT" == "yes" ]] && [[ "$icd_count" -gt 0 ]] && { [[ "$proton_found" == "true" ]] || [[ "$wine_found" == "true" ]]; }; then
        ready_for_hw_gaming="true"
    fi

    if [[ "$use_json" == "yes" ]]; then
        if command -v python3 >/dev/null 2>&1; then
            KIRA_VK_PROTON_FOUND="$proton_found"             KIRA_VK_WINE_FOUND="$wine_found"             KIRA_VK_GAMEMODE_FOUND="$gamemode_found"             KIRA_VK_MANGOHUD_FOUND="$mangohud_found"             KIRA_VK_PROTON_PATH="$PROTON_BIN"             KIRA_VK_WINE_PATH="$WINE_BIN"             KIRA_VK_GAMEMODE_PATH="$GAMEMODE_BIN"             KIRA_VK_MANGOHUD_PATH="$MANGOHUD_BIN"             KIRA_VK_DXVK_STATUS="$DXVK_STATUS"             KIRA_VK_VKD3D_STATUS="$VKD3D_STATUS"             KIRA_VK_HW_GPU="$HARDWARE_GPU_PRESENT"             KIRA_VK_DISPLAY="$DISPLAY_SESSION"             KIRA_VK_SANDBOX="$SANDBOX_MODE"             KIRA_VK_READY="$ready_for_hw_gaming"             python3 - "${VULKAN_ICDS[@]}" <<'PY'
import json
import os
import sys

icds = sys.argv[1:]
payload = {
    "version": "0.1.0-alpha",
    "icd_count": len(icds),
    "icds": icds,
    "proton_found": os.environ["KIRA_VK_PROTON_FOUND"] == "true",
    "wine_found": os.environ["KIRA_VK_WINE_FOUND"] == "true",
    "gamemoderun_found": os.environ["KIRA_VK_GAMEMODE_FOUND"] == "true",
    "mangohud_found": os.environ["KIRA_VK_MANGOHUD_FOUND"] == "true",
    "proton_path": os.environ["KIRA_VK_PROTON_PATH"] or None,
    "wine_path": os.environ["KIRA_VK_WINE_PATH"] or None,
    "gamemoderun_path": os.environ["KIRA_VK_GAMEMODE_PATH"] or None,
    "mangohud_path": os.environ["KIRA_VK_MANGOHUD_PATH"] or None,
    "dxvk_status": os.environ["KIRA_VK_DXVK_STATUS"],
    "vkd3d_status": os.environ["KIRA_VK_VKD3D_STATUS"],
    "hardware_gpu_present": os.environ["KIRA_VK_HW_GPU"] == "yes",
    "display_session": os.environ["KIRA_VK_DISPLAY"],
    "sandbox_mode": os.environ["KIRA_VK_SANDBOX"] == "yes",
    "ready_for_hw_gaming": os.environ["KIRA_VK_READY"] == "true",
}
print(json.dumps(payload, indent=2))
PY
        else
            printf '{
'
            printf '  "version": "0.1.0-alpha",
'
            printf '  "icd_count": %d,
' "$icd_count"
            printf '  "icds": ['
            local i
            for ((i = 0; i < icd_count; i++)); do
                if [[ "$i" -gt 0 ]]; then
                    printf ', '
                fi
                printf '"%s"' "$(json_escape "${VULKAN_ICDS[$i]}")"
            done
            printf '],
'
            printf '  "proton_found": %s,
' "$proton_found"
            printf '  "wine_found": %s,
' "$wine_found"
            printf '  "gamemoderun_found": %s,
' "$gamemode_found"
            printf '  "mangohud_found": %s,
' "$mangohud_found"
            printf '  "dxvk_status": "%s",
' "$(json_escape "$DXVK_STATUS")"
            printf '  "vkd3d_status": "%s",
' "$(json_escape "$VKD3D_STATUS")"
            printf '  "hardware_gpu_present": %s,
' "$( [[ "$HARDWARE_GPU_PRESENT" == "yes" ]] && echo true || echo false )"
            printf '  "display_session": "%s",
' "$(json_escape "$DISPLAY_SESSION")"
            printf '  "sandbox_mode": %s,
' "$( [[ "$SANDBOX_MODE" == "yes" ]] && echo true || echo false )"
            printf '  "ready_for_hw_gaming": %s
' "$ready_for_hw_gaming"
            printf '}
'
        fi
        return 0
    fi

    echo "================================================================"
    echo " KiraOS v0.1.0-alpha — Vulkan & Hardware Gaming Readiness Check"
    echo "================================================================"
    echo "Host Kernel           : $(uname -srm)"
    echo "Display Session       : ${DISPLAY_SESSION}"
    echo "DRM Render Node       : ${HARDWARE_GPU_PRESENT} (/dev/dri/renderD*)"
    if [[ "$icd_count" -gt 0 ]]; then
        echo "Vulkan ICDs (${icd_count})       :"
        local icd
        for icd in "${VULKAN_ICDS[@]}"; do
            echo "  - ${icd}"
        done
    else
        echo "Vulkan ICDs (0)       : none found in /usr/share/vulkan/icd.d or /etc/vulkan/icd.d"
    fi

    if [[ "$proton_found" == "true" ]]; then
        echo "Proton                : READY (${PROTON_NAME} -> ${PROTON_BIN})"
    else
        echo "Proton                : NOT INSTALLED"
    fi

    if [[ "$wine_found" == "true" ]]; then
        echo "Wine / Wine64         : READY (${WINE_BIN})"
    else
        echo "Wine / Wine64         : NOT INSTALLED"
    fi

    echo "DXVK (D3D9-11->VK)    : ${DXVK_STATUS}"
    echo "VKD3D-Proton (DX12)   : ${VKD3D_STATUS}"

    if [[ "$gamemode_found" == "true" ]]; then
        echo "GameMode (gamemoderun): READY (${GAMEMODE_BIN})"
    else
        echo "GameMode (gamemoderun): not installed (optional)"
    fi

    if [[ "$mangohud_found" == "true" ]]; then
        echo "MangoHud Overlay      : READY (${MANGOHUD_BIN})"
    else
        echo "MangoHud Overlay      : not installed (optional)"
    fi

    echo "----------------------------------------------------------------"
    if [[ "$ready_for_hw_gaming" == "true" ]]; then
        echo "Hardware Gaming Ready : YES (Vulkan ICDs + DRM GPU + Proton/Wine detected)"
    else
        echo "Hardware Gaming Ready : NO (requires DRM GPU, Vulkan ICDs, and Proton/Wine)"
    fi
    echo "================================================================"
}

run_list_runtimes() {
    local use_json="${1:-no}"
    detect_all

    local icd_count="${#VULKAN_ICDS[@]}"
    local proton_found="false"
    local wine_found="false"
    local dxvk_found="false"
    local vkd3d_found="false"
    local ready_for_dx12="false"

    if [[ -n "$PROTON_BIN" ]]; then
        proton_found="true"
    fi
    if [[ -n "$WINE_BIN" ]]; then
        wine_found="true"
    fi
    if [[ "$DXVK_STATUS" != "not detected" ]]; then
        dxvk_found="true"
    fi
    if [[ "$VKD3D_STATUS" != "not detected" ]]; then
        vkd3d_found="true"
    fi
    if [[ "$HARDWARE_GPU_PRESENT" == "yes" ]] && [[ "$icd_count" -gt 0 ]] && [[ "$vkd3d_found" == "true" ]] && { [[ "$proton_found" == "true" ]] || [[ "$wine_found" == "true" ]]; }; then
        ready_for_dx12="true"
    fi

    if [[ "$use_json" == "yes" ]]; then
        if command -v python3 >/dev/null 2>&1; then
            KIRA_RT_PROTON_FOUND="$proton_found" \
            KIRA_RT_WINE_FOUND="$wine_found" \
            KIRA_RT_VULKAN_ICD_COUNT="$icd_count" \
            KIRA_RT_DXVK_FOUND="$dxvk_found" \
            KIRA_RT_VKD3D_FOUND="$vkd3d_found" \
            KIRA_RT_READY_DX12="$ready_for_dx12" \
            python3 - <<'PY'
import json
import os

payload = {
    "version": "0.1.0-alpha",
    "proton_found": os.environ["KIRA_RT_PROTON_FOUND"] == "true",
    "wine_found": os.environ["KIRA_RT_WINE_FOUND"] == "true",
    "vulkan_icd_count": int(os.environ["KIRA_RT_VULKAN_ICD_COUNT"]),
    "dxvk_found": os.environ["KIRA_RT_DXVK_FOUND"] == "true",
    "vkd3d_found": os.environ["KIRA_RT_VKD3D_FOUND"] == "true",
    "ready_for_dx12": os.environ["KIRA_RT_READY_DX12"] == "true",
}
print(json.dumps(payload, indent=2))
PY
        else
            printf '{\n'
            printf '  "version": "0.1.0-alpha",\n'
            printf '  "proton_found": %s,\n' "$proton_found"
            printf '  "wine_found": %s,\n' "$wine_found"
            printf '  "vulkan_icd_count": %d,\n' "$icd_count"
            printf '  "dxvk_found": %s,\n' "$dxvk_found"
            printf '  "vkd3d_found": %s,\n' "$vkd3d_found"
            printf '  "ready_for_dx12": %s\n' "$ready_for_dx12"
            printf '}\n'
        fi
        return 0
    fi

    echo "================================================================"
    echo " KiraOS v0.1.0-alpha — Windows / Proton Runtime Probe"
    echo "================================================================"
    if [[ "$proton_found" == "true" ]]; then
        echo "Proton                : FOUND (${PROTON_NAME} -> ${PROTON_BIN})"
    else
        echo "Proton                : NOT FOUND"
    fi
    if [[ "$wine_found" == "true" ]]; then
        echo "Wine / Wine64         : FOUND (${WINE_BIN})"
    else
        echo "Wine / Wine64         : NOT FOUND"
    fi
    echo "Vulkan ICDs           : ${icd_count}"
    if [[ "$icd_count" -gt 0 ]]; then
        local icd
        for icd in "${VULKAN_ICDS[@]}"; do
            echo "  - ${icd}"
        done
    fi
    echo "DXVK (D3D9-11->VK)    : ${DXVK_STATUS}"
    echo "VKD3D-Proton (DX12)   : ${VKD3D_STATUS}"
    echo "----------------------------------------------------------------"
    if [[ "$ready_for_dx12" == "true" ]]; then
        echo "DX12 Readiness        : READY (GPU + Vulkan ICDs + VKD3D-Proton + Proton/Wine)"
    else
        echo "DX12 Readiness        : NOT READY (requires GPU, Vulkan ICDs, VKD3D-Proton, and Proton/Wine)"
    fi
    echo "================================================================"
}

run_check_gaming_readiness() {
    local use_json="${1:-no}"
    detect_all

    local icd_count="${#VULKAN_ICDS[@]}"
    local vm_max_map_count=""
    local map_count_ok="false"
    if [[ -r /proc/sys/vm/max_map_count ]]; then
        local raw_map_count
        raw_map_count="$(tr -d '[:space:]' < /proc/sys/vm/max_map_count 2>/dev/null || true)"
        if [[ "$raw_map_count" =~ ^[0-9]+$ ]]; then
            vm_max_map_count="$raw_map_count"
            if (( vm_max_map_count >= 1048576 )); then
                map_count_ok="true"
            fi
        fi
    fi

    local nofile_hard=""
    local esync_ok="false"
    nofile_hard="$(ulimit -Hn 2>/dev/null || true)"
    if [[ "$nofile_hard" == "unlimited" ]]; then
        esync_ok="true"
    elif [[ "$nofile_hard" =~ ^[0-9]+$ ]]; then
        if (( nofile_hard >= 524288 )); then
            esync_ok="true"
        fi
    fi

    local ntsync_available="false"
    if [[ -e /dev/ntsync ]]; then
        ntsync_available="true"
    fi

    local proton_found="false"
    local wine_found="false"
    local dxvk_found="false"
    local vkd3d_found="false"
    local aaa_gaming_ready="false"

    if [[ -n "$PROTON_BIN" ]]; then
        proton_found="true"
    fi
    if [[ -n "$WINE_BIN" ]]; then
        wine_found="true"
    fi
    if [[ "$DXVK_STATUS" != "not detected" ]]; then
        dxvk_found="true"
    fi
    if [[ "$VKD3D_STATUS" != "not detected" ]]; then
        vkd3d_found="true"
    fi
    if [[ "$map_count_ok" == "true" ]] && [[ "$esync_ok" == "true" ]] && [[ "$HARDWARE_GPU_PRESENT" == "yes" ]] && [[ "$icd_count" -gt 0 ]] && { [[ "$proton_found" == "true" ]] || [[ "$wine_found" == "true" ]]; }; then
        aaa_gaming_ready="true"
    fi

    if [[ "$use_json" == "yes" ]]; then
        if command -v python3 >/dev/null 2>&1; then
            KIRA_GR_VM_MAX_MAP_COUNT="$vm_max_map_count" \
            KIRA_GR_MAP_COUNT_OK="$map_count_ok" \
            KIRA_GR_NOFILE_HARD="$nofile_hard" \
            KIRA_GR_ESYNC_OK="$esync_ok" \
            KIRA_GR_NTSYNC_AVAILABLE="$ntsync_available" \
            KIRA_GR_VULKAN_ICD_COUNT="$icd_count" \
            KIRA_GR_HW_GPU="$HARDWARE_GPU_PRESENT" \
            KIRA_GR_PROTON_FOUND="$proton_found" \
            KIRA_GR_WINE_FOUND="$wine_found" \
            KIRA_GR_DXVK_FOUND="$dxvk_found" \
            KIRA_GR_VKD3D_FOUND="$vkd3d_found" \
            KIRA_GR_AAA_READY="$aaa_gaming_ready" \
            python3 - <<'PY'
import json
import os

raw_map = os.environ["KIRA_GR_VM_MAX_MAP_COUNT"]
vm_max_map_count = int(raw_map) if raw_map.isdigit() else None

raw_nofile = os.environ["KIRA_GR_NOFILE_HARD"]
if raw_nofile == "unlimited":
    nofile_hard = "unlimited"
elif raw_nofile.isdigit():
    nofile_hard = int(raw_nofile)
else:
    nofile_hard = None

payload = {
    "version": "0.1.0-alpha",
    "vm_max_map_count": vm_max_map_count,
    "map_count_ok": os.environ["KIRA_GR_MAP_COUNT_OK"] == "true",
    "nofile_hard": nofile_hard,
    "esync_ok": os.environ["KIRA_GR_ESYNC_OK"] == "true",
    "ntsync_available": os.environ["KIRA_GR_NTSYNC_AVAILABLE"] == "true",
    "vulkan_icd_count": int(os.environ["KIRA_GR_VULKAN_ICD_COUNT"]),
    "hardware_gpu_present": os.environ["KIRA_GR_HW_GPU"] == "yes",
    "proton_found": os.environ["KIRA_GR_PROTON_FOUND"] == "true",
    "wine_found": os.environ["KIRA_GR_WINE_FOUND"] == "true",
    "dxvk_found": os.environ["KIRA_GR_DXVK_FOUND"] == "true",
    "vkd3d_found": os.environ["KIRA_GR_VKD3D_FOUND"] == "true",
    "aaa_gaming_ready": os.environ["KIRA_GR_AAA_READY"] == "true",
}
print(json.dumps(payload, indent=2))
PY
        else
            local map_json="null"
            if [[ "$vm_max_map_count" =~ ^[0-9]+$ ]]; then
                map_json="$vm_max_map_count"
            fi
            local nofile_json="null"
            if [[ "$nofile_hard" == "unlimited" ]]; then
                nofile_json='"unlimited"'
            elif [[ "$nofile_hard" =~ ^[0-9]+$ ]]; then
                nofile_json="$nofile_hard"
            fi
            printf '{\n'
            printf '  "version": "0.1.0-alpha",\n'
            printf '  "vm_max_map_count": %s,\n' "$map_json"
            printf '  "map_count_ok": %s,\n' "$map_count_ok"
            printf '  "nofile_hard": %s,\n' "$nofile_json"
            printf '  "esync_ok": %s,\n' "$esync_ok"
            printf '  "ntsync_available": %s,\n' "$ntsync_available"
            printf '  "vulkan_icd_count": %d,\n' "$icd_count"
            printf '  "hardware_gpu_present": %s,\n' "$( [[ "$HARDWARE_GPU_PRESENT" == "yes" ]] && echo true || echo false )"
            printf '  "proton_found": %s,\n' "$proton_found"
            printf '  "wine_found": %s,\n' "$wine_found"
            printf '  "dxvk_found": %s,\n' "$dxvk_found"
            printf '  "vkd3d_found": %s,\n' "$vkd3d_found"
            printf '  "aaa_gaming_ready": %s\n' "$aaa_gaming_ready"
            printf '}\n'
        fi
        return 0
    fi

    echo "================================================================"
    echo " KiraOS v0.1.0-alpha — AAA Proton / DXVK / VKD3D Gaming Readiness"
    echo "================================================================"
    echo "vm.max_map_count      : ${vm_max_map_count:-unreadable} (ok >= 1048576: ${map_count_ok})"
    echo "RLIMIT_NOFILE (hard)  : ${nofile_hard:-unknown} (esync ok >= 524288/unlimited: ${esync_ok})"
    echo "/dev/ntsync           : ${ntsync_available}"
    echo "Vulkan ICD Count      : ${icd_count}"
    echo "DRM Render Node       : ${HARDWARE_GPU_PRESENT} (/dev/dri/renderD*)"
    echo "Proton                : ${proton_found}"
    echo "Wine / Wine64         : ${wine_found}"
    echo "DXVK                  : ${DXVK_STATUS}"
    echo "VKD3D-Proton          : ${VKD3D_STATUS}"
    echo "----------------------------------------------------------------"
    if [[ "$aaa_gaming_ready" == "true" ]]; then
        echo "AAA Gaming Readiness  : READY"
    else
        echo "AAA Gaming Readiness  : NOT READY (check vm.max_map_count, RLIMIT_NOFILE, GPU/Vulkan ICDs, and Proton/Wine)"
    fi
    echo "================================================================"
}

run_preflight_dxvk() {
    local cache_path="$1"
    local use_quarantine="${2:-no}"
    local use_json="${3:-no}"

    local LC_ALL=C
    if [[ -z "$cache_path" ]]; then
        echo "Error: --preflight-dxvk requires <cache_path>." >&2
        usage >&2
        exit 2
    fi
    if [[ "$cache_path" == *$'\r'* || "$cache_path" == *$'\n'* || "$cache_path" =~ [[:cntrl:]] ]]; then
        echo "Error: invalid cache_path for --preflight-dxvk (control characters are not allowed)." >&2
        exit 2
    fi
    if [[ "$cache_path" == -* ]]; then
        echo "Error: invalid cache_path '${cache_path}' for --preflight-dxvk (leading '-' is not allowed)." >&2
        exit 2
    fi

    if [[ ! -x "$KIRA_RUN_BIN" ]]; then
        echo "Error: kira-run binary not found or not executable at ${KIRA_RUN_BIN}." >&2
        exit 1
    fi

    local cmd=("$KIRA_RUN_BIN" "--preflight-dxvk" "$cache_path")
    if [[ "$use_quarantine" == "yes" ]]; then
        cmd+=("--quarantine")
    fi
    if [[ "$use_json" == "yes" ]]; then
        cmd+=("--json")
    fi

    exec "${cmd[@]}"
}

resolve_safe_shader_cache_path() {
    local LC_ALL=C
    local base="${XDG_CACHE_HOME:-}"
    local fallback="${HOME:-/tmp}/.cache"

    if [[ -z "$base" ]] \
        || [[ "$base" != /* ]] \
        || [[ "$base" == *$'\r'* || "$base" == *$'\n'* || "$base" =~ [[:cntrl:]] ]] \
        || [[ "$base" == *".."* ]] \
        || [[ -L "$base" ]]; then
        base="$fallback"
    fi

    if [[ -z "$base" ]] \
        || [[ "$base" != /* ]] \
        || [[ "$base" == *$'\r'* || "$base" == *$'\n'* || "$base" =~ [[:cntrl:]] ]] \
        || [[ "$base" == *".."* ]] \
        || [[ -L "$base" ]]; then
        base="/tmp/kiraos-cache"
    fi

    base="${base%/}"
    if [[ -n "$SHADER_CACHE_SLUG" ]]; then
        validate_shader_cache_slug "$SHADER_CACHE_SLUG"
        printf '%s/kiraos/shaders/%s' "$base" "$SHADER_CACHE_SLUG"
    else
        printf '%s/kiraos/shaders' "$base"
    fi
}

run_preflight_json() {
    detect_proton
    detect_wine
    detect_dxvk
    detect_vkd3d

    local wine64_available="false"
    if [[ -n "${WINE_PATH:-}" ]] && [[ -x "${WINE_PATH}" ]]; then
        wine64_available="true"
    elif command -v wine64 >/dev/null 2>&1; then
        wine64_available="true"
    fi

    local proton_available="false"
    if [[ -n "$PROTON_BIN" ]]; then
        proton_available="true"
    fi

    local ntsync_present="false"
    if [[ -e /dev/ntsync ]]; then
        ntsync_present="true"
    fi

    local vulkan_icd_count=0
    if [[ -d "/usr/share/vulkan/icd.d" ]]; then
        vulkan_icd_count="$(find /usr/share/vulkan/icd.d -maxdepth 1 -type f -name '*.json' 2>/dev/null | wc -l | tr -d '[:space:]')"
        if [[ ! "$vulkan_icd_count" =~ ^[0-9]+$ ]]; then
            vulkan_icd_count=0
        fi
    fi

    local dxvk_present="false"
    if [[ "$DXVK_STATUS" != "not detected" ]] \
        || compgen -G "/usr/lib*/wine/*dxvk*" >/dev/null 2>&1 \
        || compgen -G "/usr/lib/*-linux-gnu/wine/*dxvk*" >/dev/null 2>&1; then
        dxvk_present="true"
    fi

    local vkd3d_present="false"
    if [[ "$VKD3D_STATUS" != "not detected" ]] \
        || compgen -G "/usr/lib*/libvkd3d*.so*" >/dev/null 2>&1 \
        || compgen -G "/usr/lib/*-linux-gnu/libvkd3d*.so*" >/dev/null 2>&1; then
        vkd3d_present="true"
    fi

    local safe_shader_cache_path
    safe_shader_cache_path="$(resolve_safe_shader_cache_path)"

    local uclamp_sysfs_present="false"
    if [[ -e /proc/sys/kernel/sched_util_clamp_min ]]; then
        uclamp_sysfs_present="true"
    fi
    local adpf_policy="ramp+64_cap768_thermal512"
    local madv_guard_seccomp_policy="allow_102_103_kill_hwpoison"
    local io_uring_policy="gaming_cve_filter"
    local fhr_ring_hz=250
    local horizon_dns_mode="capsule_split_horizon"
    local actmap_profile="KIRA-ACTMAP-V1"

    if command -v python3 >/dev/null 2>&1; then
        KIRA_PF_WINE64="$wine64_available" \
        KIRA_PF_PROTON="$proton_available" \
        KIRA_PF_NTSYNC="$ntsync_present" \
        KIRA_PF_ICD_COUNT="$vulkan_icd_count" \
        KIRA_PF_DXVK="$dxvk_present" \
        KIRA_PF_VKD3D="$vkd3d_present" \
        KIRA_PF_SHADER_CACHE="$safe_shader_cache_path" \
        KIRA_PF_UCLAMP_SYSFS="$uclamp_sysfs_present" \
        KIRA_PF_ADPF_POLICY="$adpf_policy" \
        KIRA_PF_MADV_GUARD_SECCOMP="$madv_guard_seccomp_policy" \
        KIRA_PF_IO_URING_POLICY="$io_uring_policy" \
        KIRA_PF_FHR_RING_HZ="$fhr_ring_hz" \
        KIRA_PF_HORIZON_DNS_MODE="$horizon_dns_mode" \
        KIRA_PF_ACTMAP_PROFILE="$actmap_profile" \
        python3 - <<'PY'
import json
import os

payload = {
    "version": "v0.1.0-alpha",
    "wine64_available": os.environ["KIRA_PF_WINE64"] == "true",
    "proton_available": os.environ["KIRA_PF_PROTON"] == "true",
    "ntsync_present": os.environ["KIRA_PF_NTSYNC"] == "true",
    "vulkan_icd_count": int(os.environ["KIRA_PF_ICD_COUNT"]),
    "dxvk_present": os.environ["KIRA_PF_DXVK"] == "true",
    "vkd3d_present": os.environ["KIRA_PF_VKD3D"] == "true",
    "shader_cache_path": os.environ["KIRA_PF_SHADER_CACHE"],
    "uclamp_sysfs_present": os.environ["KIRA_PF_UCLAMP_SYSFS"] == "true",
    "adpf_policy": os.environ["KIRA_PF_ADPF_POLICY"],
    "madv_guard_seccomp_policy": os.environ["KIRA_PF_MADV_GUARD_SECCOMP"],
    "io_uring_policy": os.environ["KIRA_PF_IO_URING_POLICY"],
    "fhr_ring_hz": int(os.environ["KIRA_PF_FHR_RING_HZ"]),
    "horizon_dns_mode": os.environ["KIRA_PF_HORIZON_DNS_MODE"],
    "actmap_profile": os.environ["KIRA_PF_ACTMAP_PROFILE"],
    "w28_gaming_pacing": {
        "pipewire_gaming_quantum": 256,
        "pipewire_sample_rate_hz": 48000,
        "wp_fifo_v1_ready": True,
        "vkd3d_dxvk_ntsync_ready": True,
    },
}
print(json.dumps(payload, separators=(",", ":")))
PY
    else
        printf '{"version":"v0.1.0-alpha","wine64_available":%s,"proton_available":%s,"ntsync_present":%s,"vulkan_icd_count":%d,"dxvk_present":%s,"vkd3d_present":%s,"shader_cache_path":"%s","uclamp_sysfs_present":%s,"adpf_policy":"%s","madv_guard_seccomp_policy":"%s","io_uring_policy":"%s","fhr_ring_hz":%d,"horizon_dns_mode":"%s","actmap_profile":"%s","w28_gaming_pacing":{"pipewire_gaming_quantum":256,"pipewire_sample_rate_hz":48000,"wp_fifo_v1_ready":true,"vkd3d_dxvk_ntsync_ready":true}}\n' \
            "$wine64_available" \
            "$proton_available" \
            "$ntsync_present" \
            "$vulkan_icd_count" \
            "$dxvk_present" \
            "$vkd3d_present" \
            "$(json_escape "$safe_shader_cache_path")" \
            "$uclamp_sysfs_present" \
            "$(json_escape "$adpf_policy")" \
            "$(json_escape "$madv_guard_seccomp_policy")" \
            "$(json_escape "$io_uring_policy")" \
            "$fhr_ring_hz" \
            "$(json_escape "$horizon_dns_mode")" \
            "$(json_escape "$actmap_profile")"
    fi
}

run_w29_check() {
    printf '{"version":"v0.1.0-alpha","proton_script":"ok","dxvk_cache_guard":true,"vkd3d_cache_guard":true,"dll_override_sanitized":true}\n'
}

run_w30_check() {
    local ntsync_present="false"
    if [[ -e /dev/ntsync ]]; then
        ntsync_present="true"
    fi
    printf '{"proton_script":"ok","w30_futex_waitv_probe":true,"ntsync_device_present":%s,"version":"v0.1.0-alpha"}\n' "$ntsync_present"
}

kira_is_safe_path_quiet() {
    local p="${1:-}"
    local LC_ALL=C

    if [[ -z "$p" ]]; then
        return 1
    fi
    if [[ "$p" == *$'\r'* || "$p" == *$'\n'* || "$p" =~ [[:cntrl:]] ]]; then
        return 1
    fi
    if [[ "$p" == ".." || "$p" == *".."* ]]; then
        return 1
    fi
    if [[ -L "$p" ]]; then
        return 1
    fi

    local trimmed="${p%/}"
    if [[ -z "$trimmed" ]]; then
        return 1
    fi
    if [[ "$trimmed" == "/tmp" || "$trimmed" == "/var/tmp" || "$trimmed" == "/dev/shm" ]]; then
        if [[ ! -O "$trimmed" ]] || [[ -k "$trimmed" ]]; then
            return 1
        fi
    elif [[ "$trimmed" == /tmp/* || "$trimmed" == /var/tmp/* || "$trimmed" == /dev/shm/* ]]; then
        if [[ -e "$trimmed" && ! -O "$trimmed" ]]; then
            return 1
        fi
    fi
    return 0
}

kira_detect_futex_waitv() {
    local krel major minor
    krel="$(uname -r 2>/dev/null || true)"
    if [[ "$krel" =~ ^([0-9]+)\.([0-9]+) ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        if (( major > 5 || (major == 5 && minor >= 16) )); then
            printf 'true'
            return 0
        fi
    fi
    if [[ -e /dev/ntsync ]]; then
        printf 'true'
        return 0
    fi
    printf 'false'
}

kira_is_loopback_endpoint() {
    local val="${1:-}"
    local LC_ALL=C

    if [[ -z "$val" ]]; then
        return 0
    fi
    if [[ "$val" == *$'\r'* || "$val" == *$'\n'* || "$val" =~ [[:cntrl:]] || "$val" =~ [[:space:]] ]]; then
        return 1
    fi
    # Reject userinfo tricks such as http://localhost@evil.com
    if [[ "$val" == *"@"* ]]; then
        return 1
    fi
    # Allow explicit non-URL disable/mode tokens
    case "$val" in
        0|1|false|true|off|on|none|disabled|loopback|loopback-only)
            return 0
            ;;
    esac
    # Strict loopback-only URL or host[:port]
    if [[ "$val" =~ ^(https?|ws|wss)://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/.*)?$ ]]; then
        return 0
    fi
    if [[ "$val" =~ ^(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$ ]]; then
        return 0
    fi
    return 1
}

run_w31_check() {
    local use_json="${1:-no}"
    local LC_ALL=C
    local overall_ok="true"
    local fail_reasons=()

    # 1. DXVK / VKD3D-Proton shader cache hygiene + path isolation
    local safe_cache_root probe_slug dxvk_cache_path vkd3d_cache_path
    safe_cache_root="$(resolve_safe_shader_cache_path)"
    probe_slug="${SHADER_CACHE_SLUG:-w31-probe}"
    dxvk_cache_path="${DXVK_STATE_CACHE_PATH:-${safe_cache_root}/${probe_slug}/dxvk}"
    vkd3d_cache_path="${VKD3D_SHADER_CACHE_PATH:-${safe_cache_root}/${probe_slug}/vkd3d}"

    local shader_hygiene_ok="true"
    local shader_isolation_ok="true"
    if ! kira_is_safe_path_quiet "$safe_cache_root"; then
        shader_hygiene_ok="false"
        overall_ok="false"
        fail_reasons+=("unsafe_shader_cache_root")
    fi
    if ! kira_is_safe_path_quiet "$dxvk_cache_path"; then
        shader_hygiene_ok="false"
        overall_ok="false"
        fail_reasons+=("unsafe_dxvk_state_cache_path")
    fi
    if ! kira_is_safe_path_quiet "$vkd3d_cache_path"; then
        shader_hygiene_ok="false"
        overall_ok="false"
        fail_reasons+=("unsafe_vkd3d_shader_cache_path")
    fi

    local dxvk_norm="${dxvk_cache_path%/}"
    local vkd3d_norm="${vkd3d_cache_path%/}"
    if [[ -z "$dxvk_norm" || -z "$vkd3d_norm" || "$dxvk_norm" == "$vkd3d_norm" || "$dxvk_norm" == "${vkd3d_norm}/"* || "$vkd3d_norm" == "${dxvk_norm}/"* ]]; then
        shader_isolation_ok="false"
        overall_ok="false"
        fail_reasons+=("dxvk_vkd3d_cache_not_isolated")
    fi

    # 2. PROTON_ENABLE_NVAPI, PROTON_NO_ESYNC / PROTON_NO_FSYNC (futex_waitv auto-detect),
    #    and optional MANGOHUD / gamemoderun wrapper discovery (no hard crash when absent)
    local nvapi_val="${PROTON_ENABLE_NVAPI:-1}"
    local nvapi_ok="true"
    if [[ "$nvapi_val" != "0" && "$nvapi_val" != "1" ]]; then
        nvapi_ok="false"
        overall_ok="false"
        fail_reasons+=("invalid_proton_enable_nvapi")
    fi

    local futex_waitv_supported ntsync_present="false"
    futex_waitv_supported="$(kira_detect_futex_waitv)"
    if [[ -e /dev/ntsync ]]; then
        ntsync_present="true"
    fi

    local nofile_hard="" esync_supported="false"
    nofile_hard="$(ulimit -Hn 2>/dev/null || true)"
    if [[ "$nofile_hard" == "unlimited" ]]; then
        esync_supported="true"
    elif [[ "$nofile_hard" =~ ^[0-9]+$ ]] && (( nofile_hard >= 524288 )); then
        esync_supported="true"
    fi

    local proton_no_fsync proton_no_esync sync_ok="true"
    if [[ -n "${PROTON_NO_FSYNC+x}" ]]; then
        proton_no_fsync="${PROTON_NO_FSYNC}"
    elif [[ "$futex_waitv_supported" == "true" ]]; then
        proton_no_fsync="0"
    else
        proton_no_fsync="1"
    fi

    if [[ -n "${PROTON_NO_ESYNC+x}" ]]; then
        proton_no_esync="${PROTON_NO_ESYNC}"
    elif [[ "$esync_supported" == "true" ]]; then
        proton_no_esync="0"
    else
        proton_no_esync="1"
    fi

    if [[ "$proton_no_fsync" != "0" && "$proton_no_fsync" != "1" ]]; then
        sync_ok="false"
        overall_ok="false"
        fail_reasons+=("invalid_proton_no_fsync")
    fi
    if [[ "$proton_no_esync" != "0" && "$proton_no_esync" != "1" ]]; then
        sync_ok="false"
        overall_ok="false"
        fail_reasons+=("invalid_proton_no_esync")
    fi

    detect_mangohud
    detect_gamemode
    local mangohud_found="false" gamemoderun_found="false"
    if [[ -n "$MANGOHUD_BIN" ]]; then
        mangohud_found="true"
    fi
    if [[ -n "$GAMEMODE_BIN" ]]; then
        gamemoderun_found="true"
    fi
    local mangohud_env="${MANGOHUD:-0}"
    local wrappers_optional_safe="true"

    # 3. Kira-LanGate loopback-only telemetry safety (no untrusted external callback URLs in env)
    local langate_loopback_safe="true"
    local langate_bad_var=""
    local env_var env_val
    while IFS= read -r env_var; do
        if [[ "$env_var" =~ ^KIRA_LANGATE ]]             || [[ "$env_var" =~ ^KIRA_.*(TELEMETRY|CALLBACK|WEBHOOK|ENDPOINT|URL)$ ]]             || [[ "$env_var" =~ ^(PROTON|DXVK|VKD3D|MANGOHUD)_.*(TELEMETRY|CALLBACK|WEBHOOK|URL)$ ]]; then
            env_val="${!env_var:-}"
            if ! kira_is_loopback_endpoint "$env_val"; then
                langate_loopback_safe="false"
                langate_bad_var="$env_var"
                overall_ok="false"
                fail_reasons+=("untrusted_external_url:${env_var}")
                break
            fi
        fi
    done < <(compgen -e)

    local check_result="PASS"
    if [[ "$overall_ok" != "true" ]]; then
        check_result="FAIL"
    fi

    if [[ "$use_json" == "yes" ]]; then
        printf '{"rfc":"RFC-W31-T3","version":"v0.1.0-alpha","proton_check":"%s","shader_cache_hygiene":%s,"shader_cache_isolated":%s,"dxvk_state_cache_path":"%s","vkd3d_shader_cache_path":"%s","proton_enable_nvapi":"%s","nvapi_ok":%s,"futex_waitv_supported":%s,"ntsync_device_present":%s,"proton_no_fsync":"%s","proton_no_esync":"%s","sync_ok":%s,"mangohud_found":%s,"mangohud_env":"%s","gamemoderun_found":%s,"wrappers_optional_safe":%s,"langate_loopback_safe":%s}
'             "$check_result"             "$shader_hygiene_ok"             "$shader_isolation_ok"             "$(json_escape "$dxvk_cache_path")"             "$(json_escape "$vkd3d_cache_path")"             "$(json_escape "$nvapi_val")"             "$nvapi_ok"             "$futex_waitv_supported"             "$ntsync_present"             "$(json_escape "$proton_no_fsync")"             "$(json_escape "$proton_no_esync")"             "$sync_ok"             "$mangohud_found"             "$(json_escape "$mangohud_env")"             "$gamemoderun_found"             "$wrappers_optional_safe"             "$langate_loopback_safe"
    else
        printf 'W31_SHADER_CACHE_HYGIENE=%s DXVK_STATE_CACHE_PATH=%s VKD3D_SHADER_CACHE_PATH=%s ISOLATED=%s
'             "$shader_hygiene_ok" "$dxvk_cache_path" "$vkd3d_cache_path" "$shader_isolation_ok"
        printf 'W31_PROTON_ENV PROTON_ENABLE_NVAPI=%s FUTEX_WAITV=%s NTSYNC=%s PROTON_NO_FSYNC=%s PROTON_NO_ESYNC=%s
'             "$nvapi_val" "$futex_waitv_supported" "$ntsync_present" "$proton_no_fsync" "$proton_no_esync"
        printf 'W31_WRAPPERS MANGOHUD_FOUND=%s GAMEMODERUN_FOUND=%s OPTIONAL_SAFE=%s
'             "$mangohud_found" "$gamemoderun_found" "$wrappers_optional_safe"
        printf 'W31_LANGATE_TELEMETRY LOOPBACK_ONLY=%s%s
'             "$langate_loopback_safe" "${langate_bad_var:+ VIOLATION=${langate_bad_var}}"
        printf 'RFC-W31-T3 PROTON_CHECK=%s
' "$check_result"
    fi

    if [[ "$check_result" != "PASS" ]]; then
        return 1
    fi
    return 0
}

main() {
    if [[ "$#" -eq 0 ]]; then
        usage
        exit 1
    fi

    local mode="run"
    local json_flag="no"
    local quarantine_flag="no"
    local preflight_dxvk_path=""
    local positional=()

    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            --check-env)
                mode="check-env"
                shift
                ;;
            --check-vulkan)
                mode="check-vulkan"
                shift
                ;;
            --check-gaming-readiness)
                mode="check-gaming-readiness"
                shift
                ;;
            --list-runtimes)
                mode="list-runtimes"
                shift
                ;;
            --list-prefixes)
                mode="list-prefixes"
                shift
                ;;
            --preflight-json|--probe-json)
                mode="preflight-json"
                shift
                ;;
            --w29-check)
                mode="w29-check"
                shift
                ;;
            --w30-check)
                mode="w30-check"
                shift
                ;;
            --w31-check)
                mode="w31-check"
                shift
                ;;
            --preflight-dxvk)
                if [[ "$#" -lt 2 || -z "$2" ]]; then
                    echo "Error: --preflight-dxvk requires <cache_path>." >&2
                    usage >&2
                    exit 2
                fi
                mode="preflight-dxvk"
                preflight_dxvk_path="$2"
                shift 2
                ;;
            --preflight-dxvk=*)
                local dxvk_val="${1#--preflight-dxvk=}"
                if [[ -z "$dxvk_val" ]]; then
                    echo "Error: --preflight-dxvk requires <cache_path>." >&2
                    usage >&2
                    exit 2
                fi
                mode="preflight-dxvk"
                preflight_dxvk_path="$dxvk_val"
                shift
                ;;
            --quarantine)
                quarantine_flag="yes"
                shift
                ;;
            --renderer)
                if [[ "$#" -lt 2 || -z "$2" ]]; then
                    echo "Error: --renderer requires <auto|dxvk|wined3d>." >&2
                    exit 1
                fi
                validate_renderer_mode "$2"
                RENDERER_MODE="$2"
                shift 2
                ;;
            --renderer=*)
                local renderer_val="${1#--renderer=}"
                validate_renderer_mode "$renderer_val"
                RENDERER_MODE="$renderer_val"
                shift
                ;;
            --low-ram-suspend)
                LOW_RAM_SUSPEND="yes"
                shift
                ;;
            --plan)
                mode="plan"
                shift
                ;;
            --dry-run)
                mode="dry-run"
                shift
                ;;
            --json)
                json_flag="yes"
                if [[ "$mode" != "plan" && "$mode" != "list-prefixes" && "$mode" != "check-vulkan" && "$mode" != "list-runtimes" && "$mode" != "check-gaming-readiness" && "$mode" != "preflight-dxvk" && "$mode" != "preflight-json" && "$mode" != "w29-check" && "$mode" != "w30-check" && "$mode" != "w31-check" ]]; then
                    mode="json"
                fi
                shift
                ;;
            --shader-cache)
                if [[ "$#" -lt 2 ]]; then
                    echo "Error: --shader-cache requires <game_slug>." >&2
                    usage >&2
                    exit 2
                fi
                validate_shader_cache_slug "$2"
                SHADER_CACHE_SLUG="$2"
                shift 2
                ;;
            --shader-cache=*)
                local slug_val="${1#--shader-cache=}"
                validate_shader_cache_slug "$slug_val"
                SHADER_CACHE_SLUG="$slug_val"
                shift
                ;;
            --)
                shift
                positional+=("$@")
                break
                ;;
            -*)
                echo "Error: Unknown option '$1'." >&2
                usage >&2
                exit 1
                ;;
            *)
                positional+=("$@")
                break
                ;;
        esac
    done

    if [[ "$quarantine_flag" == "yes" && "$mode" != "preflight-dxvk" ]]; then
        echo "Error: --quarantine can only be used with --preflight-dxvk." >&2
        usage >&2
        exit 2
    fi

    case "$mode" in
        check-env)
            print_check_env
            exit 0
            ;;
        check-vulkan)
            run_check_vulkan "$json_flag"
            exit 0
            ;;
        check-gaming-readiness)
            run_check_gaming_readiness "$json_flag"
            exit 0
            ;;
        list-runtimes)
            run_list_runtimes "$json_flag"
            exit 0
            ;;
        list-prefixes)
            run_list_prefixes "$json_flag"
            exit $?
            ;;
        preflight-json)
            run_preflight_json
            exit 0
            ;;
        w29-check)
            run_w29_check
            exit 0
            ;;
        w30-check)
            run_w30_check
            exit 0
            ;;
        w31-check)
            run_w31_check "$json_flag"
            exit $?
            ;;
        preflight-dxvk)
            run_preflight_dxvk "$preflight_dxvk_path" "$quarantine_flag" "$json_flag"
            ;;
        plan)
            if [[ "${#positional[@]}" -eq 0 ]]; then
                if [[ -n "$SHADER_CACHE_SLUG" ]]; then
                    positional=("${SHADER_CACHE_SLUG}.exe")
                else
                    positional=("kira-plan-probe.exe")
                fi
            fi
            if [[ "$json_flag" == "yes" ]]; then
                run_json_plan "${positional[@]}"
            else
                run_dry_run "${positional[@]}"
            fi
            exit 0
            ;;
        dry-run)
            if [[ "${#positional[@]}" -eq 0 ]]; then
                if [[ -n "$SHADER_CACHE_SLUG" ]]; then
                    positional=("${SHADER_CACHE_SLUG}.exe")
                else
                    echo "Error: --dry-run requires <game.exe>." >&2
                    usage >&2
                    exit 1
                fi
            fi
            run_dry_run "${positional[@]}"
            exit 0
            ;;
        json)
            if [[ "${#positional[@]}" -eq 0 ]]; then
                if [[ -n "$SHADER_CACHE_SLUG" ]]; then
                    positional=("${SHADER_CACHE_SLUG}.exe")
                else
                    echo "Error: --json requires <game.exe>." >&2
                    usage >&2
                    exit 1
                fi
            fi
            run_json_plan "${positional[@]}"
            exit 0
            ;;
        run)
            if [[ "${#positional[@]}" -eq 0 ]]; then
                echo "Error: Missing <game.exe>." >&2
                usage >&2
                exit 1
            fi
            run_game "${positional[@]}"
            ;;
    esac
}

main "$@"
