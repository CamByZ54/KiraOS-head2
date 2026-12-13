#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_PNG="${1:-/tmp/kira_shell_1920x1080.png}"
VIEW_MODE="${2:-default}"
THEME_MODE="${3:-aurora}"
ACCENT_MODE="${4:-}"
WALLPAPER_MODE="${5:-}"

INIT_SOCK="/tmp/kira_shell_init.sock"
SOCK_PATH="/tmp/kira_shell_ai.sock"
KIRA_PORT="8791"
CDP_PORT="9223"
BRIDGE_URL="http://127.0.0.1:${KIRA_PORT}"
STATUS_URL="${BRIDGE_URL}/api/status"
CHR_PROFILE="/tmp/kira_chr_profile_$$"

INIT_PID=""
BRIDGE_PID=""
CHR_PID=""

cleanup() {
    for pid in "$CHR_PID" "$BRIDGE_PID" "$INIT_PID"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$INIT_SOCK" "$SOCK_PATH" "$CHR_PROFILE"
}
trap cleanup EXIT INT TERM

cd "$ROOT_DIR"
mkdir -p "$(dirname "$OUT_PNG")"
rm -f "$INIT_SOCK" "$SOCK_PATH" "$OUT_PNG"

echo "==> Starting kira-init supervisor on $INIT_SOCK (spawning kira-ai on $SOCK_PATH)"
./build/kira-init --supervise "$INIT_SOCK" --spawn-ai "$SOCK_PATH" >/tmp/kira_shell_init.log 2>&1 &
INIT_PID=$!

for _ in $(seq 1 50); do
    [[ -S "$INIT_SOCK" && -S "$SOCK_PATH" ]] && break
    sleep 0.1
done
[[ -S "$INIT_SOCK" && -S "$SOCK_PATH" ]] || {
    echo "Error: kira-init / kira-ai socket timeout" >&2
    cat /tmp/kira_shell_init.log >&2 || true
    exit 1
}

echo "==> Starting kira-shell bridge on $BRIDGE_URL"
KIRA_PORT="$KIRA_PORT" KIRA_INIT_SOCK="$INIT_SOCK" KIRA_AI_SOCK="$SOCK_PATH" node "$ROOT_DIR/shell/server/kira_bridge.mjs" >/tmp/kira_shell_bridge.log 2>&1 &
BRIDGE_PID=$!

READY=0
for _ in $(seq 1 50); do
    if node -e "fetch('$STATUS_URL').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))" >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 0.15
done
[[ "$READY" -eq 1 ]] || { echo "Error: bridge API timeout" >&2; cat /tmp/kira_shell_bridge.log >&2; exit 1; }

echo "==> Starting headless Chromium 156 CDP on port $CDP_PORT"
/usr/lib/chromium/chromium \
    --headless=new \
    --no-sandbox \
    --disable-gpu \
    --disable-dev-shm-usage \
    --user-data-dir="$CHR_PROFILE" \
    --remote-debugging-port="$CDP_PORT" \
    --no-proxy-server --window-size=1920,1080 \
    "about:blank" >/tmp/kira_shell_chromium.log 2>&1 &
CHR_PID=$!

echo "==> Capturing 1920x1080 HiDPI desktop screenshot via CDP (mode: $VIEW_MODE, theme: $THEME_MODE)"
node "$ROOT_DIR/scripts/kira-shell-capture.mjs" "${BRIDGE_URL}/" "$OUT_PNG" "$CDP_PORT" 1920 1080 "$VIEW_MODE" "$THEME_MODE" "$ACCENT_MODE" "$WALLPAPER_MODE"

[[ -s "$OUT_PNG" ]] || { echo "Error: screenshot missing or empty" >&2; exit 1; }
echo "==> Done: $OUT_PNG ($(stat -c%s "$OUT_PNG") bytes)"
